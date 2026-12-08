//! The five version 7 transactions with post-quantum (PQ) lists that `zakura-core/common`
//! pins, with their transaction IDs, authorizing data commitments and signature digests.
//!
//! Source: `crates/zcash_primitives/src/transaction/v7/tests/pq_vectors.rs` of
//! `zakura-core/common` at revision `704335f4778d4054889c8dba18e9c24c8d1078fa`. That
//! file has SHA-256 `710b66a2104c3d61899475b5809394433561932b2d125315d41c8d9809d0b65f`.
//!
//! The constants between the two marker lines are lines 48 to 160 of that file, copied
//! unchanged (SHA-256 of those lines:
//! `fed214d8017cc7c839dfc79eb53fabb4534cb835f639d58e43afb2a356caa75d`). `COPYRIGHT` and
//! `LICENSE-APACHE` beside this file cover them. The rest of that file is Rust code
//! written against the types of `zakura-core/common`, and is not copied.
//!
//! Everything after the second marker line was written for this repository. It names
//! the copied constants for the tests, and states as data the coins that the inputs
//! spend, which the source file has in its code (`transparent_spent` and `pq_spent`).

// ---- Copied from zakura-core/common, lines 48 to 160 of the source file ----
/// The lock time of every vector with an input. Each encodes it after its PQ lists, the
/// PQ-only vector included.
const LOCK_TIME: u32 = 2_999_990;

/// The legacy-only transaction, as written on the wire.
const LEGACY_TX: &str = concat!(
    "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000",
    "4401010101010101010101010101010101010101010101010101010101010101010100000000ffff",
    "ffff022c010000000000000152c80000000000000001530000b6c62d000100000401000151",
);
/// The legacy-only transaction's identifier, in its internal byte order.
const LEGACY_TXID: &str = "ae82679326a1ce37612a76e988b844714605c02204bc70bdbdd645725bfb71f9";
/// The legacy-only transaction's authorizing data commitment.
const LEGACY_AUTH_COMMITMENT: &str =
    "33c94ced49250111183486755a69939f5f54189411efe54780252bccae38d8ef";
/// The digest that the signature of the legacy-only transaction's legacy input signs. It
/// has no PQ inputs, so its S.4b is the digest of no coins.
const LEGACY_SIGHASHES: [&str; 1] =
    ["590ddbd60ed9f110ce692360ac8aa3f85909329bcc2b2b0aa2d558cae3eb02e7"];

/// The mixed transaction, as written on the wire.
const MIXED_TX: &str = concat!(
    "0700008020a387879230e14264000000020000e803000000000000050018fcffffffffffff010000",
    "e801010101010101010101010101010101010101010101010101010101010101010100000000ffff",
    "ffff022c010000000000000152c80000000000000001530202020202020202020202020202020202",
    "0202020202020202020202020202020205000000feffffff03030303030303030303030303030303",
    "03030303030303030303030303030303010000000000000002900100000000000000011111111111",
    "11111111111111111111111111111111111111111111111111111158020000000000000001222222",
    "2222222222222222222222222222222222222222222222222222222222b6c62d0001000011010001",
    "5101000502aabb01510100020151",
);
/// The mixed transaction's identifier, in its internal byte order.
const MIXED_TXID: &str = "bf2c40320aa50fbe578818378378c6a59cdc23f5051b77bb119f3d5b08b7227c";
/// The mixed transaction's authorizing data commitment.
const MIXED_AUTH_COMMITMENT: &str =
    "e16e06a5559c5f800ee83904db357cdeddcca2d5eba2bc173a551cd750438f07";
/// The mixed transaction's `transparent_effects_digest`.
const TRANSPARENT_EFFECTS_DIGEST: &str =
    "77763e6e1539dfe6b7fc2aec77fdae5207a84d9cbb5d98e445a822898177dcd2";
/// The mixed transaction's `transparent_auth_digest`.
const TRANSPARENT_AUTH_DIGEST: &str =
    "8210924fcf12cf45eba47ea510900c4fa54f999785a212f664e0d57a66e25677";
/// The digest of the mixed transaction's PQ lists.
const PQ_EFFECTS_DIGEST: &str = "16caddad59e8b78ace65951d6ba289524c5fe924ea7617f96d7a18f888be5aaf";
/// The digest of the mixed transaction's PQ inputs' authorization.
const PQ_AUTH_DIGEST: &str = "94fb1f8d02c45fcff643ceeb213254a9feb0d2983465849c5002e9c41bacc1ae";
/// The digest that the signature of the mixed transaction's legacy input signs. Its
/// S.4b commits it to the PQ coins.
const MIXED_LEGACY_SIGHASHES: [&str; 1] =
    ["57e31b0309a92cb75b6e0291d2d0d1254ba54a8b0f900fe93ef6d8df0e439442"];
/// The digest that the signatures of each of the mixed transaction's PQ inputs sign, in
/// input order.
const PQ_SIGHASHES: [&str; 2] = [
    "dfdd516ebb5ba20974386d83d6b84e5603fa23bfe210b35f7be8f6c60f8199f5",
    "ab64982c494267017f4cc453fae6f16875156e2ad0c5e9c5bc952f9dce8f5bb1",
];

/// The PQ-only transaction, as written on the wire: the mixed transaction's PQ inputs and
/// outputs, with no legacy inputs or outputs, so its legacy digests are taken over empty
/// lists.
const PQ_ONLY_TX: &str = concat!(
    "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000",
    "ac000002020202020202020202020202020202020202020202020202020202020202020205000000",
    "feffffff030303030303030303030303030303030303030303030303030303030303030301000000",
    "00000000029001000000000000000111111111111111111111111111111111111111111111111111",
    "11111111111111580200000000000000012222222222222222222222222222222222222222222222",
    "222222222222222222b6c62d000100000d01000502aabb01510100020151",
);
/// The PQ-only transaction's identifier, in its internal byte order.
const PQ_ONLY_TXID: &str = "d765acc70476c25586e2abb1a03674ad656112465515558bb320f6df3996093d";
/// The PQ-only transaction's authorizing data commitment.
const PQ_ONLY_AUTH_COMMITMENT: &str =
    "9939e5e4801f5781d2fbb4151bf867ef97f8a87f31420e5412dc5d00976b43d2";
/// The digest that the signatures of each of the PQ-only transaction's PQ inputs sign,
/// in input order.
const PQ_ONLY_SIGHASHES: [&str; 2] = [
    "d56f9ddbaf065520e13ed8acb6b23086349264d04d10ce2622025ed7836f111e",
    "b5ada3298a5566c6a7fca91927c3845ec9dc85b33507c8adbe80644b22224e83",
];

/// The PQ-outputs transaction, as written on the wire: one legacy input funding two PQ
/// outputs, with no legacy outputs and no PQ inputs.
const PQ_OUTPUTS_TX: &str = concat!(
    "0700008020a387879230e14264000000020000640000000000000005009cffffffffffffff010000",
    "8401010101010101010101010101010101010101010101010101010101010101010100000000ffff",
    "ffff0000029001000000000000000155555555555555555555555555555555555555555555555555",
    "55555555555555f40100000000000000016666666666666666666666666666666666666666666666",
    "666666666666666666b6c62d000100000401000151",
);
/// The PQ-outputs transaction's identifier, in its internal byte order.
const PQ_OUTPUTS_TXID: &str = "4feb6f42b6ce2018e3eea83103bdd1116a5e09f443074cee1f8d21292fc1449e";
/// The PQ-outputs transaction's authorizing data commitment. It has no PQ inputs and
/// the legacy-only transaction's one legacy input, so it is that transaction's
/// commitment.
const PQ_OUTPUTS_AUTH_COMMITMENT: &str = LEGACY_AUTH_COMMITMENT;
/// The digest that the signature of the PQ-outputs transaction's legacy input signs. It
/// has PQ outputs and no PQ inputs, so its S.4b is the digest of no coins.
const PQ_OUTPUTS_SIGHASHES: [&str; 1] =
    ["31d4b2d7ccefad418a698fffc2d690b254f77300a7fbe98c9d129decbca63e9c"];

/// The coinbase transaction, as written on the wire: it pays the block subsidy less the
/// lockbox deposit to one PQ output. With no input it has no lock time and no
/// transparent authorizing data.
const COINBASE_TX: &str = concat!(
    "0700008020a387879230e142c1c62d00020000a0eacdf7ffffffff01006015320800000000020000",
    "2e000000016015320800000000000177777777777777777777777777777777777777777777777777",
    "77777777777777010018c1c62d00902f5009000000000100301a1e0100000000000000",
);
/// The coinbase transaction's identifier, in its internal byte order.
const COINBASE_TXID: &str = "c59326e8091f823136ca0e2032f0813a5cd8a492da134835c1e646b175476602";
/// The coinbase transaction's authorizing data commitment.
const COINBASE_AUTH_COMMITMENT: &str =
    "a5891b683e8e0a1d1ace1b32fda78f7e99d343d5fe9f26cb8489fbe18a0e2291";
// ---- End of the copied lines. What follows was written for this repository. ----

/// One of the five transactions, with the values pinned for it.
pub(crate) struct PqVector {
    /// The name of the transaction in the source file.
    pub(crate) name: &'static str,
    /// The transaction, as written on the wire.
    pub(crate) tx: &'static str,
    /// The transaction ID, in its internal byte order.
    pub(crate) txid: &'static str,
    /// The authorizing data commitment.
    pub(crate) auth_commitment: &'static str,
    /// The lock time: [`LOCK_TIME`] with an input, and zero without one.
    pub(crate) lock_time: u32,
    /// The digest that each legacy input signs, in input order. Each legacy input spends
    /// [`LEGACY_COIN`].
    pub(crate) legacy_sighashes: &'static [&'static str],
    /// The digest that each PQ input signs, in input order. PQ input `i` spends
    /// `PQ_COINS[i]`.
    pub(crate) pq_sighashes: &'static [&'static str],
}

/// The five transactions, in the order of the source file.
pub(crate) const PQ_VECTORS: &[PqVector] = &[
    PqVector {
        name: "LEGACY",
        tx: LEGACY_TX,
        txid: LEGACY_TXID,
        auth_commitment: LEGACY_AUTH_COMMITMENT,
        lock_time: LOCK_TIME,
        legacy_sighashes: &LEGACY_SIGHASHES,
        pq_sighashes: &[],
    },
    PqVector {
        name: "MIXED",
        tx: MIXED_TX,
        txid: MIXED_TXID,
        auth_commitment: MIXED_AUTH_COMMITMENT,
        lock_time: LOCK_TIME,
        legacy_sighashes: &MIXED_LEGACY_SIGHASHES,
        pq_sighashes: &PQ_SIGHASHES,
    },
    PqVector {
        name: "PQ_ONLY",
        tx: PQ_ONLY_TX,
        txid: PQ_ONLY_TXID,
        auth_commitment: PQ_ONLY_AUTH_COMMITMENT,
        lock_time: LOCK_TIME,
        legacy_sighashes: &[],
        pq_sighashes: &PQ_ONLY_SIGHASHES,
    },
    PqVector {
        name: "PQ_OUTPUTS",
        tx: PQ_OUTPUTS_TX,
        txid: PQ_OUTPUTS_TXID,
        auth_commitment: PQ_OUTPUTS_AUTH_COMMITMENT,
        lock_time: LOCK_TIME,
        legacy_sighashes: &PQ_OUTPUTS_SIGHASHES,
        pq_sighashes: &[],
    },
    PqVector {
        name: "COINBASE",
        tx: COINBASE_TX,
        txid: COINBASE_TXID,
        auth_commitment: COINBASE_AUTH_COMMITMENT,
        lock_time: 0,
        legacy_sighashes: &[],
        pq_sighashes: &[],
    },
];

/// The four digests inside the transparent digests of the `MIXED` transaction.
pub(crate) struct MixedTransparentDigests {
    /// `transparent_effects_digest` (T.3.0).
    pub(crate) effects: &'static str,
    /// `transparent_auth_digest` (A.1.0).
    pub(crate) auth: &'static str,
    /// `pq_effects_digest` (T.3.0d).
    pub(crate) pq_effects: &'static str,
    /// `pq_auth_digest` (A.1.0c).
    pub(crate) pq_auth: &'static str,
}

/// The four digests inside the transparent digests of the `MIXED` transaction.
pub(crate) const MIXED_TRANSPARENT_DIGESTS: MixedTransparentDigests = MixedTransparentDigests {
    effects: TRANSPARENT_EFFECTS_DIGEST,
    auth: TRANSPARENT_AUTH_DIGEST,
    pq_effects: PQ_EFFECTS_DIGEST,
    pq_auth: PQ_AUTH_DIGEST,
};

/// The coin that a legacy input spends.
pub(crate) struct LegacyCoin {
    /// The value, in zatoshis.
    pub(crate) value: u64,
    /// The script that locks the coin.
    pub(crate) script_pubkey: &'static str,
}

/// The coin that every legacy input of these transactions spends: 1,000 zatoshis locked
/// by the script `51`. The source file has it in `transparent_spent`.
pub(crate) const LEGACY_COIN: LegacyCoin = LegacyCoin {
    value: 1_000,
    script_pubkey: "51",
};

/// The coin that a PQ input spends.
pub(crate) struct PqCoin {
    /// The value, in zatoshis.
    pub(crate) value: u64,
    /// The `format` byte.
    pub(crate) format: u8,
    /// The `scheme` byte.
    pub(crate) scheme: u8,
    /// The 32-byte commitment.
    pub(crate) commitment: &'static str,
}

/// The coins that the PQ inputs of `MIXED` and `PQ_ONLY` spend, in input order. The
/// source file has them in `pq_spent`.
pub(crate) const PQ_COINS: &[PqCoin] = &[
    PqCoin {
        value: 700,
        format: 0,
        scheme: 1,
        commitment: "3333333333333333333333333333333333333333333333333333333333333333",
    },
    PqCoin {
        value: 800,
        format: 0,
        scheme: 1,
        commitment: "4444444444444444444444444444444444444444444444444444444444444444",
    },
];
