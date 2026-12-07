//! Fixed regression vectors for the legacy (pre-version 7) transaction formats.
//!
//! These pin the wire encoding, transaction identifier and signature digest of each
//! supported legacy version so that changes to the byte layer or signature hashing are
//! visible even when the current-wallet tests only exercise later formats.
//!
//! The version 1 and 2 signature hash is the Bitcoin-style digest that this crate does
//! not expose; their wire encoding and identifier are pinned here instead.
//! The upstream structural corpus also covers non-empty bundles and raw fields
//! that need not satisfy consensus.

use alloc::{vec, vec::Vec};

use crate::transaction::components::transparent::Bundle as TransparentBundle;
use ::transparent::{
    address::Script,
    bundle::{Authorized as TransparentAuthorized, TxIn, TxOut},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::Zatoshis,
};

use super::with_test_transparent_auth;
use crate::transaction::{
    Authorized, Transaction, TransactionData, TxVersion,
    bytes::{
        LegacyTransparentBundleBytes, SproutJoinSplitBytes, SproutProofBytes, TransactionBytes,
    },
    components::{
        GROTH_PROOF_SIZE,
        sprout::{self, JsDescription},
    },
    sighash::{PrecomputedSighashData, SignableInput},
};

#[cfg(feature = "circuits")]
use {
    crate::transaction::builder::{BuildConfig, Builder, BundlePadding},
    ::sapling::{Node, note::Rseed, value::NoteValue, zip32::ExtendedSpendingKey},
    ::transparent::{address::TransparentAddress, builder::TransparentSigningSet},
    core::convert::Infallible,
    ff::Field,
    incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness},
    rand::rngs::SysRng,
    rand_core::UnwrapErr,
    zcash_protocol::consensus::{NetworkUpgrade, Parameters, TEST_NETWORK},
};

#[allow(non_snake_case)] // Generated field names match the wire specification.
#[path = "data/legacy/transaction_legacy.rs"]
mod transaction_legacy;

#[allow(non_snake_case, dead_code)] // The generated v5 txid is not used by the byte-layer test.
#[path = "data/legacy/transaction_v5.rs"]
mod transaction_v5;

/// The high bit of a transaction version header indicates an Overwintered format.
const OVERWINTERED_FLAG: u32 = 1 << 31;

fn read_and_check_wire(tx: &[u8], index: usize) -> TransactionBytes {
    let mut reader = tx;
    let parsed = TransactionBytes::read(&mut reader)
        .unwrap_or_else(|err| panic!("vector {index}: byte-layer read failed: {err}"));
    assert!(
        reader.is_empty(),
        "vector {index}: unread transaction bytes"
    );

    let mut encoded = Vec::new();
    parsed.write(&mut encoded).unwrap();
    assert!(encoded == tx, "vector {index}: byte-layer encoding changed");
    parsed
}

fn check_transparent(
    bundle: &LegacyTransparentBundleBytes,
    inputs: usize,
    outputs: usize,
    index: usize,
) {
    assert_eq!(bundle.inputs().len(), inputs, "vector {index}");
    assert_eq!(bundle.outputs().len(), outputs, "vector {index}");
    // The vectors use in-range transparent amounts, even when their headers or
    // shielded fields cannot be interpreted as a typed transaction.
    let typed = bundle
        .to_authorized()
        .unwrap_or_else(|err| panic!("vector {index}: transparent conversion failed: {err}"));
    let round_trip = typed
        .as_ref()
        .map_or_else(LegacyTransparentBundleBytes::default, |bundle| {
            LegacyTransparentBundleBytes::try_from(bundle).unwrap()
        });
    assert_eq!(&round_trip, bundle, "vector {index}");
}

#[test]
fn upstream_legacy_transaction_structure() {
    for (i, vector) in transaction_legacy::TEST_VECTORS.iter().enumerate() {
        let bytes = read_and_check_wire(vector.tx, i);
        let version = bytes.version();
        let has_overwinter = version.has_overwinter();
        assert_eq!(has_overwinter, vector.fOverwintered, "vector {i}");
        assert_eq!(
            version.header(),
            vector.version | (u32::from(vector.fOverwintered) * OVERWINTERED_FLAG),
            "vector {i}",
        );
        assert_eq!(
            has_overwinter.then(|| version.version_group_id()),
            vector.nVersionGroupId,
            "vector {i}",
        );
        assert_eq!(bytes.raw_consensus_branch_id(), None, "vector {i}");
        assert_eq!(bytes.lock_time(), vector.lock_time, "vector {i}");
        assert_eq!(
            u32::from(bytes.expiry_height()),
            vector.nExpiryHeight.unwrap_or_default(),
            "vector {i}",
        );

        let body = bytes.body().as_legacy().unwrap();
        check_transparent(
            body.transparent(),
            vector.tx_in_count,
            vector.tx_out_count,
            i,
        );

        let sapling = body.sapling();
        assert_eq!(
            sapling.map(|b| b.value_balance()),
            vector.valueBalanceSapling,
            "vector {i}",
        );
        assert_eq!(
            sapling.map(|b| b.spends().len()),
            vector.nSpendsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map(|b| b.outputs().len()),
            vector.nOutputsSapling,
            "vector {i}"
        );
        assert_eq!(
            body.sapling_binding_sig(),
            vector.bindingSigSapling.as_ref(),
            "vector {i}"
        );

        let sprout = body.sprout();
        assert_eq!(
            version
                .has_sprout()
                .then(|| sprout.map_or(0, |b| b.joinsplits().len())),
            vector.nJoinSplit,
            "vector {i}",
        );
        assert_eq!(
            sprout.map(|b| b.joinsplit_pubkey()),
            vector.joinSplitPubKey.as_ref(),
            "vector {i}"
        );
        assert_eq!(
            sprout.map(|b| b.joinsplit_sig()),
            vector.joinSplitSig.as_ref(),
            "vector {i}"
        );
        if let Some(bundle) = sprout {
            for joinsplit in bundle.joinsplits() {
                assert_eq!(
                    matches!(joinsplit.proof(), SproutProofBytes::Groth(_)),
                    version == TxVersion::V4,
                    "vector {i}",
                );
            }
        }

        // The corpus encodes the points and scalars needed for typed parsing;
        // parsing does not verify the synthetic proofs or signatures.
        let branch = match version {
            TxVersion::Sprout(_) => BranchId::Sprout,
            TxVersion::V3 => BranchId::Overwinter,
            TxVersion::V4 => BranchId::Sapling,
            _ => unreachable!(),
        };
        let mut reader = vector.tx;
        let typed = Transaction::read(&mut reader, branch)
            .unwrap_or_else(|err| panic!("vector {i}: typed read failed: {err}"));
        assert!(reader.is_empty(), "vector {i}: unread transaction bytes");
        assert_eq!(typed.txid().as_ref(), &vector.txid, "vector {i}");
        assert!(
            wire(&typed) == vector.tx,
            "vector {i}: typed encoding changed"
        );
    }
}

#[test]
fn upstream_v5_transaction_structure() {
    for (i, vector) in transaction_v5::TEST_VECTORS.iter().enumerate() {
        let bytes = read_and_check_wire(vector.tx, i);
        assert_eq!(bytes.version(), TxVersion::V5, "vector {i}");
        assert_eq!(
            bytes.version().header(),
            vector.version | OVERWINTERED_FLAG,
            "vector {i}"
        );
        assert_eq!(
            bytes.version().version_group_id(),
            vector.nVersionGroupId,
            "vector {i}"
        );
        // The corpus uses random branch IDs, so check the raw field without
        // requiring a recognized BranchId or converting the full transaction.
        assert_eq!(
            bytes.raw_consensus_branch_id(),
            Some(vector.nConsensusBranchId),
            "vector {i}"
        );
        assert_eq!(bytes.lock_time(), vector.lock_time, "vector {i}");
        assert_eq!(
            u32::from(bytes.expiry_height()),
            vector.nExpiryHeight,
            "vector {i}"
        );

        let body = bytes.body().as_v5().unwrap();
        check_transparent(
            body.transparent(),
            vector.tx_in_count,
            vector.tx_out_count,
            i,
        );

        let sapling = body.sapling();
        assert_eq!(
            sapling.is_some(),
            vector.nSpendsSapling + vector.nOutputsSapling > 0,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.spends().len()),
            vector.nSpendsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.spend_proofs().len()),
            vector.nSpendsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.spend_auth_sigs().len()),
            vector.nSpendsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.outputs().len()),
            vector.nOutputsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.output_proofs().len()),
            vector.nOutputsSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.map_or(0, |b| b.value_balance()),
            vector.valueBalanceSapling,
            "vector {i}"
        );
        assert_eq!(
            sapling.and_then(|b| b.anchor()),
            vector.anchorSapling.as_ref(),
            "vector {i}"
        );
        assert_eq!(
            sapling.and_then(|b| b.binding_sig()),
            vector.bindingSigSapling.as_ref(),
            "vector {i}"
        );

        let orchard = body.orchard();
        assert_eq!(orchard.is_some(), vector.nActionsOrchard > 0, "vector {i}");
        assert_eq!(
            orchard.map_or(0, |b| b.actions().len()),
            vector.nActionsOrchard,
            "vector {i}"
        );
        assert_eq!(
            orchard.map_or(0, |b| b.spend_auth_sigs().len()),
            vector.nActionsOrchard,
            "vector {i}"
        );
        assert_eq!(
            orchard.map(|b| b.flags()),
            vector.flagsOrchard,
            "vector {i}"
        );
        assert_eq!(
            orchard.map_or(0, |b| b.value_balance()),
            vector.valueBalanceOrchard,
            "vector {i}"
        );
        assert_eq!(
            orchard.map(|b| b.anchor()),
            vector.anchorOrchard.as_ref(),
            "vector {i}"
        );
        assert_eq!(
            orchard.map(|b| b.proof()),
            vector.proofsOrchard,
            "vector {i}"
        );
        assert_eq!(
            orchard.map(|b| b.binding_sig()),
            vector.bindingSigOrchard.as_ref(),
            "vector {i}"
        );
    }
}

/// The transparent bundle shared by every version vector.
fn transparent_bundle() -> TransparentBundle<TransparentAuthorized, Zatoshis> {
    TransparentBundle::from_legacy_parts(
        vec![TxIn::from_parts(
            ::transparent::bundle::OutPoint::fake(),
            Script::default(),
            0xffff_ffff,
        )],
        vec![TxOut::new(
            Zatoshis::const_from_u64(10_000),
            Script::default(),
        )],
        TransparentAuthorized,
    )
}

fn transaction(version: TxVersion, branch_id: BranchId) -> Transaction {
    TransactionData::<Authorized>::from_parts(
        version,
        branch_id,
        0xf0e0_d0c0,
        BlockHeight::from(0x1234_5678u32),
        Some(transparent_bundle()),
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap()
}

fn wire(tx: &Transaction) -> Vec<u8> {
    let mut bytes = Vec::new();
    tx.write(&mut bytes).unwrap();
    bytes
}

/// A version vector: the version and branch to build, then the expected wire encoding,
/// transaction identifier and (where the API supports it) SIGHASH_ALL signature digest.
///
/// The encodings were reproduced with the Python reference implementation in
/// `zcash-test-vectors` (ZIP 143, ZIP 243 and ZIP 244), using a v6 header and the empty
/// Ironwood bundle digest for v6. Identifiers of versions 1 to 4 were checked as the
/// double-SHA-256 of the pinned encoding.
struct Vector {
    version: TxVersion,
    branch_id: BranchId,
    wire: &'static str,
    txid: &'static str,
    sighash: Option<&'static str>,
}

fn vectors() -> [Vector; 6] {
    [
        Vector {
            version: TxVersion::Sprout(1),
            branch_id: BranchId::Sprout,
            wire: "010000000101010101010101010101010101010101010101010101010101010101010101010100000000ffffffff01102700000000000000c0d0e0f0",
            txid: "434532370b5c0b0a9741d912f130d5324672928a38c2239112b177678f336733",
            sighash: None,
        },
        Vector {
            version: TxVersion::Sprout(2),
            branch_id: BranchId::Sprout,
            wire: "020000000101010101010101010101010101010101010101010101010101010101010101010100000000ffffffff01102700000000000000c0d0e0f000",
            txid: "7cde9763158ce6e1f9830e094c44c9dfa17c09dac7f5824754a781fedf19484f",
            sighash: None,
        },
        Vector {
            version: TxVersion::V3,
            branch_id: BranchId::Overwinter,
            wire: "030000807082c4030101010101010101010101010101010101010101010101010101010101010101010100000000ffffffff01102700000000000000c0d0e0f07856341200",
            txid: "8ca472f0546a68a605d10e8cf36af63c7c6fb51f458ecec6bf69650d0a1319f8",
            sighash: Some("1365237e487265d1ba8f3957635d615b8d70d89e804c150cfb8968b9657b4029"),
        },
        Vector {
            version: TxVersion::V4,
            branch_id: BranchId::Sapling,
            wire: "0400008085202f890101010101010101010101010101010101010101010101010101010101010101010100000000ffffffff01102700000000000000c0d0e0f0785634120000000000000000000000",
            txid: "d5c0fc04c2625e93a2323d77556c96338ada2953b99cc4fbda1731d4a1793ea6",
            sighash: Some("d0597a22c90ce9d25d63d12770529fe0513ead01a97fee0a2822868a5415f11a"),
        },
        Vector {
            version: TxVersion::V5,
            branch_id: BranchId::Nu5,
            wire: "050000800a27a726b4d0d6c2c0d0e0f0785634120101010101010101010101010101010101010101010101010101010101010101010100000000ffffffff01102700000000000000000000",
            txid: "70126326c3a88fab3096dba64349e3880566791daaad7f68a8af74b640b35986",
            sighash: Some("343fe63bd09ffc6c9ae9a8734882e8d3841122722b5cd3bcebb793c460720b24"),
        },
        Vector {
            version: TxVersion::V6,
            branch_id: BranchId::Nu6_3,
            wire: "0600008098b684d85b16a537c0d0e0f0785634120101010101010101010101010101010101010101010101010101010101010101010100000000ffffffff0110270000000000000000000000",
            txid: "dbcacc9ad9513a45c3756cf287300f022b978f075fdc334c377e6969579bba78",
            sighash: Some("2eb6f80ca4766712238aabd968ddb7ff986ab0a4bbb03aea42d778aae4e3d5d1"),
        },
    ]
}

#[test]
fn legacy_versions_keep_their_wire_txid_and_sighash() {
    for vector in vectors() {
        let tx = transaction(vector.version, vector.branch_id);
        let encoded = wire(&tx);

        assert_eq!(hex::encode(&encoded), vector.wire);
        assert_eq!(hex::encode(tx.txid().as_ref()), vector.txid);

        let parsed = Transaction::read(&encoded[..], vector.branch_id).unwrap();
        assert_eq!(parsed.version(), vector.version);
        assert_eq!(parsed.txid(), tx.txid());
        assert_eq!(wire(&parsed), encoded);

        if let Some(expected) = vector.sighash {
            let data = with_test_transparent_auth(
                tx.into_data(),
                vec![Zatoshis::const_from_u64(20_000)],
                vec![Script::default()],
            );
            let precomputed = PrecomputedSighashData::new(data, &()).unwrap();
            assert_eq!(
                hex::encode(
                    precomputed
                        .signature_hash(&SignableInput::Shielded)
                        .unwrap()
                        .as_ref()
                ),
                expected
            );
        }
    }
}

/// A V4 transaction carrying one synthetic JoinSplit.
fn sprout_bundle() -> sprout::Bundle {
    let joinsplit = JsDescription::from_bytes(SproutJoinSplitBytes::from_parts(
        0,
        0,
        [3; 32],
        [[4; 32]; 2],
        [[5; 32]; 2],
        [6; 32],
        [7; 32],
        [[8; 32]; 2],
        SproutProofBytes::Groth([0; GROTH_PROOF_SIZE]),
        [[9; SproutJoinSplitBytes::CIPHERTEXT_SIZE]; 2],
    ))
    .unwrap();

    sprout::Bundle {
        joinsplits: vec![joinsplit],
        joinsplit_pubkey: [10; 32],
        joinsplit_sig: [11; 64],
    }
}

#[test]
fn v4_sprout_bundle_round_trips_through_typed_data() {
    let tx = TransactionData::<Authorized>::from_parts(
        TxVersion::V4,
        BranchId::Sapling,
        0,
        BlockHeight::from(0u32),
        None,
        Some(sprout_bundle()),
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();

    let encoded = wire(&tx);
    let parsed = Transaction::read(&encoded[..], BranchId::Sapling).unwrap();
    assert_eq!(parsed.version(), TxVersion::V4);
    assert_eq!(parsed.sprout_bundle().unwrap().joinsplits.len(), 1);
    assert_eq!(parsed.txid(), tx.txid());
    assert_eq!(wire(&parsed), encoded);
}

/// The builder signs V4 shielded inputs over the one digest shared by every shielded
/// input, and does not construct a Sprout bundle even though `TransactionData` retains one.
#[test]
#[cfg(feature = "circuits")]
fn builder_signs_v4_with_the_shared_shielded_sighash() {
    let extsk = ExtendedSpendingKey::master(&[]).unwrap();
    let dfvk = extsk.to_diversifiable_full_viewing_key();
    let to = dfvk.default_address().1;

    let mut rng = UnwrapErr(SysRng);
    let note = to.create_note(
        NoteValue::from_raw(50_000),
        Rseed::BeforeZip212(jubjub::Fr::random(&mut rng)),
    );
    let mut tree = CommitmentTree::<Node, 32>::empty();
    tree.append(Node::from_cmu(&note.cmu())).unwrap();
    let witness = IncrementalWitness::from_tree(tree).unwrap();

    let target_height = TEST_NETWORK
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();
    let build_config = BuildConfig::Standard {
        sapling_anchor: Some(witness.root().into()),
        orchard_anchor: None,
        ironwood_anchor: None,
        orchard_padding: BundlePadding::DEFAULT,
        ironwood_padding: BundlePadding::DEFAULT,
    };
    let mut builder = Builder::new(TEST_NETWORK, target_height, build_config);
    builder
        .propose_version::<Infallible>(TxVersion::V4)
        .unwrap();
    builder
        .add_sapling_spend::<Infallible>(dfvk.fvk().clone(), note, witness.path().unwrap())
        .unwrap();
    builder
        .add_transparent_output(
            &TransparentAddress::PublicKeyHash([0; 20]),
            Zatoshis::const_from_u64(35_000),
        )
        .unwrap();

    let result = builder
        .mock_build(
            &TransparentSigningSet::new(),
            &[extsk],
            &[],
            UnwrapErr(SysRng),
        )
        .unwrap();
    let tx = result.transaction();
    assert_eq!(tx.version(), TxVersion::V4);
    assert!(tx.sapling_bundle().is_some());
    assert!(tx.sprout_bundle().is_none());

    let encoded = wire(tx);
    let parsed = Transaction::read(&encoded[..], BranchId::Sapling).unwrap();
    assert_eq!(parsed.txid(), tx.txid());
    assert_eq!(wire(&parsed), encoded);

    let sighash_data = PrecomputedSighashData::new(
        with_test_transparent_auth(tx.clone().into_data(), vec![], vec![]),
        &(),
    )
    .unwrap();
    let sighash = *sighash_data
        .signature_hash(&SignableInput::Shielded)
        .unwrap()
        .as_ref();
    for spend in tx.sapling_bundle().unwrap().shielded_spends() {
        spend.rk().verify(&sighash, spend.spend_auth_sig()).unwrap();
    }
}
