//! Checks version 7 parsing and digests against the transactions of another
//! implementation, `zakura-core/common`.
//!
//! `tests/data/zip_0248/README.md` says where the vectors come from.

use alloc::{vec, vec::Vec};

use transparent::{
    address::Script,
    bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
    sighash::{SighashType, SignableInput as TransparentInput, TransparentSigningContext},
};
use zcash_protocol::{consensus::BranchId, value::Zatoshis};

use super::{
    Transaction, TransactionBytes, V7ValidationError,
    pq::{
        PqCommitment, PqFormat, PqParts, PqScheme, PqTxOut,
        digest::{hash_pq_auth, hash_pq_auth_bytes, hash_pq_effects, hash_pq_effects_bytes},
        fixtures::{self, Fixture},
        pq_output_index,
    },
    sighash::{PrecomputedSighashData, SignableInput, V7SignatureContext},
    txid::{
        hash_v7_transparent_auth, hash_v7_transparent_auth_bytes, hash_v7_transparent_effects_bytes,
    },
    zip248::BundleType,
};

#[path = "tests/data/zip_0248/zakura/vectors.rs"]
#[allow(dead_code)]
mod vectors;

#[path = "tests/data/zip_0248/zakura/pq_vectors.rs"]
mod pq_vectors;

#[path = "tests/data/zip_0248/zakura/envelope_vectors.rs"]
mod envelope_vectors;

/// The number of transactions in `vectors.rs`. A shortened file must not pass.
const VECTOR_COUNT: usize = 5;

/// The number of signature digests in `vectors.rs`, over all its transactions.
const SIGNATURE_DIGEST_COUNT: usize = 23;

/// The number of transactions in `pq_vectors.rs`.
const PQ_VECTOR_COUNT: usize = 5;

/// The number of digests of legacy inputs in `pq_vectors.rs`: one each for `LEGACY`,
/// `MIXED` and `PQ_OUTPUTS`.
const PQ_VECTOR_LEGACY_DIGEST_COUNT: usize = 3;

/// The number of digests of post-quantum inputs in `pq_vectors.rs`: two each for `MIXED`
/// and `PQ_ONLY`.
const PQ_VECTOR_PQ_DIGEST_COUNT: usize = 4;

/// The number of transactions in `envelope_vectors.rs`.
const ENVELOPE_VECTOR_COUNT: usize = 6;

/// The scenario of the one envelope vector whose transaction ID differs from that of
/// the transaction it edits: the consensus branch ID is effecting data.
const UNKNOWN_BRANCH_SCENARIO: &str = "unknown consensus branch ID";

/// The consensus branch ID of the [`UNKNOWN_BRANCH_SCENARIO`] vector.
const UNKNOWN_BRANCH_ID: u32 = 0x7a6b_5c4d;

/// Returns the signature context that `label` names: `t <input>` for a legacy
/// transparent input, or `s <bundle type> <index>` and `s <bundle type> b` for a
/// shielded spend or action and for a binding signature.
fn signature_context<'a>(
    label: &str,
    transparent_input: impl FnOnce(usize) -> TransparentInput<'a, Zatoshis>,
) -> V7SignatureContext<'a> {
    let fields: Vec<_> = label.split(' ').collect();
    match fields[..] {
        ["t", index] => V7SignatureContext::Transparent(transparent_input(index.parse().unwrap())),
        ["s", "2", "b"] => V7SignatureContext::SaplingBinding,
        ["s", "3", "b"] => V7SignatureContext::OrchardBinding,
        ["s", "4", "b"] => V7SignatureContext::IronwoodBinding,
        ["s", "2", index] => V7SignatureContext::SaplingSpend {
            index: index.parse().unwrap(),
        },
        ["s", "3", index] => V7SignatureContext::OrchardAction {
            index: index.parse().unwrap(),
        },
        ["s", "4", index] => V7SignatureContext::IronwoodAction {
            index: index.parse().unwrap(),
        },
        _ => panic!("unknown signature label {label}"),
    }
}

/// None of these transactions has a post-quantum input or output. Each has a
/// transparent bundle, so each has the two zero counts on the wire and commits to the
/// digests of the empty post-quantum lists in its transaction ID, in its authorizing
/// data commitment when it has a transparent input, and in every signature digest.
#[test]
fn zakura_vectors_match_byte_and_typed_digests_and_all_signatures() {
    let mut signatures = 0;
    for vector in vectors::TEST_VECTORS {
        let name = vector.bundles;
        let wire = hex::decode(vector.tx).unwrap();
        let amounts: Vec<_> = vector
            .amounts
            .iter()
            .map(|amount| Zatoshis::from_u64(*amount).unwrap())
            .collect();
        let scripts: Vec<_> = vector
            .script_pubkeys
            .iter()
            .map(|script| Script(zcash_script::script::Code(hex::decode(script).unwrap())))
            .collect();
        assert_eq!(amounts.len(), scripts.len(), "{name}");

        // The byte layer.
        let bytes = TransactionBytes::read(&wire[..]).unwrap();
        let mut round_trip = Vec::new();
        bytes.write(&mut round_trip).unwrap();
        assert_eq!(round_trip, wire, "{name}");
        assert_eq!(
            hex::encode(bytes.v7_txid(&()).unwrap().as_ref()),
            vector.txid,
            "{name}"
        );
        assert_eq!(
            hex::encode(bytes.v7_auth_commitment(&()).unwrap().as_bytes()),
            vector.auth_digest,
            "{name}"
        );
        let transparent = bytes.body().as_v7().unwrap().transparent().unwrap();
        assert!(transparent.pq_inputs().is_empty(), "{name}");
        assert!(transparent.pq_outputs().is_empty(), "{name}");

        // The typed layer, through the validator and through the plain reader.
        let tx = bytes.validate_v7().unwrap();
        assert_eq!(tx.consensus_branch_id(), BranchId::Nu8, "{name}");
        assert_eq!(tx, Transaction::read(&wire[..], BranchId::Nu8).unwrap());
        assert_eq!(hex::encode(tx.txid().as_ref()), vector.txid, "{name}");
        assert_eq!(
            hex::encode(tx.auth_commitment(&()).unwrap().as_bytes()),
            vector.auth_digest,
            "{name}"
        );
        let mut typed_wire = Vec::new();
        tx.write(&mut typed_wire).unwrap();
        assert_eq!(typed_wire, wire, "{name}");

        // Every signature digest, with the coins that the transparent inputs spend and
        // no post-quantum coin.
        let inputs = tx
            .transparent_bundle()
            .map_or(&[][..], |bundle| &bundle.vin);
        assert_eq!(inputs.len(), amounts.len(), "{name}");
        let context = TransparentSigningContext::new(
            inputs
                .iter()
                .zip(&amounts)
                .zip(&scripts)
                .map(|((input, amount), script)| {
                    (input.prevout().clone(), TxOut::new(*amount, script.clone()))
                })
                .collect(),
        );
        let prepared =
            PrecomputedSighashData::new_zip244_with_pq_context(tx.into_data(), &(), &context, &[])
                .unwrap();
        for (label, expected) in vector.sighashes {
            let signer = signature_context(label, |index| {
                TransparentInput::from_parts(
                    prepared.tx().transparent_bundle().unwrap(),
                    SighashType::ALL,
                    index,
                    &scripts[index],
                    &scripts[index],
                    amounts[index],
                )
                .unwrap()
            });
            assert_eq!(
                hex::encode(prepared.signature_hash(&SignableInput::V7(signer)).as_ref()),
                *expected,
                "{name}: {label}"
            );
            signatures += 1;
        }
    }
    assert_eq!(vectors::TEST_VECTORS.len(), VECTOR_COUNT);
    assert_eq!(signatures, SIGNATURE_DIGEST_COUNT);
}

fn script(hex_bytes: &str) -> Script {
    Script(zcash_script::script::Code(hex::decode(hex_bytes).unwrap()))
}

fn zatoshis(value: u64) -> Zatoshis {
    Zatoshis::from_u64(value).unwrap()
}

/// The entries of a transaction of `pq_vectors.rs`, written out from the field values
/// that its source file gives in code.
struct Entries {
    /// The legacy inputs and outputs, or `None` if the transaction has neither.
    legacy: Option<Bundle<Authorized, Zatoshis>>,
    /// The post-quantum inputs and outputs.
    pq_parts: PqParts<Authorized>,
    /// Whether the transaction is a coinbase transaction.
    coinbase: bool,
    /// The fixture of `tests/data/zip_0248/zip_0248.rs` that is built from the same
    /// field values, if there is one.
    fixture: Option<Fixture>,
}

/// Returns the entries of the transaction called `name` in `pq_vectors.rs`.
fn entries(name: &str) -> Entries {
    /// The legacy outputs of `LEGACY` and `MIXED`: a value and the script that locks it.
    const LEGACY_OUTPUTS: &[(u64, &str)] = &[(300, "52"), (200, "53")];
    /// The PQ outputs of `MIXED` and `PQ_ONLY`: a value and the byte that fills the
    /// commitment. Every PQ output of these transactions has format 0 and scheme 1.
    const PQ_OUTPUTS: &[(u64, u8)] = &[(400, 0x11), (600, 0x22)];

    // The one legacy input spends output 0 of transaction `01…01` with the input script
    // `51`. The two post-quantum inputs are those of `fixtures::typed_pq_inputs`.
    let legacy = |outputs: &[(u64, &str)]| {
        Some(Bundle {
            vin: vec![TxIn::from_parts(
                OutPoint::new([0x01; 32], 0),
                script("51"),
                u32::MAX,
            )],
            vout: outputs
                .iter()
                .map(|(value, script_pubkey)| TxOut::new(zatoshis(*value), script(script_pubkey)))
                .collect(),
            authorization: Authorized,
        })
    };
    let pq_outputs = |outputs: &[(u64, u8)]| -> Vec<PqTxOut> {
        outputs
            .iter()
            .map(|(value, commitment_byte)| fixtures::typed_pq_output(*value, *commitment_byte))
            .collect()
    };
    match name {
        "LEGACY" => Entries {
            legacy: legacy(LEGACY_OUTPUTS),
            pq_parts: PqParts::empty(),
            coinbase: false,
            fixture: None,
        },
        "MIXED" => Entries {
            legacy: legacy(LEGACY_OUTPUTS),
            pq_parts: PqParts::from_parts(fixtures::typed_pq_inputs(), pq_outputs(PQ_OUTPUTS)),
            coinbase: false,
            fixture: Some(fixtures::mixed()),
        },
        "PQ_ONLY" => Entries {
            legacy: None,
            pq_parts: PqParts::from_parts(fixtures::typed_pq_inputs(), pq_outputs(PQ_OUTPUTS)),
            coinbase: false,
            fixture: Some(fixtures::pq_only()),
        },
        "PQ_OUTPUTS" => Entries {
            legacy: legacy(&[]),
            pq_parts: PqParts::from_parts(vec![], pq_outputs(&[(400, 0x55), (500, 0x66)])),
            coinbase: false,
            fixture: Some(fixtures::pq_outputs_only()),
        },
        "COINBASE" => Entries {
            legacy: None,
            pq_parts: PqParts::from_parts(vec![], pq_outputs(&[(137_500_000, 0x77)])),
            coinbase: true,
            fixture: Some(fixtures::coinbase()),
        },
        _ => panic!("unknown vector {name}"),
    }
}

/// These transactions fill the legacy and the post-quantum (PQ) lists of the
/// transparent bundle in five ways: legacy entries only, both kinds, PQ entries only, a
/// legacy input that funds PQ outputs, and a coinbase transaction that pays a PQ output.
/// Each is read, written and digested by both layers, and each input's signature digest
/// is computed from the coins that the inputs spend.
#[test]
fn zakura_pq_vectors_match_bytes_digests_and_signature_digests() {
    let legacy_coin = TxOut::new(
        zatoshis(pq_vectors::LEGACY_COIN.value),
        script(pq_vectors::LEGACY_COIN.script_pubkey),
    );
    let pq_coins: Vec<_> = pq_vectors::PQ_COINS
        .iter()
        .map(|coin| {
            let commitment: [u8; 32] = hex::decode(coin.commitment).unwrap().try_into().unwrap();
            PqTxOut::from_parts(
                zatoshis(coin.value),
                PqFormat::new(coin.format),
                PqScheme::new(coin.scheme),
                PqCommitment::new(commitment),
            )
        })
        .collect();

    let mut legacy_digests = 0;
    let mut pq_digests = 0;
    let mut legacy_auth_commitment = None;
    let mut pq_outputs_auth_commitment = None;
    for vector in pq_vectors::PQ_VECTORS {
        let name = vector.name;
        let wire = hex::decode(vector.tx).unwrap();
        let expected = entries(name);

        // The byte layer.
        let bytes = TransactionBytes::read(&wire[..]).unwrap();
        let mut round_trip = Vec::new();
        bytes.write(&mut round_trip).unwrap();
        assert_eq!(round_trip, wire, "{name}");
        assert_eq!(
            hex::encode(bytes.v7_txid(&()).unwrap().as_ref()),
            vector.txid,
            "{name}"
        );
        let auth_commitment = hex::encode(bytes.v7_auth_commitment(&()).unwrap().as_bytes());
        assert_eq!(auth_commitment, vector.auth_commitment, "{name}");
        assert_eq!(bytes.lock_time(), vector.lock_time, "{name}");
        let body = bytes.body().as_v7().unwrap();
        let effects = body.transparent().unwrap();
        // Without an input there is no authorizing data.
        assert_eq!(
            body.transparent_auth().is_some(),
            effects.has_inputs(),
            "{name}"
        );
        // The transaction that this repository's fixture builds from the same field
        // values is this one, so the fixture's digests, which a Python script computes,
        // are digests of these bytes.
        if let Some(fixture) = &expected.fixture {
            assert_eq!(bytes, fixture.transaction(), "{name}");
        }

        // The typed layer, through the validator and through the plain reader.
        let tx = bytes.validate_v7().unwrap();
        assert_eq!(tx.consensus_branch_id(), BranchId::Nu8, "{name}");
        assert_eq!(tx, Transaction::read(&wire[..], BranchId::Nu8).unwrap());
        assert_eq!(hex::encode(tx.txid().as_ref()), vector.txid, "{name}");
        assert_eq!(
            hex::encode(tx.auth_commitment(&()).unwrap().as_bytes()),
            vector.auth_commitment,
            "{name}"
        );
        let mut typed_wire = Vec::new();
        tx.write(&mut typed_wire).unwrap();
        assert_eq!(typed_wire, wire, "{name}");

        // Each entry is where the source file's code puts it, field by field.
        assert_eq!(tx.transparent_bundle(), expected.legacy.as_ref(), "{name}");
        assert_eq!(tx.pq_parts(), &expected.pq_parts, "{name}");
        assert_eq!(tx.lock_time(), vector.lock_time, "{name}");
        assert_eq!(tx.coinbase_bundle().is_some(), expected.coinbase, "{name}");

        // PQ output `j` is output `tx_out_count + j` of the transaction.
        let legacy_outputs = expected
            .legacy
            .as_ref()
            .map_or(0, |bundle| bundle.vout.len());
        let pq_output_indices: Vec<_> = (0..expected.pq_parts.outputs().len())
            .map(|j| pq_output_index(legacy_outputs, j))
            .collect();

        match name {
            "LEGACY" => legacy_auth_commitment = Some(auth_commitment),
            "PQ_OUTPUTS" => pq_outputs_auth_commitment = Some(auth_commitment),
            "MIXED" => {
                assert_eq!(pq_output_indices, [Some(2), Some(3)]);

                // The digests inside the transparent digests, from the bytes and from
                // the typed data.
                let digests = &pq_vectors::MIXED_TRANSPARENT_DIGESTS;
                let auth = body.transparent_auth().unwrap();
                assert_eq!(
                    hex::encode(hash_v7_transparent_effects_bytes(effects).as_bytes()),
                    digests.effects
                );
                assert_eq!(
                    hex::encode(hash_v7_transparent_auth_bytes(auth).as_bytes()),
                    digests.auth
                );
                assert_eq!(
                    hex::encode(
                        hash_v7_transparent_auth(tx.transparent_bundle(), tx.pq_parts()).as_bytes()
                    ),
                    digests.auth
                );
                assert_eq!(
                    hex::encode(
                        hash_pq_effects_bytes(effects.pq_inputs(), effects.pq_outputs()).as_bytes()
                    ),
                    digests.pq_effects
                );
                assert_eq!(
                    hex::encode(hash_pq_effects(tx.pq_parts()).as_bytes()),
                    digests.pq_effects
                );
                assert_eq!(
                    hex::encode(hash_pq_auth_bytes(auth.pq_inputs()).as_bytes()),
                    digests.pq_auth
                );
                assert_eq!(
                    hex::encode(hash_pq_auth(tx.pq_parts()).as_bytes()),
                    digests.pq_auth
                );
            }
            _ => {}
        }

        // The digest that each input signs. Every one commits to the coins of the PQ
        // inputs, also the digest of a legacy input.
        let legacy_inputs = tx
            .transparent_bundle()
            .map_or(&[][..], |bundle| &bundle.vin);
        assert_eq!(legacy_inputs.len(), vector.legacy_sighashes.len(), "{name}");
        assert_eq!(
            tx.pq_parts().inputs().len(),
            vector.pq_sighashes.len(),
            "{name}"
        );
        let context = TransparentSigningContext::new(
            legacy_inputs
                .iter()
                .map(|input| (input.prevout().clone(), legacy_coin.clone()))
                .collect(),
        );
        let prepared = PrecomputedSighashData::new_zip244_with_pq_context(
            tx.into_data(),
            &(),
            &context,
            &pq_coins[..vector.pq_sighashes.len()],
        )
        .unwrap();
        for (index, expected) in vector.legacy_sighashes.iter().enumerate() {
            let input = TransparentInput::from_parts(
                prepared.tx().transparent_bundle().unwrap(),
                SighashType::ALL,
                index,
                legacy_coin.script_pubkey(),
                legacy_coin.script_pubkey(),
                legacy_coin.value(),
            )
            .unwrap();
            let signer = SignableInput::V7(V7SignatureContext::Transparent(input));
            assert_eq!(
                hex::encode(prepared.signature_hash(&signer).as_ref()),
                *expected,
                "{name}: legacy input {index}"
            );
            legacy_digests += 1;
        }
        for (index, expected) in vector.pq_sighashes.iter().enumerate() {
            let signer = SignableInput::V7(V7SignatureContext::PqInput { index });
            assert_eq!(
                hex::encode(prepared.signature_hash(&signer).as_ref()),
                *expected,
                "{name}: PQ input {index}"
            );
            pq_digests += 1;
        }
    }

    // `PQ_OUTPUTS` has the legacy input of `LEGACY` and no PQ input, so the two have
    // the same authorizing data.
    assert!(legacy_auth_commitment.is_some());
    assert_eq!(pq_outputs_auth_commitment, legacy_auth_commitment);

    assert_eq!(pq_vectors::PQ_VECTORS.len(), PQ_VECTOR_COUNT);
    assert_eq!(legacy_digests, PQ_VECTOR_LEGACY_DIGEST_COUNT);
    assert_eq!(pq_digests, PQ_VECTOR_PQ_DIGEST_COUNT);
}

/// Whether `error` is the refusal that `validate_v7` gives the envelope vector that
/// `scenario` describes.
fn is_expected_refusal(scenario: &str, error: &V7ValidationError) -> bool {
    match scenario {
        "Sapling effects without authorizing data" => matches!(
            error,
            V7ValidationError::MissingShieldedAuth { bundle_type }
                if *bundle_type == BundleType::SAPLING.to_u64()
        ),
        // The check of the transparent bundle comes before that of the Ironwood bundle.
        // The transaction that this vector edits has three legacy inputs.
        "transparent inputs and Ironwood without authorizing data" => matches!(
            error,
            V7ValidationError::MissingTransparentAuth { tx_in_count: 3 }
        ),
        // The byte layer keeps a `sighashInfo` as it is written. Typed data has variant
        // 0 only, so the conversion refuses any other.
        "transparent input with sighash variant 1"
        | "Ironwood action with sighash variant 2"
        | "Sapling binding signature with associated data" => matches!(
            error,
            V7ValidationError::InvalidBundle { message } if message.contains("sighash variant")
        ),
        UNKNOWN_BRANCH_SCENARIO => matches!(
            error,
            V7ValidationError::UnrecognizedBranchId {
                branch_id: UNKNOWN_BRANCH_ID
            }
        ),
        _ => false,
    }
}

/// Each of these transactions edits one of the transactions of `vectors.rs` so that it
/// is not a valid transaction, but still has a transaction ID and an authorizing data
/// commitment: the byte layer reads it, writes it back and digests it, and the
/// validator and the typed reader refuse it.
#[test]
fn zakura_envelope_vectors_match_byte_layer_digests_and_are_refused() {
    for vector in envelope_vectors::ENVELOPE_VECTORS {
        let scenario = vector.scenario;
        let wire = hex::decode(vector.tx).unwrap();

        let bytes = TransactionBytes::read(&wire[..]).unwrap();
        let mut round_trip = Vec::new();
        bytes.write(&mut round_trip).unwrap();
        assert_eq!(round_trip, wire, "{scenario}");
        assert_eq!(
            hex::encode(bytes.v7_txid(&()).unwrap().as_ref()),
            vector.txid,
            "{scenario}"
        );
        assert_eq!(
            hex::encode(bytes.v7_auth_commitment(&()).unwrap().as_bytes()),
            vector.auth_digest,
            "{scenario}"
        );

        let error = bytes.validate_v7().unwrap_err();
        assert!(
            is_expected_refusal(scenario, &error),
            "{scenario}: {error:?}"
        );
        assert!(
            Transaction::read(&wire[..], BranchId::Nu8).is_err(),
            "{scenario}"
        );

        // Only the edit of the consensus branch ID changes effecting data.
        let base = &vectors::TEST_VECTORS[vector.base];
        assert_eq!(
            vector.txid == base.txid,
            scenario != UNKNOWN_BRANCH_SCENARIO,
            "{scenario}"
        );
    }
    assert_eq!(
        envelope_vectors::ENVELOPE_VECTORS.len(),
        ENVELOPE_VECTOR_COUNT
    );
}
