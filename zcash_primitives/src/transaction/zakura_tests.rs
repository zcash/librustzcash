//! Checks version 7 parsing and digests against the transactions of another
//! implementation, `zakura-core/common`.
//!
//! `tests/data/zip_0248/README.md` says where the vectors come from.

use alloc::vec::Vec;

use transparent::{
    address::Script,
    bundle::TxOut,
    sighash::{SighashType, SignableInput as TransparentInput, TransparentSigningContext},
};
use zcash_protocol::{consensus::BranchId, value::Zatoshis};

use super::{
    Transaction, TransactionBytes,
    sighash::{PrecomputedSighashData, SignableInput, V7SignatureContext},
};

#[path = "tests/data/zip_0248/zakura/vectors.rs"]
#[allow(dead_code)]
mod vectors;

/// The number of transactions in `vectors.rs`. A shortened file must not pass.
const VECTOR_COUNT: usize = 5;

/// The number of signature digests in `vectors.rs`, over all its transactions.
const SIGNATURE_DIGEST_COUNT: usize = 23;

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

        // Every signature digest, with the coins that the transparent inputs spend.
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
            PrecomputedSighashData::new_zip244_with_context(tx.into_data(), &(), &context).unwrap();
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
