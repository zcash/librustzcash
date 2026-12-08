//! Cross-checks against the pinned Zakura corpus and its explicit draft adaptation.

use alloc::vec::Vec;

use transparent::{
    address::Script,
    bundle::TxOut,
    sighash::{SighashType, SignableInput as TransparentInput, TransparentSigningContext},
};
use zcash_protocol::{consensus::BranchId, value::Zatoshis};

use super::{
    TransactionBytes,
    sighash::{PrecomputedSighashData, SignableInput, V7SignatureContext},
};

#[path = "tests/data/zip_0248/zip_0248_zakura.rs"]
mod corpus;

#[test]
fn zakura_vectors_match_byte_and_typed_digests_and_all_signatures() {
    let mut count = 0;
    let mut signatures = 0;
    for vector in corpus::TEST_VECTORS {
        let wire = vector.tx;
        let txid = hex::encode(vector.txid);
        let auth = hex::encode(vector.auth_digest);
        let amounts: Vec<_> = vector
            .amounts
            .iter()
            .map(|a| Zatoshis::from_nonnegative_i64(*a).unwrap())
            .collect();
        let scripts: Vec<_> = vector
            .script_pubkeys
            .iter()
            .map(|s| Script(zcash_script::script::Code(s.to_vec())))
            .collect();
        assert_eq!(amounts.len(), scripts.len());
        let bytes = TransactionBytes::read(wire).unwrap();
        let mut round_trip = vec![];
        bytes.write(&mut round_trip).unwrap();
        assert_eq!(round_trip, wire);
        assert_eq!(hex::encode(bytes.v7_txid(&()).unwrap().as_ref()), txid);
        assert_eq!(
            hex::encode(bytes.v7_auth_commitment(&()).unwrap().as_bytes()),
            auth
        );
        let tx = bytes.validate_v7().unwrap();
        assert_eq!(tx.consensus_branch_id(), BranchId::Nu8);
        assert_eq!(hex::encode(tx.txid().as_ref()), txid);
        assert_eq!(
            hex::encode(tx.auth_commitment(&()).unwrap().as_bytes()),
            auth
        );
        let mut typed_wire = vec![];
        tx.write(&mut typed_wire).unwrap();
        assert_eq!(typed_wire, wire);
        let inputs = tx.transparent_bundle().map_or(&[][..], |b| &b.vin);
        assert_eq!(inputs.len(), amounts.len());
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
        let labels: Vec<_> = vector
            .signature_labels
            .split(';')
            .filter(|label| !label.is_empty())
            .collect();
        assert_eq!(labels.len(), vector.signature_digests.len());
        for (label, expected) in labels.into_iter().zip(vector.signature_digests) {
            let fields: Vec<_> = label.split(' ').collect();
            let signer = if fields[0] == "t" {
                let index: usize = fields[1].parse().unwrap();
                V7SignatureContext::Transparent(
                    TransparentInput::from_parts(
                        prepared.tx().transparent_bundle().unwrap(),
                        SighashType::ALL,
                        index,
                        &scripts[index],
                        &scripts[index],
                        amounts[index],
                    )
                    .unwrap(),
                )
            } else {
                match (fields[1], fields[2]) {
                    ("2", "b") => V7SignatureContext::SaplingBinding,
                    ("3", "b") => V7SignatureContext::OrchardBinding,
                    ("4", "b") => V7SignatureContext::IronwoodBinding,
                    ("2", i) => V7SignatureContext::SaplingSpend {
                        index: i.parse().unwrap(),
                    },
                    ("3", i) => V7SignatureContext::OrchardAction {
                        index: i.parse().unwrap(),
                    },
                    ("4", i) => V7SignatureContext::IronwoodAction {
                        index: i.parse().unwrap(),
                    },
                    _ => panic!("unknown signature label"),
                }
            };
            assert_eq!(
                hex::encode(
                    prepared
                        .signature_hash(&SignableInput::V7(signer))
                        .unwrap()
                        .as_ref()
                ),
                hex::encode(expected)
            );
            signatures += 1;
        }
        count += 1;
    }
    assert_eq!(count, 5);
    assert_eq!(signatures, 24);
}
