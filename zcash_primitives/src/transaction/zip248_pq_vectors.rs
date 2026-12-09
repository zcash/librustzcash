//! Transaction-layer interoperability with the pinned Zakura PQ corpus.

use alloc::{format, vec::Vec};

use transparent::{
    address::Script,
    bundle::TxOut,
    sighash::{SighashType, SignableInput as TransparentInput, TransparentSigningContext},
};
use zcash_protocol::{
    consensus::{BranchId, NetworkType},
    value::Zatoshis,
};
use zcash_script::script;

use super::{
    Transaction, TransactionBytes,
    bytes::PqOutputBytes,
    sighash::{PrecomputedSighashData, SignableInput, V7SignatureContext},
};

#[path = "tests/data/zip_0248/zakura_pq/zip_0248_pq.rs"]
mod corpus;

/// Legacy input/output counts followed by PQ input/output counts, in corpus order.
const COUNTS: [(&str, [usize; 4]); 5] = [
    ("LEGACY", [1, 2, 0, 0]),
    ("MIXED", [1, 2, 2, 2]),
    ("PQ_ONLY", [0, 0, 2, 2]),
    ("PQ_OUTPUTS", [1, 0, 0, 2]),
    ("COINBASE", [0, 0, 0, 1]),
];

#[test]
fn zakura_pq_vectors_match_wire_and_digests() {
    assert_eq!(corpus::TEST_VECTORS.len(), COUNTS.len());
    for (vector, (name, counts)) in corpus::TEST_VECTORS.iter().zip(COUNTS) {
        assert_eq!(vector.name, name);

        let raw = TransactionBytes::read(vector.tx).unwrap();
        let mut wire = Vec::new();
        raw.write(&mut wire).unwrap();
        assert_eq!(wire, vector.tx, "{name}: byte round trip");
        assert_eq!(raw.v7_txid(&()).unwrap().as_ref(), &vector.txid, "{name}");
        assert_eq!(
            raw.v7_auth_commitment(&()).unwrap().as_bytes(),
            vector.auth_digest,
            "{name}"
        );
        let body = raw.body().as_v7().unwrap();
        let effects = body.transparent().unwrap();
        assert_eq!(
            [
                effects.inputs().len(),
                effects.outputs().len(),
                effects.pq_inputs().len(),
                effects.pq_outputs().len(),
            ],
            counts,
            "{name}: byte counts"
        );

        let decoded = Transaction::read(vector.tx, BranchId::Nu8).unwrap();
        let validated = raw
            .validate_v7()
            .unwrap_or_else(|err| panic!("{name}: {err:?}"));
        for (path, tx) in [("typed read", decoded), ("byte validation", validated)] {
            assert_eq!(tx.txid().as_ref(), &vector.txid, "{name}: {path}");
            assert_eq!(
                tx.auth_commitment(&()).unwrap().as_bytes(),
                vector.auth_digest,
                "{name}: {path}"
            );
            let bundle = tx.transparent_bundle().unwrap();
            assert_eq!(
                [
                    bundle.vin().len(),
                    bundle.vout().len(),
                    bundle.pq_inputs().len(),
                    bundle.pq_outputs().len(),
                ],
                counts,
                "{name}: {path} counts"
            );
            wire.clear();
            tx.write(&mut wire).unwrap();
            assert_eq!(wire, vector.tx, "{name}: {path} round trip");
            check_signatures(vector, tx);
        }
    }
}

fn check_signatures(vector: &corpus::TestVector, tx: Transaction) {
    let name = vector.name;
    let bundle = tx.transparent_bundle().unwrap();
    let legacy_count = bundle.vin().len();
    let pq_count = bundle.pq_inputs().len();
    assert_eq!(vector.amounts.len(), legacy_count, "{name}");
    assert_eq!(vector.script_pubkeys.len(), legacy_count, "{name}");
    assert_eq!(vector.pq_spent_outputs.len(), pq_count, "{name}");
    assert_eq!(
        vector.signature_digests.len(),
        legacy_count + pq_count,
        "{name}"
    );
    let mut labels = vector.signature_labels.split_terminator(';');

    let legacy: Vec<_> = bundle
        .vin()
        .iter()
        .zip(vector.amounts.iter().zip(vector.script_pubkeys))
        .map(|(input, (&amount, script_bytes))| {
            (
                input.prevout().clone(),
                TxOut::new(
                    Zatoshis::from_nonnegative_i64(amount).unwrap(),
                    Script(script::Code(script_bytes.to_vec())),
                ),
            )
        })
        .collect();
    let pq = bundle
        .pq_inputs()
        .iter()
        .zip(vector.pq_spent_outputs)
        .map(|(input, coin)| {
            (
                input.prevout().clone(),
                PqOutputBytes::read(&coin[..]).unwrap().try_into().unwrap(),
            )
        })
        .collect();
    let context = TransparentSigningContext::new(legacy.clone(), pq);
    let prepared = PrecomputedSighashData::new_zip244_with_context(tx.into_data(), &(), &context)
        .unwrap_or_else(|err| panic!("{name}: {err:?}"));
    let bundle = prepared.tx().transparent_bundle().unwrap();

    for (index, (_, coin)) in legacy.iter().enumerate() {
        let label = format!("t {index}");
        assert_eq!(labels.next(), Some(label.as_str()), "{name}");
        let input = TransparentInput::from_inputs(
            bundle.vin(),
            SighashType::ALL,
            index,
            coin.script_pubkey(),
            coin.script_pubkey(),
            coin.value(),
        )
        .unwrap();
        let digest = prepared
            .signature_hash(&SignableInput::V7(V7SignatureContext::Transparent(input)))
            .unwrap_or_else(|err| panic!("{name} {label}: {err:?}"));
        assert_eq!(
            digest.as_ref(),
            &vector.signature_digests[index],
            "{name} {label}"
        );
    }
    for (index, coin) in vector.pq_spent_outputs.iter().enumerate() {
        let label = format!("pq {index}");
        assert_eq!(labels.next(), Some(label.as_str()), "{name}");
        let expected_digest = &vector.signature_digests[legacy_count + index];
        let digest = prepared
            .signature_hash(&SignableInput::V7(V7SignatureContext::Pq { index }))
            .unwrap_or_else(|err| panic!("{name} {label}: {err:?}"));
        assert_eq!(digest.as_ref(), expected_digest, "{name} {label}");

        // The corpus pins the bare digest, not the signing message. Frame the
        // pinned digest with the specified length, domain and spent-coin protocol.
        let mut expected_message = b"\x16ZCASH/PQ/OUT/regtest".to_vec();
        let coin = PqOutputBytes::read(&coin[..]).unwrap();
        expected_message.extend_from_slice(&[coin.format().to_byte(), coin.scheme().to_byte()]);
        expected_message.extend_from_slice(expected_digest);
        assert_eq!(
            prepared
                .pq_signing_message(NetworkType::Regtest, index)
                .unwrap()
                .as_ref(),
            expected_message,
            "{name} {label}"
        );
    }
    assert_eq!(labels.next(), None, "{name}");
}
