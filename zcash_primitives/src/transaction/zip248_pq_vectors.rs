//! AllNativeTransaction-layer interoperability with the pinned Zakura PQ corpus.

use alloc::{format, vec::Vec};
use core::num::NonZeroU8;

use transparent::{
    address::Script,
    bundle::{TxOut, pq::SIGNING_CONTEXT},
    sighash::TransparentSigningContext,
};
use zcash_protocol::{consensus::BranchId, value::Zatoshis};
use zcash_script::script;

use super::{
    AllNativeTransaction, Authorized, TransactionBytes, TransactionData,
    bytes::{
        PqOutputBytes, TransparentAuthBytes, TransparentInputAuthBytes, TransparentSighashInfo,
        V7AuthBundleBytes, V7EffectBundleBytes, V7TransactionBodyBytes,
    },
    sighash::{SighashError, V7SighashData, V7SignatureContext},
    zip248::V7DigestError,
};

/// The first byte of a pure-mode Bonsai signed message, as specified in ZIP 274.
const PURE_MODE_PREFIX: u8 = 0x00;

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

        let decoded = AllNativeTransaction::read(vector.tx, BranchId::Nu8).unwrap();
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
            check_signatures(vector, &raw, tx);
        }
    }
}

fn check_signatures(vector: &corpus::TestVector, raw: &TransactionBytes, tx: AllNativeTransaction) {
    let name = vector.name;
    let bundle = raw.body().as_v7().unwrap().transparent().unwrap();
    let legacy_count = bundle.inputs().len();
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
        .inputs()
        .iter()
        .zip(vector.amounts.iter().zip(vector.script_pubkeys))
        .map(|(input, (&amount, script_bytes))| {
            (
                (*input.prevout()).into(),
                TxOut::new(
                    Zatoshis::from_nonnegative_i64(amount).unwrap(),
                    Script(script::Code(script_bytes.to_vec())),
                ),
            )
        })
        .collect();
    let pq: Vec<_> = bundle
        .pq_inputs()
        .iter()
        .zip(vector.pq_spent_outputs)
        .map(|(input, coin)| {
            (
                (*input.prevout()).into(),
                PqOutputBytes::read(&coin[..]).unwrap().try_into().unwrap(),
            )
        })
        .collect();
    if name == "MIXED" {
        let missing = TransparentSigningContext::new(legacy.clone(), vec![]);
        assert!(matches!(
            raw.v7_sighash_data(&(), &missing),
            Err(V7DigestError::MissingPqInputContext {
                expected: 2,
                actual: 0
            })
        ));
        let mut reversed = pq.clone();
        reversed.reverse();
        assert!(matches!(
            raw.v7_sighash_data(
                &(),
                &TransparentSigningContext::new(legacy.clone(), reversed)
            ),
            Err(V7DigestError::MismatchedPqInputContext { index: 0 })
        ));
    }
    let context = TransparentSigningContext::new(legacy.clone(), pq);
    let byte_sighash = raw.v7_sighash_data(&(), &context).unwrap();
    let prepared = V7SighashData::from_transaction(&tx, &(), &context)
        .unwrap_or_else(|err| panic!("{name}: {err:?}"));

    for (index, expected_digest) in vector.signature_digests[..legacy_count].iter().enumerate() {
        let label = format!("t {index}");
        assert_eq!(labels.next(), Some(label.as_str()), "{name}");
        let digest = prepared
            .signature_hash(&V7SignatureContext::Transparent { index })
            .unwrap_or_else(|err| panic!("{name} {label}: {err:?}"));
        assert_eq!(digest.as_ref(), expected_digest, "{name} {label}");
        assert_eq!(
            byte_sighash
                .signature_hash(&V7SignatureContext::Transparent { index })
                .unwrap()
                .as_ref(),
            expected_digest,
            "{name} {label}: bytes",
        );
    }
    for index in 0..vector.pq_spent_outputs.len() {
        let label = format!("pq {index}");
        assert_eq!(labels.next(), Some(label.as_str()), "{name}");
        let expected_digest = &vector.signature_digests[legacy_count + index];
        let digest = prepared
            .signature_hash(&V7SignatureContext::Pq { index })
            .unwrap_or_else(|err| panic!("{name} {label}: {err:?}"));
        assert_eq!(digest.as_ref(), expected_digest, "{name} {label}");
        assert_eq!(
            byte_sighash
                .signature_hash(&V7SignatureContext::Pq { index })
                .unwrap()
                .as_ref(),
            expected_digest,
            "{name} {label}: bytes",
        );
    }
    assert_eq!(labels.next(), None, "{name}");

    // ZIP 273's signed message for each PQ input: the pure-mode prefix, the
    // context length, the context, and then the input's signature digest.
    assert_eq!(vector.pq_signing_messages.len(), pq_count, "{name}");
    let context_len = u8::try_from(SIGNING_CONTEXT.len()).unwrap();
    for (position, (index, message)) in vector.pq_signing_messages.iter().enumerate() {
        assert_eq!(usize::try_from(*index).unwrap(), position, "{name}");
        let expected: Vec<u8> = [PURE_MODE_PREFIX, context_len]
            .iter()
            .chain(SIGNING_CONTEXT)
            .chain(&vector.signature_digests[legacy_count + position])
            .copied()
            .collect();
        assert_eq!(
            *message,
            &expected[..],
            "{name} pq {index}: signing message"
        );
    }

    if name == "MIXED" {
        let body = raw.body().as_v7().unwrap();
        let auth = body.transparent_auth().unwrap();
        let mut pq_auth = auth.pq_inputs().to_vec();
        pq_auth[0] = TransparentInputAuthBytes::from_parts(
            TransparentSighashInfo::Unrecognized {
                variant: NonZeroU8::new(1).unwrap(),
                associated_data: alloc::vec![],
            },
            pq_auth[0].script_sig().clone(),
        );
        let modified = TransactionBytes::from_v7_parts(
            raw.raw_consensus_branch_id().unwrap(),
            raw.expiry_height(),
            V7TransactionBodyBytes::from_parts(
                body.value_pool_deltas().to_vec(),
                body.effect_bundles().to_vec(),
                alloc::vec![V7AuthBundleBytes::Transparent(
                    TransparentAuthBytes::from_parts(auth.inputs().to_vec(), pq_auth,)
                )],
            )
            .unwrap(),
        )
        .unwrap();
        let typed =
            TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(
                modified.clone(),
                BranchId::Nu8,
            )
            .unwrap();
        assert!(typed.transparent_bundle().is_none());
        let unsupported = SighashError::UnsupportedSighashInfo {
            bundle: V7EffectBundleBytes::TRANSPARENT_ID,
            index: Some(0),
        };
        for cache in [
            modified.v7_sighash_data(&(), &context).unwrap(),
            V7SighashData::from_transaction(&typed, &(), &context).unwrap(),
        ] {
            assert_eq!(
                cache
                    .signature_hash(&V7SignatureContext::Pq { index: 0 })
                    .unwrap_err(),
                unsupported
            );
            assert_eq!(
                cache
                    .signature_hash(&V7SignatureContext::Pq { index: 1 })
                    .unwrap()
                    .as_ref(),
                &vector.signature_digests[legacy_count + 1],
            );
            assert_eq!(
                cache
                    .signature_hash(&V7SignatureContext::Transparent { index: 0 })
                    .unwrap()
                    .as_ref(),
                &vector.signature_digests[0],
            );
        }
    }
}
