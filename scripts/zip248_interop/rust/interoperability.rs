use blake2b_simd::Params;
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use ripemd::{Digest, Ripemd160};
use sha2::Sha256;
use transparent::{
    address::TransparentAddress,
    builder::TransparentSigningSet,
    bundle::{OutPoint, TxOut},
    sighash::{SighashType, SignableInput, TransparentSigningContext},
};
use zakura_primitives::transaction::{
    Transaction as ReferenceTransaction,
    v7::{BundleType as ReferenceBundleType, Envelope, TransactionRuleError},
};
use zakura_script::{
    interpreter::{CallbackTransactionSignatureChecker, Error, Flags, NullSignatureChecker},
    op,
    opcode::Evaluable,
    script,
};
use zcash_encoding::CompactSize;
use zcash_primitives::transaction::{
    TxVersion, V7ConsensusError, V7ValidationError,
    builder::{BuildConfig, Builder, BundlePadding},
    bytes::{TransactionBytes, V7EffectBundleBytes},
    fees::fixed,
    sighash::{PrecomputedSighashData, SignableInput as TxInput, V7SignatureContext},
    zip248::{BundleType, LockboxId},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters},
    constants::V7_VERSION_GROUP_ID,
    value::Zatoshis,
};

#[path = "../../../zcash_primitives/src/transaction/tests/data/zip_0248/zakura/vectors.rs"]
#[allow(dead_code)]
mod vectors;

#[path = "../../../zcash_primitives/src/transaction/tests/data/zip_0248/zip_0248_zakura.rs"]
#[allow(dead_code)]
mod adapted;

/// Expected corpus size; a missing or truncated input must not silently pass.
const VECTOR_COUNT: usize = 5;

fn bridge(envelope: &Envelope) -> Vec<u8> {
    let mut wire = vec![];
    for field in [
        TxVersion::V7.header(),
        V7_VERSION_GROUP_ID,
        u32::from(BranchId::Nu8),
        envelope.header().expiry_height,
    ] {
        wire.extend_from_slice(&field.to_le_bytes());
    }
    CompactSize::write(&mut wire, envelope.value_pool_deltas().len()).unwrap();
    for delta in envelope.value_pool_deltas() {
        CompactSize::write_unbounded(&mut wire, u64::from(delta.bundle.bundle_type.id())).unwrap();
        CompactSize::write_unbounded(&mut wire, u64::from(delta.bundle.variant.id())).unwrap();
        wire.extend_from_slice(&delta.value.get().to_le_bytes());
    }
    for (effecting, bundles) in [
        (true, envelope.effect_bundles()),
        (false, envelope.auth_bundles()),
    ] {
        CompactSize::write(&mut wire, bundles.len()).unwrap();
        for bundle in bundles {
            let mut payload = bundle.data.clone();
            if effecting
                && bundle.bundle.bundle_type == ReferenceBundleType::TRANSPARENT
                && CompactSize::read(&payload[..]).unwrap() > 0
            {
                payload.extend_from_slice(&envelope.header().lock_time.to_le_bytes());
            }
            if effecting && bundle.bundle.bundle_type == ReferenceBundleType::COINBASE {
                // The reference encodes one scalar deferred-pool deposit.
                let value = u64::from_le_bytes(payload[12..20].try_into().unwrap());
                let mut deposits = vec![];
                CompactSize::write(&mut deposits, usize::from(value != 0)).unwrap();
                if value != 0 {
                    CompactSize::write_unbounded(&mut deposits, LockboxId::DEFERRED_POOL.to_u64())
                        .unwrap();
                    deposits.extend_from_slice(&value.to_le_bytes());
                }
                payload.splice(12..20, deposits);
            }
            CompactSize::write_unbounded(&mut wire, u64::from(bundle.bundle.bundle_type.id()))
                .unwrap();
            CompactSize::write_unbounded(&mut wire, u64::from(bundle.bundle.variant.id())).unwrap();
            CompactSize::write(&mut wire, payload.len()).unwrap();
            wire.extend_from_slice(&payload);
        }
    }
    wire
}

#[test]
fn live_implementations_agree_on_bundle_digests() {
    let adapted = adapted::TEST_VECTORS;
    assert_eq!(adapted.len(), VECTOR_COUNT);
    for (source, adapted) in vectors::TEST_VECTORS.iter().zip(adapted) {
        let old_wire = hex::decode(source.tx).unwrap();
        let envelope = Envelope::read(&old_wire[..]).unwrap();
        let native_txid = envelope.txid(|_| None).unwrap();
        let native_auth = envelope.auth_digest(|_| None).unwrap();
        assert_eq!(hex::encode(native_txid.as_ref()), source.txid);
        assert_eq!(hex::encode(native_auth.as_bytes()), source.auth_digest);
        let wire = adapted.tx;
        assert_eq!(bridge(&envelope), wire);
        ReferenceTransaction::read(&old_wire[..], zakura_protocol::consensus::BranchId::Nu7_1)
            .unwrap()
            .check_v7_transaction_rules()
            .unwrap();
        let ours = TransactionBytes::read(wire).unwrap();
        ours.validate_v7().unwrap();
        assert_eq!(ours.v7_txid(&()).unwrap().as_ref(), &adapted.txid);
        let body = ours.body().as_v7().unwrap();
        let digests = ours.v7_txid_digests(&()).unwrap();
        let supplied = envelope
            .txid_with_bundle_digests::<core::convert::Infallible>(|bundle| {
                let entry = body
                    .effect_bundles()
                    .iter()
                    .find(|entry| {
                        entry.bundle_type().to_u64() == u64::from(bundle.bundle.bundle_type.id())
                    })
                    .unwrap();
                if entry.bundle_type() == BundleType::TRANSPARENT {
                    // The drafts differ only in the transparent root personalization
                    // and its lock time. Compare the unchanged child commitments.
                    let transparent = digests.transparent_digests().unwrap();
                    let mut h = Params::new()
                        .hash_length(32)
                        .personal(b"ZTxIdTranspaHash")
                        .to_state();
                    h.update(transparent.prevouts_digest.as_bytes());
                    h.update(transparent.sequence_digest.as_bytes());
                    h.update(transparent.outputs_digest.as_bytes());
                    Ok(h.finalize().as_bytes().try_into().unwrap())
                } else if let V7EffectBundleBytes::Coinbase(coinbase) = entry {
                    // Project only the old draft's representable deposit maps.
                    // The current-map root is checked separately against the
                    // adapted Python oracle through the txid assertion above.
                    let value = match coinbase.lockbox_deposits() {
                        [] => 0,
                        [(id, value)] if *id == LockboxId::DEFERRED_POOL => *value,
                        _ => panic!("deposit map is not representable in the reference draft"),
                    };
                    let mut legacy = vec![];
                    legacy.extend_from_slice(&u32::from(coinbase.block_height()).to_le_bytes());
                    legacy.extend_from_slice(&coinbase.block_subsidy().to_le_bytes());
                    legacy.extend_from_slice(&value.to_le_bytes());
                    zcash_encoding::Vector::write_bytes(&mut legacy, coinbase.coinbase_data())
                        .unwrap();
                    CompactSize::write(&mut legacy, coinbase.miner_signals().len()).unwrap();
                    for signal in coinbase.miner_signals() {
                        legacy.extend_from_slice(&[
                            signal.signal_code().to_u8(),
                            signal.level_of_support().to_u8(),
                        ]);
                    }
                    if let Some(poll) = coinbase.poll_digest() {
                        legacy.extend_from_slice(poll.as_bytes());
                    }
                    assert_eq!(legacy, bundle.data);
                    Ok(Params::new()
                        .hash_length(32)
                        .personal(b"ZTxIdCoinbasHash")
                        .hash(&legacy)
                        .as_bytes()
                        .try_into()
                        .unwrap())
                } else {
                    Ok(entry
                        .effects_digest(&())
                        .unwrap()
                        .as_bytes()
                        .try_into()
                        .unwrap())
                }
            })
            .unwrap();
        assert_eq!(native_txid, supplied, "{}", source.bundles);
        let supplied_auth = envelope
            .auth_digest_with_bundle_digests::<core::convert::Infallible>(|bundle| {
                let entry = body
                    .auth_bundles()
                    .iter()
                    .find(|entry| {
                        entry.bundle_type().to_u64() == u64::from(bundle.bundle.bundle_type.id())
                    })
                    .unwrap();
                Ok(entry
                    .auth_digest(&())
                    .unwrap()
                    .as_bytes()
                    .try_into()
                    .unwrap())
            })
            .unwrap();
        assert_eq!(native_auth, supplied_auth, "{}", source.bundles);
    }
}

fn check_rules(envelope: Envelope, reference: TransactionRuleError, ours: V7ConsensusError) {
    let mut original = vec![];
    envelope.write(&mut original).unwrap();
    let tx = ReferenceTransaction::read(&original[..], zakura_protocol::consensus::BranchId::Nu7_1)
        .unwrap();
    assert_eq!(tx.check_v7_transaction_rules(), Err(reference));
    let wire = bridge(&envelope);
    assert!(matches!(
        TransactionBytes::read(&wire[..]).unwrap().validate_v7(),
        Err(V7ValidationError::Consensus(actual)) if actual == ours
    ));
}

#[test]
fn live_validators_agree_on_inherited_rules_and_transparent_accounting() {
    let envelopes: Vec<_> = vectors::TEST_VECTORS
        .iter()
        .map(|v| {
            let wire = hex::decode(v.tx).unwrap();
            Envelope::read(&wire[..]).unwrap()
        })
        .collect();
    let standard = &envelopes[0];
    let mut effects = standard.effect_bundles().to_vec();
    let transparent = effects
        .iter_mut()
        .find(|b| b.bundle.bundle_type == ReferenceBundleType::TRANSPARENT)
        .unwrap();
    let mut rest = &transparent.data[..];
    CompactSize::read(&mut rest).unwrap();
    let offset = transparent.data.len() - rest.len();
    transparent.data[offset..offset + 32].fill(0);
    transparent.data[offset + 32..offset + 36].copy_from_slice(&u32::MAX.to_le_bytes());
    check_rules(
        Envelope::new(
            *standard.header(),
            standard.value_pool_deltas().to_vec(),
            effects,
            standard.auth_bundles().to_vec(),
        )
        .unwrap(),
        TransactionRuleError::NullPrevout,
        V7ConsensusError::NullPrevout,
    );
    for (reference, ours) in [
        (ReferenceBundleType::ORCHARD, BundleType::ORCHARD),
        (ReferenceBundleType::IRONWOOD, BundleType::IRONWOOD),
    ] {
        let mut effects = standard.effect_bundles().to_vec();
        *effects
            .iter_mut()
            .find(|b| b.bundle.bundle_type == reference)
            .unwrap()
            .data
            .last_mut()
            .unwrap() = 0;
        check_rules(
            Envelope::new(
                *standard.header(),
                standard.value_pool_deltas().to_vec(),
                effects,
                standard.auth_bundles().to_vec(),
            )
            .unwrap(),
            TransactionRuleError::NoSpendsOrOutputs(reference),
            V7ConsensusError::NoSpendsOrOutputs { bundle_type: ours },
        );
    }
    let coinbase = envelopes
        .iter()
        .find(|e| e.is_coinbase() && e.effect_bundle(ReferenceBundleType::TRANSPARENT).is_some())
        .unwrap();
    let mut effects = coinbase.effect_bundles().to_vec();
    let transparent = effects
        .iter_mut()
        .find(|b| b.bundle.bundle_type == ReferenceBundleType::TRANSPARENT)
        .unwrap();
    let mut rest = &transparent.data[..];
    assert_eq!(CompactSize::read(&mut rest).unwrap(), 0);
    assert!(CompactSize::read(&mut rest).unwrap() > 0);
    let offset = transparent.data.len() - rest.len();
    let value = i64::from_le_bytes(transparent.data[offset..offset + 8].try_into().unwrap());
    transparent.data[offset..offset + 8].copy_from_slice(&(value + 1).to_le_bytes());
    check_rules(
        Envelope::new(
            *coinbase.header(),
            coinbase.value_pool_deltas().to_vec(),
            effects,
            coinbase.auth_bundles().to_vec(),
        )
        .unwrap(),
        TransactionRuleError::TransparentDeltaMismatch,
        V7ConsensusError::TransparentDeltaMismatch,
    );
    let mut effects = coinbase.effect_bundles().to_vec();
    let mut orchard = standard
        .effect_bundle(ReferenceBundleType::ORCHARD)
        .unwrap()
        .clone();
    // The coinbase has no Orchard delta, so its added bundle's balance is zero.
    *orchard.data.last_mut().unwrap() = 2;
    effects.push(orchard);
    effects.sort_by_key(|b| b.bundle.bundle_type);
    let mut auth = coinbase.auth_bundles().to_vec();
    auth.push(
        standard
            .auth_bundle(ReferenceBundleType::ORCHARD)
            .unwrap()
            .clone(),
    );
    auth.sort_by_key(|b| b.bundle.bundle_type);
    check_rules(
        Envelope::new(
            *coinbase.header(),
            coinbase.value_pool_deltas().to_vec(),
            effects,
            auth,
        )
        .unwrap(),
        TransactionRuleError::CoinbaseOrchardActions,
        V7ConsensusError::CoinbaseOrchardActions,
    );
}

fn eval(sig: Vec<u8>, pubkey: Vec<u8>, flags: Flags) -> Result<bool, script::Error> {
    script::Raw::from_raw_parts(sig, pubkey)
        .eval(flags, &NullSignatureChecker())
        .map_err(|(_, error)| error)
}

fn signature(hash_type: u8) -> Vec<u8> {
    // A canonical DER encoding; the null checker always rejects its signature.
    let mut bytes = hex::decode("304502207fa7a6d1e0ee81132a269ad84e68d695483745cde8b541e3bf630749894e342a022100c1f7ab20e13e22fb95281a870f3dcf38d782e53023ee313d741ad0cfbc0c5090").unwrap();
    bytes.push(hash_type);
    push(&bytes)
}

fn push(bytes: &[u8]) -> Vec<u8> {
    // All fixtures fit a direct push.
    assert!(bytes.len() < 76);
    [&[u8::try_from(bytes.len()).unwrap()][..], bytes].concat()
}

fn is_not_all(result: Result<bool, script::Error>) -> bool {
    matches!(
        result,
        Err(script::Error::Interpreter(_, Error::SigHashNotAll))
    )
}

#[test]
fn checksig_failure_cannot_hide_a_non_all_signature() {
    let pubkey = vec![1, 0, op::CHECKSIG.to_bytes()[0], op::NOT.to_bytes()[0]];
    for hash_type in [0, 2, 3, 0x81, 0x82, 0x83] {
        assert_eq!(
            eval(signature(hash_type), pubkey.clone(), Flags::empty()),
            Ok(true)
        );
        assert!(is_not_all(eval(
            signature(hash_type),
            pubkey.clone(),
            Flags::SigHashAllOnly
        )));
    }
    assert_eq!(
        eval(signature(1), pubkey.clone(), Flags::SigHashAllOnly),
        Ok(true)
    );
    assert_eq!(eval(vec![0], pubkey, Flags::SigHashAllOnly), Ok(true));
}

#[test]
fn multisig_checks_signatures_skipped_after_an_earlier_failure() {
    let pubkey = vec![
        0x52,
        1,
        0,
        1,
        0,
        0x52,
        op::CHECKMULTISIG.to_bytes()[0],
        op::NOT.to_bytes()[0],
    ];
    let sigs = |hash_type| [vec![0], signature(1), signature(hash_type)].concat();
    assert_eq!(eval(sigs(0x81), pubkey.clone(), Flags::empty()), Ok(true));
    assert!(is_not_all(eval(
        sigs(0x81),
        pubkey.clone(),
        Flags::SigHashAllOnly
    )));
    assert_eq!(eval(sigs(1), pubkey, Flags::SigHashAllOnly), Ok(true));
}

#[test]
fn verify_opcodes_enforce_hash_type_before_signature_verification() {
    for (pubkey, multisig) in [
        (vec![1, 0, op::CHECKSIGVERIFY.to_bytes()[0], 0x51], false),
        (
            vec![
                0x51,
                1,
                0,
                0x51,
                op::CHECKMULTISIGVERIFY.to_bytes()[0],
                0x51,
            ],
            true,
        ),
    ] {
        let sigs = |hash_type| {
            if multisig {
                [vec![0], signature(hash_type)].concat()
            } else {
                signature(hash_type)
            }
        };
        assert!(matches!(
            eval(sigs(1), pubkey.clone(), Flags::SigHashAllOnly),
            Err(script::Error::Interpreter(_, Error::Verify))
        ));
        assert!(is_not_all(eval(sigs(0x81), pubkey, Flags::SigHashAllOnly)));
    }
}

#[test]
fn multisig_dummy_and_unexecuted_signatures_are_not_checked() {
    let pubkey = vec![
        0x51,
        1,
        0,
        0x51,
        op::CHECKMULTISIG.to_bytes()[0],
        op::NOT.to_bytes()[0],
    ];
    assert_eq!(
        eval(
            [signature(0x81), vec![0]].concat(),
            pubkey,
            Flags::SigHashAllOnly
        ),
        Ok(true)
    );
    for (condition, rejected) in [(0, false), (0x51, true)] {
        let pubkey = vec![
            condition,
            op::IF.to_bytes()[0],
            1,
            0,
            op::CHECKSIG.to_bytes()[0],
            op::NOT.to_bytes()[0],
            op::ENDIF.to_bytes()[0],
        ];
        let result = eval(signature(0x81), pubkey, Flags::SigHashAllOnly);
        if rejected {
            assert!(is_not_all(result));
        } else {
            assert_eq!(result, Ok(true));
        }
    }
}

#[test]
fn p2sh_redeem_script_enforces_the_signature_hash_type() {
    let redeem = vec![1, 0, op::CHECKSIG.to_bytes()[0], op::NOT.to_bytes()[0]];
    let sig = [signature(0x81), push(&redeem)].concat();
    let pubkey = [
        op::HASH160.to_bytes(),
        push(&Ripemd160::digest(Sha256::digest(&redeem))),
        op::EQUAL.to_bytes(),
    ]
    .concat();
    assert_eq!(eval(sig.clone(), pubkey.clone(), Flags::P2SH), Ok(true));
    assert!(is_not_all(eval(
        sig,
        pubkey,
        Flags::P2SH | Flags::SigHashAllOnly
    )));
}

#[derive(Clone)]
struct Regtest;

impl Parameters for Regtest {
    fn network_type(&self) -> NetworkType {
        NetworkType::Regtest
    }
    fn activation_height(&self, _: NetworkUpgrade) -> Option<BlockHeight> {
        Some(1.into())
    }
}

#[test]
fn zakura_interpreter_verifies_our_builder_signature_and_rejects_hash_type_mutation() {
    let mut keys = TransparentSigningSet::new();
    let pubkey = keys.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
    let recipient = TransparentAddress::from_pubkey(&pubkey);
    let outpoint = OutPoint::new([1; 32], 0);
    let coin = TxOut::new(Zatoshis::const_from_u64(100_000), recipient.script().into());
    let mut builder = Builder::new(
        Regtest,
        100.into(),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<core::convert::Infallible>(TxVersion::V7)
        .unwrap();
    builder
        .add_transparent_p2pkh_input(pubkey, outpoint.clone(), coin.clone())
        .unwrap();
    builder
        .add_transparent_output(&recipient, Zatoshis::const_from_u64(90_000))
        .unwrap();
    let tx = builder
        .build(
            &keys,
            &[],
            &[],
            UnwrapErr(SysRng),
            &sapling::prover::mock::MockSpendProver,
            &sapling::prover::mock::MockOutputProver,
            &fixed::FeeRule::non_standard(Zatoshis::const_from_u64(10_000)),
        )
        .unwrap();
    let tx = tx.transaction();
    let prepared = PrecomputedSighashData::new_zip244_with_context(
        tx.clone().into_data(),
        &(),
        &TransparentSigningContext::new(vec![(outpoint, coin.clone())]),
    )
    .unwrap();
    let input = SignableInput::from_parts(
        tx.transparent_bundle().unwrap(),
        SighashType::ALL,
        0,
        coin.script_pubkey(),
        coin.script_pubkey(),
        coin.value(),
    )
    .unwrap();
    let digest = *prepared
        .signature_hash(&TxInput::V7(V7SignatureContext::Transparent(input)))
        .as_ref();
    // Variant 0's digest does not depend on the ECDSA hash-type byte.
    let calculator = |_: &script::Code, _: &zakura_script::signature::HashType| Some(digest);
    let checker = CallbackTransactionSignatureChecker {
        sighash: &calculator,
        lock_time: i64::from(tx.lock_time()),
        is_final: false,
    };
    let sig = tx.transparent_bundle().unwrap().vin[0]
        .script_sig()
        .0
        .0
        .clone();
    let pubkey = coin.script_pubkey().0.0.clone();
    assert_eq!(
        script::Raw::from_raw_parts(sig.clone(), pubkey.clone())
            .eval(Flags::SigHashAllOnly, &checker),
        Ok(true)
    );
    for hash_type in [2, 3, 0x81, 0x82, 0x83] {
        let mut altered = sig.clone();
        let signature_end = usize::from(altered[0]);
        altered[signature_end] = hash_type;
        assert_eq!(
            script::Raw::from_raw_parts(altered.clone(), pubkey.clone())
                .eval(Flags::empty(), &checker),
            Ok(true)
        );
        assert!(matches!(
            script::Raw::from_raw_parts(altered, pubkey.clone())
                .eval(Flags::SigHashAllOnly, &checker),
            Err((_, script::Error::Interpreter(_, Error::SigHashNotAll)))
        ));
    }
}
