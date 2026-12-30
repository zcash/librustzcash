use alloc::vec;

use ::transparent::{address::Script, bundle, sighash::TransparentSigningContext};
use blake2b_simd::{Hash, Params};
use proptest::test_runner::TestRunner;
use zcash_encoding::CompactSize;
use zcash_protocol::{
    consensus::BranchId,
    constants::MAX_BLOCK_BYTES,
    value::{ZatBalance, Zatoshis},
};
use zcash_script::script::Code;

use super::{
    sapling_bundle_with_distinct_spend_anchors, test_sapling_bundle,
    test_sapling_output_only_bundle, v7_data_with_deltas, with_test_transparent_auth,
};

use crate::transaction::{
    Authorized, EffectsOnly, EffectsTransactionError, Transaction, TransactionData, TxVersion,
    bytes::{
        OpaqueAuthBundleBytes, OpaqueEffectBundleBytes, SaplingOutputBytes, TransactionBytes,
        TransparentEffectsBytes, TransparentOutputBytes, TransparentOutputValueBytes,
        TransparentScriptBytes, V7AuthBundleBytes, V7EffectBundleBytes, V7TransactionBodyBytes,
    },
    sighash::V7SighashData,
    txid::{BlockTxCommitmentDigester, TxIdDigester, to_txid_v7},
    uninterpreted,
    zip248::{
        BUNDLE_DIGEST_LENGTH, BundleDigestProvider, BundleId, BundleType, BundleVariant,
        V7DigestError, ValuePoolDeltas,
    },
};

/// An outputs-only bundle encodes the input count, output count, output
/// value, the script's CompactSize length, and two empty PQ counts.
fn max_single_output_script_len() -> usize {
    MAX_BLOCK_BYTES
        - CompactSize::serialized_size(0)
        - CompactSize::serialized_size(1)
        - 2 * CompactSize::serialized_size(0)
        - size_of::<i64>()
        - CompactSize::serialized_size(MAX_BLOCK_BYTES)
}

#[test]
fn v7_typed_effect_payload_size_boundary() {
    let key = BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT);
    let expected = V7DigestError::EffectPayloadTooLarge { key };
    let context = TransparentSigningContext::<Zatoshis>::new(vec![], vec![]);
    for excess in [0, 1] {
        let script = Script(Code(vec![0; max_single_output_script_len() + excess]));
        let output = bundle::TxOut::new(Zatoshis::ZERO, script);
        let data = v7_data_with_deltas(
            ValuePoolDeltas::empty(),
            Some(bundle::Bundle::from_legacy_parts(
                vec![],
                vec![output.clone()],
                bundle::Authorized,
            )),
            None,
            None,
            None,
        );
        // Construct the effects directly so projection does not check the
        // size before we exercise the cache boundary.
        let effects = TransactionData::<EffectsOnly>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            data.expiry_height(),
            ValuePoolDeltas::empty(),
            Some(bundle::Bundle::from_legacy_parts(
                vec![],
                vec![output],
                bundle::EffectsOnly,
            )),
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();

        if excess == 0 {
            let txid = to_txid_v7(BranchId::Nu8.into(), &data.txid_digests(&()).unwrap());
            let tx = data.freeze().unwrap();
            let mut encoded = vec![];
            tx.write(&mut encoded).unwrap();
            // The per-entry bound does not include framing or the header.
            assert!(encoded.len() > MAX_BLOCK_BYTES);
            assert_eq!(tx.txid(), txid);
            assert_eq!(
                Transaction::from_effects(effects.clone(), &())
                    .unwrap()
                    .txid(),
                txid
            );
            assert!(V7SighashData::from_transaction(&effects, &(), &context).is_ok());
        } else {
            assert_eq!(data.digest(TxIdDigester, &()).unwrap_err(), expected);
            assert_eq!(data.txid_digests(&()).unwrap_err(), expected);
            assert!(data.freeze().is_err());
            assert_eq!(effects.txid_digests(&()).unwrap_err(), expected);
            assert!(matches!(
                Transaction::from_effects(effects.clone(), &()),
                Err(EffectsTransactionError::InconsistentData(_))
            ));
            assert!(matches!(
                V7SighashData::from_transaction(&effects, &(), &context),
                Err(error) if error == expected
            ));
        }
    }
}

#[test]
fn v7_effect_payload_limit_does_not_require_serializable_authorization() {
    let data = v7_data_with_deltas(
        ValuePoolDeltas::empty(),
        Some(bundle::Bundle::from_legacy_parts(
            vec![bundle::TxIn::from_parts(
                bundle::OutPoint::new([1; 32], 0),
                Script(Code(vec![0; MAX_BLOCK_BYTES])),
                u32::MAX,
            )],
            vec![],
            bundle::Authorized,
        )),
        None,
        None,
        None,
    );
    let txid = to_txid_v7(BranchId::Nu8.into(), &data.txid_digests(&()).unwrap());
    assert!(data.clone().freeze().is_err());
    let effects = data.into_effects().unwrap();
    assert_eq!(
        Transaction::from_effects(effects, &()).unwrap().txid(),
        txid
    );
}

#[test]
fn v7_recognized_retained_effect_payload_size_boundary() {
    let key = BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT);
    for excess in [0, 1] {
        let effects = V7EffectBundleBytes::Transparent(TransparentEffectsBytes::from_parts(
            vec![],
            vec![TransparentOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(0),
                TransparentScriptBytes::from_bytes(vec![
                    0;
                    max_single_output_script_len() + excess
                ]),
            )],
            vec![],
            vec![],
            0,
        ));
        let data = TransactionData::<EffectsOnly>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            1.into(),
            ValuePoolDeltas::empty(),
            None,
            None,
            None,
            None,
            None,
            None,
            [(
                BundleType::TRANSPARENT,
                uninterpreted::Bundle::from_parts(effects, None).unwrap(),
            )]
            .into(),
        )
        .unwrap();
        if excess == 0 {
            assert!(Transaction::from_effects(data, &()).is_ok());
        } else {
            assert_eq!(
                data.txid_digests(&()).unwrap_err(),
                V7DigestError::EffectPayloadTooLarge { key }
            );
        }
    }
}

#[test]
fn v7_sapling_effect_payload_size_boundary() {
    let fixture = test_sapling_output_only_bundle(&mut TestRunner::deterministic());
    let output = &fixture.shielded_outputs()[0];
    let mut encoded_output = vec![];
    SaplingOutputBytes::from_output_v5(output)
        .write(&mut encoded_output)
        .unwrap();
    let output_size = encoded_output.len();
    let max_count = (MAX_BLOCK_BYTES - CompactSize::serialized_size(0)) / output_size;
    let encoded_len = |count| {
        CompactSize::serialized_size(0) + CompactSize::serialized_size(count) + count * output_size
    };
    let max_count = if encoded_len(max_count) <= MAX_BLOCK_BYTES {
        max_count
    } else {
        max_count - 1
    };
    assert!(encoded_len(max_count + 1) > MAX_BLOCK_BYTES);
    for excess in [0, 1] {
        let bundle = sapling::Bundle::from_parts(
            vec![],
            vec![output.clone(); max_count + excess],
            ZatBalance::zero(),
            *fixture.authorization(),
        )
        .unwrap();
        let data = v7_data_with_deltas(ValuePoolDeltas::empty(), None, Some(bundle), None, None);
        if excess == 0 {
            assert!(data.freeze().is_ok());
        } else {
            assert_eq!(
                data.txid_digests(&()).unwrap_err(),
                V7DigestError::EffectPayloadTooLarge {
                    key: BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT)
                }
            );
        }
    }
}

struct Provider {
    key: BundleId,
    digest: Hash,
}

#[test]
fn v7_digest_and_precomputation_reject_empty_typed_transparent_bundle() {
    let data = v7_data_with_deltas(
        ValuePoolDeltas::empty(),
        Some(bundle::Bundle::from_legacy_parts(
            vec![],
            vec![],
            bundle::Authorized,
        )),
        None,
        None,
        None,
    );
    let expected = V7DigestError::EmptyEffectBundle {
        bundle_type: BundleType::TRANSPARENT,
    };
    assert_eq!(data.digest(TxIdDigester, &()).unwrap_err(), expected);
    assert_eq!(data.txid_digests(&()).unwrap_err(), expected);
    assert_eq!(
        data.digest(BlockTxCommitmentDigester, &()).unwrap_err(),
        expected
    );
    assert!(matches!(
        V7SighashData::from_authorizing_context(
            &with_test_transparent_auth(data.clone(), vec![], vec![]),
            &()
        ),
        Err(error) if error == expected
    ));
    let context = TransparentSigningContext::<Zatoshis>::new(vec![], vec![]);
    assert!(matches!(
        V7SighashData::from_transaction(&data, &(), &context),
        Err(error) if error == expected
    ));
}

#[test]
fn v7_digest_rejects_distinct_sapling_anchors_but_accepts_pruned_anchors() {
    let bundle = test_sapling_bundle(&mut TestRunner::deterministic());
    let malformed = sapling_bundle_with_distinct_spend_anchors(&bundle);
    let key = BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT);
    let deltas = ValuePoolDeltas::from_entries([(key, *bundle.value_balance())]).unwrap();
    let data = v7_data_with_deltas(deltas.clone(), None, Some(malformed), None, None);
    let expected = V7DigestError::InconsistentSaplingAnchors;
    assert_eq!(data.txid_digests(&()).unwrap_err(), expected);
    assert_eq!(
        data.digest(BlockTxCommitmentDigester, &()).unwrap_err(),
        expected
    );
    assert!(matches!(
        V7SighashData::from_authorizing_context(
            &with_test_transparent_auth(data, vec![], vec![]),
            &()
        ),
        Err(error) if error == expected
    ));

    let data = v7_data_with_deltas(deltas, None, Some(bundle), None, None);
    let expected = to_txid_v7(BranchId::Nu8.into(), &data.txid_digests(&()).unwrap());
    let effects = data.into_effects().unwrap();
    assert!(
        effects
            .sapling_bundle()
            .unwrap()
            .shielded_spends()
            .iter()
            .all(|spend| spend.anchor().is_none())
    );
    let tx = Transaction::<EffectsOnly>::from_effects(effects.clone(), &()).unwrap();
    assert_eq!(tx.txid(), expected);
    let context = TransparentSigningContext::<Zatoshis>::new(vec![], vec![]);
    assert!(V7SighashData::from_transaction(&effects, &(), &context).is_ok());
}

#[test]
fn v4_preserves_distinct_sapling_anchors_only_in_the_v4_encoding() {
    let bundle = test_sapling_bundle(&mut TestRunner::deterministic());
    let distinct = sapling_bundle_with_distinct_spend_anchors(&bundle);
    let branch = BranchId::Sapling;
    let data = TransactionData::<Authorized>::from_parts(
        TxVersion::V4,
        branch,
        0,
        1.into(),
        None,
        None,
        Some(distinct.clone()),
        None,
    )
    .unwrap();

    let tx = data.freeze().unwrap();
    let mut encoded = vec![];
    tx.write(&mut encoded).unwrap();
    let parsed = Transaction::read(&encoded[..], branch).unwrap();
    assert_eq!(parsed.txid(), tx.txid());
    let spends = parsed.sapling_bundle().unwrap().shielded_spends();
    assert!(
        spends
            .iter()
            .map(|s| s.anchor())
            .eq(distinct.shielded_spends().iter().map(|s| s.anchor()))
    );

    let exp_error = corez::io::ErrorKind::InvalidInput;
    let mut output = vec![];
    assert_eq!(tx.write_v5(&mut output).unwrap_err().kind(), exp_error);
    assert_eq!(tx.write_v6(&mut output).unwrap_err().kind(), exp_error);
    assert!(output.is_empty());
}

/// Versions 5 and 6 encode one `anchorSapling` for the bundle, as version 7 does.
#[test]
fn v5_and_v6_reject_distinct_sapling_anchors() {
    let bundle = test_sapling_bundle(&mut TestRunner::deterministic());
    let malformed = sapling_bundle_with_distinct_spend_anchors(&bundle);
    for (version, branch) in [
        (TxVersion::V5, BranchId::Nu6_3),
        (TxVersion::V6, BranchId::Nu7),
    ] {
        let data = |bundle| {
            TransactionData::<Authorized>::from_parts(
                version,
                branch,
                0,
                1.into(),
                None,
                None,
                Some(bundle),
                None,
            )
            .unwrap()
        };

        let expected = V7DigestError::InconsistentSaplingAnchors;
        assert_eq!(
            data(malformed.clone()).txid_digests(&()).unwrap_err(),
            expected
        );
        assert_eq!(
            data(malformed.clone()).freeze().unwrap_err().kind(),
            corez::io::ErrorKind::InvalidInput
        );

        let tx = data(bundle.clone()).freeze().unwrap();
        let mut encoded = vec![];
        tx.write(&mut encoded).unwrap();
        let parsed = Transaction::read(&encoded[..], branch).unwrap();
        assert_eq!(parsed.txid(), tx.txid());
    }
}

#[test]
fn v7_digest_checks_branch_encoding_not_activation() {
    let mut data = v7_data_with_deltas(ValuePoolDeltas::empty(), None, None, None, None);
    data.consensus_branch_id = BranchId::Nu5;
    assert!(data.txid_digests(&()).is_ok());
    let mut effects = data.into_effects().unwrap();
    effects.consensus_branch_id = BranchId::Sprout;
    assert_eq!(
        effects.txid_digests(&()).unwrap_err(),
        V7DigestError::ZeroConsensusBranchId
    );
    assert!(matches!(
        Transaction::from_effects(effects, &()),
        Err(EffectsTransactionError::InconsistentData(_))
    ));
}

impl BundleDigestProvider for Provider {
    fn effects_digest(&self, bundle_type: BundleType) -> Option<(BundleVariant, Hash)> {
        (bundle_type == self.key.bundle_type()).then_some((self.key.bundle_variant(), self.digest))
    }

    fn auth_digest(&self, bundle_type: BundleType) -> Option<(BundleVariant, Hash)> {
        self.effects_digest(bundle_type)
    }
}

#[test]
fn v7_rejects_wrong_digest_lengths_from_custom_provider() {
    let key = BundleId::new(BundleType::new(100).unwrap(), BundleVariant::DEFAULT);
    let effects =
        V7EffectBundleBytes::Opaque(OpaqueEffectBundleBytes::from_parts(key, vec![1]).unwrap());
    let auth = V7AuthBundleBytes::Opaque(OpaqueAuthBundleBytes::from_parts(key, vec![2]).unwrap());
    let body = V7TransactionBodyBytes::from_parts(vec![], vec![effects], vec![auth]).unwrap();
    let bytes = TransactionBytes::from_v7_parts(BranchId::Nu8.into(), 1.into(), body).unwrap();
    let data = TransactionData::<Authorized>::from_bytes(bytes.clone(), BranchId::Nu8).unwrap();

    for actual in [16, 64] {
        let provider = Provider {
            key,
            digest: Params::new().hash_length(actual).hash(b"opaque bundle"),
        };
        let effects_error = V7DigestError::InvalidEffectsDigestLength { key, actual };
        let auth_error = Err(V7DigestError::InvalidAuthDigestLength { key, actual });
        assert_eq!(bytes.v7_txid(&provider), Err(effects_error));
        assert_eq!(data.txid_digests(&provider).unwrap_err(), effects_error);
        assert_eq!(bytes.v7_auth_commitment(&provider), auth_error);
        assert_eq!(
            data.digest(BlockTxCommitmentDigester, &provider),
            auth_error
        );
    }

    let provider = Provider {
        key,
        digest: Params::new()
            .hash_length(BUNDLE_DIGEST_LENGTH)
            .hash(b"opaque bundle"),
    };
    assert!(bytes.v7_txid(&provider).is_ok());
    assert_eq!(
        bytes.v7_auth_commitment(&provider),
        data.digest(BlockTxCommitmentDigester, &provider)
    );
}
