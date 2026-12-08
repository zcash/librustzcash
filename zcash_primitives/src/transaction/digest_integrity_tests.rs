use alloc::vec;

use ::transparent::{bundle, sighash::TransparentSigningContext};
use blake2b_simd::{Hash, Params};
use proptest::test_runner::TestRunner;
use zcash_protocol::{consensus::BranchId, value::Zatoshis};

use super::{
    sapling_bundle_with_distinct_spend_anchors, test_sapling_bundle, v7_data_with_deltas,
    with_test_transparent_auth,
};

use crate::transaction::{
    Authorized, EffectsOnly, EffectsTransactionError, Transaction, TransactionData,
    bytes::{
        OpaqueAuthBundleBytes, OpaqueEffectBundleBytes, TransactionBytes, V7AuthBundleBytes,
        V7EffectBundleBytes, V7TransactionBodyBytes,
    },
    sighash::{PrecomputedSighashData, Zip244Error},
    txid::{BlockTxCommitmentDigester, TxIdDigester, to_txid_v7},
    zip248::{
        BUNDLE_DIGEST_LENGTH, BundleDigestProvider, BundleId, BundleType, BundleVariant,
        V7DigestError, ValuePoolDeltas,
    },
};

struct Provider {
    key: BundleId,
    digest: Hash,
}

#[test]
fn v7_digest_and_precomputation_reject_empty_typed_transparent_bundle() {
    let data = v7_data_with_deltas(
        ValuePoolDeltas::empty(),
        Some(bundle::Bundle {
            vin: vec![],
            vout: vec![],
            authorization: bundle::Authorized,
        }),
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
        PrecomputedSighashData::new(
            with_test_transparent_auth(data.clone(), vec![], vec![]),
            &()
        ),
        Err(error) if error == expected
    ));
    let context = TransparentSigningContext::<Zatoshis>::new(vec![]);
    assert!(matches!(
        PrecomputedSighashData::new_zip244_with_context(data, &(), &context),
        Err(Zip244Error::Digest(error)) if error == expected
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
        PrecomputedSighashData::new(
            with_test_transparent_auth(data, vec![], vec![]),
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
    let context = TransparentSigningContext::<Zatoshis>::new(vec![]);
    assert!(PrecomputedSighashData::new_zip244_with_context(effects, &(), &context).is_ok());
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
