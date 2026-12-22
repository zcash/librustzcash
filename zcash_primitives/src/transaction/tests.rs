use proptest::prelude::*;

#[cfg(test)]
use {
    crate::transaction::{
        AllNativeTransaction, Authorization, Authorized, TransactionData, TransactionDigest,
        TxVersion, Zip244Digests,
        coinbase::is_coinbase,
        sighash::{PrecomputedSighashData, SignableInput},
        sighash_v4::{v4_signature_hash, zip143_digests},
        sighash_v5::v5_signature_hash,
        sighash_v6::v6_signature_hash,
        testing::arb_tx,
        transparent,
        txid::{BlockTxCommitmentDigester, TxIdDigester, hash_sapling_spends},
    },
    ::transparent::{
        address::Script,
        bundle::TxIn,
        sighash::{SighashType, TransparentAuthorizingContext},
    },
    alloc::vec::Vec,
    blake2b_simd::{Hash as Blake2bHash, Params},
    core::{cell::Cell, ops::Deref},
    ff::PrimeField,
    zcash_protocol::{
        consensus::{BlockHeight, BranchId, UPGRADES_IN_ORDER},
        value::{ZatBalance, Zatoshis},
    },
    zcash_script::script,
};

#[cfg(test)]
use zcash_protocol::constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID};

#[cfg(test)]
use super::sighash_v7::v7_signature_hash;

#[cfg(test)]
pub use super::representation_tests::data;

#[cfg(test)]
pub(crate) fn native_field_validators() -> crate::transaction::parts::BundleFieldValidators<
    crate::transaction::parts::NativeTransparentFields,
    crate::transaction::parts::NativeSaplingFields,
    crate::transaction::parts::NativeOrchardFields,
    crate::transaction::parts::NativeIronwoodFields,
> {
    crate::transaction::parts::BundleFieldValidators::new(
        crate::transaction::parts::NativeTransparentFields,
        crate::transaction::parts::NativeSaplingFields,
        crate::transaction::parts::NativeOrchardFields,
        crate::transaction::parts::NativeIronwoodFields,
    )
}

#[cfg(all(not(test), feature = "test-dependencies"))]
pub mod data;

#[cfg(test)]
#[path = "digest_integrity_tests.rs"]
mod digest_integrity_tests;

#[cfg(test)]
mod legacy;

/// An empty NU7 v6 codec fixture, not a spendable transaction. The header follows ZIP 229;
/// the six zero counts encode transparent inputs/outputs, Sapling spends/outputs,
/// Orchard actions, and Ironwood actions. Expected hashes were independently calculated
/// with Python hashlib.blake2b (32-byte output), using the ZIP 244/229 digest tree:
/// header || empty transparent || empty Sapling || empty v6 Orchard || empty Ironwood.
/// With no transparent bundle, the shielded signature digest equals this transaction digest.
/// Keep these expectations identical in builds with and without the ZIP 233 opt-in.
#[test]
fn nu7_v6_encoding_and_digests_are_feature_independent() {
    const ENCODED: &str = "0600008098b684d8d90a19770000000001000000000000000000";
    const HEADER_DIGEST: &str = "199b8446da5a9247711a94527997d7e87c31dfe5e8efb4b34d020a2aee8ee1c5";
    const TX_DIGEST: &str = "78296c68a370c2e1f058d997c81c7b011c4562c52fc5ca2994ad59cd179fbe9e";
    /// The smallest nonzero expiry height, used only to distinguish header fields.
    const EXPIRY_HEIGHT: u32 = 1;
    /// A suffix owned by an enclosing stream, which transaction parsing must not consume.
    const TRAILER: &[u8] = b"next-record";

    let encoded = hex::decode(ENCODED).unwrap();
    let expected_digest = hex::decode(TX_DIGEST).unwrap();
    let data = TransactionData::<crate::transaction::parts::NativeEffectsBundles>::from_parts_v6(
        BranchId::Nu7,
        0,
        EXPIRY_HEIGHT.into(),
        None,
        None,
        None,
        None,
    );
    let digests = data.digest(TxIdDigester, &()).unwrap();
    let cached = crate::transaction::Transaction::from_effects(data, &()).unwrap();
    assert_eq!(cached.txid().as_ref().as_slice(), expected_digest);
    let data = cached.into_data();
    assert_eq!(
        digests.header_digest.as_bytes(),
        hex::decode(HEADER_DIGEST).unwrap()
    );
    assert_eq!(
        v6_signature_hash(&data, &SignableInput::Shielded, &digests, None).as_bytes(),
        expected_digest,
    );
    assert_eq!(
        PrecomputedSighashData::new_zip244_with_context(
            data,
            &(),
            &::transparent::sighash::TransparentSigningContext::new(vec![], vec![])
        )
        .unwrap()
        .signature_hash(&SignableInput::Shielded)
        .unwrap()
        .as_ref()
        .as_slice(),
        expected_digest,
    );

    let tx = TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts_v6(
        BranchId::Nu7,
        0,
        EXPIRY_HEIGHT.into(),
        None,
        None,
        None,
        None,
    )
    .freeze()
    .unwrap();
    assert_eq!(tx_bytes(&tx), encoded);
    assert_eq!(tx.txid().as_ref().as_slice(), expected_digest);

    let mut stream = encoded.clone();
    stream.extend_from_slice(TRAILER);
    let mut reader = stream.as_slice();
    let parsed = AllNativeTransaction::read(&mut reader, BranchId::Nu7).unwrap();
    assert_eq!(reader, TRAILER);
    assert_eq!(parsed.txid(), tx.txid());
    assert_eq!(tx_bytes(&parsed), encoded);
    for end in 0..encoded.len() {
        assert!(AllNativeTransaction::read(&encoded[..end], BranchId::Nu7).is_err());
    }

    {
        let explicit_zero = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_parts_v6_with_zip233(
            BranchId::Nu7,
            0,
            EXPIRY_HEIGHT.into(),
            Zatoshis::ZERO,
            None,
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();
        assert_eq!(tx_bytes(&explicit_zero), encoded);
        assert_eq!(explicit_zero.txid(), tx.txid());
        assert!(!TxVersion::V6.has_zip233(BranchId::Nu7));
    }
}

#[test]
fn effects_only_v5_preserves_effecting_anchors() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let original =
        TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts(
            TxVersion::V5,
            BranchId::Nu6_3,
            0,
            1.into(),
            None,
            None,
            Some(test_sapling_bundle(&mut runner)),
            Some(test_orchard_bundle(&mut runner)),
        )
        .unwrap();
    let effects = original.clone().into_effects().unwrap();
    assert_eq!(
        effects.sapling_bundle().unwrap().shielded_spends()[0]
            .anchor()
            .as_ref()
            .unwrap(),
        original.sapling_bundle().unwrap().shielded_spends()[0].anchor()
    );
    assert_eq!(
        effects.orchard_bundle().unwrap().anchor().as_ref().unwrap(),
        original.orchard_bundle().unwrap().anchor()
    );
    assert_eq!(
        crate::transaction::txid::to_txid(
            TxVersion::V5,
            BranchId::Nu6_3,
            &effects.txid_digests(&()).unwrap()
        )
        .unwrap(),
        original.clone().freeze().unwrap().txid(),
    );
    let cached = crate::transaction::Transaction::from_effects(effects, &()).unwrap();
    assert_eq!(cached.txid(), original.clone().freeze().unwrap().txid());
    let effects = cached.into_data();
    let expected = PrecomputedSighashData::new_zip244(
        with_test_transparent_auth(original, vec![], vec![]),
        &(),
    )
    .unwrap();
    let actual = PrecomputedSighashData::new_zip244_with_context(
        effects,
        &(),
        &::transparent::sighash::TransparentSigningContext::new(vec![], vec![]),
    )
    .unwrap();
    assert_eq!(
        actual
            .signature_hash(&SignableInput::Shielded)
            .unwrap()
            .as_ref(),
        expected
            .signature_hash(&SignableInput::Shielded)
            .unwrap()
            .as_ref()
    );
}

#[test]
fn nu7_v5_encoding_and_digests_are_feature_independent() {
    // Empty codec fixture calculated independently with Python hashlib.blake2b,
    // using the ZIP 244 header and empty transparent, Sapling, and Orchard digests.
    const ENCODED: &str = "050000800a27a726d90a197700000000010000000000000000";
    const DIGEST: &str = "328d975581fbf002206ef6f0b69fe57fb47f40ec31c59ac62c3565d4e259e128";
    /// The smallest nonzero expiry height, matching the v6 fixture.
    const EXPIRY_HEIGHT: u32 = 1;
    let data =
        TransactionData::<crate::transaction::parts::NativeBundles<TestUnauthorized>>::from_parts(
            TxVersion::V5,
            BranchId::Nu7,
            0,
            EXPIRY_HEIGHT.into(),
            None,
            None,
            None,
            None,
        )
        .unwrap();
    let expected = hex::decode(DIGEST).unwrap();
    assert_eq!(v5_shielded_sighash(&data).as_bytes(), expected);
    let tx = TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts(
        TxVersion::V5,
        BranchId::Nu7,
        0,
        EXPIRY_HEIGHT.into(),
        None,
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();
    let encoded = hex::decode(ENCODED).unwrap();
    assert_eq!(tx_bytes(&tx), encoded);
    assert_eq!(tx.txid().as_ref().as_slice(), expected);
    let mut reader = encoded.as_slice();
    assert_eq!(
        AllNativeTransaction::read(&mut reader, BranchId::Nu7)
            .unwrap()
            .txid(),
        tx.txid()
    );
    assert!(reader.is_empty());
    {
        let zero = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_parts_with_zip233(
            TxVersion::V5,
            BranchId::Nu7,
            0,
            EXPIRY_HEIGHT.into(),
            Zatoshis::ZERO,
            None,
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap();
        assert_eq!(tx_bytes(&zero), encoded);
        assert_eq!(zero.txid(), tx.txid());
    }
}

#[test]
fn freeze_rejects_nonzero_zip233_in_v5_and_v6() {
    /// The smallest unsupported nonzero amount exercises the rejection boundary.
    const NONZERO_AMOUNT: Zatoshis = Zatoshis::const_from_u64(1);
    for branch in [BranchId::Nu6_3, BranchId::Nu7] {
        for version in [TxVersion::V5, TxVersion::V6] {
            for amount in [
                NONZERO_AMOUNT,
                Zatoshis::const_from_u64(zcash_protocol::value::MAX_MONEY),
            ] {
                let data = TransactionData::<
                    crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
                >::from_parts_with_zip233(
                    version,
                    branch,
                    0,
                    0u32.into(),
                    amount,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap();
                assert_eq!(
                    data.freeze().unwrap_err().kind(),
                    corez::io::ErrorKind::InvalidInput
                );
            }
        }
    }
}
#[test]
fn tx_read_write() {
    let data = &self::data::tx_read_write::TX_READ_WRITE;
    let tx = AllNativeTransaction::read(&data[..], BranchId::Canopy).unwrap();
    assert_eq!(
        format!("{}", tx.txid()),
        "64f0bd7fe30ce23753358fe3a2dc835b8fba9c0274c4e2c54a6f73114cb55639"
    );

    let mut encoded = Vec::with_capacity(data.len());
    tx.write(&mut encoded).unwrap();
    assert_eq!(&data[..], &encoded[..]);
}

/// `AllNativeTransaction::read` parses the legacy versions through the byte layer, so
/// the v1-v3 paths must still round-trip and reproduce their SHA-256d txid.
#[test]
fn legacy_v1_to_v3_read_roundtrip() {
    use ::transparent::bundle::{Authorized, Bundle, TxOut};

    let transparent = Bundle::from_legacy_parts(
        vec![],
        vec![TxOut::new(
            Zatoshis::from_u64(1000).unwrap(),
            Script::default(),
        )],
        Authorized,
    );

    for (version, branch_id) in [
        (TxVersion::Sprout(1), BranchId::Sprout),
        (TxVersion::Sprout(2), BranchId::Sprout),
        (TxVersion::V3, BranchId::Overwinter),
    ] {
        let tx = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_parts(
            version,
            branch_id,
            0,
            BlockHeight::from(0u32),
            Some(transparent.clone()),
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap();

        let mut encoded = Vec::new();
        tx.write(&mut encoded).unwrap();
        let parsed = AllNativeTransaction::read(&encoded[..], branch_id).unwrap();
        assert_eq!(parsed.version(), version);
        assert_eq!(parsed.txid(), tx.txid());
        assert_eq!(parsed.transparent_bundle(), tx.transparent_bundle());

        let mut reserialized = Vec::new();
        parsed.write(&mut reserialized).unwrap();
        assert_eq!(reserialized, encoded);
    }
}

#[test]
#[cfg(target_pointer_width = "64")]
fn transaction_size_excludes_absent_shielded_bundles() {
    /// Upper bound on the in-memory size of a [`AllNativeTransaction`] on 64-bit targets. Shielded
    /// bundles are boxed, so an absent bundle costs one pointer; storing any of them
    /// inline would exceed this bound.
    const MAX_TRANSACTION_SIZE: usize = 168 + 2 * core::mem::size_of::<Vec<()>>();
    let max_transaction_size = MAX_TRANSACTION_SIZE
        + core::mem::size_of::<
            alloc::collections::BTreeMap<
                crate::transaction::zip248::BundleType,
                crate::transaction::bytes::V7EffectBundleBytes,
            >,
        >()
        + core::mem::size_of::<
            alloc::collections::BTreeMap<
                crate::transaction::zip248::BundleType,
                crate::transaction::bytes::V7AuthBundleBytes,
            >,
        >();

    assert!(core::mem::size_of::<AllNativeTransaction>() <= max_transaction_size);
}

#[test]
fn suggested_version_for_v5_branches_is_not_v6() {
    assert_eq!(
        TxVersion::suggested_for_branch(BranchId::Nu5),
        TxVersion::V5
    );
    assert_eq!(
        TxVersion::suggested_for_branch(BranchId::Nu6),
        TxVersion::V5
    );
    assert_eq!(
        TxVersion::suggested_for_branch(BranchId::Nu6_1),
        TxVersion::V5
    );
}

/// ZIP 248 tells wallets to use the oldest valid format, so NU8 keeps suggesting
/// V6. V7 stays valid in NU8 for callers that opt in.
#[test]
fn suggested_version_for_nu8_is_v6() {
    assert_eq!(
        TxVersion::suggested_for_branch(BranchId::Nu8),
        TxVersion::V6
    );
    assert!(TxVersion::V7.valid_in_branch(BranchId::Nu8));
}

#[test]
fn v7_validity_matches_branch_support() {
    for branch in core::iter::once(BranchId::Sprout)
        .chain(UPGRADES_IN_ORDER.iter().map(|upgrade| upgrade.branch_id()))
    {
        assert_eq!(
            TxVersion::V7.valid_in_branch(branch),
            branch.supports_v7_transactions(),
            "{branch:?}",
        );
    }
}

#[cfg(zcash_unstable = "nutachyon")]
#[test]
fn suggested_version_for_nutachyon_is_v7() {
    assert_eq!(
        TxVersion::suggested_for_branch(BranchId::NuTachyon),
        TxVersion::V7
    );
    assert!(TxVersion::V7.valid_in_branch(BranchId::NuTachyon));
}

/// Cross-checks the v7 digest tree against a separate transcription of [ZIP 248] with Python's
/// `hashlib.blake2b` (see `tests/data/zip_0248/README.md`):
///
/// ```text
/// header_digest            = BLAKE2b-256("ZTxIdHeadersH_v7",
///                              version || nVersionGroupId || nConsensusBranchId
///                                      || nExpiryHeight)               [T.1]
/// value_pool_deltas_digest = BLAKE2b-256("ZTxIdVPDeltaHash", [])        [T.2]
/// effects_bundles_digest   = BLAKE2b-256("ZTxIdEffBnd_Hash", [])        [T.3]
/// txid                     = BLAKE2b-256("ZcashTxHash_" || branch_id,
///                              header_digest || value_pool_deltas_digest
///                                            || effects_bundles_digest)
/// auth_bundles_digest      = BLAKE2b-256("ZTxAuthBnd__Hash", [])        [A.1]
/// auth_digest              = BLAKE2b-256("ZTxAuthHash_" || branch_id,
///                              auth_bundles_digest)
/// ```
///
/// These pin the personalizations, the field encodings and the shape of the
/// tree, none of which the roundtrip and consistency tests can observe.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
#[test]
fn v7_empty_transaction_matches_zip248_digests() {
    let tx = TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts_v7(
        BranchId::Nu8,
        0,
        100u32.into(),
        ZatBalance::zero(),
        |_| None,
        Zatoshis::ZERO,
        Zatoshis::ZERO,
        None,
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();

    assert_eq!(
        hex::encode(tx.txid().as_ref()),
        crate::transaction::zip248_vectors::hex("empty.txid"),
    );
    assert_eq!(
        hex::encode(tx.auth_commitment(&()).unwrap().as_bytes()),
        crate::transaction::zip248_vectors::hex("empty.auth"),
    );
}

/// As [`v7_empty_transaction_matches_zip248_digests`], for a transaction whose
/// only value pool delta is the fee. This pins [ZIP 248]'s per-entry encoding
/// of `mValuePoolDeltas` — `compactSize(bundleType) ||
/// compactSize(bundleVariant) || value` — which is specific to this format and
/// has no ZIP 244 counterpart.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
#[test]
fn v7_fee_delta_matches_zip248_digests() {
    use super::zip248;

    let mut deltas = zip248::ValuePoolDeltasBuilder::new();
    deltas.set_fee(Zatoshis::const_from_u64(10_000)).unwrap();
    let data = TransactionData::<crate::transaction::parts::NativeBundles<super::Authorized>>::from_parts_with_value_pool_deltas(
        TxVersion::V7,
        BranchId::Nu8,
        0,
        100u32.into(),
        deltas.build(),
        None,
        None,
        None,
        None,
        None,
        None,
        Default::default(),
    )
    .unwrap();
    let tx = parse_v7_fixture(data);

    assert_eq!(
        hex::encode(tx.txid().as_ref()),
        crate::transaction::zip248_vectors::hex("fee.txid"),
    );
}

/// A typed Sapling bundle with a forced value balance.
#[cfg(test)]
fn sapling_bundle_with_value_balance(
    bundle: &sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
    value_balance: ZatBalance,
) -> sapling::Bundle<sapling::bundle::Authorized, ZatBalance> {
    sapling::Bundle::from_parts(
        bundle.shielded_spends().to_vec(),
        bundle.shielded_outputs().to_vec(),
        value_balance,
        *bundle.authorization(),
    )
    .expect("the fixture has Sapling spends")
}

/// A typed transaction with no bundles and the given value pool deltas.
#[cfg(test)]
fn v7_data_with_deltas(
    value_pool_deltas: crate::transaction::zip248::ValuePoolDeltas,
    transparent_bundle: Option<
        ::transparent::bundle::Bundle<
            ::transparent::bundle::Authorized,
            zcash_protocol::value::Zatoshis,
        >,
    >,
    sapling_bundle: Option<
        ::sapling::Bundle<::sapling::bundle::Authorized, zcash_protocol::value::ZatBalance>,
    >,
    orchard_bundle: Option<
        ::orchard::Bundle<::orchard::bundle::Authorized, zcash_protocol::value::ZatBalance>,
    >,
    ironwood_bundle: Option<
        ::orchard::Bundle<::orchard::bundle::Authorized, zcash_protocol::value::ZatBalance>,
    >,
) -> crate::transaction::TransactionData<
    crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
> {
    crate::transaction::TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts_with_value_pool_deltas(
        crate::transaction::TxVersion::V7,
        zcash_protocol::consensus::BranchId::Nu8,
        0,
        zcash_protocol::consensus::BlockHeight::from_u32(100),
        value_pool_deltas,
        transparent_bundle,
        None,
        sapling_bundle,
        orchard_bundle,
        ironwood_bundle,
        None,
        Default::default(),
    )
    .unwrap()
}

/// Parses a structurally encodable V7 digest fixture without requiring balanced
/// accounting. The wire writer and parser, rather than `freeze`, validate it.
#[cfg(test)]
fn parse_v7_fixture(
    data: TransactionData<crate::transaction::parts::NativeBundles<Authorized>>,
) -> AllNativeTransaction {
    assert_eq!(data.version(), TxVersion::V7);
    let bytes = tx_bytes(&AllNativeTransaction {
        txid: crate::transaction::TxId::from_bytes([0; 32]),
        data,
    });
    AllNativeTransaction::read(bytes.as_slice(), BranchId::Nu8).unwrap()
}

/// A value pool delta map holding one entry for `bundle_type` plus an equally
/// sized fee entry, so the deltas balance with no transparent bundle.
#[cfg(test)]
fn balanced_vp(
    bundle_type: crate::transaction::zip248::BundleType,
) -> crate::transaction::zip248::ValuePoolDeltas {
    let mut vp = crate::transaction::zip248::ValuePoolDeltasBuilder::new();
    vp.insert(
        bundle_type,
        crate::transaction::zip248::BundleVariant::DEFAULT,
        zcash_protocol::value::ZatBalance::from_i64(1).unwrap(),
    )
    .unwrap();
    vp.set_fee(zcash_protocol::value::Zatoshis::const_from_u64(1))
        .unwrap();
    vp.build()
}

/// A typed bundle uses the default variant, including when no retained maps
/// are supplied.
#[test]
fn retained_v7_constructor_rejects_nondefault_value_pool_delta_for_typed_slot() {
    use crate::transaction::{
        TransactionPartsError,
        zip248::{BundleId, BundleType, BundleVariant, ValuePoolDeltasBuilder},
    };

    let mut runner = proptest::test_runner::TestRunner::default();
    let bundle = sapling_bundle_with_value_balance(
        &test_sapling_bundle(&mut runner),
        ZatBalance::from_i64(-1).unwrap(),
    );

    let mut vp = ValuePoolDeltasBuilder::new();
    let delta_variant = BundleVariant::new(1).expect("bundle variant is in range");
    vp.insert(
        BundleType::SAPLING,
        delta_variant,
        ZatBalance::from_i64(-1).unwrap(),
    )
    .unwrap();

    let error = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
        TxVersion::V7,
        BranchId::Nu8,
        0,
        100u32.into(),
        vp.build(),
        None,
        None,
        Some(bundle),
        None,
        None,
        None,
        Default::default(),
    )
    .unwrap_err();
    assert_eq!(
        error,
        TransactionPartsError::ConflictingVariant {
            bundle: BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
            delta_variant,
        },
    );
}

/// ZIP 248 has one bundle-wide Sapling anchor, so spends with different anchors
/// are unrepresentable.
#[test]
fn v7_freeze_rejects_mixed_sapling_spend_anchors() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let bundle = sapling_bundle_with_value_balance(
        &sapling_bundle_with_distinct_spend_anchors(&test_sapling_bundle(&mut runner)),
        ZatBalance::from_i64(-1).unwrap(),
    );

    let mut vp = crate::transaction::zip248::ValuePoolDeltasBuilder::new();
    vp.set(
        crate::transaction::zip248::BundleId::new(
            crate::transaction::zip248::BundleType::SAPLING,
            crate::transaction::zip248::BundleVariant::DEFAULT,
        ),
        ZatBalance::from_i64(-1).unwrap(),
    )
    .unwrap();

    let error = v7_data_with_deltas(vp.build(), None, Some(bundle), None, None)
        .freeze()
        .unwrap_err();
    assert_eq!(error.kind(), corez::io::ErrorKind::InvalidInput);
}

/// ZIP 248 omits an empty effecting bundle, but the typed transparent bundle
/// slot can hold one.
#[test]
fn v7_freeze_rejects_empty_typed_transparent_bundle() {
    let empty = transparent::Bundle::from_legacy_parts(vec![], vec![], transparent::Authorized);

    let error = v7_data_with_deltas(
        crate::transaction::zip248::ValuePoolDeltas::empty(),
        Some(empty),
        None,
        None,
        None,
    )
    .freeze()
    .unwrap_err();
    assert_eq!(error.kind(), corez::io::ErrorKind::InvalidInput);
}

/// Empty typed Sapling, Orchard, and Ironwood bundles are unrepresentable:
/// their constructors return `None` for an empty spend/output or action list,
/// so there is no typed value to freeze. The byte layer's present-empty
/// full-validation cases cover them.
#[test]
fn empty_shielded_typed_bundles_are_unrepresentable() {
    let sapling_empty = sapling::Bundle::from_parts(
        vec![],
        vec![],
        ZatBalance::zero(),
        sapling::bundle::Authorized {
            binding_sig: redjubjub::Signature::from([0; 64]),
        },
    );
    assert!(sapling_empty.is_none());
}

/// Freezing preserves encodable ZIP 233 deltas without inventing network context.
#[test]
fn v7_freeze_preserves_zip233_without_network_context() {
    use crate::transaction::zip248::{BundleType, BundleVariant, ValuePoolDeltasBuilder};

    for value in [1i64, -1] {
        let mut vp = ValuePoolDeltasBuilder::new();
        vp.insert(
            BundleType::ZIP233_NSM,
            BundleVariant::DEFAULT,
            ZatBalance::from_i64(value).unwrap(),
        )
        .unwrap();
        vp.insert(
            BundleType::FEE,
            BundleVariant::DEFAULT,
            ZatBalance::from_i64(-value).unwrap(),
        )
        .unwrap();

        let tx = v7_data_with_deltas(vp.build(), None, None, None, None)
            .freeze()
            .unwrap();
        let mut encoded = Vec::new();
        tx.write(&mut encoded).unwrap();
        let parsed = AllNativeTransaction::read(&encoded[..], BranchId::Nu8).unwrap();
        assert_eq!(parsed.txid(), tx.txid());
        assert_eq!(
            parsed
                .value_pool_deltas()
                .value_delta(BundleType::ZIP233_NSM),
            Some(ZatBalance::from_i64(value).unwrap()),
        );
    }
}

#[test]
fn nu8_defaults_to_v6() {
    assert_eq!(
        TxVersion::suggested_for_branch(BranchId::Nu8),
        TxVersion::V6
    );
    assert!(TxVersion::V6.valid_in_branch(BranchId::Nu8));
    assert!(TxVersion::V5.valid_in_branch(BranchId::Nu8));
    assert!(!TxVersion::V4.valid_in_branch(BranchId::Nu8));
}

#[test]
fn v7_is_enabled_by_nu8_and_roundtrips() {
    assert_eq!(
        TxVersion::suggested_for_branch(BranchId::Nu8),
        TxVersion::V6
    );
    assert!(TxVersion::V7.valid_in_branch(BranchId::Nu8));
    assert!(!TxVersion::V7.valid_in_branch(BranchId::Nu6_3));

    let tx = TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts_v7(
        BranchId::Nu8,
        0,
        0u32.into(),
        ZatBalance::zero(),
        |_| None,
        Zatoshis::ZERO,
        Zatoshis::ZERO,
        None,
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();

    let mut encoded = Vec::new();
    tx.write(&mut encoded).unwrap();
    assert_eq!(&encoded[..4], &(V7_TX_VERSION | (1 << 31)).to_le_bytes());
    assert_eq!(&encoded[4..8], &V7_VERSION_GROUP_ID.to_le_bytes());
    assert_eq!(&encoded[8..12], &u32::from(BranchId::Nu8).to_le_bytes());

    let decoded = AllNativeTransaction::read(&encoded[..], BranchId::Sprout).unwrap();
    assert_eq!(decoded.version(), TxVersion::V7);
    assert_eq!(decoded.consensus_branch_id(), BranchId::Nu8);
    let mut reencoded = Vec::new();
    decoded.write(&mut reencoded).unwrap();
    assert_eq!(reencoded, encoded);
}

#[test]
fn v4_transactions_remain_valid_in_nu6_3() {
    assert!(TxVersion::V4.valid_in_branch(BranchId::Nu6_3));
}

#[test]
fn v5_auth_commitment_in_nu6_3_does_not_include_ironwood_digest() {
    fn empty_hash(personal: &[u8; 16]) -> Blake2bHash {
        Params::new().hash_length(32).personal(personal).hash(&[])
    }

    let mut personal = [0; 16];
    personal[..12].copy_from_slice(b"ZTxAuthHash_");
    personal[12..].copy_from_slice(&u32::from(BranchId::Nu6_3).to_le_bytes());

    let mut expected = Params::new().hash_length(32).personal(&personal).to_state();
    expected.update(empty_hash(b"ZTxAuthTransHash").as_bytes());
    expected.update(empty_hash(b"ZTxAuthSapliHash").as_bytes());
    expected.update(empty_hash(b"ZTxAuthOrchaHash").as_bytes());

    let tx = TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts(
        TxVersion::V5,
        BranchId::Nu6_3,
        0,
        0u32.into(),
        None,
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();

    assert_eq!(tx.auth_commitment(&()).unwrap(), expected.finalize());
}

#[test]
fn v6_empty_auth_commitment_uses_v6_shielded_personalizations() {
    fn empty_hash(personal: &[u8; 16]) -> Blake2bHash {
        Params::new().hash_length(32).personal(personal).hash(&[])
    }

    let mut personal = [0; 16];
    personal[..12].copy_from_slice(b"ZTxAuthHash_");
    personal[12..].copy_from_slice(&u32::from(BranchId::Nu6_3).to_le_bytes());

    let mut expected = Params::new().hash_length(32).personal(&personal).to_state();
    expected.update(empty_hash(b"ZTxAuthTransHash").as_bytes());
    expected.update(empty_hash(b"ZTxAuthSapliH_v6").as_bytes());
    expected.update(empty_hash(b"ZTxAuthOrchaH_v6").as_bytes());
    expected.update(empty_hash(b"ZTxAuthIrnwdH_v6").as_bytes());

    let tx = TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts_v6(BranchId::Nu6_3, 0, 0u32.into(), None, None, None, None)
    .freeze()
    .unwrap();

    assert_eq!(tx.auth_commitment(&()).unwrap(), expected.finalize());
}

#[test]
fn v6_empty_orchard_txid_uses_v6_orchard_personalization() {
    fn empty_hash(personal: &[u8; 16]) -> Blake2bHash {
        Params::new().hash_length(32).personal(personal).hash(&[])
    }

    let tx_data = TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts_v6(BranchId::Nu6_3, 0, 0u32.into(), None, None, None, None);
    let txid_parts = tx_data.digest(TxIdDigester, &()).unwrap();
    let tx = tx_data.freeze().unwrap();

    assert!(txid_parts.orchard_digest.is_none());
    assert!(txid_parts.ironwood_digest.is_none());

    let mut personal = [0; 16];
    personal[..12].copy_from_slice(b"ZcashTxHash_");
    personal[12..].copy_from_slice(&u32::from(BranchId::Nu6_3).to_le_bytes());

    let mut expected = Params::new().hash_length(32).personal(&personal).to_state();
    expected.update(txid_parts.header_digest.as_bytes());
    expected.update(empty_hash(b"ZTxIdTranspaHash").as_bytes());
    expected.update(empty_hash(b"ZTxIdSaplingHash").as_bytes());
    expected.update(empty_hash(b"ZTxIdOrchardH_v6").as_bytes());
    expected.update(empty_hash(b"ZTxIdIronwd_H_v6").as_bytes());

    let expected = expected.finalize();
    assert_eq!(&tx.txid().as_ref()[..], expected.as_bytes());
}

#[test]
fn v6_branch_reconstruction_preserves_ironwood_bundle() {
    use proptest::test_runner::TestRunner;

    let mut runner = TestRunner::default();
    let ironwood_bundle = test_ironwood_bundle(&mut runner);
    let tx = TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts_v6(
        BranchId::Nu6_3,
        0,
        1u32.into(),
        None,
        None,
        None,
        Some(ironwood_bundle),
    )
    .freeze()
    .unwrap();

    let original_txid = tx.txid();
    let mut tx_bytes = vec![];
    tx.write(&mut tx_bytes).unwrap();

    let tx_data = AllNativeTransaction::read(&tx_bytes[..], BranchId::Sprout)
        .unwrap()
        .into_data();

    let legacy_rebuilt = TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts(
        tx_data.version(),
        tx_data.consensus_branch_id(),
        tx_data.lock_time(),
        tx_data.expiry_height(),
        tx_data.transparent_bundle().cloned(),
        tx_data.sprout_bundle().cloned(),
        tx_data.sapling_bundle().cloned(),
        tx_data.orchard_bundle().cloned(),
    )
    .unwrap()
    .freeze()
    .unwrap();
    assert!(legacy_rebuilt.ironwood_bundle().is_none());
    assert_ne!(legacy_rebuilt.txid(), original_txid);

    let rebuilt = TransactionData::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::from_parts_v6(
        tx_data.consensus_branch_id(),
        tx_data.lock_time(),
        tx_data.expiry_height(),
        tx_data.transparent_bundle().cloned(),
        tx_data.sapling_bundle().cloned(),
        tx_data.orchard_bundle().cloned(),
        tx_data.ironwood_bundle().cloned(),
    )
    .freeze()
    .unwrap();

    assert!(rebuilt.ironwood_bundle().is_some());
    assert_eq!(rebuilt.txid(), original_txid);
}

#[cfg(test)]
fn test_anchor(byte: u8) -> orchard::Anchor {
    let mut bytes = [0u8; 32];
    bytes[0] = byte;
    orchard::Anchor::from_bytes(bytes).unwrap()
}

#[cfg(test)]
fn test_orchard_bundle(
    runner: &mut proptest::test_runner::TestRunner,
) -> orchard::Bundle<orchard::bundle::Authorized, ZatBalance> {
    use proptest::strategy::ValueTree;

    let bundle = crate::transaction::components::orchard::testing::arb_bundle(1)
        .new_tree(runner)
        .unwrap()
        .current();
    crate::transaction::components::orchard::testing::rebuild_with_version(
        bundle,
        orchard::bundle::BundleVersion::orchard_v3(),
    )
}

#[cfg(test)]
fn test_ironwood_bundle(
    runner: &mut proptest::test_runner::TestRunner,
) -> orchard::Bundle<orchard::bundle::Authorized, ZatBalance> {
    use proptest::strategy::ValueTree;

    let bundle = crate::transaction::components::orchard::testing::arb_bundle(1)
        .new_tree(runner)
        .unwrap()
        .current();
    crate::transaction::components::orchard::testing::rebuild_with_version(
        bundle,
        orchard::bundle::BundleVersion::ironwood_v3(),
    )
}

#[cfg(test)]
fn bundle_with_anchor(
    bundle: &orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
    anchor: orchard::Anchor,
) -> orchard::Bundle<orchard::bundle::Authorized, ZatBalance> {
    orchard::Bundle::try_from_parts(
        bundle.actions().clone(),
        *bundle.flags(),
        *bundle.value_balance(),
        anchor,
        bundle.authorization().clone(),
        bundle.bundle_version(),
    )
    .unwrap()
}

#[cfg(test)]
fn bundle_with_flags(
    bundle: &orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
    flags: u8,
) -> orchard::Bundle<orchard::bundle::Authorized, ZatBalance> {
    orchard::Bundle::try_from_parts(
        bundle.actions().clone(),
        orchard::bundle::Flags::from_byte(flags, bundle.bundle_version())
            .expect("the flag byte is representable under the bundle version"),
        *bundle.value_balance(),
        *bundle.anchor(),
        bundle.authorization().clone(),
        bundle.bundle_version(),
    )
    .expect("the flag byte is representable under the bundle version")
}

/// Returns `bundle` with its value balance replaced by `balance`.
#[cfg(test)]
fn sapling_with_balance(
    bundle: &sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
    balance: ZatBalance,
) -> sapling::Bundle<sapling::bundle::Authorized, ZatBalance> {
    sapling::Bundle::from_parts(
        bundle.shielded_spends().to_vec(),
        bundle.shielded_outputs().to_vec(),
        balance,
        *bundle.authorization(),
    )
    .expect("a bundle with spends or outputs has a typed representation")
}

#[cfg(test)]
fn orchard_with_balance(
    bundle: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
    balance: ZatBalance,
) -> orchard::Bundle<orchard::bundle::Authorized, ZatBalance> {
    orchard::Bundle::try_from_parts(
        bundle.actions().clone(),
        *bundle.flags(),
        balance,
        *bundle.anchor(),
        bundle.authorization().clone(),
        bundle.bundle_version(),
    )
    .unwrap()
}

#[cfg(test)]
mod v7_balance_tests {
    use alloc::collections::BTreeMap;
    use proptest::test_runner::TestRunner;
    use zcash_protocol::value::{BalanceError, MAX_BALANCE, MAX_MONEY};

    use super::{
        AllNativeTransaction, Authorized, BranchId, Script, TransactionData, TxIn, TxVersion,
        ZatBalance, Zatoshis, bundle_with_flags, orchard_with_balance, test_ironwood_bundle,
        test_orchard_bundle, transparent,
    };
    use crate::transaction::{TransactionBalanceError, zip248::BundleType};

    /// Largest valid signed monetary balance.
    const MAX: ZatBalance = ZatBalance::const_from_i64(MAX_BALANCE);
    /// Both shielded input and output sides are enabled.
    const SPENDS_AND_OUTPUTS: u8 = 0b11;

    fn construct(
        transparent_balance: ZatBalance,
        orchard_balance: ZatBalance,
        ironwood_balance: ZatBalance,
        zip233_amount: Zatoshis,
        fee: Option<Zatoshis>,
    ) -> Result<
        TransactionData<crate::transaction::parts::NativeBundles<Authorized>>,
        TransactionBalanceError,
    > {
        let mut runner = TestRunner::deterministic();
        let orchard = orchard_with_balance(
            bundle_with_flags(&test_orchard_bundle(&mut runner), SPENDS_AND_OUTPUTS),
            orchard_balance,
        );
        let ironwood = orchard_with_balance(
            bundle_with_flags(&test_ironwood_bundle(&mut runner), SPENDS_AND_OUTPUTS),
            ironwood_balance,
        );
        let transparent = Some(transparent::Bundle::from_legacy_parts(
            vec![TxIn::from_parts(
                transparent::OutPoint::new([1; 32], 0),
                Script::default(),
                u32::MAX,
            )],
            vec![],
            transparent::Authorized,
        ));
        let expiry_height = 100.into();
        if let Some(fee) = fee {
            TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_v7(
                BranchId::Nu8,
                0,
                expiry_height,
                transparent_balance,
                |_| Zatoshis::try_from(transparent_balance).ok(),
                zip233_amount,
                fee,
                transparent,
                None,
                Some(orchard),
                Some(ironwood),
            )
        } else {
            TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_v7_balanced(
                BranchId::Nu8,
                0,
                expiry_height,
                transparent_balance,
                |_| Zatoshis::try_from(transparent_balance).ok(),
                zip233_amount,
                transparent,
                None,
                Some(orchard),
                Some(ironwood),
            )
        }
    }

    #[test]
    fn v7_accounting_accepts_offsetting_deltas() {
        let max_fee = Zatoshis::const_from_u64(MAX_MONEY);
        for fee in [None, Some(max_fee)] {
            let data = construct(MAX, MAX, -MAX, Zatoshis::ZERO, fee).unwrap();
            assert_eq!(data.fee_amount(), Some(max_fee));
            let tx = data.freeze().unwrap();
            assert_eq!(tx.check_v7_consensus_rules(), Ok(()));
        }
    }

    #[test]
    fn v7_accounting_derived_fee_checks_only_the_final_range() {
        for (transparent, orchard, ironwood, expected) in [
            (
                ZatBalance::zero(),
                ZatBalance::zero(),
                ZatBalance::const_from_i64(-1),
                Err(BalanceError::Underflow),
            ),
            (
                MAX,
                ZatBalance::const_from_i64(1),
                ZatBalance::zero(),
                Err(BalanceError::Overflow),
            ),
            (MAX, -MAX, ZatBalance::zero(), Ok(Zatoshis::ZERO)),
            (
                ZatBalance::const_from_i64(7),
                ZatBalance::const_from_i64(11),
                ZatBalance::const_from_i64(-5),
                Ok(Zatoshis::const_from_u64(13)),
            ),
        ] {
            assert_eq!(
                construct(transparent, orchard, ironwood, Zatoshis::ZERO, None)
                    .map(|data| data.fee_amount().unwrap_or(Zatoshis::ZERO)),
                expected.map_err(TransactionBalanceError::FeeOutOfRange),
                "{transparent:?}, {orchard:?}, {ironwood:?}",
            );
        }
    }

    #[test]
    fn v7_accounting_can_offset_zip233_and_fee_above_the_single_delta_limit() {
        let max_amount = Zatoshis::const_from_u64(MAX_MONEY);
        for fee in [None, Some(max_amount)] {
            let data = construct(MAX, MAX, ZatBalance::zero(), max_amount, fee).unwrap();
            assert_eq!(data.fee_amount(), Some(max_amount));
            assert_eq!(data.value_pool_deltas().zip233_amount(), Some(max_amount));
        }
    }

    #[test]
    fn v7_accounting_records_transparent_shielded_zip233_and_fee_deltas() {
        let transparent = ZatBalance::const_from_i64(7);
        let orchard = ZatBalance::const_from_i64(11);
        let ironwood = ZatBalance::const_from_i64(-5);
        let zip233 = Zatoshis::const_from_u64(3);
        let fee = Zatoshis::const_from_u64(10);
        for fee_arg in [None, Some(fee)] {
            let tx = construct(transparent, orchard, ironwood, zip233, fee_arg)
                .unwrap()
                .freeze()
                .unwrap();
            let mut bytes = vec![];
            tx.write(&mut bytes).unwrap();
            let tx = AllNativeTransaction::read(bytes.as_slice(), BranchId::Nu8).unwrap();
            let deltas = tx.value_pool_deltas();
            for (bundle, expected) in [
                (BundleType::TRANSPARENT, transparent),
                (BundleType::ORCHARD, orchard),
                (BundleType::IRONWOOD, ironwood),
                (BundleType::ZIP233_NSM, -zip233),
                (BundleType::FEE, -fee),
            ] {
                assert_eq!(deltas.value_delta(bundle), Some(expected));
            }
            assert_eq!(tx.check_v7_consensus_rules(), Ok(()));
        }
    }

    #[test]
    fn v7_accounting_checks_referenced_input_values() {
        let one = Zatoshis::const_from_u64(1);
        let max = Zatoshis::const_from_u64(MAX_MONEY);
        for input_count in [1, 2] {
            for fee in [Some(one), None] {
                let transparent = Some(transparent::Bundle::from_legacy_parts(
                    (0..input_count)
                        .map(|index| {
                            TxIn::from_parts(
                                transparent::OutPoint::new([1; 32], index),
                                Script::default(),
                                u32::MAX,
                            )
                        })
                        .collect(),
                    vec![transparent::TxOut::new(max, Script::default())],
                    transparent::Authorized,
                ));
                let result = if let Some(fee) = fee {
                    TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_v7(
                        BranchId::Nu8,
                        0,
                        100.into(),
                        ZatBalance::from(one),
                        |prevout| Some(if prevout.n() == 0 { max } else { one }),
                        Zatoshis::ZERO,
                        fee,
                        transparent,
                        None,
                        None,
                        None,
                    )
                } else {
                    TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_v7_balanced(
                        BranchId::Nu8,
                        0,
                        100.into(),
                        ZatBalance::from(one),
                        |prevout| Some(if prevout.n() == 0 { max } else { one }),
                        Zatoshis::ZERO,
                        transparent,
                        None,
                        None,
                        None,
                    )
                };
                if input_count == 1 {
                    assert!(matches!(
                        result,
                        Err(TransactionBalanceError::TransparentBalanceMismatch)
                    ));
                } else {
                    assert_eq!(result.unwrap().fee_amount(), Some(one));
                }
            }
        }
    }

    #[test]
    fn v7_accounting_lookup_is_keyed_by_outpoint() {
        let first = transparent::OutPoint::new([1; 32], 0);
        let second = transparent::OutPoint::new([2; 32], 1);
        let inputs = [
            (first.clone(), Zatoshis::const_from_u64(4)),
            (second.clone(), Zatoshis::const_from_u64(6)),
        ];
        let outputs = Zatoshis::const_from_u64(5);
        let bundle = transparent::Bundle::from_legacy_parts(
            [first.clone(), second.clone()]
                .into_iter()
                .map(|prevout| TxIn::from_parts(prevout, Script::default(), u32::MAX))
                .collect(),
            vec![transparent::TxOut::new(outputs, Script::default())],
            transparent::Authorized,
        );
        let wrong = transparent::OutPoint::new([3; 32], 1);
        for derive_fee in [false, true] {
            for (prevouts, claimed, expected) in [
                (BTreeMap::from(inputs.clone()), 5, Ok(())),
                (
                    BTreeMap::from(inputs.clone()),
                    6,
                    Err(TransactionBalanceError::TransparentBalanceMismatch),
                ),
                (
                    BTreeMap::from([inputs[0].clone()]),
                    5,
                    Err(TransactionBalanceError::UnknownTransparentInput { index: 1 }),
                ),
                (
                    BTreeMap::from([inputs[0].clone(), (wrong.clone(), inputs[1].1)]),
                    5,
                    Err(TransactionBalanceError::UnknownTransparentInput { index: 1 }),
                ),
            ] {
                let lookup = |prevout: &transparent::OutPoint| prevouts.get(prevout).copied();
                let balance = ZatBalance::const_from_i64(claimed);
                let result = if derive_fee {
                    TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_v7_balanced(
                        BranchId::Nu8,
                        0,
                        100.into(),
                        balance,
                        lookup,
                        Zatoshis::ZERO,
                        Some(bundle.clone()),
                        None,
                        None,
                        None,
                    )
                } else {
                    TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_v7(
                        BranchId::Nu8,
                        0,
                        100.into(),
                        balance,
                        lookup,
                        Zatoshis::ZERO,
                        Zatoshis::from_nonnegative_i64(claimed).unwrap(),
                        Some(bundle.clone()),
                        None,
                        None,
                        None,
                    )
                };
                assert_eq!(result.map(|_| ()), expected);
            }
        }
    }

    #[test]
    fn v7_accounting_rejects_inconsistent_parts() {
        let zip233 = Zatoshis::const_from_u64(3);
        let fee = Zatoshis::const_from_u64(10);
        assert!(matches!(
            construct(
                ZatBalance::const_from_i64(7),
                ZatBalance::const_from_i64(11),
                ZatBalance::const_from_i64(-5),
                Zatoshis::ZERO,
                Some(fee),
            ),
            Err(TransactionBalanceError::ValueImbalance)
        ));
        assert!(matches!(
            TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_v7(
                BranchId::Nu8,
                0,
                100.into(),
                ZatBalance::from(fee),
                |_| None,
                Zatoshis::ZERO,
                fee,
                None,
                None,
                None,
                None,
            ),
            Err(TransactionBalanceError::TransparentBalanceMismatch)
        ));
        let outputs = Some(transparent::Bundle::from_legacy_parts(
            vec![],
            vec![transparent::TxOut::new(zip233, Script::default())],
            transparent::Authorized,
        ));
        assert!(matches!(
            TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_v7(
                BranchId::Nu8,
                0,
                100.into(),
                ZatBalance::zero(),
                |_| None,
                Zatoshis::ZERO,
                Zatoshis::ZERO,
                outputs,
                None,
                None,
                None,
            ),
            Err(TransactionBalanceError::TransparentBalanceMismatch)
        ));
        assert!(matches!(
            TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                100.into(),
                None,
                None,
                None,
                None
            ),
            Err(TransactionBalanceError::V7AccountingRequired)
        ));
    }
}

#[test]
fn legacy_bundle_mapping_refreshes_shielded_deltas() {
    /// Distinct nonzero balances make stale derived entries observable.
    const ORIGINAL_BALANCE: ZatBalance = ZatBalance::const_from_i64(7);
    const REPLACEMENT_BALANCE: ZatBalance = ZatBalance::const_from_i64(11);
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let sapling = test_sapling_bundle(&mut runner);
    let orchard = test_orchard_bundle(&mut runner);
    let ironwood = test_ironwood_bundle(&mut runner);
    let with_sapling_balance =
        |bundle: sapling::Bundle<sapling::bundle::Authorized, ZatBalance>, balance| {
            sapling::Bundle::from_parts(
                bundle.shielded_spends().to_vec(),
                bundle.shielded_outputs().to_vec(),
                balance,
                *bundle.authorization(),
            )
            .unwrap()
        };
    for version in [TxVersion::V4, TxVersion::V5, TxVersion::V6] {
        let original = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_deriving_shielded_deltas(
            version,
            BranchId::Nu7,
            0,
            0u32.into(),
            Zatoshis::ZERO,
            None,
            None,
            Some(with_sapling_balance(sapling.clone(), ORIGINAL_BALANCE)),
            (version != TxVersion::V4)
                .then(|| orchard_with_balance(orchard.clone(), ORIGINAL_BALANCE)),
            (version == TxVersion::V6)
                .then(|| orchard_with_balance(ironwood.clone(), ORIGINAL_BALANCE)),
        );
        for balance in [None, Some(REPLACEMENT_BALANCE)] {
            let map_sapling =
                |bundle: Option<sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>| {
                    bundle.and_then(|b| balance.map(|v| with_sapling_balance(b, v)))
                };
            let map_orchard =
                |bundle: Option<orchard::Bundle<orchard::bundle::Authorized, ZatBalance>>| {
                    bundle.and_then(|b| balance.map(|v| orchard_with_balance(b, v)))
                };
            let try_mapped = original
                .clone()
                .try_map_bundles::<crate::transaction::parts::NativeBundles<Authorized>, ()>(
                    None,
                    Ok,
                    Ok,
                    |b| Ok(map_sapling(b)),
                    |b| Ok(map_orchard(b)),
                    |b| Ok(map_orchard(b)),
                )
                .unwrap();
            {
                let data = try_mapped;
                assert_eq!(
                    data.value_pool_deltas()
                        .value_delta(crate::transaction::zip248::BundleType::SAPLING),
                    balance
                );
                assert_eq!(
                    data.value_pool_deltas()
                        .value_delta(crate::transaction::zip248::BundleType::ORCHARD),
                    (version != TxVersion::V4).then_some(balance).flatten()
                );
                assert_eq!(
                    data.value_pool_deltas()
                        .value_delta(crate::transaction::zip248::BundleType::IRONWOOD),
                    (version == TxVersion::V6).then_some(balance).flatten()
                );
                let tx = data.freeze().unwrap();
                let encoded = tx_bytes(&tx);
                let parsed = AllNativeTransaction::read(&encoded[..], BranchId::Nu7).unwrap();
                assert_eq!(
                    parsed.value_pool_deltas().iter().collect::<Vec<_>>(),
                    tx.value_pool_deltas().iter().collect::<Vec<_>>()
                );
                assert_eq!(tx_bytes(&parsed), encoded);
            }
        }
    }
}

#[test]
fn legacy_streaming_writers_borrow_proof_and_scripts() {
    struct BorrowedPayloads<'a> {
        proof: &'a [u8],
        script: &'a [u8],
        saw_proof: bool,
        saw_script: bool,
    }
    impl corez::io::Write for BorrowedPayloads<'_> {
        fn write(&mut self, bytes: &[u8]) -> corez::io::Result<usize> {
            if bytes == self.proof {
                assert_eq!(bytes.as_ptr(), self.proof.as_ptr());
                self.saw_proof = true;
            }
            if bytes == self.script {
                assert_eq!(bytes.as_ptr(), self.script.as_ptr());
                self.saw_script = true;
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> corez::io::Result<()> {
            Ok(())
        }
    }

    let mut runner = proptest::test_runner::TestRunner::deterministic();
    for version in [TxVersion::V5, TxVersion::V6] {
        let tx = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_parts_deriving_shielded_deltas(
            version,
            BranchId::Nu7,
            0,
            0u32.into(),
            Zatoshis::ZERO,
            Some(transparent::Bundle::from_legacy_parts(
                vec![TxIn::from_parts(
                    transparent::OutPoint::NULL,
                    Script(script::Code(vec![0x51; 253])),
                    u32::MAX,
                )],
                vec![],
                transparent::Authorized,
            )),
            None,
            Some(test_sapling_bundle(&mut runner)),
            Some(test_orchard_bundle(&mut runner)),
            None,
        )
        .freeze()
        .unwrap();
        let mut writer = BorrowedPayloads {
            proof: tx
                .orchard_bundle()
                .unwrap()
                .authorization()
                .proof()
                .as_ref(),
            script: &tx.transparent_bundle().unwrap().vin()[0].script_sig().0.0,
            saw_proof: false,
            saw_script: false,
        };
        tx.write(&mut writer).unwrap();
        assert!(writer.saw_proof);
        assert!(writer.saw_script);
    }
}

#[cfg(test)]
fn test_sapling_anchor(byte: u8) -> bls12_381::Scalar {
    bls12_381::Scalar::from(u64::from(byte))
}

#[cfg(test)]
fn test_sapling_bundle(
    runner: &mut proptest::test_runner::TestRunner,
) -> sapling::Bundle<sapling::bundle::Authorized, ZatBalance> {
    use proptest::strategy::ValueTree;

    let bundle_strategy =
        crate::transaction::components::sapling::testing::arb_bundle_for_version(TxVersion::V6);

    for _ in 0..100 {
        if let Some(bundle) = bundle_strategy.new_tree(runner).unwrap().current()
            && !bundle.shielded_spends().is_empty()
        {
            // All spends in a Sapling bundle share one anchor, but the
            // strategy generates each spend's anchor independently. Normalize
            // them so the bundle is structurally valid.
            let anchor = *bundle.shielded_spends()[0].anchor();
            return sapling_bundle_with_anchor(&bundle, anchor);
        }
    }

    panic!("Sapling bundle strategy should generate a bundle with spends");
}

#[cfg(test)]
fn test_sapling_output_only_bundle(
    runner: &mut proptest::test_runner::TestRunner,
) -> sapling::Bundle<sapling::bundle::Authorized, ZatBalance> {
    use proptest::strategy::ValueTree;

    let bundle_strategy =
        crate::transaction::components::sapling::testing::arb_bundle_for_version(TxVersion::V6);

    for _ in 0..1000 {
        if let Some(bundle) = bundle_strategy.new_tree(runner).unwrap().current()
            && bundle.shielded_spends().is_empty()
            && !bundle.shielded_outputs().is_empty()
        {
            return bundle;
        }
    }

    panic!("Sapling bundle strategy should generate an output-only bundle");
}

#[cfg(test)]
fn sapling_bundle_with_distinct_spend_anchors(
    bundle: &sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
) -> sapling::Bundle<sapling::bundle::Authorized, ZatBalance> {
    let mut spends: Vec<_> = bundle.shielded_spends().to_vec();
    if spends.len() < 2 {
        spends.push(spends[0].clone());
    }
    let spends = spends
        .iter()
        .enumerate()
        .map(|(index, spend)| {
            sapling::bundle::SpendDescription::from_parts(
                spend.cv().clone(),
                test_sapling_anchor(index as u8 + 1),
                *spend.nullifier(),
                *spend.rk(),
                *spend.zkproof(),
                *spend.spend_auth_sig(),
            )
        })
        .collect();

    sapling::Bundle::from_parts(
        spends,
        bundle.shielded_outputs().to_vec(),
        *bundle.value_balance(),
        *bundle.authorization(),
    )
    .expect("the fixture has Sapling spends")
}

#[cfg(test)]
fn sapling_bundle_with_anchor(
    bundle: &sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
    anchor: bls12_381::Scalar,
) -> sapling::Bundle<sapling::bundle::Authorized, ZatBalance> {
    let spends = bundle
        .shielded_spends()
        .iter()
        .map(|spend| {
            sapling::bundle::SpendDescription::from_parts(
                spend.cv().clone(),
                anchor,
                *spend.nullifier(),
                *spend.rk(),
                *spend.zkproof(),
                *spend.spend_auth_sig(),
            )
        })
        .collect();

    sapling::Bundle::from_parts(
        spends,
        bundle.shielded_outputs().to_vec(),
        *bundle.value_balance(),
        *bundle.authorization(),
    )
    .expect("test bundle has Sapling spends")
}

#[cfg(test)]
fn tx_bytes(tx: &AllNativeTransaction) -> Vec<u8> {
    let mut encoded = Vec::new();
    tx.write(&mut encoded).unwrap();
    encoded
}

#[cfg(test)]
fn v5_tx_with_orchard_bundle(
    orchard_bundle: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
) -> AllNativeTransaction {
    TransactionData::<crate::transaction::parts::NativeBundles<crate::transaction::Authorized>>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        1u32.into(),
        None,
        None,
        None,
        Some(orchard_bundle),
    )
    .unwrap()
    .freeze()
    .unwrap()
}

#[cfg(test)]
fn v5_tx_data_with_orchard_bundle(
    orchard_bundle: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
) -> TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>> {
    TransactionData::<crate::transaction::parts::NativeBundles<TestUnauthorized>>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        1u32.into(),
        None,
        None,
        None,
        Some(orchard_bundle),
    )
    .unwrap()
}

#[cfg(test)]
fn v5_tx_with_sapling_bundle(
    sapling_bundle: sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
) -> AllNativeTransaction {
    TransactionData::<crate::transaction::parts::NativeBundles<crate::transaction::Authorized>>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        1u32.into(),
        None,
        None,
        Some(sapling_bundle),
        None,
    )
    .unwrap()
    .freeze()
    .unwrap()
}

#[cfg(test)]
fn v5_tx_data_with_sapling_bundle(
    sapling_bundle: sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
) -> TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>> {
    TransactionData::<crate::transaction::parts::NativeBundles<TestUnauthorized>>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        1u32.into(),
        None,
        None,
        Some(sapling_bundle),
        None,
    )
    .unwrap()
}

/// Clears the cross-address flag on an Orchard bundle (preserving spends/outputs)
/// so it is representable in a v6 Orchard slot ([`orchard::bundle::BundleVersion::orchard_v3`],
/// which forbids cross-address transfers; cross-address is Ironwood-only).
#[cfg(test)]
fn disable_cross_address(
    bundle: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
) -> orchard::Bundle<orchard::bundle::Authorized, ZatBalance> {
    let byte = u8::from(bundle.flags().spends_enabled())
        | (u8::from(bundle.flags().outputs_enabled()) << 1);
    let flags =
        orchard::bundle::Flags::from_byte(byte, orchard::bundle::BundleVersion::orchard_v3())
            .unwrap();
    orchard::Bundle::try_from_parts(
        bundle.actions().clone(),
        flags,
        *bundle.value_balance(),
        *bundle.anchor(),
        bundle.authorization().clone(),
        orchard::bundle::BundleVersion::orchard_v3(),
    )
    .unwrap()
}

#[cfg(test)]
fn v6_tx_with_orchard_bundle(
    orchard_bundle: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
) -> AllNativeTransaction {
    TransactionData::<crate::transaction::parts::NativeBundles<crate::transaction::Authorized>>::from_parts_v6(
        BranchId::Nu6_3,
        0,
        1u32.into(),
        None,
        None,
        Some(disable_cross_address(orchard_bundle)),
        None,
    )
    .freeze()
    .unwrap()
}

#[cfg(test)]
fn v6_tx_with_sapling_bundle(
    sapling_bundle: sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
) -> AllNativeTransaction {
    TransactionData::<crate::transaction::parts::NativeBundles<crate::transaction::Authorized>>::from_parts_v6(
        BranchId::Nu6_3,
        0,
        1u32.into(),
        None,
        Some(sapling_bundle),
        None,
        None,
    )
    .freeze()
    .unwrap()
}

#[cfg(test)]
fn v6_tx_data_with_sapling_bundle(
    sapling_bundle: sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
) -> TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>> {
    TransactionData::<crate::transaction::parts::NativeBundles<TestUnauthorized>>::from_parts_v6(
        BranchId::Nu6_3,
        0,
        1u32.into(),
        None,
        Some(sapling_bundle),
        None,
        None,
    )
}

#[cfg(test)]
fn v6_tx_data_with_orchard_bundle(
    orchard_bundle: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
) -> TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>> {
    TransactionData::<crate::transaction::parts::NativeBundles<TestUnauthorized>>::from_parts_v6(
        BranchId::Nu6_3,
        0,
        1u32.into(),
        None,
        None,
        Some(disable_cross_address(orchard_bundle)),
        None,
    )
}

#[cfg(test)]
fn v6_tx_with_ironwood_bundle(
    ironwood_bundle: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
) -> AllNativeTransaction {
    TransactionData::<crate::transaction::parts::NativeBundles<crate::transaction::Authorized>>::from_parts_v6(
        BranchId::Nu6_3,
        0,
        1u32.into(),
        None,
        None,
        None,
        Some(ironwood_bundle),
    )
    .freeze()
    .unwrap()
}

#[cfg(test)]
fn v6_tx_data_with_ironwood_bundle(
    ironwood_bundle: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
) -> TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>> {
    TransactionData::<crate::transaction::parts::NativeBundles<TestUnauthorized>>::from_parts_v6(
        BranchId::Nu6_3,
        0,
        1u32.into(),
        None,
        None,
        None,
        Some(ironwood_bundle),
    )
}

#[cfg(test)]
fn v5_shielded_sighash(
    tx_data: &TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>>,
) -> Blake2bHash {
    let txid_parts = tx_data.digest(TxIdDigester, &()).unwrap();
    v5_signature_hash(tx_data, &SignableInput::Shielded, &txid_parts, None)
}

#[cfg(test)]
fn v6_shielded_sighash(
    tx_data: &TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>>,
) -> Blake2bHash {
    let txid_parts = tx_data.digest(TxIdDigester, &()).unwrap();
    v6_signature_hash(tx_data, &SignableInput::Shielded, &txid_parts, None)
}

#[test]
fn v6_orchard_anchor_changes_auth_commitment_not_txid_or_sighash() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let bundle = test_orchard_bundle(&mut runner);

    let bundle_a = bundle_with_anchor(&bundle, test_anchor(1));
    let bundle_b = bundle_with_anchor(&bundle, test_anchor(2));
    let tx_data_a = v6_tx_data_with_orchard_bundle(bundle_a.clone());
    let tx_data_b = v6_tx_data_with_orchard_bundle(bundle_b.clone());
    let tx_a = v6_tx_with_orchard_bundle(bundle_a);
    let tx_b = v6_tx_with_orchard_bundle(bundle_b);

    assert_ne!(tx_bytes(&tx_a), tx_bytes(&tx_b));
    assert_eq!(tx_a.txid(), tx_b.txid());
    assert_eq!(
        v6_shielded_sighash(&tx_data_a),
        v6_shielded_sighash(&tx_data_b)
    );
    assert_ne!(
        tx_a.auth_commitment(&()).unwrap(),
        tx_b.auth_commitment(&()).unwrap()
    );
}

#[test]
fn v6_ironwood_anchor_changes_auth_commitment_not_txid_or_sighash() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let bundle = test_ironwood_bundle(&mut runner);

    let bundle_a = bundle_with_anchor(&bundle, test_anchor(1));
    let bundle_b = bundle_with_anchor(&bundle, test_anchor(2));
    let tx_data_a = v6_tx_data_with_ironwood_bundle(bundle_a.clone());
    let tx_data_b = v6_tx_data_with_ironwood_bundle(bundle_b.clone());
    let tx_a = v6_tx_with_ironwood_bundle(bundle_a);
    let tx_b = v6_tx_with_ironwood_bundle(bundle_b);

    assert_ne!(tx_bytes(&tx_a), tx_bytes(&tx_b));
    assert_eq!(tx_a.txid(), tx_b.txid());
    assert_eq!(
        v6_shielded_sighash(&tx_data_a),
        v6_shielded_sighash(&tx_data_b)
    );
    assert_ne!(
        tx_a.auth_commitment(&()).unwrap(),
        tx_b.auth_commitment(&()).unwrap()
    );
}

#[test]
fn v5_orchard_anchor_still_changes_txid_and_sighash() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let bundle = test_orchard_bundle(&mut runner);

    let bundle_a = bundle_with_anchor(&bundle, test_anchor(1));
    let bundle_b = bundle_with_anchor(&bundle, test_anchor(2));
    let tx_data_a = v5_tx_data_with_orchard_bundle(bundle_a.clone());
    let tx_data_b = v5_tx_data_with_orchard_bundle(bundle_b.clone());
    let tx_a = v5_tx_with_orchard_bundle(bundle_a);
    let tx_b = v5_tx_with_orchard_bundle(bundle_b);

    assert_ne!(tx_a.txid(), tx_b.txid());
    assert_ne!(
        v5_shielded_sighash(&tx_data_a),
        v5_shielded_sighash(&tx_data_b)
    );
    assert_eq!(
        tx_a.auth_commitment(&()).unwrap(),
        tx_b.auth_commitment(&()).unwrap()
    );
}

#[test]
fn v6_sapling_anchor_changes_auth_commitment_not_txid_or_sighash() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let bundle = test_sapling_bundle(&mut runner);

    let bundle_a = sapling_bundle_with_anchor(&bundle, test_sapling_anchor(1));
    let bundle_b = sapling_bundle_with_anchor(&bundle, test_sapling_anchor(2));
    let tx_data_a = v6_tx_data_with_sapling_bundle(bundle_a.clone());
    let tx_data_b = v6_tx_data_with_sapling_bundle(bundle_b.clone());
    let tx_a = v6_tx_with_sapling_bundle(bundle_a);
    let tx_b = v6_tx_with_sapling_bundle(bundle_b);

    assert_ne!(tx_bytes(&tx_a), tx_bytes(&tx_b));
    assert_eq!(tx_a.txid(), tx_b.txid());
    assert_eq!(
        v6_shielded_sighash(&tx_data_a),
        v6_shielded_sighash(&tx_data_b)
    );
    assert_ne!(
        tx_a.auth_commitment(&()).unwrap(),
        tx_b.auth_commitment(&()).unwrap()
    );
}

#[test]
fn v5_sapling_anchor_still_changes_txid_and_sighash() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let bundle = test_sapling_bundle(&mut runner);

    let bundle_a = sapling_bundle_with_anchor(&bundle, test_sapling_anchor(1));
    let bundle_b = sapling_bundle_with_anchor(&bundle, test_sapling_anchor(2));
    let tx_data_a = v5_tx_data_with_sapling_bundle(bundle_a.clone());
    let tx_data_b = v5_tx_data_with_sapling_bundle(bundle_b.clone());
    let tx_a = v5_tx_with_sapling_bundle(bundle_a);
    let tx_b = v5_tx_with_sapling_bundle(bundle_b);

    assert_ne!(tx_a.txid(), tx_b.txid());
    assert_ne!(
        v5_shielded_sighash(&tx_data_a),
        v5_shielded_sighash(&tx_data_b)
    );
    assert_eq!(
        tx_a.auth_commitment(&()).unwrap(),
        tx_b.auth_commitment(&()).unwrap()
    );
}

#[test]
fn v6_sapling_spends_digest_uses_v6_noncompact_domain_without_anchor() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let bundle = test_sapling_bundle(&mut runner);

    let mut h = Params::new()
        .hash_length(32)
        .personal(b"ZTxIdSSpendsHash")
        .to_state();
    let mut ch = Params::new()
        .hash_length(32)
        .personal(b"ZTxIdSSpendCHash")
        .to_state();
    let mut nh = Params::new()
        .hash_length(32)
        .personal(b"ZTxIdSSpendNH_v6")
        .to_state();

    for spend in bundle.shielded_spends() {
        ch.update(spend.nullifier().as_ref());
        nh.update(&spend.cv().to_bytes());
        nh.update(&<[u8; 32]>::from(*spend.rk()));
    }

    h.update(ch.finalize().as_bytes());
    h.update(nh.finalize().as_bytes());

    assert_eq!(
        hash_sapling_spends(TxVersion::V6, bundle.shielded_spends()),
        h.finalize()
    );

    let bundle_a = sapling_bundle_with_anchor(&bundle, test_sapling_anchor(1));
    let bundle_b = sapling_bundle_with_anchor(&bundle, test_sapling_anchor(2));
    assert_eq!(
        hash_sapling_spends(TxVersion::V6, bundle_a.shielded_spends()),
        hash_sapling_spends(TxVersion::V6, bundle_b.shielded_spends())
    );
}

#[test]
fn v7_sapling_spends_digest_hashes_cv_and_rk_under_the_v6_personalization() {
    use crate::transaction::txid::{SaplingSpendDigestParts, hash_sapling_spends_parts};

    // [ZIP 248 §T.3.2a.ii] hashes `nullifier` into the compact digest and
    // `cv || rk` into the non-compact digest, the latter under
    // `ZTxIdSSpendNH_v6`. Fixed inputs keep the expected value independent of
    // the bundle generation code.
    let parts = |anchor: [u8; 32]| SaplingSpendDigestParts {
        cv: [0x11; 32],
        nullifier: [0x22; 32],
        anchor: Some(anchor),
        rk: [0x44; 32],
    };

    // Computed with an independent BLAKE2b-256 implementation from the ZIP
    // 248 §T.3.2a digests.
    let expected = crate::transaction::zip248_vectors::hex("sapling.spends");
    assert_eq!(
        hex::encode(
            hash_sapling_spends_parts(TxVersion::V7, [parts([0x33; 32])])
                .unwrap()
                .as_bytes()
        ),
        expected,
    );

    // The anchor is authorizing data in v7, so re-anchoring must not change the
    // effects digest.
    assert_eq!(
        hash_sapling_spends_parts(TxVersion::V7, [parts([0x33; 32])]),
        hash_sapling_spends_parts(TxVersion::V7, [parts([0x55; 32])]),
    );
    // v5 still commits to it.
    assert_ne!(
        hash_sapling_spends_parts(TxVersion::V5, [parts([0x33; 32])]),
        hash_sapling_spends_parts(TxVersion::V5, [parts([0x55; 32])]),
    );
}

#[test]
fn v6_sapling_auth_digest_uses_v6_domain_and_appends_anchor() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let bundle = test_sapling_bundle(&mut runner);

    let mut h = Params::new()
        .hash_length(32)
        .personal(b"ZTxAuthSapliH_v6")
        .to_state();
    for spend in bundle.shielded_spends() {
        h.update(spend.zkproof());
    }
    for spend in bundle.shielded_spends() {
        h.update(&<[u8; 64]>::from(*spend.spend_auth_sig()));
    }
    for output in bundle.shielded_outputs() {
        h.update(output.zkproof());
    }
    h.update(&<[u8; 64]>::from(bundle.authorization().binding_sig));
    h.update(bundle.shielded_spends()[0].anchor().to_repr().as_ref());

    let actual = TransactionDigest::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::digest_sapling(
        &BlockTxCommitmentDigester,
        sapling_v6_context(),
        Some(&bundle),
    )
    .unwrap();

    let actual = actual.unwrap();
    assert_eq!(actual, h.finalize());
}

#[test]
fn v6_sapling_output_only_auth_digest_uses_v6_domain_without_anchor() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let bundle = test_sapling_output_only_bundle(&mut runner);

    let mut h = Params::new()
        .hash_length(32)
        .personal(b"ZTxAuthSapliH_v6")
        .to_state();
    for output in bundle.shielded_outputs() {
        h.update(output.zkproof());
    }
    h.update(&<[u8; 64]>::from(bundle.authorization().binding_sig));

    let actual = TransactionDigest::<
        crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
    >::digest_sapling(
        &BlockTxCommitmentDigester,
        sapling_v6_context(),
        Some(&bundle),
    )
    .unwrap();
    let actual = actual.unwrap();

    assert_eq!(actual, h.finalize());
}

#[cfg(test)]
fn sapling_v6_context() -> crate::transaction::parts::BundleContext {
    crate::transaction::parts::BundleContext::new(
        TxVersion::V6,
        BranchId::Nu6_3,
        crate::transaction::zip248::BundleId::new(
            crate::transaction::zip248::BundleType::SAPLING,
            crate::transaction::zip248::BundleVariant::DEFAULT,
        ),
        0,
    )
}

#[test]
fn v6_orchard_non_anchor_bundle_data_still_changes_txid_and_sighash() {
    let mut runner = proptest::test_runner::TestRunner::default();
    let anchor = test_anchor(1);

    let bundle_a = bundle_with_anchor(&test_orchard_bundle(&mut runner), anchor);
    let bundle_b = bundle_with_anchor(&test_orchard_bundle(&mut runner), anchor);
    let tx_data_a = v6_tx_data_with_orchard_bundle(bundle_a.clone());
    let tx_data_b = v6_tx_data_with_orchard_bundle(bundle_b.clone());
    let tx_a = v6_tx_with_orchard_bundle(bundle_a);
    let tx_b = v6_tx_with_orchard_bundle(bundle_b);

    assert_ne!(tx_a.txid(), tx_b.txid());
    assert_ne!(
        v6_shielded_sighash(&tx_data_a),
        v6_shielded_sighash(&tx_data_b)
    );
    assert_ne!(
        tx_a.auth_commitment(&()).unwrap(),
        tx_b.auth_commitment(&()).unwrap()
    );
}

#[cfg(test)]
fn check_roundtrip(tx: AllNativeTransaction) -> Result<(), TestCaseError> {
    let mut txn_bytes = vec![];
    tx.write(&mut txn_bytes).unwrap();
    let txo = AllNativeTransaction::read(&txn_bytes[..], tx.consensus_branch_id).unwrap();

    // Re-serializing must reproduce the bytes it was parsed from. Comparing
    // fields and digests cannot see an encoding the parser accepts but the
    // serializer would not produce, which would give one transaction two wire
    // forms under a single txid.
    let mut reserialized = vec![];
    txo.write(&mut reserialized).unwrap();
    prop_assert_eq!(&txn_bytes, &reserialized);

    prop_assert_eq!(tx.version(), txo.version());
    prop_assert_eq!(tx.lock_time(), txo.lock_time());
    prop_assert_eq!(tx.transparent_bundle(), txo.transparent_bundle());
    prop_assert_eq!(tx.sapling_value_balance(), txo.sapling_value_balance());
    prop_assert_eq!(
        tx.orchard_bundle().map(|v| *v.value_balance()),
        txo.orchard_bundle().map(|v| *v.value_balance())
    );
    prop_assert_eq!(
        tx.ironwood_bundle().map(|v| *v.value_balance()),
        txo.ironwood_bundle().map(|v| *v.value_balance())
    );
    if tx.version().has_zip233(tx.consensus_branch_id()) {
        prop_assert_eq!(tx.zip233_amount(), txo.zip233_amount());
    }
    // The identifier and the authorizing data commitment cover the bundle
    // fields that the assertions above do not reach, including which side of
    // the effecting/authorizing split each field was encoded on.
    //
    // A Sapling bundle encodes one anchor for all of its spends, so a
    // generated bundle whose spends disagree about the anchor cannot survive
    // a roundtrip; the digests are only meaningful for the rest.
    let sapling_anchors_agree = tx.sapling_bundle().is_none_or(|bundle| {
        let mut anchors = bundle
            .shielded_spends()
            .iter()
            .map(|spend| spend.anchor().to_bytes());
        anchors
            .next()
            .is_none_or(|first| anchors.all(|a| a == first))
    });
    if sapling_anchors_agree {
        prop_assert_eq!(tx.txid(), txo.txid());
        let (auth, auth_o) = (
            tx.auth_commitment(&()).unwrap(),
            txo.auth_commitment(&()).unwrap(),
        );
        prop_assert_eq!(auth.as_bytes(), auth_o.as_bytes());
    }
    Ok(())
}

/// The number of cases of `legacy_streaming_writers_match_owned_bytes`. Each case generates
/// a whole NU5 or NU7 transaction, as in the serialization round-trip properties.
#[cfg(test)]
const STREAMING_WRITER_CASES: u32 = 10;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(STREAMING_WRITER_CASES))]

    #[test]
    fn legacy_streaming_writers_match_owned_bytes(
        tx in prop_oneof![arb_tx(BranchId::Nu5), arb_tx(BranchId::Nu7)],
    ) {
        let mut expected = Vec::new();
        tx.to_bytes().unwrap().write(&mut expected).unwrap();
        prop_assert_eq!(tx_bytes(&tx), expected);
        let mut transparent = Vec::new();
        tx.write_transparent(&mut transparent).unwrap();
        let mut expected = Vec::new();
        tx.transparent_bundle().map_or_else(
            super::bytes::LegacyTransparentBundleBytes::default,
            |bundle| super::bytes::LegacyTransparentBundleBytes::try_from(bundle).unwrap(),
        ).write(&mut expected).unwrap();
        prop_assert_eq!(transparent, expected);
    }
}

proptest! {
    #[test]
    #[cfg(all(feature = "expensive-tests", not(feature = "no-expensive-tests")))]
    fn tx_serialization_roundtrip_sprout(tx in arb_tx(BranchId::Sprout)) {
        check_roundtrip(tx)?;
    }
}

proptest! {
    #[test]
    #[cfg(all(feature = "expensive-tests", not(feature = "no-expensive-tests")))]
    fn tx_serialization_roundtrip_overwinter(tx in arb_tx(BranchId::Overwinter)) {
        check_roundtrip(tx)?;
    }
}

proptest! {
    #[test]
    #[cfg(all(feature = "expensive-tests", not(feature = "no-expensive-tests")))]
    fn tx_serialization_roundtrip_sapling(tx in arb_tx(BranchId::Sapling)) {
        check_roundtrip(tx)?;
    }
}

proptest! {
    #[test]
    #[cfg(all(feature = "expensive-tests", not(feature = "no-expensive-tests")))]
    fn tx_serialization_roundtrip_blossom(tx in arb_tx(BranchId::Blossom)) {
        check_roundtrip(tx)?;
    }
}

proptest! {
    #[test]
    #[cfg(all(feature = "expensive-tests", not(feature = "no-expensive-tests")))]
    fn tx_serialization_roundtrip_heartwood(tx in arb_tx(BranchId::Heartwood)) {
        check_roundtrip(tx)?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10))]
    #[test]
    fn tx_serialization_roundtrip_canopy(tx in arb_tx(BranchId::Canopy)) {
        check_roundtrip(tx)?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10))]
    #[test]
    fn tx_serialization_roundtrip_nu5(tx in arb_tx(BranchId::Nu5)) {
        check_roundtrip(tx)?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10))]
    #[test]
    fn tx_serialization_roundtrip_nu6_3(tx in arb_tx(BranchId::Nu6_3)) {
        check_roundtrip(tx)?;
    }
}

#[cfg(test)]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(10))]
    #[test]
    fn tx_serialization_roundtrip_nu7(tx in arb_tx(BranchId::Nu7)) {
        check_roundtrip(tx)?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10))]
    #[test]
    fn tx_serialization_roundtrip_nu8(tx in arb_tx(BranchId::Nu8)) {
        check_roundtrip(tx)?;
    }
}

#[test]
fn zip_0143() {
    for tv in self::data::zip_0143::make_test_vectors() {
        let tx = AllNativeTransaction::read(&tv.tx[..], tv.consensus_branch_id).unwrap();
        let signable_input = match tv.transparent_input {
            Some(n) => SignableInput::Transparent(
                ::transparent::sighash::SignableInput::from_inputs(
                    tx.transparent_bundle().unwrap().vin(),
                    SighashType::parse(tv.hash_type as u8).unwrap(),
                    n as usize,
                    &tv.script_code,
                    &tv.script_code,
                    Zatoshis::from_nonnegative_i64(tv.amount).unwrap(),
                )
                .unwrap(),
            ),
            _ => SignableInput::Shielded,
        };

        assert_eq!(
            v4_signature_hash(tx.deref(), &signable_input, &zip143_digests(tx.deref())).as_ref(),
            tv.sighash
        );

        let precomputed = PrecomputedSighashData::new(
            with_test_transparent_auth(tx.into_data(), vec![], vec![]),
            &(),
        )
        .unwrap();
        assert_eq!(
            precomputed
                .signature_hash(&signable_input)
                .unwrap()
                .as_ref(),
            &tv.sighash
        );
    }
}

#[test]
fn zip_0243() {
    for tv in self::data::zip_0243::make_test_vectors() {
        let tx = AllNativeTransaction::read(&tv.tx[..], tv.consensus_branch_id).unwrap();
        let signable_input = match tv.transparent_input {
            Some(n) => SignableInput::Transparent(
                ::transparent::sighash::SignableInput::from_inputs(
                    tx.transparent_bundle().unwrap().vin(),
                    SighashType::parse(tv.hash_type as u8).unwrap(),
                    n as usize,
                    &tv.script_code,
                    &tv.script_code,
                    Zatoshis::from_nonnegative_i64(tv.amount).unwrap(),
                )
                .unwrap(),
            ),
            _ => SignableInput::Shielded,
        };

        assert_eq!(
            v4_signature_hash(tx.deref(), &signable_input, &zip143_digests(tx.deref())).as_ref(),
            tv.sighash
        );

        let precomputed = PrecomputedSighashData::new(
            with_test_transparent_auth(tx.into_data(), vec![], vec![]),
            &(),
        )
        .unwrap();
        assert_eq!(
            precomputed
                .signature_hash(&signable_input)
                .unwrap()
                .as_ref(),
            &tv.sighash
        );
    }
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct TestTransparentAuth {
    coins: Vec<(
        ::transparent::bundle::OutPoint,
        ::transparent::bundle::TxOut<Zatoshis>,
    )>,
    /// The number of traversals of the previous outputs.
    reads: Cell<usize>,
}

#[cfg(test)]
impl TestTransparentAuth {
    fn new<A: transparent::Authorization>(
        inputs: &[::transparent::bundle::TxIn<A>],
        amounts: Vec<Zatoshis>,
        scripts: Vec<Script>,
    ) -> Self {
        assert_eq!(amounts.len(), scripts.len());
        assert!(amounts.len() <= inputs.len());
        let coins = inputs
            .iter()
            .zip(amounts.into_iter().zip(scripts))
            .map(|(input, (value, script))| {
                (
                    input.prevout().clone(),
                    ::transparent::bundle::TxOut::new(value, script),
                )
            })
            .collect();
        Self {
            coins,
            reads: Cell::new(0),
        }
    }
}

/// Returns `txdata` with a transparent authorization that provides `input_amounts` and
/// `input_scriptpubkeys` to the signature hash.
#[cfg(test)]
pub(crate) fn with_test_transparent_auth(
    txdata: TransactionData<crate::transaction::parts::NativeBundles<Authorized>>,
    input_amounts: Vec<Zatoshis>,
    input_scriptpubkeys: Vec<Script>,
) -> TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>> {
    txdata.try_map_representation::<crate::transaction::parts::NativeBundles<TestUnauthorized>, core::convert::Infallible>(
        |b| {
            Ok(b.map(|b| {
                let auth = TestTransparentAuth::new(b.vin(), input_amounts, input_scriptpubkeys);
                b.map_authorization_with(core::convert::identity, |_| auth)
            }))
        },
        Ok,
        Ok,
        Ok,
        Ok,
    ).unwrap()
}

#[cfg(test)]
impl transparent::Authorization for TestTransparentAuth {
    type ScriptSig = Script;
}

#[cfg(test)]
impl TransparentAuthorizingContext<Zatoshis> for TestTransparentAuth {
    fn spent_outputs<'a>(
        &'a self,
    ) -> impl ExactSizeIterator<
        Item = (
            &'a ::transparent::bundle::OutPoint,
            &'a ::transparent::bundle::TxOut<Zatoshis>,
        ),
    >
    where
        Zatoshis: 'a,
    {
        self.reads.set(self.reads.get() + 1);
        self.coins.iter().map(|(outpoint, coin)| (outpoint, coin))
    }
}

#[cfg(test)]
pub(crate) struct TestUnauthorized;

#[cfg(test)]
impl Authorization for TestUnauthorized {
    type TransparentAuth = TestTransparentAuth;
    type SaplingAuth = sapling::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

#[test]
fn zip_0244() {
    fn to_test_txdata(
        tv: &self::data::zip_0244::TestVector,
    ) -> (
        TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>>,
        Zip244Digests<Blake2bHash>,
    ) {
        let tx = AllNativeTransaction::read(&tv.tx[..], BranchId::Nu5).unwrap();

        assert_eq!(tx.txid.as_ref(), &tv.txid);
        assert_eq!(tx.auth_commitment(&()).unwrap().as_ref(), &tv.auth_digest);

        let txdata = tx.deref();

        let input_amounts = tv
            .amounts
            .iter()
            .map(|amount| Zatoshis::from_nonnegative_i64(*amount).unwrap())
            .collect();
        let input_scriptpubkeys = tv
            .script_pubkeys
            .iter()
            .cloned()
            .map(script::Code)
            .map(Script)
            .collect();

        let test_bundle = txdata.transparent_bundle().cloned().map(|b| {
            let auth = TestTransparentAuth::new(b.vin(), input_amounts, input_scriptpubkeys);
            b.map_authorization_with(core::convert::identity, |_| auth)
        });

        let tdata = TransactionData::<crate::transaction::parts::NativeBundles<TestUnauthorized>>::from_parts_with_zip233(
            txdata.version(),
            txdata.consensus_branch_id(),
            txdata.lock_time(),
            txdata.expiry_height(),
            txdata.zip233_amount(),
            test_bundle,
            txdata.sprout_bundle().cloned(),
            txdata.sapling_bundle().cloned(),
            txdata.orchard_bundle().cloned(),
        )
        .unwrap();
        (tdata, txdata.digest(TxIdDigester, &()).unwrap())
    }

    for tv in self::data::zip_0244::make_test_vectors() {
        let (txdata, txid_parts) = to_test_txdata(&tv);
        let precomputed = PrecomputedSighashData::new(txdata, &()).unwrap();
        let txdata = precomputed.tx();

        // Compare cached signature hashes with independently recomputed input digests.
        let check_sighash = |signable_input: &SignableInput<'_>| {
            let inputs = txdata.transparent_bundle().and_then(|bundle| {
                super::sighash_v5::TransparentInputsDigests::for_bundle(
                    Some(bundle),
                    bundle.authorization(),
                )
                .unwrap()
            });
            let sighash = v5_signature_hash(txdata, signable_input, &txid_parts, inputs.as_ref());
            assert_eq!(
                precomputed.signature_hash(signable_input).unwrap().as_ref(),
                sighash.as_bytes()
            );
            sighash
        };

        if let Some(index) = tv.transparent_input {
            // nIn is a u32, but to actually use it we need a usize.
            let index = index as usize;
            let bundle = txdata.transparent_bundle().unwrap();
            let coin = &bundle.authorization().coins[index].1;
            let value = coin.value();
            let script_pubkey = coin.script_pubkey();
            let signable_input = |hash_type| {
                SignableInput::Transparent(
                    ::transparent::sighash::SignableInput::from_inputs(
                        bundle.vin(),
                        hash_type,
                        index,
                        script_pubkey,
                        script_pubkey,
                        value,
                    )
                    .unwrap(),
                )
            };

            assert_eq!(
                check_sighash(&signable_input(SighashType::ALL)).as_ref(),
                &tv.sighash_all.unwrap()
            );

            assert_eq!(
                check_sighash(&signable_input(SighashType::NONE)).as_ref(),
                &tv.sighash_none.unwrap()
            );

            if index < bundle.vout().len() {
                assert_eq!(
                    check_sighash(&signable_input(SighashType::SINGLE)).as_ref(),
                    &tv.sighash_single.unwrap()
                );
            } else {
                assert_eq!(tv.sighash_single, None);
            }

            assert_eq!(
                check_sighash(&signable_input(SighashType::ALL_ANYONECANPAY)).as_ref(),
                &tv.sighash_all_anyone.unwrap()
            );

            assert_eq!(
                check_sighash(&signable_input(SighashType::NONE_ANYONECANPAY)).as_ref(),
                &tv.sighash_none_anyone.unwrap()
            );

            if index < bundle.vout().len() {
                assert_eq!(
                    check_sighash(&signable_input(SighashType::SINGLE_ANYONECANPAY)).as_ref(),
                    &tv.sighash_single_anyone.unwrap()
                );
            } else {
                assert_eq!(tv.sighash_single_anyone, None);
            }
        };

        assert_eq!(
            check_sighash(&SignableInput::Shielded).as_ref(),
            tv.sighash_shielded
        );

        // Requesting the signature hashes of every input under every hash type reads the
        // input amounts and `scriptPubKey`s only once.
        let precomputed = PrecomputedSighashData::new(to_test_txdata(&tv).0, &()).unwrap();
        if let Some(bundle) = precomputed
            .tx()
            .transparent_bundle()
            .filter(|b| !is_coinbase(precomputed.tx()) && !b.vin().is_empty())
        {
            for index in 0..bundle.vin().len() {
                for hash_type in [
                    SighashType::ALL,
                    SighashType::NONE,
                    SighashType::SINGLE,
                    SighashType::ALL_ANYONECANPAY,
                    SighashType::NONE_ANYONECANPAY,
                    SighashType::SINGLE_ANYONECANPAY,
                ] {
                    let coin = &bundle.authorization().coins[index].1;
                    let script_pubkey = coin.script_pubkey();
                    let signable_input = SignableInput::Transparent(
                        ::transparent::sighash::SignableInput::from_inputs(
                            bundle.vin(),
                            hash_type,
                            index,
                            script_pubkey,
                            script_pubkey,
                            coin.value(),
                        )
                        .unwrap(),
                    );
                    let result = precomputed.signature_hash(&signable_input);
                    if matches!(
                        hash_type,
                        SighashType::SINGLE | SighashType::SINGLE_ANYONECANPAY
                    ) && index >= bundle.vout().len()
                    {
                        assert!(matches!(
                            result,
                            Err(super::sighash::SighashError::MissingSighashSingleOutput { .. })
                        ));
                    } else {
                        result.unwrap();
                    }
                }
            }
            // One call each to `input_amounts` and `input_scriptpubkeys`.
            assert_eq!(bundle.authorization().reads.get(), 1);
        }
    }
}

/// V7 value pool delta roundtrip for the fee and ZIP 233 bundle types.
///
/// ZIP 233 is encoded by V7; a zero amount is elided.
#[test]
fn zip_0233() {
    // A transparent input worth `fee + nsm` pays the fee and the ZIP 233 amount, so the
    // value pool deltas sum to zero.
    let make_data = |fee: u64, nsm: u64| {
        let fee = Zatoshis::from_u64(fee).unwrap();
        let nsm = Zatoshis::from_u64(nsm).unwrap();
        let input_value = (fee + nsm).unwrap();
        let transparent = Some(transparent::Bundle::from_legacy_parts(
            vec![TxIn::from_parts(
                transparent::OutPoint::new([1; 32], 0),
                Script::default(),
                u32::MAX,
            )],
            vec![],
            transparent::Authorized,
        ));
        TransactionData::<crate::transaction::parts::NativeBundles<super::Authorized>>::from_parts_v7(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            ZatBalance::from(input_value),
            |_| Some(input_value),
            nsm,
            fee,
            transparent,
            None,
            None,
            None,
        )
        .unwrap()
    };

    let tx = make_data(10_000, 50_000).freeze().unwrap();
    let mut buf = Vec::new();
    tx.write(&mut buf).unwrap();
    let parsed = AllNativeTransaction::read(&buf[..], BranchId::Nu8).unwrap();
    assert_eq!(parsed.txid(), tx.txid());
    assert_eq!(parsed.zip233_amount(), Zatoshis::const_from_u64(50_000));

    // A zero ZIP 233 amount is elided, and the fee round-trips.
    let tx = make_data(10_000, 0).freeze().unwrap();
    let mut buf = Vec::new();
    tx.write(&mut buf).unwrap();
    let tx = AllNativeTransaction::read(&buf[..], BranchId::Nu8).unwrap();
    assert_eq!(
        tx.value_pool_deltas().fee(),
        Some(Zatoshis::from_u64(10_000).unwrap())
    );
    assert_eq!(tx.value_pool_deltas().zip233_amount(), None);

    // Determinism: same inputs → same txid.
    let tx2 = make_data(10_000, 0).freeze().unwrap();
    assert_eq!(tx.txid(), tx2.txid());

    // Different fee → different txid.
    let tx3 = make_data(20_000, 0).freeze().unwrap();
    assert_ne!(tx.txid(), tx3.txid());
}

/// Deterministic vectors for the [ZIP 248 §Signature Digest] algorithm.
///
/// The expected digests use a separately executable Python transcription of [ZIP 248].
/// This cross-check is not an independently developed or externally reviewed oracle.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
/// [ZIP 248 §Signature Digest]: https://zips.z.cash/zip-0248#variant-0-signature-digest
#[cfg(test)]
mod v7_signature_digest_vectors {
    use alloc::vec;
    use alloc::vec::Vec;

    use ::transparent::sighash::TransparentSigningContext;
    use blake2b_simd::Params;
    use corez::io::Write;

    use super::{
        super::{
            bytes::{
                OpaqueEffectBundleBytes, TransactionBytes, V7EffectBundleBytes,
                V7OrchardBundleBytes, V7SaplingBundleBytes, V7TransactionBodyBytes,
                transparent::TransparentEffectsBytes,
            },
            sighash::{V7SighashData, V7SignatureContext},
            transparent::OutPoint,
            txid::{TxIdDigester, to_txid_v7},
            zip248,
        },
        Script, TestUnauthorized, TransactionData, TxIn, TxVersion, transparent, v7_signature_hash,
        with_test_transparent_auth,
    };
    use crate::{
        encoding::StateWrite,
        transaction::components::transparent::{write_outpoint, write_script},
    };
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        value::{ZatBalance, Zatoshis},
    };

    /// Distinct prevout hashes for the two transparent inputs.
    const PREVOUT_HASH: [[u8; 32]; 2] = [[0x11; 32], [0x22; 32]];
    /// Output indices of the spent coins. Input 1 spends output 0, so its prevout index
    /// differs from its own local index.
    const PREVOUT_INDEX: [u32; 2] = [3, 0];
    /// Values of the spent coins.
    const VALUE: [u64; 2] = [1_000, 2_000];
    /// Distinct `scriptPubKey` prefixes, each extended to a different total length.
    const SCRIPT: [&[u8]; 2] = [&[0x51, 0x52, 0x53], &[0x76, 0xa9, 0x14]];
    /// Extension of the second `scriptPubKey` to 25 bytes.
    const SCRIPT_1: [u8; 22] = [0xab; 22];
    /// Distinct `nSequence` values.
    const SEQUENCE: [u32; 2] = [0x0102_0304, 0xffff_ffff];
    /// The personalization of every variant 0 signature digest.
    const PERSONAL: &[u8; 16] = b"ZcashSigHash_v7_";
    /// The digest prefix length: S.1 through S.6, with one-byte encodings of the bundle
    /// type and variant.
    const PREFIX_LEN: usize = 1 + 32 + 32 + 32 + 32 + 1 + 1;

    fn scripts() -> [Script; 2] {
        let mut script_1 = SCRIPT[1].to_vec();
        script_1.extend_from_slice(&SCRIPT_1);
        [
            Script(zcash_script::script::Code(SCRIPT[0].to_vec())),
            Script(zcash_script::script::Code(script_1)),
        ]
    }

    /// A version 7 transaction with two transparent inputs, one output, and
    /// shielded bundles long enough for the two-index vectors below.
    fn sighash_tx() -> TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>> {
        use proptest::strategy::{Strategy, ValueTree};

        let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x5A17),
            ..Default::default()
        });
        let mut shielded = || {
            let sapling = loop {
                match crate::transaction::components::sapling::testing::arb_bundle_for_version(
                    TxVersion::V6,
                )
                .new_tree(&mut runner)
                .unwrap()
                .current()
                {
                    Some(bundle) if bundle.shielded_spends().len() >= 2 => break bundle,
                    _ => {}
                }
            };
            let orchard = crate::transaction::components::orchard::testing::rebuild_with_version(
                crate::transaction::components::orchard::testing::arb_bundle(2)
                    .new_tree(&mut runner)
                    .unwrap()
                    .current(),
                orchard::bundle::BundleVersion::orchard_v3(),
            );
            let ironwood = crate::transaction::components::orchard::testing::rebuild_with_version(
                crate::transaction::components::orchard::testing::arb_bundle(2)
                    .new_tree(&mut runner)
                    .unwrap()
                    .current(),
                orchard::bundle::BundleVersion::ironwood_v3(),
            );
            (sapling, orchard, ironwood)
        };
        let (sapling, orchard, ironwood) = shielded();
        // The vectors encode zero shielded deltas. Keep the generated effecting
        // fields and match those deltas in the typed bundles.
        let sapling = sapling::Bundle::from_parts(
            sapling.shielded_spends().to_vec(),
            sapling.shielded_outputs().to_vec(),
            ZatBalance::zero(),
            *sapling.authorization(),
        )
        .unwrap();
        let zero_balance = |_| Ok::<_, core::convert::Infallible>(ZatBalance::zero());
        let orchard = orchard.try_map_value_balance(zero_balance).unwrap();
        let ironwood = ironwood.try_map_value_balance(zero_balance).unwrap();

        let scripts = scripts();
        let transparent = transparent::Bundle::from_legacy_parts(
            (0..2)
                .map(|i| {
                    TxIn::from_parts(
                        OutPoint::new(PREVOUT_HASH[i], PREVOUT_INDEX[i]),
                        Script::default(),
                        SEQUENCE[i],
                    )
                })
                .collect(),
            vec![transparent::TxOut::new(
                Zatoshis::const_from_u64(2_500),
                Script::default(),
            )],
            transparent::Authorized,
        );

        let mut vp = zip248::ValuePoolDeltasBuilder::new();
        vp.set(
            zip248::BundleId::new(
                zip248::BundleType::TRANSPARENT,
                zip248::BundleVariant::DEFAULT,
            ),
            ZatBalance::from_i64(-((VALUE[0] + VALUE[1]) as i64)).unwrap(),
        )
        .unwrap();
        vp.set_fee(Zatoshis::const_from_u64(500)).unwrap();

        let tx = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from(100u32),
            vp.build(),
            Some(transparent),
            None,
            Some(sapling),
            Some(orchard),
            Some(ironwood),
            None,
            Default::default(),
        )
        .unwrap();
        with_test_transparent_auth(
            tx,
            VALUE.iter().map(|v| Zatoshis::const_from_u64(*v)).collect(),
            scripts.to_vec(),
        )
    }

    /// The expected signature context bytes of every vector, per [ZIP 248 §S.7] and the
    /// bundle definitions. No context carries a length prefix.
    ///
    /// [ZIP 248 §S.7]: https://zips.z.cash/zip-0248#s-7-transparent-signature-context
    fn contexts(
        tx: &TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>>,
        scripts: &[Script; 2],
    ) -> Vec<(&'static str, u8, V7SignatureContext, Vec<u8>)> {
        let bundle = tx.transparent_bundle().unwrap();
        let transparent = |i: usize| {
            let mut context = Vec::new();
            write_outpoint(&mut context, bundle.vin()[i].prevout()).unwrap();
            context.extend_from_slice(&(VALUE[i] as i64).to_le_bytes());
            write_script(&mut context, &scripts[i]).unwrap();
            context.extend_from_slice(&SEQUENCE[i].to_le_bytes());
            context.extend_from_slice(&(i as u16).to_le_bytes());
            context
        };

        vec![
            (
                "transparent-0",
                0,
                V7SignatureContext::Transparent { index: 0 },
                transparent(0),
            ),
            (
                "transparent-1",
                0,
                V7SignatureContext::Transparent { index: 1 },
                transparent(1),
            ),
            (
                "sapling-spend-0",
                2,
                V7SignatureContext::SaplingSpend { index: 0 },
                0u16.to_le_bytes().to_vec(),
            ),
            (
                "sapling-spend-1",
                2,
                V7SignatureContext::SaplingSpend { index: 1 },
                1u16.to_le_bytes().to_vec(),
            ),
            (
                "sapling-binding",
                2,
                V7SignatureContext::SaplingBinding,
                vec![],
            ),
            (
                "orchard-action-0",
                3,
                V7SignatureContext::OrchardAction { index: 0 },
                0u16.to_le_bytes().to_vec(),
            ),
            (
                "orchard-action-1",
                3,
                V7SignatureContext::OrchardAction { index: 1 },
                1u16.to_le_bytes().to_vec(),
            ),
            (
                "orchard-binding",
                3,
                V7SignatureContext::OrchardBinding,
                vec![],
            ),
            (
                "ironwood-action-0",
                4,
                V7SignatureContext::IronwoodAction { index: 0 },
                0u16.to_le_bytes().to_vec(),
            ),
            (
                "ironwood-action-1",
                4,
                V7SignatureContext::IronwoodAction { index: 1 },
                1u16.to_le_bytes().to_vec(),
            ),
            (
                "ironwood-binding",
                4,
                V7SignatureContext::IronwoodBinding,
                vec![],
            ),
        ]
    }

    /// Assembles a variant 0 preimage from its [ZIP 248 §Signature Digest] fields.
    ///
    /// [ZIP 248 §Signature Digest]: https://zips.z.cash/zip-0248#variant-0-signature-digest
    fn preimage(
        txid: &[u8; 32],
        amounts: &[u8; 32],
        scripts: &[u8; 32],
        bundle_type: u8,
        context: &[u8],
    ) -> Vec<u8> {
        let mut preimage = Vec::new();
        // S.1
        preimage.push(0x00);
        // S.2
        preimage.extend_from_slice(txid);
        // S.3
        preimage.extend_from_slice(amounts);
        // S.4
        preimage.extend_from_slice(scripts);
        // S.4b: no PQ inputs in this fixture.
        preimage.extend_from_slice(
            Params::new()
                .hash_length(32)
                .personal(b"ZTxPqSpentOutHsh")
                .hash(&[])
                .as_bytes(),
        );
        // S.5 and S.6, each `0` as a one-byte compactSize.
        preimage.push(bundle_type);
        preimage.push(0x00);
        // S.7, with no length prefix.
        preimage.extend_from_slice(context);
        preimage
    }

    /// The amounts sig digest and `scriptPubKeys` sig digest of the inputs, which every
    /// signature commits to.
    fn input_digests() -> ([u8; 32], [u8; 32]) {
        let scripts = scripts();

        let mut amounts = StateWrite(
            Params::new()
                .hash_length(32)
                .personal(b"ZTxTrAmountsHash")
                .to_state(),
        );
        for value in VALUE {
            amounts.write_all(&(value as i64).to_le_bytes()).unwrap();
        }

        let mut scripts_digest = StateWrite(
            Params::new()
                .hash_length(32)
                .personal(b"ZTxTrScriptsHash")
                .to_state(),
        );
        for script in &scripts {
            write_script(&mut scripts_digest, script).unwrap();
        }

        (
            amounts.finalize().as_bytes().try_into().unwrap(),
            scripts_digest.finalize().as_bytes().try_into().unwrap(),
        )
    }

    fn digest(preimage: &[u8]) -> [u8; 32] {
        Params::new()
            .hash_length(32)
            .personal(PERSONAL)
            .hash(preimage)
            .as_bytes()
            .try_into()
            .unwrap()
    }

    /// Python-transcribed expected digests, in the order of [`contexts`].
    fn expected_digest(name: &str) -> alloc::string::String {
        crate::transaction::zip248_vectors::hex(&alloc::format!("signature-mixed.{name}"))
    }

    #[test]
    fn v7_variant0_signature_digests_match_independent_vectors() {
        let tx = sighash_tx();
        let mut effects = Vec::new();
        crate::transaction::bytes::V7SaplingBundleBytes::from_bundle(tx.sapling_bundle().unwrap())
            .write_effects(&mut effects)
            .unwrap();
        let mut fixture = alloc::format!("sapling={}\n", hex::encode(effects));
        for (name, bundle) in [
            ("orchard", tx.orchard_bundle().unwrap()),
            ("ironwood", tx.ironwood_bundle().unwrap()),
        ] {
            let (effects, _) =
                crate::transaction::components::orchard::v7_bundle_to_bytes(bundle).unwrap();
            let mut raw = Vec::new();
            effects.write_effects(&mut raw).unwrap();
            fixture.push_str(&alloc::format!("{name}={}\n", hex::encode(raw)));
        }
        // The checkout may use CRLF line endings for the text fixture.
        let expected =
            include_str!("tests/data/zip_0248/signature_effects.txt").replace("\r\n", "\n");
        assert_eq!(fixture, expected);
        let mut effect_payloads = expected.lines().map(|line| {
            let (_, payload) = line.split_once('=').unwrap();
            hex::decode(payload).unwrap()
        });
        let transparent = tx.transparent_bundle().unwrap();
        let bytes = TransactionBytes::from_v7_parts(
            BranchId::Nu8.into(),
            tx.expiry_height(),
            V7TransactionBodyBytes::from_parts(
                tx.value_pool_deltas()
                    .iter()
                    .map(|(&bundle_type, &(variant, delta))| {
                        crate::transaction::bytes::ValuePoolDeltaBytes::from_parts(
                            bundle_type,
                            variant,
                            i64::from(delta),
                        )
                        .unwrap()
                    })
                    .collect(),
                vec![
                    V7EffectBundleBytes::Transparent(TransparentEffectsBytes::from_parts(
                        transparent.vin().iter().map(Into::into).collect(),
                        transparent.vout().iter().map(Into::into).collect(),
                        vec![],
                        vec![],
                        tx.lock_time(),
                    )),
                    V7EffectBundleBytes::Sapling(
                        V7SaplingBundleBytes::read(&effect_payloads.next().unwrap()).unwrap(),
                    ),
                    V7EffectBundleBytes::Orchard(
                        V7OrchardBundleBytes::read(&effect_payloads.next().unwrap()).unwrap(),
                    ),
                    V7EffectBundleBytes::Ironwood(
                        V7OrchardBundleBytes::read(&effect_payloads.next().unwrap()).unwrap(),
                    ),
                ],
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
        let scripts = scripts();
        let spent_outputs: Vec<_> = transparent
            .vin()
            .iter()
            .zip(VALUE)
            .zip(&scripts)
            .map(|((input, amount), script)| {
                (
                    input.prevout().clone(),
                    transparent::TxOut::new(Zatoshis::const_from_u64(amount), script.clone()),
                )
            })
            .collect();
        let byte_sighash = bytes
            .v7_sighash_data(
                &(),
                &TransparentSigningContext::new(spent_outputs.clone(), vec![]),
            )
            .unwrap();
        let mut reversed = spent_outputs;
        reversed.reverse();
        assert!(matches!(
            bytes.v7_sighash_data(&(), &TransparentSigningContext::new(reversed, vec![])),
            Err(zip248::V7DigestError::MismatchedTransparentInputContext { index: 0 }),
        ));
        let parts = tx.digest(TxIdDigester, &()).unwrap();
        let txid = to_txid_v7(tx.consensus_branch_id.into(), &parts);
        let (amounts, scripts_digest) = input_digests();
        let sighash_data = V7SighashData::from_authorizing_context(&sighash_tx(), &()).unwrap();

        for (name, bundle_type, context, context_bytes) in contexts(&tx, &scripts) {
            let preimage = preimage(
                txid.as_ref(),
                &amounts,
                &scripts_digest,
                bundle_type,
                &context_bytes,
            );

            // S.7 is the final field, with no length prefix, so the preimage is exactly
            // the fixed prefix plus the context.
            assert_eq!(preimage.len(), PREFIX_LEN + context_bytes.len(), "{name}");
            assert_eq!(&preimage[PREFIX_LEN..], &context_bytes[..], "{name}");

            let expected = digest(&preimage);
            assert_eq!(
                hex::encode(expected),
                expected_digest(name),
                "{name}: preimage {}",
                hex::encode(&preimage)
            );
            // The digest is a wrapping signature digest, not the txid.
            assert_ne!(expected, *txid.as_ref(), "{name} must not be the txid");

            let from_bytes = byte_sighash.signature_hash(&context).unwrap();
            assert_eq!(from_bytes.as_ref(), &expected, "{name}: effects only");
            let actual = sighash_data.signature_hash(&context).unwrap();
            assert_eq!(actual.as_ref(), &expected, "{name}");
        }
    }

    #[test]
    fn v7_rejects_missing_signing_bundles() {
        let sighash_data = V7SighashData::from_authorizing_context(&no_input_tx(), &()).unwrap();
        for context in [
            V7SignatureContext::SaplingSpend { index: 0 },
            V7SignatureContext::SaplingBinding,
            V7SignatureContext::OrchardAction { index: 0 },
            V7SignatureContext::OrchardBinding,
            V7SignatureContext::IronwoodAction { index: 0 },
            V7SignatureContext::IronwoodBinding,
        ] {
            let bundle = context.bundle_type();
            assert_eq!(
                sighash_data.signature_hash(&context).unwrap_err(),
                super::super::sighash::SighashError::MissingBundle(bundle),
            );
        }
    }

    #[test]
    fn v7_rejects_signing_indices_at_bundle_len() {
        let tx = sighash_tx();
        let sighash_data = V7SighashData::from_authorizing_context(&tx, &()).unwrap();
        for context in [
            V7SignatureContext::SaplingSpend {
                index: tx.sapling_bundle().unwrap().shielded_spends().len(),
            },
            V7SignatureContext::OrchardAction {
                index: tx.orchard_bundle().unwrap().actions().len(),
            },
            V7SignatureContext::IronwoodAction {
                index: tx.ironwood_bundle().unwrap().actions().len(),
            },
        ] {
            let bundle_type = context.bundle_type();
            let index = context.index().unwrap();
            assert_eq!(
                sighash_data.signature_hash(&context).unwrap_err(),
                super::super::sighash::SighashError::IndexOutOfRange {
                    bundle_type,
                    index,
                    count: index
                },
            );
        }
    }

    #[test]
    fn v7_shielded_signature_commits_to_unrelated_retained_effects() {
        let key = zip248::BundleId::new(
            zip248::BundleType::new(100).unwrap(),
            zip248::BundleVariant::DEFAULT,
        );
        let sign = |effect_data| {
            let mut tx = sighash_tx();
            let effects = V7EffectBundleBytes::Opaque(
                OpaqueEffectBundleBytes::from_parts(key, vec![1]).unwrap(),
            );
            tx.uninterpreted_bundles.insert(
                key.bundle_type(),
                crate::transaction::uninterpreted::Bundle::from_parts(effects, None).unwrap(),
            );
            let mut provider = zip248::SuppliedBundleDigests::new();
            provider
                .insert_effects(key, Params::new().hash_length(32).hash(effect_data))
                .unwrap();
            *V7SighashData::from_authorizing_context(&tx, &provider)
                .unwrap()
                .signature_hash(&V7SignatureContext::SaplingBinding)
                .unwrap()
                .as_ref()
        };
        assert_ne!(sign(b"first"), sign(b"other"));
    }

    /// [ZIP 248 §S.7.i](https://zips.z.cash/zip-0248#s-7-transparent-signature-context):
    /// the transparent context is `prevout || value || scriptPubKey || nSequence ||
    /// input_index`, and the index is the local one rather than the spent output's.
    #[test]
    fn v7_transparent_context_layout_follows_s7() {
        let tx = sighash_tx();
        let scripts = scripts();
        let parts = tx.digest(TxIdDigester, &()).unwrap();
        let txid = to_txid_v7(tx.consensus_branch_id.into(), &parts);
        let (amounts, scripts_digest) = input_digests();
        let sighash_data = V7SighashData::from_authorizing_context(&sighash_tx(), &()).unwrap();

        for i in 0..2 {
            let mut context = Vec::new();
            write_outpoint(
                &mut context,
                tx.transparent_bundle().unwrap().vin()[i].prevout(),
            )
            .unwrap();
            context.extend_from_slice(&(VALUE[i] as i64).to_le_bytes());
            write_script(&mut context, &scripts[i]).unwrap();
            context.extend_from_slice(&SEQUENCE[i].to_le_bytes());
            context.extend_from_slice(&(i as u16).to_le_bytes());

            let preimage = preimage(txid.as_ref(), &amounts, &scripts_digest, 0, &context);
            // S.7.i: 32-byte prevout hash, then its 4-byte index.
            assert_eq!(&preimage[PREFIX_LEN..PREFIX_LEN + 32], &PREVOUT_HASH[i]);
            assert_eq!(
                &preimage[PREFIX_LEN + 32..PREFIX_LEN + 36],
                &PREVOUT_INDEX[i].to_le_bytes()
            );
            // S.7.ii: 8-byte signed value.
            assert_eq!(
                &preimage[PREFIX_LEN + 36..PREFIX_LEN + 44],
                &(VALUE[i] as i64).to_le_bytes()
            );
            // S.7.iii: compactSize length, then the script.
            let script_len = preimage[PREFIX_LEN + 44] as usize;
            assert_eq!(script_len, scripts[i].0.0.len());
            let sequence_offset = PREFIX_LEN + 45 + script_len;
            assert_eq!(
                &preimage[sequence_offset..sequence_offset + 4],
                &SEQUENCE[i].to_le_bytes()
            );
            // S.7.v: the local input index.
            assert_eq!(&preimage[sequence_offset + 4..], &(i as u16).to_le_bytes());

            assert_eq!(
                sighash_data
                    .signature_hash(&V7SignatureContext::Transparent { index: i })
                    .unwrap()
                    .as_ref(),
                &digest(&preimage),
            );
        }
    }

    /// [ZIP 248 §S.3](https://zips.z.cash/zip-0248#s-3-amounts_sig_digest) and
    /// [§S.4](https://zips.z.cash/zip-0248#s-4-scriptpubkeys_sig_digest): with no
    /// transparent inputs, both are personalized hashes of the empty byte array, and the
    /// digest is still not the txid.
    /// A version 7 transaction with no transparent bundle.
    fn no_input_tx() -> TransactionData<crate::transaction::parts::NativeBundles<TestUnauthorized>>
    {
        let mut vp = zip248::ValuePoolDeltasBuilder::new();
        vp.set_fee(Zatoshis::const_from_u64(500)).unwrap();
        TransactionData::<crate::transaction::parts::NativeBundles<TestUnauthorized>>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from(100u32),
            vp.build(),
            None,
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap()
    }

    #[test]
    fn v7_signature_without_transparent_inputs_uses_empty_input_digests() {
        let tx = no_input_tx();
        let parts = tx.digest(TxIdDigester, &()).unwrap();
        let txid = to_txid_v7(tx.consensus_branch_id.into(), &parts);

        let empty = |personal| {
            Params::new()
                .hash_length(32)
                .personal(personal)
                .hash(&[])
                .as_bytes()
                .try_into()
                .unwrap()
        };
        let amounts: [u8; 32] = empty(b"ZTxTrAmountsHash");
        let scripts: [u8; 32] = empty(b"ZTxTrScriptsHash");

        let preimage_bytes = preimage(txid.as_ref(), &amounts, &scripts, 2, &[]);
        let expected = digest(&preimage_bytes);
        assert_ne!(expected, *txid.as_ref());
        assert_eq!(
            hex::encode(expected),
            crate::transaction::zip248_vectors::hex("signature-no-inputs.sapling-binding"),
        );

        assert_eq!(
            v7_signature_hash(&tx, &V7SignatureContext::SaplingBinding, &parts).as_ref(),
            &expected,
        );

        // The same empty input digests serve every bundle and context. The
        // transaction has no shielded bundle either, so use a binding context,
        // which carries no index.
        let preimage_bytes = preimage(txid.as_ref(), &amounts, &scripts, 4, &[]);
        assert_eq!(
            hex::encode(digest(&preimage_bytes)),
            crate::transaction::zip248_vectors::hex("signature-no-inputs.ironwood-binding"),
        );
        assert_eq!(
            v7_signature_hash(&tx, &V7SignatureContext::IronwoodBinding, &parts).as_ref(),
            &digest(&preimage_bytes),
        );
    }
}

/// `TxIdDigester` builds the complete v7 digest tree, so the conventional
/// `digest(TxIdDigester)` path yields the same digests, and the same
/// transaction identifier, as the transaction's own `txid_digests`/`txid`.
#[test]
fn v7_txid_digester_builds_the_complete_tree() {
    use super::zip248;
    use zcash_protocol::consensus::BlockHeight;

    let mut vp = zip248::ValuePoolDeltasBuilder::new();
    vp.set_fee(Zatoshis::from_u64(1000).unwrap()).unwrap();

    let tx = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
        TxVersion::V7,
        BranchId::Nu8,
        0,
        BlockHeight::from(100u32),
        vp.build(),
        None,
        None,
        None,
        None,
        None,
        None,
        Default::default(),
    )
    .unwrap();

    let conventional = tx.digest(TxIdDigester, &()).unwrap();
    let own = tx.txid_digests(&()).unwrap();
    assert_eq!(conventional.header_digest, own.header_digest);
    assert!(conventional.transparent_digests.is_none());
    assert!(conventional.coinbase_digest.is_none());
    assert!(conventional.sapling_digest.is_none());
    assert!(conventional.orchard_digest.is_none());
    assert!(conventional.ironwood_digest.is_none());
    assert_eq!(
        conventional.value_pool_deltas_digest,
        own.value_pool_deltas_digest
    );
    assert!(conventional.value_pool_deltas_digest.is_some());

    let txid = super::txid::to_txid(TxVersion::V7, BranchId::Nu8, &conventional).unwrap();
    assert_eq!(txid, parse_v7_fixture(tx).txid());
}

#[cfg(test)]
mod zip248_tests {
    use super::super::zip248::{self, BundleType, ValuePoolDeltasBuilder};
    use alloc::vec::Vec;
    use zcash_protocol::value::{ZatBalance, Zatoshis};

    /// Writes one `mEffectBundles`/`mAuthBundles` TLV entry.
    fn write_framing(buf: &mut Vec<u8>, bundle_type: u64, bundle_variant: u64, data: &[u8]) {
        crate::transaction::bytes::write_bundle_data_framing(
            &mut *buf,
            zip248::BundleId::new(
                zip248::BundleType::new(bundle_type).expect("bundle type is in range"),
                zip248::BundleVariant::new(bundle_variant).expect("bundle variant is in range"),
            ),
            data,
        )
        .unwrap();
    }

    #[test]
    fn value_pool_deltas_write_read_roundtrip() {
        use crate::transaction::bytes::ValuePoolDeltaBytes;

        let mut vp = ValuePoolDeltasBuilder::new();
        vp.set(
            zip248::BundleId::new(BundleType::SAPLING, zip248::BundleVariant::DEFAULT),
            ZatBalance::from_i64(100_000).unwrap(),
        )
        .unwrap();
        vp.set(
            zip248::BundleId::new(BundleType::ORCHARD, zip248::BundleVariant::DEFAULT),
            ZatBalance::from_i64(-50_000).unwrap(),
        )
        .unwrap();
        vp.set_fee(Zatoshis::from_u64(1_000).unwrap()).unwrap();

        let entries = vp.build().to_wire_entries();
        let mut buf = Vec::new();
        zcash_encoding::CompactSize::write(&mut buf, entries.len()).unwrap();
        for entry in &entries {
            entry.write(&mut buf).unwrap();
        }

        let mut cursor = &buf[..];
        let n = zcash_encoding::CompactSize::read_t::<_, usize>(&mut cursor).unwrap();
        let mut vp2 = ValuePoolDeltasBuilder::new();
        for _ in 0..n {
            let entry = ValuePoolDeltaBytes::read(&mut cursor).unwrap();
            vp2.insert(
                entry.bundle_type(),
                entry.bundle_variant(),
                ZatBalance::from_i64(entry.value()).unwrap(),
            )
            .unwrap();
        }
        let vp2 = vp2.build();

        assert_eq!(
            vp2.value_delta(crate::transaction::zip248::BundleType::SAPLING),
            Some(ZatBalance::from_i64(100_000).unwrap())
        );
        assert_eq!(
            vp2.value_delta(crate::transaction::zip248::BundleType::ORCHARD),
            Some(ZatBalance::from_i64(-50_000).unwrap())
        );
        assert_eq!(vp2.fee(), Some(Zatoshis::from_u64(1_000).unwrap()));
    }

    /// Verifies that a v7 transaction with an unknown bundle type can be
    /// parsed and re-serialized at the byte layer (ZIP 248 forward
    /// compatibility). Typed inspection retains its payloads without inventing
    /// a digest.
    #[test]
    fn unknown_bundle_roundtrip() {
        use super::super::{
            AllNativeTransaction,
            bytes::{
                BundleType, BundleVariant, OpaqueAuthBundleBytes, OpaqueEffectBundleBytes,
                TransactionBytes, V7AuthBundleBytes, V7EffectBundleBytes, V7TransactionBodyBytes,
            },
        };
        use zcash_protocol::consensus::{BlockHeight, BranchId};

        let id = zip248::BundleId::new(
            BundleType::new(42).expect("bundle type is in range"),
            BundleVariant::new(0).expect("bundle variant is in range"),
        );
        let opaque = OpaqueEffectBundleBytes::from_parts(id, vec![0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        let opaque_auth = OpaqueAuthBundleBytes::from_parts(id, vec![0xCA, 0xFE]).unwrap();
        let body = V7TransactionBodyBytes::from_parts(
            vec![],
            vec![V7EffectBundleBytes::Opaque(opaque)],
            vec![V7AuthBundleBytes::Opaque(opaque_auth)],
        )
        .unwrap();
        let tx = TransactionBytes::from_v7_parts(
            u32::from(BranchId::Nu8),
            BlockHeight::from_u32(100),
            body,
        )
        .unwrap();

        let mut buf = Vec::new();
        tx.write(&mut buf).unwrap();

        // The byte layer parses and re-serializes the unknown bundle.
        let tx2 = TransactionBytes::read(&buf[..]).unwrap();
        let body = tx2.body().as_v7().unwrap();
        let unknowns: Vec<_> = body.opaque_effect_bundles().collect();
        assert_eq!(unknowns.len(), 1);
        assert_eq!(unknowns[0].id().bundle_type().to_u64(), 42);
        assert_eq!(unknowns[0].payload(), &[0xDE, 0xAD, 0xBE, 0xEF]);
        let unknown_auth: Vec<_> = body.opaque_auth_bundles().collect();
        assert_eq!(unknown_auth.len(), 1);
        assert_eq!(unknown_auth[0].payload(), &[0xCA, 0xFE]);

        let mut buf2 = Vec::new();
        tx2.write(&mut buf2).unwrap();
        assert_eq!(buf, buf2);

        let inspected = crate::transaction::TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_bytes(tx2, BranchId::Nu8)
        .unwrap();
        assert_eq!(
            inspected.uninterpreted_bundles()[&id.bundle_type()]
                .effects()
                .as_opaque()
                .unwrap()
                .payload(),
            &[0xDE, 0xAD, 0xBE, 0xEF],
        );
        assert_eq!(
            inspected.uninterpreted_bundles()[&id.bundle_type()]
                .auth()
                .unwrap()
                .as_opaque()
                .unwrap()
                .payload(),
            &[0xCA, 0xFE],
        );
        // Computing an identifier still requires an effecting digest.
        assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
    }

    /// Value-pool-only entries keep their open identifiers in the typed map,
    /// because they carry no effecting or authorizing payload that the typed
    /// representation would have to interpret.
    #[test]
    fn unknown_value_pool_delta_is_retained_in_typed_transaction() {
        use super::super::{
            AllNativeTransaction,
            bytes::{
                BundleType, BundleVariant, TransactionBytes, V7TransactionBodyBytes,
                ValuePoolDeltaBytes,
            },
        };
        use zcash_protocol::consensus::{BlockHeight, BranchId};
        use zcash_protocol::value::ZatBalance;

        const UNKNOWN_BUNDLE_TYPE: u64 = 77;
        let bundle_type = BundleType::new(UNKNOWN_BUNDLE_TYPE).expect("bundle type is in range");
        let delta =
            ValuePoolDeltaBytes::from_parts(bundle_type, BundleVariant::DEFAULT, 123).unwrap();
        let body = V7TransactionBodyBytes::from_parts(vec![delta], vec![], vec![]).unwrap();
        let tx = TransactionBytes::from_v7_parts(
            u32::from(BranchId::Nu8),
            BlockHeight::from_u32(100),
            body,
        )
        .unwrap();

        let mut buf = Vec::new();
        tx.write(&mut buf).unwrap();

        let typed = AllNativeTransaction::read(&buf[..], BranchId::Nu8).unwrap();
        assert_eq!(
            typed.value_pool_deltas().value_delta(bundle_type),
            Some(ZatBalance::from_i64(123).unwrap())
        );
        assert_eq!(
            typed.value_pool_deltas().bundle_variant(bundle_type),
            Some(BundleVariant::DEFAULT)
        );
    }

    // -- Consensus rule tests --------------------------------------------------

    mod consensus_rules {
        use super::super::super::{
            Authorized, TransactionData, TxVersion, V7ConsensusError, ZatBalance, sprout, zip248,
        };
        use alloc::vec::Vec;
        use zcash_encoding::CompactSize;
        use zcash_protocol::consensus::{BlockHeight, BranchId};
        use zcash_protocol::value::{BalanceError, MAX_BALANCE, Zatoshis};

        fn make_v7(
            vp: zip248::ValuePoolDeltas,
        ) -> TransactionData<crate::transaction::parts::NativeBundles<Authorized>> {
            TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                vp,
                None,
                None,
                None,
                None,
                None,
                None,
                Default::default(),
            )
            .unwrap()
        }

        /// A transparent bundle with one input and one output, satisfying both
        /// the input- and output-side conditions.
        fn transparent_bundle() -> ::transparent::bundle::Bundle<
            ::transparent::bundle::Authorized,
            zcash_protocol::value::Zatoshis,
        > {
            use ::transparent::{
                address::Script,
                bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
            };

            Bundle::from_legacy_parts(
                vec![TxIn::from_parts(
                    OutPoint::new([1; 32], 2),
                    Script::default(),
                    3,
                )],
                vec![TxOut::new(
                    Zatoshis::from_u64(1000).unwrap(),
                    Script::default(),
                )],
                Authorized,
            )
        }

        /// A transparent bundle with outputs but no inputs, as a coinbase
        /// transaction may carry.
        fn transparent_outputs_only() -> ::transparent::bundle::Bundle<
            ::transparent::bundle::Authorized,
            zcash_protocol::value::Zatoshis,
        > {
            use ::transparent::{
                address::Script,
                bundle::{Authorized, Bundle, TxOut},
            };

            Bundle::from_legacy_parts(
                vec![],
                vec![TxOut::new(
                    Zatoshis::from_u64(1000).unwrap(),
                    Script::default(),
                )],
                Authorized,
            )
        }

        fn make_v7_with_transparent(
            vp: zip248::ValuePoolDeltas,
            transparent: ::transparent::bundle::Bundle<
                ::transparent::bundle::Authorized,
                zcash_protocol::value::Zatoshis,
            >,
        ) -> TransactionData<crate::transaction::parts::NativeBundles<Authorized>> {
            TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                vp,
                Some(transparent),
                None,
                None,
                None,
                None,
                None,
                Default::default(),
            )
            .unwrap()
        }

        /// Builds a typed v7 transaction with a transparent bundle and an
        /// Ironwood bundle, for balance tests that need a second effecting
        /// bundle type.
        fn make_v7_with_ironwood(
            vp: zip248::ValuePoolDeltas,
            transparent: ::transparent::bundle::Bundle<
                ::transparent::bundle::Authorized,
                zcash_protocol::value::Zatoshis,
            >,
            ironwood: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
        ) -> TransactionData<crate::transaction::parts::NativeBundles<Authorized>> {
            let ironwood = super::super::bundle_with_flags(&ironwood, 7);
            let ironwood = super::super::orchard_with_balance(
                ironwood,
                vp.value_delta(crate::transaction::zip248::BundleType::IRONWOOD)
                    .unwrap_or(ZatBalance::zero()),
            );
            TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                vp,
                Some(transparent),
                None,
                None,
                None,
                Some(ironwood),
                None,
                Default::default(),
            )
            .unwrap()
        }

        /// Builds a coinbase bundle paying out `subsidy` zatoshis with
        /// `lockbox` of it deposited into the lockbox.
        fn coinbase_bundle(subsidy: u64, lockbox: u64) -> zip248::CoinbaseBundle {
            zip248::CoinbaseBundle::from_parts(
                BlockHeight::from(100u32),
                Zatoshis::from_u64(subsidy).unwrap(),
                if lockbox == 0 {
                    vec![]
                } else {
                    vec![(
                        zip248::LockboxId::DEFERRED_POOL,
                        Zatoshis::from_u64(lockbox).unwrap(),
                    )]
                },
                vec![],
                None,
            )
            .expect("valid coinbase bundle")
        }

        fn make_v7_coinbase(
            vp: zip248::ValuePoolDeltas,
            coinbase: zip248::CoinbaseBundle,
        ) -> TransactionData<crate::transaction::parts::NativeBundles<Authorized>> {
            TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                vp,
                Some(transparent_outputs_only()),
                None,
                None,
                None,
                None,
                Some(coinbase),
                Default::default(),
            )
            .unwrap()
        }

        /// Records a fee bundle value. [`zip248::ValuePoolDeltasBuilder::set_fee`]
        /// stores the negative delta of a fee-paying transaction; a coinbase
        /// collects fees, so its delta is positive.
        fn collect_fee(vp: &mut zip248::ValuePoolDeltasBuilder, fee: i64) {
            vp.insert(
                zip248::BundleType::FEE,
                zip248::BundleVariant::DEFAULT,
                ZatBalance::from_i64(fee).unwrap(),
            )
            .unwrap();
        }

        #[test]
        fn coinbase_unknown_lockbox_is_retained_but_rejected_locally() {
            let lockbox_id = zip248::LockboxId::new(253).unwrap();
            let coinbase = zip248::CoinbaseBundle::from_parts(
                BlockHeight::from_u32(100),
                Zatoshis::const_from_u64(1),
                vec![(lockbox_id, Zatoshis::const_from_u64(1))],
                vec![],
                None,
            )
            .unwrap();
            let data = make_v7_coinbase(zip248::ValuePoolDeltas::empty(), coinbase.clone());
            let expected = V7ConsensusError::UnregisteredLockboxId { lockbox_id };
            assert_eq!(data.check_v7_consensus_rules(), Err(expected.clone()));
            let tx = data.freeze().unwrap();
            let mut wire = vec![];
            tx.write(&mut wire).unwrap();
            let parsed = crate::transaction::bytes::TransactionBytes::read(&wire[..]).unwrap();
            let mut rewritten = vec![];
            parsed.write(&mut rewritten).unwrap();
            assert_eq!(rewritten, wire);
            assert_eq!(parsed.v7_txid(&()).unwrap(), tx.txid());
            assert_eq!(tx.coinbase_bundle(), Some(&coinbase));
            assert!(matches!(parsed.validate_v7(),
                Err(crate::transaction::V7ValidationError::Consensus(error)) if error == expected));
        }

        #[test]
        fn coinbase_fee_delta_must_be_nonnegative() {
            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            vp.set_fee(Zatoshis::from_u64(1000).unwrap()).unwrap(); // stored as -1000
            let tx = make_v7_coinbase(vp.build(), coinbase_bundle(0, 0));
            assert_eq!(
                tx.check_v7_consensus_rules(),
                Err(V7ConsensusError::CoinbaseFeeDeltaNegative {
                    value: ZatBalance::from_i64(-1000).unwrap(),
                }),
            );
        }

        #[test]
        fn coinbase_vp_delta_must_account_for_the_fee_contribution() {
            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            // Issue 100, lock 20, gross fees 10. The ZIP 235 contribution is
            // 6, so the required delta is 74, not 80.
            vp.set(
                zip248::BundleId::new(zip248::BundleType::COINBASE, zip248::BundleVariant::DEFAULT),
                ZatBalance::from_i64(80).unwrap(),
            )
            .unwrap();
            collect_fee(&mut vp, 10);
            vp.set(
                zip248::BundleId::new(
                    zip248::BundleType::TRANSPARENT,
                    zip248::BundleVariant::DEFAULT,
                ),
                ZatBalance::from_i64(-90).unwrap(),
            )
            .unwrap();
            let tx = make_v7_coinbase(vp.build(), coinbase_bundle(100, 20));
            assert_eq!(
                tx.check_v7_consensus_rules(),
                Err(V7ConsensusError::CoinbaseValueDeltaMismatch {
                    expected: 74,
                    actual: ZatBalance::from_i64(80).unwrap(),
                }),
            );
        }

        #[test]
        fn balanced_coinbase_passes() {
            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            // The bundle contributes 74 (100 subsidy less the 20 lockbox
            // deposit and the 6 fee contribution) and the fee bundle
            // contributes the gross 10; the transparent outputs consume all
            // 84.
            vp.set(
                zip248::BundleId::new(zip248::BundleType::COINBASE, zip248::BundleVariant::DEFAULT),
                ZatBalance::from_i64(74).unwrap(),
            )
            .unwrap();
            collect_fee(&mut vp, 10);
            vp.set(
                zip248::BundleId::new(
                    zip248::BundleType::TRANSPARENT,
                    zip248::BundleVariant::DEFAULT,
                ),
                ZatBalance::from_i64(-84).unwrap(),
            )
            .unwrap();
            let mut tx = make_v7_coinbase(vp.build(), coinbase_bundle(100, 20));
            tx.transparent_bundle = Some(::transparent::bundle::Bundle::from_legacy_parts(
                vec![],
                vec![::transparent::bundle::TxOut::new(
                    Zatoshis::const_from_u64(84),
                    ::transparent::address::Script::default(),
                )],
                ::transparent::bundle::Authorized,
            ));
            assert_eq!(tx.check_v7_consensus_rules(), Ok(()));
        }

        /// A coinbase transaction collects fees rather than paying them, so
        /// `fee_paid` reports that it does not know, even when the transaction
        /// balances.
        #[test]
        fn coinbase_fee_paid_is_unknown() {
            use ::transparent::{
                address::Script,
                bundle::{Authorized as TransparentAuthorized, Bundle, TxOut},
            };

            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            // Subsidy 100, lockbox 20, gross fees 10: the bundle contributes
            // 74 and the transparent outputs consume the remaining 84.
            vp.set(
                zip248::BundleId::new(zip248::BundleType::COINBASE, zip248::BundleVariant::DEFAULT),
                ZatBalance::from_i64(74).unwrap(),
            )
            .unwrap();
            collect_fee(&mut vp, 10);
            vp.set(
                zip248::BundleId::new(
                    zip248::BundleType::TRANSPARENT,
                    zip248::BundleVariant::DEFAULT,
                ),
                ZatBalance::from_i64(-84).unwrap(),
            )
            .unwrap();

            let transparent = Bundle::from_legacy_parts(
                vec![],
                vec![TxOut::new(
                    Zatoshis::from_u64(84).unwrap(),
                    Script::default(),
                )],
                TransparentAuthorized,
            );
            let tx = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                vp.build(),
                Some(transparent),
                None,
                None,
                None,
                None,
                Some(coinbase_bundle(100, 20)),
                Default::default(),
            )
            .unwrap();
            assert_eq!(tx.check_v7_consensus_rules(), Ok(()));

            assert_eq!(
                tx.fee_paid(|_| Ok::<_, zcash_protocol::value::BalanceError>(None))
                    .unwrap(),
                None,
            );
        }

        /// A non-coinbase v7 transaction's fee is explicit, so it is known
        /// without resolving any previous output.
        #[test]
        fn non_coinbase_fee_paid_needs_no_prevouts() {
            /// Called if the prevout callback is used, which it must not be.
            fn panic_prevout(
                _: &::transparent::bundle::OutPoint,
            ) -> Result<Option<Zatoshis>, zcash_protocol::value::BalanceError> {
                panic!("the explicit v7 fee must not consult the prevout callback")
            }

            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            vp.set(
                zip248::BundleId::new(
                    zip248::BundleType::TRANSPARENT,
                    zip248::BundleVariant::DEFAULT,
                ),
                ZatBalance::from_i64(100).unwrap(),
            )
            .unwrap();
            collect_fee(&mut vp, -100);

            let tx = make_v7_with_transparent(vp.build(), transparent_outputs_only());
            assert_eq!(
                tx.fee_paid(panic_prevout).unwrap(),
                Some(Zatoshis::from_u64(100).unwrap()),
            );
        }

        /// An absent fee entry reads as zero.
        #[test]
        fn non_coinbase_fee_paid_defaults_to_zero() {
            let tx = make_v7_with_transparent(
                zip248::ValuePoolDeltas::empty(),
                transparent_outputs_only(),
            );
            assert_eq!(
                tx.fee_paid(|_| Ok::<_, zcash_protocol::value::BalanceError>(None))
                    .unwrap(),
                Some(Zatoshis::ZERO),
            );
        }

        #[test]
        fn non_coinbase_fee_paid_rejects_positive_delta() {
            /// The smallest positive fee delta.
            const MIN_POSITIVE_DELTA: i64 = 1;

            for value in [MIN_POSITIVE_DELTA, MAX_BALANCE] {
                let mut vp = zip248::ValuePoolDeltasBuilder::new();
                collect_fee(&mut vp, value);
                let data = make_v7_with_transparent(vp.build(), transparent_bundle());
                assert_eq!(
                    data.fee_paid(|_| -> Result<Option<Zatoshis>, BalanceError> {
                        panic!("the explicit v7 fee must not consult the prevout callback")
                    }),
                    Err(BalanceError::Underflow),
                );

                let parsed = super::super::parse_v7_fixture(data);
                assert_eq!(
                    parsed.fee_paid(|_| -> Result<Option<Zatoshis>, BalanceError> {
                        panic!("the explicit v7 fee must not consult the prevout callback")
                    }),
                    Err(BalanceError::Underflow),
                );
            }
        }

        #[test]
        fn coinbase_bundle_rejects_lockbox_above_subsidy() {
            assert!(
                zip248::CoinbaseBundle::from_parts(
                    BlockHeight::from(100u32),
                    Zatoshis::from_u64(2).unwrap(),
                    vec![(
                        zip248::LockboxId::DEFERRED_POOL,
                        Zatoshis::from_u64(3).unwrap()
                    )],
                    vec![],
                    None,
                )
                .is_none()
            );
        }

        #[test]
        fn coinbase_bundle_rejects_oversized_coinbase_data() {
            assert!(
                zip248::CoinbaseBundle::from_parts(
                    BlockHeight::from(100u32),
                    Zatoshis::ZERO,
                    vec![],
                    vec![0u8; zip248::MAX_COINBASE_DATA_LEN + 1],
                    None,
                )
                .is_none()
            );
        }

        #[test]
        fn coinbase_bundle_accepts_every_nonzero_block_height() {
            for height in [0u32, 1, 499_999_999, 500_000_000, u32::MAX] {
                let bundle = zip248::CoinbaseBundle::from_parts(
                    height.into(),
                    Zatoshis::ZERO,
                    vec![],
                    vec![],
                    None,
                );
                assert_eq!(bundle.is_some(), height != 0);
            }
        }

        #[test]
        fn coinbase_bundle_bytes_roundtrip() {
            let bundle = crate::transaction::bytes::CoinbaseBundleBytes::from_parts(
                BlockHeight::from(123_456u32),
                312_500_000,
                vec![(zip248::LockboxId::DEFERRED_POOL, 31_250_000)],
                b"miner data".to_vec(),
                None,
            )
            .expect("coinbase byte bundle construction is infallible");

            let mut buf = alloc::vec::Vec::new();
            bundle.write(&mut buf).unwrap();
            let decoded = crate::transaction::bytes::CoinbaseBundleBytes::read(&buf[..]).unwrap();
            assert_eq!(decoded, bundle);

            let mut rewritten = alloc::vec::Vec::new();
            decoded.write(&mut rewritten).unwrap();
            assert_eq!(rewritten, buf);
        }

        #[test]
        fn typed_coinbase_bundle_writes_expected_encoding() {
            let bundle = zip248::CoinbaseBundle::from_parts(
                BlockHeight::from(123_456u32),
                Zatoshis::from_u64(312_500_000).unwrap(),
                vec![(
                    zip248::LockboxId::DEFERRED_POOL,
                    Zatoshis::from_u64(31_250_000).unwrap(),
                )],
                b"miner data".to_vec(),
                None,
            )
            .expect("valid coinbase bundle");

            let bytes = crate::transaction::bytes::CoinbaseBundleBytes::from(&bundle);
            let mut encoded = alloc::vec::Vec::new();
            bytes.write(&mut encoded).unwrap();

            let mut expected = alloc::vec::Vec::new();
            expected.extend_from_slice(&123_456u32.to_le_bytes());
            expected.extend_from_slice(&312_500_000u64.to_le_bytes());
            CompactSize::write(&mut expected, 1).unwrap();
            CompactSize::write(&mut expected, 0).unwrap();
            expected.extend_from_slice(&31_250_000u64.to_le_bytes());
            CompactSize::write(&mut expected, b"miner data".len()).unwrap();
            expected.extend_from_slice(b"miner data");
            // The zero miner-signal count is committed and written even with no
            // signals.
            CompactSize::write(&mut expected, 0).unwrap();

            assert_eq!(encoded, expected);
            assert_eq!(bytes.to_coinbase_bundle().unwrap(), bundle);
        }

        #[test]
        fn non_coinbase_fee_delta_must_be_nonpositive() {
            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            // Manually insert a positive fee delta (simulating a coinbase-style
            // fee entry in a non-coinbase transaction).
            vp.insert(
                zip248::BundleType::FEE,
                zip248::BundleVariant::DEFAULT,
                ZatBalance::from_i64(1000).unwrap(),
            )
            .unwrap();
            let tx = make_v7(vp.build());
            assert_eq!(
                tx.check_v7_consensus_rules(),
                Err(V7ConsensusError::NonCoinbaseFeeDeltaPositive {
                    value: ZatBalance::from_i64(1000).unwrap(),
                }),
            );
        }

        #[test]
        fn vp_deltas_must_balance() {
            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            // The transparent bundle adds 100k to the pool but nothing
            // subtracts it.
            vp.set(
                zip248::BundleId::new(
                    zip248::BundleType::TRANSPARENT,
                    zip248::BundleVariant::DEFAULT,
                ),
                zcash_protocol::value::ZatBalance::from_i64(100_000).unwrap(),
            )
            .unwrap();
            let tx = make_v7_with_transparent(vp.build(), transparent_bundle());
            let err = tx.check_v7_consensus_rules().unwrap_err();
            assert!(matches!(err, V7ConsensusError::ValueImbalance { .. }));
        }

        #[test]
        fn balanced_non_coinbase_passes() {
            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            vp.set_fee(Zatoshis::from_u64(1000).unwrap()).unwrap(); // -1000
            vp.set(
                zip248::BundleId::new(
                    zip248::BundleType::TRANSPARENT,
                    zip248::BundleVariant::DEFAULT,
                ),
                zcash_protocol::value::ZatBalance::from_i64(1000).unwrap(),
            )
            .unwrap(); // +1000
            let tx = make_v7_with_transparent(vp.build(), transparent_bundle());
            assert_eq!(tx.check_v7_consensus_rules(), Ok(()));
        }

        fn sprout_bundle() -> sprout::Bundle {
            sprout::Bundle {
                joinsplits: vec![],
                joinsplit_pubkey: [0; 32],
                joinsplit_sig: [0; 64],
            }
        }

        /// ZIP 248 has no Sprout bundle type, so the typed consensus check
        /// rejects one rather than leaving the failure to serialization.
        #[test]
        fn sprout_bundle_is_rejected() {
            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            vp.set_fee(Zatoshis::from_u64(1000).unwrap()).unwrap();
            vp.set(
                zip248::BundleId::new(
                    zip248::BundleType::TRANSPARENT,
                    zip248::BundleVariant::DEFAULT,
                ),
                ZatBalance::from_i64(1000).unwrap(),
            )
            .unwrap();

            let tx = TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                vp.build(),
                Some(transparent_bundle()),
                Some(sprout_bundle()),
                None,
                None,
                None,
                None,
                Default::default(),
            )
            .unwrap();
            assert_eq!(
                tx.check_v7_consensus_rules(),
                Err(V7ConsensusError::SproutBundlePresent)
            );
            // Serialization rejects it too, before writing anything.
            let mut wire = Vec::new();
            let unfrozen = crate::transaction::AllNativeTransaction {
                txid: crate::transaction::TxId::from_bytes([0; 32]),
                data: tx.clone(),
            };
            assert!(unfrozen.write_v7(&mut wire).is_err());
            assert!(tx.freeze().is_err());
            assert!(wire.is_empty());
        }

        /// Value conservation sums every entry together, whatever its bundle
        /// type.
        #[test]
        fn vp_deltas_balance_across_bundle_types() {
            let mut runner = proptest::test_runner::TestRunner::default();
            let ironwood = super::super::test_ironwood_bundle(&mut runner);

            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            vp.insert(
                zip248::BundleType::TRANSPARENT,
                zip248::BundleVariant::DEFAULT,
                ZatBalance::from_i64(2000).unwrap(),
            )
            .unwrap();
            vp.insert(
                zip248::BundleType::FEE,
                zip248::BundleVariant::DEFAULT,
                ZatBalance::from_i64(-1000).unwrap(),
            )
            .unwrap();
            vp.insert(
                zip248::BundleType::IRONWOOD,
                zip248::BundleVariant::DEFAULT,
                ZatBalance::from_i64(-1000).unwrap(),
            )
            .unwrap();
            let tx = make_v7_with_ironwood(vp.build(), transparent_bundle(), ironwood);
            assert_eq!(tx.check_v7_consensus_rules(), Ok(()));
        }

        /// The sum is accumulated widened, so large offsetting entries do not
        /// spuriously fail a transaction whose total is zero.
        #[test]
        fn vp_deltas_balance_with_large_offsetting_entries() {
            let mut runner = proptest::test_runner::TestRunner::default();
            let ironwood = super::super::test_ironwood_bundle(&mut runner);

            let max = i64::try_from(zcash_protocol::value::MAX_MONEY).unwrap();
            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            vp.insert(
                zip248::BundleType::TRANSPARENT,
                zip248::BundleVariant::DEFAULT,
                ZatBalance::from_i64(max).unwrap(),
            )
            .unwrap();
            vp.insert(
                zip248::BundleType::FEE,
                zip248::BundleVariant::DEFAULT,
                ZatBalance::from_i64(-(max - 1)).unwrap(),
            )
            .unwrap();
            vp.insert(
                zip248::BundleType::IRONWOOD,
                zip248::BundleVariant::DEFAULT,
                ZatBalance::from_i64(-1).unwrap(),
            )
            .unwrap();
            let tx = make_v7_with_ironwood(vp.build(), transparent_bundle(), ironwood);
            assert_eq!(tx.check_v7_consensus_rules(), Ok(()));
        }
    }

    // -- Parsing rule rejection tests ------------------------------------------

    mod parsing_rules {
        use super::super::super::{AllNativeTransaction, zip248};
        use super::write_framing;
        use alloc::vec::Vec;
        use zcash_encoding::CompactSize;
        use zcash_protocol::consensus::BranchId;
        use zcash_protocol::constants::{MAX_BLOCK_BYTES, V7_TX_VERSION, V7_VERSION_GROUP_ID};

        /// Builds a minimal v7 transaction header (16 bytes).
        fn v7_header(branch_id: BranchId) -> Vec<u8> {
            let mut buf = Vec::new();
            // header: version 7 with overwintered bit
            buf.extend_from_slice(&(V7_TX_VERSION | (1 << 31)).to_le_bytes());
            buf.extend_from_slice(&V7_VERSION_GROUP_ID.to_le_bytes());
            buf.extend_from_slice(&u32::from(branch_id).to_le_bytes());
            buf.extend_from_slice(&100u32.to_le_bytes()); // expiry_height
            buf
        }

        /// Appends empty VP deltas + empty effect/auth maps.
        fn append_empty_body(buf: &mut Vec<u8>) {
            CompactSize::write(&mut *buf, 0).unwrap(); // nValuePoolDeltas
            CompactSize::write(&mut *buf, 0).unwrap(); // nEffectBundles
            CompactSize::write(&mut *buf, 0).unwrap(); // nAuthBundles
        }

        /// The effecting data of a coinbase bundle at height 100 that issues
        /// nothing: `blockHeight || blockSubsidy || nLockboxDeposits ||
        /// coinbaseDataLen || minerSignalsCount`.
        fn coinbase_effects() -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&100u32.to_le_bytes());
            buf.extend_from_slice(&0u64.to_le_bytes());
            CompactSize::write(&mut buf, 0).unwrap(); // nLockboxDeposits
            CompactSize::write(&mut buf, 0).unwrap(); // coinbaseDataLen
            CompactSize::write(&mut buf, 0).unwrap(); // minerSignalsCount
            buf
        }

        /// Writes a VP delta entry directly to bytes.
        fn write_vp_entry(buf: &mut Vec<u8>, bundle_type: u64, variant: u64, value: i64) {
            CompactSize::write(&mut *buf, bundle_type as usize).unwrap();
            CompactSize::write(&mut *buf, variant as usize).unwrap();
            buf.extend_from_slice(&value.to_le_bytes());
        }

        /// Writes an `mEffectBundles`/`mAuthBundles` TLV entry.
        fn write_bundle_entry(
            buf: &mut Vec<u8>,
            bundle_type: zip248::BundleType,
            variant: zip248::BundleVariant,
            data: &[u8],
        ) {
            write_framing(&mut *buf, bundle_type.to_u64(), variant.to_u64(), data);
        }

        /// A v7 transaction carrying a single `mEffectBundles` entry.
        fn v7_with_effect_bundle(
            bundle_type: zip248::BundleType,
            variant: zip248::BundleVariant,
            data: &[u8],
        ) -> Vec<u8> {
            let mut buf = v7_header(BranchId::Nu8);
            CompactSize::write(&mut buf, 0).unwrap(); // nValuePoolDeltas
            CompactSize::write(&mut buf, 1).unwrap(); // nEffectBundles
            write_bundle_entry(&mut buf, bundle_type, variant, data);
            CompactSize::write(&mut buf, 0).unwrap(); // nAuthBundles
            buf
        }

        /// A transparent bundle holding only outputs has no authorizing input
        /// data, so ZIP 248 requires its `mAuthBundles` entry to be absent.
        #[test]
        fn transparent_outputs_only_reject_auth_entry_presence() {
            // nIn = 0, then one 1000-zatoshi output with an empty script.
            let mut effects = Vec::new();
            CompactSize::write(&mut effects, 0).unwrap();
            CompactSize::write(&mut effects, 1).unwrap();
            effects.extend_from_slice(&1_000u64.to_le_bytes());
            CompactSize::write(&mut effects, 0).unwrap();
            effects.extend_from_slice(&[0, 0]); // PQ counts

            let transparent = zip248::BundleType::TRANSPARENT;
            let variant = zip248::BundleVariant::DEFAULT;
            let buf = v7_with_effect_bundle(transparent, variant, &effects);

            let tx = AllNativeTransaction::read(&buf[..], BranchId::Nu8).unwrap();
            assert!(tx.transparent_bundle().is_some());
            let mut reserialized = Vec::new();
            tx.write(&mut reserialized).unwrap();
            assert_eq!(reserialized, buf);

            // A present-but-empty auth entry is prohibited.
            let mut with_empty_auth = v7_header(BranchId::Nu8);
            CompactSize::write(&mut with_empty_auth, 0).unwrap(); // nValuePoolDeltas
            CompactSize::write(&mut with_empty_auth, 1).unwrap(); // nEffectBundles
            write_bundle_entry(&mut with_empty_auth, transparent, variant, &effects);
            CompactSize::write(&mut with_empty_auth, 1).unwrap(); // nAuthBundles
            write_bundle_entry(&mut with_empty_auth, transparent, variant, &[]);

            assert!(
                crate::transaction::bytes::TransactionBytes::read(&with_empty_auth[..]).is_err()
            );
            assert!(AllNativeTransaction::read(&with_empty_auth[..], BranchId::Nu8).is_err());
        }

        /// An empty transparent effecting payload must be omitted.
        #[test]
        fn rejects_empty_transparent_effect_bundle() {
            let mut effects = Vec::new();
            CompactSize::write(&mut effects, 0).unwrap(); // nIn
            CompactSize::write(&mut effects, 0).unwrap(); // nOut
            let buf = v7_with_effect_bundle(
                zip248::BundleType::TRANSPARENT,
                zip248::BundleVariant::DEFAULT,
                &effects,
            );

            assert!(crate::transaction::bytes::TransactionBytes::read(&buf[..]).is_err());
            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }

        /// A transparent input count must not size an allocation before the
        /// inputs it claims have been read.
        #[test]
        fn rejects_transparent_input_count_exceeding_the_data() {
            let mut effects = Vec::new();
            CompactSize::write(&mut effects, 1 << 20).unwrap(); // nIn, with no inputs following
            let buf = v7_with_effect_bundle(
                zip248::BundleType::TRANSPARENT,
                zip248::BundleVariant::DEFAULT,
                &effects,
            );

            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }

        /// A bundle payload longer than a block cannot be part of a valid
        /// transaction, and must be rejected before it is allocated.
        #[test]
        fn rejects_bundle_data_longer_than_a_block() {
            let mut buf = v7_header(BranchId::Nu8);
            CompactSize::write(&mut buf, 0).unwrap(); // nValuePoolDeltas
            CompactSize::write(&mut buf, 1).unwrap(); // nEffectBundles
            CompactSize::write(&mut buf, zip248::BundleType::TRANSPARENT.to_u64() as usize)
                .unwrap();
            CompactSize::write(&mut buf, 0).unwrap(); // bundleVariant
            CompactSize::write(&mut buf, MAX_BLOCK_BYTES + 1).unwrap(); // claimed length

            let err = AllNativeTransaction::read(&buf[..], BranchId::Nu8).unwrap_err();
            let msg = alloc::format!("{err:?}");
            assert!(
                msg.contains("maximum block size"),
                "unexpected error: {msg}"
            );
        }

        /// A bundleType this implementation knows may carry a bundleVariant it
        /// does not. Reinterpreting it as the default variant would change the
        /// bytes it re-serializes to, so the byte layer preserves it opaquely.
        /// Typed inspection retains it without resolving its digest.
        #[test]
        fn preserves_unknown_variant_of_known_bundle_type() {
            use crate::transaction::bytes::{TransactionBytes, V7EffectBundleBytes};

            let opaque = [0xAAu8; 8];
            let unknown_variant =
                zip248::BundleVariant::new(zip248::BundleVariant::DEFAULT.to_u64() + 1)
                    .expect("bundle variant is in range");
            let buf = v7_with_effect_bundle(zip248::BundleType::SAPLING, unknown_variant, &opaque);

            let tx = TransactionBytes::read(&buf[..]).unwrap();
            let body = tx.body().as_v7().unwrap();
            assert!(matches!(
                body.effect_bundles()[0],
                V7EffectBundleBytes::Opaque(_)
            ));

            let mut reserialized = Vec::new();
            tx.write(&mut reserialized).unwrap();
            assert_eq!(reserialized, buf);

            let inspected = crate::transaction::TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_bytes(tx, BranchId::Nu8)
            .unwrap();
            let retained =
                inspected.uninterpreted_bundles()[&zip248::BundleType::SAPLING].effects();
            assert_eq!(retained.bundle_variant(), unknown_variant);
            assert_eq!(retained.as_opaque().unwrap().payload(), &opaque);
            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }

        #[test]
        fn rejects_out_of_order_vp_deltas() {
            let mut buf = v7_header(BranchId::Nu8);
            // 2 VP delta entries: Orchard (3) then Sapling (2) — wrong order.
            CompactSize::write(&mut buf, 2).unwrap();
            write_vp_entry(&mut buf, 3, 0, 100_000); // Orchard first (wrong)
            write_vp_entry(&mut buf, 2, 0, -100_000); // Sapling second
            CompactSize::write(&mut buf, 0).unwrap(); // nEffectBundles
            CompactSize::write(&mut buf, 0).unwrap(); // nAuthBundles

            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }

        #[test]
        fn rejects_duplicate_vp_deltas() {
            let mut buf = v7_header(BranchId::Nu8);
            CompactSize::write(&mut buf, 2).unwrap();
            write_vp_entry(&mut buf, 2, 0, 50_000);
            write_vp_entry(&mut buf, 2, 0, 50_000);
            CompactSize::write(&mut buf, 0).unwrap();
            CompactSize::write(&mut buf, 0).unwrap();

            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }

        #[test]
        fn rejects_oversized_coinbase_data() {
            let mut effects = coinbase_effects();
            // Replace the empty data length and signal count with oversized
            // coinbase data followed by an empty signal list.
            effects.pop();
            effects.pop();
            CompactSize::write(&mut effects, zip248::MAX_COINBASE_DATA_LEN + 1).unwrap();
            effects.extend_from_slice(&[0u8; zip248::MAX_COINBASE_DATA_LEN + 1]);
            CompactSize::write(&mut effects, 0).unwrap();

            let mut buf = v7_header(BranchId::Nu8);
            CompactSize::write(&mut buf, 0).unwrap();
            CompactSize::write(&mut buf, 1).unwrap();
            write_framing(&mut buf, 1, 0, &effects);
            CompactSize::write(&mut buf, 0).unwrap();

            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }

        #[test]
        fn rejects_zero_vp_delta_value() {
            let mut buf = v7_header(BranchId::Nu8);
            CompactSize::write(&mut buf, 1).unwrap();
            write_vp_entry(&mut buf, 2, 0, 0);
            CompactSize::write(&mut buf, 0).unwrap();
            CompactSize::write(&mut buf, 0).unwrap();

            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }

        #[test]
        fn rejects_fee_in_effect_bundles() {
            let mut buf = v7_header(BranchId::Nu8);
            CompactSize::write(&mut buf, 0).unwrap();
            CompactSize::write(&mut buf, 1).unwrap();
            // bundleType 5 is the fee bundle, which is value-only.
            write_framing(&mut buf, 5, 0, &[0xAA]);
            CompactSize::write(&mut buf, 0).unwrap();

            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }

        #[test]
        fn rejects_mismatched_variant_across_maps() {
            let mut buf = v7_header(BranchId::Nu8);
            CompactSize::write(&mut buf, 1).unwrap();
            write_vp_entry(&mut buf, 2, 0, 100_000);
            // Effect bundle says bundleType 2 variant 1 — mismatch.
            CompactSize::write(&mut buf, 1).unwrap();
            write_framing(&mut buf, 2, 1, &[]);
            CompactSize::write(&mut buf, 0).unwrap(); // no auth

            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }

        #[test]
        fn rejects_auth_without_effect() {
            let mut buf = v7_header(BranchId::Nu8);
            CompactSize::write(&mut buf, 0).unwrap();
            CompactSize::write(&mut buf, 0).unwrap();
            CompactSize::write(&mut buf, 1).unwrap();
            write_framing(&mut buf, 2, 0, &[0xBB]);

            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }

        #[test]
        fn accepts_empty_v7_transaction() {
            let mut buf = v7_header(BranchId::Nu8);
            append_empty_body(&mut buf);
            let tx = AllNativeTransaction::read(&buf[..], BranchId::Nu8).unwrap();
            assert!(tx.transparent_bundle().is_none());
            assert!(tx.sapling_bundle().is_none());
            assert!(tx.orchard_bundle().is_none());
        }

        #[test]
        fn rejects_out_of_order_effect_bundles() {
            let mut buf = v7_header(BranchId::Nu8);
            CompactSize::write(&mut buf, 0).unwrap(); // no VP deltas
            // Effect bundles: Orchard (3) before Transparent (0) — wrong order.
            CompactSize::write(&mut buf, 2).unwrap();
            write_framing(&mut buf, 3, 0, &[0xAA]);
            write_framing(&mut buf, 0, 0, &[0xBB]);
            CompactSize::write(&mut buf, 0).unwrap(); // no auth
            assert!(AllNativeTransaction::read(&buf[..], BranchId::Nu8).is_err());
        }
    }

    // -- Whole-transaction roundtrips for the v7 bundle types ------------------

    mod bundle_roundtrips {
        use proptest::prelude::*;

        use super::super::super::{
            AllNativeTransaction, Authorized, TransactionData, TxVersion,
            components::orchard::testing::arb_bundle_for_version, zip248,
        };
        use alloc::vec::Vec;
        use zcash_protocol::{
            consensus::{BlockHeight, BranchId},
            value::Zatoshis,
        };

        fn roundtrip(tx: &AllNativeTransaction) -> AllNativeTransaction {
            let mut buf = Vec::new();
            tx.write(&mut buf)
                .expect("v7 transactions are serializable");
            AllNativeTransaction::read(&buf[..], BranchId::Nu8)
                .expect("the encoding just written parses")
        }

        #[test]
        fn coinbase_bundle_roundtrips_through_a_transaction() {
            let coinbase = zip248::CoinbaseBundle::from_parts(
                BlockHeight::from(1_500_000u32),
                Zatoshis::from_u64(156_250_000).unwrap(),
                vec![(
                    zip248::LockboxId::DEFERRED_POOL,
                    Zatoshis::from_u64(18_750_000).unwrap(),
                )],
                b"a miner was here".to_vec(),
                None,
            )
            .expect("valid coinbase bundle");

            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            // No fee bundle is present, so the NSM fee contribution is zero.
            let coinbase_delta = coinbase.value_pool_delta(Zatoshis::ZERO);
            vp.set(
                zip248::BundleId::new(zip248::BundleType::COINBASE, zip248::BundleVariant::DEFAULT),
                coinbase_delta,
            )
            .unwrap();
            // Something has to consume what the coinbase bundle contributes;
            // a transparent output stands in for the outputs that would.
            vp.set(
                zip248::BundleId::new(
                    zip248::BundleType::TRANSPARENT,
                    zip248::BundleVariant::DEFAULT,
                ),
                -coinbase_delta,
            )
            .unwrap();

            let transparent = {
                use ::transparent::{
                    address::Script,
                    bundle::{Authorized as TransparentAuthorized, Bundle, TxOut},
                };

                Bundle::from_legacy_parts(
                    vec![],
                    vec![TxOut::new(
                        Zatoshis::try_from(coinbase_delta).unwrap(),
                        Script::default(),
                    )],
                    TransparentAuthorized,
                )
            };

            let tx = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                coinbase.block_height(),
                vp.build(),
                Some(transparent),
                None,
                None,
                None,
                None,
                Some(coinbase.clone()),
                Default::default(),
            )
            .unwrap()
            .freeze()
            .expect("v7 transaction data can be frozen");

            let parsed = roundtrip(&tx);
            assert_eq!(parsed.coinbase_bundle(), Some(&coinbase));
            assert_eq!(parsed.txid(), tx.txid());
            assert_eq!(tx.check_v7_consensus_rules(), Ok(()));
        }

        proptest! {
            // Generating Orchard bundles is expensive, and this property does
            // not depend on the bundle's shape, so a handful of cases is
            // plenty.
            #![proptest_config(ProptestConfig::with_cases(4))]

            /// An Orchard protocol bundle carried as the Ironwood bundle
            /// survives a serialization roundtrip, and is digested
            /// differently from the same bundle carried as the Orchard
            /// bundle: the two act on different pools.
            #[test]
            fn ironwood_bundle_roundtrips_and_digests_differently(
                bundle in arb_bundle_for_version(TxVersion::V7).prop_filter(
                    "an Ironwood bundle is only interesting when present",
                    |b| b.is_some(),
                ),
            ) {
                let bundle = bundle.expect("filtered to Some");
                let value_balance = *bundle.value_balance();

                let build = |as_ironwood: bool| {
                    let mut vp = zip248::ValuePoolDeltasBuilder::new();
                    // Each slot fixes its bundle version: the Orchard slot takes
                    // `orchard_v3`, the Ironwood slot `ironwood_v3`.
                    let bundle = crate::transaction::components::orchard::testing::rebuild_with_version(
                        bundle.clone(),
                        if as_ironwood {
                            orchard::bundle::BundleVersion::ironwood_v3()
                        } else {
                            orchard::bundle::BundleVersion::orchard_v3()
                        },
                    );
                    let (orchard, ironwood) = if as_ironwood {
                        vp.set(
                            zip248::BundleId::new(
                                zip248::BundleType::IRONWOOD,
                                zip248::BundleVariant::DEFAULT,
                            ),
                            value_balance,
                        )
                        .unwrap();
                        (None, Some(bundle))
                    } else {
                        vp.set(
                            zip248::BundleId::new(
                                zip248::BundleType::ORCHARD,
                                zip248::BundleVariant::DEFAULT,
                            ),
                            value_balance,
                        )
                        .unwrap();
                        (Some(bundle), None)
                    };
                    // Balance the transaction so that it satisfies the
                    // value pool delta rule.
                    vp.set(
                        zip248::BundleId::new(
                            zip248::BundleType::TRANSPARENT,
                            zip248::BundleVariant::DEFAULT,
                        ),
                        -value_balance,
                    )
                    .unwrap();

                    TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                        TxVersion::V7,
                        BranchId::Nu8,
                        0,
                        BlockHeight::from_u32(100),
                        vp.build(),
                        None,
                        None,
                        None,
                        orchard,
                        ironwood,
                        None,
                        Default::default(),
                    )
                    .unwrap()
                    .freeze()
                    .expect("v7 transaction data can be frozen")
                };

                let as_ironwood = build(true);
                let parsed = roundtrip(&as_ironwood);
                prop_assert_eq!(parsed.txid(), as_ironwood.txid());
                prop_assert!(parsed.ironwood_bundle().is_some());
                prop_assert!(parsed.orchard_bundle().is_none());
                let (parsed_auth, ironwood_auth) =
                    (parsed.auth_commitment(&()).unwrap(), as_ironwood.auth_commitment(&()).unwrap());
                prop_assert_eq!(parsed_auth.as_bytes(), ironwood_auth.as_bytes());

                let as_orchard = build(false);
                prop_assert_ne!(as_ironwood.txid(), as_orchard.txid());
                let orchard_auth = as_orchard.auth_commitment(&()).unwrap();
                prop_assert_ne!(ironwood_auth.as_bytes(), orchard_auth.as_bytes());
            }
        }
    }

    // -- Wire order and roundtrip tests ----------------------------------------

    mod wire_order {
        use super::super::super::zip248;
        use alloc::vec::Vec;
        use zcash_protocol::value::{ZatBalance, Zatoshis};

        #[test]
        fn to_wire_entries_canonical_order_with_unknown() {
            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            // Known: Orchard (3), Fee (5)
            vp.set(
                zip248::BundleId::new(zip248::BundleType::ORCHARD, zip248::BundleVariant::DEFAULT),
                ZatBalance::from_i64(50_000).unwrap(),
            )
            .unwrap();
            vp.set_fee(Zatoshis::from_u64(1_000).unwrap()).unwrap();
            // Unknown: bundleType 8 (sorts after all known types)
            vp.insert(
                zip248::BundleType::new(8).expect("bundle type is in range"),
                zip248::BundleVariant::new(0).expect("bundle variant is in range"),
                ZatBalance::from_i64(99_000).unwrap(),
            )
            .unwrap();
            // Two unknown bundle types inserted in reverse order: the map must
            // emit them by bundle type.
            for (bundle_type, value) in [(10u64, 2i64), (9u64, 1i64)] {
                vp.insert(
                    zip248::BundleType::new(bundle_type).expect("bundle type is in range"),
                    zip248::BundleVariant::new(0).expect("bundle variant is in range"),
                    ZatBalance::from_i64(value).unwrap(),
                )
                .unwrap();
            }

            let types: Vec<u64> = vp
                .build()
                .to_wire_entries()
                .iter()
                .map(|entry| entry.bundle_type().to_u64())
                .collect();
            assert_eq!(types, vec![3, 5, 8, 9, 10]);
        }
    }

    // -- Sighash variant info error tests --------------------------------------

    mod sighash_info {
        use super::super::super::zip248;

        #[test]
        fn rejects_wrong_sighash_variant() {
            // sighashInfo with variant byte 0x01 instead of 0x00.
            let data: &[u8] = &[0x01, 0x01]; // compactSize(1), variant=1
            let mut cursor = data;
            let result = zip248::consume_v7_sighash_v0_info(&mut cursor, "test");
            assert!(result.is_err());
        }

        #[test]
        fn rejects_wrong_sighash_length() {
            // sighashInfo with length 2 instead of 1.
            let data: &[u8] = &[0x02, 0x00, 0x00]; // compactSize(2), two bytes
            let mut cursor = data;
            let result = zip248::consume_v7_sighash_v0_info(&mut cursor, "test");
            assert!(result.is_err());
        }
    }

    // -- Full transaction-local validation -------------------------------------

    mod v7_validation {
        use super::super::super::{
            AllNativeTransaction, Authorized, TransactionBytes, TransactionData, TxVersion,
            V7BundleMap, V7ConsensusError, V7ConversionError, V7ValidationError,
            bytes::{TransactionBodyBytes, V5TransactionBodyBytes},
            coinbase::is_coinbase,
            zip248::{self, BundleId, BundleType, BundleVariant},
        };
        use super::super::{
            bundle_with_flags, orchard_with_balance, sapling_with_balance, test_ironwood_bundle,
            test_orchard_bundle, test_sapling_bundle, test_sapling_output_only_bundle,
        };
        use super::write_framing;
        use alloc::vec;
        use alloc::vec::Vec;
        use proptest::prelude::*;
        use zcash_encoding::CompactSize;
        use zcash_protocol::{
            consensus::{BlockHeight, BranchId, NetworkUpgrade},
            constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID},
            local_consensus::LocalNetwork,
            value::{MAX_MONEY, ZatBalance, Zatoshis},
        };

        fn v7_header(branch_id: BranchId) -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&(V7_TX_VERSION | (1 << 31)).to_le_bytes());
            buf.extend_from_slice(&V7_VERSION_GROUP_ID.to_le_bytes());
            buf.extend_from_slice(&u32::from(branch_id).to_le_bytes());
            buf.extend_from_slice(&100u32.to_le_bytes());
            buf
        }

        fn vp_entry(bundle_type: u64, variant: u64, value: i64) -> Vec<u8> {
            let mut buf = Vec::new();
            CompactSize::write(&mut buf, bundle_type as usize).unwrap();
            CompactSize::write(&mut buf, variant as usize).unwrap();
            buf.extend_from_slice(&value.to_le_bytes());
            buf
        }

        fn wire_tx(
            branch_id: BranchId,
            vp: &[Vec<u8>],
            effects: &[(u64, u64, Vec<u8>)],
            auth: &[(u64, u64, Vec<u8>)],
        ) -> Vec<u8> {
            let mut buf = v7_header(branch_id);
            CompactSize::write(&mut buf, vp.len()).unwrap();
            for entry in vp {
                buf.extend_from_slice(entry);
            }
            CompactSize::write(&mut buf, effects.len()).unwrap();
            for (bundle_type, variant, data) in effects {
                write_framing(&mut buf, *bundle_type, *variant, data);
            }
            CompactSize::write(&mut buf, auth.len()).unwrap();
            for (bundle_type, variant, data) in auth {
                write_framing(&mut buf, *bundle_type, *variant, data);
            }
            buf
        }

        fn validate(bytes: &[u8]) -> Result<AllNativeTransaction, V7ValidationError> {
            let tx = TransactionBytes::read(bytes).expect("fixture must be well-formed");
            tx.validate_v7()
        }

        fn transparent_outputs_only_effects() -> Vec<u8> {
            let mut buf = Vec::new();
            CompactSize::write(&mut buf, 0).unwrap();
            CompactSize::write(&mut buf, 1).unwrap();
            buf.extend_from_slice(&1000i64.to_le_bytes());
            CompactSize::write(&mut buf, 0).unwrap();
            buf.extend_from_slice(&[0, 0]); // PQ counts
            buf
        }

        fn transparent_input_effects(outputs: bool) -> Vec<u8> {
            let mut buf = Vec::new();
            CompactSize::write(&mut buf, 1).unwrap();
            buf.extend_from_slice(&[1u8; 32]);
            buf.extend_from_slice(&2u32.to_le_bytes());
            buf.extend_from_slice(&3u32.to_le_bytes());
            CompactSize::write(&mut buf, usize::from(outputs)).unwrap();
            if outputs {
                buf.extend_from_slice(&1000i64.to_le_bytes());
                CompactSize::write(&mut buf, 0).unwrap();
            }
            buf.extend_from_slice(&[0, 0]); // PQ counts
            buf.extend_from_slice(&0u32.to_le_bytes()); // lock_time
            buf
        }

        fn transparent_auth(sighash_variant: u8) -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&[0x01, sighash_variant]);
            CompactSize::write(&mut buf, 0).unwrap();
            buf
        }

        fn coinbase_effects(subsidy: u64, lockbox: u64) -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&100u32.to_le_bytes());
            buf.extend_from_slice(&subsidy.to_le_bytes());
            CompactSize::write(&mut buf, usize::from(lockbox != 0)).unwrap();
            if lockbox != 0 {
                CompactSize::write(&mut buf, 0).unwrap();
                buf.extend_from_slice(&lockbox.to_le_bytes());
            }
            CompactSize::write(&mut buf, 0).unwrap();
            CompactSize::write(&mut buf, 0).unwrap();
            buf
        }

        fn sapling_effects() -> Vec<u8> {
            let mut buf = Vec::new();
            CompactSize::write(&mut buf, 1).unwrap();
            buf.extend_from_slice(&[0u8; 96]);
            CompactSize::write(&mut buf, 0).unwrap();
            buf
        }

        fn sapling_auth() -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&[0u8; 32]);
            buf.extend_from_slice(&[0u8; 192]);
            buf.extend_from_slice(&[0x01, 0x00]);
            buf.extend_from_slice(&[0u8; 64]);
            buf.extend_from_slice(&[0x01, 0x00]);
            buf.extend_from_slice(&[0u8; 64]);
            buf
        }

        fn orchard_effects(flags: u8) -> Vec<u8> {
            let mut buf = Vec::new();
            CompactSize::write(&mut buf, 1).unwrap();
            buf.extend_from_slice(&[0u8; 820]);
            buf.push(flags);
            buf
        }

        fn orchard_auth() -> Vec<u8> {
            // ZIP 248: 2720 + 2272 * nActionsOrchard, for the single action
            // encoded by `orchard_effects`.
            const PROOF_LEN: usize = 2720 + 2272;
            let mut buf = Vec::new();
            buf.extend_from_slice(&[0u8; 32]);
            CompactSize::write(&mut buf, PROOF_LEN).unwrap();
            buf.resize(buf.len() + PROOF_LEN, 0);
            buf.extend_from_slice(&[0x01, 0x00]);
            buf.extend_from_slice(&[0u8; 64]);
            buf.extend_from_slice(&[0x01, 0x00]);
            buf.extend_from_slice(&[0u8; 64]);
            buf
        }

        fn transparent_bundle() -> ::transparent::bundle::Bundle<
            ::transparent::bundle::Authorized,
            zcash_protocol::value::Zatoshis,
        > {
            use ::transparent::{
                address::Script,
                bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
            };

            Bundle::from_legacy_parts(
                vec![TxIn::from_parts(
                    OutPoint::new([1; 32], 2),
                    Script::default(),
                    3,
                )],
                vec![TxOut::new(
                    Zatoshis::from_u64(MAX_MONEY).unwrap(),
                    Script::default(),
                )],
                Authorized,
            )
        }

        fn check_both(
            data: TransactionData<crate::transaction::parts::NativeBundles<Authorized>>,
            expected: V7ConsensusError,
        ) {
            // Invalid consensus data remains parseable and identifiable.
            assert_eq!(data.check_v7_consensus_rules(), Err(expected.clone()));
            let tx = data.freeze().unwrap();
            let mut wire = vec![];
            tx.write(&mut wire).unwrap();
            let bytes = TransactionBytes::read(&wire[..]).unwrap();
            assert_eq!(bytes.v7_txid(&()).unwrap(), tx.txid());
            assert!(matches!(
                bytes.validate_v7(),
                Err(V7ValidationError::Consensus(actual)) if actual == expected
            ));
        }

        #[test]
        fn null_prevout_is_rejected_by_both_validators() {
            let mut effects = transparent_input_effects(true);
            // One-byte input count, then the previous transaction ID and output index.
            effects[1..33].fill(0);
            effects[33..37].copy_from_slice(&u32::MAX.to_le_bytes());
            let wire = wire_tx(
                BranchId::Nu8,
                &[],
                &[(0, 0, effects)],
                &[(0, 0, transparent_auth(0))],
            );
            let data =
                TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(
                    TransactionBytes::read(&wire[..]).unwrap(),
                    BranchId::Nu8,
                )
                .unwrap();
            check_both(data, V7ConsensusError::NullPrevout);
        }

        #[test]
        fn output_only_transparent_delta_is_checked_locally() {
            for claimed_payout in [999, 1001] {
                let wire = wire_tx(
                    BranchId::Nu8,
                    &[
                        vp_entry(0, 0, -claimed_payout),
                        vp_entry(1, 0, claimed_payout),
                    ],
                    &[
                        (0, 0, transparent_outputs_only_effects()),
                        (1, 0, coinbase_effects(claimed_payout as u64, 0)),
                    ],
                    &[],
                );
                let data = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(
                    TransactionBytes::read(&wire[..]).unwrap(),
                    BranchId::Nu8,
                )
                .unwrap();
                check_both(data, V7ConsensusError::TransparentDeltaMismatch);
            }
        }

        #[test]
        fn transparent_delta_cannot_imply_negative_spent_value() {
            let mut runner = proptest::test_runner::TestRunner::deterministic();
            for shielded_value in [1000i64, 1001] {
                let transparent = ::transparent::bundle::Bundle::from_legacy_parts(
                    transparent_bundle().vin().to_vec(),
                    vec![::transparent::bundle::TxOut::new(
                        Zatoshis::const_from_u64(1000),
                        ::transparent::address::Script::default(),
                    )],
                    ::transparent::bundle::Authorized,
                );
                let bundle = orchard_with_balance(
                    test_orchard_bundle(&mut runner),
                    ZatBalance::from_i64(shielded_value).unwrap(),
                );
                let bundle = bundle_with_flags(&bundle, 3);
                let data = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                    TxVersion::V7,
                    BranchId::Nu8,
                    0,
                    100.into(),
                    vp_with_bundle_entry(zip248::BundleType::ORCHARD, *bundle.value_balance()),
                    Some(transparent),
                    None,
                    None,
                    Some(bundle),
                    None,
                    None,
                    Default::default(),
                )
                .unwrap();
                if shielded_value == 1000 {
                    data.check_v7_consensus_rules().unwrap();
                } else {
                    check_both(data, V7ConsensusError::TransparentDeltaMismatch);
                }
            }
        }

        #[test]
        fn disabled_orchard_family_bundles_are_rejected_individually() {
            let mut runner = proptest::test_runner::TestRunner::deterministic();
            for (kind, bundle) in [
                (
                    zip248::BundleType::ORCHARD,
                    test_orchard_bundle(&mut runner),
                ),
                (
                    zip248::BundleType::IRONWOOD,
                    test_ironwood_bundle(&mut runner),
                ),
            ] {
                let bundle = orchard_with_balance(bundle, ZatBalance::zero());
                let bundle = bundle_with_flags(&bundle, 0);
                let data = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                    TxVersion::V7,
                    BranchId::Nu8,
                    0,
                    100.into(),
                    zip248::ValuePoolDeltas::empty(),
                    Some(transparent_bundle()),
                    None,
                    None,
                    (kind == zip248::BundleType::ORCHARD).then(|| bundle.clone()),
                    (kind == zip248::BundleType::IRONWOOD).then_some(bundle),
                    None,
                    Default::default(),
                )
                .unwrap();
                check_both(
                    data,
                    V7ConsensusError::NoSpendsOrOutputs { bundle_type: kind },
                );
            }
        }

        #[test]
        fn coinbase_orchard_outputs_are_rejected_even_with_spends_disabled() {
            let mut runner = proptest::test_runner::TestRunner::deterministic();
            let bundle = orchard_with_balance(test_orchard_bundle(&mut runner), ZatBalance::zero());
            let bundle = bundle_with_flags(&bundle, 2);
            let mut deltas = zip248::ValuePoolDeltasBuilder::new();
            deltas
                .set(
                    zip248::BundleId::new(
                        zip248::BundleType::TRANSPARENT,
                        zip248::BundleVariant::DEFAULT,
                    ),
                    ZatBalance::from_i64(-1000).unwrap(),
                )
                .unwrap();
            deltas
                .set(
                    zip248::BundleId::new(
                        zip248::BundleType::COINBASE,
                        zip248::BundleVariant::DEFAULT,
                    ),
                    ZatBalance::from_i64(1000).unwrap(),
                )
                .unwrap();
            let transparent = ::transparent::bundle::Bundle::from_legacy_parts(
                vec![],
                vec![::transparent::bundle::TxOut::new(
                    Zatoshis::const_from_u64(1000),
                    ::transparent::address::Script::default(),
                )],
                ::transparent::bundle::Authorized,
            );
            let coinbase = zip248::CoinbaseBundle::from_parts(
                100.into(),
                Zatoshis::const_from_u64(1000),
                vec![],
                vec![],
                None,
            )
            .unwrap();
            let data = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                100.into(),
                deltas.build(),
                Some(transparent),
                None,
                None,
                Some(bundle),
                None,
                Some(coinbase),
                Default::default(),
            )
            .unwrap();
            check_both(data, V7ConsensusError::CoinbaseOrchardActions);
        }

        /// From NU8, a coinbase transaction must not contain Sapling outputs, even
        /// zero-valued ones that leave the Sapling pool balance at zero.
        #[test]
        fn coinbase_zero_valued_sapling_outputs_are_rejected() {
            let mut runner = proptest::test_runner::TestRunner::deterministic();
            let bundle = test_sapling_output_only_bundle(&mut runner);
            let output_count = bundle.shielded_outputs().len();
            let bundle = sapling_with_balance(&bundle, ZatBalance::zero());
            let mut deltas = zip248::ValuePoolDeltasBuilder::new();
            for (bundle_type, value) in [
                (zip248::BundleType::TRANSPARENT, -1000),
                (zip248::BundleType::COINBASE, 1000),
            ] {
                deltas
                    .set(
                        zip248::BundleId::new(bundle_type, zip248::BundleVariant::DEFAULT),
                        ZatBalance::from_i64(value).unwrap(),
                    )
                    .unwrap();
            }
            let transparent = ::transparent::bundle::Bundle::from_legacy_parts(
                vec![],
                vec![::transparent::bundle::TxOut::new(
                    Zatoshis::const_from_u64(1000),
                    ::transparent::address::Script::default(),
                )],
                ::transparent::bundle::Authorized,
            );
            let coinbase = zip248::CoinbaseBundle::from_parts(
                100.into(),
                Zatoshis::const_from_u64(1000),
                vec![],
                vec![],
                None,
            )
            .unwrap();
            let data = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                100.into(),
                deltas.build(),
                Some(transparent),
                None,
                Some(bundle),
                None,
                None,
                Some(coinbase),
                Default::default(),
            )
            .unwrap();
            check_both(
                data,
                V7ConsensusError::CoinbaseSaplingOutputs { output_count },
            );
        }

        /// From NU8, the Sapling pool balance must be nonnegative: a zero balance
        /// is accepted and a balance of -1 zatoshi is rejected.
        #[test]
        fn sapling_pool_balance_must_be_nonnegative() {
            let mut runner = proptest::test_runner::TestRunner::deterministic();
            let bundle = test_sapling_bundle(&mut runner);
            let data = |balance: i64| {
                let balance = ZatBalance::from_i64(balance).unwrap();
                TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                    TxVersion::V7,
                    BranchId::Nu8,
                    0,
                    100.into(),
                    vp_with_bundle_entry(zip248::BundleType::SAPLING, balance),
                    Some(transparent_bundle()),
                    None,
                    Some(sapling_with_balance(&bundle, balance)),
                    None,
                    None,
                    None,
                    Default::default(),
                )
                .unwrap()
            };

            check_both(
                data(-1),
                V7ConsensusError::SaplingPoolBalanceNegative {
                    value: ZatBalance::from_i64(-1).unwrap(),
                },
            );

            for balance in [0, 1] {
                let data = data(balance);
                assert_eq!(data.check_v7_consensus_rules(), Ok(()));
                let tx = data.freeze().unwrap();
                let mut wire = vec![];
                tx.write(&mut wire).unwrap();
                let validated = AllNativeTransaction::read_and_validate_v7(
                    &wire[..],
                    &crate::transaction::tests::native_field_validators(),
                )
                .expect("a nonnegative Sapling balance must validate");
                assert_eq!(validated.txid(), tx.txid());
            }
        }

        #[test]
        fn expiry_height_bound_is_checked_by_both_validators() {
            let raw = wire_tx(
                BranchId::Nu8,
                &[],
                &[(0, 0, transparent_input_effects(true))],
                &[(0, 0, transparent_auth(0))],
            );
            let original = TransactionBytes::read(raw.as_slice()).unwrap();
            for expiry_height in [zip248::MAX_EXPIRY_HEIGHT, zip248::MAX_EXPIRY_HEIGHT + 1] {
                let bytes = TransactionBytes::from_v7_parts(
                    BranchId::Nu8.into(),
                    expiry_height.into(),
                    original.body().as_v7().unwrap().clone(),
                )
                .unwrap();
                let typed = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(bytes.clone(), BranchId::Nu8)
                    .unwrap();
                if expiry_height == zip248::MAX_EXPIRY_HEIGHT {
                    bytes.validate_v7().unwrap();
                    typed.check_v7_consensus_rules().unwrap();
                } else {
                    assert!(matches!(
                        bytes.validate_v7(),
                        Err(V7ValidationError::InvalidExpiryHeight { expiry_height: actual })
                            if actual == expiry_height
                    ));
                    assert_eq!(
                        typed.check_v7_consensus_rules(),
                        Err(V7ConsensusError::InvalidExpiryHeight { expiry_height })
                    );
                }
            }
        }

        #[test]
        fn coinbase_expiry_must_match_its_encoded_block_height() {
            let raw = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, -1000), vp_entry(1, 0, 1000)],
                &[
                    (0, 0, transparent_outputs_only_effects()),
                    (1, 0, coinbase_effects(1000, 0)),
                ],
                &[],
            );
            let original = TransactionBytes::read(raw.as_slice()).unwrap();
            original.validate_v7().unwrap();
            for expiry_height in [0u32, 99, 101] {
                let bytes = TransactionBytes::from_v7_parts(
                    BranchId::Nu8.into(),
                    expiry_height.into(),
                    original.body().as_v7().unwrap().clone(),
                )
                .unwrap();
                let typed = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(bytes.clone(), BranchId::Nu8)
                    .unwrap();
                let expected = V7ConsensusError::CoinbaseExpiryHeightMismatch {
                    expiry_height: expiry_height.into(),
                    block_height: 100u32.into(),
                };
                assert_eq!(typed.check_v7_consensus_rules(), Err(expected.clone()));
                assert!(matches!(
                    bytes.validate_v7(),
                    Err(V7ValidationError::Consensus(actual)) if actual == expected
                ));
            }
        }

        #[test]
        fn coinbase_height_uses_the_full_u32_range_in_both_validators() {
            for height in [
                1u32,
                zip248::MAX_EXPIRY_HEIGHT,
                zip248::MAX_EXPIRY_HEIGHT + 1,
                u32::MAX,
            ] {
                let mut coinbase = coinbase_effects(1000, 0);
                coinbase[..core::mem::size_of::<u32>()].copy_from_slice(&height.to_le_bytes());
                let raw = wire_tx(
                    BranchId::Nu8,
                    &[vp_entry(0, 0, -1000), vp_entry(1, 0, 1000)],
                    &[(0, 0, transparent_outputs_only_effects()), (1, 0, coinbase)],
                    &[],
                );
                let original = TransactionBytes::read(raw.as_slice()).unwrap();
                let bytes = TransactionBytes::from_v7_parts(
                    BranchId::Nu8.into(),
                    height.into(),
                    original.body().as_v7().unwrap().clone(),
                )
                .unwrap();
                let tx = bytes.validate_v7().unwrap();
                tx.check_v7_consensus_rules().unwrap();
                assert_eq!(tx.coinbase_bundle().unwrap().block_height(), height.into());
                let mut wire = Vec::new();
                tx.write(&mut wire).unwrap();
                assert_eq!(TransactionBytes::read(&wire[..]).unwrap(), bytes);

                let mismatched = TransactionBytes::from_v7_parts(
                    BranchId::Nu8.into(),
                    0.into(),
                    bytes.body().as_v7().unwrap().clone(),
                )
                .unwrap();
                assert!(matches!(
                    mismatched.validate_v7(),
                    Err(V7ValidationError::Consensus(
                        V7ConsensusError::CoinbaseExpiryHeightMismatch { .. }
                    ))
                ));
            }
        }

        #[test]
        fn opaque_coinbase_variants_are_classified_by_bundle_type() {
            for bundle_type in [1u64, 42] {
                let raw = wire_tx(BranchId::Nu8, &[], &[(bundle_type, 7, vec![0xaa])], &[]);
                let bytes = TransactionBytes::read(raw.as_slice()).unwrap();
                assert!(bytes.validate_v7().is_err());
                let data = TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(bytes, BranchId::Nu8).unwrap();
                assert!(data.coinbase_bundle().is_none());
                assert_eq!(is_coinbase(&data), bundle_type == 1);
            }
        }

        #[test]
        fn unknown_bundle_type_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(42, 0, vec![0xAA])], &[]);
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::UnknownBundleType { bundle_type })
                    if bundle_type == BundleType::new(42).unwrap()
            ));
        }

        #[test]
        fn unknown_bundle_variant_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(2, 1, vec![0xAA])], &[]);
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::UnknownBundleVariant {
                    bundle_type: BundleType::SAPLING,
                    bundle_variant,
                }) if bundle_variant == BundleVariant::new(1).unwrap()
            ));
        }

        #[test]
        fn coinbase_auth_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[(1, 0, coinbase_effects(0, 0))],
                &[(1, 0, vec![0xAA])],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::ProhibitedBundleEntry {
                    bundle_type: BundleType::COINBASE,
                    map: V7BundleMap::AuthBundles
                })
            ));
        }

        #[test]
        fn fee_effect_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(5, 0, vec![0xAA])], &[]);
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::ProhibitedBundleEntry {
                    bundle_type: BundleType::FEE,
                    map: V7BundleMap::EffectBundles
                })
            ));
        }

        #[test]
        fn nsm_effect_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(6, 0, vec![0xAA])], &[]);
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::ProhibitedBundleEntry {
                    bundle_type: BundleType::ZIP233_NSM,
                    map: V7BundleMap::EffectBundles
                })
            ));
        }

        #[test]
        fn missing_effect_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[vp_entry(0, 0, -1000)], &[], &[]);
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::MissingEffectBundle {
                    bundle_type: BundleType::TRANSPARENT,
                })
            ));
        }

        #[test]
        fn missing_transparent_auth_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[(0, 0, transparent_input_effects(true))],
                &[],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::MissingTransparentAuth { tx_in_count: 1 })
            ));
        }

        #[test]
        fn missing_sapling_auth_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(2, 0, sapling_effects())], &[]);
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::MissingShieldedAuth {
                    bundle_type: BundleType::SAPLING,
                })
            ));
        }

        #[test]
        fn missing_orchard_auth_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(3, 0, orchard_effects(0))], &[]);
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::MissingShieldedAuth {
                    bundle_type: BundleType::ORCHARD,
                })
            ));
        }

        #[test]
        fn missing_ironwood_auth_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(4, 0, orchard_effects(0))], &[]);
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::MissingShieldedAuth {
                    bundle_type: BundleType::IRONWOOD,
                })
            ));
        }

        /// An empty shielded effect entry must be omitted.
        fn empty_sapling_effects() -> Vec<u8> {
            let mut buf = Vec::new();
            CompactSize::write(&mut buf, 0).unwrap();
            CompactSize::write(&mut buf, 0).unwrap();
            buf
        }

        fn empty_orchard_effects() -> Vec<u8> {
            let mut buf = Vec::new();
            CompactSize::write(&mut buf, 0).unwrap();
            buf
        }

        #[test]
        fn empty_sapling_effect_without_auth_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(2, 0, empty_sapling_effects())], &[]);
            assert!(AllNativeTransaction::read(&bytes[..], BranchId::Nu8).is_err());
            assert!(TransactionBytes::read(&bytes[..]).is_err());
        }

        #[test]
        fn empty_orchard_effect_without_auth_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(3, 0, empty_orchard_effects())], &[]);
            assert!(AllNativeTransaction::read(&bytes[..], BranchId::Nu8).is_err());
            assert!(TransactionBytes::read(&bytes[..]).is_err());
        }

        #[test]
        fn empty_ironwood_effect_without_auth_is_rejected() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(4, 0, empty_orchard_effects())], &[]);
            assert!(AllNativeTransaction::read(&bytes[..], BranchId::Nu8).is_err());
            assert!(TransactionBytes::read(&bytes[..]).is_err());
        }

        #[test]
        fn unbalanced_transparent_delta_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, -1000)],
                &[(0, 0, transparent_outputs_only_effects())],
                &[],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::ValueImbalance { sum: -1000 }
                ))
            ));
        }

        #[test]
        fn balanced_transparent_and_value_only_deltas_pass_validation() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, 1000), vp_entry(5, 0, -1000)],
                &[(0, 0, transparent_input_effects(true))],
                &[(0, 0, transparent_auth(0))],
            );
            assert_eq!(validate(&bytes).unwrap().version(), TxVersion::V7);
        }

        #[test]
        fn fee_only_delta_is_rejected_as_unbalanced() {
            let bytes = wire_tx(BranchId::Nu8, &[vp_entry(5, 0, -1000)], &[], &[]);
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::ValueImbalance { sum: -1000 }
                ))
            ));
        }

        #[test]
        fn coinbase_delta_mismatch_is_rejected_by_validation() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(1, 0, 1000)],
                &[(1, 0, coinbase_effects(0, 0))],
                &[],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::CoinbaseValueDeltaMismatch {
                        expected: 0,
                        actual
                    }
                )) if actual == ZatBalance::from_i64(1000).unwrap()
            ));
        }

        #[test]
        fn coinbase_transparent_inputs_are_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[
                    (0, 0, transparent_input_effects(true)),
                    (1, 0, coinbase_effects(0, 0)),
                ],
                &[(0, 0, transparent_auth(0))],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::CoinbaseTransparentInputs { tx_in_count: 1 }
                ))
            ));
        }

        #[test]
        fn coinbase_sapling_spends_are_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[(1, 0, coinbase_effects(0, 0)), (2, 0, sapling_effects())],
                &[(2, 0, sapling_auth())],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::CoinbaseSaplingSpends { spend_count: 1 }
                ))
            ));
        }

        #[test]
        fn coinbase_orchard_enable_spends_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[(1, 0, coinbase_effects(0, 0)), (3, 0, orchard_effects(1))],
                &[(3, 0, orchard_auth())],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::CoinbaseEnableSpendsOrchardSet
                ))
            ));
        }

        #[test]
        fn coinbase_ironwood_enable_spends_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[(1, 0, coinbase_effects(0, 0)), (4, 0, orchard_effects(1))],
                &[(4, 0, orchard_auth())],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::CoinbaseEnableSpendsOrchardSet
                ))
            ));
        }

        #[test]
        fn orchard_cross_address_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[(3, 0, orchard_effects(0b100))],
                &[(3, 0, orchard_auth())],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::OrchardEnableCrossAddressSet
                ))
            ));
        }

        #[test]
        fn non_coinbase_positive_fee_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(5, 0, 1000)],
                &[(0, 0, transparent_outputs_only_effects())],
                &[],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::NonCoinbaseFeeDeltaPositive { .. }
                ))
            ));
        }

        #[test]
        fn coinbase_negative_fee_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(5, 0, -1000)],
                &[(1, 0, coinbase_effects(0, 0))],
                &[],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::CoinbaseFeeDeltaNegative { .. }
                ))
            ));
        }

        #[test]
        fn coinbase_value_delta_mismatch_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, -3), vp_entry(1, 0, 3)],
                &[
                    (0, 0, transparent_outputs_only_effects()),
                    (1, 0, coinbase_effects(0, 0)),
                ],
                &[],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::CoinbaseValueDeltaMismatch {
                        expected: 0,
                        actual
                    }
                )) if actual == ZatBalance::from_i64(3).unwrap()
            ));
        }

        #[test]
        fn coinbase_value_delta_must_equal_subsidy_less_lockbox_and_fee_contribution() {
            // The bundle issues 100 and locks 20. The gross fee delta of 10
            // gives a ZIP 235 contribution of 6, so the required coinbase
            // delta is 74. A delta of 80 (the old subsidy-minus-lockbox rule)
            // must be rejected, and the correct 74 must be accepted.
            let rejected = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, -90), vp_entry(1, 0, 80), vp_entry(5, 0, 10)],
                &[
                    (0, 0, transparent_outputs_only_effects()),
                    (1, 0, coinbase_effects(100, 20)),
                ],
                &[],
            );
            assert!(matches!(
                validate(&rejected),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::CoinbaseValueDeltaMismatch {
                        expected: 74,
                        actual
                    }
                )) if actual == ZatBalance::from_i64(80).unwrap()
            ));

            let mut outputs = transparent_outputs_only_effects();
            // The fixture has one output after its two one-byte counts.
            outputs[2..10].copy_from_slice(&84i64.to_le_bytes());
            let accepted = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, -84), vp_entry(1, 0, 74), vp_entry(5, 0, 10)],
                &[(0, 0, outputs), (1, 0, coinbase_effects(100, 20))],
                &[],
            );
            assert!(validate(&accepted).is_ok());
        }

        #[test]
        fn value_imbalance_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, 1000)],
                &[(0, 0, transparent_outputs_only_effects())],
                &[],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::ValueImbalance { .. }
                ))
            ));
        }

        #[test]
        fn missing_input_side_condition_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[(0, 0, transparent_outputs_only_effects())],
                &[],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::MissingInputSideCondition
                ))
            ));
        }

        #[test]
        fn missing_output_side_condition_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[(0, 0, transparent_input_effects(false))],
                &[(0, 0, transparent_auth(0))],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::MissingOutputSideCondition
                ))
            ));
        }

        #[test]
        fn zip233_delta_is_registered_and_must_be_nonpositive() {
            for value in [1000i64, -1000] {
                let bytes = wire_tx(
                    BranchId::Nu8,
                    &[vp_entry(0, 0, 1000), vp_entry(6, 0, value)],
                    &[(0, 0, transparent_input_effects(false))],
                    &[(0, 0, transparent_auth(0))],
                );
                let tx = AllNativeTransaction::read(&bytes[..], BranchId::Nu8).unwrap();
                let expected = if value > 0 {
                    Err(V7ConsensusError::Zip233DeltaPositive {
                        value: ZatBalance::from_i64(value).unwrap(),
                    })
                } else {
                    Ok(())
                };
                assert_eq!(tx.check_v7_consensus_rules(), expected);
                match expected {
                    Ok(()) => assert!(validate(&bytes).is_ok()),
                    Err(expected) => assert!(matches!(
                        validate(&bytes),
                        Err(V7ValidationError::Consensus(actual)) if actual == expected
                    )),
                }
                let frozen = tx.clone().into_data().freeze();
                if value > 0 {
                    assert!(frozen.is_err());
                } else {
                    assert!(frozen.is_ok());
                }
                let mut serialized = Vec::new();
                tx.write(&mut serialized).unwrap();
                assert_eq!(serialized, bytes);
                let parsed = TransactionBytes::read(&bytes[..]).unwrap();
                let mut retained = Vec::new();
                parsed.write(&mut retained).unwrap();
                assert_eq!(retained, bytes);
            }
        }

        fn activation_network() -> LocalNetwork {
            LocalNetwork::new(&[
                (NetworkUpgrade::Nu7, BlockHeight::from_u32(1)),
                (NetworkUpgrade::Nu8, BlockHeight::from_u32(100)),
            ])
            .expect("the activation heights are in activation order")
        }

        #[test]
        fn v7_and_zip233_availability_uses_inclusion_height_not_expiry() {
            let params = activation_network();
            let wire = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, 1000), vp_entry(6, 0, -1000)],
                &[(0, 0, transparent_input_effects(false))],
                &[(0, 0, transparent_auth(0))],
            );
            let parsed = TransactionBytes::read(&wire[..]).unwrap();
            for expiry in [0, 10_000] {
                let bytes = TransactionBytes::from_v7_parts(
                    BranchId::Nu8.into(),
                    BlockHeight::from_u32(expiry),
                    parsed.body().as_v7().unwrap().clone(),
                )
                .unwrap();
                let tx = bytes.validate_v7().unwrap();
                let before = BlockHeight::from_u32(99);
                let error = V7ConsensusError::NotActivatedAtHeight { height: before };
                assert_eq!(
                    tx.check_v7_contextual_rules(&params, before),
                    Err(error.clone()),
                );
                assert!(matches!(
                    bytes.validate_v7_at(&params, before),
                    Err(V7ValidationError::Consensus(actual)) if actual == error
                ));
                for height in [100, 101].map(BlockHeight::from_u32) {
                    assert_eq!(tx.check_v7_contextual_rules(&params, height), Ok(()));
                    assert_eq!(bytes.validate_v7_at(&params, height).unwrap(), tx);
                    let mut encoded = Vec::new();
                    bytes.write(&mut encoded).unwrap();
                    assert_eq!(
                        AllNativeTransaction::read_and_validate_v7_at(
                            &encoded[..],
                            &params,
                            height,
                            &crate::transaction::tests::native_field_validators(),
                        )
                        .unwrap(),
                        tx,
                    );
                }
                let height = BlockHeight::from_u32(100);
                let mismatch = V7ConsensusError::BranchIdMismatch {
                    height,
                    expected: BranchId::Nu8,
                    actual: BranchId::Nu7,
                };
                let mut wrong_branch = tx.clone().into_data();
                wrong_branch.consensus_branch_id = BranchId::Nu7;
                assert_eq!(
                    wrong_branch.check_v7_contextual_rules(&params, height),
                    Err(mismatch.clone()),
                );
                let wrong_branch_bytes = TransactionBytes::from_v7_parts(
                    BranchId::Nu7.into(),
                    bytes.expiry_height(),
                    bytes.body().as_v7().unwrap().clone(),
                )
                .unwrap();
                assert!(matches!(
                    wrong_branch_bytes.validate_v7_at(&params, height),
                    Err(V7ValidationError::Consensus(actual)) if actual == mismatch
                ));
                // The network of `activation_network` without its NU8 activation.
                let undeployed =
                    LocalNetwork::new(&[(NetworkUpgrade::Nu7, BlockHeight::from_u32(1))])
                        .expect("a single step is in activation order");
                assert!(matches!(
                    tx.check_v7_contextual_rules(&undeployed, BlockHeight::from_u32(100)),
                    Err(V7ConsensusError::NotActivatedAtHeight { .. }),
                ));
            }
        }

        #[test]
        fn domain_invalid_sapling_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, -1000), vp_entry(2, 0, 1000)],
                &[
                    (0, 0, transparent_outputs_only_effects()),
                    (2, 0, sapling_effects()),
                ],
                &[(2, 0, sapling_auth())],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::InvalidBundle {
                    source: V7ConversionError::InvalidPayload { bundle, source },
                }) if bundle == BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT)
                    && source.kind() == corez::io::ErrorKind::InvalidInput
            ));
        }

        #[test]
        fn domain_invalid_orchard_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, -1000), vp_entry(3, 0, 1000)],
                &[
                    (0, 0, transparent_outputs_only_effects()),
                    (3, 0, orchard_effects(1)),
                ],
                &[(3, 0, orchard_auth())],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::InvalidBundle {
                    source: V7ConversionError::InvalidPayload { bundle, source },
                }) if bundle == BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT)
                    && source.kind() == corez::io::ErrorKind::InvalidData
            ));
        }

        #[test]
        fn unsupported_sighash_variant_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[(0, 0, transparent_input_effects(true))],
                &[(0, 0, transparent_auth(1))],
            );
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::UnsupportedSighashInfo { bundle })
                    if bundle == BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT)
            ));
        }

        #[test]
        fn not_v7_is_rejected() {
            let body = V5TransactionBodyBytes::from_parts(
                crate::transaction::bytes::transparent::LegacyTransparentBundleBytes::from_parts(
                    vec![],
                    vec![],
                ),
                None,
                None,
            );
            let tx = TransactionBytes::from_parts(
                crate::transaction::TxVersion::V5,
                Some(u32::from(BranchId::Nu5)),
                0,
                BlockHeight::from_u32(100),
                TransactionBodyBytes::V5(body),
            )
            .unwrap();
            assert!(matches!(tx.validate_v7(), Err(V7ValidationError::NotV7)));
        }

        #[test]
        fn not_activated_is_rejected() {
            let bytes = wire_tx(BranchId::Nu7, &[], &[], &[]);
            assert!(matches!(
                validate(&bytes),
                Err(V7ValidationError::NotActivated {
                    branch_id: BranchId::Nu7
                })
            ));
        }

        #[test]
        fn valid_transparent_transaction_passes() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, 1000), vp_entry(5, 0, -1000)],
                &[(0, 0, transparent_input_effects(true))],
                &[(0, 0, transparent_auth(0))],
            );
            assert!(validate(&bytes).is_ok());
        }

        #[test]
        fn valid_coinbase_transaction_passes() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, -1000), vp_entry(1, 0, 1000)],
                &[
                    (0, 0, transparent_outputs_only_effects()),
                    (1, 0, coinbase_effects(1001, 1)),
                ],
                &[],
            );
            assert!(validate(&bytes).is_ok());
        }

        #[test]
        fn malformed_coinbase_height_fails_validation() {
            let mut effects = coinbase_effects(0, 0);
            effects[..4].copy_from_slice(&0u32.to_le_bytes());
            let bytes = wire_tx(BranchId::Nu8, &[], &[(1, 0, effects)], &[]);
            // The byte layer retains the raw height; validation rejects it.
            assert!(TransactionBytes::read(&bytes[..]).is_ok());
            assert!(validate(&bytes).is_err());
        }

        #[test]
        fn malformed_coinbase_lockbox_fails_validation() {
            let bytes = wire_tx(BranchId::Nu8, &[], &[(1, 0, coinbase_effects(1, 2))], &[]);
            assert!(TransactionBytes::read(&bytes[..]).is_ok());
            assert!(validate(&bytes).is_err());
        }

        #[test]
        fn read_and_validate_v7_returns_the_typed_transaction() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[vp_entry(0, 0, 1000), vp_entry(5, 0, -1000)],
                &[(0, 0, transparent_input_effects(true))],
                &[(0, 0, transparent_auth(0))],
            );
            let tx = AllNativeTransaction::read_and_validate_v7(
                &bytes[..],
                &crate::transaction::tests::native_field_validators(),
            )
            .unwrap();
            assert_eq!(tx.version(), crate::transaction::TxVersion::V7);
            assert!(tx.transparent_bundle().is_some());

            // The validated typed transaction and the byte layer agree on the
            // identifier, and the unvalidated typed reader produces the same
            // transaction.
            let byte_tx = TransactionBytes::read(&bytes[..]).unwrap();
            let expected_txid = byte_tx
                .v7_txid(&zip248::SuppliedBundleDigests::new())
                .unwrap();
            assert_eq!(tx.txid(), expected_txid);
            assert_eq!(
                AllNativeTransaction::read(&bytes[..], BranchId::Nu8)
                    .unwrap()
                    .txid(),
                expected_txid
            );
        }

        #[test]
        fn read_and_validate_v7_reports_encoding_errors() {
            let bytes = [0u8; 4];
            assert!(matches!(
                AllNativeTransaction::read_and_validate_v7(
                    &bytes[..],
                    &crate::transaction::tests::native_field_validators(),
                ),
                Err(V7ValidationError::InvalidEncoding { source })
                    if source.kind() == corez::io::ErrorKind::InvalidData
            ));
            assert!(matches!(
                AllNativeTransaction::read_and_validate_v7(
                    &[][..],
                    &crate::transaction::tests::native_field_validators(),
                ),
                Err(V7ValidationError::InvalidEncoding { source })
                    if source.kind() == corez::io::ErrorKind::UnexpectedEof
            ));
        }

        /// Builds a balanced value pool delta map with one entry for
        /// `bundle_type` and an offsetting transparent entry.
        fn vp_with_bundle_entry(
            bundle_type: zip248::BundleType,
            balance: ZatBalance,
        ) -> zip248::ValuePoolDeltas {
            let mut vp = zip248::ValuePoolDeltasBuilder::new();
            vp.set(
                zip248::BundleId::new(
                    zip248::BundleType::TRANSPARENT,
                    zip248::BundleVariant::DEFAULT,
                ),
                -balance,
            )
            .unwrap();
            vp.set(
                zip248::BundleId::new(bundle_type, zip248::BundleVariant::DEFAULT),
                balance,
            )
            .unwrap();
            vp.build()
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(4))]

            /// A Sapling entry balances against the transparent entry. The
            /// balance is made nonnegative, as required from NU8.
            #[test]
            fn sapling_delta_balances(
                bundle in crate::transaction::components::sapling::testing::arb_bundle_for_version(
                    crate::transaction::TxVersion::V7,
                ).prop_filter("a Sapling bundle is only interesting when present", |b| b.is_some()),
            ) {
                let bundle = bundle.expect("filtered to Some");
                let balance = ZatBalance::from_i64(i64::from(*bundle.value_balance()).abs()).unwrap();
                let bundle = sapling_with_balance(&bundle, balance);
                let tx = super::super::super::TransactionData::<crate::transaction::parts::NativeBundles<super::super::super::Authorized>>::from_parts_with_value_pool_deltas(
                    crate::transaction::TxVersion::V7,
                    BranchId::Nu8,
                    0,
                    BlockHeight::from_u32(100),
                    vp_with_bundle_entry(zip248::BundleType::SAPLING, *bundle.value_balance()),
                    Some(transparent_bundle()),
                    None,
                    Some(bundle),
                    None,
                    None,
                    None,
                    Default::default(),
                )
                .unwrap()
                .freeze()
                .unwrap();

                prop_assert_eq!(tx.check_v7_consensus_rules(), Ok(()));
            }

            /// An Orchard entry balances against the transparent entry.
            #[test]
            fn orchard_delta_balances(
                bundle in crate::transaction::components::orchard::testing::arb_bundle_for_version(
                    crate::transaction::TxVersion::V7,
                ).prop_filter("an Orchard bundle is only interesting when present", |b| b.is_some()),
            ) {
                let bundle = bundle.expect("filtered to Some");
                let bundle = bundle_with_flags(&bundle, 3);
                let balance = ZatBalance::from_i64(i64::from(*bundle.value_balance()).abs()).unwrap();
                let bundle = super::super::orchard_with_balance(bundle, balance);
                let tx = super::super::super::TransactionData::<crate::transaction::parts::NativeBundles<super::super::super::Authorized>>::from_parts_with_value_pool_deltas(
                    crate::transaction::TxVersion::V7,
                    BranchId::Nu8,
                    0,
                    BlockHeight::from_u32(100),
                    vp_with_bundle_entry(zip248::BundleType::ORCHARD, balance),
                    Some(transparent_bundle()),
                    None,
                    None,
                    Some(bundle),
                    None,
                    None,
                    Default::default(),
                )
                .unwrap()
                .freeze()
                .unwrap();

                prop_assert_eq!(tx.check_v7_consensus_rules(), Ok(()));
            }

            /// A valid Ironwood bundle may set `enableCrossAddress`; the
            /// restriction applies only to the Orchard bundle.
            #[test]
            fn valid_ironwood_cross_address_passes(
                bundle in crate::transaction::components::orchard::testing::arb_ironwood_bundle_for_version(
                    crate::transaction::TxVersion::V7,
                ).prop_filter("an Ironwood bundle is only interesting when present", |b| b.is_some()),
            ) {
                let bundle = bundle.expect("filtered to Some");
                let bundle = bundle_with_flags(&bundle, 7);
                let value_balance = *bundle.value_balance();

                let mut vp = zip248::ValuePoolDeltasBuilder::new();
                vp.set(
                    zip248::BundleId::new(
                        zip248::BundleType::IRONWOOD,
                        zip248::BundleVariant::DEFAULT,
                    ),
                    value_balance,
                )
                .unwrap();
                vp.set(
                    zip248::BundleId::new(
                        zip248::BundleType::TRANSPARENT,
                        zip248::BundleVariant::DEFAULT,
                    ),
                    -value_balance,
                )
                .unwrap();

                let tx = super::super::super::TransactionData::<crate::transaction::parts::NativeBundles<super::super::super::Authorized>>::from_parts_with_value_pool_deltas(
                    crate::transaction::TxVersion::V7,
                    BranchId::Nu8,
                    0,
                    BlockHeight::from_u32(100),
                    vp.build(),
                    Some(transparent_bundle()),
                    None,
                    None,
                    None,
                    Some(bundle),
                    None,
                    Default::default(),
                )
                .unwrap()
                .freeze()
                .unwrap();

                let mut buf = Vec::new();
                tx.write(&mut buf).unwrap();
                let validated = AllNativeTransaction::read_and_validate_v7(
                    &buf[..], &crate::transaction::tests::native_field_validators(),
                )
                    .expect("a valid Ironwood transaction must validate");
                prop_assert_eq!(validated.txid(), tx.txid());
            }

            /// The Orchard pool balance must be nonnegative. The Ironwood
            /// balance is unrestricted.
            #[test]
            fn orchard_pool_balance_must_be_nonnegative(
                bundle in crate::transaction::components::orchard::testing::arb_bundle_for_version(
                    crate::transaction::TxVersion::V7,
                ).prop_filter("an Orchard bundle is only interesting when present", |b| b.is_some()),
            ) {
                let bundle = bundle.expect("filtered to Some");
                let bundle = bundle_with_flags(&bundle, 3);

                let build = |orchard_delta: i64| {
                    let mut vp = zip248::ValuePoolDeltasBuilder::new();
                    vp.set(
                        zip248::BundleId::new(
                            zip248::BundleType::ORCHARD,
                            zip248::BundleVariant::DEFAULT,
                        ),
                        ZatBalance::from_i64(orchard_delta).unwrap(),
                    )
                    .unwrap();
                    vp.set(
                        zip248::BundleId::new(
                            zip248::BundleType::TRANSPARENT,
                            zip248::BundleVariant::DEFAULT,
                        ),
                        ZatBalance::from_i64(-orchard_delta).unwrap(),
                    )
                    .unwrap();
                    super::super::super::TransactionData::<crate::transaction::parts::NativeBundles<super::super::super::Authorized>>::from_parts_with_value_pool_deltas(
                        crate::transaction::TxVersion::V7,
                        BranchId::Nu8,
                        0,
                        BlockHeight::from_u32(100),
                        vp.build(),
                        Some(transparent_bundle()),
                        None,
                        None,
                        Some(super::super::orchard_with_balance(
                            bundle.clone(),
                            ZatBalance::from_i64(orchard_delta).unwrap(),
                        )),
                        None,
                        None,
                        Default::default(),
                    )
                    .unwrap()
                    .freeze()
                    .unwrap()
                };

                let negative = build(-1000);
                assert!(matches!(
                    negative.check_v7_consensus_rules(),
                    Err(V7ConsensusError::OrchardPoolBalanceNegative { .. })
                ));

                let mut negative_bytes = Vec::new();
                negative.write(&mut negative_bytes).unwrap();
                assert!(matches!(
                    AllNativeTransaction::read_and_validate_v7(
                        &negative_bytes[..], &crate::transaction::tests::native_field_validators(),
                    ),
                    Err(V7ValidationError::Consensus(
                        V7ConsensusError::OrchardPoolBalanceNegative { .. }
                    ))
                ));

                for delta in [0, 1000] {
                    let tx = build(delta);
                    prop_assert_eq!(tx.check_v7_consensus_rules(), Ok(()));
                    let mut buf = Vec::new();
                    tx.write(&mut buf).unwrap();
                    let validated = AllNativeTransaction::read_and_validate_v7(
                        &buf[..], &crate::transaction::tests::native_field_validators(),
                    )
                        .expect("a nonnegative Orchard balance must validate");
                    prop_assert_eq!(validated.txid(), tx.txid());
                }
            }

            /// A transaction whose deltas sum to zero must not be rejected
            /// because an intermediate partial sum leaves the `ZatBalance`
            /// range.
            #[test]
            fn offsetting_value_pool_deltas_do_not_overflow(
                bundle in crate::transaction::components::orchard::testing::arb_bundle_for_version(
                    crate::transaction::TxVersion::V7,
                ).prop_filter("an Orchard bundle is only interesting when present", |b| b.is_some()),
                ironwood in crate::transaction::components::orchard::testing::arb_ironwood_bundle_for_version(
                    crate::transaction::TxVersion::V7,
                ).prop_filter("an Ironwood bundle is only interesting when present", |b| b.is_some()),
            ) {
                let bundle = bundle.expect("filtered to Some");
                let ironwood = ironwood.expect("filtered to Some");
                let bundle = bundle_with_flags(&bundle, 3);
                let ironwood = bundle_with_flags(&ironwood, 7);
                let max = i64::try_from(MAX_MONEY).unwrap();
                let bundle = super::super::orchard_with_balance(
                    bundle,
                    ZatBalance::from_i64(max).unwrap(),
                );
                let ironwood = super::super::orchard_with_balance(
                    ironwood,
                    ZatBalance::from_i64(-max).unwrap(),
                );

                let mut vp = zip248::ValuePoolDeltasBuilder::new();
                for (bundle_type, value) in [
                    (zip248::BundleType::TRANSPARENT, max),
                    (zip248::BundleType::ORCHARD, max),
                    (zip248::BundleType::IRONWOOD, -max),
                ] {
                    vp.set(
                        zip248::BundleId::new(bundle_type, zip248::BundleVariant::DEFAULT),
                        ZatBalance::from_i64(value).unwrap(),
                    )
                    .unwrap();
                }
                vp.set_fee(Zatoshis::from_u64(MAX_MONEY).unwrap()).unwrap();

                let tx = super::super::super::TransactionData::<crate::transaction::parts::NativeBundles<super::super::super::Authorized>>::from_parts_with_value_pool_deltas(
                    crate::transaction::TxVersion::V7,
                    BranchId::Nu8,
                    0,
                    BlockHeight::from_u32(100),
                    vp.build(),
                    Some(transparent_bundle()),
                    None,
                    None,
                    Some(bundle),
                    Some(ironwood),
                    None,
                    Default::default(),
                )
                .unwrap()
                .freeze()
                .unwrap();

                prop_assert_eq!(tx.check_v7_consensus_rules(), Ok(()));

                let mut buf = Vec::new();
                tx.write(&mut buf).unwrap();
                let validated = AllNativeTransaction::read_and_validate_v7(
                    &buf[..], &crate::transaction::tests::native_field_validators(),
                )
                    .expect("an offsetting transaction must validate");
                prop_assert_eq!(validated.txid(), tx.txid());
            }

        }

        // -- Input/output-side isolation -------------------------------------

        fn tx_with_sapling(
            bundle: sapling::Bundle<sapling::bundle::Authorized, ZatBalance>,
        ) -> super::super::super::TransactionData<
            crate::transaction::parts::NativeBundles<super::super::super::Authorized>,
        > {
            super::super::super::TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                super::super::balanced_vp(zip248::BundleType::SAPLING),
                None,
                None,
                Some(bundle),
                None,
                None,
                None,
                Default::default(),
            )
            .unwrap()
        }

        fn tx_with_orchard_protocol_bundle(
            bundle_type: zip248::BundleType,
            bundle: orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
        ) -> super::super::super::TransactionData<
            crate::transaction::parts::NativeBundles<super::super::super::Authorized>,
        > {
            let vp = super::super::balanced_vp(bundle_type);
            let bundle =
                super::super::orchard_with_balance(bundle, vp.value_delta(bundle_type).unwrap());
            let (orchard, ironwood) = if bundle_type == zip248::BundleType::ORCHARD {
                (Some(bundle), None)
            } else {
                (None, Some(bundle))
            };
            super::super::super::TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                vp,
                None,
                None,
                None,
                orchard,
                ironwood,
                None,
                Default::default(),
            )
            .unwrap()
        }

        /// The input- and output-side conditions are satisfied by each shielded
        /// pool independently: no transparent bundle is present to mask them.
        #[test]
        fn sapling_alone_satisfies_each_side_condition() {
            use super::super::{
                sapling_bundle_with_value_balance, test_sapling_bundle,
                test_sapling_output_only_bundle,
            };

            let mut runner = proptest::test_runner::TestRunner::default();
            let spends = test_sapling_bundle(&mut runner);
            let outputs = test_sapling_output_only_bundle(&mut runner);
            let both = sapling::Bundle::from_parts(
                spends.shielded_spends().to_vec(),
                outputs.shielded_outputs().to_vec(),
                ZatBalance::from_i64(1).unwrap(),
                *spends.authorization(),
            )
            .unwrap();
            assert_eq!(
                tx_with_sapling(both.clone()).check_v7_consensus_rules(),
                Ok(()),
            );

            // Spend-only: outputs are absent, so the output side fails.
            let spend_only = sapling::Bundle::from_parts(
                both.shielded_spends().to_vec(),
                vec![],
                *both.value_balance(),
                *both.authorization(),
            )
            .unwrap();
            assert_eq!(
                tx_with_sapling(spend_only).check_v7_consensus_rules(),
                Err(V7ConsensusError::MissingOutputSideCondition),
            );

            // Output-only: spends are absent, so the input side fails.
            let output_only =
                sapling_bundle_with_value_balance(&outputs, ZatBalance::from_i64(1).unwrap());
            assert_eq!(
                tx_with_sapling(output_only).check_v7_consensus_rules(),
                Err(V7ConsensusError::MissingInputSideCondition),
            );
        }

        /// An Orchard-protocol bundle satisfies a side only when its actions are
        /// nonempty and the corresponding flag is set.
        #[test]
        fn orchard_protocol_flags_decide_each_side_condition() {
            use super::super::{bundle_with_flags, test_ironwood_bundle, test_orchard_bundle};

            let mut runner = proptest::test_runner::TestRunner::default();
            let orchard = test_orchard_bundle(&mut runner);
            let ironwood = test_ironwood_bundle(&mut runner);

            for (bundle_type, bundle) in [
                (zip248::BundleType::ORCHARD, orchard),
                (zip248::BundleType::IRONWOOD, ironwood),
            ] {
                let with = |flags: u8| {
                    tx_with_orchard_protocol_bundle(bundle_type, bundle_with_flags(&bundle, flags))
                };

                // Both sides enabled.
                assert_eq!(with(0b0000_0011).check_v7_consensus_rules(), Ok(()),);

                // Outputs disabled: the output side fails.
                assert_eq!(
                    with(0b0000_0001).check_v7_consensus_rules(),
                    Err(V7ConsensusError::MissingOutputSideCondition),
                );

                // Spends disabled: the input side fails.
                assert_eq!(
                    with(0b0000_0010).check_v7_consensus_rules(),
                    Err(V7ConsensusError::MissingInputSideCondition),
                );
            }
        }

        // -- Empty bundles ----------------------------------------------------

        /// A present but empty known bundle is invalid: ZIP 248 requires an
        /// empty effecting bundle to be omitted.
        #[test]
        fn empty_effect_and_auth_pairs_are_rejected() {
            for (bundle_type, effects) in [
                (0u64, vec![0u8, 0]),
                (2, empty_sapling_effects()),
                (3, empty_orchard_effects()),
                (4, empty_orchard_effects()),
            ] {
                let bytes = wire_tx(
                    BranchId::Nu8,
                    &[],
                    &[(bundle_type, 0, effects)],
                    &[(bundle_type, 0, vec![])],
                );
                assert!(AllNativeTransaction::read(&bytes[..], BranchId::Nu8).is_err());
                assert!(TransactionBytes::read(&bytes[..]).is_err());
            }
        }

        /// A transparent bundle with outputs but no inputs has no authorizing
        /// data, so an empty authorizing entry for it is prohibited.
        #[test]
        fn outputs_only_transparent_with_empty_auth_is_rejected() {
            let bytes = wire_tx(
                BranchId::Nu8,
                &[],
                &[(0, 0, transparent_outputs_only_effects())],
                &[(0, 0, vec![])],
            );
            assert!(TransactionBytes::read(&bytes[..]).is_err());
        }

        // -- Missing effecting bundles ----------------------------------------

        /// A lone value pool delta has no effecting bundle for any previous
        /// effect-bearing type.
        #[test]
        fn missing_effect_is_rejected_for_every_effect_bearing_type() {
            for bundle_type in 0u64..=4 {
                let bytes = wire_tx(BranchId::Nu8, &[vp_entry(bundle_type, 0, 1)], &[], &[]);
                let bundle_type = BundleType::new(bundle_type).expect("bundle type is in range");
                assert!(matches!(
                    validate(&bytes),
                    Err(V7ValidationError::MissingEffectBundle { bundle_type: actual })
                        if actual == bundle_type
                ));

                let tx = super::super::super::TransactionData::<
                    crate::transaction::parts::NativeBundles<super::super::super::Authorized>,
                >::from_parts_with_value_pool_deltas(
                    TxVersion::V7,
                    BranchId::Nu8,
                    0,
                    BlockHeight::from_u32(100),
                    super::super::balanced_vp(bundle_type),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Default::default(),
                )
                .unwrap();
                assert_eq!(
                    tx.check_v7_consensus_rules(),
                    Err(V7ConsensusError::MissingEffectBundle { bundle_type }),
                );
            }
        }
    }
}

/// Byte-level ZIP 248 digest resolution.
///
/// These tests compare the byte-layer digest tree against the typed path for
/// the same transaction, and exercise the explicit-digest route for bundles the
/// byte layer does not interpret.
#[cfg(test)]
mod v7_byte_digests {
    use alloc::collections::BTreeMap;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::num::NonZeroU8;

    use blake2b_simd::Hash as Blake2bHash;
    use zcash_encoding::CompactSize;
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        value::{ZatBalance, Zatoshis},
    };

    use super::{
        AllNativeTransaction, Authorized, TransactionData, TxVersion, test_ironwood_bundle,
        test_orchard_bundle, test_sapling_bundle, test_sapling_output_only_bundle, tx_bytes,
        with_test_transparent_auth,
    };
    use crate::transaction::{
        TransactionPartsError, V7ConsensusError, V7ValidationError,
        bytes::{
            BundleType, BundleVariant, OpaqueAuthBundleBytes, OpaqueEffectBundleBytes,
            OrchardSignatureBytes, SaplingSignatureBytes, SighashInfo, TransactionBytes,
            TransparentAuthBytes, TransparentInputAuthBytes, V7AuthBundleBytes,
            V7EffectBundleBytes, V7OrchardAuthBytes, V7OrchardBundleBytes, V7SaplingAuthBytes,
            V7TransactionBodyBytes, ValuePoolDeltaBytes,
        },
        sighash::{
            PrecomputedSighashData, SighashError, SignableInput, V7SighashData, V7SignatureContext,
        },
        txid::{BlockTxCommitmentDigester, TxIdDigester, to_txid_v7},
        uninterpreted,
        zip248::{self, BundleDigestProvider, BundleId, SuppliedBundleDigests, V7DigestError},
    };
    use ::transparent::{
        address::Script,
        bundle::{Bundle as TransparentBundle, TxOut},
        sighash::TransparentSigningContext,
    };

    type TransactionWriter = fn(&AllNativeTransaction, &mut Vec<u8>) -> corez::io::Result<()>;

    fn transparent_bundle() -> ::transparent::bundle::Bundle<
        ::transparent::bundle::Authorized,
        zcash_protocol::value::Zatoshis,
    > {
        use ::transparent::{
            address::Script,
            bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
        };

        Bundle::from_legacy_parts(
            vec![TxIn::from_parts(
                OutPoint::new([1; 32], 2),
                Script::default(),
                3,
            )],
            vec![TxOut::new(
                Zatoshis::from_u64(1000).unwrap(),
                Script::default(),
            )],
            Authorized,
        )
    }

    fn typed_v7_tx(
        runner: &mut proptest::test_runner::TestRunner,
        sapling: bool,
        orchard: bool,
        ironwood: bool,
        coinbase: bool,
    ) -> TransactionData<crate::transaction::parts::NativeBundles<Authorized>> {
        let mut vp = zip248::ValuePoolDeltasBuilder::new();
        vp.set(
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
            ZatBalance::from_i64(-1000).unwrap(),
        )
        .unwrap();
        vp.set_fee(Zatoshis::from_u64(1000).unwrap()).unwrap();

        let transparent = Some(transparent_bundle());

        let coinbase = coinbase.then(|| {
            let bundle = zip248::CoinbaseBundle::from_parts(
                BlockHeight::from(100u32),
                Zatoshis::from_u64(1_000_000).unwrap(),
                vec![],
                vec![0x51],
                Some(
                    zip248::MinerSignals::from_parts(
                        vec![
                            zip248::MinerSignal::from_parts(
                                zip248::SignalCode::new(1),
                                zip248::LevelOfSupport::new(0x10),
                            ),
                            zip248::MinerSignal::from_parts(
                                zip248::SignalCode::new(2),
                                zip248::LevelOfSupport::new(0x20),
                            ),
                        ],
                        zip248::PollDigest::new([0x7E; zip248::POLL_DIGEST_SIZE]),
                    )
                    .unwrap(),
                ),
            )
            .unwrap();
            vp.set(
                BundleId::new(BundleType::COINBASE, BundleVariant::DEFAULT),
                ZatBalance::from_i64(1_000_000).unwrap(),
            )
            .unwrap();
            bundle
        });
        let sapling = sapling.then(|| {
            let bundle = test_sapling_bundle(runner);
            vp.set(
                BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
                *bundle.value_balance(),
            )
            .unwrap();
            bundle
        });
        let orchard = orchard.then(|| {
            let bundle = test_orchard_bundle(runner);
            vp.set(
                BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT),
                *bundle.value_balance(),
            )
            .unwrap();
            bundle
        });
        let ironwood = ironwood.then(|| {
            let bundle = test_ironwood_bundle(runner);
            vp.set(
                BundleId::new(BundleType::IRONWOOD, BundleVariant::DEFAULT),
                *bundle.value_balance(),
            )
            .unwrap();
            bundle
        });

        TransactionData::<crate::transaction::parts::NativeBundles<crate::transaction::Authorized>>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            vp.build(),
            transparent,
            None,
            sapling,
            orchard,
            ironwood,
            coinbase,
            Default::default(),
        )
        .unwrap()
    }

    fn byte_tx(
        tx: &TransactionData<crate::transaction::parts::NativeBundles<Authorized>>,
    ) -> TransactionBytes {
        let tx = super::parse_v7_fixture(tx.clone());
        let mut encoded = Vec::new();
        tx.write(&mut encoded).unwrap();
        TransactionBytes::read(&encoded[..]).unwrap()
    }

    #[test]
    fn v7_lock_time_is_a_transparent_effect_and_absent_without_inputs() {
        /// A nonzero lock time with distinguishable bytes.
        const LOCK_TIME: u32 = 0x0102_0304;
        let mut runner = proptest::test_runner::TestRunner::default();
        let original = typed_v7_tx(&mut runner, true, true, true, false);
        for transparent in [
            None,
            Some(TransparentBundle::from_legacy_parts(
                vec![],
                transparent_bundle().vout().to_vec(),
                ::transparent::bundle::Authorized,
            )),
            Some(transparent_bundle()),
        ] {
            let has_inputs = transparent
                .as_ref()
                .is_some_and(|bundle| !bundle.vin().is_empty());
            let signing = ::transparent::sighash::TransparentSigningContext::new(
                transparent
                    .iter()
                    .flat_map(|bundle| bundle.vin().iter())
                    .map(|input| {
                        (
                            input.prevout().clone(),
                            TxOut::new(Zatoshis::const_from_u64(7000), Script::default()),
                        )
                    })
                    .collect(),
                vec![],
            );
            let mut unlocked = original.clone();
            unlocked.transparent_bundle = transparent;
            let mut locked = unlocked.clone();
            locked.lock_time = LOCK_TIME;
            let unlocked_bytes = byte_tx(&unlocked);
            let locked_bytes = byte_tx(&locked);
            let unlocked_digests = unlocked.txid_digests(&()).unwrap();
            let locked_digests = locked.txid_digests(&()).unwrap();
            assert_eq!(unlocked_digests.header_digest, locked_digests.header_digest);
            assert_eq!(locked.lock_time(), if has_inputs { LOCK_TIME } else { 0 });
            assert_eq!(locked_bytes.lock_time(), locked.lock_time());
            assert_eq!(
                locked_bytes.v7_txid_digests(&()).unwrap().header_digest,
                locked_digests.header_digest
            );
            assert_eq!(
                locked_bytes.v7_txid(&()).unwrap(),
                to_txid_v7(BranchId::Nu8.into(), &locked_digests)
            );
            assert_eq!(
                unlocked_bytes.v7_auth_commitment(&()).unwrap(),
                locked_bytes.v7_auth_commitment(&()).unwrap()
            );

            let project = |bytes: TransactionBytes| {
                TransactionData::<crate::transaction::parts::NativeEffectsBundles>::from_effects_bytes(bytes).unwrap()
            };
            let effects = project(locked_bytes.clone());
            assert_eq!(effects.lock_time(), locked.lock_time());
            assert_eq!(
                effects.txid_digests(&()).unwrap().header_digest,
                locked_digests.header_digest
            );
            let full =
                TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(
                    locked_bytes.clone(),
                    BranchId::Nu8,
                )
                .unwrap();
            assert_eq!(full.lock_time(), locked.lock_time());
            let mut header = Vec::new();
            super::parse_v7_fixture(full)
                .write_v7_header(&mut header)
                .unwrap();
            let mut wire = Vec::new();
            locked_bytes.write(&mut wire).unwrap();
            assert_eq!(&wire[..header.len()], header.as_slice());
            assert_eq!(header.len(), 4 * core::mem::size_of::<u32>());

            let sighash = |bytes| {
                *V7SighashData::from_transaction(&project(bytes), &(), &signing)
                    .unwrap()
                    .signature_hash(&V7SignatureContext::SaplingBinding)
                    .unwrap()
                    .as_ref()
            };
            if has_inputs {
                assert_ne!(unlocked_bytes.body(), locked_bytes.body());
                assert_ne!(
                    unlocked_bytes.v7_txid(&()).unwrap(),
                    locked_bytes.v7_txid(&()).unwrap()
                );
                assert_ne!(sighash(unlocked_bytes), sighash(locked_bytes));
            } else {
                assert_eq!(unlocked_bytes, locked_bytes);
                assert_eq!(sighash(unlocked_bytes), sighash(locked_bytes));
            }
        }
    }

    fn replace_auth(bytes: &TransactionBytes, auth: Vec<V7AuthBundleBytes>) -> TransactionBytes {
        let body = bytes.body().as_v7().unwrap();
        let bytes = TransactionBytes::from_v7_parts(
            bytes.raw_consensus_branch_id().unwrap(),
            bytes.expiry_height(),
            V7TransactionBodyBytes::from_parts(
                body.value_pool_deltas().to_vec(),
                body.effect_bundles().to_vec(),
                auth,
            )
            .unwrap(),
        )
        .unwrap();
        let mut encoded = Vec::new();
        bytes.write(&mut encoded).unwrap();
        TransactionBytes::read(&encoded[..]).unwrap()
    }

    #[test]
    fn v7_effects_projection_never_interprets_authorizing_anchors() {
        /// A non-canonical encoding in either shielded anchor field.
        const INVALID_ANCHOR: [u8; 32] = [0xFF; 32];
        let mut runner = proptest::test_runner::TestRunner::default();
        let full = typed_v7_tx(&mut runner, true, true, true, false);
        let bytes = byte_tx(&full);
        let auth = bytes
            .body()
            .as_v7()
            .unwrap()
            .auth_bundles()
            .iter()
            .map(|auth| match auth {
                V7AuthBundleBytes::Sapling(auth) => {
                    V7AuthBundleBytes::Sapling(V7SaplingAuthBytes::from_parts(
                        Some(INVALID_ANCHOR),
                        auth.spend_proofs().to_vec(),
                        auth.spend_auth_sigs().to_vec(),
                        auth.output_proofs().to_vec(),
                        auth.binding_sig().cloned(),
                    ))
                }
                V7AuthBundleBytes::Orchard(auth) => {
                    V7AuthBundleBytes::Orchard(V7OrchardAuthBytes::from_parts(
                        Some(INVALID_ANCHOR),
                        auth.proof().to_vec(),
                        auth.spend_auth_sigs().to_vec(),
                        auth.binding_sig().cloned(),
                    ))
                }
                V7AuthBundleBytes::Ironwood(auth) => {
                    V7AuthBundleBytes::Ironwood(V7OrchardAuthBytes::from_parts(
                        Some(INVALID_ANCHOR),
                        auth.proof().to_vec(),
                        auth.spend_auth_sigs().to_vec(),
                        auth.binding_sig().cloned(),
                    ))
                }
                auth => auth.clone(),
            })
            .collect();
        let invalid_auth = replace_auth(&bytes, auth);
        assert!(
            TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(
                invalid_auth.clone(),
                BranchId::Nu8
            )
            .is_err()
        );
        let effects =
            TransactionData::<crate::transaction::parts::NativeEffectsBundles>::from_effects_bytes(
                invalid_auth,
            )
            .unwrap();
        assert_eq!(
            to_txid_v7(BranchId::Nu8.into(), &effects.txid_digests(&()).unwrap()),
            bytes.v7_txid(&()).unwrap()
        );
        assert!(
            effects
                .uninterpreted_bundles()
                .values()
                .all(|bundle| bundle.auth().is_none())
        );
        assert!(
            effects
                .sapling_bundle()
                .unwrap()
                .shielded_spends()
                .iter()
                .all(|spend| spend.anchor().is_none())
        );
        assert!(effects.orchard_bundle().unwrap().anchor().is_none());
        assert!(effects.ironwood_bundle().unwrap().anchor().is_none());
    }

    #[test]
    fn cached_effects_reject_inconsistent_manual_data_without_consensus_validation() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let full = typed_v7_tx(&mut runner, true, true, true, false);

        let mut wrong_version = full.clone().into_effects().unwrap();
        wrong_version.orchard_bundle = wrong_version.ironwood_bundle.take();
        assert!(matches!(
            crate::transaction::Transaction::from_effects(wrong_version, &()),
            Err(crate::transaction::EffectsTransactionError::Digest(
                V7DigestError::EffectsVersionMismatch
            ))
        ));

        let mut mismatched_balance = full.clone().into_effects().unwrap();
        let balance = *mismatched_balance.sapling_bundle().unwrap().value_balance();
        let mut deltas =
            zip248::ValuePoolDeltasBuilder::from(&mismatched_balance.value_pool_deltas);
        deltas
            .set(
                BundleId::new(zip248::BundleType::SAPLING, BundleVariant::DEFAULT),
                if balance == ZatBalance::zero() {
                    ZatBalance::from_i64(1).unwrap()
                } else {
                    ZatBalance::zero()
                },
            )
            .unwrap();
        mismatched_balance.value_pool_deltas = deltas.build();
        assert!(matches!(
            crate::transaction::Transaction::from_effects(mismatched_balance, &()),
            Err(crate::transaction::EffectsTransactionError::InconsistentData(_))
        ));

        let mut empty_bundle = full.clone().into_effects().unwrap();
        empty_bundle.transparent_bundle = Some(TransparentBundle::from_legacy_parts(
            vec![],
            vec![],
            ::transparent::bundle::EffectsOnly,
        ));
        assert!(matches!(
            crate::transaction::Transaction::from_effects(empty_bundle, &()),
            Err(crate::transaction::EffectsTransactionError::InconsistentData(_))
        ));

        let mut missing_anchor = full.clone().into_effects().unwrap();
        missing_anchor.version = TxVersion::V5;
        missing_anchor.ironwood_bundle = None;
        missing_anchor.value_pool_deltas = zip248::ValuePoolDeltas::empty();
        assert!(matches!(
            crate::transaction::Transaction::from_effects(missing_anchor, &()),
            Err(crate::transaction::EffectsTransactionError::Digest(
                V7DigestError::MissingEffectingAnchor
            ))
        ));

        let mut inactive_branch = full.into_effects().unwrap();
        inactive_branch.consensus_branch_id = BranchId::Nu5;
        assert!(crate::transaction::Transaction::from_effects(inactive_branch, &()).is_ok());
    }

    #[test]
    fn v7_effects_projection_signing_context_is_separate_and_checked() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let full = typed_v7_tx(&mut runner, true, true, true, false);
        let bytes = replace_auth(&byte_tx(&full), vec![]);
        let project = || {
            TransactionData::<crate::transaction::parts::NativeEffectsBundles>::from_effects_bytes(
                bytes.clone(),
            )
            .unwrap()
        };
        let prevout = full.transparent_bundle().unwrap().vin()[0]
            .prevout()
            .clone();
        let previous_output = TxOut::new(Zatoshis::from_u64(2000).unwrap(), Script::default());
        let entry = (prevout, previous_output);
        let surplus = ::transparent::sighash::TransparentSigningContext::new(
            vec![entry.clone(), entry.clone()],
            vec![],
        );
        assert!(matches!(
            V7SighashData::from_transaction(&project(), &(), &surplus),
            Err(V7DigestError::MissingTransparentInputContext {
                expected: 1,
                actual: 2
            })
        ));
        let wrong = ::transparent::bundle::OutPoint::new([0xA5; 32], 7);
        let mismatched = ::transparent::sighash::TransparentSigningContext::new(
            vec![(wrong, entry.1.clone())],
            vec![],
        );
        assert!(matches!(
            V7SighashData::from_transaction(&project(), &(), &mismatched),
            Err(V7DigestError::MismatchedTransparentInputContext { index: 0 })
        ));
        let txid = bytes.v7_txid(&()).unwrap();
        let valid = ::transparent::sighash::TransparentSigningContext::new(vec![entry], vec![]);
        let precomputed = V7SighashData::from_transaction(&project(), &(), &valid).unwrap();
        assert_eq!(precomputed.txid(), txid);
    }

    #[test]
    fn v7_effects_projection_types_pruned_bundles_and_preserves_digests() {
        let mut runner = proptest::test_runner::TestRunner::default();
        for (sapling, orchard, ironwood) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (true, true, true),
            (false, false, false),
        ] {
            let full = typed_v7_tx(
                &mut runner,
                sapling,
                orchard,
                ironwood,
                sapling || orchard || ironwood,
            );
            // These annotations also enforce the concrete Authorized accessor API.
            let _: Option<&::sapling::Bundle<::sapling::bundle::Authorized, ZatBalance>> =
                full.sapling_bundle();
            let _: Option<&::orchard::Bundle<::orchard::bundle::Authorized, ZatBalance>> =
                full.orchard_bundle();
            let _: Option<&::orchard::Bundle<::orchard::bundle::Authorized, ZatBalance>> =
                full.ironwood_bundle();
            let bytes = byte_tx(&full);
            let expected_txid = bytes.v7_txid(&()).unwrap();
            let authorized: AllNativeTransaction = super::parse_v7_fixture(full.clone());
            let _: &crate::transaction::Transaction<
                crate::transaction::parts::NativeBundles<Authorized>,
            > = &authorized;
            assert_eq!(authorized.txid(), expected_txid);
            assert_eq!(authorized.clone(), authorized);
            assert_eq!(
                AllNativeTransaction::read(tx_bytes(&authorized).as_slice(), BranchId::Nu8)
                    .unwrap(),
                authorized,
            );
            let converted = authorized.into_effects().unwrap();
            assert_eq!(converted.txid(), expected_txid);
            assert_eq!(
                crate::transaction::Transaction::from_effects(converted.into_data(), &())
                    .unwrap()
                    .txid(),
                expected_txid,
            );
            let previous_output = TxOut::new(Zatoshis::from_u64(2000).unwrap(), Script::default());
            let reference = V7SighashData::from_authorizing_context(
                &with_test_transparent_auth(
                    full.clone(),
                    vec![previous_output.value()],
                    vec![previous_output.script_pubkey().clone()],
                ),
                &(),
            )
            .unwrap();

            for auth in [
                bytes.body().as_v7().unwrap().auth_bundles().to_vec(),
                vec![],
            ] {
                let projected_bytes = replace_auth(&bytes, auth);
                let data =
                    TransactionData::<crate::transaction::parts::NativeEffectsBundles>::from_effects_bytes(projected_bytes).unwrap();
                assert_eq!(data.consensus_branch_id(), BranchId::Nu8);
                let _: Option<&::sapling::Bundle<::sapling::bundle::EffectsOnly, ZatBalance>> =
                    data.sapling_bundle();
                let _: Option<&::orchard::Bundle<::orchard::bundle::EffectsOnly, ZatBalance>> =
                    data.orchard_bundle();
                let _: Option<
                    &::transparent::bundle::Bundle<::transparent::bundle::EffectsOnly, Zatoshis>,
                > = data.transparent_bundle();
                assert!(data.uninterpreted_bundles().is_empty());
                assert_eq!(data.coinbase_bundle(), full.coinbase_bundle());
                if let Some(bundle) = data.sapling_bundle() {
                    let effects = bundle;
                    assert_eq!(
                        effects.shielded_spends().len(),
                        full.sapling_bundle().unwrap().shielded_spends().len()
                    );
                    for (effect, spend) in effects
                        .shielded_spends()
                        .iter()
                        .zip(full.sapling_bundle().unwrap().shielded_spends())
                    {
                        assert_eq!(effect.nullifier(), spend.nullifier());
                        assert_eq!(effect.cv().to_bytes(), spend.cv().to_bytes());
                        assert_eq!(effect.rk(), spend.rk());
                        assert!(effect.anchor().is_none());
                    }
                }
                for (bundle, expected) in [
                    (data.orchard_bundle(), full.orchard_bundle()),
                    (data.ironwood_bundle(), full.ironwood_bundle()),
                ] {
                    if let Some(bundle) = bundle {
                        assert!(bundle.anchor().is_none());
                        let effects = bundle;
                        assert_eq!(effects.actions().len(), expected.unwrap().actions().len());
                        for (effect, action) in
                            effects.actions().iter().zip(expected.unwrap().actions())
                        {
                            assert_eq!(effect.nullifier(), action.nullifier());
                            assert_eq!(effect.cmx(), action.cmx());
                        }
                    }
                }
                assert_eq!(
                    to_txid_v7(BranchId::Nu8.into(), &data.txid_digests(&()).unwrap()),
                    expected_txid
                );
                let cached: crate::transaction::Transaction<
                    crate::transaction::parts::NativeEffectsBundles,
                > = crate::transaction::Transaction::from_effects(data, &()).unwrap();
                assert_eq!(cached.txid(), expected_txid);
                assert_eq!(cached.clone(), cached);
                assert_eq!(
                    crate::transaction::Transaction::from_effects(
                        cached.clone().into_data().clone(),
                        &()
                    )
                    .unwrap()
                    .txid(),
                    expected_txid,
                );
                let _: &TransactionData<crate::transaction::parts::NativeEffectsBundles> = &cached;
                assert_eq!(cached.consensus_branch_id(), BranchId::Nu8);
                assert_eq!(cached.coinbase_bundle(), full.coinbase_bundle());
                let data = cached.into_data();
                assert!(matches!(
                    V7SighashData::from_transaction(
                        &data,
                        &(),
                        &::transparent::sighash::TransparentSigningContext::new(vec![], vec![])
                    ),
                    Err(V7DigestError::MissingTransparentInputContext {
                        expected: 1,
                        actual: 0
                    }),
                ));
                let data = TransactionData::<crate::transaction::parts::NativeEffectsBundles>::from_effects_bytes(replace_auth(
                    &bytes,
                    vec![],
                ))
                .unwrap();
                let prevout = data.transparent_bundle().unwrap().vin()[0]
                    .prevout()
                    .clone();
                let signing = ::transparent::sighash::TransparentSigningContext::new(
                    vec![(prevout, previous_output.clone())],
                    vec![],
                );
                let precomputed = V7SighashData::from_transaction(&data, &(), &signing).unwrap();
                let mut contexts = Vec::new();
                if sapling {
                    for index in 0..data.sapling_bundle().unwrap().shielded_spends().len() {
                        contexts.push(V7SignatureContext::SaplingSpend { index });
                    }
                    contexts.push(V7SignatureContext::SaplingBinding);
                }
                if orchard {
                    for index in 0..data.orchard_bundle().unwrap().actions().len() {
                        contexts.push(V7SignatureContext::OrchardAction { index });
                    }
                    contexts.push(V7SignatureContext::OrchardBinding);
                }
                if ironwood {
                    for index in 0..data.ironwood_bundle().unwrap().actions().len() {
                        contexts.push(V7SignatureContext::IronwoodAction { index });
                    }
                    contexts.push(V7SignatureContext::IronwoodBinding);
                }
                contexts.push(V7SignatureContext::Transparent { index: 0 });
                for context in contexts {
                    assert_eq!(
                        precomputed.signature_hash(&context).unwrap().as_ref(),
                        reference.signature_hash(&context).unwrap().as_ref()
                    );
                }
            }
            // Missing shielded auth must still be rejected independently of transparent auth.
            for bundle_type in [
                BundleType::SAPLING,
                BundleType::ORCHARD,
                BundleType::IRONWOOD,
            ] {
                if bytes
                    .body()
                    .as_v7()
                    .unwrap()
                    .effect_bundle(bundle_type)
                    .is_some()
                {
                    let auth = bytes
                        .body()
                        .as_v7()
                        .unwrap()
                        .auth_bundles()
                        .iter()
                        .filter(|auth| auth.bundle_type() != bundle_type)
                        .cloned()
                        .collect();
                    assert!(
                        TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(
                            replace_auth(&bytes, auth),
                            BranchId::Nu8
                        )
                        .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn v7_effects_projection_output_only_sapling_and_opaque_auth() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let output_only = test_sapling_output_only_bundle(&mut runner);
        let mut full = typed_v7_tx(&mut runner, false, false, false, false);
        let mut deltas = zip248::ValuePoolDeltasBuilder::from(&full.value_pool_deltas);
        deltas
            .set(
                BundleId::new(zip248::BundleType::SAPLING, BundleVariant::DEFAULT),
                *output_only.value_balance(),
            )
            .unwrap();
        full.value_pool_deltas = deltas.build();
        full.sapling_bundle = Some(alloc::boxed::Box::new(output_only));
        let bytes = byte_tx(&full);
        let data =
            TransactionData::<crate::transaction::parts::NativeEffectsBundles>::from_effects_bytes(
                replace_auth(&bytes, vec![]),
            )
            .unwrap();
        let sapling = data.sapling_bundle().unwrap();
        assert!(sapling.shielded_spends().is_empty());
        assert!(!sapling.shielded_outputs().is_empty());
        assert_eq!(
            to_txid_v7(BranchId::Nu8.into(), &data.txid_digests(&()).unwrap()),
            bytes.v7_txid(&()).unwrap()
        );

        for key in [
            retained_key(),
            BundleId::new(
                BundleType::SAPLING,
                BundleVariant::new(RETAINED_UNKNOWN_VARIANT).expect("bundle variant is in range"),
            ),
        ] {
            let bytes = retained_bytes(key, true);
            let data = TransactionData::<crate::transaction::parts::NativeEffectsBundles>::from_effects_bytes(bytes.clone()).unwrap();
            assert!(
                data.uninterpreted_bundles()
                    .values()
                    .all(|bundle| bundle.auth().is_none())
            );
            let effect = data.uninterpreted_bundles()[&key.bundle_type()].effects();
            assert_eq!(effect.digest_key(), key);
            assert_eq!(
                effect,
                bytes
                    .body()
                    .as_v7()
                    .unwrap()
                    .effect_bundle(key.bundle_type())
                    .unwrap()
            );
            assert_eq!(
                data.txid_digests(&()).unwrap_err(),
                V7DigestError::MissingEffectsDigest { key }
            );
            let mut provider = SuppliedBundleDigests::new();
            provider.insert_effects(key, test_digest(1)).unwrap();
            assert_eq!(
                to_txid_v7(BranchId::Nu8.into(), &data.txid_digests(&provider).unwrap()),
                bytes.v7_txid(&provider).unwrap()
            );
            let previous_output = TxOut::new(Zatoshis::from_u64(2000).unwrap(), Script::default());
            let prevout = data.transparent_bundle().unwrap().vin()[0]
                .prevout()
                .clone();
            let signing = ::transparent::sighash::TransparentSigningContext::new(
                vec![(prevout, previous_output.clone())],
                vec![],
            );
            let projected = V7SighashData::from_transaction(&data, &provider, &signing).unwrap();
            let authorized = with_test_transparent_auth(
                TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(
                    bytes,
                    BranchId::Nu8,
                )
                .unwrap(),
                vec![previous_output.value()],
                vec![previous_output.script_pubkey().clone()],
            );
            let reference =
                V7SighashData::from_authorizing_context(&authorized, &provider).unwrap();
            let context = V7SignatureContext::Transparent { index: 0 };
            assert_eq!(
                projected.signature_hash(&context).unwrap().as_ref(),
                reference.signature_hash(&context).unwrap().as_ref()
            );
        }
    }

    #[test]
    fn authorized_into_effects_retains_opaque_effects_and_cached_identifier() {
        for key in [
            retained_key(),
            BundleId::new(
                BundleType::SAPLING,
                BundleVariant::new(RETAINED_UNKNOWN_VARIANT).expect("bundle variant is in range"),
            ),
        ] {
            let bytes = retained_bytes(key, true);
            let original =
                TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_bytes(
                    bytes.clone(),
                    BranchId::Nu8,
                )
                .unwrap();
            assert!(
                original
                    .uninterpreted_bundles()
                    .values()
                    .any(|bundle| bundle.auth().is_some())
            );
            let effects = original.clone().into_effects().unwrap();
            assert_eq!(
                effects.uninterpreted_bundles()[&key.bundle_type()].effects(),
                original.uninterpreted_bundles()[&key.bundle_type()].effects()
            );
            assert!(
                effects
                    .uninterpreted_bundles()
                    .values()
                    .all(|bundle| bundle.auth().is_none())
            );
            assert_eq!(
                effects.value_pool_deltas().iter().collect::<Vec<_>>(),
                original.value_pool_deltas().iter().collect::<Vec<_>>()
            );
            let mut provider = SuppliedBundleDigests::new();
            provider.insert_effects(key, test_digest(1)).unwrap();
            let expected = bytes.v7_txid(&provider).unwrap();
            let mut wire = Vec::new();
            bytes.write(&mut wire).unwrap();
            let complete =
                AllNativeTransaction::read_with_bundle_digests(&wire[..], BranchId::Nu8, &provider)
                    .unwrap();
            let cached = complete.into_effects().unwrap();
            assert_eq!(cached.txid(), expected);
            assert!(
                cached
                    .uninterpreted_bundles()
                    .values()
                    .all(|bundle| bundle.auth().is_none())
            );
            assert_eq!(
                cached.uninterpreted_bundles(),
                effects.uninterpreted_bundles()
            );
            assert!(matches!(
                crate::transaction::Transaction::from_effects(cached.clone().into_data(), &()),
                Err(crate::transaction::EffectsTransactionError::Digest(
                    V7DigestError::MissingEffectsDigest { key: missing }
                )) if missing == key
            ));
            assert_eq!(
                crate::transaction::Transaction::from_effects(cached.into_data(), &provider)
                    .unwrap()
                    .txid(),
                expected,
            );
        }
    }

    #[test]
    fn authorized_into_effects_preserves_shielded_anchors_and_digests() {
        let mut runner = proptest::test_runner::TestRunner::default();
        for (version, branch) in [
            (TxVersion::V5, BranchId::Nu6_3),
            (TxVersion::V6, BranchId::Nu7),
        ] {
            let sapling = test_sapling_bundle(&mut runner);
            let orchard = test_orchard_bundle(&mut runner);
            let original = if version == TxVersion::V5 {
                TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts(
                    version,
                    branch,
                    0,
                    1.into(),
                    None,
                    None,
                    Some(sapling),
                    Some(orchard),
                )
                .unwrap()
            } else {
                TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_v6(
                    branch,
                    0,
                    1.into(),
                    None,
                    Some(sapling),
                    Some(orchard),
                    Some(test_ironwood_bundle(&mut runner)),
                )
            };
            let expected = original.clone().freeze().unwrap().txid();
            let cached = original.clone().freeze().unwrap().into_effects().unwrap();
            assert_eq!(cached.txid(), expected);
            let effects = original.clone().into_effects().unwrap();
            if version == TxVersion::V5 {
                assert_eq!(
                    effects.sapling_bundle().unwrap().shielded_spends()[0]
                        .anchor()
                        .as_ref()
                        .unwrap(),
                    original.sapling_bundle().unwrap().shielded_spends()[0].anchor(),
                );
                assert_eq!(
                    effects.orchard_bundle().unwrap().anchor().as_ref().unwrap(),
                    original.orchard_bundle().unwrap().anchor()
                );
            } else {
                assert!(
                    effects
                        .sapling_bundle()
                        .unwrap()
                        .shielded_spends()
                        .iter()
                        .all(|spend| spend.anchor().is_none())
                );
                assert!(effects.orchard_bundle().unwrap().anchor().is_none());
                assert!(effects.ironwood_bundle().unwrap().anchor().is_none());
            }
            assert_eq!(
                crate::transaction::txid::to_txid(
                    version,
                    branch,
                    &effects.txid_digests(&()).unwrap()
                )
                .unwrap(),
                expected
            );
            let cached = crate::transaction::Transaction::from_effects(effects, &()).unwrap();
            assert_eq!(cached.txid(), expected);
            let effects = cached.into_data();
            let reference = PrecomputedSighashData::new_zip244(
                with_test_transparent_auth(original, vec![], vec![]),
                &(),
            )
            .unwrap();
            let effects = PrecomputedSighashData::new_zip244_with_context(
                effects,
                &(),
                &::transparent::sighash::TransparentSigningContext::new(vec![], vec![]),
            )
            .unwrap();
            assert_eq!(
                effects
                    .signature_hash(&SignableInput::Shielded)
                    .unwrap()
                    .as_ref(),
                reference
                    .signature_hash(&SignableInput::Shielded)
                    .unwrap()
                    .as_ref()
            );
        }
        let full = typed_v7_tx(&mut runner, true, true, true, false);
        let effects = full.into_effects().unwrap();
        assert!(
            effects
                .sapling_bundle()
                .unwrap()
                .shielded_spends()
                .iter()
                .all(|spend| spend.anchor().is_none())
        );
        assert!(effects.orchard_bundle().unwrap().anchor().is_none());
        assert!(effects.ironwood_bundle().unwrap().anchor().is_none());
    }

    fn assert_digests_match(
        typed: &TransactionData<crate::transaction::parts::NativeBundles<Authorized>>,
        bytes: &TransactionBytes,
    ) {
        let empty = SuppliedBundleDigests::new();
        let typed_digests = typed.digest(TxIdDigester, &()).unwrap();
        let byte_digests = bytes.v7_txid_digests(&empty).unwrap();

        assert_eq!(byte_digests.header_digest, typed_digests.header_digest);
        match (
            &byte_digests.transparent_digests,
            &typed_digests.transparent_digests,
        ) {
            (Some(byte), Some(typed)) => {
                assert_eq!(byte.prevouts_digest, typed.prevouts_digest);
                assert_eq!(byte.sequence_digest, typed.sequence_digest);
                assert_eq!(byte.outputs_digest, typed.outputs_digest);
            }
            (None, None) => {}
            _ => panic!("transparent digest presence differs between paths"),
        }
        assert_eq!(byte_digests.coinbase_digest, typed_digests.coinbase_digest);
        assert_eq!(byte_digests.sapling_digest, typed_digests.sapling_digest);
        assert_eq!(byte_digests.orchard_digest, typed_digests.orchard_digest);
        assert_eq!(byte_digests.ironwood_digest, typed_digests.ironwood_digest);
        assert_eq!(
            byte_digests.value_pool_deltas_digest,
            typed_digests.value_pool_deltas_digest
        );
        assert_eq!(
            byte_digests.unknown_effect_digests,
            typed_digests.unknown_effect_digests
        );

        let typed_tx = super::parse_v7_fixture(typed.clone());
        assert_eq!(bytes.v7_txid(&empty).unwrap(), typed_tx.txid());
        assert_eq!(
            bytes.v7_auth_commitment(&empty).unwrap(),
            typed_tx.auth_commitment(&()).unwrap()
        );
    }

    #[test]
    fn byte_digests_match_typed_path_for_all_known_bundles() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let typed = typed_v7_tx(&mut runner, true, true, true, true);
        let bytes = byte_tx(&typed);
        assert_digests_match(&typed, &bytes);
    }

    /// [ZIP 248 §T.3.4] gives the Ironwood effecting digests the v6
    /// personalizations for their inputs, so they differ from both the Orchard
    /// ones and the older v7-draft ones. Recompute the effects digest from the
    /// bundle's actions using the literal spec strings so that a regression in
    /// the shared constants cannot silently change the txid.
    ///
    /// [ZIP 248 §T.3.4]: https://zips.z.cash/zip-0248#t-3-4-ironwood-effects-digest
    #[test]
    fn ironwood_effects_digest_uses_zip248_action_personalizations() {
        use blake2b_simd::Params;

        let mut runner = proptest::test_runner::TestRunner::default();
        let bundle = test_ironwood_bundle(&mut runner);
        assert!(
            !bundle.actions().is_empty(),
            "the regression fixture must have Ironwood actions"
        );

        let hasher =
            |personal: &[u8; 16]| Params::new().hash_length(32).personal(personal).to_state();

        let mut compact = hasher(b"ZTxIdIrnActCH_v6");
        let mut memos = hasher(b"ZTxIdIrnActMH_v6");
        let mut noncompact = hasher(b"ZTxIdIrnActNH_v6");
        for action in bundle.actions().iter() {
            let note = action.encrypted_note();
            let enc_ciphertext: &[u8; 580] = note
                .enc_ciphertext
                .as_ref()
                .try_into()
                .expect("Orchard enc_ciphertext is 580 bytes");

            compact.update(&action.nullifier().to_bytes());
            compact.update(&action.cmx().to_bytes());
            compact.update(&note.epk_bytes);
            compact.update(&enc_ciphertext[..52]);

            memos.update(&enc_ciphertext[52..564]);

            noncompact.update(&action.cv_net().to_bytes());
            noncompact.update(&<[u8; 32]>::from(action.rk()));
            noncompact.update(&enc_ciphertext[564..]);
            noncompact.update(&note.out_ciphertext);
        }

        let mut expected = hasher(b"ZTxIdIronwd_Hash");
        expected.update(compact.finalize().as_bytes());
        expected.update(memos.finalize().as_bytes());
        expected.update(noncompact.finalize().as_bytes());
        expected.update(&[bundle.flag_byte()]);
        let expected = expected.finalize();

        assert_eq!(
            crate::transaction::txid::hash_v7_ironwood_effects(&bundle).as_bytes(),
            expected.as_bytes(),
        );
    }

    #[test]
    fn v7_byte_bundles_convert_to_typed() {
        use crate::transaction::components::orchard::bundle_version_for_branch;

        let mut runner = proptest::test_runner::TestRunner::default();
        let typed = typed_v7_tx(&mut runner, true, true, true, true);
        let bytes = byte_tx(&typed);
        let body = bytes.body().as_v7().unwrap();
        let vp = body.to_value_pool_deltas().unwrap();

        assert_eq!(
            crate::transaction::bytes::TransparentBundleBytes::from_parts(
                body.transparent().unwrap().clone(),
                body.transparent_auth().cloned(),
            )
            .unwrap()
            .to_authorized()
            .unwrap(),
            typed.transparent_bundle().cloned(),
        );
        assert_eq!(
            body.coinbase().unwrap().to_coinbase_bundle().unwrap(),
            *typed.coinbase_bundle().unwrap(),
        );
        let sapling = body
            .sapling_auth()
            .unwrap()
            .to_authorized(
                body.sapling().unwrap(),
                vp.value_delta(crate::transaction::zip248::BundleType::SAPLING)
                    .unwrap(),
            )
            .unwrap();
        let sapling_effects =
            crate::transaction::bytes::V7SaplingBundleBytes::from_bundle(&sapling);
        let sapling_auth =
            crate::transaction::bytes::V7SaplingAuthBytes::from_bundle(&sapling).unwrap();
        let mut effects = Vec::new();
        sapling_effects.write_effects(&mut effects).unwrap();
        let mut auth = Vec::new();
        sapling_auth.write_auth(&mut auth).unwrap();
        let mut expected_effects = Vec::new();
        body.sapling()
            .unwrap()
            .write_effects(&mut expected_effects)
            .unwrap();
        let mut expected_auth = Vec::new();
        body.sapling_auth()
            .unwrap()
            .write_auth(&mut expected_auth)
            .unwrap();
        assert_eq!(effects, expected_effects);
        assert_eq!(auth, expected_auth);

        let orchard = body
            .orchard_auth()
            .unwrap()
            .to_authorized(
                body.orchard().unwrap(),
                vp.value_delta(crate::transaction::zip248::BundleType::ORCHARD)
                    .unwrap(),
                bundle_version_for_branch(BranchId::Nu8, orchard::ValuePool::Orchard),
            )
            .unwrap();
        let mut effects = Vec::new();
        crate::transaction::components::orchard::write_v7_effects(&mut effects, &orchard).unwrap();
        let mut auth = Vec::new();
        crate::transaction::components::orchard::write_v7_auth(&mut auth, &orchard).unwrap();
        let mut expected_effects = Vec::new();
        body.orchard()
            .unwrap()
            .write_effects(&mut expected_effects)
            .unwrap();
        let mut expected_auth = Vec::new();
        body.orchard_auth()
            .unwrap()
            .write_auth(&mut expected_auth)
            .unwrap();
        assert_eq!(effects, expected_effects);
        assert_eq!(auth, expected_auth);

        let ironwood = body
            .ironwood_auth()
            .unwrap()
            .to_authorized(
                body.ironwood().unwrap(),
                vp.value_delta(crate::transaction::zip248::BundleType::IRONWOOD)
                    .unwrap(),
                bundle_version_for_branch(BranchId::Nu8, orchard::ValuePool::Ironwood),
            )
            .unwrap();
        let mut effects = Vec::new();
        crate::transaction::components::orchard::write_v7_effects(&mut effects, &ironwood).unwrap();
        let mut auth = Vec::new();
        crate::transaction::components::orchard::write_v7_auth(&mut auth, &ironwood).unwrap();
        let mut expected_effects = Vec::new();
        body.ironwood()
            .unwrap()
            .write_effects(&mut expected_effects)
            .unwrap();
        let mut expected_auth = Vec::new();
        body.ironwood_auth()
            .unwrap()
            .write_auth(&mut expected_auth)
            .unwrap();
        assert_eq!(effects, expected_effects);
        assert_eq!(auth, expected_auth);
    }

    #[test]
    fn v7_owned_and_borrowed_conversion_match() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let typed = typed_v7_tx(&mut runner, true, true, true, true);
        let bytes = byte_tx(&typed);
        let body = bytes.body().as_v7().unwrap();
        let orchard_proof = body.orchard_auth().unwrap().proof().as_ptr();
        let ironwood_proof = body.ironwood_auth().unwrap().proof().as_ptr();
        let borrowed = AllNativeTransaction::from_v7_body_ref(
            body,
            BranchId::Nu8,
            bytes.lock_time(),
            bytes.expiry_height(),
        )
        .unwrap();
        // Cache the parsed, unbalanced digest fixture without reserializing
        // its owned proofs or imposing construction-time balance checks.
        let mut encoded = Vec::new();
        bytes.write(&mut encoded).unwrap();
        let owned = AllNativeTransaction::read(&encoded[..], BranchId::Nu8).unwrap();
        assert_eq!(
            owned
                .orchard_bundle()
                .unwrap()
                .authorization()
                .proof()
                .as_ref()
                .as_ptr(),
            orchard_proof,
        );
        assert_eq!(
            owned
                .ironwood_bundle()
                .unwrap()
                .authorization()
                .proof()
                .as_ref()
                .as_ptr(),
            ironwood_proof,
        );
        assert_eq!(owned.txid(), borrowed.txid());
        let mut owned_bytes = Vec::new();
        owned.write(&mut owned_bytes).unwrap();
        let mut borrowed_bytes = Vec::new();
        borrowed.write(&mut borrowed_bytes).unwrap();
        assert_eq!(owned_bytes, borrowed_bytes);
        assert_eq!(
            owned.auth_commitment(&()).unwrap(),
            borrowed.auth_commitment(&()).unwrap()
        );
    }

    #[test]
    fn v7_effect_only_bundles_have_no_typed_representation() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let typed = typed_v7_tx(&mut runner, true, true, false, false);
        let bytes = byte_tx(&typed);
        let body = bytes.body().as_v7().unwrap();

        let sapling = body.sapling().unwrap();
        let sapling_auth = body.sapling_auth().unwrap();
        let missing_auth = V7SaplingAuthBytes::from_parts(
            sapling_auth.anchor().copied(),
            sapling_auth.spend_proofs().to_vec(),
            sapling_auth.spend_auth_sigs().to_vec(),
            sapling_auth.output_proofs().to_vec(),
            None,
        );
        let err = missing_auth
            .to_authorized(sapling, ZatBalance::zero())
            .unwrap_err();
        assert_eq!(err.kind(), corez::io::ErrorKind::InvalidData);
        assert!(alloc::format!("{err:?}").contains("no authorizing data"));

        let orchard = body.orchard().unwrap();
        let orchard_auth = body.orchard_auth().unwrap();
        let missing_auth = V7OrchardAuthBytes::from_parts(
            orchard_auth.anchor().copied(),
            orchard_auth.proof().to_vec(),
            orchard_auth.spend_auth_sigs().to_vec(),
            None,
        );
        let err = missing_auth
            .to_authorized(
                orchard,
                ZatBalance::zero(),
                crate::transaction::components::orchard::bundle_version_for_branch(
                    BranchId::Nu8,
                    orchard::ValuePool::Orchard,
                ),
            )
            .unwrap_err();
        assert_eq!(err.kind(), corez::io::ErrorKind::InvalidData);
        assert!(alloc::format!("{err:?}").contains("no authorizing data"));
    }

    /// `BlockTxCommitmentDigester` produces the ZIP 248 authorizing-data
    /// commitment for v7, and agrees with both `AllNativeTransaction::auth_commitment`
    /// and the byte layer. The Sapling bundle is output-only, so its auth
    /// digest omits the anchor, and the transparent bundle carries input
    /// `sighashInfo`.
    #[test]
    fn block_tx_commitment_digester_produces_zip248_auth_commitment() {
        use super::test_sapling_output_only_bundle;
        use crate::transaction::txid::BlockTxCommitmentDigester;

        let mut runner = proptest::test_runner::TestRunner::default();
        let sapling = test_sapling_output_only_bundle(&mut runner);
        let orchard = test_orchard_bundle(&mut runner);

        let mut vp = zip248::ValuePoolDeltasBuilder::new();
        vp.set(
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
            ZatBalance::from_i64(-1000).unwrap(),
        )
        .unwrap();
        vp.set_fee(Zatoshis::from_u64(1000).unwrap()).unwrap();
        vp.set(
            BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
            *sapling.value_balance(),
        )
        .unwrap();
        vp.set(
            BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT),
            *orchard.value_balance(),
        )
        .unwrap();
        let typed = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            vp.build(),
            Some(transparent_bundle()),
            None,
            Some(sapling),
            Some(orchard),
            None,
            None,
            Default::default(),
        )
        .unwrap();

        let digests = typed.digest(BlockTxCommitmentDigester, &()).unwrap();

        let tx = super::parse_v7_fixture(typed.clone());
        assert_eq!(tx.auth_commitment(&()).unwrap(), digests);

        let bytes = byte_tx(&typed);
        assert_eq!(
            bytes
                .v7_auth_commitment(&SuppliedBundleDigests::new())
                .unwrap(),
            digests,
        );
        // The digester's output is the byte layer's, so re-parsing the
        // serialized transaction reproduces it too.
        let reparsed = TransactionBytes::read(&super::tx_bytes(&tx)[..]).unwrap();
        assert_eq!(
            reparsed
                .v7_auth_commitment(&SuppliedBundleDigests::new())
                .unwrap(),
            digests,
        );
    }

    /// `flagsOrchard` bits 3 and 7 are reserved and rejected by the byte layer.
    /// The unmodified fixtures validate first, so
    /// an unrelated domain error cannot be the cause.
    #[test]
    fn v7_reserved_orchard_flag_bits_are_rejected() {
        let mut runner = proptest::test_runner::TestRunner::default();

        // A fixture that validates before any flag is modified: Orchard and
        // Ironwood bundles with balanced deltas, an honest Orchard pool
        // balance, and a nonpositive fee delta.
        let mut vp = zip248::ValuePoolDeltasBuilder::new();
        vp.set(
            BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT),
            ZatBalance::from_i64(1).unwrap(),
        )
        .unwrap();
        vp.set(
            BundleId::new(BundleType::IRONWOOD, BundleVariant::DEFAULT),
            ZatBalance::from_i64(1).unwrap(),
        )
        .unwrap();
        vp.set_fee(Zatoshis::from_u64(2).unwrap()).unwrap();
        /// Each shielded bundle contributes one zatoshi to the transparent pool.
        const SHIELDED_BALANCE: i64 = 1;
        let balance = ZatBalance::from_i64(SHIELDED_BALANCE).unwrap();
        let sapling = super::sapling_bundle_with_value_balance(
            &test_sapling_bundle(&mut runner),
            ZatBalance::zero(),
        );
        let orchard = super::orchard_with_balance(test_orchard_bundle(&mut runner), balance);
        let ironwood = super::orchard_with_balance(test_ironwood_bundle(&mut runner), balance);
        let orchard = super::bundle_with_flags(&orchard, 3);
        let ironwood = super::bundle_with_flags(&ironwood, 7);
        let typed = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            vp.build(),
            Some(transparent_bundle()),
            None,
            Some(sapling),
            Some(orchard),
            Some(ironwood),
            None,
            Default::default(),
        )
        .unwrap();
        let bytes = byte_tx(&typed);
        assert!(bytes.validate_v7().is_ok());

        let body = bytes.body().as_v7().unwrap();
        let mut wire = Vec::new();
        bytes.write(&mut wire).unwrap();
        /// The common header contains four 32-bit fields.
        const HEADER_SIZE: usize = 4 * core::mem::size_of::<u32>();
        let mut remaining = &wire[HEADER_SIZE..];
        let delta_count = CompactSize::read_t::<_, usize>(&mut remaining).unwrap();
        for _ in 0..delta_count {
            ValuePoolDeltaBytes::read(&mut remaining).unwrap();
        }
        let effect_count = CompactSize::read_t::<_, usize>(&mut remaining).unwrap();
        let mut flag_offsets = Vec::new();
        for _ in 0..effect_count {
            let bundle_type = CompactSize::read(&mut remaining).unwrap();
            let _variant = CompactSize::read(&mut remaining).unwrap();
            let length = CompactSize::read_t::<_, usize>(&mut remaining).unwrap();
            if [BundleType::ORCHARD.to_u64(), BundleType::IRONWOOD.to_u64()].contains(&bundle_type)
            {
                // Nonempty Orchard-family effects end with their flags byte.
                flag_offsets.push((bundle_type, wire.len() - remaining.len() + length - 1));
            }
            remaining = &remaining[length..];
        }
        for (bundle_type, actions, base_flags) in [
            (
                BundleType::ORCHARD,
                body.orchard().unwrap().actions().to_vec(),
                body.orchard().unwrap().flags(),
            ),
            (
                BundleType::IRONWOOD,
                body.ironwood().unwrap().actions().to_vec(),
                body.ironwood().unwrap().flags(),
            ),
        ] {
            for reserved in [0b0000_1000u8, 0b1000_0000] {
                let effects: Vec<V7EffectBundleBytes> = body
                    .effect_bundles()
                    .iter()
                    .map(|bundle| match bundle {
                        V7EffectBundleBytes::Orchard(_) if bundle_type == BundleType::ORCHARD => {
                            V7EffectBundleBytes::Orchard(V7OrchardBundleBytes::from_parts(
                                actions.clone(),
                                base_flags | reserved,
                            ))
                        }
                        V7EffectBundleBytes::Ironwood(_) if bundle_type == BundleType::IRONWOOD => {
                            V7EffectBundleBytes::Ironwood(V7OrchardBundleBytes::from_parts(
                                actions.clone(),
                                base_flags | reserved,
                            ))
                        }
                        other => other.clone(),
                    })
                    .collect();
                assert!(
                    V7TransactionBodyBytes::from_parts(
                        body.value_pool_deltas().to_vec(),
                        effects,
                        body.auth_bundles().to_vec(),
                    )
                    .is_err()
                );
                let offset = flag_offsets
                    .iter()
                    .find_map(|&(kind, offset)| (kind == bundle_type.to_u64()).then_some(offset))
                    .unwrap();
                let mut malformed = wire.clone();
                malformed[offset] |= reserved;
                assert!(TransactionBytes::read(&malformed[..]).is_err());
                assert!(super::AllNativeTransaction::read(&malformed[..], BranchId::Nu8).is_err());
            }
        }
    }

    /// Well-formed sighash info values that typed conversion rejects: nonzero
    /// sighash variants, with and without associated data.
    fn rejected_sighash_infos() -> [(&'static str, SighashInfo); 2] {
        [
            (
                "unrecognized variant",
                SighashInfo::Unrecognized {
                    variant: NonZeroU8::new(0x01).unwrap(),
                    associated_data: vec![],
                },
            ),
            (
                "unrecognized variant with associated data",
                SighashInfo::Unrecognized {
                    variant: NonZeroU8::new(0x02).unwrap(),
                    associated_data: vec![0xAA],
                },
            ),
        ]
    }

    fn sapling_spend_sig(sig: &SaplingSignatureBytes, info: &SighashInfo) -> SaplingSignatureBytes {
        SaplingSignatureBytes::from_parts(info.clone(), *sig.signature())
    }

    fn sapling_binding_sig(
        sig: &SaplingSignatureBytes,
        info: &SighashInfo,
    ) -> SaplingSignatureBytes {
        SaplingSignatureBytes::from_parts(info.clone(), *sig.signature())
    }

    fn orchard_sig(sig: &OrchardSignatureBytes, info: &SighashInfo) -> OrchardSignatureBytes {
        OrchardSignatureBytes::from_parts(info.clone(), *sig.signature())
    }

    #[test]
    fn v7_retains_unsupported_sighash_info_at_each_position() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let mut typed = typed_v7_tx(&mut runner, true, true, true, false);
        typed.lock_time = 0x0102_0304;
        let original = byte_tx(&typed);
        let original_txid = original.v7_txid(&()).unwrap();
        let original_auth = original.v7_auth_commitment(&()).unwrap();
        let body = original.body().as_v7().unwrap();
        let spent_outputs = TransparentSigningContext::new(
            body.transparent()
                .unwrap()
                .inputs()
                .iter()
                .map(|input| {
                    (
                        (*input.prevout()).into(),
                        TxOut::new(Zatoshis::ZERO, Script::default()),
                    )
                })
                .collect(),
            vec![],
        );
        let baseline = original.v7_sighash_data(&(), &spent_outputs).unwrap();

        for (_, info) in rejected_sighash_infos() {
            for auth in body.auth_bundles() {
                let bundle = auth.digest_key();
                for replace_binding in [false, true] {
                    let modified = match auth {
                        V7AuthBundleBytes::Transparent(_) if replace_binding => continue,
                        V7AuthBundleBytes::Transparent(auth) => {
                            let mut inputs = auth.inputs().to_vec();
                            inputs[0] = TransparentInputAuthBytes::from_parts(
                                info.clone(),
                                inputs[0].script_sig().clone(),
                            );
                            V7AuthBundleBytes::Transparent(TransparentAuthBytes::from_parts(
                                inputs,
                                vec![],
                            ))
                        }
                        V7AuthBundleBytes::Sapling(auth) => {
                            let mut sigs = auth.spend_auth_sigs().to_vec();
                            let mut binding = auth.binding_sig().unwrap().clone();
                            if replace_binding {
                                binding = sapling_binding_sig(&binding, &info);
                            } else {
                                sigs[0] = sapling_spend_sig(&sigs[0], &info);
                            }
                            V7AuthBundleBytes::Sapling(V7SaplingAuthBytes::from_parts(
                                auth.anchor().copied(),
                                auth.spend_proofs().to_vec(),
                                sigs,
                                auth.output_proofs().to_vec(),
                                Some(binding),
                            ))
                        }
                        V7AuthBundleBytes::Orchard(auth) | V7AuthBundleBytes::Ironwood(auth) => {
                            let mut sigs = auth.spend_auth_sigs().to_vec();
                            let mut binding = auth.binding_sig().unwrap().clone();
                            if replace_binding {
                                binding = orchard_sig(&binding, &info);
                            } else {
                                sigs[0] = orchard_sig(&sigs[0], &info);
                            }
                            let modified = V7OrchardAuthBytes::from_parts(
                                auth.anchor().copied(),
                                auth.proof().to_vec(),
                                sigs,
                                Some(binding),
                            );
                            if bundle.bundle_type() == BundleType::ORCHARD {
                                V7AuthBundleBytes::Orchard(modified)
                            } else {
                                V7AuthBundleBytes::Ironwood(modified)
                            }
                        }
                        V7AuthBundleBytes::Opaque(_) => unreachable!("fixture uses known bundles"),
                    };

                    let bytes = TransactionBytes::from_v7_parts(
                        BranchId::Nu8.into(),
                        original.expiry_height(),
                        V7TransactionBodyBytes::from_parts(
                            body.value_pool_deltas().to_vec(),
                            body.effect_bundles().to_vec(),
                            body.auth_bundles()
                                .iter()
                                .map(|auth| {
                                    if auth.digest_key() == bundle {
                                        modified.clone()
                                    } else {
                                        auth.clone()
                                    }
                                })
                                .collect(),
                        )
                        .unwrap(),
                    )
                    .unwrap();
                    let mut wire = Vec::new();
                    bytes.write(&mut wire).unwrap();
                    let parsed_bytes = TransactionBytes::read(&wire[..]).unwrap();
                    assert_eq!(parsed_bytes, bytes);
                    assert_eq!(parsed_bytes.v7_txid(&()).unwrap(), original_txid);
                    let auth = parsed_bytes.v7_auth_commitment(&()).unwrap();
                    assert_ne!(auth, original_auth);

                    for result in [
                        parsed_bytes.validate_v7(),
                        AllNativeTransaction::read_and_validate_v7(
                            &wire[..],
                            &crate::transaction::tests::native_field_validators(),
                        ),
                    ] {
                        assert!(matches!(
                            result,
                            Err(V7ValidationError::UnsupportedSighashInfo { bundle: actual })
                                if actual == bundle
                        ));
                    }

                    let bundle_type = bundle.bundle_type();
                    let effects = body.effect_bundle(bundle_type).unwrap();
                    let full = TransactionData::<
                        crate::transaction::parts::NativeBundles<Authorized>,
                    >::from_bytes(
                        parsed_bytes.clone(), BranchId::Nu8
                    )
                    .unwrap();
                    assert_eq!(
                        full.uninterpreted_bundles()[&bundle_type].auth(),
                        Some(&modified)
                    );
                    let byte_cache = parsed_bytes.v7_sighash_data(&(), &spent_outputs).unwrap();
                    let typed_cache =
                        V7SighashData::from_transaction(&full, &(), &spent_outputs).unwrap();
                    assert_eq!(byte_cache.txid(), typed_cache.txid());
                    for context in [
                        V7SignatureContext::Transparent { index: 0 },
                        V7SignatureContext::SaplingSpend { index: 0 },
                        V7SignatureContext::SaplingBinding,
                        V7SignatureContext::OrchardAction { index: 0 },
                        V7SignatureContext::OrchardBinding,
                        V7SignatureContext::IronwoodAction { index: 0 },
                        V7SignatureContext::IronwoodBinding,
                    ] {
                        let expected = if context.bundle_type() == bundle_type
                            && context.index().is_none() == replace_binding
                        {
                            Err(SighashError::UnsupportedSighashInfo {
                                bundle,
                                index: context.index(),
                            })
                        } else {
                            baseline.signature_hash(&context).map(|hash| *hash.as_ref())
                        };
                        for prepared in [&byte_cache, &typed_cache] {
                            assert_eq!(
                                prepared.signature_hash(&context).map(|hash| *hash.as_ref()),
                                expected,
                            );
                        }
                    }
                    let owned = AllNativeTransaction::read(&wire[..], BranchId::Nu8).unwrap();
                    let borrowed = AllNativeTransaction::from_v7_body_ref(
                        parsed_bytes.body().as_v7().unwrap(),
                        BranchId::Nu8,
                        parsed_bytes.lock_time(),
                        parsed_bytes.expiry_height(),
                    )
                    .unwrap();
                    for tx in [owned, borrowed] {
                        assert_eq!(tx.txid(), original_txid);
                        assert_eq!(tx.auth_commitment(&()).unwrap(), auth);
                        assert_eq!(tx.lock_time(), original.lock_time());
                        assert_eq!(tx.uninterpreted_bundles().len(), 1);
                        let retained = &tx.uninterpreted_bundles()[&bundle_type];
                        assert_eq!(retained.effects(), effects);
                        assert_eq!(retained.auth(), Some(&modified));
                        for (slot, present) in [
                            (BundleType::TRANSPARENT, tx.transparent_bundle().is_some()),
                            (BundleType::SAPLING, tx.sapling_bundle().is_some()),
                            (BundleType::ORCHARD, tx.orchard_bundle().is_some()),
                            (BundleType::IRONWOOD, tx.ironwood_bundle().is_some()),
                        ] {
                            assert_eq!(present, slot != bundle_type);
                        }
                        let mut rewritten = Vec::new();
                        assert!(tx.write(&mut rewritten).is_err());
                        assert!(rewritten.is_empty());

                        assert!(matches!(
                            tx.into_effects(),
                            Err(crate::transaction::EffectsTransactionError::UnsupportedSighashInfo(actual))
                                if actual == bundle
                        ));
                    }

                    assert!(matches!(
                        TransactionData::<crate::transaction::parts::NativeEffectsBundles>::from_effects_bytes(parsed_bytes),
                        Err(crate::transaction::EffectsBytesError::Conversion(
                            crate::transaction::V7ConversionError::UnsupportedSighashInfo { bundle: actual }
                        )) if actual == bundle
                    ));
                }
            }
        }
    }

    /// Each sighash position is checked on its own, so a failure at a spend
    /// cannot mask a missing (or reversed) binding check, and vice versa.
    #[test]
    fn v7_sighash_info_is_checked_at_each_signature_position() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let typed = typed_v7_tx(&mut runner, true, true, true, false);
        let bytes = byte_tx(&typed);
        let body = bytes.body().as_v7().unwrap();

        let sapling = body.sapling().unwrap();
        let sapling_auth = body.sapling_auth().unwrap();
        let orchard = body.orchard().unwrap();
        let orchard_auth = body.orchard_auth().unwrap();
        let ironwood = body.ironwood().unwrap();
        let ironwood_auth = body.ironwood_auth().unwrap();
        let orchard_version = crate::transaction::components::orchard::bundle_version_for_branch(
            BranchId::Nu8,
            orchard::ValuePool::Orchard,
        );
        let ironwood_version = crate::transaction::components::orchard::bundle_version_for_branch(
            BranchId::Nu8,
            orchard::ValuePool::Ironwood,
        );

        // Every baseline is accepted, so a rejection below is not some
        // unrelated domain error.
        assert!(
            sapling_auth
                .to_authorized(sapling, ZatBalance::zero())
                .is_ok()
        );
        assert!(
            orchard_auth
                .to_authorized(orchard, ZatBalance::zero(), orchard_version)
                .is_ok()
        );
        assert!(
            ironwood_auth
                .to_authorized(ironwood, ZatBalance::zero(), ironwood_version)
                .is_ok()
        );

        for (label, info) in rejected_sighash_infos() {
            // Sapling spend position.
            let mut sigs = sapling_auth.spend_auth_sigs().to_vec();
            sigs[0] = sapling_spend_sig(&sigs[0], &info);
            let mutated = V7SaplingAuthBytes::from_parts(
                sapling_auth.anchor().copied(),
                sapling_auth.spend_proofs().to_vec(),
                sigs,
                sapling_auth.output_proofs().to_vec(),
                sapling_auth.binding_sig().cloned(),
            );
            let err = mutated
                .to_authorized(sapling, ZatBalance::zero())
                .unwrap_err();
            assert!(
                alloc::format!("{err:?}").contains("spend authorization sighash"),
                "{label}: {err:?}"
            );

            // Sapling binding position.
            let mutated = V7SaplingAuthBytes::from_parts(
                sapling_auth.anchor().copied(),
                sapling_auth.spend_proofs().to_vec(),
                sapling_auth.spend_auth_sigs().to_vec(),
                sapling_auth.output_proofs().to_vec(),
                Some(sapling_binding_sig(
                    sapling_auth.binding_sig().unwrap(),
                    &info,
                )),
            );
            let err = mutated
                .to_authorized(sapling, ZatBalance::zero())
                .unwrap_err();
            assert!(
                alloc::format!("{err:?}").contains("binding signature sighash"),
                "{label}: {err:?}"
            );

            for (name, auth, effects, version) in [
                ("Orchard", orchard_auth, orchard, orchard_version),
                ("Ironwood", ironwood_auth, ironwood, ironwood_version),
            ] {
                // Action signature position.
                let mut sigs = auth.spend_auth_sigs().to_vec();
                sigs[0] = orchard_sig(&sigs[0], &info);
                let mutated = V7OrchardAuthBytes::from_parts(
                    auth.anchor().copied(),
                    auth.proof().to_vec(),
                    sigs,
                    auth.binding_sig().cloned(),
                );
                let err = mutated
                    .to_authorized(effects, ZatBalance::zero(), version)
                    .unwrap_err();
                assert!(
                    alloc::format!("{err:?}").contains("spend authorization sighash"),
                    "{label} {name}: {err:?}"
                );

                // Binding position.
                let mutated = V7OrchardAuthBytes::from_parts(
                    auth.anchor().copied(),
                    auth.proof().to_vec(),
                    auth.spend_auth_sigs().to_vec(),
                    Some(orchard_sig(auth.binding_sig().unwrap(), &info)),
                );
                let err = mutated
                    .to_authorized(effects, ZatBalance::zero(), version)
                    .unwrap_err();
                assert!(
                    alloc::format!("{err:?}").contains("binding signature sighash"),
                    "{label} {name}: {err:?}"
                );
            }
        }
    }

    /// An output-only Sapling bundle has no spend signature that could fail
    /// first, so the binding signature's sighash info is checked alone.
    #[test]
    fn v7_output_only_sapling_checks_only_the_binding_sighash() {
        use super::test_sapling_output_only_bundle;

        let mut runner = proptest::test_runner::TestRunner::default();
        let bundle = test_sapling_output_only_bundle(&mut runner);
        let mut vp = zip248::ValuePoolDeltasBuilder::new();
        vp.set(
            BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
            *bundle.value_balance(),
        )
        .unwrap();

        let typed = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            vp.build(),
            Some(transparent_bundle()),
            None,
            Some(bundle),
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let bytes = byte_tx(&typed);
        let body = bytes.body().as_v7().unwrap();
        let sapling = body.sapling().unwrap();
        let auth = body.sapling_auth().unwrap();
        assert!(
            sapling.spends().is_empty() && !sapling.outputs().is_empty(),
            "the fixture must be output-only"
        );
        assert!(auth.to_authorized(sapling, ZatBalance::zero()).is_ok());

        for (label, info) in rejected_sighash_infos() {
            let mutated = V7SaplingAuthBytes::from_parts(
                None,
                vec![],
                vec![],
                auth.output_proofs().to_vec(),
                Some(sapling_binding_sig(auth.binding_sig().unwrap(), &info)),
            );
            let err = mutated
                .to_authorized(sapling, ZatBalance::zero())
                .unwrap_err();
            assert!(
                alloc::format!("{err:?}").contains("binding signature sighash"),
                "{label}: {err:?}"
            );
        }
    }

    #[test]
    fn v7_typed_conversion_rejects_effect_auth_mismatches() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let typed = typed_v7_tx(&mut runner, true, true, false, false);
        let bytes = byte_tx(&typed);
        let body = bytes.body().as_v7().unwrap();

        let sapling = body.sapling().unwrap();
        let sapling_auth = body.sapling_auth().unwrap();
        let mut spend_proofs = sapling_auth.spend_proofs().to_vec();
        spend_proofs.pop();
        let bad_sapling_auth = V7SaplingAuthBytes::from_parts(
            sapling_auth.anchor().copied(),
            spend_proofs,
            sapling_auth.spend_auth_sigs().to_vec(),
            sapling_auth.output_proofs().to_vec(),
            sapling_auth.binding_sig().cloned(),
        );
        assert!(
            bad_sapling_auth
                .to_authorized(sapling, ZatBalance::zero())
                .is_err()
        );

        let orchard = body.orchard().unwrap();
        let orchard_auth = body.orchard_auth().unwrap();
        let bad_orchard_auth = V7OrchardAuthBytes::from_parts(
            orchard_auth.anchor().copied(),
            orchard_auth.proof().to_vec(),
            vec![],
            orchard_auth.binding_sig().cloned(),
        );
        assert!(
            bad_orchard_auth
                .to_authorized(
                    orchard,
                    ZatBalance::zero(),
                    crate::transaction::components::orchard::bundle_version_for_branch(
                        BranchId::Nu8,
                        orchard::ValuePool::Orchard,
                    ),
                )
                .is_err()
        );
    }

    #[test]
    fn v7_orchard_bundle_rejects_unsupported_branch() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let typed = typed_v7_tx(&mut runner, false, true, false, false);
        let bytes = byte_tx(&typed);
        let body = bytes.body().as_v7().unwrap();
        let orchard = body.orchard().unwrap();

        let err = body
            .orchard_auth()
            .unwrap()
            .to_authorized(orchard, ZatBalance::zero(), None)
            .unwrap_err();
        assert_eq!(err.kind(), corez::io::ErrorKind::InvalidData);
        assert!(alloc::format!("{err:?}").contains("may not be present"));
    }

    /// The read-side conversion enforces the v7 Orchard bundle versions too, so
    /// v7 bytes decoded under pre-v3 flag semantics are rejected.
    #[test]
    fn v7_orchard_read_rejects_pre_v3_bundle_versions() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let typed = typed_v7_tx(&mut runner, false, true, false, false);
        let bytes = byte_tx(&typed);
        let body = bytes.body().as_v7().unwrap();
        let orchard = body.orchard().unwrap();
        let auth = body.orchard_auth().unwrap();

        for version in [
            orchard::bundle::BundleVersion::orchard_insecure_v1(),
            orchard::bundle::BundleVersion::orchard_v2(),
        ] {
            let err = auth
                .to_authorized(orchard, ZatBalance::zero(), Some(version))
                .unwrap_err();
            assert_eq!(err.kind(), corez::io::ErrorKind::InvalidInput);
            assert!(
                alloc::format!("{err:?}").contains("orchard_v3 or ironwood_v3"),
                "{err:?}"
            );
        }

        // The version the slot actually requires is accepted.
        assert!(
            auth.to_authorized(
                orchard,
                ZatBalance::zero(),
                Some(orchard::bundle::BundleVersion::orchard_v3()),
            )
            .is_ok()
        );
    }

    #[test]
    fn byte_digests_match_typed_path_for_sapling_output_only() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let mut vp = zip248::ValuePoolDeltasBuilder::new();
        vp.set(
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT),
            ZatBalance::from_i64(-1000).unwrap(),
        )
        .unwrap();
        vp.set_fee(Zatoshis::from_u64(1000).unwrap()).unwrap();
        let bundle = test_sapling_output_only_bundle(&mut runner);
        vp.set(
            BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
            *bundle.value_balance(),
        )
        .unwrap();

        let typed = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            vp.build(),
            Some(transparent_bundle()),
            None,
            Some(bundle),
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let bytes = byte_tx(&typed);
        assert_digests_match(&typed, &bytes);
    }

    /// [ZIP 248 §T.3.2a.ii] keeps the anchor out of the effecting data, so an
    /// effects-only byte bundle — parsed without authorizing data, and thus
    /// with no anchor available — must still have a computable effects digest,
    /// and re-anchoring must not change it.
    #[test]
    fn sapling_effects_digest_needs_no_anchor() {
        // Fixed spend and output keep the txid the same on every run.
        let sapling = crate::transaction::bytes::V7SaplingBundleBytes::from_parts(
            vec![crate::transaction::bytes::SaplingSpendBytes::from_parts(
                [0x11; 32], [0x22; 32], [0x44; 32],
            )],
            vec![crate::transaction::bytes::SaplingOutputBytes::from_parts(
                [0x55; 32],
                [0x66; 32],
                [0x77; 32],
                [0x88; 580],
                [0x99; 80],
            )],
        );

        let mut vp = zip248::ValuePoolDeltasBuilder::new();
        vp.set(
            BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT),
            ZatBalance::from_i64(-1).unwrap(),
        )
        .unwrap();
        let tx = TransactionBytes::from_v7_parts(
            u32::from(BranchId::Nu8),
            BlockHeight::from(100u32),
            V7TransactionBodyBytes::from_parts(
                vp.build().to_wire_entries(),
                vec![V7EffectBundleBytes::Sapling(sapling.clone())],
                vec![],
            )
            .unwrap(),
        )
        .unwrap();

        let empty = SuppliedBundleDigests::new();
        assert_eq!(
            hex::encode(tx.v7_txid(&empty).unwrap().as_ref()),
            crate::transaction::zip248_vectors::hex("sapling.txid")
        );
        assert_eq!(
            hex::encode(
                crate::transaction::txid::hash_v7_sapling_effects_bytes(&sapling).as_bytes()
            ),
            crate::transaction::zip248_vectors::hex("sapling.effects-leaf")
        );
    }

    #[test]
    fn orchard_effects_digest_does_not_depend_on_authorizing_data() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let typed = typed_v7_tx(&mut runner, false, true, false, false);
        let bytes = byte_tx(&typed);
        let body = bytes.body().as_v7().unwrap();
        let effects = V7EffectBundleBytes::Orchard(body.orchard().unwrap().clone());
        let auth = body.orchard_auth().unwrap().clone();
        let vp = body.value_pool_deltas().to_vec();

        let build = |auth: Vec<V7AuthBundleBytes>| {
            TransactionBytes::from_v7_parts(
                u32::from(BranchId::Nu8),
                BlockHeight::from(100u32),
                V7TransactionBodyBytes::from_parts(vp.clone(), vec![effects.clone()], auth)
                    .unwrap(),
            )
            .unwrap()
        };

        let empty = SuppliedBundleDigests::new();
        let effect_only = build(vec![]);
        let auth_tx = build(vec![V7AuthBundleBytes::Orchard(auth.clone())]);

        // The authorizing data is not part of the txid.
        assert_eq!(
            effect_only.v7_txid(&empty).unwrap(),
            auth_tx.v7_txid(&empty).unwrap()
        );

        // Changing an authorizing field changes the auth commitment while the
        // txid stays put.
        let changed = V7OrchardAuthBytes::from_parts(
            Some([0x99; 32]),
            auth.proof().to_vec(),
            auth.spend_auth_sigs().to_vec(),
            auth.binding_sig().cloned(),
        );
        let changed_tx = build(vec![V7AuthBundleBytes::Orchard(changed)]);

        assert_eq!(
            auth_tx.v7_txid(&empty).unwrap(),
            changed_tx.v7_txid(&empty).unwrap()
        );
        assert_ne!(
            auth_tx.v7_auth_commitment(&empty).unwrap(),
            changed_tx.v7_auth_commitment(&empty).unwrap()
        );
    }

    #[test]
    fn v7_sapling_anchor_changes_auth_commitment_only() {
        use super::{sapling_bundle_with_anchor, test_sapling_anchor};

        let mut runner = proptest::test_runner::TestRunner::default();
        let base = typed_v7_tx(&mut runner, true, true, false, false);
        let vp = base.value_pool_deltas().clone();
        let sapling = base.sapling_bundle().unwrap().clone();
        let orchard = base.orchard_bundle().unwrap().clone();

        let build = |sapling| {
            TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                vp.clone(),
                Some(transparent_bundle()),
                None,
                Some(sapling),
                Some(orchard.clone()),
                None,
                None,
                Default::default(),
            )
            .unwrap()
        };

        let tx_a = build(sapling.clone());
        let tx_b = build(sapling_bundle_with_anchor(&sapling, test_sapling_anchor(1)));

        let bytes_a = byte_tx(&tx_a);
        let bytes_b = byte_tx(&tx_b);
        let empty = SuppliedBundleDigests::new();

        assert_eq!(
            bytes_a.v7_txid(&empty).unwrap(),
            bytes_b.v7_txid(&empty).unwrap(),
            "the anchor is authorizing data in v7 and must not change the txid"
        );
        assert_ne!(
            bytes_a.v7_auth_commitment(&empty).unwrap(),
            bytes_b.v7_auth_commitment(&empty).unwrap(),
            "the anchor must change the authorizing-data commitment"
        );
    }

    #[test]
    fn v7_orchard_anchor_changes_auth_commitment_not_txid() {
        use super::{bundle_with_anchor, test_anchor};

        let mut runner = proptest::test_runner::TestRunner::default();
        let base = typed_v7_tx(&mut runner, true, true, false, false);
        let vp = base.value_pool_deltas().clone();
        let sapling = base.sapling_bundle().unwrap().clone();
        let orchard = base.orchard_bundle().unwrap().clone();

        let build = |orchard| {
            TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                vp.clone(),
                Some(transparent_bundle()),
                None,
                Some(sapling.clone()),
                Some(orchard),
                None,
                None,
                Default::default(),
            )
            .unwrap()
        };

        let tx_a = build(orchard.clone());
        let tx_b = build(bundle_with_anchor(&orchard, test_anchor(1)));

        let bytes_a = byte_tx(&tx_a);
        let bytes_b = byte_tx(&tx_b);
        let empty = SuppliedBundleDigests::new();

        assert_eq!(
            bytes_a.v7_txid(&empty).unwrap(),
            bytes_b.v7_txid(&empty).unwrap(),
            "the anchor is authorizing data and must not change the txid"
        );
        assert_ne!(
            bytes_a.v7_auth_commitment(&empty).unwrap(),
            bytes_b.v7_auth_commitment(&empty).unwrap(),
            "the anchor must change the authorizing-data commitment"
        );
    }

    fn unknown_body(bundle: V7EffectBundleBytes) -> TransactionBytes {
        unknown_body_with_auth(bundle, None)
    }

    #[test]
    fn retained_coinbase_fee_paid_is_unknown() {
        let key = BundleId::new(
            BundleType::COINBASE,
            BundleVariant::new(RETAINED_UNKNOWN_VARIANT).unwrap(),
        );
        for collected_fee in [0, 10] {
            let deltas = if collected_fee == 0 {
                vec![]
            } else {
                vec![
                    ValuePoolDeltaBytes::from_parts(
                        BundleType::FEE,
                        BundleVariant::DEFAULT,
                        collected_fee,
                    )
                    .unwrap(),
                ]
            };
            let body = V7TransactionBodyBytes::from_parts(
                deltas,
                vec![V7EffectBundleBytes::Opaque(
                    OpaqueEffectBundleBytes::from_parts(key, vec![]).unwrap(),
                )],
                vec![],
            )
            .unwrap();
            let bytes = TransactionBytes::from_v7_parts(
                u32::from(BranchId::Nu8),
                BlockHeight::from_u32(100),
                body,
            )
            .unwrap();
            let data = TransactionData::<crate::transaction::parts::NativeEffectsBundles>::from_effects_bytes(bytes).unwrap();
            assert!(data.coinbase_bundle().is_none());
            assert!(crate::transaction::coinbase::is_coinbase(&data));
            assert_eq!(
                data.fee_paid(
                    |_| -> Result<Option<Zatoshis>, zcash_protocol::value::BalanceError> {
                        panic!("coinbase fee classification must not consult prevouts")
                    }
                ),
                Ok(None),
            );
        }
    }

    fn unknown_body_with_auth(
        bundle: V7EffectBundleBytes,
        auth: Option<V7AuthBundleBytes>,
    ) -> TransactionBytes {
        let body =
            V7TransactionBodyBytes::from_parts(vec![], vec![bundle], auth.into_iter().collect())
                .unwrap();
        TransactionBytes::from_v7_parts(u32::from(BranchId::Nu8), BlockHeight::from_u32(100), body)
            .unwrap()
    }

    fn test_digest(byte: u8) -> Blake2bHash {
        blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"test_unknown_efx")
            .hash(&[byte])
    }

    /// A type not assigned by the bundle registry.
    const RETAINED_UNKNOWN_TYPE: u64 = 99;
    /// A variant not assigned to any supported bundle type.
    const RETAINED_UNKNOWN_VARIANT: u64 = 7;

    fn retained_key() -> BundleId {
        BundleId::new(
            BundleType::new(RETAINED_UNKNOWN_TYPE).expect("bundle type is in range"),
            BundleVariant::new(RETAINED_UNKNOWN_VARIANT).expect("bundle variant is in range"),
        )
    }

    fn retained_bytes(key: BundleId, with_auth: bool) -> TransactionBytes {
        let mut runner = proptest::test_runner::TestRunner::default();
        let known = byte_tx(&typed_v7_tx(&mut runner, false, false, false, false));
        let body = known.body().as_v7().unwrap();
        let mut effects = body.effect_bundles().to_vec();
        effects.push(V7EffectBundleBytes::Opaque(
            OpaqueEffectBundleBytes::from_parts(key, vec![0xDE, 0xAD, 0x00, 0xFF]).unwrap(),
        ));
        let mut auth = body.auth_bundles().to_vec();
        if with_auth {
            auth.push(V7AuthBundleBytes::Opaque(
                OpaqueAuthBundleBytes::from_parts(key, vec![0xCA, 0xFE, 0x00]).unwrap(),
            ));
        }
        TransactionBytes::from_v7_parts(
            known.raw_consensus_branch_id().unwrap(),
            known.expiry_height(),
            V7TransactionBodyBytes::from_parts(body.value_pool_deltas().to_vec(), effects, auth)
                .unwrap(),
        )
        .unwrap()
    }

    fn retained_constructor(
        vp: zip248::ValuePoolDeltas,
        effects: BTreeMap<BundleType, V7EffectBundleBytes>,
        auth: BTreeMap<BundleType, V7AuthBundleBytes>,
        transparent: Option<
            ::transparent::bundle::Bundle<::transparent::bundle::Authorized, Zatoshis>,
        >,
    ) -> corez::io::Result<TransactionData<crate::transaction::parts::NativeBundles<Authorized>>>
    {
        TransactionData::<crate::transaction::parts::NativeBundles<crate::transaction::Authorized>>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            vp,
            transparent,
            None,
            None,
            None,
            None,
            None,
            crate::transaction::uninterpreted::from_maps(effects, auth)?,
        )
        .map_err(|error| corez::io::Error::new(corez::io::ErrorKind::InvalidInput, error))
    }

    #[test]
    fn retained_v7_mixed_bundles_preserve_exact_keys_and_bytes() {
        for key in [
            retained_key(),
            BundleId::new(
                BundleType::SAPLING,
                BundleVariant::new(RETAINED_UNKNOWN_VARIANT).expect("bundle variant is in range"),
            ),
        ] {
            let bytes = retained_bytes(key, true);
            let data = TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_bytes(bytes.clone(), BranchId::Sprout)
            .unwrap();
            assert_eq!(data.consensus_branch_id(), BranchId::Nu8);
            assert!(data.transparent_bundle().is_some());
            assert!(data.sapling_bundle().is_none());
            assert_eq!(data.uninterpreted_bundles().len(), 1);
            let bundle = &data.uninterpreted_bundles()[&key.bundle_type()];
            assert_eq!(bundle.id(), key);
            let effect = bundle.effects();
            let auth = bundle.auth().unwrap();
            assert_eq!(effect.digest_key(), key);
            assert_eq!(auth.digest_key(), key);
            assert_eq!(
                effect.as_opaque().unwrap().payload(),
                &[0xDE, 0xAD, 0x00, 0xFF]
            );
            assert_eq!(auth.as_opaque().unwrap().payload(), &[0xCA, 0xFE, 0x00]);
            assert_eq!(
                effect,
                bytes
                    .body()
                    .as_v7()
                    .unwrap()
                    .effect_bundle(key.bundle_type())
                    .unwrap(),
            );
            assert_eq!(
                auth,
                bytes
                    .body()
                    .as_v7()
                    .unwrap()
                    .auth_bundle(key.bundle_type())
                    .unwrap(),
            );
            let mut encoded = Vec::new();
            bytes.write(&mut encoded).unwrap();
            let reparsed = TransactionBytes::read(&encoded[..]).unwrap();
            assert_eq!(reparsed, bytes);
            let mut reencoded = Vec::new();
            reparsed.write(&mut reencoded).unwrap();
            assert_eq!(encoded, reencoded);
        }
    }

    #[test]
    fn retained_v7_clone_and_all_mappings_preserve_joined_bundles() {
        let data = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_bytes(retained_bytes(retained_key(), true), BranchId::Nu8)
        .unwrap();
        let mut supplied = SuppliedBundleDigests::new();
        supplied
            .insert_effects(retained_key(), test_digest(1))
            .unwrap();
        let tried = data
            .clone()
            .try_map_authorization_checked::<
                crate::transaction::parts::NativeBundles<Authorized>,
                core::convert::Infallible,
            >(&supplied, Ok, Ok, Ok, Ok, Ok)
            .unwrap();
        let authorized = data.clone().map_authorization::<
            crate::transaction::parts::NativeBundles<Authorized>, _, _, _, _, _,
        >(
            crate::transaction::parts::KeepAuthorization,
            crate::transaction::parts::KeepAuthorization,
            crate::transaction::parts::KeepAuthorization,
            crate::transaction::parts::KeepAuthorization,
            crate::transaction::parts::KeepAuthorization,
        );
        for preserved in [data.clone(), tried, authorized] {
            assert_eq!(
                preserved.uninterpreted_bundles(),
                data.uninterpreted_bundles()
            );
            assert_eq!(preserved.transparent_bundle(), data.transparent_bundle());
            assert_eq!(
                preserved.value_pool_deltas().iter().collect::<Vec<_>>(),
                data.value_pool_deltas().iter().collect::<Vec<_>>(),
            );
        }
    }

    #[test]
    fn retained_v7_mapping_collision_is_rejected_before_digest_resolution() {
        let key = BundleId::new(
            BundleType::TRANSPARENT,
            BundleVariant::new(RETAINED_UNKNOWN_VARIANT).expect("bundle variant is in range"),
        );
        let bytes = unknown_body(V7EffectBundleBytes::Opaque(
            OpaqueEffectBundleBytes::from_parts(key, vec![0xDE, 0xAD]).unwrap(),
        ));
        let data = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_bytes(bytes, BranchId::Nu8)
        .unwrap();
        assert!(data.transparent_bundle().is_none());
        let tried = data
            .try_map_bundles::<crate::transaction::parts::NativeBundles<Authorized>, core::convert::Infallible>(
                None,
                |_| Ok(Some(transparent_bundle())),
                Ok,
                Ok,
                Ok,
                Ok,
            );
        assert!(matches!(
            tried,
            Err(crate::transaction::BundleMapError::ExplicitPartsRequired)
        ));
    }

    #[test]
    fn retained_v7_digest_errors_name_exact_keys_and_resolve_independently() {
        let key = retained_key();
        let bytes = retained_bytes(key, true);
        let data = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_bytes(bytes.clone(), BranchId::Nu8)
        .unwrap();
        assert_eq!(
            data.txid_digests(&()).unwrap_err(),
            V7DigestError::MissingEffectsDigest { key },
        );
        assert_eq!(
            data.digest(TxIdDigester, &()).unwrap_err(),
            V7DigestError::MissingEffectsDigest { key },
        );
        assert_eq!(
            data.digest(BlockTxCommitmentDigester, &()).unwrap_err(),
            V7DigestError::MissingAuthDigest { key },
        );
        let mut wrong = SuppliedBundleDigests::new();
        let wrong_key = BundleId::new(key.bundle_type(), BundleVariant::DEFAULT);
        wrong.insert_effects(wrong_key, test_digest(1)).unwrap();
        wrong.insert_auth(wrong_key, test_digest(2)).unwrap();
        assert_eq!(
            data.txid_digests(&wrong).unwrap_err(),
            V7DigestError::MissingEffectsDigest { key },
        );
        assert_eq!(
            data.digest(BlockTxCommitmentDigester, &wrong).unwrap_err(),
            V7DigestError::MissingAuthDigest { key },
        );
        let mut effects = SuppliedBundleDigests::new();
        effects.insert_effects(key, test_digest(1)).unwrap();
        assert!(data.txid_digests(&effects).is_ok());
        assert_eq!(
            data.digest(BlockTxCommitmentDigester, &effects)
                .unwrap_err(),
            V7DigestError::MissingAuthDigest { key },
        );
        let mut auth = SuppliedBundleDigests::new();
        auth.insert_auth(key, test_digest(2)).unwrap();
        assert!(data.digest(BlockTxCommitmentDigester, &auth).is_ok());
        assert_eq!(
            data.txid_digests(&auth).unwrap_err(),
            V7DigestError::MissingEffectsDigest { key },
        );
        let mut encoded = Vec::new();
        bytes.write(&mut encoded).unwrap();
        assert!(AllNativeTransaction::read(&encoded[..], BranchId::Nu8).is_err());
        let tx =
            AllNativeTransaction::read_with_bundle_digests(&encoded[..], BranchId::Nu8, &effects)
                .unwrap();
        assert_eq!(tx.txid(), bytes.v7_txid(&effects).unwrap());
        assert_eq!(
            tx.auth_commitment(&()).unwrap_err(),
            V7DigestError::MissingAuthDigest { key },
        );
        assert_eq!(
            tx.auth_commitment(&auth).unwrap(),
            bytes.v7_auth_commitment(&auth).unwrap(),
        );
    }

    #[test]
    fn retained_v7_provider_digests_match_byte_layer_and_do_not_cross_commit() {
        let key = retained_key();
        let bytes = retained_bytes(key, true);
        let data = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_bytes(bytes.clone(), BranchId::Nu8)
        .unwrap();
        let mut supplied = SuppliedBundleDigests::new();
        supplied.insert_effects(key, test_digest(1)).unwrap();
        supplied.insert_auth(key, test_digest(2)).unwrap();
        let digests = data.txid_digests(&supplied).unwrap();
        let byte_digests = bytes.v7_txid_digests(&supplied).unwrap();
        assert_eq!(digests.header_digest, byte_digests.header_digest);
        assert_eq!(
            digests.value_pool_deltas_digest,
            byte_digests.value_pool_deltas_digest
        );
        assert_eq!(digests.unknown_effect_digests, vec![(key, test_digest(1))]);
        assert_eq!(
            digests.unknown_effect_digests,
            byte_digests.unknown_effect_digests
        );
        let txid =
            crate::transaction::txid::to_txid(TxVersion::V7, BranchId::Nu8, &digests).unwrap();
        let auth = data.digest(BlockTxCommitmentDigester, &supplied).unwrap();
        assert_eq!(txid, bytes.v7_txid(&supplied).unwrap());
        assert_eq!(auth, bytes.v7_auth_commitment(&supplied).unwrap());
        for (effects, authorizing) in [(1, 3), (3, 2)] {
            let mut changed = SuppliedBundleDigests::new();
            changed.insert_effects(key, test_digest(effects)).unwrap();
            changed.insert_auth(key, test_digest(authorizing)).unwrap();
            let changed_digests = data.txid_digests(&changed).unwrap();
            let changed_txid =
                crate::transaction::txid::to_txid(TxVersion::V7, BranchId::Nu8, &changed_digests)
                    .unwrap();
            assert_eq!(txid == changed_txid, effects == 1);
            assert_eq!(
                auth == data.digest(BlockTxCommitmentDigester, &changed).unwrap(),
                authorizing == 2,
            );
        }
    }

    #[test]
    fn retained_v7_sighash_precomputation_requires_only_effects() {
        let key = retained_key();
        let data = || {
            super::with_test_transparent_auth(
                TransactionData::<
                    crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
                >::from_bytes(retained_bytes(key, true), BranchId::Nu8)
                .unwrap(),
                vec![Zatoshis::const_from_u64(1000)],
                vec![::transparent::address::Script::default()],
            )
        };
        let data = data();
        assert_eq!(
            V7SighashData::from_authorizing_context(&data, &()).unwrap_err(),
            V7DigestError::MissingEffectsDigest { key },
        );
        let mut supplied = SuppliedBundleDigests::new();
        supplied.insert_effects(key, test_digest(1)).unwrap();
        assert_eq!(
            V7SighashData::from_authorizing_context(&data, &supplied)
                .unwrap()
                .txid(),
            retained_bytes(key, true).v7_txid(&supplied).unwrap(),
        );
    }

    #[test]
    fn retained_v7_effect_only_needs_no_authorizing_digest() {
        let key = retained_key();
        let bytes = retained_bytes(key, false);
        let data = TransactionData::<
            crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
        >::from_bytes(bytes.clone(), BranchId::Nu8)
        .unwrap();
        assert_eq!(data.uninterpreted_bundles().len(), 1);
        assert!(
            data.uninterpreted_bundles()[&key.bundle_type()]
                .auth()
                .is_none()
        );
        assert_eq!(
            data.digest(BlockTxCommitmentDigester, &()).unwrap(),
            bytes.v7_auth_commitment(&()).unwrap(),
        );
        assert_eq!(
            data.txid_digests(&()).unwrap_err(),
            V7DigestError::MissingEffectsDigest { key },
        );
    }

    #[test]
    fn retained_v7_constructor_rejects_mismatched_keys_variants_and_typed_collision() {
        let key = retained_key();
        let bytes = retained_bytes(key, true);
        let body = bytes.body().as_v7().unwrap();
        let effect = body.effect_bundle(key.bundle_type()).unwrap().clone();
        let auth = body.auth_bundle(key.bundle_type()).unwrap().clone();
        let retained =
            uninterpreted::Bundle::from_parts(effect.clone(), Some(auth.clone())).unwrap();
        let empty = zip248::ValuePoolDeltas::empty;
        let wrong_type =
            BundleType::new(RETAINED_UNKNOWN_TYPE + 1).expect("bundle type is in range");
        let construct = |version, vp, map_key, bundle, transparent| {
            TransactionData::<crate::transaction::parts::NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                version,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                vp,
                transparent,
                None,
                None,
                None,
                None,
                None,
                BTreeMap::from([(map_key, bundle)]),
            )
            .unwrap_err()
        };
        assert_eq!(
            construct(TxVersion::V7, empty(), wrong_type, retained.clone(), None),
            TransactionPartsError::RetainedBundleKeyMismatch {
                map_key: wrong_type,
                bundle: key,
            },
        );
        assert_eq!(
            construct(
                TxVersion::V6,
                empty(),
                key.bundle_type(),
                retained.clone(),
                None
            ),
            TransactionPartsError::RetainedBundlesRequireV7 {
                version: TxVersion::V6,
            },
        );
        let different_variant = V7AuthBundleBytes::Opaque(
            OpaqueAuthBundleBytes::from_parts(
                BundleId::new(key.bundle_type(), BundleVariant::DEFAULT),
                vec![0xAA],
            )
            .unwrap(),
        );
        assert!(
            retained_constructor(
                empty(),
                BTreeMap::from([(key.bundle_type(), effect.clone())]),
                BTreeMap::from([(key.bundle_type(), different_variant)]),
                None,
            )
            .is_err()
        );
        let mut conflicting_delta = zip248::ValuePoolDeltasBuilder::from(&empty());
        conflicting_delta
            .insert(
                key.bundle_type(),
                BundleVariant::DEFAULT,
                ZatBalance::from_i64(1).unwrap(),
            )
            .unwrap();
        assert_eq!(
            construct(
                TxVersion::V7,
                conflicting_delta.build(),
                key.bundle_type(),
                retained,
                None,
            ),
            TransactionPartsError::ConflictingVariant {
                bundle: key,
                delta_variant: BundleVariant::DEFAULT,
            },
        );
        let colliding = BundleId::new(
            BundleType::TRANSPARENT,
            BundleVariant::new(RETAINED_UNKNOWN_VARIANT).expect("bundle variant is in range"),
        );
        let effect = V7EffectBundleBytes::Opaque(
            OpaqueEffectBundleBytes::from_parts(colliding, vec![0xAA]).unwrap(),
        );
        assert_eq!(
            construct(
                TxVersion::V7,
                empty(),
                BundleType::TRANSPARENT,
                uninterpreted::Bundle::from_parts(effect, None).unwrap(),
                Some(transparent_bundle()),
            ),
            TransactionPartsError::TypedBundleCollision { bundle: colliding },
        );
    }

    #[test]
    fn retained_v7_freeze_writers_and_consensus_reject_retained_entries() {
        let key = retained_key();
        for with_auth in [false, true] {
            let bytes = retained_bytes(key, with_auth);
            let data = TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_bytes(bytes.clone(), BranchId::Nu8)
            .unwrap();
            assert_eq!(
                data.clone().freeze().unwrap_err().kind(),
                corez::io::ErrorKind::InvalidInput
            );
            assert_eq!(
                data.check_v7_consensus_rules(),
                Err(V7ConsensusError::UnsupportedBundles)
            );
            let mut provider = SuppliedBundleDigests::new();
            provider.insert_effects(key, test_digest(1)).unwrap();
            let mut encoded = Vec::new();
            bytes.write(&mut encoded).unwrap();
            let tx = AllNativeTransaction::read_with_bundle_digests(
                &encoded[..],
                BranchId::Nu8,
                &provider,
            )
            .unwrap();
            let writers: [TransactionWriter; 5] = [
                |tx, output| tx.write(output),
                |tx, output| tx.write_v4(output),
                |tx, output| tx.write_v5(output),
                |tx, output| tx.write_v6(output),
                |tx, output| tx.write_v7(output),
            ];
            for write in writers {
                let mut output = Vec::new();
                assert_eq!(
                    write(&tx, &mut output).unwrap_err().kind(),
                    corez::io::ErrorKind::InvalidInput
                );
                assert!(output.is_empty());
            }
        }
    }

    #[test]
    fn unknown_bundle_requires_supplied_effect_digest() {
        let opaque = OpaqueEffectBundleBytes::from_parts(
            BundleId::new(
                BundleType::new(99).expect("bundle type is in range"),
                BundleVariant::new(0).expect("bundle variant is in range"),
            ),
            vec![1, 2, 3],
        )
        .unwrap();
        let tx = unknown_body(V7EffectBundleBytes::Opaque(opaque));
        let key = BundleId::new(
            BundleType::new(99).expect("bundle type is in range"),
            BundleVariant::new(0).expect("bundle variant is in range"),
        );

        let empty = SuppliedBundleDigests::new();
        assert_eq!(
            tx.v7_txid(&empty),
            Err(V7DigestError::MissingEffectsDigest { key })
        );

        // A digest supplied under the wrong key does not resolve the needed
        // key.
        let mut wrong = SuppliedBundleDigests::new();
        wrong
            .insert_effects(
                BundleId::new(
                    BundleType::new(98).expect("bundle type is in range"),
                    BundleVariant::new(0).expect("bundle variant is in range"),
                ),
                test_digest(1),
            )
            .unwrap();
        assert_eq!(
            tx.v7_txid(&wrong),
            Err(V7DigestError::MissingEffectsDigest { key })
        );

        let mut supplied = SuppliedBundleDigests::new();
        supplied.insert_effects(key, test_digest(2)).unwrap();
        assert!(tx.v7_txid(&supplied).is_ok());
    }

    #[test]
    fn known_type_unknown_variant_requires_supplied_digest() {
        let key = BundleId::new(
            BundleType::new(2).expect("bundle type is in range"),
            BundleVariant::new(1).expect("bundle variant is in range"),
        );
        let effects = OpaqueEffectBundleBytes::from_parts(key, vec![1, 2, 3]).unwrap();
        let auth = OpaqueAuthBundleBytes::from_parts(key, vec![4, 5]).unwrap();
        let tx = unknown_body_with_auth(
            V7EffectBundleBytes::Opaque(effects),
            Some(V7AuthBundleBytes::Opaque(auth)),
        );

        let empty = SuppliedBundleDigests::new();
        assert_eq!(
            tx.v7_txid(&empty),
            Err(V7DigestError::MissingEffectsDigest { key })
        );
        assert_eq!(
            tx.v7_auth_commitment(&empty),
            Err(V7DigestError::MissingAuthDigest { key })
        );

        let mut supplied = SuppliedBundleDigests::new();
        supplied.insert_effects(key, test_digest(3)).unwrap();
        assert_eq!(
            tx.v7_auth_commitment(&supplied),
            Err(V7DigestError::MissingAuthDigest { key })
        );
        supplied.insert_auth(key, test_digest(4)).unwrap();
        assert!(tx.v7_txid(&supplied).is_ok());
        assert!(tx.v7_auth_commitment(&supplied).is_ok());
    }

    #[test]
    fn known_opaque_bundle_requires_supplied_digest() {
        let opaque = OpaqueEffectBundleBytes::from_parts(
            BundleId::new(
                BundleType::new(5).expect("bundle type is in range"),
                BundleVariant::new(0).expect("bundle variant is in range"),
            ),
            vec![0x00],
        )
        .unwrap();
        let tx = unknown_body(V7EffectBundleBytes::Opaque(opaque));
        let key = BundleId::new(
            BundleType::new(5).expect("bundle type is in range"),
            BundleVariant::new(0).expect("bundle variant is in range"),
        );

        let empty = SuppliedBundleDigests::new();
        assert_eq!(
            tx.v7_txid(&empty),
            Err(V7DigestError::MissingEffectsDigest { key })
        );

        let mut supplied = SuppliedBundleDigests::new();
        supplied.insert_effects(key, test_digest(5)).unwrap();
        assert!(tx.v7_txid(&supplied).is_ok());
    }

    #[test]
    fn supplied_unknown_digest_gives_canonical_txid() {
        let effect_digest = test_digest(2);
        let auth_digest = test_digest(3);
        let key = BundleId::new(
            BundleType::new(99).expect("bundle type is in range"),
            BundleVariant::new(0).expect("bundle variant is in range"),
        );

        let effects = OpaqueEffectBundleBytes::from_parts(key, vec![1, 2, 3]).unwrap();
        let auth = OpaqueAuthBundleBytes::from_parts(key, vec![4, 5]).unwrap();
        let tx = unknown_body_with_auth(
            V7EffectBundleBytes::Opaque(effects),
            Some(V7AuthBundleBytes::Opaque(auth)),
        );

        let mut supplied = SuppliedBundleDigests::new();
        supplied.insert_effects(key, effect_digest).unwrap();
        supplied.insert_auth(key, auth_digest).unwrap();

        let txid = tx.v7_txid(&supplied).unwrap();
        let digests = tx.v7_txid_digests(&supplied).unwrap();
        assert_eq!(
            txid,
            super::super::txid::to_txid(TxVersion::V7, BranchId::Nu8, &digests).unwrap()
        );

        // The supplied digests are what the transaction commits to: changing
        // the effecting digest changes the txid, and changing the authorizing
        // digest changes the auth commitment.
        let auth_commitment = tx.v7_auth_commitment(&supplied).unwrap();
        let mut other_effects = SuppliedBundleDigests::new();
        other_effects.insert_effects(key, test_digest(5)).unwrap();
        other_effects.insert_auth(key, auth_digest).unwrap();
        assert_ne!(txid, tx.v7_txid(&other_effects).unwrap());

        let mut other_auth = SuppliedBundleDigests::new();
        other_auth.insert_effects(key, effect_digest).unwrap();
        other_auth.insert_auth(key, test_digest(4)).unwrap();
        assert_ne!(auth_commitment, tx.v7_auth_commitment(&other_auth).unwrap());
    }

    #[test]
    fn supplied_digests_reject_duplicates_and_conflicts() {
        let key = BundleId::new(
            BundleType::new(99).expect("bundle type is in range"),
            BundleVariant::new(0).expect("bundle variant is in range"),
        );
        let mut supplied = SuppliedBundleDigests::new();
        supplied.insert_effects(key, test_digest(1)).unwrap();
        assert_eq!(
            supplied.insert_effects(key, test_digest(1)),
            Err(V7DigestError::DuplicateEffectsDigest { key })
        );
        assert_eq!(
            supplied.insert_effects(key, test_digest(2)),
            Err(V7DigestError::ConflictingEffectsDigest { key })
        );

        supplied.insert_auth(key, test_digest(3)).unwrap();
        assert_eq!(
            supplied.insert_auth(key, test_digest(3)),
            Err(V7DigestError::DuplicateAuthDigest { key })
        );
        assert_eq!(
            supplied.insert_auth(key, test_digest(4)),
            Err(V7DigestError::ConflictingAuthDigest { key })
        );
    }

    #[test]
    fn supplied_digests_reject_second_variant_for_bundle_type() {
        let bundle_type = BundleType::new(99).expect("bundle type is in range");
        let effect_key = BundleId::new(bundle_type, BundleVariant::DEFAULT);
        let auth_key = effect_key;
        let other = BundleId::new(
            bundle_type,
            BundleVariant::new(1).expect("bundle variant is in range"),
        );

        let mut supplied = SuppliedBundleDigests::new();
        supplied.insert_effects(effect_key, test_digest(1)).unwrap();
        assert_eq!(
            supplied.insert_effects(other, test_digest(2)),
            Err(V7DigestError::ConflictingEffectsBundleVariant {
                existing: effect_key,
                supplied: other,
            })
        );
        assert_eq!(supplied.get_effects(other), None);
        assert_eq!(
            supplied.effects_digest(bundle_type),
            Some((effect_key.bundle_variant(), test_digest(1))),
        );
        let other_effects = V7EffectBundleBytes::Opaque(
            OpaqueEffectBundleBytes::from_parts(other, vec![0xAA]).unwrap(),
        );
        assert_eq!(
            other_effects.effects_digest(&supplied),
            Err(V7DigestError::MissingEffectsDigest { key: other }),
        );
        assert_eq!(supplied.get_effects(effect_key), Some(&test_digest(1)));
        assert_eq!(
            supplied.validate_for([&other], []),
            Err(V7DigestError::UnexpectedEffectsDigest { key: effect_key })
        );

        supplied.insert_auth(auth_key, test_digest(3)).unwrap();
        assert_eq!(
            supplied.insert_auth(other, test_digest(4)),
            Err(V7DigestError::ConflictingAuthBundleVariant {
                existing: auth_key,
                supplied: other,
            })
        );
        assert_eq!(supplied.get_auth(other), None);
        assert_eq!(
            supplied.auth_digest(bundle_type),
            Some((auth_key.bundle_variant(), test_digest(3))),
        );
        let other_auth = V7AuthBundleBytes::Opaque(
            OpaqueAuthBundleBytes::from_parts(other, vec![0xBB]).unwrap(),
        );
        assert_eq!(
            other_auth.auth_digest(&supplied),
            Err(V7DigestError::MissingAuthDigest { key: other }),
        );
        assert_eq!(supplied.get_auth(auth_key), Some(&test_digest(3)));
    }

    #[test]
    fn supplied_digests_reject_unexpected_keys() {
        let key = BundleId::new(
            BundleType::new(99).expect("bundle type is in range"),
            BundleVariant::new(0).expect("bundle variant is in range"),
        );
        let mut supplied = SuppliedBundleDigests::new();
        supplied.insert_effects(key, test_digest(1)).unwrap();
        supplied.insert_auth(key, test_digest(2)).unwrap();

        assert_eq!(
            supplied.validate_for(
                [&BundleId::new(
                    BundleType::new(98).expect("bundle type is in range"),
                    BundleVariant::new(0).expect("bundle variant is in range")
                )],
                []
            ),
            Err(V7DigestError::UnexpectedEffectsDigest { key })
        );

        let mut supplied = SuppliedBundleDigests::new();
        supplied.insert_auth(key, test_digest(2)).unwrap();
        assert_eq!(
            supplied.validate_for(
                [&BundleId::new(
                    BundleType::new(98).expect("bundle type is in range"),
                    BundleVariant::new(0).expect("bundle variant is in range")
                )],
                []
            ),
            Err(V7DigestError::UnexpectedAuthDigest { key })
        );
    }
}

/// Byte-to-typed conversion tests for the pre-v7 bundle formats.
#[cfg(test)]
mod conversions {
    use super::*;
    use crate::transaction::{
        bytes::{
            OrchardBundleBytes, SaplingBundleBytes, SaplingSpendV4Bytes, V4SaplingBundleBytes,
        },
        components::{orchard as orchard_serialization, sapling as sapling_serialization},
    };

    #[test]
    fn v4_sapling_requires_a_binding_signature() {
        let bundle = V4SaplingBundleBytes::from_parts(
            0,
            vec![SaplingSpendV4Bytes::from_parts(
                [0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32], [0u8; 192], [0u8; 64],
            )],
            vec![],
        );

        let err = bundle.to_authorized(None).unwrap_err();
        assert_eq!(err.kind(), corez::io::ErrorKind::InvalidData);
        assert!(alloc::format!("{err:?}").contains("binding signature"));
    }

    #[test]
    fn v5_sapling_and_orchard_convert_to_typed() {
        let mut runner = proptest::test_runner::TestRunner::default();

        let sapling = test_sapling_bundle(&mut runner);
        let mut buf = Vec::new();
        sapling_serialization::write_v5_bundle(&mut buf, Some(&sapling)).unwrap();
        let bytes = SaplingBundleBytes::read(&buf[..]).unwrap().unwrap();
        let converted = bytes.to_authorized().unwrap();
        let mut reserialized = Vec::new();
        sapling_serialization::write_v5_bundle(&mut reserialized, Some(&converted)).unwrap();
        assert_eq!(reserialized, buf);

        let orchard = test_orchard_bundle(&mut runner);
        let mut buf = Vec::new();
        orchard_serialization::write_v5_bundle(Some(&orchard), &mut buf).unwrap();
        let bytes = OrchardBundleBytes::read(&buf[..]).unwrap().unwrap();
        let version = orchard_serialization::bundle_version_for_branch(
            BranchId::Nu6_3,
            orchard::ValuePool::Orchard,
        );
        let converted = bytes.to_authorized(version).unwrap();
        let mut reserialized = Vec::new();
        orchard_serialization::write_v5_bundle(Some(&converted), &mut reserialized).unwrap();
        assert_eq!(reserialized, buf);
    }

    #[test]
    fn v5_orchard_bundle_rejects_unsupported_branch() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let orchard = test_orchard_bundle(&mut runner);
        let mut buf = Vec::new();
        orchard_serialization::write_v5_bundle(Some(&orchard), &mut buf).unwrap();
        let bytes = OrchardBundleBytes::read(&buf[..]).unwrap().unwrap();

        let err = bytes.to_authorized(None).unwrap_err();
        assert_eq!(err.kind(), corez::io::ErrorKind::InvalidData);
        assert!(alloc::format!("{err:?}").contains("may not be present"));
    }
}

/// Version-consistency checks shared by `freeze` and serialization: fields that
/// only some formats carry must not survive into a format that cannot represent
/// them.
#[cfg(test)]
mod version_consistency {
    use super::*;
    use crate::transaction::zip248;
    use corez::io;

    /// Wraps data in a `AllNativeTransaction` without freezing, so the version check in
    /// the `write_v*` path can be exercised directly.
    fn unfrozen(
        data: TransactionData<crate::transaction::parts::NativeBundles<Authorized>>,
    ) -> AllNativeTransaction {
        AllNativeTransaction {
            txid: super::super::TxId::from_bytes([0; 32]),
            data,
        }
    }

    fn data(
        version: TxVersion,
        vp: zip248::ValuePoolDeltas,
        sapling: Option<sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>,
        orchard: Option<orchard::Bundle<orchard::bundle::Authorized, ZatBalance>>,
        ironwood: Option<orchard::Bundle<orchard::bundle::Authorized, ZatBalance>>,
        coinbase: Option<zip248::CoinbaseBundle>,
    ) -> TransactionData<crate::transaction::parts::NativeBundles<Authorized>> {
        TransactionData::<crate::transaction::parts::NativeBundles<crate::transaction::Authorized>>::from_parts_with_value_pool_deltas(
            version,
            BranchId::Nu5,
            0,
            BlockHeight::from_u32(1),
            vp,
            None,
            None,
            sapling,
            orchard,
            ironwood,
            coinbase,
            Default::default(),
        )
        .unwrap()
    }

    fn fee_only() -> zip248::ValuePoolDeltas {
        let mut vp = zip248::ValuePoolDeltasBuilder::new();
        vp.set_fee(Zatoshis::from_u64(1000).unwrap()).unwrap();
        vp.build()
    }

    fn coinbase() -> zip248::CoinbaseBundle {
        zip248::CoinbaseBundle::from_parts(
            BlockHeight::from(1u32),
            Zatoshis::from_u64(10).unwrap(),
            vec![],
            vec![],
            None,
        )
        .unwrap()
    }

    fn assert_invalid(result: io::Result<()>) {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn v7_freeze_rejects_unbalanced_deltas_but_read_preserves_them() {
        for is_coinbase in [false, true] {
            for delta in [-100_000, 100_000] {
                let mut vp = zip248::ValuePoolDeltasBuilder::new();
                vp.set(
                    zip248::BundleId::new(
                        zip248::BundleType::TRANSPARENT,
                        zip248::BundleVariant::DEFAULT,
                    ),
                    ZatBalance::const_from_i64(delta),
                )
                .unwrap();
                if is_coinbase {
                    vp.set(
                        zip248::BundleId::new(
                            zip248::BundleType::COINBASE,
                            zip248::BundleVariant::DEFAULT,
                        ),
                        ZatBalance::const_from_i64(10),
                    )
                    .unwrap();
                }
                let mut data = data(
                    TxVersion::V7,
                    vp.build(),
                    None,
                    None,
                    None,
                    is_coinbase.then(coinbase),
                );
                data.consensus_branch_id = BranchId::Nu8;
                data.transparent_bundle = Some(transparent::Bundle::from_legacy_parts(
                    vec![],
                    vec![transparent::TxOut::new(Zatoshis::ZERO, Script::default())],
                    transparent::Authorized,
                ));
                assert_invalid(data.clone().freeze().map(|_| ()));

                // Parsing remains an inspection path for invalid accounting.
                let mut encoded = vec![];
                unfrozen(data).write(&mut encoded).unwrap();
                let parsed = AllNativeTransaction::read(encoded.as_slice(), BranchId::Nu8).unwrap();
                let sum = i128::from(delta) + if is_coinbase { 10 } else { 0 };
                assert!(matches!(
                    parsed.check_v7_consensus_rules(),
                    Err(crate::transaction::V7ConsensusError::ValueImbalance { sum: actual })
                        if actual == sum
                ));
            }
        }
    }

    #[test]
    fn v7_freeze_sums_all_deltas_with_wide_intermediate_totals() {
        let max = ZatBalance::const_from_i64(zcash_protocol::value::MAX_BALANCE);
        let entries = [
            (zip248::BundleType::TRANSPARENT, max),
            (zip248::BundleType::FEE, max),
            (zip248::BundleType::ZIP233_NSM, -max),
            (zip248::BundleType::new(1000).unwrap(), -max),
        ];
        let vp = zip248::ValuePoolDeltas::from_entries(entries.map(|(ty, value)| {
            (
                zip248::BundleId::new(ty, zip248::BundleVariant::DEFAULT),
                value,
            )
        }))
        .unwrap();
        let balanced = data(TxVersion::V7, vp, None, None, None, None);
        // Freeze checks balance, not registry membership or fee-delta sign.
        assert!(balanced.freeze().is_ok());
        let vp = zip248::ValuePoolDeltas::from_entries(entries[..3].iter().map(|&(ty, value)| {
            (
                zip248::BundleId::new(ty, zip248::BundleVariant::DEFAULT),
                value,
            )
        }))
        .unwrap();
        assert_invalid(
            data(TxVersion::V7, vp, None, None, None, None)
                .freeze()
                .map(|_| ()),
        );
    }

    #[test]
    fn v7_zero_branch_id_fails_freeze_and_write() {
        let data = TransactionData {
            consensus_branch_id: BranchId::Sprout,
            ..data(
                TxVersion::V7,
                zip248::ValuePoolDeltas::empty(),
                None,
                None,
                None,
                None,
            )
        };
        assert_invalid(data.clone().freeze().map(|_| ()));
        assert_invalid(unfrozen(data).write_v7(Vec::new()).map(|_| ()));
    }

    #[test]
    fn v5_data_with_fee_only_delta_fails_freeze() {
        let data = data(TxVersion::V5, fee_only(), None, None, None, None);
        assert_invalid(data.freeze().map(|_| ()));
    }

    #[test]
    fn v5_data_with_coinbase_fails_freeze() {
        let data = data(
            TxVersion::V5,
            zip248::ValuePoolDeltas::empty(),
            None,
            None,
            None,
            Some(coinbase()),
        );
        assert_invalid(data.freeze().map(|_| ()));
    }

    #[test]
    fn v5_data_with_fee_only_delta_fails_write_v5() {
        let tx = unfrozen(data(TxVersion::V5, fee_only(), None, None, None, None));
        assert_invalid(tx.write_v5(Vec::new()).map(|_| ()));
    }

    #[test]
    fn v5_data_with_coinbase_fails_write_v5() {
        let tx = unfrozen(data(
            TxVersion::V5,
            zip248::ValuePoolDeltas::empty(),
            None,
            None,
            None,
            Some(coinbase()),
        ));
        assert_invalid(tx.write_v5(Vec::new()).map(|_| ()));
    }

    /// The check uses the target body version, not the stored header: v7 data
    /// carrying a coinbase bundle cannot be written as a v5 body.
    #[test]
    fn v7_data_with_coinbase_fails_write_v5() {
        let tx = unfrozen(data(
            TxVersion::V7,
            zip248::ValuePoolDeltas::empty(),
            None,
            None,
            None,
            Some(coinbase()),
        ));
        assert_invalid(tx.write_v5(Vec::new()).map(|_| ()));
    }

    fn with_entry(
        vp: zip248::ValuePoolDeltas,
        bundle_type: zip248::BundleType,
        value: ZatBalance,
    ) -> zip248::ValuePoolDeltas {
        let mut builder = zip248::ValuePoolDeltasBuilder::from(&vp);
        builder
            .insert(bundle_type, zip248::BundleVariant::DEFAULT, value)
            .unwrap();
        builder.build()
    }

    #[test]
    fn mismatched_shielded_delta_is_rejected() {
        let mut runner = proptest::test_runner::TestRunner::default();

        let sapling = test_sapling_bundle(&mut runner);
        let sapling_value = *sapling.value_balance();
        let vp = with_entry(
            zip248::ValuePoolDeltas::empty(),
            zip248::BundleType::SAPLING,
            ZatBalance::from_i64(i64::from(sapling_value) + 1).unwrap(),
        );
        assert_invalid(
            data(TxVersion::V5, vp, Some(sapling), None, None, None)
                .freeze()
                .map(|_| ()),
        );

        let orchard = test_orchard_bundle(&mut runner);
        let orchard_value = *orchard.value_balance();
        let vp = with_entry(
            zip248::ValuePoolDeltas::empty(),
            zip248::BundleType::ORCHARD,
            ZatBalance::from_i64(i64::from(orchard_value) - 1).unwrap(),
        );
        assert_invalid(
            data(TxVersion::V6, vp, None, Some(orchard), None, None)
                .freeze()
                .map(|_| ()),
        );
    }

    #[test]
    fn unsupported_bundle_slots_are_rejected_without_deltas() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let sapling = test_sapling_bundle(&mut runner);
        let orchard = test_orchard_bundle(&mut runner);
        let ironwood = test_ironwood_bundle(&mut runner);
        for version in [TxVersion::V3, TxVersion::V4, TxVersion::V5] {
            let invalid = data(
                version,
                zip248::ValuePoolDeltas::empty(),
                None,
                None,
                Some(ironwood.clone()),
                None,
            );
            assert_invalid(invalid.clone().freeze().map(|_| ()));
            assert_invalid(unfrozen(invalid).write(Vec::new()));
        }
        for version in [TxVersion::V3, TxVersion::V4] {
            let invalid = data(
                version,
                zip248::ValuePoolDeltas::empty(),
                None,
                Some(orchard.clone()),
                None,
                None,
            );
            assert_invalid(invalid.clone().freeze().map(|_| ()));
            assert_invalid(unfrozen(invalid).write(Vec::new()));
        }
        let invalid = data(
            TxVersion::V3,
            zip248::ValuePoolDeltas::empty(),
            Some(sapling),
            None,
            None,
            None,
        );
        assert_invalid(invalid.clone().freeze().map(|_| ()));
        assert_invalid(unfrozen(invalid).write(Vec::new()));
    }

    #[test]
    fn v7_shielded_balances_match_deltas_on_every_typed_path() {
        /// Nonzero typed balance to distinguish an absent (zero) delta from a matching one.
        const BUNDLE_BALANCE: i64 = 2;
        /// A distinct nonzero delta to exercise mismatch independently of omission.
        const MISMATCHED_DELTA: i64 = 1;
        let balance = ZatBalance::from_i64(BUNDLE_BALANCE).unwrap();
        let mut runner = proptest::test_runner::TestRunner::default();
        let sapling = sapling_bundle_with_value_balance(&test_sapling_bundle(&mut runner), balance);
        let orchard = orchard_with_balance(test_orchard_bundle(&mut runner), balance);
        let ironwood = orchard_with_balance(test_ironwood_bundle(&mut runner), balance);

        for bundle_type in [
            zip248::BundleType::SAPLING,
            zip248::BundleType::ORCHARD,
            zip248::BundleType::IRONWOOD,
        ] {
            for delta in [0, MISMATCHED_DELTA, BUNDLE_BALANCE] {
                let mut vp = zip248::ValuePoolDeltasBuilder::new();
                vp.set(
                    zip248::BundleId::new(bundle_type, zip248::BundleVariant::DEFAULT),
                    ZatBalance::from_i64(delta).unwrap(),
                )
                .unwrap();
                vp.set_fee(Zatoshis::from_u64(delta as u64).unwrap())
                    .unwrap();
                let data = v7_data_with_deltas(
                    vp.build(),
                    None,
                    (bundle_type == zip248::BundleType::SAPLING).then(|| sapling.clone()),
                    (bundle_type == zip248::BundleType::ORCHARD).then(|| orchard.clone()),
                    (bundle_type == zip248::BundleType::IRONWOOD).then(|| ironwood.clone()),
                );
                if delta != BUNDLE_BALANCE {
                    assert_eq!(
                        data.check_v7_consensus_rules(),
                        Err(
                            crate::transaction::V7ConsensusError::ShieldedValueBalanceMismatch {
                                bundle_type,
                                balance,
                                delta: ZatBalance::from_i64(delta).unwrap(),
                            }
                        ),
                    );
                    assert_invalid(data.clone().freeze().map(|_| ()));
                    assert_invalid(unfrozen(data).write_v7(Vec::new()));
                } else {
                    let tx = data.freeze().unwrap();
                    let mut wire = Vec::new();
                    tx.write(&mut wire).unwrap();
                    let parsed = AllNativeTransaction::read(&wire[..], BranchId::Nu8).unwrap();
                    assert_eq!(parsed.txid(), tx.txid());
                    assert_eq!(parsed.sapling_value_balance(), tx.sapling_value_balance());
                    assert_eq!(
                        parsed.orchard_bundle().map(|b| b.value_balance()),
                        tx.orchard_bundle().map(|b| b.value_balance()),
                    );
                    assert_eq!(
                        parsed.ironwood_bundle().map(|b| b.value_balance()),
                        tx.ironwood_bundle().map(|b| b.value_balance()),
                    );
                }
            }
        }
    }

    #[test]
    fn v7_empty_transparent_is_rejected_with_valid_shielded_sibling() {
        /// Both spend and output flags are enabled for the sibling bundle.
        const SPENDS_AND_OUTPUTS: u8 = 0b11;
        let mut runner = proptest::test_runner::TestRunner::default();
        let orchard = orchard_with_balance(
            bundle_with_flags(&test_orchard_bundle(&mut runner), SPENDS_AND_OUTPUTS),
            ZatBalance::zero(),
        );
        let mut data = v7_data_with_deltas(
            zip248::ValuePoolDeltas::empty(),
            None,
            None,
            Some(orchard),
            None,
        );
        assert_eq!(data.check_v7_consensus_rules(), Ok(()));
        data.transparent_bundle = Some(transparent::Bundle::from_legacy_parts(
            vec![],
            vec![],
            transparent::Authorized,
        ));
        assert_eq!(
            data.check_v7_consensus_rules(),
            Err(crate::transaction::V7ConsensusError::EmptyEffectBundle {
                bundle_type: zip248::BundleType::TRANSPARENT,
            }),
        );
        assert_invalid(data.clone().freeze().map(|_| ()));
        assert_invalid(unfrozen(data).write_v7(Vec::new()));
    }

    #[test]
    fn bundle_derived_deltas_are_accepted_where_supported() {
        let mut runner = proptest::test_runner::TestRunner::default();

        let sapling = test_sapling_bundle(&mut runner);
        let vp = with_entry(
            zip248::ValuePoolDeltas::empty(),
            zip248::BundleType::SAPLING,
            *sapling.value_balance(),
        );
        let tx = data(TxVersion::V5, vp, Some(sapling), None, None, None)
            .freeze()
            .unwrap();
        assert!(tx.write_v5(Vec::new()).is_ok());

        let orchard = test_orchard_bundle(&mut runner);
        let vp = with_entry(
            zip248::ValuePoolDeltas::empty(),
            zip248::BundleType::ORCHARD,
            *orchard.value_balance(),
        );
        let tx = data(TxVersion::V6, vp, None, Some(orchard), None, None)
            .freeze()
            .unwrap();
        assert!(tx.write_v6(Vec::new()).is_ok());

        let ironwood = test_ironwood_bundle(&mut runner);
        let vp = with_entry(
            zip248::ValuePoolDeltas::empty(),
            zip248::BundleType::IRONWOOD,
            *ironwood.value_balance(),
        );
        let tx = data(TxVersion::V6, vp, None, None, Some(ironwood), None)
            .freeze()
            .unwrap();
        assert!(tx.write_v6(Vec::new()).is_ok());
    }
}

/// v7 supports exactly one bundle version per Orchard-protocol slot. An earlier
/// version would be written with the wrong cross-address (bit 2) semantics.
#[cfg(test)]
mod v7_bundle_versions {
    use super::*;
    use crate::transaction::components::orchard::{
        testing::rebuild_with_version, write_v7_auth, write_v7_effects,
    };
    use crate::transaction::zip248;
    use alloc::vec::Vec;
    use corez::io;
    use orchard::bundle::{BundleVersion, Flags};

    type OrchardBundle = orchard::Bundle<orchard::bundle::Authorized, ZatBalance>;

    fn bundle(version: orchard::bundle::BundleVersion) -> OrchardBundle {
        let mut runner = proptest::test_runner::TestRunner::default();
        rebuild_with_version(test_orchard_bundle(&mut runner), version)
    }

    fn data(
        orchard: Option<OrchardBundle>,
        ironwood: Option<OrchardBundle>,
    ) -> AllNativeTransaction {
        let mut deltas = zip248::ValuePoolDeltasBuilder::new();
        if let Some(bundle) = &orchard {
            deltas
                .set(
                    zip248::BundleId::new(
                        zip248::BundleType::ORCHARD,
                        zip248::BundleVariant::DEFAULT,
                    ),
                    *bundle.value_balance(),
                )
                .unwrap();
        }
        if let Some(bundle) = &ironwood {
            deltas
                .set(
                    zip248::BundleId::new(
                        zip248::BundleType::IRONWOOD,
                        zip248::BundleVariant::DEFAULT,
                    ),
                    *bundle.value_balance(),
                )
                .unwrap();
        }
        AllNativeTransaction {
            txid: super::super::TxId::from_bytes([0; 32]),
            data: TransactionData::<
                crate::transaction::parts::NativeBundles<crate::transaction::Authorized>,
            >::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                deltas.build(),
                None,
                None,
                None,
                orchard,
                ironwood,
                None,
                Default::default(),
            )
            .unwrap(),
        }
    }

    fn assert_invalid(result: io::Result<()>) {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn v7_effect_and_auth_adapters_reject_pre_v3_bundles() {
        for version in [
            orchard::bundle::BundleVersion::orchard_insecure_v1(),
            orchard::bundle::BundleVersion::orchard_v2(),
        ] {
            let bundle = bundle(version);
            assert_invalid(write_v7_effects(Vec::new(), &bundle));
            assert_invalid(write_v7_auth(Vec::new(), &bundle));
        }
    }

    #[test]
    fn v7_serialization_rejects_pool_swapped_bundles() {
        assert_invalid(
            data(
                Some(bundle(orchard::bundle::BundleVersion::ironwood_v3())),
                None,
            )
            .write_v7(Vec::new()),
        );
        assert_invalid(
            data(
                None,
                Some(bundle(orchard::bundle::BundleVersion::orchard_v3())),
            )
            .write_v7(Vec::new()),
        );
    }

    #[test]
    fn v7_serialization_accepts_pool_specific_v3_bundles() {
        let tx = data(
            Some(bundle(orchard::bundle::BundleVersion::orchard_v3())),
            Some(bundle(orchard::bundle::BundleVersion::ironwood_v3())),
        );
        let mut wire = Vec::new();
        tx.write_v7(&mut wire)
            .expect("pool-specific v3 bundles are writable");

        let parsed = crate::transaction::bytes::TransactionBytes::read(&wire[..]).unwrap();
        let body = parsed.body().as_v7().unwrap();
        assert_eq!(
            body.orchard().unwrap().flags(),
            tx.data.orchard_bundle().unwrap().flag_byte(),
        );
        assert_eq!(
            body.ironwood().unwrap().flags(),
            tx.data.ironwood_bundle().unwrap().flag_byte(),
        );
    }

    #[test]
    fn v7_consensus_checks_pool_specific_bundle_versions() {
        /// Enable both sides so the bundle satisfies the input/output conditions.
        const FLAGS: u8 = 0b0000_0011;
        let generated =
            test_orchard_bundle(&mut proptest::test_runner::TestRunner::deterministic());
        for version in [
            BundleVersion::orchard_insecure_v1(),
            BundleVersion::orchard_v2(),
            BundleVersion::orchard_v3(),
            BundleVersion::ironwood_v3(),
        ] {
            let bundle = orchard::Bundle::try_from_parts(
                generated.actions().clone(),
                Flags::from_byte(FLAGS, version).unwrap(),
                ZatBalance::zero(),
                *generated.anchor(),
                generated.authorization().clone(),
                version,
            )
            .unwrap();
            for (bundle_type, tx, expected) in [
                (
                    zip248::BundleType::ORCHARD,
                    data(Some(bundle.clone()), None),
                    BundleVersion::orchard_v3(),
                ),
                (
                    zip248::BundleType::IRONWOOD,
                    data(None, Some(bundle.clone())),
                    BundleVersion::ironwood_v3(),
                ),
            ] {
                if version == expected {
                    tx.check_v7_consensus_rules().unwrap();
                    tx.into_data().freeze().unwrap();
                } else {
                    assert_eq!(
                        tx.check_v7_consensus_rules(),
                        Err(crate::transaction::V7ConsensusError::InvalidBundleVersion {
                            bundle_type,
                        })
                    );
                    assert_invalid(tx.write_v7(Vec::new()));
                    assert_eq!(
                        tx.into_data().freeze().unwrap_err().kind(),
                        io::ErrorKind::InvalidInput,
                    );
                }
            }
        }
    }
}
