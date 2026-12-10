use transparent::{address::Script, sighash::SighashType};
use zcash_protocol::{consensus::BranchId, value::Zatoshis};

use super::{PrecomputedSighashData, SignableInput};
use crate::transaction::{
    Transaction, TransactionData, TxDigests, TxVersion,
    parts::ByteBundles,
    representation_tests::data::{zip_0143, zip_0243},
    zip248::{BundleId, BundleType, BundleVariant, V7DigestError, ValuePoolDeltas},
};

fn check_vector(
    bytes: &[u8],
    branch: BranchId,
    transparent_input: Option<u32>,
    script_code: &Script,
    amount: i64,
    hash_type: u32,
    expected: [u8; 32],
) -> [bool; 3] {
    let tx = Transaction::<ByteBundles>::read(bytes, branch).unwrap();
    let populated = [
        tx.transparent_bundle().is_some(),
        tx.sprout_bundle().is_some(),
        tx.sapling_bundle().is_some(),
    ];
    let precomputed = PrecomputedSighashData::new_legacy(tx.into_data()).unwrap();
    assert!(matches!(precomputed.tx_digests(), TxDigests::Zip143(_)));
    let signable_input = match transparent_input {
        Some(index) => precomputed
            .transparent_input(
                SighashType::parse(hash_type as u8).unwrap(),
                index as usize,
                script_code,
                script_code,
                Zatoshis::from_nonnegative_i64(amount).unwrap(),
            )
            .unwrap(),
        None => SignableInput::Shielded,
    };
    assert_eq!(
        precomputed
            .signature_hash(&signable_input)
            .unwrap()
            .as_ref(),
        &expected
    );
    populated
}

#[test]
fn byte_zip143_vectors() {
    let mut populated = [false; 3];
    let mut transparent_signatures = 0;
    for tv in zip_0143::make_test_vectors() {
        let slots = check_vector(
            &tv.tx,
            tv.consensus_branch_id,
            tv.transparent_input,
            &tv.script_code,
            tv.amount,
            tv.hash_type,
            tv.sighash,
        );
        for (seen, slot) in populated.iter_mut().zip(slots) {
            *seen |= slot;
        }
        transparent_signatures += usize::from(tv.transparent_input.is_some());
    }
    assert_eq!(populated, [true, true, false]);
    assert!(transparent_signatures > 0);
}

#[test]
fn byte_zip243_vectors() {
    let mut populated = [false; 3];
    let mut transparent_signatures = 0;
    for tv in zip_0243::make_test_vectors() {
        let slots = check_vector(
            &tv.tx,
            tv.consensus_branch_id,
            tv.transparent_input,
            &tv.script_code,
            tv.amount,
            tv.hash_type,
            tv.sighash,
        );
        for (seen, slot) in populated.iter_mut().zip(slots) {
            *seen |= slot;
        }
        transparent_signatures += usize::from(tv.transparent_input.is_some());
    }
    assert_eq!(populated, [true, true, true]);
    assert!(transparent_signatures > 0);
}

#[test]
fn new_legacy_rejects_unsupported_versions() {
    for version in [
        TxVersion::Sprout(1),
        TxVersion::Sprout(2),
        TxVersion::V5,
        TxVersion::V6,
        TxVersion::V7,
    ] {
        let tx = TransactionData::<ByteBundles>::from_parts_with_value_pool_deltas(
            version,
            BranchId::Nu8,
            0,
            123.into(),
            ValuePoolDeltas::empty(),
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
            PrecomputedSighashData::new_legacy(tx).unwrap_err(),
            V7DigestError::EffectsVersionMismatch,
            "{version:?}"
        );
    }
}

#[test]
fn new_legacy_rejects_incompatible_effects() {
    let tx = TransactionData::<ByteBundles>::from_parts_with_value_pool_deltas(
        TxVersion::V4,
        BranchId::Sapling,
        0,
        0.into(),
        ValuePoolDeltas::from_entries([(
            BundleId::new(BundleType::FEE, BundleVariant::DEFAULT),
            Zatoshis::const_from_u64(1).into(),
        )])
        .unwrap(),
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
        PrecomputedSighashData::new_legacy(tx).unwrap_err(),
        V7DigestError::EffectsVersionMismatch
    );
}
