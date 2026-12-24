//! The transaction versions that the builders accept, and their height rules.

use core::convert::Infallible;

use incrementalmerkletree::Position;
use sapling::zip32::ExtendedSpendingKey;
use zcash_protocol::consensus::{BlockHeight, MAX_TX_EXPIRY_HEIGHT, NetworkUpgrade, Parameters};

use super::{NOTE_VALUE, deferred, network};
use crate::transaction::{
    TxVersion, V7ConsensusError,
    builder::{BundlePadding, DeferredPcztBuilder, Error, PcztParts},
};

#[test]
fn deferred_v7_selection_checks_target_height() {
    let (params, height) = network();
    let before_v6 = params.activation_height(NetworkUpgrade::Nu6_3).unwrap() - 1;
    assert!(matches!(
        DeferredPcztBuilder::new::<Infallible>(
            params,
            before_v6,
            BundlePadding::DEFAULT,
            BundlePadding::DEFAULT,
        ),
        Err(Error::AnchorDeferralUnsupported(TxVersion::V5))
    ));
    for target in [height - 1, height, height + 1] {
        let mut builder = DeferredPcztBuilder::new::<Infallible>(
            params,
            target,
            BundlePadding::DEFAULT,
            BundlePadding::DEFAULT,
        )
        .unwrap()
        .with_expiry_height(height + 1);
        assert_eq!(builder.tx_version, TxVersion::V6);
        let result = builder.propose_version::<Infallible>(TxVersion::V7);
        if target < height {
            assert!(matches!(
                result,
                Err(Error::TargetIncompatible(_, TxVersion::V7, None))
            ));
            assert_eq!(builder.tx_version, TxVersion::V6);
        } else {
            result.unwrap();
            assert_eq!(builder.tx_version, TxVersion::V7);
            builder
                .propose_version::<Infallible>(TxVersion::V6)
                .unwrap();
        }
        assert!(matches!(
            builder.propose_version::<Infallible>(TxVersion::V5),
            Err(Error::AnchorDeferralUnsupported(TxVersion::V5))
        ));
        assert_eq!(builder.tx_version, TxVersion::V6);
    }
}

#[cfg(zcash_unstable = "nutachyon")]
#[test]
fn deferred_v7_selection_accepts_nutachyon() {
    let (params, nu8) = network();
    let height = nu8 + 1;
    let params = params
        .activating_through(NetworkUpgrade::NuTachyon, height)
        .expect("NuTachyon activates after NU8");
    let mut builder = DeferredPcztBuilder::new::<Infallible>(
        params,
        height,
        BundlePadding::DEFAULT,
        BundlePadding::DEFAULT,
    )
    .unwrap();
    assert_eq!(builder.tx_version, TxVersion::V7);
    builder
        .propose_version::<Infallible>(TxVersion::V6)
        .unwrap();
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    assert_eq!(builder.tx_version, TxVersion::V7);
}

/// A Sapling spend without its witness needs V7, whichever of the two is chosen first.
#[test]
fn deferred_sapling_spend_requires_v7() {
    let extsk = ExtendedSpendingKey::master(&[1; 32]).expect("the seed yields a valid key");
    let fvk = extsk.to_diversifiable_full_viewing_key().fvk().clone();
    let (_, recipient) = extsk.default_address();
    let value = sapling::value::NoteValue::from_raw(NOTE_VALUE.into_u64());
    let rseed = sapling::Rseed::AfterZip212([2; 32]);
    let note = sapling::Note::from_parts(recipient, value, rseed);
    let position = Position::from(0);
    let mut builder = deferred(TxVersion::V6);
    let result = builder.add_sapling_spend::<Infallible>(fvk.clone(), note.clone(), position);
    assert!(matches!(
        result,
        Err(Error::SaplingWitnessDeferralUnsupported(TxVersion::V6))
    ));

    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    builder
        .add_sapling_spend::<Infallible>(fvk, note, position)
        .unwrap();
    assert!(matches!(
        builder.propose_version::<Infallible>(TxVersion::V6),
        Err(Error::SaplingWitnessDeferralUnsupported(TxVersion::V6))
    ));
    assert_eq!(builder.tx_version, TxVersion::V7);
}

#[test]
fn deferred_v7_selection_checks_expiry_height() {
    for expiry in [BlockHeight::from_u32(0), MAX_TX_EXPIRY_HEIGHT] {
        let mut builder = deferred(TxVersion::V6).with_expiry_height(expiry);
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
    }
    let mut builder = deferred(TxVersion::V6).with_expiry_height(MAX_TX_EXPIRY_HEIGHT + 1);
    assert!(matches!(
        builder.propose_version::<Infallible>(TxVersion::V7),
        Err(Error::InvalidExpiryHeight { .. })
    ));
    assert_eq!(builder.tx_version, TxVersion::V6);
}

#[test]
fn v7_pczt_validation_checks_target_height_not_expiry() {
    let (params, height) = network();
    let mut parts = PcztParts::from_parts(
        params,
        TxVersion::V7,
        zcash_protocol::consensus::BranchId::Nu8,
        0,
        height + 1,
        None,
        None,
        None,
        None,
    );
    assert!(matches!(
        parts.check_v7_builder_rules_inner::<Infallible>(height - 1),
        Err(Error::V7Consensus(
            V7ConsensusError::NotActivatedAtHeight { .. }
        ))
    ));
    parts.expiry_height = MAX_TX_EXPIRY_HEIGHT + 1;
    assert!(matches!(
        parts.check_v7_builder_rules_inner::<Infallible>(height),
        Err(Error::V7Consensus(
            V7ConsensusError::InvalidExpiryHeight { .. }
        ))
    ));
}
