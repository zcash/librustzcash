use alloc::vec;

use zcash_protocol::{consensus::BranchId, local_consensus::LocalNetwork, value::ZatBalance};

use super::{EXPIRY_HEIGHT, data::zip_0244};
use crate::transaction::{
    TransactionData, TxVersion, V7ConsensusError,
    bytes::{
        OrchardActionBytes, SaplingBundleBytes, SaplingSignatureBytes, SighashInfo,
        TransactionBytes, V7OrchardBundleBytes, V7SaplingAuthBytes, V7SaplingBundleBytes,
    },
    parts::{
        Absent, BundleContext, BundleSet, ByteSapling, DecodeBundle, SaplingWire,
        V7ByteIronwoodEffects, V7ByteOrchardEffects, V7ShieldedEffects,
    },
    zip248::{BundleId, BundleType, BundleVariant, V7DigestError, ValuePoolDeltas},
};

/// Spend and output flags make an Orchard-family bundle locally nonempty on both sides.
const SPENDS_AND_OUTPUTS: u8 = 0b0000_0011;
/// Bit 7 is reserved in both Orchard-family V7 encodings.
const RESERVED_FLAG: u8 = 0b1000_0000;

fn active_network() -> LocalNetwork {
    let active = Some(EXPIRY_HEIGHT);
    LocalNetwork {
        overwinter: active,
        sapling: active,
        blossom: active,
        heartwood: active,
        canopy: active,
        nu5: active,
        nu6: active,
        nu6_1: active,
        nu6_2: active,
        nu6_3: active,
        nu7: active,
        nu8: active,
        #[cfg(zcash_unstable = "nutachyon")]
        nu_tachyon: None,
    }
}

fn assert_encoding_cause(result: Result<(), V7ConsensusError>, expected: V7DigestError) {
    assert_eq!(result, Err(V7ConsensusError::Effects(expected)));
}

#[test]
fn generic_v7_rules_reject_reserved_byte_effect_flags_before_trusting_fact_views() {
    type Selection = BundleSet<Absent, Absent, Absent, V7ByteOrchardEffects, V7ByteIronwoodEffects>;

    let action = OrchardActionBytes::from_parts(
        [0; 32], [0; 32], [0; 32], [0; 32], [0; 32], [0; 580], [0; 80],
    );
    let mut checked = 0;
    for slot in [BundleType::ORCHARD, BundleType::IRONWOOD] {
        for flags in [SPENDS_AND_OUTPUTS, SPENDS_AND_OUTPUTS | RESERVED_FLAG] {
            let bundle = V7ShieldedEffects::new(
                V7OrchardBundleBytes::from_parts(vec![action.clone()], flags),
                ZatBalance::zero(),
            );
            let source = TransactionData::<Selection>::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                BranchId::Nu8,
                0,
                EXPIRY_HEIGHT,
                ValuePoolDeltas::empty(),
                None,
                None,
                None,
                (slot == BundleType::ORCHARD).then(|| bundle.clone()),
                (slot == BundleType::IRONWOOD).then_some(bundle),
                None,
                Default::default(),
            )
            .unwrap();
            if flags == SPENDS_AND_OUTPUTS {
                assert_eq!(source.check_v7_consensus_rules(), Ok(()));
                assert_eq!(
                    source.check_v7_contextual_rules(&active_network(), EXPIRY_HEIGHT),
                    Ok(())
                );
            } else {
                let expected = V7DigestError::InvalidEffectsEncoding {
                    key: BundleId::new(slot, BundleVariant::DEFAULT),
                };
                assert_encoding_cause(source.check_v7_consensus_rules(), expected);
                assert_encoding_cause(
                    source.check_v7_contextual_rules(&active_network(), EXPIRY_HEIGHT),
                    expected,
                );
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 4);
}

#[test]
fn generic_v7_rules_reject_a_legacy_byte_sapling_wire_with_valid_count_facts() {
    type Selection = BundleSet<Absent, Absent, ByteSapling, Absent, Absent>;

    let wire = zip_0244::make_test_vectors()
        .into_iter()
        .find_map(|vector| {
            let raw = TransactionBytes::read(vector.tx.as_slice()).unwrap();
            let sapling = raw.body().as_v5().unwrap().sapling()?;
            (!sapling.spends().is_empty() && !sapling.outputs().is_empty()).then(|| sapling.clone())
        })
        .expect("the ZIP 244 corpus contains both Sapling spends and outputs");
    let wire = SaplingBundleBytes::from_parts(
        wire.spends().to_vec(),
        wire.outputs().to_vec(),
        0,
        wire.anchor().copied(),
        wire.spend_proofs().to_vec(),
        wire.spend_auth_sigs().to_vec(),
        wire.output_proofs().to_vec(),
        wire.binding_sig().copied(),
    )
    .unwrap();
    let effects = V7SaplingBundleBytes::from_parts(wire.spends().to_vec(), wire.outputs().to_vec());
    let auth = V7SaplingAuthBytes::from_parts(
        wire.anchor().copied(),
        wire.spend_proofs().to_vec(),
        wire.spend_auth_sigs()
            .iter()
            .map(|sig| SaplingSignatureBytes::from_parts(SighashInfo::V0, *sig))
            .collect(),
        wire.output_proofs().to_vec(),
        wire.binding_sig()
            .map(|sig| SaplingSignatureBytes::from_parts(SighashInfo::V0, *sig)),
    );
    let slot = BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT);
    for legacy in [false, true] {
        let context = BundleContext::new(
            if legacy { TxVersion::V5 } else { TxVersion::V7 },
            BranchId::Nu8,
            slot,
            0,
        );
        let sapling = ByteSapling::decode_bundle(
            if legacy {
                SaplingWire::V5OrV6(wire.clone())
            } else {
                SaplingWire::V7(
                    V7ShieldedEffects::new(effects.clone(), ZatBalance::zero()),
                    auth.clone(),
                )
            },
            context,
        )
        .unwrap();
        let source = TransactionData::<Selection>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            EXPIRY_HEIGHT,
            ValuePoolDeltas::empty(),
            None,
            None,
            Some(sapling),
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        if legacy {
            assert_encoding_cause(
                source.check_v7_consensus_rules(),
                V7DigestError::EffectsVersionMismatch,
            );
            assert_encoding_cause(
                source.check_v7_contextual_rules(&active_network(), EXPIRY_HEIGHT),
                V7DigestError::EffectsVersionMismatch,
            );
        } else {
            assert_eq!(source.check_v7_consensus_rules(), Ok(()));
            assert_eq!(
                source.check_v7_contextual_rules(&active_network(), EXPIRY_HEIGHT),
                Ok(())
            );
        }
    }
}
