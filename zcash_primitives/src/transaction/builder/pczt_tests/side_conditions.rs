//! The input and output sides that a V7 transaction must have.

use core::convert::Infallible;

use orchard::{bundle::BundleVersion, keys::Scope, note::NoteVersion};
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use transparent::address::TransparentAddress;
use zcash_protocol::{memo::MemoBytes, value::Zatoshis};

use super::{NOTE_VALUE, deferred, fee_rule, ordinary};
use crate::transaction::{
    TxVersion, V7ConsensusError,
    builder::{Error, tests::orchard_note_with_version},
    fees::fixed,
};

#[cfg(feature = "transparent-inputs")]
use {super::with_input, transparent::bundle::OutPoint};

#[test]
fn v7_pczt_empty_parts_rejected_without_changing_legacy_formats() {
    for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let result = ordinary(version).build_for_pczt(UnwrapErr(SysRng), &fee_rule());
        if version == TxVersion::V7 {
            assert!(matches!(
                result,
                Err(Error::V7Consensus(
                    V7ConsensusError::MissingInputSideCondition
                ))
            ));
        } else {
            assert_eq!(result.unwrap().pczt_parts.version, version);
        }
    }
    for version in [TxVersion::V6, TxVersion::V7] {
        let result = deferred(version).build_for_pczt(UnwrapErr(SysRng), &fee_rule());
        if version == TxVersion::V7 {
            assert!(matches!(
                result,
                Err(Error::V7Consensus(
                    V7ConsensusError::MissingInputSideCondition
                ))
            ));
        } else {
            assert_eq!(result.unwrap().pczt_parts.version, version);
        }
    }
}

#[test]
fn v7_pczt_output_only_requires_input_side() {
    let mut builder = ordinary(TxVersion::V7);
    builder
        .add_transparent_output(&TransparentAddress::PublicKeyHash([0; 20]), Zatoshis::ZERO)
        .unwrap();
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        Err(Error::V7Consensus(
            V7ConsensusError::MissingInputSideCondition
        ))
    ));
}

#[cfg(feature = "transparent-inputs")]
#[test]
fn v7_pczt_fee_only_requires_output_side() {
    let builder = with_input(ordinary(TxVersion::V7), OutPoint::fake(), NOTE_VALUE);
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &fixed::FeeRule::non_standard(NOTE_VALUE),),
        Err(Error::V7Consensus(
            V7ConsensusError::MissingOutputSideCondition
        ))
    ));
}

#[test]
fn v7_pczt_deferred_checks_enabled_sides() {
    let (fvk, note, _) = orchard_note_with_version(NoteVersion::V3, NOTE_VALUE);
    let mut spend_only = deferred(TxVersion::V7);
    spend_only.ironwood_builder = orchard::builder::Builder::new_with_anchor_deferred(
        orchard::builder::BundleType::DEFAULT,
        BundleVersion::ironwood_v3(),
        orchard::bundle::Flags::OUTPUTS_DISABLED,
        orchard::bundle::TxVersion::V6,
    )
    .unwrap();
    spend_only
        .add_ironwood_spend::<Infallible>(fvk.clone(), note)
        .unwrap();
    assert!(matches!(
        spend_only.build_for_pczt(UnwrapErr(SysRng), &fixed::FeeRule::non_standard(NOTE_VALUE)),
        Err(Error::V7Consensus(
            V7ConsensusError::MissingOutputSideCondition
        ))
    ));

    let mut output_only = deferred(TxVersion::V7);
    output_only.ironwood_builder = orchard::builder::Builder::new_with_anchor_deferred(
        orchard::builder::BundleType::DEFAULT,
        BundleVersion::ironwood_v3(),
        orchard::bundle::Flags::SPENDS_DISABLED,
        orchard::bundle::TxVersion::V6,
    )
    .unwrap();
    output_only
        .add_ironwood_output::<Infallible>(
            None,
            fvk.address_at(0u32, Scope::External),
            Zatoshis::ZERO,
            MemoBytes::empty(),
        )
        .unwrap();
    assert!(matches!(
        output_only.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        Err(Error::V7Consensus(
            V7ConsensusError::MissingInputSideCondition
        ))
    ));
}
