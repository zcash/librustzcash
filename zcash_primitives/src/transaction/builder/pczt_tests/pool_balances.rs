//! The value that may enter or leave each shielded pool.

use core::convert::Infallible;

use incrementalmerkletree::witness::IncrementalWitness;
use orchard::{
    bundle::BundleVersion,
    keys::{FullViewingKey, Scope, SpendingKey},
    note::NoteVersion,
};
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use sapling::zip32::ExtendedSpendingKey;
use zcash_protocol::{
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::{ZatBalance, Zatoshis},
};

use super::{NOTE_VALUE, deferred, fee_rule, network, ordinary};
use crate::transaction::{
    TxVersion, V7ConsensusError,
    builder::{
        BuildConfig, Builder, BundlePadding, DeferredPcztBuilder, Error, PcztParts,
        tests::orchard_note_with_version,
    },
};

#[cfg(feature = "transparent-inputs")]
use {super::with_input, transparent::bundle::OutPoint};

/// From NU8, the deferred builder refuses Sapling outputs worth more than the Sapling spends in
/// every transaction version it supports. Just before NU8 it reaches the balance check instead.
#[test]
fn deferred_sapling_pool_deposit_is_refused_from_nu8() {
    let (params, nu8) = network();
    let recipient = ExtendedSpendingKey::master(&[1; 32])
        .expect("the seed yields a valid key")
        .default_address()
        .1;
    let build = |target_height, version| {
        let orchard_padding = BundlePadding::DEFAULT;
        let ironwood_padding = BundlePadding::DEFAULT;
        let mut builder = DeferredPcztBuilder::new::<Infallible>(
            params,
            target_height,
            orchard_padding,
            ironwood_padding,
        )
        .unwrap();
        builder.propose_version::<Infallible>(version).unwrap();
        let ovk = None;
        let memo = MemoBytes::empty();
        builder
            .add_sapling_output::<Infallible>(ovk, recipient, NOTE_VALUE, memo)
            .unwrap();
        builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule())
    };
    for version in [TxVersion::V6, TxVersion::V7] {
        assert!(matches!(
            build(nu8, version),
            Err(Error::SaplingPoolDeposit { value_balance })
                if value_balance == -ZatBalance::from(NOTE_VALUE)
        ));
    }
    assert!(matches!(
        build(nu8 - 1, TxVersion::V6),
        Err(Error::InsufficientFunds(missing)) if missing == ZatBalance::from(NOTE_VALUE)
    ));
}

#[cfg(feature = "transparent-inputs")]
#[test]
fn v7_pczt_rejects_sapling_deposits() {
    let mut builder = with_input(ordinary(TxVersion::V7), OutPoint::fake(), NOTE_VALUE);
    let (_, sapling_recipient) = sapling::zip32::ExtendedSpendingKey::master(&[0; 32])
        .unwrap()
        .default_address();
    builder
        .add_sapling_output::<Infallible>(None, sapling_recipient, NOTE_VALUE, MemoBytes::empty())
        .unwrap();
    assert!(matches!(
        builder.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        Err(Error::SaplingPoolDeposit { value_balance }) if value_balance == -NOTE_VALUE
    ));
}

#[cfg(feature = "transparent-inputs")]
#[test]
fn v7_pczt_allows_ironwood_deposits_without_proofs() {
    let mut builder = with_input(ordinary(TxVersion::V7), OutPoint::fake(), NOTE_VALUE);
    let fvk = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
    builder
        .add_ironwood_output::<Infallible>(
            None,
            fvk.address_at(0u32, Scope::External),
            NOTE_VALUE,
            MemoBytes::empty(),
        )
        .unwrap();
    let ironwood = builder
        .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
        .unwrap()
        .pczt_parts
        .ironwood
        .unwrap();
    assert!(ironwood.zkproof().is_none());
}

#[test]
fn v7_pczt_allows_sapling_withdrawal_with_change_and_ironwood_deposit_without_proofs() {
    let (params, height) = network();
    let extsk = sapling::zip32::ExtendedSpendingKey::master(&[0; 32]).unwrap();
    let (_, recipient) = extsk.default_address();
    let note = recipient.create_note(
        sapling::value::NoteValue::from_raw(NOTE_VALUE.into_u64()),
        sapling::Rseed::AfterZip212([0; 32]),
    );
    let mut tree = sapling::CommitmentTree::empty();
    tree.append(sapling::Node::from_cmu(&note.cmu())).unwrap();
    let witness = IncrementalWitness::from_tree(tree).unwrap();
    let mut builder = Builder::new(
        params,
        height,
        BuildConfig::Standard {
            sapling_anchor: Some(witness.root().into()),
            orchard_anchor: None,
            ironwood_anchor: Some(orchard::Anchor::empty_tree()),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    builder
        .add_sapling_spend::<Infallible>(
            extsk.to_diversifiable_full_viewing_key().fvk().clone(),
            note,
            witness.path().unwrap(),
        )
        .unwrap();
    let half = Zatoshis::from_u64(NOTE_VALUE.into_u64() / 2).unwrap();
    builder
        .add_sapling_output::<Infallible>(None, recipient, half, MemoBytes::empty())
        .unwrap();
    let fvk = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
    builder
        .add_ironwood_output::<Infallible>(
            None,
            fvk.address_at(0u32, Scope::External),
            half,
            MemoBytes::empty(),
        )
        .unwrap();
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
        .unwrap()
        .pczt_parts;
    let sapling = parts.sapling.unwrap();
    assert_eq!(sapling.value_sum().to_raw(), i128::from(half.into_u64()));
    assert_eq!(sapling.spends().len(), 1);
    assert!(!sapling.outputs().is_empty());
    assert!(
        sapling
            .spends()
            .iter()
            .all(|spend| spend.zkproof().is_none())
    );
    assert!(
        sapling
            .outputs()
            .iter()
            .all(|output| output.zkproof().is_none())
    );
    let ironwood = parts.ironwood.unwrap();
    assert_eq!(
        i64::try_from(*ironwood.value_sum()).unwrap(),
        i64::from(-half)
    );
    assert!(ironwood.zkproof().is_none());
}

#[test]
fn v7_pczt_builders_reject_negative_orchard_balance() {
    let (fvk, note, path) = orchard_note_with_version(NoteVersion::V3, NOTE_VALUE);
    let recipient = fvk.address_at(0u32, Scope::External);
    let mut ordinary = ordinary(TxVersion::V7);
    ordinary.ironwood_builder = Some(
        orchard::builder::Builder::new(
            orchard::builder::BundleType::DEFAULT,
            BundleVersion::ironwood_v3(),
            BundleVersion::ironwood_v3().default_flags(),
            path.root(note.commitment().into()),
        )
        .unwrap(),
    );
    ordinary
        .add_ironwood_spend::<Infallible>(fvk.clone(), note, path)
        .unwrap();
    ordinary
        .add_orchard_change_output::<Infallible>(
            fvk.clone(),
            None,
            recipient,
            NOTE_VALUE,
            MemoBytes::empty(),
        )
        .unwrap();
    let mut deferred = deferred(TxVersion::V7);
    let (_, note, _) = orchard_note_with_version(NoteVersion::V3, NOTE_VALUE);
    deferred
        .add_ironwood_spend::<Infallible>(fvk.clone(), note)
        .unwrap();
    deferred
        .add_orchard_change_output::<Infallible>(
            fvk,
            None,
            recipient,
            NOTE_VALUE,
            MemoBytes::empty(),
        )
        .unwrap();
    for result in [
        ordinary.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
        deferred.build_for_pczt(UnwrapErr(SysRng), &fee_rule()),
    ] {
        assert!(matches!(
            result,
            Err(Error::V7Consensus(V7ConsensusError::OrchardPoolBalanceNegative { value }))
                if value == -NOTE_VALUE
        ));
    }
}

fn assert_unproven_migration(parts: PcztParts<LocalNetwork>, deferred: bool) {
    let (_, height) = network();
    parts
        .check_v7_builder_rules_inner::<Infallible>(height)
        .unwrap();
    let orchard = parts.orchard.unwrap();
    let ironwood = parts.ironwood.unwrap();
    assert!(orchard.zkproof().is_none());
    assert!(ironwood.zkproof().is_none());
    assert!(orchard.bsk().is_none());
    assert!(ironwood.bsk().is_none());
    assert_eq!(orchard.anchor().is_none(), deferred);
    assert_eq!(ironwood.anchor().is_none(), deferred);
    assert_eq!(
        ZatBalance::from_i64(i64::try_from(*orchard.value_sum()).unwrap()).unwrap(),
        NOTE_VALUE.into(),
    );
    assert_eq!(
        ZatBalance::from_i64(i64::try_from(*ironwood.value_sum()).unwrap()).unwrap(),
        -NOTE_VALUE,
    );
}

#[test]
fn v7_pczt_builders_allow_proof_free_orchard_migration() {
    let (fvk, note, path) = orchard_note_with_version(NoteVersion::V2, NOTE_VALUE);
    let recipient = fvk.address_at(0u32, Scope::External);
    let mut ordinary = ordinary(TxVersion::V7);
    ordinary.orchard_builder = Some(
        orchard::builder::Builder::new(
            orchard::builder::BundleType::DEFAULT,
            BundleVersion::orchard_v3(),
            BundleVersion::orchard_v3().default_flags(),
            path.root(note.commitment().into()),
        )
        .unwrap(),
    );
    ordinary
        .add_orchard_spend::<Infallible>(fvk.clone(), note, path)
        .unwrap();
    ordinary
        .add_ironwood_output::<Infallible>(None, recipient, NOTE_VALUE, MemoBytes::empty())
        .unwrap();
    let mut deferred = deferred(TxVersion::V7);
    let (_, note, _) = orchard_note_with_version(NoteVersion::V2, NOTE_VALUE);
    deferred.add_orchard_spend::<Infallible>(fvk, note).unwrap();
    deferred
        .add_ironwood_output::<Infallible>(None, recipient, NOTE_VALUE, MemoBytes::empty())
        .unwrap();
    assert_unproven_migration(
        ordinary
            .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
            .unwrap()
            .pczt_parts,
        false,
    );
    assert_unproven_migration(
        deferred
            .build_for_pczt(UnwrapErr(SysRng), &fee_rule())
            .unwrap()
            .pczt_parts,
        true,
    );
}
