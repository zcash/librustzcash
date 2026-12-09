use corez::io;
use zcash_encoding::MAX_COMPACT_SIZE;
use zcash_protocol::consensus::BranchId;

use super::{
    Authorization, Bundle, ByteIronwood, ByteOrchard, ByteSapling, ByteSprout, ByteTransparent,
    CheckedShieldedBundle, CheckedTransparentBundle, OrchardWire, SaplingWire, Sprout,
    SproutBundleBytes, SproutProofBytes, Transparent, TransparentEffectsBytes, TransparentWire,
    TxVersion, V7ByteIronwoodEffects, V7ByteOrchardEffects, V7ByteSaplingEffects,
    V7ByteTransparentEffects, V7OrchardBundleBytes, V7SaplingBundleBytes, V7ShieldedEffects,
    ZatBalance, Zatoshis, sprout,
};
use crate::transaction::parts::CheckLegacyEffects;

#[cfg(feature = "sapling")]
use super::{Sapling, SaplingAuthorization, SaplingBundle};

#[cfg(feature = "orchard")]
use super::{BundleVersion, Ironwood, Orchard, OrchardAuthorization, OrchardBundle, ValuePool};

fn invalid_effects(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn wrong_format() -> io::Error {
    invalid_effects("bundle effects do not match the transaction format")
}

fn check_count(count: usize) -> io::Result<()> {
    if count as u64 > u64::from(MAX_COMPACT_SIZE) {
        return Err(invalid_effects("CompactSize too large"));
    }
    Ok(())
}

fn check_present_counts(counts: &[usize]) -> io::Result<()> {
    if counts.iter().all(|&count| count == 0) {
        return Err(invalid_effects("a present bundle cannot be empty"));
    }
    counts.iter().try_for_each(|&count| check_count(count))
}

impl CheckLegacyEffects<CheckedTransparentBundle<TransparentWire>> for ByteTransparent {
    fn check_legacy_effects(
        bundle: &CheckedTransparentBundle<TransparentWire>,
        version: TxVersion,
        _: BranchId,
    ) -> io::Result<()> {
        let wire = match bundle.wire() {
            TransparentWire::Legacy(wire) if version != TxVersion::V7 => wire,
            _ => return Err(wrong_format()),
        };
        check_present_counts(&[wire.inputs().len(), wire.outputs().len()])?;
        for output in wire.outputs() {
            check_count(output.script_pubkey().as_bytes().len())?;
        }
        Ok(())
    }
}

impl<A: Authorization> CheckLegacyEffects<Bundle<A, Zatoshis>> for Transparent<A> {
    fn check_legacy_effects(
        bundle: &Bundle<A, Zatoshis>,
        version: TxVersion,
        _: BranchId,
    ) -> io::Result<()> {
        if version == TxVersion::V7 || bundle.has_pq() {
            return Err(wrong_format());
        }
        // Outpoints and sequences are fixed-width; `scriptSig` is authorizing data.
        check_present_counts(&[bundle.vin().len(), bundle.vout().len()])?;
        for output in bundle.vout() {
            check_count(output.script_pubkey().0.0.len())?;
        }
        Ok(())
    }
}

fn check_sprout_description(
    version: TxVersion,
    is_groth: bool,
    vpub_old: Option<ZatBalance>,
    vpub_new: Option<ZatBalance>,
) -> io::Result<()> {
    if is_groth != version.has_sapling() {
        return Err(invalid_effects(
            "Sprout JoinSplit proof type does not match the transaction version",
        ));
    }
    if !matches!(vpub_old, Some(value) if !value.is_negative()) {
        return Err(invalid_effects("vpub_old out of range"));
    }
    if !matches!(vpub_new, Some(value) if !value.is_negative()) {
        return Err(invalid_effects("vpub_new out of range"));
    }
    Ok(())
}

impl CheckLegacyEffects<SproutBundleBytes> for ByteSprout {
    fn check_legacy_effects(
        bundle: &SproutBundleBytes,
        version: TxVersion,
        _: BranchId,
    ) -> io::Result<()> {
        if !version.has_sprout() {
            return Err(wrong_format());
        }
        check_present_counts(&[bundle.joinsplits().len()])?;
        for joinsplit in bundle.joinsplits() {
            check_sprout_description(
                version,
                matches!(joinsplit.proof(), SproutProofBytes::Groth(_)),
                ZatBalance::from_u64(joinsplit.vpub_old()).ok(),
                ZatBalance::from_u64(joinsplit.vpub_new()).ok(),
            )?;
        }
        Ok(())
    }
}

impl CheckLegacyEffects<sprout::Bundle> for Sprout {
    fn check_legacy_effects(
        bundle: &sprout::Bundle,
        version: TxVersion,
        _: BranchId,
    ) -> io::Result<()> {
        if !version.has_sprout() {
            return Err(wrong_format());
        }
        check_present_counts(&[bundle.joinsplits.len()])?;
        for joinsplit in &bundle.joinsplits {
            check_sprout_description(
                version,
                matches!(&joinsplit.proof, sprout::SproutProof::Groth(_)),
                Some(joinsplit.vpub_old()),
                Some(joinsplit.vpub_new()),
            )?;
        }
        Ok(())
    }
}

impl CheckLegacyEffects<CheckedShieldedBundle<SaplingWire>> for ByteSapling {
    fn check_legacy_effects(
        bundle: &CheckedShieldedBundle<SaplingWire>,
        version: TxVersion,
        _: BranchId,
    ) -> io::Result<()> {
        match (version, bundle.wire()) {
            (TxVersion::V4, SaplingWire::V4(wire, _)) => {
                check_present_counts(&[wire.spends().len(), wire.outputs().len()])
            }
            (TxVersion::V5 | TxVersion::V6, SaplingWire::V5OrV6(wire)) => {
                // The wire constructor already enforces the shared anchor's placement.
                check_present_counts(&[wire.spends().len(), wire.outputs().len()])
            }
            _ => Err(wrong_format()),
        }
    }
}

#[cfg(feature = "sapling")]
impl<A: SaplingAuthorization> CheckLegacyEffects<SaplingBundle<A, ZatBalance>> for Sapling<A> {
    fn check_legacy_effects(
        bundle: &SaplingBundle<A, ZatBalance>,
        version: TxVersion,
        _: BranchId,
    ) -> io::Result<()> {
        let spends = bundle.shielded_spends();
        match version {
            TxVersion::V4 | TxVersion::V5 => {
                let mut anchors = spends
                    .iter()
                    .map(|spend| Into::<Option<jubjub::Base>>::into(*spend.anchor()));
                if let Some(first) = anchors.next() {
                    let first = first.ok_or_else(|| invalid_effects("missing Sapling anchor"))?;
                    for anchor in anchors {
                        let anchor =
                            anchor.ok_or_else(|| invalid_effects("missing Sapling anchor"))?;
                        if version == TxVersion::V5 && anchor != first {
                            return Err(invalid_effects("inconsistent Sapling spend anchors"));
                        }
                    }
                }
            }
            TxVersion::V6 => {} // The anchor is authorizing data.
            _ => return Err(wrong_format()),
        }
        check_present_counts(&[spends.len(), bundle.shielded_outputs().len()])
    }
}

/// Orchard reserves all bits other than `enableSpends` and `enableOutputs`.
const LEGACY_ORCHARD_FLAGS_MASK: u8 = 0b0000_0011;
/// Ironwood V6 additionally encodes `enableCrossAddress` in bit 2.
const LEGACY_IRONWOOD_FLAGS_MASK: u8 = 0b0000_0111;

fn check_orchard_flags(flags: u8, mask: u8) -> io::Result<()> {
    if flags & !mask != 0 {
        return Err(invalid_effects("reserved bits in Orchard-protocol flags"));
    }
    Ok(())
}

macro_rules! impl_byte_orchard_legacy_effects {
    ($part:ty, $flags_mask:expr, $($version:pat_param)|+) => {
        impl CheckLegacyEffects<CheckedShieldedBundle<OrchardWire>> for $part {
            fn check_legacy_effects(
                bundle: &CheckedShieldedBundle<OrchardWire>,
                version: TxVersion,
                _: BranchId,
            ) -> io::Result<()> {
                match (version, bundle.wire()) {
                    ($($version)|+, OrchardWire::V5OrV6(wire)) => {
                        check_orchard_flags(wire.flags(), $flags_mask)?;
                        check_present_counts(&[wire.actions().len()])
                    }
                    _ => Err(wrong_format()),
                }
            }
        }
    };
}

impl_byte_orchard_legacy_effects!(
    ByteOrchard,
    LEGACY_ORCHARD_FLAGS_MASK,
    TxVersion::V5 | TxVersion::V6
);
impl_byte_orchard_legacy_effects!(ByteIronwood, LEGACY_IRONWOOD_FLAGS_MASK, TxVersion::V6);

#[cfg(feature = "orchard")]
impl<A: OrchardAuthorization> CheckLegacyEffects<OrchardBundle<A, ZatBalance>> for Orchard<A> {
    fn check_legacy_effects(
        bundle: &OrchardBundle<A, ZatBalance>,
        version: TxVersion,
        _: BranchId,
    ) -> io::Result<()> {
        match version {
            TxVersion::V5 if bundle.bundle_version().value_pool() == ValuePool::Orchard => {
                // V5 commits to the anchor. Its writer uses the bundle's own Orchard revision.
                if Into::<Option<::orchard::Anchor>>::into(*bundle.anchor()).is_none() {
                    return Err(invalid_effects("missing Orchard anchor"));
                }
            }
            TxVersion::V6 if bundle.bundle_version() == BundleVersion::orchard_v3() => {}
            _ => return Err(wrong_format()),
        }
        // The native bundle already guarantees its flags are valid for its domain.
        check_count(bundle.actions().len())
    }
}

#[cfg(feature = "orchard")]
impl<A: OrchardAuthorization> CheckLegacyEffects<OrchardBundle<A, ZatBalance>> for Ironwood<A> {
    fn check_legacy_effects(
        bundle: &OrchardBundle<A, ZatBalance>,
        version: TxVersion,
        _: BranchId,
    ) -> io::Result<()> {
        if version != TxVersion::V6 || bundle.bundle_version() != BundleVersion::ironwood_v3() {
            return Err(wrong_format());
        }
        check_count(bundle.actions().len())
    }
}

macro_rules! impl_v7_only_legacy_effects {
    ($part:ty, $bundle:ty) => {
        impl CheckLegacyEffects<$bundle> for $part {
            fn check_legacy_effects(_: &$bundle, _: TxVersion, _: BranchId) -> io::Result<()> {
                Err(wrong_format())
            }
        }
    };
}

impl_v7_only_legacy_effects!(
    V7ByteTransparentEffects,
    CheckedTransparentBundle<TransparentEffectsBytes>
);
impl_v7_only_legacy_effects!(
    V7ByteSaplingEffects,
    V7ShieldedEffects<V7SaplingBundleBytes>
);
impl_v7_only_legacy_effects!(
    V7ByteOrchardEffects,
    V7ShieldedEffects<V7OrchardBundleBytes>
);
impl_v7_only_legacy_effects!(
    V7ByteIronwoodEffects,
    V7ShieldedEffects<V7OrchardBundleBytes>
);

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use ::transparent::bundle::{EffectsOnly, OutPoint, TxIn};
    use zcash_protocol::consensus::BranchId;

    use super::{
        Bundle, ByteIronwood, ByteOrchard, ByteSapling, ByteTransparent, CheckLegacyEffects,
        OrchardWire, SaplingWire, Transparent, TransparentEffectsBytes, TransparentWire, TxVersion,
        V7ByteIronwoodEffects, V7ByteOrchardEffects, V7ByteSaplingEffects,
        V7ByteTransparentEffects, V7OrchardBundleBytes, V7SaplingBundleBytes, V7ShieldedEffects,
        ZatBalance, check_count, io,
    };
    use crate::transaction::{
        bytes::{
            OrchardActionBytes, OrchardBundleBytes, OrchardSignatureBytes, SaplingOutputBytes,
            SaplingSignatureBytes, SighashInfo, TransparentBundleBytes, TransparentOutputBytes,
            TransparentOutputValueBytes, TransparentScriptBytes, V7OrchardAuthBytes,
            V7SaplingAuthBytes, orchard::expected_proof_size,
        },
        parts::{BundleContext, DecodeBundle},
        zip248::{BundleId, BundleType, BundleVariant},
    };

    #[cfg(feature = "orchard")]
    use {
        super::{BundleVersion, Ironwood, Orchard},
        crate::transaction::components::orchard::effects_from_v7_bytes,
        ::orchard::{
            bundle::EffectsOnly as OrchardEffects,
            primitives::redpallas::{SigningKey, SpendAuth, VerificationKey},
        },
    };

    fn context(version: TxVersion, branch: BranchId, slot: BundleType) -> BundleContext {
        BundleContext::new(
            version,
            branch,
            BundleId::new(slot, BundleVariant::DEFAULT),
            0,
        )
    }

    fn rejected<M: CheckLegacyEffects<B>, B>(bundle: &B, version: TxVersion, branch: BranchId) {
        assert_eq!(
            M::check_legacy_effects(bundle, version, branch)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
        );
    }

    #[test]
    fn transparent_effects_need_no_script_sig() {
        let bundle = Bundle::from_legacy_parts(
            vec![TxIn::from_parts(OutPoint::fake(), (), 0)],
            vec![],
            EffectsOnly,
        );
        Transparent::<EffectsOnly>::check_legacy_effects(&bundle, TxVersion::V4, BranchId::Sapling)
            .unwrap();

        let max = usize::try_from(zcash_encoding::MAX_COMPACT_SIZE).unwrap();
        check_count(max).unwrap();
        assert_eq!(
            check_count(max + 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn v7_byte_formats_have_no_legacy_encoding() {
        let transparent = context(TxVersion::V7, BranchId::Nu8, BundleType::TRANSPARENT);
        let transparent_effects = TransparentEffectsBytes::from_parts(
            vec![],
            vec![TransparentOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(0),
                TransparentScriptBytes::from_bytes(vec![]),
            )],
            vec![],
            vec![],
            0,
        );
        let transparent_wire = TransparentWire::V7(
            TransparentBundleBytes::from_parts(transparent_effects.clone(), None).unwrap(),
        );
        let transparent_wire =
            ByteTransparent::decode_bundle(transparent_wire, transparent).unwrap();
        let transparent_effects =
            V7ByteTransparentEffects::decode_bundle(transparent_effects, transparent).unwrap();

        let sapling = context(TxVersion::V7, BranchId::Nu8, BundleType::SAPLING);
        let sapling_effects = V7ShieldedEffects::new(
            V7SaplingBundleBytes::from_parts(
                vec![],
                vec![SaplingOutputBytes::from_parts(
                    [0; 32], [0; 32], [0; 32], [0; 580], [0; 80],
                )],
            ),
            ZatBalance::zero(),
        );
        let sapling_auth = V7SaplingAuthBytes::from_parts(
            None,
            vec![],
            vec![],
            vec![[0; crate::transaction::components::GROTH_PROOF_SIZE]],
            Some(SaplingSignatureBytes::from_parts(SighashInfo::V0, [0; 64])),
        );
        let sapling_wire = ByteSapling::decode_bundle(
            SaplingWire::V7(sapling_effects.clone(), sapling_auth),
            sapling,
        )
        .unwrap();

        let orchard = context(TxVersion::V7, BranchId::Nu8, BundleType::ORCHARD);
        let orchard_effects = V7ShieldedEffects::new(
            V7OrchardBundleBytes::from_parts(vec![raw_action()], 0),
            ZatBalance::zero(),
        );
        let signature = OrchardSignatureBytes::from_parts(SighashInfo::V0, [0; 64]);
        let orchard_auth = V7OrchardAuthBytes::from_parts(
            Some([0; 32]),
            vec![0; expected_proof_size(1).unwrap()],
            vec![signature.clone()],
            Some(signature),
        );
        let orchard_wire = OrchardWire::V7(orchard_effects.clone(), orchard_auth);
        let ironwood = context(TxVersion::V7, BranchId::Nu8, BundleType::IRONWOOD);
        let ironwood_wire = ByteIronwood::decode_bundle(orchard_wire.clone(), ironwood).unwrap();
        let orchard_wire = ByteOrchard::decode_bundle(orchard_wire, orchard).unwrap();

        for (version, branch) in [
            (TxVersion::V4, BranchId::Sapling),
            (TxVersion::V5, BranchId::Nu5),
            (TxVersion::V6, BranchId::Nu7),
        ] {
            rejected::<ByteTransparent, _>(&transparent_wire, version, branch);
            rejected::<ByteSapling, _>(&sapling_wire, version, branch);
            rejected::<ByteOrchard, _>(&orchard_wire, version, branch);
            rejected::<ByteIronwood, _>(&ironwood_wire, version, branch);
            rejected::<V7ByteTransparentEffects, _>(&transparent_effects, version, branch);
            rejected::<V7ByteSaplingEffects, _>(&sapling_effects, version, branch);
            rejected::<V7ByteOrchardEffects, _>(&orchard_effects, version, branch);
            rejected::<V7ByteIronwoodEffects, _>(&orchard_effects, version, branch);
        }
    }

    fn raw_action() -> OrchardActionBytes {
        OrchardActionBytes::from_parts(
            [0; 32], [0; 32], [0; 32], [0; 32], [0; 32], [0; 580], [0; 80],
        )
    }

    #[test]
    fn byte_orchard_checks_slot_flags_but_not_proof_or_action_contents() {
        let branch = BranchId::Nu7;
        let version = TxVersion::V6;
        let ironwood_context = context(version, branch, BundleType::IRONWOOD);
        let wire = OrchardWire::V5OrV6(
            OrchardBundleBytes::from_parts(
                vec![raw_action()],
                0b100,
                0,
                [0; 32],
                Vec::new(),
                vec![[0; 64]],
                [0; 64],
            )
            .unwrap(),
        );
        let ironwood = ByteIronwood::decode_bundle(wire, ironwood_context).unwrap();
        rejected::<ByteOrchard, _>(&ironwood, version, branch);
        ByteIronwood::check_legacy_effects(&ironwood, version, branch).unwrap();
        rejected::<ByteIronwood, _>(&ironwood, TxVersion::V5, branch);
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn v6_native_orchard_and_ironwood_require_the_exact_domain_but_not_anchors() {
        let mut scalar = [0; 32];
        scalar[0] = 1;
        let sk = SigningKey::<SpendAuth>::try_from(scalar).unwrap();
        let key = <[u8; 32]>::from(&VerificationKey::from(&sk));
        let effects = V7OrchardBundleBytes::from_parts(
            vec![OrchardActionBytes::from_parts(
                [0; 32], [0; 32], key, [0; 32], key, [0; 580], [0; 80],
            )],
            0,
        );
        let orchard =
            effects_from_v7_bytes(&effects, ZatBalance::zero(), BundleVersion::orchard_v3())
                .unwrap();
        let ironwood =
            effects_from_v7_bytes(&effects, ZatBalance::zero(), BundleVersion::ironwood_v3())
                .unwrap();
        let orchard_v2 =
            effects_from_v7_bytes(&effects, ZatBalance::zero(), BundleVersion::orchard_v2())
                .unwrap();

        let version = TxVersion::V6;
        let branch = BranchId::Nu7;
        Orchard::<OrchardEffects>::check_legacy_effects(&orchard, version, branch).unwrap();
        Ironwood::<OrchardEffects>::check_legacy_effects(&ironwood, version, branch).unwrap();
        rejected::<Orchard<OrchardEffects>, _>(&ironwood, version, branch);
        rejected::<Ironwood<OrchardEffects>, _>(&orchard, version, branch);
        rejected::<Orchard<OrchardEffects>, _>(&orchard_v2, version, branch);
        rejected::<Orchard<OrchardEffects>, _>(&orchard, TxVersion::V5, BranchId::Nu6_3);
    }
}
