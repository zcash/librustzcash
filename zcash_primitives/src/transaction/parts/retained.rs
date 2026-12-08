//! Shielded representations that retain wire fields without interpreting points.

use alloc::borrow::Cow;

use blake2b_simd::Hash;
use corez::io::{self, Write};
use zcash_protocol::{consensus::BranchId, value::ZatBalance};

use crate::transaction::{
    TxVersion,
    bytes::{
        OrchardBundleBytes, SaplingBundleBytes, V4SaplingBundleBytes, V7OrchardAuthBytes,
        V7OrchardBundleBytes, V7SaplingAuthBytes, V7SaplingBundleBytes,
    },
    components::{MapOrchardAuth, MapSaplingAuth, OrchardPart, RetainEntries, SaplingPart},
    sighash::SaplingV4Part,
    sighash_v4::v4_sapling_digests,
    txid,
    zip248::{BundleId, BundleType, BundleVariant, V7DigestError},
};

use super::{CompleteOrchard, CompleteSapling, ProjectOrchard, ProjectSapling};

fn invalid_format() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "retained bundle cannot be encoded in the requested format",
    )
}

fn invalid_v7_bundle(bundle_type: BundleType) -> V7DigestError {
    V7DigestError::InvalidV7Bundle {
        key: BundleId::new(bundle_type, BundleVariant::DEFAULT),
    }
}

#[derive(Clone, Copy, Debug)]
struct WireBalance([u8; 8]);

impl WireBalance {
    fn value(self) -> Option<ZatBalance> {
        ZatBalance::from_i64_le_bytes(self.0).ok()
    }
}

/// Retains recognized Sapling bundles without native interpretation.
#[derive(Clone, Copy, Debug)]
pub struct RetainSapling;

/// Sapling wire fields retained in the complete Sapling slot.
#[derive(Clone, Debug)]
pub struct RetainedSapling {
    balance: WireBalance,
    data: SaplingData,
}

#[derive(Clone, Debug)]
enum SaplingData {
    V4(V4SaplingBundleBytes, Option<[u8; 64]>),
    V5(SaplingBundleBytes),
    V7(V7SaplingBundleBytes, Option<V7SaplingAuthBytes>),
}

impl RetainedSapling {
    /// Returns the v4 effecting and authorizing components, if stored in v4 format.
    pub fn v4(&self) -> Option<(&V4SaplingBundleBytes, Option<&[u8; 64]>)> {
        match &self.data {
            SaplingData::V4(bundle, sig) => Some((bundle, sig.as_ref())),
            _ => None,
        }
    }

    /// Returns the v5/v6 components, if stored in the shared v5/v6 format.
    pub fn v5(&self) -> Option<&SaplingBundleBytes> {
        match &self.data {
            SaplingData::V5(bundle) => Some(bundle),
            _ => None,
        }
    }

    /// Returns the v7 effects and optional authorization, if stored in v7 format.
    pub fn v7(&self) -> Option<(&V7SaplingBundleBytes, Option<&V7SaplingAuthBytes>)> {
        match &self.data {
            SaplingData::V7(effects, auth) => Some((effects, auth.as_ref())),
            _ => None,
        }
    }
}

/// Retains Sapling effects without proofs, signatures, or authorizing anchors.
#[derive(Clone, Copy, Debug)]
pub struct RetainedSaplingPart;

/// Sapling effects in the v5/v6 or v7 encoding.
#[derive(Clone, Debug)]
pub struct RetainedSaplingEffects {
    balance: WireBalance,
    wire: V7SaplingBundleBytes,
    format: SaplingEffectsFormat,
}

#[derive(Clone, Copy, Debug)]
enum SaplingEffectsFormat {
    V5(Option<[u8; 32]>),
    V6,
    V7,
}

impl RetainedSaplingEffects {
    /// Returns the spends and outputs.
    pub fn effects(&self) -> &V7SaplingBundleBytes {
        &self.wire
    }

    /// Returns the effecting anchor of a v5 representation, if present.
    pub fn effecting_anchor(&self) -> Option<&[u8; 32]> {
        match &self.format {
            SaplingEffectsFormat::V5(anchor) => anchor.as_ref(),
            SaplingEffectsFormat::V6 | SaplingEffectsFormat::V7 => None,
        }
    }
}

impl SaplingPart for RetainSapling {
    type Bundle = RetainedSapling;
    type Retention = RetainEntries;

    fn matches_version(bundle: &Self::Bundle, version: TxVersion) -> bool {
        matches!(
            (version, &bundle.data),
            (TxVersion::V4, SaplingData::V4(..))
                | (TxVersion::V5 | TxVersion::V6, SaplingData::V5(_))
                | (TxVersion::V7, SaplingData::V7(..))
        )
    }

    fn validate_v7(bundle: &Self::Bundle) -> Result<(), V7DigestError> {
        let (effects, auth) = bundle.v7().ok_or(V7DigestError::EffectsVersionMismatch)?;
        if let Some(auth) = auth {
            auth.validate_for(effects)
                .map_err(|_| invalid_v7_bundle(BundleType::SAPLING))?;
        }
        Ok(())
    }

    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance> {
        bundle.balance.value()
    }

    fn is_empty(bundle: &Self::Bundle) -> bool {
        match &bundle.data {
            SaplingData::V4(bundle, _) => bundle.is_empty(),
            SaplingData::V5(_) => false,
            SaplingData::V7(bundle, _) => bundle.spends().is_empty() && bundle.outputs().is_empty(),
        }
    }

    fn spend_count(bundle: &Self::Bundle) -> usize {
        match &bundle.data {
            SaplingData::V4(bundle, _) => bundle.spends().len(),
            SaplingData::V5(bundle) => bundle.spends().len(),
            SaplingData::V7(bundle, _) => bundle.spends().len(),
        }
    }

    fn txid_digest(version: TxVersion, bundle: &Self::Bundle) -> Result<Hash, V7DigestError> {
        match (version, &bundle.data) {
            (TxVersion::V5 | TxVersion::V6, SaplingData::V5(wire)) => {
                txid::hash_sapling_effects_bytes(
                    version,
                    bundle.balance.0,
                    wire.spends(),
                    wire.outputs(),
                    wire.anchor().copied(),
                )
            }
            (TxVersion::V7, SaplingData::V7(effects, _)) => {
                Ok(txid::hash_v7_sapling_effects_bytes(effects))
            }
            _ => Err(V7DigestError::EffectsVersionMismatch),
        }
    }
}

impl SaplingPart for RetainedSaplingPart {
    type Bundle = RetainedSaplingEffects;
    type Retention = RetainEntries;

    fn matches_version(bundle: &Self::Bundle, version: TxVersion) -> bool {
        matches!(
            (version, bundle.format),
            (TxVersion::V5, SaplingEffectsFormat::V5(_))
                | (TxVersion::V6, SaplingEffectsFormat::V6)
                | (TxVersion::V7, SaplingEffectsFormat::V7)
        )
    }

    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance> {
        bundle.balance.value()
    }

    fn is_empty(bundle: &Self::Bundle) -> bool {
        bundle.wire.spends().is_empty() && bundle.wire.outputs().is_empty()
    }

    fn spend_count(bundle: &Self::Bundle) -> usize {
        bundle.wire.spends().len()
    }

    fn txid_digest(version: TxVersion, bundle: &Self::Bundle) -> Result<Hash, V7DigestError> {
        let anchor = match (version, bundle.format) {
            (TxVersion::V5, SaplingEffectsFormat::V5(anchor)) => anchor,
            (TxVersion::V6, SaplingEffectsFormat::V6) => None,
            (TxVersion::V7, SaplingEffectsFormat::V7) => {
                return Ok(txid::hash_v7_sapling_effects_bytes(&bundle.wire));
            }
            _ => return Err(V7DigestError::EffectsVersionMismatch),
        };
        txid::hash_sapling_effects_bytes(
            version,
            bundle.balance.0,
            bundle.wire.spends(),
            bundle.wire.outputs(),
            anchor,
        )
    }
}

impl ProjectSapling for RetainedSaplingPart {
    fn project(effects: &V7SaplingBundleBytes, balance: ZatBalance) -> io::Result<Self::Bundle> {
        Ok(RetainedSaplingEffects {
            balance: WireBalance(balance.to_i64_le_bytes()),
            wire: effects.clone(),
            format: SaplingEffectsFormat::V7,
        })
    }
}

impl CompleteSapling for RetainSapling {
    type Effects = RetainedSaplingPart;

    fn read_v4(
        wire: Option<V4SaplingBundleBytes>,
        sig: Option<[u8; 64]>,
    ) -> io::Result<Option<Self::Bundle>> {
        let Some(wire) = wire else {
            return if sig.is_none() {
                Ok(None)
            } else {
                Err(invalid_format())
            };
        };
        if wire.is_empty() == sig.is_some() {
            return Err(invalid_format());
        }
        let balance = WireBalance(wire.value_balance().to_le_bytes());
        Ok(
            (!wire.is_empty() || wire.value_balance() != 0).then_some(RetainedSapling {
                balance,
                data: SaplingData::V4(wire, sig),
            }),
        )
    }

    fn read_v5(wire: Option<SaplingBundleBytes>) -> io::Result<Option<Self::Bundle>> {
        Ok(wire.map(|wire| RetainedSapling {
            balance: WireBalance(wire.value_balance().to_le_bytes()),
            data: SaplingData::V5(wire),
        }))
    }

    fn read_v7(
        effects: &V7SaplingBundleBytes,
        auth: Option<&V7SaplingAuthBytes>,
        balance: ZatBalance,
    ) -> io::Result<Self::Bundle> {
        Ok(RetainedSapling {
            balance: WireBalance(balance.to_i64_le_bytes()),
            data: SaplingData::V7(effects.clone(), auth.cloned()),
        })
    }

    fn write_v4(bundle: &Self::Bundle) -> io::Result<(V4SaplingBundleBytes, Option<[u8; 64]>)> {
        bundle
            .v4()
            .map(|(wire, sig)| (wire.clone(), sig.copied()))
            .ok_or_else(invalid_format)
    }

    fn write_v5<W: Write>(writer: W, bundle: Option<&Self::Bundle>) -> io::Result<()> {
        SaplingBundleBytes::write_opt(
            writer,
            bundle
                .map(|b| b.v5().ok_or_else(invalid_format))
                .transpose()?,
        )
    }

    fn write_v7(
        bundle: &Self::Bundle,
    ) -> io::Result<(V7SaplingBundleBytes, Option<V7SaplingAuthBytes>)> {
        bundle
            .v7()
            .map(|(effects, auth)| (effects.clone(), auth.cloned()))
            .ok_or_else(invalid_format)
    }

    fn into_effects(
        bundle: Self::Bundle,
        retain_anchor: bool,
    ) -> io::Result<RetainedSaplingEffects> {
        let (wire, format) = match bundle.data {
            SaplingData::V5(wire) => {
                let format = if retain_anchor {
                    SaplingEffectsFormat::V5(wire.anchor().copied())
                } else {
                    SaplingEffectsFormat::V6
                };
                (
                    V7SaplingBundleBytes::from_parts(
                        wire.spends().to_vec(),
                        wire.outputs().to_vec(),
                    ),
                    format,
                )
            }
            SaplingData::V7(wire, _) => (wire, SaplingEffectsFormat::V7),
            SaplingData::V4(..) => return Err(invalid_format()),
        };
        Ok(RetainedSaplingEffects {
            balance: bundle.balance,
            wire,
            format,
        })
    }

    fn witness_digest(
        version: TxVersion,
        bundle: Option<&Self::Bundle>,
    ) -> Result<(Hash, Option<Hash>), V7DigestError> {
        let Some(bundle) = bundle else {
            return Ok((txid::sapling_witness_empty(version), None));
        };
        match (version, &bundle.data) {
            (TxVersion::V5 | TxVersion::V6, SaplingData::V5(wire)) => Ok((
                txid::sapling_witness_parts(
                    version,
                    wire.spend_proofs(),
                    wire.spend_auth_sigs().iter().copied(),
                    wire.output_proofs(),
                    *wire.binding_sig().expect("nonempty byte bundle"),
                    wire.anchor().copied(),
                ),
                None,
            )),
            (TxVersion::V7, SaplingData::V7(_, auth)) => {
                let digest = auth.as_ref().map(txid::hash_v7_sapling_auth_bytes);
                Ok((
                    digest.unwrap_or_else(|| txid::sapling_witness_empty(version)),
                    digest,
                ))
            }
            _ => Err(V7DigestError::EffectsVersionMismatch),
        }
    }
}

impl MapSaplingAuth<RetainSapling, RetainSapling> for () {
    fn map_bundle(&mut self, bundle: RetainedSapling) -> RetainedSapling {
        bundle
    }
}

impl SaplingV4Part for RetainSapling {
    fn v4_digests(bundle: &Self::Bundle) -> (Option<Hash>, Option<Hash>) {
        bundle
            .v4()
            .map_or((None, None), |(wire, _)| v4_sapling_digests(wire))
    }

    fn v4_balance(bundle: &Self::Bundle) -> [u8; 8] {
        bundle.balance.0
    }
}

/// Retains recognized Orchard-protocol bundles without native interpretation.
#[derive(Clone, Copy, Debug)]
pub struct RetainOrchard;

/// Orchard-protocol wire fields retained in the complete Orchard or Ironwood slot.
#[derive(Clone, Debug)]
pub struct RetainedOrchard {
    balance: WireBalance,
    ironwood: bool,
    data: OrchardData,
}

#[derive(Clone, Debug)]
enum OrchardData {
    V5(OrchardBundleBytes, BranchId),
    V7(V7OrchardBundleBytes, Option<V7OrchardAuthBytes>),
}

impl RetainedOrchard {
    /// Returns the v5/v6 components, if stored in the shared v5/v6 format.
    pub fn v5(&self) -> Option<&OrchardBundleBytes> {
        match &self.data {
            OrchardData::V5(wire, _) => Some(wire),
            _ => None,
        }
    }

    /// Returns the v7 effects and optional authorization, if stored in v7 format.
    pub fn v7(&self) -> Option<(&V7OrchardBundleBytes, Option<&V7OrchardAuthBytes>)> {
        match &self.data {
            OrchardData::V7(wire, auth) => Some((wire, auth.as_ref())),
            _ => None,
        }
    }
}

/// Retains Orchard-protocol effects without proofs, signatures, or authorizing anchors.
#[derive(Clone, Copy, Debug)]
pub struct RetainedOrchardPart;

/// Orchard-protocol effects in the v5/v6 or v7 encoding.
#[derive(Clone, Debug)]
pub struct RetainedOrchardEffects {
    balance: WireBalance,
    ironwood: bool,
    wire: V7OrchardBundleBytes,
    format: OrchardEffectsFormat,
}

#[derive(Clone, Copy, Debug)]
enum OrchardEffectsFormat {
    V5 { anchor: [u8; 32], branch: BranchId },
    V6 { branch: BranchId },
    V7,
}

impl RetainedOrchardEffects {
    /// Returns the actions and flags.
    pub fn effects(&self) -> &V7OrchardBundleBytes {
        &self.wire
    }

    /// Returns the effecting anchor of a v5 representation, if present.
    pub fn effecting_anchor(&self) -> Option<&[u8; 32]> {
        match &self.format {
            OrchardEffectsFormat::V5 { anchor, .. } => Some(anchor),
            OrchardEffectsFormat::V6 { .. } | OrchardEffectsFormat::V7 => None,
        }
    }
}

fn orchard_v7_digest(bundle: &V7OrchardBundleBytes, ironwood: bool) -> Hash {
    if ironwood {
        txid::hash_v7_ironwood_effects_bytes(bundle)
    } else {
        txid::hash_v7_orchard_effects_bytes(bundle)
    }
}

impl OrchardPart for RetainOrchard {
    type Bundle = RetainedOrchard;
    type Retention = RetainEntries;

    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance> {
        bundle.balance.value()
    }

    fn matches_legacy_slot(
        bundle: &Self::Bundle,
        _: TxVersion,
        branch: BranchId,
        ironwood: bool,
    ) -> bool {
        ironwood == bundle.ironwood && matches!(bundle.data, OrchardData::V5(_, b) if b == branch)
    }

    fn matches_v7_slot(bundle: &Self::Bundle, ironwood: bool) -> bool {
        ironwood == bundle.ironwood && matches!(bundle.data, OrchardData::V7(..))
    }

    fn validate_v7(bundle: &Self::Bundle, ironwood: bool) -> Result<(), V7DigestError> {
        let (effects, auth) = bundle.v7().ok_or(V7DigestError::EffectsVersionMismatch)?;
        let bundle_type = if ironwood {
            BundleType::IRONWOOD
        } else {
            BundleType::ORCHARD
        };
        effects
            .validate()
            .map_err(|_| invalid_v7_bundle(bundle_type))?;
        if let Some(auth) = auth {
            auth.validate_for(effects)
                .map_err(|_| invalid_v7_bundle(bundle_type))?;
        }
        Ok(())
    }

    fn action_count(bundle: &Self::Bundle) -> usize {
        match &bundle.data {
            OrchardData::V5(wire, _) => wire.actions().len(),
            OrchardData::V7(wire, _) => wire.actions().len(),
        }
    }

    fn txid_digest(
        version: TxVersion,
        bundle: &Self::Bundle,
        ironwood: bool,
    ) -> Result<Hash, V7DigestError> {
        if ironwood != bundle.ironwood {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        match (version, &bundle.data) {
            (TxVersion::V5 | TxVersion::V6, OrchardData::V5(wire, _)) => {
                txid::hash_orchard_legacy_effects(
                    version,
                    ironwood,
                    wire.actions().iter().map(txid::orchard_action_parts),
                    wire.flags(),
                    bundle.balance.0,
                    Some(*wire.anchor()),
                )
            }
            (TxVersion::V7, OrchardData::V7(wire, _)) => Ok(orchard_v7_digest(wire, ironwood)),
            _ => Err(V7DigestError::EffectsVersionMismatch),
        }
    }
}

impl OrchardPart for RetainedOrchardPart {
    type Bundle = RetainedOrchardEffects;
    type Retention = RetainEntries;

    fn validate_v7(bundle: &Self::Bundle, ironwood: bool) -> Result<(), V7DigestError> {
        bundle.wire.validate().map_err(|_| {
            invalid_v7_bundle(if ironwood {
                BundleType::IRONWOOD
            } else {
                BundleType::ORCHARD
            })
        })
    }

    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance> {
        bundle.balance.value()
    }

    fn matches_legacy_slot(
        bundle: &Self::Bundle,
        version: TxVersion,
        branch: BranchId,
        ironwood: bool,
    ) -> bool {
        ironwood == bundle.ironwood
            && matches!(
                (version, bundle.format),
                (TxVersion::V5, OrchardEffectsFormat::V5 { branch: b, .. })
                    | (TxVersion::V6, OrchardEffectsFormat::V6 { branch: b })
                    if b == branch
            )
    }

    fn matches_v7_slot(bundle: &Self::Bundle, ironwood: bool) -> bool {
        ironwood == bundle.ironwood && matches!(bundle.format, OrchardEffectsFormat::V7)
    }

    fn action_count(bundle: &Self::Bundle) -> usize {
        bundle.wire.actions().len()
    }

    fn txid_digest(
        version: TxVersion,
        bundle: &Self::Bundle,
        ironwood: bool,
    ) -> Result<Hash, V7DigestError> {
        if ironwood != bundle.ironwood {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        let anchor = match (version, bundle.format) {
            (TxVersion::V5, OrchardEffectsFormat::V5 { anchor, .. }) => Some(anchor),
            (TxVersion::V6, OrchardEffectsFormat::V6 { .. }) => None,
            (TxVersion::V7, OrchardEffectsFormat::V7) => {
                return Ok(orchard_v7_digest(&bundle.wire, ironwood));
            }
            _ => return Err(V7DigestError::EffectsVersionMismatch),
        };
        txid::hash_orchard_legacy_effects(
            version,
            ironwood,
            bundle.wire.actions().iter().map(txid::orchard_action_parts),
            bundle.wire.flags(),
            bundle.balance.0,
            anchor,
        )
    }
}

impl ProjectOrchard for RetainedOrchardPart {
    fn project(
        effects: &V7OrchardBundleBytes,
        balance: ZatBalance,
        ironwood: bool,
    ) -> io::Result<Self::Bundle> {
        Ok(RetainedOrchardEffects {
            balance: WireBalance(balance.to_i64_le_bytes()),
            ironwood,
            wire: effects.clone(),
            format: OrchardEffectsFormat::V7,
        })
    }
}

impl CompleteOrchard for RetainOrchard {
    type Effects = RetainedOrchardPart;

    fn read_v5(
        wire: Option<OrchardBundleBytes>,
        branch: BranchId,
        ironwood: bool,
    ) -> io::Result<Option<Self::Bundle>> {
        Ok(wire.map(|wire| RetainedOrchard {
            balance: WireBalance(wire.value_balance().to_le_bytes()),
            ironwood,
            data: OrchardData::V5(wire, branch),
        }))
    }

    fn read_v7(
        effects: &V7OrchardBundleBytes,
        auth: Option<Cow<'_, V7OrchardAuthBytes>>,
        balance: ZatBalance,
        _: BranchId,
        ironwood: bool,
    ) -> io::Result<Self::Bundle> {
        Ok(RetainedOrchard {
            balance: WireBalance(balance.to_i64_le_bytes()),
            ironwood,
            data: OrchardData::V7(effects.clone(), auth.map(Cow::into_owned)),
        })
    }

    fn write_v5<W: Write>(
        writer: W,
        bundle: Option<&Self::Bundle>,
        ironwood: bool,
    ) -> io::Result<()> {
        OrchardBundleBytes::write_opt(
            writer,
            bundle
                .map(|b| {
                    b.v5()
                        .filter(|_| b.ironwood == ironwood)
                        .ok_or_else(invalid_format)
                })
                .transpose()?,
        )
    }

    fn write_v7(
        bundle: &Self::Bundle,
    ) -> io::Result<(V7OrchardBundleBytes, Option<V7OrchardAuthBytes>)> {
        bundle
            .v7()
            .map(|(effects, auth)| (effects.clone(), auth.cloned()))
            .ok_or_else(invalid_format)
    }

    fn into_effects(bundle: Self::Bundle, retain_anchor: bool) -> RetainedOrchardEffects {
        let (wire, format) = match bundle.data {
            OrchardData::V5(wire, branch) => (
                V7OrchardBundleBytes::from_parts(wire.actions().to_vec(), wire.flags()),
                if retain_anchor {
                    OrchardEffectsFormat::V5 {
                        anchor: *wire.anchor(),
                        branch,
                    }
                } else {
                    OrchardEffectsFormat::V6 { branch }
                },
            ),
            OrchardData::V7(wire, _) => (wire, OrchardEffectsFormat::V7),
        };
        RetainedOrchardEffects {
            balance: bundle.balance,
            ironwood: bundle.ironwood,
            wire,
            format,
        }
    }

    fn witness_digest(
        version: TxVersion,
        bundle: Option<&Self::Bundle>,
        ironwood: bool,
    ) -> Result<(Hash, Option<Hash>), V7DigestError> {
        let empty = || txid::orchard_empty_digest(version, ironwood, true);
        let Some(bundle) = bundle else {
            return Ok((empty(), None));
        };
        if ironwood != bundle.ironwood {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        match (version, &bundle.data) {
            (TxVersion::V5 | TxVersion::V6, OrchardData::V5(wire, _))
                if !ironwood || version == TxVersion::V6 =>
            {
                Ok((
                    txid::orchard_witness_parts(
                        version,
                        ironwood,
                        wire.proof(),
                        wire.spend_auth_sigs().iter().copied(),
                        *wire.binding_sig(),
                        wire.anchor(),
                    ),
                    None,
                ))
            }
            (TxVersion::V7, OrchardData::V7(_, auth)) => {
                let digest = auth.as_ref().map(if ironwood {
                    txid::hash_v7_ironwood_auth_bytes
                } else {
                    txid::hash_v7_orchard_auth_bytes
                });
                Ok((digest.unwrap_or_else(empty), digest))
            }
            _ => Err(V7DigestError::EffectsVersionMismatch),
        }
    }
}

impl MapOrchardAuth<RetainOrchard, RetainOrchard> for () {
    fn map_bundle(&mut self, bundle: RetainedOrchard) -> RetainedOrchard {
        bundle
    }
}
