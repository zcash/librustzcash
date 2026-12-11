//! The Creator role (single entity).
//!
//!  - Creates the base PCZT with no information about spends or outputs.

use alloc::collections::BTreeMap;

use zcash_protocol::{
    consensus::{BlockHeight, BranchId, MAX_TX_EXPIRY_HEIGHT, NetworkConstants, Parameters},
    constants::{
        V5_TX_VERSION, V5_VERSION_GROUP_ID, V6_TX_VERSION, V6_VERSION_GROUP_ID, V7_TX_VERSION,
        V7_VERSION_GROUP_ID,
    },
};

use crate::{
    Pczt,
    common::{
        FLAG_SHIELDED_MODIFIABLE, FLAG_TRANSPARENT_INPUTS_MODIFIABLE,
        FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE,
    },
    orchard::{Bundle as OrchardBundle, ORCHARD_SPENDS_AND_OUTPUTS_ENABLED},
};

#[cfg(feature = "zcp-builder")]
use {
    crate::common::FLAG_HAS_SIGHASH_SINGLE,
    ::transparent::sighash::{SIGHASH_ANYONECANPAY, SIGHASH_SINGLE},
};

#[cfg(feature = "orchard")]
use crate::orchard::bundle_version_for_revision;

#[cfg(feature = "unstable-pczt-v3")]
use zcash_protocol::value::Zatoshis;

/// Initial flags allowing any modification.
const INITIAL_TX_MODIFIABLE: u8 = FLAG_TRANSPARENT_INPUTS_MODIFIABLE
    | FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE
    | FLAG_SHIELDED_MODIFIABLE;

/// The global fee field: stated for a V7 transaction, absent for earlier versions.
#[cfg(feature = "unstable-pczt-v3")]
fn explicit_fee(tx_version: u32, fee: Zatoshis) -> Option<Zatoshis> {
    (tx_version == V7_TX_VERSION).then_some(fee)
}

/// Errors that can occur when creating a PCZT.
///
/// Match with a fallback arm to handle additional errors:
///
/// ```
/// use pczt::roles::creator::Error;
///
/// fn describe(error: &Error) -> &'static str {
///     match error {
///         Error::V7NotActivated => "V7 is unavailable",
///         _ => "PCZT creation failed",
///     }
/// }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The builder's PCZT violates a transaction-wide invariant.
    InvalidPczt(crate::ValidationError),
    /// The transaction version cannot be represented by a PCZT.
    UnsupportedTxVersion,
    /// Explicit amounts would be lost in the selected PCZT format.
    UnrepresentableAmounts,
    /// PQ transparent inputs and outputs require a V7 transaction.
    PqRequiresV7,
    /// A PQ coin has a format that PCZT v3 cannot represent.
    #[cfg(feature = "zcp-builder")]
    UnsupportedPqFormat(::transparent::bundle::pq::Format),
    /// A PQ coin has a scheme that PCZT v3 cannot represent.
    #[cfg(feature = "zcp-builder")]
    UnsupportedPqScheme(::transparent::bundle::pq::Scheme),
    /// A V7 transparent input requests a non-ALL sighash type.
    UnsupportedSighashType,
    /// A v5 transaction's shielded bundle anchors must be set by the Creator,
    /// because they are transaction effecting data and cannot subsequently
    /// change.
    AnchorRequiredForV5,
    /// The transaction version implied by the consensus branch ID does not carry an
    /// Ironwood bundle.
    IronwoodNotSupported,
    /// V7 is incompatible with the requested branch or unavailable at the target height.
    V7NotActivated,
    /// The v7 expiry height exceeds the maximum permitted by ZIP 248.
    InvalidExpiryHeight,
    /// Explicit fee and ZIP 233 amounts require a V7 transaction.
    #[cfg(feature = "unstable-pczt-v3")]
    V7Required,
    /// The consensus branch ID does not correspond to any known network upgrade.
    UnknownConsensusBranchId,
    /// The network upgrade for the consensus branch ID predates the v5
    /// transaction format, so it cannot be used to create a PCZT.
    UnsupportedConsensusBranchId,
    /// The requested Orchard-protocol flags cannot be represented under the
    /// Orchard or Ironwood bundle version implied by the consensus branch ID.
    #[cfg(feature = "orchard")]
    UnrepresentableOrchardFlags,
}

/// Returns the network upgrade for `consensus_branch_id`, rejecting unrecognized
/// branch IDs and any upgrade that predates the v5 transaction format.
fn consensus_branch_id_for_pczt(consensus_branch_id: u32) -> Result<BranchId, Error> {
    match BranchId::try_from(consensus_branch_id).map_err(|_| Error::UnknownConsensusBranchId)? {
        BranchId::Sprout
        | BranchId::Overwinter
        | BranchId::Sapling
        | BranchId::Blossom
        | BranchId::Heartwood
        | BranchId::Canopy => Err(Error::UnsupportedConsensusBranchId),
        branch_id => Ok(branch_id),
    }
}

fn validate_v7_expiry_height(expiry_height: BlockHeight) -> Result<(), Error> {
    if expiry_height > MAX_TX_EXPIRY_HEIGHT {
        Err(Error::InvalidExpiryHeight)
    } else {
        Ok(())
    }
}

pub struct Creator {
    tx_version: u32,
    version_group_id: u32,
    consensus_branch_id: BranchId,
    fallback_lock_time: Option<u32>,
    expiry_height: u32,
    #[cfg(feature = "unstable-pczt-v3")]
    fee: Zatoshis,
    #[cfg(feature = "unstable-pczt-v3")]
    zip233_amount: Zatoshis,
    coin_type: u32,
    orchard_flags: u8,
    ironwood_flags: u8,
    sapling_anchor: Option<[u8; 32]>,
    orchard_anchor: Option<[u8; 32]>,
    ironwood_anchor: Option<[u8; 32]>,
}

impl Creator {
    /// Creates a new PCZT for the given consensus branch ID.
    ///
    /// The transaction version is V5 before NU6.3 and V6 from NU6.3 through
    /// NU8. The experimental NuTachyon branch selects V7.
    /// For v5 transactions, `sapling_anchor` and `orchard_anchor` must both be
    /// [`Option::Some`]. For V6 and later transactions, either anchor may be
    /// [`Option::None`] and restored later.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownConsensusBranchId`] if `consensus_branch_id` is not
    /// a recognized branch ID, or [`Error::UnsupportedConsensusBranchId`] if it
    /// predates the v5 transaction format. Returns [`Error::InvalidExpiryHeight`]
    /// if the selected version is V7 and `expiry_height` exceeds the ZIP 248 limit.
    pub fn new(
        consensus_branch_id: u32,
        expiry_height: u32,
        coin_type: u32,
        sapling_anchor: Option<[u8; 32]>,
        orchard_anchor: Option<[u8; 32]>,
    ) -> Result<Self, Error> {
        let branch_id = consensus_branch_id_for_pczt(consensus_branch_id)?;
        let (tx_version, version_group_id) = match branch_id {
            // Pre-NU5 branches are rejected by `consensus_branch_id_for_pczt`; NU5
            // through NU6.2 use the v5 transaction format.
            BranchId::Sprout
            | BranchId::Overwinter
            | BranchId::Sapling
            | BranchId::Blossom
            | BranchId::Heartwood
            | BranchId::Canopy
            | BranchId::Nu5
            | BranchId::Nu6
            | BranchId::Nu6_1
            | BranchId::Nu6_2 => (V5_TX_VERSION, V5_VERSION_GROUP_ID),
            BranchId::Nu6_3 | BranchId::Nu7 | BranchId::Nu8 => (V6_TX_VERSION, V6_VERSION_GROUP_ID),
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => {
                validate_v7_expiry_height(BlockHeight::from_u32(expiry_height))?;
                (V7_TX_VERSION, V7_VERSION_GROUP_ID)
            }
        };

        Ok(Self {
            tx_version,
            version_group_id,
            consensus_branch_id: branch_id,
            fallback_lock_time: None,
            expiry_height,
            #[cfg(feature = "unstable-pczt-v3")]
            fee: Zatoshis::ZERO,
            #[cfg(feature = "unstable-pczt-v3")]
            zip233_amount: Zatoshis::ZERO,
            coin_type,
            orchard_flags: ORCHARD_SPENDS_AND_OUTPUTS_ENABLED,
            ironwood_flags: crate::orchard::IRONWOOD_SPENDS_OUTPUTS_AND_CROSS_ADDRESS_ENABLED,
            sapling_anchor,
            orchard_anchor,
            ironwood_anchor: None,
        })
    }

    /// Creates a V7 PCZT for `consensus_branch_id` with the given expiry height
    /// and ZIP 44 coin type. Shielded anchors are initially absent.
    ///
    /// Checks no activation height; use [`Self::new_v7_at`] when it is known.
    /// Serializing the resulting PCZT requires `unstable-pczt-v3`; see
    /// [`Pczt::serialize`](crate::Pczt::serialize).
    ///
    /// Returns [`Error::UnsupportedConsensusBranchId`] for a branch before V5,
    /// [`Error::V7NotActivated`] for any other incompatible branch, or
    /// [`Error::InvalidExpiryHeight`] for an expiry height above the ZIP 248 limit.
    pub fn new_v7(
        consensus_branch_id: BranchId,
        expiry_height: BlockHeight,
        coin_type: u32,
    ) -> Result<Self, Error> {
        // Both conversions to the legacy constructor's wire-format integers are lossless.
        let creator = Self::new(
            consensus_branch_id.into(),
            expiry_height.into(),
            coin_type,
            None,
            None,
        )?;
        if !creator.consensus_branch_id.supports_v7_transactions() {
            return Err(Error::V7NotActivated);
        }
        validate_v7_expiry_height(expiry_height)?;
        Ok(Self {
            tx_version: V7_TX_VERSION,
            version_group_id: V7_VERSION_GROUP_ID,
            ..creator
        })
    }

    /// Creates a V7 PCZT for a network and target inclusion height.
    ///
    /// Selects the consensus branch at `target_height` and requires V7 activation
    /// there. The coin type comes from `params`, and shielded anchors are initially absent.
    /// Serializing the resulting PCZT requires `unstable-pczt-v3`; see
    /// [`Pczt::serialize`](crate::Pczt::serialize).
    ///
    /// Returns [`Error::V7NotActivated`] if V7 is unavailable at `target_height`,
    /// or [`Error::InvalidExpiryHeight`] if the expiry height exceeds the ZIP 248 limit.
    pub fn new_v7_at<P: Parameters>(
        params: &P,
        target_height: BlockHeight,
        expiry_height: BlockHeight,
    ) -> Result<Self, Error> {
        let branch = BranchId::for_height(params, target_height);
        if !branch.supports_v7_transactions() {
            return Err(Error::V7NotActivated);
        }
        Self::new_v7(branch, expiry_height, params.coin_type())
    }

    /// Sets the encoded Sapling anchor for the PCZT.
    pub fn with_sapling_anchor(mut self, anchor: [u8; 32]) -> Self {
        self.sapling_anchor = Some(anchor);
        self
    }

    /// Sets the encoded Orchard anchor for the PCZT.
    pub fn with_orchard_anchor(mut self, anchor: [u8; 32]) -> Self {
        self.orchard_anchor = Some(anchor);
        self
    }

    /// Returns the bundle version in effect for the given Orchard-protocol value pool
    /// under this Creator's consensus branch ID, or `None` if the pool is not
    /// supported under that branch.
    #[cfg(feature = "orchard")]
    fn bundle_version(&self, pool: orchard::ValuePool) -> Option<orchard::bundle::BundleVersion> {
        self.consensus_branch_id
            .orchard_protocol_revision()
            .and_then(|revision| bundle_version_for_revision(revision, pool))
    }

    pub fn with_fallback_lock_time(mut self, fallback: u32) -> Self {
        self.fallback_lock_time = Some(fallback);
        self
    }

    /// Sets the explicit transaction fee and ZIP 233 amount.
    ///
    /// Returns [`Error::V7Required`] unless this Creator creates a V7 transaction.
    /// The amounts default to zero. The IO Finalizer checks their balance against
    /// the completed bundles.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn with_v7_amounts(
        mut self,
        fee: Zatoshis,
        zip233_amount: Zatoshis,
    ) -> Result<Self, Error> {
        if self.tx_version != V7_TX_VERSION {
            return Err(Error::V7Required);
        }
        self.fee = fee;
        self.zip233_amount = zip233_amount;
        Ok(self)
    }

    /// Sets the Orchard flags for the PCZT.
    ///
    /// The flags are validated against, and encoded under, the Orchard bundle
    /// version implied by the consensus branch ID passed to the constructor ([`Creator::new`] or `Creator::new_v7`)
    /// (which also fixes the note-plaintext version).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnrepresentableOrchardFlags`] if `flags` cannot be encoded
    /// under that bundle version (e.g. cross-address-enabled flags under a
    /// post-NU6.3 Orchard version, or cross-address-disabled flags under a pre-NU6.3
    /// Orchard version).
    #[cfg(feature = "orchard")]
    pub fn with_orchard_flags(
        mut self,
        orchard_flags: orchard::bundle::Flags,
    ) -> Result<Self, Error> {
        self.orchard_flags = orchard_flags
            .to_byte(
                self.bundle_version(orchard::ValuePool::Orchard)
                    .expect("`Creator::new` rejects branches that predate NU5"),
            )
            .ok_or(Error::UnrepresentableOrchardFlags)?;
        Ok(self)
    }

    /// Sets the Ironwood anchor for the PCZT.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IronwoodNotSupported`] if the transaction version implied by
    /// the consensus branch ID passed to the constructor ([`Creator::new`] or `Creator::new_v7`) does not carry an Ironwood
    /// bundle.
    pub fn with_ironwood_anchor(mut self, ironwood_anchor: [u8; 32]) -> Result<Self, Error> {
        let supports_ironwood = matches!(self.tx_version, V6_TX_VERSION | V7_TX_VERSION);
        if !supports_ironwood {
            return Err(Error::IronwoodNotSupported);
        }
        self.ironwood_anchor = Some(ironwood_anchor);
        Ok(self)
    }

    /// Sets the Ironwood flags for the PCZT.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IronwoodNotSupported`] if the transaction version implied by
    /// the consensus branch ID passed to the constructor ([`Creator::new`] or `Creator::new_v7`) does not carry an Ironwood
    /// bundle, or [`Error::UnrepresentableOrchardFlags`] if `flags` cannot be encoded
    /// under the Ironwood bundle version.
    #[cfg(feature = "orchard")]
    pub fn with_ironwood_flags(
        mut self,
        ironwood_flags: orchard::bundle::Flags,
    ) -> Result<Self, Error> {
        self.ironwood_flags = ironwood_flags
            .to_byte(
                self.bundle_version(orchard::ValuePool::Ironwood)
                    .ok_or(Error::IronwoodNotSupported)?,
            )
            .ok_or(Error::UnrepresentableOrchardFlags)?;
        Ok(self)
    }

    /// Builds the initial PCZT.
    ///
    /// # Errors
    ///
    /// Returns [`Error::AnchorRequiredForV5`] if this Creator describes a v5
    /// transaction and either the Sapling anchor is missing from a bundle with
    /// spends, or the Orchard anchor is missing from a bundle with actions.
    pub fn build(self) -> Result<Pczt, Error> {
        let sapling = crate::sapling::Bundle {
            spends: vec![],
            outputs: vec![],
            value_sum: 0,
            anchor: self.sapling_anchor,
            bsk: None,
        };
        let orchard = OrchardBundle {
            actions: vec![],
            flags: self.orchard_flags,
            value_sum: (0, false),
            anchor: self.orchard_anchor,
            // The note-plaintext version is determined by the Orchard bundle version.
            #[cfg(feature = "orchard")]
            note_version: self
                .bundle_version(orchard::ValuePool::Orchard)
                .expect("`Creator::new` rejects branches that predate NU5")
                .note_version(),
            #[cfg(not(feature = "orchard"))]
            note_version: crate::orchard::NoteVersion::V2,
            zkproof: None,
            bsk: None,
        };

        if self.tx_version == V5_TX_VERSION
            && ((sapling.anchor.is_none() && !sapling.spends.is_empty())
                || (orchard.anchor.is_none() && !orchard.actions.is_empty()))
        {
            return Err(Error::AnchorRequiredForV5);
        }

        Ok(Pczt {
            global: crate::common::Global {
                tx_version: self.tx_version,
                version_group_id: self.version_group_id,
                consensus_branch_id: self.consensus_branch_id.into(),
                fallback_lock_time: self.fallback_lock_time,
                expiry_height: self.expiry_height,
                #[cfg(feature = "unstable-pczt-v3")]
                fee: explicit_fee(self.tx_version, self.fee),
                #[cfg(feature = "unstable-pczt-v3")]
                zip233_amount: self.zip233_amount,
                coin_type: self.coin_type,
                tx_modifiable: INITIAL_TX_MODIFIABLE,
                proprietary: BTreeMap::new(),
            },
            transparent: crate::transparent::Bundle {
                inputs: vec![],
                outputs: vec![],
                pq_inputs: vec![],
                pq_outputs: vec![],
            },
            sapling,
            orchard,
            ironwood: OrchardBundle {
                flags: self.ironwood_flags,
                anchor: self.ironwood_anchor,
                ..crate::orchard::EMPTY_IRONWOOD
            },
        })
    }

    /// Builds a PCZT from the output of a [`Builder`].
    ///
    /// Returns an error for a transaction version a PCZT cannot carry, explicit
    /// amounts the PCZT would lose, PQ data in a pre-V7 transaction, an
    /// unsupported PQ format or scheme, V7 on an incompatible branch or with
    /// an invalid expiry height, a V7 transparent input requesting a non-ALL
    /// sighash, or a PCZT violating a transaction-wide invariant.
    ///
    /// [`Builder`]: zcash_primitives::transaction::builder::Builder
    #[cfg(feature = "zcp-builder")]
    pub fn build_from_parts<P: zcash_protocol::consensus::Parameters>(
        parts: zcash_primitives::transaction::builder::PcztParts<P>,
    ) -> Result<Pczt, Error> {
        // Only the v3 encoding of a V7 transaction carries explicit amounts.
        if parts.has_nonzero_explicit_amounts()
            && (cfg!(not(feature = "unstable-pczt-v3"))
                || parts.version != zcash_primitives::transaction::TxVersion::V7)
        {
            return Err(Error::UnrepresentableAmounts);
        }
        let tx_version = match parts.version {
            zcash_primitives::transaction::TxVersion::Sprout(_)
            | zcash_primitives::transaction::TxVersion::V3
            | zcash_primitives::transaction::TxVersion::V4 => {
                return Err(Error::UnsupportedTxVersion);
            }
            zcash_primitives::transaction::TxVersion::V5 => V5_TX_VERSION,
            zcash_primitives::transaction::TxVersion::V6 => V6_TX_VERSION,
            zcash_primitives::transaction::TxVersion::V7 => V7_TX_VERSION,
        };
        if tx_version == V7_TX_VERSION {
            if !parts.consensus_branch_id.supports_v7_transactions() {
                return Err(Error::V7NotActivated);
            }
            validate_v7_expiry_height(parts.expiry_height)?;
        }
        if let Some(bundle) = &parts.transparent {
            if tx_version != V7_TX_VERSION
                && (!bundle.pq_inputs().is_empty() || !bundle.pq_outputs().is_empty())
            {
                return Err(Error::PqRequiresV7);
            }
            for (format, scheme) in bundle
                .pq_inputs()
                .iter()
                .map(|input| (*input.format(), *input.scheme()))
                .chain(
                    bundle
                        .pq_outputs()
                        .iter()
                        .map(|output| (*output.format(), *output.scheme())),
                )
            {
                if format != ::transparent::bundle::pq::Format::V0 {
                    return Err(Error::UnsupportedPqFormat(format));
                }
                if scheme != ::transparent::bundle::pq::Scheme::BONSAI {
                    return Err(Error::UnsupportedPqScheme(scheme));
                }
            }
        }

        // Spends and outputs not modifiable.
        let mut tx_modifiable = 0b0000_0000;
        // Check if any input is using `SIGHASH_SINGLE` (with or without `ANYONECANPAY`).
        if parts.transparent.as_ref().is_some_and(|bundle| {
            bundle.inputs().iter().any(|input| {
                (input.sighash_type().encode() & !SIGHASH_ANYONECANPAY) == SIGHASH_SINGLE
            })
        }) {
            tx_modifiable |= FLAG_HAS_SIGHASH_SINGLE;
        }
        #[cfg(feature = "unstable-pczt-v3")]
        let (fee, zip233_amount) = (parts.fee(), parts.zip233_amount());
        let pczt = Pczt {
            global: crate::common::Global {
                tx_version,
                version_group_id: parts.version.version_group_id(),
                consensus_branch_id: parts.consensus_branch_id.into(),
                fallback_lock_time: Some(parts.lock_time),
                expiry_height: parts.expiry_height.into(),
                #[cfg(feature = "unstable-pczt-v3")]
                fee: explicit_fee(tx_version, fee),
                #[cfg(feature = "unstable-pczt-v3")]
                zip233_amount,
                coin_type: parts.params.network_type().coin_type(),
                tx_modifiable,
                proprietary: BTreeMap::new(),
            },
            transparent: parts
                .transparent
                .map(crate::transparent::Bundle::serialize_from)
                .unwrap_or(crate::transparent::EMPTY_BUNDLE),
            sapling: parts
                .sapling
                .map(crate::sapling::Bundle::serialize_from)
                .unwrap_or(crate::sapling::EMPTY_BUNDLE),
            orchard: parts
                .orchard
                .map(OrchardBundle::serialize_from)
                .unwrap_or(crate::orchard::EMPTY_ORCHARD),
            ironwood: parts
                .ironwood
                .map(OrchardBundle::serialize_from)
                .unwrap_or(crate::orchard::EMPTY_IRONWOOD),
        };
        pczt.validate_v7_sighashes()
            .map_err(|_| Error::UnsupportedSighashType)?;
        pczt.validate().map_err(Error::InvalidPczt)?;
        Ok(pczt)
    }
}

#[cfg(test)]
mod tests {
    use zcash_protocol::{
        consensus::BranchId,
        constants::{V5_TX_VERSION, V5_VERSION_GROUP_ID, V6_TX_VERSION, V6_VERSION_GROUP_ID},
    };
    use zcash_protocol::{
        consensus::{BlockHeight, NetworkConstants},
        constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID},
        local_consensus::LocalNetwork,
    };

    use super::{Creator, Error};

    #[cfg(feature = "zcp-builder")]
    use {
        ::transparent::{
            builder::{PqInputInfo, TransparentBuilder},
            bundle::{OutPoint, pq},
        },
        zcash_primitives::transaction::{TxVersion, builder::PcztParts},
        zcash_protocol::value::Zatoshis,
        zcash_script::script,
    };

    #[cfg(all(feature = "zcp-builder", not(feature = "unstable-pczt-v3")))]
    use {
        crate::testing::arb_funding,
        proptest::prelude::*,
        zcash_primitives::transaction::{builder::Error as BuilderError, fees::zip317},
    };

    #[cfg(all(feature = "zcp-builder", not(feature = "unstable-pczt-v3")))]
    proptest! {
        /// With only the primitives-side feature, nonzero explicit amounts either never
        /// reach the Creator or are refused by it; they are never dropped.
        #[test]
        fn independent_primitives_feature_cannot_drop_explicit_amounts(
            funding in arb_funding(),
        ) {
            match funding
                .builder(false)
                .build_for_pczt(funding.rng(), &zip317::FeeRule::standard())
            {
                // The primitives-side feature can be enabled independently of this crate.
                Ok(result) => {
                    prop_assert!(result.pczt_parts.has_nonzero_explicit_amounts());
                    prop_assert!(matches!(
                        Creator::build_from_parts(result.pczt_parts),
                        Err(Error::UnrepresentableAmounts)
                    ));
                }
                Err(BuilderError::Zip233UnsupportedByPczt) => {}
                result => prop_assert!(false, "unexpected builder result: {result:?}"),
            }
        }
    }

    #[test]
    fn tx_version_follows_branch() {
        let pczt = Creator::new(
            BranchId::Nu6_2.into(),
            10_000_000,
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(pczt.global.tx_version, V5_TX_VERSION);
        assert_eq!(pczt.global.version_group_id, V5_VERSION_GROUP_ID);

        let pczt = Creator::new(
            BranchId::Nu6_3.into(),
            10_000_000,
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(pczt.global.tx_version, V6_TX_VERSION);
        assert_eq!(pczt.global.version_group_id, V6_VERSION_GROUP_ID);

        // V6 is the oldest format that supports every current pool, so it
        // is the default even under NU8.
        let pczt = Creator::new(
            BranchId::Nu8.into(),
            10_000_000,
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(pczt.global.tx_version, V6_TX_VERSION);
        assert_eq!(pczt.global.version_group_id, V6_VERSION_GROUP_ID);

        let pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(10_000_000), 133)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(pczt.global.tx_version, V7_TX_VERSION);
        assert_eq!(pczt.global.version_group_id, V7_VERSION_GROUP_ID);
        assert!(pczt.sapling.anchor.is_none());
        assert!(pczt.orchard.anchor.is_none());
    }

    #[test]
    fn v7_creation_sets_sapling_anchor() {
        let anchor = [0x17; 32];
        let pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(100), 133)
            .unwrap()
            .with_sapling_anchor(anchor)
            .build()
            .unwrap();
        assert_eq!(pczt.sapling.anchor, Some(anchor));
        assert!(pczt.orchard.anchor.is_none());
    }

    #[test]
    fn v7_creation_sets_orchard_anchor() {
        let anchor = [0x29; 32];
        let pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(100), 133)
            .unwrap()
            .with_orchard_anchor(anchor)
            .build()
            .unwrap();
        assert_eq!(pczt.orchard.anchor, Some(anchor));
        assert!(pczt.sapling.anchor.is_none());
    }

    #[test]
    fn v7_creation_rejects_pre_nu8_branches() {
        let expiry = BlockHeight::from_u32(100);
        assert!(matches!(
            Creator::new_v7(BranchId::Canopy, expiry, 133),
            Err(Error::UnsupportedConsensusBranchId)
        ));
        for branch in [
            BranchId::Nu5,
            BranchId::Nu6,
            BranchId::Nu6_1,
            BranchId::Nu6_2,
            BranchId::Nu6_3,
            BranchId::Nu7,
        ] {
            assert!(matches!(
                Creator::new_v7(branch, expiry, 133),
                Err(Error::V7NotActivated)
            ));
        }
    }

    #[test]
    fn v7_creation_preserves_branch_and_expiry() {
        let branches = core::iter::once(BranchId::Nu8);
        #[cfg(zcash_unstable = "nutachyon")]
        let branches = branches.chain(core::iter::once(BranchId::NuTachyon));
        for branch in branches {
            for expiry in [
                BlockHeight::from_u32(0),
                zcash_protocol::consensus::MAX_TX_EXPIRY_HEIGHT,
            ] {
                let pczt = Creator::new_v7(branch, expiry, 133)
                    .unwrap()
                    .build()
                    .unwrap();
                assert_eq!(pczt.global.consensus_branch_id, u32::from(branch));
                assert_eq!(pczt.global.expiry_height, u32::from(expiry));
                assert_eq!(pczt.global.tx_version, V7_TX_VERSION);
                assert_eq!(pczt.global.version_group_id, V7_VERSION_GROUP_ID);
            }
        }
    }

    #[test]
    fn v7_creation_uses_target_height_not_expiry() {
        let canopy = BlockHeight::from_u32(1);
        let nu5 = Some(canopy + 1);
        let nu8 = BlockHeight::from_u32(100);
        #[cfg(zcash_unstable = "nutachyon")]
        let nu_tachyon = nu8 + 2;
        let params = LocalNetwork {
            overwinter: Some(canopy),
            sapling: Some(canopy),
            blossom: Some(canopy),
            heartwood: Some(canopy),
            canopy: Some(canopy),
            nu5,
            nu6: nu5,
            nu6_1: nu5,
            nu6_2: nu5,
            nu6_3: nu5,
            nu7: nu5,
            nu8: Some(nu8),
            #[cfg(zcash_unstable = "nutachyon")]
            nu_tachyon: Some(nu_tachyon),
        };
        let supported_heights = [(nu8, BranchId::Nu8), (nu8 + 1, BranchId::Nu8)].into_iter();
        #[cfg(zcash_unstable = "nutachyon")]
        let supported_heights =
            supported_heights.chain(core::iter::once((nu_tachyon, BranchId::NuTachyon)));
        for expiry in [0, 10_000].map(BlockHeight::from_u32) {
            for target in [canopy, nu8 - 1] {
                assert!(matches!(
                    Creator::new_v7_at(&params, target, expiry),
                    Err(Error::V7NotActivated),
                ));
            }
            for (height, branch) in supported_heights.clone() {
                let pczt = Creator::new_v7_at(&params, height, expiry)
                    .unwrap()
                    .build()
                    .unwrap();
                assert_eq!(pczt.global.consensus_branch_id, u32::from(branch));
                assert_eq!(pczt.global.expiry_height, u32::from(expiry));
                assert_eq!(pczt.global.coin_type, params.coin_type());
            }
        }
    }

    #[cfg(zcash_unstable = "nutachyon")]
    #[test]
    fn nutachyon_defaults_to_v7() {
        let pczt = Creator::new(
            BranchId::NuTachyon.into(),
            u32::from(zcash_protocol::consensus::MAX_TX_EXPIRY_HEIGHT),
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(pczt.global.tx_version, V7_TX_VERSION);
        assert_eq!(pczt.global.version_group_id, V7_VERSION_GROUP_ID);

        assert!(matches!(
            Creator::new(
                BranchId::NuTachyon.into(),
                u32::from(zcash_protocol::consensus::MAX_TX_EXPIRY_HEIGHT) + 1,
                133,
                Some([0; 32]),
                Some([0; 32])
            ),
            Err(Error::InvalidExpiryHeight)
        ));
    }

    #[test]
    fn optional_anchors_are_supported_for_empty_bundles() {
        let pczt = Creator::new(BranchId::Nu6_2.into(), 10_000_000, 133, None, Some([0; 32]))
            .unwrap()
            .build()
            .unwrap();
        assert!(pczt.sapling.anchor.is_none());
        assert_eq!(pczt.orchard.anchor, Some([0; 32]));

        let pczt = Creator::new(BranchId::Nu6_2.into(), 10_000_000, 133, Some([0; 32]), None)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(pczt.sapling.anchor, Some([0; 32]));
        assert!(pczt.orchard.anchor.is_none());

        let pczt = Creator::new(BranchId::Nu6_3.into(), 10_000_000, 133, None, None)
            .unwrap()
            .build()
            .unwrap();

        assert!(pczt.sapling.anchor.is_none());
        assert!(pczt.orchard.anchor.is_none());
    }

    #[test]
    fn ironwood_anchor_requires_v6() {
        assert!(matches!(
            Creator::new(
                BranchId::Nu6_2.into(),
                10_000_000,
                133,
                Some([0; 32]),
                Some([0; 32])
            )
            .unwrap()
            .with_ironwood_anchor([1; 32]),
            Err(Error::IronwoodNotSupported)
        ));

        let pczt = Creator::new(
            BranchId::Nu6_3.into(),
            10_000_000,
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .with_ironwood_anchor([1; 32])
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(pczt.ironwood.anchor, Some([1; 32]));
    }

    #[cfg(feature = "zcp-builder")]
    #[test]
    fn from_parts_preserves_pq_lists_and_rejects_v6() {
        let height = BlockHeight::from_u32(100);
        let params = LocalNetwork {
            overwinter: Some(height),
            sapling: Some(height),
            blossom: Some(height),
            heartwood: Some(height),
            canopy: Some(height),
            nu5: Some(height),
            nu6: Some(height),
            nu6_1: Some(height),
            nu6_2: Some(height),
            nu6_3: Some(height),
            nu7: Some(height),
            nu8: Some(height),
            #[cfg(zcash_unstable = "nutachyon")]
            nu_tachyon: None,
        };
        let body = script::Code(vec![0]);
        let coin = pq::Output::new(
            Zatoshis::ZERO,
            pq::Scheme::BONSAI,
            pq::Commitment::from_body(&body.0),
        );
        let outpoint = OutPoint::new([5; 32], 2);
        let parts = |version, branch| {
            let mut transparent = TransparentBuilder::empty();
            transparent.add_pq_input(
                PqInputInfo::from_parts(outpoint.clone(), coin.clone(), body.clone()).unwrap(),
            );
            transparent.add_pq_output(coin.clone());
            PcztParts::from_parts(
                params.clone(),
                version,
                branch,
                0,
                height,
                transparent.build_for_pczt().unwrap(),
                None,
                None,
                None,
            )
        };
        assert!(matches!(
            Creator::build_from_parts(parts(TxVersion::V6, BranchId::Nu8)),
            Err(Error::PqRequiresV7)
        ));
        assert!(matches!(
            Creator::build_from_parts(parts(TxVersion::V7, BranchId::Nu7)),
            Err(Error::V7NotActivated)
        ));
        let pczt = Creator::build_from_parts(parts(TxVersion::V7, BranchId::Nu8)).unwrap();
        assert_eq!(pczt.global.tx_version, V7_TX_VERSION);
        assert!(pczt.transparent.inputs.is_empty());
        assert!(pczt.transparent.outputs.is_empty());
        assert_eq!(pczt.transparent.pq_inputs.len(), 1);
        assert_eq!(pczt.transparent.pq_outputs.len(), 1);
        let input = &pczt.transparent.pq_inputs[0];
        assert_eq!(input.prevout_txid, *outpoint.hash());
        assert_eq!(input.prevout_index, outpoint.n());
        assert_eq!(input.value, 0);
        assert_eq!(input.scheme, pq::Scheme::BONSAI.to_byte());
        assert_eq!(input.commitment, *coin.commitment().as_bytes());
        assert_eq!(input.body.as_deref(), Some(body.0.as_slice()));
        let output = &pczt.transparent.pq_outputs[0];
        assert_eq!(output.value, 0);
        assert_eq!(output.scheme, pq::Scheme::BONSAI.to_byte());
        assert_eq!(output.commitment, *coin.commitment().as_bytes());
        assert!(output.body.is_none());
    }
}
