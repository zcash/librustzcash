//! The Updater role (anyone can contribute).
//!
//! - Adds information necessary for subsequent entities to proceed, such as key paths
//!   for signing spends.

use alloc::{string::String, vec::Vec};

use crate::{Pczt, common::Global};

#[cfg(any(feature = "sapling", feature = "orchard"))]
use crate::common::AnchorRequirement;

#[cfg(any(feature = "sapling", feature = "orchard"))]
use zcash_protocol::{
    consensus::BranchId,
    constants::{V6_TX_VERSION, V6_VERSION_GROUP_ID, V7_TX_VERSION, V7_VERSION_GROUP_ID},
};

#[cfg(feature = "orchard")]
mod orchard;
#[cfg(feature = "orchard")]
pub use orchard::OrchardError;

#[cfg(feature = "sapling")]
mod sapling;
#[cfg(feature = "sapling")]
pub use sapling::SaplingError;

#[cfg(feature = "transparent")]
mod transparent;
#[cfg(feature = "transparent")]
pub use transparent::TransparentError;

pub struct Updater {
    pczt: Pczt,
}

impl Updater {
    /// Instantiates the Updater role with the given PCZT.
    ///
    /// Returns an error for repeated transparent outpoints or invalid modification flags.
    pub fn new(pczt: Pczt) -> Result<Self, crate::ValidationError> {
        pczt.validate()?;
        Ok(Self { pczt })
    }

    /// Updates the global transaction details with information in the given closure.
    pub fn update_global_with<F>(self, f: F) -> Self
    where
        F: FnOnce(GlobalUpdater<'_>),
    {
        let Pczt {
            mut global,
            transparent,
            sapling,
            orchard,
            ironwood,
        } = self.pczt;

        f(GlobalUpdater(&mut global));

        Self {
            pczt: Pczt {
                global,
                transparent,
                sapling,
                orchard,
                ironwood,
            },
        }
    }

    /// Sets the Sapling bundle anchor.
    ///
    /// This may be called after shielded signatures have been added for
    /// transaction formats that do not commit shielded signatures to anchors.
    /// Sapling spend proofs depend on the anchor, so this must be called before
    /// proof creation for Sapling spends.
    ///
    /// Replacing the anchor clears the bundle's spend proofs; setting the current
    /// anchor again keeps them. Returns an error for an unsupported transaction format
    /// or if a present witness cannot be verified against the anchor.
    #[cfg(feature = "sapling")]
    pub fn set_sapling_anchor(
        mut self,
        anchor: ::sapling::Anchor,
    ) -> Result<Self, AnchorUpdateError> {
        ensure_anchor_update_supported(&self.pczt.global)?;
        let anchor = Some(anchor.to_bytes());
        if self.pczt.sapling.anchor != anchor {
            self.pczt.sapling.anchor = anchor;
            for spend in &mut self.pczt.sapling.spends {
                spend.zkproof = None;
            }
        }
        check_sapling_witnesses(&self.pczt.sapling)?;
        Ok(self)
    }

    /// Sets the Orchard bundle anchor.
    ///
    /// This may be called after shielded signatures have been added for
    /// transaction formats that do not commit shielded signatures to anchors.
    /// Orchard proofs depend on the anchor, so this must be called before proof
    /// creation.
    ///
    /// Replacing the anchor clears the bundle's proof; setting the current anchor
    /// again keeps it. Returns an error for an unsupported transaction format or if a
    /// present witness cannot be verified against the anchor.
    #[cfg(feature = "orchard")]
    pub fn set_orchard_anchor(
        mut self,
        anchor: ::orchard::Anchor,
    ) -> Result<Self, AnchorUpdateError> {
        set_orchard_protocol_anchor(
            &mut self.pczt.orchard,
            &self.pczt.global,
            ::orchard::ValuePool::Orchard,
            anchor,
        )?;
        Ok(self)
    }

    /// Sets the Ironwood bundle anchor.
    ///
    /// This may be called after shielded signatures have been added for
    /// transaction formats that do not commit shielded signatures to anchors.
    /// Ironwood proofs depend on the anchor, so this must be called before proof
    /// creation.
    ///
    /// Replacing the anchor clears the bundle's proof; setting the current anchor
    /// again keeps it. Returns an error for an unsupported transaction format or if a
    /// present witness cannot be verified against the anchor.
    #[cfg(feature = "orchard")]
    pub fn set_ironwood_anchor(
        mut self,
        anchor: ::orchard::Anchor,
    ) -> Result<Self, AnchorUpdateError> {
        set_orchard_protocol_anchor(
            &mut self.pczt.ironwood,
            &self.pczt.global,
            ::orchard::ValuePool::Ironwood,
            anchor,
        )?;
        Ok(self)
    }

    /// Sets spend witnesses for Sapling spends by spend index.
    ///
    /// This may be called after shielded signatures have been added. Sapling
    /// spend proofs depend on the witnesses, so this must be called before proof
    /// creation for the updated spends.
    ///
    /// Each witness also sets the spend's `position`.
    ///
    /// Returns an error if any witness references a spend index that does not
    /// exist, a target spend proof is already present, a witness is for a note
    /// position other than the one that the spend's `position` or its present
    /// witness holds, or a present witness cannot be verified against the bundle's
    /// anchor.
    #[cfg(feature = "sapling")]
    pub fn set_sapling_spend_witnesses(
        mut self,
        witnesses: impl IntoIterator<Item = (usize, ::sapling::MerklePath)>,
    ) -> Result<Self, SpendWitnessUpdateError> {
        set_sapling_spend_witnesses(&mut self.pczt.sapling.spends, witnesses)?;
        check_sapling_witnesses(&self.pczt.sapling)?;

        Ok(self)
    }

    /// Sets spend witnesses for Orchard actions by action index.
    ///
    /// This may be called after shielded signatures have been added. Orchard
    /// proofs depend on the witnesses, so this must be called before proof
    /// creation.
    ///
    /// Returns an error if any witness references an action index that does not
    /// exist, if the Orchard bundle is not using Orchard note plaintexts, or if
    /// an Orchard proof is already present. Present witnesses must verify against
    /// the bundle's anchor when it is set.
    #[cfg(feature = "orchard")]
    pub fn set_orchard_spend_witnesses(
        mut self,
        witnesses: impl IntoIterator<Item = (usize, ::orchard::tree::MerklePath)>,
    ) -> Result<Self, SpendWitnessUpdateError> {
        if self.pczt.orchard.note_version != crate::orchard::NoteVersion::V2 {
            return Err(SpendWitnessUpdateError::UnexpectedNoteVersion);
        }
        ensure_no_orchard_proof_for_witness(&self.pczt.orchard)?;
        set_orchard_spend_witnesses(&mut self.pczt.orchard.actions, witnesses)?;
        check_orchard_witnesses(
            &self.pczt.orchard,
            &self.pczt.global,
            ::orchard::ValuePool::Orchard,
        )?;

        Ok(self)
    }

    /// Sets spend witnesses for Ironwood actions by action index.
    ///
    /// This may be called after shielded signatures have been added. Ironwood
    /// proofs depend on the witnesses, so this must be called before proof
    /// creation.
    ///
    /// Returns an error if any witness references an action index that does not
    /// exist, if the Ironwood bundle is not using Ironwood note plaintexts, or if
    /// an Ironwood proof is already present. Present witnesses must verify against
    /// the bundle's anchor when it is set.
    #[cfg(feature = "orchard")]
    pub fn set_ironwood_spend_witnesses(
        mut self,
        witnesses: impl IntoIterator<Item = (usize, ::orchard::tree::MerklePath)>,
    ) -> Result<Self, SpendWitnessUpdateError> {
        if self.pczt.ironwood.note_version != crate::orchard::NoteVersion::V3 {
            return Err(SpendWitnessUpdateError::UnexpectedNoteVersion);
        }
        ensure_no_orchard_proof_for_witness(&self.pczt.ironwood)?;
        set_orchard_spend_witnesses(&mut self.pczt.ironwood.actions, witnesses)?;
        check_orchard_witnesses(
            &self.pczt.ironwood,
            &self.pczt.global,
            ::orchard::ValuePool::Ironwood,
        )?;

        Ok(self)
    }

    /// Adds origins to the request for post-quantum public keys that the PCZT holds.
    ///
    /// - Preconditions: none.
    /// - Inputs: `origins` holds the origins to request. An origin that the PCZT already
    ///   requests has no effect.
    /// - Outputs: the Updater, or one of these errors:
    ///   - [`Error::InvalidOrigin`] if the coin type of an origin in `origins`, or of an
    ///     origin that the PCZT already requests, is not the coin type of the PCZT;
    ///   - [`Error::MalformedRequest`] if the PCZT holds a malformed request;
    ///   - [`Error::TooManyOrigins`] if the PCZT would request more origins than the
    ///     [`pq_key_request`] module supports.
    /// - Side effects: none.
    ///
    /// [`Error::InvalidOrigin`]: crate::pq_key_request::Error::InvalidOrigin
    /// [`Error::MalformedRequest`]: crate::pq_key_request::Error::MalformedRequest
    /// [`Error::TooManyOrigins`]: crate::pq_key_request::Error::TooManyOrigins
    /// [`pq_key_request`]: crate::pq_key_request
    #[cfg(feature = "pq-key-request")]
    pub fn request_pq_keys(
        mut self,
        origins: impl IntoIterator<Item = crate::pq_key_request::RequestedPqKey>,
    ) -> Result<Self, crate::pq_key_request::Error> {
        crate::pq_key_request::add_requests(&mut self.pczt.global, origins)?;
        Ok(self)
    }

    /// Finishes the Updater role, returning the updated PCZT.
    pub fn finish(self) -> Pczt {
        self.pczt
    }
}

/// Sets an Orchard-protocol bundle's anchor, clears its proof if this replaces the
/// anchor, and verifies its present witnesses against the anchor.
#[cfg(feature = "orchard")]
fn set_orchard_protocol_anchor(
    bundle: &mut crate::orchard::Bundle,
    global: &Global,
    pool: ::orchard::ValuePool,
    anchor: ::orchard::Anchor,
) -> Result<(), AnchorUpdateError> {
    ensure_anchor_update_supported(global)?;
    let anchor = Some(anchor.to_bytes());
    if bundle.anchor != anchor {
        bundle.anchor = anchor;
        bundle.zkproof = None;
    }
    check_orchard_witnesses(bundle, global, pool)?;
    Ok(())
}

/// A spend's serialized Merkle witness: its note position and authentication path.
#[cfg(any(feature = "sapling", feature = "orchard"))]
type Witness = Option<(u32, [[u8; 32]; 32])>;

/// Runs `check` if the witnesses `after` an update differ from the `before`
/// snapshot, so that an update leaving every witness unchanged is not re-verified.
#[cfg(any(feature = "sapling", feature = "orchard"))]
fn check_if_witnesses_changed(
    before: &[Witness],
    after: impl Iterator<Item = Witness>,
    check: impl FnOnce() -> Result<(), WitnessUpdateError>,
) -> Result<(), WitnessUpdateError> {
    if after.ne(before.iter().copied()) {
        check()
    } else {
        Ok(())
    }
}

#[cfg(feature = "orchard")]
fn ensure_no_orchard_proof_for_witness(
    bundle: &crate::orchard::Bundle,
) -> Result<(), SpendWitnessUpdateError> {
    if bundle.zkproof.is_some() {
        Err(SpendWitnessUpdateError::ProofAlreadyPresent)
    } else {
        Ok(())
    }
}

#[cfg(any(feature = "sapling", feature = "orchard"))]
fn ensure_anchor_update_supported(global: &Global) -> Result<(), AnchorUpdateError> {
    let supported_format = matches!(
        (global.tx_version, global.version_group_id),
        (V6_TX_VERSION, V6_VERSION_GROUP_ID) | (V7_TX_VERSION, V7_VERSION_GROUP_ID)
    );
    if !supported_format {
        return Err(AnchorUpdateError::UnsupportedTransactionFormat);
    }

    match BranchId::try_from(global.consensus_branch_id) {
        Ok(BranchId::Nu6_3 | BranchId::Nu7) if global.tx_version == V6_TX_VERSION => Ok(()),
        Ok(branch) if branch.supports_v7_transactions() => Ok(()),
        Ok(_) => Err(AnchorUpdateError::UnsupportedConsensusBranchId),
        Err(_) => Err(AnchorUpdateError::UnknownConsensusBranchId),
    }
}

#[cfg(feature = "sapling")]
fn set_sapling_spend_witnesses(
    spends: &mut [crate::sapling::Spend],
    witnesses: impl IntoIterator<Item = (usize, ::sapling::MerklePath)>,
) -> Result<(), SpendWitnessUpdateError> {
    for (spend_index, merkle_path) in witnesses {
        let spend = spends
            .get_mut(spend_index)
            .ok_or(SpendWitnessUpdateError::InvalidSpendIndex(spend_index))?;
        if spend.zkproof.is_some() {
            return Err(SpendWitnessUpdateError::ProofAlreadyPresent);
        }
        let position = u32::try_from(u64::from(merkle_path.position()))
            .map_err(|_| SpendWitnessUpdateError::PositionOutOfRange)?;
        if spend
            .note_position()
            .is_some_and(|note_position| note_position != position)
        {
            return Err(SpendWitnessUpdateError::MismatchedPosition(spend_index));
        }
        let mut auth_path = [[0; 32]; 32];
        for (target, node) in auth_path.iter_mut().zip(merkle_path.path_elems()) {
            *target = node.to_bytes();
        }
        spend.position = Some(position);
        spend.witness = Some((position, auth_path));
    }

    Ok(())
}

#[cfg(feature = "orchard")]
fn set_orchard_spend_witnesses(
    actions: &mut [crate::orchard::Action],
    witnesses: impl IntoIterator<Item = (usize, ::orchard::tree::MerklePath)>,
) -> Result<(), SpendWitnessUpdateError> {
    for (action_index, merkle_path) in witnesses {
        let action = actions
            .get_mut(action_index)
            .ok_or(SpendWitnessUpdateError::InvalidSpendIndex(action_index))?;
        action.spend.witness = Some((
            merkle_path.position(),
            merkle_path.auth_path().map(|node| node.to_bytes()),
        ));
    }

    Ok(())
}

/// An updater for a transparent PCZT output.
pub struct GlobalUpdater<'a>(&'a mut Global);

impl GlobalUpdater<'_> {
    /// Stores the given proprietary value at the given key.
    pub fn set_proprietary(&mut self, key: String, value: Vec<u8>) {
        self.0.proprietary.insert(key, value);
    }
}

/// Errors from checking a shielded bundle's present witnesses against its anchor.
#[cfg(any(feature = "sapling", feature = "orchard"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WitnessUpdateError {
    /// The bundle cannot be parsed for witness verification.
    InvalidBundle,
    /// A present witness cannot be verified against the bundle's anchor.
    InconsistentWitness,
}

#[cfg(any(feature = "sapling", feature = "orchard"))]
impl core::fmt::Display for WitnessUpdateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidBundle => f.write_str("bundle cannot be parsed for witness verification"),
            Self::InconsistentWitness => {
                f.write_str("witness cannot be verified against the anchor")
            }
        }
    }
}

#[cfg(any(feature = "sapling", feature = "orchard"))]
impl core::error::Error for WitnessUpdateError {}

#[cfg(feature = "sapling")]
fn check_sapling_witnesses(bundle: &crate::sapling::Bundle) -> Result<(), WitnessUpdateError> {
    if bundle.anchor.is_none() || bundle.spends.iter().all(|spend| spend.witness.is_none()) {
        return Ok(());
    }
    let parsed = bundle
        .clone()
        .into_parsed(AnchorRequirement::Required)
        .map_err(|_| WitnessUpdateError::InvalidBundle)?;
    crate::sapling::verify_witnesses_root_to_anchor(&parsed)
        .map_err(|_| WitnessUpdateError::InconsistentWitness)
}

#[cfg(feature = "orchard")]
fn check_orchard_witnesses(
    bundle: &crate::orchard::Bundle,
    global: &Global,
    pool: ::orchard::ValuePool,
) -> Result<(), WitnessUpdateError> {
    if bundle.anchor.is_none()
        || bundle
            .actions
            .iter()
            .all(|action| action.spend.witness.is_none())
    {
        return Ok(());
    }
    let parsed = match pool {
        ::orchard::ValuePool::Orchard => bundle.clone().into_parsed_with_version(
            crate::orchard::orchard_bundle_version(global)
                .ok_or(WitnessUpdateError::InvalidBundle)?,
            AnchorRequirement::Required,
        ),
        ::orchard::ValuePool::Ironwood => bundle
            .clone()
            .into_ironwood_parsed(AnchorRequirement::Required),
    }
    .map_err(|_| WitnessUpdateError::InvalidBundle)?;
    crate::orchard::verify_witnesses_root_to_anchor(&parsed)
        .map_err(|_| WitnessUpdateError::InconsistentWitness)
}

/// Errors that can occur while setting Sapling, Orchard, or Ironwood anchors.
#[cfg(any(feature = "sapling", feature = "orchard"))]
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnchorUpdateError {
    /// A present witness could not be verified against the requested anchor.
    Witness(WitnessUpdateError),
    /// The PCZT transaction format does not support this update.
    UnsupportedTransactionFormat,
    /// The PCZT's consensus branch ID is unrecognized.
    UnknownConsensusBranchId,
    /// The PCZT's consensus branch ID does not support this update.
    UnsupportedConsensusBranchId,
}

#[cfg(any(feature = "sapling", feature = "orchard"))]
impl core::fmt::Display for AnchorUpdateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AnchorUpdateError::Witness(error) => write!(f, "invalid witness: {error}"),
            AnchorUpdateError::UnsupportedTransactionFormat => {
                write!(
                    f,
                    "PCZT transaction format does not support shielded anchor updates"
                )
            }
            AnchorUpdateError::UnknownConsensusBranchId => {
                write!(f, "unknown consensus branch ID")
            }
            AnchorUpdateError::UnsupportedConsensusBranchId => {
                write!(
                    f,
                    "consensus branch ID does not support shielded anchor updates"
                )
            }
        }
    }
}

/// Errors that can occur while setting Sapling, Orchard, or Ironwood spend witnesses.
#[cfg(any(feature = "sapling", feature = "orchard"))]
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpendWitnessUpdateError {
    /// A present witness could not be verified against the bundle's anchor.
    Witness(WitnessUpdateError),
    /// The requested Sapling spend index or Orchard/Ironwood action index does not exist.
    InvalidSpendIndex(usize),
    /// The bundle already contains a proof that depends on the current witness.
    ProofAlreadyPresent,
    /// The witness position cannot be represented in the PCZT wire format.
    PositionOutOfRange,
    /// The witness for the Sapling spend at this index is for a note position other
    /// than the one that the spend's `position` or its present witness holds.
    MismatchedPosition(usize),
    /// The bundle's note-plaintext version does not match the pool being updated.
    UnexpectedNoteVersion,
}

#[cfg(any(feature = "sapling", feature = "orchard"))]
impl core::fmt::Display for SpendWitnessUpdateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SpendWitnessUpdateError::Witness(error) => write!(f, "invalid witness: {error}"),
            SpendWitnessUpdateError::InvalidSpendIndex(index) => {
                write!(f, "spend index {index} does not exist")
            }
            SpendWitnessUpdateError::ProofAlreadyPresent => {
                write!(f, "proof for target spend or bundle is already present")
            }
            SpendWitnessUpdateError::PositionOutOfRange => {
                write!(
                    f,
                    "witness position cannot be represented in the PCZT wire format"
                )
            }
            SpendWitnessUpdateError::MismatchedPosition(index) => {
                write!(
                    f,
                    "witness for Sapling spend {index} is for a different note position"
                )
            }
            SpendWitnessUpdateError::UnexpectedNoteVersion => {
                write!(
                    f,
                    "bundle note-plaintext version does not match the pool being updated"
                )
            }
        }
    }
}

#[cfg(any(feature = "sapling", feature = "orchard"))]
impl From<WitnessUpdateError> for AnchorUpdateError {
    fn from(error: WitnessUpdateError) -> Self {
        Self::Witness(error)
    }
}

#[cfg(any(feature = "sapling", feature = "orchard"))]
impl From<WitnessUpdateError> for SpendWitnessUpdateError {
    fn from(error: WitnessUpdateError) -> Self {
        Self::Witness(error)
    }
}

#[cfg(all(test, feature = "sapling"))]
mod witness_tests {
    use incrementalmerkletree::Hashable;
    use proptest::prelude::*;
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    use zcash_protocol::{
        consensus::BranchId,
        constants::{
            V6_TX_VERSION, V6_VERSION_GROUP_ID, V7_TX_VERSION, V7_VERSION_GROUP_ID, mainnet,
        },
        value::MAX_MONEY,
    };

    use super::{AnchorUpdateError, SpendWitnessUpdateError, Updater, WitnessUpdateError};
    use crate::{Pczt, common::MAX_V7_EXPIRY_HEIGHT, roles::creator::Creator};

    /// The bytes of a Sapling spend proof.
    const SPEND_PROOF_BYTES: usize = 192;

    /// A PCZT with one Sapling spend, the anchor its witness roots to, that witness,
    /// and the spend's index.
    struct SaplingSpend {
        pczt: Pczt,
        anchor: ::sapling::Anchor,
        path: ::sapling::MerklePath,
        index: usize,
    }

    /// A V6 PCZT spending one nonzero-valued Sapling note, with an arbitrary key,
    /// note randomness, tree position, expiry height, and builder randomness. Its
    /// witness's siblings are empty leaves.
    fn arb_sapling_spend() -> impl Strategy<Value = SaplingSpend> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            1..=MAX_MONEY,
            any::<[u8; 32]>(),
            any::<u32>(),
            0..=MAX_V7_EXPIRY_HEIGHT,
        )
            .prop_map(|(seed, key_seed, value, rseed, position, expiry_height)| {
                let key = ::sapling::zip32::ExtendedSpendingKey::master(&key_seed).unwrap();
                let dfvk = key.to_diversifiable_full_viewing_key();
                let note = ::sapling::Note::from_parts(
                    dfvk.default_address().1,
                    ::sapling::value::NoteValue::from_raw(value),
                    ::sapling::Rseed::AfterZip212(rseed),
                );
                let path = ::sapling::MerklePath::from_parts(
                    vec![
                        ::sapling::Node::empty_leaf();
                        ::sapling::NOTE_COMMITMENT_TREE_DEPTH.into()
                    ],
                    u64::from(position).into(),
                )
                .unwrap();
                let anchor = path.root(::sapling::Node::from_cmu(&note.cmu())).into();
                let mut builder = ::sapling::builder::Builder::new(
                    ::sapling::note_encryption::Zip212Enforcement::On,
                    ::sapling::builder::BundleType::DEFAULT,
                    anchor,
                );
                builder
                    .add_spend(dfvk.fvk().clone(), note, path.clone())
                    .unwrap();
                let (bundle, metadata) = builder
                    .build_for_pczt(ChaCha20Rng::from_seed(seed))
                    .unwrap();
                let consensus_branch_id = BranchId::Nu6_3.into();
                let coin_type = mainnet::COIN_TYPE;
                let sapling_anchor = None;
                let orchard_anchor = None;
                let mut pczt = Creator::new(
                    consensus_branch_id,
                    expiry_height,
                    coin_type,
                    sapling_anchor,
                    orchard_anchor,
                )
                .unwrap()
                .build()
                .unwrap();
                pczt.sapling = crate::sapling::Bundle::serialize_from(bundle);
                SaplingSpend {
                    pczt,
                    anchor,
                    path,
                    index: metadata.spend_index(0).unwrap(),
                }
            })
    }

    impl core::fmt::Debug for SaplingSpend {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("SaplingSpend")
                .field("anchor", &self.anchor.to_bytes())
                .field("index", &self.index)
                .finish_non_exhaustive()
        }
    }

    proptest! {
        /// On a V6 or V7 PCZT, setting the current anchor again keeps the spend
        /// proofs, replacing the anchor clears them, both keep the signatures, and an
        /// anchor that a present witness does not root to is refused.
        #[test]
        fn anchor_updates_clear_proofs_only_when_they_replace_the_anchor(
            spend in arb_sapling_spend(),
            exp_signature in prop::array::uniform::<_, 64>(any::<u8>()),
            exp_proof in prop::array::uniform::<_, SPEND_PROOF_BYTES>(any::<u8>()),
        ) {
            let SaplingSpend { pczt, anchor, index, .. } = spend;
            let unrelated_anchor = ::sapling::Anchor::empty_tree();
            prop_assume!(anchor != unrelated_anchor);
            prop_assert_eq!(pczt.sapling.anchor, Some(anchor.to_bytes()));
            for (version, group) in [
                (V6_TX_VERSION, V6_VERSION_GROUP_ID),
                (V7_TX_VERSION, V7_VERSION_GROUP_ID),
            ] {
                let mut pczt = pczt.clone();
                pczt.global.tx_version = version;
                pczt.global.version_group_id = group;
                if version == V7_TX_VERSION {
                    pczt.global.consensus_branch_id = BranchId::Nu8.into();
                }
                pczt.sapling.spends[index].zkproof = Some(exp_proof);
                pczt.sapling.spends[index].spend_auth_sig = Some(exp_signature);
                let unchanged = Updater::new(pczt.clone())
                    .unwrap()
                    .set_sapling_anchor(anchor)
                    .unwrap()
                    .finish();
                prop_assert_eq!(unchanged.sapling.anchor, Some(anchor.to_bytes()));
                prop_assert_eq!(unchanged.sapling.spends[index].zkproof, Some(exp_proof));
                prop_assert_eq!(unchanged.sapling.spends[index].spend_auth_sig, Some(exp_signature));
                prop_assert!(matches!(
                    Updater::new(pczt.clone())
                        .unwrap()
                        .set_sapling_anchor(unrelated_anchor),
                    Err(AnchorUpdateError::Witness(
                        WitnessUpdateError::InconsistentWitness
                    ))
                ));
                for spend in &mut pczt.sapling.spends {
                    spend.witness = None;
                }
                let updated = Updater::new(pczt)
                    .unwrap()
                    .set_sapling_anchor(unrelated_anchor)
                    .unwrap()
                    .finish();
                prop_assert_eq!(updated.sapling.anchor, Some(unrelated_anchor.to_bytes()));
                prop_assert!(updated.sapling.spends[index].zkproof.is_none());
                prop_assert_eq!(updated.sapling.spends[index].spend_auth_sig, Some(exp_signature));
            }
        }

        #[test]
        fn witness_updates_check_the_anchor_in_both_update_apis(spend in arb_sapling_spend()) {
            let SaplingSpend { mut pczt, anchor, path, index } = spend;
            let unrelated_anchor = ::sapling::Anchor::empty_tree();
            prop_assume!(anchor != unrelated_anchor);
            pczt.sapling.anchor = Some(unrelated_anchor.to_bytes());
            pczt.sapling.spends[index].witness = None;
            prop_assert!(matches!(
                Updater::new(pczt.clone())
                    .unwrap()
                    .set_sapling_spend_witnesses([(index, path.clone())]),
                Err(SpendWitnessUpdateError::Witness(
                    WitnessUpdateError::InconsistentWitness
                ))
            ));
            prop_assert!(matches!(
                Updater::new(pczt)
                    .unwrap()
                    .update_sapling_with(|mut updater| updater
                        .update_spend_with(index, |mut spend| spend.set_witness(path))),
                Err(super::SaplingError::Witness(
                    WitnessUpdateError::InconsistentWitness
                ))
            ));
        }

        /// Both update APIs refuse a witness for a note position other than the
        /// spend's `position`.
        #[test]
        fn witness_updates_refuse_a_witness_for_another_note_position(
            spend in arb_sapling_spend()
        ) {
            let SaplingSpend { mut pczt, path, index, .. } = spend;
            let witness_position = u32::try_from(u64::from(path.position())).unwrap();
            pczt.sapling.spends[index].witness = None;
            pczt.sapling.spends[index].position = Some(witness_position.wrapping_add(1));
            prop_assert!(matches!(
                Updater::new(pczt.clone())
                    .unwrap()
                    .set_sapling_spend_witnesses([(index, path.clone())]),
                Err(SpendWitnessUpdateError::MismatchedPosition(i)) if i == index
            ));
            prop_assert!(matches!(
                Updater::new(pczt)
                    .unwrap()
                    .update_sapling_with(|mut updater| updater
                        .update_spend_with(index, |mut spend| spend.set_witness(path))),
                Err(super::SaplingError::Updater(
                    ::sapling::pczt::UpdaterError::MismatchedWitnessPosition
                ))
            ));
        }

        /// After `position` is cleared, both update APIs still refuse a witness for a
        /// note position other than the one in the spend's present witness.
        #[test]
        fn witness_updates_keep_the_note_position_of_the_present_witness(
            spend in arb_sapling_spend()
        ) {
            let SaplingSpend { mut pczt, path, index, .. } = spend;
            pczt.sapling.spends[index].position = None;
            let other_position = u32::try_from(u64::from(path.position()))
                .unwrap()
                .wrapping_add(1);
            let other_path = ::sapling::MerklePath::from_parts(
                path.path_elems().to_vec(),
                u64::from(other_position).into(),
            )
            .unwrap();
            prop_assert!(matches!(
                Updater::new(pczt.clone())
                    .unwrap()
                    .set_sapling_spend_witnesses([(index, other_path.clone())]),
                Err(SpendWitnessUpdateError::MismatchedPosition(i)) if i == index
            ));
            prop_assert!(matches!(
                Updater::new(pczt)
                    .unwrap()
                    .update_sapling_with(|mut updater| updater
                        .update_spend_with(index, |mut spend| spend.set_witness(other_path))),
                Err(super::SaplingError::Updater(
                    ::sapling::pczt::UpdaterError::MismatchedWitnessPosition
                ))
            ));
        }

        /// `set_sapling_spend_witnesses` sets the `position` of a spend that had none.
        #[test]
        fn a_witness_sets_the_position_of_a_spend_without_one(spend in arb_sapling_spend()) {
            let SaplingSpend { mut pczt, path, index, .. } = spend;
            pczt.sapling.spends[index].witness = None;
            pczt.sapling.spends[index].position = None;
            let updated = Updater::new(pczt)
                .unwrap()
                .set_sapling_spend_witnesses([(index, path.clone())])
                .unwrap()
                .finish();
            prop_assert_eq!(
                updated.sapling.spends[index].position,
                Some(u32::try_from(u64::from(path.position())).unwrap())
            );
        }

        /// Every role refuses a PCZT whose Sapling spend has a `position` and a `witness`
        /// for different note positions, and the Combiner refuses to produce one.
        #[test]
        fn roles_refuse_a_spend_whose_position_and_witness_differ(spend in arb_sapling_spend()) {
            let SaplingSpend { pczt, index, .. } = spend;
            let witness_position = pczt.sapling.spends[index].witness.unwrap().0;
            let other_position = witness_position.wrapping_add(1);

            let mut mismatched = pczt.clone();
            mismatched.sapling.spends[index].position = Some(other_position);
            prop_assert_eq!(
                Updater::new(mismatched).err(),
                Some(crate::ValidationError::MismatchedSaplingWitnessPosition(index))
            );

            // Each input is valid alone, and only the merged spend holds both fields.
            let mut position_only = pczt.clone();
            position_only.sapling.spends[index].witness = None;
            position_only.sapling.spends[index].position = Some(other_position);
            let mut witness_only = pczt;
            witness_only.sapling.spends[index].position = None;
            prop_assert!(matches!(
                crate::roles::combiner::Combiner::new(vec![position_only, witness_only]).combine(),
                Err(crate::roles::combiner::Error::InvalidPczt(
                    crate::ValidationError::MismatchedSaplingWitnessPosition(i)
                )) if i == index
            ));
        }

        #[test]
        fn present_witnesses_require_note_data_to_verify(spend in arb_sapling_spend()) {
            let SaplingSpend { mut pczt, anchor, index, .. } = spend;
            pczt.sapling.spends[index].value = None;
            prop_assert!(matches!(
                Updater::new(pczt).unwrap().set_sapling_anchor(anchor),
                Err(AnchorUpdateError::Witness(
                    WitnessUpdateError::InconsistentWitness
                ))
            ));
        }
    }
}

#[cfg(all(test, any(feature = "sapling", feature = "orchard")))]
mod tests {
    use zcash_protocol::{
        consensus::{BranchId, UPGRADES_IN_ORDER},
        constants::{V6_TX_VERSION, V6_VERSION_GROUP_ID, V7_TX_VERSION, V7_VERSION_GROUP_ID},
    };

    use super::{AnchorUpdateError, Updater, ensure_anchor_update_supported};
    use crate::roles::creator::Creator;

    fn assert_anchor_update(result: Result<Updater, AnchorUpdateError>, supported: bool) {
        if supported {
            assert!(result.is_ok());
        } else {
            assert!(matches!(
                result,
                Err(AnchorUpdateError::UnsupportedConsensusBranchId)
            ));
        }
    }

    #[test]
    fn v7_anchor_updates_enforce_version_branch_compatibility() {
        for (version, group) in [
            (V6_TX_VERSION, V6_VERSION_GROUP_ID),
            (V7_TX_VERSION, V7_VERSION_GROUP_ID),
        ] {
            for branch in core::iter::once(BranchId::Sprout)
                .chain(UPGRADES_IN_ORDER.iter().map(|upgrade| upgrade.branch_id()))
            {
                let mut pczt = Creator::new(BranchId::Nu8.into(), 0, 133, None, None)
                    .unwrap()
                    .build()
                    .unwrap();
                pczt.global.tx_version = version;
                pczt.global.version_group_id = group;
                pczt.global.consensus_branch_id = branch.into();
                let supported = match branch {
                    BranchId::Nu6_3 | BranchId::Nu7 => version == V6_TX_VERSION,
                    BranchId::Nu8 => true,
                    #[cfg(zcash_unstable = "nutachyon")]
                    BranchId::NuTachyon => true,
                    _ => false,
                };
                #[cfg(feature = "sapling")]
                assert_anchor_update(
                    Updater::new(pczt.clone())
                        .unwrap()
                        .set_sapling_anchor(::sapling::Anchor::empty_tree()),
                    supported,
                );
                #[cfg(feature = "orchard")]
                {
                    assert_anchor_update(
                        Updater::new(pczt.clone())
                            .unwrap()
                            .set_orchard_anchor(::orchard::Anchor::empty_tree()),
                        supported,
                    );
                    assert_anchor_update(
                        Updater::new(pczt)
                            .unwrap()
                            .set_ironwood_anchor(::orchard::Anchor::empty_tree()),
                        supported,
                    );
                }
            }
        }
    }

    #[test]
    fn anchor_updates_distinguish_invalid_formats_and_branches() {
        let mut pczt = Creator::new(BranchId::Nu8.into(), 0, 133, None, None)
            .unwrap()
            .build()
            .unwrap();
        pczt.global.consensus_branch_id = 1; // Not a recognized consensus branch ID.
        for (version, group) in [
            (V6_TX_VERSION, V7_VERSION_GROUP_ID),
            (V7_TX_VERSION, V6_VERSION_GROUP_ID),
        ] {
            pczt.global.tx_version = version;
            pczt.global.version_group_id = group;
            assert!(matches!(
                ensure_anchor_update_supported(&pczt.global),
                Err(AnchorUpdateError::UnsupportedTransactionFormat),
            ));
        }
        pczt.global.version_group_id = V7_VERSION_GROUP_ID;
        assert!(matches!(
            ensure_anchor_update_supported(&pczt.global),
            Err(AnchorUpdateError::UnknownConsensusBranchId),
        ));
        pczt.global.consensus_branch_id = BranchId::Nu7.into();
        assert!(matches!(
            ensure_anchor_update_supported(&pczt.global),
            Err(AnchorUpdateError::UnsupportedConsensusBranchId),
        ));
    }

    /// An `update_orchard_with` closure installs the anchor of an empty Orchard bundle:
    /// the Updater keeps the anchor in a V6 PCZT, and refuses it in a V5 PCZT.
    #[cfg(feature = "orchard")]
    #[test]
    fn closure_installed_orchard_anchor_is_kept_only_where_anchor_updates_are_supported() {
        let anchor = ::orchard::Anchor::empty_tree();
        let install_anchor = |branch: BranchId| {
            let pczt = Creator::new(branch.into(), 0, 133, None, None)
                .unwrap()
                .build()
                .unwrap();
            Updater::new(pczt)
                .unwrap()
                .update_orchard_with(|mut updater| updater.set_anchor(anchor))
        };

        let updated = install_anchor(BranchId::Nu6_3).unwrap().finish();
        assert_eq!(updated.orchard.anchor, Some(anchor.to_bytes()));

        assert!(matches!(
            install_anchor(BranchId::Nu6_2),
            Err(super::orchard::OrchardError::AnchorUpdate(
                AnchorUpdateError::UnsupportedTransactionFormat
            ))
        ));
    }

    /// An `update_sapling_with` closure installs the anchor of an empty Sapling bundle:
    /// the Updater keeps the anchor in a V6 PCZT, and refuses it in a V5 PCZT.
    #[cfg(feature = "sapling")]
    #[test]
    fn closure_installed_sapling_anchor_is_kept_only_where_anchor_updates_are_supported() {
        let anchor = ::sapling::Anchor::empty_tree();
        let install_anchor = |branch: BranchId| {
            let pczt = Creator::new(branch.into(), 0, 133, None, None)
                .unwrap()
                .build()
                .unwrap();
            Updater::new(pczt)
                .unwrap()
                .update_sapling_with(|mut updater| updater.set_anchor(anchor))
        };

        let updated = install_anchor(BranchId::Nu6_3).unwrap().finish();
        assert_eq!(updated.sapling.anchor, Some(anchor.to_bytes()));

        assert!(matches!(
            install_anchor(BranchId::Nu6_2),
            Err(super::SaplingError::AnchorUpdate(
                AnchorUpdateError::UnsupportedTransactionFormat
            ))
        ));
    }
}
