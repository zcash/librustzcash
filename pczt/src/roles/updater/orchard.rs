use alloc::vec::Vec;

use orchard::pczt::{Updater, UpdaterError};

use crate::{Pczt, common::AnchorRequirement, orchard::ParseError, validation::BranchPolicy};

/// Checks an Orchard-protocol bundle after an update closure has run on it.
///
/// - Preconditions: none.
/// - Inputs: `anchor` and `witnesses` are the wire anchor and the spend witnesses of
///   the bundle before the update. `updated` is the bundle after the update. `global`
///   holds the global fields of the PCZT. `pool` is the value pool of the bundle.
/// - Outputs: `Ok(())` if the update left the anchor and every witness unchanged.
///   Otherwise, one of these errors:
///   - [`OrchardError::AnchorUpdate`] if the update changed the anchor and the PCZT
///     transaction format does not support anchor updates;
///   - [`OrchardError::Witness`] if a present witness cannot be verified against the
///     anchor of `updated`.
/// - Side effects: none.
fn check_update(
    anchor: Option<[u8; 32]>,
    witnesses: &[super::Witness],
    updated: &crate::orchard::Bundle,
    global: &crate::common::Global,
    pool: ::orchard::ValuePool,
) -> Result<(), OrchardError> {
    if updated.anchor != anchor {
        super::ensure_anchor_update_supported(global).map_err(OrchardError::AnchorUpdate)?;
        super::check_orchard_witnesses(updated, global, pool).map_err(OrchardError::Witness)
    } else {
        super::check_if_witnesses_changed(witnesses, action_witnesses(updated), || {
            super::check_orchard_witnesses(updated, global, pool)
        })
        .map_err(OrchardError::Witness)
    }
}

/// The spend witness of each action in `bundle`, in action order.
fn action_witnesses(bundle: &crate::orchard::Bundle) -> impl Iterator<Item = super::Witness> + '_ {
    bundle.actions.iter().map(|action| action.spend.witness)
}

impl super::Updater {
    /// Updates the Orchard bundle with information in the given closure.
    ///
    /// New witnesses must verify against the bundle's anchor when it is set. An anchor
    /// that `f` installs is kept, and the present witnesses must verify against it.
    pub fn update_orchard_with<F>(self, f: F) -> Result<Self, OrchardError>
    where
        F: FnOnce(Updater<'_>) -> Result<(), UpdaterError>,
    {
        let Pczt {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
        } = self.pczt;
        let anchor_requirement = AnchorRequirement::for_pre_authorization(global.tx_version);
        let anchor = orchard.anchor;
        let witnesses: Vec<_> = action_witnesses(&orchard).collect();

        let mut parsed = orchard
            .into_parsed_with_version(
                crate::orchard::orchard_bundle_version(&global, BranchPolicy::RecognizedOnly)
                    .ok_or(OrchardError::UnsupportedConsensusBranchId)?,
                anchor_requirement,
            )
            .map_err(OrchardError::Parser)?;

        parsed.update_with(f).map_err(OrchardError::Updater)?;
        let orchard = crate::orchard::Bundle::serialize_from(parsed);
        check_update(
            anchor,
            &witnesses,
            &orchard,
            &global,
            ::orchard::ValuePool::Orchard,
        )?;

        Ok(Self {
            pczt: Pczt {
                global,
                transparent,
                sapling,
                orchard,
                ironwood,
            },
        })
    }

    /// Updates the Ironwood bundle with information in the given closure.
    ///
    /// New witnesses must verify against the bundle's anchor when it is set. An anchor
    /// that `f` installs is kept, and the present witnesses must verify against it.
    pub fn update_ironwood_with<F>(self, f: F) -> Result<Self, OrchardError>
    where
        F: FnOnce(Updater<'_>) -> Result<(), UpdaterError>,
    {
        let Pczt {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
        } = self.pczt;
        let anchor_requirement = AnchorRequirement::for_pre_authorization(global.tx_version);
        let anchor = ironwood.anchor;
        let witnesses: Vec<_> = action_witnesses(&ironwood).collect();

        let mut parsed = ironwood
            .into_ironwood_parsed(anchor_requirement)
            .map_err(OrchardError::Parser)?;

        parsed.update_with(f).map_err(OrchardError::Updater)?;
        let ironwood = crate::orchard::Bundle::serialize_from(parsed);
        check_update(
            anchor,
            &witnesses,
            &ironwood,
            &global,
            ::orchard::ValuePool::Ironwood,
        )?;

        Ok(Self {
            pczt: Pczt {
                global,
                transparent,
                sapling,
                orchard,
                ironwood,
            },
        })
    }
}

/// Errors that can occur while updating the Orchard bundle of a PCZT.
#[derive(Debug)]
#[non_exhaustive]
pub enum OrchardError {
    /// A present witness cannot be verified against the bundle's anchor.
    Witness(super::WitnessUpdateError),
    /// The update changed the bundle's anchor, and the PCZT does not support anchor
    /// updates.
    AnchorUpdate(super::AnchorUpdateError),
    Parser(ParseError),
    /// The PCZT's consensus branch ID is unrecognized, or predates NU5 (under which
    /// the Orchard protocol is not supported).
    UnsupportedConsensusBranchId,
    Updater(UpdaterError),
}
