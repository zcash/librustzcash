use alloc::vec::Vec;

use orchard::pczt::{Updater, UpdaterError};

use crate::{Pczt, common::AnchorRequirement, orchard::ParseError};

/// The spend witness of each action in `bundle`, in action order.
fn action_witnesses(bundle: &crate::orchard::Bundle) -> impl Iterator<Item = super::Witness> + '_ {
    bundle.actions.iter().map(|action| action.spend.witness)
}

impl super::Updater {
    /// Updates the Orchard bundle with information in the given closure.
    ///
    /// New witnesses must verify against the bundle's anchor when it is set.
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
        let witnesses: Vec<_> = action_witnesses(&orchard).collect();

        let mut parsed = orchard
            .into_parsed_with_version(
                crate::orchard::orchard_bundle_version(&global)
                    .ok_or(OrchardError::UnsupportedConsensusBranchId)?,
                anchor_requirement,
            )
            .map_err(OrchardError::Parser)?;

        parsed
            .bundle
            .update_with(f)
            .map_err(OrchardError::Updater)?;
        let orchard = parsed.reserialize();
        super::check_if_witnesses_changed(&witnesses, action_witnesses(&orchard), || {
            super::check_orchard_witnesses(&orchard, &global, ::orchard::ValuePool::Orchard)
        })
        .map_err(OrchardError::Witness)?;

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
    /// New witnesses must verify against the bundle's anchor when it is set.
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
        let witnesses: Vec<_> = action_witnesses(&ironwood).collect();

        let mut parsed = ironwood
            .into_ironwood_parsed(anchor_requirement)
            .map_err(OrchardError::Parser)?;

        parsed
            .bundle
            .update_with(f)
            .map_err(OrchardError::Updater)?;
        let ironwood = parsed.reserialize();
        super::check_if_witnesses_changed(&witnesses, action_witnesses(&ironwood), || {
            super::check_orchard_witnesses(&ironwood, &global, ::orchard::ValuePool::Ironwood)
        })
        .map_err(OrchardError::Witness)?;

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
    Parser(ParseError),
    /// The PCZT's consensus branch ID is unrecognized, or predates NU5 (under which
    /// the Orchard protocol is not supported).
    UnsupportedConsensusBranchId,
    Updater(UpdaterError),
}
