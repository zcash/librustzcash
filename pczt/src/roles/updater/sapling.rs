use alloc::vec::Vec;

use sapling::pczt::{Updater, UpdaterError};

use crate::{Pczt, common::AnchorRequirement, sapling::ParseError};

impl super::Updater {
    /// Updates the Sapling bundle with information in the given closure.
    ///
    /// New witnesses must verify against the bundle's anchor when it is set.
    pub fn update_sapling_with<F>(self, f: F) -> Result<Self, SaplingError>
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
        let witnesses: Vec<_> = sapling.spends.iter().map(|spend| spend.witness).collect();

        let mut parsed = sapling
            .into_parsed(anchor_requirement)
            .map_err(SaplingError::Parser)?;

        parsed
            .bundle
            .update_with(f)
            .map_err(SaplingError::Updater)?;
        let sapling = parsed.reserialize();
        super::check_if_witnesses_changed(
            &witnesses,
            sapling.spends.iter().map(|spend| spend.witness),
            || super::check_sapling_witnesses(&sapling),
        )
        .map_err(SaplingError::Witness)?;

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

/// Errors that can occur while updating the Sapling bundle of a PCZT.
#[derive(Debug)]
#[non_exhaustive]
pub enum SaplingError {
    /// A present witness cannot be verified against the bundle's anchor.
    Witness(super::WitnessUpdateError),
    Parser(ParseError),
    Updater(UpdaterError),
}
