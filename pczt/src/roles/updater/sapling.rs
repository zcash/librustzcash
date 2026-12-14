use alloc::vec::Vec;

use sapling::pczt::{Updater, UpdaterError};

use crate::{Pczt, common::AnchorRequirement, sapling::ParseError};

/// Checks a Sapling bundle after an update closure has run on it.
///
/// - Preconditions: none.
/// - Inputs: `anchor` and `witnesses` are the wire anchor and the spend witnesses of
///   the bundle before the update. `updated` is the bundle after the update. `global`
///   holds the global fields of the PCZT.
/// - Outputs: `Ok(())` if the update left the anchor and every witness unchanged.
///   Otherwise, one of these errors:
///   - [`SaplingError::AnchorUpdate`] if the update changed the anchor and the PCZT
///     transaction format does not support anchor updates;
///   - [`SaplingError::Witness`] if a present witness cannot be verified against the
///     anchor of `updated`.
/// - Side effects: none.
fn check_update(
    anchor: Option<[u8; 32]>,
    witnesses: &[super::Witness],
    updated: &crate::sapling::Bundle,
    global: &crate::common::Global,
) -> Result<(), SaplingError> {
    if updated.anchor != anchor {
        super::ensure_anchor_update_supported(global).map_err(SaplingError::AnchorUpdate)?;
        super::check_sapling_witnesses(updated).map_err(SaplingError::Witness)
    } else {
        super::check_if_witnesses_changed(witnesses, spend_witnesses(updated), || {
            super::check_sapling_witnesses(updated)
        })
        .map_err(SaplingError::Witness)
    }
}

/// Checks that an update closure left each Sapling spend at its note position.
///
/// - Preconditions: none.
/// - Inputs: `positions` holds the note position of each spend before the update, in
///   spend order. `updated` is the bundle after the update.
/// - Outputs: `Ok(())` if each spend that had a note position before the update has
///   the same note position after it. Otherwise
///   [`SaplingError::Updater`]`(`[`UpdaterError::MismatchedWitnessPosition`]`)`, the
///   error that `sapling::pczt::SpendUpdater::set_witness` returns for a witness at
///   another position.
/// - Side effects: none.
fn ensure_note_positions_kept(
    positions: &[Option<u32>],
    updated: &crate::sapling::Bundle,
) -> Result<(), SaplingError> {
    let moved = positions
        .iter()
        .zip(&updated.spends)
        .any(|(before, spend)| {
            matches!(
                (before, spend.note_position()),
                (Some(before), Some(after)) if *before != after
            )
        });
    if moved {
        Err(SaplingError::Updater(
            UpdaterError::MismatchedWitnessPosition,
        ))
    } else {
        Ok(())
    }
}

/// The witness of each spend in `bundle`, in spend order.
fn spend_witnesses(bundle: &crate::sapling::Bundle) -> impl Iterator<Item = super::Witness> + '_ {
    bundle.spends.iter().map(|spend| spend.witness)
}

impl super::Updater {
    /// Updates the Sapling bundle with information in the given closure.
    ///
    /// New witnesses must verify against the bundle's anchor when it is set. An anchor
    /// that `f` installs is kept, and the present witnesses must verify against it. A
    /// new witness must be for the note position that the spend's `position` or its
    /// previous witness holds.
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
        let anchor = sapling.anchor;
        let witnesses: Vec<_> = spend_witnesses(&sapling).collect();
        let positions: Vec<_> = sapling
            .spends
            .iter()
            .map(crate::sapling::Spend::note_position)
            .collect();

        let mut parsed = sapling
            .into_parsed(anchor_requirement)
            .map_err(SaplingError::Parser)?;

        parsed.update_with(f).map_err(SaplingError::Updater)?;
        let sapling = crate::sapling::Bundle::serialize_from(parsed);
        ensure_note_positions_kept(&positions, &sapling)?;
        check_update(anchor, &witnesses, &sapling, &global)?;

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
    /// The update changed the bundle's anchor, and the PCZT does not support anchor
    /// updates.
    AnchorUpdate(super::AnchorUpdateError),
    /// A present witness cannot be verified against the bundle's anchor.
    Witness(super::WitnessUpdateError),
    Parser(ParseError),
    Updater(UpdaterError),
}
