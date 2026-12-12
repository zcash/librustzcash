//! The Combiner role (anyone can execute).
//!
//! - Combines several PCZTs that represent the same transaction into a single PCZT.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::{Pczt, common::determine_lock_time};

pub struct Combiner {
    pczts: Vec<Pczt>,
}

impl Combiner {
    /// Instantiates the Combiner role with the given PCZTs.
    pub fn new(pczts: Vec<Pczt>) -> Self {
        Self { pczts }
    }

    /// Combines the PCZTs.
    ///
    /// Returns [`Error::IncompatibleLockTimes`] if the PCZTs describe a V7 transaction
    /// and no type of lock time satisfies every legacy and PQ transparent input of the
    /// combined PCZT.
    pub fn combine(self) -> Result<Pczt, Error> {
        for pczt in &self.pczts {
            pczt.validate().map_err(Error::InvalidPczt)?;
        }
        let combined = self
            .pczts
            .into_iter()
            .try_fold(None, |acc, pczt| match acc {
                None => Ok(Some(pczt)),
                Some(acc) => merge(acc, pczt).map(Some),
            })
            .transpose()
            .unwrap_or(Err(Error::NoPczts))?;
        // Merging never removes an input or a flag violation, so an invalid
        // intermediate result leaves the final one invalid.
        combined.validate().map_err(Error::InvalidPczt)?;
        if combined.global.is_v7()
            && determine_lock_time(
                &combined.global,
                &combined.transparent.inputs,
                &combined.transparent.pq_inputs,
            )
            .is_none()
        {
            return Err(Error::IncompatibleLockTimes);
        }
        Ok(combined)
    }
}

fn merge(lhs: Pczt, rhs: Pczt) -> Result<Pczt, Error> {
    // Per-protocol bundles are merged first, because each is only interpretable in the
    // context of its own global.
    let transparent = lhs
        .transparent
        .merge(rhs.transparent, &lhs.global, &rhs.global)
        .ok_or(Error::DataMismatch)?;
    let sapling = lhs
        .sapling
        .merge(rhs.sapling, &lhs.global, &rhs.global)
        .ok_or(Error::DataMismatch)?;
    let orchard = lhs
        .orchard
        .merge(rhs.orchard, &lhs.global, &rhs.global)
        .ok_or(Error::DataMismatch)?;
    let ironwood = lhs
        .ironwood
        .merge(rhs.ironwood, &lhs.global, &rhs.global)
        .ok_or(Error::DataMismatch)?;

    // Now that the per-protocol bundles are merged, merge the globals.
    let global = lhs.global.merge(rhs.global).ok_or(Error::DataMismatch)?;

    Ok(Pczt {
        global,
        transparent,
        sapling,
        orchard,
        ironwood,
    })
}

/// Merges two values for an optional field together.
///
/// Returns `false` if the values cannot be merged.
pub(crate) fn merge_optional<T: PartialEq>(lhs: &mut Option<T>, rhs: Option<T>) -> bool {
    match (&lhs, rhs) {
        // If the RHS is not present, keep the LHS.
        (_, None) => (),
        // If the LHS is not present, set it to the RHS.
        (None, Some(rhs)) => *lhs = Some(rhs),
        // If both are present and are equal, nothing to do.
        (Some(lhs), Some(rhs)) if lhs == &rhs => (),
        // If both are present and are not equal, fail. Here we differ from BIP 174.
        (Some(_), Some(_)) => return false,
    }

    // Success!
    true
}

/// Merges two maps together.
///
/// Returns `false` if the values cannot be merged.
pub(crate) fn merge_map<K: Ord, V: PartialEq>(
    lhs: &mut BTreeMap<K, V>,
    rhs: BTreeMap<K, V>,
) -> bool {
    for (key, rhs_value) in rhs.into_iter() {
        if let Some(lhs_value) = lhs.get_mut(&key) {
            // If the key is present in both maps, and their values are not equal, fail.
            // Here we differ from BIP 174.
            if lhs_value != &rhs_value {
                return false;
            }
        } else {
            lhs.insert(key, rhs_value);
        }
    }

    // Success!
    true
}

/// Errors that can occur while combining PCZTs.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A PCZT violates a transaction-wide invariant.
    InvalidPczt(crate::ValidationError),
    /// No PCZTs were given to combine.
    NoPczts,
    /// The PCZTs set the same field to conflicting values, or one adds inputs or
    /// outputs that the other's modification flags forbid.
    DataMismatch,
    /// The merged V7 legacy and PQ inputs have no common lock-time type.
    IncompatibleLockTimes,
}
