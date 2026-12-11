//! The Combiner role (anyone can execute).
//!
//! - Combines several PCZTs that represent the same transaction into a single PCZT.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
#[cfg(feature = "unstable-pczt-v3")]
use core::cmp::Ordering;

use crate::Pczt;
#[cfg(feature = "unstable-pczt-v3")]
use crate::{
    common::Global,
    transparent::{PqInput, PqOutput},
};

pub struct Combiner {
    pczts: Vec<Pczt>,
}

impl Combiner {
    /// Instantiates the Combiner role with the given PCZTs.
    pub fn new(pczts: Vec<Pczt>) -> Self {
        Self { pczts }
    }

    /// Combines the PCZTs.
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
        Ok(combined)
    }
}

fn merge(lhs: Pczt, rhs: Pczt) -> Result<Pczt, Error> {
    #[cfg(feature = "unstable-pczt-v3")]
    let (lhs, rhs) = {
        let (mut lhs, mut rhs) = (lhs, rhs);
        // Merge PQ entries before the legacy bundle merge; each side sees the same
        // merged PQ lists thereafter. No signature or metadata is silently dropped.
        let (inputs, outputs) = merge_pq_lists(
            &lhs.transparent.pq_inputs,
            &rhs.transparent.pq_inputs,
            &lhs.transparent.pq_outputs,
            &rhs.transparent.pq_outputs,
            &lhs.global,
            &rhs.global,
        )
        .ok_or(Error::DataMismatch)?;
        lhs.transparent.pq_inputs = inputs.clone();
        rhs.transparent.pq_inputs = inputs;
        lhs.transparent.pq_outputs = outputs.clone();
        rhs.transparent.pq_outputs = outputs;
        (lhs, rhs)
    };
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

#[cfg(feature = "unstable-pczt-v3")]
fn merge_pq_lists(
    lhs_inputs: &[PqInput],
    rhs_inputs: &[PqInput],
    lhs_outputs: &[PqOutput],
    rhs_outputs: &[PqOutput],
    lhs_global: &Global,
    rhs_global: &Global,
) -> Option<(Vec<PqInput>, Vec<PqOutput>)> {
    fn prefix<T: Clone>(
        lhs: &[T],
        rhs: &[T],
        lhs_modifiable: bool,
        rhs_modifiable: bool,
        mut merge: impl FnMut(&mut T, &T) -> bool,
    ) -> Option<Vec<T>> {
        match (lhs_modifiable, rhs_modifiable, lhs.len().cmp(&rhs.len())) {
            (false, _, Ordering::Less) | (_, false, Ordering::Greater) => return None,
            _ => {}
        }
        let mut combined = lhs.to_vec();
        for (left, right) in combined.iter_mut().zip(rhs) {
            if !merge(left, right) {
                return None;
            }
        }
        if rhs.len() > lhs.len() {
            combined.extend_from_slice(&rhs[lhs.len()..]);
        }
        Some(combined)
    }

    let inputs = prefix(
        lhs_inputs,
        rhs_inputs,
        lhs_global.inputs_modifiable(),
        rhs_global.inputs_modifiable(),
        |left, right| {
            if left.prevout_txid != right.prevout_txid
                || left.prevout_index != right.prevout_index
                || left.sequence.unwrap_or(u32::MAX) != right.sequence.unwrap_or(u32::MAX)
                || left.required_time_lock_time != right.required_time_lock_time
                || left.required_height_lock_time != right.required_height_lock_time
                || left.value != right.value
                || left.format != right.format
                || left.scheme != right.scheme
                || left.commitment != right.commitment
            {
                return false;
            }
            left.sequence = left.sequence.or(right.sequence);
            merge_optional(&mut left.input_script, right.input_script.clone())
                && merge_optional(&mut left.body, right.body.clone())
                && merge_map(
                    &mut left.partial_signatures,
                    right.partial_signatures.clone(),
                )
                && merge_map(&mut left.key_origins, right.key_origins.clone())
                && merge_map(&mut left.proprietary, right.proprietary.clone())
        },
    )?;
    let outputs = prefix(
        lhs_outputs,
        rhs_outputs,
        lhs_global.outputs_modifiable(),
        rhs_global.outputs_modifiable(),
        |left, right| {
            if left.value != right.value
                || left.format != right.format
                || left.scheme != right.scheme
                || left.commitment != right.commitment
            {
                return false;
            }
            merge_optional(&mut left.body, right.body.clone())
                && merge_map(&mut left.key_origins, right.key_origins.clone())
                && merge_optional(&mut left.user_address, right.user_address.clone())
                && merge_map(&mut left.proprietary, right.proprietary.clone())
        },
    )?;
    Some((inputs, outputs))
}

#[cfg(all(test, feature = "unstable-pczt-v3"))]
mod pq_tests {
    use alloc::{collections::BTreeMap, vec};

    use zcash_protocol::consensus::{BlockHeight, BranchId};

    use super::merge_pq_lists;
    use crate::{
        roles::creator::Creator,
        transparent::{PqInput, PqOutput},
    };

    fn input(index: u32) -> PqInput {
        PqInput {
            prevout_txid: [1; 32],
            prevout_index: index,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: 1_000,
            format: 0,
            scheme: 1,
            commitment: [2; 32],
            body: None,
            partial_signatures: BTreeMap::new(),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        }
    }

    fn output() -> PqOutput {
        PqOutput {
            value: 500,
            format: 0,
            scheme: 1,
            commitment: [3; 32],
            body: None,
            key_origins: BTreeMap::new(),
            user_address: None,
            proprietary: BTreeMap::new(),
        }
    }

    #[test]
    fn pq_map_conflicts_and_disjoint_signatures() {
        let global = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), 133)
            .unwrap()
            .build()
            .unwrap()
            .global;
        let mut lhs = input(0);
        lhs.partial_signatures.insert([1; 40], [4; 7812]);
        let mut rhs = input(0);
        rhs.partial_signatures.insert([2; 40], [5; 7812]);
        let result = merge_pq_lists(&[lhs.clone()], &[rhs.clone()], &[], &[], &global, &global)
            .expect("independent signers can combine");
        assert_eq!(result.0[0].partial_signatures.len(), 2);
        rhs.partial_signatures.insert([1; 40], [6; 7812]);
        assert!(merge_pq_lists(&[lhs], &[rhs], &[], &[], &global, &global).is_none());
    }

    #[test]
    fn pq_optional_metadata_and_ordered_prefixes() {
        let global = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), 133)
            .unwrap()
            .build()
            .unwrap()
            .global;
        let lhs = input(0);
        let mut rhs = input(0);
        rhs.body = Some(vec![1, 2]);
        let outputs = vec![output()];
        let merged = merge_pq_lists(
            &[lhs.clone()],
            &[rhs.clone(), input(1)],
            &[],
            &outputs,
            &global,
            &global,
        )
        .expect("compatible prefixes and optional metadata combine");
        assert_eq!(merged.0.len(), 2);
        assert_eq!(merged.0[0].body, rhs.body);
        assert_eq!(merged.1, outputs);

        rhs.prevout_index = 2;
        assert!(merge_pq_lists(&[lhs], &[rhs], &[], &[], &global, &global).is_none());
    }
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
}
