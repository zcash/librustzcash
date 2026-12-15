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
    /// The PCZTs are merged in decreasing order of their number of entries. If one PCZT
    /// has at least as many entries as every other PCZT in each list, the result does not
    /// depend on the order of the PCZTs. PCZTs that each add entries to a different list
    /// of the same shielded bundle cannot be combined, because the value sum of the
    /// combined bundle cannot be computed from theirs.
    ///
    /// Returns [`Error::IncompatibleLockTimes`] if the PCZTs describe a V7 transaction
    /// and no type of lock time satisfies every legacy and PQ transparent input of the
    /// combined PCZT.
    pub fn combine(self) -> Result<Pczt, Error> {
        for pczt in &self.pczts {
            pczt.validate().map_err(Error::InvalidPczt)?;
        }
        let mut pczts = self.pczts;
        pczts.sort_by_key(|pczt| core::cmp::Reverse(entry_count(pczt)));
        let combined = pczts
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

/// The number of entries in the lists of a PCZT that a merge can extend.
fn entry_count(pczt: &Pczt) -> usize {
    let Pczt {
        global: _,
        transparent,
        sapling,
        orchard,
        ironwood,
    } = pczt;
    transparent.inputs.len()
        + transparent.outputs.len()
        + transparent.pq_inputs.len()
        + transparent.pq_outputs.len()
        + sapling.spends.len()
        + sapling.outputs.len()
        + orchard.actions.len()
        + ironwood.actions.len()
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

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec, vec::Vec};

    use proptest::prelude::*;
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        constants::mainnet,
    };

    use super::{Combiner, Error};
    use crate::{
        Pczt,
        common::{EXPIRY_DISABLED, SecretKeyBytes},
        roles::creator::Creator,
        sapling,
    };

    /// The largest Sapling value sum that the tests generate.
    const MAX_VALUE_SUM: i128 = 1_000_000;

    /// An empty V7 PCZT.
    fn empty() -> Pczt {
        Creator::new_v7(
            BranchId::Nu8,
            BlockHeight::from_u32(EXPIRY_DISABLED),
            mainnet::COIN_TYPE,
        )
        .unwrap()
        .build()
        .unwrap()
    }

    /// A Sapling spend with only its effecting data.
    fn sapling_spend() -> sapling::Spend {
        sapling::Spend {
            cv: [1; 32],
            nullifier: [2; 32],
            rk: [3; 32],
            zkproof: None,
            spend_auth_sig: None,
            recipient: None,
            value: None,
            rcm: None,
            rseed: None,
            rcv: None,
            proof_generation_key: None,
            position: None,
            witness: None,
            alpha: None,
            zip32_derivation: None,
            dummy_ask: None,
            proprietary: BTreeMap::new(),
        }
    }

    /// The PCZT with one Sapling spend and the value sum `value_sum`.
    fn with_sapling_value_sum(value_sum: i128) -> Pczt {
        let mut pczt = empty();
        pczt.sapling.spends.push(sapling_spend());
        pczt.sapling.value_sum = value_sum;
        pczt
    }

    fn combine(pczts: Vec<Pczt>) -> Result<Pczt, Error> {
        Combiner::new(pczts).combine()
    }

    proptest! {
        /// Copies with the same Sapling entries combine only if their value sums are equal,
        /// in either order.
        #[test]
        fn sapling_copies_combine_only_with_equal_value_sums(
            lhs_sum in 0..=MAX_VALUE_SUM,
            rhs_sum in 0..=MAX_VALUE_SUM,
        ) {
            let lhs = with_sapling_value_sum(lhs_sum);
            let rhs = with_sapling_value_sum(rhs_sum);

            let forward = combine(vec![lhs.clone(), rhs.clone()]);
            let backward = combine(vec![rhs, lhs]);

            for combined in [forward, backward] {
                if lhs_sum == rhs_sum {
                    prop_assert_eq!(combined.unwrap().sapling.value_sum, lhs_sum);
                } else {
                    prop_assert!(matches!(combined, Err(Error::DataMismatch)));
                }
            }
        }
    }

    #[cfg(all(
        feature = "orchard",
        any(feature = "io-finalizer", feature = "prover", feature = "signer")
    ))]
    proptest! {
        /// Copies with the same Orchard actions combine only if their value sums are equal,
        /// in either order.
        #[test]
        fn orchard_copies_combine_only_with_equal_value_sums(
            lhs_sum in 0..=MAX_ORCHARD_VALUE_SUM,
            rhs_sum in 0..=MAX_ORCHARD_VALUE_SUM,
        ) {
            let with_value_sum = |value_sum| {
                let mut pczt = empty();
                pczt.orchard.actions.push(crate::orchard::testing::dummy_action());
                pczt.orchard.value_sum = (value_sum, false);
                pczt
            };
            let lhs = with_value_sum(lhs_sum);
            let rhs = with_value_sum(rhs_sum);

            let forward = combine(vec![lhs.clone(), rhs.clone()]);
            let backward = combine(vec![rhs, lhs]);

            for combined in [forward, backward] {
                if lhs_sum == rhs_sum {
                    prop_assert_eq!(combined.unwrap().orchard.value_sum, (lhs_sum, false));
                } else {
                    prop_assert!(matches!(combined, Err(Error::DataMismatch)));
                }
            }
        }
    }

    /// The anchor of the copy that holds the proof, and the anchor that another copy sets.
    const PROVEN_ANCHOR: [u8; 32] = [7; 32];
    const OTHER_ANCHOR: [u8; 32] = [8; 32];

    #[test]
    fn a_sapling_spend_proof_without_its_anchor_is_not_combined_with_another_anchor() {
        let proof = Some([9; sapling::GROTH_PROOF_SIZE]);
        let with = |anchor, zkproof| {
            let mut pczt = empty();
            let mut spend = sapling_spend();
            spend.zkproof = zkproof;
            pczt.sapling.spends.push(spend);
            pczt.sapling.anchor = anchor;
            pczt
        };
        // The proof was made against `PROVEN_ANCHOR`, which was redacted from this copy.
        let redacted = with(None, proof);
        let reanchored = with(Some(OTHER_ANCHOR), None);
        let original = with(Some(PROVEN_ANCHOR), proof);

        for pczts in [
            vec![redacted.clone(), reanchored.clone()],
            vec![reanchored, redacted.clone()],
        ] {
            let combined = combine(pczts).unwrap();
            assert_eq!(combined.sapling.anchor, Some(OTHER_ANCHOR));
            assert_eq!(combined.sapling.spends[0].zkproof, None);
        }
        for pczts in [
            vec![redacted.clone(), original.clone()],
            vec![original, redacted],
        ] {
            let combined = combine(pczts).unwrap();
            assert_eq!(combined.sapling.anchor, Some(PROVEN_ANCHOR));
            assert_eq!(combined.sapling.spends[0].zkproof, proof);
        }
    }

    #[cfg(all(
        feature = "orchard",
        any(feature = "io-finalizer", feature = "prover", feature = "signer")
    ))]
    #[test]
    fn an_orchard_proof_without_its_anchor_is_not_combined_with_another_anchor() {
        let proof = Some(vec![9; 4]);
        let with = |anchor, zkproof: Option<Vec<u8>>| {
            let mut pczt = empty();
            pczt.orchard
                .actions
                .push(crate::orchard::testing::dummy_action());
            pczt.orchard.anchor = anchor;
            pczt.orchard.zkproof = zkproof;
            pczt
        };
        // The proof was made against `PROVEN_ANCHOR`, which was redacted from this copy.
        let redacted = with(None, proof.clone());
        let reanchored = with(Some(OTHER_ANCHOR), None);
        let original = with(Some(PROVEN_ANCHOR), proof.clone());

        for pczts in [
            vec![redacted.clone(), reanchored.clone()],
            vec![reanchored, redacted.clone()],
        ] {
            let combined = combine(pczts).unwrap();
            assert_eq!(combined.orchard.anchor, Some(OTHER_ANCHOR));
            assert_eq!(combined.orchard.zkproof, None);
        }
        for pczts in [
            vec![redacted.clone(), original.clone()],
            vec![original, redacted],
        ] {
            let combined = combine(pczts).unwrap();
            assert_eq!(combined.orchard.anchor, Some(PROVEN_ANCHOR));
            assert_eq!(combined.orchard.zkproof, proof);
        }
    }

    /// A Sapling output with only its effecting data.
    fn sapling_output() -> sapling::Output {
        sapling::Output {
            cv: [4; 32],
            cmu: [5; 32],
            ephemeral_key: [6; 32],
            enc_ciphertext: vec![7],
            out_ciphertext: vec![8],
            zkproof: None,
            recipient: None,
            value: None,
            rseed: None,
            rcv: None,
            ock: None,
            zip32_derivation: None,
            user_address: None,
            proprietary: BTreeMap::new(),
        }
    }

    /// The value of the Sapling spend, and of the Sapling output, of the order tests.
    const SPEND_VALUE: i128 = 10;
    const OUTPUT_VALUE: i128 = 4;

    #[test]
    fn combining_does_not_depend_on_the_order_of_the_pczts() {
        let mut spend_only = empty();
        spend_only.sapling.spends.push(sapling_spend());
        spend_only.sapling.value_sum = SPEND_VALUE;
        let mut output_only = empty();
        output_only.sapling.outputs.push(sapling_output());
        output_only.sapling.value_sum = -OUTPUT_VALUE;
        let mut both = empty();
        both.sapling.spends.push(sapling_spend());
        both.sapling.outputs.push(sapling_output());
        both.sapling.value_sum = SPEND_VALUE - OUTPUT_VALUE;
        let orders = [
            [&spend_only, &output_only, &both],
            [&spend_only, &both, &output_only],
            [&output_only, &spend_only, &both],
            [&output_only, &both, &spend_only],
            [&both, &spend_only, &output_only],
            [&both, &output_only, &spend_only],
        ];

        for order in orders {
            let combined = combine(order.map(Pczt::clone).to_vec()).unwrap();

            assert_eq!(combined.sapling, both.sapling);
        }
    }

    /// The binding signing key that the IO Finalizer sets, and the spending key of a dummy
    /// spend, which the IO Finalizer removes.
    const BSK: [u8; 32] = [10; 32];
    const DUMMY_KEY: [u8; 32] = [11; 32];

    #[test]
    fn a_finalized_sapling_copy_keeps_its_bsk_and_no_dummy_key() {
        let mut base = empty();
        let mut spend = sapling_spend();
        spend.dummy_ask = Some(SecretKeyBytes::new(DUMMY_KEY));
        base.sapling.spends.push(spend);
        let mut finalized = empty();
        finalized.sapling.spends.push(sapling_spend());
        finalized.sapling.bsk = Some(SecretKeyBytes::new(BSK));

        for pczts in [vec![base.clone(), finalized.clone()], vec![finalized, base]] {
            let combined = combine(pczts).unwrap();

            assert_eq!(combined.sapling.bsk, Some(SecretKeyBytes::new(BSK)));
            assert!(combined.sapling.spends[0].dummy_ask.is_none());
        }
    }

    #[cfg(all(
        feature = "orchard",
        any(feature = "io-finalizer", feature = "prover", feature = "signer")
    ))]
    #[test]
    fn a_finalized_orchard_copy_keeps_its_bsk_and_no_dummy_key() {
        let mut base = empty();
        let mut action = crate::orchard::testing::dummy_action();
        action.spend.dummy_sk = Some(SecretKeyBytes::new(DUMMY_KEY));
        base.orchard.actions.push(action);
        let mut finalized = empty();
        finalized
            .orchard
            .actions
            .push(crate::orchard::testing::dummy_action());
        finalized.orchard.bsk = Some(SecretKeyBytes::new(BSK));

        for pczts in [vec![base.clone(), finalized.clone()], vec![finalized, base]] {
            let combined = combine(pczts).unwrap();

            assert_eq!(combined.orchard.bsk, Some(SecretKeyBytes::new(BSK)));
            assert!(combined.orchard.actions[0].spend.dummy_sk.is_none());
        }
    }

    /// The largest Orchard value sum that the tests generate.
    #[cfg(all(
        feature = "orchard",
        any(feature = "io-finalizer", feature = "prover", feature = "signer")
    ))]
    const MAX_ORCHARD_VALUE_SUM: u64 = 1_000_000;
}
