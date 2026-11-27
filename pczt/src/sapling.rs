//! The Sapling fields of a PCZT.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use getset::Getters;
use serde::{Deserialize, Serialize};
use serde_with::serde_as;

use crate::{
    common::{Global, SecretKeyBytes, Zip32Derivation},
    roles::combiner::{merge_map, merge_optional},
};

pub(crate) const GROTH_PROOF_SIZE: usize = 48 + 96 + 48;

/// PCZT fields that are specific to producing the transaction's Sapling bundle (if any).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Getters)]
pub struct Bundle {
    #[getset(get = "pub")]
    pub(crate) spends: Vec<Spend>,
    #[getset(get = "pub")]
    pub(crate) outputs: Vec<Output>,

    /// The net value of Sapling spends minus outputs.
    ///
    /// This is initialized by the Creator, and updated by the Constructor as spends or
    /// outputs are added to the PCZT. It enables per-spend and per-output values to be
    /// redacted from the PCZT after they are no longer necessary.
    #[getset(get = "pub")]
    pub(crate) value_sum: i128,

    /// The Sapling anchor for this transaction.
    ///
    /// Set by the Creator.
    #[getset(get = "pub")]
    pub(crate) anchor: Option<[u8; 32]>,

    /// The Sapling binding signature signing key.
    ///
    /// - This is `None` until it is set by the IO Finalizer.
    /// - The Transaction Extractor uses this to produce the binding signature.
    pub(crate) bsk: Option<SecretKeyBytes>,
}

/// The canonical empty Sapling bundle: the form the Sapling bundle of a PCZT takes
/// when it carries no Sapling data.
pub(crate) const EMPTY_BUNDLE: Bundle = Bundle {
    spends: Vec::new(),
    outputs: Vec::new(),
    value_sum: 0,
    anchor: None,
    bsk: None,
};

/// The anchor that the v1 encoding writes for a Sapling bundle without spends whose
/// anchor is absent, because the v1 anchor field is mandatory. ZIP 374 reserves the
/// all-zero anchor, and no Sapling note commitment tree has the all-zero root.
pub(crate) const DEFAULT_ANCHOR: [u8; 32] = [0; 32];

/// Information about a Sapling spend within a transaction.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Getters)]
pub struct Spend {
    //
    // SpendDescription effecting data.
    //
    // These are required fields that are part of the final transaction, and are filled in
    // by the Constructor when adding an output.
    //
    #[getset(get = "pub")]
    pub(crate) cv: [u8; 32],
    #[getset(get = "pub")]
    pub(crate) nullifier: [u8; 32],
    #[getset(get = "pub")]
    pub(crate) rk: [u8; 32],

    /// The Spend proof.
    ///
    /// This is set by the Prover.
    #[serde_as(as = "Option<[_; GROTH_PROOF_SIZE]>")]
    pub(crate) zkproof: Option<[u8; GROTH_PROOF_SIZE]>,

    /// The spend authorization signature.
    ///
    /// This is set by the Signer.
    #[getset(get = "pub")]
    #[serde_as(as = "Option<[_; 64]>")]
    pub(crate) spend_auth_sig: Option<[u8; 64]>,

    /// The [raw encoding] of the Sapling payment address that received the note being spent.
    ///
    /// - This is set by the Constructor.
    /// - This is required by the Prover.
    ///
    /// [raw encoding]: https://zips.z.cash/protocol/protocol.pdf#saplingpaymentaddrencoding
    #[serde_as(as = "Option<[_; 43]>")]
    pub(crate) recipient: Option<[u8; 43]>,

    /// The value of the input being spent.
    ///
    /// This may be used by Signers to verify that the value matches `cv`, and to confirm
    /// the values and change involved in the transaction.
    ///
    /// This exposes the input value to all participants. For Signers who don't need this
    /// information, or after signatures have been applied, this can be redacted.
    pub(crate) value: Option<u64>,

    /// The note commitment randomness.
    ///
    /// - This is set by the Constructor. It MUST NOT be set if the note has an `rseed`
    ///   (i.e. was created after [ZIP 212] activation).
    /// - The Prover requires either this or `rseed`.
    ///
    /// [ZIP 212]: https://zips.z.cash/zip-0212
    pub(crate) rcm: Option<[u8; 32]>,

    /// The seed randomness for the note being spent.
    ///
    /// - This is set by the Constructor. It MUST NOT be set if the note has no `rseed`
    ///   (i.e. was created before [ZIP 212] activation).
    /// - The Prover requires either this or `rcm`.
    ///
    /// [ZIP 212]: https://zips.z.cash/zip-0212
    pub(crate) rseed: Option<[u8; 32]>,

    /// The value commitment randomness.
    ///
    /// - This is set by the Constructor.
    /// - The IO Finalizer compresses it into `bsk`.
    /// - This is required by the Prover.
    /// - This may be used by Signers to verify that the value correctly matches `cv`.
    ///
    /// This opens `cv` for all participants. For Signers who don't need this information,
    /// or after proofs / signatures have been applied, this can be redacted.
    pub(crate) rcv: Option<[u8; 32]>,

    /// The proof generation key `(ak, nsk)` corresponding to the recipient that received
    /// the note being spent.
    ///
    /// - This is set by the Updater.
    /// - This is required by the Prover.
    pub(crate) proof_generation_key: Option<([u8; 32], [u8; 32])>,

    /// The position of the spent note in the Sapling note commitment tree. The spend's
    /// `nullifier` depends on this position.
    ///
    /// - This is set by the Constructor, and is required for a spend that has no
    ///   `witness`.
    /// - When `witness` is also present, the position in `witness` equals this position.
    /// - Signers and Verifiers use this to verify `nullifier` while `witness` is absent.
    ///
    /// Only the v3 PCZT encoding carries this field. The v1 and v2 encodings omit it,
    /// and a parser of those encodings takes the position from `witness`.
    #[getset(get = "pub")]
    pub(crate) position: Option<u32>,

    /// A witness from the note to the bundle's anchor.
    ///
    /// - This is set by the Updater.
    /// - This is required by the Prover.
    #[getset(get = "pub")]
    pub(crate) witness: Option<(u32, [[u8; 32]; 32])>,

    /// The spend authorization randomizer.
    ///
    /// - This is chosen by the Constructor.
    /// - This is required by the Signer for creating `spend_auth_sig`, and may be used to
    ///   validate `rk`.
    /// - After `zkproof` / `spend_auth_sig` has been set, this can be redacted.
    pub(crate) alpha: Option<[u8; 32]>,

    /// The ZIP 32 derivation path at which the spending key can be found for the note
    /// being spent.
    pub(crate) zip32_derivation: Option<Zip32Derivation>,

    /// The spend authorizing key for this spent note, if it is a dummy note.
    ///
    /// - This is chosen by the Constructor.
    /// - This is required by the IO Finalizer, and is cleared by it once used.
    /// - Signers MUST reject PCZTs that contain `dummy_ask` values.
    pub(crate) dummy_ask: Option<SecretKeyBytes>,

    /// Proprietary fields related to the note being spent.
    #[getset(get = "pub")]
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

#[cfg(feature = "sapling")]
impl Spend {
    /// Returns the position of the spent note in the Sapling note commitment tree.
    ///
    /// - Preconditions: none.
    /// - Inputs: none.
    /// - Outputs: `position` if it is present, otherwise the position in `witness`, or
    ///   `None` if both are absent.
    /// - Side effects: none.
    pub(crate) fn note_position(&self) -> Option<u32> {
        self.position
            .or_else(|| self.witness.map(|(position, _)| position))
    }
}

/// A minimal [`Spend`] with filler fields, for tests that move bundles through
/// conversions without validating them as Sapling types.
#[cfg(test)]
pub(crate) fn filler_spend() -> Spend {
    Spend {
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

/// Information about a Sapling output within a transaction.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Getters)]
pub struct Output {
    //
    // OutputDescription effecting data.
    //
    // These are required fields that are part of the final transaction, and are filled in
    // by the Constructor when adding an output.
    //
    #[getset(get = "pub")]
    pub(crate) cv: [u8; 32],
    #[getset(get = "pub")]
    pub(crate) cmu: [u8; 32],
    #[getset(get = "pub")]
    pub(crate) ephemeral_key: [u8; 32],
    /// The encrypted note plaintext for the output.
    ///
    /// Encoded as a `Vec<u8>` because its length depends on the transaction version.
    ///
    /// Once we have [memo bundles], we will be able to set memos independently of
    /// Outputs. For now, the Constructor sets both at the same time.
    ///
    /// [memo bundles]: https://zips.z.cash/zip-0231
    #[getset(get = "pub")]
    pub(crate) enc_ciphertext: Vec<u8>,
    /// The encrypted note plaintext for the output.
    ///
    /// Encoded as a `Vec<u8>` because its length depends on the transaction version.
    #[getset(get = "pub")]
    pub(crate) out_ciphertext: Vec<u8>,

    /// The Output proof.
    ///
    /// This is set by the Prover.
    #[serde_as(as = "Option<[_; GROTH_PROOF_SIZE]>")]
    pub(crate) zkproof: Option<[u8; GROTH_PROOF_SIZE]>,

    /// The [raw encoding] of the Sapling payment address that will receive the output.
    ///
    /// - This is set by the Constructor.
    /// - This is required by the Prover.
    ///
    /// [raw encoding]: https://zips.z.cash/protocol/protocol.pdf#saplingpaymentaddrencoding
    #[serde_as(as = "Option<[_; 43]>")]
    #[getset(get = "pub")]
    pub(crate) recipient: Option<[u8; 43]>,

    /// The value of the output.
    ///
    /// This may be used by Signers to verify that the value matches `cv`, and to confirm
    /// the values and change involved in the transaction.
    ///
    /// This exposes the output value to all participants. For Signers who don't need this
    /// information, or after signatures have been applied, this can be redacted.
    #[getset(get = "pub")]
    pub(crate) value: Option<u64>,

    /// The seed randomness for the output.
    ///
    /// - This is set by the Constructor.
    /// - This is required by the Prover, instead of disclosing `shared_secret` to them.
    #[getset(get = "pub")]
    pub(crate) rseed: Option<[u8; 32]>,

    /// The value commitment randomness.
    ///
    /// - This is set by the Constructor.
    /// - The IO Finalizer compresses it into `bsk`.
    /// - This is required by the Prover.
    /// - This may be used by Signers to verify that the value correctly matches `cv`.
    ///
    /// This opens `cv` for all participants. For Signers who don't need this information,
    /// or after proofs / signatures have been applied, this can be redacted.
    pub(crate) rcv: Option<[u8; 32]>,

    /// The `ock` value used to encrypt `out_ciphertext`.
    ///
    /// This enables Signers to verify that `out_ciphertext` is correctly encrypted.
    ///
    /// This may be `None` if the Constructor added the output using an OVK policy of
    /// "None", to make the output unrecoverable from the chain by the sender.
    pub(crate) ock: Option<[u8; 32]>,

    /// The ZIP 32 derivation path at which the spending key can be found for the output.
    pub(crate) zip32_derivation: Option<Zip32Derivation>,

    /// The user-facing address to which this output is being sent, if any.
    ///
    /// - This is set by an Updater.
    /// - Signers must parse this address (if present) and confirm that it contains
    ///   `recipient` (either directly, or e.g. as a receiver within a Unified Address).
    #[getset(get = "pub")]
    pub(crate) user_address: Option<String>,

    /// Proprietary fields related to the note being spent.
    #[getset(get = "pub")]
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

impl Bundle {
    /// Merges this bundle with another.
    ///
    /// Returns `None` if the bundles have conflicting data.
    pub(crate) fn merge(
        mut self,
        other: Self,
        self_global: &Global,
        other_global: &Global,
    ) -> Option<Self> {
        // Destructure `other` to ensure we handle everything.
        let Self {
            mut spends,
            mut outputs,
            value_sum,
            anchor,
            bsk,
        } = other;

        // The proof of a spend is made against the anchor of its own copy. A copy without
        // an anchor does not say which anchor its spend proofs are for, so they are not
        // combined with the other copy's anchor. They are dropped, and the Prover can make
        // them again. Output proofs do not depend on the anchor.
        match (&self.anchor, &anchor) {
            (Some(_), None) => spends.iter_mut().for_each(|spend| spend.zkproof = None),
            (None, Some(_)) => self
                .spends
                .iter_mut()
                .for_each(|spend| spend.zkproof = None),
            (Some(_), Some(_)) | (None, None) => (),
        }

        // If `bsk` is set on either bundle, the IO Finalizer has run, which means we
        // cannot have differing numbers of spends or outputs, and the value balances must
        // match.
        match (self.bsk.as_ref(), bsk.as_ref()) {
            (Some(lhs), Some(rhs)) if lhs != rhs => return None,
            (Some(_), _) | (_, Some(_))
                if self.spends.len() != spends.len()
                    || self.outputs.len() != outputs.len()
                    || self.value_sum != value_sum =>
            {
                return None;
            }
            // IO Finalizer has run, and neither bundle has excess spends or outputs.
            (Some(_), _) | (_, Some(_)) => (),
            // IO Finalizer has not run on either bundle.
            (None, None) => {
                let (spends_cmp_other, outputs_cmp_other) = match (
                    self.spends.len().cmp(&spends.len()),
                    self.outputs.len().cmp(&outputs.len()),
                ) {
                    // These cases require us to recalculate the value sum, which we can't
                    // do without a parsed bundle.
                    (Ordering::Less, Ordering::Greater) | (Ordering::Greater, Ordering::Less) => {
                        return None;
                    }
                    // These cases mean that at least one of the two value sums is correct
                    // and we can use it directly.
                    (spends, outputs) => (spends, outputs),
                };

                // Bundles with as many spends and as many outputs as each other hold the
                // same entries, so their value sums must be equal.
                if spends_cmp_other == Ordering::Equal
                    && outputs_cmp_other == Ordering::Equal
                    && self.value_sum != value_sum
                {
                    return None;
                }

                match (
                    self_global.shielded_modifiable(),
                    other_global.shielded_modifiable(),
                    spends_cmp_other,
                ) {
                    // Fail if the merge would add spends to a non-modifiable bundle.
                    (false, _, Ordering::Less) | (_, false, Ordering::Greater) => return None,
                    // If the other bundle has more spends than us, move them over; these cannot
                    // conflict by construction.
                    (true, _, Ordering::Less) => {
                        self.spends.extend(spends.drain(self.spends.len()..))
                    }
                    // Do nothing otherwise.
                    (_, _, Ordering::Equal) | (_, true, Ordering::Greater) => (),
                }

                match (
                    self_global.shielded_modifiable(),
                    other_global.shielded_modifiable(),
                    outputs_cmp_other,
                ) {
                    // Fail if the merge would add outputs to a non-modifiable bundle.
                    (false, _, Ordering::Less) | (_, false, Ordering::Greater) => return None,
                    // If the other bundle has more outputs than us, move them over; these cannot
                    // conflict by construction.
                    (true, _, Ordering::Less) => {
                        self.outputs.extend(outputs.drain(self.outputs.len()..))
                    }
                    // Do nothing otherwise.
                    (_, _, Ordering::Equal) | (_, true, Ordering::Greater) => (),
                }

                if matches!(spends_cmp_other, Ordering::Less)
                    || matches!(outputs_cmp_other, Ordering::Less)
                {
                    // We check below that the overlapping spends and outputs match.
                    // Assuming here that they will, we take the other bundle's value sum.
                    self.value_sum = value_sum;
                }
            }
        }

        if !merge_optional(&mut self.anchor, anchor) {
            return None;
        }

        // Leverage the early-exit behaviour of zip to confirm that the remaining data in
        // the other bundle matches this one.
        for (lhs, rhs) in self.spends.iter_mut().zip(spends) {
            // Destructure `rhs` to ensure we handle everything.
            let Spend {
                cv,
                nullifier,
                rk,
                zkproof,
                spend_auth_sig,
                recipient,
                value,
                rcm,
                rseed,
                rcv,
                proof_generation_key,
                position,
                witness,
                alpha,
                zip32_derivation,
                dummy_ask,
                proprietary,
            } = rhs;

            if lhs.cv != cv || lhs.nullifier != nullifier || lhs.rk != rk {
                return None;
            }

            if !(merge_optional(&mut lhs.zkproof, zkproof)
                && merge_optional(&mut lhs.spend_auth_sig, spend_auth_sig)
                && merge_optional(&mut lhs.recipient, recipient)
                && merge_optional(&mut lhs.value, value)
                && merge_optional(&mut lhs.rcm, rcm)
                && merge_optional(&mut lhs.rseed, rseed)
                && merge_optional(&mut lhs.rcv, rcv)
                && merge_optional(&mut lhs.proof_generation_key, proof_generation_key)
                && merge_optional(&mut lhs.position, position)
                && merge_optional(&mut lhs.witness, witness)
                && merge_optional(&mut lhs.alpha, alpha)
                && merge_optional(&mut lhs.zip32_derivation, zip32_derivation)
                && merge_optional(&mut lhs.dummy_ask, dummy_ask)
                && merge_map(&mut lhs.proprietary, proprietary))
            {
                return None;
            }
        }

        for (lhs, rhs) in self.outputs.iter_mut().zip(outputs) {
            // Destructure `rhs` to ensure we handle everything.
            let Output {
                cv,
                cmu,
                ephemeral_key,
                enc_ciphertext,
                out_ciphertext,
                zkproof,
                recipient,
                value,
                rseed,
                rcv,
                ock,
                zip32_derivation,
                user_address,
                proprietary,
            } = rhs;

            if lhs.cv != cv
                || lhs.cmu != cmu
                || lhs.ephemeral_key != ephemeral_key
                || lhs.enc_ciphertext != enc_ciphertext
                || lhs.out_ciphertext != out_ciphertext
            {
                return None;
            }

            if !(merge_optional(&mut lhs.zkproof, zkproof)
                && merge_optional(&mut lhs.recipient, recipient)
                && merge_optional(&mut lhs.value, value)
                && merge_optional(&mut lhs.rseed, rseed)
                && merge_optional(&mut lhs.rcv, rcv)
                && merge_optional(&mut lhs.ock, ock)
                && merge_optional(&mut lhs.zip32_derivation, zip32_derivation)
                && merge_optional(&mut lhs.user_address, user_address)
                && merge_map(&mut lhs.proprietary, proprietary))
            {
                return None;
            }
        }

        // A bundle with `bsk` has passed the IO Finalizer, which removes the spending keys
        // of dummy spends, so the combined bundle keeps none of them.
        if self.bsk.is_none() {
            self.bsk = bsk;
        }
        if self.bsk.is_some() {
            for spend in &mut self.spends {
                spend.dummy_ask = None;
            }
        }

        Some(self)
    }
}

/// Types for the v1 Sapling PCZT encoding.
pub(crate) mod v1 {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec::Vec;

    use serde::{Deserialize, Serialize};
    use serde_with::serde_as;

    use super::GROTH_PROOF_SIZE;
    use crate::common::{SecretKeyBytes, Zip32Derivation};

    /// The frozen Sapling spend layout of the v1 and v2 encodings, which have no
    /// `position` field.
    #[serde_as]
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub(crate) struct Spend {
        cv: [u8; 32],
        nullifier: [u8; 32],
        rk: [u8; 32],
        #[serde_as(as = "Option<[_; GROTH_PROOF_SIZE]>")]
        zkproof: Option<[u8; GROTH_PROOF_SIZE]>,
        #[serde_as(as = "Option<[_; 64]>")]
        spend_auth_sig: Option<[u8; 64]>,
        #[serde_as(as = "Option<[_; 43]>")]
        recipient: Option<[u8; 43]>,
        value: Option<u64>,
        rcm: Option<[u8; 32]>,
        rseed: Option<[u8; 32]>,
        rcv: Option<[u8; 32]>,
        proof_generation_key: Option<([u8; 32], [u8; 32])>,
        witness: Option<(u32, [[u8; 32]; 32])>,
        alpha: Option<[u8; 32]>,
        zip32_derivation: Option<Zip32Derivation>,
        dummy_ask: Option<SecretKeyBytes>,
        proprietary: BTreeMap<String, Vec<u8>>,
    }

    /// Encodes a logical spend in the v1 and v2 layout, which omits `position`.
    impl From<super::Spend> for Spend {
        fn from(spend: super::Spend) -> Self {
            Self {
                cv: spend.cv,
                nullifier: spend.nullifier,
                rk: spend.rk,
                zkproof: spend.zkproof,
                spend_auth_sig: spend.spend_auth_sig,
                recipient: spend.recipient,
                value: spend.value,
                rcm: spend.rcm,
                rseed: spend.rseed,
                rcv: spend.rcv,
                proof_generation_key: spend.proof_generation_key,
                witness: spend.witness,
                alpha: spend.alpha,
                zip32_derivation: spend.zip32_derivation,
                dummy_ask: spend.dummy_ask,
                proprietary: spend.proprietary,
            }
        }
    }

    /// Decodes a spend of the v1 and v2 layout, taking its `position` from `witness`.
    impl From<Spend> for super::Spend {
        fn from(spend: Spend) -> Self {
            Self {
                cv: spend.cv,
                nullifier: spend.nullifier,
                rk: spend.rk,
                zkproof: spend.zkproof,
                spend_auth_sig: spend.spend_auth_sig,
                recipient: spend.recipient,
                value: spend.value,
                rcm: spend.rcm,
                rseed: spend.rseed,
                rcv: spend.rcv,
                proof_generation_key: spend.proof_generation_key,
                position: spend.witness.map(|(position, _)| position),
                witness: spend.witness,
                alpha: spend.alpha,
                zip32_derivation: spend.zip32_derivation,
                dummy_ask: spend.dummy_ask,
                proprietary: spend.proprietary,
            }
        }
    }

    /// PCZT fields that are specific to producing the transaction's Sapling
    /// bundle.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub(crate) struct Bundle {
        spends: Vec<Spend>,
        outputs: Vec<super::Output>,
        value_sum: i128,
        anchor: [u8; 32],
        bsk: Option<crate::common::SecretKeyBytes>,
    }

    impl TryFrom<super::Bundle> for Bundle {
        type Error = crate::EncodingError;

        fn try_from(bundle: super::Bundle) -> Result<Self, Self::Error> {
            let anchor = match bundle.anchor {
                Some(anchor) => anchor,
                None if bundle.spends.is_empty() => super::DEFAULT_ANCHOR,
                None => return Err(crate::EncodingError::RequiresV2),
            };

            Ok(Self {
                spends: bundle.spends.into_iter().map(Spend::from).collect(),
                outputs: bundle.outputs,
                value_sum: bundle.value_sum,
                anchor,
                bsk: bundle.bsk,
            })
        }
    }

    impl From<Bundle> for super::Bundle {
        fn from(bundle: Bundle) -> Self {
            // The v1 anchor field is mandatory, so the v1 encoder writes
            // `DEFAULT_ANCHOR` for a bundle without spends whose anchor is absent.
            // The decoder reads `DEFAULT_ANCHOR` in a bundle without spends as an
            // absent anchor. ZIP 374 reserves the all-zero anchor, so no set anchor
            // has that value.
            let anchor = if bundle.spends.is_empty() && bundle.anchor == super::DEFAULT_ANCHOR {
                None
            } else {
                Some(bundle.anchor)
            };

            Self {
                spends: bundle.spends.into_iter().map(super::Spend::from).collect(),
                outputs: bundle.outputs,
                value_sum: bundle.value_sum,
                anchor,
                bsk: bundle.bsk,
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use alloc::{collections::BTreeMap, vec::Vec};

        use proptest::prelude::*;

        use super::super::filler_spend;
        use super::super::{Bundle as LogicalBundle, Output};
        use super::Bundle;

        /// A minimal logical Sapling bundle with the given anchor, spend, and
        /// output. The spend's and output's required fields are filler bytes: the
        /// v1 conversions under test move them without validating, so they are
        /// never parsed as Sapling types.
        fn logical_bundle(
            anchor: Option<[u8; 32]>,
            with_spend: bool,
            with_output: bool,
        ) -> LogicalBundle {
            LogicalBundle {
                spends: if with_spend {
                    vec![filler_spend()]
                } else {
                    Vec::new()
                },
                outputs: if with_output {
                    vec![Output {
                        cv: [3; 32],
                        cmu: [4; 32],
                        ephemeral_key: [5; 32],
                        enc_ciphertext: Vec::new(),
                        out_ciphertext: Vec::new(),
                        zkproof: None,
                        recipient: None,
                        value: None,
                        rseed: None,
                        rcv: None,
                        ock: None,
                        zip32_derivation: None,
                        user_address: None,
                        proprietary: BTreeMap::new(),
                    }]
                } else {
                    Vec::new()
                },
                value_sum: 0,
                anchor,
                bsk: None,
            }
        }

        /// A v1-encoded empty bundle carries the encoder's placeholder anchor, and
        /// decoding must undo that substitution, reproducing the canonical empty
        /// bundle exactly (whose anchor is `None`) so that copies of a PCZT that
        /// take different serialization paths continue to merge and compare equal.
        #[test]
        fn v1_empty_bundle_anchor_round_trips_as_none() {
            let bundle = logical_bundle(None, false, false);

            let encoded = Bundle::try_from(bundle.clone())
                .expect("an empty bundle's anchor falls back to DEFAULT_ANCHOR");
            assert_eq!(encoded.anchor, super::super::DEFAULT_ANCHOR);

            let decoded = LogicalBundle::from(encoded);
            assert_eq!(decoded, bundle);
            assert!(decoded.anchor.is_none());
        }

        /// An output-only bundle has no anchor in the v5 transaction format
        /// (`anchorSapling` is present only when the bundle has Sapling spends),
        /// so the v1 encoder substitutes the placeholder for its absent anchor
        /// too; decoding must likewise restore `None`.
        #[test]
        fn v1_output_only_bundle_anchor_round_trips_as_none() {
            let bundle = logical_bundle(None, false, true);

            let encoded = Bundle::try_from(bundle.clone())
                .expect("an output-only bundle's absent anchor falls back to DEFAULT_ANCHOR");
            assert_eq!(encoded.anchor, super::super::DEFAULT_ANCHOR);

            let decoded = LogicalBundle::from(encoded);
            assert_eq!(decoded, bundle);
            assert!(decoded.anchor.is_none());
        }

        /// A bundle with spends requires its anchor to be representable in the v1
        /// encoding, and a present anchor round-trips unchanged: the placeholder
        /// substitution only ever applies to spend-less bundles.
        #[test]
        fn v1_spending_bundle_requires_and_preserves_anchor() {
            // An absent anchor with spends present cannot be encoded as v1.
            assert!(matches!(
                Bundle::try_from(logical_bundle(None, true, false)),
                Err(crate::EncodingError::RequiresV2)
            ));

            let bundle = logical_bundle(Some([7; 32]), true, false);
            let encoded = Bundle::try_from(bundle.clone()).unwrap();
            assert_eq!(encoded.anchor, [7; 32]);
            assert_eq!(LogicalBundle::from(encoded), bundle);
        }

        proptest! {
            /// The v1 round-trip preserves the bundle's anchor exactly, except
            /// that a spend-less bundle's placeholder anchor decodes to `None`:
            /// the v1 encoding cannot represent both, and the placeholder is
            /// never a real tree root. Encoding requires the anchor exactly when
            /// the bundle has spends.
            #[test]
            fn v1_round_trip_preserves_anchors((anchor, with_spend, with_output) in (
                prop_oneof![
                    2 => Just(None),
                    2 => Just(Some(super::super::DEFAULT_ANCHOR)),
                    6 => any::<Option<[u8; 32]>>(),
                ],
                any::<bool>(),
                any::<bool>(),
            )) {
                let bundle = logical_bundle(anchor, with_spend, with_output);
                let encoded = match Bundle::try_from(bundle.clone()) {
                    Ok(encoded) => encoded,
                    Err(crate::EncodingError::RequiresV2) => {
                        // Only a spending bundle with an absent anchor is unrepresentable.
                        prop_assert!(with_spend && anchor.is_none());
                        return Ok(());
                    }
                    Err(e) => panic!("unexpected encoding error: {e:?}"),
                };

                // A spend-less bundle's anchor decodes to `None` exactly when it
                // was absent or the placeholder; a spending bundle's anchor
                // round-trips unchanged, placeholder or not.
                let expected_anchor = match anchor {
                    None => None,
                    Some(a) if a == super::super::DEFAULT_ANCHOR && !with_spend => None,
                    a => a,
                };
                let expected = logical_bundle(expected_anchor, with_spend, with_output);
                prop_assert_eq!(LogicalBundle::from(encoded), expected);
            }
        }
    }
}

/// Types and operations for the v2 Sapling PCZT encoding.
pub(crate) mod v2 {
    use alloc::vec::Vec;

    use serde::{Deserialize, Serialize};

    /// The frozen v2 Sapling bundle layout.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub(crate) struct Bundle {
        spends: Vec<super::v1::Spend>,
        outputs: Vec<super::Output>,
        value_sum: i128,
        anchor: Option<[u8; 32]>,
        bsk: Option<crate::common::SecretKeyBytes>,
    }

    impl From<super::Bundle> for Bundle {
        fn from(bundle: super::Bundle) -> Self {
            Self {
                spends: bundle
                    .spends
                    .into_iter()
                    .map(super::v1::Spend::from)
                    .collect(),
                outputs: bundle.outputs,
                value_sum: bundle.value_sum,
                anchor: bundle.anchor,
                bsk: bundle.bsk,
            }
        }
    }

    impl From<Bundle> for super::Bundle {
        fn from(bundle: Bundle) -> Self {
            Self {
                spends: bundle.spends.into_iter().map(super::Spend::from).collect(),
                outputs: bundle.outputs,
                value_sum: bundle.value_sum,
                anchor: bundle.anchor,
                bsk: bundle.bsk,
            }
        }
    }

    /// Encodes a logical Sapling bundle for the v2 PCZT format, owning the
    /// decision of whether the bundle can be omitted. A bundle that is exactly
    /// equal to [`super::EMPTY_BUNDLE`] serializes to `None` and is dropped from
    /// the encoding. An otherwise-empty bundle carrying
    /// [`super::DEFAULT_ANCHOR`] is treated as empty for this purpose.
    pub(crate) fn encode(bundle: super::Bundle) -> Option<Bundle> {
        (!is_default_empty(&bundle)).then(|| bundle.into())
    }

    fn is_default_empty(bundle: &super::Bundle) -> bool {
        let mut bundle = bundle.clone();
        if bundle.anchor == Some(super::DEFAULT_ANCHOR) {
            bundle.anchor = None;
        }

        bundle == super::EMPTY_BUNDLE
    }
}

/// Types for the v3 Sapling PCZT encoding.
pub(crate) mod v3 {
    use alloc::vec::Vec;

    use serde::{Deserialize, Serialize};

    /// The v3 Sapling bundle layout, whose spends carry `position`.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub(crate) struct Bundle {
        spends: Vec<super::Spend>,
        outputs: Vec<super::Output>,
        value_sum: i128,
        anchor: Option<[u8; 32]>,
        bsk: Option<crate::common::SecretKeyBytes>,
    }

    impl From<super::Bundle> for Bundle {
        fn from(bundle: super::Bundle) -> Self {
            Self {
                spends: bundle.spends,
                outputs: bundle.outputs,
                value_sum: bundle.value_sum,
                anchor: bundle.anchor,
                bsk: bundle.bsk,
            }
        }
    }

    impl From<Bundle> for super::Bundle {
        fn from(bundle: Bundle) -> Self {
            Self {
                spends: bundle.spends,
                outputs: bundle.outputs,
                value_sum: bundle.value_sum,
                anchor: bundle.anchor,
                bsk: bundle.bsk,
            }
        }
    }
}

#[cfg(feature = "sapling")]
impl Bundle {
    /// Parses this bundle into the form used by the `sapling` crate.
    ///
    /// - Preconditions: none.
    /// - Inputs: `anchor_requirement` says whether the caller permits an absent anchor.
    /// - Outputs: the parsed bundle. An absent anchor yields a bundle whose anchor is
    ///   deferred ([ZIP 374]). Otherwise, one of these errors:
    ///   - [`ParseError::MissingAnchor`] if the anchor is absent, the bundle has spends,
    ///     and `anchor_requirement` is [`AnchorRequirement::Required`]. A bundle without
    ///     spends does not depend on its anchor ([ZIP 374]);
    ///   - [`ParseError::Bundle`] if the `sapling` crate refuses a field.
    /// - Side effects: none.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374#anchorsandpre-authorization
    /// [`AnchorRequirement::Required`]: crate::common::AnchorRequirement::Required
    pub(crate) fn into_parsed(
        self,
        anchor_requirement: crate::common::AnchorRequirement,
    ) -> Result<sapling::pczt::Bundle, ParseError> {
        if self.anchor.is_none()
            && !anchor_requirement.permits_absent_anchor(!self.spends.is_empty())
        {
            return Err(ParseError::MissingAnchor);
        }

        let spends = self
            .spends
            .into_iter()
            .map(|spend| {
                sapling::pczt::Spend::parse(
                    spend.cv,
                    spend.nullifier,
                    spend.rk,
                    spend.zkproof,
                    spend.spend_auth_sig,
                    spend.recipient,
                    spend.value,
                    spend.rcm,
                    spend.rseed,
                    spend.rcv,
                    spend.proof_generation_key,
                    spend.position,
                    spend.witness,
                    spend.alpha,
                    spend
                        .zip32_derivation
                        .map(|z| {
                            sapling::pczt::Zip32Derivation::parse(
                                z.seed_fingerprint,
                                z.derivation_path,
                            )
                        })
                        .transpose()?,
                    spend.dummy_ask.as_ref().map(|ask| *ask.expose_secret()),
                    spend.proprietary,
                )
            })
            .collect::<Result<_, _>>()?;

        let outputs = self
            .outputs
            .into_iter()
            .map(|output| {
                sapling::pczt::Output::parse(
                    output.cv,
                    output.cmu,
                    output.ephemeral_key,
                    output.enc_ciphertext,
                    output.out_ciphertext,
                    output.zkproof,
                    output.recipient,
                    output.value,
                    output.rseed,
                    output.rcv,
                    output.ock,
                    output
                        .zip32_derivation
                        .map(|z| {
                            sapling::pczt::Zip32Derivation::parse(
                                z.seed_fingerprint,
                                z.derivation_path,
                            )
                        })
                        .transpose()?,
                    output.user_address,
                    output.proprietary,
                )
            })
            .collect::<Result<_, _>>()?;

        Ok(sapling::pczt::Bundle::parse(
            spends,
            outputs,
            self.value_sum,
            self.anchor,
            self.bsk.as_ref().map(|bsk| *bsk.expose_secret()),
        )?)
    }

    pub(crate) fn serialize_from(bundle: sapling::pczt::Bundle) -> Self {
        let spends = bundle
            .spends()
            .iter()
            .map(|spend| {
                let (rcm, rseed) = match spend.rseed() {
                    Some(sapling::Rseed::BeforeZip212(rcm)) => (Some(rcm.to_bytes()), None),
                    Some(sapling::Rseed::AfterZip212(rseed)) => (None, Some(*rseed)),
                    None => (None, None),
                };

                Spend {
                    cv: spend.cv().to_bytes(),
                    nullifier: spend.nullifier().0,
                    rk: (*spend.rk()).into(),
                    zkproof: *spend.zkproof(),
                    spend_auth_sig: spend.spend_auth_sig().map(|s| s.into()),
                    recipient: spend.recipient().map(|recipient| recipient.to_bytes()),
                    value: spend.value().map(|value| value.inner()),
                    rcm,
                    rseed,
                    rcv: spend.rcv().as_ref().map(|rcv| rcv.inner().to_bytes()),
                    proof_generation_key: spend
                        .proof_generation_key()
                        .as_ref()
                        .map(|key| (key.ak().to_bytes(), key.nsk().to_bytes())),
                    position: spend.position().map(|position| {
                        u32::try_from(u64::from(position)).expect("Sapling positions fit in u32")
                    }),
                    witness: spend.witness().as_ref().map(|witness| {
                        (
                            u32::try_from(u64::from(witness.position()))
                                .expect("Sapling positions fit in u32"),
                            witness
                                .path_elems()
                                .iter()
                                .map(|node| node.to_bytes())
                                .collect::<Vec<_>>()[..]
                                .try_into()
                                .expect("path is length 32"),
                        )
                    }),
                    alpha: spend.alpha().map(|alpha| alpha.to_bytes()),
                    zip32_derivation: spend.zip32_derivation().as_ref().map(|z| Zip32Derivation {
                        seed_fingerprint: *z.seed_fingerprint(),
                        derivation_path: z.derivation_path().iter().map(|i| i.index()).collect(),
                    }),
                    dummy_ask: spend
                        .dummy_ask()
                        .as_ref()
                        .map(|dummy_ask| SecretKeyBytes::new(dummy_ask.to_bytes())),
                    proprietary: spend.proprietary().clone(),
                }
            })
            .collect();

        let outputs = bundle
            .outputs()
            .iter()
            .map(|output| Output {
                cv: output.cv().to_bytes(),
                cmu: output.cmu().to_bytes(),
                ephemeral_key: output.ephemeral_key().0,
                enc_ciphertext: output.enc_ciphertext().to_vec(),
                out_ciphertext: output.out_ciphertext().to_vec(),
                zkproof: *output.zkproof(),
                recipient: output.recipient().map(|recipient| recipient.to_bytes()),
                value: output.value().map(|value| value.inner()),
                rseed: *output.rseed(),
                rcv: output.rcv().as_ref().map(|rcv| rcv.inner().to_bytes()),
                ock: output.ock().as_ref().map(|ock| ock.0),
                zip32_derivation: output.zip32_derivation().as_ref().map(|z| Zip32Derivation {
                    seed_fingerprint: *z.seed_fingerprint(),
                    derivation_path: z.derivation_path().iter().map(|i| i.index()).collect(),
                }),
                user_address: output.user_address().clone(),
                proprietary: output.proprietary().clone(),
            })
            .collect();

        Self {
            spends,
            outputs,
            value_sum: bundle.value_sum().to_raw(),
            // A deferred anchor (ZIP 374) is absent on the wire.
            anchor: (!bundle.anchor_deferred()).then(|| bundle.anchor().to_bytes()),
            bsk: bundle
                .bsk()
                .as_ref()
                .map(|bsk| SecretKeyBytes::new(bsk.to_bytes())),
        }
    }
}

/// Errors that can occur while parsing a Sapling bundle into the form used by
/// the `sapling` crate.
#[cfg(feature = "sapling")]
#[derive(Debug)]
#[non_exhaustive]
pub enum ParseError {
    /// The operation requires the bundle's `anchor` to be set, but it was absent.
    ///
    /// For a v6 transaction, an Updater can resolve this by setting the anchor; see
    /// [ZIP 374: Anchors and pre-authorization](https://zips.z.cash/zip-0374#anchorsandpre-authorization).
    MissingAnchor,
    /// The bundle's remaining fields were structurally invalid.
    Bundle(sapling::pczt::ParseError),
}

#[cfg(feature = "sapling")]
impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingAnchor => f.write_str("missing Sapling anchor"),
            Self::Bundle(error) => error.fmt(f),
        }
    }
}

#[cfg(feature = "sapling")]
impl core::error::Error for ParseError {}

#[cfg(feature = "sapling")]
impl From<sapling::pczt::ParseError> for ParseError {
    fn from(e: sapling::pczt::ParseError) -> Self {
        ParseError::Bundle(e)
    }
}

/// Errors that can occur while checking that a Sapling bundle's spend witnesses are
/// consistent with its anchor.
#[cfg(feature = "sapling")]
#[derive(Debug)]
pub(crate) enum AnchorConsistencyError {
    /// A spend has a `witness` but is missing note data required
    /// to compute its Merkle path root.
    IncompleteSpendData,
    /// A non-zero-valued spend's `witness` does not root to the given anchor.
    WitnessDoesNotRootToAnchor,
}

/// Checks that the present spend witnesses of a Sapling bundle root to the anchor of
/// the bundle (\[ZIP 374\] "Anchors and pre-authorization").
///
/// - Preconditions: none.
/// - Inputs: `bundle` is the parsed bundle to check.
/// - Outputs: `Ok(())` if the anchor of `bundle` is deferred, or if the witness of each
///   spend of non-zero value is absent or roots the spent note to the anchor. The Sapling
///   circuit does not check the Merkle path of a spend of zero value, so the check skips
///   such spends. Otherwise, one of these errors:
///   - [`AnchorConsistencyError::IncompleteSpendData`] if a spend has a witness but
///     lacks the note data that computes the root;
///   - [`AnchorConsistencyError::WitnessDoesNotRootToAnchor`] if a witness roots the
///     spent note to a different anchor.
/// - Side effects: none.
///
/// [ZIP 374]: https://zips.z.cash/zip-0374#anchorsandpre-authorization
#[cfg(feature = "sapling")]
pub(crate) fn verify_witnesses_root_to_anchor(
    bundle: &sapling::pczt::Bundle,
) -> Result<(), AnchorConsistencyError> {
    if bundle.anchor_deferred() {
        return Ok(());
    }
    let anchor = *bundle.anchor();
    for spend in bundle.spends() {
        let Some(witness) = spend.witness() else {
            continue;
        };
        let value = spend
            .value()
            .ok_or(AnchorConsistencyError::IncompleteSpendData)?;
        if value.inner() == 0 {
            continue;
        }

        let recipient = spend
            .recipient()
            .ok_or(AnchorConsistencyError::IncompleteSpendData)?;
        let rseed = (*spend.rseed()).ok_or(AnchorConsistencyError::IncompleteSpendData)?;

        let note = sapling::Note::from_parts(recipient, value, rseed);
        let leaf = sapling::Node::from_cmu(&note.cmu());
        let computed_anchor: sapling::Anchor = witness.root(leaf).into();

        if computed_anchor != anchor {
            return Err(AnchorConsistencyError::WitnessDoesNotRootToAnchor);
        }
    }

    Ok(())
}

#[cfg(all(test, feature = "sapling"))]
mod tests {
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

    use super::{Bundle, ParseError, filler_spend};
    use crate::common::AnchorRequirement;

    fn output_only_bundle() -> Bundle {
        let recipient = sapling::zip32::ExtendedSpendingKey::master(&[0; 32])
            .expect("the derivation path yields a valid key")
            .to_diversifiable_full_viewing_key()
            .default_address()
            .1;
        let mut builder = sapling::builder::Builder::new(
            sapling::note_encryption::Zip212Enforcement::On,
            sapling::builder::BundleType::DEFAULT,
            sapling::Anchor::empty_tree(),
        );
        builder
            .add_output(
                None,
                recipient,
                sapling::value::NoteValue::from_raw(1),
                [0; 512],
            )
            .unwrap();
        let (bundle, _) = builder
            .build_for_pczt(ChaCha20Rng::from_seed([0; 32]))
            .unwrap();
        let mut bundle = Bundle::serialize_from(bundle);
        bundle.anchor = None;
        bundle
    }

    /// A bundle with spends still requires its anchor: parsing a spend-carrying
    /// bundle without one fails with a typed error rather than proceeding (the
    /// anchor check happens before the spends are validated, so filler bytes
    /// suffice here).
    #[test]
    fn spending_bundle_requires_anchor_when_required() {
        let mut bundle = output_only_bundle();
        bundle.spends.push(filler_spend());

        assert!(matches!(
            bundle.into_parsed(AnchorRequirement::Required),
            Err(ParseError::MissingAnchor)
        ));
    }

    /// A bundle without spends does not depend on its anchor (ZIP 374), so an absent
    /// anchor parses as deferred under [`AnchorRequirement::Required`], and stays absent
    /// when the parsed bundle is serialized again.
    #[test]
    fn output_only_bundle_parses_without_anchor_when_required() {
        let bundle = output_only_bundle();
        let output_count = bundle.outputs.len();

        let parsed = bundle.into_parsed(AnchorRequirement::Required).unwrap();
        assert!(parsed.anchor_deferred());
        assert!(parsed.spends().is_empty());
        assert_eq!(parsed.outputs().len(), output_count);

        let reserialized = Bundle::serialize_from(parsed);
        assert!(reserialized.anchor.is_none());
        assert_eq!(reserialized.outputs.len(), output_count);
    }

    /// A v1-encoded output-only bundle decodes with an absent anchor, parses under
    /// [`AnchorRequirement::Required`], and keeps the absent anchor when the parsed
    /// bundle is serialized again.
    #[test]
    fn v1_output_only_bundle_parses_when_anchor_required() {
        let bundle = output_only_bundle();
        let output_count = bundle.outputs.len();

        let encoded = super::v1::Bundle::try_from(bundle)
            .expect("an output-only bundle's absent anchor falls back to DEFAULT_ANCHOR");
        let decoded = Bundle::from(encoded);
        assert!(decoded.anchor.is_none());

        let parsed = decoded
            .into_parsed(AnchorRequirement::Required)
            .expect("a bundle without spends does not require an anchor");
        assert!(parsed.anchor_deferred());
        assert_eq!(parsed.outputs().len(), output_count);

        let reserialized = Bundle::serialize_from(parsed);
        assert!(reserialized.anchor.is_none());
        assert_eq!(reserialized.outputs.len(), output_count);
    }

    /// The empty Sapling note-commitment tree's root is non-zero, so an all-zero
    /// anchor can never be a real tree root: the all-zero `DEFAULT_ANCHOR` is
    /// unambiguously the v1 encoding's placeholder, not an anchor a bundle could
    /// have carried. A spend-less bundle with the empty-tree root therefore
    /// round-trips its real anchor through the v1 encoding unchanged.
    #[test]
    fn v1_spendless_bundle_preserves_the_empty_tree_root() {
        let root = sapling::Anchor::empty_tree().to_bytes();
        assert_ne!(root, crate::sapling::DEFAULT_ANCHOR);

        let mut bundle = output_only_bundle();
        bundle.anchor = Some(root);

        let encoded = super::v1::Bundle::try_from(bundle)
            .expect("a real anchor is representable in the v1 encoding");

        let decoded = Bundle::from(encoded);
        assert_eq!(decoded.anchor, Some(root));
    }

    #[test]
    fn output_only_bundle_preserves_absent_anchor_when_not_required() {
        let bundle = output_only_bundle();
        let output_count = bundle.outputs.len();

        let parsed = bundle.into_parsed(AnchorRequirement::NotRequired).unwrap();
        assert!(parsed.anchor_deferred());
        assert!(parsed.spends().is_empty());
        assert_eq!(parsed.outputs().len(), output_count);

        let reserialized = Bundle::serialize_from(parsed);
        assert!(reserialized.anchor.is_none());
        assert_eq!(reserialized.outputs.len(), output_count);
    }

    /// The tree position of the note that [`unwitnessed_spend_bundle`] spends.
    const UNWITNESSED_SPEND_POSITION: u32 = 7;

    /// A bundle with a deferred anchor and a spend that has a `position` and no
    /// `witness`, the full viewing key of the spent note, and the index of the spend.
    fn unwitnessed_spend_bundle() -> (Bundle, sapling::keys::FullViewingKey, usize) {
        let extsk = sapling::zip32::ExtendedSpendingKey::master(&[1; 32])
            .expect("the derivation path yields a valid key");
        let dfvk = extsk.to_diversifiable_full_viewing_key();
        let note = sapling::Note::from_parts(
            dfvk.default_address().1,
            sapling::value::NoteValue::from_raw(1),
            sapling::Rseed::AfterZip212([2; 32]),
        );
        let mut builder = sapling::builder::Builder::new_with_anchor_deferred(
            sapling::note_encryption::Zip212Enforcement::On,
            sapling::builder::BundleType::DEFAULT,
        );
        builder
            .add_spend_unwitnessed(
                dfvk.fvk().clone(),
                note,
                u64::from(UNWITNESSED_SPEND_POSITION).into(),
            )
            .unwrap();
        let (bundle, metadata) = builder
            .build_for_pczt(ChaCha20Rng::from_seed([0; 32]))
            .unwrap();
        (
            Bundle::serialize_from(bundle),
            dfvk.fvk().clone(),
            metadata.spend_index(0).unwrap(),
        )
    }

    /// A spend without a witness keeps its `position` through serialization, so a
    /// Signer can verify its nullifier.
    #[test]
    fn unwitnessed_spend_position_lets_a_signer_verify_the_nullifier() {
        let (bundle, fvk, index) = unwitnessed_spend_bundle();
        assert!(bundle.anchor.is_none());
        assert_eq!(
            bundle.spends[index].position,
            Some(UNWITNESSED_SPEND_POSITION)
        );
        assert!(bundle.spends[index].witness.is_none());

        let parsed = bundle.into_parsed(AnchorRequirement::NotRequired).unwrap();
        assert!(parsed.anchor_deferred());
        parsed.spends()[index].verify_nullifier(Some(&fvk)).unwrap();
    }

    /// The v2 encoding omits `position`, and its parser takes the position from
    /// `witness`.
    #[test]
    fn v2_encoding_takes_the_position_from_the_witness() {
        let round_trip = |bundle: Bundle| -> Bundle {
            let encoded = postcard::to_allocvec(&super::v2::Bundle::from(bundle)).unwrap();
            postcard::from_bytes::<super::v2::Bundle>(&encoded)
                .unwrap()
                .into()
        };
        let (bundle, _, index) = unwitnessed_spend_bundle();
        assert!(round_trip(bundle.clone()).spends[index].position.is_none());

        let mut witnessed = bundle;
        witnessed.spends[index].witness = Some((UNWITNESSED_SPEND_POSITION, [[0; 32]; 32]));
        assert_eq!(round_trip(witnessed.clone()), witnessed);
    }

    /// The v3 encoding keeps the `position` of a spend that has no witness.
    #[test]
    fn v3_encoding_keeps_the_position_of_an_unwitnessed_spend() {
        let (bundle, _, _) = unwitnessed_spend_bundle();
        let encoded = postcard::to_allocvec(&super::v3::Bundle::from(bundle.clone())).unwrap();
        let decoded: Bundle = postcard::from_bytes::<super::v3::Bundle>(&encoded)
            .unwrap()
            .into();
        assert_eq!(decoded, bundle);
    }
}

/// Proptest strategies for Sapling PCZT data.
#[cfg(test)]
pub(crate) mod testing {
    use proptest::{option, prelude::*};

    use super::{Bundle, EMPTY_BUNDLE};
    use crate::common::SecretKeyBytes;

    /// A bundle with no spends or outputs and arbitrary remaining fields.
    pub(crate) fn arb_actionless_bundle() -> impl Strategy<Value = Bundle> {
        (
            any::<i64>(),
            option::of(prop::array::uniform(any::<u8>())),
            option::of(prop::array::uniform(any::<u8>()).prop_map(SecretKeyBytes::new)),
        )
            .prop_map(|(value_sum, anchor, bsk)| Bundle {
                value_sum: value_sum.into(),
                anchor,
                bsk,
                ..EMPTY_BUNDLE
            })
    }
}
