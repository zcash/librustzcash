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

const GROTH_PROOF_SIZE: usize = 48 + 96 + 48;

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

/// The default anchor used in place of an absent anchor: when a spend-less Sapling
/// bundle is encoded as v1 (whose anchor field is mandatory), and as the parse-time
/// placeholder for the absent anchor of a bundle with no Sapling spends.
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

        // If `bsk` is set on either bundle, the IO Finalizer has run, which means we
        // cannot have differing numbers of spends or outputs, and the value balances must
        // match.
        match (self.bsk.as_mut(), bsk) {
            (Some(lhs), Some(rhs)) if lhs != &rhs => return None,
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

        Some(self)
    }
}

/// Types for the v1 Sapling PCZT encoding.
pub(crate) mod v1 {
    use alloc::vec::Vec;

    use serde::{Deserialize, Serialize};

    /// PCZT fields that are specific to producing the transaction's Sapling
    /// bundle.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub(crate) struct Bundle {
        spends: Vec<super::Spend>,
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
                spends: bundle.spends,
                outputs: bundle.outputs,
                value_sum: bundle.value_sum,
                anchor,
                bsk: bundle.bsk,
            })
        }
    }

    impl From<Bundle> for super::Bundle {
        fn from(bundle: Bundle) -> Self {
            // The v1 encoding has no placeholder for a missing anchor, so the v1
            // encoder substitutes `DEFAULT_ANCHOR` wherever the bundle has no
            // spends (an empty bundle, or an output-only bundle whose anchor is
            // absent from the transaction itself: the v5 transaction format only
            // carries `anchorSapling` when it has Sapling spends). Undo that
            // substitution here, mirroring the normalization the Orchard decoder
            // applies for the same case, and the `is_default_empty` treatment the
            // v2 encoder applies, so that decoding a spend-less bundle yields the
            // anchor the v1 encoder received.
            //
            // This is unambiguous: a real anchor is a root of the Sapling note
            // commitment tree, and the empty-tree root (the only root a spend-less
            // bundle could plausibly carry) is non-zero, so an all-zero anchor is
            // only ever the encoder's placeholder. The one consequence is that a
            // spend-less bundle whose anchor is literally `Some(DEFAULT_ANCHOR)`
            // cannot be distinguished from one whose anchor was absent; such an
            // anchor is never a real tree root, so the v1 format cannot represent
            // it (the v1 encoder substitutes the placeholder for it all the same).
            let anchor = if bundle.spends.is_empty() && bundle.anchor == super::DEFAULT_ANCHOR {
                None
            } else {
                Some(bundle.anchor)
            };

            Self {
                spends: bundle.spends,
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
    /// Encodes a logical Sapling bundle for the v2 PCZT format, owning the
    /// decision of whether the bundle can be omitted. A bundle that is exactly
    /// equal to [`super::EMPTY_BUNDLE`] serializes to `None` and is dropped from
    /// the encoding. An otherwise-empty bundle carrying
    /// [`super::DEFAULT_ANCHOR`] is treated as empty for this purpose.
    pub(crate) fn encode(bundle: super::Bundle) -> Option<super::Bundle> {
        (!is_default_empty(&bundle)).then_some(bundle)
    }

    fn is_default_empty(bundle: &super::Bundle) -> bool {
        let mut bundle = bundle.clone();
        if bundle.anchor == Some(super::DEFAULT_ANCHOR) {
            bundle.anchor = None;
        }

        bundle == super::EMPTY_BUNDLE
    }
}

#[cfg(feature = "sapling")]
impl Bundle {
    /// Parses this bundle into the form used by the `sapling` crate.
    ///
    /// If the bundle's `anchor` is absent and `anchor_requirement` is
    /// [`AnchorRequirement::Required`], returns [`ParseError::MissingAnchor`] unless the
    /// bundle has no spends (a bundle without spends does not carry an anchor in the
    /// v5 transaction format, and nothing in a spend-less bundle depends on the
    /// anchor's value).
    ///
    /// [`AnchorRequirement::Required`]: crate::common::AnchorRequirement::Required
    pub(crate) fn into_parsed(
        self,
        anchor_requirement: crate::common::AnchorRequirement,
    ) -> Result<Parsed, ParseError> {
        let wire_anchor = self.anchor;
        let anchor = anchor_requirement
            .resolve(wire_anchor, self.spends.is_empty())
            .ok_or(ParseError::MissingAnchor)?;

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
                    // The PCZT format records a spent note's position only in its witness.
                    None,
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

        let bundle = sapling::pczt::Bundle::parse(
            spends,
            outputs,
            self.value_sum,
            // `anchor_requirement` has already resolved an absent anchor, so the bundle is
            // never parsed with a deferred anchor.
            Some(anchor),
            self.bsk.as_ref().map(|bsk| *bsk.expose_secret()),
        )?;

        Ok(Parsed {
            bundle,
            wire_anchor,
        })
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
            anchor: Some(bundle.anchor().to_bytes()),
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
impl From<sapling::pczt::ParseError> for ParseError {
    fn from(e: sapling::pczt::ParseError) -> Self {
        ParseError::Bundle(e)
    }
}

/// Errors that can occur while checking that a Sapling bundle's spend witnesses are
/// consistent with its anchor.
#[cfg(all(feature = "sapling", feature = "prover"))]
#[derive(Debug)]
#[non_exhaustive]
pub enum AnchorConsistencyError {
    /// A non-zero-valued spend has a `witness` but is missing other note data required
    /// to compute its Merkle path root.
    IncompleteSpendData,
    /// A non-zero-valued spend's `witness` does not root to the given anchor.
    WitnessDoesNotRootToAnchor,
}

/// Checks that every non-zero-valued spend in `bundle` whose `witness` is present has a
/// Merkle path that roots to `anchor` (\[ZIP 374\] "Anchors and pre-authorization").
///
/// Zero-valued spends are skipped, as their Merkle paths are not checked by the Sapling
/// circuit.
///
/// [ZIP 374]: https://zips.z.cash/zip-0374#anchorsandpre-authorization
#[cfg(all(feature = "sapling", feature = "prover"))]
pub(crate) fn verify_witnesses_root_to_anchor(
    bundle: &sapling::pczt::Bundle,
    anchor: sapling::Anchor,
) -> Result<(), AnchorConsistencyError> {
    for spend in bundle.spends() {
        let Some(witness) = spend.witness() else {
            continue;
        };
        let Some(value) = spend.value() else {
            continue;
        };
        if value.inner() == 0 {
            continue;
        }

        let recipient = spend
            .recipient()
            .ok_or(AnchorConsistencyError::IncompleteSpendData)?;
        let rseed = (*spend.rseed()).ok_or(AnchorConsistencyError::IncompleteSpendData)?;

        let note = sapling::Note::from_parts(recipient, *value, rseed);
        let leaf = sapling::Node::from_cmu(&note.cmu());
        let computed_anchor: sapling::Anchor = witness.root(leaf).into();

        if computed_anchor != anchor {
            return Err(AnchorConsistencyError::WitnessDoesNotRootToAnchor);
        }
    }

    Ok(())
}

/// The result of parsing a Sapling bundle via [`Bundle::into_parsed`].
///
/// Carries the bundle's original wire `anchor` alongside the parsed form, so that
/// [`Parsed::reserialize`] can restore it after an operation that does not itself
/// change the anchor, even though parsing may have substituted a placeholder for it
/// (see [ZIP 374: Anchors and pre-authorization](https://zips.z.cash/zip-0374#anchorsandpre-authorization)).
#[cfg(feature = "sapling")]
pub(crate) struct Parsed {
    pub(crate) bundle: sapling::pczt::Bundle,
    pub(crate) wire_anchor: Option<[u8; 32]>,
}

#[cfg(feature = "sapling")]
impl Parsed {
    /// Serializes the parsed bundle back into its wire representation, using
    /// [`Self::wire_anchor`] as the result's `anchor` in place of any placeholder
    /// substituted while parsing.
    ///
    /// Must not be used after an operation that legitimately changes the anchor;
    /// such operations should set `wire_anchor` to the new value first.
    pub(crate) fn reserialize(self) -> Bundle {
        Bundle {
            anchor: self.wire_anchor,
            ..Bundle::serialize_from(self.bundle)
        }
    }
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

    /// A bundle without spends does not carry an anchor in the v5 transaction
    /// format, so an absent anchor parses with a placeholder even under
    /// [`AnchorRequirement::Required`], and the absent wire anchor survives a
    /// round trip through the parsed form.
    #[test]
    fn output_only_bundle_parses_without_anchor_when_required() {
        let bundle = output_only_bundle();
        let output_count = bundle.outputs.len();

        let parsed = bundle.into_parsed(AnchorRequirement::Required).unwrap();
        assert!(parsed.bundle.spends().is_empty());
        assert_eq!(parsed.bundle.outputs().len(), output_count);
        assert_eq!(
            parsed.bundle.anchor().to_bytes(),
            crate::common::PLACEHOLDER_ANCHOR
        );

        let reserialized = parsed.reserialize();
        assert!(reserialized.anchor.is_none());
        assert_eq!(reserialized.outputs.len(), output_count);
    }

    /// A v1-encoded output-only bundle round-trips through a parsed role with its
    /// absent anchor intact: decoding restores `None`, parsing under
    /// [`AnchorRequirement::Required`] substitutes the placeholder, and
    /// reserializing restores `None` again.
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
        assert_eq!(parsed.bundle.outputs().len(), output_count);

        let reserialized = parsed.reserialize();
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
        assert!(parsed.bundle.spends().is_empty());
        assert_eq!(parsed.bundle.outputs().len(), output_count);

        let reserialized = parsed.reserialize();
        assert!(reserialized.anchor.is_none());
        assert_eq!(reserialized.outputs.len(), output_count);
    }
}
