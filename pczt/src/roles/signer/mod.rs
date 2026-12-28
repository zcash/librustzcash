//! The Signer role (capability holders can contribute).
//!
//! - Needs the spend authorization randomizers to create signatures.
//! - Needs sufficient information to verify that the proof is over the correct data,
//!   without needing to verify the proof itself.
//! - A Signer should only need to implement:
//!   - Pedersen commitments using Jubjub / Pallas arithmetic (for note and value
//!     commitments)
//!   - BLAKE2b and BLAKE2s (and the various PRFs / CRHs they are used in)
//!   - Nullifier check (using Jubjub / Pallas arithmetic)
//!   - KDF plus note decryption (AEAD_CHACHA20_POLY1305)
//!   - SignatureHash algorithm
//!   - Signatures (RedJubjub / RedPallas)
//!   - A source of randomness.
//!
//! # Confirming a V7 transaction
//!
//! A signer that requests user confirmation must display a nonzero
//! `Global::zip233_amount()` explicitly as an amount removed from circulation.
//! Outputs and `Global::fee()` do not include this amount. This crate exposes
//! the values but does not implement a wallet's confirmation interface.
//!
//! # Outputs a Signer must tolerate
//!
//! A zero-valued Orchard-protocol output whose `enc_ciphertext` does not decrypt is
//! well-formed. A Signer MUST classify it as a tolerable dummy output, and MUST NOT
//! reconstruct an expected ciphertext and reject the mismatch.
//!
//! After NU6.3 every Orchard-pool action is subject to the same-address restriction, so
//! spending in the Orchard pool pairs each real spend with a fabricated zero-valued
//! output addressed to the spent note's own receiver. That output's `enc_ciphertext` is
//! random bytes rather than an encryption of the note plaintext ([ZIP 326]): a real
//! encryption would trial-decrypt under the receiver's incoming viewing key in the same
//! action that carries the spend's nullifier, letting any holder of that key link the
//! nullifier to the address and so detect the spend.
//!
//! Such an output carries explicit `recipient`, `value`, and `rseed` fields but no
//! `user_address`, so a Signer reads a value of zero and recovers nothing from the
//! ciphertext. The note and its commitment are unaffected: a role that parses the PCZT
//! derives an omitted `cmx` from these fields, as for any other output.
//!
//! # Signing before the anchor and witnesses are known
//!
//! For v6 and later transaction formats, a Signer MAY sign a spend whose `witness` is
//! absent, in a bundle whose `anchor` is absent ([ZIP 374]).
//!
//! A v6 txid digest excludes shielded anchors, committing them in the authorizing-data
//! digest instead, and a witness never enters the transaction. The sighash therefore
//! binds every economically meaningful field — nullifiers, value commitments, outputs,
//! and value balances — while the anchor, witnesses, and proofs govern only whether the
//! transaction can be mined, not what it does once it is. They are installed by
//! [`Updater`] before proving.
//!
//! This is what allows a chain of transactions to be signed in one session, before the
//! parent whose outputs they spend has been mined or even broadcast. A Signer's user
//! interface should be able to convey that a batch contains transactions spending the
//! outputs of an in-batch, not-yet-mined parent.
//!
//! For v5 the sighash commits to the anchor, so it must be present before signing.
//!
//! [ZIP 326]: https://zips.z.cash/zip-0326#fabricatedsame-addressoutputsandrandomizednoteciphertexts
//! [ZIP 374]: https://zips.z.cash/zip-0374#anchorsandpre-authorization
//! [`Updater`]: crate::roles::updater::Updater

use alloc::vec::Vec;

use orchard::primitives::redpallas;
use rand_core::{CryptoRng, Rng};
use zcash_address::ZcashAddress;
use zcash_keys::{address::Receiver, keys::transparent::pq::pczt_output_receiver};
use zcash_protocol::consensus::{NetworkConstants, NetworkType};

use ::transparent::sighash::{SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE, SighashPolicy};
use zcash_primitives::transaction::sighash::V7SignatureContext;

use {
    ::transparent::{
        address::TransparentAddress,
        builder::{PqSigner, PqSigningOutcome, PqSigningRequest},
        bundle::pq::{SpendBody, bonsai},
        pczt::VerifyError as PqVerifyError,
        sighash::SighashType,
    },
    alloc::collections::BTreeSet,
};

use crate::{
    ExtractError, ParsedPczt, Pczt, PcztSighashData,
    common::{
        FLAG_HAS_SIGHASH_SINGLE, FLAG_SHIELDED_MODIFIABLE, FLAG_TRANSPARENT_INPUTS_MODIFIABLE,
        FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE, Global,
    },
    precompute_sighash_data,
    validation::BranchPolicy,
};

pub use crate::EffectsOnly;

pub mod batch;

/// A spend authorization signature for an action in an Orchard-protocol value pool.
///
/// This type only represents signatures for the Orchard and Ironwood value pools; it
/// does not represent Sapling spend authorization signatures. It can be used by external
/// signers that return signatures separately from a PCZT. The value pool and action index
/// identify where the signature belongs when it is later applied with
/// [`Signer::apply_orchard_spend_auth_signature`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendAuthSignature {
    value_pool: orchard::ValuePool,
    action_index: usize,
    signature: [u8; 64],
}

impl SpendAuthSignature {
    /// Constructs a spend authorization signature for the action at `action_index`
    /// in `value_pool`.
    pub fn from_parts(
        value_pool: orchard::ValuePool,
        action_index: usize,
        signature: [u8; 64],
    ) -> Self {
        Self {
            value_pool,
            action_index,
            signature,
        }
    }

    /// Returns the Orchard-protocol value pool containing the signed action.
    pub fn value_pool(&self) -> orchard::ValuePool {
        self.value_pool
    }

    /// Returns the index of the signed action within its value pool's bundle.
    pub fn action_index(&self) -> usize {
        self.action_index
    }

    /// Returns the raw RedPallas spend authorization signature bytes.
    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }
}

/// Extracts the Orchard-protocol spend authorization signatures present in `pczt`.
///
/// The returned signatures are tagged with their Orchard or Ironwood value pool and
/// action index, so they can be transported independently and later applied to a
/// corresponding PCZT with [`Signer::apply_orchard_spend_auth_signature`]. Actions
/// without a spend authorization signature are omitted.
pub fn extract_orchard_spend_auth_signatures(pczt: &Pczt) -> Vec<SpendAuthSignature> {
    fn extract_from_bundle(
        signatures: &mut Vec<SpendAuthSignature>,
        value_pool: orchard::ValuePool,
        bundle: &crate::orchard::Bundle,
    ) {
        for (action_index, action) in bundle.actions().iter().enumerate() {
            if let Some(signature) = action.spend().spend_auth_sig() {
                signatures.push(SpendAuthSignature::from_parts(
                    value_pool,
                    action_index,
                    *signature,
                ));
            }
        }
    }

    let mut signatures = Vec::new();
    extract_from_bundle(&mut signatures, orchard::ValuePool::Orchard, pczt.orchard());
    extract_from_bundle(
        &mut signatures,
        orchard::ValuePool::Ironwood,
        pczt.ironwood(),
    );
    signatures
}

pub struct Signer {
    global: Global,
    transparent: transparent::pczt::Bundle<zcash_protocol::value::Zatoshis>,
    sapling: ::sapling::pczt::Bundle,
    orchard: ::orchard::pczt::Bundle,
    ironwood: ::orchard::pczt::Bundle,
    empty_ironwood: Option<crate::orchard::Bundle>,
    /// Cached across multiple signatures.
    sighash_data: PcztSighashData,
    shielded_sighash: Option<[u8; 32]>,
    transparent_sighash_policy: SighashPolicy,
}

impl Signer {
    /// Checks that the sighash policy of this Signer permits `SIGHASH_ALL`, the only
    /// sighash type of a PQ input signature.
    ///
    /// # Errors
    ///
    /// [`Error::TransparentSign`] with `SignerError::DisallowedSighashType` if the policy
    /// does not permit it.
    fn check_pq_sighash_policy(&self) -> Result<(), Error> {
        if self.transparent_sighash_policy().permits(SighashType::ALL) {
            Ok(())
        } else {
            Err(Error::TransparentSign(
                transparent::pczt::SignerError::DisallowedSighashType(SighashType::ALL),
            ))
        }
    }

    /// Computes the variant 0 digest of the PQ input at `index`. The body's
    /// commitment is checked before exposing a digest that could be signed. A threshold
    /// body whose keys are not sorted gives no digest: the draft Revision 1 of ZIP 48
    /// tells a signer to refuse it.
    pub fn pq_sighash(&self, index: usize) -> Result<[u8; 32], Error> {
        self.check_pq_sighash_policy()?;
        let input = self
            .transparent
            .pq_inputs()
            .get(index)
            .ok_or(Error::InvalidIndex)?;
        input.signer_body().map_err(Error::PqVerify)?;
        let PcztSighashData::V7(data) = &self.sighash_data else {
            return Err(Error::UnsupportedPqTransaction);
        };
        data.signature_hash(&V7SignatureContext::Pq { index })
            .map(|digest| *digest.as_ref())
            .map_err(ExtractError::Sighash)
            .map_err(Error::from)
    }

    /// Adds a separately produced Bonsai signature, verifying it under the
    /// input's single key and its V7 digest before storing it.
    pub fn append_pq_signature(
        &mut self,
        index: usize,
        signature: bonsai::Signature,
    ) -> Result<(), Error> {
        let digest = self.pq_sighash(index)?;
        self.transparent
            .pq_inputs_mut()
            .get_mut(index)
            .ok_or(Error::InvalidIndex)?
            .append_signature(digest, signature)
            .map_err(Error::TransparentSign)?;
        self.global.freeze_modifications();
        Ok(())
    }

    /// Adds a separately produced Bonsai signature by `key`, verifying it under the
    /// input's V7 digest before storing it.
    ///
    /// `key` must be a key of the input's single-key or threshold body.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidIndex`] if there is no PQ input at `index`.
    /// - The errors of [`Self::pq_sighash`].
    /// - [`Error::PqVerify`] if the body is a threshold body whose keys are not sorted.
    /// - [`Error::TransparentSign`] if `key` is not a key of the body, or if `signature`
    ///   does not verify.
    pub fn append_pq_signature_by(
        &mut self,
        index: usize,
        key: &bonsai::PublicKey,
        signature: bonsai::Signature,
    ) -> Result<(), Error> {
        let digest = self.pq_sighash(index)?;
        self.transparent
            .pq_inputs_mut()
            .get_mut(index)
            .ok_or(Error::InvalidIndex)?
            .append_signature_by(key, digest, signature)
            .map_err(Error::TransparentSign)?;
        self.global.freeze_modifications();
        Ok(())
    }

    /// Signs every PQ input in one atomic batch with a [`PqSigner`].
    ///
    /// A single-key input is signed with its key. A threshold input is signed with each key
    /// of its body that [`PqSigner::held_keys`] returns. So a threshold input needs a signer
    /// that overrides `held_keys`: the default returns no key.
    ///
    /// This method checks only that each key is a key of its input's body. It signs with a
    /// held key wherever the key occurs in a body of the PCZT. It does not check that a
    /// body, the outputs or the change belong to a policy that the caller accepted. The
    /// caller must make those checks before it signs. For a PQ wallet
    /// policy of ZIP 48, `pczt::zip48::pq::verify_pq_policy` makes those checks.
    ///
    /// An empty PQ input list is an error, not a successful signing. A missing
    /// key is an error for this all-input operation. Use
    /// [`Self::sign_pq_indices`] to sign only inputs for which the signer has keys.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::sign_pq_indices`], for every PQ input.
    pub fn sign_pq<S: PqSigner>(&mut self, signer: &S) -> Result<(), PqSigningError<S::Error>> {
        let indices: Vec<_> = (0..self.transparent.pq_inputs().len()).collect();
        self.sign_pq_indices(&indices, signer)
    }

    /// Signs the selected PQ input indices in one atomic batch. The indices
    /// must be distinct and nonempty; other PQ inputs are left untouched.
    /// All selected bodies and digests are checked before requesting signatures.
    /// A missing key, incorrect signature count, or invalid signature rejects
    /// the entire batch without storing any signatures.
    ///
    /// A single-key input is signed with its key. A threshold input is signed with each key
    /// of its body that [`PqSigner::held_keys`] returns. The signer answers that question
    /// once, for the keys of every selected threshold input. So a threshold input needs a
    /// signer that overrides `held_keys`: the default returns no key.
    ///
    /// This method checks only that each key is a key of its input's body. It signs with a
    /// held key wherever the key occurs in a selected body. It does not check that a body,
    /// the outputs or the change belong to a policy that the caller accepted. The caller
    /// must make those checks before it signs. For a PQ wallet
    /// policy of ZIP 48, `pczt::zip48::pq::verify_pq_policy` makes those checks.
    ///
    /// # Errors
    ///
    /// Each error that holds a position holds the position in `indices`.
    ///
    /// - [`PqSigningError::DuplicateInput`] if an index occurs twice.
    /// - [`PqSigningError::Pczt`] with [`Error::InvalidIndex`] if there is no PQ input at an
    ///   index.
    /// - [`PqSigningError::InvalidBody`] if the body of a selected input is missing, does
    ///   not match its coin, or is neither a single-key nor a threshold body.
    /// - [`PqSigningError::UnsortedKeys`] if the body of a selected input is a threshold body
    ///   whose keys are not sorted.
    /// - [`PqSigningError::Pczt`] with an error of [`Self::pq_sighash`] if the sighash policy
    ///   of this Signer does not permit `SIGHASH_ALL`. The signer is then not asked which
    ///   keys it holds.
    /// - [`PqSigningError::Signer`] if [`PqSigner::held_keys`] returns an error.
    /// - [`PqSigningError::NoHeldKey`] if `held_keys` returns no key of a selected threshold
    ///   input.
    /// - The errors of [`Self::sign_pq_keys`], for the keys of each selected input.
    pub fn sign_pq_indices<S: PqSigner>(
        &mut self,
        indices: &[usize],
        signer: &S,
    ) -> Result<(), PqSigningError<S::Error>> {
        let mut seen = BTreeSet::new();
        let mut bodies = Vec::with_capacity(indices.len());
        for (position, &index) in indices.iter().enumerate() {
            if !seen.insert(index) {
                return Err(PqSigningError::DuplicateInput(position));
            }
            let input = self
                .transparent
                .pq_inputs()
                .get(index)
                .ok_or(PqSigningError::Pczt(Error::InvalidIndex))?;
            let body = match input.signer_body() {
                Ok(body) => body,
                Err(PqVerifyError::UnsortedThresholdKeys) => {
                    return Err(PqSigningError::UnsortedKeys(position));
                }
                Err(e) => return Err(PqSigningError::InvalidBody(e)),
            };
            bodies.push((index, body));
        }

        let candidates = bodies
            .iter()
            .flat_map(|(_, body)| match body {
                SpendBody::SingleKey(_) => &[][..],
                SpendBody::Threshold(threshold) => threshold.keys(),
            })
            .copied()
            .collect::<Vec<_>>();
        // A PQ input is signed only under `SIGHASH_ALL`. When the policy refuses it, the
        // signer is not asked which keys it holds.
        self.check_pq_sighash_policy()
            .map_err(PqSigningError::Pczt)?;
        let held = if candidates.is_empty() {
            BTreeSet::new()
        } else {
            signer
                .held_keys(&candidates)
                .map_err(PqSigningError::Signer)?
                .iter()
                .map(|key| *key.as_bytes())
                .collect::<BTreeSet<_>>()
        };

        // Each selection is a pair of an input and a key. `selection_positions` holds, for
        // each selection, the position of its input in `indices`.
        let mut selections = Vec::with_capacity(bodies.len());
        let mut selection_positions = Vec::with_capacity(bodies.len());
        for (position, (index, body)) in bodies.iter().enumerate() {
            let keys = match body {
                SpendBody::SingleKey(key) => vec![*key],
                SpendBody::Threshold(threshold) => threshold
                    .keys()
                    .iter()
                    .filter(|key| held.contains(key.as_bytes()))
                    .copied()
                    .collect(),
            };
            if keys.is_empty() {
                return Err(PqSigningError::NoHeldKey(position));
            }
            for key in keys {
                selections.push((*index, key));
                selection_positions.push(position);
            }
        }
        // Each position that `sign_pq_keys` reports is the position of a selection, so it is
        // less than the number of selections: `sign_pq_keys` returns `MissingKeyOutOfRange`,
        // which `map_position` keeps, for a position that the signer reported out of range.
        // This maps each position to the position of its input in `indices`.
        self.sign_pq_keys(&selections, signer)
            .map_err(|e| e.map_position(|selection| selection_positions[selection]))
    }

    /// Signs the selected PQ inputs in one atomic batch, each with a selected key of its
    /// body. This signs a threshold body with the keys that the signer holds.
    ///
    /// Inputs: `selections` holds pairs of a PQ input index and a key of that input's
    /// single-key or threshold body. Each pair must be distinct, and the list must not be
    /// empty. An input can occur in more than one pair, with different keys.
    ///
    /// This method checks only that each key is a key of its input's body. It does not
    /// check that the body, the outputs or the change belong to a policy that the caller
    /// accepted. The caller must make those checks before it signs. For a PQ wallet
    /// policy of ZIP 48, `pczt::zip48::pq::verify_pq_policy` makes those checks.
    ///
    /// All selected bodies, keys and digests are checked before the signer is asked. A
    /// missing key, an incorrect signature count, or an invalid signature rejects the
    /// entire batch without storing any signature.
    ///
    /// # Errors
    ///
    /// Each error that holds a position holds the position of the pair in `selections`.
    ///
    /// - [`PqSigningError::NoInputsSelected`] if `selections` is empty.
    /// - [`PqSigningError::DuplicateInput`] if a pair occurs twice.
    /// - [`PqSigningError::Pczt`] with [`Error::InvalidIndex`] if there is no PQ input at the
    ///   index of a pair.
    /// - [`PqSigningError::InvalidBody`] if a body is missing, does not match its coin, or is
    ///   neither a single-key nor a threshold body.
    /// - [`PqSigningError::UnsortedKeys`] if the body of a pair is a threshold body whose
    ///   keys are not sorted.
    /// - [`PqSigningError::KeyNotInBody`] if the key of a pair is not a key of its input's
    ///   body.
    /// - [`PqSigningError::Pczt`] with an error of [`Self::pq_sighash`] if the signature
    ///   digest of a selected input cannot be computed.
    /// - [`PqSigningError::Signer`] if `signer` returns an error.
    /// - [`PqSigningError::MissingKey`] if the signer does not hold the key of a pair.
    /// - [`PqSigningError::MissingKeyOutOfRange`] if the signer reports a missing key at a
    ///   position that is not the position of a pair.
    /// - [`PqSigningError::WrongSignatureCount`] if the signer returns a number of
    ///   signatures other than the number of pairs.
    /// - [`PqSigningError::InvalidSignature`] if a returned signature does not verify.
    pub fn sign_pq_keys<S: PqSigner>(
        &mut self,
        selections: &[(usize, bonsai::PublicKey)],
        signer: &S,
    ) -> Result<(), PqSigningError<S::Error>> {
        if selections.is_empty() {
            return Err(PqSigningError::NoInputsSelected);
        }
        let mut seen = alloc::collections::BTreeSet::new();
        let mut requests = Vec::with_capacity(selections.len());
        for (position, (index, key)) in selections.iter().enumerate() {
            if !seen.insert((*index, *key.as_bytes())) {
                return Err(PqSigningError::DuplicateInput(position));
            }
            let input = self
                .transparent
                .pq_inputs()
                .get(*index)
                .ok_or(PqSigningError::Pczt(Error::InvalidIndex))?;
            // The draft Revision 1 of ZIP 48 lets a signer sign only a threshold body with
            // sorted keys. `signer_body` holds that rule for every signing operation.
            let body = match input.signer_body() {
                Ok(body) => body,
                Err(PqVerifyError::UnsortedThresholdKeys) => {
                    return Err(PqSigningError::UnsortedKeys(position));
                }
                Err(e) => return Err(PqSigningError::InvalidBody(e)),
            };
            if !body.contains(key) {
                return Err(PqSigningError::KeyNotInBody(position));
            }
            let digest = self.pq_sighash(*index).map_err(PqSigningError::Pczt)?;
            requests.push(PqSigningRequest::new(*key, digest));
        }
        let signatures = match signer.sign(&requests).map_err(PqSigningError::Signer)? {
            PqSigningOutcome::Signed(signatures) if signatures.len() == requests.len() => {
                signatures
            }
            PqSigningOutcome::Signed(_) => return Err(PqSigningError::WrongSignatureCount),
            PqSigningOutcome::MissingKey(position) if position < requests.len() => {
                return Err(PqSigningError::MissingKey(position));
            }
            PqSigningOutcome::MissingKey(position) => {
                return Err(PqSigningError::MissingKeyOutOfRange(position));
            }
        };
        for (position, (request, signature)) in requests.iter().zip(&signatures).enumerate() {
            if !request
                .public_key()
                .verify(request.signature_digest(), signature)
            {
                return Err(PqSigningError::InvalidSignature(position));
            }
        }
        // Each request holds the digest of its input, so the digests are not computed again.
        for (((index, key), request), signature) in selections.iter().zip(&requests).zip(signatures)
        {
            let digest = *request.signature_digest();
            self.transparent
                .pq_inputs_mut()
                .get_mut(*index)
                .ok_or(PqSigningError::Pczt(Error::InvalidIndex))?
                .append_signature_by(key, digest, signature)
                .map_err(|e| PqSigningError::Pczt(Error::TransparentSign(e)))?;
        }
        self.global.freeze_modifications();
        Ok(())
    }

    /// Instantiates the Signer role with the given PCZT, for a signer of the given network.
    ///
    /// - Preconditions: None.
    /// - Inputs: `pczt` is the PCZT to sign. `network` is the network of the keys of the
    ///   signer.
    /// - Outputs: the Signer, or one of these errors:
    ///   - [`Error::WrongNetwork`] if `Global.coin_type` of the PCZT is not the coin type
    ///     of `network`;
    ///   - [`Error::UserAddress`] if an output has a `user_address` that is not an address
    ///     of `network` holding the receiver of the output, as [ZIP 374] requires a Signer
    ///     to check. Also if a shielded output has a `user_address`, and its note
    ///     commitment is not the commitment to a note with the `recipient`, `value` and
    ///     `rseed` of the output, or the output lacks one of these fields;
    ///   - [`Error::Extract`] if the transaction version, branch, v7 expiry height or
    ///     signature counts are unsupported, the shielded deltas of a v7 transaction
    ///     violate their pool-specific bounds, or a bundle cannot be extracted.
    /// - Side effects: None. With `pq-key-request`, the Signer removes every answer to a
    ///   request for post-quantum public keys that the PCZT holds, because this signer did
    ///   not write them.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    pub fn new(pczt: Pczt, network: NetworkType) -> Result<Self, Error> {
        Self::with_branch_policy(pczt, network, BranchPolicy::RecognizedOnly)
    }

    /// Instantiates the Signer role with the given PCZT, for a signer of the given network,
    /// whether or not this build recognizes the consensus branch ID of the PCZT.
    ///
    /// Each signature commits to the consensus branch ID of the PCZT. The Signer cannot know
    /// the rules of an unrecognized branch. It checks the PCZT under the rules of the latest
    /// branch that this build recognizes, and those rules can be wrong for the branch of the
    /// PCZT. Before signing, tell the user that the branch is unrecognized, and ask the user
    /// to confirm.
    ///
    /// - Preconditions: None.
    /// - Inputs: `pczt` is the PCZT to sign. `network` is the network of the keys of the
    ///   signer.
    /// - Outputs: the Signer, or an error for a PCZT that [`Self::new`] rejects for a
    ///   reason other than an unrecognized branch.
    /// - Side effects: None. With `pq-key-request`, the Signer removes every answer to a
    ///   request for post-quantum public keys that the PCZT holds.
    #[cfg(zcash_unrecognized_consensus_branch = "allow")]
    pub fn new_allowing_unrecognized_branch(
        pczt: Pczt,
        network: NetworkType,
    ) -> Result<Self, Error> {
        Self::with_branch_policy(pczt, network, BranchPolicy::AllowUnrecognized)
    }

    fn with_branch_policy(
        pczt: Pczt,
        network: NetworkType,
        branch_policy: BranchPolicy,
    ) -> Result<Self, Error> {
        let coin_type = pczt.global.coin_type;
        if coin_type != network.coin_type() {
            return Err(Error::WrongNetwork { coin_type, network });
        }
        #[cfg(feature = "pq-key-request")]
        let pczt = {
            let mut pczt = pczt;
            crate::pq_key_request::redact_responses(&mut pczt.global);
            pczt
        };
        pczt.validate().map_err(ExtractError::InvalidPczt)?;
        pczt.validate_signer_keys()
            .map_err(ExtractError::InvalidPczt)?;
        pczt.validate_v7_shielded_deltas()
            .map_err(ExtractError::InvalidPczt)?;
        let anchor_requirement =
            crate::common::AnchorRequirement::for_pre_authorization(pczt.global.tx_version);
        let empty_ironwood = pczt
            .ironwood
            .actions
            .is_empty()
            .then(|| pczt.ironwood.clone());

        let ParsedPczt {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
            tx_data,
        } = pczt.extract_tx_data(
            branch_policy,
            anchor_requirement,
            |t| {
                t.extract_effects()
                    .map_err(ExtractError::TransparentExtract)
            },
            |s| {
                crate::extract_sapling_effects(s, anchor_requirement)
                    .map_err(ExtractError::SaplingExtract)
            },
            |o| {
                crate::extract_orchard_effects(o, anchor_requirement)
                    .map_err(ExtractError::OrchardExtract)
            },
            |i| {
                crate::extract_orchard_effects(i, anchor_requirement)
                    .map_err(ExtractError::IronwoodExtract)
            },
        )?;
        check_user_addresses(network, &transparent, &sapling, &orchard, &ironwood)?;
        let sighash_data = precompute_sighash_data(&global, tx_data, &transparent)?;
        let shielded_sighash = sighash_data.shared_shielded_sighash()?;

        Ok(Self {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
            empty_ironwood,
            sighash_data,
            shielded_sighash,
            transparent_sighash_policy: SighashPolicy::ALL_ONLY,
        })
    }

    /// Sets the sighash policy that this Signer applies to transparent inputs.
    ///
    /// The default is [`SighashPolicy::ALL_ONLY`]; see [`SighashPolicy`] for why the
    /// sighash type a counterparty placed in the PCZT is only used if this Signer’s own
    /// policy permits it.
    ///
    /// Version 7 variant 0 signatures support only `SIGHASH_ALL`. A policy that permits
    /// it is therefore applied as [`SighashPolicy::ALL_ONLY`]; a policy that does not is
    /// applied as [`SighashPolicy::EMPTY`], under which every input is refused.
    pub fn with_transparent_sighash_policy(mut self, sighash_policy: SighashPolicy) -> Self {
        self.transparent_sighash_policy = sighash_policy;
        self
    }

    /// Returns the policy applied to transparent inputs.
    fn transparent_sighash_policy(&self) -> SighashPolicy {
        if self.global.is_v7() {
            crate::roles::v7_sighash_policy(self.transparent_sighash_policy)
        } else {
            self.transparent_sighash_policy
        }
    }

    /// Calculates the signature digest that must be signed to authorize shielded spends.
    ///
    /// This is the shared digest used by version 5 and version 6 transactions, where
    /// every shielded bundle, Spend, action and binding signature signs the same value.
    /// Version 7 signs each shielded Spend, action and binding signature over its own
    /// digest; use [`Self::sapling_sighash`], [`Self::orchard_sighash`] or
    /// [`Self::ironwood_sighash`] for those.
    ///
    /// This can be used to produce a signature externally suitable for passing to e.g.
    /// [`Self::apply_orchard_signature`].
    ///
    /// Returns [`Error::NoSharedShieldedSighash`] for version 7.
    pub fn shielded_sighash(&self) -> Result<[u8; 32], Error> {
        self.shielded_sighash.ok_or(Error::NoSharedShieldedSighash)
    }

    /// Calculates the signature digest that must be signed to authorize the Sapling Spend
    /// at `index`.
    ///
    /// Before version 7 this is the shared shielded digest; version 7 signs each Spend
    /// over its own index. This can be used to produce a signature externally suitable
    /// for passing to [`Self::apply_sapling_signature`].
    ///
    /// Returns an error if `index` is invalid for this PCZT.
    pub fn sapling_sighash(&self, index: usize) -> Result<[u8; 32], Error> {
        if index >= self.sapling.spends().len() {
            return Err(Error::InvalidIndex);
        }
        if let PcztSighashData::V7(data) = &self.sighash_data {
            return data
                .signature_hash(&V7SignatureContext::SaplingSpend { index })
                .map(|hash| *hash.as_ref())
                .map_err(ExtractError::Sighash)
                .map_err(Error::from);
        }
        self.shielded_sighash()
    }

    /// Calculates the signature digest that must be signed to authorize the Orchard action
    /// at `index`.
    ///
    /// Before version 7 this is the shared shielded digest; version 7 signs each action
    /// over its own index and pool. This can be used to produce a signature externally
    /// suitable for passing to [`Self::apply_orchard_signature`] or
    /// [`Self::apply_orchard_spend_auth_signature`].
    ///
    /// Returns an error if `index` is invalid for this PCZT.
    pub fn orchard_sighash(&self, index: usize) -> Result<[u8; 32], Error> {
        if index >= self.orchard.actions().len() {
            return Err(Error::InvalidIndex);
        }
        if let PcztSighashData::V7(data) = &self.sighash_data {
            return data
                .signature_hash(&V7SignatureContext::OrchardAction { index })
                .map(|hash| *hash.as_ref())
                .map_err(ExtractError::Sighash)
                .map_err(Error::from);
        }
        self.shielded_sighash()
    }

    /// Calculates the signature digest that must be signed to authorize the Ironwood action
    /// at `index`.
    ///
    /// Before version 7 this is the shared shielded digest; version 7 signs each action
    /// over its own index and pool. This can be used to produce a signature externally
    /// suitable for passing to [`Self::apply_ironwood_signature`] or
    /// [`Self::apply_orchard_spend_auth_signature`].
    ///
    /// Returns an error if `index` is invalid for this PCZT.
    pub fn ironwood_sighash(&self, index: usize) -> Result<[u8; 32], Error> {
        if index >= self.ironwood.actions().len() {
            return Err(Error::InvalidIndex);
        }
        if let PcztSighashData::V7(data) = &self.sighash_data {
            return data
                .signature_hash(&V7SignatureContext::IronwoodAction { index })
                .map(|hash| *hash.as_ref())
                .map_err(ExtractError::Sighash)
                .map_err(Error::from);
        }
        self.shielded_sighash()
    }

    /// Calculates the signature digest that must be signed to authorize the transparent
    /// spend at the given index.
    ///
    /// This can be used to produce a signature externally suitable for passing to e.g.
    /// [`Self::append_transparent_signature`].}
    ///
    /// Whoever signs the returned sighash is authorizing whatever it commits to, so the
    /// consistency of the input and the acceptability of its sighash type are checked
    /// here, exactly as they are when this Signer produces the signature itself.
    ///
    /// Returns an error if `index` is invalid for this PCZT.
    pub fn transparent_sighash(&self, index: usize) -> Result<[u8; 32], Error> {
        let input = self
            .transparent
            .inputs()
            .get(index)
            .ok_or(Error::InvalidIndex)?;

        input
            .with_signable_input_with_sighash_policy(
                index,
                |input| self.sighash_data.transparent_sighash(input),
                self.transparent_sighash_policy(),
            )
            .map_err(Error::TransparentSign)?
            .map_err(ExtractError::Sighash)
            .map_err(Error::from)
    }

    /// Signs the transparent spend at the given index with the given spending key.
    ///
    /// It is the caller's responsibility to perform any semantic validity checks on the
    /// PCZT (for example, comfirming that the change amounts are correct) before calling
    /// this method.
    pub fn sign_transparent(
        &mut self,
        index: usize,
        sk: &secp256k1::SecretKey,
    ) -> Result<(), Error> {
        let sighash_policy = self.transparent_sighash_policy();
        self.generate_or_append_transparent_signature(index, |input, sighash_data| {
            input.try_sign_with_sighash_policy(
                index,
                |input| {
                    sighash_data
                        .transparent_sighash(input)
                        .map_err(ExtractError::Sighash)
                        .map_err(Error::from)
                },
                sk,
                sighash_policy,
            )
        })
    }

    /// Appends the given signature to the transparent spend.
    ///
    /// It is the caller's responsibility to perform any semantic validity checks on the
    /// PCZT (for example, comfirming that the change amounts are correct) before calling
    /// this method.
    pub fn append_transparent_signature(
        &mut self,
        index: usize,
        signature: secp256k1::ecdsa::Signature,
    ) -> Result<(), Error> {
        let sighash_policy = self.transparent_sighash_policy();
        self.generate_or_append_transparent_signature(index, |input, sighash_data| {
            input.try_append_signature_with_sighash_policy(
                index,
                |input| {
                    sighash_data
                        .transparent_sighash(input)
                        .map_err(ExtractError::Sighash)
                        .map_err(Error::from)
                },
                signature,
                sighash_policy,
            )
        })
    }

    fn generate_or_append_transparent_signature<F>(
        &mut self,
        index: usize,
        f: F,
    ) -> Result<(), Error>
    where
        F: FnOnce(
            &mut transparent::pczt::Input<zcash_protocol::value::Zatoshis>,
            &PcztSighashData,
        ) -> Result<(), Error>,
    {
        let input = self
            .transparent
            .inputs_mut()
            .get_mut(index)
            .ok_or(Error::InvalidIndex)?;

        // The consistency of the input being signed, and the acceptability of its sighash
        // type, are checked by the `zcash_transparent` methods that `f` calls. They are
        // enforced there rather than here because `crate::roles::low_level_signer` hands
        // out the transparent bundle and calls those methods directly.

        // Generate or apply the signature.
        f(input, &self.sighash_data)?;

        // Update transaction modifiability:
        // - If the Signer added a signature that does not use `SIGHASH_ANYONECANPAY`, the
        //   Transparent Inputs Modifiable Flag must be set to False (because the
        //   signature commits to all inputs, not just the one at `index`).
        if input.sighash_type().encode() & SIGHASH_ANYONECANPAY == 0 {
            self.global.tx_modifiable &= !FLAG_TRANSPARENT_INPUTS_MODIFIABLE;
        }
        // - If the Signer added a signature that does not use `SIGHASH_NONE`, the
        //   Transparent Outputs Modifiable Flag must be set to False. Note that this
        //   applies to `SIGHASH_SINGLE` because we could otherwise remove the output at
        //   `index`, which would not remove the signature.
        if (input.sighash_type().encode() & !SIGHASH_ANYONECANPAY) != SIGHASH_NONE {
            self.global.tx_modifiable &= !FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE;
        }
        // - If the Signer added a signature that uses `SIGHASH_SINGLE`, the Has
        //   `SIGHASH_SINGLE` flag must be set to True.
        if (input.sighash_type().encode() & !SIGHASH_ANYONECANPAY) == SIGHASH_SINGLE {
            self.global.tx_modifiable |= FLAG_HAS_SIGHASH_SINGLE;
        }
        // - Always set the Shielded Modifiable Flag to False.
        self.global.tx_modifiable &= !FLAG_SHIELDED_MODIFIABLE;

        Ok(())
    }

    /// Signs the Sapling spend at the given index with the given spend authorizing key.
    ///
    /// Requires the spend's `proof_generation_key` field to be set (because the API does
    /// not take an FVK).
    ///
    /// It is the caller's responsibility to perform any semantic validity checks on the
    /// PCZT (for example, comfirming that the change amounts are correct) before calling
    /// this method.
    ///
    /// `rng` provides the randomness for the signature.
    pub fn sign_sapling<R: Rng + CryptoRng>(
        &mut self,
        rng: R,
        index: usize,
        ask: &sapling::keys::SpendAuthorizingKey,
    ) -> Result<(), Error> {
        self.generate_or_apply_sapling_signature(index, |spend, shielded_sighash| {
            spend.sign(shielded_sighash, ask, rng)
        })
    }

    /// Applies the given signature to the Sapling spend.
    ///
    /// It is the caller's responsibility to perform any semantic validity checks on the
    /// PCZT (for example, comfirming that the change amounts are correct) before calling
    /// this method.
    pub fn apply_sapling_signature(
        &mut self,
        index: usize,
        signature: redjubjub::Signature<redjubjub::SpendAuth>,
    ) -> Result<(), Error> {
        self.generate_or_apply_sapling_signature(index, |spend, shielded_sighash| {
            spend.apply_signature(shielded_sighash, signature)
        })
    }

    fn generate_or_apply_sapling_signature<F>(&mut self, index: usize, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut sapling::pczt::Spend, [u8; 32]) -> Result<(), sapling::pczt::SignerError>,
    {
        let sighash = self.sapling_sighash(index)?;
        let spend = self
            .sapling
            .spends_mut()
            .get_mut(index)
            .ok_or(Error::InvalidIndex)?;

        // Check consistency of the input being signed if we have its note components.
        match spend.verify_nullifier(None) {
            Err(
                sapling::pczt::VerifyError::MissingRecipient
                | sapling::pczt::VerifyError::MissingValue
                | sapling::pczt::VerifyError::MissingRandomSeed,
            ) => Ok(()),
            r => r,
        }
        .map_err(Error::SaplingVerify)?;

        // Generate or apply the signature.
        f(spend, sighash).map_err(Error::SaplingSign)?;

        // Update transaction modifiability: all transaction effects have been committed
        // to by the signature.
        self.global.freeze_modifications();

        Ok(())
    }

    /// Signs the Orchard spend at the given index with the given spend authorizing key.
    ///
    /// Requires the spend's `fvk` field to be set (because the API does not take an FVK).
    ///
    /// It is the caller's responsibility to perform any semantic validity checks on the
    /// PCZT (for example, comfirming that the change amounts are correct) before calling
    /// this method.
    ///
    /// `rng` provides the randomness for the signature.
    pub fn sign_orchard<R: Rng + CryptoRng>(
        &mut self,
        rng: R,
        index: usize,
        ask: &orchard::keys::SpendAuthorizingKey,
    ) -> Result<(), Error> {
        self.generate_or_apply_orchard_signature(index, |spend, shielded_sighash| {
            spend.sign(shielded_sighash, ask, rng)
        })
    }

    /// Applies the given signature to the Orchard spend.
    ///
    /// It is the caller's responsibility to perform any semantic validity checks on the
    /// PCZT (for example, comfirming that the change amounts are correct) before calling
    /// this method.
    pub fn apply_orchard_signature(
        &mut self,
        index: usize,
        signature: redpallas::Signature<redpallas::SpendAuth>,
    ) -> Result<(), Error> {
        self.generate_or_apply_orchard_signature(index, |action, shielded_sighash| {
            action.apply_signature(shielded_sighash, signature)
        })
    }

    /// Applies an externally produced Orchard-protocol spend authorization signature.
    ///
    /// The signature's value pool selects the Orchard or Ironwood bundle, and its
    /// action index selects the spend within that bundle. The signature is verified
    /// against the action's randomized verification key before it is stored.
    ///
    /// Returns an error if the action index is invalid, the action data is
    /// inconsistent, or the signature does not verify.
    pub fn apply_orchard_spend_auth_signature(
        &mut self,
        signature: &SpendAuthSignature,
    ) -> Result<(), Error> {
        let spend_auth_sig =
            redpallas::Signature::<redpallas::SpendAuth>::from(*signature.signature());
        match signature.value_pool() {
            orchard::ValuePool::Orchard => {
                self.apply_orchard_signature(signature.action_index(), spend_auth_sig)
            }
            orchard::ValuePool::Ironwood => {
                self.apply_ironwood_signature(signature.action_index(), spend_auth_sig)
            }
        }
    }

    fn generate_or_apply_orchard_signature<F>(&mut self, index: usize, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut orchard::pczt::Action, [u8; 32]) -> Result<(), orchard::pczt::SignerError>,
    {
        let sighash = self.orchard_sighash(index)?;
        let action = self
            .orchard
            .actions_mut()
            .get_mut(index)
            .ok_or(Error::InvalidIndex)?;

        // Check consistency of the input being signed if we have its note components.
        match action.spend().verify_nullifier(None) {
            Err(
                orchard::pczt::VerifyError::MissingRecipient
                | orchard::pczt::VerifyError::MissingValue
                | orchard::pczt::VerifyError::MissingRho
                | orchard::pczt::VerifyError::MissingRandomSeed,
            ) => Ok(()),
            r => r,
        }
        .map_err(Error::OrchardVerify)?;

        // Generate or apply the signature.
        f(action, sighash).map_err(Error::OrchardSign)?;

        // Update transaction modifiability: all transaction effects have been committed
        // to by the signature.
        self.global.freeze_modifications();

        Ok(())
    }

    /// Signs the Ironwood spend at the given index with the given spend authorizing key.
    ///
    /// Requires the spend's `fvk` field to be set (because the API does not take an FVK).
    ///
    /// It is the caller's responsibility to perform any semantic validity checks on the
    /// PCZT (for example, comfirming that the change amounts are correct) before calling
    /// this method.
    ///
    /// `rng` provides the randomness for the signature.
    pub fn sign_ironwood<R: Rng + CryptoRng>(
        &mut self,
        rng: R,
        index: usize,
        ask: &orchard::keys::SpendAuthorizingKey,
    ) -> Result<(), Error> {
        self.generate_or_apply_ironwood_signature(index, |spend, shielded_sighash| {
            spend.sign(shielded_sighash, ask, rng)
        })
    }

    /// Applies the given signature to the Ironwood spend.
    ///
    /// It is the caller's responsibility to perform any semantic validity checks on the
    /// PCZT (for example, comfirming that the change amounts are correct) before calling
    /// this method.
    pub fn apply_ironwood_signature(
        &mut self,
        index: usize,
        signature: redpallas::Signature<redpallas::SpendAuth>,
    ) -> Result<(), Error> {
        self.generate_or_apply_ironwood_signature(index, |action, shielded_sighash| {
            action.apply_signature(shielded_sighash, signature)
        })
    }

    fn generate_or_apply_ironwood_signature<F>(&mut self, index: usize, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut orchard::pczt::Action, [u8; 32]) -> Result<(), orchard::pczt::SignerError>,
    {
        let sighash = self.ironwood_sighash(index)?;
        let action = self
            .ironwood
            .actions_mut()
            .get_mut(index)
            .ok_or(Error::InvalidIndex)?;

        // Check consistency of the input being signed if we have its note components.
        match action.spend().verify_nullifier(None) {
            Err(
                orchard::pczt::VerifyError::MissingRecipient
                | orchard::pczt::VerifyError::MissingValue
                | orchard::pczt::VerifyError::MissingRho
                | orchard::pczt::VerifyError::MissingRandomSeed,
            ) => Ok(()),
            r => r,
        }
        .map_err(Error::IronwoodVerify)?;

        // Generate or apply the signature.
        f(action, sighash).map_err(Error::IronwoodSign)?;

        // Update transaction modifiability: all transaction effects have been committed
        // to by the signature.
        self.global.freeze_modifications();

        Ok(())
    }

    /// Answers the request for post-quantum public keys that the PCZT holds.
    ///
    /// - Preconditions: none.
    /// - Inputs: `seed_fingerprint` is the ZIP 32 fingerprint of the seed of the signer.
    ///   The method answers only the requested origins that name this seed. A requested
    ///   origin that names another seed belongs to another signer: the method does not
    ///   give it to `answer`, and it gets no answer. `answer` returns the public key of a
    ///   requested origin, or `None` if the signer does not hold the key or does not
    ///   disclose it. `answer` also decides how many keys the signer derives for one
    ///   request: the limit of the [`pq_key_request`](crate::pq_key_request) module
    ///   bounds only the work of a party that reads a request.
    /// - Outputs: `Ok(())`, or an error if the request is malformed, or if the coin type
    ///   of a requested origin is not the coin type of the PCZT. On an error, the PCZT is
    ///   unchanged.
    /// - Side effects: removes the answers of an earlier call. Then calls `answer` once
    ///   for each requested origin that names the seed of the signer, in canonical order,
    ///   and stores each returned key. [`Signer::new`] has already removed the answers
    ///   that the PCZT held before. Because a call removes the answers of an earlier call,
    ///   one PCZT holds the answers for one seed.
    ///
    /// Deliver the result directly to the wallet over an authenticated channel:
    /// the PCZT does not authenticate these answers.
    #[cfg(feature = "pq-key-request")]
    pub fn answer_pq_key_requests(
        &mut self,
        seed_fingerprint: &zip32::fingerprint::SeedFingerprint,
        answer: impl FnMut(
            &crate::pq_key_request::RequestedPqKey,
        ) -> Option<::transparent::bundle::pq::bonsai::PublicKey>,
    ) -> Result<(), crate::pq_key_request::Error> {
        crate::pq_key_request::answer_requests(&mut self.global, seed_fingerprint, answer)
    }

    /// Finishes the Signer role, returning the updated PCZT.
    pub fn finish(self) -> Pczt {
        let Self {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
            empty_ironwood,
            sighash_data: _,
            shielded_sighash: _,
            transparent_sighash_policy: _,
        } = self;

        Pczt {
            global,
            transparent: crate::transparent::Bundle::serialize_from(transparent),
            sapling: crate::sapling::Bundle::serialize_from(sapling),
            orchard: crate::orchard::Bundle::serialize_from(orchard),
            ironwood: empty_ironwood
                .unwrap_or_else(|| crate::orchard::Bundle::serialize_from(ironwood)),
        }
    }
}

/// The position of an output in a PCZT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputIndex {
    /// The output at this index in the legacy transparent outputs.
    Transparent(usize),
    /// The output at this index in the PQ transparent outputs.
    PqTransparent(usize),
    /// The output at this index in the Sapling outputs.
    Sapling(usize),
    /// The output of the action at this index in the Orchard actions.
    Orchard(usize),
    /// The output of the action at this index in the Ironwood actions.
    Ironwood(usize),
}

/// The reasons for which the Signer rejects the `user_address` of an output.
#[derive(Debug)]
#[non_exhaustive]
pub enum UserAddressError {
    /// The `user_address` is not the encoding of a Zcash address.
    Unparseable(zcash_address::ParseError),
    /// The output has no receiver that an address can hold: a shielded output has no
    /// `recipient`, or the `script_pubkey` of a legacy transparent output is not a P2PKH or
    /// P2SH script.
    NoReceiver,
    /// The address is not an address of the network of the signer, or it does not hold the
    /// receiver of the output.
    Mismatch,
    /// The `cmu` of a Sapling output is not the commitment to a note with the `recipient`,
    /// `value` and `rseed` of the output, or the output lacks its `value` or `rseed`. Holds
    /// the error that [`::sapling::pczt::Output::verify_note_commitment`] returns.
    SaplingNoteCommitment(::sapling::pczt::VerifyError),
    /// The `cmx` of an Orchard or Ironwood output is not the commitment to a note with the
    /// `recipient`, `value` and `rseed` of the output, or the output lacks its `value` or
    /// `rseed`. Holds the error that [`::orchard::pczt::Output::verify_note_commitment`]
    /// returns.
    OrchardNoteCommitment(::orchard::pczt::VerifyError),
}

/// Checks the `user_address` of each output that has one, as [ZIP 374] requires a Signer to.
///
/// - Preconditions: None.
/// - Inputs: `network` is the network of the signer. The bundles are the parsed bundles of
///   the PCZT.
/// - Outputs: `Ok(())`, or [`Error::UserAddress`] for the first output, in the order of the
///   bundles as listed, whose `user_address` fails one of these checks:
///   - the `user_address` is an address of `network` that holds the receiver of the output;
///   - for a shielded output, the note commitment of the output is the commitment to a
///     note with the `recipient`, `value` and `rseed` of the output.
/// - Side effects: None.
///
/// [ZIP 374]: https://zips.z.cash/zip-0374
fn check_user_addresses(
    network: NetworkType,
    transparent: &transparent::pczt::Bundle<zcash_protocol::value::Zatoshis>,
    sapling: &::sapling::pczt::Bundle,
    orchard: &::orchard::pczt::Bundle,
    ironwood: &::orchard::pczt::Bundle,
) -> Result<(), Error> {
    for (index, output) in transparent.outputs().iter().enumerate() {
        let receiver = TransparentAddress::from_script_pubkey(output.script_pubkey())
            .map(Receiver::Transparent);
        check_user_address(
            network,
            OutputIndex::Transparent(index),
            output.user_address().as_deref(),
            receiver,
        )?;
    }
    for (index, output) in transparent.pq_outputs().iter().enumerate() {
        let receiver = Receiver::PqP2sh(pczt_output_receiver(output));
        check_user_address(
            network,
            OutputIndex::PqTransparent(index),
            output.user_address().as_deref(),
            Some(receiver),
        )?;
    }
    for (index, output) in sapling.outputs().iter().enumerate() {
        let position = OutputIndex::Sapling(index);
        let user_address = output.user_address().as_deref();
        let receiver = output.recipient().map(Receiver::Sapling);
        check_user_address(network, position, user_address, receiver)?;
        if user_address.is_some() {
            output
                .verify_note_commitment()
                .map_err(|e| Error::UserAddress {
                    output: position,
                    error: UserAddressError::SaplingNoteCommitment(e),
                })?;
        }
    }
    check_orchard_user_addresses(network, orchard, OutputIndex::Orchard)?;
    check_orchard_user_addresses(network, ironwood, OutputIndex::Ironwood)
}

/// Checks the `user_address` of each output of an Orchard-protocol bundle that has one.
///
/// - Preconditions: None.
/// - Inputs: `network` is the network of the signer. `bundle` is a parsed Orchard or
///   Ironwood bundle of the PCZT. `position` gives the position in the PCZT of the output
///   of the action at an index in `bundle`.
/// - Outputs: `Ok(())`, or [`Error::UserAddress`] for the first output whose
///   `user_address` fails one of these checks:
///   - the `user_address` is an address of `network` that holds the `recipient` of the
///     output;
///   - the `cmx` of the output is the commitment to a note with the `recipient`, `value`
///     and `rseed` of the output.
/// - Side effects: None.
fn check_orchard_user_addresses(
    network: NetworkType,
    bundle: &::orchard::pczt::Bundle,
    position: fn(usize) -> OutputIndex,
) -> Result<(), Error> {
    for (index, action) in bundle.actions().iter().enumerate() {
        let position = position(index);
        let output = action.output();
        let user_address = output.user_address().as_deref();
        let receiver = output.recipient().map(Receiver::Orchard);
        check_user_address(network, position, user_address, receiver)?;
        if user_address.is_some() {
            output
                .verify_note_commitment(action.spend())
                .map_err(|e| Error::UserAddress {
                    output: position,
                    error: UserAddressError::OrchardNoteCommitment(e),
                })?;
        }
    }
    Ok(())
}

/// Checks the `user_address` of one output.
///
/// - Preconditions: None.
/// - Inputs: `network` is the network of the signer. `output` is the position of the
///   output. `user_address` is its `user_address`, if it has one. `receiver` is the
///   receiver that the output pays, or `None` if the output has no receiver that an address
///   can hold.
/// - Outputs: `Ok(())` if `user_address` is absent, or is an address of `network` that holds
///   `receiver`. Otherwise [`Error::UserAddress`] with:
///   - [`UserAddressError::Unparseable`] if `user_address` is not an address encoding;
///   - [`UserAddressError::NoReceiver`] if `receiver` is `None`;
///   - [`UserAddressError::Mismatch`] if the address is of another network, or does not
///     hold `receiver`.
/// - Side effects: None.
fn check_user_address(
    network: NetworkType,
    output: OutputIndex,
    user_address: Option<&str>,
    receiver: Option<Receiver>,
) -> Result<(), Error> {
    let Some(encoded) = user_address else {
        return Ok(());
    };
    let reject = |error| Error::UserAddress { output, error };
    let address = ZcashAddress::try_from_encoded(encoded)
        .map_err(|e| reject(UserAddressError::Unparseable(e)))?;
    let receiver = receiver.ok_or_else(|| reject(UserAddressError::NoReceiver))?;
    if receiver.corresponds_on(network, &address) {
        Ok(())
    } else {
        Err(reject(UserAddressError::Mismatch))
    }
}

/// Errors that can occur while creating signatures for a PCZT.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Extract(crate::ExtractError),
    /// `Global.coin_type` of the PCZT is not the coin type of the network of the signer.
    WrongNetwork {
        /// The coin type of the PCZT.
        coin_type: u32,
        /// The network of the signer.
        network: NetworkType,
    },
    /// The `user_address` of an output is not an address of the network of the signer
    /// that holds the receiver of the output. Or the output is a shielded output, and its
    /// note commitment is not the commitment to a note with the `recipient`, `value` and
    /// `rseed` of the output, or the output lacks one of these fields.
    UserAddress {
        /// The output whose `user_address` the Signer rejects.
        output: OutputIndex,
        /// The reason for which the Signer rejects the address.
        error: UserAddressError,
    },
    InvalidIndex,
    /// The transaction uses distinct per-signature digests, not a shared shielded digest.
    NoSharedShieldedSighash,
    IronwoodSign(orchard::pczt::SignerError),
    IronwoodVerify(orchard::pczt::VerifyError),
    OrchardSign(orchard::pczt::SignerError),
    OrchardVerify(orchard::pczt::VerifyError),
    SaplingSign(sapling::pczt::SignerError),
    SaplingVerify(sapling::pczt::VerifyError),
    TransparentSign(transparent::pczt::SignerError),
    /// The PQ coin's body is absent, inconsistent, or unsupported.
    PqVerify(transparent::pczt::VerifyError),
    /// A PQ signature cannot be made on a pre-V7 transaction.
    UnsupportedPqTransaction,
}

/// Errors while asking a Bonsai key holder to sign the PQ input list.
#[derive(Debug)]
#[non_exhaustive]
pub enum PqSigningError<E> {
    /// No inputs were selected for signing.
    NoInputsSelected,
    /// The same PQ input, or the same pair of a PQ input and a key, was selected more than
    /// once. Holds the position of the second selection in the list that the caller gave.
    DuplicateInput(usize),
    /// The PQ body is absent, inconsistent, or unsupported.
    InvalidBody(transparent::pczt::VerifyError),
    /// A selected key is not a key of its input's body. Holds the position of the pair in
    /// the list that the caller gave.
    KeyNotInBody(usize),
    /// The body of a selected input is a threshold body whose keys are not sorted. The
    /// draft Revision 1 of ZIP 48 tells a signer to refuse it. Holds the position of the
    /// pair in the list that the caller gave.
    UnsortedKeys(usize),
    /// The PCZT cannot supply a valid signature digest.
    Pczt(Error),
    /// The external signer failed.
    Signer(E),
    /// The external signer does not hold the key of a selected pair. Holds the position of
    /// the pair in the list that the caller gave. For [`Signer::sign_pq_indices`], that is
    /// the position of the pair's input.
    MissingKey(usize),
    /// [`PqSigner::held_keys`] returned no key of the body of a selected threshold input.
    /// Holds the position of the input in the list that the caller gave.
    ///
    /// A signer that does not override `held_keys` returns no key, so this error can mean
    /// that the signer does not implement it.
    NoHeldKey(usize),
    /// The signer returned the wrong number of signatures.
    WrongSignatureCount,
    /// The signer reported a missing key at a position that is not the position of a
    /// request. Holds the position that the signer reported.
    MissingKeyOutOfRange(usize),
    /// The signature for a selected pair does not verify. Holds the position of the pair in
    /// the list that the caller gave.
    InvalidSignature(usize),
}

impl<E> PqSigningError<E> {
    /// Returns this error with each position that it holds replaced by `position` of it.
    ///
    /// A method that builds the list of pairs for [`Signer::sign_pq_keys`] from its own
    /// list uses this to report the positions in its own list.
    fn map_position(self, position: impl Fn(usize) -> usize) -> Self {
        match self {
            Self::DuplicateInput(p) => Self::DuplicateInput(position(p)),
            Self::KeyNotInBody(p) => Self::KeyNotInBody(position(p)),
            Self::UnsortedKeys(p) => Self::UnsortedKeys(position(p)),
            Self::MissingKey(p) => Self::MissingKey(position(p)),
            Self::InvalidSignature(p) => Self::InvalidSignature(position(p)),
            Self::NoInputsSelected
            | Self::InvalidBody(_)
            | Self::Pczt(_)
            | Self::Signer(_)
            | Self::WrongSignatureCount
            | Self::MissingKeyOutOfRange(_)
            | Self::NoHeldKey(_) => self,
        }
    }
}

impl From<crate::ExtractError> for Error {
    fn from(e: crate::ExtractError) -> Self {
        Error::Extract(e)
    }
}

impl From<transparent::pczt::SignerError> for Error {
    fn from(error: transparent::pczt::SignerError) -> Self {
        Error::TransparentSign(error)
    }
}

#[cfg(all(test, feature = "io-finalizer", feature = "orchard"))]
mod tests {
    use alloc::collections::BTreeMap;
    use ff::{Field, PrimeField};
    use pasta_curves::pallas;
    use proptest::{array::uniform20, prelude::*};
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use transparent::address::TransparentAddress;
    use zcash_address::unified::testing::arb_pq_p2sh_receiver;
    use zcash_keys::address::Receiver;
    use zcash_protocol::{
        consensus::{
            BlockHeight, BranchId, NetworkConstants, NetworkType, testing::arb_network_type,
        },
        constants::mainnet,
    };

    use super::{Error, OutputIndex, Signer, UserAddressError, check_user_address};
    use crate::{
        common::EXPIRY_DISABLED,
        orchard::{Action, Spend},
        roles::{creator::Creator, io_finalizer::IoFinalizer, updater::Updater},
        testing::{empty_pczt, empty_v7_pczt},
    };

    /// Returns whether `result` rejects the `user_address` of `exp_output` for a reason that
    /// `is_exp_error` accepts.
    fn rejects<T>(
        result: &Result<T, Error>,
        exp_output: OutputIndex,
        is_exp_error: impl Fn(&UserAddressError) -> bool,
    ) -> bool {
        matches!(
            result,
            Err(Error::UserAddress { output, error }) if *output == exp_output && is_exp_error(error)
        )
    }

    /// Returns whether `net` uses the transparent encodings of `address_net`: Testnet and
    /// Regtest share them.
    fn shares_transparent_encoding(address_net: NetworkType, net: NetworkType) -> bool {
        let is_test = |n| matches!(n, NetworkType::Test | NetworkType::Regtest);
        address_net == net || (is_test(address_net) && is_test(net))
    }

    #[test]
    fn an_output_without_a_user_address_is_accepted_without_a_receiver() {
        let output = OutputIndex::Sapling(0);

        let result = check_user_address(NetworkType::Main, output, None, None);

        assert!(result.is_ok());
    }

    #[test]
    fn a_user_address_that_is_not_an_address_is_rejected() {
        /// A string that no Zcash address encoding produces.
        const NOT_AN_ADDRESS: &str = "not an address";
        let output = OutputIndex::Orchard(1);

        let result = check_user_address(NetworkType::Main, output, Some(NOT_AN_ADDRESS), None);

        assert!(matches!(
            result,
            Err(Error::UserAddress {
                output: OutputIndex::Orchard(1),
                error: UserAddressError::Unparseable(_),
            })
        ));
    }

    proptest! {
        #[test]
        fn a_user_address_is_rejected_for_an_output_without_a_receiver(
            key_hash in uniform20(any::<u8>()),
            network in arb_network_type(),
        ) {
            let receiver = Receiver::Transparent(TransparentAddress::PublicKeyHash(key_hash));
            let encoded = receiver.to_zcash_address(network).encode();
            let output = OutputIndex::Transparent(2);

            let result = check_user_address(network, output, Some(&encoded), None);

            prop_assert!(rejects(&result, output, |e| matches!(e, UserAddressError::NoReceiver)));
        }

        #[test]
        fn a_pq_user_address_is_accepted_only_for_its_receiver_on_its_network(
            exp_receiver in arb_pq_p2sh_receiver(),
            other_receiver in arb_pq_p2sh_receiver(),
            address_network in arb_network_type(),
            signer_network in arb_network_type(),
        ) {
            prop_assume!(other_receiver != exp_receiver);
            let encoded = Receiver::PqP2sh(exp_receiver)
                .to_zcash_address(address_network)
                .encode();
            let output = OutputIndex::PqTransparent(0);

            let own = check_user_address(
                signer_network,
                output,
                Some(&encoded),
                Some(Receiver::PqP2sh(exp_receiver)),
            );
            let other = check_user_address(
                signer_network,
                output,
                Some(&encoded),
                Some(Receiver::PqP2sh(other_receiver)),
            );

            let exp_own_accepted = address_network == signer_network;
            prop_assert_eq!(own.is_ok(), exp_own_accepted);
            if !exp_own_accepted {
                prop_assert!(rejects(&own, output, |e| matches!(e, UserAddressError::Mismatch)));
            }
            prop_assert!(rejects(&other, output, |e| matches!(e, UserAddressError::Mismatch)));
        }

        #[test]
        fn a_transparent_user_address_is_accepted_on_the_networks_of_its_encoding(
            key_hash in uniform20(any::<u8>()),
            address_network in arb_network_type(),
            signer_network in arb_network_type(),
        ) {
            let receiver = Receiver::Transparent(TransparentAddress::PublicKeyHash(key_hash));
            let encoded = receiver.to_zcash_address(address_network).encode();
            let output = OutputIndex::Transparent(0);

            let result = check_user_address(signer_network, output, Some(&encoded), Some(receiver));

            let exp_accepted = shares_transparent_encoding(address_network, signer_network);
            prop_assert_eq!(result.is_ok(), exp_accepted);
            if !exp_accepted {
                prop_assert!(rejects(&result, output, |e| matches!(e, UserAddressError::Mismatch)));
            }
        }

        #[test]
        fn the_signer_refuses_a_pczt_of_another_network(
            pczt_network in arb_network_type(),
            signer_network in arb_network_type(),
        ) {
            let coin_type = pczt_network.coin_type();
            let pczt = Creator::new(
                BranchId::Nu6.into(),
                EXPIRY_DISABLED,
                coin_type,
                Some([0; 32]),
                Some([0; 32]),
            )
            .unwrap()
            .build()
            .unwrap();

            let result = Signer::new(pczt, signer_network);

            let exp_accepted = coin_type == signer_network.coin_type();
            match result {
                Ok(_) => prop_assert!(exp_accepted),
                Err(Error::WrongNetwork { coin_type: actual, network }) => {
                    prop_assert!(!exp_accepted);
                    prop_assert_eq!(actual, coin_type);
                    prop_assert_eq!(network, signer_network);
                }
                Err(e) => prop_assert!(false, "unexpected error: {:?}", e),
            }
        }
    }

    #[test]
    fn legacy_sighash_accessors_reject_missing_spends_and_actions() {
        // No expiry or keys are needed to check an empty bundle's bounds.
        for branch in [BranchId::Nu6, BranchId::Nu7] {
            let pczt = Creator::new(
                branch.into(),
                EXPIRY_DISABLED,
                mainnet::COIN_TYPE,
                Some([0; 32]),
                Some([0; 32]),
            )
            .unwrap()
            .build()
            .unwrap();
            let signer = Signer::new(pczt, NetworkType::Main).unwrap();
            assert!(signer.shielded_sighash().is_ok());
            for index in [0, usize::MAX] {
                assert!(matches!(
                    signer.sapling_sighash(index),
                    Err(super::Error::InvalidIndex)
                ));
                assert!(matches!(
                    signer.orchard_sighash(index),
                    Err(super::Error::InvalidIndex)
                ));
                assert!(matches!(
                    signer.ironwood_sighash(index),
                    Err(super::Error::InvalidIndex)
                ));
            }
        }
    }

    #[test]
    fn legacy_action_sighashes_are_shared_only_for_existing_indices() {
        // No expiry or keys are needed to check the one-action bundle's bounds.
        let mut pczt = Creator::new(
            BranchId::Nu7.into(),
            EXPIRY_DISABLED,
            mainnet::COIN_TYPE,
            None,
            None,
        )
        .unwrap()
        .build()
        .unwrap();
        pczt.orchard
            .actions
            .push(crate::orchard::testing::dummy_action());
        pczt.ironwood
            .actions
            .push(crate::orchard::testing::dummy_action());
        let signer = Signer::new(pczt, NetworkType::Main).unwrap();
        assert_eq!(
            signer.orchard_sighash(0).unwrap(),
            signer.shielded_sighash().unwrap()
        );
        assert_eq!(
            signer.ironwood_sighash(0).unwrap(),
            signer.shielded_sighash().unwrap()
        );
        assert!(matches!(
            signer.orchard_sighash(1),
            Err(super::Error::InvalidIndex)
        ));
        assert!(matches!(
            signer.ironwood_sighash(1),
            Err(super::Error::InvalidIndex)
        ));
    }

    #[test]
    fn v7_shared_sighash_is_fallible_without_panicking() {
        // No expiry or keys are needed to check the version contract.
        let expiry_height = BlockHeight::from_u32(EXPIRY_DISABLED);
        let pczt = empty_v7_pczt(expiry_height);
        let signer = Signer::new(pczt, NetworkType::Main).unwrap();
        assert!(matches!(
            signer.shielded_sighash(),
            Err(super::Error::NoSharedShieldedSighash)
        ));
        assert!(matches!(
            signer.sapling_sighash(0),
            Err(super::Error::InvalidIndex)
        ));
        assert!(matches!(
            signer.orchard_sighash(0),
            Err(super::Error::InvalidIndex)
        ));
        assert!(matches!(
            signer.ironwood_sighash(0),
            Err(super::Error::InvalidIndex)
        ));
    }

    #[test]
    fn v7_external_signatures_reject_wrong_digests_without_mutation() {
        let mut pczt = empty_v7_pczt(BlockHeight::from_u32(100));
        let sapling_key = sapling::zip32::ExtendedSpendingKey::master(&[7; 32]).unwrap();
        let sapling_rsk = sapling_key.expsk().ask().randomize(&jubjub::Fr::ONE);
        let sapling_rk = redjubjub::VerificationKey::from(&sapling_rsk);
        let spend = crate::sapling::Spend {
            cv: sapling::value::ValueCommitment::derive(
                sapling::value::NoteValue::from_raw(0),
                sapling::value::ValueCommitTrapdoor::random(UnwrapErr(SysRng)),
            )
            .to_bytes(),
            nullifier: [2; 32],
            rk: sapling_rk.into(),
            zkproof: None,
            spend_auth_sig: None,
            recipient: None,
            value: None,
            rcm: None,
            rseed: None,
            rcv: None,
            proof_generation_key: Some((
                sapling_key.expsk().proof_generation_key().ak().to_bytes(),
                sapling_key.expsk().proof_generation_key().nsk().to_bytes(),
            )),
            position: None,
            witness: None,
            alpha: None,
            zip32_derivation: None,
            dummy_ask: None,
            proprietary: BTreeMap::new(),
        };
        pczt.sapling.spends.extend([spend.clone(), spend]);
        pczt.orchard.actions.extend([
            crate::orchard::testing::dummy_action(),
            crate::orchard::testing::dummy_action(),
        ]);
        pczt.ironwood.actions.extend([
            crate::orchard::testing::dummy_action(),
            crate::orchard::testing::dummy_action(),
        ]);
        let sk = orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap();
        for bundle in [&mut pczt.orchard, &mut pczt.ironwood] {
            for action in &mut bundle.actions {
                action.spend.fvk = Some(orchard::keys::FullViewingKey::from(&sk).to_bytes());
            }
        }
        let baseline = Signer::new(pczt.clone(), NetworkType::Main)
            .unwrap()
            .finish();
        let mut signer = Signer::new(pczt, NetworkType::Main).unwrap();
        let own = signer.sapling_sighash(0).unwrap();
        let sibling = signer.sapling_sighash(1).unwrap();
        assert_ne!(own, sibling);
        let signature = sapling_rsk.sign(UnwrapErr(SysRng), &sibling);
        let error = signer.apply_sapling_signature(0, signature).unwrap_err();
        assert!(
            matches!(
                error,
                super::Error::SaplingSign(sapling::pczt::SignerError::InvalidExternalSignature)
            ),
            "{error:?}"
        );
        let rejected = signer.finish();
        assert!(rejected.sapling.spends[0].spend_auth_sig.is_none());
        assert_eq!(
            rejected.sapling.spends[1].spend_auth_sig,
            baseline.sapling.spends[1].spend_auth_sig
        );
        assert_eq!(
            rejected.serialize().unwrap(),
            baseline.clone().serialize().unwrap()
        );

        let rsk = orchard::keys::SpendAuthorizingKey::from(&sk).randomize(&pallas::Scalar::ONE);
        for pool in [orchard::ValuePool::Orchard, orchard::ValuePool::Ironwood] {
            let mut signer = Signer::new(baseline.clone(), NetworkType::Main).unwrap();
            let (own, wrong) = match pool {
                orchard::ValuePool::Orchard => (
                    signer.orchard_sighash(0).unwrap(),
                    signer.ironwood_sighash(0).unwrap(),
                ),
                orchard::ValuePool::Ironwood => (
                    signer.ironwood_sighash(0).unwrap(),
                    signer.orchard_sighash(0).unwrap(),
                ),
            };
            assert_ne!(own, wrong);
            let signature = super::SpendAuthSignature::from_parts(
                pool,
                0,
                (&rsk.sign(UnwrapErr(SysRng), &wrong)).into(),
            );
            let error = signer
                .apply_orchard_spend_auth_signature(&signature)
                .unwrap_err();
            assert!(matches!(
                (pool, error),
                (
                    orchard::ValuePool::Orchard,
                    super::Error::OrchardSign(orchard::pczt::SignerError::InvalidExternalSignature)
                ) | (
                    orchard::ValuePool::Ironwood,
                    super::Error::IronwoodSign(
                        orchard::pczt::SignerError::InvalidExternalSignature
                    )
                )
            ));
            let rejected = signer.finish();
            assert_eq!(rejected.orchard, baseline.orchard);
            assert_eq!(rejected.ironwood, baseline.ironwood);
            assert_eq!(
                rejected.serialize().unwrap(),
                baseline.clone().serialize().unwrap()
            );
            let mut signer = Signer::new(baseline.clone(), NetworkType::Main).unwrap();
            let signature = super::SpendAuthSignature::from_parts(
                pool,
                0,
                (&rsk.sign(UnwrapErr(SysRng), &own)).into(),
            );
            signer
                .apply_orchard_spend_auth_signature(&signature)
                .unwrap();
        }
        let mut signer = Signer::new(baseline, NetworkType::Main).unwrap();
        signer
            .apply_sapling_signature(0, sapling_rsk.sign(UnwrapErr(SysRng), &own))
            .unwrap();
    }

    /// Builds a fully-dummy (zero-valued, freshly-random-key) Ironwood action, whose
    /// spend the IO Finalizer signs itself via `dummy_sk`. This lets the IO Finalizer
    /// and Signer roles be exercised without going through the transaction builder
    /// (which requires a concrete anchor to add any real spend).
    fn dummy_action() -> Action {
        let sk = orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap();
        let alpha = pallas::Scalar::ONE;
        let base = crate::orchard::testing::dummy_action();

        Action {
            spend: Spend {
                alpha: Some(alpha.to_repr()),
                dummy_sk: Some(crate::common::SecretKeyBytes::new(*sk.to_bytes())),
                ..base.spend
            },
            rcv: Some([3; 32]),
            ..base
        }
    }

    /// [ZIP 374] permits signing before the authorizing anchor is supplied.
    /// The effects of a bundle whose anchor is absent carry no anchor.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374#anchorsandpre-authorization
    #[test]
    fn io_finalizer_and_signer_succeed_with_absent_ironwood_anchor() {
        /// A height below the lock-time threshold.
        const EXPIRY_HEIGHT: u32 = 100;
        let creators = core::iter::once(
            Creator::new(
                BranchId::Nu6_3.into(),
                EXPIRY_HEIGHT,
                mainnet::COIN_TYPE,
                None,
                None,
            )
            .unwrap(),
        );
        let creators = creators.chain(core::iter::once(
            Creator::new_v7(
                BranchId::Nu8,
                BlockHeight::from_u32(EXPIRY_HEIGHT),
                mainnet::COIN_TYPE,
            )
            .unwrap(),
        ));
        #[cfg(zcash_unstable = "nutachyon")]
        let creators = creators.chain(core::iter::once(
            Creator::new(
                BranchId::NuTachyon.into(),
                EXPIRY_HEIGHT,
                mainnet::COIN_TYPE,
                None,
                None,
            )
            .unwrap(),
        ));
        for creator in creators {
            let mut pczt = creator.build().unwrap();
            pczt.ironwood.actions.push(dummy_action());

            assert!(pczt.ironwood.anchor.is_none());

            let pczt = IoFinalizer::new(pczt)
                .finalize_io(UnwrapErr(SysRng))
                .unwrap();
            assert!(pczt.ironwood.anchor.is_none());
            assert!(pczt.ironwood.bsk.is_some());
            // The IO Finalizer signs and clears the dummy spending key.
            assert!(pczt.ironwood.actions[0].spend.dummy_sk.is_none());
            assert!(pczt.ironwood.actions[0].spend.spend_auth_sig.is_some());
            let effects = pczt.clone().into_effects().unwrap();
            assert!(effects.ironwood_bundle().unwrap().anchor().is_none());

            // `Signer::new` computes the shielded sighash and extracts transaction
            // effects; this must succeed with the anchor still absent (a v6 sighash
            // does not commit to it).
            let signer = Signer::new(pczt, NetworkType::Main).unwrap();
            let pczt = signer.finish();
            assert!(pczt.ironwood.anchor.is_none());

            // The anchor may now be set by an Updater, at any point before the Prover
            // runs; nothing about signing required it to be present.
            let anchor = orchard::Anchor::empty_tree();
            let pczt = Updater::new(pczt)
                .expect("valid PCZT")
                .set_ironwood_anchor(anchor)
                .unwrap()
                .finish();
            assert_eq!(pczt.ironwood.anchor, Some(anchor.to_bytes()));
        }
    }

    /// [ZIP 326] requires the zero-valued output fabricated for a real Orchard-pool
    /// spend to carry a randomized `enc_ciphertext` instead of an encryption to the
    /// spent note's receiver. Such an output is well-formed: the Signer role neither
    /// decrypts it nor reconstructs an expected ciphertext to compare it against, so
    /// signing succeeds and the ciphertext reaches the finished PCZT byte-identical.
    ///
    /// [ZIP 326]: https://zips.z.cash/zip-0326#fabricatedsame-addressoutputsandrandomizednoteciphertexts
    #[test]
    fn signer_tolerates_fabricated_output_with_randomized_ciphertext() {
        use orchard::{
            keys::{FullViewingKey, Scope},
            note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho},
            note_encryption::OrchardNoteEncryption,
            value::NoteValue,
        };

        let mut action = dummy_action();

        // The fabricated output is addressed to a real receiver and carries explicit
        // `recipient`, `value` and `rseed` fields, so its note commitment is ordinary.
        let rho = Option::from(Rho::from_bytes(&action.spend.nullifier)).unwrap();
        let rseed = (0u8..)
            .find_map(|i| {
                let mut bytes = [0; 32];
                bytes[0] = i;
                Option::from(RandomSeed::from_bytes(bytes, &rho))
            })
            .unwrap();
        let recipient =
            FullViewingKey::from(&orchard::keys::SpendingKey::from_bytes([0; 32]).unwrap())
                .address_at(0u32, Scope::External);
        let value = NoteValue::from_raw(0);
        let note = Option::from(orchard::Note::from_parts(
            recipient,
            value,
            rho,
            rseed,
            NoteVersion::V3,
        ))
        .unwrap();

        // Only the ephemeral key comes from the encryptor; the ciphertext is replaced
        // with bytes that trial-decryption cannot recover a note from.
        let encryptor = OrchardNoteEncryption::new(None, note, [0; 512]);
        let mut randomized_ciphertext = encryptor.encrypt_note_plaintext().0.to_vec();
        randomized_ciphertext.fill(0xab);

        action.output.cmx = Some(ExtractedNoteCommitment::from(note.commitment()).to_bytes());
        action.output.ephemeral_key =
            <orchard::note_encryption::IronwoodDomain as zcash_note_encryption::Domain>::epk_bytes(
                encryptor.epk(),
            )
            .0;
        action.output.recipient = Some(recipient.to_raw_address_bytes());
        action.output.value = Some(value.inner());
        action.output.rseed = Some(*note.rseed().as_bytes());
        action.output.user_address = None;
        action.output.enc_ciphertext =
            crate::orchard::EncCiphertext::Encrypted(randomized_ciphertext.clone());

        let mut pczt = empty_pczt(BlockHeight::from_u32(100));
        pczt.ironwood.actions.push(action);

        let pczt = IoFinalizer::new(pczt)
            .finalize_io(UnwrapErr(SysRng))
            .unwrap();
        let pczt = Signer::new(pczt, NetworkType::Main).unwrap().finish();

        assert_eq!(
            pczt.ironwood.actions[0].output.enc_ciphertext,
            crate::orchard::EncCiphertext::Encrypted(randomized_ciphertext)
        );
        assert_eq!(pczt.ironwood.actions[0].output.value, Some(0));
    }

    /// Tests of the check that the note commitment of a shielded output with a
    /// `user_address` is the commitment to a note with the `recipient`, `value` and `rseed`
    /// of the output.
    #[cfg(feature = "zcp-builder")]
    mod note_commitment {
        use ::orchard::{
            keys::{FullViewingKey, Scope, testing::arb_spending_key},
            pczt::VerifyError as OrchardVerifyError,
        };
        use ::sapling::{pczt::VerifyError as SaplingVerifyError, testing::arb_payment_address};
        use ::transparent::{
            address::TransparentAddress,
            bundle::{OutPoint, TxOut},
        };
        use proptest::prelude::*;
        use zcash_keys::address::Receiver;
        use zcash_primitives::transaction::{
            builder::{BuildConfig, Builder, BundlePadding},
            fees::zip317,
        };
        use zcash_protocol::{
            ShieldedPool,
            consensus::{BlockHeight, NetworkUpgrade, Parameters, ZIP212_GRACE_PERIOD},
            local_consensus::LocalNetwork,
            memo::MemoBytes,
            value::{Zatoshis, testing::arb_zatoshis},
        };

        use super::{OutputIndex, Signer, UserAddressError, rejects};
        use crate::{Pczt, roles::testing::io_finalized_pczt};

        /// The height at which the test networks activate each network upgrade.
        const ACTIVATION_HEIGHT: u32 = 1;

        /// The height that the test transactions are built for: the first height at which
        /// the test networks enforce ZIP 212, which a PCZT with Sapling outputs requires.
        const TARGET_HEIGHT: BlockHeight =
            BlockHeight::from_u32(ACTIVATION_HEIGHT + ZIP212_GRACE_PERIOD);

        /// The value of the transparent coin that each test transaction spends.
        const COIN_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000_000);

        /// The number of ZIP 317 logical actions of each test transaction: one for its
        /// transparent input, and two for its shielded bundle, which the builder pads to two
        /// outputs.
        const LOGICAL_ACTIONS: u64 = 3;

        /// A network on which the builder accepts an output in `pool`. NU6.2 is the latest
        /// active upgrade for Sapling and Orchard, and NU6.3 for Ironwood.
        fn params(pool: ShieldedPool) -> LocalNetwork {
            let upgrade = match pool {
                ShieldedPool::Sapling | ShieldedPool::Orchard => NetworkUpgrade::Nu6_2,
                ShieldedPool::Ironwood => NetworkUpgrade::Nu6_3,
            };
            LocalNetwork::new(&[(upgrade, BlockHeight::from_u32(ACTIVATION_HEIGHT))])
                .expect("a single step is in activation order")
        }

        /// A builder for a transaction in `pool` that spends one transparent coin, with an
        /// empty anchor for `pool`.
        fn builder(pool: ShieldedPool) -> Builder<LocalNetwork, ()> {
            let mut builder = Builder::new(
                params(pool),
                TARGET_HEIGHT,
                BuildConfig::Standard {
                    sapling_anchor: matches!(pool, ShieldedPool::Sapling)
                        .then(::sapling::Anchor::empty_tree),
                    orchard_anchor: matches!(pool, ShieldedPool::Orchard)
                        .then(::orchard::Anchor::empty_tree),
                    ironwood_anchor: matches!(pool, ShieldedPool::Ironwood)
                        .then(::orchard::Anchor::empty_tree),
                    orchard_padding: BundlePadding::DEFAULT,
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            );
            let sk = secp256k1::SecretKey::from_secret_bytes([1; 32]).expect("valid");
            let pubkey = sk.public_key();
            let coin = TxOut::new(
                COIN_VALUE,
                TransparentAddress::from_pubkey(&pubkey).script().into(),
            );
            builder
                .add_transparent_p2pkh_input(pubkey, OutPoint::fake(), coin)
                .unwrap();
            builder
        }

        /// The value of the shielded output in `pool`: the coin value less the ZIP 317 fee.
        fn output_value(pool: ShieldedPool) -> Zatoshis {
            (zip317::marginal_fee(&params(pool), TARGET_HEIGHT) * LOGICAL_ACTIONS)
                .and_then(|fee| COIN_VALUE - fee)
                .expect("the coin covers the fee")
        }

        proptest! {
            #[test]
            fn a_sapling_user_address_is_accepted_only_for_the_note_of_the_cmu(
                recipient in arb_payment_address(),
                other in arb_payment_address(),
                other_value in arb_zatoshis(),
            ) {
                prop_assume!(other != recipient);
                prop_assume!(other_value != output_value(ShieldedPool::Sapling));
                let mut builder = builder(ShieldedPool::Sapling);
                builder
                    .add_sapling_output::<zip317::FeeRule>(
                        None,
                        recipient,
                        output_value(ShieldedPool::Sapling),
                        MemoBytes::empty(),
                    )
                    .unwrap();
                let pczt = io_finalized_pczt(builder);
                let index = pczt
                    .sapling
                    .outputs
                    .iter()
                    .position(|output| output.recipient == Some(recipient.to_bytes()))
                    .unwrap();
                let network = params(ShieldedPool::Sapling).network_type();
                let labelled = |paid: ::sapling::PaymentAddress| {
                    let mut pczt = pczt.clone();
                    let output = &mut pczt.sapling.outputs[index];
                    output.recipient = Some(paid.to_bytes());
                    output.user_address =
                        Some(Receiver::Sapling(paid).to_zcash_address(network).encode());
                    pczt
                };
                let edited = |edit: fn(&mut crate::sapling::Output, u64)| {
                    let mut pczt = labelled(recipient);
                    edit(&mut pczt.sapling.outputs[index], other_value.into_u64());
                    pczt
                };

                let committed = Signer::new(labelled(recipient), network);
                let redirected = Signer::new(labelled(other), network);
                let revalued = Signer::new(edited(|o, v| o.value = Some(v)), network);
                let without_value = Signer::new(edited(|o, _| o.value = None), network);
                let without_rseed = Signer::new(edited(|o, _| o.rseed = None), network);
                let without_recipient = Signer::new(edited(|o, _| o.recipient = None), network);

                let exp_output = OutputIndex::Sapling(index);
                prop_assert!(committed.is_ok(), "unexpected result: {:?}", committed.err());
                prop_assert!(rejects(&redirected, exp_output, |e| matches!(
                    e,
                    UserAddressError::SaplingNoteCommitment(
                        SaplingVerifyError::InvalidExtractedNoteCommitment
                    )
                )));
                prop_assert!(rejects(&revalued, exp_output, |e| matches!(
                    e,
                    UserAddressError::SaplingNoteCommitment(
                        SaplingVerifyError::InvalidExtractedNoteCommitment
                    )
                )));
                prop_assert!(rejects(&without_value, exp_output, |e| matches!(
                    e,
                    UserAddressError::SaplingNoteCommitment(SaplingVerifyError::MissingValue)
                )));
                prop_assert!(rejects(&without_rseed, exp_output, |e| matches!(
                    e,
                    UserAddressError::SaplingNoteCommitment(SaplingVerifyError::MissingRandomSeed)
                )));
                prop_assert!(rejects(&without_recipient, exp_output, |e| matches!(
                    e,
                    UserAddressError::NoReceiver
                )));
            }

            #[test]
            fn an_orchard_user_address_is_accepted_only_for_the_note_of_the_cmx(
                recipient_sk in arb_spending_key(),
                other_sk in arb_spending_key(),
                other_value in arb_zatoshis(),
            ) {
                check_orchard_protocol_output(
                    ShieldedPool::Orchard,
                    recipient_sk,
                    other_sk,
                    other_value,
                )?;
            }

            #[test]
            fn an_ironwood_user_address_is_accepted_only_for_the_note_of_the_cmx(
                recipient_sk in arb_spending_key(),
                other_sk in arb_spending_key(),
                other_value in arb_zatoshis(),
            ) {
                check_orchard_protocol_output(
                    ShieldedPool::Ironwood,
                    recipient_sk,
                    other_sk,
                    other_value,
                )?;
            }
        }

        /// The Ironwood bundle of `pczt` if `pool` is Ironwood, and its Orchard bundle
        /// otherwise.
        fn orchard_protocol_bundle(
            pczt: &mut Pczt,
            pool: ShieldedPool,
        ) -> &mut crate::orchard::Bundle {
            match pool {
                ShieldedPool::Ironwood => &mut pczt.ironwood,
                ShieldedPool::Orchard | ShieldedPool::Sapling => &mut pczt.orchard,
            }
        }

        /// Checks that the Signer accepts the `user_address` of an output in `pool` only for
        /// the note that the `cmx` of the output commits to. The output pays the default
        /// address of `recipient_sk`. The redirected output names the default address of
        /// `other_sk`, and the revalued output has the value `other_value`.
        fn check_orchard_protocol_output(
            pool: ShieldedPool,
            recipient_sk: ::orchard::keys::SpendingKey,
            other_sk: ::orchard::keys::SpendingKey,
            other_value: Zatoshis,
        ) -> Result<(), TestCaseError> {
            let recipient = FullViewingKey::from(&recipient_sk).address_at(0u32, Scope::External);
            let other = FullViewingKey::from(&other_sk).address_at(0u32, Scope::External);
            prop_assume!(other != recipient);
            prop_assume!(other_value != output_value(pool));
            let mut builder = builder(pool);
            let value = output_value(pool);
            match pool {
                ShieldedPool::Orchard => builder.add_orchard_output::<zip317::FeeRule>(
                    None,
                    recipient,
                    value,
                    MemoBytes::empty(),
                ),
                ShieldedPool::Ironwood => builder.add_ironwood_output::<zip317::FeeRule>(
                    None,
                    recipient,
                    value,
                    MemoBytes::empty(),
                ),
                ShieldedPool::Sapling => {
                    return Err(TestCaseError::fail(
                        "Sapling is not an Orchard-protocol pool",
                    ));
                }
            }
            .unwrap();
            let pczt = io_finalized_pczt(builder);
            let network = params(pool).network_type();
            let index = orchard_protocol_bundle(&mut pczt.clone(), pool)
                .actions
                .iter()
                .position(|action| {
                    action.output.recipient == Some(recipient.to_raw_address_bytes())
                })
                .unwrap();
            let labelled = |paid: ::orchard::Address| {
                let mut pczt = pczt.clone();
                let output = &mut orchard_protocol_bundle(&mut pczt, pool).actions[index].output;
                output.recipient = Some(paid.to_raw_address_bytes());
                output.user_address =
                    Some(Receiver::Orchard(paid).to_zcash_address(network).encode());
                pczt
            };
            let edited = |edit: fn(&mut crate::orchard::Output, u64)| {
                let mut pczt = labelled(recipient);
                let output = &mut orchard_protocol_bundle(&mut pczt, pool).actions[index].output;
                edit(output, other_value.into_u64());
                pczt
            };

            let committed = Signer::new(labelled(recipient), network);
            let redirected = Signer::new(labelled(other), network);
            let revalued = Signer::new(edited(|o, v| o.value = Some(v)), network);
            let without_value = Signer::new(edited(|o, _| o.value = None), network);
            let without_rseed = Signer::new(edited(|o, _| o.rseed = None), network);
            let without_recipient = Signer::new(edited(|o, _| o.recipient = None), network);

            let exp_output = match pool {
                ShieldedPool::Ironwood => OutputIndex::Ironwood(index),
                ShieldedPool::Orchard | ShieldedPool::Sapling => OutputIndex::Orchard(index),
            };
            prop_assert!(
                committed.is_ok(),
                "unexpected result: {:?}",
                committed.err()
            );
            prop_assert!(rejects(&redirected, exp_output, |e| matches!(
                e,
                UserAddressError::OrchardNoteCommitment(
                    OrchardVerifyError::InvalidExtractedNoteCommitment
                )
            )));
            prop_assert!(rejects(&revalued, exp_output, |e| matches!(
                e,
                UserAddressError::OrchardNoteCommitment(
                    OrchardVerifyError::InvalidExtractedNoteCommitment
                )
            )));
            prop_assert!(rejects(&without_value, exp_output, |e| matches!(
                e,
                UserAddressError::OrchardNoteCommitment(OrchardVerifyError::MissingValue)
            )));
            prop_assert!(rejects(&without_rseed, exp_output, |e| matches!(
                e,
                UserAddressError::OrchardNoteCommitment(OrchardVerifyError::MissingRandomSeed)
            )));
            prop_assert!(rejects(&without_recipient, exp_output, |e| matches!(
                e,
                UserAddressError::NoReceiver
            )));
            Ok(())
        }
    }
}

/// Version 7 variant 0 transparent signatures support only `SIGHASH_ALL`, so the Signer
/// refuses any other sighash type even under [`SighashPolicy::ANY`].
#[cfg(all(
    test,
    feature = "io-finalizer",
    feature = "spend-finalizer",
    feature = "tx-extractor"
))]
mod v7_policy_tests {
    use alloc::collections::BTreeMap;

    use ::transparent::sighash::{SighashPolicy, SighashType};
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use secp256k1::SecretKey;
    use zcash_primitives::transaction::sighash::SighashError;
    use zcash_protocol::consensus::{BlockHeight, NetworkType};

    use super::{Error, Signer};
    use crate::{
        Pczt,
        roles::{
            io_finalizer::IoFinalizer, spend_finalizer::SpendFinalizer,
            tx_extractor::TransactionExtractor,
        },
        testing::empty_v7_pczt,
        transparent::{
            self,
            testing::p2pkh::{
                P2PKH_INPUT_VALUE, SPENDABLE_OUTPUT_VALUE, non_all_policy, p2pkh_input,
                p2pkh_secret_key, pubkey_hash, spendable_output,
            },
        },
    };

    /// A version 7 PCZT with one P2PKH input of the given sighash type, spendable by the
    /// returned key.
    fn pczt_with_p2pkh_input(sighash_type: SighashType) -> (Pczt, SecretKey) {
        let sk = p2pkh_secret_key();
        let pubkey = sk.public_key();
        let preimage = (pubkey_hash(&pubkey), pubkey.serialize().to_vec());

        let mut pczt = empty_v7_pczt(BlockHeight::from_u32(100));
        pczt.transparent.inputs.push(transparent::Input {
            hash160_preimages: BTreeMap::from([preimage]),
            ..p2pkh_input(sighash_type)
        });
        pczt.transparent.outputs.push(spendable_output());
        pczt.global.fee = P2PKH_INPUT_VALUE - SPENDABLE_OUTPUT_VALUE;
        (pczt, sk)
    }

    fn assert_rejected(policy: SighashPolicy, sighash_type: SighashType) {
        let (pczt, sk) = pczt_with_p2pkh_input(sighash_type);
        let pczt = IoFinalizer::new(pczt)
            .finalize_io(UnwrapErr(SysRng))
            .unwrap();
        let mut signer = Signer::new(pczt, NetworkType::Main)
            .unwrap()
            .with_transparent_sighash_policy(policy);

        fn disallowed<T>(result: Result<T, Error>) -> bool {
            matches!(
                result,
                Err(Error::TransparentSign(
                    ::transparent::pczt::SignerError::DisallowedSighashType(_)
                ))
            )
        }

        assert!(disallowed(signer.transparent_sighash(0)));

        assert!(disallowed(signer.sign_transparent(0, &sk)));

        let signature = secp256k1::ecdsa::sign(secp256k1::Message::from_digest([0; 32]), &sk);
        assert!(disallowed(
            signer.append_transparent_signature(0, signature)
        ));
    }

    #[test]
    fn v7_signer_rejects_non_all_sighash_under_any() {
        assert_rejected(SighashPolicy::ANY, SighashType::NONE);
    }

    #[test]
    fn v7_signer_rejects_non_all_sighash_under_all_only() {
        assert_rejected(SighashPolicy::ALL_ONLY, SighashType::NONE);
    }

    #[test]
    fn v7_signer_rejects_all_sighash_under_empty() {
        assert_rejected(SighashPolicy::EMPTY, SighashType::ALL);
    }

    #[test]
    fn v7_signer_rejects_all_sighash_under_non_all_policy() {
        assert_rejected(non_all_policy(), SighashType::ALL);
    }

    #[test]
    fn v7_callback_context_must_match_the_transaction_and_spent_coin() {
        let (pczt, _) = pczt_with_p2pkh_input(SighashType::ALL);
        let signer = Signer::new(pczt.clone(), NetworkType::Main).unwrap();
        let changes: [fn(&mut transparent::Input); 4] = [
            |input| input.prevout_index += 1,
            |input| input.sequence = Some(0),
            |input| input.value += 1,
            |input| input.script_pubkey[3] ^= 1,
        ];
        for change in changes {
            let mut other = pczt.clone();
            change(&mut other.transparent.inputs[0]);
            let transparent = other.transparent.into_parsed().unwrap();
            let result = transparent.inputs()[0]
                .with_signable_input(0, |input| signer.sighash_data.transparent_sighash(input))
                .unwrap();
            assert_eq!(
                result,
                Err(SighashError::TransparentInputMismatch { index: 0 })
            );
        }
    }

    /// The Signer produces a transparent signature over the version 7 per-input digest,
    /// and the Spend Finalizer accepts it.
    #[test]
    fn v7_signer_signs_transparent_over_the_v7_digest() {
        let (pczt, sk) = pczt_with_p2pkh_input(SighashType::ALL);
        let pczt = IoFinalizer::new(pczt)
            .finalize_io(UnwrapErr(SysRng))
            .unwrap();
        let mut signer = Signer::new(pczt, NetworkType::Main).unwrap();
        let sighash = signer.transparent_sighash(0).unwrap();
        signer.sign_transparent(0, &sk).unwrap();
        let pczt = signer.finish();

        let pubkey = sk.public_key().serialize();
        let signature = pczt.transparent.inputs[0].partial_signatures[&pubkey].clone();
        let (hash_type, der) = signature.split_last().unwrap();
        assert_eq!(*hash_type, SighashType::ALL.encode());
        secp256k1::ecdsa::Signature::from_der(der)
            .unwrap()
            .verify(secp256k1::Message::from_digest(sighash), &sk.public_key())
            .expect("the signature verifies over the Signer's version 7 digest");

        let pczt = SpendFinalizer::new(pczt)
            .with_sighash_policy(SighashPolicy::ANY)
            .finalize_spends()
            .unwrap();
        assert!(pczt.transparent.inputs[0].script_sig.is_some());

        let tx = TransactionExtractor::new(pczt)
            .extract(UnwrapErr(SysRng))
            .unwrap();
        assert!(tx.transparent_bundle().is_some());
    }

    /// An externally produced transparent signature is applied over the same version 7
    /// per-input digest that the Signer exposes.
    #[test]
    fn v7_signer_applies_external_transparent_signature_over_the_v7_digest() {
        let (pczt, sk) = pczt_with_p2pkh_input(SighashType::ALL);
        let pczt = IoFinalizer::new(pczt)
            .finalize_io(UnwrapErr(SysRng))
            .unwrap();
        let mut signer = Signer::new(pczt, NetworkType::Main).unwrap();
        let sighash = signer.transparent_sighash(0).unwrap();
        let signature = secp256k1::ecdsa::sign(secp256k1::Message::from_digest(sighash), &sk);
        signer.append_transparent_signature(0, signature).unwrap();
        let pczt = signer.finish();

        let pczt = SpendFinalizer::new(pczt)
            .with_sighash_policy(SighashPolicy::ANY)
            .finalize_spends()
            .unwrap();
        assert!(pczt.transparent.inputs[0].script_sig.is_some());
    }

    #[test]
    fn pq_subset_rejects_empty_and_invalid_selection_before_signer_call() {
        struct NeverSign;
        impl ::transparent::builder::PqSigner for NeverSign {
            type Error = core::convert::Infallible;

            fn sign(
                &self,
                _: &[::transparent::builder::PqSigningRequest],
            ) -> Result<::transparent::builder::PqSigningOutcome, Self::Error> {
                panic!("invalid selection must not reach the signer")
            }
        }

        let (pczt, _) = pczt_with_p2pkh_input(SighashType::ALL);
        let mut signer = Signer::new(pczt, NetworkType::Main).unwrap();
        assert!(matches!(
            signer.sign_pq(&NeverSign),
            Err(super::PqSigningError::NoInputsSelected)
        ));
        assert!(matches!(
            signer.sign_pq_indices(&[], &NeverSign),
            Err(super::PqSigningError::NoInputsSelected)
        ));
        assert!(matches!(
            signer.sign_pq_indices(&[0], &NeverSign),
            Err(super::PqSigningError::Pczt(Error::InvalidIndex))
        ));
    }
}

#[cfg(test)]
mod pq_security_tests {
    use alloc::{collections::BTreeMap, vec, vec::Vec};

    use ::transparent::{
        builder::{PqSigner, PqSigningOutcome, PqSigningRequest},
        bundle::pq::{
            Commitment, SIGNING_CONTEXT, bonsai, threshold::testing::threshold_body_in_order,
        },
        pczt::VerifyError,
        sighash::{SighashPolicy, SighashType},
    };
    use zcash_protocol::consensus::{BlockHeight, NetworkType};
    use zpq_blake2_160::{KeyMode, SigningKey};

    use super::{Error, Signer};
    use crate::{
        ExtractError,
        testing::empty_v7_pczt,
        transparent::{PqInput, PqOutput},
    };

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_seed(KeyMode::Regular, &mut [seed; 40], [seed + 1; 20])
    }

    fn input(index: u32, key: &SigningKey) -> PqInput {
        let body = bonsai::PublicKey::from_array(key.public_key()).single_key_body();
        PqInput {
            prevout_txid: [index as u8 + 1; 32],
            prevout_index: index,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: 1,
            format: 0,
            scheme: 1,
            commitment: *Commitment::from_body(&body).as_bytes(),
            body: Some(body.to_vec()),
            partial_signatures: BTreeMap::new(),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        }
    }

    fn pczt() -> (crate::Pczt, SigningKey, SigningKey) {
        let first = key(3);
        let second = key(5);
        let mut pczt = empty_v7_pczt(BlockHeight::from_u32(0));
        pczt.transparent.pq_inputs = vec![input(0, &first), input(1, &second)];
        pczt.transparent.pq_outputs.push(PqOutput {
            value: 2,
            format: 0,
            scheme: 1,
            commitment: [7; 32],
            body: None,
            key_origins: BTreeMap::new(),
            user_address: None,
            proprietary: BTreeMap::new(),
        });
        (pczt, first, second)
    }

    struct OnlySecond(SigningKey);

    impl PqSigner for OnlySecond {
        type Error = core::convert::Infallible;

        fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
            if let Some(position) = requests
                .iter()
                .position(|request| request.public_key().as_bytes() != &self.0.public_key())
            {
                return Ok(PqSigningOutcome::MissingKey(position));
            }
            Ok(PqSigningOutcome::Signed(
                requests
                    .iter()
                    .map(|request| {
                        bonsai::Signature::from_bytes(
                            &self
                                .0
                                .sign(request.signature_digest(), SIGNING_CONTEXT)
                                .unwrap(),
                        )
                        .unwrap()
                    })
                    .collect(),
            ))
        }
    }

    #[test]
    fn pq_signer_refuses_disallowed_all_before_exposing_digest_or_calling_signer() {
        struct NeverSign;
        impl PqSigner for NeverSign {
            type Error = core::convert::Infallible;

            fn sign(&self, _: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
                panic!("disallowed sighash must not reach the external signer")
            }

            fn held_keys(
                &self,
                _: &[bonsai::PublicKey],
            ) -> Result<Vec<bonsai::PublicKey>, Self::Error> {
                panic!("disallowed sighash must not reach the external signer")
            }
        }

        // A threshold input: the signer is not asked which keys it holds either.
        let (pczt, first, second) = pczt();
        let threshold = with_threshold_input(pczt.clone(), &first, &second, true);
        let mut signer = Signer::new(threshold, NetworkType::Main)
            .unwrap()
            .with_transparent_sighash_policy(SighashPolicy::EMPTY);
        assert!(matches!(
            signer.sign_pq_indices(&[1], &NeverSign),
            Err(super::PqSigningError::Pczt(Error::TransparentSign(
                ::transparent::pczt::SignerError::DisallowedSighashType(SighashType::ALL)
            )))
        ));

        for policy in [
            SighashPolicy::EMPTY,
            SighashPolicy::EMPTY.permitting(SighashType::NONE),
        ] {
            let mut signer = Signer::new(pczt.clone(), NetworkType::Main)
                .unwrap()
                .with_transparent_sighash_policy(policy);
            assert!(matches!(
                signer.pq_sighash(1),
                Err(Error::TransparentSign(
                    ::transparent::pczt::SignerError::DisallowedSighashType(SighashType::ALL)
                ))
            ));
            let digest = Signer::new(pczt.clone(), NetworkType::Main)
                .unwrap()
                .pq_sighash(1)
                .unwrap();
            let signature =
                bonsai::Signature::from_bytes(&second.sign(&digest, SIGNING_CONTEXT).unwrap())
                    .unwrap();
            assert!(matches!(
                signer.append_pq_signature(1, signature),
                Err(Error::TransparentSign(
                    ::transparent::pczt::SignerError::DisallowedSighashType(SighashType::ALL)
                ))
            ));
            assert!(matches!(
                signer.sign_pq_indices(&[1], &NeverSign),
                Err(super::PqSigningError::Pczt(Error::TransparentSign(
                    ::transparent::pczt::SignerError::DisallowedSighashType(SighashType::ALL)
                )))
            ));
            assert_eq!(
                signer.finish().serialize().unwrap(),
                pczt.clone().serialize().unwrap()
            );
        }
        assert!(
            Signer::new(pczt, NetworkType::Main)
                .unwrap()
                .with_transparent_sighash_policy(SighashPolicy::ANY)
                .pq_sighash(1)
                .is_ok()
        );
    }

    #[test]
    fn selected_pq_input_can_be_signed_by_partial_key_holder() {
        let (pczt, _, second) = pczt();
        let mut signer = Signer::new(pczt, NetworkType::Main).unwrap();
        let digest = signer.pq_sighash(1).unwrap();
        let holder = OnlySecond(second);
        assert!(matches!(
            signer.sign_pq(&holder),
            Err(super::PqSigningError::MissingKey(0))
        ));
        signer.sign_pq_indices(&[1], &holder).unwrap();
        let signed = signer.finish();
        assert!(
            signed.transparent.pq_inputs[0]
                .partial_signatures
                .is_empty()
        );
        let signature = &signed.transparent.pq_inputs[1].partial_signatures[&holder.0.public_key()];
        let signature = bonsai::Signature::from_bytes(signature).unwrap();
        assert!(bonsai::PublicKey::from_array(holder.0.public_key()).verify(&digest, &signature));
        assert_eq!(signed.global.tx_modifiable, 0);
    }

    /// Puts a 1-of-2 threshold body of `first` and `second` on PQ input 1, with the keys in
    /// sorted order or in the reverse order.
    fn with_threshold_input(
        mut pczt: crate::Pczt,
        first: &SigningKey,
        second: &SigningKey,
        sorted: bool,
    ) -> crate::Pczt {
        let mut keys = [first.public_key(), second.public_key()].map(bonsai::PublicKey::from_array);
        keys.sort_by_key(|key| *key.as_bytes());
        if !sorted {
            keys.reverse();
        }
        let body = threshold_body_in_order(1, &keys).0;
        let input = &mut pczt.transparent.pq_inputs[1];
        input.commitment = *Commitment::from_body(&body).as_bytes();
        input.body = Some(body);
        pczt
    }

    /// A signer that holds `keys`, and says so through `held_keys`.
    struct Holds(Vec<SigningKey>);

    impl Holds {
        fn holds(&self, public_key: &bonsai::PublicKey) -> Option<&SigningKey> {
            self.0
                .iter()
                .find(|key| key.public_key() == *public_key.as_bytes())
        }
    }

    impl PqSigner for Holds {
        type Error = core::convert::Infallible;

        fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
            if let Some(position) = requests
                .iter()
                .position(|request| self.holds(request.public_key()).is_none())
            {
                return Ok(PqSigningOutcome::MissingKey(position));
            }
            Ok(PqSigningOutcome::Signed(
                requests
                    .iter()
                    .map(|request| {
                        let key = self.holds(request.public_key()).unwrap();
                        let signature = key
                            .sign(request.signature_digest(), SIGNING_CONTEXT)
                            .unwrap();
                        bonsai::Signature::from_bytes(&signature).unwrap()
                    })
                    .collect(),
            ))
        }

        fn held_keys(
            &self,
            candidates: &[bonsai::PublicKey],
        ) -> Result<Vec<bonsai::PublicKey>, Self::Error> {
            Ok(candidates
                .iter()
                .filter(|candidate| self.holds(candidate).is_some())
                .copied()
                .collect())
        }
    }

    #[test]
    fn a_threshold_input_is_signed_with_each_key_that_the_signer_holds() {
        let (pczt, first, second) = pczt();
        let pczt = with_threshold_input(pczt, &first, &second, true);
        let exp_keys = [first.public_key(), second.public_key()];
        let holder = Holds(vec![first, second]);
        let mut signer = Signer::new(pczt, NetworkType::Main).unwrap();

        signer.sign_pq_indices(&[1], &holder).unwrap();

        let signed = signer.finish();
        let signed_keys = signed.transparent.pq_inputs[1]
            .partial_signatures
            .keys()
            .copied()
            .collect::<Vec<_>>();
        let mut exp_keys = exp_keys.to_vec();
        exp_keys.sort();
        assert_eq!(signed_keys, exp_keys);
    }

    #[test]
    fn a_signer_that_names_no_held_key_cannot_sign_a_threshold_input() {
        let (pczt, first, second) = pczt();
        let pczt = with_threshold_input(pczt, &first, &second, true);
        // `OnlySecond` keeps the default `held_keys`, which returns no key.
        let holder = OnlySecond(second);
        let mut signer = Signer::new(pczt.clone(), NetworkType::Main).unwrap();

        let result = signer.sign_pq_indices(&[0, 1], &holder);

        assert!(matches!(result, Err(super::PqSigningError::NoHeldKey(1))));
        assert_eq!(
            signer.finish().serialize().unwrap(),
            pczt.serialize().unwrap()
        );
    }

    #[test]
    fn an_error_after_a_threshold_input_names_the_position_of_its_input() {
        let (mut pczt, first, second) = pczt();
        // Input 0 has a key that the signer does not hold.
        pczt.transparent.pq_inputs[0] = input(0, &key(7));
        let pczt = with_threshold_input(pczt, &first, &second, true);
        let holder = Holds(vec![first, second]);
        let mut signer = Signer::new(pczt, NetworkType::Main).unwrap();

        // Input 1 gives two pairs, one for each held key, and input 0 gives the third.
        let result = signer.sign_pq_indices(&[1, 0], &holder);

        assert!(matches!(result, Err(super::PqSigningError::MissingKey(1))));
    }

    #[test]
    fn a_missing_key_position_past_the_requests_is_a_typed_error() {
        /// A signer that reports a missing key one position past the last request.
        struct MissingPastTheEnd;

        impl PqSigner for MissingPastTheEnd {
            type Error = core::convert::Infallible;

            fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
                Ok(PqSigningOutcome::MissingKey(requests.len()))
            }
        }

        let (pczt, _, _) = pczt();
        let mut signer = Signer::new(pczt.clone(), NetworkType::Main).unwrap();

        let result = signer.sign_pq_indices(&[0], &MissingPastTheEnd);

        assert!(matches!(
            result,
            Err(super::PqSigningError::MissingKeyOutOfRange(1))
        ));
        assert_eq!(
            signer.finish().serialize().unwrap(),
            pczt.serialize().unwrap()
        );
    }

    #[test]
    fn signer_refuses_a_threshold_body_with_unsorted_keys() {
        let (pczt, first, second) = pczt();
        let key = bonsai::PublicKey::from_array(second.public_key());
        let unsorted = with_threshold_input(pczt.clone(), &first, &second, false);
        let sorted = with_threshold_input(pczt, &first, &second, true);
        let holder = OnlySecond(second);

        let mut signer = Signer::new(unsorted.clone(), NetworkType::Main).unwrap();
        assert!(matches!(
            signer.sign_pq_keys(&[(1, key)], &holder),
            Err(super::PqSigningError::UnsortedKeys(0))
        ));
        // The operations of a signer that signs outside this role refuse the body too: no
        // digest comes out, and no signature goes in.
        assert!(matches!(
            signer.pq_sighash(1),
            Err(Error::PqVerify(VerifyError::UnsortedThresholdKeys))
        ));
        let signature =
            bonsai::Signature::from_bytes(&holder.0.sign(&[0; 32], SIGNING_CONTEXT).unwrap())
                .unwrap();
        assert!(matches!(
            signer.append_pq_signature_by(1, &key, signature),
            Err(Error::PqVerify(VerifyError::UnsortedThresholdKeys))
        ));
        assert_eq!(
            signer.finish().serialize().unwrap(),
            unsorted.serialize().unwrap()
        );

        let mut signer = Signer::new(sorted, NetworkType::Main).unwrap();
        signer.pq_sighash(1).unwrap();
        signer.sign_pq_keys(&[(1, key)], &holder).unwrap();
        assert_eq!(
            signer.finish().transparent.pq_inputs[1]
                .partial_signatures
                .len(),
            1
        );
    }

    #[test]
    fn externally_supplied_output_body_must_match_before_signing() {
        let (mut pczt, _, _) = pczt();
        pczt.transparent.pq_outputs[0].body = Some(vec![0x51]);

        let signer = Signer::new(pczt.clone(), NetworkType::Main);
        let low_level = crate::roles::low_level_signer::Signer::new(pczt)
            .unwrap()
            .sign_transparent_with::<core::convert::Infallible, _>(|_, _, _| Ok(()));

        assert!(matches!(
            signer,
            Err(Error::Extract(ExtractError::TransparentParse(
                transparent::pczt::ParseError::WrongPqBody
            )))
        ));
        assert!(matches!(
            low_level,
            Err(crate::roles::low_level_signer::Error::TransparentParse(
                transparent::pczt::ParseError::WrongPqBody
            ))
        ));
    }

    #[test]
    fn a_pczt_with_only_a_pq_output_of_another_body_is_refused_before_signing() {
        let committed_body = [0x52];
        let held_body = vec![0x51];
        let mut metadata_only = empty_v7_pczt(BlockHeight::from_u32(0));
        metadata_only.transparent.pq_outputs.push(PqOutput {
            value: 0,
            format: 0,
            scheme: 1,
            commitment: *Commitment::from_body(&committed_body).as_bytes(),
            body: Some(held_body),
            key_origins: BTreeMap::new(),
            user_address: None,
            proprietary: BTreeMap::new(),
        });

        let signer = Signer::new(metadata_only.clone(), NetworkType::Main);
        let low_level = crate::roles::low_level_signer::Signer::new(metadata_only)
            .unwrap()
            .sign_transparent_with::<core::convert::Infallible, _>(|_, _, _| Ok(()));

        assert!(matches!(
            signer,
            Err(Error::Extract(ExtractError::TransparentParse(
                transparent::pczt::ParseError::WrongPqBody
            )))
        ));
        assert!(matches!(
            low_level,
            Err(crate::roles::low_level_signer::Error::TransparentParse(
                transparent::pczt::ParseError::WrongPqBody
            ))
        ));
    }
}

/// The roles that a signing device uses, on a PCZT for a consensus branch that this build
/// does not recognize.
#[cfg(all(
    test,
    zcash_unrecognized_consensus_branch = "allow",
    feature = "io-finalizer",
    feature = "spend-finalizer",
    feature = "tx-extractor"
))]
mod unrecognized_branch_tests {
    use alloc::collections::BTreeMap;
    use core::convert::Infallible;

    use ::transparent::sighash::SighashType;
    use proptest::prelude::*;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use zcash_protocol::{
        consensus::{
            BlockHeight, BranchId, NetworkConstants, NetworkType,
            testing::arb_unrecognized_branch_id,
        },
        constants::{V5_TX_VERSION, V5_VERSION_GROUP_ID, V6_TX_VERSION, V6_VERSION_GROUP_ID},
    };

    use super::{Error, Signer};
    use crate::{
        ExtractError, Pczt, ValidationError,
        roles::{
            io_finalizer::IoFinalizer,
            low_level_signer,
            spend_finalizer::SpendFinalizer,
            tx_extractor::{self, TransactionExtractor},
            verifier::{OrchardError, Verifier},
        },
        testing::empty_v7_pczt,
        transparent::testing::p2pkh::{
            P2PKH_INPUT_VALUE, SPENDABLE_OUTPUT_VALUE, p2pkh_input, p2pkh_secret_key, pubkey_hash,
            spendable_output,
        },
    };

    /// The expiry height of the fixture transactions.
    const EXPIRY_HEIGHT: u32 = 100;

    /// Returns a PCZT of each transaction version that a PCZT can hold. Each PCZT is for NU8,
    /// has one P2PKH input that [`p2pkh_secret_key`] can spend, and is ready to sign.
    fn arb_nu8_pczt() -> impl Strategy<Value = Pczt> {
        let v7 = {
            let pubkey = p2pkh_secret_key().public_key();
            let preimage = (pubkey_hash(&pubkey), pubkey.serialize().to_vec());
            let mut pczt = empty_v7_pczt(BlockHeight::from_u32(EXPIRY_HEIGHT));
            pczt.transparent.inputs.push(crate::transparent::Input {
                hash160_preimages: BTreeMap::from([preimage]),
                ..p2pkh_input(SighashType::ALL)
            });
            pczt.transparent.outputs.push(spendable_output());
            pczt.global.fee = P2PKH_INPUT_VALUE - SPENDABLE_OUTPUT_VALUE;
            pczt
        };
        let with_version = |tx_version, version_group_id| {
            let mut pczt = v7.clone();
            pczt.global.tx_version = tx_version;
            pczt.global.version_group_id = version_group_id;
            pczt.global.fee = None;
            pczt
        };
        let v5 = with_version(V5_TX_VERSION, V5_VERSION_GROUP_ID);
        let v6 = with_version(V6_TX_VERSION, V6_VERSION_GROUP_ID);
        prop_oneof![Just(v5), Just(v6), Just(v7)].prop_map(|pczt| {
            IoFinalizer::new(pczt)
                .finalize_io(UnwrapErr(SysRng))
                .unwrap()
        })
    }

    fn with_branch(mut pczt: Pczt, id: u32) -> Pczt {
        pczt.global.consensus_branch_id = id;
        pczt
    }

    proptest! {
        #[test]
        fn a_signer_signs_for_an_unrecognized_branch_only_on_request(
            nu8_pczt in arb_nu8_pczt(),
            id in arb_unrecognized_branch_id(),
        ) {
            let sk = p2pkh_secret_key();
            let pczt = with_branch(nu8_pczt.clone(), id);

            let strict = Signer::new(pczt.clone(), NetworkType::Main);
            let mut signer =
                Signer::new_allowing_unrecognized_branch(pczt, NetworkType::Main).unwrap();
            let sighash = signer.transparent_sighash(0).unwrap();
            signer.sign_transparent(0, &sk).unwrap();
            let signed = signer.finish();

            prop_assert!(matches!(
                strict,
                Err(Error::Extract(ExtractError::UnknownConsensusBranchId))
            ));
            let nu8_sighash = Signer::new(nu8_pczt, NetworkType::Main)
                .unwrap()
                .transparent_sighash(0)
                .unwrap();
            prop_assert_ne!(sighash, nu8_sighash);
            prop_assert_eq!(signed.global.consensus_branch_id, id);
            let pubkey = sk.public_key();
            let signature =
                signed.transparent.inputs[0].partial_signatures[&pubkey.serialize()].clone();
            let (_, der) = signature.split_last().unwrap();
            let verified = secp256k1::ecdsa::Signature::from_der(der)
                .unwrap()
                .verify(secp256k1::Message::from_digest(sighash), &pubkey);
            prop_assert!(verified.is_ok());
        }

        #[test]
        fn a_signer_treats_a_recognized_branch_the_same_on_request(nu8_pczt in arb_nu8_pczt()) {
            let signer =
                Signer::new_allowing_unrecognized_branch(nu8_pczt.clone(), NetworkType::Main)
                    .unwrap();

            let exp_signer = Signer::new(nu8_pczt, NetworkType::Main).unwrap();
            prop_assert_eq!(
                signer.transparent_sighash(0).unwrap(),
                exp_signer.transparent_sighash(0).unwrap()
            );
        }

        /// The low-level Signer validates the PCZT again after each callback, so this test
        /// makes two calls.
        #[test]
        fn a_low_level_signer_accepts_an_unrecognized_branch_only_on_request(
            nu8_pczt in arb_nu8_pczt(),
            id in arb_unrecognized_branch_id(),
        ) {
            let is_v7 = nu8_pczt.global.is_v7();
            let pczt = with_branch(nu8_pczt, id);

            let strict = low_level_signer::Signer::new(pczt.clone()).and_then(|signer| {
                match signer.sign_orchard_with::<Infallible, _>(|_, _, _| Ok(())) {
                    Err(low_level_signer::Error::InvalidPczt(e)) => Err(e),
                    // Before V7, the constructor does not check the branch.
                    Err(low_level_signer::Error::OrchardParse(
                        low_level_signer::OrchardParseError::UnsupportedConsensusBranchId,
                    )) => Ok(false),
                    Err(e) => panic!("unexpected error: {e:?}"),
                    Ok(_) => Ok(true),
                }
            });
            let signed = low_level_signer::Signer::new_allowing_unrecognized_branch(pczt)
                .unwrap()
                .sign_transparent_with::<Infallible, _>(|_, _, _| Ok(()))
                .unwrap()
                .sign_orchard_with::<Infallible, _>(|_, _, _| Ok(()))
                .unwrap()
                .finish();

            let exp_strict = if is_v7 { Err(ValidationError::InvalidV7Header) } else { Ok(false) };
            prop_assert_eq!(strict, exp_strict);
            prop_assert_eq!(signed.global.consensus_branch_id, id);
        }

        #[test]
        fn a_verifier_parses_orchard_for_an_unrecognized_branch_only_on_request(
            nu8_pczt in arb_nu8_pczt(),
            id in arb_unrecognized_branch_id(),
        ) {
            let pczt = with_branch(nu8_pczt, id);

            let strict = Verifier::new(pczt.clone())
                .unwrap()
                .with_orchard::<Infallible, _>(|_| Ok(()));
            let verified = Verifier::new_allowing_unrecognized_branch(pczt)
                .unwrap()
                .with_transparent::<Infallible, _>(|_| Ok(()))
                .unwrap()
                .with_orchard::<Infallible, _>(|_| Ok(()));

            prop_assert!(matches!(strict, Err(OrchardError::UnsupportedConsensusBranchId)));
            prop_assert!(verified.is_ok());
        }

        #[test]
        fn a_transaction_for_an_unrecognized_branch_is_not_extracted(
            nu8_pczt in arb_nu8_pczt(),
            id in arb_unrecognized_branch_id(),
        ) {
            let mut signer = Signer::new_allowing_unrecognized_branch(
                with_branch(nu8_pczt, id),
                NetworkType::Main,
            )
            .unwrap();
            signer.sign_transparent(0, &p2pkh_secret_key()).unwrap();
            let pczt = SpendFinalizer::new(signer.finish()).finalize_spends().unwrap();

            let result = TransactionExtractor::new(pczt).extract(UnwrapErr(SysRng));

            prop_assert!(matches!(
                result,
                Err(tx_extractor::Error::Extract(ExtractError::UnknownConsensusBranchId))
            ));
        }
    }

    #[test]
    fn a_creator_rejects_an_unrecognized_branch() {
        proptest!(|(id in arb_unrecognized_branch_id())| {
            let branch = BranchId::from_u32_allowing_unrecognized(id);
            let result = crate::roles::creator::Creator::new_v7(
                branch,
                BlockHeight::from_u32(EXPIRY_HEIGHT),
                NetworkType::Main.coin_type(),
            );
            prop_assert!(matches!(
                result,
                Err(crate::roles::creator::Error::UnknownConsensusBranchId)
            ));
        });
    }
}
