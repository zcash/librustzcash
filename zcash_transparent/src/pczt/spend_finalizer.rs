use alloc::vec::Vec;

use zcash_script::{pattern::push_script, pv, script, solver};

use crate::{
    address::TransparentAddress,
    sighash::{SighashPolicy, SighashType},
    util::hash160,
};

use super::{Bundle, Input};

#[cfg(feature = "pq-verification")]
use {
    super::PqInput,
    crate::bundle::pq::{self, SpendBody, bonsai},
    alloc::vec,
};

/// The number of signatures that a P2PKH script or a single-key PQ body requires.
pub(super) const SINGLE_SIGNATURE: u8 = 1;

impl<V> Bundle<V> {
    /// Finalizes each PQ spend over its own V7 signature digest, rejecting an invalid
    /// body or signature rather than placing it on chain.
    ///
    /// `digests` must have one entry for each PQ input, in bundle order.
    ///
    /// A single-key body is spent with the signature of its key. A threshold body is spent
    /// with one argument for each key, in reverse order of the keys: the signature of each
    /// of the first [`ThresholdBody::required`] keys, in the order of the body, that has
    /// signed, and an empty argument for every other key.
    ///
    /// On success, each PQ input has its `input_script` set, and its `body`,
    /// `partial_signatures` and `key_origins` are cleared. On an error, no PQ input
    /// changes.
    ///
    /// # Errors
    ///
    /// - [`SpendFinalizerError::InvalidPqDigestCount`] if `digests` does not have one entry
    ///   for each PQ input.
    /// - [`SpendFinalizerError::InvalidPqBody`] if a body is missing, does not match its
    ///   coin, or is neither a single-key nor a threshold body.
    /// - [`SpendFinalizerError::InvalidPqSignature`] if a stored signature by a key of the
    ///   body does not verify. The error names the input and the key. One such signature
    ///   stops the role, also when enough other keys have signed: the party that combined
    ///   the signatures removes it and runs the role again.
    /// - [`SpendFinalizerError::MissingPqSignatures`] if fewer keys have signed than the body
    ///   requires. The error names the input and holds both numbers.
    /// - [`SpendFinalizerError::InvalidPqInputScript`] if the input script exceeds a limit
    ///   of ZIP 273.
    ///
    /// [`ThresholdBody::required`]: crate::bundle::pq::threshold::ThresholdBody::required
    #[cfg(feature = "pq-verification")]
    pub fn finalize_pq_spends(&mut self, digests: &[[u8; 32]]) -> Result<(), SpendFinalizerError> {
        if digests.len() != self.pq_inputs.len() {
            return Err(SpendFinalizerError::InvalidPqDigestCount);
        }
        let input_scripts = self
            .pq_inputs
            .iter()
            .zip(digests)
            .enumerate()
            .map(|(input_index, (input, digest))| pq_input_script(input_index, input, digest))
            .collect::<Result<Vec<_>, _>>()?;
        // Each input script holds the body and the signature of its input, and the key
        // origins are not transaction data. The Transaction Extractor reads the input
        // script and the fields of the spent coin, which are kept.
        for (input, input_script) in self.pq_inputs.iter_mut().zip(input_scripts) {
            input.input_script = Some(input_script);
            input.body = None;
            input.partial_signatures.clear();
            input.key_origins.clear();
        }
        Ok(())
    }

    /// Finalizes the spends for this bundle.
    ///
    /// Every partial signature that is used commits to the transaction in full: a
    /// signature whose sighash type is not [`SighashType::ALL`] is refused, as is one
    /// whose sighash type does not match that of the input it is being applied to. Use
    /// [`Bundle::finalize_spends_with_sighash_policy`] to finalize with a wider policy.
    ///
    /// Returns an error if any spend uses an unsupported script format. The supported
    /// script formats are:
    /// - P2PKH
    /// - P2SH with one of these redeem script formats:
    ///   - P2MS
    pub fn finalize_spends(&mut self) -> Result<(), SpendFinalizerError> {
        self.finalize_spends_with_sighash_policy(SighashPolicy::ALL_ONLY)
    }

    /// Finalizes the spends for this bundle, accepting any partial signature whose
    /// sighash type is permitted by `sighash_policy`. See [`SighashPolicy`] for why that
    /// is a decision for the Spend Finalizer rather than for whoever supplied the
    /// signature.
    ///
    /// Otherwise behaves exactly as [`Bundle::finalize_spends`], which should be
    /// preferred.
    ///
    /// This policy governs which signatures are assembled into `script_sig`s; it does not
    /// protect whoever produced them. A partial signature that does not commit to the
    /// whole transaction can be lifted out of this bundle and used directly, without this
    /// role ever running, so the decision that protects a signer is the Signer's own
    /// `Input::sign_with_sighash_policy`.
    pub fn finalize_spends_with_sighash_policy(
        &mut self,
        sighash_policy: SighashPolicy,
    ) -> Result<(), SpendFinalizerError> {
        // For each input, the Spend Finalizer determines if the input has enough data to
        // pass validation. If it does, it must construct the `script_sig` and place it
        // into the PCZT input. If `script_sig` is empty for an input, the field should
        // remain unset rather than assigned an empty array.
        for input in &mut self.inputs {
            let selected = input.finalizer_signatures()?;
            for (_, sig) in &selected.signatures {
                check_sighash_type(sig, input.sighash_type, sighash_policy)?;
            }
            if selected.signatures.len() < usize::from(selected.required) {
                return Err(SpendFinalizerError::MissingSignature);
            }
            // Valid signatures always fit into `PushData`s.
            let push =
                |value: &[u8]| pv::push_value(value).ok_or(SpendFinalizerError::InvalidSignature);
            let script_sig = match selected.script {
                FinalizedScript::P2pkh => {
                    let [(pubkey, sig)] = selected.signatures[..] else {
                        return Err(SpendFinalizerError::MissingSignature);
                    };
                    vec![push(sig)?, push(pubkey)?]
                }
                FinalizedScript::P2sh(redeem_script) => {
                    // P2MS-in-P2SH `script_sig` format is:
                    // - Dummy OP_0 to bypass OP_CHECKMULTISIG bug.
                    // - PushData(signature) * required
                    // - PushData(redeem_script)
                    let mut script_sig = vec![pv::_0];
                    for (_, sig) in &selected.signatures {
                        script_sig.push(push(sig)?);
                    }
                    script_sig.push(
                        push_script(&redeem_script)
                            .ok_or(SpendFinalizerError::RedeemScriptTooLong)?,
                    );
                    script_sig
                }
            };
            input.script_sig = Some(script::Component(script_sig));
        }

        // Clear the data that only the Signers and this role need. Keep the UTXO, so that
        // a Transaction Extractor can verify the final transaction. Keep the sequence
        // number and the required lock times, because the Transaction Extractor computes
        // the transaction's sequence numbers and lock time from them, and the signatures
        // commit to those values. Keep the proprietary fields.
        for input in &mut self.inputs {
            input.redeem_script = None;
            input.partial_signatures.clear();
            input.bip32_derivation.clear();
            input.ripemd160_preimages.clear();
            input.sha256_preimages.clear();
            input.hash160_preimages.clear();
            input.hash256_preimages.clear();
        }

        Ok(())
    }
}

/// The script that the Spend Finalizer assembles a `script_sig` for.
pub(super) enum FinalizedScript {
    /// A P2PKH `script_pubkey`.
    P2pkh,
    /// A P2SH `script_pubkey` with this P2MS redeem script.
    P2sh(script::Redeem),
}

/// The partial signatures that the Spend Finalizer places into an input's `script_sig`, in
/// order.
pub(super) struct FinalizerSignatures<'a> {
    pub(super) script: FinalizedScript,
    /// The number of signatures that the script requires.
    pub(super) required: u8,
    /// At most `required` pubkeys with their partial signatures.
    pub(super) signatures: Vec<(&'a [u8; 33], &'a [u8])>,
}

impl<V> Input<V> {
    /// Selects the partial signatures that the Spend Finalizer uses for this input.
    ///
    /// The supported script formats are those of [`Bundle::finalize_spends`]. For P2PKH, the
    /// only partial signature must be by the pubkey of the script. For P2MS, the pubkeys of
    /// the redeem script are taken in order, each with its partial signature if present,
    /// until `required` signatures are found; signatures by other pubkeys are ignored.
    pub(super) fn finalizer_signatures(
        &self,
    ) -> Result<FinalizerSignatures<'_>, SpendFinalizerError> {
        match TransparentAddress::from_script_from_chain(&self.script_pubkey)
            .ok_or(SpendFinalizerError::UnsupportedScriptPubkey)?
        {
            TransparentAddress::PublicKeyHash(hash) => {
                let mut iter = self.partial_signatures.iter();
                let signatures = match (iter.next(), iter.next()) {
                    (None, _) => vec![],
                    (Some((pubkey, sig)), None) if hash == hash160::hash(pubkey) => {
                        vec![(pubkey, &sig[..])]
                    }
                    (Some(_), _) => return Err(SpendFinalizerError::UnexpectedSignatures),
                };
                Ok(FinalizerSignatures {
                    script: FinalizedScript::P2pkh,
                    required: SINGLE_SIGNATURE,
                    signatures,
                })
            }
            TransparentAddress::ScriptHash(_) => {
                let redeem_script = self
                    .redeem_script
                    .as_ref()
                    .ok_or(SpendFinalizerError::MissingRedeemScript)?
                    .refine()
                    .map_err(|_| SpendFinalizerError::UnsupportedRedeemScript)?;
                let (required, pubkeys) = match solver::standard(&redeem_script) {
                    Some(solver::ScriptKind::MultiSig { required, pubkeys }) => {
                        Ok((required, pubkeys))
                    }
                    _ => Err(SpendFinalizerError::UnsupportedScriptPubkey),
                }?;

                // The OP_CHECKMULTISIG logic matches pubkeys and signatures together
                // sequentially, so we look for signatures in the order that the pubkeys
                // exist in `redeem_script`. Once we reach the threshold of required
                // signatures, any additional signatures present in the PCZT are discarded.
                let mut signatures = vec![];
                for pubkey in pubkeys {
                    if signatures.len() == usize::from(required) {
                        break;
                    }
                    // PCZT requires compressed pubkeys.
                    let pubkey = <[u8; 33]>::try_from(pubkey.as_slice())
                        .map_err(|_| SpendFinalizerError::UncompressedPubkeyInScript)?;
                    if let Some((pubkey, sig)) = self.partial_signatures.get_key_value(&pubkey) {
                        signatures.push((pubkey, &sig[..]));
                    }
                }
                Ok(FinalizerSignatures {
                    script: FinalizedScript::P2sh(redeem_script),
                    required,
                    signatures,
                })
            }
        }
    }
}

/// Checks the trailing sighash-type byte of a partial signature that is about to be
/// placed into a `script_sig`.
fn check_sighash_type(
    sig_bytes: &[u8],
    expected: SighashType,
    sighash_policy: SighashPolicy,
) -> Result<(), SpendFinalizerError> {
    let (hash_type, _) = sig_bytes
        .split_last()
        .ok_or(SpendFinalizerError::InvalidSignature)?;
    let hash_type = SighashType::parse(*hash_type).ok_or(SpendFinalizerError::InvalidSignature)?;

    // The PCZT format requires a Spend Finalizer to fail to finalize an input whose
    // signatures do not match its `sighash_type`.
    if hash_type != expected {
        return Err(SpendFinalizerError::MismatchedSighashType);
    }

    if !sighash_policy.permits(hash_type) {
        return Err(SpendFinalizerError::DisallowedSighashType(hash_type));
    }

    Ok(())
}

/// The verified partial signatures of a PQ input, grouped by the keys of its body.
#[cfg(feature = "pq-verification")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSignatureStatus {
    required: u8,
    signed_keys: Vec<bonsai::PublicKey>,
    missing_keys: Vec<bonsai::PublicKey>,
}

#[cfg(feature = "pq-verification")]
impl PqSignatureStatus {
    /// Returns the number of signatures that the body requires.
    pub fn required(&self) -> u8 {
        self.required
    }

    /// Returns all keys with a valid partial signature, in body order.
    pub fn signed_keys(&self) -> &[bonsai::PublicKey] {
        &self.signed_keys
    }

    /// Returns all keys with no partial signature, in body order.
    pub fn missing_keys(&self) -> &[bonsai::PublicKey] {
        &self.missing_keys
    }

    /// Returns whether at least the required number of keys have signed.
    pub fn is_complete(&self) -> bool {
        self.signed_keys.len() >= usize::from(self.required)
    }
}

#[cfg(feature = "pq-verification")]
impl<V> PqInput<V> {
    /// Reports which keys of this input's body have signed its V7 signature `digest`.
    ///
    /// Call this before spend finalization clears the body and partial signatures.
    /// Signatures by keys outside the body are ignored. Fewer than the required number
    /// of signatures is reported as an incomplete status.
    ///
    /// # Errors
    ///
    /// Returns [`SpendFinalizerError::InvalidPqBody`] if the body is missing, inconsistent,
    /// or unsupported, or [`SpendFinalizerError::InvalidPqSignature`] with `input_index`
    /// (the input's position among the PQ inputs) and the key if any of the body's stored
    /// signatures fails verification, including signatures beyond the threshold.
    pub fn signature_status(
        &self,
        input_index: usize,
        digest: &[u8; 32],
    ) -> Result<PqSignatureStatus, SpendFinalizerError> {
        let body = self.verified_spend_body(input_index, digest)?;
        let required = match &body {
            SpendBody::SingleKey(_) => SINGLE_SIGNATURE,
            SpendBody::Threshold(threshold) => threshold.required(),
        };
        let (signed_keys, missing_keys) = body
            .keys()
            .iter()
            .copied()
            .partition(|key| self.partial_signatures.contains_key(key.as_bytes()));
        Ok(PqSignatureStatus {
            required,
            signed_keys,
            missing_keys,
        })
    }

    /// Checks the body and every partial signature belonging to one of its keys.
    fn verified_spend_body(
        &self,
        input_index: usize,
        digest: &[u8; 32],
    ) -> Result<SpendBody, SpendFinalizerError> {
        let body = self
            .spend_body()
            .map_err(SpendFinalizerError::InvalidPqBody)?;
        for key in body.keys() {
            if let Some(signature_bytes) = self.partial_signatures.get(key.as_bytes()) {
                let valid = bonsai::Signature::from_bytes(signature_bytes)
                    .is_ok_and(|signature| key.verify(digest, &signature));
                if !valid {
                    return Err(SpendFinalizerError::InvalidPqSignature {
                        input_index,
                        key: *key,
                    });
                }
            }
        }
        Ok(body)
    }
}

/// Builds the input script that spends one PQ input.
///
/// - Preconditions: none.
/// - Inputs: `input_index` is the position of `input` in the PQ inputs of its bundle.
///   `digest` is the V7 signature digest of `input`.
/// - Outputs: the input script, or the error that [`Bundle::finalize_pq_spends`]
///   documents for this input.
/// - Side effects: none.
#[cfg(feature = "pq-verification")]
fn pq_input_script<V>(
    input_index: usize,
    input: &PqInput<V>,
    digest: &[u8; 32],
) -> Result<Vec<u8>, SpendFinalizerError> {
    let body = input.verified_spend_body(input_index, digest)?;
    let signature_of = |key: &bonsai::PublicKey| input.partial_signatures.get(key.as_bytes());
    let arguments: Vec<&[u8]> = match &body {
        SpendBody::SingleKey(key) => {
            let signature = signature_of(key).ok_or(SpendFinalizerError::MissingPqSignatures {
                input_index,
                found: 0,
                required: SINGLE_SIGNATURE,
            })?;
            vec![&signature[..]]
        }
        SpendBody::Threshold(threshold) => {
            threshold.spend_arguments(signature_of).map_err(|e| {
                SpendFinalizerError::MissingPqSignatures {
                    input_index,
                    found: e.found(),
                    required: e.required(),
                }
            })?
        }
    };
    let script = pq::input_script(&arguments, &body.to_body())
        .map_err(SpendFinalizerError::InvalidPqInputScript)?;
    Ok(script.0.0)
}

/// Errors that can occur while finalizing the transparent inputs of a PCZT bundle.
#[derive(Debug)]
#[non_exhaustive]
pub enum SpendFinalizerError {
    /// The digest count differs from the PQ input count.
    #[cfg(feature = "pq-verification")]
    InvalidPqDigestCount,
    /// The PQ coin's body is missing, inconsistent, or unsupported.
    #[cfg(feature = "pq-verification")]
    InvalidPqBody(super::VerifyError),
    /// The PQ input script exceeds ZIP 273 limits.
    #[cfg(feature = "pq-verification")]
    InvalidPqInputScript(crate::bundle::pq::InputScriptError),
    /// A stored signature of a PQ input, by a key of the input's body, does not verify.
    #[cfg(feature = "pq-verification")]
    InvalidPqSignature {
        /// The position of the input in the PQ inputs of the bundle.
        input_index: usize,
        /// The key of the body that the signature is stored for.
        key: bonsai::PublicKey,
    },
    /// Fewer keys of the body of a PQ input have a signature than the body requires.
    #[cfg(feature = "pq-verification")]
    MissingPqSignatures {
        /// The position of the input in the PQ inputs of the bundle.
        input_index: usize,
        /// The number of keys of the body that have a signature.
        found: usize,
        /// The number of signatures that the body requires.
        required: u8,
    },
    /// A partial signature's sighash type is not permitted by the Spend Finalizer's
    /// [`SighashPolicy`].
    DisallowedSighashType(SighashType),
    /// A partial signature's sighash type does not match that of the input it applies to.
    MismatchedSighashType,
    /// `script_pubkey` is a P2SH script, but `redeem_script` is not set.
    MissingRedeemScript,
    /// `script_pubkey` is a P2SH script, but `redeem_script` is too long for a `PushData`.
    RedeemScriptTooLong,
    /// `partial_signatures` contained too few signatures.
    MissingSignature,
    /// `partial_signatures` contained an invalid signature.
    InvalidSignature,
    /// `redeem_script` contained an uncompressed pubkey, which PCZT does not support.
    UncompressedPubkeyInScript,
    /// `partial_signatures` contained unexpected signatures.
    UnexpectedSignatures,
    /// The `script_pubkey` kind is unsupported.
    UnsupportedScriptPubkey,
    /// The `redeem_script` kind is unsupported.
    UnsupportedRedeemScript,
}

impl core::fmt::Display for SpendFinalizerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            #[cfg(feature = "pq-verification")]
            SpendFinalizerError::InvalidPqDigestCount => {
                f.write_str("the number of signature digests differs from the number of PQ inputs")
            }
            #[cfg(feature = "pq-verification")]
            SpendFinalizerError::InvalidPqBody(e) => write!(f, "the PQ body is invalid: {e}"),
            #[cfg(feature = "pq-verification")]
            SpendFinalizerError::InvalidPqInputScript(e) => {
                write!(f, "the PQ input script is invalid: {e}")
            }
            #[cfg(feature = "pq-verification")]
            SpendFinalizerError::InvalidPqSignature { input_index, key } => write!(
                f,
                "the signature of PQ input {input_index} by key {key:?} does not verify"
            ),
            #[cfg(feature = "pq-verification")]
            SpendFinalizerError::MissingPqSignatures {
                input_index,
                found,
                required,
            } => write!(
                f,
                "PQ input {input_index} has {found} signatures, and its body requires {required}"
            ),
            SpendFinalizerError::DisallowedSighashType(sighash_type) => write!(
                f,
                "the sighash policy does not permit sighash type {:#04x}",
                sighash_type.encode()
            ),
            SpendFinalizerError::MismatchedSighashType => f.write_str(
                "the sighash type of a partial signature differs from that of its input",
            ),
            SpendFinalizerError::MissingRedeemScript => {
                f.write_str("the script pubkey is P2SH, but the redeem script is not set")
            }
            SpendFinalizerError::RedeemScriptTooLong => {
                f.write_str("the redeem script is too long for a push")
            }
            SpendFinalizerError::MissingSignature => {
                f.write_str("the input has too few partial signatures")
            }
            SpendFinalizerError::InvalidSignature => {
                f.write_str("the input has an invalid partial signature")
            }
            SpendFinalizerError::UncompressedPubkeyInScript => {
                f.write_str("the redeem script contains an uncompressed public key")
            }
            SpendFinalizerError::UnexpectedSignatures => {
                f.write_str("the input has unexpected partial signatures")
            }
            SpendFinalizerError::UnsupportedScriptPubkey => {
                f.write_str("the kind of the script pubkey is unsupported")
            }
            SpendFinalizerError::UnsupportedRedeemScript => {
                f.write_str("the kind of the redeem script is unsupported")
            }
        }
    }
}

impl core::error::Error for SpendFinalizerError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            #[cfg(feature = "pq-verification")]
            SpendFinalizerError::InvalidPqBody(e) => Some(e),
            #[cfg(feature = "pq-verification")]
            SpendFinalizerError::InvalidPqInputScript(e) => Some(e),
            #[cfg(feature = "pq-verification")]
            SpendFinalizerError::InvalidPqDigestCount
            | SpendFinalizerError::InvalidPqSignature { .. }
            | SpendFinalizerError::MissingPqSignatures { .. } => None,
            SpendFinalizerError::DisallowedSighashType(_)
            | SpendFinalizerError::MismatchedSighashType
            | SpendFinalizerError::MissingRedeemScript
            | SpendFinalizerError::RedeemScriptTooLong
            | SpendFinalizerError::MissingSignature
            | SpendFinalizerError::InvalidSignature
            | SpendFinalizerError::UncompressedPubkeyInScript
            | SpendFinalizerError::UnexpectedSignatures
            | SpendFinalizerError::UnsupportedScriptPubkey
            | SpendFinalizerError::UnsupportedRedeemScript => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::vec;
    use alloc::vec::Vec;

    use zcash_script::{
        pattern::pay_to_pubkey_hash,
        script::{self, Evaluable},
    };

    use super::{SighashPolicy, SighashType, SpendFinalizerError};
    use crate::{
        pczt::{
            Bundle, Input,
            parse::MAX_SCRIPT_PUSH_VALUE_LEN,
            testing::{input, p2ms, p2pkh, p2sh},
        },
        sighash::{SIGHASH_ALL, SIGHASH_NONE},
    };

    /// The P2PKH branch of `Bundle::finalize_spends` returns
    /// `Err(SpendFinalizerError::InvalidSignature)` for a `partial_signatures`
    /// entry too large to fit in a single script push, rather than panicking.
    ///
    /// `Input::parse` rejects such entries, so the test constructs a valid input
    /// and then replaces its `partial_signatures` directly.
    #[test]
    fn p2pkh_finalize_spends_rejects_oversize_signature() {
        // Any 33-byte value works as the key: the P2PKH branch only checks that
        // hash160(pubkey) matches the script_pubkey hash, and both sides of that
        // comparison are derived from this value.
        let pubkey = [0x02u8; 33];
        let script_pubkey_bytes = script::Component(pay_to_pubkey_hash(&pubkey)).to_bytes();

        let mut input = Input::<u64>::parse(
            [0u8; 32],           // prevout_txid
            0,                   // prevout_index
            None,                // sequence
            None,                // required_time_lock_time
            None,                // required_height_lock_time
            None,                // script_sig
            1_000,               // value
            script_pubkey_bytes, // script_pubkey
            None,                // redeem_script
            BTreeMap::new(),     // partial_signatures
            SIGHASH_ALL,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .expect("input parse should succeed");

        // One byte over the largest value a single script push can carry.
        input
            .partial_signatures
            .insert(pubkey, vec![0x42u8; MAX_SCRIPT_PUSH_VALUE_LEN + 1]);

        let mut bundle = Bundle {
            inputs: vec![input],
            outputs: vec![],
            pq_inputs: vec![],
            pq_outputs: vec![],
        };

        let result = bundle.finalize_spends();
        assert!(
            matches!(result, Err(SpendFinalizerError::InvalidSignature)),
            "expected Err(InvalidSignature), got {result:?}",
        );
    }

    /// A pubkey-shaped byte string. The Spend Finalizer never checks that a pubkey is a
    /// point on the curve, so these do not need to be real.
    fn pubkey(i: u8) -> [u8; 33] {
        let mut pubkey = [i; 33];
        pubkey[0] = 0x02;
        pubkey
    }

    /// A signature-shaped byte string ending in `hash_type`. The Spend Finalizer never
    /// verifies a signature, so this does not need to be a real one.
    fn signature(hash_type: u8) -> Vec<u8> {
        vec![0xde, 0xad, 0xbe, 0xef, hash_type]
    }

    /// A P2PKH input signed by `pubkey(1)`.
    fn p2pkh_input(sighash_type: SighashType, signature: Vec<u8>) -> Input<u64> {
        let mut input = input(p2pkh(&pubkey(1)), None, sighash_type);
        input.partial_signatures.insert(pubkey(1), signature);
        input
    }

    /// A 2-of-3 P2SH-P2MS input, signed by the pubkeys named by the given indices.
    fn p2ms_input(sighash_type: SighashType, signatures: &[(u8, u8)]) -> Input<u64> {
        let pubkeys = [pubkey(1), pubkey(2), pubkey(3)];
        let redeem_script = p2ms(2, &[&pubkeys[0], &pubkeys[1], &pubkeys[2]]);
        let mut input = input(p2sh(&redeem_script), Some(redeem_script), sighash_type);
        for (i, hash_type) in signatures {
            input
                .partial_signatures
                .insert(pubkey(*i), signature(*hash_type));
        }
        input
    }

    fn finalize(
        input: Input<u64>,
        sighash_policy: SighashPolicy,
    ) -> Result<(), SpendFinalizerError> {
        Bundle {
            inputs: vec![input],
            outputs: vec![],
            pq_inputs: vec![],
            pq_outputs: vec![],
        }
        .finalize_spends_with_sighash_policy(sighash_policy)
    }

    /// Finalizing a spend keeps the input's sequence number and required lock times,
    /// because the transaction's sequence numbers and lock time are computed from them.
    #[test]
    fn finalize_keeps_sequence_and_required_lock_times() {
        /// A sequence number other than the final one.
        const SEQUENCE: u32 = 0xffff_fffe;
        /// The smallest required lock time that is a Unix timestamp.
        const REQUIRED_TIME: u32 = 500_000_000;
        /// A required lock time that is a block height.
        const REQUIRED_HEIGHT: u32 = 1_000;

        let mut input = p2pkh_input(SighashType::ALL, signature(SIGHASH_ALL));
        input.sequence = Some(SEQUENCE);
        input.required_time_lock_time = Some(REQUIRED_TIME);
        input.required_height_lock_time = Some(REQUIRED_HEIGHT);
        let mut bundle = Bundle {
            inputs: vec![input],
            outputs: vec![],
            pq_inputs: vec![],
            pq_outputs: vec![],
        };

        bundle.finalize_spends().unwrap();

        let input = &bundle.inputs[0];
        assert!(input.script_sig.is_some());
        assert_eq!(input.sequence, Some(SEQUENCE));
        assert_eq!(input.required_time_lock_time, Some(REQUIRED_TIME));
        assert_eq!(input.required_height_lock_time, Some(REQUIRED_HEIGHT));
    }

    #[test]
    fn finalize_accepts_p2pkh() {
        let input = p2pkh_input(SighashType::ALL, signature(SIGHASH_ALL));
        assert!(finalize(input, SighashPolicy::ALL_ONLY).is_ok());
    }

    #[test]
    fn finalize_accepts_multisig() {
        let input = p2ms_input(SighashType::ALL, &[(1, SIGHASH_ALL), (2, SIGHASH_ALL)]);
        assert!(finalize(input, SighashPolicy::ALL_ONLY).is_ok());
    }

    /// The PCZT format requires a Spend Finalizer to reject a signature that does not
    /// match the sighash type of the input it applies to.
    #[test]
    fn finalize_rejects_mismatched_sighash_type() {
        let input = p2pkh_input(SighashType::ALL, signature(SIGHASH_NONE));
        assert!(matches!(
            finalize(input, SighashPolicy::ALL_ONLY),
            Err(SpendFinalizerError::MismatchedSighashType),
        ));
    }

    #[test]
    fn finalize_rejects_mismatched_sighash_type_in_multisig() {
        let input = p2ms_input(SighashType::ALL, &[(1, SIGHASH_ALL), (2, SIGHASH_NONE)]);
        assert!(matches!(
            finalize(input, SighashPolicy::ALL_ONLY),
            Err(SpendFinalizerError::MismatchedSighashType),
        ));
    }

    #[test]
    fn finalize_rejects_non_all_sighash_type_by_default() {
        let input = p2pkh_input(SighashType::NONE, signature(SIGHASH_NONE));
        match finalize(input, SighashPolicy::ALL_ONLY) {
            Err(SpendFinalizerError::DisallowedSighashType(t)) => {
                assert_eq!(t, SighashType::NONE)
            }
            r => panic!("expected SIGHASH_NONE to be refused, got {r:?}"),
        }
    }

    #[test]
    fn finalize_accepts_non_all_sighash_type_under_explicit_policy() {
        let input = p2pkh_input(SighashType::NONE, signature(SIGHASH_NONE));
        assert!(finalize(input, SighashPolicy::ANY).is_ok());
    }

    #[test]
    fn finalize_rejects_empty_signature() {
        let input = p2pkh_input(SighashType::ALL, vec![]);
        assert!(matches!(
            finalize(input, SighashPolicy::ALL_ONLY),
            Err(SpendFinalizerError::InvalidSignature),
        ));
    }

    #[test]
    fn finalize_rejects_unparsable_sighash_type() {
        let input = p2pkh_input(SighashType::ALL, signature(0x05));
        assert!(matches!(
            finalize(input, SighashPolicy::ALL_ONLY),
            Err(SpendFinalizerError::InvalidSignature),
        ));
    }

    /// A signature that is discarded rather than placed into the `script_sig` is not
    /// checked, so that a Combiner cannot block finalization by contributing junk.
    #[test]
    fn finalize_ignores_discarded_multisig_signature() {
        let input = p2ms_input(
            SighashType::ALL,
            &[(1, SIGHASH_ALL), (2, SIGHASH_ALL), (3, 0x05)],
        );
        assert!(finalize(input, SighashPolicy::ALL_ONLY).is_ok());
    }
}

#[cfg(all(test, feature = "pq-verification"))]
mod pq_tests {
    use alloc::{collections::BTreeMap, vec, vec::Vec};

    use crate::{
        bundle::pq::{Commitment, bonsai, threshold::ThresholdBodyError},
        pczt::{Bundle, PqInput, SpendFinalizerError, VerifyError},
    };

    #[cfg(feature = "pq-signing")]
    use crate::bundle::pq::bonsai::{KeyMode, SigningKey, SigningSecret};
    #[cfg(all(feature = "pq-signing", feature = "transparent-inputs"))]
    use {
        crate::{
            address::Script,
            bundle::pq::{
                Output, Scheme, threshold::ThresholdBody, verification::BonsaiSignatureChecker,
            },
            pczt::SignerError,
        },
        zcash_script::script::Code,
    };

    fn input() -> PqInput<u64> {
        let key = bonsai::PublicKey::from_array([1; bonsai::PUBLIC_KEY_BYTES]);
        let body = key.single_key_body();
        PqInput::parse(
            [2; 32],
            0,
            None,
            None,
            None,
            None,
            1_000,
            0,
            1,
            *Commitment::from_body(&body).as_bytes(),
            Some(body.to_vec()),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .unwrap()
    }

    #[test]
    fn pq_finalizer_refuses_inconsistent_body_and_invalid_signature() {
        let mut invalid_body = input();
        invalid_body.body = Some(vec![0]);
        let mut bundle = Bundle::parse_with_pq(vec![], vec![], vec![invalid_body], vec![]).unwrap();
        assert!(matches!(
            bundle.finalize_pq_spends(&[[0; 32]]),
            Err(SpendFinalizerError::InvalidPqBody(VerifyError::WrongPqBody))
        ));
        assert!(bundle.pq_inputs[0].input_script.is_none());

        let mut invalid_signature = input();
        invalid_signature
            .partial_signatures
            .insert([1; bonsai::PUBLIC_KEY_BYTES], [0; bonsai::SIGNATURE_BYTES]);
        let mut bundle =
            Bundle::parse_with_pq(vec![], vec![], vec![invalid_signature], vec![]).unwrap();
        assert!(matches!(
            bundle.finalize_pq_spends(&[[0; 32]]),
            Err(SpendFinalizerError::InvalidPqSignature { input_index: 0, key })
                if key == bonsai::PublicKey::from_array([1; bonsai::PUBLIC_KEY_BYTES])
        ));
        assert!(bundle.pq_inputs[0].input_script.is_none());
        assert_eq!(bundle.pq_inputs[0].partial_signatures.len(), 1);
    }

    #[cfg(all(feature = "pq-signing", feature = "transparent-inputs"))]
    #[test]
    fn pq_finalizer_spends_a_threshold_body_with_exactly_its_threshold() {
        let signing_key = |id: u8| {
            SigningKey::from_seed(
                KeyMode::Regular,
                &SigningSecret::from_bytes([id; bonsai::SECRET_BYTES]),
                &[id; bonsai::PUBLIC_SEED_BYTES],
            )
        };
        let keys: Vec<_> = (1..=3).map(signing_key).collect();
        let threshold =
            ThresholdBody::new(2, keys.iter().map(SigningKey::public_key).collect()).unwrap();
        let body = threshold.to_body().0;
        let digest = [9; 32];
        let signed_by = |signers: &[SigningKey]| {
            let mut input = input();
            input.commitment = Commitment::from_body(&body);
            input.body = Some(body.clone());
            for key in signers {
                input
                    .append_signature_by(&key.public_key(), digest, key.sign(&digest))
                    .unwrap();
            }
            input
        };

        // A key outside the body cannot sign.
        let outsider = signing_key(4);
        assert!(matches!(
            signed_by(&[]).append_signature_by(
                &outsider.public_key(),
                digest,
                outsider.sign(&digest)
            ),
            Err(SignerError::WrongSpendingKey)
        ));
        // One signature of a 2-of-3 is not enough.
        let mut bundle =
            Bundle::parse_with_pq(vec![], vec![], vec![signed_by(&keys[2..])], vec![]).unwrap();
        assert!(matches!(
            bundle.finalize_pq_spends(&[digest]),
            Err(SpendFinalizerError::MissingPqSignatures {
                input_index: 0,
                found: 1,
                required: 2
            })
        ));
        // The second PQ input has two valid signatures, and a third one for another digest.
        // The role stops, and names that input and the key of the third signature.
        let mut with_invalid = signed_by(&keys[..2]);
        with_invalid.partial_signatures.insert(
            *keys[2].public_key().as_bytes(),
            *keys[2].sign(&[8; 32]).as_bytes(),
        );
        let mut bundle = Bundle::parse_with_pq(
            vec![],
            vec![],
            vec![signed_by(&keys[..2]), with_invalid],
            vec![],
        )
        .unwrap();
        assert!(matches!(
            bundle.finalize_pq_spends(&[digest, digest]),
            Err(SpendFinalizerError::InvalidPqSignature { input_index: 1, key })
                if key == keys[2].public_key()
        ));
        // A single-key input without a signature gives both numbers too.
        let mut bundle = Bundle::parse_with_pq(vec![], vec![], vec![input()], vec![]).unwrap();
        assert!(matches!(
            bundle.finalize_pq_spends(&[digest]),
            Err(SpendFinalizerError::MissingPqSignatures {
                input_index: 0,
                found: 0,
                required: 1
            })
        ));
        // With all three signatures, the finalizer uses exactly two, and the input script
        // spends the coin.
        let mut bundle =
            Bundle::parse_with_pq(vec![], vec![], vec![signed_by(&keys)], vec![]).unwrap();
        bundle.finalize_pq_spends(&[digest]).unwrap();
        let script = bundle.pq_inputs[0].input_script.clone().unwrap();
        let coin = Output::new(1_000u64, Scheme::BONSAI, threshold.commitment());
        coin.verify_spend(
            &Script(Code(script)),
            &BonsaiSignatureChecker::new(digest, 0, u32::MAX),
        )
        .unwrap();
        assert!(bundle.pq_inputs[0].partial_signatures.is_empty());
        // Every pair of signers spends the coin. This includes the pair without the first
        // key of the body, whose check then gets an empty argument.
        let position = |key: &SigningKey| {
            threshold
                .keys()
                .iter()
                .position(|public| *public == key.public_key())
        };
        for pair in [[0, 1], [0, 2], [1, 2]] {
            let signers: Vec<SigningKey> = (1..=3)
                .map(signing_key)
                .filter(|key| position(key).is_some_and(|at| pair.contains(&at)))
                .collect();
            assert_eq!(signers.len(), pair.len());
            let mut bundle =
                Bundle::parse_with_pq(vec![], vec![], vec![signed_by(&signers)], vec![]).unwrap();
            bundle.finalize_pq_spends(&[digest]).unwrap();
            let script = bundle.pq_inputs[0].input_script.clone().unwrap();
            coin.verify_spend(
                &Script(Code(script)),
                &BonsaiSignatureChecker::new(digest, 0, u32::MAX),
            )
            .unwrap();
        }
    }

    /// The largest threshold bodies: 20 keys, with a threshold that needs the one-byte push
    /// of a number above 16. The input script of each passes the ZIP 273 script check.
    #[cfg(all(feature = "pq-signing", feature = "transparent-inputs"))]
    #[test]
    fn pq_finalizer_spends_the_largest_threshold_bodies() {
        let keys: Vec<_> = (1..=20)
            .map(|id| {
                SigningKey::from_seed(
                    KeyMode::Regular,
                    &SigningSecret::from_bytes([id; bonsai::SECRET_BYTES]),
                    &[id; bonsai::PUBLIC_SEED_BYTES],
                )
            })
            .collect();
        let digest = [9; 32];
        for required in [17, 20] {
            let threshold =
                ThresholdBody::new(required, keys.iter().map(SigningKey::public_key).collect())
                    .unwrap();
            let body = threshold.to_body().0;
            let mut input = input();
            input.commitment = Commitment::from_body(&body);
            input.body = Some(body);
            // The last `required` keys of the body sign, so each other key gets an empty
            // argument.
            for public_key in threshold.keys().iter().rev().take(usize::from(required)) {
                let key = keys
                    .iter()
                    .find(|key| key.public_key() == *public_key)
                    .unwrap();
                input
                    .append_signature_by(public_key, digest, key.sign(&digest))
                    .unwrap();
            }
            let mut bundle = Bundle::parse_with_pq(vec![], vec![], vec![input], vec![]).unwrap();
            bundle.finalize_pq_spends(&[digest]).unwrap();
            let script = bundle.pq_inputs[0].input_script.clone().unwrap();
            assert_eq!(script.len(), threshold.spend_script_size());
            Output::new(1_000u64, Scheme::BONSAI, threshold.commitment())
                .verify_spend(
                    &Script(Code(script)),
                    &BonsaiSignatureChecker::new(digest, 0, u32::MAX),
                )
                .unwrap();
        }
    }

    #[test]
    fn a_refused_body_keeps_its_reason() {
        let with_body = |body: Vec<u8>| {
            let mut input = input();
            input.commitment = Commitment::from_body(&body);
            input.body = Some(body);
            input
        };
        // `<K1> OP_CHECKPQSIG OP_1 OP_NUMEQUAL`: the threshold template with one key.
        let mut one_key = vec![0x28];
        one_key.extend_from_slice(&[1; bonsai::PUBLIC_KEY_BYTES]);
        one_key.extend_from_slice(&[0xba, 0x51, 0x9c]);
        assert!(matches!(
            with_body(one_key).spend_body(),
            Err(VerifyError::InvalidThresholdBody(
                ThresholdBodyError::KeyCount(1)
            ))
        ));
        // `OP_1`: not a script of either template.
        let mut bundle =
            Bundle::parse_with_pq(vec![], vec![], vec![with_body(vec![0x51])], vec![]).unwrap();
        assert!(matches!(
            bundle.finalize_pq_spends(&[[0; 32]]),
            Err(SpendFinalizerError::InvalidPqBody(
                VerifyError::UnsupportedPqBody
            ))
        ));
    }

    /// A signer refuses a threshold body whose keys are not sorted, as the draft Revision 1
    /// of ZIP 48 requires. The Spend Finalizer does not sign: it spends the same body,
    /// because the consensus rules accept every key order.
    #[cfg(all(feature = "pq-signing", feature = "transparent-inputs"))]
    #[test]
    fn a_signer_refuses_unsorted_threshold_keys_and_the_finalizer_does_not() {
        let signing_key = |id: u8| {
            SigningKey::from_seed(
                KeyMode::Regular,
                &SigningSecret::from_bytes([id; bonsai::SECRET_BYTES]),
                &[id; bonsai::PUBLIC_SEED_BYTES],
            )
        };
        let keys: Vec<_> = (1..=2).map(signing_key).collect();
        let sorted =
            ThresholdBody::new(1, keys.iter().map(SigningKey::public_key).collect()).unwrap();
        // The same script with its two keys exchanged. A key entry is the push opcode, the
        // key and the checking opcode; the keys are at offsets 1 and 43.
        let mut body = sorted.to_body().0;
        let (first, second) = body.split_at_mut(43);
        first[1..41].swap_with_slice(&mut second[..40]);
        let unsorted = ThresholdBody::parse(&Code(body.clone())).unwrap();
        assert!(!unsorted.has_sorted_keys());

        let digest = [9; 32];
        let mut input = input();
        input.commitment = Commitment::from_body(&body);
        input.body = Some(body.clone());
        assert!(input.spend_body().is_ok());
        assert!(matches!(
            input.signer_body(),
            Err(VerifyError::UnsortedThresholdKeys)
        ));
        let signer = &keys[0];
        assert!(matches!(
            input.append_signature_by(&signer.public_key(), digest, signer.sign(&digest)),
            Err(SignerError::InvalidInput(
                VerifyError::UnsortedThresholdKeys
            ))
        ));
        assert!(input.partial_signatures.is_empty());
        let status = input.signature_status(0, &digest).unwrap();
        assert_eq!(status.missing_keys(), unsorted.keys());

        // A signature that another party stored still spends the coin.
        input.partial_signatures.insert(
            *signer.public_key().as_bytes(),
            *signer.sign(&digest).as_bytes(),
        );
        let mut bundle = Bundle::parse_with_pq(vec![], vec![], vec![input], vec![]).unwrap();
        bundle.finalize_pq_spends(&[digest]).unwrap();
        let script = bundle.pq_inputs[0].input_script.clone().unwrap();
        Output::new(1_000u64, Scheme::BONSAI, unsorted.commitment())
            .verify_spend(
                &Script(Code(script)),
                &BonsaiSignatureChecker::new(digest, 0, u32::MAX),
            )
            .unwrap();
    }

    #[cfg(feature = "pq-signing")]
    #[test]
    fn a_failure_on_a_later_pq_input_leaves_every_pq_input_unchanged() {
        let key = SigningKey::from_seed(
            KeyMode::Regular,
            &SigningSecret::from_bytes([7; bonsai::SECRET_BYTES]),
            &[8; bonsai::PUBLIC_SEED_BYTES],
        );
        let body = key.public_key().single_key_body();
        let digest = [9; 32];
        let exp_body = body.to_vec();
        let exp_partial_signatures =
            BTreeMap::from([(*key.public_key().as_bytes(), *key.sign(&digest).as_bytes())]);
        let mut signed = input();
        signed.commitment = Commitment::from_body(&body);
        signed.body = Some(exp_body.clone());
        signed.partial_signatures = exp_partial_signatures.clone();
        let mut bundle =
            Bundle::parse_with_pq(vec![], vec![], vec![signed, input()], vec![]).unwrap();

        let result = bundle.finalize_pq_spends(&[digest, digest]);

        assert!(matches!(
            result,
            Err(SpendFinalizerError::MissingPqSignatures {
                input_index: 1,
                found: 0,
                required: 1
            })
        ));
        assert_eq!(bundle.pq_inputs[0].input_script, None);
        assert_eq!(bundle.pq_inputs[0].body, Some(exp_body));
        assert_eq!(
            bundle.pq_inputs[0].partial_signatures,
            exp_partial_signatures
        );
    }

    #[cfg(feature = "pq-signing")]
    #[test]
    fn pq_finalizer_pushes_verified_signature_then_body_minimally() {
        let key = SigningKey::from_seed(
            KeyMode::Regular,
            &SigningSecret::from_bytes([7; bonsai::SECRET_BYTES]),
            &[8; bonsai::PUBLIC_SEED_BYTES],
        );
        let public_key = key.public_key();
        let body = public_key.single_key_body();
        let digest = [9; 32];
        let signature = key.sign(&digest);
        let mut input = input();
        input.commitment = Commitment::from_body(&body);
        input.body = Some(body.to_vec());
        input
            .partial_signatures
            .insert(*public_key.as_bytes(), *signature.as_bytes());
        let mut bundle = Bundle::parse_with_pq(vec![], vec![], vec![input], vec![]).unwrap();
        bundle.finalize_pq_spends(&[digest]).unwrap();
        let script = bundle.pq_inputs[0].input_script.as_deref().unwrap();
        assert_eq!(script[0], 0x4d); // OP_PUSHDATA2, required by the Bonsai signature size.
        assert_eq!(
            &script[1..3],
            &(bonsai::SIGNATURE_BYTES as u16).to_le_bytes()
        );
        assert_eq!(
            &script[3..3 + bonsai::SIGNATURE_BYTES],
            signature.as_bytes()
        );
        assert_eq!(script[3 + bonsai::SIGNATURE_BYTES], body.len() as u8);
        assert_eq!(&script[4 + bonsai::SIGNATURE_BYTES..], &body);
        assert!(bundle.pq_inputs[0].body.is_none());
        assert!(bundle.pq_inputs[0].partial_signatures.is_empty());
    }
}
