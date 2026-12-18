use alloc::vec::Vec;

use zcash_script::solver;

use crate::{
    address::{Script, TransparentAddress},
    bundle::OutPoint,
    sighash::{SighashPolicy, SighashType, SignableInput},
};

use super::{Input, SpendFinalizerError, VerifyError};

#[cfg(feature = "pq-verification")]
use crate::bundle::pq::bonsai;

#[cfg(feature = "pq-verification")]
impl<V> super::PqInput<V> {
    /// Checks and stores a Bonsai signature of this PQ input's V7 signature
    /// digest. The body must be present and match the spent coin before any
    /// signature is accepted.
    pub fn append_signature(
        &mut self,
        digest: [u8; 32],
        signature: bonsai::Signature,
    ) -> Result<(), SignerError> {
        let key = self.single_key().map_err(SignerError::InvalidInput)?;
        self.append_signature_by(&key, digest, signature)
    }

    /// Checks and stores a Bonsai signature by `key` of this PQ input's V7 signature
    /// digest `digest`.
    ///
    /// `key` must be a key of the input's single-key or threshold body.
    ///
    /// # Errors
    ///
    /// - [`SignerError::InvalidInput`] if the body is missing, does not match the spent
    ///   coin, is neither a single-key nor a threshold body, or is a threshold body whose
    ///   keys are not sorted: these are the errors of [`super::PqInput::signer_body`].
    /// - [`SignerError::WrongSpendingKey`] if `key` is not a key of the body.
    /// - [`SignerError::InvalidExternalSignature`] if `signature` is not a valid signature
    ///   of `digest` by `key`.
    pub fn append_signature_by(
        &mut self,
        key: &bonsai::PublicKey,
        digest: [u8; 32],
        signature: bonsai::Signature,
    ) -> Result<(), SignerError> {
        let body = self.signer_body().map_err(SignerError::InvalidInput)?;
        if !body.contains(key) {
            return Err(SignerError::WrongSpendingKey);
        }
        if !key.verify(&digest, &signature) {
            return Err(SignerError::InvalidExternalSignature);
        }
        self.partial_signatures
            .insert(*key.as_bytes(), *signature.as_bytes());
        Ok(())
    }
}

impl<V: Copy> Input<V> {
    /// Helper to prepare a [`SignableInput`] for this input.
    ///
    /// This can be used to calculate the sighash for this input within its transaction,
    /// to produce a signature externally suitable for passing to [`Self::append_signature`].
    ///
    /// The `script_code` that the sighash commits to is checked against the coin being
    /// spent, and only [`SighashType::ALL`] is prepared for; use
    /// [`Input::with_signable_input_with_sighash_policy`] for a wider policy. Whoever
    /// signs the resulting sighash is authorizing whatever it commits to, so these are
    /// the same checks that [`Input::sign`] makes.
    pub fn with_signable_input<T, F>(&self, index: usize, f: F) -> Result<T, SignerError>
    where
        F: FnOnce(SignableInput<V>) -> T,
    {
        self.with_signable_input_with_sighash_policy(index, f, SighashPolicy::ALL_ONLY)
    }

    /// Helper to prepare a [`SignableInput`] for this input, if the input’s sighash type
    /// is permitted by `sighash_policy`.
    ///
    /// Otherwise behaves exactly as [`Input::with_signable_input`], which should be
    /// preferred.
    pub fn with_signable_input_with_sighash_policy<T, F>(
        &self,
        index: usize,
        f: F,
        sighash_policy: SighashPolicy,
    ) -> Result<T, SignerError>
    where
        F: FnOnce(SignableInput<V>) -> T,
    {
        self.check_sighash_policy(sighash_policy)?;
        self.verify_for_signing()?;

        // For P2PKH, `script_code` is always the same as `script_pubkey`.
        let script_code = self.redeem_script.as_ref().unwrap_or(&self.script_pubkey);

        Ok(f(SignableInput {
            hash_type: self.sighash_type,
            index,
            prevout: OutPoint::new(self.prevout_txid, self.prevout_index),
            sequence: self.sequence.unwrap_or(u32::MAX),
            script_code: &Script::from(script_code),
            script_pubkey: &Script::from(&self.script_pubkey),
            value: self.value,
        }))
    }

    /// The sighash type reaches us from whoever gave us this PCZT, so it is our policy,
    /// not theirs, that decides whether to authorize such a signature.
    fn check_sighash_policy(&self, sighash_policy: SighashPolicy) -> Result<(), SignerError> {
        if sighash_policy.permits(self.sighash_type) {
            Ok(())
        } else {
            Err(SignerError::DisallowedSighashType(self.sighash_type))
        }
    }

    /// The `redeem_script` reaches us from whoever gave us this PCZT, and the signing
    /// paths both search it for a pubkey and commit to it in the sighash. Check that it
    /// really is the script that the coin being spent commits to.
    fn verify_for_signing(&self) -> Result<(), SignerError> {
        match self.verify() {
            // `Input::verify` only recognises P2PKH and P2SH `script_pubkey`s, whereas
            // signing additionally supports bare P2PK and P2MS scripts. Those have no
            // `redeem_script` to check.
            Err(VerifyError::UnsupportedScriptPubkey) if self.redeem_script.is_none() => Ok(()),
            r => r,
        }
        .map_err(SignerError::InvalidInput)
    }

    /// Signs the transparent spend with the given spend authorizing key.
    ///
    /// This checks the consistency of the input being signed (in particular, that any
    /// `redeem_script` really is the script committed to by `script_pubkey`), but it is
    /// the caller's responsibility to perform any semantic validity checks on the rest of
    /// the PCZT (for example, confirming that the change amounts are correct) before
    /// calling this method.
    ///
    /// Only [`SighashType::ALL`] is signed for; use
    /// [`Input::sign_with_sighash_policy`] to sign with a wider policy.
    ///
    /// Returns an error if the spend authorizing key does not match any pubkey involved
    /// with spend control of the input's spent coin. The supported script formats are:
    /// - P2PKH
    /// - P2MS
    /// - P2PK
    pub fn sign<C: secp256k1::Signing, F>(
        &mut self,
        index: usize,
        calculate_sighash: F,
        sk: &secp256k1::SecretKey,
        secp: &secp256k1::Secp256k1<C>,
    ) -> Result<(), SignerError>
    where
        F: FnOnce(SignableInput<V>) -> [u8; 32],
    {
        self.sign_with_sighash_policy(index, calculate_sighash, sk, secp, SighashPolicy::ALL_ONLY)
    }

    /// Signs the transparent spend with the given spend authorizing key, if the input’s
    /// sighash type is permitted by `sighash_policy`. See [`SighashPolicy`] for why that
    /// is a decision for the Signer rather than for whoever supplied the PCZT.
    ///
    /// Otherwise behaves exactly as [`Input::sign`], which should be preferred.
    pub fn sign_with_sighash_policy<C: secp256k1::Signing, F>(
        &mut self,
        index: usize,
        calculate_sighash: F,
        sk: &secp256k1::SecretKey,
        secp: &secp256k1::Secp256k1<C>,
        sighash_policy: SighashPolicy,
    ) -> Result<(), SignerError>
    where
        F: FnOnce(SignableInput<V>) -> [u8; 32],
    {
        self.try_sign_with_sighash_policy(
            index,
            |input| Ok(calculate_sighash(input)),
            sk,
            secp,
            sighash_policy,
        )
    }

    /// Signs the input with the selected policy and a fallible sighash callback.
    ///
    /// Returns any signing or callback error without adding a signature.
    pub fn try_sign_with_sighash_policy<C: secp256k1::Signing, F, E>(
        &mut self,
        index: usize,
        calculate_sighash: F,
        sk: &secp256k1::SecretKey,
        secp: &secp256k1::Secp256k1<C>,
        sighash_policy: SighashPolicy,
    ) -> Result<(), E>
    where
        F: FnOnce(SignableInput<V>) -> Result<[u8; 32], E>,
        E: From<SignerError>,
    {
        self.check_sighash_policy(sighash_policy)?;
        self.verify_for_signing()?;

        let pubkey = sk.public_key(secp).serialize();
        let p2pkh_addr = TransparentAddress::from_pubkey_bytes(&pubkey);

        // For P2PKH, `script_code` is always the same as `script_pubkey`.
        let script_code = self.redeem_script.as_ref().unwrap_or(&self.script_pubkey);

        // Check that the corresponding pubkey appears in either `script_pubkey` or
        // `redeem_script`.
        match script_code
            .refine()
            .ok()
            .as_ref()
            .and_then(solver::standard)
        {
            Some(solver::ScriptKind::PubKeyHash { hash })
                if TransparentAddress::PublicKeyHash(hash) == p2pkh_addr =>
            {
                Ok(())
            }
            Some(solver::ScriptKind::MultiSig { pubkeys, .. })
                if pubkeys
                    .iter()
                    .any(|data| data.as_slice() == pubkey.as_slice()) =>
            {
                Ok(())
            }
            Some(solver::ScriptKind::PubKey { data }) if data.as_slice() == pubkey.as_slice() => {
                Ok(())
            }
            // This spending key isn't involved with the input in any way we can detect.
            _ => Err(SignerError::WrongSpendingKey),
        }?;

        let sighash = calculate_sighash(SignableInput {
            hash_type: self.sighash_type,
            index,
            prevout: OutPoint::new(self.prevout_txid, self.prevout_index),
            sequence: self.sequence.unwrap_or(u32::MAX),
            script_code: &Script::from(script_code),
            script_pubkey: &Script::from(&self.script_pubkey),
            value: self.value,
        })?;

        let msg = secp256k1::Message::from_digest(sighash);
        let sig = secp.sign_ecdsa(&msg, sk);

        // Signature has to have the SighashType appended to it.
        let mut sig_bytes: Vec<u8> = sig.serialize_der()[..].to_vec();
        sig_bytes.extend([self.sighash_type.encode()]);

        self.partial_signatures.insert(pubkey, sig_bytes);

        Ok(())
    }

    /// Appends the given signature to the transparent spend.
    ///
    /// This checks the consistency of the input being signed (in particular, that any
    /// `redeem_script` really is the script committed to by `script_pubkey`), but it is
    /// the caller's responsibility to perform any semantic validity checks on the rest of
    /// the PCZT (for example, confirming that the change amounts are correct) before
    /// calling this method.
    ///
    /// Only signatures over [`SighashType::ALL`] are accepted; use
    /// [`Input::append_signature_with_sighash_policy`] to accept a wider policy.
    ///
    /// Returns an error if the signature does not match any pubkey involved with spend
    /// control of the input's spent coin. The supported script formats are:
    /// - P2PKH
    ///   - The [`Input::hash160_preimages`] field must contan a mapping from the `pubkeyhash` to
    ///     the pubkey.
    /// - P2MS
    /// - P2PK
    ///
    /// [`Input::hash160_preimages`]: super::Input::hash160_preimages
    pub fn append_signature<C: secp256k1::Verification, F>(
        &mut self,
        index: usize,
        calculate_sighash: F,
        sig: secp256k1::ecdsa::Signature,
        secp: &secp256k1::Secp256k1<C>,
    ) -> Result<(), SignerError>
    where
        F: FnOnce(SignableInput<V>) -> [u8; 32],
    {
        self.append_signature_with_sighash_policy(
            index,
            calculate_sighash,
            sig,
            secp,
            SighashPolicy::ALL_ONLY,
        )
    }

    /// Appends the given signature to the transparent spend, if the input’s sighash type
    /// is permitted by `sighash_policy`. See [`SighashPolicy`] for why that is a decision
    /// for the Signer rather than for whoever supplied the PCZT.
    ///
    /// Otherwise behaves exactly as [`Input::append_signature`], which should be
    /// preferred.
    pub fn append_signature_with_sighash_policy<C: secp256k1::Verification, F>(
        &mut self,
        index: usize,
        calculate_sighash: F,
        sig: secp256k1::ecdsa::Signature,
        secp: &secp256k1::Secp256k1<C>,
        sighash_policy: SighashPolicy,
    ) -> Result<(), SignerError>
    where
        F: FnOnce(SignableInput<V>) -> [u8; 32],
    {
        self.try_append_signature_with_sighash_policy(
            index,
            |input| Ok(calculate_sighash(input)),
            sig,
            secp,
            sighash_policy,
        )
    }

    /// Checks and appends an external signature using a fallible sighash callback.
    ///
    /// Returns any signing or callback error without adding a signature.
    pub fn try_append_signature_with_sighash_policy<C: secp256k1::Verification, F, E>(
        &mut self,
        index: usize,
        calculate_sighash: F,
        sig: secp256k1::ecdsa::Signature,
        secp: &secp256k1::Secp256k1<C>,
        sighash_policy: SighashPolicy,
    ) -> Result<(), E>
    where
        F: FnOnce(SignableInput<V>) -> Result<[u8; 32], E>,
        E: From<SignerError>,
    {
        self.check_sighash_policy(sighash_policy)?;
        self.verify_for_signing()?;

        // For P2PKH, `script_code` is always the same as `script_pubkey`.
        let script_code = self.redeem_script.as_ref().unwrap_or(&self.script_pubkey);
        let script_kind = script_code
            .refine()
            .ok()
            .as_ref()
            .and_then(solver::standard);

        fn to_pubkey(data: &[u8]) -> Result<[u8; 33], SignerError> {
            data.try_into().map_err(|_| SignerError::UnsupportedPubkey)
        }

        // Extract all candidate pubkeys.
        let pubkeys = match script_kind {
            Some(solver::ScriptKind::PubKeyHash { hash }) => {
                let data = self
                    .hash160_preimages()
                    .get(&hash)
                    .ok_or(SignerError::MissingPreimage)?;
                to_pubkey(data).map(|pubkey| vec![pubkey])
            }
            Some(solver::ScriptKind::MultiSig { pubkeys, .. }) => pubkeys
                .iter()
                .map(|data| to_pubkey(data.as_slice()))
                .collect::<Result<Vec<_>, _>>(),
            Some(solver::ScriptKind::PubKey { data }) => {
                to_pubkey(data.as_slice()).map(|pubkey| vec![pubkey])
            }
            // This spending key isn't involved with the input in any way we can detect.
            _ => Err(SignerError::WrongSpendingKey),
        }?;

        let sighash = calculate_sighash(SignableInput {
            hash_type: self.sighash_type,
            index,
            prevout: OutPoint::new(self.prevout_txid, self.prevout_index),
            sequence: self.sequence.unwrap_or(u32::MAX),
            script_code: &Script::from(script_code),
            script_pubkey: &Script::from(&self.script_pubkey),
            value: self.value,
        })?;
        let msg = secp256k1::Message::from_digest(sighash);

        // Find the pubkey that the signature validates with.
        for pubkey in pubkeys {
            let pk = secp256k1::PublicKey::from_slice(&pubkey)
                .map_err(|_| SignerError::UnsupportedPubkey)?;

            if secp.verify_ecdsa(&msg, &sig, &pk).is_ok() {
                // Signature has to have the SighashType appended to it.
                let mut sig_bytes: Vec<u8> = sig.serialize_der()[..].to_vec();
                sig_bytes.extend([self.sighash_type.encode()]);

                self.partial_signatures.insert(pubkey, sig_bytes);

                return Ok(());
            }
        }

        Err(SignerError::InvalidExternalSignature.into())
    }

    /// Counts the partial signatures that the Spend Finalizer would use for this input,
    /// verifying each of them, against the number its script requires.
    ///
    /// The signatures counted are those that [`Bundle::finalize_spends`] places into the
    /// `script_sig`: at most as many as the script requires, and none by pubkeys that the
    /// script does not use. Each must end in this input's `sighash_type` and be a valid
    /// strict-DER ECDSA signature by its pubkey over the sighash that `calculate_sighash`
    /// computes; as in consensus, a high-S signature is valid. The sighash is prepared as
    /// by [`Input::with_signable_input_with_sighash_policy`]. The status is complete
    /// exactly when [`Bundle::finalize_spends_with_sighash_policy`] under `sighash_policy`
    /// would finalize this input with valid signatures.
    /// A complete status does not imply that nodes relay the transaction: the Spend
    /// Finalizer places each signature unchanged, and node relay policy may accept only the
    /// low-S form.
    ///
    /// Returns an error if the input cannot be signed under `sighash_policy`, if the Spend
    /// Finalizer cannot finalize it, or if a signature it would use is not valid. A PCZT
    /// for which the latter occurs must be discarded, since whoever produced it can place
    /// such a signature under the pubkey of an honest participant.
    ///
    /// [`Bundle::finalize_spends`]: super::Bundle::finalize_spends
    /// [`Bundle::finalize_spends_with_sighash_policy`]: super::Bundle::finalize_spends_with_sighash_policy
    pub fn signature_status<F>(
        &self,
        index: usize,
        calculate_sighash: F,
        sighash_policy: SighashPolicy,
    ) -> Result<SignatureStatus, SignatureStatusError>
    where
        F: FnOnce(SignableInput<V>) -> [u8; 32],
    {
        self.try_signature_status(index, |input| Ok(calculate_sighash(input)), sighash_policy)
    }

    /// Determines the signature status with a fallible sighash callback.
    ///
    /// Returns any status or callback error without verifying against a substitute digest.
    pub fn try_signature_status<F, E>(
        &self,
        index: usize,
        calculate_sighash: F,
        sighash_policy: SighashPolicy,
    ) -> Result<SignatureStatus, E>
    where
        F: FnOnce(SignableInput<V>) -> Result<[u8; 32], E>,
        E: From<SignatureStatusError>,
    {
        let sighash = self
            .with_signable_input_with_sighash_policy(index, calculate_sighash, sighash_policy)
            .map_err(SignatureStatusError::Unsignable)??;
        let msg = secp256k1::Message::from_digest(sighash);
        let selected = self
            .finalizer_signatures()
            .map_err(SignatureStatusError::Unfinalizable)?;

        let secp = secp256k1::Secp256k1::verification_only();
        for (pubkey, sig_bytes) in &selected.signatures {
            let invalid = || SignatureStatusError::InvalidSignature(**pubkey);
            let (hash_type, der) = sig_bytes.split_last().ok_or_else(invalid)?;
            if *hash_type != self.sighash_type.encode() {
                return Err(invalid().into());
            }
            let mut sig = secp256k1::ecdsa::Signature::from_der(der).map_err(|_| invalid())?;
            sig.normalize_s();
            let pk = secp256k1::PublicKey::from_slice(&pubkey[..]).map_err(|_| invalid())?;
            secp.verify_ecdsa(&msg, &sig, &pk).map_err(|_| invalid())?;
        }

        Ok(SignatureStatus {
            // `finalizer_signatures` selects at most `required` signatures, and `required`
            // is a `u8`, so the count fits in a `u8`.
            signatures: u8::try_from(selected.signatures.len())
                .expect("at most the required number of signatures, a `u8`, is selected"),
            required: selected.required,
        })
    }
}

/// The number of valid partial signatures of a transparent input, and the number that its
/// script requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureStatus {
    signatures: u8,
    required: u8,
}

impl SignatureStatus {
    /// Returns the number of valid partial signatures by pubkeys of the input's script.
    pub fn signatures(&self) -> u8 {
        self.signatures
    }

    /// Returns the number of signatures that the input's script requires.
    pub fn required(&self) -> u8 {
        self.required
    }

    /// Returns whether the input has at least as many valid signatures as it requires.
    pub fn is_complete(&self) -> bool {
        self.signatures >= self.required
    }
}

/// Errors that can occur while determining the [`SignatureStatus`] of a transparent input.
#[derive(Debug)]
#[non_exhaustive]
pub enum SignatureStatusError {
    /// The partial signature by this pubkey, which the Spend Finalizer would use, is not
    /// valid.
    InvalidSignature([u8; 33]),
    /// The input cannot be signed.
    Unsignable(SignerError),
    /// The Spend Finalizer cannot finalize the input.
    Unfinalizable(SpendFinalizerError),
}

impl core::fmt::Display for SignatureStatusError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SignatureStatusError::InvalidSignature(pubkey) => write!(
                f,
                "the partial signature by pubkey {pubkey:?} that the Spend Finalizer would use is not valid"
            ),
            SignatureStatusError::Unsignable(e) => write!(f, "the input cannot be signed: {e}"),
            SignatureStatusError::Unfinalizable(e) => {
                write!(f, "the Spend Finalizer cannot finalize the input: {e}")
            }
        }
    }
}

impl core::error::Error for SignatureStatusError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            SignatureStatusError::Unsignable(e) => Some(e),
            SignatureStatusError::Unfinalizable(e) => Some(e),
            SignatureStatusError::InvalidSignature(_) => None,
        }
    }
}

/// Errors that can occur while signing a transparent input in a PCZT.
#[derive(Debug)]
pub enum SignerError {
    /// The input's `sighash_type` is not permitted by the Signer's [`SighashPolicy`].
    DisallowedSighashType(SighashType),
    /// A provided external signature was not valid for any detected pubkey involved with
    /// spend control of the input's spent coin.
    InvalidExternalSignature,
    /// The input being signed is not internally consistent.
    InvalidInput(VerifyError),
    /// A required entry in one of the preimage maps is missing.
    MissingPreimage,
    /// A pubkey within the transparent input uses an unsupported format.
    UnsupportedPubkey,
    /// The provided `sk` does not match any pubkey involved with spend control of the
    /// input's spent coin.
    WrongSpendingKey,
}

impl core::fmt::Display for SignerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SignerError::DisallowedSighashType(sighash_type) => write!(
                f,
                "the sighash policy does not permit sighash type {:#04x}",
                sighash_type.encode()
            ),
            SignerError::InvalidExternalSignature => f.write_str(
                "the external signature is not valid for any pubkey that controls the spent coin",
            ),
            SignerError::InvalidInput(e) => write!(f, "the input is invalid: {e}"),
            SignerError::MissingPreimage => {
                f.write_str("a required entry of a preimage map is missing")
            }
            SignerError::UnsupportedPubkey => {
                f.write_str("a pubkey of the input uses an unsupported format")
            }
            SignerError::WrongSpendingKey => {
                f.write_str("the spending key matches no pubkey that controls the spent coin")
            }
        }
    }
}

impl core::error::Error for SignerError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            SignerError::InvalidInput(e) => Some(e),
            SignerError::DisallowedSighashType(_)
            | SignerError::InvalidExternalSignature
            | SignerError::MissingPreimage
            | SignerError::UnsupportedPubkey
            | SignerError::WrongSpendingKey => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{
        string::{String, ToString},
        vec::Vec,
    };
    use core::{error::Error, iter};

    use secp256k1::{constants::CURVE_ORDER, ecdsa::Signature};

    use super::{
        SighashPolicy, SighashType, SignatureStatus, SignatureStatusError, SignerError,
        SpendFinalizerError, VerifyError,
    };
    use crate::{
        pczt::{
            Bundle, Input,
            spend_finalizer::SINGLE_SIGNATURE,
            testing::{input, p2ms, p2pk, p2pkh, p2sh},
        },
        util::hash160,
    };

    #[cfg(feature = "pq-verification")]
    use {
        crate::bundle::pq::{
            testing::arb_input_script_error, threshold::testing::arb_threshold_body_error,
        },
        proptest::prelude::*,
    };

    /// Every sighash type other than `SighashType::ALL`.
    const NON_ALL_TYPES: [SighashType; 5] = [
        SighashType::NONE,
        SighashType::SINGLE,
        SighashType::ALL_ANYONECANPAY,
        SighashType::NONE_ANYONECANPAY,
        SighashType::SINGLE_ANYONECANPAY,
    ];

    /// The stub sighash that both signing paths are given.
    const SIGHASH: [u8; 32] = [0; 32];

    fn secret_key(i: u8) -> secp256k1::SecretKey {
        secp256k1::SecretKey::from_slice(&[i; 32]).expect("valid")
    }

    fn pubkey(sk: &secp256k1::SecretKey) -> [u8; 33] {
        sk.public_key(&secp256k1::Secp256k1::signing_only())
            .serialize()
    }

    fn sign(
        input: &mut Input<u64>,
        sk: &secp256k1::SecretKey,
        sighash_policy: SighashPolicy,
    ) -> Result<(), SignerError> {
        input.sign_with_sighash_policy(
            0,
            |_| SIGHASH,
            sk,
            &secp256k1::Secp256k1::signing_only(),
            sighash_policy,
        )
    }

    /// Appends an externally-produced signature over [`SIGHASH`] by `sk`.
    fn append(
        input: &mut Input<u64>,
        sk: &secp256k1::SecretKey,
        sighash_policy: SighashPolicy,
    ) -> Result<(), SignerError> {
        let secp = secp256k1::Secp256k1::new();
        let sig = secp.sign_ecdsa(&secp256k1::Message::from_digest(SIGHASH), sk);
        input.append_signature_with_sighash_policy(0, |_| SIGHASH, sig, &secp, sighash_policy)
    }

    /// A P2PKH input, with the `hash160` preimage that `Input::append_signature` needs in
    /// order to recover the pubkey from the script.
    fn p2pkh_input(sk: &secp256k1::SecretKey, sighash_type: SighashType) -> Input<u64> {
        let mut input = input(p2pkh(&pubkey(sk)), None, sighash_type);
        input
            .hash160_preimages
            .insert(hash160::hash(&pubkey(sk)), pubkey(sk).to_vec());
        input
    }

    #[test]
    fn fallible_sighash_callback_does_not_add_a_signature() {
        #[derive(Debug, PartialEq, Eq)]
        enum TestError {
            Signing,
            UnavailableSighash,
        }

        impl From<SignerError> for TestError {
            fn from(_: SignerError) -> Self {
                Self::Signing
            }
        }

        impl From<SignatureStatusError> for TestError {
            fn from(_: SignatureStatusError) -> Self {
                Self::Signing
            }
        }

        let sk = secret_key(1);
        let mut input = p2pkh_input(&sk, SighashType::ALL);
        fn fail(_: super::SignableInput<'_, u64>) -> Result<[u8; 32], TestError> {
            Err(TestError::UnavailableSighash)
        }

        assert_eq!(
            input.try_sign_with_sighash_policy(
                0,
                fail,
                &sk,
                &secp256k1::Secp256k1::signing_only(),
                SighashPolicy::ALL_ONLY
            ),
            Err(TestError::UnavailableSighash),
        );
        let sig = secp256k1::Secp256k1::signing_only()
            .sign_ecdsa(&secp256k1::Message::from_digest(SIGHASH), &sk);
        assert_eq!(
            input.try_append_signature_with_sighash_policy(
                0,
                fail,
                sig,
                &secp256k1::Secp256k1::verification_only(),
                SighashPolicy::ALL_ONLY
            ),
            Err(TestError::UnavailableSighash),
        );
        assert!(input.partial_signatures.is_empty());
        assert!(matches!(
            input.try_signature_status(0, fail, SighashPolicy::ALL_ONLY),
            Err(TestError::UnavailableSighash),
        ));
    }

    #[test]
    fn sign_rejects_unmatched_redeem_script() {
        let sk = secret_key(1);
        // A `redeem_script` that the signer does control, but that the coin being spent
        // does not commit to. Without a check, this is both searched for the signer's
        // pubkey and committed to by the sighash.
        let redeem_script = p2ms(1, &[&pubkey(&sk)]);
        let other_script = p2ms(1, &[&pubkey(&secret_key(2))]);

        let mut input = input(p2sh(&other_script), Some(redeem_script), SighashType::ALL);

        assert!(matches!(
            sign(&mut input, &sk, SighashPolicy::ALL_ONLY),
            Err(SignerError::InvalidInput(VerifyError::WrongRedeemScript)),
        ));
        assert!(input.partial_signatures.is_empty());
    }

    #[test]
    fn sign_rejects_redeem_script_on_p2pkh() {
        let sk = secret_key(1);
        let mut input = input(
            p2pkh(&pubkey(&sk)),
            Some(p2ms(1, &[&pubkey(&sk)])),
            SighashType::ALL,
        );

        assert!(matches!(
            sign(&mut input, &sk, SighashPolicy::ALL_ONLY),
            Err(SignerError::InvalidInput(VerifyError::NotP2sh)),
        ));
        assert!(input.partial_signatures.is_empty());
    }

    #[test]
    fn sign_accepts_matching_redeem_script() {
        let sk = secret_key(1);
        let redeem_script = p2ms(1, &[&pubkey(&sk)]);
        let mut input = input(p2sh(&redeem_script), Some(redeem_script), SighashType::ALL);

        assert!(sign(&mut input, &sk, SighashPolicy::ALL_ONLY).is_ok());
        assert!(input.partial_signatures.contains_key(&pubkey(&sk)));
    }

    #[test]
    fn sign_accepts_p2pkh() {
        let sk = secret_key(1);
        let mut input = input(p2pkh(&pubkey(&sk)), None, SighashType::ALL);

        assert!(sign(&mut input, &sk, SighashPolicy::ALL_ONLY).is_ok());
        assert!(input.partial_signatures.contains_key(&pubkey(&sk)));
    }

    /// `Input::verify` does not recognise bare P2PK `script_pubkey`s, but `Input::sign`
    /// supports them.
    #[test]
    fn sign_accepts_bare_p2pk() {
        let sk = secret_key(1);
        let mut input = input(p2pk(&pubkey(&sk)), None, SighashType::ALL);

        assert!(sign(&mut input, &sk, SighashPolicy::ALL_ONLY).is_ok());
        assert!(input.partial_signatures.contains_key(&pubkey(&sk)));
    }

    /// `Input::verify` does not recognise bare P2MS `script_pubkey`s, but `Input::sign`
    /// supports them.
    #[test]
    fn sign_accepts_bare_p2ms() {
        let sk = secret_key(1);
        let mut input = input(
            p2ms(1, &[&pubkey(&sk), &pubkey(&secret_key(2))]),
            None,
            SighashType::ALL,
        );

        assert!(sign(&mut input, &sk, SighashPolicy::ALL_ONLY).is_ok());
        assert!(input.partial_signatures.contains_key(&pubkey(&sk)));
    }

    #[test]
    fn sign_rejects_non_all_sighash_types_by_default() {
        let sk = secret_key(1);
        for sighash_type in NON_ALL_TYPES {
            let mut input = input(p2pkh(&pubkey(&sk)), None, sighash_type);

            match sign(&mut input, &sk, SighashPolicy::ALL_ONLY) {
                Err(SignerError::DisallowedSighashType(t)) => assert_eq!(t, sighash_type),
                r => panic!("expected {sighash_type:?} to be refused, got {r:?}"),
            }
            assert!(input.partial_signatures.is_empty());
        }
    }

    #[test]
    fn sign_accepts_non_all_sighash_types_under_explicit_policy() {
        let sk = secret_key(1);
        for sighash_type in NON_ALL_TYPES {
            let mut input = input(p2pkh(&pubkey(&sk)), None, sighash_type);

            assert!(sign(&mut input, &sk, SighashPolicy::ANY).is_ok());
            assert!(input.partial_signatures.contains_key(&pubkey(&sk)));
        }
    }

    /// Preparing the sighash for an external signer hands out a commitment to the same
    /// unverified `script_code`; whoever signs it authorizes whatever it commits to.
    fn signable_input(
        input: &Input<u64>,
        sighash_policy: SighashPolicy,
    ) -> Result<SighashType, SignerError> {
        input.with_signable_input_with_sighash_policy(
            0,
            |signable_input| *signable_input.hash_type(),
            sighash_policy,
        )
    }

    #[test]
    fn signable_input_rejects_unmatched_redeem_script() {
        let sk = secret_key(1);
        let redeem_script = p2ms(1, &[&pubkey(&sk)]);
        let other_script = p2ms(1, &[&pubkey(&secret_key(2))]);

        let input = input(p2sh(&other_script), Some(redeem_script), SighashType::ALL);

        assert!(matches!(
            signable_input(&input, SighashPolicy::ALL_ONLY),
            Err(SignerError::InvalidInput(VerifyError::WrongRedeemScript)),
        ));
    }

    #[test]
    fn signable_input_rejects_non_all_sighash_types_by_default() {
        let sk = secret_key(1);
        for sighash_type in NON_ALL_TYPES {
            let input = input(p2pkh(&pubkey(&sk)), None, sighash_type);

            match signable_input(&input, SighashPolicy::ALL_ONLY) {
                Err(SignerError::DisallowedSighashType(t)) => assert_eq!(t, sighash_type),
                r => panic!("expected {sighash_type:?} to be refused, got {r:?}"),
            }
        }
    }

    #[test]
    fn signable_input_accepts_non_all_sighash_types_under_explicit_policy() {
        let sk = secret_key(1);
        for sighash_type in NON_ALL_TYPES {
            let input = input(p2pkh(&pubkey(&sk)), None, sighash_type);

            assert_eq!(
                signable_input(&input, SighashPolicy::ANY).ok(),
                Some(sighash_type),
            );
        }
    }

    /// The external-signature path derives its `script_code` from the same unverified
    /// `redeem_script`, and uses it both to enumerate candidate pubkeys and as the script
    /// the signature commits to.
    #[test]
    fn append_rejects_unmatched_redeem_script() {
        let sk = secret_key(1);
        let redeem_script = p2ms(1, &[&pubkey(&sk)]);
        let other_script = p2ms(1, &[&pubkey(&secret_key(2))]);

        let mut input = input(p2sh(&other_script), Some(redeem_script), SighashType::ALL);

        assert!(matches!(
            append(&mut input, &sk, SighashPolicy::ALL_ONLY),
            Err(SignerError::InvalidInput(VerifyError::WrongRedeemScript)),
        ));
        assert!(input.partial_signatures.is_empty());
    }

    #[test]
    fn append_accepts_matching_redeem_script() {
        let sk = secret_key(1);
        let redeem_script = p2ms(1, &[&pubkey(&sk)]);
        let mut input = input(p2sh(&redeem_script), Some(redeem_script), SighashType::ALL);

        assert!(append(&mut input, &sk, SighashPolicy::ALL_ONLY).is_ok());
        assert!(input.partial_signatures.contains_key(&pubkey(&sk)));
    }

    #[test]
    fn append_rejects_non_all_sighash_types_by_default() {
        let sk = secret_key(1);
        for sighash_type in NON_ALL_TYPES {
            let mut input = p2pkh_input(&sk, sighash_type);

            match append(&mut input, &sk, SighashPolicy::ALL_ONLY) {
                Err(SignerError::DisallowedSighashType(t)) => assert_eq!(t, sighash_type),
                r => panic!("expected {sighash_type:?} to be refused, got {r:?}"),
            }
            assert!(input.partial_signatures.is_empty());
        }
    }

    #[test]
    fn append_accepts_non_all_sighash_types_under_explicit_policy() {
        let sk = secret_key(1);
        for sighash_type in NON_ALL_TYPES {
            let mut input = p2pkh_input(&sk, sighash_type);

            assert!(append(&mut input, &sk, SighashPolicy::ANY).is_ok());
            assert!(input.partial_signatures.contains_key(&pubkey(&sk)));
        }
    }

    /// The number of signatures that the multisig of the signature status tests requires.
    const THRESHOLD: u8 = 2;

    /// A sighash other than [`SIGHASH`].
    const OTHER_SIGHASH: [u8; 32] = [1; 32];

    fn signature_status(input: &Input<u64>) -> Result<SignatureStatus, SignatureStatusError> {
        input.signature_status(0, |_| SIGHASH, SighashPolicy::ALL_ONLY)
    }

    /// Returns the signatures and required signatures of the status of `input`, having
    /// checked that it is complete exactly when the Spend Finalizer finalizes `input`.
    fn status_counts(input: Input<u64>) -> (u8, u8) {
        let status = signature_status(&input).unwrap();
        let mut bundle = Bundle {
            inputs: vec![input],
            outputs: vec![],
            pq_inputs: vec![],
            pq_outputs: vec![],
        };
        assert!(matches!(
            (status.is_complete(), bundle.finalize_spends()),
            (true, Ok(_)) | (false, Err(_))
        ));
        (status.signatures(), status.required())
    }

    /// Checks that neither the status nor the Spend Finalizer accepts `input`, for `reason`.
    fn assert_unfinalizable(input: Input<u64>, reason: fn(&SpendFinalizerError) -> bool) {
        assert!(matches!(
            signature_status(&input),
            Err(SignatureStatusError::Unfinalizable(e)) if reason(&e)
        ));
        let mut bundle = Bundle {
            inputs: vec![input],
            outputs: vec![],
            pq_inputs: vec![],
            pq_outputs: vec![],
        };
        assert!(matches!(bundle.finalize_spends(), Err(e) if reason(&e)));
    }

    /// A `THRESHOLD`-of-n P2SH-P2MS input of the keys `secret_key(i)` for `i` in `keys`.
    fn p2ms_input(keys: &[u8]) -> Input<u64> {
        let pubkeys = keys
            .iter()
            .map(|i| pubkey(&secret_key(*i)))
            .collect::<Vec<_>>();
        let redeem_script = p2ms(THRESHOLD, &pubkeys.iter().collect::<Vec<_>>());
        input(p2sh(&redeem_script), Some(redeem_script), SighashType::ALL)
    }

    /// Inserts `sig` by `sk`, bypassing the checks of the signing paths.
    fn insert_signature(input: &mut Input<u64>, sk: &secp256k1::SecretKey, sig: Signature) {
        let mut sig_bytes = sig.serialize_der().to_vec();
        sig_bytes.push(SighashType::ALL.encode());
        input.partial_signatures.insert(pubkey(sk), sig_bytes);
    }

    /// The signature by `sk` over `sighash`.
    fn signature(sk: &secp256k1::SecretKey, sighash: [u8; 32]) -> Signature {
        secp256k1::Secp256k1::signing_only()
            .sign_ecdsa(&secp256k1::Message::from_digest(sighash), sk)
    }

    #[test]
    fn signature_status_counts_multisig_signatures() {
        // Signed by the first `signers` keys, the status counts at most `THRESHOLD`.
        for (signers, signatures) in [(0, 0), (1, 1), (2, THRESHOLD), (3, THRESHOLD)] {
            let mut input = p2ms_input(&[1, 2, 3]);
            for i in 1..=signers {
                sign(&mut input, &secret_key(i), SighashPolicy::ALL_ONLY).unwrap();
            }
            assert_eq!(status_counts(input), (signatures, THRESHOLD));
        }
    }

    #[test]
    fn signature_status_counts_repeated_pubkeys_as_the_finalizer_does() {
        let mut input = p2ms_input(&[1, 1, 2]);
        sign(&mut input, &secret_key(1), SighashPolicy::ALL_ONLY).unwrap();
        assert_eq!(status_counts(input), (THRESHOLD, THRESHOLD));
    }

    #[test]
    fn signature_status_ignores_keys_outside_the_script() {
        let mut input = p2ms_input(&[1, 2, 3]);
        sign(&mut input, &secret_key(1), SighashPolicy::ALL_ONLY).unwrap();
        insert_signature(
            &mut input,
            &secret_key(4),
            signature(&secret_key(4), SIGHASH),
        );
        assert_eq!(status_counts(input), (1, THRESHOLD));
    }

    #[test]
    fn signature_status_rejects_invalid_signatures() {
        let mut input = p2ms_input(&[1, 2, 3]);
        insert_signature(
            &mut input,
            &secret_key(1),
            signature(&secret_key(1), OTHER_SIGHASH),
        );
        assert!(matches!(
            signature_status(&input),
            Err(SignatureStatusError::InvalidSignature(signer)) if signer == pubkey(&secret_key(1))
        ));
    }

    /// Consensus accepts the high-S form of a signature.
    #[test]
    fn signature_status_accepts_high_s_signatures() {
        let sk = secret_key(1);
        let compact = signature(&sk, SIGHASH).serialize_compact();
        let (r, s) = compact.split_at(compact.len() / 2);
        // The high-S form replaces `s` with `n - s`, where `n` is the order of the curve.
        let mut high_s = [0; 32];
        let mut borrow = 0;
        for i in (0..high_s.len()).rev() {
            let difference = i16::from(CURVE_ORDER[i]) - i16::from(s[i]) - borrow;
            borrow = i16::from(difference < 0);
            high_s[i] = difference.rem_euclid(256) as u8;
        }
        let sig = Signature::from_compact(&[r, &high_s[..]].concat()).unwrap();
        assert_ne!(sig, signature(&sk, SIGHASH));

        let mut input = p2ms_input(&[1, 2, 3]);
        insert_signature(&mut input, &sk, sig);
        assert!(matches!(signature_status(&input), Ok(status) if status.signatures() == 1));
    }

    #[test]
    fn signature_status_of_p2pkh() {
        let sk = secret_key(1);
        let p2pkh_input = || input(p2pkh(&pubkey(&sk)), None, SighashType::ALL);
        assert_eq!(status_counts(p2pkh_input()), (0, SINGLE_SIGNATURE));

        let mut signed = p2pkh_input();
        sign(&mut signed, &sk, SighashPolicy::ALL_ONLY).unwrap();
        let signatures = signed.partial_signatures.clone();
        assert_eq!(status_counts(signed), (SINGLE_SIGNATURE, SINGLE_SIGNATURE));

        // The Spend Finalizer accepts no other signature on a P2PKH input.
        for extra in [false, true] {
            let mut input = p2pkh_input();
            if extra {
                input.partial_signatures = signatures.clone();
            }
            insert_signature(
                &mut input,
                &secret_key(2),
                signature(&secret_key(2), SIGHASH),
            );
            assert_unfinalizable(input, |e| {
                matches!(e, SpendFinalizerError::UnexpectedSignatures)
            });
        }
    }

    #[test]
    fn signature_status_rejects_scripts_that_the_finalizer_rejects() {
        let sk = secret_key(1);
        let wrapped_p2pkh = p2pkh(&pubkey(&sk));
        for mut input in [
            input(p2pk(&pubkey(&sk)), None, SighashType::ALL),
            input(p2ms(1, &[&pubkey(&sk)]), None, SighashType::ALL),
            input(p2sh(&wrapped_p2pkh), Some(wrapped_p2pkh), SighashType::ALL),
        ] {
            sign(&mut input, &sk, SighashPolicy::ALL_ONLY).unwrap();
            assert_unfinalizable(input, |e| {
                matches!(e, SpendFinalizerError::UnsupportedScriptPubkey)
            });
        }
    }

    /// The constructors of the variants of `VerifyError` that hold no other error.
    const LEAF_VERIFY_ERRORS: [fn() -> VerifyError; 3] = [
        || VerifyError::NotP2sh,
        || VerifyError::UnsupportedScriptPubkey,
        || VerifyError::WrongRedeemScript,
    ];

    /// The constructors of the variants of `SpendFinalizerError` that hold no other error,
    /// and no other value.
    const LEAF_SPEND_FINALIZER_ERRORS: [fn() -> SpendFinalizerError; 9] = [
        || SpendFinalizerError::MismatchedSighashType,
        || SpendFinalizerError::MissingRedeemScript,
        || SpendFinalizerError::RedeemScriptTooLong,
        || SpendFinalizerError::MissingSignature,
        || SpendFinalizerError::InvalidSignature,
        || SpendFinalizerError::UncompressedPubkeyInScript,
        || SpendFinalizerError::UnexpectedSignatures,
        || SpendFinalizerError::UnsupportedScriptPubkey,
        || SpendFinalizerError::UnsupportedRedeemScript,
    ];

    /// Returns the `Display` text of `error` and of each error in its `source` chain.
    fn error_chain(error: &(dyn Error + 'static)) -> Vec<String> {
        iter::successors(Some(error), |&error| error.source())
            .map(ToString::to_string)
            .collect()
    }

    /// Checks that `wrapper` prints `exp_cause`, and that the `source` chain of `wrapper`
    /// is `wrapper` followed by the chain of `exp_cause`.
    fn assert_chains(wrapper: &(dyn Error + 'static), exp_cause: &(dyn Error + 'static)) {
        let chain = error_chain(wrapper);

        let exp_cause_chain = error_chain(exp_cause);
        let exp_text = wrapper.to_string();
        let exp_chain = iter::once(exp_text)
            .chain(exp_cause_chain)
            .collect::<Vec<_>>();
        assert_eq!(chain, exp_chain);
        assert!(chain[0].ends_with(&exp_chain[1]));
    }

    #[test]
    fn leaf_errors_have_no_source() {
        for verify_error in LEAF_VERIFY_ERRORS {
            let error = verify_error();
            assert!(error.source().is_none());
        }
        for spend_finalizer_error in LEAF_SPEND_FINALIZER_ERRORS {
            let error = spend_finalizer_error();
            assert!(error.source().is_none());
        }
    }

    #[test]
    fn errors_chain_their_cause() {
        for verify_error in LEAF_VERIFY_ERRORS {
            let signer_error = SignerError::InvalidInput(verify_error());
            let exp_cause = verify_error();
            assert_chains(&signer_error, &exp_cause);

            let status_error =
                SignatureStatusError::Unsignable(SignerError::InvalidInput(verify_error()));
            let exp_cause = SignerError::InvalidInput(verify_error());
            assert_chains(&status_error, &exp_cause);
        }
        for spend_finalizer_error in LEAF_SPEND_FINALIZER_ERRORS {
            let status_error = SignatureStatusError::Unfinalizable(spend_finalizer_error());
            let exp_cause = spend_finalizer_error();
            assert_chains(&status_error, &exp_cause);
        }
    }

    #[cfg(feature = "pq-verification")]
    proptest! {
        #[test]
        fn pq_errors_chain_their_cause(
            threshold_error in arb_threshold_body_error(),
            input_script_error in arb_input_script_error(),
        ) {
            let invalid_threshold_body = || VerifyError::InvalidThresholdBody(threshold_error);

            let verify_error = invalid_threshold_body();
            assert_chains(&verify_error, &threshold_error);

            let spend_finalizer_error = SpendFinalizerError::InvalidPqBody(invalid_threshold_body());
            let exp_cause = invalid_threshold_body();
            assert_chains(&spend_finalizer_error, &exp_cause);

            let status_error = SignatureStatusError::Unfinalizable(
                SpendFinalizerError::InvalidPqBody(invalid_threshold_body()),
            );
            let exp_cause = SpendFinalizerError::InvalidPqBody(invalid_threshold_body());
            assert_chains(&status_error, &exp_cause);

            let spend_finalizer_error =
                SpendFinalizerError::InvalidPqInputScript(input_script_error);
            assert_chains(&spend_finalizer_error, &input_script_error);
        }
    }
}
