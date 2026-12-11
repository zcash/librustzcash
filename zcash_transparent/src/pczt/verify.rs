use zcash_script::script::Evaluable;

use crate::address::TransparentAddress;

#[cfg(feature = "pq-verification")]
use crate::bundle::pq::{Commitment, Format, Scheme, bonsai};

#[cfg(any(test, feature = "test-dependencies"))]
use {
    crate::sighash::SighashType,
    alloc::{collections::BTreeMap, vec::Vec},
};

#[cfg(any(test, feature = "test-dependencies"))]
impl<V> super::Input<V> {
    /// Returns the input's partial signatures.
    ///
    /// Each value is a signature encoding as the Spend Finalizer consumes it: a
    /// DER-encoded ECDSA signature followed by its sighash type byte.
    pub fn partial_signatures_mut(&mut self) -> &mut BTreeMap<[u8; 33], Vec<u8>> {
        &mut self.partial_signatures
    }

    /// Sets the sighash type that signatures for this input must use.
    pub fn set_sighash_type(&mut self, sighash_type: SighashType) {
        self.sighash_type = sighash_type;
    }
}

impl<V> super::Input<V> {
    /// Verifies the consistency of this transparent input.
    ///
    /// If the `redeem_script` field is set, its validity will be checked.
    pub fn verify(&self) -> Result<(), VerifyError> {
        match TransparentAddress::from_script_from_chain(self.script_pubkey()) {
            Some(TransparentAddress::PublicKeyHash(_)) => {
                if self.redeem_script().is_some() {
                    return Err(VerifyError::NotP2sh);
                }
            }
            Some(TransparentAddress::ScriptHash(hash)) => {
                if let Some(redeem_script) = self.redeem_script()
                    && hash[..] != crate::util::hash160::hash(&redeem_script.to_bytes())[..]
                {
                    return Err(VerifyError::WrongRedeemScript);
                }
            }
            None => return Err(VerifyError::UnsupportedScriptPubkey),
        }

        Ok(())
    }
}

impl<V> super::Output<V> {
    /// Verifies the consistency of this transparent output.
    ///
    /// If the `redeem_script` field is set, its validity will be checked.
    pub fn verify(&self) -> Result<(), VerifyError> {
        match TransparentAddress::from_script_pubkey(self.script_pubkey()) {
            Some(TransparentAddress::PublicKeyHash(_)) => {
                if self.redeem_script().is_some() {
                    return Err(VerifyError::NotP2sh);
                }
            }
            Some(TransparentAddress::ScriptHash(hash)) => {
                if let Some(redeem_script) = self.redeem_script()
                    && hash[..] != crate::util::hash160::hash(&redeem_script.to_bytes())[..]
                {
                    return Err(VerifyError::WrongRedeemScript);
                }
            }
            None => return Err(VerifyError::UnsupportedScriptPubkey),
        }

        Ok(())
    }
}

/// Checks that a supplied PQ body really belongs to the coin's commitment.
/// A missing body is valid metadata for an output, but cannot authorize a spend.
#[cfg(feature = "pq-verification")]
fn verify_pq_body(
    body: Option<&[u8]>,
    format: Format,
    scheme: Scheme,
    commitment: &Commitment,
) -> Result<(), VerifyError> {
    if format != Format::V0 || scheme != Scheme::BONSAI {
        return Err(VerifyError::UnsupportedPqCoin);
    }
    if let Some(body) = body
        && Commitment::from_body(body) != *commitment
    {
        return Err(VerifyError::WrongPqBody);
    }
    Ok(())
}

#[cfg(feature = "pq-verification")]
impl<V> super::PqInput<V> {
    /// Checks the body if present, against the spent PQ coin's commitment.
    pub fn verify_body(&self) -> Result<(), VerifyError> {
        verify_pq_body(
            self.body.as_deref(),
            self.format,
            self.scheme,
            &self.commitment,
        )
    }

    /// Returns the key named by this input's supported single-key body, after
    /// checking the body against the spent coin's commitment.
    pub fn single_key(&self) -> Result<bonsai::PublicKey, VerifyError> {
        self.verify_body()?;
        let body = self.body.as_deref().ok_or(VerifyError::MissingPqBody)?;
        let key_bytes = body
            .get(1..1 + bonsai::PUBLIC_KEY_BYTES)
            .ok_or(VerifyError::UnsupportedPqBody)?;
        let key =
            bonsai::PublicKey::from_bytes(key_bytes).map_err(|_| VerifyError::UnsupportedPqBody)?;
        if body == key.single_key_body().as_slice() {
            Ok(key)
        } else {
            Err(VerifyError::UnsupportedPqBody)
        }
    }
}

#[cfg(feature = "pq-verification")]
impl<V> super::PqOutput<V> {
    /// Checks the body if present, against this output's commitment.
    pub fn verify_body(&self) -> Result<(), VerifyError> {
        verify_pq_body(
            self.body.as_deref(),
            self.format,
            self.scheme,
            &self.commitment,
        )
    }
}

/// Errors that can occur while verifying a PCZT bundle.
#[derive(Debug)]
pub enum VerifyError {
    /// A `redeem_script` can only be set on a P2SH coin.
    NotP2sh,
    /// The `script_pubkey` kind is unsupported.
    UnsupportedScriptPubkey,
    /// The provided `redeem_script` does not match the input's `script_pubkey`.
    WrongRedeemScript,
    /// The PQ coin does not use format 0/Bonsai.
    #[cfg(feature = "pq-verification")]
    UnsupportedPqCoin,
    /// The PQ body's hash differs from the spent coin's commitment.
    #[cfg(feature = "pq-verification")]
    WrongPqBody,
    /// The PQ input has no body.
    #[cfg(feature = "pq-verification")]
    MissingPqBody,
    /// This body is not a supported single-key spend.
    #[cfg(feature = "pq-verification")]
    UnsupportedPqBody,
}
