use zcash_script::script::Evaluable;

use crate::address::TransparentAddress;

#[cfg(feature = "pq-verification")]
use {
    super::PqKeyOrigin,
    crate::bundle::pq::{
        Commitment, Format, Scheme, SpendBody, bonsai, threshold::ThresholdBodyError,
    },
    core::borrow::Borrow,
};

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

/// Errors in PQ coin metadata carried by a transparent PCZT.
#[cfg(feature = "pq-verification")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqMetadataError {
    /// The format or signature scheme is unsupported.
    UnsupportedCoin,
    /// A supplied body does not match the commitment.
    WrongBody,
    /// A key origin is invalid.
    InvalidKeyOrigin,
    /// A key named by an origin is not directly pushed by the body.
    KeyNotInBody,
}

/// Checks the metadata of one PQ input or one PQ output of a PCZT.
///
/// - Preconditions: none.
/// - Inputs: `format`, `scheme` and `commitment` are the fields of the PQ coin. `body`
///   is the body of the coin, if the PCZT holds it. `origins` yields the encoding of
///   each Bonsai public key with the key origin of that key, owned or borrowed.
///   `coin_type` is the coin type in the global fields of the PCZT.
/// - Outputs: `Ok(())`, or the first error in this list that applies:
///   - [`PqMetadataError::UnsupportedCoin`] if
///     [`supported_pq_coin`](super::supported_pq_coin) returns `false` for `format` and
///     `scheme`;
///   - [`PqMetadataError::WrongBody`] if `body` is present and `commitment` is not the
///     commitment to `body`;
///   - [`PqMetadataError::InvalidKeyOrigin`] if [`PqKeyOrigin::check`] returns `false`
///     for an origin;
///   - [`PqMetadataError::KeyNotInBody`] if `body` is present and
///     [`pq_key_in_body`](super::pq_key_in_body) returns `false` for a key in `origins`.
/// - Side effects: none.
#[cfg(feature = "pq-verification")]
pub fn verify_pq_metadata<'a, O: Borrow<PqKeyOrigin>>(
    format: Format,
    scheme: Scheme,
    commitment: &Commitment,
    body: Option<&[u8]>,
    origins: impl IntoIterator<Item = (&'a [u8; bonsai::PUBLIC_KEY_BYTES], O)>,
    coin_type: u32,
) -> Result<(), PqMetadataError> {
    check_pq_coin(format, scheme, commitment, body).map_err(|error| match error {
        PqCoinError::UnsupportedCoin => PqMetadataError::UnsupportedCoin,
        PqCoinError::WrongBody => PqMetadataError::WrongBody,
    })?;
    for (key, origin) in origins {
        if !origin.borrow().check(coin_type) {
            return Err(PqMetadataError::InvalidKeyOrigin);
        }
        if body.is_some_and(|body| {
            !super::updater::pq_key_in_body(body, &bonsai::PublicKey::from_array(*key))
        }) {
            return Err(PqMetadataError::KeyNotInBody);
        }
    }
    Ok(())
}

/// The reasons for which [`check_pq_coin`] rejects a PQ coin.
#[cfg(feature = "pq-verification")]
pub(super) enum PqCoinError {
    /// [`supported_pq_coin`](super::supported_pq_coin) returns `false` for the format
    /// and the scheme of the coin.
    UnsupportedCoin,
    /// The body is present, and the commitment of the coin is not the commitment to the
    /// body.
    WrongBody,
}

/// Checks the format, the scheme and the body of a PQ coin.
///
/// - Preconditions: none.
/// - Inputs: `format`, `scheme` and `commitment` are the fields of the PQ coin. `body`
///   is the body of the coin, if the caller has it.
/// - Outputs: `Ok(())`, or the first [`PqCoinError`] that applies. An absent body is
///   not an error.
/// - Side effects: none.
#[cfg(feature = "pq-verification")]
pub(super) fn check_pq_coin(
    format: Format,
    scheme: Scheme,
    commitment: &Commitment,
    body: Option<&[u8]>,
) -> Result<(), PqCoinError> {
    if !super::supported_pq_coin(format, scheme) {
        return Err(PqCoinError::UnsupportedCoin);
    }
    if body.is_some_and(|body| Commitment::from_body(body) != *commitment) {
        return Err(PqCoinError::WrongBody);
    }
    Ok(())
}

/// Checks the format, the scheme and the body of a PQ coin for the Verifier.
///
/// An absent body is not an error here. A PQ output is valid without its body, and
/// [`PqInput::single_key`](super::PqInput::single_key) rejects a PQ input that has none.
#[cfg(feature = "pq-verification")]
fn verify_pq_body(
    body: Option<&[u8]>,
    format: Format,
    scheme: Scheme,
    commitment: &Commitment,
) -> Result<(), VerifyError> {
    check_pq_coin(format, scheme, commitment, body).map_err(|error| match error {
        PqCoinError::UnsupportedCoin => VerifyError::UnsupportedPqCoin,
        PqCoinError::WrongBody => VerifyError::WrongPqBody,
    })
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
    ///
    /// # Errors
    ///
    /// - The errors of [`Self::spend_body`].
    /// - [`VerifyError::PqBodyHasSeveralKeys`] if the body is a threshold body. The caller
    ///   must then name the key that signs.
    pub fn single_key(&self) -> Result<bonsai::PublicKey, VerifyError> {
        match self.spend_body()? {
            SpendBody::SingleKey(key) => Ok(key),
            SpendBody::Threshold(_) => Err(VerifyError::PqBodyHasSeveralKeys),
        }
    }

    /// Returns the parsed body of this input: a single-key body or a threshold body. The
    /// method first checks the body against the commitment of the spent coin.
    ///
    /// # Errors
    ///
    /// - The errors of [`Self::verify_body`].
    /// - [`VerifyError::MissingPqBody`] if the input has no body.
    /// - [`VerifyError::UnsupportedPqBody`] if the body is neither a single-key body nor a
    ///   script of the threshold template.
    /// - [`VerifyError::InvalidThresholdBody`] if the body is a script of the threshold
    ///   template with an invalid key count, a key that occurs twice or an invalid
    ///   threshold.
    pub fn spend_body(&self) -> Result<SpendBody, VerifyError> {
        self.verify_body()?;
        let body = self.body.as_deref().ok_or(VerifyError::MissingPqBody)?;
        SpendBody::parse_bytes(body).map_err(|e| match e {
            ThresholdBodyError::NotThresholdBody => VerifyError::UnsupportedPqBody,
            ThresholdBodyError::KeyCount(_)
            | ThresholdBodyError::Required { .. }
            | ThresholdBodyError::DuplicateKey => VerifyError::InvalidThresholdBody(e),
        })
    }

    /// Returns the parsed body of this input, for a party that signs the input.
    ///
    /// This is [`Self::spend_body`] with the rule of the draft Revision 1 of [ZIP 48] for
    /// signers: a signer refuses a threshold body whose keys are not sorted. Every
    /// operation that gives a signature digest of this input, or that stores a signature
    /// for it, uses this method. The consensus rules of ZIP 273 accept every key order,
    /// so a party that does not sign, such as the Spend Finalizer, uses
    /// [`Self::spend_body`].
    ///
    /// # Errors
    ///
    /// - The errors of [`Self::spend_body`].
    /// - [`VerifyError::UnsortedThresholdKeys`] if the body is a threshold body whose keys
    ///   are not sorted.
    ///
    /// [ZIP 48]: https://zips.z.cash/zip-0048
    pub fn signer_body(&self) -> Result<SpendBody, VerifyError> {
        let body = self.spend_body()?;
        match &body {
            SpendBody::Threshold(threshold) if !threshold.has_sorted_keys() => {
                Err(VerifyError::UnsortedThresholdKeys)
            }
            SpendBody::SingleKey(_) | SpendBody::Threshold(_) => Ok(body),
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
#[non_exhaustive]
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
    /// The body is neither a single-key body nor a script of the threshold template.
    #[cfg(feature = "pq-verification")]
    UnsupportedPqBody,
    /// The body is a script of the threshold template, but it is not a valid threshold
    /// body. Holds the reason.
    #[cfg(feature = "pq-verification")]
    InvalidThresholdBody(ThresholdBodyError),
    /// The body is a threshold body, but the operation takes no key. The caller must use
    /// an operation that names the key that signs.
    #[cfg(feature = "pq-verification")]
    PqBodyHasSeveralKeys,
    /// The body is a threshold body whose keys are not sorted. The draft Revision 1 of
    /// ZIP 48 tells a signer to refuse it.
    #[cfg(feature = "pq-verification")]
    UnsortedThresholdKeys,
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            VerifyError::NotP2sh => {
                f.write_str("a redeem script is set on a coin that is not P2SH")
            }
            VerifyError::UnsupportedScriptPubkey => {
                f.write_str("the kind of the script pubkey is unsupported")
            }
            VerifyError::WrongRedeemScript => {
                f.write_str("the redeem script does not match the script pubkey of the input")
            }
            #[cfg(feature = "pq-verification")]
            VerifyError::UnsupportedPqCoin => {
                f.write_str("the PQ coin does not use commitment format 0 and the Bonsai scheme")
            }
            #[cfg(feature = "pq-verification")]
            VerifyError::WrongPqBody => {
                f.write_str("the hash of the PQ body differs from the commitment of the spent coin")
            }
            #[cfg(feature = "pq-verification")]
            VerifyError::MissingPqBody => f.write_str("the PQ input has no body"),
            #[cfg(feature = "pq-verification")]
            VerifyError::UnsupportedPqBody => f.write_str(
                "the PQ body is neither a single-key body nor a script of the threshold template",
            ),
            #[cfg(feature = "pq-verification")]
            VerifyError::InvalidThresholdBody(e) => write!(f, "the threshold body is invalid: {e}"),
            #[cfg(feature = "pq-verification")]
            VerifyError::PqBodyHasSeveralKeys => {
                f.write_str("the PQ body is a threshold body, but the operation takes no key")
            }
            #[cfg(feature = "pq-verification")]
            VerifyError::UnsortedThresholdKeys => {
                f.write_str("the keys of the threshold body are not sorted")
            }
        }
    }
}

impl core::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            #[cfg(feature = "pq-verification")]
            VerifyError::InvalidThresholdBody(e) => Some(e),
            VerifyError::NotP2sh
            | VerifyError::UnsupportedScriptPubkey
            | VerifyError::WrongRedeemScript => None,
            #[cfg(feature = "pq-verification")]
            VerifyError::UnsupportedPqCoin
            | VerifyError::WrongPqBody
            | VerifyError::MissingPqBody
            | VerifyError::UnsupportedPqBody
            | VerifyError::PqBodyHasSeveralKeys
            | VerifyError::UnsortedThresholdKeys => None,
        }
    }
}
