//! Types and functions for building transparent transaction components.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::{convert::Infallible, fmt};

use zcash_script::script;

use crate::{
    address::TransparentAddress,
    bundle::{
        Authorization, Authorized, Bundle, OutPoint, TxIn, TxOut,
        pq::{self as pq_bundle, bonsai},
    },
    pczt,
    sighash::{SignableTransparentInput, TransparentAuthorizingContext},
};

#[cfg(feature = "transparent-inputs")]
use {
    crate::{
        address::Script,
        sighash::{SIGHASH_ALL, SighashType, SignableInput, SignablePqInput},
    },
    zcash_script::{
        pattern::push_script,
        pq::{MAX_ARGUMENT_BYTES, MAX_BODY_BYTES, MAX_INPUT_SCRIPT_BYTES},
        pv,
        script::Evaluable,
        solver,
    },
};

#[cfg(not(feature = "transparent-inputs"))]
use {core::marker::PhantomData, zcash_script::Opcode};

#[cfg(feature = "transparent-inputs")]
mod pq;
#[cfg(feature = "transparent-inputs")]
pub use pq::{PqInputError, PqInputInfo, SingleKeyBody};

#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The builder does not support the script or signature scheme.
    /// Direct PQ signing requires a Bonsai coin with a single-key body.
    UnsupportedScript,
    InvalidAddress,
    InvalidAmount,
    /// A bundle could not be built because a required signing key was missing, or
    /// insufficient keys were provided to meet a multisig threshold.
    MissingSigningKey,
    /// Staged signing and transactions before V7 do not support PQ inputs.
    UnsupportedPq,
    /// A PQ coin uses a signature scheme that PCZT v3 cannot represent.
    UnsupportedPcztPqScheme(pq_bundle::Scheme),
    /// The number of transaction inputs does not match the number of signing records.
    InputCountMismatch,
    /// A transaction input does not spend the outpoint in its signing record.
    InputOutpointMismatch {
        /// The index of the mismatched input.
        index: usize,
    },
    /// A PQ input does not spend the outpoint in its signing record.
    PqInputOutpointMismatch {
        /// The index of the mismatched input in the PQ input list.
        index: usize,
    },
    /// A [`PqSigner`] returned a signature that does not verify for its PQ input.
    InvalidPqSignature {
        /// The index of the input in the PQ input list.
        index: usize,
    },
    /// A [`PqSigner`] returned a number of signatures that differs from the number of PQ
    /// inputs.
    PqSignatureCountMismatch {
        /// The number of PQ inputs.
        expected: usize,
        /// The number of signatures that the signer returned.
        actual: usize,
    },
    /// A provided external signature was not valid for any transparent input.
    InvalidExternalSignature {
        sig_index: usize,
    },
    /// An external signature is valid for more than one transparent input.
    /// This should not happen: it indicates either a duplicate signed input
    /// and key (and therefore a double-spend), or an attack on ECDSA such as
    /// key substitution.
    DuplicateSignature,
    /// A bundle could not be built because required signatures on transparent
    /// inputs were missing.
    MissingSignatures,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::UnsupportedScript => write!(f, "Unsupported script or signature scheme"),
            Error::InvalidAddress => write!(f, "Invalid address"),
            Error::InvalidAmount => write!(f, "Invalid amount"),
            Error::MissingSigningKey => write!(f, "Missing signing key"),
            Error::UnsupportedPq => write!(f, "PQ data is unsupported by this operation"),
            Error::UnsupportedPcztPqScheme(scheme) => {
                write!(f, "PCZT does not support PQ scheme {}", scheme.to_byte())
            }
            Error::InputCountMismatch => write!(
                f,
                "The number of inputs does not match the number of signing records"
            ),
            Error::InputOutpointMismatch { index } => write!(
                f,
                "The outpoint of input {index} does not match its signing record"
            ),
            Error::PqInputOutpointMismatch { index } => write!(
                f,
                "The outpoint of PQ input {index} does not match its signing record"
            ),
            Error::InvalidPqSignature { index } => write!(
                f,
                "The PQ signer returned an invalid signature for PQ input {index}"
            ),
            Error::PqSignatureCountMismatch { expected, actual } => write!(
                f,
                "The PQ signer returned {actual} signatures for {expected} PQ inputs"
            ),
            Error::InvalidExternalSignature { sig_index } => write!(
                f,
                "A provided external signature at index {sig_index} was not valid for any transparent input"
            ),
            Error::DuplicateSignature => write!(
                f,
                "An external signature is valid for more than one transparent input."
            ),
            Error::MissingSignatures => write!(
                f,
                "A bundle could not be built because required signatures on transparent inputs were missing."
            ),
        }
    }
}

impl core::error::Error for Error {}

/// The longest push header that a single-key input script needs: `OP_PUSHDATA2` and a
/// two-byte length.
#[cfg(feature = "transparent-inputs")]
const PUSHDATA2_HEADER_BYTES: usize = 3;

// Encoding a single-key input script, a push of a Bonsai signature and then a push of a
// single-key body, cannot fail.
#[cfg(feature = "transparent-inputs")]
const _: () = {
    assert!(bonsai::SIGNATURE_BYTES <= MAX_ARGUMENT_BYTES);
    assert!(bonsai::SINGLE_KEY_BODY_BYTES <= MAX_BODY_BYTES);
    assert!(
        PUSHDATA2_HEADER_BYTES
            + bonsai::SIGNATURE_BYTES
            + PUSHDATA2_HEADER_BYTES
            + bonsai::SINGLE_KEY_BODY_BYTES
            <= MAX_INPUT_SCRIPT_BYTES
    );
};

impl From<Infallible> for Error {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

/// A request for one Bonsai signature of the signature digest of a PQ input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSigningRequest {
    public_key: bonsai::PublicKey,
    signature_digest: [u8; 32],
}

impl PqSigningRequest {
    /// Constructs a request for a signature of `signature_digest`, made with the key of
    /// `public_key`.
    pub const fn new(public_key: bonsai::PublicKey, signature_digest: [u8; 32]) -> Self {
        Self {
            public_key,
            signature_digest,
        }
    }

    /// Returns the public key of the key that the signer must sign with.
    pub const fn public_key(&self) -> &bonsai::PublicKey {
        &self.public_key
    }

    /// Returns the signature digest that the signer must sign.
    pub const fn signature_digest(&self) -> &[u8; 32] {
        &self.signature_digest
    }
}

/// The outcome of a [`PqSigner::sign`] call in which the signer did not fail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqSigningOutcome {
    /// One signature for each request, in the order of the requests.
    Signed(Vec<bonsai::Signature>),
    /// The signer holds no key for the request at this position in the list of requests.
    /// The signer made no signature.
    MissingKey(usize),
}

/// A source of Bonsai signatures for the PQ inputs of a transparent bundle.
///
/// An implementor holds Bonsai signing keys, or can reach a device that holds them.
pub trait PqSigner {
    /// A failure of the signer, as distinct from its having no key.
    type Error;

    /// Signs the signature digests of all PQ inputs of one transparent bundle.
    ///
    /// Each Bonsai key has a signing budget ([ZIP 274]). The signer receives every request
    /// of the bundle in one call, so that it can refuse all of them before it makes any
    /// signature.
    ///
    /// Inputs: `requests` holds one request for each PQ input, in the order of the PQ
    /// input list. Two requests can name the same public key.
    ///
    /// Outputs:
    /// - `Ok(PqSigningOutcome::Signed(signatures))`: `signatures[i]` is a Bonsai signature
    ///   of the signature digest of `requests[i]` under
    ///   [`pq::SIGNING_CONTEXT`](pq_bundle::SIGNING_CONTEXT), made with the key of the
    ///   public key of `requests[i]`. The builder verifies each signature when the
    ///   `pq-verification` feature is enabled, and trusts it otherwise.
    /// - `Ok(PqSigningOutcome::MissingKey(i))`: the signer holds no key for `requests[i]`.
    ///   An implementor must return this outcome before it makes any signature.
    ///
    /// # Errors
    ///
    /// Returns the signer's error if the signer holds a key for every request but cannot
    /// sign all of them.
    ///
    /// [ZIP 274]: https://zips.z.cash/zip-0274
    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error>;

    /// Returns the keys of `candidates` that this signer can sign with.
    ///
    /// A caller uses this method to choose the keys with which the signer signs a body that
    /// has several keys, such as a threshold body. A single-key body needs no such choice.
    ///
    /// The default implementation returns no key. A signer that does not override this
    /// method therefore signs only with keys that the caller names in its requests.
    ///
    /// - Preconditions: none.
    /// - Inputs: `candidates` are public keys. A key can occur more than once.
    /// - Outputs: the keys of `candidates` that the signer can sign with, in the order of
    ///   `candidates`, each one once.
    /// - Side effects: none.
    ///
    /// # Errors
    ///
    /// Returns the signer's error if the signer cannot tell which keys it holds, for
    /// example a device that does not answer.
    fn held_keys(
        &self,
        candidates: &[bonsai::PublicKey],
    ) -> Result<Vec<bonsai::PublicKey>, Self::Error> {
        let _ = candidates;
        Ok(Vec::new())
    }
}

impl<S: PqSigner + ?Sized> PqSigner for &S {
    type Error = S::Error;

    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        (**self).sign(requests)
    }

    fn held_keys(
        &self,
        candidates: &[bonsai::PublicKey],
    ) -> Result<Vec<bonsai::PublicKey>, Self::Error> {
        (**self).held_keys(candidates)
    }
}

impl<S: PqSigner + ?Sized> PqSigner for Box<S> {
    type Error = S::Error;

    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        (**self).sign(requests)
    }

    fn held_keys(
        &self,
        candidates: &[bonsai::PublicKey],
    ) -> Result<Vec<bonsai::PublicKey>, Self::Error> {
        (**self).held_keys(candidates)
    }
}

/// Returns whether `signature` is a valid signature of the signature digest of `request`
/// under the public key of `request`.
///
/// Without the `pq-verification` feature, the function verifies nothing and returns
/// `true`.
#[cfg(feature = "transparent-inputs")]
#[cfg_attr(not(feature = "pq-verification"), allow(unused_variables))]
fn pq_signature_is_valid(request: &PqSigningRequest, signature: &bonsai::Signature) -> bool {
    #[cfg(feature = "pq-verification")]
    let valid = request
        .public_key()
        .verify(request.signature_digest(), signature);
    #[cfg(not(feature = "pq-verification"))]
    let valid = true;
    valid
}

/// A [`PqSigner`] that holds no keys, for a caller with no PQ inputs to sign.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoPqKeys;

impl PqSigner for NoPqKeys {
    type Error = Infallible;

    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        Ok(if requests.is_empty() {
            PqSigningOutcome::Signed(Vec::new())
        } else {
            // This signer lacks the key of every request, and reports the first one.
            PqSigningOutcome::MissingKey(0)
        })
    }
}

/// A set of transparent signing keys.
///
/// When the `transparent-inputs` feature flag is enabled, transparent signing keys can be
/// stored in this set and used to authorize transactions with transparent inputs.
pub struct TransparentSigningSet {
    #[cfg(feature = "transparent-inputs")]
    keys: Vec<(secp256k1::SecretKey, secp256k1::PublicKey)>,
}

impl Default for TransparentSigningSet {
    fn default() -> Self {
        Self::new()
    }
}

impl TransparentSigningSet {
    /// Constructs an empty set of signing keys.
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "transparent-inputs")]
            keys: vec![],
        }
    }

    /// Adds a signing key to the set.
    ///
    /// Returns the corresponding pubkey.
    #[cfg(feature = "transparent-inputs")]
    pub fn add_key(&mut self, sk: secp256k1::SecretKey) -> secp256k1::PublicKey {
        let pubkey = secp256k1::PublicKey::from_secret_key(&sk);
        // Cache the pubkey for ease of matching later.
        self.keys.push((sk, pubkey));
        pubkey
    }
}

// Helper function within the transparent-inputs feature gate
#[cfg(feature = "transparent-inputs")]
fn construct_script_sig(
    signature: &secp256k1::ecdsa::Signature,
    pubkey: &secp256k1::PublicKey,
) -> script::Sig {
    let mut sig_bytes: Vec<u8> = signature.serialize_der().to_vec();
    sig_bytes.push(SIGHASH_ALL);
    script::Component(vec![
        pv::push_value(&sig_bytes).expect("short enough"),
        pv::push_value(&pubkey.serialize()).expect("short enough"),
    ])
}

/// Information required to spend a transparent coin; the secp256k1 public key when spending a P2PKH
/// output, or the redeem script when spending a P2SH output.
#[cfg(feature = "transparent-inputs")]
#[derive(Debug, Clone)]
pub enum SpendInfo {
    P2pkh { pubkey: secp256k1::PublicKey },
    P2sh { redeem_script: script::FromChain },
}

/// Information required for adding a transparent input to the builder and computing fees: the
/// outpoint referencing the coin to be spent, the original coin data, and the [`SpendInfo`]
/// required to spend the output.
#[cfg(feature = "transparent-inputs")]
#[derive(Debug, Clone)]
pub struct TransparentInputInfo<V> {
    utxo: OutPoint,
    coin: TxOut<V>,
    spend_info: SpendInfo,
}

#[cfg(feature = "transparent-inputs")]
impl<V> TransparentInputInfo<V> {
    /// Constructs a [`TransparentInputInfo`] value from its constituent parts.
    pub fn from_parts(
        utxo: OutPoint,
        coin: TxOut<V>,
        spend_info: SpendInfo,
    ) -> Result<Self, Error> {
        match &spend_info {
            SpendInfo::P2pkh { pubkey } => {
                let script_pubkey = script::PubKey::parse(&coin.script_pubkey().0)
                    .map_err(|_| Error::UnsupportedScript)?;

                // Ensure that the RIPEMD-160 digest of the public key associated with the
                // provided secret key matches that of the address to which the provided
                // output may be spent.
                match TransparentAddress::from_script_pubkey(&script_pubkey) {
                    Some(TransparentAddress::PublicKeyHash(hash)) => {
                        if hash != crate::util::hash160::hash(&pubkey.serialize()) {
                            return Err(Error::InvalidAddress);
                        }
                    }
                    _ => return Err(Error::InvalidAddress),
                }
            }
            SpendInfo::P2sh { redeem_script } => {
                // Ensure that the RIPEMD-160 digest of the public key associated with the
                // provided secret key matches that of the address to which the provided
                // output may be spent.
                match script::PubKey::parse(&coin.script_pubkey().0)
                    .ok()
                    .as_ref()
                    .and_then(TransparentAddress::from_script_pubkey)
                {
                    Some(TransparentAddress::ScriptHash(hash)) => {
                        if hash != crate::util::hash160::hash(&redeem_script.to_bytes()) {
                            return Err(Error::InvalidAddress);
                        }
                    }
                    _ => return Err(Error::InvalidAddress),
                }
            }
        }

        Ok(TransparentInputInfo {
            utxo,
            coin,
            spend_info,
        })
    }

    /// Returns the pointer to the input being spent.
    pub fn outpoint(&self) -> &OutPoint {
        &self.utxo
    }

    /// Returns the original coin data that is pointed to by [`Self::outpoint`].
    pub fn coin(&self) -> &TxOut<V> {
        &self.coin
    }

    /// Returns the [`SpendInfo`] required to spend the output.
    pub fn spend_info(&self) -> &SpendInfo {
        &self.spend_info
    }
}

pub struct TransparentBuilder<V> {
    #[cfg(feature = "transparent-inputs")]
    inputs: Vec<TransparentInputInfo<V>>,
    #[cfg(feature = "transparent-inputs")]
    pq_inputs: Vec<PqInputInfo<V>>,
    vout: Vec<TxOut<V>>,
    pq_vout: Vec<pq_bundle::Output<V>>,
    sequence: u32,
}

#[derive(Debug, Clone)]
pub struct Unauthorized<V> {
    #[cfg(feature = "transparent-inputs")]
    inputs: Vec<TransparentInputInfo<V>>,
    #[cfg(feature = "transparent-inputs")]
    pq_inputs: Vec<PqInputInfo<V>>,
    #[cfg(not(feature = "transparent-inputs"))]
    _value: PhantomData<V>,
}

impl<V: fmt::Debug> Authorization for Unauthorized<V> {
    type ScriptSig = ();
}

#[cfg(feature = "transparent-inputs")]
pub struct TransparentSignatureContext<V: fmt::Debug> {
    // Data from the original Bundle<Unauthorized>, needed to reconstruct Bundle<Authorized>
    original_vin_unauthorized: Vec<TxIn<Unauthorized<V>>>,
    original_vout: Vec<TxOut<V>>,
    original_pq_vout: Vec<pq_bundle::Output<V>>,
    authorization_inputs: Vec<TransparentInputInfo<V>>,

    // External data references
    sighashes: Vec<[u8; 32]>,

    // Mutable state: accumulated script signatures for inputs
    final_script_sigs: Vec<Option<script::Sig>>,
}

impl<V> TransparentBuilder<V> {
    /// Constructs a new TransparentBuilder
    pub fn empty() -> Self {
        TransparentBuilder {
            #[cfg(feature = "transparent-inputs")]
            inputs: vec![],
            #[cfg(feature = "transparent-inputs")]
            pq_inputs: vec![],
            vout: vec![],
            pq_vout: vec![],
            sequence: u32::MAX,
        }
    }

    /// Sets the sequence number used for transparent inputs in the built bundle.
    ///
    /// This applies to both legacy and post-quantum transparent inputs. The default
    /// is `u32::MAX`, which makes the inputs final. Set a value below `u32::MAX` to
    /// allow the transaction's lock time to take effect.
    pub fn set_input_sequence(&mut self, sequence: u32) {
        self.sequence = sequence;
    }

    /// Returns the list of transparent inputs that will be consumed by the transaction being
    /// constructed.
    #[cfg(feature = "transparent-inputs")]
    pub fn inputs(&self) -> &[TransparentInputInfo<V>] {
        &self.inputs
    }

    /// Returns the transparent outputs that will be produced by the transaction being constructed.
    pub fn outputs(&self) -> &[TxOut<V>] {
        &self.vout
    }

    /// Returns the PQ input records in independent PQ input order.
    #[cfg(feature = "transparent-inputs")]
    pub fn pq_inputs(&self) -> &[PqInputInfo<V>] {
        &self.pq_inputs
    }

    /// Returns the PQ outputs in insertion order.
    pub fn pq_outputs(&self) -> &[pq_bundle::Output<V>] {
        &self.pq_vout
    }

    /// Returns whether any PQ input or PQ output has been added.
    pub fn has_pq(&self) -> bool {
        #[cfg(feature = "transparent-inputs")]
        let has_pq_inputs = !self.pq_inputs.is_empty();
        #[cfg(not(feature = "transparent-inputs"))]
        let has_pq_inputs = false;
        has_pq_inputs || !self.pq_vout.is_empty()
    }

    /// Appends a validated PQ input record to the independent PQ input list.
    #[cfg(feature = "transparent-inputs")]
    pub fn add_pq_input(&mut self, input: PqInputInfo<V>) {
        self.pq_inputs.push(input);
    }

    /// Appends a PQ output without restricting its signature scheme.
    pub fn add_pq_output(&mut self, output: pq_bundle::Output<V>) {
        self.pq_vout.push(output);
    }

    /// Adds an input (the output of a previous transaction) to be spent in the transaction.
    #[cfg(feature = "transparent-inputs")]
    pub fn add_input(&mut self, input: TransparentInputInfo<V>) {
        self.inputs.push(input);
    }

    /// Adds a P2PKH coin (the output of a previous transaction) to be spent in the
    /// transaction.
    #[cfg(feature = "transparent-inputs")]
    pub fn add_p2pkh_input(
        &mut self,
        pubkey: secp256k1::PublicKey,
        utxo: OutPoint,
        coin: TxOut<V>,
    ) -> Result<(), Error> {
        let input = TransparentInputInfo::from_parts(utxo, coin, SpendInfo::P2pkh { pubkey })?;
        self.inputs.push(input);
        Ok(())
    }

    /// Adds a P2SH coin (the output of a previous transaction) to be spent in the
    /// transaction.
    #[cfg(feature = "transparent-inputs")]
    pub fn add_p2sh_input(
        &mut self,
        redeem_script: script::FromChain,
        utxo: OutPoint,
        coin: TxOut<V>,
    ) -> Result<(), Error> {
        let input =
            TransparentInputInfo::from_parts(utxo, coin, SpendInfo::P2sh { redeem_script })?;
        self.inputs.push(input);
        Ok(())
    }

    /// Adds an output with the given `scriptPubKey` and value.
    ///
    /// No standardness or relay-policy check is applied to `script_pubkey`.
    pub fn add_script_output(&mut self, script_pubkey: &script::PubKey, value: V) {
        self.vout.push(TxOut::new(value, script_pubkey.into()));
    }

    /// Adds an output that pays `value` to the address `to`.
    pub fn add_output(&mut self, to: &TransparentAddress, value: V) -> Result<(), Error> {
        self.add_script_output(&to.script(), value);

        Ok(())
    }
}

impl<V: fmt::Debug> TransparentBuilder<V> {
    /// Builds the legacy and PQ lists, preserving insertion order within each list.
    ///
    /// Returns `None` when all four lists are empty.
    pub fn build(self) -> Option<Bundle<Unauthorized<V>, V>> {
        #[cfg(feature = "transparent-inputs")]
        let sequence = self.sequence;

        #[cfg(feature = "transparent-inputs")]
        let vin: Vec<TxIn<Unauthorized<V>>> = self
            .inputs
            .iter()
            .map(|i| TxIn::from_parts(i.utxo.clone(), (), sequence))
            .collect();

        #[cfg(not(feature = "transparent-inputs"))]
        let vin: Vec<TxIn<Unauthorized<V>>> = vec![];

        #[cfg(feature = "transparent-inputs")]
        let pq_vin = self
            .pq_inputs
            .iter()
            .map(|input| {
                pq_bundle::Input::new(input.outpoint().clone(), (), sequence)
                    .expect("validated PQ input outpoints are non-null")
            })
            .collect::<Vec<_>>();
        #[cfg(not(feature = "transparent-inputs"))]
        let pq_vin = vec![];

        if vin.is_empty() && self.vout.is_empty() && pq_vin.is_empty() && self.pq_vout.is_empty() {
            None
        } else {
            Some(Bundle {
                vin,
                vout: self.vout,
                pq_vin,
                pq_vout: self.pq_vout,
                authorization: Unauthorized {
                    #[cfg(feature = "transparent-inputs")]
                    inputs: self.inputs,
                    #[cfg(feature = "transparent-inputs")]
                    pq_inputs: self.pq_inputs,
                    #[cfg(not(feature = "transparent-inputs"))]
                    _value: PhantomData,
                },
            })
        }
    }
}

impl<V: Copy> TransparentBuilder<V> {
    /// Builds the legacy and PQ input and output lists for inclusion in a PCZT.
    ///
    /// Preserves insertion order within each independent list. Returns `None` if all
    /// four lists are empty.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedPcztPqScheme`] if a PQ input or a PQ output has a
    /// signature scheme other than Bonsai.
    pub fn build_for_pczt(self) -> Result<Option<pczt::Bundle<V>>, Error> {
        #[cfg(feature = "transparent-inputs")]
        for input in &self.pq_inputs {
            if input.coin().scheme() != pq_bundle::Scheme::BONSAI {
                return Err(Error::UnsupportedPcztPqScheme(input.coin().scheme()));
            }
        }
        for output in &self.pq_vout {
            if output.scheme() != pq_bundle::Scheme::BONSAI {
                return Err(Error::UnsupportedPcztPqScheme(output.scheme()));
            }
        }

        #[cfg(feature = "transparent-inputs")]
        let sequence = (self.sequence != u32::MAX).then_some(self.sequence);

        #[cfg(feature = "transparent-inputs")]
        let inputs = self
            .inputs
            .into_iter()
            .map(|i| pczt::Input {
                prevout_txid: i.utxo.hash,
                prevout_index: i.utxo.n,
                sequence,
                required_time_lock_time: None,
                required_height_lock_time: None,
                script_sig: None,
                value: i.coin.value(),
                script_pubkey: script::FromChain::parse(&i.coin.script_pubkey().0)
                    .expect("checked by builder when input was added"),
                redeem_script: match i.spend_info {
                    SpendInfo::P2pkh { .. } => None,
                    SpendInfo::P2sh { redeem_script } => Some(redeem_script),
                },
                partial_signatures: BTreeMap::new(),
                sighash_type: SighashType::ALL,
                bip32_derivation: BTreeMap::new(),
                ripemd160_preimages: BTreeMap::new(),
                sha256_preimages: BTreeMap::new(),
                hash160_preimages: BTreeMap::new(),
                hash256_preimages: BTreeMap::new(),
                proprietary: BTreeMap::new(),
            })
            .collect::<Vec<_>>();

        #[cfg(not(feature = "transparent-inputs"))]
        let inputs = vec![];

        #[cfg(feature = "transparent-inputs")]
        let pq_inputs = self
            .pq_inputs
            .into_iter()
            .map(|i| pczt::PqInput {
                prevout_txid: *i.outpoint().hash(),
                prevout_index: i.outpoint().n(),
                sequence,
                required_time_lock_time: None,
                required_height_lock_time: None,
                input_script: None,
                value: i.coin().value(),
                format: pq_bundle::Format::V0,
                scheme: i.coin().scheme(),
                commitment: *i.coin().commitment(),
                body: Some(i.body().0.clone()),
                partial_signatures: BTreeMap::new(),
                key_origins: BTreeMap::new(),
                proprietary: BTreeMap::new(),
            })
            .collect::<Vec<_>>();
        #[cfg(not(feature = "transparent-inputs"))]
        let pq_inputs = vec![];

        if inputs.is_empty()
            && self.vout.is_empty()
            && pq_inputs.is_empty()
            && self.pq_vout.is_empty()
        {
            Ok(None)
        } else {
            let outputs = self
                .vout
                .iter()
                .map(|o| pczt::Output {
                    value: o.value(),
                    script_pubkey: script::PubKey::parse(&o.script_pubkey().0)
                        .expect("builder doesn't produce output scripts with unknown opcodes"),
                    // The builder is not given the redeem scripts of P2SH outputs; an
                    // Updater sets those of the outputs that it controls.
                    redeem_script: None,
                    bip32_derivation: BTreeMap::new(),
                    user_address: None,
                    proprietary: BTreeMap::new(),
                })
                .collect();

            let pq_outputs = self
                .pq_vout
                .into_iter()
                .map(|o| pczt::PqOutput {
                    value: o.value(),
                    format: pq_bundle::Format::V0,
                    scheme: o.scheme(),
                    commitment: *o.commitment(),
                    body: None,
                    key_origins: BTreeMap::new(),
                    user_address: None,
                    proprietary: BTreeMap::new(),
                })
                .collect();

            Ok(Some(pczt::Bundle {
                inputs,
                outputs,
                pq_inputs,
                pq_outputs,
            }))
        }
    }
}

impl<V: fmt::Debug> TxIn<Unauthorized<V>> {
    #[cfg(feature = "transparent-inputs")]
    pub fn new(prevout: OutPoint) -> Self {
        TxIn::from_parts(prevout, (), u32::MAX)
    }
}

impl<V: fmt::Debug> TransparentAuthorizingContext<V> for Unauthorized<V> {
    #[cfg(feature = "transparent-inputs")]
    fn spent_pq_outputs<'a>(
        &'a self,
    ) -> impl ExactSizeIterator<Item = (&'a OutPoint, &'a pq_bundle::Output<V>)>
    where
        V: 'a,
    {
        self.pq_inputs
            .iter()
            .map(|input| (input.outpoint(), input.coin()))
    }

    #[cfg(feature = "transparent-inputs")]
    fn spent_outputs<'a>(&'a self) -> impl ExactSizeIterator<Item = (&'a OutPoint, &'a TxOut<V>)>
    where
        V: 'a,
    {
        self.inputs.iter().map(|txin| (&txin.utxo, &txin.coin))
    }

    #[cfg(not(feature = "transparent-inputs"))]
    fn spent_outputs<'a>(&'a self) -> impl ExactSizeIterator<Item = (&'a OutPoint, &'a TxOut<V>)>
    where
        V: 'a,
    {
        core::iter::empty()
    }
}

impl<V: Copy + fmt::Debug> Bundle<Unauthorized<V>, V> {
    /// Checks that the bundle has no PQ inputs, and that its legacy inputs match their
    /// signing records.
    #[cfg(feature = "transparent-inputs")]
    fn check_signing_inputs(&self) -> Result<(), Error> {
        if !self.pq_vin.is_empty() || !self.authorization.pq_inputs.is_empty() {
            Err(Error::UnsupportedPq)
        } else {
            self.check_legacy_signing_inputs()
        }
    }

    /// Checks that the legacy inputs match their signing records.
    fn check_legacy_signing_inputs(&self) -> Result<(), Error> {
        #[cfg(feature = "transparent-inputs")]
        let result = if self.vin.len() != self.authorization.inputs.len() {
            Err(Error::InputCountMismatch)
        } else {
            self.vin
                .iter()
                .zip(&self.authorization.inputs)
                .position(|(txin, info)| txin.prevout() != &info.utxo)
                .map_or(Ok(()), |index| Err(Error::InputOutpointMismatch { index }))
        };
        #[cfg(not(feature = "transparent-inputs"))]
        let result = if self.vin.is_empty() {
            Ok(())
        } else {
            Err(Error::InputCountMismatch)
        };
        result
    }

    /// Checks that the PQ inputs match their signing records, and returns the public key
    /// of each one's single-key Bonsai body.
    ///
    /// Returns [`Error::UnsupportedScript`] for a PQ input whose coin is not a Bonsai coin
    /// or whose body is not a single-key body.
    #[cfg(feature = "transparent-inputs")]
    fn pq_signing_keys(&self) -> Result<Vec<bonsai::PublicKey>, Error> {
        if self.pq_vin.len() != self.authorization.pq_inputs.len() {
            Err(Error::InputCountMismatch)
        } else {
            self.pq_vin
                .iter()
                .zip(&self.authorization.pq_inputs)
                .enumerate()
                .map(|(index, (txin, info))| {
                    if txin.prevout() != info.outpoint() {
                        Err(Error::PqInputOutpointMismatch { index })
                    } else {
                        info.single_key_body()
                            .filter(|body| body.scheme() == pq_bundle::Scheme::BONSAI)
                            .map(|body| {
                                bonsai::PublicKey::from_bytes(body.public_key())
                                    .expect("a Bonsai single-key body holds a Bonsai public key")
                            })
                            .ok_or(Error::UnsupportedScript)
                    }
                })
                .collect()
        }
    }

    /// Checks that the bundle has no PQ inputs, which cannot be signed without their
    /// signing records.
    #[cfg(not(feature = "transparent-inputs"))]
    fn check_no_pq_inputs(&self) -> Result<(), Error> {
        if self.pq_vin.is_empty() {
            Ok(())
        } else {
            Err(Error::InputCountMismatch)
        }
    }

    /// Applies signatures to the bundle, with the legacy inputs' keys from `signing_set`
    /// and the PQ inputs' signatures from `pq_signer`.
    ///
    /// This is [`Self::try_apply_signatures`] with an infallible `calculate_sighash`.
    #[cfg_attr(not(feature = "transparent-inputs"), allow(unused_variables))]
    pub fn apply_signatures<F, S>(
        self,
        calculate_sighash: F,
        signing_set: &TransparentSigningSet,
        pq_signer: &S,
    ) -> Result<Bundle<Authorized, V>, Error>
    where
        F: Fn(SignableTransparentInput<V>) -> [u8; 32],
        S: PqSigner + ?Sized,
        Error: From<S::Error>,
    {
        self.try_apply_signatures(|input| Ok(calculate_sighash(input)), signing_set, pq_signer)
    }

    /// Applies signatures to the bundle using a fallible sighash callback, with the legacy
    /// inputs' keys from `signing_set` and the PQ inputs' signatures from `pq_signer`.
    ///
    /// Every legacy signature uses
    /// [`SighashType::ALL`](crate::sighash::SighashType::ALL); for other sighash types, use
    /// the PCZT signing flow. Each PQ input must spend a Bonsai coin through the single-key
    /// body of [ZIP 273]. Its input script is a push of the signature, then a push of the
    /// body. `calculate_sighash` receives a PQ input's index in the PQ input list.
    ///
    /// The function checks every input against its signing record, and every PQ input's
    /// body, before it calls `calculate_sighash` or `pq_signer`. It signs the legacy
    /// inputs before the PQ inputs, so a missing legacy key costs no Bonsai signature. It
    /// then computes the signature digest of every PQ input, and calls `pq_signer` once
    /// with all of them. A bundle without PQ inputs makes no call to `pq_signer`.
    ///
    /// # Errors
    ///
    /// Returns an error, and no bundle:
    /// - [`Error::InputCountMismatch`], [`Error::InputOutpointMismatch`], or
    ///   [`Error::PqInputOutpointMismatch`] if an input does not match its signing record;
    /// - [`Error::UnsupportedScript`] if a PQ input does not spend a Bonsai coin through a
    ///   single-key body, or a legacy input's script is not supported;
    /// - [`Error::MissingSigningKey`] if `signing_set` or `pq_signer` has no key for an
    ///   input;
    /// - [`Error::PqSignatureCountMismatch`] if `pq_signer` returns a number of signatures
    ///   that differs from the number of PQ inputs;
    /// - [`Error::InvalidPqSignature`] if `pq_signer` returns a signature that does not
    ///   verify, when the `pq-verification` feature is enabled;
    /// - the error of `calculate_sighash` or of `pq_signer`, converted into `E`.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273#single-key-body
    #[cfg_attr(not(feature = "transparent-inputs"), allow(unused_variables))]
    pub fn try_apply_signatures<F, S, E>(
        self,
        calculate_sighash: F,
        signing_set: &TransparentSigningSet,
        pq_signer: &S,
    ) -> Result<Bundle<Authorized, V>, E>
    where
        F: Fn(SignableTransparentInput<V>) -> Result<[u8; 32], E>,
        S: PqSigner + ?Sized,
        E: From<Error> + From<S::Error>,
    {
        self.check_legacy_signing_inputs()?;
        #[cfg(feature = "transparent-inputs")]
        let pq_keys = self.pq_signing_keys()?;
        #[cfg(not(feature = "transparent-inputs"))]
        self.check_no_pq_inputs()?;

        #[cfg(feature = "transparent-inputs")]
        let script_sigs = self
            .authorization
            .inputs
            .iter()
            .zip(&self.vin)
            .enumerate()
            .map(|(index, (info, txin))| -> Result<_, E> {
                match &info.spend_info {
                    SpendInfo::P2pkh { pubkey } => {
                        // Find the matching signing key.
                        let (sk, _) = signing_set
                            .keys
                            .iter()
                            .find(|(_, pk)| pk == pubkey)
                            .ok_or(Error::MissingSigningKey)?;

                        let sighash =
                            calculate_sighash(SignableTransparentInput::Legacy(SignableInput {
                                hash_type: SighashType::ALL,
                                index,
                                prevout: info.utxo.clone(),
                                sequence: txin.sequence(),
                                script_code: info.coin.script_pubkey(), // for p2pkh, always the same as script_pubkey
                                script_pubkey: info.coin.script_pubkey(),
                                value: info.coin.value(),
                            }))?;

                        let msg = secp256k1::Message::from_digest(sighash);
                        let sig = secp256k1::ecdsa::sign(msg, sk);

                        Ok(construct_script_sig(&sig, pubkey))
                    }
                    SpendInfo::P2sh { redeem_script } => {
                        let refined = redeem_script
                            .refine()
                            .map_err(|_| Error::UnsupportedScript)?;
                        let script_code = Script::from(redeem_script);
                        match solver::standard(&refined) {
                            Some(solver::ScriptKind::MultiSig { required, pubkeys }) => {
                                let sighash = calculate_sighash(SignableTransparentInput::Legacy(
                                    SignableInput {
                                        hash_type: SighashType::ALL,
                                        index,
                                        prevout: info.utxo.clone(),
                                        sequence: txin.sequence(),
                                        script_code: &script_code,
                                        script_pubkey: info.coin.script_pubkey(),
                                        value: info.coin.value(),
                                    },
                                ))?;

                                let msg = secp256k1::Message::from_digest(sighash);

                                // Collect signatures in pubkey order
                                let mut script_sig = vec![pv::_0];
                                let mut sigs_found: u8 = 0;

                                for pubkey_data in pubkeys {
                                    if sigs_found == required {
                                        break;
                                    }
                                    let pubkey_bytes: [u8; 33] = pubkey_data
                                        .as_slice()
                                        .try_into()
                                        .map_err(|_| Error::UnsupportedScript)?;

                                    if let Some((sk, _)) = signing_set
                                        .keys
                                        .iter()
                                        .find(|(_, pk)| pk.serialize() == pubkey_bytes)
                                    {
                                        let sig = secp256k1::ecdsa::sign(msg, sk);
                                        let mut sig_bytes: Vec<u8> = sig.serialize_der().to_vec();
                                        sig_bytes.push(SIGHASH_ALL);
                                        script_sig.push(
                                            pv::push_value(&sig_bytes).expect("short enough"),
                                        );
                                        sigs_found += 1;
                                    }
                                }

                                if sigs_found < required {
                                    return Err(Error::MissingSigningKey.into());
                                }

                                script_sig.push(
                                    push_script(redeem_script).ok_or(Error::UnsupportedScript)?,
                                );

                                Ok(script::Component(script_sig))
                            }
                            _ => Err(Error::UnsupportedScript.into()),
                        }
                    }
                }
            });

        #[cfg(not(feature = "transparent-inputs"))]
        let script_sigs = core::iter::empty::<Result<script::Component<Opcode>, E>>();

        // The legacy inputs are signed first: their keys cost nothing to use, so a failure
        // among them wastes no Bonsai signature.
        let vin = self
            .vin
            .iter()
            .zip(script_sigs)
            .map(|(txin, sig)| -> Result<_, E> {
                Ok(TxIn::from_parts(
                    txin.prevout().clone(),
                    sig?.into(),
                    txin.sequence(),
                ))
            })
            .collect::<Result<_, _>>()?;

        #[cfg(feature = "transparent-inputs")]
        let pq_vin = {
            let requests = self
                .authorization
                .pq_inputs
                .iter()
                .zip(&self.pq_vin)
                .zip(pq_keys)
                .enumerate()
                .map(|(index, ((info, txin), public_key))| {
                    calculate_sighash(SignableTransparentInput::Pq(SignablePqInput {
                        index,
                        prevout: info.outpoint().clone(),
                        sequence: txin.sequence(),
                        coin: info.coin(),
                    }))
                    .map(|signature_digest| PqSigningRequest::new(public_key, signature_digest))
                })
                .collect::<Result<Vec<_>, E>>()?;
            let signatures = if requests.is_empty() {
                Vec::new()
            } else {
                match pq_signer.sign(&requests)? {
                    PqSigningOutcome::Signed(signatures) if signatures.len() == requests.len() => {
                        Ok(signatures)
                    }
                    PqSigningOutcome::Signed(signatures) => Err(Error::PqSignatureCountMismatch {
                        expected: requests.len(),
                        actual: signatures.len(),
                    }),
                    PqSigningOutcome::MissingKey(_) => Err(Error::MissingSigningKey),
                }?
            };
            self.authorization
                .pq_inputs
                .iter()
                .zip(&self.pq_vin)
                .zip(requests.iter().zip(&signatures))
                .enumerate()
                .map(|(index, ((info, txin), (request, signature)))| {
                    if pq_signature_is_valid(request, signature) {
                        // The compile-time checks on single-key input scripts show that this
                        // one is within every limit.
                        let script_sig =
                            pq_bundle::input_script(&[signature.as_bytes()], info.body())
                                .expect("a single-key input script is within the limits");
                        Ok(pq_bundle::Input::new(
                            info.outpoint().clone(),
                            script_sig,
                            txin.sequence(),
                        )
                        .expect("PQ input records have non-null outpoints"))
                    } else {
                        Err(Error::InvalidPqSignature { index })
                    }
                })
                .collect::<Result<Vec<_>, Error>>()?
        };
        #[cfg(not(feature = "transparent-inputs"))]
        let pq_vin = vec![];

        Ok(Bundle {
            vin,
            vout: self.vout,
            pq_vin,
            pq_vout: self.pq_vout,
            authorization: Authorized,
        })
    }

    /// Prepares the bundle for staged application of external signatures.
    ///
    /// This method computes the sighash for each transparent input using the provided
    /// `calculate_sighash` closure.
    ///
    /// Returns an error without calling `calculate_sighash` if the inputs do not
    /// match the builder's signing records or PQ inputs are present.
    #[cfg(feature = "transparent-inputs")]
    pub fn prepare_transparent_signatures<F>(
        self,
        calculate_sighash: F,
    ) -> Result<TransparentSignatureContext<V>, Error>
    where
        F: Fn(SignableInput<V>) -> [u8; 32], // The closure's signature
    {
        self.check_signing_inputs()?;

        let sighashes = self
            .authorization
            .inputs
            .iter()
            .zip(&self.vin)
            .enumerate()
            .map(|(index, (info, txin))| {
                calculate_sighash(SignableInput {
                    hash_type: SighashType::ALL,
                    index,
                    prevout: info.utxo.clone(),
                    sequence: txin.sequence(),
                    // for p2pkh, script_code is always the same as script_pubkey
                    script_code: info.coin.script_pubkey(),
                    script_pubkey: info.coin.script_pubkey(),
                    value: info.coin.value(),
                })
            })
            .collect::<Vec<_>>();

        let num_inputs = self.authorization.inputs.len();
        Ok(TransparentSignatureContext {
            original_vin_unauthorized: self.vin,
            original_vout: self.vout,
            original_pq_vout: self.pq_vout,
            authorization_inputs: self.authorization.inputs,
            sighashes,
            final_script_sigs: vec![None; num_inputs],
        })
    }
}

#[cfg(feature = "transparent-inputs")]
impl<V: fmt::Debug> TransparentSignatureContext<V> {
    /// Appends a new batch of external signatures to the transparent inputs.
    ///
    /// This method iterates through the provided signatures, applying each one to the
    /// single input for which it is valid.
    ///
    /// An error will be returned if any of the signatures are not valid for any
    /// available unsigned inputs, or valid for more than one input.
    pub fn append_external_signatures(
        self,
        signatures: &[secp256k1::ecdsa::Signature],
    ) -> Result<Self, Error> {
        if self.authorization_inputs.is_empty() && !signatures.is_empty() {
            // No inputs to sign.
            return Err(Error::InvalidExternalSignature { sig_index: 0 });
        }

        // Iterate over signatures
        signatures
            .iter()
            .enumerate()
            .try_fold(self, |current_self, (sig_idx, sig)| {
                current_self.append_external_signature(sig_idx, sig)
            })
    }

    /// Applies a single external signature to the one input for which it is valid.
    ///
    /// An error will be returned if the signature is not valid for any available
    /// unsigned inputs, or if it is valid for more than one input.
    fn append_external_signature(
        mut self,
        sig_idx: usize,
        signature: &secp256k1::ecdsa::Signature,
    ) -> Result<Self, Error> {
        let mut matched_input_idx = None;

        // Find which single unsigned input this signature is valid for.
        for (input_idx, input_info) in self.authorization_inputs.iter().enumerate() {
            // Skip inputs that have already been signed.
            if self.final_script_sigs[input_idx].is_some() {
                continue;
            }

            let sighash_msg = secp256k1::Message::from_digest(self.sighashes[input_idx]);

            // We only support external signatures for P2PKH inputs.
            if let SpendInfo::P2pkh { pubkey } = &input_info.spend_info
                && secp256k1::ecdsa::verify(signature, sighash_msg, pubkey).is_ok()
            {
                if matched_input_idx.is_some() {
                    // This signature was already valid for a different input.
                    return Err(Error::DuplicateSignature);
                }
                matched_input_idx = Some((input_idx, pubkey));
            }
        }

        if let Some((final_input_idx, pubkey)) = matched_input_idx {
            // Check if another signature has already been applied to this input.
            if self.final_script_sigs[final_input_idx].is_some() {
                return Err(Error::DuplicateSignature);
            }

            // Apply the signature.
            self.final_script_sigs[final_input_idx] = Some(construct_script_sig(signature, pubkey));

            Ok(self)
        } else {
            // This signature did not match any available unsigned inputs.
            Err(Error::InvalidExternalSignature { sig_index: sig_idx })
        }
    }

    /// Finalizes the signing process and attempts to build the `Bundle<Authorized>`.
    ///
    /// Returns an error if any signatures are missing.
    pub fn finalize_signatures(self) -> Result<Bundle<Authorized, V>, Error> {
        let mut fully_signed_scripts = Vec::with_capacity(self.final_script_sigs.len());
        for script_opt in self.final_script_sigs.iter() {
            match script_opt {
                Some(script) => fully_signed_scripts.push(script.clone()),
                None => {
                    if !self.authorization_inputs.is_empty() {
                        return Err(Error::MissingSignatures);
                    }
                }
            }
        }

        Ok(Bundle {
            vin: self
                .original_vin_unauthorized
                .iter()
                .zip(fully_signed_scripts)
                .map(|(txin_unauth, sig_script)| {
                    TxIn::from_parts(
                        txin_unauth.prevout().clone(),
                        sig_script.into(),
                        txin_unauth.sequence(),
                    )
                })
                .collect(),
            vout: self.original_vout,
            pq_vin: vec![],
            pq_vout: self.original_pq_vout,
            authorization: Authorized,
        })
    }
}

#[cfg(test)]
mod pq_tests {
    use alloc::{boxed::Box, vec, vec::Vec};
    use core::convert::Infallible;

    use super::{
        Error, NoPqKeys, PqSigner, PqSigningOutcome, PqSigningRequest, TransparentBuilder,
        TransparentSigningSet, Unauthorized,
    };
    use crate::{
        address::TransparentAddress,
        bundle::{Bundle, OutPoint, pq},
        sighash::TransparentAuthorizingContext,
    };

    #[cfg(feature = "transparent-inputs")]
    use {
        super::{PqInputInfo, SpendInfo, TransparentInputInfo},
        crate::bundle::TxOut,
        secp256k1::{Message, PublicKey, SecretKey},
        zcash_script::script,
    };

    /// An arbitrary legacy recipient shared by the builder fixtures.
    const RECIPIENT: TransparentAddress = TransparentAddress::PublicKeyHash([7; 20]);
    /// An arbitrary value shared by the legacy output fixtures.
    const LEGACY_VALUE: u64 = 3;
    /// Arbitrary output values used to distinguish PQ list positions.
    const PQ_VALUES: [u64; 2] = [5, 9];
    /// An unassigned scheme byte that the builder must preserve.
    const UNKNOWN_SCHEME: pq::Scheme = pq::Scheme::from_byte(u8::MAX);

    fn outputs() -> [pq::Output<u64>; 2] {
        PQ_VALUES.map(|value| {
            pq::Output::new(
                value,
                UNKNOWN_SCHEME,
                pq::Commitment::from_bytes([0; pq::COMMITMENT_BYTES]),
            )
        })
    }

    #[cfg(feature = "transparent-inputs")]
    fn pq_input(index: u32) -> PqInputInfo<u64> {
        let body = script::Code(vec![]);
        let coin = pq::Output::new(
            PQ_VALUES[index as usize],
            UNKNOWN_SCHEME,
            pq::Commitment::from_body(&body.0),
        );
        PqInputInfo::from_parts(OutPoint::new([0; 32], index), coin, body).unwrap()
    }

    #[cfg(feature = "transparent-inputs")]
    fn legacy_input(index: u32) -> (SecretKey, TransparentInputInfo<u64>) {
        let key = SecretKey::from_secret_bytes([1; 32]).unwrap();
        let pubkey = PublicKey::from_secret_key(&key);
        let address =
            TransparentAddress::PublicKeyHash(crate::util::hash160::hash(&pubkey.serialize()));
        let input = TransparentInputInfo::from_parts(
            OutPoint::new([1; 32], index),
            TxOut::new(LEGACY_VALUE, address.script().into()),
            SpendInfo::P2pkh { pubkey },
        )
        .unwrap();
        (key, input)
    }

    #[test]
    fn build_preserves_pq_outputs_and_empty_spent_context() {
        for legacy_output in [false, true] {
            let mut builder = TransparentBuilder::<u64>::empty();
            assert!(builder.pq_outputs().is_empty());
            if legacy_output {
                builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();
            }
            let expected = outputs();
            for output in expected.clone() {
                builder.add_pq_output(output);
            }
            assert_eq!(builder.pq_outputs(), &expected);
            let bundle = builder.build().unwrap();
            assert_eq!(bundle.pq_outputs(), &expected);
            assert_eq!(bundle.vout().len(), usize::from(legacy_output));
            assert!(bundle.pq_inputs().is_empty());
            assert_eq!(bundle.authorization.spent_outputs().len(), 0);
            assert_eq!(bundle.authorization.spent_pq_outputs().len(), 0);
        }
        assert!(TransparentBuilder::<u64>::empty().build().is_none());
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn input_sequence_applies_to_legacy_and_pq_inputs() {
        const NON_FINAL: u32 = u32::MAX - 1;
        let coin = pq::Output::new(
            PQ_VALUES[0],
            pq::Scheme::BONSAI,
            pq::Commitment::from_body(&[0]),
        );
        let pq_info =
            PqInputInfo::from_parts(OutPoint::new([2; 32], 0), coin, script::Code(vec![0]))
                .unwrap();

        for sequence in [u32::MAX, NON_FINAL] {
            let mut builder = TransparentBuilder::<u64>::empty();
            builder.set_input_sequence(sequence);
            builder.add_input(legacy_input(0).1);
            builder.add_pq_input(pq_info.clone());
            builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();

            let bundle = builder.build().unwrap();
            assert_eq!(bundle.vin()[0].sequence(), sequence);
            assert_eq!(bundle.pq_inputs()[0].sequence(), sequence);

            let mut builder = TransparentBuilder::<u64>::empty();
            builder.set_input_sequence(sequence);
            builder.add_input(legacy_input(0).1);
            builder.add_pq_input(pq_info.clone());
            builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();

            let bundle = builder.build_for_pczt().unwrap().unwrap();
            let expected = (sequence != u32::MAX).then_some(sequence);
            assert_eq!(bundle.inputs[0].sequence, expected);
            assert_eq!(bundle.pq_inputs[0].sequence, expected);
        }
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn build_preserves_independent_input_orders_and_records() {
        for legacy_inputs in [false, true] {
            let mut builder = TransparentBuilder::empty();
            assert!(builder.pq_inputs().is_empty());
            let expected = [pq_input(1), pq_input(0)];
            for (index, input) in expected.iter().enumerate() {
                builder.add_pq_input(input.clone());
                if legacy_inputs {
                    builder.add_input(legacy_input(index as u32).1);
                }
            }
            assert_eq!(builder.pq_inputs()[0].outpoint(), expected[0].outpoint());
            let bundle = builder.build().unwrap();
            assert!(bundle.vout().is_empty());
            assert!(bundle.pq_outputs().is_empty());
            assert_eq!(bundle.vin().len(), if legacy_inputs { 2 } else { 0 });
            let mut spent = bundle.authorization.spent_pq_outputs();
            assert_eq!(spent.len(), expected.len());
            for ((wire, record), expected) in bundle
                .pq_inputs()
                .iter()
                .zip(&bundle.authorization.pq_inputs)
                .zip(&expected)
            {
                assert_eq!(wire.prevout(), expected.outpoint());
                assert_eq!(wire.sequence(), u32::MAX);
                assert_eq!(wire.script_sig(), &());
                assert_eq!(record.body().0, expected.body().0);
                let (outpoint, coin) = spent.next().unwrap();
                assert_eq!(outpoint, expected.outpoint());
                assert_eq!(coin, expected.coin());
            }
            assert_eq!(spent.len(), 0);
            assert!(spent.next().is_none());
            let legacy = bundle.authorization.spent_outputs().collect::<Vec<_>>();
            for (index, (outpoint, _)) in legacy.iter().enumerate() {
                assert_eq!(*outpoint, legacy_input(index as u32).1.outpoint());
            }
        }
    }

    #[test]
    fn trait_object_signers_reach_sized_signer_bounds() {
        fn requires_sized<S: PqSigner>(
            signer: &S,
            requests: &[PqSigningRequest],
        ) -> Result<PqSigningOutcome, S::Error> {
            signer.sign(requests)
        }

        let direct = NoPqKeys.sign(&[]);
        let borrowed: &dyn PqSigner<Error = Infallible> = &NoPqKeys;
        let boxed: Box<dyn PqSigner<Error = Infallible>> = Box::new(NoPqKeys);
        assert_eq!(requires_sized(&borrowed, &[]), direct);
        assert_eq!(requires_sized(&boxed, &[]), direct);
    }

    #[test]
    fn held_keys_defaults_to_none_and_reaches_through_references_and_boxes() {
        /// A signer that holds the key `self.0`, and signs nothing.
        struct HoldsOne(pq::bonsai::PublicKey);

        impl PqSigner for HoldsOne {
            type Error = Infallible;

            fn sign(&self, _: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
                Ok(PqSigningOutcome::MissingKey(0))
            }

            fn held_keys(
                &self,
                candidates: &[pq::bonsai::PublicKey],
            ) -> Result<Vec<pq::bonsai::PublicKey>, Self::Error> {
                Ok(candidates
                    .iter()
                    .filter(|candidate| **candidate == self.0)
                    .copied()
                    .collect())
            }
        }

        let key = |id| pq::bonsai::PublicKey::from_array([id; pq::bonsai::PUBLIC_KEY_BYTES]);
        let exp_held = vec![key(1)];
        let candidates = [key(2), key(1)];
        let borrowed: &dyn PqSigner<Error = Infallible> = &HoldsOne(key(1));
        let boxed: Box<dyn PqSigner<Error = Infallible>> = Box::new(HoldsOne(key(1)));

        let default_held = NoPqKeys.held_keys(&candidates);
        let borrowed_held = (&borrowed).held_keys(&candidates);
        let boxed_held = boxed.held_keys(&candidates);

        assert_eq!(default_held, Ok(vec![]));
        assert_eq!(borrowed_held, Ok(exp_held.clone()));
        assert_eq!(boxed_held, Ok(exp_held));
    }

    #[test]
    fn output_only_signing_preserves_pq_outputs_without_callbacks() {
        let mut builder = TransparentBuilder::<u64>::empty();
        let expected = outputs();
        for output in expected.clone() {
            builder.add_pq_output(output);
        }
        let bundle = builder.build().unwrap();
        let signing_set = TransparentSigningSet::new();
        let signer: &dyn PqSigner<Error = Infallible> = &NoPqKeys;
        let direct = bundle
            .clone()
            .apply_signatures(|_| panic!("no inputs to hash"), &signing_set, signer)
            .unwrap();
        assert_eq!(direct.pq_outputs(), &expected);
        let fallible = bundle
            .clone()
            .try_apply_signatures::<_, _, Error>(
                |_| panic!("no inputs to hash"),
                &signing_set,
                signer,
            )
            .unwrap();
        assert_eq!(fallible.pq_outputs(), &expected);
        #[cfg(feature = "transparent-inputs")]
        {
            let staged = bundle
                .prepare_transparent_signatures(|_| panic!("no inputs to hash"))
                .unwrap()
                .append_external_signatures(&[])
                .unwrap()
                .finalize_signatures()
                .unwrap();
            assert!(staged.vin().is_empty());
            assert_eq!(staged.pq_outputs(), &expected);
        }
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn legacy_signing_preserves_pq_outputs_direct_and_staged() {
        let mut builder = TransparentBuilder::empty();
        let (key, input) = legacy_input(0);
        builder.add_input(input);
        builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();
        let expected = outputs();
        for output in expected.clone() {
            builder.add_pq_output(output);
        }
        let bundle = builder.build().unwrap();
        let mut keys = TransparentSigningSet::new();
        keys.add_key(key);
        let digest = [42; 32];
        let direct = bundle
            .clone()
            .apply_signatures(|_| digest, &keys, &NoPqKeys)
            .unwrap();
        let fallible = bundle
            .clone()
            .try_apply_signatures::<_, _, Error>(|_| Ok(digest), &keys, &NoPqKeys)
            .unwrap();
        let signature = secp256k1::ecdsa::sign(Message::from_digest(digest), &key);
        let staged = bundle
            .prepare_transparent_signatures(|_| digest)
            .unwrap()
            .append_external_signatures(&[signature])
            .unwrap()
            .finalize_signatures()
            .unwrap();
        for signed in [direct, fallible, staged] {
            assert_eq!(signed.pq_outputs(), &expected);
            assert_eq!(signed.vout().len(), 1);
            assert_eq!(signed.vin().len(), 1);
            assert!(!signed.vin()[0].script_sig().0.0.is_empty());
        }
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn fallible_signing_propagates_callback_error() {
        let mut builder = TransparentBuilder::empty();
        let (key, input) = legacy_input(0);
        builder.add_input(input);
        let mut keys = TransparentSigningSet::new();
        keys.add_key(key);
        assert!(matches!(
            builder.build().unwrap().try_apply_signatures(
                |_| Err(Error::InvalidAmount),
                &keys,
                &NoPqKeys
            ),
            Err(Error::InvalidAmount)
        ));
    }

    #[test]
    fn signers_reject_unsignable_pq_inputs_before_hashing() {
        for legacy_input in [false, true] {
            let mut builder = TransparentBuilder::<u64>::empty();
            #[cfg(feature = "transparent-inputs")]
            {
                builder.add_pq_input(pq_input(0));
                if legacy_input {
                    builder.add_input(self::legacy_input(0).1);
                }
            }
            #[cfg(not(feature = "transparent-inputs"))]
            let _ = legacy_input;
            builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();
            let bundle = builder.build().unwrap();
            #[cfg(not(feature = "transparent-inputs"))]
            let bundle = {
                let mut bundle = bundle;
                bundle
                    .pq_vin
                    .push(pq::Input::new(OutPoint::fake(), (), u32::MAX).unwrap());
                bundle
            };
            // With records, the body is not a single-key body; without them, there is no
            // record for the wire input.
            #[cfg(feature = "transparent-inputs")]
            let expected = Error::UnsupportedScript;
            #[cfg(not(feature = "transparent-inputs"))]
            let expected = Error::InputCountMismatch;
            assert_signers_reject_pq_inputs(bundle, expected);
        }
    }

    #[test]
    fn signing_rejects_wire_pq_inputs_without_retained_records() {
        let mut builder = TransparentBuilder::<u64>::empty();
        builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();
        let mut bundle = builder.build().unwrap();
        bundle
            .pq_vin
            .push(pq::Input::new(OutPoint::fake(), (), u32::MAX).unwrap());
        assert_signers_reject_pq_inputs(bundle, Error::InputCountMismatch);
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn signing_rejects_retained_pq_records_if_wire_inputs_are_removed() {
        let mut builder = TransparentBuilder::empty();
        builder.add_pq_input(pq_input(0));
        let mut bundle = builder.build().unwrap();
        bundle.pq_vin.clear();
        assert_signers_reject_pq_inputs(bundle, Error::InputCountMismatch);
    }

    /// Asserts that direct signing rejects `bundle` with `expected`, and staged signing with
    /// [`Error::UnsupportedPq`], before either hashes an input.
    fn assert_signers_reject_pq_inputs(bundle: Bundle<Unauthorized<u64>, u64>, expected: Error) {
        let keys = TransparentSigningSet::new();
        assert_eq!(
            bundle
                .clone()
                .apply_signatures(|_| panic!("must not hash"), &keys, &NoPqKeys)
                .err()
                .as_ref(),
            Some(&expected)
        );
        assert_eq!(
            bundle
                .clone()
                .try_apply_signatures::<_, _, Error>(|_| panic!("must not hash"), &keys, &NoPqKeys)
                .err()
                .as_ref(),
            Some(&expected)
        );
        #[cfg(feature = "transparent-inputs")]
        assert!(matches!(
            bundle.prepare_transparent_signatures(|_| panic!("must not hash")),
            Err(Error::UnsupportedPq)
        ));
    }

    #[test]
    fn pczt_accepts_empty_and_legacy_bundles() {
        assert!(
            TransparentBuilder::<u64>::empty()
                .build_for_pczt()
                .unwrap()
                .is_none()
        );
        let mut builder = TransparentBuilder::empty();
        builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();
        #[cfg(feature = "transparent-inputs")]
        builder.add_input(legacy_input(0).1);
        let bundle = builder.build_for_pczt().unwrap().unwrap();
        assert_eq!(bundle.outputs.len(), 1);
        assert_eq!(bundle.outputs[0].value, LEGACY_VALUE);
        #[cfg(feature = "transparent-inputs")]
        assert_eq!(bundle.inputs.len(), 1);
        #[cfg(not(feature = "transparent-inputs"))]
        assert!(bundle.inputs.is_empty());
    }

    #[test]
    fn pczt_rejects_pq_outputs_with_or_without_legacy_data() {
        for legacy_output in [false, true] {
            let mut builder = TransparentBuilder::empty();
            if legacy_output {
                builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();
            }
            builder.add_pq_output(outputs()[0].clone());
            assert!(matches!(
                builder.build_for_pczt(),
                Err(Error::UnsupportedPcztPqScheme(UNKNOWN_SCHEME))
            ));
        }
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn pczt_rejects_pq_inputs_with_or_without_other_data() {
        for other_data in [false, true] {
            let mut builder = TransparentBuilder::empty();
            builder.add_pq_input(pq_input(0));
            if other_data {
                builder.add_input(legacy_input(0).1);
                builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();
                builder.add_pq_output(outputs()[0].clone());
            }
            assert!(matches!(
                builder.build_for_pczt(),
                Err(Error::UnsupportedPcztPqScheme(UNKNOWN_SCHEME))
            ));
        }
    }

    #[test]
    fn pczt_preserves_pq_outputs_and_legacy_output_order() {
        let mut builder = TransparentBuilder::empty();
        let pq_output = pq::Output::new(
            PQ_VALUES[0],
            pq::Scheme::BONSAI,
            pq::Commitment::from_bytes([3; pq::COMMITMENT_BYTES]),
        );
        builder.add_pq_output(pq_output.clone());
        builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();
        builder.add_pq_output(pq_output.clone());
        let bundle = builder.build_for_pczt().unwrap().unwrap();
        assert_eq!(bundle.outputs.len(), 1);
        assert_eq!(bundle.outputs[0].value, LEGACY_VALUE);
        assert_eq!(bundle.pq_outputs.len(), 2);
        for output in &bundle.pq_outputs {
            assert_eq!(output.value, pq_output.value());
            assert_eq!(output.format, pq::Format::V0);
            assert_eq!(output.scheme, pq::Scheme::BONSAI);
            assert_eq!(output.commitment, *pq_output.commitment());
            assert!(output.body.is_none());
        }
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn pczt_preserves_spent_pq_coins_and_bodies_in_independent_order() {
        let mut builder = TransparentBuilder::empty();
        let first = pq::Output::new(
            PQ_VALUES[0],
            pq::Scheme::BONSAI,
            pq::Commitment::from_body(&[0]),
        );
        let second = pq::Output::new(
            PQ_VALUES[1],
            pq::Scheme::BONSAI,
            pq::Commitment::from_body(&[0, 0]),
        );
        let expected = [
            PqInputInfo::from_parts(OutPoint::new([2; 32], 1), first, script::Code(vec![0]))
                .unwrap(),
            PqInputInfo::from_parts(OutPoint::new([3; 32], 0), second, script::Code(vec![0, 0]))
                .unwrap(),
        ];
        for input in &expected {
            builder.add_pq_input(input.clone());
        }
        builder.add_input(legacy_input(0).1);
        let bundle = builder.build_for_pczt().unwrap().unwrap();
        assert_eq!(bundle.inputs.len(), 1);
        assert_eq!(bundle.pq_inputs.len(), expected.len());
        for (input, info) in bundle.pq_inputs.iter().zip(&expected) {
            assert_eq!(input.prevout_txid, *info.outpoint().hash());
            assert_eq!(input.prevout_index, info.outpoint().n());
            assert_eq!(input.sequence, None);
            assert_eq!(input.value, info.coin().value());
            assert_eq!(input.format, pq::Format::V0);
            assert_eq!(input.scheme, info.coin().scheme());
            assert_eq!(input.commitment, *info.coin().commitment());
            assert_eq!(input.body.as_ref().unwrap(), &info.body().0);
            assert!(input.input_script.is_none());
        }
    }

    /// Signing PQ inputs through a [`PqSigner`](super::PqSigner).
    #[cfg(feature = "transparent-inputs")]
    mod signing {
        use alloc::{vec, vec::Vec};
        use core::cell::{Cell, RefCell};

        use secp256k1::Message;
        use zcash_script::{
            opcode::{Operation, push_value::SmallValue},
            script,
        };
        use zpq_blake2_160::{KeyMode, SigningKey};

        use super::{LEGACY_VALUE, RECIPIENT, legacy_input};
        use crate::{
            address::Script,
            builder::{
                Error, PqInputInfo, PqSigner, PqSigningOutcome, PqSigningRequest,
                TransparentBuilder, TransparentSigningSet, construct_script_sig,
            },
            bundle::{
                Authorized, Bundle, OutPoint,
                pq::{self, SIGNING_CONTEXT, bonsai},
            },
            sighash::SignableTransparentInput,
        };

        /// The value of each PQ coin that the tests spend. Its value is arbitrary.
        const PQ_VALUE: u64 = 7;
        /// The signature digest that the tests give a legacy input.
        const LEGACY_DIGEST: [u8; 32] = [0x11; 32];

        /// The signature digest that the tests give the PQ input at `index`.
        fn pq_digest(index: usize) -> [u8; 32] {
            [0x20 + u8::try_from(index).unwrap(); 32]
        }

        /// A Bonsai key determined by `seed`.
        fn bonsai_key(seed: u8) -> SigningKey {
            SigningKey::from_seed(
                KeyMode::Regular,
                &mut [seed; 40],
                [seed.wrapping_add(1); 20],
            )
        }

        fn public_key(key: &SigningKey) -> bonsai::PublicKey {
            bonsai::PublicKey::from_array(key.public_key())
        }

        /// A record of a PQ input at `index` that spends `key`'s single-key body under
        /// `scheme`.
        fn single_key_input(index: u32, key: &SigningKey, scheme: pq::Scheme) -> PqInputInfo<u64> {
            let body = public_key(key).single_key_body();
            let coin = pq::Output::new(PQ_VALUE, scheme, pq::Commitment::from_body(&body));
            PqInputInfo::from_parts(
                OutPoint::new([2; 32], index),
                coin,
                script::Code(body.to_vec()),
            )
            .unwrap()
        }

        /// A failure of [`FailingSigner`].
        #[derive(Debug, PartialEq, Eq)]
        struct SignerFailure;

        /// The error type of the tests' signing calls.
        #[derive(Debug, PartialEq, Eq)]
        enum TestError {
            Builder(Error),
            Signer(SignerFailure),
        }

        impl From<Error> for TestError {
            fn from(e: Error) -> Self {
                Self::Builder(e)
            }
        }

        impl From<SignerFailure> for TestError {
            fn from(e: SignerFailure) -> Self {
                Self::Signer(e)
            }
        }

        /// A Bonsai signature of `signature_digest` made with `key`.
        fn bonsai_signature(key: &SigningKey, signature_digest: &[u8; 32]) -> bonsai::Signature {
            bonsai::Signature::from_bytes(&key.sign(signature_digest, SIGNING_CONTEXT).unwrap())
                .unwrap()
        }

        /// A signer holding Bonsai keys. It records the public keys of the requests of each
        /// call, and counts the signatures that it makes.
        struct KeySigner {
            keys: Vec<SigningKey>,
            calls: RefCell<Vec<Vec<bonsai::PublicKey>>>,
            signatures_made: Cell<usize>,
        }

        impl KeySigner {
            fn new(keys: Vec<SigningKey>) -> Self {
                Self {
                    keys,
                    calls: RefCell::new(vec![]),
                    signatures_made: Cell::new(0),
                }
            }
        }

        impl PqSigner for KeySigner {
            type Error = SignerFailure;

            fn sign(
                &self,
                requests: &[PqSigningRequest],
            ) -> Result<PqSigningOutcome, SignerFailure> {
                self.calls.borrow_mut().push(
                    requests
                        .iter()
                        .map(|request| *request.public_key())
                        .collect(),
                );
                let keys = requests
                    .iter()
                    .enumerate()
                    .map(|(position, request)| {
                        self.keys
                            .iter()
                            .find(|key| key.public_key() == *request.public_key().as_bytes())
                            .ok_or(position)
                    })
                    .collect::<Result<Vec<_>, _>>();
                Ok(match keys {
                    Err(position) => PqSigningOutcome::MissingKey(position),
                    Ok(keys) => PqSigningOutcome::Signed(
                        requests
                            .iter()
                            .zip(keys)
                            .map(|(request, key)| {
                                self.signatures_made.set(self.signatures_made.get() + 1);
                                bonsai_signature(key, request.signature_digest())
                            })
                            .collect(),
                    ),
                })
            }
        }

        /// A signer that fails on every call.
        struct FailingSigner;

        impl PqSigner for FailingSigner {
            type Error = SignerFailure;

            fn sign(&self, _: &[PqSigningRequest]) -> Result<PqSigningOutcome, SignerFailure> {
                Err(SignerFailure)
            }
        }

        /// A signer that returns no signatures, whatever the requests are.
        struct NoSignaturesSigner;

        impl PqSigner for NoSignaturesSigner {
            type Error = SignerFailure;

            fn sign(&self, _: &[PqSigningRequest]) -> Result<PqSigningOutcome, SignerFailure> {
                Ok(PqSigningOutcome::Signed(vec![]))
            }
        }

        /// The sighash callback of the tests: [`LEGACY_DIGEST`] for every legacy input,
        /// and [`pq_digest`] of its index for a PQ input.
        fn digests(input: SignableTransparentInput<'_, u64>) -> Result<[u8; 32], TestError> {
            Ok(match input {
                SignableTransparentInput::Legacy(_) => LEGACY_DIGEST,
                SignableTransparentInput::Pq(input) => pq_digest(*input.index()),
            })
        }

        /// The input script of `key`'s single-key spend of a coin with signature digest
        /// `digest`. Bonsai signing is deterministic, so this is the only correct one.
        fn expected_script_sig(key: &SigningKey, digest: &[u8; 32]) -> Script {
            pq::input_script(
                &[&key.sign(digest, SIGNING_CONTEXT).unwrap()],
                &script::Code(public_key(key).single_key_body().to_vec()),
            )
            .unwrap()
        }

        fn sign(
            builder: TransparentBuilder<u64>,
            signing_set: &TransparentSigningSet,
            signer: &dyn PqSigner<Error = SignerFailure>,
        ) -> Result<Bundle<Authorized, u64>, TestError> {
            builder
                .build()
                .unwrap()
                .try_apply_signatures(digests, signing_set, signer)
        }

        #[test]
        fn legacy_and_pq_inputs_each_sign_their_own_digest() {
            let (legacy_key, legacy) = legacy_input(0);
            let pq_key = bonsai_key(1);
            let mut builder = TransparentBuilder::empty();
            builder.add_input(legacy.clone());
            builder.add_pq_input(single_key_input(0, &pq_key, pq::Scheme::BONSAI));
            builder.add_output(&RECIPIENT, LEGACY_VALUE).unwrap();
            let mut signing_set = TransparentSigningSet::new();
            let legacy_pubkey = signing_set.add_key(legacy_key);

            let signed = sign(builder, &signing_set, &KeySigner::new(vec![pq_key])).unwrap();

            let legacy_signature =
                secp256k1::ecdsa::sign(Message::from_digest(LEGACY_DIGEST), &legacy_key);
            assert_eq!(
                signed.vin()[0].script_sig(),
                &Script::from(construct_script_sig(&legacy_signature, &legacy_pubkey))
            );
            assert_eq!(
                signed.pq_inputs()[0].script_sig(),
                &expected_script_sig(&bonsai_key(1), &pq_digest(0))
            );
            assert_eq!(signed.pq_inputs()[0].prevout(), &OutPoint::new([2; 32], 0));
            // Each signature verifies against its own input's digest.
            assert!(
                secp256k1::ecdsa::verify(
                    &legacy_signature,
                    Message::from_digest(LEGACY_DIGEST),
                    &legacy_pubkey
                )
                .is_ok()
            );
            #[cfg(feature = "pq-verification")]
            assert_eq!(
                single_key_input(0, &bonsai_key(1), pq::Scheme::BONSAI)
                    .coin()
                    .verify_spend(
                        signed.pq_inputs()[0].script_sig(),
                        &pq::verification::BonsaiSignatureChecker::new(
                            pq_digest(0),
                            0,
                            signed.pq_inputs()[0].sequence(),
                        ),
                    ),
                Ok(())
            );
        }

        #[test]
        fn pq_sighash_requests_carry_the_pq_list_index() {
            let keys = [bonsai_key(1), bonsai_key(2)];
            let mut builder = TransparentBuilder::empty();
            let mut signing_set = TransparentSigningSet::new();
            for index in 0..2 {
                let (key, legacy) = legacy_input(index);
                builder.add_input(legacy);
                signing_set.add_key(key);
                builder.add_pq_input(single_key_input(
                    index,
                    &keys[index as usize],
                    pq::Scheme::BONSAI,
                ));
            }
            let requests = RefCell::new(vec![]);
            let signed = builder
                .build()
                .unwrap()
                .try_apply_signatures(
                    |input| {
                        let request = match &input {
                            SignableTransparentInput::Legacy(input) => (false, *input.index()),
                            SignableTransparentInput::Pq(input) => {
                                assert_eq!(input.coin().value(), PQ_VALUE);
                                (true, *input.index())
                            }
                        };
                        requests.borrow_mut().push(request);
                        digests(input)
                    },
                    &signing_set,
                    &KeySigner::new(vec![bonsai_key(1), bonsai_key(2)]),
                )
                .unwrap();
            assert_eq!(
                requests.into_inner(),
                [(false, 0), (false, 1), (true, 0), (true, 1)]
            );
            for (index, key) in keys.iter().enumerate() {
                assert_eq!(
                    signed.pq_inputs()[index].script_sig(),
                    &expected_script_sig(key, &pq_digest(index))
                );
            }
        }

        #[cfg(feature = "pq-verification")]
        #[test]
        fn a_signed_single_key_spend_verifies() {
            let key = bonsai_key(1);
            let input = single_key_input(0, &key, pq::Scheme::BONSAI);
            let mut builder = TransparentBuilder::empty();
            builder.add_pq_input(input.clone());
            let signed = sign(
                builder,
                &TransparentSigningSet::new(),
                &KeySigner::new(vec![key]),
            )
            .unwrap();
            let pq_input = &signed.pq_inputs()[0];
            assert_eq!(
                input.coin().verify_spend(
                    pq_input.script_sig(),
                    &pq::verification::BonsaiSignatureChecker::new(
                        pq_digest(0),
                        0,
                        pq_input.sequence(),
                    ),
                ),
                Ok(())
            );
        }

        #[test]
        fn signing_rejects_a_pq_input_that_is_not_a_single_key_bonsai_spend() {
            let key = bonsai_key(1);
            // A Bonsai coin whose body has two keys, so only the body is unsupported.
            let not_single_key = {
                let single = public_key(&key).single_key_body();
                let mut body = [single, single].concat();
                *body.last_mut().unwrap() = zcash_script::pq::OP_CHECKPQSIGADD;
                // Require both signatures.
                body.extend_from_slice(&[SmallValue::OP_2 as u8, Operation::OP_NUMEQUAL as u8]);
                let coin = pq::Output::new(
                    PQ_VALUE,
                    pq::Scheme::BONSAI,
                    pq::Commitment::from_body(&body),
                );
                PqInputInfo::from_parts(OutPoint::new([2; 32], 0), coin, script::Code(body))
                    .unwrap()
            };
            let not_bonsai = single_key_input(1, &key, pq::Scheme::from_byte(u8::MAX));
            for input in [not_single_key, not_bonsai] {
                let mut builder = TransparentBuilder::empty();
                builder.add_pq_input(input);
                let signer = KeySigner::new(vec![bonsai_key(1)]);
                assert_eq!(
                    builder.build().unwrap().try_apply_signatures(
                        |_| -> Result<_, TestError> { panic!("must not hash") },
                        &TransparentSigningSet::new(),
                        &signer,
                    ),
                    Err(TestError::Builder(Error::UnsupportedScript))
                );
                assert!(signer.calls.borrow().is_empty());
            }
        }

        #[test]
        fn signing_rejects_a_pq_input_whose_outpoint_differs_from_its_record() {
            let mut builder = TransparentBuilder::empty();
            builder.add_pq_input(single_key_input(0, &bonsai_key(1), pq::Scheme::BONSAI));
            let mut bundle = builder.build().unwrap();
            bundle.pq_vin[0] = pq::Input::new(OutPoint::new([9; 32], 0), (), u32::MAX).unwrap();
            let signer = KeySigner::new(vec![bonsai_key(1)]);
            assert_eq!(
                bundle.try_apply_signatures(
                    |_| -> Result<_, TestError> { panic!("must not hash") },
                    &TransparentSigningSet::new(),
                    &signer,
                ),
                Err(TestError::Builder(Error::PqInputOutpointMismatch {
                    index: 0
                }))
            );
            assert!(signer.calls.borrow().is_empty());
        }

        /// A signer that signs every request with one fixed key.
        #[cfg(feature = "pq-verification")]
        struct WrongKeySigner(SigningKey);

        #[cfg(feature = "pq-verification")]
        impl PqSigner for WrongKeySigner {
            type Error = SignerFailure;

            fn sign(
                &self,
                requests: &[PqSigningRequest],
            ) -> Result<PqSigningOutcome, SignerFailure> {
                Ok(PqSigningOutcome::Signed(
                    requests
                        .iter()
                        .map(|request| bonsai_signature(&self.0, request.signature_digest()))
                        .collect(),
                ))
            }
        }

        #[cfg(feature = "pq-verification")]
        #[test]
        fn signing_rejects_a_signature_that_does_not_verify() {
            let mut builder = TransparentBuilder::empty();
            builder.add_pq_input(single_key_input(0, &bonsai_key(1), pq::Scheme::BONSAI));
            assert_eq!(
                sign(
                    builder,
                    &TransparentSigningSet::new(),
                    &WrongKeySigner(bonsai_key(2))
                ),
                Err(TestError::Builder(Error::InvalidPqSignature { index: 0 }))
            );
        }

        #[test]
        fn signing_reports_a_missing_pq_key() {
            let mut builder = TransparentBuilder::empty();
            builder.add_pq_input(single_key_input(0, &bonsai_key(1), pq::Scheme::BONSAI));
            let signer = KeySigner::new(vec![bonsai_key(2)]);
            assert_eq!(
                sign(builder, &TransparentSigningSet::new(), &signer),
                Err(TestError::Builder(Error::MissingSigningKey))
            );
            assert_eq!(*signer.calls.borrow(), [vec![public_key(&bonsai_key(1))]]);
        }

        #[test]
        fn a_missing_pq_key_costs_no_pq_signature() {
            let (held, missing) = (bonsai_key(1), bonsai_key(2));
            let mut builder = TransparentBuilder::empty();
            builder.add_pq_input(single_key_input(0, &held, pq::Scheme::BONSAI));
            builder.add_pq_input(single_key_input(1, &missing, pq::Scheme::BONSAI));
            let signer = KeySigner::new(vec![bonsai_key(1)]);
            assert_eq!(
                sign(builder, &TransparentSigningSet::new(), &signer),
                Err(TestError::Builder(Error::MissingSigningKey))
            );
            assert_eq!(
                *signer.calls.borrow(),
                [vec![public_key(&held), public_key(&missing)]]
            );
            assert_eq!(signer.signatures_made.get(), 0);
        }

        #[test]
        fn two_pq_inputs_of_one_key_are_signed_in_one_call() {
            let key = bonsai_key(1);
            let inputs = [0, 1].map(|index| single_key_input(index, &key, pq::Scheme::BONSAI));
            let mut builder = TransparentBuilder::empty();
            for input in &inputs {
                builder.add_pq_input(input.clone());
            }
            let signer = KeySigner::new(vec![bonsai_key(1)]);
            let signed = sign(builder, &TransparentSigningSet::new(), &signer).unwrap();
            assert_eq!(
                *signer.calls.borrow(),
                [vec![public_key(&key), public_key(&key)]]
            );
            assert_eq!(signer.signatures_made.get(), inputs.len());
            for (index, pq_input) in signed.pq_inputs().iter().enumerate() {
                assert_eq!(
                    pq_input.script_sig(),
                    &expected_script_sig(&key, &pq_digest(index))
                );
                #[cfg(feature = "pq-verification")]
                assert_eq!(
                    inputs[index].coin().verify_spend(
                        pq_input.script_sig(),
                        &pq::verification::BonsaiSignatureChecker::new(
                            pq_digest(index),
                            0,
                            pq_input.sequence(),
                        ),
                    ),
                    Ok(())
                );
            }
        }

        #[test]
        fn signing_rejects_a_wrong_number_of_signatures() {
            let mut builder = TransparentBuilder::empty();
            builder.add_pq_input(single_key_input(0, &bonsai_key(1), pq::Scheme::BONSAI));
            assert_eq!(
                sign(builder, &TransparentSigningSet::new(), &NoSignaturesSigner),
                Err(TestError::Builder(Error::PqSignatureCountMismatch {
                    expected: 1,
                    actual: 0
                }))
            );
        }

        #[test]
        fn a_bundle_without_pq_inputs_makes_no_signer_call() {
            let (legacy_key, legacy) = legacy_input(0);
            let mut builder = TransparentBuilder::empty();
            builder.add_input(legacy);
            let mut signing_set = TransparentSigningSet::new();
            signing_set.add_key(legacy_key);
            let signer = KeySigner::new(vec![]);
            assert!(sign(builder, &signing_set, &signer).is_ok());
            assert!(signer.calls.borrow().is_empty());
        }

        #[test]
        fn signing_converts_a_signer_failure() {
            let mut builder = TransparentBuilder::empty();
            builder.add_pq_input(single_key_input(0, &bonsai_key(1), pq::Scheme::BONSAI));
            assert_eq!(
                sign(builder, &TransparentSigningSet::new(), &FailingSigner),
                Err(TestError::Signer(SignerFailure))
            );
        }

        #[test]
        fn a_missing_legacy_key_costs_no_pq_signature() {
            let (_, legacy) = legacy_input(0);
            let mut builder = TransparentBuilder::empty();
            builder.add_input(legacy);
            builder.add_pq_input(single_key_input(0, &bonsai_key(1), pq::Scheme::BONSAI));
            let signer = KeySigner::new(vec![bonsai_key(1)]);
            assert_eq!(
                sign(builder, &TransparentSigningSet::new(), &signer),
                Err(TestError::Builder(Error::MissingSigningKey))
            );
            assert!(signer.calls.borrow().is_empty());
        }

        #[test]
        fn staged_signing_still_rejects_pq_inputs() {
            let mut builder = TransparentBuilder::empty();
            builder.add_pq_input(single_key_input(0, &bonsai_key(1), pq::Scheme::BONSAI));
            assert!(matches!(
                builder
                    .build()
                    .unwrap()
                    .prepare_transparent_signatures(|_| panic!("must not hash")),
                Err(Error::UnsupportedPq)
            ));
        }
    }
}

#[cfg(all(test, feature = "std", feature = "transparent-inputs"))]
mod tests {
    use std::vec::Vec;

    use super::{
        Error, NoPqKeys, OutPoint, SignableInput, TransparentBuilder, TransparentSigningSet, TxIn,
        TxOut,
    };
    use crate::{address::TransparentAddress, sighash::SignableTransparentInput};
    use secp256k1::{Message, SecretKey};

    /// Adapts a sighash callback for legacy inputs to one for every input, for a bundle
    /// without PQ inputs.
    fn legacy_only<V, T>(
        calculate_sighash: impl Fn(SignableInput<'_, V>) -> T,
    ) -> impl Fn(SignableTransparentInput<'_, V>) -> T {
        move |input| match input {
            SignableTransparentInput::Legacy(input) => calculate_sighash(input),
            SignableTransparentInput::Pq(_) => panic!("the bundle has no PQ inputs"),
        }
    }

    /// The pubkey hash of the P2PKH address that the tests pay. Its value is arbitrary.
    const RECIPIENT_PUBKEY_HASH: [u8; 20] = [0x11; 20];

    /// The value of each coin that the tests spend. Its value is arbitrary.
    const INPUT_VALUE: u64 = 10_000;

    /// The value of the output that the tests create. Its value is arbitrary.
    const OUTPUT_VALUE: u64 = 5_000;

    // Helper that takes a key to create distinct inputs.
    fn new_p2pkh_spend_with_key(
        key_bytes: [u8; 32],
    ) -> (SecretKey, secp256k1::PublicKey, TxOut<u64>, OutPoint) {
        let sk = SecretKey::from_secret_bytes(key_bytes).expect("32 bytes is a valid secret key");
        let pk = secp256k1::PublicKey::from_secret_key(&sk);

        let taddr = TransparentAddress::PublicKeyHash(crate::util::hash160::hash(&pk.serialize()));

        let txout = TxOut::new(INPUT_VALUE, taddr.script().into());

        let txid = [0u8; 32]; // Dummy txid
        let outpoint = OutPoint::new(txid, 0);

        (sk, pk, txout, outpoint)
    }

    #[test]
    fn signing_rejects_mutated_input_lists_before_callbacks() {
        let mut keys = TransparentSigningSet::new();
        let (sk, pk, coin, utxo) = new_p2pkh_spend_with_key([1; 32]);
        keys.add_key(sk);
        let mut builder = TransparentBuilder::empty();
        builder.add_p2pkh_input(pk, utxo, coin.clone()).unwrap();
        builder
            .add_p2pkh_input(pk, OutPoint::new([1; 32], 0), coin)
            .unwrap();
        let bundle = builder.build().unwrap();

        let mut removed = bundle.clone();
        removed.vin.pop().unwrap();
        let mut added = bundle.clone();
        added.vin.push(bundle.vin[0].clone());
        let mut reordered = bundle;
        reordered.vin.swap(0, 1);
        for (invalid, expected) in [
            (removed, Error::InputCountMismatch),
            (added, Error::InputCountMismatch),
            (reordered, Error::InputOutpointMismatch { index: 0 }),
        ] {
            let callback = |_: SignableInput<'_, u64>| panic!("invalid inputs must not be signed");
            assert_eq!(
                invalid
                    .clone()
                    .apply_signatures(legacy_only(callback), &keys, &NoPqKeys)
                    .err()
                    .as_ref(),
                Some(&expected),
            );
            assert_eq!(
                invalid
                    .clone()
                    .try_apply_signatures::<_, _, Error>(
                        |_| panic!("must not hash"),
                        &keys,
                        &NoPqKeys
                    )
                    .err()
                    .as_ref(),
                Some(&expected),
            );
            let staged_error = invalid.prepare_transparent_signatures(callback).err();
            assert_eq!(staged_error, Some(expected));
        }
    }

    #[test]
    fn signing_uses_the_transaction_input_sequence() {
        const SEQUENCE: u32 = 123;
        let mut keys = TransparentSigningSet::new();
        let (sk, pk, coin, utxo) = new_p2pkh_spend_with_key([1; 32]);
        keys.add_key(sk);
        let mut builder = TransparentBuilder::empty();
        builder.add_p2pkh_input(pk, utxo.clone(), coin).unwrap();
        let mut bundle = builder.build().unwrap();
        bundle.vin[0] = TxIn::from_parts(utxo.clone(), (), SEQUENCE);
        let callback = |input: SignableInput<'_, u64>| {
            assert_eq!(input.prevout(), &utxo);
            assert_eq!(*input.sequence(), SEQUENCE);
            [0; 32]
        };
        let signed = bundle
            .clone()
            .apply_signatures(legacy_only(callback), &keys, &NoPqKeys)
            .unwrap();
        assert_eq!(signed.vin[0].sequence(), SEQUENCE);
        let staged = bundle.prepare_transparent_signatures(callback).unwrap();
        assert_eq!(staged.original_vin_unauthorized[0].sequence(), SEQUENCE);
    }

    #[test]
    fn append_and_finalize_signatures() {
        let taddr = TransparentAddress::PublicKeyHash(RECIPIENT_PUBKEY_HASH);

        // Create two inputs with corresponding secret keys for signing
        let (sk1, pk1, coin1, utxo1) = new_p2pkh_spend_with_key([1; 32]);
        let (sk2, pk2, coin2, utxo2) = new_p2pkh_spend_with_key([2; 32]);

        // Create a builder and add the inputs and a dummy output
        let mut builder = TransparentBuilder::empty();
        builder.add_p2pkh_input(pk1, utxo1, coin1).unwrap();
        builder.add_p2pkh_input(pk2, utxo2, coin2).unwrap();
        builder.add_output(&taddr, OUTPUT_VALUE).unwrap();

        // Build the unauthorized bundle
        let bundle = builder.build().unwrap();

        // This closure will be called by `prepare_transparent_signatures` for each input.
        // For this test, we'll just return a fixed, unique hash for each input.
        let calculate_sighash = |input: SignableInput<u64>| {
            let mut sighash = [0u8; 32];
            // Create a distinct sighash for each input index
            sighash[0] = input.index as u8;
            sighash
        };

        // Prepare the signing context
        let sig_context = bundle
            .prepare_transparent_signatures(calculate_sighash)
            .unwrap();

        let sighash1 = sig_context.sighashes[0];
        let sighash2 = sig_context.sighashes[1];

        // Sign with the corresponding secret keys
        let msg1 = Message::from_digest(sighash1);
        let msg2 = Message::from_digest(sighash2);
        let sig1 = secp256k1::ecdsa::sign(msg1, &sk1);
        let sig2 = secp256k1::ecdsa::sign(msg2, &sk2);

        // Create a batch with the correct signatures
        let signatures_batch = vec![sig1, sig2];

        // Append the external signatures. This should succeed.
        let result = sig_context.append_external_signatures(&signatures_batch);
        assert!(result.is_ok(), "Appending valid signatures failed");

        // Finalize the bundle. This should also succeed as all inputs are signed.
        let final_bundle_result = result.unwrap().finalize_signatures();
        assert!(final_bundle_result.is_ok(), "Finalizing bundle failed");
    }

    #[test]
    fn append_fails_for_unmatched_signature() {
        // Create one input with a known secret key
        let (_sk1, pk1, coin1, utxo1) = new_p2pkh_spend_with_key([1; 32]);
        let mut builder = TransparentBuilder::empty();
        builder.add_p2pkh_input(pk1, utxo1, coin1).unwrap();
        let bundle = builder.build().unwrap();

        // Prepare the signing context
        let calculate_sighash = |input: SignableInput<u64>| [input.index as u8; 32];
        let sig_context = bundle
            .prepare_transparent_signatures(calculate_sighash)
            .unwrap();

        // Create a signature from a different key
        let unrelated_sk_bytes = [2; 32];
        let unrelated_sk = SecretKey::from_secret_bytes(unrelated_sk_bytes).unwrap();

        let sighash = sig_context.sighashes[0];
        let msg = Message::from_digest(sighash);
        let bad_signature = secp256k1::ecdsa::sign(msg, &unrelated_sk);

        // Assert that appending this "bad" signature fails with the correct error
        let result = sig_context.append_external_signatures(&[bad_signature]);
        assert!(matches!(
            result,
            Err(Error::InvalidExternalSignature { sig_index: 0 })
        ));
    }

    #[test]
    fn append_fails_for_ambiguous_signature() {
        // Create one keypair. We will use it to create two identical inputs.
        let (sk, pk, coin, _) = new_p2pkh_spend_with_key([1; 32]);

        // Create two different UTXOs, but they both belong to the same public key and have the same value.
        let utxo1 = OutPoint::new([10; 32], 0);
        let utxo2 = OutPoint::new([20; 32], 1);

        let mut builder = TransparentBuilder::empty();
        // Add the first input associated with pk.
        builder.add_p2pkh_input(pk, utxo1, coin.clone()).unwrap();
        // Add the second, distinct input that is also associated with pk.
        builder.add_p2pkh_input(pk, utxo2, coin).unwrap();

        let bundle = builder.build().unwrap();

        // Prepare the signing context
        // Make both sighashes the same for this test.
        let calculate_sighash = |_input: SignableInput<u64>| [42; 32];
        let sig_context = bundle
            .prepare_transparent_signatures(calculate_sighash)
            .unwrap();

        // Create one signature from the first key that will now appear valid for both inputs
        let sighash = sig_context.sighashes[0]; // Both sighashes are identical ([42; 32])
        let msg = Message::from_digest(sighash);
        let ambiguous_sig = secp256k1::ecdsa::sign(msg, &sk);

        // Assert that appending this one signature fails with DuplicateSignature
        let result = sig_context.append_external_signatures(&[ambiguous_sig]);
        assert!(matches!(result, Err(Error::DuplicateSignature)));
    }

    #[test]
    fn finalize_fails_if_not_all_inputs_are_signed() {
        // Create two distinct inputs that need to be signed.
        let (sk1, pk1, coin1, utxo1) = new_p2pkh_spend_with_key([1; 32]);
        let (_sk2, pk2, coin2, utxo2) = new_p2pkh_spend_with_key([2; 32]);

        let mut builder = TransparentBuilder::empty();
        builder.add_p2pkh_input(pk1, utxo1, coin1).unwrap();
        builder.add_p2pkh_input(pk2, utxo2, coin2).unwrap();
        let bundle = builder.build().unwrap();

        // Prepare the signing context
        let calculate_sighash = |input: SignableInput<u64>| {
            let mut sighash = [0u8; 32];
            sighash[0] = input.index as u8; // A simple, unique sighash for each input
            sighash
        };
        let sig_context = bundle
            .prepare_transparent_signatures(calculate_sighash)
            .unwrap();

        // Create and append a signature for only the first input
        let sighash1 = sig_context.sighashes[0];
        let msg1 = Message::from_digest(sighash1);
        let sig1 = secp256k1::ecdsa::sign(msg1, &sk1);

        // This append operation should succeed, as we are providing one valid signature.
        let result_after_append = sig_context.append_external_signatures(&[sig1]);
        assert!(
            result_after_append.is_ok(),
            "Appending a single valid signature should not fail."
        );
        let partially_signed_context = result_after_append.unwrap();

        // Assert that finalizing the bundle fails.
        // The context is missing a signature for the second input.
        let final_bundle_result = partially_signed_context.finalize_signatures();
        assert!(
            matches!(final_bundle_result, Err(Error::MissingSignatures)),
            "Should fail with MissingSignatures, but got: {final_bundle_result:?}"
        );
    }

    /// Helper to create a 2-of-2 P2SH multisig spend input.
    fn new_p2sh_2of2_spend(
        key_bytes_1: [u8; 32],
        key_bytes_2: [u8; 32],
    ) -> (
        Vec<SecretKey>,
        zcash_script::script::FromChain,
        TxOut<u64>,
        OutPoint,
    ) {
        use zcash_script::pattern::check_multisig;
        use zcash_script::script::{Component, Evaluable, FromChain};

        let sk1 = SecretKey::from_secret_bytes(key_bytes_1).unwrap();
        let sk2 = SecretKey::from_secret_bytes(key_bytes_2).unwrap();
        let pk1 = secp256k1::PublicKey::from_secret_key(&sk1);
        let pk2 = secp256k1::PublicKey::from_secret_key(&sk2);

        // Build a 2-of-2 multisig redeem script
        let redeem_script: FromChain =
            Component(check_multisig(2, &[&pk1.serialize(), &pk2.serialize()], false).unwrap())
                .weaken();

        // Create P2SH address from HASH160(redeem_script)
        let taddr =
            TransparentAddress::ScriptHash(crate::util::hash160::hash(&redeem_script.to_bytes()));

        let txout = TxOut::new(INPUT_VALUE, taddr.script().into());
        let outpoint = OutPoint::new([0u8; 32], 0);

        (vec![sk1, sk2], redeem_script, txout, outpoint)
    }

    #[test]
    fn apply_signatures_p2sh() {
        use super::TransparentSigningSet;

        let taddr = TransparentAddress::PublicKeyHash(RECIPIENT_PUBKEY_HASH);

        let (sks, redeem_script, coin, utxo) = new_p2sh_2of2_spend([1; 32], [2; 32]);

        let mut builder = TransparentBuilder::empty();
        builder.add_p2sh_input(redeem_script, utxo, coin).unwrap();
        builder.add_output(&taddr, OUTPUT_VALUE).unwrap();

        let bundle = builder.build().unwrap();

        // Add both signing keys to the signing set
        let mut signing_set = TransparentSigningSet::new();
        for sk in &sks {
            signing_set.add_key(*sk);
        }

        let calculate_sighash = |input: SignableInput<u64>| {
            let mut sighash = [0u8; 32];
            sighash[0] = input.index as u8;
            sighash
        };

        let result =
            bundle.apply_signatures(legacy_only(calculate_sighash), &signing_set, &NoPqKeys);
        assert!(result.is_ok(), "P2SH apply_signatures failed: {result:?}");
    }

    #[test]
    fn apply_signatures_p2sh_missing_key() {
        use super::TransparentSigningSet;

        let taddr = TransparentAddress::PublicKeyHash(RECIPIENT_PUBKEY_HASH);

        let (sks, redeem_script, coin, utxo) = new_p2sh_2of2_spend([1; 32], [2; 32]);

        let mut builder = TransparentBuilder::empty();
        builder.add_p2sh_input(redeem_script, utxo, coin).unwrap();
        builder.add_output(&taddr, OUTPUT_VALUE).unwrap();

        let bundle = builder.build().unwrap();

        // Only add one signing key (need 2-of-2)
        let mut signing_set = TransparentSigningSet::new();
        signing_set.add_key(sks[0]);

        let calculate_sighash = |input: SignableInput<u64>| {
            let mut sighash = [0u8; 32];
            sighash[0] = input.index as u8;
            sighash
        };

        let result =
            bundle.apply_signatures(legacy_only(calculate_sighash), &signing_set, &NoPqKeys);
        assert!(matches!(result, Err(Error::MissingSigningKey)));
    }
}
