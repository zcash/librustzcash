use alloc::{boxed::Box, vec::Vec};
use core::fmt;

/// Owned ZIP 248 signature hashing.
pub mod v7;
pub use v7::{V7SighashData, V7SignatureSelector};

use ::sapling::bundle::GrothProofBytes;
use ::transparent::{
    bundle::pq,
    sighash::{SighashType, SignableInput as TransparentInput, TransparentAuthorizingContext},
};
use blake2b_simd::Hash as Blake2bHash;
use zcash_protocol::{consensus::NetworkType, value::Zatoshis};

use super::{
    Authorization, TransactionData, TxDigests, TxVersion,
    bytes::V7EffectBundleBytes,
    coinbase::transparent_bundle_is_coinbase,
    sighash_v4::{v4_signature_hash, zip143_digests},
    sighash_v5::{TransparentInputsDigests, v5_signature_hash},
    sighash_v6::v6_signature_hash,
    txid::{TxIdDigester, to_txid_v7},
    zip248::{BundleDigestProvider, BundleId, BundleType, V7DigestError},
};

/// The input or bundle signature for which to compute a transaction digest.
#[derive(Debug)]
pub enum SignableInput<'a> {
    /// A shielded input of a pre-version 7 transaction, which signs a single digest shared
    /// by every shielded bundle and input. This includes the legacy version 4 path.
    ///
    /// Version 7 transactions sign a distinct digest per Spend, action and binding
    /// signature; use `SignableInput::V7` for them.
    Shielded,
    /// A transparent input of a transaction before version 7.
    Transparent(transparent::sighash::SignableInput<'a, Zatoshis>),
    /// A signature of a version 7 transaction.
    V7(V7SignatureContext<'a>),
}

/// The bundle-defined context of a [ZIP 248 variant 0] signature.
///
/// Every variant 0 signature commits to the whole transaction and each spent
/// transparent coin's value and spending conditions; the context additionally identifies the
/// signature's position within its bundle. Binding signatures have an empty context.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
#[derive(Debug)]
pub enum V7SignatureContext<'a> {
    /// The transparent input at the wrapped [`transparent::sighash::SignableInput`]'s
    /// index.
    ///
    /// Digest computation requires `SIGHASH_ALL`. The digest does not commit to
    /// the hash-type byte, so verifiers must also check the byte on each signature.
    Transparent(transparent::sighash::SignableInput<'a, Zatoshis>),
    /// The PQ input at `index` in the independent PQ input list.
    ///
    /// Its spent coin comes from the validated signing context, not from the caller.
    /// The resulting digest is embedded in the PQ protocol's network-separated
    /// signing message; it is not itself the message signed by Bonsai.
    Pq { index: usize },
    /// The Sapling Spend at `index`, which must be its position in the bundle's Spend
    /// vector.
    SaplingSpend { index: usize },
    /// The Sapling binding signature.
    SaplingBinding,
    /// The Orchard action at `index`, which must be its position in the bundle's action
    /// vector.
    OrchardAction { index: usize },
    /// The Orchard binding signature.
    OrchardBinding,
    /// The Ironwood action at `index`, which must be its position in the bundle's action
    /// vector.
    IronwoodAction { index: usize },
    /// The Ironwood binding signature.
    IronwoodBinding,
}

impl<'a> SignableInput<'a> {
    /// Selects the transparent signature context for `version`.
    ///
    /// Version 7 uses the [ZIP 248] variant-0 context; earlier versions use the
    /// legacy transparent context. The signing context is validated when hashed.
    ///
    /// [ZIP 248]: https://zips.z.cash/zip-0248#variant-0-signature-digest
    pub fn transparent(
        version: TxVersion,
        input: transparent::sighash::SignableInput<'a, Zatoshis>,
    ) -> Self {
        if version == TxVersion::V7 {
            return Self::V7(V7SignatureContext::Transparent(input));
        }
        Self::Transparent(input)
    }

    pub fn hash_type(&self) -> u8 {
        match self {
            SignableInput::Shielded => ::transparent::sighash::SIGHASH_ALL,
            SignableInput::Transparent(input) => input.hash_type().encode(),
            SignableInput::V7(V7SignatureContext::Transparent(input)) => input.hash_type().encode(),
            SignableInput::V7(_) => ::transparent::sighash::SIGHASH_ALL,
        }
    }
}

/// A transaction signature digest.
#[derive(Debug)]
pub struct SignatureHash(Blake2bHash);

/// A network-separated format-0 PQ signing message, including its length-prefixed context
/// and transaction signature digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSigningMessage(Vec<u8>);

impl AsRef<[u8]> for PqSigningMessage {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// An error validating a signature request against a precomputed transaction.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SighashError {
    /// The transaction predates Overwinter, whose signature hashes are the earliest supported.
    UnsupportedVersion(TxVersion),
    /// The requested context does not apply to this transaction version.
    ContextVersionMismatch(TxVersion),
    /// No recognized effecting bundle exists for the requested signature.
    MissingBundle(BundleType),
    /// The requested signature index is outside the selected bundle.
    IndexOutOfRange {
        /// The requested bundle.
        bundle_type: BundleType,
        /// The requested index.
        index: usize,
        /// The number of indexed signatures in the bundle.
        count: usize,
    },
    /// The requested V7 signature index cannot be encoded as a two-byte unsigned integer.
    V7IndexOverflow {
        /// The requested bundle.
        bundle_type: BundleType,
        /// The requested index.
        index: usize,
    },
    /// V7 transparent signatures must use `SIGHASH_ALL`.
    UnsupportedV7SighashType(SighashType),
    /// The selected signature's authorizing data does not specify variant 0.
    UnsupportedV7SighashInfo(BundleId),
    /// The transparent hash type is not defined for V5 or V6.
    UndefinedZip244SighashType(SighashType),
    /// `SIGHASH_SINGLE` requires a transparent output at the input's index in V5 and V6.
    MissingSighashSingleOutput {
        /// The transparent input index.
        index: usize,
    },
    /// The transparent input's outpoint, sequence or previous output did not match.
    TransparentInputMismatch {
        /// The index of the input.
        index: usize,
    },
    /// A pre-V7 coinbase transparent input does not have a signature.
    CoinbaseInput,
    /// Transparent previous-output context required by the signature is unavailable.
    MissingTransparentInputContext,
    /// Transparent inputs are opaque or cannot be bound to previous outputs.
    RetainedTransparentInputs,
    /// The legacy signature script exceeds the CompactSize length limit.
    LegacyScriptTooLarge,
}

impl fmt::Display for SighashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(f, "signature hashing does not support {version:?}")
            }
            Self::ContextVersionMismatch(version) => {
                write!(f, "signature context does not apply to {version:?}")
            }
            Self::MissingBundle(bundle) => write!(f, "no signable {bundle:?} bundle"),
            Self::IndexOutOfRange {
                bundle_type,
                index,
                count,
            } => write!(
                f,
                "{bundle_type:?} signature index {index} is out of range for {count} entries"
            ),
            Self::V7IndexOverflow { bundle_type, index } => write!(
                f,
                "{bundle_type:?} signature index {index} exceeds the V7 index encoding"
            ),
            Self::UnsupportedV7SighashType(hash_type) => {
                write!(f, "V7 requires SIGHASH_ALL, not {hash_type:?}")
            }
            Self::UnsupportedV7SighashInfo(bundle) => {
                write!(f, "unsupported sighash information for {bundle:?}")
            }
            Self::UndefinedZip244SighashType(hash_type) => {
                write!(
                    f,
                    "undefined V5/V6 signature hash type {:#04x}",
                    hash_type.encode()
                )
            }
            Self::MissingSighashSingleOutput { index } => {
                write!(
                    f,
                    "SIGHASH_SINGLE input {index} has no corresponding output"
                )
            }
            Self::TransparentInputMismatch { index } => {
                write!(f, "transparent context does not match input {index}")
            }
            Self::CoinbaseInput => f.write_str("a coinbase input has no signature"),
            Self::MissingTransparentInputContext => {
                f.write_str("missing transparent previous-output context")
            }
            Self::RetainedTransparentInputs => {
                f.write_str("cannot sign with unresolved inputs in a retained transparent bundle")
            }
            Self::LegacyScriptTooLarge => {
                f.write_str("legacy signature script exceeds the encoding limit")
            }
        }
    }
}

impl core::error::Error for SighashError {}

impl AsRef<[u8; 32]> for SignatureHash {
    fn as_ref(&self) -> &[u8; 32] {
        self.0.as_ref().try_into().unwrap()
    }
}

/// A transaction, together with the digests over its data that the signature hash of
/// every input of the transaction commits to.
///
/// Computing a value of this type takes time linear in the size of the transaction. Given
/// it, [`PrecomputedSighashData::signature_hash`] computes the signature hash of an input
/// in time independent of the number of inputs and outputs, so computing the signature
/// hashes of all inputs of a transaction takes linear time in total.
#[derive(Debug)]
pub struct PrecomputedSighashData<A: Authorization> {
    tx: TransactionData<A>,
    tx_digests: TxDigests<Blake2bHash>,
    /// The transparent input digests for pre-V7 ZIP 244 transactions.
    transparent_inputs_digests: Option<TransparentInputsDigests>,
    /// V7's shared commitments and signature layout, including retained byte bundles.
    v7: Option<V7SighashData>,
}

impl<TA, SA, A> PrecomputedSighashData<A>
where
    TA: transparent::bundle::Authorization + TransparentAuthorizingContext<Zatoshis>,
    SA: sapling::bundle::Authorization<
            Anchor = jubjub::Base,
            SpendProof = GrothProofBytes,
            OutputProof = GrothProofBytes,
        >,
    A: Authorization<SaplingAuth = SA, TransparentAuth = TA>,
{
    /// Computes the digests for `tx`.
    ///
    /// Returns an error if `provider` cannot resolve an unrecognized bundle's digest,
    /// PQ data is present before V7, or transparent previous-output context is
    /// incomplete, mismatched, or unencodable.
    pub fn new(
        tx: TransactionData<A>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, V7DigestError> {
        if tx.version != TxVersion::V7 && tx.transparent_bundle().is_some_and(|b| b.has_pq()) {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        let tx_digests = match tx.version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                TxDigests::Zip143(zip143_digests(&tx))
            }
            _ => TxDigests::Zip244(tx.digest(TxIdDigester, provider)?),
        };
        let inputs = Self::legacy_input_digests(&tx)?;
        Self::from_tx_digests(tx, tx_digests, inputs)
    }
}

impl<TA, A> PrecomputedSighashData<A>
where
    TA: transparent::bundle::Authorization + TransparentAuthorizingContext<Zatoshis>,
    A: Authorization<TransparentAuth = TA>,
{
    fn legacy_input_digests(
        tx: &TransactionData<A>,
    ) -> Result<Option<TransparentInputsDigests>, V7DigestError> {
        if matches!(
            tx.version,
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4
        ) {
            return Ok(None);
        }
        tx.transparent_bundle()
            .map(|bundle| {
                TransparentInputsDigests::for_bundle(tx.version, bundle, bundle.authorization())
            })
            .transpose()
            .map(Option::flatten)
    }

    /// Computes the digests for `tx`, which must be of version 5 or later.
    ///
    /// Unlike [`PrecomputedSighashData::new`], this does not require the Sapling proofs of
    /// `tx` to be serialized, because [ZIP 244], [ZIP 229] and [ZIP 248] signature hashes do
    /// not commit to them.
    ///
    /// Returns [`Zip244Error::NotZip244`] if `tx` is of version 4 or earlier.
    /// Returns [`Zip244Error::Digest`] if a bundle digest cannot be resolved or
    /// transparent previous-output context is incomplete, mismatched, or unencodable.
    ///
    /// [ZIP 244]: https://zips.z.cash/zip-0244
    /// [ZIP 229]: https://zips.z.cash/zip-0229#transactionidentifiersauthdigestsandsignaturedigests
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    pub fn new_zip244(
        tx: TransactionData<A>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, Zip244Error<A>> {
        match tx.version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                Err(Zip244Error::NotZip244(Box::new(tx)))
            }
            _ => {
                let tx_digests = TxDigests::Zip244(
                    tx.digest(TxIdDigester, provider)
                        .map_err(Zip244Error::Digest)?,
                );
                let inputs = Self::legacy_input_digests(&tx).map_err(Zip244Error::Digest)?;
                Self::from_tx_digests(tx, tx_digests, inputs).map_err(Zip244Error::Digest)
            }
        }
    }
}

impl<A: Authorization> PrecomputedSighashData<A> {
    /// Computes V5 and later signature digests with separate previous-output context.
    ///
    /// V5 and V6 coinbase transactions ignore the context. Opaque V7 transparent
    /// effects cannot be bound to the supplied context, so signature hashing is
    /// unavailable even if precomputation succeeds. Otherwise, legacy amounts
    /// and scriptPubKeys must match the legacy input list in count and order.
    /// Legacy outpoints are optional but must match if supplied. In V7, PQ coins
    /// and their required matching outpoints must follow the independent PQ
    /// input list, with one entry per input.
    ///
    /// Returns [`Zip244Error::NotZip244`] for earlier formats and
    /// [`Zip244Error::Digest`] for unresolved effects or missing, mismatched,
    /// or unencodable previous outputs.
    pub fn new_zip244_with_context(
        tx: TransactionData<A>,
        provider: &impl BundleDigestProvider,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Self, Zip244Error<A>> {
        if matches!(
            tx.version,
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4
        ) {
            return Err(Zip244Error::NotZip244(Box::new(tx)));
        }
        let inputs = match tx.transparent_bundle() {
            Some(bundle) => TransparentInputsDigests::for_bundle(tx.version, bundle, context),
            None if tx.version == TxVersion::V7
                && tx
                    .uninterpreted_bundles()
                    .contains_key(&BundleType::TRANSPARENT) =>
            {
                match tx.uninterpreted_bundles()[&BundleType::TRANSPARENT].effects() {
                    V7EffectBundleBytes::Transparent(effects) => {
                        // Recognized retained effects expose both input lists without
                        // typed authorization. Bind each list to its own previous outputs.
                        TransparentInputsDigests::for_outpoints(
                            effects.inputs().iter().map(|input| {
                                ::transparent::bundle::OutPoint::from(*input.prevout())
                            }),
                            effects.pq_inputs().iter().map(|input| {
                                ::transparent::bundle::OutPoint::from(*input.prevout())
                            }),
                            context,
                        )
                        .map(Some)
                    }
                    _ => Ok(None),
                }
            }
            None => {
                let pq_coins = context.pq_inputs().len();
                if pq_coins != 0 {
                    return Err(Zip244Error::Digest(V7DigestError::MissingPqInputContext {
                        expected: 0,
                        actual: pq_coins,
                    }));
                }
                let amounts = context.input_amounts().len();
                let scripts = context.input_scriptpubkeys().len();
                if amounts != 0 || scripts != 0 {
                    Err(V7DigestError::MissingTransparentInputContext {
                        expected: 0,
                        amounts,
                        scripts,
                    })
                } else if context
                    .input_outpoints()
                    .is_some_and(|outpoints| !outpoints.is_empty())
                {
                    Err(V7DigestError::MismatchedTransparentInputContext { index: 0 })
                } else {
                    Ok(None)
                }
            }
        }
        .map_err(Zip244Error::Digest)?;
        let digests = TxDigests::Zip244(
            tx.digest(TxIdDigester, provider)
                .map_err(Zip244Error::Digest)?,
        );
        Self::from_tx_digests(tx, digests, inputs).map_err(Zip244Error::Digest)
    }

    /// Combines the transaction with its effect and validated input digests.
    fn from_tx_digests(
        tx: TransactionData<A>,
        tx_digests: TxDigests<Blake2bHash>,
        transparent_inputs_digests: Option<TransparentInputsDigests>,
    ) -> Result<Self, V7DigestError> {
        let (transparent_inputs_digests, v7) = if tx.version == TxVersion::V7 {
            let TxDigests::Zip244(parts) = &tx_digests else {
                unreachable!("version 7 uses ZIP 248 digests");
            };
            (
                None,
                Some(V7SighashData::from_typed(
                    &tx,
                    to_txid_v7(tx.consensus_branch_id.into(), parts),
                    transparent_inputs_digests,
                )),
            )
        } else {
            (transparent_inputs_digests, None)
        };
        Ok(PrecomputedSighashData {
            tx,
            tx_digests,
            transparent_inputs_digests,
            v7,
        })
    }

    /// Returns the transaction.
    pub fn tx(&self) -> &TransactionData<A> {
        &self.tx
    }

    /// Returns the digests of the transaction's effecting data.
    pub fn tx_digests(&self) -> &TxDigests<Blake2bHash> {
        &self.tx_digests
    }

    /// Returns the transaction, discarding the digests.
    pub fn into_tx(self) -> TransactionData<A> {
        self.tx
    }

    /// Computes the digest for the requested input or bundle signature.
    ///
    /// This runs in time independent of the number of inputs and outputs of the
    /// transaction. It does not validate transaction consensus rules or policy.
    ///
    /// In V7, legacy and PQ indices are local to their own input lists in the
    /// transparent bundle. A legacy request must use `SIGHASH_ALL` and match
    /// the cached outpoint, sequence, amount, and scriptPubKey. A PQ digest
    /// is not itself the network-separated [`PqSigningMessage`].
    ///
    /// # Errors
    ///
    /// Returns an error for unsupported versions, contexts incompatible with
    /// the transaction version, missing bundles, invalid positions, or
    /// unavailable or mismatched previous-output context. Pre-V7 transparent
    /// coinbase inputs have no signature. Pre-V5 transparent script codes must
    /// fit the script length encoding. V5 and V6 reject undefined transparent
    /// hash types and `SIGHASH_SINGLE` without a corresponding output.
    ///
    /// V7 also rejects positions that do not fit in `u16`, non-`SIGHASH_ALL`
    /// legacy requests, and unsupported `sighashInfo` on the selected signature.
    /// Every V7 signature commits to all spent transparent outputs. Opaque
    /// transparent effects or missing previous outputs for retained recognized
    /// transparent inputs prevent every V7 signature digest, even if
    /// precomputation succeeded. In either case this returns
    /// [`SighashError::RetainedTransparentInputs`].
    pub fn signature_hash(
        &self,
        signable_input: &SignableInput,
    ) -> Result<SignatureHash, SighashError> {
        let version = self.tx.version;
        let is_v7 = version == TxVersion::V7;
        if is_v7 != matches!(signable_input, SignableInput::V7(_)) {
            return Err(SighashError::ContextVersionMismatch(version));
        }
        if !version.has_overwinter() {
            return Err(SighashError::UnsupportedVersion(version));
        }
        let inputs_digests = self.transparent_inputs_digests.as_ref();
        if let SignableInput::V7(context) = signable_input {
            return self
                .v7
                .as_ref()
                .expect("V7 caches its signing layout")
                .signature_hash_context(context);
        }
        if let SignableInput::Transparent(input) = signable_input {
            self.check_transparent_input(input)?;
        }
        if matches!(&self.tx_digests, TxDigests::Zip244(_))
            && self.tx.transparent_bundle().is_some_and(|bundle| {
                !bundle.vin().is_empty() && !transparent_bundle_is_coinbase(bundle)
            })
            && inputs_digests.is_none()
        {
            return Err(SighashError::MissingTransparentInputContext);
        }
        Ok(SignatureHash(match &self.tx_digests {
            TxDigests::Zip143(digests) => v4_signature_hash(&self.tx, signable_input, digests),
            TxDigests::Zip244(txid_parts) if version.has_ironwood() => {
                v6_signature_hash(&self.tx, signable_input, txid_parts, inputs_digests)
            }
            TxDigests::Zip244(txid_parts) => {
                v5_signature_hash(&self.tx, signable_input, txid_parts, inputs_digests)
            }
        }))
    }

    /// Constructs the format-0 PQ signing message for the PQ input at `index`.
    ///
    /// The scheme comes from the spent coin in the validated, outpoint-bound signing
    /// context. Unassigned scheme bytes are preserved; this does not validate scheme
    /// assignment or perform cryptographic signing.
    ///
    /// Returns the errors of [`Self::signature_hash`] for a [`V7SignatureContext::Pq`]
    /// request, including an incompatible transaction version, missing bundle, or invalid index.
    pub fn pq_signing_message(
        &self,
        network: NetworkType,
        index: usize,
    ) -> Result<PqSigningMessage, SighashError> {
        let digest = self.signature_hash(&SignableInput::V7(V7SignatureContext::Pq { index }))?;
        // Signature hashing checked the index against the transaction's PQ list.
        // Precomputation binds one cached coin to each entry of that immutable list.
        let coin = self
            .v7
            .as_ref()
            .ok_or(SighashError::MissingTransparentInputContext)?
            .pq_coin(index)?;
        /// Domain for signatures spending format-0 PQ outputs.
        const DOMAIN: &[u8] = b"ZCASH/PQ/OUT/";
        /// The format and scheme each occupy one context byte.
        const OUTPUT_TAG_BYTES: usize = 2;
        let network: &[u8] = match network {
            NetworkType::Main => b"main",
            NetworkType::Test => b"test",
            NetworkType::Regtest => b"regtest",
        };
        // The longest fixed context is 22 bytes, so its length fits in one byte.
        let context_len = (DOMAIN.len() + network.len() + OUTPUT_TAG_BYTES) as u8;
        let mut message = Vec::new();
        message.push(context_len);
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(network);
        message.push(pq::Format::V0.to_byte());
        message.push(coin.scheme().to_byte());
        message.extend_from_slice(digest.as_ref());
        Ok(PqSigningMessage(message))
    }

    fn check_transparent_input(
        &self,
        input: &TransparentInput<'_, Zatoshis>,
    ) -> Result<(), SighashError> {
        let bundle_type = BundleType::TRANSPARENT;
        let bundle = self
            .tx
            .transparent_bundle()
            .ok_or(SighashError::MissingBundle(bundle_type))?;
        let index = *input.index();
        let txin = bundle
            .vin()
            .get(index)
            .ok_or(SighashError::IndexOutOfRange {
                bundle_type,
                index,
                count: bundle.vin().len(),
            })?;
        if self.tx.version != TxVersion::V7 && transparent_bundle_is_coinbase(bundle) {
            return Err(SighashError::CoinbaseInput);
        }
        if input.prevout() != txin.prevout() || *input.sequence() != txin.sequence() {
            return Err(SighashError::TransparentInputMismatch { index });
        }
        if matches!(self.tx.version, TxVersion::V5 | TxVersion::V6) {
            let hash_type = *input.hash_type();
            if SighashType::parse(hash_type.encode()).is_none() {
                return Err(SighashError::UndefinedZip244SighashType(hash_type));
            }
            if matches!(
                hash_type,
                SighashType::SINGLE | SighashType::SINGLE_ANYONECANPAY
            ) && index >= bundle.vout().len()
            {
                return Err(SighashError::MissingSighashSingleOutput { index });
            }
        }
        if matches!(&self.tx_digests, TxDigests::Zip244(_)) {
            let prevout = self
                .transparent_inputs_digests
                .as_ref()
                .and_then(|digests| digests.prevout(index))
                .ok_or(SighashError::MissingTransparentInputContext)?;
            if *input.value() != prevout.value()
                || *input.script_pubkey() != prevout.script_pubkey()
            {
                return Err(SighashError::TransparentInputMismatch { index });
            }
        } else if input.script_code().0.0.len() > zcash_encoding::MAX_COMPACT_SIZE as usize {
            return Err(SighashError::LegacyScriptTooLarge);
        }
        Ok(())
    }
}

fn checked_v7_index(
    bundle_type: BundleType,
    index: usize,
    count: usize,
) -> Result<u16, SighashError> {
    if index >= count {
        return Err(SighashError::IndexOutOfRange {
            bundle_type,
            index,
            count,
        });
    }
    u16::try_from(index).map_err(|_| SighashError::V7IndexOverflow { bundle_type, index })
}

/// An error returned by ZIP 244 and later signature-hash precomputation.
#[non_exhaustive]
pub enum Zip244Error<A: Authorization> {
    /// Effects could not be digested or previous-output context was invalid.
    Digest(V7DigestError),
    /// The transaction is of version 4 or earlier, so its signature hashes are not
    /// [ZIP 244], [ZIP 229], or [ZIP 248] signature hashes. This holds the
    /// transaction, unchanged.
    ///
    /// [ZIP 244]: https://zips.z.cash/zip-0244
    /// [ZIP 229]: https://zips.z.cash/zip-0229#transactionidentifiersauthdigestsandsignaturedigests
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    NotZip244(Box<TransactionData<A>>),
}

impl<A: Authorization> fmt::Debug for Zip244Error<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Zip244Error::Digest(error) => f.debug_tuple("Digest").field(error).finish(),
            Zip244Error::NotZip244(tx) => f
                .debug_struct("NotZip244")
                .field("version", &tx.version)
                .finish_non_exhaustive(),
        }
    }
}

impl<A: Authorization> fmt::Display for Zip244Error<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Zip244Error::Digest(error) => {
                write!(f, "could not compute transaction digests: {error}")
            }
            Zip244Error::NotZip244(tx) => write!(
                f,
                "transaction version {:?} does not use ZIP 244, ZIP 229, or ZIP 248 signature hashes",
                tx.version
            ),
        }
    }
}

impl<A: Authorization> core::error::Error for Zip244Error<A> {}

#[cfg(test)]
mod context_tests {
    use alloc::{vec, vec::Vec};
    use transparent::{
        address::Script,
        bundle::{Bundle, OutPoint, TxIn, pq},
        sighash::{SighashType, SignableInput as TransparentInput},
    };
    use zcash_protocol::{consensus::BranchId, value::Zatoshis};

    use super::{
        PrecomputedSighashData, SighashError, SignableInput, V7SignatureContext, Zip244Error,
        checked_v7_index,
    };
    use crate::transaction::{
        Authorization, Authorized, TransactionData, TxVersion,
        bytes::{
            OpaqueAuthBundleBytes, OpaqueEffectBundleBytes, V7AuthBundleBytes, V7EffectBundleBytes,
        },
        sighash_v5::TransparentInputsDigests,
        sighash_v7::{SignatureContext, v7_signature_hash_core},
        tests::{TestUnauthorized, with_test_transparent_auth},
        zip248::{
            BundleId, BundleType, BundleVariant, SuppliedBundleDigests, V7DigestError,
            ValuePoolDeltas,
        },
    };

    /// A synthetic unregistered bundle identifier.
    const UNKNOWN_BUNDLE: BundleId = BundleId::new(
        BundleType::new(100).expect("bundle type is in range"),
        BundleVariant::DEFAULT,
    );
    /// The byte length of a ZIP 248 per-bundle digest.
    const DIGEST_LENGTH: usize = 32;

    fn empty_tx(version: TxVersion) -> TransactionData<TestUnauthorized> {
        TransactionData::from_parts_with_value_pool_deltas(
            version,
            BranchId::Nu8,
            0,
            0.into(),
            ValuePoolDeltas::empty(),
            None,
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap()
    }

    fn unrecognized_tx<A: Authorization>() -> TransactionData<A> {
        let effects = V7EffectBundleBytes::Opaque(
            OpaqueEffectBundleBytes::from_parts(UNKNOWN_BUNDLE, vec![]).unwrap(),
        );
        let auth = V7AuthBundleBytes::Opaque(
            OpaqueAuthBundleBytes::from_parts(UNKNOWN_BUNDLE, vec![]).unwrap(),
        );
        TransactionData::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            0.into(),
            ValuePoolDeltas::empty(),
            None,
            None,
            None,
            None,
            None,
            None,
            [(
                UNKNOWN_BUNDLE.bundle_type(),
                crate::transaction::uninterpreted::Bundle::from_parts(effects, Some(auth)).unwrap(),
            )]
            .into_iter()
            .collect(),
        )
        .unwrap()
    }

    #[test]
    fn unrecognized_sighash_bundles_require_effects_but_not_auth_digests() {
        assert!(matches!(
            PrecomputedSighashData::new(unrecognized_tx::<TestUnauthorized>(), &()),
            Err(V7DigestError::MissingEffectsDigest { key }) if key == UNKNOWN_BUNDLE
        ));
        assert!(matches!(
            PrecomputedSighashData::new_zip244(unrecognized_tx::<TestUnauthorized>(), &()),
            Err(Zip244Error::Digest(V7DigestError::MissingEffectsDigest { key }))
                if key == UNKNOWN_BUNDLE
        ));

        let mut provider = SuppliedBundleDigests::new();
        provider
            .insert_effects(
                UNKNOWN_BUNDLE,
                blake2b_simd::Params::new()
                    .hash_length(DIGEST_LENGTH)
                    .hash(b"first"),
            )
            .unwrap();
        let first =
            PrecomputedSighashData::new(unrecognized_tx::<TestUnauthorized>(), &provider).unwrap();
        let zip244 =
            PrecomputedSighashData::new_zip244(unrecognized_tx::<TestUnauthorized>(), &provider)
                .unwrap();
        assert_eq!(
            first.v7.as_ref().unwrap().txid(),
            zip244.v7.as_ref().unwrap().txid()
        );
        let mut provider = SuppliedBundleDigests::new();
        provider
            .insert_effects(
                UNKNOWN_BUNDLE,
                blake2b_simd::Params::new()
                    .hash_length(DIGEST_LENGTH)
                    .hash(b"second"),
            )
            .unwrap();
        let second =
            PrecomputedSighashData::new(unrecognized_tx::<TestUnauthorized>(), &provider).unwrap();
        assert_ne!(
            first.v7.as_ref().unwrap().txid(),
            second.v7.as_ref().unwrap().txid()
        );
    }

    #[test]
    fn new_zip244_retains_pre_zip244_transaction() {
        let tx = empty_tx(TxVersion::V4);
        match PrecomputedSighashData::new_zip244(tx, &()) {
            Err(Zip244Error::NotZip244(tx)) => {
                assert_eq!(tx.version(), TxVersion::V4);
                assert_eq!(tx.consensus_branch_id(), BranchId::Nu8);
                assert_eq!(tx.lock_time(), 0);
                assert!(tx.transparent_bundle().is_none());
            }
            _ => panic!("pre-ZIP 244 transaction must be returned unchanged"),
        }
    }

    #[test]
    fn v7_context_rejects_retained_effects_of_a_known_type() {
        let key = BundleId::new(BundleType::SAPLING, BundleVariant::new(1).unwrap());
        let retained = crate::transaction::uninterpreted::Bundle::from_parts(
            V7EffectBundleBytes::Opaque(OpaqueEffectBundleBytes::from_parts(key, vec![1]).unwrap()),
            None,
        )
        .unwrap();
        let mut tx = empty_tx(TxVersion::V7);
        tx.uninterpreted_bundles.insert(key.bundle_type(), retained);
        let mut provider = SuppliedBundleDigests::new();
        provider
            .insert_effects(
                key,
                blake2b_simd::Params::new()
                    .hash_length(DIGEST_LENGTH)
                    .hash(b"retained"),
            )
            .unwrap();
        let prepared = PrecomputedSighashData::new(tx, &provider).unwrap();
        assert_eq!(
            prepared
                .signature_hash(&SignableInput::V7(V7SignatureContext::SaplingBinding))
                .unwrap_err(),
            SighashError::MissingBundle(BundleType::SAPLING),
        );
    }

    #[test]
    fn new_zip244_accepts_proof_free_authorization() {
        let mut provider = SuppliedBundleDigests::new();
        provider
            .insert_effects(
                UNKNOWN_BUNDLE,
                blake2b_simd::Params::new()
                    .hash_length(DIGEST_LENGTH)
                    .hash(b"effects"),
            )
            .unwrap();
        assert!(
            PrecomputedSighashData::new_zip244_with_context(
                unrecognized_tx::<crate::transaction::EffectsOnly>(),
                &provider,
                &::transparent::sighash::TransparentSigningContext::new(vec![], vec![])
            )
            .is_ok()
        );
    }

    #[test]
    fn v7_context_rejects_every_pre_v7_version() {
        for version in [
            TxVersion::Sprout(1),
            TxVersion::Sprout(2),
            TxVersion::V3,
            TxVersion::V4,
            TxVersion::V5,
            TxVersion::V6,
        ] {
            let data = PrecomputedSighashData::new(empty_tx(version), &()).unwrap();
            assert_eq!(
                data.signature_hash(&SignableInput::V7(V7SignatureContext::SaplingBinding))
                    .unwrap_err(),
                SighashError::ContextVersionMismatch(version),
            );
            if !version.has_overwinter() {
                assert_eq!(
                    data.signature_hash(&SignableInput::Shielded).unwrap_err(),
                    SighashError::UnsupportedVersion(version),
                );
            }
        }
    }

    #[test]
    fn pre_v7_precomputation_rejects_pq_inputs_and_outputs() {
        for version in [
            TxVersion::V3,
            TxVersion::V4,
            TxVersion::V5,
            TxVersion::V6,
            TxVersion::Sprout(1),
            TxVersion::Sprout(2),
        ] {
            for pq_input in [false, true] {
                let input = pq::Input::new(OutPoint::fake(), Script::default(), u32::MAX).unwrap();
                let output = pq::Output::new(
                    Zatoshis::ZERO,
                    pq::Scheme::BONSAI,
                    pq::Commitment::from_bytes([0; pq::COMMITMENT_BYTES]),
                );
                let pq_inputs = pq_input.then_some(input).into_iter().collect();
                let pq_outputs = (!pq_input).then_some(output).into_iter().collect();
                let tx = TransactionData::<Authorized>::from_parts(
                    version,
                    BranchId::Nu8,
                    0,
                    0.into(),
                    Some(Bundle::from_parts(
                        vec![],
                        vec![],
                        pq_inputs,
                        pq_outputs,
                        transparent::bundle::Authorized,
                    )),
                    None,
                    None,
                    None,
                )
                .unwrap();
                let tx = with_test_transparent_auth(tx, vec![], vec![]);
                assert!(matches!(
                    PrecomputedSighashData::new(tx, &()),
                    Err(V7DigestError::EffectsVersionMismatch)
                ));
            }
        }
    }

    #[test]
    fn v7_signature_index_checks_two_byte_encoding() {
        let bundle_type = BundleType::TRANSPARENT;
        let last_index = usize::from(u16::MAX);
        assert_eq!(
            checked_v7_index(bundle_type, last_index, last_index + 1),
            Ok(u16::MAX)
        );
        assert_eq!(
            checked_v7_index(bundle_type, last_index + 1, last_index + 2),
            Err(SighashError::V7IndexOverflow {
                bundle_type,
                index: last_index + 1
            }),
        );
    }

    #[test]
    fn precomputation_rejects_oversized_previous_output_script() {
        const LENGTH: usize = zcash_encoding::MAX_COMPACT_SIZE as usize + 1;
        let outpoint = OutPoint::new([1; 32], 0);
        let script = Script(zcash_script::script::Code(vec![0; LENGTH]));
        let tx = TransactionData::<Authorized>::from_parts_with_value_pool_deltas(
            TxVersion::V5,
            BranchId::Nu6,
            0,
            0.into(),
            ValuePoolDeltas::empty(),
            Some(Bundle::from_legacy_parts(
                vec![TxIn::from_parts(
                    outpoint.clone(),
                    Script::default(),
                    u32::MAX,
                )],
                Vec::new(),
                transparent::bundle::Authorized,
            )),
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let context = ::transparent::sighash::TransparentSigningContext::new(
            vec![(
                outpoint,
                transparent::bundle::TxOut::new(Zatoshis::ZERO, script.clone()),
            )],
            vec![],
        );
        assert!(matches!(
            PrecomputedSighashData::new_zip244_with_context(tx.clone(), &(), &context),
            Err(Zip244Error::Digest(
                V7DigestError::TransparentInputScriptTooLarge {
                    index: 0,
                    length: LENGTH,
                }
            ))
        ));
        assert!(matches!(
            PrecomputedSighashData::new(
                with_test_transparent_auth(tx, vec![Zatoshis::ZERO], vec![script]),
                &(),
            ),
            Err(V7DigestError::TransparentInputScriptTooLarge {
                index: 0,
                length: LENGTH
            })
        ));
    }

    #[test]
    fn v5_and_v6_enforce_zip244_hash_types_and_single_output() {
        const VALID_V5_V6_TYPES: [SighashType; 6] = [
            SighashType::ALL,
            SighashType::NONE,
            SighashType::SINGLE,
            SighashType::ALL_ANYONECANPAY,
            SighashType::NONE_ANYONECANPAY,
            SighashType::SINGLE_ANYONECANPAY,
        ];
        let script = Script::default();
        let bundle = Bundle::from_legacy_parts(
            (0..2)
                .map(|index| {
                    TxIn::from_parts(OutPoint::new([1; 32], index), Script::default(), u32::MAX)
                })
                .collect(),
            vec![transparent::bundle::TxOut::new(
                Zatoshis::ZERO,
                script.clone(),
            )],
            transparent::bundle::Authorized,
        );
        for (version, branch) in [
            (TxVersion::V4, BranchId::Canopy),
            (TxVersion::V5, BranchId::Nu6),
            (TxVersion::V6, BranchId::Nu7),
        ] {
            let tx = TransactionData::<Authorized>::from_parts_with_value_pool_deltas(
                version,
                branch,
                0,
                0.into(),
                ValuePoolDeltas::empty(),
                Some(bundle.clone()),
                None,
                None,
                None,
                None,
                None,
                Default::default(),
            )
            .unwrap();
            let data = PrecomputedSighashData::new(
                with_test_transparent_auth(tx, vec![Zatoshis::ZERO; 2], vec![script.clone(); 2]),
                &(),
            )
            .unwrap();
            for index in 0..bundle.vin().len() {
                for byte in 0..=u8::MAX {
                    let hash_type = SighashType::from_raw(byte);
                    let context = SignableInput::Transparent(
                        TransparentInput::from_inputs(
                            bundle.vin(),
                            hash_type,
                            index,
                            &script,
                            &script,
                            Zatoshis::ZERO,
                        )
                        .unwrap(),
                    );
                    let result = data.signature_hash(&context).map(|_| ());
                    let expected = if version == TxVersion::V4 {
                        Ok(())
                    } else if !VALID_V5_V6_TYPES.contains(&hash_type) {
                        Err(SighashError::UndefinedZip244SighashType(hash_type))
                    } else if matches!(
                        hash_type,
                        SighashType::SINGLE | SighashType::SINGLE_ANYONECANPAY
                    ) && index >= bundle.vout().len()
                    {
                        Err(SighashError::MissingSighashSingleOutput { index })
                    } else {
                        Ok(())
                    };
                    assert_eq!(
                        result, expected,
                        "{version:?} input {index} with {byte:#04x}"
                    );
                }
            }
        }
    }

    #[test]
    fn transparent_signature_context_checks_source_and_previous_output() {
        let outpoint = OutPoint::new([1; 32], 3);
        let previous_script = Script(zcash_script::script::Code(vec![0x51]));
        let other_script = Script::default();
        let previous_value = Zatoshis::const_from_u64(10);
        let bundle = Bundle::from_legacy_parts(
            vec![TxIn::from_parts(outpoint.clone(), Script::default(), 10)],
            Vec::new(),
            transparent::bundle::Authorized,
        );
        for (version, branch) in [
            (TxVersion::V5, BranchId::Nu6),
            (TxVersion::V7, BranchId::Nu8),
        ] {
            let tx = TransactionData::<Authorized>::from_parts_with_value_pool_deltas(
                version,
                branch,
                0,
                0.into(),
                ValuePoolDeltas::empty(),
                Some(bundle.clone()),
                None,
                None,
                None,
                None,
                None,
                Default::default(),
            )
            .unwrap();
            let data = PrecomputedSighashData::new(
                with_test_transparent_auth(tx, vec![previous_value], vec![previous_script.clone()]),
                &(),
            )
            .unwrap();
            let sign = |source: &Bundle<transparent::bundle::Authorized, Zatoshis>,
                        hash_type,
                        index,
                        script,
                        value| {
                TransparentInput::from_inputs(
                    source.vin(),
                    hash_type,
                    index,
                    &other_script,
                    script,
                    value,
                )
                .unwrap()
            };
            assert!(
                data.signature_hash(&SignableInput::transparent(
                    version,
                    sign(
                        &bundle,
                        SighashType::ALL,
                        0,
                        &previous_script,
                        previous_value
                    ),
                ))
                .is_ok()
            );
            for (script, value) in [
                (&other_script, previous_value),
                (&previous_script, Zatoshis::ZERO),
            ] {
                let context = SignableInput::transparent(
                    version,
                    sign(&bundle, SighashType::ALL, 0, script, value),
                );
                assert_eq!(
                    data.signature_hash(&context).unwrap_err(),
                    SighashError::TransparentInputMismatch { index: 0 }
                );
            }
            for (outpoint, sequence) in [(OutPoint::new([2; 32], 3), 10), (outpoint.clone(), 11)] {
                let wrong_source = Bundle::from_legacy_parts(
                    vec![TxIn::from_parts(outpoint, Script::default(), sequence)],
                    bundle.vout().to_vec(),
                    *bundle.authorization(),
                );
                let context = SignableInput::transparent(
                    version,
                    sign(
                        &wrong_source,
                        SighashType::ALL,
                        0,
                        &previous_script,
                        previous_value,
                    ),
                );
                assert_eq!(
                    data.signature_hash(&context).unwrap_err(),
                    SighashError::TransparentInputMismatch { index: 0 }
                );
            }
            let long_source = Bundle::from_legacy_parts(
                vec![bundle.vin()[0].clone(); 2],
                bundle.vout().to_vec(),
                *bundle.authorization(),
            );
            let context = SignableInput::transparent(
                version,
                sign(
                    &long_source,
                    SighashType::ALL,
                    1,
                    &previous_script,
                    previous_value,
                ),
            );
            assert_eq!(
                data.signature_hash(&context).unwrap_err(),
                SighashError::IndexOutOfRange {
                    bundle_type: BundleType::TRANSPARENT,
                    index: 1,
                    count: 1
                },
            );
            if version == TxVersion::V7 {
                for byte in 0..=u8::MAX {
                    let hash_type = SighashType::from_raw(byte);
                    if hash_type != SighashType::ALL {
                        let context = SignableInput::V7(V7SignatureContext::Transparent(sign(
                            &bundle,
                            hash_type,
                            0,
                            &previous_script,
                            previous_value,
                        )));
                        assert_eq!(
                            data.signature_hash(&context).unwrap_err(),
                            SighashError::UnsupportedV7SighashType(hash_type)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn v7_rejects_legacy_contexts_without_disclosing_input_data() {
        let bundle = Bundle::from_legacy_parts(
            vec![TxIn::from_parts(
                OutPoint::fake(),
                Script::default(),
                u32::MAX,
            )],
            Vec::new(),
            transparent::bundle::Authorized,
        );
        let tx = TransactionData::<Authorized>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            0.into(),
            ValuePoolDeltas::empty(),
            Some(bundle),
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let data = PrecomputedSighashData::new(
            with_test_transparent_auth(tx, vec![Zatoshis::ZERO], vec![Script::default()]),
            &(),
        )
        .unwrap();
        let script = Script::default();
        let input = || {
            TransparentInput::from_inputs(
                data.tx().transparent_bundle().unwrap().vin(),
                SighashType::ALL,
                0,
                &script,
                &script,
                Zatoshis::ZERO,
            )
            .unwrap()
        };
        for context in [SignableInput::Shielded, SignableInput::Transparent(input())] {
            assert_eq!(
                data.signature_hash(&context).unwrap_err(),
                SighashError::ContextVersionMismatch(TxVersion::V7),
            );
        }
        assert!(matches!(
            SignableInput::transparent(TxVersion::V7, input()),
            SignableInput::V7(V7SignatureContext::Transparent(_)),
        ));
        assert!(matches!(
            SignableInput::transparent(TxVersion::V6, input()),
            SignableInput::Transparent(_),
        ));
    }

    #[test]
    fn v7_null_prevout_commits_input_amounts_and_scripts() {
        /// A nonzero input amount distinguishes the spent coin from the empty list.
        const INPUT_VALUE: Zatoshis = Zatoshis::const_from_u64(7_000);
        // Calculated by the pinned Python transcription from ZIP 248
        // T.1–T.3 and S.1–S.7, for a null prevout, maximal sequence, empty script,
        // zero lock/expiry heights, and no value-pool deltas or shielded bundles.
        let txid = crate::transaction::zip248_vectors::hex("signature-null-prevout.txid-input");
        let amounts = crate::transaction::zip248_vectors::hex("signature-null-prevout.amounts");
        let scripts =
            crate::transaction::zip248_vectors::hex("signature-null-prevout.scriptpubkeys");
        let sighash =
            crate::transaction::zip248_vectors::hex("signature-null-prevout.sapling-binding");

        let tx = TransactionData::<Authorized>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            0.into(),
            ValuePoolDeltas::empty(),
            Some(Bundle::from_legacy_parts(
                vec![TxIn::from_parts(
                    OutPoint::NULL,
                    Script::default(),
                    u32::MAX,
                )],
                Vec::new(),
                transparent::bundle::Authorized,
            )),
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let data = PrecomputedSighashData::new(
            with_test_transparent_auth(tx, vec![INPUT_VALUE], vec![Script::default()]),
            &(),
        )
        .unwrap();
        let bundle = data.tx().transparent_bundle().unwrap();
        assert!(
            TransparentInputsDigests::for_bundle(TxVersion::V5, bundle, bundle.authorization())
                .unwrap()
                .is_none()
        );
        assert!(
            TransparentInputsDigests::for_bundle(TxVersion::V6, bundle, bundle.authorization())
                .unwrap()
                .is_none()
        );
        assert!(
            TransparentInputsDigests::for_bundle(TxVersion::V7, bundle, bundle.authorization())
                .unwrap()
                .is_some()
        );
        assert_eq!(
            data.v7.as_ref().unwrap().txid().as_ref().as_slice(),
            hex::decode(txid).unwrap()
        );
        let inputs = data.v7.as_ref().unwrap().inputs().unwrap();
        assert_eq!(inputs.amounts().as_bytes(), hex::decode(amounts).unwrap());
        assert_eq!(inputs.scripts().as_bytes(), hex::decode(scripts).unwrap());
        // The fixture has no Sapling bundle, so exercise the digest encoder only.
        assert_eq!(
            v7_signature_hash_core(
                V7EffectBundleBytes::SAPLING_ID,
                SignatureContext::Binding,
                data.v7.as_ref().unwrap().txid(),
                inputs,
            )
            .as_bytes(),
            hex::decode(&sighash).unwrap()
        );
    }

    #[test]
    fn v7_without_transparent_inputs_caches_empty_digests() {
        let data = PrecomputedSighashData::new(empty_tx(TxVersion::V7), &()).unwrap();
        assert!(data.v7.is_some());
        let inputs = data.v7.as_ref().unwrap().inputs().unwrap();
        let empty = TransparentInputsDigests::empty();
        assert_eq!(inputs.amounts(), empty.amounts());
        assert_eq!(inputs.scripts(), empty.scripts());
        for version in [TxVersion::V5, TxVersion::V6] {
            let data = PrecomputedSighashData::new(empty_tx(version), &()).unwrap();
            assert!(data.v7.is_none());
            assert!(data.transparent_inputs_digests.is_none());
        }
    }
}
