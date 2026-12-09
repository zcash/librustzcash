use alloc::boxed::Box;
use core::fmt;

use ::sapling::bundle::GrothProofBytes;
use ::transparent::sighash::{
    SighashType, SignableInput as TransparentInput, TransparentAuthorizingContext,
};
use blake2b_simd::Hash as Blake2bHash;
use zcash_protocol::value::Zatoshis;

use super::{
    Authorization, TransactionData, TxDigests, TxVersion,
    coinbase::transparent_bundle_is_coinbase,
    sighash_v4::{v4_signature_hash, zip143_digests},
    sighash_v5::{TransparentInputsDigests, v5_signature_hash},
    sighash_v6::v6_signature_hash,
    txid::TxIdDigester,
    zip248::{BundleDigestProvider, BundleId, BundleType, V7DigestError},
};

pub use super::sighash_v7::{
    V7ShieldedSigningPart, V7SighashData, V7SigningInput, V7TransparentSigningPart,
};

/// The input for which to compute a pre-V7 transaction signature digest.
#[derive(Debug)]
pub enum SignableInput<'a> {
    /// A shielded input of a pre-version 7 transaction, which signs a single digest shared
    /// by every shielded bundle and input. This includes the legacy version 4 path.
    ///
    /// Version 7 transactions sign a distinct digest per Spend, action and binding
    /// signature; use [`V7SignatureContext`] for them.
    Shielded,
    /// A transparent input of a transaction before version 7.
    Transparent(transparent::sighash::SignableInput<'a, Zatoshis>),
}

/// The bundle-defined context of a [ZIP 248 variant 0] signature.
///
/// Every variant 0 signature commits to the whole transaction and each spent
/// transparent coin's value and spending conditions; the context additionally identifies the
/// signature's position within its bundle. Binding signatures have an empty context.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V7SignatureContext {
    /// The legacy transparent input at `index` in the legacy input list.
    ///
    /// Variant 0 requires `SIGHASH_ALL`. The digest does not commit to the hash-type
    /// byte, so signers and verifiers must separately enforce it.
    Transparent { index: usize },
    /// The PQ input at `index` in the independent PQ input list.
    ///
    /// Its spent coin comes from the validated signing context, not from the caller.
    /// The resulting digest is the message that a Bonsai signature over this input
    /// signs, with the context [`SIGNING_CONTEXT`], as specified in [ZIP 273].
    ///
    /// [`SIGNING_CONTEXT`]: ::transparent::bundle::pq::SIGNING_CONTEXT
    /// [ZIP 273]: https://zips.z.cash/zip-0273#signed-message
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

impl V7SignatureContext {
    /// Returns the bundle type whose signature this context describes.
    pub(crate) fn bundle_type(&self) -> BundleType {
        match self {
            V7SignatureContext::Transparent { .. } | V7SignatureContext::Pq { .. } => {
                BundleType::TRANSPARENT
            }
            V7SignatureContext::SaplingSpend { .. } | V7SignatureContext::SaplingBinding => {
                BundleType::SAPLING
            }
            V7SignatureContext::OrchardAction { .. } | V7SignatureContext::OrchardBinding => {
                BundleType::ORCHARD
            }
            V7SignatureContext::IronwoodAction { .. } | V7SignatureContext::IronwoodBinding => {
                BundleType::IRONWOOD
            }
        }
    }

    /// Returns the local index of the signed Spend or action, or `None` for a binding
    /// signature.
    pub(crate) fn index(&self) -> Option<usize> {
        match self {
            V7SignatureContext::Transparent { index }
            | V7SignatureContext::Pq { index }
            | V7SignatureContext::SaplingSpend { index }
            | V7SignatureContext::OrchardAction { index }
            | V7SignatureContext::IronwoodAction { index } => Some(*index),
            V7SignatureContext::SaplingBinding
            | V7SignatureContext::OrchardBinding
            | V7SignatureContext::IronwoodBinding => None,
        }
    }
}

impl SignableInput<'_> {
    /// Returns the legacy signature hash type byte.
    pub fn hash_type(&self) -> u8 {
        match self {
            SignableInput::Shielded => ::transparent::sighash::SIGHASH_ALL,
            SignableInput::Transparent(input) => input.hash_type().encode(),
        }
    }
}

/// A transaction signature digest.
#[derive(Debug)]
pub struct SignatureHash(pub(super) Blake2bHash);

/// An error validating a signature request against a precomputed transaction.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SighashError {
    /// The transaction predates Overwinter, whose signature hashes are the earliest supported.
    UnsupportedVersion(TxVersion),
    /// No interpretable bundle exists for the requested signature.
    MissingBundle(BundleType),
    /// The signing target's effecting bundle has no recognized codec.
    OpaqueSigningBundle(BundleId),
    /// The selected signature declares unsupported `sighashInfo`.
    UnsupportedSighashInfo {
        /// The bundle containing the signature.
        bundle: BundleId,
        /// The index in the selected input list, or `None` for a binding signature.
        index: Option<usize>,
    },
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
    /// The legacy signature script exceeds the CompactSize length limit.
    LegacyScriptTooLarge,
}

impl fmt::Display for SighashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(f, "signature hashing does not support {version:?}")
            }
            Self::MissingBundle(bundle) => write!(f, "no signable {bundle:?} bundle"),
            Self::OpaqueSigningBundle(bundle) => write!(f, "cannot sign opaque bundle {bundle:?}"),
            Self::UnsupportedSighashInfo { bundle, index } => {
                write!(f, "unsupported sighashInfo in {bundle:?}")?;
                if let Some(index) = index {
                    write!(f, " at signature index {index}")?;
                }
                Ok(())
            }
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

/// A pre-V7 transaction, together with the digests over its data that the signature hash of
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
    transparent_inputs_digests: Option<TransparentInputsDigests>,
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
    /// the transaction is V7 or contains PQ data, or previous-output context is
    /// incomplete, mismatched, or unencodable.
    pub fn new(
        tx: TransactionData<A>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, V7DigestError> {
        if tx.version == TxVersion::V7 || tx.transparent_bundle().is_some_and(|b| b.has_pq()) {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        let tx_digests = match tx.version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                TxDigests::Zip143(zip143_digests(&tx))
            }
            _ => TxDigests::Zip244(tx.digest(TxIdDigester, provider)?),
        };
        let inputs = Self::legacy_input_digests(&tx)?;
        Ok(Self {
            tx,
            tx_digests,
            transparent_inputs_digests: inputs,
        })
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
                TransparentInputsDigests::for_bundle(Some(bundle), bundle.authorization())
            })
            .transpose()
            .map(Option::flatten)
    }

    /// Computes the digests for a V5 or V6 transaction.
    ///
    /// Unlike [`Self::new`], this does not require the Sapling proofs to be serialized.
    ///
    /// Returns [`Zip244Error::NotZip244`] for any other version or
    /// [`Zip244Error::Digest`] for unresolved effects or invalid previous outputs.
    pub fn new_zip244(
        tx: TransactionData<A>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, Zip244Error<A>> {
        if !matches!(tx.version, TxVersion::V5 | TxVersion::V6) {
            return Err(Zip244Error::NotZip244(Box::new(tx)));
        }
        let inputs = Self::legacy_input_digests(&tx).map_err(Zip244Error::Digest)?;
        Self::from_zip244_digests(tx, provider, inputs)
    }
}

impl<A: Authorization> PrecomputedSighashData<A> {
    /// Computes V5 or V6 signature commitments with separate previous-output context.
    ///
    /// Context entries must follow transaction input order. Returns
    /// [`Zip244Error::NotZip244`] for any other version or [`Zip244Error::Digest`]
    /// for unresolved effects or missing, mismatched, or unencodable previous outputs.
    pub fn new_zip244_with_context(
        tx: TransactionData<A>,
        provider: &impl BundleDigestProvider,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Self, Zip244Error<A>> {
        if !matches!(tx.version, TxVersion::V5 | TxVersion::V6) {
            return Err(Zip244Error::NotZip244(Box::new(tx)));
        }
        let inputs = TransparentInputsDigests::for_bundle(tx.transparent_bundle(), context)
            .map_err(Zip244Error::Digest)?;
        Self::from_zip244_digests(tx, provider, inputs)
    }

    fn from_zip244_digests(
        tx: TransactionData<A>,
        provider: &impl BundleDigestProvider,
        transparent_inputs_digests: Option<TransparentInputsDigests>,
    ) -> Result<Self, Zip244Error<A>> {
        let tx_digests = TxDigests::Zip244(
            tx.digest(TxIdDigester, provider)
                .map_err(Zip244Error::Digest)?,
        );
        Ok(Self {
            tx,
            tx_digests,
            transparent_inputs_digests,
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

    /// Computes the signature hash for an input to the transaction.
    ///
    /// This runs in time independent of the number of inputs and outputs of the
    /// transaction.
    ///
    /// Returns an error if the transaction version is unsupported, the context does
    /// not identify a signature in this transaction, or previous-output context is
    /// unavailable or mismatched. V5 and V6 reject undefined transparent hash types
    /// and `SIGHASH_SINGLE` without a corresponding output.
    pub fn signature_hash(
        &self,
        signable_input: &SignableInput,
    ) -> Result<SignatureHash, SighashError> {
        let version = self.tx.version;
        if !version.has_overwinter() {
            return Err(SighashError::UnsupportedVersion(version));
        }
        let inputs_digests = self.transparent_inputs_digests.as_ref();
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
        if transparent_bundle_is_coinbase(bundle) {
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

/// An error returned by V5 and V6 signature-hash precomputation.
#[non_exhaustive]
pub enum Zip244Error<A: Authorization> {
    /// Effects could not be digested or previous-output context was invalid.
    Digest(V7DigestError),
    /// The transaction is not V5 or V6. This holds the transaction, unchanged.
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
            Zip244Error::NotZip244(tx) => {
                write!(f, "transaction version {:?} is not V5 or V6", tx.version)
            }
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

    use super::{PrecomputedSighashData, SighashError, SignableInput, V7SighashData, Zip244Error};
    use crate::transaction::{
        Authorized, TransactionData, TxVersion,
        bytes::V7EffectBundleBytes,
        sighash_v5::TransparentInputsDigests,
        sighash_v7::{SignatureInput, checked_v7_index, v7_signature_hash_precomputed},
        tests::{TestUnauthorized, with_test_transparent_auth},
        zip248::{BundleType, V7DigestError, ValuePoolDeltas},
    };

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
                V7SighashData::from_authorizing_context(data.tx(), &()).unwrap_err(),
                V7DigestError::NotV7,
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
        let tx = TransactionData::<Authorized>::from_parts_with_value_pool_deltas(
            TxVersion::V5,
            BranchId::Nu6,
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
            data.signature_hash(&SignableInput::Transparent(sign(
                &bundle,
                SighashType::ALL,
                0,
                &previous_script,
                previous_value
            ),))
                .is_ok()
        );
        for (script, value) in [
            (&other_script, previous_value),
            (&previous_script, Zatoshis::ZERO),
        ] {
            let context =
                SignableInput::Transparent(sign(&bundle, SighashType::ALL, 0, script, value));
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
            let context = SignableInput::Transparent(sign(
                &wrong_source,
                SighashType::ALL,
                0,
                &previous_script,
                previous_value,
            ));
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
        let context = SignableInput::Transparent(sign(
            &long_source,
            SighashType::ALL,
            1,
            &previous_script,
            previous_value,
        ));
        assert_eq!(
            data.signature_hash(&context).unwrap_err(),
            SighashError::IndexOutOfRange {
                bundle_type: BundleType::TRANSPARENT,
                index: 1,
                count: 1
            },
        );
    }

    #[test]
    fn pre_v7_cache_rejects_v7_transaction() {
        assert!(matches!(
            PrecomputedSighashData::new(empty_tx(TxVersion::V7), &()),
            Err(V7DigestError::EffectsVersionMismatch),
        ));
        assert!(matches!(
            PrecomputedSighashData::new_zip244(empty_tx(TxVersion::V7), &()),
            Err(Zip244Error::NotZip244(_))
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
        let tx = with_test_transparent_auth(tx, vec![INPUT_VALUE], vec![Script::default()]);
        let bundle = tx.transparent_bundle().unwrap();
        assert!(
            TransparentInputsDigests::for_bundle(Some(bundle), bundle.authorization())
                .unwrap()
                .is_none()
        );
        let data = V7SighashData::from_authorizing_context(&tx, &()).unwrap();
        assert_eq!(data.txid().as_ref().as_slice(), hex::decode(txid).unwrap());
        let inputs = data.spent_outputs();
        assert_eq!(
            inputs.legacy.amounts().as_bytes(),
            hex::decode(amounts).unwrap()
        );
        assert_eq!(
            inputs.legacy.scripts().as_bytes(),
            hex::decode(scripts).unwrap()
        );
        // The fixture has no Sapling bundle, so exercise the digest encoder only.
        assert_eq!(
            v7_signature_hash_precomputed(
                V7EffectBundleBytes::SAPLING_ID,
                SignatureInput::Shielded,
                None,
                &data.txid(),
                inputs,
            )
            .as_bytes(),
            hex::decode(&sighash).unwrap()
        );
    }

    #[test]
    fn v7_without_transparent_inputs_caches_empty_digests() {
        let data = V7SighashData::from_authorizing_context(&empty_tx(TxVersion::V7), &()).unwrap();
        let inputs = data.spent_outputs();
        let empty = TransparentInputsDigests::empty();
        assert_eq!(inputs.legacy.amounts(), empty.amounts());
        assert_eq!(inputs.legacy.scripts(), empty.scripts());
        for version in [TxVersion::V5, TxVersion::V6] {
            let data = PrecomputedSighashData::new(empty_tx(version), &()).unwrap();
            assert!(data.transparent_inputs_digests.is_none());
        }
    }
}
