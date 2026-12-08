use alloc::boxed::Box;
use core::fmt;

use blake2b_simd::Hash as Blake2bHash;
use transparent::{bundle::OutPoint, sighash::TransparentAuthorizingContext};
use zcash_protocol::value::Zatoshis;

use super::{
    Authorization, TransactionData, TxDigests, TxVersion,
    bytes::V7EffectBundleBytes,
    parts::{RetainedTransparentPart, TransparentPart, TransparentSigningPart},
    sighash_v4::{v4_signature_hash, zip143_digests},
    sighash_v5::{TransparentInputsDigests, v5_signature_hash},
    sighash_v6::v6_signature_hash,
    txid::TxIdDigester,
    zip248::{BundleDigestProvider, BundleId, BundleType, V7DigestError},
};

use super::{TxId, sighash_v7::v7_signature_hash_precomputed, txid::to_txid_v7};

pub use super::sighash_v4::{SaplingV4Part, SproutV4Part};

/// Selects the digest to sign for a particular transaction version.
#[derive(Debug)]
pub enum SignableInput<'a> {
    /// A shielded input of a pre-version 7 transaction, which signs a single digest shared
    /// by every shielded bundle and input. This includes the legacy version 4 path.
    ///
    /// Version 7 transactions sign a distinct digest per Spend, action and binding
    /// signature; use `SignableInput::V7` for them.
    Shielded,
    /// A transparent input of a pre-version 7 transaction.
    Transparent(transparent::sighash::SignableInput<'a, Zatoshis>),
    /// A signature of a version 7 transaction.
    V7(V7SignatureContext<'a>),
}

/// The bundle-defined context of a [ZIP 248 variant 0] signature.
///
/// Every variant 0 signature commits to the whole transaction and to the amounts and
/// `scriptPubKey`s of all transparent inputs; the context additionally identifies the
/// signature's position within its bundle. Binding signatures have an empty context.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
#[derive(Debug)]
pub enum V7SignatureContext<'a> {
    /// The transparent input at the wrapped [`transparent::sighash::SignableInput`]'s
    /// index.
    ///
    /// Variant 0 requires every nonempty signature checked by the script interpreter
    /// to carry `SIGHASH_ALL`. Verifiers must enforce this separately: the digest
    /// does not commit to the hash-type byte on the wire. Signature hash computation
    /// rejects a context requesting any other hash type.
    Transparent(transparent::sighash::SignableInput<'a, Zatoshis>),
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

impl V7SignatureContext<'_> {
    /// Returns the bundle type whose signature this context describes.
    pub(crate) fn bundle_type(&self) -> BundleType {
        match self {
            V7SignatureContext::Transparent(_) => BundleType::TRANSPARENT,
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
            V7SignatureContext::Transparent(input) => Some(*input.index()),
            V7SignatureContext::SaplingSpend { index }
            | V7SignatureContext::OrchardAction { index }
            | V7SignatureContext::IronwoodAction { index } => Some(*index),
            V7SignatureContext::SaplingBinding
            | V7SignatureContext::OrchardBinding
            | V7SignatureContext::IronwoodBinding => None,
        }
    }
}

impl<'a> SignableInput<'a> {
    /// Selects the transparent signature context for `version`.
    ///
    /// Version 7 uses the [ZIP 248] variant-0 context; earlier versions use the
    /// legacy transparent context. The index is interpreted in the transaction
    /// being signed, regardless of how `input` was constructed. For version 7,
    /// script verifiers must separately
    /// enforce `SIGHASH_ALL` on every nonempty signature.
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

    /// Returns the hash-type byte requested by this context.
    pub fn hash_type(&self) -> u8 {
        match self {
            SignableInput::Shielded => ::transparent::sighash::SIGHASH_ALL,
            SignableInput::Transparent(input) => input.hash_type().encode(),
            SignableInput::V7(V7SignatureContext::Transparent(input)) => input.hash_type().encode(),
            SignableInput::V7(_) => ::transparent::sighash::SIGHASH_ALL,
        }
    }
}

/// A digest to sign when authorizing a transaction.
#[derive(Debug)]
pub struct SignatureHash(Blake2bHash);

impl AsRef<[u8; 32]> for SignatureHash {
    fn as_ref(&self) -> &[u8; 32] {
        self.0.as_ref().try_into().unwrap()
    }
}

/// An error computing a signature hash for a particular signing context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureHashError {
    /// The signing context does not apply to the transaction version.
    VersionMismatch,
    /// The context refers to a bundle that is not present.
    MissingBundle(BundleType),
    /// An opaque bundle's signing rules or transparent previous outputs are unsupported.
    UnsupportedBundle(BundleId),
    /// The position does not exist in the indicated bundle.
    IndexOutOfRange {
        /// The type of the bundle containing the signed item.
        bundle_type: BundleType,
        /// The requested position.
        index: usize,
    },
    /// The position does not fit the two-byte ZIP 248 signature index.
    IndexOverflow {
        /// The requested position.
        index: usize,
    },
    /// A pre-v7 coinbase input has no previous output to sign for.
    CoinbaseInput,
    /// The previous-output amount or script does not match the precomputed data.
    PrevoutMismatch {
        /// The position of the mismatched input.
        index: usize,
    },
    /// A v7 transparent context requests a hash type other than `SIGHASH_ALL`.
    InvalidV7HashType,
    /// The transparent representation could not encode the selected output.
    TransparentOutputEncoding,
}

impl fmt::Display for SignatureHashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::VersionMismatch => {
                f.write_str("signature context does not match transaction version")
            }
            Self::MissingBundle(ty) => {
                write!(f, "signature context requires bundle type {}", ty.to_u64())
            }
            Self::UnsupportedBundle(id) => write!(
                f,
                "unsupported signature context for bundle type {} variant {}",
                id.bundle_type().to_u64(),
                id.bundle_variant().to_u64(),
            ),
            Self::IndexOutOfRange { bundle_type, index } => {
                write!(
                    f,
                    "signature index {index} is out of range for bundle type {}",
                    bundle_type.to_u64()
                )
            }
            Self::IndexOverflow { index } => write!(f, "signature index {index} exceeds u16"),
            Self::CoinbaseInput => f.write_str("a coinbase input cannot be signed"),
            Self::PrevoutMismatch { index } => write!(
                f,
                "previous output does not match precomputed data for input {index}"
            ),
            Self::InvalidV7HashType => f.write_str("v7 transparent signatures require SIGHASH_ALL"),
            Self::TransparentOutputEncoding => {
                f.write_str("could not encode the selected transparent output")
            }
        }
    }
}

impl core::error::Error for SignatureHashError {}

pub(super) fn transparent_input<P: TransparentPart>(
    bundle: &P::Bundle,
    index: usize,
) -> Result<(OutPoint, u32), SignatureHashError> {
    if index < P::input_count(bundle)
        && let Some(position) = P::input(bundle, index)
    {
        return Ok(position);
    }
    Err(SignatureHashError::IndexOutOfRange {
        bundle_type: BundleType::TRANSPARENT,
        index,
    })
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
    /// Previous-output data and its digests. Construction validates the context
    /// against the actual inputs before caching it. This is `Some` for every v7
    /// transaction and for every v5/v6 transaction with non-coinbase transparent
    /// inputs; only the other cases can omit the cache.
    transparent_inputs_digests: Option<TransparentInputsDigests>,
    /// The shared ZIP 248 S.2 digest, present only for version 7.
    v7_txid: Option<TxId>,
}

impl<A> PrecomputedSighashData<A>
where
    A: Authorization,
    A::Transparent: TransparentSigningPart,
{
    /// Computes the digests for `tx`.
    ///
    /// Returns an error for a pre-Overwinter transaction, unresolved effects, or
    /// incomplete or mismatched transparent previous-output context. If recognized
    /// transparent inputs are retained outside the typed slot, supply their previous
    /// outputs with [`Self::new_zip244_with_context`].
    pub fn new(
        tx: TransactionData<A>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, V7DigestError>
    where
        A::Sapling: SaplingV4Part,
        A::Sprout: SproutV4Part,
    {
        if matches!(
            tx.version,
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4
        ) {
            return Self::new_zip143(tx);
        }
        let tx_digests = TxDigests::Zip244(tx.digest(TxIdDigester, provider)?);
        let inputs = Self::attached_input_digests(&tx)?;
        Self::from_tx_digests(tx, tx_digests, inputs)
    }
}

impl<A> PrecomputedSighashData<A>
where
    A: Authorization,
    A::Transparent: TransparentSigningPart,
{
    fn attached_input_digests(
        tx: &TransactionData<A>,
    ) -> Result<Option<TransparentInputsDigests>, V7DigestError> {
        if let Some(bundle) = tx.transparent_bundle() {
            TransparentInputsDigests::for_part::<A::Transparent>(
                tx.version,
                bundle,
                A::Transparent::signing_context(bundle),
            )
        } else {
            Self::separate_input_digests(
                tx,
                &transparent::sighash::TransparentSigningContext::new(alloc::vec![]),
            )
        }
    }

    /// Computes the digests for `tx`, which must be of version 5 or later.
    ///
    /// Unlike [`PrecomputedSighashData::new`], this does not require the Sapling proofs of
    /// `tx` to be serialized, because [ZIP 244], [ZIP 229] and [ZIP 248] signature hashes do
    /// not commit to them.
    ///
    /// Returns [`Zip244Error::NotZip244`] if `tx` is of version 4 or earlier.
    /// Returns [`Zip244Error::Digest`] if a bundle digest cannot be resolved or
    /// transparent previous-output context is incomplete or mismatched.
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
                let inputs = Self::attached_input_digests(&tx).map_err(Zip244Error::Digest)?;
                Self::from_tx_digests(tx, tx_digests, inputs).map_err(Zip244Error::Digest)
            }
        }
    }
}

impl<A: Authorization> PrecomputedSighashData<A> {
    /// Computes the signature digest components for a v3 or v4 transaction.
    ///
    /// Previous-output information belongs to each transparent signable input;
    /// it is not read from the transparent representation.
    ///
    /// # Errors
    ///
    /// Returns [`V7DigestError::EffectsVersionMismatch`] for other formats.
    pub fn new_zip143(tx: TransactionData<A>) -> Result<Self, V7DigestError>
    where
        A::Sprout: SproutV4Part,
        A::Sapling: SaplingV4Part,
    {
        if !matches!(tx.version, TxVersion::V3 | TxVersion::V4)
            || tx.representation_version_mismatch(tx.version)
        {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        let tx_digests = TxDigests::Zip143(zip143_digests(&tx));
        Self::from_tx_digests(tx, tx_digests, None)
    }

    /// Computes V5 and later signature digests with separate previous-output context.
    ///
    /// Context entries must follow transaction input order, including for retained
    /// transparent inputs. If previous-output identifiers are supplied, they must
    /// match the transaction's outpoints. Returns
    /// [`Zip244Error::NotZip244`] for earlier formats and [`Zip244Error::Digest`]
    /// for unresolved effects or missing or mismatched previous outputs.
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
        let inputs = Self::separate_input_digests(&tx, context).map_err(Zip244Error::Digest)?;
        let digests = TxDigests::Zip244(
            tx.digest(TxIdDigester, provider)
                .map_err(Zip244Error::Digest)?,
        );
        Self::from_tx_digests(tx, digests, inputs).map_err(Zip244Error::Digest)
    }

    fn separate_input_digests(
        tx: &TransactionData<A>,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Option<TransparentInputsDigests>, V7DigestError> {
        match tx.transparent_bundle() {
            Some(bundle) => {
                TransparentInputsDigests::for_part::<A::Transparent>(tx.version, bundle, context)
            }
            None => {
                if let Some(V7EffectBundleBytes::Transparent(bundle)) = tx
                    .uninterpreted_bundles()
                    .get(&BundleType::TRANSPARENT)
                    .map(|bundle| bundle.effects())
                {
                    return TransparentInputsDigests::for_part::<RetainedTransparentPart>(
                        tx.version, bundle, context,
                    );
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
    }

    /// Combines the transaction with its effect and validated input digests.
    fn from_tx_digests(
        tx: TransactionData<A>,
        tx_digests: TxDigests<Blake2bHash>,
        transparent_inputs_digests: Option<TransparentInputsDigests>,
    ) -> Result<Self, V7DigestError> {
        let (transparent_inputs_digests, v7_txid) = if tx.version == TxVersion::V7 {
            let TxDigests::Zip244(parts) = &tx_digests else {
                unreachable!("version 7 uses ZIP 248 digests");
            };
            (
                Some(transparent_inputs_digests.unwrap_or_else(TransparentInputsDigests::empty)),
                Some(to_txid_v7(tx.consensus_branch_id.into(), parts)),
            )
        } else {
            (transparent_inputs_digests, None)
        };
        Ok(PrecomputedSighashData {
            tx,
            tx_digests,
            transparent_inputs_digests,
            v7_txid,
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
    /// # Errors
    ///
    /// Returns an error if the context is incompatible with the transaction's version,
    /// bundle, or signing position, or if a transparent context conflicts with cached
    /// previous-output data. ZIP 143/243 do not precompute previous-output data, so
    /// their transparent input amounts and script codes cannot be checked here. An
    /// input's previous-output identifier and sequence are taken from this transaction;
    /// callers must supply genuine amounts and scripts for those previous outputs.
    pub fn signature_hash(
        &self,
        signable_input: &SignableInput<'_>,
    ) -> Result<SignatureHash, SignatureHashError> {
        if (self.tx.version == TxVersion::V7) != matches!(signable_input, SignableInput::V7(_)) {
            return Err(SignatureHashError::VersionMismatch);
        }

        let inputs_digests = self.transparent_inputs_digests.as_ref();
        let hash = match &self.tx_digests {
            TxDigests::Zip143(digests) => v4_signature_hash(&self.tx, signable_input, digests),
            // v7 signs under ZIP 248, not the v6 sighash.
            TxDigests::Zip244(_) if matches!(self.tx.version, TxVersion::V7) => {
                let SignableInput::V7(context) = signable_input else {
                    return Err(SignatureHashError::VersionMismatch);
                };
                v7_signature_hash_precomputed(
                    &self.tx,
                    context,
                    self.v7_txid.as_ref().expect("version 7 caches its txid"),
                    inputs_digests.expect("version 7 caches its input digests"),
                )
            }
            TxDigests::Zip244(txid_parts) if self.tx.version.has_ironwood() => {
                v6_signature_hash(&self.tx, signable_input, txid_parts, inputs_digests)
            }
            TxDigests::Zip244(txid_parts) => {
                v5_signature_hash(&self.tx, signable_input, txid_parts, inputs_digests)
            }
        }?;
        Ok(SignatureHash(hash))
    }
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

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
mod context_tests {
    use alloc::{vec, vec::Vec};

    use transparent::{
        address::Script,
        bundle::{Bundle, OutPoint, TxIn, TxOut},
        sighash::{
            SighashType, SignableInput as TransparentInput, TransparentAuthorizingContext,
            TransparentSigningContext,
        },
    };
    use zcash_protocol::{consensus::BranchId, value::Zatoshis};

    use super::{
        PrecomputedSighashData, SignableInput, SignatureHashError, V7SignatureContext, Zip244Error,
    };
    use crate::transaction::{
        AllAuthorized as Authorized, Authorization, TransactionData, TxVersion,
        bytes::{
            OpaqueAuthBundleBytes, OpaqueEffectBundleBytes, TransparentEffectsBytes,
            TransparentInputEffectingBytes, V7AuthBundleBytes, V7EffectBundleBytes,
        },
        sighash_v5::TransparentInputsDigests,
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

    fn unrecognized_tx<A: Authorization>(key: BundleId) -> TransactionData<A> {
        let effects =
            V7EffectBundleBytes::Opaque(OpaqueEffectBundleBytes::from_parts(key, vec![]).unwrap());
        let auth = A::RETAINED_AUTHORIZATION.then(|| {
            V7AuthBundleBytes::Opaque(OpaqueAuthBundleBytes::from_parts(key, vec![]).unwrap())
        });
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
                key.bundle_type(),
                crate::transaction::uninterpreted::Bundle::from_parts(effects, auth).unwrap(),
            )]
            .into_iter()
            .collect(),
        )
        .unwrap()
    }

    #[test]
    fn v7_retained_transparent_signatures_use_the_actual_inputs_and_context() {
        let native = transparent_tx(TxVersion::V7);
        let input = &native.transparent_bundle().unwrap().vin[0];
        let effects = V7EffectBundleBytes::Transparent(TransparentEffectsBytes::from_parts(
            vec![TransparentInputEffectingBytes::from_parts(
                input.prevout().into(),
                input.sequence(),
            )],
            vec![],
        ));
        let outpoint = input.prevout().clone();
        let bundle = crate::transaction::uninterpreted::Bundle::from_parts(effects, None).unwrap();
        let retained = || {
            let mut tx = empty_tx(TxVersion::V7);
            tx.uninterpreted_bundles
                .insert(BundleType::TRANSPARENT, bundle.clone());
            tx
        };
        assert!(matches!(
            PrecomputedSighashData::new(retained(), &()),
            Err(V7DigestError::MissingTransparentInputContext { expected: 1, .. }),
        ));

        let script = Script::default();
        let context_store = TransparentSigningContext::new(vec![(
            outpoint,
            TxOut::new(Zatoshis::ZERO, script.clone()),
        )]);
        let data = PrecomputedSighashData::new_zip244_with_context(retained(), &(), &context_store)
            .unwrap();
        let reference = PrecomputedSighashData::new(native, &()).unwrap();
        let context = SignableInput::V7(V7SignatureContext::Transparent(transparent_context(
            1,
            0,
            SighashType::ALL,
            Zatoshis::ZERO,
            &script,
        )));
        assert_eq!(
            data.signature_hash(&context).unwrap().as_ref(),
            reference.signature_hash(&context).unwrap().as_ref(),
        );
    }

    fn transparent_bundle(prevout: OutPoint) -> Bundle<transparent::bundle::Authorized, Zatoshis> {
        Bundle {
            vin: vec![TxIn::from_parts(prevout, Script::default(), u32::MAX)],
            vout: Vec::new(),
            authorization: transparent::bundle::Authorized,
        }
    }

    fn transparent_tx(version: TxVersion) -> TransactionData<TestUnauthorized> {
        let tx = TransactionData::<Authorized>::from_parts_with_value_pool_deltas(
            version,
            BranchId::Nu8,
            0,
            0.into(),
            ValuePoolDeltas::empty(),
            Some(transparent_bundle(OutPoint::fake())),
            None,
            None,
            None,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        with_test_transparent_auth(tx, vec![Zatoshis::ZERO], vec![Script::default()])
    }

    fn transparent_context(
        input_count: usize,
        index: usize,
        hash_type: SighashType,
        amount: Zatoshis,
        script: &Script,
    ) -> TransparentInput<'_, Zatoshis> {
        TransparentInput::from_input_count(input_count, hash_type, index, script, script, amount)
            .unwrap()
    }

    #[test]
    fn unrecognized_sighash_bundles_require_effects_but_not_auth_digests() {
        let tx = || {
            let mut tx = unrecognized_tx::<Authorized>(UNKNOWN_BUNDLE);
            tx.transparent_bundle = Some(transparent_bundle(OutPoint::fake()));
            with_test_transparent_auth(tx, vec![Zatoshis::ZERO], vec![Script::default()])
        };
        assert!(matches!(
            PrecomputedSighashData::new(tx(), &()),
            Err(V7DigestError::MissingEffectsDigest { key }) if key == UNKNOWN_BUNDLE
        ));
        assert!(matches!(
            PrecomputedSighashData::new_zip244(tx(), &()),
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
        let first = PrecomputedSighashData::new(tx(), &provider).unwrap();
        let zip244 = PrecomputedSighashData::new_zip244(tx(), &provider).unwrap();
        let script = Script::default();
        let context = SignableInput::V7(V7SignatureContext::Transparent(transparent_context(
            1,
            0,
            SighashType::ALL,
            Zatoshis::ZERO,
            &script,
        )));
        assert_eq!(
            first.signature_hash(&context).unwrap().as_ref(),
            zip244.signature_hash(&context).unwrap().as_ref()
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
        let second = PrecomputedSighashData::new(tx(), &provider).unwrap();
        assert_ne!(
            first.signature_hash(&context).unwrap().as_ref(),
            second.signature_hash(&context).unwrap().as_ref()
        );
    }

    #[test]
    fn v7_signature_context_rejects_opaque_variant() {
        let key = BundleId::new(BundleType::SAPLING, BundleVariant::new(1).unwrap());
        let mut provider = SuppliedBundleDigests::new();
        provider
            .insert_effects(
                key,
                blake2b_simd::Params::new()
                    .hash_length(DIGEST_LENGTH)
                    .hash(b"opaque"),
            )
            .unwrap();
        let data = PrecomputedSighashData::new(unrecognized_tx::<TestUnauthorized>(key), &provider)
            .unwrap();
        for context in [
            V7SignatureContext::SaplingBinding,
            V7SignatureContext::SaplingSpend { index: 0 },
        ] {
            assert_eq!(
                data.signature_hash(&SignableInput::V7(context))
                    .unwrap_err(),
                SignatureHashError::UnsupportedBundle(key),
            );
        }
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
                unrecognized_tx::<crate::transaction::EffectsOnly>(UNKNOWN_BUNDLE),
                &provider,
                &TransparentSigningContext::new(vec![])
            )
            .is_ok()
        );
    }

    #[test]
    fn v7_context_rejects_every_supported_pre_v7_version() {
        for version in [TxVersion::Sprout(1), TxVersion::Sprout(2)] {
            assert!(matches!(
                PrecomputedSighashData::new(empty_tx(version), &()),
                Err(V7DigestError::EffectsVersionMismatch),
            ));
        }
        for version in [TxVersion::V3, TxVersion::V4, TxVersion::V5, TxVersion::V6] {
            let data = PrecomputedSighashData::new(empty_tx(version), &()).unwrap();
            assert_eq!(
                data.signature_hash(&SignableInput::V7(V7SignatureContext::SaplingBinding))
                    .unwrap_err(),
                SignatureHashError::VersionMismatch,
            );
        }
    }

    #[test]
    fn v7_rejects_legacy_contexts_without_disclosing_input_data() {
        let data = PrecomputedSighashData::new(transparent_tx(TxVersion::V7), &()).unwrap();
        let script = Script::default();
        let input = || transparent_context(1, 0, SighashType::ALL, Zatoshis::ZERO, &script);
        for context in [SignableInput::Shielded, SignableInput::Transparent(input())] {
            assert_eq!(
                data.signature_hash(&context).unwrap_err(),
                SignatureHashError::VersionMismatch,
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
    fn transparent_signature_checks_the_actual_transaction_and_previous_output() {
        let script = Script::default();
        let other_script = Script(zcash_script::script::Code(vec![0x51]));
        for version in [
            TxVersion::V3,
            TxVersion::V4,
            TxVersion::V5,
            TxVersion::V6,
            TxVersion::V7,
        ] {
            let empty = PrecomputedSighashData::new(empty_tx(version), &()).unwrap();
            let data = PrecomputedSighashData::new(transparent_tx(version), &()).unwrap();
            let context = |count, index, hash_type, amount, script| {
                SignableInput::transparent(
                    version,
                    transparent_context(count, index, hash_type, amount, script),
                )
            };
            let valid = context(1, 0, SighashType::ALL, Zatoshis::ZERO, &script);
            assert!(data.signature_hash(&valid).is_ok());
            assert_eq!(
                empty.signature_hash(&valid).unwrap_err(),
                SignatureHashError::MissingBundle(BundleType::TRANSPARENT),
            );
            assert_eq!(
                data.signature_hash(&context(2, 1, SighashType::ALL, Zatoshis::ZERO, &script))
                    .unwrap_err(),
                SignatureHashError::IndexOutOfRange {
                    bundle_type: BundleType::TRANSPARENT,
                    index: 1
                },
            );
            if matches!(version, TxVersion::V5 | TxVersion::V6 | TxVersion::V7) {
                for (amount, script) in [
                    (Zatoshis::const_from_u64(1), &script),
                    (Zatoshis::ZERO, &other_script),
                ] {
                    assert_eq!(
                        data.signature_hash(&context(1, 0, SighashType::ALL, amount, script))
                            .unwrap_err(),
                        SignatureHashError::PrevoutMismatch { index: 0 },
                    );
                }
            }
        }
    }

    #[test]
    fn v7_transparent_signature_rejects_non_all_in_direct_context() {
        let script = Script::default();
        let data = PrecomputedSighashData::new(transparent_tx(TxVersion::V7), &()).unwrap();
        for hash_type in [
            SighashType::NONE,
            SighashType::SINGLE,
            SighashType::ALL_ANYONECANPAY,
        ] {
            let context = SignableInput::V7(V7SignatureContext::Transparent(transparent_context(
                1,
                0,
                hash_type,
                Zatoshis::ZERO,
                &script,
            )));
            assert_eq!(
                data.signature_hash(&context).unwrap_err(),
                SignatureHashError::InvalidV7HashType
            );
        }
    }

    #[test]
    fn v7_transparent_signature_index_accepts_u16_max_but_not_the_next_index() {
        let last_index = usize::from(u16::MAX);
        let count = last_index + 2;
        let mut tx = transparent_tx(TxVersion::V7);
        let bundle = tx.transparent_bundle.as_mut().unwrap();
        bundle.vin.resize_with(count, || {
            TxIn::from_parts(OutPoint::fake(), Script::default(), u32::MAX)
        });
        let data = PrecomputedSighashData::new_zip244_with_context(
            tx,
            &(),
            &TransparentSigningContext::new(vec![
                (
                    OutPoint::fake(),
                    TxOut::new(Zatoshis::ZERO, Script::default()),
                );
                count
            ]),
        )
        .unwrap();
        let script = Script::default();
        let context = |index| {
            SignableInput::V7(V7SignatureContext::Transparent(transparent_context(
                count,
                index,
                SighashType::ALL,
                Zatoshis::ZERO,
                &script,
            )))
        };
        assert!(data.signature_hash(&context(last_index)).is_ok());
        assert_eq!(
            data.signature_hash(&context(last_index + 1)).unwrap_err(),
            SignatureHashError::IndexOverflow {
                index: last_index + 1
            },
        );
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

        let tx = TransactionData::<Authorized>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            0.into(),
            ValuePoolDeltas::empty(),
            Some(transparent_bundle(OutPoint::NULL)),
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
            TransparentInputsDigests::for_bundle(TxVersion::V5, bundle, &bundle.authorization)
                .unwrap()
                .is_none()
        );
        assert!(
            TransparentInputsDigests::for_bundle(TxVersion::V6, bundle, &bundle.authorization)
                .unwrap()
                .is_none()
        );
        assert!(
            TransparentInputsDigests::for_bundle(TxVersion::V7, bundle, &bundle.authorization)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            data.v7_txid.unwrap().as_ref().as_slice(),
            hex::decode(txid).unwrap()
        );
        let inputs = data.transparent_inputs_digests.as_ref().unwrap();
        assert_eq!(inputs.amounts().as_bytes(), hex::decode(amounts).unwrap());
        assert_eq!(inputs.scripts().as_bytes(), hex::decode(scripts).unwrap());
        let script = Script::default();
        let context = SignableInput::V7(V7SignatureContext::Transparent(transparent_context(
            1,
            0,
            SighashType::ALL,
            INPUT_VALUE,
            &script,
        )));
        assert!(data.signature_hash(&context).is_ok());
    }

    #[test]
    fn v7_without_transparent_inputs_caches_empty_digests() {
        let data = PrecomputedSighashData::new(empty_tx(TxVersion::V7), &()).unwrap();
        assert!(data.v7_txid.is_some());
        let inputs = data.transparent_inputs_digests.as_ref().unwrap();
        let empty = TransparentInputsDigests::empty();
        assert_eq!(inputs.amounts(), empty.amounts());
        assert_eq!(inputs.scripts(), empty.scripts());
        for version in [TxVersion::V5, TxVersion::V6] {
            let data = PrecomputedSighashData::new(empty_tx(version), &()).unwrap();
            assert!(data.v7_txid.is_none());
            assert!(data.transparent_inputs_digests.is_none());
        }
    }

    #[test]
    fn absent_transparent_bundle_rejects_outpoints_only_context() {
        struct OutpointsOnly;

        impl TransparentAuthorizingContext<Zatoshis> for OutpointsOnly {
            fn input_outpoints(&self) -> Option<Vec<OutPoint>> {
                Some(vec![OutPoint::NULL])
            }

            fn input_amounts(&self) -> Vec<Zatoshis> {
                vec![]
            }

            fn input_scriptpubkeys(&self) -> Vec<Script> {
                vec![]
            }
        }

        for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
            assert!(matches!(
                PrecomputedSighashData::new_zip244_with_context(
                    empty_tx(version),
                    &(),
                    &OutpointsOnly,
                ),
                Err(Zip244Error::Digest(
                    V7DigestError::MismatchedTransparentInputContext { index: 0 }
                ))
            ));
        }
    }
}
