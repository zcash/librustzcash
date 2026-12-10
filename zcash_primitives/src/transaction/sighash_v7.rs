use alloc::vec::Vec;

use ::transparent::{
    bundle::{TxOut, pq},
    sighash::{TransparentAuthorizingContext, TransparentSigningContext},
};
use blake2b_simd::Hash as Blake2bHash;
use corez::io::Write;
use zcash_encoding::CompactSize;
use zcash_protocol::value::Zatoshis;

use crate::transaction::{
    Bundles, IronwoodBundle, OrchardBundle, SaplingBundle, TransactionData, TransactionDigest,
    TransparentBundle, TxId, TxVersion, Zip244Digests,
    bytes::{
        OrchardSignatureBytes, PqOutputBytes, SaplingSignatureBytes, SighashInfo, TransactionBytes,
        TransparentInputEffectingBytes, TransparentOutPointBytes, V7AuthBundleBytes,
        V7EffectBundleBytes,
    },
    components::transparent::write_script,
    parts::{CheckV7Effects, ShieldedBalance, TransparentAccounting},
    sighash::{EmbeddedTransparentSigningPart, SighashError, SignatureHash, V7SignatureContext},
    sighash_v5::TransparentInputsDigests,
    txid::{TxIdDigester, hasher, to_txid_v7},
    zip248::{BundleDigestProvider, BundleId, BundleType, V7DigestError},
};

mod bundle_views;

pub use bundle_views::{V7ShieldedSigningPart, V7SigningInput, V7TransparentSigningPart};

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
use crate::transaction::zip248::BundleVariant;

#[cfg(test)]
mod bundle_view_tests;

/// The personalization of every [ZIP 248 variant 0] signature digest.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
const ZCASH_V7_SIGHASH_PERSONALIZATION: &[u8; 16] = b"ZcashSigHash_v7_";

/// [ZIP 248 §S.1]: the only defined sighash variant.
///
/// [ZIP 248 §S.1]: https://zips.z.cash/zip-0248#signature-digest
const V7_SIGHASH_VARIANT: u8 = 0x00;
/// Domain separator for the 100-byte PQ input context.
const PQ_SIGNATURE_CONTEXT: &[u8; 16] = b"ZTxPqSigContext_";
/// ZIP 248 S.4b: spent PQ coin values and spending conditions.
const PQ_SPENT_OUTPUTS_PERSONALIZATION: &[u8; 16] = b"ZTxPqSpentOutHsh";

/// Owned [ZIP 248] variant-0 signature commitments and signing metadata.
///
/// Construct this cache from typed effects or with [`TransactionBytes::v7_sighash_data`].
/// Construction is linear in the size of the effecting data and spent outputs; no proofs,
/// authorizing anchors, or shielded cryptographic decoding are needed.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248#variant-0-signature-digest
#[derive(Debug)]
pub struct V7SighashData {
    txid: TxId,
    spent_outputs: V7SpentOutputs,
    transparent: Option<TransparentSigningData>,
    sapling: Option<ShieldedSigningData>,
    orchard: Option<ShieldedSigningData>,
    ironwood: Option<ShieldedSigningData>,
}

#[derive(Debug)]
pub(super) struct V7SpentOutputs {
    pub(super) legacy: TransparentInputsDigests,
    pq_digest: Blake2bHash,
    pq_coins: Vec<pq::Output<Zatoshis>>,
}

impl V7SpentOutputs {
    pub(super) fn new(
        legacy: impl ExactSizeIterator<Item = TransparentOutPointBytes>,
        pq: impl ExactSizeIterator<Item = TransparentOutPointBytes>,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Self, V7DigestError> {
        let legacy = TransparentInputsDigests::for_inputs(legacy, context.spent_outputs())?;
        let pq_inputs = context.spent_pq_outputs();
        if pq_inputs.len() != pq.len() {
            return Err(V7DigestError::MissingPqInputContext {
                expected: pq.len(),
                actual: pq_inputs.len(),
            });
        }
        let mut pq_digest = hasher(PQ_SPENT_OUTPUTS_PERSONALIZATION);
        let mut pq_coins = Vec::with_capacity(pq.len());
        for (index, ((outpoint, coin), expected)) in pq_inputs.zip(pq).enumerate() {
            if TransparentOutPointBytes::from(outpoint) != expected {
                return Err(V7DigestError::MismatchedPqInputContext { index });
            }
            PqOutputBytes::from(coin)
                .write(&mut pq_digest)
                .expect("writing to a hasher is infallible");
            pq_coins.push(coin.clone());
        }
        Ok(Self {
            legacy,
            pq_digest: pq_digest.finalize(),
            pq_coins,
        })
    }
}

#[derive(Debug)]
struct TransparentSigningData {
    legacy: Vec<TransparentInputEffectingBytes>,
    pq: Vec<TransparentInputEffectingBytes>,
    legacy_variants: Vec<SighashVariant>,
    pq_variants: Vec<SighashVariant>,
}

impl TransparentSigningData {
    fn from_inputs<'a>(
        legacy: impl ExactSizeIterator<Item = TransparentInputEffectingBytes>,
        legacy_info: impl ExactSizeIterator<Item = Option<&'a SighashInfo>>,
        pq: impl ExactSizeIterator<Item = TransparentInputEffectingBytes>,
        pq_info: impl ExactSizeIterator<Item = Option<&'a SighashInfo>>,
    ) -> Result<Self, V7DigestError> {
        fn collect_inputs<'a>(
            inputs: impl ExactSizeIterator<Item = TransparentInputEffectingBytes>,
            info: impl ExactSizeIterator<Item = Option<&'a SighashInfo>>,
        ) -> Result<(Vec<TransparentInputEffectingBytes>, Vec<SighashVariant>), V7DigestError>
        {
            if inputs.len() != info.len() {
                return Err(V7DigestError::InvalidAuthEncoding {
                    key: V7EffectBundleBytes::TRANSPARENT_ID,
                });
            }
            let mut effects = Vec::with_capacity(inputs.len());
            let mut variants = Vec::with_capacity(inputs.len());
            for (effect, info) in inputs.zip(info) {
                effects.push(effect);
                variants.push(info.map_or(SighashVariant::Variant0, SighashVariant::from_info));
            }
            Ok((effects, variants))
        }

        let (legacy, legacy_variants) = collect_inputs(legacy, legacy_info)?;
        let (pq, pq_variants) = collect_inputs(pq, pq_info)?;
        Ok(Self {
            legacy,
            pq,
            legacy_variants,
            pq_variants,
        })
    }

    fn from_part<P: V7TransparentSigningPart>(bundle: &P::Bundle) -> Result<Self, V7DigestError> {
        Self::from_inputs(
            P::legacy_input_effects(bundle),
            P::v7_legacy_signing_info(bundle)?,
            P::pq_input_effects(bundle),
            P::v7_pq_signing_info(bundle)?,
        )
    }

    fn from_effects(
        effects: &V7EffectBundleBytes,
        auth: Option<&V7AuthBundleBytes>,
    ) -> Result<Self, V7DigestError> {
        let V7EffectBundleBytes::Transparent(effects) = effects else {
            return Err(V7DigestError::OpaqueTransparentEffects(
                effects.digest_key(),
            ));
        };
        let (legacy_auth, pq_auth) = match auth {
            Some(V7AuthBundleBytes::Transparent(auth)) => {
                (Some(auth.inputs()), Some(auth.pq_inputs()))
            }
            None => (None, None),
            Some(_) => unreachable!("authorization matches recognized effects"),
        };
        Self::from_inputs(
            effects.inputs().iter().cloned(),
            bundle_views::signing_info(legacy_auth, effects.inputs().len()),
            effects.pq_inputs().iter().cloned(),
            bundle_views::signing_info(pq_auth, effects.pq_inputs().len()),
        )
    }
}

#[derive(Debug)]
enum ShieldedSigningData {
    Known {
        /// One variant per signature, in Sapling Spend or Orchard/Ironwood action order.
        spend_variants: Vec<SighashVariant>,
        binding_variant: SighashVariant,
    },
    Opaque(BundleId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SighashVariant {
    Variant0,
    Unrecognized,
}

impl SighashVariant {
    fn from_info(info: &SighashInfo) -> Self {
        match info {
            SighashInfo::V0 => Self::Variant0,
            SighashInfo::Unrecognized { .. } => Self::Unrecognized,
        }
    }
}

impl ShieldedSigningData {
    fn from_part<P: V7ShieldedSigningPart<B>, B>(bundle: &B) -> Result<Self, V7DigestError> {
        Ok(Self::Known {
            spend_variants: P::v7_spend_signing_info(bundle)?
                .map(|info| info.map_or(SighashVariant::Variant0, SighashVariant::from_info))
                .collect(),
            binding_variant: P::v7_binding_signing_info(bundle)
                .map_or(SighashVariant::Variant0, SighashVariant::from_info),
        })
    }

    /// The variants for typed bundles and byte bundles without authorization.
    fn variant0(count: usize) -> Self {
        Self::Known {
            spend_variants: alloc::vec![SighashVariant::Variant0; count],
            binding_variant: SighashVariant::Variant0,
        }
    }

    fn from_effects(effects: &V7EffectBundleBytes, auth: Option<&V7AuthBundleBytes>) -> Self {
        let count = match effects {
            V7EffectBundleBytes::Sapling(effects) => effects.spends().len(),
            V7EffectBundleBytes::Orchard(effects) | V7EffectBundleBytes::Ironwood(effects) => {
                effects.actions().len()
            }
            _ => return Self::Opaque(effects.digest_key()),
        };
        let (spend_variants, binding_info) = match auth {
            Some(V7AuthBundleBytes::Sapling(auth)) => (
                auth.spend_auth_sigs()
                    .iter()
                    .map(|sig| SighashVariant::from_info(sig.sighash_info()))
                    .collect(),
                auth.binding_sig().map(SaplingSignatureBytes::sighash_info),
            ),
            Some(V7AuthBundleBytes::Orchard(auth) | V7AuthBundleBytes::Ironwood(auth)) => (
                auth.spend_auth_sigs()
                    .iter()
                    .map(|sig| SighashVariant::from_info(sig.sighash_info()))
                    .collect(),
                auth.binding_sig().map(OrchardSignatureBytes::sighash_info),
            ),
            None => return Self::variant0(count),
            Some(_) => unreachable!("authorization matches recognized effects"),
        };
        Self::Known {
            spend_variants,
            binding_variant: binding_info
                .map_or(SighashVariant::Variant0, SighashVariant::from_info),
        }
    }
}

impl V7SighashData {
    /// Precomputes variant-0 commitments using the transparent bundle's spent-output context.
    ///
    /// Returns the errors of [`Self::from_transaction`]. If the transaction stores
    /// transparent effects as a retained bundle, supply the coins separately with
    /// [`Self::from_transaction`].
    pub fn from_authorizing_context<B: Bundles>(
        tx: &TransactionData<B>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self, V7DigestError>
    where
        B::Transparent: EmbeddedTransparentSigningPart
            + V7TransparentSigningPart
            + TransparentAccounting
            + CheckV7Effects<TransparentBundle<B>>,
        B::Sapling: V7ShieldedSigningPart<SaplingBundle<B>>
            + ShieldedBalance<SaplingBundle<B>>
            + CheckV7Effects<SaplingBundle<B>>,
        B::Orchard: V7ShieldedSigningPart<OrchardBundle<B>>
            + ShieldedBalance<OrchardBundle<B>>
            + CheckV7Effects<OrchardBundle<B>>,
        B::Ironwood: V7ShieldedSigningPart<IronwoodBundle<B>>
            + ShieldedBalance<IronwoodBundle<B>>
            + CheckV7Effects<IronwoodBundle<B>>,
        TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
    {
        match tx.transparent_bundle() {
            Some(bundle) => {
                Self::from_transaction(tx, provider, B::Transparent::embedded_context(bundle))
            }
            None => Self::from_transaction(
                tx,
                provider,
                &TransparentSigningContext::new(Vec::new(), Vec::new()),
            ),
        }
    }

    /// Precomputes variant-0 commitments from a typed V7 transaction.
    ///
    /// Supply each outpoint-bound spent output in its input list's transaction order.
    /// Spent outputs and effecting digests from `provider` are trusted. This does not
    /// perform consensus validation.
    ///
    /// # Errors
    ///
    /// Returns an error for another transaction version, opaque transparent effects,
    /// invalid or unresolved effecting data, or missing, mismatched or unencodable coins.
    pub fn from_transaction<B: Bundles>(
        tx: &TransactionData<B>,
        provider: &impl BundleDigestProvider,
        spent_outputs: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Self, V7DigestError>
    where
        B::Transparent:
            V7TransparentSigningPart + TransparentAccounting + CheckV7Effects<TransparentBundle<B>>,
        B::Sapling: V7ShieldedSigningPart<SaplingBundle<B>>
            + ShieldedBalance<SaplingBundle<B>>
            + CheckV7Effects<SaplingBundle<B>>,
        B::Orchard: V7ShieldedSigningPart<OrchardBundle<B>>
            + ShieldedBalance<OrchardBundle<B>>
            + CheckV7Effects<OrchardBundle<B>>,
        B::Ironwood: V7ShieldedSigningPart<IronwoodBundle<B>>
            + ShieldedBalance<IronwoodBundle<B>>
            + CheckV7Effects<IronwoodBundle<B>>,
        TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
    {
        if tx.version() != TxVersion::V7 {
            return Err(V7DigestError::NotV7);
        }
        let retained = |bundle_type| tx.uninterpreted_bundles().get(&bundle_type);
        let transparent = match retained(BundleType::TRANSPARENT) {
            Some(bundle) if tx.transparent_bundle().is_some() => {
                return Err(V7DigestError::DuplicateBundleType { key: bundle.id() });
            }
            Some(bundle) => Some(TransparentSigningData::from_effects(
                bundle.effects(),
                bundle.auth(),
            )?),
            None => tx
                .transparent_bundle()
                .map(TransparentSigningData::from_part::<B::Transparent>)
                .transpose()?,
        };
        let shielded =
            |bundle_type, selected: Option<Result<ShieldedSigningData, V7DigestError>>| {
                match retained(bundle_type) {
                    Some(bundle) => Ok(Some(ShieldedSigningData::from_effects(
                        bundle.effects(),
                        bundle.auth(),
                    ))),
                    None => selected.transpose(),
                }
            };
        Self::prepare(
            || {
                Ok(to_txid_v7(
                    tx.consensus_branch_id().into(),
                    &tx.txid_digests(provider)?,
                ))
            },
            spent_outputs,
            transparent,
            shielded(
                BundleType::SAPLING,
                tx.sapling_bundle()
                    .map(ShieldedSigningData::from_part::<B::Sapling, _>),
            )?,
            shielded(
                BundleType::ORCHARD,
                tx.orchard_bundle()
                    .map(ShieldedSigningData::from_part::<B::Orchard, _>),
            )?,
            shielded(
                BundleType::IRONWOOD,
                tx.ironwood_bundle()
                    .map(ShieldedSigningData::from_part::<B::Ironwood, _>),
            )?,
        )
    }

    pub(super) fn from_bytes(
        tx: &TransactionBytes,
        provider: &impl BundleDigestProvider,
        spent_outputs: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Self, V7DigestError> {
        let body = tx.body().as_v7().ok_or(V7DigestError::NotV7)?;
        let transparent = body
            .effect_bundle(BundleType::TRANSPARENT)
            .map(|effects| {
                TransparentSigningData::from_effects(
                    effects,
                    body.auth_bundle(BundleType::TRANSPARENT),
                )
            })
            .transpose()?;
        let shielded = |bundle_type| {
            body.effect_bundle(bundle_type).map(|effects| {
                ShieldedSigningData::from_effects(effects, body.auth_bundle(bundle_type))
            })
        };
        Self::prepare(
            || tx.v7_txid(provider),
            spent_outputs,
            transparent,
            shielded(BundleType::SAPLING),
            shielded(BundleType::ORCHARD),
            shielded(BundleType::IRONWOOD),
        )
    }

    fn prepare(
        txid: impl FnOnce() -> Result<TxId, V7DigestError>,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
        transparent: Option<TransparentSigningData>,
        sapling: Option<ShieldedSigningData>,
        orchard: Option<ShieldedSigningData>,
        ironwood: Option<ShieldedSigningData>,
    ) -> Result<Self, V7DigestError> {
        fn prevouts(
            inputs: &[TransparentInputEffectingBytes],
        ) -> impl ExactSizeIterator<Item = TransparentOutPointBytes> + '_ {
            inputs.iter().map(|input| *input.prevout())
        }
        let spent_outputs = V7SpentOutputs::new(
            prevouts(transparent.as_ref().map_or(&[], |t| t.legacy.as_slice())),
            prevouts(transparent.as_ref().map_or(&[], |t| t.pq.as_slice())),
            context,
        )?;
        Ok(Self {
            txid: txid()?,
            spent_outputs,
            transparent,
            sapling,
            orchard,
            ironwood,
        })
    }

    /// Returns the ZIP 248 effecting commitment shared by all signature digests.
    pub fn txid(&self) -> TxId {
        self.txid
    }

    #[cfg(all(test, feature = "sapling", feature = "orchard"))]
    pub(super) fn spent_outputs(&self) -> &V7SpentOutputs {
        &self.spent_outputs
    }

    /// Returns the effecting fields and validated spent coin of a legacy transparent input.
    ///
    /// Returns `None` if there is no legacy input at `index`. This does not check
    /// whether the signature's `sighashInfo` is supported.
    pub fn transparent_input(
        &self,
        index: usize,
    ) -> Option<(&TransparentInputEffectingBytes, &TxOut<Zatoshis>)> {
        self.transparent
            .as_ref()?
            .legacy
            .get(index)
            .zip(self.spent_outputs.legacy.prevout(index))
    }

    /// Computes the variant-0 digest for the selected signature.
    ///
    /// Time is independent of the number of bundles, inputs, and outputs. An absent
    /// authorizing entry permits variant-0 signing.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing or opaque target, an out-of-range or unencodable
    /// index, or unsupported `sighashInfo` on the selected signature.
    pub fn signature_hash(
        &self,
        context: &V7SignatureContext,
    ) -> Result<SignatureHash, SighashError> {
        let bundle_type = context.bundle_type();
        let key = match bundle_type {
            BundleType::TRANSPARENT => V7EffectBundleBytes::TRANSPARENT_ID,
            BundleType::SAPLING => V7EffectBundleBytes::SAPLING_ID,
            BundleType::ORCHARD => V7EffectBundleBytes::ORCHARD_ID,
            BundleType::IRONWOOD => V7EffectBundleBytes::IRONWOOD_ID,
            _ => unreachable!("only signature-bearing bundles can be selected"),
        };
        let (index, input, unsupported) = match *context {
            V7SignatureContext::Transparent { index } | V7SignatureContext::Pq { index } => {
                let transparent = self
                    .transparent
                    .as_ref()
                    .ok_or(SighashError::MissingBundle(bundle_type))?;
                if matches!(context, V7SignatureContext::Pq { .. }) {
                    let encoded = checked_v7_index(bundle_type, index, transparent.pq.len())?;
                    (
                        Some(encoded),
                        SignatureInput::Pq(
                            &transparent.pq[index],
                            &self.spent_outputs.pq_coins[index],
                        ),
                        matches!(transparent.pq_variants[index], SighashVariant::Unrecognized),
                    )
                } else {
                    let encoded = checked_v7_index(bundle_type, index, transparent.legacy.len())?;
                    let coin = self
                        .spent_outputs
                        .legacy
                        .prevout(index)
                        .expect("precomputation binds a coin to each input");
                    (
                        Some(encoded),
                        SignatureInput::Transparent(&transparent.legacy[index], coin),
                        matches!(
                            transparent.legacy_variants[index],
                            SighashVariant::Unrecognized
                        ),
                    )
                }
            }
            _ => {
                let shielded = match bundle_type {
                    BundleType::SAPLING => &self.sapling,
                    BundleType::ORCHARD => &self.orchard,
                    BundleType::IRONWOOD => &self.ironwood,
                    _ => unreachable!("transparent selections handled above"),
                };
                match shielded
                    .as_ref()
                    .ok_or(SighashError::MissingBundle(bundle_type))?
                {
                    ShieldedSigningData::Opaque(key) => {
                        return Err(SighashError::OpaqueSigningBundle(*key));
                    }
                    ShieldedSigningData::Known {
                        spend_variants,
                        binding_variant,
                    } => {
                        let (index, variant) = match context.index() {
                            Some(index) => {
                                let count = spend_variants.len();
                                let variant = spend_variants.get(index).ok_or(
                                    SighashError::IndexOutOfRange {
                                        bundle_type,
                                        index,
                                        count,
                                    },
                                )?;
                                (Some(checked_v7_index(bundle_type, index, count)?), variant)
                            }
                            None => (None, binding_variant),
                        };
                        (
                            index,
                            SignatureInput::Shielded,
                            matches!(variant, SighashVariant::Unrecognized),
                        )
                    }
                }
            }
        };
        if unsupported {
            return Err(SighashError::UnsupportedSighashInfo {
                bundle: key,
                index: context.index(),
            });
        }
        Ok(SignatureHash(v7_signature_hash_precomputed(
            key,
            input,
            index,
            &self.txid,
            &self.spent_outputs,
        )))
    }
}

pub(super) fn checked_v7_index(
    bundle_type: super::zip248::BundleType,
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

pub(super) enum SignatureInput<'a> {
    Transparent(&'a TransparentInputEffectingBytes, &'a TxOut<Zatoshis>),
    Pq(&'a TransparentInputEffectingBytes, &'a pq::Output<Zatoshis>),
    Shielded,
}

/// Computes a [ZIP 248 variant 0] signature digest.
///
/// The preimage is `sighashVariant || txid_digest || amounts_sig_digest ||
/// scriptpubkeys_sig_digest || pq_spent_outputs_digest || compactSize(bundleType) ||
/// compactSize(bundleVariant) ||
/// signature_context`, hashed under the `ZcashSigHash_v7_` personalization. The
/// signature context is the final field, with no length prefix.
///
/// `txid_digest` is the cached [ZIP 248 §S.2] digest.
/// `inputs_digests` are the [ZIP 248 §S.3], [§S.4], and S.4b
/// digests of every spent transparent coin, which every signature
/// commits to regardless of its bundle, including the personalized empty-list hashes
/// when the transaction has no transparent inputs.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
/// [ZIP 248 §S.2]: https://zips.z.cash/zip-0248#s-2-txid_digest
/// [ZIP 248 §S.3]: https://zips.z.cash/zip-0248#s-3-amounts_sig_digest
/// [§S.4]: https://zips.z.cash/zip-0248#s-4-scriptpubkeys_sig_digest
pub(super) fn v7_signature_hash_precomputed(
    bundle: BundleId,
    input: SignatureInput<'_>,
    index: Option<u16>,
    txid_digest: &TxId,
    inputs_digests: &V7SpentOutputs,
) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_SIGHASH_PERSONALIZATION);
    h.write_all(&[V7_SIGHASH_VARIANT])
        .expect("writing to a hasher is infallible");
    h.write_all(txid_digest.as_ref())
        .expect("writing to a hasher is infallible");
    h.write_all(inputs_digests.legacy.amounts().as_bytes())
        .expect("writing to a hasher is infallible");
    h.write_all(inputs_digests.legacy.scripts().as_bytes())
        .expect("writing to a hasher is infallible");
    h.write_all(inputs_digests.pq_digest.as_bytes())
        .expect("writing to a hasher is infallible");

    // S.5 and S.6.
    CompactSize::write_unbounded(&mut h, bundle.bundle_type().to_u64())
        .expect("writing to a hasher is infallible");
    CompactSize::write_unbounded(&mut h, bundle.bundle_variant().to_u64())
        .expect("writing to a hasher is infallible");

    // S.7.
    match input {
        SignatureInput::Transparent(input, coin) => {
            input.prevout().write(&mut h).expect("infallible");
            h.write_all(&coin.value().to_i64_le_bytes())
                .expect("infallible");
            write_script(&mut h, coin.script_pubkey()).expect("precomputed script is encodable");
            h.write_all(&input.sequence().to_le_bytes())
                .expect("infallible");
        }
        SignatureInput::Pq(input, coin) => {
            h.write_all(PQ_SIGNATURE_CONTEXT).expect("infallible");
            input.prevout().write(&mut h).expect("infallible");
            PqOutputBytes::from(coin).write(&mut h).expect("infallible");
            h.write_all(&input.sequence().to_le_bytes())
                .expect("infallible");
        }
        SignatureInput::Shielded => {}
    }
    if let Some(index) = index {
        h.write_all(&index.to_le_bytes())
            .expect("writing to a hasher is infallible");
    }

    h.finalize()
}

/// Computes uncached digests for direct digest-vector tests.
#[cfg(all(test, feature = "sapling", feature = "orchard"))]
pub(crate) fn v7_signature_hash<B: Bundles>(
    tx: &TransactionData<B>,
    context: &V7SignatureContext,
    txid_parts: &crate::transaction::Zip244Digests<Blake2bHash>,
) -> Blake2bHash {
    let txid = crate::transaction::txid::to_txid_v7(tx.consensus_branch_id.into(), txid_parts);
    let empty_inputs = V7SpentOutputs::new(
        core::iter::empty(),
        core::iter::empty(),
        &TransparentSigningContext::new(Vec::new(), Vec::new()),
    )
    .expect("the fixture has no inputs");
    assert_ne!(
        context.bundle_type(),
        super::zip248::BundleType::TRANSPARENT
    );
    v7_signature_hash_precomputed(
        BundleId::new(context.bundle_type(), BundleVariant::DEFAULT),
        SignatureInput::Shielded,
        context.index().map(|index| u16::try_from(index).unwrap()),
        &txid,
        &empty_inputs,
    )
}

#[cfg(test)]
mod transparent_variant_tests {
    use alloc::{vec, vec::Vec};
    use core::num::NonZeroU8;

    use transparent::{address::Script, bundle::pq};
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        value::{ZatBalance, Zatoshis},
    };

    use super::{
        BundleType, SighashError, SighashInfo, SighashVariant, TransactionBytes, TransactionData,
        TransparentInputEffectingBytes, TransparentOutPointBytes, TransparentSigningContext, TxId,
        V7AuthBundleBytes, V7EffectBundleBytes, V7SighashData, V7SignatureContext,
    };
    use crate::transaction::{
        bytes::{
            TransparentAuthBytes, TransparentEffectsBytes, TransparentInputAuthBytes,
            V7TransactionBodyBytes,
        },
        parts::{Absent, BundleSet, Transparent},
    };

    const LEGACY_COUNT: usize = 5;
    const PQ_COUNT: usize = 6;

    fn effects() -> TransparentEffectsBytes {
        let input = TransparentInputEffectingBytes::from_parts(
            TransparentOutPointBytes::from_parts(TxId::from_bytes([1; _]), 0),
            u32::MAX,
        );
        TransparentEffectsBytes::from_parts(
            vec![input.clone(); LEGACY_COUNT],
            vec![],
            vec![input; PQ_COUNT],
            vec![],
            0,
        )
    }

    fn spent_outputs(effects: &TransparentEffectsBytes) -> TransparentSigningContext<Zatoshis> {
        TransparentSigningContext::new(
            effects
                .inputs()
                .iter()
                .map(|input| {
                    (
                        (*input.prevout()).into(),
                        transparent::bundle::TxOut::new(Zatoshis::ZERO, Script::default()),
                    )
                })
                .collect(),
            effects
                .pq_inputs()
                .iter()
                .map(|input| {
                    (
                        (*input.prevout()).into(),
                        pq::Output::new(
                            Zatoshis::ZERO,
                            pq::Scheme::BONSAI,
                            pq::Commitment::from_bytes([0; _]),
                        ),
                    )
                })
                .collect(),
        )
    }

    fn byte_cache(auth: Option<TransparentAuthBytes>) -> V7SighashData {
        let effects = effects();
        let context = spent_outputs(&effects);
        TransactionBytes::from_v7_parts(
            BranchId::Nu8.into(),
            BlockHeight::from_u32(100),
            V7TransactionBodyBytes::from_parts(
                vec![],
                vec![V7EffectBundleBytes::Transparent(effects)],
                auth.into_iter()
                    .map(V7AuthBundleBytes::Transparent)
                    .collect(),
            )
            .unwrap(),
        )
        .unwrap()
        .v7_sighash_data(&(), &context)
        .unwrap()
    }

    fn assert_invalid_indices(cache: &V7SighashData) {
        for (count, context) in [
            (
                LEGACY_COUNT,
                (|index| V7SignatureContext::Transparent { index }) as fn(usize) -> _,
            ),
            (
                PQ_COUNT,
                (|index| V7SignatureContext::Pq { index }) as fn(usize) -> _,
            ),
        ] {
            for index in [count, usize::MAX] {
                assert_eq!(
                    cache.signature_hash(&context(index)).unwrap_err(),
                    SighashError::IndexOutOfRange {
                        bundle_type: BundleType::TRANSPARENT,
                        index,
                        count,
                    },
                );
            }
        }
    }

    #[test]
    fn typed_and_absent_auth_store_one_variant_per_transparent_input() {
        let effects = effects();
        let tx = TransactionData::<
            BundleSet<
                Transparent<transparent::bundle::EffectsOnly>,
                Absent,
                Absent,
                Absent,
                Absent,
            >,
        >::from_parts_v7(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            ZatBalance::zero(),
            |_| Some(Zatoshis::ZERO),
            Zatoshis::ZERO,
            Zatoshis::ZERO,
            effects.clone().into_effects().unwrap(),
            None,
            None,
            None,
        )
        .unwrap();
        let typed = V7SighashData::from_transaction(&tx, &(), &spent_outputs(&effects)).unwrap();
        let absent_auth = byte_cache(None);
        for cache in [&typed, &absent_auth] {
            let transparent = cache.transparent.as_ref().unwrap();
            assert_eq!(
                transparent.legacy_variants,
                [SighashVariant::Variant0; LEGACY_COUNT]
            );
            assert_eq!(
                transparent.pq_variants,
                [SighashVariant::Variant0; PQ_COUNT]
            );
            for context in (0..LEGACY_COUNT)
                .map(|index| V7SignatureContext::Transparent { index })
                .chain((0..PQ_COUNT).map(|index| V7SignatureContext::Pq { index }))
            {
                assert_eq!(
                    cache.signature_hash(&context).unwrap().as_ref(),
                    absent_auth.signature_hash(&context).unwrap().as_ref(),
                );
            }
            assert_invalid_indices(cache);
        }
    }

    #[test]
    fn transparent_variant_lookup_uses_every_auth_position() {
        let v0 = SighashInfo::V0;
        let unknown = SighashInfo::Unrecognized {
            variant: NonZeroU8::MIN,
            associated_data: vec![0xAA],
        };
        let legacy = [&v0, &unknown, &v0, &unknown, &v0];
        let pq = [&unknown, &v0, &unknown, &v0, &v0, &v0];
        let auth = |infos: &[&SighashInfo]| -> Vec<_> {
            infos
                .iter()
                .map(|info| {
                    TransparentInputAuthBytes::from_parts((*info).clone(), Default::default())
                })
                .collect()
        };
        let cache = byte_cache(Some(TransparentAuthBytes::from_parts(
            auth(&legacy),
            auth(&pq),
        )));
        let baseline = byte_cache(None);
        let transparent = cache.transparent.as_ref().unwrap();
        assert_eq!(
            transparent.legacy_variants,
            legacy.map(SighashVariant::from_info)
        );
        assert_eq!(transparent.pq_variants, pq.map(SighashVariant::from_info));
        for (context, info) in legacy
            .into_iter()
            .enumerate()
            .map(|(index, info)| (V7SignatureContext::Transparent { index }, info))
            .chain(
                pq.into_iter()
                    .enumerate()
                    .map(|(index, info)| (V7SignatureContext::Pq { index }, info)),
            )
        {
            let expected = if matches!(info, SighashInfo::V0) {
                baseline.signature_hash(&context).map(|hash| *hash.as_ref())
            } else {
                Err(SighashError::UnsupportedSighashInfo {
                    bundle: V7EffectBundleBytes::TRANSPARENT_ID,
                    index: context.index(),
                })
            };
            assert_eq!(
                cache.signature_hash(&context).map(|hash| *hash.as_ref()),
                expected,
            );
        }
        assert_invalid_indices(&cache);
    }
}

#[cfg(test)]
mod shielded_variant_tests {
    use alloc::vec;
    use core::num::NonZeroU8;

    use super::{
        BundleType, OrchardSignatureBytes, ShieldedSigningData, SighashError, SighashInfo,
        SighashVariant, TransparentSigningContext, TxId, V7AuthBundleBytes, V7EffectBundleBytes,
        V7SighashData, V7SignatureContext,
    };
    use crate::transaction::bytes::{OrchardActionBytes, V7OrchardAuthBytes, V7OrchardBundleBytes};

    fn orchard_effects(count: usize) -> V7EffectBundleBytes {
        let action =
            OrchardActionBytes::from_parts([0; _], [0; _], [0; _], [0; _], [0; _], [0; _], [0; _]);
        V7EffectBundleBytes::Orchard(V7OrchardBundleBytes::from_parts(vec![action; count], 0))
    }

    #[test]
    fn typed_and_absent_auth_store_one_variant_per_signature() {
        const COUNT: usize = 3;

        for data in [
            ShieldedSigningData::variant0(COUNT),
            ShieldedSigningData::from_effects(&orchard_effects(COUNT), None),
        ] {
            let ShieldedSigningData::Known {
                spend_variants,
                binding_variant,
            } = data
            else {
                panic!("expected a recognized bundle");
            };
            assert_eq!(spend_variants, [SighashVariant::Variant0; COUNT]);
            assert_eq!(binding_variant, SighashVariant::Variant0);
        }
    }

    #[test]
    fn shielded_variant_lookup_uses_every_auth_position() {
        let v0 = SighashInfo::V0;
        let unknown = SighashInfo::Unrecognized {
            variant: NonZeroU8::MIN,
            associated_data: vec![0xAA],
        };
        let infos = [&v0, &unknown, &v0, &unknown, &v0];
        let count = infos.len();
        let auth = V7AuthBundleBytes::Orchard(V7OrchardAuthBytes::from_parts(
            Some([0; _]),
            vec![],
            infos
                .map(|info| OrchardSignatureBytes::from_parts(info.clone(), [0; _]))
                .into(),
            Some(OrchardSignatureBytes::from_parts(v0.clone(), [0; _])),
        ));
        let effects = orchard_effects(count);
        let bundle = effects.digest_key();
        let cache = V7SighashData::prepare(
            || Ok(TxId::from_bytes([0; _])),
            &TransparentSigningContext::new(vec![], vec![]),
            None,
            None,
            Some(ShieldedSigningData::from_effects(&effects, Some(&auth))),
            None,
        )
        .unwrap();

        for (index, info) in infos.into_iter().enumerate() {
            let result = cache.signature_hash(&V7SignatureContext::OrchardAction { index });
            if matches!(info, SighashInfo::V0) {
                assert!(result.is_ok());
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    SighashError::UnsupportedSighashInfo {
                        bundle,
                        index: Some(index),
                    },
                );
            }
        }
        assert!(
            cache
                .signature_hash(&V7SignatureContext::OrchardBinding)
                .is_ok()
        );
        for index in [count, usize::MAX] {
            assert_eq!(
                cache
                    .signature_hash(&V7SignatureContext::OrchardAction { index })
                    .unwrap_err(),
                SighashError::IndexOutOfRange {
                    bundle_type: BundleType::ORCHARD,
                    index,
                    count,
                },
            );
        }
    }
}
