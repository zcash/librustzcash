//! Owned ZIP 248 signature-hash precomputation.
//!
//! Both byte and typed transactions populate [`V7SighashData`] with two kinds of data:
//!
//! - Shared commitments: the transaction ID and digests of all spent transparent outputs
//!   (legacy amounts, legacy scriptPubKeys, and PQ coins).
//! - Signature layout: transparent outpoints and sequences, shielded Spend/action counts,
//!   and the sighash variant for each signature. Legacy and PQ inputs belong to the same
//!   transparent bundle but have independent, zero-based index spaces.
//!
//! Construction binds previous-output context to those input lists. The source byte body
//! or retained bundle already ensures that effects and authorization have matching kinds
//! and counts. Typed authorization implies variant 0; byte authorization is classified
//! without rejecting unrecognized `sighashInfo`. Absent authorization permits an explicit
//! variant-0 request, so digests can be computed for unsigned or pruned transactions.
//!
//! Signature selection checks the requested position and only that signature's variant.
//! It then borrows the corresponding context from the cache for the ZIP 248 encoder.
//! Unrecognized `sighashInfo` elsewhere does not prevent computing the selected digest.
//!
//! Every signature, including shielded and binding signatures, commits to all spent
//! transparent outputs. If the transparent effects are opaque or the previous outputs
//! are unavailable, the cache can hold the transaction ID but cannot produce any signature
//! digest. Retaining a recognized effect bundle as bytes does not make it opaque: its
//! signing layout is still known, unlike that of an unrecognized effects variant.

use alloc::{collections::BTreeMap, vec::Vec};

use transparent::{
    bundle::{Bundle, OutPoint, pq},
    sighash::{SighashType, SignableInput as TransparentInput},
};
use zcash_protocol::value::Zatoshis;

use super::{
    SighashError, SignatureHash, TransparentAuthorizingContext, V7SignatureContext,
    checked_v7_index,
};
use crate::transaction::{
    Authorization, TransactionData, TxId,
    bytes::{
        SighashInfo, V7AuthBundleBytes as AuthBytes, V7EffectBundleBytes as EffectBytes,
        V7TransactionBodyBytes,
        transparent::{TransparentInputAuthBytes, TransparentInputEffectingBytes},
    },
    sighash_v5::TransparentInputsDigests,
    sighash_v7::{LegacyTransparentContext, PqContext, SignatureContext, v7_signature_hash_core},
    zip248::{BundleId, BundleType, V7DigestError},
};

/// A variant-0 signature position in a version 7 transaction.
///
/// Indices are zero-based within the selected list. Legacy and PQ inputs are
/// separate lists in the same transparent bundle.
///
/// Selecting a legacy transparent input requests `SIGHASH_ALL`; script verifiers must
/// separately enforce that hash-type byte on every nonempty signature.
#[derive(Clone, Copy, Debug)]
pub enum V7SignatureSelector {
    /// The input at `index` in the legacy transparent input list.
    Transparent { index: usize },
    /// The PQ input at `index` in the independent PQ input list.
    ///
    /// Its spent coin comes from the outpoint-bound previous-output context. The digest
    /// is embedded in, but is not itself, the PQ protocol's network-separated signing
    /// message.
    Pq { index: usize },
    /// The Sapling Spend at `index`.
    SaplingSpend { index: usize },
    /// The Sapling binding signature.
    SaplingBinding,
    /// The Orchard action at `index`.
    OrchardAction { index: usize },
    /// The Orchard binding signature.
    OrchardBinding,
    /// The Ironwood action at `index`.
    IronwoodAction { index: usize },
    /// The Ironwood binding signature.
    IronwoodBinding,
}

impl V7SignatureSelector {
    fn bundle_type(self) -> BundleType {
        match self {
            Self::Transparent { .. } | Self::Pq { .. } => BundleType::TRANSPARENT,
            Self::SaplingSpend { .. } | Self::SaplingBinding => BundleType::SAPLING,
            Self::OrchardAction { .. } | Self::OrchardBinding => BundleType::ORCHARD,
            Self::IronwoodAction { .. } | Self::IronwoodBinding => BundleType::IRONWOOD,
        }
    }
}

impl From<&V7SignatureContext<'_>> for V7SignatureSelector {
    /// Projects only the signature position. For legacy transparent inputs, this
    /// discards the supplied hash type and input data; hashing with the selector does
    /// not perform the typed request's correspondence checks.
    fn from(context: &V7SignatureContext<'_>) -> Self {
        match context {
            V7SignatureContext::Transparent(input) => Self::Transparent {
                index: *input.index(),
            },
            V7SignatureContext::Pq { index } => Self::Pq { index: *index },
            V7SignatureContext::SaplingSpend { index } => Self::SaplingSpend { index: *index },
            V7SignatureContext::SaplingBinding => Self::SaplingBinding,
            V7SignatureContext::OrchardAction { index } => Self::OrchardAction { index: *index },
            V7SignatureContext::OrchardBinding => Self::OrchardBinding,
            V7SignatureContext::IronwoodAction { index } => Self::IronwoodAction { index: *index },
            V7SignatureContext::IronwoodBinding => Self::IronwoodBinding,
        }
    }
}

/// The digest algorithm selected by a signature's `sighashInfo`.
///
/// Typed authorization implies variant 0. When byte authorization is absent, the
/// cache also uses `Variant0` to permit an explicit variant-0 request.
#[derive(Clone, Copy, Debug)]
enum SighashVariant {
    /// Sighash variant 0, from `SighashInfo::V0` or implied.
    Variant0,
    /// A nonzero sighash variant, which this crate does not implement.
    ///
    /// Cached without the raw bytes; rejected only if this signature is selected.
    Unrecognized,
}

impl SighashVariant {
    fn from_info(info: &SighashInfo) -> Self {
        match info {
            SighashInfo::V0 => Self::Variant0,
            SighashInfo::Unrecognized { .. } => Self::Unrecognized,
        }
    }

    fn require_variant0(self, id: BundleId) -> Result<(), SighashError> {
        match self {
            Self::Variant0 => Ok(()),
            Self::Unrecognized => Err(SighashError::UnsupportedV7SighashInfo(id)),
        }
    }
}

/// One legacy or PQ input's signing fields, without proof or signature bytes.
#[derive(Debug)]
struct TransparentSigningInput {
    outpoint: OutPoint,
    sequence: u32,
    sighash_variant: SighashVariant,
}

impl TransparentSigningInput {
    fn from_typed(outpoint: &OutPoint, sequence: u32) -> Self {
        Self {
            outpoint: outpoint.clone(),
            sequence,
            sighash_variant: SighashVariant::Variant0,
        }
    }

    /// Pairs entries by position within one input list. Present authorization must
    /// already have the same count as `effects`.
    fn from_bytes(
        effects: &[TransparentInputEffectingBytes],
        auth: Option<&[TransparentInputAuthBytes]>,
    ) -> Vec<Self> {
        effects
            .iter()
            .enumerate()
            .map(|(index, input)| Self {
                outpoint: OutPoint::from(*input.prevout()),
                sequence: input.sequence(),
                sighash_variant: auth.map_or(SighashVariant::Variant0, |auth| {
                    SighashVariant::from_info(auth[index].sighash_info())
                }),
            })
            .collect()
    }
}

/// Signing layout of a recognized transparent bundle.
///
/// Each list preserves its effect order. A legacy index selects a legacy previous
/// output; a PQ index selects a PQ coin. The lists are never concatenated.
#[derive(Debug)]
struct TransparentSigningBundle {
    legacy_inputs: Vec<TransparentSigningInput>,
    pq_inputs: Vec<TransparentSigningInput>,
}

impl TransparentSigningBundle {
    /// Preserves the two typed input lists in order, with implicit variant-0 support.
    fn from_typed<A: transparent::bundle::Authorization>(bundle: &Bundle<A, Zatoshis>) -> Self {
        Self {
            legacy_inputs: bundle
                .vin()
                .iter()
                .map(|input| TransparentSigningInput::from_typed(input.prevout(), input.sequence()))
                .collect(),
            pq_inputs: bundle
                .pq_inputs()
                .iter()
                .map(|input| TransparentSigningInput::from_typed(input.prevout(), input.sequence()))
                .collect(),
        }
    }

    /// Extracts input layout from the transparent slot's validated effects/auth pair.
    ///
    /// Recognized effects expose both input lists even when retained as bytes.
    /// An opaque effects variant has an unknown layout, so previous-output
    /// commitments cannot be computed, even with a supplied effects digest.
    fn from_bytes(
        effects: &EffectBytes,
        auth: Option<&AuthBytes>,
    ) -> Result<Self, TransparentInputsUnavailable> {
        let effects = match effects {
            EffectBytes::Transparent(effects) => effects,
            EffectBytes::Opaque(_) => return Err(TransparentInputsUnavailable::OpaqueEffects),
            _ => unreachable!("only transparent or opaque effects occupy the transparent slot"),
        };
        let auth = match auth {
            None => None,
            Some(AuthBytes::Transparent(auth)) => Some(auth),
            Some(_) => unreachable!("validated transparent effects/auth pair has matching kinds"),
        };
        // The byte body or retained bundle validates counts separately for each list.
        Ok(Self {
            legacy_inputs: TransparentSigningInput::from_bytes(
                effects.inputs(),
                auth.map(|a| a.inputs()),
            ),
            pq_inputs: TransparentSigningInput::from_bytes(
                effects.pq_inputs(),
                auth.map(|a| a.pq_inputs()),
            ),
        })
    }

    fn has_inputs(&self) -> bool {
        !self.legacy_inputs.is_empty() || !self.pq_inputs.is_empty()
    }
}

/// Sighash variants for the Spend/action signatures in one shielded bundle.
///
/// Positions follow Sapling Spend order or Orchard/Ironwood action order. The
/// binding signature is not indexed here; it has its own variant in
/// [`ShieldedSigningBundle`]. Selection checks the index before reading its variant.
#[derive(Debug)]
enum IndexedSighashVariants {
    /// All positions permit variant 0: typed authorization implies it, or byte
    /// authorization is absent. Only the effect count needs to be stored.
    ImplicitVariant0(usize),
    /// Present byte authorization supplies one `sighashInfo` per Spend/action.
    /// Classifications are stored in effect order, including unrecognized values.
    Explicit(Vec<SighashVariant>),
}

impl IndexedSighashVariants {
    fn count(&self) -> usize {
        match self {
            Self::ImplicitVariant0(count) => *count,
            Self::Explicit(variants) => variants.len(),
        }
    }

    /// `index` must have been checked against [`Self::count`].
    fn variant_at(&self, index: usize) -> SighashVariant {
        match self {
            Self::ImplicitVariant0(_) => SighashVariant::Variant0,
            Self::Explicit(variants) => variants[index],
        }
    }
}

/// A recognized shielded bundle's indexed signatures and separate binding signature.
#[derive(Debug)]
struct ShieldedSigningBundle {
    id: BundleId,
    indexed_signatures: IndexedSighashVariants,
    binding_signature: SighashVariant,
}

impl ShieldedSigningBundle {
    fn implicit_variant0(id: BundleId, count: usize) -> Self {
        Self {
            id,
            indexed_signatures: IndexedSighashVariants::ImplicitVariant0(count),
            binding_signature: SighashVariant::Variant0,
        }
    }

    /// Classifies present authorization without retaining signature or `sighashInfo` bytes.
    /// Unrecognized variants are rejected at selection, not during construction.
    fn with_auth<'a>(
        id: BundleId,
        indexed: impl Iterator<Item = &'a SighashInfo>,
        binding: &'a SighashInfo,
    ) -> Self {
        Self {
            id,
            indexed_signatures: IndexedSighashVariants::Explicit(
                indexed.map(SighashVariant::from_info).collect(),
            ),
            binding_signature: SighashVariant::from_info(binding),
        }
    }

    /// Extracts recognized shielded signing layout from a validated effects/auth pair.
    ///
    /// The byte body or retained bundle validates the authorization kind, indexed
    /// signature count, and binding signature presence. Without authorization, the
    /// indexed count comes from the effects.
    fn from_bytes(effects: &EffectBytes, auth: Option<&AuthBytes>) -> Option<Self> {
        let id = effects.digest_key();
        Some(match (effects, auth) {
            (EffectBytes::Sapling(effects), None) => {
                Self::implicit_variant0(id, effects.spends().len())
            }
            (EffectBytes::Orchard(effects) | EffectBytes::Ironwood(effects), None) => {
                Self::implicit_variant0(id, effects.actions().len())
            }
            (EffectBytes::Sapling(_), Some(AuthBytes::Sapling(auth))) => Self::with_auth(
                id,
                auth.spend_auth_sigs().iter().map(|sig| sig.sighash_info()),
                auth.binding_sig()
                    .expect("validated Sapling authorization contains a binding signature")
                    .sighash_info(),
            ),
            (EffectBytes::Orchard(_), Some(AuthBytes::Orchard(auth)))
            | (EffectBytes::Ironwood(_), Some(AuthBytes::Ironwood(auth))) => Self::with_auth(
                id,
                auth.spend_auth_sigs().iter().map(|sig| sig.sighash_info()),
                auth.binding_sig()
                    .expect(
                        "validated Orchard or Ironwood authorization contains a binding signature",
                    )
                    .sighash_info(),
            ),
            (
                EffectBytes::Transparent(_) | EffectBytes::Coinbase(_) | EffectBytes::Opaque(_),
                _,
            ) => return None,
            (
                EffectBytes::Sapling(_) | EffectBytes::Orchard(_) | EffectBytes::Ironwood(_),
                Some(_),
            ) => {
                unreachable!("validated shielded effects/auth pair has matching kinds")
            }
        })
    }
}

/// Why the shared spent-output digests cannot be computed, independently of the txid.
#[derive(Debug)]
enum TransparentInputsUnavailable {
    /// An unrecognized transparent effects variant does not expose its input lists.
    OpaqueEffects,
    /// Recognized retained inputs exist, but the typed caller supplied no previous outputs.
    MissingPreviousOutputs,
}

/// Owned data for computing ZIP 248 variant-0 signature digests.
///
/// The cache owns the transaction ID, available previous-output commitments and
/// coins, transparent outpoints and sequences, and signature-position and
/// `sighashInfo` metadata. It does not retain the source transaction or context,
/// or any ciphertext, proof, or signature bytes.
///
/// A cache can have a [`Self::txid`] even when [`Self::signature_hash`] cannot
/// compute a digest. See [`TransactionBytes::precompute_v7_sighash`] for context
/// requirements and construction errors.
///
/// [`TransactionBytes::precompute_v7_sighash`]: crate::transaction::bytes::TransactionBytes::precompute_v7_sighash
#[derive(Debug)]
pub struct V7SighashData {
    txid: TxId,
    /// Shared commitments and previous outputs, required by every signature.
    spent_outputs: Result<TransparentInputsDigests, TransparentInputsUnavailable>,
    /// Input layout only; previous outputs are stored in `spent_outputs`.
    transparent: Option<TransparentSigningBundle>,
    /// Recognized shielded layouts, whether sourced from typed or byte bundles.
    shielded: BTreeMap<BundleType, ShieldedSigningBundle>,
}

impl V7SighashData {
    /// Projects the body's validated effect/auth pairs using the txid of that body
    /// and its header. Authorization is selected by bundle type.
    ///
    /// Invalid previous-output context is a construction error for known input
    /// lists, including empty lists. Opaque transparent effects have no known
    /// list against which to bind context, so the txid is cached but the
    /// shared spent-output commitments remain unavailable.
    pub(in crate::transaction) fn from_bytes(
        body: &V7TransactionBodyBytes,
        txid: TxId,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Self, V7DigestError> {
        let transparent = body
            .effect_bundle(BundleType::TRANSPARENT)
            .map(|effects| {
                TransparentSigningBundle::from_bytes(
                    effects,
                    body.auth_bundle(BundleType::TRANSPARENT),
                )
            })
            .transpose();
        let (transparent, spent_outputs) = match transparent {
            Ok(transparent) => {
                // An absent bundle has two known-empty lists; context must still match.
                let (legacy, pq): (&[_], &[_]) = match &transparent {
                    Some(bundle) => (&bundle.legacy_inputs, &bundle.pq_inputs),
                    None => (&[], &[]),
                };
                let inputs = TransparentInputsDigests::for_outpoints(
                    legacy.iter().map(|input| &input.outpoint),
                    pq.iter().map(|input| &input.outpoint),
                    context,
                )?;
                (transparent, Ok(inputs))
            }
            Err(reason) => (None, Err(reason)),
        };
        let shielded = body
            .effect_bundles()
            .iter()
            .filter_map(|effects| {
                ShieldedSigningBundle::from_bytes(effects, body.auth_bundle(effects.bundle_type()))
                    .map(|bundle| (bundle.id.bundle_type(), bundle))
            })
            .collect();
        Ok(Self {
            txid,
            spent_outputs,
            transparent,
            shielded,
        })
    }

    /// `txid` must identify `tx`. If supplied, `inputs` contains validated previous
    /// outputs and commitments for the legacy and PQ lists in their respective orders.
    ///
    /// Typed authorization implies variant 0; retained effect/auth pairs satisfy the same
    /// correspondence as a byte body through `uninterpreted::Bundle::from_parts`.
    /// `TransactionData` rejects typed/retained collisions for any bundle type.
    /// Missing `inputs` is usable only when both input lists are known to be empty.
    pub(super) fn from_typed<A: Authorization>(
        tx: &TransactionData<A>,
        txid: TxId,
        inputs: Option<TransparentInputsDigests>,
    ) -> Self {
        let retained = tx.uninterpreted_bundles();
        let transparent = match tx.transparent_bundle() {
            Some(bundle) => Ok(Some(TransparentSigningBundle::from_typed(bundle))),
            None => retained
                .get(&BundleType::TRANSPARENT)
                .map(|bundle| TransparentSigningBundle::from_bytes(bundle.effects(), bundle.auth()))
                .transpose(),
        };
        let (transparent, spent_outputs) = match transparent {
            Ok(transparent) => {
                // Previous outputs were validated by the typed precomputation path.
                // Without them, only two known-empty input lists can be committed to.
                let inputs = match inputs {
                    Some(inputs) => Ok(inputs),
                    None if transparent
                        .as_ref()
                        .is_some_and(TransparentSigningBundle::has_inputs) =>
                    {
                        Err(TransparentInputsUnavailable::MissingPreviousOutputs)
                    }
                    None => Ok(TransparentInputsDigests::empty()),
                };
                (transparent, inputs)
            }
            Err(reason) => (None, Err(reason)),
        };

        // Typed layouts supply counts and implicit variant 0. Retained layouts use
        // the same byte projection as `from_bytes`, including per-signature variants.
        let typed_shielded = [
            (
                EffectBytes::SAPLING_ID,
                tx.sapling_bundle()
                    .map(|bundle| bundle.shielded_spends().len()),
            ),
            (
                EffectBytes::ORCHARD_ID,
                tx.orchard_bundle().map(|bundle| bundle.actions().len()),
            ),
            (
                EffectBytes::IRONWOOD_ID,
                tx.ironwood_bundle().map(|bundle| bundle.actions().len()),
            ),
        ];
        let shielded = typed_shielded
            .into_iter()
            .filter_map(|(id, count)| {
                count.map(|count| ShieldedSigningBundle::implicit_variant0(id, count))
            })
            .chain(retained.values().filter_map(|bundle| {
                ShieldedSigningBundle::from_bytes(bundle.effects(), bundle.auth())
            }))
            .map(|bundle| (bundle.id.bundle_type(), bundle))
            .collect();
        Self {
            txid,
            spent_outputs,
            transparent,
            shielded,
        }
    }

    /// Returns complete commitments or the public signing error for unavailable inputs.
    pub(super) fn inputs(&self) -> Result<&TransparentInputsDigests, SighashError> {
        self.spent_outputs.as_ref().map_err(|reason| match reason {
            TransparentInputsUnavailable::OpaqueEffects
            | TransparentInputsUnavailable::MissingPreviousOutputs => {
                SighashError::RetainedTransparentInputs
            }
        })
    }

    /// Returns the spent PQ coin at a position previously checked by signature selection.
    pub(super) fn pq_coin(&self, index: usize) -> Result<&pq::Output<Zatoshis>, SighashError> {
        self.inputs()?
            .pq_coin(index)
            .ok_or(SighashError::MissingTransparentInputContext)
    }

    /// Returns the cached transaction identifier.
    pub fn txid(&self) -> &TxId {
        &self.txid
    }

    /// Computes the selected variant-0 digest without decoding shielded fields.
    ///
    /// When authorization is absent, the selector explicitly requests variant 0.
    /// When present, only the selected signature's `sighashInfo` is checked.
    /// This computes a digest, not a transaction validity or policy check. For PQ
    /// inputs the digest is not itself the network-separated signing message.
    ///
    /// # Errors
    ///
    /// Every signature commits to all spent transparent outputs. If the transparent
    /// effects are opaque or the required previous outputs are unavailable, returns
    /// [`SighashError::RetainedTransparentInputs`] before checking the selector.
    /// Otherwise, returns [`SighashError::MissingBundle`] for an absent or opaque
    /// target, [`SighashError::IndexOutOfRange`] or [`SighashError::V7IndexOverflow`]
    /// for an invalid index, or [`SighashError::UnsupportedV7SighashInfo`] for
    /// unsupported `sighashInfo` at the selected position.
    pub fn signature_hash(
        &self,
        selector: &V7SignatureSelector,
    ) -> Result<SignatureHash, SighashError> {
        let inputs = self.inputs()?;
        let (id, context) = match *selector {
            V7SignatureSelector::Transparent { index } => (
                EffectBytes::TRANSPARENT_ID,
                self.legacy_context(inputs, index, None)?,
            ),
            V7SignatureSelector::Pq { index } => {
                let bundle = self.transparent()?;
                let checked_index =
                    checked_v7_index(BundleType::TRANSPARENT, index, bundle.pq_inputs.len())?;
                let input = &bundle.pq_inputs[index];
                let id = EffectBytes::TRANSPARENT_ID;
                input.sighash_variant.require_variant0(id)?;
                let coin = inputs
                    .pq_coin(index)
                    .ok_or(SighashError::MissingTransparentInputContext)?;
                (
                    id,
                    SignatureContext::Pq(PqContext {
                        outpoint: &input.outpoint,
                        sequence: input.sequence,
                        coin,
                        index: checked_index,
                    }),
                )
            }
            V7SignatureSelector::SaplingSpend { index }
            | V7SignatureSelector::OrchardAction { index }
            | V7SignatureSelector::IronwoodAction { index } => {
                self.shielded_context(selector.bundle_type(), Some(index))?
            }
            V7SignatureSelector::SaplingBinding
            | V7SignatureSelector::OrchardBinding
            | V7SignatureSelector::IronwoodBinding => {
                self.shielded_context(selector.bundle_type(), None)?
            }
        };
        Ok(self.hash(id, context, inputs))
    }

    fn hash(
        &self,
        id: BundleId,
        context: SignatureContext<'_>,
        inputs: &TransparentInputsDigests,
    ) -> SignatureHash {
        SignatureHash(v7_signature_hash_core(id, context, &self.txid, inputs))
    }

    fn transparent(&self) -> Result<&TransparentSigningBundle, SighashError> {
        self.transparent
            .as_ref()
            .ok_or(SighashError::MissingBundle(BundleType::TRANSPARENT))
    }

    /// Selects a legacy input and its bound previous output. Typed requests also
    /// carry input data, which must match the cache before encoding the context.
    fn legacy_context<'a>(
        &'a self,
        inputs: &'a TransparentInputsDigests,
        index: usize,
        typed_input: Option<&TransparentInput<'_, Zatoshis>>,
    ) -> Result<SignatureContext<'a>, SighashError> {
        let bundle_type = BundleType::TRANSPARENT;
        let legacy = &self.transparent()?.legacy_inputs;
        let input = legacy.get(index).ok_or(SighashError::IndexOutOfRange {
            bundle_type,
            index,
            count: legacy.len(),
        })?;
        let prevout = inputs.prevout(index);
        if let Some(typed) = typed_input {
            // The typed context must match before checking index encoding or selected auth.
            let prevout = prevout.ok_or(SighashError::MissingTransparentInputContext)?;
            if typed.prevout() != &input.outpoint
                || *typed.sequence() != input.sequence
                || *typed.value() != prevout.value()
                || *typed.script_pubkey() != prevout.script_pubkey()
            {
                return Err(SighashError::TransparentInputMismatch { index });
            }
        }
        let checked_index = checked_v7_index(bundle_type, index, legacy.len())?;
        input
            .sighash_variant
            .require_variant0(EffectBytes::TRANSPARENT_ID)?;
        Ok(SignatureContext::LegacyTransparent(
            LegacyTransparentContext {
                outpoint: &input.outpoint,
                sequence: input.sequence,
                prevout: prevout.ok_or(SighashError::MissingTransparentInputContext)?,
                index: checked_index,
            },
        ))
    }

    /// `Some(index)` selects a Spend/action; `None` selects the binding signature.
    fn shielded_context(
        &self,
        bundle_type: BundleType,
        index: Option<usize>,
    ) -> Result<(BundleId, SignatureContext<'_>), SighashError> {
        let bundle = self
            .shielded
            .get(&bundle_type)
            .ok_or(SighashError::MissingBundle(bundle_type))?;
        let context = match index {
            Some(index) => {
                let checked_index =
                    checked_v7_index(bundle_type, index, bundle.indexed_signatures.count())?;
                bundle
                    .indexed_signatures
                    .variant_at(index)
                    .require_variant0(bundle.id)?;
                SignatureContext::ShieldedIndexed(checked_index)
            }
            None => {
                bundle.binding_signature.require_variant0(bundle.id)?;
                SignatureContext::Binding
            }
        };
        Ok((bundle.id, context))
    }

    /// Adapts the typed API without losing its legacy hash-type and input checks.
    /// Other signature kinds need only the position carried by the selector.
    pub(super) fn signature_hash_context(
        &self,
        context: &V7SignatureContext<'_>,
    ) -> Result<SignatureHash, SighashError> {
        if let V7SignatureContext::Transparent(input) = context {
            let inputs = self.inputs()?;
            if *input.hash_type() != SighashType::ALL {
                return Err(SighashError::UnsupportedV7SighashType(*input.hash_type()));
            }
            let context = self.legacy_context(inputs, *input.index(), Some(input))?;
            return Ok(self.hash(EffectBytes::TRANSPARENT_ID, context, inputs));
        }
        self.signature_hash(&V7SignatureSelector::from(context))
    }
}
