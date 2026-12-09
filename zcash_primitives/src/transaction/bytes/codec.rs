//! Transaction framing for the selected protocol-slot codecs.

#[cfg(test)]
#[path = "codec_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "streaming_tests.rs"]
mod streaming_tests;

use alloc::{collections::BTreeMap, vec::Vec};

use blake2b_simd::Hash as Blake2bHash;
use corez::io::{self, Read, Write};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::{ZatBalance, Zatoshis},
};

use super::{
    CoinbaseBundleBytes, LegacyTransactionBodyBytes, LegacyTransparentBundleBytes,
    SproutBundleBytes, TransactionBodyBytes, TransactionBytes, TransparentAuthBytes,
    TransparentBundleBytes, TransparentEffectsBytes, V4SaplingBundleBytes, V5TransactionBodyBytes,
    V6TransactionBodyBytes, V7AuthBundleBytes, V7EffectBundleBytes, V7OrchardAuthBytes,
    V7OrchardBundleBytes, V7SaplingAuthBytes, V7SaplingBundleBytes, V7TransactionBodyBytes,
    has_recognized_effect_codec, write_header_fragment,
};
use crate::encoding::WriteBytesExt;
use crate::transaction::{
    EffectsBytesError, IronwoodBundle, OrchardBundle, SaplingBundle, Transaction, TransactionData,
    TransactionDigest, TransparentBundle, TxId, TxVersion, V7ConversionError, Zip244Digests,
    parts::{
        BundleAvailability, BundleCodecError, BundleContext, Bundles, CheckV7Effects, DecodeBundle,
        DecodeSprout, EncodeBundle, EncodeSprout, LegacySproutContext, OrchardWire, SaplingWire,
        ShieldedBalance, TransparentAccounting, TransparentWire, UnsupportedSighashInfoPolicy,
        V7ShieldedEffects, WriteBundle, WriteSprout, WriteV4Sapling,
    },
    txid::{TxIdDigester, to_txid},
    uninterpreted,
    util::sha256d::{HashReader, HashWriter},
    zip248::{
        BundleDigestProvider, BundleId, BundleType, BundleVariant, V7DigestError, ValuePoolDeltas,
    },
};

use crate::transaction::{
    V7ValidationError,
    parts::{BundleFieldValidators, Transparent, ValidateBundleFields},
};

#[cfg(feature = "sapling")]
use crate::transaction::parts::Sapling;

fn slot_id(bundle_type: BundleType) -> BundleId {
    BundleId::new(bundle_type, BundleVariant::DEFAULT)
}

fn read_codec_error(error: BundleCodecError) -> io::Error {
    match error {
        BundleCodecError::InvalidEncoding(source) => source,
        error @ (BundleCodecError::BundleUnavailable { .. }
        | BundleCodecError::SproutUnavailable) => io::Error::new(io::ErrorKind::InvalidData, error),
    }
}

fn write_codec_error(error: BundleCodecError) -> io::Error {
    match error {
        BundleCodecError::InvalidEncoding(source)
            if source.kind() == io::ErrorKind::InvalidInput =>
        {
            source
        }
        error => io::Error::new(io::ErrorKind::InvalidInput, error),
    }
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl<B: Bundles> TransactionData<B>
where
    B::Transparent: TransparentAccounting + DecodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sprout: DecodeSprout,
    B::Sapling: ShieldedBalance<SaplingBundle<B>> + DecodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>> + DecodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>> + DecodeBundle<OrchardWire, IronwoodBundle<B>>,
{
    /// Interprets wire data using the selected bundle representations.
    ///
    /// The supplied branch is used only for formats that do not encode one.
    /// Unknown V7 types and unsupported variants are retained with their data.
    /// Recognized unsupported signing declarations are retained outside the
    /// selected slot, including byte-backed slots, using
    /// [`UnsupportedSighashInfoPolicy::Retain`].
    /// This does not validate transaction-local consensus rules.
    ///
    /// Returns an error for an unsupported encoded branch, a present bundle
    /// unavailable in the selected representation, or invalid bundle fields.
    pub fn from_bytes(bytes: TransactionBytes, consensus_branch_id: BranchId) -> io::Result<Self> {
        Self::from_bytes_with_policy(
            bytes,
            consensus_branch_id,
            UnsupportedSighashInfoPolicy::Retain,
        )
    }

    /// Interprets complete wire data with an explicit unsupported-signing policy.
    ///
    /// `Decode` sends recognized bundles to the selected decoder without a
    /// retention fallback. `Retain` keeps unsupported declarations' effects and
    /// authorization together outside any available selected slot. Unknown
    /// types and variants are retained under either policy.
    ///
    /// Returns the framing and interpretation errors of [`Self::from_bytes`].
    pub fn from_bytes_with_policy(
        bytes: TransactionBytes,
        consensus_branch_id: BranchId,
        policy: UnsupportedSighashInfoPolicy,
    ) -> io::Result<Self> {
        let version = bytes.version();
        let lock_time = bytes.lock_time();
        let expiry_height = bytes.expiry_height();
        let branch = bytes
            .try_consensus_branch_id()?
            .unwrap_or(consensus_branch_id);
        let context =
            |bundle_type| BundleContext::new(version, branch, slot_id(bundle_type), lock_time);
        let transparent = |wire: LegacyTransparentBundleBytes| {
            (!wire.is_empty())
                .then(|| {
                    B::Transparent::decode_bundle(
                        TransparentWire::Legacy(wire),
                        context(BundleType::TRANSPARENT),
                    )
                })
                .transpose()
                .map_err(read_codec_error)
        };
        let (transparent, sprout, sapling, orchard, ironwood) = match bytes.into_body() {
            TransactionBodyBytes::Legacy(body) => {
                let (t, s, sp, binding_sig) = body.into_parts();
                let sapling = match (s, binding_sig) {
                    (Some(wire), Some(binding_sig)) if !wire.is_empty() => Some(
                        B::Sapling::decode_bundle(
                            SaplingWire::V4(wire, binding_sig),
                            context(BundleType::SAPLING),
                        )
                        .map_err(read_codec_error)?,
                    ),
                    (Some(wire), None) if wire.is_empty() && wire.value_balance() == 0 => None,
                    (None, None) => None,
                    (Some(wire), None) if wire.is_empty() => {
                        return Err(invalid_data(
                            "an empty Sapling bundle must have zero value balance",
                        ));
                    }
                    _ => {
                        return Err(invalid_data(
                            "Sapling binding signature does not match the bundle",
                        ));
                    }
                };
                (
                    transparent(t)?,
                    sp.map(|wire| {
                        B::Sprout::decode_sprout(wire, LegacySproutContext::new(version, branch))
                    })
                    .transpose()
                    .map_err(read_codec_error)?,
                    sapling,
                    None,
                    None,
                )
            }
            TransactionBodyBytes::V5(body) => {
                let (t, s, o) = body.into_parts();
                (
                    transparent(t)?,
                    None,
                    s.map(|wire| {
                        B::Sapling::decode_bundle(
                            SaplingWire::V5OrV6(wire),
                            context(BundleType::SAPLING),
                        )
                    })
                    .transpose()
                    .map_err(read_codec_error)?,
                    o.map(|wire| {
                        B::Orchard::decode_bundle(
                            OrchardWire::V5OrV6(wire),
                            context(BundleType::ORCHARD),
                        )
                    })
                    .transpose()
                    .map_err(read_codec_error)?,
                    None,
                )
            }
            TransactionBodyBytes::V6(body) => {
                let (t, s, o, i) = body.into_parts();
                (
                    transparent(t)?,
                    None,
                    s.map(|wire| {
                        B::Sapling::decode_bundle(
                            SaplingWire::V5OrV6(wire),
                            context(BundleType::SAPLING),
                        )
                    })
                    .transpose()
                    .map_err(read_codec_error)?,
                    o.map(|wire| {
                        B::Orchard::decode_bundle(
                            OrchardWire::V5OrV6(wire),
                            context(BundleType::ORCHARD),
                        )
                    })
                    .transpose()
                    .map_err(read_codec_error)?,
                    i.map(|wire| {
                        B::Ironwood::decode_bundle(
                            OrchardWire::V5OrV6(wire),
                            context(BundleType::IRONWOOD),
                        )
                    })
                    .transpose()
                    .map_err(read_codec_error)?,
                )
            }
            TransactionBodyBytes::V7(body) => {
                return decode_v7::<B, Complete>(body, branch, lock_time, expiry_height, policy)
                    .map_err(Into::into);
            }
        };
        Ok(Self::from_parts_deriving_shielded_deltas(
            version,
            branch,
            lock_time,
            expiry_height,
            Zatoshis::ZERO,
            transparent,
            sprout,
            sapling,
            orchard,
            ironwood,
        ))
    }

    pub(in crate::transaction) fn from_v7_entries_with_policy(
        value_pool_deltas: ValuePoolDeltas,
        entries: BTreeMap<BundleType, uninterpreted::Bundle>,
        branch: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        policy: UnsupportedSighashInfoPolicy,
    ) -> Result<Self, V7ConversionError> {
        let mut effects = Vec::new();
        let mut auth = Vec::new();
        for entry in entries.into_values() {
            if matches!(entry.effects(), V7EffectBundleBytes::Coinbase(_)) && entry.auth().is_some()
            {
                return Err(V7ConversionError::CoinbaseAuthorization);
            }
            effects.push(entry.effects().clone());
            auth.extend(entry.auth().cloned());
        }
        decode_v7_entries::<B, Complete>(
            value_pool_deltas,
            effects,
            auth,
            branch,
            lock_time,
            expiry_height,
            policy,
        )
    }
}

impl<B: Bundles> TransactionData<B>
where
    B::Transparent:
        TransparentAccounting + DecodeBundle<TransparentEffectsBytes, TransparentBundle<B>>,
    B::Sapling: DecodeBundle<V7ShieldedEffects<V7SaplingBundleBytes>, SaplingBundle<B>>,
    B::Orchard: DecodeBundle<V7ShieldedEffects<V7OrchardBundleBytes>, OrchardBundle<B>>,
    B::Ironwood: DecodeBundle<V7ShieldedEffects<V7OrchardBundleBytes>, IronwoodBundle<B>>,
{
    /// Projects a V7 wire transaction into the selected effecting representations.
    ///
    /// Authorizing payloads, including anchors and opaque authorization, are
    /// discarded. Unsupported effecting entries retain their identifiers and
    /// payloads. The encoded branch is authoritative.
    ///
    /// Returns [`EffectsBytesError`] if the format is not V7, the encoded
    /// branch is unrecognized, effecting data cannot be interpreted, or a
    /// recognized signature declares unsupported `sighashInfo`.
    pub fn from_effects_bytes(bytes: TransactionBytes) -> Result<Self, EffectsBytesError> {
        let version = bytes.version();
        let lock_time = bytes.lock_time();
        let expiry_height = bytes.expiry_height();
        let raw_branch = bytes.raw_consensus_branch_id();
        let TransactionBodyBytes::V7(body) = bytes.into_body() else {
            return Err(EffectsBytesError::UnsupportedVersion(version));
        };
        let raw_branch = raw_branch.expect("parsed V7 framing includes its branch");
        let branch = BranchId::try_from(raw_branch).map_err(|_| {
            EffectsBytesError::UnrecognizedBranchId {
                branch_id: raw_branch,
            }
        })?;
        decode_v7::<B, Effects>(
            body,
            branch,
            lock_time,
            expiry_height,
            UnsupportedSighashInfoPolicy::Decode,
        )
        .map_err(Into::into)
    }
}

/// The protocol-slot interpretation used by a V7 body conversion.
trait V7Decoder<B: Bundles> {
    const COMPLETE: bool;

    fn slot_availability(bundle_type: BundleType) -> BundleAvailability;

    fn transparent(
        effects: TransparentEffectsBytes,
        auth: Option<TransparentAuthBytes>,
        context: BundleContext,
    ) -> Result<TransparentBundle<B>, V7ConversionError>;

    fn sapling(
        effects: V7ShieldedEffects<V7SaplingBundleBytes>,
        auth: Option<V7SaplingAuthBytes>,
        context: BundleContext,
    ) -> Result<SaplingBundle<B>, V7ConversionError>;

    fn orchard(
        effects: V7ShieldedEffects<V7OrchardBundleBytes>,
        auth: Option<V7OrchardAuthBytes>,
        context: BundleContext,
    ) -> Result<OrchardBundle<B>, V7ConversionError>;

    fn ironwood(
        effects: V7ShieldedEffects<V7OrchardBundleBytes>,
        auth: Option<V7OrchardAuthBytes>,
        context: BundleContext,
    ) -> Result<IronwoodBundle<B>, V7ConversionError>;
}

fn decoder_availability<M: DecodeBundle<W, B>, W, B>() -> BundleAvailability {
    M::AVAILABILITY
}

struct Complete;

impl<B: Bundles> V7Decoder<B> for Complete
where
    B::Transparent: DecodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sapling: DecodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: DecodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: DecodeBundle<OrchardWire, IronwoodBundle<B>>,
{
    const COMPLETE: bool = true;

    fn slot_availability(bundle_type: BundleType) -> BundleAvailability {
        match bundle_type {
            BundleType::TRANSPARENT => {
                decoder_availability::<B::Transparent, TransparentWire, TransparentBundle<B>>()
            }
            BundleType::SAPLING => {
                decoder_availability::<B::Sapling, SaplingWire, SaplingBundle<B>>()
            }
            BundleType::ORCHARD => {
                decoder_availability::<B::Orchard, OrchardWire, OrchardBundle<B>>()
            }
            BundleType::IRONWOOD => {
                decoder_availability::<B::Ironwood, OrchardWire, IronwoodBundle<B>>()
            }
            _ => BundleAvailability::Available,
        }
    }

    fn transparent(
        effects: TransparentEffectsBytes,
        auth: Option<TransparentAuthBytes>,
        context: BundleContext,
    ) -> Result<TransparentBundle<B>, V7ConversionError> {
        let wire = TransparentBundleBytes::from_parts(effects, auth)
            .and_then(|wire| {
                wire.check_complete_authorization()?;
                Ok(wire)
            })
            .map_err(|source| {
                V7ConversionError::invalid_payload(BundleType::TRANSPARENT, source)
            })?;
        decode_slot::<B::Transparent, _, _>(TransparentWire::V7(wire), context)
    }

    fn sapling(
        effects: V7ShieldedEffects<V7SaplingBundleBytes>,
        auth: Option<V7SaplingAuthBytes>,
        context: BundleContext,
    ) -> Result<SaplingBundle<B>, V7ConversionError> {
        let auth = require_auth(auth, context)?;
        decode_slot::<B::Sapling, _, _>(SaplingWire::V7(effects, auth), context)
    }

    fn orchard(
        effects: V7ShieldedEffects<V7OrchardBundleBytes>,
        auth: Option<V7OrchardAuthBytes>,
        context: BundleContext,
    ) -> Result<OrchardBundle<B>, V7ConversionError> {
        let auth = require_auth(auth, context)?;
        decode_slot::<B::Orchard, _, _>(OrchardWire::V7(effects, auth), context)
    }

    fn ironwood(
        effects: V7ShieldedEffects<V7OrchardBundleBytes>,
        auth: Option<V7OrchardAuthBytes>,
        context: BundleContext,
    ) -> Result<IronwoodBundle<B>, V7ConversionError> {
        let auth = require_auth(auth, context)?;
        decode_slot::<B::Ironwood, _, _>(OrchardWire::V7(effects, auth), context)
    }
}

struct Effects;

impl<B: Bundles> V7Decoder<B> for Effects
where
    B::Transparent: DecodeBundle<TransparentEffectsBytes, TransparentBundle<B>>,
    B::Sapling: DecodeBundle<V7ShieldedEffects<V7SaplingBundleBytes>, SaplingBundle<B>>,
    B::Orchard: DecodeBundle<V7ShieldedEffects<V7OrchardBundleBytes>, OrchardBundle<B>>,
    B::Ironwood: DecodeBundle<V7ShieldedEffects<V7OrchardBundleBytes>, IronwoodBundle<B>>,
{
    const COMPLETE: bool = false;

    fn slot_availability(bundle_type: BundleType) -> BundleAvailability {
        match bundle_type {
            BundleType::TRANSPARENT => {
                decoder_availability::<B::Transparent, TransparentEffectsBytes, TransparentBundle<B>>(
                )
            }
            BundleType::SAPLING => decoder_availability::<
                B::Sapling,
                V7ShieldedEffects<V7SaplingBundleBytes>,
                SaplingBundle<B>,
            >(),
            BundleType::ORCHARD => decoder_availability::<
                B::Orchard,
                V7ShieldedEffects<V7OrchardBundleBytes>,
                OrchardBundle<B>,
            >(),
            BundleType::IRONWOOD => decoder_availability::<
                B::Ironwood,
                V7ShieldedEffects<V7OrchardBundleBytes>,
                IronwoodBundle<B>,
            >(),
            _ => BundleAvailability::Available,
        }
    }

    fn transparent(
        effects: TransparentEffectsBytes,
        _: Option<TransparentAuthBytes>,
        context: BundleContext,
    ) -> Result<TransparentBundle<B>, V7ConversionError> {
        decode_slot::<B::Transparent, _, _>(effects, context)
    }

    fn sapling(
        effects: V7ShieldedEffects<V7SaplingBundleBytes>,
        _: Option<V7SaplingAuthBytes>,
        context: BundleContext,
    ) -> Result<SaplingBundle<B>, V7ConversionError> {
        decode_slot::<B::Sapling, _, _>(effects, context)
    }

    fn orchard(
        effects: V7ShieldedEffects<V7OrchardBundleBytes>,
        _: Option<V7OrchardAuthBytes>,
        context: BundleContext,
    ) -> Result<OrchardBundle<B>, V7ConversionError> {
        decode_slot::<B::Orchard, _, _>(effects, context)
    }

    fn ironwood(
        effects: V7ShieldedEffects<V7OrchardBundleBytes>,
        _: Option<V7OrchardAuthBytes>,
        context: BundleContext,
    ) -> Result<IronwoodBundle<B>, V7ConversionError> {
        decode_slot::<B::Ironwood, _, _>(effects, context)
    }
}

fn decode_slot<M: DecodeBundle<W, B>, W, B>(
    wire: W,
    context: BundleContext,
) -> Result<B, V7ConversionError> {
    M::decode_bundle(wire, context)
        .map_err(|error| V7ConversionError::from_bundle_codec(context.bundle_id(), error))
}

fn require_auth<A>(auth: Option<A>, context: BundleContext) -> Result<A, V7ConversionError> {
    auth.ok_or(V7ConversionError::MissingAuthorization {
        bundle_type: context.bundle_id().bundle_type(),
    })
}

fn decode_v7<B: Bundles, D: V7Decoder<B>>(
    body: V7TransactionBodyBytes,
    branch: BranchId,
    lock_time: u32,
    expiry_height: BlockHeight,
    policy: UnsupportedSighashInfoPolicy,
) -> Result<TransactionData<B>, V7ConversionError>
where
    B::Transparent: TransparentAccounting,
{
    if D::COMPLETE {
        check_coinbase_auth(&body)?;
    } else if let Some(auth) = body
        .auth_bundles()
        .iter()
        .find(|auth| auth.has_unsupported_sighash_info())
    {
        return Err(V7ConversionError::UnsupportedSighashInfo {
            bundle: auth.digest_key(),
        });
    }
    let value_pool_deltas = body.to_value_pool_deltas()?;
    let (effects, auth) = body.into_bundles();
    decode_v7_entries::<B, D>(
        value_pool_deltas,
        effects,
        auth,
        branch,
        lock_time,
        expiry_height,
        policy,
    )
}

fn check_coinbase_auth(body: &V7TransactionBodyBytes) -> Result<(), V7ConversionError> {
    if body.coinbase().is_some() && body.auth_bundle(BundleType::COINBASE).is_some() {
        Err(V7ConversionError::CoinbaseAuthorization)
    } else {
        Ok(())
    }
}

fn decode_v7_entries<B: Bundles, D: V7Decoder<B>>(
    value_pool_deltas: ValuePoolDeltas,
    effects: impl IntoIterator<Item = V7EffectBundleBytes>,
    auth: impl IntoIterator<Item = V7AuthBundleBytes>,
    branch: BranchId,
    lock_time: u32,
    expiry_height: BlockHeight,
    policy: UnsupportedSighashInfoPolicy,
) -> Result<TransactionData<B>, V7ConversionError>
where
    B::Transparent: TransparentAccounting,
{
    let mut auth = auth.into_iter().peekable();
    let mut retained = BTreeMap::new();
    let (mut transparent, mut sapling, mut orchard, mut ironwood, mut coinbase) =
        (None, None, None, None, None);
    for effects in effects {
        let key = effects.digest_key();
        let bundle_type = key.bundle_type();
        let auth = auth.next_if(|entry| entry.bundle_type() == bundle_type);
        let unsupported_info = auth
            .as_ref()
            .is_some_and(V7AuthBundleBytes::has_unsupported_sighash_info);
        let auth = if D::COMPLETE { auth } else { None };
        let retain = match &effects {
            V7EffectBundleBytes::Opaque(_) => true,
            _ => {
                if D::slot_availability(bundle_type) == BundleAvailability::Unavailable {
                    return Err(V7ConversionError::BundleUnavailable { bundle: key });
                }
                policy == UnsupportedSighashInfoPolicy::Retain && unsupported_info
            }
        };
        if retain {
            retained.insert(
                bundle_type,
                uninterpreted::Bundle::from_parts(effects, auth)?,
            );
            continue;
        }
        let context = BundleContext::new(TxVersion::V7, branch, key, lock_time);
        let balance = || {
            value_pool_deltas
                .value_delta(bundle_type)
                .unwrap_or(ZatBalance::zero())
        };
        match effects {
            V7EffectBundleBytes::Transparent(effects) => {
                let auth = auth.map(|auth| match auth {
                    V7AuthBundleBytes::Transparent(auth) => auth,
                    _ => unreachable!("validated transparent effect and auth correspondence"),
                });
                transparent = Some(D::transparent(effects, auth, context)?);
            }
            V7EffectBundleBytes::Sapling(effects) => {
                let auth = auth.map(|auth| match auth {
                    V7AuthBundleBytes::Sapling(auth) => auth,
                    _ => unreachable!("validated Sapling effect and auth correspondence"),
                });
                sapling = Some(D::sapling(
                    V7ShieldedEffects::new(effects, balance()),
                    auth,
                    context,
                )?);
            }
            V7EffectBundleBytes::Orchard(effects) => {
                let auth = auth.map(|auth| match auth {
                    V7AuthBundleBytes::Orchard(auth) => auth,
                    _ => unreachable!("validated Orchard effect and auth correspondence"),
                });
                orchard = Some(D::orchard(
                    V7ShieldedEffects::new(effects, balance()),
                    auth,
                    context,
                )?);
            }
            V7EffectBundleBytes::Ironwood(effects) => {
                let auth = auth.map(|auth| match auth {
                    V7AuthBundleBytes::Ironwood(auth) => auth,
                    _ => unreachable!("validated Ironwood effect and auth correspondence"),
                });
                ironwood = Some(D::ironwood(
                    V7ShieldedEffects::new(effects, balance()),
                    auth,
                    context,
                )?);
            }
            V7EffectBundleBytes::Coinbase(effects) => {
                coinbase = Some(effects.to_coinbase_bundle().map_err(|source| {
                    V7ConversionError::invalid_payload(BundleType::COINBASE, source)
                })?);
            }
            V7EffectBundleBytes::Opaque(_) => unreachable!("opaque effects were retained"),
        }
    }
    Ok(TransactionData::from_parts_with_value_pool_deltas(
        TxVersion::V7,
        branch,
        lock_time,
        expiry_height,
        value_pool_deltas,
        transparent,
        None,
        sapling,
        orchard,
        ironwood,
        coinbase,
        retained,
    )?)
}

impl<B: Bundles> Transaction<B>
where
    B::Transparent: TransparentAccounting
        + CheckV7Effects<TransparentBundle<B>>
        + DecodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sprout: DecodeSprout,
    B::Sapling: ShieldedBalance<SaplingBundle<B>>
        + CheckV7Effects<SaplingBundle<B>>
        + DecodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>
        + DecodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>
        + DecodeBundle<OrchardWire, IronwoodBundle<B>>,
    TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
{
    /// Reads a complete transaction and computes its identifier.
    ///
    /// No transaction-local consensus validation is performed. The supplied
    /// branch is used only when the format does not encode one.
    /// Unsupported signing declarations use [`UnsupportedSighashInfoPolicy::Retain`].
    ///
    /// Returns an error if framing, bundle interpretation, or digesting fails.
    /// V7 effecting identifiers without a known codec are rejected before
    /// their payloads are read. See [`Self::read_with_bundle_digests`] to
    /// supply digests for these entries.
    pub fn read<R: Read>(reader: R, consensus_branch_id: BranchId) -> io::Result<Self> {
        Self::read_with_policy(
            reader,
            consensus_branch_id,
            UnsupportedSighashInfoPolicy::Retain,
        )
    }

    /// Reads a complete transaction with an explicit unsupported-signing policy.
    ///
    /// Returns the framing, interpretation, and digest errors of [`Self::read`].
    pub fn read_with_policy<R: Read>(
        reader: R,
        consensus_branch_id: BranchId,
        policy: UnsupportedSighashInfoPolicy,
    ) -> io::Result<Self> {
        Self::read_with_effects_check(reader, consensus_branch_id, &(), policy, |key| {
            if has_recognized_effect_codec(key.bundle_type(), key.bundle_variant()) {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    V7DigestError::MissingEffectsDigest { key },
                ))
            }
        })
    }

    /// Reads a complete transaction, resolving retained effecting digests with `provider`.
    ///
    /// The provider's digests are trusted. The transaction's uninterpreted
    /// entries remain available for inspection and prevent typed serialization.
    /// Unsupported signing declarations use [`UnsupportedSighashInfoPolicy::Retain`].
    ///
    /// Returns an error if framing, bundle interpretation, or digesting fails.
    pub fn read_with_bundle_digests<R: Read>(
        reader: R,
        consensus_branch_id: BranchId,
        provider: &impl BundleDigestProvider,
    ) -> io::Result<Self> {
        Self::read_with_bundle_digests_and_policy(
            reader,
            consensus_branch_id,
            provider,
            UnsupportedSighashInfoPolicy::Retain,
        )
    }

    /// Reads complete data with explicit retained digests and unsupported-signing policy.
    ///
    /// Provider digests are trusted. Returns the framing, interpretation, and
    /// digest errors of [`Self::read_with_bundle_digests`].
    pub fn read_with_bundle_digests_and_policy<R: Read>(
        reader: R,
        consensus_branch_id: BranchId,
        provider: &impl BundleDigestProvider,
        policy: UnsupportedSighashInfoPolicy,
    ) -> io::Result<Self> {
        Self::read_with_effects_check(reader, consensus_branch_id, provider, policy, |_| Ok(()))
    }

    fn read_with_effects_check<R: Read>(
        reader: R,
        consensus_branch_id: BranchId,
        provider: &impl BundleDigestProvider,
        policy: UnsupportedSighashInfoPolicy,
        check_effect: impl Fn(BundleId) -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut reader = HashReader::new(reader);
        let version = TxVersion::read(&mut reader)?;
        if matches!(
            version,
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4
        ) {
            let bytes = TransactionBytes::read_after_version(&mut reader, version)?;
            let data = TransactionData::from_bytes_with_policy(bytes, consensus_branch_id, policy)?;
            let txid = TxId::from_bytes(reader.into_hash().into());
            Ok(Self { txid, data })
        } else {
            let bytes = TransactionBytes::read_after_version_with_effects_check(
                reader.into_base_reader(),
                version,
                check_effect,
            )?;
            let data = TransactionData::from_bytes_with_policy(bytes, consensus_branch_id, policy)?;
            from_digest(data, provider)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        }
    }
}

fn from_digest<B: Bundles>(
    data: TransactionData<B>,
    provider: &impl BundleDigestProvider,
) -> Result<Transaction<B>, V7DigestError>
where
    B::Transparent: TransparentAccounting + CheckV7Effects<TransparentBundle<B>>,
    B::Sapling: ShieldedBalance<SaplingBundle<B>> + CheckV7Effects<SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>> + CheckV7Effects<OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>> + CheckV7Effects<IronwoodBundle<B>>,
    TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
{
    let digests = data.txid_digests(provider)?;
    let txid = to_txid(data.version, data.consensus_branch_id, &digests)
        .ok_or(V7DigestError::EffectsVersionMismatch)?;
    Ok(Transaction { txid, data })
}

impl<B: Bundles> TransactionData<B>
where
    B::Transparent: TransparentAccounting
        + CheckV7Effects<TransparentBundle<B>>
        + EncodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sprout: EncodeSprout,
    B::Sapling: ShieldedBalance<SaplingBundle<B>>
        + CheckV7Effects<SaplingBundle<B>>
        + EncodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>
        + EncodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>
        + EncodeBundle<OrchardWire, IronwoodBundle<B>>,
{
    /// Encodes the selected complete bundles in this transaction's wire format.
    ///
    /// Returns an error if a slot cannot be encoded, the transaction fields
    /// disagree with the format, or the transaction retains uninterpreted data.
    pub fn to_bytes(&self) -> io::Result<TransactionBytes> {
        self.to_bytes_for_format(self.version)
    }

    /// Writes the pre-V5 layout using the same field order as the raw writer.
    fn write_legacy<W: Write>(&self, mut writer: W, format: TxVersion) -> io::Result<()>
    where
        B::Transparent: WriteBundle<TransparentWire, TransparentBundle<B>>,
        B::Sprout: WriteSprout,
        B::Sapling: WriteBundle<SaplingWire, SaplingBundle<B>> + WriteV4Sapling<SaplingBundle<B>>,
    {
        self.reject_unrecognized_bundles()?;
        self.validate_effects_version_consistency(format)?;
        self.version.write(&mut writer)?;

        let sapling_context = self.bundle_context(format, BundleType::SAPLING);
        let sprout_context = LegacySproutContext::new(format, self.consensus_branch_id);
        LegacyTransactionBodyBytes::write_components(
            &mut writer,
            self.lock_time(),
            self.version.has_overwinter().then_some(self.expiry_height),
            |writer| self.write_legacy_transparent_slot(writer, format),
            |writer| match self.sapling_bundle() {
                Some(bundle) => {
                    B::Sapling::write_contiguous_bundle(bundle, sapling_context, writer)
                }
                None if format.has_sapling() => {
                    V4SaplingBundleBytes::from_parts(0, Vec::new(), Vec::new()).write(writer)
                }
                None => Ok(()),
            },
            |writer| {
                if !self.version.has_sprout() {
                    return Ok(());
                }
                match self.sprout_bundle() {
                    Some(bundle) => B::Sprout::write_sprout(bundle, sprout_context, writer),
                    None => SproutBundleBytes::write_opt(writer, None),
                }
            },
            |writer| match self.sapling_bundle() {
                Some(bundle) => B::Sapling::write_v4_binding_sig(bundle, sapling_context, writer),
                None => Ok(()),
            },
        )
    }

    fn write_legacy_transparent_slot<W: Write>(
        &self,
        writer: W,
        format: TxVersion,
    ) -> io::Result<()>
    where
        B::Transparent: WriteBundle<TransparentWire, TransparentBundle<B>>,
    {
        match self.transparent_bundle() {
            Some(bundle) => B::Transparent::write_contiguous_bundle(
                bundle,
                self.bundle_context(format, BundleType::TRANSPARENT),
                writer,
            ),
            None => LegacyTransparentBundleBytes::default().write(writer),
        }
    }

    /// Streams the contiguous V5/V6 layout without constructing owned wire envelopes.
    fn write_contiguous<W: Write>(&self, mut writer: W, format: TxVersion) -> io::Result<()>
    where
        B::Transparent: WriteBundle<TransparentWire, TransparentBundle<B>>,
        B::Sapling: WriteBundle<SaplingWire, SaplingBundle<B>>,
        B::Orchard: WriteBundle<OrchardWire, OrchardBundle<B>>,
        B::Ironwood: WriteBundle<OrchardWire, IronwoodBundle<B>>,
    {
        self.reject_unrecognized_bundles()?;
        self.validate_effects_version_consistency(format)?;
        self.version.write(&mut writer)?;
        write_header_fragment(
            &mut writer,
            Some(self.consensus_branch_id.into()),
            self.lock_time,
            self.expiry_height,
        )?;

        let context = |bundle_type| self.bundle_context(format, bundle_type);
        let transparent = |writer: &mut W| self.write_legacy_transparent_slot(writer, format);
        let sapling = |writer: &mut W| match self.sapling_bundle() {
            Some(bundle) => {
                B::Sapling::write_contiguous_bundle(bundle, context(BundleType::SAPLING), writer)
            }
            None => super::SaplingBundleBytes::write_opt(writer, None),
        };
        let orchard = |writer: &mut W| {
            write_contiguous_orchard::<B::Orchard, _, _>(
                self.orchard_bundle(),
                context(BundleType::ORCHARD),
                writer,
            )
        };
        if format == TxVersion::V6 {
            let ironwood = |writer: &mut W| {
                write_contiguous_orchard::<B::Ironwood, _, _>(
                    self.ironwood_bundle(),
                    context(BundleType::IRONWOOD),
                    writer,
                )
            };
            V6TransactionBodyBytes::write_components(
                &mut writer,
                transparent,
                sapling,
                orchard,
                ironwood,
            )
        } else {
            V5TransactionBodyBytes::write_components(&mut writer, transparent, sapling, orchard)
        }
    }

    fn to_bytes_for_format(&self, format: TxVersion) -> io::Result<TransactionBytes> {
        self.reject_unrecognized_bundles()?;
        if format == TxVersion::V7 {
            self.check_v7_representability()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        } else {
            self.validate_effects_version_consistency(format)?;
        }

        let context = |slot| self.bundle_context(format, slot);
        let transparent = self
            .transparent_bundle()
            .map(|bundle| B::Transparent::encode_bundle(bundle, context(BundleType::TRANSPARENT)))
            .transpose()
            .map_err(write_codec_error)?;
        let sprout = self
            .sprout_bundle()
            .map(|bundle| {
                B::Sprout::encode_sprout(
                    bundle,
                    LegacySproutContext::new(format, self.consensus_branch_id),
                )
            })
            .transpose()
            .map_err(write_codec_error)?;
        let sapling = self
            .sapling_bundle()
            .map(|bundle| B::Sapling::encode_bundle(bundle, context(BundleType::SAPLING)))
            .transpose()
            .map_err(write_codec_error)?;
        let orchard = self
            .orchard_bundle()
            .map(|bundle| B::Orchard::encode_bundle(bundle, context(BundleType::ORCHARD)))
            .transpose()
            .map_err(write_codec_error)?;
        let ironwood = self
            .ironwood_bundle()
            .map(|bundle| B::Ironwood::encode_bundle(bundle, context(BundleType::IRONWOOD)))
            .transpose()
            .map_err(write_codec_error)?;

        let body = match format {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                let (sapling, binding_sig) = match sapling {
                    Some(SaplingWire::V4(wire, signature)) => (Some(wire), Some(signature)),
                    None if format.has_sapling() => (
                        Some(V4SaplingBundleBytes::from_parts(0, Vec::new(), Vec::new())),
                        None,
                    ),
                    None => (None, None),
                    Some(_) => return Err(invalid_input("Sapling codec returned a non-V4 bundle")),
                };
                TransactionBodyBytes::Legacy(LegacyTransactionBodyBytes::from_parts(
                    legacy_transparent(transparent)?,
                    sapling,
                    sprout,
                    binding_sig,
                )?)
            }
            TxVersion::V5 => TransactionBodyBytes::V5(V5TransactionBodyBytes::from_parts(
                legacy_transparent(transparent)?,
                sapling.map(v5_sapling).transpose()?,
                orchard.map(v5_or_v6_orchard).transpose()?,
            )),
            TxVersion::V6 => TransactionBodyBytes::V6(V6TransactionBodyBytes::from_parts(
                legacy_transparent(transparent)?,
                sapling.map(v5_sapling).transpose()?,
                orchard.map(v5_or_v6_orchard).transpose()?,
                ironwood.map(v5_or_v6_orchard).transpose()?,
            )),
            TxVersion::V7 => {
                let (mut effects, mut auth) = (Vec::new(), Vec::new());
                if let Some(bundle) = transparent {
                    let TransparentWire::V7(bundle) = bundle else {
                        return Err(invalid_input("transparent codec returned a non-V7 bundle"));
                    };
                    bundle
                        .check_complete_authorization()
                        .map_err(|source| io::Error::new(io::ErrorKind::InvalidInput, source))?;
                    let (bundle, authorization) = bundle.into_parts();
                    if bundle.has_inputs() && bundle.lock_time() != self.lock_time {
                        return Err(invalid_input(
                            "transparent codec returned a different V7 lock time",
                        ));
                    }
                    effects.push(V7EffectBundleBytes::Transparent(bundle));
                    if let Some(authorization) = authorization {
                        auth.push(V7AuthBundleBytes::Transparent(authorization));
                    }
                }
                if let Some(coinbase) = self.coinbase_bundle() {
                    effects.push(V7EffectBundleBytes::Coinbase(CoinbaseBundleBytes::from(
                        coinbase,
                    )));
                }
                if let Some(bundle) = sapling {
                    let SaplingWire::V7(bundle, authorization) = bundle else {
                        return Err(invalid_input("Sapling codec returned a non-V7 bundle"));
                    };
                    let bundle =
                        v7_effects_for_write(bundle, &self.value_pool_deltas, BundleType::SAPLING)?;
                    effects.push(V7EffectBundleBytes::Sapling(bundle));
                    auth.push(V7AuthBundleBytes::Sapling(authorization));
                }
                if let Some(bundle) = orchard {
                    let OrchardWire::V7(bundle, authorization) = bundle else {
                        return Err(invalid_input("Orchard codec returned a non-V7 bundle"));
                    };
                    let bundle =
                        v7_effects_for_write(bundle, &self.value_pool_deltas, BundleType::ORCHARD)?;
                    effects.push(V7EffectBundleBytes::Orchard(bundle));
                    auth.push(V7AuthBundleBytes::Orchard(authorization));
                }
                if let Some(bundle) = ironwood {
                    let OrchardWire::V7(bundle, authorization) = bundle else {
                        return Err(invalid_input("Ironwood codec returned a non-V7 bundle"));
                    };
                    let bundle = v7_effects_for_write(
                        bundle,
                        &self.value_pool_deltas,
                        BundleType::IRONWOOD,
                    )?;
                    effects.push(V7EffectBundleBytes::Ironwood(bundle));
                    auth.push(V7AuthBundleBytes::Ironwood(authorization));
                }
                TransactionBodyBytes::V7(V7TransactionBodyBytes::from_parts(
                    self.value_pool_deltas.to_wire_entries(),
                    effects,
                    auth,
                )?)
            }
        };
        let branch = (!matches!(format, TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4))
            .then(|| u32::from(self.consensus_branch_id));
        // Constructors can carry a target height, but Sprout layouts do not
        // serialize an expiry height.
        let expiry_height = if format.has_overwinter() {
            self.expiry_height
        } else {
            BlockHeight::from(0u32)
        };
        if format == self.version {
            match body {
                TransactionBodyBytes::V7(body) => TransactionBytes::from_v7_parts(
                    self.consensus_branch_id.into(),
                    expiry_height,
                    body,
                ),
                _ => TransactionBytes::from_parts(
                    self.version,
                    branch,
                    self.lock_time(),
                    expiry_height,
                    body,
                ),
            }
        } else {
            // The version-specific writers retain the transaction's header version.
            Ok(TransactionBytes::from_parts_unchecked(
                self.version,
                branch,
                self.lock_time(),
                expiry_height,
                body,
            ))
        }
    }

    /// Checks complete wire encodability and computes a cached transaction identifier.
    ///
    /// Returns an error if serialization or digesting fails or if V7 value
    /// pool deltas do not sum to zero. This does not check contextual consensus
    /// rules, and rejects retained uninterpreted bundles.
    pub fn freeze(self) -> io::Result<Transaction<B>>
    where
        B::Transparent: WriteBundle<TransparentWire, TransparentBundle<B>>,
        B::Sprout: WriteSprout,
        B::Sapling: WriteBundle<SaplingWire, SaplingBundle<B>> + WriteV4Sapling<SaplingBundle<B>>,
        B::Orchard: WriteBundle<OrchardWire, OrchardBundle<B>>,
        B::Ironwood: WriteBundle<OrchardWire, IronwoodBundle<B>>,
        TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
    {
        match self.version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                let mut writer = HashWriter::default();
                self.write_legacy(&mut writer, self.version)?;
                return Ok(Transaction {
                    txid: TxId::from_bytes(writer.into_hash().into()),
                    data: self,
                });
            }
            TxVersion::V5 | TxVersion::V6 => self.write_contiguous(Discard, self.version)?,
            TxVersion::V7 => {
                self.to_bytes()?;
                let sum = self.value_pool_deltas.sum();
                if sum != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        crate::transaction::V7ConsensusError::ValueImbalance { sum },
                    ));
                }
            }
        }
        from_digest(self, &()).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

struct Discard;

impl Write for Discard {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_contiguous_orchard<P: WriteBundle<OrchardWire, B>, B, W: Write>(
    bundle: Option<&B>,
    context: BundleContext,
    writer: W,
) -> io::Result<()> {
    match bundle {
        Some(bundle) => P::write_contiguous_bundle(bundle, context, writer),
        None => super::OrchardBundleBytes::write_opt(writer, None),
    }
}

fn legacy_transparent(wire: Option<TransparentWire>) -> io::Result<LegacyTransparentBundleBytes> {
    match wire {
        Some(TransparentWire::Legacy(wire)) if !wire.is_empty() => Ok(wire),
        Some(TransparentWire::Legacy(_)) => {
            Err(invalid_input("transparent codec returned an empty bundle"))
        }
        None => Ok(LegacyTransparentBundleBytes::default()),
        Some(TransparentWire::V7(_)) => {
            Err(invalid_input("transparent codec returned a V7 bundle"))
        }
    }
}

fn v5_sapling(wire: SaplingWire) -> io::Result<super::SaplingBundleBytes> {
    match wire {
        SaplingWire::V5OrV6(wire) => Ok(wire),
        _ => Err(invalid_input(
            "Sapling codec returned a bundle not encodable as V5 or V6",
        )),
    }
}

fn v5_or_v6_orchard(wire: OrchardWire) -> io::Result<super::OrchardBundleBytes> {
    match wire {
        OrchardWire::V5OrV6(wire) => Ok(wire),
        _ => Err(invalid_input(
            "Orchard-protocol codec returned a bundle not encodable as V5 or V6",
        )),
    }
}

fn v7_effects_for_write<E>(
    wire: V7ShieldedEffects<E>,
    deltas: &ValuePoolDeltas,
    bundle_type: BundleType,
) -> io::Result<E> {
    let (effects, balance) = wire.into_parts();
    let delta = deltas
        .value_delta(bundle_type)
        .unwrap_or(ZatBalance::zero());
    if balance != delta {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            V7DigestError::ShieldedValueBalanceMismatch {
                bundle_type,
                balance,
                delta,
            },
        ));
    }
    Ok(effects)
}

impl<B: Bundles> Transaction<B>
where
    B::Transparent: TransparentAccounting
        + CheckV7Effects<TransparentBundle<B>>
        + EncodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sprout: EncodeSprout,
    B::Sapling: ShieldedBalance<SaplingBundle<B>>
        + CheckV7Effects<SaplingBundle<B>>
        + EncodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>
        + EncodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>
        + EncodeBundle<OrchardWire, IronwoodBundle<B>>,
{
    /// Writes the complete transaction in its wire format.
    ///
    /// Returns an error if the data is not encodable or writing fails.
    pub fn write<W: Write>(&self, writer: W) -> io::Result<()>
    where
        B::Transparent: WriteBundle<TransparentWire, TransparentBundle<B>>,
        B::Sprout: WriteSprout,
        B::Sapling: WriteBundle<SaplingWire, SaplingBundle<B>> + WriteV4Sapling<SaplingBundle<B>>,
        B::Orchard: WriteBundle<OrchardWire, OrchardBundle<B>>,
        B::Ironwood: WriteBundle<OrchardWire, IronwoodBundle<B>>,
    {
        match self.version() {
            format @ (TxVersion::V5 | TxVersion::V6) => self.data.write_contiguous(writer, format),
            TxVersion::V7 => self.data.to_bytes()?.write(writer),
            legacy => self.data.write_legacy(writer, legacy),
        }
    }

    /// Writes the legacy-through-V4 transaction layout with the stored version header.
    ///
    /// Returns an error for fields the layout cannot represent, or if writing fails.
    pub fn write_v4<W: Write>(&self, writer: W) -> io::Result<()>
    where
        B::Transparent: WriteBundle<TransparentWire, TransparentBundle<B>>,
        B::Sprout: WriteSprout,
        B::Sapling: WriteBundle<SaplingWire, SaplingBundle<B>> + WriteV4Sapling<SaplingBundle<B>>,
    {
        let format = match self.version() {
            version @ (TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4) => version,
            _ => TxVersion::V4,
        };
        self.data.write_legacy(writer, format)
    }

    /// Writes the V5 layout with the stored version header.
    ///
    /// Returns an error for fields the layout cannot represent, or if writing fails.
    pub fn write_v5<W: Write>(&self, writer: W) -> io::Result<()>
    where
        B::Transparent: WriteBundle<TransparentWire, TransparentBundle<B>>,
        B::Sapling: WriteBundle<SaplingWire, SaplingBundle<B>>,
        B::Orchard: WriteBundle<OrchardWire, OrchardBundle<B>>,
        B::Ironwood: WriteBundle<OrchardWire, IronwoodBundle<B>>,
    {
        self.data.write_contiguous(writer, TxVersion::V5)
    }

    /// Writes the V6 layout with the stored version header.
    ///
    /// Returns an error for fields the layout cannot represent, or if writing fails.
    pub fn write_v6<W: Write>(&self, writer: W) -> io::Result<()>
    where
        B::Transparent: WriteBundle<TransparentWire, TransparentBundle<B>>,
        B::Sapling: WriteBundle<SaplingWire, SaplingBundle<B>>,
        B::Orchard: WriteBundle<OrchardWire, OrchardBundle<B>>,
        B::Ironwood: WriteBundle<OrchardWire, IronwoodBundle<B>>,
    {
        self.data.write_contiguous(writer, TxVersion::V6)
    }

    /// Writes the V7 layout with the stored version header.
    ///
    /// Returns an error for fields the layout cannot represent, or if writing fails.
    pub fn write_v7<W: Write>(&self, writer: W) -> io::Result<()> {
        self.data.to_bytes_for_format(TxVersion::V7)?.write(writer)
    }

    /// Writes the V5 transaction header without any bundle data.
    ///
    /// Returns an error if writing fails.
    pub fn write_v5_header<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.version().write(&mut writer)?;
        write_header_fragment(
            writer,
            Some(self.consensus_branch_id().into()),
            self.data.lock_time,
            self.expiry_height(),
        )
    }

    /// Writes the V6 transaction header without any bundle data.
    ///
    /// Returns an error if writing fails.
    pub fn write_v6_header<W: Write>(&self, writer: W) -> io::Result<()> {
        self.write_v5_header(writer)
    }

    /// Writes the V7 transaction header without any bundle data.
    ///
    /// Returns an error if writing fails.
    pub fn write_v7_header<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.version().write(&mut writer)?;
        writer.write_u32_le(self.consensus_branch_id().into())?;
        writer.write_u32_le(self.expiry_height().into())
    }
}

impl<B: Bundles> Transaction<B> {
    /// Corrects legacy branch context without changing the branch-independent identifier.
    pub(crate) fn fix_consensus_branch_id(self, branch: BranchId) -> Self {
        Self {
            txid: self.txid,
            data: self.data.fix_consensus_branch_id(branch),
        }
    }
}

impl<B: Bundles> Transaction<B>
where
    B::Transparent: TransparentAccounting
        + CheckV7Effects<TransparentBundle<B>>
        + DecodeBundle<TransparentWire, TransparentBundle<B>>
        + EncodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sapling: ShieldedBalance<SaplingBundle<B>>
        + CheckV7Effects<SaplingBundle<B>>
        + DecodeBundle<SaplingWire, SaplingBundle<B>>
        + EncodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>
        + DecodeBundle<OrchardWire, OrchardBundle<B>>
        + EncodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>
        + DecodeBundle<OrchardWire, IronwoodBundle<B>>
        + EncodeBundle<OrchardWire, IronwoodBundle<B>>,
    TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
{
    /// Reads V7 data and validates local rules and fields using explicit slot validators.
    ///
    /// Returns framing errors as [`V7ValidationError::InvalidEncoding`] and
    /// propagates errors from [`TransactionBytes::validate_v7_as`].
    /// No proofs or signatures are verified.
    pub fn read_and_validate_v7<R: Read>(
        reader: R,
        validators: &BundleFieldValidators<
            impl ValidateBundleFields<TransparentWire>,
            impl ValidateBundleFields<SaplingWire>,
            impl ValidateBundleFields<OrchardWire>,
            impl ValidateBundleFields<OrchardWire>,
        >,
    ) -> Result<Self, V7ValidationError> {
        let bytes = TransactionBytes::read(reader)
            .map_err(|source| V7ValidationError::InvalidEncoding { source })?;
        bytes.validate_v7_as::<B>(validators)
    }

    /// Reads a V7 transaction and validates its local rules and activation at `height`.
    ///
    /// Returns framing errors as [`V7ValidationError::InvalidEncoding`] and
    /// propagates errors from [`TransactionBytes::validate_v7_as_at`].
    /// No proofs or signatures are verified.
    pub fn read_and_validate_v7_at<R: Read, P: zcash_protocol::consensus::Parameters>(
        reader: R,
        params: &P,
        height: BlockHeight,
        validators: &BundleFieldValidators<
            impl ValidateBundleFields<TransparentWire>,
            impl ValidateBundleFields<SaplingWire>,
            impl ValidateBundleFields<OrchardWire>,
            impl ValidateBundleFields<OrchardWire>,
        >,
    ) -> Result<Self, V7ValidationError> {
        let bytes = TransactionBytes::read(reader)
            .map_err(|source| V7ValidationError::InvalidEncoding { source })?;
        bytes.validate_v7_as_at::<B, P>(params, height, validators)
    }
}

impl<B: Bundles> Transaction<B>
where
    B::Transparent: TransparentAccounting
        + CheckV7Effects<TransparentBundle<B>>
        + DecodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sapling: ShieldedBalance<SaplingBundle<B>>
        + CheckV7Effects<SaplingBundle<B>>
        + DecodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>
        + DecodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>
        + DecodeBundle<OrchardWire, IronwoodBundle<B>>,
    TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
{
    /// Interprets already-checked V7 framing without erasing typed validation errors.
    pub(in crate::transaction) fn from_v7_body_ref(
        body: &V7TransactionBodyBytes,
        branch: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
    ) -> Result<Self, V7ValidationError> {
        let convert_error = |source| V7ValidationError::InvalidBundle { source };
        check_coinbase_auth(body).map_err(convert_error)?;
        let value_pool_deltas = body
            .to_value_pool_deltas()
            .map_err(V7ConversionError::from)
            .map_err(convert_error)?;
        let data = decode_v7_entries::<B, Complete>(
            value_pool_deltas,
            body.effect_bundles().iter().cloned(),
            body.auth_bundles().iter().cloned(),
            branch,
            lock_time,
            expiry_height,
            UnsupportedSighashInfoPolicy::Retain,
        )
        .map_err(convert_error)?;
        from_digest(data, &()).map_err(V7ValidationError::Digest)
    }
}

impl<B: Bundles<Transparent = Transparent<transparent::bundle::Authorized>>> Transaction<B> {
    /// Writes the native transparent bundle in its pre-V7 layout.
    ///
    /// Returns an error if the bundle contains PQ effects or writing fails.
    pub fn write_transparent<W: Write>(&self, writer: W) -> io::Result<()> {
        super::transparent::write_legacy_bundle(writer, self.transparent_bundle())
    }
}

#[cfg(feature = "sapling")]
impl<B: Bundles<Sapling = Sapling<sapling::bundle::Authorized>>> Transaction<B> {
    /// Writes the native Sapling bundle in its V5 layout.
    ///
    /// Returns an error if writing fails.
    pub fn write_v5_sapling<W: Write>(&self, writer: W) -> io::Result<()> {
        crate::transaction::components::sapling::write_v5_bundle(writer, self.sapling_bundle())
    }

    /// Reads a native Sapling bundle in its V5 layout.
    ///
    /// Returns an error for invalid bundle fields or if reading fails.
    #[cfg(feature = "temporary-zcashd")]
    pub fn temporary_zcashd_read_v5_sapling<R: Read>(
        reader: R,
    ) -> io::Result<Option<sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>> {
        crate::transaction::components::sapling::read_v5_bundle(reader)
    }

    /// Writes a native Sapling bundle in its V5 layout.
    ///
    /// Returns an error if writing fails.
    #[cfg(feature = "temporary-zcashd")]
    pub fn temporary_zcashd_write_v5_sapling<W: Write>(
        sapling_bundle: Option<&sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>,
        writer: W,
    ) -> io::Result<()> {
        crate::transaction::components::sapling::write_v5_bundle(writer, sapling_bundle)
    }
}
