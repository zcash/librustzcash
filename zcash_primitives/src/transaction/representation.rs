use alloc::collections::BTreeMap;
use core::{convert::Infallible, fmt};

use blake2b_simd::Hash as Blake2bHash;
use corez::io;

use super::{
    BundleMapError, Bundles, EffectsTransactionError, IronwoodBundle, OrchardBundle, SaplingBundle,
    SproutBundle, Transaction, TransactionData, TransactionDigest, TransparentBundle, TxVersion,
    V7ConversionError, Zip244Digests,
    bytes::{CoinbaseBundleBytes, V7AuthBundleBytes, V7EffectBundleBytes},
    parts::{
        BundleCodecError, BundleContext, CheckLegacyEffects, CheckV7Effects, DecodeBundle,
        DecodeSprout, EncodeBundle, EncodeSprout, LegacySproutContext, MapIronwoodAuthorization,
        MapOrchardAuthorization, MapSaplingAuthorization, MapSproutAuthorization,
        MapTransparentAuthorization, OrchardWire, ProjectEffectsBundles, SaplingWire,
        ShieldedBalance, TransparentAccounting, TransparentWire, UnsupportedSighashInfoPolicy,
    },
    txid::{TxIdDigester, to_txid},
    uninterpreted,
    zip248::{BundleDigestProvider, BundleType, V7DigestError},
};

/// The protocol slot involved in a representation conversion.
///
/// Sprout is a legacy slot, not a ZIP 248 bundle identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepresentationSlot {
    /// The transparent slot.
    Transparent,
    /// The legacy Sprout slot.
    Sprout,
    /// The Sapling slot.
    Sapling,
    /// The Orchard slot.
    Orchard,
    /// The Ironwood slot.
    Ironwood,
}

/// Failure of an effect- and authorization-preserving representation conversion.
#[derive(Debug)]
#[non_exhaustive]
pub enum RepresentationConversionError {
    /// A selected slot's codec rejected a bundle.
    Codec {
        /// The protocol slot being converted.
        slot: RepresentationSlot,
        /// The original codec error.
        source: BundleCodecError,
    },
    /// The target codec changed a canonical effecting or authorizing field.
    Changed {
        /// The protocol slot whose canonical representation changed.
        slot: RepresentationSlot,
    },
    /// The source or target effects cannot be represented in a pre-V7 format.
    LegacyEffects(io::Error),
    /// The source or target effects cannot be represented in V7.
    V7Effects(V7DigestError),
    /// Complete V7 entries could not be interpreted under the requested policy.
    V7Interpretation(V7ConversionError),
}

impl fmt::Display for RepresentationConversionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec { slot, source } => write!(f, "{slot:?} conversion failed: {source}"),
            Self::Changed { slot } => {
                write!(f, "{slot:?} conversion changed canonical bundle data")
            }
            Self::LegacyEffects(source) => write!(f, "unrepresentable pre-V7 effects: {source}"),
            Self::V7Effects(source) => write!(f, "unrepresentable V7 effects: {source}"),
            Self::V7Interpretation(source) => source.fmt(f),
        }
    }
}

impl core::error::Error for RepresentationConversionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec { source, .. } => Some(source),
            Self::Changed { .. } => None,
            Self::LegacyEffects(source) => Some(source),
            Self::V7Effects(source) => Some(source),
            Self::V7Interpretation(source) => Some(source),
        }
    }
}

fn representation_slot(bundle_type: BundleType) -> Option<RepresentationSlot> {
    match bundle_type {
        BundleType::TRANSPARENT => Some(RepresentationSlot::Transparent),
        BundleType::SAPLING => Some(RepresentationSlot::Sapling),
        BundleType::ORCHARD => Some(RepresentationSlot::Orchard),
        BundleType::IRONWOOD => Some(RepresentationSlot::Ironwood),
        _ => None,
    }
}

impl From<V7ConversionError> for RepresentationConversionError {
    fn from(error: V7ConversionError) -> Self {
        match error {
            V7ConversionError::BundleUnavailable { bundle }
                if representation_slot(bundle.bundle_type()).is_some() =>
            {
                Self::Codec {
                    slot: representation_slot(bundle.bundle_type()).expect("recognized slot"),
                    source: BundleCodecError::BundleUnavailable { bundle },
                }
            }
            V7ConversionError::InvalidPayload { bundle, source }
                if representation_slot(bundle.bundle_type()).is_some() =>
            {
                Self::Codec {
                    slot: representation_slot(bundle.bundle_type()).expect("recognized slot"),
                    source: BundleCodecError::InvalidEncoding(source),
                }
            }
            error => Self::V7Interpretation(error),
        }
    }
}

fn convert_slot<W: Clone + Eq, A, B, From, To>(
    bundle: Option<A>,
    context: BundleContext,
    slot: RepresentationSlot,
) -> Result<Option<B>, RepresentationConversionError>
where
    From: EncodeBundle<W, A>,
    To: DecodeBundle<W, B> + EncodeBundle<W, B>,
{
    bundle
        .map(|bundle| {
            let codec_error = |source| RepresentationConversionError::Codec { slot, source };
            let wire = From::encode_bundle(&bundle, context).map_err(codec_error)?;
            let converted = To::decode_bundle(wire.clone(), context).map_err(codec_error)?;
            let after = To::encode_bundle(&converted, context).map_err(codec_error)?;
            if wire != after {
                return Err(RepresentationConversionError::Changed { slot });
            }
            Ok(converted)
        })
        .transpose()
}

impl<B: Bundles> TransactionData<B>
where
    B::Transparent: TransparentAccounting
        + CheckLegacyEffects<TransparentBundle<B>>
        + CheckV7Effects<TransparentBundle<B>>
        + EncodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sprout: CheckLegacyEffects<SproutBundle<B>> + EncodeSprout,
    B::Sapling: ShieldedBalance<SaplingBundle<B>>
        + CheckLegacyEffects<SaplingBundle<B>>
        + CheckV7Effects<SaplingBundle<B>>
        + EncodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + CheckLegacyEffects<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>
        + EncodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + CheckLegacyEffects<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>
        + EncodeBundle<OrchardWire, IronwoodBundle<B>>,
{
    /// Converts each present bundle while preserving its entire canonical wire value.
    ///
    /// Headers, balances, the value pool delta map, coinbase data, and canonical
    /// entries are unchanged. Unsupported signing declarations use
    /// [`UnsupportedSighashInfoPolicy::Retain`], outside even byte-backed slots.
    /// Recognized retained signing bundles are reclassified using the same policy as
    /// direct interpretation. Conversion neither looks
    /// up previous outputs nor computes a transaction identifier.
    ///
    /// Returns an error for inconsistent effects, an unavailable or rejecting
    /// codec, or any changed effecting or authorizing wire field.
    pub fn try_convert_bundles<C: Bundles>(
        self,
    ) -> Result<TransactionData<C>, RepresentationConversionError>
    where
        C::Transparent: TransparentAccounting
            + CheckLegacyEffects<TransparentBundle<C>>
            + CheckV7Effects<TransparentBundle<C>>
            + DecodeBundle<TransparentWire, TransparentBundle<C>>
            + EncodeBundle<TransparentWire, TransparentBundle<C>>,
        C::Sprout: CheckLegacyEffects<SproutBundle<C>> + DecodeSprout + EncodeSprout,
        C::Sapling: ShieldedBalance<SaplingBundle<C>>
            + CheckLegacyEffects<SaplingBundle<C>>
            + CheckV7Effects<SaplingBundle<C>>
            + DecodeBundle<SaplingWire, SaplingBundle<C>>
            + EncodeBundle<SaplingWire, SaplingBundle<C>>,
        C::Orchard: ShieldedBalance<OrchardBundle<C>>
            + CheckLegacyEffects<OrchardBundle<C>>
            + CheckV7Effects<OrchardBundle<C>>
            + DecodeBundle<OrchardWire, OrchardBundle<C>>
            + EncodeBundle<OrchardWire, OrchardBundle<C>>,
        C::Ironwood: ShieldedBalance<IronwoodBundle<C>>
            + CheckLegacyEffects<IronwoodBundle<C>>
            + CheckV7Effects<IronwoodBundle<C>>
            + DecodeBundle<OrchardWire, IronwoodBundle<C>>
            + EncodeBundle<OrchardWire, IronwoodBundle<C>>,
    {
        self.try_convert_bundles_with_policy(UnsupportedSighashInfoPolicy::Retain)
    }

    /// Converts complete bundle representations using an explicit unsupported-signing policy.
    ///
    /// `Decode` invokes the selected decoder without retention fallback.
    /// `Retain` keeps unsupported declarations outside available selected slots.
    /// Recognized retained signing bundles follow the same policy. Coinbase data
    /// and unknown entries are unchanged. No previous-output lookup, provider,
    /// or txid computation occurs.
    ///
    /// Returns the consistency and preservation errors of [`Self::try_convert_bundles`].
    pub fn try_convert_bundles_with_policy<C: Bundles>(
        self,
        policy: UnsupportedSighashInfoPolicy,
    ) -> Result<TransactionData<C>, RepresentationConversionError>
    where
        C::Transparent: TransparentAccounting
            + CheckLegacyEffects<TransparentBundle<C>>
            + CheckV7Effects<TransparentBundle<C>>
            + DecodeBundle<TransparentWire, TransparentBundle<C>>
            + EncodeBundle<TransparentWire, TransparentBundle<C>>,
        C::Sprout: CheckLegacyEffects<SproutBundle<C>> + DecodeSprout + EncodeSprout,
        C::Sapling: ShieldedBalance<SaplingBundle<C>>
            + CheckLegacyEffects<SaplingBundle<C>>
            + CheckV7Effects<SaplingBundle<C>>
            + DecodeBundle<SaplingWire, SaplingBundle<C>>
            + EncodeBundle<SaplingWire, SaplingBundle<C>>,
        C::Orchard: ShieldedBalance<OrchardBundle<C>>
            + CheckLegacyEffects<OrchardBundle<C>>
            + CheckV7Effects<OrchardBundle<C>>
            + DecodeBundle<OrchardWire, OrchardBundle<C>>
            + EncodeBundle<OrchardWire, OrchardBundle<C>>,
        C::Ironwood: ShieldedBalance<IronwoodBundle<C>>
            + CheckLegacyEffects<IronwoodBundle<C>>
            + CheckV7Effects<IronwoodBundle<C>>
            + DecodeBundle<OrchardWire, IronwoodBundle<C>>
            + EncodeBundle<OrchardWire, IronwoodBundle<C>>,
    {
        self.check_conversion_effects()?;
        if self.version == TxVersion::V7 {
            let before = self.canonical_v7_entries()?;
            let mut entries = before.clone();
            let coinbase = entries.remove(&BundleType::COINBASE);
            let mut converted = TransactionData::<C>::from_v7_entries_with_policy(
                self.value_pool_deltas.clone(),
                entries,
                self.consensus_branch_id,
                self.lock_time,
                self.expiry_height,
                policy,
            )?;
            // Coinbase has no selected representation codec.
            converted.coinbase_bundle = self.coinbase_bundle;
            if let Some(entry) = coinbase.filter(|_| {
                self.uninterpreted_bundles
                    .contains_key(&BundleType::COINBASE)
            }) {
                converted
                    .uninterpreted_bundles
                    .insert(BundleType::COINBASE, entry);
            }
            converted.check_conversion_effects()?;
            let after = converted.canonical_v7_entries()?;
            for (&bundle_type, entry) in &before {
                if after.get(&bundle_type) != Some(entry) {
                    return Err(RepresentationConversionError::Changed {
                        slot: representation_slot(bundle_type)
                            .expect("only selected slot codecs can change entries"),
                    });
                }
            }
            return Ok(converted);
        }
        let transparent = self.bundle_context(self.version, BundleType::TRANSPARENT);
        let sprout = LegacySproutContext::new(self.version, self.consensus_branch_id);
        let sapling = self.bundle_context(self.version, BundleType::SAPLING);
        let orchard = self.bundle_context(self.version, BundleType::ORCHARD);
        let ironwood = self.bundle_context(self.version, BundleType::IRONWOOD);
        let converted = self.try_map_representation::<C, _>(
            |b| {
                convert_slot::<TransparentWire, _, _, B::Transparent, C::Transparent>(
                    b,
                    transparent,
                    RepresentationSlot::Transparent,
                )
            },
            |b| {
                b.map(|b| {
                    let slot = RepresentationSlot::Sprout;
                    let codec_error =
                        |source| RepresentationConversionError::Codec { slot, source };
                    let wire = B::Sprout::encode_sprout(&b, sprout).map_err(codec_error)?;
                    let converted =
                        C::Sprout::decode_sprout(wire.clone(), sprout).map_err(codec_error)?;
                    let after =
                        C::Sprout::encode_sprout(&converted, sprout).map_err(codec_error)?;
                    if wire != after {
                        return Err(RepresentationConversionError::Changed { slot });
                    }
                    Ok(converted)
                })
                .transpose()
            },
            |b| {
                convert_slot::<SaplingWire, _, _, B::Sapling, C::Sapling>(
                    b,
                    sapling,
                    RepresentationSlot::Sapling,
                )
            },
            |b| {
                convert_slot::<OrchardWire, _, _, B::Orchard, C::Orchard>(
                    b,
                    orchard,
                    RepresentationSlot::Orchard,
                )
            },
            |b| {
                convert_slot::<OrchardWire, _, _, B::Ironwood, C::Ironwood>(
                    b,
                    ironwood,
                    RepresentationSlot::Ironwood,
                )
            },
        )?;
        converted.check_conversion_effects()?;
        Ok(converted)
    }

    /// Collects canonical V7 entries without serializing a transaction or resolving digests.
    fn canonical_v7_entries(
        &self,
    ) -> Result<BTreeMap<BundleType, uninterpreted::Bundle>, RepresentationConversionError> {
        let mut entries = self.uninterpreted_bundles.clone();
        let context = |bundle_type| self.bundle_context(TxVersion::V7, bundle_type);
        let codec_error = |slot, source| RepresentationConversionError::Codec { slot, source };
        let invalid_format = |slot| {
            codec_error(
                slot,
                BundleCodecError::InvalidEncoding(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "codec returned a non-V7 bundle",
                )),
            )
        };
        let mut insert = |effects: V7EffectBundleBytes, auth: Option<V7AuthBundleBytes>| {
            let key = effects.digest_key();
            let entry = uninterpreted::Bundle::from_parts(effects, auth)
                .map_err(V7ConversionError::from)?;
            if entries.insert(key.bundle_type(), entry).is_some() {
                return Err(RepresentationConversionError::V7Effects(
                    V7DigestError::DuplicateBundleType { key },
                ));
            }
            Ok(())
        };
        if let Some(bundle) = self.transparent_bundle() {
            let slot = RepresentationSlot::Transparent;
            let wire = B::Transparent::encode_bundle(bundle, context(BundleType::TRANSPARENT))
                .map_err(|source| codec_error(slot, source))?;
            let TransparentWire::V7(wire) = wire else {
                return Err(invalid_format(slot));
            };
            let (effects, auth) = wire.into_parts();
            insert(
                V7EffectBundleBytes::Transparent(effects),
                auth.map(V7AuthBundleBytes::Transparent),
            )?;
        }
        if let Some(bundle) = self.coinbase_bundle() {
            insert(
                V7EffectBundleBytes::Coinbase(CoinbaseBundleBytes::from(bundle)),
                None,
            )?;
        }
        if let Some(bundle) = self.sapling_bundle() {
            let slot = RepresentationSlot::Sapling;
            let wire = B::Sapling::encode_bundle(bundle, context(BundleType::SAPLING))
                .map_err(|source| codec_error(slot, source))?;
            let SaplingWire::V7(effects, auth) = wire else {
                return Err(invalid_format(slot));
            };
            self.check_encoded_v7_balance(BundleType::SAPLING, effects.value_balance())?;
            insert(
                V7EffectBundleBytes::Sapling(effects.into_parts().0),
                Some(V7AuthBundleBytes::Sapling(auth)),
            )?;
        }
        for (bundle_type, wire) in [
            (
                BundleType::ORCHARD,
                self.orchard_bundle()
                    .map(|bundle| B::Orchard::encode_bundle(bundle, context(BundleType::ORCHARD))),
            ),
            (
                BundleType::IRONWOOD,
                self.ironwood_bundle().map(|bundle| {
                    B::Ironwood::encode_bundle(bundle, context(BundleType::IRONWOOD))
                }),
            ),
        ] {
            let Some(wire) = wire else { continue };
            let slot = representation_slot(bundle_type).expect("Orchard-family slot");
            let OrchardWire::V7(effects, auth) =
                wire.map_err(|source| codec_error(slot, source))?
            else {
                return Err(invalid_format(slot));
            };
            self.check_encoded_v7_balance(bundle_type, effects.value_balance())?;
            let effects = effects.into_parts().0;
            let (effects, auth) = if bundle_type == BundleType::ORCHARD {
                (
                    V7EffectBundleBytes::Orchard(effects),
                    V7AuthBundleBytes::Orchard(auth),
                )
            } else {
                (
                    V7EffectBundleBytes::Ironwood(effects),
                    V7AuthBundleBytes::Ironwood(auth),
                )
            };
            insert(effects, Some(auth))?;
        }
        Ok(entries)
    }

    fn check_encoded_v7_balance(
        &self,
        bundle_type: BundleType,
        balance: zcash_protocol::value::ZatBalance,
    ) -> Result<(), RepresentationConversionError> {
        let delta = self
            .value_pool_deltas
            .value_delta(bundle_type)
            .unwrap_or(zcash_protocol::value::ZatBalance::zero());
        if balance != delta {
            return Err(RepresentationConversionError::V7Effects(
                V7DigestError::ShieldedValueBalanceMismatch {
                    bundle_type,
                    balance,
                    delta,
                },
            ));
        }
        Ok(())
    }
}

impl<B: Bundles> TransactionData<B>
where
    B::Transparent: TransparentAccounting
        + CheckLegacyEffects<TransparentBundle<B>>
        + CheckV7Effects<TransparentBundle<B>>,
    B::Sprout: CheckLegacyEffects<SproutBundle<B>>,
    B::Sapling: ShieldedBalance<SaplingBundle<B>>
        + CheckLegacyEffects<SaplingBundle<B>>
        + CheckV7Effects<SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + CheckLegacyEffects<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + CheckLegacyEffects<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>,
{
    fn check_conversion_effects(&self) -> Result<(), RepresentationConversionError> {
        if self.version == TxVersion::V7 {
            self.check_v7_representability()
                .map_err(RepresentationConversionError::V7Effects)
        } else {
            self.validate_effects_version_consistency(self.version)
                .and_then(|()| self.check_legacy_bundle_effects())
                .map_err(RepresentationConversionError::LegacyEffects)
        }
    }

    /// Applies one callback to each present slot and checks effect preservation.
    ///
    /// Slot presence, headers, accounting, coinbase data, and retained entries
    /// are unchanged. Orchard and Ironwood use independent callbacks and target
    /// types. Pass `&()` when no retained effects need a supplied digest.
    ///
    /// Returns an error before V5, for unrepresentable effects, a callback
    /// failure, an unavailable effect digest, or a changed effect commitment.
    pub fn try_map_authorization_checked<C: Bundles, E>(
        self,
        provider: &impl BundleDigestProvider,
        transparent: impl FnOnce(TransparentBundle<B>) -> Result<TransparentBundle<C>, E>,
        sprout: impl FnOnce(SproutBundle<B>) -> Result<SproutBundle<C>, E>,
        sapling: impl FnOnce(SaplingBundle<B>) -> Result<SaplingBundle<C>, E>,
        orchard: impl FnOnce(OrchardBundle<B>) -> Result<OrchardBundle<C>, E>,
        ironwood: impl FnOnce(IronwoodBundle<B>) -> Result<IronwoodBundle<C>, E>,
    ) -> Result<TransactionData<C>, BundleMapError<E>>
    where
        C::Transparent: TransparentAccounting
            + CheckLegacyEffects<TransparentBundle<C>>
            + CheckV7Effects<TransparentBundle<C>>,
        C::Sprout: CheckLegacyEffects<SproutBundle<C>>,
        C::Sapling: ShieldedBalance<SaplingBundle<C>>
            + CheckLegacyEffects<SaplingBundle<C>>
            + CheckV7Effects<SaplingBundle<C>>,
        C::Orchard: ShieldedBalance<OrchardBundle<C>>
            + CheckLegacyEffects<OrchardBundle<C>>
            + CheckV7Effects<OrchardBundle<C>>,
        C::Ironwood: ShieldedBalance<IronwoodBundle<C>>
            + CheckLegacyEffects<IronwoodBundle<C>>
            + CheckV7Effects<IronwoodBundle<C>>,
        TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>
            + TransactionDigest<C, Digest = Zip244Digests<Blake2bHash>>,
    {
        if !matches!(self.version, TxVersion::V5 | TxVersion::V6 | TxVersion::V7) {
            return Err(BundleMapError::AuthorizationMappingRequiresV5(self.version));
        }
        self.check_authorization_effects()?;
        let version = self.version;
        let branch = self.consensus_branch_id;
        let before = self
            .txid_digests(provider)
            .map_err(BundleMapError::Digest)?;
        let mapped = self
            .try_map_representation::<C, _>(
                |b| b.map(transparent).transpose(),
                |b| b.map(sprout).transpose(),
                |b| b.map(sapling).transpose(),
                |b| b.map(orchard).transpose(),
                |b| b.map(ironwood).transpose(),
            )
            .map_err(BundleMapError::Mapper)?;
        mapped.check_authorization_effects()?;
        let after = mapped
            .txid_digests(provider)
            .map_err(BundleMapError::Digest)?;
        let identifier = |digests| {
            to_txid(version, branch, digests).ok_or(BundleMapError::Digest(
                V7DigestError::EffectsVersionMismatch,
            ))
        };
        if identifier(&before)? != identifier(&after)? {
            return Err(BundleMapError::EffectsChanged);
        }
        Ok(mapped)
    }

    fn check_authorization_effects<E>(&self) -> Result<(), BundleMapError<E>> {
        if self.version == TxVersion::V7 {
            self.check_v7_representability()
                .map_err(BundleMapError::V7Effects)
        } else {
            self.validate_effects_version_consistency(self.version)
                .and_then(|()| self.check_legacy_bundle_effects())
                .map_err(BundleMapError::LegacyEffects)
        }
    }
}

impl<B: Bundles> TransactionData<B> {
    /// Maps authorization typestate through independently selected slot capabilities.
    ///
    /// Adapters preserve effects, anchors, balances, slot presence, and retained
    /// entries without requiring serialization or a complete authorization state.
    /// Use [`super::parts::KeepAuthorization`] for unchanged slots and
    /// [`super::parts::NativeAuthorizationMap`] for native protocol mappers.
    pub fn map_authorization<C: Bundles, T, Sp, Sa, O, I>(
        self,
        transparent: T,
        sprout: Sp,
        sapling: Sa,
        orchard: O,
        ironwood: I,
    ) -> TransactionData<C>
    where
        B::Transparent: MapTransparentAuthorization<C::Transparent, T>,
        B::Sprout: MapSproutAuthorization<C::Sprout, Sp>,
        B::Sapling: MapSaplingAuthorization<C::Sapling, Sa>,
        B::Orchard: MapOrchardAuthorization<C::Orchard, O>,
        B::Ironwood: MapIronwoodAuthorization<C::Ironwood, I>,
    {
        let mapped = self.try_map_representation::<C, Infallible>(
            |b| Ok(b.map(|b| B::Transparent::map_authorization(b, transparent))),
            |b| Ok(b.map(|b| B::Sprout::map_authorization(b, sprout))),
            |b| Ok(b.map(|b| B::Sapling::map_authorization(b, sapling))),
            |b| Ok(b.map(|b| B::Orchard::map_authorization(b, orchard))),
            |b| Ok(b.map(|b| B::Ironwood::map_authorization(b, ironwood))),
        );
        match mapped {
            Ok(data) => data,
            Err(never) => match never {},
        }
    }
}

impl<B: ProjectEffectsBundles> TransactionData<B> {
    /// Discards authorization while preserving effects, accounting, and retained effect entries.
    ///
    /// V5 effecting anchors are retained; V6 and V7 authorizing anchors are
    /// discarded. Present slots must support the transaction format; byte
    /// effects require V7. Empty slots impose no version restriction.
    ///
    /// Returns an error for unsupported formats, inconsistent effects, or
    /// recognizable unsupported signature-hash declarations that would be erased.
    pub fn into_effects(self) -> Result<TransactionData<B::Effects>, EffectsTransactionError> {
        B::project_effects(self)
    }
}

impl<B: ProjectEffectsBundles> Transaction<B> {
    /// Projects to effects without recomputing or changing the cached identifier.
    ///
    /// Returns the errors of [`TransactionData::into_effects`].
    pub fn into_effects(self) -> Result<Transaction<B::Effects>, EffectsTransactionError> {
        Ok(Transaction {
            txid: self.txid,
            data: self.data.into_effects()?,
        })
    }
}

impl<B: Bundles> Transaction<B>
where
    B::Transparent: TransparentAccounting
        + CheckLegacyEffects<TransparentBundle<B>>
        + CheckV7Effects<TransparentBundle<B>>
        + EncodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sprout: CheckLegacyEffects<SproutBundle<B>> + EncodeSprout,
    B::Sapling: ShieldedBalance<SaplingBundle<B>>
        + CheckLegacyEffects<SaplingBundle<B>>
        + CheckV7Effects<SaplingBundle<B>>
        + EncodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>>
        + CheckLegacyEffects<OrchardBundle<B>>
        + CheckV7Effects<OrchardBundle<B>>
        + EncodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
        + CheckLegacyEffects<IronwoodBundle<B>>
        + CheckV7Effects<IronwoodBundle<B>>
        + EncodeBundle<OrchardWire, IronwoodBundle<B>>,
{
    /// Converts complete bundle representations without recomputing the cached identifier.
    ///
    /// Unsupported signing declarations use [`UnsupportedSighashInfoPolicy::Retain`].
    /// Returns the errors of [`TransactionData::try_convert_bundles`]. No previous
    /// output lookup, provider, or whole-transaction serialization is required.
    pub fn try_convert_bundles<C: Bundles>(
        self,
    ) -> Result<Transaction<C>, RepresentationConversionError>
    where
        C::Transparent: TransparentAccounting
            + CheckLegacyEffects<TransparentBundle<C>>
            + CheckV7Effects<TransparentBundle<C>>
            + DecodeBundle<TransparentWire, TransparentBundle<C>>
            + EncodeBundle<TransparentWire, TransparentBundle<C>>,
        C::Sprout: CheckLegacyEffects<SproutBundle<C>> + DecodeSprout + EncodeSprout,
        C::Sapling: ShieldedBalance<SaplingBundle<C>>
            + CheckLegacyEffects<SaplingBundle<C>>
            + CheckV7Effects<SaplingBundle<C>>
            + DecodeBundle<SaplingWire, SaplingBundle<C>>
            + EncodeBundle<SaplingWire, SaplingBundle<C>>,
        C::Orchard: ShieldedBalance<OrchardBundle<C>>
            + CheckLegacyEffects<OrchardBundle<C>>
            + CheckV7Effects<OrchardBundle<C>>
            + DecodeBundle<OrchardWire, OrchardBundle<C>>
            + EncodeBundle<OrchardWire, OrchardBundle<C>>,
        C::Ironwood: ShieldedBalance<IronwoodBundle<C>>
            + CheckLegacyEffects<IronwoodBundle<C>>
            + CheckV7Effects<IronwoodBundle<C>>
            + DecodeBundle<OrchardWire, IronwoodBundle<C>>
            + EncodeBundle<OrchardWire, IronwoodBundle<C>>,
    {
        self.try_convert_bundles_with_policy(UnsupportedSighashInfoPolicy::Retain)
    }

    /// Converts complete representations under `policy`, preserving the cached identifier.
    ///
    /// Returns the errors of [`TransactionData::try_convert_bundles_with_policy`].
    /// No previous-output lookup, provider, or transaction serialization is required.
    pub fn try_convert_bundles_with_policy<C: Bundles>(
        self,
        policy: UnsupportedSighashInfoPolicy,
    ) -> Result<Transaction<C>, RepresentationConversionError>
    where
        C::Transparent: TransparentAccounting
            + CheckLegacyEffects<TransparentBundle<C>>
            + CheckV7Effects<TransparentBundle<C>>
            + DecodeBundle<TransparentWire, TransparentBundle<C>>
            + EncodeBundle<TransparentWire, TransparentBundle<C>>,
        C::Sprout: CheckLegacyEffects<SproutBundle<C>> + DecodeSprout + EncodeSprout,
        C::Sapling: ShieldedBalance<SaplingBundle<C>>
            + CheckLegacyEffects<SaplingBundle<C>>
            + CheckV7Effects<SaplingBundle<C>>
            + DecodeBundle<SaplingWire, SaplingBundle<C>>
            + EncodeBundle<SaplingWire, SaplingBundle<C>>,
        C::Orchard: ShieldedBalance<OrchardBundle<C>>
            + CheckLegacyEffects<OrchardBundle<C>>
            + CheckV7Effects<OrchardBundle<C>>
            + DecodeBundle<OrchardWire, OrchardBundle<C>>
            + EncodeBundle<OrchardWire, OrchardBundle<C>>,
        C::Ironwood: ShieldedBalance<IronwoodBundle<C>>
            + CheckLegacyEffects<IronwoodBundle<C>>
            + CheckV7Effects<IronwoodBundle<C>>
            + DecodeBundle<OrchardWire, IronwoodBundle<C>>
            + EncodeBundle<OrchardWire, IronwoodBundle<C>>,
    {
        Ok(Transaction {
            txid: self.txid,
            data: self.data.try_convert_bundles_with_policy(policy)?,
        })
    }
}
