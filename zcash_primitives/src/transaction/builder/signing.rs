use alloc::{collections::BTreeMap, vec::Vec};

use ::transparent::{
    builder::{TransparentSigningSet, Unauthorized},
    bundle::{Authorization, Authorized, Bundle},
    sighash::{SighashType, TransparentAuthorizingContext},
};
use blake2b_simd::Hash as Blake2bHash;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Parameters},
    value::{ZatBalance, Zatoshis},
};

use crate::transaction::{
    TransactionData, TransactionDigest, TxVersion, Zip244Digests,
    coinbase::{self, Coinbase},
    parts::{
        Absent, BundleSet, CheckLegacyEffects, CheckV7Effects, IronwoodPart, OrchardPart,
        OrchardV7Rules, SaplingPart, SaplingV4SigningPart, SaplingV7Rules, ShieldedBalance,
        Transparent,
    },
    sighash::{
        PrecomputedSighashData, SighashError, SignableInput, V7ShieldedSigningPart, V7SighashData,
        V7SignatureContext,
    },
    txid::TxIdDigester,
    zip248::{BundleId, BundleType, BundleVariant, CoinbaseBundle, ValuePoolDeltas},
};

use super::{
    Error,
    common::{BuildMode, CommonBuilder},
};

type WithoutSprout<T, S, O, I> = BundleSet<Transparent<T>, Absent, S, O, I>;
type UnsignedTransaction<T, S, O, I> = TransactionData<WithoutSprout<T, S, O, I>>;
type SignedTransparent = Bundle<Authorized, Zatoshis>;

enum SigningCache<'a, B: crate::transaction::Bundles> {
    Legacy(&'a PrecomputedSighashData<B>),
    V7(&'a V7SighashData),
}

/// The optional shielded bundles for a builder's concrete set of slots.
pub(super) struct Shielded<S: SaplingPart, O: OrchardPart, I: IronwoodPart> {
    pub(super) sapling: Option<S::Bundle>,
    pub(super) orchard: Option<O::Bundle>,
    pub(super) ironwood: Option<I::Bundle>,
}

impl<S: SaplingPart, O: OrchardPart, I: IronwoodPart> Default for Shielded<S, O, I> {
    fn default() -> Self {
        Self {
            sapling: None,
            orchard: None,
            ironwood: None,
        }
    }
}

#[cfg_attr(
    not(all(feature = "circuits", any(feature = "sapling", feature = "orchard"))),
    allow(
        dead_code,
        reason = "shielded signers require their protocol and circuits"
    )
)]
pub(super) enum ShieldedSighashes {
    Legacy([u8; 32]),
    V7 {
        per_index: Vec<[u8; 32]>,
        binding: [u8; 32],
    },
}

pub(super) struct ShieldedDigests {
    #[cfg_attr(
        not(all(feature = "sapling", feature = "circuits")),
        allow(dead_code, reason = "only the Sapling signer consumes this digest")
    )]
    pub(super) sapling: Option<ShieldedSighashes>,
    #[cfg_attr(
        not(all(feature = "orchard", feature = "circuits")),
        allow(dead_code, reason = "only the Orchard signer consumes this digest")
    )]
    pub(super) orchard: Option<ShieldedSighashes>,
    #[cfg_attr(
        not(all(feature = "orchard", feature = "circuits")),
        allow(dead_code, reason = "only the Ironwood signer consumes this digest")
    )]
    pub(super) ironwood: Option<ShieldedSighashes>,
}

/// Data that is unchanged when the shielded bundles are authorized.
pub(super) struct SigningEffects {
    version: TxVersion,
    branch: BranchId,
    expiry_height: BlockHeight,
    value_pool_deltas: ValuePoolDeltas,
    coinbase: Option<CoinbaseBundle>,
    transparent: Option<SignedTransparent>,
}

impl SigningEffects {
    pub(super) fn finalize<B, FE>(
        self,
        sapling: Option<crate::transaction::SaplingBundle<B>>,
        orchard: Option<crate::transaction::OrchardBundle<B>>,
        ironwood: Option<crate::transaction::IronwoodBundle<B>>,
    ) -> Result<TransactionData<B>, Error<FE>>
    where
        B: crate::transaction::Bundles<Transparent = Transparent<Authorized>>,
    {
        TransactionData::from_parts_with_value_pool_deltas(
            self.version,
            self.branch,
            0,
            self.expiry_height,
            self.value_pool_deltas,
            self.transparent,
            None,
            sapling,
            orchard,
            ironwood,
            self.coinbase,
            Default::default(),
        )
        .map_err(Error::Parts)
    }
}

struct SigningContext<'a, P> {
    params: &'a P,
    version: TxVersion,
    branch: BranchId,
    target_height: BlockHeight,
    expiry_height: BlockHeight,
    zip233_amount: Zatoshis,
    transparent_balance: ZatBalance,
    fee: Option<Zatoshis>,
}

type SigningResult<S, O, I> = (SigningEffects, Shielded<S, O, I>, ShieldedDigests);

pub(super) fn sign<P, S, O, I, FE>(
    common: CommonBuilder<P>,
    transparent_balance: ZatBalance,
    fee: Option<Zatoshis>,
    shielded: Shielded<S, O, I>,
    transparent_signing_set: &TransparentSigningSet,
) -> Result<SigningResult<S, O, I>, Error<FE>>
where
    P: Parameters,
    S: SaplingPart
        + SaplingV4SigningPart
        + SaplingV7Rules
        + ShieldedBalance<S::Bundle>
        + CheckLegacyEffects<S::Bundle>
        + CheckV7Effects<S::Bundle>
        + V7ShieldedSigningPart<S::Bundle>,
    O: OrchardPart
        + OrchardV7Rules<O::Bundle>
        + ShieldedBalance<O::Bundle>
        + CheckLegacyEffects<O::Bundle>
        + CheckV7Effects<O::Bundle>
        + V7ShieldedSigningPart<O::Bundle>,
    I: IronwoodPart
        + OrchardV7Rules<I::Bundle>
        + ShieldedBalance<I::Bundle>
        + CheckLegacyEffects<I::Bundle>
        + CheckV7Effects<I::Bundle>
        + V7ShieldedSigningPart<I::Bundle>,
    TxIdDigester: TransactionDigest<WithoutSprout<Coinbase, S, O, I>, Digest = Zip244Digests<Blake2bHash>>
        + TransactionDigest<
            WithoutSprout<Unauthorized<Zatoshis>, S, O, I>,
            Digest = Zip244Digests<Blake2bHash>,
        >,
{
    let context = SigningContext {
        params: &common.params,
        version: common.version,
        branch: common.branch,
        target_height: common.target_height,
        expiry_height: common.expiry_height,
        zip233_amount: common.zip233_amount,
        transparent_balance,
        fee,
    };

    match common.mode {
        BuildMode::Coinbase(miner_data) => {
            let bundle = coinbase::build_transparent_bundle(
                common.transparent,
                common.target_height,
                miner_data,
            )?;
            context.prepare(Some(bundle), shielded, None, |bundle, _| {
                Ok(bundle.clone().map_authorization(Coinbase))
            })
        }
        BuildMode::Standard | BuildMode::V7Coinbase(_) => {
            let coinbase = match common.mode {
                BuildMode::V7Coinbase(config) => Some(config),
                _ => None,
            };
            context.prepare(
                common.transparent.build(),
                shielded,
                coinbase,
                |bundle, cache| {
                    bundle.clone().try_apply_signatures(
                        |input| {
                            match cache {
                                SigningCache::Legacy(cache) => {
                                    cache.signature_hash(&SignableInput::Transparent(input))
                                }
                                SigningCache::V7(cache) => {
                                    if *input.hash_type() != SighashType::ALL {
                                        return Err(Error::Sighash(
                                            SighashError::UnsupportedV7SighashType(
                                                *input.hash_type(),
                                            ),
                                        ));
                                    }
                                    let index = *input.index();
                                    if !cache.transparent_input(index).is_some_and(
                                        |(effect, coin)| {
                                            *effect.prevout() == input.prevout().into()
                                                && effect.sequence() == *input.sequence()
                                                && coin.value() == *input.value()
                                                && coin.script_pubkey() == *input.script_pubkey()
                                        },
                                    ) {
                                        return Err(Error::Sighash(
                                            SighashError::TransparentInputMismatch { index },
                                        ));
                                    }
                                    cache.signature_hash(&V7SignatureContext::Transparent { index })
                                }
                            }
                            .map(|hash| *hash.as_ref())
                            .map_err(Error::Sighash)
                        },
                        transparent_signing_set,
                    )
                },
            )
        }
    }
}

impl<P: Parameters> SigningContext<'_, P> {
    fn prepare<T, S, O, I, FE>(
        self,
        transparent: Option<Bundle<T, Zatoshis>>,
        shielded: Shielded<S, O, I>,
        coinbase: Option<super::V7CoinbaseConfig>,
        authorize_transparent: impl FnOnce(
            &Bundle<T, Zatoshis>,
            SigningCache<'_, WithoutSprout<T, S, O, I>>,
        ) -> Result<SignedTransparent, Error<FE>>,
    ) -> Result<SigningResult<S, O, I>, Error<FE>>
    where
        T: Authorization + TransparentAuthorizingContext<Zatoshis>,
        Transparent<T>: CheckLegacyEffects<Bundle<T, Zatoshis>>,
        S: SaplingPart
            + SaplingV4SigningPart
            + SaplingV7Rules
            + ShieldedBalance<S::Bundle>
            + CheckLegacyEffects<S::Bundle>
            + CheckV7Effects<S::Bundle>
            + V7ShieldedSigningPart<S::Bundle>,
        O: OrchardPart
            + OrchardV7Rules<O::Bundle>
            + ShieldedBalance<O::Bundle>
            + CheckLegacyEffects<O::Bundle>
            + CheckV7Effects<O::Bundle>
            + V7ShieldedSigningPart<O::Bundle>,
        I: IronwoodPart
            + OrchardV7Rules<I::Bundle>
            + ShieldedBalance<I::Bundle>
            + CheckLegacyEffects<I::Bundle>
            + CheckV7Effects<I::Bundle>
            + V7ShieldedSigningPart<I::Bundle>,
        TxIdDigester:
            TransactionDigest<WithoutSprout<T, S, O, I>, Digest = Zip244Digests<Blake2bHash>>,
    {
        let counts = [
            shielded.sapling.as_ref().map(|bundle| S::counts(bundle).0),
            shielded
                .orchard
                .as_ref()
                .map(|bundle| O::facts(bundle).action_count),
            shielded
                .ironwood
                .as_ref()
                .map(|bundle| I::facts(bundle).action_count),
        ];
        let is_v7 = self.version == TxVersion::V7;
        if is_v7 {
            check_v7_signature_counts(
                transparent.as_ref().map_or(0, |bundle| bundle.vin().len()),
                counts,
            )?;
        }

        let tx = self.assemble::<T, S, O, I, FE>(transparent, shielded, coinbase)?;
        if is_v7 {
            tx.check_v7_builder_rules(self.params, self.target_height)
                .map_err(Error::V7Consensus)?;
        }

        let (mut tx, transparent, digests) = if is_v7 {
            let cache = V7SighashData::from_authorizing_context(&tx, &()).map_err(Error::Digest)?;
            let digests = shielded_digests(
                SigningCache::<WithoutSprout<T, S, O, I>>::V7(&cache),
                counts,
            )?;
            let transparent = tx
                .transparent_bundle()
                .map(|bundle| authorize_transparent(bundle, SigningCache::V7(&cache)))
                .transpose()?;
            (tx, transparent, digests)
        } else {
            let cache = PrecomputedSighashData::new(tx, &()).map_err(Error::Digest)?;
            let digests = shielded_digests(SigningCache::Legacy(&cache), counts)?;
            let transparent = cache
                .tx()
                .transparent_bundle()
                .map(|bundle| authorize_transparent(bundle, SigningCache::Legacy(&cache)))
                .transpose()?;
            (cache.into_tx(), transparent, digests)
        };
        let effects = SigningEffects {
            version: self.version,
            branch: self.branch,
            expiry_height: self.expiry_height,
            value_pool_deltas: tx.value_pool_deltas().clone(),
            coinbase: tx.coinbase_bundle().cloned(),
            transparent,
        };
        Ok((
            effects,
            Shielded {
                sapling: tx.take_sapling(),
                orchard: tx.take_orchard(),
                ironwood: tx.take_ironwood(),
            },
            digests,
        ))
    }

    fn assemble<T, S, O, I, FE>(
        &self,
        transparent: Option<Bundle<T, Zatoshis>>,
        shielded: Shielded<S, O, I>,
        coinbase: Option<super::V7CoinbaseConfig>,
    ) -> Result<UnsignedTransaction<T, S, O, I>, Error<FE>>
    where
        T: Authorization + TransparentAuthorizingContext<Zatoshis>,
        S: SaplingPart + ShieldedBalance<S::Bundle>,
        O: OrchardPart + ShieldedBalance<O::Bundle>,
        I: IronwoodPart + ShieldedBalance<I::Bundle>,
    {
        let Shielded {
            sapling,
            orchard,
            ironwood,
        } = shielded;
        match (self.version, coinbase) {
            (TxVersion::V7, None) => {
                let prevouts: BTreeMap<_, _> = transparent
                    .iter()
                    .flat_map(|bundle| {
                        let auth = bundle.authorization();
                        auth.spent_outputs()
                            .map(|(outpoint, coin)| (outpoint.clone(), coin.value()))
                            .chain(
                                auth.spent_pq_outputs()
                                    .map(|(outpoint, coin)| (outpoint.clone(), coin.value())),
                            )
                    })
                    .collect();
                TransactionData::from_parts_v7(
                    self.branch,
                    0,
                    self.expiry_height,
                    self.transparent_balance,
                    |outpoint| prevouts.get(outpoint).copied(),
                    self.zip233_amount,
                    self.fee.expect("a non-coinbase build has a fee"),
                    transparent,
                    sapling,
                    orchard,
                    ironwood,
                )
                .map_err(Error::Accounting)
            }
            (TxVersion::V7, Some(coinbase)) => {
                let entries = [
                    Some((BundleType::TRANSPARENT, self.transparent_balance)),
                    sapling
                        .as_ref()
                        .map(|b| (BundleType::SAPLING, S::value_balance(b))),
                    orchard
                        .as_ref()
                        .map(|b| (BundleType::ORCHARD, O::value_balance(b))),
                    ironwood
                        .as_ref()
                        .map(|b| (BundleType::IRONWOOD, I::value_balance(b))),
                    Some((
                        BundleType::COINBASE,
                        coinbase.bundle.value_pool_delta(coinbase.transaction_fees),
                    )),
                    Some((BundleType::FEE, coinbase.transaction_fees.into())),
                    Some((BundleType::ZIP233_NSM, -self.zip233_amount)),
                ];
                let deltas = ValuePoolDeltas::from_entries(
                    entries
                        .into_iter()
                        .flatten()
                        .map(|(ty, value)| (BundleId::new(ty, BundleVariant::DEFAULT), value)),
                )
                .expect("the configured value pool types are distinct");
                TransactionData::from_parts_with_value_pool_deltas(
                    self.version,
                    self.branch,
                    0,
                    self.expiry_height,
                    deltas,
                    transparent,
                    None,
                    sapling,
                    orchard,
                    ironwood,
                    Some(coinbase.bundle),
                    Default::default(),
                )
                .map_err(Error::Parts)
            }
            (TxVersion::V6, None) => Ok(TransactionData::from_parts_v6(
                self.branch,
                0,
                self.expiry_height,
                transparent,
                sapling,
                orchard,
                ironwood,
            )),
            (_, None) if ironwood.is_some() => {
                Err(Error::TargetIncompatible(self.branch, self.version, None))
            }
            (_, None) => TransactionData::from_parts(
                self.version,
                self.branch,
                0,
                self.expiry_height,
                transparent,
                None,
                sapling,
                orchard,
            )
            .map_err(Error::Accounting),
            (_, Some(_)) => unreachable!("a V7 coinbase configuration selects V7"),
        }
    }
}

// V7 encodes zero-based signature indices as two-byte unsigned integers.
pub(super) const MAX_V7_SIGNATURE_COUNT: usize = u16::MAX as usize + 1;

fn check_v7_signature_counts<FE>(
    transparent_count: usize,
    [sapling_count, orchard_count, ironwood_count]: [Option<usize>; 3],
) -> Result<(), Error<FE>> {
    for (bundle_type, count) in [
        (BundleType::TRANSPARENT, Some(transparent_count)),
        (BundleType::SAPLING, sapling_count),
        (BundleType::ORCHARD, orchard_count),
        (BundleType::IRONWOOD, ironwood_count),
    ] {
        if let Some(count) = count.filter(|&c| c > MAX_V7_SIGNATURE_COUNT) {
            return Err(Error::TooManySignatureIndices { bundle_type, count });
        }
    }
    Ok(())
}

fn shielded_digests<B: crate::transaction::Bundles, FE>(
    data: SigningCache<'_, B>,
    [sapling, orchard, ironwood]: [Option<usize>; 3],
) -> Result<ShieldedDigests, Error<FE>> {
    let (sapling, orchard, ironwood) = if let SigningCache::V7(data) = data {
        let one_bundle = |count: Option<usize>,
                          index_context: fn(usize) -> V7SignatureContext,
                          binding_context: V7SignatureContext| {
            count
                .map(|count| {
                    let per_index = (0..count)
                        .map(|index| {
                            data.signature_hash(&index_context(index))
                                .map(|hash| *hash.as_ref())
                        })
                        .collect::<Result<_, _>>()?;
                    let binding = *data.signature_hash(&binding_context)?.as_ref();
                    Ok(ShieldedSighashes::V7 { per_index, binding })
                })
                .transpose()
                .map_err(Error::Sighash)
        };
        (
            one_bundle(
                sapling,
                |index| V7SignatureContext::SaplingSpend { index },
                V7SignatureContext::SaplingBinding,
            )?,
            one_bundle(
                orchard,
                |index| V7SignatureContext::OrchardAction { index },
                V7SignatureContext::OrchardBinding,
            )?,
            one_bundle(
                ironwood,
                |index| V7SignatureContext::IronwoodAction { index },
                V7SignatureContext::IronwoodBinding,
            )?,
        )
    } else if let SigningCache::Legacy(data) = data
        && (sapling.is_some() || orchard.is_some() || ironwood.is_some())
    {
        let hash = *data
            .signature_hash(&SignableInput::Shielded)
            .map_err(Error::Sighash)?
            .as_ref();
        (
            sapling.map(|_| ShieldedSighashes::Legacy(hash)),
            orchard.map(|_| ShieldedSighashes::Legacy(hash)),
            ironwood.map(|_| ShieldedSighashes::Legacy(hash)),
        )
    } else {
        (None, None, None)
    };
    Ok(ShieldedDigests {
        sapling,
        orchard,
        ironwood,
    })
}
