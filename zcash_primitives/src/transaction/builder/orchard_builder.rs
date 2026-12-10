use orchard::{
    Address, Anchor, Note, NoteVersion, ValuePool,
    builder::{Builder, BundleMetadata, BundleType},
    bundle::{BundleVersion, Flags},
    keys::{FullViewingKey, OutgoingViewingKey},
    tree::MerklePath,
    value::NoteValue,
};
use rand_core::{CryptoRng, Rng};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Parameters},
    memo::MemoBytes,
    value::{BalanceError, ZatBalance, Zatoshis},
};
use zcash_script::opcode::PushValue;

use crate::transaction::{TxVersion, components::orchard::bundle_version_for_branch};

use super::{
    BuildKind, BundlePadding, Error, FeeError, FeeRule, ShieldedFeeCounts, ShieldedPoolsInUse,
    TransparentPcztParts, V7CoinbaseConfig, build_orchard_pczt,
    common::{BuildMode, CommonBuilder},
    orchard_action_count,
};

#[cfg(feature = "circuits")]
use {
    super::signing::{Shielded, ShieldedSighashes, sign},
    crate::transaction::parts::{Absent, BundleSet, Ironwood, Orchard, Transparent},
    ::transparent::builder::TransparentSigningSet,
    orchard::{
        builder::{InProgress, Unauthorized, Unproven},
        bundle::Authorized,
        circuit::ProvingKey,
        keys::SpendAuthorizingKey,
    },
};

/// Configuration for building a transaction with transparent, Orchard, and Ironwood bundles.
#[derive(Clone)]
pub struct OrchardBuildConfig {
    mode: BuildMode,
    pools: OrchardPoolsConfig,
}

#[derive(Clone)]
pub(super) struct OrchardPoolsConfig {
    pub(super) orchard_anchor: Option<Anchor>,
    pub(super) ironwood_anchor: Option<Anchor>,
    pub(super) orchard_padding: BundlePadding,
    pub(super) ironwood_padding: BundlePadding,
}

impl OrchardBuildConfig {
    /// Configures an ordinary transaction. A pool is enabled only if its anchor
    /// is supplied and the branch supports it.
    pub fn standard(
        orchard_anchor: Option<Anchor>,
        ironwood_anchor: Option<Anchor>,
        orchard_padding: BundlePadding,
        ironwood_padding: BundlePadding,
    ) -> Self {
        Self {
            mode: BuildMode::Standard,
            pools: OrchardPoolsConfig {
                orchard_anchor,
                ironwood_anchor,
                orchard_padding,
                ironwood_padding,
            },
        }
    }

    /// Configures a pre-V7 coinbase with the reward pool selected by the branch.
    pub fn coinbase(miner_data: Option<PushValue>) -> Self {
        Self::coinbase_with_mode(BuildMode::Coinbase(miner_data))
    }

    /// Configures a V7 coinbase. The configured reward can fund Ironwood or
    /// transparent outputs.
    pub fn v7_coinbase(config: V7CoinbaseConfig) -> Self {
        Self::coinbase_with_mode(BuildMode::V7Coinbase(config))
    }

    fn coinbase_with_mode(mode: BuildMode) -> Self {
        Self {
            mode,
            pools: OrchardPoolsConfig {
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        }
    }
}

pub(super) struct OrchardState {
    pub(super) orchard: Option<Builder>,
    pub(super) orchard_version: Option<BundleVersion>,
    pub(super) ironwood: Option<Builder>,
}

impl OrchardState {
    pub(super) fn new(
        branch: BranchId,
        version: TxVersion,
        kind: BuildKind,
        config: OrchardPoolsConfig,
    ) -> Self {
        let orchard_version = bundle_version_for_branch(branch, ValuePool::Orchard);
        let orchard = orchard_version.and_then(|bundle_version| match kind {
            BuildKind::Standard => config
                .orchard_anchor
                .map(|anchor| Self::transactional(config.orchard_padding, anchor, bundle_version)),
            BuildKind::LegacyCoinbase if bundle_version != BundleVersion::orchard_v3() => {
                Some(Self::coinbase(bundle_version))
            }
            BuildKind::LegacyCoinbase | BuildKind::V7Coinbase => None,
        });
        let ironwood = version
            .has_ironwood()
            .then(|| {
                let bundle_version = BundleVersion::ironwood_v3();
                match kind {
                    BuildKind::Standard => config.ironwood_anchor.map(|anchor| {
                        Self::transactional(config.ironwood_padding, anchor, bundle_version)
                    }),
                    BuildKind::LegacyCoinbase | BuildKind::V7Coinbase => {
                        Some(Self::coinbase(bundle_version))
                    }
                }
            })
            .flatten();

        Self {
            orchard_version: orchard.as_ref().and(orchard_version),
            orchard,
            ironwood,
        }
    }

    fn transactional(
        padding: BundlePadding,
        anchor: Anchor,
        bundle_version: BundleVersion,
    ) -> Builder {
        Builder::new(
            padding.bundle_type(),
            bundle_version,
            bundle_version.default_flags(),
            anchor,
        )
        .expect("a transactional bundle type with default flags is always representable")
    }

    fn coinbase(bundle_version: BundleVersion) -> Builder {
        Builder::new(
            BundleType::Coinbase,
            bundle_version,
            Flags::SPENDS_DISABLED,
            Anchor::empty_tree(),
        )
        .expect("spends-disabled flags are valid for a coinbase bundle")
    }

    pub(super) fn in_use(&self, kind: BuildKind) -> ShieldedPoolsInUse {
        // An invalid action count is not an empty bundle. Version checks still
        // consider that pool in use, and fee calculation reports the shape error.
        ShieldedPoolsInUse {
            orchard: self.orchard_actions(kind) != Ok(0),
            ironwood: self.ironwood_actions(kind) != Ok(0),
            ..ShieldedPoolsInUse::default()
        }
    }

    pub(super) fn balances(&self) -> Result<(ZatBalance, ZatBalance), BalanceError> {
        fn balance(builder: Option<&Builder>) -> Result<ZatBalance, BalanceError> {
            builder.map_or(Ok(ZatBalance::zero()), |builder| {
                builder.value_balance().map_err(|_| BalanceError::Overflow)
            })
        }
        Ok((
            balance(self.orchard.as_ref())?,
            balance(self.ironwood.as_ref())?,
        ))
    }

    pub(super) fn fee_counts<FE>(
        &self,
        kind: BuildKind,
        counts: &mut ShieldedFeeCounts,
    ) -> Result<(), FeeError<FE>> {
        counts.ironwood_actions = self.ironwood_actions(kind).map_err(FeeError::Bundle)?;
        counts.orchard_actions = self.orchard_actions(kind).map_err(FeeError::Bundle)?;
        Ok(())
    }

    fn ironwood_actions(&self, kind: BuildKind) -> Result<usize, &'static str> {
        self.ironwood.as_ref().map_or(Ok(0), |builder| {
            orchard_action_count(builder, kind.is_coinbase(), BundleVersion::ironwood_v3())
        })
    }

    fn orchard_actions(&self, kind: BuildKind) -> Result<usize, &'static str> {
        self.orchard
            .as_ref()
            .zip(self.orchard_version)
            .map_or(Ok(0), |(builder, version)| {
                orchard_action_count(builder, kind.is_coinbase(), version)
            })
    }

    pub(super) fn add_orchard_spend<FE>(
        &mut self,
        fvk: FullViewingKey,
        note: Note,
        merkle_path: MerklePath,
    ) -> Result<(), Error<FE>> {
        self.orchard
            .as_mut()
            .ok_or(Error::OrchardBuilderNotAvailable)?
            .add_spend(fvk, note, merkle_path)
            .map_err(Error::OrchardSpend)
    }

    pub(super) fn add_orchard_output<FE>(
        &mut self,
        ovk: Option<OutgoingViewingKey>,
        recipient: Address,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.orchard
            .as_mut()
            .ok_or(Error::OrchardBuilderNotAvailable)?
            .add_output(
                ovk,
                recipient,
                NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::OrchardRecipient)
    }

    pub(super) fn add_orchard_change_output<FE>(
        &mut self,
        fvk: FullViewingKey,
        ovk: Option<OutgoingViewingKey>,
        recipient: Address,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.orchard
            .as_mut()
            .ok_or(Error::OrchardBuilderNotAvailable)?
            .add_change_output(
                fvk,
                ovk,
                recipient,
                NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::OrchardRecipient)
    }

    pub(super) fn add_ironwood_spend<FE>(
        &mut self,
        fvk: FullViewingKey,
        note: Note,
        merkle_path: MerklePath,
    ) -> Result<(), Error<FE>> {
        let builder = self
            .ironwood
            .as_mut()
            .ok_or(Error::IronwoodBuilderNotAvailable)?;
        if note.version() != NoteVersion::V3 {
            return Err(Error::IronwoodSpendUnsupportedNoteVersion(note.version()));
        }
        builder
            .add_spend(fvk, note, merkle_path)
            .map_err(Error::IronwoodSpend)
    }

    pub(super) fn add_ironwood_output<FE>(
        &mut self,
        ovk: Option<OutgoingViewingKey>,
        recipient: Address,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.ironwood
            .as_mut()
            .ok_or(Error::IronwoodBuilderNotAvailable)?
            .add_output(
                ovk,
                recipient,
                NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::IronwoodRecipient)
    }

    pub(super) fn build_for_pczt<P: Parameters, R: Rng + CryptoRng, FE>(
        self,
        common: CommonBuilder<P>,
        rng: &mut R,
    ) -> Result<OrchardPcztResult<P>, Error<FE>> {
        let mut counts = ShieldedFeeCounts::default();
        self.fee_counts(common.mode.kind(), &mut counts)?;
        let (orchard, orchard_meta) = build_orchard_pczt(
            self.orchard.filter(|_| counts.orchard_actions > 0),
            rng,
            Error::OrchardBuild,
        )?;
        let (ironwood, ironwood_meta) = build_orchard_pczt(
            self.ironwood.filter(|_| counts.ironwood_actions > 0),
            rng,
            Error::IronwoodBuild,
        )?;
        Ok(OrchardPcztResult::new(
            common.into_pczt(),
            orchard,
            ironwood,
            orchard_meta,
            ironwood_meta,
        ))
    }
}

#[cfg(feature = "circuits")]
type OrchardParts<T, O> = BundleSet<Transparent<T>, Absent, Absent, Orchard<O>, Ironwood<O>>;

pub use crate::transaction::OrchardTransaction;

/// The transaction and Orchard-family metadata from a successful build.
#[derive(Debug)]
pub struct OrchardBuildResult {
    transaction: OrchardTransaction,
    orchard_meta: BundleMetadata,
    ironwood_meta: BundleMetadata,
}

impl OrchardBuildResult {
    /// The completed transaction.
    pub fn transaction(&self) -> &OrchardTransaction {
        &self.transaction
    }

    /// Consumes the result and returns its completed transaction.
    pub fn into_transaction(self) -> OrchardTransaction {
        self.transaction
    }

    /// The randomized positions of spends and outputs in the Orchard bundle.
    pub fn orchard_meta(&self) -> &BundleMetadata {
        &self.orchard_meta
    }

    /// The randomized positions of spends and outputs in the Ironwood bundle.
    pub fn ironwood_meta(&self) -> &BundleMetadata {
        &self.ironwood_meta
    }
}

/// The parts and Orchard-family metadata from a proof-free PCZT build.
#[derive(Debug)]
pub struct OrchardPcztResult<P: Parameters> {
    pub(super) transparent: TransparentPcztParts<P>,
    pub(super) orchard: Option<orchard::pczt::Bundle>,
    pub(super) ironwood: Option<orchard::pczt::Bundle>,
    pub(super) orchard_meta: BundleMetadata,
    pub(super) ironwood_meta: BundleMetadata,
}

impl<P: Parameters> OrchardPcztResult<P> {
    pub(super) fn new(
        transparent: TransparentPcztParts<P>,
        orchard: Option<orchard::pczt::Bundle>,
        ironwood: Option<orchard::pczt::Bundle>,
        orchard_meta: BundleMetadata,
        ironwood_meta: BundleMetadata,
    ) -> Self {
        Self {
            transparent,
            orchard,
            ironwood,
            orchard_meta,
            ironwood_meta,
        }
    }

    /// The transaction header and transparent PCZT bundle.
    pub fn transparent_parts(&self) -> &TransparentPcztParts<P> {
        &self.transparent
    }

    /// The Orchard PCZT bundle, if present.
    pub fn orchard(&self) -> Option<&orchard::pczt::Bundle> {
        self.orchard.as_ref()
    }

    /// The Ironwood PCZT bundle, if present.
    pub fn ironwood(&self) -> Option<&orchard::pczt::Bundle> {
        self.ironwood.as_ref()
    }

    /// The randomized positions of spends and outputs in the Orchard bundle.
    pub fn orchard_meta(&self) -> &BundleMetadata {
        &self.orchard_meta
    }

    /// The randomized positions of spends and outputs in the Ironwood bundle.
    pub fn ironwood_meta(&self) -> &BundleMetadata {
        &self.ironwood_meta
    }

    /// Consumes the result and returns its header, bundles, and metadata.
    #[allow(clippy::type_complexity)]
    pub fn into_parts(
        self,
    ) -> (
        TransparentPcztParts<P>,
        Option<orchard::pczt::Bundle>,
        Option<orchard::pczt::Bundle>,
        BundleMetadata,
        BundleMetadata,
    ) {
        (
            self.transparent,
            self.orchard,
            self.ironwood,
            self.orchard_meta,
            self.ironwood_meta,
        )
    }
}

macro_rules! impl_orchard_builder_methods {
    () => {
        /// Adds an Orchard spend. Returns an error if the note or path is incompatible
        /// with this bundle, including if the path does not match the configured anchor.
        pub fn add_orchard_spend<FE>(
            &mut self,
            fvk: ::orchard::keys::FullViewingKey,
            note: ::orchard::Note,
            merkle_path: ::orchard::tree::MerklePath,
        ) -> Result<(), crate::transaction::builder::Error<FE>> {
            self.orchard.add_orchard_spend(fvk, note, merkle_path)
        }

        /// Adds an Orchard output. Returns any error from the Orchard bundle builder.
        pub fn add_orchard_output<FE>(
            &mut self,
            ovk: Option<::orchard::keys::OutgoingViewingKey>,
            recipient: ::orchard::Address,
            value: zcash_protocol::value::Zatoshis,
            memo: zcash_protocol::memo::MemoBytes,
        ) -> Result<(), crate::transaction::builder::Error<FE>> {
            self.orchard.add_orchard_output(ovk, recipient, value, memo)
        }

        /// Adds an Orchard change output controlled by `fvk`.
        ///
        /// Returns any error from the Orchard bundle builder.
        pub fn add_orchard_change_output<FE>(
            &mut self,
            fvk: ::orchard::keys::FullViewingKey,
            ovk: Option<::orchard::keys::OutgoingViewingKey>,
            recipient: ::orchard::Address,
            value: zcash_protocol::value::Zatoshis,
            memo: zcash_protocol::memo::MemoBytes,
        ) -> Result<(), crate::transaction::builder::Error<FE>> {
            self.orchard
                .add_orchard_change_output(fvk, ovk, recipient, value, memo)
        }

        /// Adds a spend of an Ironwood V3 note.
        ///
        /// Returns an error if the bundle is unavailable, the note version is
        /// unsupported, or the Merkle path does not match the configured anchor.
        pub fn add_ironwood_spend<FE>(
            &mut self,
            fvk: ::orchard::keys::FullViewingKey,
            note: ::orchard::Note,
            merkle_path: ::orchard::tree::MerklePath,
        ) -> Result<(), crate::transaction::builder::Error<FE>> {
            self.orchard.add_ironwood_spend(fvk, note, merkle_path)
        }

        /// Adds an Ironwood V3 output. Returns any error from the Ironwood bundle builder.
        pub fn add_ironwood_output<FE>(
            &mut self,
            ovk: Option<::orchard::keys::OutgoingViewingKey>,
            recipient: ::orchard::Address,
            value: zcash_protocol::value::Zatoshis,
            memo: zcash_protocol::memo::MemoBytes,
        ) -> Result<(), crate::transaction::builder::Error<FE>> {
            self.orchard
                .add_ironwood_output(ovk, recipient, value, memo)
        }
    };
}

/// Builds a transaction with transparent, Orchard, and Ironwood slots.
pub struct OrchardBuilder<P> {
    common: CommonBuilder<P>,
    orchard: OrchardState,
}

impl<P: Parameters> OrchardBuilder<P> {
    /// Creates a builder for the consensus branch active at `target_height`.
    ///
    /// Ordinary transactions use the suggested version and the branch's default
    /// expiry delta. Coinbase transactions expire at `target_height`; a legacy
    /// coinbase uses V6 if the branch suggests V7.
    pub fn new(params: P, target_height: BlockHeight, config: OrchardBuildConfig) -> Self {
        let common = CommonBuilder::new(params, target_height, config.mode);
        let orchard = OrchardState::new(
            common.branch,
            common.version,
            common.mode.kind(),
            config.pools,
        );
        Self { common, orchard }
    }

    impl_common_builder_methods!();

    fn shielded_pools_in_use(&self) -> ShieldedPoolsInUse {
        self.orchard.in_use(self.common.mode.kind())
    }

    impl_orchard_builder_methods!();

    /// Calculates the fee including padded Orchard and Ironwood actions.
    ///
    /// Returns an error if a bundle shape is invalid or `fee_rule` cannot calculate a fee.
    pub fn get_fee<FR: FeeRule>(&self, fee_rule: &FR) -> Result<Zatoshis, FeeError<FR::Error>> {
        let mut counts = ShieldedFeeCounts::default();
        self.orchard
            .fee_counts(self.common.mode.kind(), &mut counts)?;
        self.common.get_fee(counts, fee_rule)
    }

    /// Builds PCZT parts and metadata without constructing proofs or signatures.
    ///
    /// Returns an error for a coinbase, unsupported ZIP 233 amount, incompatible
    /// version or expiry, unsatisfied fee or balance, or an invalid shielded bundle.
    pub fn build_for_pczt<R: Rng + CryptoRng, FR: FeeRule>(
        self,
        mut rng: R,
        fee_rule: &FR,
    ) -> Result<OrchardPcztResult<P>, Error<FR::Error>> {
        self.common.check_pczt(self.shielded_pools_in_use())?;
        let fee = self.get_fee(fee_rule).map_err(Error::Fee)?;
        let (orchard, ironwood) = self.orchard.balances()?;
        self.common
            .check_amounts([ZatBalance::zero(), orchard, ironwood], Some(fee))?;
        self.orchard.build_for_pczt(self.common, &mut rng)
    }
}

#[cfg(feature = "circuits")]
pub(super) type Unauthed = InProgress<Unproven, Unauthorized>;

#[cfg(feature = "circuits")]
type UnauthedBundle = orchard::Bundle<Unauthed, ZatBalance>;

#[cfg(feature = "circuits")]
pub(super) struct OrchardBundles {
    pub(super) orchard: Option<UnauthedBundle>,
    pub(super) ironwood: Option<UnauthedBundle>,
    pub(super) orchard_meta: BundleMetadata,
    pub(super) ironwood_meta: BundleMetadata,
}

#[cfg(feature = "circuits")]
impl OrchardState {
    pub(super) fn build<R: Rng + CryptoRng, FE>(
        self,
        kind: BuildKind,
        rng: &mut R,
    ) -> Result<OrchardBundles, Error<FE>> {
        let mut counts = ShieldedFeeCounts::default();
        self.fee_counts(kind, &mut counts)?;
        let mut build = |builder: Option<Builder>| {
            builder
                .and_then(|builder| builder.build(&mut *rng).transpose())
                .transpose()
                .map(|result| {
                    result.map_or_else(
                        || (None, BundleMetadata::empty()),
                        |(bundle, meta)| (Some(bundle), meta),
                    )
                })
        };
        let (orchard, orchard_meta) = build(self.orchard.filter(|_| counts.orchard_actions > 0))
            .map_err(Error::OrchardBuild)?;
        let (ironwood, ironwood_meta) =
            build(self.ironwood.filter(|_| counts.ironwood_actions > 0))
                .map_err(Error::IronwoodBuild)?;
        Ok(OrchardBundles {
            orchard,
            ironwood,
            orchard_meta,
            ironwood_meta,
        })
    }
}

#[cfg(feature = "circuits")]
pub(super) type AuthorizedBundle = orchard::Bundle<Authorized, ZatBalance>;

#[cfg(feature = "circuits")]
pub(super) fn prove_and_authorize<R: Rng + CryptoRng, FE>(
    branch: BranchId,
    orchard: Option<UnauthedBundle>,
    ironwood: Option<UnauthedBundle>,
    orchard_digests: Option<ShieldedSighashes>,
    ironwood_digests: Option<ShieldedSighashes>,
    keys: &[SpendAuthorizingKey],
    rng: &mut R,
) -> Result<(Option<AuthorizedBundle>, Option<AuthorizedBundle>), Error<FE>> {
    if orchard.is_none() && ironwood.is_none() {
        return Ok((None, None));
    }

    let circuit_version = bundle_version_for_branch(branch, ValuePool::Orchard)
        .expect("an Orchard-family bundle implies an NU5+ branch")
        .circuit_version();
    // Orchard and Ironwood use the same post-NU6.3 circuit.
    #[cfg(feature = "std")]
    let key = super::cached_orchard_proving_key(circuit_version);
    #[cfg(not(feature = "std"))]
    let key = &ProvingKey::build(circuit_version);

    let mut prove_and_authorize =
        |bundle: Option<UnauthedBundle>, digests: Option<ShieldedSighashes>, key: &ProvingKey| {
            bundle
                .map(|bundle| {
                    let bundle = bundle.create_proof(key, &mut *rng)?;
                    match digests.expect("digests exist for present bundles") {
                        ShieldedSighashes::Legacy(digest) => {
                            bundle.apply_signatures(&mut *rng, digest, keys)
                        }
                        ShieldedSighashes::V7 { per_index, binding } => bundle
                            .apply_signatures_with_sighashes(&mut *rng, &per_index, binding, keys),
                    }
                })
                .transpose()
        };
    let orchard =
        prove_and_authorize(orchard, orchard_digests, key).map_err(Error::OrchardBuild)?;
    let ironwood =
        prove_and_authorize(ironwood, ironwood_digests, key).map_err(Error::IronwoodBuild)?;
    Ok((orchard, ironwood))
}

#[cfg(feature = "circuits")]
impl<P: Parameters> OrchardBuilder<P> {
    /// Builds and signs a transaction with its Orchard-family proofs.
    ///
    /// Returns an error if the version, expiry height, fees, or balances are
    /// invalid, or if construction, proving, signing, or serialization fails.
    pub fn build<R: Rng + CryptoRng, FR: FeeRule>(
        self,
        transparent_signing_set: &TransparentSigningSet,
        keys: &[SpendAuthorizingKey],
        mut rng: R,
        fee_rule: &FR,
    ) -> Result<OrchardBuildResult, Error<FR::Error>> {
        let fee = (!self.common.mode.is_coinbase())
            .then(|| self.get_fee(fee_rule).map_err(Error::Fee))
            .transpose()?;
        self.common
            .check_version(self.common.version, self.shielded_pools_in_use())?;
        self.common.check_expiry_height()?;
        let (orchard, ironwood) = self.orchard.balances()?;
        let balance = self
            .common
            .check_amounts([ZatBalance::zero(), orchard, ironwood], fee)?;
        let keys = if self.common.mode.is_coinbase() {
            &[]
        } else {
            keys
        };
        let branch = self.common.branch;
        let OrchardBundles {
            orchard,
            ironwood,
            orchard_meta,
            ironwood_meta,
        } = self.orchard.build(self.common.mode.kind(), &mut rng)?;
        let shielded = Shielded::<Absent, Orchard<Unauthed>, Ironwood<Unauthed>> {
            sapling: None,
            orchard,
            ironwood,
        };
        let (effects, shielded, digests) =
            sign(self.common, balance, fee, shielded, transparent_signing_set)?;
        let (orchard, ironwood) = prove_and_authorize(
            branch,
            shielded.orchard,
            shielded.ironwood,
            digests.orchard,
            digests.ironwood,
            keys,
            &mut rng,
        )?;
        let transaction = effects
            .finalize::<OrchardParts<::transparent::bundle::Authorized, Authorized>, _>(
                None, orchard, ironwood,
            )?
            .freeze()
            .map_err(Error::Transaction)?;
        Ok(OrchardBuildResult {
            transaction,
            orchard_meta,
            ironwood_meta,
        })
    }
}
