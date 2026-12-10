use rand_core::{CryptoRng, Rng};
use sapling::{
    Anchor, MerklePath, Note, PaymentAddress,
    builder::{Builder, BundleType, OutputInfo, SaplingMetadata, SpendInfo},
    keys::{FullViewingKey, OutgoingViewingKey},
    value::NoteValue,
};
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    memo::MemoBytes,
    value::{ZatBalance, Zatoshis},
};
use zcash_script::opcode::PushValue;

use crate::transaction::components::sapling::zip212_enforcement;

use super::{
    BuildKind, Error, FeeError, FeeRule, ShieldedFeeCounts, ShieldedPoolsInUse,
    TransparentPcztParts, V7CoinbaseConfig,
    common::{BuildMode, CommonBuilder},
};

#[cfg(feature = "std")]
use {super::Progress, std::sync::mpsc::Sender};

#[cfg(feature = "circuits")]
use {
    super::signing::{Shielded, ShieldedSighashes, sign},
    crate::transaction::parts::{Absent, BundleSet, Sapling, Transparent},
    ::transparent::builder::TransparentSigningSet,
    sapling::{
        builder::{InProgress, Proven, ProverProgress, Unsigned},
        bundle::Authorized,
        prover::{OutputProver, SpendProver},
        zip32::ExtendedSpendingKey,
    },
};

/// Configuration for building a transaction with transparent and Sapling bundles.
#[derive(Clone)]
pub struct SaplingBuildConfig {
    mode: BuildMode,
    anchor: Option<Anchor>,
}

impl SaplingBuildConfig {
    /// Configures an ordinary transaction with the given Sapling anchor.
    pub fn standard(anchor: Anchor) -> Self {
        Self {
            mode: BuildMode::Standard,
            anchor: Some(anchor),
        }
    }

    /// Configures a pre-V7 coinbase. Sapling outputs are available only before NU8.
    pub fn coinbase(miner_data: Option<PushValue>) -> Self {
        Self {
            mode: BuildMode::Coinbase(miner_data),
            anchor: None,
        }
    }

    /// Configures a V7 coinbase, which cannot contain Sapling outputs.
    pub fn v7_coinbase(config: V7CoinbaseConfig) -> Self {
        Self {
            mode: BuildMode::V7Coinbase(config),
            anchor: None,
        }
    }
}

pub(super) fn bundle_config(
    params: &impl Parameters,
    height: BlockHeight,
    kind: BuildKind,
    anchor: Option<Anchor>,
) -> Option<(BundleType, Anchor)> {
    match kind {
        BuildKind::V7Coinbase => None,
        BuildKind::LegacyCoinbase
            if params.is_nu_active(zcash_protocol::consensus::NetworkUpgrade::Nu8, height) =>
        {
            None
        }
        BuildKind::LegacyCoinbase => Some((BundleType::Coinbase, Anchor::empty_tree())),
        BuildKind::Standard => anchor.map(|anchor| (BundleType::DEFAULT, anchor)),
    }
}

pub(super) struct SaplingState {
    pub(super) builder: Option<Builder>,
    bundle_type: Option<BundleType>,
}

impl SaplingState {
    pub(super) fn new(
        params: &impl Parameters,
        height: BlockHeight,
        kind: BuildKind,
        anchor: Option<Anchor>,
    ) -> Self {
        let config = bundle_config(params, height, kind, anchor);
        Self {
            builder: config.map(|(bundle_type, anchor)| {
                Builder::new(zip212_enforcement(params, height), bundle_type, anchor)
            }),
            bundle_type: config.map(|(bundle_type, _)| bundle_type),
        }
    }

    pub(super) fn inputs(&self) -> &[SpendInfo] {
        self.builder.as_ref().map_or(&[], Builder::inputs)
    }

    pub(super) fn outputs(&self) -> &[OutputInfo] {
        self.builder.as_ref().map_or(&[], Builder::outputs)
    }

    pub(super) fn in_use(&self) -> bool {
        !self.inputs().is_empty() || !self.outputs().is_empty()
    }

    pub(super) fn balance(&self) -> ZatBalance {
        self.builder
            .as_ref()
            .map_or_else(ZatBalance::zero, Builder::value_balance)
    }

    pub(super) fn fee_counts<FE>(
        &self,
        counts: &mut ShieldedFeeCounts,
    ) -> Result<(), FeeError<FE>> {
        counts.sapling_spends = self.inputs().len();
        counts.sapling_outputs = self
            .bundle_type
            .map_or(Ok(0), |bundle_type| {
                bundle_type.num_outputs(counts.sapling_spends, self.outputs().len())
            })
            .map_err(FeeError::Bundle)?;
        Ok(())
    }

    pub(super) fn add_spend<FE>(
        &mut self,
        fvk: FullViewingKey,
        note: Note,
        merkle_path: MerklePath,
    ) -> Result<(), Error<FE>> {
        self.builder
            .as_mut()
            .ok_or(Error::SaplingBuilderNotAvailable)?
            .add_spend(fvk, note, merkle_path)
            .map_err(Error::SaplingBuild)
    }

    pub(super) fn add_output<FE>(
        &mut self,
        ovk: Option<OutgoingViewingKey>,
        recipient: PaymentAddress,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.builder
            .as_mut()
            .ok_or(Error::SaplingBuilderNotAvailable)?
            .add_output(
                ovk,
                recipient,
                NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::SaplingBuild)
    }

    pub(super) fn build_for_pczt<R: Rng + CryptoRng, FE>(
        self,
        rng: &mut R,
    ) -> Result<(Option<sapling::pczt::Bundle>, SaplingMetadata), Error<FE>> {
        self.builder
            .map(|builder| builder.build_for_pczt(rng).map_err(Error::SaplingBuild))
            .transpose()
            .map(|result| {
                result.map_or_else(
                    || (None, SaplingMetadata::empty()),
                    |(bundle, meta)| (Some(bundle), meta),
                )
            })
    }
}

#[cfg(feature = "circuits")]
type SaplingParts<T, S> = BundleSet<Transparent<T>, Absent, Sapling<S>, Absent, Absent>;

pub use crate::transaction::SaplingTransaction;

/// The transaction and Sapling metadata from a successful build.
#[derive(Debug)]
pub struct SaplingBuildResult {
    transaction: SaplingTransaction,
    sapling_meta: SaplingMetadata,
}

impl SaplingBuildResult {
    /// The completed transaction.
    pub fn transaction(&self) -> &SaplingTransaction {
        &self.transaction
    }

    /// Consumes the result and returns the completed transaction.
    pub fn into_transaction(self) -> SaplingTransaction {
        self.transaction
    }

    /// The randomized positions of the Sapling spends and outputs.
    pub fn sapling_meta(&self) -> &SaplingMetadata {
        &self.sapling_meta
    }
}

/// The parts and Sapling metadata from a proof-free PCZT build.
#[derive(Debug)]
pub struct SaplingPcztResult<P: Parameters> {
    transparent: TransparentPcztParts<P>,
    sapling: Option<sapling::pczt::Bundle>,
    sapling_meta: SaplingMetadata,
}

impl<P: Parameters> SaplingPcztResult<P> {
    /// The transaction header and transparent PCZT bundle.
    pub fn transparent_parts(&self) -> &TransparentPcztParts<P> {
        &self.transparent
    }

    /// The Sapling PCZT bundle, if present.
    pub fn sapling(&self) -> Option<&sapling::pczt::Bundle> {
        self.sapling.as_ref()
    }

    /// The randomized positions of the Sapling spends and outputs.
    pub fn sapling_meta(&self) -> &SaplingMetadata {
        &self.sapling_meta
    }

    /// Consumes the result and returns its header, bundles, and metadata.
    pub fn into_parts(
        self,
    ) -> (
        TransparentPcztParts<P>,
        Option<sapling::pczt::Bundle>,
        SaplingMetadata,
    ) {
        (self.transparent, self.sapling, self.sapling_meta)
    }
}

/// Builds a transaction with transparent and Sapling slots.
pub struct SaplingBuilder<P, U = ()> {
    common: CommonBuilder<P>,
    sapling: SaplingState,
    _progress: U,
}

impl<P: Parameters> SaplingBuilder<P> {
    /// Creates a builder for the consensus branch active at `target_height`.
    ///
    /// Ordinary transactions use the suggested version and the branch's default
    /// expiry delta. Coinbase transactions expire at `target_height`; a legacy
    /// coinbase uses V6 if the branch suggests V7.
    pub fn new(params: P, target_height: BlockHeight, config: SaplingBuildConfig) -> Self {
        let sapling = SaplingState::new(&params, target_height, config.mode.kind(), config.anchor);
        Self {
            common: CommonBuilder::new(params, target_height, config.mode),
            sapling,
            _progress: (),
        }
    }

    /// Sends proving progress to `notifier` after each Sapling spend or output proof.
    #[cfg(feature = "std")]
    pub fn with_progress_notifier(
        self,
        notifier: Sender<Progress>,
    ) -> SaplingBuilder<P, Sender<Progress>> {
        SaplingBuilder {
            common: self.common,
            sapling: self.sapling,
            _progress: notifier,
        }
    }
}

#[cfg(feature = "circuits")]
pub(super) type Unauthed = InProgress<Proven, Unsigned>;

#[cfg(feature = "circuits")]
type UnauthedBundle = sapling::Bundle<Unauthed, ZatBalance>;

#[cfg(feature = "circuits")]
impl SaplingState {
    pub(super) fn prove<
        R: Rng + CryptoRng,
        SP: SpendProver,
        OP: OutputProver,
        U: ProverProgress,
        FE,
    >(
        self,
        keys: &[ExtendedSpendingKey],
        rng: &mut R,
        spend_prover: &SP,
        output_prover: &OP,
        progress: U,
    ) -> Result<(Option<UnauthedBundle>, SaplingMetadata), Error<FE>> {
        let bundles = self
            .builder
            .and_then(|builder| builder.build::<SP, OP, _, _>(keys, &mut *rng).transpose())
            .transpose()
            .map_err(Error::SaplingBuild)?;
        match bundles {
            Some((bundle, meta)) => {
                // V4 signs the Sapling proofs, so they must exist before signing.
                let bundle = bundle.create_proofs(spend_prover, output_prover, rng, progress);
                Ok((Some(bundle), meta))
            }
            None => Ok((None, SaplingMetadata::empty())),
        }
    }
}

#[cfg(feature = "circuits")]
pub(super) fn authorize<R: Rng + CryptoRng, FE>(
    bundle: Option<UnauthedBundle>,
    digests: Option<ShieldedSighashes>,
    keys: &[ExtendedSpendingKey],
    rng: &mut R,
) -> Result<Option<sapling::Bundle<Authorized, ZatBalance>>, Error<FE>> {
    bundle
        .map(|bundle| {
            let keys = keys
                .iter()
                .map(|key| key.expsk().ask().clone())
                .collect::<alloc::vec::Vec<_>>();
            match digests.expect("digests exist for present bundles") {
                ShieldedSighashes::Legacy(digest) => bundle.apply_signatures(rng, digest, &keys),
                ShieldedSighashes::V7 { per_index, binding } => {
                    bundle.apply_signatures_with_sighashes(rng, &per_index, binding, &keys)
                }
            }
        })
        .transpose()
        .map_err(Error::SaplingBuild)
}

#[cfg(feature = "circuits")]
impl<P: Parameters, U: ProverProgress> SaplingBuilder<P, U> {
    /// Builds and signs a transaction with its Sapling proofs.
    ///
    /// Returns an error if the version, expiry height, fees, or balances are
    /// invalid, or if construction, signing, or serialization fails.
    #[allow(clippy::too_many_arguments)]
    pub fn build<R: Rng + CryptoRng, SP: SpendProver, OP: OutputProver, FR: FeeRule>(
        self,
        transparent_signing_set: &TransparentSigningSet,
        keys: &[ExtendedSpendingKey],
        mut rng: R,
        spend_prover: &SP,
        output_prover: &OP,
        fee_rule: &FR,
    ) -> Result<SaplingBuildResult, Error<FR::Error>> {
        let fee = (!self.common.mode.is_coinbase())
            .then(|| self.get_fee(fee_rule).map_err(Error::Fee))
            .transpose()?;
        self.common
            .check_version(self.common.version, self.shielded_pools_in_use())?;
        self.common.check_expiry_height()?;
        let balance = self.common.check_amounts(
            [
                self.sapling.balance(),
                ZatBalance::zero(),
                ZatBalance::zero(),
            ],
            fee,
        )?;
        let keys = if self.common.mode.is_coinbase() {
            &[]
        } else {
            keys
        };
        let (sapling, sapling_meta) =
            self.sapling
                .prove(keys, &mut rng, spend_prover, output_prover, self._progress)?;
        let shielded = Shielded::<Sapling<Unauthed>, Absent, Absent> {
            sapling,
            ..Shielded::default()
        };
        let (effects, shielded, digests) =
            sign(self.common, balance, fee, shielded, transparent_signing_set)?;
        let sapling = authorize(shielded.sapling, digests.sapling, keys, &mut rng)?;
        let transaction = effects
            .finalize::<SaplingParts<::transparent::bundle::Authorized, Authorized>, _>(
                sapling, None, None,
            )?
            .freeze()
            .map_err(Error::Transaction)?;
        Ok(SaplingBuildResult {
            transaction,
            sapling_meta,
        })
    }
}

impl<P: Parameters, U> SaplingBuilder<P, U> {
    impl_common_builder_methods!();

    fn shielded_pools_in_use(&self) -> ShieldedPoolsInUse {
        ShieldedPoolsInUse {
            sapling: self.sapling.in_use(),
            ..ShieldedPoolsInUse::default()
        }
    }

    /// The Sapling spends added to this builder.
    pub fn sapling_inputs(&self) -> &[SpendInfo] {
        self.sapling.inputs()
    }

    /// The Sapling outputs added to this builder.
    pub fn sapling_outputs(&self) -> &[OutputInfo] {
        self.sapling.outputs()
    }

    /// Adds a Sapling spend. Returns an error if the note or path is incompatible
    /// with this bundle, including if the path does not match the configured anchor.
    pub fn add_sapling_spend<FE>(
        &mut self,
        fvk: FullViewingKey,
        note: Note,
        merkle_path: MerklePath,
    ) -> Result<(), Error<FE>> {
        self.sapling.add_spend(fvk, note, merkle_path)
    }

    /// Adds a Sapling output. Returns any error reported by the Sapling bundle builder.
    pub fn add_sapling_output<FE>(
        &mut self,
        ovk: Option<OutgoingViewingKey>,
        recipient: PaymentAddress,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.sapling.add_output(ovk, recipient, value, memo)
    }

    /// Calculates the fee including padded Sapling outputs.
    ///
    /// Returns an error if the bundle shape is invalid or `fee_rule` cannot calculate a fee.
    pub fn get_fee<FR: FeeRule>(&self, fee_rule: &FR) -> Result<Zatoshis, FeeError<FR::Error>> {
        let mut counts = ShieldedFeeCounts::default();
        self.sapling.fee_counts(&mut counts)?;
        self.common.get_fee(counts, fee_rule)
    }

    /// Builds PCZT parts and metadata without constructing proofs or signatures.
    ///
    /// Returns an error for a coinbase, unsupported ZIP 233 amount, incompatible
    /// version or expiry, unsatisfied fee or balance, or an invalid Sapling bundle.
    pub fn build_for_pczt<R: Rng + CryptoRng, FR: FeeRule>(
        self,
        mut rng: R,
        fee_rule: &FR,
    ) -> Result<SaplingPcztResult<P>, Error<FR::Error>> {
        self.common.check_pczt(self.shielded_pools_in_use())?;
        let fee = self.get_fee(fee_rule).map_err(Error::Fee)?;
        self.common.check_amounts(
            [
                self.sapling.balance(),
                ZatBalance::zero(),
                ZatBalance::zero(),
            ],
            Some(fee),
        )?;
        let (sapling, sapling_meta) = self.sapling.build_for_pczt(&mut rng)?;
        Ok(SaplingPcztResult {
            transparent: self.common.into_pczt(),
            sapling,
            sapling_meta,
        })
    }
}
