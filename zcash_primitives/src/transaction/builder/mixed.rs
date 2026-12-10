use rand_core::{CryptoRng, Rng};
use sapling::{
    MerklePath, Note, PaymentAddress,
    builder::{OutputInfo, SpendInfo},
    keys::{FullViewingKey, OutgoingViewingKey},
};
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    memo::MemoBytes,
    value::Zatoshis,
};

use super::{
    BuildConfig, Error, FeeError, FeeRule, PcztParts, PcztResult, ShieldedFeeCounts,
    ShieldedPoolsInUse,
    common::{BuildMode, CommonBuilder},
    orchard_builder::{OrchardPoolsConfig, OrchardState},
    sapling_builder::SaplingState,
};

#[cfg(feature = "std")]
use {super::Progress, std::sync::mpsc::Sender};

#[cfg(feature = "circuits")]
use {
    super::{
        BuildResult,
        orchard_builder::{self, OrchardBundles},
        sapling_builder,
        signing::{Shielded, sign},
    },
    crate::transaction::{
        Authorized,
        parts::{Ironwood, NativeBundles, Orchard, Sapling},
    },
    ::transparent::builder::TransparentSigningSet,
    orchard::keys::SpendAuthorizingKey,
    sapling::{
        builder::ProverProgress,
        prover::{OutputProver, SpendProver},
        zip32::ExtendedSpendingKey,
    },
};

/// Builds a transaction with transparent, Sapling, Orchard, and Ironwood slots.
pub struct Builder<P, U> {
    pub(super) common: CommonBuilder<P>,
    pub(super) sapling: SaplingState,
    pub(super) orchard: OrchardState,
    _progress: U,
}

impl<P: Parameters> Builder<P, ()> {
    /// Creates a builder for the consensus branch active at `target_height`.
    ///
    /// Ordinary transactions use the suggested version and the branch's default
    /// expiry delta. Coinbase transactions expire at `target_height`; a legacy
    /// coinbase uses V6 if the branch suggests V7.
    pub fn new(params: P, target_height: BlockHeight, build_config: BuildConfig) -> Self {
        let (mode, sapling_anchor, orchard_pools) = build_config.into_components();
        let sapling = SaplingState::new(&params, target_height, mode.kind(), sapling_anchor);
        let common = CommonBuilder::new(params, target_height, mode);
        let orchard = OrchardState::new(
            common.branch,
            common.version,
            common.mode.kind(),
            orchard_pools,
        );
        Self {
            common,
            sapling,
            orchard,
            _progress: (),
        }
    }

    /// Sends proving progress to `notifier` after each Sapling spend or output proof.
    #[cfg(feature = "std")]
    pub fn with_progress_notifier(
        self,
        notifier: Sender<Progress>,
    ) -> Builder<P, Sender<Progress>> {
        Builder {
            common: self.common,
            sapling: self.sapling,
            orchard: self.orchard,
            _progress: notifier,
        }
    }
}

impl<P: Parameters, U> Builder<P, U> {
    impl_common_builder_methods!();
    impl_orchard_builder_methods!();

    fn shielded_pools_in_use(&self) -> ShieldedPoolsInUse {
        ShieldedPoolsInUse {
            sapling: self.sapling.in_use(),
            ..self.orchard.in_use(self.common.mode.kind())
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

    /// Calculates the fee including padded shielded components.
    ///
    /// Returns an error if a bundle shape is invalid or `fee_rule` cannot calculate a fee.
    pub fn get_fee<FR: FeeRule>(&self, fee_rule: &FR) -> Result<Zatoshis, FeeError<FR::Error>> {
        let mut counts = ShieldedFeeCounts::default();
        self.sapling.fee_counts(&mut counts)?;
        self.orchard
            .fee_counts(self.common.mode.kind(), &mut counts)?;
        self.common.get_fee(counts, fee_rule)
    }

    /// Builds parts and metadata for a PCZT without constructing proofs or signatures.
    ///
    /// Returns an error for a coinbase, unsupported ZIP 233 amount, incompatible
    /// version or expiry, unsatisfied fee or balance, or an invalid shielded bundle.
    pub fn build_for_pczt<R: Rng + CryptoRng, FR: FeeRule>(
        self,
        mut rng: R,
        fee_rule: &FR,
    ) -> Result<PcztResult<P>, Error<FR::Error>> {
        self.common.check_pczt(self.shielded_pools_in_use())?;
        let fee = self.get_fee(fee_rule).map_err(Error::Fee)?;
        let (orchard_balance, ironwood_balance) = self.orchard.balances()?;
        self.common.check_amounts(
            [self.sapling.balance(), orchard_balance, ironwood_balance],
            Some(fee),
        )?;
        let (sapling, sapling_meta) = self.sapling.build_for_pczt(&mut rng)?;
        let (parts, orchard, ironwood, orchard_meta, ironwood_meta) = self
            .orchard
            .build_for_pczt(self.common, &mut rng)?
            .into_parts();
        Ok(PcztResult {
            pczt_parts: PcztParts {
                lock_time: parts.lock_time(),
                params: parts.params,
                version: parts.version,
                consensus_branch_id: parts.branch,
                expiry_height: parts.expiry_height,
                transparent: parts.transparent,
                sapling,
                orchard,
                ironwood,
            },
            sapling_meta,
            orchard_meta,
            ironwood_meta,
        })
    }
}

#[cfg(feature = "circuits")]
impl<P: Parameters, U: ProverProgress> Builder<P, U> {
    /// Builds and signs a transaction including its shielded proofs.
    ///
    /// Returns an error if the version, expiry height, fees, or balances are
    /// invalid, or if construction, proving, signing, or serialization fails.
    #[allow(clippy::too_many_arguments)]
    pub fn build<R: Rng + CryptoRng, SP: SpendProver, OP: OutputProver, FR: FeeRule>(
        self,
        transparent_signing_set: &TransparentSigningSet,
        sapling_extsks: &[ExtendedSpendingKey],
        orchard_saks: &[SpendAuthorizingKey],
        mut rng: R,
        spend_prover: &SP,
        output_prover: &OP,
        fee_rule: &FR,
    ) -> Result<BuildResult, Error<FR::Error>> {
        let fee = (!self.common.mode.is_coinbase())
            .then(|| self.get_fee(fee_rule).map_err(Error::Fee))
            .transpose()?;
        self.common
            .check_version(self.common.version, self.shielded_pools_in_use())?;
        self.common.check_expiry_height()?;
        let (orchard_balance, ironwood_balance) = self.orchard.balances()?;
        let balance = self.common.check_amounts(
            [self.sapling.balance(), orchard_balance, ironwood_balance],
            fee,
        )?;
        let (sapling_extsks, orchard_saks) = if self.common.mode.is_coinbase() {
            (&[][..], &[][..])
        } else {
            (sapling_extsks, orchard_saks)
        };
        let branch = self.common.branch;
        let (sapling, sapling_meta) = self.sapling.prove(
            sapling_extsks,
            &mut rng,
            spend_prover,
            output_prover,
            self._progress,
        )?;
        let OrchardBundles {
            orchard,
            ironwood,
            orchard_meta,
            ironwood_meta,
        } = self.orchard.build(self.common.mode.kind(), &mut rng)?;
        let shielded = Shielded::<
            Sapling<sapling_builder::Unauthed>,
            Orchard<orchard_builder::Unauthed>,
            Ironwood<orchard_builder::Unauthed>,
        > {
            sapling,
            orchard,
            ironwood,
        };
        let (effects, shielded, digests) =
            sign(self.common, balance, fee, shielded, transparent_signing_set)?;
        let sapling = sapling_builder::authorize(
            shielded.sapling,
            digests.sapling,
            sapling_extsks,
            &mut rng,
        )?;
        let (orchard, ironwood) = orchard_builder::prove_and_authorize(
            branch,
            shielded.orchard,
            shielded.ironwood,
            digests.orchard,
            digests.ironwood,
            orchard_saks,
            &mut rng,
        )?;
        let transaction = effects
            .finalize::<NativeBundles<Authorized>, _>(sapling, orchard, ironwood)?
            .freeze()
            .map_err(Error::Transaction)?;
        Ok(BuildResult {
            transaction,
            sapling_meta,
            orchard_meta,
            ironwood_meta,
        })
    }
}

impl BuildConfig {
    fn into_components(self) -> (BuildMode, Option<sapling::Anchor>, OrchardPoolsConfig) {
        let default_pools = OrchardPoolsConfig {
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: super::BundlePadding::DEFAULT,
            ironwood_padding: super::BundlePadding::DEFAULT,
        };
        match self {
            Self::Standard {
                sapling_anchor,
                orchard_anchor,
                ironwood_anchor,
                orchard_padding,
                ironwood_padding,
            } => (
                BuildMode::Standard,
                sapling_anchor,
                OrchardPoolsConfig {
                    orchard_anchor,
                    ironwood_anchor,
                    orchard_padding,
                    ironwood_padding,
                },
            ),
            Self::Coinbase { miner_data } => (BuildMode::Coinbase(miner_data), None, default_pools),
            Self::V7Coinbase(config) => (BuildMode::V7Coinbase(config), None, default_pools),
        }
    }
}
