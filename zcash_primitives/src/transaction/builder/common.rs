use ::transparent::pczt;
use zcash_protocol::value::BalanceError;
use zcash_script::{op, script};

use super::{
    BlockHeight, BranchId, BuildKind, Error, FeeError, FeeRule, MAX_OP_RETURN_RELAY_BYTES,
    Parameters, PushValue, ShieldedFeeCounts, ShieldedPoolsInUse, TransparentBundleBuilder,
    TxVersion, V7CoinbaseConfig, ZatBalance, Zatoshis, check_balance_after_fees,
    check_builder_version, check_fee_balance, check_shielded_version, fee_required,
    transparent_value_balance,
};

#[derive(Clone)]
pub(super) enum BuildMode {
    Standard,
    Coinbase(Option<PushValue>),
    V7Coinbase(V7CoinbaseConfig),
}

impl BuildMode {
    pub(super) fn kind(&self) -> BuildKind {
        match self {
            Self::Standard => BuildKind::Standard,
            Self::Coinbase(_) => BuildKind::LegacyCoinbase,
            Self::V7Coinbase(_) => BuildKind::V7Coinbase,
        }
    }

    pub(super) fn is_coinbase(&self) -> bool {
        self.kind().is_coinbase()
    }
}

pub(super) struct CommonBuilder<P> {
    pub(super) params: P,
    pub(super) version: TxVersion,
    pub(super) branch: BranchId,
    pub(super) target_height: BlockHeight,
    pub(super) expiry_height: BlockHeight,
    pub(super) mode: BuildMode,
    pub(super) zip233_amount: Zatoshis,
    pub(super) transparent: TransparentBundleBuilder<Zatoshis>,
}

impl<P: Parameters> CommonBuilder<P> {
    pub(super) fn new(params: P, target_height: BlockHeight, mode: BuildMode) -> Self {
        let branch = BranchId::for_height(&params, target_height);
        let kind = mode.kind();
        Self {
            params,
            version: kind.default_version(branch),
            branch,
            target_height,
            expiry_height: kind.default_expiry_height(branch, target_height),
            mode,
            zip233_amount: Zatoshis::ZERO,
            transparent: TransparentBundleBuilder::empty(),
        }
    }

    pub(super) fn check_version<FE>(
        &self,
        version: TxVersion,
        in_use: ShieldedPoolsInUse,
    ) -> Result<(), Error<FE>> {
        check_builder_version(
            &self.params,
            self.branch,
            self.target_height,
            self.expiry_height,
            self.mode.kind(),
            version,
        )?;
        if self.zip233_amount != Zatoshis::ZERO && !version.has_zip233(self.branch) {
            return Err(Error::TargetIncompatible(self.branch, version, None));
        }
        check_shielded_version(self.branch, version, in_use)
    }

    pub(super) fn check_expiry_height<FE>(&self) -> Result<(), Error<FE>> {
        if self.mode.is_coinbase() && self.expiry_height != self.target_height {
            return Err(Error::CoinbaseExpiryHeightMismatch {
                target_height: self.target_height,
                expiry_height: self.expiry_height,
            });
        }
        Ok(())
    }

    pub(super) fn get_fee<FR: FeeRule>(
        &self,
        counts: ShieldedFeeCounts,
        fee_rule: &FR,
    ) -> Result<Zatoshis, FeeError<FR::Error>> {
        fee_required(
            &self.params,
            self.target_height,
            Some(&self.transparent),
            counts,
            fee_rule,
        )
    }

    pub(super) fn transparent_balance(&self) -> Result<ZatBalance, BalanceError> {
        transparent_value_balance(&self.transparent)
    }

    pub(super) fn check_amounts<FE>(
        &self,
        shielded: [ZatBalance; 3],
        fee: Option<Zatoshis>,
    ) -> Result<ZatBalance, Error<FE>> {
        let coinbase_adjustment = match &self.mode {
            BuildMode::Standard => None,
            BuildMode::Coinbase(_) => return Ok(self.transparent_balance()?),
            BuildMode::V7Coinbase(config) => {
                if config.bundle.block_height() != self.target_height {
                    return Err(Error::CoinbaseBlockHeightMismatch {
                        target_height: self.target_height,
                        block_height: config.bundle.block_height(),
                    });
                }
                #[cfg(feature = "transparent-inputs")]
                if !self.transparent.inputs().is_empty() {
                    return Err(Error::V7Consensus(
                        crate::transaction::V7ConsensusError::CoinbaseTransparentInputs {
                            tx_in_count: self.transparent.inputs().len(),
                        },
                    ));
                }
                Some(
                    i64::from(config.bundle.value_pool_delta(config.transaction_fees))
                        + i64::from(ZatBalance::from(config.transaction_fees)),
                )
            }
        };
        let transparent = self.transparent_balance()?;

        let [sapling, orchard, ironwood] = shielded;
        if sapling < ZatBalance::zero()
            && self.params.is_nu_active(
                zcash_protocol::consensus::NetworkUpgrade::Nu8,
                self.target_height,
            )
        {
            return Err(Error::SaplingPoolDeposit {
                value_balance: sapling,
            });
        }
        let balances = [transparent, sapling, orchard, ironwood, -self.zip233_amount];
        if let Some(adjustment) = coinbase_adjustment {
            let total = balances.into_iter().map(i64::from).sum::<i64>() + adjustment;
            check_balance_after_fees(ZatBalance::from_i64(total)?)?;
        } else {
            check_fee_balance(
                self.version,
                balances,
                fee.expect("standard build has a fee"),
            )?;
        }
        Ok(transparent)
    }

    pub(super) fn check_pczt<FE>(&self, in_use: ShieldedPoolsInUse) -> Result<(), Error<FE>> {
        if self.mode.is_coinbase() {
            return Err(Error::CoinbaseUnsupportedByPczt);
        }
        if self.zip233_amount != Zatoshis::ZERO {
            return Err(Error::Zip233UnsupportedByPczt);
        }
        self.check_version(self.version, in_use)
    }

    pub(super) fn into_pczt(self) -> TransparentPcztParts<P> {
        TransparentPcztParts::new(
            self.params,
            self.version,
            self.branch,
            self.expiry_height,
            self.transparent.build_for_pczt(),
        )
    }
}

pub(super) fn add_null_data_output<FE>(
    builder: &mut TransparentBundleBuilder<Zatoshis>,
    data: &[u8],
) -> Result<(), Error<FE>> {
    if data.len() > MAX_OP_RETURN_RELAY_BYTES {
        return Err(Error::NullDataTooLong {
            actual: data.len(),
            limit: MAX_OP_RETURN_RELAY_BYTES,
        });
    }
    let script = script::Component(vec![
        op::RETURN,
        op::push_value(data).expect("length checked"),
    ]);
    builder.add_script_output(&script, Zatoshis::ZERO);
    Ok(())
}

/// The transaction header and transparent part of a PCZT.
#[derive(Debug)]
pub struct TransparentPcztParts<P: Parameters> {
    pub(super) params: P,
    pub(super) version: TxVersion,
    pub(super) branch: BranchId,
    pub(super) expiry_height: BlockHeight,
    pub(super) transparent: Option<pczt::Bundle<Zatoshis>>,
}

impl<P: Parameters> TransparentPcztParts<P> {
    pub(super) fn new(
        params: P,
        version: TxVersion,
        branch: BranchId,
        expiry_height: BlockHeight,
        transparent: Option<pczt::Bundle<Zatoshis>>,
    ) -> Self {
        Self {
            params,
            version,
            branch,
            expiry_height,
            transparent,
        }
    }

    /// The network parameters used to build the transaction.
    pub fn params(&self) -> &P {
        &self.params
    }

    /// The transaction version.
    pub fn version(&self) -> TxVersion {
        self.version
    }

    /// The consensus branch for the intended inclusion height.
    pub fn consensus_branch_id(&self) -> BranchId {
        self.branch
    }

    /// The transaction expiry height.
    pub fn expiry_height(&self) -> BlockHeight {
        self.expiry_height
    }

    /// The transaction lock time. Builders currently set it to zero.
    pub fn lock_time(&self) -> u32 {
        0
    }

    /// The transparent PCZT bundle, if present.
    pub fn transparent(&self) -> Option<&pczt::Bundle<Zatoshis>> {
        self.transparent.as_ref()
    }

    /// Consumes the header and returns the transparent PCZT bundle, if present.
    pub fn into_transparent(self) -> Option<pczt::Bundle<Zatoshis>> {
        self.transparent
    }
}

// Keep the transparent surface identical for all build configurations.
macro_rules! impl_common_builder_methods {
    () => {
        /// The network parameters used by this builder.
        pub fn params(&self) -> &P {
            &self.common.params
        }

        /// The intended inclusion height.
        pub fn target_height(&self) -> zcash_protocol::consensus::BlockHeight {
            self.common.target_height
        }

        /// The current expiry height. Zero means the transaction does not expire.
        pub fn expiry_height(&self) -> zcash_protocol::consensus::BlockHeight {
            self.common.expiry_height
        }

        /// Overrides the expiry height. A coinbase must expire at its target height.
        pub fn with_expiry_height(
            mut self,
            expiry_height: zcash_protocol::consensus::BlockHeight,
        ) -> Self {
            self.common.expiry_height = expiry_height;
            self
        }

        /// Proposes `version`, returning an error if the target branch, expiry height,
        /// or the configured bundles are incompatible with it.
        pub fn propose_version<FE>(
            &mut self,
            version: crate::transaction::TxVersion,
        ) -> Result<(), super::Error<FE>> {
            self.common
                .check_version(version, self.shielded_pools_in_use())?;
            self.common.version = version;
            Ok(())
        }

        /// The inputs already added to the transparent bundle.
        #[cfg(feature = "transparent-inputs")]
        pub fn transparent_inputs(
            &self,
        ) -> &[::transparent::builder::TransparentInputInfo<zcash_protocol::value::Zatoshis>] {
            self.common.transparent.inputs()
        }

        /// The outputs already added to the transparent bundle.
        pub fn transparent_outputs(
            &self,
        ) -> &[::transparent::bundle::TxOut<zcash_protocol::value::Zatoshis>] {
            self.common.transparent.outputs()
        }

        /// Adds a transparent coin to be spent.
        #[cfg(feature = "transparent-inputs")]
        pub fn add_transparent_input(
            &mut self,
            input: ::transparent::builder::TransparentInputInfo<zcash_protocol::value::Zatoshis>,
        ) {
            self.common.transparent.add_input(input);
        }

        /// Adds a P2PKH input. Returns an error if `coin` does not pay `pubkey`.
        #[cfg(feature = "transparent-inputs")]
        pub fn add_transparent_p2pkh_input(
            &mut self,
            pubkey: secp256k1::PublicKey,
            utxo: ::transparent::bundle::OutPoint,
            coin: ::transparent::bundle::TxOut<zcash_protocol::value::Zatoshis>,
        ) -> Result<(), ::transparent::builder::Error> {
            self.common.transparent.add_p2pkh_input(pubkey, utxo, coin)
        }

        /// Adds a P2SH input. Returns an error if `coin` does not pay the redeem script.
        #[cfg(feature = "transparent-inputs")]
        pub fn add_transparent_p2sh_input(
            &mut self,
            redeem_script: zcash_script::script::FromChain,
            utxo: ::transparent::bundle::OutPoint,
            coin: ::transparent::bundle::TxOut<zcash_protocol::value::Zatoshis>,
        ) -> Result<(), ::transparent::builder::Error> {
            self.common
                .transparent
                .add_p2sh_input(redeem_script, utxo, coin)
        }

        /// Adds a transparent output to the given address.
        ///
        /// Returns any error reported by the transparent bundle builder.
        pub fn add_transparent_output(
            &mut self,
            to: &::transparent::address::TransparentAddress,
            value: zcash_protocol::value::Zatoshis,
        ) -> Result<(), ::transparent::builder::Error> {
            self.common.transparent.add_output(to, value)
        }

        /// Adds a zero-value `OP_RETURN` output. Returns an error if `data` exceeds
        /// the maximum relayed length.
        pub fn add_transparent_null_data_output<FE>(
            &mut self,
            data: &[u8],
        ) -> Result<(), super::Error<FE>> {
            super::common::add_null_data_output(&mut self.common.transparent, data)
        }

        /// Sets the amount destroyed under ZIP 233. Nonzero values are supported
        /// only by transaction formats that carry a ZIP 233 delta.
        ///
        /// Building returns [`super::Error::TargetIncompatible`] unless V7 is
        /// selected in a supporting branch. PCZT construction returns
        /// [`super::Error::Zip233UnsupportedByPczt`] for a nonzero amount.
        pub fn set_zip233_amount(&mut self, amount: zcash_protocol::value::Zatoshis) {
            self.common.zip233_amount = amount;
        }
    };
}
