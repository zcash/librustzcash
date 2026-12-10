use ::transparent::{builder::TransparentSigningSet, bundle::Authorized};
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    value::{ZatBalance, Zatoshis},
};
use zcash_script::opcode::PushValue;

use crate::transaction::parts::{Absent, BundleSet, Transparent};

use super::{
    Error, FeeError, FeeRule, ShieldedFeeCounts, ShieldedPoolsInUse, TransparentPcztParts,
    V7CoinbaseConfig,
    common::{BuildMode, CommonBuilder},
    signing::{Shielded, sign},
};

/// Configuration for a builder with no shielded bundles.
#[derive(Clone)]
pub struct TransparentBuildConfig(BuildMode);

impl TransparentBuildConfig {
    /// Configures an ordinary transaction.
    pub fn standard() -> Self {
        Self(BuildMode::Standard)
    }

    /// Configures a pre-V7 coinbase with optional data in its transparent input script.
    pub fn coinbase(miner_data: Option<PushValue>) -> Self {
        Self(BuildMode::Coinbase(miner_data))
    }

    /// Configures a V7 coinbase, with rewards paid to transparent outputs.
    pub fn v7_coinbase(config: V7CoinbaseConfig) -> Self {
        Self(BuildMode::V7Coinbase(config))
    }
}

type TransparentParts<A> = BundleSet<Transparent<A>, Absent, Absent, Absent, Absent>;

pub use crate::transaction::TransparentTransaction;

/// Builds a transaction with only transparent inputs and outputs.
pub struct TransparentBuilder<P> {
    common: CommonBuilder<P>,
}

impl<P: Parameters> TransparentBuilder<P> {
    /// Creates a builder for the consensus branch active at `target_height`.
    ///
    /// Ordinary transactions use the suggested version and the branch's default
    /// expiry delta. Coinbase transactions expire at `target_height`; a legacy
    /// coinbase uses V6 if the branch suggests V7.
    pub fn new(params: P, target_height: BlockHeight, config: TransparentBuildConfig) -> Self {
        Self {
            common: CommonBuilder::new(params, target_height, config.0),
        }
    }

    impl_common_builder_methods!();

    fn shielded_pools_in_use(&self) -> ShieldedPoolsInUse {
        ShieldedPoolsInUse::default()
    }

    /// Calculates the fee for the transparent inputs and outputs.
    ///
    /// Returns an error if `fee_rule` cannot calculate a fee.
    pub fn get_fee<FR: FeeRule>(&self, fee_rule: &FR) -> Result<Zatoshis, FeeError<FR::Error>> {
        self.common.get_fee(ShieldedFeeCounts::default(), fee_rule)
    }

    /// Constructs the parts of a transparent PCZT without signing.
    ///
    /// Returns an error if the transaction is a coinbase, its version or expiry
    /// is invalid, it has a nonzero ZIP 233 amount, or its balance does not match
    /// the calculated fee.
    pub fn build_for_pczt<FR: FeeRule>(
        self,
        fee_rule: &FR,
    ) -> Result<TransparentPcztParts<P>, Error<FR::Error>> {
        self.common.check_pczt(self.shielded_pools_in_use())?;
        let fee = self.get_fee(fee_rule).map_err(Error::Fee)?;
        self.common
            .check_amounts([ZatBalance::zero(); 3], Some(fee))?;
        Ok(self.common.into_pczt())
    }

    /// Builds and signs a transparent transaction without shielded proofs.
    ///
    /// Returns an error if the version, expiry height, fees, or balance are
    /// invalid, or if signing or serialization fails.
    pub fn build<FR: FeeRule>(
        self,
        transparent_signing_set: &TransparentSigningSet,
        fee_rule: &FR,
    ) -> Result<TransparentTransaction, Error<FR::Error>> {
        let fee = (!self.common.mode.is_coinbase())
            .then(|| self.get_fee(fee_rule).map_err(Error::Fee))
            .transpose()?;
        self.common
            .check_version(self.common.version, self.shielded_pools_in_use())?;
        self.common.check_expiry_height()?;
        let balance = self.common.check_amounts([ZatBalance::zero(); 3], fee)?;
        let (effects, _, _) = sign(
            self.common,
            balance,
            fee,
            Shielded::<Absent, Absent, Absent>::default(),
            transparent_signing_set,
        )?;
        effects
            .finalize::<TransparentParts<Authorized>, _>(None, None, None)?
            .freeze()
            .map_err(Error::Transaction)
    }
}
