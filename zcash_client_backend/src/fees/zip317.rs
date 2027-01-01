//! Change strategies designed to implement the ZIP 317 fee rules.
//!
//! Change selection in ZIP 317 requires careful handling of low-valued inputs
//! to ensure that inputs added to a transaction do not cause fees to rise by
//! an amount greater than their value.

use core::marker::PhantomData;

use zcash_primitives::transaction::{
    TxVersion,
    fees::{FeeRule, transparent, zip317 as prim_zip317},
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, BlockHeight},
    memo::MemoBytes,
    value::{BalanceError, Zatoshis},
};

use crate::{
    data_api::{
        AccountMeta, ChangeReceivers, InputSource, NoteFilter,
        anchor_retention::PoolMigrationParams,
        wallet::{
            TargetHeight,
            input_selection::{LockFilter, LockedInputPolicy},
        },
    },
    fees::StandardFeeRule,
};

use super::{
    ChangeError, ChangeStrategy, DustOutputPolicy, EphemeralBalance, MetaSource, SplitPolicy,
    TransactionBalance,
    common::{SinglePoolBalanceConfig, single_pool_output_balance},
    sapling as sapling_fees,
};

#[cfg(feature = "transparent-inputs")]
use super::TransparentChangePolicy;
#[cfg(feature = "orchard")]
use super::orchard as orchard_fees;

/// An extension to the [`FeeRule`] trait that exposes methods required for
/// ZIP 317 fee calculation.
pub trait Zip317FeeRule: FeeRule {
    /// Returns the ZIP 317 marginal fee in effect for a transaction expected to be mined at
    /// `target_height`.
    fn marginal_fee<P: consensus::Parameters>(
        &self,
        params: &P,
        target_height: TargetHeight,
    ) -> Zatoshis;

    /// Returns the ZIP 317 number of grace actions
    fn grace_actions(&self) -> usize;
}

impl Zip317FeeRule for prim_zip317::FeeRule {
    fn marginal_fee<P: consensus::Parameters>(
        &self,
        params: &P,
        target_height: TargetHeight,
    ) -> Zatoshis {
        prim_zip317::FeeRule::marginal_fee(self, params, target_height.into())
    }

    fn grace_actions(&self) -> usize {
        self.grace_actions()
    }
}

impl Zip317FeeRule for StandardFeeRule {
    fn marginal_fee<P: consensus::Parameters>(
        &self,
        params: &P,
        target_height: TargetHeight,
    ) -> Zatoshis {
        prim_zip317::marginal_fee(params, target_height.into())
    }

    fn grace_actions(&self) -> usize {
        prim_zip317::FeeRule::standard().grace_actions()
    }
}

/// A change strategy that proposes change as a single output. The output pool is chosen
/// as the most current pool that avoids unnecessary pool-crossing (with a specified
/// fallback when the transaction has no shielded inputs). Fee calculation is delegated
/// to the provided fee rule.
pub struct SingleOutputChangeStrategy<R, I> {
    fee_rule: R,
    change_memo: Option<MemoBytes>,
    fallback_change_pool: ShieldedPool,
    dust_output_policy: DustOutputPolicy,
    #[cfg(feature = "transparent-inputs")]
    transparent_change_policy: TransparentChangePolicy,
    meta_source: PhantomData<I>,
}

impl<R, I> SingleOutputChangeStrategy<R, I> {
    /// Constructs a new [`SingleOutputChangeStrategy`] with the specified ZIP 317
    /// fee parameters and change memo.
    ///
    /// `fallback_change_pool` is used when more than one shielded pool is enabled via
    /// feature flags, and the transaction has no shielded inputs.
    pub fn new(
        fee_rule: R,
        change_memo: Option<MemoBytes>,
        fallback_change_pool: ShieldedPool,
        dust_output_policy: DustOutputPolicy,
    ) -> Self {
        Self {
            fee_rule,
            change_memo,
            fallback_change_pool,
            dust_output_policy,
            #[cfg(feature = "transparent-inputs")]
            transparent_change_policy: TransparentChangePolicy::ShieldChange,
            meta_source: PhantomData,
        }
    }

    /// Sets the [`TransparentChangePolicy`] to be used by this change strategy, determining
    /// whether change may be returned to the transparent pool. Each variant of
    /// [`TransparentChangePolicy`] states the transactions to which it applies.
    ///
    /// The default is [`TransparentChangePolicy::ShieldChange`].
    #[cfg(feature = "transparent-inputs")]
    pub fn with_transparent_change_policy(
        mut self,
        transparent_change_policy: TransparentChangePolicy,
    ) -> Self {
        self.transparent_change_policy = transparent_change_policy;
        self
    }
}

impl<R, I> ChangeStrategy for SingleOutputChangeStrategy<R, I>
where
    R: Zip317FeeRule + Clone,
    I: MetaSource,
    <R as FeeRule>::Error: From<BalanceError>,
{
    type FeeRule = R;
    type Error = <R as FeeRule>::Error;
    type MetaSource = I;
    type AccountMetaT = ChangeReceivers;

    fn fee_rule(&self) -> &Self::FeeRule {
        &self.fee_rule
    }

    fn dust_output_policy(&self) -> &DustOutputPolicy {
        &self.dust_output_policy
    }

    fn fetch_wallet_meta<P: consensus::Parameters>(
        &self,
        _params: &P,
        meta_source: &Self::MetaSource,
        account: <Self::MetaSource as MetaSource>::AccountId,
        _target_height: TargetHeight,
        _exclude: &[<Self::MetaSource as MetaSource>::NoteRef],
    ) -> Result<Self::AccountMetaT, <Self::MetaSource as MetaSource>::Error> {
        meta_source.change_receivers(account)
    }

    fn compute_balance<P: consensus::Parameters, NoteRefT: Clone>(
        &self,
        params: &P,
        target_height: TargetHeight,
        tx_version: TxVersion,
        anchor_height: BlockHeight,
        zip318: &PoolMigrationParams,
        transparent_inputs: &[impl transparent::InputView],
        transparent_outputs: &[impl transparent::OutputView],
        sapling: &impl sapling_fees::BundleView<NoteRefT>,
        #[cfg(feature = "orchard")] orchard: &impl orchard_fees::BundleView<NoteRefT>,
        #[cfg(feature = "orchard")] ironwood: &impl orchard_fees::BundleView<NoteRefT>,
        ephemeral_balance: Option<EphemeralBalance>,
        wallet_meta: &Self::AccountMetaT,
    ) -> Result<TransactionBalance, ChangeError<Self::Error, NoteRefT>> {
        let split_policy = SplitPolicy::single_output();
        let marginal_fee = self.fee_rule.marginal_fee(params, target_height);
        let cfg = SinglePoolBalanceConfig::new(
            params,
            &self.fee_rule,
            &self.dust_output_policy,
            marginal_fee,
            &split_policy,
            self.fallback_change_pool,
            #[cfg(feature = "transparent-inputs")]
            self.transparent_change_policy,
            marginal_fee,
            self.fee_rule.grace_actions(),
        );

        single_pool_output_balance(
            cfg,
            None,
            wallet_meta,
            target_height,
            tx_version,
            transparent_inputs,
            transparent_outputs,
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
            #[cfg(feature = "orchard")]
            ironwood,
            anchor_height,
            zip318,
            self.change_memo.as_ref(),
            ephemeral_balance,
        )
    }
}

/// A change strategy that attempts to split the change value into some number of equal-sized notes
/// as dictated by the included [`SplitPolicy`] value.
pub struct MultiOutputChangeStrategy<R, I> {
    fee_rule: R,
    change_memo: Option<MemoBytes>,
    fallback_change_pool: ShieldedPool,
    dust_output_policy: DustOutputPolicy,
    split_policy: SplitPolicy,
    #[cfg(feature = "transparent-inputs")]
    transparent_change_policy: TransparentChangePolicy,
    meta_source: PhantomData<I>,
}

impl<R, I> MultiOutputChangeStrategy<R, I> {
    /// Constructs a new [`MultiOutputChangeStrategy`] with the specified ZIP 317
    /// fee parameters, change memo, and change splitting policy.
    ///
    /// This change strategy will fall back to creating a single change output if insufficient
    /// change value is available to create notes with at least the minimum value dictated by the
    /// split policy.
    ///
    /// - `fallback_change_pool`: the pool to which change will be sent if when more than one
    ///   shielded pool is enabled via feature flags, and the transaction has no shielded inputs.
    /// - `split_policy`: A policy value describing how the change value should be returned as
    ///   multiple notes.
    pub fn new(
        fee_rule: R,
        change_memo: Option<MemoBytes>,
        fallback_change_pool: ShieldedPool,
        dust_output_policy: DustOutputPolicy,
        split_policy: SplitPolicy,
    ) -> Self {
        Self {
            fee_rule,
            change_memo,
            fallback_change_pool,
            dust_output_policy,
            split_policy,
            #[cfg(feature = "transparent-inputs")]
            transparent_change_policy: TransparentChangePolicy::ShieldChange,
            meta_source: PhantomData,
        }
    }

    /// Sets the [`TransparentChangePolicy`] to be used by this change strategy, determining
    /// whether change may be returned to the transparent pool. Each variant of
    /// [`TransparentChangePolicy`] states the transactions to which it applies.
    ///
    /// The default is [`TransparentChangePolicy::ShieldChange`]. When transparent change is
    /// produced, it is always emitted as a single output; the [`SplitPolicy`] configured for
    /// this strategy applies only to shielded change.
    #[cfg(feature = "transparent-inputs")]
    pub fn with_transparent_change_policy(
        mut self,
        transparent_change_policy: TransparentChangePolicy,
    ) -> Self {
        self.transparent_change_policy = transparent_change_policy;
        self
    }
}

impl<R, I> ChangeStrategy for MultiOutputChangeStrategy<R, I>
where
    R: Zip317FeeRule + Clone,
    I: InputSource,
    <R as FeeRule>::Error: From<BalanceError>,
{
    type FeeRule = R;
    type Error = <R as FeeRule>::Error;
    type MetaSource = I;
    type AccountMetaT = AccountMeta;

    fn fee_rule(&self) -> &Self::FeeRule {
        &self.fee_rule
    }

    fn dust_output_policy(&self) -> &DustOutputPolicy {
        &self.dust_output_policy
    }

    fn fetch_wallet_meta<P: consensus::Parameters>(
        &self,
        params: &P,
        meta_source: &Self::MetaSource,
        account: <Self::MetaSource as InputSource>::AccountId,
        target_height: TargetHeight,
        exclude: &[<Self::MetaSource as InputSource>::NoteRef],
    ) -> Result<Self::AccountMetaT, <Self::MetaSource as InputSource>::Error> {
        let note_selector = NoteFilter::ExceedsMinValue(
            self.split_policy
                .min_split_output_value()
                .unwrap_or_else(|| SplitPolicy::min_note_value(params, target_height)),
        );

        // Account metadata feeds change-splitting decisions, which reason about the
        // notes that selection can actually draw on; locked notes are excluded from
        // selection, so they are excluded here as well.
        meta_source.get_account_metadata(
            account,
            &note_selector,
            target_height,
            exclude,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )
    }

    fn compute_balance<P: consensus::Parameters, NoteRefT: Clone>(
        &self,
        params: &P,
        target_height: TargetHeight,
        tx_version: TxVersion,
        anchor_height: BlockHeight,
        zip318: &PoolMigrationParams,
        transparent_inputs: &[impl transparent::InputView],
        transparent_outputs: &[impl transparent::OutputView],
        sapling: &impl sapling_fees::BundleView<NoteRefT>,
        #[cfg(feature = "orchard")] orchard: &impl orchard_fees::BundleView<NoteRefT>,
        #[cfg(feature = "orchard")] ironwood: &impl orchard_fees::BundleView<NoteRefT>,
        ephemeral_balance: Option<EphemeralBalance>,
        wallet_meta: &Self::AccountMetaT,
    ) -> Result<TransactionBalance, ChangeError<Self::Error, NoteRefT>> {
        let marginal_fee = self.fee_rule.marginal_fee(params, target_height);
        let cfg = SinglePoolBalanceConfig::new(
            params,
            &self.fee_rule,
            &self.dust_output_policy,
            marginal_fee,
            &self.split_policy,
            self.fallback_change_pool,
            #[cfg(feature = "transparent-inputs")]
            self.transparent_change_policy,
            marginal_fee,
            self.fee_rule.grace_actions(),
        );

        single_pool_output_balance(
            cfg,
            Some(wallet_meta),
            wallet_meta.change_receivers(),
            target_height,
            tx_version,
            transparent_inputs,
            transparent_outputs,
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
            #[cfg(feature = "orchard")]
            ironwood,
            anchor_height,
            zip318,
            self.change_memo.as_ref(),
            ephemeral_balance,
        )
    }
}

#[cfg(test)]
mod tests {
    // Fixtures are pre-Revision-2 (no NU7 activation), where the fee is the 5000-zatoshi constant.
    #![allow(deprecated)]

    use crate::fees::tests::all_change_receivers;
    // The orchard and the transparent-inputs tests both name these items.
    #[cfg(any(feature = "orchard", feature = "transparent-inputs"))]
    use {
        crate::fees::{EphemeralBalance, sapling as sapling_fees},
        ::transparent::{address::TransparentAddress, bundle::OutPoint},
        zcash_protocol::memo::MemoBytes,
    };

    #[cfg(feature = "transparent-inputs")]
    use {
        crate::{data_api::TransparentChangeKind, fees::TransparentChangePolicy},
        ::transparent::{builder::PqInputInfo, bundle::pq},
        zcash_primitives::transaction::fees::zip317::MINIMUM_FEE,
    };

    #[cfg(feature = "orchard")]
    use {
        crate::{
            data_api::wallet::{TargetHeight, input_selection::OrchardPayment},
            fees::{
                canonical_crossing_fee, orchard as orchard_fees,
                tests::{LOCAL_ACTIVATION, TestOrchardInput, network_through},
            },
        },
        proptest::{collection::vec, option, prelude::*, sample::select},
        zcash_primitives::transaction::{
            builder::{ActionBundleForm, BundleContents, BundleForms, ShieldedContents},
            fees::{
                FeeRule as _,
                transparent::{InputView as _, OutputView as _},
                zip317::P2PKH_STANDARD_OUTPUT_SIZE,
            },
        },
        zcash_protocol::{
            consensus::BranchId,
            value::COIN,
            zip318::{AnchorBucketInterval, MAX_RESIDUAL_VALUE, is_canonical_denomination},
        },
    };

    #[cfg(feature = "transparent-inputs")]
    use crate::wallet::WalletTransparentOutput;
    use crate::{
        data_api::{
            AccountMeta, ChangeReceivers, PoolMeta,
            anchor_retention::{AnchorRetentionInterval, PoolMigrationParams},
            testing::{MockWalletDb, pool::nu7_activating_network},
            wallet::input_selection::SaplingPayment,
        },
        fees::{
            ChangeError, ChangeStrategy, ChangeValue, DustAction, DustOutputPolicy, SplitPolicy,
            TransactionBalance,
            common::DUST_TO_FEE_CAP_MINIMUM_FEES,
            tests::{TestSaplingInput, TestTransparentInput},
            zip317::MultiOutputChangeStrategy,
        },
    };
    use core::{convert::Infallible, num::NonZeroUsize};
    use zcash_protocol::{
        PoolType, ShieldedPool,
        consensus::{BlockHeight, Network, NetworkUpgrade, Parameters},
        local_consensus::LocalNetwork,
        value::Zatoshis,
    };

    use ::transparent::{address::Script, bundle::TxOut};
    use zcash_primitives::transaction::TxVersion;
    use zcash_primitives::transaction::fees::zip317::{
        FeeError as Zip317FeeError, FeeRule as Zip317FeeRule, marginal_fee, minimum_fee,
    };

    use super::SingleOutputChangeStrategy;

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn change_uses_transaction_version_at_nu8() {
        let nu8 = nu7_activating_network()
            .activation_height(NetworkUpgrade::Nu7)
            .unwrap()
            + 10;
        let params = nu7_activating_network()
            .activating_through(NetworkUpgrade::Nu8, nu8)
            .unwrap();
        let address = TransparentAddress::PublicKeyHash([1; 20]);
        let input = WalletTransparentOutput::<()>::from_parts(
            OutPoint::fake(),
            TxOut::new(Zatoshis::const_from_u64(100_000), address.script().into()),
            None,
            Some(()),
            None,
            None,
        )
        .unwrap();
        let inputs = vec![input; 16];
        let outputs = [TxOut::new(
            Zatoshis::const_from_u64(100_000),
            address.script().into(),
        )];
        let strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);
        let fee = |height: BlockHeight, version| {
            strategy
                .compute_balance::<_, Infallible>(
                    &params,
                    height.into(),
                    version,
                    height - 1,
                    &PoolMigrationParams::new(
                        zcash_protocol::zip318::BlockSpacing::UNIFORM,
                        AnchorRetentionInterval::ZIP_318,
                    ),
                    &inputs,
                    &outputs,
                    &sapling_fees::EmptyBundleView,
                    #[cfg(feature = "orchard")]
                    &orchard_fees::EmptyBundleView,
                    #[cfg(feature = "orchard")]
                    &orchard_fees::EmptyBundleView,
                    None,
                    &all_change_receivers(),
                )
                .unwrap()
                .fee_required()
        };
        assert_eq!(fee(nu8 - 1, TxVersion::V6).into_u64(), 16_000);
        assert_eq!(fee(nu8, TxVersion::V6).into_u64(), 15_000);
        assert_eq!(fee(nu8, TxVersion::V7).into_u64(), 16_000);
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn change_with_pq_inputs_and_outputs() {
        /// The count of ZIP 317 logical actions for one single-key PQ input before NU8, from
        /// ZIP 273: ceiling(7903 / 150).
        const PRE_NU8_SINGLE_KEY_PQ_INPUT_ACTIONS: usize = 53;
        /// The count of ZIP 317 Revision 3 logical actions for one single-key PQ input from
        /// NU8: ceiling(7903 / 800).
        const NU8_SINGLE_KEY_PQ_INPUT_ACTIONS: usize = 10;

        let params = Network::TestNetwork;
        let nu5 = params.activation_height(NetworkUpgrade::Nu5).unwrap();
        let nu8 = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let fee_rule = Zip317FeeRule::standard();
        let value = Zatoshis::const_from_u64(1_000_000);
        let body = zcash_script::script::Code(
            hex::decode(
                "28c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07ba",
            )
            .unwrap(),
        );
        let commitment = pq::Commitment::from_body(&body.0);
        let input = PqInputInfo::from_parts(
            OutPoint::fake(),
            pq::Output::new(value, pq::Scheme::BONSAI, commitment),
            body,
        )
        .unwrap();
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            fee_rule,
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        );
        for (height, actions) in [
            (nu5, PRE_NU8_SINGLE_KEY_PQ_INPUT_ACTIONS),
            (nu8, NU8_SINGLE_KEY_PQ_INPUT_ACTIONS),
        ] {
            let expected_fee = (marginal_fee(&params, height) * actions).unwrap();
            let output = pq::Output::new(
                (value - expected_fee).unwrap(),
                pq::Scheme::BONSAI,
                commitment,
            );
            let result = change_strategy
                .compute_balance::<_, u32>(
                    &params,
                    height.into(),
                    TxVersion::V7,
                    BlockHeight::from_u32(1),
                    &PoolMigrationParams::new(
                        zcash_protocol::zip318::BlockSpacing::UNIFORM,
                        AnchorRetentionInterval::ZIP_318,
                    ),
                    std::slice::from_ref(&input),
                    &[output],
                    &sapling_fees::EmptyBundleView,
                    #[cfg(feature = "orchard")]
                    &orchard_fees::EmptyBundleView,
                    #[cfg(feature = "orchard")]
                    &orchard_fees::EmptyBundleView,
                    None,
                    &all_change_receivers(),
                )
                .unwrap();
            assert!(result.proposed_change().is_empty());
            assert_eq!(result.fee_required(), expected_fee);
        }
    }

    #[test]
    fn change_without_dust() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        );

        // spend a single Sapling note that is sufficient to pay the fee
        let result = change_strategy.compute_balance(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[] as &[TxOut<Zatoshis>],
            &(
                &[TestSaplingInput {
                    note_id: 0,
                    value: Zatoshis::const_from_u64(55000),
                }][..],
                &[SaplingPayment::new(Zatoshis::const_from_u64(40000))][..],
            ),
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::sapling(Zatoshis::const_from_u64(5000), None)] &&
                balance.fee_required() == Zatoshis::const_from_u64(10000)
        );
    }

    #[test]
    fn change_without_dust_multi() {
        let change_strategy = MultiOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
            SplitPolicy::with_min_output_value(
                NonZeroUsize::new(5).unwrap(),
                Zatoshis::const_from_u64(100_0000),
            ),
        );

        {
            // spend a single Sapling note and produce 5 outputs
            let balance = |existing_notes, total| {
                change_strategy.compute_balance(
                    &Network::TestNetwork,
                    Network::TestNetwork
                        .activation_height(NetworkUpgrade::Nu5)
                        .unwrap()
                        .into(),
                    TxVersion::V5,
                    BlockHeight::from_u32(1),
                    &PoolMigrationParams::new(
                        zcash_protocol::zip318::BlockSpacing::UNIFORM,
                        AnchorRetentionInterval::ZIP_318,
                    ),
                    &[] as &[TestTransparentInput],
                    &[] as &[TxOut<Zatoshis>],
                    &(
                        &[TestSaplingInput {
                            note_id: 0,
                            value: Zatoshis::const_from_u64(750_0000),
                        }][..],
                        &[SaplingPayment::new(Zatoshis::const_from_u64(100_0000))][..],
                    ),
                    #[cfg(feature = "orchard")]
                    &orchard_fees::EmptyBundleView,
                    #[cfg(feature = "orchard")]
                    &orchard_fees::EmptyBundleView,
                    None,
                    &AccountMeta::new(
                        Some(PoolMeta::new(existing_notes, total)),
                        None,
                        None,
                        all_change_receivers(),
                    ),
                )
            };

            assert_matches!(
                balance(0, Zatoshis::ZERO),
                Ok(balance) if
                    balance.proposed_change() == [
                        ChangeValue::sapling(Zatoshis::const_from_u64(129_4000), None),
                        ChangeValue::sapling(Zatoshis::const_from_u64(129_4000), None),
                        ChangeValue::sapling(Zatoshis::const_from_u64(129_4000), None),
                        ChangeValue::sapling(Zatoshis::const_from_u64(129_4000), None),
                        ChangeValue::sapling(Zatoshis::const_from_u64(129_4000), None),
                    ] &&
                    balance.fee_required() == Zatoshis::const_from_u64(30000)
            );

            assert_matches!(
                balance(2, Zatoshis::const_from_u64(100_0000)),
                Ok(balance) if
                    balance.proposed_change() == [
                        ChangeValue::sapling(Zatoshis::const_from_u64(216_0000), None),
                        ChangeValue::sapling(Zatoshis::const_from_u64(216_0000), None),
                        ChangeValue::sapling(Zatoshis::const_from_u64(216_0000), None),
                    ] &&
                    balance.fee_required() == Zatoshis::const_from_u64(20000)
            );
        }

        {
            // spend a single Sapling note and produce 4 outputs, as the value of the note isn't
            // sufficient to produce 5
            let result = change_strategy.compute_balance(
                &Network::TestNetwork,
                Network::TestNetwork
                    .activation_height(NetworkUpgrade::Nu5)
                    .unwrap()
                    .into(),
                TxVersion::V5,
                BlockHeight::from_u32(1),
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                &[] as &[TestTransparentInput],
                &[] as &[TxOut<Zatoshis>],
                &(
                    &[TestSaplingInput {
                        note_id: 0,
                        value: Zatoshis::const_from_u64(600_0000),
                    }][..],
                    &[SaplingPayment::new(Zatoshis::const_from_u64(100_0000))][..],
                ),
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                None,
                &AccountMeta::new(
                    Some(PoolMeta::new(0, Zatoshis::ZERO)),
                    Some(PoolMeta::new(0, Zatoshis::ZERO)),
                    None,
                    all_change_receivers(),
                ),
            );

            assert_matches!(
                result,
                Ok(balance) if
                    balance.proposed_change() == [
                        ChangeValue::sapling(Zatoshis::const_from_u64(124_3750), None),
                        ChangeValue::sapling(Zatoshis::const_from_u64(124_3750), None),
                        ChangeValue::sapling(Zatoshis::const_from_u64(124_3750), None),
                        ChangeValue::sapling(Zatoshis::const_from_u64(124_3750), None),
                    ] &&
                    balance.fee_required() == Zatoshis::const_from_u64(25000)
            );
        }

        {
            // spend a single Sapling note and produce no change outputs, as the value of outputs
            // has been requested such that it exactly empties the wallet
            let result = change_strategy.compute_balance(
                &Network::TestNetwork,
                Network::TestNetwork
                    .activation_height(NetworkUpgrade::Nu5)
                    .unwrap()
                    .into(),
                TxVersion::V5,
                BlockHeight::from_u32(1),
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                &[] as &[TestTransparentInput],
                &[] as &[TxOut<Zatoshis>],
                &(
                    &[TestSaplingInput {
                        note_id: 0,
                        value: Zatoshis::const_from_u64(50000),
                    }][..],
                    &[SaplingPayment::new(Zatoshis::const_from_u64(40000))][..],
                ),
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                None,
                // after excluding the inputs we're spending, we have no notes in the wallet
                &AccountMeta::new(
                    Some(PoolMeta::new(0, Zatoshis::ZERO)),
                    Some(PoolMeta::new(0, Zatoshis::ZERO)),
                    None,
                    all_change_receivers(),
                ),
            );

            assert_matches!(
                result,
                Ok(balance) if
                    balance.proposed_change() == [ChangeValue::sapling(Zatoshis::ZERO, None)] &&
                    balance.fee_required() == Zatoshis::const_from_u64(10000)
            );
        }

        {
            // spend a single Sapling note, with insufficient funds to cover the minimum fee.
            let result = change_strategy.compute_balance(
                &Network::TestNetwork,
                Network::TestNetwork
                    .activation_height(NetworkUpgrade::Nu5)
                    .unwrap()
                    .into(),
                TxVersion::V5,
                BlockHeight::from_u32(1),
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                &[] as &[TestTransparentInput],
                &[] as &[TxOut<Zatoshis>],
                &(
                    &[TestSaplingInput {
                        note_id: 0,
                        value: Zatoshis::const_from_u64(50000),
                    }][..],
                    &[SaplingPayment::new(Zatoshis::const_from_u64(40001))][..],
                ),
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                None,
                // after excluding the inputs we're spending, we have no notes in the wallet
                &AccountMeta::new(
                    Some(PoolMeta::new(0, Zatoshis::ZERO)),
                    Some(PoolMeta::new(0, Zatoshis::ZERO)),
                    None,
                    all_change_receivers(),
                ),
            );

            assert_matches!(
                result,
                Err(ChangeError::InsufficientFunds { available, required })
                    if available == Zatoshis::const_from_u64(50000)
                       && required == Zatoshis::const_from_u64(50001)
            );
        }

        {
            // Spend a single Sapling note, creating two output notes that cause the transaction to
            // balance exactly. This will fail, because even though there are enough funds in the
            // wallet for the transaction to go through, and the fee is correct for a two-output
            // transaction, we prohibit this case in order to prevent the transaction recipients
            // from being able to reason about the value of the input note via knowledge that there
            // is no change output.
            let result = change_strategy.compute_balance(
                &Network::TestNetwork,
                Network::TestNetwork
                    .activation_height(NetworkUpgrade::Nu5)
                    .unwrap()
                    .into(),
                TxVersion::V5,
                BlockHeight::from_u32(1),
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                &[] as &[TestTransparentInput],
                &[] as &[TxOut<Zatoshis>],
                &(
                    &[TestSaplingInput {
                        note_id: 0,
                        value: Zatoshis::const_from_u64(50000),
                    }][..],
                    &[
                        SaplingPayment::new(Zatoshis::const_from_u64(30000)),
                        SaplingPayment::new(Zatoshis::const_from_u64(10000)),
                    ][..],
                ),
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                None,
                // after excluding the inputs we're spending, we have no notes in the wallet
                &AccountMeta::new(
                    Some(PoolMeta::new(0, Zatoshis::ZERO)),
                    Some(PoolMeta::new(0, Zatoshis::ZERO)),
                    None,
                    all_change_receivers(),
                ),
            );

            assert_matches!(
                result,
                Err(ChangeError::InsufficientFunds { available, required })
                    if available == Zatoshis::const_from_u64(50000)
                       && required == Zatoshis::const_from_u64(55000)
            );
        }
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn cross_pool_change_without_dust() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Orchard,
            DustOutputPolicy::default(),
        );

        // spend a single Sapling note that is sufficient to pay the fee
        let result = change_strategy.compute_balance(
            &network_through(NetworkUpgrade::Nu6_2),
            LOCAL_ACTIVATION.into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[] as &[TxOut<Zatoshis>],
            &(
                &[TestSaplingInput {
                    note_id: 0,
                    value: Zatoshis::const_from_u64(55000),
                }][..],
                &[] as &[Infallible],
            ),
            &(
                &[] as &[Infallible],
                &[OrchardPayment::new(Zatoshis::const_from_u64(30000))][..],
            ),
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::orchard(Zatoshis::const_from_u64(5000), None)] &&
                balance.fee_required() == Zatoshis::const_from_u64(20000)
        );
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn orchard_v3_change_counts_spends_and_outputs_separately() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Orchard,
            DustOutputPolicy::default(),
        );

        // Under the post-NU6.3 Orchard pool restriction (cross-address transfers
        // disabled), every spend and output occupies its own action: one spend plus a
        // payment and a change output make three logical actions, where the legacy
        // policy would count `max(1, 2) == 2`.
        let result = change_strategy.compute_balance(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu6_3)
                .unwrap()
                .into(),
            TxVersion::V6,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[] as &[TxOut<Zatoshis>],
            &sapling_fees::EmptyBundleView,
            &(
                &[TestOrchardInput {
                    note_id: 0,
                    value: Zatoshis::const_from_u64(80000),
                }][..],
                &[OrchardPayment::new(Zatoshis::const_from_u64(30000))][..],
            ),
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::orchard(Zatoshis::const_from_u64(35000), None)] &&
                balance.fee_required() == Zatoshis::const_from_u64(15000)
        );
    }

    #[test]
    #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
    fn orchard_fallback_change_pool_is_promoted_to_ironwood_after_nu6_3() {
        // A caller that names Orchard as its fallback change pool.
        let change_strategy = MultiOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Orchard,
            DustOutputPolicy::default(),
            SplitPolicy::with_min_output_value(
                NonZeroUsize::new(2).unwrap(),
                Zatoshis::const_from_u64(100_0000),
            ),
        );

        // A single transparent UTXO, shielded to the change pool. The fallback pool only
        // decides where change goes for a transaction whose flows are fully transparent: one
        // with shielded flows infers its change pool from the pool it already uses. So this
        // is the case in which naming Orchard as the fallback can actually direct change
        // into the Orchard pool.
        let transparent_inputs = [TestTransparentInput {
            outpoint: OutPoint::fake(),
            coin: TxOut::new(
                Zatoshis::const_from_u64(63000),
                TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
            ),
        }];
        let transparent_outputs = [TxOut::new(
            Zatoshis::const_from_u64(40000),
            Script::default(),
        )];

        // The shielded views are empty: the transaction has no shielded flows, so the change
        // output the strategy proposes is the only thing that will populate one of them.
        let sapling_view = sapling_fees::EmptyBundleView;
        let orchard_view = orchard_fees::EmptyBundleView;
        let ironwood_view = orchard_fees::EmptyBundleView;

        // This transaction is not one half of a ZIP 320 pair, so it has no ephemeral balance.
        let ephemeral_balance = None;

        // No note counts are known for the account, so the split policy proposes a single
        // change output: the assertions below are about the pool it lands in, not the split.
        let wallet_meta = AccountMeta::new(None, None, None, all_change_receivers());

        // The consensus branches before and after NU6.3.
        let pre_nu6_3_network = network_through(NetworkUpgrade::Nu6_2);
        let post_nu6_3_network = network_through(NetworkUpgrade::Nu6_3);
        let target_height = TargetHeight::from(LOCAL_ACTIVATION);

        // Before NU6.3, value may freely enter the Orchard pool, so the fallback is honoured
        // as given and the change is returned to Orchard.
        let pre_nu6_3_balance = change_strategy.compute_balance::<_, Infallible>(
            &pre_nu6_3_network,
            target_height,
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &transparent_inputs,
            &transparent_outputs,
            &sapling_view,
            &orchard_view,
            &ironwood_view,
            ephemeral_balance,
            &wallet_meta,
        );

        assert_matches!(
            pre_nu6_3_balance,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::orchard(Zatoshis::const_from_u64(8000), None)] &&
                balance.fee_required() == Zatoshis::const_from_u64(15000)
        );

        // After NU6.3, the Orchard turnstile forbids value from entering the Orchard pool.
        // This transaction spends no Orchard notes, so no amount of change may return to
        // Orchard; the strategy promotes the Orchard fallback to Ironwood rather than
        // proposing change that consensus would reject. The fee is unchanged: the change
        // output is charged to the Ironwood bundle instead of the Orchard one, and each pads
        // to the same two-action floor.
        let post_nu6_3_balance = change_strategy.compute_balance::<_, Infallible>(
            &post_nu6_3_network,
            target_height,
            TxVersion::V6,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &transparent_inputs,
            &transparent_outputs,
            &sapling_view,
            &orchard_view,
            &ironwood_view,
            ephemeral_balance,
            &wallet_meta,
        );

        assert_matches!(
            post_nu6_3_balance,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::ironwood(Zatoshis::const_from_u64(8000), None)] &&
                balance.fee_required() == Zatoshis::const_from_u64(15000)
        );
    }

    /// The change strategy records the forms it charged the fee against, so the builder can
    /// reproduce that action count. The Ironwood bundle of a canonical crossing has no padding;
    /// that of a payment one zatoshi off the denomination grid has.
    #[test]
    #[cfg(feature = "orchard")]
    fn the_change_strategy_records_the_forms_it_costed() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Orchard,
            DustOutputPolicy::default(),
        );
        let zip318 = PoolMigrationParams::new(
            zcash_protocol::zip318::BlockSpacing::UNIFORM,
            AnchorRetentionInterval::ZIP_318,
        );
        let interval = AnchorBucketInterval::ZIP_318;
        let network = network_through(NetworkUpgrade::Nu6_3);

        // An anchor ON the grid, as a canonical crossing requires.
        let anchor = zcash_protocol::zip318::AnchorGrid::new(
            interval,
            zcash_protocol::zip318::BlockSpacing::UNIFORM,
        )
        .boundary_at_or_below(BlockHeight::from_u32(2_000_000));
        let height = TargetHeight::from(BlockHeight::from_u32(u32::from(anchor) + 10));

        // One Orchard input, large enough that its change stays in Orchard rather than being
        // promoted to Ironwood by the turnstile rule.
        let orchard_inputs = [TestOrchardInput {
            note_id: 0,
            value: Zatoshis::const_from_u64(10_000_000),
        }];
        let orchard_view = (&orchard_inputs[..], &[] as &[Infallible]);
        let sapling_view = (&[] as &[Infallible], &[] as &[Infallible]);

        let recorded_for = |value: Zatoshis| {
            let ironwood_outputs = [OrchardPayment::new(value)];
            let ironwood_view = (&[] as &[Infallible], &ironwood_outputs[..]);
            change_strategy
                .compute_balance::<_, u32>(
                    &network,
                    height,
                    TxVersion::suggested_for_height(&network, BlockHeight::from(height)),
                    anchor,
                    &zip318,
                    &[] as &[TestTransparentInput],
                    &[] as &[TxOut<Zatoshis>],
                    &sapling_view,
                    &orchard_view,
                    &ironwood_view,
                    None,
                    &all_change_receivers(),
                )
                .expect("the input covers the payment and its fee")
                .bundle_forms()
        };

        assert_eq!(
            recorded_for(MAX_RESIDUAL_VALUE).ironwood(),
            ActionBundleForm::UNPADDED
        );
        assert_eq!(
            recorded_for((MAX_RESIDUAL_VALUE + Zatoshis::const_from_u64(1)).unwrap()).ironwood(),
            ActionBundleForm::DEFAULT
        );
    }

    /// The values that a transaction spends and pays in each pool. The coins and notes that the
    /// transaction spends are worth more than its payments and its fee.
    #[cfg(feature = "orchard")]
    #[derive(Clone, Debug)]
    struct Flows {
        sapling_spends: Vec<Zatoshis>,
        orchard_spends: Vec<Zatoshis>,
        ironwood_spends: Vec<Zatoshis>,
        sapling_payments: Vec<Zatoshis>,
        orchard_payments: Vec<Zatoshis>,
        ironwood_payments: Vec<Zatoshis>,
        /// The values of P2PKH coins.
        transparent_spends: Vec<Zatoshis>,
        /// The values of payments to P2PKH addresses.
        transparent_payments: Vec<Zatoshis>,
        /// The value of the ephemeral output, if the transaction is the first one of a ZIP 320
        /// pair.
        ephemeral_output: Option<Zatoshis>,
        anchor: BlockHeight,
    }

    #[cfg(feature = "orchard")]
    impl Flows {
        /// The flows of a transaction that spends nothing and pays nothing.
        const NONE: Self = Flows {
            sapling_spends: vec![],
            orchard_spends: vec![],
            ironwood_spends: vec![],
            sapling_payments: vec![],
            orchard_payments: vec![],
            ironwood_payments: vec![],
            transparent_spends: vec![],
            transparent_payments: vec![],
            ephemeral_output: None,
            anchor: LOCAL_ACTIVATION,
        };

        /// Computes the balance of a transaction with these flows at [`LOCAL_ACTIVATION`], under
        /// the strategy that returns a single change output.
        fn balance(&self, network: &LocalNetwork) -> TransactionBalance {
            let strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
                Zip317FeeRule::standard(),
                None,
                ShieldedPool::Orchard,
                DustOutputPolicy::default(),
            );
            self.balance_under(network, &strategy, &all_change_receivers())
        }

        /// Returns the transparent inputs.
        fn transparent_inputs(&self) -> Vec<TestTransparentInput> {
            let coins = self.transparent_spends.iter();
            coins
                .map(|value| TestTransparentInput {
                    outpoint: OutPoint::fake(),
                    coin: p2pkh_output(*value),
                })
                .collect()
        }

        /// Returns the outputs that pay the transparent payments.
        fn transparent_outputs(&self) -> Vec<TxOut<Zatoshis>> {
            let payments = self.transparent_payments.iter();
            payments.map(|value| p2pkh_output(*value)).collect()
        }

        /// Computes the balance of a transaction with these flows at [`LOCAL_ACTIVATION`].
        fn balance_under<S: ChangeStrategy<Error = Zip317FeeError>>(
            &self,
            network: &LocalNetwork,
            strategy: &S,
            wallet_meta: &S::AccountMetaT,
        ) -> TransactionBalance {
            let sapling_inputs = self
                .sapling_spends
                .iter()
                .map(|value| TestSaplingInput {
                    note_id: 0,
                    value: *value,
                })
                .collect::<Vec<_>>();
            let action_inputs = |spends: &[Zatoshis]| {
                spends
                    .iter()
                    .map(|value| TestOrchardInput {
                        note_id: 0,
                        value: *value,
                    })
                    .collect::<Vec<_>>()
            };
            let orchard_inputs = action_inputs(&self.orchard_spends);
            let ironwood_inputs = action_inputs(&self.ironwood_spends);
            strategy
                .compute_balance::<_, u32>(
                    network,
                    LOCAL_ACTIVATION.into(),
                    TxVersion::suggested_for_height(network, LOCAL_ACTIVATION),
                    self.anchor,
                    &PoolMigrationParams::new(
                        zcash_protocol::zip318::BlockSpacing::UNIFORM,
                        AnchorRetentionInterval::ZIP_318,
                    ),
                    &self.transparent_inputs(),
                    &self.transparent_outputs(),
                    &(&sapling_inputs[..], &self.sapling_payments[..]),
                    &(&orchard_inputs[..], &self.orchard_payments[..]),
                    &(&ironwood_inputs[..], &self.ironwood_payments[..]),
                    self.ephemeral_output.map(EphemeralBalance::Output),
                    wallet_meta,
                )
                .expect("the spends cover the payments and the fee")
        }

        /// Returns the ZIP 317 fee of a transaction that has these flows and the outputs of
        /// `balance`, and whose shielded bundles have the forms of `balance`.
        fn fee_of_forms(&self, network: &LocalNetwork, balance: &TransactionBalance) -> Zatoshis {
            let contents = |spends: &[Zatoshis], payments: &[Zatoshis], pool| {
                let change = balance
                    .proposed_change()
                    .iter()
                    .filter(|change| change.output_pool() == pool)
                    .count();
                BundleContents::new(spends.len(), payments.len() + change)
            };
            let sapling = contents(
                &self.sapling_spends,
                &self.sapling_payments,
                PoolType::SAPLING,
            );
            let orchard = contents(
                &self.orchard_spends,
                &self.orchard_payments,
                PoolType::ORCHARD,
            );
            let ironwood = contents(
                &self.ironwood_spends,
                &self.ironwood_payments,
                PoolType::IRONWOOD,
            );
            let contents = ShieldedContents::EMPTY
                .with_sapling(sapling)
                .with_orchard(orchard)
                .with_ironwood(ironwood);
            let branch_id = BranchId::for_height(network, LOCAL_ACTIVATION);
            let counts = balance
                .bundle_forms()
                .shielded_counts(branch_id, &contents)
                .expect("the consensus branch supports the pools of the flows");
            let version = TxVersion::suggested_for_height(network, LOCAL_ACTIVATION);
            let transparent_inputs = self.transparent_inputs();
            let input_sizes = transparent_inputs
                .iter()
                .map(|input| input.serialized_size(version));
            // The ephemeral output and the transparent change pay P2PKH addresses.
            let change_sizes = balance
                .proposed_change()
                .iter()
                .filter(|change| change.output_pool() == PoolType::LEGACY_TRANSPARENT)
                .map(|_| P2PKH_STANDARD_OUTPUT_SIZE);
            let transparent_outputs = self.transparent_outputs();
            let output_sizes = transparent_outputs
                .iter()
                .map(|output| output.serialized_size())
                .chain(change_sizes);
            Zip317FeeRule::standard()
                .fee_required(
                    network,
                    LOCAL_ACTIVATION,
                    input_sizes,
                    output_sizes,
                    counts.sapling_spends(),
                    counts.sapling_outputs(),
                    counts.orchard_actions(),
                    counts.ironwood_actions(),
                )
                .expect("the fee of a few notes is a valid amount")
        }

        /// Returns whether the flows have the shape of a ZIP 318 migration transfer, for some
        /// change.
        fn can_be_canonical_crossing(&self) -> bool {
            self.orchard_spends.len() == 1
                && self.ironwood_spends.is_empty()
                && matches!(self.ironwood_payments[..], [v] if is_canonical_denomination(v))
                && self.ephemeral_output.is_none()
                && anchor_grid().is_boundary(self.anchor)
        }
    }

    /// Returns an output of the given value to a P2PKH address.
    #[cfg(feature = "orchard")]
    fn p2pkh_output(value: Zatoshis) -> TxOut<Zatoshis> {
        let address = TransparentAddress::PublicKeyHash([0; 20]);
        TxOut::new(value, address.script().into())
    }

    /// Returns the grid of anchors of ZIP 318 migration transfers.
    #[cfg(feature = "orchard")]
    fn anchor_grid() -> zcash_protocol::zip318::AnchorGrid {
        zcash_protocol::zip318::AnchorGrid::new(
            AnchorBucketInterval::ZIP_318,
            zcash_protocol::zip318::BlockSpacing::UNIFORM,
        )
    }

    /// Generates an anchor height, often on the grid of ZIP 318.
    #[cfg(feature = "orchard")]
    fn arb_anchor() -> impl Strategy<Value = BlockHeight> {
        const MAX_ANCHOR: u32 = 1_000_000;
        let arb_height = (1_000..MAX_ANCHOR).prop_map(BlockHeight::from_u32);
        (arb_height, any::<bool>()).prop_map(|(height, on_grid)| {
            if on_grid {
                anchor_grid().boundary_at_or_below(height)
            } else {
                height
            }
        })
    }

    /// Generates payments of a pool, often of one canonical denomination of ZIP 318.
    #[cfg(feature = "orchard")]
    fn arb_payments() -> impl Strategy<Value = Vec<Zatoshis>> {
        let canonical = select(vec![
            MAX_RESIDUAL_VALUE,
            (MAX_RESIDUAL_VALUE * 2u64).unwrap(),
        ]);
        let arb_value = (1..=COIN / 10).prop_map(Zatoshis::const_from_u64);
        prop_oneof![
            canonical.prop_map(|value| vec![value]),
            vec(arb_value, 0..3),
        ]
    }

    /// Generates a value below the marginal fee before NU7, which is the default dust threshold.
    #[cfg(feature = "orchard")]
    fn arb_dust() -> impl Strategy<Value = Zatoshis> {
        let network = network_through(NetworkUpgrade::Nu6_3);
        let threshold = marginal_fee(&network, LOCAL_ACTIVATION);
        (1..u64::from(threshold)).prop_map(Zatoshis::const_from_u64)
    }

    /// Generates the value of an ephemeral output, if there is one.
    #[cfg(feature = "orchard")]
    fn arb_ephemeral_output() -> impl Strategy<Value = Option<Zatoshis>> {
        let arb_value = (1..=COIN / 10).prop_map(Zatoshis::const_from_u64);
        // Without the feature, a transaction cannot have an ephemeral output.
        option::of(arb_value)
            .prop_map(|value| value.filter(|_| cfg!(feature = "transparent-inputs")))
    }

    /// Generates the spends of a pool. One coin or note is worth more than all payments and the
    /// fee.
    #[cfg(feature = "orchard")]
    fn arb_spends() -> impl Strategy<Value = Vec<Zatoshis>> {
        let arb_value = (COIN..10 * COIN).prop_map(Zatoshis::const_from_u64);
        vec(arb_value, 0..3)
    }

    /// Generates flows for [`network_through`] the given upgrade, NU6.2 or NU6.3. A payment to an
    /// Orchard receiver is in the Ironwood pool from NU6.3, and in the Orchard pool before.
    #[cfg(feature = "orchard")]
    fn arb_flows(upgrade: NetworkUpgrade) -> impl Strategy<Value = Flows> {
        let ironwood_active = upgrade == NetworkUpgrade::Nu6_3;
        (
            [arb_spends(), arb_spends(), arb_spends()],
            [arb_payments(), arb_payments()],
            (arb_spends(), arb_payments(), arb_ephemeral_output()),
            arb_anchor(),
        )
            .prop_filter("the transaction has an input", move |flows| {
                let ([sapling, orchard, ironwood], _, (transparent, _, _), _) = flows;
                !sapling.is_empty()
                    || !orchard.is_empty()
                    || !transparent.is_empty()
                    || (ironwood_active && !ironwood.is_empty())
            })
            .prop_map(move |(spends, payments, transparent, anchor)| {
                let (transparent_spends, transparent_payments, ephemeral_output) = transparent;
                let [sapling_spends, orchard_spends, ironwood_spends] = spends;
                let [sapling_payments, action_payments] = payments;
                let (orchard_payments, ironwood_payments) = if ironwood_active {
                    (vec![], action_payments)
                } else {
                    (action_payments, vec![])
                };
                Flows {
                    sapling_spends,
                    orchard_spends,
                    ironwood_spends: if ironwood_active {
                        ironwood_spends
                    } else {
                        vec![]
                    },
                    sapling_payments,
                    orchard_payments,
                    ironwood_payments,
                    transparent_spends,
                    transparent_payments,
                    ephemeral_output,
                    anchor,
                }
            })
    }

    /// Generates the flows of a canonical crossing.
    #[cfg(feature = "orchard")]
    fn arb_canonical_crossing() -> impl Strategy<Value = Flows> {
        let arb_denomination = (1..=3u64, 0..=2u32).prop_map(|(significand, exponent)| {
            // The significands of the denominations are 1, 2 and 5.
            let significand = if significand == 3 { 5 } else { significand };
            (MAX_RESIDUAL_VALUE * (significand * 10u64.pow(exponent))).unwrap()
        });
        // The note is worth more than the largest payment and the fee.
        let arb_note_value = (6 * COIN..100 * COIN).prop_map(Zatoshis::const_from_u64);
        (arb_note_value, arb_denomination, arb_anchor()).prop_map(|(note, payment, height)| Flows {
            orchard_spends: vec![note],
            ironwood_payments: vec![payment],
            anchor: anchor_grid().boundary_at_or_below(height),
            ..Flows::NONE
        })
    }

    /// Generates the flows of a canonical crossing, and an ephemeral output beside them.
    #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
    fn arb_crossing_with_ephemeral_output() -> impl Strategy<Value = Flows> {
        let arb_value = (1..=COIN / 10).prop_map(Zatoshis::const_from_u64);
        (arb_canonical_crossing(), arb_value).prop_map(|(crossing, value)| Flows {
            ephemeral_output: Some(value),
            ..crossing
        })
    }

    /// Generates a network before or from NU6.3, and flows at [`LOCAL_ACTIVATION`] on it. The flows
    /// are often those of a canonical crossing, or those of a canonical crossing and an ephemeral
    /// output.
    #[cfg(feature = "orchard")]
    fn arb_network_and_flows() -> impl Strategy<Value = (LocalNetwork, Flows)> {
        let nu6_2 = network_through(NetworkUpgrade::Nu6_2);
        let nu6_3 = network_through(NetworkUpgrade::Nu6_3);
        let arb_nu6_3_flows = prop_oneof![
            2 => arb_flows(NetworkUpgrade::Nu6_3),
            1 => arb_canonical_crossing(),
        ];
        #[cfg(feature = "transparent-inputs")]
        let arb_nu6_3_flows = prop_oneof![
            3 => arb_nu6_3_flows,
            1 => arb_crossing_with_ephemeral_output(),
        ];
        prop_oneof![
            (Just(nu6_2), arb_flows(NetworkUpgrade::Nu6_2)),
            (Just(nu6_3), arb_nu6_3_flows),
        ]
    }

    #[cfg(feature = "orchard")]
    proptest! {
        #[test]
        fn the_fee_is_the_fee_of_the_recorded_forms(
            (network, flows) in arb_network_and_flows(),
        ) {
            let balance = flows.balance(&network);
            let exp_fee = flows.fee_of_forms(&network, &balance);

            prop_assert_eq!(balance.fee_required(), exp_fee);
        }

        /// The change is above the dust threshold, and the strategy splits it into at most the
        /// target number of outputs.
        #[test]
        fn the_fee_of_split_change_is_the_fee_of_the_recorded_forms(
            (network, flows) in arb_network_and_flows(),
            target_count in 1..6usize,
            min_output_value in (1..10 * COIN).prop_map(Zatoshis::const_from_u64),
            note_count in option::of(0..6usize),
            has_memo in any::<bool>(),
            returns_transparent_change in any::<bool>(),
        ) {
            let strategy = MultiOutputChangeStrategy::<_, MockWalletDb>::new(
                Zip317FeeRule::standard(),
                has_memo.then(MemoBytes::empty),
                ShieldedPool::Orchard,
                DustOutputPolicy::default(),
                SplitPolicy::with_min_output_value(
                    NonZeroUsize::new(target_count).unwrap(),
                    min_output_value,
                ),
            );
            #[cfg(feature = "transparent-inputs")]
            let strategy = if returns_transparent_change {
                let policy = TransparentChangePolicy::TransparentChangeFromTransparentInputs;
                strategy.with_transparent_change_policy(policy)
            } else {
                strategy
            };
            #[cfg(not(feature = "transparent-inputs"))]
            let _ = returns_transparent_change;
            let notes = note_count.map(|count| PoolMeta::new(count, Zatoshis::ZERO));
            let wallet_meta = AccountMeta::new(notes, None, None, all_change_receivers());

            let balance = flows.balance_under(&network, &strategy, &wallet_meta);
            let exp_fee = flows.fee_of_forms(&network, &balance);

            prop_assert_eq!(balance.fee_required(), exp_fee);
        }

        /// The change is zero, or dust.
        #[test]
        fn the_fee_with_dust_change_is_the_fee_of_the_recorded_forms(
            payment in (1..=COIN).prop_map(Zatoshis::const_from_u64),
            change in prop_oneof![Just(Zatoshis::ZERO), arb_dust()],
        ) {
            let network = network_through(NetworkUpgrade::Nu6_3);
            // One Sapling spend, and the outputs of the payment and of the change.
            let exp_fee = minimum_fee(&network, LOCAL_ACTIVATION);
            let note_value = (payment + exp_fee).and_then(|value| value + change).unwrap();
            let flows = Flows {
                sapling_spends: vec![note_value],
                sapling_payments: vec![payment],
                ..Flows::NONE
            };
            let strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
                Zip317FeeRule::standard(),
                None,
                ShieldedPool::Orchard,
                DustOutputPolicy::new(DustAction::AllowDustChange, None),
            );

            let balance = flows.balance_under(&network, &strategy, &all_change_receivers());

            prop_assert_eq!(balance.proposed_change(), [ChangeValue::sapling(change, None)]);
            prop_assert_eq!(balance.fee_required(), exp_fee);
            prop_assert_eq!(flows.fee_of_forms(&network, &balance), exp_fee);
        }

        #[cfg(feature = "transparent-inputs")]
        #[test]
        fn the_fee_without_change_is_the_fee_of_the_recorded_forms(
            payment in (1..=COIN).prop_map(Zatoshis::const_from_u64),
        ) {
            let network = network_through(NetworkUpgrade::Nu6_3);
            // One transparent input, and the output of the payment.
            let exp_fee = minimum_fee(&network, LOCAL_ACTIVATION);
            let flows = Flows {
                transparent_spends: vec![(payment + exp_fee).unwrap()],
                transparent_payments: vec![payment],
                ..Flows::NONE
            };

            let balance = flows.balance(&network);

            prop_assert!(balance.proposed_change().is_empty());
            prop_assert_eq!(balance.fee_required(), exp_fee);
            prop_assert_eq!(flows.fee_of_forms(&network, &balance), exp_fee);
        }

        /// A ZIP 318 migration transfer has no transparent output.
        #[cfg(feature = "transparent-inputs")]
        #[test]
        fn a_canonical_crossing_with_an_ephemeral_output_pays_for_the_default_forms(
            flows in arb_crossing_with_ephemeral_output(),
        ) {
            let network = network_through(NetworkUpgrade::Nu6_3);
            // The bundles of the Orchard spend and its change, and of the Ironwood payment.
            let exp_counts = BundleForms::DEFAULT
                .shielded_counts(
                    BranchId::Nu6_3,
                    &ShieldedContents::EMPTY
                        .with_orchard(BundleContents::new(1, 1))
                        .with_ironwood(BundleContents::new(0, 1)),
                )
                .unwrap();
            let exp_fee = Zip317FeeRule::standard()
                .fee_required(
                    &network,
                    LOCAL_ACTIVATION,
                    [],
                    [P2PKH_STANDARD_OUTPUT_SIZE],
                    exp_counts.sapling_spends(),
                    exp_counts.sapling_outputs(),
                    exp_counts.orchard_actions(),
                    exp_counts.ironwood_actions(),
                )
                .unwrap();

            let balance = flows.balance(&network);

            prop_assert_eq!(balance.bundle_forms(), BundleForms::DEFAULT);
            prop_assert_eq!(balance.fee_required(), exp_fee);
        }

        #[test]
        fn a_transaction_that_is_not_a_canonical_crossing_records_the_default_forms(
            (network, flows) in arb_network_and_flows()
                .prop_filter("the flows are not those of a canonical crossing", |(_, flows)| {
                    !flows.can_be_canonical_crossing()
                }),
        ) {
            let balance = flows.balance(&network);

            prop_assert_eq!(balance.bundle_forms(), BundleForms::DEFAULT);
        }

        #[test]
        fn a_canonical_crossing_records_an_ironwood_bundle_without_padding(
            flows in arb_canonical_crossing(),
        ) {
            let network = network_through(NetworkUpgrade::Nu6_3);
            let exp_forms = BundleForms::new(
                BundleForms::DEFAULT.sapling(),
                ActionBundleForm::DEFAULT,
                ActionBundleForm::UNPADDED,
            );
            let exp_fee = canonical_crossing_fee(&network, LOCAL_ACTIVATION).unwrap();

            let balance = flows.balance(&network);

            prop_assert_eq!(balance.bundle_forms(), exp_forms);
            prop_assert_eq!(balance.fee_required(), exp_fee);
            prop_assert_eq!(flows.fee_of_forms(&network, &balance), exp_fee);
        }
    }

    /// If the strategy drops its change outputs as dust and adds their value to the fee, the balance
    /// records the forms that the fee was computed from: those of the transaction with the change
    /// outputs. Without these outputs, the flows of this test are those of a canonical crossing. With
    /// them, they are not, and the forms are the default forms.
    ///
    /// A proposal with this balance cannot be built, because the transaction builder accepts no fee
    /// above the fee of the fee rule. The test is only about the pairing of the fee and the forms.
    #[test]
    #[cfg(feature = "orchard")]
    fn change_dropped_as_dust_leaves_the_forms_that_the_fee_was_computed_from() {
        /// The value of the payment, a canonical denomination of ZIP 318.
        const PAYMENT: Zatoshis = MAX_RESIDUAL_VALUE;
        /// The value of the spent note above the payment: enough for the fee with the change
        /// outputs, and for change below the dust threshold.
        const SURPLUS: Zatoshis = Zatoshis::const_from_u64(27_000);
        /// The number of change outputs that the split policy asks for.
        const TARGET_CHANGE_OUTPUTS: usize = 2;
        /// The least value of a change output that the split policy allows, below the dust.
        const MIN_SPLIT_VALUE: Zatoshis = Zatoshis::const_from_u64(100);
        /// The height from which the test takes an anchor on the grid of ZIP 318.
        const ANCHOR_REFERENCE: BlockHeight = BlockHeight::from_u32(500_000);

        let network = network_through(NetworkUpgrade::Nu6_3);
        let flows = Flows {
            orchard_spends: vec![(PAYMENT + SURPLUS).unwrap()],
            ironwood_payments: vec![PAYMENT],
            anchor: anchor_grid().boundary_at_or_below(ANCHOR_REFERENCE),
            ..Flows::NONE
        };
        assert!(flows.can_be_canonical_crossing());
        let strategy = MultiOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Orchard,
            DustOutputPolicy::new(DustAction::AddDustToFee, None),
            SplitPolicy::with_min_output_value(
                NonZeroUsize::new(TARGET_CHANGE_OUTPUTS).unwrap(),
                MIN_SPLIT_VALUE,
            ),
        );
        let no_notes = || Some(PoolMeta::new(0, Zatoshis::ZERO));
        let wallet_meta =
            AccountMeta::new(no_notes(), no_notes(), no_notes(), all_change_receivers());
        // The bundles of the transaction with the change outputs, in the default forms.
        let orchard = BundleContents::new(flows.orchard_spends.len(), TARGET_CHANGE_OUTPUTS);
        let ironwood = BundleContents::new(0, flows.ironwood_payments.len());
        let contents = ShieldedContents::EMPTY
            .with_orchard(orchard)
            .with_ironwood(ironwood);
        let counts = BundleForms::DEFAULT
            .shielded_counts(BranchId::Nu6_3, &contents)
            .unwrap();
        let fee_with_change = Zip317FeeRule::standard()
            .fee_required(
                &network,
                LOCAL_ACTIVATION,
                [],
                [],
                counts.sapling_spends(),
                counts.sapling_outputs(),
                counts.orchard_actions(),
                counts.ironwood_actions(),
            )
            .unwrap();
        let dust = (SURPLUS - fee_with_change).unwrap();
        assert!(dust.is_positive() && dust < marginal_fee(&network, LOCAL_ACTIVATION));
        let exp_fee = (fee_with_change + dust).unwrap();

        let balance = flows.balance_under(&network, &strategy, &wallet_meta);

        assert!(balance.proposed_change().is_empty());
        assert_eq!(balance.bundle_forms(), BundleForms::DEFAULT);
        assert_eq!(balance.fee_required(), exp_fee);
    }

    /// A canonical crossing whose note leaves dust over the canonical fee in effect at the target
    /// height keeps the canonical shape and fee under `AllowDustChange`, with the dust as its one
    /// Orchard change output; the default policy rejects that change.
    #[test]
    #[cfg(feature = "orchard")]
    fn canonical_crossing_keeps_dust_change_under_allow_dust_change() {
        /// Change below the marginal fee on both sides of the fee reduction.
        const DUST_CHANGE: Zatoshis = Zatoshis::const_from_u64(500);

        let net = nu7_activating_network();
        let reduction_height = fee_reduction_height(&net);
        let zip318 = PoolMigrationParams::new(
            zcash_protocol::zip318::BlockSpacing::UNIFORM,
            AnchorRetentionInterval::ZIP_318,
        );
        let sapling_view = (&[] as &[Infallible], &[] as &[Infallible]);
        let ironwood_outputs = [OrchardPayment::new(MAX_RESIDUAL_VALUE)];
        let ironwood_view = (&[] as &[Infallible], &ironwood_outputs[..]);
        let strategy = |dust_output_policy| {
            SingleOutputChangeStrategy::<_, MockWalletDb>::new(
                Zip317FeeRule::standard(),
                None,
                ShieldedPool::Orchard,
                dust_output_policy,
            )
        };

        for target_height in [reduction_height - 1, reduction_height] {
            assert!(DUST_CHANGE < marginal_fee(&net, target_height));
            let canonical_fee = canonical_crossing_fee(&net, target_height)
                .expect("the canonical shape is a valid input to the ZIP 317 rule");
            let anchor = zcash_protocol::zip318::AnchorGrid::new(
                AnchorBucketInterval::ZIP_318,
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
            )
            .boundary_at_or_below(target_height - 1);
            let orchard_inputs = [TestOrchardInput {
                note_id: 0,
                value: (MAX_RESIDUAL_VALUE + canonical_fee)
                    .and_then(|v| v + DUST_CHANGE)
                    .unwrap(),
            }];
            let orchard_view = (&orchard_inputs[..], &[] as &[Infallible]);
            let balance_under = |dust_output_policy| {
                strategy(dust_output_policy).compute_balance::<_, u32>(
                    &net,
                    target_height.into(),
                    TxVersion::suggested_for_height(&net, target_height),
                    anchor,
                    &zip318,
                    &[] as &[TestTransparentInput],
                    &[] as &[TxOut<Zatoshis>],
                    &sapling_view,
                    &orchard_view,
                    &ironwood_view,
                    None,
                    &all_change_receivers(),
                )
            };

            assert_matches!(
                balance_under(DustOutputPolicy::default()),
                Err(ChangeError::InsufficientFunds { .. }),
                "change of {DUST_CHANGE:?} at {target_height:?} should be dust",
            );
            assert_matches!(
                balance_under(DustOutputPolicy::new(DustAction::AllowDustChange, None)),
                Ok(balance) if
                    balance.proposed_change() == [ChangeValue::orchard(DUST_CHANGE, None)] &&
                    balance.fee_required() == canonical_fee &&
                    balance.bundle_forms().ironwood() == ActionBundleForm::UNPADDED,
                "at {target_height:?} the crossing should stay canonical with dust change",
            );
        }
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn ironwood_outputs_are_charged_actions() {
        // V6 transactions carry a separate Ironwood bundle, so a populated
        // Ironwood view must contribute its own actions to the fee rather than
        // being treated as zero. Compare two otherwise-identical balances that
        // differ only by the presence of an Ironwood output. Each spends more Orchard value than
        // its change, so the change stays in the Orchard pool.
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Orchard,
            DustOutputPolicy::default(),
        );

        let network = network_through(NetworkUpgrade::Nu6_3);
        let height = TargetHeight::from(LOCAL_ACTIVATION);
        let sapling_inputs = [TestSaplingInput {
            note_id: 0,
            value: Zatoshis::const_from_u64(10000),
        }];
        let orchard_inputs = [TestOrchardInput {
            note_id: 1,
            value: Zatoshis::const_from_u64(100000),
        }];
        let ironwood_outputs = [OrchardPayment::new(Zatoshis::const_from_u64(30000))];
        let sapling_view = (&sapling_inputs[..], &[] as &[Infallible]);
        let orchard_view = (&orchard_inputs[..], &[] as &[Infallible]);

        let without_ironwood = change_strategy
            .compute_balance(
                &network,
                height,
                TxVersion::suggested_for_height(&network, BlockHeight::from(height)),
                BlockHeight::from_u32(1),
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                &[] as &[TestTransparentInput],
                &[] as &[TxOut<Zatoshis>],
                &sapling_view,
                &orchard_view,
                &orchard_fees::EmptyBundleView,
                None,
                &all_change_receivers(),
            )
            .unwrap();

        let with_ironwood = change_strategy
            .compute_balance(
                &network,
                height,
                TxVersion::suggested_for_height(&network, BlockHeight::from(height)),
                BlockHeight::from_u32(1),
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                &[] as &[TestTransparentInput],
                &[] as &[TxOut<Zatoshis>],
                &sapling_view,
                &orchard_view,
                &(&[] as &[Infallible], &ironwood_outputs[..]),
                None,
                &all_change_receivers(),
            )
            .unwrap();

        // The change of both balances is one Orchard output, so the numbers of actions of the two
        // transactions differ only in the Ironwood bundle.
        let change_pools = |balance: &TransactionBalance| {
            balance
                .proposed_change()
                .iter()
                .map(|change| change.output_pool())
                .collect::<Vec<_>>()
        };
        assert_eq!(change_pools(&without_ironwood), [PoolType::ORCHARD]);
        assert_eq!(change_pools(&with_ironwood), [PoolType::ORCHARD]);

        // With default padding, each shielded bundle in use has at least 2 logical actions.
        // Without an Ironwood bundle: sapling (2) + orchard (spend + change) = 4 actions; with
        // an Ironwood output: + ironwood (2) = 6 actions. At 5000 zat/action that
        // is 20000 vs 30000.
        assert_eq!(
            without_ironwood.fee_required(),
            Zatoshis::const_from_u64(20000)
        );
        assert_eq!(
            with_ironwood.fee_required(),
            Zatoshis::const_from_u64(30000)
        );
    }

    #[test]
    fn change_with_transparent_payments_implicitly_allowing_zero_change() {
        change_with_transparent_payments(DustOutputPolicy::default())
    }

    #[test]
    fn change_with_transparent_payments_explicitly_allowing_zero_change() {
        change_with_transparent_payments(DustOutputPolicy::new(
            DustAction::AllowDustChange,
            Some(Zatoshis::ZERO),
        ))
    }

    fn change_with_transparent_payments(dust_output_policy: DustOutputPolicy) {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            dust_output_policy,
        );

        // spend a single Sapling note that is sufficient to pay the fee
        let result = change_strategy.compute_balance(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[TxOut::new(
                Zatoshis::const_from_u64(40000),
                Script::default(),
            )],
            &(
                &[TestSaplingInput {
                    note_id: 0,
                    value: Zatoshis::const_from_u64(55000),
                }][..],
                &[] as &[Infallible],
            ),
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::sapling(Zatoshis::ZERO, None)]
                && balance.fee_required() == Zatoshis::const_from_u64(15000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn change_fully_transparent_no_change() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        );

        // Spend a single transparent UTXO that is exactly sufficient to pay the fee.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[TestTransparentInput {
                outpoint: OutPoint::fake(),
                coin: TxOut::new(
                    Zatoshis::const_from_u64(50000),
                    TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                ),
            }],
            &[TxOut::new(
                Zatoshis::const_from_u64(40000),
                Script::default(),
            )],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change().is_empty() &&
                balance.fee_required() == Zatoshis::const_from_u64(10000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn change_transparent_flows_with_shielded_change() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        );

        // Spend a single transparent UTXO that is sufficient to pay the fee.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[TestTransparentInput {
                outpoint: OutPoint::fake(),
                coin: TxOut::new(
                    Zatoshis::const_from_u64(63000),
                    TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                ),
            }],
            &[TxOut::new(
                Zatoshis::const_from_u64(40000),
                Script::default(),
            )],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::sapling(Zatoshis::const_from_u64(8000), None)] &&
                balance.fee_required() == Zatoshis::const_from_u64(15000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn change_transparent_flows_with_shielded_dust_change() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::new(
                DustAction::AllowDustChange,
                Some(Zatoshis::const_from_u64(1000)),
            ),
        );

        // Spend a single transparent UTXO that is sufficient to pay the fee.
        // The change will go to the fallback shielded change pool even though all inputs
        // and payments are transparent, and even though the change amount (1000) would
        // normally be considered dust, because we set the dust policy to allow that.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[TestTransparentInput {
                outpoint: OutPoint::fake(),
                coin: TxOut::new(
                    Zatoshis::const_from_u64(56000),
                    TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                ),
            }],
            &[TxOut::new(
                Zatoshis::const_from_u64(40000),
                Script::default(),
            )],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::sapling(Zatoshis::const_from_u64(1000), None)] &&
                balance.fee_required() == Zatoshis::const_from_u64(15000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn transparent_change_from_transparent_inputs() {
        let input_value = Zatoshis::const_from_u64(63000);
        let payment_value = Zatoshis::const_from_u64(40000);
        let compute_balance = |change_memo: Option<MemoBytes>,
                               sapling_inputs: &[TestSaplingInput]| {
            SingleOutputChangeStrategy::<_, MockWalletDb>::new(
                Zip317FeeRule::standard(),
                change_memo,
                ShieldedPool::Sapling,
                DustOutputPolicy::default(),
            )
            .with_transparent_change_policy(
                TransparentChangePolicy::TransparentChangeFromTransparentInputs,
            )
            .compute_balance(
                &Network::TestNetwork,
                Network::TestNetwork
                    .activation_height(NetworkUpgrade::Nu5)
                    .unwrap()
                    .into(),
                TxVersion::V5,
                BlockHeight::from_u32(1),
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                &[TestTransparentInput {
                    outpoint: OutPoint::fake(),
                    coin: TxOut::new(
                        input_value,
                        TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                    ),
                }],
                &[] as &[TxOut<Zatoshis>],
                &(sapling_inputs, &[SaplingPayment::new(payment_value)][..]),
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                None,
                &all_change_receivers(),
            )
        };

        // Paying a shielded recipient from transparent inputs returns the change to the
        // transparent pool.
        assert_matches!(
            compute_balance(None, &[]),
            Ok(balance) if balance.proposed_change() == [ChangeValue::legacy_transparent(
                ((input_value - payment_value).unwrap() - balance.fee_required()).unwrap()
            )]
        );

        // A shielded input, or a change memo, requires shielded change.
        let sapling_input = TestSaplingInput {
            note_id: 0,
            value: Zatoshis::const_from_u64(55000),
        };
        assert_matches!(
            compute_balance(None, &[sapling_input]),
            Ok(balance) if matches!(
                balance.proposed_change(),
                [change] if change.output_pool() == PoolType::SAPLING
            )
        );
        assert_matches!(
            compute_balance(Some(MemoBytes::empty()), &[]),
            Ok(balance) if matches!(
                balance.proposed_change(),
                [change] if change.output_pool() == PoolType::SAPLING
            )
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn change_fully_transparent_with_transparent_change() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // Spend a single transparent UTXO that is sufficient to pay the fee. The change is
        // returned to the transparent pool: one P2PKH input and two P2PKH outputs (the
        // payment plus the change output) require `5000 * max(1, 2) = 10000` zats in fees,
        // rather than the 15000 zats required when the change is shielded.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[TestTransparentInput {
                outpoint: OutPoint::fake(),
                coin: TxOut::new(
                    Zatoshis::const_from_u64(63000),
                    TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                ),
            }],
            &[TxOut::new(
                Zatoshis::const_from_u64(40000),
                Script::default(),
            )],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::legacy_transparent(Zatoshis::const_from_u64(13000))] &&
                balance.fee_required() == Zatoshis::const_from_u64(10000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn change_fully_transparent_exact_match_with_transparent_change() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // Spend a single transparent UTXO that exactly covers the payment plus the minimum
        // fee; no change output should be produced.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[TestTransparentInput {
                outpoint: OutPoint::fake(),
                coin: TxOut::new(
                    Zatoshis::const_from_u64(50000),
                    TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                ),
            }],
            &[TxOut::new(
                Zatoshis::const_from_u64(40000),
                Script::default(),
            )],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change().is_empty() &&
                balance.fee_required() == Zatoshis::const_from_u64(10000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn transparent_change_policy_has_no_effect_on_shielded_flows() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // Spend a single Sapling note; because the transaction involves shielded flows, the
        // change must be shielded even though transparent change is allowed by the policy.
        let result = change_strategy.compute_balance(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[] as &[TxOut<Zatoshis>],
            &(
                &[TestSaplingInput {
                    note_id: 0,
                    value: Zatoshis::const_from_u64(55000),
                }][..],
                &[SaplingPayment::new(Zatoshis::const_from_u64(40000))][..],
            ),
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::sapling(Zatoshis::const_from_u64(5000), None)] &&
                balance.fee_required() == Zatoshis::const_from_u64(10000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn transparent_change_is_not_split() {
        let change_strategy = MultiOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
            SplitPolicy::with_min_output_value(
                NonZeroUsize::new(5).unwrap(),
                Zatoshis::const_from_u64(100_0000),
            ),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // Spend a single transparent UTXO with change value sufficient to produce five
        // split outputs under the split policy; because the change is returned to the
        // transparent pool, it must nevertheless be emitted as a single output.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[TestTransparentInput {
                outpoint: OutPoint::fake(),
                coin: TxOut::new(
                    Zatoshis::const_from_u64(750_0000),
                    TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                ),
            }],
            &[TxOut::new(
                Zatoshis::const_from_u64(100_0000),
                Script::default(),
            )],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &AccountMeta::new(
                Some(PoolMeta::new(0, Zatoshis::ZERO)),
                None,
                None,
                all_change_receivers(),
            ),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::legacy_transparent(Zatoshis::const_from_u64(649_0000))] &&
                balance.fee_required() == Zatoshis::const_from_u64(10000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn transparent_change_rejects_dust() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // Spend a single transparent UTXO that would result in a 100-zat transparent change
        // output; under the default dust policy this must be rejected. The 55000-zat
        // requirement reflects the 5000-zat default dust threshold: adding 4900 zats to the
        // input value would produce change exactly at the threshold.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[TestTransparentInput {
                outpoint: OutPoint::fake(),
                coin: TxOut::new(
                    Zatoshis::const_from_u64(50100),
                    TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                ),
            }],
            &[TxOut::new(
                Zatoshis::const_from_u64(40000),
                Script::default(),
            )],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Err(ChangeError::InsufficientFunds { available, required })
                if available == Zatoshis::const_from_u64(50100)
                   && required == Zatoshis::const_from_u64(55000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn transparent_change_allows_dust() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::new(
                DustAction::AllowDustChange,
                Some(Zatoshis::const_from_u64(1000)),
            ),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // Spend a single transparent UTXO that results in a 100-zat transparent change
        // output; the `AllowDustChange` policy permits emitting it even though it is below
        // the 1000-zat dust threshold.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[TestTransparentInput {
                outpoint: OutPoint::fake(),
                coin: TxOut::new(
                    Zatoshis::const_from_u64(50100),
                    TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                ),
            }],
            &[TxOut::new(
                Zatoshis::const_from_u64(40000),
                Script::default(),
            )],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::legacy_transparent(Zatoshis::const_from_u64(100))] &&
                balance.fee_required() == Zatoshis::const_from_u64(10000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn transparent_change_dust_added_to_fee() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::new(DustAction::AddDustToFee, None),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // Spend a single transparent UTXO that would result in a 100-zat transparent change
        // output; under the `AddDustToFee` policy the dust value is instead added to the
        // fee and no change output is produced.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[TestTransparentInput {
                outpoint: OutPoint::fake(),
                coin: TxOut::new(
                    Zatoshis::const_from_u64(50100),
                    TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                ),
            }],
            &[TxOut::new(
                Zatoshis::const_from_u64(40000),
                Script::default(),
            )],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change().is_empty() &&
                balance.fee_required() == Zatoshis::const_from_u64(10100)
        );
    }

    #[test]
    fn change_with_allowable_dust_implicitly_allowing_zero_change() {
        change_with_allowable_dust(DustOutputPolicy::default())
    }

    #[test]
    fn change_with_allowable_dust_explicitly_allowing_zero_change() {
        change_with_allowable_dust(DustOutputPolicy::new(
            DustAction::AllowDustChange,
            Some(Zatoshis::ZERO),
        ))
    }

    fn change_with_allowable_dust(dust_output_policy: DustOutputPolicy) {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            dust_output_policy,
        );

        // Spend two Sapling notes, one of them dust. There is sufficient to
        // pay the fee: if only one note is spent then we are 1000 short, but
        // if both notes are spent then the fee stays at 10000 (even with a
        // zero-valued change output), so we have just enough.
        let result = change_strategy.compute_balance(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[] as &[TxOut<Zatoshis>],
            &(
                &[
                    TestSaplingInput {
                        note_id: 0,
                        value: Zatoshis::const_from_u64(49000),
                    },
                    TestSaplingInput {
                        note_id: 1,
                        value: Zatoshis::const_from_u64(1000),
                    },
                ][..],
                &[SaplingPayment::new(Zatoshis::const_from_u64(40000))][..],
            ),
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::sapling(Zatoshis::ZERO, None)] &&
                balance.fee_required() == Zatoshis::const_from_u64(10000)
        );
    }

    #[test]
    fn change_with_disallowed_dust() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        );

        // Attempt to spend three Sapling notes, one of them dust. Adding the third
        // note increases the number of actions, and so it is uneconomic to spend it.
        let result = change_strategy.compute_balance(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[] as &[TxOut<Zatoshis>],
            &(
                &[
                    TestSaplingInput {
                        note_id: 0,
                        value: Zatoshis::const_from_u64(29000),
                    },
                    TestSaplingInput {
                        note_id: 1,
                        value: Zatoshis::const_from_u64(20000),
                    },
                    TestSaplingInput {
                        note_id: 2,
                        value: Zatoshis::const_from_u64(1000),
                    },
                ][..],
                &[SaplingPayment::new(Zatoshis::const_from_u64(30000))][..],
            ),
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        );

        // We will get an error here, because the dust input isn't free to add
        // to the transaction.
        assert_matches!(
            result,
            Err(ChangeError::DustInputs { sapling, .. }) if sapling == vec![2]
        );
    }

    /// Returns the height at which the fee reduction of ZIP 2009 takes effect on `network`: on
    /// a regtest network, the NU7 activation height.
    fn fee_reduction_height(network: &LocalNetwork) -> BlockHeight {
        network
            .activation_height(NetworkUpgrade::Nu7)
            .expect("the test network activates NU7")
    }

    /// Computes the balance of a Sapling-only transaction under `change_strategy` at
    /// `target_height` on `network`: `inputs` are the values of the notes spent, numbered in
    /// order, and `payment` the single Sapling payment.
    fn sapling_balance_at(
        change_strategy: &SingleOutputChangeStrategy<Zip317FeeRule, MockWalletDb>,
        network: &LocalNetwork,
        target_height: BlockHeight,
        inputs: &[Zatoshis],
        payment: Zatoshis,
    ) -> Result<TransactionBalance, ChangeError<Zip317FeeError, u32>> {
        /// Sapling-only flows do not consult the anchor, so any height serves.
        const ANCHOR_HEIGHT: BlockHeight = BlockHeight::from_u32(1);

        let inputs: Vec<_> = inputs
            .iter()
            .enumerate()
            .map(|(note_id, value)| TestSaplingInput {
                note_id: u32::try_from(note_id).expect("a handful of notes"),
                value: *value,
            })
            .collect();
        change_strategy.compute_balance(
            network,
            target_height.into(),
            TxVersion::suggested_for_height(network, target_height),
            ANCHOR_HEIGHT,
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[] as &[TxOut<Zatoshis>],
            &(&inputs[..], &[SaplingPayment::new(payment)][..]),
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &all_change_receivers(),
        )
    }

    /// An input is uneconomic if and only if its value is at most the marginal fee in effect at the target
    /// height, and change is dust if and only if it is below that fee; both boundaries follow the ZIP 317
    /// schedule across the fee reduction of ZIP 2009.
    #[test]
    fn uneconomic_inputs_and_dust_follow_marginal_fee_at_target_height() {
        /// Two notes that are never dust and together cover `FUNDED_PAYMENT`, so a third note
        /// is spent only if it is free to add.
        const FUNDING_NOTES: [Zatoshis; 2] = [
            Zatoshis::const_from_u64(29_000),
            Zatoshis::const_from_u64(20_000),
        ];
        /// The payment made from `FUNDING_NOTES` plus a candidate note.
        const FUNDED_PAYMENT: Zatoshis = Zatoshis::const_from_u64(30_000);
        /// The payment made from a single note when probing the change dust boundary.
        const SINGLE_NOTE_PAYMENT: Zatoshis = Zatoshis::const_from_u64(40_000);
        /// The index of the candidate note in `FUNDING_NOTES ++ [candidate]`.
        const CANDIDATE_NOTE_ID: u32 = 2;
        /// Logical actions in the single-note case: one spend, and a payment plus a change
        /// output; equal to the grace allowance, so the fee is the minimum fee.
        const SINGLE_NOTE_ACTIONS: usize = 2;
        /// Logical actions when the candidate note is spent alongside `FUNDING_NOTES`: three
        /// spends against two outputs.
        const THREE_NOTE_ACTIONS: usize = 3;

        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        );
        let net = nu7_activating_network();
        let reduction_height = fee_reduction_height(&net);

        // The schedule itself is pinned by `zip317_rule_charges_fee_in_effect_at_target_height`.
        for target_height in [reduction_height - 1, reduction_height] {
            let marginal = marginal_fee(&net, target_height);
            let one_above = (marginal + Zatoshis::const_from_u64(1)).unwrap();
            let one_below = (marginal - Zatoshis::const_from_u64(1)).unwrap();

            // A third note worth exactly the marginal fee is uneconomic: spending it adds a
            // logical action that costs more than the note is worth.
            let funding_plus = |candidate| [FUNDING_NOTES[0], FUNDING_NOTES[1], candidate];
            assert_matches!(
                sapling_balance_at(
                    &change_strategy,
                    &net,
                    target_height,
                    &funding_plus(marginal),
                    FUNDED_PAYMENT,
                ),
                Err(ChangeError::DustInputs { sapling, .. }) if sapling == vec![CANDIDATE_NOTE_ID],
                "input of {marginal:?} at {target_height:?} should be uneconomic",
            );

            // One zatoshi more and it is spent, paying the marginal fee for its action.
            let three_note_fee = (marginal * THREE_NOTE_ACTIONS).unwrap();
            let three_note_in = (FUNDING_NOTES[0] + FUNDING_NOTES[1])
                .and_then(|v| v + one_above)
                .unwrap();
            let three_note_change = (three_note_in - FUNDED_PAYMENT)
                .and_then(|v| v - three_note_fee)
                .unwrap();
            assert_matches!(
                sapling_balance_at(
                    &change_strategy,
                    &net,
                    target_height,
                    &funding_plus(one_above),
                    FUNDED_PAYMENT,
                ),
                Ok(balance) if
                    balance.proposed_change() == [ChangeValue::sapling(three_note_change, None)] &&
                    balance.fee_required() == three_note_fee,
                "input of {one_above:?} at {target_height:?} should be economic",
            );

            // Change one zatoshi below the marginal fee is dust and rejected under the default
            // policy; change of exactly the marginal fee is kept.
            let single_note_fee = (marginal * SINGLE_NOTE_ACTIONS).unwrap();
            assert_eq!(single_note_fee, minimum_fee(&net, target_height));
            let note_leaving = |change| {
                (SINGLE_NOTE_PAYMENT + single_note_fee)
                    .and_then(|v| v + change)
                    .unwrap()
            };
            assert_matches!(
                sapling_balance_at(
                    &change_strategy,
                    &net,
                    target_height,
                    &[note_leaving(one_below)],
                    SINGLE_NOTE_PAYMENT,
                ),
                Err(ChangeError::InsufficientFunds { available, required })
                    if available == note_leaving(one_below) && required == note_leaving(marginal),
                "change of {one_below:?} at {target_height:?} should be dust",
            );
            assert_matches!(
                sapling_balance_at(
                    &change_strategy,
                    &net,
                    target_height,
                    &[note_leaving(marginal)],
                    SINGLE_NOTE_PAYMENT,
                ),
                Ok(balance) if
                    balance.proposed_change() == [ChangeValue::sapling(marginal, None)] &&
                    balance.fee_required() == single_note_fee,
                "change of {marginal:?} at {target_height:?} should be kept",
            );
        }
    }

    /// Under `DustAction::AddDustToFee`, dust is folded into the fee only up to ten times the
    /// minimum fee in effect at the target height; above that it is kept as a change output.
    #[test]
    fn add_dust_to_fee_cap_follows_minimum_fee() {
        /// The payment made from a single note.
        const PAYMENT: Zatoshis = Zatoshis::const_from_u64(40_000);
        /// A dust threshold above every change value probed, so that the cap alone decides.
        const DUST_THRESHOLD: Zatoshis = Zatoshis::const_from_u64(30_000);

        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::new(DustAction::AddDustToFee, Some(DUST_THRESHOLD)),
        );
        let net = nu7_activating_network();
        let target_height = fee_reduction_height(&net);
        // One spend, a payment and a change output: the grace allowance, so the minimum fee.
        let fee = minimum_fee(&net, target_height);
        let cap = (fee * DUST_TO_FEE_CAP_MINIMUM_FEES).unwrap();
        assert_eq!(u64::from(cap), 20_000);
        let one_above_cap = (cap + Zatoshis::const_from_u64(1)).unwrap();
        let note_leaving = |change| (PAYMENT + fee).and_then(|v| v + change).unwrap();

        // Dust of exactly the cap is folded into the fee.
        assert_matches!(
            sapling_balance_at(
                &change_strategy,
                &net,
                target_height,
                &[note_leaving(cap)],
                PAYMENT,
            ),
            Ok(balance) if
                balance.proposed_change().is_empty() &&
                balance.fee_required() == (fee + cap).unwrap()
        );

        // One zatoshi more and it is returned as change instead.
        assert_matches!(
            sapling_balance_at(
                &change_strategy,
                &net,
                target_height,
                &[note_leaving(one_above_cap)],
                PAYMENT,
            ),
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::sapling(one_above_cap, None)] &&
                balance.fee_required() == fee
        );

        // Before the fee reduction the cap is 100 000, so the same dust is still folded.
        let before = target_height - 1;
        let fee_before = minimum_fee(&net, before);
        assert_eq!(
            u64::from((fee_before * DUST_TO_FEE_CAP_MINIMUM_FEES).unwrap()),
            100_000
        );
        assert_matches!(
            sapling_balance_at(
                &change_strategy,
                &net,
                before,
                &[(PAYMENT + fee_before).and_then(|v| v + one_above_cap).unwrap()],
                PAYMENT,
            ),
            Ok(balance) if
                balance.proposed_change().is_empty() &&
                balance.fee_required() == (fee_before + one_above_cap).unwrap()
        );
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn sapling_only_account_paying_orchard_gets_sapling_change() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Orchard,
            DustOutputPolicy::default(),
        );

        // The account has no Orchard key, so the change from paying an Orchard recipient
        // goes to the Sapling pool that the transaction spends from.
        let result = change_strategy.compute_balance(
            &network_through(NetworkUpgrade::Nu6_2),
            LOCAL_ACTIVATION.into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[] as &[TxOut<Zatoshis>],
            &(
                &[TestSaplingInput {
                    note_id: 0,
                    value: Zatoshis::const_from_u64(55000),
                }][..],
                &[] as &[Infallible],
            ),
            &(
                &[] as &[Infallible],
                &[OrchardPayment::new(Zatoshis::const_from_u64(30000))][..],
            ),
            &orchard_fees::EmptyBundleView,
            None,
            &ChangeReceivers::new(
                true,
                false,
                #[cfg(feature = "transparent-inputs")]
                None,
            ),
        );

        assert_matches!(
            result,
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::sapling(Zatoshis::const_from_u64(5000), None)] &&
                balance.fee_required() == Zatoshis::const_from_u64(20000)
        );
    }

    #[test]
    fn shielded_change_requires_a_shielded_receiver() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        );

        // An account with no shielded key cannot receive the change of a shielded spend.
        let result = change_strategy.compute_balance(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[] as &[TxOut<Zatoshis>],
            &(
                &[TestSaplingInput {
                    note_id: 0,
                    value: Zatoshis::const_from_u64(55000),
                }][..],
                &[SaplingPayment::new(Zatoshis::const_from_u64(40000))][..],
            ),
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &ChangeReceivers::new(
                false,
                false,
                #[cfg(feature = "transparent-inputs")]
                Some(TransparentChangeKind::P2pkh),
            ),
        );

        assert_matches!(
            result,
            Err(ChangeError::UnsupportedChangePool(pool)) if pool == PoolType::SAPLING
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn transparent_change_requires_a_transparent_receiver() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // Transparent change is allowed, but the account has no transparent key.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[TestTransparentInput {
                outpoint: OutPoint::fake(),
                coin: TxOut::new(
                    Zatoshis::const_from_u64(63000),
                    TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                ),
            }],
            &[TxOut::new(
                Zatoshis::const_from_u64(40000),
                Script::default(),
            )],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &ChangeReceivers::new(true, true, None),
        );

        assert_matches!(
            result,
            Err(ChangeError::UnsupportedChangePool(pool)) if pool == PoolType::LEGACY_TRANSPARENT
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn missing_transparent_receiver_does_not_hide_insufficient_funds() {
        /// The value of the transparent payment.
        const PAYMENT_VALUE: Zatoshis = Zatoshis::const_from_u64(40000);

        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // Input selection starts with no inputs. A shielded-only account that pays a
        // transparent address must learn that it needs more funds, so that shielded notes
        // can be selected.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[TxOut::new(PAYMENT_VALUE, Script::default())],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            None,
            &ChangeReceivers::new(true, true, None),
        );

        assert_matches!(
            result,
            Err(ChangeError::InsufficientFunds { available, required })
                if available == Zatoshis::ZERO && required == (PAYMENT_VALUE + MINIMUM_FEE).unwrap()
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn changeless_transparent_transaction_needs_no_transparent_receiver() {
        /// The value of the transparent payment.
        const PAYMENT_VALUE: Zatoshis = Zatoshis::const_from_u64(40000);

        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // The second transaction of a ZIP 320 pair spends the ephemeral output exactly, so it
        // has no change output. The account needs no transparent receiver for it.
        let result = change_strategy.compute_balance::<_, Infallible>(
            &Network::TestNetwork,
            Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu5)
                .unwrap()
                .into(),
            TxVersion::V5,
            BlockHeight::from_u32(1),
            &PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            ),
            &[] as &[TestTransparentInput],
            &[TxOut::new(PAYMENT_VALUE, Script::default())],
            &sapling_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            #[cfg(feature = "orchard")]
            &orchard_fees::EmptyBundleView,
            Some(EphemeralBalance::Input(
                (PAYMENT_VALUE + MINIMUM_FEE).unwrap(),
            )),
            &ChangeReceivers::new(true, true, None),
        );

        assert_matches!(
            result,
            Ok(balance) if balance.proposed_change().is_empty() && balance.fee_required() == MINIMUM_FEE
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn transparent_change_is_sized_by_its_kind() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        )
        .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);

        // Sixteen 32-byte P2SH payments make 512 bytes of outputs. A 32-byte P2SH change
        // output brings this to 544 bytes, which is 16 logical actions of 34 bytes. A
        // 34-byte P2PKH change output brings it to 546 bytes, which is 17 logical actions.
        let payments = vec![
            TxOut::new(
                Zatoshis::const_from_u64(5000),
                TransparentAddress::ScriptHash([0u8; 20]).script().into(),
            );
            16
        ];
        let balance = |kind| {
            change_strategy.compute_balance::<_, Infallible>(
                &Network::TestNetwork,
                Network::TestNetwork
                    .activation_height(NetworkUpgrade::Nu5)
                    .unwrap()
                    .into(),
                TxVersion::V5,
                BlockHeight::from_u32(1),
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                &[TestTransparentInput {
                    outpoint: OutPoint::fake(),
                    coin: TxOut::new(
                        Zatoshis::const_from_u64(200000),
                        TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                    ),
                }],
                &payments[..],
                &sapling_fees::EmptyBundleView,
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                None,
                &ChangeReceivers::new(false, false, Some(kind)),
            )
        };

        assert_matches!(
            balance(TransparentChangeKind::P2sh),
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::legacy_transparent(Zatoshis::const_from_u64(40000))] &&
                balance.fee_required() == Zatoshis::const_from_u64(80000)
        );
        assert_matches!(
            balance(TransparentChangeKind::P2pkh),
            Ok(balance) if
                balance.proposed_change() == [ChangeValue::legacy_transparent(Zatoshis::const_from_u64(35000))] &&
                balance.fee_required() == Zatoshis::const_from_u64(85000)
        );
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn ephemeral_output_requires_a_p2pkh_receiver() {
        let change_strategy = SingleOutputChangeStrategy::<_, MockWalletDb>::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        );

        // The first transaction of a ZIP 320 pair sends value to an ephemeral P2PKH
        // address of the account. An account whose transparent key is a P2SH key has no
        // such address.
        let balance = |kind| {
            change_strategy.compute_balance::<_, Infallible>(
                &Network::TestNetwork,
                Network::TestNetwork
                    .activation_height(NetworkUpgrade::Nu5)
                    .unwrap()
                    .into(),
                TxVersion::V5,
                BlockHeight::from_u32(1),
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                &[TestTransparentInput {
                    outpoint: OutPoint::fake(),
                    coin: TxOut::new(
                        Zatoshis::const_from_u64(100000),
                        TransparentAddress::PublicKeyHash([0u8; 20]).script().into(),
                    ),
                }],
                &[] as &[TxOut<Zatoshis>],
                &sapling_fees::EmptyBundleView,
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                #[cfg(feature = "orchard")]
                &orchard_fees::EmptyBundleView,
                Some(EphemeralBalance::Output(Zatoshis::const_from_u64(50000))),
                &ChangeReceivers::new(true, false, Some(kind)),
            )
        };

        assert_matches!(
            balance(TransparentChangeKind::P2sh),
            Err(ChangeError::UnsupportedChangePool(pool)) if pool == PoolType::LEGACY_TRANSPARENT
        );
        assert_matches!(
            balance(TransparentChangeKind::P2pkh),
            Ok(balance) if balance.proposed_change().iter().any(|c| c.is_ephemeral())
        );
    }
}
