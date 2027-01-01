//! The forms that the builders refuse, and the consensus rules that they apply to every form.

use core::cell::Cell;

use orchard::builder::OutputError;
use rand_core::Rng;
use sapling::{
    Diversifier, MerklePath, PaymentAddress, ProofGenerationKey, Rseed,
    bundle::GrothProofBytes,
    circuit,
    keys::EphemeralSecretKey,
    prover::{OutputProver, SpendProver},
    value::{NoteValue as SaplingNoteValue, ValueCommitTrapdoor},
};
use zcash_protocol::{
    PoolType,
    consensus::{NetworkType, PoolClosure, PoolClosures, testing::orchard_disabled_height},
    value::{BalanceError, testing::arb_zatoshis},
};

use crate::transaction::V7ConsensusError;

use super::{
    super::{FeeError, balance_tests::MAX_VALUE},
    *,
};

/// A Sapling prover that creates mock proofs, and counts them.
#[derive(Default)]
struct RecordingProver {
    proofs: Cell<usize>,
}

impl SpendProver for RecordingProver {
    type Proof = GrothProofBytes;

    fn prepare_circuit(
        proof_generation_key: ProofGenerationKey,
        diversifier: Diversifier,
        rseed: Rseed,
        value: SaplingNoteValue,
        alpha: jubjub::Fr,
        rcv: ValueCommitTrapdoor,
        anchor: bls12_381::Scalar,
        merkle_path: MerklePath,
    ) -> Option<circuit::Spend> {
        MockSpendProver::prepare_circuit(
            proof_generation_key,
            diversifier,
            rseed,
            value,
            alpha,
            rcv,
            anchor,
            merkle_path,
        )
    }

    fn create_proof<R: Rng>(&self, circuit: circuit::Spend, rng: &mut R) -> Self::Proof {
        self.proofs.set(self.proofs.get() + 1);
        SpendProver::create_proof(&MockSpendProver, circuit, rng)
    }

    fn encode_proof(proof: Self::Proof) -> GrothProofBytes {
        proof
    }
}

impl OutputProver for RecordingProver {
    type Proof = GrothProofBytes;

    fn prepare_circuit(
        esk: &EphemeralSecretKey,
        payment_address: PaymentAddress,
        rcm: jubjub::Fr,
        value: SaplingNoteValue,
        rcv: ValueCommitTrapdoor,
    ) -> circuit::Output {
        MockOutputProver::prepare_circuit(esk, payment_address, rcm, value, rcv)
    }

    fn create_proof<R: Rng>(&self, circuit: circuit::Output, rng: &mut R) -> Self::Proof {
        self.proofs.set(self.proofs.get() + 1);
        OutputProver::create_proof(&MockOutputProver, circuit, rng)
    }

    fn encode_proof(proof: Self::Proof) -> GrothProofBytes {
        proof
    }
}

/// Builds the transaction with the Sapling key of the wallet, and with the given prover and fee
/// rule.
fn build_with<FR: FeeRule>(
    builder: Builder<LocalNetwork, ()>,
    wallet: &Wallet,
    prover: &RecordingProver,
    fee_rule: &FR,
) -> Result<BuildResult, Error<FR::Error>> {
    builder.build(
        &TransparentSigningSet::new(),
        &NoPqKeys,
        core::slice::from_ref(&wallet.extsk),
        &[],
        UnwrapErr(SysRng),
        prover,
        prover,
        fee_rule,
    )
}

/// The error of [`FailingFee`].
#[derive(Debug)]
struct FeeRuleFailed;

/// A fee rule that always fails.
struct FailingFee;

impl FeeRule for FailingFee {
    type Error = FeeRuleFailed;

    fn fee_required<P: Parameters>(
        &self,
        _params: &P,
        _target_height: BlockHeight,
        _transparent_input_sizes: impl IntoIterator<Item = InputSize>,
        _transparent_output_sizes: impl IntoIterator<Item = usize>,
        _sapling_input_count: usize,
        _sapling_output_count: usize,
        _orchard_action_count: usize,
        _ironwood_action_count: usize,
    ) -> Result<Zatoshis, FeeRuleFailed> {
        Err(FeeRuleFailed)
    }
}

/// The value of an output. The value zero is frequent, because an output of this value is an
/// output too.
fn arb_output_value() -> impl Strategy<Value = Zatoshis> {
    prop_oneof![Just(Zatoshis::ZERO), Just(MAX_VALUE), arb_zatoshis()]
}

/// Fails unless the result is the error of an output in a bundle whose outputs are disabled.
fn check_outputs_disabled(
    pool: ShieldedPool,
    result: Result<(), Error<Infallible>>,
) -> Result<(), TestCaseError> {
    match (pool, refusal(result)?) {
        (ShieldedPool::Orchard, Error::OrchardRecipient(OutputError::OutputsDisabled))
        | (ShieldedPool::Ironwood, Error::IronwoodRecipient(OutputError::OutputsDisabled)) => {
            Ok(())
        }
        (_, e) => Err(unexpected(e)),
    }
}

/// Fails unless the error is that of a builder that does not support the pool.
fn check_not_available(pool: ShieldedPool, error: Error<Infallible>) -> Result<(), TestCaseError> {
    match (pool, error) {
        (ShieldedPool::Orchard, Error::OrchardBuilderNotAvailable)
        | (ShieldedPool::Ironwood, Error::IronwoodBuilderNotAvailable) => Ok(()),
        (_, e) => Err(unexpected(e)),
    }
}

/// The number of blocks for which the Orchard pool is disabled on a [`TypedNetwork`].
const DISABLED_BLOCKS: u32 = 10;

/// A local network with the type of a public one. The consensus rules disable the Orchard pool at
/// some heights only on a network of such a type, and a [`LocalNetwork`] has another type.
#[derive(Clone, Copy, Debug)]
struct TypedNetwork {
    network_type: NetworkType,
    activations: LocalNetwork,
}

impl Parameters for TypedNetwork {
    fn network_type(&self) -> NetworkType {
        self.network_type
    }

    fn activation_height(&self, upgrade: NetworkUpgrade) -> Option<BlockHeight> {
        self.activations.activation_height(upgrade)
    }
}

/// Returns a network on which the Orchard pool is active from height 1, disabled for
/// [`DISABLED_BLOCKS`] blocks from `disabled_height`, and active again from NU6.2.
fn disabling_network(network_type: NetworkType, disabled_height: BlockHeight) -> TypedNetwork {
    let activations = LocalNetwork::new(&[
        (NetworkUpgrade::Nu6_1, BlockHeight::from_u32(1)),
        (NetworkUpgrade::Nu6_2, disabled_height + DISABLED_BLOCKS),
    ])
    .expect("the heights are in activation order");
    TypedNetwork {
        network_type,
        activations,
    }
}

/// Returns the Orchard value balance that a builder refuses. Fails if the error is not that of a
/// transaction of this version that adds value to the Orchard pool.
fn refused_orchard_deposit<SE: fmt::Debug>(
    error: Error<Infallible, SE>,
    version: TxVersion,
) -> Result<ZatBalance, TestCaseError> {
    match (error, version) {
        (
            Error::V7Consensus(V7ConsensusError::OrchardPoolBalanceNegative { value }),
            TxVersion::V7,
        ) => Ok(value),
        (Error::OrchardPoolDeposit { value_balance }, TxVersion::V5 | TxVersion::V6) => {
            Ok(value_balance)
        }
        (e, _) => Err(unexpected(e)),
    }
}

/// Returns the forms in which the bundle of `pool` is required.
fn requiring(pool: ShieldedPool, pad_to_minimum: Option<u8>) -> BundleForms {
    let padding = BundlePadding {
        bundle_required: true,
        pad_to_minimum,
    };
    with_action_form(pool, ActionBundleForm::new(padding, ActionOutputs::Enabled))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn an_output_in_a_bundle_with_outputs_disabled_is_refused(
        wallet in arb_wallet(),
        value in arb_output_value(),
        pool in arb_action_pool(),
    ) {
        let target_height = activation(NetworkUpgrade::Nu8);
        let forms = disabling_outputs(pool);
        for version in [TxVersion::V6, TxVersion::V7] {
            let mut ordinary = wallet.builder(target_height, version, forms);
            let mut deferred = deferred_builder(target_height, version, forms);

            let results = [
                ordinary.output(pool, &wallet, value),
                deferred.output(pool, &wallet, value),
            ];

            for result in results {
                check_outputs_disabled(pool, result)?;
            }
        }
    }

    /// Before NU6.3, a caller can pay any Orchard address, and not only itself.
    #[test]
    fn an_orchard_payment_in_a_bundle_with_outputs_disabled_is_refused(
        wallet in arb_wallet(),
        value in arb_output_value(),
    ) {
        let pool = ShieldedPool::Orchard;
        let target_height = activation(NetworkUpgrade::Nu6_3) - 1;
        let mut builder = wallet.builder(target_height, TxVersion::V5, disabling_outputs(pool));
        let recipient = FullViewingKey::from(&wallet.orchard.sk).address_at(0u32, Scope::External);

        let result = builder.add_orchard_output(None, recipient, value, MemoBytes::empty());

        check_outputs_disabled(pool, result)?;
    }

    #[test]
    fn a_required_bundle_without_an_anchor_is_refused(
        wallet in arb_wallet(),
        pool in arb_action_pool(),
        pad_to_minimum in option::of(0..=MAX_PADDING),
    ) {
        let anchors = match pool {
            ShieldedPool::Sapling => panic!("a Sapling bundle is never required"),
            ShieldedPool::Orchard => wallet.anchors().with_orchard(None),
            ShieldedPool::Ironwood => wallet.anchors().with_ironwood(None),
        };
        let target_height = activation(NetworkUpgrade::Nu8);
        let forms = requiring(pool, pad_to_minimum);

        let result = Builder::new_with_forms(network(), target_height, anchors, forms);

        check_not_available(pool, refusal(result)?)?;
    }

    /// The height is the one before NU6.3, at which the Ironwood pool activates.
    #[test]
    fn a_required_ironwood_bundle_is_refused_where_the_pool_is_not_active(
        wallet in arb_wallet(),
        pad_to_minimum in option::of(0..=MAX_PADDING),
    ) {
        let pool = ShieldedPool::Ironwood;
        let target_height = activation(NetworkUpgrade::Nu6_3) - 1;
        let forms = requiring(pool, pad_to_minimum);

        let result = Builder::new_with_forms(network(), target_height, wallet.anchors(), forms);

        check_not_available(pool, refusal(result)?)?;
    }

    /// A V4 transaction has no Orchard bundle, and a V5 transaction has no Ironwood bundle. Both
    /// versions are valid at the activation of NU6.3.
    #[test]
    fn a_version_without_a_required_bundle_is_refused(
        wallet in arb_wallet(),
        pad_to_minimum in option::of(0..=MAX_PADDING),
    ) {
        let target_height = activation(NetworkUpgrade::Nu6_3);
        for (pool, exp_version, exp_pool) in [
            (ShieldedPool::Orchard, TxVersion::V4, Some(PoolType::ORCHARD)),
            (ShieldedPool::Ironwood, TxVersion::V5, Some(PoolType::IRONWOOD)),
        ] {
            let forms = requiring(pool, pad_to_minimum);
            let mut builder =
                Builder::new_with_forms::<Infallible>(network(), target_height, wallet.anchors(), forms)
                    .unwrap();

            let error = refusal(builder.propose_version::<Infallible>(exp_version))?;

            match error {
                Error::TargetIncompatible(branch, version, pool) => {
                    prop_assert_eq!(branch, BranchId::Nu6_3);
                    prop_assert_eq!(version, exp_version);
                    prop_assert_eq!(pool, exp_pool);
                }
                e => return Err(unexpected(e)),
            }
        }
    }

    /// The builder from [`Builder::new`] builds no bundle without an anchor, and accepts a version
    /// that cannot have the bundle.
    #[test]
    fn a_builder_without_stated_forms_accepts_a_required_bundle_that_it_cannot_build(
        wallet in arb_wallet(),
        recipient in arb_transparent_addr(),
        pad_to_minimum in option::of(0..=MAX_PADDING),
    ) {
        let target_height = activation(NetworkUpgrade::Nu6_3);
        let required = BundlePadding { bundle_required: true, pad_to_minimum };
        let build_config = BuildConfig::Standard {
            sapling_anchor: Some(wallet.sapling_anchor),
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: required,
            ironwood_padding: required,
        };
        let exp_outputs = usize::from(Padding::DEFAULT.min_outputs());
        let exp_counts = ShieldedCounts::new(1, exp_outputs, 0, 0, 0);
        let exp_fee = fee_for(target_height, &exp_counts, vec![P2PKH_STANDARD_OUTPUT_SIZE]);
        for version in [TxVersion::V4, TxVersion::V5, TxVersion::V6] {
            let mut builder = Builder::new(network(), target_height, build_config.clone());
            builder.propose_version::<Infallible>(version).unwrap();
            builder.spend(ShieldedPool::Sapling, &wallet, 0).unwrap();
            let paid = (NOTE_VALUE - exp_fee).unwrap();
            builder.add_transparent_output(&recipient, paid).unwrap();

            let fee = builder.fee();
            let result = builder.pczt(&zip317::FeeRule::standard()).unwrap();

            prop_assert_eq!(fee, exp_fee);
            prop_assert_eq!(pczt_counts(&result), exp_counts);
        }

        let mut with_anchors = Builder::new(network(), target_height, wallet.build_config(required));
        let is_accepted = with_anchors.propose_version::<Infallible>(TxVersion::V4).is_ok();
        prop_assert!(is_accepted);
    }

    /// A deferred builder has no anchors, and every version that it accepts has both bundles.
    #[test]
    fn a_deferred_builder_builds_a_required_bundle_of_dummies(
        wallet in arb_wallet(),
        pad_to_minimum in option::of(0..=MAX_PADDING),
    ) {
        let target_height = activation(NetworkUpgrade::Nu8);
        let exp_actions = usize::from(pad_to_minimum.unwrap_or(2).max(1));
        let forms = requiring(ShieldedPool::Orchard, pad_to_minimum);
        for version in [TxVersion::V6, TxVersion::V7] {
            let mut builder = deferred_builder(target_height, version, forms);
            builder.spend(ShieldedPool::Ironwood, &wallet, 0).unwrap();

            let result = builder.pczt(&ConstantFee(NOTE_VALUE)).unwrap();

            prop_assert_eq!(pczt_counts(&result).orchard_actions(), exp_actions);
        }
    }

    /// The consensus rules apply to every form.
    #[test]
    fn a_sapling_deposit_from_nu8_is_refused_with_stated_forms(
        wallet in arb_wallet(),
        sapling in arb_sapling_padding(MAX_PADDING),
    ) {
        let pool = ShieldedPool::Sapling;
        let target_height = activation(NetworkUpgrade::Nu8);
        let default = ActionBundleForm::DEFAULT;
        let forms = BundleForms::new(sapling, default, default);
        let exp_balance = -ZatBalance::from(NOTE_VALUE);
        let no_fee = ConstantFee(Zatoshis::ZERO);
        for version in [TxVersion::V6, TxVersion::V7] {
            let ordinary = || {
                let mut builder = wallet.builder(target_height, version, forms);
                builder.output(pool, &wallet, NOTE_VALUE).unwrap();
                builder
            };
            let mut deferred = deferred_builder(target_height, version, forms);
            deferred.output(pool, &wallet, NOTE_VALUE).unwrap();

            let errors = [
                refusal(build_without_keys(ordinary(), &no_fee))?,
                refusal(ordinary().pczt(&no_fee))?,
                refusal(deferred.pczt(&no_fee))?,
            ];

            for error in errors {
                match error {
                    Error::SaplingPoolDeposit { value_balance } => {
                        prop_assert_eq!(value_balance, exp_balance);
                    }
                    e => return Err(unexpected(e)),
                }
            }
        }
    }

    /// No two notes on a real chain are worth this much, but a caller can add them.
    #[test]
    fn sapling_spends_worth_more_than_the_greatest_balance_are_a_balance_error(
        wallet in arb_wallet_of(MAX_VALUE),
    ) {
        let pool = ShieldedPool::Sapling;
        let target_height = activation(NetworkUpgrade::Nu8);
        let version = TxVersion::V7;
        let no_fee = ConstantFee(Zatoshis::ZERO);
        let mut ordinary = wallet.builder(target_height, version, WITHOUT_SAPLING_PADDING);
        let mut deferred = deferred_builder(target_height, version, WITHOUT_SAPLING_PADDING);
        for index in 0..2 {
            ordinary.spend(pool, &wallet, index).unwrap();
            deferred.spend(pool, &wallet, index).unwrap();
        }

        let errors = [
            refusal(ordinary.pczt(&no_fee))?,
            refusal(deferred.pczt(&no_fee))?,
        ];

        for error in errors {
            match error {
                Error::Balance(e) => prop_assert!(matches!(e, BalanceError::Overflow)),
                e => return Err(unexpected(e)),
            }
        }
    }

    /// The interval starts at the height of the consensus rules, and ends where the test activates
    /// NU6.2. The heights are the ones at both ends, and the ones just outside the interval. The
    /// builder from [`Builder::new`] does not read the interval.
    #[test]
    fn an_orchard_bundle_is_refused_where_the_consensus_rules_disable_the_pool(
        wallet in arb_wallet(),
        recipient in arb_transparent_addr(),
        pad_to_minimum in option::of(0..=MAX_PADDING),
    ) {
        let pool = ShieldedPool::Orchard;
        for network_type in [NetworkType::Main, NetworkType::Test] {
            let disabled_height = orchard_disabled_height(network_type)
                .expect("the consensus rules disable the pool on a public network");
            let params = disabling_network(network_type, disabled_height);
            let enabled_height = disabled_height + DISABLED_BLOCKS;
            for (target_height, is_disabled) in [
                (disabled_height - 1, false),
                (disabled_height, true),
                (enabled_height - 1, true),
                (enabled_height, false),
            ] {
                let fvk = FullViewingKey::from(&wallet.orchard.sk);
                let address = fvk.address_at(0u32, Scope::External);
                let (note, path) = wallet.orchard.notes[0].clone();
                let optional = || {
                    Builder::new_with_forms::<Infallible>(
                        params,
                        target_height,
                        wallet.anchors(),
                        BundleForms::DEFAULT,
                    )
                    .unwrap()
                };

                let required = Builder::new_with_forms::<Infallible>(
                    params,
                    target_height,
                    wallet.anchors(),
                    requiring(pool, pad_to_minimum),
                );
                let spend = optional().add_orchard_spend(fvk.clone(), note, path.clone());
                let output = optional()
                    .add_orchard_output(None, address, Zatoshis::ZERO, MemoBytes::empty());
                let mut default = Builder::new(
                    params,
                    target_height,
                    wallet.build_config(BundlePadding::DEFAULT),
                );
                let default_spend = default.add_orchard_spend::<Infallible>(fvk, note, path);
                // The unused Orchard form does not matter to this transaction.
                let mut unused = optional();
                let (sapling_note, sapling_path) = wallet.sapling[0].clone();
                let sapling_fvk = wallet.extsk.to_diversifiable_full_viewing_key();
                unused
                    .add_sapling_spend::<Infallible>(
                        sapling_fvk.fvk().clone(),
                        sapling_note,
                        sapling_path,
                    )
                    .unwrap();
                unused.add_transparent_output(&recipient, NOTE_VALUE).unwrap();
                let unused = unused
                    .build_for_pczt(UnwrapErr(SysRng), &ConstantFee(Zatoshis::ZERO));

                let closure = PoolClosures::at_height(&params, target_height).closure(pool);
                prop_assert_eq!(closure == PoolClosure::NotActive, is_disabled);
                if is_disabled {
                    check_not_available(pool, refusal(required)?)?;
                    check_not_available(pool, refusal(spend)?)?;
                    check_not_available(pool, refusal(output)?)?;
                } else {
                    prop_assert!(required.is_ok());
                    prop_assert!(spend.is_ok());
                    prop_assert!(output.is_ok());
                }
                prop_assert!(default_spend.is_ok());
                let orchard = unused.unwrap().pczt_parts.orchard;
                prop_assert_eq!(orchard.map_or(0, |bundle| bundle.actions().len()), 0);
            }
        }
    }

    /// The value comes from the Sapling or from the Ironwood pool. The Orchard spend of the second
    /// case is worth less than the Orchard output.
    #[test]
    fn an_orchard_deposit_from_nu6_3_is_refused_by_every_constructor(
        wallet in arb_wallet(),
        orchard_spends in 0..=1usize,
    ) {
        let pool = ShieldedPool::Orchard;
        let no_fee = ConstantFee(Zatoshis::ZERO);
        let exp_balance = -ZatBalance::from(NOTE_VALUE);
        let value = (NOTE_VALUE * (orchard_spends + 1)).unwrap();
        for (upgrade, versions) in IRONWOOD_EPOCHS {
            let target_height = activation(upgrade);
            for version in versions.iter().copied() {
                for source in [ShieldedPool::Sapling, ShieldedPool::Ironwood] {
                    if source == ShieldedPool::Ironwood && !version.has_ironwood() {
                        continue;
                    }
                    let default = || {
                        let build_config = wallet.build_config(BundlePadding::DEFAULT);
                        let mut builder = Builder::new(network(), target_height, build_config);
                        builder.propose_version::<Infallible>(version).unwrap();
                        builder
                    };
                    let stated = || wallet.builder(target_height, version, BundleForms::DEFAULT);
                    for builder in [default(), stated()] {
                        let mut builder = builder;
                        builder.spend(source, &wallet, 0).unwrap();
                        for index in 0..orchard_spends {
                            builder.spend(pool, &wallet, index).unwrap();
                        }
                        builder.output(pool, &wallet, value).unwrap();

                        let error = refusal(builder.pczt(&no_fee))?;

                        prop_assert_eq!(refused_orchard_deposit(error, version)?, exp_balance);
                    }
                }
            }
        }
    }

    /// Only a V7 transaction can have a Sapling spend whose witness is deferred, so the value comes
    /// from the Ironwood pool.
    #[test]
    fn a_deferred_orchard_deposit_is_refused_by_every_constructor(wallet in arb_wallet()) {
        let pool = ShieldedPool::Orchard;
        let no_fee = ConstantFee(Zatoshis::ZERO);
        let exp_balance = -ZatBalance::from(NOTE_VALUE);
        let padding = BundlePadding::DEFAULT;
        for (upgrade, versions) in IRONWOOD_EPOCHS {
            let target_height = activation(upgrade);
            for version in versions.iter().copied().filter(TxVersion::has_ironwood) {
                let mut default = DeferredPcztBuilder::new::<Infallible>(
                    network(),
                    target_height,
                    padding,
                    padding,
                )
                .unwrap();
                default.propose_version::<Infallible>(version).unwrap();
                let stated = deferred_builder(target_height, version, BundleForms::DEFAULT);
                for builder in [default, stated] {
                    let mut builder = builder;
                    builder.spend(ShieldedPool::Ironwood, &wallet, 0).unwrap();
                    builder.output(pool, &wallet, NOTE_VALUE).unwrap();

                    let error = refusal(builder.pczt(&no_fee))?;

                    prop_assert_eq!(refused_orchard_deposit(error, version)?, exp_balance);
                }
            }
        }
    }

    /// The Sapling spend pays for the deposit, so the transaction balances and has a Sapling bundle to
    /// prove. The second transaction has no Orchard output, and shows that the provers record a
    /// proof.
    #[test]
    fn an_orchard_deposit_is_refused_before_any_proof(wallet in arb_wallet()) {
        let target_height = activation(NetworkUpgrade::Nu8);
        let exp_balance = -ZatBalance::from(NOTE_VALUE);
        let no_fee = ConstantFee(Zatoshis::ZERO);
        for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
            let prover = RecordingProver::default();
            let mut deposit = wallet.builder(target_height, version, BundleForms::DEFAULT);
            deposit.spend(ShieldedPool::Sapling, &wallet, 0).unwrap();
            deposit.output(ShieldedPool::Orchard, &wallet, NOTE_VALUE).unwrap();

            let error = refusal(build_with(deposit, &wallet, &prover, &no_fee))?;

            prop_assert_eq!(refused_orchard_deposit(error, version)?, exp_balance);
            prop_assert_eq!(prover.proofs.get(), 0);

            let mut withdrawal = wallet.builder(target_height, version, BundleForms::DEFAULT);
            withdrawal.spend(ShieldedPool::Sapling, &wallet, 0).unwrap();
            build_with(withdrawal, &wallet, &prover, &ConstantFee(NOTE_VALUE)).unwrap();
            prop_assert!(prover.proofs.get() > 0);
        }
    }

    /// The transaction passes the checks of the fee and of the balance, and the caller gives no key for
    /// its Sapling spend. Without a deposit, the missing key is the error.
    #[test]
    fn an_orchard_deposit_is_refused_before_a_missing_sapling_key(wallet in arb_wallet()) {
        let target_height = activation(NetworkUpgrade::Nu8);
        let exp_balance = -ZatBalance::from(NOTE_VALUE);
        for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
            let default = || {
                let build_config = wallet.build_config(BundlePadding::DEFAULT);
                let mut builder = Builder::new(network(), target_height, build_config);
                builder.propose_version::<Infallible>(version).unwrap();
                builder
            };
            let stated = || wallet.builder(target_height, version, BundleForms::DEFAULT);
            for (mut deposit, mut withdrawal) in [(default(), default()), (stated(), stated())] {
                deposit.spend(ShieldedPool::Sapling, &wallet, 0).unwrap();
                deposit.output(ShieldedPool::Orchard, &wallet, NOTE_VALUE).unwrap();
                withdrawal.spend(ShieldedPool::Sapling, &wallet, 0).unwrap();

                let deposit_error =
                    refusal(build_without_keys(deposit, &ConstantFee(Zatoshis::ZERO)))?;
                let withdrawal_error =
                    refusal(build_without_keys(withdrawal, &ConstantFee(NOTE_VALUE)))?;

                prop_assert_eq!(refused_orchard_deposit(deposit_error, version)?, exp_balance);
                prop_assert!(matches!(
                    withdrawal_error,
                    Error::SaplingBuild(sapling::builder::Error::MissingSpendingKey)
                ));
            }
        }
    }

    /// The two Orchard spends are worth more than a [`ZatBalance`] can hold, which no wallet can
    /// reach. The builder computes the fee before it converts their sum.
    #[test]
    fn the_error_of_the_fee_rule_comes_before_that_of_an_orchard_balance(
        wallet in arb_wallet_of(MAX_VALUE),
    ) {
        let pool = ShieldedPool::Orchard;
        let target_height = activation(NetworkUpgrade::Nu8);
        let padding = BundlePadding::DEFAULT;
        let no_fee = ConstantFee(Zatoshis::ZERO);
        for version in [TxVersion::V6, TxVersion::V7] {
            let ordinary = || {
                let build_config = wallet.build_config(padding);
                let mut builder = Builder::new(network(), target_height, build_config);
                builder.propose_version::<Infallible>(version).unwrap();
                for index in 0..2 {
                    builder.spend(pool, &wallet, index).unwrap();
                }
                builder
            };
            let deferred = || {
                let mut builder = DeferredPcztBuilder::new::<Infallible>(
                    network(),
                    target_height,
                    padding,
                    padding,
                )
                .unwrap();
                builder.propose_version::<Infallible>(version).unwrap();
                for index in 0..2 {
                    builder.spend(pool, &wallet, index).unwrap();
                }
                builder
            };

            let fee_errors = [
                refusal(build_without_keys(ordinary(), &FailingFee))?,
                refusal(ordinary().pczt(&FailingFee))?,
                refusal(deferred().pczt(&FailingFee))?,
            ];
            let balance_errors = [
                refusal(build_without_keys(ordinary(), &no_fee))?,
                refusal(ordinary().pczt(&no_fee))?,
                refusal(deferred().pczt(&no_fee))?,
            ];

            for error in fee_errors {
                prop_assert!(matches!(error, Error::Fee(FeeError::FeeRule(FeeRuleFailed))));
            }
            for error in balance_errors {
                prop_assert!(matches!(error, Error::Balance(BalanceError::Overflow)));
            }
        }
    }

    /// The height is the one before NU6.3.
    #[test]
    fn an_orchard_deposit_before_nu6_3_is_built(wallet in arb_wallet()) {
        let target_height = activation(NetworkUpgrade::Nu6_3) - 1;
        let mut builder = wallet.builder(target_height, TxVersion::V5, BundleForms::DEFAULT);
        builder.spend(ShieldedPool::Sapling, &wallet, 0).unwrap();
        builder.output(ShieldedPool::Orchard, &wallet, NOTE_VALUE).unwrap();

        let is_built = builder.pczt(&ConstantFee(Zatoshis::ZERO)).is_ok();

        prop_assert!(is_built);
    }
}
