//! The transactions that the builders refuse because they have no input or no output.

use crate::transaction::V7ConsensusError;

use super::*;

/// Fails unless the error is that of a transaction of this version without inputs. The rule of a
/// V7 transaction is a part of ZIP 248, with an error of its own.
fn check_no_inputs<FE: fmt::Debug, SE: fmt::Debug>(
    error: Error<FE, SE>,
    exp_version: TxVersion,
) -> Result<(), TestCaseError> {
    match (error, exp_version) {
        (Error::V7Consensus(e), TxVersion::V7) => {
            prop_assert_eq!(e, V7ConsensusError::MissingInputSideCondition);
            Ok(())
        }
        (Error::NoInputs(version), _) => {
            prop_assert_ne!(version, TxVersion::V7);
            prop_assert_eq!(version, exp_version);
            Ok(())
        }
        (e, _) => Err(unexpected(e)),
    }
}

/// Fails unless the error is that of a transaction of this version without outputs. The rule of a
/// V7 transaction is a part of ZIP 248, with an error of its own.
fn check_no_outputs<FE: fmt::Debug, SE: fmt::Debug>(
    error: Error<FE, SE>,
    exp_version: TxVersion,
) -> Result<(), TestCaseError> {
    match (error, exp_version) {
        (Error::V7Consensus(e), TxVersion::V7) => {
            prop_assert_eq!(e, V7ConsensusError::MissingOutputSideCondition);
            Ok(())
        }
        (Error::NoOutputs(version), _) => {
            prop_assert_ne!(version, TxVersion::V7);
            prop_assert_eq!(version, exp_version);
            Ok(())
        }
        (e, _) => Err(unexpected(e)),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// The only bundle has Actions with `enableOutputs` 0, or no Output description. Neither is an
    /// output.
    #[test]
    fn a_transaction_that_only_pays_a_fee_is_refused_if_the_forms_give_it_no_output(
        wallet in arb_wallet(),
    ) {
        let fee_rule = ConstantFee(NOTE_VALUE);
        for (upgrade, versions) in IRONWOOD_EPOCHS {
            let target_height = activation(upgrade);
            for version in versions.iter().copied() {
                for (pool, forms) in [
                    (ShieldedPool::Sapling, WITHOUT_SAPLING_PADDING),
                    (ShieldedPool::Orchard, disabling_outputs(ShieldedPool::Orchard)),
                    (ShieldedPool::Ironwood, disabling_outputs(ShieldedPool::Ironwood)),
                ] {
                    if pool == ShieldedPool::Ironwood && !version.has_ironwood() {
                        continue;
                    }
                    let mut builder = wallet.builder(target_height, version, forms);
                    builder.spend(pool, &wallet, 0).unwrap();

                    let error = refusal(builder.pczt(&fee_rule))?;

                    check_no_outputs(error, version)?;
                }
            }
        }
    }

    /// The builder has no keys, so it would return another error if it reached the signatures.
    #[test]
    fn a_transaction_without_outputs_is_refused_before_proving(wallet in arb_wallet()) {
        let target_height = activation(NetworkUpgrade::Nu8);
        for pool in [ShieldedPool::Orchard, ShieldedPool::Ironwood] {
            let version = TxVersion::V6;
            let mut builder = wallet.builder(target_height, version, disabling_outputs(pool));
            builder.spend(pool, &wallet, 0).unwrap();

            let error = refusal(build_without_keys(builder, &ConstantFee(NOTE_VALUE)))?;

            check_no_outputs(error, version)?;
        }
    }

    #[test]
    fn a_deferred_transaction_without_outputs_is_refused(wallet in arb_wallet()) {
        let target_height = activation(NetworkUpgrade::Nu8);
        let fee_rule = ConstantFee(NOTE_VALUE);
        for version in [TxVersion::V6, TxVersion::V7] {
            for pool in [ShieldedPool::Orchard, ShieldedPool::Ironwood] {
                let forms = disabling_outputs(pool);
                let mut builder = deferred_builder(target_height, version, forms);
                builder.spend(pool, &wallet, 0).unwrap();

                let error = refusal(builder.pczt(&fee_rule))?;

                check_no_outputs(error, version)?;
            }
        }
    }

    /// An Action with `enableOutputs` 1 is an output, and so is a dummy output of a Sapling bundle.
    #[test]
    fn a_transaction_whose_only_outputs_are_dummies_is_built(
        wallet in arb_wallet(),
        pool in select(SHIELDED_POOLS.to_vec()),
    ) {
        let target_height = activation(NetworkUpgrade::Nu8);
        for version in [TxVersion::V6, TxVersion::V7] {
            let mut builder = wallet.builder(target_height, version, BundleForms::DEFAULT);
            builder.spend(pool, &wallet, 0).unwrap();

            let is_built = builder.pczt(&ConstantFee(NOTE_VALUE)).is_ok();

            prop_assert!(is_built);
        }
    }

    #[test]
    fn a_transparent_output_of_the_value_zero_is_an_output(
        wallet in arb_wallet(),
        recipient in arb_transparent_addr(),
    ) {
        let pool = ShieldedPool::Orchard;
        for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
            let target_height = activation(NetworkUpgrade::Nu8);
            let mut builder = wallet.builder(target_height, version, disabling_outputs(pool));
            builder.spend(pool, &wallet, 0).unwrap();
            builder.add_transparent_output(&recipient, Zatoshis::ZERO).unwrap();

            let is_built = builder.pczt(&ConstantFee(NOTE_VALUE)).is_ok();

            prop_assert!(is_built);
        }
    }

    /// The builder from [`Builder::new`] does not check the rule.
    #[test]
    fn an_empty_transaction_is_refused_only_with_stated_forms(wallet in arb_wallet()) {
        let target_height = activation(NetworkUpgrade::Nu8);
        let fee_rule = ConstantFee(Zatoshis::ZERO);
        for version in [TxVersion::V5, TxVersion::V6] {
            let stated = wallet.builder(target_height, version, BundleForms::DEFAULT);
            let build_config = wallet.build_config(BundlePadding::DEFAULT);
            let mut default = Builder::new(network(), target_height, build_config);
            default.propose_version::<Infallible>(version).unwrap();

            let error = refusal(stated.pczt(&fee_rule))?;
            let is_built = default.pczt(&fee_rule).is_ok();

            check_no_inputs(error, version)?;
            prop_assert!(is_built);
        }
    }

    /// The versions are those that are valid in each epoch. A required bundle of the other pool whose
    /// spends are enabled, or a transparent coin, would be an input.
    #[test]
    fn a_transaction_with_only_a_transparent_output_is_refused(
        wallet in arb_wallet(),
        recipient in arb_transparent_addr(),
    ) {
        let fee_rule = ConstantFee(Zatoshis::ZERO);
        for (upgrade, versions) in IRONWOOD_EPOCHS {
            let target_height = activation(upgrade);
            for version in versions.iter().copied() {
                let builder = || {
                    let mut builder = wallet.builder(target_height, version, BundleForms::DEFAULT);
                    builder.add_transparent_output(&recipient, Zatoshis::ZERO).unwrap();
                    builder
                };

                let pczt_error = refusal(builder().pczt(&fee_rule))?;
                let build_error = refusal(build_without_keys(builder(), &fee_rule))?;

                check_no_inputs(pczt_error, version)?;
                check_no_inputs(build_error, version)?;
            }
        }
    }

    /// The Actions of a required bundle are inputs, because their `enableSpends` flag is 1. In a V5
    /// transaction, this holds for an Orchard bundle.
    #[test]
    fn a_required_bundle_is_an_input(
        wallet in arb_wallet(),
        recipient in arb_transparent_addr(),
        outputs in arb_action_outputs(),
        pad_to_minimum in option::of(0..=MAX_PADDING),
    ) {
        let padding = BundlePadding { bundle_required: true, pad_to_minimum };
        let form = ActionBundleForm::new(padding, outputs);
        for (version, pool) in [
            (TxVersion::V5, ShieldedPool::Orchard),
            (TxVersion::V6, ShieldedPool::Orchard),
            (TxVersion::V6, ShieldedPool::Ironwood),
            (TxVersion::V7, ShieldedPool::Orchard),
            (TxVersion::V7, ShieldedPool::Ironwood),
        ] {
            let target_height = activation(NetworkUpgrade::Nu8);
            let forms = with_action_form(pool, form);
            let mut builder = wallet.builder(target_height, version, forms);
            builder.add_transparent_output(&recipient, Zatoshis::ZERO).unwrap();

            let is_built = builder.pczt(&ConstantFee(Zatoshis::ZERO)).is_ok();

            prop_assert!(is_built);
        }
    }

    /// The transaction has one Sapling output of the value zero. Only the padding gives it a spend,
    /// and the spend is a dummy.
    #[test]
    fn a_sapling_output_needs_a_padded_spend_where_there_is_no_other_input(
        wallet in arb_wallet(),
        padded_spends in 1..=MAX_PADDING,
    ) {
        let target_height = activation(NetworkUpgrade::Nu8);
        let fee_rule = ConstantFee(Zatoshis::ZERO);
        let action_form = ActionBundleForm::DEFAULT;
        for version in [TxVersion::V6, TxVersion::V7] {
            let forms_with = |min_spends| {
                BundleForms::new(Padding::new(min_spends, 0), action_form, action_form)
            };
            let ordinary = |min_spends| {
                let mut builder = wallet.builder(target_height, version, forms_with(min_spends));
                builder.output(ShieldedPool::Sapling, &wallet, Zatoshis::ZERO).unwrap();
                builder.pczt(&fee_rule)
            };
            let deferred = |min_spends| {
                let mut builder = deferred_builder(target_height, version, forms_with(min_spends));
                builder.output(ShieldedPool::Sapling, &wallet, Zatoshis::ZERO).unwrap();
                builder.pczt(&fee_rule)
            };

            let errors = [refusal(ordinary(0))?, refusal(deferred(0))?];
            let padded = [ordinary(padded_spends), deferred(padded_spends)];

            for error in errors {
                check_no_inputs(error, version)?;
            }
            for result in padded {
                let counts = pczt_counts(&result.unwrap());
                prop_assert_eq!(counts.sapling_spends(), usize::from(padded_spends));
            }
        }
    }

    /// The ZIP 233 amount stands in the place of an output only in the rule of a V7 transaction.
    #[test]
    fn a_zip_233_amount_is_an_output_of_a_v7_transaction(wallet in arb_wallet()) {
        let target_height = activation(NetworkUpgrade::Nu8);
        let pool = ShieldedPool::Ironwood;
        let mut builder = wallet
            .builder(target_height, TxVersion::V7, disabling_outputs(pool));
        builder.set_zip233_amount(NOTE_VALUE);
        builder.spend(pool, &wallet, 0).unwrap();

        let is_built = builder.pczt(&ConstantFee(Zatoshis::ZERO)).is_ok();

        prop_assert!(is_built);
    }
}
