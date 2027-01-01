//! The numbers of spends, outputs and actions of the bundles that the builders build.

use zcash_protocol::consensus::BranchId;

use crate::transaction::components::orchard::bundle_version_for_branch;

use super::*;

/// The most outputs that a test adds to one bundle.
const MAX_OUTPUTS: usize = 3;

/// The consensus branches on both sides of the activation of the Orchard and of the Ironwood pool.
const BRANCHES: [BranchId; 4] = [
    BranchId::Canopy,
    BranchId::Nu5,
    BranchId::Nu6_2,
    BranchId::Nu6_3,
];

/// The versions of an Orchard or an Ironwood bundle.
const BUNDLE_VERSIONS: [fn() -> BundleVersion; 4] = [
    BundleVersion::orchard_insecure_v1,
    BundleVersion::orchard_v2,
    BundleVersion::orchard_v3,
    BundleVersion::ironwood_v3,
];

/// An arbitrary form, with a minimum of at most `max_minimum` actions.
fn arb_form(max_minimum: u8) -> impl Strategy<Value = ActionBundleForm> {
    (arb_action_padding(max_minimum), arb_action_outputs())
        .prop_map(|(padding, outputs)| ActionBundleForm::new(padding, outputs))
}

/// Arbitrary forms, with minimums of at most `max_minimum`.
fn arb_forms(max_minimum: u8) -> impl Strategy<Value = BundleForms> {
    (
        arb_sapling_padding(max_minimum),
        arb_form(max_minimum),
        arb_form(max_minimum),
    )
        .prop_map(|(sapling, orchard, ironwood)| BundleForms::new(sapling, orchard, ironwood))
}

fn arb_contents() -> impl Strategy<Value = BundleContents> {
    (0..=MAX_SPENDS, 0..=MAX_OUTPUTS)
        .prop_map(|(spends, outputs)| BundleContents::new(spends, outputs))
}

/// Contents for bundles of these forms: a bundle whose outputs are disabled has no output.
fn arb_shielded_contents(forms: BundleForms) -> impl Strategy<Value = ShieldedContents> {
    let allowed = |form: ActionBundleForm, contents: BundleContents| match form.outputs() {
        ActionOutputs::Enabled => contents,
        ActionOutputs::Disabled => BundleContents::new(contents.spends(), 0),
    };
    (arb_contents(), arb_contents(), arb_contents()).prop_map(
        move |(sapling, orchard, ironwood)| {
            ShieldedContents::EMPTY
                .with_sapling(sapling)
                .with_orchard(allowed(forms.orchard(), orchard))
                .with_ironwood(allowed(forms.ironwood(), ironwood))
        },
    )
}

/// Returns the contents with at least one Ironwood spend.
fn with_an_ironwood_spend(contents: ShieldedContents) -> ShieldedContents {
    let ironwood = contents.ironwood();
    let spends = ironwood.spends().max(1);
    contents.with_ironwood(BundleContents::new(spends, ironwood.outputs()))
}

/// Returns the contents whose only bundle is that of `pool`.
fn contents_of(pool: ShieldedPool, contents: BundleContents) -> ShieldedContents {
    match pool {
        ShieldedPool::Sapling => ShieldedContents::EMPTY.with_sapling(contents),
        ShieldedPool::Orchard => ShieldedContents::EMPTY.with_orchard(contents),
        ShieldedPool::Ironwood => ShieldedContents::EMPTY.with_ironwood(contents),
    }
}

/// Returns the number of actions that the documentation of a form gives a bundle in which
/// `requested` actions hold the spends and outputs of the caller.
fn exp_actions(form: ActionBundleForm, requested: usize) -> usize {
    /// The minimum number of actions that the `orchard` crate uses for
    /// [`BundlePadding::DEFAULT`].
    const DEFAULT_MINIMUM: u8 = 2;

    let padding = form.padding();
    let minimum = usize::from(padding.pad_to_minimum.unwrap_or(DEFAULT_MINIMUM));
    if padding.bundle_required {
        // A bundle has at least one action, also with a minimum of zero.
        requested.max(minimum).max(1)
    } else if requested > 0 {
        requested.max(minimum)
    } else {
        0
    }
}

/// Returns the counts that the forms give a transaction from NU6.3, where a spend and an output of
/// an Orchard bundle do not share an action.
fn exp_counts(forms: &BundleForms, contents: &ShieldedContents) -> ShieldedCounts {
    let (sapling, orchard, ironwood) =
        (contents.sapling(), contents.orchard(), contents.ironwood());
    let (sapling_spends, sapling_outputs) = if sapling == BundleContents::default() {
        (0, 0)
    } else {
        (
            sapling.spends().max(forms.sapling().min_spends().into()),
            sapling.outputs().max(forms.sapling().min_outputs().into()),
        )
    };
    ShieldedCounts::new(
        sapling_spends,
        sapling_outputs,
        exp_actions(forms.orchard(), orchard.spends() + orchard.outputs()),
        exp_actions(forms.ironwood(), ironwood.spends().max(ironwood.outputs())),
        0,
    )
}

/// Adds the contents to the builder, with outputs of the value zero. Returns the value of the
/// spends.
fn add_contents(
    builder: &mut impl AnyBuilder,
    wallet: &Wallet,
    contents: &ShieldedContents,
) -> Zatoshis {
    let bundles = [
        (ShieldedPool::Sapling, contents.sapling()),
        (ShieldedPool::Orchard, contents.orchard()),
        (ShieldedPool::Ironwood, contents.ironwood()),
    ];
    for (pool, contents) in bundles {
        for index in 0..contents.spends() {
            builder.spend(pool, wallet, index).unwrap();
        }
        for _ in 0..contents.outputs() {
            builder.output(pool, wallet, Zatoshis::ZERO).unwrap();
        }
    }
    let spends = bundles
        .iter()
        .map(|(_, contents)| contents.spends())
        .sum::<usize>();
    (NOTE_VALUE * spends).unwrap()
}

/// Fails unless the counts of a PCZT and the flags of its bundles are those of the forms.
fn check_bundles(
    result: &PcztResult<LocalNetwork>,
    forms: &BundleForms,
    exp_counts: &ShieldedCounts,
) -> Result<(), TestCaseError> {
    prop_assert_eq!(&pczt_counts(result), exp_counts);
    let parts = &result.pczt_parts;
    for (bundle, form) in [
        (&parts.orchard, forms.orchard()),
        (&parts.ironwood, forms.ironwood()),
    ] {
        if let Some(bundle) = bundle {
            let exp_enabled = form.outputs() == ActionOutputs::Enabled;
            prop_assert_eq!(bundle.flags().outputs_enabled(), exp_enabled);
        }
    }
    Ok(())
}

proptest! {
    #[test]
    fn the_flags_of_a_form_are_the_default_flags_except_for_disabled_outputs(
        form in arb_form(u8::MAX),
    ) {
        for bundle_version in BUNDLE_VERSIONS.map(|version| version()) {
            let default_flags = bundle_version.default_flags();

            let flags = form.flags(bundle_version).unwrap();

            prop_assert_eq!(
                flags.outputs_enabled(),
                form.outputs() == ActionOutputs::Enabled
            );
            prop_assert_eq!(flags.spends_enabled(), default_flags.spends_enabled());
            prop_assert_eq!(
                flags.cross_address_enabled(),
                default_flags.cross_address_enabled()
            );
        }
    }

    /// The minimums are arbitrary `u8` values, zero and the largest one included.
    #[test]
    fn the_counts_are_the_greater_of_the_requested_numbers_and_the_minimums(
        (forms, contents) in arb_forms(u8::MAX)
            .prop_flat_map(|forms| (Just(forms), arb_shielded_contents(forms))),
    ) {
        let counts = forms.shielded_counts(BranchId::Nu6_3, &contents);

        prop_assert_eq!(counts, Ok(exp_counts(&forms, &contents)));
    }

    /// From NU6.3, a spend and an output of an Orchard bundle have an action each, and their sum does
    /// not fit a `usize`. They share an action in an Ironwood bundle.
    #[test]
    fn the_counts_of_an_orchard_bundle_whose_actions_overflow_are_refused(
        padding in arb_action_padding(u8::MAX),
        outputs in 1..=MAX_OUTPUTS,
    ) {
        let contents = BundleContents::new(usize::MAX, outputs);
        let form = ActionBundleForm::new(padding, ActionOutputs::Enabled);
        let counts_in = |pool| {
            with_action_form(pool, form)
                .shielded_counts(BranchId::Nu6_3, &contents_of(pool, contents))
        };

        let orchard = counts_in(ShieldedPool::Orchard);
        let ironwood = counts_in(ShieldedPool::Ironwood);

        prop_assert_eq!(orchard.map_err(|e| e.pool()), Err(ShieldedPool::Orchard));
        prop_assert_eq!(ironwood, Ok(action_counts(0, usize::MAX)));
    }

    /// A pool that the branch does not support has no bundle. The form of the bundle then matters
    /// only if it requires the bundle.
    #[test]
    fn the_counts_of_a_bundle_in_an_unsupported_pool_are_refused(
        exp_pool in arb_action_pool(),
        padding in arb_action_padding(u8::MAX),
        contents in arb_contents(),
    ) {
        let form = ActionBundleForm::new(padding, ActionOutputs::Enabled);
        let forms = with_action_form(exp_pool, form);
        let value_pool = match exp_pool {
            ShieldedPool::Sapling => panic!("a Sapling bundle has no Actions"),
            ShieldedPool::Orchard => orchard::ValuePool::Orchard,
            ShieldedPool::Ironwood => orchard::ValuePool::Ironwood,
        };
        let has_bundle = padding.bundle_required || contents != BundleContents::default();
        let contents = contents_of(exp_pool, contents);
        for branch in BRANCHES {
            let is_supported = bundle_version_for_branch(branch, value_pool).is_some();
            let exp_refused = (has_bundle && !is_supported).then_some(exp_pool);

            let refused = forms.shielded_counts(branch, &contents).err().map(|e| e.pool());

            prop_assert_eq!(refused, exp_refused);
        }
    }

    #[test]
    fn the_counts_of_an_output_in_a_bundle_with_outputs_disabled_are_refused(
        exp_pool in arb_action_pool(),
        spends in 0..=MAX_SPENDS,
        outputs in 1..=MAX_OUTPUTS,
    ) {
        let contents = BundleContents::new(spends, outputs);
        let contents = ShieldedContents::EMPTY
            .with_orchard(contents)
            .with_ironwood(contents);
        let forms = disabling_outputs(exp_pool);

        let refused = forms.shielded_counts(BranchId::Nu6_3, &contents).err().map(|e| e.pool());

        prop_assert_eq!(refused, Some(exp_pool));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// The transparent output makes every one of these transactions valid, and the Ironwood spend
    /// is the input that a V7 transaction must have.
    #[test]
    fn a_builder_adds_to_the_requested_spends_and_outputs_only_what_the_forms_state(
        wallet in arb_wallet(),
        (forms, contents) in arb_forms(MAX_PADDING)
            .prop_flat_map(|forms| (Just(forms), arb_shielded_contents(forms))),
        recipient in arb_transparent_addr(),
    ) {
        for (upgrade, versions) in IRONWOOD_EPOCHS {
            let target_height = activation(upgrade);
            for version in versions.iter().copied().filter(TxVersion::has_ironwood) {
                let contents = with_an_ironwood_spend(contents);
                let exp_counts = exp_counts(&forms, &contents);
                let exp_fee = fee_for(target_height, &exp_counts, vec![P2PKH_STANDARD_OUTPUT_SIZE]);
                let mut builder = wallet.builder(target_height, version, forms);
                let spent = add_contents(&mut builder, &wallet, &contents);
                builder.add_transparent_output(&recipient, Zatoshis::ZERO).unwrap();

                let fee = builder.fee();
                let result = builder.pczt(&ConstantFee(spent)).unwrap();

                prop_assert_eq!(fee, exp_fee);
                check_bundles(&result, &forms, &exp_counts)?;
            }
        }
    }

    /// The Ironwood bundle has an output, so the transaction has one too. Only a V7 transaction can
    /// have a Sapling spend whose witness is deferred.
    #[test]
    fn a_deferred_builder_adds_to_the_requested_spends_and_outputs_only_what_the_forms_state(
        wallet in arb_wallet(),
        (forms, contents) in (
            arb_sapling_padding(MAX_PADDING),
            arb_form(MAX_PADDING),
            arb_action_padding(MAX_PADDING),
        )
            .prop_map(|(sapling, orchard, ironwood)| {
                let ironwood = ActionBundleForm::new(ironwood, ActionOutputs::Enabled);
                BundleForms::new(sapling, orchard, ironwood)
            })
            .prop_flat_map(|forms| (Just(forms), arb_shielded_contents(forms))),
    ) {
        for (upgrade, versions) in IRONWOOD_EPOCHS {
            let target_height = activation(upgrade);
            for version in versions.iter().copied().filter(TxVersion::has_ironwood) {
                let contents = with_an_ironwood_spend(contents);
                let contents = if version == TxVersion::V7 {
                    contents
                } else {
                    contents.with_sapling(BundleContents::new(0, contents.sapling().outputs()))
                };
                let exp_counts = exp_counts(&forms, &contents);
                let exp_fee = fee_for(target_height, &exp_counts, vec![]);
                let mut builder = deferred_builder(target_height, version, forms);
                let spent = add_contents(&mut builder, &wallet, &contents);

                let fee = builder.fee();
                let result = builder.pczt(&ConstantFee(spent)).unwrap();

                prop_assert_eq!(fee, exp_fee);
                check_bundles(&result, &forms, &exp_counts)?;
            }
        }
    }

    #[test]
    fn a_builder_without_stated_forms_builds_every_bundle_in_its_default_form(
        wallet in arb_wallet(),
        contents in arb_shielded_contents(BundleForms::DEFAULT),
        recipient in arb_transparent_addr(),
    ) {
        for upgrade in [NetworkUpgrade::Nu6_3, NetworkUpgrade::Nu7, NetworkUpgrade::Nu8] {
            let target_height = activation(upgrade);
            let build_config = wallet.build_config(BundlePadding::DEFAULT);
            let exp_counts = exp_counts(&BundleForms::DEFAULT, &contents);
            let exp_fee = fee_for(target_height, &exp_counts, vec![P2PKH_STANDARD_OUTPUT_SIZE]);
            let mut builder = Builder::new(network(), target_height, build_config);
            let spent = add_contents(&mut builder, &wallet, &contents);
            builder.add_transparent_output(&recipient, Zatoshis::ZERO).unwrap();

            let fee = builder.fee();
            let result = builder.pczt(&ConstantFee(spent)).unwrap();

            prop_assert_eq!(fee, exp_fee);
            check_bundles(&result, &BundleForms::DEFAULT, &exp_counts)?;
        }
    }
}

proptest! {
    // Each case builds a bundle with the largest padding.
    #![proptest_config(ProptestConfig::with_cases(1))]

    #[test]
    fn a_builder_pads_a_bundle_to_the_largest_minimum(
        wallet in arb_wallet(),
        pool in arb_action_pool(),
        recipient in arb_transparent_addr(),
    ) {
        let padding = BundlePadding {
            bundle_required: false,
            pad_to_minimum: Some(u8::MAX),
        };
        let form = ActionBundleForm::new(padding, ActionOutputs::Enabled);
        let target_height = activation(NetworkUpgrade::Nu8);
        let contents = contents_of(pool, BundleContents::new(1, 0));
        let forms = with_action_form(pool, form);
        let exp_counts = exp_counts(&forms, &contents);
        let mut builder = wallet.builder(target_height, TxVersion::V6, forms);
        let spent = add_contents(&mut builder, &wallet, &contents);
        builder.add_transparent_output(&recipient, Zatoshis::ZERO).unwrap();

        let result = builder.pczt(&ConstantFee(spent)).unwrap();

        prop_assert_eq!(exp_counts.shielded_cost(), usize::from(u8::MAX));
        check_bundles(&result, &forms, &exp_counts)?;
    }
}
