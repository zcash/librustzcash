//! The Orchard and the Ironwood bundles whose outputs are disabled.

use orchard::{
    bundle::{Authorized, BatchValidator, Flags},
    circuit::{OrchardCircuitVersion, ProvingKey, VerifyingKey},
    keys::SpendAuthorizingKey,
};
use zcash_protocol::value::BalanceError;

use crate::transaction::{
    sighash::{PrecomputedSighashData, SignableInput, V7SighashData, V7SignatureContext},
    tests::with_test_transparent_auth,
};

use super::*;

/// Fails unless the flags are the default flags of the bundle version, except that `enableOutputs`
/// is 0.
fn check_flags(flags: &Flags, bundle_version: BundleVersion) -> Result<(), TestCaseError> {
    let default_flags = bundle_version.default_flags();
    prop_assert!(!flags.outputs_enabled());
    prop_assert_eq!(flags.spends_enabled(), default_flags.spends_enabled());
    prop_assert_eq!(
        flags.cross_address_enabled(),
        default_flags.cross_address_enabled()
    );
    Ok(())
}

/// Returns the counts of a transaction whose only shielded bundle has these Actions.
fn counts_of(pool: ShieldedPool, actions: usize) -> ShieldedCounts {
    match pool {
        ShieldedPool::Sapling => panic!("a Sapling bundle has no Actions"),
        ShieldedPool::Orchard => action_counts(actions, 0),
        ShieldedPool::Ironwood => action_counts(0, actions),
    }
}

fn action_bundle(result: &PcztResult<LocalNetwork>, pool: ShieldedPool) -> &orchard::pczt::Bundle {
    let bundle = match pool {
        ShieldedPool::Sapling => panic!("a Sapling bundle has no Actions"),
        ShieldedPool::Orchard => result.pczt_parts.orchard.as_ref(),
        ShieldedPool::Ironwood => result.pczt_parts.ironwood.as_ref(),
    };
    bundle.expect("the PCZT has a bundle of the pool")
}

/// Fails unless the outputs of the bundle are disabled, and the output of each Action has the value
/// zero.
fn check_outputs_disabled(bundle: &orchard::pczt::Bundle) -> Result<(), TestCaseError> {
    check_flags(bundle.flags(), *bundle.bundle_version())?;
    for action in bundle.actions() {
        prop_assert_eq!(*action.output().value(), Some(NoteValue::ZERO));
    }
    Ok(())
}

/// Returns a builder that spends the first notes of `pool`, and pays their value less the fee to
/// `recipient`. The outputs of the bundle of `pool` are disabled. Returns also the expected counts
/// and the expected fee.
fn withdrawal(
    wallet: &Wallet,
    pool: ShieldedPool,
    spends: usize,
    target_height: BlockHeight,
    version: TxVersion,
    padding: BundlePadding,
    recipient: &TransparentAddress,
) -> (Builder<LocalNetwork, ()>, ShieldedCounts, Zatoshis) {
    let form = ActionBundleForm::new(padding, ActionOutputs::Disabled);
    let mut builder = wallet.builder(target_height, version, with_action_form(pool, form));
    for index in 0..spends {
        builder.spend(pool, wallet, index).unwrap();
    }
    let min_actions = padding
        .bundle_type()
        .num_actions(Flags::OUTPUTS_DISABLED, 1, 0);
    let exp_counts = counts_of(pool, spends.max(min_actions.unwrap()));
    let exp_fee = fee_for(target_height, &exp_counts, vec![P2PKH_STANDARD_OUTPUT_SIZE]);
    let spent = (NOTE_VALUE * spends).unwrap();
    let paid = (spent - exp_fee).unwrap();
    builder.add_transparent_output(recipient, paid).unwrap();
    (builder, exp_counts, exp_fee)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// The builder derives the flags from the default flags of the bundle version, so this also
    /// holds before NU6.3, where the Orchard pool permits transfers between addresses.
    #[test]
    fn a_builder_builds_a_withdrawal_with_outputs_disabled(
        wallet in arb_wallet(),
        spends in 1..=MAX_SPENDS,
        padding in arb_bundle_padding(MAX_PADDING),
        recipient in arb_transparent_addr(),
    ) {
        let before_nu6_3 = (activation(NetworkUpgrade::Nu6_3) - 1, &[TxVersion::V5][..]);
        let from_nu6_3 = IRONWOOD_EPOCHS.map(|(upgrade, versions)| (activation(upgrade), versions));
        for (target_height, versions) in from_nu6_3.into_iter().chain([before_nu6_3]) {
            for version in versions.iter().copied() {
                let pools = [ShieldedPool::Orchard, ShieldedPool::Ironwood]
                    .into_iter()
                    .filter(|pool| *pool == ShieldedPool::Orchard || version.has_ironwood());
                for pool in pools {
                    let (builder, exp_counts, exp_fee) = withdrawal(
                        &wallet, pool, spends, target_height, version, padding, &recipient,
                    );

                    let fee = builder.fee();
                    let result = builder.pczt(&zip317::FeeRule::standard()).unwrap();

                    prop_assert_eq!(fee, exp_fee);
                    prop_assert_eq!(pczt_counts(&result), exp_counts);
                    check_outputs_disabled(action_bundle(&result, pool))?;
                }
            }
        }
    }
}

/// Returns the bundle of `pool` in a transaction, with the signature digest of each Action and the
/// digest of the binding signature.
fn signed_bundle(
    tx: &Transaction,
    pool: ShieldedPool,
) -> (
    &orchard::Bundle<Authorized, ZatBalance>,
    Vec<[u8; 32]>,
    [u8; 32],
) {
    let (bundle, action_context, binding_context) = match pool {
        ShieldedPool::Sapling => panic!("a Sapling bundle has no Actions"),
        ShieldedPool::Orchard => (
            tx.orchard_bundle(),
            (|index| V7SignatureContext::OrchardAction { index }) as fn(usize) -> _,
            V7SignatureContext::OrchardBinding,
        ),
        ShieldedPool::Ironwood => (
            tx.ironwood_bundle(),
            (|index| V7SignatureContext::IronwoodAction { index }) as fn(usize) -> _,
            V7SignatureContext::IronwoodBinding,
        ),
    };
    let bundle = bundle.expect("the transaction has a bundle of the pool");
    let actions = bundle.actions().len();
    let unauthorized = with_test_transparent_auth(tx.clone().into_data(), vec![], vec![]);
    let (action_sighashes, binding_sighash) = if tx.version() == TxVersion::V7 {
        let data = V7SighashData::from_authorizing_context(&unauthorized, &()).unwrap();
        let digest = |context: V7SignatureContext| *data.signature_hash(&context).unwrap().as_ref();
        let action_sighashes = (0..actions).map(|i| digest(action_context(i))).collect();
        (action_sighashes, digest(binding_context))
    } else {
        let data = PrecomputedSighashData::new(unauthorized, &()).unwrap();
        let sighash = *data
            .signature_hash(&SignableInput::Shielded)
            .unwrap()
            .as_ref();
        (vec![sighash; actions], sighash)
    };
    (bundle, action_sighashes, binding_sighash)
}

/// Builds and proves a transaction that withdraws two notes from `pool`, in a bundle whose outputs
/// are disabled. Fails unless the decoded transaction has the expected form, and its proof and
/// its signatures are valid.
fn check_proved_withdrawal(
    wallet: &Wallet,
    pool: ShieldedPool,
    target_height: BlockHeight,
    version: TxVersion,
    circuit_version: OrchardCircuitVersion,
    recipient: &TransparentAddress,
) -> Result<(), TestCaseError> {
    const SPENDS: usize = 2;
    let (builder, exp_counts, exp_fee) = withdrawal(
        wallet,
        pool,
        SPENDS,
        target_height,
        version,
        BundlePadding::DEFAULT,
        recipient,
    );
    let ask = SpendAuthorizingKey::from(&wallet.actions(pool).sk);
    let branch = BranchId::for_height(&network(), target_height);

    let built = builder
        .mock_build(
            &TransparentSigningSet::new(),
            &[],
            &[ask],
            UnwrapErr(SysRng),
        )
        .unwrap();
    let tx = check_round_trip(built.transaction(), branch)?;
    let fee = tx.fee_paid(|_| Ok::<_, BalanceError>(None)).unwrap();
    let (bundle, action_sighashes, binding_sighash) = signed_bundle(&tx, pool);
    let vk = VerifyingKey::build(circuit_version);
    let mut validator = BatchValidator::new(&vk);
    validator
        .add_bundle_with_sighashes(bundle, &action_sighashes, binding_sighash)
        .unwrap();
    let is_valid = validator.validate(UnwrapErr(SysRng));

    prop_assert_eq!(tx.version(), version);
    prop_assert_eq!(fee, Some(exp_fee));
    check_flags(bundle.flags(), bundle.bundle_version())?;
    prop_assert_eq!(counts_of(pool, bundle.actions().len()), exp_counts);
    prop_assert_eq!(
        *bundle.value_balance(),
        ZatBalance::from((NOTE_VALUE * SPENDS).unwrap())
    );
    prop_assert!(is_valid);
    Ok(())
}

proptest! {
    // Each case creates a proof for each transaction version.
    #![proptest_config(ProptestConfig::with_cases(1))]

    #[test]
    fn a_proved_orchard_bundle_with_outputs_disabled_is_valid(
        wallet in arb_wallet(),
        recipient in arb_transparent_addr(),
    ) {
        for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
            check_proved_withdrawal(
                &wallet,
                ShieldedPool::Orchard,
                activation(NetworkUpgrade::Nu8),
                version,
                OrchardCircuitVersion::PostNu6_3,
                &recipient,
            )?;
        }
    }

    #[test]
    fn a_proved_orchard_bundle_before_nu6_3_with_outputs_disabled_is_valid(
        wallet in arb_wallet(),
        recipient in arb_transparent_addr(),
    ) {
        check_proved_withdrawal(
            &wallet,
            ShieldedPool::Orchard,
            activation(NetworkUpgrade::Nu6_3) - 1,
            TxVersion::V5,
            OrchardCircuitVersion::FixedPostNu6_2,
            &recipient,
        )?;
    }

    #[test]
    fn a_proved_ironwood_bundle_with_outputs_disabled_is_valid(
        wallet in arb_wallet(),
        recipient in arb_transparent_addr(),
    ) {
        for version in [TxVersion::V6, TxVersion::V7] {
            check_proved_withdrawal(
                &wallet,
                ShieldedPool::Ironwood,
                activation(NetworkUpgrade::Nu8),
                version,
                OrchardCircuitVersion::PostNu6_3,
                &recipient,
            )?;
        }
    }

    /// The PCZT roles of the `orchard` crate finalize, sign, update, prove and extract the bundle,
    /// in this order.
    #[test]
    fn the_pczt_roles_complete_a_deferred_bundle_with_outputs_disabled(
        wallet in arb_wallet(),
        // The roles of this crate take the digest as an argument.
        sighash in uniform32(any::<u8>()),
    ) {
        let target_height = activation(NetworkUpgrade::Nu7);
        let pk = ProvingKey::build(OrchardCircuitVersion::PostNu6_3);
        let vk = pk.verifying_key();
        // The value leaves each pool for a pool that accepts it.
        for (pool, destination) in [
            (ShieldedPool::Orchard, ShieldedPool::Ironwood),
            (ShieldedPool::Ironwood, ShieldedPool::Sapling),
        ] {
            let forms = disabling_outputs(pool);
            let mut builder = deferred_builder(target_height, TxVersion::V6, forms);
            builder.spend(pool, &wallet, 0).unwrap();
            // The destination does not change the fee, which does not depend on the value.
            let mut with_output = deferred_builder(target_height, TxVersion::V6, forms);
            with_output.spend(pool, &wallet, 0).unwrap();
            with_output.output(destination, &wallet, NOTE_VALUE).unwrap();
            let crossing = (NOTE_VALUE - with_output.fee()).unwrap();
            builder.output(destination, &wallet, crossing).unwrap();
            let result = builder.pczt(&zip317::FeeRule::standard()).unwrap();
            let (bundle, meta) = match pool {
                ShieldedPool::Sapling => panic!("a Sapling bundle has no Actions"),
                ShieldedPool::Orchard => (result.pczt_parts.orchard, result.orchard_meta),
                ShieldedPool::Ironwood => (result.pczt_parts.ironwood, result.ironwood_meta),
            };
            let mut bundle = bundle.unwrap();
            let index = meta.spend_action_index(0).unwrap();
            let ActionNotes { sk, notes, anchor } = wallet.actions(pool);
            let witness = notes[0].1.clone();

            bundle.finalize_io(sighash, UnwrapErr(SysRng)).unwrap();
            let ask = SpendAuthorizingKey::from(sk);
            bundle.actions_mut()[index].sign(sighash, &ask, UnwrapErr(SysRng)).unwrap();
            bundle
                .update_with(|mut updater| {
                    updater.set_anchor(*anchor)?;
                    updater.update_action_with(index, |mut action| {
                        action.set_spend_witness(witness);
                        Ok(())
                    })
                })
                .unwrap();
            bundle.create_proof(&pk, UnwrapErr(SysRng)).unwrap();
            let extracted = bundle
                .extract::<ZatBalance>()
                .unwrap()
                .expect("the bundle has Actions")
                .apply_binding_signature(sighash, UnwrapErr(SysRng))
                .expect("every Action has a valid signature");
            let mut validator = BatchValidator::new(&vk);
            validator.add_bundle(&extracted, sighash).unwrap();
            let is_valid = validator.validate(UnwrapErr(SysRng));

            check_flags(extracted.flags(), extracted.bundle_version())?;
            prop_assert_eq!(*extracted.value_balance(), ZatBalance::from(NOTE_VALUE));
            prop_assert!(is_valid);
        }
    }
}
