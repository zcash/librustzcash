//! The Sapling bundles without Output descriptions.

use sapling::value::CommitmentSum;
use transparent::address::Script;
use zcash_protocol::value::BalanceError;

use crate::transaction::{
    sighash::{PrecomputedSighashData, SignableInput, V7SighashData, V7SignatureContext},
    tests::with_test_transparent_auth,
};

use super::*;

/// The epochs of [`network`] in which a Sapling bundle can be built for a PCZT, with the
/// transaction versions that can hold it there.
const SAPLING_EPOCHS: [(NetworkUpgrade, &[TxVersion]); 3] = [
    (
        NetworkUpgrade::Nu6_3,
        &[TxVersion::V4, TxVersion::V5, TxVersion::V6],
    ),
    (NetworkUpgrade::Nu7, &[TxVersion::V5, TxVersion::V6]),
    (
        NetworkUpgrade::Nu8,
        &[TxVersion::V5, TxVersion::V6, TxVersion::V7],
    ),
];

/// Returns a builder that spends the first Sapling notes of the wallet, and pays their value less
/// the fee to `recipient`. The Sapling bundle has no padding. Returns also the expected counts and
/// the expected fee.
fn withdrawal(
    wallet: &Wallet,
    spends: usize,
    target_height: BlockHeight,
    version: TxVersion,
    recipient: &TransparentAddress,
) -> (Builder<LocalNetwork, ()>, ShieldedCounts, Zatoshis) {
    let mut builder = wallet.builder(target_height, version, WITHOUT_SAPLING_PADDING);
    for index in 0..spends {
        builder.spend(ShieldedPool::Sapling, wallet, index).unwrap();
    }
    let exp_counts = ShieldedCounts::new(spends, 0, 0, 0, 0);
    let exp_fee = fee_for(target_height, &exp_counts, vec![P2PKH_STANDARD_OUTPUT_SIZE]);
    let paid = ((NOTE_VALUE * spends).unwrap() - exp_fee).unwrap();
    builder.add_transparent_output(recipient, paid).unwrap();
    (builder, exp_counts, exp_fee)
}

/// Fails unless each spend authorization signature and the binding signature of the Sapling bundle
/// is valid for its digest. The transaction has no transparent inputs.
fn check_signatures(tx: &Transaction) -> Result<(), TestCaseError> {
    let bundle = tx.sapling_bundle().expect("the transaction spends a note");
    let no_values: Vec<Zatoshis> = vec![];
    let no_scripts: Vec<Script> = vec![];
    let unauthorized = with_test_transparent_auth(tx.clone().into_data(), no_values, no_scripts);
    let spends = bundle.shielded_spends().len();
    let (spend_sighashes, binding_sighash) = if tx.version() == TxVersion::V7 {
        let data = V7SighashData::from_authorizing_context(&unauthorized, &()).unwrap();
        let digest = |context: V7SignatureContext| *data.signature_hash(&context).unwrap().as_ref();
        let spend_sighashes = (0..spends)
            .map(|index| digest(V7SignatureContext::SaplingSpend { index }))
            .collect();
        (spend_sighashes, digest(V7SignatureContext::SaplingBinding))
    } else {
        let data = PrecomputedSighashData::new(unauthorized, &()).unwrap();
        let sighash = *data
            .signature_hash(&SignableInput::Shielded)
            .unwrap()
            .as_ref();
        (vec![sighash; spends], sighash)
    };
    for (spend, sighash) in bundle.shielded_spends().iter().zip(&spend_sighashes) {
        prop_assert!(spend.rk().verify(sighash, spend.spend_auth_sig()).is_ok());
    }
    // The bundle has no output, so the spends alone make up the binding validating key.
    let bvk = bundle
        .shielded_spends()
        .iter()
        .map(|spend| spend.cv())
        .sum::<CommitmentSum>()
        .into_bvk(i64::from(*bundle.value_balance()));
    let binding_signature = &bundle.authorization().binding_sig;
    prop_assert!(bvk.verify(&binding_sighash, binding_signature).is_ok());
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn a_builder_builds_a_sapling_withdrawal_without_outputs_if_the_form_has_none(
        wallet in arb_wallet(),
        spends in 1..=MAX_SPENDS,
        recipient in arb_transparent_addr(),
    ) {
        for (upgrade, versions) in SAPLING_EPOCHS {
            let target_height = activation(upgrade);
            for version in versions.iter().copied() {
                let (builder, exp_counts, exp_fee) =
                    withdrawal(&wallet, spends, target_height, version, &recipient);

                let fee = builder.fee();
                let result = builder.pczt(&zip317::FeeRule::standard()).unwrap();

                prop_assert_eq!(fee, exp_fee);
                prop_assert_eq!(pczt_counts(&result), exp_counts);
            }
        }
    }

    /// The Sapling proofs of this test are mock values.
    #[test]
    fn a_built_transaction_with_a_sapling_bundle_without_outputs_is_signed_and_decoded(
        wallet in arb_wallet(),
        spends in 1..=MAX_SPENDS,
        recipient in arb_transparent_addr(),
    ) {
        for (upgrade, versions) in SAPLING_EPOCHS {
            let target_height = activation(upgrade);
            let branch = BranchId::for_height(&network(), target_height);
            for version in versions.iter().copied() {
                let (builder, exp_counts, exp_fee) =
                    withdrawal(&wallet, spends, target_height, version, &recipient);

                let built = builder
                    .mock_build(
                        &TransparentSigningSet::new(),
                        core::slice::from_ref(&wallet.extsk),
                        &[],
                        UnwrapErr(SysRng),
                    )
                    .unwrap();
                let tx = check_round_trip(built.transaction(), branch)?;
                let fee = tx.fee_paid(|_| Ok::<_, BalanceError>(None)).unwrap();
                let bundle = tx.sapling_bundle().expect("the transaction spends a note");

                prop_assert_eq!(tx.version(), version);
                prop_assert_eq!(fee, Some(exp_fee));
                prop_assert_eq!(bundle.shielded_spends().len(), exp_counts.sapling_spends());
                prop_assert_eq!(bundle.shielded_outputs().len(), exp_counts.sapling_outputs());
                check_signatures(&tx)?;
            }
        }
    }

    /// The PCZT roles of the `sapling-crypto` crate finalize, sign, update, prove and extract the
    /// bundle, in this order. The proofs are mock values.
    #[test]
    fn the_pczt_roles_complete_a_deferred_sapling_bundle_without_outputs(
        wallet in arb_wallet(),
        // The roles of this crate take the digest as an argument.
        sighash in uniform32(any::<u8>()),
    ) {
        let target_height = activation(NetworkUpgrade::Nu8);
        let mut builder =
            deferred_builder(target_height, TxVersion::V7, WITHOUT_SAPLING_PADDING);
        builder.spend(ShieldedPool::Sapling, &wallet, 0).unwrap();
        // The destination does not change the fee, which does not depend on the value.
        let mut with_output = deferred_builder(target_height, TxVersion::V7, WITHOUT_SAPLING_PADDING);
        with_output.spend(ShieldedPool::Sapling, &wallet, 0).unwrap();
        with_output.output(ShieldedPool::Ironwood, &wallet, NOTE_VALUE).unwrap();
        let crossing = (NOTE_VALUE - with_output.fee()).unwrap();
        builder.output(ShieldedPool::Ironwood, &wallet, crossing).unwrap();
        let result = builder.pczt(&zip317::FeeRule::standard()).unwrap();
        let index = result.sapling_meta.spend_index(0).unwrap();
        let mut bundle = result.pczt_parts.sapling.unwrap();
        let expsk = wallet.extsk.expsk();
        let (_, witness) = wallet.sapling[0].clone();

        bundle.finalize_io(sighash, UnwrapErr(SysRng)).unwrap();
        bundle.spends_mut()[index].sign(sighash, expsk.ask(), UnwrapErr(SysRng)).unwrap();
        bundle
            .update_with(|mut updater| {
                updater.set_anchor(wallet.sapling_anchor)?;
                updater.update_spend_with(index, |mut spend| {
                    spend.set_witness(witness)?;
                    spend.set_proof_generation_key(expsk.proof_generation_key())
                })
            })
            .unwrap();
        bundle.create_proofs(&MockSpendProver, &MockOutputProver, UnwrapErr(SysRng)).unwrap();
        let extracted = bundle
            .extract::<ZatBalance>()
            .unwrap()
            .expect("the bundle has a spend")
            .apply_binding_signature(sighash, UnwrapErr(SysRng))
            .expect("every spend has a valid signature");
        let bvk = extracted
            .shielded_spends()
            .iter()
            .map(|spend| spend.cv())
            .sum::<CommitmentSum>()
            .into_bvk(i64::from(*extracted.value_balance()));

        prop_assert_eq!(extracted.shielded_spends().len(), 1);
        prop_assert!(extracted.shielded_outputs().is_empty());
        prop_assert_eq!(*extracted.value_balance(), ZatBalance::from(NOTE_VALUE));
        prop_assert!(bvk.verify(&sighash, &extracted.authorization().binding_sig).is_ok());
    }
}
