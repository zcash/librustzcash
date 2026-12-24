//! End-to-end test of the migration pipeline for a typical wallet, using only the crate's public API.
//! It doubles as a usage example: plan the denomination plan, plan the preparation transactions, build and
//! pre-sign one, then build and pre-sign a pool-crossing transfer.

// Network-less planner arithmetic at the pre-Revision-2 marginal fee.
#![allow(deprecated)]

use orchard::keys::{FullViewingKey, SpendAuthorizingKey};
use rand_chacha::ChaCha8Rng;
use rand_core::SeedableRng;
use zcash_protocol::value::COIN;

use super::test_util::{
    TARGET_HEIGHT, account_derivation, assert_every_spend_is_identifiable, regtest_network,
    single_note_witness, spending_key,
};
use super::{build_prep_tx, build_transfer_pczt, sign_pczt};
use zcash_primitives::transaction::fees::zip317::MARGINAL_FEE;
use zcash_primitives::transaction::fees::{FeeRule as _, transparent, zip317};
use zcash_protocol::consensus::{BlockHeight, Parameters as _};
use zcash_protocol::value::Zatoshis;
use zcash_protocol::zip315::TargetHeight;
use zcash_protocol::zip318::{CROSSING_DESTINATION_ACTIONS, CROSSING_SOURCE_ACTIONS};

use crate::denomination::{MIGRATION_MAX_PREPARED_NOTES_PER_RUN, plan_denominations};
use crate::preparation::{PREP_TX_ACTIONS, PrepInput, plan_preparation};
use crate::testing::preparation_rules;

/// denomination plan -> preparation plan -> build + sign a preparation transaction -> build + sign a
/// pool-crossing transfer, for a typical single-note wallet.
#[test]
fn migration_pipeline_end_to_end() {
    let seed = 42u64;
    let params = regtest_network(true);

    // The account, and (conceptually) its single spendable Orchard note holding the whole balance.
    let sk = spending_key(seed);
    let fvk = FullViewingKey::from(&sk);
    let ask = SpendAuthorizingKey::from(&sk);
    let balance = 78 * COIN;

    // 1. Denomination planning: decompose the balance into canonical self-funding denominations, accounting
    //    the true preparation cost (via the real preparation planner) at each step.
    let rules = preparation_rules();
    let prep_fee = rules.fee();
    let buffer = Zatoshis::const_from_u64(
        (CROSSING_SOURCE_ACTIONS + CROSSING_DESTINATION_ACTIONS) as u64 * MARGINAL_FEE.into_u64(),
    );
    let balance_zats = [Zatoshis::const_from_u64(balance)];
    let prep_tx_count = |funding: &[Zatoshis]| {
        plan_preparation(&balance_zats, funding, rules)
            .ok()
            .map(|p| p.transaction_count())
    };
    let split = {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        plan_denominations(
            Zatoshis::const_from_u64(balance),
            balance_zats.len(),
            MIGRATION_MAX_PREPARED_NOTES_PER_RUN,
            buffer,
            rules,
            &prep_tx_count,
            &mut rng,
        )
    };
    let funding = split.migration_outputs();
    assert!(!funding.is_empty(), "the balance yields funding notes");

    // 2. Preparation: plan the send-to-self transactions that mint those funding notes. A typical
    //    wallet (one note, a handful of funding notes) prepares in a single transaction.
    let prep = plan_preparation(&balance_zats, &funding, rules)
        .expect("the balance funds the preparation");
    assert_eq!(prep.layer_count(), 1);
    assert_eq!(prep.transaction_count(), 1);

    // 3. Build + pre-sign the preparation transaction. The wallet backend resolves the transaction's
    //    single input (PrepInput::Wallet { index: 0, .. }) to the account's note plaintext; no
    //    witness and no anchor exist at build time (ZIP 374 deferral).
    let tx = &prep.layers()[0][0];
    assert!(matches!(tx.inputs(), [PrepInput::Wallet { index: 0, .. }]));
    let (note, _path, _anchor) = single_note_witness(&fvk, balance, seed);
    let prep_expiry = u32::from(crate::scheduling::expiry_height(
        &crate::scheduling::BlockSpacing::UNIFORM,
        TargetHeight::from(TARGET_HEIGHT),
    ));
    let (prep_pczt, placed) = build_prep_tx(
        &params,
        TargetHeight::from(TARGET_HEIGHT),
        prep_expiry,
        &fvk,
        vec![note],
        tx.outputs(),
        Some(&account_derivation(seed)),
        ChaCha8Rng::seed_from_u64(seed + 1),
    )
    .expect("the preparation transaction builds");
    assert_eq!(
        prep_pczt.orchard().actions().len(),
        PREP_TX_ACTIONS,
        "the preparation bundle is padded to exactly 16 actions"
    );
    assert_eq!(placed.len(), tx.outputs().len(), "every output is located");
    // Every spend the preparation transaction needs authorized is identifiable to an external
    // Signer: the real spend plus one wallet-controlled zero-value spend per change output.
    assert_eq!(
        assert_every_spend_is_identifiable(&prep_pczt),
        1 + tx.outputs().len(),
    );

    // The REAL constructed preparation transaction pays exactly the canonical ZIP-317 fee of its
    // padded shape: the value its spends bring in, minus the value its outputs (including change
    // and zero-valued dummies) carry out, is the fee the planner reserved per transaction.
    let fee_rule = zip317::FeeRule::standard();
    let expected_prep_fee = fee_rule
        .fee_required(
            &params,
            BlockHeight::from_u32(TARGET_HEIGHT),
            core::iter::empty::<transparent::InputSize>(),
            core::iter::empty::<usize>(),
            0,
            0,
            PREP_TX_ACTIONS,
            0,
        )
        .expect("the canonical preparation fee computes");
    assert_eq!(
        expected_prep_fee, prep_fee,
        "the planner's per-transaction reserve is the rule's fee for the padded shape"
    );
    // The transaction's only spend is the wallet note supplied above (`balance`); its outputs
    // (funding notes, change, and zero-valued padding dummies) are read back from the built PCZT.
    let prep_out = bundle_output_value(prep_pczt.orchard());
    assert_eq!(
        balance - prep_out,
        u64::from(expected_prep_fee),
        "the built preparation transaction pays exactly the canonical fee"
    );
    let network = params.network_type();
    sign_pczt(
        ChaCha8Rng::seed_from_u64(seed + 2),
        prep_pczt,
        network,
        &ask,
    )
    .expect("pre-signing the preparation transaction");

    // 4. Build + pre-sign a pool-crossing transfer for one funding note (witnessed directly here, as
    //    it would be once the preparation transaction is mined). It sends exactly the canonical
    //    denomination into the Ironwood pool.
    let crossing = split.crossing_values()[0];
    let funding_value = funding[0];
    // Only the funding note itself is needed: the transfer's anchors and its witness are
    // DEFERRED to proving time (ZIP 374), installed through the PCZT Updater role.
    let (fnote, _fpath, _fanchor) = single_note_witness(&fvk, u64::from(funding_value), seed + 2);
    let transfer_pczt = build_transfer_pczt(
        &params,
        TargetHeight::from(TARGET_HEIGHT),
        TARGET_HEIGHT + 40_000,
        &fvk,
        fnote,
        crossing,
        Some(&account_derivation(seed)),
        ChaCha8Rng::seed_from_u64(seed + 3),
    )
    .expect("the transfer builds");
    // Likewise for the transfer's single real Orchard spend.
    assert_eq!(assert_every_spend_is_identifiable(&transfer_pczt), 1);

    // The REAL constructed transfer pays exactly the canonical fee of the 2-Orchard +
    // 1-Ironwood-action transfer
    // shape (which is the buffer each prepared note carries), and crosses exactly the planned
    // canonical denomination into the Ironwood pool.
    let expected_transfer_fee = fee_rule
        .fee_required(
            &params,
            BlockHeight::from_u32(TARGET_HEIGHT),
            core::iter::empty::<transparent::InputSize>(),
            core::iter::empty::<usize>(),
            0,
            0,
            CROSSING_SOURCE_ACTIONS,
            CROSSING_DESTINATION_ACTIONS,
        )
        .expect("the canonical transfer fee computes");
    assert_eq!(
        expected_transfer_fee, buffer,
        "the per-note buffer is the rule's fee for the transfer shape"
    );
    // The transfer's only spend is the funding note supplied above (`funding_value`); the value
    // that crosses is the Ironwood bundle's output total, and the change stays in Orchard.
    let orchard_out = bundle_output_value(transfer_pczt.orchard());
    let ironwood_out = bundle_output_value(transfer_pczt.ironwood());
    assert_eq!(
        transfer_pczt.orchard().actions().len(),
        CROSSING_SOURCE_ACTIONS,
        "the transfer's Orchard bundle is padded to the canonical two actions"
    );
    assert_eq!(
        transfer_pczt.ironwood().actions().len(),
        CROSSING_DESTINATION_ACTIONS,
        "the transfer's Ironwood bundle is a single unpadded action"
    );
    assert_eq!(
        ironwood_out,
        u64::from(crossing),
        "the value crossing the turnstile is exactly the planned canonical denomination"
    );
    assert_eq!(
        u64::from(funding_value) - orchard_out - ironwood_out,
        u64::from(expected_transfer_fee),
        "the built transfer pays exactly the canonical fee"
    );
    sign_pczt(
        ChaCha8Rng::seed_from_u64(seed + 4),
        transfer_pczt,
        network,
        &ask,
    )
    .expect("pre-signing the transfer");
}

/// The total output value a PCZT bundle carries (padded dummy outputs hold zero). Spend values are
/// redactable and expose no getter; the tests know the input values they supplied.
fn bundle_output_value(bundle: &pczt::orchard::Bundle) -> u64 {
    bundle
        .actions()
        .iter()
        .map(|action| action.output().value().unwrap_or(0))
        .sum()
}
