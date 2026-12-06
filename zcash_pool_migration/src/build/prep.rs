//! Building one note-preparation transaction as an unproven, exactly-16-action Orchard PCZT.
//!
//! # The mathematical problem
//!
//! Note preparation restructures a wallet's existing Orchard notes into the exact self-funding notes a
//! migration needs (one per planned pool-crossing, each worth its denomination plus the transfer fee),
//! using wallet-internal send-to-self transactions. Formally it is a degree-constrained
//! *merge-and-split value flow*:
//!
//! - The *sources* are the wallet's spendable note values `W = {w_1, ..., w_m}` (in zatoshi); the
//!   *sinks* are the funding-note values `F = {f_1, ..., f_l}` chosen by
//!   [`denomination`](crate::denomination), plus at most one residual `r`.
//! - A transaction `t = (I_t, O_t)` spends the notes `I_t` and creates the notes `O_t` subject to
//!   three constraints:
//!   - *budget*: `|I_t| + |O_t| <= A`, where `A` is [`PREP_TX_ACTIONS`], i.e. 16 Orchard actions;
//!   - *balance*: `sum(I_t) = sum(O_t) + phi`, where `phi` is the ZIP-317 fee of a padded `A`-action
//!     transaction (so every preparation transaction costs the same `phi`);
//!   - *structure*: each note is spent by at most one transaction (Orchard notes are spent atomically),
//!     and the spend graph is acyclic (a later layer may spend an earlier layer's outputs).
//! - A *plan* is the resulting DAG of transactions whose final (unspent) notes are exactly `F` plus at
//!   most one residual worth a fee. Value is conserved end to end:
//!   `sum(W) = sum(F) + r + |T| * phi`, where `|T|` is the number of transactions.
//!
//! Because an output may take *any* value (internal change is free), exactness is never required, so
//! this is NOT a subset-sum problem. It is a *fixed-charge network flow* (NP-hard in general) whose
//! divisible-value, uniform-fee instance decomposes into two classic k-ary trees, a consolidation
//! merge tree (many sub-quantum notes into one) and a split tree (one large note into many), and is
//! solved by
//! a greedy. The objective is lexicographic: feasibility first, then the fewest *layers* (each layer
//! waits for a confirmation and a boundary, so layers dominate the wall-clock), then the fewest
//! transactions (each a fixed fee `phi`).
//!
//! [`plan_preparation`](crate::preparation::plan_preparation) decides that DAG; THIS module realizes
//! one of its transactions. See the [`preparation`](crate::preparation) module for the planner, its
//! layering, and the k-ary lower bounds, and ZIP 318 for the constraints.
//!
//! # What this builder guarantees (per transaction)
//!
//! Given one [`PrepTransaction`](crate::preparation::PrepTransaction)'s resolved input notes (which the
//! wallet backend witnesses against `anchor`) and its output values, [`build_prep_tx`] produces an
//! unproven `pczt::Pczt` with these properties:
//!
//! - *value conservation*: `sum(spent notes) = sum(outputs) + phi`; an unbalanced request fails to
//!   build.
//! - *exactly `A` actions*: the Orchard bundle is padded to `A` with fabricated dummy actions
//!   (`pad_to_minimum`), so no preparation transaction is distinguishable from another by its action
//!   count (ZIP 318) and the real spend/output split is hidden.
//! - *internal, same-pool send-to-self*: every output (a funding, feeder, or residual note) is a
//!   wallet-controlled internal Orchard change note; there is no other pool and no external recipient.
//! - *locatable outputs*: it returns each requested output's real post-shuffle action index, so the
//!   caller can find the notes on-chain and spend the feeder notes in a later layer.
//! - *pure*: no database, wallet-backend, or network access; the RNG is a parameter.

use alloc::vec::Vec;

use rand_core::{CryptoRng, Rng};

use orchard::keys::{FullViewingKey, Scope};
use zcash_primitives::transaction::builder::{BundlePadding, DeferredPcztBuilder};
use zcash_primitives::transaction::fees::zip317::{
    FeeError as Zip317FeeError, FeeRule as Zip317FeeRule,
};
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::zip315::TargetHeight;

use super::{AccountDerivation, BuildError, finalize_pczt, output_action_index};
use crate::preparation::{PREP_TX_ACTIONS, PrepOutput};

/// The internal-scope diversifier index for the wallet's own preparation outputs.
const INTERNAL_ADDRESS_INDEX: u32 = 0;

/// One built preparation output: its real post-shuffle action index, the planner output it
/// realizes, and the RECOVERED note plaintext (see [`build_prep_tx`]).
pub type PlacedPrepOutput = (u32, PrepOutput, orchard::note::Note);

/// Build one note-preparation transaction as an unproven PCZT: spend every note in `spends` and create
/// one internal change note per output in `outputs` (a funding, feeder, or residual note), in an
/// Orchard bundle padded to exactly [`PREP_TX_ACTIONS`] actions with fabricated dummies.
///
/// NO anchor and NO witnesses are supplied ([ZIP 374] deferral, as for the transfers): `spends`
/// are bare notes, the emitted PCZT carries absent anchor and witness fields, and the consumer
/// installs the real anchor and each spent note's witness through the PCZT `Updater` role at
/// proving time, once the spent notes are mined. This is what makes a preparation transaction —
/// and everything downstream of it — SIGNABLE before its inputs are mined: a spent note's
/// plaintext fully determines the signed data, and its tree position matters only to the proof.
/// The `orchard_fvk` must own every spent note, and derives the internal scope every output is
/// addressed to. The spent notes must total the outputs plus the ZIP-317 fee of a padded
/// [`PREP_TX_ACTIONS`]-action transaction (the preparation planner reserves exactly this), or the
/// build does not balance.
///
/// The transaction is signed at build time but broadcast at its drawn scheduled height, so the
/// caller passes the `expiry_height` matching that schedule (the engine uses the canonical rolling
/// window of [`expiry_height`](crate::scheduling::expiry_height) at the scheduled height). It is
/// embedded as the transaction's `nExpiryHeight`, which the pre-signature commits to.
///
/// Returns the finalized PCZT and, for each requested output in order, its
/// `(action_index, output, note)`: the real post-shuffle action index (so the caller can locate
/// the note on-chain; the fabricated dummies are not returned) and the RECOVERED note plaintext.
/// The recovered note is what lets the engine build and sign the transactions that spend this
/// output — a later preparation layer or a transfer — before this transaction is ever broadcast:
/// the note's rho is the paired spend's nullifier and its rseed is drawn here, so mining changes
/// nothing about it.
///
/// # Errors
///
/// Returns [`BuildError`] if there are no spends or outputs, if the logical action count
/// (`spends + outputs`) exceeds [`PREP_TX_ACTIONS`], or if the builder/PCZT pipeline fails
/// (including when the spent notes do not balance the outputs plus the fee, and when
/// `target_height` precedes NU6.3, whose V6 format is what permits deferring the anchor).
///
/// `account_derivation` is the ZIP 32 account the spent notes belong to. When supplied, every
/// spend the transaction still needs a signature for — the real spends AND the wallet-controlled
/// zero-value spends the builder pairs with each change output — is stamped with the account's
/// Orchard key path, so an EXTERNAL Signer can identify them as the account's. Pass `None` only
/// when the account has no known derivation; a PCZT built without it can be signed in process
/// (see [`sign_pczt`](super::sign_pczt), which matches by key rather than by path) but not by a
/// derivation-matching Signer.
///
/// The caller supplies `rng`, which provides the randomness for building the transaction and for
/// signing its dummy spends. It must be a cryptographically secure RNG in production; tests can
/// pass a seeded one. This keeps the builder pure.
///
/// [ZIP 374]: https://zips.z.cash/zip-0374
#[allow(clippy::too_many_arguments)]
pub fn build_prep_tx<P, R>(
    params: &P,
    target_height: TargetHeight,
    expiry_height: u32,
    orchard_fvk: &FullViewingKey,
    spends: Vec<orchard::note::Note>,
    outputs: &[PrepOutput],
    account_derivation: Option<&AccountDerivation>,
    mut rng: R,
) -> Result<(pczt::Pczt, Vec<PlacedPrepOutput>), BuildError>
where
    P: Parameters + Clone,
    R: Rng + CryptoRng,
{
    if spends.is_empty() {
        return Err(BuildError::Balance(
            "preparation: no spendable notes".into(),
        ));
    }
    if outputs.is_empty() {
        return Err(BuildError::Balance("preparation: no outputs".into()));
    }
    let logical_actions = spends.len() + outputs.len();
    if logical_actions > PREP_TX_ACTIONS {
        return Err(BuildError::Balance(format!(
            "preparation: {logical_actions} logical actions exceed the \
             {PREP_TX_ACTIONS}-action budget"
        )));
    }

    // An Orchard-only send-to-self whose bundle is padded to exactly PREP_TX_ACTIONS actions with
    // orchard's fabricated dummies (`pad_to_minimum`); the Ironwood pool is unused (its bundle
    // type is irrelevant: nothing is added to it, so no Ironwood bundle is emitted).
    let mut builder = DeferredPcztBuilder::new::<Zip317FeeError>(
        params.clone(),
        BlockHeight::from(target_height),
        BundlePadding {
            bundle_required: false,
            pad_to_minimum: Some(PREP_TX_ACTIONS as u8),
        },
        BundlePadding::DEFAULT,
    )
    .map_err(|e| BuildError::Build(format!("preparation: builder: {e}")))?
    .with_expiry_height(BlockHeight::from_u32(expiry_height));

    for note in spends {
        builder
            .add_orchard_spend::<Zip317FeeError>(orchard_fvk.clone(), note)
            .map_err(|e| BuildError::Build(format!("preparation: add spend: {e}")))?;
    }

    let change_address = orchard_fvk.address_at(INTERNAL_ADDRESS_INDEX, Scope::Internal);
    let internal_ovk = orchard_fvk.to_ovk(Scope::Internal);
    for output in outputs {
        builder
            .add_orchard_change_output::<Zip317FeeError>(
                orchard_fvk.clone(),
                Some(internal_ovk.clone()),
                change_address,
                output.value(),
                MemoBytes::empty(),
            )
            .map_err(|e| BuildError::Build(format!("preparation: add output: {e}")))?;
    }

    let build_result = builder
        .build_for_pczt(&mut rng, &Zip317FeeRule::standard())
        .map_err(|e| BuildError::Build(format!("preparation: build: {e}")))?;

    // Un-shuffle and RECOVER: map each requested output to its real action index (the fabricated
    // dummies occupy the remaining actions) and reconstruct its note plaintext from the built
    // bundle — the recipient and rseed from the output, and rho from the paired spend's
    // nullifier. The recovered note is fixed at build time (mining only assigns its tree
    // position), which is what lets the engine sign this output's future spender now.
    let bundle = build_result
        .pczt_parts
        .orchard
        .as_ref()
        .ok_or_else(|| BuildError::Build("preparation: no orchard bundle was built".into()))?;
    let note_version = bundle.bundle_version().note_version();
    let placed: Vec<PlacedPrepOutput> = outputs
        .iter()
        .enumerate()
        .map(|(i, &out)| {
            let ai = output_action_index(&build_result.orchard_meta, i)?;
            let action = bundle.actions().get(ai as usize).ok_or_else(|| {
                BuildError::Build(format!("preparation: no action at index {ai}"))
            })?;
            let recipient = action.output().recipient().ok_or_else(|| {
                BuildError::Build("preparation: built output lacks its recipient".into())
            })?;
            let rseed = action.output().rseed().ok_or_else(|| {
                BuildError::Build("preparation: built output lacks its rseed".into())
            })?;
            // rho of an action's output note is the action's nullifier; the two share one
            // canonical base-field encoding, so the public byte round-trip cannot fail.
            let rho = orchard::note::Rho::from_bytes(&action.spend().nullifier().to_bytes())
                .into_option()
                .ok_or_else(|| {
                    BuildError::Build("preparation: nullifier is not a valid rho".into())
                })?;
            let note = orchard::note::Note::from_parts(
                recipient,
                orchard::value::NoteValue::from_raw(u64::from(out.value())),
                rho,
                rseed,
                note_version,
            )
            .into_option()
            .ok_or_else(|| {
                BuildError::Build("preparation: recovered note parts are invalid".into())
            })?;
            Ok((ai, out, note))
        })
        .collect::<Result<_, BuildError>>()?;

    let finalized = finalize_pczt(rng, params, build_result.pczt_parts, account_derivation)?;
    Ok((finalized, placed))
}

#[cfg(test)]
mod tests {
    // Network-less planner arithmetic at the pre-Revision-2 marginal fee.
    #![allow(deprecated)]

    use super::*;
    use proptest::prelude::*;
    use rand_chacha::ChaCha8Rng;
    use rand_core::SeedableRng;
    use zcash_protocol::value::COIN;

    use crate::build::test_util::{
        TARGET_HEIGHT, account, account_derivation, assert_every_spend_is_identifiable,
        regtest_network, shared_anchor_witnesses, single_note_witness,
    };
    use zcash_primitives::transaction::fees::zip317::MARGINAL_FEE;

    use crate::denomination::zat;

    /// The ZIP-317 fee of a padded [`PREP_TX_ACTIONS`]-action preparation transaction (each action
    /// costs one marginal fee), which the planner reserves per transaction.
    fn prep_fee() -> u64 {
        PREP_TX_ACTIONS as u64 * MARGINAL_FEE.into_u64()
    }

    /// The canonical rolling-window expiry for a transaction scheduled at the build height, as the
    /// engine embeds it.
    fn test_expiry() -> u32 {
        u32::from(crate::scheduling::expiry_height(
            &crate::scheduling::BlockSpacing::UNIFORM,
            TargetHeight::from(TARGET_HEIGHT),
        ))
    }

    /// The number of Orchard actions in the built transaction.
    fn action_count(pczt: &pczt::Pczt) -> usize {
        pczt.orchard().actions().len()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        /// Every built preparation transaction has EXACTLY `PREP_TX_ACTIONS` Orchard actions, for any
        /// mix of spends and outputs within the budget: `pad_to_minimum` always fills the bundle up to
        /// the fixed count with dummies, so no transaction is distinguishable by its action count.
        #[test]
        fn always_exactly_prep_tx_actions(
            out_zats in prop::collection::vec(1_000_000u64..(50 * COIN), 1..PREP_TX_ACTIONS),
            n_spend in 1usize..PREP_TX_ACTIONS,
            account_seed in any::<u64>(),
            note_seed in any::<u64>(),
        ) {
            let n_out = out_zats.len();
            // Fit spends and outputs into the budget; at least one spend (n_out <= PREP_TX_ACTIONS-1).
            let n_spend = n_spend.min(PREP_TX_ACTIONS - n_out);

            // The spends must fund the outputs plus the padded fee; split that total across the spend
            // notes (the remainder on the first), so the transaction balances exactly.
            let total_in = out_zats.iter().sum::<u64>() + prep_fee();
            let base = total_in / n_spend as u64;
            let mut spend_values = vec![base; n_spend];
            spend_values[0] += total_in % n_spend as u64;

            let fvk = account(account_seed);
            let (spends, _anchor) = shared_anchor_witnesses(&fvk, &spend_values, note_seed);
            let spends: Vec<_> = spends.into_iter().map(|(note, _)| note).collect();
            let outputs: Vec<PrepOutput> =
                out_zats.iter().map(|&v| PrepOutput::Funding(zat(v))).collect();

            let params = regtest_network(true);
            let rng = ChaCha8Rng::seed_from_u64(note_seed);
            let (pczt, placed) = build_prep_tx(
                &params,
                TargetHeight::from(TARGET_HEIGHT),
                test_expiry(),
                &fvk,
                spends,
                &outputs,
                None,
                rng,
            )
            .expect("a balanced preparation transaction builds");

            prop_assert_eq!(action_count(&pczt), PREP_TX_ACTIONS);
            prop_assert_eq!(placed.len(), outputs.len());
        }

        /// A single funding note fanned into up to `FUNDING_OUTPUTS_PER_TX` outputs builds into a
        /// padded transaction of exactly `PREP_TX_ACTIONS` actions, and each output is reported at its
        /// real action index with its planned value.
        #[test]
        fn builds_a_padded_funding_prep_tx(
            output_zats in prop::collection::vec(1u64..(50 * COIN), 1..14),
            account_seed in any::<u64>(),
            note_seed in any::<u64>(),
        ) {
            let fvk = account(account_seed);
            let outputs: Vec<PrepOutput> =
                output_zats.iter().map(|&v| PrepOutput::Funding(zat(v))).collect();
            // One spend that funds every output plus the padded fee.
            let spend_value = output_zats.iter().sum::<u64>() + prep_fee();
            let (note, _path, _anchor) = single_note_witness(&fvk, spend_value, note_seed);

            let params = regtest_network(true);
            let rng = ChaCha8Rng::seed_from_u64(note_seed);
            let (pczt, placed) = build_prep_tx(
                &params,
                TargetHeight::from(100),
                test_expiry(),
                &fvk,
                vec![note],
                &outputs,
                None,
                rng,
            )
            .expect("a balanced preparation transaction should build");

            prop_assert_eq!(action_count(&pczt), PREP_TX_ACTIONS);
            prop_assert_eq!(placed.len(), outputs.len());
            let placed_values: Vec<u64> =
                placed.iter().map(|(_, o, _)| u64::from(o.value())).collect();
            prop_assert_eq!(placed_values, output_zats);
            // Every output maps to a distinct action index.
            let mut indices: Vec<u32> = placed.iter().map(|&(i, _, _)| i).collect();
            indices.sort_unstable();
            indices.dedup();
            prop_assert_eq!(indices.len(), outputs.len());
        }
    }

    /// Given the account's derivation, every spend a preparation transaction still needs a
    /// signature for carries ZIP 32 derivation metadata, so an external Signer can identify it.
    ///
    /// This covers BOTH the real spend and the wallet-controlled zero-value spends that the
    /// post-NU6.3 Orchard builder pairs with each internal change output; only the protocol
    /// padding dummies, which the IO Finalizer has already signed, are allowed to lack it. Two
    /// shapes are checked: a lightly-loaded transaction, which pads out with pre-signed dummies,
    /// and one that fills the action budget exactly, which has none.
    #[test]
    fn stamps_derivation_on_every_spend_needing_a_signature() {
        let fvk = account(11);
        let derivation = account_derivation(11);
        let params = regtest_network(true);
        let fee = prep_fee();

        for n_out in [2usize, PREP_TX_ACTIONS - 1] {
            let outputs: Vec<PrepOutput> =
                (0..n_out).map(|_| PrepOutput::Funding(zat(COIN))).collect();
            let (note, _path, _anchor) = single_note_witness(&fvk, n_out as u64 * COIN + fee, 11);
            let (pczt, _) = build_prep_tx(
                &params,
                TargetHeight::from(TARGET_HEIGHT),
                test_expiry(),
                &fvk,
                vec![note],
                &outputs,
                Some(&derivation),
                ChaCha8Rng::seed_from_u64(11),
            )
            .expect("a balanced preparation transaction builds");

            // One real spend plus one wallet-controlled zero-value spend per change output.
            assert_eq!(assert_every_spend_is_identifiable(&pczt), 1 + n_out);
        }
    }

    /// A minimal transaction (one spend, one output) is padded up to the full action budget.
    #[test]
    fn pads_a_minimal_prep_tx_to_the_action_budget() {
        let fvk = account(1);
        let outputs = [PrepOutput::Intermediate(zat(10 * COIN))];
        let spend_value = 10 * COIN + prep_fee();
        let (note, _path, _anchor) = single_note_witness(&fvk, spend_value, 7);
        let params = regtest_network(true);
        let (pczt, placed) = build_prep_tx(
            &params,
            TargetHeight::from(100),
            test_expiry(),
            &fvk,
            vec![note],
            &outputs,
            None,
            ChaCha8Rng::seed_from_u64(7),
        )
        .unwrap();
        assert_eq!(action_count(&pczt), PREP_TX_ACTIONS);
        assert_eq!(placed.len(), 1);
    }

    /// The builder rejects an empty spend set, an empty output set, and an over-budget action count
    /// before touching cryptography.
    #[test]
    fn rejects_bad_inputs() {
        let fvk = account(2);
        let params = regtest_network(true);
        let one_output = [PrepOutput::Funding(zat(COIN))];

        let no_spends = build_prep_tx(
            &params,
            TargetHeight::from(100),
            test_expiry(),
            &fvk,
            Vec::new(),
            &one_output,
            None,
            ChaCha8Rng::seed_from_u64(0),
        );
        assert!(matches!(no_spends, Err(BuildError::Balance(_))));

        let (note, _path, _anchor) = single_note_witness(&fvk, COIN + prep_fee(), 3);
        let no_outputs = build_prep_tx(
            &params,
            TargetHeight::from(100),
            test_expiry(),
            &fvk,
            vec![note],
            &[],
            None,
            ChaCha8Rng::seed_from_u64(0),
        );
        assert!(matches!(no_outputs, Err(BuildError::Balance(_))));

        // One spend plus more outputs than the remaining action budget.
        let too_many: Vec<PrepOutput> = (0..PREP_TX_ACTIONS)
            .map(|_| PrepOutput::Funding(zat(COIN)))
            .collect();
        let (note2, _path2, _anchor2) = single_note_witness(&fvk, 1_000 * COIN, 4);
        let over_budget = build_prep_tx(
            &params,
            TargetHeight::from(100),
            test_expiry(),
            &fvk,
            vec![note2],
            &too_many,
            None,
            ChaCha8Rng::seed_from_u64(0),
        );
        assert!(matches!(over_budget, Err(BuildError::Balance(_))));
    }
}
