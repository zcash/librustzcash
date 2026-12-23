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
//!
//! [`PREP_TX_ACTIONS`]: crate::preparation::PREP_TX_ACTIONS

use alloc::vec::Vec;

use rand_core::{CryptoRng, Rng};

use orchard::keys::FullViewingKey;
use zcash_primitives::transaction::fees::zip317::FeeRule as Zip317FeeRule;
use zcash_protocol::zip315::TargetHeight;
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    value::Zatoshis,
};

use super::{AccountDerivation, BuildError, finalize_pczt};
use crate::{
    pools::{
        Pool, Spendable,
        crossing::{Crossing, OrchardToIronwood, Preparable},
        sealed::{INTERNAL, SpendableOps},
    },
    preparation::PrepOutput,
};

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
/// Returns [`BuildError`] if there are no spends or outputs, if the spends and outputs do not fit
/// within the crossing's preparation shape count by count (for Orchard, if `spends + outputs`
/// exceeds [`PREP_TX_ACTIONS`]), or if the builder/PCZT pipeline fails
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
///
/// [`PREP_TX_ACTIONS`]: crate::preparation::PREP_TX_ACTIONS
#[allow(clippy::too_many_arguments)]
pub fn build_prep_tx<P, R>(
    params: &P,
    target_height: TargetHeight,
    expiry_height: u32,
    orchard_fvk: &FullViewingKey,
    spends: Vec<orchard::note::Note>,
    outputs: &[PrepOutput],
    account_derivation: Option<&AccountDerivation>,
    rng: R,
) -> Result<(pczt::Pczt, Vec<PlacedPrepOutput>), BuildError>
where
    P: Parameters + Clone,
    R: Rng + CryptoRng,
{
    build_prep_tx_for::<OrchardToIronwood, _, _>(
        params,
        target_height,
        BlockHeight::from_u32(expiry_height),
        orchard_fvk,
        spends,
        outputs,
        account_derivation,
        rng,
    )
}

/// One built preparation output of the crossing `C`: its index in the built bundle, the planner
/// output it realizes, and its recovered source-pool note.
pub(crate) type PlacedOutput<C> = (
    u32,
    PrepOutput,
    <<C as Crossing>::Source as Spendable>::Note,
);

/// Builds a preparation transaction of the crossing `C` as an unproven PCZT: spend `spends` and
/// pay each of `outputs` as change in the source pool, padded to [`Preparable::PREPARATION_SHAPE`],
/// returning each output's index in the built bundle and its recovered note. See
/// [`build_prep_tx`], its Orchard -> Ironwood instance.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_prep_tx_for<C, P, R>(
    params: &P,
    target_height: TargetHeight,
    expiry_height: BlockHeight,
    source_key: &<C::Source as Pool>::ViewingKey,
    spends: Vec<<C::Source as Spendable>::Note>,
    outputs: &[PrepOutput],
    account_derivation: Option<&AccountDerivation>,
    mut rng: R,
) -> Result<(pczt::Pczt, Vec<PlacedOutput<C>>), BuildError>
where
    C: Preparable,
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
    let occupied = C::Source::occupied_shape(INTERNAL, spends.len(), outputs.len());
    if !occupied.fits_within(&C::PREPARATION_SHAPE) {
        return Err(BuildError::Balance(format!(
            "preparation: {occupied:?} does not fit within the canonical preparation shape {:?}",
            C::PREPARATION_SHAPE
        )));
    }

    let mut builder =
        C::preparation_builder(INTERNAL, params.clone(), BlockHeight::from(target_height))
            .map_err(|e| BuildError::Build(format!("preparation: builder: {e}")))?
            .with_expiry_height(expiry_height);

    for note in spends {
        C::Source::add_spend(INTERNAL, &mut builder, source_key, note)
            .map_err(|e| BuildError::Build(format!("preparation: add spend: {e}")))?;
    }

    for output in outputs {
        C::Source::add_change_output(INTERNAL, &mut builder, source_key, output.value())
            .map_err(|e| BuildError::Build(format!("preparation: add output: {e}")))?;
    }

    let build_result = builder
        .build_for_pczt(&mut rng, &Zip317FeeRule::standard())
        .map_err(|e| BuildError::Build(format!("preparation: build: {e}")))?;

    // Un-shuffle and recover: each requested output's index in the built bundle (padding
    // occupies the rest) and its note, which the engine signs this output's future spender with.
    let values: Vec<Zatoshis> = outputs.iter().map(|o| o.value()).collect();
    let placed = C::Source::recover_change_outputs(INTERNAL, &build_result, &values)?
        .into_iter()
        .zip(outputs)
        .map(|((index, note), &output)| (index, output, note))
        .collect();

    let finalized = finalize_pczt(rng, params, build_result.pczt_parts, account_derivation)?;
    Ok((finalized, placed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand_chacha::ChaCha8Rng;
    use rand_core::SeedableRng;
    use sapling::zip32::ExtendedSpendingKey;
    use zcash_protocol::value::COIN;

    use crate::build::test_util::{
        TARGET_HEIGHT, account, account_derivation, assert_every_spend_is_identifiable,
        regtest_network, shared_anchor_witnesses, single_note_witness,
    };

    use crate::denomination::zat;
    use crate::pools::{
        crossing::SaplingToIronwood,
        sapling::{
            Sapling, SaplingNote,
            testing::{TARGET as SAPLING_TARGET, arb_account_and_notes, network as nu8_network},
        },
        sealed::PoolOps,
        sized_sapling::SizedSaplingCrossing,
    };
    use crate::preparation::PREP_TX_ACTIONS;
    use crate::scheduling::{BlockSpacing, expiry_height};
    use crate::testing::{assert_preparation_laws, preparation_fee_per_tx};

    /// The ZIP-317 fee of a padded [`PREP_TX_ACTIONS`]-action preparation transaction (each action
    /// costs one marginal fee), which the planner reserves per transaction.
    fn prep_fee() -> u64 {
        preparation_fee_per_tx().into_u64()
    }

    /// The canonical rolling-window expiry for a transaction scheduled at the build height, as the
    /// engine embeds it.
    fn test_expiry() -> u32 {
        let target_height = TargetHeight::from(TARGET_HEIGHT);
        let expiry = expiry_height(&BlockSpacing::UNIFORM, target_height);
        u32::from(expiry)
    }

    /// `total` in `parts` parts of equal value, except that the first also holds the remainder.
    fn split_evenly(total: u64, parts: usize) -> Vec<u64> {
        let count = parts as u64;
        let mut values = vec![total / count; parts];
        values[0] += total % count;
        values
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
            let spend_values = split_evenly(total_in, n_spend);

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
            assert_preparation_laws::<OrchardToIronwood, _>(
                &params,
                BlockHeight::from_u32(TARGET_HEIGHT),
                &pczt,
            );
        }

        /// A single funding note fanned into up to `max_funding_outputs` outputs builds into a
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

    /// Builds a preparation transaction of the crossing `C` that spends `notes` and creates
    /// `output_count` notes of about the same value.
    fn build_sapling<C>(
        account_key: &ExtendedSpendingKey,
        notes: &[SaplingNote],
        output_count: usize,
        seed: u64,
    ) -> Result<(pczt::Pczt, Vec<PlacedOutput<C>>), BuildError>
    where
        C: Preparable<Source = Sapling>,
    {
        let params = nu8_network();
        let target_height = TargetHeight::from(SAPLING_TARGET);
        let expiry = expiry_height(&BlockSpacing::UNIFORM, target_height);
        let key = Sapling::derive_viewing_key(INTERNAL, account_key);
        let fee = C::PREPARATION_SHAPE
            .zip317_fee(&params, SAPLING_TARGET)
            .expect("the fee computes");
        let total: u64 = notes.iter().map(|note| note.note().value().inner()).sum();
        let output_total = total - u64::from(fee);
        let outputs: Vec<PrepOutput> = split_evenly(output_total, output_count)
            .into_iter()
            .map(|value| PrepOutput::Funding(zat(value)))
            .collect();
        let spends = notes.to_vec();
        let derivation = account_derivation(seed);
        let rng = ChaCha8Rng::seed_from_u64(seed);
        build_prep_tx_for::<C, _, _>(
            &params,
            target_height,
            expiry,
            &key,
            spends,
            &outputs,
            Some(&derivation),
            rng,
        )
    }

    /// An account, notes that one preparation transaction of the crossing `C` can spend, and a
    /// number of notes that it can create: any pair that fits the shape, and not only those within
    /// [`Preparable::PREPARATION_LIMIT`].
    fn arb_sapling_preparation<C>()
    -> impl Strategy<Value = ((ExtendedSpendingKey, Vec<SaplingNote>), usize)>
    where
        C: Preparable,
    {
        let max_spends = C::PREPARATION_SHAPE.sapling_spends() as usize;
        let max_outputs = C::PREPARATION_SHAPE.sapling_outputs() as usize;
        (arb_account_and_notes(1..=max_spends), 1..=max_outputs)
    }

    /// Checks that a preparation transaction of the crossing `C` shows only the shape of `C`, that
    /// it creates the planned notes for the account, and that the account can sign all of it.
    fn check_sapling_preparation<C>(
        account_key: &ExtendedSpendingKey,
        notes: &[SaplingNote],
        output_count: usize,
        seed: u64,
    ) where
        C: Preparable<Source = Sapling>,
    {
        let params = nu8_network();
        let internal_address = account_key
            .to_diversifiable_full_viewing_key()
            .change_address()
            .1;

        let (pczt, placed) = build_sapling::<C>(account_key, notes, output_count, seed)
            .expect("a transaction that fits the shape builds");

        assert_preparation_laws::<C, _>(&params, SAPLING_TARGET, &pczt);
        assert!(pczt.sapling().anchor().is_none());
        assert_eq!(assert_every_spend_is_identifiable(&pczt), notes.len());

        let mut positions: Vec<u32> = placed.iter().map(|(index, _, _)| *index).collect();
        positions.sort_unstable();
        positions.dedup();
        assert_eq!(positions.len(), output_count);
        for (index, output, note) in &placed {
            let built = &pczt.sapling().outputs()[*index as usize];
            assert_eq!(*built.value(), Some(u64::from(output.value())));
            assert_eq!(note.note().value().inner(), u64::from(output.value()));
            assert_eq!(note.note().recipient(), internal_address);
            assert_eq!(note.position(), None);
        }

        let rng = ChaCha8Rng::seed_from_u64(seed);
        let signed = Sapling::sign(INTERNAL, rng, pczt, params.network_type(), account_key)
            .expect("the account signs");
        let is_signed = |spend: &pczt::sapling::Spend| spend.spend_auth_sig().is_some();
        assert!(signed.sapling().spends().iter().all(is_signed));
        assert_eq!(
            Sapling::bundle_shape(INTERNAL, &signed),
            C::PREPARATION_SHAPE
        );
    }

    /// A Sapling preparation smaller than the one that [`SaplingToIronwood`] uses.
    type SmallSapling = SizedSaplingCrossing<7, 7>;

    /// A Sapling preparation with more spends than outputs, at the smallest limit that the planner
    /// supports.
    type UnevenSapling = SizedSaplingCrossing<5, 3>;

    /// One more spend than a preparation transaction of [`UnevenSapling`] holds.
    const TOO_MANY_SPENDS: usize = UnevenSapling::PREPARATION_SHAPE.sapling_spends() as usize + 1;

    /// One more output than a preparation transaction of [`UnevenSapling`] holds.
    const TOO_MANY_OUTPUTS: usize = UnevenSapling::PREPARATION_SHAPE.sapling_outputs() as usize + 1;

    proptest! {
        /// Whatever a Sapling preparation spends and creates, it has the shape of the crossing.
        #[test]
        fn sapling_preparations_have_one_shape(
            ((account, notes), outputs) in arb_sapling_preparation::<SaplingToIronwood>(),
            seed in any::<u64>(),
        ) {
            check_sapling_preparation::<SaplingToIronwood>(&account, &notes, outputs, seed);
        }

        /// As [`sapling_preparations_have_one_shape`], for a smaller shape.
        #[test]
        fn small_sapling_preparations_have_one_shape(
            ((account, notes), outputs) in arb_sapling_preparation::<SmallSapling>(),
            seed in any::<u64>(),
        ) {
            check_sapling_preparation::<SmallSapling>(&account, &notes, outputs, seed);
        }

        /// As [`sapling_preparations_have_one_shape`], for a shape with more spends than outputs.
        #[test]
        fn uneven_sapling_preparations_have_one_shape(
            ((account, notes), outputs) in arb_sapling_preparation::<UnevenSapling>(),
            seed in any::<u64>(),
        ) {
            check_sapling_preparation::<UnevenSapling>(&account, &notes, outputs, seed);
        }

        /// One spend or one output more than the shape holds is refused, and never built in a
        /// larger transaction.
        #[test]
        fn a_sapling_preparation_never_exceeds_its_shape(
            (account, notes) in arb_account_and_notes(TOO_MANY_SPENDS..=TOO_MANY_SPENDS),
            seed in any::<u64>(),
        ) {
            let extra_spend = build_sapling::<UnevenSapling>(&account, &notes, 1, seed);
            let extra_output =
                build_sapling::<UnevenSapling>(&account, &notes[..1], TOO_MANY_OUTPUTS, seed);

            prop_assert!(matches!(extra_spend, Err(BuildError::Balance(_))));
            prop_assert!(matches!(extra_output, Err(BuildError::Balance(_))));
        }
    }
}
