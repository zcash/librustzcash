//! Building a migration transfer transaction: spending one self-funding note and crossing its value
//! into the Ironwood pool.
//!
//! [`build_transfer_pczt`] spends a single self-funding note (one the denomination plan minted, worth its
//! crossing value plus a fee buffer) and outputs that crossing value into the destination Ironwood
//! pool, to the account's own internal (change) address as ZIP 318 requires. It pays the ZIP 317
//! fee in effect at its target height out of the note's buffer. [`build_transfer_pczt`] has no
//! change output, so the buffer must equal that fee; the migration engine instead returns any
//! excess to the Orchard pool as one change output.
//! The Orchard spend pads to the two-action minimum, but the Ironwood side is a SINGLE unpadded
//! action (the builder permits it, and it saves proving bandwidth on hardware signers), so the
//! transfer is three logical actions, matching the buffer of `2 source + 1 destination` actions.
//! The transfer only exists post-NU6.3, when the Ironwood pool is live.
//!
//! Both bundle ANCHORS — and the spent note's Merkle witness — are DEFERRED to proving time
//! ([ZIP 374]): a transfer is pre-signed long before it is proven and broadcast, against a bucketed
//! boundary anchor drawn near its future scheduled height (see
//! [`draw_anchor_boundary`](crate::scheduling::draw_anchor_boundary)), whose tree state does not
//! exist at build time. The V6 txid and sighash exclude shielded anchors, so the PCZT is built and
//! signed with ABSENT anchor and witness fields, and the consumer installs the drawn boundary
//! anchor and the funding note's witness against it through the PCZT `Updater` role immediately
//! before proving.
//!
//! [ZIP 374]: https://zips.z.cash/zip-0374

use rand_core::{CryptoRng, Rng};

use orchard::keys::FullViewingKey;
use zcash_primitives::transaction::fees::zip317::FeeRule as Zip317FeeRule;
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::value::Zatoshis;
use zcash_protocol::zip315::TargetHeight;

use super::{AccountDerivation, BuildError, finalize_pczt};
use crate::pools::{
    Pool, Spendable,
    crossing::{Crossing, OrchardToIronwood},
    sealed::{INTERNAL, ReceivableOps, SpendableOps},
};

/// What a transfer does with the value its funding note holds beyond the crossing value and
/// the fee.
#[derive(Clone, Copy, Debug)]
pub(crate) enum TransferChange {
    /// The transfer has no change output: the build fails with [`BuildError::Build`] unless
    /// the note is worth exactly the crossing value plus the fee.
    Forbid,
    /// The excess is returned to the account's internal address in the source pool as one
    /// change output.
    ReturnToSource,
}

/// Build a migration transfer as an unproven PCZT: spend the supplied self-funding `note` and output
/// its `crossing_value` into the Ironwood pool. The transfer pays the ZIP 317 fee in effect at
/// `target_height`, funded entirely by the note's buffer: there is no change output, so a build
/// that balances proves the buffer matches that fee.
///
/// No anchor and no witness is supplied: both bundles' anchors, and the spend's Merkle witness, are
/// DEFERRED to proving time (ZIP 374; see the module docs). The wallet backend resolves only the
/// `note` itself (a self-funding note the split minted, worth `crossing_value` plus the fee buffer);
/// the `orchard_fvk` authorizes the spend, derives the output viewing key, and derives the
/// destination: per ZIP 318 the crossing is sent to the account's own internal Ironwood change
/// address. `target_height` and `expiry_height` bound the transaction; the pre-signature commits to
/// the expiry, so the caller passes the canonical expiry for the transfer's drawn broadcast
/// schedule. It mirrors the denomination plan's
/// [`crossing_values`](crate::denomination::DenominationPlan::crossing_values): one transfer per
/// self-funding note.
///
/// `account_derivation` is the ZIP 32 account the funding note belongs to. When supplied, every
/// spend the transfer still needs a signature for is stamped with the account's Orchard key path,
/// so an EXTERNAL Signer can identify it as the account's. Pass `None` only when the account has
/// no known derivation; a PCZT built without it can be signed in process (see
/// [`sign_pczt`](super::sign_pczt), which matches by key rather than by path) but not by a
/// derivation-matching Signer.
///
/// The caller supplies `rng`, which provides the randomness for building the transaction and for
/// signing its dummy spends. It must be a cryptographically secure RNG in production; tests can
/// pass a seeded one. This keeps the builder pure.
///
/// # Errors
///
/// Returns [`BuildError::Build`] if the builder or PCZT pipeline fails (including when the note's
/// buffer does not cover the transfer fee, which unbalances the transaction, and when
/// `target_height` precedes NU6.3, whose V6 format is what permits deferring the anchors).
#[allow(clippy::too_many_arguments)]
pub fn build_transfer_pczt<P, R>(
    params: &P,
    target_height: TargetHeight,
    expiry_height: u32,
    orchard_fvk: &FullViewingKey,
    note: orchard::note::Note,
    crossing_value: Zatoshis,
    account_derivation: Option<&AccountDerivation>,
    rng: R,
) -> Result<pczt::Pczt, BuildError>
where
    P: Parameters + Clone,
    R: Rng + CryptoRng,
{
    build_transfer_pczt_with_change::<OrchardToIronwood, _, _>(
        rng,
        params,
        target_height,
        BlockHeight::from_u32(expiry_height),
        orchard_fvk,
        orchard_fvk,
        note,
        crossing_value,
        account_derivation,
        TransferChange::Forbid,
    )
    .map(|(pczt, _)| pczt)
}

/// Builds a migration transfer as [`build_transfer_pczt`] does, except that `change` selects
/// what happens to any value of `note` beyond `crossing_value` plus the fee.
///
/// Returns the PCZT and the value of its change output in the source pool, or `None` if it has no
/// change output.
///
/// # Errors
///
/// - Under [`TransferChange::Forbid`], [`BuildError::Build`] unless `note` is worth exactly
///   `crossing_value` plus the ZIP 317 fee in effect at `target_height`.
/// - Under [`TransferChange::ReturnToSource`], [`BuildError::Balance`] if `note` is worth
///   less than that sum, or its value is not a valid amount.
/// - Under either, [`BuildError::Build`] if the builder or the PCZT pipeline fails.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_transfer_pczt_with_change<C, P, R>(
    mut rng: R,
    params: &P,
    target_height: TargetHeight,
    expiry_height: BlockHeight,
    source_key: &<C::Source as Pool>::ViewingKey,
    destination_key: &<C::Destination as Pool>::ViewingKey,
    note: <C::Source as Spendable>::Note,
    crossing_value: Zatoshis,
    account_derivation: Option<&AccountDerivation>,
    change: TransferChange,
) -> Result<(pczt::Pczt, Option<Zatoshis>), BuildError>
where
    C: Crossing,
    P: Parameters + Clone,
    R: Rng + CryptoRng,
{
    let mut builder =
        C::transfer_builder(INTERNAL, params.clone(), BlockHeight::from(target_height))
            .map_err(|e| BuildError::Build(format!("transfer: builder: {e}")))?
            .with_expiry_height(expiry_height);

    let note_value = C::Source::note_value(INTERNAL, &note).map_err(|_| {
        BuildError::Balance("transfer: the note's value is not a valid amount".into())
    })?;
    C::Source::add_spend(INTERNAL, &mut builder, source_key, note)
        .map_err(|e| BuildError::Build(format!("transfer: add spend: {e}")))?;

    // ZIP 318: the destination MUST be the account's own internal (change) address, sent with the
    // internal outgoing viewing key so the wallet can recover the note. The pool derives it from
    // the key, so a caller cannot misdirect the crossing.
    C::Destination::add_internal_output(INTERNAL, &mut builder, destination_key, crossing_value)
        .map_err(|e| BuildError::Build(format!("transfer: add destination output: {e}")))?;

    let source_change = match change {
        TransferChange::Forbid => None,
        TransferChange::ReturnToSource => {
            let fee = C::TRANSFER_SHAPE
                .zip317_fee(params, BlockHeight::from(target_height))
                .map_err(|e| BuildError::Build(format!("transfer: fee: {e}")))?;
            let surplus = (note_value - crossing_value)
                .and_then(|v| v - fee)
                .ok_or_else(|| {
                    BuildError::Balance(format!(
                        "transfer: the funding note ({}) does not cover the crossing ({}) plus \
                         the fee ({}) at height {}",
                        u64::from(note_value),
                        u64::from(crossing_value),
                        u64::from(fee),
                        BlockHeight::from(target_height),
                    ))
                })?;
            if surplus == Zatoshis::ZERO {
                None
            } else {
                // The change output keeps the source bundle at its canonical shape (in Orchard it
                // pairs with a wallet-controlled zero-valued spend in one action).
                C::Source::add_change_output(INTERNAL, &mut builder, source_key, surplus)
                    .map_err(|e| BuildError::Build(format!("transfer: add change output: {e}")))?;
                Some(surplus)
            }
        }
    };

    let build_result = builder
        .build_for_pczt(&mut rng, &Zip317FeeRule::standard())
        .map_err(|e| BuildError::Build(format!("transfer: build: {e}")))?;

    let pczt = finalize_pczt(rng, params, build_result.pczt_parts, account_derivation)?;
    Ok((pczt, source_change))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand_chacha::ChaCha8Rng;
    use rand_core::SeedableRng;
    use zcash_protocol::{
        consensus::{NetworkConstants, NetworkUpgrade},
        local_consensus::LocalNetwork,
        value::COIN,
        zip318::{CROSSING_DESTINATION_ACTIONS, CROSSING_SOURCE_ACTIONS},
    };

    use crate::build::test_util::{
        TARGET_HEIGHT, account, account_derivation, assert_every_spend_is_identifiable,
        regtest_network, single_note_witness,
    };
    use crate::denomination::{MAX_RESIDUAL_VALUE, zat};
    use crate::engine::canonical_transfer_fee;
    use crate::pools::{
        crossing::SaplingToIronwood,
        sapling::{
            Sapling, SaplingNote,
            testing::{TARGET as SAPLING_TARGET, arb_account_and_note, network as nu8_network},
        },
    };
    use crate::testing::assert_transfer_laws;

    /// The regtest height from which ZIP 317 Revision 2 applies (the NU7 activation height).
    const FEE_REDUCTION_HEIGHT: BlockHeight = BlockHeight::from_u32(1_000);
    /// Blocks between a test transfer's target height and its expiry height.
    const EXPIRY_WINDOW: u32 = 40;

    /// A regtest network with NU6.3 active and the fee reduction at [`FEE_REDUCTION_HEIGHT`].
    fn network() -> LocalNetwork {
        regtest_network(true)
            .activating_through(NetworkUpgrade::Nu7, FEE_REDUCTION_HEIGHT)
            .expect("the fee reduction height is above the NU6.3 activation height")
    }

    /// Builds a transfer of `crossing_value` from a fresh note of `note_value` at `target_height`,
    /// disposing of any surplus per `change`.
    fn build(
        params: &LocalNetwork,
        target_height: TargetHeight,
        fvk: &FullViewingKey,
        note_value: u64,
        note_seed: u64,
        crossing_value: u64,
        change: TransferChange,
    ) -> Result<(pczt::Pczt, Option<Zatoshis>), BuildError> {
        // Only the note itself is needed; its witness and anchor are deferred.
        let (note, _path, _anchor) = single_note_witness(fvk, note_value, note_seed);
        build_transfer_pczt_with_change::<OrchardToIronwood, _, _>(
            ChaCha8Rng::seed_from_u64(note_seed),
            params,
            target_height,
            target_height + EXPIRY_WINDOW,
            fvk,
            fvk,
            note,
            zat(crossing_value),
            Some(&account_derivation(note_seed)),
            change,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// Every self-funding note the split can mint (a crossing value plus the fee buffer in
        /// effect at its target height, from sub-ZEC up) builds into a balanced transfer post-NU6.3
        /// on either side of the fee reduction, with no change and no anchor or witness supplied:
        /// the emitted PCZT carries ABSENT anchors and an absent witness for the real spend (ZIP 374
        /// deferral), and presents exactly that spend to sign. A note buffered for the earlier,
        /// higher fee and built at the reduced one returns the difference as ONE Orchard change
        /// output (paired with a zero-valued spend, so two spends to sign) when change is permitted,
        /// and fails to build when it is forbidden; a note buffered for the reduced fee does not
        /// cover the earlier one.
        #[test]
        fn self_funding_notes_build_balanced_transfers(
            crossing_value in u64::from(MAX_RESIDUAL_VALUE)..=(1_000 * COIN),
            account_seed in any::<u64>(),
            note_seed in any::<u64>(),
        ) {
            let fvk = account(account_seed);
            let params = network();
            let before = TargetHeight::from(FEE_REDUCTION_HEIGHT - 1);
            let at_reduction = TargetHeight::from(FEE_REDUCTION_HEIGHT);
            let fee_before = canonical_transfer_fee::<OrchardToIronwood, _>(&params, before).expect("the fee computes");
            let fee_after = canonical_transfer_fee::<OrchardToIronwood, _>(&params, at_reduction)
                .expect("the fee computes");
            prop_assert!(fee_after < fee_before, "the fee is reduced at the reduction height");

            for (target_height, fee) in [(before, fee_before), (at_reduction, fee_after)] {
                let note_value = crossing_value + u64::from(fee);
                let (pczt, change) = build(
                    &params, target_height, &fvk, note_value, note_seed, crossing_value,
                    TransferChange::ReturnToSource,
                ).expect("a self-funding note should build a balanced transfer");
                prop_assert_eq!(change, None);
                assert_transfer_laws::<OrchardToIronwood, _>(
                    &params, BlockHeight::from(target_height), &pczt, zat(crossing_value),
                );
                let orchard_bundle = pczt.orchard();
                let actions = orchard_bundle.actions();
                prop_assert!(!actions.is_empty());

                // ZIP 374 deferral: both anchors are ABSENT, and exactly the one real spend carries
                // no witness (the padding dummy keeps its arbitrary witness for the prover).
                prop_assert!(orchard_bundle.anchor().is_none());
                prop_assert!(pczt.ironwood().anchor().is_none());
                let unwitnessed = actions
                    .iter()
                    .filter(|a| a.spend().witness().is_none())
                    .count();
                prop_assert_eq!(unwitnessed, 1);
                prop_assert_eq!(assert_every_spend_is_identifiable(&pczt), 1);
            }

            // The earlier buffer at the reduced fee: the surplus returns as Orchard change.
            let over_buffered = crossing_value + u64::from(fee_before);
            let (pczt, change) = build(
                &params, at_reduction, &fvk, over_buffered, note_seed, crossing_value,
                TransferChange::ReturnToSource,
            ).expect("the surplus is returned as change");
            prop_assert_eq!(change, fee_before - fee_after);
            assert_transfer_laws::<OrchardToIronwood, _>(
                &params, FEE_REDUCTION_HEIGHT, &pczt, zat(crossing_value),
            );
            prop_assert_eq!(pczt.orchard().actions().len(), CROSSING_SOURCE_ACTIONS);
            prop_assert_eq!(pczt.ironwood().actions().len(), CROSSING_DESTINATION_ACTIONS);
            prop_assert_eq!(assert_every_spend_is_identifiable(&pczt), 2);
            prop_assert!(matches!(
                build(
                    &params, at_reduction, &fvk, over_buffered, note_seed, crossing_value,
                    TransferChange::Forbid,
                ),
                Err(BuildError::Build(_))
            ));

            // The reduced buffer before the reduction does not cover the fee.
            prop_assert!(matches!(
                build(
                    &params, before, &fvk, crossing_value + u64::from(fee_after), note_seed,
                    crossing_value, TransferChange::ReturnToSource,
                ),
                Err(BuildError::Balance(_))
            ));
        }
    }

    /// Given the account's derivation, the transfer's real Orchard spend carries ZIP 32
    /// derivation metadata, so an external Signer can identify and sign it. The Orchard padding
    /// dummy and the Ironwood bundle's own dummy spend are pre-signed by the IO Finalizer and are
    /// correctly left without it.
    #[test]
    fn stamps_derivation_on_the_spend_needing_a_signature() {
        let fvk = account(13);
        let derivation = account_derivation(13);
        let params = regtest_network(true);
        let target_height = TargetHeight::from(TARGET_HEIGHT);
        let buffer = canonical_transfer_fee::<OrchardToIronwood, _>(&params, target_height)
            .expect("the fee computes");
        let crossing_value = 5 * COIN;
        let (note, _path, _anchor) =
            single_note_witness(&fvk, crossing_value + u64::from(buffer), 13);

        let pczt = build_transfer_pczt(
            &params,
            target_height,
            TARGET_HEIGHT + EXPIRY_WINDOW,
            &fvk,
            note,
            zat(crossing_value),
            Some(&derivation),
            ChaCha8Rng::seed_from_u64(13),
        )
        .expect("a self-funding note builds a balanced transfer");

        // Exactly the one real Orchard spend still needs a signature.
        assert_eq!(assert_every_spend_is_identifiable(&pczt), 1);
    }

    /// The largest surplus the Sapling tests leave in a note: every note they draw is worth more
    /// than this plus the fee.
    const MAX_SURPLUS: u64 = COIN / 2;

    /// Builds a Sapling transfer of `crossing_value` from `note` at `target_height`.
    fn build_sapling(
        params: &LocalNetwork,
        target_height: BlockHeight,
        account_key: &sapling::zip32::ExtendedSpendingKey,
        note: &SaplingNote,
        crossing_value: Zatoshis,
        seed: u64,
        change: TransferChange,
    ) -> Result<(pczt::Pczt, Option<Zatoshis>), BuildError> {
        let source_key = Sapling::derive_viewing_key(INTERNAL, account_key);
        let destination_key = account(seed);
        let derivation = account_derivation(seed);
        build_transfer_pczt_with_change::<SaplingToIronwood, _, _>(
            ChaCha8Rng::seed_from_u64(seed),
            params,
            TargetHeight::from(target_height),
            target_height + EXPIRY_WINDOW,
            &source_key,
            &destination_key,
            note.clone(),
            crossing_value,
            Some(&derivation),
            change,
        )
    }

    /// The fee of a Sapling transfer at [`SAPLING_TARGET`].
    fn sapling_fee() -> Zatoshis {
        SaplingToIronwood::TRANSFER_SHAPE
            .zip317_fee(&nu8_network(), SAPLING_TARGET)
            .expect("the fee computes")
    }

    proptest! {
        /// A Sapling note crosses to Ironwood in a transfer of the canonical shape, with or without
        /// change, whichever address of the account received it. The transfer has deferred anchors
        /// and one spend to sign, which carries the account's derivation and which the account can
        /// sign.
        #[test]
        fn sapling_notes_build_balanced_transfers(
            (account_key, note) in arb_account_and_note(),
            surplus in prop_oneof![Just(0), 1..=MAX_SURPLUS],
            seed in any::<u64>(),
        ) {
            let params = nu8_network();
            let surplus = zat(surplus);
            let value = Sapling::note_value(INTERNAL, &note).expect("the value is valid");
            let crossing = (value - sapling_fee())
                .and_then(|v| v - surplus)
                .expect("the note covers the fee and the surplus");

            let (pczt, change) = build_sapling(
                &params, SAPLING_TARGET, &account_key, &note, crossing, seed,
                TransferChange::ReturnToSource,
            ).expect("the transfer builds");

            let exp_change = (surplus != Zatoshis::ZERO).then_some(surplus);
            prop_assert_eq!(change, exp_change);
            assert_transfer_laws::<SaplingToIronwood, _>(&params, SAPLING_TARGET, &pczt, crossing);
            prop_assert!(pczt.orchard().actions().is_empty());
            prop_assert!(pczt.sapling().anchor().is_none());
            prop_assert!(pczt.ironwood().anchor().is_none());
            prop_assert_eq!(assert_every_spend_is_identifiable(&pczt), 1);
            let derivation = account_derivation(seed);
            let coin_type = zip32::ChildIndex::hardened(params.network_type().coin_type());
            let mut stamped = None;
            pczt::roles::verifier::Verifier::new(pczt.clone())
                .expect("the PCZT is valid")
                .with_sapling::<core::convert::Infallible, _>(|bundle| {
                    stamped = bundle.spends()[0].zip32_derivation().as_ref().and_then(|d| {
                        d.extract_account_index(derivation.seed_fingerprint(), coin_type)
                    });
                    Ok(())
                })
                .expect("the Sapling bundle parses");
            prop_assert_eq!(stamped, Some(derivation.account_index()));

            let rng = ChaCha8Rng::seed_from_u64(seed);
            let signed = Sapling::sign(INTERNAL, rng, pczt, params.network_type(), &account_key)
                .expect("the account signs");
            prop_assert!(signed.sapling().spends()[0].spend_auth_sig().is_some());

            let without_change = build_sapling(
                &params, SAPLING_TARGET, &account_key, &note, crossing, seed,
                TransferChange::Forbid,
            );
            prop_assert_eq!(without_change.is_ok(), surplus == Zatoshis::ZERO);
        }

        /// A Sapling note that does not cover the fee on top of the crossing value is refused.
        #[test]
        fn a_sapling_note_must_cover_the_fee(
            (account_key, note) in arb_account_and_note(),
            seed in any::<u64>(),
        ) {
            let value = Sapling::note_value(INTERNAL, &note).expect("the value is valid");
            let crossing = (value - sapling_fee())
                .and_then(|v| v + Zatoshis::const_from_u64(1))
                .expect("the value is valid");
            let result = build_sapling(
                &nu8_network(), SAPLING_TARGET, &account_key, &note, crossing, seed,
                TransferChange::ReturnToSource,
            );
            prop_assert!(matches!(result, Err(BuildError::Balance(_))));
        }

        /// Before V7 is available, the witness of a Sapling spend cannot be deferred, so a Sapling
        /// transfer is refused.
        #[test]
        fn a_sapling_transfer_needs_v7(
            (account_key, note) in arb_account_and_note(),
            seed in any::<u64>(),
        ) {
            let value = Sapling::note_value(INTERNAL, &note).expect("the value is valid");
            let crossing = (value - sapling_fee()).expect("the note covers the fee");
            let result = build_sapling(
                &nu8_network(), SAPLING_TARGET - 1, &account_key, &note, crossing, seed,
                TransferChange::ReturnToSource,
            );
            prop_assert!(matches!(result, Err(BuildError::Build(_))));
        }
    }
}
