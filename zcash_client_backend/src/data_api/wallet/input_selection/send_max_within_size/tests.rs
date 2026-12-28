//! Tests of the selection of notes for send-max proposals within the transaction limits.

use std::{collections::BTreeSet, convert::Infallible};

use ::sapling::{Rseed, value::NoteValue, zip32::ExtendedSpendingKey};
use assert_matches::assert_matches;
use incrementalmerkletree::Position;
use proptest::prelude::*;
use transparent::address::TransparentAddress;
use zcash_address::unified::{PqP2shReceiver, PqScheme};
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_primitives::transaction::{TxId, fees::zip317::marginal_fee};
use zcash_protocol::{
    ShieldedPool,
    consensus::{BlockHeight, MainNetwork, NetworkUpgrade, Parameters},
    value::{BalanceError, Zatoshis},
    zip218::SAPLING_BLOCK_IO_LIMIT,
};
use zip32::Scope;

use super::{
    Candidate, PoolCounts, SHIELDED_POOLS, SendMaxErrT, best_spend_counts, pool_index,
    propose_send_max_from_notes, propose_send_max_within_size_from_notes,
};
use crate::{
    data_api::{
        ReceivedNotes,
        wallet::{
            ConfirmationsPolicy, SendMaxProposal, TargetHeight, input_selection::InputSelectorError,
        },
    },
    fees::StandardFeeRule,
    proposal::{MaxTransactionSize, Proposal, ProposalError},
    wallet::ReceivedNote,
};

#[cfg(feature = "orchard")]
use ::orchard::{
    keys::{FullViewingKey, SpendingKey},
    note::{Note as OrchardNote, NoteVersion, RandomSeed, Rho},
    value::NoteValue as OrchardNoteValue,
};

type TestError = SendMaxErrT<Infallible, StandardFeeRule, u64>;
type TestProposal = Proposal<StandardFeeRule, u64>;

/// The network upgrade at whose activation height on mainnet a test proposes.
#[derive(Clone, Copy, Debug)]
enum Era {
    /// The Orchard pool receives payments, and the ZIP 218 limits do not apply.
    Nu5,
    /// The Ironwood pool receives payments, and the ZIP 218 limits apply.
    Nu7,
    /// As at NU7, and a payment can be to a post-quantum P2SH receiver.
    Nu8,
}

impl Era {
    fn height(self) -> BlockHeight {
        let upgrade = match self {
            Era::Nu5 => NetworkUpgrade::Nu5,
            Era::Nu7 => NetworkUpgrade::Nu7,
            Era::Nu8 => NetworkUpgrade::Nu8,
        };
        MainNetwork
            .activation_height(upgrade)
            .expect("mainnet activates the upgrade")
    }

    /// Returns `tenths` tenths of the ZIP 317 marginal fee at this height.
    fn fee_tenths(self, tenths: u64) -> Zatoshis {
        let marginal = u64::from(marginal_fee(&MainNetwork, self.height()));
        Zatoshis::from_u64(marginal * tenths / 10).expect("a few marginal fees are valid")
    }
}

/// Wraps `note` as the received note with the given identifier, at the tree position of the
/// same number.
fn received<NoteT>(note: NoteT, id: u64) -> ReceivedNote<u64, NoteT> {
    ReceivedNote::from_parts(
        id,
        TxId::from_bytes([0; 32]),
        u16::try_from(id).expect("test identifiers are small"),
        note,
        Scope::External,
        Position::from(id),
        None,
        None,
    )
}

/// Returns received Sapling notes of the given values, with identifiers from `first_id`.
fn sapling_notes(values: &[Zatoshis], first_id: u64) -> Vec<ReceivedNote<u64, ::sapling::Note>> {
    let (_, recipient) = ExtendedSpendingKey::master(&[])
        .expect("the derivation path yields a valid key")
        .default_address();
    values
        .iter()
        .zip(first_id..)
        .map(|(value, id)| {
            received(
                ::sapling::Note::from_parts(
                    recipient,
                    NoteValue::from_raw(u64::from(*value)),
                    Rseed::AfterZip212([0; 32]),
                ),
                id,
            )
        })
        .collect()
}

/// Returns received notes of the given values and note version, with identifiers from
/// `first_id`.
#[cfg(feature = "orchard")]
fn orchard_notes(
    values: &[Zatoshis],
    version: NoteVersion,
    first_id: u64,
) -> Vec<ReceivedNote<u64, OrchardNote>> {
    let sk = SpendingKey::from_bytes([0x2a; 32]).unwrap();
    let recipient = FullViewingKey::from(&sk).address_at(0u32, Scope::External);
    let rho = Rho::from_bytes(&[0; 32]).unwrap();
    let rseed = RandomSeed::from_bytes([0x1b; 32], &rho).unwrap();
    values
        .iter()
        .zip(first_id..)
        .map(|(value, id)| {
            let note = OrchardNote::from_parts(
                recipient,
                OrchardNoteValue::from_raw(u64::from(*value)),
                rho,
                rseed,
                version,
            )
            .unwrap();
            received(note, id)
        })
        .collect()
}

/// The identifier of the first Orchard note, above those of the Sapling notes.
#[cfg(feature = "orchard")]
const ORCHARD_FIRST_ID: u64 = 1_000;

/// The identifier of the first Ironwood note, above those of the Orchard notes.
#[cfg(feature = "orchard")]
const IRONWOOD_FIRST_ID: u64 = 2_000;

/// Returns the received notes of the given values in the Sapling, Orchard, and Ironwood pools.
/// Without the `orchard` feature, the wallet holds the Sapling notes only.
fn wallet(sapling: &[Zatoshis], orchard: &[Zatoshis], ironwood: &[Zatoshis]) -> ReceivedNotes<u64> {
    #[cfg(not(feature = "orchard"))]
    let _ = (orchard, ironwood);
    ReceivedNotes::new(
        sapling_notes(sapling, 0),
        #[cfg(feature = "orchard")]
        orchard_notes(orchard, NoteVersion::V2, ORCHARD_FIRST_ID),
        #[cfg(feature = "orchard")]
        orchard_notes(ironwood, NoteVersion::V3, IRONWOOD_FIRST_ID),
    )
}

fn sapling_recipient() -> Address {
    let (_, recipient) = ExtendedSpendingKey::master(&[0x5a])
        .expect("the derivation path yields a valid key")
        .default_address();
    Address::from(recipient)
}

fn transparent_recipient() -> Address {
    Address::Transparent(TransparentAddress::PublicKeyHash([0x7; 20]))
}

/// Returns a recipient whose only receiver is a post-quantum P2SH receiver.
fn pq_recipient() -> Address {
    let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x5a; 32]);
    Address::from(UnifiedAddress::from_pq_p2sh_receiver(
        #[cfg(feature = "orchard")]
        None,
        receiver,
        None,
        None,
    ))
}

/// Proposes a ZIP 317 send-max transfer that spends every one of `notes`.
fn propose_all(
    era: Era,
    notes: ReceivedNotes<u64>,
    recipient: &Address,
) -> Result<TestProposal, TestError> {
    propose_send_max_from_notes(
        &MainNetwork,
        &StandardFeeRule::Zip317,
        notes,
        TargetHeight::from(era.height()),
        era.height() - 1,
        ConfirmationsPolicy::MIN,
        recipient.to_zcash_address(&MainNetwork),
        None,
    )
}

/// Proposes a ZIP 317 send-max transfer of the notes of `notes` that fit within `max_size`.
fn propose_within(
    era: Era,
    notes: ReceivedNotes<u64>,
    outside_preferred_tier: &BTreeSet<u64>,
    recipient: &Address,
    max_size: MaxTransactionSize,
) -> Result<SendMaxProposal<StandardFeeRule, u64>, TestError> {
    propose_send_max_within_size_from_notes(
        &MainNetwork,
        &StandardFeeRule::Zip317,
        notes,
        outside_preferred_tier,
        TargetHeight::from(era.height()),
        era.height() - 1,
        ConfirmationsPolicy::MIN,
        recipient.to_zcash_address(&MainNetwork),
        None,
        max_size,
    )
}

/// Returns whether `proposal` passes the checks that every proposal function applies.
fn passes_checks(proposal: &TestProposal, max_size: MaxTransactionSize) -> bool {
    proposal
        .check_transaction_size(&MainNetwork, max_size)
        .is_ok()
        && proposal.check_shielded_action_limits(&MainNetwork).is_ok()
}

/// Returns the estimated size of the largest transaction of `proposal`.
fn estimated_size(proposal: &TestProposal) -> usize {
    let no_room = MaxTransactionSize::new(0).expect("zero is at most a block");
    let mut largest = 0;
    // The check reports the first step that exceeds the bound, so raise the bound until every
    // step passes.
    while let Err(ProposalError::TransactionTooLarge { estimated_size, .. }) = proposal
        .check_transaction_size(
            &MainNetwork,
            MaxTransactionSize::new(largest).unwrap_or(no_room),
        )
    {
        largest = estimated_size;
    }
    largest
}

/// Returns what `proposal` pays its recipient: the total of the payments of its last step.
fn payment(proposal: &TestProposal) -> Zatoshis {
    proposal
        .steps()
        .last()
        .transaction_request()
        .total()
        .expect("the total of one payment does not overflow")
        .expect("a send-max payment has an amount")
}

/// Returns the identifiers of the notes that `proposal` spends.
fn spent_ids(proposal: &TestProposal) -> BTreeSet<u64> {
    proposal
        .steps()
        .first()
        .shielded_inputs()
        .map(|inputs| {
            inputs
                .notes()
                .iter()
                .map(|note| *note.internal_note_id())
                .collect()
        })
        .unwrap_or_default()
}

/// The first note of a pool opens a bundle whose padding is charged for, so spending one more
/// note can pay less. Two Sapling notes of 1.2 marginal fees pay a Sapling recipient 0.4;
/// with an Orchard note of 1.1, the fee of four marginal fees exceeds the 3.5 available.
#[cfg(feature = "orchard")]
#[test]
fn leaves_a_note_whose_bundle_costs_more_than_it_is_worth() {
    let era = Era::Nu5;
    let sapling = [era.fee_tenths(12), era.fee_tenths(12)];
    let orchard = [era.fee_tenths(11)];
    let recipient = sapling_recipient();
    let max_size = MaxTransactionSize::ZIP_273_DEFAULT;
    let exp_payment = era.fee_tenths(4);

    let everything = propose_all(era, wallet(&sapling, &orchard, &[]), &recipient);
    let send_max = propose_within(
        era,
        wallet(&sapling, &orchard, &[]),
        &BTreeSet::new(),
        &recipient,
        max_size,
    )
    .unwrap();

    assert_matches!(
        everything,
        Err(InputSelectorError::InsufficientFunds { .. })
    );
    assert_eq!(payment(send_max.proposal()), exp_payment);
    assert_eq!(spent_ids(send_max.proposal()), BTreeSet::from([0, 1]));
    let left = send_max.remainder().pool(ShieldedPool::Orchard);
    assert_eq!((left.note_count(), left.value()), (1, era.fee_tenths(11)));
    assert_eq!(send_max.remainder().note_count(), 1);
}

/// A bound, in bytes, that a transaction spending one Sapling note to a transparent recipient
/// fits within, and one spending one Orchard note does not.
#[cfg(feature = "orchard")]
const BETWEEN_SAPLING_AND_ORCHARD_BYTES: usize = 6_000;

/// The most valuable note need not be in the pool whose notes fit. A value-ordered prefix of
/// the notes below starts with the Orchard note, which alone exceeds the bound.
#[cfg(feature = "orchard")]
#[test]
fn spends_the_smaller_note_when_the_larger_one_does_not_fit() {
    let era = Era::Nu5;
    let sapling = [era.fee_tenths(50)];
    let orchard = [era.fee_tenths(90)];
    let recipient = transparent_recipient();
    let max_size = MaxTransactionSize::new(BETWEEN_SAPLING_AND_ORCHARD_BYTES).unwrap();
    let sapling_alone = propose_all(era, wallet(&sapling, &[], &[]), &recipient).unwrap();
    let orchard_alone = propose_all(era, wallet(&[], &orchard, &[]), &recipient).unwrap();
    assert!(estimated_size(&sapling_alone) <= max_size.bytes());
    assert!(estimated_size(&orchard_alone) > max_size.bytes());

    let send_max = propose_within(
        era,
        wallet(&sapling, &orchard, &[]),
        &BTreeSet::new(),
        &recipient,
        max_size,
    )
    .unwrap();

    assert!(send_max.proposal() == &sapling_alone);
    assert_eq!(
        send_max
            .remainder()
            .pool(ShieldedPool::Orchard)
            .note_count(),
        1
    );
    assert_eq!(send_max.remainder().note_count(), 1);
}

/// A bound, in bytes, below the size of any shielded transaction.
const BELOW_ANY_SHIELDED_TRANSACTION_BYTES: usize = 1_000;

/// When no note fits, the caller learns which limit the wallet exceeds, in the error that the
/// send-max of every note reports, and not that the wallet has no funds.
#[test]
fn reports_the_limit_when_nothing_fits() {
    let era = Era::Nu5;
    let sapling = [
        era.fee_tenths(500),
        era.fee_tenths(400),
        era.fee_tenths(300),
    ];
    let recipient = sapling_recipient();
    let max_size = MaxTransactionSize::new(BELOW_ANY_SHIELDED_TRANSACTION_BYTES).unwrap();
    let exp_estimated_size =
        estimated_size(&propose_all(era, wallet(&sapling, &[], &[]), &recipient).unwrap());

    let send_max = propose_within(
        era,
        wallet(&sapling, &[], &[]),
        &BTreeSet::new(),
        &recipient,
        max_size,
    );

    assert_matches!(
        send_max,
        Err(InputSelectorError::Proposal(ProposalError::TransactionTooLarge {
            estimated_size,
            limit: BELOW_ANY_SHIELDED_TRANSACTION_BYTES,
            sapling_input_count: 3,
            ..
        })) if estimated_size == exp_estimated_size
    );
}

/// When what fits cannot pay but every note together could, the limit is still the cause.
#[test]
fn reports_the_limit_when_what_fits_cannot_pay() {
    let era = Era::Nu5;
    // One note is worth less than the fee of the transaction that spends it alone.
    let sapling = [era.fee_tenths(15); 4];
    let recipient = sapling_recipient();
    let one_note = propose_all(era, wallet(&sapling[..1], &[], &[]), &recipient);
    assert_matches!(one_note, Err(InputSelectorError::InsufficientFunds { .. }));
    let two_notes = propose_all(era, wallet(&sapling[..2], &[], &[]), &recipient).unwrap();
    let max_size = MaxTransactionSize::new(estimated_size(&two_notes) - 1).unwrap();

    let send_max = propose_within(
        era,
        wallet(&sapling, &[], &[]),
        &BTreeSet::new(),
        &recipient,
        max_size,
    );

    assert_matches!(
        send_max,
        Err(InputSelectorError::Proposal(
            ProposalError::TransactionTooLarge { .. }
        ))
    );
}

/// A wallet that cannot pay whatever the limits are is short of funds, as for a send-max.
#[test]
fn reports_insufficient_funds_when_no_selection_could_pay() {
    let era = Era::Nu5;
    let sapling = [era.fee_tenths(15)];
    let recipient = sapling_recipient();
    let exp_available = era.fee_tenths(15);

    let send_max = propose_within(
        era,
        wallet(&sapling, &[], &[]),
        &BTreeSet::new(),
        &recipient,
        MaxTransactionSize::ZIP_273_DEFAULT,
    );

    assert_matches!(
        send_max,
        Err(InputSelectorError::InsufficientFunds { available, .. }) if available == exp_available
    );
}

/// The number of Sapling outputs of a transaction that pays one Sapling recipient: the payment
/// and the padding of the bundle.
const PADDED_SAPLING_OUTPUTS: usize = 2;

/// Once NU7 is active, the ZIP 218 limit on Sapling spends and outputs stops a Sapling send-max
/// well before the default size bound does.
#[test]
fn stops_at_the_zip_218_limit_before_the_size_bound() {
    /// The number of notes beyond those that the ZIP 218 limit admits.
    const EXCESS_NOTES: usize = 12;
    let era = Era::Nu7;
    let exp_spent = SAPLING_BLOCK_IO_LIMIT - PADDED_SAPLING_OUTPUTS;
    let sapling = vec![era.fee_tenths(20); exp_spent + EXCESS_NOTES];
    let recipient = sapling_recipient();
    let max_size = MaxTransactionSize::ZIP_273_DEFAULT;
    let everything = propose_all(era, wallet(&sapling, &[], &[]), &recipient).unwrap();
    // Every note fits within the size bound, and only the action limit stops the send-max.
    assert_matches!(
        everything.check_transaction_size(&MainNetwork, max_size),
        Ok(())
    );
    assert_matches!(
        everything.check_shielded_action_limits(&MainNetwork),
        Err(ProposalError::ShieldedActionLimitExceeded(_))
    );

    let send_max = propose_within(
        era,
        wallet(&sapling, &[], &[]),
        &BTreeSet::new(),
        &recipient,
        max_size,
    )
    .unwrap();

    assert_eq!(spent_ids(send_max.proposal()).len(), exp_spent);
    assert!(passes_checks(send_max.proposal(), max_size));
    assert_eq!(
        send_max
            .remainder()
            .pool(ShieldedPool::Sapling)
            .note_count(),
        EXCESS_NOTES
    );
    let one_more = propose_all(era, wallet(&sapling[..exp_spent + 1], &[], &[]), &recipient);
    assert_matches!(
        one_more.unwrap().check_shielded_action_limits(&MainNetwork),
        Err(ProposalError::ShieldedActionLimitExceeded(_))
    );
}

/// When every note fits and is worth spending, the proposal is that of a send-max of every
/// note, with the notes in the same order, and nothing is left.
#[test]
fn proposes_what_send_max_proposes_when_everything_fits() {
    let era = Era::Nu7;
    let sapling = [era.fee_tenths(30), era.fee_tenths(70), era.fee_tenths(20)];
    let orchard = [era.fee_tenths(45), era.fee_tenths(25)];
    let ironwood = [era.fee_tenths(15), era.fee_tenths(90), era.fee_tenths(60)];
    let max_size = MaxTransactionSize::ZIP_273_DEFAULT;

    for recipient in [sapling_recipient(), transparent_recipient()] {
        let exp_proposal =
            propose_all(era, wallet(&sapling, &orchard, &ironwood), &recipient).unwrap();

        let send_max = propose_within(
            era,
            wallet(&sapling, &orchard, &ironwood),
            &BTreeSet::new(),
            &recipient,
            max_size,
        )
        .unwrap();

        assert!(send_max.proposal() == &exp_proposal);
        assert!(send_max.remainder().is_empty());
    }
}

/// A send-max to a TEX address is two transactions. The limits bound the first, which spends
/// the notes, and the payment is what remains after the fees of both.
#[cfg(feature = "transparent-inputs")]
#[test]
fn bounds_the_first_transaction_of_a_tex_payment() {
    /// The number of the wallet's notes that fit.
    const FITTING_NOTES: usize = 3;
    let era = Era::Nu5;
    let sapling = [20, 90, 30, 80, 70, 60].map(|tenths| era.fee_tenths(tenths));
    let exp_spent = BTreeSet::from([1, 3, 4]);
    let recipient = Address::Tex([0x7; 20]);
    let largest = [era.fee_tenths(90), era.fee_tenths(80), era.fee_tenths(70)];
    let exp_proposal = propose_all(era, wallet(&largest, &[], &[]), &recipient).unwrap();
    let max_size = MaxTransactionSize::new(estimated_size(&exp_proposal)).unwrap();
    assert_eq!(largest.len(), FITTING_NOTES);

    let send_max = propose_within(
        era,
        wallet(&sapling, &[], &[]),
        &BTreeSet::new(),
        &recipient,
        max_size,
    )
    .unwrap();

    assert_eq!(send_max.proposal().steps().len(), 2);
    assert_eq!(spent_ids(send_max.proposal()), exp_spent);
    assert_eq!(payment(send_max.proposal()), payment(&exp_proposal));
    assert!(passes_checks(send_max.proposal(), max_size));
    assert_eq!(
        send_max.remainder().note_count(),
        sapling.len() - FITTING_NOTES
    );
    // No further note fits: the bound is the size of the proposal that spends three.
    let one_less = MaxTransactionSize::new(max_size.bytes() - 1).unwrap();
    let smaller = propose_within(
        era,
        wallet(&sapling, &[], &[]),
        &BTreeSet::new(),
        &recipient,
        one_less,
    )
    .unwrap();
    assert_eq!(spent_ids(smaller.proposal()).len(), FITTING_NOTES - 1);
}

/// Under a policy that prefers one lock tier, the notes of the other tier are the first to be
/// left unspent, although they are worth more.
#[test]
fn leaves_notes_outside_the_preferred_lock_tier_first() {
    let era = Era::Nu5;
    // Notes 0 and 1 are outside the preferred tier.
    let sapling = [100, 90, 20, 30].map(|tenths| era.fee_tenths(tenths));
    let outside_preferred_tier = BTreeSet::from([0, 1]);
    let recipient = sapling_recipient();
    let three_notes = propose_all(era, wallet(&sapling[..3], &[], &[]), &recipient).unwrap();
    let max_size = MaxTransactionSize::new(estimated_size(&three_notes)).unwrap();
    let exp_spent = BTreeSet::from([0, 2, 3]);
    let exp_spent_by_value = BTreeSet::from([0, 1, 3]);

    let send_max = propose_within(
        era,
        wallet(&sapling, &[], &[]),
        &outside_preferred_tier,
        &recipient,
        max_size,
    )
    .unwrap();
    let untiered = propose_within(
        era,
        wallet(&sapling, &[], &[]),
        &BTreeSet::new(),
        &recipient,
        max_size,
    )
    .unwrap();

    assert_eq!(spent_ids(send_max.proposal()), exp_spent);
    assert_eq!(spent_ids(untiered.proposal()), exp_spent_by_value);
    let left = send_max.remainder().pool(ShieldedPool::Sapling);
    assert_eq!((left.note_count(), left.value()), (1, era.fee_tenths(90)));
}

/// The selection that pays most from the preferred tier alone is kept, even where notes of the
/// other tier, in another pool, would pay more in its place.
#[cfg(feature = "orchard")]
#[test]
fn keeps_the_best_selection_of_the_preferred_lock_tier() {
    let era = Era::Nu5;
    let sapling = [era.fee_tenths(900), era.fee_tenths(800)];
    let orchard = [era.fee_tenths(40)];
    // The Sapling notes are outside the preferred tier.
    let outside_preferred_tier = BTreeSet::from([0, 1]);
    let recipient = transparent_recipient();
    let orchard_alone = propose_all(era, wallet(&[], &orchard, &[]), &recipient).unwrap();
    // The Orchard note leaves no room for a Sapling note.
    let max_size = MaxTransactionSize::new(estimated_size(&orchard_alone)).unwrap();

    let send_max = propose_within(
        era,
        wallet(&sapling, &orchard, &[]),
        &outside_preferred_tier,
        &recipient,
        max_size,
    )
    .unwrap();

    assert!(send_max.proposal() == &orchard_alone);
    assert_eq!(
        send_max
            .remainder()
            .pool(ShieldedPool::Sapling)
            .note_count(),
        2
    );
}

/// A payment to a post-quantum receiver is sized as a post-quantum output: a bound of exactly
/// the size of the transaction that spends two notes admits both, and one byte less admits one.
#[test]
fn sizes_a_payment_to_a_pq_receiver_exactly() {
    let era = Era::Nu8;
    let sapling = [70, 60].map(|tenths| era.fee_tenths(tenths));
    let recipient = pq_recipient();
    let two_notes = propose_all(era, wallet(&sapling, &[], &[]), &recipient).unwrap();
    let two_notes_size = estimated_size(&two_notes);

    for (max_size, exp_spent) in [(two_notes_size, 2), (two_notes_size - 1, 1)] {
        let send_max = propose_within(
            era,
            wallet(&sapling, &[], &[]),
            &BTreeSet::new(),
            &recipient,
            MaxTransactionSize::new(max_size).unwrap(),
        )
        .unwrap();
        assert_eq!(spent_ids(send_max.proposal()).len(), exp_spent);
    }
}

/// The largest number of notes of one pool in a wallet that the exhaustive comparison below
/// proposes from; it evaluates every subset of the wallet's notes.
const MAX_EXHAUSTIVE_NOTES_PER_POOL: usize = 3;

/// Generates up to [`MAX_EXHAUSTIVE_NOTES_PER_POOL`] note values, in tenths of the marginal
/// fee: from below the marginal fee, which a data source may return, to several marginal fees.
fn arb_note_fee_tenths() -> impl Strategy<Value = Vec<u64>> {
    /// The largest note value, in tenths of the marginal fee.
    const MAX_FEE_TENTHS: u64 = 60;
    prop::collection::vec(1..=MAX_FEE_TENTHS, 0..=MAX_EXHAUSTIVE_NOTES_PER_POOL)
}

fn arb_era() -> impl Strategy<Value = Era> {
    prop_oneof![Just(Era::Nu5), Just(Era::Nu7), Just(Era::Nu8)]
}

fn arb_recipient() -> impl Strategy<Value = Address> {
    let recipients = vec![
        sapling_recipient(),
        transparent_recipient(),
        pq_recipient(),
        #[cfg(feature = "transparent-inputs")]
        Address::Tex([0x7; 20]),
    ];
    prop::sample::select(recipients)
}

/// Returns the notes of `notes` that `mask` selects, numbering the notes of all pools in turn.
fn subset(notes: &ReceivedNotes<u64>, mask: u32) -> ReceivedNotes<u64> {
    fn pick<T: Clone>(notes: &[T], offset: usize, mask: u32) -> Vec<T> {
        notes
            .iter()
            .enumerate()
            .filter(|(index, _)| mask & (1 << (offset + index)) != 0)
            .map(|(_, note)| note.clone())
            .collect()
    }
    #[cfg(feature = "orchard")]
    let orchard_offset = notes.sapling().len();
    #[cfg(feature = "orchard")]
    let ironwood_offset = orchard_offset + notes.orchard().len();
    ReceivedNotes::new(
        pick(notes.sapling(), 0, mask),
        #[cfg(feature = "orchard")]
        pick(notes.orchard(), orchard_offset, mask),
        #[cfg(feature = "orchard")]
        pick(notes.ironwood(), ironwood_offset, mask),
    )
}

fn note_count(notes: &ReceivedNotes<u64>) -> usize {
    #[cfg(feature = "orchard")]
    let orchard_family = notes.orchard().len() + notes.ironwood().len();
    #[cfg(not(feature = "orchard"))]
    let orchard_family = 0;
    notes.sapling().len() + orchard_family
}

/// The number of wallets that the exhaustive comparison proposes from. Each case builds a
/// proposal for every subset of a wallet's notes, so the default number of cases is slow.
const EXHAUSTIVE_CASES: u32 = 64;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(EXHAUSTIVE_CASES))]

    /// The proposal pays as much as the best of all subsets of the wallet's notes, each
    /// proposed and checked as a send-max of exactly those notes. The size bound is the size
    /// of the proposal for one of the subsets, so that it is among the sizes that matter.
    #[test]
    fn pays_as_much_as_the_best_subset(
        era in arb_era(),
        sapling in arb_note_fee_tenths(),
        orchard in arb_note_fee_tenths(),
        ironwood in arb_note_fee_tenths(),
        recipient in arb_recipient(),
        bound_subset in any::<u32>(),
        bound_slack in 0usize..2,
    ) {
        // Ironwood notes exist only once the Ironwood pool does.
        let ironwood = match era {
            Era::Nu5 => vec![],
            Era::Nu7 | Era::Nu8 => ironwood,
        };
        let values = |tenths: &[u64]| {
            tenths.iter().map(|tenths| era.fee_tenths(*tenths)).collect::<Vec<_>>()
        };
        let (sapling, orchard, ironwood) = (values(&sapling), values(&orchard), values(&ironwood));
        let notes = || wallet(&sapling, &orchard, &ironwood);
        let subsets = 1u32 << note_count(&notes());
        let max_size = propose_all(era, subset(&notes(), bound_subset % subsets), &recipient)
            .map_or(MaxTransactionSize::ZIP_273_DEFAULT, |proposal| {
                MaxTransactionSize::new(estimated_size(&proposal) - bound_slack)
                    .expect("the estimate is at most a block")
            });
        let exp_payment = (1..subsets)
            .filter_map(|mask| propose_all(era, subset(&notes(), mask), &recipient).ok())
            .filter(|proposal| passes_checks(proposal, max_size))
            .map(|proposal| payment(&proposal))
            .max();

        let send_max = propose_within(era, notes(), &BTreeSet::new(), &recipient, max_size);

        match (send_max, exp_payment) {
            (Ok(send_max), Some(exp_payment)) => {
                prop_assert!(passes_checks(send_max.proposal(), max_size));
                prop_assert_eq!(payment(send_max.proposal()), exp_payment);
                prop_assert_eq!(
                    send_max.remainder().note_count(),
                    note_count(&notes()) - spent_ids(send_max.proposal()).len()
                );
            }
            (Err(_), None) => {}
            (send_max, exp_payment) => prop_assert!(
                false,
                "the selection is {:?}, and the best subset pays {:?}",
                send_max.map(|send_max| payment(send_max.proposal())),
                exp_payment
            ),
        }
    }
}

/// The largest number of notes of one pool in the count searches below.
const MAX_SEARCHED_NOTES_PER_POOL: usize = 5;

/// Generates the prefix sums of the values of up to [`MAX_SEARCHED_NOTES_PER_POOL`] notes of a
/// pool in descending order of value.
fn arb_gross() -> impl Strategy<Value = Vec<Zatoshis>> {
    /// The largest note value, in zatoshis: small, so that fees of the same size matter.
    const MAX_NOTE_VALUE: u64 = 40;
    prop::collection::vec(0..=MAX_NOTE_VALUE, 0..=MAX_SEARCHED_NOTES_PER_POOL).prop_map(
        |mut values| {
            values.sort_by(|a, b| b.cmp(a));
            let mut total = 0;
            let mut gross = vec![Zatoshis::ZERO];
            for value in values {
                total += value;
                gross.push(Zatoshis::const_from_u64(total));
            }
            gross
        },
    )
}

proptest! {
    /// The search returns the best of all counts within its bounds, for a fee that is an
    /// arbitrary function of the counts and for any limit that more notes never satisfy better.
    #[test]
    fn best_spend_counts_is_exhaustive(
        gross in prop::array::uniform3(arb_gross()),
        fee_table in prop::collection::vec(0u64..60, 216),
        weights in prop::array::uniform3(1usize..6),
        capacity in 0usize..40,
        lower_fractions in prop::array::uniform3(0usize..3),
    ) {
        let upper: PoolCounts = SHIELDED_POOLS.map(|pool| gross[pool_index(pool)].len() - 1);
        // A lower bound of none, a third, or two thirds of the notes of each pool.
        let lower: PoolCounts =
            SHIELDED_POOLS.map(|pool| upper[pool_index(pool)] * lower_fractions[pool_index(pool)] / 3);
        let side = MAX_SEARCHED_NOTES_PER_POOL + 1;
        let fits = |spends: &PoolCounts| {
            spends.iter().zip(weights).map(|(count, weight)| count * weight).sum::<usize>()
                <= capacity
        };
        let payment = |spends: &PoolCounts, total: Zatoshis| {
            let fee = fee_table[(spends[0] * side + spends[1]) * side + spends[2]];
            Ok::<_, BalanceError>(
                (total - Zatoshis::const_from_u64(fee)).filter(|paid| paid.is_positive()),
            )
        };
        let gross_of = |spends: &PoolCounts| {
            SHIELDED_POOLS
                .iter()
                .map(|pool| gross[pool_index(*pool)][spends[pool_index(*pool)]])
                .sum::<Option<Zatoshis>>()
                .expect("the test values are small")
        };
        let mut exp_best: Option<Candidate> = None;
        for sapling in lower[0]..=upper[0] {
            for orchard in lower[1]..=upper[1] {
                for ironwood in lower[2]..=upper[2] {
                    let spends = [sapling, orchard, ironwood];
                    if let Some(payment) = payment(&spends, gross_of(&spends)).unwrap()
                        && fits(&spends)
                    {
                        let candidate = Candidate { spends, payment };
                        if exp_best.is_none_or(|best| candidate.rank() > best.rank()) {
                            exp_best = Some(candidate);
                        }
                    }
                }
            }
        }

        let gross_slices = gross.each_ref().map(|pool| &pool[..]);
        let best = best_spend_counts(&gross_slices, &lower, &upper, fits, payment).unwrap();

        prop_assert_eq!(best, exp_best.map(|best| best.spends));
    }
}
