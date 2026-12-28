//! The shared, backend-agnostic tests of send-max proposals that spend the notes that fit in
//! one transaction.
//!
//! Each scenario is generic over a [`ShieldedPoolTester`] and is instantiated per pool by the
//! concrete backends (see `zcash_client_sqlite`). Instead of funding the hundreds of notes that
//! reach the real limits, a scenario measures the size of a proposal that spends a few notes
//! and uses it as the size bound.

use std::{collections::BTreeSet, convert::Infallible};

use assert_matches::assert_matches;
use zcash_keys::address::Address;
use zcash_protocol::{local_consensus::LocalNetwork, value::Zatoshis};

use crate::{
    data_api::{
        Account as _, InputSource, OutputLockStore, WalletRead, WalletTest, WalletWrite,
        error::Error,
        locking::LockRequest,
        testing::{DataStoreFactory, TestCache, TestState},
        wallet::{
            ConfirmationsPolicy, ProposeSendMaxErrT, SendMaxProposal,
            input_selection::{LockedInputPolicy, NonEmptyBTreeSet},
            propose_send_max_transfer_within_size,
        },
    },
    fees::StandardFeeRule,
    proposal::{MaxTransactionSize, Proposal, ProposalError},
    wallet::LockOwner,
};

use super::{ShieldedPoolTester, dsl::TestDsl};

/// The value of the smallest funded note, in zatoshis: above the ZIP 317 marginal fee at every
/// height, so that every note is worth spending. The other notes are multiples of it.
const NOTE_UNIT: u64 = 20_000;

/// The values of the notes funded before the size bound is measured, in [`NOTE_UNIT`]s. The
/// size bound admits exactly this many notes.
const EARLY_NOTE_UNITS: [u64; 5] = [2, 9, 3, 8, 7];

/// The values of the notes funded after the size bound is measured, in [`NOTE_UNIT`]s. With the
/// early notes, the five largest are `[9, 8, 7, 6, 5]`, so that the notes that fit are neither
/// the oldest nor the newest.
const LATE_NOTE_UNITS: [u64; 3] = [6, 5, 4];

/// The number of blocks for which the tests lock the inputs of a proposal.
const LOCK_BLOCKS: u32 = 10;

/// A bound, in bytes, below the size of any shielded transaction.
const BELOW_ANY_SHIELDED_TRANSACTION_BYTES: usize = 1_000;

fn note_values(units: &[u64]) -> Vec<Zatoshis> {
    units
        .iter()
        .map(|units| Zatoshis::const_from_u64(units * NOTE_UNIT))
        .collect()
}

/// Returns the values of the notes that `proposal` spends, in [`NOTE_UNIT`]s, in ascending
/// order.
fn spent_units<NoteRef>(proposal: &Proposal<StandardFeeRule, NoteRef>) -> Vec<u64> {
    let mut units = proposal
        .steps()
        .first()
        .shielded_inputs()
        .map(|inputs| {
            inputs
                .notes()
                .iter()
                .map(|note| u64::from(note.note().value()) / NOTE_UNIT)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    units.sort();
    units
}

#[allow(clippy::type_complexity)]
fn propose<T, Cache, DbT>(
    st: &mut TestState<Cache, DbT, LocalNetwork>,
    account_id: <DbT as InputSource>::AccountId,
    to: &Address,
    locked_input_policy: &LockedInputPolicy,
    max_size: MaxTransactionSize,
    lock_inputs: Option<LockRequest>,
) -> Result<
    SendMaxProposal<StandardFeeRule, <DbT as InputSource>::NoteRef>,
    ProposeSendMaxErrT<DbT, Infallible, StandardFeeRule>,
>
where
    T: ShieldedPoolTester,
    DbT: WalletTest + WalletWrite + InputSource<Error = <DbT as WalletRead>::Error>,
    <DbT as InputSource>::NoteRef: Copy + Eq + Ord,
{
    let network = *st.network();
    propose_send_max_transfer_within_size::<_, _, _, Infallible>(
        st.wallet_mut(),
        &network,
        account_id,
        &[T::SHIELDED_PROTOCOL],
        &StandardFeeRule::Zip317,
        to.to_zcash_address(&network),
        None,
        ConfirmationsPolicy::MIN,
        locked_input_policy,
        max_size,
        lock_inputs,
    )
}

/// Tests the locks of a send-max proposal that leaves notes unspent.
///
/// The test:
/// - Funds more notes than the size bound admits.
/// - Verifies that a proposal that nothing fits in returns the size error and locks nothing.
/// - Proposes with a lock request, and verifies that exactly the spent notes are locked.
/// - Verifies that a proposal that excludes locked notes spends exactly the notes left unspent.
/// - Verifies that a proposal that prefers unlocked notes spends those first, and one that
///   prefers locked notes spends the locked notes first.
pub fn send_max_within_size_locks_only_the_notes_it_spends<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();
    let account_id = st.get_account().id();
    let network = *st.network();
    let to: Address = T::sk_default_address(&T::sk(&[0xf5; 32]));
    let unbounded = MaxTransactionSize::BLOCK;
    let no_room = MaxTransactionSize::new(BELOW_ANY_SHIELDED_TRANSACTION_BYTES).unwrap();
    let owner = LockOwner::new([1; 32]);
    let owners = || NonEmptyBTreeSet::from_set(BTreeSet::from([owner])).unwrap();
    let exclude = LockedInputPolicy::Exclude;

    st.add_notes_checking_balance([note_values(&EARLY_NOTE_UNITS)]);
    let early = propose::<T, _, _>(&mut st, account_id, &to, &exclude, unbounded, None).unwrap();
    assert!(early.remainder().is_empty());
    let no_bytes = MaxTransactionSize::new(0).unwrap();
    let max_size = assert_matches!(
        early.proposal().check_transaction_size(&network, no_bytes),
        Err(ProposalError::TransactionTooLarge { estimated_size, .. }) =>
            MaxTransactionSize::new(estimated_size).unwrap()
    );
    st.add_notes_checking_balance([note_values(&LATE_NOTE_UNITS)]);

    // Nothing fits: the error is the size error, and no note is locked.
    let rejected = propose::<T, _, _>(
        &mut st,
        account_id,
        &to,
        &exclude,
        no_room,
        Some(LockRequest::new(owner, LOCK_BLOCKS)),
    );
    assert_matches!(
        rejected,
        Err(Error::Proposal(ProposalError::TransactionTooLarge { limit, .. }))
            if limit == BELOW_ANY_SHIELDED_TRANSACTION_BYTES
    );
    assert!(
        OutputLockStore::get_locked_outputs(st.wallet(), account_id)
            .unwrap()
            .is_empty()
    );

    // The five largest notes fit, and only they are locked.
    let locked = propose::<T, _, _>(
        &mut st,
        account_id,
        &to,
        &exclude,
        max_size,
        Some(LockRequest::new(owner, LOCK_BLOCKS)),
    )
    .unwrap();
    assert_eq!(spent_units(locked.proposal()), [5, 6, 7, 8, 9]);
    let left = locked.remainder().pool(T::SHIELDED_PROTOCOL);
    assert_eq!(left.note_count(), 3);
    assert_eq!(
        left.value(),
        Zatoshis::const_from_u64((2 + 3 + 4) * NOTE_UNIT)
    );
    assert_eq!(
        OutputLockStore::get_locked_outputs(st.wallet(), account_id)
            .unwrap()
            .len(),
        5
    );

    // A proposal that excludes locked notes spends exactly the notes left unspent.
    let rest = propose::<T, _, _>(&mut st, account_id, &to, &exclude, max_size, None).unwrap();
    assert_eq!(spent_units(rest.proposal()), [2, 3, 4]);
    assert!(rest.remainder().is_empty());

    // A proposal that prefers unlocked notes spends them all, and then the largest locked ones.
    let prefer_unlocked = LockedInputPolicy::PreferUnlocked(owners());
    let unlocked_first =
        propose::<T, _, _>(&mut st, account_id, &to, &prefer_unlocked, max_size, None).unwrap();
    assert_eq!(spent_units(unlocked_first.proposal()), [2, 3, 4, 8, 9]);
    assert_eq!(unlocked_first.remainder().note_count(), 3);

    // A proposal that prefers locked notes spends those, which leave no room for others.
    let prefer_locked = LockedInputPolicy::PreferLocked(owners());
    let locked_first =
        propose::<T, _, _>(&mut st, account_id, &to, &prefer_locked, max_size, None).unwrap();
    assert_eq!(spent_units(locked_first.proposal()), [5, 6, 7, 8, 9]);
    assert_eq!(locked_first.remainder().note_count(), 3);
}
