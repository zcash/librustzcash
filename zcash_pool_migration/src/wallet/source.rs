//! Reading the notes of one source pool from a wallet.
//!
//! Use [`WalletSource`] to select the notes of a pool among those that a wallet returns, as the
//! type that the migration engine spends, and to check that a note belongs to an account.
//! [`Orchard`] and [`Sapling`] implement it. The trait is sealed.

use alloc::vec::Vec;

use ::orchard::{Note as OrchardNote, ValuePool};
use incrementalmerkletree::Position;
use zcash_client_backend::{
    data_api::ReceivedNotes,
    wallet::{Note, OutputRef, ReceivedNote},
};
use zcash_protocol::{PoolType, ShieldedPool};

use crate::pools::{
    Pool, Spendable,
    orchard_family::Orchard,
    sapling::{Sapling, SaplingNote},
    sealed::Internal,
};

/// Holds the operations the adapter needs from a [`WalletSource`]. As for the pool traits, code
/// outside this crate can neither implement nor call them.
pub(crate) mod sealed {
    use super::*;

    /// A note that a wallet holds, as the adapter reads it.
    pub struct HeldNote<N> {
        pub(crate) note: N,
        pub(crate) position: Position,
        pub(crate) output: OutputRef,
    }

    impl<N> HeldNote<N> {
        /// The note `received` in `pool`, which the pool represents as `note`.
        pub(super) fn new<NoteRef, WalletNote>(
            pool: ShieldedPool,
            received: &ReceivedNote<NoteRef, WalletNote>,
            note: N,
        ) -> Self {
            let output_index = u32::from(received.output_index());
            Self {
                note,
                position: received.note_commitment_tree_position(),
                output: OutputRef::new(*received.txid(), PoolType::Shielded(pool), output_index),
            }
        }
    }

    /// The operations of a [`WalletSource`].
    pub trait WalletSourceOps: Spendable {
        /// The pool, as a wallet names it.
        const POOL: ShieldedPool;

        /// The notes of this pool among `received`.
        fn received_notes<NoteRef>(
            _: Internal,
            received: &ReceivedNotes<NoteRef>,
        ) -> Vec<HeldNote<Self::Note>>;

        /// The note of `received`, or `None` if it is not a note of this pool that the account of
        /// `key` received.
        fn account_note<NoteRef>(
            _: Internal,
            key: &<Self as Pool>::ViewingKey,
            received: &ReceivedNote<NoteRef, Note>,
        ) -> Option<Self::Note>;
    }
}

/// A source pool whose notes [`WalletMigration`] can read from a wallet.
///
/// [`WalletMigration`]: super::WalletMigration
pub trait WalletSource: sealed::WalletSourceOps {}

impl WalletSource for Orchard {}

impl sealed::WalletSourceOps for Orchard {
    const POOL: ShieldedPool = ShieldedPool::Orchard;

    fn received_notes<NoteRef>(
        _: Internal,
        received: &ReceivedNotes<NoteRef>,
    ) -> Vec<sealed::HeldNote<OrchardNote>> {
        received
            .orchard()
            .iter()
            .map(|received| sealed::HeldNote::new(Self::POOL, received, *received.note()))
            .collect()
    }

    fn account_note<NoteRef>(
        _: Internal,
        key: &<Self as Pool>::ViewingKey,
        received: &ReceivedNote<NoteRef, Note>,
    ) -> Option<OrchardNote> {
        match received.note() {
            Note::Orchard {
                note,
                pool: ValuePool::Orchard,
            } => key.scope_for_address(&note.recipient()).map(|_| *note),
            Note::Orchard {
                pool: ValuePool::Ironwood,
                ..
            }
            | Note::Sapling(_) => None,
        }
    }
}

impl WalletSource for Sapling {}

impl sealed::WalletSourceOps for Sapling {
    const POOL: ShieldedPool = ShieldedPool::Sapling;

    fn received_notes<NoteRef>(
        _: Internal,
        received: &ReceivedNotes<NoteRef>,
    ) -> Vec<sealed::HeldNote<SaplingNote>> {
        received
            .sapling()
            .iter()
            .map(|received| {
                let position = received.note_commitment_tree_position();
                let note = SaplingNote::mined(received.note().clone(), position);
                sealed::HeldNote::new(Self::POOL, received, note)
            })
            .collect()
    }

    fn account_note<NoteRef>(
        _: Internal,
        key: &<Self as Pool>::ViewingKey,
        received: &ReceivedNote<NoteRef, Note>,
    ) -> Option<SaplingNote> {
        match received.note() {
            Note::Sapling(note) => key.decrypt_diversifier(&note.recipient()).map(|_| {
                let position = received.note_commitment_tree_position();
                SaplingNote::mined(note.clone(), position)
            }),
            Note::Orchard { .. } => None,
        }
    }
}
