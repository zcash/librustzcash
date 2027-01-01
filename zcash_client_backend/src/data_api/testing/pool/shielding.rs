//! Replays saved input reads before returning the wallet's current state.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet, VecDeque},
    num::NonZeroU32,
    ops::Range,
};

use ambassador::delegate_to_methods;
use secrecy::SecretVec;
use transparent::bundle::OutPoint;
use zcash_address::unified::Zip273Receiver;
use zcash_keys::{
    address::{TransparentReceiver, UnifiedAddress},
    keys::{
        UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey,
        transparent::TransparentKeyScope, zip273::PqKeyIndex,
    },
};
use zcash_primitives::{block::BlockHash, transaction::Transaction};
use zcash_protocol::{ShieldedPool, TxId, consensus::BlockHeight, memo::Memo};
use zip32::DiversifierIndex;

use crate::{
    data_api::{
        chain::ChainState,
        error::{LockError, RewindError},
        scanning::{ScanPriority, ScanRange},
        wallet::{ConfirmationsPolicy, SpendPurpose, TargetHeight, input_selection::LockFilter},
        *,
    },
    wallet::{
        LockOwner, Note, NoteId, OutputRef, ReceivedNote, TransparentAddressMetadata,
        WalletTransparentOutput,
    },
};

#[cfg(feature = "zip-48")]
use zcash_keys::keys::transparent::{NonHardenedChildIndex, zip48};

/// Serves each saved snapshot once, then delegates all reads to the underlying wallet.
pub(super) struct InputSnapshots<'a, DbT: InputSource> {
    wallet: &'a mut DbT,
    snapshots: RefCell<VecDeque<Vec<WalletTransparentOutput<DbT::AccountId>>>>,
}

#[delegate_to_methods]
#[delegate(WalletRead, target_ref = "inner")]
#[delegate(OutputLockStore, target_ref = "inner", target_mut = "inner_mut")]
#[delegate(WalletWrite, target_mut = "inner_mut")]
impl<'a, DbT: InputSource + WalletWrite> InputSnapshots<'a, DbT> {
    pub(super) fn new(
        wallet: &'a mut DbT,
        snapshots: impl IntoIterator<
            Item = Vec<WalletTransparentOutput<<DbT as InputSource>::AccountId>>,
        >,
    ) -> Self {
        Self {
            wallet,
            snapshots: RefCell::new(snapshots.into_iter().collect()),
        }
    }

    fn inner(&self) -> &DbT {
        self.wallet
    }

    fn inner_mut(&mut self) -> &mut DbT {
        self.wallet
    }

    pub(super) fn assert_snapshots_consumed(&self) {
        assert!(self.snapshots.borrow().is_empty());
    }
}

impl<DbT: InputSource> InputSource for InputSnapshots<'_, DbT> {
    type Error = DbT::Error;
    type AccountId = DbT::AccountId;
    type NoteRef = DbT::NoteRef;

    fn get_spendable_note(
        &self,
        txid: &zcash_protocol::TxId,
        protocol: ShieldedPool,
        index: u32,
        target_height: TargetHeight,
        lock_filter: LockFilter<'_>,
    ) -> Result<Option<ReceivedNote<Self::NoteRef, Note>>, Self::Error> {
        self.wallet
            .get_spendable_note(txid, protocol, index, target_height, lock_filter)
    }

    fn anchor_computable(
        &self,
        protocol: ShieldedPool,
        height: BlockHeight,
    ) -> Result<bool, Self::Error> {
        self.wallet.anchor_computable(protocol, height)
    }

    fn select_spendable_notes(
        &self,
        account: Self::AccountId,
        target_value: TargetValue,
        sources: &[ShieldedPool],
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<ReceivedNotes<Self::NoteRef>, Self::Error> {
        self.wallet.select_spendable_notes(
            account,
            target_value,
            sources,
            target_height,
            confirmations_policy,
            exclude,
            lock_filter,
        )
    }

    #[cfg(feature = "orchard")]
    fn get_unspent_orchard_notes_at_historical_height(
        &self,
        account: Self::AccountId,
        pool: ::orchard::ValuePool,
        height: BlockHeight,
    ) -> Result<Vec<ReceivedNote<Self::NoteRef, ::orchard::note::Note>>, Self::Error> {
        self.wallet
            .get_unspent_orchard_notes_at_historical_height(account, pool, height)
    }

    #[cfg(feature = "orchard")]
    fn generate_orchard_witnesses_at_historical_height(
        &self,
        pool: ::orchard::ValuePool,
        note_positions: &[incrementalmerkletree::Position],
        frontier_at_height: incrementalmerkletree::frontier::NonEmptyFrontier<
            ::orchard::tree::MerkleHashOrchard,
        >,
        height: BlockHeight,
    ) -> Result<
        Vec<
            incrementalmerkletree::MerklePath<
                ::orchard::tree::MerkleHashOrchard,
                { ::orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
            >,
        >,
        Self::Error,
    > {
        self.wallet.generate_orchard_witnesses_at_historical_height(
            pool,
            note_positions,
            frontier_at_height,
            height,
        )
    }

    fn select_unspent_notes(
        &self,
        account: Self::AccountId,
        sources: &[ShieldedPool],
        target_height: TargetHeight,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<ReceivedNotes<Self::NoteRef>, Self::Error> {
        self.wallet
            .select_unspent_notes(account, sources, target_height, exclude, lock_filter)
    }

    fn get_change_receivers(
        &self,
        account: Self::AccountId,
    ) -> Result<ChangeReceivers, Self::Error> {
        self.wallet.get_change_receivers(account)
    }

    fn get_account_metadata(
        &self,
        account: Self::AccountId,
        selector: &NoteFilter,
        target_height: TargetHeight,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<AccountMeta, Self::Error> {
        self.wallet
            .get_account_metadata(account, selector, target_height, exclude, lock_filter)
    }

    fn get_unspent_transparent_output(
        &self,
        outpoint: &OutPoint,
        target_height: TargetHeight,
    ) -> Result<Option<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        self.wallet
            .get_unspent_transparent_output(outpoint, target_height)
    }

    fn get_spendable_transparent_outputs_for_addresses(
        &self,
        addresses: &[TransparentReceiver],
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        spend_purpose: SpendPurpose,
        output_filter: CoinbaseFilter,
        lock_filter: LockFilter<'_>,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        if let Some(snapshot) = self.snapshots.borrow_mut().pop_front() {
            Ok(snapshot)
        } else {
            self.wallet.get_spendable_transparent_outputs_for_addresses(
                addresses,
                target_height,
                confirmations_policy,
                spend_purpose,
                output_filter,
                lock_filter,
            )
        }
    }

    fn get_immature_coinbase_outputs_for_addresses(
        &self,
        addresses: &[TransparentReceiver],
        target_height: TargetHeight,
        output_filter: CoinbaseFilter,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        self.wallet.get_immature_coinbase_outputs_for_addresses(
            addresses,
            target_height,
            output_filter,
        )
    }
}
