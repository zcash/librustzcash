//! A test crossing whose source pool fixes its nullifiers only once the notes they spend are
//! mined, as Sapling does, while building transactions exactly as Orchard -> Ironwood does. It
//! exercises the engine's handling of late-bound nullifiers without a second pool's builders.

use alloc::vec::Vec;

use orchard::keys::{FullViewingKey, SpendingKey};
use rand_core::{CryptoRng, Rng};
use zcash_primitives::transaction::{
    builder::{DeferredPcztBuilder, Error as BuilderError, PcztResult},
    fees::zip317::FeeError as Zip317FeeError,
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{BlockHeight, Parameters},
    value::{BalanceError, ZatBalance, Zatoshis},
};

use super::{
    Pool, Spendable,
    binding::BindingTime,
    crossing::{Crossing, OrchardToIronwood},
    orchard_family::{Ironwood, Orchard},
    sealed::Sealed,
    shape::{BundleShape, TransactionShape},
};
use crate::{build::BuildError, pczt_spends::RealSpendError};

/// Orchard, except that its nullifiers are declared fixed only once the spent notes are mined.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LateBoundOrchard;

/// The Orchard -> Ironwood crossing, with [`LateBoundOrchard`] as its source pool.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LateBoundCrossing;

impl Sealed for LateBoundOrchard {}

impl Sealed for LateBoundCrossing {}

impl Pool for LateBoundOrchard {
    const POOL: ShieldedPool = ShieldedPool::Orchard;

    type ViewingKey = FullViewingKey;

    fn bundle_shape(pczt: &pczt::Pczt) -> BundleShape {
        Orchard::bundle_shape(pczt)
    }

    fn value_balance(pczt: &pczt::Pczt) -> Result<ZatBalance, BalanceError> {
        Orchard::value_balance(pczt)
    }
}

impl Spendable for LateBoundOrchard {
    type Note = orchard::Note;

    type SpendingKey = SpendingKey;

    const NULLIFIER_BINDING: BindingTime = BindingTime::InputsMined;

    fn viewing_key(sk: &SpendingKey) -> FullViewingKey {
        Orchard::viewing_key(sk)
    }

    fn sign<R>(rng: R, pczt: pczt::Pczt, sk: &SpendingKey) -> Result<pczt::Pczt, BuildError>
    where
        R: Rng + CryptoRng,
    {
        Orchard::sign(rng, pczt, sk)
    }

    fn note_value(note: &Self::Note) -> Result<Zatoshis, BalanceError> {
        Orchard::note_value(note)
    }

    fn add_spend<P>(
        builder: &mut DeferredPcztBuilder<P>,
        key: &FullViewingKey,
        note: Self::Note,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        Orchard::add_spend(builder, key, note)
    }

    fn add_change_output<P>(
        builder: &mut DeferredPcztBuilder<P>,
        key: &FullViewingKey,
        value: Zatoshis,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        Orchard::add_change_output(builder, key, value)
    }

    fn occupied_shape(spends: usize, change_outputs: usize) -> BundleShape {
        Orchard::occupied_shape(spends, change_outputs)
    }

    fn recover_change_outputs<P>(
        built: &PcztResult<P>,
        values: &[Zatoshis],
    ) -> Result<Vec<(u32, Self::Note)>, BuildError>
    where
        P: Parameters,
    {
        Orchard::recover_change_outputs(built, values)
    }

    fn real_spend_nullifiers(pczt: &pczt::Pczt) -> Result<Vec<[u8; 32]>, RealSpendError> {
        Orchard::real_spend_nullifiers(pczt)
    }
}

impl Crossing for LateBoundCrossing {
    const TRANSFER_SHAPE: TransactionShape = OrchardToIronwood::TRANSFER_SHAPE;

    const PREPARATION_SHAPE: TransactionShape = OrchardToIronwood::PREPARATION_SHAPE;

    type Source = LateBoundOrchard;

    type Destination = Ironwood;

    fn transfer_builder<P>(
        params: P,
        target_height: BlockHeight,
    ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        OrchardToIronwood::transfer_builder(params, target_height)
    }

    fn preparation_builder<P>(
        params: P,
        target_height: BlockHeight,
    ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        OrchardToIronwood::preparation_builder(params, target_height)
    }
}
