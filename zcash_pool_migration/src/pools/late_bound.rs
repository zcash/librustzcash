//! A test crossing whose source pool fixes its nullifiers only once the notes they spend are
//! mined, as Sapling does, while building transactions exactly as Orchard -> Ironwood does. It
//! exercises the engine's handling of late-bound nullifiers without a second pool's builders.

use alloc::vec::Vec;

use orchard::{
    keys::{FullViewingKey, SpendingKey},
    note::Nullifier,
};
use rand_core::{CryptoRng, Rng};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::{
    builder::{BundlePadding, DeferredPcztBuilder, Error as BuilderError, PcztResult},
    fees::zip317::FeeError as Zip317FeeError,
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType, Parameters},
    value::{BalanceError, ZatBalance, Zatoshis},
};

use super::{
    Pool, Spendable,
    binding::BindingTime,
    crossing::{
        Crossing, ExternallySignable, OrchardToIronwood, Preparable, const_limit,
        orchard_preparation_padding,
    },
    orchard_family::{Ironwood, Orchard},
    sealed::{CrossingOps, Internal, PoolOps, PreparableOps, RealSpend, Sealed, SpendableOps},
    shape::BundleShape,
};
use crate::{build::BuildError, pczt_spends::RealSpendError, preparation::PreparationLimit};

/// Orchard, except that its nullifiers are declared fixed only once the spent notes are mined.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LateBoundOrchard;

/// The actions of an Orchard -> Ironwood preparation transaction.
const ORCHARD_ACTIONS: u32 = OrchardToIronwood::PREPARATION_SHAPE.orchard_actions();

/// The Orchard -> Ironwood crossing, with [`LateBoundOrchard`] as its source pool and preparation
/// transactions of `ACTIONS` actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LateBoundCrossing<const ACTIONS: u32 = ORCHARD_ACTIONS>;

impl Sealed for LateBoundOrchard {}

impl<const ACTIONS: u32> Sealed for LateBoundCrossing<ACTIONS> {}

impl Pool for LateBoundOrchard {
    type ViewingKey = FullViewingKey;
}

impl PoolOps for LateBoundOrchard {
    fn viewing_key(token: Internal, ufvk: &UnifiedFullViewingKey) -> Option<&FullViewingKey> {
        Orchard::viewing_key(token, ufvk)
    }

    fn bundle_shape(token: Internal, pczt: &pczt::Pczt) -> BundleShape {
        Orchard::bundle_shape(token, pczt)
    }

    fn value_balance(token: Internal, pczt: &pczt::Pczt) -> Result<ZatBalance, BalanceError> {
        Orchard::value_balance(token, pczt)
    }
}

impl Spendable for LateBoundOrchard {
    type Note = orchard::Note;

    type SpendingKey = SpendingKey;

    const NULLIFIER_BINDING: BindingTime = BindingTime::InputsMined;
}

impl SpendableOps for LateBoundOrchard {
    type Nullifier = Nullifier;

    fn derive_viewing_key(token: Internal, sk: &SpendingKey) -> FullViewingKey {
        Orchard::derive_viewing_key(token, sk)
    }

    fn sign<R>(
        token: Internal,
        rng: R,
        pczt: pczt::Pczt,
        network: NetworkType,
        sk: &SpendingKey,
    ) -> Result<pczt::Pczt, BuildError>
    where
        R: Rng + CryptoRng,
    {
        Orchard::sign(token, rng, pczt, network, sk)
    }

    fn note_value(token: Internal, note: &orchard::Note) -> Result<Zatoshis, BalanceError> {
        Orchard::note_value(token, note)
    }

    fn add_spend<P>(
        token: Internal,
        builder: &mut DeferredPcztBuilder<P>,
        key: &FullViewingKey,
        note: orchard::Note,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        Orchard::add_spend(token, builder, key, note)
    }

    fn add_change_output<P>(
        token: Internal,
        builder: &mut DeferredPcztBuilder<P>,
        key: &FullViewingKey,
        value: Zatoshis,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        Orchard::add_change_output(token, builder, key, value)
    }

    fn occupied_shape(token: Internal, spends: usize, change_outputs: usize) -> BundleShape {
        Orchard::occupied_shape(token, spends, change_outputs)
    }

    fn recover_change_outputs<P>(
        token: Internal,
        built: &PcztResult<P>,
        values: &[Zatoshis],
    ) -> Result<Vec<(u32, orchard::Note)>, BuildError>
    where
        P: Parameters,
    {
        Orchard::recover_change_outputs(token, built, values)
    }

    fn nullifier(token: Internal, key: &FullViewingKey, note: &orchard::Note) -> Option<Nullifier> {
        Orchard::nullifier(token, key, note)
    }

    fn real_spends(
        token: Internal,
        pczt: &pczt::Pczt,
    ) -> Result<Vec<RealSpend<Nullifier>>, RealSpendError> {
        Orchard::real_spends(token, pczt)
    }
}

impl<const ACTIONS: u32> Crossing for LateBoundCrossing<ACTIONS> {
    const TRANSFER_SHAPE: BundleShape = OrchardToIronwood::TRANSFER_SHAPE;

    type Nullifier = Nullifier;

    type Source = LateBoundOrchard;

    type Destination = Ironwood;

    fn nullifier_to_bytes(nullifier: &Nullifier) -> [u8; 32] {
        OrchardToIronwood::nullifier_to_bytes(nullifier)
    }

    fn nullifier_from_bytes(bytes: &[u8; 32]) -> Option<Nullifier> {
        OrchardToIronwood::nullifier_from_bytes(bytes)
    }
}

impl<const ACTIONS: u32> Preparable for LateBoundCrossing<ACTIONS> {
    const PREPARATION_SHAPE: BundleShape = BundleShape::orchard(ACTIONS);

    const PREPARATION_LIMIT: PreparationLimit = const_limit(PreparationLimit::of_actions(ACTIONS));
}

impl ExternallySignable for LateBoundCrossing {}

impl<const ACTIONS: u32> CrossingOps for LateBoundCrossing<ACTIONS> {
    fn transfer_builder<P>(
        token: Internal,
        params: P,
        target_height: BlockHeight,
    ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        OrchardToIronwood::transfer_builder(token, params, target_height)
    }
}

impl<const ACTIONS: u32> PreparableOps for LateBoundCrossing<ACTIONS> {
    fn preparation_builder<P>(
        _: Internal,
        params: P,
        target_height: BlockHeight,
    ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        DeferredPcztBuilder::new(
            params,
            target_height,
            const { orchard_preparation_padding(Self::PREPARATION_SHAPE) },
            BundlePadding::DEFAULT,
        )
    }
}
