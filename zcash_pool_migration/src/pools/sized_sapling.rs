//! A test crossing out of Sapling whose preparation transactions have any numbers of spends and
//! outputs. It checks that [`SaplingToIronwood`] owes nothing to the shape that it declares.

use ::sapling::Nullifier;

use zcash_primitives::transaction::{
    builder::{DeferredPcztBuilder, Error as BuilderError},
    fees::zip317::FeeError as Zip317FeeError,
};
use zcash_protocol::consensus::{BlockHeight, Parameters};

use super::{
    crossing::{
        Crossing, Preparable, SaplingToIronwood, const_limit, sapling_preparation_builder,
        sapling_preparation_padding,
    },
    orchard_family::Ironwood,
    sapling::Sapling,
    sealed::{CrossingOps, Internal, PreparableOps, Sealed},
    shape::BundleShape,
};
use crate::preparation::PreparationLimit;

/// The Sapling -> Ironwood crossing, with preparation transactions of `SPENDS` spends and
/// `OUTPUTS` outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SizedSaplingCrossing<const SPENDS: u32, const OUTPUTS: u32>;

impl<const SPENDS: u32, const OUTPUTS: u32> Sealed for SizedSaplingCrossing<SPENDS, OUTPUTS> {}

impl<const SPENDS: u32, const OUTPUTS: u32> Crossing for SizedSaplingCrossing<SPENDS, OUTPUTS> {
    const TRANSFER_SHAPE: BundleShape = SaplingToIronwood::TRANSFER_SHAPE;

    type Nullifier = Nullifier;

    type Source = Sapling;

    type Destination = Ironwood;

    fn nullifier_to_bytes(nullifier: &Nullifier) -> [u8; 32] {
        SaplingToIronwood::nullifier_to_bytes(nullifier)
    }

    fn nullifier_from_bytes(bytes: &[u8; 32]) -> Option<Nullifier> {
        SaplingToIronwood::nullifier_from_bytes(bytes)
    }
}

impl<const SPENDS: u32, const OUTPUTS: u32> Preparable for SizedSaplingCrossing<SPENDS, OUTPUTS> {
    const PREPARATION_SHAPE: BundleShape = BundleShape::sapling(SPENDS, OUTPUTS);

    const PREPARATION_LIMIT: PreparationLimit =
        const_limit(PreparationLimit::of_spends_and_outputs(SPENDS, OUTPUTS));
}

impl<const SPENDS: u32, const OUTPUTS: u32> CrossingOps for SizedSaplingCrossing<SPENDS, OUTPUTS> {
    fn transfer_builder<P>(
        token: Internal,
        params: P,
        target_height: BlockHeight,
    ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        SaplingToIronwood::transfer_builder(token, params, target_height)
    }
}

impl<const SPENDS: u32, const OUTPUTS: u32> PreparableOps
    for SizedSaplingCrossing<SPENDS, OUTPUTS>
{
    fn preparation_builder<P>(
        _: Internal,
        params: P,
        target_height: BlockHeight,
    ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        let padding = const { sapling_preparation_padding(Self::PREPARATION_SHAPE) };
        sapling_preparation_builder(params, target_height, padding)
    }
}
