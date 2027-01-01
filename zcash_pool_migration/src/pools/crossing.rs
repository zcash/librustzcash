//! A migration crossing: the pair of pools a migration moves value between, and the canonical
//! shapes of the transactions that move it.

use core::fmt::Debug;

use zcash_protocol::zip318::{CROSSING_DESTINATION_ACTIONS, CROSSING_SOURCE_ACTIONS};

use super::{
    sealed::{CrossingOps, PreparableOps, Sealed},
    shape::{BundleShape, const_count},
};
use crate::preparation::{PREP_TX_ACTIONS, PreparationLimit};

#[cfg(feature = "orchard")]
use {
    super::{
        Pool, Receivable, Spendable,
        orchard_family::{Ironwood, Orchard},
        sapling::Sapling,
        sealed::Internal,
    },
    ::sapling::builder::Padding as SaplingPadding,
    zcash_primitives::transaction::{
        builder::{BundlePadding, DeferredPcztBuilder, Error as BuilderError},
        fees::zip317::FeeError as Zip317FeeError,
    },
    zcash_protocol::consensus::{BlockHeight, Parameters},
};

/// A pair of pools a migration moves value between, from its source pool to its destination
/// pool.
pub trait Crossing: Sealed + CrossingOps + Clone + Debug + Eq {
    /// The shape of a canonical transfer: one funding note spent in the source pool, one
    /// denomination output in the destination pool, padding included.
    const TRANSFER_SHAPE: BundleShape;

    /// The nullifier of a note of the source pool.
    type Nullifier: Copy + Debug + Ord;

    /// The pool value moves out of.
    #[cfg(feature = "orchard")]
    type Source: Spendable<Nullifier = Self::Nullifier>;

    /// The pool value moves into.
    #[cfg(feature = "orchard")]
    type Destination: Receivable;

    /// The encoding of `nullifier` in a transaction.
    fn nullifier_to_bytes(nullifier: &Self::Nullifier) -> [u8; 32];

    /// The nullifier that `bytes` encode, as [`Self::nullifier_to_bytes`] does, or `None` if they
    /// encode none.
    fn nullifier_from_bytes(bytes: &[u8; 32]) -> Option<Self::Nullifier>;
}

/// A crossing whose migrations can prepare: transactions that stay in the source pool restructure
/// its notes into funding notes, which the transfers then spend.
pub trait Preparable: Crossing + PreparableOps {
    /// The shape of a canonical preparation transaction, padding included.
    const PREPARATION_SHAPE: BundleShape;

    /// The most notes a preparation transaction spends and creates in total: the largest limit
    /// within which any numbers of spends and outputs fit [`Self::PREPARATION_SHAPE`].
    const PREPARATION_LIMIT: PreparationLimit;
}

/// A crossing whose transactions an external signer, such as a hardware wallet, can sign.
///
/// No external signer supports Sapling, so a migration out of Sapling is signed in process:
///
/// ```compile_fail,E0277
/// use zcash_pool_migration::pools::crossing::{ExternallySignable, SaplingToIronwood};
///
/// fn sign_externally<C: ExternallySignable>() {}
/// sign_externally::<SaplingToIronwood>();
/// ```
pub trait ExternallySignable: Crossing {}

/// A note of the source pool of the crossing `C`.
#[cfg(feature = "orchard")]
pub type SourceNote<C> = <<C as Crossing>::Source as Spendable>::Note;

/// The account's key in the source pool of the crossing `C`.
#[cfg(feature = "orchard")]
pub type SourceKey<C> = <<C as Crossing>::Source as Pool>::ViewingKey;

/// The key that authorizes spends in the source pool of the crossing `C`.
#[cfg(feature = "orchard")]
pub type SourceSpendingKey<C> = <<C as Crossing>::Source as Spendable>::SpendingKey;

/// The account's key in the destination pool of the crossing `C`.
#[cfg(feature = "orchard")]
pub type DestinationKey<C> = <<C as Crossing>::Destination as Pool>::ViewingKey;

/// The Orchard -> Ironwood crossing of [ZIP 318].
///
/// [ZIP 318]: https://zips.z.cash/zip-0318
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrchardToIronwood;

impl Sealed for OrchardToIronwood {}

impl Crossing for OrchardToIronwood {
    const TRANSFER_SHAPE: BundleShape = BundleShape::orchard(const_count(CROSSING_SOURCE_ACTIONS))
        .plus(BundleShape::ironwood(const_count(
            CROSSING_DESTINATION_ACTIONS,
        )));

    type Nullifier = orchard::note::Nullifier;

    #[cfg(feature = "orchard")]
    type Source = Orchard;

    #[cfg(feature = "orchard")]
    type Destination = Ironwood;

    fn nullifier_to_bytes(nullifier: &Self::Nullifier) -> [u8; 32] {
        nullifier.to_bytes()
    }

    fn nullifier_from_bytes(bytes: &[u8; 32]) -> Option<Self::Nullifier> {
        orchard::note::Nullifier::from_bytes(bytes).into()
    }
}

impl Preparable for OrchardToIronwood {
    const PREPARATION_SHAPE: BundleShape = BundleShape::orchard(const_count(PREP_TX_ACTIONS));

    const PREPARATION_LIMIT: PreparationLimit =
        const_limit(PreparationLimit::of_actions(const_count(PREP_TX_ACTIONS)));
}

impl ExternallySignable for OrchardToIronwood {}

impl CrossingOps for OrchardToIronwood {
    #[cfg(feature = "orchard")]
    fn transfer_builder<P>(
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
            BundlePadding::DEFAULT,
            IRONWOOD_TRANSFER_PADDING,
        )
    }
}

impl PreparableOps for OrchardToIronwood {
    /// An Orchard-only send-to-self padded with fabricated dummies; nothing is added to the
    /// Ironwood pool, so no Ironwood bundle is emitted.
    #[cfg(feature = "orchard")]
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
            ORCHARD_PREPARATION_PADDING,
            BundlePadding::DEFAULT,
        )
    }
}

/// Unwraps the limit of a crossing. Evaluated in const context only, where a shape too small to
/// prepare with fails compilation.
pub(super) const fn const_limit(limit: Option<PreparationLimit>) -> PreparationLimit {
    match limit {
        Some(limit) => limit,
        None => panic!("the preparation shape is too small for the planner"),
    }
}

/// The spends of a Sapling -> Ironwood transfer: the note it migrates.
const SAPLING_TRANSFER_SPENDS: u32 = 1;

/// The outputs of a Sapling -> Ironwood transfer. The Sapling builder pads a bundle to two outputs,
/// so a transfer looks the same whether or not it returns change.
const SAPLING_TRANSFER_OUTPUTS: u32 = 2;

// TODO: Take these two from `zcash_protocol::zip318` once a ZIP specifies them
// (https://github.com/zcash/zips/issues/1523).
/// The spends of a Sapling -> Ironwood preparation transaction, padding included.
const SAPLING_PREPARATION_SPENDS: u32 = 15;

/// The outputs of a Sapling -> Ironwood preparation transaction, padding included.
const SAPLING_PREPARATION_OUTPUTS: u32 = 15;

/// The Sapling -> Ironwood crossing. As for [`OrchardToIronwood`], its preparation transactions
/// stay in the source pool, and each of its transfers moves one [ZIP 318] denomination.
///
/// The nullifier of a Sapling note depends on the position of the note in the note commitment tree
/// ([`BindingTime::InputsMined`]). Only the transactions that spend notes the wallet already holds
/// are therefore signed when the migration is committed. Each later preparation layer, and then
/// the transfers, are built once the notes that they spend are mined, and need the spending key
/// again.
///
/// No ZIP specifies the shape of a Sapling preparation transaction yet, so
/// [`Preparable::PREPARATION_SHAPE`] can change. A plan that was made for another shape must be
/// made again.
///
/// [ZIP 318]: https://zips.z.cash/zip-0318
/// [`BindingTime::InputsMined`]: super::binding::BindingTime::InputsMined
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaplingToIronwood;

impl Sealed for SaplingToIronwood {}

impl Crossing for SaplingToIronwood {
    const TRANSFER_SHAPE: BundleShape =
        BundleShape::sapling(SAPLING_TRANSFER_SPENDS, SAPLING_TRANSFER_OUTPUTS).plus(
            BundleShape::ironwood(const_count(CROSSING_DESTINATION_ACTIONS)),
        );

    type Nullifier = ::sapling::Nullifier;

    #[cfg(feature = "orchard")]
    type Source = Sapling;

    #[cfg(feature = "orchard")]
    type Destination = Ironwood;

    fn nullifier_to_bytes(nullifier: &Self::Nullifier) -> [u8; 32] {
        nullifier.0
    }

    /// Any 32 bytes encode a Sapling nullifier.
    fn nullifier_from_bytes(bytes: &[u8; 32]) -> Option<Self::Nullifier> {
        Some(::sapling::Nullifier(*bytes))
    }
}

impl CrossingOps for SaplingToIronwood {
    #[cfg(feature = "orchard")]
    fn transfer_builder<P>(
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
            BundlePadding::DEFAULT,
            IRONWOOD_TRANSFER_PADDING,
        )
    }
}

impl Preparable for SaplingToIronwood {
    const PREPARATION_SHAPE: BundleShape =
        BundleShape::sapling(SAPLING_PREPARATION_SPENDS, SAPLING_PREPARATION_OUTPUTS);

    const PREPARATION_LIMIT: PreparationLimit =
        const_limit(PreparationLimit::of_spends_and_outputs(
            SAPLING_PREPARATION_SPENDS,
            SAPLING_PREPARATION_OUTPUTS,
        ));
}

impl PreparableOps for SaplingToIronwood {
    #[cfg(feature = "orchard")]
    fn preparation_builder<P>(
        _: Internal,
        params: P,
        target_height: BlockHeight,
    ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        sapling_preparation_builder(params, target_height, SAPLING_PREPARATION_PADDING)
    }
}

/// An empty builder whose Sapling bundle is padded with dummies to the spends and outputs of
/// `padding`. A send-to-self adds nothing to the Ironwood pool, so no Ironwood bundle is emitted.
#[cfg(feature = "orchard")]
pub(super) fn sapling_preparation_builder<P>(
    params: P,
    target_height: BlockHeight,
    padding: SaplingPadding,
) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
where
    P: Parameters,
{
    let builder = DeferredPcztBuilder::new(
        params,
        target_height,
        BundlePadding::DEFAULT,
        BundlePadding::DEFAULT,
    )?;
    Ok(builder.with_sapling_padding(padding))
}

/// The Sapling -> Ironwood preparation transaction's Sapling bundle padding: exactly the spends and
/// outputs of [`SaplingToIronwood::PREPARATION_SHAPE`].
#[cfg(feature = "orchard")]
const SAPLING_PREPARATION_PADDING: SaplingPadding =
    sapling_preparation_padding(SaplingToIronwood::PREPARATION_SHAPE);

/// The padding that gives the Sapling bundle of a preparation transaction the spends and outputs of
/// `shape`.
#[cfg(feature = "orchard")]
pub(super) const fn sapling_preparation_padding(shape: BundleShape) -> SaplingPadding {
    SaplingPadding::new(
        const_padding(shape.sapling_spends()),
        const_padding(shape.sapling_outputs()),
    )
}

/// The Orchard -> Ironwood preparation transaction's Orchard bundle padding: exactly the
/// actions of [`OrchardToIronwood::PREPARATION_SHAPE`].
#[cfg(feature = "orchard")]
const ORCHARD_PREPARATION_PADDING: BundlePadding =
    orchard_preparation_padding(OrchardToIronwood::PREPARATION_SHAPE);

/// The padding that gives the Orchard bundle of a preparation transaction the actions of `shape`.
#[cfg(feature = "orchard")]
pub(super) const fn orchard_preparation_padding(shape: BundleShape) -> BundlePadding {
    BundlePadding {
        bundle_required: false,
        pad_to_minimum: Some(const_padding(shape.orchard_actions())),
    }
}

/// Narrows a count of a bundle's actions, spends or outputs to a builder padding target. Evaluated in
/// const context only, where an out-of-range value fails compilation rather than truncating.
#[cfg(feature = "orchard")]
const fn const_padding(count: u32) -> u8 {
    assert!(count <= u8::MAX as u32, "padding target exceeds u8::MAX");
    count as u8
}

/// The Ironwood bundle padding of a transfer: a SINGLE unpadded action. Every migration transfer
/// carries exactly one Ironwood output, so the one-action bundle reveals nothing extra, while
/// saving proving bandwidth on hardware signers. The source side uses the default padding.
#[cfg(feature = "orchard")]
const IRONWOOD_TRANSFER_PADDING: BundlePadding = BundlePadding {
    bundle_required: false,
    pad_to_minimum: Some(1),
};

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "orchard")]
    use {crate::testing::assert_limit_matches_shape, proptest::prelude::*};

    /// The largest bundle, in spends, outputs or actions, whose limit the tests check.
    #[cfg(feature = "orchard")]
    const MAX_COUNT: u32 = 40;

    #[cfg(feature = "orchard")]
    #[test]
    fn orchard_to_ironwood_limit_matches_its_shape() {
        assert_limit_matches_shape::<Orchard>(
            OrchardToIronwood::PREPARATION_LIMIT,
            OrchardToIronwood::PREPARATION_SHAPE,
        );
        assert_eq!(
            OrchardToIronwood::PREPARATION_LIMIT.notes(),
            PREP_TX_ACTIONS
        );
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn sapling_to_ironwood_limit_matches_its_shape() {
        assert_limit_matches_shape::<Sapling>(
            SaplingToIronwood::PREPARATION_LIMIT,
            SaplingToIronwood::PREPARATION_SHAPE,
        );
    }

    #[cfg(feature = "orchard")]
    proptest! {
        /// A shape of either pool has a limit that matches it, unless it is too small for the
        /// planner.
        #[test]
        fn every_shape_has_a_matching_limit(spends in 0..MAX_COUNT, outputs in 0..MAX_COUNT) {
            let orchard = PreparationLimit::of_actions(spends);
            let sapling = PreparationLimit::of_spends_and_outputs(spends, outputs);

            prop_assert_eq!(orchard.is_some(), spends as usize >= PreparationLimit::MIN);
            prop_assert_eq!(
                sapling.is_some(),
                spends.min(outputs) as usize + 1 >= PreparationLimit::MIN
            );
            if let Some(limit) = orchard {
                assert_limit_matches_shape::<Orchard>(limit, BundleShape::orchard(spends));
            }
            if let Some(limit) = sapling {
                assert_limit_matches_shape::<Sapling>(
                    limit,
                    BundleShape::sapling(spends, outputs),
                );
            }
        }
    }

    #[test]
    fn orchard_to_ironwood_shapes_count_the_protocol_constants() {
        let transfer = OrchardToIronwood::TRANSFER_SHAPE;
        assert_eq!(
            transfer,
            BundleShape::orchard(2).plus(BundleShape::ironwood(1))
        );
        assert_eq!(
            transfer.logical_actions(),
            (CROSSING_SOURCE_ACTIONS + CROSSING_DESTINATION_ACTIONS) as u64
        );
        assert_eq!(
            transfer.orchard_family_actions(),
            (CROSSING_SOURCE_ACTIONS + CROSSING_DESTINATION_ACTIONS) as u64
        );

        let preparation = OrchardToIronwood::PREPARATION_SHAPE;
        assert_eq!(preparation, BundleShape::orchard(16));
        assert_eq!(preparation.logical_actions(), PREP_TX_ACTIONS as u64);
        assert_eq!(preparation.orchard_family_actions(), PREP_TX_ACTIONS as u64);
    }

    /// A Sapling transfer costs the same as an Orchard one, so both use one fee buffer.
    #[test]
    fn both_crossings_have_transfers_of_equal_cost() {
        assert_eq!(
            SaplingToIronwood::TRANSFER_SHAPE.logical_actions(),
            OrchardToIronwood::TRANSFER_SHAPE.logical_actions()
        );
    }
}
