//! A migration crossing: the pair of pools a migration moves value between, and the canonical
//! shapes of the transactions that move it.

use zcash_protocol::{
    ShieldedPool,
    zip318::{CROSSING_DESTINATION_ACTIONS, CROSSING_SOURCE_ACTIONS},
};

use super::{
    sealed::Sealed,
    shape::{BundleShape, TransactionShape, const_count},
};
use crate::preparation::PREP_TX_ACTIONS;

#[cfg(feature = "orchard")]
use {
    super::{
        Pool, Receivable, Spendable,
        orchard_family::{Ironwood, Orchard},
    },
    zcash_primitives::transaction::{
        builder::{BundlePadding, DeferredPcztBuilder, Error as BuilderError},
        fees::zip317::FeeError as Zip317FeeError,
    },
    zcash_protocol::consensus::{BlockHeight, Parameters},
};

/// A pair of pools a migration moves value between, from its source pool to its destination
/// pool.
pub trait Crossing: Sealed {
    /// The shape of a canonical transfer: one funding note spent in the source pool, one
    /// denomination output in the destination pool, padding included.
    ///
    /// A [`TransactionShape`], so a crossing that declares a shape no transaction can have fails
    /// to compile. Its source is the pool of [`Self::Source`].
    const TRANSFER_SHAPE: TransactionShape;

    /// The shape of a canonical preparation transaction, which restructures source-pool notes
    /// into funding notes without leaving the source pool, padding included.
    ///
    /// A [`TransactionShape`], so a crossing that declares a shape no transaction can have fails
    /// to compile. Its source is the pool of [`Self::Source`].
    const PREPARATION_SHAPE: TransactionShape;

    /// The pool value moves out of.
    #[cfg(feature = "orchard")]
    type Source: Spendable;

    /// The pool value moves into.
    #[cfg(feature = "orchard")]
    type Destination: Receivable;

    /// An empty builder for a transfer expected to be mined at `target_height`, with each pool's
    /// bundle padded to its part of [`Self::TRANSFER_SHAPE`].
    ///
    /// # Errors
    ///
    /// Returns the builder's error if the transaction format in effect at `target_height` cannot
    /// defer anchors to proving time.
    #[cfg(feature = "orchard")]
    fn transfer_builder<P>(
        params: P,
        target_height: BlockHeight,
    ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
    where
        P: Parameters;

    /// An empty builder for a preparation transaction expected to be mined at `target_height`,
    /// with its source-pool bundle padded to [`Self::PREPARATION_SHAPE`].
    ///
    /// # Errors
    ///
    /// Returns the builder's error if the transaction format in effect at `target_height` cannot
    /// defer anchors to proving time.
    #[cfg(feature = "orchard")]
    fn preparation_builder<P>(
        params: P,
        target_height: BlockHeight,
    ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
    where
        P: Parameters;
}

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
#[derive(Clone, Copy, Debug)]
pub struct OrchardToIronwood;

impl Sealed for OrchardToIronwood {}

impl Crossing for OrchardToIronwood {
    const TRANSFER_SHAPE: TransactionShape = TransactionShape::new(
        ShieldedPool::Orchard,
        BundleShape::orchard(const_count(CROSSING_SOURCE_ACTIONS)).plus(BundleShape::ironwood(
            const_count(CROSSING_DESTINATION_ACTIONS),
        )),
    );

    const PREPARATION_SHAPE: TransactionShape = TransactionShape::new(
        ShieldedPool::Orchard,
        BundleShape::orchard(const_count(PREP_TX_ACTIONS)),
    );

    #[cfg(feature = "orchard")]
    type Source = Orchard;

    #[cfg(feature = "orchard")]
    type Destination = Ironwood;

    #[cfg(feature = "orchard")]
    fn transfer_builder<P>(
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

    /// An Orchard-only send-to-self padded with fabricated dummies; nothing is added to the
    /// Ironwood pool, so no Ironwood bundle is emitted.
    #[cfg(feature = "orchard")]
    fn preparation_builder<P>(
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

/// The Orchard -> Ironwood preparation transaction's Orchard bundle padding: exactly the
/// actions of [`OrchardToIronwood::PREPARATION_SHAPE`].
#[cfg(feature = "orchard")]
const ORCHARD_PREPARATION_PADDING: BundlePadding = BundlePadding {
    bundle_required: false,
    pad_to_minimum: Some(const_padding(
        OrchardToIronwood::PREPARATION_SHAPE
            .bundles()
            .orchard_actions(),
    )),
};

/// Narrows a bundle's action count to a builder padding target. Evaluated in const context only,
/// where an out-of-range value fails compilation rather than truncating.
#[cfg(feature = "orchard")]
const fn const_padding(actions: u32) -> u8 {
    assert!(actions <= u8::MAX as u32, "padding target exceeds u8::MAX");
    actions as u8
}

/// The Orchard -> Ironwood transfer's Ironwood bundle padding: a SINGLE unpadded action. Every
/// migration transfer carries exactly one Ironwood output, so the one-action bundle reveals
/// nothing extra, while saving proving bandwidth on hardware signers. The Orchard side uses the
/// default padding, to the two-action minimum.
#[cfg(feature = "orchard")]
const IRONWOOD_TRANSFER_PADDING: BundlePadding = BundlePadding {
    bundle_required: false,
    pad_to_minimum: Some(1),
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orchard_to_ironwood_shapes_count_the_protocol_constants() {
        let transfer = OrchardToIronwood::TRANSFER_SHAPE;
        assert_eq!(transfer.source(), ShieldedPool::Orchard);
        assert_eq!(
            transfer.bundles(),
            BundleShape::orchard(2).plus(BundleShape::ironwood(1))
        );
        assert_eq!(
            transfer.bundles().logical_actions(),
            (CROSSING_SOURCE_ACTIONS + CROSSING_DESTINATION_ACTIONS) as u64
        );
        assert_eq!(
            transfer.bundles().orchard_family_actions(),
            (CROSSING_SOURCE_ACTIONS + CROSSING_DESTINATION_ACTIONS) as u64
        );

        let preparation = OrchardToIronwood::PREPARATION_SHAPE;
        assert_eq!(preparation.source(), ShieldedPool::Orchard);
        assert_eq!(preparation.bundles(), BundleShape::orchard(16));
        assert_eq!(
            preparation.bundles().logical_actions(),
            PREP_TX_ACTIONS as u64
        );
        assert_eq!(
            preparation.bundles().orchard_family_actions(),
            PREP_TX_ACTIONS as u64
        );
    }

    /// Each canonical shape spends from the pool of the crossing's source type, which the
    /// conformance laws compare a built transaction's source against.
    #[cfg(feature = "orchard")]
    #[test]
    fn orchard_to_ironwood_shapes_spend_from_its_source_pool() {
        type Source = <OrchardToIronwood as Crossing>::Source;
        assert_eq!(OrchardToIronwood::TRANSFER_SHAPE.source(), Source::POOL);
        assert_eq!(OrchardToIronwood::PREPARATION_SHAPE.source(), Source::POOL);
    }
}
