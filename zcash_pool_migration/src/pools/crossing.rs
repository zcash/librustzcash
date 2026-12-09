//! A migration crossing: the pair of pools a migration moves value between, and the canonical
//! shapes of the transactions that move it.

use zcash_protocol::zip318::{CROSSING_DESTINATION_ACTIONS, CROSSING_SOURCE_ACTIONS};

use super::shape::{BundleShape, const_count};
use crate::preparation::PREP_TX_ACTIONS;

/// A pair of pools a migration moves value between, from its source pool to its destination
/// pool.
pub(crate) trait Crossing {
    /// The shape of a canonical transfer: one funding note spent in the source pool, one
    /// denomination output in the destination pool, padding included.
    const TRANSFER_SHAPE: BundleShape;

    /// The shape of a canonical preparation transaction, which restructures source-pool notes
    /// into funding notes without leaving the source pool, padding included.
    const PREPARATION_SHAPE: BundleShape;
}

/// The Orchard -> Ironwood crossing of [ZIP 318].
///
/// [ZIP 318]: https://zips.z.cash/zip-0318
pub(crate) struct OrchardToIronwood;

impl Crossing for OrchardToIronwood {
    const TRANSFER_SHAPE: BundleShape = BundleShape::orchard(const_count(CROSSING_SOURCE_ACTIONS))
        .plus(BundleShape::ironwood(const_count(
            CROSSING_DESTINATION_ACTIONS,
        )));

    const PREPARATION_SHAPE: BundleShape = BundleShape::orchard(const_count(PREP_TX_ACTIONS));
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
