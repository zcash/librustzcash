//! Types and constants for wallet operations, following the practices that [ZIP 315] recommends.
//!
//! The consensus rules do not use these items. A wallet uses them to build and schedule its own
//! transactions.
//!
//! [ZIP 315]: https://zips.z.cash/zip-0315

use core::ops::{Add, Sub};

use crate::consensus::{BlockHeight, BranchId, NU7_POW_TARGET_SPACING_RATIO};

/// The height of the next block, one above the chain tip, at which a transaction being constructed
/// can first be mined.
///
/// Addition and subtraction are provided by proxying to [`BlockHeight`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TargetHeight(BlockHeight);

impl TargetHeight {
    /// Subtracts the provided value from this height, returning [`crate::consensus::H0`] if this
    /// would result in underflow of the wrapped `u32`.
    pub fn saturating_sub(self, value: u32) -> BlockHeight {
        self.0.saturating_sub(value)
    }
}

impl From<BlockHeight> for TargetHeight {
    fn from(value: BlockHeight) -> Self {
        TargetHeight(value)
    }
}

impl From<TargetHeight> for BlockHeight {
    fn from(value: TargetHeight) -> Self {
        value.0
    }
}

impl From<TargetHeight> for u32 {
    fn from(value: TargetHeight) -> Self {
        u32::from(value.0)
    }
}

impl From<u32> for TargetHeight {
    fn from(value: u32) -> Self {
        TargetHeight(BlockHeight::from_u32(value))
    }
}

impl<I> Add<I> for TargetHeight
where
    BlockHeight: Add<I>,
{
    type Output = <BlockHeight as Add<I>>::Output;

    fn add(self, rhs: I) -> Self::Output {
        self.0 + rhs
    }
}

impl<I> Sub<I> for TargetHeight
where
    BlockHeight: Sub<I>,
{
    type Output = <BlockHeight as Sub<I>>::Output;

    fn sub(self, rhs: I) -> Self::Output {
        self.0 - rhs
    }
}

/// The default transaction expiry delta, in blocks, for transactions targeting a height before
/// Blossom activation ([ZIP 203]).
///
/// [ZIP 203]: https://zips.z.cash/zip-0203
pub const OVERWINTER_DEFAULT_TX_EXPIRY_DELTA: u32 = 20;

/// The default transaction expiry delta, in blocks, for transactions targeting a height from
/// Blossom activation until NU7 activation ([ZIP 203]). It is about 50 minutes at the 75-second
/// target block spacing.
///
/// [ZIP 203]: https://zips.z.cash/zip-0203#changes-for-blossom
pub const BLOSSOM_DEFAULT_TX_EXPIRY_DELTA: u32 = 40;

/// The default transaction expiry delta, in blocks, for transactions targeting a height from NU7
/// activation onward ([ZIP 218]): 120 blocks, the same 50 minutes as
/// [`BLOSSOM_DEFAULT_TX_EXPIRY_DELTA`] at the 25-second target block spacing.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#default-expiry-delta
pub const NU7_DEFAULT_TX_EXPIRY_DELTA: u32 =
    NU7_POW_TARGET_SPACING_RATIO * BLOSSOM_DEFAULT_TX_EXPIRY_DELTA;

/// Returns the default transaction expiry delta for a consensus branch.
///
/// The expiry height of a transaction is the greatest height of a block that can include the
/// transaction ([ZIP 203]). The expiry delta of a non-coinbase transaction is the number of
/// blocks from the height that the transaction is built for, up to its expiry height.
/// `zcash_primitives::transaction::builder::Builder` is one user of this value. When its caller
/// does not set an expiry height, the builder adds this delta to the height that the transaction
/// is built for.
///
/// - **Preconditions:** None.
/// - **Inputs:** `consensus_branch_id` is the branch whose rules the transaction is built under.
/// - **Outputs:** The delta, in blocks.
/// - **Side effects:** None.
///
/// [ZIP 203]: https://zips.z.cash/zip-0203
pub fn default_tx_expiry_delta(consensus_branch_id: BranchId) -> u32 {
    match consensus_branch_id {
        BranchId::Sprout | BranchId::Overwinter | BranchId::Sapling => {
            OVERWINTER_DEFAULT_TX_EXPIRY_DELTA
        }
        BranchId::Blossom
        | BranchId::Heartwood
        | BranchId::Canopy
        | BranchId::Nu5
        | BranchId::Nu6
        | BranchId::Nu6_1
        | BranchId::Nu6_2
        | BranchId::Nu6_3 => BLOSSOM_DEFAULT_TX_EXPIRY_DELTA,
        BranchId::Nu7 => NU7_DEFAULT_TX_EXPIRY_DELTA,
        BranchId::Nu8 => NU7_DEFAULT_TX_EXPIRY_DELTA,
        #[cfg(zcash_unstable = "nutachyon")]
        BranchId::NuTachyon => NU7_DEFAULT_TX_EXPIRY_DELTA,
        #[cfg(zcash_unrecognized_consensus_branch = "allow")]
        BranchId::Unrecognized(id) => default_tx_expiry_delta(id.assumed_rules()),
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::strategy::Strategy;

    use super::TargetHeight;
    use crate::consensus::testing::arb_block_height;

    /// An arbitrary [`TargetHeight`], over the same range as [`arb_block_height`].
    pub fn arb_target_height() -> impl Strategy<Value = TargetHeight> {
        arb_block_height().prop_map(TargetHeight::from)
    }
}

#[cfg(test)]
mod tests {
    use super::default_tx_expiry_delta;
    use crate::consensus::BranchId;

    /// Each consensus branch gets the default expiry delta that [ZIP 203] or [ZIP 218] specifies
    /// for it.
    ///
    /// [ZIP 203]: https://zips.z.cash/zip-0203
    /// [ZIP 218]: https://zips.z.cash/zip-0218#default-expiry-delta
    #[test]
    fn each_branch_gets_the_expiry_delta_that_its_zip_specifies() {
        let expected = [
            (BranchId::Sprout, 20),
            (BranchId::Overwinter, 20),
            (BranchId::Sapling, 20),
            (BranchId::Blossom, 40),
            (BranchId::Heartwood, 40),
            (BranchId::Canopy, 40),
            (BranchId::Nu5, 40),
            (BranchId::Nu6, 40),
            (BranchId::Nu6_1, 40),
            (BranchId::Nu6_2, 40),
            (BranchId::Nu6_3, 40),
            (BranchId::Nu7, 120),
            (BranchId::Nu8, super::NU7_DEFAULT_TX_EXPIRY_DELTA),
            #[cfg(zcash_unstable = "nutachyon")]
            (BranchId::NuTachyon, 120),
        ];
        for (branch, delta) in expected {
            assert_eq!(default_tx_expiry_delta(branch), delta, "{branch:?}");
        }
    }
}
