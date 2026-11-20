//! Types and constants for wallet operations, following the practices that [ZIP 315] recommends.
//!
//! The consensus rules do not use these items. A wallet uses them to build and schedule its own
//! transactions.
//!
//! [ZIP 315]: https://zips.z.cash/zip-0315

use core::ops::{Add, Sub};

use crate::consensus::BlockHeight;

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
