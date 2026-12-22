//! PCZT fixtures and `proptest` strategies for tests, including those of other crates.

use proptest::prelude::*;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, testing::arb_block_height},
    constants::mainnet,
};

use crate::{Pczt, roles::creator::Creator};

/// A mainnet PCZT for NU6.3 with no inputs, no outputs, and no shielded anchors.
///
/// PCZTs with different expiry heights describe different transactions.
pub fn empty_pczt(expiry_height: BlockHeight) -> Pczt {
    let consensus_branch_id = u32::from(BranchId::Nu6_3);
    let raw_expiry_height = u32::from(expiry_height);
    Creator::new(
        consensus_branch_id,
        raw_expiry_height,
        mainnet::COIN_TYPE,
        None,
        None,
    )
    .expect("NU6.3 supports PCZTs without anchors")
    .build()
    .expect("an empty PCZT is valid")
}

/// A mainnet version 7 PCZT for NU8 with no inputs, no outputs, and no shielded anchors.
///
/// # Panics
///
/// Panics if `expiry_height` is above [`MAX_TX_EXPIRY_HEIGHT`].
///
/// [`MAX_TX_EXPIRY_HEIGHT`]: zcash_protocol::consensus::MAX_TX_EXPIRY_HEIGHT
pub fn empty_v7_pczt(expiry_height: BlockHeight) -> Pczt {
    Creator::new_v7(BranchId::Nu8, expiry_height, mainnet::COIN_TYPE)
        .expect("NU8 supports version 7, and the expiry height is in range")
        .build()
        .expect("an empty PCZT is valid")
}

/// An [`empty_pczt`] with an arbitrary expiry height.
pub fn arb_empty_pczt() -> impl Strategy<Value = Pczt> {
    arb_block_height().prop_map(empty_pczt)
}
