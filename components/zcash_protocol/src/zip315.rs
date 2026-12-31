//! Types and constants for wallet operations, following the practices that [ZIP 315] recommends.
//!
//! The consensus rules do not use these items. A wallet uses them to build and schedule its own
//! transactions, and to choose the receivers of the addresses that it generates.
//!
//! Implement [`Parameters`] to choose the block heights at which each [`Epoch`] of wallet
//! defaults applies. The network types of [`crate::consensus`] implement it.
//!
//! [ZIP 315]: https://zips.z.cash/zip-0315

use core::ops::{Add, Sub};

use crate::consensus::{
    self, BlockHeight, BranchId, MainNetwork, NU7_POW_TARGET_SPACING_RATIO, Network,
    NetworkUpgrade, TestNetwork,
};

#[cfg(feature = "local-consensus")]
use crate::local_consensus::LocalNetwork;

/// A set of wallet defaults that applies over a range of block heights.
///
/// Each variant is named for the ZIP that introduced its defaults. A [`Parameters`]
/// implementation chooses the heights at which each epoch applies. Those heights need not be the
/// activation heights of network upgrades.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Epoch {
    /// The epoch that began with the deployment of the Sapling protocol ([ZIP 205]). By default, a
    /// new address is a bare Sapling address. Unified Addresses did not exist in this epoch.
    ///
    /// [ZIP 205]: https://zips.z.cash/zip-0205
    Zip205,
    /// The epoch that began with the deployment of the Orchard protocol and of Unified Addresses
    /// ([ZIP 252]). By default, a new Unified Address has a receiver for each item of the viewing
    /// key.
    ///
    /// [ZIP 252]: https://zips.z.cash/zip-0252
    Zip252,
    /// The epoch in which new Unified Addresses omit the Sapling receiver by default, as
    /// [ZIP 219] recommends.
    ///
    /// [ZIP 219]: https://zips.z.cash/zip-0219
    Zip219,
}

impl Epoch {
    /// Every epoch, in the order of the heights at which the epochs apply.
    pub const ALL: &'static [Epoch] = &[Epoch::Zip205, Epoch::Zip252, Epoch::Zip219];

    /// Returns whether a new address is a Unified Address by default.
    pub const fn has_unified_addresses(&self) -> bool {
        match self {
            Epoch::Zip205 => false,
            Epoch::Zip252 | Epoch::Zip219 => true,
        }
    }

    /// Returns whether a new Unified Address omits the Sapling receiver by default.
    pub const fn omits_sapling_receiver(&self) -> bool {
        match self {
            Epoch::Zip205 | Epoch::Zip252 => false,
            Epoch::Zip219 => true,
        }
    }
}

/// The parameters that determine which wallet defaults apply at a block height.
///
/// This trait is independent of [`consensus::Parameters`], because wallet defaults can change
/// without a change to the consensus rules. The implementations for the network types of this
/// crate return no epoch below the activation height of Sapling, [`Epoch::Zip205`] from that
/// height, [`Epoch::Zip252`] from the activation height of NU5, and [`Epoch::Zip219`] from the
/// activation height of NU8.
pub trait Parameters {
    /// Returns the epoch whose wallet defaults apply at the given height.
    ///
    /// An implementation should not change the epoch of a height that the chain has already
    /// reached. Under [ZIP 315], a wallet that recovers its accounts uses the epoch of an earlier
    /// height to find the receivers that an address generated at that height had.
    ///
    /// - **Preconditions:** None.
    /// - **Inputs:** `height` is the block height at which the wallet applies the defaults, such
    ///   as the height at which it first gives out an address.
    /// - **Outputs:** The epoch, or `None` if `height` is below the first epoch. A wallet has no
    ///   default address at such a height.
    /// - **Side effects:** None.
    ///
    /// [ZIP 315]: https://zips.z.cash/zip-0315#wallet-recovery
    fn epoch(&self, height: BlockHeight) -> Option<Epoch>;
}

impl<P: Parameters> Parameters for &P {
    fn epoch(&self, height: BlockHeight) -> Option<Epoch> {
        (*self).epoch(height)
    }
}

/// Returns the epoch at `height` for a wallet on which each epoch begins at the activation height
/// of the network upgrade that deployed the corresponding ZIP on `network`.
fn epoch_from_activation_heights(
    network: &impl consensus::Parameters,
    height: BlockHeight,
) -> Option<Epoch> {
    if network.is_nu_active(NetworkUpgrade::Nu8, height) {
        Some(Epoch::Zip219)
    } else if network.is_nu_active(NetworkUpgrade::Nu5, height) {
        Some(Epoch::Zip252)
    } else if network.is_nu_active(NetworkUpgrade::Sapling, height) {
        Some(Epoch::Zip205)
    } else {
        None
    }
}

impl Parameters for MainNetwork {
    fn epoch(&self, height: BlockHeight) -> Option<Epoch> {
        epoch_from_activation_heights(self, height)
    }
}

impl Parameters for TestNetwork {
    fn epoch(&self, height: BlockHeight) -> Option<Epoch> {
        epoch_from_activation_heights(self, height)
    }
}

impl Parameters for Network {
    fn epoch(&self, height: BlockHeight) -> Option<Epoch> {
        epoch_from_activation_heights(self, height)
    }
}

#[cfg(feature = "local-consensus")]
impl Parameters for LocalNetwork {
    fn epoch(&self, height: BlockHeight) -> Option<Epoch> {
        epoch_from_activation_heights(self, height)
    }
}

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
    use proptest::{sample::select, strategy::Strategy};

    use super::{Epoch, TargetHeight};
    use crate::consensus::testing::arb_block_height;

    /// An arbitrary [`Epoch`].
    pub fn arb_epoch() -> impl Strategy<Value = Epoch> {
        select(Epoch::ALL)
    }

    /// An arbitrary [`TargetHeight`], over the same range as [`arb_block_height`].
    pub fn arb_target_height() -> impl Strategy<Value = TargetHeight> {
        arb_block_height().prop_map(TargetHeight::from)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Epoch, Parameters, default_tx_expiry_delta};
    use crate::consensus::{
        self, BlockHeight, BranchId, MAIN_NETWORK, Network, NetworkUpgrade, TEST_NETWORK,
        testing::arb_block_height,
    };

    #[cfg(feature = "local-consensus")]
    use crate::local_consensus::testing::arb_local_network;

    /// Returns the epoch that the activation heights of `network` give for `height`.
    fn exp_epoch(network: &impl consensus::Parameters, height: BlockHeight) -> Option<Epoch> {
        let is_active = |upgrade| {
            network
                .activation_height(upgrade)
                .is_some_and(|activation| activation <= height)
        };
        [
            (NetworkUpgrade::Nu8, Epoch::Zip219),
            (NetworkUpgrade::Nu5, Epoch::Zip252),
            (NetworkUpgrade::Sapling, Epoch::Zip205),
        ]
        .into_iter()
        .find_map(|(upgrade, epoch)| is_active(upgrade).then_some(epoch))
    }

    proptest! {
        #[test]
        fn a_public_network_changes_epoch_at_sapling_and_at_nu5_and_at_nu8(height in arb_block_height()) {
            let main_epoch = exp_epoch(&MAIN_NETWORK, height);
            let test_epoch = exp_epoch(&TEST_NETWORK, height);

            prop_assert_eq!(MAIN_NETWORK.epoch(height), main_epoch);
            prop_assert_eq!(Network::MainNetwork.epoch(height), main_epoch);
            prop_assert_eq!(TEST_NETWORK.epoch(height), test_epoch);
            prop_assert_eq!(Network::TestNetwork.epoch(height), test_epoch);
        }
    }

    #[test]
    fn each_epoch_begins_at_the_activation_height_of_its_upgrade() {
        for network in [Network::MainNetwork, Network::TestNetwork] {
            for (upgrade, exp_before, exp_from) in [
                (NetworkUpgrade::Sapling, None, Some(Epoch::Zip205)),
                (
                    NetworkUpgrade::Nu5,
                    Some(Epoch::Zip205),
                    Some(Epoch::Zip252),
                ),
                (
                    NetworkUpgrade::Nu8,
                    Some(Epoch::Zip252),
                    Some(Epoch::Zip219),
                ),
            ] {
                let activation = consensus::Parameters::activation_height(&network, upgrade)
                    .expect("the upgrade has an activation height");
                assert_eq!(network.epoch(activation - 1), exp_before);
                assert_eq!(network.epoch(activation), exp_from);
            }
        }
    }

    #[cfg(feature = "local-consensus")]
    proptest! {
        #[test]
        fn a_local_network_changes_epoch_only_at_upgrades_that_activate(
            network in arb_local_network(),
            height in arb_block_height(),
        ) {
            prop_assert_eq!(network.epoch(height), exp_epoch(&network, height));
        }
    }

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
