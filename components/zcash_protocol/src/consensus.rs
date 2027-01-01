//! Consensus logic and parameters.

use core::cmp::{Ord, Ordering};
use core::convert::TryFrom;
use core::fmt;
use core::num::TryFromIntError;
use core::ops::{Add, Bound, RangeBounds, Sub};
use core::time::Duration;

#[cfg(feature = "std")]
use memuse::DynamicUsage;

use crate::{
    ShieldedPool,
    constants::{mainnet, regtest, testnet},
};

/// A wrapper type representing blockchain heights.
///
/// Safe conversion from various integer types, as well as addition and subtraction, are provided.
/// Subtraction of block heights, and of deltas to block heights, are always saturating.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockHeight(u32);

#[cfg(feature = "std")]
memuse::impl_no_dynamic_usage!(BlockHeight);

/// The height of the genesis block on a network.
pub const H0: BlockHeight = BlockHeight(0);

/// The greatest valid `nExpiryHeight` of a non-coinbase transaction.
///
/// Expiry heights share the range of `nLockTime` values that denote block heights, as
/// specified in [ZIP 203]; a larger nonzero expiry height is invalid under the consensus
/// rules of [§ 7.1.2 Transaction Consensus Rules].
///
/// [ZIP 203]: https://zips.z.cash/zip-0203
/// [§ 7.1.2 Transaction Consensus Rules]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
pub const MAX_TX_EXPIRY_HEIGHT: BlockHeight = BlockHeight(499_999_999);

/// The factor by which NU7 divides the target block spacing, from 75 seconds to 25 seconds
/// ([ZIP 218]'s `NU7PoWTargetSpacingRatio`).
///
/// A duration that spans `n` blocks before NU7 activation spans `n` times this ratio after it.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218
pub const NU7_POW_TARGET_SPACING_RATIO: u32 = 3;

impl BlockHeight {
    pub const fn from_u32(v: u32) -> BlockHeight {
        BlockHeight(v)
    }

    /// Returns this height as a `u32`, for constant contexts in which `u32::from` cannot be
    /// called.
    #[cfg(feature = "local-consensus")]
    pub(crate) const fn to_u32(self) -> u32 {
        self.0
    }

    /// Subtracts the provided value from this height, returning [`H0`] if this would result in
    /// underflow of the wrapped `u32`.
    pub fn saturating_sub(self, v: u32) -> BlockHeight {
        BlockHeight(self.0.saturating_sub(v))
    }
}

impl fmt::Display for BlockHeight {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Ord for BlockHeight {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for BlockHeight {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl From<u32> for BlockHeight {
    fn from(value: u32) -> Self {
        BlockHeight(value)
    }
}

impl From<BlockHeight> for u32 {
    fn from(value: BlockHeight) -> u32 {
        value.0
    }
}

impl TryFrom<u64> for BlockHeight {
    type Error = core::num::TryFromIntError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        u32::try_from(value).map(BlockHeight)
    }
}

impl From<BlockHeight> for u64 {
    fn from(value: BlockHeight) -> u64 {
        u64::from(value.0)
    }
}

impl TryFrom<i32> for BlockHeight {
    type Error = core::num::TryFromIntError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        u32::try_from(value).map(BlockHeight)
    }
}

impl TryFrom<i64> for BlockHeight {
    type Error = core::num::TryFromIntError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        u32::try_from(value).map(BlockHeight)
    }
}

impl From<BlockHeight> for i64 {
    fn from(value: BlockHeight) -> i64 {
        i64::from(value.0)
    }
}

impl Add<u32> for BlockHeight {
    type Output = Self;

    fn add(self, other: u32) -> Self {
        BlockHeight(self.0.saturating_add(other))
    }
}

impl Sub<u32> for BlockHeight {
    type Output = Self;

    fn sub(self, other: u32) -> Self {
        BlockHeight(self.0.saturating_sub(other))
    }
}

impl Sub<BlockHeight> for BlockHeight {
    type Output = u32;

    fn sub(self, other: BlockHeight) -> u32 {
        self.0.saturating_sub(other.0)
    }
}

/// A wrapper type the index of a transaction within a block.
///
/// Safe conversion from various integer types are provided.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TxIndex(u16);

impl From<TxIndex> for u16 {
    fn from(value: TxIndex) -> Self {
        value.0
    }
}

impl From<TxIndex> for u32 {
    fn from(value: TxIndex) -> Self {
        value.0.into()
    }
}

impl From<TxIndex> for u64 {
    fn from(value: TxIndex) -> Self {
        value.0.into()
    }
}

impl From<u16> for TxIndex {
    fn from(value: u16) -> Self {
        TxIndex(value)
    }
}

impl TryFrom<u32> for TxIndex {
    type Error = TryFromIntError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Ok(TxIndex(u16::try_from(value)?))
    }
}

impl TryFrom<u64> for TxIndex {
    type Error = TryFromIntError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Ok(TxIndex(u16::try_from(value)?))
    }
}

impl TryFrom<usize> for TxIndex {
    type Error = TryFromIntError;

    fn try_from(value: usize) -> Result<Self, Self::Error> {
        Ok(TxIndex(u16::try_from(value)?))
    }
}

#[cfg(feature = "std")]
memuse::impl_no_dynamic_usage!(TxIndex);

/// The enumeration of known Zcash network types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetworkType {
    /// Zcash Mainnet.
    Main,
    /// Zcash Testnet.
    Test,
    /// Private integration / regression testing, used in `zcashd`.
    ///
    /// For some address types there is no distinction between test and regtest encodings;
    /// those will always be parsed as `Network::Test`.
    Regtest,
}

#[cfg(feature = "std")]
memuse::impl_no_dynamic_usage!(NetworkType);

pub(crate) mod private {
    pub trait Sealed {}
}

/// Constants associated with a given Zcash network.
pub trait NetworkConstants: private::Sealed + Clone {
    /// The coin type for ZEC, as defined by [SLIP 44].
    ///
    /// [SLIP 44]: https://github.com/satoshilabs/slips/blob/master/slip-0044.md
    fn coin_type(&self) -> u32;
}

impl private::Sealed for NetworkType {}

impl NetworkConstants for NetworkType {
    fn coin_type(&self) -> u32 {
        match self {
            NetworkType::Main => mainnet::COIN_TYPE,
            NetworkType::Test => testnet::COIN_TYPE,
            NetworkType::Regtest => regtest::COIN_TYPE,
        }
    }
}

/// Zcash consensus parameters.
///
/// # Activation order
///
/// Network upgrades activate in the order of [`UPGRADES_IN_ORDER`]. An implementation MUST
/// respect that order: if a network upgrade has an activation height, then every earlier
/// upgrade has an activation height that is no greater. Two upgrades may share an activation
/// height. Every function that takes consensus parameters assumes this order, and its result is
/// unspecified for an implementation that violates it.
pub trait Parameters: Clone {
    /// Returns the type of network configured by this set of consensus parameters.
    fn network_type(&self) -> NetworkType;

    /// Returns the activation height for a particular network upgrade,
    /// if an activation height has been set.
    ///
    /// The heights returned for the network upgrades MUST respect the
    /// [activation order](Parameters#activation-order).
    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight>;

    /// Determines whether the specified network upgrade is active as of the
    /// provided block height on the network to which this Parameters value applies.
    fn is_nu_active(&self, nu: NetworkUpgrade, height: BlockHeight) -> bool {
        self.activation_height(nu).is_some_and(|h| h <= height)
    }
}

impl<P: Parameters> Parameters for &P {
    fn network_type(&self) -> NetworkType {
        (*self).network_type()
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        (*self).activation_height(nu)
    }
}

impl<P: Parameters> private::Sealed for P {}

impl<P: Parameters> NetworkConstants for P {
    fn coin_type(&self) -> u32 {
        self.network_type().coin_type()
    }
}

/// Marker struct for the production network.
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
pub struct MainNetwork;

#[cfg(feature = "std")]
memuse::impl_no_dynamic_usage!(MainNetwork);

/// The production network.
pub const MAIN_NETWORK: MainNetwork = MainNetwork;

impl Parameters for MainNetwork {
    fn network_type(&self) -> NetworkType {
        NetworkType::Main
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match nu {
            NetworkUpgrade::Overwinter => Some(BlockHeight(347_500)),
            NetworkUpgrade::Sapling => Some(BlockHeight(419_200)),
            NetworkUpgrade::Blossom => Some(BlockHeight(653_600)),
            NetworkUpgrade::Heartwood => Some(BlockHeight(903_000)),
            NetworkUpgrade::Canopy => Some(BlockHeight(1_046_400)),
            NetworkUpgrade::Nu5 => Some(BlockHeight(1_687_104)),
            NetworkUpgrade::Nu6 => Some(BlockHeight(2_726_400)),
            NetworkUpgrade::Nu6_1 => Some(BlockHeight(3_146_400)),
            NetworkUpgrade::Nu6_2 => Some(BlockHeight(3_364_600)),
            NetworkUpgrade::Nu6_3 => Some(BlockHeight(3_428_143)),
            NetworkUpgrade::Nu7 => Some(BlockHeight(3_543_405)),
            NetworkUpgrade::Nu8 => Some(BlockHeight(3_685_000)),
            #[cfg(zcash_unstable = "nutachyon")]
            NetworkUpgrade::NuTachyon => None,
        }
    }
}

/// Marker struct for the test network.
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
pub struct TestNetwork;

#[cfg(feature = "std")]
memuse::impl_no_dynamic_usage!(TestNetwork);

/// The test network.
pub const TEST_NETWORK: TestNetwork = TestNetwork;

impl Parameters for TestNetwork {
    fn network_type(&self) -> NetworkType {
        NetworkType::Test
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match nu {
            NetworkUpgrade::Overwinter => Some(BlockHeight(207_500)),
            NetworkUpgrade::Sapling => Some(BlockHeight(280_000)),
            NetworkUpgrade::Blossom => Some(BlockHeight(584_000)),
            NetworkUpgrade::Heartwood => Some(BlockHeight(903_800)),
            NetworkUpgrade::Canopy => Some(BlockHeight(1_028_500)),
            NetworkUpgrade::Nu5 => Some(BlockHeight(1_842_420)),
            NetworkUpgrade::Nu6 => Some(BlockHeight(2_976_000)),
            NetworkUpgrade::Nu6_1 => Some(BlockHeight(3_536_500)),
            NetworkUpgrade::Nu6_2 => Some(BlockHeight(4_052_000)),
            NetworkUpgrade::Nu6_3 => Some(BlockHeight(4_134_000)),
            NetworkUpgrade::Nu7 => Some(BlockHeight(4_465_026)),
            NetworkUpgrade::Nu8 => Some(BlockHeight(4_726_000)),
            #[cfg(zcash_unstable = "nutachyon")]
            NetworkUpgrade::NuTachyon => None,
        }
    }
}

/// The enumeration of known Zcash networks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    /// Zcash Mainnet.
    MainNetwork,
    /// Zcash Testnet.
    TestNetwork,
}

#[cfg(feature = "std")]
memuse::impl_no_dynamic_usage!(Network);

impl Parameters for Network {
    fn network_type(&self) -> NetworkType {
        match self {
            Network::MainNetwork => NetworkType::Main,
            Network::TestNetwork => NetworkType::Test,
        }
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match self {
            Network::MainNetwork => MAIN_NETWORK.activation_height(nu),
            Network::TestNetwork => TEST_NETWORK.activation_height(nu),
        }
    }
}

/// An event that occurs at a specified height on the Zcash chain, at which point the
/// consensus rules enforced by the network are altered.
///
/// See [ZIP 200](https://zips.z.cash/zip-0200) for more details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkUpgrade {
    /// The [Overwinter] network upgrade.
    ///
    /// [Overwinter]: https://z.cash/upgrade/overwinter/
    Overwinter,
    /// The [Sapling] network upgrade.
    ///
    /// [Sapling]: https://z.cash/upgrade/sapling/
    Sapling,
    /// The [Blossom] network upgrade.
    ///
    /// [Blossom]: https://z.cash/upgrade/blossom/
    Blossom,
    /// The [Heartwood] network upgrade.
    ///
    /// [Heartwood]: https://z.cash/upgrade/heartwood/
    Heartwood,
    /// The [Canopy] network upgrade.
    ///
    /// [Canopy]: https://z.cash/upgrade/canopy/
    Canopy,
    /// The [Nu5] network upgrade.
    ///
    /// [Nu5]: https://z.cash/upgrade/nu5/
    Nu5,
    /// The [Nu6] network upgrade.
    ///
    /// [Nu6]: https://z.cash/upgrade/nu6/
    Nu6,
    /// The [Nu6.1] network upgrade.
    ///
    /// [Nu6.1]: https://z.cash/upgrade/nu6.1/
    Nu6_1,
    /// The [Nu6.2] network upgrade.
    ///
    /// [Nu6.2]: https://z.cash/upgrade/nu6.2/
    Nu6_2,
    /// The Ironwood / NU6.3 network upgrade.
    Nu6_3,
    /// The [Nu7] network upgrade.
    ///
    /// [Nu7]: https://z.cash/upgrade/nu7/
    Nu7,
    /// The NU8 network upgrade.
    Nu8,
    /// The NuTachyon network upgrade.
    #[cfg(zcash_unstable = "nutachyon")]
    NuTachyon,
}

#[cfg(feature = "std")]
memuse::impl_no_dynamic_usage!(NetworkUpgrade);

impl fmt::Display for NetworkUpgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetworkUpgrade::Overwinter => write!(f, "Overwinter"),
            NetworkUpgrade::Sapling => write!(f, "Sapling"),
            NetworkUpgrade::Blossom => write!(f, "Blossom"),
            NetworkUpgrade::Heartwood => write!(f, "Heartwood"),
            NetworkUpgrade::Canopy => write!(f, "Canopy"),
            NetworkUpgrade::Nu5 => write!(f, "Nu5"),
            NetworkUpgrade::Nu6 => write!(f, "Nu6"),
            NetworkUpgrade::Nu6_1 => write!(f, "Nu6.1"),
            NetworkUpgrade::Nu6_2 => write!(f, "Nu6.2"),
            NetworkUpgrade::Nu6_3 => write!(f, "Nu6.3"),
            NetworkUpgrade::Nu7 => write!(f, "Nu7"),
            NetworkUpgrade::Nu8 => write!(f, "Nu8"),
            #[cfg(zcash_unstable = "nutachyon")]
            NetworkUpgrade::NuTachyon => write!(f, "NuTachyon"),
        }
    }
}

impl NetworkUpgrade {
    /// Returns the consensus branch ID activated by this network upgrade.
    ///
    /// This is the inverse of [`BranchId::network_upgrade`].
    pub fn branch_id(self) -> BranchId {
        match self {
            NetworkUpgrade::Overwinter => BranchId::Overwinter,
            NetworkUpgrade::Sapling => BranchId::Sapling,
            NetworkUpgrade::Blossom => BranchId::Blossom,
            NetworkUpgrade::Heartwood => BranchId::Heartwood,
            NetworkUpgrade::Canopy => BranchId::Canopy,
            NetworkUpgrade::Nu5 => BranchId::Nu5,
            NetworkUpgrade::Nu6 => BranchId::Nu6,
            NetworkUpgrade::Nu6_1 => BranchId::Nu6_1,
            NetworkUpgrade::Nu6_2 => BranchId::Nu6_2,
            NetworkUpgrade::Nu6_3 => BranchId::Nu6_3,
            NetworkUpgrade::Nu7 => BranchId::Nu7,
            NetworkUpgrade::Nu8 => BranchId::Nu8,
            #[cfg(zcash_unstable = "nutachyon")]
            NetworkUpgrade::NuTachyon => BranchId::NuTachyon,
        }
    }
}

/// The network upgrades on the Zcash chain, in order of activation.
///
/// Every network activates its upgrades in this order, as the
/// [activation order](Parameters#activation-order) of [`Parameters`] requires.
pub const UPGRADES_IN_ORDER: &[NetworkUpgrade] = &[
    NetworkUpgrade::Overwinter,
    NetworkUpgrade::Sapling,
    NetworkUpgrade::Blossom,
    NetworkUpgrade::Heartwood,
    NetworkUpgrade::Canopy,
    NetworkUpgrade::Nu5,
    NetworkUpgrade::Nu6,
    NetworkUpgrade::Nu6_1,
    NetworkUpgrade::Nu6_2,
    NetworkUpgrade::Nu6_3,
    NetworkUpgrade::Nu7,
    NetworkUpgrade::Nu8,
    #[cfg(zcash_unstable = "nutachyon")]
    NetworkUpgrade::NuTachyon,
];

/// The "grace period" defined in [ZIP 212].
///
/// [ZIP 212]: https://zips.z.cash/zip-0212#changes-to-the-process-of-receiving-sapling-or-orchard-notes
pub const ZIP212_GRACE_PERIOD: u32 = 32256;

/// The number of blocks after which a coinbase output is considered mature and spendable.
///
/// From [§ 7.1.2 of the Zcash Protocol Specification][txnconsensus]:
/// > A transaction MUST NOT spend a transparent output of a coinbase transaction from a
/// > block less than 100 blocks prior to the spend.
///
/// [txnconsensus]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
pub const COINBASE_MATURITY_BLOCKS: u32 = 100;

/// The target spacing between consecutive blocks before Blossom activation, as defined by
/// [ZIP 208].
///
/// [ZIP 208]: https://zips.z.cash/zip-0208
pub const PRE_BLOSSOM_POW_TARGET_SPACING: Duration = Duration::from_secs(150);

/// The target spacing between consecutive blocks from Blossom activation until NU7 activation,
/// as defined by [ZIP 208].
///
/// [ZIP 208]: https://zips.z.cash/zip-0208
pub const POST_BLOSSOM_POW_TARGET_SPACING: Duration = Duration::from_secs(75);

/// The target spacing between consecutive blocks from NU7 activation, as defined by [ZIP 218].
///
/// [ZIP 218]: https://zips.z.cash/zip-0218
pub const POST_NU7_POW_TARGET_SPACING: Duration = Duration::from_secs(25);

/// A change of the target block spacing at the activation of a network upgrade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PowTargetSpacingChange {
    /// The network upgrade whose activation changes the spacing.
    pub(crate) upgrade: NetworkUpgrade,
    /// The target spacing of every block from the change onward, until the next change.
    pub(crate) spacing: Duration,
}

/// The changes of the target block spacing defined by [ZIP 208] and [ZIP 218], in the activation
/// order of their upgrades.
///
/// The spacing before the first change is [`PRE_BLOSSOM_POW_TARGET_SPACING`]. Each change takes
/// effect at the activation height of its upgrade. This list is the only definition of the
/// per-height target spacing: [`pow_target_spacing`], [`target_time_between`] and
/// [`crate::zip318::BlockSpacing`] all derive from it.
///
/// [ZIP 208]: https://zips.z.cash/zip-0208
/// [ZIP 218]: https://zips.z.cash/zip-0218
pub(crate) const POW_TARGET_SPACING_CHANGES: [PowTargetSpacingChange; 2] = [
    PowTargetSpacingChange {
        upgrade: NetworkUpgrade::Blossom,
        spacing: POST_BLOSSOM_POW_TARGET_SPACING,
    },
    PowTargetSpacingChange {
        upgrade: NetworkUpgrade::Nu7,
        spacing: POST_NU7_POW_TARGET_SPACING,
    },
];

/// Returns whether the upgrades of `changes` are distinct and listed in the order of
/// [`UPGRADES_IN_ORDER`].
pub(crate) const fn spacing_changes_are_in_activation_order(
    changes: &[PowTargetSpacingChange],
) -> bool {
    // The first position in `UPGRADES_IN_ORDER` at which the upgrade of the next change may lie.
    let mut earliest_position = 0;
    let mut i = 0;
    while i < changes.len() {
        while earliest_position < UPGRADES_IN_ORDER.len()
            && UPGRADES_IN_ORDER[earliest_position] as u8 != changes[i].upgrade as u8
        {
            earliest_position += 1;
        }
        if earliest_position == UPGRADES_IN_ORDER.len() {
            return false;
        }
        earliest_position += 1;
        i += 1;
    }
    true
}

const _: () = assert!(
    spacing_changes_are_in_activation_order(&POW_TARGET_SPACING_CHANGES),
    "the target spacing changes must be listed in the activation order of their upgrades"
);

/// Returns, for each of `changes` whose upgrade activates on the network `params` describe, the
/// activation height of that upgrade and the spacing the change sets, in order.
///
/// `changes` must list its upgrades in the order of [`UPGRADES_IN_ORDER`]. The heights returned
/// are then non-decreasing, by the [activation order](Parameters#activation-order) that
/// [`Parameters`] requires.
pub(crate) fn pow_target_spacing_schedule<'a, P: Parameters>(
    params: &'a P,
    changes: &'a [PowTargetSpacingChange],
) -> impl Iterator<Item = (BlockHeight, Duration)> + 'a {
    changes.iter().map_while(move |change| {
        params
            .activation_height(change.upgrade)
            .map(|activation| (activation, change.spacing))
    })
}

/// Returns the sum of the target spacings of the heights in `[start, end)`.
///
/// `base` is the spacing of every height before the first entry of `schedule`, and each entry of
/// `schedule` gives the first height of a run and the spacing of every height in it, with
/// non-decreasing heights. Heights are `u64` so that `end` may lie one past `u32::MAX`. Returns
/// [`Duration::ZERO`] if `end <= start`.
pub(crate) fn sum_of_spacings(
    base: Duration,
    schedule: impl Iterator<Item = (BlockHeight, Duration)>,
    start: u64,
    end: u64,
) -> Duration {
    let (run_start, spacing, total_secs) = schedule
        .map(|(height, spacing)| (u64::from(height), spacing))
        .take_while(|(height, _)| *height < end)
        .fold(
            (start, base, 0u64),
            |(run_start, spacing, total_secs), (height, next_spacing)| {
                let run_secs = height.saturating_sub(run_start) * spacing.as_secs();
                (run_start.max(height), next_spacing, total_secs + run_secs)
            },
        );
    Duration::from_secs(total_secs + end.saturating_sub(run_start) * spacing.as_secs())
}

/// Returns the target spacing between the block at `height` and its parent, as defined by
/// [ZIP 208] and [ZIP 218].
///
/// This is [`PRE_BLOSSOM_POW_TARGET_SPACING`] if Blossom is not active at `height`,
/// [`POST_BLOSSOM_POW_TARGET_SPACING`] if Blossom is active and NU7 is not, and
/// [`POST_NU7_POW_TARGET_SPACING`] if NU7 is active.
///
/// [ZIP 208]: https://zips.z.cash/zip-0208
/// [ZIP 218]: https://zips.z.cash/zip-0218
pub fn pow_target_spacing<P: Parameters>(params: &P, height: BlockHeight) -> Duration {
    pow_target_spacing_with(&POW_TARGET_SPACING_CHANGES, params, height)
}

/// Returns the target spacing at `height` under the spacing changes `changes`; see
/// [`pow_target_spacing`].
pub(crate) fn pow_target_spacing_with<P: Parameters>(
    changes: &[PowTargetSpacingChange],
    params: &P,
    height: BlockHeight,
) -> Duration {
    pow_target_spacing_schedule(params, changes)
        .take_while(|(start, _)| *start <= height)
        .last()
        .map_or(PRE_BLOSSOM_POW_TARGET_SPACING, |(_, spacing)| spacing)
}

/// Returns the target time from the block at height `from` to the block at height `to`.
///
/// This is the sum of [`pow_target_spacing`] over the heights in `(from, to]`: the block at each
/// height is targeted to follow its parent by the spacing at that height. Returns
/// [`Duration::ZERO`] if `to <= from`.
pub fn target_time_between<P: Parameters>(
    params: &P,
    from: BlockHeight,
    to: BlockHeight,
) -> Duration {
    target_time_between_with(&POW_TARGET_SPACING_CHANGES, params, from, to)
}

/// Returns the target time from `from` to `to` under the spacing changes `changes`; see
/// [`target_time_between`].
pub(crate) fn target_time_between_with<P: Parameters>(
    changes: &[PowTargetSpacingChange],
    params: &P,
    from: BlockHeight,
    to: BlockHeight,
) -> Duration {
    sum_of_spacings(
        PRE_BLOSSOM_POW_TARGET_SPACING,
        pow_target_spacing_schedule(params, changes),
        u64::from(from) + 1,
        u64::from(to) + 1,
    )
}

/// A globally-unique identifier for a set of consensus rules within the Zcash chain.
///
/// Each branch ID in this enum corresponds to one of the epochs between a pair of Zcash
/// network upgrades. For example, `BranchId::Overwinter` corresponds to the blocks
/// starting at Overwinter activation, and ending the block before Sapling activation.
///
/// The main use of the branch ID is in signature generation: transactions commit to a
/// specific branch ID by including it as part of [`signature_hash`]. This ensures
/// two-way replay protection for transactions across network upgrades.
///
/// See [ZIP 200](https://zips.z.cash/zip-0200) for more details.
///
/// [`signature_hash`]: https://docs.rs/zcash_primitives/latest/zcash_primitives/transaction/sighash/fn.signature_hash.html
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchId {
    /// The consensus rules at the launch of Zcash.
    Sprout,
    /// The consensus rules deployed by [`NetworkUpgrade::Overwinter`].
    Overwinter,
    /// The consensus rules deployed by [`NetworkUpgrade::Sapling`].
    Sapling,
    /// The consensus rules deployed by [`NetworkUpgrade::Blossom`].
    Blossom,
    /// The consensus rules deployed by [`NetworkUpgrade::Heartwood`].
    Heartwood,
    /// The consensus rules deployed by [`NetworkUpgrade::Canopy`].
    Canopy,
    /// The consensus rules deployed by [`NetworkUpgrade::Nu5`].
    Nu5,
    /// The consensus rules deployed by [`NetworkUpgrade::Nu6`].
    Nu6,
    /// The consensus rules deployed by [`NetworkUpgrade::Nu6_1`].
    Nu6_1,
    /// The consensus rules deployed by [`NetworkUpgrade::Nu6_2`].
    Nu6_2,
    /// The consensus rules to be deployed by [`NetworkUpgrade::Nu6_3`].
    Nu6_3,
    /// The consensus rules to be deployed by [`NetworkUpgrade::Nu7`].
    ///
    /// The consensus branch identifier is `0x77190AD9`.
    Nu7,
    /// The consensus rules to be deployed by [`NetworkUpgrade::Nu8`].
    ///
    /// The consensus branch identifier is `0x42E13092`.
    Nu8,
    /// The consensus rules deployed by [`NetworkUpgrade::NuTachyon`].
    #[cfg(zcash_unstable = "nutachyon")]
    NuTachyon,
    /// A set of consensus rules that this version of the crate does not recognize.
    ///
    /// The crate cannot know the rules of such a branch. The methods of [`BranchId`] that
    /// describe consensus rules answer for the branch that
    /// [`UnrecognizedBranchId::assumed_rules`] returns.
    #[cfg(zcash_unrecognized_consensus_branch = "allow")]
    Unrecognized(UnrecognizedBranchId),
}

#[cfg(feature = "std")]
memuse::impl_no_dynamic_usage!(BranchId);

/// A consensus branch ID that no other variant of [`BranchId`] represents.
///
/// Use [`BranchId::from_u32_allowing_unrecognized`] to obtain a value of this type, and
/// `u32::from` on the [`BranchId`] to obtain the ID.
#[cfg(zcash_unrecognized_consensus_branch = "allow")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnrecognizedBranchId(u32);

#[cfg(zcash_unrecognized_consensus_branch = "allow")]
impl UnrecognizedBranchId {
    /// Returns the branch whose consensus rules this crate assumes for the unrecognized
    /// branch.
    ///
    /// The assumption can be wrong: a network upgrade can change any consensus rule.
    ///
    /// - Preconditions: None.
    /// - Inputs: None.
    /// - Outputs: the branch of the last network upgrade in [`UPGRADES_IN_ORDER`]. The
    ///   result is never [`BranchId::Unrecognized`].
    /// - Side effects: None.
    pub fn assumed_rules(&self) -> BranchId {
        UPGRADES_IN_ORDER
            .last()
            .map_or(BranchId::Sprout, |upgrade| upgrade.branch_id())
    }
}

impl TryFrom<u32> for BranchId {
    type Error = &'static str;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(BranchId::Sprout),
            0x5ba8_1b19 => Ok(BranchId::Overwinter),
            0x76b8_09bb => Ok(BranchId::Sapling),
            0x2bb4_0e60 => Ok(BranchId::Blossom),
            0xf5b9_230b => Ok(BranchId::Heartwood),
            0xe9ff_75a6 => Ok(BranchId::Canopy),
            0xc2d6_d0b4 => Ok(BranchId::Nu5),
            0xc8e7_1055 => Ok(BranchId::Nu6),
            0x4dec_4df0 => Ok(BranchId::Nu6_1),
            0x5437_f330 => Ok(BranchId::Nu6_2),
            0x37a5_165b => Ok(BranchId::Nu6_3),
            0x7719_0ad9 => Ok(BranchId::Nu7),
            0x42e1_3092 => Ok(BranchId::Nu8),
            #[cfg(zcash_unstable = "nutachyon")]
            0xffff_fffc => Ok(BranchId::NuTachyon),
            _ => Err("Unknown consensus branch ID"),
        }
    }
}

impl From<BranchId> for u32 {
    fn from(consensus_branch_id: BranchId) -> u32 {
        match consensus_branch_id {
            BranchId::Sprout => 0,
            BranchId::Overwinter => 0x5ba8_1b19,
            BranchId::Sapling => 0x76b8_09bb,
            BranchId::Blossom => 0x2bb4_0e60,
            BranchId::Heartwood => 0xf5b9_230b,
            BranchId::Canopy => 0xe9ff_75a6,
            BranchId::Nu5 => 0xc2d6_d0b4,
            BranchId::Nu6 => 0xc8e7_1055,
            BranchId::Nu6_1 => 0x4dec_4df0,
            BranchId::Nu6_2 => 0x5437_f330,
            BranchId::Nu6_3 => 0x37a5_165b,
            BranchId::Nu7 => 0x7719_0ad9,
            BranchId::Nu8 => 0x42e1_3092,
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => 0xffff_fffc,
            #[cfg(zcash_unrecognized_consensus_branch = "allow")]
            BranchId::Unrecognized(id) => id.0,
        }
    }
}

impl BranchId {
    /// Returns the consensus branch with the given ID, whether or not this crate
    /// recognizes the ID.
    ///
    /// Use `BranchId::try_from` to reject an unrecognized ID.
    ///
    /// - Preconditions: None.
    /// - Inputs: `id` is a consensus branch ID.
    /// - Outputs: the variant for `id` if the crate recognizes `id`, and
    ///   [`BranchId::Unrecognized`] otherwise.
    /// - Side effects: None.
    #[cfg(zcash_unrecognized_consensus_branch = "allow")]
    pub fn from_u32_allowing_unrecognized(id: u32) -> Self {
        Self::try_from(id).unwrap_or(Self::Unrecognized(UnrecognizedBranchId(id)))
    }

    /// Returns the branch ID corresponding to the consensus rule set that is active at
    /// the given height.
    ///
    /// This is the branch ID that should be used when creating transactions.
    pub fn for_height<P: Parameters>(parameters: &P, height: BlockHeight) -> Self {
        for nu in UPGRADES_IN_ORDER.iter().rev() {
            if parameters.is_nu_active(*nu, height) {
                return nu.branch_id();
            }
        }

        // Sprout rules apply before any network upgrade
        BranchId::Sprout
    }

    /// Returns the network upgrade that activates this set of consensus rules, or
    /// `None` for the pre-Overwinter Sprout rules, which have no activation height.
    #[cfg_attr(
        zcash_unrecognized_consensus_branch = "allow",
        doc = "Also returns `None` for [`BranchId::Unrecognized`]."
    )]
    ///
    /// This is the inverse of [`NetworkUpgrade::branch_id`].
    pub fn network_upgrade(&self) -> Option<NetworkUpgrade> {
        Some(match self {
            BranchId::Sprout => return None,
            BranchId::Overwinter => NetworkUpgrade::Overwinter,
            BranchId::Sapling => NetworkUpgrade::Sapling,
            BranchId::Blossom => NetworkUpgrade::Blossom,
            BranchId::Heartwood => NetworkUpgrade::Heartwood,
            BranchId::Canopy => NetworkUpgrade::Canopy,
            BranchId::Nu5 => NetworkUpgrade::Nu5,
            BranchId::Nu6 => NetworkUpgrade::Nu6,
            BranchId::Nu6_1 => NetworkUpgrade::Nu6_1,
            BranchId::Nu6_2 => NetworkUpgrade::Nu6_2,
            BranchId::Nu6_3 => NetworkUpgrade::Nu6_3,
            BranchId::Nu7 => NetworkUpgrade::Nu7,
            BranchId::Nu8 => NetworkUpgrade::Nu8,
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => NetworkUpgrade::NuTachyon,
            #[cfg(zcash_unrecognized_consensus_branch = "allow")]
            BranchId::Unrecognized(_) => return None,
        })
    }

    /// Returns the range of heights for the consensus epoch associated with this branch id.
    ///
    /// The resulting tuple implements the [`RangeBounds<BlockHeight>`] trait.
    pub fn height_range<P: Parameters>(&self, params: &P) -> Option<impl RangeBounds<BlockHeight>> {
        self.height_bounds(params).map(|(lower, upper)| {
            (
                Bound::Included(lower),
                upper.map_or(Bound::Unbounded, Bound::Excluded),
            )
        })
    }

    /// Returns the range of heights for the consensus epoch associated with this branch id.
    ///
    /// The return type of this value is slightly more precise than [`Self::height_range`]:
    /// - `Some((x, Some(y)))` means that the consensus rules corresponding to this branch id
    ///   are in effect for the range `x..y`
    /// - `Some((x, None))` means that the consensus rules corresponding to this branch id are
    ///   in effect for the range `x..`
    /// - `None` means that the consensus rules corresponding to this branch id are never in effect.
    pub fn height_bounds<P: Parameters>(
        &self,
        params: &P,
    ) -> Option<(BlockHeight, Option<BlockHeight>)> {
        let mut later = UPGRADES_IN_ORDER.iter().copied();
        let lower = if *self == BranchId::Sprout {
            BlockHeight(0)
        } else {
            let upgrade = later.find(|upgrade| upgrade.branch_id() == *self)?;
            params.activation_height(upgrade)?
        };
        let upper = later
            .filter_map(|upgrade| params.activation_height(upgrade))
            .min();
        if upper.is_some_and(|upper| upper <= lower) {
            None
        } else {
            Some((lower, upper))
        }
    }

    pub fn sprout_uses_groth_proofs(&self) -> bool {
        !matches!(self, BranchId::Sprout | BranchId::Overwinter)
    }

    /// Returns whether V7 transactions are valid under this branch's consensus rules.
    pub fn supports_v7_transactions(&self) -> bool {
        match self {
            BranchId::Sprout
            | BranchId::Overwinter
            | BranchId::Sapling
            | BranchId::Blossom
            | BranchId::Heartwood
            | BranchId::Canopy
            | BranchId::Nu5
            | BranchId::Nu6
            | BranchId::Nu6_1
            | BranchId::Nu6_2
            | BranchId::Nu6_3
            | BranchId::Nu7 => false,
            BranchId::Nu8 => true,
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => true,
            #[cfg(zcash_unrecognized_consensus_branch = "allow")]
            BranchId::Unrecognized(id) => id.assumed_rules().supports_v7_transactions(),
        }
    }

    // Returns `true` for consensus branches that support the Sprout protocol, `false` otherwise..
    pub fn has_sprout(&self) -> bool {
        use BranchId::*;
        match self {
            Sprout | Overwinter | Sapling | Blossom | Heartwood | Canopy | Nu5 | Nu6 | Nu6_1
            | Nu6_2 => true,
            BranchId::Nu6_3 => true,
            BranchId::Nu7 => false,
            BranchId::Nu8 => false,
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => false,
            #[cfg(zcash_unrecognized_consensus_branch = "allow")]
            BranchId::Unrecognized(id) => id.assumed_rules().has_sprout(),
        }
    }

    // Returns `true` for consensus branches that support the Sapling protocol, `false` otherwise..
    pub fn has_sapling(&self) -> bool {
        use BranchId::*;
        match self {
            Sprout | Overwinter => false,
            Sapling | Blossom | Heartwood | Canopy | Nu5 | Nu6 | Nu6_1 | Nu6_2 => true,
            BranchId::Nu6_3 => true,
            BranchId::Nu7 => true,
            BranchId::Nu8 => true,
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => true,
            #[cfg(zcash_unrecognized_consensus_branch = "allow")]
            BranchId::Unrecognized(id) => id.assumed_rules().has_sapling(),
        }
    }

    // Returns `true` for consensus branches that support the Orchard protocol, `false` otherwise.
    pub fn has_orchard(&self) -> bool {
        use BranchId::*;
        match self {
            Sprout | Overwinter | Sapling | Blossom | Heartwood | Canopy => false,
            Nu5 | Nu6 | Nu6_1 | Nu6_2 => true,
            BranchId::Nu6_3 => true,
            BranchId::Nu7 => true,
            BranchId::Nu8 => true,
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => true,
            #[cfg(zcash_unrecognized_consensus_branch = "allow")]
            BranchId::Unrecognized(id) => id.assumed_rules().has_orchard(),
        }
    }

    /// Returns the revision of the Orchard protocol in effect under this consensus
    /// branch, or `None` for branches that predate NU5 (under which the Orchard
    /// protocol is not supported).
    pub fn orchard_protocol_revision(&self) -> Option<OrchardProtocolRevision> {
        use BranchId::*;
        match self {
            Sprout | Overwinter | Sapling | Blossom | Heartwood | Canopy => None,
            Nu5 | Nu6 | Nu6_1 => Some(OrchardProtocolRevision::InsecureV1),
            Nu6_2 => Some(OrchardProtocolRevision::V2),
            Nu6_3 => Some(OrchardProtocolRevision::V3),
            Nu7 => Some(OrchardProtocolRevision::V3),
            Nu8 => Some(OrchardProtocolRevision::V3),
            #[cfg(zcash_unstable = "nutachyon")]
            NuTachyon => Some(OrchardProtocolRevision::V3),
            #[cfg(zcash_unrecognized_consensus_branch = "allow")]
            BranchId::Unrecognized(id) => id.assumed_rules().orchard_protocol_revision(),
        }
    }
}

/// The revision of the Orchard protocol deployed by a network upgrade.
///
/// The revisions correspond one-to-one to the `orchard` crate's `ProtocolVersion`;
/// this type exists so that crates that do not depend on `orchard` can express which
/// protocol revision a consensus branch selects. Use
/// [`BranchId::orchard_protocol_revision`] to obtain the revision in effect under a
/// given consensus branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OrchardProtocolRevision {
    /// The original revision of the Orchard protocol, deployed at NU5 and used prior
    /// to NU6.2. Uses the historical unsound Orchard circuit; cross-address transfers
    /// are permitted.
    InsecureV1,
    /// The revision of the Orchard protocol deployed at NU6.2. Uses the post-NU6.2
    /// fixed circuit; cross-address transfers are permitted.
    V2,
    /// The revision of the Orchard protocol deployed at NU6.3, which introduces the
    /// Ironwood value pool. Uses the post-NU6.3 circuit; cross-address transfers are
    /// prohibited for the Orchard value pool and permitted for the Ironwood value
    /// pool.
    V3,
}

/// The height from which the Orchard pool is disabled on Mainnet, until NU6.2 activates: the
/// consensus rules allow no Orchard Action in a transaction
/// ([§ 7.1.2 Transaction Consensus Rules]).
///
/// [§ 7.1.2 Transaction Consensus Rules]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
const MAINNET_ORCHARD_DISABLED_HEIGHT: BlockHeight = BlockHeight(3_363_426);

/// The height from which the Orchard pool is disabled on Testnet, until NU6.2 activates: the
/// consensus rules allow no Orchard Action in a transaction
/// ([§ 7.1.2 Transaction Consensus Rules]).
///
/// [§ 7.1.2 Transaction Consensus Rules]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
const TESTNET_ORCHARD_DISABLED_HEIGHT: BlockHeight = BlockHeight(4_048_500);

/// The closure state of a shielded value pool: the rule for the spends and the outputs of a
/// transaction in the value pool.
///
/// The Zcash protocol closes a value pool in stages. The purpose of the closure is the migration of
/// value to a newer value pool.
///
/// A greater value of this type is a stricter state. A transaction that satisfies the rule of a
/// state also satisfies the rule of every lesser state.
///
/// A spend or an output of a [dummy note] counts only in the rule of [`PoolClosure::NotActive`].
///
/// [dummy note]: https://zips.z.cash/protocol/protocol.pdf#dummynotes
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PoolClosure {
    /// The value pool is open. The closure state puts no restriction on a transaction.
    Open,
    /// The value pool is in the first stage of closure. A transaction adds no value to the value
    /// pool: its outputs in the value pool are worth at most as much as its spends there.
    ///
    /// [ZIP 219] gives this rule for Sapling, and [ZIP 2006] gives this rule for Orchard.
    ///
    /// [ZIP 219]: https://zips.z.cash/zip-0219
    /// [ZIP 2006]: https://zips.z.cash/zip-2006
    FirstStage,
    /// The value pool is in the second stage of closure. A transaction has no output in the value
    /// pool, except outputs of [dummy notes]. Every other output is excluded, also a payment of the
    /// value zero.
    ///
    /// [dummy notes]: https://zips.z.cash/protocol/protocol.pdf#dummynotes
    SecondStage,
    /// The value pool is not active. A transaction has no spend and no output in the value pool,
    /// also no spend of a [dummy note] and no output of a dummy note.
    ///
    /// [dummy note]: https://zips.z.cash/protocol/protocol.pdf#dummynotes
    NotActive,
}

/// The [`PoolClosure`] of each [`ShieldedPool`].
///
/// Use [`PoolClosures::at_height`] for the states that the consensus rules give. Use
/// [`PoolClosures::from_fn`] for any other assignment, and [`PoolClosures::stricter`] to combine
/// two assignments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PoolClosures {
    sapling: PoolClosure,
    orchard: PoolClosure,
    ironwood: PoolClosure,
}

impl PoolClosures {
    /// The assignment in which every value pool is [`PoolClosure::Open`].
    pub const OPEN: Self = Self {
        sapling: PoolClosure::Open,
        orchard: PoolClosure::Open,
        ironwood: PoolClosure::Open,
    };

    /// Returns the assignment that a function describes.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `f`: the function that returns the state of a given value pool.
    ///
    /// Outputs: the assignment that gives each value pool `pool` the state `f(pool)`.
    ///
    /// Side effects: None, other than those of `f`.
    pub fn from_fn(f: impl Fn(ShieldedPool) -> PoolClosure) -> Self {
        Self {
            sapling: f(ShieldedPool::Sapling),
            orchard: f(ShieldedPool::Orchard),
            ironwood: f(ShieldedPool::Ironwood),
        }
    }

    /// Returns the states that the consensus rules give at a height.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `params`: the consensus parameters of the network.
    /// - `height`: the height of the block that contains the transaction.
    ///
    /// Outputs: the state of each value pool:
    /// - Sapling is [`PoolClosure::NotActive`] before the Sapling upgrade, [`PoolClosure::Open`]
    ///   from the Sapling upgrade until NU8, and [`PoolClosure::FirstStage`] from NU8 ([ZIP 219]).
    /// - Orchard is [`PoolClosure::NotActive`] before NU5, [`PoolClosure::Open`] from NU5 until
    ///   NU6.3, and [`PoolClosure::FirstStage`] from NU6.3 ([ZIP 2006]). There is one exception:
    ///   Orchard is temporarily disabled, and so [`PoolClosure::NotActive`], from height 3363426
    ///   on a network of type [`NetworkType::Main`], and from height 4048500 on a network of type
    ///   [`NetworkType::Test`], until NU6.2 activates
    ///   ([§ 7.1.2 Transaction Consensus Rules]).
    /// - Ironwood is [`PoolClosure::NotActive`] before NU6.3, and [`PoolClosure::Open`] from
    ///   NU6.3.
    ///
    /// No value pool is in the state [`PoolClosure::SecondStage`] at any height.
    ///
    /// The states do not express every consensus rule about a value pool. For example, they do
    /// not express the rules for the shielded outputs of a coinbase transaction, or the
    /// restriction of [ZIP 2006] on the receiver of an Orchard output.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 219]: https://zips.z.cash/zip-0219
    /// [ZIP 2006]: https://zips.z.cash/zip-2006
    /// [§ 7.1.2 Transaction Consensus Rules]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
    pub fn at_height<P: Parameters>(params: &P, height: BlockHeight) -> Self {
        let branch = BranchId::for_height(params, height);
        let branch_closures = Self::for_branch(branch);
        if orchard_is_disabled(params, height) {
            Self {
                orchard: PoolClosure::NotActive,
                ..branch_closures
            }
        } else {
            branch_closures
        }
    }

    /// Returns the states that the consensus rules of a branch give, apart from the rule that
    /// [`orchard_is_disabled`] evaluates.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `branch`: the consensus branch.
    ///
    /// Outputs: the state of each value pool.
    #[cfg_attr(
        zcash_unrecognized_consensus_branch = "allow",
        doc = "For [`BranchId::Unrecognized`], the states are those of the branch that",
        doc = "[`UnrecognizedBranchId::assumed_rules`] returns."
    )]
    ///
    /// Side effects: None.
    fn for_branch(branch: BranchId) -> Self {
        // The state of each value pool, without regard to whether the branch supports Sapling and
        // Orchard. Where it does not, the state from `activity` below is the stricter one.
        let closures = match branch {
            BranchId::Sprout
            | BranchId::Overwinter
            | BranchId::Sapling
            | BranchId::Blossom
            | BranchId::Heartwood
            | BranchId::Canopy
            | BranchId::Nu5
            | BranchId::Nu6
            | BranchId::Nu6_1
            | BranchId::Nu6_2 => Self {
                sapling: PoolClosure::Open,
                orchard: PoolClosure::Open,
                ironwood: PoolClosure::NotActive,
            },
            BranchId::Nu6_3 | BranchId::Nu7 => Self {
                sapling: PoolClosure::Open,
                orchard: PoolClosure::FirstStage,
                ironwood: PoolClosure::Open,
            },
            BranchId::Nu8 => Self {
                sapling: PoolClosure::FirstStage,
                orchard: PoolClosure::FirstStage,
                ironwood: PoolClosure::Open,
            },
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon => Self {
                sapling: PoolClosure::FirstStage,
                orchard: PoolClosure::FirstStage,
                ironwood: PoolClosure::Open,
            },
            #[cfg(zcash_unrecognized_consensus_branch = "allow")]
            BranchId::Unrecognized(id) => Self::for_branch(id.assumed_rules()),
        };

        let open_if = |is_supported| {
            if is_supported {
                PoolClosure::Open
            } else {
                PoolClosure::NotActive
            }
        };
        let activity = Self {
            sapling: open_if(branch.has_sapling()),
            orchard: open_if(branch.has_orchard()),
            ironwood: PoolClosure::Open,
        };

        closures.stricter(&activity)
    }

    /// Returns the state of one value pool.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `pool`: the value pool.
    ///
    /// Outputs: the state that this assignment gives `pool`.
    ///
    /// Side effects: None.
    pub fn closure(&self, pool: ShieldedPool) -> PoolClosure {
        match pool {
            ShieldedPool::Sapling => self.sapling,
            ShieldedPool::Orchard => self.orchard,
            ShieldedPool::Ironwood => self.ironwood,
        }
    }

    /// Combines two assignments into the least strict assignment that is at least as strict as
    /// each of them.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `other`: the assignment to combine with this one.
    ///
    /// Outputs: the assignment that gives each value pool the stricter of its state in this
    /// assignment and its state in `other`.
    ///
    /// Side effects: None.
    pub fn stricter(&self, other: &Self) -> Self {
        Self::from_fn(|pool| self.closure(pool).max(other.closure(pool)))
    }
}

/// Returns whether the Orchard pool is temporarily disabled at a height: whether the height is in
/// the range, before NU6.2, in which the consensus rules of a public network allow no Orchard
/// Action ([§ 7.1.2 Transaction Consensus Rules]).
///
/// Preconditions: None.
///
/// Inputs:
/// - `params`: the consensus parameters of the network.
/// - `height`: the height of the block that contains the transaction.
///
/// Outputs: `true` if NU6.2 is not active at `height`, and `height` is at least
/// [`MAINNET_ORCHARD_DISABLED_HEIGHT`] on a network of type [`NetworkType::Main`], or at least
/// [`TESTNET_ORCHARD_DISABLED_HEIGHT`] on a network of type [`NetworkType::Test`]. `false`
/// otherwise, and always on a network of type [`NetworkType::Regtest`].
///
/// Side effects: None.
///
/// [§ 7.1.2 Transaction Consensus Rules]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
fn orchard_is_disabled<P: Parameters>(params: &P, height: BlockHeight) -> bool {
    orchard_disabled_height(params.network_type()).is_some_and(|start| start <= height)
        && !params.is_nu_active(NetworkUpgrade::Nu6_2, height)
}

/// Returns the height from which the consensus rules disable the Orchard pool on a network of this
/// type, until NU6.2 activates, or `None` if they do not disable the pool there.
const fn orchard_disabled_height(network_type: NetworkType) -> Option<BlockHeight> {
    match network_type {
        NetworkType::Main => Some(MAINNET_ORCHARD_DISABLED_HEIGHT),
        NetworkType::Test => Some(TESTNET_ORCHARD_DISABLED_HEIGHT),
        NetworkType::Regtest => None,
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::sample::select;
    use proptest::strategy::{Just, Strategy};

    use super::{BlockHeight, BranchId, NetworkType, Parameters, PoolClosure, PoolClosures};

    #[cfg(zcash_unrecognized_consensus_branch = "allow")]
    use proptest::arbitrary::any;

    /// An arbitrary [`NetworkType`].
    pub fn arb_network_type() -> impl Strategy<Value = NetworkType> {
        select(vec![
            NetworkType::Main,
            NetworkType::Test,
            NetworkType::Regtest,
        ])
    }

    /// Returns the height from which the consensus rules disable the Orchard pool on a network, until
    /// NU6.2 activates ([§ 7.1.2 Transaction Consensus Rules]).
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `network_type`: the type of the network.
    ///
    /// Outputs: the height, or `None` for [`NetworkType::Regtest`], on which the consensus rules do not
    /// disable the pool. From this height until NU6.2 activates, [`PoolClosures::at_height`] gives the
    /// Orchard pool the state [`PoolClosure::NotActive`].
    ///
    /// Side effects: None.
    ///
    /// [§ 7.1.2 Transaction Consensus Rules]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
    pub const fn orchard_disabled_height(network_type: NetworkType) -> Option<BlockHeight> {
        super::orchard_disabled_height(network_type)
    }

    pub fn arb_branch_id() -> impl Strategy<Value = BranchId> {
        select(vec![
            BranchId::Sprout,
            BranchId::Overwinter,
            BranchId::Sapling,
            BranchId::Blossom,
            BranchId::Heartwood,
            BranchId::Canopy,
            BranchId::Nu5,
            BranchId::Nu6,
            BranchId::Nu6_1,
            BranchId::Nu6_2,
            BranchId::Nu6_3,
            BranchId::Nu7,
            BranchId::Nu8,
            #[cfg(zcash_unstable = "nutachyon")]
            BranchId::NuTachyon,
        ])
    }

    /// An arbitrary consensus branch ID that [`BranchId`] does not recognize.
    #[cfg(zcash_unrecognized_consensus_branch = "allow")]
    pub fn arb_unrecognized_branch_id() -> impl Strategy<Value = u32> {
        any::<u32>().prop_filter("the ID is recognized", |id| {
            BranchId::try_from(*id).is_err()
        })
    }

    /// An arbitrary [`BlockHeight`], within the range heights realistically take.
    pub fn arb_block_height() -> impl Strategy<Value = BlockHeight> {
        (0u32..5_000_000).prop_map(BlockHeight::from_u32)
    }

    /// An arbitrary [`BlockHeight`], within the range of heights for the given consensus branch on
    /// the specified network.
    pub fn arb_height_for_branch<P: Parameters>(
        branch_id: BranchId,
        params: &P,
    ) -> impl Strategy<Value = Option<BlockHeight>> {
        branch_id
            .height_bounds(params)
            .map_or(Strategy::boxed(Just(None)), |(lower, upper)| {
                Strategy::boxed(
                    (lower.0..upper.map_or(u32::MAX, |u| u.0)).prop_map(|h| Some(BlockHeight(h))),
                )
            })
    }

    /// An arbitrary [`BlockHeight`], within the range of heights for the given consensus branch on
    /// the specified network.
    #[deprecated(note = "Use arb_height_for_branch instead.")]
    pub fn arb_height<P: Parameters>(
        branch_id: BranchId,
        params: &P,
    ) -> impl Strategy<Value = Option<BlockHeight>> {
        arb_height_for_branch(branch_id, params)
    }

    /// An arbitrary [`PoolClosure`].
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: a strategy that chooses each state with the same probability.
    ///
    /// Side effects: None.
    pub fn arb_pool_closure() -> impl Strategy<Value = PoolClosure> {
        select(vec![
            PoolClosure::Open,
            PoolClosure::FirstStage,
            PoolClosure::SecondStage,
            PoolClosure::NotActive,
        ])
    }

    /// An arbitrary [`PoolClosures`].
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: a strategy that chooses the state of each value pool independently, as
    /// [`arb_pool_closure`] does. Every assignment is possible, also an assignment that the
    /// consensus rules give at no height of any network.
    ///
    /// Side effects: None.
    pub fn arb_pool_closures() -> impl Strategy<Value = PoolClosures> {
        (arb_pool_closure(), arb_pool_closure(), arb_pool_closure()).prop_map(
            |(sapling, orchard, ironwood)| PoolClosures {
                sapling,
                orchard,
                ironwood,
            },
        )
    }

    #[cfg(feature = "test-dependencies")]
    impl incrementalmerkletree_testing::TestCheckpoint for BlockHeight {
        fn from_u64(value: u64) -> Self {
            BlockHeight(u32::try_from(value).expect("Test checkpoint ids do not exceed 32 bits"))
        }
    }
}

#[cfg(test)]
mod spacing_tests;

#[cfg(all(test, zcash_unrecognized_consensus_branch = "allow"))]
mod unrecognized_branch_tests {
    use proptest::prelude::*;

    use super::{
        BranchId, MAIN_NETWORK, PoolClosures, TEST_NETWORK, UPGRADES_IN_ORDER,
        testing::{arb_branch_id, arb_unrecognized_branch_id},
    };
    use crate::zip315::default_tx_expiry_delta;

    proptest! {
        #[test]
        fn a_recognized_id_gives_its_own_variant(exp_branch in arb_branch_id()) {
            let branch = BranchId::from_u32_allowing_unrecognized(exp_branch.into());

            prop_assert_eq!(branch, exp_branch);
        }

        #[test]
        fn an_unrecognized_id_is_preserved(exp_id in arb_unrecognized_branch_id()) {
            let branch = BranchId::from_u32_allowing_unrecognized(exp_id);

            prop_assert!(matches!(branch, BranchId::Unrecognized(_)));
            prop_assert_eq!(u32::from(branch), exp_id);
        }

        #[test]
        fn an_unrecognized_branch_has_no_upgrade_and_no_heights(
            id in arb_unrecognized_branch_id(),
        ) {
            let branch = BranchId::from_u32_allowing_unrecognized(id);

            prop_assert_eq!(branch.network_upgrade(), None);
            prop_assert_eq!(branch.height_bounds(&MAIN_NETWORK), None);
            prop_assert_eq!(branch.height_bounds(&TEST_NETWORK), None);
        }

        #[test]
        fn an_unrecognized_branch_has_the_rules_of_the_last_upgrade(
            id in arb_unrecognized_branch_id(),
        ) {
            let branch = BranchId::from_u32_allowing_unrecognized(id);

            let exp = UPGRADES_IN_ORDER.last().unwrap().branch_id();
            prop_assert_eq!(branch.sprout_uses_groth_proofs(), exp.sprout_uses_groth_proofs());
            prop_assert_eq!(branch.supports_v7_transactions(), exp.supports_v7_transactions());
            prop_assert_eq!(branch.has_sprout(), exp.has_sprout());
            prop_assert_eq!(branch.has_sapling(), exp.has_sapling());
            prop_assert_eq!(branch.has_orchard(), exp.has_orchard());
            prop_assert_eq!(branch.orchard_protocol_revision(), exp.orchard_protocol_revision());
            prop_assert_eq!(default_tx_expiry_delta(branch), default_tx_expiry_delta(exp));
            prop_assert_eq!(PoolClosures::for_branch(branch), PoolClosures::for_branch(exp));
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use crate::ShieldedPool;

    use super::{
        BlockHeight, BranchId, MAIN_NETWORK, NetworkType, NetworkUpgrade, Parameters, PoolClosure,
        PoolClosures, TEST_NETWORK, UPGRADES_IN_ORDER,
        testing::{arb_pool_closure, arb_pool_closures, orchard_disabled_height},
    };

    #[cfg(feature = "local-consensus")]
    use {super::H0, crate::local_consensus::LocalNetwork, alloc::vec::Vec};

    /// Every shielded value pool.
    const SHIELDED_POOLS: [ShieldedPool; 3] = [
        ShieldedPool::Sapling,
        ShieldedPool::Orchard,
        ShieldedPool::Ironwood,
    ];

    /// The height in the specification from which Orchard is disabled on Mainnet, until NU6.2.
    const SPECIFIED_MAINNET_DISABLED_HEIGHT: BlockHeight = BlockHeight(3_363_426);

    /// The height in the specification from which Orchard is disabled on Testnet, until NU6.2.
    const SPECIFIED_TESTNET_DISABLED_HEIGHT: BlockHeight = BlockHeight(4_048_500);

    /// Each type of public network, with the height in the specification from which Orchard is
    /// disabled on that network, until NU6.2.
    #[cfg(feature = "local-consensus")]
    const PUBLIC_NETWORK_TYPES: [(NetworkType, BlockHeight); 2] = [
        (NetworkType::Main, SPECIFIED_MAINNET_DISABLED_HEIGHT),
        (NetworkType::Test, SPECIFIED_TESTNET_DISABLED_HEIGHT),
    ];

    #[test]
    fn the_orchard_disabled_height_of_each_network_type_is_the_specified_one() {
        for (network_type, exp_height) in [
            (NetworkType::Main, Some(SPECIFIED_MAINNET_DISABLED_HEIGHT)),
            (NetworkType::Test, Some(SPECIFIED_TESTNET_DISABLED_HEIGHT)),
            (NetworkType::Regtest, None),
        ] {
            let height = orchard_disabled_height(network_type);

            assert_eq!(height, exp_height, "{network_type:?}");
        }
    }

    /// The greatest block height that [`BlockHeight`] can represent.
    #[cfg(feature = "local-consensus")]
    const MAX_HEIGHT: BlockHeight = BlockHeight(u32::MAX);

    /// Consensus parameters with a network type and activation heights that a test chooses.
    #[cfg(feature = "local-consensus")]
    #[derive(Clone)]
    struct TypedNetwork {
        /// The type of the network.
        network_type: NetworkType,
        /// The local network whose activation heights the network has.
        activations: LocalNetwork,
    }

    #[cfg(feature = "local-consensus")]
    impl Parameters for TypedNetwork {
        fn network_type(&self) -> NetworkType {
            self.network_type
        }

        fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
            self.activations.activation_height(nu)
        }
    }

    #[test]
    fn v7_transaction_support_covers_every_branch() {
        for branch in core::iter::once(BranchId::Sprout)
            .chain(UPGRADES_IN_ORDER.iter().map(|upgrade| upgrade.branch_id()))
        {
            let expected = match branch {
                BranchId::Sprout
                | BranchId::Overwinter
                | BranchId::Sapling
                | BranchId::Blossom
                | BranchId::Heartwood
                | BranchId::Canopy
                | BranchId::Nu5
                | BranchId::Nu6
                | BranchId::Nu6_1
                | BranchId::Nu6_2
                | BranchId::Nu6_3
                | BranchId::Nu7 => false,
                BranchId::Nu8 => true,
                #[cfg(zcash_unstable = "nutachyon")]
                BranchId::NuTachyon => true,
                #[cfg(zcash_unrecognized_consensus_branch = "allow")]
                BranchId::Unrecognized(_) => unreachable!("every network upgrade is recognized"),
            };
            assert_eq!(branch.supports_v7_transactions(), expected, "{branch:?}");
        }
    }

    #[test]
    #[cfg(feature = "local-consensus")]
    fn local_epoch_bounds_match_branch_selection() {
        /// The height at which every network upgrade through NU6.2 activates.
        const NU6_2: BlockHeight = BlockHeight(5);
        /// The height at which NU7 activates, where it does.
        const NU7: BlockHeight = BlockHeight(20);
        /// The height at which NU8 activates, where it does.
        const NU8: BlockHeight = BlockHeight(25);
        /// The height at which NuTachyon activates, where it does.
        #[cfg(zcash_unstable = "nutachyon")]
        const NU_TACHYON: BlockHeight = BlockHeight(35);
        let activation_steps: [&[(NetworkUpgrade, BlockHeight)]; 4] = [
            // NU6.3 activates with NU6.2, so the NU6.2 epoch is empty.
            &[
                (NetworkUpgrade::Nu6_2, NU6_2),
                (NetworkUpgrade::Nu6_3, NU6_2),
                (NetworkUpgrade::Nu7, NU7),
                (NetworkUpgrade::Nu8, NU8),
                #[cfg(zcash_unstable = "nutachyon")]
                (NetworkUpgrade::NuTachyon, NU_TACHYON),
            ],
            // Every epoch from NU6.2 on is non-empty.
            &[
                (NetworkUpgrade::Nu6_2, NU6_2),
                (NetworkUpgrade::Nu6_3, BlockHeight(10)),
                (NetworkUpgrade::Nu7, NU7),
                (NetworkUpgrade::Nu8, NU8),
                #[cfg(zcash_unstable = "nutachyon")]
                (NetworkUpgrade::NuTachyon, NU_TACHYON),
            ],
            // NU6.3 activates with NU7, so the NU6.3 epoch is empty.
            &[
                (NetworkUpgrade::Nu6_2, NU6_2),
                (NetworkUpgrade::Nu7, NU7),
                (NetworkUpgrade::Nu8, NU8),
                #[cfg(zcash_unstable = "nutachyon")]
                (NetworkUpgrade::NuTachyon, NU_TACHYON),
            ],
            // No upgrade after NU6.2 activates.
            &[(NetworkUpgrade::Nu6_2, NU6_2)],
        ];
        for steps in activation_steps {
            let network = LocalNetwork::new(steps).expect("the steps are in activation order");
            for branch in core::iter::once(BranchId::Sprout)
                .chain(UPGRADES_IN_ORDER.iter().map(|upgrade| upgrade.branch_id()))
            {
                for height in (0..40).map(BlockHeight) {
                    let contains = branch
                        .height_bounds(&network)
                        .is_some_and(|(lower, upper)| {
                            height >= lower && upper.is_none_or(|upper| height < upper)
                        });
                    assert_eq!(
                        contains,
                        BranchId::for_height(&network, height) == branch,
                        "branch {branch:?}, height {height:?}, network {network:?}"
                    );
                }
            }
        }
    }

    /// Checks that the activation heights of `params` increase strictly along
    /// `UPGRADES_IN_ORDER`, and that no upgrade with a height follows one without.
    fn assert_nu_ordering<P: Parameters>(params: &P) {
        for i in 1..UPGRADES_IN_ORDER.len() {
            let nu_a = UPGRADES_IN_ORDER[i - 1];
            let nu_b = UPGRADES_IN_ORDER[i];
            match (
                params.activation_height(nu_a),
                params.activation_height(nu_b),
            ) {
                (Some(a), Some(b)) if a < b => (),
                (Some(_), None) => (),
                (None, None) => (),
                _ => panic!(
                    "{} should not be before {} in UPGRADES_IN_ORDER",
                    nu_a, nu_b
                ),
            }
        }
    }

    #[test]
    fn nu_ordering() {
        assert_nu_ordering(&MAIN_NETWORK);
        assert_nu_ordering(&TEST_NETWORK);
    }

    /// Checks that `expected` is the NU8 activation height in `params`, that the height
    /// below `expected` is in the NU7 consensus branch, and that `expected` is in the NU8
    /// consensus branch.
    fn assert_nu8_activation<P: Parameters>(params: &P, expected: BlockHeight) {
        assert_eq!(
            params.activation_height(NetworkUpgrade::Nu8),
            Some(expected),
        );
        assert_eq!(BranchId::for_height(params, expected - 1), BranchId::Nu7);
        assert_eq!(BranchId::for_height(params, expected), BranchId::Nu8);
    }

    /// The NU8 activation heights on Mainnet and Testnet are the heights that [ZIP 280]
    /// specifies.
    ///
    /// [ZIP 280]: https://zips.z.cash/zip-0280
    #[test]
    fn nu8_activation_heights() {
        assert_nu8_activation(&MAIN_NETWORK, BlockHeight(3_685_000));
        assert_nu8_activation(&TEST_NETWORK, BlockHeight(4_726_000));
    }

    #[test]
    fn nu_is_active() {
        assert!(!MAIN_NETWORK.is_nu_active(NetworkUpgrade::Overwinter, BlockHeight(0)));
        assert!(!MAIN_NETWORK.is_nu_active(NetworkUpgrade::Overwinter, BlockHeight(347_499)));
        assert!(MAIN_NETWORK.is_nu_active(NetworkUpgrade::Overwinter, BlockHeight(347_500)));
    }

    #[test]
    fn branch_id_from_u32() {
        assert_eq!(BranchId::try_from(0), Ok(BranchId::Sprout));
        #[cfg(zcash_unstable = "nutachyon")]
        {
            assert_eq!(BranchId::try_from(0xffff_fffc), Ok(BranchId::NuTachyon));
            assert_eq!(u32::from(BranchId::NuTachyon), 0xffff_fffc);
        }
        assert!(BranchId::try_from(1).is_err());
    }

    #[test]
    fn nu7_branch_id_round_trip_and_retired_ids() {
        /// The NU7 consensus branch identifier.
        const NU7_BRANCH_ID: u32 = 0x7719_0ad9;
        /// The identifier assigned to the earlier NU7 proposal.
        const RETIRED_NU7_BRANCH_ID: u32 = 0x7719_0ad8;
        /// The placeholder used before NU7 was assigned an identifier.
        const NU7_PLACEHOLDER: u32 = 0xffff_ffff;

        assert_eq!(BranchId::try_from(NU7_BRANCH_ID), Ok(BranchId::Nu7));
        assert_eq!(u32::from(BranchId::Nu7), NU7_BRANCH_ID);
        assert_eq!(
            BranchId::try_from(u32::from(BranchId::Nu7)),
            Ok(BranchId::Nu7),
        );
        assert!(BranchId::try_from(RETIRED_NU7_BRANCH_ID).is_err());
        assert!(BranchId::try_from(NU7_PLACEHOLDER).is_err());
    }

    #[test]
    fn nu8_branch_id_round_trip() {
        /// The NU8 consensus branch identifier.
        const NU8_BRANCH_ID: u32 = 0x42e1_3092;

        assert_eq!(BranchId::try_from(NU8_BRANCH_ID), Ok(BranchId::Nu8));
        assert_eq!(u32::from(BranchId::Nu8), NU8_BRANCH_ID);
        assert_eq!(NetworkUpgrade::Nu8.branch_id(), BranchId::Nu8);
        assert_eq!(BranchId::Nu8.network_upgrade(), Some(NetworkUpgrade::Nu8));
    }

    #[test]
    fn orchard_protocol_revision() {
        use super::OrchardProtocolRevision;

        assert_eq!(BranchId::Canopy.orchard_protocol_revision(), None);
        assert_eq!(
            BranchId::Nu5.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::InsecureV1)
        );
        assert_eq!(
            BranchId::Nu6_1.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::InsecureV1)
        );
        assert_eq!(
            BranchId::Nu6_2.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::V2)
        );
        assert_eq!(
            BranchId::Nu6_3.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::V3)
        );
        assert_eq!(
            BranchId::Nu7.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::V3)
        );
        assert_eq!(
            BranchId::Nu8.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::V3)
        );
        #[cfg(zcash_unstable = "nutachyon")]
        assert_eq!(
            BranchId::NuTachyon.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::V3)
        );
    }

    #[test]
    fn branch_id_for_height() {
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(0)),
            BranchId::Sprout,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(419_199)),
            BranchId::Overwinter,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(419_200)),
            BranchId::Sapling,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(903_000)),
            BranchId::Heartwood,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(1_046_400)),
            BranchId::Canopy,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(1_687_104)),
            BranchId::Nu5,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(2_726_399)),
            BranchId::Nu5,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(2_726_400)),
            BranchId::Nu6,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_146_400)),
            BranchId::Nu6_1,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_364_599)),
            BranchId::Nu6_1,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_364_600)),
            BranchId::Nu6_2,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_428_142)),
            BranchId::Nu6_2,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_428_143)),
            BranchId::Nu6_3,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_543_404)),
            BranchId::Nu6_3,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_543_405)),
            BranchId::Nu7,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_684_999)),
            BranchId::Nu7,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_685_000)),
            BranchId::Nu8,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(10_000_000)),
            BranchId::Nu8,
        );
    }

    #[test]
    fn states_in_the_order_of_their_declaration_are_increasingly_strict() {
        assert!(PoolClosure::Open < PoolClosure::FirstStage);
        assert!(PoolClosure::FirstStage < PoolClosure::SecondStage);
        assert!(PoolClosure::SecondStage < PoolClosure::NotActive);
    }

    /// Each network upgrade of the network activates at a height of its own. The heights tested are
    /// every height of every consensus epoch before the last, and the first heights of the last
    /// epoch.
    #[test]
    #[cfg(feature = "local-consensus")]
    fn a_network_gives_each_pool_the_state_of_the_epoch_at_the_height() {
        /// The number of blocks between the activations of two successive network upgrades, and
        /// between the genesis block and the first activation.
        const ACTIVATION_SPACING: u32 = 10;

        let steps: Vec<_> = UPGRADES_IN_ORDER
            .iter()
            .copied()
            .zip((1u32..).map(|position| H0 + position * ACTIVATION_SPACING))
            .collect();
        let network = LocalNetwork::new(&steps).expect("the steps are in activation order");
        let activation_of = |upgrade| {
            network
                .activation_height(upgrade)
                .expect("every network upgrade activates on the network")
        };
        let sapling = activation_of(NetworkUpgrade::Sapling);
        let nu5 = activation_of(NetworkUpgrade::Nu5);
        let nu6_3 = activation_of(NetworkUpgrade::Nu6_3);
        let nu8 = activation_of(NetworkUpgrade::Nu8);
        let (_, last_activation) = *steps.last().expect("there are network upgrades");

        // The first and the last height of each range, and the states of Sapling, Orchard and
        // Ironwood at every height of the range.
        let ranges = [
            (
                H0,
                sapling - 1,
                [
                    PoolClosure::NotActive,
                    PoolClosure::NotActive,
                    PoolClosure::NotActive,
                ],
            ),
            (
                sapling,
                nu5 - 1,
                [
                    PoolClosure::Open,
                    PoolClosure::NotActive,
                    PoolClosure::NotActive,
                ],
            ),
            (
                nu5,
                nu6_3 - 1,
                [PoolClosure::Open, PoolClosure::Open, PoolClosure::NotActive],
            ),
            (
                nu6_3,
                nu8 - 1,
                [
                    PoolClosure::Open,
                    PoolClosure::FirstStage,
                    PoolClosure::Open,
                ],
            ),
            (
                nu8,
                last_activation + ACTIVATION_SPACING,
                [
                    PoolClosure::FirstStage,
                    PoolClosure::FirstStage,
                    PoolClosure::Open,
                ],
            ),
        ];

        for (first, last, exp_states) in ranges {
            for height in (first.0..=last.0).map(BlockHeight) {
                let closures = PoolClosures::at_height(&network, height);

                let states = SHIELDED_POOLS.map(|pool| closures.closure(pool));
                assert_eq!(states, exp_states, "height {height}");
            }
        }
    }

    /// Checks that Orchard is disabled from a given height until NU6.2 activates.
    ///
    /// Preconditions: under `params`, NU5 is active at the height before `disabled_height`, NU6.2
    /// activates after `disabled_height`, and NU6.3 and NU8 activate after NU6.2.
    ///
    /// Inputs:
    /// - `params`: the consensus parameters of the network.
    /// - `disabled_height`: the first height at which Orchard is disabled.
    ///
    /// Outputs: None.
    ///
    /// Side effects: panics unless Orchard is open at the height before `disabled_height`, not
    /// active at `disabled_height` and at the height before NU6.2, and open at the activation of
    /// NU6.2, with Sapling open and Ironwood not active at each of these heights.
    fn assert_orchard_disabled_until_nu6_2<P: Parameters>(
        params: &P,
        disabled_height: BlockHeight,
    ) {
        let nu6_2 = params
            .activation_height(NetworkUpgrade::Nu6_2)
            .expect("NU6.2 activates on the network");

        for (height, exp_orchard) in [
            (disabled_height - 1, PoolClosure::Open),
            (disabled_height, PoolClosure::NotActive),
            (nu6_2 - 1, PoolClosure::NotActive),
            (nu6_2, PoolClosure::Open),
        ] {
            let closures = PoolClosures::at_height(params, height);

            let exp_states = [PoolClosure::Open, exp_orchard, PoolClosure::NotActive];
            let states = SHIELDED_POOLS.map(|pool| closures.closure(pool));
            assert_eq!(states, exp_states, "height {height}");
        }
    }

    #[test]
    fn from_the_specified_height_until_nu6_2_orchard_is_disabled_on_a_public_network() {
        assert_orchard_disabled_until_nu6_2(&MAIN_NETWORK, SPECIFIED_MAINNET_DISABLED_HEIGHT);
        assert_orchard_disabled_until_nu6_2(&TEST_NETWORK, SPECIFIED_TESTNET_DISABLED_HEIGHT);
    }

    /// Checks that Orchard is not disabled on the regtest network that has the activation heights
    /// of a given network.
    ///
    /// Preconditions: under `params`, NU5 is active at the height before `disabled_height`, NU6.2
    /// activates, and NU6.3 activates after each height that this function checks.
    ///
    /// Inputs:
    /// - `params`: the consensus parameters that have the activation heights.
    /// - `disabled_height`: the first height at which Orchard is disabled under `params`.
    ///
    /// Outputs: None.
    ///
    /// Side effects: panics unless Orchard is open on the regtest network at `disabled_height`, at
    /// the height before it, at the activation of NU6.2, and at the height before that activation.
    #[cfg(feature = "local-consensus")]
    fn assert_orchard_open_on_regtest<P: Parameters>(params: &P, disabled_height: BlockHeight) {
        let steps: Vec<_> = UPGRADES_IN_ORDER
            .iter()
            .filter_map(|upgrade| Some(*upgrade).zip(params.activation_height(*upgrade)))
            .collect();
        let regtest = LocalNetwork::new(&steps).expect("the steps are in activation order");
        let nu6_2 = params
            .activation_height(NetworkUpgrade::Nu6_2)
            .expect("NU6.2 activates on the network");

        for height in [disabled_height - 1, disabled_height, nu6_2 - 1, nu6_2] {
            let closures = PoolClosures::at_height(&regtest, height);

            let orchard = closures.closure(ShieldedPool::Orchard);
            assert_eq!(orchard, PoolClosure::Open, "height {height}");
        }
    }

    #[test]
    #[cfg(feature = "local-consensus")]
    fn with_orchard_disabled_on_a_public_network_it_is_open_at_the_same_heights_on_regtest() {
        assert_orchard_open_on_regtest(&MAIN_NETWORK, SPECIFIED_MAINNET_DISABLED_HEIGHT);
        assert_orchard_open_on_regtest(&TEST_NETWORK, SPECIFIED_TESTNET_DISABLED_HEIGHT);
    }

    #[test]
    #[cfg(feature = "local-consensus")]
    fn without_nu6_2_orchard_stays_disabled_on_a_public_network() {
        let activations = LocalNetwork::new(&[(NetworkUpgrade::Nu6_1, H0)])
            .expect("one step is in activation order");

        for (network_type, disabled_height) in PUBLIC_NETWORK_TYPES {
            let network = TypedNetwork {
                network_type,
                activations,
            };

            for (height, exp_orchard) in [
                (disabled_height - 1, PoolClosure::Open),
                (disabled_height, PoolClosure::NotActive),
                (MAX_HEIGHT, PoolClosure::NotActive),
            ] {
                let closures = PoolClosures::at_height(&network, height);

                let orchard = closures.closure(ShieldedPool::Orchard);
                assert_eq!(orchard, exp_orchard, "{network_type:?}, height {height}");
            }
        }
    }

    #[test]
    #[cfg(feature = "local-consensus")]
    fn with_nu6_2_active_by_the_specified_height_orchard_is_never_disabled_on_a_public_network() {
        for (network_type, disabled_height) in PUBLIC_NETWORK_TYPES {
            for nu6_2 in [H0, disabled_height - 1, disabled_height] {
                let activations = LocalNetwork::new(&[
                    (NetworkUpgrade::Nu6_1, H0),
                    (NetworkUpgrade::Nu6_2, nu6_2),
                ])
                .expect("the steps are in activation order");
                let network = TypedNetwork {
                    network_type,
                    activations,
                };

                for height in [H0, disabled_height - 1, disabled_height, MAX_HEIGHT] {
                    let closures = PoolClosures::at_height(&network, height);

                    let orchard = closures.closure(ShieldedPool::Orchard);
                    assert_eq!(
                        orchard,
                        PoolClosure::Open,
                        "{network_type:?}, NU6.2 at {nu6_2}, height {height}"
                    );
                }
            }
        }
    }

    proptest! {
        #[test]
        fn an_assignment_from_a_function_gives_back_the_values_of_the_function(
            sapling in arb_pool_closure(),
            orchard in arb_pool_closure(),
            ironwood in arb_pool_closure(),
        ) {
            let state_of = |pool| match pool {
                ShieldedPool::Sapling => sapling,
                ShieldedPool::Orchard => orchard,
                ShieldedPool::Ironwood => ironwood,
            };

            let closures = PoolClosures::from_fn(state_of);

            for pool in SHIELDED_POOLS {
                let exp_state = state_of(pool);
                prop_assert_eq!(closures.closure(pool), exp_state);
            }
        }

        #[test]
        fn two_assignments_in_either_order_have_the_same_stricter_assignment(
            a in arb_pool_closures(),
            b in arb_pool_closures(),
        ) {
            let a_then_b = a.stricter(&b);
            let b_then_a = b.stricter(&a);

            prop_assert_eq!(a_then_b, b_then_a);
        }

        #[test]
        fn three_assignments_in_either_grouping_have_the_same_stricter_assignment(
            a in arb_pool_closures(),
            b in arb_pool_closures(),
            c in arb_pool_closures(),
        ) {
            let left_first = a.stricter(&b).stricter(&c);
            let b_and_c = b.stricter(&c);
            let right_first = a.stricter(&b_and_c);

            prop_assert_eq!(left_first, right_first);
        }

        #[test]
        fn an_assignment_and_itself_have_that_assignment_as_the_stricter(
            exp_closures in arb_pool_closures(),
        ) {
            let closures = exp_closures.stricter(&exp_closures);

            prop_assert_eq!(closures, exp_closures);
        }

        #[test]
        fn an_assignment_and_the_open_assignment_have_the_first_as_the_stricter(
            exp_closures in arb_pool_closures(),
        ) {
            let open_on_the_right = exp_closures.stricter(&PoolClosures::OPEN);
            let open_on_the_left = PoolClosures::OPEN.stricter(&exp_closures);

            prop_assert_eq!(open_on_the_right, exp_closures);
            prop_assert_eq!(open_on_the_left, exp_closures);
        }

        #[test]
        fn two_assignments_have_for_each_pool_the_stricter_of_its_two_states(
            a in arb_pool_closures(),
            b in arb_pool_closures(),
        ) {
            let closures = a.stricter(&b);

            for pool in SHIELDED_POOLS {
                let state = closures.closure(pool);
                let (state_a, state_b) = (a.closure(pool), b.closure(pool));
                prop_assert!(state >= state_a);
                prop_assert!(state >= state_b);
                prop_assert!(state == state_a || state == state_b);
            }
        }
    }
}
