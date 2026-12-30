//! Types related to implementing a [`FeeRule`] provides [ZIP 317] fee calculation.
//!
//! [`FeeRule`]: crate::transaction::fees::FeeRule
//! [ZIP 317]: https://zips.z.cash/zip-0317
use alloc::vec::Vec;
use core::cmp::max;

use ::transparent::bundle::OutPoint;
use zcash_protocol::{
    consensus::{self, BlockHeight, NetworkType, NetworkUpgrade},
    value::{BalanceError, Zatoshis},
};

use crate::transaction::fees::transparent;

/// The [ZIP 317] marginal fee before Revision 2 ([ZIP 2009]).
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
/// [ZIP 2009]: https://zips.z.cash/zip-2009
#[deprecated(
    since = "0.32.0",
    note = "Use `zip317::marginal_fee(params, target_height)` for the marginal fee in effect at the height a transaction is expected to be mined."
)]
pub const MARGINAL_FEE: Zatoshis = Zatoshis::const_from_u64(5_000);

/// The [ZIP 317] marginal fee from Revision 2 ([ZIP 2009]), in zatoshis per logical action.
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
/// [ZIP 2009]: https://zips.z.cash/zip-2009
const REVISION_2_MARGINAL_FEE: Zatoshis = Zatoshis::const_from_u64(1_000);

/// The Mainnet height from which Revision 2 applies (`FEE_REDUCTION_HEIGHT` in [ZIP 2009]).
///
/// [ZIP 2009]: https://zips.z.cash/zip-2009
const MAINNET_FEE_REDUCTION_HEIGHT: BlockHeight = BlockHeight::from_u32(3_590_000);

/// The Testnet height from which Revision 2 applies; equal to the Testnet NU7 activation height.
const TESTNET_FEE_REDUCTION_HEIGHT: BlockHeight = BlockHeight::from_u32(4_465_026);

/// Returns the height from which Revision 2 applies on the network `params` describes, or `None`
/// if it never applies there.
fn revision_2_height<P: consensus::Parameters>(params: &P) -> Option<BlockHeight> {
    match params.network_type() {
        NetworkType::Main => Some(MAINNET_FEE_REDUCTION_HEIGHT),
        NetworkType::Test => Some(TESTNET_FEE_REDUCTION_HEIGHT),
        NetworkType::Regtest => params.activation_height(NetworkUpgrade::Nu7),
    }
}

/// Returns whether [ZIP 317] Revision 3 applies to a transaction expected to be mined at
/// `target_height` on the network `params` describes: from the NU8 activation height.
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
fn revision_3_applies<P: consensus::Parameters>(params: &P, target_height: BlockHeight) -> bool {
    params
        .activation_height(NetworkUpgrade::Nu8)
        .is_some_and(|h| h <= target_height)
}

/// The number of post-quantum input bytes that count as much as one legacy input byte under
/// [ZIP 317] Revision 3.
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
const PQ_INPUT_BYTES_PER_LEGACY_INPUT_BYTE: u128 = 5;

/// Returns the [ZIP 317] marginal fee, in zatoshis per logical action, for a transaction
/// expected to be mined at `target_height` on the network `params` describes.
///
/// The fee is 5000 zatoshis for a `target_height` before the fee reduction of [ZIP 2009] takes
/// effect, and 1000 from then on. The reduction takes effect at height 3590000 on Mainnet,
/// 4465026 on Testnet, and the NU7 activation height on a regtest network (never, if NU7 does
/// not activate there).
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
/// [ZIP 2009]: https://zips.z.cash/zip-2009
pub fn marginal_fee<P: consensus::Parameters>(params: &P, target_height: BlockHeight) -> Zatoshis {
    // The pre-Revision-2 constant is deprecated for external callers; this is its only reader.
    #[allow(deprecated)]
    let pre_revision_2 = MARGINAL_FEE;
    if revision_2_height(params).is_some_and(|h| h <= target_height) {
        REVISION_2_MARGINAL_FEE
    } else {
        pre_revision_2
    }
}

/// Returns the [ZIP 317] minimum conventional fee at `target_height`: [`marginal_fee`] times
/// [`GRACE_ACTIONS`].
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
pub fn minimum_fee<P: consensus::Parameters>(params: &P, target_height: BlockHeight) -> Zatoshis {
    // Cannot overflow: the product is at most `MARGINAL_FEE * GRACE_ACTIONS` (the value of
    // `MINIMUM_FEE`), which is far below `MAX_MONEY`.
    (marginal_fee(params, target_height) * GRACE_ACTIONS)
        .expect("MARGINAL_FEE * GRACE_ACTIONS is below MAX_MONEY")
}

/// The minimum number of logical actions that must be paid according to [ZIP 317].
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
pub const GRACE_ACTIONS: usize = 2;

/// The multiple of the fee of [`FeeRule::standard`] that is the fee of [`FeeRule::priority`].
///
/// The value is the weight ratio cap of [ZIP 317] Revision 2 ([ZIP 2009]). In the recommended
/// algorithm for block template construction, a transaction that pays this multiple of the
/// conventional fee has the greatest weight, and a higher fee has the same weight.
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
/// [ZIP 2009]: https://zips.z.cash/zip-2009
pub const PRIORITY_FEE_MULTIPLIER: u64 = 10;

/// The standard size of a P2PKH input in a transaction of version 6 or earlier, in bytes,
/// according to [ZIP 317].
///
/// [`transparent::standard_p2pkh_input_size`] gives the standard size for any version.
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
pub const P2PKH_STANDARD_INPUT_SIZE: usize = 150;

/// The standard size of a P2PKH input in a v7 transaction, in bytes, according to [ZIP 317]
/// Revision 3.
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
pub const V7_P2PKH_STANDARD_INPUT_SIZE: usize = 151;

/// Legacy transparent bytes per input action from NU8 under [ZIP 317] Revision 3.
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
pub const REVISION_3_INPUT_BYTES_PER_ACTION: usize = 160;

/// The standard size of a P2PKH output, in bytes, according to [ZIP 317].
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
pub const P2PKH_STANDARD_OUTPUT_SIZE: usize = 34;

/// The consensus maximum size of a serialized transparent input in a transaction of version 6
/// or earlier: outpoint (36) + CompactSize prefix for the scriptSig (at most 9) + scriptSig (at
/// most `MAX_SCRIPT_SIZE = 10_000`) + sequence (4). This is the safe upper bound for a
/// transparent input whose script size is unknown.
///
/// [`transparent::max_legacy_input_size`] gives the bound for any version.
pub const MAX_TRANSPARENT_INPUT_SIZE: usize = 36 + 9 + 10_000 + 4;

/// The per-bundle overhead of a transparent bundle: two CompactSize vector-length
/// prefixes (one for `vin`, one for `vout`), at most 9 bytes each.
pub const TRANSPARENT_BUNDLE_OVERHEAD: usize = 18;

/// The fixed size of a Zcash transaction header: version (4) +
/// `consensus_branch_id` (4) + `lock_time` (4) + `expiry_height` (4). The constant
/// leaves room for future header fields.
pub const TX_HEADER_SIZE: usize = 32;

/// The [ZIP 317] minimum conventional fee before Revision 2 ([ZIP 2009]). Equivalent to
/// `MARGINAL_FEE * GRACE_ACTIONS`.
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
/// [ZIP 2009]: https://zips.z.cash/zip-2009
#[deprecated(
    since = "0.32.0",
    note = "Use `zip317::minimum_fee(params, target_height)` for the minimum conventional fee in effect at the height a transaction is expected to be mined."
)]
pub const MINIMUM_FEE: Zatoshis = Zatoshis::const_from_u64(10_000);

/// A [`FeeRule`] implementation that implements the [ZIP 317] fee rule.
///
/// This fee rule supports Ironwood, Orchard, Sapling, and transparent inputs of known
/// serialized size. Returns an error if a transparent input's size is unknown.
///
/// This fee rule may slightly overestimate fees in case where the user is attempting
/// to spend a large number of transparent inputs. This is intentional and is relied
/// on for the correctness of transaction construction algorithms in the
/// `zcash_client_backend` crate.
///
/// [`FeeRule`]: crate::transaction::fees::FeeRule
/// [ZIP 317]: https://zips.z.cash/zip-0317
#[derive(Clone, Debug)]
pub struct FeeRule {
    schedule: Schedule,
    grace_actions: usize,
    p2pkh_standard_output_size: usize,
}

/// The parameters of a [`FeeRule`] that can depend on the height at which a transaction is
/// expected to be mined.
#[derive(Clone, Debug)]
enum Schedule {
    /// The [ZIP 317] schedule: the marginal fee of [`marginal_fee`], and
    /// [`P2PKH_STANDARD_INPUT_SIZE`] legacy input bytes per action before NU8 and
    /// [`REVISION_3_INPUT_BYTES_PER_ACTION`] from NU8.
    ///
    /// [ZIP 317]: https://zips.z.cash/zip-0317
    Standard,
    /// [`PRIORITY_FEE_MULTIPLIER`] times the marginal fee of [`Schedule::Standard`], and the
    /// legacy input bytes per action of that schedule.
    Priority,
    /// Values that do not depend on the height, from [`FeeRule::non_standard`].
    #[cfg(feature = "non-standard-fees")]
    Fixed {
        marginal_fee: Zatoshis,
        legacy_input_bytes_per_action: usize,
    },
}

impl FeeRule {
    /// The standard [ZIP 317] rule: the marginal fee in effect at the height a transaction is
    /// expected to be mined ([`marginal_fee`]), with the standard grace actions, a
    /// height-dependent legacy input-byte denominator, and the standard P2PKH output size.
    ///
    /// [ZIP 317]: https://zips.z.cash/zip-0317
    pub fn standard() -> Self {
        Self {
            schedule: Schedule::Standard,
            grace_actions: GRACE_ACTIONS,
            p2pkh_standard_output_size: P2PKH_STANDARD_OUTPUT_SIZE,
        }
    }

    /// The priority rule: the fee of a transaction is [`PRIORITY_FEE_MULTIPLIER`] times the fee
    /// of [`FeeRule::standard`] for the same transaction at the same height.
    ///
    /// A transaction that pays this fee is distinguishable from the transactions that pay the
    /// [ZIP 317] conventional fee.
    ///
    /// [ZIP 317]: https://zips.z.cash/zip-0317
    pub fn priority() -> Self {
        Self {
            schedule: Schedule::Priority,
            grace_actions: GRACE_ACTIONS,
            p2pkh_standard_output_size: P2PKH_STANDARD_OUTPUT_SIZE,
        }
    }

    /// Construct a new FeeRule instance with the specified parameter values.
    ///
    /// From NU8, PQ bytes count at one fifth the weight of legacy bytes; the supplied
    /// input denominator remains fixed at every height instead of switching to 160.
    ///
    /// Using this fee rule with
    /// ```text
    /// marginal_fee < marginal_fee(params, target_height) || grace_actions < 2
    ///     || p2pkh_standard_input_size > FeeRule::standard()
    ///         .legacy_input_bytes_per_action(params, target_height)
    ///     || p2pkh_standard_output_size > P2PKH_STANDARD_OUTPUT_SIZE
    /// ```
    /// violates ZIP 317, and might cause transactions built with it to fail.
    ///
    /// Returns `None` if either `p2pkh_standard_input_size` or `p2pkh_standard_output_size` are
    /// zero.
    #[cfg(feature = "non-standard-fees")]
    pub fn non_standard(
        marginal_fee: Zatoshis,
        grace_actions: usize,
        p2pkh_standard_input_size: usize,
        p2pkh_standard_output_size: usize,
    ) -> Option<Self> {
        if p2pkh_standard_input_size == 0 || p2pkh_standard_output_size == 0 {
            None
        } else {
            Some(Self {
                schedule: Schedule::Fixed {
                    marginal_fee,
                    legacy_input_bytes_per_action: p2pkh_standard_input_size,
                },
                grace_actions,
                p2pkh_standard_output_size,
            })
        }
    }

    /// Returns the marginal fee this rule charges a transaction expected to be mined at
    /// `target_height`.
    pub fn marginal_fee<P: consensus::Parameters>(
        &self,
        params: &P,
        target_height: BlockHeight,
    ) -> Zatoshis {
        match self.schedule {
            Schedule::Standard => marginal_fee(params, target_height),
            // Cannot overflow: the product is at most `MARGINAL_FEE * PRIORITY_FEE_MULTIPLIER`,
            // which is far below `MAX_MONEY`.
            Schedule::Priority => (marginal_fee(params, target_height) * PRIORITY_FEE_MULTIPLIER)
                .expect("MARGINAL_FEE * PRIORITY_FEE_MULTIPLIER is below MAX_MONEY"),
            #[cfg(feature = "non-standard-fees")]
            Schedule::Fixed { marginal_fee, .. } => marginal_fee,
        }
    }
    /// Returns the ZIP 317 number of grace actions
    pub fn grace_actions(&self) -> usize {
        self.grace_actions
    }

    /// Returns the number of legacy transparent input bytes that this rule charges as one
    /// logical action, for a transaction expected to be mined at `target_height`.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `params`: the consensus parameters of the network.
    /// - `target_height`: the height at which the transaction is expected to be mined.
    ///
    /// Outputs: for the standard rule and the priority rule, [`P2PKH_STANDARD_INPUT_SIZE`]
    /// before the NU8 activation height and [`REVISION_3_INPUT_BYTES_PER_ACTION`] from it; for
    /// a rule from `FeeRule::non_standard` (with the `non-standard-fees` feature), its
    /// `p2pkh_standard_input_size` at every height.
    ///
    /// Side effects: None.
    pub fn legacy_input_bytes_per_action<P: consensus::Parameters>(
        &self,
        params: &P,
        target_height: BlockHeight,
    ) -> usize {
        match self.schedule {
            Schedule::Standard | Schedule::Priority
                if revision_3_applies(params, target_height) =>
            {
                REVISION_3_INPUT_BYTES_PER_ACTION
            }
            Schedule::Standard | Schedule::Priority => P2PKH_STANDARD_INPUT_SIZE,
            #[cfg(feature = "non-standard-fees")]
            Schedule::Fixed {
                legacy_input_bytes_per_action,
                ..
            } => legacy_input_bytes_per_action,
        }
    }
    /// Returns the ZIP 317 standard P2PKH output size
    pub fn p2pkh_standard_output_size(&self) -> usize {
        self.p2pkh_standard_output_size
    }
}

/// Errors that can occur in ZIP 317 fee computation
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeeError {
    /// An overflow or underflow of amount computation occurred.
    Balance(BalanceError),
    /// The fee calculation received transparent inputs of unknown serialized size. Examples
    /// are an input that spends a P2SH output with an unknown redeem script, and a PQ input
    /// with a body other than a single-key body.
    ///
    /// The variant holds the outpoint of each such input.
    UnknownInputSizes(Vec<OutPoint>),
    /// Serialized sizes or logical action counts overflowed the platform's count type.
    SizeOverflow,
}

impl From<BalanceError> for FeeError {
    fn from(err: BalanceError) -> Self {
        FeeError::Balance(err)
    }
}

impl core::fmt::Display for FeeError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match &self {
            FeeError::Balance(e) => write!(
                f,
                "A balance calculation violated amount validity bounds: {e}."
            ),
            FeeError::UnknownInputSizes(_) => {
                write!(
                    f,
                    "Only transparent inputs of known serialized size are supported."
                )
            }
            FeeError::SizeOverflow => write!(f, "Transparent size or action count overflowed."),
        }
    }
}

impl super::FeeRule for FeeRule {
    type Error = FeeError;

    fn fee_required<P: consensus::Parameters>(
        &self,
        params: &P,
        target_height: BlockHeight,
        transparent_input_sizes: impl IntoIterator<Item = transparent::InputSize>,
        transparent_output_sizes: impl IntoIterator<Item = usize>,
        sapling_input_count: usize,
        sapling_output_count: usize,
        orchard_action_count: usize,
        ironwood_action_count: usize,
    ) -> Result<Zatoshis, Self::Error> {
        let mut legacy_bytes: usize = 0;
        let mut pq_bytes: usize = 0;
        let mut unknown_size_outpoints = vec![];
        for sz in transparent_input_sizes.into_iter() {
            match sz {
                transparent::InputSize::Legacy(s) => {
                    legacy_bytes = legacy_bytes.checked_add(s).ok_or(FeeError::SizeOverflow)?;
                }
                transparent::InputSize::Pq(s) => {
                    pq_bytes = pq_bytes.checked_add(s).ok_or(FeeError::SizeOverflow)?;
                }
                transparent::InputSize::Unknown(outpoint) => {
                    unknown_size_outpoints.push(outpoint.clone());
                }
            }
        }

        if !unknown_size_outpoints.is_empty() {
            return Err(FeeError::UnknownInputSizes(unknown_size_outpoints));
        }

        let t_out_total_size = transparent_output_sizes
            .into_iter()
            .try_fold(0usize, |sum, size| {
                sum.checked_add(size).ok_or(FeeError::SizeOverflow)
            })?;

        let ceildiv = |num: usize, den: usize| num.div_ceil(den);

        let legacy_bytes_per_action = self.legacy_input_bytes_per_action(params, target_height);
        let input_actions = if revision_3_applies(params, target_height) {
            // With legacy bytes `T`, PQ bytes `P`, and `D` legacy bytes per action, the input
            // actions are ceiling((T + P / 5) / D) = ceiling((5T + P) / 5D): one division, so
            // the legacy and PQ contributions round once. The operands are `usize` values
            // widened to `u128`, so the products and the sum cannot overflow.
            let wide = |n: usize| u128::try_from(n).map_err(|_| FeeError::SizeOverflow);
            let numerator =
                wide(legacy_bytes)? * PQ_INPUT_BYTES_PER_LEGACY_INPUT_BYTE + wide(pq_bytes)?;
            let denominator = wide(legacy_bytes_per_action)? * PQ_INPUT_BYTES_PER_LEGACY_INPUT_BYTE;
            usize::try_from(numerator.div_ceil(denominator)).map_err(|_| FeeError::SizeOverflow)?
        } else {
            ceildiv(
                legacy_bytes
                    .checked_add(pq_bytes)
                    .ok_or(FeeError::SizeOverflow)?,
                legacy_bytes_per_action,
            )
        };
        let logical_actions = max(
            input_actions,
            ceildiv(t_out_total_size, self.p2pkh_standard_output_size),
        )
        .checked_add(max(sapling_input_count, sapling_output_count))
        .and_then(|v| v.checked_add(orchard_action_count))
        .and_then(|v| v.checked_add(ironwood_action_count))
        .ok_or(FeeError::SizeOverflow)?;

        (self.marginal_fee(params, target_height) * max(self.grace_actions, logical_actions))
            .ok_or_else(|| BalanceError::Overflow.into())
    }
}

#[cfg(test)]
mod tests {
    // The tests pin the deprecated pre-Revision-2 constants themselves.
    #![allow(deprecated)]

    use alloc::{vec, vec::Vec};
    use core::iter;

    use proptest::prelude::*;
    use zcash_protocol::{
        consensus::{
            BlockHeight, MAIN_NETWORK, NetworkUpgrade, Parameters, TEST_NETWORK,
            testing::arb_block_height,
        },
        local_consensus::LocalNetwork,
        value::{BalanceError, Zatoshis},
    };

    use super::{
        FeeRule, GRACE_ACTIONS, MAINNET_FEE_REDUCTION_HEIGHT, MARGINAL_FEE, MINIMUM_FEE,
        PRIORITY_FEE_MULTIPLIER, REVISION_2_MARGINAL_FEE, TESTNET_FEE_REDUCTION_HEIGHT,
        marginal_fee, minimum_fee, revision_2_height,
    };
    use crate::transaction::fees::{FeeRule as _, transparent::InputSize};

    #[cfg(feature = "non-standard-fees")]
    use super::{P2PKH_STANDARD_INPUT_SIZE, P2PKH_STANDARD_OUTPUT_SIZE};
    use crate::transaction::fees::transparent::testing::SINGLE_KEY_INPUT_BYTES;

    /// The regtest NU7 activation height used by the schedule tests.
    const REGTEST_NU7_HEIGHT: BlockHeight = BlockHeight::from_u32(10);

    /// A regtest network on which every upgrade through NU7 activates at `nu7`, or on which no
    /// upgrade activates if `nu7` is `None`.
    fn regtest(nu7: Option<BlockHeight>) -> LocalNetwork {
        nu7.map_or(LocalNetwork::new(&[]), |height| {
            LocalNetwork::new(&[(NetworkUpgrade::Nu7, height)])
        })
        .expect("at most one step is in activation order")
    }

    /// Returns the regtest network on which NU7 activates at [`REGTEST_NU7_HEIGHT`] and NU8 at
    /// `nu8`.
    fn regtest_with_nu8(nu8: BlockHeight) -> LocalNetwork {
        regtest(Some(REGTEST_NU7_HEIGHT))
            .activating_through(NetworkUpgrade::Nu8, nu8)
            .expect("NU8 activates after NU7")
    }

    #[test]
    fn revision_3_input_weights_and_activation() {
        let nu8 = BlockHeight::from_u32(20);
        let params = regtest_with_nu8(nu8);
        let rule = FeeRule::standard();
        let actions = |height, inputs: Vec<InputSize>| {
            rule.fee_required(&params, height, inputs, [], 0, 0, 0, 0)
                .unwrap()
                .into_u64()
                / 1_000
        };
        assert_eq!(rule.legacy_input_bytes_per_action(&params, nu8 - 1), 150);
        assert_eq!(rule.legacy_input_bytes_per_action(&params, nu8), 160);
        assert_eq!(
            actions(nu8, vec![InputSize::Pq(SINGLE_KEY_INPUT_BYTES)]),
            10
        );
        assert_eq!(actions(nu8, vec![InputSize::Pq(15_806)]), 20);
        assert_eq!(
            actions(nu8, vec![InputSize::Legacy(179), InputSize::Pq(1_505)]),
            3
        );
        assert_eq!(
            actions(nu8, vec![InputSize::Legacy(179), InputSize::Pq(1_506)]),
            4
        );
        assert_eq!(actions(nu8 - 1, vec![InputSize::Legacy(150); 16]), 16);
        assert_eq!(actions(nu8, vec![InputSize::Legacy(150); 16]), 15);
        assert_eq!(actions(nu8, vec![InputSize::Legacy(151); 16]), 16);
        assert_eq!(actions(nu8, vec![InputSize::Legacy(151); 18]), 17);
        assert_eq!(
            rule.fee_required(
                &params,
                nu8,
                [InputSize::Legacy(usize::MAX), InputSize::Legacy(1)],
                [],
                0,
                0,
                0,
                0,
            ),
            Err(super::FeeError::SizeOverflow)
        );
        // Weighting the legacy bytes cannot overflow; the fee for this many actions can.
        assert_eq!(
            rule.fee_required(
                &params,
                nu8,
                [InputSize::Legacy(usize::MAX / 5 + 1)],
                [],
                0,
                0,
                0,
                0,
            ),
            Err(super::FeeError::Balance(BalanceError::Overflow))
        );
    }

    #[test]
    fn revision_3_activates_at_the_testnet_nu8_height() {
        let nu8 = TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap();
        let rule = FeeRule::standard();
        for (height, bytes_per_action) in [(nu8 - 1, 150), (nu8, 160), (nu8 + 1, 160)] {
            assert_eq!(
                rule.legacy_input_bytes_per_action(&TEST_NETWORK, height),
                bytes_per_action
            );
        }
        // NU8 has no Mainnet activation height yet; Revision 3 applies from it once it has one.
        let mainnet_height = MAIN_NETWORK
            .activation_height(NetworkUpgrade::Nu8)
            .unwrap_or(BlockHeight::from_u32(u32::MAX));
        assert_eq!(
            rule.legacy_input_bytes_per_action(&MAIN_NETWORK, mainnet_height - 1),
            150
        );
    }

    proptest! {
        /// The standard rule charges ceiling((5T + P) / 800) input actions from NU8, and
        /// ceiling((T + P) / 150) before it, for `T` legacy and `P` PQ input bytes.
        #[test]
        fn input_actions_weight_pq_bytes_from_nu8(
            legacy_bytes in 0usize..10_000_000,
            pq_bytes in 0usize..10_000_000,
        ) {
            let nu8 = BlockHeight::from_u32(20);
            let params = regtest_with_nu8(nu8);
            let inputs = [InputSize::Legacy(legacy_bytes), InputSize::Pq(pq_bytes)];
            let fee = |height| {
                FeeRule::standard()
                    .fee_required(&params, height, inputs.clone(), [], 0, 0, 0, 0)
                    .unwrap()
            };
            let expected = |actions: usize| {
                (REVISION_2_MARGINAL_FEE * actions.max(GRACE_ACTIONS)).unwrap()
            };
            prop_assert_eq!(
                fee(nu8),
                expected((5 * legacy_bytes + pq_bytes).div_ceil(5 * 160))
            );
            prop_assert_eq!(
                fee(nu8 - 1),
                expected((legacy_bytes + pq_bytes).div_ceil(150))
            );
        }
    }

    /// The bound on each transparent byte count of [`priority_fee_is_a_multiple_of_the_standard_fee`];
    /// greater than the size of a block.
    const MAX_ARB_TRANSPARENT_BYTES: usize = 10_000_000;

    /// The bound on each shielded count of [`priority_fee_is_a_multiple_of_the_standard_fee`];
    /// greater than the count that fits in a block.
    const MAX_ARB_SHIELDED_COUNT: usize = 100_000;

    proptest! {
        /// The fee of the priority rule is [`PRIORITY_FEE_MULTIPLIER`] times the fee of the
        /// standard rule, for the same transaction at the same height.
        #[test]
        fn priority_fee_is_a_multiple_of_the_standard_fee(
            height in arb_block_height(),
            legacy_input_bytes in 0..MAX_ARB_TRANSPARENT_BYTES,
            pq_input_bytes in 0..MAX_ARB_TRANSPARENT_BYTES,
            output_bytes in 0..MAX_ARB_TRANSPARENT_BYTES,
            sapling_input_count in 0..MAX_ARB_SHIELDED_COUNT,
            sapling_output_count in 0..MAX_ARB_SHIELDED_COUNT,
            orchard_action_count in 0..MAX_ARB_SHIELDED_COUNT,
            ironwood_action_count in 0..MAX_ARB_SHIELDED_COUNT,
        ) {
            let fee = |rule: FeeRule| {
                rule.fee_required(
                    &TEST_NETWORK,
                    height,
                    [
                        InputSize::Legacy(legacy_input_bytes),
                        InputSize::Pq(pq_input_bytes),
                    ],
                    [output_bytes],
                    sapling_input_count,
                    sapling_output_count,
                    orchard_action_count,
                    ironwood_action_count,
                )
                .unwrap()
            };
            let exp_fee = (fee(FeeRule::standard()) * PRIORITY_FEE_MULTIPLIER).unwrap();

            let priority_fee = fee(FeeRule::priority());

            prop_assert_eq!(priority_fee, exp_fee);
        }
    }

    /// From Revision 2, the priority fee of a transaction of [`GRACE_ACTIONS`] logical actions is
    /// the upper end of the range of fees that [ZIP 2009] gives as influencing inclusion.
    ///
    /// [ZIP 2009]: https://zips.z.cash/zip-2009
    #[test]
    fn minimum_priority_fee_is_the_fee_at_the_weight_ratio_cap() {
        /// The upper end of the "2,000 - 20,000" range of ZIP 2009, in zatoshis.
        const EXP_FEE: Zatoshis = Zatoshis::const_from_u64(20_000);

        let fee = fee_at(
            &FeeRule::priority(),
            &MAIN_NETWORK,
            MAINNET_FEE_REDUCTION_HEIGHT,
            GRACE_ACTIONS,
        );

        assert_eq!(fee, EXP_FEE);
    }

    #[test]
    #[cfg(feature = "non-standard-fees")]
    fn non_standard_denominator_stays_fixed_across_nu8() {
        let nu8 = BlockHeight::from_u32(20);
        let params = regtest_with_nu8(nu8);
        let rule = FeeRule::non_standard(
            REVISION_2_MARGINAL_FEE,
            GRACE_ACTIONS,
            P2PKH_STANDARD_INPUT_SIZE,
            P2PKH_STANDARD_OUTPUT_SIZE,
        )
        .unwrap();
        assert_eq!(rule.legacy_input_bytes_per_action(&params, nu8), 150);
        assert_eq!(
            rule.fee_required(
                &params,
                nu8,
                [InputSize::Pq(SINGLE_KEY_INPUT_BYTES)],
                [],
                0,
                0,
                0,
                0
            )
            .unwrap()
            .into_u64(),
            11_000
        );

        // A denominator near `usize::MAX` does not overflow the weighted division.
        let wide_rule = FeeRule::non_standard(
            REVISION_2_MARGINAL_FEE,
            GRACE_ACTIONS,
            usize::MAX,
            P2PKH_STANDARD_OUTPUT_SIZE,
        )
        .unwrap();
        assert_eq!(
            wide_rule.fee_required(
                &params,
                nu8,
                [InputSize::Pq(SINGLE_KEY_INPUT_BYTES)],
                [],
                0,
                0,
                0,
                0
            ),
            Ok((REVISION_2_MARGINAL_FEE * GRACE_ACTIONS).unwrap())
        );
    }

    fn fee_for(orchard_action_count: usize, ironwood_action_count: usize) -> Zatoshis {
        FeeRule::standard()
            .fee_required(
                &MAIN_NETWORK,
                BlockHeight::from_u32(1_000_000),
                iter::empty::<InputSize>(),
                iter::empty::<usize>(),
                0,
                0,
                orchard_action_count,
                ironwood_action_count,
            )
            .unwrap()
    }

    /// The fee `rule` charges a transaction of `orchard_action_count` Orchard actions and nothing
    /// else, expected to be mined at `height`.
    fn fee_at<P: Parameters>(
        rule: &FeeRule,
        params: &P,
        height: BlockHeight,
        orchard_action_count: usize,
    ) -> Zatoshis {
        rule.fee_required(
            params,
            height,
            iter::empty::<InputSize>(),
            iter::empty::<usize>(),
            0,
            0,
            orchard_action_count,
            0,
        )
        .unwrap()
    }

    /// Asserts the marginal fee at `height`, and that the minimum fee follows it.
    fn assert_fees_at<P: Parameters>(params: &P, height: BlockHeight, expected: Zatoshis) {
        assert_eq!(marginal_fee(params, height), expected);
        assert_eq!(
            minimum_fee(params, height),
            (expected * GRACE_ACTIONS).unwrap()
        );
    }

    #[test]
    fn ironwood_actions_charged_marginal_fee() {
        // Five Ironwood actions exceed the grace allowance, so each is charged the
        // marginal fee.
        assert_eq!(fee_for(0, 5), (MARGINAL_FEE * 5usize).unwrap());
    }

    #[test]
    fn ironwood_actions_combine_with_orchard() {
        // Orchard and Ironwood actions are summed into the logical action count.
        assert_eq!(fee_for(2, 3), (MARGINAL_FEE * 5usize).unwrap());
    }

    #[test]
    fn marginal_fee_per_network() {
        let below = |h: BlockHeight| h - 1;

        assert_eq!(
            revision_2_height(&MAIN_NETWORK),
            Some(MAINNET_FEE_REDUCTION_HEIGHT)
        );
        assert_fees_at(
            &MAIN_NETWORK,
            below(MAINNET_FEE_REDUCTION_HEIGHT),
            MARGINAL_FEE,
        );
        assert_fees_at(
            &MAIN_NETWORK,
            MAINNET_FEE_REDUCTION_HEIGHT,
            REVISION_2_MARGINAL_FEE,
        );

        assert_eq!(
            revision_2_height(&TEST_NETWORK),
            Some(TESTNET_FEE_REDUCTION_HEIGHT)
        );
        assert_eq!(
            TEST_NETWORK.activation_height(NetworkUpgrade::Nu7),
            Some(TESTNET_FEE_REDUCTION_HEIGHT)
        );
        assert_fees_at(
            &TEST_NETWORK,
            below(TESTNET_FEE_REDUCTION_HEIGHT),
            MARGINAL_FEE,
        );
        assert_fees_at(
            &TEST_NETWORK,
            TESTNET_FEE_REDUCTION_HEIGHT,
            REVISION_2_MARGINAL_FEE,
        );

        let with_nu7 = regtest(Some(REGTEST_NU7_HEIGHT));
        assert_eq!(revision_2_height(&with_nu7), Some(REGTEST_NU7_HEIGHT));
        assert_fees_at(&with_nu7, below(REGTEST_NU7_HEIGHT), MARGINAL_FEE);
        assert_fees_at(&with_nu7, REGTEST_NU7_HEIGHT, REVISION_2_MARGINAL_FEE);

        let without_nu7 = regtest(None);
        assert_eq!(revision_2_height(&without_nu7), None);
        assert_fees_at(&without_nu7, BlockHeight::from_u32(u32::MAX), MARGINAL_FEE);

        // The pre-Revision 2 constants keep their values.
        assert_eq!(MARGINAL_FEE, Zatoshis::const_from_u64(5_000));
        assert_eq!(MINIMUM_FEE, Zatoshis::const_from_u64(10_000));
    }

    #[test]
    fn standard_rule_follows_schedule_and_fixed_rule_does_not() {
        let rule = FeeRule::standard();
        let before = MAINNET_FEE_REDUCTION_HEIGHT - 1;
        let from = MAINNET_FEE_REDUCTION_HEIGHT;

        // A transaction of exactly `GRACE_ACTIONS` logical actions pays the minimum fee.
        assert_eq!(
            fee_at(&rule, &MAIN_NETWORK, before, GRACE_ACTIONS),
            minimum_fee(&MAIN_NETWORK, before)
        );
        assert_eq!(
            fee_at(&rule, &MAIN_NETWORK, from, GRACE_ACTIONS),
            minimum_fee(&MAIN_NETWORK, from)
        );
        assert_eq!(
            rule.marginal_fee(&MAIN_NETWORK, from),
            REVISION_2_MARGINAL_FEE
        );

        #[cfg(feature = "non-standard-fees")]
        {
            let fixed = FeeRule::non_standard(
                MARGINAL_FEE,
                GRACE_ACTIONS,
                P2PKH_STANDARD_INPUT_SIZE,
                P2PKH_STANDARD_OUTPUT_SIZE,
            )
            .unwrap();
            assert_eq!(fixed.marginal_fee(&MAIN_NETWORK, from), MARGINAL_FEE);
            assert_eq!(
                fee_at(&fixed, &MAIN_NETWORK, from, GRACE_ACTIONS),
                (MARGINAL_FEE * GRACE_ACTIONS).unwrap()
            );
        }
    }
}
