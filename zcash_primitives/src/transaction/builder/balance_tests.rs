//! Tests of the values that a transaction can move, where the sum of the values is outside the range
//! of a [`ZatBalance`].
//!
//! [`ZatBalance`]: zcash_protocol::value::ZatBalance

use alloc::vec::Vec;
use core::convert::Infallible;

use proptest::prelude::*;
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use sapling::{PaymentAddress, testing::arb_payment_address};
use transparent::builder::TransparentSigningSet;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::{BalanceError, MAX_MONEY, Zatoshis},
};

use super::{
    BuildConfig, Builder, BundlePadding, DeferredPcztBuilder, Error, tests::nu6_3_test_network,
};
use crate::transaction::fees::zip317;

/// The largest value of a note, which is also the distance of each bound of a [`ZatBalance`] from
/// zero.
///
/// [`ZatBalance`]: zcash_protocol::value::ZatBalance
pub(super) const MAX_VALUE: Zatoshis = Zatoshis::const_from_u64(MAX_MONEY);

/// The smallest value that, added to [`MAX_VALUE`], gives a sum outside the range.
const ONE_ZATOSHI: Zatoshis = Zatoshis::const_from_u64(1);

/// Returns a network, and a height at which the Sapling pool accepts value.
fn network() -> (LocalNetwork, BlockHeight) {
    let params = nu6_3_test_network();
    let height = params
        .activation_height(NetworkUpgrade::Nu6_3)
        .expect("the network activates NU6.3");
    (params, height)
}

/// The results of the additions of outputs to a builder, in the order of the additions.
type Additions = Vec<Result<(), Error<Infallible>>>;

/// Returns a builder to which this function tried to add an output of each value, and the result
/// of each addition.
fn ordinary(
    recipient: PaymentAddress,
    values: &[Zatoshis],
) -> (Builder<LocalNetwork, ()>, Additions) {
    let (params, height) = network();
    let build_config = BuildConfig::Standard {
        sapling_anchor: Some(sapling::Anchor::empty_tree()),
        orchard_anchor: None,
        ironwood_anchor: None,
        orchard_padding: BundlePadding::DEFAULT,
        ironwood_padding: BundlePadding::DEFAULT,
    };
    let mut builder = Builder::new(params, height, build_config);
    let additions = values
        .iter()
        .map(|value| builder.add_sapling_output(None, recipient, *value, MemoBytes::empty()))
        .collect();
    (builder, additions)
}

/// Returns a deferred builder to which this function tried to add an output of each value, and the
/// result of each addition.
fn deferred(
    recipient: PaymentAddress,
    values: &[Zatoshis],
) -> (DeferredPcztBuilder<LocalNetwork>, Additions) {
    let (params, height) = network();
    let padding = BundlePadding::DEFAULT;
    let mut builder =
        DeferredPcztBuilder::new::<Infallible>(params, height, padding, padding).unwrap();
    let additions = values
        .iter()
        .map(|value| builder.add_sapling_output(None, recipient, *value, MemoBytes::empty()))
        .collect();
    (builder, additions)
}

/// Fails unless the Sapling bundle builder accepted exactly the first `exp_accepted` outputs, and
/// refused each other one because of its value.
fn check_additions(additions: &Additions, exp_accepted: usize) -> Result<(), TestCaseError> {
    let (accepted, refused) = additions.split_at(exp_accepted);
    prop_assert!(accepted.iter().all(|result| result.is_ok()));
    prop_assert!(refused.iter().all(|result| matches!(
        result,
        Err(Error::SaplingBuild(sapling::builder::Error::InvalidAmount))
    )));
    Ok(())
}

/// Fails unless the builders accept exactly the first `exp_accepted` of the outputs with these
/// values, and unless each method that builds a transaction then refuses the accepted outputs
/// because their sum is outside the range.
fn check_balance_error(
    recipient: PaymentAddress,
    values: &[Zatoshis],
    exp_accepted: usize,
) -> Result<(), TestCaseError> {
    let fee_rule = zip317::FeeRule::standard();
    let (to_build, build_additions) = ordinary(recipient, values);
    let (to_pczt, pczt_additions) = ordinary(recipient, values);
    let (to_defer, deferred_additions) = deferred(recipient, values);

    let build_result =
        to_build.mock_build(&TransparentSigningSet::new(), &[], &[], UnwrapErr(SysRng));
    let pczt_result = to_pczt.build_for_pczt(UnwrapErr(SysRng), &fee_rule);
    let deferred_result = to_defer.build_for_pczt(UnwrapErr(SysRng), &fee_rule);

    for additions in [build_additions, pczt_additions, deferred_additions] {
        check_additions(&additions, exp_accepted)?;
    }
    for error in [build_result.err(), pczt_result.err(), deferred_result.err()] {
        prop_assert!(
            matches!(error, Some(Error::Balance(BalanceError::Underflow))),
            "{:?}",
            error
        );
    }
    Ok(())
}

proptest! {
    /// The Sapling bundle builder accepts both outputs, because their sum fits an `i64`.
    #[test]
    fn sapling_outputs_whose_sum_is_out_of_range_are_a_balance_error(
        recipient in arb_payment_address(),
    ) {
        let values = [MAX_VALUE, ONE_ZATOSHI];
        let exp_accepted = values.len();

        check_balance_error(recipient, &values, exp_accepted)?;
    }
}

proptest! {
    // Each case adds thousands of outputs.
    #![proptest_config(ProptestConfig::with_cases(1))]

    /// The Sapling bundle builder refuses the last output. The value balance of outputs is negative,
    /// and with the last output it would be less than the least `i64`. The outputs before it are
    /// still a part of the transaction.
    #[test]
    fn a_refused_sapling_output_does_not_make_the_builder_panic(
        recipient in arb_payment_address(),
    ) {
        let exp_accepted = usize::try_from(i64::MIN.unsigned_abs() / MAX_MONEY).unwrap();
        let values = vec![MAX_VALUE; exp_accepted + 1];

        check_balance_error(recipient, &values, exp_accepted)?;
    }
}
