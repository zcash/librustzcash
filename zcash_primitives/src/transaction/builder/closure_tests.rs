//! Tests of the forms that the closure states of the value pools give the shielded bundles of a
//! transaction, and of the transactions that the builders refuse because of these states.

use alloc::string::ToString;
use core::convert::Infallible;

use proptest::prelude::*;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters, testing::arb_block_height},
    local_consensus::testing::arb_local_network,
    value::{ZatBalance, testing::arb_zat_balance},
};

use super::{Error, check_sapling_pool_deposit, tests::nu8_test_network};

/// An arbitrary height. The heights around the network upgrades of [`nu8_test_network`] are
/// frequent.
fn arb_target_height() -> impl Strategy<Value = BlockHeight> {
    prop_oneof![
        (0u32..20).prop_map(BlockHeight::from_u32),
        arb_block_height(),
    ]
}

proptest! {
    #[test]
    fn a_negative_sapling_balance_is_refused_exactly_from_nu8(
        params in prop_oneof![arb_local_network(), Just(nu8_test_network())],
        target_height in arb_target_height(),
        value_balance in arb_zat_balance(),
    ) {
        let exp_refused = (value_balance < ZatBalance::zero()
            && params.is_nu_active(NetworkUpgrade::Nu8, target_height))
        .then_some(value_balance);

        let result: Result<(), Error<Infallible>> =
            check_sapling_pool_deposit(&params, target_height, value_balance);
        let refused = match result {
            Ok(()) => None,
            Err(Error::SaplingPoolDeposit { value_balance }) => Some(value_balance),
            Err(e) => return Err(TestCaseError::fail(e.to_string())),
        };

        prop_assert_eq!(refused, exp_refused);
    }
}
