//! Test logic involving a single shielded pool.
//!
//! Generalised for sharing across the Sapling and Orchard implementations.

use core::num::NonZeroU32;

use proptest::{proptest, test_runner::Config as ProptestConfig};
use transparent::address::testing::arb_transparent_addr;
use zcash_client_backend::data_api::{
    WalletRead, WalletWrite,
    anchor_retention::AnchorRetentionInterval,
    chain::{ChainState, error::Error},
    testing::{
        AddressType,
        pool::{InputTrust, ShieldedPoolTester, dsl::TestDsl},
        sapling::SaplingPoolTester,
    },
};
use zcash_protocol::{
    consensus::{NetworkUpgrade, Parameters},
    value::{COIN, Zatoshis},
};

use crate::{
    SAPLING_TABLES_PREFIX,
    error::SqliteClientError,
    testing::{BlockCache, db::TestDbFactory},
};

#[cfg(feature = "transparent-inputs")]
use rusqlite::named_params;
#[cfg(feature = "orchard")]
use {
    crate::ORCHARD_TABLES_PREFIX,
    zcash_client_backend::data_api::testing::orchard::OrchardPoolTester,
    zcash_protocol::ShieldedPool,
};

pub(crate) trait ShieldedPoolPersistence {
    const TABLES_PREFIX: &'static str;
}

impl ShieldedPoolPersistence for SaplingPoolTester {
    const TABLES_PREFIX: &'static str = SAPLING_TABLES_PREFIX;
}

#[cfg(feature = "orchard")]
impl ShieldedPoolPersistence for OrchardPoolTester {
    const TABLES_PREFIX: &'static str = ORCHARD_TABLES_PREFIX;
}

pub(crate) fn received_outputs_exclude_outputs_to_outside_recipients<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::received_outputs_exclude_outputs_to_outside_recipients::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn send_single_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_single_step_proposed_transfer::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn send_max_to_pq_p2sh_only_address() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::send_max_to_pq_p2sh_only_address(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn proposal_to_pq_p2sh_receiver_survives_encoding() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::proposal_to_pq_p2sh_receiver_survives_encoding(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn pay_p2pkh_and_pq_p2sh_together() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::pay_p2pkh_and_pq_p2sh_together(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn pay_pq_p2sh_only_address() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::pay_pq_p2sh_only_address(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(all(feature = "orchard", feature = "pczt-tests"))]
pub(crate) fn pczt_pays_pq_p2sh_receiver() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::pczt_pays_pq_p2sh_receiver(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn proposal_to_pq_p2sh_only_address_is_unsupported() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::proposal_to_pq_p2sh_only_address_is_unsupported(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn create_to_address_respects_recipient_expiry<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::create_to_address_respects_recipient_expiry::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn create_proposed_transactions_uses_nu7_default_expiry<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::create_proposed_transactions_uses_nu7_default_expiry::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "pczt-tests")]
pub(crate) fn create_pczt_uses_nu7_default_expiry<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::create_pczt_uses_nu7_default_expiry::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn proposal_fee_is_fixed_at_its_target_height_across_fee_reduction<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::proposal_fee_is_fixed_at_its_target_height_across_fee_reduction::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn dust_threshold_follows_marginal_fee_at_target_height<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::dust_threshold_follows_marginal_fee_at_target_height::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn canonical_crossing_fee_follows_marginal_fee_at_target_height() {
    zcash_client_backend::data_api::testing::pool::canonical_crossing_fee_follows_marginal_fee_at_target_height(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn scan_full_block_detects_outputs<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::scan_full_block_detects_outputs::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn spend_max_spendable_single_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_max_spendable_single_step_proposed_transfer::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn spend_everything_single_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_everything_single_step_proposed_transfer::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn send_max_spends_inputs_across_pools<
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::send_max_spends_inputs_across_pools::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn transfer_grows_across_pools_at_a_dust_shortfall<
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::transfer_grows_across_pools_at_a_dust_shortfall::<
        P0,
        P1,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(feature = "orchard")]
pub(crate) fn transfer_fails_across_pools_at_a_dust_shortfall<
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::transfer_fails_across_pools_at_a_dust_shortfall::<
        P0,
        P1,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn send_max_fee_overflow_is_an_error<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_fee_overflow_is_an_error::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(not(feature = "transparent-inputs"))]
pub(crate) fn send_max_to_tex_fails_without_transparent_inputs<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_to_tex_fails_without_transparent_inputs::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn send_max_spendable_to_transparent<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_spendable_to_transparent::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn fails_to_send_max_to_transparent_with_memo<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::fails_to_send_max_spendable_to_transparent_with_memo::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(not(feature = "orchard"))]
pub(crate) fn send_max_delivers_via_sapling_when_orchard_is_unavailable<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_delivers_via_sapling_when_orchard_is_unavailable::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(not(feature = "orchard"))]
pub(crate) fn send_max_to_orchard_only_ua_fails_without_orchard<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_to_orchard_only_ua_fails_without_orchard::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn send_max_fails_when_balance_is_consumed_by_fees<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_fails_when_balance_is_consumed_by_fees::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

// Registered for Orchard only: a Sapling wallet needs about 5,200 notes to exceed the block size.
#[cfg(feature = "orchard")]
pub(crate) fn send_max_exceeding_the_block_size_limit_is_an_error<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_exceeding_the_block_size_limit_is_an_error::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn send_max_proposal_fails_when_unconfirmed_funds_present<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_everything_proposal_fails_when_unconfirmed_funds_present::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn insufficient_funds_counts_transparent_inputs<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::insufficient_funds_counts_transparent_inputs::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn spend_everything_multi_step_many_notes_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_everything_multi_step_many_notes_proposed_transfer::<
        T,
        _,
    >(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn spend_everything_multi_step_with_marginal_notes_proposed_transfer<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::spend_everything_multi_step_with_marginal_notes_proposed_transfer::<
        T,
        _,
    >(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn spend_everything_multi_step_single_note_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_everything_multi_step_single_note_proposed_transfer::<
        T,
        _,
    >(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn send_with_multiple_change_outputs<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_with_multiple_change_outputs::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn send_multi_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_multi_step_proposed_transfer::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
        |e, _, expected_bad_index| {
            matches!(
                e,
                crate::error::SqliteClientError::ReachedGapLimit(_, bad_index)
                if bad_index == &expected_bad_index)
        },
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn expired_shielded_funded_tex_transfer_releases_its_ephemeral_address<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::expired_shielded_funded_tex_transfer_releases_its_ephemeral_address::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn absence_observed_on_a_discarded_chain_does_not_release_an_ephemeral_address<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::absence_observed_on_a_discarded_chain_does_not_release_an_ephemeral_address::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn spend_all_funds_single_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_all_funds_single_step_proposed_transfer::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn spend_all_funds_multi_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_all_funds_multi_step_proposed_transfer::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn proposal_fails_if_not_all_ephemeral_outputs_consumed<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::proposal_fails_if_not_all_ephemeral_outputs_consumed::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn create_to_address_fails_on_incorrect_usk<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::create_to_address_fails_on_incorrect_usk::<T, _>(
        TestDbFactory::default(),
    )
}

pub(crate) fn proposal_fails_with_no_blocks<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::proposal_fails_with_no_blocks::<T, _>(
        TestDbFactory::default(),
    )
}

pub(crate) fn spend_fails_on_unverified_notes<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_fails_on_unverified_notes::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn ovk_policy_prevents_recovery_from_chain<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::ovk_policy_prevents_recovery_from_chain::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn spend_succeeds_to_t_addr_zero_change<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_succeeds_to_t_addr_zero_change::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn z_to_t_account_detection<T: ShieldedPoolTester>() {
    // Each case builds two wallet databases and creates a shielded spend.
    proptest! {
        ProptestConfig::with_cases(2),
        |(recipient in arb_transparent_addr(), amount in COIN..2 * COIN)| {
            let amount = Zatoshis::from_u64(amount).unwrap();
            zcash_client_backend::data_api::testing::pool::z_to_t_account_detection::<T, _>(
                TestDbFactory::default(),
                BlockCache::new(),
                recipient,
                amount,
            );
        }
    }
}

pub(crate) fn change_note_spends_succeed<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::change_note_spends_succeed::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn account_deletion<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::account_deletion::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn account_deletion_with_internal_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::account_deletion_with_internal_transfer::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn account_rename<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::account_rename::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn external_address_change_spends_detected_in_restore_from_seed<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::external_address_change_spends_detected_in_restore_from_seed::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[allow(dead_code)]
pub(crate) fn zip317_spend<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::zip317_spend::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool<T: ShieldedPoolTester>(
    to_pool: zcash_protocol::ShieldedPool,
) {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
        to_pool,
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_consolidates_source_addresses<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_consolidates_source_addresses::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_threshold_and_dust<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_threshold_and_dust::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_counts_locked_and_unconfirmed<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_counts_locked_and_unconfirmed::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_input_cap<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_input_cap::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_rejects_foreign_source<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_rejects_foreign_source::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(all(feature = "transparent-inputs", feature = "orchard"))]
pub(crate) fn shield_transparent_to_pool_without_receiver_fails() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_without_receiver_fails(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(all(feature = "transparent-inputs", feature = "orchard"))]
pub(crate) fn shield_transparent_to_pool_follows_ironwood_activation<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_follows_ironwood_activation::<T, _, _>(
        TestDbFactory::default,
        BlockCache::new,
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_follows_nu8_activation() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_follows_nu8_activation(
        TestDbFactory::default,
        BlockCache::new,
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_checks_inputs_selected_after_read<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_checks_inputs_selected_after_read::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_checks_everything_against_spent_inputs<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_checks_everything_against_spent_inputs::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_counts_immature_coinbase<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_counts_immature_coinbase::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_drains_input_cap_across_addresses<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_drains_input_cap_across_addresses::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_sums_funds_left_across_addresses<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_sums_funds_left_across_addresses::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_one_address_per_transaction<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_one_address_per_transaction::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_from_internal_and_ephemeral_addresses<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_from_internal_and_ephemeral_addresses::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_reads_source_list_as_set<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_reads_source_list_as_set::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_matches_model<T: ShieldedPoolTester>(
    config: ProptestConfig,
) {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_matches_model::<T, _, _>(
        TestDbFactory::default,
        BlockCache::new,
        config,
    )
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn shield_transparent_to_pool_via_pczt<T: ShieldedPoolTester>(
    to_pool: zcash_protocol::ShieldedPool,
) {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_via_pczt::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
        to_pool,
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_with_custom_fee_rule<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_with_custom_fee_rule::<
        T,
        _,
        _,
    >(TestDbFactory::default, BlockCache::new)
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_ignores_fee_rule_dust<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_ignores_fee_rule_dust::<
        T,
        _,
        _,
    >(TestDbFactory::default, BlockCache::new)
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_refuses_uneconomic_note<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_refuses_uneconomic_note::<
        T,
        _,
        _,
    >(TestDbFactory::default, BlockCache::new)
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_everything_reports_unselectable_funds<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_everything_reports_unselectable_funds::<
        T,
        _,
        _,
    >(TestDbFactory::default, BlockCache::new)
}

// FIXME: This requires fixes to the test framework.
#[allow(dead_code)]
pub(crate) fn birthday_in_anchor_shard<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::birthday_in_anchor_shard::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn checkpoint_gaps<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::checkpoint_gaps::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

/// Runs the deep-scan retention check at the ZIP 318 interval and at a short configured one, so
/// that the wallet is shown to retain exactly the grid it was configured with rather than a
/// hard-coded 144-block one.
pub(crate) fn anchor_checkpoints_retained_across_deep_scan<T: ShieldedPoolTester>() {
    for interval in [
        AnchorRetentionInterval::ZIP_318,
        AnchorRetentionInterval::custom(NonZeroU32::new(12).expect("nonzero")),
    ] {
        zcash_client_backend::data_api::testing::pool::anchor_checkpoints_retained_across_deep_scan::<
            T,
            _,
        >(TestDbFactory::default(), BlockCache::new(), interval)
    }
}

pub(crate) fn oldest_note_is_selected_first<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::oldest_note_is_selected_first::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

/// Runs the empty-boundary retention check at a short interval, so a handful of filler blocks
/// crosses two boundaries.
#[cfg(feature = "orchard")]
pub(crate) fn empty_boundary_blocks_are_checkpointed_and_retained<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::empty_boundary_blocks_are_checkpointed_and_retained::<
        T,
        _,
    >(
        TestDbFactory::default(),
        BlockCache::new(),
        AnchorRetentionInterval::custom(NonZeroU32::new(7).expect("nonzero")),
    )
}

/// Runs the below-window retention check at a short interval, so a handful of filler blocks
/// crosses two boundaries.
#[cfg(feature = "orchard")]
pub(crate) fn retained_boundaries_below_window_are_usable_anchors<T: ShieldedPoolTester>(
    scan_order: zcash_client_backend::data_api::testing::pool::BoundaryScanOrder,
) {
    zcash_client_backend::data_api::testing::pool::retained_boundaries_below_window_are_usable_anchors::<
        T,
        _,
    >(
        TestDbFactory::default(),
        BlockCache::new(),
        AnchorRetentionInterval::custom(NonZeroU32::new(7).expect("nonzero")),
        scan_order,
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn canonical_crossing_is_bucketed_and_unpadded() {
    zcash_client_backend::data_api::testing::pool::canonical_crossing_is_bucketed_and_unpadded(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn canonical_crossing_builds_at_empty_boundary_block() {
    zcash_client_backend::data_api::testing::pool::canonical_crossing_builds_at_empty_boundary_block(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

/// Deletes every checkpoint record at `height`, simulating a wallet that scanned past NU6.3
/// activation before boundary checkpointing was repaired and so is permanently missing the
/// boundary.
#[cfg(feature = "orchard")]
pub(crate) fn canonical_crossing_abandoned_without_anchor_checkpoint() {
    zcash_client_backend::data_api::testing::pool::canonical_crossing_abandoned_without_anchor_checkpoint(
        TestDbFactory::default(),
        BlockCache::new(),
        |st, height| {
            let conn = st.wallet().conn();
            for table in [
                "sapling_tree_checkpoints",
                "orchard_tree_checkpoints",
                "ironwood_tree_checkpoints",
                "sapling_tree_retained_checkpoints",
                "orchard_tree_retained_checkpoints",
                "ironwood_tree_retained_checkpoints",
            ] {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE checkpoint_id = :height"),
                    rusqlite::named_params![":height": u32::from(height)],
                )
                .expect("checkpoint records can be deleted");
            }
        },
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn canonical_crossing_prefers_single_note() {
    zcash_client_backend::data_api::testing::pool::canonical_crossing_prefers_single_note(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn multi_note_crossing_is_not_bucketed() {
    zcash_client_backend::data_api::testing::pool::multi_note_crossing_is_not_bucketed(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn self_migration_keeps_spending_orchard() {
    zcash_client_backend::data_api::testing::pool::self_migration_keeps_spending_orchard(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn pool_crossing_required<P0: ShieldedPoolTester, P1: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::pool_crossing_required::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn fully_funded_fully_private<P0: ShieldedPoolTester, P1: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::fully_funded_fully_private::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
pub(crate) fn fully_funded_send_to_t<P0: ShieldedPoolTester, P1: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::fully_funded_send_to_t::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn multi_pool_checkpoint<P0: ShieldedPoolTester, P1: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::multi_pool_checkpoint::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn multi_pool_checkpoints_with_pruning<
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::multi_pool_checkpoints_with_pruning::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn valid_chain_states<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::valid_chain_states::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

// FIXME: This requires fixes to the test framework.
#[allow(dead_code)]
pub(crate) fn invalid_chain_cache_disconnected<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::invalid_chain_cache_disconnected::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn data_db_truncation<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::data_db_truncation::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn truncate_to_chain_state<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::truncate_to_chain_state::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn truncate_to_chain_state_below_birthday<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::truncate_to_chain_state_below_birthday::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn truncate_to_chain_state_after_reorg_below_birthday<T: ShieldedPoolTester>() {
    for new_commitments in [1, 2] {
        zcash_client_backend::data_api::testing::pool::truncate_to_chain_state_after_reorg_below_birthday::<T, _>(
            TestDbFactory::default(),
            BlockCache::new(),
            new_commitments,
        )
    }
}

pub(crate) fn truncate_to_chain_state_above_scanned<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::truncate_to_chain_state_above_scanned::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

/// Regression test: a note-commitment-tree error encountered while inserting the chain-state
/// frontier during `truncate_to_chain_state` must surface as
/// [`SqliteClientError::TruncateCommitmentTree`], carrying the affected shielded pool and the
/// target height, rather than as the bare `CommitmentTree` variant (which reported only an opaque
/// tree-node address).
///
/// The error is forced by replaying the same pruned scenario as
/// [`truncate_to_chain_state_above_scanned`] (where the target-height checkpoint has been pruned,
/// so `truncate_to_chain_state` reaches `insert_frontier`) but feeding it a *foreign* frontier:
/// one captured from a second wallet that scanned the same number of blocks with different note
/// values, so it has the same tree shape but conflicting node hashes.
pub(crate) fn truncate_to_chain_state_commitment_tree_error<T: ShieldedPoolTester>() {
    // `zcash_client_backend::data_api::ll::wallet::PRUNING_DEPTH` is crate-private; mirror it
    // here. Scanning this far past the captured height guarantees its checkpoint is pruned.
    const PRUNING_DEPTH: u32 = 100;

    // Wallet A: scan blocks to populate the note commitment tree, capture a consistent chain
    // state, then scan well past the pruning depth so that the captured height's checkpoint is
    // pruned (forcing `truncate_to_chain_state` down the `insert_frontier` path).
    let mut wallet_a =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<T>();
    let activation = wallet_a
        .network()
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();
    // The first block pays wallet A's own account: with a witnessed note below the capture
    // height, the pruned checkpoint cannot be recovered from by emptying the tree, forcing
    // `truncate_to_chain_state` down the `insert_frontier` path this test exercises.
    let account_fvk_a = T::test_account_fvk(&wallet_a);
    let fvk_a = T::sk_to_fvk(&T::sk(&[1u8; 32]));
    let initial_blocks = 8u32;
    wallet_a.generate_next_block(
        &account_fvk_a,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(10_000),
    );
    for _ in 1..initial_blocks {
        wallet_a.generate_next_block(
            &fvk_a,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
    }
    wallet_a.scan_cached_blocks(activation, initial_blocks as usize);

    let capture_height = activation + initial_blocks - 1;
    let captured = wallet_a
        .latest_cached_block()
        .expect("should have cached blocks")
        .chain_state()
        .clone();
    assert_eq!(captured.block_height(), capture_height);

    let extra_blocks = PRUNING_DEPTH + 10;
    for _ in 0..extra_blocks {
        wallet_a.generate_next_block(
            &fvk_a,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5_000),
        );
    }
    wallet_a.scan_cached_blocks(capture_height + 1, extra_blocks as usize);

    // Wallet B: identical structure but different note values, so its frontier at the same height
    // has the same shape with conflicting node hashes.
    let mut wallet_b =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<T>();
    let fvk_b = T::sk_to_fvk(&T::sk(&[2u8; 32]));
    for _ in 0..initial_blocks {
        wallet_b.generate_next_block(
            &fvk_b,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(7_000),
        );
    }
    wallet_b.scan_cached_blocks(activation, initial_blocks as usize);
    let foreign = wallet_b
        .latest_cached_block()
        .expect("should have cached blocks")
        .chain_state()
        .clone();
    assert_eq!(foreign.block_height(), capture_height);

    // Claim wallet A's captured height/hash, but substitute wallet B's frontier for pool `T`.
    // Neither wallet holds Ironwood notes, so the Ironwood tree is empty in either case.
    #[cfg(feature = "orchard")]
    let ironwood_initial_tree = incrementalmerkletree::frontier::Frontier::empty();
    #[cfg(feature = "orchard")]
    let bad_chain_state = match T::SHIELDED_PROTOCOL {
        ShieldedPool::Sapling => ChainState::new(
            capture_height,
            captured.block_hash(),
            foreign.final_sapling_tree().clone(),
            captured.final_orchard_tree().clone(),
            ironwood_initial_tree,
        ),
        ShieldedPool::Orchard => ChainState::new(
            capture_height,
            captured.block_hash(),
            captured.final_sapling_tree().clone(),
            foreign.final_orchard_tree().clone(),
            ironwood_initial_tree,
        ),
        ShieldedPool::Ironwood => ChainState::new(
            capture_height,
            captured.block_hash(),
            captured.final_sapling_tree().clone(),
            captured.final_orchard_tree().clone(),
            foreign.final_ironwood_tree().clone(),
        ),
    };
    #[cfg(not(feature = "orchard"))]
    let bad_chain_state = ChainState::new(
        capture_height,
        captured.block_hash(),
        foreign.final_sapling_tree().clone(),
    );

    match wallet_a
        .wallet_mut()
        .truncate_to_chain_state(bad_chain_state)
    {
        Err(SqliteClientError::TruncateCommitmentTree { pool, height, .. }) => {
            assert_eq!(pool, T::SHIELDED_PROTOCOL);
            assert_eq!(height, capture_height);
        }
        other => panic!("expected TruncateCommitmentTree error, got {other:?}"),
    }
}

/// A note commitment tree conflict encountered while storing scanned blocks via `put_blocks` is a
/// chain-continuity failure: the batch, or the `from_state` it extends, disagrees with tree state
/// the wallet already holds, so a sync loop must rewind and re-fetch rather than abort. The
/// failure is reported at the first block of the batch, and nothing from the batch is persisted.
///
/// The conflict is forced by scanning a contiguous range of wallet A's blocks but supplying a
/// `from_state` whose frontier was captured from a second wallet that scanned the same number of
/// blocks with different note values: the chain state has the same tree shape (so it passes
/// `put_blocks`' sequentiality checks) but conflicting node hashes, so `insert_frontier` inside
/// `put_blocks` fails.
pub(crate) fn put_blocks_commitment_tree_conflict_is_a_continuity_error<T: ShieldedPoolTester>() {
    // Wallet A: scan an initial range of blocks and capture its (consistent) chain state at the
    // last scanned height.
    let mut wallet_a =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<T>();
    let activation = wallet_a
        .network()
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();
    let fvk_a = T::sk_to_fvk(&T::sk(&[1u8; 32]));
    let initial_blocks = 8u32;
    for _ in 0..initial_blocks {
        wallet_a.generate_next_block(
            &fvk_a,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
    }
    wallet_a.scan_cached_blocks(activation, initial_blocks as usize);

    let from_height = activation + initial_blocks;
    let captured = wallet_a
        .latest_cached_block()
        .expect("should have cached blocks")
        .chain_state()
        .clone();
    assert_eq!(captured.block_height(), from_height - 1);

    // Generate (but do not scan) a further range of wallet A's blocks; these will be scanned with
    // the conflicting `from_state` below.
    let scan_blocks = 3u32;
    for _ in 0..scan_blocks {
        wallet_a.generate_next_block(
            &fvk_a,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5_000),
        );
    }

    // Wallet B: identical structure but different note values, so its frontier at the same height
    // has the same shape with conflicting node hashes.
    let mut wallet_b =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<T>();
    let fvk_b = T::sk_to_fvk(&T::sk(&[2u8; 32]));
    for _ in 0..initial_blocks {
        wallet_b.generate_next_block(
            &fvk_b,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(7_000),
        );
    }
    wallet_b.scan_cached_blocks(activation, initial_blocks as usize);
    let foreign = wallet_b
        .latest_cached_block()
        .expect("should have cached blocks")
        .chain_state()
        .clone();
    assert_eq!(foreign.block_height(), from_height - 1);

    // Build a `from_state` claiming wallet A's last-scanned height/hash, but substituting wallet
    // B's frontier for pool `T`.
    // Neither wallet holds Ironwood notes, so the Ironwood tree is empty in either case.
    #[cfg(feature = "orchard")]
    let ironwood_initial_tree = incrementalmerkletree::frontier::Frontier::empty();
    #[cfg(feature = "orchard")]
    let bad_from_state = match T::SHIELDED_PROTOCOL {
        ShieldedPool::Sapling => ChainState::new(
            from_height - 1,
            captured.block_hash(),
            foreign.final_sapling_tree().clone(),
            captured.final_orchard_tree().clone(),
            ironwood_initial_tree,
        ),
        ShieldedPool::Orchard => ChainState::new(
            from_height - 1,
            captured.block_hash(),
            captured.final_sapling_tree().clone(),
            foreign.final_orchard_tree().clone(),
            ironwood_initial_tree,
        ),
        ShieldedPool::Ironwood => ChainState::new(
            from_height - 1,
            captured.block_hash(),
            captured.final_sapling_tree().clone(),
            captured.final_orchard_tree().clone(),
            foreign.final_ironwood_tree().clone(),
        ),
    };
    #[cfg(not(feature = "orchard"))]
    let bad_from_state = ChainState::new(
        from_height - 1,
        captured.block_hash(),
        foreign.final_sapling_tree().clone(),
    );

    match wallet_a.try_scan_cached_blocks_with_state(
        from_height,
        &bad_from_state,
        scan_blocks as usize,
    ) {
        Err(Error::Scan(err)) if err.is_continuity_error() => {
            assert_eq!(err.at_height(), from_height);
        }
        other => panic!("expected a continuity error, got {other:?}"),
    }

    // Nothing from the rejected batch was persisted.
    assert_eq!(
        wallet_a
            .wallet()
            .block_max_scanned()
            .unwrap()
            .map(|meta| meta.block_height()),
        Some(from_height - 1)
    );
}

pub(crate) fn rewind_to_chain_state_deep<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::rewind_to_chain_state_deep::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn rewind_to_chain_state_shallow<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::rewind_to_chain_state_shallow::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn rewind_after_non_contiguous_scan<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::rewind_after_non_contiguous_scan::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn b_note_stable_across_rewind_below_birthday<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::b_note_stable_across_rewind_below_birthday::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn completed_shard_note_spendable_across_older_birthday_import<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::completed_shard_note_spendable_across_older_birthday_import::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn open_shard_note_spendable_across_older_birthday_import<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::open_shard_note_spendable_across_older_birthday_import::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn completed_shard_note_spendable_after_rewind_once_window_rescanned<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::completed_shard_note_spendable_after_rewind_once_window_rescanned::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn stabilized_note_rewind_above_shard_end<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::stabilized_note_rewind_above_shard_end::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn stabilized_note_rewind_un_mines_shard_completion<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::stabilized_note_rewind_un_mines_shard_completion::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn note_in_recently_completed_shard_spendable_once_confirmed<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::note_in_recently_completed_shard_spendable_once_confirmed::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn stabilized_note_spendable_across_small_tip_advance<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::stabilized_note_spendable_across_small_tip_advance::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn anchor_is_policy_depth_state_or_absent<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::anchor_is_policy_depth_state_or_absent::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn completed_shard_note_spendable_after_scanning_anchor_window<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::completed_shard_note_spendable_after_scanning_anchor_window::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn spendable_balance_agrees_with_note_selection<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spendable_balance_agrees_with_note_selection::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn shard_completeness_derives_from_scan_queue<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shard_completeness_derives_from_scan_queue::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn open_shard_note_spendable_across_commitment_free_stretch<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::open_shard_note_spendable_across_commitment_free_stretch::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn completed_shard_note_spendable_with_unscanned_gap_below_it<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::completed_shard_note_spendable_with_unscanned_gap_below_it::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn stabilized_note_settled_height_invalidated_by_reorg<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::stabilized_note_settled_height_invalidated_by_reorg::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn reorg_to_checkpoint<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::reorg_to_checkpoint::<T, _, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn scan_cached_blocks_allows_blocks_out_of_order<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::scan_cached_blocks_allows_blocks_out_of_order::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn scan_cached_blocks_finds_received_notes<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::scan_cached_blocks_finds_received_notes::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

// TODO: This test can probably be entirely removed, as the following test duplicates it entirely.
pub(crate) fn scan_cached_blocks_finds_change_notes<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::scan_cached_blocks_finds_change_notes::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn scan_cached_blocks_detects_spends_out_of_order<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::scan_cached_blocks_detects_spends_out_of_order::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn metadata_queries_exclude_unwanted_notes<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::metadata_queries_exclude_unwanted_notes::<T, _, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "pczt-tests")]
pub(crate) fn pczt_single_step<P0: ShieldedPoolTester, P1: ShieldedPoolTester>(
    pin_expiry_above_target: Option<u32>,
) {
    zcash_client_backend::data_api::testing::pool::pczt_single_step::<P0, P1, _>(
        TestDbFactory::default(),
        BlockCache::new(),
        pin_expiry_above_target,
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn wallet_recovery_computes_fees<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::wallet_recovery_computes_fees::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
        |db, txid| {
            db.db_mut().conn.execute(
                "UPDATE transactions
                 SET fee = NULL
                 WHERE txid = :txid",
                named_params! {
                     ":txid": txid.as_ref(),
                },
            )?;
            Ok(())
        },
    )
}

pub(crate) fn can_spend_inputs_by_confirmations_policy<T: ShieldedPoolTester>() {
    for trust in [
        InputTrust::Internal,
        InputTrust::ExternalUntrusted,
        InputTrust::ExternalTrusted,
    ] {
        zcash_client_backend::data_api::testing::pool::zip_315_confirmations_test_steps::<T>(
            TestDbFactory::default(),
            BlockCache::new(),
            trust,
        );
    }
}

pub(crate) fn receive_two_notes_with_same_value<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::receive_two_notes_with_same_value::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn immature_coinbase_outputs_are_excluded_from_note_selection<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::immature_coinbase_outputs_are_excluded_from_note_selection::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn coinbase_only_filtering<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::coinbase_only_filtering::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_shielding_coinbase_succeeds<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::propose_shielding_coinbase_succeeds::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn proposal_without_confirmations_policy_builds<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::proposal_without_confirmations_policy_builds::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new());
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_shielding_coinbase_transparent_recipient_rejected<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::propose_shielding_coinbase_transparent_recipient_rejected::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_shielding_coinbase_with_memo_succeeds<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::propose_shielding_coinbase_with_memo_succeeds::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new());
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_shielding_coinbase_with_limit_truncates_inputs<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::propose_shielding_coinbase_with_limit_truncates_inputs::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_shielding_coinbase_with_zero_limit_insufficient_funds<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::propose_shielding_coinbase_with_zero_limit_insufficient_funds::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_and_build_shielding_coinbase_succeeds<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::propose_and_build_shielding_coinbase_succeeds::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new());
}

#[cfg(all(
    feature = "orchard",
    feature = "pczt-tests",
    feature = "transparent-inputs"
))]
pub(crate) fn shielding_coinbase_to_orchard_receiver_delivers_via_ironwood() {
    zcash_client_backend::data_api::testing::pool::shielding_coinbase_to_orchard_receiver_delivers_via_ironwood(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(feature = "orchard")]
pub(crate) fn orchard_to_ironwood_payment_reports_net_value_delta() {
    zcash_client_backend::data_api::testing::pool::orchard_to_ironwood_payment_reports_net_value_delta(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(feature = "orchard")]
pub(crate) fn orchard_to_ironwood_self_migration_reports_fee_only_delta() {
    zcash_client_backend::data_api::testing::pool::orchard_to_ironwood_self_migration_reports_fee_only_delta(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(feature = "orchard")]
pub(crate) fn propose_v5_payment_to_orchard_receiver_is_rejected() {
    zcash_client_backend::data_api::testing::pool::propose_v5_payment_to_orchard_receiver_is_rejected(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "orchard", feature = "pczt-tests"))]
pub(crate) fn create_pczt_supports_ironwood_output() {
    zcash_client_backend::data_api::testing::pool::create_pczt_supports_ironwood_output(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(feature = "orchard")]
pub(crate) fn proposal_records_and_serializes_proposed_version() {
    zcash_client_backend::data_api::testing::pool::proposal_records_and_serializes_proposed_version(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

pub(crate) fn reorg_below_scanned_height_is_a_continuity_error<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::reorg_below_scanned_height_is_a_continuity_error::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn generated_notes_are_spent_by_their_nullifiers<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::generated_notes_are_spent_by_their_nullifiers::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}
