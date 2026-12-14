use transparent::bundle::pq;
use zcash_protocol::{
    consensus::{BlockHeight, MAIN_NETWORK},
    value::Zatoshis,
};

use super::{BuildConfig, Builder, BundlePadding};
use crate::transaction::fees::zip317;

#[cfg(feature = "transparent-inputs")]
use {
    crate::transaction::fees::transparent::pq_tests::{
        NU8_SINGLE_KEY_INPUT_ACTIONS, PRE_NU8_SINGLE_KEY_INPUT_ACTIONS,
    },
    transparent::{builder::PqInputInfo, bundle::OutPoint},
    zcash_protocol::consensus::{NetworkUpgrade, Parameters as _, TEST_NETWORK, TestNetwork},
    zcash_script::{opcode::push_value::LargeValue, pq::OP_CHECKPQSIG, script},
};

/// The height of fee fixtures, before the ZIP 2009 fee reduction and before NU8.
const TARGET_HEIGHT: BlockHeight = BlockHeight::from_u32(1);

fn builder() -> Builder<zcash_protocol::consensus::MainNetwork, ()> {
    Builder::new(
        MAIN_NETWORK,
        TARGET_HEIGHT,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
}

#[test]
fn get_fee_counts_pq_outputs() {
    let mut builder = builder();
    for _ in 0..3 {
        builder.transparent_builder.add_pq_output(pq::Output::new(
            Zatoshis::ZERO,
            pq::Scheme::BONSAI,
            pq::Commitment::from_bytes([0; pq::COMMITMENT_BYTES]),
        ));
    }
    // ceil(3 * 42 / 34) = 4 logical actions.
    assert_eq!(
        builder.get_fee(&zip317::FeeRule::standard()).unwrap(),
        (zip317::marginal_fee(&MAIN_NETWORK, TARGET_HEIGHT) * 4usize).unwrap()
    );
}

/// Returns an unsigned single-key PQ input whose signed form has the size of the ZIP 273
/// worked example.
#[cfg(feature = "transparent-inputs")]
fn single_key_pq_input() -> PqInputInfo<Zatoshis> {
    let mut body = alloc::vec::Vec::from(&LargeValue::PushdataBytelength(
        alloc::vec![0; 40].try_into().unwrap(),
    ));
    body.push(OP_CHECKPQSIG);
    let coin = pq::Output::new(
        Zatoshis::ZERO,
        pq::Scheme::BONSAI,
        pq::Commitment::from_body(&body),
    );
    PqInputInfo::from_parts(OutPoint::fake(), coin, script::Code(body)).unwrap()
}

#[test]
#[cfg(feature = "transparent-inputs")]
fn get_fee_counts_unsigned_pq_inputs_before_nu8() {
    let mut builder = builder();
    builder
        .transparent_builder
        .add_pq_input(single_key_pq_input());
    assert_eq!(
        builder.get_fee(&zip317::FeeRule::standard()).unwrap(),
        (zip317::marginal_fee(&MAIN_NETWORK, TARGET_HEIGHT) * PRE_NU8_SINGLE_KEY_INPUT_ACTIONS)
            .unwrap()
    );
}

#[test]
#[cfg(feature = "transparent-inputs")]
fn get_fee_weights_unsigned_pq_inputs_from_nu8() {
    let nu8 = TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap();
    let mut builder = Builder::<TestNetwork, ()>::new(
        TEST_NETWORK,
        nu8,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .transparent_builder
        .add_pq_input(single_key_pq_input());
    assert_eq!(
        builder.get_fee(&zip317::FeeRule::standard()).unwrap(),
        (zip317::marginal_fee(&TEST_NETWORK, nu8) * NU8_SINGLE_KEY_INPUT_ACTIONS).unwrap()
    );
}
