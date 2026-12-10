use transparent::bundle::pq;
use zcash_protocol::{
    consensus::{BlockHeight, MAIN_NETWORK},
    value::Zatoshis,
};

use super::{BuildConfig, Builder, BundlePadding};
use crate::transaction::fees::zip317;

#[cfg(feature = "transparent-inputs")]
use {
    crate::transaction::fees::transparent::pq_tests::SINGLE_KEY_INPUT_ACTIONS,
    transparent::{builder::PqInputInfo, bundle::OutPoint},
    zcash_script::{opcode::push_value::LargeValue, pq::OP_CHECKPQSIG, script},
};

/// The height of fee fixtures, before the ZIP 2009 fee reduction.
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

#[test]
#[cfg(feature = "transparent-inputs")]
fn get_fee_counts_unsigned_pq_inputs() {
    let mut body = alloc::vec::Vec::from(&LargeValue::PushdataBytelength(
        alloc::vec![0; 40].try_into().unwrap(),
    ));
    body.push(OP_CHECKPQSIG);
    let coin = pq::Output::new(
        Zatoshis::ZERO,
        pq::Scheme::BONSAI,
        pq::Commitment::from_body(&body),
    );
    let mut builder = builder();
    builder
        .transparent_builder
        .add_pq_input(PqInputInfo::from_parts(OutPoint::fake(), coin, script::Code(body)).unwrap());
    assert_eq!(
        builder.get_fee(&zip317::FeeRule::standard()).unwrap(),
        (zip317::marginal_fee(&MAIN_NETWORK, TARGET_HEIGHT) * SINGLE_KEY_INPUT_ACTIONS).unwrap()
    );
}
