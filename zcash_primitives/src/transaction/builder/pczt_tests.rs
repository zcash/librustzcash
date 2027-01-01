//! Tests of the PCZTs that [`Builder`] and [`DeferredPcztBuilder`] build.

use core::convert::Infallible;

use sapling::builder::Padding;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters, ZIP212_GRACE_PERIOD},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};

use crate::transaction::{
    TxVersion,
    builder::{
        ActionBundleForm, BuildConfig, Builder, BundleForms, BundlePadding, DeferredPcztBuilder,
        PcztParts,
        tests::{nu6_3_test_network, nu8_test_network},
    },
    fees::{FeeRule, fixed, transparent::InputSize, zip317},
};

#[cfg(feature = "transparent-inputs")]
use transparent::{
    address::TransparentAddress,
    builder::TransparentSigningSet,
    bundle::{OutPoint, TxOut},
};

mod fees;
mod padding;
mod pool_balances;
mod side_conditions;
#[cfg(feature = "transparent-inputs")]
mod transparent_inputs;
mod versions;

/// A shielded note's value, transferred in full under the zero-fee fixture.
const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);

/// The largest number of Sapling spends or outputs that the tests pad a bundle to.
const MAX_SAPLING_PADDING: u8 = 16;

/// The actions of a bundle with one spend and one output, under [`BundlePadding::DEFAULT`].
const TRANSFER_ACTIONS: usize = 2;

/// The largest number of actions that the tests pad a required bundle to.
const MAX_REQUIRED_ACTIONS: u8 = 8;

fn fee_rule() -> fixed::FeeRule {
    fixed::FeeRule::non_standard(Zatoshis::ZERO)
}

/// A network on which NU7 activates at the NU8 activation height of [`nu8_test_network`], and
/// NU8 activates [`ZIP212_GRACE_PERIOD`] blocks later, together with its NU8 activation height.
fn network() -> (LocalNetwork, BlockHeight) {
    let nu7 = nu8_test_network()
        .activation_height(NetworkUpgrade::Nu8)
        .expect("the NU8 test network activates NU8");
    let nu8 = nu7 + ZIP212_GRACE_PERIOD;
    let params = nu6_3_test_network()
        .activating_through(NetworkUpgrade::Nu7, nu7)
        .and_then(|network| network.activating_through(NetworkUpgrade::Nu8, nu8))
        .expect("the activation heights are in activation order");
    (params, nu8)
}

fn ordinary(version: TxVersion) -> Builder<LocalNetwork, ()> {
    let (params, height) = network();
    let mut builder = Builder::new(
        params,
        height,
        BuildConfig::Standard {
            sapling_anchor: Some(sapling::Anchor::empty_tree()),
            orchard_anchor: Some(orchard::Anchor::empty_tree()),
            ironwood_anchor: Some(orchard::Anchor::empty_tree()),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder.propose_version::<Infallible>(version).unwrap();
    builder
}

fn deferred(version: TxVersion) -> DeferredPcztBuilder<LocalNetwork> {
    deferred_with_padding(version, BundlePadding::DEFAULT, BundlePadding::DEFAULT)
}

fn deferred_with_padding(
    version: TxVersion,
    orchard_padding: BundlePadding,
    ironwood_padding: BundlePadding,
) -> DeferredPcztBuilder<LocalNetwork> {
    let (params, height) = network();
    let mut builder =
        DeferredPcztBuilder::new::<Infallible>(params, height, orchard_padding, ironwood_padding)
            .unwrap();
    builder.propose_version::<Infallible>(version).unwrap();
    builder
}

fn deferred_with_sapling_padding(
    version: TxVersion,
    padding: Padding,
) -> DeferredPcztBuilder<LocalNetwork> {
    let action_form = ActionBundleForm::DEFAULT;
    deferred_with_forms(version, BundleForms::new(padding, action_form, action_form))
}

fn deferred_with_forms(
    version: TxVersion,
    forms: BundleForms,
) -> DeferredPcztBuilder<LocalNetwork> {
    let (params, height) = network();
    let mut builder =
        DeferredPcztBuilder::new_with_forms::<Infallible>(params, height, forms).unwrap();
    builder.propose_version::<Infallible>(version).unwrap();
    builder
}

/// Returns the ZIP 317 fee of a transaction with only these shielded spends, outputs and actions.
fn shielded_fee(
    sapling_spends: usize,
    sapling_outputs: usize,
    orchard_actions: usize,
    ironwood_actions: usize,
) -> Zatoshis {
    let (params, height) = network();
    let transparent_input_sizes: [InputSize; 0] = [];
    let transparent_output_sizes: [usize; 0] = [];
    zip317::FeeRule::standard()
        .fee_required(
            &params,
            height,
            transparent_input_sizes,
            transparent_output_sizes,
            sapling_spends,
            sapling_outputs,
            orchard_actions,
            ironwood_actions,
        )
        .unwrap()
}

/// Returns the numbers of Orchard and Ironwood actions of the PCZT.
fn action_counts(parts: &PcztParts<LocalNetwork>) -> (usize, usize) {
    let orchard_actions = parts.orchard.as_ref().map_or(0, |b| b.actions().len());
    let ironwood_actions = parts.ironwood.as_ref().map_or(0, |b| b.actions().len());
    (orchard_actions, ironwood_actions)
}

#[cfg(feature = "transparent-inputs")]
fn with_input(
    mut builder: Builder<LocalNetwork, ()>,
    prevout: OutPoint,
    value: Zatoshis,
) -> Builder<LocalNetwork, ()> {
    let mut keys = TransparentSigningSet::new();
    let pubkey = keys.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
    builder
        .add_transparent_p2pkh_input(
            pubkey,
            prevout,
            TxOut::new(
                value,
                TransparentAddress::from_pubkey(&pubkey).script().into(),
            ),
        )
        .unwrap();
    builder
}
