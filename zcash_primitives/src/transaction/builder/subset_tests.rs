use core::convert::Infallible;

use ::transparent::{address::TransparentAddress, builder::TransparentSigningSet};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters, TEST_NETWORK},
    local_consensus::LocalNetwork,
    value::{BalanceError, MAX_MONEY, ZatBalance, Zatoshis},
};

use crate::transaction::{
    TxVersion, coinbase,
    fees::{FeeRule, transparent::InputSize},
    zip248::{CoinbaseBundle, MAX_EXPIRY_HEIGHT},
};

use super::{
    Error, TransparentBuildConfig, TransparentBuilder, V7CoinbaseConfig, check_fee_balance,
};

#[cfg(any(feature = "sapling", feature = "orchard"))]
use {rand::rngs::SysRng, rand_core::UnwrapErr, zcash_protocol::memo::MemoBytes};

#[cfg(feature = "transparent-inputs")]
use {
    crate::transaction::zip248::BundleType,
    ::transparent::bundle::{OutPoint, TxOut},
};

#[cfg(feature = "sapling")]
use {
    super::{SaplingBuildConfig, SaplingBuilder},
    sapling::zip32::ExtendedSpendingKey,
};

#[cfg(all(feature = "sapling", feature = "circuits"))]
use sapling::prover::mock::{MockOutputProver, MockSpendProver};

#[cfg(feature = "orchard")]
use {
    super::{BundlePadding, DeferredPcztBuilder, OrchardBuildConfig, OrchardBuilder},
    orchard::keys::{FullViewingKey, Scope, SpendingKey},
};

const RECIPIENT: TransparentAddress = TransparentAddress::PublicKeyHash([7; 20]);

struct FixedFee(Zatoshis);

impl FeeRule for FixedFee {
    type Error = Infallible;

    fn fee_required<P: Parameters>(
        &self,
        _: &P,
        _: BlockHeight,
        _: impl IntoIterator<Item = InputSize>,
        _: impl IntoIterator<Item = usize>,
        _: usize,
        _: usize,
        _: usize,
        _: usize,
    ) -> Result<Zatoshis, Self::Error> {
        Ok(self.0)
    }
}

#[cfg(feature = "orchard")]
struct ExpectedOrchardActions {
    orchard: usize,
    ironwood: usize,
}

#[cfg(feature = "orchard")]
impl FeeRule for ExpectedOrchardActions {
    type Error = Infallible;

    fn fee_required<P: Parameters>(
        &self,
        _: &P,
        _: BlockHeight,
        _: impl IntoIterator<Item = InputSize>,
        _: impl IntoIterator<Item = usize>,
        _: usize,
        _: usize,
        orchard: usize,
        ironwood: usize,
    ) -> Result<Zatoshis, Self::Error> {
        assert_eq!((orchard, ironwood), (self.orchard, self.ironwood));
        Ok(Zatoshis::ZERO)
    }
}

fn params() -> LocalNetwork {
    LocalNetwork {
        overwinter: Some(1.into()),
        sapling: Some(2.into()),
        blossom: Some(3.into()),
        heartwood: Some(4.into()),
        canopy: Some(5.into()),
        nu5: Some(6.into()),
        nu6: Some(7.into()),
        nu6_1: Some(8.into()),
        nu6_2: Some(9.into()),
        nu6_3: Some(10.into()),
        nu7: None,
        nu8: Some(11.into()),
        #[cfg(zcash_unstable = "nutachyon")]
        nu_tachyon: None,
    }
}

#[test]
fn fee_accounting_checks_running_pool_balances_only_before_v7() {
    let max = ZatBalance::from(Zatoshis::const_from_u64(MAX_MONEY));
    let fee = Zatoshis::const_from_u64(1);
    let one = ZatBalance::from(fee);
    // Transparent + Sapling exceeds the legacy running bound before the
    // Ironwood debit cancels it. The ZIP 248 final balance is exactly zero.
    let balances = [max, one, ZatBalance::zero(), -max, ZatBalance::zero()];
    assert!(matches!(
        check_fee_balance::<Infallible>(TxVersion::V6, balances, fee),
        Err(Error::Balance(BalanceError::Overflow))
    ));
    check_fee_balance::<Infallible>(TxVersion::V7, balances, fee).unwrap();
}

#[test]
fn transparent_coinbase_without_circuits() {
    let height = TEST_NETWORK.activation_height(NetworkUpgrade::Nu5).unwrap();
    let mut builder =
        TransparentBuilder::new(TEST_NETWORK, height, TransparentBuildConfig::coinbase(None));
    builder
        .add_transparent_output(&RECIPIENT, Zatoshis::const_from_u64(1))
        .unwrap();
    let tx = builder
        .build(&TransparentSigningSet::new(), &FixedFee(Zatoshis::ZERO))
        .unwrap();
    let transparent = tx.transparent_bundle().unwrap();
    assert_eq!(tx.version(), TxVersion::V5);
    assert_eq!(tx.expiry_height(), height);
    assert!(coinbase::is_coinbase(&tx));
    assert_eq!(transparent.vout().len(), 1);
    assert!(tx.sapling_bundle().is_none());
}

#[test]
fn transparent_v7_coinbase_and_ordinary_expiry() {
    let params = params();
    let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
    let config = V7CoinbaseConfig::new(
        CoinbaseBundle::from_parts(height, Zatoshis::const_from_u64(1), vec![], vec![], None)
            .unwrap(),
        Zatoshis::ZERO,
    );
    let mut builder =
        TransparentBuilder::new(params, height, TransparentBuildConfig::v7_coinbase(config));
    builder
        .add_transparent_output(&RECIPIENT, Zatoshis::const_from_u64(1))
        .unwrap();
    let tx = builder
        .build(&TransparentSigningSet::new(), &FixedFee(Zatoshis::ZERO))
        .unwrap();
    assert_eq!(tx.version(), TxVersion::V7);
    assert_eq!(tx.expiry_height(), height);
    assert!(tx.coinbase_bundle().is_some());
    assert!(tx.transparent_bundle().unwrap().vin().is_empty());

    let mut ordinary = TransparentBuilder::new(params, height, TransparentBuildConfig::standard());
    ordinary
        .add_transparent_null_data_output::<Infallible>(&[1])
        .unwrap();
    let mut ordinary = ordinary.with_expiry_height((MAX_EXPIRY_HEIGHT + 1).into());
    assert!(matches!(
        ordinary.propose_version::<Infallible>(TxVersion::V7),
        Err(Error::InvalidExpiryHeight { .. })
    ));
    assert_eq!(
        ordinary
            .build_for_pczt(&FixedFee(Zatoshis::ZERO))
            .unwrap()
            .version(),
        TxVersion::V6,
    );
}

#[test]
#[cfg(zcash_unstable = "nutachyon")]
fn transparent_nutachyon_selects_the_configured_coinbase_format() {
    let height = BlockHeight::from_u32(12);
    let params = LocalNetwork {
        nu_tachyon: Some(height),
        ..params()
    };
    let mut legacy =
        TransparentBuilder::new(params, height, TransparentBuildConfig::coinbase(None));
    legacy
        .add_transparent_output(&RECIPIENT, Zatoshis::const_from_u64(1))
        .unwrap();
    assert_eq!(
        legacy
            .build(&TransparentSigningSet::new(), &FixedFee(Zatoshis::ZERO))
            .unwrap()
            .version(),
        TxVersion::V6,
    );

    let ordinary = TransparentBuilder::new(params, height, TransparentBuildConfig::standard());
    assert_eq!(
        ordinary
            .build_for_pczt(&FixedFee(Zatoshis::ZERO))
            .unwrap()
            .version(),
        TxVersion::V7,
    );
}

#[test]
#[cfg(feature = "transparent-inputs")]
fn transparent_only_signs_v7_inputs() {
    let params = params();
    let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
    let mut builder = TransparentBuilder::new(params, height, TransparentBuildConfig::standard());
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    let mut signing_set = TransparentSigningSet::new();
    let pubkey = signing_set.add_key(secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap());
    let input = Zatoshis::const_from_u64(10);
    let output = Zatoshis::const_from_u64(8);
    let prevout = TxOut::new(
        input,
        TransparentAddress::from_pubkey(&pubkey).script().into(),
    );
    builder
        .add_transparent_p2pkh_input(pubkey, OutPoint::new([1; 32], 0), prevout)
        .unwrap();
    builder.add_transparent_output(&RECIPIENT, output).unwrap();
    let fee = (input - output).unwrap();
    let tx = builder.build(&signing_set, &FixedFee(fee)).unwrap();
    assert_eq!(tx.version(), TxVersion::V7);
    assert_eq!(tx.transparent_bundle().unwrap().vin().len(), 1);
    assert_eq!(
        tx.value_pool_deltas().value_delta(BundleType::TRANSPARENT),
        Some(ZatBalance::from(fee))
    );
    assert_eq!(
        tx.value_pool_deltas().value_delta(BundleType::FEE),
        Some(-fee)
    );
}

#[test]
#[cfg(feature = "sapling")]
fn sapling_builds_pczt_outputs_without_proving() {
    let height = TEST_NETWORK.activation_height(NetworkUpgrade::Nu5).unwrap();
    let (_, recipient) = ExtendedSpendingKey::master(&[1; 32])
        .unwrap()
        .default_address();
    let mut builder = SaplingBuilder::new(
        TEST_NETWORK,
        height,
        SaplingBuildConfig::standard(sapling::Anchor::empty_tree()),
    );
    builder
        .add_sapling_output::<Infallible>(None, recipient, Zatoshis::ZERO, MemoBytes::empty())
        .unwrap();
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &FixedFee(Zatoshis::ZERO))
        .unwrap();
    assert_eq!(parts.transparent_parts().version(), TxVersion::V5);
    assert!(parts.transparent_parts().transparent().is_none());
    assert!(parts.sapling().is_some());
    assert!(parts.sapling_meta().output_index(0).is_some());
}

#[test]
#[cfg(feature = "orchard")]
fn orchard_builds_pczt_outputs_without_proving() {
    let height = TEST_NETWORK.activation_height(NetworkUpgrade::Nu5).unwrap();
    let key = SpendingKey::from_bytes([1; 32]).unwrap();
    let recipient = FullViewingKey::from(&key).address_at(0_u32, Scope::External);
    let mut builder = OrchardBuilder::new(
        TEST_NETWORK,
        height,
        OrchardBuildConfig::standard(
            Some(orchard::Anchor::empty_tree()),
            None,
            BundlePadding::DEFAULT,
            BundlePadding::DEFAULT,
        ),
    );
    builder
        .add_orchard_output::<Infallible>(None, recipient, Zatoshis::ZERO, MemoBytes::empty())
        .unwrap();
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &FixedFee(Zatoshis::ZERO))
        .unwrap();
    assert_eq!(parts.transparent_parts().version(), TxVersion::V5);
    assert_eq!(parts.orchard().unwrap().actions().len(), 2);
    assert!(parts.ironwood().is_none());
    assert!(parts.orchard_meta().output_action_index(0).is_some());
}

#[test]
#[cfg(feature = "orchard")]
fn orchard_deferred_pczt_uses_fixed_subset_parts() {
    let params = params();
    let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
    let builder = DeferredPcztBuilder::new::<Infallible>(
        params,
        height,
        BundlePadding::DEFAULT,
        BundlePadding::DEFAULT,
    )
    .unwrap();
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &FixedFee(Zatoshis::ZERO))
        .unwrap();
    assert_eq!(parts.transparent_parts().version(), TxVersion::V6);
    assert!(parts.transparent_parts().transparent().is_none());
    assert!(parts.orchard().is_none());
    assert!(parts.ironwood().is_none());
}

#[test]
#[cfg(feature = "orchard")]
fn orchard_required_ironwood_padding_affects_versions_and_emission() {
    let params = params();
    let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
    for bundle_required in [false, true] {
        let mut builder = OrchardBuilder::new(
            params,
            height,
            OrchardBuildConfig::standard(
                None,
                Some(orchard::Anchor::empty_tree()),
                BundlePadding::DEFAULT,
                BundlePadding {
                    bundle_required,
                    ..BundlePadding::DEFAULT
                },
            ),
        );
        let v5 = builder.propose_version::<Infallible>(TxVersion::V5);
        if bundle_required {
            assert!(matches!(
                v5,
                Err(Error::TargetIncompatible(_, TxVersion::V5, _))
            ));
        } else {
            v5.unwrap();
        }
        let ironwood = if bundle_required { 2 } else { 0 };
        let fee_rule = ExpectedOrchardActions {
            orchard: 0,
            ironwood,
        };
        assert_eq!(builder.get_fee(&fee_rule).unwrap(), Zatoshis::ZERO);
        let result = builder
            .build_for_pczt(UnwrapErr(SysRng), &fee_rule)
            .unwrap();
        assert_eq!(
            result.transparent_parts().version(),
            if bundle_required {
                TxVersion::V6
            } else {
                TxVersion::V5
            }
        );
        assert_eq!(
            result.ironwood().map(|bundle| bundle.actions().len()),
            bundle_required.then_some(ironwood),
        );
    }
}

#[test]
#[cfg(feature = "orchard")]
fn orchard_deferred_pczt_emits_required_padding() {
    let params = params();
    let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
    let required = BundlePadding {
        bundle_required: true,
        pad_to_minimum: Some(1),
    };
    let fee_rule = ExpectedOrchardActions {
        orchard: 1,
        ironwood: 1,
    };
    let builder =
        DeferredPcztBuilder::new::<Infallible>(params, height, required, required).unwrap();
    assert_eq!(builder.get_fee(&fee_rule).unwrap(), Zatoshis::ZERO);
    let result = builder
        .build_for_pczt(UnwrapErr(SysRng), &fee_rule)
        .unwrap();
    assert_eq!(result.orchard().unwrap().actions().len(), fee_rule.orchard);
    assert_eq!(
        result.ironwood().unwrap().actions().len(),
        fee_rule.ironwood
    );
}

#[test]
#[cfg(all(feature = "sapling", feature = "circuits"))]
fn sapling_signs_legacy_bundle_without_orchard() {
    let height = TEST_NETWORK
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();
    let (_, recipient) = ExtendedSpendingKey::master(&[2; 32])
        .unwrap()
        .default_address();
    let mut builder = SaplingBuilder::new(TEST_NETWORK, height, SaplingBuildConfig::coinbase(None));
    builder
        .add_sapling_output::<Infallible>(
            None,
            recipient,
            Zatoshis::const_from_u64(1),
            MemoBytes::empty(),
        )
        .unwrap();
    let tx = builder
        .build(
            &TransparentSigningSet::new(),
            &[],
            UnwrapErr(SysRng),
            &MockSpendProver,
            &MockOutputProver,
            &FixedFee(Zatoshis::ZERO),
        )
        .unwrap();
    assert_eq!(tx.transaction().version(), TxVersion::V4);
    assert!(tx.transaction().sapling_bundle().is_some());
    assert!(tx.transaction().orchard_bundle().is_none());
}

#[test]
#[cfg(all(feature = "orchard", feature = "circuits"))]
fn orchard_can_finalize_without_sapling_provers() {
    let height = TEST_NETWORK.activation_height(NetworkUpgrade::Nu5).unwrap();
    let mut builder = OrchardBuilder::new(TEST_NETWORK, height, OrchardBuildConfig::coinbase(None));
    builder
        .add_transparent_output(&RECIPIENT, Zatoshis::const_from_u64(1))
        .unwrap();
    let tx = builder
        .build(
            &TransparentSigningSet::new(),
            &[],
            UnwrapErr(SysRng),
            &FixedFee(Zatoshis::ZERO),
        )
        .unwrap();
    assert_eq!(tx.transaction().version(), TxVersion::V5);
    assert!(tx.transaction().orchard_bundle().is_none());
    assert!(tx.transaction().sapling_bundle().is_none());
}
