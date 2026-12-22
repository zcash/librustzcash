use alloc::{vec, vec::Vec};
use core::convert::Infallible;

use orchard::bundle::BundleVersion;
use proptest::{
    strategy::{Strategy, ValueTree},
    test_runner::TestRunner,
};
use transparent::{
    address::Script,
    bundle::{Authorized as TransparentAuthorized, Bundle, OutPoint, TxIn, TxOut},
    sighash::{SighashType, TransparentSigningContext},
};
use zcash_protocol::{
    consensus::BranchId,
    value::{BalanceError, ZatBalance, Zatoshis},
};

use super::{EXPIRY_HEIGHT, LOCK_TIME, LOCK_TIME_SEQUENCE};
use crate::transaction::{
    Authorized, Transaction, TransactionData, TxVersion,
    components::{orchard as orchard_components, sapling as sapling_components},
    parts::{
        BundleSet, ByteBundles, ByteIronwood, ByteOrchard, ByteSapling, ByteSprout,
        ByteTransparent, Ironwood, NativeBundles, Orchard, Sapling,
    },
    sighash::{PrecomputedSighashData, SignableInput, V7SighashData, V7SignatureContext},
    txid::BlockTxCommitmentDigester,
};

const TRANSPARENT_OUTPUT: Zatoshis = Zatoshis::const_from_u64(20);
const PREVOUT_VALUE: Zatoshis = Zatoshis::const_from_u64(22);
const TRANSPARENT_BALANCE: ZatBalance = ZatBalance::const_from_i64(2);
const SAPLING_BALANCE: ZatBalance = ZatBalance::const_from_i64(3);
const ORCHARD_BALANCE: ZatBalance = ZatBalance::const_from_i64(5);
const IRONWOOD_BALANCE: ZatBalance = ZatBalance::const_from_i64(7);
const ZIP233_AMOUNT: Zatoshis = Zatoshis::const_from_u64(1);

type NativeSaplingBundles = BundleSet<
    ByteTransparent,
    ByteSprout,
    Sapling<sapling::bundle::Authorized>,
    ByteOrchard,
    ByteIronwood,
>;
type NativeOrchardBundles = BundleSet<
    ByteTransparent,
    ByteSprout,
    ByteSapling,
    Orchard<orchard::bundle::Authorized>,
    Ironwood<orchard::bundle::Authorized>,
>;

fn native_data(version: TxVersion, lock_time: u32) -> TransactionData<NativeBundles<Authorized>> {
    let mut runner = TestRunner::deterministic();
    let sapling_strategy = sapling_components::testing::arb_bundle();
    let sapling = core::iter::repeat_with(|| sapling_strategy.new_tree(&mut runner).unwrap())
        .take(10)
        .find_map(|tree| tree.current())
        .expect("the deterministic generator produces a nonempty Sapling bundle");
    let sapling = sapling::Bundle::from_parts(
        sapling.shielded_spends().to_vec(),
        sapling.shielded_outputs().to_vec(),
        SAPLING_BALANCE,
        *sapling.authorization(),
    )
    .unwrap();
    let mut orchard_bundle = |bundle_version, balance| {
        let bundle = orchard_components::testing::arb_bundle(1)
            .new_tree(&mut runner)
            .unwrap()
            .current();
        orchard_components::testing::rebuild_with_version(bundle, bundle_version)
            .try_map_value_balance(|_| Ok::<_, Infallible>(balance))
            .unwrap()
    };
    let orchard = orchard_bundle(
        match version {
            TxVersion::V5 => BundleVersion::orchard_v2(),
            _ => BundleVersion::orchard_v3(),
        },
        ORCHARD_BALANCE,
    );
    let ironwood = version
        .has_ironwood()
        .then(|| orchard_bundle(BundleVersion::ironwood_v3(), IRONWOOD_BALANCE));
    let transparent = Some(Bundle::from_legacy_parts(
        vec![TxIn::from_parts(
            OutPoint::new([1; 32], 0),
            Script::default(),
            LOCK_TIME_SEQUENCE,
        )],
        vec![TxOut::new(TRANSPARENT_OUTPUT, Script::default())],
        TransparentAuthorized,
    ));

    match version {
        TxVersion::V5 => TransactionData::from_parts(
            version,
            BranchId::Nu6_2,
            lock_time,
            EXPIRY_HEIGHT,
            transparent,
            None,
            Some(sapling),
            Some(orchard),
        )
        .unwrap(),
        TxVersion::V6 => TransactionData::from_parts_v6(
            BranchId::Nu6_3,
            lock_time,
            EXPIRY_HEIGHT,
            transparent,
            Some(sapling),
            Some(orchard),
            ironwood,
        ),
        TxVersion::V7 => TransactionData::from_parts_v7_balanced(
            BranchId::Nu8,
            lock_time,
            EXPIRY_HEIGHT,
            TRANSPARENT_BALANCE,
            |_| Some(PREVOUT_VALUE),
            ZIP233_AMOUNT,
            transparent,
            Some(sapling),
            Some(orchard),
            ironwood,
        )
        .unwrap(),
        _ => unreachable!("the representation parity fixture covers V5 through V7"),
    }
}

#[test]
fn v5_through_v7_round_trip_across_four_bundle_sets() {
    let prevout = OutPoint::new([1; 32], 0);
    let script = Script::default();
    let prevouts = TransparentSigningContext::new(
        vec![(prevout.clone(), TxOut::new(PREVOUT_VALUE, script.clone()))],
        vec![],
    );

    for (version, fee) in [
        (TxVersion::V5, 10),
        (TxVersion::V6, 17),
        (TxVersion::V7, 16),
    ] {
        let native = native_data(version, LOCK_TIME);
        let original = native.clone().freeze().unwrap();
        let mut wire = Vec::new();
        original.write(&mut wire).unwrap();
        let auth_commitment = native.digest(BlockTxCommitmentDigester, &()).unwrap();

        macro_rules! signing_hashes {
            ($data:expr) => {{
                if version == TxVersion::V7 {
                    let prepared = V7SighashData::from_transaction(&$data, &(), &prevouts).unwrap();
                    [
                        V7SignatureContext::Transparent { index: 0 },
                        V7SignatureContext::SaplingBinding,
                        V7SignatureContext::OrchardAction { index: 0 },
                        V7SignatureContext::IronwoodAction { index: 0 },
                    ]
                    .map(|context| *prepared.signature_hash(&context).unwrap().as_ref())
                    .to_vec()
                } else {
                    let prepared =
                        PrecomputedSighashData::new_zip244_with_context($data, &(), &prevouts)
                            .unwrap();
                    let input = prepared
                        .transparent_input(SighashType::ALL, 0, &script, &script, PREVOUT_VALUE)
                        .unwrap();
                    vec![
                        *prepared.signature_hash(&input).unwrap().as_ref(),
                        *prepared
                            .signature_hash(&SignableInput::Shielded)
                            .unwrap()
                            .as_ref(),
                    ]
                }
            }};
        }
        let native_signing_hashes = signing_hashes!(native);

        macro_rules! compare {
            ($bundles:ty) => {{
                let parsed =
                    Transaction::<$bundles>::read(wire.as_slice(), BranchId::Sprout).unwrap();
                assert_eq!(parsed.version(), version);
                assert_eq!(parsed.lock_time(), LOCK_TIME);
                assert_eq!(parsed.consensus_branch_id(), original.consensus_branch_id());
                assert_eq!(parsed.txid(), original.txid());
                assert_eq!(
                    parsed
                        .fee_paid(|outpoint| {
                            assert_ne!(version, TxVersion::V7);
                            assert_eq!(outpoint, &prevout);
                            Ok::<_, BalanceError>(Some(PREVOUT_VALUE))
                        })
                        .unwrap(),
                    Some(Zatoshis::const_from_u64(fee))
                );
                assert!(
                    parsed
                        .value_pool_deltas()
                        .iter()
                        .eq(original.value_pool_deltas().iter())
                );

                let mut encoded = Vec::new();
                parsed.write(&mut encoded).unwrap();
                assert_eq!(encoded, wire);
                assert_eq!(parsed.auth_commitment(&()).unwrap(), auth_commitment);
                assert_eq!(signing_hashes!(parsed.into_data()), native_signing_hashes);
            }};
        }

        compare!(ByteBundles);
        compare!(NativeSaplingBundles);
        compare!(NativeOrchardBundles);
        compare!(NativeBundles<Authorized>);
    }
}

#[test]
fn all_native_projection_uses_absent_sprout() {
    for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
        let source = native_data(version, LOCK_TIME);
        let complete = source.clone().freeze().unwrap();
        let projected: TransactionData<crate::transaction::parts::NativeEffectsBundles> =
            source.into_effects().unwrap();
        super::projection::assert_absent_sprout(&projected);
        assert!(projected.sprout_bundle().is_none());
        assert!(projected.sapling_bundle().is_some());
        assert!(projected.orchard_bundle().is_some());
        assert_eq!(
            Transaction::from_effects(projected, &()).unwrap().txid(),
            complete.txid()
        );
    }
}
