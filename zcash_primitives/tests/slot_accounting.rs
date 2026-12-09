use zcash_primitives::transaction::{
    TransactionData, TxVersion,
    parts::{Absent, BundleSet, IronwoodPart, OrchardPart, SaplingPart, ShieldedBalance},
    zip248::ValuePoolDeltas,
};
use zcash_protocol::{consensus::BranchId, value::ZatBalance};

struct SaplingAccounting;

impl SaplingPart for SaplingAccounting {
    type Bundle = ZatBalance;
}

impl ShieldedBalance<ZatBalance> for SaplingAccounting {
    fn value_balance(bundle: &ZatBalance) -> ZatBalance {
        *bundle
    }
}

struct StorageOnly;

impl OrchardPart for StorageOnly {
    type Bundle = Vec<u8>;
}

impl IronwoodPart for StorageOnly {
    type Bundle = Vec<u8>;
}

#[test]
fn sapling_balance_does_not_require_other_slots_accounting() {
    type Selection = BundleSet<Absent, Absent, SaplingAccounting, StorageOnly, StorageOnly>;

    for balance in [None, Some(-17), Some(0), Some(23)] {
        let balance = balance.map(|value| ZatBalance::from_i64(value).unwrap());
        let tx = TransactionData::<Selection>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            0.into(),
            ValuePoolDeltas::empty(),
            None,
            None,
            balance,
            Some(vec![1]),
            Some(vec![2]),
            None,
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            tx.sapling_value_balance(),
            balance.unwrap_or(ZatBalance::zero())
        );
    }
}
