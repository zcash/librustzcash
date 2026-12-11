//! Fixed legacy wire layouts, encoded field-by-field from ZIP 374.

/// The shared legacy global fields, with transaction version supplied separately.
const GLOBAL: &str = "98ed92c40d92e1849704000085018300";

/// One transparent input (value 42) and output (value 41), both with script OP_TRUE.
const TRANSPARENT: &str = concat!(
    "01",
    "0101010101010101010101010101010101010101010101010101010101010101",
    "02000000002a0151000001000000000000",
    "0129015100000000",
);

/// Empty Sapling lists, value sum -1, a present anchor, and a binding key.
const SAPLING: &str = concat!(
    "00000101",
    "0202020202020202020202020202020202020202020202020202020202020202",
    "01",
    "0303030303030303030303030303030303030303030303030303030303030303",
);

/// Empty Orchard actions, flags 3, value sum (4, true), a present anchor and proof.
const ORCHARD: &str = concat!(
    "0003040101",
    "0505050505050505050505050505050505050505050505050505050505050505",
    "000102060700",
);

/// Empty Ironwood actions with an explicit anchor rather than canonical omission.
const IRONWOOD: &str = concat!(
    "0007000001",
    "0808080808080808080808080808080808080808080808080808080808080808",
    "010000",
);

#[test]
fn fixed_v2_fields_round_trip_without_layout_changes() {
    let bytes = hex::decode(format!(
        "50435a540200000006{GLOBAL}01{TRANSPARENT}01{SAPLING}01{ORCHARD}01{IRONWOOD}"
    ))
    .unwrap();
    let pczt = pczt::Pczt::parse(&bytes).unwrap();
    assert_eq!(*pczt.global().tx_version(), 6);
    assert_eq!(pczt.transparent().inputs().len(), 1);
    assert_eq!(*pczt.transparent().inputs()[0].prevout_index(), 2);
    assert_eq!(*pczt.transparent().inputs()[0].value(), 42);
    assert_eq!(*pczt.transparent().outputs()[0].value(), 41);
    assert_eq!(*pczt.sapling().value_sum(), -1);
    assert_eq!(*pczt.sapling().anchor(), Some([2; 32]));
    assert_eq!(*pczt.orchard().value_sum(), (4, true));
    assert_eq!(*pczt.orchard().anchor(), Some([5; 32]));
    assert_eq!(*pczt.ironwood().anchor(), Some([8; 32]));
    assert_eq!(
        pczt::v2::Pczt::try_from(pczt.clone()).unwrap().serialize(),
        bytes
    );
    assert_eq!(pczt.serialize().unwrap(), bytes);
}
