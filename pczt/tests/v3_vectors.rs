//! Fixed PCZT v3 Orchard-protocol fields, encoded independently from ZIP 374.

#![cfg(feature = "unstable-pczt-v3")]

/// An NU8 V7 global with fee 7 and ZIP 233 amount 11.
const GLOBAL: &str = "07a0c69ebc0892e18497040000070b85018300";

/// One action with explicit commitments, signature, ciphertexts, and randomness.
const ACTION: &str = concat!(
    // cv_net, nullifier, and rk are mandatory byte arrays.
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "3333333333333333333333333333333333333333333333333333333333333333",
    // spend_auth_sig.
    "01",
    "4444444444444444444444444444444444444444444444444444444444444444",
    "4444444444444444444444444444444444444444444444444444444444444444",
    // recipient, value, rho, rseed, fvk, witness, alpha, derivation, dummy_sk.
    "00012a00000000000000",
    // Proprietary entry "k" -> [1, 2].
    "01016b020102",
    // cmx and ephemeral_key are mandatory byte arrays.
    "5555555555555555555555555555555555555555555555555555555555555555",
    "6666666666666666666666666666666666666666666666666666666666666666",
    // enc_ciphertext and out_ciphertext are plain byte lists.
    "02070802090a",
    // recipient, value, rseed, ock, derivation, user_address, proprietary.
    "0001290000000109726563697069656e7400",
    // rcv.
    "01",
    "7777777777777777777777777777777777777777777777777777777777777777",
);

/// A present anchor.
const ANCHOR: &str = "8888888888888888888888888888888888888888888888888888888888888888";
/// A present binding signature key.
const BSK: &str = "9999999999999999999999999999999999999999999999999999999999999999";

#[test]
fn fixed_v3_orchard_protocol_actions_match_the_specification() {
    for (has_orchard, has_ironwood) in [(true, false), (false, true), (true, true)] {
        // Some(bundle), one action, flags, value sum, anchor, note version, proof, bsk.
        let orchard = if has_orchard {
            format!("0101{ACTION}03010001{ANCHOR}000102090a01{BSK}")
        } else {
            "00".into()
        };
        let ironwood = if has_ironwood {
            format!("0101{ACTION}07010001{ANCHOR}010102090a01{BSK}")
        } else {
            "00".into()
        };
        // Header, global, absent transparent/Sapling bundles, Orchard, Ironwood.
        let bytes =
            hex::decode(format!("50435a5403000000{GLOBAL}0000{orchard}{ironwood}")).unwrap();
        let pczt = pczt::Pczt::parse(&bytes).unwrap();
        for (bundle, present) in [
            (pczt.orchard(), has_orchard),
            (pczt.ironwood(), has_ironwood),
        ] {
            assert_eq!(bundle.actions().len(), usize::from(present));
            if present {
                let action = &bundle.actions()[0];
                assert_eq!(*action.cv_net(), Some([0x11; 32]));
                assert_eq!(*action.spend().nullifier(), [0x22; 32]);
                assert_eq!(*action.spend().rk(), [0x33; 32]);
                assert_eq!(*action.spend().spend_auth_sig(), Some([0x44; 64]));
                assert_eq!(*action.output().cmx(), Some([0x55; 32]));
                assert_eq!(*action.output().ephemeral_key(), [0x66; 32]);
                assert_eq!(
                    action.output().enc_ciphertext(),
                    &pczt::orchard::EncCiphertext::Encrypted(vec![7, 8])
                );
                assert_eq!(action.output().out_ciphertext(), &vec![9, 10]);
                assert_eq!(*bundle.anchor(), Some([0x88; 32]));
                assert_eq!(bundle.zkproof(), &Some(vec![9, 10]));
            }
        }
        assert_eq!(pczt.serialize().unwrap(), bytes);
    }
}
