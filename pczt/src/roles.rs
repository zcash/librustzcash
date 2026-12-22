//! Implementations of the PCZT roles.
//!
//! The roles currently without an implementation are:
//! - Constructor (anyone can contribute)
//!   - Adds spends and outputs to the PCZT.
//!   - Before any input or output may be added, the constructor must check the
//!     `Global.tx_modifiable` field. Inputs may only be added if the Inputs Modifiable
//!     flag is True. Outputs may only be added if the Outputs Modifiable flag is True.
//!   - A single entity is likely to be both a Creator and Constructor.

pub mod creator;

/// The sighash policy to apply to a version 7 transparent input.
///
/// Version 7 variant 0 signatures support only `SIGHASH_ALL`. A configured policy
/// that permits it therefore collapses to
/// [`SighashPolicy::ALL_ONLY`](::transparent::sighash::SighashPolicy::ALL_ONLY),
/// which keeps the caller's restriction; one that does not becomes
/// [`SighashPolicy::EMPTY`](::transparent::sighash::SighashPolicy::EMPTY), so
/// every input is refused.
#[cfg(any(
    feature = "io-finalizer",
    feature = "signer",
    feature = "spend-finalizer"
))]
pub(crate) fn v7_sighash_policy(
    policy: ::transparent::sighash::SighashPolicy,
) -> ::transparent::sighash::SighashPolicy {
    if policy.permits(::transparent::sighash::SighashType::ALL) {
        ::transparent::sighash::SighashPolicy::ALL_ONLY
    } else {
        ::transparent::sighash::SighashPolicy::EMPTY
    }
}

#[cfg(feature = "io-finalizer")]
pub mod io_finalizer;

pub mod verifier;

pub mod updater;

pub mod redactor;

#[cfg(feature = "prover")]
pub mod prover;

#[cfg(feature = "signer")]
pub mod signer;

pub mod low_level_signer;

pub mod combiner;

#[cfg(feature = "spend-finalizer")]
pub mod spend_finalizer;

#[cfg(feature = "tx-extractor")]
pub mod tx_extractor;

/// Shared fixtures for tests of the roles.
#[cfg(all(
    test,
    feature = "io-finalizer",
    feature = "signer",
    feature = "zcp-builder"
))]
mod testing {
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use zcash_primitives::transaction::{
        builder::{Builder, PcztResult},
        fees::zip317,
    };
    use zcash_protocol::local_consensus::LocalNetwork;

    use crate::{
        Pczt,
        roles::{creator::Creator, io_finalizer::IoFinalizer},
    };

    /// The PCZT of `builder`, after the IO Finalizer.
    pub(super) fn io_finalized_pczt(builder: Builder<LocalNetwork, ()>) -> Pczt {
        let PcztResult { pczt_parts, .. } = builder
            .build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard())
            .unwrap();
        IoFinalizer::new(Creator::build_from_parts(pczt_parts).unwrap())
            .finalize_io(UnwrapErr(SysRng))
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "io-finalizer", feature = "tx-extractor"))]
    use {
        crate::roles::creator::Creator,
        rand::{rand_core::UnwrapErr, rngs::SysRng},
        zcash_protocol::{consensus::BranchId, constants::mainnet},
    };

    #[cfg(feature = "io-finalizer")]
    use crate::roles::io_finalizer::{self, IoFinalizer};

    #[cfg(feature = "tx-extractor")]
    use crate::roles::tx_extractor::{self, TransactionExtractor};

    #[cfg(feature = "tx-extractor")]
    #[test]
    fn extract_fails_on_empty() {
        let pczt = Creator::new(
            BranchId::Nu6.into(),
            10_000_000,
            mainnet::COIN_TYPE,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();

        // Extraction fails because we haven't run the IO Finalizer.
        // Extraction fails in Sapling because we happen to extract it before Orchard.
        assert!(matches!(
            TransactionExtractor::new(pczt)
                .extract(UnwrapErr(SysRng))
                .unwrap_err(),
            tx_extractor::Error::Sapling(tx_extractor::SaplingError::Extract(
                sapling::pczt::TxExtractorError::MissingBindingSignatureSigningKey
            )),
        ));
    }

    #[cfg(feature = "io-finalizer")]
    #[test]
    fn io_finalizer_fails_on_empty() {
        let pczt = Creator::new(
            BranchId::Nu6.into(),
            10_000_000,
            mainnet::COIN_TYPE,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();

        // IO finalization fails on spends because we happen to check them first.
        assert!(matches!(
            IoFinalizer::new(pczt)
                .finalize_io(UnwrapErr(SysRng))
                .unwrap_err(),
            io_finalizer::Error::NoSpends,
        ));
    }

    /// Tests that a hostile Creator, Updater, or Combiner cannot induce the Signer or the
    /// Spend Finalizer into producing a spend authorization over data that the coin being
    /// spent does not commit to.
    ///
    /// These use a transparent-only PCZT so that the IO Finalizer does no shielded work
    /// and no proving keys are needed.
    #[cfg(all(
        feature = "io-finalizer",
        feature = "signer",
        feature = "spend-finalizer",
        feature = "zcp-builder"
    ))]
    mod transparent_authentication {
        use alloc::vec::Vec;

        use ::transparent::{
            address::TransparentAddress,
            bundle::{OutPoint, TxOut},
            pczt::{SignatureStatusError, SignerError, SpendFinalizerError, VerifyError},
            sighash::{
                SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE, SighashPolicy,
            },
        };
        use zcash_primitives::transaction::{
            builder::{BuildConfig, Builder, BundlePadding},
            fees::zip317,
        };
        use zcash_protocol::{
            consensus::{BlockHeight, NetworkType, NetworkUpgrade},
            local_consensus::LocalNetwork,
            value::Zatoshis,
        };

        use crate::{
            Pczt, TransparentSignatureStatusError,
            roles::{
                signer, signer::Signer, spend_finalizer, spend_finalizer::SpendFinalizer,
                testing::io_finalized_pczt,
            },
        };

        const SIGHASH_ALL_ANYONECANPAY: u8 = SIGHASH_ALL | SIGHASH_ANYONECANPAY;

        /// The height the test transactions are built for.
        const TARGET_HEIGHT: BlockHeight = BlockHeight::from_u32(10_000_000);

        /// A network on which every upgrade through NU7 is active from height 1, and no
        /// later upgrade has an activation height. [`TARGET_HEIGHT`] is therefore in the
        /// NU7 consensus branch.
        fn params() -> LocalNetwork {
            LocalNetwork::new(&[(NetworkUpgrade::Nu7, BlockHeight::from_u32(1))])
                .expect("a single step is in activation order")
        }

        /// The value of every coin the test transactions spend.
        const COIN_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000_000);

        /// The single output of a transaction spending `coins` coins into one output: their value
        /// less the ZIP 317 minimum fee at [`TARGET_HEIGHT`], which a transaction of at most two
        /// transparent inputs and one transparent output pays.
        fn output_after_fee(coins: u64) -> Zatoshis {
            (COIN_VALUE * coins)
                .and_then(|value| value - zip317::minimum_fee(&params(), TARGET_HEIGHT))
                .expect("the coins cover the fee")
        }

        fn secret_key() -> secp256k1::SecretKey {
            secp256k1::SecretKey::from_secret_bytes([1; 32]).expect("valid")
        }

        fn public_key(sk: &secp256k1::SecretKey) -> secp256k1::PublicKey {
            sk.public_key()
        }

        /// The coin the victim is being asked to spend.
        fn victim_coin() -> (OutPoint, TxOut<Zatoshis>) {
            let addr = TransparentAddress::from_pubkey(&public_key(&secret_key()));
            (
                OutPoint::new([1; 32], 1),
                TxOut::new(COIN_VALUE, addr.script().into()),
            )
        }

        fn builder() -> Builder<LocalNetwork, ()> {
            Builder::new(
                params(),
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

        /// A PCZT spending a single P2PKH coin back to the victim's own address: the
        /// transaction the victim believes it is authorizing.
        fn transparent_pczt() -> Pczt {
            let pubkey = public_key(&secret_key());
            let addr = TransparentAddress::from_pubkey(&pubkey);
            let (utxo, coin) = victim_coin();

            let mut builder = builder();
            builder
                .add_transparent_p2pkh_input(pubkey, utxo, coin)
                .unwrap();
            builder
                .add_transparent_output(&addr, output_after_fee(1))
                .unwrap();
            io_finalized_pczt(builder)
        }

        /// A PCZT whose single input has been tampered with by a hostile counterparty.
        fn tampered_pczt(f: impl FnOnce(&mut crate::transparent::Input)) -> Pczt {
            let mut pczt = transparent_pczt();
            f(&mut pczt.transparent.inputs[0]);
            pczt
        }

        /// A Signer over a PCZT tampered with by `f`, under `sighash_policy`.
        fn signer(
            f: impl FnOnce(&mut crate::transparent::Input),
            sighash_policy: SighashPolicy,
        ) -> Signer {
            Signer::new(tampered_pczt(f), NetworkType::Regtest)
                .unwrap()
                .with_transparent_sighash_policy(sighash_policy)
        }

        /// The sighash for the single input of `pczt`, computed under a policy wide
        /// enough to admit whatever sighash type it carries.
        fn unguarded_sighash(pczt: Pczt) -> [u8; 32] {
            Signer::new(pczt, NetworkType::Regtest)
                .unwrap()
                .with_transparent_sighash_policy(SighashPolicy::ANY)
                .transparent_sighash(0)
                .unwrap()
        }

        /// Signs `sighash` externally — as the counterparty who chose the input's
        /// sighash type would — and offers the signature to a Signer with the default
        /// policy.
        fn append(pczt: Pczt, sighash: [u8; 32]) -> Result<(), signer::Error> {
            let sig =
                secp256k1::ecdsa::sign(secp256k1::Message::from_digest(sighash), &secret_key());
            Signer::new(pczt, NetworkType::Regtest)
                .unwrap()
                .append_transparent_signature(0, sig)
        }

        #[test]
        fn signer_rejects_unauthenticated_redeem_script() {
            // The coin being spent is P2PKH, so it commits to no redeem script at all;
            // `Input::sign` would otherwise search this one for the signer’s pubkey and
            // commit to it in the sighash.
            let mut signer = signer(
                |input| input.redeem_script = Some(vec![0x51]),
                SighashPolicy::ALL_ONLY,
            );

            assert!(matches!(
                signer.sign_transparent(0, &secret_key()),
                Err(signer::Error::TransparentSign(SignerError::InvalidInput(
                    VerifyError::NotP2sh
                ))),
            ));
        }

        /// The external-signature path has to authenticate the input for the same reason.
        #[test]
        fn signer_rejects_unauthenticated_redeem_script_when_appending() {
            // The input is refused before the signature is examined, so what was signed
            // does not matter — and the Signer will not compute a sighash over this input
            // for us to sign in the first place.
            assert!(matches!(
                append(
                    tampered_pczt(|input| input.redeem_script = Some(vec![0x51])),
                    [0; 32],
                ),
                Err(signer::Error::TransparentSign(SignerError::InvalidInput(
                    VerifyError::NotP2sh
                ))),
            ));
        }

        /// The same holds for the sighash the Signer hands to an external signer: whoever
        /// signs it is authorizing whatever it commits to.
        #[test]
        fn signer_rejects_unauthenticated_redeem_script_when_computing_sighash() {
            let signer = signer(
                |input| input.redeem_script = Some(vec![0x51]),
                SighashPolicy::ALL_ONLY,
            );

            assert!(matches!(
                signer.transparent_sighash(0),
                Err(signer::Error::TransparentSign(SignerError::InvalidInput(
                    VerifyError::NotP2sh
                ))),
            ));
        }

        #[test]
        fn signer_rejects_hostile_sighash_type() {
            let mut signer = signer(
                |input| input.sighash_type = SIGHASH_NONE | SIGHASH_ANYONECANPAY,
                SighashPolicy::ALL_ONLY,
            );

            assert!(matches!(
                signer.sign_transparent(0, &secret_key()),
                Err(signer::Error::TransparentSign(
                    SignerError::DisallowedSighashType(_)
                )),
            ));
        }

        #[test]
        fn signer_rejects_hostile_sighash_type_when_appending() {
            let pczt =
                tampered_pczt(|input| input.sighash_type = SIGHASH_NONE | SIGHASH_ANYONECANPAY);
            let sighash = unguarded_sighash(pczt.clone());

            assert!(matches!(
                append(pczt, sighash),
                Err(signer::Error::TransparentSign(
                    SignerError::DisallowedSighashType(_)
                )),
            ));
        }

        #[test]
        fn signer_rejects_hostile_sighash_type_when_computing_sighash() {
            let signer = signer(
                |input| input.sighash_type = SIGHASH_NONE | SIGHASH_ANYONECANPAY,
                SighashPolicy::ALL_ONLY,
            );

            assert!(matches!(
                signer.transparent_sighash(0),
                Err(signer::Error::TransparentSign(
                    SignerError::DisallowedSighashType(_)
                )),
            ));
        }

        #[test]
        fn signer_accepts_hostile_sighash_type_under_explicit_policy() {
            let mut signer = signer(
                |input| input.sighash_type = SIGHASH_NONE | SIGHASH_ANYONECANPAY,
                SighashPolicy::ANY,
            );

            assert!(signer.sign_transparent(0, &secret_key()).is_ok());
        }

        /// Signs the single input of a PCZT tampered with by `f`, under `sighash_policy`.
        fn signed(
            f: impl FnOnce(&mut crate::transparent::Input),
            sighash_policy: SighashPolicy,
        ) -> Pczt {
            let mut signer = signer(f, sighash_policy);
            signer.sign_transparent(0, &secret_key()).unwrap();
            signer.finish()
        }

        /// A signed PCZT whose input uses `SIGHASH_NONE`.
        fn signed_sighash_none() -> Pczt {
            signed(
                |input| input.sighash_type = SIGHASH_NONE,
                SighashPolicy::ANY,
            )
        }

        #[test]
        fn finalizer_rejects_non_all_sighash_type() {
            assert!(matches!(
                SpendFinalizer::new(signed_sighash_none()).finalize_spends(),
                Err(spend_finalizer::Error::TransparentFinalize(
                    SpendFinalizerError::DisallowedSighashType(_)
                )),
            ));
        }

        #[test]
        fn finalizer_accepts_non_all_sighash_type_under_explicit_policy() {
            assert!(
                SpendFinalizer::new(signed_sighash_none())
                    .with_sighash_policy(SighashPolicy::ANY)
                    .finalize_spends()
                    .is_ok()
            );
        }

        #[test]
        fn finalizer_accepts_all_sighash_type() {
            let pczt = signed(|_| (), SighashPolicy::ALL_ONLY);
            assert!(SpendFinalizer::new(pczt).finalize_spends().is_ok());
        }

        #[test]
        fn signature_status_identifies_the_input_of_an_invalid_signature() {
            let pczt = transparent_pczt();
            assert!(matches!(
                pczt.transparent_signature_status(SighashPolicy::ALL_ONLY)
                    .unwrap()[..],
                [status] if (status.signatures(), status.is_complete()) == (0, false)
            ));

            let mut pczt = signed(|_| (), SighashPolicy::ALL_ONLY);
            assert!(matches!(
                pczt.transparent_signature_status(SighashPolicy::ALL_ONLY)
                    .unwrap()[..],
                [status] if status.is_complete()
            ));

            // A signature under the signer's pubkey, over another message.
            let pubkey = public_key(&secret_key()).serialize();
            let mut sig =
                secp256k1::ecdsa::sign(secp256k1::Message::from_digest([0; 32]), &secret_key())
                    .serialize_der()
                    .to_vec();
            sig.push(SIGHASH_ALL);
            pczt.transparent.inputs[0]
                .partial_signatures
                .insert(pubkey, sig);
            assert!(matches!(
                pczt.transparent_signature_status(SighashPolicy::ALL_ONLY),
                Err(TransparentSignatureStatusError::Input {
                    index: 0,
                    error: SignatureStatusError::InvalidSignature(signer),
                }) if signer == pubkey
            ));
        }

        /// The attacker's own coin, which they contribute to their own transaction.
        fn attacker_coin() -> (secp256k1::PublicKey, OutPoint, TxOut<Zatoshis>) {
            let pubkey =
                public_key(&secp256k1::SecretKey::from_secret_bytes([2; 32]).expect("valid"));
            let addr = TransparentAddress::from_pubkey(&pubkey);
            (
                pubkey,
                OutPoint::new([2; 32], 0),
                TxOut::new(COIN_VALUE, addr.script().into()),
            )
        }

        /// A PCZT for a *different* transaction, which the victim never sees: it spends
        /// the same coin of theirs alongside one of the attacker's, and pays the whole
        /// balance to the attacker.
        fn attacker_pczt(sighash_type: u8) -> Pczt {
            let (attacker_pubkey, attacker_utxo, attacker_coin) = attacker_coin();
            let attacker_addr = TransparentAddress::from_pubkey(&attacker_pubkey);
            let (victim_utxo, victim_coin) = victim_coin();

            let mut builder = builder();
            builder
                .add_transparent_p2pkh_input(public_key(&secret_key()), victim_utxo, victim_coin)
                .unwrap();
            builder
                .add_transparent_p2pkh_input(attacker_pubkey, attacker_utxo, attacker_coin)
                .unwrap();
            builder
                .add_transparent_output(&attacker_addr, output_after_fee(2))
                .unwrap();

            let mut pczt = io_finalized_pczt(builder);
            pczt.transparent.inputs[0].sighash_type = sighash_type;
            pczt
        }

        /// The victim's signature over the single input of the transaction they were
        /// shown, with the trailing sighash byte stripped.
        fn victim_signature(sighash_type: u8, sighash_policy: SighashPolicy) -> Vec<u8> {
            let pczt = signed(|input| input.sighash_type = sighash_type, sighash_policy);
            let mut sig = pczt.transparent.inputs[0]
                .partial_signatures
                .get(&public_key(&secret_key()).serialize())
                .expect("the victim signed")
                .clone();
            assert_eq!(
                sig.pop(),
                Some(sighash_type),
                "signature carries its sighash type"
            );
            sig
        }

        /// Whether `sig` authorizes the victim's input of `pczt`.
        fn authorizes(sig: &[u8], pczt: Pczt) -> bool {
            let sighash = unguarded_sighash(pczt);

            secp256k1::ecdsa::verify(
                &secp256k1::ecdsa::Signature::from_der(sig).expect("DER-encoded"),
                secp256k1::Message::from_digest(sighash),
                &public_key(&secret_key()),
            )
            .is_ok()
        }

        /// Why `SighashPolicy::ALL_ONLY` is the default: a signature the victim was
        /// induced to make under `SIGHASH_NONE | SIGHASH_ANYONECANPAY` commits to
        /// neither the outputs nor the other inputs, so it is equally a valid
        /// authorization of a transaction the victim never saw, which pays the attacker.
        ///
        /// The Signer refuses to produce this signature at all unless the caller opts in,
        /// which is what `signer_rejects_hostile_sighash_type` covers; this test is what
        /// makes that refusal worth having.
        #[test]
        fn a_non_all_signature_authorizes_the_attackers_transaction() {
            let hostile = SIGHASH_NONE | SIGHASH_ANYONECANPAY;
            let sig = victim_signature(hostile, SighashPolicy::ANY);

            assert!(
                authorizes(&sig, tampered_pczt(|input| input.sighash_type = hostile)),
                "the victim's signature should authorize the transaction they were shown",
            );
            assert!(
                authorizes(&sig, attacker_pczt(hostile)),
                "and, because it commits to neither the outputs nor the other inputs, \
                 the attacker's transaction as well",
            );
        }

        /// The contrast: a `SIGHASH_ALL` signature over the same input commits to the
        /// whole transaction the victim was shown, so it authorizes nothing else.
        #[test]
        fn an_all_signature_authorizes_nothing_else() {
            let sig = victim_signature(SIGHASH_ALL, SighashPolicy::ALL_ONLY);

            // Establishes that the negative below is a real refusal rather than, say, a
            // signature that fails to verify against anything at all.
            assert!(
                authorizes(&sig, transparent_pczt()),
                "the victim's signature should authorize the transaction they were shown",
            );
            assert!(
                !authorizes(&sig, attacker_pczt(SIGHASH_ALL)),
                "but not the attacker's",
            );
        }

        #[test]
        fn finalizer_accepts_sighash_single() {
            let pczt = signed(
                |input| input.sighash_type = SIGHASH_SINGLE,
                SighashPolicy::ANY,
            );

            assert!(
                SpendFinalizer::new(pczt)
                    .with_sighash_policy(SighashPolicy::ANY)
                    .finalize_spends()
                    .is_ok()
            );
        }

        /// Inputs of a single transaction may deliberately use different sighash types:
        /// contributors sign `SIGHASH_ALL | SIGHASH_ANYONECANPAY` so that the input set
        /// stays open, and whoever assembles the transaction fixes it with a
        /// `SIGHASH_ALL` signature over their own input.
        #[test]
        fn finalizer_accepts_mixed_sighash_types() {
            let contributor_sk = secp256k1::SecretKey::from_secret_bytes([3; 32]).expect("valid");
            let contributor_pubkey = public_key(&contributor_sk);
            let contributor_utxo = OutPoint::new([3; 32], 0);
            let contributor_coin = TxOut::new(
                COIN_VALUE,
                TransparentAddress::from_pubkey(&contributor_pubkey)
                    .script()
                    .into(),
            );
            let (assembler_utxo, assembler_coin) = victim_coin();
            let addr = TransparentAddress::from_pubkey(&public_key(&secret_key()));

            let mut builder = builder();
            builder
                .add_transparent_p2pkh_input(
                    public_key(&secret_key()),
                    assembler_utxo,
                    assembler_coin,
                )
                .unwrap();
            builder
                .add_transparent_p2pkh_input(contributor_pubkey, contributor_utxo, contributor_coin)
                .unwrap();
            builder
                .add_transparent_output(&addr, output_after_fee(2))
                .unwrap();

            let mut pczt = io_finalized_pczt(builder);
            pczt.transparent.inputs[1].sighash_type = SIGHASH_ALL_ANYONECANPAY;

            let mut signer = Signer::new(pczt, NetworkType::Regtest)
                .unwrap()
                .with_transparent_sighash_policy(SighashPolicy::ANY);
            signer.sign_transparent(0, &secret_key()).unwrap();
            signer.sign_transparent(1, &contributor_sk).unwrap();

            assert!(
                SpendFinalizer::new(signer.finish())
                    .with_sighash_policy(SighashPolicy::ANY)
                    .finalize_spends()
                    .is_ok()
            );
        }
    }
}
