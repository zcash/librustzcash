//! The Spend Finalizer role (anyone can execute).
//!
//! - Combines partial transparent signatures into `script_sig`s.

use ::transparent::sighash::SighashPolicy;
#[cfg(feature = "unstable-pczt-v3")]
use ::transparent::sighash::SighashType;

use crate::Pczt;
#[cfg(feature = "unstable-pczt-v3")]
use crate::{ExtractError, ParsedPczt, PcztSighashData, precompute_sighash_data};
#[cfg(feature = "unstable-pczt-v3")]
use zcash_primitives::transaction::sighash::V7SignatureContext;

pub struct SpendFinalizer {
    pczt: Pczt,
    sighash_policy: SighashPolicy,
}

impl SpendFinalizer {
    /// Instantiates the Spend Finalizer role with the given PCZT.
    pub fn new(pczt: Pczt) -> Self {
        Self {
            pczt,
            sighash_policy: SighashPolicy::ALL_ONLY,
        }
    }

    /// Sets the sighash policy that this Spend Finalizer applies to partial signatures.
    ///
    /// The default is [`SighashPolicy::ALL_ONLY`]; see [`SighashPolicy`] for why.
    ///
    /// Version 7 variant 0 signatures support only `SIGHASH_ALL`. A policy that permits
    /// it is therefore applied as [`SighashPolicy::ALL_ONLY`]; a policy that does not is
    /// applied as [`SighashPolicy::EMPTY`], under which every input is refused.
    ///
    /// This policy governs which signatures are assembled into `script_sig`s; it does not
    /// protect whoever produced them. A partial signature that does not commit to the
    /// whole transaction can be lifted out of the PCZT and used directly, without this
    /// role ever running, so the decision that protects a signer is the Signer's own
    /// [`Signer::with_transparent_sighash_policy`].
    ///
    /// [`Signer::with_transparent_sighash_policy`]: crate::roles::signer::Signer::with_transparent_sighash_policy
    pub fn with_sighash_policy(mut self, sighash_policy: SighashPolicy) -> Self {
        self.sighash_policy = sighash_policy;
        self
    }

    /// Finalizes the spends of the PCZT.
    ///
    /// Version 7 variant 0 transparent signatures support only `SIGHASH_ALL`. A policy
    /// that permits it is applied as [`SighashPolicy::ALL_ONLY`]; one that does not is
    /// applied as [`SighashPolicy::EMPTY`], so every input is refused.
    ///
    /// With `unstable-pczt-v3`, returns [`Error::InvalidPczt`] if the PCZT has PQ inputs
    /// and a shielded delta outside the range that ZIP 248 permits for its pool.
    pub fn finalize_spends(self) -> Result<Pczt, Error> {
        self.pczt.validate().map_err(Error::InvalidPczt)?;
        let Self {
            pczt,
            sighash_policy,
        } = self;

        #[cfg(feature = "unstable-pczt-v3")]
        if !pczt.transparent.pq_inputs.is_empty() {
            // The signature digests of the PQ inputs commit to the value pool deltas.
            pczt.validate_v7_shielded_deltas()
                .map_err(Error::InvalidPczt)?;
            if !crate::roles::v7_sighash_policy(sighash_policy).permits(SighashType::ALL) {
                return Err(Error::TransparentFinalize(
                    transparent::pczt::SpendFinalizerError::DisallowedSighashType(SighashType::ALL),
                ));
            }
            let ParsedPczt {
                global,
                mut transparent,
                sapling,
                orchard,
                ironwood,
                tx_data,
            } = pczt.into_parsed_effects().map_err(Error::Extract)?;
            let data =
                precompute_sighash_data(&global, tx_data, &transparent).map_err(Error::Extract)?;
            let PcztSighashData::V7(data) = data else {
                return Err(Error::UnsupportedPqTransaction);
            };
            let digests = (0..transparent.pq_inputs().len())
                .map(|index| {
                    data.signature_hash(&V7SignatureContext::Pq { index })
                        .map(|digest| *digest.as_ref())
                        .map_err(ExtractError::Sighash)
                })
                .collect::<Result<alloc::vec::Vec<_>, _>>()
                .map_err(Error::Extract)?;
            transparent
                .finalize_pq_spends(&digests)
                .map_err(Error::TransparentFinalize)?;
            transparent
                .finalize_spends_with_sighash_policy(crate::roles::v7_sighash_policy(
                    sighash_policy,
                ))
                .map_err(Error::TransparentFinalize)?;
            return Ok(Pczt {
                global,
                transparent: crate::transparent::Bundle::serialize_from(transparent),
                sapling: crate::sapling::Bundle::serialize_from(sapling),
                orchard: crate::orchard::Bundle::serialize_from(orchard),
                ironwood: crate::orchard::Bundle::serialize_from(ironwood),
            });
        }

        let Pczt {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
        } = pczt;

        // version 7 signs only `SIGHASH_ALL`.
        let sighash_policy = if global.is_v7() {
            crate::roles::v7_sighash_policy(sighash_policy)
        } else {
            sighash_policy
        };

        let mut transparent = transparent.into_parsed().map_err(Error::TransparentParse)?;

        transparent
            .finalize_spends_with_sighash_policy(sighash_policy)
            .map_err(Error::TransparentFinalize)?;

        Ok(Pczt {
            global,
            transparent: crate::transparent::Bundle::serialize_from(transparent),
            sapling,
            orchard,
            ironwood,
        })
    }
}

/// Errors that can occur while finalizing the spends of a PCZT.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Transaction data cannot be extracted for PQ signature verification.
    #[cfg(feature = "unstable-pczt-v3")]
    Extract(crate::ExtractError),
    /// PQ inputs require a version 7 transaction.
    #[cfg(feature = "unstable-pczt-v3")]
    UnsupportedPqTransaction,
    /// The PCZT violates a transaction-wide invariant.
    InvalidPczt(crate::ValidationError),
    TransparentFinalize(transparent::pczt::SpendFinalizerError),
    TransparentParse(transparent::pczt::ParseError),
}

/// Version 7 variant 0 transparent signatures support only `SIGHASH_ALL`, so the Spend
/// Finalizer refuses every other sighash type, and refuses everything under a policy that
/// does not permit `SIGHASH_ALL`.
#[cfg(test)]
mod v7_policy_tests {
    use alloc::{collections::BTreeMap, vec};

    use ::transparent::sighash::{SighashPolicy, SighashType};
    use ripemd::Ripemd160;
    use sha2::{Digest, Sha256};
    use zcash_protocol::consensus::{BlockHeight, BranchId};

    use super::{Error, SpendFinalizer};
    use crate::{Pczt, roles::creator::Creator, transparent};

    /// A version 7 PCZT with one signed P2PKH input whose sighash type is `sighash_type`.
    fn pczt_with_input(sighash_type: SighashType) -> Pczt {
        let sk = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let pubkey = sk.public_key().serialize();
        let hash160: [u8; 20] = Ripemd160::digest(Sha256::digest(pubkey)).into();

        let mut script_pubkey = vec![0x76, 0xa9, 0x14];
        script_pubkey.extend_from_slice(&hash160);
        script_pubkey.extend_from_slice(&[0x88, 0xac]);

        // 64 signature bytes plus the sighash type byte.
        let mut signature = vec![0xab; 64];
        signature.push(sighash_type.encode());

        let mut pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(100), 133)
            .unwrap()
            .build()
            .unwrap();
        pczt.transparent.inputs.push(transparent::Input {
            prevout_txid: [1; 32],
            prevout_index: 0,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            script_sig: None,
            value: 1_000,
            script_pubkey,
            redeem_script: None,
            partial_signatures: BTreeMap::from([(pubkey, signature)]),
            sighash_type: sighash_type.encode(),
            bip32_derivation: BTreeMap::new(),
            ripemd160_preimages: BTreeMap::new(),
            sha256_preimages: BTreeMap::new(),
            hash160_preimages: BTreeMap::new(),
            hash256_preimages: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        });
        pczt.transparent.outputs.push(transparent::Output {
            value: 500,
            script_pubkey: vec![0x51],
            redeem_script: None,
            bip32_derivation: BTreeMap::new(),
            user_address: None,
            proprietary: BTreeMap::new(),
        });
        pczt
    }

    fn assert_rejected(policy: SighashPolicy, sighash_type: SighashType) {
        assert!(matches!(
            SpendFinalizer::new(pczt_with_input(sighash_type))
                .with_sighash_policy(policy)
                .finalize_spends(),
            Err(Error::TransparentFinalize(
                ::transparent::pczt::SpendFinalizerError::DisallowedSighashType(_)
            ))
        ));
    }

    /// A policy excluding `ALL`, built on top of the empty policy.
    fn non_all_policy() -> SighashPolicy {
        SighashPolicy::EMPTY.permitting(SighashType::NONE)
    }

    #[test]
    fn v7_spend_finalizer_rejects_non_all_sighash_under_any() {
        assert_rejected(SighashPolicy::ANY, SighashType::NONE);
    }

    #[test]
    fn v7_spend_finalizer_rejects_non_all_sighash_under_all_only() {
        assert_rejected(SighashPolicy::ALL_ONLY, SighashType::NONE);
    }

    #[test]
    fn v7_spend_finalizer_rejects_all_sighash_under_empty() {
        assert_rejected(SighashPolicy::EMPTY, SighashType::ALL);
    }

    #[test]
    fn v7_spend_finalizer_rejects_all_sighash_under_non_all_policy() {
        assert_rejected(non_all_policy(), SighashType::ALL);
    }

    #[test]
    fn v7_spend_finalizer_accepts_all_sighash_under_permissive_policy() {
        for policy in [SighashPolicy::ALL_ONLY, SighashPolicy::ANY] {
            let pczt = SpendFinalizer::new(pczt_with_input(SighashType::ALL))
                .with_sighash_policy(policy)
                .finalize_spends()
                .unwrap();
            assert!(pczt.transparent.inputs[0].script_sig.is_some());
        }
    }

    #[test]
    fn v7_spend_finalizer_reports_invalid_flags_as_invalid_pczt() {
        for flags in 0..=u8::MAX {
            let mut pczt = pczt_with_input(SighashType::ALL);
            pczt.global.tx_modifiable = flags;
            let result = SpendFinalizer::new(pczt).finalize_spends();
            if flags & !crate::common::MODIFIABLE_FLAGS == 0 {
                assert!(result.is_ok());
            } else {
                assert!(matches!(
                    result,
                    Err(Error::InvalidPczt(crate::ValidationError::InvalidFlags))
                ));
            }
        }
    }
}

#[cfg(all(test, feature = "unstable-pczt-v3", feature = "signer"))]
mod pq_policy_tests {
    use alloc::{collections::BTreeMap, vec::Vec};

    use ::transparent::{
        bundle::pq::{
            Commitment, Format, SIGNING_CONTEXT, Scheme, bonsai, threshold::ThresholdBody,
        },
        pczt::SpendFinalizerError,
        sighash::{SighashPolicy, SighashType},
    };
    use zcash_protocol::{
        PoolType,
        consensus::{BlockHeight, BranchId},
    };
    use zpq_blake2_160::{KeyMode, SigningKey};

    use super::{Error, SpendFinalizer};
    use crate::{
        ExtractError, PqSignatureStatusError, ValidationError,
        orchard::testing::dummy_action,
        roles::{creator::Creator, signer::Signer},
        transparent::PqInput,
    };

    #[test]
    fn pq_finalization_rejects_a_negative_v7_shielded_delta() {
        let mut pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), 133)
            .unwrap()
            .build()
            .unwrap();
        pczt.transparent.pq_inputs.push(PqInput {
            prevout_txid: [1; 32],
            prevout_index: 0,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: 0,
            format: 0,
            scheme: 1,
            commitment: [2; 32],
            body: None,
            partial_signatures: BTreeMap::new(),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        });
        pczt.orchard.actions.push(dummy_action());
        pczt.orchard.value_sum = (1, true);
        assert!(matches!(
            pczt.pq_signature_status(SighashPolicy::ALL_ONLY),
            Err(PqSignatureStatusError::Extract(ExtractError::InvalidPczt(
                ValidationError::NegativeShieldedBalance(PoolType::ORCHARD)
            )))
        ));
        assert!(matches!(
            SpendFinalizer::new(pczt).finalize_spends(),
            Err(Error::InvalidPczt(
                ValidationError::NegativeShieldedBalance(PoolType::ORCHARD)
            ))
        ));
    }

    #[test]
    fn pq_finalization_respects_sighash_policy() {
        let key = SigningKey::from_seed(KeyMode::Regular, &mut [3; 40], [4; 20]);
        let body = bonsai::PublicKey::from_array(key.public_key()).single_key_body();
        let mut pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), 133)
            .unwrap()
            .build()
            .unwrap();
        pczt.transparent.pq_inputs.push(pq_input(0, body.to_vec()));
        let status = pczt.pq_signature_status(SighashPolicy::ALL_ONLY).unwrap();
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].required(), 1);
        assert!(status[0].signed_keys().is_empty());
        assert_eq!(
            status[0].missing_keys(),
            &[bonsai::PublicKey::from_array(key.public_key())]
        );
        assert!(!status[0].is_complete());

        let digest = Signer::new(pczt.clone()).unwrap().pq_sighash(0).unwrap();
        let signature = key.sign(&digest, SIGNING_CONTEXT).unwrap();
        pczt.transparent.pq_inputs[0]
            .partial_signatures
            .insert(key.public_key(), signature);
        for policy in [
            SighashPolicy::EMPTY,
            SighashPolicy::EMPTY.permitting(SighashType::NONE),
        ] {
            assert!(matches!(
                pczt.pq_signature_status(policy),
                Err(PqSignatureStatusError::DisallowedSighashAll)
            ));
            assert!(matches!(
                SpendFinalizer::new(pczt.clone())
                    .with_sighash_policy(policy)
                    .finalize_spends(),
                Err(Error::TransparentFinalize(
                    ::transparent::pczt::SpendFinalizerError::DisallowedSighashType(
                        SighashType::ALL
                    )
                ))
            ));
        }
        let status = pczt.pq_signature_status(SighashPolicy::ANY).unwrap();
        assert_eq!(
            status[0].signed_keys(),
            &[bonsai::PublicKey::from_array(key.public_key())]
        );
        assert!(status[0].missing_keys().is_empty());
        assert!(status[0].is_complete());
        assert!(
            SpendFinalizer::new(pczt)
                .with_sighash_policy(SighashPolicy::ANY)
                .finalize_spends()
                .unwrap()
                .transparent
                .pq_inputs[0]
                .input_script
                .is_some()
        );
    }

    /// A zero-valued PQ input. The index distinguishes outpoints in multi-input tests.
    fn pq_input(prevout_index: u32, body: Vec<u8>) -> PqInput {
        PqInput {
            prevout_txid: [1; 32],
            prevout_index,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: 0,
            format: Format::V0.to_byte(),
            scheme: Scheme::BONSAI.to_byte(),
            commitment: *Commitment::from_body(&body).as_bytes(),
            body: Some(body),
            partial_signatures: BTreeMap::new(),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        }
    }

    #[test]
    fn pq_signature_status_checks_effects_without_pq_inputs() {
        let coin_type = zcash_protocol::constants::testnet::COIN_TYPE;
        let mut pczt = Creator::new(BranchId::Nu8.into(), 0, coin_type, None, None)
            .unwrap()
            .build()
            .unwrap();
        let status = pczt.pq_signature_status(SighashPolicy::EMPTY).unwrap();
        assert!(status.is_empty());

        const INVALID_VERSION_GROUP_ID: u32 = 0;
        pczt.global.version_group_id = INVALID_VERSION_GROUP_ID;
        assert!(matches!(
            pczt.pq_signature_status(SighashPolicy::EMPTY),
            Err(PqSignatureStatusError::Extract(
                ExtractError::UnsupportedTxVersion { .. }
            ))
        ));
    }

    #[test]
    fn pq_signature_status_verifies_surplus_signatures_for_each_input() {
        let signing_key = |id| {
            SigningKey::from_seed(
                KeyMode::Regular,
                &mut [id; bonsai::SECRET_BYTES],
                [id; bonsai::PUBLIC_SEED_BYTES],
            )
        };
        let members = [signing_key(1), signing_key(2), signing_key(3)];
        let outsider = signing_key(4);
        let threshold = ThresholdBody::new(
            2,
            members
                .iter()
                .map(|key| bonsai::PublicKey::from_array(key.public_key()))
                .collect(),
        )
        .unwrap();
        let [_, _, surplus_key] = *threshold.keys() else {
            unreachable!("the body has three keys");
        };
        let coin_type = zcash_protocol::constants::testnet::COIN_TYPE;
        let mut pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), coin_type)
            .unwrap()
            .build()
            .unwrap();
        pczt.transparent.pq_inputs = vec![
            pq_input(0, surplus_key.single_key_body().to_vec()),
            pq_input(1, threshold.to_body().0),
        ];
        let signer = Signer::new(pczt.clone()).unwrap();
        let first_digest = signer.pq_sighash(0).unwrap();
        let second_digest = signer.pq_sighash(1).unwrap();
        assert_ne!(first_digest, second_digest);
        for key in &members {
            pczt.transparent.pq_inputs[1].partial_signatures.insert(
                key.public_key(),
                key.sign(&second_digest, SIGNING_CONTEXT).unwrap(),
            );
        }
        let surplus_signer = members
            .iter()
            .find(|key| &key.public_key() == surplus_key.as_bytes())
            .unwrap();
        let first_signature = surplus_signer.sign(&first_digest, SIGNING_CONTEXT).unwrap();
        pczt.transparent.pq_inputs[0]
            .partial_signatures
            .insert(*surplus_key.as_bytes(), first_signature);
        // An unrelated signature, even one that fails verification, does not count.
        pczt.transparent.pq_inputs[1]
            .partial_signatures
            .insert(outsider.public_key(), [0; bonsai::SIGNATURE_BYTES]);

        let statuses = pczt.pq_signature_status(SighashPolicy::ALL_ONLY).unwrap();
        assert_eq!(statuses.len(), 2);
        assert_eq!(statuses[0].required(), 1);
        assert_eq!(statuses[0].signed_keys(), &[surplus_key]);
        assert!(statuses[0].is_complete());
        assert_eq!(statuses[1].required(), 2);
        assert_eq!(statuses[1].signed_keys(), threshold.keys());
        assert!(statuses[1].missing_keys().is_empty());
        assert!(statuses[1].is_complete());
        assert!(SpendFinalizer::new(pczt.clone()).finalize_spends().is_ok());

        // The last key supplies a genuine signature, but for the first input's digest.
        pczt.transparent.pq_inputs[1]
            .partial_signatures
            .insert(*surplus_key.as_bytes(), first_signature);
        assert!(matches!(
            pczt.pq_signature_status(SighashPolicy::ALL_ONLY),
            Err(PqSignatureStatusError::Input {
                index: 1,
                error: SpendFinalizerError::InvalidPqSignature { input_index: 1, key },
            }) if key == surplus_key
        ));
        assert!(matches!(
            SpendFinalizer::new(pczt).finalize_spends(),
            Err(Error::TransparentFinalize(
                SpendFinalizerError::InvalidPqSignature { input_index: 1, key }
            )) if key == surplus_key
        ));
    }
}

/// Finalizing spends sets only authorizing data, so it must not change the lock time of
/// the transaction that the signers committed to.
#[cfg(all(test, any(feature = "io-finalizer", feature = "signer")))]
mod lock_time_tests {
    use alloc::{collections::BTreeMap, vec};

    use ::transparent::sighash::SighashType;
    use ripemd::Ripemd160;
    use sha2::{Digest, Sha256};
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        value::Zatoshis,
    };

    use super::SpendFinalizer;
    use crate::{Pczt, roles::creator::Creator, transparent};

    /// A block height that the input requires as the transaction's lock time.
    const REQUIRED_HEIGHT: u32 = 1_000;
    /// The values of the input and output in the lock-time fixture.
    const INPUT_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000);
    const OUTPUT_VALUE: Zatoshis = Zatoshis::const_from_u64(500);

    /// Adds to `pczt` one P2PKH input that carries a partial signature and requires the
    /// lock time `REQUIRED_HEIGHT`, and one output.
    fn with_lock_time_input(mut pczt: Pczt) -> Pczt {
        let sk = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let pubkey = sk.public_key().serialize();
        let hash160: [u8; 20] = Ripemd160::digest(Sha256::digest(pubkey)).into();

        let mut script_pubkey = vec![0x76, 0xa9, 0x14];
        script_pubkey.extend_from_slice(&hash160);
        script_pubkey.extend_from_slice(&[0x88, 0xac]);

        // The Spend Finalizer does not verify signatures, so placeholder bytes suffice.
        let mut signature = vec![0xab; 64];
        signature.push(SighashType::ALL.encode());

        pczt.transparent.inputs.push(transparent::Input {
            prevout_txid: [1; 32],
            prevout_index: 0,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: Some(REQUIRED_HEIGHT),
            script_sig: None,
            value: INPUT_VALUE.into_u64(),
            script_pubkey,
            redeem_script: None,
            partial_signatures: BTreeMap::from([(pubkey, signature)]),
            sighash_type: SighashType::ALL.encode(),
            bip32_derivation: BTreeMap::new(),
            ripemd160_preimages: BTreeMap::new(),
            sha256_preimages: BTreeMap::new(),
            hash160_preimages: BTreeMap::new(),
            hash256_preimages: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        });
        pczt.transparent.outputs.push(transparent::Output {
            value: OUTPUT_VALUE.into_u64(),
            script_pubkey: vec![0x51],
            redeem_script: None,
            bip32_derivation: BTreeMap::new(),
            user_address: None,
            proprietary: BTreeMap::new(),
        });
        #[cfg(feature = "unstable-pczt-v3")]
        if pczt.global.is_v7() {
            pczt.global.fee = Some((INPUT_VALUE - OUTPUT_VALUE).unwrap());
        }
        pczt
    }

    #[test]
    fn finalizing_spends_keeps_the_lock_time_of_an_input_with_a_required_lock_time() {
        // NU6.2 selects the v5 transaction format, NU7 selects the v6 format, and
        // `Creator::new_v7` selects the v7 format.
        let v5 = Creator::new(BranchId::Nu6_2.into(), 0, 133, Some([0; 32]), Some([0; 32]))
            .unwrap()
            .build()
            .unwrap();
        let v6 = Creator::new(BranchId::Nu7.into(), 0, 133, None, None)
            .unwrap()
            .build()
            .unwrap();
        let v7 = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), 133)
            .unwrap()
            .build()
            .unwrap();
        for pczt in [v5, v6, v7].map(with_lock_time_input) {
            let signed = pczt.clone().into_effects().unwrap();
            assert_eq!(signed.lock_time(), REQUIRED_HEIGHT);
            let finalized = SpendFinalizer::new(pczt).finalize_spends().unwrap();
            let extracted = finalized.into_effects().unwrap();
            assert_eq!(extracted.lock_time(), signed.lock_time());
        }
    }
}
