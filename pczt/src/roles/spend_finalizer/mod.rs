//! The Spend Finalizer role (anyone can execute).
//!
//! - Combines partial transparent signatures into `script_sig`s.

use alloc::vec::Vec;

use ::transparent::sighash::{SighashPolicy, SighashType};

use crate::{ExtractError, ParsedPczt, Pczt, PqDigestError, PqInputDigest, pq_signature_digests};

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
    /// Returns [`Error::InvalidPczt`] if the PCZT has PQ inputs
    /// and a shielded delta outside the range that ZIP 248 permits for its pool.
    pub fn finalize_spends(self) -> Result<Pczt, Error> {
        self.pczt.validate().map_err(Error::InvalidPczt)?;
        let Self {
            pczt,
            sighash_policy,
        } = self;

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
            let inputs_with_digests = pq_signature_digests(&global, tx_data, &transparent)
                .map_err(|error| match error {
                    PqDigestError::Extract(error) => Error::Extract(error),
                    PqDigestError::NotV7 => Error::UnsupportedPqTransaction,
                    PqDigestError::Sighash { error, .. } => {
                        Error::Extract(ExtractError::Sighash(error))
                    }
                })?;
            let digests = inputs_with_digests
                .into_iter()
                .map(|PqInputDigest { digest, .. }| digest)
                .collect::<Vec<_>>();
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
    Extract(crate::ExtractError),
    /// PQ inputs require a version 7 transaction.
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
        let sk = secp256k1::SecretKey::from_slice(&[1; 32]).unwrap();
        let pubkey = sk
            .public_key(&secp256k1::Secp256k1::signing_only())
            .serialize();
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

#[cfg(all(test, feature = "signer"))]
mod pq_policy_tests {
    use alloc::{collections::BTreeMap, string::ToString, vec::Vec};
    use core::error::Error as StdError;
    use std::{
        collections::HashMap,
        sync::{LazyLock, Mutex},
    };

    use ::transparent::{
        bundle::pq::{
            Commitment, Format, SIGNING_CONTEXT, Scheme,
            bonsai::{self, testing::arb_public_key},
            threshold::{MIN_KEYS, ThresholdBody},
        },
        pczt::SpendFinalizerError,
        sighash::{SighashPolicy, SighashType},
    };
    use proptest::{collection, prelude::*};
    use zcash_protocol::{
        PoolType,
        consensus::{BlockHeight, BranchId, NetworkType},
        constants::testnet::COIN_TYPE,
        value::MAX_MONEY,
    };
    use zpq_blake2_160::{KeyMode, SigningKey};

    use super::{Error, SpendFinalizer};
    use crate::{
        ExtractError, Pczt, PqSignatureStatusError, ValidationError,
        orchard::testing::dummy_action,
        roles::{creator::Creator, signer::Signer},
        transparent::PqInput,
    };

    /// The expiry height that means that the transaction does not expire.
    const NO_EXPIRY: BlockHeight = BlockHeight::from_u32(0);

    /// The number of signatures that the threshold body of the surplus test requires, of
    /// its three keys.
    const REQUIRED_SIGNATURES: u8 = 2;

    /// Bytes that are not a valid Bonsai signature for any key and digest.
    const INVALID_SIGNATURE: [u8; bonsai::SIGNATURE_BYTES] = [0; bonsai::SIGNATURE_BYTES];

    /// The number of keys of the threshold body of the surplus test.
    const SURPLUS_BODY_KEYS: usize = 3;

    /// The number of keys that [`test_signing_keys`] returns. It is the most keys of a
    /// threshold body in these tests.
    const MAX_TEST_KEYS: usize = 4;

    /// The previous transaction of every PQ input in these tests. A PQ sighash depends on it,
    /// and no result of these tests does, so one value lets [`signature`] reuse signatures.
    const PREVOUT_TXID: [u8; 32] = [0x5a; 32];

    /// Returns [`MAX_TEST_KEYS`] distinct Bonsai signing keys. The values of the keys do not
    /// change the result of any test in this module, and each key takes milliseconds to
    /// generate, so all tests share the same keys.
    fn test_signing_keys() -> &'static [SigningKey; MAX_TEST_KEYS] {
        static KEYS: LazyLock<[SigningKey; MAX_TEST_KEYS]> = LazyLock::new(|| {
            core::array::from_fn(|index| {
                let seed_byte = u8::try_from(index).expect("`MAX_TEST_KEYS` is at most `u8::MAX`");
                SigningKey::from_seed(
                    KeyMode::Regular,
                    &mut [seed_byte; bonsai::SECRET_BYTES],
                    [seed_byte; bonsai::PUBLIC_SEED_BYTES],
                )
            })
        });
        &KEYS
    }

    /// Returns the public keys of the first `count` keys of [`test_signing_keys`].
    fn test_public_keys(count: usize) -> Vec<bonsai::PublicKey> {
        test_signing_keys()[..count]
            .iter()
            .map(|key| bonsai::PublicKey::from_array(key.public_key()))
            .collect()
    }

    /// Returns the signature of a key of [`test_signing_keys`] over a digest.
    ///
    /// Preconditions: `key_index` is less than [`MAX_TEST_KEYS`].
    ///
    /// Inputs:
    /// - `key_index`: the index of the signing key in [`test_signing_keys`].
    /// - `digest`: the PQ sighash to sign.
    ///
    /// Outputs: the Bonsai signature, in the [`SIGNING_CONTEXT`].
    ///
    /// Side effects: the first call for each key and digest signs, and keeps the signature for
    /// the life of the test process, because a signature takes milliseconds to create.
    fn signature(key_index: usize, digest: &[u8; 32]) -> [u8; bonsai::SIGNATURE_BYTES] {
        type SignatureCache = HashMap<(usize, [u8; 32]), [u8; bonsai::SIGNATURE_BYTES]>;
        static SIGNATURES: LazyLock<Mutex<SignatureCache>> =
            LazyLock::new(|| Mutex::new(HashMap::new()));
        if let Some(signature) = SIGNATURES.lock().unwrap().get(&(key_index, *digest)) {
            return *signature;
        }
        let signature = test_signing_keys()[key_index]
            .sign(digest, SIGNING_CONTEXT)
            .unwrap();
        *SIGNATURES
            .lock()
            .unwrap()
            .entry((key_index, *digest))
            .or_insert(signature)
    }

    /// Generates the number of keys of a threshold body, from [`MIN_KEYS`] to
    /// [`MAX_TEST_KEYS`]; a threshold from 1 to the number of keys; and for each key whether it
    /// signs.
    fn arb_threshold_signing() -> impl Strategy<Value = (usize, u8, Vec<bool>)> {
        (MIN_KEYS..=MAX_TEST_KEYS).prop_flat_map(|key_count| {
            let max_required =
                u8::try_from(key_count).expect("`MAX_TEST_KEYS` is at most `u8::MAX`");
            let signs = collection::vec(any::<bool>(), key_count);
            (Just(key_count), 1..=max_required, signs)
        })
    }

    /// Returns an empty version 7 PCZT for the testnet.
    fn empty_v7_pczt() -> Pczt {
        Creator::new_v7(BranchId::Nu8, NO_EXPIRY, COIN_TYPE)
            .unwrap()
            .build()
            .unwrap()
    }

    /// A zero-valued PQ input with the body `body`. The index distinguishes outpoints in
    /// multi-input tests.
    fn pq_input(prevout_txid: [u8; 32], prevout_index: u32, body: Vec<u8>) -> PqInput {
        PqInput {
            prevout_txid,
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

    proptest! {
        #[test]
        fn pq_finalization_rejects_a_negative_v7_shielded_delta(
            prevout_txid in any::<[u8; 32]>(),
            commitment in any::<[u8; 32]>(),
            orchard_deficit in 1..=MAX_MONEY,
        ) {
            let mut pczt = empty_v7_pczt();
            pczt.transparent.pq_inputs.push(PqInput {
                prevout_txid,
                prevout_index: 0,
                sequence: None,
                required_time_lock_time: None,
                required_height_lock_time: None,
                input_script: None,
                value: 0,
                format: Format::V0.to_byte(),
                scheme: Scheme::BONSAI.to_byte(),
                commitment,
                body: None,
                partial_signatures: BTreeMap::new(),
                key_origins: BTreeMap::new(),
                proprietary: BTreeMap::new(),
            });
            pczt.orchard.actions.push(dummy_action());
            pczt.orchard.value_sum = (orchard_deficit, true);

            let status = pczt.pq_signature_status();
            let finalized = SpendFinalizer::new(pczt).finalize_spends();

            prop_assert!(matches!(
                status,
                Err(PqSignatureStatusError::Extract(ExtractError::InvalidPczt(
                    ValidationError::NegativeShieldedBalance(PoolType::ORCHARD)
                )))
            ));
            prop_assert!(matches!(
                finalized,
                Err(Error::InvalidPczt(
                    ValidationError::NegativeShieldedBalance(PoolType::ORCHARD)
                ))
            ));
        }

        #[test]
        fn pq_signature_status_verifies_surplus_signatures_for_each_input(
            outsider in arb_public_key(),
        ) {
            let member_keys = test_public_keys(SURPLUS_BODY_KEYS);
            prop_assume!(!member_keys.contains(&outsider));
            let threshold = ThresholdBody::new(REQUIRED_SIGNATURES, member_keys.clone())
                .expect("the test keys are distinct");
            let [_, _, surplus_key] = *threshold.keys() else {
                unreachable!("the body has three keys");
            };
            let surplus_index = member_keys
                .iter()
                .position(|key| *key == surplus_key)
                .unwrap();
            let mut pczt = empty_v7_pczt();
            pczt.transparent.pq_inputs = vec![
                pq_input(PREVOUT_TXID, 0, surplus_key.single_key_body().to_vec()),
                pq_input(PREVOUT_TXID, 1, threshold.to_body().0),
            ];
            let signer = Signer::new(pczt.clone(), NetworkType::Test).unwrap();
            let first_digest = signer.pq_sighash(0).unwrap();
            let second_digest = signer.pq_sighash(1).unwrap();
            prop_assert_ne!(first_digest, second_digest);
            for (index, key) in member_keys.iter().enumerate() {
                pczt.transparent.pq_inputs[1]
                    .partial_signatures
                    .insert(*key.as_bytes(), signature(index, &second_digest));
            }
            let first_signature = signature(surplus_index, &first_digest);
            pczt.transparent.pq_inputs[0]
                .partial_signatures
                .insert(*surplus_key.as_bytes(), first_signature);
            // An unrelated signature, even one that fails verification, does not count.
            pczt.transparent.pq_inputs[1]
                .partial_signatures
                .insert(*outsider.as_bytes(), INVALID_SIGNATURE);

            let statuses = pczt.pq_signature_status().unwrap();
            let finalized = SpendFinalizer::new(pczt.clone()).finalize_spends();

            prop_assert_eq!(statuses.len(), 2);
            prop_assert_eq!(statuses[0].required(), 1);
            prop_assert_eq!(statuses[0].signed_keys(), &[surplus_key]);
            prop_assert!(statuses[0].is_complete());
            prop_assert_eq!(statuses[1].required(), REQUIRED_SIGNATURES);
            prop_assert_eq!(statuses[1].signed_keys(), threshold.keys());
            prop_assert!(statuses[1].missing_keys().is_empty());
            prop_assert!(statuses[1].is_complete());
            prop_assert!(finalized.is_ok());

            // The last key supplies a genuine signature, but for the first input's digest.
            pczt.transparent.pq_inputs[1]
                .partial_signatures
                .insert(*surplus_key.as_bytes(), first_signature);

            let status = pczt.pq_signature_status();
            let finalized = SpendFinalizer::new(pczt).finalize_spends();

            let status_source = status
                .as_ref()
                .err()
                .and_then(StdError::source)
                .map(ToString::to_string);
            let exp_source = SpendFinalizerError::InvalidPqSignature {
                input_index: 1,
                key: surplus_key,
            }
            .to_string();
            prop_assert_eq!(status_source, Some(exp_source));
            prop_assert!(matches!(
                status,
                Err(PqSignatureStatusError::Input {
                    index: 1,
                    error: SpendFinalizerError::InvalidPqSignature { input_index: 1, key },
                }) if key == surplus_key
            ),
                "{:?}",
                status
            );
            prop_assert!(matches!(
                finalized,
                Err(Error::TransparentFinalize(
                    SpendFinalizerError::InvalidPqSignature { input_index: 1, key }
                )) if key == surplus_key
            ),
                "{:?}",
                finalized
            );
        }

        #[test]
        fn pq_signature_status_predicts_finalization(
            (key_count, required, signs) in arb_threshold_signing(),
        ) {
            let member_keys = test_public_keys(key_count);
            let threshold = ThresholdBody::new(required, member_keys.clone())
                .expect("the test keys are distinct, and the threshold is at most their number");
            let mut pczt = empty_v7_pczt();
            pczt.transparent
                .pq_inputs
                .push(pq_input(PREVOUT_TXID, 0, threshold.to_body().0));
            let digest = Signer::new(pczt.clone(), NetworkType::Test).unwrap().pq_sighash(0).unwrap();
            for (index, (key, signs)) in member_keys.iter().zip(&signs).enumerate() {
                if *signs {
                    pczt.transparent.pq_inputs[0]
                        .partial_signatures
                        .insert(*key.as_bytes(), signature(index, &digest));
                }
            }
            let signers = member_keys
                .iter()
                .zip(&signs)
                .filter_map(|(key, signs)| signs.then_some(*key))
                .collect::<Vec<_>>();
            let (exp_signed, exp_missing): (Vec<_>, Vec<_>) = threshold
                .keys()
                .iter()
                .copied()
                .partition(|key| signers.contains(key));
            let exp_complete = signers.len() >= usize::from(required);

            let status = pczt.pq_signature_status().unwrap();
            let finalized = SpendFinalizer::new(pczt).finalize_spends();

            prop_assert_eq!(status.len(), 1);
            prop_assert_eq!(status[0].required(), required);
            prop_assert_eq!(status[0].signed_keys(), &exp_signed[..]);
            prop_assert_eq!(status[0].missing_keys(), &exp_missing[..]);
            prop_assert_eq!(status[0].is_complete(), exp_complete);
            if exp_complete {
                prop_assert!(finalized.is_ok(), "{:?}", finalized.err());
            } else {
                prop_assert!(
                    matches!(
                        finalized,
                        Err(Error::TransparentFinalize(
                            SpendFinalizerError::MissingPqSignatures {
                                input_index: 0,
                                found,
                                required: found_required,
                            }
                        )) if found == signers.len() && found_required == required
                    ),
                    "{:?}",
                    finalized
                );
            }
        }

        #[test]
        fn pq_inputs_require_a_v7_transaction(
            key in arb_public_key(),
            prevout_txid in any::<[u8; 32]>(),
        ) {
            let expiry_height = u32::from(NO_EXPIRY);
            // NU7 selects the version 6 transaction format.
            let mut pczt =
                Creator::new(BranchId::Nu7.into(), expiry_height, COIN_TYPE, None, None)
                    .unwrap()
                    .build()
                    .unwrap();
            let body = key.single_key_body();
            pczt.transparent
                .pq_inputs
                .push(pq_input(prevout_txid, 0, body.to_vec()));

            let status = pczt.pq_signature_status();
            let finalized = SpendFinalizer::new(pczt).finalize_spends();

            prop_assert!(
                matches!(
                    status,
                    Err(PqSignatureStatusError::Extract(ExtractError::InvalidPczt(
                        ValidationError::PqRequiresV7
                    )))
                ),
                "{:?}",
                status
            );
            prop_assert!(
                matches!(finalized, Err(Error::InvalidPczt(ValidationError::PqRequiresV7))),
                "{:?}",
                finalized
            );
        }
    }

    #[test]
    fn pq_finalization_respects_sighash_policy() {
        let exp_key = test_public_keys(1)[0];
        let body = exp_key.single_key_body();
        let mut pczt = empty_v7_pczt();
        pczt.transparent
            .pq_inputs
            .push(pq_input(PREVOUT_TXID, 0, body.to_vec()));

        let unsigned = pczt.pq_signature_status().unwrap();

        assert_eq!(unsigned.len(), 1);
        assert_eq!(unsigned[0].required(), 1);
        assert!(unsigned[0].signed_keys().is_empty());
        assert_eq!(unsigned[0].missing_keys(), &[exp_key]);
        assert!(!unsigned[0].is_complete());

        let digest = Signer::new(pczt.clone(), NetworkType::Test)
            .unwrap()
            .pq_sighash(0)
            .unwrap();
        pczt.transparent.pq_inputs[0]
            .partial_signatures
            .insert(*exp_key.as_bytes(), signature(0, &digest));
        for policy in [
            SighashPolicy::EMPTY,
            SighashPolicy::EMPTY.permitting(SighashType::NONE),
        ] {
            let finalized = SpendFinalizer::new(pczt.clone())
                .with_sighash_policy(policy)
                .finalize_spends();
            assert!(matches!(
                finalized,
                Err(Error::TransparentFinalize(
                    SpendFinalizerError::DisallowedSighashType(SighashType::ALL)
                ))
            ));
        }

        let signed = pczt.pq_signature_status().unwrap();
        let finalized = SpendFinalizer::new(pczt)
            .with_sighash_policy(SighashPolicy::ANY)
            .finalize_spends()
            .unwrap();

        assert_eq!(signed[0].signed_keys(), &[exp_key]);
        assert!(signed[0].missing_keys().is_empty());
        assert!(signed[0].is_complete());
        assert!(finalized.transparent.pq_inputs[0].input_script.is_some());
    }

    #[test]
    fn pq_signature_status_checks_effects_without_pq_inputs() {
        let expiry_height = u32::from(NO_EXPIRY);
        let mut pczt = Creator::new(BranchId::Nu8.into(), expiry_height, COIN_TYPE, None, None)
            .unwrap()
            .build()
            .unwrap();

        let status = pczt.pq_signature_status().unwrap();

        assert!(status.is_empty());

        const INVALID_VERSION_GROUP_ID: u32 = 0;
        pczt.global.version_group_id = INVALID_VERSION_GROUP_ID;

        let status = pczt.pq_signature_status();

        assert!(matches!(
            status,
            Err(PqSignatureStatusError::Extract(
                ExtractError::UnsupportedTxVersion { .. }
            ))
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
        let sk = secp256k1::SecretKey::from_slice(&[1; 32]).unwrap();
        let pubkey = sk
            .public_key(&secp256k1::Secp256k1::signing_only())
            .serialize();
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
