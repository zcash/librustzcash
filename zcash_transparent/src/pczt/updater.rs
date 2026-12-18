use alloc::string::String;
use alloc::vec::Vec;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use zcash_script::script::{self, Evaluable};

use crate::address::TransparentAddress;

use super::{Bip32Derivation, Bundle, Input, Output};
#[cfg(feature = "pq-verification")]
use {
    super::verify::{PqCoinError, check_pq_coin},
    super::{PqInput, PqKeyOrigin, PqOutput},
    super::{PqMetadataError, verify_pq_metadata},
    crate::bundle::pq::{Commitment, Format, Scheme, bonsai},
    alloc::collections::BTreeMap,
    zcash_script::{
        Opcode,
        opcode::{PossiblyBad, PushValue, push_value::LargeValue},
    },
};

impl<V> Bundle<V> {
    /// Updates the bundle with information provided in the given closure.
    pub fn update_with<F>(&mut self, f: F) -> Result<(), UpdaterError>
    where
        F: FnOnce(Updater<'_, V>) -> Result<(), UpdaterError>,
    {
        f(Updater(self))
    }
}

/// An updater for a transparent PCZT bundle.
pub struct Updater<'a, V>(&'a mut Bundle<V>);

impl<V> Updater<'_, V> {
    /// Updates a PQ input at `index`, or returns `InvalidIndex`.
    #[cfg(feature = "pq-verification")]
    pub fn update_pq_input_with<F>(&mut self, index: usize, f: F) -> Result<(), UpdaterError>
    where
        F: FnOnce(PqInputUpdater<'_, V>) -> Result<(), UpdaterError>,
    {
        f(PqInputUpdater(
            self.0
                .pq_inputs
                .get_mut(index)
                .ok_or(UpdaterError::InvalidIndex)?,
        ))
    }

    /// Updates a PQ output at `index`, or returns `InvalidIndex`.
    #[cfg(feature = "pq-verification")]
    pub fn update_pq_output_with<F>(&mut self, index: usize, f: F) -> Result<(), UpdaterError>
    where
        F: FnOnce(PqOutputUpdater<'_, V>) -> Result<(), UpdaterError>,
    {
        f(PqOutputUpdater(
            self.0
                .pq_outputs
                .get_mut(index)
                .ok_or(UpdaterError::InvalidIndex)?,
        ))
    }

    /// Provides read access to the bundle being updated.
    pub fn bundle(&self) -> &Bundle<V> {
        self.0
    }

    /// Updates the input at the given index with information provided in the given
    /// closure.
    pub fn update_input_with<F>(&mut self, index: usize, f: F) -> Result<(), UpdaterError>
    where
        F: FnOnce(InputUpdater<'_, V>) -> Result<(), UpdaterError>,
    {
        f(InputUpdater(
            self.0
                .inputs
                .get_mut(index)
                .ok_or(UpdaterError::InvalidIndex)?,
        ))
    }

    /// Updates the input at the given index with information provided in the given
    /// closure.
    pub fn update_output_with<F>(&mut self, index: usize, f: F) -> Result<(), UpdaterError>
    where
        F: FnOnce(OutputUpdater<'_, V>) -> Result<(), UpdaterError>,
    {
        f(OutputUpdater(
            self.0
                .outputs
                .get_mut(index)
                .ok_or(UpdaterError::InvalidIndex)?,
        ))
    }
}

#[cfg(feature = "pq-verification")]
fn validate_body(
    format: Format,
    scheme: Scheme,
    commitment: Commitment,
    body: &[u8],
    origins: &BTreeMap<[u8; bonsai::PUBLIC_KEY_BYTES], PqKeyOrigin>,
) -> Result<(), UpdaterError> {
    check_pq_coin(format, scheme, &commitment, Some(body)).map_err(|error| match error {
        PqCoinError::UnsupportedCoin => UpdaterError::UnsupportedPqCoin,
        PqCoinError::WrongBody => UpdaterError::WrongPqBody,
    })?;
    // The updater checked each key origin when it stored the origin, so only the
    // presence of each key in the new body remains to be checked.
    if origins
        .keys()
        .all(|key| pq_key_in_body(body, &bonsai::PublicKey::from_array(*key)))
    {
        Ok(())
    } else {
        Err(UpdaterError::PqKeyNotInBody)
    }
}

#[cfg(feature = "pq-verification")]
fn map_pq_metadata_error(error: PqMetadataError) -> UpdaterError {
    match error {
        PqMetadataError::UnsupportedCoin => UpdaterError::UnsupportedPqCoin,
        PqMetadataError::WrongBody => UpdaterError::WrongPqBody,
        PqMetadataError::InvalidKeyOrigin => UpdaterError::InvalidPqOrigin,
        PqMetadataError::KeyNotInBody => UpdaterError::PqKeyNotInBody,
    }
}

/// Reports whether the PCZT roles support a PQ coin with the given format and scheme.
///
/// - Preconditions: none.
/// - Inputs: `format` is the format of a PQ coin, and `scheme` is its signature scheme.
/// - Outputs: `true` if `format` is [`Format::V0`] and `scheme` is [`Scheme::BONSAI`].
///   `false` otherwise.
/// - Side effects: none.
#[cfg(feature = "pq-verification")]
pub fn supported_pq_coin(format: Format, scheme: Scheme) -> bool {
    format == Format::V0 && scheme == Scheme::BONSAI
}

#[cfg(feature = "pq-verification")]
impl PqKeyOrigin {
    /// Returns `true` if the origin is valid for a PCZT whose `Global.coin_type` is
    /// `coin_type`.
    ///
    /// The origin is valid if all of the following hold:
    /// - `coin_type` is 1 (Testnet and Regtest) or 133 (Mainnet).
    /// - The path has from [`MIN_PQ_KEY_PATH_ELEMENTS`] to [`MAX_PQ_KEY_PATH_ELEMENTS`]
    ///   elements, and each element is less than 2<sup>31</sup>.
    /// - The first element of the path is equal to `coin_type`.
    /// - The scheme is Bonsai, and the mode is 0 or 1.
    ///
    /// These rules do not depend on `zip_number`. This method does not check that the path
    /// has the form that the ZIP with the number `zip_number` specifies.
    ///
    /// [`MIN_PQ_KEY_PATH_ELEMENTS`]: super::MIN_PQ_KEY_PATH_ELEMENTS
    /// [`MAX_PQ_KEY_PATH_ELEMENTS`]: super::MAX_PQ_KEY_PATH_ELEMENTS
    pub fn check(&self, coin_type: u32) -> bool {
        /// The first hardened ZIP 32 child number.
        const HARDENED: u32 = 1 << 31;
        /// ZIP 32 coin type for Zcash test networks.
        const TESTNET_COIN_TYPE: u32 = 1;
        /// ZIP 32 coin type for Zcash Mainnet.
        const MAINNET_COIN_TYPE: u32 = 133;
        let path = self.path.as_slice();
        matches!(coin_type, TESTNET_COIN_TYPE | MAINNET_COIN_TYPE)
            && path.len() >= super::MIN_PQ_KEY_PATH_ELEMENTS
            && path.len() <= super::MAX_PQ_KEY_PATH_ELEMENTS
            && path.first() == Some(&coin_type)
            && path.iter().all(|element| *element < HARDENED)
            && self.scheme == Scheme::BONSAI.to_byte()
            && bonsai::KeyMode::from_byte(self.mode).is_some()
    }
}

#[cfg(feature = "pq-verification")]
fn validate_origin(
    format: Format,
    scheme: Scheme,
    commitment: &Commitment,
    body: Option<&[u8]>,
    pubkey: &[u8; bonsai::PUBLIC_KEY_BYTES],
    origin: &PqKeyOrigin,
    coin_type: u32,
) -> Result<(), UpdaterError> {
    verify_pq_metadata(
        format,
        scheme,
        commitment,
        body,
        core::iter::once((pubkey, origin)),
        coin_type,
    )
    .map_err(map_pq_metadata_error)?;

    /// The ZIP number of the single-key tree.
    const ZIP_333: u32 = 333;
    /// The ZIP number of the threshold key tree.
    const ZIP_48: u32 = 48;
    /// `PQScriptType` of the draft Revision 1 of ZIP 48.
    const PQ_SCRIPT_TYPE: u32 = 133_273;
    /// The external branch of ZIP 333 and the only change value in ZIP 48 Revision 1.
    const EXTERNAL_BRANCH: u32 = 0;
    /// The internal branch of ZIP 333.
    const INTERNAL_BRANCH: u32 = 1;

    // Apply the known path shapes only when adding origins to the PCZT.
    let valid_shape = match origin.zip_number {
        ZIP_333 => matches!(
            origin.path.as_slice(),
            [_, _, EXTERNAL_BRANCH | INTERNAL_BRANCH, _]
        ),
        ZIP_48 => matches!(
            origin.path.as_slice(),
            [_, _, PQ_SCRIPT_TYPE, EXTERNAL_BRANCH, _]
        ),
        _ => true,
    };
    if !valid_shape {
        return Err(UpdaterError::InvalidPqOrigin);
    }
    Ok(())
}

/// Reports whether the body of a PQ coin pushes a Bonsai public key.
///
/// - Preconditions: none.
/// - Inputs: `body` is the body of a PQ coin, as [ZIP 273] defines it. `pubkey` is a
///   Bonsai public key.
/// - Outputs: `true` if `body` has a push opcode whose data is the encoding of `pubkey`,
///   and the opcode byte is the data length (a value from `0x01` to `0x4b`). `false`
///   otherwise.
/// - Side effects: none.
///
/// [ZIP 273]: https://zips.z.cash/zip-0273
#[cfg(feature = "pq-verification")]
pub fn pq_key_in_body(body: &[u8], pubkey: &bonsai::PublicKey) -> bool {
    script::Code(body.to_vec()).parse().any(|op| {
        matches!(
            op,
            Ok(PossiblyBad::Good(Opcode::PushValue(PushValue::LargeValue(
                LargeValue::PushdataBytelength(value)
            )))) if value.as_slice() == pubkey.as_bytes()
        )
    })
}

/// An updater for a PQ transparent input.
#[cfg(feature = "pq-verification")]
pub struct PqInputUpdater<'a, V>(&'a mut PqInput<V>);

#[cfg(feature = "pq-verification")]
impl<V> PqInputUpdater<'_, V> {
    /// Sets the body if its commitment matches the spent coin.
    pub fn set_body(&mut self, body: Vec<u8>) -> Result<(), UpdaterError> {
        validate_body(
            self.0.format,
            self.0.scheme,
            self.0.commitment,
            &body,
            &self.0.key_origins,
        )?;
        self.0.body = Some(body);
        Ok(())
    }

    /// Associates a key with its registered derivation origin.
    ///
    /// Returns [`UpdaterError::InvalidPqOrigin`] if the origin fails the generic
    /// [`PqKeyOrigin::check`] or does not match the path shape of ZIP 333 or ZIP 48
    /// Revision 1 when it names one of those ZIPs.
    /// Returns [`UpdaterError::UnsupportedPqCoin`] for an unsupported coin, or
    /// [`UpdaterError::WrongPqBody`] or [`UpdaterError::PqKeyNotInBody`] if a supplied
    /// body does not match the commitment or push the key, respectively.
    pub fn set_key_origin(
        &mut self,
        pubkey: [u8; bonsai::PUBLIC_KEY_BYTES],
        origin: PqKeyOrigin,
        coin_type: u32,
    ) -> Result<(), UpdaterError> {
        validate_origin(
            self.0.format,
            self.0.scheme,
            &self.0.commitment,
            self.0.body.as_deref(),
            &pubkey,
            &origin,
            coin_type,
        )?;
        self.0.key_origins.insert(pubkey, origin);
        Ok(())
    }

    /// Stores one proprietary value.
    pub fn set_proprietary(&mut self, key: String, value: Vec<u8>) {
        self.0.proprietary.insert(key, value);
    }
}

/// An updater for a PQ transparent output.
#[cfg(feature = "pq-verification")]
pub struct PqOutputUpdater<'a, V>(&'a mut PqOutput<V>);

#[cfg(feature = "pq-verification")]
impl<V> PqOutputUpdater<'_, V> {
    /// Sets the body if its commitment matches the output.
    pub fn set_body(&mut self, body: Vec<u8>) -> Result<(), UpdaterError> {
        validate_body(
            self.0.format,
            self.0.scheme,
            self.0.commitment,
            &body,
            &self.0.key_origins,
        )?;
        self.0.body = Some(body);
        Ok(())
    }

    /// Associates a key with its registered derivation origin.
    ///
    /// Returns [`UpdaterError::InvalidPqOrigin`] if the origin fails the generic
    /// [`PqKeyOrigin::check`] or does not match the path shape of ZIP 333 or ZIP 48
    /// Revision 1 when it names one of those ZIPs.
    /// Returns [`UpdaterError::UnsupportedPqCoin`] for an unsupported coin, or
    /// [`UpdaterError::WrongPqBody`] or [`UpdaterError::PqKeyNotInBody`] if a supplied
    /// body does not match the commitment or push the key, respectively.
    pub fn set_key_origin(
        &mut self,
        pubkey: [u8; bonsai::PUBLIC_KEY_BYTES],
        origin: PqKeyOrigin,
        coin_type: u32,
    ) -> Result<(), UpdaterError> {
        validate_origin(
            self.0.format,
            self.0.scheme,
            &self.0.commitment,
            self.0.body.as_deref(),
            &pubkey,
            &origin,
            coin_type,
        )?;
        self.0.key_origins.insert(pubkey, origin);
        Ok(())
    }

    /// Sets the user-facing address of this output.
    pub fn set_user_address(&mut self, address: String) {
        self.0.user_address = Some(address);
    }

    /// Stores one proprietary value.
    pub fn set_proprietary(&mut self, key: String, value: Vec<u8>) {
        self.0.proprietary.insert(key, value);
    }
}

/// An updater for a transparent PCZT input.
pub struct InputUpdater<'a, V>(&'a mut Input<V>);

impl<V> InputUpdater<'_, V> {
    /// Sets the redeem script for this input.
    ///
    /// Returns an error if the input is not P2SH, or the given `redeem_script` does not
    /// match the input's `script_pubkey`.
    pub fn set_redeem_script(
        &mut self,
        redeem_script: script::FromChain,
    ) -> Result<(), UpdaterError> {
        if let Some(TransparentAddress::ScriptHash(hash)) =
            TransparentAddress::from_script_from_chain(&self.0.script_pubkey)
        {
            if hash[..] == crate::util::hash160::hash(&redeem_script.to_bytes())[..] {
                self.0.redeem_script = Some(redeem_script);
                Ok(())
            } else {
                Err(UpdaterError::WrongRedeemScript)
            }
        } else {
            Err(UpdaterError::NotP2sh)
        }
    }

    /// Sets the BIP 32 derivation path for the given pubkey.
    pub fn set_bip32_derivation(&mut self, pubkey: [u8; 33], derivation: Bip32Derivation) {
        self.0.bip32_derivation.insert(pubkey, derivation);
    }

    /// Stores the given value along with `key = RIPEMD160(value)`.
    pub fn set_ripemd160_preimage(&mut self, value: Vec<u8>) {
        let hash = Ripemd160::digest(&value);
        self.0.ripemd160_preimages.insert(hash.into(), value);
    }

    /// Stores the given value along with `key = SHA256(value)`.
    pub fn set_sha256_preimage(&mut self, value: Vec<u8>) {
        let hash = Sha256::digest(&value);
        self.0.sha256_preimages.insert(hash.into(), value);
    }

    /// Stores the given value along with `key = RIPEMD160(SHA256(value))`.
    pub fn set_hash160_preimage(&mut self, value: Vec<u8>) {
        let hash = crate::util::hash160::hash(&value);
        self.0.hash160_preimages.insert(hash, value);
    }

    /// Stores the given value along with `key = SHA256(SHA256(value))`.
    pub fn set_hash256_preimage(&mut self, value: Vec<u8>) {
        let hash = Sha256::digest(Sha256::digest(&value));
        self.0.hash256_preimages.insert(hash.into(), value);
    }

    /// Stores the given proprietary value at the given key.
    pub fn set_proprietary(&mut self, key: String, value: Vec<u8>) {
        self.0.proprietary.insert(key, value);
    }
}

/// An updater for a transparent PCZT output.
pub struct OutputUpdater<'a, V>(&'a mut Output<V>);

impl<V> OutputUpdater<'_, V> {
    /// Sets the redeem script for this output.
    ///
    /// Returns an error if the output is not P2SH, or the given `redeem_script` does not
    /// match the output's `script_pubkey`.
    pub fn set_redeem_script(&mut self, redeem_script: script::Redeem) -> Result<(), UpdaterError> {
        if let Some(TransparentAddress::ScriptHash(hash)) =
            TransparentAddress::from_script_pubkey(&self.0.script_pubkey)
        {
            if hash[..] == crate::util::hash160::hash(&redeem_script.to_bytes())[..] {
                self.0.redeem_script = Some(redeem_script);
                Ok(())
            } else {
                Err(UpdaterError::WrongRedeemScript)
            }
        } else {
            Err(UpdaterError::NotP2sh)
        }
    }

    /// Sets the BIP 32 derivation path for the given pubkey.
    pub fn set_bip32_derivation(&mut self, pubkey: [u8; 33], derivation: Bip32Derivation) {
        self.0.bip32_derivation.insert(pubkey, derivation);
    }

    /// Sets the user-facing address that the new note is being sent to.
    pub fn set_user_address(&mut self, user_address: String) {
        self.0.user_address = Some(user_address);
    }

    /// Stores the given proprietary value at the given key.
    pub fn set_proprietary(&mut self, key: String, value: Vec<u8>) {
        self.0.proprietary.insert(key, value);
    }
}

/// Errors that can occur while signing a transparent input in a PCZT.
#[derive(Debug)]
#[non_exhaustive]
pub enum UpdaterError {
    /// An out-of-bounds index was provided when looking up an input or output.
    InvalidIndex,
    /// A `redeem_script` can only be set on a P2SH coin.
    NotP2sh,
    /// The provided `redeem_script` does not match the input's `script_pubkey`.
    WrongRedeemScript,
    /// The PQ coin has an unsupported format or signature scheme.
    UnsupportedPqCoin,
    /// The body does not hash to the commitment.
    WrongPqBody,
    /// This key is not in a supported single-key body.
    PqKeyNotInBody,
    /// The key origin is inconsistent with the network or its registered path.
    InvalidPqOrigin,
}

#[cfg(all(test, feature = "pq-verification"))]
mod pq_tests {
    use alloc::{collections::BTreeMap, vec};

    use proptest::prelude::*;

    use crate::{
        bundle::{
            OutPoint,
            pq::{Commitment, Format, PqKeyIndex, Scheme, bonsai, bonsai::testing::arb_public_key},
            testing::arb_outpoint,
        },
        pczt::{
            Bundle, PqInput, PqKeyOrigin, PqMetadataError, PqOutput, UpdaterError,
            verify_pq_metadata,
        },
    };

    #[test]
    fn metadata_errors_retain_their_cause() {
        let key = bonsai::PublicKey::from_array([4; 40]);
        let body = key.single_key_body();
        let commitment = Commitment::from_body(&body);
        let origin = PqKeyOrigin::parse([3; 32], 333, vec![133, 0, 0, 0], 1, 0);
        let check = |body: Option<&[u8]>, key: &[u8; 40], origin: PqKeyOrigin| {
            verify_pq_metadata(
                Format::V0,
                Scheme::BONSAI,
                &commitment,
                body,
                core::iter::once((key, origin)),
                133,
            )
        };
        assert_eq!(
            check(Some(&body), &[5; 40], origin.clone()),
            Err(PqMetadataError::KeyNotInBody)
        );
        assert_eq!(
            check(
                Some(&body),
                key.as_bytes(),
                PqKeyOrigin::parse([3; 32], 333, vec![1, 0, 0, 0], 1, 0)
            ),
            Err(PqMetadataError::InvalidKeyOrigin)
        );
        assert_eq!(
            check(Some(&[0x51]), key.as_bytes(), origin),
            Err(PqMetadataError::WrongBody)
        );
    }

    #[test]
    fn origin_check_applies_the_same_rules_to_every_zip_number() {
        for zip_number in [0, 48, 333, 999, u32::MAX] {
            let check = |path: &[u32], scheme, mode| {
                PqKeyOrigin::parse([3; 32], zip_number, path.to_vec(), scheme, mode).check(1)
            };
            // The path has from 2 to 8 elements, and the coin type comes first.
            assert!(check(&[1, 7], 1, 0));
            assert!(check(&[1, 0, 2, 5], 1, 0));
            assert!(check(&[1; 8], 1, 1));
            assert!(!check(&[], 1, 0));
            assert!(!check(&[1], 1, 0));
            assert!(!check(&[1; 9], 1, 0));
            // The coin type matches the network.
            assert!(!check(&[133, 0, 0, 5], 1, 0));
            // Every element is below 2^31.
            assert!(!check(&[1, 1 << 31, 0, 5], 1, 0));
            assert!(!check(&[1, 0, 0, 1 << 31], 1, 0));
            // The scheme is Bonsai, and the mode is a Bonsai key mode.
            assert!(!check(&[1, 0, 0, 5], 2, 0));
            assert!(!check(&[1, 0, 0, 5], 1, 2));
        }
        // The coin type of the PCZT is a coin type of a Zcash network.
        assert!(!PqKeyOrigin::parse([3; 32], 333, vec![2, 0, 0, 5], 1, 0).check(2));
        assert!(PqKeyOrigin::parse([3; 32], 333, vec![133, 0, 0, 5], 1, 0).check(133));
    }

    fn pq_bundle(
        prevout: OutPoint,
        commitment: Commitment,
        body: Option<&[u8]>,
        origins: BTreeMap<[u8; bonsai::PUBLIC_KEY_BYTES], PqKeyOrigin>,
    ) -> Bundle<u64> {
        let prevout_txid = *prevout.hash();
        let prevout_index = prevout.n();
        let format = Format::V0.to_byte();
        let scheme = Scheme::BONSAI.to_byte();
        let body = body.map(<[u8]>::to_vec);
        let input_body = body.clone();
        let input_origins = origins.clone();
        let commitment = *commitment.as_bytes();
        let input = PqInput::<u64>::parse(
            prevout_txid,
            prevout_index,
            None,
            None,
            None,
            None,
            0,
            format,
            scheme,
            commitment,
            input_body,
            BTreeMap::new(),
            input_origins,
            BTreeMap::new(),
        )
        .unwrap();
        let output = PqOutput::<u64>::parse(
            0,
            format,
            scheme,
            commitment,
            body,
            origins,
            None,
            BTreeMap::new(),
        )
        .unwrap();
        Bundle::parse_with_pq(vec![], vec![], vec![input], vec![output]).unwrap()
    }

    proptest! {
        #[test]
        fn key_origin_setters_check_known_path_shapes(
            key in arb_public_key(),
            prevout in arb_outpoint(),
            fingerprint in any::<[u8; 32]>(),
            account in 0..=PqKeyIndex::MAX.to_u32(),
            index in 0..=PqKeyIndex::MAX.to_u32(),
        ) {
            // Fixed ZIP path components and representative malformed values.
            const ZIP_333: u32 = 333;
            const ZIP_48: u32 = 48;
            const UNKNOWN_ZIP: u32 = 999;
            const TESTNET_COIN_TYPE: u32 = 1;
            const ZIP_48_SCRIPT_TYPE: u32 = 133_273;
            const WRONG_SCRIPT_TYPE: u32 = ZIP_48_SCRIPT_TYPE - 1;
            const EXTERNAL: u32 = 0;
            const INTERNAL: u32 = 1;
            const UNDEFINED_SCOPE: u32 = 2;

            let body = key.single_key_body();
            let pubkey = *key.as_bytes();
            let commitment = Commitment::from_body(&body);
            let coin_type = TESTNET_COIN_TYPE;
            let mut bundle = pq_bundle(prevout, commitment, Some(&body), BTreeMap::new());
            let scheme = Scheme::BONSAI.to_byte();
            let mode = bonsai::KeyMode::Regular.to_byte();

            for (zip_number, path, exp_valid_shape) in [
                (ZIP_333, vec![coin_type, account, EXTERNAL, index], true),
                (ZIP_333, vec![coin_type, account, INTERNAL, index], true),
                (ZIP_48, vec![coin_type, account, ZIP_48_SCRIPT_TYPE, EXTERNAL, index], true),
                (UNKNOWN_ZIP, vec![coin_type, index], true),
                (ZIP_333, vec![coin_type, account, UNDEFINED_SCOPE, index], false),
                (ZIP_333, vec![coin_type, account, EXTERNAL], false),
                (ZIP_48, vec![coin_type, account, WRONG_SCRIPT_TYPE, EXTERNAL, index], false),
                (ZIP_48, vec![coin_type, account, ZIP_48_SCRIPT_TYPE, INTERNAL, index], false),
                (ZIP_48, vec![coin_type, account, ZIP_48_SCRIPT_TYPE, EXTERNAL], false),
                (ZIP_48, vec![coin_type, account, ZIP_48_SCRIPT_TYPE, EXTERNAL, index, index], false),
            ] {
                let origin = PqKeyOrigin::parse(fingerprint, zip_number, path, scheme, mode);
                let imported = verify_pq_metadata(
                    Format::V0,
                    Scheme::BONSAI,
                    &commitment,
                    Some(&body),
                    [(&pubkey, &origin)],
                    coin_type,
                );
                let previous = bundle.pq_inputs()[0].key_origins().get(&pubkey).cloned();
                let input = bundle.update_with(|mut updater| {
                    updater.update_pq_input_with(0, |mut input| {
                        let origin = origin.clone();
                        input.set_key_origin(pubkey, origin, coin_type)
                    })
                });
                let output = bundle.update_with(|mut updater| {
                    updater.update_pq_output_with(0, |mut output| {
                        let origin = origin.clone();
                        output.set_key_origin(pubkey, origin, coin_type)
                    })
                });

                prop_assert!(imported.is_ok(), "imported origin {origin:?}: {imported:?}");
                let exp_stored = if exp_valid_shape {
                    prop_assert!(input.is_ok(), "input origin {origin:?}: {input:?}");
                    prop_assert!(output.is_ok(), "output origin {origin:?}: {output:?}");
                    Some(origin)
                } else {
                    prop_assert!(
                        matches!(input, Err(UpdaterError::InvalidPqOrigin)),
                        "input origin {origin:?}: {input:?}",
                    );
                    prop_assert!(
                        matches!(output, Err(UpdaterError::InvalidPqOrigin)),
                        "output origin {origin:?}: {output:?}",
                    );
                    previous
                };
                prop_assert_eq!(
                    bundle.pq_inputs()[0].key_origins().get(&pubkey),
                    exp_stored.as_ref()
                );
                prop_assert_eq!(
                    bundle.pq_outputs()[0].key_origins().get(&pubkey),
                    exp_stored.as_ref()
                );
            }
        }
    }

    #[test]
    fn supplying_body_rechecks_preexisting_pq_origins() {
        let key = bonsai::PublicKey::from_array([4; 40]);
        let body = key.single_key_body();
        let commitment = Commitment::from_body(&body);
        let origin = PqKeyOrigin::parse([3; 32], 333, vec![133, 0, 0, 0], 1, 0);
        let prevout = OutPoint::new([1; 32], 0);
        let origins = BTreeMap::from([([5; 40], origin)]);
        let mut bundle = pq_bundle(prevout, commitment, None, origins);
        bundle
            .update_with(|mut updater: super::Updater<'_, u64>| {
                updater.update_pq_input_with(0, |mut input: super::PqInputUpdater<'_, u64>| {
                    assert!(matches!(
                        input.set_body(body.to_vec()),
                        Err(UpdaterError::PqKeyNotInBody)
                    ));
                    Ok(())
                })?;
                updater.update_pq_output_with(
                    0,
                    |mut output: super::PqOutputUpdater<'_, u64>| {
                        assert!(matches!(
                            output.set_body(body.to_vec()),
                            Err(UpdaterError::PqKeyNotInBody)
                        ));
                        Ok(())
                    },
                )?;
                Ok(())
            })
            .unwrap();
        assert!(bundle.pq_inputs[0].body.is_none());
        assert!(bundle.pq_outputs[0].body.is_none());
    }

    #[test]
    fn pq_key_must_be_a_direct_push_not_embedded_in_another_push() {
        let key = bonsai::PublicKey::from_array([4; 40]);
        let mut body = vec![41, 40];
        body.extend_from_slice(key.as_bytes());
        assert!(!super::pq_key_in_body(&body, &key));
        body.extend_from_slice(&[40]);
        body.extend_from_slice(key.as_bytes());
        assert!(super::pq_key_in_body(&body, &key));
    }
}
