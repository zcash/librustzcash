use transparent::pczt::{ParseError, Updater, UpdaterError};
use zcash_protocol::value::Zatoshis;

use crate::Pczt;

#[cfg(feature = "unstable-pczt-v3")]
use {
    crate::transparent::PqKeyOrigin,
    ::transparent::bundle::pq::{Commitment, Format, Scheme},
    alloc::{string::String, vec::Vec},
};

impl super::Updater {
    /// Supplies the body of a spent PQ coin after checking its format, scheme, and
    /// commitment. An invalid or absent input is left unchanged.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn set_pq_input_body(mut self, index: usize, body: Vec<u8>) -> Result<Self, PqUpdateError> {
        let input = self
            .pczt
            .transparent
            .pq_inputs
            .get_mut(index)
            .ok_or(PqUpdateError::InvalidIndex)?;
        check_body(input.format, input.scheme, input.commitment, &body)?;
        check_existing_keys(&body, &input.key_origins)?;
        input.body = Some(body);
        Ok(self)
    }

    /// Supplies the body of a PQ output. A body cannot be attached to an
    /// unrelated commitment.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn set_pq_output_body(
        mut self,
        index: usize,
        body: Vec<u8>,
    ) -> Result<Self, PqUpdateError> {
        let output = self
            .pczt
            .transparent
            .pq_outputs
            .get_mut(index)
            .ok_or(PqUpdateError::InvalidIndex)?;
        check_body(output.format, output.scheme, output.commitment, &body)?;
        check_existing_keys(&body, &output.key_origins)?;
        output.body = Some(body);
        Ok(self)
    }

    /// Sets a key origin for a PQ input. If a body is present, the key must
    /// appear as a direct 40-byte push; the map can hold several keys.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn set_pq_input_key_origin(
        mut self,
        index: usize,
        pubkey: [u8; 40],
        origin: PqKeyOrigin,
    ) -> Result<Self, PqUpdateError> {
        check_origin(&origin, self.pczt.global.coin_type)?;
        let input = self
            .pczt
            .transparent
            .pq_inputs
            .get_mut(index)
            .ok_or(PqUpdateError::InvalidIndex)?;
        check_key_in_body(input.body.as_deref(), &pubkey)?;
        input.key_origins.insert(pubkey, origin);
        Ok(self)
    }

    /// Sets a key origin for a PQ output. An origin alone does not establish
    /// that an output is change; a signer must derive and compare the receiver.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn set_pq_output_key_origin(
        mut self,
        index: usize,
        pubkey: [u8; 40],
        origin: PqKeyOrigin,
    ) -> Result<Self, PqUpdateError> {
        check_origin(&origin, self.pczt.global.coin_type)?;
        let output = self
            .pczt
            .transparent
            .pq_outputs
            .get_mut(index)
            .ok_or(PqUpdateError::InvalidIndex)?;
        check_key_in_body(output.body.as_deref(), &pubkey)?;
        output.key_origins.insert(pubkey, origin);
        Ok(self)
    }

    /// Sets the address shown to the recipient of a PQ output.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn set_pq_output_user_address(
        mut self,
        index: usize,
        address: String,
    ) -> Result<Self, PqUpdateError> {
        let output = self
            .pczt
            .transparent
            .pq_outputs
            .get_mut(index)
            .ok_or(PqUpdateError::InvalidIndex)?;
        output.user_address = Some(address);
        Ok(self)
    }

    /// Updates the transparent bundle with information in the given closure.
    pub fn update_transparent_with<F>(self, f: F) -> Result<Self, TransparentError>
    where
        F: FnOnce(Updater<'_, Zatoshis>) -> Result<(), UpdaterError>,
    {
        let Pczt {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
        } = self.pczt;

        let mut bundle = transparent
            .into_parsed()
            .map_err(TransparentError::Parser)?;

        bundle.update_with(f).map_err(TransparentError::Updater)?;

        Ok(Self {
            pczt: Pczt {
                global,
                transparent: crate::transparent::Bundle::serialize_from(bundle),
                sapling,
                orchard,
                ironwood,
            },
        })
    }
}

#[cfg(feature = "unstable-pczt-v3")]
fn check_body(
    format: u8,
    scheme: u8,
    commitment: [u8; 32],
    body: &[u8],
) -> Result<(), PqUpdateError> {
    if Format::from_byte(format) != Format::V0 || Scheme::from_byte(scheme) != Scheme::BONSAI {
        return Err(PqUpdateError::UnsupportedCoin);
    }
    if Commitment::from_body(body).as_bytes() != &commitment {
        return Err(PqUpdateError::WrongBody);
    }
    Ok(())
}

/// A PQ key is represented by its direct 40-byte push. An absent body does
/// not prevent attaching metadata; it cannot establish an output as change.
#[cfg(feature = "unstable-pczt-v3")]
fn check_key_in_body(body: Option<&[u8]>, pubkey: &[u8; 40]) -> Result<(), PqUpdateError> {
    if crate::validation::pq_key_in_body(body, pubkey) {
        Ok(())
    } else {
        Err(PqUpdateError::KeyNotInBody)
    }
}

#[cfg(feature = "unstable-pczt-v3")]
fn check_existing_keys(
    body: &[u8],
    origins: &alloc::collections::BTreeMap<[u8; 40], PqKeyOrigin>,
) -> Result<(), PqUpdateError> {
    for key in origins.keys() {
        check_key_in_body(Some(body), key)?;
    }
    Ok(())
}

#[cfg(feature = "unstable-pczt-v3")]
fn check_origin(origin: &PqKeyOrigin, coin_type: u32) -> Result<(), PqUpdateError> {
    if !crate::validation::valid_pq_key_origin(origin, coin_type) {
        return Err(PqUpdateError::InvalidKeyOrigin);
    }
    Ok(())
}

/// Errors when adding PQ metadata to a transparent PCZT bundle.
#[cfg(feature = "unstable-pczt-v3")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqUpdateError {
    /// The input or output index is not present.
    InvalidIndex,
    /// The coin does not use format 0 with Bonsai.
    UnsupportedCoin,
    /// The body does not hash to the coin's commitment.
    WrongBody,
    /// The key is not present in the supplied body.
    KeyNotInBody,
    /// The origin has invalid network, path, scheme, or mode fields.
    InvalidKeyOrigin,
}

#[cfg(feature = "unstable-pczt-v3")]
impl core::fmt::Display for PqUpdateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidIndex => "PQ input or output index is out of range",
            Self::UnsupportedCoin => "PQ coin format or scheme is unsupported",
            Self::WrongBody => "PQ body does not match its commitment",
            Self::KeyNotInBody => "PQ key is not in a supported body",
            Self::InvalidKeyOrigin => "PQ key origin is invalid",
        })
    }
}

#[cfg(feature = "unstable-pczt-v3")]
impl core::error::Error for PqUpdateError {}

/// Errors that can occur while updating the transparent bundle of a PCZT.
#[derive(Debug)]
pub enum TransparentError {
    Parser(ParseError),
    Updater(UpdaterError),
}

#[cfg(all(test, feature = "unstable-pczt-v3"))]
mod pq_tests {
    use alloc::{collections::BTreeMap, vec};

    use ::transparent::bundle::pq::{Commitment, bonsai};
    use zcash_protocol::consensus::{BlockHeight, BranchId};

    use super::{super::Updater, PqUpdateError};
    use crate::{
        roles::creator::Creator,
        transparent::{PqInput, PqKeyOrigin, PqOutput},
    };

    fn pczt(body: &[u8]) -> crate::Pczt {
        let mut pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(0), 133)
            .unwrap()
            .build()
            .unwrap();
        let commitment = *Commitment::from_body(body).as_bytes();
        pczt.transparent.pq_inputs.push(PqInput {
            prevout_txid: [1; 32],
            prevout_index: 0,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: 1_000,
            format: 0,
            scheme: 1,
            commitment,
            body: None,
            partial_signatures: BTreeMap::new(),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        });
        pczt.transparent.pq_outputs.push(PqOutput {
            value: 500,
            format: 0,
            scheme: 1,
            commitment,
            body: None,
            key_origins: BTreeMap::new(),
            user_address: None,
            proprietary: BTreeMap::new(),
        });
        pczt
    }

    fn origin() -> PqKeyOrigin {
        PqKeyOrigin {
            seed_fingerprint: [3; 32],
            zip_number: 333,
            coin_type: 133,
            account: 0,
            branch: 0,
            index: 0,
            scheme: 1,
            mode: 0,
        }
    }

    #[test]
    fn pq_body_hash_is_checked_before_storage() {
        let key = bonsai::PublicKey::from_array([4; 40]);
        let body = key.single_key_body();
        let updater = Updater::new(pczt(&body)).unwrap();
        assert!(matches!(
            updater.set_pq_input_body(0, vec![0]),
            Err(PqUpdateError::WrongBody)
        ));
        let updated = Updater::new(pczt(&body))
            .unwrap()
            .set_pq_input_body(0, body.to_vec())
            .unwrap()
            .set_pq_output_body(0, body.to_vec())
            .unwrap()
            .finish();
        assert_eq!(
            updated.transparent.pq_inputs[0].body.as_deref(),
            Some(&body[..])
        );
        assert_eq!(
            updated.transparent.pq_outputs[0].body.as_deref(),
            Some(&body[..])
        );
    }

    #[test]
    fn pq_change_origin_requires_matching_present_body_and_allowed_scope() {
        let key = bonsai::PublicKey::from_array([4; 40]);
        let body = key.single_key_body();
        let updater = Updater::new(pczt(&body))
            .unwrap()
            .set_pq_output_key_origin(0, *key.as_bytes(), origin())
            .unwrap();
        assert_eq!(
            updater.finish().transparent.pq_outputs[0].key_origins.len(),
            1
        );

        let updater = Updater::new(pczt(&body))
            .unwrap()
            .set_pq_output_body(0, body.to_vec())
            .unwrap();
        assert!(matches!(
            updater.set_pq_output_key_origin(0, [5; 40], origin()),
            Err(PqUpdateError::KeyNotInBody)
        ));
        let updater = Updater::new(pczt(&body))
            .unwrap()
            .set_pq_output_body(0, body.to_vec())
            .unwrap();
        let mut unsafe_origin = origin();
        unsafe_origin.branch = 1;
        updater
            .set_pq_output_key_origin(0, *key.as_bytes(), unsafe_origin)
            .unwrap();
        let mut testnet_origin = origin();
        testnet_origin.coin_type = 1;
        testnet_origin.branch = 1;
        assert_eq!(super::check_origin(&testnet_origin, 1), Ok(()));
        assert_eq!(
            super::check_origin(&testnet_origin, 133),
            Err(PqUpdateError::InvalidKeyOrigin)
        );
        for (coin_type, branch) in [(133, 2), (2, 0)] {
            let mut bad_origin = origin();
            bad_origin.coin_type = coin_type;
            bad_origin.branch = branch;
            assert_eq!(
                super::check_origin(&bad_origin, coin_type),
                Err(PqUpdateError::InvalidKeyOrigin)
            );
        }
        let updated = Updater::new(pczt(&body))
            .unwrap()
            .set_pq_output_body(0, body.to_vec())
            .unwrap()
            .set_pq_output_key_origin(0, *key.as_bytes(), origin())
            .unwrap()
            .finish();
        assert_eq!(updated.transparent.pq_outputs[0].key_origins.len(), 1);
    }

    #[test]
    fn attaching_pq_body_rechecks_all_existing_origins() {
        let key = bonsai::PublicKey::from_array([4; 40]);
        let body = key.single_key_body();
        let mut with_origins = pczt(&body);
        with_origins.transparent.pq_inputs[0]
            .key_origins
            .insert([5; 40], origin());
        with_origins.transparent.pq_outputs[0]
            .key_origins
            .insert([5; 40], origin());
        assert!(matches!(
            Updater::new(with_origins.clone())
                .unwrap()
                .set_pq_input_body(0, body.to_vec()),
            Err(PqUpdateError::KeyNotInBody)
        ));
        assert!(matches!(
            Updater::new(with_origins)
                .unwrap()
                .set_pq_output_body(0, body.to_vec()),
            Err(PqUpdateError::KeyNotInBody)
        ));

        let updated = Updater::new(pczt(&body))
            .unwrap()
            .set_pq_input_key_origin(0, *key.as_bytes(), origin())
            .unwrap()
            .set_pq_output_key_origin(0, *key.as_bytes(), origin())
            .unwrap()
            .set_pq_input_body(0, body.to_vec())
            .unwrap()
            .set_pq_output_body(0, body.to_vec())
            .unwrap()
            .finish();
        assert!(updated.transparent.pq_inputs[0].body.is_some());
        assert!(updated.transparent.pq_outputs[0].body.is_some());
    }
}
