//! The PCZT v3 encoding for V7 transactions, as specified in [ZIP 374].
//!
//! The NU8 transparent, Sapling, Orchard and Ironwood bundle slots are
//! represented, including post-quantum transparent inputs and outputs.
//!
//! # Differences from ZIP 374
//!
//! The encoding follows [ZIP 374]. The roles of this crate differ from it in these points:
//!
//! - The Spend Finalizer recognizes a threshold body only with 2 to 20 keys, as the draft
//!   Revision 1 of [ZIP 48] specifies. ZIP 374 gives the threshold body form to bodies
//!   with 1 to 200 keys. The Spend Finalizer returns an error for a PQ input whose body
//!   has another form.
//! - The Spend Finalizer returns an error if a stored signature of a PQ input does not
//!   verify. ZIP 374 uses the valid signatures, and ignores the others.
//! - The Spend Finalizer finalizes every PQ input, or returns an error and finalizes none.
//!   ZIP 374 describes the finalization of each input on its own.
//! - Decoding rejects data after the end of the encoding. ZIP 374 permits this, and
//!   states that its reference implementation ignores such data.
//! - Decoding rejects an encoding that is not canonical: a varint that is longer than it
//!   needs to be, a map that repeats a key or holds its keys out of order, or an empty
//!   bundle that is present instead of absent. ZIP 374 permits a decoder to accept these.
//! - Parsing accepts a PQ key origin whose first path element is not
//!   `Global.coin_type`. ZIP 374 requires the two to be equal. A signer that reads key
//!   origins with `zcash_keys` does not derive a key from such an origin.
//!
//! [ZIP 374]: https://zips.z.cash/zip-0374
//! [ZIP 48]: https://zips.z.cash/zip-0048

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use zcash_protocol::{
    constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID},
    value::Zatoshis,
};

use crate::{EncodingError, ParseError, common, orchard, sapling, transparent};

/// The version-specific wire representation of a V7 PCZT.
///
/// Construct with [`TryFrom<crate::Pczt>`]. V5/V6 transactions cannot be converted
/// to v3 without changing their transaction version.
///
/// Orchard-protocol action fields are uncompressed. Encoding resolves compact
/// fields when the `orchard` feature is enabled, or returns
/// [`EncodingError::UnresolvedOrchardFields`] if the required fields are unavailable.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pczt {
    global: Global,
    transparent: Option<TransparentBundle>,
    sapling: Option<sapling::v3::Bundle>,
    orchard: Option<orchard::v3::Bundle>,
    ironwood: Option<orchard::v3::Bundle>,
}

// Serialization-critical: fields occur in the order specified by ZIP 374.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Global {
    tx_version: u32,
    version_group_id: u32,
    consensus_branch_id: u32,
    fallback_lock_time: Option<u32>,
    expiry_height: u32,
    fee: u64,
    zip233_amount: u64,
    coin_type: u32,
    tx_modifiable: u8,
    proprietary: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TransparentBundle {
    inputs: Vec<transparent::Input>,
    outputs: Vec<transparent::Output>,
    pq_inputs: Vec<transparent::PqInput>,
    pq_outputs: Vec<transparent::PqOutput>,
}

fn valid_global(version: u32, group: u32, flags: u8) -> bool {
    version == V7_TX_VERSION
        && group == V7_VERSION_GROUP_ID
        && flags & !common::MODIFIABLE_FLAGS == 0
}

impl TryFrom<crate::Pczt> for Pczt {
    type Error = EncodingError;

    /// Converts a V7 PCZT, rejecting missing amounts or invalid version/flag fields.
    fn try_from(pczt: crate::Pczt) -> Result<Self, Self::Error> {
        pczt.validate().map_err(EncodingError::InvalidPczt)?;
        if !pczt.global.is_v7() {
            return Err(EncodingError::UnsupportedTxVersion);
        }
        let global = pczt.global;
        if !valid_global(
            global.tx_version,
            global.version_group_id,
            global.tx_modifiable,
        ) {
            return Err(EncodingError::InvalidV3Global);
        }
        Ok(Self {
            global: Global {
                tx_version: global.tx_version,
                version_group_id: global.version_group_id,
                consensus_branch_id: global.consensus_branch_id,
                fallback_lock_time: global.fallback_lock_time,
                expiry_height: global.expiry_height,
                fee: global.fee.ok_or(EncodingError::InvalidV3Global)?.into_u64(),
                zip233_amount: global.zip233_amount.into_u64(),
                coin_type: global.coin_type,
                tx_modifiable: global.tx_modifiable,
                proprietary: global.proprietary,
            },
            transparent: (pczt.transparent != transparent::EMPTY_BUNDLE).then_some(
                TransparentBundle {
                    inputs: pczt.transparent.inputs,
                    outputs: pczt.transparent.outputs,
                    pq_inputs: pczt.transparent.pq_inputs,
                    pq_outputs: pczt.transparent.pq_outputs,
                },
            ),
            sapling: (pczt.sapling != sapling::EMPTY_BUNDLE).then(|| pczt.sapling.into()),
            orchard: (pczt.orchard != orchard::EMPTY_ORCHARD)
                .then(|| pczt.orchard.try_into())
                .transpose()?,
            ironwood: (pczt.ironwood != orchard::EMPTY_IRONWOOD)
                .then(|| pczt.ironwood.try_into())
                .transpose()?,
        })
    }
}

impl Pczt {
    /// Serializes this PCZT with the v3 header.
    pub fn serialize(&self) -> Vec<u8> {
        let bytes = crate::serialize_header(crate::MAGIC_BYTES, crate::PCZT_VERSION_3);
        postcard::to_extend(self, bytes).expect("can serialize into memory")
    }

    fn into_logical(self) -> Result<crate::Pczt, ParseError> {
        let pczt = self.into_unvalidated()?;
        pczt.validate().map_err(ParseError::InvalidPczt)?;
        Ok(pczt)
    }

    fn into_unvalidated(self) -> Result<crate::Pczt, ParseError> {
        let global = self.global;
        if global.tx_version != V7_TX_VERSION {
            return Err(ParseError::UnsupportedTxVersion(global.tx_version));
        }
        if !valid_global(
            global.tx_version,
            global.version_group_id,
            global.tx_modifiable,
        ) {
            return Err(ParseError::InvalidV3Global);
        }
        Ok(crate::Pczt {
            global: common::Global {
                tx_version: global.tx_version,
                version_group_id: global.version_group_id,
                consensus_branch_id: global.consensus_branch_id,
                fallback_lock_time: global.fallback_lock_time,
                expiry_height: global.expiry_height,
                fee: Some(Zatoshis::from_u64(global.fee).map_err(|_| ParseError::InvalidV3Global)?),
                zip233_amount: Zatoshis::from_u64(global.zip233_amount)
                    .map_err(|_| ParseError::InvalidV3Global)?,
                coin_type: global.coin_type,
                tx_modifiable: global.tx_modifiable,
                proprietary: global.proprietary,
            },
            transparent: self
                .transparent
                .map(|bundle| transparent::Bundle {
                    inputs: bundle.inputs,
                    outputs: bundle.outputs,
                    pq_inputs: bundle.pq_inputs,
                    pq_outputs: bundle.pq_outputs,
                })
                .unwrap_or(transparent::EMPTY_BUNDLE),
            sapling: self
                .sapling
                .map(Into::into)
                .unwrap_or(sapling::EMPTY_BUNDLE),
            orchard: self
                .orchard
                .map(Into::into)
                .unwrap_or(orchard::EMPTY_ORCHARD),
            ironwood: self
                .ironwood
                .map(Into::into)
                .unwrap_or(orchard::EMPTY_IRONWOOD),
        })
    }
}

/// Parses the body of a v3 PCZT, which must be the canonical encoding of its PCZT: the
/// encoding that [`Pczt::serialize`] produces for it.
///
/// Rejects data after the PCZT, varints that are longer than they need to be, map keys
/// that repeat or are out of order, and a bundle that is present but empty, which the
/// canonical encoding writes as absent.
pub(crate) fn parse_body(body: &[u8]) -> Result<crate::Pczt, ParseError> {
    let (wire, remaining) = postcard::take_from_bytes::<Pczt>(body).map_err(ParseError::Invalid)?;
    if !remaining.is_empty() {
        return Err(ParseError::TrailingData);
    }
    let reencoded = postcard::to_allocvec(&wire).map_err(ParseError::Invalid)?;
    if reencoded != body {
        return Err(ParseError::NonCanonical);
    }
    let present = [
        wire.transparent.is_some(),
        wire.sapling.is_some(),
        wire.orchard.is_some(),
        wire.ironwood.is_some(),
    ];
    let pczt = wire.into_logical()?;
    let empty = [
        pczt.transparent == transparent::EMPTY_BUNDLE,
        pczt.sapling == sapling::EMPTY_BUNDLE,
        pczt.orchard == orchard::EMPTY_ORCHARD,
        pczt.ironwood == orchard::EMPTY_IRONWOOD,
    ];
    if present
        .iter()
        .zip(empty)
        .any(|(present, empty)| *present && empty)
    {
        return Err(ParseError::NonCanonical);
    }
    Ok(pczt)
}

#[cfg(test)]
mod tests {
    use ::transparent::bundle::pq::Commitment;
    use proptest::prelude::*;
    use zcash_protocol::{
        PoolType,
        consensus::{BlockHeight, BranchId},
        constants::{V5_TX_VERSION, mainnet},
        value::{MAX_MONEY, testing::arb_zatoshis},
    };

    use super::{Pczt as V3Pczt, *};
    use crate::{
        EncodingVersion, PCZT_VERSION_2, Pczt, ValidationError,
        common::{EXPIRY_DISABLED, LOCK_TIME_THRESHOLD, determine_lock_time},
        roles::{
            combiner::{Combiner, Error as CombineError},
            creator::Creator,
            low_level_signer::Signer as LowLevelSigner,
        },
        v1, v2,
    };

    /// An independently encoded empty NU8 V7 PCZT, fee 7, ZIP 233 amount 11.
    const V3_VECTOR: &str = "50435a540300000007a0c69ebc0892e18497040000070b8501830000000000";
    /// The frozen v2 global layout followed by four absent bundles.
    const V2_VECTOR: &str = "50435a54020000000698ed92c40d92e184970400008501830000000000";
    /// The frozen v1 encoding of an empty V5 transaction with zeroed shielded anchors.
    const V1_VECTOR: &str = "50435a5401000000058ace9cb502d5a09cc70c00008501830000000000000000000000000000000000000000000000000000000000000000000000000000000003000000000000000000000000000000000000000000000000000000000000000000000000";

    fn empty() -> Pczt {
        let consensus_branch_id = BranchId::Nu8;
        let expiry_height = BlockHeight::from_u32(EXPIRY_DISABLED);
        let coin_type = mainnet::COIN_TYPE;
        Creator::new_v7(consensus_branch_id, expiry_height, coin_type)
            .unwrap()
            .with_v7_amounts(Zatoshis::const_from_u64(7), Zatoshis::const_from_u64(11))
            .unwrap()
            .build()
            .unwrap()
    }

    fn empty_transparent() -> TransparentBundle {
        TransparentBundle {
            inputs: vec![],
            outputs: vec![],
            pq_inputs: vec![],
            pq_outputs: vec![],
        }
    }

    #[test]
    fn dependency_constrained_signer_checks_stored_v7_accounting() {
        let consensus_branch_id = BranchId::Nu8;
        let expiry_height = BlockHeight::from_u32(EXPIRY_DISABLED);
        let coin_type = mainnet::COIN_TYPE;
        let balanced = Creator::new_v7(consensus_branch_id, expiry_height, coin_type)
            .unwrap()
            .build()
            .unwrap();
        assert!(LowLevelSigner::new(balanced.clone()).is_ok());
        assert!(matches!(
            LowLevelSigner::new(empty()),
            Err(ValidationError::ValueImbalance)
        ));
        for pool in [PoolType::SAPLING, PoolType::ORCHARD, PoolType::IRONWOOD] {
            let mut invalid = balanced.clone();
            match pool {
                PoolType::SAPLING => invalid.sapling.value_sum = 1,
                PoolType::ORCHARD => invalid.orchard.value_sum = (1, false),
                PoolType::IRONWOOD => invalid.ironwood.value_sum = (1, true),
                _ => unreachable!(),
            }
            assert!(matches!(
                LowLevelSigner::new(invalid),
                Err(ValidationError::NonzeroEmptyBundle(p)) if p == pool
            ));
        }
    }

    #[test]
    fn independent_vectors_and_version_boundaries() {
        let pczt = empty();
        let (version, bytes) = pczt.clone().serialize_with_version().unwrap();
        assert_eq!(version, EncodingVersion::V3);
        assert_eq!(bytes, hex::decode(V3_VECTOR).unwrap());
        let decoded = Pczt::parse(&bytes).unwrap();
        assert_eq!(decoded.global.fee(), Some(Zatoshis::const_from_u64(7)));
        assert_eq!(decoded.global.zip233_amount(), Zatoshis::const_from_u64(11));
        assert_eq!(decoded.clone().serialize().unwrap(), bytes);
        assert_eq!(decoded.transparent, transparent::EMPTY_BUNDLE);
        assert_eq!(decoded.sapling, sapling::EMPTY_BUNDLE);
        assert_eq!(decoded.orchard, orchard::EMPTY_ORCHARD);
        assert_eq!(decoded.ironwood, orchard::EMPTY_IRONWOOD);
        assert!(matches!(
            v1::Pczt::try_from(pczt.clone()),
            Err(EncodingError::UnsupportedTxVersion)
        ));
        assert!(matches!(
            v2::Pczt::try_from(pczt),
            Err(EncodingError::UnsupportedTxVersion)
        ));

        let consensus_branch_id = BranchId::Nu8.into();
        let expiry_height = EXPIRY_DISABLED;
        let coin_type = mainnet::COIN_TYPE;
        let sapling_anchor = None;
        let orchard_anchor = None;
        let legacy = Creator::new(
            consensus_branch_id,
            expiry_height,
            coin_type,
            sapling_anchor,
            orchard_anchor,
        )
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(
            legacy.clone().serialize().unwrap(),
            hex::decode(V2_VECTOR).unwrap()
        );
        assert!(matches!(
            V3Pczt::try_from(legacy),
            Err(EncodingError::UnsupportedTxVersion)
        ));
        let v1_legacy = Creator::new(
            BranchId::Nu6.into(),
            EXPIRY_DISABLED,
            mainnet::COIN_TYPE,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(
            v1_legacy.clone().serialize().unwrap(),
            hex::decode(V1_VECTOR).unwrap()
        );
        assert!(Pczt::parse(&hex::decode(V1_VECTOR).unwrap()).is_ok());
        let mut wrong_header = bytes;
        wrong_header[4..8].copy_from_slice(&PCZT_VERSION_2.to_le_bytes());
        assert!(Pczt::parse(&wrong_header).is_err());
    }

    #[test]
    fn canonical_empty_bundles_and_metadata_are_lossless() {
        let mut pczt = empty();
        pczt.transparent.outputs.push(transparent::Output {
            value: 1,
            script_pubkey: vec![0x51],
            redeem_script: None,
            bip32_derivation: BTreeMap::new(),
            user_address: Some("recipient".into()),
            proprietary: BTreeMap::from([("private".into(), vec![2, 3])]),
        });
        pczt.sapling.anchor = Some([4; 32]);
        pczt.orchard.flags = 0;
        pczt.orchard.anchor = Some([5; 32]);
        pczt.ironwood.anchor = Some([6; 32]);
        pczt.global.proprietary.insert("private".into(), vec![7, 8]);
        let encoded = V3Pczt::try_from(pczt.clone()).unwrap();
        assert!(encoded.transparent.is_some());
        assert!(encoded.sapling.is_some());
        assert!(encoded.orchard.is_some());
        assert!(encoded.ironwood.is_some());
        let bytes = encoded.serialize();
        let decoded = Pczt::parse(&bytes).unwrap();
        assert_eq!(decoded.transparent, pczt.transparent);
        assert_eq!(decoded.sapling, pczt.sapling);
        assert_eq!(decoded.orchard, pczt.orchard);
        assert_eq!(decoded.ironwood, pczt.ironwood);
        assert_eq!(decoded.global.proprietary, pczt.global.proprietary);
        assert_eq!(decoded.serialize().unwrap(), bytes);

        // The canonical encoding writes an empty bundle as absent.
        let mut wire = V3Pczt::try_from(empty()).unwrap();
        wire.transparent = Some(empty_transparent());
        assert!(matches!(
            Pczt::parse(&wire.serialize()),
            Err(ParseError::NonCanonical)
        ));
    }

    /// The byte offset of the transaction version, the first field after the header.
    const TX_VERSION_OFFSET: usize = 8;
    /// The number of bytes after `Global.proprietary` in [`V3_VECTOR`]: the four absent
    /// bundles.
    const ABSENT_BUNDLES_BYTES: usize = 4;

    #[test]
    fn parsing_rejects_noncanonical_encodings() {
        let canonical = hex::decode(V3_VECTOR).unwrap();
        // `Global.proprietary` is the byte before the four absent bundles.
        let proprietary = canonical.len() - ABSENT_BUNDLES_BYTES - 1;
        let edited = |range: core::ops::Range<usize>, bytes: &[u8]| {
            let mut edited = canonical.clone();
            edited.splice(range, bytes.iter().copied());
            edited
        };
        let noncanonical = [
            // The transaction version 7 as a two-byte varint.
            edited(TX_VERSION_OFFSET..TX_VERSION_OFFSET + 1, &[0x87, 0x00]),
            // A map with the key `k` twice.
            edited(
                proprietary..proprietary + 1,
                &[2, 1, b'k', 1, 1, 1, b'k', 1, 2],
            ),
            // A map with the keys `z` and `a`, in that order.
            edited(proprietary..proprietary + 1, &[2, 1, b'z', 0, 1, b'a', 0]),
        ];

        assert!(Pczt::parse(&canonical).is_ok());
        for bytes in noncanonical {
            assert!(
                matches!(Pczt::parse(&bytes), Err(ParseError::NonCanonical)),
                "{}",
                hex::encode(&bytes)
            );
        }
    }

    #[test]
    fn review_zero_anchors_on_empty_bundles_are_preserved() {
        let mut pczt = empty();
        pczt.sapling.anchor = Some([0; 32]);
        pczt.orchard.anchor = Some([0; 32]);
        pczt.ironwood.anchor = Some([0; 32]);
        let parsed = Pczt::parse(&pczt.serialize().unwrap()).unwrap();
        assert_eq!(
            (
                parsed.sapling.anchor,
                parsed.orchard.anchor,
                parsed.ironwood.anchor,
            ),
            (Some([0; 32]), Some([0; 32]), Some([0; 32]))
        );
    }

    #[test]
    fn exact_empty_pq_layout_and_nonempty_round_trip() {
        let mut wire = V3Pczt::try_from(empty()).unwrap();
        wire.transparent = Some(empty_transparent());
        let bytes = wire.serialize();
        // Some(transparent), four empty lists, then three absent shielded bundles.
        assert_eq!(&bytes[bytes.len() - 8..], &[1, 0, 0, 0, 0, 0, 0, 0]);
        let mut pczt = empty();
        let origin = transparent::PqKeyOrigin {
            seed_fingerprint: [0xa5; 32],
            zip_number: 333,
            path: vec![mainnet::COIN_TYPE, 2, 1, 7],
            scheme: 1,
            mode: 0,
        };
        let key = [0x32; 40];
        // The single-key body of `key`: a push of the key, then `OP_CHECKPQSIG`.
        let body = [&[0x28][..], &key, &[0xba]].concat();
        assert_eq!(
            body,
            ::transparent::bundle::pq::bonsai::PublicKey::from_array(key).single_key_body()
        );
        let commitment = *Commitment::from_body(&body).as_bytes();
        pczt.transparent.pq_inputs.push(transparent::PqInput {
            prevout_txid: [0x11; 32],
            prevout_index: 4,
            sequence: Some(12),
            required_time_lock_time: None,
            required_height_lock_time: Some(100),
            input_script: Some(vec![0x51, 0x52]),
            value: 30,
            format: 0,
            scheme: 1,
            commitment,
            body: Some(body.clone()),
            partial_signatures: BTreeMap::from([(key, [0x7a; 7812])]),
            key_origins: BTreeMap::from([(key, origin.clone())]),
            proprietary: BTreeMap::from([("input".into(), vec![3])]),
        });
        pczt.transparent.pq_outputs.push(transparent::PqOutput {
            value: 12,
            format: 0,
            scheme: 1,
            commitment,
            body: Some(body),
            key_origins: BTreeMap::from([(key, origin)]),
            user_address: Some("recipient".into()),
            proprietary: BTreeMap::from([("output".into(), vec![4])]),
        });
        assert!(pczt.has_data_in_pool(PoolType::LEGACY_TRANSPARENT));
        let (version, bytes) = pczt.clone().serialize_with_version().unwrap();
        assert_eq!(version, EncodingVersion::V3);
        // ZIP 374's field sequence encoded directly as Postcard varints,
        // option tags, fixed arrays and length-prefixed lists. In particular,
        // the Bonsai signature is a fixed array, not a length-prefixed blob.
        let mut expected = hex::decode(V3_VECTOR).unwrap();
        expected.truncate(expected.len() - 4); // Four absent bundle tags.
        expected.extend_from_slice(&[1, 0, 0, 1]); // Transparent, legacy lists, PQ input count.
        expected.extend_from_slice(&[0x11; 32]); // Previous transaction ID.
        expected.extend_from_slice(&[
            4, // Outpoint index.
            1, 12, // Sequence.
            0,  // No time lock.
            1, 100, // Height lock.
            1, 2, 0x51, 0x52, // Input script.
            30, 0, 1, // Coin value, format and scheme.
        ]);
        expected.extend_from_slice(&commitment); // Coin commitment.
        expected.extend_from_slice(&[1, 42, 0x28]); // Body length and key push.
        expected.extend_from_slice(&key);
        expected.extend_from_slice(&[0xba, 1]); // `OP_CHECKPQSIG` and signature count.
        expected.extend_from_slice(&key);
        expected.extend_from_slice(&[0x7a; 7812]); // Exactly one fixed-size Bonsai signature.
        expected.push(1); // Key-origin count.
        expected.extend_from_slice(&key);
        expected.extend_from_slice(&[0xa5; 32]); // Seed fingerprint.
        expected.extend_from_slice(&[
            0xcd, 0x02, // ZIP number 333 (unsigned LEB128).
            4,    // Path length.
            0x85, 0x01, // Mainnet coin type 133.
            2, 1, 7, // Account, scope and index.
            1, 0, // Scheme and mode.
            1, 5, b'i', b'n', b'p', b'u', b't', 1, 3, // Input proprietary map.
            1, 12, 0, 1, // PQ output count, value, format, scheme.
        ]);
        expected.extend_from_slice(&commitment); // Output commitment.
        expected.extend_from_slice(&[1, 42, 0x28]); // Body length and key push.
        expected.extend_from_slice(&key);
        expected.extend_from_slice(&[0xba, 1]); // `OP_CHECKPQSIG` and key-origin count.
        expected.extend_from_slice(&key);
        expected.extend_from_slice(&[0xa5; 32]);
        expected.extend_from_slice(&[
            0xcd, 0x02, 4, 0x85, 0x01, 2, 1, 7, 1, 0, // Output key origin.
            1, 9, b'r', b'e', b'c', b'i', b'p', b'i', b'e', b'n', b't', 1, 6, b'o', b'u', b't',
            b'p', b'u', b't', 1, 4, // Address and proprietary map.
            0, 0, 0, // Absent Sapling, Orchard and Ironwood.
        ]);
        assert_eq!(bytes, expected);
        let parsed = Pczt::parse(&bytes).unwrap();
        assert_eq!(parsed.transparent, pczt.transparent);
        assert_eq!(parsed.serialize().unwrap(), bytes);

        for legacy in [
            v1::Pczt::try_from(pczt.clone()).map(|_| ()),
            v2::Pczt::try_from(pczt.clone()).map(|_| ()),
        ] {
            assert!(matches!(legacy, Err(EncodingError::RequiresV3)));
        }
        let mut no_pq = pczt;
        no_pq.transparent.pq_inputs.clear();
        no_pq.transparent.pq_outputs.clear();
        assert!(no_pq.transparent.pq_inputs.is_empty());
    }

    /// Pairs of a PQ format and a PQ scheme that no PCZT role supports.
    const UNSUPPORTED_PQ_FORMATS_AND_SCHEMES: [(u8, u8); 2] = [(1, 1), (0, 2)];

    proptest! {
        #[test]
        fn v3_encoding_carries_unsupported_pq_formats_and_schemes(
            (format, scheme) in proptest::sample::select(&UNSUPPORTED_PQ_FORMATS_AND_SCHEMES[..]),
            value in arb_zatoshis(),
            commitment in any::<[u8; 32]>(),
        ) {
            let mut exp_pczt = empty();
            exp_pczt.transparent.pq_outputs.push(transparent::PqOutput {
                value: value.into_u64(),
                format,
                scheme,
                commitment,
                body: None,
                key_origins: BTreeMap::new(),
                user_address: None,
                proprietary: BTreeMap::new(),
            });

            let encoded = V3Pczt::try_from(exp_pczt.clone()).unwrap().serialize();
            let decoded = Pczt::parse(&encoded).unwrap();

            prop_assert_eq!(decoded.transparent, exp_pczt.transparent);
        }
    }

    #[cfg(feature = "transparent")]
    #[test]
    fn pq_parsed_model_preserves_origin_and_coin() {
        let mut pczt = empty();
        let origin = transparent::PqKeyOrigin {
            seed_fingerprint: [9; 32],
            zip_number: 333,
            path: vec![mainnet::COIN_TYPE, 1, 0, 2],
            scheme: 1,
            mode: 0,
        };
        let key = [3; 40];
        let body = vec![7, 8];
        pczt.transparent.pq_inputs.push(transparent::PqInput {
            prevout_txid: [4; 32],
            prevout_index: 5,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: 40,
            format: 0,
            scheme: 1,
            commitment: *Commitment::from_body(&body).as_bytes(),
            body: Some(body),
            partial_signatures: BTreeMap::from([(key, [2; 7812])]),
            key_origins: BTreeMap::from([(key, origin.clone())]),
            proprietary: BTreeMap::new(),
        });
        pczt.transparent.pq_outputs.push(transparent::PqOutput {
            value: 20,
            format: 0,
            scheme: 1,
            commitment: [9; 32],
            body: None,
            key_origins: BTreeMap::from([(key, origin)]),
            user_address: None,
            proprietary: BTreeMap::new(),
        });
        let parsed = pczt.transparent.clone().into_parsed().unwrap();
        assert_eq!(parsed.pq_inputs().len(), 1);
        assert_eq!(parsed.pq_outputs().len(), 1);
        assert_eq!(*parsed.pq_inputs()[0].value(), Zatoshis::const_from_u64(40));
        assert_eq!(
            *parsed.pq_inputs()[0]
                .key_origins()
                .get(&key)
                .unwrap()
                .zip_number(),
            333
        );
        assert_eq!(
            transparent::Bundle::serialize_from(parsed),
            pczt.transparent
        );
    }

    #[test]
    fn combiner_merges_pq_signatures_and_detects_conflicts() {
        let mut first = empty();
        first.transparent.pq_inputs.push(transparent::PqInput {
            prevout_txid: [3; 32],
            prevout_index: 1,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: 25,
            format: 0,
            scheme: 1,
            commitment: [4; 32],
            body: None,
            partial_signatures: BTreeMap::from([([1; 40], [1; 7812])]),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        });
        let mut second = first.clone();
        second.transparent.pq_inputs[0].partial_signatures.clear();
        second.transparent.pq_inputs[0]
            .partial_signatures
            .insert([2; 40], [2; 7812]);
        let combined = Combiner::new(vec![first.clone(), second.clone()])
            .combine()
            .unwrap();
        assert_eq!(
            combined.transparent.pq_inputs[0].partial_signatures.len(),
            2
        );

        second.transparent.pq_inputs[0]
            .partial_signatures
            .insert([1; 40], [3; 7812]);
        assert!(
            Combiner::new(vec![first.clone(), second])
                .combine()
                .is_err()
        );
        let mut conflicting_coin = first.clone();
        conflicting_coin.transparent.pq_inputs[0].commitment = [5; 32];
        assert!(
            Combiner::new(vec![first, conflicting_coin])
                .combine()
                .is_err()
        );
    }

    #[test]
    fn combiner_merges_pq_prefixes_and_optional_metadata_without_erasing_signatures() {
        let mut first = empty();
        let commitment = *Commitment::from_body(&[0x51]).as_bytes();
        let input = transparent::PqInput {
            prevout_txid: [3; 32],
            prevout_index: 1,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: 25,
            format: 0,
            scheme: 1,
            commitment,
            body: None,
            partial_signatures: BTreeMap::from([([1; 40], [1; 7812])]),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        };
        first.transparent.pq_inputs.push(input.clone());
        first.transparent.pq_outputs.push(transparent::PqOutput {
            value: 25,
            format: 0,
            scheme: 1,
            commitment: [5; 32],
            body: None,
            key_origins: BTreeMap::new(),
            user_address: None,
            proprietary: BTreeMap::new(),
        });
        let mut second = first.clone();
        second.transparent.pq_inputs[0].partial_signatures.clear();
        second.transparent.pq_inputs[0].body = Some(vec![0x51]);
        second.transparent.pq_inputs[0].sequence = Some(transparent::FINAL_SEQUENCE);
        second.transparent.pq_outputs[0].user_address = Some("recipient".into());
        let mut suffix = input;
        suffix.prevout_index = 2;
        suffix.partial_signatures.clear();
        second.transparent.pq_inputs.push(suffix);
        second
            .transparent
            .pq_outputs
            .push(second.transparent.pq_outputs[0].clone());
        for (lhs, rhs) in [
            (first.clone(), second.clone()),
            (second.clone(), first.clone()),
        ] {
            let merged = Combiner::new(vec![lhs, rhs]).combine().unwrap();
            assert_eq!(merged.transparent.pq_inputs.len(), 2);
            assert_eq!(merged.transparent.pq_outputs.len(), 2);
            assert_eq!(
                merged.transparent.pq_inputs[0].sequence,
                Some(transparent::FINAL_SEQUENCE)
            );
            assert_eq!(merged.transparent.pq_inputs[0].body, Some(vec![0x51]));
            assert_eq!(merged.transparent.pq_inputs[0].partial_signatures.len(), 1);
            assert_eq!(
                merged.transparent.pq_outputs[0].user_address.as_deref(),
                Some("recipient")
            );
        }
        let mut conflicting = second.clone();
        conflicting.transparent.pq_outputs[0].commitment = [6; 32];
        assert!(
            Combiner::new(vec![first.clone(), conflicting])
                .combine()
                .is_err()
        );
        first.global.tx_modifiable = 0;
        assert!(Combiner::new(vec![first, second]).combine().is_err());
    }

    #[test]
    fn combiner_checks_lock_times_across_legacy_and_pq_inputs() {
        let ancestor = empty();
        let required_time = LOCK_TIME_THRESHOLD;
        let required_height = 1;
        let mut legacy = ancestor.clone();
        legacy.transparent.inputs.push(transparent::Input {
            prevout_txid: [1; 32],
            prevout_index: 0,
            sequence: None,
            required_time_lock_time: Some(required_time),
            required_height_lock_time: None,
            script_sig: None,
            value: 1,
            script_pubkey: vec![0x51],
            redeem_script: None,
            partial_signatures: BTreeMap::new(),
            sighash_type: ::transparent::sighash::SIGHASH_ALL,
            bip32_derivation: BTreeMap::new(),
            ripemd160_preimages: BTreeMap::new(),
            sha256_preimages: BTreeMap::new(),
            hash160_preimages: BTreeMap::new(),
            hash256_preimages: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        });
        let mut pq = ancestor;
        pq.transparent.pq_inputs.push(transparent::PqInput {
            prevout_txid: [2; 32],
            prevout_index: 0,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: Some(required_height),
            input_script: None,
            value: 1,
            format: 0,
            scheme: 1,
            commitment: [3; 32],
            body: None,
            partial_signatures: BTreeMap::new(),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        });

        for pczt in [&legacy, &pq] {
            assert!(pczt.validate().is_ok());
            assert!(
                determine_lock_time(
                    &pczt.global,
                    &pczt.transparent.inputs,
                    &pczt.transparent.pq_inputs
                )
                .is_some()
            );
            assert!(Pczt::parse(&pczt.clone().serialize().unwrap()).is_ok());
        }
        for pair in [
            vec![legacy.clone(), pq.clone()],
            vec![pq.clone(), legacy.clone()],
        ] {
            assert!(matches!(
                Combiner::new(pair).combine(),
                Err(CombineError::IncompatibleLockTimes)
            ));
        }

        pq.transparent.pq_inputs[0].required_time_lock_time = Some(required_time);
        for pair in [vec![legacy.clone(), pq.clone()], vec![pq, legacy]] {
            let merged = Combiner::new(pair).combine().unwrap();
            assert_eq!(merged.transparent.inputs.len(), 1);
            assert_eq!(merged.transparent.pq_inputs.len(), 1);
            assert_eq!(
                determine_lock_time(
                    &merged.global,
                    &merged.transparent.inputs,
                    &merged.transparent.pq_inputs,
                ),
                Some(required_time)
            );
        }
    }

    #[test]
    fn malformed_encodings_return_typed_errors() {
        let bytes = hex::decode(V3_VECTOR).unwrap();
        for length in 0..bytes.len() {
            assert!(Pczt::parse(&bytes[..length]).is_err(), "length {length}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            Pczt::parse(&trailing),
            Err(ParseError::TrailingData)
        ));
        let mut bad_option = bytes;
        *bad_option.last_mut().unwrap() = 2;
        assert!(matches!(
            Pczt::parse(&bad_option),
            Err(ParseError::Invalid(_))
        ));

        let wire = V3Pczt::try_from(empty()).unwrap();
        for invalid in [
            Global {
                fee: MAX_MONEY + 1,
                ..wire.global.clone()
            },
            Global {
                zip233_amount: MAX_MONEY + 1,
                ..wire.global.clone()
            },
            Global {
                version_group_id: 0,
                ..wire.global.clone()
            },
        ] {
            let invalid = V3Pczt {
                global: invalid,
                ..wire.clone()
            };
            assert!(matches!(
                Pczt::parse(&invalid.serialize()),
                Err(ParseError::InvalidV3Global)
            ));
        }
        for bit in 2..7 {
            let mut invalid = wire.clone();
            invalid.global.tx_modifiable |= 1 << bit;
            assert!(matches!(
                Pczt::parse(&invalid.serialize()),
                Err(ParseError::InvalidV3Global)
            ));
        }
        let mut wrong_version = wire;
        wrong_version.global.tx_version = 6;
        assert!(matches!(
            Pczt::parse(&wrong_version.serialize()),
            Err(ParseError::UnsupportedTxVersion(6))
        ));
    }

    #[test]
    fn missing_amounts_and_legacy_downgrades_never_drop_information() {
        let mut pczt = empty();
        pczt.global.fee = None;
        assert!(matches!(
            pczt.serialize(),
            Err(EncodingError::InvalidV3Global)
        ));
        let mut pczt = empty();
        pczt.global.tx_version = V5_TX_VERSION;
        assert!(matches!(
            v1::Pczt::try_from(pczt.clone()),
            Err(EncodingError::RequiresV3)
        ));
        assert!(matches!(
            v2::Pczt::try_from(pczt.clone()),
            Err(EncodingError::RequiresV3)
        ));
        assert!(postcard::to_allocvec(&pczt.global).is_err());
    }

    #[test]
    fn combiner_checks_amounts_and_flags_even_for_a_single_pczt() {
        let pczt = empty();
        let mut other = pczt.clone();
        other.global.fee = Some(Zatoshis::const_from_u64(8));
        assert!(Combiner::new(vec![pczt.clone(), other]).combine().is_err());
        let mut other = pczt.clone();
        other.global.zip233_amount = Zatoshis::const_from_u64(12);
        assert!(Combiner::new(vec![pczt.clone(), other]).combine().is_err());
        let mut invalid = pczt.clone();
        invalid.global.tx_modifiable |= common::FLAG_HAS_SIGHASH_SINGLE;
        assert!(Combiner::new(vec![invalid]).combine().is_err());
        let combined = Combiner::new(vec![pczt.clone(), pczt.clone()])
            .combine()
            .unwrap();
        assert_eq!(combined.serialize().unwrap(), pczt.serialize().unwrap());
    }

    proptest! {
        #[test]
        fn amounts_round_trip_losslessly(fee in arb_zatoshis(), zip233 in arb_zatoshis()) {
            let mut pczt = empty();
            pczt.global.fee = Some(fee);
            pczt.global.zip233_amount = zip233;
            let bytes = pczt.serialize().unwrap();
            let parsed = Pczt::parse(&bytes).unwrap();
            prop_assert_eq!(parsed.global.fee(), Some(fee));
            prop_assert_eq!(parsed.global.zip233_amount(), zip233);
            prop_assert_eq!(parsed.serialize().unwrap(), bytes);
        }
    }

    /// A V7 PCZT with arbitrary globals and transparent data, and shielded
    /// bundles that carry no actions. Arbitrary transparent inputs can have
    /// incompatible lock-time requirements.
    ///
    /// The fixed v3 vectors cover the uncompressed Orchard-protocol action fields.
    fn arb_v7_pczt() -> impl Strategy<Value = Pczt> {
        (
            common::testing::arb_v7_global(),
            prop_oneof![
                Just(transparent::EMPTY_BUNDLE),
                transparent::testing::arb_bundle()
            ],
            prop_oneof![
                Just(sapling::EMPTY_BUNDLE),
                sapling::testing::arb_actionless_bundle()
            ],
            prop_oneof![
                Just(orchard::EMPTY_ORCHARD),
                orchard::testing::arb_actionless_bundle(orchard::EMPTY_ORCHARD)
            ],
            prop_oneof![
                Just(orchard::EMPTY_IRONWOOD),
                orchard::testing::arb_actionless_bundle(orchard::EMPTY_IRONWOOD)
            ],
        )
            .prop_map(|(global, transparent, sapling, orchard, ironwood)| Pczt {
                global,
                transparent,
                sapling,
                orchard,
                ironwood,
            })
    }

    /// Which redactions [`redact`] applies, one bit each.
    const REDACT_FALLBACK_LOCK_TIME: u8 = 1 << 0;
    const REDACT_GLOBAL_PROPRIETARY: u8 = 1 << 1;
    const REDACT_TRANSPARENT_INPUTS: u8 = 1 << 2;
    const REDACT_TRANSPARENT_OUTPUTS: u8 = 1 << 3;

    /// Removes the information selected by `mask` that a Combiner restores from
    /// another copy of the same PCZT: optional fields, maps, and a fallback lock
    /// time or sequence number spelled as its default value.
    fn redact(pczt: &Pczt, mask: u8) -> Pczt {
        let mut redacted = pczt.clone();
        if mask & REDACT_FALLBACK_LOCK_TIME != 0 && redacted.global.fallback_lock_time == Some(0) {
            redacted.global.fallback_lock_time = None;
        }
        if mask & REDACT_GLOBAL_PROPRIETARY != 0 {
            redacted.global.proprietary.clear();
        }
        if mask & REDACT_TRANSPARENT_INPUTS != 0 {
            for input in &mut redacted.transparent.inputs {
                if input.sequence == Some(transparent::FINAL_SEQUENCE) {
                    input.sequence = None;
                }
                input.script_sig = None;
                input.redeem_script = None;
                input.partial_signatures.clear();
                input.bip32_derivation.clear();
                input.ripemd160_preimages.clear();
                input.sha256_preimages.clear();
                input.hash160_preimages.clear();
                input.hash256_preimages.clear();
                input.proprietary.clear();
            }
        }
        if mask & REDACT_TRANSPARENT_OUTPUTS != 0 {
            for output in &mut redacted.transparent.outputs {
                output.redeem_script = None;
                output.bip32_derivation.clear();
                output.user_address = None;
                output.proprietary.clear();
            }
        }
        redacted
    }

    proptest! {
        /// Parsing inverts v3 serialization, and serialization is the unique encoding
        /// of what it parses to.
        #[test]
        fn v3_round_trip_is_lossless(pczt in arb_v7_pczt()) {
            let (version, bytes) = pczt.clone().serialize_with_version().unwrap();
            prop_assert_eq!(version, EncodingVersion::V3);
            let parsed = Pczt::parse(&bytes).unwrap();
            prop_assert_eq!(&parsed.global, &pczt.global);
            prop_assert_eq!(&parsed.transparent, &pczt.transparent);
            prop_assert_eq!(&parsed.sapling, &pczt.sapling);
            prop_assert_eq!(&parsed.orchard, &pczt.orchard);
            prop_assert_eq!(&parsed.ironwood, &pczt.ironwood);
            prop_assert_eq!(parsed.serialize().unwrap(), bytes);
        }

        /// A PCZT with compatible lock times absorbs any redaction of itself
        /// under the Combiner, in either order. With an empty redaction this is
        /// idempotence. Incompatible lock times remain invalid after redaction.
        #[test]
        fn combining_with_a_redaction_is_absorbed(
            pczt in arb_v7_pczt(),
            mask in any::<u8>(),
        ) {
            let redacted = redact(&pczt, mask);
            let expected = pczt.clone().serialize().unwrap();
            let compatible_lock_times = determine_lock_time(
                &pczt.global,
                &pczt.transparent.inputs,
                &pczt.transparent.pq_inputs,
            )
            .is_some();
            for pczts in [
                vec![pczt.clone(), redacted.clone()],
                vec![redacted, pczt],
            ] {
                let combined = Combiner::new(pczts).combine();
                if compatible_lock_times {
                    prop_assert_eq!(combined.unwrap().serialize().unwrap(), expected.clone());
                } else {
                    prop_assert!(matches!(combined, Err(CombineError::IncompatibleLockTimes)));
                }
            }
        }
    }
}

#[cfg(all(
    test,
    feature = "zcp-builder",
    feature = "io-finalizer",
    feature = "signer",
    feature = "spend-finalizer",
    feature = "tx-extractor"
))]
mod role_tests {
    use core::convert::Infallible;

    use ::orchard::Anchor;
    use ::transparent::sighash::{SIGHASH_ALL, SighashType};
    use proptest::{collection, prelude::*, sample::select, strategy::ValueTree};
    use zcash_primitives::transaction::{
        TransactionBalanceError, builder::PcztParts, fees::zip317, zip248::BundleType,
    };
    use zcash_protocol::{
        PoolType,
        consensus::{BlockHeight, BranchId, NetworkType},
        constants::mainnet,
        local_consensus::LocalNetwork,
        value::{MAX_MONEY, Zatoshis, testing::arb_zatoshis},
    };

    use crate::{
        EncodingVersion, ExtractError, ParseError, Pczt, ValidationError,
        common::{DEFAULT_LOCK_TIME, LOCK_TIME_THRESHOLD, MAX_V7_EXPIRY_HEIGHT, MODIFIABLE_FLAGS},
        orchard::testing::dummy_action,
        roles::{
            combiner::Combiner,
            creator::{self, Creator},
            io_finalizer::{self, IoFinalizer},
            low_level_signer::{self, Signer as LowLevelSigner},
            redactor::Redactor,
            signer::{self, Signer},
            spend_finalizer::SpendFinalizer,
            tx_extractor::{self, TransactionExtractor},
            updater::Updater,
            verifier::Verifier,
        },
        sapling,
        testing::{Funding, arb_funding, fee},
        transparent::FINAL_SEQUENCE,
    };

    #[cfg(feature = "prover")]
    use crate::roles::prover::Prover;

    /// The largest proof drawn for an Orchard-protocol bundle.
    const MAX_PROOF_BYTES: usize = 64;
    /// The amount by which a tampered fee or ZIP 233 amount may exceed a fixture's,
    /// which is at most `MAX_MONEY / 2`, while staying within `MAX_MONEY`.
    const MAX_TAMPER: u64 = MAX_MONEY / 2;

    /// The parts a builder produces for `funding`; see [`Funding::builder`].
    fn funded_parts(funding: &Funding) -> PcztParts<LocalNetwork> {
        let parts = funding
            .builder(false)
            .build_for_pczt(funding.rng(), &zip317::FeeRule::standard())
            .unwrap()
            .pczt_parts;
        assert_eq!(parts.fee(), fee());
        assert_eq!(parts.zip233_amount(), funding.zip233_amount);
        parts
    }

    /// The PCZT the Creator builds for `funding`.
    fn funded(funding: &Funding) -> Pczt {
        Creator::build_from_parts(funded_parts(funding)).unwrap()
    }

    /// Serializes `pczt` as v3 and parses it back.
    fn transport(pczt: Pczt) -> Pczt {
        let (version, bytes) = pczt.serialize_with_version().unwrap();
        assert_eq!(version, EncodingVersion::V3);
        Pczt::parse(&bytes).unwrap()
    }

    /// `funding`'s PCZT after IO finalization, transparent signing, and spend
    /// finalization.
    fn complete(funding: &Funding) -> Pczt {
        let finalized = IoFinalizer::new(funded(funding))
            .finalize_io(funding.rng())
            .unwrap();
        let mut signer = Signer::new(finalized, NetworkType::Regtest).unwrap();
        signer.sign_transparent(0, &funding.sk).unwrap();
        SpendFinalizer::new(signer.finish())
            .finalize_spends()
            .unwrap()
    }

    /// Adds an incomplete shielded bundle so accounting checks run before bundle parsing.
    fn with_shielded_delta(mut pczt: Pczt, pool: PoolType, delta: i128) -> Pczt {
        match pool {
            PoolType::SAPLING => {
                pczt.sapling.outputs.push(sapling::Output {
                    cv: [0; 32],
                    cmu: [0; 32],
                    ephemeral_key: [0; 32],
                    enc_ciphertext: vec![],
                    out_ciphertext: vec![],
                    zkproof: None,
                    recipient: None,
                    value: None,
                    rseed: None,
                    rcv: None,
                    ock: None,
                    zip32_derivation: None,
                    user_address: None,
                    proprietary: Default::default(),
                });
                pczt.sapling.value_sum = delta;
            }
            PoolType::ORCHARD | PoolType::IRONWOOD => {
                let bundle = if pool == PoolType::ORCHARD {
                    &mut pczt.orchard
                } else {
                    &mut pczt.ironwood
                };
                bundle.actions.push(dummy_action());
                bundle.value_sum = (delta.unsigned_abs() as u64, delta < 0);
            }
            _ => unreachable!(),
        }
        pczt
    }

    #[test]
    fn shielded_delta_bounds_apply_before_all_v7_roles() {
        let funding = arb_funding()
            .new_tree(&mut proptest::test_runner::TestRunner::deterministic())
            .unwrap()
            .current();
        let incomplete = funded(&funding);
        let complete = complete(&funding);
        assert_eq!(incomplete.global.zip233_amount(), funding.zip233_amount);
        let max = i128::from(MAX_MONEY);
        for (pool, allowed, rejected) in [
            (PoolType::SAPLING, [0, max], [-1, max + 1]),
            (PoolType::ORCHARD, [0, max], [-1, max + 1]),
            (PoolType::IRONWOOD, [-max, max], [-max - 1, max + 1]),
        ] {
            for delta in allowed {
                assert!(
                    with_shielded_delta(incomplete.clone(), pool, delta)
                        .validate_v7_shielded_deltas()
                        .is_ok()
                );
            }
            for delta in rejected {
                let invalid = with_shielded_delta(incomplete.clone(), pool, delta);
                let expected = if delta < 0 && pool != PoolType::IRONWOOD && delta >= -max {
                    ValidationError::NegativeShieldedBalance(pool)
                } else {
                    ValidationError::ValueOutOfRange(pool)
                };
                assert_eq!(invalid.validate_v7_shielded_deltas(), Err(expected));
                assert!(matches!(
                    LowLevelSigner::new(invalid.clone()),
                    Err(ValidationError::ValueOutOfRange(p) | ValidationError::NegativeShieldedBalance(p)) if p == pool
                ));
                assert!(matches!(
                    IoFinalizer::new(invalid.clone()).finalize_io(funding.rng()),
                    Err(io_finalizer::Error::Extract(ExtractError::InvalidPczt(
                        ValidationError::ValueOutOfRange(p) | ValidationError::NegativeShieldedBalance(p)
                    ))) if p == pool
                ));
                assert!(matches!(
                    Signer::new(invalid, NetworkType::Regtest),
                    Err(signer::Error::Extract(ExtractError::InvalidPczt(
                        ValidationError::ValueOutOfRange(p) | ValidationError::NegativeShieldedBalance(p)
                    ))) if p == pool
                ));
                if delta < -max || delta > max {
                    assert!(matches!(
                        TransactionExtractor::new(with_shielded_delta(
                            complete.clone(),
                            pool,
                            delta
                        ))
                        .extract(funding.rng()),
                        Err(tx_extractor::Error::Extract(ExtractError::InvalidPczt(
                            ValidationError::ValueOutOfRange(p)
                        ))) if p == pool
                    ));
                }
            }
        }

        // The sum still balances: a lower transparent output offsets a negative
        // shielded delta. The sign rule rejects it independently of the sum.
        for pool in [PoolType::SAPLING, PoolType::ORCHARD] {
            let mut balanced = incomplete.clone();
            balanced.transparent.outputs[0].value -= 1;
            let balanced = with_shielded_delta(balanced, pool, -1);
            assert_eq!(
                balanced.validate_v7_balance(),
                Err(ValidationError::NegativeShieldedBalance(pool))
            );
            assert!(matches!(
                LowLevelSigner::new(balanced.clone()),
                Err(ValidationError::NegativeShieldedBalance(p)) if p == pool
            ));
            assert!(matches!(
                IoFinalizer::new(balanced.clone()).finalize_io(funding.rng()),
                Err(io_finalizer::Error::Extract(ExtractError::InvalidPczt(
                    ValidationError::NegativeShieldedBalance(p)
                ))) if p == pool
            ));
            assert!(matches!(
                Signer::new(balanced, NetworkType::Regtest),
                Err(signer::Error::Extract(ExtractError::InvalidPczt(
                    ValidationError::NegativeShieldedBalance(p)
                ))) if p == pool
            ));
            // Complete, structurally valid negative-delta extraction fixtures
            // are checked by the V7 consensus-classification tests.
        }
    }

    /// A sequence number whose meaning differs from the final sequence number.
    fn arb_nonfinal_sequence() -> impl Strategy<Value = u32> {
        0..FINAL_SEQUENCE
    }

    /// A lock time that a transparent input may require as a block height.
    fn arb_required_height() -> impl Strategy<Value = u32> {
        1..LOCK_TIME_THRESHOLD
    }

    /// A lock time that a transparent input may require as a timestamp.
    fn arb_required_time() -> impl Strategy<Value = u32> {
        LOCK_TIME_THRESHOLD..=u32::MAX
    }

    /// A modification-flags byte that a V7 PCZT must not carry.
    fn arb_invalid_v7_flags() -> impl Strategy<Value = u8> {
        any::<u8>().prop_filter("only V7 flags", |flags| flags & !MODIFIABLE_FLAGS != 0)
    }

    /// Every valid transparent sighash type other than ALL, the only one V7 signs.
    fn arb_non_all_sighash_type() -> impl Strategy<Value = SighashType> {
        select(vec![
            SighashType::NONE,
            SighashType::SINGLE,
            SighashType::ALL_ANYONECANPAY,
            SighashType::NONE_ANYONECANPAY,
            SighashType::SINGLE_ANYONECANPAY,
        ])
    }

    /// A nonzero Sapling value sum.
    fn arb_nonzero_sapling_value_sum() -> impl Strategy<Value = i128> {
        any::<i64>()
            .prop_filter("nonzero", |value| *value != 0)
            .prop_map(i128::from)
    }

    /// A nonzero Orchard-protocol value sum, as magnitude and sign.
    fn arb_nonzero_orchard_value_sum() -> impl Strategy<Value = (u64, bool)> {
        (1..=u64::MAX, any::<bool>())
    }

    proptest! {
        #[test]
        fn creator_rejects_repeated_outpoints_with_a_typed_error(funding in arb_funding()) {
            let mut parts = funded_parts(&funding);
            let mut transparent = crate::transparent::Bundle::serialize_from(
                parts.transparent.take().unwrap(),
            );
            transparent.inputs.push(transparent.inputs[0].clone());
            parts.transparent = Some(transparent.into_parsed().unwrap());
            prop_assert!(matches!(
                Creator::build_from_parts(parts),
                Err(creator::Error::InvalidPczt(
                    ValidationError::RepeatedOutpoint
                ))
            ));
        }

        /// Changing any effecting lock-time or sequence field makes two copies of a
        /// PCZT uncombinable, whichever copy comes first.
        #[test]
        fn combiner_rejects_effect_conflicts_in_both_orders(
            funding in arb_funding(),
            conflicting_fallback_lock_time in 1..=u32::MAX,
            conflicting_sequence in arb_nonfinal_sequence(),
            conflicting_height in arb_required_height(),
            conflicting_time in arb_required_time(),
        ) {
            let pczt = funded(&funding);
            // The fixture's fallback lock time is zero and its input has no
            // sequence or required lock time, so each change below is a conflict.
            prop_assert_eq!(pczt.global.fallback_lock_time.unwrap_or(DEFAULT_LOCK_TIME),
                DEFAULT_LOCK_TIME
            );
            prop_assert_eq!(pczt.transparent.inputs[0].sequence, None);
            let conflicts: [fn(&mut Pczt, u32); 4] = [
                |pczt, value| pczt.global.fallback_lock_time = Some(value),
                |pczt, value| pczt.transparent.inputs[0].sequence = Some(value),
                |pczt, value| pczt.transparent.inputs[0].required_height_lock_time = Some(value),
                |pczt, value| pczt.transparent.inputs[0].required_time_lock_time = Some(value),
            ];
            let values = [
                conflicting_fallback_lock_time,
                conflicting_sequence,
                conflicting_height,
                conflicting_time,
            ];
            for (conflict, value) in conflicts.into_iter().zip(values) {
                let mut changed = pczt.clone();
                conflict(&mut changed, value);
                for pair in [
                    vec![pczt.clone(), changed.clone()],
                    vec![changed, pczt.clone()],
                ] {
                    prop_assert!(Combiner::new(pair).combine().is_err());
                }
            }
        }

        /// Copies that spell the fallback lock time and sequence number as absent or as
        /// their default combine to the explicit spelling, keep the signatures, and
        /// leave the transaction unchanged.
        #[test]
        fn combiner_preserves_equivalent_defaults_and_signatures_in_both_orders(
            funding in arb_funding(),
        ) {
            let pczt = IoFinalizer::new(funded(&funding))
                .finalize_io(funding.rng())
                .unwrap();
            let mut signer = Signer::new(pczt, NetworkType::Regtest).unwrap();
            signer.sign_transparent(0, &funding.sk).unwrap();
            let mut absent = signer.finish();
            absent.global.fallback_lock_time = None;
            absent.transparent.inputs[0].sequence = None;
            let mut present = absent.clone();
            present.global.fallback_lock_time = Some(0);
            present.transparent.inputs[0].sequence = Some(FINAL_SEQUENCE);
            let exp_txid = absent.txid().unwrap();
            for (left, right) in [
                (absent.clone(), present.clone()),
                (present.clone(), absent.clone()),
            ] {
                let combined = Combiner::new(vec![left, right]).combine().unwrap();
                prop_assert_eq!(combined.global.fallback_lock_time, Some(0));
                prop_assert_eq!(combined.transparent.inputs[0].sequence, Some(FINAL_SEQUENCE));
                prop_assert_eq!(
                    &combined.transparent.inputs[0].partial_signatures,
                    &present.transparent.inputs[0].partial_signatures
                );
                prop_assert_eq!(combined.txid().unwrap(), exp_txid);
                let finalized = SpendFinalizer::new(combined).finalize_spends().unwrap();
                prop_assert_eq!(
                    TransactionExtractor::new(finalized)
                        .extract(funding.rng())
                        .unwrap()
                        .txid(),
                    exp_txid
                );
            }
        }

        #[test]
        fn roles_reject_repeated_outpoints(funding in arb_funding()) {
            let mut pczt = funded(&funding);
            let mut wire = super::Pczt::try_from(pczt.clone()).unwrap();
            pczt.transparent
                .inputs
                .push(pczt.transparent.inputs[0].clone());
            // Keep the duplicated input's value balanced, so only the repetition is wrong.
            pczt.transparent.outputs[0].value += funding.value.into_u64();
            let bundle = wire.transparent.as_mut().unwrap();
            bundle.inputs = pczt.transparent.inputs.clone();
            bundle.outputs = pczt.transparent.outputs.clone();
            prop_assert!(matches!(
                Pczt::parse(&wire.serialize()),
                Err(ParseError::InvalidPczt(
                    ValidationError::RepeatedOutpoint
                ))
            ));
            let rejections = [
                Combiner::new(vec![pczt.clone()]).combine().is_err(),
                IoFinalizer::new(pczt.clone()).finalize_io(funding.rng()).is_err(),
                Signer::new(pczt.clone(), NetworkType::Regtest).is_err(),
                LowLevelSigner::new(pczt.clone()).is_err(),
                Updater::new(pczt.clone()).is_err(),
                Verifier::new(pczt.clone()).is_err(),
                Redactor::new(pczt.clone()).is_err(),
                #[cfg(feature = "prover")]
                Prover::new(pczt.clone()).is_err(),
                SpendFinalizer::new(pczt.clone()).finalize_spends().is_err(),
                TransactionExtractor::new(pczt).extract(funding.rng()).is_err(),
            ];
            prop_assert!(rejections.into_iter().all(|rejected| rejected));
        }

        #[test]
        fn every_role_rejects_invalid_flags_in_memory(
            funding in arb_funding(),
            invalid_flags in arb_invalid_v7_flags(),
        ) {
            let mut invalid = funded(&funding);
            invalid.global.tx_modifiable = invalid_flags;
            prop_assert!(Combiner::new(vec![invalid.clone()]).combine().is_err());
            prop_assert!(
                IoFinalizer::new(invalid.clone())
                    .finalize_io(funding.rng())
                    .is_err()
            );
            prop_assert!(Signer::new(invalid.clone(), NetworkType::Regtest).is_err());
            prop_assert!(LowLevelSigner::new(invalid.clone()).is_err());
            prop_assert!(Updater::new(invalid.clone()).is_err());
            prop_assert!(Verifier::new(invalid.clone()).is_err());
            prop_assert!(Redactor::new(invalid.clone()).is_err());
            #[cfg(feature = "prover")]
            prop_assert!(Prover::new(invalid.clone()).is_err());
            prop_assert!(
                SpendFinalizer::new(invalid.clone())
                    .finalize_spends()
                    .is_err()
            );
            prop_assert!(
                TransactionExtractor::new(invalid)
                    .extract(funding.rng())
                    .is_err()
            );
        }

        /// The low-level Signer refuses stored accounting that does not balance.
        #[test]
        fn low_level_signer_checks_stored_accounting(
            funding in arb_funding(),
            wrong_fee in arb_zatoshis(),
            wrong_zip233_amount in arb_zatoshis(),
            nonzero_sapling_value_sum in arb_nonzero_sapling_value_sum(),
            nonzero_orchard_value_sum in arb_nonzero_orchard_value_sum(),
            nonzero_ironwood_value_sum in arb_nonzero_orchard_value_sum(),
        ) {
            prop_assume!(wrong_fee != fee());
            prop_assume!(wrong_zip233_amount != funding.zip233_amount);
            let pczt = funded(&funding);
            let tamperings: [&dyn Fn(&mut Pczt); 5] = [
                &|pczt| pczt.global.fee = Some(wrong_fee),
                &|pczt| pczt.global.zip233_amount = wrong_zip233_amount,
                &|pczt| pczt.sapling.value_sum = nonzero_sapling_value_sum,
                &|pczt| pczt.orchard.value_sum = nonzero_orchard_value_sum,
                &|pczt| pczt.ironwood.value_sum = nonzero_ironwood_value_sum,
            ];
            for tamper in tamperings {
                let mut invalid = pczt.clone();
                tamper(&mut invalid);
                prop_assert!(LowLevelSigner::new(invalid).is_err());
            }
        }

        #[test]
        fn low_level_signer_rejects_callback_outpoints_and_sighash_changes(
            funding in arb_funding(),
            rejected_sighash in arb_non_all_sighash_type(),
        ) {
            let pczt = funded(&funding);
            let mut duplicate = pczt.transparent.clone();
            duplicate.inputs.push(duplicate.inputs[0].clone());
            let duplicate = duplicate.into_parsed().unwrap();
            let repeated = LowLevelSigner::new(pczt.clone())
                .unwrap()
                .sign_transparent_with::<Infallible, _>(|_, bundle, _| {
                    *bundle = duplicate;
                    Ok(())
                });
            prop_assert!(matches!(
                repeated,
                Err(low_level_signer::Error::InvalidPczt(
                    ValidationError::RepeatedOutpoint
                ))
            ));
            let resighed = LowLevelSigner::new(pczt)
                .unwrap()
                .sign_transparent_with::<Infallible, _>(|_, bundle, _| {
                    bundle.inputs_mut()[0].set_sighash_type(rejected_sighash);
                    Ok(())
                });
            prop_assert!(matches!(
                resighed,
                Err(low_level_signer::Error::InvalidPczt(
                    ValidationError::NonAllSighash
                ))
            ));
        }

        /// Replacing an Orchard-protocol bundle's anchor clears its proof and keeps its
        /// signatures; setting the same anchor again keeps the proof.
        #[test]
        fn reanchoring_orchard_protocol_pools_clears_only_proofs_and_preserves_signatures(
            expiry_height in 0..=MAX_V7_EXPIRY_HEIGHT,
            exp_signature in prop::array::uniform::<_, 64>(any::<u8>()),
            stale_anchor in any::<[u8; 32]>(),
            stale_proof in collection::vec(any::<u8>(), 1..=MAX_PROOF_BYTES),
            exp_proof in collection::vec(any::<u8>(), 1..=MAX_PROOF_BYTES),
        ) {
            let consensus_branch_id = BranchId::Nu8;
            let expiry_height = BlockHeight::from_u32(expiry_height);
            let coin_type = mainnet::COIN_TYPE;
            let mut pczt = Creator::new_v7(consensus_branch_id, expiry_height, coin_type)
                .unwrap()
                .build()
                .unwrap();
            let exp_anchor = Anchor::empty_tree();
            prop_assume!(stale_anchor != exp_anchor.to_bytes());
            for bundle in [&mut pczt.orchard, &mut pczt.ironwood] {
                let mut action = dummy_action();
                action.spend.spend_auth_sig = Some(exp_signature);
                bundle.actions.push(action);
                bundle.anchor = Some(stale_anchor);
                bundle.zkproof = Some(stale_proof.clone());
            }
            let updated = Updater::new(pczt)
                .unwrap()
                .set_orchard_anchor(exp_anchor)
                .unwrap()
                .set_ironwood_anchor(exp_anchor)
                .unwrap()
                .finish();
            for bundle in [&updated.orchard, &updated.ironwood] {
                prop_assert_eq!(bundle.anchor, Some(exp_anchor.to_bytes()));
                prop_assert!(bundle.zkproof.is_none());
                prop_assert_eq!(bundle.actions[0].spend.spend_auth_sig, Some(exp_signature));
            }

            let mut proven = updated;
            proven.orchard.zkproof = Some(exp_proof.clone());
            proven.ironwood.zkproof = Some(exp_proof.clone());
            let reanchored = Updater::new(proven)
                .unwrap()
                .set_orchard_anchor(exp_anchor)
                .unwrap()
                .set_ironwood_anchor(exp_anchor)
                .unwrap()
                .finish();
            for bundle in [&reanchored.orchard, &reanchored.ironwood] {
                prop_assert_eq!(bundle.anchor, Some(exp_anchor.to_bytes()));
                prop_assert_eq!(bundle.zkproof.as_ref(), Some(&exp_proof));
                prop_assert_eq!(bundle.actions[0].spend.spend_auth_sig, Some(exp_signature));
            }
        }

        #[test]
        fn roles_reject_nonzero_empty_shielded_deltas(
            funding in arb_funding(),
            nonzero_sapling_value_sum in arb_nonzero_sapling_value_sum(),
            nonzero_orchard_value_sum in arb_nonzero_orchard_value_sum(),
            nonzero_ironwood_value_sum in arb_nonzero_orchard_value_sum(),
        ) {
            let pczt = funded(&funding);
            let tamperings: [&dyn Fn(&mut Pczt); 3] = [
                &|pczt| pczt.sapling.value_sum = nonzero_sapling_value_sum,
                &|pczt| pczt.orchard.value_sum = nonzero_orchard_value_sum,
                &|pczt| pczt.ironwood.value_sum = nonzero_ironwood_value_sum,
            ];
            for tamper in tamperings {
                let mut invalid = pczt.clone();
                tamper(&mut invalid);
                prop_assert!(Signer::new(transport(invalid), NetworkType::Regtest).is_err());
            }
        }

        #[test]
        fn extractor_rejects_non_all_sighash_metadata(
            funding in arb_funding(),
            rejected_sighash in arb_non_all_sighash_type(),
        ) {
            let mut complete = complete(&funding);
            complete.transparent.inputs[0].sighash_type = rejected_sighash.encode();
            prop_assert_ne!(complete.transparent.inputs[0].sighash_type, SIGHASH_ALL);
            prop_assert!(
                TransactionExtractor::new(transport(complete))
                    .extract(funding.rng())
                    .is_err()
            );
        }

        #[test]
        fn explicit_amounts_survive_the_complete_transparent_workflow(funding in arb_funding()) {
            let mut pczt = funded(&funding);
            // Finalize a constructor's still-modifiable transparent-only PCZT.
            pczt.global.tx_modifiable = MODIFIABLE_FLAGS;
            let finalized = IoFinalizer::new(transport(pczt))
                .finalize_io(funding.rng())
                .unwrap();
            prop_assert_eq!(finalized.global.tx_modifiable, 0);
            prop_assert_eq!(finalized.global.fee(), Some(fee()));
            prop_assert_eq!(finalized.global.zip233_amount(), funding.zip233_amount);
            #[cfg(zcash_unstable = "nutachyon")]
            prop_assert_eq!(
                *finalized.global.consensus_branch_id(),
                u32::from(BranchId::NuTachyon)
            );
            let exp_txid = finalized.txid().unwrap();
            let mut signer = Signer::new(transport(finalized), NetworkType::Regtest).unwrap();
            signer.sign_transparent(0, &funding.sk).unwrap();
            let signed = signer.finish();
            prop_assert_eq!(signed.global.tx_modifiable, 0);
            let final_spends = SpendFinalizer::new(transport(signed))
                .finalize_spends()
                .unwrap();
            let tx = TransactionExtractor::new(transport(final_spends))
                .extract(funding.rng())
                .unwrap();
            prop_assert_eq!(tx.txid(), exp_txid);
            prop_assert_eq!(tx.fee_amount(), Some(fee()));
            prop_assert_eq!(tx.zip233_amount(), funding.zip233_amount);
        }

        #[test]
        fn spend_finalization_preserves_the_signed_v7_lock_time(
            funding in arb_funding(),
            exp_sequence in any::<u32>(),
            exp_required_height_lock_time in arb_required_height(),
        ) {
            let mut pczt = funded(&funding);
            pczt.transparent.inputs[0].sequence = Some(exp_sequence);
            pczt.transparent.inputs[0].required_height_lock_time =
                Some(exp_required_height_lock_time);
            let finalized = IoFinalizer::new(pczt).finalize_io(funding.rng()).unwrap();
            let exp_txid = finalized.txid().unwrap();
            let mut signer = Signer::new(finalized, NetworkType::Regtest).unwrap();
            signer.sign_transparent(0, &funding.sk).unwrap();
            let finalized = SpendFinalizer::new(transport(signer.finish()))
                .finalize_spends()
                .unwrap();
            prop_assert_eq!(finalized.transparent.inputs[0].sequence, Some(exp_sequence));
            prop_assert_eq!(
                finalized.transparent.inputs[0].required_height_lock_time,
                Some(exp_required_height_lock_time)
            );
            prop_assert_eq!(finalized.txid().unwrap(), exp_txid);
            let tx = TransactionExtractor::new(transport(finalized))
                .extract(funding.rng())
                .unwrap();
            prop_assert_eq!(tx.lock_time(), exp_required_height_lock_time);
            prop_assert_eq!(tx.txid(), exp_txid);
        }

        /// Raising the stored fee or ZIP 233 amount by any positive amount unbalances
        /// the transaction for every role that authorizes it.
        #[test]
        fn every_authorizing_role_checks_the_stored_fee_and_zip233_balance(
            funding in arb_funding(),
            excess_amount in 1..=MAX_TAMPER,
        ) {
            let pczt = funded(&funding);
            let complete = complete(&funding);
            let excess = Zatoshis::from_u64(excess_amount).unwrap();
            let tamperings: [&dyn Fn(&mut Pczt); 2] = [
                &|pczt| pczt.global.fee = Some((pczt.global.fee.unwrap() + excess).unwrap()),
                &|pczt| {
                    pczt.global.zip233_amount = (pczt.global.zip233_amount + excess).unwrap()
                },
            ];
            for tamper in tamperings {
                let tampered = |mut pczt: Pczt| {
                    tamper(&mut pczt);
                    transport(pczt)
                };
                prop_assert!(matches!(
                    IoFinalizer::new(tampered(pczt.clone())).finalize_io(funding.rng()),
                    Err(io_finalizer::Error::Extract(
                        ExtractError::TransactionBalance(TransactionBalanceError::ValueImbalance)
                    ))
                ));
                prop_assert!(matches!(
                    Signer::new(tampered(pczt.clone()), NetworkType::Regtest),
                    Err(signer::Error::Extract(ExtractError::TransactionBalance(
                        TransactionBalanceError::ValueImbalance
                    )))
                ));
                let error = TransactionExtractor::new(tampered(complete.clone()))
                    .extract(funding.rng())
                    .unwrap_err();
                prop_assert!(matches!(
                    error,
                    tx_extractor::Error::Extract(ExtractError::TransactionBalance(
                        TransactionBalanceError::ValueImbalance
                    ))
                ));
                prop_assert!(error.is_v7_consensus_violation());
            }
        }

        #[test]
        fn zero_amounts_omit_their_deltas(expiry_height in 0..=MAX_V7_EXPIRY_HEIGHT) {
            let consensus_branch_id = BranchId::Nu8;
            let expiry_height = BlockHeight::from_u32(expiry_height);
            let coin_type = mainnet::COIN_TYPE;
            let empty = Creator::new_v7(consensus_branch_id, expiry_height, coin_type)
                .unwrap()
                .build()
                .unwrap();
            let effects = empty.into_effects().unwrap();
            prop_assert_eq!(effects.value_pool_deltas().value_delta(BundleType::FEE), None);
            prop_assert_eq!(
                effects
                    .value_pool_deltas()
                    .value_delta(BundleType::ZIP233_NSM),
                None
            );
        }

        #[test]
        fn signer_rejects_coins_above_max_money(
            funding in arb_funding(),
            oversized_value in MAX_MONEY + 1..=u64::MAX,
        ) {
            let mut pczt = funded(&funding);
            pczt.transparent.inputs[0].value = oversized_value;
            prop_assert!(matches!(
                Signer::new(transport(pczt), NetworkType::Regtest),
                Err(signer::Error::Extract(ExtractError::InvalidPczt(
                    ValidationError::ValueOutOfRange(PoolType::LEGACY_TRANSPARENT)
                )))
            ));
        }
    }
}
