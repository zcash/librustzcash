//! The Partially Created Zcash Transaction (PCZT) format.
//!
//! This format enables splitting up the logical steps of creating a Zcash transaction
//! across distinct entities. The entity roles roughly match those specified in
//! [BIP 174: Partially Signed Bitcoin Transaction Format] and [BIP 370: PSBT Version 2],
//! with additional Zcash-specific roles.
//!
//! [BIP 174: Partially Signed Bitcoin Transaction Format]: https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki
//! [BIP 370: PSBT Version 2]: https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki
//!
#![cfg_attr(feature = "std", doc = "## Feature flags")]
#![cfg_attr(feature = "std", doc = document_features::document_features!())]
//!

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, doc(auto_cfg))]
// Catch documentation errors caused by code changes.
#![deny(rustdoc::broken_intra_doc_links)]

#[macro_use]
extern crate alloc;
// The crate itself needs only `alloc`; the unit tests lean on `proptest`, which is a `std` crate.
#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

use getset::Getters;

use zcash_protocol::PoolType;
#[cfg(any(feature = "io-finalizer", feature = "signer", feature = "tx-extractor"))]
use {
    common::{Global, determine_lock_time},
    zcash_primitives::transaction::{
        Authorization, TransactionBalanceError, TransactionData, TxVersion, sighash::SighashError,
        zip248::V7DigestError,
    },
    zcash_protocol::{
        consensus::{BlockHeight, BranchId, MAX_TX_EXPIRY_HEIGHT, OrchardProtocolRevision},
        constants::{
            V5_TX_VERSION, V5_VERSION_GROUP_ID, V6_TX_VERSION, V6_VERSION_GROUP_ID, V7_TX_VERSION,
            V7_VERSION_GROUP_ID,
        },
        value::{BalanceError, ZatBalance, Zatoshis},
    },
};

#[cfg(any(feature = "io-finalizer", feature = "signer"))]
use {
    ::transparent::{
        pczt::{SignatureStatus, SignatureStatusError},
        sighash::{SighashPolicy, SighashType, SignableInput as TransparentInput},
    },
    alloc::boxed::Box,
    zcash_primitives::transaction::{
        sighash::{
            PrecomputedSighashData, SignableInput, V7SighashData, V7SignatureContext, Zip244Error,
        },
        txid::to_txid,
    },
    zcash_protocol::TxId,
};

#[cfg(any(feature = "io-finalizer", feature = "signer"))]
pub use zcash_primitives::transaction::EffectsOnly;

pub mod roles;

pub mod common;
pub mod orchard;
pub mod sapling;
pub mod transparent;

#[cfg(feature = "zip-48")]
pub mod zip48;

pub(crate) const MAGIC_BYTES: &[u8; 4] = b"PCZT";
pub(crate) const PCZT_VERSION_1: u32 = 1;
pub(crate) const PCZT_VERSION_2: u32 = 2;

const VERSIONED_HEADER_LEN: usize = 8;

pub(crate) enum HeaderParseError {
    InvalidMagic,
    TooShort,
}

pub(crate) fn parse_header<'a>(
    bytes: &'a [u8],
    magic: &[u8; 4],
) -> Result<(u32, &'a [u8]), HeaderParseError> {
    if bytes.len() < VERSIONED_HEADER_LEN {
        return Err(HeaderParseError::TooShort);
    }
    if &bytes[..4] != magic {
        return Err(HeaderParseError::InvalidMagic);
    }

    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    Ok((version, &bytes[VERSIONED_HEADER_LEN..]))
}

pub(crate) fn serialize_header(magic: &[u8; 4], version: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(VERSIONED_HEADER_LEN);
    bytes.extend_from_slice(magic);
    bytes.extend_from_slice(&version.to_le_bytes());
    bytes
}

/// Parses a PCZT from its encoding.
pub fn parse(bytes: &[u8]) -> Result<Pczt, ParseError> {
    Pczt::parse(bytes)
}

/// A partially-created Zcash transaction.
#[derive(Clone, Debug, Getters)]
pub struct Pczt {
    /// Global fields that are relevant to the transaction as a whole.
    #[getset(get = "pub")]
    pub(crate) global: common::Global,

    //
    // Protocol-specific fields.
    //
    // Unlike the `TransactionData` type in `zcash_primitives`, these are not optional.
    // This is because a PCZT does not always contain a semantically-valid transaction,
    // and there may be phases where we need to store protocol-specific metadata before
    // it has been determined whether there are protocol-specific inputs or outputs.
    //
    #[getset(get = "pub")]
    pub(crate) transparent: transparent::Bundle,
    #[getset(get = "pub")]
    pub(crate) sapling: sapling::Bundle,
    #[getset(get = "pub")]
    pub(crate) orchard: orchard::Bundle,
    #[getset(get = "pub")]
    pub(crate) ironwood: orchard::Bundle,
}

/// Types and operations for the v1 Pczt encoding.
pub mod v1 {
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    use crate::{common, orchard, sapling, transparent};

    /// The in-memory type used for derived serialization of the v1 Pczt encoding.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct Pczt {
        global: common::Global,
        transparent: transparent::Bundle,
        sapling: sapling::v1::Bundle,
        orchard: orchard::v1::Bundle,
    }

    impl Pczt {
        pub fn serialize(&self) -> Vec<u8> {
            let bytes = crate::serialize_header(crate::MAGIC_BYTES, crate::PCZT_VERSION_1);
            postcard::to_extend(&self, bytes).expect("can serialize into memory")
        }
    }

    /// Encodes the in-memory [`super::Pczt`] into the v1 serialization type [`Pczt`].
    impl TryFrom<super::Pczt> for Pczt {
        type Error = super::EncodingError;

        fn try_from(pczt: super::Pczt) -> Result<Self, Self::Error> {
            // The v1 encoding cannot represent V6 or V7 transactions.
            if matches!(
                pczt.global.tx_version,
                zcash_protocol::constants::V6_TX_VERSION | zcash_protocol::constants::V7_TX_VERSION
            ) {
                return Err(super::EncodingError::UnsupportedTxVersion);
            }

            // The v1 format cannot represent an Ironwood bundle in any state other
            // than the canonical empty one; a parser of the v1 encoding will
            // reconstruct exactly that value.
            if pczt.ironwood != orchard::EMPTY_IRONWOOD {
                return Err(super::EncodingError::UnsupportedTxVersion);
            }

            Ok(Self {
                global: pczt.global,
                transparent: pczt.transparent,
                sapling: sapling::v1::Bundle::try_from(pczt.sapling)?,
                orchard: orchard::v1::Bundle::try_from(pczt.orchard)?,
            })
        }
    }

    impl From<Pczt> for super::Pczt {
        fn from(pczt: Pczt) -> Self {
            Self {
                global: pczt.global,
                transparent: pczt.transparent,
                sapling: pczt.sapling.into(),
                orchard: pczt.orchard.into(),
                ironwood: orchard::EMPTY_IRONWOOD,
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use zcash_protocol::consensus::BranchId;

        use crate::roles::creator::Creator;

        #[test]
        fn v1_refuses_v6_pczts_and_non_canonical_ironwood_bundles() {
            // A v6 tx cannot be encoded as a v1 PCZT, even when its Ironwood bundle is
            // canonically empty.
            let pczt = Creator::new(
                BranchId::Nu6_3.into(),
                10_000_000,
                133,
                Some([0; 32]),
                Some([0; 32]),
            )
            .unwrap()
            .build()
            .unwrap();
            assert!(matches!(
                super::Pczt::try_from(pczt),
                Err(crate::EncodingError::UnsupportedTxVersion)
            ));

            // A v5 tx carrying non-canonical Ironwood bundle data cannot be encoded
            // as a v1 PCZT, because the data would be dropped.
            let mut pczt = Creator::new(
                BranchId::Nu6.into(),
                10_000_000,
                133,
                Some([0; 32]),
                Some([0; 32]),
            )
            .unwrap()
            .build()
            .unwrap();
            pczt.ironwood.bsk = Some(crate::common::SecretKeyBytes::new([1; 32]));
            assert!(matches!(
                super::Pczt::try_from(pczt),
                Err(crate::EncodingError::UnsupportedTxVersion)
            ));
        }
    }
}

/// Types and operations for the v2 Pczt encoding.
pub mod v2 {
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    use crate::{common, orchard, sapling, transparent};

    /// The in-memory type used for derived serialization of the v2 Pczt encoding.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct Pczt {
        global: common::Global,
        // This value is set to `None` if the transparent bundle is empty,
        // meaning inputs and outputs are empty.
        transparent: Option<transparent::Bundle>,
        // This value is set to `None` if the Sapling bundle is empty,
        // meaning every field has its empty/default value.
        sapling: Option<sapling::Bundle>,
        // This value is set to `None` if the Orchard bundle is empty,
        // meaning actions, value sum, anchor, zkproof, and bsk are all
        // empty. Flags and note version are not checked, as values can be
        // defaulted there.
        orchard: Option<orchard::v2::Bundle>,
        ironwood: Option<orchard::v2::Bundle>,
    }

    impl Pczt {
        pub fn serialize(&self) -> Vec<u8> {
            let bytes = crate::serialize_header(crate::MAGIC_BYTES, crate::PCZT_VERSION_2);
            postcard::to_extend(&self, bytes).expect("can serialize into memory")
        }
    }

    /// Encodes the in-memory [`super::Pczt`] into the v2 serialization type [`Pczt`],
    /// omitting empty Transparent, Sapling, and Orchard bundles.
    impl TryFrom<super::Pczt> for Pczt {
        type Error = super::EncodingError;

        fn try_from(pczt: super::Pczt) -> Result<Self, Self::Error> {
            Ok(Self {
                global: pczt.global,
                transparent: (pczt.transparent != transparent::EMPTY_BUNDLE)
                    .then_some(pczt.transparent),
                sapling: sapling::v2::encode(pczt.sapling),
                orchard: orchard::v2::encode(pczt.orchard, &orchard::EMPTY_ORCHARD)?,
                ironwood: orchard::v2::encode(pczt.ironwood, &orchard::EMPTY_IRONWOOD)?,
            })
        }
    }

    impl Pczt {
        pub(super) fn into_logical(self) -> Result<super::Pczt, super::ParseError> {
            Ok(super::Pczt {
                global: self.global,
                transparent: self.transparent.unwrap_or(transparent::EMPTY_BUNDLE),
                sapling: self.sapling.unwrap_or(sapling::EMPTY_BUNDLE),
                orchard: self
                    .orchard
                    .map(orchard::v2::Bundle::into_logical)
                    .transpose()?
                    .unwrap_or(orchard::EMPTY_ORCHARD),
                ironwood: self
                    .ironwood
                    .map(orchard::v2::Bundle::into_logical)
                    .transpose()?
                    .unwrap_or(orchard::EMPTY_IRONWOOD),
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use zcash_protocol::consensus::BranchId;

        use super::Pczt;
        use crate::{orchard::NoteVersion, roles::creator::Creator};

        #[test]
        fn empty_bundles_encode_as_none_and_decode_as_empty() {
            // Absent anchors: the shielded bundles carry no anchor and no
            // spends/actions, so they are fully empty and omitted.
            let pczt = Creator::new(BranchId::Nu6_3.into(), 10_000_000, 133, None, None)
                .unwrap()
                .build()
                .unwrap();

            let encoded = Pczt::try_from(pczt).unwrap();

            assert!(encoded.transparent.is_none());
            assert!(encoded.sapling.is_none());
            assert!(encoded.orchard.is_none());
            assert!(encoded.ironwood.is_none());

            let decoded = crate::parse(&encoded.serialize()).unwrap();

            assert!(decoded.transparent.inputs.is_empty());
            assert!(decoded.transparent.outputs.is_empty());
            assert!(decoded.sapling.spends.is_empty());
            assert!(decoded.sapling.outputs.is_empty());
            assert!(decoded.sapling.anchor.is_none());
            assert!(decoded.orchard.actions.is_empty());
            assert_eq!(decoded.orchard.note_version, NoteVersion::V2);
            {
                assert!(decoded.ironwood.actions.is_empty());
                assert_eq!(decoded.ironwood.note_version, NoteVersion::V3);
            }
        }

        #[test]
        fn anchored_bundles_are_preserved() {
            // A Sapling/Orchard bundle with a non-empty anchor differs from its
            // empty form, so it must not be omitted even with no spends/actions,
            // and the anchor must survive the v2 round-trip.
            let pczt = Creator::new(
                BranchId::Nu6.into(),
                10_000_000,
                133,
                Some([1; 32]),
                Some([2; 32]),
            )
            .unwrap()
            .build()
            .unwrap();

            let encoded = Pczt::try_from(pczt).unwrap();

            assert!(encoded.transparent.is_none());
            assert!(encoded.sapling.is_some());
            assert!(encoded.orchard.is_some());

            let decoded = crate::parse(&encoded.serialize()).unwrap();

            assert_eq!(decoded.sapling.anchor, Some([1; 32]));
            assert_eq!(decoded.orchard.anchor, Some([2; 32]));
        }

        #[test]
        fn non_canonical_orchard_flags_and_note_version_prevent_omission() {
            let mut pczt = Creator::new(
                BranchId::Nu6.into(),
                10_000_000,
                133,
                Some([0; 32]),
                Some([0; 32]),
            )
            .unwrap()
            .build()
            .unwrap();
            pczt.orchard.flags = 0;
            pczt.orchard.note_version = NoteVersion::V3;

            // A bundle whose flags or note version differ from the canonical empty
            // bundle is not omitted, so that those fields round-trip losslessly.
            let encoded = Pczt::try_from(pczt.clone()).unwrap();
            assert!(encoded.orchard.is_some());

            let decoded = encoded.into_logical().unwrap();
            assert_eq!(decoded.orchard, pczt.orchard);
            assert_eq!(decoded.orchard.flags, 0);
            assert_eq!(decoded.orchard.note_version, NoteVersion::V3);
        }
    }
}

/// Errors that can occur while serializing a PCZT.
#[derive(Debug)]
#[non_exhaustive]
pub enum EncodingError {
    /// The requested transaction version cannot be represented in this PCZT
    /// encoding.
    UnsupportedTxVersion,
    /// The v1 PCZT encoding does not support this Orchard note plaintext version.
    UnsupportedOrchardNoteVersion,
    /// The PCZT contains data that can only be represented in v2.
    RequiresV2,
}

/// A version of the PCZT serialization format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodingVersion {
    /// The version 1 encoding, produced by [`v1::Pczt::serialize`].
    V1,
    /// The version 2 encoding, produced by [`v2::Pczt::serialize`].
    V2,
}

impl Pczt {
    /// Whether this PCZT carries any inputs or outputs in the given pool.
    ///
    /// Every bundle is always present as a value, so its existence says nothing; this asks whether
    /// it holds anything.
    pub fn has_data_in_pool(&self, pool: PoolType) -> bool {
        match pool {
            PoolType::TRANSPARENT => {
                !self.transparent.inputs().is_empty() || !self.transparent.outputs().is_empty()
            }
            PoolType::SAPLING => {
                !self.sapling.spends().is_empty() || !self.sapling.outputs().is_empty()
            }
            PoolType::ORCHARD => !self.orchard.actions().is_empty(),
            PoolType::IRONWOOD => !self.ironwood.actions().is_empty(),
        }
    }

    /// Parses a PCZT from its encoding.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        let (version, body) = parse_header(bytes, MAGIC_BYTES).map_err(|e| match e {
            HeaderParseError::InvalidMagic => ParseError::NotPczt,
            HeaderParseError::TooShort => ParseError::TooShort,
        })?;
        match version {
            PCZT_VERSION_1 => postcard::from_bytes::<v1::Pczt>(body)
                .map(Pczt::from)
                .map_err(ParseError::Invalid),
            PCZT_VERSION_2 => postcard::from_bytes::<v2::Pczt>(body)
                .map_err(ParseError::Invalid)
                .and_then(v2::Pczt::into_logical),
            _ => Err(ParseError::UnknownVersion(version)),
        }
    }

    /// Serializes this PCZT in the minimal encoding version capable of
    /// representing its content: the v1 encoding whenever the PCZT is
    /// representable in it (maximizing compatibility with receivers that
    /// predate the v2 encoding), and the v2 encoding otherwise.
    ///
    /// To force a specific PCZT version, use [`v1::Pczt`] or [`v2::Pczt`]
    /// directly. To learn the encoding version that was used, use
    /// [`Pczt::serialize_with_version`].
    pub fn serialize(self) -> Result<Vec<u8>, EncodingError> {
        self.serialize_with_version().map(|(_, bytes)| bytes)
    }

    /// Serializes this PCZT, reporting the encoding version it was serialized
    /// in alongside the encoded bytes.
    ///
    /// The encoding version is selected as documented for [`Pczt::serialize`],
    /// which returns the same bytes.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodingError`] if this PCZT's content cannot be
    /// represented in any encoding version.
    pub fn serialize_with_version(self) -> Result<(EncodingVersion, Vec<u8>), EncodingError> {
        // Fast pre-checks for the conditions that most commonly rule out the
        // v1 encoding, avoiding the speculative clone below.
        let requires_v2 = matches!(
            self.global.tx_version,
            zcash_protocol::constants::V6_TX_VERSION | zcash_protocol::constants::V7_TX_VERSION
        );
        if !requires_v2 && self.ironwood == orchard::EMPTY_IRONWOOD {
            // The full v1-representability conditions live in the bundle
            // conversions; attempting the conversion is the single source of
            // truth for them.
            if let Ok(v1) = v1::Pczt::try_from(self.clone()) {
                return Ok((EncodingVersion::V1, v1.serialize()));
            }
        }
        Ok((EncodingVersion::V2, v2::Pczt::try_from(self)?.serialize()))
    }

    /// Resolves derived or compact field representations carried by this PCZT.
    ///
    /// For improved efficiency, callers that will pass the same PCZT through
    /// multiple roles should call this once up front. Parsing also resolves fields
    /// defensively.
    #[cfg(feature = "orchard")]
    pub fn resolve_fields(&mut self) -> Result<(), ::orchard::pczt::ParseError> {
        self.orchard.resolve_fields()?;
        self.ironwood.resolve_fields()
    }

    /// Parses this PCZT's bundles and constructs a `TransactionData` using caller-provided
    /// bundle extraction closures.
    ///
    /// This handles bundle parsing, version validation, consensus branch ID parsing,
    /// lock time computation, and final assembly, delegating bundle extraction to the
    /// caller via closures that receive references to the parsed bundles.
    #[cfg(any(feature = "io-finalizer", feature = "signer", feature = "tx-extractor"))]
    pub(crate) fn extract_tx_data<A, E>(
        self,
        anchor_requirement: common::AnchorRequirement,
        extract_transparent: impl FnOnce(
            &::transparent::pczt::Bundle<zcash_protocol::value::Zatoshis>,
        ) -> Result<
            Option<
                ::transparent::bundle::Bundle<A::TransparentAuth, zcash_protocol::value::Zatoshis>,
            >,
            E,
        >,
        extract_sapling: impl FnOnce(
            &::sapling::pczt::Bundle,
        ) -> Result<
            Option<::sapling::Bundle<A::SaplingAuth, zcash_protocol::value::ZatBalance>>,
            E,
        >,
        extract_orchard: impl FnOnce(
            &::orchard::pczt::Bundle,
        ) -> Result<
            Option<::orchard::Bundle<A::OrchardAuth, zcash_protocol::value::ZatBalance>>,
            E,
        >,
        extract_ironwood: impl FnOnce(
            &::orchard::pczt::Bundle,
        ) -> Result<
            Option<::orchard::Bundle<A::OrchardAuth, zcash_protocol::value::ZatBalance>>,
            E,
        >,
    ) -> Result<ParsedPczt<A>, E>
    where
        A: Authorization,
        E: From<ExtractError>,
    {
        let Pczt {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
        } = self;

        let consensus_branch_id = BranchId::try_from(global.consensus_branch_id)
            .map_err(|_| ExtractError::UnknownConsensusBranchId)?;
        let orchard_protocol_revision = consensus_branch_id
            .orchard_protocol_revision()
            // The supported transaction formats do not exist prior to NU5, so no
            // transaction could be extracted under such a branch in any case.
            .ok_or(ExtractError::UnsupportedConsensusBranchId)?;

        let version = match (global.tx_version, global.version_group_id) {
            (V5_TX_VERSION, V5_VERSION_GROUP_ID) => Ok(TxVersion::V5),
            (V6_TX_VERSION, V6_VERSION_GROUP_ID) => Ok(TxVersion::V6),
            (V7_TX_VERSION, V7_VERSION_GROUP_ID) => Ok(TxVersion::V7),
            (version, version_group_id) => Err(ExtractError::UnsupportedTxVersion {
                version,
                version_group_id,
            }),
        }?;

        match version {
            // Only V6 and later transaction formats carry an Ironwood bundle.
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 | TxVersion::V5 => {
                if ironwood != crate::orchard::EMPTY_IRONWOOD {
                    return Err(ExtractError::IronwoodNotSupported.into());
                }
            }
            // V6 and later transaction formats do not exist prior to NU6.3 (the first
            // upgrade under which the Orchard protocol is at revision V3).
            TxVersion::V6 => {
                if orchard_protocol_revision < OrchardProtocolRevision::V3 {
                    return Err(ExtractError::UnsupportedConsensusBranchId.into());
                }
            }
            TxVersion::V7 => {
                if !version.valid_in_branch(consensus_branch_id) {
                    return Err(ExtractError::UnsupportedConsensusBranchId.into());
                }
                if BlockHeight::from_u32(global.expiry_height) > MAX_TX_EXPIRY_HEIGHT {
                    return Err(ExtractError::InvalidExpiryHeight.into());
                }
                validate_v7_signature_counts([
                    (PoolType::TRANSPARENT, transparent.inputs.len()),
                    (PoolType::SAPLING, sapling.spends.len()),
                    (PoolType::ORCHARD, orchard.actions.len()),
                    (PoolType::IRONWOOD, ironwood.actions.len()),
                ])?;
            }
        }

        // The parsed bundle does not expose its input values, so take the
        // transparent pool's delta from the PCZT's own bundle first.
        let transparent_delta = if matches!(version, TxVersion::V7) {
            transparent_value_balance(&transparent)?
        } else {
            ZatBalance::zero()
        };
        let transparent = transparent
            .into_parsed()
            .map_err(ExtractError::TransparentParse)?;
        let sapling = sapling
            .into_parsed(anchor_requirement)
            .map_err(ExtractError::SaplingParse)?;
        let orchard_bundle_version = crate::orchard::bundle_version_for_revision(
            orchard_protocol_revision,
            ::orchard::ValuePool::Orchard,
        )
        .expect("the Orchard pool is supported under every protocol revision");
        let orchard = orchard
            .into_parsed_with_version(orchard_bundle_version, anchor_requirement)
            .map_err(ExtractError::OrchardParse)?;
        let ironwood = ironwood
            .into_ironwood_parsed(anchor_requirement)
            .map_err(ExtractError::IronwoodParse)?;

        let lock_time = determine_lock_time(&global, transparent.inputs())
            .ok_or(ExtractError::IncompatibleLockTimes)?;

        let transparent_bundle = extract_transparent(&transparent)?;
        let sapling_bundle = extract_sapling(&sapling.bundle)?;
        let orchard_bundle = extract_orchard(&orchard.bundle)?;
        let ironwood_bundle = extract_ironwood(&ironwood.bundle)?;
        let mut prevouts = transparent.inputs().iter();

        let tx_data = match version {
            TxVersion::V6 => TransactionData::from_parts_v6(
                consensus_branch_id,
                lock_time,
                global.expiry_height.into(),
                transparent_bundle,
                sapling_bundle,
                orchard_bundle,
                ironwood_bundle,
            ),
            // PCZT does not carry a ZIP 233 amount or an explicit fee.
            TxVersion::V7 => TransactionData::from_parts_v7_balanced(
                consensus_branch_id,
                lock_time,
                global.expiry_height.into(),
                transparent_delta,
                |prevout| {
                    let input = prevouts.next()?;
                    (input.prevout_txid() == prevout.hash()
                        && *input.prevout_index() == prevout.n())
                    .then_some(*input.value())
                },
                Zatoshis::ZERO,
                transparent_bundle,
                sapling_bundle,
                orchard_bundle,
                ironwood_bundle,
            )
            .map_err(ExtractError::TransactionBalance)?,
            _ => TransactionData::from_parts(
                version,
                consensus_branch_id,
                lock_time,
                global.expiry_height.into(),
                transparent_bundle,
                None,
                sapling_bundle,
                orchard_bundle,
            )
            .map_err(ExtractError::TransactionBalance)?,
        };

        Ok(ParsedPczt {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
            tx_data,
        })
    }

    /// Gets the effects of this transaction.
    ///
    /// V5 shielded effects retain genuine effecting anchors. V6 and V7 anchors
    /// are absent. Previous outputs must be supplied separately for signing.
    ///
    /// # Errors
    ///
    /// Returns [`ExtractError`] for malformed bundles or an unsupported version/branch
    /// combination. V7 additionally requires an expiry height at most 499,999,999 and
    /// at most 65,536 transparent inputs, Sapling Spends, or actions in each Orchard
    /// protocol pool.
    #[cfg(any(feature = "io-finalizer", feature = "signer"))]
    pub fn into_effects(self) -> Result<TransactionData<EffectsOnly>, ExtractError> {
        self.into_parsed_effects().map(|parsed| parsed.tx_data)
    }

    /// Returns the genuine transparent previous outputs in input order.
    ///
    /// Returns [`ExtractError::TransparentParse`] if the transparent bundle
    /// cannot be parsed into the protocol types.
    #[cfg(any(feature = "io-finalizer", feature = "signer"))]
    pub fn transparent_signing_context(
        &self,
    ) -> Result<
        ::transparent::sighash::TransparentSigningContext<zcash_protocol::value::Zatoshis>,
        ExtractError,
    > {
        self.transparent
            .clone()
            .into_parsed()
            .map(|bundle| bundle.signing_context())
            .map_err(ExtractError::TransparentParse)
    }

    /// The [`TxId`] of the transaction this PCZT describes.
    ///
    /// The txid commits only to the transaction's effects, so it is the same for this PCZT
    /// and for every PCZT derived from it by signing, updating, combining, proving or
    /// finalizing, and it is the id of the extracted transaction. It changes if the effects
    /// change.
    ///
    /// Returns an error if the transaction's effects cannot be extracted from this PCZT, and
    /// [`ExtractError::UnsupportedTxVersion`] if its transaction version has no txid that
    /// commits only to the effects.
    #[cfg(any(feature = "io-finalizer", feature = "signer"))]
    pub fn txid(&self) -> Result<TxId, ExtractError> {
        let tx_data = self.clone().into_effects()?;
        let digests = tx_data.txid_digests(&()).map_err(ExtractError::Digest)?;
        to_txid(tx_data.version(), tx_data.consensus_branch_id(), &digests).ok_or(
            ExtractError::UnsupportedTxVersion {
                version: self.global.tx_version,
                version_group_id: self.global.version_group_id,
            },
        )
    }

    /// Parses this PCZT's bundles, and constructs the effects of its transaction.
    #[cfg(any(feature = "io-finalizer", feature = "signer"))]
    fn into_parsed_effects(self) -> Result<ParsedPczt<EffectsOnly>, ExtractError> {
        let anchor_requirement =
            common::AnchorRequirement::for_pre_authorization(self.global.tx_version);

        self.extract_tx_data(
            anchor_requirement,
            |t| {
                t.extract_effects()
                    .map_err(ExtractError::TransparentExtract)
            },
            |s| {
                extract_sapling_effects(s, anchor_requirement).map_err(ExtractError::SaplingExtract)
            },
            |o| {
                extract_orchard_effects(o, anchor_requirement).map_err(ExtractError::OrchardExtract)
            },
            |i| {
                extract_orchard_effects(i, anchor_requirement)
                    .map_err(ExtractError::IronwoodExtract)
            },
        )
    }

    /// Returns the [`SignatureStatus`] of each transparent spend of this PCZT, in order, as
    /// determined by [`Input::signature_status`] under `sighash_policy`.
    ///
    /// The transparent spends can be finalized once every status is complete. A PCZT without
    /// transparent spends has no statuses.
    ///
    /// Returns an error if the transaction's effects cannot be extracted from this PCZT, or
    /// if the status of a transparent spend cannot be determined; see
    /// [`Input::signature_status`] for when a PCZT must then be discarded.
    ///
    /// [`Input::signature_status`]: ::transparent::pczt::Input::signature_status
    #[cfg(any(feature = "io-finalizer", feature = "signer"))]
    pub fn transparent_signature_status(
        &self,
        sighash_policy: SighashPolicy,
    ) -> Result<Vec<SignatureStatus>, TransparentSignatureStatusError> {
        enum InputError {
            Status(SignatureStatusError),
            Sighash(SighashError),
        }

        impl From<SignatureStatusError> for InputError {
            fn from(error: SignatureStatusError) -> Self {
                Self::Status(error)
            }
        }

        let parsed = self.clone().into_parsed_effects()?;
        let sighash_data =
            precompute_sighash_data(&parsed.global, parsed.tx_data, &parsed.transparent)?;
        let sighash_policy = if is_v7_version(parsed.global.tx_version) {
            roles::v7_sighash_policy(sighash_policy)
        } else {
            sighash_policy
        };
        let mut statuses = vec![];
        for (index, input) in parsed.transparent.inputs().iter().enumerate() {
            let status = input
                .try_signature_status(
                    index,
                    |input| {
                        sighash_data
                            .transparent_sighash(input)
                            .map_err(InputError::Sighash)
                    },
                    sighash_policy,
                )
                .map_err(|error| match error {
                    InputError::Status(error) => {
                        TransparentSignatureStatusError::Input { index, error }
                    }
                    InputError::Sighash(error) => {
                        TransparentSignatureStatusError::Sighash { index, error }
                    }
                })?;
            statuses.push(status);
        }
        Ok(statuses)
    }
}

/// Errors that can occur while determining the signature status of a PCZT's transparent
/// spends.
#[cfg(any(feature = "io-finalizer", feature = "signer"))]
#[derive(Debug)]
#[non_exhaustive]
pub enum TransparentSignatureStatusError {
    /// The transaction's effects cannot be extracted or its digests cannot be prepared.
    Extract(ExtractError),
    /// The status of a transparent spend cannot be determined.
    Input {
        /// The index of the transparent spend.
        index: usize,
        /// The reason why its status cannot be determined.
        error: SignatureStatusError,
    },
    /// The signature hash of a transparent spend cannot be computed.
    Sighash {
        /// The index of the transparent spend.
        index: usize,
        /// The reason why the signature hash cannot be computed.
        error: SighashError,
    },
}

#[cfg(any(feature = "io-finalizer", feature = "signer"))]
impl core::fmt::Display for TransparentSignatureStatusError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TransparentSignatureStatusError::Extract(e) => {
                write!(f, "the signature context cannot be prepared: {e}")
            }
            TransparentSignatureStatusError::Input { index, error } => write!(
                f,
                "the signature status of transparent spend {index} cannot be determined: {error}"
            ),
            TransparentSignatureStatusError::Sighash { index, error } => write!(
                f,
                "the signature hash of transparent spend {index} cannot be computed: {error}"
            ),
        }
    }
}

#[cfg(any(feature = "io-finalizer", feature = "signer"))]
impl core::error::Error for TransparentSignatureStatusError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            TransparentSignatureStatusError::Extract(e) => Some(e),
            TransparentSignatureStatusError::Input { error, .. } => Some(error),
            TransparentSignatureStatusError::Sighash { error, .. } => Some(error),
        }
    }
}

#[cfg(any(feature = "io-finalizer", feature = "signer"))]
impl From<ExtractError> for TransparentSignatureStatusError {
    fn from(e: ExtractError) -> Self {
        TransparentSignatureStatusError::Extract(e)
    }
}

/// The result of parsing a PCZT and constructing its `TransactionData`.
#[cfg(any(feature = "io-finalizer", feature = "signer", feature = "tx-extractor"))]
#[cfg_attr(
    not(any(feature = "io-finalizer", feature = "signer")),
    allow(dead_code)
)]
pub(crate) struct ParsedPczt<A: Authorization> {
    pub(crate) global: Global,
    pub(crate) transparent: ::transparent::pczt::Bundle<zcash_protocol::value::Zatoshis>,
    pub(crate) sapling: crate::sapling::Parsed,
    pub(crate) orchard: crate::orchard::Parsed,
    pub(crate) ironwood: crate::orchard::Parsed,
    pub(crate) tx_data: TransactionData<A>,
}

/// The net value the PCZT's transparent inputs and outputs move through the
/// transparent pool, as a ZIP 248 value pool delta.
#[cfg(any(feature = "io-finalizer", feature = "signer", feature = "tx-extractor"))]
fn transparent_value_balance(
    bundle: &crate::transparent::Bundle,
) -> Result<ZatBalance, ExtractError> {
    fn total(mut values: impl Iterator<Item = u64>) -> Result<ZatBalance, ExtractError> {
        // `Iterator::try_reduce` is still unstable, so fold explicitly.
        values.try_fold(ZatBalance::zero(), |acc, value| {
            let value = Zatoshis::from_u64(value)
                .map_err(ExtractError::TransparentValueBalance)
                .map(ZatBalance::from)?;
            (acc + value).ok_or(ExtractError::TransparentValueBalance(
                BalanceError::Overflow,
            ))
        })
    }
    let inputs = total(bundle.inputs().iter().map(|input| input.value))?;
    let outputs = total(bundle.outputs().iter().map(|output| output.value))?;
    (inputs - outputs).ok_or(ExtractError::TransparentValueBalance(
        BalanceError::Underflow,
    ))
}

/// A ZIP 248 variant 0 signature index is a `u16`, including index 65,535.
#[cfg(any(feature = "io-finalizer", feature = "signer", feature = "tx-extractor"))]
const MAX_V7_SIGNATURE_COUNT: usize = u16::MAX as usize + 1;

#[cfg(any(feature = "io-finalizer", feature = "signer", feature = "tx-extractor"))]
fn validate_v7_signature_counts(counts: [(PoolType, usize); 4]) -> Result<(), ExtractError> {
    for (pool, count) in counts {
        if count > MAX_V7_SIGNATURE_COUNT {
            return Err(ExtractError::TooManySignatureIndices { pool, count });
        }
    }
    Ok(())
}

/// Returns whether `tx_version` signs a distinct digest per shielded Spend, action and
/// binding signature.
#[cfg(any(
    feature = "io-finalizer",
    feature = "signer",
    feature = "spend-finalizer"
))]
pub(crate) fn is_v7_version(tx_version: u32) -> bool {
    tx_version == zcash_protocol::constants::V7_TX_VERSION
}

#[cfg(any(feature = "io-finalizer", feature = "signer"))]
pub(crate) enum PcztSighashData {
    PreV7(Box<PrecomputedSighashData<EffectsOnly>>),
    V7(Box<V7SighashData>),
}

#[cfg(any(feature = "io-finalizer", feature = "signer"))]
impl PcztSighashData {
    #[cfg(feature = "signer")]
    fn shared_shielded_sighash(&self) -> Result<Option<[u8; 32]>, ExtractError> {
        match self {
            Self::PreV7(data) => data
                .signature_hash(&SignableInput::Shielded)
                .map(|hash| Some(*hash.as_ref()))
                .map_err(ExtractError::Sighash),
            Self::V7(_) => Ok(None),
        }
    }

    fn transparent_sighash(
        &self,
        input: TransparentInput<'_, Zatoshis>,
    ) -> Result<[u8; 32], SighashError> {
        match self {
            Self::PreV7(data) => data.signature_hash(&SignableInput::Transparent(input)),
            Self::V7(data) => {
                if *input.hash_type() != SighashType::ALL {
                    return Err(SighashError::UnsupportedV7SighashType(*input.hash_type()));
                }
                let index = *input.index();
                // Bind the callback's context to the immutable transaction and coins.
                // The transparent role separately validates scripts and signature hash-type bytes.
                let (effect, coin) = data
                    .transparent_input(index)
                    .ok_or(SighashError::TransparentInputMismatch { index })?;
                if *effect.prevout() != input.prevout().into()
                    || effect.sequence() != *input.sequence()
                    || coin.value() != *input.value()
                    || coin.script_pubkey() != *input.script_pubkey()
                {
                    return Err(SighashError::TransparentInputMismatch { index });
                }
                data.signature_hash(&V7SignatureContext::Transparent { index })
            }
        }
        .map(|hash| *hash.as_ref())
    }
}

/// Computes the digests that the signature hashes of `tx_data` commit to.
///
/// `global` must be the global data of the PCZT that `tx_data` was extracted from.
#[cfg(any(feature = "io-finalizer", feature = "signer"))]
pub(crate) fn precompute_sighash_data(
    global: &Global,
    tx_data: TransactionData<EffectsOnly>,
    transparent: &::transparent::pczt::Bundle<zcash_protocol::value::Zatoshis>,
) -> Result<PcztSighashData, ExtractError> {
    let context = transparent.signing_context();
    if tx_data.version() == TxVersion::V7 {
        return V7SighashData::from_transaction(&tx_data, &(), &context)
            .map(|data| PcztSighashData::V7(Box::new(data)))
            .map_err(ExtractError::Digest);
    }
    PrecomputedSighashData::new_zip244_with_context(tx_data, &(), &context)
        .map(|data| PcztSighashData::PreV7(Box::new(data)))
        .map_err(|error| match error {
            Zip244Error::Digest(error) => ExtractError::Digest(error),
            _ => ExtractError::UnsupportedTxVersion {
                version: global.tx_version,
                version_group_id: global.version_group_id,
            },
        })
}

#[cfg(any(feature = "io-finalizer", feature = "signer"))]
pub(crate) fn extract_sapling_effects(
    bundle: &::sapling::pczt::Bundle,
    requirement: common::AnchorRequirement,
) -> Result<
    Option<::sapling::Bundle<::sapling::bundle::EffectsOnly, zcash_protocol::value::ZatBalance>>,
    ::sapling::pczt::TxExtractorError,
> {
    bundle.extract_effects().map(|bundle| {
        bundle.map(|bundle| {
            bundle.map_authorization_with_anchor(
                (),
                |_, anchor| {
                    if matches!(requirement, common::AnchorRequirement::Required) {
                        anchor
                    } else {
                        None
                    }
                },
                |_, proof| proof,
                |_, proof| proof,
                |_, sig| sig,
                |_, auth| auth,
            )
        })
    })
}

#[cfg(any(feature = "io-finalizer", feature = "signer"))]
pub(crate) fn extract_orchard_effects(
    bundle: &::orchard::pczt::Bundle,
    requirement: common::AnchorRequirement,
) -> Result<
    Option<::orchard::Bundle<::orchard::bundle::EffectsOnly, zcash_protocol::value::ZatBalance>>,
    ::orchard::pczt::TxExtractorError,
> {
    bundle.extract_effects().map(|bundle| {
        bundle.map(|bundle| {
            bundle.map_authorization_with_anchor(
                &mut (),
                |_, anchor| {
                    if matches!(requirement, common::AnchorRequirement::Required) {
                        anchor
                    } else {
                        None
                    }
                },
                |_, _, sig| sig,
                |_, auth| auth,
            )
        })
    })
}

/// Errors that can occur while parsing PCZT bundles and extracting transaction data.
#[cfg(any(feature = "io-finalizer", feature = "signer", feature = "tx-extractor"))]
#[derive(Debug)]
#[non_exhaustive]
pub enum ExtractError {
    /// A transaction bundle digest could not be resolved.
    Digest(V7DigestError),
    /// The extracted transaction does not support the requested signature context.
    Sighash(SighashError),
    /// The v7 expiry height exceeds the maximum permitted by ZIP 248.
    InvalidExpiryHeight,
    /// A v7 per-signature sequence has more entries than its `u16` indices can address.
    TooManySignatureIndices { pool: PoolType, count: usize },
    /// The PCZT's transparent inputs have incompatible lock time requirements.
    IncompatibleLockTimes,
    /// The value that the PCZT's transparent inputs and outputs move through the
    /// transparent pool is not representable.
    TransparentValueBalance(BalanceError),
    /// The extracted transaction's value pool accounting is invalid.
    TransactionBalance(TransactionBalanceError),
    /// An error occurred extracting the Ironwood protocol bundle from the Ironwood PCZT bundle.
    IronwoodExtract(::orchard::pczt::TxExtractorError),
    /// The PCZT carries Ironwood bundle data, but its transaction version does not
    /// support an Ironwood bundle.
    IronwoodNotSupported,
    /// An error occurred parsing the Ironwood PCZT bundle from the PCZT data.
    IronwoodParse(crate::orchard::ParseError),
    /// An error occurred extracting the Orchard protocol bundle from the Orchard PCZT bundle.
    OrchardExtract(::orchard::pczt::TxExtractorError),
    /// An error occurred parsing the Orchard PCZT bundle from the PCZT data.
    OrchardParse(crate::orchard::ParseError),
    /// An error occurred extracting the Sapling protocol bundle from the Sapling PCZT bundle.
    SaplingExtract(::sapling::pczt::TxExtractorError),
    /// An error occurred parsing the Sapling PCZT bundle from the PCZT data.
    SaplingParse(crate::sapling::ParseError),
    /// An error occurred extracting the transparent protocol bundle from the
    /// transparent PCZT bundle.
    TransparentExtract(::transparent::pczt::TxExtractorError),
    /// An error occurred parsing the transparent PCZT bundle from the PCZT data.
    TransparentParse(::transparent::pczt::ParseError),
    /// The consensus branch ID requested by the PCZT does not correspond to a
    /// known network upgrade.
    UnknownConsensusBranchId,
    /// The PCZT's consensus branch ID does not support its transaction version.
    UnsupportedConsensusBranchId,
    /// The PCZT specifies an unsupported transaction version.
    UnsupportedTxVersion { version: u32, version_group_id: u32 },
}

#[cfg(any(feature = "io-finalizer", feature = "signer", feature = "tx-extractor"))]
impl core::fmt::Display for ExtractError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ExtractError::Digest(error) => {
                write!(f, "could not compute transaction digests: {error}")
            }
            ExtractError::Sighash(error) => write!(f, "could not compute signature hash: {error}"),
            ExtractError::InvalidExpiryHeight => write!(f, "v7 expiry height exceeds 499,999,999"),
            ExtractError::TooManySignatureIndices { pool, count } => {
                write!(
                    f,
                    "{pool} has {count} entries, exceeding the v7 signature index range"
                )
            }
            ExtractError::IncompatibleLockTimes => {
                write!(f, "the transparent inputs have incompatible lock times")
            }
            ExtractError::TransparentValueBalance(e) => {
                write!(f, "the transparent value balance is not representable: {e}")
            }
            ExtractError::TransactionBalance(e) => {
                write!(f, "could not balance the extracted transaction: {e}")
            }
            ExtractError::IronwoodExtract(e) => {
                write!(f, "could not extract the Ironwood bundle: {e}")
            }
            ExtractError::IronwoodNotSupported => write!(
                f,
                "the PCZT carries Ironwood bundle data, but its transaction version has no \
                 Ironwood bundle"
            ),
            ExtractError::IronwoodParse(e) => {
                write!(f, "could not parse the Ironwood bundle: {e:?}")
            }
            ExtractError::OrchardExtract(e) => {
                write!(f, "could not extract the Orchard bundle: {e}")
            }
            ExtractError::OrchardParse(e) => write!(f, "could not parse the Orchard bundle: {e:?}"),
            ExtractError::SaplingExtract(e) => {
                write!(f, "could not extract the Sapling bundle: {e}")
            }
            ExtractError::SaplingParse(e) => write!(f, "could not parse the Sapling bundle: {e:?}"),
            ExtractError::TransparentExtract(e) => {
                write!(f, "could not extract the transparent bundle: {e:?}")
            }
            ExtractError::TransparentParse(e) => {
                write!(f, "could not parse the transparent bundle: {e:?}")
            }
            ExtractError::UnknownConsensusBranchId => write!(f, "unknown consensus branch ID"),
            ExtractError::UnsupportedConsensusBranchId => write!(
                f,
                "the consensus branch ID does not support the transaction version"
            ),
            ExtractError::UnsupportedTxVersion {
                version,
                version_group_id,
            } => write!(
                f,
                "unsupported transaction version {version} (version group ID {version_group_id})"
            ),
        }
    }
}

#[cfg(any(feature = "io-finalizer", feature = "signer", feature = "tx-extractor"))]
impl core::error::Error for ExtractError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::TransactionBalance(error) => Some(error),
            _ => None,
        }
    }
}

/// Errors that can occur while parsing a PCZT.
#[derive(Debug)]
pub enum ParseError {
    /// The bytes do not contain a PCZT.
    NotPczt,
    /// The PCZT encoding was invalid.
    Invalid(postcard::Error),
    /// The PCZT encoding omitted a field that is required by the logical PCZT
    /// type.
    MissingRequiredField(&'static str),
    /// The bytes are too short to contain a PCZT.
    TooShort,
    /// The PCZT has an unknown version.
    UnknownVersion(u32),
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ParseError::NotPczt => write!(f, "the bytes do not contain a PCZT"),
            ParseError::Invalid(e) => write!(f, "invalid PCZT encoding: {e}"),
            ParseError::MissingRequiredField(field) => {
                write!(f, "the PCZT encoding omitted the required field {field}")
            }
            ParseError::TooShort => write!(f, "the bytes are too short to contain a PCZT"),
            ParseError::UnknownVersion(v) => write!(f, "unknown PCZT version {v}"),
        }
    }
}

impl core::error::Error for ParseError {}

#[cfg(all(test, any(feature = "io-finalizer", feature = "signer")))]
mod extraction_tests {
    use zcash_primitives::transaction::{
        EffectsOnly, TransactionBalanceError, TransactionData, TxVersion,
        sighash::{PrecomputedSighashData, SignableInput},
        txid::{TxIdDigester, to_txid},
    };
    use zcash_protocol::consensus::{BlockHeight, BranchId};

    use crate::{ExtractError, roles::creator::Creator};

    #[test]
    fn transaction_balance_error_preserves_fee_source() {
        let error = ExtractError::TransactionBalance(TransactionBalanceError::FeeOutOfRange(
            zcash_protocol::value::BalanceError::Underflow,
        ));
        let accounting = core::error::Error::source(&error).unwrap();
        assert!(
            accounting
                .downcast_ref::<TransactionBalanceError>()
                .is_some()
        );
        assert_eq!(
            accounting
                .source()
                .unwrap()
                .downcast_ref::<zcash_protocol::value::BalanceError>(),
            Some(&zcash_protocol::value::BalanceError::Underflow),
        );
    }

    #[test]
    fn nu7_pczt_preserves_canonical_v6_digests() {
        /// Match the independent empty NU7 v6 fixture in the transaction codec tests.
        const EXPIRY_HEIGHT: u32 = 1;
        /// Mainnet's registered coin type; no keys or addresses are present in this fixture.
        const COIN_TYPE: u32 = 133;
        /// Independently calculated with Python hashlib.blake2b using ZIP 244/229 domains.
        const EXPECTED_DIGEST: &str =
            "78296c68a370c2e1f058d997c81c7b011c4562c52fc5ca2994ad59cd179fbe9e";
        let pczt = Creator::new(BranchId::Nu7.into(), EXPIRY_HEIGHT, COIN_TYPE, None, None)
            .unwrap()
            .build()
            .unwrap();
        let data: TransactionData<EffectsOnly> = pczt.into_effects().unwrap();
        let _: &TransactionData<crate::EffectsOnly> = &data;
        assert_eq!(data.version(), TxVersion::V6);
        let digests = data.digest(TxIdDigester, &()).unwrap();
        let expected = hex::decode(EXPECTED_DIGEST).unwrap();
        assert_eq!(
            to_txid(data.version(), data.consensus_branch_id(), &digests)
                .expect("Creator::new returns a compatible version")
                .as_ref()
                .as_slice(),
            expected
        );
        assert_eq!(
            PrecomputedSighashData::new_zip244_with_context(
                data,
                &(),
                &::transparent::sighash::TransparentSigningContext::new(
                    alloc::vec![],
                    alloc::vec![]
                )
            )
            .unwrap()
            .signature_hash(&SignableInput::Shielded)
            .unwrap()
            .as_ref()
            .as_slice(),
            expected
        );
    }

    #[test]
    fn v5_pczt_with_ironwood_data_does_not_extract() {
        let mut pczt = Creator::new(
            BranchId::Nu6.into(),
            10_000_000,
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();
        pczt.ironwood.bsk = Some(crate::common::SecretKeyBytes::new([1; 32]));
        assert!(matches!(
            pczt.into_effects(),
            Err(ExtractError::IronwoodNotSupported)
        ));
    }

    #[test]
    fn v6_pczt_with_pre_nu6_3_branch_does_not_extract() {
        let mut pczt = Creator::new(
            BranchId::Nu6_3.into(),
            10_000_000,
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();
        pczt.global.consensus_branch_id = BranchId::Nu6_2.into();
        assert!(matches!(
            pczt.into_effects(),
            Err(ExtractError::UnsupportedConsensusBranchId)
        ));
    }

    #[cfg(zcash_unstable = "nutachyon")]
    #[test]
    fn nu_tachyon_pczt_extracts_as_v7() {
        let pczt = Creator::new(BranchId::NuTachyon.into(), 10_000_000, 133, None, None)
            .unwrap()
            .with_ironwood_anchor([1; 32])
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(pczt.ironwood().anchor(), &Some([1; 32]));
        let data = pczt.into_effects().unwrap();
        assert_eq!(data.version(), TxVersion::V7);
        assert_eq!(data.consensus_branch_id(), BranchId::NuTachyon);
    }

    #[test]
    fn nu8_pczt_extracts_as_v7() {
        let pczt = Creator::new_v7(BranchId::Nu8, BlockHeight::from_u32(10_000_000), 133)
            .unwrap()
            .build()
            .unwrap();

        let tx_data: TransactionData<EffectsOnly> = pczt.into_effects().unwrap();
        assert_eq!(tx_data.version(), TxVersion::V7);
        assert_eq!(tx_data.consensus_branch_id(), BranchId::Nu8);
    }

    mod v7 {
        use alloc::collections::BTreeMap;

        use zcash_primitives::transaction::{TxVersion, zip248::BundleType};
        use zcash_protocol::{
            PoolType,
            consensus::{BlockHeight, BranchId, MAX_TX_EXPIRY_HEIGHT},
            value::{BalanceError, MAX_MONEY, ZatBalance, Zatoshis},
        };

        use crate::{
            ExtractError, MAX_V7_SIGNATURE_COUNT, Pczt,
            roles::creator::{Creator, Error as CreatorError},
            transparent::{Input, Output},
            validate_v7_signature_counts,
        };

        #[cfg(feature = "tx-extractor")]
        use {
            proptest::{
                strategy::{Strategy, ValueTree},
                test_runner::TestRunner,
            },
            rand_chacha::{ChaCha20Rng, rand_core::SeedableRng},
        };

        /// A non-expiring transaction with no keys or addresses.
        const EXPIRY_DISABLED: BlockHeight = BlockHeight::from_u32(0);
        /// Mainnet's registered coin type.
        const COIN_TYPE: u32 = 133;
        /// A deterministic seed; rejection happens before randomness is consumed.
        #[cfg(feature = "tx-extractor")]
        const RNG_SEED: [u8; 32] = [0; 32];

        fn empty() -> Pczt {
            Creator::new_v7(BranchId::Nu8, EXPIRY_DISABLED, COIN_TYPE)
                .unwrap()
                .build()
                .unwrap()
        }

        fn input(value: Zatoshis) -> Input {
            Input {
                prevout_txid: [0; 32],
                prevout_index: 0,
                sequence: None,
                required_time_lock_time: None,
                required_height_lock_time: None,
                script_sig: None,
                value: value.into_u64(),
                script_pubkey: vec![],
                redeem_script: None,
                partial_signatures: BTreeMap::new(),
                sighash_type: ::transparent::sighash::SighashType::ALL.encode(),
                bip32_derivation: BTreeMap::new(),
                ripemd160_preimages: BTreeMap::new(),
                sha256_preimages: BTreeMap::new(),
                hash160_preimages: BTreeMap::new(),
                hash256_preimages: BTreeMap::new(),
                proprietary: BTreeMap::new(),
            }
        }

        fn output(value: Zatoshis) -> Output {
            Output {
                value: value.into_u64(),
                script_pubkey: vec![],
                redeem_script: None,
                bip32_derivation: BTreeMap::new(),
                user_address: None,
                proprietary: BTreeMap::new(),
            }
        }

        #[test]
        fn v7_import_rejects_inactive_branches_in_every_role() {
            for branch in [BranchId::Nu6_3, BranchId::Nu7] {
                let mut pczt = empty();
                pczt.global.consensus_branch_id = branch.into();
                let imported = Pczt::parse(&pczt.serialize().unwrap()).unwrap();
                assert!(matches!(
                    imported.clone().into_effects(),
                    Err(ExtractError::UnsupportedConsensusBranchId)
                ));
                #[cfg(feature = "signer")]
                assert!(matches!(
                    crate::roles::signer::Signer::new(imported.clone()),
                    Err(crate::roles::signer::Error::Extract(
                        ExtractError::UnsupportedConsensusBranchId
                    ))
                ));
                #[cfg(feature = "tx-extractor")]
                assert!(matches!(
                    crate::roles::tx_extractor::TransactionExtractor::new(imported)
                        .extract(ChaCha20Rng::from_seed(RNG_SEED)),
                    Err(crate::roles::tx_extractor::Error::Extract(
                        ExtractError::UnsupportedConsensusBranchId
                    ))
                ));
            }
        }

        #[cfg(feature = "tx-extractor")]
        #[test]
        fn v7_extraction_rejects_imported_negative_sapling_balance() {
            const VALUE: Zatoshis = Zatoshis::const_from_u64(7);
            let mut pczt = empty();
            let mut funding = input(VALUE);
            funding.script_sig = Some(vec![]);
            pczt.transparent.inputs.push(funding);
            let output = ::sapling::bundle::testing::arb_output_description(1)
                .new_tree(&mut TestRunner::deterministic())
                .unwrap()
                .current();
            // The generated proof bytes and binding key are structurally present
            // but never verified: the negative balance must be rejected first.
            pczt.sapling.outputs.push(crate::sapling::Output {
                cv: output.cv().to_bytes(),
                cmu: output.cmu().to_bytes(),
                ephemeral_key: output.ephemeral_key().0,
                enc_ciphertext: output.enc_ciphertext().to_vec(),
                out_ciphertext: output.out_ciphertext().to_vec(),
                zkproof: Some(*output.zkproof()),
                recipient: None,
                value: None,
                rseed: None,
                rcv: None,
                ock: None,
                zip32_derivation: None,
                user_address: None,
                proprietary: BTreeMap::new(),
            });
            pczt.sapling.anchor = Some(::sapling::Anchor::empty_tree().to_bytes());
            pczt.sapling.value_sum = -i128::from(VALUE.into_u64());
            pczt.sapling.bsk = Some(crate::common::SecretKeyBytes::new([0; 32]));
            let imported = Pczt::parse(&pczt.serialize().unwrap()).unwrap();
            let error = crate::roles::tx_extractor::TransactionExtractor::new(imported)
                .extract(ChaCha20Rng::from_seed(RNG_SEED))
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    crate::roles::tx_extractor::Error::V7Consensus(
                        zcash_primitives::transaction::V7ConsensusError::SaplingPoolBalanceNegative {
                            value
                        }
                    ) if value == -VALUE
                ),
                "{error:?}"
            );
            assert!(error.is_v7_consensus_violation());
        }

        #[cfg(feature = "tx-extractor")]
        #[test]
        fn v7_extraction_distinguishes_negative_orchard_balance_from_invalid_signature() {
            const VALUE: Zatoshis = Zatoshis::const_from_u64(7);
            let mut pczt = empty();
            pczt.sapling.bsk = Some(crate::common::SecretKeyBytes::new([0; 32]));
            let mut funding = input(VALUE);
            funding.script_sig = Some(vec![]);
            pczt.transparent.inputs.push(funding);
            let mut action = crate::orchard::testing::dummy_action();
            action.output.ephemeral_key = action.spend.rk;
            // Authorizing fields are structurally present but never verified:
            // the transaction-local balance violation must be rejected first.
            action.spend.spend_auth_sig = Some([0; 64]);
            pczt.orchard.actions.push(action);
            pczt.orchard.anchor = Some([0; 32]);
            pczt.orchard.value_sum = (VALUE.into_u64(), true);
            pczt.orchard.zkproof = Some(vec![0; ::orchard::Proof::expected_proof_size(1)]);
            pczt.orchard.bsk = Some(crate::common::SecretKeyBytes::new([1; 32]));
            let imported = Pczt::parse(&pczt.clone().serialize().unwrap()).unwrap();
            let error = crate::roles::tx_extractor::TransactionExtractor::new(imported)
                .extract(ChaCha20Rng::from_seed(RNG_SEED))
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    crate::roles::tx_extractor::Error::V7Consensus(
                        zcash_primitives::transaction::V7ConsensusError::OrchardPoolBalanceNegative {
                            value
                        }
                    ) if value == -VALUE
                ),
                "{error:?}"
            );
            assert!(error.is_v7_consensus_violation());

            pczt.transparent.inputs[0].value = 0;
            pczt.orchard.value_sum = (0, false);
            let imported = Pczt::parse(&pczt.serialize().unwrap()).unwrap();
            let error = crate::roles::tx_extractor::TransactionExtractor::new(imported)
                .extract(ChaCha20Rng::from_seed(RNG_SEED))
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    crate::roles::tx_extractor::Error::Orchard(
                        crate::roles::tx_extractor::OrchardError::Extract(
                            ::orchard::pczt::TxExtractorError::InvalidSpendAuthSig
                        )
                    )
                ),
                "{error:?}"
            );
            assert!(!error.is_v7_consensus_violation());
        }

        #[cfg(feature = "tx-extractor")]
        #[test]
        fn v7_extraction_does_not_classify_missing_authorization_as_a_consensus_violation() {
            let mut pczt = empty();
            pczt.transparent.inputs.push(input(Zatoshis::ZERO));
            pczt.transparent.outputs.push(output(Zatoshis::ZERO));
            let imported = Pczt::parse(&pczt.serialize().unwrap()).unwrap();
            let error = crate::roles::tx_extractor::TransactionExtractor::new(imported)
                .extract(ChaCha20Rng::from_seed(RNG_SEED))
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    crate::roles::tx_extractor::Error::Transparent(
                        crate::roles::tx_extractor::TransparentError::Extract(
                            ::transparent::pczt::TxExtractorError::MissingScriptSig
                        )
                    )
                ),
                "{error:?}"
            );
            assert!(!error.is_v7_consensus_violation());
        }

        #[cfg(feature = "tx-extractor")]
        #[test]
        fn v7_extraction_rejects_imported_missing_sides() {
            let mut output_only = empty();
            output_only.sapling.bsk = Some(crate::common::SecretKeyBytes::new([0; 32]));
            output_only.transparent.outputs.push(output(Zatoshis::ZERO));
            let error = crate::roles::tx_extractor::TransactionExtractor::new(
                Pczt::parse(&output_only.serialize().unwrap()).unwrap(),
            )
            .extract(ChaCha20Rng::from_seed(RNG_SEED))
            .unwrap_err();
            assert!(
                matches!(
                    error,
                    crate::roles::tx_extractor::Error::V7Consensus(
                        zcash_primitives::transaction::V7ConsensusError::MissingInputSideCondition
                    )
                ),
                "{error:?}"
            );
            let mut input_only = empty();
            input_only.sapling.bsk = Some(crate::common::SecretKeyBytes::new([0; 32]));
            let mut funding = input(Zatoshis::ZERO);
            funding.script_sig = Some(vec![]);
            input_only.transparent.inputs.push(funding);
            let error = crate::roles::tx_extractor::TransactionExtractor::new(
                Pczt::parse(&input_only.serialize().unwrap()).unwrap(),
            )
            .extract(ChaCha20Rng::from_seed(RNG_SEED))
            .unwrap_err();
            assert!(
                matches!(
                    error,
                    crate::roles::tx_extractor::Error::V7Consensus(
                        zcash_primitives::transaction::V7ConsensusError::MissingOutputSideCondition
                    )
                ),
                "{error:?}"
            );
        }

        #[test]
        fn v7_expiry_height_is_checked_at_creation_and_import() {
            for expiry in [EXPIRY_DISABLED, MAX_TX_EXPIRY_HEIGHT] {
                let pczt = Creator::new_v7(BranchId::Nu8, expiry, COIN_TYPE)
                    .unwrap()
                    .build()
                    .unwrap();
                assert_eq!(pczt.into_effects().unwrap().expiry_height(), expiry);
            }
            let invalid = MAX_TX_EXPIRY_HEIGHT + 1;
            assert!(matches!(
                Creator::new_v7(BranchId::Nu8, invalid, COIN_TYPE),
                Err(CreatorError::InvalidExpiryHeight)
            ));
            let mut pczt = empty();
            pczt.global.expiry_height = invalid.into();
            let imported = Pczt::parse(&pczt.serialize().unwrap()).unwrap();
            assert!(matches!(
                imported.clone().into_effects(),
                Err(ExtractError::InvalidExpiryHeight)
            ));
            #[cfg(feature = "signer")]
            assert!(matches!(
                crate::roles::signer::Signer::new(imported.clone()),
                Err(crate::roles::signer::Error::Extract(
                    ExtractError::InvalidExpiryHeight
                ))
            ));
            #[cfg(feature = "tx-extractor")]
            {
                let error = crate::roles::tx_extractor::TransactionExtractor::new(imported)
                    .extract(ChaCha20Rng::from_seed(RNG_SEED))
                    .unwrap_err();
                assert!(matches!(
                    error,
                    crate::roles::tx_extractor::Error::Extract(ExtractError::InvalidExpiryHeight)
                ));
                assert!(error.is_v7_consensus_violation());
            }
        }

        #[test]
        fn v7_signature_count_boundary_covers_every_pool() {
            let pools = [
                PoolType::TRANSPARENT,
                PoolType::SAPLING,
                PoolType::ORCHARD,
                PoolType::IRONWOOD,
            ];
            // Check lengths directly: no elliptic-curve operations or large fixtures.
            let boundary = pools.map(|pool| (pool, MAX_V7_SIGNATURE_COUNT));
            validate_v7_signature_counts(boundary).unwrap();
            for index in 0..pools.len() {
                let mut counts = boundary;
                counts[index].1 += 1;
                assert!(matches!(
                    validate_v7_signature_counts(counts),
                    Err(ExtractError::TooManySignatureIndices { pool, count })
                        if pool == pools[index] && count == MAX_V7_SIGNATURE_COUNT + 1
                ));
            }
        }

        #[test]
        fn v7_oversized_import_fails_before_parsing_or_sighashing() {
            let mut pczt = empty();
            let mut malformed = input(Zatoshis::ZERO);
            // Bundle parsing would reject this; the count check must run first.
            malformed.sighash_type = u8::MAX;
            pczt.transparent
                .inputs
                .resize(MAX_V7_SIGNATURE_COUNT + 1, malformed);
            assert!(matches!(
                pczt.clone().into_effects(),
                Err(ExtractError::TooManySignatureIndices {
                    pool: PoolType::TRANSPARENT,
                    ..
                })
            ));
            #[cfg(feature = "signer")]
            assert!(matches!(
                crate::roles::signer::Signer::new(pczt.clone()),
                Err(crate::roles::signer::Error::Extract(
                    ExtractError::TooManySignatureIndices { .. }
                ))
            ));
            #[cfg(feature = "tx-extractor")]
            assert!(matches!(
                crate::roles::tx_extractor::TransactionExtractor::new(pczt)
                    .extract(ChaCha20Rng::from_seed(RNG_SEED)),
                Err(crate::roles::tx_extractor::Error::Extract(
                    ExtractError::TooManySignatureIndices { .. }
                ))
            ));
        }

        #[test]
        fn v7_oversized_shielded_sequences_fail_before_curve_decoding() {
            let count = MAX_V7_SIGNATURE_COUNT + 1;
            let malformed_spend = crate::sapling::Spend {
                cv: [0; 32],
                nullifier: [0; 32],
                rk: [0; 32],
                zkproof: None,
                spend_auth_sig: None,
                recipient: None,
                value: None,
                rcm: None,
                rseed: None,
                rcv: None,
                proof_generation_key: None,
                witness: None,
                alpha: None,
                zip32_derivation: None,
                dummy_ask: None,
                proprietary: BTreeMap::new(),
            };
            let mut pczt = empty();
            pczt.sapling.spends.resize(count, malformed_spend);
            assert!(matches!(
                pczt.into_effects(),
                Err(ExtractError::TooManySignatureIndices {
                    pool: PoolType::SAPLING,
                    ..
                })
            ));
            for pool in [PoolType::ORCHARD, PoolType::IRONWOOD] {
                let mut pczt = empty();
                let bundle = if pool == PoolType::ORCHARD {
                    &mut pczt.orchard
                } else {
                    &mut pczt.ironwood
                };
                let mut malformed_action = crate::orchard::testing::dummy_action();
                malformed_action.spend.rk = [0; 32];
                bundle.actions.resize(count, malformed_action);
                assert!(matches!(
                    pczt.into_effects(),
                    Err(ExtractError::TooManySignatureIndices { pool: actual, .. })
                        if actual == pool
                ));
            }
        }

        #[test]
        fn v7_transparent_deltas_have_the_input_minus_output_sign() {
            /// Independent small input and output amounts, in zatoshis.
            const SMALL: Zatoshis = Zatoshis::const_from_u64(3);
            const LARGE: Zatoshis = Zatoshis::const_from_u64(7);
            for (inputs, outputs, expected) in [
                (vec![LARGE], vec![SMALL], 4),
                (vec![SMALL], vec![LARGE], -4),
                (vec![], vec![LARGE], -7),
            ] {
                let mut pczt = empty();
                pczt.transparent.inputs = inputs.into_iter().map(input).collect();
                pczt.transparent.outputs = outputs.into_iter().map(output).collect();
                // A negative transparent delta is funded by a shielded spend.
                // Effects extraction does not require a proof of that spend.
                let shielded_credit = if expected < 0 {
                    pczt.orchard
                        .actions
                        .push(crate::orchard::testing::dummy_action());
                    pczt.orchard.anchor = Some([0; 32]);
                    pczt.orchard.value_sum = (LARGE.into_u64(), false);
                    i64::from(ZatBalance::from(LARGE))
                } else {
                    0
                };
                let effects = pczt.into_effects().unwrap();
                assert_eq!(
                    effects
                        .value_pool_deltas()
                        .value_delta(BundleType::TRANSPARENT),
                    Some(ZatBalance::from_i64(expected).unwrap())
                );
                assert_eq!(
                    effects
                        .value_pool_deltas()
                        .value_delta(BundleType::FEE)
                        .unwrap_or(ZatBalance::zero()),
                    ZatBalance::from_i64(-(expected + shielded_credit)).unwrap()
                );
                assert_eq!(
                    effects
                        .value_pool_deltas()
                        .iter()
                        .map(|(_, (_, value))| i64::from(*value))
                        .sum::<i64>(),
                    0
                );
            }
        }

        #[test]
        fn transparent_delta_overflow_is_v7_only() {
            let mut pczt = empty();
            pczt.transparent.inputs = vec![input(Zatoshis::const_from_u64(MAX_MONEY)); 2];
            assert!(matches!(
                pczt.clone().into_effects(),
                Err(ExtractError::TransparentValueBalance(
                    BalanceError::Overflow
                ))
            ));
            // These intermediate v5/v6 effects need not have a valid aggregate balance.
            // NU8 must not add a v7-only delta requirement to their extraction.
            for version in [TxVersion::V5, TxVersion::V6] {
                let mut legacy = pczt.clone();
                legacy.global.tx_version = match version {
                    TxVersion::V5 => zcash_protocol::constants::V5_TX_VERSION,
                    TxVersion::V6 => zcash_protocol::constants::V6_TX_VERSION,
                    _ => unreachable!(),
                };
                legacy.global.version_group_id = version.version_group_id();
                legacy.global.consensus_branch_id = BranchId::Nu7.into();
                assert_eq!(legacy.into_effects().unwrap().version(), version);
            }
        }
    }
}

#[cfg(test)]
mod serialize_tests {
    use zcash_protocol::consensus::BranchId;

    use crate::{EncodingVersion, roles::creator::Creator};

    fn encoding_version(bytes: &[u8]) -> u32 {
        assert_eq!(&bytes[..4], crate::MAGIC_BYTES);
        u32::from_le_bytes(bytes[4..8].try_into().unwrap())
    }

    #[test]
    fn serialize_emits_minimal_encoding() {
        // A v1-representable (v5, canonical-empty Ironwood) PCZT serializes as v1.
        let pczt = Creator::new(
            BranchId::Nu6.into(),
            10_000_000,
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();
        let bytes = pczt.clone().serialize().unwrap();
        assert_eq!(encoding_version(&bytes), crate::PCZT_VERSION_1);
        // The minimal encoding still round-trips through the ordinary parser.
        assert!(crate::Pczt::parse(&bytes).is_ok());

        // Non-canonical Ironwood data forces the v2 encoding.
        let mut with_ironwood = pczt.clone();
        with_ironwood.ironwood.bsk = Some(crate::common::SecretKeyBytes::new([1; 32]));
        assert_eq!(
            encoding_version(&with_ironwood.serialize().unwrap()),
            crate::PCZT_VERSION_2,
        );

        // An Orchard note-plaintext version the v1 encoding cannot carry
        // forces the v2 encoding.
        let mut with_note_v3 = pczt;
        with_note_v3.orchard.note_version = crate::orchard::NoteVersion::V3;
        assert_eq!(
            encoding_version(&with_note_v3.serialize().unwrap()),
            crate::PCZT_VERSION_2,
        );

        // A v6 transaction forces the v2 encoding.
        let v6 = Creator::new(
            BranchId::Nu6_3.into(),
            10_000_000,
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(
            encoding_version(&v6.serialize().unwrap()),
            crate::PCZT_VERSION_2,
        );
    }

    #[test]
    fn serialize_with_version_reports_the_encoding_used() {
        // A v1-representable (v5, canonical-empty Ironwood) PCZT.
        let v5 = Creator::new(
            BranchId::Nu6.into(),
            10_000_000,
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();

        // A v6 transaction, which the v1 encoding cannot represent.
        let v6 = Creator::new(
            BranchId::Nu6_3.into(),
            10_000_000,
            133,
            Some([0; 32]),
            Some([0; 32]),
        )
        .unwrap()
        .build()
        .unwrap();

        for (pczt, expected, expected_header) in [
            (v5, EncodingVersion::V1, crate::PCZT_VERSION_1),
            (v6, EncodingVersion::V2, crate::PCZT_VERSION_2),
        ] {
            let (version, bytes) = pczt.clone().serialize_with_version().unwrap();

            // The reported version is the one the encoding's header carries.
            assert_eq!(version, expected);
            assert_eq!(encoding_version(&bytes), expected_header);

            // `serialize` produces exactly these bytes.
            assert_eq!(pczt.serialize().unwrap(), bytes);
        }
    }
}
