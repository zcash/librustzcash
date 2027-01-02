//! Helper functions for managing light client key material.
use alloc::{collections::BTreeSet, string::String, vec::Vec};
use core::fmt::{self, Display};
use nonempty::NonEmpty;
#[cfg(feature = "transparent-inputs")]
use {
    crate::keys::transparent::{
        IncomingViewingKey, NonHardenedChildIndex, TransparentKeyScope,
        zip48::{P2shFullViewingKey, P2shIncomingViewingKey},
    },
    core::convert::TryInto,
};

use zcash_address::unified::{
    self, Container, Encoding, MetadataItem, MetadataTypecode, Revision, Typecode, Uitem,
};
use zcash_protocol::{
    PoolType,
    consensus::{self, BlockHeight},
    zip315::{self, Epoch},
};
use zip32::{AccountId, DiversifierIndex};

use crate::{
    address::{Address, UnifiedAddress},
    encoding::{UnifiedDecodingError, UnifiedEncodingError},
    keys::zip273::{Mapped, PqKeyIndex},
};

// The requirement combinators and the `ReceiverRequirements` constants below name these
// variants bare.
use ReceiverRequirement::*;

#[cfg(any(feature = "sapling", feature = "orchard"))]
use zcash_protocol::consensus::NetworkConstants;

#[cfg(feature = "transparent-inputs")]
#[cfg(all(
    feature = "transparent-inputs",
    any(test, feature = "test-dependencies")
))]
use ::transparent::address::TransparentAddress;

#[cfg(feature = "unstable")]
use {
    byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt},
    core::convert::TryFrom,
    corez::io::{Read, Write},
    secrecy::SecretVec,
    zcash_encoding::CompactSize,
    zcash_protocol::consensus::BranchId,
};

#[cfg(all(
    feature = "unstable",
    any(feature = "sapling", feature = "transparent-inputs")
))]
use secrecy::zeroize::Zeroizing;

#[cfg(feature = "orchard")]
use orchard::{self, keys::Scope};

#[cfg(all(feature = "sapling", feature = "unstable"))]
use ::sapling::zip32::ExtendedFullViewingKey;

#[cfg(test)]
pub(crate) mod test_vectors {
    pub(crate) mod unified_viewing_keys_r2;
}

#[cfg(feature = "sapling")]
pub mod sapling {
    pub use sapling::zip32::{
        DiversifiableFullViewingKey, ExtendedFullViewingKey, ExtendedSpendingKey,
    };
    use zip32::{AccountId, ChildIndex};

    /// Derives the ZIP 32 [`ExtendedSpendingKey`] for a given coin type and account from the
    /// given seed.
    ///
    /// Returns `None` if the derivation path produces an invalid Sapling spending key.
    ///
    /// # Panics
    ///
    /// Panics if `seed` is shorter than 32 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use zcash_protocol::constants::testnet::COIN_TYPE;
    /// use zcash_keys::keys::sapling;
    /// use zip32::AccountId;
    ///
    /// let extsk = sapling::spending_key(&[0; 32][..], COIN_TYPE, AccountId::ZERO).expect("the derivation path yields a valid key");
    /// ```
    /// [`ExtendedSpendingKey`]: sapling::zip32::ExtendedSpendingKey
    pub fn spending_key(
        seed: &[u8],
        coin_type: u32,
        account: AccountId,
    ) -> Option<ExtendedSpendingKey> {
        if seed.len() < 32 {
            panic!("ZIP 32 seeds MUST be at least 32 bytes");
        }

        ExtendedSpendingKey::from_path(
            &ExtendedSpendingKey::master(seed)?,
            &[
                ChildIndex::hardened(32),
                ChildIndex::hardened(coin_type),
                account.into(),
            ],
        )
    }
}

pub mod transparent;

#[cfg(feature = "zcashd-compat")]
pub mod zcashd;

pub mod zip273;

#[cfg(feature = "transparent-inputs")]
fn to_transparent_child_index(j: DiversifierIndex) -> Option<NonHardenedChildIndex> {
    let (low_4_bytes, rest) = j.as_bytes().split_at(4);
    let transparent_j = u32::from_le_bytes(low_4_bytes.try_into().unwrap());
    if rest.iter().any(|b| b != &0) {
        None
    } else {
        NonHardenedChildIndex::from_index(transparent_j)
    }
}

#[derive(Debug)]
pub enum DerivationError {
    /// Sapling key derivation produced an invalid spending key.
    #[cfg(feature = "sapling")]
    Sapling,
    #[cfg(feature = "orchard")]
    Orchard(orchard::zip32::Error),
    #[cfg(feature = "transparent-inputs")]
    Transparent(bip32::Error),
    /// A [`UnifiedSpendingKey`] was constructed without a key for any protocol.
    Empty,
}

impl Display for DerivationError {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "sapling")]
            DerivationError::Sapling => {
                write!(_f, "Sapling error: derived an invalid spending key")
            }
            #[cfg(feature = "orchard")]
            DerivationError::Orchard(e) => write!(_f, "Orchard error: {e}"),
            #[cfg(feature = "transparent-inputs")]
            DerivationError::Transparent(e) => write!(_f, "Transparent error: {e}"),
            DerivationError::Empty => write!(_f, "No key was provided for any protocol"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DerivationError {}

/// An error returned when a unified viewing key cannot hold a requested [ZIP 316] birthday
/// height.
///
/// [ZIP 316]: https://zips.z.cash/zip-0316
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BirthdayHeightError {
    /// The birthday height is greater than the expiry height of the key.
    AfterExpiry {
        birthday_height: consensus::BlockHeight,
        expiry_height: consensus::BlockHeight,
    },
}

impl Display for BirthdayHeightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BirthdayHeightError::AfterExpiry {
                birthday_height,
                expiry_height,
            } => write!(
                f,
                "Birthday height {birthday_height} is greater than expiry height {expiry_height}"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for BirthdayHeightError {}

/// An error returned when this crate cannot derive the incoming viewing key of a unified full
/// viewing key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IncomingViewingKeyError {
    /// The full viewing key holds an item with this typecode, and this crate cannot derive the
    /// incoming viewing key of the item.
    UnsupportedItem(Typecode),
}

impl Display for IncomingViewingKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IncomingViewingKeyError::UnsupportedItem(t) => write!(
                f,
                "Deriving the incoming viewing key of an item of type {t:?} is not supported"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for IncomingViewingKeyError {}

/// A version identifier for the encoding of unified spending keys.
///
/// Each era corresponds to a range of block heights. During an era, the unified spending key
/// parsed from an encoded form tagged with that era's identifier is expected to provide
/// sufficient spending authority to spend any non-Sprout shielded note created in a transaction
/// within the era's block range.
#[cfg(feature = "unstable")]
#[derive(Debug, PartialEq, Eq)]
pub enum Era {
    /// The Orchard era begins at Orchard activation, and will end if a new pool that requires a
    /// change to unified spending keys is introduced.
    Orchard,
}

/// A type for errors that can occur when decoding keys from their serialized representations.
#[derive(Debug, PartialEq, Eq)]
pub enum DecodingError {
    #[cfg(feature = "unstable")]
    ReadError(&'static str),
    #[cfg(feature = "unstable")]
    EraInvalid,
    #[cfg(feature = "unstable")]
    EraMismatch(Era),
    #[cfg(feature = "unstable")]
    TypecodeInvalid,
    #[cfg(feature = "unstable")]
    LengthInvalid,
    #[cfg(feature = "unstable")]
    LengthMismatch(Typecode, u32),
    #[cfg(feature = "unstable")]
    InsufficientData(Typecode),
    /// The encoding holds two items with the given typecode.
    #[cfg(feature = "unstable")]
    DuplicateTypecode(Typecode),
    /// The encoding holds no key for a protocol that the enabled features support.
    #[cfg(feature = "unstable")]
    Empty,
    /// The key data could not be decoded from its string representation to a valid key.
    ///
    /// This error also reports an index mapping of a post-quantum P2SH item, with
    /// [`unified::MetadataTypecode::Zip273IndexMapping`], if the mapping contradicts the item or
    /// authorizes an address at an index where no address is permitted.
    KeyDataInvalid(Typecode),
}

impl core::fmt::Display for DecodingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            #[cfg(feature = "unstable")]
            DecodingError::ReadError(s) => write!(f, "Read error: {s}"),
            #[cfg(feature = "unstable")]
            DecodingError::EraInvalid => write!(f, "Invalid era"),
            #[cfg(feature = "unstable")]
            DecodingError::EraMismatch(e) => write!(f, "Era mismatch: actual {e:?}"),
            #[cfg(feature = "unstable")]
            DecodingError::TypecodeInvalid => write!(f, "Invalid typecode"),
            #[cfg(feature = "unstable")]
            DecodingError::LengthInvalid => write!(f, "Invalid length"),
            #[cfg(feature = "unstable")]
            DecodingError::LengthMismatch(t, l) => {
                write!(f, "Length mismatch: received {l} bytes for typecode {t:?}")
            }
            #[cfg(feature = "unstable")]
            DecodingError::InsufficientData(t) => {
                write!(f, "Insufficient data for typecode {t:?}")
            }
            #[cfg(feature = "unstable")]
            DecodingError::DuplicateTypecode(t) => write!(f, "Duplicate typecode {t:?}"),
            #[cfg(feature = "unstable")]
            DecodingError::Empty => write!(f, "No key for any supported protocol"),
            DecodingError::KeyDataInvalid(t) => write!(f, "Invalid key data for key type {t:?}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DecodingError {}

#[cfg(feature = "unstable")]
impl Era {
    /// Returns the unique identifier for the era.
    fn id(&self) -> u32 {
        // We use the consensus branch id of the network upgrade that introduced a
        // new USK format as the identifier for the era.
        match self {
            Era::Orchard => u32::from(BranchId::Nu5),
        }
    }

    fn try_from_id(id: u32) -> Option<Self> {
        BranchId::try_from(id).ok().and_then(|b| match b {
            BranchId::Nu5 => Some(Era::Orchard),
            _ => None,
        })
    }
}

/// A set of spending keys for a single account, holding at most one key per protocol.
///
/// A key derived with [`Self::from_seed`] holds a key for every protocol that the enabled
/// features support. A key built with [`Self::from_parts`] may hold any non-empty subset.
///
/// With the `zeroize` feature, the Sapling and Orchard spending keys are erased from
/// memory when this key is dropped. The transparent spending key is not erased.
#[derive(Clone)]
pub struct UnifiedSpendingKey {
    #[cfg(feature = "transparent-inputs")]
    transparent: Option<crate::keys::transparent::AccountPrivKey>,
    #[cfg(feature = "sapling")]
    sapling: Option<sapling::ExtendedSpendingKey>,
    #[cfg(feature = "orchard")]
    orchard: Option<orchard::keys::SpendingKey>,
}

impl core::fmt::Debug for UnifiedSpendingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut d = f.debug_struct("UnifiedSpendingKey");
        #[cfg(feature = "transparent-inputs")]
        d.field("transparent", &self.transparent.as_ref().map(|_| "..."));
        #[cfg(feature = "sapling")]
        d.field("sapling", &self.sapling.as_ref().map(|_| "..."));
        #[cfg(feature = "orchard")]
        d.field("orchard", &self.orchard.as_ref().map(|_| "..."));
        d.finish()
    }
}

impl UnifiedSpendingKey {
    /// Derives the spending keys for the given ZIP 32 account from a seed.
    ///
    /// The result holds a key for every protocol that the enabled features support.
    ///
    /// # Panics
    ///
    /// Panics if `seed` is shorter than 32 bytes.
    ///
    /// # Errors
    ///
    /// Returns the [`DerivationError`] for the first protocol whose key derivation fails.
    pub fn from_seed<P: consensus::Parameters>(
        _params: &P,
        seed: &[u8],
        _account: AccountId,
    ) -> Result<UnifiedSpendingKey, DerivationError> {
        if seed.len() < 32 {
            panic!("ZIP 32 seeds MUST be at least 32 bytes");
        }

        UnifiedSpendingKey::from_parts(
            #[cfg(feature = "transparent-inputs")]
            Some(
                crate::keys::transparent::AccountPrivKey::from_seed(_params, seed, _account)
                    .map_err(DerivationError::Transparent)?,
            ),
            #[cfg(feature = "sapling")]
            Some(
                sapling::spending_key(seed, _params.coin_type(), _account)
                    .ok_or(DerivationError::Sapling)?,
            ),
            #[cfg(feature = "orchard")]
            Some(
                orchard::keys::SpendingKey::from_zip32_seed(seed, _params.coin_type(), _account)
                    .map_err(DerivationError::Orchard)?,
            ),
        )
    }

    /// Constructs a spending key from the keys it holds for each protocol.
    ///
    /// A seed does not necessarily back up a key built this way. Wallets that store it
    /// must also store, or otherwise back up, each of its parts.
    ///
    /// # Errors
    ///
    /// - [`DerivationError::Empty`] if every part is `None`.
    /// - [`DerivationError::Transparent`] if transparent address derivation fails for the
    ///   transparent part.
    #[cfg_attr(
        not(feature = "transparent-inputs"),
        doc = "",
        doc = "[`DerivationError::Transparent`]: DerivationError"
    )]
    pub fn from_parts(
        #[cfg(feature = "transparent-inputs")] transparent: Option<
            crate::keys::transparent::AccountPrivKey,
        >,
        #[cfg(feature = "sapling")] sapling: Option<sapling::ExtendedSpendingKey>,
        #[cfg(feature = "orchard")] orchard: Option<orchard::keys::SpendingKey>,
    ) -> Result<UnifiedSpendingKey, DerivationError> {
        let usk = UnifiedSpendingKey {
            #[cfg(feature = "transparent-inputs")]
            transparent,
            #[cfg(feature = "sapling")]
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
        };

        if usk.is_empty() {
            return Err(DerivationError::Empty);
        }

        // Verify that FVK and IVK derivation succeed; we don't want to construct a USK
        // that can't derive transparent addresses.
        #[cfg(feature = "transparent-inputs")]
        if let Some(transparent) = usk.transparent.as_ref() {
            let _ = transparent.to_account_pubkey().derive_external_ivk()?;
        }

        Ok(usk)
    }

    /// Returns `true` if this key holds no key for any protocol.
    fn is_empty(&self) -> bool {
        #[cfg(feature = "transparent-inputs")]
        let has_transparent = self.transparent.is_some();
        #[cfg(not(feature = "transparent-inputs"))]
        let has_transparent = false;

        #[cfg(feature = "sapling")]
        let has_sapling = self.sapling.is_some();
        #[cfg(not(feature = "sapling"))]
        let has_sapling = false;

        #[cfg(feature = "orchard")]
        let has_orchard = self.orchard.is_some();
        #[cfg(not(feature = "orchard"))]
        let has_orchard = false;

        !(has_transparent || has_sapling || has_orchard)
    }

    /// Returns the full viewing key for this key.
    ///
    /// The result holds a viewing key for exactly the protocols that this key holds a
    /// spending key for.
    pub fn to_unified_full_viewing_key(&self) -> UnifiedFullViewingKey {
        UnifiedFullViewingKey {
            #[cfg(feature = "transparent-inputs")]
            transparent: self
                .transparent
                .as_ref()
                .map(|t| TransparentFvk::P2pkh(t.to_account_pubkey())),
            #[cfg(feature = "sapling")]
            sapling: self
                .sapling
                .as_ref()
                .map(|s| s.to_diversifiable_full_viewing_key()),
            #[cfg(feature = "orchard")]
            orchard: self.orchard.as_ref().map(|o| o.into()),
            zip273: None,
            unknown: vec![],
            birthday_height: None,
            expiry_height: None,
            expiry_time: None,
            unknown_metadata: vec![],
            min_revision: Revision::R0,
        }
    }

    /// Returns the transparent component of this key, if it has one.
    ///
    /// For a key derived with [`Self::from_seed`], this is the key at the BIP 44 path
    /// `m/44'/<coin_type>'/<account>'`.
    #[cfg(feature = "transparent-inputs")]
    pub fn transparent(&self) -> Option<&crate::keys::transparent::AccountPrivKey> {
        self.transparent.as_ref()
    }

    /// Returns the Sapling extended spending key component of this key, if it has one.
    #[cfg(feature = "sapling")]
    pub fn sapling(&self) -> Option<&sapling::ExtendedSpendingKey> {
        self.sapling.as_ref()
    }

    /// Returns the Orchard spending key component of this key, if it has one.
    #[cfg(feature = "orchard")]
    pub fn orchard(&self) -> Option<&orchard::keys::SpendingKey> {
        self.orchard.as_ref()
    }

    /// Returns a binary encoding of this key suitable for decoding with [`Self::from_bytes`].
    ///
    /// The encoded form of a unified spending key is only intended for use
    /// within wallets when required for storage and/or crossing FFI boundaries;
    /// unified spending keys should not be exposed to users, and consequently
    /// no string-based encoding is defined. This encoding does not include any
    /// internal validation metadata (such as checksums) as keys decoded from
    /// this form will necessarily be validated when the attempt is made to
    /// spend a note that they have authority for.
    ///
    /// The encoding holds an item for each protocol that this key holds a key for.
    #[cfg(feature = "unstable")]
    pub fn to_bytes(&self, era: Era) -> SecretVec<u8> {
        #[cfg(feature = "sapling")]
        let sapling_key_bytes = self.sapling().map(|k| Zeroizing::new(k.to_bytes()));
        #[cfg(feature = "transparent-inputs")]
        let transparent_key_bytes = self.transparent().map(|k| Zeroizing::new(k.to_bytes()));

        let items: Vec<(Typecode, &[u8])> = [
            #[cfg(feature = "orchard")]
            self.orchard()
                .map(|k| (Typecode::ORCHARD, &k.to_bytes()[..])),
            #[cfg(feature = "sapling")]
            sapling_key_bytes
                .as_ref()
                .map(|k| (Typecode::SAPLING, &k[..])),
            #[cfg(feature = "transparent-inputs")]
            transparent_key_bytes
                .as_ref()
                .map(|k| (Typecode::P2PKH, &k[..])),
        ]
        .into_iter()
        .flatten()
        .collect();

        // Reserve the full length up front, so that growing the buffer does not leave
        // copies of the key material in freed memory.
        let encoded_len =
            items
                .iter()
                .fold(core::mem::size_of::<u32>(), |len, (typecode, key_bytes)| {
                    len + CompactSize::serialized_size(usize::try_from(*typecode).unwrap())
                        + CompactSize::serialized_size(key_bytes.len())
                        + key_bytes.len()
                });
        let mut result = Vec::with_capacity(encoded_len);
        result.write_u32::<LittleEndian>(era.id()).unwrap();
        for (typecode, key_bytes) in items {
            CompactSize::write(&mut result, usize::try_from(typecode).unwrap()).unwrap();
            CompactSize::write(&mut result, key_bytes.len()).unwrap();
            result.write_all(key_bytes).unwrap();
        }

        SecretVec::new(result)
    }

    /// Decodes a [`UnifiedSpendingKey`] value from its serialized representation.
    ///
    /// See [`Self::to_bytes`] for additional detail about the encoded form.
    ///
    /// # Errors
    ///
    /// - [`DecodingError::Empty`] if the encoding holds no key for a protocol that the
    ///   enabled features support.
    /// - [`DecodingError::DuplicateTypecode`] if the encoding holds two items with the
    ///   same typecode.
    /// - Any other [`DecodingError`] if the encoding is malformed or holds an invalid key.
    #[cfg(feature = "unstable")]
    pub fn from_bytes(era: Era, encoded: &[u8]) -> Result<Self, DecodingError> {
        let mut source = corez::io::Cursor::new(encoded);
        let decoded_era = source
            .read_u32::<LittleEndian>()
            .map_err(|_| DecodingError::ReadError("era"))
            .and_then(|id| Era::try_from_id(id).ok_or(DecodingError::EraInvalid))?;

        if decoded_era != era {
            return Err(DecodingError::EraMismatch(decoded_era));
        }

        #[cfg(feature = "orchard")]
        let mut orchard = None;
        #[cfg(feature = "sapling")]
        let mut sapling = None;
        #[cfg(feature = "transparent-inputs")]
        let mut transparent = None;
        let mut seen_typecodes: Vec<Typecode> = vec![];
        while usize::try_from(source.position()).is_ok_and(|pos| pos < encoded.len()) {
            let tc = CompactSize::read_t::<_, u32>(&mut source)
                .map_err(|_| DecodingError::ReadError("typecode"))
                .and_then(|v| Typecode::try_from(v).map_err(|_| DecodingError::TypecodeInvalid))?;

            if seen_typecodes.contains(&tc) {
                return Err(DecodingError::DuplicateTypecode(tc));
            }
            seen_typecodes.push(tc);

            let len = CompactSize::read_t::<_, u32>(&mut source)
                .map_err(|_| DecodingError::ReadError("key length"))?;

            match tc {
                Typecode::ORCHARD => {
                    if len != 32 {
                        return Err(DecodingError::LengthMismatch(Typecode::ORCHARD, len));
                    }

                    let mut key = [0u8; 32];
                    source
                        .read_exact(&mut key)
                        .map_err(|_| DecodingError::InsufficientData(Typecode::ORCHARD))?;

                    #[cfg(feature = "orchard")]
                    {
                        orchard = Some(
                            Option::<orchard::keys::SpendingKey>::from(
                                orchard::keys::SpendingKey::from_bytes(key),
                            )
                            .ok_or(DecodingError::KeyDataInvalid(Typecode::ORCHARD))?,
                        );
                    }
                }
                Typecode::SAPLING => {
                    if len != 169 {
                        return Err(DecodingError::LengthMismatch(Typecode::SAPLING, len));
                    }

                    let mut key = [0u8; 169];
                    source
                        .read_exact(&mut key)
                        .map_err(|_| DecodingError::InsufficientData(Typecode::SAPLING))?;

                    #[cfg(feature = "sapling")]
                    {
                        sapling = Some(
                            sapling::ExtendedSpendingKey::from_bytes(&key)
                                .map_err(|_| DecodingError::KeyDataInvalid(Typecode::SAPLING))?,
                        );
                    }
                }
                Typecode::P2PKH => {
                    if len != 74 {
                        return Err(DecodingError::LengthMismatch(Typecode::P2PKH, len));
                    }

                    let mut key = [0u8; 74];
                    source
                        .read_exact(&mut key)
                        .map_err(|_| DecodingError::InsufficientData(Typecode::P2PKH))?;

                    #[cfg(feature = "transparent-inputs")]
                    {
                        transparent = Some(
                            crate::keys::transparent::AccountPrivKey::from_bytes(&key)
                                .ok_or(DecodingError::KeyDataInvalid(Typecode::P2PKH))?,
                        );
                    }
                }
                _ => {
                    return Err(DecodingError::TypecodeInvalid);
                }
            }
        }

        UnifiedSpendingKey::from_parts(
            #[cfg(feature = "transparent-inputs")]
            transparent,
            #[cfg(feature = "sapling")]
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
        )
        .map_err(|e| match e {
            DerivationError::Empty => DecodingError::Empty,
            _ => DecodingError::KeyDataInvalid(Typecode::P2PKH),
        })
    }

    /// Returns the unified address corresponding to the smallest valid diversifier index,
    /// along with that diversifier index.
    ///
    /// See [`UnifiedFullViewingKey::default_address`] for additional details.
    ///
    /// # Panics
    ///
    /// Panics if [`UnifiedFullViewingKey::default_address`] returns an error. One such case is an
    /// [`UnifiedAddressRequest::AllAvailableKeys`] request for an epoch without Unified Addresses.
    #[cfg(any(test, feature = "test-dependencies"))]
    pub fn default_address(
        &self,
        request: UnifiedAddressRequest,
    ) -> (UnifiedAddress, DiversifierIndex) {
        self.to_unified_full_viewing_key()
            .default_address(request)
            .unwrap()
    }

    /// Returns the default external transparent address using the transparent account pubkey.
    ///
    /// See [`ExternalIvk::default_address`] for more information.
    ///
    /// [`ExternalIvk::default_address`]: crate::keys::transparent::ExternalIvk::default_address
    #[cfg(all(
        feature = "transparent-inputs",
        any(test, feature = "test-dependencies")
    ))]
    pub fn default_transparent_address(&self) -> (TransparentAddress, NonHardenedChildIndex) {
        self.transparent()
            .expect("the key has a transparent component")
            .to_account_pubkey()
            .derive_external_ivk()
            .unwrap()
            .default_address()
    }
}

/// Errors that can occur in the generation of unified addresses.
#[derive(Clone, Debug)]
pub enum AddressGenerationError {
    /// The requested diversifier index was outside the range of valid transparent
    /// child address indices.
    #[cfg(feature = "transparent-inputs")]
    InvalidTransparentChildIndex(DiversifierIndex),
    /// The requested key scope is not supported for address derivation.
    #[cfg(feature = "transparent-inputs")]
    UnsupportedTransparentKeyScope(TransparentKeyScope),
    /// An error occurred in [`bip32`] derivation of a transparent address.
    #[cfg(feature = "transparent-inputs")]
    Bip32DerivationError(bip32::Error),
    /// The diversifier index could not be mapped to a valid Sapling diversifier.
    #[cfg(feature = "sapling")]
    InvalidSaplingDiversifierIndex(DiversifierIndex),
    /// The space of available diversifier indices has been exhausted.
    DiversifierSpaceExhausted,
    /// A requested address typecode was not recognized, so we are unable to generate the address
    /// as requested.
    ReceiverTypeNotSupported(Typecode),
    /// A requested address typecode was recognized, but the unified key being used to generate the
    /// address lacks an item of the requested type.
    KeyNotAvailable(Typecode),
    /// The address request permits no receiver that the unified key being used to generate the
    /// address can provide.
    ///
    /// Omitting both shielded receiver types is permitted only for a key that has no shielded
    /// item; see [`ReceiverRequirements::TRANSPARENT_ONLY`].
    NoSatisfiableReceiver,
    /// The address request requires a post-quantum P2SH receiver, and the key does not authorize
    /// its holder to issue an address with such a receiver at the requested diversifier index.
    /// A watch-only wallet can obtain authority for further indices only from an updated export
    /// of the key.
    Zip273IndexNotAuthorized(DiversifierIndex),
}

impl fmt::Display for AddressGenerationError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self {
            #[cfg(feature = "transparent-inputs")]
            AddressGenerationError::InvalidTransparentChildIndex(i) => {
                write!(
                    f,
                    "Child index {i:?} does not generate a valid transparent receiver"
                )
            }
            #[cfg(feature = "transparent-inputs")]
            AddressGenerationError::UnsupportedTransparentKeyScope(i) => {
                write!(f, "Key scope {i:?} is not supported for key derivation")
            }
            #[cfg(feature = "transparent-inputs")]
            AddressGenerationError::Bip32DerivationError(e) => {
                write!(f, "{e}")
            }
            #[cfg(feature = "sapling")]
            AddressGenerationError::InvalidSaplingDiversifierIndex(i) => {
                write!(
                    f,
                    "Child index {i:?} does not generate a valid Sapling receiver"
                )
            }
            AddressGenerationError::DiversifierSpaceExhausted => {
                write!(
                    f,
                    "Exhausted the space of diversifier indices without finding an address."
                )
            }
            AddressGenerationError::ReceiverTypeNotSupported(t) => {
                write!(
                    f,
                    "Unified Address generation does not yet support receivers of type {t:?}."
                )
            }
            AddressGenerationError::KeyNotAvailable(t) => {
                write!(
                    f,
                    "The Unified Viewing Key does not contain a key for typecode {t:?}."
                )
            }
            AddressGenerationError::NoSatisfiableReceiver => {
                write!(
                    f,
                    "The address request permits no receiver that this Unified Viewing Key can provide."
                )
            }
            AddressGenerationError::Zip273IndexNotAuthorized(i) => {
                write!(
                    f,
                    "The Unified Viewing Key authorizes no post-quantum P2SH receiver at index {i:?}"
                )
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for AddressGenerationError {}

impl From<IncomingViewingKeyError> for AddressGenerationError {
    fn from(e: IncomingViewingKeyError) -> Self {
        match e {
            IncomingViewingKeyError::UnsupportedItem(t) => {
                AddressGenerationError::ReceiverTypeNotSupported(t)
            }
        }
    }
}

#[cfg(feature = "transparent-inputs")]
impl From<bip32::Error> for AddressGenerationError {
    fn from(value: bip32::Error) -> Self {
        AddressGenerationError::Bip32DerivationError(value)
    }
}

/// An error type for failures in combining [`ReceiverRequirement`] values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiverRequirementError {
    /// The two requirements are incompatible: one requires inclusion and the other requires
    /// omission.
    Conflict,
    /// A set of receiver requirements would not include any shielded receiver.
    ///
    /// See [`ReceiverRequirements::TRANSPARENT_ONLY`] for the one set of requirements that
    /// permits no shielded receiver.
    NoShieldedReceiver,
    /// A set of receiver requirements would permit a post-quantum P2SH receiver beside a
    /// Sapling or a P2PKH receiver. Under [ZIP 273], a producer may place only an Orchard
    /// receiver beside a post-quantum P2SH receiver.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    IncompatibleWithZip273,
    /// Unified Addresses did not exist in the given [`Epoch`], so a Unified Address has no
    /// default receivers in it.
    NoUnifiedAddresses(Epoch),
}

impl Display for ReceiverRequirementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReceiverRequirementError::Conflict => {
                write!(f, "Require and Omit receiver requirements are incompatible")
            }
            ReceiverRequirementError::NoUnifiedAddresses(epoch) => {
                write!(f, "Unified Addresses did not exist in the epoch {epoch:?}")
            }
            ReceiverRequirementError::NoShieldedReceiver => {
                write!(
                    f,
                    "These receiver requirements must permit at least one shielded receiver"
                )
            }
            ReceiverRequirementError::IncompatibleWithZip273 => {
                write!(
                    f,
                    "A post-quantum P2SH receiver may not accompany a Sapling or a P2PKH receiver"
                )
            }
        }
    }
}

/// An enumeration of the ways in which a receiver may be requested to be present in a generated
/// [`UnifiedAddress`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiverRequirement {
    /// A receiver of the associated type is required to be present in the generated
    /// `[UnifiedAddress`], and if it is not possible to generate a receiver of this type, the
    /// address generation method should return an error. When calling [`Self::intersect`], this
    /// variant will be preferred over [`ReceiverRequirement::Allow`].
    Require,
    /// The associated receiver should be included, if a corresponding item exists in the IVK from
    /// which the address is being derived and derivation of the receiver succeeds at the given
    /// diversifier index.
    Allow,
    /// No receiver of the associated type may be included in the generated [`UnifiedAddress`]
    /// under any circumstances. When calling [`Self::intersect`], this variant will be preferred
    /// over [`ReceiverRequirement::Allow`].
    Omit,
}

impl ReceiverRequirement {
    /// Return the intersection of two requirements that chooses the stronger requirement, if one
    /// exists. [`ReceiverRequirement::Require`] and [`ReceiverRequirement::Omit`] are
    /// incompatible; attempting an intersection between these will return an error.
    pub fn intersect(self, other: Self) -> Result<Self, ReceiverRequirementError> {
        match (self, other) {
            (Require, Omit) | (Omit, Require) => Err(ReceiverRequirementError::Conflict),
            (Require, Require) | (Require, Allow) | (Allow, Require) => Ok(Require),
            (Allow, Allow) => Ok(Allow),
            (Allow, Omit) | (Omit, Allow) | (Omit, Omit) => Ok(Omit),
        }
    }
}

/// Specification for how a unified address should be generated from a unified viewing key.
#[derive(Clone, Copy, Debug)]
pub enum UnifiedAddressRequest {
    /// A request for the receivers that a new address has by default in the given [`Epoch`],
    /// among those that the viewing key can derive.
    ///
    /// See [`UnifiedIncomingViewingKey::to_receiver_requirements`] for the receivers that the
    /// request requires. Use the [`zip315::Parameters`] trait to get the epoch at a block height.
    ///
    /// The epoch must be one in which Unified Addresses exist: [`Epoch::has_unified_addresses`]
    /// returns `true` for it. For any other epoch, such as [`Epoch::Zip205`], each method that
    /// generates an address for this request returns an error. For a height in such an epoch, use
    /// [`UnifiedIncomingViewingKey::default_address_at_height`].
    ///
    /// [`zip315::Parameters`]: zcash_protocol::zip315::Parameters
    AllAvailableKeys(Epoch),
    /// A request for the receivers that the given requirements permit, in every epoch.
    Custom(ReceiverRequirements),
}

impl UnifiedAddressRequest {
    /// Constructs a new unified address request that allows a receiver of each type.
    pub const ALLOW_ALL: Self = Self::Custom(ReceiverRequirements::ALLOW_ALL);

    /// Constructs a new unified address request that allows only shielded receivers.
    pub const SHIELDED: Self = Self::Custom(ReceiverRequirements::SHIELDED);

    /// Constructs a new unified address request that requires an Orchard receiver and no others.
    pub const ORCHARD: Self = Self::Custom(ReceiverRequirements::ORCHARD);

    /// Constructs a new unified address request that requires a transparent P2PKH receiver and
    /// no others.
    ///
    /// See [`ReceiverRequirements::TRANSPARENT_ONLY`] for the constraints on the resulting
    /// address.
    pub const TRANSPARENT_ONLY: Self = Self::Custom(ReceiverRequirements::TRANSPARENT_ONLY);

    /// Constructs a new unified address request that requires a post-quantum P2SH receiver
    /// and no others.
    ///
    /// See [`ReceiverRequirements::ZIP273_ONLY`] for the constraints on the resulting
    /// address.
    pub const ZIP273_ONLY: Self = Self::Custom(ReceiverRequirements::ZIP273_ONLY);

    pub fn custom(
        orchard: ReceiverRequirement,
        sapling: ReceiverRequirement,
        p2pkh: ReceiverRequirement,
    ) -> Result<Self, ReceiverRequirementError> {
        ReceiverRequirements::new(orchard, sapling, p2pkh).map(UnifiedAddressRequest::Custom)
    }

    pub const fn unsafe_custom(
        orchard: ReceiverRequirement,
        sapling: ReceiverRequirement,
        p2pkh: ReceiverRequirement,
    ) -> Self {
        UnifiedAddressRequest::Custom(ReceiverRequirements::unsafe_new(orchard, sapling, p2pkh))
    }
}

/// Specification for how a unified address should be generated from a unified viewing key.
#[derive(Clone, Copy, Debug)]
pub struct ReceiverRequirements {
    orchard: ReceiverRequirement,
    sapling: ReceiverRequirement,
    p2pkh: ReceiverRequirement,
    zip273: ReceiverRequirement,
}

impl ReceiverRequirements {
    /// Construct a new unified address request from its constituent parts.
    ///
    /// Returns an error if the resulting unified address would not include at least one shielded
    /// receiver. A unified address containing only a transparent receiver cannot be requested
    /// this way; use [`Self::TRANSPARENT_ONLY`], which is applicable only to keys that have no
    /// shielded item at all.
    ///
    /// The result omits a post-quantum P2SH receiver.
    pub fn new(
        orchard: ReceiverRequirement,
        sapling: ReceiverRequirement,
        p2pkh: ReceiverRequirement,
    ) -> Result<Self, ReceiverRequirementError> {
        if orchard == Omit && sapling == Omit {
            Err(ReceiverRequirementError::NoShieldedReceiver)
        } else {
            Ok(Self {
                orchard,
                sapling,
                p2pkh,
                zip273: Omit,
            })
        }
    }

    /// Returns these requirements with the given requirement for a post-quantum P2SH
    /// receiver, as specified in [ZIP 273].
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `zip273`: the requirement for inclusion of a post-quantum P2SH receiver.
    ///
    /// Outputs: the requirements, or [`ReceiverRequirementError::IncompatibleWithZip273`] if
    /// `zip273` is not [`Omit`] and these requirements do not omit both the Sapling and the
    /// P2PKH receiver. Under ZIP 273, a producer may place only an Orchard receiver beside
    /// a post-quantum P2SH receiver. Use [`Self::ZIP273_ONLY`] to request no receiver
    /// besides the post-quantum P2SH receiver.
    ///
    /// Side effects: None.
    ///
    /// [`Omit`]: ReceiverRequirement::Omit
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    pub fn with_zip273(
        self,
        zip273: ReceiverRequirement,
    ) -> Result<Self, ReceiverRequirementError> {
        if zip273 != Omit && (self.sapling != Omit || self.p2pkh != Omit) {
            Err(ReceiverRequirementError::IncompatibleWithZip273)
        } else {
            Ok(Self { zip273, ..self })
        }
    }

    /// Constructs a new unified address request that allows a receiver of each type.
    pub const ALLOW_ALL: ReceiverRequirements = { Self::unsafe_new(Allow, Allow, Allow) };

    /// Constructs a new unified address request that allows only shielded receivers.
    pub const SHIELDED: ReceiverRequirements = { Self::unsafe_new(Allow, Allow, Omit) };

    /// Constructs a new unified address request that requires an Orchard receiver, and no others.
    pub const ORCHARD: ReceiverRequirements = { Self::unsafe_new(Require, Omit, Omit) };

    /// Constructs a new unified address request that requires a transparent P2PKH receiver, and
    /// no others.
    ///
    /// An address satisfying these requirements has no shielded receiver, and so is
    /// representable only as a [ZIP 316] Revision 2 transparent-including (`tu`) unified
    /// address. Consequently this is the appropriate request only for a key that has no
    /// shielded item; requesting it from a key that has one produces an address that
    /// needlessly discards the recipient's shielded receiving capability. It is not reachable
    /// via [`Self::new`] or [`Self::unsafe_new`] for that reason.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub const TRANSPARENT_ONLY: ReceiverRequirements = Self {
        orchard: Omit,
        sapling: Omit,
        p2pkh: Require,
        zip273: Omit,
    };

    /// Constructs a new unified address request that requires a post-quantum P2SH receiver,
    /// and no others.
    ///
    /// An address satisfying these requirements has no shielded receiver, and so is
    /// representable only as a [ZIP 316] Revision 2 transparent-including (`tu`) unified
    /// address. This is the appropriate request only for a key whose only data item is a
    /// post-quantum P2SH item; for a key that also has an Orchard item, request
    /// [`Self::ORCHARD`] with [`Self::with_zip273`] instead.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub const ZIP273_ONLY: ReceiverRequirements = Self {
        orchard: Omit,
        sapling: Omit,
        p2pkh: Omit,
        zip273: Require,
    };

    /// Constructs a new unified address request that includes only the receivers that are allowed
    /// both in itself and a given other request. Returns an error if requirements are incompatible
    /// or if no shielded receiver type is allowed.
    ///
    /// Intersection preserves [`Omit`], so its result permits no shielded receiver only if at
    /// least one of the operands already permitted none. In that case the result is no less
    /// honest than the operand it came from and is returned; otherwise the shielded-receiver
    /// requirement of [`Self::new`] applies. The result
    /// is also subject to the post-quantum P2SH rule of `with_zip273`.
    ///
    /// This operation is commutative and idempotent, but it is not associative. The rule above
    /// inspects the operands and not only the meet, so an intermediate result that permits no
    /// shielded receiver can be rejected under one bracketing and admitted under another.
    ///
    /// [`Omit`]: ReceiverRequirement::Omit
    pub fn intersect(
        &self,
        other: &ReceiverRequirements,
    ) -> Result<ReceiverRequirements, ReceiverRequirementError> {
        let orchard = self.orchard.intersect(other.orchard)?;
        let sapling = self.sapling.intersect(other.sapling)?;
        let p2pkh = self.p2pkh.intersect(other.p2pkh)?;

        let zip273 = self.zip273.intersect(other.zip273)?;
        if (orchard, sapling, p2pkh, zip273) == (Omit, Omit, Omit, Require)
            && (self.is_zip273_only() || other.is_zip273_only())
        {
            return Ok(Self::ZIP273_ONLY);
        }

        let intersection = match (orchard, sapling, p2pkh) {
            (Omit, Omit, Require) if self.is_transparent_only() || other.is_transparent_only() => {
                Ok(Self::TRANSPARENT_ONLY)
            }
            _ => Self::new(orchard, sapling, p2pkh),
        }?;

        let intersection = intersection.with_zip273(zip273)?;

        Ok(intersection)
    }

    /// Construct a new unified address request from its constituent parts.
    ///
    /// Panics: at least one of `orchard` or `sapling` must be allowed. Use
    /// [`Self::TRANSPARENT_ONLY`] to describe a key that has no shielded item.
    pub const fn unsafe_new(
        orchard: ReceiverRequirement,
        sapling: ReceiverRequirement,
        p2pkh: ReceiverRequirement,
    ) -> Self {
        if matches!(orchard, Omit) && matches!(sapling, Omit) {
            panic!("At least one shielded receiver must be allowed.")
        }

        Self {
            orchard,
            sapling,
            p2pkh,
            zip273: Omit,
        }
    }

    /// Returns whether these requirements permit no shielded receiver.
    fn is_transparent_only(&self) -> bool {
        self.orchard == Omit && self.sapling == Omit
    }

    /// Returns whether these requirements permit no receiver except a post-quantum P2SH
    /// receiver, and require that receiver.
    fn is_zip273_only(&self) -> bool {
        self.orchard == Omit && self.sapling == Omit && self.p2pkh == Omit && self.zip273 == Require
    }

    /// Returns the [`ReceiverRequirement`] for inclusion of an Orchard receiver.
    pub fn orchard(&self) -> ReceiverRequirement {
        self.orchard
    }

    /// Returns the [`ReceiverRequirement`] for inclusion of a Sapling receiver.
    pub fn sapling(&self) -> ReceiverRequirement {
        self.sapling
    }

    /// Returns the [`ReceiverRequirement`] for inclusion of a P2PKH receiver.
    pub fn p2pkh(&self) -> ReceiverRequirement {
        self.p2pkh
    }

    /// Returns the [`ReceiverRequirement`] for inclusion of a post-quantum P2SH receiver.
    pub fn zip273(&self) -> ReceiverRequirement {
        self.zip273
    }
}

#[cfg(feature = "transparent-inputs")]
impl From<bip32::Error> for DerivationError {
    fn from(e: bip32::Error) -> Self {
        DerivationError::Transparent(e)
    }
}

/// A key that provides the capability to recover outgoing transaction information from
/// the block chain.
#[derive(Clone, Copy)]
pub struct OutgoingViewingKey([u8; 32]);

impl core::fmt::Debug for OutgoingViewingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("OutgoingViewingKey").field(&"...").finish()
    }
}

impl From<[u8; 32]> for OutgoingViewingKey {
    fn from(ovk: [u8; 32]) -> Self {
        OutgoingViewingKey(ovk)
    }
}

#[cfg(feature = "sapling")]
impl From<OutgoingViewingKey> for ::sapling::keys::OutgoingViewingKey {
    fn from(value: OutgoingViewingKey) -> Self {
        ::sapling::keys::OutgoingViewingKey(value.0)
    }
}

#[cfg(feature = "sapling")]
impl From<::sapling::keys::OutgoingViewingKey> for OutgoingViewingKey {
    fn from(value: ::sapling::keys::OutgoingViewingKey) -> Self {
        OutgoingViewingKey(value.0)
    }
}

#[cfg(feature = "orchard")]
impl From<OutgoingViewingKey> for ::orchard::keys::OutgoingViewingKey {
    fn from(value: OutgoingViewingKey) -> Self {
        ::orchard::keys::OutgoingViewingKey::from(value.0)
    }
}

#[cfg(feature = "orchard")]
impl From<::orchard::keys::OutgoingViewingKey> for OutgoingViewingKey {
    fn from(value: ::orchard::keys::OutgoingViewingKey) -> Self {
        OutgoingViewingKey(*value.as_ref())
    }
}

impl AsRef<[u8; 32]> for OutgoingViewingKey {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A [ZIP 316](https://zips.z.cash/zip-0316) unified full viewing key.
#[derive(Clone)]
pub struct UnifiedFullViewingKey {
    #[cfg(feature = "transparent-inputs")]
    transparent: Option<TransparentFvk>,
    #[cfg(feature = "sapling")]
    sapling: Option<sapling::DiversifiableFullViewingKey>,
    #[cfg(feature = "orchard")]
    orchard: Option<orchard::keys::FullViewingKey>,
    zip273: Option<Mapped<zip273::FullViewingKey>>,
    unknown: Vec<(u32, Vec<u8>)>,
    birthday_height: Option<consensus::BlockHeight>,
    expiry_height: Option<consensus::BlockHeight>,
    expiry_time: Option<u64>,
    unknown_metadata: Vec<(u32, Vec<u8>)>,
    /// The minimum ZIP 316 revision that [`UnifiedFullViewingKey::encode`] may choose.
    ///
    /// A decoder sets it to the revision of the decoded container, so re-encoding never
    /// downgrades a Revision 2 key, which may hold items whose typecodes this build does
    /// not recognize, to Revision 0. A constructor sets it to Revision 0, and
    /// [`UnifiedFullViewingKey::to_unified_incoming_viewing_key`] carries it over.
    min_revision: Revision,
}

/// The transparent component of a [`UnifiedFullViewingKey`].
///
/// ZIP 316 permits a unified viewing key to contain at most one transparent item, and
/// requires consumers to reject a key that carries both a P2PKH and a P2SH item.
#[cfg(feature = "transparent-inputs")]
#[derive(Clone, PartialEq, Eq)]
enum TransparentFvk {
    P2pkh(crate::keys::transparent::AccountPubKey),
    P2sh(P2shFullViewingKey),
}

/// The transparent component of a [`UnifiedIncomingViewingKey`].
///
/// ZIP 316 permits a unified viewing key to contain at most one transparent item, and
/// requires consumers to reject a key that carries both a P2PKH and a P2SH item.
#[cfg(feature = "transparent-inputs")]
#[derive(Clone, PartialEq, Eq)]
enum TransparentIvk {
    P2pkh(crate::keys::transparent::ExternalIvk),
    P2sh(P2shIncomingViewingKey),
}

impl core::fmt::Debug for UnifiedFullViewingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut d = f.debug_struct("UnifiedFullViewingKey");
        #[cfg(feature = "transparent-inputs")]
        d.field("p2pkh", &self.p2pkh().map(|_| "..."));
        #[cfg(feature = "transparent-inputs")]
        d.field("p2sh", &self.p2sh());
        #[cfg(feature = "sapling")]
        d.field("sapling", &self.sapling.as_ref().map(|_| "..."));
        #[cfg(feature = "orchard")]
        d.field("orchard", &self.orchard.as_ref().map(|_| "..."));
        d.field("zip273", &self.zip273());
        d.field("zip273_index_mapping", &self.zip273_index_mapping());
        d.field(
            "unknown_typecodes",
            &self
                .unknown
                .iter()
                .map(|(typecode, _)| *typecode)
                .collect::<Vec<_>>(),
        )
        .field("birthday_height", &self.birthday_height)
        .field("expiry_height", &self.expiry_height)
        .field("expiry_time", &self.expiry_time)
        .field(
            "unknown_metadata_typecodes",
            &self
                .unknown_metadata
                .iter()
                .map(|(typecode, _)| *typecode)
                .collect::<Vec<_>>(),
        )
        .finish()
    }
}

impl UnifiedFullViewingKey {
    /// Construct a new unified full viewing key.
    ///
    /// This method is only available when the `test-dependencies` feature is enabled,
    /// as derivation from the USK or deserialization from the serialized form should
    /// be used instead.
    #[cfg(any(test, feature = "test-dependencies"))]
    pub fn new(
        #[cfg(feature = "transparent-inputs")] transparent: Option<
            crate::keys::transparent::AccountPubKey,
        >,
        #[cfg(feature = "sapling")] sapling: Option<sapling::DiversifiableFullViewingKey>,
        #[cfg(feature = "orchard")] orchard: Option<orchard::keys::FullViewingKey>,
        // TODO: Implement construction of UFVKs with metadata items.
    ) -> Result<UnifiedFullViewingKey, DerivationError> {
        Self::from_checked_parts(
            #[cfg(feature = "transparent-inputs")]
            transparent.map(TransparentFvk::P2pkh),
            #[cfg(feature = "sapling")]
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
            vec![],
            None,
            None,
            vec![],
        )
    }

    #[cfg(feature = "unstable-frost")]
    pub fn from_orchard_fvk(
        orchard: orchard::keys::FullViewingKey,
    ) -> Result<UnifiedFullViewingKey, DerivationError> {
        Self::from_checked_parts(
            #[cfg(feature = "transparent-inputs")]
            None,
            #[cfg(feature = "sapling")]
            None,
            #[cfg(feature = "orchard")]
            Some(orchard),
            vec![],
            None,
            None,
            vec![],
        )
    }

    #[cfg(all(feature = "sapling", feature = "unstable"))]
    pub fn from_sapling_extended_full_viewing_key(
        sapling: ExtendedFullViewingKey,
    ) -> Result<UnifiedFullViewingKey, DerivationError> {
        Self::from_checked_parts(
            #[cfg(feature = "transparent-inputs")]
            None,
            #[cfg(feature = "sapling")]
            Some(sapling.to_diversifiable_full_viewing_key()),
            #[cfg(feature = "orchard")]
            None,
            vec![],
            None,
            None,
            vec![],
        )
    }

    /// Constructs a unified full viewing key for a transparent-only account defined by a
    /// [ZIP 316] Revision 2 P2SH viewing key item.
    ///
    /// This is the one unified full viewing key that cannot be derived. Every other kind
    /// is reached through [`UnifiedSpendingKey::to_unified_full_viewing_key`], because a
    /// seed determines it; a P2SH account is instead defined by a set of cosigners'
    /// keys, so it has no spending key to derive from and must be assembled.
    ///
    /// The resulting key has no shielded components, so it encodes with the `tu` HRP and
    /// derives transparent-only unified addresses.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    #[cfg(feature = "transparent-inputs")]
    pub fn from_p2sh(p2sh: P2shFullViewingKey) -> Result<UnifiedFullViewingKey, DerivationError> {
        Self::from_checked_parts(
            Some(TransparentFvk::P2sh(p2sh)),
            #[cfg(feature = "sapling")]
            None,
            #[cfg(feature = "orchard")]
            None,
            vec![],
            None,
            None,
            vec![],
        )
    }

    /// Construct a UFVK from its constituent parts, after verifying that UIVK derivation can
    /// succeed.
    #[allow(clippy::too_many_arguments)]
    fn from_checked_parts(
        #[cfg(feature = "transparent-inputs")] transparent: Option<TransparentFvk>,
        #[cfg(feature = "sapling")] sapling: Option<sapling::DiversifiableFullViewingKey>,
        #[cfg(feature = "orchard")] orchard: Option<orchard::keys::FullViewingKey>,
        unknown: Vec<(u32, Vec<u8>)>,
        expiry_height: Option<consensus::BlockHeight>,
        expiry_time: Option<u64>,
        unknown_metadata: Vec<(u32, Vec<u8>)>,
    ) -> Result<UnifiedFullViewingKey, DerivationError> {
        // Verify that the incoming viewing key form of the transparent component is
        // derivable; we don't want to construct a UFVK that can't derive transparent
        // addresses.
        #[cfg(feature = "transparent-inputs")]
        match transparent.as_ref() {
            Some(TransparentFvk::P2pkh(k)) => {
                let _ = k.derive_external_ivk()?;
            }
            Some(TransparentFvk::P2sh(p)) => {
                let _ = p.to_incoming_viewing_key()?;
            }
            None => {}
        }

        Ok(UnifiedFullViewingKey {
            #[cfg(feature = "transparent-inputs")]
            transparent,
            #[cfg(feature = "sapling")]
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
            zip273: None,
            unknown,
            birthday_height: None,
            expiry_height,
            expiry_time,
            unknown_metadata,
            min_revision: Revision::R0,
        })
    }

    /// Constructs a unified full viewing key whose only item is a post-quantum P2SH item.
    ///
    /// Preconditions: those of [`Self::with_zip273`].
    ///
    /// Inputs: `item` and `index_mapping`, as [`Self::with_zip273`] defines them.
    ///
    /// Outputs: the key, or an error of [`Self::with_zip273`].
    ///
    /// Side effects: None.
    pub fn from_zip273(
        item: zip273::FullViewingKey,
        index_mapping: Option<unified::Zip273IndexMapping>,
    ) -> Result<Self, UnifiedEncodingError> {
        UnifiedFullViewingKey {
            #[cfg(feature = "transparent-inputs")]
            transparent: None,
            #[cfg(feature = "sapling")]
            sapling: None,
            #[cfg(feature = "orchard")]
            orchard: None,
            zip273: None,
            unknown: vec![],
            birthday_height: None,
            expiry_height: None,
            expiry_time: None,
            unknown_metadata: vec![],
        }
        .with_zip273(item, index_mapping)
    }

    /// Returns this key with the given post-quantum P2SH item, as specified in [ZIP 316].
    ///
    /// Preconditions: if the index mapping, or its absence, authorizes an address, the caller has
    /// met the requirements of ZIP 316 for delegating the authority to issue that address. For a
    /// threshold policy, these include the authentication of every key and the coverage of the
    /// address by a backup.
    ///
    /// Inputs:
    /// - `item`: the item. It replaces any post-quantum P2SH item that this key holds.
    /// - `index_mapping`: the array index of the receiver for each diversifier index at which the
    ///   holder of the key may issue an address. An empty mapping authorizes no address. `None`
    ///   authorizes an address for every entry of the item, at the index equal to its position.
    ///
    /// Outputs: the key, or one of these errors:
    /// - [`UnifiedEncodingError::InvalidZip273Item`], if the mapping, or its absence, is not
    ///   valid for the item. ZIP 333 and ZIP 48 permit an address only at diversifier index 0.
    /// - [`UnifiedEncodingError::NotRepresentable`], if the result has no [ZIP 316] Revision 2
    ///   encoding. For example, a threshold policy cannot accompany an Orchard item, and a
    ///   legacy transparent item requires an index mapping.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn with_zip273(
        self,
        item: zip273::FullViewingKey,
        index_mapping: Option<unified::Zip273IndexMapping>,
    ) -> Result<Self, UnifiedEncodingError> {
        let zip273 = Mapped {
            item,
            index_mapping,
        };
        zip273
            .check()
            .map_err(UnifiedEncodingError::InvalidZip273Item)?;

        let key = Self {
            zip273: Some(zip273),
            ..self
        };
        key.to_ufvk(Revision::R2)?;
        Ok(key)
    }

    /// Returns whether this key has a post-quantum P2SH item.
    pub fn has_zip273(&self) -> bool {
        self.zip273.is_some()
    }

    /// Returns the post-quantum P2SH item of this key, if present.
    pub fn zip273(&self) -> Option<&zip273::FullViewingKey> {
        self.zip273.as_ref().map(|mapped| &mapped.item)
    }

    /// Returns the index mapping of the post-quantum P2SH item of this key, if present.
    ///
    /// If [`Self::has_zip273`] returns `true` and this method returns `None`, the holder of the
    /// key may issue an address for every entry of the item.
    pub fn zip273_index_mapping(&self) -> Option<&unified::Zip273IndexMapping> {
        self.zip273.as_ref()?.index_mapping.as_ref()
    }

    /// Returns the post-quantum P2SH receivers that this key describes, with the authorized
    /// addresses and the known child numbers.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the set, or `None` if this key has no post-quantum P2SH item. Returns
    /// [`IncomingViewingKeyError::UnsupportedItem`] if this crate cannot derive the receivers.
    ///
    /// Side effects: None.
    pub fn zip273_receiver_set(
        &self,
    ) -> Result<Option<zip273::ReceiverSet>, IncomingViewingKeyError> {
        self.zip273
            .as_ref()
            .map(|mapped| {
                mapped
                    .receiver_set()
                    .ok_or(IncomingViewingKeyError::UnsupportedItem(Typecode::ZIP273))
            })
            .transpose()
    }

    /// Parses a `UnifiedFullViewingKey` from its [ZIP 316] string encoding at any
    /// revision.
    ///
    /// # Errors
    ///
    /// - [`UnifiedDecodingError::Parse`] if the string is not a valid UFVK.
    /// - [`UnifiedDecodingError::NetworkMismatch`] if the key is for a network other than
    ///   that of `params`.
    /// - [`UnifiedDecodingError::InvalidItem`] if an item's data is not a valid key of its
    ///   type, or if the index mapping for post-quantum P2SH receivers is not valid for
    ///   the key.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn decode<P: consensus::Parameters>(
        params: &P,
        encoding: &str,
    ) -> Result<Self, UnifiedDecodingError> {
        let (actual, _revision, ufvk) =
            unified::Ufvk::decode(encoding).map_err(UnifiedDecodingError::Parse)?;
        let expected = params.network_type();
        if actual != expected {
            return Err(UnifiedDecodingError::NetworkMismatch { expected, actual });
        }

        let ufvk = Self::from_container(&ufvk).map_err(UnifiedDecodingError::InvalidItem)?;
        if let Some(item) = ufvk.zip273() {
            item.check_network(actual)
                .map_err(|_| UnifiedDecodingError::InvalidItem(Typecode::ZIP273))?;
        }
        Ok(ufvk)
    }

    /// Constructs a `UnifiedFullViewingKey` from a parsed [ZIP 316] unified container.
    ///
    /// The container does not name its network, but a ZIP 48 threshold policy in it does. This
    /// function does not check that the policy is for the network of the container. A caller that
    /// has the string encoding of the key can use [`Self::decode`], which makes this check.
    ///
    /// Returns [`DecodingError::KeyDataInvalid`] if an item's data is not a valid key of
    /// its type, or if the index mapping for post-quantum P2SH receivers is not
    /// valid for the key.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn parse(ufvk: &unified::Ufvk) -> Result<Self, DecodingError> {
        Self::from_container(ufvk).map_err(DecodingError::KeyDataInvalid)
    }

    /// Constructs a `UnifiedFullViewingKey` from a parsed unified container.
    ///
    /// On error, returns the typecode of the first item whose data is not a valid key of
    /// its type.
    fn from_container(ufvk: &unified::Ufvk) -> Result<Self, Typecode> {
        #[cfg(feature = "orchard")]
        let mut orchard = None;
        #[cfg(feature = "sapling")]
        let mut sapling = None;
        #[cfg(feature = "transparent-inputs")]
        let mut transparent = None;
        let mut zip273 = None;
        let mut index_mapping = None;
        let mut unknown = vec![];
        let mut birthday_height = None;
        let mut expiry_height = None;
        let mut expiry_time = None;
        let mut unknown_metadata = vec![];

        for item in ufvk.items_as_parsed() {
            match item {
                Uitem::Data(unified::Fvk::Orchard(data)) => {
                    #[cfg(feature = "orchard")]
                    {
                        orchard = Some(
                            orchard::keys::FullViewingKey::from_bytes(data)
                                .ok_or(Typecode::ORCHARD)?,
                        );
                    }
                    #[cfg(not(feature = "orchard"))]
                    unknown.push((u32::from(unified::Typecode::ORCHARD), data.to_vec()));
                }
                Uitem::Data(unified::Fvk::Sapling(data)) => {
                    #[cfg(feature = "sapling")]
                    {
                        sapling = Some(
                            sapling::DiversifiableFullViewingKey::from_bytes(data)
                                .ok_or(Typecode::SAPLING)?,
                        );
                    }
                    #[cfg(not(feature = "sapling"))]
                    unknown.push((u32::from(unified::Typecode::SAPLING), data.to_vec()));
                }
                Uitem::Data(unified::Fvk::P2pkh(data)) => {
                    #[cfg(feature = "transparent-inputs")]
                    {
                        transparent = Some(TransparentFvk::P2pkh(
                            crate::keys::transparent::AccountPubKey::deserialize(data)
                                .map_err(|_| Typecode::P2PKH)?,
                        ));
                    }
                    #[cfg(not(feature = "transparent-inputs"))]
                    unknown.push((u32::from(unified::Typecode::P2PKH), data.to_vec()));
                }
                Uitem::Data(unified::Fvk::P2sh(data)) => {
                    #[cfg(feature = "transparent-inputs")]
                    {
                        transparent = Some(TransparentFvk::P2sh(
                            P2shFullViewingKey::parse(data).map_err(|_| Typecode::P2SH)?,
                        ));
                    }
                    #[cfg(not(feature = "transparent-inputs"))]
                    unknown.push((u32::from(unified::Typecode::P2SH), data.to_vec()));
                }
                Uitem::Data(unified::Fvk::Zip273(item)) => {
                    zip273 = Some(
                        zip273::FullViewingKey::from_item(item).map_err(|_| Typecode::ZIP273)?,
                    );
                }
                Uitem::Data(unified::Fvk::Unknown { typecode, data }) => {
                    unknown.push((*typecode, data.clone()));
                }
                Uitem::Metadata(MetadataItem::ExpiryHeight(h)) => {
                    expiry_height = Some(consensus::BlockHeight::from_u32(*h));
                }
                Uitem::Metadata(MetadataItem::ExpiryTime(t)) => {
                    expiry_time = Some(*t);
                }
                Uitem::Metadata(MetadataItem::BirthdayHeight(h)) => {
                    birthday_height = Some(consensus::BlockHeight::from_u32(*h));
                }
                Uitem::Metadata(MetadataItem::Zip273IndexMapping(mapping)) => {
                    index_mapping = Some(mapping.clone());
                }
                Uitem::Metadata(MetadataItem::Unknown { typecode, data }) => {
                    unknown_metadata.push((*typecode, data.clone()));
                }
            }
        }

        let zip273 = zip273
            .map(|item| {
                let mapped = Mapped {
                    item,
                    index_mapping,
                };
                mapped.check().map(|()| mapped)
            })
            .transpose()
            .map_err(|_| Typecode::Metadata(MetadataTypecode::Zip273IndexMapping))?;

        // Only the derivation of the transparent item's incoming viewing key can fail.
        #[cfg(feature = "transparent-inputs")]
        let transparent_typecode = match transparent {
            Some(TransparentFvk::P2sh(_)) => Typecode::P2SH,
            _ => Typecode::P2PKH,
        };
        #[cfg(not(feature = "transparent-inputs"))]
        let transparent_typecode = Typecode::P2PKH;

        let min_revision = ufvk.revision();
        Self::from_checked_parts(
            #[cfg(feature = "transparent-inputs")]
            transparent,
            #[cfg(feature = "sapling")]
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
            unknown,
            expiry_height,
            expiry_time,
            unknown_metadata,
        )
        .map(|ufvk| UnifiedFullViewingKey {
            zip273,
            birthday_height,
            min_revision,
            ..ufvk
        })
        .map_err(|_| transparent_typecode)
    }

    /// Returns the [ZIP 316] string encoding of this `UnifiedFullViewingKey` for the given
    /// network at the given revision.
    ///
    /// Returns [`UnifiedEncodingError::NotRepresentable`] if this key has no encoding at
    /// `revision`: [`Revision::R0`] cannot encode expiry metadata, a P2SH viewing key
    /// item, or a key whose only data items are transparent.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn encode_revision<P: consensus::Parameters>(
        &self,
        params: &P,
        revision: Revision,
    ) -> Result<String, UnifiedEncodingError> {
        if let Some(item) = self.zip273() {
            item.check_network(params.network_type())
                .map_err(UnifiedEncodingError::InvalidZip273Item)?;
        }
        self.to_ufvk(revision)
            .map(|ufvk| ufvk.encode(&params.network_type()))
    }

    /// Returns the [ZIP 316] string encoding of this `UnifiedFullViewingKey` for the given
    /// network at the most widely supported revision that can represent it:
    /// [`Revision::R0`] if possible and this key was not decoded from a [`Revision::R2`]
    /// encoding, and [`Revision::R2`] otherwise. Use
    /// [`encode_revision`](Self::encode_revision) to encode at a specific revision.
    ///
    /// Returns [`UnifiedEncodingError::NotRepresentable`] if this key has no encoding at
    /// either revision.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn encode<P: consensus::Parameters>(
        &self,
        params: &P,
    ) -> Result<String, UnifiedEncodingError> {
        if self.min_revision <= Revision::R0
            && let Ok(encoded) = self.encode_revision(params, Revision::R0)
        {
            return Ok(encoded);
        }
        self.encode_revision(params, Revision::R2)
    }

    /// Converts this key to a unified container at the given revision.
    fn to_ufvk(&self, revision: Revision) -> Result<unified::Ufvk, UnifiedEncodingError> {
        let data_items = core::iter::empty().chain(self.unknown.iter().map(|(typecode, data)| {
            unified::Fvk::Unknown {
                typecode: *typecode,
                data: data.clone(),
            }
        }));
        #[cfg(feature = "orchard")]
        let data_items = data_items.chain(
            self.orchard
                .as_ref()
                .map(|fvk| fvk.to_bytes())
                .map(unified::Fvk::Orchard),
        );
        #[cfg(feature = "sapling")]
        let data_items = data_items.chain(
            self.sapling
                .as_ref()
                .map(|dfvk| dfvk.to_bytes())
                .map(unified::Fvk::Sapling),
        );
        #[cfg(feature = "transparent-inputs")]
        let data_items = data_items.chain(self.transparent.as_ref().map(|t| match t {
            TransparentFvk::P2pkh(k) => {
                unified::Fvk::P2pkh(k.serialize().try_into().expect("key is 65 bytes"))
            }
            TransparentFvk::P2sh(p) => unified::Fvk::P2sh(p.to_bytes()),
        }));
        let zip273_item = self
            .zip273()
            .map(zip273::FullViewingKey::to_item)
            .transpose()
            .map_err(UnifiedEncodingError::InvalidZip273Item)?;
        let data_items = data_items.chain(zip273_item.map(unified::Fvk::Zip273));

        let meta_items = core::iter::empty()
            .chain(self.unknown_metadata.iter().map(|(typecode, data)| {
                unified::MetadataItem::Unknown {
                    typecode: *typecode,
                    data: data.clone(),
                }
            }))
            .chain(
                self.expiry_height
                    .map(|h| unified::MetadataItem::ExpiryHeight(u32::from(h))),
            )
            .chain(self.expiry_time.map(unified::MetadataItem::ExpiryTime))
            .chain(
                self.birthday_height
                    .map(|h| unified::MetadataItem::BirthdayHeight(u32::from(h))),
            )
            .chain(
                self.zip273_index_mapping()
                    .cloned()
                    .map(unified::MetadataItem::Zip273IndexMapping),
            );

        unified::Ufvk::try_from_items(
            revision,
            data_items
                .map(Uitem::Data)
                .chain(meta_items.map(Uitem::Metadata))
                .collect(),
        )
        .map_err(|cause| UnifiedEncodingError::NotRepresentable { revision, cause })
    }

    /// Derives a Unified Incoming Viewing Key from this Unified Full Viewing Key.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the incoming viewing key, without the items that this crate cannot interpret. For
    /// a post-quantum P2SH item, the result holds the receivers of the item and an unchanged copy
    /// of the index mapping. Returns [`IncomingViewingKeyError::UnsupportedItem`] if this key
    /// holds a post-quantum P2SH item with a scheme or a script pattern that this crate does not
    /// support. [ZIP 316] requires the derivation to fail in that case.
    ///
    /// The result records which items it lacks, but its encoding does not, so a copy that the same
    /// build decodes does not record them. For example, consider a build without the `orchard`
    /// feature, and a key that holds an Orchard item and authorizes a post-quantum P2SH receiver at
    /// diversifier index 0. The result has no default address, but a decoded copy of the result has
    /// a default address with only the post-quantum P2SH receiver. To export a complete incoming
    /// viewing key, use a build that has the feature of each item enabled.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316#pq-viewing-key-items
    pub fn to_unified_incoming_viewing_key(
        &self,
    ) -> Result<UnifiedIncomingViewingKey, IncomingViewingKeyError> {
        if self.zip273().is_some_and(|item| !item.is_supported()) {
            Err(IncomingViewingKeyError::UnsupportedItem(Typecode::ZIP273))
        } else {
            Ok(self.derive_supported_ivk_items())
        }
    }

    /// Derives the incoming viewing key of each item that this crate can interpret.
    ///
    /// Preconditions: this crate supports the post-quantum P2SH item of this key, or the caller
    /// does not expose the result outside this crate. The result has no receivers for an
    /// unsupported item.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the incoming viewing key, without the items that this crate cannot interpret.
    ///
    /// Side effects: None.
    fn derive_supported_ivk_items(&self) -> UnifiedIncomingViewingKey {
        UnifiedIncomingViewingKey {
            #[cfg(feature = "transparent-inputs")]
            transparent: self.transparent.as_ref().map(|t| match t {
                TransparentFvk::P2pkh(k) => TransparentIvk::P2pkh(
                    k.derive_external_ivk()
                        .expect("Transparent IVK derivation was checked at construction."),
                ),
                TransparentFvk::P2sh(p) => TransparentIvk::P2sh(
                    p.to_incoming_viewing_key()
                        .expect("P2SH IVK derivation was checked at construction."),
                ),
            }),
            #[cfg(feature = "sapling")]
            sapling: self.sapling.as_ref().map(|s| s.to_external_ivk()),
            #[cfg(feature = "orchard")]
            orchard: self.orchard.as_ref().map(|o| o.to_ivk(Scope::External)),
            zip273: self.zip273.as_ref().and_then(Mapped::to_incoming),
            birthday_height: self.birthday_height,
            expiry_height: self.expiry_height,
            expiry_time: self.expiry_time,
            // An item that this build cannot interpret has no derivable incoming viewing key
            // form, so it cannot be carried over. Record its typecode: the derived key is a
            // lossy description of the account, and callers that describe the account from it
            // must not present it as complete.
            unknown: Vec::new(),
            unconverted_typecodes: self.unknown.iter().map(|(typecode, _)| *typecode).collect(),
            unknown_metadata: vec![],
            min_revision: self.min_revision,
        }
    }

    /// Returns the P2PKH component of the unified key at the
    /// BIP44 path `m/44'/<coin_type>'/<account>'`, if present.
    #[cfg(feature = "transparent-inputs")]
    #[deprecated(note = "Use `UnifiedFullViewingKey::p2pkh` instead.")]
    pub fn transparent(&self) -> Option<&crate::keys::transparent::AccountPubKey> {
        self.p2pkh()
    }

    /// Returns the P2PKH component of the unified key at the
    /// BIP44 path `m/44'/<coin_type>'/<account>'`, if present.
    ///
    /// Returns `None` if the key has no transparent component, or carries a P2SH viewing
    /// key item instead; the two are mutually exclusive.
    #[cfg(feature = "transparent-inputs")]
    pub fn p2pkh(&self) -> Option<&crate::keys::transparent::AccountPubKey> {
        match self.transparent.as_ref() {
            Some(TransparentFvk::P2pkh(k)) => Some(k),
            Some(TransparentFvk::P2sh(_)) | None => None,
        }
    }

    /// Returns the P2SH viewing key item of this unified key, if present.
    ///
    /// Returns `None` if the key has no transparent component, or carries a P2PKH
    /// viewing key instead; the two are mutually exclusive.
    #[cfg(feature = "transparent-inputs")]
    pub fn p2sh(&self) -> Option<&P2shFullViewingKey> {
        match self.transparent.as_ref() {
            Some(TransparentFvk::P2sh(p)) => Some(p),
            Some(TransparentFvk::P2pkh(_)) | None => None,
        }
    }

    /// Returns the Sapling diversifiable full viewing key component of this unified key.
    #[cfg(feature = "sapling")]
    pub fn sapling(&self) -> Option<&sapling::DiversifiableFullViewingKey> {
        self.sapling.as_ref()
    }

    /// Returns the Orchard full viewing key component of this unified key.
    #[cfg(feature = "orchard")]
    pub fn orchard(&self) -> Option<&orchard::keys::FullViewingKey> {
        self.orchard.as_ref()
    }

    /// Returns whether this key has a Sapling component.
    pub fn has_sapling(&self) -> bool {
        #[cfg(feature = "sapling")]
        return self.sapling.is_some();
        #[cfg(not(feature = "sapling"))]
        return false;
    }

    /// Returns whether this key has an Orchard component.
    pub fn has_orchard(&self) -> bool {
        #[cfg(feature = "orchard")]
        return self.orchard.is_some();
        #[cfg(not(feature = "orchard"))]
        return false;
    }

    /// Returns the [ZIP 316] birthday height of this key: the height of the first block
    /// that a user of this key should scan in order to detect funds. Returns `None` if the
    /// key does not record one.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn birthday_height(&self) -> Option<consensus::BlockHeight> {
        self.birthday_height
    }

    /// Returns this key with its [ZIP 316] birthday height set to `birthday_height`, or
    /// with no birthday height if `birthday_height` is `None`. The birthday height is the
    /// height of the first block that a user of this key should scan in order to detect
    /// funds. Unified addresses derived from this key never hold it.
    ///
    /// # Errors
    ///
    /// Returns [`BirthdayHeightError::AfterExpiry`] if `birthday_height` is greater than
    /// the expiry height of this key.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn with_birthday_height(
        self,
        birthday_height: Option<consensus::BlockHeight>,
    ) -> Result<Self, BirthdayHeightError> {
        match (birthday_height, self.expiry_height) {
            (Some(birthday_height), Some(expiry_height)) if birthday_height > expiry_height => {
                Err(BirthdayHeightError::AfterExpiry {
                    birthday_height,
                    expiry_height,
                })
            }
            _ => Ok(Self {
                birthday_height,
                ..self
            }),
        }
    }

    /// Returns the expiry height metadata for this key, if present.
    pub fn expiry_height(&self) -> Option<consensus::BlockHeight> {
        self.expiry_height
    }

    /// Returns the expiry time metadata for this key, if present.
    pub fn expiry_time(&self) -> Option<u64> {
        self.expiry_time
    }

    /// Returns `true` if this UFVK subsumes the given UIVK: every IVK item present in
    /// `other` has a matching item derivable from `self`. The UFVK may have additional
    /// items representing capabilities not present in the UIVK.
    pub fn subsumes_uivk(&self, other: &UnifiedIncomingViewingKey) -> bool {
        self.derive_supported_ivk_items().subsumes(other)
    }

    /// Returns `true` if this UFVK subsumes `other`: every FVK item in `other` has a
    /// matching item in `self`, including both incoming and outgoing viewing capability.
    ///
    /// For unknown items, exact equality of (typecode, data) is required. For a post-quantum
    /// P2SH item, `self` must hold every public key, every disclosed key origin, and every
    /// authorized address of the item in `other`. The order of single keys does not matter.
    pub fn subsumes_ufvk(&self, other: &UnifiedFullViewingKey) -> bool {
        #[cfg(feature = "orchard")]
        match (&other.orchard, &self.orchard) {
            (Some(e), Some(n)) if e != n => {
                return false;
            }
            (Some(_), None) => return false,
            _ => {}
        }

        #[cfg(feature = "sapling")]
        match (&other.sapling, &self.sapling) {
            (Some(e), Some(n)) if e != n => {
                return false;
            }
            (Some(_), None) => return false,
            _ => {}
        }

        #[cfg(feature = "transparent-inputs")]
        match (&other.transparent, &self.transparent) {
            (Some(e), Some(n)) if e != n => {
                return false;
            }
            (Some(_), None) => return false,
            _ => {}
        }

        match (&other.zip273, &self.zip273) {
            (Some(e), Some(n)) if !n.subsumes(e) => {
                return false;
            }
            (Some(_), None) => return false,
            _ => {}
        }

        // Every unknown item in `other` must have an identical entry in `self`.
        for item in &other.unknown {
            if !self.unknown.contains(item) {
                return false;
            }
        }

        true
    }

    /// Returns `true` if this UFVK and `other` carry the same viewing capability: each
    /// [subsumes](Self::subsumes_ufvk) the other. The comparison includes the index mapping of
    /// the post-quantum P2SH item, because the mapping determines the addresses that the holder of
    /// the key may issue. It ignores every other metadata item.
    pub fn is_equivalent_to(&self, other: &UnifiedFullViewingKey) -> bool {
        self.subsumes_ufvk(other) && other.subsumes_ufvk(self)
    }

    /// Attempts to derive the Unified Address for the given diversifier index and receiver types.
    ///
    /// Returns an error if the specified index does not produce a valid diversifier, and
    /// [`AddressGenerationError::ReceiverTypeNotSupported`] if
    /// [`Self::to_unified_incoming_viewing_key`] does not support an item of this key.
    pub fn address(
        &self,
        j: DiversifierIndex,
        request: UnifiedAddressRequest,
    ) -> Result<UnifiedAddress, AddressGenerationError> {
        self.to_unified_incoming_viewing_key()?.address(j, request)
    }

    /// Searches the diversifier space starting at diversifier index `j` for one which will produce
    /// a valid diversifier, and return the Unified Address constructed using that diversifier
    /// along with the index at which the valid diversifier was found.
    ///
    /// Returns an `Err(AddressGenerationError)` if no valid diversifier exists or if the features
    /// required to satisfy the unified address request are not properly enabled.
    pub fn find_address(
        &self,
        j: DiversifierIndex,
        request: UnifiedAddressRequest,
    ) -> Result<(UnifiedAddress, DiversifierIndex), AddressGenerationError> {
        self.to_unified_incoming_viewing_key()?
            .find_address(j, request)
    }

    /// Returns the default Unified Address of this key for the given request, and its diversifier
    /// index.
    ///
    /// - **Preconditions:** None.
    /// - **Inputs:** `request` selects the receivers. For
    ///   [`UnifiedAddressRequest::AllAvailableKeys`], the diversifier index is the smallest index
    ///   that is valid for every item of this key, so the index is the same in every epoch. The
    ///   index is 0 for a key that authorizes an address with a post-quantum P2SH receiver, also if
    ///   index 0 is not valid for the Sapling item. For [`UnifiedAddressRequest::Custom`], the index is the
    ///   smallest index that is valid for the receivers that the request requires.
    /// - **Outputs:** The address and its diversifier index. Returns an error if no valid
    ///   diversifier exists, or if the features required to satisfy the request are not enabled.
    ///   Returns [`AddressGenerationError::NoSatisfiableReceiver`] for an
    ///   [`UnifiedAddressRequest::AllAvailableKeys`] request if [`Epoch::has_unified_addresses`]
    ///   returns `false` for its epoch. Returns
    ///   [`AddressGenerationError::Zip273IndexNotAuthorized`] if the address requires a
    ///   post-quantum P2SH receiver, and this key authorizes such receivers but none at index 0.
    /// - **Side effects:** None.
    pub fn default_address(
        &self,
        request: UnifiedAddressRequest,
    ) -> Result<(UnifiedAddress, DiversifierIndex), AddressGenerationError> {
        self.to_unified_incoming_viewing_key()?
            .default_address(request)
    }

    /// Returns the default address of this key at a block height, and its diversifier index.
    ///
    /// - **Preconditions:** None.
    /// - **Inputs:**
    ///   - `params` gives the epoch at each height.
    ///   - `height` is the height at which the wallet gives out the address. Use the height of the
    ///     next block for an address that the wallet gives out now.
    /// - **Outputs:** The address, with the receivers that
    ///   [`UnifiedIncomingViewingKey::address_in_epoch`] defines for the epoch at `height`, and its
    ///   diversifier index, which is the same at every height. Returns
    ///   [`AddressGenerationError::NoSatisfiableReceiver`] if `height` is below the first epoch, or
    ///   if this key has no default address in the epoch. Returns the error of
    ///   [`Self::to_unified_incoming_viewing_key`] at every height if this key has no UIVK.
    /// - **Side effects:** None.
    pub fn default_address_at_height<P: zip315::Parameters>(
        &self,
        params: &P,
        height: BlockHeight,
    ) -> Result<(Address, DiversifierIndex), AddressGenerationError> {
        self.to_unified_incoming_viewing_key()?
            .default_address_at_height(params, height)
    }

    /// Returns the default external transparent address using the transparent account pubkey.
    ///
    /// See [`ExternalIvk::default_address`] for more information.
    ///
    /// [`ExternalIvk::default_address`]: crate::keys::transparent::ExternalIvk::default_address
    #[cfg(all(
        feature = "transparent-inputs",
        any(test, feature = "test-dependencies")
    ))]
    pub fn default_transparent_address(
        &self,
    ) -> Option<(TransparentAddress, NonHardenedChildIndex)> {
        self.p2pkh().map(|k| {
            k.derive_external_ivk()
                .expect("ability to derive the external IVK was checked at construction")
                .default_address()
        })
    }

    /// Selects an outgoing viewing key for a transaction's outputs based upon the type(s) of
    /// inputs spent in the transaction.
    ///
    /// This method selects the OVK of the highest-preference item in [ZIP 316] preference order
    /// from among the item types represented by the provided input types. It will return `None` in
    /// the case that this FVK does not contain any items corresponding to the provided input
    /// sources; this should ordinarily never occur because in order to spend an input, a spending
    /// key of the appropriate type must be available and that spending key should be represented
    /// among this UFVK's items.
    pub fn select_ovk(
        &self,
        scope: zip32::Scope,
        input_sources: &NonEmpty<PoolType>,
    ) -> Option<OutgoingViewingKey> {
        #[cfg(feature = "orchard")]
        if let Some(ovk) = input_sources
            .contains(&PoolType::ORCHARD)
            .then(|| {
                self.orchard()
                    .map(|k| OutgoingViewingKey::from(k.to_ovk(scope)))
            })
            .flatten()
        {
            return Some(ovk);
        };

        #[cfg(feature = "sapling")]
        if let Some(ovk) = input_sources
            .contains(&PoolType::SAPLING)
            .then(|| {
                self.sapling()
                    .map(|k| OutgoingViewingKey::from(k.to_ovk(scope)))
            })
            .flatten()
        {
            return Some(ovk);
        }

        #[cfg(feature = "transparent-inputs")]
        if let Some(ovk) = input_sources
            .iter()
            .any(|pool| matches!(pool, PoolType::Transparent(_)))
            .then(|| {
                self.p2pkh().map(|k| {
                    OutgoingViewingKey(match scope {
                        zip32::Scope::External => k.external_ovk().as_bytes(),
                        zip32::Scope::Internal => k.internal_ovk().as_bytes(),
                    })
                })
            })
            .flatten()
        {
            return Some(ovk);
        }

        None
    }
}

/// A [ZIP 316](https://zips.z.cash/zip-0316) unified incoming viewing key.
#[derive(Clone)]
pub struct UnifiedIncomingViewingKey {
    #[cfg(feature = "transparent-inputs")]
    transparent: Option<TransparentIvk>,
    #[cfg(feature = "sapling")]
    sapling: Option<::sapling::zip32::IncomingViewingKey>,
    #[cfg(feature = "orchard")]
    orchard: Option<orchard::keys::IncomingViewingKey>,
    zip273: Option<Mapped<unified::Zip273Receivers>>,
    unknown: Vec<(u32, Vec<u8>)>,
    /// The typecodes of the data items of the full viewing key that this key was derived from
    /// that could not be carried over, because this build cannot interpret them.
    ///
    /// These items are not part of this key's encoding, and take no part in equality or
    /// subsumption. They record only that the account has receiving capability that this key
    /// does not describe.
    unconverted_typecodes: Vec<u32>,
    birthday_height: Option<consensus::BlockHeight>,
    expiry_height: Option<consensus::BlockHeight>,
    expiry_time: Option<u64>,
    unknown_metadata: Vec<(u32, Vec<u8>)>,
    /// The minimum ZIP 316 revision that [`UnifiedIncomingViewingKey::encode`] may choose.
    ///
    /// A decoder sets it to the revision of the decoded container, so re-encoding never
    /// downgrades a Revision 2 key, which may hold items whose typecodes this build does
    /// not recognize, to Revision 0. A constructor sets it to Revision 0.
    ///
    /// It is excluded from equality and subsumption: it records how a value was encoded,
    /// not which keys and metadata it holds.
    min_revision: Revision,
}

impl core::fmt::Debug for UnifiedIncomingViewingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut d = f.debug_struct("UnifiedIncomingViewingKey");
        #[cfg(feature = "transparent-inputs")]
        d.field("p2pkh", &self.p2pkh().map(|_| "..."));
        #[cfg(feature = "transparent-inputs")]
        d.field("p2sh", &self.p2sh());
        #[cfg(feature = "sapling")]
        d.field("sapling", &self.sapling.as_ref().map(|_| "..."));
        #[cfg(feature = "orchard")]
        d.field("orchard", &self.orchard.as_ref().map(|_| "..."));
        d.field("zip273", &self.zip273());
        d.field("zip273_index_mapping", &self.zip273_index_mapping());
        d.field(
            "unknown_typecodes",
            &self
                .unknown
                .iter()
                .map(|(typecode, _)| *typecode)
                .collect::<Vec<_>>(),
        )
        .field("unconverted_typecodes", &self.unconverted_typecodes)
        .field("birthday_height", &self.birthday_height)
        .field("expiry_height", &self.expiry_height)
        .field("expiry_time", &self.expiry_time)
        .field(
            "unknown_metadata_typecodes",
            &self
                .unknown_metadata
                .iter()
                .map(|(typecode, _)| *typecode)
                .collect::<Vec<_>>(),
        )
        .finish()
    }
}

impl PartialEq for UnifiedIncomingViewingKey {
    fn eq(&self, other: &Self) -> bool {
        self.subsumes(other) && other.subsumes(self)
    }
}

impl Eq for UnifiedIncomingViewingKey {}

impl UnifiedIncomingViewingKey {
    /// Construct a new unified incoming viewing key.
    ///
    /// This method is only available when the `test-dependencies` feature is enabled,
    /// as derivation from the UFVK or deserialization from the serialized form should
    /// be used instead.
    #[cfg(any(test, feature = "test-dependencies"))]
    pub fn new(
        #[cfg(feature = "transparent-inputs")] transparent: Option<
            crate::keys::transparent::ExternalIvk,
        >,
        #[cfg(feature = "sapling")] sapling: Option<::sapling::zip32::IncomingViewingKey>,
        #[cfg(feature = "orchard")] orchard: Option<orchard::keys::IncomingViewingKey>,
        unknown: Vec<(u32, Vec<u8>)>,
        expiry_height: Option<consensus::BlockHeight>,
        expiry_time: Option<u64>,
        unknown_metadata: Vec<(u32, Vec<u8>)>,
    ) -> UnifiedIncomingViewingKey {
        UnifiedIncomingViewingKey {
            #[cfg(feature = "transparent-inputs")]
            transparent: transparent.map(TransparentIvk::P2pkh),
            #[cfg(feature = "sapling")]
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
            zip273: None,
            unknown,
            unconverted_typecodes: vec![],
            birthday_height: None,
            expiry_height,
            expiry_time,
            unknown_metadata,
            min_revision: Revision::R0,
        }
    }

    /// Returns this key with the given list of post-quantum P2SH receivers, as specified in
    /// [ZIP 316].
    ///
    /// A watch-only wallet cannot derive a post-quantum P2SH receiver from an incoming viewing
    /// key, so the holder of the public keys adds the receivers themselves.
    ///
    /// Preconditions: the caller has checked the rules that apply to the script pattern of the
    /// receivers, because a receiver does not show its script pattern:
    /// - ZIP 333 and ZIP 48 permit an address only at diversifier index 0.
    /// - A key with an Orchard item holds no receiver of a threshold policy.
    ///
    /// If the receivers come from a viewing key that another party exported, `index_mapping`
    /// authorizes only addresses that the exported key authorizes. This method cannot check that
    /// condition. The caller keeps the index mapping of the exported key: `None` in place of an
    /// empty mapping would authorize an address for every receiver.
    ///
    /// Inputs:
    /// - `receivers`: the receivers. They replace any list that this key holds.
    /// - `index_mapping`: the position in `receivers` for each diversifier index at which the
    ///   holder of the key may issue an address. An empty mapping authorizes no address. `None`
    ///   authorizes an address for every receiver, at the index equal to its position.
    ///
    /// Outputs: the key, or one of these errors:
    /// - [`UnifiedEncodingError::InvalidZip273Item`], if the result would authorize one receiver at
    ///   two diversifier indices.
    /// - [`UnifiedEncodingError::NotRepresentable`], if the result has no [ZIP 316] Revision 2
    ///   encoding. For example, a P2PKH or P2SH item requires an index mapping.
    ///
    /// An address with a post-quantum P2SH receiver never contains a Sapling receiver, even
    /// if this key holds a Sapling item.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn with_zip273_receivers(
        self,
        receivers: unified::Zip273Receivers,
        index_mapping: Option<unified::Zip273IndexMapping>,
    ) -> Result<Self, UnifiedEncodingError> {
        let zip273 = Mapped {
            item: receivers,
            index_mapping,
        };
        zip273.check().map_err(|e| {
            UnifiedEncodingError::InvalidZip273Item(zip273::ViewingKeyError::Conflict(e))
        })?;

        let key = Self {
            zip273: Some(zip273),
            ..self
        };
        key.render(Revision::R2)?;
        Ok(key)
    }

    /// Parses a `UnifiedIncomingViewingKey` from its [ZIP 316] string encoding at any
    /// revision.
    ///
    /// # Errors
    ///
    /// - [`UnifiedDecodingError::Parse`] if the string is not a valid UIVK.
    /// - [`UnifiedDecodingError::NetworkMismatch`] if the key is for a network other than
    ///   that of `params`.
    /// - [`UnifiedDecodingError::InvalidItem`] if an item's data is not a valid key of its
    ///   type, or if the index mapping for post-quantum P2SH receivers is not valid for
    ///   the key.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn decode<P: consensus::Parameters>(
        params: &P,
        encoding: &str,
    ) -> Result<Self, UnifiedDecodingError> {
        let (actual, _revision, uivk) =
            unified::Uivk::decode(encoding).map_err(UnifiedDecodingError::Parse)?;
        let expected = params.network_type();
        if actual != expected {
            return Err(UnifiedDecodingError::NetworkMismatch { expected, actual });
        }

        Self::from_container(&uivk).map_err(UnifiedDecodingError::InvalidItem)
    }

    /// Constructs a `UnifiedIncomingViewingKey` from a parsed unified container.
    ///
    /// On error, returns the typecode of the first item whose data is not a valid key of
    /// its type.
    fn from_container(uivk: &unified::Uivk) -> Result<Self, Typecode> {
        #[cfg(feature = "orchard")]
        let mut orchard = None;
        #[cfg(feature = "sapling")]
        let mut sapling = None;
        #[cfg(feature = "transparent-inputs")]
        let mut transparent = None;
        let mut zip273 = None;
        let mut index_mapping = None;
        let mut unknown = vec![];
        let mut birthday_height = None;
        let mut expiry_height = None;
        let mut expiry_time = None;
        let mut unknown_metadata = vec![];

        for item in uivk.items_as_parsed() {
            match item {
                Uitem::Data(unified::Ivk::Orchard(data)) => {
                    #[cfg(feature = "orchard")]
                    {
                        orchard = Some(
                            Option::from(orchard::keys::IncomingViewingKey::from_bytes(data))
                                .ok_or(Typecode::ORCHARD)?,
                        );
                    }
                    #[cfg(not(feature = "orchard"))]
                    unknown.push((u32::from(unified::Typecode::ORCHARD), data.to_vec()));
                }
                Uitem::Data(unified::Ivk::Sapling(data)) => {
                    #[cfg(feature = "sapling")]
                    {
                        sapling = Some(
                            Option::from(::sapling::zip32::IncomingViewingKey::from_bytes(data))
                                .ok_or(Typecode::SAPLING)?,
                        );
                    }
                    #[cfg(not(feature = "sapling"))]
                    unknown.push((u32::from(unified::Typecode::SAPLING), data.to_vec()));
                }
                Uitem::Data(unified::Ivk::P2pkh(data)) => {
                    #[cfg(feature = "transparent-inputs")]
                    {
                        transparent = Some(TransparentIvk::P2pkh(
                            crate::keys::transparent::ExternalIvk::deserialize(data)
                                .map_err(|_| Typecode::P2PKH)?,
                        ));
                    }
                    #[cfg(not(feature = "transparent-inputs"))]
                    unknown.push((u32::from(unified::Typecode::P2PKH), data.to_vec()));
                }
                Uitem::Data(unified::Ivk::P2sh(data)) => {
                    #[cfg(feature = "transparent-inputs")]
                    {
                        transparent = Some(TransparentIvk::P2sh(
                            P2shIncomingViewingKey::parse(data).map_err(|_| Typecode::P2SH)?,
                        ));
                    }
                    #[cfg(not(feature = "transparent-inputs"))]
                    unknown.push((u32::from(unified::Typecode::P2SH), data.to_vec()));
                }
                Uitem::Data(unified::Ivk::Zip273(receivers)) => {
                    zip273 = Some(receivers.clone());
                }
                Uitem::Data(unified::Ivk::Unknown { typecode, data }) => {
                    unknown.push((*typecode, data.clone()));
                }
                Uitem::Metadata(MetadataItem::ExpiryHeight(h)) => {
                    expiry_height = Some(consensus::BlockHeight::from_u32(*h));
                }
                Uitem::Metadata(MetadataItem::ExpiryTime(t)) => {
                    expiry_time = Some(*t);
                }
                Uitem::Metadata(MetadataItem::BirthdayHeight(h)) => {
                    birthday_height = Some(consensus::BlockHeight::from_u32(*h));
                }
                Uitem::Metadata(MetadataItem::Zip273IndexMapping(mapping)) => {
                    index_mapping = Some(mapping.clone());
                }
                Uitem::Metadata(MetadataItem::Unknown { typecode, data }) => {
                    unknown_metadata.push((*typecode, data.clone()));
                }
            }
        }

        let zip273 = zip273
            .map(|item| {
                let mapped = Mapped {
                    item,
                    index_mapping,
                };
                mapped.check().map(|()| mapped)
            })
            .transpose()
            .map_err(|_| Typecode::Metadata(MetadataTypecode::Zip273IndexMapping))?;

        Ok(Self {
            #[cfg(feature = "transparent-inputs")]
            transparent,
            #[cfg(feature = "sapling")]
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
            zip273,
            unknown,
            // A parsed key keeps every item that it cannot interpret in `unknown`, and so
            // describes itself completely.
            unconverted_typecodes: vec![],
            birthday_height,
            expiry_height,
            expiry_time,
            unknown_metadata,
            min_revision: uivk.revision(),
        })
    }

    /// Returns the [ZIP 316] string encoding of this `UnifiedIncomingViewingKey` for the
    /// given network at the given revision.
    ///
    /// Returns [`UnifiedEncodingError::NotRepresentable`] if this key has no encoding at
    /// `revision`: [`Revision::R0`] cannot encode expiry metadata, a P2SH viewing key
    /// item, or a key whose only data items are transparent.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn encode_revision<P: consensus::Parameters>(
        &self,
        params: &P,
        revision: Revision,
    ) -> Result<String, UnifiedEncodingError> {
        self.render(revision)
            .map(|uivk| uivk.encode(&params.network_type()))
    }

    /// Returns the [ZIP 316] string encoding of this `UnifiedIncomingViewingKey` for the
    /// given network at the most widely supported revision that can represent it:
    /// [`Revision::R0`] if possible and this key was not decoded from (or derived from a
    /// key decoded from) a [`Revision::R2`] encoding, and [`Revision::R2`] otherwise. Use
    /// [`encode_revision`](Self::encode_revision) to encode at a specific revision.
    ///
    /// Returns [`UnifiedEncodingError::NotRepresentable`] if this key has no encoding at
    /// either revision.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn encode<P: consensus::Parameters>(
        &self,
        params: &P,
    ) -> Result<String, UnifiedEncodingError> {
        if self.min_revision <= Revision::R0
            && let Ok(encoded) = self.encode_revision(params, Revision::R0)
        {
            return Ok(encoded);
        }
        self.encode_revision(params, Revision::R2)
    }

    /// Converts this unified incoming viewing key to a unified container at the given
    /// revision.
    fn render(&self, revision: Revision) -> Result<unified::Uivk, UnifiedEncodingError> {
        let data_items = core::iter::empty().chain(self.unknown.iter().map(|(typecode, data)| {
            unified::Ivk::Unknown {
                typecode: *typecode,
                data: data.clone(),
            }
        }));
        #[cfg(feature = "orchard")]
        let data_items = data_items.chain(
            self.orchard
                .as_ref()
                .map(|ivk| ivk.to_bytes())
                .map(unified::Ivk::Orchard),
        );
        #[cfg(feature = "sapling")]
        let data_items = data_items.chain(
            self.sapling
                .as_ref()
                .map(|divk| divk.to_bytes())
                .map(unified::Ivk::Sapling),
        );
        #[cfg(feature = "transparent-inputs")]
        let data_items = data_items.chain(self.transparent.as_ref().map(|t| match t {
            TransparentIvk::P2pkh(k) => {
                unified::Ivk::P2pkh(k.serialize().try_into().expect("key is 65 bytes"))
            }
            TransparentIvk::P2sh(p) => unified::Ivk::P2sh(p.to_bytes()),
        }));
        let data_items = data_items.chain(self.zip273().cloned().map(unified::Ivk::Zip273));

        let meta_items = core::iter::empty()
            .chain(self.unknown_metadata.iter().map(|(typecode, data)| {
                unified::MetadataItem::Unknown {
                    typecode: *typecode,
                    data: data.clone(),
                }
            }))
            .chain(
                self.expiry_height
                    .map(|h| unified::MetadataItem::ExpiryHeight(u32::from(h))),
            )
            .chain(self.expiry_time.map(unified::MetadataItem::ExpiryTime))
            .chain(
                self.birthday_height
                    .map(|h| unified::MetadataItem::BirthdayHeight(u32::from(h))),
            )
            .chain(
                self.zip273_index_mapping()
                    .cloned()
                    .map(unified::MetadataItem::Zip273IndexMapping),
            );

        unified::Uivk::try_from_items(
            revision,
            data_items
                .map(Uitem::Data)
                .chain(meta_items.map(Uitem::Metadata))
                .collect(),
        )
        .map_err(|cause| UnifiedEncodingError::NotRepresentable { revision, cause })
    }

    /// Returns whether this uivk has a transparent key item.
    ///
    /// This method is available irrespective of whether the `transparent-inputs` feature flag is enabled.
    pub fn has_transparent(&self) -> bool {
        #[cfg(not(feature = "transparent-inputs"))]
        return false;
        #[cfg(feature = "transparent-inputs")]
        return self.transparent.is_some();
    }

    /// Returns the transparent external IVK, if present.
    #[cfg(feature = "transparent-inputs")]
    #[deprecated(note = "Use `UnifiedIncomingViewingKey::p2pkh` instead.")]
    pub fn transparent(&self) -> Option<&crate::keys::transparent::ExternalIvk> {
        self.p2pkh()
    }

    /// Returns the transparent external IVK, if present.
    ///
    /// Returns `None` if the key has no transparent component, or carries a P2SH viewing
    /// key item instead; the two are mutually exclusive.
    #[cfg(feature = "transparent-inputs")]
    pub fn p2pkh(&self) -> Option<&crate::keys::transparent::ExternalIvk> {
        match self.transparent.as_ref() {
            Some(TransparentIvk::P2pkh(k)) => Some(k),
            Some(TransparentIvk::P2sh(_)) | None => None,
        }
    }

    /// Returns the P2SH viewing key item of this key, if present.
    ///
    /// Returns `None` if the key has no transparent component, or carries a P2PKH
    /// viewing key instead; the two are mutually exclusive.
    #[cfg(feature = "transparent-inputs")]
    pub fn p2sh(&self) -> Option<&P2shIncomingViewingKey> {
        match self.transparent.as_ref() {
            Some(TransparentIvk::P2sh(p)) => Some(p),
            Some(TransparentIvk::P2pkh(_)) | None => None,
        }
    }

    /// Returns whether this uivk has a Sapling key item.
    ///
    /// This method is available irrespective of whether the `sapling` feature flag is enabled.
    pub fn has_sapling(&self) -> bool {
        #[cfg(not(feature = "sapling"))]
        return false;
        #[cfg(feature = "sapling")]
        return self.sapling.is_some();
    }

    /// Returns the Sapling IVK, if present.
    #[cfg(feature = "sapling")]
    pub fn sapling(&self) -> &Option<::sapling::zip32::IncomingViewingKey> {
        &self.sapling
    }

    /// Returns whether this uivk has an Orchard key item.
    ///
    /// This method is available irrespective of whether the `orchard` feature flag is enabled.
    pub fn has_orchard(&self) -> bool {
        #[cfg(not(feature = "orchard"))]
        return false;
        #[cfg(feature = "orchard")]
        return self.orchard.is_some();
    }

    /// Returns the Orchard IVK, if present.
    #[cfg(feature = "orchard")]
    pub fn orchard(&self) -> &Option<orchard::keys::IncomingViewingKey> {
        &self.orchard
    }

    /// Returns whether this key has a list of post-quantum P2SH receivers.
    pub fn has_zip273(&self) -> bool {
        self.zip273.is_some()
    }

    /// Returns the list of post-quantum P2SH receivers of this key, if present.
    pub fn zip273(&self) -> Option<&unified::Zip273Receivers> {
        self.zip273.as_ref().map(|mapped| &mapped.item)
    }

    /// Returns the index mapping of the post-quantum P2SH receivers of this key, if present.
    ///
    /// If [`Self::has_zip273`] returns `true` and this method returns `None`, the holder of the
    /// key may issue an address for every receiver of the list, at the diversifier index equal to
    /// the position of the receiver.
    pub fn zip273_index_mapping(&self) -> Option<&unified::Zip273IndexMapping> {
        self.zip273.as_ref()?.index_mapping.as_ref()
    }

    /// Returns the post-quantum P2SH receiver that the holder of this key may put in an address at
    /// the diversifier index `j`, or `None` if this key authorizes no such address.
    pub fn zip273_receiver_at(&self, j: DiversifierIndex) -> Option<unified::Zip273Receiver> {
        let index = u32::try_from(j).ok().and_then(PqKeyIndex::from_u32)?;
        self.zip273.as_ref()?.receiver_at(index)
    }

    /// Returns the post-quantum P2SH receivers of this key with the authorized addresses, or
    /// `None` if this key has no list of such receivers. An incoming viewing key does not show the
    /// child numbers of its receivers, so the set holds no known child number.
    pub fn zip273_receiver_set(&self) -> Option<zip273::ReceiverSet> {
        self.zip273.as_ref().map(|mapped| mapped.receiver_set())
    }

    /// Returns whether this key derives every address at a transparent child index.
    ///
    /// That holds exactly when the key has a transparent item and no Sapling item, no Orchard
    /// item, no post-quantum P2SH list, and no data item that this build cannot interpret,
    /// since such an item might be a shielded one. For such a key,
    /// [`Self::to_receiver_requirements`] returns [`ReceiverRequirements::TRANSPARENT_ONLY`].
    pub fn is_transparent_only(&self) -> bool {
        self.has_transparent()
            && !self.has_sapling()
            && !self.has_orchard()
            && !self.has_zip273()
            && !self.has_uninterpretable_data_item()
    }

    /// Returns whether this key derives an address that satisfies `requirements` at a
    /// transparent child index: the requirements require a transparent receiver, or allow one
    /// and this key [is transparent-only](Self::is_transparent_only).
    pub fn derives_at_transparent_index(&self, requirements: &ReceiverRequirements) -> bool {
        match requirements.p2pkh() {
            ReceiverRequirement::Require => true,
            ReceiverRequirement::Allow => self.is_transparent_only(),
            ReceiverRequirement::Omit => false,
        }
    }

    /// Returns the [ZIP 316] birthday height of this key: the height of the first block
    /// that a user of this key should scan in order to detect funds. Returns `None` if the
    /// key does not record one.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn birthday_height(&self) -> Option<consensus::BlockHeight> {
        self.birthday_height
    }

    /// Returns this key with its [ZIP 316] birthday height set to `birthday_height`, or
    /// with no birthday height if `birthday_height` is `None`. The birthday height is the
    /// height of the first block that a user of this key should scan in order to detect
    /// funds. Unified addresses derived from this key never hold it.
    ///
    /// # Errors
    ///
    /// Returns [`BirthdayHeightError::AfterExpiry`] if `birthday_height` is greater than
    /// the expiry height of this key.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn with_birthday_height(
        self,
        birthday_height: Option<consensus::BlockHeight>,
    ) -> Result<Self, BirthdayHeightError> {
        match (birthday_height, self.expiry_height) {
            (Some(birthday_height), Some(expiry_height)) if birthday_height > expiry_height => {
                Err(BirthdayHeightError::AfterExpiry {
                    birthday_height,
                    expiry_height,
                })
            }
            _ => Ok(Self {
                birthday_height,
                ..self
            }),
        }
    }

    /// Returns the expiry height metadata for this key, if present.
    pub fn expiry_height(&self) -> Option<consensus::BlockHeight> {
        self.expiry_height
    }

    /// Returns the expiry time metadata for this key, if present.
    pub fn expiry_time(&self) -> Option<u64> {
        self.expiry_time
    }

    /// Returns `true` if this UIVK subsumes `other`: every IVK item present in `other`
    /// has a matching item in `self`. This key may have additional items representing
    /// capabilities not present in `other`.
    ///
    /// For unknown items, exact equality of (typecode, data) is required. Future
    /// revisions may apply more specific semantics for known metadata typecodes.
    ///
    /// A list of post-quantum P2SH receivers in `self` matches the list in `other` if it holds
    /// every receiver of the list in `other`, and if `self` authorizes every address that `other`
    /// authorizes. The order of the receivers does not matter. If neither key has an index
    /// mapping, the list in `other` is then a prefix of the list in `self`.
    pub fn subsumes(&self, other: &UnifiedIncomingViewingKey) -> bool {
        #[cfg(feature = "orchard")]
        match (other.orchard(), &self.orchard) {
            (Some(e), Some(n)) if e != n => {
                return false;
            }
            (Some(_), None) => return false,
            _ => {}
        }

        #[cfg(feature = "sapling")]
        match (other.sapling(), &self.sapling) {
            (Some(e), Some(n)) if e != n => {
                return false;
            }
            (Some(_), None) => return false,
            _ => {}
        }

        #[cfg(feature = "transparent-inputs")]
        match (&other.transparent, &self.transparent) {
            (Some(e), Some(n)) if e != n => {
                return false;
            }
            (Some(_), None) => return false,
            _ => {}
        }

        match (&other.zip273, &self.zip273) {
            (Some(e), Some(n)) if !n.receiver_set().subsumes(&e.receiver_set()) => {
                return false;
            }
            (Some(_), None) => return false,
            _ => {}
        }

        // Every unknown item in `other` must have an identical entry in `self`.
        for item in &other.unknown {
            if !self.unknown.contains(item) {
                return false;
            }
        }

        true
    }

    /// Attempts to derive the Unified Address for the given diversifier index and receiver types.
    ///
    /// Returns an error if the this key does not produce a valid receiver for a required receiver
    /// type at the given diversifier index.
    ///
    /// For a request that requires or allows a post-quantum P2SH receiver, the address at index
    /// `j` holds the receiver that [`Self::zip273_receiver_at`] returns. If this key has a list of
    /// such receivers, but authorizes none at `j`, a request that requires the receiver fails with
    /// [`AddressGenerationError::Zip273IndexNotAuthorized`], and a request that allows it omits
    /// it. If this key has no list, a request that requires the receiver fails with
    /// [`AddressGenerationError::NoSatisfiableReceiver`].
    ///
    /// If this key has a list of post-quantum P2SH receivers, an address holds a legacy
    /// transparent receiver only if the request requires one. A request that only allows the
    /// legacy receiver omits it.
    pub fn address(
        &self,
        _j: DiversifierIndex,
        request: UnifiedAddressRequest,
    ) -> Result<UnifiedAddress, AddressGenerationError> {
        let request = self
            .receiver_requirements(request)
            .map_err(|_| AddressGenerationError::NoSatisfiableReceiver)?;

        // If we need to generate a transparent receiver, check that the user has not
        // specified an invalid transparent child index, from which we can never search to
        // find a valid index.
        #[cfg(feature = "transparent-inputs")]
        if request.p2pkh == ReceiverRequirement::Require
            && self.transparent.is_some()
            && to_transparent_child_index(_j).is_none()
        {
            return Err(AddressGenerationError::InvalidTransparentChildIndex(_j));
        }

        #[cfg(feature = "orchard")]
        let mut orchard = None;
        if request.orchard != Omit {
            #[cfg(not(feature = "orchard"))]
            if request.orchard == Require {
                return Err(AddressGenerationError::ReceiverTypeNotSupported(
                    Typecode::ORCHARD,
                ));
            }

            #[cfg(feature = "orchard")]
            if let Some(oivk) = &self.orchard {
                let orchard_j = orchard::keys::DiversifierIndex::from(*_j.as_bytes());
                orchard = Some(oivk.address_at(orchard_j))
            } else if request.orchard == Require {
                return Err(AddressGenerationError::KeyNotAvailable(Typecode::ORCHARD));
            }
        }

        #[cfg(feature = "sapling")]
        let mut sapling = None;
        if request.sapling != Omit {
            #[cfg(not(feature = "sapling"))]
            if request.sapling == Require {
                return Err(AddressGenerationError::ReceiverTypeNotSupported(
                    Typecode::SAPLING,
                ));
            }

            #[cfg(feature = "sapling")]
            if let Some(divk) = &self.sapling {
                // If a Sapling receiver type is requested, we must be able to construct an
                // address; if we're unable to do so, then no Unified Address exists at this
                // diversifier and we use `?` to early-return from this method.
                sapling = match (request.sapling, divk.address_at(_j)) {
                    (Require | Allow, Some(addr)) => Ok(Some(addr)),
                    (Require, None) => {
                        Err(AddressGenerationError::InvalidSaplingDiversifierIndex(_j))
                    }
                    _ => Ok(None),
                }?;
            } else if request.sapling == Require {
                return Err(AddressGenerationError::KeyNotAvailable(Typecode::SAPLING));
            }
        }

        #[cfg(feature = "transparent-inputs")]
        let mut transparent = None;
        if request.p2pkh != Omit {
            #[cfg(not(feature = "transparent-inputs"))]
            if request.p2pkh == Require {
                return Err(AddressGenerationError::ReceiverTypeNotSupported(
                    Typecode::P2PKH,
                ));
            }

            #[cfg(feature = "transparent-inputs")]
            if let Some(tivk) = self.transparent.as_ref() {
                // If a transparent receiver type is requested, we must be able to construct an
                // address; if we're unable to do so, then no Unified Address exists at this
                // diversifier.
                let j = to_transparent_child_index(_j);
                let derived = match tivk {
                    TransparentIvk::P2pkh(k) => j.and_then(|j| k.derive_address(j).ok()),
                    TransparentIvk::P2sh(p) => j.map(|j| p.derive_address(j).0),
                };

                transparent = match (request.p2pkh, derived) {
                    (Require | Allow, Some(addr)) => Ok(Some(addr)),
                    (Require, None) => {
                        Err(AddressGenerationError::InvalidTransparentChildIndex(_j))
                    }
                    _ => Ok(None),
                }?;
            } else if request.p2pkh == Require {
                return Err(AddressGenerationError::KeyNotAvailable(Typecode::P2PKH));
            }
        }
        #[cfg(not(feature = "transparent-inputs"))]
        let transparent = None;

        if request.zip273 != Omit {
            if request.zip273 == Require && !self.has_zip273() {
                return Err(AddressGenerationError::KeyNotAvailable(Typecode::ZIP273));
            }
            let entry = self.zip273_receiver_at(_j);
            match (request.zip273, entry) {
                // Every `ReceiverRequirements` value that permits a post-quantum P2SH
                // receiver omits the Sapling and the P2PKH receiver, so `sapling` and
                // `transparent` are `None` here.
                (_, Some(zip273)) => {
                    return Ok(UnifiedAddress::from_zip273_receiver(
                        #[cfg(feature = "orchard")]
                        orchard,
                        zip273,
                        self.expiry_height,
                        self.expiry_time,
                    ));
                }
                (Require, None) => {
                    return Err(AddressGenerationError::Zip273IndexNotAuthorized(_j));
                }
                _ => {}
            }
        }

        UnifiedAddress::from_receivers(
            #[cfg(feature = "orchard")]
            orchard,
            #[cfg(feature = "sapling")]
            sapling,
            transparent,
            self.expiry_height,
            self.expiry_time,
        )
        .ok_or(AddressGenerationError::NoSatisfiableReceiver)
    }

    /// Searches the diversifier space starting at diversifier index `j` for one which will produce
    /// a valid address that conforms to the provided request, and returns that Unified Address
    /// along with the index at which the valid diversifier was found.
    ///
    /// Returns an `Err(AddressGenerationError)` if no valid diversifier exists or if the features
    /// required to satisfy the unified address request are not enabled.
    ///
    /// If this key has a list of post-quantum P2SH receivers, the search does not continue past an
    /// index at which the key authorizes none: a request that requires such a receiver at that
    /// index fails with [`AddressGenerationError::Zip273IndexNotAuthorized`]. If this key has no
    /// list, such a request fails with [`AddressGenerationError::NoSatisfiableReceiver`].
    #[allow(unused_mut)]
    pub fn find_address(
        &self,
        mut j: DiversifierIndex,
        request: UnifiedAddressRequest,
    ) -> Result<(UnifiedAddress, DiversifierIndex), AddressGenerationError> {
        // Only a Sapling receiver can reject a diversifier index, so only that configuration
        // has to search.
        #[cfg(feature = "sapling")]
        loop {
            match self.address(j, request) {
                Ok(ua) => return Ok((ua, j)),
                Err(AddressGenerationError::InvalidSaplingDiversifierIndex(_)) => {
                    if j.increment().is_err() {
                        return Err(AddressGenerationError::DiversifierSpaceExhausted);
                    }
                }
                Err(other) => return Err(other),
            }
        }

        #[cfg(not(feature = "sapling"))]
        self.address(j, request).map(|ua| (ua, j))
    }

    /// Returns whether this key authorizes its holder to issue an address with a post-quantum P2SH
    /// receiver at one or more diversifier indices.
    fn authorizes_zip273_address(&self) -> bool {
        self.zip273
            .as_ref()
            .is_some_and(Mapped::authorizes_an_address)
    }

    /// Returns the smallest diversifier index that is valid for every item of this key.
    ///
    /// - **Preconditions:** None.
    /// - **Inputs:** None.
    /// - **Outputs:** The index. The index is 0 for a key that authorizes an address with a
    ///   post-quantum P2SH receiver, also if the key authorizes none at index 0. Only a Sapling item can make an index invalid, so the index is also 0 for a
    ///   key that has no Sapling item, and in a build without the `sapling` feature. Returns
    ///   [`AddressGenerationError::DiversifierSpaceExhausted`] if no index is valid.
    /// - **Side effects:** None.
    fn default_diversifier_index(&self) -> Result<DiversifierIndex, AddressGenerationError> {
        #[cfg(feature = "sapling")]
        if let (Some(ivk), false) = (&self.sapling, self.authorizes_zip273_address()) {
            return ivk
                .find_address(DiversifierIndex::new())
                .map(|(j, _)| j)
                .ok_or(AddressGenerationError::DiversifierSpaceExhausted);
        }

        Ok(DiversifierIndex::new())
    }

    /// Returns the default Unified Address of this key for the given request, and its diversifier
    /// index.
    ///
    /// - **Preconditions:** None.
    /// - **Inputs:** `request` selects the receivers. It also determines how this method chooses
    ///   the diversifier index:
    ///   - For [`UnifiedAddressRequest::AllAvailableKeys`], the index is the smallest index that is
    ///     valid for every item of this key, including a Sapling item whose receiver the epoch
    ///     omits. The index is therefore the same in every epoch. The index is 0 for a key that
    ///     authorizes an address with a post-quantum P2SH receiver, also if index 0 is not valid
    ///     for the Sapling item, because such an address has no Sapling receiver. In a build
    ///     without the `sapling` feature, this method cannot examine a Sapling item, and starts at index 0.
    ///   - For [`UnifiedAddressRequest::Custom`], the index is the smallest index that is valid for
    ///     the receivers that the request requires.
    /// - **Outputs:** The address and its diversifier index. Returns an error if this key does not
    ///   produce a valid receiver for a required receiver type at any diversifier index. Returns
    ///   [`AddressGenerationError::NoSatisfiableReceiver`] for an
    ///   [`UnifiedAddressRequest::AllAvailableKeys`] request if [`Epoch::has_unified_addresses`]
    ///   returns `false` for its epoch. Returns
    ///   [`AddressGenerationError::Zip273IndexNotAuthorized`] if the address requires a
    ///   post-quantum P2SH receiver, and this key authorizes such receivers but none at index 0.
    ///   Use [`Self::address`] to get the address at an index that the key authorizes.
    /// - **Side effects:** None.
    pub fn default_address(
        &self,
        request: UnifiedAddressRequest,
    ) -> Result<(UnifiedAddress, DiversifierIndex), AddressGenerationError> {
        let start = match request {
            UnifiedAddressRequest::AllAvailableKeys(_) => self.default_diversifier_index()?,
            UnifiedAddressRequest::Custom(_) => DiversifierIndex::new(),
        };
        self.find_address(start, request)
    }

    /// Returns the address of this key at a diversifier index, with the receivers that a new
    /// address has by default in the given epoch.
    ///
    /// - **Preconditions:** None.
    /// - **Inputs:**
    ///   - `j` is the diversifier index.
    ///   - `epoch` selects the receivers. If [`Epoch::has_unified_addresses`] returns `false`, the
    ///     result is a bare Sapling address, or a bare transparent address for a key that has only
    ///     a transparent item. Otherwise the result is a Unified Address.
    /// - **Outputs:** The address. Returns [`AddressGenerationError::NoSatisfiableReceiver`] if this
    ///   key has no default address in the epoch, and another error if a receiver that the address
    ///   requires is not valid at `j`.
    /// - **Side effects:** None.
    pub fn address_in_epoch(
        &self,
        j: DiversifierIndex,
        epoch: Epoch,
    ) -> Result<Address, AddressGenerationError> {
        if epoch.has_unified_addresses() {
            return self
                .address(j, UnifiedAddressRequest::AllAvailableKeys(epoch))
                .map(Address::from);
        }

        #[cfg(feature = "sapling")]
        if let Some(ivk) = &self.sapling {
            return ivk
                .address_at(j)
                .map(Address::from)
                .ok_or(AddressGenerationError::InvalidSaplingDiversifierIndex(j));
        }

        #[cfg(feature = "transparent-inputs")]
        if !self.has_orchard() && !self.has_zip273() && !self.has_uninterpretable_data_item() {
            return self
                .address(j, UnifiedAddressRequest::TRANSPARENT_ONLY)?
                .transparent()
                .and_then(|receiver| receiver.legacy().copied())
                .map(Address::from)
                .ok_or(AddressGenerationError::NoSatisfiableReceiver);
        }

        Err(AddressGenerationError::NoSatisfiableReceiver)
    }

    /// Returns the default address of this key at a block height, and its diversifier index.
    ///
    /// The diversifier index depends only on this key, and the receivers depend only on the epoch
    /// at the height. When the epoch changes, the default address gains or loses receivers, and
    /// its other receivers do not change. An observer can therefore link the default addresses of
    /// two epochs.
    ///
    /// - **Preconditions:** None.
    /// - **Inputs:**
    ///   - `params` gives the epoch at each height.
    ///   - `height` is the height at which the wallet gives out the address. Use the height of the
    ///     next block for an address that the wallet gives out now.
    /// - **Outputs:** The address, as [`Self::address_in_epoch`] defines it, and its diversifier
    ///   index. Returns [`AddressGenerationError::NoSatisfiableReceiver`] if `height` is below the
    ///   first epoch, or if this key has no default address in the epoch. Returns
    ///   [`AddressGenerationError::Zip273IndexNotAuthorized`] if the address requires a
    ///   post-quantum P2SH receiver, and this key authorizes such receivers but none at index 0.
    /// - **Side effects:** None.
    pub fn default_address_at_height<P: zip315::Parameters>(
        &self,
        params: &P,
        height: BlockHeight,
    ) -> Result<(Address, DiversifierIndex), AddressGenerationError> {
        let epoch = params
            .epoch(height)
            .ok_or(AddressGenerationError::NoSatisfiableReceiver)?;
        let j = self.default_diversifier_index()?;
        match self.address_in_epoch(j, epoch) {
            Ok(address) => Ok((address, j)),
            // A key that authorizes an address with a post-quantum P2SH receiver has default index
            // 0, at which its Sapling item can have no address.
            #[cfg(feature = "sapling")]
            Err(AddressGenerationError::InvalidSaplingDiversifierIndex(_)) => {
                Err(AddressGenerationError::NoSatisfiableReceiver)
            }
            Err(e) => Err(e),
        }
    }

    /// Attempts to recover a diversifier index for each of the receivers of the given
    /// [`UnifiedAddress`].
    ///
    /// Returns the empty set if no shielded receiver of `ua` can be attributed to this key.
    /// Transparent receivers are not considered here, as recovering a diversifier index from a
    /// transparent receiver alone is not possible without additional context.
    pub fn decrypt_diversifiers(&self, ua: &UnifiedAddress) -> BTreeSet<DiversifierIndex> {
        #[cfg(not(any(feature = "sapling", feature = "orchard")))]
        let _ = ua;

        #[cfg(not(feature = "sapling"))]
        let sapling_di: Option<DiversifierIndex> = None;

        #[cfg(feature = "sapling")]
        let sapling_di = ua
            .sapling()
            .zip(self.sapling().as_ref())
            .and_then(|(receiver, ivk)| ivk.decrypt_diversifier(receiver));

        #[cfg(not(feature = "orchard"))]
        let orchard_di: Option<DiversifierIndex> = None;

        #[cfg(feature = "orchard")]
        let orchard_di = ua
            .orchard()
            .zip(self.orchard().as_ref())
            .and_then(|(receiver, ivk)| ivk.diversifier_index(receiver));

        sapling_di.into_iter().chain(orchard_di).collect()
    }

    /// Convenience method for choosing a set of receiver requirements based upon the given unified
    /// address request and the available items of this key.
    ///
    /// Returns an error if the provided request cannot be satisfied in address generation using
    /// this key.
    pub fn receiver_requirements(
        &self,
        request: UnifiedAddressRequest,
    ) -> Result<ReceiverRequirements, AddressGenerationError> {
        match request {
            UnifiedAddressRequest::AllAvailableKeys(epoch) => self
                .to_receiver_requirements(epoch)
                .map_err(|_| AddressGenerationError::NoSatisfiableReceiver),
            UnifiedAddressRequest::Custom(req) => {
                if req.orchard() == Require && !self.has_orchard() {
                    return Err(AddressGenerationError::ReceiverTypeNotSupported(
                        Typecode::ORCHARD,
                    ));
                }

                if req.sapling() == Require && !self.has_sapling() {
                    return Err(AddressGenerationError::ReceiverTypeNotSupported(
                        Typecode::SAPLING,
                    ));
                }

                if req.p2pkh() == Require && !self.has_transparent() {
                    return Err(AddressGenerationError::ReceiverTypeNotSupported(
                        Typecode::P2PKH,
                    ));
                }

                if req.zip273() == Require && !self.has_zip273() {
                    return Err(AddressGenerationError::ReceiverTypeNotSupported(
                        Typecode::ZIP273,
                    ));
                }

                // ZIP 316 permits a legacy receiver from a key with a post-quantum P2SH item only
                // if the caller explicitly requests the legacy receiver.
                Ok(match req.p2pkh() {
                    Allow if self.has_zip273() => ReceiverRequirements { p2pkh: Omit, ..req },
                    _ => req,
                })
            }
        }
    }

    /// Returns whether this key has a data item that this build cannot interpret.
    ///
    /// An item of a pool whose feature is disabled and an item of a pool that postdates this
    /// crate are both uninterpretable, and either may be a shielded receiver.
    fn has_uninterpretable_data_item(&self) -> bool {
        !self.unknown.is_empty() || !self.unconverted_typecodes.is_empty()
    }

    /// Constructs the [`ReceiverRequirements`] that a new address has by default in the given
    /// [`Epoch`]. The result requires a receiver for each supported data item of this UIVK, with
    /// two exceptions: the Sapling item in some epochs, and a key with a list of post-quantum
    /// P2SH receivers.
    ///
    /// If [`Epoch::omits_sapling_receiver`] returns `true` for the epoch, and this key can derive
    /// an Orchard receiver, the result omits the Sapling receiver. If this key can derive no
    /// Orchard receiver, the result requires the Sapling receiver in every epoch, because the
    /// address would otherwise have no shielded receiver.
    ///
    /// For a key with such a list, the result requires a post-quantum P2SH receiver, and an
    /// Orchard receiver if the key has an Orchard item. The result omits the Sapling and
    /// legacy transparent receivers, because [ZIP 273] does not permit them beside a
    /// post-quantum P2SH receiver. To derive an address with a Sapling receiver from such a
    /// key, use a request that omits the post-quantum P2SH receiver, such as
    /// [`UnifiedAddressRequest::SHIELDED`].
    ///
    /// If the index mapping of such a key is empty, the key authorizes no address with a
    /// post-quantum P2SH receiver. The result then omits the post-quantum P2SH receiver, and
    /// applies the rules above to the Orchard and Sapling items. The result never requires a legacy
    /// transparent receiver for a key with a list of post-quantum P2SH receivers, because
    /// [ZIP 316] permits that receiver only if the caller explicitly requests it.
    ///
    /// A key that has nothing but a transparent item describes a transparent-only account, and
    /// yields [`ReceiverRequirements::TRANSPARENT_ONLY`]; addresses generated from it are
    /// representable as [ZIP 316] Revision 2 transparent-including (`tu`) unified addresses.
    ///
    /// Returns [`ReceiverRequirementError::NoUnifiedAddresses`] if
    /// [`Epoch::has_unified_addresses`] returns `false` for the epoch.
    ///
    /// Returns an error if this key has no item for which a receiver can be derived, and also
    /// if the only receiver it can derive is legacy transparent but the key has a data item
    /// that this build cannot interpret. For a key with a post-quantum P2SH list, this method
    /// ignores data items of unrecognized typecodes, as [ZIP 273] requires. It returns an error
    /// if such a key has an Orchard item and the `orchard` feature is disabled. It also returns an
    /// error if the index mapping of the list authorizes no address and this key has no other item
    /// for which a receiver can be derived. No other metadata item prevents address generation.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn to_receiver_requirements(
        &self,
        epoch: Epoch,
    ) -> Result<ReceiverRequirements, ReceiverRequirementError> {
        if !epoch.has_unified_addresses() {
            return Err(ReceiverRequirementError::NoUnifiedAddresses(epoch));
        }

        let orchard = if self.has_orchard() { Require } else { Omit };
        let epoch_omits_sapling = epoch.omits_sapling_receiver() && self.has_orchard();
        let sapling = if self.has_sapling() && !epoch_omits_sapling {
            Require
        } else {
            Omit
        };
        let p2pkh = if self.has_transparent() && !self.has_zip273() {
            Require
        } else {
            Omit
        };

        // ZIP 273 requires a wallet to ignore unrecognized items beside the list, and permits
        // only an Orchard receiver beside a post-quantum P2SH receiver. If the `orchard`
        // feature is disabled, an Orchard item must not silently become a request for a
        // post-quantum P2SH receiver alone.
        if self.authorizes_zip273_address() {
            let has_uninterpretable_orchard_item = self
                .unknown
                .iter()
                .map(|(typecode, _)| typecode)
                .chain(self.unconverted_typecodes.iter())
                .any(|typecode| matches!(Typecode::try_from(*typecode), Ok(Typecode::ORCHARD)));

            return if orchard == Omit && !has_uninterpretable_orchard_item {
                Ok(ReceiverRequirements::ZIP273_ONLY)
            } else {
                ReceiverRequirements::new(orchard, Omit, Omit)?.with_zip273(Require)
            };
        }

        match (orchard, sapling, p2pkh) {
            // Omitting the shielded receivers is the honest description of a key that has
            // nothing but a transparent item, so `ReceiverRequirements::new`'s
            // shielded-receiver requirement, which guards against callers discarding a key's
            // shielded capability, does not apply here.
            //
            // `TRANSPARENT_ONLY` silently omits receivers, so it is sound only for a key that
            // provably has nothing but transparent. A data item that this build cannot
            // interpret defeats that proof: the item may be a shielded receiver, and a
            // transparent-only address would discard the recipient's shielded receiving
            // capability. Fall through instead, and let the ordinary error surface.
            (Omit, Omit, Require) if !self.has_uninterpretable_data_item() => {
                Ok(ReceiverRequirements::TRANSPARENT_ONLY)
            }
            _ => ReceiverRequirements::new(orchard, sapling, p2pkh),
        }
    }

    /// Returns the default external transparent address using the transparent account pubkey.
    ///
    /// See [`ExternalIvk::default_address`] for more information.
    ///
    /// [`ExternalIvk::default_address`]: crate::keys::transparent::ExternalIvk::default_address
    #[cfg(all(
        feature = "transparent-inputs",
        any(test, feature = "test-dependencies")
    ))]
    pub fn default_transparent_address(
        &self,
    ) -> Option<(TransparentAddress, NonHardenedChildIndex)> {
        self.p2pkh().map(|k| k.default_address())
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::prelude::*;

    use super::{
        ReceiverRequirement::{Allow, Omit, Require},
        UnifiedAddressRequest, UnifiedSpendingKey,
    };
    use zcash_protocol::consensus::Network;
    use zip32::AccountId;

    /// Generates a [`UnifiedAddressRequest`] that allows a transparent receiver: Orchard and
    /// Sapling each allowed or omitted, at least one of them allowed, and P2PKH allowed or
    /// required; or [`UnifiedAddressRequest::TRANSPARENT_ONLY`], the one valid request that
    /// omits both shielded receivers.
    pub fn arb_transparent_allowing_request() -> impl Strategy<Value = UnifiedAddressRequest> {
        let allow_or_omit = || prop_oneof![Just(Allow), Just(Omit)];
        prop_oneof![
            4 => (allow_or_omit(), allow_or_omit(), prop_oneof![Just(Allow), Just(Require)])
                .prop_filter("a request allows a shielded receiver", |(orchard, sapling, _)| {
                    *orchard == Allow || *sapling == Allow
                })
                .prop_map(|(orchard, sapling, p2pkh)| {
                    UnifiedAddressRequest::unsafe_custom(orchard, sapling, p2pkh)
                }),
            1 => Just(UnifiedAddressRequest::TRANSPARENT_ONLY),
        ]
    }

    pub fn arb_unified_spending_key(params: Network) -> impl Strategy<Value = UnifiedSpendingKey> {
        prop::array::uniform32(prop::num::u8::ANY).prop_flat_map(move |seed| {
            prop::num::u32::ANY
                .prop_map(move |account| {
                    UnifiedSpendingKey::from_seed(
                        &params,
                        &seed,
                        AccountId::try_from(account & ((1 << 31) - 1)).unwrap(),
                    )
                })
                .prop_filter("seeds must generate valid USKs", |v| v.is_ok())
                .prop_map(|v| v.unwrap())
        })
    }

    /// Generates a [`UnifiedSpendingKey`] that holds a random non-empty subset of the
    /// protocol keys that the enabled features support.
    pub fn arb_partial_unified_spending_key(
        params: Network,
    ) -> impl Strategy<Value = UnifiedSpendingKey> {
        (
            arb_unified_spending_key(params),
            prop::bool::ANY,
            prop::bool::ANY,
            prop::bool::ANY,
        )
            .prop_filter_map(
                "the key must hold at least one component",
                |(usk, _keep_transparent, _keep_sapling, _keep_orchard)| {
                    UnifiedSpendingKey::from_parts(
                        #[cfg(feature = "transparent-inputs")]
                        usk.transparent().filter(|_| _keep_transparent).cloned(),
                        #[cfg(feature = "sapling")]
                        usk.sapling().filter(|_| _keep_sapling).cloned(),
                        #[cfg(feature = "orchard")]
                        usk.orchard().filter(|_| _keep_orchard).cloned(),
                    )
                    .ok()
                },
            )
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::proptest;
    use secp256k1::{PublicKey, SecretKey};
    use zcash_encoding::CompactSize;

    #[cfg(all(
        feature = "transparent-inputs",
        any(feature = "orchard", feature = "sapling")
    ))]
    use {
        super::ReceiverRequirement::*,
        crate::{address::Address, keys::UnifiedAddressRequest},
        zcash_address::test_vectors,
        zip32::DiversifierIndex,
    };

    #[cfg(feature = "transparent-inputs")]
    use {
        crate::{
            encoding::AddressCodec,
            keys::transparent::{AccountPrivKey, IncomingViewingKey, NonHardenedChildIndex},
        },
        alloc::{string::ToString, vec::Vec},
        zcash_address::unified::Revision,
        zcash_protocol::zip315::Epoch,
    };

    use zcash_protocol::consensus::MAIN_NETWORK;
    use zip32::AccountId;

    #[cfg(any(feature = "sapling", feature = "orchard"))]
    use super::{UnifiedFullViewingKey, UnifiedIncomingViewingKey};

    #[cfg(all(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    use {
        crate::{
            address::UnifiedAddress,
            encoding::{UnifiedDecodingError, UnifiedEncodingError},
        },
        assert_matches::assert_matches,
        zcash_address::unified::{self, Encoding},
        zcash_protocol::consensus::{NetworkType, TEST_NETWORK},
    };

    #[cfg(feature = "orchard")]
    use zip32::Scope;

    #[cfg(feature = "unstable")]
    use secrecy::ExposeSecret;

    #[cfg(all(feature = "zeroize", any(feature = "sapling", feature = "orchard")))]
    use zeroize::ZeroizeOnDrop;

    #[cfg(feature = "sapling")]
    use super::sapling;

    use super::{DerivationError, UnifiedSpendingKey};

    #[cfg(feature = "unstable")]
    use {
        super::{DecodingError, Era, testing::arb_partial_unified_spending_key},
        zcash_address::unified::Typecode,
        zcash_protocol::consensus::BranchId,
    };

    #[cfg(all(feature = "orchard", feature = "unstable"))]
    use subtle::ConstantTimeEq;

    #[cfg(feature = "transparent-inputs")]
    use crate::address::TransparentReceiver;

    #[cfg(feature = "transparent-inputs")]
    fn seed() -> Vec<u8> {
        let seed_hex = "6ef5f84def6f4b9d38f466586a8380a38593bd47c8cda77f091856176da47f26b5bd1c8d097486e5635df5a66e820d28e1d73346f499801c86228d43f390304f";
        hex::decode(seed_hex).unwrap()
    }

    #[test]
    #[should_panic]
    #[cfg(feature = "sapling")]
    fn spending_key_panics_on_short_seed() {
        let _ = sapling::spending_key(&[0; 31][..], 0, AccountId::ZERO);
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn pk_to_taddr() {
        let taddr = AccountPrivKey::from_seed(&MAIN_NETWORK, &seed(), AccountId::ZERO)
            .unwrap()
            .to_account_pubkey()
            .derive_external_ivk()
            .unwrap()
            .derive_address(NonHardenedChildIndex::ZERO)
            .unwrap()
            .encode(&MAIN_NETWORK);
        assert_eq!(taddr, "t1PKtYdJJHhc3Pxowmznkg7vdTwnhEsCvR4".to_string());
    }

    #[test]
    #[cfg(all(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    fn viewing_key_decode_reports_structured_errors() {
        use super::test_vectors::unified_viewing_keys_r2::TEST_VECTORS;

        let tv = &TEST_VECTORS[0];
        let mismatch = Err(UnifiedDecodingError::NetworkMismatch {
            expected: NetworkType::Test,
            actual: NetworkType::Main,
        });
        assert_eq!(
            UnifiedFullViewingKey::decode(&TEST_NETWORK, tv.unified_fvk).map(|_| ()),
            mismatch
        );
        assert_eq!(
            UnifiedIncomingViewingKey::decode(&TEST_NETWORK, tv.unified_ivk).map(|_| ()),
            mismatch
        );

        assert_matches!(
            UnifiedFullViewingKey::decode(&MAIN_NETWORK, "not a key"),
            Err(UnifiedDecodingError::Parse(_))
        );
        assert_matches!(
            UnifiedIncomingViewingKey::decode(&MAIN_NETWORK, "not a key"),
            Err(UnifiedDecodingError::Parse(_))
        );
    }

    /// Re-encoding a key at another revision yields an equivalent key, and a key that lacks
    /// one of another key's items is not equivalent to it.
    #[test]
    #[cfg(all(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    fn ufvk_equivalence_is_mutual_subsumption() {
        let usk = UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &[0; 32], AccountId::ZERO)
            .expect("the seed yields a valid spending key");
        let ufvk = usk.to_unified_full_viewing_key();

        for revision in [Revision::R0, Revision::R2] {
            let reencoded = ufvk.encode_revision(&MAIN_NETWORK, revision).unwrap();
            let decoded = UnifiedFullViewingKey::decode(&MAIN_NETWORK, &reencoded).unwrap();
            assert!(decoded.is_equivalent_to(&ufvk));
            assert!(ufvk.is_equivalent_to(&decoded));
        }

        let sapling_only = UnifiedFullViewingKey::new(None, ufvk.sapling().cloned(), None).unwrap();
        assert!(ufvk.subsumes_ufvk(&sapling_only));
        assert!(!ufvk.is_equivalent_to(&sapling_only));
        assert!(!sapling_only.is_equivalent_to(&ufvk));
    }

    /// A viewing key has a Revision 0 encoding exactly when it has a shielded item and no
    /// item that Revision 0 does not define (expiry metadata or a P2SH viewing key item).
    /// A key decoded from Revision 2 preserves Revision 2 on default `encode`; a key
    /// decoded from the Revision 0 encoding uses Revision 0 on default `encode`.
    #[test]
    #[cfg(all(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    fn viewing_keys_encode_at_r0_iff_representable() {
        use super::test_vectors::unified_viewing_keys_r2::TEST_VECTORS;

        let mut representable = 0;
        let mut unrepresentable = 0;
        for tv in TEST_VECTORS {
            let r0_representable = tv.expiry_height.is_none()
                && tv.expiry_time.is_none()
                && tv.p2sh_fvk_bytes.is_none()
                && (tv.sapling_fvk_bytes.is_some() || tv.orchard_fvk_bytes.is_some());

            let ufvk = UnifiedFullViewingKey::decode(&MAIN_NETWORK, tv.unified_fvk).unwrap();
            let uivk = UnifiedIncomingViewingKey::decode(&MAIN_NETWORK, tv.unified_ivk).unwrap();
            let ufvk_r0 = ufvk.encode_revision(&MAIN_NETWORK, Revision::R0);
            let uivk_r0 = uivk.encode_revision(&MAIN_NETWORK, Revision::R0);
            let ufvk_compatible = ufvk.encode(&MAIN_NETWORK).unwrap();
            let uivk_compatible = uivk.encode(&MAIN_NETWORK).unwrap();

            // Keys decoded from Revision 2 never downgrade to Revision 0 on default `encode`.
            assert_eq!(ufvk_compatible, tv.unified_fvk);
            assert_eq!(uivk_compatible, tv.unified_ivk);

            if r0_representable {
                representable += 1;

                let ufvk_r0 = ufvk_r0.unwrap();
                assert!(
                    ufvk_r0
                        .starts_with(zcash_address::constants::hrp_unified_fvk(NetworkType::Main))
                );
                let decoded_ufvk_r0 =
                    UnifiedFullViewingKey::decode(&MAIN_NETWORK, &ufvk_r0).unwrap();
                assert_eq!(
                    decoded_ufvk_r0.encode(&MAIN_NETWORK).as_deref(),
                    Ok(ufvk_r0.as_str()),
                );
                assert_eq!(
                    decoded_ufvk_r0
                        .encode_revision(&MAIN_NETWORK, Revision::R2)
                        .as_deref(),
                    Ok(tv.unified_fvk),
                );

                let uivk_r0 = uivk_r0.unwrap();
                assert!(
                    uivk_r0
                        .starts_with(zcash_address::constants::hrp_unified_ivk(NetworkType::Main))
                );
                let decoded_uivk_r0 =
                    UnifiedIncomingViewingKey::decode(&MAIN_NETWORK, &uivk_r0).unwrap();
                assert_eq!(
                    decoded_uivk_r0.encode(&MAIN_NETWORK).as_deref(),
                    Ok(uivk_r0.as_str()),
                );
                assert_eq!(
                    decoded_uivk_r0
                        .encode_revision(&MAIN_NETWORK, Revision::R2)
                        .as_deref(),
                    Ok(tv.unified_ivk),
                );
            } else {
                unrepresentable += 1;
                assert_matches!(
                    ufvk_r0,
                    Err(UnifiedEncodingError::NotRepresentable {
                        revision: Revision::R0,
                        ..
                    })
                );
                assert_matches!(
                    uivk_r0,
                    Err(UnifiedEncodingError::NotRepresentable {
                        revision: Revision::R0,
                        ..
                    })
                );
            }
        }
        assert!(representable > 0 && unrepresentable > 0);
    }

    /// Tests UFVK encoding round-trip and verification against R2 test vectors from
    /// https://github.com/zcash/zcash-test-vectors/blob/667c92954acd7defc6e60e25b022fedf8831dfb3/test-vectors/rust/unified_viewing_keys_r2.rs
    #[test]
    #[cfg(all(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    fn ufvk_round_trip() {
        use super::test_vectors::unified_viewing_keys_r2::TEST_VECTORS;

        for tv in TEST_VECTORS {
            let ufvk =
                UnifiedFullViewingKey::decode(&MAIN_NETWORK, tv.unified_fvk).unwrap_or_else(|e| {
                    panic!("Failed to decode UFVK for account {}: {e}", tv.account)
                });

            let reencoded = ufvk.encode_revision(&MAIN_NETWORK, Revision::R2);
            assert_eq!(
                reencoded.as_deref(),
                Ok(tv.unified_fvk),
                "UFVK round-trip failed for account {}",
                tv.account
            );

            assert_eq!(
                ufvk.expiry_height(),
                tv.expiry_height
                    .map(zcash_protocol::consensus::BlockHeight::from_u32),
                "expiry height mismatch for account {}",
                tv.account
            );
            assert_eq!(
                ufvk.expiry_time(),
                tv.expiry_time,
                "expiry time mismatch for account {}",
                tv.account
            );

            // Verify key data matches the test vector bytes.
            if let Some(ref expected) = tv.t_p2pkh_fvk_bytes {
                let actual = ufvk
                    .p2pkh()
                    .expect("transparent key present in test vector")
                    .serialize();
                assert_eq!(
                    &actual[..],
                    &expected[..],
                    "transparent FVK mismatch for account {}",
                    tv.account
                );
            }

            if let Some(ref expected) = tv.sapling_fvk_bytes {
                let actual = ufvk
                    .sapling()
                    .expect("sapling key present in test vector")
                    .to_bytes();
                assert_eq!(
                    &actual[..],
                    &expected[..],
                    "sapling FVK mismatch for account {}",
                    tv.account
                );
            }

            if let Some(ref expected) = tv.orchard_fvk_bytes {
                let actual = ufvk
                    .orchard()
                    .expect("orchard key present in test vector")
                    .to_bytes();
                assert_eq!(
                    &actual[..],
                    &expected[..],
                    "orchard FVK mismatch for account {}",
                    tv.account
                );
            }

            assert_eq!(
                ufvk.p2sh().map(|p| p.to_bytes()).as_deref(),
                tv.p2sh_fvk_bytes,
                "P2SH FVK item mismatch for account {}",
                tv.account
            );

            // The UIVK form of the P2SH item derived from the UFVK must match the
            // vector's UIVK item.
            let derived_uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
            assert_eq!(
                derived_uivk.p2sh().map(|p| p.to_bytes()).as_deref(),
                tv.p2sh_ivk_bytes,
                "derived P2SH IVK item mismatch for account {}",
                tv.account
            );
        }
    }

    #[test]
    #[cfg(all(
        feature = "transparent-inputs",
        any(feature = "orchard", feature = "sapling")
    ))]
    fn ufvk_derivation() {
        for tv in test_vectors::UNIFIED {
            let usk = UnifiedSpendingKey::from_seed(
                &MAIN_NETWORK,
                &tv.root_seed,
                AccountId::try_from(tv.account).unwrap(),
            )
            .expect("seed produced a valid unified spending key");

            let d_idx = DiversifierIndex::from(tv.diversifier_index);
            let ufvk = usk.to_unified_full_viewing_key();

            // The test vectors contain some diversifier indices that do not generate
            // valid Sapling addresses, so skip those.
            #[cfg(feature = "sapling")]
            if ufvk.sapling().unwrap().address(d_idx).is_none() {
                continue;
            }

            let ua = ufvk
                .address(
                    d_idx,
                    UnifiedAddressRequest::unsafe_custom(Omit, Require, Require),
                )
                .unwrap_or_else(|err| {
                    panic!(
                        "unified address generation failed for account {}: {:?}",
                        tv.account, err
                    )
                });

            match Address::decode(&MAIN_NETWORK, tv.unified_addr) {
                Some(Address::Unified(tvua)) => {
                    // We always derive transparent and Sapling receivers, but not
                    // every value in the test vectors has these present.
                    if tvua.has_transparent() {
                        assert_eq!(tvua.transparent(), ua.transparent());
                    }
                    #[cfg(feature = "sapling")]
                    if tvua.has_sapling() {
                        assert_eq!(tvua.sapling(), ua.sapling());
                    }
                }
                _other => {
                    panic!(
                        "{} did not decode to a valid unified address",
                        tv.unified_addr
                    );
                }
            }
        }
    }

    /// Tests UIVK encoding round-trip and verification against R2 test vectors from
    /// https://github.com/zcash/zcash-test-vectors/blob/667c92954acd7defc6e60e25b022fedf8831dfb3/test-vectors/rust/unified_viewing_keys_r2.rs
    #[test]
    #[cfg(all(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    fn uivk_round_trip() {
        use super::test_vectors::unified_viewing_keys_r2::TEST_VECTORS;
        use zcash_protocol::consensus::NetworkType;

        for tv in TEST_VECTORS {
            let decoded = UnifiedIncomingViewingKey::from_container(
                &unified::Uivk::decode(tv.unified_ivk).unwrap().2,
            )
            .unwrap_or_else(|e| panic!("Failed to decode UIVK for account {}: {e:?}", tv.account));

            let reencoded = decoded
                .render(Revision::R2)
                .map(|uivk| uivk.encode(&NetworkType::Main));
            assert_eq!(
                reencoded.as_deref(),
                Ok(tv.unified_ivk),
                "UIVK round-trip failed for account {}",
                tv.account
            );

            // ZIP 316 requires the source UFVK's expiry metadata to be retained
            // unmodified in the derived UIVK.
            assert_eq!(
                decoded.expiry_height(),
                tv.expiry_height
                    .map(zcash_protocol::consensus::BlockHeight::from_u32),
                "expiry height mismatch for account {}",
                tv.account
            );
            assert_eq!(
                decoded.expiry_time(),
                tv.expiry_time,
                "expiry time mismatch for account {}",
                tv.account
            );

            // The Unified Address derived from the decoded UIVK must match the vector,
            // including the P2SH receiver obtained by evaluating a P2SH viewing key
            // item's wallet policy.
            let ua = decoded
                .address(
                    DiversifierIndex::from(tv.diversifier_index),
                    UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
                )
                .unwrap_or_else(|e| {
                    panic!("UA derivation failed for account {}: {e:?}", tv.account)
                });
            assert_eq!(
                ua.encode_revision(&MAIN_NETWORK, Revision::R2).as_deref(),
                Ok(tv.derived_ua),
                "derived UA mismatch for account {}",
                tv.account
            );

            // Verify key data matches the test vector bytes.
            if let Some(ref expected) = tv.t_p2pkh_ivk_bytes {
                let actual = decoded
                    .p2pkh()
                    .expect("transparent key present in test vector")
                    .serialize();
                assert_eq!(
                    &actual[..],
                    &expected[..],
                    "transparent IVK mismatch for account {}",
                    tv.account
                );
            }

            if let Some(ref expected) = tv.sapling_ivk_bytes {
                let actual = decoded
                    .sapling
                    .as_ref()
                    .expect("sapling key present in test vector")
                    .to_bytes();
                assert_eq!(
                    &actual[..],
                    &expected[..],
                    "sapling IVK mismatch for account {}",
                    tv.account
                );
            }

            if let Some(ref expected) = tv.orchard_ivk_bytes {
                let actual = decoded
                    .orchard
                    .as_ref()
                    .expect("orchard key present in test vector")
                    .to_bytes();
                assert_eq!(
                    &actual[..],
                    &expected[..],
                    "orchard IVK mismatch for account {}",
                    tv.account
                );
            }

            assert_eq!(
                decoded.p2sh().map(|p| p.to_bytes()).as_deref(),
                tv.p2sh_ivk_bytes,
                "P2SH IVK item mismatch for account {}",
                tv.account
            );
        }
    }

    #[test]
    #[cfg(all(
        feature = "transparent-inputs",
        any(feature = "orchard", feature = "sapling")
    ))]
    fn uivk_derivation() {
        for tv in test_vectors::UNIFIED {
            let usk = UnifiedSpendingKey::from_seed(
                &MAIN_NETWORK,
                &tv.root_seed,
                AccountId::try_from(tv.account).unwrap(),
            )
            .expect("seed produced a valid unified spending key");

            let d_idx = DiversifierIndex::from(tv.diversifier_index);
            let uivk = usk
                .to_unified_full_viewing_key()
                .to_unified_incoming_viewing_key()
                .unwrap();

            // The test vectors contain some diversifier indices that do not generate
            // valid Sapling addresses, so skip those.
            #[cfg(feature = "sapling")]
            if uivk.sapling().as_ref().unwrap().address_at(d_idx).is_none() {
                continue;
            }

            let ua = uivk
                .address(
                    d_idx,
                    UnifiedAddressRequest::unsafe_custom(Omit, Require, Require),
                )
                .unwrap_or_else(|err| {
                    panic!(
                        "unified address generation failed for account {}: {:?}",
                        tv.account, err
                    )
                });

            match Address::decode(&MAIN_NETWORK, tv.unified_addr) {
                Some(Address::Unified(tvua)) => {
                    // We always derive transparent and Sapling receivers, but not
                    // every value in the test vectors has these present.
                    if tvua.has_transparent() {
                        assert_eq!(tvua.transparent(), ua.transparent());
                    }
                    #[cfg(feature = "sapling")]
                    if tvua.has_sapling() {
                        assert_eq!(tvua.sapling(), ua.sapling());
                    }
                }
                _other => {
                    panic!(
                        "{} did not decode to a valid unified address",
                        tv.unified_addr
                    );
                }
            }
        }
    }

    proptest! {
        #[test]
        #[cfg(feature = "unstable")]
        fn prop_usk_roundtrip(usk in arb_partial_unified_spending_key(zcash_protocol::consensus::Network::MainNetwork)) {
            let encoded = usk.to_bytes(Era::Orchard);
            let encoded = encoded.expose_secret();

            #[allow(clippy::let_and_return)]
            let encoded_len = {
                let len = 4;

                #[cfg(feature = "orchard")]
                let len = len + usk.orchard().map_or(0, |_| 2 + 32);

                #[cfg(feature = "sapling")]
                let len = len + usk.sapling().map_or(0, |_| 2 + 169);

                // Transparent part is an `xprv` transparent extended key deserialized
                // into bytes from Base58, minus the 4 prefix bytes.
                #[cfg(feature = "transparent-inputs")]
                let len = len + usk.transparent().map_or(0, |_| 2 + 74);

                #[allow(clippy::let_and_return)]
                len
            };
            assert_eq!(encoded.len(), encoded_len);

            let decoded = UnifiedSpendingKey::from_bytes(Era::Orchard, encoded);
            let decoded = decoded.unwrap_or_else(|e| panic!("Error decoding USK: {:?}", e));

            #[cfg(feature = "orchard")]
            match (decoded.orchard(), usk.orchard()) {
                (Some(d), Some(u)) => assert!(bool::from(d.ct_eq(u))),
                (None, None) => {}
                _ => panic!("Orchard component presence changed in round trip"),
            }

            #[cfg(feature = "sapling")]
            assert_eq!(decoded.sapling(), usk.sapling());

            #[cfg(feature = "transparent-inputs")]
            assert_eq!(
                decoded.transparent().map(|k| k.to_bytes()),
                usk.transparent().map(|k| k.to_bytes())
            );

            // The viewing key holds exactly the protocols that the spending key holds.
            let ufvk = usk.to_unified_full_viewing_key();
            #[cfg(feature = "orchard")]
            assert_eq!(ufvk.orchard().is_some(), usk.orchard().is_some());
            #[cfg(feature = "sapling")]
            assert_eq!(ufvk.sapling().is_some(), usk.sapling().is_some());
            #[cfg(feature = "transparent-inputs")]
            assert_eq!(ufvk.p2pkh().is_some(), usk.transparent().is_some());
        }
    }

    #[test]
    fn usk_from_parts_rejects_empty() {
        assert!(matches!(
            UnifiedSpendingKey::from_parts(
                #[cfg(feature = "transparent-inputs")]
                None,
                #[cfg(feature = "sapling")]
                None,
                #[cfg(feature = "orchard")]
                None,
            ),
            Err(DerivationError::Empty)
        ));
    }

    #[test]
    #[cfg(feature = "unstable")]
    fn usk_from_bytes_rejects_empty_encoding() {
        let encoded = u32::from(BranchId::Nu5).to_le_bytes();
        assert_eq!(
            UnifiedSpendingKey::from_bytes(Era::Orchard, &encoded).err(),
            Some(DecodingError::Empty)
        );
    }

    #[test]
    #[cfg(all(feature = "unstable", feature = "sapling"))]
    fn usk_from_bytes_rejects_duplicate_typecode() {
        let usk = UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &[0; 32], AccountId::ZERO).unwrap();
        let sapling_key_bytes = usk.sapling().unwrap().to_bytes();

        let mut encoded = u32::from(BranchId::Nu5).to_le_bytes().to_vec();
        for _ in 0..2 {
            CompactSize::write(&mut encoded, usize::try_from(Typecode::SAPLING).unwrap()).unwrap();
            CompactSize::write(&mut encoded, sapling_key_bytes.len()).unwrap();
            encoded.extend_from_slice(&sapling_key_bytes);
        }

        assert_eq!(
            UnifiedSpendingKey::from_bytes(Era::Orchard, &encoded).err(),
            Some(DecodingError::DuplicateTypecode(Typecode::SAPLING))
        );
    }

    #[test]
    #[cfg(all(
        feature = "sapling",
        feature = "orchard",
        feature = "transparent-inputs"
    ))]
    fn uivk_decrypt_diversifier_matches_own_ua_and_rejects_foreign() {
        let ufvk_a = UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &[1u8; 32], AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let ufvk_b = UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &[2u8; 32], AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();

        let (ua_a, mut di_a) = ufvk_a
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .unwrap();

        // The UIVK for A recovers the diversifier index used to derive A's own UA.
        let uivk_a = ufvk_a.to_unified_incoming_viewing_key().unwrap();
        let ua_a_dis = uivk_a.decrypt_diversifiers(&ua_a);
        assert_eq!(ua_a_dis.len(), 1);
        assert_eq!(ua_a_dis.first(), Some(di_a).as_ref());

        // The UIVK for B, which did not derive A's UA, returns None.
        let uivk_b = ufvk_b.to_unified_incoming_viewing_key().unwrap();
        assert_eq!(uivk_b.decrypt_diversifiers(&ua_a).len(), 0);

        // A frankenstein UA combining A's Sapling receiver with B's Orchard receiver is
        // attributed to A (matched via Sapling, tried first).
        let (ua_b, di_b) = ufvk_b
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .unwrap();
        let franken = UnifiedAddress::from_receivers(
            Some(*ua_b.orchard().unwrap()),
            Some(*ua_a.sapling().unwrap()),
            None,
            None,
            None,
        )
        .unwrap();

        let franken_dis_a = uivk_a.decrypt_diversifiers(&franken);
        assert_eq!(franken_dis_a.len(), 1);
        assert_eq!(franken_dis_a.first(), Some(di_a).as_ref());

        let franken_dis_b = uivk_b.decrypt_diversifiers(&franken);
        assert_eq!(franken_dis_b.len(), 1);
        assert_eq!(franken_dis_b.first(), Some(di_b).as_ref());

        di_a.increment()
            .expect("diversifier space is not exhausted");
        let (next_ua_a, _) = ufvk_a
            .find_address(di_a, UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .unwrap();
        let mixed_ua = UnifiedAddress::from_receivers(
            Some(*ua_a.orchard().unwrap()),
            Some(*next_ua_a.sapling().unwrap()),
            None,
            None,
            None,
        )
        .unwrap();
        let mixed_dis_a = uivk_a.decrypt_diversifiers(&mixed_ua);
        assert_eq!(mixed_dis_a.len(), 2);
    }

    /// A key with no shielded item describes a transparent-only account, and generates
    /// transparent-only ZIP 316 Revision 2 (`tu`) Unified Addresses.
    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn transparent_only_key_generates_tu_address() {
        use super::{
            ReceiverRequirement::{Omit, Require},
            UnifiedAddressRequest,
        };
        use crate::address::UnifiedAddress;

        let account_pubkey = AccountPrivKey::from_seed(&MAIN_NETWORK, &seed(), AccountId::ZERO)
            .unwrap()
            .to_account_pubkey();
        let ufvk = super::UnifiedFullViewingKey::new(
            Some(account_pubkey),
            #[cfg(feature = "sapling")]
            None,
            #[cfg(feature = "orchard")]
            None,
        )
        .unwrap();
        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();

        let requirements = uivk
            .to_receiver_requirements(Epoch::Zip252)
            .expect("a transparent item is a receiver requirement");
        assert_eq!(requirements.orchard(), Omit);
        assert_eq!(requirements.sapling(), Omit);
        assert_eq!(requirements.p2pkh(), Require);

        let (ufvk_addr, _) = ufvk
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .expect("a transparent-only key has a default address");
        let (uivk_addr, _) = uivk
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .expect("a transparent-only key has a default address");
        assert_eq!(ufvk_addr, uivk_addr);

        assert!(ufvk_addr.has_transparent());
        assert!(!ufvk_addr.has_sapling());
        assert!(!ufvk_addr.has_orchard());
        assert_eq!(
            ufvk_addr
                .transparent()
                .and_then(TransparentReceiver::legacy),
            ufvk.default_transparent_address()
                .map(|(addr, _)| addr)
                .as_ref()
        );

        // The address is encoded using the Revision 2 transparent-including HRP, and
        // round-trips through that encoding.
        let encoded = ufvk_addr
            .encode_revision(&MAIN_NETWORK, Revision::R2)
            .expect("every address has a Revision 2 encoding");
        assert!(
            encoded.starts_with(zcash_address::constants::hrp_unified_address_r2_ti(
                zcash_protocol::consensus::NetworkType::Main
            )),
            "{encoded} is not a transparent-including Revision 2 Unified Address",
        );
        assert_eq!(
            UnifiedAddress::decode(&MAIN_NETWORK, &encoded).as_ref(),
            Ok(&ufvk_addr)
        );
    }

    /// A key that has a transparent item and a data item that this build cannot interpret is
    /// not transparent-only: the uninterpretable item may be a shielded receiver, so no
    /// address can be generated for all of the key's items.
    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn key_with_uninterpretable_data_item_is_not_transparent_only() {
        use super::{
            AddressGenerationError,
            ReceiverRequirement::{Omit, Require},
            ReceiverRequirementError, UnifiedAddressRequest,
        };
        use zcash_protocol::consensus::BlockHeight;

        // A data typecode that this crate does not know. Metadata typecodes start at 0xC0, so
        // this is a data item: a pool that postdates this crate.
        const FUTURE_POOL_TYPECODE: u32 = 0x05;

        let account_privkey =
            AccountPrivKey::from_seed(&MAIN_NETWORK, &seed(), AccountId::ZERO).unwrap();
        let account_pubkey = account_privkey.to_account_pubkey();
        let transparent_ivk = account_pubkey.derive_external_ivk().unwrap();

        // The incoming viewing key form, which keeps an uninterpretable item in `unknown`.
        let uivk = super::UnifiedIncomingViewingKey::new(
            Some(transparent_ivk.clone()),
            #[cfg(feature = "sapling")]
            None,
            #[cfg(feature = "orchard")]
            None,
            vec![(FUTURE_POOL_TYPECODE, vec![0u8; 32])],
            None,
            None,
            vec![],
        );

        assert_eq!(
            uivk.to_receiver_requirements(Epoch::Zip252).err(),
            Some(ReceiverRequirementError::NoShieldedReceiver)
        );
        assert!(matches!(
            uivk.default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252)),
            Err(AddressGenerationError::NoSatisfiableReceiver)
        ));

        // The full viewing key form. Deriving its incoming viewing key cannot carry the
        // uninterpretable item over, so the derived key must record that it is incomplete;
        // otherwise every consumer that describes an account through that derivation, as
        // wallet backends do, sees a transparent-only key.
        let ufvk = super::UnifiedFullViewingKey::from_checked_parts(
            Some(super::TransparentFvk::P2pkh(account_pubkey)),
            #[cfg(feature = "sapling")]
            None,
            #[cfg(feature = "orchard")]
            None,
            vec![(FUTURE_POOL_TYPECODE, vec![0u8; 32])],
            None,
            None,
            vec![],
        )
        .unwrap();

        assert_eq!(
            ufvk.to_unified_incoming_viewing_key()
                .unwrap()
                .to_receiver_requirements(Epoch::Zip252)
                .err(),
            Some(ReceiverRequirementError::NoShieldedReceiver)
        );
        assert!(matches!(
            ufvk.default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252)),
            Err(AddressGenerationError::NoSatisfiableReceiver)
        ));

        // Metadata items are not receivers, so they never prevent address generation.
        let with_metadata = super::UnifiedIncomingViewingKey::new(
            Some(transparent_ivk),
            #[cfg(feature = "sapling")]
            None,
            #[cfg(feature = "orchard")]
            None,
            vec![],
            Some(BlockHeight::from_u32(1_000_000)),
            Some(1730506496),
            vec![(0xC5, vec![0u8; 4])],
        );

        let requirements = with_metadata
            .to_receiver_requirements(Epoch::Zip252)
            .expect("metadata items do not prevent address generation");
        assert_eq!(requirements.orchard(), Omit);
        assert_eq!(requirements.sapling(), Omit);
        assert_eq!(requirements.p2pkh(), Require);
    }

    /// Decoding a genuine Orchard-and-transparent UFVK in a build that cannot interpret Orchard
    /// keeps the Orchard item, and so must not describe the key as transparent-only.
    #[test]
    #[cfg(all(
        feature = "sapling",
        feature = "transparent-inputs",
        not(feature = "orchard")
    ))]
    fn orchard_and_transparent_ufvk_is_not_transparent_only_without_orchard() {
        use super::test_vectors::unified_viewing_keys_r2::TEST_VECTORS;
        use super::{AddressGenerationError, UnifiedAddressRequest};

        let mut checked = 0;
        for tv in TEST_VECTORS {
            if tv.orchard_fvk_bytes.is_none()
                || tv.sapling_fvk_bytes.is_some()
                || tv.t_p2pkh_fvk_bytes.is_none()
            {
                continue;
            }
            checked += 1;

            let ufvk =
                UnifiedFullViewingKey::decode(&MAIN_NETWORK, tv.unified_fvk).unwrap_or_else(|e| {
                    panic!("Failed to decode UFVK for account {}: {e}", tv.account)
                });

            // The Orchard item is still part of the key: it re-encodes byte-identically.
            assert_eq!(
                ufvk.encode_revision(&MAIN_NETWORK, Revision::R2).as_deref(),
                Ok(tv.unified_fvk),
                "UFVK round-trip failed for account {}",
                tv.account
            );

            assert!(
                matches!(
                    ufvk.default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252)),
                    Err(AddressGenerationError::NoSatisfiableReceiver)
                ),
                "account {} produced an address that discards its Orchard receiver",
                tv.account
            );
        }

        assert!(
            checked > 0,
            "no test vector has an Orchard item, a transparent item, and no Sapling item"
        );
    }

    /// Requirements that permit no shielded receiver cannot arise from constructing a request
    /// or from intersecting two requests; [`ReceiverRequirements::TRANSPARENT_ONLY`] is the
    /// only way to name them.
    #[test]
    #[cfg(all(feature = "transparent-inputs", feature = "sapling"))]
    fn shielded_less_requirements_unreachable_by_construction_or_intersection() {
        use super::{
            ReceiverRequirement::{Allow, Omit, Require},
            ReceiverRequirementError, ReceiverRequirements, UnifiedAddressRequest,
        };

        let account_pubkey = AccountPrivKey::from_seed(&MAIN_NETWORK, &seed(), AccountId::ZERO)
            .unwrap()
            .to_account_pubkey();
        let ufvk = super::UnifiedFullViewingKey::new(
            Some(account_pubkey),
            Some(
                sapling::spending_key(&seed(), 1, AccountId::ZERO)
                    .expect("the derivation path yields a valid key")
                    .to_diversifiable_full_viewing_key(),
            ),
            #[cfg(feature = "orchard")]
            None,
        )
        .unwrap();
        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();

        // The requirements derived from the key require its Sapling receiver.
        let requirements = uivk.to_receiver_requirements(Epoch::Zip252).unwrap();
        assert_eq!(requirements.sapling(), Require);

        // A shielded-less request cannot be constructed through the ordinary request path.
        assert_eq!(
            UnifiedAddressRequest::custom(Omit, Omit, Require).err(),
            Some(ReceiverRequirementError::NoShieldedReceiver)
        );
        assert_eq!(
            ReceiverRequirements::new(Omit, Omit, Require).err(),
            Some(ReceiverRequirementError::NoShieldedReceiver)
        );

        // Nor can it be reached by intersection with the key's own requirements.
        assert_eq!(
            requirements
                .intersect(&ReceiverRequirements::TRANSPARENT_ONLY)
                .err(),
            Some(ReceiverRequirementError::Conflict)
        );

        // Intersection does not introduce a shielded-less requirement from two operands that
        // each permit a shielded receiver ...
        assert_eq!(
            ReceiverRequirements::unsafe_new(Omit, Allow, Allow)
                .intersect(&ReceiverRequirements::unsafe_new(Allow, Omit, Allow))
                .err(),
            Some(ReceiverRequirementError::NoShieldedReceiver)
        );

        // ... but preserves it when an operand is already transparent-only.
        let intersected = ReceiverRequirements::TRANSPARENT_ONLY
            .intersect(&ReceiverRequirements::ALLOW_ALL)
            .expect("a transparent-only operand keeps the intersection transparent-only");
        assert_eq!(intersected.orchard(), Omit);
        assert_eq!(intersected.sapling(), Omit);
        assert_eq!(intersected.p2pkh(), Require);

        // The address generated for all of the key's available items retains the Sapling
        // receiver.
        let (addr, _) = ufvk
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .unwrap();
        assert!(addr.has_sapling());
        assert!(addr.has_transparent());

        // `TRANSPARENT_ONLY` is a deliberate escape hatch: requesting it against a key that
        // has a shielded item is documented misuse, not a rejected request.
        let (addr, _) = ufvk
            .default_address(UnifiedAddressRequest::TRANSPARENT_ONLY)
            .unwrap();
        assert!(!addr.has_sapling());
        assert!(addr.has_transparent());
    }

    /// ZIP 316 permits at most one transparent item in a unified viewing key, so a key
    /// carrying a P2SH item has no P2PKH component, and vice versa.
    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn p2sh_and_p2pkh_components_are_mutually_exclusive() {
        use super::test_vectors::unified_viewing_keys_r2::TEST_VECTORS;

        let with_p2sh = TEST_VECTORS
            .iter()
            .find(|tv| tv.p2sh_fvk_bytes.is_some())
            .expect("a test vector carries a P2SH viewing key item");
        let ufvk =
            super::UnifiedFullViewingKey::decode(&MAIN_NETWORK, with_p2sh.unified_fvk).unwrap();
        assert!(ufvk.p2sh().is_some());
        assert!(ufvk.p2pkh().is_none());

        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
        assert!(uivk.p2sh().is_some());
        assert!(uivk.p2pkh().is_none());
        assert!(uivk.has_transparent());

        let with_p2pkh = TEST_VECTORS
            .iter()
            .find(|tv| tv.t_p2pkh_fvk_bytes.is_some())
            .expect("a test vector carries a P2PKH viewing key");
        let ufvk =
            super::UnifiedFullViewingKey::decode(&MAIN_NETWORK, with_p2pkh.unified_fvk).unwrap();
        assert!(ufvk.p2pkh().is_some());
        assert!(ufvk.p2sh().is_none());
    }

    /// A P2SH account has no seed to derive a unified key from, so the constructor is the
    /// only way to reach one. What it builds has to survive the encoding, or an account
    /// registered from a cosigner set is not the account read back from the wallet.
    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn ufvk_from_p2sh_round_trips_and_is_transparent_only() {
        use super::{UnifiedAddressRequest, UnifiedFullViewingKey};
        use crate::keys::transparent::zip48::{P2shFullViewingKey, P2shKey};
        use core::num::NonZeroU8;
        use secp256k1::{PublicKey, SecretKey};

        let key_info = [1u8, 2, 3]
            .iter()
            .map(|i| {
                let sk = SecretKey::from_secret_bytes([*i; 32]).expect("valid secret key");
                P2shKey::new([*i; 32], PublicKey::from_secret_key(&sk))
            })
            .collect::<Vec<_>>();
        let item = P2shFullViewingKey::new(NonZeroU8::new(2).unwrap(), key_info)
            .expect("valid cosigner set");

        let ufvk = UnifiedFullViewingKey::from_p2sh(item.clone()).expect("constructible");

        assert_eq!(ufvk.p2sh(), Some(&item));
        assert_eq!(ufvk.p2pkh(), None);

        let encoded = ufvk.encode(&MAIN_NETWORK).expect("encodes");
        let decoded = UnifiedFullViewingKey::decode(&MAIN_NETWORK, &encoded).expect("decodes");
        assert_eq!(decoded.p2sh(), Some(&item));

        // A key with no shielded items yields a transparent-only unified address, which
        // is what makes the account portable between wallets at all.
        let (address, _) = ufvk
            .default_address(UnifiedAddressRequest::ALLOW_ALL)
            .expect("derives an address");
        assert!(address.has_transparent());
        assert!(
            address.encode(&MAIN_NETWORK).starts_with("tu"),
            "expected a transparent-only UA, got {}",
            address.encode(&MAIN_NETWORK),
        );
    }

    #[test]
    fn p2sh_item_is_unconverted_without_transparent_inputs() {
        use zcash_address::unified::{Encoding, Fvk, Revision, Ufvk, Uitem};

        /// The shortest ZIP 48 P2SH FVK item.
        ///
        /// The shortest possible P2SH FVK item would be `sh(pk(@0/**))`), but
        /// `P2shFullViewingKey::parse` only supports ZIP 48.
        const TEMPLATE: &str = "sh(sortedmulti(1,@0/**))";

        let secret_key = SecretKey::from_secret_bytes([1; 32]).unwrap();
        let public_key = PublicKey::from_secret_key(&secret_key);

        let mut payload = vec![];
        CompactSize::write(&mut payload, TEMPLATE.len()).unwrap();
        payload.extend_from_slice(TEMPLATE.as_bytes());
        CompactSize::write(&mut payload, 1).unwrap();
        // A BIP 32 chain code is 32 bytes.
        payload.extend_from_slice(&[0; 32]);
        payload.extend_from_slice(&public_key.serialize());

        let ufvk =
            Ufvk::try_from_items(Revision::R2, vec![Uitem::Data(Fvk::P2sh(payload.clone()))])
                .unwrap();

        let parsed = super::UnifiedFullViewingKey::parse(&ufvk).unwrap();

        #[cfg(feature = "transparent-inputs")]
        assert_eq!(parsed.p2sh().unwrap().to_bytes(), payload);

        // Without the `transparent-inputs` feature a P2SH viewing key item cannot be
        // interpreted, so it is retained as an unknown item and recorded as unconverted in
        // the derived incoming viewing key. Otherwise that derived key describes the account
        // as having no transparent receiving capability at all.
        #[cfg(not(feature = "transparent-inputs"))]
        {
            // The typecode ZIP 316 assigns to a P2SH viewing key item.
            const P2SH_TYPECODE: u32 = 0x01;

            assert_eq!(parsed.unknown, vec![(P2SH_TYPECODE, payload)]);
            assert_eq!(
                parsed
                    .to_unified_incoming_viewing_key()
                    .unwrap()
                    .unconverted_typecodes,
                vec![P2SH_TYPECODE]
            );
        }
    }

    #[cfg(feature = "unstable")]
    #[test]
    fn usk_debug_redaction() {
        let seed = [0u8; 64];
        let usk = UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &seed, AccountId::ZERO).unwrap();
        assert!(format!("{usk:?}").contains("\"...\""));
    }

    #[test]
    #[cfg(any(feature = "orchard", feature = "sapling"))]
    fn ufvk_debug_redaction() {
        #[cfg(feature = "orchard")]
        let orchard = {
            let sk =
                orchard::keys::SpendingKey::from_zip32_seed(&[0; 32], 0, AccountId::ZERO).unwrap();
            Some(orchard::keys::FullViewingKey::from(&sk))
        };

        #[cfg(feature = "sapling")]
        let sapling = {
            let extsk = sapling::spending_key(&[0; 32], 0, AccountId::ZERO)
                .expect("the derivation path yields a valid key");
            Some(extsk.to_diversifiable_full_viewing_key())
        };

        #[cfg(feature = "transparent-inputs")]
        let transparent = {
            let privkey =
                AccountPrivKey::from_seed(&MAIN_NETWORK, &[0; 32], AccountId::ZERO).unwrap();
            Some(privkey.to_account_pubkey())
        };

        let ufvk = UnifiedFullViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            transparent,
            #[cfg(feature = "sapling")]
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
        )
        .unwrap();

        let debug_str = format!("{ufvk:?}");
        #[cfg(feature = "transparent-inputs")]
        assert!(debug_str.contains("p2pkh: Some(\"...\")"));
        #[cfg(feature = "sapling")]
        assert!(debug_str.contains("sapling: Some(\"...\")"));
        #[cfg(feature = "orchard")]
        assert!(debug_str.contains("orchard: Some(\"...\")"));
    }

    #[test]
    #[cfg(any(feature = "orchard", feature = "sapling"))]
    fn uivk_debug_redaction() {
        #[cfg(feature = "orchard")]
        let orchard = {
            let sk =
                orchard::keys::SpendingKey::from_zip32_seed(&[0; 32], 0, AccountId::ZERO).unwrap();
            Some(orchard::keys::FullViewingKey::from(&sk).to_ivk(Scope::External))
        };

        #[cfg(feature = "sapling")]
        let sapling = {
            let extsk = sapling::spending_key(&[0; 32], 0, AccountId::ZERO)
                .expect("the derivation path yields a valid key");
            Some(extsk.to_diversifiable_full_viewing_key().to_external_ivk())
        };

        #[cfg(feature = "transparent-inputs")]
        let transparent = {
            let privkey =
                AccountPrivKey::from_seed(&MAIN_NETWORK, &[0; 32], AccountId::ZERO).unwrap();
            Some(privkey.to_account_pubkey().derive_external_ivk().unwrap())
        };

        let uivk = UnifiedIncomingViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            transparent,
            #[cfg(feature = "sapling")]
            sapling,
            #[cfg(feature = "orchard")]
            orchard,
            vec![],
            None,
            None,
            vec![],
        );

        let debug_str = format!("{uivk:?}");
        #[cfg(feature = "sapling")]
        assert!(debug_str.contains("sapling: Some(\"...\")"));
        #[cfg(feature = "orchard")]
        assert!(debug_str.contains("orchard: Some(\"...\")"));
    }

    #[test]
    fn ovk_debug_redaction() {
        assert_eq!(
            format!("{:?}", super::OutgoingViewingKey::from([0u8; 32])),
            "OutgoingViewingKey(\"...\")"
        );
    }

    #[cfg(any(feature = "sapling", feature = "orchard"))]
    #[test]
    fn subsumes_ufvk_same_key() {
        let seed = vec![0u8; 32];
        let usk =
            super::UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &seed, AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();

        // A UFVK subsumes itself.
        assert!(ufvk.subsumes_ufvk(&ufvk));
    }

    #[cfg(any(feature = "sapling", feature = "orchard"))]
    #[test]
    fn subsumes_uivk_from_same_ufvk() {
        let seed = vec![0u8; 32];
        let usk =
            super::UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &seed, AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();

        // A UFVK subsumes the UIVK derived from it.
        assert!(ufvk.subsumes_uivk(&uivk));
    }

    #[cfg(all(feature = "sapling", feature = "orchard"))]
    #[test]
    fn subsumes_ufvk_subset() {
        let seed = vec![0u8; 32];
        let usk =
            super::UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &seed, AccountId::ZERO).unwrap();
        let ufvk = usk.to_unified_full_viewing_key();

        // A UFVK with all components subsumes one with fewer components.
        let subset_ufvk = UnifiedFullViewingKey::new(
            #[cfg(feature = "transparent-inputs")]
            None,
            ufvk.sapling().cloned(),
            None, // no Orchard
        )
        .unwrap();
        assert!(ufvk.subsumes_ufvk(&subset_ufvk));
        // The subset does not subsume the full key.
        assert!(!subset_ufvk.subsumes_ufvk(&ufvk));
    }

    #[cfg(any(feature = "sapling", feature = "orchard"))]
    #[test]
    fn subsumes_ufvk_different_keys() {
        let seed0 = vec![0u8; 32];
        let seed1 = vec![1u8; 32];
        let usk0 =
            super::UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &seed0, AccountId::ZERO).unwrap();
        let usk1 =
            super::UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &seed1, AccountId::ZERO).unwrap();
        let ufvk0 = usk0.to_unified_full_viewing_key();
        let ufvk1 = usk1.to_unified_full_viewing_key();

        // UFVKs from different seeds do not subsume each other.
        assert!(!ufvk0.subsumes_ufvk(&ufvk1));
        assert!(!ufvk1.subsumes_ufvk(&ufvk0));
    }

    /// Fails to compile unless the shielded spending keys held by a
    /// `UnifiedSpendingKey` erase themselves on drop.
    #[cfg(all(feature = "zeroize", any(feature = "sapling", feature = "orchard")))]
    #[test]
    fn shielded_spending_keys_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        #[cfg(feature = "sapling")]
        assert_zeroize_on_drop::<::sapling::zip32::ExtendedSpendingKey>();
        #[cfg(feature = "orchard")]
        assert_zeroize_on_drop::<::orchard::keys::SpendingKey>();
    }

    /// Tests of the post-quantum P2SH receiver support of ZIP 273.
    mod zip273 {
        use alloc::{string::String, vec::Vec};

        use nonempty::NonEmpty;
        use transparent::bundle::pq::bonsai::{PUBLIC_KEY_BYTES, PublicKey};
        use zcash_address::unified::{
            self, Container, Encoding, Ivk, MetadataItem, ParseError, Revision, Typecode, Uitem,
            Zip273IndexMapping, Zip273IndexRecord, Zip273Receiver, Zip273Receivers, Zip273Scheme,
        };
        use zcash_protocol::{
            consensus::{MAIN_NETWORK, NetworkType, TEST_NETWORK},
            zip315::Epoch,
        };
        use zip32::{AccountId, DiversifierIndex, Scope};

        use crate::{
            encoding::{UnifiedDecodingError, UnifiedEncodingError},
            keys::{
                AddressGenerationError, IncomingViewingKeyError,
                ReceiverRequirement::{Allow, Omit, Require},
                ReceiverRequirementError, ReceiverRequirements, UnifiedAddressRequest,
                UnifiedFullViewingKey, UnifiedIncomingViewingKey,
                zip273::{
                    self,
                    zip48::{ExportError, PolicyExport, encoding_examples},
                },
            },
        };

        #[cfg(feature = "orchard")]
        use {crate::keys::ReceiverRequirement, alloc::collections::BTreeSet};

        /// A post-quantum P2SH receiver for the Bonsai scheme whose commitment is 32 copies
        /// of `byte`.
        fn receiver(byte: u8) -> Zip273Receiver {
            Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [byte; 32])
        }

        /// The list of post-quantum P2SH receivers whose commitment bytes are `bytes`.
        fn receivers(bytes: &[u8]) -> Zip273Receivers {
            let receivers: Vec<_> = bytes.iter().copied().map(receiver).collect();
            Zip273Receivers::from_receivers(&receivers).expect("the list is not empty")
        }

        /// Decodes a Revision 2 UIVK whose data items are `items`.
        pub(super) fn uivk_from_items(items: Vec<Ivk>) -> UnifiedIncomingViewingKey {
            let container = unified::Uivk::try_from_items(
                Revision::R2,
                items.into_iter().map(Uitem::Data).collect(),
            )
            .expect("the items form a valid Revision 2 UIVK");
            UnifiedIncomingViewingKey::decode(&MAIN_NETWORK, &container.encode(&NetworkType::Main))
                .expect("the items are valid keys")
        }

        /// The Orchard incoming viewing key item of a fixed test account.
        fn orchard_ivk_item() -> Ivk {
            let sk = orchard::keys::SpendingKey::from_zip32_seed(&[0; 32], 1, AccountId::ZERO)
                .expect("the derivation path yields a valid key");
            let fvk = orchard::keys::FullViewingKey::from(&sk);
            Ivk::Orchard(fvk.to_ivk(Scope::External).to_bytes())
        }

        /// The Orchard full viewing key item of a fixed test account.
        fn orchard_fvk_item() -> unified::Fvk {
            let sk = orchard::keys::SpendingKey::from_zip32_seed(&[0; 32], 1, AccountId::ZERO)
                .expect("the derivation path yields a valid key");
            unified::Fvk::Orchard(orchard::keys::FullViewingKey::from(&sk).to_bytes())
        }

        /// A full viewing key item for one receiver, with a script pattern that no ZIP
        /// assigns.
        fn pq_fvk_item() -> unified::Zip273Fvk {
            let pattern = unified::Zip273ScriptPattern::from_u8(0xFF);
            unified::Zip273Fvk::from_parts(Zip273Scheme::BONSAI, pattern, 1, &[7; 32])
                .expect("the entry count is in range and the key data is not empty")
        }

        /// A data typecode in the range that ZIP 316 leaves unassigned, so that the decoder
        /// keeps an item with it as an unknown item in every build.
        const UNASSIGNED_DATA_TYPECODE: u32 = 0x7f;

        /// The length of the unknown item's data. Any length is valid for an unknown
        /// item; this one matches the length of a shielded IVK item.
        const UNKNOWN_ITEM_LEN: usize = 32;

        #[test]
        fn decoded_ufvk_with_unknown_item_preserves_revision_on_encode_and_uivk_derivation() {
            for revision in [Revision::R0, Revision::R2] {
                let container = unified::Ufvk::try_from_items(
                    revision,
                    vec![
                        Uitem::Data(orchard_fvk_item()),
                        Uitem::Data(unified::Fvk::Unknown {
                            typecode: UNASSIGNED_DATA_TYPECODE,
                            data: vec![0; UNKNOWN_ITEM_LEN],
                        }),
                    ],
                )
                .expect("a UFVK may hold an unknown item");
                let exp_encoding = container.encode(&NetworkType::Main);

                let ufvk = UnifiedFullViewingKey::decode(&MAIN_NETWORK, &exp_encoding)
                    .expect("the decoder keeps the unknown item");
                assert_eq!(ufvk.encode(&MAIN_NETWORK), Ok(exp_encoding));

                #[cfg(feature = "orchard")]
                {
                    let derived_uivk_encoding = ufvk
                        .to_unified_incoming_viewing_key()
                        .expect("an unassigned unknown item does not block UIVK derivation")
                        .encode(&MAIN_NETWORK)
                        .expect("the derived UIVK has an encoding");
                    let (_, derived_uivk_revision, _) =
                        unified::Uivk::decode(&derived_uivk_encoding).unwrap();
                    assert_eq!(derived_uivk_revision, revision);
                }
            }
        }

        /// A Revision 2 UIVK whose unknown item Revision 0 would also accept is re-encoded
        /// at Revision 2 by default, not at Revision 0.
        #[test]
        fn decoded_r2_uivk_with_unknown_item_does_not_downgrade_to_r0_on_encode() {
            let container = unified::Uivk::try_from_items(
                Revision::R2,
                vec![
                    Uitem::Data(orchard_ivk_item()),
                    Uitem::Data(Ivk::Unknown {
                        typecode: UNASSIGNED_DATA_TYPECODE,
                        data: vec![0; UNKNOWN_ITEM_LEN],
                    }),
                ],
            )
            .expect("a Revision 2 UIVK may hold an unknown item");
            let exp_encoding = container.encode(&NetworkType::Main);

            let reencoded = UnifiedIncomingViewingKey::decode(&MAIN_NETWORK, &exp_encoding)
                .expect("the decoder keeps the unknown item")
                .encode(&MAIN_NETWORK);

            assert_eq!(reencoded, Ok(exp_encoding));
        }

        #[test]
        fn ufvk_with_an_unsupported_zip273_item_keeps_the_item_and_derives_no_uivk() {
            let item = pq_fvk_item();
            let container = unified::Ufvk::try_from_items(
                Revision::R2,
                vec![
                    Uitem::Data(orchard_fvk_item()),
                    Uitem::Data(unified::Fvk::Zip273(item.clone())),
                ],
            )
            .expect("a Revision 2 UFVK may hold both items");
            let encoded = container.encode(&NetworkType::Main);

            let ufvk = UnifiedFullViewingKey::decode(&MAIN_NETWORK, &encoded)
                .expect("the decoder keeps the item as opaque data");
            let address = ufvk.address(DiversifierIndex::new(), UnifiedAddressRequest::ALLOW_ALL);

            assert!(ufvk.zip273().is_some_and(|item| !item.is_supported()));
            assert_eq!(ufvk.encode(&MAIN_NETWORK), Ok(encoded));
            assert!(matches!(
                ufvk.to_unified_incoming_viewing_key(),
                Err(IncomingViewingKeyError::UnsupportedItem(Typecode::ZIP273))
            ));
            assert!(matches!(
                address,
                Err(AddressGenerationError::ReceiverTypeNotSupported(
                    Typecode::ZIP273
                ))
            ));
        }

        /// The index mapping with the given pairs of a diversifier index and an array index.
        fn mapping(pairs: &[(u32, u32)]) -> Zip273IndexMapping {
            let records: Vec<_> = pairs
                .iter()
                .map(|(j, i)| Zip273IndexRecord::from_parts(*j, *i).expect("j is in range"))
                .collect();
            Zip273IndexMapping::from_records(&records).expect("the records are in order")
        }

        /// The Testnet policy of ZIP 48 with the given hexadecimal encoding.
        fn example_policy(hex: &str) -> zip273::FullViewingKey {
            zip273::FullViewingKey::threshold(
                PolicyExport::decode(NetworkType::Test, &hex::decode(hex).unwrap()).unwrap(),
            )
        }

        /// The item for `count` single-key addresses.
        fn single_key_item(count: u8) -> zip273::FullViewingKey {
            let keys = (0..count).map(|byte| PublicKey::from_array([byte; PUBLIC_KEY_BYTES]));
            zip273::FullViewingKey::single_key(NonEmpty::collect(keys).unwrap()).unwrap()
        }

        /// The string encoding of the Testnet UFVK with one post-quantum P2SH item.
        fn encode_ufvk(
            item: &zip273::FullViewingKey,
            mapping: Option<Zip273IndexMapping>,
        ) -> String {
            let items =
                core::iter::once(Uitem::Data(unified::Fvk::Zip273(item.to_item().unwrap())))
                    .chain(mapping.map(|m| Uitem::Metadata(MetadataItem::Zip273IndexMapping(m))))
                    .collect();
            unified::Ufvk::try_from_items(Revision::R2, items)
                .expect("the items form a valid Revision 2 UFVK")
                .encode(&NetworkType::Test)
        }

        /// The UIVK whose only item is the list of the receivers with commitment bytes `bytes`.
        fn list_uivk(
            bytes: &[u8],
            mapping: Option<Zip273IndexMapping>,
        ) -> UnifiedIncomingViewingKey {
            uivk_from_items(vec![Ivk::Zip273(receivers(&[0xFF]))])
                .with_zip273_receivers(receivers(bytes), mapping)
                .unwrap()
        }

        #[test]
        fn a_threshold_ufvk_derives_the_uivk_items_of_the_zip_316_examples() {
            let cases = [
                (
                    encoding_examples::POLICY,
                    None,
                    0,
                    "01c28458ae25ccf2396aa9561e4c9d90a14944ada2d964ce761f5497c51c144a60",
                ),
                (
                    encoding_examples::REDACTED,
                    None,
                    0,
                    "01c28458ae25ccf2396aa9561e4c9d90a14944ada2d964ce761f5497c51c144a60",
                ),
                (
                    encoding_examples::PARTIAL,
                    Some(Zip273IndexMapping::empty()),
                    9,
                    "0187a47f165b3028c1134f11ecf67c3746c32abfd2608f4e52f89f9ac7b164dd7a",
                ),
            ];

            for (policy, index_mapping, exp_child, exp_receivers) in cases {
                let encoded = encode_ufvk(&example_policy(policy), index_mapping.clone());
                let ufvk = UnifiedFullViewingKey::decode(&TEST_NETWORK, &encoded).unwrap();
                let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
                let uivk_encoding = uivk.encode(&TEST_NETWORK).unwrap();
                let decoded = UnifiedIncomingViewingKey::decode(&TEST_NETWORK, &uivk_encoding);

                assert_eq!(ufvk.encode(&TEST_NETWORK), Ok(encoded));
                assert_eq!(
                    uivk.zip273()
                        .map(|list| hex::encode(list.as_bytes()))
                        .as_deref(),
                    Some(exp_receivers)
                );
                assert_eq!(uivk.zip273_index_mapping(), index_mapping.as_ref());
                assert_eq!(decoded.as_ref(), Ok(&uivk));
                assert!(ufvk.subsumes_uivk(&uivk));

                let ufvk_set = ufvk.zip273_receiver_set().unwrap().unwrap();
                let uivk_set = uivk.zip273_receiver_set().unwrap();
                let children: Vec<_> = ufvk_set.children().keys().map(|i| i.to_u32()).collect();
                assert_eq!(children, [exp_child]);
                assert_eq!(ufvk_set.authorized().is_empty(), index_mapping.is_some());
                assert_eq!(ufvk_set.authorized(), uivk_set.authorized());
                assert_eq!(ufvk_set.monitored(), uivk_set.monitored());

                let address =
                    ufvk.address(DiversifierIndex::new(), UnifiedAddressRequest::ZIP273_ONLY);
                if index_mapping.is_none() {
                    let address = address.unwrap();
                    let exp_receiver = uivk.zip273().unwrap().get(0);
                    assert_eq!(address.zip273().copied(), exp_receiver);
                } else {
                    assert!(matches!(
                        address,
                        Err(AddressGenerationError::Zip273IndexNotAuthorized(_))
                    ));
                }
            }
        }

        #[test]
        fn a_ufvk_with_an_item_or_mapping_that_zip_316_forbids_is_rejected() {
            let mapping_typecode =
                Typecode::Metadata(unified::MetadataTypecode::Zip273IndexMapping);
            let partial = example_policy(encoding_examples::PARTIAL);
            let cases = [
                // Without a mapping, two entries authorize an address at index 1.
                encode_ufvk(&single_key_item(2), None),
                encode_ufvk(&single_key_item(2), Some(mapping(&[(1, 1)]))),
                // The policy starts at child 9.
                encode_ufvk(&partial, None),
                encode_ufvk(&partial, Some(mapping(&[(0, 0)]))),
                encode_ufvk(&partial, Some(mapping(&[(9, 0)]))),
            ];
            for encoded in cases {
                assert!(matches!(
                    UnifiedFullViewingKey::decode(&TEST_NETWORK, &encoded),
                    Err(UnifiedDecodingError::InvalidItem(typecode))
                        if typecode == mapping_typecode
                ));
            }

            // A Mainnet key that holds a Testnet policy.
            let policy = example_policy(encoding_examples::POLICY);
            let container = unified::Ufvk::try_from_items(
                Revision::R2,
                vec![Uitem::Data(unified::Fvk::Zip273(policy.to_item().unwrap()))],
            )
            .unwrap();
            assert!(matches!(
                UnifiedFullViewingKey::decode(&MAIN_NETWORK, &container.encode(&NetworkType::Main)),
                Err(UnifiedDecodingError::InvalidItem(Typecode::ZIP273))
            ));
            let ufvk = UnifiedFullViewingKey::parse(&container).unwrap();
            assert!(ufvk.zip273() == Some(&policy));
            assert_eq!(
                ufvk.encode(&MAIN_NETWORK),
                Err(UnifiedEncodingError::InvalidZip273Item(
                    zip273::ViewingKeyError::Policy(ExportError::Network)
                ))
            );
        }

        #[test]
        fn a_ufvk_with_an_unrecognized_item_keeps_the_item_and_accepts_a_zip273_item() {
            // A data typecode in the experimental range `0xFFFA..=0xFFFF` of ZIP 316.
            const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;
            let container = unified::Ufvk::try_from_items(
                Revision::R2,
                vec![Uitem::Data(unified::Fvk::Unknown {
                    typecode: EXPERIMENTAL_TYPECODE,
                    data: vec![0; 32],
                })],
            )
            .unwrap();
            let item = single_key_item(1);

            let ufvk = UnifiedFullViewingKey::parse(&container)
                .unwrap()
                .with_zip273(item.clone(), None)
                .unwrap();

            assert!(ufvk.zip273() == Some(&item));
            assert_eq!(ufvk.unknown, [(EXPERIMENTAL_TYPECODE, vec![0; 32])]);
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn a_threshold_item_cannot_accompany_an_orchard_item() {
            let container =
                unified::Ufvk::try_from_items(Revision::R2, vec![Uitem::Data(orchard_fvk_item())])
                    .unwrap();
            let orchard_only = UnifiedFullViewingKey::parse(&container).unwrap();
            let policy = example_policy(encoding_examples::POLICY);

            assert!(matches!(
                orchard_only.clone().with_zip273(policy, None),
                Err(UnifiedEncodingError::NotRepresentable {
                    cause: ParseError::NotPermittedBesideZip273(unified::DataTypecode::Orchard),
                    ..
                })
            ));
            assert!(orchard_only.with_zip273(single_key_item(1), None).is_ok());
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn a_key_without_a_post_quantum_list_has_no_address_with_a_post_quantum_receiver() {
            let uivk = uivk_from_items(vec![orchard_ivk_item()]);

            assert!(matches!(
                uivk.default_address(UnifiedAddressRequest::ZIP273_ONLY),
                Err(AddressGenerationError::NoSatisfiableReceiver)
            ));
        }

        #[test]
        fn a_key_that_authorizes_only_a_later_index_has_no_default_address() {
            const AUTHORIZED: u32 = 7;
            let uivk = list_uivk(&[1], Some(mapping(&[(AUTHORIZED, 0)])));
            let request = UnifiedAddressRequest::ZIP273_ONLY;

            let address = uivk.address(DiversifierIndex::from(AUTHORIZED), request);

            assert_eq!(
                address.unwrap().zip273().copied(),
                uivk.zip273().unwrap().get(0)
            );
            assert!(matches!(
                uivk.default_address(request),
                Err(AddressGenerationError::Zip273IndexNotAuthorized(_))
            ));
        }

        #[test]
        fn an_address_holds_the_receiver_that_the_mapping_selects() {
            let uivk = list_uivk(&[1, 2, 3], Some(mapping(&[(0, 2), (7, 0)])));
            let address = |j: u32| {
                uivk.address(
                    DiversifierIndex::from(j),
                    UnifiedAddressRequest::ZIP273_ONLY,
                )
            };

            assert_eq!(address(0).unwrap().zip273(), Some(&receiver(3)));
            assert_eq!(address(7).unwrap().zip273(), Some(&receiver(1)));
            for j in [1, 2, 1 << 31, u32::MAX] {
                assert!(matches!(
                    address(j),
                    Err(AddressGenerationError::Zip273IndexNotAuthorized(index))
                        if index == DiversifierIndex::from(j)
                ));
            }
            // An index whose low 32 bits are 0 does not select the receiver at index 0.
            let beyond_u32 = DiversifierIndex::from(1u64 << 32);
            assert_eq!(uivk.zip273_receiver_at(beyond_u32), None);
        }

        #[test]
        fn keys_that_list_the_same_receivers_in_another_order_are_equal() {
            let implicit = list_uivk(&[1, 2], None);
            let reordered = list_uivk(&[2, 1], Some(mapping(&[(0, 1), (1, 0)])));
            let restricted = list_uivk(&[2, 1], Some(mapping(&[(0, 1)])));
            let swapped = list_uivk(&[2, 1], None);

            assert_eq!(implicit, reordered);
            assert!(implicit.subsumes(&restricted));
            assert!(!restricted.subsumes(&implicit));
            assert_ne!(implicit, swapped);
        }

        #[test]
        fn a_uivk_that_authorizes_one_receiver_at_two_indices_is_rejected() {
            let decode = |mapping: Option<Zip273IndexMapping>| {
                let items = core::iter::once(Uitem::Data(Ivk::Zip273(receivers(&[1, 1]))))
                    .chain(mapping.map(|m| Uitem::Metadata(MetadataItem::Zip273IndexMapping(m))))
                    .collect();
                let container = unified::Uivk::try_from_items(Revision::R2, items).unwrap();
                UnifiedIncomingViewingKey::decode(
                    &MAIN_NETWORK,
                    &container.encode(&NetworkType::Main),
                )
            };

            assert!(matches!(
                decode(None),
                Err(UnifiedDecodingError::InvalidItem(_))
            ));
            assert!(matches!(
                decode(Some(mapping(&[(0, 0), (1, 1)]))),
                Err(UnifiedDecodingError::InvalidItem(_))
            ));
            assert!(decode(Some(Zip273IndexMapping::empty())).is_ok());
            assert!(matches!(
                list_uivk(&[1], None).with_zip273_receivers(receivers(&[1, 1]), None),
                Err(UnifiedEncodingError::InvalidZip273Item(
                    zip273::ViewingKeyError::Conflict(_)
                ))
            ));
        }

        #[test]
        fn a_monitoring_only_key_gives_no_post_quantum_address() {
            let uivk = list_uivk(&[1], Some(Zip273IndexMapping::empty()));
            let default =
                uivk.default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252));

            assert!(uivk.zip273_receiver_set().unwrap().authorized().is_empty());
            assert!(matches!(
                default,
                Err(AddressGenerationError::NoSatisfiableReceiver)
            ));
        }

        #[cfg(all(feature = "orchard", feature = "sapling"))]
        #[test]
        fn a_key_that_authorizes_no_post_quantum_address_gives_its_shielded_receivers() {
            let uivk = uivk_from_items(vec![orchard_ivk_item(), sapling_ivk_item()])
                .with_zip273_receivers(receivers(&[1]), Some(Zip273IndexMapping::empty()))
                .unwrap();

            for (epoch, exp_sapling) in [(Epoch::Zip252, true), (Epoch::Zip219, false)] {
                let (address, _) = uivk
                    .default_address(UnifiedAddressRequest::AllAvailableKeys(epoch))
                    .unwrap();
                assert!(address.has_orchard());
                assert_eq!(address.has_sapling(), exp_sapling);
                assert!(!address.has_transparent());
            }
        }

        #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
        #[test]
        fn a_key_with_a_pq_item_gives_a_legacy_receiver_only_if_the_request_requires_it() {
            use crate::keys::UnifiedSpendingKey;

            let usk = UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &[0; 32], AccountId::ZERO)
                .unwrap()
                .to_unified_full_viewing_key();
            assert!(matches!(
                usk.clone().with_zip273(single_key_item(1), None),
                Err(UnifiedEncodingError::NotRepresentable {
                    cause: ParseError::MissingZip273IndexMapping,
                    ..
                })
            ));

            for index_mapping in [mapping(&[(0, 0)]), Zip273IndexMapping::empty()] {
                let authorizes = !index_mapping.records().is_empty();
                let ufvk = usk
                    .clone()
                    .with_zip273(single_key_item(1), Some(index_mapping))
                    .unwrap();
                let default = |request| ufvk.default_address(request).unwrap().0;

                let all = default(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252));
                assert_eq!(all.has_zip273(), authorizes);
                assert_eq!(all.has_transparent(), authorizes);

                assert!(!default(UnifiedAddressRequest::ALLOW_ALL).has_transparent());

                for request in [
                    UnifiedAddressRequest::TRANSPARENT_ONLY,
                    UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
                ] {
                    let legacy = default(request);
                    assert!(legacy.has_transparent());
                    assert!(!legacy.has_zip273());
                }
            }
        }

        #[test]
        fn imported_zip273_only_uivk_keeps_its_list_and_encodes_at_revision_2() {
            let list = receivers(&[1, 2]);
            let uivk = uivk_from_items(vec![Ivk::Zip273(list.clone())]);
            assert_eq!(
                uivk.zip273()
                    .map(|list| list.receivers().collect::<Vec<_>>()),
                Some(vec![receiver(1), receiver(2)])
            );

            // Revision 0 defines no post-quantum P2SH item.
            assert_eq!(
                uivk.encode_revision(&MAIN_NETWORK, Revision::R0),
                Err(UnifiedEncodingError::NotRepresentable {
                    revision: Revision::R0,
                    cause: ParseError::NotDefinedInRevision {
                        typecode: Typecode::ZIP273,
                        revision: Revision::R0,
                    },
                })
            );

            // The default encoding uses Revision 2 and keeps the receivers in order.
            let encoded = uivk
                .encode(&MAIN_NETWORK)
                .expect("Revision 2 encodes the key");
            let (_, revision, container) =
                unified::Uivk::decode(&encoded).expect("the encoding is a valid UIVK");
            assert_eq!(revision, Revision::R2);
            assert_eq!(container.items(), vec![Ivk::Zip273(list)]);
            assert_eq!(
                UnifiedIncomingViewingKey::decode(&MAIN_NETWORK, &encoded),
                Ok(uivk)
            );
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn uivk_with_orchard_and_zip273_items_round_trips_at_revision_2() {
            let list = receivers(&[1, 2]);
            let uivk = uivk_from_items(vec![orchard_ivk_item(), Ivk::Zip273(list.clone())]);
            assert!(uivk.has_orchard());
            assert_eq!(uivk.zip273(), Some(&list));
            assert!(uivk.unknown.is_empty());

            assert!(matches!(
                uivk.encode_revision(&MAIN_NETWORK, Revision::R0),
                Err(UnifiedEncodingError::NotRepresentable { .. })
            ));
            let encoded = uivk
                .encode(&MAIN_NETWORK)
                .expect("Revision 2 encodes the key");
            assert_eq!(
                UnifiedIncomingViewingKey::decode(&MAIN_NETWORK, &encoded),
                Ok(uivk)
            );
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn zip273_receivers_may_be_added_to_an_orchard_only_key() {
            let list = receivers(&[1, 2]);
            let with_list = uivk_from_items(vec![orchard_ivk_item()])
                .with_zip273_receivers(list.clone(), None)
                .expect("an Orchard item may accompany a post-quantum P2SH item");
            assert_eq!(
                with_list,
                uivk_from_items(vec![orchard_ivk_item(), Ivk::Zip273(list)])
            );
        }

        /// The Sapling incoming viewing key item of a fixed test account.
        #[cfg(feature = "sapling")]
        fn sapling_ivk_item() -> Ivk {
            let extsk = crate::keys::sapling::spending_key(&[0; 32], 1, AccountId::ZERO)
                .expect("the derivation path yields a valid key");
            Ivk::Sapling(
                extsk
                    .to_diversifiable_full_viewing_key()
                    .to_external_ivk()
                    .to_bytes(),
            )
        }

        #[cfg(feature = "sapling")]
        #[test]
        fn zip273_receivers_may_be_added_to_a_key_with_a_sapling_item() {
            let list = receivers(&[1]);
            let with_list = uivk_from_items(vec![sapling_ivk_item()])
                .with_zip273_receivers(list.clone(), None)
                .expect("a Sapling item may accompany a post-quantum P2SH item");
            assert!(with_list.has_sapling());
            assert_eq!(
                with_list,
                uivk_from_items(vec![sapling_ivk_item(), Ivk::Zip273(list)])
            );
        }

        #[cfg(feature = "sapling")]
        #[test]
        fn default_address_of_a_key_with_sapling_and_zip273_items_omits_the_sapling_receiver() {
            let keys = [
                (false, vec![sapling_ivk_item()]),
                #[cfg(feature = "orchard")]
                (true, vec![sapling_ivk_item(), orchard_ivk_item()]),
            ];

            for (exp_orchard, mut items) in keys {
                items.push(Ivk::Zip273(receivers(&[1])));
                let (ua, j) = uivk_from_items(items)
                    .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                    .expect("index 0 is within the list");
                assert_eq!(j, DiversifierIndex::new());
                assert!(!ua.has_sapling());
                assert_eq!(ua.has_orchard(), exp_orchard);
                assert_eq!(ua.zip273(), Some(&receiver(1)));
            }
        }

        #[cfg(feature = "sapling")]
        #[test]
        fn shielded_request_to_a_key_with_sapling_and_zip273_items_gives_a_sapling_receiver() {
            let uivk = uivk_from_items(vec![sapling_ivk_item(), Ivk::Zip273(receivers(&[1]))]);
            let request = UnifiedAddressRequest::unsafe_custom(Omit, Require, Omit);
            let (ua, _) = uivk
                .default_address(request)
                .expect("a valid Sapling diversifier index exists");
            assert!(ua.has_sapling());
            assert!(!ua.has_zip273());
        }

        #[test]
        fn a_uivk_with_an_unrecognized_item_keeps_the_item_and_accepts_a_zip273_list() {
            // A data typecode in the experimental range `0xFFFA..=0xFFFF` of ZIP 316, which
            // has no meaning in any revision.
            const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

            let list = receivers(&[1, 2]);
            let container = unified::Uivk::try_from_items(
                Revision::R2,
                vec![
                    Uitem::Data(Ivk::Zip273(list.clone())),
                    Uitem::Data(Ivk::Unknown {
                        typecode: EXPERIMENTAL_TYPECODE,
                        data: vec![0; 32],
                    }),
                ],
            )
            .expect("a decoder accepts an unknown item beside the list");
            let encoded = container.encode(&NetworkType::Main);

            // A consumer keeps the unknown item of an imported key, and writes the item
            // back when it encodes the key.
            let imported = UnifiedIncomingViewingKey::decode(&MAIN_NETWORK, &encoded)
                .expect("the items are valid keys");
            assert_eq!(imported.zip273(), Some(&list));
            assert_eq!(imported.unknown, [(EXPERIMENTAL_TYPECODE, vec![0; 32])]);
            assert_eq!(imported.encode(&MAIN_NETWORK), Ok(encoded));

            // A consumer ignores the unknown item when deriving an address.
            let request = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252);
            let (default_address, default_index) = imported
                .default_address(request)
                .expect("the unknown item does not prevent address derivation");
            assert_eq!(default_index, DiversifierIndex::new());
            assert_eq!(default_address.zip273(), Some(&receiver(1)));
            assert!(default_address.unknown().is_empty());

            let second_index = DiversifierIndex::from(1u32);
            let (second_address, found_index) = imported
                .find_address(second_index, request)
                .expect("index 1 is within the list");
            assert_eq!(found_index, second_index);
            assert_eq!(second_address.zip273(), Some(&receiver(2)));
            assert!(second_address.unknown().is_empty());

            let exhausted_index = DiversifierIndex::from(2u32);
            assert!(matches!(
                imported.address(exhausted_index, request),
                Err(AddressGenerationError::Zip273IndexNotAuthorized(index))
                    if index == exhausted_index
            ));

            // The replacement of the list keeps the unknown item.
            let new_list = receivers(&[3]);
            let replaced = imported
                .with_zip273_receivers(new_list.clone(), None)
                .expect("an unknown item does not prevent the addition of a list");
            assert_eq!(replaced.zip273(), Some(&new_list));
            assert_eq!(replaced.unknown, [(EXPERIMENTAL_TYPECODE, vec![0; 32])]);
        }

        #[cfg(not(feature = "orchard"))]
        #[test]
        fn zip273_receivers_may_be_added_to_an_orchard_key_without_the_orchard_feature() {
            // Without the `orchard` feature, this crate keeps an Orchard item as opaque data.
            let list = receivers(&[1, 2]);
            let with_list = uivk_from_items(vec![orchard_ivk_item()])
                .with_zip273_receivers(list.clone(), None)
                .expect("an Orchard item may accompany a post-quantum P2SH item");
            assert_eq!(
                with_list,
                uivk_from_items(vec![orchard_ivk_item(), Ivk::Zip273(list)])
            );
        }

        #[cfg(not(feature = "orchard"))]
        #[test]
        fn a_decoded_uivk_does_not_record_the_orchard_item_that_its_encoding_lacks() {
            for (index_mapping, exp_default) in
                [(None, true), (Some(Zip273IndexMapping::empty()), false)]
            {
                let derived = UnifiedIncomingViewingKey {
                    unconverted_typecodes: vec![Typecode::ORCHARD.into()],
                    ..uivk_from_items(vec![Ivk::Zip273(receivers(&[0xFF]))])
                        .with_zip273_receivers(receivers(&[1]), index_mapping)
                        .unwrap()
                };
                let decoded = UnifiedIncomingViewingKey::decode(
                    &MAIN_NETWORK,
                    &derived.encode(&MAIN_NETWORK).unwrap(),
                )
                .unwrap();
                let has_default = |key: &UnifiedIncomingViewingKey| {
                    key.default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                        .is_ok()
                };

                assert!(!has_default(&derived));
                assert_eq!(has_default(&decoded), exp_default);
            }
        }

        #[cfg(not(feature = "orchard"))]
        #[test]
        fn disabled_orchard_item_prevents_zip273_only_default_address() {
            let imported = uivk_from_items(vec![orchard_ivk_item(), Ivk::Zip273(receivers(&[1]))]);
            // A UIVK derived from a UFVK records disabled items as unconverted typecodes.
            let derived = UnifiedIncomingViewingKey {
                unknown: vec![],
                unconverted_typecodes: vec![Typecode::ORCHARD.into()],
                ..imported.clone()
            };

            for key in [imported, derived] {
                assert_eq!(
                    key.to_receiver_requirements(Epoch::Zip252).err(),
                    Some(ReceiverRequirementError::NoShieldedReceiver)
                );
                assert!(matches!(
                    key.default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252)),
                    Err(AddressGenerationError::NoSatisfiableReceiver)
                ));
            }
        }

        #[test]
        fn extended_receiver_list_subsumes_the_list_it_extends() {
            let first = uivk_from_items(vec![Ivk::Zip273(receivers(&[1, 2]))]);
            let second = uivk_from_items(vec![Ivk::Zip273(receivers(&[1, 2, 3]))]);
            assert!(second.subsumes(&first));
            assert!(!first.subsumes(&second));
            assert_ne!(first, second);
        }

        #[test]
        fn receiver_list_with_a_changed_entry_does_not_subsume_the_original() {
            let original = uivk_from_items(vec![Ivk::Zip273(receivers(&[1, 2]))]);
            let changed = uivk_from_items(vec![Ivk::Zip273(receivers(&[1, 9, 3]))]);
            assert!(!changed.subsumes(&original));
            assert!(!original.subsumes(&changed));
        }

        /// The request for an Orchard receiver and a post-quantum P2SH receiver, with the
        /// given requirement for the latter.
        #[cfg(feature = "orchard")]
        fn orchard_and_zip273_request(zip273: ReceiverRequirement) -> UnifiedAddressRequest {
            UnifiedAddressRequest::Custom(
                ReceiverRequirements::ORCHARD
                    .with_zip273(zip273)
                    .expect("an Orchard receiver may accompany a post-quantum P2SH receiver"),
            )
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn address_within_receiver_list_holds_the_entry_at_its_index() {
            let uivk = uivk_from_items(vec![orchard_ivk_item(), Ivk::Zip273(receivers(&[1, 2]))]);
            let j = DiversifierIndex::from(1u32);
            let ua = uivk
                .address(j, orchard_and_zip273_request(Require))
                .expect("index 1 is within the list");
            assert_eq!(ua.zip273(), Some(&receiver(2)));
            assert_eq!(uivk.decrypt_diversifiers(&ua), BTreeSet::from([j]));
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn address_beyond_receiver_list_fails_when_receiver_is_required() {
            let uivk = uivk_from_items(vec![orchard_ivk_item(), Ivk::Zip273(receivers(&[1, 2]))]);
            let j = DiversifierIndex::from(2u32);
            assert!(matches!(
                uivk.address(j, orchard_and_zip273_request(Require)),
                Err(AddressGenerationError::Zip273IndexNotAuthorized(index)) if index == j
            ));
            assert!(matches!(
                uivk.find_address(j, orchard_and_zip273_request(Require)),
                Err(AddressGenerationError::Zip273IndexNotAuthorized(index)) if index == j
            ));
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn address_beyond_receiver_list_omits_receiver_when_receiver_is_allowed() {
            let uivk = uivk_from_items(vec![orchard_ivk_item(), Ivk::Zip273(receivers(&[1, 2]))]);
            let ua = uivk
                .address(
                    DiversifierIndex::from(2u32),
                    orchard_and_zip273_request(Allow),
                )
                .expect("the Orchard receiver exists at every index");
            assert!(ua.has_orchard());
            assert!(!ua.has_zip273());
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn required_receiver_from_key_without_receiver_list_is_not_supported() {
            let uivk = uivk_from_items(vec![orchard_ivk_item()]);
            assert!(matches!(
                uivk.receiver_requirements(orchard_and_zip273_request(Require)),
                Err(AddressGenerationError::ReceiverTypeNotSupported(
                    Typecode::ZIP273
                ))
            ));
            assert!(matches!(
                uivk.address(DiversifierIndex::new(), orchard_and_zip273_request(Require)),
                Err(AddressGenerationError::NoSatisfiableReceiver)
            ));
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn requirements_of_orchard_and_zip273_key_require_both_receivers() {
            let uivk = uivk_from_items(vec![orchard_ivk_item(), Ivk::Zip273(receivers(&[1]))]);
            let requirements = uivk.to_receiver_requirements(Epoch::Zip252).unwrap();
            assert_eq!(requirements.orchard(), Require);
            assert_eq!(requirements.sapling(), Omit);
            assert_eq!(requirements.p2pkh(), Omit);
            assert_eq!(requirements.zip273(), Require);

            let (ua, j) = uivk
                .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                .unwrap();
            assert_eq!(j, DiversifierIndex::new());
            assert!(ua.has_orchard());
            assert_eq!(ua.zip273(), Some(&receiver(1)));
        }

        #[test]
        fn all_available_keys_of_zip273_only_key_give_zip273_only_address() {
            let uivk = uivk_from_items(vec![Ivk::Zip273(receivers(&[1, 2]))]);
            let (ua, j) = uivk
                .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                .expect("index 0 is within the list");
            assert_eq!(j, DiversifierIndex::new());
            assert!(!ua.has_orchard());
            assert_eq!(ua.zip273(), Some(&receiver(1)));
        }

        #[test]
        fn reimported_extended_list_keeps_the_receivers_at_earlier_indices() {
            let first = uivk_from_items(vec![Ivk::Zip273(receivers(&[1, 2]))]);
            let second = uivk_from_items(vec![Ivk::Zip273(receivers(&[1, 2, 3]))]);
            let request = UnifiedAddressRequest::ZIP273_ONLY;

            for j in 0u32..2 {
                let j = DiversifierIndex::from(j);
                assert_eq!(
                    first.address(j, request).unwrap(),
                    second.address(j, request).unwrap()
                );
            }

            let j = DiversifierIndex::from(2u32);
            assert_eq!(
                second.address(j, request).unwrap().zip273(),
                Some(&receiver(3))
            );
            assert!(matches!(
                first.address(j, request),
                Err(AddressGenerationError::Zip273IndexNotAuthorized(_))
            ));
        }

        #[test]
        fn key_without_receiver_list_does_not_subsume_a_key_with_one() {
            let with_list = uivk_from_items(vec![Ivk::Zip273(receivers(&[1]))]);
            #[cfg(feature = "orchard")]
            {
                let without_list = uivk_from_items(vec![orchard_ivk_item()]);
                assert!(!without_list.subsumes(&with_list));
            }
            assert!(with_list.subsumes(&with_list));
        }

        #[test]
        fn existing_requirements_omit_zip273_receiver() {
            for requirements in [
                ReceiverRequirements::ALLOW_ALL,
                ReceiverRequirements::SHIELDED,
                ReceiverRequirements::ORCHARD,
                ReceiverRequirements::TRANSPARENT_ONLY,
            ] {
                assert_eq!(requirements.zip273(), Omit);
            }
        }

        #[test]
        fn orchard_requirements_accept_zip273_requirement() {
            let requirements = ReceiverRequirements::ORCHARD
                .with_zip273(Require)
                .expect("an Orchard receiver may accompany a post-quantum P2SH receiver");
            assert_eq!(requirements.orchard(), Require);
            assert_eq!(requirements.sapling(), Omit);
            assert_eq!(requirements.p2pkh(), Omit);
            assert_eq!(requirements.zip273(), Require);
        }

        #[test]
        fn zip273_requirement_beside_sapling_or_p2pkh_is_rejected() {
            for requirements in [
                ReceiverRequirements::ALLOW_ALL,
                ReceiverRequirements::SHIELDED,
                ReceiverRequirements::unsafe_new(Require, Omit, Allow),
            ] {
                for zip273 in [Allow, Require] {
                    assert_eq!(
                        requirements.with_zip273(zip273).err(),
                        Some(ReceiverRequirementError::IncompatibleWithZip273)
                    );
                }
                assert!(requirements.with_zip273(Omit).is_ok());
            }
        }

        #[test]
        fn zip273_only_requirements_require_only_zip273_receiver() {
            let requirements = ReceiverRequirements::ZIP273_ONLY;
            assert_eq!(requirements.orchard(), Omit);
            assert_eq!(requirements.sapling(), Omit);
            assert_eq!(requirements.p2pkh(), Omit);
            assert_eq!(requirements.zip273(), Require);
        }

        #[test]
        fn intersection_with_zip273_only_operand_is_zip273_only() {
            let intersected = ReceiverRequirements::ZIP273_ONLY
                .intersect(&ReceiverRequirements::ZIP273_ONLY)
                .expect("an operand intersected with itself is compatible");
            assert_eq!(intersected.orchard(), Omit);
            assert_eq!(intersected.zip273(), Require);

            let orchard_allowed = ReceiverRequirements::unsafe_new(Allow, Omit, Omit)
                .with_zip273(Allow)
                .unwrap();
            let intersected = ReceiverRequirements::ZIP273_ONLY
                .intersect(&orchard_allowed)
                .expect("a post-quantum P2SH only operand keeps the intersection so");
            assert_eq!(intersected.orchard(), Omit);
            assert_eq!(intersected.zip273(), Require);
        }

        #[test]
        fn intersection_keeps_the_stronger_zip273_requirement() {
            let required = ReceiverRequirements::ORCHARD.with_zip273(Require).unwrap();
            let allowed = ReceiverRequirements::unsafe_new(Allow, Omit, Omit)
                .with_zip273(Allow)
                .unwrap();
            let intersected = required.intersect(&allowed).unwrap();
            assert_eq!(intersected.orchard(), Require);
            assert_eq!(intersected.zip273(), Require);
        }

        #[test]
        fn intersection_of_required_and_omitted_zip273_receiver_is_conflict() {
            let required = ReceiverRequirements::ORCHARD.with_zip273(Require).unwrap();
            assert_eq!(
                required.intersect(&ReceiverRequirements::ORCHARD).err(),
                Some(ReceiverRequirementError::Conflict)
            );
        }
    }

    /// Tests of the receivers that an address has by default in each epoch, and of
    /// [`UnifiedAddress::prune_to_request`].
    #[cfg(all(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    mod epochs {
        use alloc::vec;
        use proptest::prelude::*;
        use zcash_address::unified::{
            Zip273IndexMapping, Zip273Receivers, testing::arb_zip273_receiver,
        };
        use zcash_protocol::{
            consensus::{BlockHeight, Network, testing::arb_block_height},
            zip315::{self, Epoch, testing::arb_epoch},
        };
        use zip32::DiversifierIndex;

        use crate::{
            address::{Address, UnifiedAddress},
            keys::{
                AddressGenerationError,
                ReceiverRequirement::{self, Allow, Omit, Require},
                ReceiverRequirementError, UnifiedAddressRequest, UnifiedFullViewingKey,
                UnifiedIncomingViewingKey,
                testing::arb_unified_spending_key,
            },
        };

        fn arb_requirement() -> impl Strategy<Value = ReceiverRequirement> {
            prop_oneof![Just(Allow), Just(Omit), Just(Require)]
        }

        /// An arbitrary epoch in which Unified Addresses exist.
        pub(super) fn arb_unified_address_epoch() -> impl Strategy<Value = Epoch> {
            arb_epoch().prop_filter("the epoch has Unified Addresses", |epoch| {
                epoch.has_unified_addresses()
            })
        }

        /// Wallet defaults that change from [`Epoch::Zip205`] to [`Epoch::Zip252`] at height
        /// `nu5`, and to [`Epoch::Zip219`] at height `nu8`. The first epoch begins at height
        /// `sapling`.
        struct Defaults {
            sapling: BlockHeight,
            nu5: BlockHeight,
            nu8: BlockHeight,
        }

        impl zip315::Parameters for Defaults {
            fn epoch(&self, height: BlockHeight) -> Option<Epoch> {
                [
                    (self.nu8, Epoch::Zip219),
                    (self.nu5, Epoch::Zip252),
                    (self.sapling, Epoch::Zip205),
                ]
                .into_iter()
                .find_map(|(start, epoch)| (height >= start).then_some(epoch))
            }
        }

        const DEFAULTS: Defaults = Defaults {
            sapling: BlockHeight::from_u32(10),
            nu5: BlockHeight::from_u32(20),
            nu8: BlockHeight::from_u32(30),
        };

        fn arb_custom_request() -> impl Strategy<Value = UnifiedAddressRequest> {
            (arb_requirement(), arb_requirement(), arb_requirement()).prop_filter_map(
                "a request allows a shielded receiver",
                |(orchard, sapling, p2pkh)| {
                    UnifiedAddressRequest::custom(orchard, sapling, p2pkh).ok()
                },
            )
        }

        proptest! {
            #[test]
            fn a_new_address_omits_the_sapling_receiver_only_in_the_zip_219_epoch(
                usk in arb_unified_spending_key(Network::MainNetwork),
                epoch in arb_unified_address_epoch(),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();

                let (address, _) = ufvk
                    .default_address(UnifiedAddressRequest::AllAvailableKeys(epoch))
                    .unwrap();

                prop_assert!(address.has_orchard());
                prop_assert_eq!(address.has_sapling(), epoch == Epoch::Zip252);
                prop_assert!(address.has_transparent());
            }

            #[test]
            fn the_default_address_has_the_same_diversifier_index_in_every_epoch(
                usk in arb_unified_spending_key(Network::MainNetwork),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
                let (exp_index, _) = ufvk.sapling().unwrap().default_address();

                for epoch in [Epoch::Zip252, Epoch::Zip219] {
                    let request = UnifiedAddressRequest::AllAvailableKeys(epoch);
                    let (address, index) = ufvk.default_address(request).unwrap();

                    prop_assert_eq!(index, exp_index);
                    prop_assert_eq!(uivk.default_address(request).unwrap(), (address, index));
                }
                for height in [DEFAULTS.sapling, DEFAULTS.nu5, DEFAULTS.nu8] {
                    let (_, index) = ufvk.default_address_at_height(&DEFAULTS, height).unwrap();

                    prop_assert_eq!(index, exp_index);
                }
            }

            #[test]
            fn when_an_epoch_begins_the_default_address_changes_to_the_receivers_of_the_epoch(
                usk in arb_unified_spending_key(Network::MainNetwork),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let default_at = |height| {
                    ufvk.default_address_at_height(&DEFAULTS, height).map(|(address, _)| address)
                };
                let (_, sapling) = ufvk.sapling().unwrap().default_address();
                let (all_receivers, _) = ufvk
                    .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                    .unwrap();
                let without_sapling = all_receivers
                    .prune_to_request(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip219))
                    .unwrap();

                prop_assert_eq!(all_receivers.sapling(), Some(&sapling));
                prop_assert!(matches!(
                    default_at(DEFAULTS.sapling - 1),
                    Err(AddressGenerationError::NoSatisfiableReceiver)
                ));
                for height in [DEFAULTS.sapling, DEFAULTS.nu5 - 1] {
                    prop_assert_eq!(default_at(height).unwrap(), Address::from(sapling));
                }
                for height in [DEFAULTS.nu5, DEFAULTS.nu8 - 1] {
                    prop_assert_eq!(
                        default_at(height).unwrap(),
                        Address::from(all_receivers.clone())
                    );
                }
                prop_assert_eq!(
                    default_at(DEFAULTS.nu8).unwrap(),
                    Address::from(without_sapling)
                );
            }

            #[test]
            fn before_unified_addresses_a_transparent_only_key_has_a_bare_transparent_address(
                usk in arb_unified_spending_key(Network::MainNetwork),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let transparent_only =
                    UnifiedFullViewingKey::new(ufvk.p2pkh().cloned(), None, None).unwrap();

                let (address, index) = transparent_only
                    .default_address_at_height(&DEFAULTS, DEFAULTS.sapling)
                    .unwrap();
                let (unified, unified_index) = transparent_only
                    .default_address_at_height(&DEFAULTS, DEFAULTS.nu5)
                    .unwrap();

                let Address::Unified(unified) = unified else {
                    return Err(TestCaseError::fail("the default address is a Unified Address"));
                };
                let exp_receiver = unified.transparent().and_then(|r| r.legacy().copied());
                prop_assert!(exp_receiver.is_some());
                prop_assert_eq!(Some(address), exp_receiver.map(Address::from));
                prop_assert_eq!(index, unified_index);
            }

            #[test]
            fn before_unified_addresses_a_key_without_a_sapling_item_that_has_an_orchard_item_has_no_default_address(
                usk in arb_unified_spending_key(Network::MainNetwork),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let without_sapling = UnifiedFullViewingKey::new(
                    ufvk.p2pkh().cloned(),
                    None,
                    ufvk.orchard().cloned(),
                )
                .unwrap();

                prop_assert!(matches!(
                    without_sapling.default_address_at_height(&DEFAULTS, DEFAULTS.sapling),
                    Err(AddressGenerationError::NoSatisfiableReceiver)
                ));
            }

            #[test]
            fn a_key_with_a_post_quantum_list_has_default_index_0_if_its_sapling_item_rejects_the_index(
                usk in arb_unified_spending_key(Network::MainNetwork),
                zip273 in arb_zip273_receiver(),
            ) {
                let index = DiversifierIndex::new();
                let uivk = usk
                    .to_unified_full_viewing_key()
                    .to_unified_incoming_viewing_key()
                    .unwrap();
                let sapling_at_index = uivk.sapling().as_ref().unwrap().address_at(index);
                let with_list = UnifiedIncomingViewingKey::new(
                    None,
                    uivk.sapling().clone(),
                    None,
                    vec![],
                    None,
                    None,
                    vec![],
                )
                .with_zip273_receivers(Zip273Receivers::from_receivers(&[zip273]).unwrap(), None)
                .unwrap();

                let (_, unified_index) = with_list
                    .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                    .unwrap();
                let before_unified =
                    with_list.default_address_at_height(&DEFAULTS, DEFAULTS.sapling);

                prop_assert_eq!(unified_index, index);
                match sapling_at_index {
                    Some(exp_address) => prop_assert_eq!(
                        before_unified.unwrap(),
                        (Address::from(exp_address), index)
                    ),
                    None => prop_assert!(matches!(
                        before_unified,
                        Err(AddressGenerationError::NoSatisfiableReceiver)
                    )),
                }
            }

            #[test]
            fn a_key_that_authorizes_no_post_quantum_address_has_the_default_address_of_its_sapling_item(
                usk in arb_unified_spending_key(Network::MainNetwork),
                zip273 in arb_zip273_receiver(),
            ) {
                let sapling = usk
                    .to_unified_full_viewing_key()
                    .to_unified_incoming_viewing_key()
                    .unwrap()
                    .sapling()
                    .clone();
                let (index, exp_receiver) = sapling
                    .as_ref()
                    .unwrap()
                    .find_address(DiversifierIndex::new())
                    .unwrap();
                let monitoring_only =
                    UnifiedIncomingViewingKey::new(None, sapling, None, vec![], None, None, vec![])
                        .with_zip273_receivers(
                            Zip273Receivers::from_receivers(&[zip273]).unwrap(),
                            Some(Zip273IndexMapping::empty()),
                        )
                        .unwrap();

                let before_unified = monitoring_only
                    .default_address_at_height(&DEFAULTS, DEFAULTS.sapling)
                    .unwrap();
                let (unified, unified_index) = monitoring_only
                    .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                    .unwrap();

                prop_assert_eq!(before_unified, (Address::from(exp_receiver), index));
                prop_assert_eq!(unified_index, index);
                prop_assert_eq!(unified.sapling(), Some(&exp_receiver));
                prop_assert!(unified.zip273().is_none());
            }

            #[test]
            fn before_unified_addresses_a_unified_address_request_has_no_result(
                usk in arb_unified_spending_key(Network::MainNetwork),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
                let request = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip205);
                let (address, _) = ufvk
                    .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
                    .unwrap();

                prop_assert!(ufvk.default_address(request).is_err());
                prop_assert_eq!(address.prune_to_request(request), None);
                prop_assert!(matches!(
                    uivk.to_receiver_requirements(Epoch::Zip205),
                    Err(ReceiverRequirementError::NoUnifiedAddresses(Epoch::Zip205))
                ));
            }

            #[test]
            fn a_key_without_an_orchard_item_keeps_its_sapling_receiver_in_every_epoch(
                usk in arb_unified_spending_key(Network::MainNetwork),
                epoch in arb_unified_address_epoch(),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let without_orchard = UnifiedFullViewingKey::new(
                    ufvk.p2pkh().cloned(),
                    ufvk.sapling().cloned(),
                    None,
                )
                .unwrap();
                let request = UnifiedAddressRequest::AllAvailableKeys(epoch);

                let (address, _) = without_orchard.default_address(request).unwrap();
                let pruned = address.prune_to_request(request);

                prop_assert!(address.has_sapling());
                prop_assert!(address.has_transparent());
                prop_assert_eq!(pruned, Some(address));
            }

            /// Pruning an address that was generated in an earlier epoch gives the address that
            /// the key derives at the same diversifier index in the later epoch.
            #[test]
            fn an_address_pruned_to_an_epoch_equals_the_address_derived_in_that_epoch(
                usk in arb_unified_spending_key(Network::MainNetwork),
                start in any::<u64>(),
                epoch in arb_unified_address_epoch(),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let earlier = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252);
                let request = UnifiedAddressRequest::AllAvailableKeys(epoch);
                let (address, index) = ufvk
                    .find_address(DiversifierIndex::from(start % (1 << 31)), earlier)
                    .unwrap();
                let exp_address = ufvk.address(index, request).unwrap();

                let pruned = address.prune_to_request(request);

                prop_assert_eq!(pruned, Some(exp_address));
            }

            #[test]
            fn an_address_pruned_to_a_custom_request_equals_the_address_derived_for_that_request(
                usk in arb_unified_spending_key(Network::MainNetwork),
                request in arb_custom_request(),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let all_receivers = UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252);
                let (address, index) = ufvk.default_address(all_receivers).unwrap();
                let exp_address = ufvk.address(index, request).unwrap();

                let pruned = address.prune_to_request(request);

                prop_assert_eq!(pruned, Some(exp_address));
            }

            #[test]
            fn an_address_that_lacks_a_required_receiver_has_no_pruned_form(
                usk in arb_unified_spending_key(Network::MainNetwork),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let (address, _) = ufvk.default_address(UnifiedAddressRequest::ORCHARD).unwrap();

                for request in [
                    UnifiedAddressRequest::unsafe_custom(Allow, Require, Allow),
                    UnifiedAddressRequest::unsafe_custom(Allow, Allow, Require),
                    UnifiedAddressRequest::unsafe_custom(Omit, Allow, Allow),
                    UnifiedAddressRequest::ZIP273_ONLY,
                ] {
                    prop_assert_eq!(address.prune_to_request(request), None);
                }
            }

            #[test]
            fn pruning_keeps_the_expiry_metadata_and_the_post_quantum_receiver(
                usk in arb_unified_spending_key(Network::MainNetwork),
                zip273 in arb_zip273_receiver(),
                expiry_height in proptest::option::of(arb_block_height()),
                expiry_time in proptest::option::of(any::<u64>()),
                epoch in arb_unified_address_epoch(),
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let (source, _) = ufvk.default_address(UnifiedAddressRequest::ORCHARD).unwrap();
                let with_both = UnifiedAddress::from_zip273_receiver(
                    source.orchard().copied(),
                    zip273,
                    expiry_height,
                    expiry_time,
                );
                let exp_pq_only = UnifiedAddress::from_zip273_receiver(
                    None,
                    zip273,
                    expiry_height,
                    expiry_time,
                );

                let for_epoch =
                    with_both.prune_to_request(UnifiedAddressRequest::AllAvailableKeys(epoch));
                let pq_only = with_both.prune_to_request(UnifiedAddressRequest::ZIP273_ONLY);

                prop_assert_eq!(for_epoch, Some(with_both));
                prop_assert_eq!(pq_only, Some(exp_pq_only));
            }
        }
    }

    /// Tests of [`UnifiedIncomingViewingKey::is_transparent_only`] and
    /// [`UnifiedIncomingViewingKey::derives_at_transparent_index`].
    #[cfg(all(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    mod transparent_only {
        use alloc::{vec, vec::Vec};

        use proptest::{array::uniform32, prelude::*};
        use zcash_address::unified::{
            self, Container, Encoding, Ivk, Zip273Receiver, Zip273Receivers, Zip273Scheme,
        };
        use zcash_protocol::consensus::{MAIN_NETWORK, Network};
        use zip32::DiversifierIndex;

        use super::zip273::uivk_from_items;
        use crate::{
            address::TransparentReceiver,
            keys::{
                ReceiverRequirement::{self, Allow, Omit, Require},
                ReceiverRequirements, UnifiedFullViewingKey, UnifiedIncomingViewingKey,
                UnifiedSpendingKey,
                testing::{arb_transparent_allowing_request, arb_unified_spending_key},
                transparent::{
                    IncomingViewingKey as _, NonHardenedChildIndex,
                    testing::arb_non_hardened_child_index,
                },
            },
        };

        /// A data typecode in the experimental range `0xFFFA..=0xFFFF` of ZIP 316, which has
        /// no meaning in any revision, so this build cannot interpret an item with it.
        const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

        /// Returns the data items of `uivk`.
        fn items_of(uivk: &UnifiedIncomingViewingKey) -> Vec<Ivk> {
            let encoded = uivk.encode(&MAIN_NETWORK).expect("the key encodes");
            let (_, _, container) = unified::Uivk::decode(&encoded).expect("the key decodes");
            container.items()
        }

        /// Returns a UIVK of every shape that the tests distinguish, derived from `usk` and
        /// `commitments`, each with whether it is transparent-only: every combination of a
        /// transparent, a Sapling and an Orchard item; a post-quantum P2SH list alone and beside
        /// an Orchard item; and a transparent item beside an item that this build cannot
        /// interpret.
        fn key_shapes(
            usk: &UnifiedSpendingKey,
            commitments: &[[u8; 32]; 2],
        ) -> Vec<(UnifiedIncomingViewingKey, bool)> {
            let ufvk = usk.to_unified_full_viewing_key();
            let transparent = ufvk.p2pkh().cloned();
            let sapling = ufvk.sapling().cloned();
            let orchard = ufvk.orchard().cloned();

            let mut shapes = vec![];
            for (has_t, has_s, has_o) in [
                (true, false, false),
                (false, true, false),
                (false, false, true),
                (true, true, false),
                (true, false, true),
                (false, true, true),
                (true, true, true),
            ] {
                let uivk = UnifiedFullViewingKey::new(
                    transparent.clone().filter(|_| has_t),
                    sapling.clone().filter(|_| has_s),
                    orchard.clone().filter(|_| has_o),
                )
                .expect("the key has an item")
                .to_unified_incoming_viewing_key()
                .unwrap();
                shapes.push((uivk, has_t && !has_s && !has_o));
            }

            let list = Zip273Receivers::from_receivers(
                &commitments.map(|c| Zip273Receiver::from_parts(Zip273Scheme::BONSAI, c)),
            )
            .expect("the list is not empty");
            shapes.push((uivk_from_items(vec![Ivk::Zip273(list.clone())]), false));

            let orchard_only = UnifiedFullViewingKey::new(None, None, orchard)
                .expect("the key has an item")
                .to_unified_incoming_viewing_key()
                .unwrap();
            let mut orchard_and_list = items_of(&orchard_only);
            orchard_and_list.push(Ivk::Zip273(list));
            shapes.push((uivk_from_items(orchard_and_list), false));

            let transparent_only = UnifiedFullViewingKey::new(transparent, None, None)
                .expect("the key has an item")
                .to_unified_incoming_viewing_key()
                .unwrap();
            let mut transparent_and_unknown = items_of(&transparent_only);
            transparent_and_unknown.push(Ivk::Unknown {
                typecode: EXPERIMENTAL_TYPECODE,
                data: commitments[0].to_vec(),
            });
            shapes.push((uivk_from_items(transparent_and_unknown), false));

            shapes
        }

        /// Returns every set of requirements over the three receiver types that can be
        /// constructed, and `TRANSPARENT_ONLY`.
        fn all_requirements() -> Vec<ReceiverRequirements> {
            let values = [Require, Allow, Omit];
            let mut all = vec![ReceiverRequirements::TRANSPARENT_ONLY];
            for orchard in values {
                for sapling in values {
                    for p2pkh in values {
                        if let Ok(r) = ReceiverRequirements::new(orchard, sapling, p2pkh) {
                            all.push(r);
                        }
                    }
                }
            }
            all
        }

        proptest! {
            /// A key is transparent-only exactly when its only item is a transparent one, and
            /// exactly then `to_receiver_requirements` requires a transparent receiver and omits
            /// both shielded ones.
            #[test]
            fn transparent_only_keys_are_exactly_those_with_only_a_transparent_item(
                usk in arb_unified_spending_key(Network::MainNetwork),
                commitments in uniform32(any::<u8>()).prop_flat_map(|a| {
                    uniform32(any::<u8>()).prop_map(move |b| [a, b])
                }),
                epoch in super::epochs::arb_unified_address_epoch(),
            ) {
                for (uivk, exp_transparent_only) in key_shapes(&usk, &commitments) {
                    prop_assert_eq!(uivk.is_transparent_only(), exp_transparent_only);
                    let requirements_are_transparent_only = matches!(
                        uivk.to_receiver_requirements(epoch),
                        Ok(r) if r.orchard() == Omit && r.sapling() == Omit && r.p2pkh() == Require
                    );
                    prop_assert_eq!(requirements_are_transparent_only, exp_transparent_only);
                }
            }

            /// An address is derived at a transparent child index exactly when the requirements
            /// require a transparent receiver, or allow one and the key is transparent-only.
            #[test]
            fn derives_at_transparent_index_follows_the_p2pkh_requirement(
                usk in arb_unified_spending_key(Network::MainNetwork),
                commitments in uniform32(any::<u8>()).prop_flat_map(|a| {
                    uniform32(any::<u8>()).prop_map(move |b| [a, b])
                }),
            ) {
                for (uivk, transparent_only) in key_shapes(&usk, &commitments) {
                    for requirements in all_requirements() {
                        let exp_derives = match requirements.p2pkh() {
                            ReceiverRequirement::Require => true,
                            ReceiverRequirement::Allow => transparent_only,
                            ReceiverRequirement::Omit => false,
                        };
                        prop_assert_eq!(
                            uivk.derives_at_transparent_index(&requirements),
                            exp_derives
                        );
                    }
                }
            }

            /// A transparent-only key serves every transparent-allowing request at each
            /// transparent child index, with the transparent address of that index, and at no
            /// index beyond the transparent child indices.
            #[test]
            fn transparent_only_key_derives_only_at_transparent_child_indices(
                usk in arb_unified_spending_key(Network::MainNetwork),
                request in arb_transparent_allowing_request(),
                index in arb_non_hardened_child_index(u32::MAX),
                beyond in (u64::from(NonHardenedChildIndex::MAX.index()) + 1)..=u64::MAX,
            ) {
                let ufvk = usk.to_unified_full_viewing_key();
                let external = ufvk.p2pkh().expect("the key has a transparent item").clone();
                let uivk = UnifiedFullViewingKey::new(Some(external.clone()), None, None)
                    .expect("the key has an item")
                    .to_unified_incoming_viewing_key().unwrap();
                prop_assert!(uivk.is_transparent_only());

                let ua = uivk
                    .address(DiversifierIndex::from(index), request)
                    .expect("a transparent child index serves the request");
                let exp_address = external
                    .derive_external_ivk()
                    .expect("the external scope is derivable")
                    .derive_address(index)
                    .expect("the index is valid");
                prop_assert_eq!(
                    ua.transparent().and_then(TransparentReceiver::legacy),
                    Some(&exp_address)
                );
                prop_assert!(uivk.address(DiversifierIndex::from(beyond), request).is_err());
            }
        }
    }

    /// A birthday height survives encoding and decoding, is retained in a derived UIVK, and
    /// does not prevent a Revision 0 encoding.
    #[test]
    #[cfg(all(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    fn birthday_height_roundtrip_and_uivk_derivation() {
        use zcash_protocol::consensus::BlockHeight;

        const BIRTHDAY_HEIGHT: u32 = 2_000_000;
        let birthday_height = BlockHeight::from_u32(BIRTHDAY_HEIGHT);

        let ufvk = UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &[0; 32], AccountId::ZERO)
            .expect("the seed yields a valid spending key")
            .to_unified_full_viewing_key()
            .with_birthday_height(Some(birthday_height))
            .expect("the key has no expiry height");
        assert_eq!(ufvk.birthday_height(), Some(birthday_height));

        let ufvk_encoded = ufvk.encode(&MAIN_NETWORK).unwrap();
        assert_eq!(
            ufvk_encoded,
            ufvk.encode_revision(&MAIN_NETWORK, Revision::R0).unwrap()
        );
        let ufvk_decoded = UnifiedFullViewingKey::decode(&MAIN_NETWORK, &ufvk_encoded).unwrap();
        assert_eq!(ufvk_decoded.birthday_height(), Some(birthday_height));

        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
        assert_eq!(uivk.birthday_height(), Some(birthday_height));
        let uivk_encoded = uivk.encode(&MAIN_NETWORK).unwrap();
        assert_eq!(
            uivk_encoded,
            uivk.encode_revision(&MAIN_NETWORK, Revision::R0).unwrap()
        );
        let uivk_decoded = UnifiedIncomingViewingKey::decode(&MAIN_NETWORK, &uivk_encoded).unwrap();
        assert_eq!(uivk_decoded.birthday_height(), Some(birthday_height));

        let cleared = ufvk.with_birthday_height(None).unwrap();
        assert_eq!(cleared.birthday_height(), None);
    }

    /// A key accepts a birthday height equal to its expiry height, and rejects a greater one.
    #[test]
    #[cfg(all(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    fn birthday_height_not_after_expiry_height() {
        use super::BirthdayHeightError;
        use zcash_address::unified::{Container, MetadataItem, Uitem};
        use zcash_protocol::consensus::BlockHeight;

        const EXPIRY_HEIGHT: u32 = 3_000_000;
        let expiry_height = BlockHeight::from_u32(EXPIRY_HEIGHT);
        let later_height = expiry_height + 1;

        let usk = UnifiedSpendingKey::from_seed(&MAIN_NETWORK, &[0; 32], AccountId::ZERO)
            .expect("the seed yields a valid spending key");
        let r2_encoding = usk
            .to_unified_full_viewing_key()
            .encode_revision(&MAIN_NETWORK, Revision::R2)
            .unwrap();
        let (_, _, container) = unified::Ufvk::decode(&r2_encoding).unwrap();
        let items = container
            .items_as_parsed()
            .iter()
            .cloned()
            .chain(Some(Uitem::Metadata(MetadataItem::ExpiryHeight(
                EXPIRY_HEIGHT,
            ))))
            .collect();
        let ufvk = UnifiedFullViewingKey::parse(
            &unified::Ufvk::try_from_items(Revision::R2, items).unwrap(),
        )
        .unwrap();
        assert_eq!(ufvk.expiry_height(), Some(expiry_height));

        let expected = Err(BirthdayHeightError::AfterExpiry {
            birthday_height: later_height,
            expiry_height,
        });
        let uivk = ufvk.to_unified_incoming_viewing_key().unwrap();
        assert_eq!(
            uivk.clone()
                .with_birthday_height(Some(later_height))
                .map(|k| k.birthday_height()),
            expected.clone()
        );
        assert!(uivk.with_birthday_height(Some(expiry_height)).is_ok());

        assert_eq!(
            ufvk.clone()
                .with_birthday_height(Some(later_height))
                .map(|k| k.birthday_height()),
            expected
        );
        let ufvk = ufvk.with_birthday_height(Some(expiry_height)).unwrap();
        assert_eq!(ufvk.birthday_height(), Some(expiry_height));
    }
}
