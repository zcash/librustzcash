//! Structs for handling supported address types.

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};
use core::{convert::Infallible, fmt};

use transparent::address::TransparentAddress;
use zcash_address::{
    ConversionError, ToAddress, TryFromAddress, ZcashAddress,
    unified::{
        self, Container, Encoding, MetadataItem, MetadataTypecode, Revision, Typecode, Uitem,
    },
};
use zcash_protocol::{
    PoolType, ShieldedPool, TransparentPool,
    consensus::{self, NetworkType},
};

use crate::encoding::{UnifiedDecodingError, UnifiedEncodingError};

#[cfg(feature = "sapling")]
use sapling::PaymentAddress;

#[cfg(any(
    feature = "orchard",
    feature = "sapling",
    feature = "transparent-inputs"
))]
use crate::keys::{
    ReceiverRequirement::{Allow, Omit, Require},
    UnifiedAddressRequest,
};

/// An error that prevents pruning a [`UnifiedAddress`] to a set of item types.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PruneError {
    /// The address holds a MUST-understand metadata item of this type, and the
    /// requested item types do not include it.
    MustUnderstandMetadata(MetadataTypecode),
    /// The pruned address has no encoding at any revision. For example, an address whose
    /// only receiver is a short unknown item is below the minimum encoded length.
    NotRepresentable(unified::ParseError),
}

impl fmt::Display for PruneError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            PruneError::MustUnderstandMetadata(typecode) => write!(
                f,
                "Cannot remove MUST-understand metadata item with typecode {:#04X}",
                u32::from(*typecode)
            ),
            PruneError::NotRepresentable(cause) => {
                write!(f, "The pruned unified address has no encoding: {cause}")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for PruneError {}

/// The transparent receiver of a [`UnifiedAddress`].
///
/// A Unified Address holds at most one transparent receiver. Under [ZIP 273], a Unified
/// Address that holds a post-quantum P2SH receiver holds no P2PKH or P2SH receiver.
///
/// [ZIP 273]: https://zips.z.cash/zip-0273
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransparentReceiver {
    /// A P2PKH or P2SH receiver. A sender pays this receiver with a legacy transparent
    /// output.
    Legacy(TransparentAddress),
    /// A post-quantum P2SH receiver. A sender pays this receiver with a post-quantum
    /// output of format 0.
    Zip273(unified::Zip273Receiver),
}

impl TransparentReceiver {
    /// Returns the P2PKH or P2SH address of this receiver, or `None` for a post-quantum
    /// P2SH receiver.
    pub fn legacy(&self) -> Option<&TransparentAddress> {
        match self {
            TransparentReceiver::Legacy(addr) => Some(addr),
            TransparentReceiver::Zip273(_) => None,
        }
    }

    /// Returns the post-quantum P2SH receiver, or `None` for a P2PKH or P2SH receiver.
    pub fn zip273(&self) -> Option<&unified::Zip273Receiver> {
        match self {
            TransparentReceiver::Legacy(_) => None,
            TransparentReceiver::Zip273(receiver) => Some(receiver),
        }
    }

    /// Returns whether this is a P2PKH or P2SH receiver.
    pub fn is_legacy(&self) -> bool {
        match self {
            TransparentReceiver::Legacy(_) => true,
            TransparentReceiver::Zip273(_) => false,
        }
    }

    /// Returns the typecode of the Unified Address receiver that holds this receiver.
    pub fn typecode(&self) -> Typecode {
        match self {
            TransparentReceiver::Legacy(TransparentAddress::PublicKeyHash(_)) => Typecode::P2PKH,
            TransparentReceiver::Legacy(TransparentAddress::ScriptHash(_)) => Typecode::P2SH,
            TransparentReceiver::Zip273(_) => Typecode::ZIP273,
        }
    }

    /// Returns the Unified Address receiver item that holds this receiver.
    fn to_receiver_item(self) -> unified::Receiver {
        match self {
            TransparentReceiver::Legacy(TransparentAddress::PublicKeyHash(data)) => {
                unified::Receiver::P2pkh(data)
            }
            TransparentReceiver::Legacy(TransparentAddress::ScriptHash(data)) => {
                unified::Receiver::P2sh(data)
            }
            TransparentReceiver::Zip273(receiver) => unified::Receiver::Zip273(receiver),
        }
    }
}

impl From<TransparentAddress> for TransparentReceiver {
    fn from(address: TransparentAddress) -> Self {
        Self::Legacy(address)
    }
}

impl From<unified::Zip273Receiver> for TransparentReceiver {
    fn from(receiver: unified::Zip273Receiver) -> Self {
        Self::Zip273(receiver)
    }
}

/// A Unified Address.
#[derive(Clone, Debug)]
pub struct UnifiedAddress {
    #[cfg(feature = "orchard")]
    orchard: Option<orchard::Address>,
    #[cfg(feature = "sapling")]
    sapling: Option<PaymentAddress>,
    transparent: Option<TransparentReceiver>,
    unknown: Vec<(u32, Vec<u8>)>,
    expiry_height: Option<consensus::BlockHeight>,
    expiry_time: Option<u64>,
    unknown_metadata: Vec<(u32, Vec<u8>)>,
    /// The minimum ZIP 316 revision that [`UnifiedAddress::to_zcash_address`] and
    /// [`UnifiedAddress::encode`] may choose for this address.
    ///
    /// A decoder sets it to the revision of the decoded container, so re-encoding never
    /// downgrades a Revision 2 address, which may hold items whose typecodes this build
    /// does not recognize, to Revision 0. A constructor sets it to Revision 0.
    ///
    /// It is excluded from `PartialEq`: it records how a value was encoded, not which
    /// receivers and metadata the address holds, so the same address decoded from its
    /// Revision 0 and Revision 2 encodings compares equal.
    min_revision: Revision,
}

impl PartialEq for UnifiedAddress {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(feature = "orchard")]
        if self.orchard != other.orchard {
            return false;
        }
        #[cfg(feature = "sapling")]
        if self.sapling != other.sapling {
            return false;
        }
        self.transparent == other.transparent
            && self.unknown == other.unknown
            && self.expiry_height == other.expiry_height
            && self.expiry_time == other.expiry_time
            && self.unknown_metadata == other.unknown_metadata
    }
}

impl Eq for UnifiedAddress {}

impl TryFrom<unified::Address> for UnifiedAddress {
    type Error = &'static str;

    fn try_from(ua: unified::Address) -> Result<Self, Self::Error> {
        Self::from_container(ua).map_err(|typecode| match typecode {
            Typecode::ORCHARD => "Invalid Orchard receiver in Unified Address",
            _ => "Invalid Sapling receiver in Unified Address",
        })
    }
}

impl UnifiedAddress {
    /// Constructs a [`UnifiedAddress`] from a parsed unified container.
    ///
    /// On error, returns the typecode of the first receiver whose data is not a valid
    /// receiver of its type.
    fn from_container(ua: unified::Address) -> Result<Self, Typecode> {
        #[cfg(feature = "orchard")]
        let mut orchard = None;
        #[cfg(feature = "sapling")]
        let mut sapling = None;
        // `zcash_address` rejects an address that holds more than one transparent receiver,
        // so at most one of the arms below sets `transparent`.
        let mut transparent = None;

        let mut unknown: Vec<(u32, Vec<u8>)> = vec![];
        let mut expiry_height = None;
        let mut expiry_time = None;
        let mut unknown_metadata: Vec<(u32, Vec<u8>)> = vec![];

        // We can use as-parsed order here for efficiency, because we're breaking out the
        // receivers we support from the unknown receivers.
        for item in ua.items_as_parsed() {
            match item {
                Uitem::Data(unified::Receiver::Orchard(data)) => {
                    #[cfg(feature = "orchard")]
                    {
                        orchard = Some(
                            Option::from(orchard::Address::from_raw_address_bytes(data))
                                .ok_or(Typecode::ORCHARD)?,
                        );
                    }
                    #[cfg(not(feature = "orchard"))]
                    {
                        unknown.push((Typecode::ORCHARD.into(), data.to_vec()));
                    }
                }

                Uitem::Data(unified::Receiver::Sapling(data)) => {
                    #[cfg(feature = "sapling")]
                    {
                        sapling = Some(PaymentAddress::from_bytes(data).ok_or(Typecode::SAPLING)?);
                    }
                    #[cfg(not(feature = "sapling"))]
                    {
                        unknown.push((Typecode::SAPLING.into(), data.to_vec()));
                    }
                }

                Uitem::Data(unified::Receiver::P2pkh(data)) => {
                    transparent = Some(TransparentReceiver::Legacy(
                        TransparentAddress::PublicKeyHash(*data),
                    ));
                }

                Uitem::Data(unified::Receiver::P2sh(data)) => {
                    transparent = Some(TransparentReceiver::Legacy(
                        TransparentAddress::ScriptHash(*data),
                    ));
                }

                Uitem::Data(unified::Receiver::Zip273(receiver)) => {
                    transparent = Some(TransparentReceiver::Zip273(*receiver));
                }

                Uitem::Data(unified::Receiver::Unknown { typecode, data }) => {
                    unknown.push((*typecode, data.clone()));
                }

                Uitem::Metadata(MetadataItem::ExpiryHeight(h)) => {
                    expiry_height = Some(consensus::BlockHeight::from_u32(*h));
                }

                Uitem::Metadata(MetadataItem::ExpiryTime(t)) => {
                    expiry_time = Some(*t);
                }

                // A consumer must ignore a birthday height in a Unified Address.
                Uitem::Metadata(MetadataItem::BirthdayHeight(_)) => {}

                // No Unified Address can hold an index mapping, and the decoder rejects an
                // address that does.
                Uitem::Metadata(item @ MetadataItem::Zip273IndexMapping(_)) => {
                    return Err(item.combined_typecode());
                }

                Uitem::Metadata(MetadataItem::Unknown { typecode, data }) => {
                    unknown_metadata.push((*typecode, data.clone()));
                }
            }
        }

        let min_revision = ua.revision();
        Ok(Self {
            #[cfg(feature = "orchard")]
            orchard,
            #[cfg(feature = "sapling")]
            sapling,
            transparent,
            unknown,
            expiry_height,
            expiry_time,
            unknown_metadata,
            min_revision,
        })
    }

    /// Constructs a Unified Address from a given set of receivers.
    ///
    /// Returns `None` if the receivers would produce an invalid Unified Address (namely,
    /// if no receiver at all is provided). At least one receiver (transparent or shielded)
    /// must be present.
    ///
    /// An address whose only receiver is transparent has an encoding only at [ZIP 316]
    /// Revision 2, as a transparent-including (`tu`) address.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn from_receivers(
        #[cfg(feature = "orchard")] orchard: Option<orchard::Address>,
        #[cfg(feature = "sapling")] sapling: Option<PaymentAddress>,
        transparent: Option<TransparentAddress>,
        expiry_height: Option<consensus::BlockHeight>,
        expiry_time: Option<u64>,
    ) -> Option<Self> {
        #[cfg(feature = "orchard")]
        let has_orchard = orchard.is_some();
        #[cfg(not(feature = "orchard"))]
        let has_orchard = false;

        #[cfg(feature = "sapling")]
        let has_sapling = sapling.is_some();
        #[cfg(not(feature = "sapling"))]
        let has_sapling = false;

        if has_orchard || has_sapling || transparent.is_some() {
            Some(Self {
                #[cfg(feature = "orchard")]
                orchard,
                #[cfg(feature = "sapling")]
                sapling,
                transparent: transparent.map(TransparentReceiver::Legacy),
                unknown: vec![],
                expiry_height,
                expiry_time,
                unknown_metadata: vec![],
                min_revision: Revision::R0,
            })
        } else {
            None
        }
    }

    /// Constructs a Unified Address that holds a post-quantum P2SH receiver, as specified in
    /// [ZIP 273].
    ///
    /// Under ZIP 273, a producer may place only an Orchard receiver beside a post-quantum
    /// P2SH receiver, so this function takes no other receiver.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `orchard`: the Orchard receiver of the address, if any.
    /// - `zip273`: the post-quantum P2SH receiver of the address.
    /// - `expiry_height`: the [ZIP 316] expiry height metadata of the address, if any.
    /// - `expiry_time`: the [ZIP 316] expiry time metadata of the address, in seconds since
    ///   the Unix epoch, if any.
    ///
    /// Outputs: the address. An address without an Orchard receiver has an encoding only
    /// at [ZIP 316] Revision 2, as a transparent-including (`tu`) address.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn from_zip273_receiver(
        #[cfg(feature = "orchard")] orchard: Option<orchard::Address>,
        zip273: unified::Zip273Receiver,
        expiry_height: Option<consensus::BlockHeight>,
        expiry_time: Option<u64>,
    ) -> Self {
        Self {
            #[cfg(feature = "orchard")]
            orchard,
            #[cfg(feature = "sapling")]
            sapling: None,
            transparent: Some(TransparentReceiver::Zip273(zip273)),
            unknown: vec![],
            expiry_height,
            expiry_time,
            unknown_metadata: vec![],
            min_revision: Revision::R0,
        }
    }

    /// Returns whether this address has an Orchard receiver.
    ///
    /// This method is available irrespective of whether the `orchard` feature flag is enabled.
    pub fn has_orchard(&self) -> bool {
        #[cfg(not(feature = "orchard"))]
        return false;
        #[cfg(feature = "orchard")]
        return self.orchard.is_some();
    }

    /// Returns the Orchard receiver within this Unified Address, if any.
    #[cfg(feature = "orchard")]
    pub fn orchard(&self) -> Option<&orchard::Address> {
        self.orchard.as_ref()
    }

    /// Returns whether this address has a Sapling receiver.
    pub fn has_sapling(&self) -> bool {
        #[cfg(not(feature = "sapling"))]
        return false;

        #[cfg(feature = "sapling")]
        return self.sapling.is_some();
    }

    /// Returns the Sapling receiver within this Unified Address, if any.
    #[cfg(feature = "sapling")]
    pub fn sapling(&self) -> Option<&PaymentAddress> {
        self.sapling.as_ref()
    }

    /// Returns whether this address has a transparent receiver: a P2PKH, P2SH or
    /// post-quantum P2SH receiver.
    pub fn has_transparent(&self) -> bool {
        self.transparent.is_some()
    }

    /// Returns the transparent receiver within this Unified Address, if any.
    pub fn transparent(&self) -> Option<&TransparentReceiver> {
        self.transparent.as_ref()
    }

    /// Returns whether this address has a post-quantum P2SH receiver.
    pub fn has_zip273(&self) -> bool {
        self.zip273().is_some()
    }

    /// Returns the post-quantum P2SH receiver within this Unified Address, if any.
    pub fn zip273(&self) -> Option<&unified::Zip273Receiver> {
        match self.transparent.as_ref()? {
            TransparentReceiver::Zip273(receiver) => Some(receiver),
            TransparentReceiver::Legacy(_) => None,
        }
    }

    /// Returns the set of unknown receivers of the unified address.
    pub fn unknown(&self) -> &[(u32, Vec<u8>)] {
        &self.unknown
    }

    /// Returns the expiry height metadata for this address, if present.
    pub fn expiry_height(&self) -> Option<consensus::BlockHeight> {
        self.expiry_height
    }

    /// Returns the expiry time metadata for this address, if present.
    pub fn expiry_time(&self) -> Option<u64> {
        self.expiry_time
    }

    /// Returns a copy of this address that holds only the items whose types are in
    /// `item_types`.
    ///
    /// The result omits each receiver and each SHOULD-understand metadata item whose type
    /// is not in `item_types`. Use this to share an address with fewer receivers, for
    /// example one without its transparent receiver. If this address was decoded from a
    /// [ZIP 316] [`Revision::R2`] encoding, the pruned address preserves [`Revision::R2`]
    /// as its minimum revision for default encoding.
    ///
    /// Returns `Ok(None)` if no receiver of this address has a type in `item_types`,
    /// because a unified address must hold at least one receiver.
    ///
    /// Returns [`PruneError::MustUnderstandMetadata`] if this address holds a [ZIP 316]
    /// MUST-understand metadata item, such as an expiry height or an expiry time, whose
    /// type is not in `item_types`. Removal of such an item changes the meaning of the
    /// address.
    ///
    /// Returns [`PruneError::NotRepresentable`] if the pruned address has no encoding at
    /// any revision.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn prune_retaining(&self, item_types: &[Typecode]) -> Result<Option<Self>, PruneError> {
        let is_requested = |typecode: u32| {
            item_types
                .iter()
                .any(|requested| requested.typecode_value() == typecode)
        };

        let must_understand_omitted = self
            .expiry_height
            .map(|_| MetadataTypecode::ExpiryHeight)
            .into_iter()
            .chain(self.expiry_time.map(|_| MetadataTypecode::ExpiryTime))
            .chain(
                self.unknown_metadata
                    .iter()
                    .map(|(typecode, _)| MetadataTypecode::Unknown(*typecode)),
            )
            .find(|typecode| typecode.is_must_understand() && !is_requested(u32::from(*typecode)));
        if let Some(typecode) = must_understand_omitted {
            return Err(PruneError::MustUnderstandMetadata(typecode));
        }

        let pruned = Self {
            #[cfg(feature = "orchard")]
            orchard: self
                .orchard
                .filter(|_| is_requested(Typecode::ORCHARD.into())),
            #[cfg(feature = "sapling")]
            sapling: self
                .sapling
                .filter(|_| is_requested(Typecode::SAPLING.into())),
            transparent: self
                .transparent
                .filter(|receiver| is_requested(receiver.typecode().into())),
            unknown: self
                .unknown
                .iter()
                .filter(|(typecode, _)| is_requested(*typecode))
                .cloned()
                .collect(),
            expiry_height: self
                .expiry_height
                .filter(|_| is_requested(MetadataTypecode::ExpiryHeight.into())),
            expiry_time: self
                .expiry_time
                .filter(|_| is_requested(MetadataTypecode::ExpiryTime.into())),
            unknown_metadata: self
                .unknown_metadata
                .iter()
                .filter(|(typecode, _)| is_requested(*typecode))
                .cloned()
                .collect(),
            min_revision: self.min_revision,
        };

        let has_receiver = pruned.has_orchard()
            || pruned.has_sapling()
            || pruned.has_transparent()
            || !pruned.unknown.is_empty();
        if !has_receiver {
            return Ok(None);
        }

        // Revision 2 can encode every address that any revision can encode.
        pruned
            .to_container(Revision::R2)
            .map_err(PruneError::NotRepresentable)?;
        Ok(Some(pruned))
    }

    /// Returns a copy of this address that holds only the receivers that the given request
    /// includes.
    ///
    /// Use this to share an address that the wallet gave out in an earlier [`Epoch`] without the
    /// receivers that new addresses omit by default. The wallet still receives payments to the
    /// original address.
    ///
    /// - **Preconditions:** None.
    /// - **Inputs:** `request` is the request to apply to the receivers of this address.
    ///   [`UnifiedAddressRequest::AllAvailableKeys`] keeps every receiver, with one exception. It
    ///   removes the Sapling receiver if [`Epoch::omits_sapling_receiver`] returns `true` for the
    ///   epoch of the request and this address has an Orchard receiver.
    ///   [`UnifiedAddressRequest::Custom`] removes each receiver that the request omits, and each
    ///   receiver of an unknown type. A requirement for a P2PKH receiver applies equally to a P2SH
    ///   receiver.
    /// - **Outputs:** The address, with the metadata of this address. Returns `None` if this
    ///   address lacks a receiver that the request requires, if no receiver remains, or if
    ///   [`Epoch::has_unified_addresses`] returns `false` for the epoch of the request.
    /// - **Side effects:** None.
    ///
    /// [`Epoch`]: zcash_protocol::zip315::Epoch
    /// [`Epoch::has_unified_addresses`]: zcash_protocol::zip315::Epoch::has_unified_addresses
    /// [`Epoch::omits_sapling_receiver`]: zcash_protocol::zip315::Epoch::omits_sapling_receiver
    #[cfg(any(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    pub fn prune_to_request(&self, request: UnifiedAddressRequest) -> Option<Self> {
        let (orchard, sapling, p2pkh, zip273, unknown) = match request {
            UnifiedAddressRequest::AllAvailableKeys(epoch) if !epoch.has_unified_addresses() => {
                return None;
            }
            UnifiedAddressRequest::AllAvailableKeys(epoch) => {
                // Without the `orchard` or `sapling` feature, `self.unknown` holds the receiver of
                // the disabled feature.
                let has_orchard = self.receiver_types().contains(&Typecode::ORCHARD);
                let sapling = if epoch.omits_sapling_receiver() && has_orchard {
                    Omit
                } else {
                    Allow
                };
                let unknown = self
                    .unknown
                    .iter()
                    .filter(|(typecode, _)| {
                        sapling != Omit || *typecode != u32::from(Typecode::SAPLING)
                    })
                    .cloned()
                    .collect();
                (Allow, sapling, Allow, Allow, unknown)
            }
            UnifiedAddressRequest::Custom(requirements) => (
                requirements.orchard(),
                requirements.sapling(),
                requirements.p2pkh(),
                requirements.zip273(),
                vec![],
            ),
        };

        let has_legacy = self
            .transparent
            .is_some_and(|receiver| receiver.is_legacy());
        let is_satisfied = [
            (orchard, self.has_orchard()),
            (sapling, self.has_sapling()),
            (p2pkh, has_legacy),
            (zip273, self.has_zip273()),
        ]
        .into_iter()
        .all(|(requirement, is_present)| is_present || requirement != Require);

        let pruned = Self {
            #[cfg(feature = "orchard")]
            orchard: self.orchard.filter(|_| orchard != Omit),
            #[cfg(feature = "sapling")]
            sapling: self.sapling.filter(|_| sapling != Omit),
            transparent: self.transparent.filter(|receiver| match receiver {
                TransparentReceiver::Legacy(_) => p2pkh != Omit,
                TransparentReceiver::Zip273(_) => zip273 != Omit,
            }),
            unknown,
            expiry_height: self.expiry_height,
            expiry_time: self.expiry_time,
            unknown_metadata: self.unknown_metadata.clone(),
        };
        let has_receiver = pruned.has_orchard()
            || pruned.has_sapling()
            || pruned.has_transparent()
            || !pruned.unknown.is_empty();

        (is_satisfied && has_receiver).then_some(pruned)
    }

    /// Parses a [`UnifiedAddress`] from its [ZIP 316] string encoding at any revision.
    ///
    /// # Errors
    ///
    /// - [`UnifiedDecodingError::Parse`] if the string is not a valid unified
    ///   address.
    /// - [`UnifiedDecodingError::NetworkMismatch`] if the address is for a network
    ///   other than that of `params`.
    /// - [`UnifiedDecodingError::InvalidItem`] if a receiver's data is not a valid
    ///   receiver of its type.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn decode<P: consensus::Parameters>(
        params: &P,
        address: &str,
    ) -> Result<Self, UnifiedDecodingError> {
        let (actual, _revision, ua) =
            unified::Address::decode(address).map_err(UnifiedDecodingError::Parse)?;
        let expected = params.network_type();
        if actual != expected {
            return Err(UnifiedDecodingError::NetworkMismatch { expected, actual });
        }
        Self::from_container(ua).map_err(UnifiedDecodingError::InvalidItem)
    }

    /// Serializes this [`UnifiedAddress`] as a [`ZcashAddress`] for the given network.
    ///
    /// The encoding contains every receiver and metadata item of this address. It uses
    /// [ZIP 316] [`Revision::R0`] if that revision can represent the address and this
    /// address was not decoded from a [`Revision::R2`] encoding, and [`Revision::R2`]
    /// otherwise. At [`Revision::R2`], an address with a transparent receiver uses the
    /// transparent-including (`tu`) form, and an address without one uses the
    /// shielded-only (`zu`) form. To encode only some of the receivers, first call
    /// [`UnifiedAddress::prune_retaining`].
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn to_zcash_address(&self, net: NetworkType) -> ZcashAddress {
        if self.min_revision <= Revision::R0
            && let Ok(addr) = self.to_zcash_address_revision(net, Revision::R0)
        {
            return addr;
        }
        self.to_zcash_address_revision(net, Revision::R2)
            // Every `UnifiedAddress` has at least one data item, and every unknown item
            // or metadata item it holds was accepted by a decoder. `prune_retaining`
            // returns an address only if Revision 2 can encode it. So Revision 2 can
            // always encode it.
            .expect("Revision 2 can encode every UnifiedAddress")
    }

    /// Serializes this [`UnifiedAddress`] as a [`ZcashAddress`] for the given network at
    /// the given [ZIP 316] revision.
    ///
    /// The encoding contains every receiver and metadata item of this address. At
    /// [`Revision::R2`], an address with a transparent receiver uses the
    /// transparent-including (`tu`) form, and an address without one uses the
    /// shielded-only (`zu`) form.
    ///
    /// Returns [`UnifiedEncodingError::NotRepresentable`] if `revision` cannot encode
    /// every receiver and metadata item of this address. [`Revision::R0`] cannot encode
    /// expiry metadata or an address whose only receiver is transparent; every address
    /// has a [`Revision::R2`] encoding.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn to_zcash_address_revision(
        &self,
        net: NetworkType,
        revision: Revision,
    ) -> Result<ZcashAddress, UnifiedEncodingError> {
        self.to_container(revision)
            .map(|ua| ZcashAddress::from_unified(net, ua))
            .map_err(|cause| UnifiedEncodingError::NotRepresentable { revision, cause })
    }

    /// Builds the unified container that holds every item of this address at `revision`.
    fn to_container(&self, revision: Revision) -> Result<unified::Address, unified::ParseError> {
        let items: Vec<Uitem<unified::Receiver>> = core::iter::empty()
            .chain(self.unknown.iter().map(|(typecode, data)| {
                Uitem::Data(unified::Receiver::Unknown {
                    typecode: *typecode,
                    data: data.clone(),
                })
            }))
            .chain({
                #[cfg(feature = "orchard")]
                {
                    self.orchard
                        .as_ref()
                        .map(|addr| {
                            Uitem::Data(unified::Receiver::Orchard(addr.to_raw_address_bytes()))
                        })
                        .into_iter()
                }
                #[cfg(not(feature = "orchard"))]
                {
                    core::iter::empty()
                }
            })
            .chain({
                #[cfg(feature = "sapling")]
                {
                    self.sapling
                        .as_ref()
                        .map(|pa| Uitem::Data(unified::Receiver::Sapling(pa.to_bytes())))
                        .into_iter()
                }
                #[cfg(not(feature = "sapling"))]
                {
                    core::iter::empty()
                }
            })
            .chain(
                self.transparent
                    .map(|receiver| Uitem::Data(receiver.to_receiver_item())),
            )
            .chain(
                self.expiry_height
                    .map(|h| Uitem::Metadata(MetadataItem::ExpiryHeight(h.into()))),
            )
            .chain(
                self.expiry_time
                    .map(|t| Uitem::Metadata(MetadataItem::ExpiryTime(t))),
            )
            .chain(self.unknown_metadata.iter().map(|(typecode, data)| {
                Uitem::Metadata(MetadataItem::Unknown {
                    typecode: *typecode,
                    data: data.clone(),
                })
            }))
            .collect();

        unified::Address::try_from_items(revision, items)
    }

    /// Returns the string encoding of this [`UnifiedAddress`] for the given network.
    ///
    /// The encoding contains every receiver and metadata item of this address. It uses
    /// [ZIP 316] [`Revision::R0`] if that revision can represent the address and this
    /// address was not decoded from a [`Revision::R2`] encoding, and [`Revision::R2`]
    /// otherwise. At [`Revision::R2`], an address with a transparent receiver uses the
    /// transparent-including (`tu`) form, and an address without one uses the
    /// shielded-only (`zu`) form.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn encode<P: consensus::Parameters>(&self, params: &P) -> String {
        self.to_zcash_address(params.network_type()).to_string()
    }

    /// Returns the string encoding of this [`UnifiedAddress`] for the given network at the
    /// given [ZIP 316] revision.
    ///
    /// The encoding contains every receiver and metadata item of this address. At
    /// [`Revision::R2`], an address with a transparent receiver uses the
    /// transparent-including (`tu`) form, and an address without one uses the
    /// shielded-only (`zu`) form.
    ///
    /// Returns [`UnifiedEncodingError::NotRepresentable`] if `revision` cannot encode
    /// every receiver and metadata item of this address. [`Revision::R0`] cannot encode
    /// expiry metadata or an address whose only receiver is transparent; every address
    /// has a [`Revision::R2`] encoding.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn encode_revision<P: consensus::Parameters>(
        &self,
        params: &P,
        revision: Revision,
    ) -> Result<String, UnifiedEncodingError> {
        self.to_zcash_address_revision(params.network_type(), revision)
            .map(|addr| addr.to_string())
    }

    /// Returns the set of receiver typecodes.
    pub fn receiver_types(&self) -> Vec<Typecode> {
        let result = core::iter::empty();
        #[cfg(feature = "orchard")]
        let result = result.chain(self.orchard.map(|_| Typecode::ORCHARD));
        #[cfg(feature = "sapling")]
        let result = result.chain(self.sapling.map(|_| Typecode::SAPLING));
        let result = result.chain(self.transparent.map(|receiver| receiver.typecode()));
        let result = result.chain(
            self.unknown()
                .iter()
                .filter_map(|(typecode, _)| Typecode::try_from(*typecode).ok()),
        );
        result.collect()
    }

    /// Returns the set of receivers in the unified address, excluding unknown receiver types.
    pub fn as_understood_receivers(&self) -> Vec<Receiver> {
        let result = core::iter::empty();
        #[cfg(feature = "orchard")]
        let result = result.chain(self.orchard.map(Receiver::Orchard));
        #[cfg(feature = "sapling")]
        let result = result.chain(self.sapling.map(Receiver::Sapling));
        let result = result.chain(self.transparent.map(|receiver| match receiver {
            TransparentReceiver::Legacy(addr) => Receiver::Transparent(addr),
            TransparentReceiver::Zip273(receiver) => Receiver::Zip273(receiver),
        }));
        result.collect()
    }
}

/// An enumeration of protocol-level receiver types.
///
/// While these correspond to unified address receiver types, this is a distinct type because it is
/// used to represent the protocol-level recipient of a transfer, instead of a part of an encoded
/// address.
pub enum Receiver {
    #[cfg(feature = "orchard")]
    Orchard(orchard::Address),
    #[cfg(feature = "sapling")]
    Sapling(PaymentAddress),
    Transparent(TransparentAddress),
    /// A post-quantum P2SH receiver, as specified in [ZIP 273].
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    Zip273(unified::Zip273Receiver),
}

impl Receiver {
    /// Converts this receiver to a [`ZcashAddress`] for the given network, using the
    /// least-capable address format that can carry it.
    ///
    /// An Orchard receiver becomes a Unified Address encoded at the given [ZIP 316]
    /// revision, a Sapling receiver becomes a Sapling address, and a transparent receiver
    /// becomes a transparent address. Every revision can encode a Unified Address with a
    /// single Orchard receiver.
    ///
    /// A post-quantum P2SH receiver has no address format of its own. It becomes a Unified
    /// Address encoded at Revision 2 for either value of `ua_revision`, because a
    /// Revision 0 address cannot hold this receiver.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    #[cfg_attr(not(feature = "orchard"), allow(unused_variables))]
    pub fn to_zcash_address_revision(
        &self,
        net: NetworkType,
        ua_revision: Revision,
    ) -> ZcashAddress {
        match self {
            #[cfg(feature = "orchard")]
            Receiver::Orchard(addr) => {
                let receiver = Uitem::Data(unified::Receiver::Orchard(addr.to_raw_address_bytes()));
                let ua = unified::Address::try_from_items(ua_revision, vec![receiver]).expect(
                    "Every revision permits a unified address with a single Orchard receiver.",
                );
                ZcashAddress::from_unified(net, ua)
            }
            #[cfg(feature = "sapling")]
            Receiver::Sapling(addr) => ZcashAddress::from_sapling(net, addr.to_bytes()),
            Receiver::Transparent(TransparentAddress::PublicKeyHash(data)) => {
                ZcashAddress::from_transparent_p2pkh(net, *data)
            }
            Receiver::Transparent(TransparentAddress::ScriptHash(data)) => {
                ZcashAddress::from_transparent_p2sh(net, *data)
            }
            Receiver::Zip273(receiver) => {
                let item = Uitem::Data(unified::Receiver::Zip273(*receiver));
                let ua = unified::Address::try_from_items(Revision::R2, vec![item]).expect(
                    "Revision 2 permits a unified address with a single post-quantum P2SH receiver.",
                );
                ZcashAddress::from_unified(net, ua)
            }
        }
    }

    /// Converts this receiver to a [`ZcashAddress`] for the given network, using the
    /// least-capable address format that can carry it.
    ///
    /// An Orchard receiver becomes a Unified Address encoded at [ZIP 316]
    /// [`Revision::R0`], a Sapling receiver becomes a Sapling address, and a transparent
    /// receiver becomes a transparent address.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn to_zcash_address(&self, net: NetworkType) -> ZcashAddress {
        self.to_zcash_address_revision(net, Revision::R0)
    }

    /// Returns whether or not this receiver corresponds to `addr`, or is contained
    /// in `addr` when the latter is a Unified Address.
    ///
    /// This method does not compare the network of `addr`. To check an address that another
    /// party supplied, use [`Self::corresponds_on`].
    pub fn corresponds(&self, addr: &ZcashAddress) -> bool {
        addr.matches_receiver(&self.to_unified_receiver())
    }

    /// Returns whether `addr` is an address of a given network that holds this receiver.
    ///
    /// - Preconditions: None.
    /// - Inputs: `net` is the network that `addr` must belong to. `addr` is the address to
    ///   check.
    /// - Outputs: `true` if `addr` is an address of `net`, and `addr` either corresponds to
    ///   this receiver or is a Unified Address that contains this receiver. `false`
    ///   otherwise. A transparent address with a Testnet encoding is also an address of
    ///   Regtest, because the two networks share the transparent encodings.
    /// - Side effects: None.
    pub fn corresponds_on(&self, net: NetworkType, addr: &ZcashAddress) -> bool {
        addr.matches_receiver_on(net, &self.to_unified_receiver())
    }

    /// Returns this receiver as an item of a Unified Address.
    fn to_unified_receiver(&self) -> unified::Receiver {
        match self {
            #[cfg(feature = "orchard")]
            Receiver::Orchard(addr) => unified::Receiver::Orchard(addr.to_raw_address_bytes()),
            #[cfg(feature = "sapling")]
            Receiver::Sapling(addr) => unified::Receiver::Sapling(addr.to_bytes()),
            Receiver::Transparent(TransparentAddress::PublicKeyHash(data)) => {
                unified::Receiver::P2pkh(*data)
            }
            Receiver::Transparent(TransparentAddress::ScriptHash(data)) => {
                unified::Receiver::P2sh(*data)
            }
            Receiver::Zip273(receiver) => unified::Receiver::Zip273(*receiver),
        }
    }
}

/// An address that funds can be sent to.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Address {
    /// A Sapling payment address.
    #[cfg(feature = "sapling")]
    Sapling(Box<PaymentAddress>),

    /// A transparent address corresponding to either a public key hash or a script hash.
    Transparent(TransparentAddress),

    /// A [ZIP 316] Unified Address.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    Unified(Box<UnifiedAddress>),

    /// A [ZIP 320] transparent-source-only P2PKH address, or "TEX address".
    ///
    /// [ZIP 320]: https://zips.z.cash/zip-0320
    Tex([u8; 20]),
}

#[cfg(feature = "sapling")]
impl From<PaymentAddress> for Address {
    fn from(addr: PaymentAddress) -> Self {
        Address::Sapling(Box::new(addr))
    }
}

impl From<TransparentAddress> for Address {
    fn from(addr: TransparentAddress) -> Self {
        Address::Transparent(addr)
    }
}

impl From<TransparentReceiver> for Address {
    fn from(receiver: TransparentReceiver) -> Self {
        match receiver {
            TransparentReceiver::Legacy(address) => Self::Transparent(address),
            TransparentReceiver::Zip273(receiver) => {
                let unified_address = UnifiedAddress::from_zip273_receiver(
                    #[cfg(feature = "orchard")]
                    None,
                    receiver,
                    None,
                    None,
                );
                Self::from(unified_address)
            }
        }
    }
}

impl From<UnifiedAddress> for Address {
    fn from(addr: UnifiedAddress) -> Self {
        Address::Unified(Box::new(addr))
    }
}

impl TryFromAddress for Address {
    type Error = &'static str;

    #[cfg(feature = "sapling")]
    fn try_from_sapling(
        _net: NetworkType,
        data: [u8; 43],
    ) -> Result<Self, ConversionError<Self::Error>> {
        let pa = PaymentAddress::from_bytes(&data).ok_or("Invalid Sapling payment address")?;
        Ok(pa.into())
    }

    fn try_from_unified(
        _net: NetworkType,
        ua: zcash_address::unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        UnifiedAddress::try_from(ua)
            .map_err(ConversionError::User)
            .map(Address::from)
    }

    fn try_from_transparent_p2pkh(
        _net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(TransparentAddress::PublicKeyHash(data).into())
    }

    fn try_from_transparent_p2sh(
        _net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(TransparentAddress::ScriptHash(data).into())
    }

    fn try_from_tex(
        _net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Address::Tex(data))
    }
}

impl Address {
    /// Attempts to decode an [`Address`] value from its [`ZcashAddress`] encoded representation.
    ///
    /// Returns `None` if any error is encountered in decoding. Use
    /// [`Self::try_from_zcash_address`] passing in `s.parse()?` if you need detailed
    /// error information.
    pub fn decode<P: consensus::Parameters>(params: &P, s: &str) -> Option<Self> {
        Self::try_from_zcash_address(params, s.parse::<ZcashAddress>().ok()?).ok()
    }

    /// Attempts to decode an [`Address`] value from its [`ZcashAddress`] encoded representation.
    pub fn try_from_zcash_address<P: consensus::Parameters>(
        params: &P,
        zaddr: ZcashAddress,
    ) -> Result<Self, ConversionError<&'static str>> {
        zaddr.convert_if_network(params.network_type())
    }

    /// Converts this [`Address`] to a [`ZcashAddress`].
    ///
    /// A unified address is encoded with every receiver and metadata item, at the given
    /// [ZIP 316] revision. Sapling, transparent, and TEX addresses have a single encoding
    /// and ignore `ua_revision`.
    ///
    /// Returns [`UnifiedEncodingError::NotRepresentable`] if this is a unified address
    /// that `ua_revision` cannot encode in full. [`Revision::R0`] cannot encode expiry
    /// metadata or an address whose only receiver is transparent; every address has a
    /// [`Revision::R2`] encoding.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn to_zcash_address_revision<P: consensus::Parameters>(
        &self,
        params: &P,
        ua_revision: Revision,
    ) -> Result<ZcashAddress, UnifiedEncodingError> {
        self.to_zcash_address_with(params.network_type(), |ua, net| {
            ua.to_zcash_address_revision(net, ua_revision)
        })
    }

    /// Converts this [`Address`] to its encoded [`ZcashAddress`] representation, using
    /// `encode_unified` to encode a unified address.
    fn to_zcash_address_with<E>(
        &self,
        net: NetworkType,
        encode_unified: impl FnOnce(&UnifiedAddress, NetworkType) -> Result<ZcashAddress, E>,
    ) -> Result<ZcashAddress, E> {
        Ok(match self {
            #[cfg(feature = "sapling")]
            Address::Sapling(pa) => ZcashAddress::from_sapling(net, pa.to_bytes()),
            Address::Transparent(addr) => match addr {
                TransparentAddress::PublicKeyHash(data) => {
                    ZcashAddress::from_transparent_p2pkh(net, *data)
                }
                TransparentAddress::ScriptHash(data) => {
                    ZcashAddress::from_transparent_p2sh(net, *data)
                }
            },
            Address::Unified(ua) => encode_unified(ua, net)?,
            Address::Tex(data) => ZcashAddress::from_tex(net, *data),
        })
    }

    /// Converts this [`Address`] to a [`ZcashAddress`].
    ///
    /// A unified address is encoded with every receiver and metadata item, at [ZIP 316]
    /// [`Revision::R0`] if that revision can represent it and it was not decoded from a
    /// [`Revision::R2`] encoding, and at [`Revision::R2`] otherwise. Sapling,
    /// transparent, and TEX addresses have a single encoding.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn to_zcash_address<P: consensus::Parameters>(&self, params: &P) -> ZcashAddress {
        let result: Result<_, Infallible> =
            self.to_zcash_address_with(params.network_type(), |ua, net| {
                Ok(ua.to_zcash_address(net))
            });
        match result {
            Ok(addr) => addr,
            Err(e) => match e {},
        }
    }

    /// Returns the string encoding of this [`Address`].
    ///
    /// A unified address is encoded with every receiver and metadata item, at [ZIP 316]
    /// [`Revision::R0`] if that revision can represent it and it was not decoded from a
    /// [`Revision::R2`] encoding, and at [`Revision::R2`] otherwise. Sapling,
    /// transparent, and TEX addresses have a single encoding.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn encode<P: consensus::Parameters>(&self, params: &P) -> String {
        self.to_zcash_address(params).to_string()
    }

    /// Returns the string encoding of this [`Address`].
    ///
    /// A unified address is encoded with every receiver and metadata item, at the given
    /// [ZIP 316] revision. Sapling, transparent, and TEX addresses have a single encoding
    /// and ignore `ua_revision`.
    ///
    /// Returns [`UnifiedEncodingError::NotRepresentable`] if this is a unified address
    /// that `ua_revision` cannot encode in full. [`Revision::R0`] cannot encode expiry
    /// metadata or an address whose only receiver is transparent; every address has a
    /// [`Revision::R2`] encoding.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn encode_revision<P: consensus::Parameters>(
        &self,
        params: &P,
        ua_revision: Revision,
    ) -> Result<String, UnifiedEncodingError> {
        self.to_zcash_address_revision(params, ua_revision)
            .map(|addr| addr.to_string())
    }

    /// Returns whether this [`Address`] can receive value in the given pool.
    ///
    /// - A Sapling address can receive value in [`PoolType::SAPLING`].
    /// - A transparent address and a TEX address can receive value in
    ///   [`PoolType::LEGACY_TRANSPARENT`].
    /// - A unified address can receive value in [`PoolType::LEGACY_TRANSPARENT`] if it holds
    ///   a P2PKH or P2SH receiver, in [`PoolType::ZIP273_TRANSPARENT`] if it holds a post-quantum
    ///   P2SH receiver, in [`PoolType::SAPLING`] if it holds a Sapling receiver, and in
    ///   [`PoolType::ORCHARD`] and [`PoolType::IRONWOOD`] if it holds an Orchard receiver.
    pub fn can_receive_as(&self, pool_type: PoolType) -> bool {
        match self {
            #[cfg(feature = "sapling")]
            Address::Sapling(_) => {
                matches!(pool_type, PoolType::Shielded(ShieldedPool::Sapling))
            }
            Address::Transparent(_) | Address::Tex(_) => {
                matches!(pool_type, PoolType::Transparent(TransparentPool::Legacy))
            }
            Address::Unified(ua) => match pool_type {
                PoolType::Transparent(TransparentPool::Legacy) => {
                    ua.transparent().is_some_and(TransparentReceiver::is_legacy)
                }
                PoolType::Transparent(TransparentPool::Zip273) => ua.has_zip273(),
                PoolType::Shielded(ShieldedPool::Sapling) => ua.has_sapling(),
                // Ironwood shares the Orchard receiver.
                PoolType::Shielded(ShieldedPool::Orchard | ShieldedPool::Ironwood) => {
                    ua.has_orchard()
                }
            },
        }
    }

    /// Returns the transparent address corresponding to this address, if it is a transparent
    /// address, a Unified address with a P2PKH or P2SH receiver, or ZIP 320 (TEX) address.
    ///
    /// A post-quantum P2SH receiver has no transparent address, so this function returns
    /// `None` for a Unified Address whose transparent receiver is of that type.
    pub fn to_transparent_address(&self) -> Option<TransparentAddress> {
        match self {
            #[cfg(feature = "sapling")]
            Address::Sapling(_) => None,
            Address::Transparent(addr) => Some(*addr),
            Address::Unified(ua) => ua
                .transparent()
                .and_then(TransparentReceiver::legacy)
                .copied(),
            Address::Tex(addr_bytes) => Some(TransparentAddress::PublicKeyHash(*addr_bytes)),
        }
    }

    /// Returns the Sapling address corresponding to this address, if it is a ZIP 32-encoded
    /// Sapling address, or a Unified address with a Sapling receiver.
    #[cfg(feature = "sapling")]
    pub fn to_sapling_address(&self) -> Option<PaymentAddress> {
        match self {
            Address::Sapling(addr) => Some(**addr),
            Address::Transparent(_) => None,
            Address::Unified(ua) => ua.sapling().copied(),
            Address::Tex(_) => None,
        }
    }

    /// Returns the protocol-typed unified [`Receiver`]s of this address as a vector, ignoring the
    /// original encoding of the address.
    ///
    /// In the case that the underlying address is the [`Address::Unified`] variant, this is
    /// equivalent to [`UnifiedAddress::as_understood_receivers`] in that it does not return
    /// unknown receiver data.
    ///
    /// Note that this method eliminates the distinction between transparent addresses and the
    /// transparent receiving address for a TEX address; as such, it should only be used in cases
    /// where address uses are being detected in inspection of chain data, and NOT in any situation
    /// where a transaction sending to this address is being constructed.
    pub fn as_understood_unified_receivers(&self) -> Vec<Receiver> {
        match self {
            #[cfg(feature = "sapling")]
            Address::Sapling(addr) => vec![Receiver::Sapling(**addr)],
            Address::Transparent(addr) => vec![Receiver::Transparent(*addr)],
            Address::Unified(ua) => ua.as_understood_receivers(),
            Address::Tex(addr) => vec![Receiver::Transparent(TransparentAddress::PublicKeyHash(
                *addr,
            ))],
        }
    }
}

#[cfg(all(
    any(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ),
    any(test, feature = "test-dependencies")
))]
pub mod testing {
    use proptest::prelude::*;
    use zcash_protocol::consensus::Network;

    use crate::keys::{UnifiedAddressRequest, testing::arb_unified_spending_key};

    use super::{Address, UnifiedAddress};

    #[cfg(feature = "sapling")]
    use sapling::testing::arb_payment_address;
    use transparent::address::testing::arb_transparent_addr;

    pub fn arb_unified_addr(
        params: Network,
        request: UnifiedAddressRequest,
    ) -> impl Strategy<Value = UnifiedAddress> {
        arb_unified_spending_key(params).prop_map(move |k| k.default_address(request).0)
    }

    #[cfg(feature = "sapling")]
    pub fn arb_addr(request: UnifiedAddressRequest) -> impl Strategy<Value = Address> {
        prop_oneof![
            arb_payment_address().prop_map(Address::from),
            arb_transparent_addr().prop_map(Address::Transparent),
            arb_unified_addr(Network::TestNetwork, request).prop_map(Address::from),
            proptest::array::uniform20(any::<u8>()).prop_map(Address::Tex),
        ]
    }

    #[cfg(not(feature = "sapling"))]
    pub fn arb_addr(request: UnifiedAddressRequest) -> impl Strategy<Value = Address> {
        prop_oneof![
            arb_transparent_addr().prop_map(Address::Transparent),
            arb_unified_addr(Network::TestNetwork, request).prop_map(Address::from),
            proptest::array::uniform20(any::<u8>()).prop_map(Address::Tex),
        ]
    }
}

#[cfg(test)]
mod transparent_receiver_tests {
    use proptest::prelude::*;
    use transparent::address::testing::arb_transparent_addr;
    use zcash_address::unified::testing::arb_zip273_receiver;

    use super::TransparentReceiver;

    proptest! {
        #[test]
        fn only_a_transparent_address_is_a_legacy_receiver(
            address in arb_transparent_addr(),
            pq_receiver in arb_zip273_receiver(),
        ) {
            let legacy = TransparentReceiver::from(address);
            let pq = TransparentReceiver::from(pq_receiver);

            prop_assert!(legacy.is_legacy());
            prop_assert!(!pq.is_legacy());
        }
    }
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use proptest::prelude::*;
    use transparent::address::TransparentAddress;
    use zcash_address::{
        test_vectors,
        unified::{self, Encoding, MetadataItem, MetadataTypecode, ParseError, Revision, Uitem},
    };
    use zcash_protocol::{
        PoolType,
        consensus::{
            BlockHeight, MAIN_NETWORK, NetworkType, TEST_NETWORK, testing::arb_network_type,
        },
    };

    use super::{Address, PruneError, Receiver, TransparentReceiver, UnifiedAddress};

    use crate::encoding::{UnifiedDecodingError, UnifiedEncodingError};

    #[cfg(feature = "sapling")]
    use crate::keys::sapling;

    use zcash_address::unified::Typecode;

    #[cfg(any(feature = "orchard", feature = "sapling"))]
    use zip32::AccountId;

    #[cfg(any(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    use {
        super::testing::arb_addr, crate::keys::UnifiedAddressRequest,
        zcash_address::unified::testing::arb_zip273_receiver,
        zcash_protocol::testing::arb_pool_type,
    };

    /// A strategy for a unified address that holds only a post-quantum P2SH receiver.
    #[cfg(any(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    fn arb_zip273_address() -> impl Strategy<Value = Address> {
        arb_zip273_receiver().prop_map(|receiver| {
            let container = unified::Address::try_from_items(
                Revision::R2,
                vec![Uitem::Data(unified::Receiver::Zip273(receiver))],
            )
            .expect("a post-quantum P2SH receiver alone is a valid Revision 2 address");
            Address::from(UnifiedAddress::try_from(container).expect("the receiver is valid"))
        })
    }

    #[cfg(any(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    proptest! {
        #[test]
        fn zcash_keys_and_zcash_address_agree_on_the_pools_that_an_address_can_receive(
            address in prop_oneof![
                arb_addr(UnifiedAddressRequest::ALLOW_ALL),
                arb_zip273_address(),
            ],
            pool in arb_pool_type(),
        ) {
            let can_receive = address.can_receive_as(pool);

            let exp_can_receive = address.to_zcash_address(&TEST_NETWORK).can_receive_as(pool);
            prop_assert_eq!(can_receive, exp_can_receive);
        }
    }

    #[test]
    #[cfg(any(feature = "orchard", feature = "sapling"))]
    fn ua_round_trip() {
        #[cfg(feature = "orchard")]
        let orchard = {
            let sk =
                orchard::keys::SpendingKey::from_zip32_seed(&[0; 32], 0, AccountId::ZERO).unwrap();
            let fvk = orchard::keys::FullViewingKey::from(&sk);
            Some(fvk.address_at(0u32, orchard::keys::Scope::External))
        };

        #[cfg(feature = "sapling")]
        let sapling = {
            let extsk = sapling::spending_key(&[0; 32], 0, AccountId::ZERO)
                .expect("the derivation path yields a valid key");
            let dfvk = extsk.to_diversifiable_full_viewing_key();
            Some(dfvk.default_address().1)
        };

        // Every encoding must retain the transparent receiver alongside the shielded ones.
        for transparent in [None, Some(TransparentAddress::PublicKeyHash([0; 20]))] {
            #[cfg(all(feature = "orchard", feature = "sapling"))]
            let ua =
                UnifiedAddress::from_receivers(orchard, sapling, transparent, None, None).unwrap();

            #[cfg(all(not(feature = "orchard"), feature = "sapling"))]
            let ua = UnifiedAddress::from_receivers(sapling, transparent, None, None).unwrap();

            #[cfg(all(feature = "orchard", not(feature = "sapling")))]
            let ua = UnifiedAddress::from_receivers(orchard, transparent, None, None).unwrap();

            let addr = Address::from(ua);
            assert_eq!(
                Address::decode(&MAIN_NETWORK, &addr.encode(&MAIN_NETWORK)),
                Some(addr.clone())
            );
            for revision in [Revision::R0, Revision::R2] {
                let addr_str = addr.encode_revision(&MAIN_NETWORK, revision).expect(
                    "a shielded address without metadata has an encoding at every revision",
                );
                assert_eq!(
                    Address::decode(&MAIN_NETWORK, &addr_str),
                    Some(addr.clone())
                );
            }
        }
    }

    #[test]
    #[cfg(not(any(feature = "orchard", feature = "sapling")))]
    fn ua_round_trip() {
        let transparent = None;
        assert_eq!(
            UnifiedAddress::from_receivers(transparent, None, None),
            None
        )
    }

    #[test]
    fn ua_parsing() {
        for tv in test_vectors::UNIFIED {
            match Address::decode(&MAIN_NETWORK, tv.unified_addr) {
                Some(Address::Unified(ua)) => {
                    assert_eq!(
                        ua.has_transparent(),
                        tv.p2pkh_bytes.is_some() || tv.p2sh_bytes.is_some()
                    );
                    #[cfg(feature = "sapling")]
                    assert_eq!(ua.has_sapling(), tv.sapling_raw_addr.is_some());
                    #[cfg(feature = "orchard")]
                    assert_eq!(ua.has_orchard(), tv.orchard_raw_addr.is_some());
                }
                Some(_) => {
                    panic!(
                        "{} did not decode to a unified address value.",
                        tv.unified_addr
                    );
                }
                None => {
                    panic!(
                        "Failed to decode unified address from test vector: {}",
                        tv.unified_addr
                    );
                }
            }
        }
    }

    #[test]
    fn r0_test_vectors_reencode_identically() {
        for tv in test_vectors::UNIFIED {
            let ua = UnifiedAddress::decode(&MAIN_NETWORK, tv.unified_addr)
                .expect("test vector is a valid unified address");
            assert_eq!(
                ua.encode_revision(&MAIN_NETWORK, Revision::R0).as_deref(),
                Ok(tv.unified_addr),
            );
            // Revision 0 can represent every test vector, so it is the compatible choice.
            assert_eq!(ua.encode(&MAIN_NETWORK), tv.unified_addr,);
        }
    }

    /// A data typecode with no assigned meaning.
    const UNASSIGNED_DATA_TYPECODE: u32 = 0x05;
    /// The lowest metadata typecode in the ZIP 316 SHOULD-understand range that ZIP 316
    /// does not assign.
    const SHOULD_UNDERSTAND_METADATA_TYPECODE: u32 = 0xC1;
    /// Payload bytes for the unknown items in the pruning tests.
    const UNKNOWN_ITEM_DATA: [u8; 4] = [0xAB; 4];
    /// Payload bytes for an unknown receiver that, alone in an address, meets the minimum
    /// encoded length.
    const UNKNOWN_RECEIVER_DATA: [u8; 32] = [0xCD; 32];
    /// Hash bytes for the P2PKH receiver in the pruning tests.
    const P2PKH_HASH: [u8; 20] = [0x11; 20];
    /// Expiry height for the pruning tests.
    const EXPIRY_HEIGHT: u32 = 3_000_000;

    /// A Revision 2 address with a P2PKH receiver, an unknown receiver that holds
    /// `receiver_data`, and an unknown SHOULD-understand metadata item.
    fn address_with_unknown_items(receiver_data: &[u8]) -> UnifiedAddress {
        let container = unified::Address::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(unified::Receiver::P2pkh(P2PKH_HASH)),
                Uitem::Data(unified::Receiver::Unknown {
                    typecode: UNASSIGNED_DATA_TYPECODE,
                    data: receiver_data.to_vec(),
                }),
                Uitem::Metadata(MetadataItem::Unknown {
                    typecode: SHOULD_UNDERSTAND_METADATA_TYPECODE,
                    data: UNKNOWN_ITEM_DATA.to_vec(),
                }),
            ],
        )
        .expect("the items form a valid Revision 2 address");
        UnifiedAddress::try_from(container).expect("the receivers are valid")
    }

    fn unassigned_data_typecode() -> Typecode {
        Typecode::try_from(UNASSIGNED_DATA_TYPECODE).unwrap()
    }

    fn should_understand_metadata_typecode() -> Typecode {
        Typecode::try_from(SHOULD_UNDERSTAND_METADATA_TYPECODE).unwrap()
    }

    #[cfg(any(
        feature = "orchard",
        feature = "sapling",
        feature = "transparent-inputs"
    ))]
    #[test]
    fn an_address_pruned_to_an_epoch_loses_its_sapling_receiver_in_every_feature_state() {
        use alloc::vec::Vec;
        use zcash_protocol::zip315::Epoch;

        let has_shielded_receivers = |ua: &UnifiedAddress| {
            let types = ua.receiver_types();
            types.contains(&Typecode::ORCHARD) && types.contains(&Typecode::SAPLING)
        };
        let addresses: Vec<_> = test_vectors::UNIFIED
            .iter()
            .map(|tv| UnifiedAddress::decode(&MAIN_NETWORK, tv.unified_addr).unwrap())
            .filter(has_shielded_receivers)
            .collect();
        assert!(!addresses.is_empty());

        for ua in addresses {
            let prune = |epoch| ua.prune_to_request(UnifiedAddressRequest::AllAvailableKeys(epoch));
            let exp_types: Vec<_> = ua
                .receiver_types()
                .into_iter()
                .filter(|typecode| *typecode != Typecode::SAPLING)
                .collect();

            let pruned = prune(Epoch::Zip219).expect("the Orchard receiver remains");

            assert_eq!(pruned.receiver_types(), exp_types);
            assert_eq!(prune(Epoch::Zip252), Some(ua.clone()));
        }
    }

    #[test]
    fn prune_retaining_removes_unrequested_items() {
        let ua = address_with_unknown_items(&UNKNOWN_RECEIVER_DATA);

        let pruned = ua
            .prune_retaining(&[unassigned_data_typecode()])
            .unwrap()
            .expect("the unknown receiver remains");
        assert!(!pruned.has_transparent());
        assert_eq!(
            pruned.unknown(),
            &[(UNASSIGNED_DATA_TYPECODE, UNKNOWN_RECEIVER_DATA.to_vec())]
        );
        // The SHOULD-understand metadata item is removed, and the result round-trips.
        assert_eq!(
            UnifiedAddress::decode(&MAIN_NETWORK, &pruned.encode(&MAIN_NETWORK)),
            Ok(pruned.clone())
        );

        let pruned = ua
            .prune_retaining(&[Typecode::P2PKH])
            .unwrap()
            .expect("the transparent receiver remains");
        assert_eq!(
            pruned.transparent(),
            Some(&TransparentReceiver::Legacy(
                TransparentAddress::PublicKeyHash(P2PKH_HASH)
            ))
        );
        assert!(pruned.unknown().is_empty());
    }

    #[test]
    fn prune_retaining_to_unencodable_address_is_error() {
        let ua = address_with_unknown_items(&UNKNOWN_ITEM_DATA);
        assert_matches!(
            ua.prune_retaining(&[unassigned_data_typecode()]),
            Err(PruneError::NotRepresentable(
                ParseError::InvalidEncodedLength(_)
            ))
        );
    }

    #[test]
    fn address_with_only_zip273_receiver_round_trips_as_tu_address() {
        let receiver =
            unified::Zip273Receiver::from_parts(unified::Zip273Scheme::BONSAI, [0x5A; 32]);
        let container = unified::Address::try_from_items(
            Revision::R2,
            vec![Uitem::Data(unified::Receiver::Zip273(receiver))],
        )
        .expect("a post-quantum P2SH receiver alone is a valid Revision 2 address");
        let ua = UnifiedAddress::try_from(container.clone()).expect("the receivers are valid");

        // A Revision 0 address cannot hold a post-quantum P2SH receiver, so the encoder
        // uses the Revision 2 transparent-including form.
        assert_eq!(
            unified::Address::decode(&ua.encode(&MAIN_NETWORK)),
            Ok((NetworkType::Main, Revision::R2, container))
        );
    }

    /// Commitment bytes for the post-quantum P2SH receivers in the tests.
    const ZIP273_COMMITMENT: [u8; 32] = [0x5A; 32];

    /// A post-quantum P2SH receiver for the Bonsai scheme.
    fn zip273_receiver() -> unified::Zip273Receiver {
        unified::Zip273Receiver::from_parts(unified::Zip273Scheme::BONSAI, ZIP273_COMMITMENT)
    }

    #[test]
    fn decoded_zip273_receiver_is_a_transparent_receiver_without_a_transparent_address() {
        let container = unified::Address::try_from_items(
            Revision::R2,
            vec![Uitem::Data(unified::Receiver::Zip273(zip273_receiver()))],
        )
        .expect("a post-quantum P2SH receiver alone is a valid Revision 2 address");
        let ua = UnifiedAddress::try_from(container).expect("the receivers are valid");

        assert_eq!(ua.zip273(), Some(&zip273_receiver()));
        assert!(ua.has_zip273());
        assert!(ua.unknown().is_empty());
        assert!(ua.has_transparent());
        assert_eq!(
            ua.transparent(),
            Some(&TransparentReceiver::Zip273(zip273_receiver()))
        );
        assert_eq!(ua.receiver_types(), vec![Typecode::ZIP273]);

        // `zcash_keys` and `zcash_address` agree that the address can receive post-quantum
        // transparent value, and no legacy transparent value. The receiver has no P2PKH or
        // P2SH address.
        let address = Address::from(ua);
        let zcash_address = address.to_zcash_address(&MAIN_NETWORK);
        assert!(address.can_receive_as(PoolType::ZIP273_TRANSPARENT));
        assert!(zcash_address.can_receive_as(PoolType::ZIP273_TRANSPARENT));
        assert!(!address.can_receive_as(PoolType::LEGACY_TRANSPARENT));
        assert!(!zcash_address.can_receive_as(PoolType::LEGACY_TRANSPARENT));
        assert_eq!(address.to_transparent_address(), None);
    }

    #[test]
    fn decoded_address_keeps_unknown_receiver_beside_zip273_receiver() {
        // A data typecode in the experimental range `0xFFFA..=0xFFFF` of ZIP 316, which
        // has no meaning in any revision.
        const EXPERIMENTAL_TYPECODE: u32 = 0xFFFA;

        let container = unified::Address::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(unified::Receiver::Zip273(zip273_receiver())),
                Uitem::Data(unified::Receiver::Unknown {
                    typecode: EXPERIMENTAL_TYPECODE,
                    data: vec![0; 32],
                }),
            ],
        )
        .expect("a decoder accepts an unknown receiver beside a post-quantum P2SH receiver");
        let encoded = container.encode(&NetworkType::Main);

        let ua = UnifiedAddress::decode(&MAIN_NETWORK, &encoded).expect("the receivers are valid");
        assert_eq!(ua.zip273(), Some(&zip273_receiver()));
        assert_eq!(ua.unknown(), [(EXPERIMENTAL_TYPECODE, vec![0; 32])]);
        assert_eq!(ua.encode(&MAIN_NETWORK), encoded);
    }

    #[test]
    fn zip273_only_address_round_trips_through_its_encoding() {
        #[cfg(feature = "orchard")]
        let ua = UnifiedAddress::from_zip273_receiver(None, zip273_receiver(), None, None);
        #[cfg(not(feature = "orchard"))]
        let ua = UnifiedAddress::from_zip273_receiver(zip273_receiver(), None, None);

        assert_eq!(
            UnifiedAddress::decode(&MAIN_NETWORK, &ua.encode(&MAIN_NETWORK)),
            Ok(ua.clone())
        );
        assert_matches!(
            ua.encode_revision(&MAIN_NETWORK, Revision::R0),
            Err(UnifiedEncodingError::NotRepresentable { .. })
        );
    }

    /// A Unified Address whose only receiver is the post-quantum P2SH receiver of
    /// [`zip273_receiver`].
    fn zip273_only_address() -> UnifiedAddress {
        #[cfg(feature = "orchard")]
        return UnifiedAddress::from_zip273_receiver(None, zip273_receiver(), None, None);
        #[cfg(not(feature = "orchard"))]
        return UnifiedAddress::from_zip273_receiver(zip273_receiver(), None, None);
    }

    #[test]
    fn understood_receivers_of_zip273_address_include_the_zip273_receiver() {
        assert!(matches!(
            zip273_only_address().as_understood_receivers().as_slice(),
            [Receiver::Zip273(receiver)] if *receiver == zip273_receiver()
        ));
    }

    proptest! {
        #[test]
        fn a_receiver_corresponds_on_a_network_only_to_an_address_of_that_network(
            address_net in arb_network_type(),
            net in arb_network_type(),
        ) {
            let address = zip273_only_address().to_zcash_address(address_net);

            let corresponds = Receiver::Zip273(zip273_receiver()).corresponds_on(net, &address);

            let exp_corresponds = net == address_net;
            prop_assert_eq!(corresponds, exp_corresponds);
        }
    }

    #[test]
    fn zip273_receiver_corresponds_only_to_an_address_that_holds_it() {
        let holder = zip273_only_address().to_zcash_address(NetworkType::Main);
        assert!(Receiver::Zip273(zip273_receiver()).corresponds(&holder));

        let other = unified::Zip273Receiver::from_parts(unified::Zip273Scheme::BONSAI, [0x00; 32]);
        assert!(!Receiver::Zip273(other).corresponds(&holder));
    }

    #[test]
    fn zip273_receiver_converts_to_single_receiver_revision_2_address() {
        let expected = unified::Address::try_from_items(
            Revision::R2,
            vec![Uitem::Data(unified::Receiver::Zip273(zip273_receiver()))],
        )
        .expect("a post-quantum P2SH receiver alone is a valid Revision 2 address");

        // A Revision 0 address cannot hold a post-quantum P2SH receiver, so the
        // conversion uses Revision 2 for either requested revision.
        for revision in [Revision::R0, Revision::R2] {
            let addr = Receiver::Zip273(zip273_receiver())
                .to_zcash_address_revision(NetworkType::Main, revision);
            assert_eq!(
                unified::Address::decode(&addr.encode()),
                Ok((NetworkType::Main, Revision::R2, expected.clone()))
            );
        }
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn address_with_orchard_and_zip273_receivers_round_trips_and_prunes() {
        let orchard = {
            let sk =
                orchard::keys::SpendingKey::from_zip32_seed(&[0; 32], 0, AccountId::ZERO).unwrap();
            let fvk = orchard::keys::FullViewingKey::from(&sk);
            fvk.address_at(0u32, orchard::keys::Scope::External)
        };
        let ua = UnifiedAddress::from_zip273_receiver(
            Some(orchard),
            zip273_receiver(),
            Some(BlockHeight::from_u32(EXPIRY_HEIGHT)),
            None,
        );

        let decoded = UnifiedAddress::decode(&MAIN_NETWORK, &ua.encode(&MAIN_NETWORK))
            .expect("the encoding is a valid unified address");
        assert_eq!(decoded, ua);
        assert_eq!(decoded.orchard(), Some(&orchard));
        assert_eq!(decoded.zip273(), Some(&zip273_receiver()));

        let orchard_only = ua
            .prune_retaining(&[Typecode::ORCHARD, MetadataTypecode::ExpiryHeight.into()])
            .unwrap()
            .expect("the Orchard receiver remains");
        assert!(!orchard_only.has_zip273());
        assert!(orchard_only.has_orchard());

        let pq_only = ua
            .prune_retaining(&[Typecode::ZIP273, MetadataTypecode::ExpiryHeight.into()])
            .unwrap()
            .expect("the post-quantum P2SH receiver remains");
        assert!(pq_only.has_zip273());
        assert!(!pq_only.has_orchard());
    }

    /// The Revision 0 encoding, on Mainnet, of a Unified Address that holds the Orchard
    /// receiver at index 0 of account 0 of the all-zero seed, and the receiver of
    /// [`zip273_receiver`]. A producer must not make this address, so `zcash_address`
    /// cannot encode it, and the test holds a fixed encoding.
    #[cfg(feature = "orchard")]
    const R0_ORCHARD_AND_ZIP273_ADDRESS: &str = "u136t3z6j7492mxnffjkzs5wsrqwdzkjks4luu7nnzlfc70ztp9lzzuc3e9xvlzas62vrymdnnch3hnghquxwmfvsdu4f4jdkadve57c25kjrg38549nmq7ks30tapnp8ldm480ad0lqkkt3fw8sg95p66lqschwxk";

    #[cfg(feature = "orchard")]
    #[test]
    fn decoded_revision_0_address_with_zip273_receiver_is_encoded_at_revision_2() {
        let orchard = {
            let sk =
                orchard::keys::SpendingKey::from_zip32_seed(&[0; 32], 0, AccountId::ZERO).unwrap();
            let fvk = orchard::keys::FullViewingKey::from(&sk);
            fvk.address_at(0u32, orchard::keys::Scope::External)
        };
        assert_matches!(
            unified::Address::decode(R0_ORCHARD_AND_ZIP273_ADDRESS),
            Ok((NetworkType::Main, Revision::R0, _))
        );

        let ua = UnifiedAddress::decode(&MAIN_NETWORK, R0_ORCHARD_AND_ZIP273_ADDRESS)
            .expect("a consumer accepts the Revision 0 address");
        assert_eq!(ua.orchard(), Some(&orchard));
        assert_eq!(ua.zip273(), Some(&zip273_receiver()));

        // A producer of an address with this receiver must use the Revision 2 `tu` form.
        let encoded = ua.encode(&MAIN_NETWORK);
        assert!(
            encoded.starts_with("tu1"),
            "expected a tu address: {encoded}"
        );
        assert_eq!(UnifiedAddress::decode(&MAIN_NETWORK, &encoded), Ok(ua));
    }

    #[test]
    fn prune_retaining_to_every_item_type_is_identity() {
        let ua = address_with_unknown_items(&UNKNOWN_RECEIVER_DATA);
        assert_eq!(
            ua.prune_retaining(&[
                Typecode::P2PKH,
                unassigned_data_typecode(),
                should_understand_metadata_typecode(),
            ]),
            Ok(Some(ua))
        );
    }

    #[test]
    fn prune_retaining_without_receivers_is_none() {
        let ua = address_with_unknown_items(&UNKNOWN_RECEIVER_DATA);
        assert_eq!(ua.prune_retaining(&[]), Ok(None));
        assert_eq!(
            ua.prune_retaining(&[should_understand_metadata_typecode()]),
            Ok(None)
        );
    }

    #[test]
    fn prune_retaining_retains_must_understand_metadata() {
        let ua = UnifiedAddress::from_receivers(
            #[cfg(feature = "orchard")]
            None,
            #[cfg(feature = "sapling")]
            None,
            Some(TransparentAddress::PublicKeyHash(P2PKH_HASH)),
            Some(BlockHeight::from_u32(EXPIRY_HEIGHT)),
            None,
        )
        .expect("a transparent-only unified address is valid");

        assert_eq!(
            ua.prune_retaining(&[Typecode::P2PKH]),
            Err(PruneError::MustUnderstandMetadata(
                MetadataTypecode::ExpiryHeight
            ))
        );
        // An address without receivers still may not drop MUST-understand metadata.
        assert_eq!(
            ua.prune_retaining(&[]),
            Err(PruneError::MustUnderstandMetadata(
                MetadataTypecode::ExpiryHeight
            ))
        );
        assert_eq!(
            ua.prune_retaining(&[Typecode::P2PKH, MetadataTypecode::ExpiryHeight.into()]),
            Ok(Some(ua))
        );
    }

    #[test]
    #[cfg(feature = "orchard")]
    fn prune_retaining_removes_transparent_receiver() {
        let sk = orchard::keys::SpendingKey::from_zip32_seed(&[0; 32], 0, AccountId::ZERO).unwrap();
        let orchard = orchard::keys::FullViewingKey::from(&sk)
            .address_at(0u32, orchard::keys::Scope::External);
        let ua = UnifiedAddress::from_receivers(
            Some(orchard),
            #[cfg(feature = "sapling")]
            None,
            Some(TransparentAddress::PublicKeyHash(P2PKH_HASH)),
            None,
            None,
        )
        .unwrap();

        let pruned = ua
            .prune_retaining(&[Typecode::ORCHARD])
            .unwrap()
            .expect("the Orchard receiver remains");
        assert_eq!(pruned.orchard(), Some(&orchard));
        assert!(!pruned.has_transparent());
        assert_eq!(
            UnifiedAddress::decode(&MAIN_NETWORK, &pruned.encode(&MAIN_NETWORK)),
            Ok(pruned)
        );
    }

    #[test]
    fn decode_reports_structured_errors() {
        let tv = &test_vectors::UNIFIED[0];
        assert_eq!(
            UnifiedAddress::decode(&TEST_NETWORK, tv.unified_addr),
            Err(UnifiedDecodingError::NetworkMismatch {
                expected: NetworkType::Test,
                actual: NetworkType::Main,
            })
        );

        assert_matches!(
            UnifiedAddress::decode(&MAIN_NETWORK, "not an address"),
            Err(UnifiedDecodingError::Parse(_))
        );

        // An Orchard receiver whose bytes do not encode a valid Orchard address.
        const INVALID_ORCHARD_RECEIVER: [u8; 43] = [0xff; 43];
        let invalid = unified::Address::try_from_items(
            Revision::R0,
            vec![Uitem::Data(unified::Receiver::Orchard(
                INVALID_ORCHARD_RECEIVER,
            ))],
        )
        .unwrap()
        .encode(&NetworkType::Main);
        #[cfg(feature = "orchard")]
        assert_eq!(
            UnifiedAddress::decode(&MAIN_NETWORK, &invalid),
            Err(UnifiedDecodingError::InvalidItem(Typecode::ORCHARD))
        );
        #[cfg(not(feature = "orchard"))]
        assert!(UnifiedAddress::decode(&MAIN_NETWORK, &invalid).is_ok());
    }

    #[test]
    fn transparent_only_address_has_no_r0_encoding() {
        let ua = UnifiedAddress::from_receivers(
            #[cfg(feature = "orchard")]
            None,
            #[cfg(feature = "sapling")]
            None,
            Some(TransparentAddress::PublicKeyHash([0; 20])),
            None,
            None,
        )
        .expect("a transparent-only unified address is valid");

        assert_eq!(
            ua.encode_revision(&MAIN_NETWORK, Revision::R0),
            Err(UnifiedEncodingError::NotRepresentable {
                revision: Revision::R0,
                cause: ParseError::OnlyTransparent,
            })
        );
        let encoded = ua
            .encode_revision(&MAIN_NETWORK, Revision::R2)
            .expect("every address has a Revision 2 encoding");
        // Revision 2 is the only revision that can represent this address.
        assert_eq!(ua.encode(&MAIN_NETWORK), encoded);
        assert_eq!(UnifiedAddress::decode(&MAIN_NETWORK, &encoded), Ok(ua));
    }

    /// An address decoded from its Revision 2 encoding keeps Revision 2 on default
    /// encoding, also after `prune_retaining`, and compares equal to the same address
    /// decoded from its Revision 0 encoding, which keeps Revision 0.
    #[test]
    fn decoded_r2_address_preserves_revision_on_default_encode_and_prune() {
        // A published Revision 0 test vector, so that the address has both encodings.
        let tv = &test_vectors::UNIFIED[0];
        let exp_ua = UnifiedAddress::decode(&MAIN_NETWORK, tv.unified_addr).unwrap();
        let exp_r2_encoding = exp_ua
            .encode_revision(&MAIN_NETWORK, Revision::R2)
            .expect("every address has a Revision 2 encoding");

        let decoded_r2 = UnifiedAddress::decode(&MAIN_NETWORK, &exp_r2_encoding).unwrap();
        let reencoded = decoded_r2.encode(&MAIN_NETWORK);
        let pruned_encoding = decoded_r2
            .prune_retaining(&[Typecode::ORCHARD, Typecode::SAPLING])
            .unwrap()
            .expect("shielded receivers remain")
            .encode(&MAIN_NETWORK);
        let r0_reencoded = exp_ua.encode(&MAIN_NETWORK);

        assert_eq!(decoded_r2, exp_ua);
        assert_eq!(reencoded, exp_r2_encoding);
        let (_, pruned_revision, _) = unified::Address::decode(&pruned_encoding).unwrap();
        assert_eq!(pruned_revision, Revision::R2);
        let (_, r0_revision, _) = unified::Address::decode(&r0_reencoded).unwrap();
        assert_eq!(r0_revision, Revision::R0);
    }
}
