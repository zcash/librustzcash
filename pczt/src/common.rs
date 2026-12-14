//! The common fields of a PCZT.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::fmt;

use getset::Getters;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(feature = "unstable-pczt-v3")]
use zcash_protocol::value::Zatoshis;

use crate::roles::combiner::merge_map;

pub(crate) const FLAG_TRANSPARENT_INPUTS_MODIFIABLE: u8 = 0b0000_0001;
pub(crate) const FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE: u8 = 0b0000_0010;
pub(crate) const FLAG_HAS_SIGHASH_SINGLE: u8 = 0b0000_0100;
pub(crate) const FLAG_SHIELDED_MODIFIABLE: u8 = 0b1000_0000;
/// The flags that permit adding inputs or outputs; the only flags V7 permits.
pub(crate) const MODIFIABLE_FLAGS: u8 = FLAG_TRANSPARENT_INPUTS_MODIFIABLE
    | FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE
    | FLAG_SHIELDED_MODIFIABLE;
/// Every flag ZIP 374 defines; the remaining bits are reserved.
pub(crate) const DEFINED_FLAGS: u8 = MODIFIABLE_FLAGS | FLAG_HAS_SIGHASH_SINGLE;

/// The smallest lock time interpreted as a timestamp rather than a block height.
#[cfg(test)]
pub(crate) const LOCK_TIME_THRESHOLD: u32 = 500_000_000;

/// ZIP 248 expiry heights are below the timestamp interpretation threshold.
#[cfg(all(test, any(feature = "sapling", feature = "unstable-pczt-v3")))]
pub(crate) const MAX_V7_EXPIRY_HEIGHT: u32 = LOCK_TIME_THRESHOLD - 1;

/// An expiry height of zero, which disables expiry.
#[cfg(test)]
pub(crate) const EXPIRY_DISABLED: u32 = 0;

/// The lock time of a transaction whose inputs and fallback set none.
pub(crate) const DEFAULT_LOCK_TIME: u32 = 0;

/// ZIP 248 variant 0 signature indices include every u16 value.
pub(crate) const MAX_V7_SIGNATURE_COUNT: usize = u16::MAX as usize + 1;

/// A placeholder anchor used internally when parsing a Sapling bundle for an
/// operation that does not read the anchor's value. Zero is always a valid anchor
/// encoding for the Sapling, Orchard, and Ironwood note commitment trees.
#[cfg(any(test, feature = "sapling"))]
pub(crate) const PLACEHOLDER_ANCHOR: [u8; 32] = [0; 32];

/// Governs whether a non-empty shielded bundle's `anchor` must be set in order to parse
/// it into the form used by the payment protocol crates.
///
/// [ZIP 374](https://zips.z.cash/zip-0374) makes Sapling and Orchard-family bundle anchors
/// deferrable in V6 and later transactions, so operations that do not depend on the
/// anchor's value (for example computing a v6 sighash, which excludes anchors, or
/// updating unrelated fields) can proceed with it absent.
#[cfg(any(
    feature = "io-finalizer",
    feature = "orchard",
    feature = "sapling",
    feature = "signer",
    feature = "tx-extractor"
))]
#[derive(Clone, Copy, Debug)]
pub(crate) enum AnchorRequirement {
    /// The operation does not read the anchor, so a bundle with an absent anchor can
    /// be parsed.
    ///
    /// Only constructed when the `orchard` or `sapling` feature is enabled, as those
    /// are the only operations lenient enough to use it.
    NotRequired,
    /// The operation requires the anchor's real value; parsing fails if it is absent
    /// from a non-empty bundle.
    Required,
}

#[cfg(any(
    feature = "io-finalizer",
    feature = "orchard",
    feature = "sapling",
    feature = "signer",
    feature = "tx-extractor"
))]
impl AnchorRequirement {
    /// Returns the requirement for operations that do not themselves consume the
    /// anchor, but still parse bundles through the protocol crates.
    ///
    /// V6 and V7 signatures do not commit to shielded anchors, so signing and IO
    /// finalization can proceed before anchors are set. V5 signatures do commit to
    /// anchors for Sapling spends and Orchard-protocol actions, so those bundles must
    /// keep requiring them.
    pub(crate) fn for_pre_authorization(tx_version: u32) -> Self {
        match tx_version {
            zcash_protocol::constants::V6_TX_VERSION => AnchorRequirement::NotRequired,
            zcash_protocol::constants::V7_TX_VERSION => AnchorRequirement::NotRequired,
            _ => AnchorRequirement::Required,
        }
    }

    /// Returns whether this requirement permits a shielded bundle to be parsed with
    /// its anchor absent.
    ///
    /// - Preconditions: none.
    /// - Inputs: `bundle_is_empty` is `true` when the bundle has no transaction items
    ///   (no Sapling spends or outputs, or no Orchard-protocol actions).
    /// - Outputs: `true` if the requirement is [`AnchorRequirement::NotRequired`], or if
    ///   the bundle is empty, because an empty bundle has nothing to prove or extract.
    /// - Side effects: none.
    pub(crate) fn permits_absent_anchor(self, bundle_is_empty: bool) -> bool {
        matches!(self, AnchorRequirement::NotRequired) || bundle_is_empty
    }

    /// Resolves the wire `anchor` of a Sapling bundle to the anchor that the parser uses.
    ///
    /// - Preconditions: none.
    /// - Inputs: `anchor` is the wire anchor of the bundle. `bundle_is_empty` is `true`
    ///   when the bundle has no spends or outputs.
    /// - Outputs: the wire anchor when it is present. Otherwise
    ///   [`PLACEHOLDER_ANCHOR`] if [`Self::permits_absent_anchor`] returns `true`, and
    ///   `None` if it returns `false`. The caller maps `None` to its own missing-anchor
    ///   error.
    /// - Side effects: none.
    #[cfg(feature = "sapling")]
    pub(crate) fn resolve(
        self,
        anchor: Option<[u8; 32]>,
        bundle_is_empty: bool,
    ) -> Option<[u8; 32]> {
        anchor.or_else(|| {
            self.permits_absent_anchor(bundle_is_empty)
                .then_some(PLACEHOLDER_ANCHOR)
        })
    }
}

/// Global fields that are relevant to the transaction as a whole.
///
/// Direct Serde encoding uses the frozen v1/v2 layout and rejects explicit V7
/// amounts. Use the versioned [`crate::Pczt::serialize`] for a complete PCZT.
#[derive(Clone, Debug, Getters)]
#[cfg_attr(test, derive(PartialEq))]
pub struct Global {
    //
    // Transaction effecting data.
    //
    // These are required fields that are part of the final transaction, and are filled in
    // by the Creator when initializing the PCZT.
    //
    #[getset(get = "pub")]
    pub(crate) tx_version: u32,
    #[getset(get = "pub")]
    pub(crate) version_group_id: u32,

    /// The consensus branch ID for the chain in which this transaction will be mined.
    ///
    /// Non-optional because this commits to the set of consensus rules that will apply to
    /// the transaction; differences therein can affect every role.
    #[getset(get = "pub")]
    pub(crate) consensus_branch_id: u32,

    /// The transaction locktime to use if no inputs specify a required locktime.
    ///
    /// - This is set by the Creator.
    /// - If omitted, the fallback locktime is assumed to be 0.
    ///
    /// [`determine_lock_time`] computes the transaction's actual lock time from this
    /// field and the required lock times of the legacy and PQ transparent inputs.
    #[getset(get = "pub")]
    pub(crate) fallback_lock_time: Option<u32>,

    #[getset(get = "pub")]
    pub(crate) expiry_height: u32,

    // Only the v3 wire structure serializes these additional logical fields.
    #[cfg(feature = "unstable-pczt-v3")]
    pub(crate) fee: Option<Zatoshis>,
    #[cfg(feature = "unstable-pczt-v3")]
    pub(crate) zip233_amount: Zatoshis,

    /// The [SLIP 44] coin type, indicating the network for which this transaction is
    /// being constructed.
    ///
    /// This is technically information that could be determined indirectly from the
    /// `consensus_branch_id` but is included explicitly to enable easy identification.
    /// Note that this field is not included in the transaction and has no consensus
    /// effect (`consensus_branch_id` fills that role).
    ///
    /// - This is set by the Creator.
    /// - Roles that encode network-specific information (for example, derivation paths
    ///   for key identification) should check against this field for correctness.
    ///
    /// [SLIP 44]: https://github.com/satoshilabs/slips/blob/master/slip-0044.md
    #[getset(get = "pub")]
    pub(crate) coin_type: u32,

    /// A bitfield for various transaction modification flags.
    ///
    /// - Bit 0 is the Transparent Inputs Modifiable Flag and indicates whether
    ///   transparent inputs can be modified.
    ///   - This is set to `true` by the Creator.
    ///   - This is checked by the Constructor before adding transparent inputs, and may
    ///     be set to `false` by the Constructor.
    ///   - This is set to `false` by the IO Finalizer if there are shielded spends or
    ///     outputs.
    ///   - This is set to `false` by a Signer that adds a signature that does not use
    ///     `SIGHASH_ANYONECANPAY` (which includes all shielded signatures).
    ///   - The Combiner merges this bit towards `false`.
    /// - Bit 1 is the Transparent Outputs Modifiable Flag and indicates whether
    ///   transparent outputs can be modified.
    ///   - This is set to `true` by the Creator.
    ///   - This is checked by the Constructor before adding transparent outputs, and may
    ///     be set to `false` by the Constructor.
    ///   - This is set to `false` by the IO Finalizer if there are shielded spends or
    ///     outputs.
    ///   - This is set to `false` by a Signer that adds a signature that does not use
    ///     `SIGHASH_NONE` (which includes all shielded signatures).
    ///   - The Combiner merges this bit towards `false`.
    /// - Bit 2 is the Has `SIGHASH_SINGLE` Flag and indicates whether the transaction has
    ///   a `SIGHASH_SINGLE` transparent signature who's input and output pairing must be
    ///   preserved.
    ///   - This is set to `false` by the Creator.
    ///   - This is updated by a Constructor.
    ///   - This is set to `true` by a Signer that adds a signature that uses
    ///     `SIGHASH_SINGLE`.
    ///   - This essentially indicates that the Constructor must iterate the transparent
    ///     inputs to determine whether and how to add a transparent input.
    ///   - The Combiner merges this bit towards `true`.
    /// - Bits 3-6 must be 0.
    /// - Bit 7 is the Shielded Modifiable Flag and indicates whether shielded spends or
    ///   outputs can be modified.
    ///   - This is set to `true` by the Creator.
    ///   - This is checked by the Constructor before adding shielded spends or outputs,
    ///     and may be set to `false` by the Constructor.
    ///   - This is set to `false` by the IO Finalizer if there are shielded spends or
    ///     outputs.
    ///   - This is set to `false` by every Signer (as all signatures commit to all
    ///     shielded spends and outputs).
    ///   - The Combiner merges this bit towards `false`.
    ///
    /// Individual flags are also available via [`Global::inputs_modifiable`],
    /// [`Global::outputs_modifiable`], [`Global::has_sighash_single`], and
    /// [`Global::shielded_modifiable`].
    #[getset(get = "pub")]
    pub(crate) tx_modifiable: u8,

    /// Proprietary fields related to the overall transaction.
    #[getset(get = "pub")]
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

// Serialization-critical: the shared, frozen v1/v2 global encoding.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct LegacyGlobal<P = BTreeMap<String, Vec<u8>>> {
    pub(crate) tx_version: u32,
    version_group_id: u32,
    consensus_branch_id: u32,
    fallback_lock_time: Option<u32>,
    expiry_height: u32,
    coin_type: u32,
    tx_modifiable: u8,
    proprietary: P,
}

impl<P> LegacyGlobal<P> {
    /// The legacy encoding of `global`'s fields with the given proprietary map, if
    /// `global` carries nothing the legacy encodings would lose.
    fn new(global: &Global, proprietary: P) -> Result<Self, crate::EncodingError> {
        if !global.is_legacy_representable() {
            return Err(crate::EncodingError::RequiresV3);
        }
        Ok(Self {
            tx_version: global.tx_version,
            version_group_id: global.version_group_id,
            consensus_branch_id: global.consensus_branch_id,
            fallback_lock_time: global.fallback_lock_time,
            expiry_height: global.expiry_height,
            coin_type: global.coin_type,
            tx_modifiable: global.tx_modifiable,
            proprietary,
        })
    }
}

impl TryFrom<Global> for LegacyGlobal {
    type Error = crate::EncodingError;

    fn try_from(mut global: Global) -> Result<Self, Self::Error> {
        let proprietary = core::mem::take(&mut global.proprietary);
        Self::new(&global, proprietary)
    }
}

impl From<LegacyGlobal> for Global {
    fn from(global: LegacyGlobal) -> Self {
        Self {
            tx_version: global.tx_version,
            version_group_id: global.version_group_id,
            consensus_branch_id: global.consensus_branch_id,
            fallback_lock_time: global.fallback_lock_time,
            expiry_height: global.expiry_height,
            #[cfg(feature = "unstable-pczt-v3")]
            fee: None,
            #[cfg(feature = "unstable-pczt-v3")]
            zip233_amount: Zatoshis::ZERO,
            coin_type: global.coin_type,
            tx_modifiable: global.tx_modifiable,
            proprietary: global.proprietary,
        }
    }
}

impl Serialize for Global {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyGlobal::new(self, &self.proprietary)
            .map_err(|_| serde::ser::Error::custom("global fields require PCZT v3"))?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Global {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let global = LegacyGlobal::<BTreeMap<String, Vec<u8>>>::deserialize(deserializer)?;
        Ok(global.into())
    }
}

impl Global {
    /// Whether this is a V7 transaction.
    pub(crate) fn is_v7(&self) -> bool {
        self.tx_version == zcash_protocol::constants::V7_TX_VERSION
    }

    pub(crate) fn has_valid_flags(&self) -> bool {
        self.tx_modifiable & !DEFINED_FLAGS == 0 && self.has_valid_v7_flags()
    }

    pub(crate) fn has_valid_v7_flags(&self) -> bool {
        !self.is_v7() || self.tx_modifiable & !MODIFIABLE_FLAGS == 0
    }

    /// Forbids any further change to the transaction's inputs and outputs.
    #[cfg(any(feature = "orchard", feature = "sapling", feature = "transparent"))]
    pub(crate) fn freeze_modifications(&mut self) {
        self.tx_modifiable &= !MODIFIABLE_FLAGS;
    }

    /// Returns the explicit V7 transaction fee, or `None` for a legacy transaction.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn fee(&self) -> Option<Zatoshis> {
        self.fee
    }

    /// Returns the V7 amount removed from circulation under ZIP 233.
    ///
    /// A signer asking a user to confirm the transaction must display a nonzero
    /// amount explicitly as removed from circulation, separately from outputs
    /// and the transaction fee.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn zip233_amount(&self) -> Zatoshis {
        self.zip233_amount
    }

    /// Whether no v3-only global information would be lost by a legacy encoding.
    pub(crate) fn is_legacy_representable(&self) -> bool {
        #[cfg(feature = "unstable-pczt-v3")]
        {
            self.fee.is_none() && self.zip233_amount == Zatoshis::ZERO
        }
        #[cfg(not(feature = "unstable-pczt-v3"))]
        {
            true
        }
    }

    /// Returns whether transparent inputs can be added to or removed from the
    /// transaction.
    pub fn inputs_modifiable(&self) -> bool {
        (self.tx_modifiable & FLAG_TRANSPARENT_INPUTS_MODIFIABLE) != 0
    }

    /// Returns whether transparent outputs can be added to or removed from the
    /// transaction.
    pub fn outputs_modifiable(&self) -> bool {
        (self.tx_modifiable & FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE) != 0
    }

    /// Returns whether the transaction has a `SIGHASH_SINGLE` transparent signature who's
    /// input and output pairing must be preserved.
    pub fn has_sighash_single(&self) -> bool {
        (self.tx_modifiable & FLAG_HAS_SIGHASH_SINGLE) != 0
    }

    /// Returns whether shielded spends or outputs can be added to or removed from the
    /// transaction.
    pub fn shielded_modifiable(&self) -> bool {
        (self.tx_modifiable & FLAG_SHIELDED_MODIFIABLE) != 0
    }

    pub(crate) fn merge(mut self, other: Self) -> Option<Self> {
        if !self.has_valid_v7_flags() || !other.has_valid_v7_flags() {
            return None;
        }
        let Self {
            tx_version,
            version_group_id,
            consensus_branch_id,
            fallback_lock_time,
            expiry_height,
            #[cfg(feature = "unstable-pczt-v3")]
            fee,
            #[cfg(feature = "unstable-pczt-v3")]
            zip233_amount,
            coin_type,
            tx_modifiable,
            proprietary,
        } = other;

        if self.tx_version != tx_version
            || self.version_group_id != version_group_id
            || self.consensus_branch_id != consensus_branch_id
            || self.fallback_lock_time.unwrap_or(DEFAULT_LOCK_TIME)
                != fallback_lock_time.unwrap_or(DEFAULT_LOCK_TIME)
            || self.expiry_height != expiry_height
            || self.coin_type != coin_type
        {
            return None;
        }
        self.fallback_lock_time = self.fallback_lock_time.or(fallback_lock_time);
        #[cfg(feature = "unstable-pczt-v3")]
        if self.fee != fee || self.zip233_amount != zip233_amount {
            return None;
        }

        // `tx_modifiable` is explicitly a bitmap; merge it bit-by-bit.
        // - Bit 0 and Bit 1 merge towards `false`.
        if (tx_modifiable & FLAG_TRANSPARENT_INPUTS_MODIFIABLE) == 0 {
            self.tx_modifiable &= !FLAG_TRANSPARENT_INPUTS_MODIFIABLE;
        }
        if (tx_modifiable & FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE) == 0 {
            self.tx_modifiable &= !FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE;
        }
        // - Bit 2 merges towards `true`.
        if (tx_modifiable & FLAG_HAS_SIGHASH_SINGLE) != 0 {
            self.tx_modifiable |= FLAG_HAS_SIGHASH_SINGLE;
        }
        // - Bits 3-6 must be 0.
        if ((self.tx_modifiable & !FLAG_SHIELDED_MODIFIABLE) >> 3) != 0
            || ((tx_modifiable & !FLAG_SHIELDED_MODIFIABLE) >> 3) != 0
        {
            return None;
        }
        // - Bit 7 merges towards `false`.
        if (tx_modifiable & FLAG_SHIELDED_MODIFIABLE) == 0 {
            self.tx_modifiable &= !FLAG_SHIELDED_MODIFIABLE;
        }

        if !merge_map(&mut self.proprietary, proprietary) {
            return None;
        }

        Some(self)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Zip32Derivation {
    /// The [ZIP 32 seed fingerprint](https://zips.z.cash/zip-0032#seed-fingerprints).
    pub(crate) seed_fingerprint: [u8; 32],

    /// The sequence of indices corresponding to the shielded HD path.
    ///
    /// Indices can be hardened or non-hardened (i.e. the hardened flag bit may be set).
    /// When used with a Sapling or Orchard spend, the derivation path will generally be
    /// entirely hardened; when used with a transparent spend, the derivation path will
    /// generally include a non-hardened section matching either the [BIP 44] path, or the
    /// path at which ephemeral addresses are derived for [ZIP 320] transactions.
    ///
    /// [BIP 44]: https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki
    /// [ZIP 320]: https://zips.z.cash/zip-0320
    pub(crate) derivation_path: Vec<u32>,
}

/// Determines the lock time for the transaction.
///
/// Implemented following the specification in [BIP 370], with the rationale that this
/// makes integration of PCZTs simpler for codebases that already support PSBTs.
///
/// - Preconditions: none.
/// - Inputs: `global` holds the transaction version and the fallback lock time.
///   `inputs` holds every legacy transparent input of the PCZT, and `pq_inputs` holds
///   every PQ transparent input. For a PCZT that has no PQ inputs, pass an empty slice.
/// - Outputs: the lock time. For a version 7 PCZT with no transparent input in either
///   list, the lock time is 0. The result is `None` if one input accepts only a lock
///   time by block height and another input accepts only a lock time by Unix timestamp.
/// - Side effects: none.
///
/// [BIP 370]: https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki#determining-lock-time
pub fn determine_lock_time<L: LockTimeInput, P: LockTimeInput>(
    global: &Global,
    inputs: &[L],
    pq_inputs: &[P],
) -> Option<u32> {
    determine_lock_time_from(
        global,
        inputs
            .iter()
            .map(|input| input as &dyn LockTimeInput)
            .chain(pq_inputs.iter().map(|input| input as &dyn LockTimeInput)),
    )
}

fn determine_lock_time_from<'a>(
    global: &Global,
    inputs: impl Iterator<Item = &'a dyn LockTimeInput> + Clone,
) -> Option<u32> {
    if global.is_v7() && inputs.clone().next().is_none() {
        return Some(0);
    }
    // The nLockTime field of a transaction is determined by inspecting the
    // `Global.fallback_lock_time` and each input's `required_time_lock_time` and
    // `required_height_lock_time` fields.

    // If one or more inputs have a `required_time_lock_time` or `required_height_lock_time`,
    let have_required_lock_time = inputs.clone().any(|input| {
        input.required_time_lock_time().is_some() || input.required_height_lock_time().is_some()
    });
    // then the field chosen is the one which is supported by all of the inputs. This can
    // be determined by looking at all of the inputs which specify a locktime in either of
    // those fields, and choosing the field which is present in all of those inputs.
    // Inputs not specifying a lock time field can take both types of lock times, as can
    // those that specify both.
    let time_lock_time_unsupported = inputs.clone().any(|input| {
        input.required_height_lock_time().is_some() && input.required_time_lock_time().is_none()
    });
    let height_lock_time_unsupported = inputs.clone().any(|input| {
        input.required_time_lock_time().is_some() && input.required_height_lock_time().is_none()
    });

    // The lock time chosen is then the maximum value of the chosen type of lock time.
    match (
        have_required_lock_time,
        time_lock_time_unsupported,
        height_lock_time_unsupported,
    ) {
        (true, true, true) => None,
        (true, false, true) => Some(
            inputs
                .clone()
                .filter_map(|input| input.required_time_lock_time())
                .max()
                .expect("iterator is non-empty because have_required_lock_time is true"),
        ),
        // If a PSBT has both types of locktimes possible because one or more inputs
        // specify both `required_time_lock_time` and `required_height_lock_time`, then a
        // locktime determined by looking at the `required_height_lock_time` fields of the
        // inputs must be chosen.
        (true, _, false) => Some(
            inputs
                .filter_map(|input| input.required_height_lock_time())
                .max()
                .expect("iterator is non-empty because have_required_lock_time is true"),
        ),
        // If none of the inputs have a `required_time_lock_time` and
        // `required_height_lock_time`, then `Global.fallback_lock_time` must be used. If
        // `Global.fallback_lock_time` is not provided, then it is assumed to be 0.
        (false, _, _) => Some(global.fallback_lock_time.unwrap_or(DEFAULT_LOCK_TIME)),
    }
}

pub trait LockTimeInput {
    fn required_time_lock_time(&self) -> Option<u32>;
    fn required_height_lock_time(&self) -> Option<u32>;
}

impl LockTimeInput for crate::transparent::Input {
    fn required_time_lock_time(&self) -> Option<u32> {
        self.required_time_lock_time
    }

    fn required_height_lock_time(&self) -> Option<u32> {
        self.required_height_lock_time
    }
}

impl LockTimeInput for crate::transparent::PqInput {
    fn required_time_lock_time(&self) -> Option<u32> {
        self.required_time_lock_time
    }

    fn required_height_lock_time(&self) -> Option<u32> {
        self.required_height_lock_time
    }
}

#[cfg(feature = "transparent")]
impl LockTimeInput for ::transparent::pczt::Input<zcash_protocol::value::Zatoshis> {
    fn required_time_lock_time(&self) -> Option<u32> {
        *self.required_time_lock_time()
    }

    fn required_height_lock_time(&self) -> Option<u32> {
        *self.required_height_lock_time()
    }
}

#[cfg(feature = "transparent")]
impl LockTimeInput for ::transparent::pczt::PqInput<zcash_protocol::value::Zatoshis> {
    fn required_time_lock_time(&self) -> Option<u32> {
        *self.required_time_lock_time()
    }

    fn required_height_lock_time(&self) -> Option<u32> {
        *self.required_height_lock_time()
    }
}

/// The encoding of a secret key that a PCZT carries.
///
/// The bytes are erased when the value is dropped. The `Debug` output does not show
/// them, and equality comparison takes constant time. The serialized form is the same
/// as that of a `[u8; 32]`.
#[derive(Clone)]
pub struct SecretKeyBytes([u8; 32]);

impl SecretKeyBytes {
    /// Wraps the encoding of a secret key.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the encoding of the secret key.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for SecretKeyBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretKeyBytes {}

impl fmt::Debug for SecretKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKeyBytes(..)")
    }
}

impl PartialEq for SecretKeyBytes {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for SecretKeyBytes {}

impl Serialize for SecretKeyBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SecretKeyBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <[u8; 32]>::deserialize(deserializer).map(Self)
    }
}

/// Proptest strategies for the fields shared by every bundle.
#[cfg(all(test, feature = "unstable-pczt-v3"))]
pub(crate) mod testing {
    use alloc::{collections::BTreeMap, string::String, vec::Vec};

    use proptest::{collection, prelude::*};
    use zcash_protocol::{
        consensus::{BranchId, NetworkConstants, NetworkType},
        constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID},
        value::testing::arb_zatoshis,
    };

    use super::{Global, MAX_V7_EXPIRY_HEIGHT, MODIFIABLE_FLAGS, Zip32Derivation};

    /// The largest number of entries drawn for any list or map.
    pub(crate) const MAX_ENTRIES: usize = 3;
    /// The largest byte string drawn for a script, signature, preimage, or value.
    pub(crate) const MAX_BYTES: usize = 8;

    /// A short byte string.
    pub(crate) fn arb_bytes() -> impl Strategy<Value = Vec<u8>> {
        collection::vec(any::<u8>(), 0..=MAX_BYTES)
    }

    /// A proprietary-field map.
    pub(crate) fn arb_proprietary() -> impl Strategy<Value = BTreeMap<String, Vec<u8>>> {
        collection::btree_map("[a-z]{0,4}", arb_bytes(), 0..=MAX_ENTRIES)
    }

    /// A map from public keys to ZIP 32 derivations.
    pub(crate) fn arb_derivations() -> impl Strategy<Value = BTreeMap<[u8; 33], Zip32Derivation>> {
        collection::btree_map(
            prop::array::uniform(any::<u8>()),
            (
                prop::array::uniform(any::<u8>()),
                collection::vec(any::<u32>(), 0..=MAX_ENTRIES),
            )
                .prop_map(|(seed_fingerprint, derivation_path)| Zip32Derivation {
                    seed_fingerprint,
                    derivation_path,
                }),
            0..=MAX_ENTRIES,
        )
    }

    /// The modification flags a valid V7 PCZT may carry.
    pub(crate) fn arb_v7_flags() -> impl Strategy<Value = u8> {
        any::<u8>().prop_map(|flags| flags & MODIFIABLE_FLAGS)
    }

    /// A V7 global satisfying every format constraint of PCZT v3, with arbitrary
    /// explicit amounts. The amounts need not balance any bundle. The fallback lock
    /// time is drawn as its default value, zero, as often as absent or arbitrary.
    pub(crate) fn arb_v7_global() -> impl Strategy<Value = Global> {
        (
            prop_oneof![Just(None), Just(Some(0)), any::<u32>().prop_map(Some)],
            0..=MAX_V7_EXPIRY_HEIGHT,
            arb_zatoshis(),
            arb_zatoshis(),
            prop_oneof![Just(NetworkType::Main), Just(NetworkType::Test)],
            arb_v7_flags(),
            arb_proprietary(),
        )
            .prop_map(
                |(
                    fallback_lock_time,
                    expiry_height,
                    fee,
                    zip233_amount,
                    network,
                    tx_modifiable,
                    proprietary,
                )| Global {
                    tx_version: V7_TX_VERSION,
                    version_group_id: V7_VERSION_GROUP_ID,
                    consensus_branch_id: BranchId::Nu8.into(),
                    fallback_lock_time,
                    expiry_height,
                    fee: Some(fee),
                    zip233_amount,
                    coin_type: network.coin_type(),
                    tx_modifiable,
                    proprietary,
                },
            )
    }
}

#[cfg(test)]
mod secret_key_bytes_tests {
    use alloc::format;

    use proptest::prelude::*;

    use super::SecretKeyBytes;

    proptest! {
        #[test]
        fn serializes_as_byte_array(bytes in prop::array::uniform32(any::<u8>())) {
            let secret = SecretKeyBytes::new(bytes);
            let encoded = postcard::to_allocvec(&secret).unwrap();
            prop_assert_eq!(&encoded, &postcard::to_allocvec(&bytes).unwrap());

            let decoded: SecretKeyBytes = postcard::from_bytes(&encoded).unwrap();
            prop_assert_eq!(decoded.expose_secret(), &bytes);
        }

        #[test]
        fn debug_output_is_redacted(bytes in prop::array::uniform32(any::<u8>())) {
            let debug = format!("{:?}", SecretKeyBytes::new(bytes));
            prop_assert_eq!(debug.as_str(), "SecretKeyBytes(..)");
        }

        #[test]
        fn equality_matches_byte_equality(
            lhs in prop::array::uniform32(any::<u8>()),
            rhs in prop::array::uniform32(any::<u8>()),
        ) {
            prop_assert_eq!(SecretKeyBytes::new(lhs) == SecretKeyBytes::new(rhs), lhs == rhs);
            prop_assert!(SecretKeyBytes::new(lhs) == SecretKeyBytes::new(lhs));
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    #[cfg(feature = "unstable-pczt-v3")]
    use zcash_protocol::value::Zatoshis;

    use proptest::prelude::*;
    use zcash_protocol::{
        consensus::BranchId,
        constants::{V5_TX_VERSION, V5_VERSION_GROUP_ID, mainnet},
    };

    use super::{
        DEFAULT_LOCK_TIME, DEFINED_FLAGS, EXPIRY_DISABLED, FLAG_HAS_SIGHASH_SINGLE,
        FLAG_SHIELDED_MODIFIABLE, FLAG_TRANSPARENT_INPUTS_MODIFIABLE, Global, LOCK_TIME_THRESHOLD,
        MODIFIABLE_FLAGS,
    };
    use crate::roles::creator::Creator;

    use zcash_protocol::constants::{V6_TX_VERSION, V7_TX_VERSION};

    #[test]
    fn v7_lock_time_without_inputs_ignores_the_fallback() {
        const FALLBACK_LOCK_TIME: u32 = 123;
        let mut global = Global {
            tx_version: V5_TX_VERSION,
            version_group_id: V5_VERSION_GROUP_ID,
            consensus_branch_id: BranchId::Nu8.into(),
            fallback_lock_time: Some(FALLBACK_LOCK_TIME),
            expiry_height: 100,
            #[cfg(feature = "unstable-pczt-v3")]
            fee: None,
            #[cfg(feature = "unstable-pczt-v3")]
            zip233_amount: Zatoshis::ZERO,
            coin_type: mainnet::COIN_TYPE,
            tx_modifiable: 0,
            proprietary: BTreeMap::new(),
        };
        for version in [V5_TX_VERSION, V6_TX_VERSION, V7_TX_VERSION] {
            global.tx_version = version;
            assert_eq!(
                super::determine_lock_time::<crate::transparent::Input, crate::transparent::PqInput>(
                    &global,
                    &[],
                    &[]
                ),
                Some(if version == V7_TX_VERSION {
                    0
                } else {
                    FALLBACK_LOCK_TIME
                }),
            );
        }
    }

    #[test]
    fn lock_time_chooses_a_requirement_supported_by_every_input() {
        const FLEXIBLE_HEIGHT: u32 = 10;
        const REQUIRED_HEIGHT: u32 = 20;
        const FLEXIBLE_TIME: u32 = 500_000_000;
        const REQUIRED_TIME: u32 = 500_000_001;
        let none = LockTimeRequirement {
            time: None,
            height: None,
        };
        let either = LockTimeRequirement {
            time: Some(FLEXIBLE_TIME),
            height: Some(FLEXIBLE_HEIGHT),
        };
        let height = LockTimeRequirement {
            time: None,
            height: Some(REQUIRED_HEIGHT),
        };
        let time = LockTimeRequirement {
            time: Some(REQUIRED_TIME),
            height: None,
        };
        let consensus_branch_id = BranchId::Nu6_3.into();
        let expiry_height = EXPIRY_DISABLED;
        let coin_type = mainnet::COIN_TYPE;
        let sapling_anchor = None;
        let orchard_anchor = None;
        let mut global = Creator::new(
            consensus_branch_id,
            expiry_height,
            coin_type,
            sapling_anchor,
            orchard_anchor,
        )
        .unwrap()
        .build()
        .unwrap()
        .global;
        for version in [V5_TX_VERSION, V6_TX_VERSION, V7_TX_VERSION] {
            global.tx_version = version;
            for (inputs, expected) in [
                (vec![none], Some(0)),
                (vec![either], Some(FLEXIBLE_HEIGHT)),
                (vec![none, either], Some(FLEXIBLE_HEIGHT)),
                (vec![either, height], Some(REQUIRED_HEIGHT)),
                (vec![either, time], Some(REQUIRED_TIME)),
                (vec![none, height, either], Some(REQUIRED_HEIGHT)),
                (vec![none, time, either], Some(REQUIRED_TIME)),
                (vec![height, time], None),
                (vec![either, height, time], None),
            ] {
                assert_eq!(
                    super::determine_lock_time(&global, &inputs, NO_PQ_INPUTS),
                    expected
                );
            }
        }
    }

    #[test]
    fn lock_time_considers_both_transparent_input_lists() {
        let mut global = global_with_flags(V7_TX_VERSION, 0);
        global.fallback_lock_time = Some(27);
        let height = LockTimeRequirement {
            time: None,
            height: Some(17),
        };
        let later_height = LockTimeRequirement {
            time: None,
            height: Some(25),
        };
        let time = LockTimeRequirement {
            time: Some(500_000_001),
            height: None,
        };
        assert_eq!(
            super::determine_lock_time(&global, &[] as &[LockTimeRequirement], &[height]),
            Some(17)
        );
        assert_eq!(
            super::determine_lock_time(&global, &[height], &[later_height]),
            Some(25)
        );
        assert_eq!(
            super::determine_lock_time(&global, &[height], &[time]),
            None
        );
        assert_eq!(
            super::determine_lock_time(
                &global,
                &[] as &[LockTimeRequirement],
                &[] as &[LockTimeRequirement]
            ),
            Some(0)
        );
    }

    #[test]
    fn global_getters() {
        // Distinct values, so that a getter reading the wrong field is caught.
        const FALLBACK_LOCK_TIME: u32 = 1;
        const EXPIRY_HEIGHT: u32 = 2;
        const TX_MODIFIABLE: u8 = FLAG_TRANSPARENT_INPUTS_MODIFIABLE | FLAG_SHIELDED_MODIFIABLE;

        let global = Global {
            tx_version: V5_TX_VERSION,
            version_group_id: V5_VERSION_GROUP_ID,
            consensus_branch_id: BranchId::Nu6.into(),
            fallback_lock_time: Some(FALLBACK_LOCK_TIME),
            expiry_height: EXPIRY_HEIGHT,
            #[cfg(feature = "unstable-pczt-v3")]
            fee: None,
            #[cfg(feature = "unstable-pczt-v3")]
            zip233_amount: Zatoshis::ZERO,
            coin_type: mainnet::COIN_TYPE,
            tx_modifiable: TX_MODIFIABLE,
            proprietary: BTreeMap::new(),
        };

        assert_eq!(global.coin_type(), &mainnet::COIN_TYPE);
        assert_eq!(global.fallback_lock_time(), &Some(FALLBACK_LOCK_TIME));
        assert_eq!(global.tx_modifiable(), &TX_MODIFIABLE);

        // The raw bitfield agrees with the semantic flag accessors.
        assert!(global.inputs_modifiable());
        assert!(!global.outputs_modifiable());
        assert!(!global.has_sighash_single());
        assert!(global.shielded_modifiable());
    }

    #[test]
    fn tx_modifiable() {
        let base = Global {
            tx_version: 0,
            version_group_id: 0,
            consensus_branch_id: 0,
            fallback_lock_time: None,
            expiry_height: 0,
            #[cfg(feature = "unstable-pczt-v3")]
            fee: None,
            #[cfg(feature = "unstable-pczt-v3")]
            zip233_amount: Zatoshis::ZERO,
            coin_type: 0,
            tx_modifiable: 0b0000_0000,
            proprietary: BTreeMap::new(),
        };

        for (left, right, expected) in [
            (0b0000_0000, 0b0000_0000, Some(0b0000_0000)),
            (0b0000_0000, 0b0000_0011, Some(0b0000_0000)),
            (0b0000_0001, 0b0000_0011, Some(0b0000_0001)),
            (0b0000_0010, 0b0000_0011, Some(0b0000_0010)),
            (0b0000_0011, 0b0000_0011, Some(0b0000_0011)),
            (0b0000_0000, 0b0000_0100, Some(0b0000_0100)),
            (0b0000_0100, 0b0000_0100, Some(0b0000_0100)),
            (0b0000_0011, 0b0000_0111, Some(0b0000_0111)),
            (0b0000_0000, 0b0000_1000, None),
            (0b0000_0000, 0b0001_0000, None),
            (0b0000_0000, 0b0010_0000, None),
            (0b0000_0000, 0b0100_0000, None),
            (0b0000_0000, 0b1000_0000, Some(0b0000_0000)),
            (0b1000_0000, 0b1000_0000, Some(0b1000_0000)),
        ] {
            let mut a = base.clone();
            a.tx_modifiable = left;

            let mut b = base.clone();
            b.tx_modifiable = right;

            assert_eq!(
                a.clone()
                    .merge(b.clone())
                    .map(|global| global.tx_modifiable),
                expected
            );
            assert_eq!(b.merge(a).map(|global| global.tx_modifiable), expected);
        }
    }

    /// An input's lock-time requirement: a time, a height, both, or neither.
    #[derive(Clone, Copy, Debug)]
    struct LockTimeRequirement {
        time: Option<u32>,
        height: Option<u32>,
    }

    impl super::LockTimeInput for LockTimeRequirement {
        fn required_time_lock_time(&self) -> Option<u32> {
            self.time
        }
        fn required_height_lock_time(&self) -> Option<u32> {
            self.height
        }
    }

    /// The PQ input list of a PCZT that has no PQ transparent inputs.
    const NO_PQ_INPUTS: &[LockTimeRequirement] = &[];

    /// The largest number of inputs drawn by the lock-time properties.
    const MAX_LOCK_TIME_INPUTS: usize = 5;

    fn arb_lock_time_requirement() -> impl Strategy<Value = LockTimeRequirement> {
        (
            proptest::option::of(LOCK_TIME_THRESHOLD..),
            proptest::option::of(0..LOCK_TIME_THRESHOLD),
        )
            .prop_map(|(time, height)| LockTimeRequirement { time, height })
    }

    /// The lock time ZIP 374 specifies, stated over the set of lock-time types each
    /// input supports: an input supports a type it requires, and both types when it
    /// requires neither or both.
    fn specified_lock_time(
        tx_version: u32,
        fallback: Option<u32>,
        inputs: &[LockTimeRequirement],
    ) -> Option<u32> {
        if tx_version == V7_TX_VERSION && inputs.is_empty() {
            return Some(0);
        }
        if inputs
            .iter()
            .all(|r| r.time.is_none() && r.height.is_none())
        {
            return Some(fallback.unwrap_or(DEFAULT_LOCK_TIME));
        }
        let every_input_supports_height = inputs
            .iter()
            .all(|r| r.height.is_some() || r.time.is_none());
        let every_input_supports_time = inputs
            .iter()
            .all(|r| r.time.is_some() || r.height.is_none());
        if every_input_supports_height {
            inputs.iter().filter_map(|r| r.height).max()
        } else if every_input_supports_time {
            inputs.iter().filter_map(|r| r.time).max()
        } else {
            None
        }
    }

    /// The specified merge of two flag bytes: the modifiable bits meet, the
    /// SIGHASH_SINGLE bit joins, and reserved bits (or SIGHASH_SINGLE on V7) fail.
    fn specified_flag_merge(tx_version: u32, left: u8, right: u8) -> Option<u8> {
        let forbidden = if tx_version == V7_TX_VERSION {
            !MODIFIABLE_FLAGS
        } else {
            !DEFINED_FLAGS
        };
        if (left | right) & forbidden != 0 {
            return None;
        }
        Some((left & right & !FLAG_HAS_SIGHASH_SINGLE) | ((left | right) & FLAG_HAS_SIGHASH_SINGLE))
    }

    fn global_with_flags(tx_version: u32, tx_modifiable: u8) -> Global {
        let consensus_branch_id = BranchId::Nu6_3.into();
        let expiry_height = EXPIRY_DISABLED;
        let coin_type = mainnet::COIN_TYPE;
        let sapling_anchor = None;
        let orchard_anchor = None;
        let mut global = Creator::new(
            consensus_branch_id,
            expiry_height,
            coin_type,
            sapling_anchor,
            orchard_anchor,
        )
        .unwrap()
        .build()
        .unwrap()
        .global;
        global.tx_version = tx_version;
        global.tx_modifiable = tx_modifiable;
        global
    }

    /// The flag merge is checked on every pair of flag bytes, for every transaction
    /// version a PCZT carries.
    #[test]
    fn flag_merge_matches_the_specified_lattice_on_every_pair() {
        for tx_version in [V5_TX_VERSION, V6_TX_VERSION, V7_TX_VERSION] {
            for left in u8::MIN..=u8::MAX {
                for right in u8::MIN..=u8::MAX {
                    let merged = global_with_flags(tx_version, left)
                        .merge(global_with_flags(tx_version, right))
                        .map(|global| global.tx_modifiable);
                    assert_eq!(
                        merged,
                        specified_flag_merge(tx_version, left, right),
                        "version {tx_version}, flags {left:#010b} and {right:#010b}"
                    );
                }
            }
        }
    }

    proptest! {
        #[test]
        fn lock_time_matches_the_specification(
            tx_version in prop_oneof![
                Just(V5_TX_VERSION),
                Just(V6_TX_VERSION),
                Just(V7_TX_VERSION)
            ],
            fallback in proptest::option::of(any::<u32>()),
            inputs in proptest::collection::vec(arb_lock_time_requirement(), 0..=MAX_LOCK_TIME_INPUTS),
        ) {
            let mut global = global_with_flags(tx_version, 0);
            global.fallback_lock_time = fallback;
            prop_assert_eq!(
                super::determine_lock_time(&global, &inputs, NO_PQ_INPUTS),
                specified_lock_time(tx_version, fallback, &inputs)
            );
        }

        /// The lock time does not depend on the order of the inputs.
        #[test]
        fn lock_time_ignores_input_order(
            inputs in proptest::collection::vec(arb_lock_time_requirement(), 0..=MAX_LOCK_TIME_INPUTS)
                .prop_flat_map(|inputs| (Just(inputs.clone()), Just(inputs).prop_shuffle())),
        ) {
            let global = global_with_flags(V5_TX_VERSION, 0);
            prop_assert_eq!(
                super::determine_lock_time(&global, &inputs.0, NO_PQ_INPUTS),
                super::determine_lock_time(&global, &inputs.1, NO_PQ_INPUTS)
            );
        }
    }
}
