//! Key batches and wallet policies of post-quantum threshold wallets, as the draft Revision 1
//! of [ZIP 48] specifies them.
//!
//! Agree on the network, threshold and ordered cosigners with [`WalletPolicy::new`].
//! The [policy identifier](WalletPolicy::identifier) is stable as participants exchange
//! [`KeyBatch`]es. A policy defines a receiver wherever all cosigners have supplied keys.
//! Authentication of contributions, backup coverage and issuance are wallet responsibilities.
//!
//! [ZIP 48]: https://zips.z.cash/zip-0048

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::{fmt, ops::RangeInclusive};

use blake2b_simd::Params;
use nonempty::NonEmpty;
use transparent::bundle::pq::{
    Commitment, Format, PqKeyIndex, Scheme, SpendBody,
    bonsai::{KeyMode, PublicKey},
    threshold::{MAX_KEYS, MIN_KEYS, ThresholdBody},
};
use zcash_address::unified::Zip273Receiver;
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zip32::{AccountId, fingerprint::SeedFingerprint};

use super::{KeyOrigin, spend_body_receiver};

mod encoding;
pub use encoding::{BatchExport, ExportError, PolicyExport, PolicyMismatch};

#[cfg(test)]
pub(crate) use encoding::tests as encoding_examples;

/// The fewest cosigners of a policy. A wallet with one key uses the single-key body of
/// ZIP 273 instead.
pub const MIN_COSIGNERS: usize = MIN_KEYS;

/// The most cosigners of a policy: `MaxCosigners` of the draft Revision 1 of ZIP 48. A
/// threshold body holds one key of each cosigner.
pub const MAX_COSIGNERS: usize = MAX_KEYS;

/// The cosigner that supplies a key list: its seed, the account that it chose for the
/// policy, and the mode of its keys.
///
/// The cosigner's key at key index `i` is the key at
/// [`KeyOrigin::zip48_threshold`]`(network, account, i, Scheme::BONSAI, mode)` of its seed.
/// The script type of every key list is [`ZIP_48_PQ_SCRIPT_TYPE`], so it is no field.
///
/// [`KeyOrigin::zip48_threshold`]: super::KeyOrigin::zip48_threshold
/// [`ZIP_48_PQ_SCRIPT_TYPE`]: super::ZIP_48_PQ_SCRIPT_TYPE
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CosignerId {
    seed_fingerprint: SeedFingerprint,
    account: AccountId,
    mode: KeyMode,
}

impl CosignerId {
    /// Constructs the identity of the cosigner with the seed of `seed_fingerprint`, the
    /// account `account` and the key mode `mode`.
    pub fn new(seed_fingerprint: SeedFingerprint, account: AccountId, mode: KeyMode) -> Self {
        Self {
            seed_fingerprint,
            account,
            mode,
        }
    }

    /// Returns the ZIP 32 fingerprint of the cosigner's seed.
    pub fn seed_fingerprint(&self) -> &SeedFingerprint {
        &self.seed_fingerprint
    }

    /// Returns the account that the cosigner chose for the policy.
    pub fn account(&self) -> AccountId {
        self.account
    }

    /// Returns the mode of the cosigner's keys.
    pub fn mode(&self) -> KeyMode {
        self.mode
    }

    fn origin(&self, network: NetworkType, index: PqKeyIndex) -> KeyOrigin {
        KeyOrigin::zip48_threshold(network, self.account, index, Scheme::BONSAI, self.mode)
    }
}

/// The public keys that a cosigner exports for consecutive key indices.
///
/// Key `j` of the batch is the cosigner's key at key index `start + j`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyBatch {
    cosigner: CosignerId,
    start: PqKeyIndex,
    keys: NonEmpty<PublicKey>,
}

fn valid_batch_range(start: PqKeyIndex, count: u32) -> bool {
    count > 0 && count - 1 <= PqKeyIndex::MAX.to_u32() - start.to_u32()
}

impl KeyBatch {
    /// Constructs the batch of `keys` of `cosigner`, from the key index `start`.
    ///
    /// # Errors
    ///
    /// [`KeyBatchError::IndexOverflow`] if the batch would cover a key index of
    /// 2<sup>31</sup> or more.
    pub fn new(
        cosigner: CosignerId,
        start: PqKeyIndex,
        keys: NonEmpty<PublicKey>,
    ) -> Result<Self, KeyBatchError> {
        let count = u32::try_from(keys.len()).map_err(|_| KeyBatchError::IndexOverflow)?;
        if !valid_batch_range(start, count) {
            return Err(KeyBatchError::IndexOverflow);
        }
        Ok(Self {
            cosigner,
            start,
            keys,
        })
    }

    /// Returns the cosigner of the batch.
    pub fn cosigner(&self) -> &CosignerId {
        &self.cosigner
    }

    /// Returns the key index of the first key.
    pub fn start(&self) -> PqKeyIndex {
        self.start
    }

    /// Returns the keys, in the order of their key indices.
    pub fn keys(&self) -> &NonEmpty<PublicKey> {
        &self.keys
    }
}

/// One cosigner and the contributions known for that position in the policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cosigner {
    id: CosignerId,
    keys: BTreeMap<PqKeyIndex, PublicKey>,
}

impl Cosigner {
    /// Returns the agreed identity of this cosigner.
    pub fn id(&self) -> &CosignerId {
        &self.id
    }

    /// Returns contributions in increasing child order, skipping missing children.
    pub fn keys(&self) -> impl ExactSizeIterator<Item = (PqKeyIndex, &PublicKey)> {
        self.keys.iter().map(|(&index, key)| (index, key))
    }

    /// Returns the key at the absolute child `index`, if known.
    pub fn key(&self, index: PqKeyIndex) -> Option<&PublicKey> {
        self.keys.get(&index)
    }
}

/// The ZIP 48 identifier of the agreed parameters of a threshold wallet.
///
/// It is independent of the keys received. Compare [`WalletPolicy::commitment`] at a
/// particular child to check agreement on its spending conditions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PolicyId([u8; 32]);

impl PolicyId {
    /// Returns all 32 bytes in digest order.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A format 0 Bonsai threshold policy and its known contributions.
///
/// The network, threshold and ordered cosigners are fixed at setup. Each public key
/// may occupy only one (cosigner, child) position, including at incomplete children.
/// A policy can be constructed before receiving any contributions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPolicy {
    network: NetworkType,
    required: u8,
    cosigners: Vec<Cosigner>,
}

pub(super) fn canonical_network(network: NetworkType) -> NetworkType {
    match network {
        NetworkType::Main => NetworkType::Main,
        NetworkType::Test | NetworkType::Regtest => NetworkType::Test,
    }
}

impl WalletPolicy {
    /// Constructs a policy without keys, in the agreed cosigner order.
    ///
    /// A seed may occupy several positions with different accounts or modes.
    /// Testnet and Regtest use the same ZIP 48 network and derivation paths.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CosignerCount`] for a count outside 2 to 20,
    /// [`PolicyError::Threshold`] if `required` is zero or exceeds the cosigner count,
    /// or [`PolicyError::DuplicateCosigner`] for repeated metadata.
    pub fn new(
        network: NetworkType,
        required: u8,
        ids: &[CosignerId],
    ) -> Result<Self, PolicyError> {
        if !(MIN_COSIGNERS..=MAX_COSIGNERS).contains(&ids.len()) {
            return Err(PolicyError::CosignerCount(ids.len()));
        }
        if required == 0 || usize::from(required) > ids.len() {
            return Err(PolicyError::Threshold {
                required,
                cosigners: ids.len(),
            });
        }
        let mut cosigners = Vec::with_capacity(ids.len());
        for (position, &id) in ids.iter().enumerate() {
            if ids[..position].contains(&id) {
                return Err(PolicyError::DuplicateCosigner(id));
            }
            cosigners.push(Cosigner {
                id,
                keys: BTreeMap::new(),
            });
        }
        Ok(Self {
            network: canonical_network(network),
            required,
            cosigners,
        })
    }

    /// Returns the network of the policy, with Regtest represented by Testnet.
    pub fn network(&self) -> NetworkType {
        self.network
    }

    /// Computes the ZIP 48 wallet policy identifier from the agreed parameters.
    ///
    /// Each cosigner contributes its ZIP 374 origin at child zero, even when no
    /// key has been supplied there. A match does not authenticate any contribution.
    pub fn identifier(&self) -> PolicyId {
        let mut state = Params::new()
            .hash_length(32)
            .personal(b"ZcashZIP48PolID1")
            .to_state();
        state.update(&[
            u8::from(self.network != NetworkType::Main),
            Format::V0.to_byte(),
            Scheme::BONSAI.to_byte(),
            self.required,
            // At most 20 cosigners, so the list length is a single byte.
            u8::try_from(self.cosigners.len()).expect("at most 20 cosigners"),
        ]);
        let mut origin = Vec::new();
        for cosigner in &self.cosigners {
            origin.clear();
            encoding::write_origin(cosigner.id(), self.network, PqKeyIndex::ZERO, &mut origin);
            state.update(&origin);
        }
        PolicyId(
            state
                .finalize()
                .as_bytes()
                .try_into()
                .expect("32-byte digest"),
        )
    }

    /// Returns a candidate update, leaving the original policy unchanged on any error.
    ///
    /// The caller authenticates each batch for this policy identifier and cosigner
    /// position and checks [`Self::check_own_keys`] before accepting the candidate.
    /// Batches may arrive in any order. Repeating an identical contribution has no effect.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::UnknownCosigner`] for a cosigner outside the policy,
    /// [`PolicyError::ConflictingKey`] for a different key at an occupied position,
    /// or [`PolicyError::DuplicateKey`] for a key reused at another position.
    pub fn extend(&self, batches: &[KeyBatch]) -> Result<Self, PolicyError> {
        let mut updated = self.clone();
        let mut seen = self
            .cosigners
            .iter()
            .flat_map(|cosigner| cosigner.keys.values().map(|key| *key.as_bytes()))
            .collect::<BTreeSet<_>>();
        for batch in batches {
            let cosigner = updated
                .cosigners
                .iter_mut()
                .find(|c| c.id == batch.cosigner)
                .ok_or(PolicyError::UnknownCosigner(batch.cosigner))?;
            for (child, key) in (batch.start.to_u32()..).zip(batch.keys.iter()) {
                let index = PqKeyIndex::from_u32(child).expect("KeyBatch checks the last index");
                if let Some(existing) = cosigner.key(index) {
                    if existing != key {
                        return Err(PolicyError::ConflictingKey {
                            cosigner: batch.cosigner,
                            index,
                        });
                    }
                } else {
                    if !seen.insert(*key.as_bytes()) {
                        return Err(PolicyError::DuplicateKey(*key));
                    }
                    cosigner.keys.insert(index, *key);
                }
            }
        }
        Ok(updated)
    }

    /// Returns the number of signatures that a spend from an address of the policy requires.
    pub fn required(&self) -> u8 {
        self.required
    }

    /// Returns the cosigners, in the order of the policy.
    pub fn cosigners(&self) -> &[Cosigner] {
        &self.cosigners
    }

    /// Returns the cosigner of the policy with the identity `id`, or `None` if the policy
    /// has no such cosigner.
    pub fn cosigner(&self, id: &CosignerId) -> Option<&Cosigner> {
        self.cosigners.iter().find(|cosigner| cosigner.id == *id)
    }

    /// Returns the absolute children covered by every cosigner, in ascending order.
    ///
    /// This includes receivers outside the issuance window. Work is proportional to
    /// the number of contributions in the smallest list and the cost of lookups,
    /// independent of gaps between contributions.
    pub fn address_indices(&self) -> impl Iterator<Item = PqKeyIndex> + '_ {
        let shortest = self
            .cosigners
            .iter()
            .min_by_key(|c| c.keys.len())
            .expect("a policy has at least two cosigners");
        shortest
            .keys
            .keys()
            .copied()
            .filter(|index| self.cosigners.iter().all(|c| c.keys.contains_key(index)))
    }

    /// Returns the first range of consecutive children at which every cosigner has a key.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the range from the lowest child of [`Self::address_indices`] to the last child
    /// before the next gap, or `None` if the policy has an address at no child.
    /// [`Self::export_range`] accepts the range.
    ///
    /// Side effects: None.
    pub fn first_address_range(&self) -> Option<RangeInclusive<PqKeyIndex>> {
        let mut children = self.address_indices();
        let start = children.next()?;
        let end = (start.to_u32()..)
            .skip(1)
            .zip(children)
            .take_while(|(next, child)| *next == child.to_u32())
            .last()
            .map_or(start, |(_, child)| child);
        Some(start..=end)
    }

    /// Returns the threshold body of the address at key index `index`, or `None` if the
    /// policy defines no address there. The body holds the cosigners' keys at `index`,
    /// sorted as ZIP 48 requires.
    pub fn threshold_body(&self, index: PqKeyIndex) -> Option<ThresholdBody> {
        let keys = self
            .cosigners
            .iter()
            .map(|cosigner| cosigner.key(index).copied())
            .collect::<Option<Vec<_>>>()?;
        // The invariants of the policy are the conditions of `ThresholdBody::new`: from 2 to
        // 20 keys, no key twice, and a threshold from 1 to the number of keys.
        Some(
            ThresholdBody::new(self.required, keys)
                .expect("the invariants of the policy make each threshold body valid"),
        )
    }

    /// Returns the commitment of the address at key index `index`, or `None` if the policy
    /// defines no address there.
    pub fn commitment(&self, index: PqKeyIndex) -> Option<Commitment> {
        self.threshold_body(index).map(|body| body.commitment())
    }

    /// Returns the post-quantum P2SH receiver of the address at key index `index`, or `None`
    /// if the policy defines no address there. The receiver is [`spend_body_receiver`] of
    /// the [threshold body](Self::threshold_body) at `index`.
    pub fn receiver(&self, index: PqKeyIndex) -> Option<Zip273Receiver> {
        let threshold_body = self.threshold_body(index)?;
        let body = SpendBody::Threshold(threshold_body);
        Some(spend_body_receiver(&body))
    }

    /// Returns whether this policy has identical parameters and preserves every
    /// contribution of `previous` at the same position and absolute child.
    pub fn extends(&self, previous: &WalletPolicy) -> bool {
        self.network == previous.network
            && self.required == previous.required
            && self.cosigners.len() == previous.cosigners.len()
            && self
                .cosigners
                .iter()
                .zip(&previous.cosigners)
                .all(|(current, earlier)| {
                    current.id == earlier.id
                        && earlier.keys().all(|(i, key)| current.key(i) == Some(key))
                })
    }

    /// Checks the keys of the cosigners of a wallet's seed, as ZIP 48 requires before the
    /// wallet accepts a policy or an update.
    ///
    /// - Preconditions:
    ///   - `derive_key` returns the public key that the seed of `seed_fingerprint` has at
    ///     the origin that `derive_key` receives.
    ///   - If `previous` is given, the wallet accepted `previous` after this method returned
    ///     `Ok` for it, with the same seed and network. This method does not check the keys
    ///     of `previous` again, so a `previous` that the wallet did not check lets wrong
    ///     keys pass.
    /// - Inputs: `seed_fingerprint` is the fingerprint of the wallet's seed.
    ///   `network` is the wallet's network. Origins passed to `derive_key` retain this
    ///   network even when a Regtest wallet checks a Testnet policy.
    ///   `previous` is the previously accepted policy for an update, or `None`
    ///   for initial validation. `derive_key`
    ///   derives a public key of the seed: a wallet with a [`SeedSigner`] passes a call
    ///   of [`SeedSigner::public_key`], and a wallet whose seed is in a hardware signer
    ///   passes a function that asks that signer.
    /// - Outputs: the identities of the cosigners of the seed, in the order of the policy,
    ///   if each new contribution for this seed matches the derived key. This includes
    ///   children that still lack other cosigners' contributions. The errors are:
    ///   - [`OwnKeyError::WrongPolicyNetwork`] if the wallet and policy have different
    ///     coin types;
    ///   - [`OwnKeyError::NotAnUpdate`] if `previous` is given and this policy does not
    ///     [extend](Self::extends) it;
    ///   - [`OwnKeyError::NotACosigner`] if no cosigner of this policy has the fingerprint
    ///     `seed_fingerprint`;
    ///   - [`OwnKeyError::Derivation`] with the error of `derive_key`, if `derive_key`
    ///     fails;
    ///   - [`OwnKeyError::KeyMismatch`] if a derived key differs from the policy's key.
    /// - Side effects: one call of `derive_key` for each key that the method checks.
    #[cfg_attr(
        feature = "pq-transparent",
        doc = "",
        doc = "[`SeedSigner`]: super::SeedSigner",
        doc = "[`SeedSigner::public_key`]: super::SeedSigner::public_key"
    )]
    #[cfg_attr(
        not(feature = "pq-transparent"),
        doc = "",
        doc = "[`SeedSigner`]: super",
        doc = "[`SeedSigner::public_key`]: super"
    )]
    pub fn check_own_keys<E>(
        &self,
        seed_fingerprint: &SeedFingerprint,
        network: NetworkType,
        previous: Option<&WalletPolicy>,
        mut derive_key: impl FnMut(&KeyOrigin) -> Result<PublicKey, E>,
    ) -> Result<Vec<CosignerId>, OwnKeyError<E>> {
        if network.coin_type() != self.network.coin_type() {
            return Err(OwnKeyError::WrongPolicyNetwork);
        }
        if previous.is_some_and(|previous| !self.extends(previous)) {
            return Err(OwnKeyError::NotAnUpdate);
        }
        let own = self
            .cosigners
            .iter()
            .filter(|cosigner| cosigner.id.seed_fingerprint == *seed_fingerprint)
            .collect::<Vec<_>>();
        if own.is_empty() {
            return Err(OwnKeyError::NotACosigner);
        }
        for cosigner in &own {
            let earlier = previous.and_then(|policy| policy.cosigner(&cosigner.id));
            for (key_index, key) in cosigner.keys() {
                if earlier.is_some_and(|c| c.key(key_index).is_some()) {
                    continue;
                }
                let origin = cosigner.id.origin(network, key_index);
                let derived = derive_key(&origin).map_err(OwnKeyError::Derivation)?;
                if *key != derived {
                    return Err(OwnKeyError::KeyMismatch {
                        cosigner: cosigner.id,
                        index: key_index,
                    });
                }
            }
        }
        Ok(own.into_iter().map(|cosigner| cosigner.id).collect())
    }
}

/// An error in building a [`KeyBatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyBatchError {
    /// The batch would cover a key index of 2<sup>31</sup> or more.
    IndexOverflow,
}

impl fmt::Display for KeyBatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOverflow => f.write_str("a key batch reaches key index 2^31"),
        }
    }
}

impl core::error::Error for KeyBatchError {}

/// An error in building or updating a [`WalletPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// Two positions use the same cosigner metadata.
    DuplicateCosigner(CosignerId),
    /// The contribution at a position differs from one previously supplied.
    ConflictingKey {
        /// The cosigner that supplied the keys.
        cosigner: CosignerId,
        /// The child at which the contributions differ.
        index: PqKeyIndex,
    },
    /// A public key occurs twice.
    DuplicateKey(PublicKey),
    /// The number of cosigners is outside [`MIN_COSIGNERS`] through [`MAX_COSIGNERS`].
    CosignerCount(usize),
    /// The threshold is 0, or more than the number of cosigners.
    Threshold {
        /// The threshold.
        required: u8,
        /// The number of cosigners.
        cosigners: usize,
    },
    /// An update has a batch of a cosigner that the policy does not have.
    UnknownCosigner(CosignerId),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateCosigner(_) => f.write_str("the policy repeats a cosigner"),
            Self::ConflictingKey { index, .. } => write!(
                f,
                "conflicting public keys for one cosigner at child {}",
                index.to_u32()
            ),
            Self::DuplicateKey(_) => f.write_str("a public key occurs twice in the policy"),
            Self::CosignerCount(count) => write!(
                f,
                "a policy has {MIN_COSIGNERS} to {MAX_COSIGNERS} cosigners, not {count}"
            ),
            Self::Threshold {
                required,
                cosigners,
            } => write!(
                f,
                "a threshold of {required} is not from 1 to the {cosigners} cosigners"
            ),
            Self::UnknownCosigner(_) => {
                f.write_str("an update has a key batch of a cosigner that the policy lacks")
            }
        }
    }
}

impl core::error::Error for PolicyError {}

/// An error of [`WalletPolicy::check_own_keys`], whose key derivation fails with `E`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnKeyError<E> {
    /// The policy and the wallet use different ZIP 48 networks.
    WrongPolicyNetwork,
    /// The policy is not an update of the policy that the wallet accepted before.
    NotAnUpdate,
    /// No cosigner of the policy has the fingerprint of the wallet's seed.
    NotACosigner,
    /// The derivation of a key of the wallet's cosigner failed.
    Derivation(E),
    /// The key that the seed derives differs from the policy's key.
    KeyMismatch {
        /// The cosigner whose key differs.
        cosigner: CosignerId,
        /// The key index at which the key differs.
        index: PqKeyIndex,
    },
}

impl<E: fmt::Display> fmt::Display for OwnKeyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPolicyNetwork => f.write_str("the policy belongs to another network"),
            Self::NotAnUpdate => {
                f.write_str("the policy is not an update of the policy accepted before")
            }
            Self::NotACosigner => f.write_str("no cosigner of the policy uses this seed"),
            Self::Derivation(e) => write!(f, "cannot derive an own key: {e}"),
            Self::KeyMismatch { index, .. } => write!(
                f,
                "the policy's key at key index {} is not the key that this seed derives",
                index.to_u32()
            ),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for OwnKeyError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Derivation(e) => Some(e),
            Self::WrongPolicyNetwork
            | Self::NotAnUpdate
            | Self::NotACosigner
            | Self::KeyMismatch { .. } => None,
        }
    }
}

/// Strategies for key batches and policies.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use alloc::vec::Vec;
    use core::ops::RangeInclusive;

    use nonempty::NonEmpty;
    use proptest::{collection, prelude::*};
    use transparent::bundle::pq::{
        PqKeyIndex,
        bonsai::{KeyMode, PUBLIC_KEY_BYTES, PublicKey},
    };
    use zip32::{AccountId, fingerprint::SeedFingerprint};

    use super::{CosignerId, KeyBatch, MAX_COSIGNERS, MIN_COSIGNERS, NetworkType, WalletPolicy};

    /// The longest key list that [`arb_wallet_policy`] generates. A short list keeps
    /// each case cheap; the rules of a policy do not depend on the length.
    pub const MAX_GENERATED_KEYS: usize = 6;

    /// Generates the identity of a cosigner: an arbitrary seed fingerprint, account and
    /// key mode.
    pub fn arb_cosigner_id() -> impl Strategy<Value = CosignerId> {
        (
            any::<[u8; 32]>(),
            any::<u32>().prop_filter_map("a ZIP 32 account", |a| AccountId::try_from(a).ok()),
            prop_oneof![Just(KeyMode::Regular), Just(KeyMode::HighVolume)],
        )
            .prop_map(|(fingerprint, account, mode)| {
                CosignerId::new(SeedFingerprint::from_bytes(fingerprint), account, mode)
            })
    }

    /// The key lists of the cosigners of a policy, in the order of the policy: each
    /// cosigner, with its keys from key index 0.
    pub type KeyLists = Vec<(CosignerId, Vec<PublicKey>)>;

    /// Generates the key lists of a policy: from `cosigners` cosigners with distinct
    /// identities, each with a list of `list_len` keys. No key occurs twice.
    pub fn arb_key_lists(
        cosigners: RangeInclusive<usize>,
        list_len: RangeInclusive<usize>,
    ) -> impl Strategy<Value = KeyLists> {
        cosigners
            .prop_flat_map(move |count| {
                (
                    collection::vec(arb_cosigner_id(), count),
                    collection::vec(list_len.clone(), count),
                )
            })
            .prop_filter("cosigner identities are distinct", |(ids, _)| {
                ids.iter()
                    .enumerate()
                    .all(|(position, id)| !ids[..position].contains(id))
            })
            .prop_flat_map(|(ids, lens)| {
                let total = lens.iter().sum::<usize>();
                let keys = collection::btree_set(any::<[u8; PUBLIC_KEY_BYTES]>(), total)
                    .prop_map(|keys| keys.into_iter().collect::<Vec<_>>())
                    .prop_shuffle();
                (Just(ids), Just(lens), keys)
            })
            .prop_map(|(ids, lens, keys)| {
                let mut remaining = keys.into_iter().map(PublicKey::from_array);
                ids.into_iter()
                    .zip(lens)
                    .map(|(id, len)| (id, remaining.by_ref().take(len).collect()))
                    .collect()
            })
    }

    /// Returns the batch of `keys` of `cosigner`, from the key index `start`.
    ///
    /// Preconditions: `keys` is not empty, and its key indices are below 2<sup>31</sup>.
    pub fn key_batch(cosigner: CosignerId, start: usize, keys: &[PublicKey]) -> KeyBatch {
        let start = u32::try_from(start)
            .ok()
            .and_then(PqKeyIndex::from_u32)
            .expect("the start of a generated batch is a key index");
        let keys = NonEmpty::from_slice(keys).expect("a generated batch has a key");
        KeyBatch::new(cosigner, start, keys).expect("a generated batch is below 2^31")
    }

    /// Generates a Testnet policy with [`MIN_COSIGNERS`] to [`MAX_COSIGNERS`] cosigners, each
    /// with 1 to [`MAX_GENERATED_KEYS`] keys, and a threshold from 1 to the number of
    /// cosigners. Each key list arrives in one batch, or in two.
    pub fn arb_wallet_policy() -> impl Strategy<Value = WalletPolicy> {
        arb_key_lists(MIN_COSIGNERS..=MAX_COSIGNERS, 1..=MAX_GENERATED_KEYS)
            .prop_flat_map(|lists| {
                let cosigners = u8::try_from(lists.len()).expect("at most 20 cosigners");
                let splits = collection::vec(any::<bool>(), lists.len());
                (Just(lists), 1..=cosigners, splits)
            })
            .prop_map(|(lists, required, splits)| {
                let (first, second): (Vec<_>, Vec<_>) = lists
                    .iter()
                    .zip(splits)
                    .map(|((id, keys), split)| {
                        let cut = if split && keys.len() > 1 {
                            keys.len() / 2
                        } else {
                            keys.len()
                        };
                        let rest = (cut < keys.len()).then(|| key_batch(*id, cut, &keys[cut..]));
                        (key_batch(*id, 0, &keys[..cut]), rest)
                    })
                    .unzip();
                let batches = first
                    .into_iter()
                    .chain(second.into_iter().flatten())
                    .collect::<Vec<_>>();
                let ids = lists.iter().map(|(id, _)| *id).collect::<Vec<_>>();
                WalletPolicy::new(NetworkType::Test, required, &ids)
                    .and_then(|policy| policy.extend(&batches))
                    .expect("generated batches are valid")
            })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use nonempty::NonEmpty;
    use proptest::{collection, prelude::*};
    use transparent::bundle::pq::{
        PqKeyIndex, SpendBody,
        bonsai::{KeyMode, PUBLIC_KEY_BYTES, PublicKey},
    };

    use zcash_protocol::consensus::NetworkType;
    use zip32::{AccountId, fingerprint::SeedFingerprint};

    use super::{
        CosignerId, KeyBatch, KeyBatchError, MAX_COSIGNERS, MIN_COSIGNERS, PolicyError,
        WalletPolicy, spend_body_receiver,
        testing::{
            KeyLists, MAX_GENERATED_KEYS, arb_cosigner_id, arb_key_lists, arb_wallet_policy,
            key_batch,
        },
    };

    // Fixtures with exactly one initial batch per cosigner, in policy order.
    fn from_batches(required: u8, batches: &[KeyBatch]) -> Result<WalletPolicy, PolicyError> {
        let ids = batches.iter().map(|b| *b.cosigner()).collect::<Vec<_>>();
        WalletPolicy::new(NetworkType::Test, required, &ids)?.extend(batches)
    }

    // Ordered origins from the ZIP 48 Testnet policy identifier example.
    fn example_ids() -> [CosignerId; 2] {
        let account = AccountId::try_from(3).unwrap();
        [
            CosignerId::new(
                SeedFingerprint::from_bytes([7; 32]),
                account,
                KeyMode::Regular,
            ),
            CosignerId::new(
                SeedFingerprint::from_bytes([6; 32]),
                account,
                KeyMode::HighVolume,
            ),
        ]
    }

    #[test]
    fn testnet_policy_identifier_and_commitment() {
        let ids = example_ids();
        let policy = WalletPolicy::new(NetworkType::Test, 1, &ids).unwrap();
        assert_eq!(policy.address_indices().next(), None);
        assert_eq!(
            hex::encode(policy.identifier().as_bytes()),
            "7ce6fa5db1c6b54ef9df056002ffdd33cc351947905100da1e05af74e7dbec38"
        );
        let regtest = WalletPolicy::new(NetworkType::Regtest, 1, &ids).unwrap();
        assert_eq!(policy, regtest);
        for changed in [
            WalletPolicy::new(NetworkType::Main, 1, &ids).unwrap(),
            WalletPolicy::new(NetworkType::Test, 2, &ids).unwrap(),
            WalletPolicy::new(NetworkType::Test, 1, &[ids[1], ids[0]]).unwrap(),
        ] {
            assert_ne!(policy.identifier(), changed.identifier());
            assert!(!changed.extends(&policy));
        }
        assert_eq!(
            WalletPolicy::new(NetworkType::Test, 1, &[ids[0]; 2]),
            Err(PolicyError::DuplicateCosigner(ids[0]))
        );
        let key = |x| PublicKey::from_array([x; PUBLIC_KEY_BYTES]);
        let with_keys = policy
            .extend(&[
                key_batch(ids[1], 0, &[key(1)]),
                key_batch(ids[0], 0, &[key(3), key(2)]),
            ])
            .unwrap();
        assert_eq!(policy.identifier(), with_keys.identifier());
        assert_eq!(
            hex::encode(with_keys.commitment(PqKeyIndex::ZERO).unwrap().as_bytes()),
            "c28458ae25ccf2396aa9561e4c9d90a14944ada2d964ce761f5497c51c144a60"
        );
        let other = policy
            .extend(&[
                key_batch(ids[0], 0, &[key(4)]),
                key_batch(ids[1], 0, &[key(1)]),
            ])
            .unwrap();
        assert_eq!(with_keys.identifier(), other.identifier());
        assert_ne!(
            with_keys.commitment(PqKeyIndex::ZERO),
            other.commitment(PqKeyIndex::ZERO)
        );
        assert!(!other.extends(&with_keys));
    }

    #[test]
    fn disjoint_children_and_overlapping_updates() {
        let ids = example_ids();
        let key = |x| PublicKey::from_array([x; PUBLIC_KEY_BYTES]);
        let max = PqKeyIndex::MAX;
        let last = |id, x| KeyBatch::new(id, max, NonEmpty::new(key(x))).unwrap();
        let policy = WalletPolicy::new(NetworkType::Test, 1, &ids).unwrap();
        let partial = policy
            .extend(&[
                last(ids[0], 1),
                last(ids[1], 2),
                key_batch(ids[0], 9, &[key(4), key(6)]),
            ])
            .unwrap();
        assert_eq!(partial.address_indices().collect::<Vec<_>>(), [max]);
        let update = [
            key_batch(ids[1], 9, &[key(5)]),
            key_batch(ids[0], 8, &[key(3), key(4)]),
        ];
        let complete = partial.extend(&update).unwrap();
        assert!(complete.extends(&partial));
        assert_eq!(
            complete.address_indices().collect::<Vec<_>>(),
            [key_index(9), max]
        );
        assert_eq!(
            hex::encode(complete.commitment(key_index(9)).unwrap().as_bytes()),
            "87a47f165b3028c1134f11ecf67c3746c32abfd2608f4e52f89f9ac7b164dd7a"
        );
        assert_eq!(complete.extend(&update).unwrap(), complete);
        let mut checked = Vec::new();
        complete
            .check_own_keys(
                ids[0].seed_fingerprint(),
                NetworkType::Test,
                Some(&partial),
                |origin| {
                    checked.push(origin.index());
                    Ok::<_, ()>(key(3))
                },
            )
            .unwrap();
        assert_eq!(checked, [key_index(8)]);
        let wrong = complete.check_own_keys(
            ids[0].seed_fingerprint(),
            NetworkType::Test,
            Some(&partial),
            |_| Ok::<_, ()>(key(7)),
        );
        assert_eq!(
            wrong,
            Err(super::OwnKeyError::KeyMismatch {
                cosigner: ids[0],
                index: key_index(8),
            })
        );
        let conflict = key_batch(ids[0], 9, &[key(7)]);
        assert_eq!(
            partial.extend(&[update[0].clone(), conflict]),
            Err(PolicyError::ConflictingKey {
                cosigner: ids[0],
                index: key_index(9)
            })
        );
        assert!(partial.commitment(key_index(9)).is_none());
        assert_eq!(
            partial.extend(&[key_batch(ids[1], 6, &[key(6)])]),
            Err(PolicyError::DuplicateKey(key(6)))
        );
    }

    /// The key lists of a policy, the length of the start of each list that an initial
    /// policy holds, and a threshold. The rest of each list is an update.
    fn arb_policy_and_update() -> impl Strategy<Value = (KeyLists, Vec<usize>, u8)> {
        arb_key_lists(MIN_COSIGNERS..=MAX_COSIGNERS, 1..=MAX_GENERATED_KEYS).prop_flat_map(
            |lists| {
                let cuts = lists
                    .iter()
                    .map(|(_, keys)| 1..=keys.len())
                    .collect::<Vec<_>>();
                let cosigners = u8::try_from(lists.len()).expect("at most 20 cosigners");
                (Just(lists), cuts, 1..=cosigners)
            },
        )
    }

    /// Returns the initial policy of the starts of `lists`, and the batches of the update
    /// that holds the rest of each list.
    fn split_policy(
        lists: &KeyLists,
        cuts: &[usize],
        required: u8,
    ) -> (WalletPolicy, Vec<KeyBatch>) {
        let initial = lists
            .iter()
            .zip(cuts)
            .map(|((id, keys), cut)| key_batch(*id, 0, &keys[..*cut]))
            .collect::<Vec<_>>();
        let update = lists
            .iter()
            .zip(cuts)
            .filter(|((_, keys), cut)| **cut < keys.len())
            .map(|((id, keys), cut)| key_batch(*id, *cut, &keys[*cut..]))
            .collect::<Vec<_>>();
        let policy = from_batches(required, &initial).unwrap();
        (policy, update)
    }

    fn key_index(index: u32) -> PqKeyIndex {
        PqKeyIndex::from_u32(index).unwrap()
    }

    proptest! {
        #[test]
        fn own_keys_reject_the_wrong_network_before_derivation(policy in arb_wallet_policy()) {
            let fingerprint = policy.cosigners()[0].id().seed_fingerprint();
            let result = policy.check_own_keys::<()>(fingerprint, NetworkType::Main, None, |_| {
                panic!("a network mismatch must not invoke the signer")
            });

            prop_assert_eq!(result, Err(super::OwnKeyError::WrongPolicyNetwork));
        }

        #[test]
        fn regtest_signer_can_look_up_keys_by_origin(policy in arb_wallet_policy()) {
            let fingerprint = policy.cosigners()[0].id().seed_fingerprint();
            let network = NetworkType::Regtest;
            let mut records = policy.cosigners().iter()
                .filter(|c| c.id().seed_fingerprint() == fingerprint)
                .flat_map(|c| c.keys().map(move |(index, key)| (c.id().origin(network, index), key)));

            let result = policy.check_own_keys(fingerprint, network, None, |origin| {
                records.next().filter(|(expected, _)| expected == origin)
                    .map(|(_, key)| *key).ok_or(())
            });

            prop_assert!(result.is_ok());
            prop_assert!(records.next().is_none());
        }

        #[test]
        fn an_update_keeps_every_address_that_the_policy_defines(
            (lists, cuts, required) in arb_policy_and_update(),
        ) {
            let (policy, update) = split_policy(&lists, &cuts, required);

            let updated = policy.extend(&update).unwrap();

            prop_assert!(updated.extends(&policy));
            for index in policy.address_indices() {
                prop_assert_eq!(updated.threshold_body(index), policy.threshold_body(index));
            }
            let all = lists
                .iter()
                .map(|(id, keys)| key_batch(*id, 0, keys))
                .collect::<Vec<_>>();
            prop_assert_eq!(updated, from_batches(required, &all).unwrap());
        }

        #[test]
        fn the_batches_of_an_update_apply_in_any_order(
            (lists, cuts, required) in arb_policy_and_update(),
        ) {
            let (policy, update) = split_policy(&lists, &cuts, required);
            let reversed = update.iter().rev().cloned().collect::<Vec<_>>();

            let in_order = policy.extend(&update);
            let in_reverse = policy.extend(&reversed);

            prop_assert_eq!(in_order, in_reverse);
        }

        #[test]
        fn each_address_holds_the_key_of_each_cosigner_at_its_index(
            policy in arb_wallet_policy(),
        ) {
            let exp_count = policy
                .cosigners()
                .iter()
                .map(|cosigner| cosigner.keys().len())
                .min()
                .unwrap();

            let count = u32::try_from(policy.address_indices().count()).unwrap();

            prop_assert_eq!(usize::try_from(count).unwrap(), exp_count);
            prop_assert_eq!(policy.threshold_body(key_index(count)), None);
            prop_assert_eq!(policy.commitment(key_index(count)), None);
            prop_assert_eq!(policy.receiver(key_index(count)), None);
            for index in 0..count {
                let body = policy.threshold_body(key_index(index)).unwrap();
                prop_assert_eq!(policy.commitment(key_index(index)), Some(body.commitment()));
                let exp_receiver = spend_body_receiver(&SpendBody::Threshold(body.clone()));
                prop_assert_eq!(policy.receiver(key_index(index)), Some(exp_receiver));
                prop_assert_eq!(body.required(), policy.required());
                prop_assert!(body.has_sorted_keys());
                let mut exp_keys = policy
                    .cosigners()
                    .iter()
                    .map(|cosigner| *cosigner.key(key_index(index)).unwrap())
                    .collect::<Vec<_>>();
                exp_keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                prop_assert_eq!(body.keys(), &exp_keys[..]);
            }
        }

        #[test]
        fn a_policy_whose_addresses_have_gaps_exports_the_first_range_of_addresses(
            (lists, required) in arb_key_lists(MIN_COSIGNERS..=MAX_COSIGNERS, 1..=MAX_GENERATED_KEYS)
                .prop_flat_map(|lists| {
                    let cosigners = u8::try_from(lists.len()).unwrap();
                    (Just(lists), 1..=cosigners)
                }),
            start in 0..MAX_GENERATED_KEYS,
            gap in 1..MAX_GENERATED_KEYS,
        ) {
            let ids = lists.iter().map(|(id, _)| *id).collect::<Vec<_>>();
            let shortest = lists.iter().map(|(_, keys)| keys.len()).min().unwrap();
            let empty = WalletPolicy::new(NetworkType::Test, required, &ids).unwrap();
            for first_len in 1..=shortest {
                // Each cosigner has two ranges of keys, with `gap` children between them.
                let second_start = start + first_len + gap;
                let batches = lists
                    .iter()
                    .flat_map(|(id, keys)| {
                        let (first, second) = keys[..shortest].split_at(first_len);
                        let first = key_batch(*id, start, first);
                        let second = (!second.is_empty())
                            .then(|| key_batch(*id, second_start, second));
                        [Some(first)].into_iter().chain([second]).flatten()
                    })
                    .collect::<Vec<_>>();
                let policy = empty.extend(&batches).unwrap();
                let exp_start = key_index(u32::try_from(start).unwrap());
                let exp_end = key_index(u32::try_from(start + first_len - 1).unwrap());

                let range = policy.first_address_range().unwrap();
                let export = policy.export_range(range.clone(), |_| false).unwrap();

                prop_assert_eq!(range, exp_start..=exp_end);
                prop_assert_eq!(export.address_count(), first_len);
            }
            prop_assert_eq!(empty.first_address_range(), None);
        }

        #[test]
        fn a_lookup_finds_each_cosigner_and_each_of_its_keys(
            policy in arb_wallet_policy(),
            stranger in arb_cosigner_id(),
        ) {
            prop_assume!(policy.cosigners().iter().all(|cosigner| *cosigner.id() != stranger));

            let missing = policy.cosigner(&stranger);

            prop_assert_eq!(missing, None);
            for exp_cosigner in policy.cosigners() {
                prop_assert_eq!(policy.cosigner(exp_cosigner.id()), Some(exp_cosigner));
                for (index, exp_key) in exp_cosigner.keys() {
                    prop_assert_eq!(exp_cosigner.key(index), Some(exp_key));
                }
                let past = key_index(u32::try_from(exp_cosigner.keys().len()).unwrap());
                prop_assert_eq!(exp_cosigner.key(past), None);
            }
        }

        #[test]
        fn imports_in_reverse_order_preserve_policy_order(
            (lists, cuts, required) in arb_policy_and_update(),
        ) {
            let (initial, mut later) = split_policy(&lists, &cuts, required);
            let expected = initial.extend(&later).unwrap();
            let ids = lists.iter().map(|(id, _)| *id).collect::<Vec<_>>();
            let empty = WalletPolicy::new(NetworkType::Test, required, &ids).unwrap();
            later.reverse();
            let suffixes = empty.extend(&later).unwrap();
            let full = lists.iter().rev()
                .map(|(id, keys)| key_batch(*id, 0, keys))
                .collect::<Vec<_>>();

            let result = suffixes.extend(&full).unwrap();

            prop_assert_eq!(result, expected);
        }

        #[test]
        fn an_update_with_a_key_of_the_policy_is_refused(policy in arb_wallet_policy()) {
            let first = policy.cosigners()[0].clone();
            let reused = *policy.cosigners()[1].key(PqKeyIndex::ZERO).unwrap();
            let batch = key_batch(*first.id(), first.keys().len(), &[reused]);

            let result = policy.extend(&[batch]);

            prop_assert_eq!(result, Err(PolicyError::DuplicateKey(reused)));
        }

        #[test]
        fn an_update_from_an_unknown_cosigner_is_refused(
            policy in arb_wallet_policy(),
            stranger in arb_cosigner_id(),
            key in any::<[u8; PUBLIC_KEY_BYTES]>(),
        ) {
            prop_assume!(policy.cosigners().iter().all(|cosigner| *cosigner.id() != stranger));
            let batch = key_batch(stranger, 0, &[PublicKey::from_array(key)]);

            let result = policy.extend(&[batch]);

            prop_assert_eq!(result, Err(PolicyError::UnknownCosigner(stranger)));
        }

        #[test]
        fn a_cosigner_with_another_key_mode_is_another_cosigner(
            policy in arb_wallet_policy(),
            key in any::<[u8; PUBLIC_KEY_BYTES]>(),
        ) {
            let id = *policy.cosigners()[0].id();
            let other_mode = match id.mode() {
                KeyMode::Regular => KeyMode::HighVolume,
                KeyMode::HighVolume => KeyMode::Regular,
            };
            let other = CosignerId::new(*id.seed_fingerprint(), id.account(), other_mode);
            let batch = key_batch(other, 0, &[PublicKey::from_array(key)]);

            let result = policy.extend(&[batch]);

            prop_assert_eq!(result, Err(PolicyError::UnknownCosigner(other)));
        }

        #[test]
        fn a_policy_has_from_two_to_twenty_cosigners(
            lists in arb_key_lists(1..=2 * MAX_COSIGNERS, 1..=1),
        ) {
            let batches = lists
                .iter()
                .map(|(id, keys)| key_batch(*id, 0, keys))
                .collect::<Vec<_>>();
            let exp_count = lists.len();

            let result = from_batches(1, &batches);

            if (MIN_COSIGNERS..=MAX_COSIGNERS).contains(&lists.len()) {
                prop_assert!(result.is_ok());
            } else {
                prop_assert_eq!(result, Err(PolicyError::CosignerCount(exp_count)));
            }
        }

        #[test]
        fn a_threshold_is_from_one_to_the_number_of_cosigners(
            lists in arb_key_lists(MIN_COSIGNERS..=MAX_COSIGNERS, 1..=1),
            required in any::<u8>(),
        ) {
            let batches = lists
                .iter()
                .map(|(id, keys)| key_batch(*id, 0, keys))
                .collect::<Vec<_>>();

            let result = from_batches(required, &batches);

            if required >= 1 && usize::from(required) <= lists.len() {
                prop_assert!(result.is_ok());
            } else {
                prop_assert_eq!(
                    result,
                    Err(PolicyError::Threshold { required, cosigners: lists.len() })
                );
            }
        }

        #[test]
        fn a_key_twice_in_one_list_is_refused(
            lists in arb_key_lists(MIN_COSIGNERS..=MIN_COSIGNERS, 1..=1),
        ) {
            let (id, keys) = &lists[0];
            let doubled = [keys[0], keys[0]];
            let batches = [key_batch(*id, 0, &doubled), key_batch(lists[1].0, 0, &lists[1].1)];

            let result = from_batches(1, &batches);

            prop_assert_eq!(result, Err(PolicyError::DuplicateKey(keys[0])));
        }

        #[test]
        fn a_key_in_two_lists_is_refused_also_above_the_shortest_list(
            lists in arb_key_lists(MIN_COSIGNERS..=MIN_COSIGNERS, 1..=MAX_GENERATED_KEYS),
            kept in 0..=MAX_GENERATED_KEYS,
        ) {
            // The first list has one key, so the policy defines an address only at index 0.
            // The second list holds `kept` of its keys, and then the key of the first list.
            // With `kept` above 0, the duplicate sits at a key index without an address.
            let (first_id, first_keys) = &lists[0];
            let (second_id, second_keys) = &lists[1];
            let reused = first_keys[0];
            let second = second_keys
                .iter()
                .take(kept)
                .copied()
                .chain([reused])
                .collect::<Vec<_>>();
            let batches = [key_batch(*first_id, 0, &[reused]), key_batch(*second_id, 0, &second)];

            let result = from_batches(1, &batches);

            prop_assert_eq!(result, Err(PolicyError::DuplicateKey(reused)));
        }

        #[test]
        fn a_changed_policy_does_not_extend_the_previous_one(
            policy in arb_wallet_policy(),
            key in any::<[u8; PUBLIC_KEY_BYTES]>(),
            change in 0..3usize,
        ) {
            let mut cosigners = policy.cosigners().to_vec();
            match change {
                // Two cosigners swap places.
                0 => cosigners.swap(0, 1),
                // A key changes.
                1 => { cosigners[0].keys.insert(PqKeyIndex::ZERO, PublicKey::from_array(key)); },
                // A key list becomes shorter.
                _ => {
                    cosigners[0].keys.pop_last();
                }
            }
            let original = policy.cosigners()[0].key(PqKeyIndex::ZERO);
            prop_assume!(change != 1 || cosigners[0].key(PqKeyIndex::ZERO) != original);
            let changed = WalletPolicy {
                network: policy.network(),
                required: policy.required(),
                cosigners,
            };

            let extends = changed.extends(&policy);

            prop_assert!(!extends);
        }

        #[test]
        fn a_batch_past_the_last_key_index_is_refused(
            id in arb_cosigner_id(),
            keys in collection::vec(any::<[u8; PUBLIC_KEY_BYTES]>(), 1..=3),
        ) {
            let keys = NonEmpty::from_vec(keys.into_iter().map(PublicKey::from_array).collect())
                .unwrap();

            let result = KeyBatch::new(id, PqKeyIndex::MAX, keys.clone());

            if keys.len() == 1 {
                prop_assert!(result.is_ok());
            } else {
                prop_assert_eq!(result, Err(KeyBatchError::IndexOverflow));
            }
        }
    }

    #[cfg(feature = "pq-transparent")]
    mod own_keys {
        use alloc::vec::Vec;

        use secrecy::SecretVec;
        use transparent::bundle::pq::{
            PqKeyIndex, Scheme,
            bonsai::{KeyMode, PUBLIC_KEY_BYTES, PublicKey},
        };
        use zcash_protocol::consensus::NetworkType;
        use zip32::{AccountId, fingerprint::SeedFingerprint};

        use super::super::{CosignerId, OwnKeyError, WalletPolicy};
        use super::{from_batches, key_batch, key_index};
        use crate::keys::zip273::{DerivationError, KeyOrigin, SeedSigner};

        /// The seed of the wallet under test.
        const OWN_SEED: [u8; 32] = [7; 32];
        /// The seed of another cosigner.
        const OTHER_SEED: [u8; 32] = [9; 32];
        /// The number of key indices at which the tests derive keys: two are enough for an
        /// initial policy and an update.
        const KEY_COUNT: u32 = 2;

        fn signer(seed: [u8; 32]) -> SeedSigner {
            SeedSigner::new(SecretVec::new(seed.to_vec())).unwrap()
        }

        /// The identity of the cosigner of `seed` with the account 0 and the key mode `mode`.
        fn id_with_mode(seed: [u8; 32], mode: KeyMode) -> CosignerId {
            CosignerId::new(
                SeedFingerprint::from_seed(&seed).unwrap(),
                AccountId::ZERO,
                mode,
            )
        }

        /// The identity of the cosigner of `seed` with the account 0 and regular keys.
        fn id(seed: [u8; 32]) -> CosignerId {
            id_with_mode(seed, KeyMode::Regular)
        }

        /// The keys that `seed` derives for its cosigner with the key mode `mode`, at the
        /// key indices below `KEY_COUNT`.
        fn derived_keys_with_mode(seed: [u8; 32], mode: KeyMode) -> Vec<PublicKey> {
            (0..KEY_COUNT)
                .map(|index| {
                    let origin = KeyOrigin::zip48_threshold(
                        NetworkType::Test,
                        AccountId::ZERO,
                        key_index(index),
                        Scheme::BONSAI,
                        mode,
                    );
                    signer(seed).public_key(&origin).unwrap()
                })
                .collect()
        }

        /// The keys that `seed` derives for its cosigner with regular keys, at the key
        /// indices below `KEY_COUNT`.
        fn derived_keys(seed: [u8; 32]) -> Vec<PublicKey> {
            derived_keys_with_mode(seed, KeyMode::Regular)
        }

        /// Checks the own keys of `policy` for the wallet of `seed`, with the keys that a
        /// signer of `seed` derives.
        fn check(
            policy: &WalletPolicy,
            seed: [u8; 32],
            previous: Option<&WalletPolicy>,
        ) -> Result<Vec<CosignerId>, OwnKeyError<DerivationError>> {
            let signer = signer(seed);
            policy.check_own_keys(
                &signer.seed_fingerprint(),
                NetworkType::Test,
                previous,
                |origin| signer.public_key(origin),
            )
        }

        /// The policy of the own and the other cosigner with the keys `own` and `other`.
        fn policy(own: &[PublicKey], other: &[PublicKey]) -> WalletPolicy {
            from_batches(
                1,
                &[
                    key_batch(id(OWN_SEED), 0, own),
                    key_batch(id(OTHER_SEED), 0, other),
                ],
            )
            .unwrap()
        }

        #[test]
        fn a_policy_with_the_derived_keys_passes() {
            let policy = policy(&derived_keys(OWN_SEED), &derived_keys(OTHER_SEED));

            let result = check(&policy, OWN_SEED, None);

            assert_eq!(result, Ok(vec![id(OWN_SEED)]));
        }

        #[test]
        fn a_policy_with_another_own_key_fails_at_its_index() {
            let mut own = derived_keys(OWN_SEED);
            own[1] = derived_keys(OTHER_SEED)[0];
            let other = [
                derived_keys(OTHER_SEED)[1],
                PublicKey::from_array([5; PUBLIC_KEY_BYTES]),
            ];
            let policy = policy(&own, &other);

            let result = check(&policy, OWN_SEED, None);

            assert_eq!(
                result,
                Err(OwnKeyError::KeyMismatch {
                    cosigner: id(OWN_SEED),
                    index: PqKeyIndex::from_u32(1).unwrap(),
                })
            );
        }

        #[test]
        fn a_wrong_own_key_above_the_shortest_list_fails() {
            let own = derived_keys(OWN_SEED);
            let other = derived_keys(OTHER_SEED);
            // The policy defines an address only at index 0, and the own key at index 1 is
            // wrong.
            let policy = policy(&[own[0], other[1]], &[other[0]]);

            let result = check(&policy, OWN_SEED, None);

            assert_eq!(
                result,
                Err(OwnKeyError::KeyMismatch {
                    cosigner: id(OWN_SEED),
                    index: key_index(1),
                })
            );
        }

        #[test]
        fn an_update_that_adds_only_own_keys_checks_them() {
            let own = derived_keys(OWN_SEED);
            let other = derived_keys(OTHER_SEED);
            let previous = policy(&own[..1], &other[..1]);
            let updated = previous
                .extend(&[key_batch(id(OWN_SEED), 1, &[other[1]])])
                .unwrap();

            let result = check(&updated, OWN_SEED, Some(&previous));

            assert_eq!(
                result,
                Err(OwnKeyError::KeyMismatch {
                    cosigner: id(OWN_SEED),
                    index: key_index(1),
                })
            );
        }

        #[test]
        fn an_update_checks_only_the_new_own_keys() {
            let own = derived_keys(OWN_SEED);
            let other = derived_keys(OTHER_SEED);
            // The previous policy has a wrong own key at index 0. This method does not check
            // the keys of `previous` again, so the update passes.
            let previous = policy(&[other[0]], &[own[0]]);
            let updated = previous
                .extend(&[
                    key_batch(id(OWN_SEED), 1, &own[1..]),
                    key_batch(id(OTHER_SEED), 1, &other[1..]),
                ])
                .unwrap();

            let result = check(&updated, OWN_SEED, Some(&previous));

            assert_eq!(result, Ok(vec![id(OWN_SEED)]));
        }

        #[test]
        fn a_policy_that_does_not_extend_the_previous_one_fails() {
            let own = derived_keys(OWN_SEED);
            let other = derived_keys(OTHER_SEED);
            let previous = policy(&own, &other);
            let changed = from_batches(
                2,
                &[
                    key_batch(id(OWN_SEED), 0, &own),
                    key_batch(id(OTHER_SEED), 0, &other),
                ],
            )
            .unwrap();

            let result = check(&changed, OWN_SEED, Some(&previous));

            assert_eq!(result, Err(OwnKeyError::NotAnUpdate));
        }

        #[test]
        fn a_seed_of_no_cosigner_fails() {
            let policy = policy(&derived_keys(OWN_SEED), &derived_keys(OTHER_SEED));

            let result = check(&policy, [3; 32], None);

            assert_eq!(result, Err(OwnKeyError::NotACosigner));
        }

        /// The policy of the own seed with two cosigners, one with regular keys and one
        /// with high-volume keys, and the other cosigner. The high-volume cosigner has the
        /// keys `high_volume`.
        fn two_seat_policy(high_volume: &[PublicKey]) -> WalletPolicy {
            from_batches(
                2,
                &[
                    key_batch(id(OWN_SEED), 0, &derived_keys(OWN_SEED)),
                    key_batch(id_with_mode(OWN_SEED, KeyMode::HighVolume), 0, high_volume),
                    key_batch(id(OTHER_SEED), 0, &derived_keys(OTHER_SEED)),
                ],
            )
            .unwrap()
        }

        #[test]
        fn a_seed_with_two_cosigners_returns_both() {
            let policy = two_seat_policy(&derived_keys_with_mode(OWN_SEED, KeyMode::HighVolume));
            let exp_own = vec![id(OWN_SEED), id_with_mode(OWN_SEED, KeyMode::HighVolume)];

            let result = check(&policy, OWN_SEED, None);

            assert_eq!(result, Ok(exp_own));
        }

        #[test]
        fn a_seed_with_two_cosigners_checks_the_keys_of_both() {
            let mut high_volume = derived_keys_with_mode(OWN_SEED, KeyMode::HighVolume);
            high_volume[1] = derived_keys_with_mode(OTHER_SEED, KeyMode::HighVolume)[1];
            let policy = two_seat_policy(&high_volume);

            let result = check(&policy, OWN_SEED, None);

            assert_eq!(
                result,
                Err(OwnKeyError::KeyMismatch {
                    cosigner: id_with_mode(OWN_SEED, KeyMode::HighVolume),
                    index: key_index(1),
                })
            );
        }
    }
}
