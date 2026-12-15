//! Key batches and wallet policies of post-quantum threshold wallets, as the draft Revision 1
//! of [ZIP 48] specifies them.
//!
//! Each cosigner of a threshold wallet exports its Bonsai public keys in [`KeyBatch`]es. A
//! [`PqWalletPolicy`] holds a threshold and the key list of each cosigner. The policy defines
//! an address at each key index at which every cosigner has a key. That address commits to
//! the [`ThresholdBody`] of the cosigners' keys at the index.
//!
//! ZIP 48 does not yet specify the byte encodings of batches and policies, or the hash with
//! which cosigners compare policies. This module defines neither.
//!
//! [ZIP 48]: https://zips.z.cash/zip-0048

use alloc::{collections::BTreeSet, vec::Vec};
use core::fmt;

use nonempty::NonEmpty;
use transparent::bundle::pq::{
    Commitment, PqKeyIndex, Scheme,
    bonsai::{KeyMode, PublicKey},
    threshold::{MAX_KEYS, MIN_KEYS, ThresholdBody},
};
use zcash_protocol::consensus::NetworkType;
use zip32::{AccountId, fingerprint::SeedFingerprint};

use super::PqKeyOrigin;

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
/// [`PqKeyOrigin::zip48_threshold`]`(network, account, i, Scheme::BONSAI, mode)` of its seed.
/// The script type of every key list is [`ZIP_48_PQ_SCRIPT_TYPE`], so it is no field.
///
/// [`PqKeyOrigin::zip48_threshold`]: super::PqKeyOrigin::zip48_threshold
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
        let last = u32::try_from(keys.len() - 1)
            .ok()
            .and_then(|offset| start.to_u32().checked_add(offset))
            .and_then(PqKeyIndex::from_u32);
        match last {
            Some(_) => Ok(Self {
                cosigner,
                start,
                keys,
            }),
            None => Err(KeyBatchError::IndexOverflow),
        }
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

/// One cosigner of a policy, with its key list from key index 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cosigner {
    id: CosignerId,
    keys: Vec<PublicKey>,
}

impl Cosigner {
    /// Returns the identity of the cosigner.
    pub fn id(&self) -> &CosignerId {
        &self.id
    }

    /// Returns the key list: key `i` is the cosigner's key at key index `i`.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    /// Returns the cosigner's key at key index `index`, or `None` if the cosigner has no
    /// key there yet.
    pub fn key(&self, index: PqKeyIndex) -> Option<&PublicKey> {
        usize::try_from(index.to_u32())
            .ok()
            .and_then(|position| self.keys.get(position))
    }
}

/// A PQ wallet policy of the draft Revision 1 of ZIP 48: a threshold and an ordered list of
/// cosigners, each with its key list.
///
/// Invariants:
/// - It has from [`MIN_COSIGNERS`] to [`MAX_COSIGNERS`] cosigners.
/// - The threshold is from 1 to the number of cosigners.
/// - No public key occurs twice, in one key list or across key lists, also at key indices
///   at which the policy defines no address yet.
///
/// The policy defines an address at key index `i` if every cosigner has a key at `i`, so
/// at each index below [`Self::address_count`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqWalletPolicy {
    required: u8,
    cosigners: Vec<Cosigner>,
}

impl PqWalletPolicy {
    /// Constructs the initial policy with the threshold `required` from `batches`.
    ///
    /// The cosigners are in the order of their first batch in `batches`. The batches of a
    /// cosigner must cover its key indices from 0 without a gap or an overlap: its first
    /// batch starts at 0, and each later batch starts after the last key before it.
    ///
    /// A cosigner is identified by its whole [`CosignerId`]. One seed can therefore hold
    /// several seats of a policy, as cosigners with different accounts or key modes.
    ///
    /// # Errors
    ///
    /// - [`PolicyError::BatchStart`] if a batch does not start at the first key index that
    ///   its cosigner has no key for yet.
    /// - [`PolicyError::DuplicateKey`] if a public key occurs twice.
    /// - [`PolicyError::CosignerCount`] if `batches` have fewer than [`MIN_COSIGNERS`] or
    ///   more than [`MAX_COSIGNERS`] cosigners.
    /// - [`PolicyError::Threshold`] if `required` is 0 or more than the number of cosigners.
    pub fn new(required: u8, batches: &[KeyBatch]) -> Result<Self, PolicyError> {
        let empty = Self {
            required,
            cosigners: Vec::new(),
        };
        let policy = empty.append(batches, NewCosigners::Admit)?;
        let cosigner_count = policy.cosigners.len();
        if !(MIN_COSIGNERS..=MAX_COSIGNERS).contains(&cosigner_count) {
            return Err(PolicyError::CosignerCount(cosigner_count));
        }
        if required == 0 || usize::from(required) > cosigner_count {
            return Err(PolicyError::Threshold {
                required,
                cosigners: cosigner_count,
            });
        }
        Ok(policy)
    }

    /// Returns the policy that this policy becomes after the update `batches`.
    ///
    /// An update only appends keys to key lists. Each batch belongs to a cosigner of this
    /// policy, and starts at the first key index that its cosigner has no key for yet. The
    /// threshold, the cosigners and their order, and every key of this policy stay as they
    /// are, so every address that this policy defines stays as it is.
    ///
    /// # Errors
    ///
    /// - [`PolicyError::UnknownCosigner`] if a batch belongs to no cosigner of this policy.
    /// - [`PolicyError::BatchStart`] if a batch does not start at the first key index that
    ///   its cosigner has no key for yet.
    /// - [`PolicyError::DuplicateKey`] if a key of `batches` occurs in this policy, or twice
    ///   in `batches`.
    pub fn extend(&self, batches: &[KeyBatch]) -> Result<Self, PolicyError> {
        self.clone().append(batches, NewCosigners::Refuse)
    }

    /// Appends each of `batches` to the key list of its cosigner, in order. `new_cosigners`
    /// says whether a batch of an unknown cosigner adds a cosigner.
    fn append(
        mut self,
        batches: &[KeyBatch],
        new_cosigners: NewCosigners,
    ) -> Result<Self, PolicyError> {
        let mut seen = self
            .cosigners
            .iter()
            .flat_map(|cosigner| cosigner.keys.iter().map(|key| *key.as_bytes()))
            .collect::<BTreeSet<_>>();
        for batch in batches {
            let position = match self.position_of(&batch.cosigner) {
                Some(position) => position,
                None => match new_cosigners {
                    // Refusing the first cosigner too many bounds the search for the
                    // cosigner of each later batch.
                    NewCosigners::Admit if self.cosigners.len() == MAX_COSIGNERS => {
                        return Err(PolicyError::CosignerCount(MAX_COSIGNERS + 1));
                    }
                    NewCosigners::Admit => {
                        self.cosigners.push(Cosigner {
                            id: batch.cosigner,
                            keys: Vec::new(),
                        });
                        self.cosigners.len() - 1
                    }
                    NewCosigners::Refuse => {
                        return Err(PolicyError::UnknownCosigner(batch.cosigner));
                    }
                },
            };
            let key_count = self.cosigners[position].keys.len();
            if usize::try_from(batch.start.to_u32()).ok() != Some(key_count) {
                return Err(PolicyError::BatchStart {
                    cosigner: batch.cosigner,
                    start: batch.start,
                    // `KeyBatch::new` keeps every key index below 2^31, so a key list
                    // holds at most 2^31 keys.
                    key_count: u32::try_from(key_count)
                        .expect("a key list holds at most 2^31 keys"),
                });
            }
            for key in batch.keys.iter() {
                if !seen.insert(*key.as_bytes()) {
                    return Err(PolicyError::DuplicateKey(*key));
                }
                self.cosigners[position].keys.push(*key);
            }
        }
        Ok(self)
    }

    /// Returns the position of `id` in the cosigners of this policy.
    fn position_of(&self, id: &CosignerId) -> Option<usize> {
        self.cosigners
            .iter()
            .position(|cosigner| cosigner.id == *id)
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

    /// Returns the number of addresses that the policy defines: the length of the shortest
    /// key list. The policy defines an address at each key index below this number.
    pub fn address_count(&self) -> u32 {
        let shortest = self
            .cosigners
            .iter()
            .map(|cosigner| cosigner.keys.len())
            .min()
            .unwrap_or(0);
        // `KeyBatch::new` keeps every key index below 2^31, so a key list holds at most 2^31
        // keys.
        u32::try_from(shortest).expect("a key list holds at most 2^31 keys")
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

    /// Returns whether `self` is the result of an update of `previous`: whether both have
    /// the same threshold and the same cosigners in the same order, and each key list of
    /// `previous` is the start of the matching key list of `self`.
    pub fn extends(&self, previous: &PqWalletPolicy) -> bool {
        self.required == previous.required
            && self.cosigners.len() == previous.cosigners.len()
            && self
                .cosigners
                .iter()
                .zip(&previous.cosigners)
                .all(|(current, earlier)| {
                    current.id == earlier.id && current.keys.starts_with(&earlier.keys)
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
    /// - Inputs: `seed_fingerprint` is the fingerprint of the wallet's seed. `network` is
    ///   the network of the policy. `previous` is the policy that the wallet accepted
    ///   before, if this policy is an update of it, and `None` otherwise. `derive_key`
    ///   derives a public key of the seed: a wallet with a [`SeedPqSigner`] passes a call
    ///   of [`SeedPqSigner::public_key`], and a wallet whose seed is in a hardware signer
    ///   passes a function that asks that signer.
    /// - Outputs: the identities of the cosigners of the seed, in the order of the policy,
    ///   if each of their keys that this policy has and `previous` does not equals the key
    ///   that `derive_key` returns for its origin. The check covers the keys at key indices
    ///   at which the policy defines no address yet. The errors are:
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
        doc = "[`SeedPqSigner`]: super::SeedPqSigner",
        doc = "[`SeedPqSigner::public_key`]: super::SeedPqSigner::public_key"
    )]
    #[cfg_attr(
        not(feature = "pq-transparent"),
        doc = "",
        doc = "[`SeedPqSigner`]: super",
        doc = "[`SeedPqSigner::public_key`]: super"
    )]
    pub fn check_own_keys<E>(
        &self,
        seed_fingerprint: &SeedFingerprint,
        network: NetworkType,
        previous: Option<&PqWalletPolicy>,
        mut derive_key: impl FnMut(&PqKeyOrigin) -> Result<PublicKey, E>,
    ) -> Result<Vec<CosignerId>, OwnKeyError<E>> {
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
            let checked_count = previous
                .and_then(|previous| previous.cosigner(&cosigner.id))
                .map_or(0, |earlier| earlier.keys.len());
            for position in checked_count..cosigner.keys.len() {
                // `KeyBatch::new` keeps every key index of a policy below 2^31.
                let key_index = u32::try_from(position)
                    .ok()
                    .and_then(PqKeyIndex::from_u32)
                    .expect("every key of a policy has a key index below 2^31");
                let origin = PqKeyOrigin::zip48_threshold(
                    network,
                    cosigner.id.account,
                    key_index,
                    Scheme::BONSAI,
                    cosigner.id.mode,
                );
                let derived = derive_key(&origin).map_err(OwnKeyError::Derivation)?;
                if cosigner.key(key_index) != Some(&derived) {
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

/// Whether [`PqWalletPolicy::append`] adds a cosigner for a batch of an unknown cosigner.
#[derive(Clone, Copy)]
enum NewCosigners {
    /// The batch adds a cosigner, as in an initial policy.
    Admit,
    /// The batch is refused, as in an update.
    Refuse,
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

/// An error in building or updating a [`PqWalletPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// A batch does not start at the first key index that its cosigner has no key for yet.
    /// The batch leaves a gap if `start` is greater than `key_count`, and overlaps keys
    /// that the cosigner gave before if `start` is less.
    BatchStart {
        /// The cosigner of the batch.
        cosigner: CosignerId,
        /// The key index at which the batch starts.
        start: PqKeyIndex,
        /// The number of keys that the cosigner has before the batch. A batch of the
        /// cosigner must start at this key index.
        key_count: u32,
    },
    /// A public key occurs twice.
    DuplicateKey(PublicKey),
    /// The number of cosigners is not from [`MIN_COSIGNERS`] to [`MAX_COSIGNERS`]. The
    /// value is the number of cosigners, or `MAX_COSIGNERS + 1` if there are more than
    /// [`MAX_COSIGNERS`].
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
            Self::BatchStart {
                start, key_count, ..
            } => write!(
                f,
                "a key batch starts at key index {}, but its cosigner has {key_count} keys, \
                 so the batch must start at key index {key_count}",
                start.to_u32()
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

/// An error of [`PqWalletPolicy::check_own_keys`], whose key derivation fails with `E`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnKeyError<E> {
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
            Self::NotAnUpdate | Self::NotACosigner | Self::KeyMismatch { .. } => None,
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

    use super::{CosignerId, KeyBatch, MAX_COSIGNERS, MIN_COSIGNERS, PqWalletPolicy};

    /// The longest key list that [`arb_pq_wallet_policy`] generates. A short list keeps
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

    /// Generates a policy with from [`MIN_COSIGNERS`] to [`MAX_COSIGNERS`] cosigners, each
    /// with 1 to [`MAX_GENERATED_KEYS`] keys, and a threshold from 1 to the number of
    /// cosigners. Each key list arrives in one batch, or in two.
    pub fn arb_pq_wallet_policy() -> impl Strategy<Value = PqWalletPolicy> {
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
                PqWalletPolicy::new(required, &batches).expect("generated batches are valid")
            })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use nonempty::NonEmpty;
    use proptest::{collection, prelude::*};
    use transparent::bundle::pq::{
        PqKeyIndex,
        bonsai::{KeyMode, PUBLIC_KEY_BYTES, PublicKey},
    };

    use super::{
        CosignerId, KeyBatchError, MAX_COSIGNERS, MIN_COSIGNERS, PolicyError, PqWalletPolicy,
        testing::{
            KeyLists, MAX_GENERATED_KEYS, arb_cosigner_id, arb_key_lists, arb_pq_wallet_policy,
            key_batch,
        },
    };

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
    ) -> (PqWalletPolicy, Vec<super::KeyBatch>) {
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
        let policy = PqWalletPolicy::new(required, &initial).unwrap();
        (policy, update)
    }

    fn key_index(index: u32) -> PqKeyIndex {
        PqKeyIndex::from_u32(index).unwrap()
    }

    proptest! {
        #[test]
        fn an_update_keeps_every_address_that_the_policy_defines(
            (lists, cuts, required) in arb_policy_and_update(),
        ) {
            let (policy, update) = split_policy(&lists, &cuts, required);

            let updated = policy.extend(&update).unwrap();

            prop_assert!(updated.extends(&policy));
            for index in 0..policy.address_count() {
                let index = key_index(index);
                prop_assert_eq!(updated.threshold_body(index), policy.threshold_body(index));
            }
            let all = lists
                .iter()
                .map(|(id, keys)| key_batch(*id, 0, keys))
                .collect::<Vec<_>>();
            prop_assert_eq!(updated, PqWalletPolicy::new(required, &all).unwrap());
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
            policy in arb_pq_wallet_policy(),
        ) {
            let exp_count = policy
                .cosigners()
                .iter()
                .map(|cosigner| cosigner.keys().len())
                .min()
                .unwrap();

            let count = policy.address_count();

            prop_assert_eq!(usize::try_from(count).unwrap(), exp_count);
            prop_assert_eq!(policy.threshold_body(key_index(count)), None);
            prop_assert_eq!(policy.commitment(key_index(count)), None);
            for index in 0..count {
                let body = policy.threshold_body(key_index(index)).unwrap();
                prop_assert_eq!(policy.commitment(key_index(index)), Some(body.commitment()));
                prop_assert_eq!(body.required(), policy.required());
                prop_assert!(body.has_sorted_keys());
                let position = usize::try_from(index).unwrap();
                let mut exp_keys = policy
                    .cosigners()
                    .iter()
                    .map(|cosigner| cosigner.keys()[position])
                    .collect::<Vec<_>>();
                exp_keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                prop_assert_eq!(body.keys(), &exp_keys[..]);
            }
        }

        #[test]
        fn a_lookup_finds_each_cosigner_and_each_of_its_keys(
            policy in arb_pq_wallet_policy(),
            stranger in arb_cosigner_id(),
        ) {
            prop_assume!(policy.cosigners().iter().all(|cosigner| *cosigner.id() != stranger));

            let missing = policy.cosigner(&stranger);

            prop_assert_eq!(missing, None);
            for exp_cosigner in policy.cosigners() {
                prop_assert_eq!(policy.cosigner(exp_cosigner.id()), Some(exp_cosigner));
                for (position, exp_key) in exp_cosigner.keys().iter().enumerate() {
                    let index = key_index(u32::try_from(position).unwrap());
                    prop_assert_eq!(exp_cosigner.key(index), Some(exp_key));
                }
                let past = key_index(u32::try_from(exp_cosigner.keys().len()).unwrap());
                prop_assert_eq!(exp_cosigner.key(past), None);
            }
        }

        #[test]
        fn a_batch_that_leaves_a_gap_or_overlaps_is_refused(
            policy in arb_pq_wallet_policy(),
            key in any::<[u8; PUBLIC_KEY_BYTES]>(),
            overlap in any::<bool>(),
        ) {
            let cosigner = policy.cosigners()[0].clone();
            let len = cosigner.keys().len();
            let start = if overlap { len - 1 } else { len + 1 };
            let batch = key_batch(*cosigner.id(), start, &[PublicKey::from_array(key)]);

            let result = policy.extend(&[batch]);

            prop_assert_eq!(
                result,
                Err(PolicyError::BatchStart {
                    cosigner: *cosigner.id(),
                    start: key_index(u32::try_from(start).unwrap()),
                    key_count: u32::try_from(len).unwrap(),
                })
            );
        }

        #[test]
        fn an_update_with_a_key_of_the_policy_is_refused(policy in arb_pq_wallet_policy()) {
            let first = policy.cosigners()[0].clone();
            let reused = policy.cosigners()[1].keys()[0];
            let batch = key_batch(*first.id(), first.keys().len(), &[reused]);

            let result = policy.extend(&[batch]);

            prop_assert_eq!(result, Err(PolicyError::DuplicateKey(reused)));
        }

        #[test]
        fn an_update_from_an_unknown_cosigner_is_refused(
            policy in arb_pq_wallet_policy(),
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
            policy in arb_pq_wallet_policy(),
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
            let exp_count = lists.len().min(MAX_COSIGNERS + 1);

            let result = PqWalletPolicy::new(1, &batches);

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

            let result = PqWalletPolicy::new(required, &batches);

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

            let result = PqWalletPolicy::new(1, &batches);

            prop_assert_eq!(result, Err(PolicyError::DuplicateKey(keys[0])));
        }

        #[test]
        fn a_first_batch_that_does_not_start_at_zero_is_refused(
            lists in arb_key_lists(MIN_COSIGNERS..=MAX_COSIGNERS, 1..=1),
            start in 1..=MAX_GENERATED_KEYS,
        ) {
            let (id, keys) = &lists[0];
            let batches = lists
                .iter()
                .skip(1)
                .map(|(id, keys)| key_batch(*id, 0, keys))
                .chain([key_batch(*id, start, keys)])
                .collect::<Vec<_>>();

            let result = PqWalletPolicy::new(1, &batches);

            prop_assert_eq!(
                result,
                Err(PolicyError::BatchStart {
                    cosigner: *id,
                    start: key_index(u32::try_from(start).unwrap()),
                    key_count: 0,
                })
            );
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

            let result = PqWalletPolicy::new(1, &batches);

            prop_assert_eq!(result, Err(PolicyError::DuplicateKey(reused)));
        }

        #[test]
        fn a_changed_policy_does_not_extend_the_previous_one(
            policy in arb_pq_wallet_policy(),
            key in any::<[u8; PUBLIC_KEY_BYTES]>(),
            change in 0..3usize,
        ) {
            let mut cosigners = policy.cosigners().to_vec();
            match change {
                // Two cosigners swap places.
                0 => cosigners.swap(0, 1),
                // A key changes.
                1 => cosigners[0].keys[0] = PublicKey::from_array(key),
                // A key list becomes shorter.
                _ => {
                    cosigners[0].keys.pop();
                }
            }
            prop_assume!(change != 1 || cosigners[0].keys[0] != policy.cosigners()[0].keys()[0]);
            let changed = PqWalletPolicy {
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

            let result = super::KeyBatch::new(id, PqKeyIndex::MAX, keys.clone());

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

        use super::super::{CosignerId, OwnKeyError, PqWalletPolicy};
        use super::{key_batch, key_index};
        use crate::keys::transparent::pq::{PqDerivationError, PqKeyOrigin, SeedPqSigner};

        /// The seed of the wallet under test.
        const OWN_SEED: [u8; 32] = [7; 32];
        /// The seed of another cosigner.
        const OTHER_SEED: [u8; 32] = [9; 32];
        /// The number of key indices at which the tests derive keys: two are enough for an
        /// initial policy and an update.
        const KEY_COUNT: u32 = 2;

        fn signer(seed: [u8; 32]) -> SeedPqSigner {
            SeedPqSigner::new(SecretVec::new(seed.to_vec())).unwrap()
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
                    let origin = PqKeyOrigin::zip48_threshold(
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
            policy: &PqWalletPolicy,
            seed: [u8; 32],
            previous: Option<&PqWalletPolicy>,
        ) -> Result<Vec<CosignerId>, OwnKeyError<PqDerivationError>> {
            let signer = signer(seed);
            policy.check_own_keys(
                &signer.seed_fingerprint(),
                NetworkType::Test,
                previous,
                |origin| signer.public_key(origin),
            )
        }

        /// The policy of the own and the other cosigner with the keys `own` and `other`.
        fn policy(own: &[PublicKey], other: &[PublicKey]) -> PqWalletPolicy {
            PqWalletPolicy::new(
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
            let changed = PqWalletPolicy::new(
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
        fn two_seat_policy(high_volume: &[PublicKey]) -> PqWalletPolicy {
            PqWalletPolicy::new(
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
