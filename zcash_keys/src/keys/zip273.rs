//! Post-quantum transparent keys, derived from a wallet seed, and the [ZIP 273] receivers
//! of those keys. [ZIP 333] specifies the keys of single-key addresses, and the draft
//! Revision 1 of [ZIP 48] specifies the keys of threshold wallets. [`KeyTree`] names the
//! two key trees.
//!
//! [`FullViewingKey`] is the post-quantum P2SH item of a unified full viewing key, as
//! [ZIP 316] Revision 2 specifies it. [`ReceiverSet`] describes what the holder of one or
//! more viewing keys can watch, and which addresses the holder may issue.
//!
//! The key indices, key trees, key origins, receivers, and viewing keys of post-quantum
//! transparent keys are available without the `pq-transparent` feature. That feature adds
//! the derivation of keys from a wallet seed and a signer for post-quantum transparent
//! inputs.
//!
//! A key can be derived for Mainnet, Testnet, or Regtest. The path of each key holds the
//! coin type of its network. Testnet and Regtest share a coin type, so they share keys.
//!
//! [ZIP 273]: https://zips.z.cash/zip-0273
//! [ZIP 316]: https://zips.z.cash/zip-0316
//! [ZIP 333]: https://zips.z.cash/zip-0333
//! [ZIP 48]: https://zips.z.cash/zip-0048

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::fmt;

use nonempty::NonEmpty;
use transparent::bundle::pq::{
    Commitment, Output, Scheme, SpendBody,
    bonsai::{KeyMode, PUBLIC_KEY_BYTES, PublicKey},
};
use zcash_address::unified::{
    Zip273Fvk, Zip273FvkError, Zip273IndexMapping, Zip273Receiver, Zip273Receivers, Zip273Scheme,
    Zip273ScriptPattern,
};
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zip32::{AccountId, Scope, fingerprint::SeedFingerprint};

use self::zip48::{ExportError, PolicyExport, canonical_network};
use super::transparent::window::BoundedIndex;

#[cfg(feature = "pq-transparent")]
use {
    secrecy::{ExposeSecret, SecretVec, zeroize::Zeroizing},
    transparent::{
        builder::{PqSigner, PqSigningOutcome, PqSigningRequest},
        bundle::pq::bonsai::{PUBLIC_SEED_BYTES, SECRET_BYTES, SigningKey, SigningSecret},
    },
    zip32::{
        ChildIndex,
        registered::{self, PathElement, cryptovalue_from_subpath},
    },
};

pub use transparent::bundle::pq::PqKeyIndex;

pub mod zip48;

/// The context string of both key trees, as specified in ZIP 333.
#[cfg(feature = "pq-transparent")]
const CONTEXT_STRING: &[u8] = b"Zcash PQ transparent keys";
/// The ZIP number of the key tree of ZIP 333: the path element after `m_pq`.
const ZIP_333_NUMBER: u16 = 333;
/// The ZIP number of the key tree of the draft Revision 1 of ZIP 48: the path element
/// after `m_pq`.
const ZIP_48_NUMBER: u16 = 48;
/// `PQScriptType` of the draft Revision 1 of [ZIP 48]: the path element after the account in
/// the key tree of ZIP 48, and the script type of a key batch of a threshold wallet.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
pub const ZIP_48_PQ_SCRIPT_TYPE: u32 = 133_273;
/// The size of the cryptovalue that ZIP 32 registered key derivation gives.
#[cfg(feature = "pq-transparent")]
const CRYPTOVALUE_BYTES: usize = 64;
/// The shortest wallet seed that ZIP 32 allows.
#[cfg(feature = "pq-transparent")]
pub const MIN_SEED_BYTES: usize = 32;
/// The longest wallet seed that ZIP 32 allows.
#[cfg(feature = "pq-transparent")]
pub const MAX_SEED_BYTES: usize = 252;
/// The child index, before hardening, of the external scope in the ZIP 333 key tree.
const EXTERNAL_SCOPE_INDEX: u32 = 0;
/// The child index, before hardening, of the internal scope in the ZIP 333 key tree.
const INTERNAL_SCOPE_INDEX: u32 = 1;
// The secret `K` and the public seed `S` are a prefix of the cryptovalue.
#[cfg(feature = "pq-transparent")]
const _: () = assert!(SECRET_BYTES + PUBLIC_SEED_BYTES <= CRYPTOVALUE_BYTES);

/// Returns the child index, before hardening, of `scope` in a key tree: the `scope`
/// element of the key tree of [ZIP 333], or the `change` element of the key tree of the
/// draft Revision 1 of ZIP 48.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
const fn scope_index(scope: Scope) -> u32 {
    match scope {
        Scope::External => EXTERNAL_SCOPE_INDEX,
        Scope::Internal => INTERNAL_SCOPE_INDEX,
    }
}

impl BoundedIndex for PqKeyIndex {
    const MAX: Self = PqKeyIndex::MAX;

    fn from_index(i: u32) -> Option<Self> {
        PqKeyIndex::from_u32(i)
    }

    fn index(self) -> u32 {
        self.to_u32()
    }
}

/// A key tree that holds post-quantum transparent keys.
///
/// Each key tree is a ZIP 32 registered subtree under the context string of [ZIP 333]. In
/// the paths below, `m_pq` is the key that ZIP 32 registered key derivation computes from
/// the seed and that context string. Every path element is hardened, and the last element
/// has the tag `[scheme, mode]`.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyTree {
    /// The key tree of [ZIP 333], which holds the keys of single-key addresses:
    ///
    /// ```text
    /// m_pq / 333' / coin_type' / account' / scope' / (key_index', [scheme, mode])
    /// ```
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
    Zip333,
    /// The key tree of the draft Revision 1 of [ZIP 48], which holds the keys of the
    /// members of threshold wallets:
    ///
    /// ```text
    /// m_pq / 48' / coin_type' / account' / 133273' / change' / (key_index', [scheme, mode])
    /// ```
    ///
    /// 133273 is `PQScriptType` of the draft. The `change` element is the child index of
    /// the scope, and the draft defines only the external scope, with child index 0. Each
    /// member of a threshold wallet derives one key for each address of the wallet: the
    /// key at key index `i` is the member's key of the address at index `i`.
    ///
    /// [ZIP 48]: https://zips.z.cash/zip-0048
    Zip48Threshold,
}

impl KeyTree {
    /// Returns the ZIP number of the key tree: the path element after `m_pq`. It is 333
    /// for [`KeyTree::Zip333`] and 48 for [`KeyTree::Zip48Threshold`].
    pub const fn zip_number(self) -> u16 {
        match self {
            Self::Zip333 => ZIP_333_NUMBER,
            Self::Zip48Threshold => ZIP_48_NUMBER,
        }
    }

    /// Returns the key tree that has the ZIP number `zip_number`, or `None` if no key
    /// tree has it.
    fn from_zip_number(zip_number: u32) -> Option<Self> {
        [Self::Zip333, Self::Zip48Threshold]
            .into_iter()
            .find(|tree| u32::from(tree.zip_number()) == zip_number)
    }
}

/// An error parsing the registered path of a post-quantum transparent key with
/// [`KeyOrigin::from_registered_path`]: the path is not a path of a [`KeyTree`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyPathError {
    /// No key tree has this ZIP number.
    UnknownZipNumber(u32),
    /// The path does not have the number of elements that its key tree specifies.
    WrongLength,
    /// The first element of the path is not the coin type of the network.
    WrongCoinType,
    /// The account element is not a ZIP 32 account: it is 2<sup>31</sup> or more.
    InvalidAccount,
    /// The scope element is not the child index of a scope that the key tree defines.
    InvalidScope,
    /// The element after the account of a key of [`KeyTree::Zip48Threshold`] is not
    /// `PQScriptType` of the draft Revision 1 of ZIP 48.
    WrongScriptType,
    /// The key index is not a [`PqKeyIndex`]: it is 2<sup>31</sup> or more.
    InvalidKeyIndex,
}

impl fmt::Display for KeyPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownZipNumber(zip_number) => {
                write!(f, "no PQ key tree has the ZIP number {zip_number}")
            }
            Self::WrongLength => f.write_str("the PQ key path has the wrong number of elements"),
            Self::WrongCoinType => {
                f.write_str("the PQ key path does not start with the coin type of the network")
            }
            Self::InvalidAccount => f.write_str("the PQ key path has an invalid account"),
            Self::InvalidScope => f.write_str("the PQ key path has an invalid scope"),
            Self::WrongScriptType => f.write_str("the PQ key path has the wrong script type"),
            Self::InvalidKeyIndex => f.write_str("the PQ key path has an invalid key index"),
        }
    }
}

impl core::error::Error for KeyPathError {}

/// The origin of a post-quantum transparent key: its key tree, and its path in that tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyOrigin {
    tree: KeyTree,
    network: NetworkType,
    account: AccountId,
    // Invariant: `scope` is a scope that `tree` defines. The key tree of ZIP 48 defines
    // only the external scope.
    scope: Scope,
    index: PqKeyIndex,
    scheme: Scheme,
    mode: KeyMode,
}

impl KeyOrigin {
    /// Constructs the origin of a key in the key tree of [ZIP 333].
    ///
    /// - Preconditions: none.
    /// - Inputs: `network`, `account`, `scope` and `index` name the path of the key.
    ///   `scheme` and `mode` are its signature scheme and its key mode. [ZIP 333] requires
    ///   a wallet to use one mode for all keys of an account, and to record that mode. The
    ///   mode is [`KeyMode::default`], the regular mode, unless the user of the wallet
    ///   chooses the high-volume mode. This function does not check that requirement.
    /// - Outputs: the origin. Its key tree is [`KeyTree::Zip333`].
    /// - Side effects: none.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
    pub fn zip333(
        network: NetworkType,
        account: AccountId,
        scope: Scope,
        index: PqKeyIndex,
        scheme: Scheme,
        mode: KeyMode,
    ) -> Self {
        Self {
            tree: KeyTree::Zip333,
            network,
            account,
            scope,
            index,
            scheme,
            mode,
        }
    }

    /// Constructs the origin of a key in the key tree of the draft Revision 1 of ZIP 48,
    /// which holds the keys of the members of threshold wallets.
    ///
    /// - Preconditions: none.
    /// - Inputs: `network`, `account` and `index` name the path of the key. `scheme` and
    ///   `mode` are its signature scheme and its key mode.
    /// - Outputs: the origin. Its key tree is [`KeyTree::Zip48Threshold`]. Its scope is
    ///   [`Scope::External`], which is the only scope that the draft defines.
    /// - Side effects: none.
    pub fn zip48_threshold(
        network: NetworkType,
        account: AccountId,
        index: PqKeyIndex,
        scheme: Scheme,
        mode: KeyMode,
    ) -> Self {
        Self {
            tree: KeyTree::Zip48Threshold,
            network,
            account,
            scope: Scope::External,
            index,
            scheme,
            mode,
        }
    }

    /// Returns the key tree.
    pub fn tree(&self) -> KeyTree {
        self.tree
    }

    /// Returns the network.
    pub fn network(&self) -> NetworkType {
        self.network
    }

    /// Returns the ZIP 32 account.
    pub fn account(&self) -> AccountId {
        self.account
    }

    /// Returns the scope. In [`KeyTree::Zip48Threshold`], the scope is the `change`
    /// element of the path, and it is always [`Scope::External`].
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// Returns the key index.
    pub fn index(&self) -> PqKeyIndex {
        self.index
    }

    /// Returns the signature scheme.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// Returns the key mode.
    pub fn mode(&self) -> KeyMode {
        self.mode
    }

    /// Returns the registered path of the key: the path elements after the ZIP number of
    /// its key tree, before hardening.
    ///
    /// - Preconditions: none.
    /// - Inputs: none.
    /// - Outputs: the elements that [`KeyTree`] specifies for the key tree of the origin.
    ///   The first element is the SLIP 44 coin type of the network, and the last element is
    ///   the key index:
    ///   - [`KeyTree::Zip333`]: `[coin_type, account, scope, key_index]`.
    ///   - [`KeyTree::Zip48Threshold`]: `[coin_type, account, 133273, scope, key_index]`.
    ///
    ///   The scope element is 0 for the external scope and 1 for the internal scope. It is
    ///   always 0 in [`KeyTree::Zip48Threshold`]. With [`Self::tree`], [`Self::scheme`]
    ///   and [`Self::mode`], the path is the form of the origin that a PCZT key origin
    ///   holds. [`Self::from_registered_path`] parses that form, and returns this origin
    ///   for this path.
    /// - Side effects: none.
    pub fn registered_path(&self) -> Vec<u32> {
        let coin_type = self.network.coin_type();
        let account = u32::from(self.account);
        let scope = scope_index(self.scope);
        let key_index = self.index.to_u32();
        match self.tree {
            KeyTree::Zip333 => [coin_type, account, scope, key_index].to_vec(),
            KeyTree::Zip48Threshold => {
                [coin_type, account, ZIP_48_PQ_SCRIPT_TYPE, scope, key_index].to_vec()
            }
        }
    }

    /// Parses the registered path of a key of `network`.
    ///
    /// - Preconditions: none.
    /// - Inputs: `zip_number` is the ZIP number of the key tree. `path` holds the path
    ///   elements after the ZIP number, before hardening, in the form that
    ///   [`Self::registered_path`] returns. `scheme` and `mode` are the signature scheme
    ///   and the key mode.
    /// - Outputs: the origin, or one of these errors:
    ///   - [`KeyPathError::UnknownZipNumber`] if no [`KeyTree`] has `zip_number`;
    ///   - [`KeyPathError::WrongLength`] if `path` does not have the number of elements
    ///     that the key tree specifies;
    ///   - [`KeyPathError::WrongCoinType`] if the first element is not the coin type of
    ///     `network`;
    ///   - [`KeyPathError::InvalidAccount`] if the account is 2<sup>31</sup> or more;
    ///   - [`KeyPathError::InvalidScope`] if the scope element is not the child index of
    ///     a scope that the key tree defines: 0 or 1 in [`KeyTree::Zip333`], and 0 in
    ///     [`KeyTree::Zip48Threshold`];
    ///   - [`KeyPathError::WrongScriptType`] if the element after the account of a key
    ///     of [`KeyTree::Zip48Threshold`] is not 133273;
    ///   - [`KeyPathError::InvalidKeyIndex`] if the key index is 2<sup>31</sup> or more.
    ///
    ///   The scheme and the mode are not checked.
    /// - Side effects: none.
    pub fn from_registered_path(
        network: NetworkType,
        zip_number: u32,
        path: &[u32],
        scheme: Scheme,
        mode: KeyMode,
    ) -> Result<Self, KeyPathError> {
        let tree = KeyTree::from_zip_number(zip_number)
            .ok_or(KeyPathError::UnknownZipNumber(zip_number))?;
        let (coin_type, account, scope, key_index) = match (tree, path) {
            (KeyTree::Zip333, &[coin_type, account, scope, key_index]) => {
                let scope = match scope {
                    EXTERNAL_SCOPE_INDEX => Scope::External,
                    INTERNAL_SCOPE_INDEX => Scope::Internal,
                    _ => return Err(KeyPathError::InvalidScope),
                };
                (coin_type, account, scope, key_index)
            }
            (KeyTree::Zip48Threshold, &[coin_type, account, script_type, scope, key_index]) => {
                if script_type != ZIP_48_PQ_SCRIPT_TYPE {
                    return Err(KeyPathError::WrongScriptType);
                }
                if scope != EXTERNAL_SCOPE_INDEX {
                    return Err(KeyPathError::InvalidScope);
                }
                (coin_type, account, Scope::External, key_index)
            }
            _ => return Err(KeyPathError::WrongLength),
        };
        if coin_type != network.coin_type() {
            return Err(KeyPathError::WrongCoinType);
        }
        let account = AccountId::try_from(account).map_err(|_| KeyPathError::InvalidAccount)?;
        let index = PqKeyIndex::from_u32(key_index).ok_or(KeyPathError::InvalidKeyIndex)?;
        // The match above gives only a scope that `tree` defines.
        Ok(Self {
            tree,
            network,
            account,
            scope,
            index,
            scheme,
            mode,
        })
    }

    /// Reads the key origin that a PCZT holds for a key, for the signer whose seed has the
    /// fingerprint `seed_fingerprint`.
    ///
    /// [ZIP 333] and the draft Revision 1 of [ZIP 48] let a signer sign with a key of a
    /// PCZT input only if two conditions hold:
    /// 1. The key origin of the key names the seed of the signer.
    /// 2. The key that the signer derives at that origin is the key that the PCZT holds
    ///    the origin for.
    ///
    /// This function checks the first condition. `SeedSigner`, which the `pq-transparent`
    /// feature enables, checks both. Its `register_pczt_origins` method checks the first
    /// condition, and the second for each key that it registers. The signer checks the
    /// second condition again for every key before it signs with the key.
    ///
    /// - Preconditions: none.
    /// - Inputs: `origin` is a key origin of a PQ input or a PQ output of a PCZT.
    ///   `seed_fingerprint` is the ZIP 32 fingerprint of the seed of the signer. `network`
    ///   is the network of the transaction.
    /// - Outputs: the origin, or `None` if one of these holds:
    ///   - the seed fingerprint of `origin` is not `seed_fingerprint`, so the key belongs
    ///     to another signer;
    ///   - the scheme of `origin` is not Bonsai, or its mode is not a Bonsai key mode;
    ///   - [`Self::from_registered_path`] refuses the ZIP number and the path of `origin`
    ///     for `network`.
    /// - Side effects: none.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333
    /// [ZIP 48]: https://zips.z.cash/zip-0048
    pub fn from_pczt_origin(
        origin: &transparent::pczt::PqKeyOrigin,
        seed_fingerprint: &SeedFingerprint,
        network: NetworkType,
    ) -> Option<Self> {
        if *origin.seed_fingerprint() != seed_fingerprint.to_bytes() {
            return None;
        }
        let scheme = Scheme::from_byte(*origin.scheme());
        if scheme != Scheme::BONSAI {
            return None;
        }
        let mode = KeyMode::from_byte(*origin.mode())?;
        Self::from_registered_path(network, *origin.zip_number(), origin.path(), scheme, mode).ok()
    }
}

/// An error deriving a post-quantum transparent key: a case in which [ZIP 333] or the
/// draft Revision 1 of [ZIP 48] requires a signer to refuse.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-derivation
/// [ZIP 48]: https://zips.z.cash/zip-0048
#[cfg(feature = "pq-transparent")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DerivationError {
    /// The seed is not a ZIP 32 wallet seed: it is shorter than [`MIN_SEED_BYTES`] or
    /// longer than [`MAX_SEED_BYTES`].
    InvalidSeed,
    /// Neither ZIP defines a key for this signature scheme.
    UnsupportedScheme(Scheme),
    /// No key of the internal scope may be derived: ZIP 333's initial restrictions exclude
    /// the internal scope. An origin in [`KeyTree::Zip48Threshold`] never has the
    /// internal scope.
    InternalScope,
}

#[cfg(feature = "pq-transparent")]
impl fmt::Display for DerivationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSeed => f.write_str("the seed is not a ZIP 32 wallet seed"),
            Self::UnsupportedScheme(scheme) => {
                write!(f, "no key is defined for scheme {}", scheme.to_byte())
            }
            Self::InternalScope => f.write_str("keys of the internal scope cannot be derived"),
        }
    }
}

#[cfg(feature = "pq-transparent")]
impl core::error::Error for DerivationError {}

/// Derives the secret ZIP 32 cryptovalue for either key tree.
#[cfg(feature = "pq-transparent")]
fn derive_cryptovalue(
    seed: &[u8],
    origin: &KeyOrigin,
) -> Result<Zeroizing<[u8; CRYPTOVALUE_BYTES]>, DerivationError> {
    if origin.scope != Scope::External {
        Err(DerivationError::InternalScope)
    } else if origin.scheme != Scheme::BONSAI {
        Err(DerivationError::UnsupportedScheme(origin.scheme))
    } else {
        let tag: &[u8] = &[origin.scheme.to_byte(), origin.mode.to_byte()];
        let path = origin.registered_path();
        // Every element of a registered path is below 2^31, so it can be hardened. Only the
        // last element, the key index, has the tag.
        let elements = path
            .iter()
            .enumerate()
            .map(|(position, child)| {
                let element_tag: &[u8] = if position + 1 == path.len() { tag } else { &[] };
                PathElement::new(ChildIndex::hardened(*child), element_tag)
            })
            .collect::<Vec<_>>();
        cryptovalue_from_subpath(CONTEXT_STRING, seed, origin.tree.zip_number(), &elements)
            .map(Zeroizing::new)
            .map_err(|e| match e {
                registered::DerivationError::SeedInvalid => DerivationError::InvalidSeed,
                // The context string is a valid constant, and the subpath is not empty.
                registered::DerivationError::ContextStringInvalid
                | registered::DerivationError::SubpathEmpty => {
                    unreachable!("the context string and the subpath are valid")
                }
            })
    }
}

/// Derives the Bonsai signing key of `origin` from `seed`, as the ZIP of the key tree of
/// `origin` specifies.
///
/// Preconditions: none.
///
/// Inputs: `seed` is a wallet seed. `origin` names the key.
///
/// Outputs: the key that Bonsai key generation gives in the mode of `origin` from the
/// cryptovalue `C` of the path of `origin`. The secret `K` is bytes 0 to 39 of `C`, the
/// public seed `S` is bytes 40 to 59, and the rest is discarded. The errors are:
/// - [`DerivationError::InternalScope`] if the scope of `origin` is internal;
/// - [`DerivationError::UnsupportedScheme`] if the scheme of `origin` is not Bonsai;
/// - [`DerivationError::InvalidSeed`] if `seed` is not a ZIP 32 wallet seed.
///
/// Side effects: none.
#[cfg(feature = "pq-transparent")]
fn derive_signing_key(seed: &[u8], origin: &KeyOrigin) -> Result<SigningKey, DerivationError> {
    let cryptovalue = derive_cryptovalue(seed, origin)?;
    // `K` is the first `SECRET_BYTES` bytes of the cryptovalue and `S` the next
    // `PUBLIC_SEED_BYTES`; the rest is discarded.
    let (secret, rest) = cryptovalue
        .split_first_chunk::<SECRET_BYTES>()
        .expect("the cryptovalue has at least `SECRET_BYTES + PUBLIC_SEED_BYTES` bytes");
    let (public_seed, _) = rest
        .split_first_chunk::<PUBLIC_SEED_BYTES>()
        .expect("the cryptovalue has at least `SECRET_BYTES + PUBLIC_SEED_BYTES` bytes");
    let secret = SigningSecret::from_bytes(*secret);
    Ok(SigningKey::from_seed(origin.mode, &secret, public_seed))
}

/// Returns the post-quantum P2SH receiver of `public_key`, as specified in [ZIP 333]: the
/// Bonsai scheme and the format 0 commitment to the key's single-key body.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#receiver-derivation
pub fn public_key_receiver(public_key: &PublicKey) -> Zip273Receiver {
    let body = SpendBody::SingleKey(*public_key);
    spend_body_receiver(&body)
}

/// Returns the post-quantum P2SH receiver of `body`, as specified in [ZIP 273]: the Bonsai
/// scheme and the format 0 commitment to `body`.
///
/// For a threshold body, the commitment covers the keys in the order of the body, sorted or
/// not. The draft Revision 1 of [ZIP 48] requires that a threshold wallet address commit to
/// a body with sorted keys. A ZIP 48 signer refuses to sign for a body with unsorted keys.
/// [`ThresholdBody::new`] sorts the keys. [`ThresholdBody::parse`] keeps the key order of
/// the parsed script, and [`ThresholdBody::has_sorted_keys`] returns whether that order is
/// sorted.
///
/// [`UnifiedAddress::from_zip273_receiver`] produces the Unified Address of the receiver.
///
/// [ZIP 273]: https://zips.z.cash/zip-0273#pq-outputs
/// [ZIP 48]: https://zips.z.cash/zip-0048
/// [`ThresholdBody::new`]: transparent::bundle::pq::threshold::ThresholdBody::new
/// [`ThresholdBody::parse`]: transparent::bundle::pq::threshold::ThresholdBody::parse
/// [`ThresholdBody::has_sorted_keys`]: transparent::bundle::pq::threshold::ThresholdBody::has_sorted_keys
/// [`UnifiedAddress::from_zip273_receiver`]: crate::address::UnifiedAddress::from_zip273_receiver
pub fn spend_body_receiver(body: &SpendBody) -> Zip273Receiver {
    let commitment = body.commitment();
    let commitment_bytes = *commitment.as_bytes();
    Zip273Receiver::from_parts(Zip273Scheme::BONSAI, commitment_bytes)
}

/// Returns the post-quantum P2SH receiver that `output` pays: the receiver with the output's
/// scheme and commitment.
pub fn output_receiver<V>(output: &Output<V>) -> Zip273Receiver {
    receiver_of(output.scheme(), output.commitment())
}

/// Returns the post-quantum P2SH receiver that a PQ output of a PCZT pays: the receiver with
/// the output's scheme and commitment.
pub fn pczt_output_receiver<V>(output: &transparent::pczt::PqOutput<V>) -> Zip273Receiver {
    receiver_of(*output.scheme(), output.commitment())
}

/// Returns the post-quantum P2SH receiver with the given scheme and commitment.
fn receiver_of(scheme: Scheme, commitment: &Commitment) -> Zip273Receiver {
    let scheme = Zip273Scheme::from_u8(scheme.to_byte());
    let commitment = *commitment.as_bytes();
    Zip273Receiver::from_parts(scheme, commitment)
}

/// Returns the post-quantum output that pays `value` to `receiver`, with the receiver's
/// scheme and commitment, whether or not the scheme is assigned.
///
/// [`output_receiver`] of the output is `receiver`.
pub fn receiver_output<V>(receiver: &Zip273Receiver, value: V) -> Output<V> {
    let scheme = Scheme::from_byte(receiver.scheme().to_u8());
    let commitment = Commitment::from_bytes(*receiver.commitment());
    Output::new(value, scheme, commitment)
}

/// An error of a [`SeedSigner`].
#[cfg(feature = "pq-transparent")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignError {
    /// The key of a registered origin could not be derived.
    Derivation(DerivationError),
    /// The key derived for a registered origin does not have the public key registered
    /// with it.
    KeyMismatch,
}

#[cfg(feature = "pq-transparent")]
impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Derivation(e) => write!(f, "cannot derive the PQ key: {e}"),
            Self::KeyMismatch => {
                f.write_str("the derived PQ key does not match its registered public key")
            }
        }
    }
}

#[cfg(feature = "pq-transparent")]
impl core::error::Error for SignError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Derivation(e) => Some(e),
            Self::KeyMismatch => None,
        }
    }
}

/// A [`PqSigner`] that holds a wallet seed and derives the post-quantum transparent keys
/// of each [`KeyTree`] from the seed.
///
/// The signer signs for the public keys registered with [`Self::register`]. In each
/// [`PqSigner::sign`] call, it derives each key that the requests name once, and erases
/// every derived key before it returns. Its [`Debug`] output shows only how many keys are
/// registered.
#[cfg(feature = "pq-transparent")]
pub struct SeedSigner {
    seed: SecretVec<u8>,
    keys: Vec<(PublicKey, KeyOrigin)>,
}

#[cfg(feature = "pq-transparent")]
impl SeedSigner {
    /// Constructs a signer for `seed`, with no keys registered.
    ///
    /// # Errors
    ///
    /// Returns [`DerivationError::InvalidSeed`] if `seed` is not a ZIP 32 wallet seed.
    pub fn new(seed: SecretVec<u8>) -> Result<Self, DerivationError> {
        if (MIN_SEED_BYTES..=MAX_SEED_BYTES).contains(&seed.expose_secret().len()) {
            Ok(Self {
                seed,
                keys: Vec::new(),
            })
        } else {
            Err(DerivationError::InvalidSeed)
        }
    }

    /// Returns the ZIP 32 fingerprint of the seed of this signer.
    pub fn seed_fingerprint(&self) -> SeedFingerprint {
        SeedFingerprint::from_seed(self.seed.expose_secret())
            .expect("`new` accepts only a seed of a length that has a fingerprint")
    }

    /// Derives the key of `origin`, and returns its public key.
    ///
    /// # Errors
    ///
    /// Returns a [`DerivationError`] in each case in which the ZIP of the key tree of
    /// `origin` requires a signer to refuse to derive the key.
    pub fn public_key(&self, origin: &KeyOrigin) -> Result<PublicKey, DerivationError> {
        derive_signing_key(self.seed.expose_secret(), origin).map(|key| key.public_key())
    }

    /// Registers `public_key` as the public key of the key of `origin`, replacing any
    /// origin registered for it before.
    ///
    /// The signer checks the pair when it signs, and refuses a pair whose derived key does
    /// not have `public_key`.
    pub fn register(&mut self, origin: KeyOrigin, public_key: PublicKey) {
        self.keys
            .retain(|(registered, _)| *registered != public_key);
        self.keys.push((public_key, origin));
    }

    /// Registers the keys of one PQ input of a PCZT that name the seed of this signer, and
    /// returns them.
    ///
    /// This method and [`PqSigner::sign`] together apply both conditions under which
    /// [ZIP 333] and the draft Revision 1 of [ZIP 48] let a signer sign with a key of a
    /// PCZT input: see [`KeyOrigin::from_pczt_origin`].
    /// - This method checks the first condition for every entry.
    /// - This method checks the second condition for each accepted entry whose key is not
    ///   registered with the origin of the entry. For a key that is registered with that
    ///   origin, it derives no key.
    /// - [`PqSigner::sign`] checks the second condition for every registered pair, when it
    ///   signs. So `sign` can still refuse a key that this method returns.
    ///
    /// The caller still checks that the transaction is one that it accepts.
    ///
    /// - Preconditions: none.
    /// - Inputs: `network` is the network of the transaction. `key_origins` is the
    ///   key-origin map of one PQ input of a PCZT: it gives a key origin for each key of
    ///   the input that a signer can derive.
    /// - Outputs: the key of each entry that [`KeyOrigin::from_pczt_origin`] accepts for
    ///   the fingerprint of the seed of this signer, in the order of the map. The other
    ///   entries belong to other signers, or this signer cannot derive them. A caller
    ///   that signs a PCZT gives each returned key, with the index of the input, to the
    ///   Signer role. The errors are:
    ///   - [`SignError::Derivation`] if the signer cannot derive the key of an accepted
    ///     entry;
    ///   - [`SignError::KeyMismatch`] if the key that the seed derives at the origin of an
    ///     accepted entry is not the key of that entry. The signer checks this only for an
    ///     entry whose key is not registered with the origin of the entry.
    /// - Side effects: registers each returned key that has no registered origin, with the
    ///   origin of its entry. An origin registered before stays registered. On an error,
    ///   the signer registers no key.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333
    /// [ZIP 48]: https://zips.z.cash/zip-0048
    pub fn register_pczt_origins(
        &mut self,
        network: NetworkType,
        key_origins: &BTreeMap<[u8; PUBLIC_KEY_BYTES], transparent::pczt::PqKeyOrigin>,
    ) -> Result<Vec<PublicKey>, SignError> {
        let seed_fingerprint = self.seed_fingerprint();
        let own_entries = key_origins
            .iter()
            .filter_map(|(public_key, origin)| {
                KeyOrigin::from_pczt_origin(origin, &seed_fingerprint, network)
                    .map(|origin| (PublicKey::from_array(*public_key), origin))
            })
            .collect::<Vec<_>>();
        // An entry that is registered already needs no derivation here: the signer derives
        // its key, and refuses a mismatch, when it signs.
        let checked_entries = own_entries
            .iter()
            .filter(|entry| !self.keys.contains(entry))
            .map(|(public_key, origin)| {
                let derived = derive_signing_key(self.seed.expose_secret(), origin)
                    .map_err(SignError::Derivation)?;
                if derived.public_key() == *public_key {
                    Ok((*public_key, *origin))
                } else {
                    Err(SignError::KeyMismatch)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        for (public_key, origin) in checked_entries {
            if self
                .keys
                .iter()
                .all(|(registered, _)| *registered != public_key)
            {
                self.keys.push((public_key, origin));
            }
        }
        Ok(own_entries
            .into_iter()
            .map(|(public_key, _)| public_key)
            .collect())
    }
}

#[cfg(feature = "pq-transparent")]
impl fmt::Debug for SeedSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeedSigner")
            .field("registered_keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// Derives the key of each origin in `registered`, once for each distinct public key.
///
/// Inputs: `registered` holds pairs of a public key and the origin registered for it. A
/// pair can occur more than once.
///
/// Outputs: the derived keys, in the order in which their public keys first occur in
/// `registered`.
///
/// # Errors
///
/// - [`SignError::Derivation`] if the key of an origin cannot be derived.
/// - [`SignError::KeyMismatch`] if the key derived for an origin does not have the
///   public key registered with it.
#[cfg(feature = "pq-transparent")]
fn derive_distinct_keys(
    seed: &[u8],
    registered: &[&(PublicKey, KeyOrigin)],
) -> Result<Vec<SigningKey>, SignError> {
    registered.iter().try_fold(
        Vec::new(),
        |mut keys: Vec<SigningKey>, (public_key, origin)| {
            if keys.iter().all(|key| key.public_key() != *public_key) {
                let key = derive_signing_key(seed, origin).map_err(SignError::Derivation)?;
                if key.public_key() == *public_key {
                    keys.push(key);
                } else {
                    return Err(SignError::KeyMismatch);
                }
            }
            Ok(keys)
        },
    )
}

#[cfg(feature = "pq-transparent")]
impl PqSigner for SeedSigner {
    type Error = SignError;

    /// Signs each request with the key registered for its public key.
    ///
    /// Outputs:
    /// - `Ok(PqSigningOutcome::Signed(signatures))`: one signature for each request, in the
    ///   order of the requests.
    /// - `Ok(PqSigningOutcome::MissingKey(i))`: no origin is registered for the public key
    ///   of `requests[i]`. The signer derived no key and made no signature.
    ///
    /// # Errors
    ///
    /// The signer makes no signature in either case:
    /// - [`SignError::Derivation`] if the key of a registered origin cannot be derived.
    /// - [`SignError::KeyMismatch`] if the key derived for a registered origin does not
    ///   have the public key registered with it.
    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, SignError> {
        let registered = requests
            .iter()
            .enumerate()
            .map(|(position, request)| {
                self.keys
                    .iter()
                    .find(|(public_key, _)| public_key == request.public_key())
                    .ok_or(position)
            })
            .collect::<Result<Vec<_>, _>>();
        match registered {
            Err(position) => Ok(PqSigningOutcome::MissingKey(position)),
            Ok(registered) => {
                let keys = derive_distinct_keys(self.seed.expose_secret(), &registered)?;
                Ok(PqSigningOutcome::Signed(
                    requests
                        .iter()
                        .map(|request| {
                            keys.iter()
                                .find(|key| key.public_key() == *request.public_key())
                                .expect("the signer derived the key of every request")
                                .sign(request.signature_digest())
                        })
                        .collect(),
                ))
            }
        }
    }

    /// Returns the keys of `candidates` that have a registered origin, in the order of
    /// `candidates`, each one once. The signer derives no key here: [`Self::sign`] checks
    /// each registered origin when it signs.
    fn held_keys(&self, candidates: &[PublicKey]) -> Result<Vec<PublicKey>, SignError> {
        let registered = self
            .keys
            .iter()
            .map(|(public_key, _)| *public_key.as_bytes())
            .collect::<BTreeSet<_>>();
        let mut seen = BTreeSet::new();
        let mut held = Vec::new();
        for candidate in candidates {
            if registered.contains(candidate.as_bytes()) && seen.insert(*candidate.as_bytes()) {
                held.push(*candidate);
            }
        }
        Ok(held)
    }
}

/// An error in a post-quantum P2SH item of a unified viewing key, or in its index mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViewingKeyError {
    /// The item has no valid encoding.
    Item(Zip273FvkError),
    /// The threshold policy in the item is not valid, or is for another network.
    Policy(ExportError),
    /// The entry count of the item differs from the number of addresses that its threshold
    /// policy defines.
    EntryCount {
        /// The entry count of the item.
        declared: u32,
        /// The number of addresses that the policy defines.
        actual: usize,
    },
    /// The first key of the threshold policy is not at child 0, and the viewing key has no index
    /// mapping. ZIP 316 requires an index mapping in this case.
    MissingIndexMapping,
    /// The index mapping, or its absence, authorizes an address at a diversifier index that is
    /// not the child number of the keys of that address.
    ChildMismatch {
        /// The diversifier index of the address.
        diversifier_index: u32,
        /// The child number of the keys.
        child: PqKeyIndex,
    },
    /// The index mapping, or its absence, authorizes an address at this diversifier index. The
    /// initial address windows of ZIP 333 and ZIP 48 permit an address only at index 0.
    IndexNotPermitted(u32),
    /// The authorized addresses contradict each other.
    Conflict(ReceiverConflict),
}

impl fmt::Display for ViewingKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Item(e) => write!(f, "invalid post-quantum P2SH item: {e}"),
            Self::Policy(e) => write!(f, "invalid post-quantum P2SH item: {e}"),
            Self::EntryCount { declared, actual } => write!(
                f,
                "the post-quantum P2SH item declares {declared} entries, but its policy defines {actual}"
            ),
            Self::MissingIndexMapping => write!(
                f,
                "a threshold policy that does not start at child 0 requires an index mapping"
            ),
            Self::ChildMismatch {
                diversifier_index,
                child,
            } => write!(
                f,
                "diversifier index {diversifier_index} selects keys of child {}",
                child.to_u32()
            ),
            Self::IndexNotPermitted(index) => write!(
                f,
                "no post-quantum P2SH address may be issued at diversifier index {index}"
            ),
            Self::Conflict(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for ViewingKeyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Policy(e) => Some(e),
            Self::Conflict(e) => Some(e),
            _ => None,
        }
    }
}

/// A contradiction between two associations of a diversifier index with a post-quantum P2SH
/// receiver.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceiverConflict {
    /// Two different receivers are associated with this diversifier index.
    Index(PqKeyIndex),
    /// Two different diversifier indices are associated with this receiver.
    Receiver(Zip273Receiver),
}

/// The output omits the receiver, which is a payment address of the wallet.
impl fmt::Debug for ReceiverConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Index(index) => f.debug_tuple("Index").field(index).finish(),
            Self::Receiver(_) => f.debug_tuple("Receiver").field(&"...").finish(),
        }
    }
}

impl fmt::Display for ReceiverConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Index(index) => write!(
                f,
                "two post-quantum P2SH receivers are associated with diversifier index {}",
                index.to_u32()
            ),
            Self::Receiver(_) => write!(
                f,
                "one post-quantum P2SH receiver is associated with two diversifier indices"
            ),
        }
    }
}

impl core::error::Error for ReceiverConflict {}

/// An item of a unified viewing key, with the index mapping of the viewing key.
#[derive(Clone, Debug)]
pub(crate) struct Mapped<T> {
    pub(crate) item: T,
    pub(crate) index_mapping: Option<Zip273IndexMapping>,
}

impl<T> Mapped<T> {
    /// Returns the position that the mapping defines for `index`. Without a mapping, the
    /// position equals the index, and the caller must check it against the length of the list.
    fn position(&self, index: PqKeyIndex) -> Option<u32> {
        match &self.index_mapping {
            Some(mapping) => mapping.array_index(index.to_u32()),
            None => Some(index.to_u32()),
        }
    }

    /// Returns whether the viewing key authorizes its holder to issue at least one address.
    pub(crate) fn authorizes_an_address(&self) -> bool {
        self.index_mapping
            .as_ref()
            .is_none_or(|mapping| !mapping.records().is_empty())
    }
}

impl Mapped<Zip273Receivers> {
    /// Returns the receiver that the holder of the viewing key may put in an address at `index`.
    pub(crate) fn receiver_at(&self, index: PqKeyIndex) -> Option<Zip273Receiver> {
        let position = usize::try_from(self.position(index)?).ok()?;
        self.item.get(position)
    }

    /// Returns each index at which the holder may issue an address, with its receiver.
    fn authorized(&self) -> Vec<(PqKeyIndex, Zip273Receiver)> {
        match &self.index_mapping {
            Some(mapping) => mapping
                .records()
                .iter()
                .filter_map(|record| {
                    let index = PqKeyIndex::from_u32(record.diversifier_index())?;
                    Some((index, self.receiver_at(index)?))
                })
                .collect(),
            None => (0..)
                .map_while(PqKeyIndex::from_u32)
                .zip(self.item.receivers())
                .collect(),
        }
    }

    /// Checks that the authorized addresses do not contradict each other.
    pub(crate) fn check(&self) -> Result<(), ReceiverConflict> {
        check_associations(self.authorized())
    }

    /// Returns the receiver set of an incoming viewing key.
    ///
    /// Preconditions: [`Self::check`] succeeds.
    pub(crate) fn receiver_set(&self) -> ReceiverSet {
        self.receiver_set_with_children(BTreeMap::new())
    }

    fn receiver_set_with_children(
        &self,
        children: BTreeMap<PqKeyIndex, Zip273Receiver>,
    ) -> ReceiverSet {
        ReceiverSet {
            monitored: self.item.receivers().collect(),
            authorized: self.authorized().into_iter().collect(),
            children,
        }
    }
}

impl Mapped<FullViewingKey> {
    /// Checks the index mapping, or its absence, against the rules that ZIP 316, ZIP 333 and
    /// ZIP 48 define for the script pattern of the item. Accepts every mapping if this crate
    /// does not support the script pattern.
    pub(crate) fn check(&self) -> Result<(), ViewingKeyError> {
        let start = match &self.item.0 {
            Repr::SingleKey(_) => None,
            Repr::Threshold(policy) => Some(policy.start()),
            Repr::Unsupported(_) => return Ok(()),
        };

        let check_record = |index: u32, position: u32| {
            if let Some(start) = start {
                let child = start
                    .to_u32()
                    .checked_add(position)
                    .and_then(PqKeyIndex::from_u32)
                    .ok_or(ViewingKeyError::IndexNotPermitted(index))?;
                if child.to_u32() != index {
                    return Err(ViewingKeyError::ChildMismatch {
                        diversifier_index: index,
                        child,
                    });
                }
            }
            if index == PqKeyIndex::ZERO.to_u32() {
                Ok(())
            } else {
                Err(ViewingKeyError::IndexNotPermitted(index))
            }
        };

        match &self.index_mapping {
            Some(mapping) => mapping
                .records()
                .iter()
                .try_for_each(|r| check_record(r.diversifier_index(), r.array_index())),
            None if start.is_some_and(|start| start != PqKeyIndex::ZERO) => {
                Err(ViewingKeyError::MissingIndexMapping)
            }
            None => (0..self.item.entry_count()).try_for_each(|i| check_record(i, i)),
        }
    }

    /// Returns the item and the index mapping of the incoming viewing key, or `None` if this
    /// crate does not support the script pattern of the item.
    pub(crate) fn to_incoming(&self) -> Option<Mapped<Zip273Receivers>> {
        Some(Mapped {
            item: self.item.receivers()?,
            index_mapping: self.index_mapping.clone(),
        })
    }

    /// Returns the receiver set of the full viewing key, or `None` if this crate does not
    /// support the script pattern of the item.
    ///
    /// Preconditions: [`Self::check`] succeeds. The associations then cannot conflict. At most
    /// one address is authorized, and the keys of a policy are distinct, so its receivers are too.
    pub(crate) fn receiver_set(&self) -> Option<ReceiverSet> {
        let incoming = self.to_incoming()?;
        let children = match &self.item.0 {
            Repr::Threshold(policy) => (policy.start().to_u32()..)
                .map_while(PqKeyIndex::from_u32)
                .zip(incoming.item.receivers())
                .collect(),
            // The child number of a single key is known only where the mapping defines an index.
            _ => incoming.authorized().into_iter().collect(),
        };
        Some(incoming.receiver_set_with_children(children))
    }

    /// Returns whether this item gives its holder every capability that `other` gives.
    pub(crate) fn subsumes(&self, other: &Self) -> bool {
        self.item.covers_keys_of(&other.item)
            && match (self.receiver_set(), other.receiver_set()) {
                (Some(ours), Some(theirs)) => ours.subsumes(&theirs),
                // Both items have the same encoding, so positions have the same meaning in both.
                _ => self.defines_every_index_of(other),
            }
    }

    /// Returns whether this mapping defines the same position as the mapping of `other` at every
    /// index that the mapping of `other` defines.
    ///
    /// Preconditions: both items have the same entry count.
    fn defines_every_index_of(&self, other: &Self) -> bool {
        match (&self.index_mapping, &other.index_mapping) {
            (None, None) => true,
            (Some(ours), None) => {
                ours.records().len() == self.item.entry_count() as usize
                    && ours
                        .records()
                        .iter()
                        .all(|r| r.diversifier_index() == r.array_index())
            }
            (_, Some(theirs)) => theirs.records().iter().all(|r| {
                PqKeyIndex::from_u32(r.diversifier_index()).and_then(|j| self.position(j))
                    == Some(r.array_index())
            }),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Repr {
    /// The external public keys of single-key addresses, in array order.
    SingleKey(NonEmpty<PublicKey>),
    /// The viewing export of a threshold policy.
    Threshold(PolicyExport),
    /// An item with a scheme or a script pattern that this crate does not support.
    Unsupported(Zip273Fvk),
}

/// The post-quantum P2SH item of a unified full viewing key.
///
/// The item holds the public keys of a list of post-quantum P2SH receivers. A wallet can derive
/// the receivers from an item with a supported script pattern: the single-key pattern of
/// [ZIP 333] or the threshold pattern of [ZIP 48] Revision 1. An item with another scheme or
/// script pattern is opaque.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333
/// [ZIP 48]: https://zips.z.cash/zip-0048
#[derive(Clone, PartialEq, Eq)]
pub struct FullViewingKey(Repr);

impl FullViewingKey {
    /// Constructs the item for a list of single-key addresses.
    ///
    /// Preconditions: the keys are external keys of one ZIP 333 account.
    ///
    /// Inputs:
    /// - `keys`: the public keys, in array order.
    ///
    /// Outputs: the item, or [`ViewingKeyError::Item`] if there are more than
    /// [`Zip273Fvk::MAX_ENTRIES`] keys.
    ///
    /// Side effects: None.
    pub fn single_key(keys: NonEmpty<PublicKey>) -> Result<Self, ViewingKeyError> {
        let count = keys.len() as u64;
        if count > u64::from(Zip273Fvk::MAX_ENTRIES) {
            Err(ViewingKeyError::Item(Zip273FvkError::EntryCount(count)))
        } else {
            Ok(Self(Repr::SingleKey(keys)))
        }
    }

    /// Constructs the item for the addresses of a threshold policy.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `policy`: the viewing export of the policy. For viewing alone, the export should
    ///   disclose no key origin.
    ///
    /// Outputs: the item.
    ///
    /// Side effects: None.
    pub fn threshold(policy: PolicyExport) -> Self {
        Self(Repr::Threshold(policy))
    }

    /// Interprets the item of a parsed unified full viewing key.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `item`: the parsed item.
    ///
    /// Outputs: the item. An item with an unsupported scheme or script pattern is accepted as
    /// opaque data. A threshold policy names its network, and this function does not compare that
    /// network with the network of the viewing key. Returns an error in these cases:
    /// - [`ViewingKeyError::Policy`], if the threshold policy is malformed;
    /// - [`ViewingKeyError::EntryCount`], if the entry count differs from the number of
    ///   addresses that the threshold policy defines.
    ///
    /// Side effects: None.
    pub fn from_item(item: &Zip273Fvk) -> Result<Self, ViewingKeyError> {
        if item.scheme() != Zip273Scheme::BONSAI {
            return Ok(Self(Repr::Unsupported(item.clone())));
        }

        match item.script_pattern() {
            Zip273ScriptPattern::SINGLE_KEY => {
                let (keys, _) = item.key_data().as_chunks::<PUBLIC_KEY_BYTES>();
                let keys = keys.iter().copied().map(PublicKey::from_array).collect();
                NonEmpty::from_vec(keys)
                    .ok_or(ViewingKeyError::Item(Zip273FvkError::NoKeyData))
                    .and_then(Self::single_key)
            }
            Zip273ScriptPattern::ZIP48_THRESHOLD => {
                let policy = PolicyExport::decode_any_network(item.key_data())
                    .map_err(ViewingKeyError::Policy)?;
                let declared = item.entry_count();
                let actual = policy.address_count();
                if usize::try_from(declared) == Ok(actual) {
                    Ok(Self::threshold(policy))
                } else {
                    Err(ViewingKeyError::EntryCount { declared, actual })
                }
            }
            _ => Ok(Self(Repr::Unsupported(item.clone()))),
        }
    }

    /// Checks that `network` is the network of the threshold policy in this item, if the item
    /// holds one. The other items do not name a network.
    pub(crate) fn check_network(&self, network: NetworkType) -> Result<(), ViewingKeyError> {
        match &self.0 {
            Repr::Threshold(policy) if policy.network() != canonical_network(network) => {
                Err(ViewingKeyError::Policy(ExportError::Network))
            }
            _ => Ok(()),
        }
    }

    /// Returns the item in the form that a unified full viewing key encodes.
    pub(crate) fn to_item(&self) -> Result<Zip273Fvk, ViewingKeyError> {
        let (pattern, key_data) = match &self.0 {
            Repr::SingleKey(keys) => (
                Zip273ScriptPattern::SINGLE_KEY,
                keys.iter().flat_map(|key| *key.as_bytes()).collect(),
            ),
            Repr::Threshold(policy) => (Zip273ScriptPattern::ZIP48_THRESHOLD, policy.encode()),
            Repr::Unsupported(item) => return Ok(item.clone()),
        };
        Zip273Fvk::from_parts(Zip273Scheme::BONSAI, pattern, self.entry_count(), &key_data)
            .map_err(ViewingKeyError::Item)
    }

    /// Returns the number of receivers that the item describes.
    pub fn entry_count(&self) -> u32 {
        match &self.0 {
            Repr::SingleKey(keys) => entry_count(keys.len()),
            Repr::Threshold(policy) => entry_count(policy.address_count()),
            Repr::Unsupported(item) => item.entry_count(),
        }
    }

    /// Returns the public keys of an item for single-key addresses, in array order, and `None`
    /// for any other item.
    pub fn single_keys(&self) -> Option<&NonEmpty<PublicKey>> {
        match &self.0 {
            Repr::SingleKey(keys) => Some(keys),
            _ => None,
        }
    }

    /// Returns the viewing export of an item for a threshold policy, and `None` for any other
    /// item.
    pub fn policy(&self) -> Option<&PolicyExport> {
        match &self.0 {
            Repr::Threshold(policy) => Some(policy),
            _ => None,
        }
    }

    /// Returns whether this crate can derive the receivers of the item.
    pub fn is_supported(&self) -> bool {
        !matches!(self.0, Repr::Unsupported(_))
    }

    /// Derives the receivers that the item describes, as [ZIP 316] specifies.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: the receivers, in array order, or `None` if [`Self::is_supported`] returns
    /// `false`.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn receivers(&self) -> Option<Zip273Receivers> {
        let receivers: Vec<_> = match &self.0 {
            Repr::SingleKey(keys) => keys.iter().map(public_key_receiver).collect(),
            Repr::Threshold(policy) => (policy.start().to_u32()..)
                .map_while(|child| policy.threshold_body(PqKeyIndex::from_u32(child)?))
                .map(|body| spend_body_receiver(&SpendBody::Threshold(body)))
                .collect(),
            Repr::Unsupported(_) => return None,
        };
        Zip273Receivers::from_receivers(&receivers)
    }

    /// Returns whether this item holds every public key and every disclosed origin of `other`,
    /// for the same script.
    fn covers_keys_of(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Repr::SingleKey(ours), Repr::SingleKey(theirs)) => {
                let ours: BTreeSet<_> = ours.iter().map(PublicKey::as_bytes).collect();
                theirs.iter().all(|key| ours.contains(key.as_bytes()))
            }
            (Repr::Threshold(ours), Repr::Threshold(theirs)) => {
                let offset = theirs.start().to_u32().checked_sub(ours.start().to_u32());
                ours.network() == theirs.network()
                    && ours.required() == theirs.required()
                    && ours.batches().len() == theirs.batches().len()
                    && offset
                        .and_then(|offset| usize::try_from(offset).ok())
                        .is_some_and(|offset| {
                            ours.batches()
                                .iter()
                                .zip(theirs.batches())
                                .all(|(ours, theirs)| {
                                    (theirs.cosigner().is_none()
                                        || ours.cosigner() == theirs.cosigner())
                                        && theirs.keys().iter().enumerate().all(|(i, key)| {
                                            ours.keys().get(offset + i) == Some(key)
                                        })
                                })
                        })
            }
            (Repr::Unsupported(ours), Repr::Unsupported(theirs)) => ours == theirs,
            _ => false,
        }
    }
}

/// Converts the length of a list that a constructor has checked. Every constructor limits the
/// length to [`Zip273Fvk::MAX_ENTRIES`].
fn entry_count(len: usize) -> u32 {
    u32::try_from(len).expect("the constructors limit the length to 2^31")
}

impl fmt::Debug for FullViewingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pattern = match &self.0 {
            Repr::SingleKey(_) => "single-key",
            Repr::Threshold(_) => "threshold",
            Repr::Unsupported(_) => "unsupported",
        };
        f.debug_struct("FullViewingKey")
            .field("pattern", &pattern)
            .field("entry_count", &self.entry_count())
            .field("keys", &"...")
            .finish()
    }
}

/// Checks that `associations` define at most one receiver for each index, and at most one index
/// for each receiver.
fn check_associations(
    associations: impl IntoIterator<Item = (PqKeyIndex, Zip273Receiver)>,
) -> Result<(), ReceiverConflict> {
    let mut receivers = BTreeMap::new();
    let mut indices = BTreeMap::new();
    for (index, receiver) in associations {
        if *receivers.entry(index).or_insert(receiver) != receiver {
            return Err(ReceiverConflict::Index(index));
        }
        if *indices.entry(receiver).or_insert(index) != index {
            return Err(ReceiverConflict::Receiver(receiver));
        }
    }
    Ok(())
}

/// The post-quantum P2SH receivers that a wallet watches for one account or policy, and the
/// addresses that the wallet may issue.
///
/// The set does not depend on the positions of the receivers in a viewing key, so a wallet can
/// compare and merge viewing keys that list the receivers in different orders. It has three
/// parts:
///
/// - the receivers to monitor;
/// - the authorized addresses: pairs of a diversifier index and the receiver that the wallet may
///   put in an address at that index;
/// - the known child numbers: pairs of a child number and the receiver of the keys at that
///   child. A known child number does not authorize an address.
///
/// The authorized addresses and the known child numbers together never associate two receivers
/// with one index, or two indices with one receiver.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ReceiverSet {
    monitored: BTreeSet<Zip273Receiver>,
    authorized: BTreeMap<PqKeyIndex, Zip273Receiver>,
    children: BTreeMap<PqKeyIndex, Zip273Receiver>,
}

/// The output holds the size of each part, and omits the receivers and the indices. Together, the
/// receivers identify the payment addresses of one wallet.
impl fmt::Debug for ReceiverSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiverSet")
            .field("monitored", &self.monitored.len())
            .field("authorized", &self.authorized.len())
            .field("children", &self.children.len())
            .finish()
    }
}

impl ReceiverSet {
    /// Constructs a set from its parts.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `monitored`: the receivers to monitor. The set also monitors every receiver of
    ///   `authorized` and `children`.
    /// - `authorized`: the diversifier index and the receiver of each authorized address.
    /// - `children`: the child numbers that are known, each with its receiver.
    ///
    /// Outputs: the set, or a [`ReceiverConflict`] if `authorized` and `children` together
    /// associate two receivers with one index, or two indices with one receiver.
    ///
    /// Side effects: None.
    pub fn from_parts(
        monitored: &[Zip273Receiver],
        authorized: &[(PqKeyIndex, Zip273Receiver)],
        children: &[(PqKeyIndex, Zip273Receiver)],
    ) -> Result<Self, ReceiverConflict> {
        let associations = authorized.iter().chain(children).copied();
        check_associations(associations.clone())?;
        Ok(Self {
            monitored: monitored
                .iter()
                .copied()
                .chain(associations.map(|(_, receiver)| receiver))
                .collect(),
            authorized: authorized.iter().copied().collect(),
            children: children.iter().copied().collect(),
        })
    }

    /// Returns the receivers to monitor.
    pub fn monitored(&self) -> &BTreeSet<Zip273Receiver> {
        &self.monitored
    }

    /// Returns the receiver of each authorized address, by the diversifier index of the address.
    pub fn authorized(&self) -> &BTreeMap<PqKeyIndex, Zip273Receiver> {
        &self.authorized
    }

    /// Returns the receiver at each known child number.
    pub fn children(&self) -> &BTreeMap<PqKeyIndex, Zip273Receiver> {
        &self.children
    }

    /// Merges two sets, as [ZIP 316] specifies for the merge of viewing key exports.
    ///
    /// The operation is commutative, associative and idempotent, so the result does not depend
    /// on the order in which a wallet imports viewing keys.
    ///
    /// Preconditions: the caller has authenticated the source of both sets, and both sets are
    /// for the same account or policy on the same network. The caller also checks that the
    /// public keys of two full viewing keys agree, because a set does not hold public keys.
    ///
    /// Inputs:
    /// - `other`: the set to merge with this set.
    ///
    /// Outputs: the union of each part, or a [`ReceiverConflict`] if the two sets contradict
    /// each other.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn merge(&self, other: &Self) -> Result<Self, ReceiverConflict> {
        let associations = |set: &Self| {
            let pairs = set.authorized.iter().chain(&set.children);
            pairs.map(|(i, r)| (*i, *r)).collect::<Vec<_>>()
        };
        check_associations(associations(self).into_iter().chain(associations(other)))?;

        let union = |ours: &BTreeMap<_, _>, theirs: &BTreeMap<_, _>| {
            ours.iter()
                .chain(theirs)
                .map(|(i, r)| (*i, *r))
                .collect::<BTreeMap<PqKeyIndex, Zip273Receiver>>()
        };
        Ok(Self {
            monitored: self.monitored.union(&other.monitored).copied().collect(),
            authorized: union(&self.authorized, &other.authorized),
            children: union(&self.children, &other.children),
        })
    }

    /// Returns whether this set holds every monitored receiver, every authorized address and
    /// every known child number of `other`.
    pub fn subsumes(&self, other: &Self) -> bool {
        let includes = |ours: &BTreeMap<PqKeyIndex, _>, theirs: &BTreeMap<_, Zip273Receiver>| {
            theirs.iter().all(|(i, r)| ours.get(i) == Some(r))
        };
        self.monitored.is_superset(&other.monitored)
            && includes(&self.authorized, &other.authorized)
            && includes(&self.children, &other.children)
    }
}

/// Proptest strategies for the types of this module.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use alloc::vec::Vec;

    use proptest::{collection, prelude::*, sample::subsequence};
    use zcash_address::unified::{Zip273Receiver, Zip273Scheme};

    use super::{PqKeyIndex, ReceiverSet};

    /// Returns a strategy that generates a [`PqKeyIndex`] below `bound`.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `bound`: the exclusive upper bound of the generated index, clipped to the key index
    ///   space. A `bound` of 0 acts as 1.
    ///
    /// Outputs: the strategy.
    ///
    /// Side effects: None.
    pub fn arb_pq_key_index(bound: u32) -> impl Strategy<Value = PqKeyIndex> {
        let bound = bound.clamp(1, PqKeyIndex::MAX.to_u32().saturating_add(1));
        (0..bound).prop_map(|i| PqKeyIndex::from_u32(i).expect("index is in range"))
    }

    /// The number of diversifier indices, and of receivers, that [`arb_receiver_set`] uses.
    /// The number is small, so two generated sets often overlap and often conflict.
    const UNIVERSE_SIZE: u8 = 4;

    /// Generates a receiver set over a small number of indices and receivers.
    pub fn arb_receiver_set() -> impl Strategy<Value = ReceiverSet> {
        let receivers: Vec<_> = (0..UNIVERSE_SIZE)
            .map(|byte| Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [byte; 32]))
            .collect();
        let max = usize::from(UNIVERSE_SIZE);
        // Most generated associations agree with one fixed order, so many pairs of sets merge.
        let order = prop_oneof![
            3 => Just(receivers.clone()),
            1 => Just(receivers.clone()).prop_shuffle(),
        ];
        (
            subsequence(receivers, 0..=max),
            order,
            collection::vec((any::<bool>(), any::<bool>()), max),
        )
            .prop_map(|(monitored, order, parts)| {
                let pairs = (0..).map_while(PqKeyIndex::from_u32).zip(order);
                let (authorized, children): (Vec<_>, Vec<_>) = pairs
                    .zip(parts)
                    .map(|(pair, (is_authorized, is_child))| {
                        (is_authorized.then_some(pair), is_child.then_some(pair))
                    })
                    .unzip();
                let authorized: Vec<_> = authorized.into_iter().flatten().collect();
                let children: Vec<_> = children.into_iter().flatten().collect();
                ReceiverSet::from_parts(&monitored, &authorized, &children)
                    .expect("the pairs come from one order of distinct receivers")
            })
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use core::num::NonZeroU32;

    use alloc::collections::BTreeMap;

    use proptest::{array::uniform32, collection::btree_set, prelude::*};
    use transparent::{
        bundle::pq::{
            Format, Scheme, SpendBody,
            bonsai::{KeyMode, PublicKey},
            testing::arb_output,
            threshold::testing::arb_threshold_body,
        },
        pczt::PqOutput,
    };
    use zcash_address::unified::{Zip273Receiver, Zip273Scheme, testing::arb_zip273_receiver};
    use zcash_protocol::consensus::{NetworkType, testing::arb_network_type};
    use zip32::{AccountId, Scope};

    use super::{
        KeyOrigin, KeyPathError, KeyTree, PqKeyIndex, output_receiver, pczt_output_receiver,
        public_key_receiver, receiver_output, scope_index, spend_body_receiver,
        testing::arb_pq_key_index,
    };
    use crate::keys::transparent::{
        NonHardenedChildIndex,
        window::{Window, testing::check_bounded_index_laws},
    };

    /// The number of positions from which the tests draw a set of positions; small, so that
    /// windows overlap often.
    const POSITION_BOUND: u32 = 64;

    /// The largest small window size that the tests generate.
    const MAX_WINDOW_SIZE: u32 = 12;

    /// The first of the `POSITION_BOUND` positions at the end of the key index space.
    const END_POSITIONS_START: u32 = PqKeyIndex::MAX.to_u32() - (POSITION_BOUND - 1);

    /// Returns a strategy that generates a set of positions either at the start or at the end
    /// of the key index space.
    fn arb_positions() -> impl Strategy<Value = BTreeSet<u32>> {
        prop_oneof![
            btree_set(0..POSITION_BOUND, 0..24),
            btree_set(END_POSITIONS_START..=PqKeyIndex::MAX.to_u32(), 0..24),
        ]
    }

    /// Returns a strategy that generates a window size: either small, or large enough that a
    /// window starting near the start of the key index space reaches its end.
    fn arb_window_size() -> impl Strategy<Value = NonZeroU32> {
        prop_oneof![1..=MAX_WINDOW_SIZE, END_POSITIONS_START..=u32::MAX]
            .prop_map(|size| NonZeroU32::new(size).expect("each generated size is at least 1"))
    }

    /// An origin in `tree` with the external scope, which every key tree defines.
    pub(super) fn external_origin(
        tree: KeyTree,
        network: NetworkType,
        account: AccountId,
        index: PqKeyIndex,
        scheme: Scheme,
        mode: KeyMode,
    ) -> KeyOrigin {
        match tree {
            KeyTree::Zip333 => {
                KeyOrigin::zip333(network, account, Scope::External, index, scheme, mode)
            }
            KeyTree::Zip48Threshold => {
                KeyOrigin::zip48_threshold(network, account, index, scheme, mode)
            }
        }
    }

    /// A Testnet origin in `tree` with the external scope and the Bonsai scheme.
    pub(super) fn origin_in(tree: KeyTree, account: u32, index: u32, mode: KeyMode) -> KeyOrigin {
        external_origin(
            tree,
            NetworkType::Test,
            AccountId::try_from(account).unwrap(),
            PqKeyIndex::from_u32(index).unwrap(),
            Scheme::BONSAI,
            mode,
        )
    }

    /// An origin in the key tree of ZIP 333.
    pub(super) fn origin(account: u32, index: u32, mode: KeyMode) -> KeyOrigin {
        origin_in(KeyTree::Zip333, account, index, mode)
    }

    /// An origin in the key tree of ZIP 48, in the regular mode.
    pub(super) fn threshold_origin(account: u32, index: u32) -> KeyOrigin {
        origin_in(KeyTree::Zip48Threshold, account, index, KeyMode::Regular)
    }

    #[test]
    fn key_trees_have_their_zip_numbers() {
        assert_eq!(KeyTree::Zip333.zip_number(), 333);
        assert_eq!(KeyTree::Zip48Threshold.zip_number(), 48);
    }

    #[test]
    fn registered_paths_have_the_shape_of_their_key_tree() {
        // ZIP 333: coin type, account, scope, key index.
        assert_eq!(
            origin(3, 5, KeyMode::Regular).registered_path(),
            [1, 3, 0, 5]
        );
        // ZIP 48 Revision 1: coin type, account, script type 133273, change 0, key index.
        assert_eq!(
            threshold_origin(3, 5).registered_path(),
            [1, 3, 133_273, 0, 5]
        );
        let internal = KeyOrigin::zip333(
            NetworkType::Main,
            AccountId::ZERO,
            Scope::Internal,
            PqKeyIndex::ZERO,
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        assert_eq!(internal.registered_path(), [133, 0, 1, 0]);
    }

    #[test]
    fn an_origin_in_the_zip_48_tree_has_the_external_scope() {
        let origin = threshold_origin(3, 5);
        assert_eq!(origin.tree(), KeyTree::Zip48Threshold);
        assert_eq!(origin.scope(), Scope::External);
    }

    #[test]
    fn parsing_accepts_only_the_paths_of_a_key_tree() {
        let parse = |zip_number, path: &[u32]| {
            KeyOrigin::from_registered_path(
                NetworkType::Test,
                zip_number,
                path,
                Scheme::BONSAI,
                KeyMode::Regular,
            )
        };
        // ZIP 333: coin type, account, scope 0 or 1, key index.
        assert_eq!(
            parse(333, &[1, 3, 0, 5]),
            Ok(origin(3, 5, KeyMode::Regular))
        );
        assert_eq!(
            parse(333, &[1, 3, 1, 5]).map(|origin| origin.scope()),
            Ok(Scope::Internal)
        );
        assert_eq!(parse(333, &[1, 0, 2, 5]), Err(KeyPathError::InvalidScope));
        assert_eq!(parse(333, &[1, 0, 0]), Err(KeyPathError::WrongLength));
        assert_eq!(parse(333, &[1, 0, 0, 5, 0]), Err(KeyPathError::WrongLength));
        // ZIP 48 Revision 1: coin type, account, script type 133273, change 0, key index.
        assert_eq!(
            parse(48, &[1, 2, 133_273, 0, 5]),
            Ok(threshold_origin(2, 5))
        );
        assert_eq!(
            parse(48, &[1, 2, 133_272, 0, 5]),
            Err(KeyPathError::WrongScriptType)
        );
        assert_eq!(
            parse(48, &[1, 2, 133_273, 1, 5]),
            Err(KeyPathError::InvalidScope)
        );
        assert_eq!(
            parse(48, &[1, 2, 133_273, 0]),
            Err(KeyPathError::WrongLength)
        );
        assert_eq!(parse(48, &[1, 2, 0, 5]), Err(KeyPathError::WrongLength));
        // Another ZIP number has no key tree.
        assert_eq!(
            parse(999, &[1, 7]),
            Err(KeyPathError::UnknownZipNumber(999))
        );
        assert_eq!(
            parse(334, &[1, 0, 0, 5]),
            Err(KeyPathError::UnknownZipNumber(334))
        );
        // The coin type comes first and matches the network.
        assert_eq!(
            parse(333, &[133, 0, 0, 5]),
            Err(KeyPathError::WrongCoinType)
        );
        assert_eq!(
            parse(48, &[133, 0, 133_273, 0, 5]),
            Err(KeyPathError::WrongCoinType)
        );
        // The account and the key index are below 2^31.
        assert_eq!(
            parse(333, &[1, 1 << 31, 0, 5]),
            Err(KeyPathError::InvalidAccount)
        );
        assert_eq!(
            parse(48, &[1, 0, 133_273, 0, 1 << 31]),
            Err(KeyPathError::InvalidKeyIndex)
        );
        // Testnet and Regtest share a coin type.
        assert_eq!(
            KeyOrigin::from_registered_path(
                NetworkType::Regtest,
                333,
                &[1, 0, 0, 0],
                Scheme::BONSAI,
                KeyMode::HighVolume,
            )
            .map(|origin| (origin.network(), origin.mode())),
            Ok((NetworkType::Regtest, KeyMode::HighVolume))
        );
    }

    /// The child indices below 2^31, which ZIP 32 can harden.
    const UNHARDENED: core::ops::Range<u32> = 0..(1 << 31);

    proptest! {
        #[test]
        fn receiver_output_pays_its_receiver(
            exp_receiver in arb_zip273_receiver(),
            value in any::<u64>(),
        ) {
            let output = receiver_output(&exp_receiver, value);

            let receiver = output_receiver(&output);

            prop_assert_eq!(receiver, exp_receiver);
        }

        #[test]
        fn a_pczt_output_pays_the_receiver_of_its_scheme_and_commitment(
            commitment in uniform32(any::<u8>()),
            value in any::<u64>(),
        ) {
            let output = PqOutput::<u64>::parse(
                value,
                Format::V0.to_byte(),
                Scheme::BONSAI.to_byte(),
                commitment,
                None,
                BTreeMap::new(),
                None,
                BTreeMap::new(),
            )
            .unwrap();

            let receiver = pczt_output_receiver(&output);

            let exp_receiver = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, commitment);
            prop_assert_eq!(receiver, exp_receiver);
        }

        #[test]
        fn an_output_is_the_output_paying_its_receiver(exp_output in arb_output(any::<u64>())) {
            let receiver = output_receiver(&exp_output);

            let output = receiver_output(&receiver, exp_output.value());

            prop_assert_eq!(output, exp_output);
        }
    }

    proptest! {
        #[test]
        fn parsing_the_registered_path_returns_the_origin(
            // The scope of an origin in the ZIP 333 tree, or `None` for an origin in the
            // ZIP 48 tree, whose constructor takes no scope.
            zip_333_scope in prop_oneof![
                Just(None),
                Just(Some(Scope::External)),
                Just(Some(Scope::Internal)),
            ],
            network in arb_network_type(),
            account in UNHARDENED,
            index in UNHARDENED,
            scheme in any::<u8>(),
            high_volume in any::<bool>(),
        ) {
            let account = AccountId::try_from(account).unwrap();
            let index = PqKeyIndex::from_u32(index).unwrap();
            let scheme = Scheme::from_byte(scheme);
            let mode = if high_volume { KeyMode::HighVolume } else { KeyMode::Regular };
            let exp_origin = match zip_333_scope {
                Some(scope) => KeyOrigin::zip333(network, account, scope, index, scheme, mode),
                None => KeyOrigin::zip48_threshold(network, account, index, scheme, mode),
            };
            let zip_number = u32::from(exp_origin.tree().zip_number());
            let path = exp_origin.registered_path();

            let origin =
                KeyOrigin::from_registered_path(network, zip_number, &path, scheme, mode);

            prop_assert_eq!(origin, Ok(exp_origin));
        }
    }

    #[test]
    fn scopes_have_their_zip_333_child_indices() {
        assert_eq!(scope_index(Scope::External), 0);
        assert_eq!(scope_index(Scope::Internal), 1);
    }

    #[test]
    fn receiver_of_the_zip_273_worked_example() {
        let public_key = PublicKey::from_bytes(
            &hex::decode(
                "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
            )
            .unwrap(),
        )
        .unwrap();
        let receiver = public_key_receiver(&public_key);
        assert_eq!(receiver.scheme().to_u8(), Scheme::BONSAI.to_byte());
        assert_eq!(
            hex::encode(receiver.commitment()),
            "40ea1dc25507b3479d9b268a47f3fd5b69abab599f6291780fb799d9ea5f1303"
        );
    }

    proptest! {
        #[test]
        fn receiver_of_a_threshold_body_commits_to_the_body(
            threshold_body in arb_threshold_body(),
        ) {
            let exp_commitment = threshold_body.commitment();
            let body = SpendBody::Threshold(threshold_body);

            let receiver = spend_body_receiver(&body);

            prop_assert_eq!(receiver.scheme(), Zip273Scheme::BONSAI);
            prop_assert_eq!(receiver.commitment(), exp_commitment.as_bytes());
        }
    }

    #[test]
    fn key_indices_have_their_zip_333_range() {
        // ZIP 32 has 2^31 hardened child indices.
        const HARDENED_INDEX_COUNT: u32 = 1 << 31;
        assert_eq!(
            PqKeyIndex::from_u32(HARDENED_INDEX_COUNT - 1).map(PqKeyIndex::to_u32),
            Some(HARDENED_INDEX_COUNT - 1)
        );
        assert_eq!(PqKeyIndex::from_u32(HARDENED_INDEX_COUNT), None);
    }

    #[test]
    fn max_key_index_is_the_last_hardened_index() {
        // ZIP 32 has 2^31 hardened child indices.
        const HARDENED_INDEX_COUNT: u32 = 1 << 31;
        assert_eq!(PqKeyIndex::MAX.to_u32(), HARDENED_INDEX_COUNT - 1);
    }

    proptest! {
        #[test]
        fn pq_key_index_satisfies_bounded_index_laws(
            x in arb_pq_key_index(u32::MAX),
            n in any::<u32>(),
        ) {
            check_bounded_index_laws(x, n);
        }

        #[test]
        fn window_over_pq_key_index_equals_window_over_non_hardened_child_index(
            positions in arb_positions(),
            size in arb_window_size(),
        ) {
            let pq = positions
                .iter()
                .map(|p| PqKeyIndex::from_u32(*p).unwrap())
                .collect::<BTreeSet<_>>();
            let non_hardened = positions
                .iter()
                .map(|p| NonHardenedChildIndex::from_index(*p).unwrap())
                .collect::<BTreeSet<_>>();
            // Near the end of the index space, the window is clipped, or absent when the space
            // is exhausted; both index types must agree in each case.
            let pq_window = Window::compute(&pq, size)
                .map(|window| (window.start().to_u32(), window.last().to_u32()));
            let non_hardened_window = Window::compute(&non_hardened, size)
                .map(|window| (window.start().index(), window.last().index()));
            prop_assert_eq!(pq_window, non_hardened_window);
        }
    }
}

#[cfg(all(test, feature = "pq-transparent"))]
#[rustfmt::skip]
mod zip_0333;

#[cfg(all(test, feature = "pq-transparent"))]
mod derivation_tests {
    use alloc::{collections::BTreeMap, vec, vec::Vec};

    use secrecy::SecretVec;
    use transparent::{
        builder::{
            Error, PqInputInfo, PqSigner, PqSigningOutcome, PqSigningRequest, TransparentBuilder,
            TransparentSigningSet,
        },
        bundle::{
            OutPoint,
            pq::{
                Commitment, Output, Scheme,
                bonsai::{KeyMode, PublicKey, SigningKey, SigningSecret},
                verification::BonsaiSignatureChecker,
            },
        },
        pczt::PqKeyOrigin as PcztPqKeyOrigin,
        sighash::SignableTransparentInput,
    };
    use zcash_protocol::consensus::NetworkType;
    use zcash_script::script;
    use zip32::{
        AccountId, ChildIndex, Scope, fingerprint::SeedFingerprint, registered::SecretKey,
    };

    use super::{
        DerivationError, EXTERNAL_SCOPE_INDEX, INTERNAL_SCOPE_INDEX, KeyOrigin, KeyTree,
        MAX_SEED_BYTES, MIN_SEED_BYTES, PqKeyIndex, SeedSigner, SignError, derive_cryptovalue,
        derive_distinct_keys, derive_signing_key, public_key_receiver,
        tests::{external_origin, origin, origin_in, threshold_origin},
        zip_0333::{TEST_VECTORS, TestVector},
    };

    /// A seed of the shortest length ZIP 32 allows.
    const SEED: [u8; 32] = [7; 32];
    /// The signature digest that the tests sign. Its value is arbitrary.
    const DIGEST: [u8; 32] = [0x5a; 32];

    fn public_key(origin: &KeyOrigin) -> PublicKey {
        derive_signing_key(&SEED, origin).unwrap().public_key()
    }

    #[test]
    fn derivation_matches_the_zip_333_vectors() {
        for &TestVector {
            seed,
            network,
            account,
            scope,
            index,
            scheme,
            mode,
            k: exp_k,
            s: exp_s,
            public_key: exp_public_key,
            body: exp_body,
            receiver: exp_receiver,
        } in TEST_VECTORS
        {
            let network = match network {
                "mainnet" => NetworkType::Main,
                "testnet" => NetworkType::Test,
                "regtest" => NetworkType::Regtest,
                _ => panic!("unknown network in ZIP 333 vector: {network}"),
            };
            let scope = match u32::from(scope) {
                EXTERNAL_SCOPE_INDEX => Scope::External,
                INTERNAL_SCOPE_INDEX => Scope::Internal,
                _ => panic!("unknown scope in ZIP 333 vector: {scope}"),
            };
            let origin = KeyOrigin::zip333(
                network,
                AccountId::try_from(account).unwrap(),
                scope,
                PqKeyIndex::from_u32(index).unwrap(),
                Scheme::from_byte(scheme),
                KeyMode::from_byte(mode).unwrap(),
            );
            let signer = SeedSigner::new(SecretVec::new(seed.to_vec())).unwrap();

            let cryptovalue = derive_cryptovalue(seed, &origin).unwrap();
            let public_key = signer.public_key(&origin).unwrap();
            let body = public_key.single_key_body();
            let receiver = public_key_receiver(&public_key);

            let (k, rest) = cryptovalue.split_at(exp_k.len());
            let s = &rest[..exp_s.len()];
            assert_eq!(k, &exp_k, "{origin:?}: secret K");
            assert_eq!(s, &exp_s, "{origin:?}: public seed S");
            assert_eq!(
                public_key.as_bytes(),
                &exp_public_key,
                "{origin:?}: public key"
            );
            assert_eq!(body, exp_body, "{origin:?}: single-key body");
            assert_eq!(receiver.to_bytes(), exp_receiver, "{origin:?}: receiver");
        }
    }

    #[test]
    fn derivation_follows_the_zip_333_path() {
        let origin = origin(3, 5, KeyMode::Regular);
        // m_pq / 333' / coin_type' / account' / scope' / (index', [scheme, mode]), with
        // ZIP 333's constants written out and each level derived separately: the Testnet
        // coin type 1, account 3, the external scope 0, key index 5, Bonsai (1) and the
        // regular mode (0).
        let cryptovalue = SecretKey::from_subpath(b"Zcash PQ transparent keys", &SEED, 333, &[])
            .unwrap()
            .derive_child(ChildIndex::hardened(1))
            .derive_child(ChildIndex::hardened(3))
            .derive_child(ChildIndex::hardened(0))
            .derive_child_cryptovalue(ChildIndex::hardened(5), &[1, 0]);
        // `K` is bytes 0 to 39 and `S` bytes 40 to 59.
        let expected = SigningKey::from_seed(
            KeyMode::Regular,
            &SigningSecret::from_bytes(cryptovalue[..40].try_into().unwrap()),
            cryptovalue[40..60].try_into().unwrap(),
        );
        assert_eq!(public_key(&origin), expected.public_key());
    }

    #[test]
    fn derivation_follows_the_zip_48_path() {
        // m_pq / 48' / 1' / 3' / 133273' / 0' / (5', [1, 0]): the Testnet coin type,
        // account 3, the script type, the external branch, key index 5, Bonsai and the
        // regular mode.
        let cryptovalue = SecretKey::from_subpath(b"Zcash PQ transparent keys", &SEED, 48, &[])
            .unwrap()
            .derive_child(ChildIndex::hardened(1))
            .derive_child(ChildIndex::hardened(3))
            .derive_child(ChildIndex::hardened(133_273))
            .derive_child(ChildIndex::hardened(0))
            .derive_child_cryptovalue(ChildIndex::hardened(5), &[1, 0]);
        let expected = SigningKey::from_seed(
            KeyMode::Regular,
            &SigningSecret::from_bytes(cryptovalue[..40].try_into().unwrap()),
            cryptovalue[40..60].try_into().unwrap(),
        );
        assert_eq!(public_key(&threshold_origin(3, 5)), expected.public_key());
    }

    #[test]
    fn the_key_tree_selects_a_different_key() {
        let threshold = public_key(&threshold_origin(0, 0));
        assert_ne!(threshold, public_key(&origin(0, 0, KeyMode::Regular)));
        assert_ne!(threshold, public_key(&threshold_origin(0, 1)));
        assert_ne!(threshold, public_key(&threshold_origin(1, 0)));
    }

    #[test]
    fn account_index_mode_and_seed_each_select_a_different_key() {
        let base = public_key(&origin(0, 0, KeyMode::Regular));
        assert_ne!(public_key(&origin(1, 0, KeyMode::Regular)), base);
        assert_ne!(public_key(&origin(0, 1, KeyMode::Regular)), base);
        assert_ne!(public_key(&origin(0, 0, KeyMode::HighVolume)), base);
        let other_seed = derive_signing_key(&[8; 32], &origin(0, 0, KeyMode::Regular)).unwrap();
        assert_ne!(other_seed.public_key(), base);
        // Testnet and Regtest share a SLIP 44 coin type, so they share keys. The scope and
        // the scheme have only one derivable value each under ZIP 333 today.
        let regtest = KeyOrigin::zip333(
            NetworkType::Regtest,
            AccountId::ZERO,
            Scope::External,
            PqKeyIndex::ZERO,
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        assert_eq!(public_key(&regtest), base);
    }

    #[test]
    fn derivation_refuses_what_zip_333_forbids() {
        derivation_refuses_what_its_zip_forbids(KeyTree::Zip333);
        // Only the ZIP 333 tree has origins with the internal scope.
        let internal = KeyOrigin::zip333(
            NetworkType::Test,
            AccountId::ZERO,
            Scope::Internal,
            PqKeyIndex::ZERO,
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        assert_eq!(
            derive_signing_key(&SEED, &internal).err(),
            Some(DerivationError::InternalScope)
        );
    }

    #[test]
    fn derivation_refuses_what_zip_48_forbids() {
        derivation_refuses_what_its_zip_forbids(KeyTree::Zip48Threshold);
    }

    fn derivation_refuses_what_its_zip_forbids(tree: KeyTree) {
        let valid = origin_in(tree, 0, 0, KeyMode::Regular);
        let refuse = |seed: &[u8], origin: &KeyOrigin| derive_signing_key(seed, origin).err();
        assert_eq!(
            refuse(&[7; MIN_SEED_BYTES - 1], &valid),
            Some(DerivationError::InvalidSeed)
        );
        assert_eq!(
            refuse(&[7; MAX_SEED_BYTES + 1], &valid),
            Some(DerivationError::InvalidSeed)
        );
        let unknown = Scheme::from_byte(u8::MAX);
        let unknown_scheme = external_origin(
            tree,
            NetworkType::Test,
            valid.account(),
            valid.index(),
            unknown,
            valid.mode(),
        );
        assert_eq!(
            refuse(&SEED, &unknown_scheme),
            Some(DerivationError::UnsupportedScheme(unknown))
        );
        // The longest seed ZIP 32 allows is accepted.
        assert!(derive_signing_key(&[7; MAX_SEED_BYTES], &valid).is_ok());
    }

    #[test]
    fn a_mainnet_origin_in_the_zip_333_tree_derives_its_own_key() {
        a_mainnet_origin_derives_its_own_key(KeyTree::Zip333);
    }

    #[test]
    fn a_mainnet_origin_in_the_zip_48_tree_derives_its_own_key() {
        a_mainnet_origin_derives_its_own_key(KeyTree::Zip48Threshold);
    }

    /// Checks that a Mainnet origin in `tree` derives a key, and that the key differs from
    /// the key of the Testnet origin with the same account and key index.
    fn a_mainnet_origin_derives_its_own_key(tree: KeyTree) {
        let testnet = origin_in(tree, 3, 5, KeyMode::Regular);
        let mainnet = external_origin(
            tree,
            NetworkType::Main,
            testnet.account(),
            testnet.index(),
            testnet.scheme(),
            testnet.mode(),
        );
        let mainnet_key = derive_signing_key(&SEED, &mainnet)
            .expect("a Mainnet key can be derived")
            .public_key();
        assert_ne!(mainnet_key, public_key(&testnet));
    }

    /// The error type of the signing calls in these tests.
    #[derive(Debug, PartialEq)]
    enum TestError {
        Builder(Error),
        Signer(SignError),
    }

    impl From<Error> for TestError {
        fn from(e: Error) -> Self {
            Self::Builder(e)
        }
    }

    impl From<SignError> for TestError {
        fn from(e: SignError) -> Self {
            Self::Signer(e)
        }
    }

    #[test]
    fn a_derived_mainnet_key_spends_its_receiver() {
        let origin = KeyOrigin {
            network: NetworkType::Main,
            ..origin(0, 0, KeyMode::Regular)
        };
        let mut signer = SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&origin).unwrap();
        signer.register(origin, public_key);

        // The coin pays the receiver's scheme and commitment unchanged.
        let receiver = public_key_receiver(&public_key);
        let coin = Output::new(
            1u64,
            Scheme::from_byte(receiver.scheme().to_u8()),
            Commitment::from_bytes(*receiver.commitment()),
        );
        let mut builder = TransparentBuilder::empty();
        builder.add_pq_input(
            PqInputInfo::from_parts(
                OutPoint::fake(),
                coin.clone(),
                script::Code(public_key.single_key_body().to_vec()),
            )
            .unwrap(),
        );
        let signed = builder
            .build()
            .unwrap()
            .try_apply_signatures(
                |_| Ok::<_, TestError>(DIGEST),
                &TransparentSigningSet::new(),
                &signer,
            )
            .unwrap();
        let input = &signed.pq_inputs()[0];
        assert_eq!(
            coin.verify_spend(
                input.script_sig(),
                &BonsaiSignatureChecker::new(DIGEST, 0, input.sequence()),
            ),
            Ok(())
        );
    }

    #[test]
    fn a_derived_key_spends_two_of_its_coins() {
        let origin = origin(0, 0, KeyMode::Regular);
        let mut signer = SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&origin).unwrap();
        signer.register(origin, public_key);

        let receiver = public_key_receiver(&public_key);
        let coin = Output::new(
            1u64,
            Scheme::from_byte(receiver.scheme().to_u8()),
            Commitment::from_bytes(*receiver.commitment()),
        );
        let mut builder = TransparentBuilder::empty();
        for output_index in 0..2 {
            builder.add_pq_input(
                PqInputInfo::from_parts(
                    OutPoint::new([1; 32], output_index),
                    coin.clone(),
                    script::Code(public_key.single_key_body().to_vec()),
                )
                .unwrap(),
            );
        }
        // Each input signs a digest of its own.
        let digest = |index: usize| [0x60 + u8::try_from(index).unwrap(); 32];
        let signed = builder
            .build()
            .unwrap()
            .try_apply_signatures(
                |input| match input {
                    SignableTransparentInput::Pq(input) => {
                        Ok::<_, TestError>(digest(*input.index()))
                    }
                    SignableTransparentInput::Legacy(_) => {
                        panic!("the bundle has no legacy inputs")
                    }
                },
                &TransparentSigningSet::new(),
                &signer,
            )
            .unwrap();
        assert_eq!(signed.pq_inputs().len(), 2);
        for (index, input) in signed.pq_inputs().iter().enumerate() {
            assert_eq!(
                coin.verify_spend(
                    input.script_sig(),
                    &BonsaiSignatureChecker::new(digest(index), 0, input.sequence()),
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn the_signer_signs_only_for_registered_matching_keys() {
        let key_origin = origin(0, 0, KeyMode::Regular);
        let mut signer = SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&key_origin).unwrap();
        let request = PqSigningRequest::new(public_key, DIGEST);
        assert_eq!(signer.sign(&[request]), Ok(PqSigningOutcome::MissingKey(0)));

        // A pair whose public key belongs to another origin.
        let other = signer.public_key(&origin(0, 1, KeyMode::Regular)).unwrap();
        signer.register(key_origin, other);
        assert_eq!(
            signer.sign(&[PqSigningRequest::new(other, DIGEST)]),
            Err(SignError::KeyMismatch)
        );

        signer.register(key_origin, public_key);
        // The second request names a key that is not registered.
        let unregistered = signer.public_key(&origin(0, 2, KeyMode::Regular)).unwrap();
        assert_eq!(
            signer.sign(&[request, PqSigningRequest::new(unregistered, DIGEST)]),
            Ok(PqSigningOutcome::MissingKey(1))
        );
        match signer.sign(&[request]).unwrap() {
            PqSigningOutcome::Signed(signatures) => {
                assert_eq!(signatures.len(), 1);
                assert!(public_key.verify(&DIGEST, &signatures[0]));
            }
            PqSigningOutcome::MissingKey(_) => panic!("the key is registered"),
        }
    }

    /// The form of `origin` that a PCZT holds, with the seed fingerprint `fingerprint`.
    fn pczt_origin(fingerprint: [u8; 32], origin: &KeyOrigin) -> PcztPqKeyOrigin {
        PcztPqKeyOrigin::parse(
            fingerprint,
            u32::from(origin.tree().zip_number()),
            origin.registered_path(),
            origin.scheme().to_byte(),
            origin.mode().to_byte(),
        )
    }

    #[test]
    fn a_pczt_origin_is_read_only_for_the_seed_that_it_names() {
        let fingerprint = SeedFingerprint::from_seed(&SEED).unwrap();
        let read = |origin: &PcztPqKeyOrigin, network| {
            KeyOrigin::from_pczt_origin(origin, &fingerprint, network)
        };
        for origin in [
            origin(0, 3, KeyMode::Regular),
            origin(2, 0, KeyMode::HighVolume),
            threshold_origin(1, 4),
        ] {
            let own = pczt_origin(fingerprint.to_bytes(), &origin);
            assert_eq!(read(&own, NetworkType::Test), Some(origin));
            // The coin type of the path is the coin type of Testnet.
            assert_eq!(read(&own, NetworkType::Main), None);
            // The origin names another seed.
            let other_seed = pczt_origin([0; 32], &origin);
            assert_eq!(read(&other_seed, NetworkType::Test), None);

            let with = |zip_number: u32, scheme: u8, mode: u8| {
                PcztPqKeyOrigin::parse(
                    fingerprint.to_bytes(),
                    zip_number,
                    origin.registered_path(),
                    scheme,
                    mode,
                )
            };
            let zip_number = u32::from(origin.tree().zip_number());
            let (scheme, mode) = (origin.scheme().to_byte(), origin.mode().to_byte());
            assert_eq!(
                read(&with(zip_number, scheme, mode), NetworkType::Test),
                Some(origin)
            );
            // A ZIP number of no key tree, a scheme that is not Bonsai, and a mode that is
            // not a Bonsai key mode.
            assert_eq!(read(&with(32, scheme, mode), NetworkType::Test), None);
            assert_eq!(read(&with(zip_number, 2, mode), NetworkType::Test), None);
            assert_eq!(read(&with(zip_number, scheme, 2), NetworkType::Test), None);
        }
    }

    #[test]
    fn the_signer_registers_only_its_own_keys_of_a_pczt_input() {
        let mut signer = SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let fingerprint = SeedFingerprint::from_seed(&SEED).unwrap().to_bytes();
        let own = threshold_origin(0, 0);
        let own_key = signer.public_key(&own).unwrap();
        // The key of another member of the threshold wallet: its origin names another seed.
        let other_key = PublicKey::from_array([9; 40]);
        let key_origins = BTreeMap::from([
            (*own_key.as_bytes(), pczt_origin(fingerprint, &own)),
            (*other_key.as_bytes(), pczt_origin([1; 32], &own)),
        ]);
        assert_eq!(
            signer.register_pczt_origins(NetworkType::Test, &key_origins),
            Ok(vec![own_key])
        );
        // The keys are those of Testnet, so the signer registers none for Mainnet.
        let mut mainnet_signer = SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        assert_eq!(
            mainnet_signer.register_pczt_origins(NetworkType::Main, &key_origins),
            Ok(vec![])
        );
        let PqSigningOutcome::Signed(signatures) = signer
            .sign(&[PqSigningRequest::new(own_key, DIGEST)])
            .unwrap()
        else {
            panic!("the signer registered its own key");
        };
        assert!(own_key.verify(&DIGEST, &signatures[0]));
        assert_eq!(
            signer.sign(&[PqSigningRequest::new(other_key, DIGEST)]),
            Ok(PqSigningOutcome::MissingKey(0))
        );

        // An entry that names the seed of the signer, but holds a key that the seed does
        // not derive at that origin. The signer refuses the whole map, and registers none
        // of its keys.
        let wrong_key = signer.public_key(&threshold_origin(0, 1)).unwrap();
        let lying = BTreeMap::from([(*wrong_key.as_bytes(), pczt_origin(fingerprint, &own))]);
        assert_eq!(
            signer.register_pczt_origins(NetworkType::Test, &lying),
            Err(SignError::KeyMismatch)
        );
        assert_eq!(
            signer.sign(&[PqSigningRequest::new(wrong_key, DIGEST)]),
            Ok(PqSigningOutcome::MissingKey(0))
        );
    }

    #[test]
    fn a_pczt_origin_that_lies_about_a_registered_key_leaves_its_origin_registered() {
        let mut signer = SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let fingerprint = SeedFingerprint::from_seed(&SEED).unwrap().to_bytes();
        let own = threshold_origin(0, 0);
        let own_key = signer.public_key(&own).unwrap();
        signer.register(own, own_key);
        let lying = BTreeMap::from([(
            *own_key.as_bytes(),
            pczt_origin(fingerprint, &threshold_origin(0, 1)),
        )]);

        let registration = signer.register_pczt_origins(NetworkType::Test, &lying);

        assert_eq!(registration, Err(SignError::KeyMismatch));
        let PqSigningOutcome::Signed(signatures) = signer
            .sign(&[PqSigningRequest::new(own_key, DIGEST)])
            .unwrap()
        else {
            panic!("the origin registered before stays registered");
        };
        assert!(own_key.verify(&DIGEST, &signatures[0]));
    }

    #[test]
    fn a_pczt_entry_that_is_registered_already_is_checked_when_the_signer_signs() {
        let mut signer = SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let fingerprint = SeedFingerprint::from_seed(&SEED).unwrap().to_bytes();
        // `register` does not check its pair: this origin does not derive this key.
        let origin = threshold_origin(0, 0);
        let other_key = signer.public_key(&threshold_origin(0, 1)).unwrap();
        signer.register(origin, other_key);
        let same_pair =
            BTreeMap::from([(*other_key.as_bytes(), pczt_origin(fingerprint, &origin))]);

        let registration = signer.register_pczt_origins(NetworkType::Test, &same_pair);
        let signing = signer.sign(&[PqSigningRequest::new(other_key, DIGEST)]);

        // The signer derives no key for the registered pair, so it accepts the entry here,
        // and refuses the pair when it signs.
        assert_eq!(registration, Ok(vec![other_key]));
        assert_eq!(signing, Err(SignError::KeyMismatch));
    }

    #[test]
    fn the_signer_holds_each_registered_key_once_in_the_order_asked() {
        let mut signer = SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let origins = [threshold_origin(0, 0), threshold_origin(0, 1)];
        let registered = origins.map(|origin| {
            let key = signer.public_key(&origin).unwrap();
            signer.register(origin, key);
            key
        });
        let unregistered = signer.public_key(&threshold_origin(0, 2)).unwrap();
        let candidates = [registered[1], unregistered, registered[0], registered[1]];

        let held = signer.held_keys(&candidates);

        assert_eq!(held, Ok(vec![registered[1], registered[0]]));
    }

    #[test]
    fn the_signer_signs_with_a_registered_threshold_key() {
        let origin = threshold_origin(0, 0);
        let mut signer = SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&origin).unwrap();
        signer.register(origin, public_key);
        let PqSigningOutcome::Signed(signatures) = signer
            .sign(&[PqSigningRequest::new(public_key, DIGEST)])
            .unwrap()
        else {
            panic!("the signer holds the registered key");
        };
        assert!(public_key.verify(&DIGEST, &signatures[0]));
    }

    #[test]
    fn the_signer_derives_each_distinct_key_once() {
        let pair = |index| {
            let origin = origin(0, index, KeyMode::Regular);
            (public_key(&origin), origin)
        };
        let (first, second) = (pair(0), pair(1));
        let keys = derive_distinct_keys(&SEED, &[&first, &second, &first, &second]).unwrap();
        assert_eq!(
            keys.iter().map(SigningKey::public_key).collect::<Vec<_>>(),
            [first.0, second.0]
        );
    }

    #[test]
    fn the_signer_reports_a_registered_origin_it_cannot_derive() {
        let mut signer = SeedSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = public_key(&origin(0, 0, KeyMode::Regular));
        let internal = KeyOrigin::zip333(
            NetworkType::Test,
            AccountId::ZERO,
            Scope::Internal,
            PqKeyIndex::ZERO,
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        signer.register(internal, public_key);
        assert_eq!(
            signer.sign(&[PqSigningRequest::new(public_key, DIGEST)]),
            Err(SignError::Derivation(DerivationError::InternalScope))
        );
    }

    #[test]
    fn the_signer_requires_a_wallet_seed() {
        for len in [MIN_SEED_BYTES - 1, MAX_SEED_BYTES + 1] {
            assert_eq!(
                SeedSigner::new(SecretVec::new(vec![7; len])).err(),
                Some(DerivationError::InvalidSeed)
            );
        }
    }

    #[test]
    fn debug_hides_the_seed() {
        let signer = SeedSigner::new(SecretVec::new(vec![0xab; 32])).unwrap();
        assert_eq!(
            alloc::format!("{signer:?}"),
            "SeedSigner { registered_keys: 0, .. }"
        );
    }
}

#[cfg(test)]
mod viewing_key_tests {
    use alloc::vec::Vec;

    use nonempty::NonEmpty;
    use proptest::{collection, prelude::*};
    use transparent::bundle::pq::bonsai::{PublicKey, testing::arb_public_key};
    use zcash_address::unified::{
        Zip273Fvk, Zip273IndexMapping, Zip273IndexRecord, Zip273Receiver, Zip273Scheme,
        Zip273ScriptPattern,
    };
    use zcash_protocol::consensus::NetworkType;

    use super::{
        FullViewingKey, Mapped, PqKeyIndex, ReceiverConflict, ReceiverSet, ViewingKeyError,
        public_key_receiver,
        testing::arb_receiver_set,
        zip48::{ExportError, PolicyExport, encoding_examples, testing::arb_wallet_policy},
    };

    fn index(i: u32) -> PqKeyIndex {
        PqKeyIndex::from_u32(i).expect("the index is below 2^31")
    }

    /// The mapping with the given pairs of a diversifier index and an array index.
    fn mapping(pairs: &[(u32, u32)]) -> Zip273IndexMapping {
        let records: Vec<_> = pairs
            .iter()
            .map(|(j, i)| Zip273IndexRecord::from_parts(*j, *i).expect("the index is in range"))
            .collect();
        Zip273IndexMapping::from_records(&records).expect("the records are in order")
    }

    /// The viewing export of ZIP 48 with the given hexadecimal encoding.
    fn example(hex: &str) -> PolicyExport {
        PolicyExport::decode(NetworkType::Test, &hex::decode(hex).unwrap()).unwrap()
    }

    #[test]
    fn debug_output_of_a_receiver_set_and_of_a_conflict_omits_the_receivers() {
        let receiver = Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [0xAB; 32]);
        let pairs = [(index(0), receiver)];
        let set = ReceiverSet::from_parts(&[receiver], &pairs, &pairs).unwrap();
        let conflict = ReceiverSet::from_parts(&[], &pairs, &[(index(1), receiver)]).unwrap_err();

        assert_eq!(
            alloc::format!("{set:?}"),
            "ReceiverSet { monitored: 1, authorized: 1, children: 1 }"
        );
        assert_eq!(conflict, ReceiverConflict::Receiver(receiver));
        assert_eq!(alloc::format!("{conflict:?}"), "Receiver(\"...\")");
    }

    fn single_keys(count: u8) -> FullViewingKey {
        let keys = (0..count).map(|byte| PublicKey::from_array([byte; 40]));
        FullViewingKey::single_key(NonEmpty::collect(keys).unwrap()).unwrap()
    }

    fn check(
        item: &FullViewingKey,
        index_mapping: Option<Zip273IndexMapping>,
    ) -> Result<(), ViewingKeyError> {
        Mapped {
            item: item.clone(),
            index_mapping,
        }
        .check()
    }

    proptest! {
        #[test]
        fn a_single_key_item_survives_its_encoding_and_gives_the_receiver_of_each_key(
            keys in collection::vec(arb_public_key(), 1..=5),
        ) {
            let exp_receivers: Vec<_> = keys.iter().map(public_key_receiver).collect();
            let exp_item =
                FullViewingKey::single_key(NonEmpty::from_vec(keys).unwrap()).unwrap();

            let encoded = exp_item.to_item().unwrap();
            let item = FullViewingKey::from_item(&encoded).unwrap();
            let receivers: Vec<_> = item.receivers().unwrap().receivers().collect();

            prop_assert_eq!(&item, &exp_item);
            prop_assert_eq!(receivers, exp_receivers);
        }

        #[test]
        fn a_threshold_item_gives_the_commitments_of_its_policy(policy in arb_wallet_policy()) {
            let exp_commitments: Vec<_> = policy
                .address_indices()
                .map(|i| *policy.commitment(i).unwrap().as_bytes())
                .collect();
            let last = policy.address_indices().last().unwrap();
            let exp_item = FullViewingKey::threshold(
                policy.export_range(PqKeyIndex::ZERO..=last, |_| false).unwrap(),
            );

            let encoded = exp_item.to_item().unwrap();
            let item = FullViewingKey::from_item(&encoded).unwrap();
            let commitments: Vec<_> = item
                .receivers()
                .unwrap()
                .receivers()
                .map(|receiver| *receiver.commitment())
                .collect();

            prop_assert_eq!(&item, &exp_item);
            prop_assert_eq!(commitments, exp_commitments);
        }

        #[test]
        fn the_merge_of_two_sets_does_not_depend_on_their_order(
            a in arb_receiver_set(),
            b in arb_receiver_set(),
        ) {
            let ab = a.merge(&b);
            let ba = b.merge(&a);

            prop_assert_eq!(ab.is_ok(), ba.is_ok());
            prop_assert_eq!(ab.ok(), ba.ok());
        }

        #[test]
        fn the_merge_of_three_sets_does_not_depend_on_their_grouping(
            a in arb_receiver_set(),
            b in arb_receiver_set(),
            c in arb_receiver_set(),
        ) {
            let left = a.merge(&b).and_then(|ab| ab.merge(&c)).ok();
            let right = b.merge(&c).and_then(|bc| a.merge(&bc)).ok();

            prop_assert_eq!(left, right);
        }

        #[test]
        fn a_set_subsumes_another_exactly_when_the_merge_adds_nothing(
            a in arb_receiver_set(),
            b in arb_receiver_set(),
        ) {
            let merged = a.merge(&b);

            prop_assert_eq!(a.subsumes(&b), merged.as_ref() == Ok(&a));
            if let Ok(merged) = merged {
                prop_assert!(merged.subsumes(&a) && merged.subsumes(&b));
            }
            prop_assert_eq!(a.merge(&a), Ok(a));
        }
    }

    #[test]
    fn a_threshold_item_belongs_only_to_the_network_that_its_policy_names() {
        let item = FullViewingKey::threshold(example(encoding_examples::POLICY));
        let encoded = item.to_item().unwrap();

        let parsed = FullViewingKey::from_item(&encoded).unwrap();

        assert_eq!(parsed, item);
        assert_eq!(
            parsed.check_network(NetworkType::Main),
            Err(ViewingKeyError::Policy(ExportError::Network))
        );
        assert_eq!(parsed.check_network(NetworkType::Test), Ok(()));
        assert_eq!(parsed.check_network(NetworkType::Regtest), Ok(()));
    }

    #[test]
    fn an_entry_count_that_counts_the_longest_key_list_is_rejected() {
        // The first cosigner of the example has two keys, and the second cosigner has one.
        let policy = hex::decode(encoding_examples::POLICY).unwrap();
        let encoded = Zip273Fvk::from_parts(
            Zip273Scheme::BONSAI,
            Zip273ScriptPattern::ZIP48_THRESHOLD,
            2,
            &policy,
        )
        .unwrap();

        assert_eq!(
            FullViewingKey::from_item(&encoded),
            Err(ViewingKeyError::EntryCount {
                declared: 2,
                actual: 1
            })
        );
    }

    #[test]
    fn a_mapping_is_accepted_only_if_it_authorizes_index_0_or_no_index() {
        let one = single_keys(1);
        let two = single_keys(2);

        assert_eq!(check(&one, None), Ok(()));
        assert_eq!(check(&two, Some(mapping(&[]))), Ok(()));
        assert_eq!(check(&two, Some(mapping(&[(0, 1)]))), Ok(()));
        assert_eq!(
            check(&two, None),
            Err(ViewingKeyError::IndexNotPermitted(1))
        );
        assert_eq!(
            check(&two, Some(mapping(&[(1, 1)]))),
            Err(ViewingKeyError::IndexNotPermitted(1))
        );
    }

    #[test]
    fn a_policy_that_starts_at_child_9_is_accepted_only_with_an_empty_mapping() {
        let item = FullViewingKey::threshold(example(encoding_examples::PARTIAL));

        assert_eq!(check(&item, Some(mapping(&[]))), Ok(()));
        assert_eq!(
            check(&item, None),
            Err(ViewingKeyError::MissingIndexMapping)
        );
        assert_eq!(
            check(&item, Some(mapping(&[(9, 0)]))),
            Err(ViewingKeyError::IndexNotPermitted(9))
        );
        assert_eq!(
            check(&item, Some(mapping(&[(0, 0)]))),
            Err(ViewingKeyError::ChildMismatch {
                diversifier_index: 0,
                child: index(9)
            })
        );
    }

    #[test]
    fn an_unsupported_item_accepts_every_mapping_and_gives_no_receivers() {
        let encoded = Zip273Fvk::from_parts(
            Zip273Scheme::BONSAI,
            Zip273ScriptPattern::from_u8(0xFF),
            Zip273Fvk::MAX_ENTRIES,
            &[7],
        )
        .unwrap();
        let item = FullViewingKey::from_item(&encoded).unwrap();
        let with = |index_mapping| Mapped {
            item: item.clone(),
            index_mapping,
        };
        let implicit = with(None);
        let sparse = with(Some(mapping(&[(5, 7)])));
        let empty = with(Some(mapping(&[])));

        assert_eq!(item.receivers(), None);
        assert_eq!(item.to_item().as_ref(), Ok(&encoded));
        for mapped in [&implicit, &sparse, &empty] {
            assert_eq!(mapped.check(), Ok(()));
            assert!(mapped.subsumes(mapped));
            assert!(mapped.subsumes(&empty));
        }
        assert!(!implicit.subsumes(&sparse));
        assert!(!sparse.subsumes(&implicit));
        assert!(!empty.subsumes(&sparse));
    }

    #[test]
    fn a_longer_export_of_a_policy_subsumes_a_shorter_one_that_starts_later() {
        proptest!(|(policy in arb_wallet_policy())| {
            let last = policy.address_indices().last().unwrap();
            let export = |start, disclose: bool| Mapped {
                item: FullViewingKey::threshold(
                    policy.export_range(start..=last, |_| disclose).unwrap(),
                ),
                index_mapping: Some(mapping(&[])),
            };
            let all = export(PqKeyIndex::ZERO, false);
            let tail = export(last, false);

            prop_assert!(all.subsumes(&tail));
            prop_assert_eq!(tail.subsumes(&all), last == PqKeyIndex::ZERO);
            prop_assert!(export(last, true).subsumes(&tail));
            prop_assert!(!all.subsumes(&export(last, true)));
        });
    }

    #[test]
    fn overlapping_exports_for_monitoring_merge_without_authority() {
        // The example of ZIP 316: one export covers children 9 and 10, another covers children
        // 10 and 11, and both have empty mappings.
        let receiver = |byte| Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [byte; 32]);
        let at = |child: u8| (index(child.into()), receiver(child));
        let first = ReceiverSet::from_parts(&[], &[], &[at(9), at(10)]).unwrap();
        let second = ReceiverSet::from_parts(&[], &[], &[at(10), at(11)]).unwrap();

        let merged = first.merge(&second).unwrap();

        assert_eq!(Ok(&merged), second.merge(&first).as_ref());
        assert_eq!(merged.monitored().len(), 3);
        assert!(merged.authorized().is_empty());
    }

    #[test]
    fn a_known_child_number_conflicts_with_authority_at_another_index_in_either_order() {
        let receiver = |byte| Zip273Receiver::from_parts(Zip273Scheme::BONSAI, [byte; 32]);
        let known = ReceiverSet::from_parts(&[], &[], &[(index(9), receiver(9))]).unwrap();
        let other_index = ReceiverSet::from_parts(&[], &[(index(0), receiver(9))], &[]).unwrap();
        let other_receiver = ReceiverSet::from_parts(&[], &[(index(9), receiver(1))], &[]).unwrap();

        let exp_receiver = Err(ReceiverConflict::Receiver(receiver(9)));
        let exp_index = Err(ReceiverConflict::Index(index(9)));
        assert_eq!(known.merge(&other_index), exp_receiver);
        assert_eq!(other_index.merge(&known), exp_receiver);
        assert_eq!(known.merge(&other_receiver), exp_index);
        assert_eq!(other_receiver.merge(&known), exp_index);
    }
}
