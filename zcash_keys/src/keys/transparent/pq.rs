//! Post-quantum transparent keys and receivers, derived from a wallet seed. [ZIP 333]
//! specifies the keys of single-key addresses, and the draft Revision 1 of [ZIP 48]
//! specifies the keys of threshold wallets. [`PqKeyTree`] names the two key trees.
//!
//! The key indices, key trees, key origins, and receivers of post-quantum transparent keys
//! are available without the `pq-transparent` feature. That feature adds the derivation of
//! keys from a wallet seed and a signer for post-quantum transparent inputs.
//!
//! A key can be derived for Mainnet, Testnet, or Regtest. The path of each key holds the
//! coin type of its network. Testnet and Regtest share a coin type, so they share keys.
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333
//! [ZIP 48]: https://zips.z.cash/zip-0048

use alloc::vec::Vec;
use core::fmt;

use transparent::bundle::pq::{
    Commitment, Output, Scheme, SpendBody,
    bonsai::{KeyMode, PublicKey},
};
use zcash_address::unified::{Zip273Receiver, Zip273Scheme};
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zip32::{AccountId, Scope, fingerprint::SeedFingerprint};

use super::window::BoundedIndex;

#[cfg(feature = "pq-transparent")]
use {
    alloc::collections::{BTreeMap, BTreeSet},
    secrecy::{ExposeSecret, SecretVec, zeroize::Zeroizing},
    transparent::{
        builder::{PqSigner, PqSigningOutcome, PqSigningRequest},
        bundle::pq::bonsai::{
            PUBLIC_KEY_BYTES, PUBLIC_SEED_BYTES, SECRET_BYTES, SigningKey, SigningSecret,
        },
    },
    zip32::{
        ChildIndex,
        registered::{DerivationError, PathElement, cryptovalue_from_subpath},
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
pub enum PqKeyTree {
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

impl PqKeyTree {
    /// Returns the ZIP number of the key tree: the path element after `m_pq`. It is 333
    /// for [`PqKeyTree::Zip333`] and 48 for [`PqKeyTree::Zip48Threshold`].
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
/// [`PqKeyOrigin::from_registered_path`]: the path is not a path of a [`PqKeyTree`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqKeyPathError {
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
    /// The element after the account of a key of [`PqKeyTree::Zip48Threshold`] is not
    /// `PQScriptType` of the draft Revision 1 of ZIP 48.
    WrongScriptType,
    /// The key index is not a [`PqKeyIndex`]: it is 2<sup>31</sup> or more.
    InvalidKeyIndex,
}

impl fmt::Display for PqKeyPathError {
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

impl core::error::Error for PqKeyPathError {}

/// The origin of a post-quantum transparent key: its key tree, and its path in that tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqKeyOrigin {
    tree: PqKeyTree,
    network: NetworkType,
    account: AccountId,
    // Invariant: `scope` is a scope that `tree` defines. The key tree of ZIP 48 defines
    // only the external scope.
    scope: Scope,
    index: PqKeyIndex,
    scheme: Scheme,
    mode: KeyMode,
}

impl PqKeyOrigin {
    /// Constructs the origin of a key in the key tree of [ZIP 333].
    ///
    /// - Preconditions: none.
    /// - Inputs: `network`, `account`, `scope` and `index` name the path of the key.
    ///   `scheme` and `mode` are its signature scheme and its key mode. [ZIP 333] requires
    ///   a wallet to use one mode for all keys of an account, and to record that mode. The
    ///   mode is [`KeyMode::default`], the regular mode, unless the user of the wallet
    ///   chooses the high-volume mode. This function does not check that requirement.
    /// - Outputs: the origin. Its key tree is [`PqKeyTree::Zip333`].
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
            tree: PqKeyTree::Zip333,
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
    /// - Outputs: the origin. Its key tree is [`PqKeyTree::Zip48Threshold`]. Its scope is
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
            tree: PqKeyTree::Zip48Threshold,
            network,
            account,
            scope: Scope::External,
            index,
            scheme,
            mode,
        }
    }

    /// Returns the key tree.
    pub fn tree(&self) -> PqKeyTree {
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

    /// Returns the scope. In [`PqKeyTree::Zip48Threshold`], the scope is the `change`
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
    /// - Outputs: the elements that [`PqKeyTree`] specifies for the key tree of the origin.
    ///   The first element is the SLIP 44 coin type of the network, and the last element is
    ///   the key index:
    ///   - [`PqKeyTree::Zip333`]: `[coin_type, account, scope, key_index]`.
    ///   - [`PqKeyTree::Zip48Threshold`]: `[coin_type, account, 133273, scope, key_index]`.
    ///
    ///   The scope element is 0 for the external scope and 1 for the internal scope. It is
    ///   always 0 in [`PqKeyTree::Zip48Threshold`]. With [`Self::tree`], [`Self::scheme`]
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
            PqKeyTree::Zip333 => [coin_type, account, scope, key_index].to_vec(),
            PqKeyTree::Zip48Threshold => {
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
    ///   - [`PqKeyPathError::UnknownZipNumber`] if no [`PqKeyTree`] has `zip_number`;
    ///   - [`PqKeyPathError::WrongLength`] if `path` does not have the number of elements
    ///     that the key tree specifies;
    ///   - [`PqKeyPathError::WrongCoinType`] if the first element is not the coin type of
    ///     `network`;
    ///   - [`PqKeyPathError::InvalidAccount`] if the account is 2<sup>31</sup> or more;
    ///   - [`PqKeyPathError::InvalidScope`] if the scope element is not the child index of
    ///     a scope that the key tree defines: 0 or 1 in [`PqKeyTree::Zip333`], and 0 in
    ///     [`PqKeyTree::Zip48Threshold`];
    ///   - [`PqKeyPathError::WrongScriptType`] if the element after the account of a key
    ///     of [`PqKeyTree::Zip48Threshold`] is not 133273;
    ///   - [`PqKeyPathError::InvalidKeyIndex`] if the key index is 2<sup>31</sup> or more.
    ///
    ///   The scheme and the mode are not checked.
    /// - Side effects: none.
    pub fn from_registered_path(
        network: NetworkType,
        zip_number: u32,
        path: &[u32],
        scheme: Scheme,
        mode: KeyMode,
    ) -> Result<Self, PqKeyPathError> {
        let tree = PqKeyTree::from_zip_number(zip_number)
            .ok_or(PqKeyPathError::UnknownZipNumber(zip_number))?;
        let (coin_type, account, scope, key_index) = match (tree, path) {
            (PqKeyTree::Zip333, &[coin_type, account, scope, key_index]) => {
                let scope = match scope {
                    EXTERNAL_SCOPE_INDEX => Scope::External,
                    INTERNAL_SCOPE_INDEX => Scope::Internal,
                    _ => return Err(PqKeyPathError::InvalidScope),
                };
                (coin_type, account, scope, key_index)
            }
            (PqKeyTree::Zip48Threshold, &[coin_type, account, script_type, scope, key_index]) => {
                if script_type != ZIP_48_PQ_SCRIPT_TYPE {
                    return Err(PqKeyPathError::WrongScriptType);
                }
                if scope != EXTERNAL_SCOPE_INDEX {
                    return Err(PqKeyPathError::InvalidScope);
                }
                (coin_type, account, Scope::External, key_index)
            }
            _ => return Err(PqKeyPathError::WrongLength),
        };
        if coin_type != network.coin_type() {
            return Err(PqKeyPathError::WrongCoinType);
        }
        let account = AccountId::try_from(account).map_err(|_| PqKeyPathError::InvalidAccount)?;
        let index = PqKeyIndex::from_u32(key_index).ok_or(PqKeyPathError::InvalidKeyIndex)?;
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
    /// This function checks the first condition. `SeedPqSigner`, which the `pq-transparent`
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
pub enum PqDerivationError {
    /// The seed is not a ZIP 32 wallet seed: it is shorter than [`MIN_SEED_BYTES`] or
    /// longer than [`MAX_SEED_BYTES`].
    InvalidSeed,
    /// Neither ZIP defines a key for this signature scheme.
    UnsupportedScheme(Scheme),
    /// No key of the internal scope may be derived: ZIP 333's initial restrictions exclude
    /// the internal scope. An origin in [`PqKeyTree::Zip48Threshold`] never has the
    /// internal scope.
    InternalScope,
}

#[cfg(feature = "pq-transparent")]
impl fmt::Display for PqDerivationError {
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
impl core::error::Error for PqDerivationError {}

/// Derives the secret ZIP 32 cryptovalue for either key tree.
#[cfg(feature = "pq-transparent")]
fn derive_cryptovalue(
    seed: &[u8],
    origin: &PqKeyOrigin,
) -> Result<Zeroizing<[u8; CRYPTOVALUE_BYTES]>, PqDerivationError> {
    if origin.scope != Scope::External {
        Err(PqDerivationError::InternalScope)
    } else if origin.scheme != Scheme::BONSAI {
        Err(PqDerivationError::UnsupportedScheme(origin.scheme))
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
                DerivationError::SeedInvalid => PqDerivationError::InvalidSeed,
                // The context string is a valid constant, and the subpath is not empty.
                DerivationError::ContextStringInvalid | DerivationError::SubpathEmpty => {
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
/// - [`PqDerivationError::InternalScope`] if the scope of `origin` is internal;
/// - [`PqDerivationError::UnsupportedScheme`] if the scheme of `origin` is not Bonsai;
/// - [`PqDerivationError::InvalidSeed`] if `seed` is not a ZIP 32 wallet seed.
///
/// Side effects: none.
#[cfg(feature = "pq-transparent")]
fn derive_signing_key(seed: &[u8], origin: &PqKeyOrigin) -> Result<SigningKey, PqDerivationError> {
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
pub fn pq_receiver(public_key: &PublicKey) -> Zip273Receiver {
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
/// [`UnifiedAddress::from_pq_p2sh_receiver`] produces the Unified Address of the receiver.
///
/// [ZIP 273]: https://zips.z.cash/zip-0273#pq-outputs
/// [ZIP 48]: https://zips.z.cash/zip-0048
/// [`ThresholdBody::new`]: transparent::bundle::pq::threshold::ThresholdBody::new
/// [`ThresholdBody::parse`]: transparent::bundle::pq::threshold::ThresholdBody::parse
/// [`ThresholdBody::has_sorted_keys`]: transparent::bundle::pq::threshold::ThresholdBody::has_sorted_keys
/// [`UnifiedAddress::from_pq_p2sh_receiver`]: crate::address::UnifiedAddress::from_pq_p2sh_receiver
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

/// An error of a [`SeedPqSigner`].
#[cfg(feature = "pq-transparent")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqSignError {
    /// The key of a registered origin could not be derived.
    Derivation(PqDerivationError),
    /// The key derived for a registered origin does not have the public key registered
    /// with it.
    KeyMismatch,
}

#[cfg(feature = "pq-transparent")]
impl fmt::Display for PqSignError {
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
impl core::error::Error for PqSignError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Derivation(e) => Some(e),
            Self::KeyMismatch => None,
        }
    }
}

/// A [`PqSigner`] that holds a wallet seed and derives the post-quantum transparent keys
/// of each [`PqKeyTree`] from the seed.
///
/// The signer signs for the public keys registered with [`Self::register`]. In each
/// [`PqSigner::sign`] call, it derives each key that the requests name once, and erases
/// every derived key before it returns. Its [`Debug`] output shows only how many keys are
/// registered.
#[cfg(feature = "pq-transparent")]
pub struct SeedPqSigner {
    seed: SecretVec<u8>,
    keys: Vec<(PublicKey, PqKeyOrigin)>,
}

#[cfg(feature = "pq-transparent")]
impl SeedPqSigner {
    /// Constructs a signer for `seed`, with no keys registered.
    ///
    /// # Errors
    ///
    /// Returns [`PqDerivationError::InvalidSeed`] if `seed` is not a ZIP 32 wallet seed.
    pub fn new(seed: SecretVec<u8>) -> Result<Self, PqDerivationError> {
        if (MIN_SEED_BYTES..=MAX_SEED_BYTES).contains(&seed.expose_secret().len()) {
            Ok(Self {
                seed,
                keys: Vec::new(),
            })
        } else {
            Err(PqDerivationError::InvalidSeed)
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
    /// Returns a [`PqDerivationError`] in each case in which the ZIP of the key tree of
    /// `origin` requires a signer to refuse to derive the key.
    pub fn public_key(&self, origin: &PqKeyOrigin) -> Result<PublicKey, PqDerivationError> {
        derive_signing_key(self.seed.expose_secret(), origin).map(|key| key.public_key())
    }

    /// Registers `public_key` as the public key of the key of `origin`, replacing any
    /// origin registered for it before.
    ///
    /// The signer checks the pair when it signs, and refuses a pair whose derived key does
    /// not have `public_key`.
    pub fn register(&mut self, origin: PqKeyOrigin, public_key: PublicKey) {
        self.keys
            .retain(|(registered, _)| *registered != public_key);
        self.keys.push((public_key, origin));
    }

    /// Registers the keys of one PQ input of a PCZT that name the seed of this signer, and
    /// returns them.
    ///
    /// This method and [`PqSigner::sign`] together apply both conditions under which
    /// [ZIP 333] and the draft Revision 1 of [ZIP 48] let a signer sign with a key of a
    /// PCZT input: see [`PqKeyOrigin::from_pczt_origin`].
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
    /// - Outputs: the key of each entry that [`PqKeyOrigin::from_pczt_origin`] accepts for
    ///   the fingerprint of the seed of this signer, in the order of the map. The other
    ///   entries belong to other signers, or this signer cannot derive them. A caller
    ///   that signs a PCZT gives each returned key, with the index of the input, to the
    ///   Signer role. The errors are:
    ///   - [`PqSignError::Derivation`] if the signer cannot derive the key of an accepted
    ///     entry;
    ///   - [`PqSignError::KeyMismatch`] if the key that the seed derives at the origin of an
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
    ) -> Result<Vec<PublicKey>, PqSignError> {
        let seed_fingerprint = self.seed_fingerprint();
        let own_entries = key_origins
            .iter()
            .filter_map(|(public_key, origin)| {
                PqKeyOrigin::from_pczt_origin(origin, &seed_fingerprint, network)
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
                    .map_err(PqSignError::Derivation)?;
                if derived.public_key() == *public_key {
                    Ok((*public_key, *origin))
                } else {
                    Err(PqSignError::KeyMismatch)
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
impl fmt::Debug for SeedPqSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeedPqSigner")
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
/// - [`PqSignError::Derivation`] if the key of an origin cannot be derived.
/// - [`PqSignError::KeyMismatch`] if the key derived for an origin does not have the
///   public key registered with it.
#[cfg(feature = "pq-transparent")]
fn derive_distinct_keys(
    seed: &[u8],
    registered: &[&(PublicKey, PqKeyOrigin)],
) -> Result<Vec<SigningKey>, PqSignError> {
    registered.iter().try_fold(
        Vec::new(),
        |mut keys: Vec<SigningKey>, (public_key, origin)| {
            if keys.iter().all(|key| key.public_key() != *public_key) {
                let key = derive_signing_key(seed, origin).map_err(PqSignError::Derivation)?;
                if key.public_key() == *public_key {
                    keys.push(key);
                } else {
                    return Err(PqSignError::KeyMismatch);
                }
            }
            Ok(keys)
        },
    )
}

#[cfg(feature = "pq-transparent")]
impl PqSigner for SeedPqSigner {
    type Error = PqSignError;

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
    /// - [`PqSignError::Derivation`] if the key of a registered origin cannot be derived.
    /// - [`PqSignError::KeyMismatch`] if the key derived for a registered origin does not
    ///   have the public key registered with it.
    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, PqSignError> {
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
    fn held_keys(&self, candidates: &[PublicKey]) -> Result<Vec<PublicKey>, PqSignError> {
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

/// Proptest strategies for the types of this module.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::prelude::*;

    use super::PqKeyIndex;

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
        PqKeyIndex, PqKeyOrigin, PqKeyPathError, PqKeyTree, output_receiver, pczt_output_receiver,
        pq_receiver, receiver_output, scope_index, spend_body_receiver, testing::arb_pq_key_index,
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
        tree: PqKeyTree,
        network: NetworkType,
        account: AccountId,
        index: PqKeyIndex,
        scheme: Scheme,
        mode: KeyMode,
    ) -> PqKeyOrigin {
        match tree {
            PqKeyTree::Zip333 => {
                PqKeyOrigin::zip333(network, account, Scope::External, index, scheme, mode)
            }
            PqKeyTree::Zip48Threshold => {
                PqKeyOrigin::zip48_threshold(network, account, index, scheme, mode)
            }
        }
    }

    /// A Testnet origin in `tree` with the external scope and the Bonsai scheme.
    pub(super) fn origin_in(
        tree: PqKeyTree,
        account: u32,
        index: u32,
        mode: KeyMode,
    ) -> PqKeyOrigin {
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
    pub(super) fn origin(account: u32, index: u32, mode: KeyMode) -> PqKeyOrigin {
        origin_in(PqKeyTree::Zip333, account, index, mode)
    }

    /// An origin in the key tree of ZIP 48, in the regular mode.
    pub(super) fn threshold_origin(account: u32, index: u32) -> PqKeyOrigin {
        origin_in(PqKeyTree::Zip48Threshold, account, index, KeyMode::Regular)
    }

    #[test]
    fn key_trees_have_their_zip_numbers() {
        assert_eq!(PqKeyTree::Zip333.zip_number(), 333);
        assert_eq!(PqKeyTree::Zip48Threshold.zip_number(), 48);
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
        let internal = PqKeyOrigin::zip333(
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
        assert_eq!(origin.tree(), PqKeyTree::Zip48Threshold);
        assert_eq!(origin.scope(), Scope::External);
    }

    #[test]
    fn parsing_accepts_only_the_paths_of_a_key_tree() {
        let parse = |zip_number, path: &[u32]| {
            PqKeyOrigin::from_registered_path(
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
        assert_eq!(parse(333, &[1, 0, 2, 5]), Err(PqKeyPathError::InvalidScope));
        assert_eq!(parse(333, &[1, 0, 0]), Err(PqKeyPathError::WrongLength));
        assert_eq!(
            parse(333, &[1, 0, 0, 5, 0]),
            Err(PqKeyPathError::WrongLength)
        );
        // ZIP 48 Revision 1: coin type, account, script type 133273, change 0, key index.
        assert_eq!(
            parse(48, &[1, 2, 133_273, 0, 5]),
            Ok(threshold_origin(2, 5))
        );
        assert_eq!(
            parse(48, &[1, 2, 133_272, 0, 5]),
            Err(PqKeyPathError::WrongScriptType)
        );
        assert_eq!(
            parse(48, &[1, 2, 133_273, 1, 5]),
            Err(PqKeyPathError::InvalidScope)
        );
        assert_eq!(
            parse(48, &[1, 2, 133_273, 0]),
            Err(PqKeyPathError::WrongLength)
        );
        assert_eq!(parse(48, &[1, 2, 0, 5]), Err(PqKeyPathError::WrongLength));
        // Another ZIP number has no key tree.
        assert_eq!(
            parse(999, &[1, 7]),
            Err(PqKeyPathError::UnknownZipNumber(999))
        );
        assert_eq!(
            parse(334, &[1, 0, 0, 5]),
            Err(PqKeyPathError::UnknownZipNumber(334))
        );
        // The coin type comes first and matches the network.
        assert_eq!(
            parse(333, &[133, 0, 0, 5]),
            Err(PqKeyPathError::WrongCoinType)
        );
        assert_eq!(
            parse(48, &[133, 0, 133_273, 0, 5]),
            Err(PqKeyPathError::WrongCoinType)
        );
        // The account and the key index are below 2^31.
        assert_eq!(
            parse(333, &[1, 1 << 31, 0, 5]),
            Err(PqKeyPathError::InvalidAccount)
        );
        assert_eq!(
            parse(48, &[1, 0, 133_273, 0, 1 << 31]),
            Err(PqKeyPathError::InvalidKeyIndex)
        );
        // Testnet and Regtest share a coin type.
        assert_eq!(
            PqKeyOrigin::from_registered_path(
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
                Some(scope) => PqKeyOrigin::zip333(network, account, scope, index, scheme, mode),
                None => PqKeyOrigin::zip48_threshold(network, account, index, scheme, mode),
            };
            let zip_number = u32::from(exp_origin.tree().zip_number());
            let path = exp_origin.registered_path();

            let origin =
                PqKeyOrigin::from_registered_path(network, zip_number, &path, scheme, mode);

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
        let receiver = pq_receiver(&public_key);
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
        EXTERNAL_SCOPE_INDEX, INTERNAL_SCOPE_INDEX, MAX_SEED_BYTES, MIN_SEED_BYTES,
        PqDerivationError, PqKeyIndex, PqKeyOrigin, PqKeyTree, PqSignError, SeedPqSigner,
        derive_cryptovalue, derive_distinct_keys, derive_signing_key, pq_receiver,
        tests::{external_origin, origin, origin_in, threshold_origin},
        zip_0333::{TEST_VECTORS, TestVector},
    };

    /// A seed of the shortest length ZIP 32 allows.
    const SEED: [u8; 32] = [7; 32];
    /// The signature digest that the tests sign. Its value is arbitrary.
    const DIGEST: [u8; 32] = [0x5a; 32];

    fn public_key(origin: &PqKeyOrigin) -> PublicKey {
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
            let origin = PqKeyOrigin::zip333(
                network,
                AccountId::try_from(account).unwrap(),
                scope,
                PqKeyIndex::from_u32(index).unwrap(),
                Scheme::from_byte(scheme),
                KeyMode::from_byte(mode).unwrap(),
            );
            let signer = SeedPqSigner::new(SecretVec::new(seed.to_vec())).unwrap();

            let cryptovalue = derive_cryptovalue(seed, &origin).unwrap();
            let public_key = signer.public_key(&origin).unwrap();
            let body = public_key.single_key_body();
            let receiver = pq_receiver(&public_key);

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
        let regtest = PqKeyOrigin::zip333(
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
        derivation_refuses_what_its_zip_forbids(PqKeyTree::Zip333);
        // Only the ZIP 333 tree has origins with the internal scope.
        let internal = PqKeyOrigin::zip333(
            NetworkType::Test,
            AccountId::ZERO,
            Scope::Internal,
            PqKeyIndex::ZERO,
            Scheme::BONSAI,
            KeyMode::Regular,
        );
        assert_eq!(
            derive_signing_key(&SEED, &internal).err(),
            Some(PqDerivationError::InternalScope)
        );
    }

    #[test]
    fn derivation_refuses_what_zip_48_forbids() {
        derivation_refuses_what_its_zip_forbids(PqKeyTree::Zip48Threshold);
    }

    fn derivation_refuses_what_its_zip_forbids(tree: PqKeyTree) {
        let valid = origin_in(tree, 0, 0, KeyMode::Regular);
        let refuse = |seed: &[u8], origin: &PqKeyOrigin| derive_signing_key(seed, origin).err();
        assert_eq!(
            refuse(&[7; MIN_SEED_BYTES - 1], &valid),
            Some(PqDerivationError::InvalidSeed)
        );
        assert_eq!(
            refuse(&[7; MAX_SEED_BYTES + 1], &valid),
            Some(PqDerivationError::InvalidSeed)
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
            Some(PqDerivationError::UnsupportedScheme(unknown))
        );
        // The longest seed ZIP 32 allows is accepted.
        assert!(derive_signing_key(&[7; MAX_SEED_BYTES], &valid).is_ok());
    }

    #[test]
    fn a_mainnet_origin_in_the_zip_333_tree_derives_its_own_key() {
        a_mainnet_origin_derives_its_own_key(PqKeyTree::Zip333);
    }

    #[test]
    fn a_mainnet_origin_in_the_zip_48_tree_derives_its_own_key() {
        a_mainnet_origin_derives_its_own_key(PqKeyTree::Zip48Threshold);
    }

    /// Checks that a Mainnet origin in `tree` derives a key, and that the key differs from
    /// the key of the Testnet origin with the same account and key index.
    fn a_mainnet_origin_derives_its_own_key(tree: PqKeyTree) {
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
        Signer(PqSignError),
    }

    impl From<Error> for TestError {
        fn from(e: Error) -> Self {
            Self::Builder(e)
        }
    }

    impl From<PqSignError> for TestError {
        fn from(e: PqSignError) -> Self {
            Self::Signer(e)
        }
    }

    #[test]
    fn a_derived_mainnet_key_spends_its_receiver() {
        let origin = PqKeyOrigin {
            network: NetworkType::Main,
            ..origin(0, 0, KeyMode::Regular)
        };
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&origin).unwrap();
        signer.register(origin, public_key);

        // The coin pays the receiver's scheme and commitment unchanged.
        let receiver = pq_receiver(&public_key);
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
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&origin).unwrap();
        signer.register(origin, public_key);

        let receiver = pq_receiver(&public_key);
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
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = signer.public_key(&key_origin).unwrap();
        let request = PqSigningRequest::new(public_key, DIGEST);
        assert_eq!(signer.sign(&[request]), Ok(PqSigningOutcome::MissingKey(0)));

        // A pair whose public key belongs to another origin.
        let other = signer.public_key(&origin(0, 1, KeyMode::Regular)).unwrap();
        signer.register(key_origin, other);
        assert_eq!(
            signer.sign(&[PqSigningRequest::new(other, DIGEST)]),
            Err(PqSignError::KeyMismatch)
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
    fn pczt_origin(fingerprint: [u8; 32], origin: &PqKeyOrigin) -> PcztPqKeyOrigin {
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
            PqKeyOrigin::from_pczt_origin(origin, &fingerprint, network)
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
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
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
        let mut mainnet_signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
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
            Err(PqSignError::KeyMismatch)
        );
        assert_eq!(
            signer.sign(&[PqSigningRequest::new(wrong_key, DIGEST)]),
            Ok(PqSigningOutcome::MissingKey(0))
        );
    }

    #[test]
    fn a_pczt_origin_that_lies_about_a_registered_key_leaves_its_origin_registered() {
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let fingerprint = SeedFingerprint::from_seed(&SEED).unwrap().to_bytes();
        let own = threshold_origin(0, 0);
        let own_key = signer.public_key(&own).unwrap();
        signer.register(own, own_key);
        let lying = BTreeMap::from([(
            *own_key.as_bytes(),
            pczt_origin(fingerprint, &threshold_origin(0, 1)),
        )]);

        let registration = signer.register_pczt_origins(NetworkType::Test, &lying);

        assert_eq!(registration, Err(PqSignError::KeyMismatch));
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
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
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
        assert_eq!(signing, Err(PqSignError::KeyMismatch));
    }

    #[test]
    fn the_signer_holds_each_registered_key_once_in_the_order_asked() {
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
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
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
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
        let mut signer = SeedPqSigner::new(SecretVec::new(SEED.to_vec())).unwrap();
        let public_key = public_key(&origin(0, 0, KeyMode::Regular));
        let internal = PqKeyOrigin::zip333(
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
            Err(PqSignError::Derivation(PqDerivationError::InternalScope))
        );
    }

    #[test]
    fn the_signer_requires_a_wallet_seed() {
        for len in [MIN_SEED_BYTES - 1, MAX_SEED_BYTES + 1] {
            assert_eq!(
                SeedPqSigner::new(SecretVec::new(vec![7; len])).err(),
                Some(PqDerivationError::InvalidSeed)
            );
        }
    }

    #[test]
    fn debug_hides_the_seed() {
        let signer = SeedPqSigner::new(SecretVec::new(vec![0xab; 32])).unwrap();
        assert_eq!(
            alloc::format!("{signer:?}"),
            "SeedPqSigner { registered_keys: 0, .. }"
        );
    }
}
