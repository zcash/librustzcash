//! Keys for [ZIP 48] transparent multisig accounts.
//!
//! [ZIP 48]: https://zips.z.cash/zip-0048

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::num::NonZeroU8;

use ::transparent::address::TransparentAddress;
use bip32::{ChildNumber, ExtendedKeyAttrs, ExtendedPrivateKey, ExtendedPublicKey, Prefix};
use nonempty::NonEmpty;
use secp256k1::{PublicKey, SecretKey};
use zcash_encoding::CompactSize;
use zcash_protocol::consensus::{self, NetworkConstants};
use zcash_script::{
    descriptor::{self, KeyExpression, KeyOrigin, sh, sortedmulti},
    script,
    script::Evaluable as _,
};
use zip32::{AccountId, fingerprint::SeedFingerprint};

use ::transparent::pczt::Bip32Derivation;

use super::{NonHardenedChildIndex, TransparentKeyScope, ZIP_48_P2SH_SCRIPT_TYPE, ZIP_48_PURPOSE};

fn pub_prefix<P: consensus::Parameters>(params: &P) -> Prefix {
    match params.network_type() {
        consensus::NetworkType::Main => Prefix::XPUB,
        consensus::NetworkType::Test => Prefix::TPUB,
        consensus::NetworkType::Regtest => Prefix::TPUB,
    }
}

/// A [ZIP 48] private key at the P2SH level `m/48'/<coin_type>'/<account>'/133000'`.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
#[derive(Clone)]
pub struct AccountPrivKey {
    origin: KeyOrigin,
    key: ExtendedPrivateKey<SecretKey>,
}

impl core::fmt::Debug for AccountPrivKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AccountPrivKey")
            .field("origin", &self.origin)
            .field("key", &"...")
            .finish()
    }
}

impl AccountPrivKey {
    /// Performs derivation of the extended private key for the ZIP 48 path:
    /// `m/48'/<coin_type>'/<account>'/133000'`.
    pub fn from_seed<P: consensus::Parameters>(
        params: &P,
        seed: &[u8],
        account: AccountId,
    ) -> Result<AccountPrivKey, bip32::Error> {
        Self::from_seed_with_coin_type(seed, params.coin_type(), account)
    }

    /// Internal helper constructor that doesn't depend on [`consensus::Parameters`].
    fn from_seed_with_coin_type(
        seed: &[u8],
        coin_type: u32,
        account: AccountId,
    ) -> Result<AccountPrivKey, bip32::Error> {
        let root = ExtendedPrivateKey::new(seed)?;
        let fingerprint = root.public_key().fingerprint();
        let derivation = vec![
            ZIP_48_PURPOSE,
            ChildNumber::new(coin_type, true)?,
            ChildNumber::new(account.into(), true)?,
            ZIP_48_P2SH_SCRIPT_TYPE,
        ];

        let key = derivation
            .iter()
            .try_fold(root, |key, child_number| key.derive_child(*child_number))?;

        Ok(AccountPrivKey {
            origin: KeyOrigin::from_parts(fingerprint, derivation),
            key,
        })
    }

    /// Returns the public key corresponding to this private key.
    ///
    /// This is the public key that will be added to the key information vector for the
    /// corresponding [BIP 388] wallet policy.
    ///
    /// [BIP 388]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki
    pub fn to_account_pubkey(&self) -> AccountPubKey {
        AccountPubKey {
            origin: self.origin.clone(),
            key: self.key.public_key(),
        }
    }

    /// Derives the signing key for this account's scoped address at the given index.
    pub fn derive_signing_key(
        &self,
        scope: zip32::Scope,
        address_index: NonHardenedChildIndex,
    ) -> SecretKey {
        *self
            .key
            .derive_child(TransparentKeyScope::from(scope).into())
            .expect("chance of failure is around 2^-127")
            .derive_child(address_index.into())
            .expect("chance of failure is around 2^-127")
            .private_key()
    }
}

/// A [ZIP 48] public key at the P2SH level `m/48'/<coin_type>'/<account>'/133000'`.
///
/// This provides the necessary derivation capability for a participant in a P2SH multisig
/// account.
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
#[derive(Clone, Debug)]
pub struct AccountPubKey {
    origin: KeyOrigin,
    key: ExtendedPublicKey<PublicKey>,
}

/// Compares only the chain code and public key, ignoring the BIP 380 key origin and the
/// BIP 32 derivation metadata (depth, parent fingerprint, child number).
///
/// Nothing binds the master fingerprint in a key origin to the key it prefixes, so two
/// `KEY_INFO` expressions naming one extended key may carry different origins.
///
/// `PartialOrd`, `Ord`, and `Hash` are required to agree with this, so any of them must
/// be defined over these same two fields. Ordering on those and then breaking ties on
/// the origin is not an option: that tie-break is reached only for keys that are equal.
/// An order that does distinguish origins belongs in a comparator over
/// [`Self::key_info_expression`], not in an `Ord` impl.
impl PartialEq for AccountPubKey {
    fn eq(&self, other: &Self) -> bool {
        self.key.attrs().chain_code == other.key.attrs().chain_code
            && self.key.public_key() == other.key.public_key()
    }
}

impl Eq for AccountPubKey {}

impl AccountPubKey {
    /// Attempts to parse a [BIP 388 `KEY_INFO` expression] as a ZIP 48 public key.
    ///
    /// Returns `None` if:
    /// - the string is not a valid `KEY_INFO` expresson.
    /// - the expression has no [`KeyOrigin`].
    /// - the key origin does not match ZIP 48.
    /// - the key is for the wrong network.
    ///
    /// [BIP 388 `KEY_INFO` expression]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki#key-information-vector
    pub fn parse_key_info_expression<P: consensus::Parameters>(
        s: &str,
        params: &P,
    ) -> Option<Self> {
        match s.parse::<KeyExpression>().ok()?.into_parts() {
            (Some(origin), descriptor::Key::Xpub { prefix, key, child })
                if prefix == pub_prefix(params) && child.is_empty() =>
            {
                // Verify that this `KEY_INFO` expression is for ZIP 48.
                match origin.derivation() {
                    [purpose, coin_type, account, script_type]
                        if purpose == &ZIP_48_PURPOSE
                            && coin_type.index() == params.coin_type()
                            && coin_type.is_hardened()
                            && account.is_hardened()
                            && script_type == &ZIP_48_P2SH_SCRIPT_TYPE =>
                    {
                        Some(Self { origin, key })
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Returns the chain code and public key of this key, which are all that the
    /// addresses derived from it depend upon.
    fn to_p2sh_key(&self) -> P2shKey {
        P2shKey::new(self.key.attrs().chain_code, *self.key.public_key())
    }

    /// Returns the ZIP 48 coin type and account ID for this public key.
    fn coin_type_and_account(&self) -> (u32, AccountId) {
        // By construction, the derivation is always a ZIP 48 path.
        let derivation = self.origin.derivation();
        (
            derivation
                .get(1)
                .expect("valid ZIP 48 derivation path")
                .index(),
            AccountId::try_from(
                derivation
                    .get(2)
                    .expect("valid ZIP 48 derivation path")
                    .index(),
            )
            .expect("valid"),
        )
    }

    /// Encodes this public key as a [BIP 388 `KEY_INFO` expression].
    ///
    /// [BIP 388 `KEY_INFO` expression]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki#key-information-vector
    pub fn key_info_expression<P: consensus::Parameters>(&self, params: &P) -> String {
        self.key_expression_inner(pub_prefix(params), vec![])
            .to_string()
    }

    /// Produces a [`KeyExpression`] from this public key corresponding to a specific
    /// address.
    pub fn key_expression_for_address(
        &self,
        prefix: Prefix,
        scope: zip32::Scope,
        address_index: NonHardenedChildIndex,
    ) -> KeyExpression {
        self.key_expression_inner(
            prefix,
            vec![
                TransparentKeyScope::from(scope).into(),
                address_index.into(),
            ],
        )
    }

    /// Derives the public key of this participant for the scoped address at the given
    /// index. It is one of the keys of the redeem script of that address.
    pub fn derive_address_pubkey(
        &self,
        scope: zip32::Scope,
        address_index: NonHardenedChildIndex,
    ) -> PublicKey {
        *self
            .key
            .derive_child(TransparentKeyScope::from(scope).into())
            .expect("chance of failure is around 2^-127")
            .derive_child(address_index.into())
            .expect("chance of failure is around 2^-127")
            .public_key()
    }

    /// Returns the BIP 32 derivation of [`Self::derive_address_pubkey`] at the same scope
    /// and index, from the seed with the ZIP 32 fingerprint `seed_fingerprint`.
    fn address_bip32_derivation(
        &self,
        seed_fingerprint: &SeedFingerprint,
        scope: zip32::Scope,
        address_index: NonHardenedChildIndex,
    ) -> Bip32Derivation {
        let derivation_path = self
            .origin
            .derivation()
            .iter()
            .copied()
            .chain([
                TransparentKeyScope::from(scope).into(),
                address_index.into(),
            ])
            .map(u32::from)
            .collect();
        Bip32Derivation::parse(seed_fingerprint.to_bytes(), derivation_path)
            .expect("a derivation path is always valid")
    }

    fn key_expression_inner(
        &self,
        prefix: Prefix,
        child: Vec<bip32::ChildNumber>,
    ) -> KeyExpression {
        KeyExpression::from_xpub(Some(self.origin.clone()), prefix, self.key.clone(), child)
            .expect("correct by construction")
    }
}

/// The script expression wrapping the arguments of a standard ZIP 48 descriptor.
const STANDARD_DESCRIPTOR_PREFIX: &str = "sh(sortedmulti(";

/// The closing of [`STANDARD_DESCRIPTOR_PREFIX`].
const STANDARD_DESCRIPTOR_SUFFIX: &str = "))";

/// The [BIP 389] multipath derivation each key carries in a standard multipath
/// descriptor: the external (`0`) and internal (`1`) branches, then the address index.
///
/// [BIP 389]: https://github.com/bitcoin/bips/blob/master/bip-0389.mediawiki
const MULTIPATH_DERIVATION: &str = "/<0;1>/*";

/// A [ZIP 48] P2SH multisig full viewing key.
///
/// This provides the necessary derivation capability to view all funds controlled by a
/// P2SH multisig account.
///
/// The order of keys given to [`Self::standard`] is kept, and is the order of the keys in
/// [`Self::multipath_descriptor`]. It does not affect derived addresses; see
/// [`Self::is_equivalent`].
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
#[derive(Clone, Debug)]
pub struct FullViewingKey {
    threshold: NonZeroU8,
    key_info: NonEmpty<AccountPubKey>,
}

impl FullViewingKey {
    /// Constructs a full viewing key for a standard ZIP 48 account.
    ///
    /// This uses the standard wallet descriptor template. For example:
    /// - `threshold == 2`
    /// - `key_info.len() == 3`
    /// - Wallet descriptor template: `"sh(sortedmulti(2,@0/**,@1/**,@2/**))"`
    ///
    /// Returns an error if `key_info` is empty or has more than 15 keys, if `threshold`
    /// exceeds the number of keys, if the keys do not all share the same ZIP 48
    /// derivation, or if their public keys are not pairwise distinct.
    pub fn standard(
        threshold: NonZeroU8,
        key_info: Vec<AccountPubKey>,
    ) -> Result<Self, FullViewingKeyError> {
        let key_info = NonEmpty::from_vec(key_info).ok_or(FullViewingKeyError::NoPubKeys)?;
        if key_info.len() > 15 {
            Err(FullViewingKeyError::TooManyPubKeys)
        } else if usize::from(threshold.get()) > key_info.len() {
            Err(FullViewingKeyError::InvalidThreshold)
        } else {
            // Verify `key_info` in a scope so we can borrow from it.
            {
                // To be compatible with ZIP 48, all keys must have the same derivation
                // information. We check this by collecting into a set, and then checking
                // it contains one entry. We don't need to verify the derivation's
                // structure because `AccountPubKey` enforces it by construction.
                let derivations = key_info
                    .iter()
                    .map(|key| key.origin.derivation())
                    .collect::<BTreeSet<_>>();
                if derivations.len() != 1 {
                    return Err(FullViewingKeyError::IncompatiblePubKeys);
                }

                // BIP 388 requires the public keys of the key information vector to be
                // pairwise distinct.
                let pubkeys = key_info
                    .iter()
                    .map(|key| key.key.public_key())
                    .collect::<BTreeSet<_>>();
                if pubkeys.len() != key_info.len() {
                    return Err(FullViewingKeyError::DuplicatePubKeys);
                }
            }

            Ok(Self {
                threshold,
                key_info,
            })
        }
    }

    /// Returns how many of the participants' signatures a spend requires.
    pub fn threshold(&self) -> NonZeroU8 {
        self.threshold
    }

    /// Returns the participants' account public keys, in the order
    /// [`Self::multipath_descriptor`] writes them.
    ///
    /// The count is the `n` of the account's `k`-of-`n`.
    pub fn key_info(&self) -> &NonEmpty<AccountPubKey> {
        &self.key_info
    }

    /// Returns the position in [`Self::key_info`] of the key with the chain code, public key
    /// and derivation path of `participant`, or `None` if this account has no such key.
    ///
    /// The master key fingerprints of the key origins are not compared, so the key at the
    /// returned position may carry a different fingerprint than `participant`.
    pub fn participant_index(&self, participant: &AccountPubKey) -> Option<usize> {
        let participant_key = participant.to_p2sh_key();
        self.key_info.iter().position(|key| {
            key.to_p2sh_key() == participant_key
                && key.origin.derivation() == participant.origin.derivation()
        })
    }

    /// Returns the ZIP 48 coin type and account ID for this full viewing key.
    fn coin_type_and_account(&self) -> (u32, AccountId) {
        // By construction of `Self`, all keys in `key_info` have the same derivation
        // information, so we only need to look at the first.
        self.key_info.first().coin_type_and_account()
    }

    /// Returns the [BIP 388 wallet descriptor template] for this full viewing key.
    ///
    /// [BIP 388 wallet descriptor template]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki#wallet-descriptor-template
    pub fn wallet_descriptor_template(&self) -> String {
        self.standard_descriptor(|i, _| format!("@{i}/**"))
    }

    /// Returns the [BIP 389] multipath descriptor for this full viewing key.
    ///
    /// [BIP 389]: https://github.com/bitcoin/bips/blob/master/bip-0389.mediawiki
    pub fn multipath_descriptor<P: consensus::Parameters>(&self, params: &P) -> String {
        self.standard_descriptor(|_, key| {
            format!("{}{MULTIPATH_DERIVATION}", key.key_info_expression(params))
        })
    }

    /// Parses a [BIP 389] multipath descriptor for a standard ZIP 48 account, as produced
    /// by [`Self::multipath_descriptor`].
    ///
    /// The descriptor must have the exact form `sh(sortedmulti(<k>,<KEY>,...))`, where
    /// `<k>` is the threshold in canonical decimal, and each `<KEY>` is a
    /// [BIP 388 `KEY_INFO` expression] accepted by
    /// [`AccountPubKey::parse_key_info_expression`] followed by `/<0;1>/*`. No whitespace
    /// and no descriptor checksum are accepted. Key expressions may use forms that
    /// [`Self::multipath_descriptor`] does not produce, such as `h` hardened markers or
    /// an uppercase fingerprint; these are normalized on output.
    ///
    /// Returns an error if the descriptor does not have this form, or if its threshold
    /// and keys are rejected by [`Self::standard`].
    ///
    /// [BIP 389]: https://github.com/bitcoin/bips/blob/master/bip-0389.mediawiki
    /// [BIP 388 `KEY_INFO` expression]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki#key-information-vector
    pub fn parse_multipath_descriptor<P: consensus::Parameters>(
        s: &str,
        params: &P,
    ) -> Result<Self, MultipathDescriptorError> {
        let Some(args) = s
            .strip_prefix(STANDARD_DESCRIPTOR_PREFIX)
            .and_then(|rest| rest.strip_suffix(STANDARD_DESCRIPTOR_SUFFIX))
        else {
            return Err(MultipathDescriptorError::UnsupportedScript);
        };

        // Neither the threshold nor a key expression can contain a comma, so the
        // arguments of `sortedmulti` are exactly the comma-separated fields.
        let mut args = args.split(',');
        let threshold_arg = args
            .next()
            .expect("split() returns the full input on no matches");
        let threshold = match threshold_arg.parse::<NonZeroU8>() {
            // Reject non-canonical forms such as `02` or `+2`.
            Ok(threshold) if threshold.to_string() == threshold_arg => threshold,
            _ => return Err(MultipathDescriptorError::InvalidThreshold),
        };

        let key_info = args
            .enumerate()
            .map(|(index, arg)| {
                let Some(key_info) = arg.strip_suffix(MULTIPATH_DERIVATION) else {
                    return Err(MultipathDescriptorError::UnsupportedKeyDerivation { index });
                };
                AccountPubKey::parse_key_info_expression(key_info, params)
                    .ok_or(MultipathDescriptorError::InvalidKeyInfo { index })
            })
            .collect::<Result<Vec<_>, _>>()?;

        Self::standard(threshold, key_info).map_err(MultipathDescriptorError::InvalidKeySet)
    }

    /// Because the only constructor for `FullViewingKey` forces a specific wallet
    /// descriptor template, we can fix it here.
    fn standard_descriptor(&self, key_encoder: impl Fn(usize, &AccountPubKey) -> String) -> String {
        let mut t = format!("{STANDARD_DESCRIPTOR_PREFIX}{}", self.threshold);
        for (i, key) in self.key_info.iter().enumerate() {
            t.push(',');
            t.push_str(&key_encoder(i, key));
        }
        t.push_str(STANDARD_DESCRIPTOR_SUFFIX);
        t
    }

    /// Returns whether `self` and `other` derive the same addresses.
    ///
    /// This holds when both have the same threshold and the same set of keys, where a key
    /// is identified by its BIP 32 chain code and public key only. The order of the keys
    /// (and thus of the `@i` placeholders), their key origins, and the other attributes
    /// of their extended public keys are not compared, so the
    /// [`Self::multipath_descriptor`] of equivalent full viewing keys may differ.
    pub fn is_equivalent(&self, other: &FullViewingKey) -> bool {
        let key_set = |fvk: &FullViewingKey| {
            fvk.key_info
                .iter()
                .map(AccountPubKey::to_p2sh_key)
                .collect::<BTreeSet<_>>()
        };
        self.threshold == other.threshold && key_set(self) == key_set(other)
    }

    /// Returns the [ZIP 316] P2SH viewing key item for this full viewing key.
    ///
    /// The item carries the threshold and each key's chain code and public key, but not the
    /// key origins, so equivalent full viewing keys (see [`Self::is_equivalent`]) have the
    /// same item.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn to_p2sh_full_viewing_key(&self) -> P2shFullViewingKey {
        P2shFullViewingKey::new(
            self.threshold,
            self.key_info
                .iter()
                .map(AccountPubKey::to_p2sh_key)
                .collect(),
        )
        .expect("the invariants of `FullViewingKey` imply those of `P2shFullViewingKey`")
    }

    /// Derives the [`AccountPrivKey`] from the given seed that matches this full viewing
    /// key.
    ///
    /// Returns `Ok(None)` if the given seed does not match any of the public keys.
    pub fn derive_matching_account_priv_key(
        &self,
        seed: &[u8],
    ) -> Result<Option<AccountPrivKey>, bip32::Error> {
        let (coin_type, account) = self.coin_type_and_account();
        let candiate_privkey = AccountPrivKey::from_seed_with_coin_type(seed, coin_type, account)?;
        let candiate_pubkey = candiate_privkey.to_account_pubkey();

        for key in &self.key_info {
            if key == &candiate_pubkey {
                return Ok(Some(candiate_privkey));
            }
        }

        // Nothing matched.
        Ok(None)
    }

    /// Returns the key that `participant` derives for the address at `scope` and
    /// `address_index`, with the BIP 32 derivation of that key from the seed with the ZIP 32
    /// fingerprint `seed_fingerprint`.
    ///
    /// The derivation path is the full [ZIP 48] path
    /// `m/48'/<coin_type>'/<account>'/133000'/<scope>/<address_index>`. A PCZT carries it so
    /// that the signer of `participant` can find its key.
    ///
    /// Returns [`CosignerDerivationError::NotParticipant`] if the chain code and public key of
    /// `participant` are not those of a key of this account, and
    /// [`CosignerDerivationError::NotDerivedAddress`] if `address` and `redeem_script` are not
    /// the address and redeem script that this account derives at `scope` and `address_index`.
    /// The second check rejects a script that contains the key of `participant` but has
    /// another policy, such as a 1-of-2 with a key of someone else.
    ///
    /// [ZIP 48]: https://zips.z.cash/zip-0048
    pub fn cosigner_bip32_derivation(
        &self,
        participant: &AccountPubKey,
        seed_fingerprint: &SeedFingerprint,
        scope: zip32::Scope,
        address_index: NonHardenedChildIndex,
        address: &TransparentAddress,
        redeem_script: &script::FromChain,
    ) -> Result<(PublicKey, Bip32Derivation), CosignerDerivationError> {
        let participant_key = participant.to_p2sh_key();
        if !self
            .key_info
            .iter()
            .any(|key| key.to_p2sh_key() == participant_key)
        {
            return Err(CosignerDerivationError::NotParticipant);
        }
        let (expected_address, expected_redeem_script) = self.derive_address(scope, address_index);
        if &expected_address != address
            || expected_redeem_script.to_bytes() != redeem_script.to_bytes()
        {
            return Err(CosignerDerivationError::NotDerivedAddress);
        }
        Ok((
            participant.derive_address_pubkey(scope, address_index),
            participant.address_bip32_derivation(seed_fingerprint, scope, address_index),
        ))
    }

    /// Derives the scoped P2SH address for this account at the given index, along with
    /// the corresponding redeem script.
    ///
    /// [`zip32::Scope::External`] derives from the `/0` branch of each key, and
    /// [`zip32::Scope::Internal`] from the `/1` branch: the two branches of the `/**`
    /// (`/<0;1>/*`) derivation, which are the only ones the standard template allows.
    pub fn derive_address(
        &self,
        scope: zip32::Scope,
        address_index: NonHardenedChildIndex,
    ) -> (TransparentAddress, script::Redeem) {
        // Produce the key expressions corresponding to the desired address.
        let keys = self
            .key_info
            .iter()
            .map(|pubkey| {
                pubkey.key_expression_for_address(
                    // Prefix doesn't matter, we aren't serializing the key expressions.
                    Prefix::XPUB,
                    scope,
                    address_index,
                )
            })
            .collect::<Vec<_>>();

        // Derive the P2SH script for the desired address. Because the only constructor
        // for `FullViewingKey` forces a specific wallet descriptor template, we can
        // fix it here.
        let redeem_script = sortedmulti(self.threshold.get(), &keys)
            .expect("child numbers are non-hardened, chance of failure is around 2^-127");
        // The constructor admits at most `MAX_KEYS` compressed keys, which give a redeem
        // script of at most 513 bytes, within the limit of a P2SH redeem script.
        let script_pubkey = sh(&redeem_script).expect("redeem script is within the P2SH limit");

        // Extract the address from the script.
        let addr = TransparentAddress::from_script_pubkey(&script_pubkey).expect("valid");

        (addr, redeem_script)
    }
}

/// The encoded length of one [`P2shKey`]: a 32-byte BIP 32 chain code followed by a
/// 33-byte SEC1 compressed public key.
const P2SH_KEY_ENCODING_LEN: usize = 65;

/// The multipath notation a key placeholder carries in a full viewing key item, which
/// derives both external and internal addresses.
const FVK_MULTIPATH: &str = "/**";

/// The multipath notation a key placeholder carries in an incoming viewing key item,
/// which derives external addresses only.
const IVK_MULTIPATH: &str = "/*";

/// The largest number of keys the standard descriptor template can carry, bounded by the
/// small integer opcodes the resulting script uses.
const MAX_KEYS: usize = 15;

/// A key of the key information vector of a [ZIP 316] Revision 2 P2SH viewing key item.
///
/// The item encoding carries a BIP 32 chain code and compressed public key, and no key
/// origin information, so an entry does not identify its own derivation path.
///
/// [ZIP 316]: https://zips.z.cash/zip-0316
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2shKey {
    chain_code: [u8; 32],
    public_key: PublicKey,
}

impl P2shKey {
    /// Constructs a key information vector entry from its parts.
    pub fn new(chain_code: [u8; 32], public_key: PublicKey) -> Self {
        Self {
            chain_code,
            public_key,
        }
    }

    /// Returns the BIP 32 chain code of this entry.
    pub fn chain_code(&self) -> &[u8; 32] {
        &self.chain_code
    }

    /// Returns the public key of this entry.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Parses a key information vector entry.
    ///
    /// Returns an error if the entry does not encode a valid compressed public key.
    pub fn from_bytes(data: &[u8; P2SH_KEY_ENCODING_LEN]) -> Result<Self, bip32::Error> {
        Ok(Self {
            chain_code: data[..32].try_into().expect("correct length"),
            public_key: PublicKey::from_slice(&data[32..])?,
        })
    }

    /// Returns the encoding of this entry.
    pub fn to_bytes(&self) -> [u8; P2SH_KEY_ENCODING_LEN] {
        let mut data = [0; P2SH_KEY_ENCODING_LEN];
        data[..32].copy_from_slice(&self.chain_code);
        data[32..].copy_from_slice(&self.public_key.serialize());
        data
    }

    fn extended_pubkey(&self) -> ExtendedPublicKey<PublicKey> {
        ExtendedPublicKey::new(
            self.public_key,
            ExtendedKeyAttrs {
                depth: 3,
                // The entry encoding carries neither of these, and this key is never
                // serialized as an extended key, so dummy values suffice.
                parent_fingerprint: [0xff, 0xff, 0xff, 0xff],
                child_number: ChildNumber::new(0, true).expect("valid"),
                chain_code: self.chain_code,
            },
        )
    }

    /// Derives the non-hardened child of this key at the given index.
    pub fn derive_child(&self, index: NonHardenedChildIndex) -> Result<Self, bip32::Error> {
        let child = self.extended_pubkey().derive_child(index.into())?;
        Ok(Self {
            chain_code: child.attrs().chain_code,
            public_key: *child.public_key(),
        })
    }

    fn key_expression(&self, child: Vec<ChildNumber>) -> KeyExpression {
        // Neither the prefix nor the absent origin is serialized: the expression exists
        // only to evaluate the descriptor to a script.
        KeyExpression::from_xpub(None, Prefix::XPUB, self.extended_pubkey(), child)
            .expect("correct by construction")
    }
}

impl Ord for P2shKey {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        // ZIP 316 requires the key information vector of an item to be ordered
        // lexicographically by chain code and then public key, which is the order of the
        // entry encoding.
        self.to_bytes().cmp(&other.to_bytes())
    }
}

impl PartialOrd for P2shKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Renders the standard ZIP 48 descriptor template for the given shape.
fn render_template(threshold: NonZeroU8, n_keys: usize, multipath: &str) -> String {
    let mut t = format!("sh(sortedmulti({threshold}");
    for i in 0..n_keys {
        t.push(',');
        t.push_str(&format!("@{i}{multipath}"));
    }
    t.push_str("))");
    t
}

/// Checks the invariants shared by both viewing key item forms.
fn check_shape(
    threshold: NonZeroU8,
    key_info: Vec<P2shKey>,
) -> Result<(NonZeroU8, NonEmpty<P2shKey>), P2shViewingKeyError> {
    let key_info = NonEmpty::from_vec(key_info).ok_or(P2shViewingKeyError::NoPubKeys)?;
    if key_info.len() > MAX_KEYS {
        Err(P2shViewingKeyError::TooManyPubKeys)
    } else if usize::from(threshold.get()) > key_info.len() {
        Err(P2shViewingKeyError::InvalidThreshold)
    } else if key_info
        .iter()
        .map(|key| key.public_key)
        .collect::<BTreeSet<_>>()
        .len()
        != key_info.len()
    {
        // BIP 388 requires the public keys of the key information vector to be pairwise
        // distinct, whatever their chain codes.
        Err(P2shViewingKeyError::DuplicatePubKeys)
    } else {
        Ok((threshold, key_info))
    }
}

/// Parses a P2SH viewing key item, requiring the standard template for `multipath`.
fn parse_item(
    bytes: &[u8],
    multipath: &str,
) -> Result<(NonZeroU8, NonEmpty<P2shKey>), P2shViewingKeyError> {
    let mut cursor = corez::io::Cursor::new(bytes);
    let template_len = CompactSize::read(&mut cursor)
        .ok()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(P2shViewingKeyError::Malformed)?;
    let template_start = usize::try_from(cursor.position()).expect("cursor fits in usize");
    let template_end = template_start
        .checked_add(template_len)
        .filter(|end| *end <= bytes.len())
        .ok_or(P2shViewingKeyError::Malformed)?;
    let template = core::str::from_utf8(&bytes[template_start..template_end])
        .map_err(|_| P2shViewingKeyError::Malformed)?;
    cursor.set_position(template_end as u64);

    let n_keys = CompactSize::read(&mut cursor)
        .ok()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(P2shViewingKeyError::Malformed)?;
    let keys_start = usize::try_from(cursor.position()).expect("cursor fits in usize");
    if n_keys
        .checked_mul(P2SH_KEY_ENCODING_LEN)
        .and_then(|len| keys_start.checked_add(len))
        != Some(bytes.len())
    {
        return Err(P2shViewingKeyError::Malformed);
    }

    let mut key_info = Vec::with_capacity(n_keys);
    for i in 0..n_keys {
        let entry: [u8; P2SH_KEY_ENCODING_LEN] = bytes
            [keys_start + i * P2SH_KEY_ENCODING_LEN..keys_start + (i + 1) * P2SH_KEY_ENCODING_LEN]
            .try_into()
            .expect("length checked above");
        key_info.push(P2shKey::from_bytes(&entry).map_err(P2shViewingKeyError::InvalidKey)?);
    }

    // ZIP 316 requires producers to encode the keys in canonical order, but does not require
    // consumers to reject an item in another order. Sorting gives each policy one value, and
    // re-encoding it gives the canonical encoding.
    key_info.sort_unstable();

    let threshold = parse_threshold(template).ok_or(P2shViewingKeyError::UnsupportedTemplate)?;
    let (threshold, key_info) = check_shape(threshold, key_info)?;

    // The template is rendered canonically on encoding, so only a template that is
    // already canonical can round-trip unchanged.
    if template != render_template(threshold, key_info.len(), multipath) {
        return Err(P2shViewingKeyError::UnsupportedTemplate);
    }

    Ok((threshold, key_info))
}

/// Extracts the multisig threshold from a standard descriptor template.
fn parse_threshold(template: &str) -> Option<NonZeroU8> {
    template
        .strip_prefix("sh(sortedmulti(")?
        .split(',')
        .next()?
        .parse()
        .ok()
}

/// Writes the canonical encoding of a P2SH viewing key item.
fn write_item<W: corez::io::Write>(
    threshold: NonZeroU8,
    key_info: &NonEmpty<P2shKey>,
    multipath: &str,
    mut writer: W,
) -> corez::io::Result<()> {
    let template = render_template(threshold, key_info.len(), multipath);
    CompactSize::write(&mut writer, template.len())?;
    writer.write_all(template.as_bytes())?;
    CompactSize::write(&mut writer, key_info.len())?;
    for key in key_info.iter() {
        writer.write_all(&key.to_bytes())?;
    }
    Ok(())
}

/// A [ZIP 316] Revision 2 P2SH viewing key item, in full viewing key form.
///
/// The item encodes a [BIP 388] wallet policy: a descriptor template together with the
/// key information vector its `@N` placeholders refer to. Only the standard ZIP 48
/// template is representable, so the descriptor of a value of this type is always one
/// this crate can evaluate.
///
/// [ZIP 316]: https://zips.z.cash/zip-0316
/// [BIP 388]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2shFullViewingKey {
    threshold: NonZeroU8,
    key_info: NonEmpty<P2shKey>,
}

impl P2shFullViewingKey {
    /// Constructs a P2SH viewing key item for a standard ZIP 48 account.
    ///
    /// The keys are stored in the canonical order that ZIP 316 requires of the encoding,
    /// so the order of `key_info` does not affect the result.
    ///
    /// Returns an error if no keys are given, if more than 15 are given, if `threshold`
    /// exceeds the number of keys, or if the public keys are not pairwise distinct.
    pub fn new(
        threshold: NonZeroU8,
        mut key_info: Vec<P2shKey>,
    ) -> Result<Self, P2shViewingKeyError> {
        key_info.sort_unstable();
        let (threshold, key_info) = check_shape(threshold, key_info)?;
        Ok(Self {
            threshold,
            key_info,
        })
    }

    /// Parses the encoding of a P2SH viewing key item.
    ///
    /// The entries of the key information vector may be in any order. The result holds them
    /// in the canonical order of [ZIP 316], so two encodings of one policy parse to equal
    /// values, and [`Self::to_bytes`] gives the canonical encoding.
    ///
    /// Returns an error if the encoding is malformed, if a key information vector entry
    /// is not a valid public key, if the public keys are not pairwise distinct, or if the
    /// descriptor template is not the standard ZIP 48 template for a full viewing key.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn parse(bytes: &[u8]) -> Result<Self, P2shViewingKeyError> {
        let (threshold, key_info) = parse_item(bytes, FVK_MULTIPATH)?;
        Ok(Self {
            threshold,
            key_info,
        })
    }

    /// Returns the multisig threshold of this item's descriptor.
    pub fn threshold(&self) -> NonZeroU8 {
        self.threshold
    }

    /// Returns this item's key information vector.
    pub fn key_info(&self) -> &NonEmpty<P2shKey> {
        &self.key_info
    }

    /// Returns the [BIP 388 wallet descriptor template] of this item.
    ///
    /// [BIP 388 wallet descriptor template]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki#wallet-descriptor-template
    pub fn wallet_descriptor_template(&self) -> String {
        render_template(self.threshold, self.key_info.len(), FVK_MULTIPATH)
    }

    /// Writes the canonical encoding of this item.
    pub fn write<W: corez::io::Write>(&self, writer: W) -> corez::io::Result<()> {
        write_item(self.threshold, &self.key_info, FVK_MULTIPATH, writer)
    }

    /// Returns the canonical encoding of this item.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut result = vec![];
        self.write(&mut result)
            .expect("writing to a Vec cannot fail");
        result
    }

    /// Derives the scoped P2SH address at the given index, with the redeem script that
    /// spends from it.
    ///
    /// [`zip32::Scope::External`] derives from the `/0` branch of each key and
    /// [`zip32::Scope::Internal`] from the `/1` branch, as
    /// [`FullViewingKey::derive_address`] does.
    pub fn derive_address(
        &self,
        scope: zip32::Scope,
        address_index: NonHardenedChildIndex,
    ) -> (TransparentAddress, script::Redeem) {
        derive_p2sh_address(
            self.threshold,
            &self.key_info,
            vec![
                TransparentKeyScope::from(scope).into(),
                address_index.into(),
            ],
        )
    }

    /// Derives the incoming viewing key form of this item.
    ///
    /// Each key is advanced to its external (index 0) non-hardened child, and the keys are
    /// re-sorted into the lexicographic order ZIP 316 requires of the encoding.
    pub fn to_incoming_viewing_key(&self) -> Result<P2shIncomingViewingKey, bip32::Error> {
        let mut key_info = self
            .key_info
            .iter()
            .map(|key| key.derive_child(NonHardenedChildIndex::ZERO))
            .collect::<Result<Vec<_>, _>>()?;
        key_info.sort_unstable();
        Ok(P2shIncomingViewingKey {
            threshold: self.threshold,
            key_info: NonEmpty::from_vec(key_info).expect("derived from a non-empty vector"),
        })
    }
}

/// A [ZIP 316] Revision 2 P2SH viewing key item, in incoming viewing key form.
///
/// This derives the P2SH receivers of an account without the ability to derive its
/// internal (change) addresses.
///
/// [ZIP 316]: https://zips.z.cash/zip-0316
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2shIncomingViewingKey {
    threshold: NonZeroU8,
    key_info: NonEmpty<P2shKey>,
}

impl P2shIncomingViewingKey {
    /// Constructs a P2SH incoming viewing key item for a standard ZIP 48 account.
    ///
    /// The keys are stored in the canonical order that ZIP 316 requires of the encoding,
    /// so the order of `key_info` does not affect the result.
    ///
    /// Returns an error if no keys are given, if more than 15 are given, if `threshold`
    /// exceeds the number of keys, or if the public keys are not pairwise distinct.
    pub fn new(
        threshold: NonZeroU8,
        mut key_info: Vec<P2shKey>,
    ) -> Result<Self, P2shViewingKeyError> {
        key_info.sort_unstable();
        let (threshold, key_info) = check_shape(threshold, key_info)?;
        Ok(Self {
            threshold,
            key_info,
        })
    }

    /// Parses the encoding of a P2SH viewing key item.
    ///
    /// The entries of the key information vector may be in any order. The result holds them
    /// in the canonical order of [ZIP 316], so two encodings of one policy parse to equal
    /// values, and [`Self::to_bytes`] gives the canonical encoding.
    ///
    /// Returns an error if the encoding is malformed, if a key information vector entry
    /// is not a valid public key, if the public keys are not pairwise distinct, or if the
    /// descriptor template is not the standard ZIP 48 template for an incoming viewing key.
    ///
    /// [ZIP 316]: https://zips.z.cash/zip-0316
    pub fn parse(bytes: &[u8]) -> Result<Self, P2shViewingKeyError> {
        let (threshold, key_info) = parse_item(bytes, IVK_MULTIPATH)?;
        Ok(Self {
            threshold,
            key_info,
        })
    }

    /// Returns the multisig threshold of this item's descriptor.
    pub fn threshold(&self) -> NonZeroU8 {
        self.threshold
    }

    /// Returns this item's key information vector.
    pub fn key_info(&self) -> &NonEmpty<P2shKey> {
        &self.key_info
    }

    /// Returns the [BIP 388 wallet descriptor template] of this item.
    ///
    /// [BIP 388 wallet descriptor template]: https://github.com/bitcoin/bips/blob/master/bip-0388.mediawiki#wallet-descriptor-template
    pub fn wallet_descriptor_template(&self) -> String {
        render_template(self.threshold, self.key_info.len(), IVK_MULTIPATH)
    }

    /// Writes the canonical encoding of this item.
    pub fn write<W: corez::io::Write>(&self, writer: W) -> corez::io::Result<()> {
        write_item(self.threshold, &self.key_info, IVK_MULTIPATH, writer)
    }

    /// Returns the canonical encoding of this item.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut result = vec![];
        self.write(&mut result)
            .expect("writing to a Vec cannot fail");
        result
    }

    /// Derives the P2SH address at the given address index, with the redeem script that
    /// spends from it.
    pub fn derive_address(
        &self,
        address_index: NonHardenedChildIndex,
    ) -> (TransparentAddress, script::Redeem) {
        derive_p2sh_address(self.threshold, &self.key_info, vec![address_index.into()])
    }
}

/// Derives the P2SH address of the standard descriptor template, evaluated with each key of
/// `key_info` advanced along the non-hardened `path`, with the redeem script that spends from it.
fn derive_p2sh_address(
    threshold: NonZeroU8,
    key_info: &NonEmpty<P2shKey>,
    path: Vec<ChildNumber>,
) -> (TransparentAddress, script::Redeem) {
    let keys = key_info
        .iter()
        .map(|key| key.key_expression(path.clone()))
        .collect::<Vec<_>>();

    // The only constructors for the viewing key items force the standard descriptor template,
    // so it can be fixed here.
    let redeem_script = sortedmulti(threshold.get(), &keys)
        .expect("child numbers are non-hardened, chance of failure is around 2^-127");
    // The viewing key items admit at most `MAX_KEYS` compressed keys, which give a redeem
    // script of at most 513 bytes, within the limit of a P2SH redeem script.
    let script_pubkey = sh(&redeem_script).expect("redeem script is within the P2SH limit");

    (
        TransparentAddress::from_script_pubkey(&script_pubkey).expect("valid"),
        redeem_script,
    )
}

/// Errors that can occur while constructing or parsing a P2SH viewing key item.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum P2shViewingKeyError {
    /// No keys were provided.
    NoPubKeys,
    /// The standard descriptor template can carry at most 15 keys.
    TooManyPubKeys,
    /// The provided threshold was larger than the number of keys.
    InvalidThreshold,
    /// The item encoding was malformed.
    Malformed,
    /// The descriptor template is not the standard ZIP 48 template for this item's form.
    UnsupportedTemplate,
    /// A key information vector entry was not a valid public key.
    InvalidKey(bip32::Error),
    /// The same public key appeared more than once in the key information vector.
    DuplicatePubKeys,
}

/// Errors that can occur while constructing a [`FullViewingKey`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum FullViewingKeyError {
    /// No pubkeys were provided.
    NoPubKeys,
    /// The script for a standard [`FullViewingKey`] can contain at most 15 pubkeys.
    TooManyPubKeys,
    /// The provided threshold was larger than the number of pubkeys.
    InvalidThreshold,
    /// The pubkeys were not all derived following ZIP 48.
    IncompatiblePubKeys,
    /// The same pubkey was provided more than once.
    DuplicatePubKeys,
}

/// Errors of [`FullViewingKey::cosigner_bip32_derivation`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CosignerDerivationError {
    /// The participant is not a key of the account.
    NotParticipant,
    /// The address or redeem script is not the one that the account derives at the given
    /// scope and index.
    NotDerivedAddress,
}

impl core::fmt::Display for CosignerDerivationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CosignerDerivationError::NotParticipant => {
                write!(f, "the participant is not a key of the ZIP 48 account")
            }
            CosignerDerivationError::NotDerivedAddress => write!(
                f,
                "the address is not the one the ZIP 48 account derives at the given scope and index"
            ),
        }
    }
}

impl core::error::Error for CosignerDerivationError {}

/// Errors that can occur while parsing a multipath descriptor with
/// [`FullViewingKey::parse_multipath_descriptor`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum MultipathDescriptorError {
    /// The descriptor does not start with `sh(sortedmulti(` and end with `))`.
    UnsupportedScript,
    /// The threshold is not a canonical decimal number between 1 and 255.
    InvalidThreshold,
    /// The key at this position does not end in the `/<0;1>/*` multipath derivation.
    UnsupportedKeyDerivation {
        /// The position of the key among the keys of the descriptor.
        index: usize,
    },
    /// The key at this position is not a ZIP 48 `KEY_INFO` expression for the network
    /// and coin type of the given parameters.
    InvalidKeyInfo {
        /// The position of the key among the keys of the descriptor.
        index: usize,
    },
    /// The threshold and keys do not form a standard [`FullViewingKey`].
    InvalidKeySet(FullViewingKeyError),
}

impl core::fmt::Display for MultipathDescriptorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MultipathDescriptorError::UnsupportedScript => {
                write!(
                    f,
                    "the descriptor is not of the form `sh(sortedmulti(...))`"
                )
            }
            MultipathDescriptorError::InvalidThreshold => {
                write!(f, "the threshold is not a decimal number from 1 to 255")
            }
            MultipathDescriptorError::UnsupportedKeyDerivation { index } => write!(
                f,
                "key {index} does not end in the `/<0;1>/*` multipath derivation"
            ),
            MultipathDescriptorError::InvalidKeyInfo { index } => write!(
                f,
                "key {index} is not a ZIP 48 key for the network of the given parameters"
            ),
            MultipathDescriptorError::InvalidKeySet(e) => {
                write!(
                    f,
                    "the threshold and keys do not form a valid account: {e:?}"
                )
            }
        }
    }
}

impl core::error::Error for MultipathDescriptorError {}

#[cfg(test)]
mod test_vectors;

#[cfg(test)]
mod tests {
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;
    use core::num::NonZeroU8;

    use ::transparent::address::TransparentAddress;
    use assert_matches::assert_matches;
    use bip32::{ChildNumber, ExtendedKeyAttrs, ExtendedPublicKey, Prefix};
    use nonempty::NonEmpty;
    use proptest::prelude::*;
    use zcash_protocol::consensus::{
        BlockHeight, MainNetwork, Network, NetworkConstants as _, NetworkType, NetworkUpgrade,
        Parameters, TestNetwork,
    };
    use zip32::AccountId;

    use zcash_script::{
        descriptor::{KeyOrigin, sh, sortedmulti},
        script::{self, Evaluable as _},
    };
    use zip32::fingerprint::SeedFingerprint;

    use super::{
        AccountPrivKey, AccountPubKey, CosignerDerivationError, FVK_MULTIPATH, FullViewingKey,
        FullViewingKeyError, IVK_MULTIPATH, MultipathDescriptorError, P2shFullViewingKey,
        P2shIncomingViewingKey, P2shKey, P2shViewingKeyError,
        test_vectors::{TEST_VECTORS, TestVector},
        write_item,
    };
    use crate::keys::transparent::{NonHardenedChildIndex, extract_zip_48_fields};

    /// The length of the version prefix of a Base58Check-encoded transparent address.
    const B58_ADDRESS_PREFIX_LEN: usize = 2;

    /// The length of a BIP 32 master fingerprint, rendered as hex in a key origin.
    const FINGERPRINT_CHARS: usize = 8;

    /// A master fingerprint that none of the seeds used here derives.
    const FOREIGN_FINGERPRINT: &str = "deadbeef";

    /// Returns the P2SH address that a Base58Check-encoded test vector names.
    ///
    /// The string encoding of a transparent address belongs to `zcash_address`, which
    /// tests the version prefixes. This helper checks only the script hash.
    fn p2sh_address_from_vector(encoded: &str) -> TransparentAddress {
        let decoded = bs58::decode(encoded)
            .with_check(None)
            .into_vec()
            .expect("test vector is valid Base58Check");
        TransparentAddress::ScriptHash(
            decoded[B58_ADDRESS_PREFIX_LEN..]
                .try_into()
                .expect("test vector has a 20-byte payload"),
        )
    }

    /// The key information vector of a 2-of-3 testnet account.
    const TESTNET_KEY_INFO: [&str; 3] = [
        "[cdc1947d/48'/1'/0'/133000']tpubDE9EspXeCJu3ciVFfhjKm8GTkGgfBc8i1RsChvLntTNkx6viGEgCYseXMFV4YC3mAH21zzqhxyRmtknvSaKEaQQZm3vMG1srnKvT2dpmcGG",
        "[831865be/48'/1'/0'/133000']tpubDFPibc5SNFJaFdwvqLni6PKE6YMLGYdhgHLb5e1b6ffYDXtQzZXmexaTwYgL2Fw9MPbM3HBvnvrREbZMcWfFwmgVX11jVfyvpPhqiabNFGv",
        "[608a0a46/48'/1'/0'/133000']tpubDEXMyRMoyoLPXdS8FwG8a9Yw9uLE616eyBdAdBmFR8fw8bDnWSFHXDWuUwaCWCMWRXP35UTXw4haHmvQNsHBDvQTLW9H7t9b1JNXBiXr6df",
    ];

    /// The external (`/0/0`) address of the account of [`TESTNET_KEY_INFO`].
    const TESTNET_EXTERNAL_ADDRESS_0: &str = "t298oLtyAScXcjbJHQYmLyA9ogqvqjarEWt";

    /// The internal (`/1/0`) address of the account of [`TESTNET_KEY_INFO`].
    const TESTNET_INTERNAL_ADDRESS_0: &str = "t2F3c1kD7q3zGDu5AckkGcoK5sSarh3hU91";

    /// Renders a standard multipath descriptor from a threshold argument and key
    /// arguments, without validating either.
    fn descriptor(threshold: &str, keys: &[&str]) -> String {
        let mut s = format!("sh(sortedmulti({threshold}");
        for key in keys {
            s.push(',');
            s.push_str(key);
            s.push_str("/<0;1>/*");
        }
        s.push_str("))");
        s
    }

    fn testnet_descriptor() -> String {
        descriptor("2", &TESTNET_KEY_INFO)
    }

    fn tv_params(tv: &TestVector) -> Network {
        match tv.network {
            "mainnet" => Network::MainNetwork,
            "testnet" => Network::TestNetwork,
            _ => unreachable!(),
        }
    }

    /// Regtest parameters with no network upgrades, which the key encodings do not
    /// depend upon.
    #[derive(Clone)]
    struct RegtestNetwork;

    impl Parameters for RegtestNetwork {
        fn network_type(&self) -> NetworkType {
            NetworkType::Regtest
        }

        fn activation_height(&self, _nu: NetworkUpgrade) -> Option<BlockHeight> {
            None
        }
    }

    /// The seeds of the participants of the account in the cosigner derivation tests.
    const COSIGNER_SEEDS: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];

    /// The seed of a key outside the account in the cosigner derivation tests.
    const OUTSIDER_SEED: [u8; 32] = [4; 32];

    fn cosigner_pubkey(seed: &[u8; 32]) -> AccountPubKey {
        AccountPrivKey::from_seed(&TestNetwork, seed, AccountId::ZERO)
            .unwrap()
            .to_account_pubkey()
    }

    /// The 2-of-3 testnet account of [`COSIGNER_SEEDS`].
    fn cosigner_account() -> FullViewingKey {
        FullViewingKey::standard(
            NonZeroU8::new(2).unwrap(),
            COSIGNER_SEEDS.iter().map(cosigner_pubkey).collect(),
        )
        .unwrap()
    }

    /// Returns `key_info` with the master fingerprint in its key origin replaced.
    ///
    /// A key origin's fingerprint is parsed verbatim, so this is an edit anyone holding
    /// the expression can make before passing it on.
    fn rewrite_fingerprint(key_info: &str, fingerprint: &str) -> String {
        assert_eq!(fingerprint.len(), FINGERPRINT_CHARS);

        let origin = key_info
            .strip_prefix('[')
            .expect("a KEY_INFO expression opens with its key origin");

        format!("[{fingerprint}{}", &origin[FINGERPRINT_CHARS..])
    }

    #[test]
    fn equality_ignores_the_key_origin() {
        let key = cosigner_pubkey(&COSIGNER_SEEDS[0]);

        let expression = key.key_info_expression(&TestNetwork);
        let rewritten = rewrite_fingerprint(&expression, FOREIGN_FINGERPRINT);
        assert_ne!(expression, rewritten);

        let relabeled = AccountPubKey::parse_key_info_expression(&rewritten, &TestNetwork)
            .expect("rewriting the fingerprint leaves a valid KEY_INFO expression");

        assert_eq!(key, relabeled);
    }

    #[test]
    fn a_relabeled_cosigner_key_still_matches_its_seed() {
        let mut key_info = COSIGNER_SEEDS
            .iter()
            .map(cosigner_pubkey)
            .collect::<Vec<_>>();

        let expression = key_info[0].key_info_expression(&TestNetwork);
        key_info[0] = AccountPubKey::parse_key_info_expression(
            &rewrite_fingerprint(&expression, FOREIGN_FINGERPRINT),
            &TestNetwork,
        )
        .expect("rewriting the fingerprint leaves a valid KEY_INFO expression");

        let fvk = FullViewingKey::standard(NonZeroU8::new(2).unwrap(), key_info)
            .expect("relabeling does not change the derivation the keys share");

        assert!(
            fvk.derive_matching_account_priv_key(&COSIGNER_SEEDS[0])
                .expect("chance of failure is negligible")
                .is_some(),
        );
    }

    #[test]
    fn cosigner_bip32_derivation_has_the_full_path() {
        let fvk = cosigner_account();
        let address_index = NonHardenedChildIndex::from_index(5).unwrap();
        let coin_type = ChildNumber::new(TestNetwork.coin_type(), true).unwrap();
        for seed in &COSIGNER_SEEDS {
            let participant = cosigner_pubkey(seed);
            let seed_fp = SeedFingerprint::from_seed(seed).unwrap();
            for scope in [zip32::Scope::External, zip32::Scope::Internal] {
                let (address, redeem_script) = fvk.derive_address(scope, address_index);
                let (pubkey, derivation) = fvk
                    .cosigner_bip32_derivation(
                        &participant,
                        &seed_fp,
                        scope,
                        address_index,
                        &address,
                        &redeem_script.weaken(),
                    )
                    .unwrap();
                assert_eq!(
                    pubkey,
                    participant.derive_address_pubkey(scope, address_index)
                );
                assert_eq!(
                    extract_zip_48_fields(&derivation, &seed_fp, coin_type),
                    Some((AccountId::ZERO, scope, address_index))
                );
                // The key signs for the address: it is a key of the redeem script.
                let redeem_script_bytes = redeem_script.to_bytes();
                assert!(
                    redeem_script_bytes
                        .windows(33)
                        .any(|w| w == pubkey.serialize())
                );
            }
        }
    }

    #[test]
    fn participant_index_compares_the_derivation_path_but_not_the_fingerprint() {
        let fvk = cosigner_account();
        for (exp_index, seed) in COSIGNER_SEEDS.iter().enumerate() {
            let participant = cosigner_pubkey(seed);
            let with_origin = |fingerprint, derivation| AccountPubKey {
                origin: KeyOrigin::from_parts(fingerprint, derivation),
                key: participant.key.clone(),
            };
            let path = participant.origin.derivation().to_vec();
            let mut other_account_path = path.clone();
            other_account_path[2] = ChildNumber::new(1, true).unwrap();
            assert_ne!(other_account_path, path);
            let other_fingerprint = with_origin([0; 4], path);
            let other_account = with_origin(*participant.origin.fingerprint(), other_account_path);

            assert_eq!(fvk.participant_index(&participant), Some(exp_index));
            assert_eq!(fvk.participant_index(&other_fingerprint), Some(exp_index));
            assert_eq!(fvk.participant_index(&other_account), None);
        }

        let outsider = cosigner_pubkey(&OUTSIDER_SEED);
        assert_eq!(fvk.participant_index(&outsider), None);
    }

    #[test]
    fn cosigner_bip32_derivation_rejects_an_outsider() {
        let fvk = cosigner_account();
        let address_index = NonHardenedChildIndex::ZERO;
        let (address, redeem_script) = fvk.derive_address(zip32::Scope::External, address_index);
        assert_eq!(
            fvk.cosigner_bip32_derivation(
                &cosigner_pubkey(&OUTSIDER_SEED),
                &SeedFingerprint::from_seed(&OUTSIDER_SEED).unwrap(),
                zip32::Scope::External,
                address_index,
                &address,
                &redeem_script.weaken(),
            ),
            Err(CosignerDerivationError::NotParticipant)
        );
    }

    #[test]
    fn cosigner_bip32_derivation_rejects_another_script() {
        let fvk = cosigner_account();
        let participant = cosigner_pubkey(&COSIGNER_SEEDS[0]);
        let seed_fp = SeedFingerprint::from_seed(&COSIGNER_SEEDS[0]).unwrap();
        let address_index = NonHardenedChildIndex::ZERO;
        let derive = |scope, address: &TransparentAddress, redeem_script: &script::FromChain| {
            fvk.cosigner_bip32_derivation(
                &participant,
                &seed_fp,
                scope,
                address_index,
                address,
                redeem_script,
            )
        };
        let (address, redeem_script) = fvk.derive_address(zip32::Scope::External, address_index);

        // A 1-of-2 script of the participant's key and an outsider's key.
        let crafted = sortedmulti(
            1,
            &[&participant, &cosigner_pubkey(&OUTSIDER_SEED)].map(|key| {
                key.key_expression_for_address(Prefix::TPUB, zip32::Scope::External, address_index)
            }),
        )
        .unwrap();
        let crafted_address =
            TransparentAddress::from_script_pubkey(&sh(&crafted).unwrap()).unwrap();
        assert_eq!(
            derive(zip32::Scope::External, &crafted_address, &crafted.weaken()),
            Err(CosignerDerivationError::NotDerivedAddress)
        );

        // The account's address with the crafted redeem script, and conversely.
        assert_eq!(
            derive(zip32::Scope::External, &address, &crafted.weaken()),
            Err(CosignerDerivationError::NotDerivedAddress)
        );
        assert_eq!(
            derive(
                zip32::Scope::External,
                &crafted_address,
                &redeem_script.weaken()
            ),
            Err(CosignerDerivationError::NotDerivedAddress)
        );

        // The account's address, described at another scope.
        assert_eq!(
            derive(zip32::Scope::Internal, &address, &redeem_script.weaken()),
            Err(CosignerDerivationError::NotDerivedAddress)
        );
    }

    #[test]
    fn zip_48_example() {
        let params = MainNetwork;
        let seeds = [[1; 32], [2; 32], [3; 32]];

        let key_info = seeds
            .iter()
            .map(|seed| {
                AccountPrivKey::from_seed(&params, seed, AccountId::ZERO)
                    .unwrap()
                    .to_account_pubkey()
            })
            .collect();

        let fvk = FullViewingKey::standard(NonZeroU8::new(2).unwrap(), key_info).unwrap();

        assert_eq!(
            fvk.wallet_descriptor_template(),
            "sh(sortedmulti(2,@0/**,@1/**,@2/**))",
        );
        assert_eq!(
            fvk.multipath_descriptor(&params),
            "sh(sortedmulti(2,[4ba43603/48'/133'/0'/133000']xpub6E96VHgq8MKkYGuNLDjxLxH3LH93NGJX5xSufVjnh7zM8bKehGr3iekJLyc8WJiMemYWuXLPKwygt3j9nfJCapPkYRfCc5YFvzb3aMLsQdV/<0;1>/*,[8dfc9b34/48'/133'/0'/133000']xpub6EuQaJQHwbf2mbyHoYcyjcj9ByB8EeKp4zSKTT9EdxfaQJDgou3SR3oYtP7AYoHQtEUsnsjgdZD8n7c7G4Pv4iXMt98sCvdWNXs1bvhEu29/<0;1>/*,[56c4fac3/48'/133'/0'/133000']xpub6EVJBC6rV3qaNwfK3ChbjpEHnqhymSLmvqB1rKu7sRPH7szS9f4jDAiPyAF7PbnRH512uHhT4te6EJppbCWURtDKbiygGWphd5ej21oNqAx/<0;1>/*))",
        );
        for (i, addr) in [
            (0, "t3gDnw36YBC6SSmccqJYCsq6xtzGXamGxKd"),
            (1, "t3Tb7JHhVdVJ3vQPpji6pAHbFazTgVHhJZC"),
            (2, "t3gXpirdnRUdsXaeeMjMpTcXVFigQst5ekR"),
        ] {
            assert_eq!(
                fvk.derive_address(
                    zip32::Scope::External,
                    NonHardenedChildIndex::const_from_index(i)
                )
                .0,
                p2sh_address_from_vector(addr),
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn test_vectors() {
        let seeds = (0..16)
            .map(|i| {
                [
                    i, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48,
                    0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48,
                    0x48, 0x48, 0x48, 0x48, 0x48, 0x48,
                ]
            })
            .collect::<Vec<_>>();

        for tv in TEST_VECTORS {
            let (params, xprv_prefix, xpub_prefix) = match tv.network {
                "mainnet" => (Network::MainNetwork, Prefix::XPRV, Prefix::XPUB),
                "testnet" => (Network::TestNetwork, Prefix::TPRV, Prefix::TPUB),
                _ => unreachable!(),
            };

            let privkeys = (0..tv.key_information_vector.len())
                .zip(&seeds)
                .map(|(_, seed)| {
                    AccountPrivKey::from_seed(
                        &params,
                        seed,
                        zip32::AccountId::try_from(tv.account).unwrap(),
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();

            for (actual, expected) in privkeys.iter().zip(tv.xprv_keys) {
                assert_eq!(actual.key.to_string(xprv_prefix).as_str(), *expected);
            }

            let key_info = privkeys
                .iter()
                .map(|privkey| privkey.to_account_pubkey())
                .collect::<Vec<_>>();

            for (actual, expected) in key_info.iter().zip(tv.xpub_keys) {
                assert_eq!(actual.key.to_string(xpub_prefix).as_str(), *expected);
            }

            let fvk =
                FullViewingKey::standard(NonZeroU8::new(tv.required).unwrap(), key_info).unwrap();

            assert_eq!(
                fvk.wallet_descriptor_template(),
                tv.wallet_descriptor_template,
            );

            for (key, expected) in fvk.key_info.iter().zip(tv.key_information_vector) {
                assert_eq!(
                    AccountPubKey::parse_key_info_expression(expected, &params).as_ref(),
                    Some(key),
                );
                assert_eq!(&key.key_info_expression(&params), expected);
            }

            for (i, seed) in seeds.iter().enumerate() {
                if i < tv.key_information_vector.len() {
                    assert!(matches!(
                        fvk.derive_matching_account_priv_key(seed),
                        Ok(Some(_)),
                    ));
                } else {
                    assert!(matches!(
                        fvk.derive_matching_account_priv_key(seed),
                        Ok(None),
                    ));
                }
            }

            for (i, address) in tv.external_addresses {
                assert_eq!(
                    fvk.derive_address(
                        zip32::Scope::External,
                        NonHardenedChildIndex::const_from_index(*i)
                    )
                    .0,
                    p2sh_address_from_vector(address),
                )
            }

            for (i, address) in tv.change_addresses {
                assert_eq!(
                    fvk.derive_address(
                        zip32::Scope::Internal,
                        NonHardenedChildIndex::const_from_index(*i)
                    )
                    .0,
                    p2sh_address_from_vector(address),
                )
            }
        }
    }

    #[test]
    fn multipath_descriptor_round_trip_testnet() {
        let s = testnet_descriptor();
        let fvk = FullViewingKey::parse_multipath_descriptor(&s, &TestNetwork).unwrap();
        assert_eq!(fvk.threshold.get(), 2);
        assert_eq!(fvk.multipath_descriptor(&TestNetwork), s);
        assert_eq!(fvk.key_info.len(), TESTNET_KEY_INFO.len());
        for (key, expected) in fvk.key_info.iter().zip(TESTNET_KEY_INFO) {
            assert_eq!(key.key_info_expression(&TestNetwork), expected);
        }
    }

    #[test]
    fn multipath_descriptor_round_trip_test_vectors() {
        for tv in TEST_VECTORS {
            let params = tv_params(tv);
            let key_info = tv
                .key_information_vector
                .iter()
                .map(|s| AccountPubKey::parse_key_info_expression(s, &params).unwrap())
                .collect();
            let fvk =
                FullViewingKey::standard(NonZeroU8::new(tv.required).unwrap(), key_info).unwrap();

            let s = fvk.multipath_descriptor(&params);
            let parsed = FullViewingKey::parse_multipath_descriptor(&s, &params).unwrap();
            assert_eq!(parsed.threshold, fvk.threshold);
            assert_eq!(parsed.key_info, fvk.key_info);
            assert_eq!(parsed.multipath_descriptor(&params), s);

            for (i, address) in tv.external_addresses {
                assert_eq!(
                    parsed
                        .derive_address(
                            zip32::Scope::External,
                            NonHardenedChildIndex::const_from_index(*i)
                        )
                        .0,
                    p2sh_address_from_vector(address),
                );
            }
            for (i, address) in tv.change_addresses {
                assert_eq!(
                    parsed
                        .derive_address(
                            zip32::Scope::Internal,
                            NonHardenedChildIndex::const_from_index(*i)
                        )
                        .0,
                    p2sh_address_from_vector(address),
                );
            }
        }
    }

    #[test]
    fn is_equivalent_ignores_key_order() {
        let [a, b, c] = TESTNET_KEY_INFO;
        let fvk = FullViewingKey::parse_multipath_descriptor(&testnet_descriptor(), &TestNetwork)
            .unwrap();
        let reordered =
            FullViewingKey::parse_multipath_descriptor(&descriptor("2", &[c, a, b]), &TestNetwork)
                .unwrap();

        assert!(fvk.is_equivalent(&reordered));
        assert!(reordered.is_equivalent(&fvk));
        // The order given is kept in the descriptor.
        assert_ne!(
            fvk.multipath_descriptor(&TestNetwork),
            reordered.multipath_descriptor(&TestNetwork),
        );
        for scope in [zip32::Scope::External, zip32::Scope::Internal] {
            for i in 0..5 {
                let index = NonHardenedChildIndex::const_from_index(i);
                assert_eq!(
                    fvk.derive_address(scope, index),
                    reordered.derive_address(scope, index),
                );
            }
        }

        // A different threshold or key set is not equal.
        let other_threshold =
            FullViewingKey::parse_multipath_descriptor(&descriptor("3", &[c, a, b]), &TestNetwork)
                .unwrap();
        assert!(!fvk.is_equivalent(&other_threshold));
        let subset =
            FullViewingKey::parse_multipath_descriptor(&descriptor("2", &[a, b]), &TestNetwork)
                .unwrap();
        assert!(!fvk.is_equivalent(&subset));
        assert!(!subset.is_equivalent(&fvk));
    }

    #[test]
    fn is_equivalent_ignores_key_origin_and_attrs() {
        let [a, b, c] = TESTNET_KEY_INFO;
        let fvk = FullViewingKey::parse_multipath_descriptor(&testnet_descriptor(), &TestNetwork)
            .unwrap();

        // A different fingerprint.
        let refingerprinted = a.replacen("cdc1947d", "00000000", 1);
        let other = FullViewingKey::parse_multipath_descriptor(
            &descriptor("2", &[&refingerprinted, b, c]),
            &TestNetwork,
        )
        .unwrap();
        assert_ne!(
            fvk.multipath_descriptor(&TestNetwork),
            other.multipath_descriptor(&TestNetwork),
        );
        assert!(fvk.is_equivalent(&other));

        // Different extended key attributes, with the same chain code and public key.
        let key = fvk.key_info.first();
        let attrs = key.key.attrs();
        let altered = AccountPubKey {
            origin: key.origin.clone(),
            key: ExtendedPublicKey::new(
                *key.key.public_key(),
                ExtendedKeyAttrs {
                    depth: attrs.depth + 1,
                    parent_fingerprint: [0; 4],
                    child_number: ChildNumber::new(1, false).unwrap(),
                    chain_code: attrs.chain_code,
                },
            ),
        };
        assert_ne!(altered.key, key.key);
        assert_eq!(&altered, key);
        let mut key_info = fvk.key_info.clone().into_iter().collect::<Vec<_>>();
        key_info[0] = altered;
        let other = FullViewingKey::standard(fvk.threshold, key_info).unwrap();
        assert!(fvk.is_equivalent(&other));
    }

    #[test]
    fn parse_multipath_descriptor_normalizes_key_expressions() {
        let [a, b, c] = TESTNET_KEY_INFO;
        let alternate = a.replacen("cdc1947d", "CDC1947D", 1).replace('\'', "h");
        assert_ne!(alternate, a);
        let fvk = FullViewingKey::parse_multipath_descriptor(
            &descriptor("2", &[&alternate, b, c]),
            &TestNetwork,
        )
        .unwrap();
        assert_eq!(fvk.multipath_descriptor(&TestNetwork), testnet_descriptor());
    }

    #[test]
    fn multipath_descriptor_round_trip_regtest() {
        let s = testnet_descriptor();
        let fvk = FullViewingKey::parse_multipath_descriptor(&s, &RegtestNetwork).unwrap();
        assert_eq!(fvk.multipath_descriptor(&RegtestNetwork), s);
    }

    proptest! {
        #[test]
        fn multipath_descriptor_round_trip_permuted(
            (tv, order, threshold) in (0..TEST_VECTORS.len()).prop_flat_map(|i| {
                let tv = &TEST_VECTORS[i];
                let n = tv.key_information_vector.len();
                (
                    Just(i),
                    Just((0..n).collect::<Vec<_>>()).prop_shuffle(),
                    1..=u8::try_from(n).unwrap(),
                )
            })
        ) {
            let tv = &TEST_VECTORS[tv];
            let params = tv_params(tv);
            let threshold = NonZeroU8::new(threshold).unwrap();
            let key = |i: usize| {
                AccountPubKey::parse_key_info_expression(tv.key_information_vector[i], &params)
                    .unwrap()
            };
            let fvk = FullViewingKey::standard(threshold, order.iter().map(|i| key(*i)).collect())
                .unwrap();
            let in_order =
                FullViewingKey::standard(threshold, (0..order.len()).map(key).collect()).unwrap();

            let s = fvk.multipath_descriptor(&params);
            let parsed = FullViewingKey::parse_multipath_descriptor(&s, &params).unwrap();
            prop_assert_eq!(parsed.multipath_descriptor(&params), s);
            prop_assert_eq!(&parsed.key_info, &fvk.key_info);
            prop_assert!(parsed.is_equivalent(&in_order));
            prop_assert!(in_order.is_equivalent(&parsed));
            for scope in [zip32::Scope::External, zip32::Scope::Internal] {
                prop_assert_eq!(
                    parsed.derive_address(scope, NonHardenedChildIndex::ZERO),
                    in_order.derive_address(scope, NonHardenedChildIndex::ZERO)
                );
            }
        }
    }

    #[test]
    fn standard_rejects_duplicate_pubkeys() {
        let key = AccountPrivKey::from_seed(&MainNetwork, &[1; 32], AccountId::ZERO)
            .unwrap()
            .to_account_pubkey();
        assert!(matches!(
            FullViewingKey::standard(NonZeroU8::new(1).unwrap(), vec![key.clone(), key]),
            Err(FullViewingKeyError::DuplicatePubKeys),
        ));
    }

    #[test]
    fn parse_multipath_descriptor_rejections() {
        let [a, b, c] = TESTNET_KEY_INFO;
        let valid = testnet_descriptor();
        let parse = |s: &str| FullViewingKey::parse_multipath_descriptor(s, &TestNetwork);

        // Wrong wrapper or script expression, or trailing data.
        let inner = valid
            .strip_prefix("sh(")
            .and_then(|s| s.strip_suffix(')'))
            .unwrap();
        for s in [
            format!("wsh({inner})"),
            format!("sh(multi({})", inner.strip_prefix("sortedmulti(").unwrap()),
            inner.to_string(),
            format!("{valid}x"),
            format!("{valid}#qwertyui"),
            format!(" {valid}"),
            format!("{valid}\n"),
            valid.replacen("sh(", "sh( ", 1),
            String::new(),
        ] {
            assert!(
                matches!(parse(&s), Err(MultipathDescriptorError::UnsupportedScript)),
                "{s}",
            );
        }

        // Invalid or non-canonical threshold.
        for threshold in ["", "0", "02", "+2", " 2", "256", "two"] {
            assert!(
                matches!(
                    parse(&descriptor(threshold, &TESTNET_KEY_INFO)),
                    Err(MultipathDescriptorError::InvalidThreshold),
                ),
                "{threshold}",
            );
        }

        // Missing or different multipath derivation.
        for suffix in ["", "/*", "/**", "/<1;0>/*", "/0/*", "/<0;1>/*/"] {
            let s = format!("sh(sortedmulti(2,{a}/<0;1>/*,{b}{suffix},{c}/<0;1>/*))");
            assert!(
                matches!(
                    parse(&s),
                    Err(MultipathDescriptorError::UnsupportedKeyDerivation { index: 1 }),
                ),
                "{s}",
            );
        }
        // An unbalanced closing parenthesis ends up in the last key.
        assert!(matches!(
            parse(&format!("{valid})")),
            Err(MultipathDescriptorError::UnsupportedKeyDerivation { index: 2 }),
        ));
        assert!(matches!(
            parse(&descriptor("2", &[a, b, c]).replace(",[", ",,[")),
            Err(MultipathDescriptorError::UnsupportedKeyDerivation { index: 0 }),
        ));

        // Whitespace around a key.
        let spaced_key = format!(" {b}");
        assert!(matches!(
            parse(&descriptor("2", &[a, &spaced_key, c])),
            Err(MultipathDescriptorError::InvalidKeyInfo { index: 1 }),
        ));

        // Network mismatch.
        assert!(matches!(
            FullViewingKey::parse_multipath_descriptor(&valid, &MainNetwork),
            Err(MultipathDescriptorError::InvalidKeyInfo { index: 0 }),
        ));

        // Coin type mismatch: a mainnet key whose origin claims the testnet coin type.
        let mainnet_key = AccountPrivKey::from_seed(&MainNetwork, &[1; 32], AccountId::ZERO)
            .unwrap()
            .to_account_pubkey()
            .key_info_expression(&MainNetwork);
        let wrong_coin_type = mainnet_key.replace("/48'/133'/", "/48'/1'/");
        assert_ne!(wrong_coin_type, mainnet_key);
        assert!(matches!(
            FullViewingKey::parse_multipath_descriptor(
                &descriptor("1", &[&wrong_coin_type]),
                &MainNetwork,
            ),
            Err(MultipathDescriptorError::InvalidKeyInfo { index: 0 }),
        ));

        // Keys that do not form a standard full viewing key.
        assert!(matches!(
            parse(&descriptor("2", &[])),
            Err(MultipathDescriptorError::InvalidKeySet(
                FullViewingKeyError::NoPubKeys
            )),
        ));
        assert!(matches!(
            parse(&descriptor("4", &TESTNET_KEY_INFO)),
            Err(MultipathDescriptorError::InvalidKeySet(
                FullViewingKeyError::InvalidThreshold
            )),
        ));
        assert!(matches!(
            parse(&descriptor("2", &[a, b, a])),
            Err(MultipathDescriptorError::InvalidKeySet(
                FullViewingKeyError::DuplicatePubKeys
            )),
        ));
        // The same public key under a different fingerprint is still a duplicate.
        let refingerprinted = a.replacen("cdc1947d", "00000000", 1);
        assert!(matches!(
            parse(&descriptor("2", &[a, b, &refingerprinted])),
            Err(MultipathDescriptorError::InvalidKeySet(
                FullViewingKeyError::DuplicatePubKeys
            )),
        ));

        let key_for = |seed: u8, account: u32| {
            AccountPrivKey::from_seed(
                &MainNetwork,
                &[seed; 32],
                AccountId::try_from(account).unwrap(),
            )
            .unwrap()
            .to_account_pubkey()
            .key_info_expression(&MainNetwork)
        };
        let (k0, k1) = (key_for(1, 0), key_for(2, 1));
        assert!(matches!(
            FullViewingKey::parse_multipath_descriptor(&descriptor("1", &[&k0, &k1]), &MainNetwork,),
            Err(MultipathDescriptorError::InvalidKeySet(
                FullViewingKeyError::IncompatiblePubKeys
            )),
        ));
        let many_keys = (0..16).map(|seed| key_for(seed, 0)).collect::<Vec<_>>();
        let many_keys = many_keys.iter().map(String::as_str).collect::<Vec<_>>();
        assert!(matches!(
            FullViewingKey::parse_multipath_descriptor(&descriptor("1", &many_keys), &MainNetwork,),
            Err(MultipathDescriptorError::InvalidKeySet(
                FullViewingKeyError::TooManyPubKeys
            )),
        ));
    }

    #[test]
    fn to_p2sh_full_viewing_key_is_canonical() {
        let [a, b, c] = TESTNET_KEY_INFO;
        let fvk = FullViewingKey::parse_multipath_descriptor(&testnet_descriptor(), &TestNetwork)
            .unwrap();
        let item = fvk.to_p2sh_full_viewing_key();
        assert_eq!(item.threshold(), fvk.threshold);
        assert!(item.key_info().iter().is_sorted());

        // Neither the order of the keys nor their origins affect the item.
        let refingerprinted = a.replacen("cdc1947d", "00000000", 1);
        let other = FullViewingKey::parse_multipath_descriptor(
            &descriptor("2", &[c, &refingerprinted, b]),
            &TestNetwork,
        )
        .unwrap();
        assert_eq!(other.to_p2sh_full_viewing_key(), item);

        // The item derives the same addresses as the full viewing key.
        let ivk = item.to_incoming_viewing_key().unwrap();
        for i in 0..5 {
            let index = NonHardenedChildIndex::const_from_index(i);
            assert_eq!(
                ivk.derive_address(index),
                fvk.derive_address(zip32::Scope::External, index),
            );
            for scope in [zip32::Scope::External, zip32::Scope::Internal] {
                assert_eq!(
                    item.derive_address(scope, index),
                    fvk.derive_address(scope, index),
                );
            }
        }

        // The canonical encoding round-trips.
        assert_matches!(P2shFullViewingKey::parse(&item.to_bytes()), Ok(parsed) if parsed == item);
    }

    #[test]
    fn p2sh_full_viewing_key_derives_both_branches() {
        let item = FullViewingKey::parse_multipath_descriptor(&testnet_descriptor(), &TestNetwork)
            .unwrap()
            .to_p2sh_full_viewing_key();
        let index = NonHardenedChildIndex::ZERO;
        let derive = |scope| item.derive_address(scope, index).0;

        assert_eq!(
            derive(zip32::Scope::External),
            p2sh_address_from_vector(TESTNET_EXTERNAL_ADDRESS_0)
        );
        assert_eq!(
            derive(zip32::Scope::Internal),
            p2sh_address_from_vector(TESTNET_INTERNAL_ADDRESS_0)
        );
    }

    #[test]
    fn p2sh_viewing_key_new_sorts_keys() {
        let fvk = FullViewingKey::parse_multipath_descriptor(&testnet_descriptor(), &TestNetwork)
            .unwrap();
        let sorted = fvk.to_p2sh_full_viewing_key().key_info().clone();
        let mut reversed = sorted.iter().cloned().collect::<Vec<_>>();
        reversed.reverse();
        assert_ne!(reversed, sorted.iter().cloned().collect::<Vec<_>>());

        let item = P2shFullViewingKey::new(fvk.threshold, reversed.clone()).unwrap();
        assert_eq!(item.key_info(), &sorted);
        let ivk_item = P2shIncomingViewingKey::new(fvk.threshold, reversed).unwrap();
        assert_eq!(ivk_item.key_info(), &sorted);
    }

    #[test]
    fn p2sh_viewing_key_parse_sorts_keys() {
        let fvk = FullViewingKey::parse_multipath_descriptor(&testnet_descriptor(), &TestNetwork)
            .unwrap();
        let canonical = fvk.to_p2sh_full_viewing_key();
        let mut reversed = canonical.key_info().iter().cloned().collect::<Vec<_>>();
        reversed.reverse();
        let reversed = NonEmpty::from_vec(reversed).unwrap();

        let mut fvk_bytes = vec![];
        write_item(fvk.threshold, &reversed, FVK_MULTIPATH, &mut fvk_bytes).unwrap();
        let parsed = P2shFullViewingKey::parse(&fvk_bytes).unwrap();
        assert_eq!(parsed, canonical);
        assert_eq!(parsed.to_bytes(), canonical.to_bytes());

        let canonical_ivk = canonical.to_incoming_viewing_key().unwrap();
        let mut reversed_ivk = canonical_ivk.key_info().iter().cloned().collect::<Vec<_>>();
        reversed_ivk.reverse();
        let mut ivk_bytes = vec![];
        write_item(
            fvk.threshold,
            &NonEmpty::from_vec(reversed_ivk).unwrap(),
            IVK_MULTIPATH,
            &mut ivk_bytes,
        )
        .unwrap();
        let parsed = P2shIncomingViewingKey::parse(&ivk_bytes).unwrap();
        assert_eq!(parsed, canonical_ivk);
        assert_eq!(parsed.to_bytes(), canonical_ivk.to_bytes());
    }

    #[test]
    fn p2sh_viewing_key_rejects_duplicate_pubkeys() {
        let fvk = FullViewingKey::parse_multipath_descriptor(&testnet_descriptor(), &TestNetwork)
            .unwrap();
        let item = fvk.to_p2sh_full_viewing_key();
        let [k0, k1, _] =
            <[P2shKey; 3]>::try_from(item.key_info().iter().cloned().collect::<Vec<_>>()).unwrap();
        // The same public key under another chain code.
        let rechained = P2shKey::new([0xff; 32], *k0.public_key());

        for mut key_info in [
            vec![k0.clone(), k0.clone(), k1.clone()],
            vec![k0.clone(), rechained, k1],
        ] {
            assert_matches!(
                P2shFullViewingKey::new(fvk.threshold, key_info.clone()),
                Err(P2shViewingKeyError::DuplicatePubKeys)
            );
            assert_matches!(
                P2shIncomingViewingKey::new(fvk.threshold, key_info.clone()),
                Err(P2shViewingKeyError::DuplicatePubKeys)
            );

            key_info.sort_unstable();
            let key_info = NonEmpty::from_vec(key_info).unwrap();
            let mut fvk_bytes = vec![];
            write_item(fvk.threshold, &key_info, FVK_MULTIPATH, &mut fvk_bytes).unwrap();
            assert_matches!(
                P2shFullViewingKey::parse(&fvk_bytes),
                Err(P2shViewingKeyError::DuplicatePubKeys)
            );
            let mut ivk_bytes = vec![];
            write_item(fvk.threshold, &key_info, IVK_MULTIPATH, &mut ivk_bytes).unwrap();
            assert_matches!(
                P2shIncomingViewingKey::parse(&ivk_bytes),
                Err(P2shViewingKeyError::DuplicatePubKeys)
            );
        }
    }
}
