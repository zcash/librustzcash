//! Statements of the outputs that an application can have signed for.
//!
//! The wallet database does not record which spending keys are available. Queries whose result
//! depends on spend authority, such as note selection and balance computation, instead take a
//! [`SpendAuthority`] from the caller. The caller states which outputs the application can have
//! signed for, with either of:
//!
//! - spending keys that the application holds;
//! - an external signer: a hardware device, a threshold signing group, or any other party to
//!   which the application sends a PCZT for signing.
//!
//! The wallet treats the two cases alike. An application that holds no spending key for an
//! account, but that sends PCZTs to an external signer for the account, states the pools in
//! which that signer can sign with [`AccountSpendAuthority::for_pools`]. The account does not
//! need a ZIP 32 derivation.
//!
//! Every key known to the wallet belongs to an account, so authority is stated per account. The
//! wallet evaluates it against the receiving address of each output of account `a`:
//!
//! | Receiver                                        | Authorized when                                   |
//! | ----------------------------------------------- | ------------------------------------------------- |
//! | Derived from the keys of `a`, in pool `p`       | the authority for `a` holds pool `p`              |
//! | Standalone P2PKH with public key `pk`           | the authority for `a` holds `pk`                  |
//! | Standalone P2SH with redeem script address `s`  | the authority for `a` names `s`                   |
//! | Standalone, imported by address only            | never                                             |
//!
//! An authority holds a standalone public key either by listing it, or by covering every
//! standalone public key of the account that the wallet records with a given spending key
//! custody. The wallet records that custody when the public key is imported.
//!
//! A P2SH output is authorized only by naming its script's address. Holding a key that the
//! script refers to does not authorize it: the authority asserts that the application can
//! satisfy that specific script, alone or as one party to a multi-party signing.
//!
//! Each of these conditions is monotone: an authority that holds more never authorizes less.
//! Consequently, the spendable value that the wallet reports for an authority never exceeds
//! the spendable value it reports for a larger one.

use std::{
    collections::{BTreeSet, HashMap},
    hash::Hash,
};

use zcash_protocol::PoolType;

#[cfg(feature = "transparent-inputs")]
use ::transparent::address::TransparentAddress;

/// The outputs that an application can have signed for, as stated by the caller.
///
/// A spend authority is an assertion by the caller. For every output that it authorizes, the
/// application can obtain the required signatures: from spending keys that it holds, from an
/// external signer to which it sends a PCZT, or from both. Outputs that it does not authorize are
/// reported as watch-only value and are never selected for spending.
#[derive(Debug, Clone)]
pub struct SpendAuthority<AccountId> {
    accounts: HashMap<AccountId, AccountSpendAuthority>,
}

impl<AccountId: Eq + Hash> SpendAuthority<AccountId> {
    /// Constructs a spend authority from the authority held for each account. An account that
    /// is absent from `accounts` has no authority.
    pub fn new(accounts: HashMap<AccountId, AccountSpendAuthority>) -> Self {
        Self { accounts }
    }

    /// A spend authority that holds nothing. Every output is watch-only under it.
    pub fn none() -> Self {
        Self::new(HashMap::new())
    }

    /// Returns the authority held for each account.
    pub fn accounts(&self) -> &HashMap<AccountId, AccountSpendAuthority> {
        &self.accounts
    }

    /// Returns the authority held for `account`, or `None` if it has none.
    pub fn account(&self, account: &AccountId) -> Option<&AccountSpendAuthority> {
        self.accounts.get(account)
    }

    /// Returns whether outputs received in `pool` at addresses derived from `account`'s keys
    /// are authorized.
    pub fn authorizes_account_pool(&self, account: &AccountId, pool: PoolType) -> bool {
        self.account(account)
            .is_some_and(|authority| authority.authorizes_pool(pool))
    }
}

/// The spend authority held for the key material of a single account.
///
/// Authority over key material derived from the account's keys is stated per pool, because a
/// signer may be able to sign for some of an account's pools but not for others. Which pools to
/// state depends on what the signer can sign, and not only on which keys it holds. For example,
/// one spending key authorizes spends in both [`PoolType::ORCHARD`] and [`PoolType::IRONWOOD`],
/// but a hardware device may support only one of the two pools. The two kinds of transparent
/// value are separate pools: [`PoolType::LEGACY_TRANSPARENT`] and
/// [`PoolType::ZIP273_TRANSPARENT`].
/// Authority over the account's standalone transparent key material is stated separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSpendAuthority {
    pools: BTreeSet<PoolType>,
    #[cfg(feature = "transparent-inputs")]
    standalone_pubkeys: StandalonePubkeys,
    #[cfg(feature = "transparent-inputs")]
    standalone_scripts: BTreeSet<TransparentAddress>,
}

impl AccountSpendAuthority {
    /// Constructs an account authority that holds the given pools of derived key material and
    /// no standalone key material.
    pub fn for_pools(pools: BTreeSet<PoolType>) -> Self {
        Self {
            pools,
            #[cfg(feature = "transparent-inputs")]
            standalone_pubkeys: StandalonePubkeys::Only(BTreeSet::new()),
            #[cfg(feature = "transparent-inputs")]
            standalone_scripts: BTreeSet::new(),
        }
    }

    /// Constructs an account authority from the held pools of derived key material, the held
    /// standalone public keys, and the P2SH addresses of the standalone redeem scripts that the
    /// application can satisfy. An address in `standalone_scripts` that is not a P2SH address
    /// authorizes nothing.
    #[cfg(feature = "transparent-inputs")]
    pub fn new(
        pools: BTreeSet<PoolType>,
        standalone_pubkeys: StandalonePubkeys,
        standalone_scripts: BTreeSet<TransparentAddress>,
    ) -> Self {
        Self {
            pools,
            standalone_pubkeys,
            standalone_scripts,
        }
    }

    /// Returns the pools in which outputs received at addresses derived from the account's
    /// keys are authorized.
    pub fn pools(&self) -> &BTreeSet<PoolType> {
        &self.pools
    }

    /// Returns the standalone public keys held.
    #[cfg(feature = "transparent-inputs")]
    pub fn standalone_pubkeys(&self) -> &StandalonePubkeys {
        &self.standalone_pubkeys
    }

    /// Returns the P2SH addresses of the standalone redeem scripts named by this authority.
    #[cfg(feature = "transparent-inputs")]
    pub fn standalone_scripts(&self) -> &BTreeSet<TransparentAddress> {
        &self.standalone_scripts
    }

    /// Returns whether outputs received in `pool` at addresses derived from the account's keys
    /// are authorized.
    pub fn authorizes_pool(&self, pool: PoolType) -> bool {
        self.pools.contains(&pool)
    }

    /// Returns whether an output received at the account's standalone P2SH address
    /// `script_address` is authorized.
    #[cfg(feature = "transparent-inputs")]
    pub fn authorizes_script(&self, script_address: &TransparentAddress) -> bool {
        matches!(script_address, TransparentAddress::ScriptHash(_))
            && self.standalone_scripts.contains(script_address)
    }
}

/// Whether the application holds the spending key for a standalone public key, as recorded by
/// the wallet when the public key was imported.
///
/// The wallet records this fact but never verifies it. A public key recorded as
/// [`WatchOnly`] becomes [`Held`] when it is imported again with its spending key held; a
/// public key recorded as [`Held`] never becomes [`WatchOnly`].
///
/// [`WatchOnly`]: SpendingKeyCustody::WatchOnly
/// [`Held`]: SpendingKeyCustody::Held
#[cfg(feature = "transparent-inputs")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpendingKeyCustody {
    /// The application holds the spending key.
    Held,
    /// The application holds only the public key.
    WatchOnly,
}

/// The standalone P2PKH public keys of an account for which the application can obtain
/// signatures.
#[cfg(feature = "transparent-inputs")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandalonePubkeys {
    /// Every standalone public key of the account.
    All,
    /// Every standalone public key of the account whose recorded [`SpendingKeyCustody`] is the
    /// given one.
    ImportedAs(SpendingKeyCustody),
    /// Only the listed public keys, whatever their recorded [`SpendingKeyCustody`].
    Only(BTreeSet<secp256k1::PublicKey>),
}

#[cfg(feature = "transparent-inputs")]
impl StandalonePubkeys {
    /// Returns whether an output received at the standalone P2PKH address of `pubkey`, whose
    /// recorded custody is `custody`, is authorized.
    pub fn authorizes(&self, pubkey: &secp256k1::PublicKey, custody: SpendingKeyCustody) -> bool {
        match self {
            StandalonePubkeys::All => true,
            StandalonePubkeys::ImportedAs(held) => *held == custody,
            StandalonePubkeys::Only(pubkeys) => pubkeys.contains(pubkey),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use zcash_protocol::{PoolType, ShieldedPool};

    use super::{AccountSpendAuthority, SpendAuthority};

    #[cfg(feature = "transparent-inputs")]
    use {
        super::{SpendingKeyCustody, StandalonePubkeys},
        ::transparent::address::TransparentAddress,
    };

    #[test]
    fn account_authority_is_per_account_and_pool() {
        let authority = SpendAuthority::new(HashMap::from([(
            0u32,
            AccountSpendAuthority::for_pools(BTreeSet::from([PoolType::Shielded(
                ShieldedPool::Orchard,
            )])),
        )]));

        assert!(authority.authorizes_account_pool(&0, PoolType::Shielded(ShieldedPool::Orchard)));
        assert!(!authority.authorizes_account_pool(&0, PoolType::Shielded(ShieldedPool::Sapling)));
        assert!(!authority.authorizes_account_pool(&0, PoolType::LEGACY_TRANSPARENT));
        assert!(!authority.authorizes_account_pool(&0, PoolType::ZIP273_TRANSPARENT));
        assert!(!authority.authorizes_account_pool(&1, PoolType::Shielded(ShieldedPool::Orchard)));
        assert!(
            !SpendAuthority::<u32>::none()
                .authorizes_account_pool(&1, PoolType::LEGACY_TRANSPARENT)
        );
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn scripts_are_authorized_only_by_name() {
        let named = TransparentAddress::ScriptHash([1; 20]);
        let unnamed = TransparentAddress::ScriptHash([2; 20]);
        let authority = AccountSpendAuthority::new(
            BTreeSet::new(),
            StandalonePubkeys::All,
            BTreeSet::from([named, TransparentAddress::PublicKeyHash([3; 20])]),
        );

        assert!(authority.authorizes_script(&named));
        assert!(!authority.authorizes_script(&unnamed));
        assert!(!authority.authorizes_script(&TransparentAddress::PublicKeyHash([3; 20])));
    }

    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn pubkeys_imported_as_follow_recorded_custody() {
        let pubkey = secp256k1::SecretKey::from_secret_bytes([1; 32])
            .unwrap()
            .public_key();
        let held = StandalonePubkeys::ImportedAs(SpendingKeyCustody::Held);

        assert!(held.authorizes(&pubkey, SpendingKeyCustody::Held));
        assert!(!held.authorizes(&pubkey, SpendingKeyCustody::WatchOnly));
        assert!(StandalonePubkeys::All.authorizes(&pubkey, SpendingKeyCustody::WatchOnly));
        assert!(
            StandalonePubkeys::Only(BTreeSet::from([pubkey]))
                .authorizes(&pubkey, SpendingKeyCustody::WatchOnly)
        );
    }
}
