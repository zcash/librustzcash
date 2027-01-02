//! Import of wallets from ZeWIF (Zcash Wallet Interchange Format) documents.
//!
//! This module populates a [`WalletDb`] from a [`::zewif::Zewif`] document, importing
//! each account it can represent and diverting all spending key material to a
//! caller-provided [`SecretSink`]. Secret material is never stored in the wallet
//! database itself; the sink is expected to persist it in an application keystore
//! (for example, zallet's age-encrypted keystore).
//!
//! # Pipeline
//!
//! [`import_wallet`] performs the following steps, in order:
//!
//! 1. Verifies that every wallet in the document was recorded for the network the
//!    database's [`Parameters`] describe.
//! 2. Checks each seed in the document's secret store against its fingerprint,
//!    and each standalone transparent spending key against its recorded public
//!    key. Then delivers every entry of the secret store to the [`SecretSink`],
//!    recording which seeds are available for HD derivation and which spending
//!    keys were delivered.
//! 3. Imports each account: seed-derived accounts whose seed material is present are
//!    imported via HD derivation (preserving the recorded ZIP 32 account index);
//!    all others are imported from their viewing keys. Account birthdays are
//!    constructed from the tree-state frontiers carried by the document where
//!    present. If the wallet already has an account with the viewing key of an
//!    account of the document, the import uses the account of the wallet and does
//!    not create another one.
//! 4. Registers standalone transparent records, keeping each account's spend
//!    authority pure. Each transparent spending key in the secret store whose
//!    pay-to-public-key-hash address appears under an imported account is
//!    registered with that account (its secret half having already been
//!    delivered to the sink), and a P2SH redeem script recorded on an account
//!    imported with spend authority is registered only when every member public
//!    key has a verified spending key in the document's secret store. Watch-only
//!    records — bare addresses, public keys whose spending keys are absent from
//!    the secret store, and partially-owned or unrepresentable redeem scripts —
//!    are imported as standalone receivers only of accounts imported as
//!    view-only. A watch-only record carried by an account imported with spend
//!    authority is skipped and reported, since registering it would mix spend
//!    authority within that account. A public key is recorded with
//!    [`SpendingKeyCustody::Held`] when its spending key was delivered to the
//!    sink, and with [`SpendingKeyCustody::WatchOnly`] otherwise; whether any of
//!    these records is spendable is then stated per query by the caller's spend
//!    authority.
//! 5. Marks the transparent addresses recorded in the document as exposed, so
//!    that address-based recovery includes them.
//! 6. Stores the document's transactions: each transaction carrying raw data is
//!    parsed and trial-decrypted against the imported accounts' viewing keys, and
//!    stored if it involves the wallet. Transactions that cannot be shown to
//!    involve the wallet are not stored (the post-import rescan recovers them if
//!    they do), and are counted in the report.
//!
//! The database must already have been initialized with
//! [`crate::wallet::init::WalletMigrator`] before calling [`import_wallet`].
//!
//! # Repeated imports
//!
//! An application can import a document into a wallet that already has some or all
//! of its accounts, for example to import a later export of the same wallet, or to
//! deliver the secrets again to a [`SecretSink`] that did not store all of them.
//! The import then adds the accounts, addresses and transactions that the wallet
//! lacks. The [`ZewifImportReport`] lists the accounts that the wallet already had
//! in [`ZewifImportReport::known_accounts`].
//!
//! # Limitations
//!
//! * The import does not change the name, the birthday or the ZIP 32 derivation of
//!   an account that the wallet already has.
//! * Sprout accounts and Sprout spending keys are not representable in the wallet
//!   database. Sprout spending keys are still delivered to the [`SecretSink`];
//!   Sprout accounts are skipped and recorded in the [`ZewifImportReport`].
//! * Address book entries have no backing store in this crate and are not
//!   imported; the caller retains the document and may preserve them elsewhere.
//! * Received-note spendability requires commitment tree positions, which only
//!   block scanning can establish. Importing an account seeds the scan queue from
//!   its birthday; the wallet's balance becomes visible and spendable as the
//!   post-import rescan progresses.
//! * Documents recorded against a regtest network are imported against the
//!   wallet database's regtest [`Parameters`]. A network-upgrade activation
//!   schedule carried by the document is verified against those parameters; a
//!   document that carries no schedule is trusted, as the operator controls both
//!   the node's activation heights and the import parameters.
//! * Encrypted secret stores must be decrypted by the caller (using the `zewif`
//!   crate's decryption support) before import.

use std::{
    collections::{HashMap, HashSet},
    fmt,
};

use bech32::primitives::decode::CheckedHrpstring;
use bip0039::{
    ChineseSimplified, ChineseTraditional, Czech, English, French, Italian, Japanese, Korean,
    Mnemonic, Portuguese, Spanish,
};
use rand::Rng;
use secrecy::{ExposeSecret, SecretString, SecretVec};
use zcash_client_backend::{
    data_api::{
        Account as _, AccountBirthday, WalletRead, WalletWrite, Zip32Derivation, chain::ChainState,
        spend_authority::SpendingKeyCustody, wallet::decrypt_and_store_transaction,
    },
    wallet::{Exposure, TransparentAddressMetadata},
};
use zcash_keys::{
    encoding::AddressCodec,
    keys::{
        UnifiedFullViewingKey, UnifiedSpendingKey,
        transparent::{Key, NonHardenedChildIndex, TransparentKeyScope},
    },
};
use zcash_primitives::{block::BlockHash, transaction::Transaction};
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters},
    zip315,
};
use zip32::fingerprint::SeedFingerprint;

use ::transparent::address::TransparentAddress;

use crate::{
    AccountUuid, WalletDb,
    error::SqliteClientError,
    util::Clock,
    wallet::transparent::{HeightsByIndex, first_use_heights},
};
use ::zewif::MnemonicLanguage as L;
use incrementalmerkletree::frontier::Frontier;
use zcash_script::script::{Code, Redeem};

/// The Bech32m human-readable part of the canonical ZIP 32 seed fingerprint
/// encoding used by ZeWIF documents.
const SEED_FP_HRP: &str = "zip32seedfp";

/// A destination for the spending key material carried by a ZeWIF document.
///
/// The wallet database stores only viewing keys and public metadata; all secret
/// material encountered during import is delivered to an implementation of this
/// trait, which is expected to persist it outside the wallet database (for
/// example, in an age-encrypted keystore such as zallet's). Implementations
/// should be idempotent with respect to re-delivery of the same entry.
pub trait SecretSink {
    /// The error type produced when the sink fails to persist an entry.
    type Error: std::error::Error;

    /// Persists seed material (a BIP 39 mnemonic or a legacy raw seed), keyed by
    /// its ZIP 32 seed fingerprint.
    fn store_seed(&mut self, entry: &::zewif::SeedEntry) -> Result<(), Self::Error>;

    /// Persists a transparent spending key (WIF-encoded), keyed by its public key.
    fn store_transparent_key(
        &mut self,
        entry: &::zewif::TransparentKeyEntry,
    ) -> Result<(), Self::Error>;

    /// Persists a Sapling extended spending key, keyed by the canonical encoding
    /// of its extended full viewing key.
    fn store_sapling_key(&mut self, entry: &::zewif::SaplingKeyEntry) -> Result<(), Self::Error>;

    /// Persists a Sprout spending key, keyed by its Sprout address. Sprout funds
    /// are not representable in the wallet database, so this is the only
    /// destination for Sprout key material.
    fn store_sprout_key(&mut self, entry: &::zewif::SproutKeyEntry) -> Result<(), Self::Error>;

    /// Persists an extracted unified spending key, keyed by the canonical
    /// encoding of its unified full viewing key.
    fn store_unified_key(&mut self, entry: &::zewif::UnifiedKeyEntry) -> Result<(), Self::Error>;
}

/// A [`SecretSink`] that discards all secret material.
///
/// Use this only for view-only imports where the document's secret material is
/// intentionally not being retained.
#[derive(Debug, Default, Clone, Copy)]
pub struct DiscardSecrets;

impl SecretSink for DiscardSecrets {
    type Error = core::convert::Infallible;

    fn store_seed(&mut self, _entry: &::zewif::SeedEntry) -> Result<(), Self::Error> {
        Ok(())
    }

    fn store_transparent_key(
        &mut self,
        _entry: &::zewif::TransparentKeyEntry,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn store_sapling_key(&mut self, _entry: &::zewif::SaplingKeyEntry) -> Result<(), Self::Error> {
        Ok(())
    }

    fn store_sprout_key(&mut self, _entry: &::zewif::SproutKeyEntry) -> Result<(), Self::Error> {
        Ok(())
    }

    fn store_unified_key(&mut self, _entry: &::zewif::UnifiedKeyEntry) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Errors that can occur while importing a ZeWIF document.
#[derive(Debug)]
#[non_exhaustive]
pub enum ZewifImportError<S> {
    /// A wallet in the document was recorded for a different network than the one
    /// described by the database's [`Parameters`].
    NetworkMismatch {
        /// The network recorded in the document.
        document: ::zewif::Network,
        /// The network type of the database parameters.
        expected: NetworkType,
    },
    /// A network-upgrade activation height recorded in a regtest document does
    /// not match the wallet database's regtest [`Parameters`].
    RegtestActivationMismatch {
        /// The consensus branch ID whose activation height disagrees.
        branch_id: u32,
        /// The activation height recorded in the document.
        document_height: u32,
        /// The activation height configured in the wallet database, or `None`
        /// if the upgrade is not activated there or the branch ID is unknown.
        expected: Option<u32>,
    },
    /// The document's secret store is encrypted; the caller must decrypt it (via
    /// the `zewif` crate's decryption support) before import.
    EncryptedSecrets,
    /// A unified full viewing key in the document could not be parsed.
    UfvkDecoding {
        /// The name of the account whose viewing key failed to parse.
        account_name: String,
        /// The parse failure diagnostic.
        message: String,
    },
    /// A Sapling extended full viewing key in the document could not be parsed.
    SaplingFvkDecoding {
        /// The name of the account whose viewing key failed to parse.
        account_name: String,
    },
    /// The seed and ZIP 32 account index recorded for a seed-derived account do
    /// not reproduce the unified full viewing key recorded for that account.
    DerivedKeyMismatch {
        /// The name of the account whose derivation is inconsistent.
        account_name: String,
    },
    /// A seed fingerprint in the document is not a valid `zip32seedfp` Bech32m
    /// encoding.
    SeedFingerprintDecoding {
        /// The malformed fingerprint encoding.
        encoding: String,
    },
    /// Seed material in the document does not match the fingerprint under which
    /// it was recorded.
    SeedFingerprintMismatch {
        /// The fingerprint recorded in the document.
        claimed: String,
    },
    /// A BIP 39 mnemonic in the document could not be interpreted.
    InvalidMnemonic {
        /// The fingerprint of the seed entry containing the mnemonic.
        fingerprint: String,
        /// The underlying mnemonic decoding error.
        source: bip0039::Error,
    },
    /// Seed material has a length outside the range ZIP 32 permits (32 to 252
    /// bytes).
    InvalidSeedLength {
        /// The fingerprint of the offending seed entry.
        fingerprint: String,
    },
    /// A recorded ZIP 32 account index is outside the valid hardened range.
    InvalidAccountIndex {
        /// The name of the account with the invalid index.
        account_name: String,
        /// The recorded index.
        index: u32,
    },
    /// A recorded zcashd legacy address index is outside the valid range.
    InvalidLegacyAddressIndex {
        /// The name of the account with the invalid index.
        account_name: String,
        /// The recorded index.
        index: u32,
    },
    /// A hash in a note commitment tree frontier is not a valid node for its
    /// pool.
    InvalidMerkleNode {
        /// The name of the account whose birthday contains the invalid node.
        account_name: String,
        /// The pool whose frontier contains the invalid node.
        pool: ShieldedPool,
    },
    /// A note commitment tree frontier in an account birthday is structurally
    /// invalid.
    InvalidFrontier {
        /// The name of the account whose birthday contains the invalid frontier.
        account_name: String,
        /// The pool whose frontier is invalid.
        pool: ShieldedPool,
        /// The underlying structural error.
        source: incrementalmerkletree::frontier::FrontierError,
    },
    /// A transparent public key in the document's secret store is not a valid
    /// secp256k1 point.
    InvalidTransparentPubKey {
        /// The underlying secp256k1 error.
        source: secp256k1::Error,
    },
    /// A transparent spending key in the document's secret store is not a valid
    /// WIF encoding for the document's network.
    InvalidTransparentKeyEncoding {
        /// The pay-to-public-key-hash address of the entry's public key.
        address: String,
    },
    /// A transparent spending key in the document's secret store does not
    /// correspond to the public key under which it was recorded.
    TransparentKeyMismatch {
        /// The pay-to-public-key-hash address of the entry's public key.
        address: String,
    },
    /// The raw bytes of a transaction in the document could not be parsed as a
    /// Zcash transaction.
    TransactionParse {
        /// The id of the unparseable transaction, as recorded in the document.
        txid: zcash_protocol::TxId,
        /// The underlying parse error.
        source: std::io::Error,
    },
    /// The raw bytes of a transaction in the document parse to a transaction
    /// with a different id than the one under which they were recorded.
    TxidMismatch {
        /// The id under which the transaction was recorded.
        recorded: zcash_protocol::TxId,
        /// The id of the transaction the recorded bytes parse to.
        parsed: zcash_protocol::TxId,
    },
    /// An error occurred writing to the wallet database.
    Wallet(SqliteClientError),
    /// The [`SecretSink`] failed to persist an entry.
    Sink(S),
}

impl<S: fmt::Display> fmt::Display for ZewifImportError<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZewifImportError::NetworkMismatch { document, expected } => write!(
                f,
                "Document was recorded for network {document:?}, but the wallet database is for {expected:?}."
            ),
            ZewifImportError::RegtestActivationMismatch {
                branch_id,
                document_height,
                expected,
            } => write!(
                f,
                "The document's regtest activation height ({document_height}) for consensus branch ID {branch_id:#010x} does not match the wallet database's configured schedule ({expected:?})."
            ),
            ZewifImportError::EncryptedSecrets => write!(
                f,
                "The document's secret store is encrypted; decrypt it before import."
            ),
            ZewifImportError::UfvkDecoding {
                account_name,
                message,
            } => write!(
                f,
                "Unable to parse the unified full viewing key of account \"{account_name}\": {message}"
            ),
            ZewifImportError::SaplingFvkDecoding { account_name } => write!(
                f,
                "Unable to parse the Sapling extended full viewing key of account \"{account_name}\"."
            ),
            ZewifImportError::DerivedKeyMismatch { account_name } => write!(
                f,
                "The seed and account index recorded for account \"{account_name}\" do not reproduce its recorded unified full viewing key."
            ),
            ZewifImportError::SeedFingerprintDecoding { encoding } => write!(
                f,
                "\"{encoding}\" is not a valid zip32seedfp Bech32m seed fingerprint encoding."
            ),
            ZewifImportError::SeedFingerprintMismatch { claimed } => write!(
                f,
                "Seed material does not match the fingerprint {claimed} under which it was recorded."
            ),
            ZewifImportError::InvalidMnemonic {
                fingerprint,
                source,
            } => write!(
                f,
                "The mnemonic recorded under seed fingerprint {fingerprint} is invalid: {source}"
            ),
            ZewifImportError::InvalidSeedLength { fingerprint } => write!(
                f,
                "The seed recorded under fingerprint {fingerprint} has a length outside the range ZIP 32 permits."
            ),
            ZewifImportError::InvalidAccountIndex {
                account_name,
                index,
            } => write!(
                f,
                "Account \"{account_name}\" records ZIP 32 account index {index}, which is outside the valid range."
            ),
            ZewifImportError::InvalidLegacyAddressIndex {
                account_name,
                index,
            } => write!(
                f,
                "Account \"{account_name}\" records legacy address index {index}, which is outside the valid range."
            ),
            ZewifImportError::InvalidMerkleNode { account_name, pool } => {
                let pool = PoolType::Shielded(*pool);
                write!(
                    f,
                    "The {pool} tree frontier in the birthday of account \"{account_name}\" contains an invalid node hash."
                )
            }
            ZewifImportError::InvalidFrontier {
                account_name,
                pool,
                source,
            } => {
                let pool = PoolType::Shielded(*pool);
                write!(
                    f,
                    "The {pool} tree frontier in the birthday of account \"{account_name}\" is invalid: {source:?}"
                )
            }
            ZewifImportError::InvalidTransparentPubKey { source } => write!(
                f,
                "A transparent public key in the secret store is not a valid secp256k1 point: {source}"
            ),
            ZewifImportError::InvalidTransparentKeyEncoding { address } => write!(
                f,
                "The transparent spending key recorded for {address} is not a valid WIF encoding for the document's network."
            ),
            ZewifImportError::TransparentKeyMismatch { address } => write!(
                f,
                "The transparent spending key recorded for {address} does not correspond to its recorded public key."
            ),
            ZewifImportError::TransactionParse { txid, source } => write!(
                f,
                "Unable to parse the raw data of transaction {txid}: {source}"
            ),
            ZewifImportError::TxidMismatch { recorded, parsed } => write!(
                f,
                "The raw data recorded for transaction {recorded} parses to a transaction with id {parsed}."
            ),
            ZewifImportError::Wallet(e) => write!(f, "Wallet database error: {e}"),
            ZewifImportError::Sink(e) => write!(f, "Secret sink error: {e}"),
        }
    }
}

impl<S: std::error::Error + 'static> std::error::Error for ZewifImportError<S> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ZewifImportError::InvalidMnemonic { source, .. } => Some(source),
            ZewifImportError::InvalidTransparentPubKey { source } => Some(source),
            ZewifImportError::TransactionParse { source, .. } => Some(source),
            ZewifImportError::Wallet(e) => Some(e),
            ZewifImportError::Sink(e) => Some(e),
            _ => None,
        }
    }
}

impl<S> From<SqliteClientError> for ZewifImportError<S> {
    fn from(e: SqliteClientError) -> Self {
        ZewifImportError::Wallet(e)
    }
}

impl<S> From<rusqlite::Error> for ZewifImportError<S> {
    fn from(e: rusqlite::Error) -> Self {
        ZewifImportError::Wallet(SqliteClientError::from(e))
    }
}

/// The reason an account in a ZeWIF document was not imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountSkipReason {
    /// The account's viewing capability is a Sprout viewing key; the Sprout pool
    /// is not representable in the wallet database.
    SproutViewingKey,
    /// The account is a bare set of transparent addresses with no unified key
    /// structure, and no seed material was available from which its contents
    /// could be re-derived.
    TransparentAddressSetWithoutSeed,
}

/// How the birthday of an imported account was determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BirthdayBasis {
    /// The document carried the tree state prior to the account's birthday
    /// height; the birthday is fully precise.
    ChainState,
    /// The document carried only a birthday height; scanning will begin there,
    /// but the note commitment trees must be rebuilt by scanning.
    BirthdayHeight,
    /// The document carried no birthday information; scanning will begin at
    /// Sapling activation to guarantee no account history is missed.
    SaplingActivation,
}

/// An account that was successfully imported.
#[derive(Debug, Clone)]
pub struct ImportedAccount {
    /// The name of the account in the document.
    pub name: String,
    /// The identifier of the newly created wallet database account.
    pub account_uuid: AccountUuid,
    /// How the account's birthday was determined.
    pub birthday_basis: BirthdayBasis,
}

/// An account of the document that the wallet already had before the import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownAccount {
    /// The name of the account in the document. The account can have a different
    /// name in the wallet.
    pub name: String,
    /// The identifier of the account in the wallet database.
    pub account_uuid: AccountUuid,
}

/// An account that could not be imported.
#[derive(Debug, Clone)]
pub struct SkippedAccount {
    /// The name of the account in the document.
    pub name: String,
    /// Why the account was not imported.
    pub reason: AccountSkipReason,
}

/// The reason a transparent spending key in the document's secret store was
/// not registered with the wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransparentKeySkipReason {
    /// The recorded public key is uncompressed; the wallet derives addresses
    /// only from compressed public keys.
    UncompressedPubKey,
    /// The key's pay-to-public-key-hash address does not appear under any
    /// imported account, so there is no account to register it with.
    NoOwningAccount,
}

/// A transparent spending key that was delivered to the [`SecretSink`] but
/// could not be registered with the wallet.
#[derive(Debug, Clone)]
pub struct SkippedTransparentKey {
    /// The pay-to-public-key-hash address of the key, where derivable; `None`
    /// for uncompressed public keys.
    pub address: Option<String>,
    /// Why the key was not registered.
    pub reason: TransparentKeySkipReason,
}

/// The form in which a watch-only transparent record appears in a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchOnlyForm {
    /// A bare transparent address, with no key material.
    Address,
    /// A public key recorded for an address whose spending key is absent from
    /// the document's secret store.
    Pubkey,
    /// A P2SH redeem script for which the document's secret store does not hold
    /// a verified spending key for every member public key.
    RedeemScript,
}

/// A watch-only transparent record that was not imported because the account
/// that carries it was imported with spend authority.
///
/// An account is a single root of spend authority: either the application can
/// sign for everything the account can detect, or for nothing (the account is
/// view-only). Registering a watch-only record with a spending account would
/// mix spend authority within the account, so such records are excluded from
/// the import; they remain recoverable from the retained document.
#[derive(Debug, Clone)]
pub struct SkippedWatchOnly {
    /// The transparent address of the watch-only record.
    pub address: String,
    /// The form in which the record appears in the document.
    pub form: WatchOnlyForm,
}

/// A summary of the effects of a ZeWIF document import.
#[derive(Debug, Clone, Default)]
pub struct ZewifImportReport {
    /// The accounts that were imported, in document order. Each of them is a new
    /// account of the wallet, or an account to whose viewing key the import added
    /// an item.
    pub imported_accounts: Vec<ImportedAccount>,
    /// The accounts that the wallet already had with every item of their viewing
    /// keys, in document order.
    pub known_accounts: Vec<KnownAccount>,
    /// The accounts that could not be imported.
    pub skipped_accounts: Vec<SkippedAccount>,
    /// The number of standalone transparent spending keys registered with
    /// imported accounts.
    pub transparent_keys_registered: usize,
    /// Transparent spending keys that were delivered to the [`SecretSink`] but
    /// could not be registered with the wallet.
    pub skipped_transparent_keys: Vec<SkippedTransparentKey>,
    /// The number of P2SH redeem scripts registered with imported accounts.
    pub redeem_scripts_registered: usize,
    /// The number of P2SH redeem scripts recorded in the document that the
    /// wallet cannot represent (for example, non-multisig scripts).
    pub redeem_scripts_not_representable: usize,
    /// The number of watch-only transparent records (bare addresses, public
    /// keys without spending keys, and the addresses of redeem scripts the
    /// wallet cannot represent) imported as standalone receivers of accounts
    /// imported as view-only.
    pub watch_only_receivers_imported: usize,
    /// Watch-only transparent records that were not imported because the
    /// account that carries them was imported with spend authority.
    pub skipped_watch_only: Vec<SkippedWatchOnly>,
    /// The number of transparent addresses marked as exposed.
    pub addresses_marked_exposed: usize,
    /// The number of transparent addresses recorded in the document that the
    /// wallet does not recognize as receivers of any imported account, and so
    /// could not be marked as exposed.
    pub addresses_not_recognized: usize,
    /// The number of transparent addresses recorded in the document that are
    /// not known to have been exposed, and so were deliberately left unexposed.
    pub addresses_never_exposed: usize,
    /// The number of transactions from the document that were stored because
    /// they involve the imported accounts.
    pub transactions_stored: usize,
    /// The number of transactions from the document that were not stored
    /// because trial decryption and transparent-output matching found no
    /// involvement with any imported account. Such transactions are expected
    /// to be recovered by the post-import rescan if they do in fact involve
    /// the wallet.
    pub transactions_without_wallet_relevance: usize,
    /// The number of transactions from the document that were deferred to the
    /// post-import rescan because the wallet had no view of the chain tip
    /// against which to store them. [`import_wallet`] seeds a chain view from
    /// the document whenever at least one account is imported, so this is
    /// nonzero primarily when no account could be imported.
    pub transactions_deferred_no_chain_tip: usize,
    /// The number of transactions in the document that carried no raw
    /// transaction data and therefore could not be stored.
    pub transactions_without_raw_data: usize,
    /// The number of address book entries present in the document. Address
    /// books have no backing store in this crate; the caller retains the
    /// document and may preserve these entries elsewhere.
    pub address_book_entries_not_imported: usize,
}

/// The secret material available for driving account import, indexed by the
/// public identifiers accounts use to reference it.
struct AvailableSecrets {
    /// Seed bytes ready for ZIP 32 derivation, keyed by the canonical 32-byte
    /// ZIP 32 seed fingerprint, so that textually-differing but equivalent
    /// fingerprint encodings resolve to the same seed.
    seeds: HashMap<[u8; 32], SecretVec<u8>>,
    /// The canonical encodings of Sapling extended full viewing keys whose
    /// spending keys were delivered to the sink.
    sapling_fvks: Vec<String>,
    /// The canonical encodings of unified full viewing keys whose spending keys
    /// were delivered to the sink.
    unified_fvks: Vec<String>,
}

impl AvailableSecrets {
    fn empty() -> Self {
        AvailableSecrets {
            seeds: HashMap::new(),
            sapling_fvks: vec![],
            unified_fvks: vec![],
        }
    }
}

/// Decodes a canonical `zip32seedfp` Bech32m seed fingerprint encoding.
fn decode_seed_fingerprint<S>(encoding: &str) -> Result<SeedFingerprint, ZewifImportError<S>> {
    let err = || ZewifImportError::SeedFingerprintDecoding {
        encoding: encoding.to_owned(),
    };
    let checked = CheckedHrpstring::new::<bech32::Bech32m>(encoding).map_err(|_| err())?;
    // Bech32m permits an all-uppercase spelling; compare the human-readable
    // part case-insensitively so that such encodings are accepted.
    if checked.hrp().to_lowercase() != SEED_FP_HRP {
        return Err(err());
    }
    checked.validate_segwit_padding().map_err(|_| err())?;
    let bytes = checked.byte_iter().collect::<Vec<_>>();
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| err())?;
    Ok(SeedFingerprint::from_bytes(bytes))
}

/// Converts the seed material of a document seed entry into the byte form used
/// for ZIP 32 derivation, verifying it against the fingerprint under which it
/// was recorded and returning that verified fingerprint alongside the material.
fn seed_entry_bytes<S>(
    entry: &::zewif::SeedEntry,
) -> Result<(SeedFingerprint, SecretVec<u8>), ZewifImportError<S>> {
    let claimed_encoding = entry.fingerprint().encoding();
    let claimed = decode_seed_fingerprint(claimed_encoding)?;
    let seed_bytes: Vec<u8> = match entry.material() {
        ::zewif::SeedMaterial::Bip39Mnemonic(m) => {
            mnemonic_to_seed(m).map_err(|source| ZewifImportError::InvalidMnemonic {
                fingerprint: claimed_encoding.to_owned(),
                source,
            })?
        }
        ::zewif::SeedMaterial::LegacySeed(seed) => seed.as_bytes().to_vec(),
    };
    let computed =
        SeedFingerprint::from_seed(&seed_bytes).ok_or(ZewifImportError::InvalidSeedLength {
            fingerprint: claimed_encoding.to_owned(),
        })?;
    if computed.to_bytes() != claimed.to_bytes() {
        return Err(ZewifImportError::SeedFingerprintMismatch {
            claimed: claimed_encoding.to_owned(),
        });
    }
    Ok((claimed, SecretVec::new(seed_bytes)))
}

/// Converts a BIP 39 mnemonic to its 64-byte seed, using the empty passphrase
/// (as zcashd and zallet do).
fn mnemonic_to_seed(m: &::zewif::Bip39Mnemonic) -> Result<Vec<u8>, bip0039::Error> {
    fn seed<L: bip0039::Language>(phrase: &str) -> Result<Vec<u8>, bip0039::Error> {
        Ok(Mnemonic::<L>::from_phrase(phrase)?.to_seed("").to_vec())
    }

    let phrase = m.mnemonic().as_str();
    match m.language() {
        None | Some(L::English) => seed::<English>(phrase),
        Some(L::SimplifiedChinese) => seed::<ChineseSimplified>(phrase),
        Some(L::TraditionalChinese) => seed::<ChineseTraditional>(phrase),
        Some(L::Czech) => seed::<Czech>(phrase),
        Some(L::French) => seed::<French>(phrase),
        Some(L::Italian) => seed::<Italian>(phrase),
        Some(L::Japanese) => seed::<Japanese>(phrase),
        Some(L::Korean) => seed::<Korean>(phrase),
        Some(L::Portuguese) => seed::<Portuguese>(phrase),
        Some(L::Spanish) => seed::<Spanish>(phrase),
        // An unrecognized language tag means the phrase cannot be interpreted
        // as any known wordlist.
        Some(L::Other(_)) => Err(bip0039::Error::BadWordCount(0)),
    }
}

/// Converts a zewif tree frontier into an incrementalmerkletree frontier over
/// the given node type.
fn convert_frontier<H, S, const DEPTH: u8>(
    account_name: &str,
    pool: ShieldedPool,
    frontier: Option<&::zewif::Frontier>,
    read_node: impl Fn(&::zewif::MerkleNode) -> Option<H>,
) -> Result<incrementalmerkletree::frontier::Frontier<H, DEPTH>, ZewifImportError<S>>
where
    H: Clone,
{
    let invalid_node = || ZewifImportError::InvalidMerkleNode {
        account_name: account_name.to_owned(),
        pool,
    };
    match frontier {
        None | Some(::zewif::Frontier::Empty) => Ok(Frontier::empty()),
        Some(::zewif::Frontier::NonEmpty(data)) => {
            let leaf = read_node(data.leaf()).ok_or_else(invalid_node)?;
            let ommers = data
                .ommers()
                .iter()
                .map(&read_node)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(invalid_node)?;
            Frontier::from_parts(
                incrementalmerkletree::Position::from(data.position()),
                leaf,
                ommers,
            )
            .map_err(|source| ZewifImportError::InvalidFrontier {
                account_name: account_name.to_owned(),
                pool,
                source,
            })
        }
    }
}

/// Constructs an [`AccountBirthday`] for an account from the birthday
/// information carried by the document.
fn account_birthday<P: Parameters, S>(
    params: &P,
    account: &::zewif::Account,
) -> Result<(AccountBirthday, BirthdayBasis), ZewifImportError<S>> {
    let zewif_block_hash =
        |h: Option<::zewif::BlockHash>| h.map_or(BlockHash([0; 32]), |h| BlockHash(*h.as_bytes()));

    if let Some(cs) = account.birthday_chain_state() {
        let sapling = convert_frontier(
            account.name(),
            ShieldedPool::Sapling,
            cs.sapling_tree(),
            |n| {
                let repr = *n.as_bytes();
                Option::from(::sapling::Node::from_bytes(repr))
            },
        )?;
        let orchard = convert_frontier(
            account.name(),
            ShieldedPool::Orchard,
            cs.orchard_tree(),
            |n| Option::from(orchard::tree::MerkleHashOrchard::from_bytes(n.as_bytes())),
        )?;
        let ironwood = convert_frontier(
            account.name(),
            ShieldedPool::Ironwood,
            cs.ironwood_tree(),
            |n| Option::from(orchard::tree::MerkleHashOrchard::from_bytes(n.as_bytes())),
        )?;
        let chain_state = ChainState::new(
            BlockHeight::from(u32::from(cs.height())),
            zewif_block_hash(cs.block_hash()),
            sapling,
            orchard,
            ironwood,
        );
        Ok((
            AccountBirthday::from_parts(
                chain_state,
                account
                    .recover_until_height()
                    .map(|h| BlockHeight::from(u32::from(h))),
            ),
            BirthdayBasis::ChainState,
        ))
    } else {
        // Without a recorded tree state, we can only choose the height at which
        // scanning begins; the note commitment trees will be rebuilt by the
        // scan itself.
        let (prior_height, basis) = match account.birthday_height() {
            Some(h) => (
                BlockHeight::from(u32::from(h)).saturating_sub(1),
                BirthdayBasis::BirthdayHeight,
            ),
            None => {
                // With no birthday information at all, scan from Sapling
                // activation so that no account history can be missed.
                let sapling_activation = params
                    .activation_height(NetworkUpgrade::Sapling)
                    .unwrap_or_else(|| BlockHeight::from(0));
                (
                    sapling_activation.saturating_sub(1),
                    BirthdayBasis::SaplingActivation,
                )
            }
        };
        Ok((
            AccountBirthday::from_parts(
                ChainState::empty(prior_height, BlockHash([0; 32])),
                account
                    .recover_until_height()
                    .map(|h| BlockHeight::from(u32::from(h))),
            ),
            basis,
        ))
    }
}

/// Returns the document's plaintext secret store to draw secret material from,
/// or an error if the store is encrypted. Delivery of that material to the sink
/// is performed by the caller.
fn plaintext_secret_store<E>(
    document: &::zewif::Zewif,
) -> Result<Option<&::zewif::SecretStore>, ZewifImportError<E>> {
    match document.secrets() {
        None => Ok(None),
        Some(::zewif::Secrets::Plain(store)) => Ok(Some(store)),
        Some(::zewif::Secrets::Encrypted(_)) => Err(ZewifImportError::EncryptedSecrets),
    }
}

/// Parses the ZIP 32 account index recorded by a derived key source, mapping an
/// out-of-range value to [`ZewifImportError::InvalidAccountIndex`].
fn derived_account_index<S>(
    account_name: &str,
    source: &::zewif::DerivedKeySource,
) -> Result<zip32::AccountId, ZewifImportError<S>> {
    zip32::AccountId::try_from(source.account_index()).map_err(|_| {
        ZewifImportError::InvalidAccountIndex {
            account_name: account_name.to_owned(),
            index: source.account_index(),
        }
    })
}

/// Constructs the ZIP 32 derivation metadata recorded by a derived key source.
fn zip32_derivation<S>(
    account_name: &str,
    source: &::zewif::DerivedKeySource,
) -> Result<Zip32Derivation, ZewifImportError<S>> {
    let seed_fp = decode_seed_fingerprint(source.seed_fingerprint().encoding())?;
    let account_index = derived_account_index(account_name, source)?;
    let legacy_address_index = source
        .legacy_address_index()
        .map(|i| {
            zcash_keys::keys::zcashd::LegacyAddressIndex::try_from(i).map_err(|_| {
                ZewifImportError::InvalidLegacyAddressIndex {
                    account_name: account_name.to_owned(),
                    index: i,
                }
            })
        })
        .transpose()?;
    Ok(Zip32Derivation::new(
        seed_fp,
        account_index,
        legacy_address_index,
    ))
}

/// Verifies that every network-upgrade activation height recorded in a regtest
/// document matches the wallet database's regtest [`Parameters`].
///
/// The document's schedule is advisory: an empty schedule (as produced by
/// exporters that cannot recover the node's `-nuparams`) is trusted, since the
/// operator controls both the node's activation heights and the import
/// parameters. Each activation the document does record must agree with the
/// configured parameters, so that consensus-branch-ID selection and other
/// height-dependent interpretation are consistent with the chain against which
/// the wallet was recorded.
fn verify_regtest_activations<P, S>(
    params: &P,
    regtest: &::zewif::RegtestParams,
) -> Result<(), ZewifImportError<S>>
where
    P: Parameters,
{
    for (&branch_id, &document_height) in regtest.activations() {
        let expected = BranchId::try_from(branch_id)
            .ok()
            .and_then(|id| id.network_upgrade())
            .and_then(|nu| params.activation_height(nu))
            .map(u32::from);
        if expected != Some(document_height) {
            return Err(ZewifImportError::RegtestActivationMismatch {
                branch_id,
                document_height,
                expected,
            });
        }
    }
    Ok(())
}

/// Imports the contents of a ZeWIF document into the wallet database.
///
/// The database must already have been initialized (or migrated to the current
/// schema) with [`crate::wallet::init::WalletMigrator`]. All spending key
/// material carried by the document is delivered to `sink` and is not stored in
/// the wallet database; see [`SecretSink`].
///
/// The database is populated within a single transaction: if the import fails,
/// no partial state is committed and the import can be retried. Secret material
/// delivered to `sink` is external to the database and is not covered by that
/// rollback, so `sink` should be idempotent under re-delivery. The import fails
/// before `sink` receives any entry if a seed or a standalone transparent
/// spending key is invalid. The import also fails first if one of these does
/// not match the fingerprint or public key that the document records for it.
///
/// Returns a report describing the accounts imported and any items that could
/// not be represented.
pub fn import_wallet<C, P, CL, R, S>(
    wdb: &mut WalletDb<C, P, CL, R>,
    document: &::zewif::Zewif,
    sink: &mut S,
) -> Result<ZewifImportReport, ZewifImportError<S::Error>>
where
    C: std::borrow::BorrowMut<rusqlite::Connection>,
    P: consensus::Parameters + zip315::Parameters,
    CL: Clock,
    R: Rng,
    S: SecretSink,
{
    let params = wdb.params().clone();
    let expected = params.network_type();

    // Verify that every wallet in the document belongs to the expected network.
    for wallet in document.wallets() {
        match (wallet.network(), expected) {
            (::zewif::Network::Mainnet, NetworkType::Main) => {}
            (::zewif::Network::Testnet, NetworkType::Test) => {}
            (::zewif::Network::Regtest(rp), NetworkType::Regtest) => {
                verify_regtest_activations::<_, S::Error>(&params, rp)?;
            }
            (document_network, _) => {
                return Err(ZewifImportError::NetworkMismatch {
                    document: document_network.clone(),
                    expected,
                });
            }
        }
    }

    // Check the seeds and the standalone transparent keys before any entry
    // reaches the sink, so that the sink receives nothing from a document with
    // an invalid seed or transparent key entry.
    let secret_store = plaintext_secret_store::<S::Error>(document)?;
    let mut available = AvailableSecrets::empty();
    let transparent_keys = secret_store
        .map_or(&[][..], |s| s.transparent_keys())
        .iter()
        .map(|entry| check_transparent_key(&params, entry))
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(store) = secret_store {
        for entry in store.seeds() {
            let (fingerprint, seed_bytes) = seed_entry_bytes(entry)?;
            // The material was verified against its fingerprint by
            // `seed_entry_bytes`; index it by the canonical fingerprint bytes so
            // that account key sources resolve to it regardless of how their
            // fingerprint encoding is spelled.
            available.seeds.insert(fingerprint.to_bytes(), seed_bytes);
        }

        // Deliver all secret material to the sink, indexing what account
        // import can use.
        for entry in store.seeds() {
            sink.store_seed(entry).map_err(ZewifImportError::Sink)?;
        }
        for entry in store.transparent_keys() {
            sink.store_transparent_key(entry)
                .map_err(ZewifImportError::Sink)?;
        }
        for entry in store.sapling_keys() {
            sink.store_sapling_key(entry)
                .map_err(ZewifImportError::Sink)?;
            available
                .sapling_fvks
                .push(entry.fvk().encoding().to_owned());
        }
        for entry in store.sprout_keys() {
            sink.store_sprout_key(entry)
                .map_err(ZewifImportError::Sink)?;
        }
        for entry in store.unified_keys() {
            sink.store_unified_key(entry)
                .map_err(ZewifImportError::Sink)?;
            available
                .unified_fvks
                .push(entry.fvk().encoding().to_owned());
        }
    }

    // Populate the wallet database within a single transaction, so that any
    // failure rolls back cleanly and leaves the database untouched (rather than
    // partially imported, which would collide on a retry). Secret delivery to
    // the sink above is external to the database and is not covered by this
    // rollback; sinks are expected to be idempotent under re-delivery.
    wdb.transactionally::<_, _, ZewifImportError<S::Error>>(|wdb| {
        let mut report = ZewifImportReport::default();
        let mut taddrs = TransparentAddressRecords::default();

        for wallet in document.wallets() {
            report.address_book_entries_not_imported += wallet.address_book().len();

            for account in wallet.accounts() {
                import_account(wdb, &params, account, &available, &mut taddrs, &mut report)?;
            }
        }

        let excluded_watch_only =
            register_transparent_keys(wdb, &params, &transparent_keys, &taddrs, &mut report)?;

        let accounts: HashSet<AccountUuid> =
            taddrs.owners.values().map(|rec| rec.account).collect();
        // Record which transparent receivers the wallet already considered
        // exposed before any of the document's data was applied. Account import
        // exposes each account's default address, which sits at whatever child
        // index the account's default unified address diversifier selects and is
        // no evidence that the indices below it were ever handed out. Only the
        // exposures that the document accounts for, and payments in mined
        // transactions, may be used to infer that.
        let pre_existing_exposures = exposed_receivers(wdb, &accounts)?;

        // Storing transactions requires a view of the chain tip, which account
        // import establishes only when an account's birthday lies above Sapling
        // activation. Otherwise seed one from the document: its transactions
        // exist at or below the maximum of its export height and their recorded
        // mined heights, clamped to the wallet birthday so that scanning is
        // never requested below it.
        if !(report.imported_accounts.is_empty() && report.known_accounts.is_empty())
            && wdb
                .chain_height()
                .map_err(ZewifImportError::Wallet)?
                .is_none()
        {
            let document_tip = document
                .transactions()
                .values()
                .filter_map(|tx| tx.mined_height())
                .max()
                .map_or(document.export_height(), |h| {
                    h.max(document.export_height())
                });
            let mut assumed_tip = BlockHeight::from(u32::from(document_tip));
            if let Some(birthday) = wdb
                .get_wallet_birthday()
                .map_err(ZewifImportError::Wallet)?
            {
                assumed_tip = assumed_tip.max(birthday);
            }
            wdb.update_chain_tip(assumed_tip)
                .map_err(ZewifImportError::Wallet)?;
        }

        // Import transactions before marking document-recorded exposures, so
        // that the wallet's exposure state already reflects every address the
        // document's transactions reveal to have been used on-chain.
        import_transactions(wdb, &params, document, &mut report)?;
        let first_uses = first_use_heights(wdb.conn.0).map_err(ZewifImportError::Wallet)?;
        mark_addresses_exposed(
            wdb,
            &taddrs,
            &accounts,
            &pre_existing_exposures,
            first_uses,
            &excluded_watch_only,
            &mut report,
        )?;

        Ok(report)
    })
}

/// The transparent addresses recorded under imported accounts, indexed for
/// standalone record registration and exposure marking.
///
/// Recorded addresses are decoded once, on collection; an address whose
/// encoding the wallet does not recognize cannot become a receiver, and is
/// accounted for at that point rather than indexed here.
#[derive(Default)]
struct TransparentAddressRecords {
    /// Maps each recorded transparent address to the record of how an imported
    /// account carries it.
    owners: HashMap<TransparentAddress, RecordedTransparentAddress>,
    /// The P2SH redeem scripts recorded on imported accounts' addresses.
    redeem_scripts: Vec<RecordedRedeemScript>,
    /// Whether each imported account was imported with spend authority, i.e.
    /// the document delivered spending material for it (or declared it
    /// spending). Standalone transparent records may be registered only where
    /// the application's ability to sign for them matches the account.
    spending_accounts: HashMap<AccountUuid, bool>,
}

/// How a transparent address is recorded under an imported account.
struct RecordedTransparentAddress {
    /// The account that records the address.
    account: AccountUuid,
    /// The height at which the document records the address as having been
    /// exposed, if any. A `None` height carries no exposure claim either way;
    /// see [`mark_addresses_exposed`] for how such an address is classified.
    exposed_at: Option<BlockHeight>,
    /// The public key the document records for a watch-only address imported
    /// without its private key, where present and a valid secp256k1 point.
    pubkey: Option<secp256k1::PublicKey>,
    /// Whether the address carries a P2SH redeem script (collected in
    /// [`TransparentAddressRecords::redeem_scripts`]).
    has_redeem_script: bool,
    /// Whether the account's own viewing key derives the address at the
    /// derivation path the document records for it.
    derived_by_account: bool,
}

/// A P2SH redeem script recorded on an imported account's address.
struct RecordedRedeemScript {
    /// The account that records the script.
    account: AccountUuid,
    /// The address under which the document records the script.
    address: DocumentAddress,
    /// The serialized redeem script.
    script: Code,
}

/// A transparent address as a document records it.
enum DocumentAddress {
    /// An address the wallet recognizes, decoded.
    Recognized(TransparentAddress),
    /// An address whose encoding the wallet does not recognize, carried as the
    /// document's raw string so that report entries can echo it.
    Unrecognized(String),
}

impl DocumentAddress {
    /// The decoded address, where the wallet recognizes the encoding.
    fn recognized(&self) -> Option<TransparentAddress> {
        match self {
            DocumentAddress::Recognized(taddr) => Some(*taddr),
            DocumentAddress::Unrecognized(_) => None,
        }
    }

    /// The address as the document encodes it, for report entries. Transparent
    /// address encoding is canonical, so re-encoding a recognized address
    /// reproduces the document's string.
    fn encode<P: consensus::Parameters>(&self, params: &P) -> String {
        match self {
            DocumentAddress::Recognized(taddr) => taddr.encode(params),
            DocumentAddress::Unrecognized(s) => s.clone(),
        }
    }
}

/// A standalone transparent spending key from the document's secret store,
/// after [`check_transparent_key`] has checked it.
enum CheckedTransparentKey {
    /// The recorded public key is compressed, and the spending key derives it.
    Compressed(CompressedTransparentKey),
    /// The recorded public key is uncompressed. The wallet cannot register
    /// such a key, so the import does not check its spending key.
    Uncompressed,
}

/// A standalone transparent key whose spending key derives its recorded
/// compressed public key.
struct CompressedTransparentKey {
    /// The recorded public key.
    pubkey: secp256k1::PublicKey,
    /// The pay-to-public-key-hash address of `pubkey`.
    address: TransparentAddress,
}

/// Checks a standalone transparent spending key from the document's secret
/// store against the public key that the document records for it.
///
/// Preconditions: None.
///
/// Inputs:
/// - `params`: the consensus parameters of the wallet database. The function
///   uses their network to decode the spending key and to encode the address.
/// - `entry`: the secret store entry to check.
///
/// Outputs:
/// - [`CheckedTransparentKey::Uncompressed`] if the recorded public key is
///   uncompressed. The function does not check the spending key of such an
///   entry.
/// - [`CheckedTransparentKey::Compressed`] if the spending key derives the
///   recorded compressed public key, and its WIF encoding marks the key as
///   compressed.
/// - [`ZewifImportError::InvalidTransparentPubKey`] if the recorded public key
///   is not a valid secp256k1 point.
/// - [`ZewifImportError::InvalidTransparentKeyEncoding`] if the spending key is
///   not a valid WIF encoding for the network of `params`.
/// - [`ZewifImportError::TransparentKeyMismatch`] if the spending key derives
///   a different public key, or if its WIF encoding marks the key as
///   uncompressed.
///
/// Side effects: None.
fn check_transparent_key<P, S>(
    params: &P,
    entry: &::zewif::TransparentKeyEntry,
) -> Result<CheckedTransparentKey, ZewifImportError<S>>
where
    P: consensus::Parameters,
{
    if !entry.pubkey().is_compressed() {
        return Ok(CheckedTransparentKey::Uncompressed);
    }
    let pubkey = secp256k1::PublicKey::from_slice(entry.pubkey().as_slice())
        .map_err(|source| ZewifImportError::InvalidTransparentPubKey { source })?;
    let address = TransparentAddress::from_pubkey(&pubkey);

    let wif = entry.spending_key().encoding().to_owned();
    let encoded = SecretString::new(wif);
    let network = params.network_type();
    let key = Key::decode_base58(network, &encoded).map_err(|_| {
        ZewifImportError::InvalidTransparentKeyEncoding {
            address: address.encode(params),
        }
    })?;
    // A WIF encoding without the compression flag designates the uncompressed
    // public key, whose pay-to-public-key-hash address differs from `address`.
    if !key.compressed() || key.pubkey() != pubkey {
        return Err(ZewifImportError::TransparentKeyMismatch {
            address: address.encode(params),
        });
    }

    Ok(CheckedTransparentKey::Compressed(
        CompressedTransparentKey { pubkey, address },
    ))
}

/// Registers the document's standalone transparent records with the accounts
/// that carry them, keeping each account's spend authority pure.
///
/// Each checked transparent key is registered with the account that records its
/// pay-to-public-key-hash address; its spending key has already been delivered
/// to the sink.
///
/// Every other standalone transparent record is watch-only material: a bare
/// address, a public key whose spending key is absent from the secret store, or
/// a P2SH redeem script for which not every member public key has a verified
/// spending key. An account is a single root of spend authority, so a watch-only
/// record is imported only into an account imported as view-only; registering
/// it with an account imported with spend authority would mix spend authority
/// within that account, so such records are skipped and reported instead, and
/// remain recoverable from the retained document.
///
/// A record that another account in the wallet already holds as a standalone
/// receiver fails the import with [`SqliteClientError::StandaloneImportConflict`].
///
/// Returns the addresses of the records skipped because their account has spend
/// authority, so that exposure marking does not separately report them.
fn register_transparent_keys<DbT, P, S>(
    wdb: &mut DbT,
    params: &P,
    keys: &[CheckedTransparentKey],
    taddrs: &TransparentAddressRecords,
    report: &mut ZewifImportReport,
) -> Result<HashSet<TransparentAddress>, ZewifImportError<S>>
where
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError> + WalletWrite,
    P: consensus::Parameters,
    S: std::error::Error,
{
    // Whether the account was imported with spend authority, so that a
    // standalone record's disposition follows its account.
    let holds_spend_authority = |account: &AccountUuid| -> bool {
        taddrs
            .spending_accounts
            .get(account)
            .copied()
            .unwrap_or(false)
    };

    // The serialized public keys whose spending keys the secret store was
    // verified to hold, which decide whether a multisig script recorded on a
    // spending account is fully owned. Serialized bytes rather than parsed
    // keys, because they are compared against multisig member pushes, which are
    // not guaranteed to be valid curve points.
    let mut verified_pubkeys: HashSet<[u8; secp256k1::constants::PUBLIC_KEY_SIZE]> = HashSet::new();
    // The p2pkh addresses derived by the keys registered from the secret store.
    let mut owned_addresses: HashSet<TransparentAddress> = HashSet::new();

    for checked in keys {
        let key = match checked {
            CheckedTransparentKey::Compressed(key) => key,
            CheckedTransparentKey::Uncompressed => {
                report.skipped_transparent_keys.push(SkippedTransparentKey {
                    address: None,
                    reason: TransparentKeySkipReason::UncompressedPubKey,
                });
                continue;
            }
        };

        verified_pubkeys.insert(key.pubkey.serialize());

        match taddrs.owners.get(&key.address) {
            Some(rec) => {
                wdb.import_standalone_transparent_pubkey(
                    rec.account,
                    key.pubkey,
                    SpendingKeyCustody::Held,
                )
                .map_err(ZewifImportError::Wallet)?;
                report.transparent_keys_registered += 1;
                owned_addresses.insert(key.address);
            }
            None => {
                report.skipped_transparent_keys.push(SkippedTransparentKey {
                    address: Some(key.address.encode(params)),
                    reason: TransparentKeySkipReason::NoOwningAccount,
                });
            }
        }
    }

    let mut excluded: HashSet<TransparentAddress> = HashSet::new();

    for rec in &taddrs.redeem_scripts {
        let spending = holds_spend_authority(&rec.account);
        let parsed = Redeem::parse(&rec.script).ok();

        // A script recorded on an account imported with spend authority is
        // registered only when the application can sign for it: a multisig for
        // which every member public key has a verified spending key. Anything
        // else is watch-only material, which would mix spend authority within
        // the account.
        if spending {
            let fully_owned = parsed.as_ref().is_some_and(|redeem| {
                match zcash_script::solver::standard(redeem) {
                    Some(zcash_script::solver::ScriptKind::MultiSig { pubkeys, .. }) => {
                        pubkeys.iter().all(|pk| {
                            <[u8; secp256k1::constants::PUBLIC_KEY_SIZE]>::try_from(pk.as_slice())
                                .is_ok_and(|member| verified_pubkeys.contains(&member))
                        })
                    }
                    _ => false,
                }
            });
            if !fully_owned {
                report.skipped_watch_only.push(SkippedWatchOnly {
                    address: rec.address.encode(params),
                    form: WatchOnlyForm::RedeemScript,
                });
                if let Some(taddr) = rec.address.recognized() {
                    excluded.insert(taddr);
                }
                continue;
            }
        }

        // A script recorded under an address the wallet does not recognize is
        // indexed nowhere else, so it is counted as unrecognized here (the
        // script itself may still be registrable, carrying its own address).
        if rec.address.recognized().is_none() {
            report.addresses_not_recognized += 1;
        }

        let registered = match parsed {
            Some(redeem) => {
                match wdb.import_standalone_transparent_script(rec.account, redeem) {
                    Ok(()) => {
                        report.redeem_scripts_registered += 1;
                        true
                    }
                    // The wallet can only represent a subset of redeem scripts
                    // (e.g. multisig within the P2SH size limit); scripts it
                    // rejects remain recoverable from the document.
                    Err(SqliteClientError::BadAccountData(_)) => {
                        report.redeem_scripts_not_representable += 1;
                        false
                    }
                    Err(e) => return Err(ZewifImportError::Wallet(e)),
                }
            }
            None => {
                report.redeem_scripts_not_representable += 1;
                false
            }
        };
        // A view-only account carries no signing claim, so even where the
        // script itself cannot be represented, its address can still be watched
        // via an address-only import.
        if !registered
            && !spending
            && let Some(taddr) = rec.address.recognized()
        {
            wdb.import_standalone_transparent_address(rec.account, taddr)
                .map_err(ZewifImportError::Wallet)?;
            report.watch_only_receivers_imported += 1;
        }
    }

    // The recorded addresses not covered above, and not receivers the wallet
    // already recognizes, are watch-only records: addresses the document
    // watched without holding any corresponding spending key. Import them as
    // standalone receivers of view-only accounts; exclude them from accounts
    // with spend authority.
    let accounts: HashSet<AccountUuid> = taddrs.owners.values().map(|rec| rec.account).collect();
    let mut known: HashSet<TransparentAddress> = HashSet::new();
    for account_uuid in &accounts {
        known.extend(
            wdb.get_transparent_receivers(*account_uuid, true, true)
                .map_err(ZewifImportError::Wallet)?
                .into_keys()
                .filter_map(|receiver| receiver.legacy().copied()),
        );
    }

    for (taddr, rec) in &taddrs.owners {
        if rec.has_redeem_script || rec.derived_by_account || owned_addresses.contains(taddr) {
            // Redeem scripts were handled above; derived addresses are covered
            // by the account's own keys; owned addresses were registered from
            // the secret store.
            continue;
        }
        if known.contains(taddr) {
            // Already a receiver of an imported account; nothing standalone to
            // import.
            continue;
        }
        let form = if rec.pubkey.is_some() {
            WatchOnlyForm::Pubkey
        } else {
            WatchOnlyForm::Address
        };
        if holds_spend_authority(&rec.account) {
            report.skipped_watch_only.push(SkippedWatchOnly {
                address: taddr.encode(params),
                form,
            });
            excluded.insert(*taddr);
            continue;
        }
        // A recorded public key is used only when it derives the recorded
        // address; the address is otherwise imported alone, since it is the
        // address that the document watched.
        let pubkey = rec
            .pubkey
            .filter(|pk| TransparentAddress::from_pubkey(pk) == *taddr);
        match pubkey {
            Some(pk) => wdb.import_standalone_transparent_pubkey(
                rec.account,
                pk,
                SpendingKeyCustody::WatchOnly,
            ),
            None => wdb.import_standalone_transparent_address(rec.account, *taddr),
        }
        .map_err(ZewifImportError::Wallet)?;
        report.watch_only_receivers_imported += 1;
    }

    Ok(excluded)
}

/// Returns the transparent receivers of the given accounts that the wallet
/// currently considers exposed.
fn exposed_receivers<DbT, S>(
    wdb: &DbT,
    accounts: &HashSet<AccountUuid>,
) -> Result<HashSet<TransparentAddress>, ZewifImportError<S>>
where
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError> + WalletWrite,
    S: std::error::Error,
{
    let mut exposed = HashSet::new();
    for account_uuid in accounts {
        exposed.extend(
            wdb.get_transparent_receivers(*account_uuid, true, true)
                .map_err(ZewifImportError::Wallet)?
                .into_iter()
                .filter(|(_, meta)| matches!(meta.exposure(), Exposure::Exposed { .. }))
                .filter_map(|(receiver, _)| receiver.legacy().copied()),
        );
    }
    Ok(exposed)
}

/// Marks the transparent addresses recorded in the document as exposed, so
/// that address-based recovery includes them.
///
/// Only addresses the wallet recognizes as receivers of an imported account
/// can be marked; recorded addresses that are not such receivers are counted
/// in the report.
///
/// An address recorded without an exposure height is treated as exposed if
/// one of the following holds:
///
/// - The wallet already considers it exposed. [`import_transactions`] runs
///   first, so any address involved in one of the document's transactions has
///   by this point been marked exposed at its true mined height; this covers
///   both receive addresses and wallet-owned change addresses.
/// - A mined transaction in the wallet pays it, or pays a shielded receiver of
///   the unified address at the same index. The wallet can have this transaction
///   from the document or from an earlier scan.
/// - An address at a higher child index under the same account and key scope is
///   exposed by the document, or a mined transaction in the wallet pays such an
///   address as above. Transparent addresses are handed out in child index
///   order, so an exposure at a higher index implies that every lower index was
///   handed out before it; treating the lower indices as unexposed would strand
///   them inside the gap window. Such an address is marked exposed at the lowest
///   of the heights that the document and these payments give for the higher
///   indices, which is an upper bound on its own exposure height.
///
/// `pre_existing_exposures` names the receivers the wallet had already exposed
/// before the document was applied, in particular each account's default
/// address, which sits at whatever child index its default unified address
/// diversifier selects. Such an exposure alone does not imply the exposure of
/// the indices below it. `first_uses` is the result of [`first_use_heights`]. Its
/// indices imply the exposure of the indices below them, even if
/// `pre_existing_exposures` contains their addresses.
///
/// A recognized address that satisfies none of these conditions is a keypool reserve
/// that was never handed out, and is left unexposed so that it does not consume
/// the transparent gap limit.
fn mark_addresses_exposed<DbT, S>(
    wdb: &mut DbT,
    taddrs: &TransparentAddressRecords,
    accounts: &HashSet<AccountUuid>,
    pre_existing_exposures: &HashSet<TransparentAddress>,
    first_uses: HeightsByIndex,
    excluded: &HashSet<TransparentAddress>,
    report: &mut ZewifImportReport,
) -> Result<(), ZewifImportError<S>>
where
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError> + WalletWrite,
    S: std::error::Error,
{
    // The upstream API rejects the entire batch if any address is not a known
    // receiver, so restrict the batch to the receivers the wallet recognizes.
    // Derivation and exposure metadata are read alongside, to place each address
    // within its account's gap window.
    let mut known: HashMap<TransparentAddress, (AccountUuid, TransparentAddressMetadata)> =
        HashMap::new();
    for account_uuid in accounts {
        known.extend(
            wdb.get_transparent_receivers(*account_uuid, true, true)
                .map_err(ZewifImportError::Wallet)?
                .into_iter()
                .filter_map(|(receiver, meta)| {
                    receiver
                        .legacy()
                        .copied()
                        .map(|address| (address, (*account_uuid, meta)))
                }),
        );
    }

    // The heights at which addresses were exposed, without the pre-existing
    // exposures of addresses that no mined transaction pays. They are ordered by
    // child index, so that the exposures above a given index can be found.
    let mut exposed_indices = first_uses;
    fn note_exposure(
        exposed_indices: &mut HeightsByIndex,
        account_uuid: AccountUuid,
        meta: &TransparentAddressMetadata,
        height: BlockHeight,
    ) {
        if let (Some(scope), Some(index)) = (meta.scope(), meta.address_index()) {
            exposed_indices
                .entry((account_uuid, scope))
                .or_default()
                .entry(index.index())
                .and_modify(|h| *h = std::cmp::min(*h, height))
                .or_insert(height);
        }
    }

    // The addresses the wallet considers exposed. `import_transactions` has
    // already run, so this includes every address observed in one of the
    // document's transactions, marked at its true mined height. An exposure that
    // predates the import implies exposure below it only if it is in `first_uses`.
    let already_exposed: HashSet<TransparentAddress> = known
        .iter()
        .filter_map(|(taddr, (account_uuid, meta))| match meta.exposure() {
            Exposure::Exposed { at_height, .. } => {
                if !pre_existing_exposures.contains(taddr) {
                    note_exposure(&mut exposed_indices, *account_uuid, meta, at_height);
                }
                Some(*taddr)
            }
            Exposure::Unknown | Exposure::CannotKnow => None,
        })
        .collect();

    // The exposures the document itself records.
    let mut exposures: Vec<(TransparentAddress, BlockHeight)> = vec![];
    let mut unheighted: Vec<TransparentAddress> = vec![];
    for (taddr, rec) in &taddrs.owners {
        if excluded.contains(taddr) {
            // `register_transparent_keys` skipped the record because its account
            // has spend authority, and has already reported it.
            continue;
        }
        let Some((account_uuid, meta)) = known.get(taddr) else {
            report.addresses_not_recognized += 1;
            continue;
        };
        match rec.exposed_at {
            Some(height) => {
                exposures.push((*taddr, height));
                note_exposure(&mut exposed_indices, *account_uuid, meta, height);
            }
            None => unheighted.push(*taddr),
        }
    }

    // An address with no recorded exposure height is exposed only if the wallet
    // already considers it so, if a mined transaction pays it, or if an address at
    // a higher child index under the same account and key scope is exposed.
    for taddr in unheighted {
        if already_exposed.contains(&taddr) {
            continue;
        }
        let (account_uuid, meta) = known.get(&taddr).expect("checked above");
        let implied = meta
            .scope()
            .zip(meta.address_index())
            .and_then(|(scope, index)| {
                exposed_indices
                    .get(&(*account_uuid, scope))?
                    .range(index.index()..)
                    .map(|(_, height)| *height)
                    .min()
            });
        match implied {
            Some(height) => exposures.push((taddr, height)),
            None => report.addresses_never_exposed += 1,
        }
    }
    exposures.sort();

    if !exposures.is_empty() {
        wdb.mark_transparent_addresses_exposed(
            &exposures
                .iter()
                .map(|(address, height)| ((*address).into(), *height))
                .collect::<Vec<_>>(),
        )
        .map_err(ZewifImportError::Wallet)?;
    }
    report.addresses_marked_exposed = exposures.len();

    Ok(())
}

/// Stores the document's transactions in the wallet database.
///
/// Transactions are processed in ascending order of mined height (unmined
/// transactions last) so that funding transactions generally precede the
/// transactions that spend them. Each transaction carrying raw data is parsed
/// under the consensus branch in force at its mined height (or, for unmined
/// transactions, at its expiry height when known, and otherwise at a height
/// just past the highest mined height in the document, falling back to the
/// document's export height), verified against its recorded transaction id,
/// and trial-decrypted against the wallet's tracked viewing keys.
///
/// [`decrypt_and_store_transaction`] stores a transaction only when trial
/// decryption or transparent-output matching shows wallet involvement, so the
/// count of stored transactions is determined by querying for each transaction
/// id after the attempt. Storage additionally requires a known chain tip;
/// [`import_wallet`] establishes one from the document whenever at least one
/// account was imported, so only a document from which no account could be
/// imported has every transaction deferred to the post-import rescan.
fn import_transactions<DbT, P, S>(
    wdb: &mut DbT,
    params: &P,
    document: &::zewif::Zewif,
    report: &mut ZewifImportReport,
) -> Result<(), ZewifImportError<S>>
where
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError> + WalletWrite,
    P: consensus::Parameters,
    S: std::error::Error,
{
    let mut txs: Vec<&::zewif::Transaction> = document.transactions().values().collect();
    txs.sort_by_key(|tx| {
        (
            tx.mined_height().map_or(u32::MAX, u32::from),
            *tx.txid().as_bytes(),
        )
    });

    // The height at which a transaction of unknown mined height is assumed to
    // have entered the mempool, for consensus branch id selection.
    let assumed_mempool_height = txs
        .iter()
        .filter_map(|tx| tx.mined_height())
        .max()
        .map_or(document.export_height(), |h| h + 1);

    // Storing a decrypted transaction requires a known chain tip, which is only
    // established once an imported account has seeded the scan queue from its
    // birthday. Without one (for example, a document whose only accounts were
    // skipped, or that carries no accounts at all), the transactions cannot be
    // stored here and are deferred to the post-import rescan.
    let chain_tip_known = wdb
        .chain_height()
        .map_err(ZewifImportError::Wallet)?
        .is_some();

    for tx in txs {
        let raw = match tx.tx_data() {
            Some(::zewif::TransactionData::Raw(raw)) => raw.data(),
            // Compact transaction data does not contain the full transaction,
            // so it cannot be stored; the post-import rescan will recover the
            // transaction if it involves the wallet.
            Some(::zewif::TransactionData::Compact(_)) | None => {
                report.transactions_without_raw_data += 1;
                continue;
            }
        };
        if !chain_tip_known {
            // No chain tip against which to store the transaction; defer it to
            // the post-import rescan.
            report.transactions_deferred_no_chain_tip += 1;
            continue;
        }
        let recorded_txid = zcash_protocol::TxId::from_bytes(*tx.txid().as_bytes());
        let mined_height = tx.mined_height().map(|h| BlockHeight::from(u32::from(h)));
        let branch_height = mined_height.unwrap_or_else(|| {
            BlockHeight::from(u32::from(
                tx.expiry_height()
                    .filter(|h| u32::from(*h) != 0)
                    .unwrap_or(assumed_mempool_height),
            ))
        });
        let parsed = Transaction::read(raw.as_slice(), BranchId::for_height(params, branch_height))
            .map_err(|source| ZewifImportError::TransactionParse {
                txid: recorded_txid,
                source,
            })?;
        if parsed.txid() != recorded_txid {
            return Err(ZewifImportError::TxidMismatch {
                recorded: recorded_txid,
                parsed: parsed.txid(),
            });
        }

        // The wallet can have learned after the export of the document that the
        // transaction was mined, or that it was mined at another height.
        let mined_height = wdb
            .get_tx_height(recorded_txid)
            .map_err(ZewifImportError::Wallet)?
            .or(mined_height);
        decrypt_and_store_transaction(params, wdb, &parsed, mined_height)
            .map_err(ZewifImportError::Wallet)?;

        // `decrypt_and_store_transaction` persists the transaction only when it
        // is relevant to the wallet, so its presence afterward determines the
        // stored/deferred tally.
        let stored = wdb
            .get_transaction(recorded_txid)
            .map_err(ZewifImportError::Wallet)?
            .is_some();
        if stored {
            report.transactions_stored += 1;
        } else {
            report.transactions_without_wallet_relevance += 1;
        }
    }

    Ok(())
}

/// Imports a single account, choosing the import path appropriate to its
/// viewing capability and available secret material.
fn import_account<DbT, P, S>(
    wdb: &mut DbT,
    params: &P,
    account: &::zewif::Account,
    available: &AvailableSecrets,
    taddrs: &mut TransparentAddressRecords,
    report: &mut ZewifImportReport,
) -> Result<(), ZewifImportError<S>>
where
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError> + WalletWrite,
    P: consensus::Parameters,
    S: std::error::Error,
{
    let (birthday, birthday_basis) = account_birthday(params, account)?;
    let key_source = account.provenance().or(Some("zewif"));

    // The seed bytes available for this account, when its key source records a
    // ZIP 32 derivation from a seed present in the document's secret store.
    let derived_source = match account.key_source() {
        Some(::zewif::KeySource::Derived(d)) => Some(d),
        _ => None,
    };
    let available_seed = derived_source.and_then(|d| {
        let fingerprint = decode_seed_fingerprint::<S>(d.seed_fingerprint().encoding()).ok()?;
        available
            .seeds
            .get(&fingerprint.to_bytes())
            .map(|seed| (seed, d))
    });

    // A UFVK or transparent-only account whose derivation record points at a
    // seed present in the document is re-derived by HD derivation; both variants
    // take the identical import path.
    let hd_derivation = match account.viewing_key() {
        ::zewif::AccountViewingKey::Ufvk(_) | ::zewif::AccountViewingKey::TransparentAddressSet => {
            available_seed
        }
        _ => None,
    };

    let account_in_wallet = if let Some((seed, source)) = hd_derivation {
        // Re-derive the account from its seed, preserving the recorded ZIP 32
        // account index.
        let account_index = derived_account_index(account.name(), source)?;
        // For a UFVK account, confirm the recorded derivation actually
        // reproduces the account's recorded viewing key before creating it, so
        // that a corrupt derivation record cannot silently import an account for
        // a different key.
        if let ::zewif::AccountViewingKey::Ufvk(ufvk) = account.viewing_key() {
            verify_hd_derivation(params, account.name(), ufvk, seed, account_index)?;
        }
        // `import_account_hd` reports a failure of the derivation.
        let derived =
            UnifiedSpendingKey::from_seed(params, seed.expose_secret(), account_index).ok();
        let known = derived
            .map(|usk| find_known_account(wdb, &usk.to_unified_full_viewing_key(), report))
            .transpose()?
            .flatten();
        match known {
            Some(account_uuid) => WalletAccount::Known(account_uuid),
            None => {
                let (imported, _usk) = wdb
                    .import_account_hd(account.name(), seed, account_index, &birthday, key_source)
                    .map_err(ZewifImportError::Wallet)?;
                WalletAccount::Imported(imported.id())
            }
        }
    } else {
        match account.viewing_key() {
            ::zewif::AccountViewingKey::Ufvk(ufvk) => {
                let decoded =
                    UnifiedFullViewingKey::decode(params, ufvk.encoding()).map_err(|e| {
                        ZewifImportError::UfvkDecoding {
                            account_name: account.name().to_owned(),
                            message: e.to_string(),
                        }
                    })?;
                match find_known_account(wdb, &decoded, report)? {
                    Some(account_uuid) => WalletAccount::Known(account_uuid),
                    None => {
                        let derivation = account_derivation(account, derived_source)?;
                        let imported = wdb
                            .import_account_ufvk(
                                account.name(),
                                &decoded,
                                &birthday,
                                derivation,
                                key_source,
                            )
                            .map_err(ZewifImportError::Wallet)?;
                        WalletAccount::Imported(imported.id())
                    }
                }
            }
            ::zewif::AccountViewingKey::SaplingExtFvk(efvk) => {
                let decoded = zcash_keys::encoding::decode_extended_full_viewing_key(
                    zcash_keys::constants::hrp_sapling_extended_full_viewing_key(
                        params.network_type(),
                    ),
                    efvk.encoding(),
                )
                .map_err(|_| ZewifImportError::SaplingFvkDecoding {
                    account_name: account.name().to_owned(),
                })?;
                let ufvk = UnifiedFullViewingKey::from_sapling_extended_full_viewing_key(decoded)
                    .map_err(|e| ZewifImportError::UfvkDecoding {
                    account_name: account.name().to_owned(),
                    message: e.to_string(),
                })?;
                match find_known_account(wdb, &ufvk, report)? {
                    Some(account_uuid) => WalletAccount::Known(account_uuid),
                    None => {
                        let derivation = account_derivation(account, derived_source)?;
                        let imported = wdb
                            .import_account_ufvk(
                                account.name(),
                                &ufvk,
                                &birthday,
                                derivation,
                                key_source,
                            )
                            .map_err(ZewifImportError::Wallet)?;
                        WalletAccount::Imported(imported.id())
                    }
                }
            }
            ::zewif::AccountViewingKey::SproutViewingKey(_) => {
                report.skipped_accounts.push(SkippedAccount {
                    name: account.name().to_owned(),
                    reason: AccountSkipReason::SproutViewingKey,
                });
                return Ok(());
            }
            ::zewif::AccountViewingKey::TransparentAddressSet => {
                // A bare set of transparent addresses has no unified key
                // structure to anchor an account to, so it is skipped for now.
                // Retaining its address set is tracked in zcash/librustzcash#2582.
                report.skipped_accounts.push(SkippedAccount {
                    name: account.name().to_owned(),
                    reason: AccountSkipReason::TransparentAddressSetWithoutSeed,
                });
                return Ok(());
            }
        }
    };

    let account_uuid = match account_in_wallet {
        WalletAccount::Imported(account_uuid) => {
            report.imported_accounts.push(ImportedAccount {
                name: account.name().to_owned(),
                account_uuid,
                birthday_basis,
            });
            account_uuid
        }
        WalletAccount::Known(account_uuid) => {
            report.known_accounts.push(KnownAccount {
                name: account.name().to_owned(),
                account_uuid,
            });
            account_uuid
        }
    };

    // The account's viewing key, against which recorded derivation claims are
    // checked.
    let account_ufvk = wdb
        .get_account(account_uuid)
        .map_err(ZewifImportError::Wallet)?
        .and_then(|account| account.ufvk().cloned());

    // Whether the account was imported with spend authority: the document
    // declared it spending, or it delivered spending material (a seed, or a
    // unified or Sapling spending key) from which the application can derive
    // one. Standalone transparent records may be registered only where the
    // application's ability to sign for them matches the account.
    let spending = match account.purpose() {
        Some(::zewif::AccountPurpose::Spending) => true,
        Some(::zewif::AccountPurpose::ViewOnly) => false,
        None if hd_derivation.is_some() => true,
        None => match account.viewing_key() {
            ::zewif::AccountViewingKey::Ufvk(ufvk) => {
                available.unified_fvks.iter().any(|s| s == ufvk.encoding())
            }
            ::zewif::AccountViewingKey::SaplingExtFvk(efvk) => {
                available.sapling_fvks.iter().any(|s| s == efvk.encoding())
            }
            _ => false,
        },
    };
    taddrs.spending_accounts.insert(account_uuid, spending);

    // Record the account's transparent addresses for standalone record
    // registration and exposure marking, decoding each address once. An
    // address whose encoding the wallet does not recognize cannot become a
    // receiver: unless it carries a redeem script (whose disposition
    // `register_transparent_keys` decides and reports), it is counted as
    // unrecognized here.
    for address in account.addresses() {
        if let ::zewif::ProtocolAddress::Transparent(taddr) = address.address() {
            let decoded = TransparentAddress::decode(params, taddr.address()).ok();
            if let Some(script) = taddr.redeem_script() {
                taddrs.redeem_scripts.push(RecordedRedeemScript {
                    account: account_uuid,
                    address: match decoded {
                        Some(d) => DocumentAddress::Recognized(d),
                        None => DocumentAddress::Unrecognized(taddr.address().to_owned()),
                    },
                    script: Code(script.as_ref().to_vec()),
                });
            }
            let Some(decoded) = decoded else {
                if taddr.redeem_script().is_none() {
                    report.addresses_not_recognized += 1;
                }
                continue;
            };
            // Preserve a missing exposure height as `None`; it marks an address
            // that was never handed out (such as a zcashd keypool reserve).
            // Defaulting it to the account birthday here would cause every
            // pre-generated reserve to be marked exposed, exhausting the
            // transparent gap limit (in particular the small internal/change
            // gap) and blocking change-address reservation after import.
            let exposure_height = address
                .exposed_at_height()
                .map(|h| BlockHeight::from(u32::from(h)));
            if let Some(existing) = taddrs.owners.get(&decoded)
                && existing.account != account_uuid
            {
                return Err(ZewifImportError::Wallet(
                    SqliteClientError::StandaloneImportConflict(existing.account.expose_uuid()),
                ));
            }
            taddrs.owners.insert(
                decoded,
                RecordedTransparentAddress {
                    account: account_uuid,
                    exposed_at: exposure_height,
                    pubkey: taddr
                        .pubkey()
                        .and_then(|p| secp256k1::PublicKey::from_slice(p.as_slice()).ok()),
                    has_redeem_script: taddr.redeem_script().is_some(),
                    derived_by_account: match taddr.spend_authority() {
                        Some(::zewif::transparent::TransparentSpendAuthority::Derived(info)) => {
                            account_derives(account_ufvk.as_ref(), info, &decoded)
                        }
                        _ => false,
                    },
                },
            );
        }
    }

    Ok(())
}

/// The account of the wallet that corresponds to an account of the document.
enum WalletAccount {
    /// The import created the account, or added an item to its viewing key.
    Imported(AccountUuid),
    /// The wallet already had the account with every item of its viewing key.
    Known(AccountUuid),
}

/// Returns the account that the wallet had before the import and whose viewing
/// key contains every item of a viewing key of the document.
///
/// Preconditions: None.
///
/// Inputs:
/// - `wdb`: the wallet database.
/// - `ufvk`: the viewing key of an account of the document.
/// - `report`: the report of the accounts that the import has processed so far.
///
/// Outputs:
/// - The identifier of the account.
/// - `None` if the wallet has no such account. This includes an account that has
///   only a part of the items of `ufvk`.
/// - `None` if `report` already lists the account. Two accounts of the document
///   then have the same viewing key, and the wallet database refuses the second
///   one.
/// - [`ZewifImportError::Wallet`] if the wallet database cannot be read, or if the
///   items of `ufvk` belong to more than one account.
///
/// Side effects: None.
fn find_known_account<DbT, S>(
    wdb: &DbT,
    ufvk: &UnifiedFullViewingKey,
    report: &ZewifImportReport,
) -> Result<Option<AccountUuid>, ZewifImportError<S>>
where
    DbT: WalletRead<AccountId = AccountUuid, Error = SqliteClientError>,
{
    let imported = report.imported_accounts.iter().map(|a| a.account_uuid);
    let known = report.known_accounts.iter().map(|a| a.account_uuid);
    let processed: Vec<AccountUuid> = imported.chain(known).collect();
    Ok(wdb
        .get_account_for_ufvk(ufvk)
        .map_err(ZewifImportError::Wallet)?
        .filter(|account| account.ufvk().is_some_and(|held| held.subsumes_ufvk(ufvk)))
        .map(|account| account.id())
        .filter(|account_uuid| !processed.contains(account_uuid)))
}

/// Returns whether the transparent component of `ufvk` derives `taddr` at the
/// given derivation path.
///
/// A document can record an address as derived under a path that belongs to a
/// different key, so the recorded path alone does not show that the account
/// covers the address.
fn account_derives(
    ufvk: Option<&UnifiedFullViewingKey>,
    derivation: &::zewif::DerivationInfo,
    taddr: &TransparentAddress,
) -> bool {
    let (Some(account_pubkey), Some(scope), Some(index)) = (
        ufvk.and_then(|k| k.p2pkh()),
        TransparentKeyScope::custom(u32::from(derivation.change())),
        NonHardenedChildIndex::from_index(u32::from(derivation.address_index())),
    ) else {
        return false;
    };
    account_pubkey
        .derive_address_pubkey(scope, index)
        .is_ok_and(|pubkey| TransparentAddress::from_pubkey(&pubkey) == *taddr)
}

/// Returns the ZIP 32 derivation that the document records for an account's
/// viewing key, if any.
fn account_derivation<S>(
    account: &::zewif::Account,
    derived_source: Option<&::zewif::DerivedKeySource>,
) -> Result<Option<Zip32Derivation>, ZewifImportError<S>> {
    derived_source
        .map(|d| zip32_derivation(account.name(), d))
        .transpose()
}

/// Returns `true` when every key component present in both unified full viewing
/// keys is byte-for-byte identical.
///
/// A component present on only one side is ignored, so a recorded viewing key
/// that omits a receiver the seed-derived key includes is still consistent; a
/// component present on both sides that differs is not. Because a seed-derived
/// key always carries every component, a mismatched account index (which changes
/// all derived components) is always detected.
fn ufvk_components_consistent(
    derived: &UnifiedFullViewingKey,
    recorded: &UnifiedFullViewingKey,
) -> bool {
    let transparent_ok = match (derived.p2pkh(), recorded.p2pkh()) {
        (Some(a), Some(b)) => a.serialize() == b.serialize(),
        _ => true,
    };
    let sapling_ok = match (derived.sapling(), recorded.sapling()) {
        (Some(a), Some(b)) => a.to_bytes() == b.to_bytes(),
        _ => true,
    };
    let orchard_ok = match (derived.orchard(), recorded.orchard()) {
        (Some(a), Some(b)) => a.to_bytes() == b.to_bytes(),
        _ => true,
    };
    transparent_ok && sapling_ok && orchard_ok
}

/// Verifies that `seed`, derived at `account_index`, reproduces the unified full
/// viewing key recorded for the account, returning
/// [`ZewifImportError::DerivedKeyMismatch`] otherwise.
fn verify_hd_derivation<P: Parameters, S>(
    params: &P,
    account_name: &str,
    ufvk: &::zewif::UnifiedFullViewingKey,
    seed: &SecretVec<u8>,
    account_index: zip32::AccountId,
) -> Result<(), ZewifImportError<S>> {
    let recorded = UnifiedFullViewingKey::decode(params, ufvk.encoding()).map_err(|e| {
        ZewifImportError::UfvkDecoding {
            account_name: account_name.to_owned(),
            message: e.to_string(),
        }
    })?;
    let derived = UnifiedSpendingKey::from_seed(params, seed.expose_secret(), account_index)
        .map_err(|_| ZewifImportError::DerivedKeyMismatch {
            account_name: account_name.to_owned(),
        })?
        .to_unified_full_viewing_key();
    if ufvk_components_consistent(&derived, &recorded) {
        Ok(())
    } else {
        Err(ZewifImportError::DerivedKeyMismatch {
            account_name: account_name.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use ::transparent::{
        address::Script,
        bundle::{Authorized, OutPoint, TxIn, TxOut},
    };
    use ::zewif::{
        TransparentKeyEntry,
        transparent::{TransparentPubKey, TransparentSpendingKey},
    };
    use bech32::{Bech32m, Fe32, Fe32IterExt};
    use bip0039::{English, Mnemonic};
    use incrementalmerkletree::Hashable as _;
    use proptest::{array::uniform32, prelude::*};
    use std::collections::BTreeMap;
    use tempfile::NamedTempFile;
    use zcash_client_backend::{
        data_api::{AccountSource, TransactionStatus, WalletRead},
        wallet::Exposure,
    };
    use zcash_keys::{
        encoding::AddressCodec,
        keys::{
            UnifiedFullViewingKey, UnifiedSpendingKey,
            transparent::{IncomingViewingKey, NonHardenedChildIndex},
        },
    };
    use zcash_protocol::{consensus, local_consensus::LocalNetwork, value::Zatoshis};
    use zcash_script::{
        descriptor::sh,
        pattern::check_multisig,
        script::{Component, Evaluable as _},
    };
    use zip32::fingerprint::SeedFingerprint;

    use super::*;
    use crate::{
        testing::db::{test_clock, test_rng},
        wallet::{
            encoding::{SPENDING_KEY_CUSTODY_HELD, SPENDING_KEY_CUSTODY_WATCH_ONLY},
            init::WalletMigrator,
        },
    };
    use zcash_primitives::transaction::{TransactionData, TxVersion};

    const TEST_NETWORK: consensus::Network = consensus::Network::TestNetwork;

    /// A [`SecretSink`] that records the identifying halves of the entries
    /// delivered to it.
    #[derive(Default)]
    struct RecordingSink {
        seeds: Vec<String>,
        transparent: Vec<Vec<u8>>,
        sapling: Vec<String>,
        sprout: Vec<String>,
        unified: Vec<String>,
    }

    impl SecretSink for RecordingSink {
        type Error = core::convert::Infallible;

        fn store_seed(&mut self, entry: &::zewif::SeedEntry) -> Result<(), Self::Error> {
            self.seeds.push(entry.fingerprint().encoding().to_owned());
            Ok(())
        }

        fn store_transparent_key(
            &mut self,
            entry: &::zewif::TransparentKeyEntry,
        ) -> Result<(), Self::Error> {
            self.transparent.push(entry.pubkey().as_slice().to_vec());
            Ok(())
        }

        fn store_sapling_key(
            &mut self,
            entry: &::zewif::SaplingKeyEntry,
        ) -> Result<(), Self::Error> {
            self.sapling.push(entry.fvk().encoding().to_owned());
            Ok(())
        }

        fn store_sprout_key(&mut self, entry: &::zewif::SproutKeyEntry) -> Result<(), Self::Error> {
            self.sprout.push(entry.address().to_owned());
            Ok(())
        }

        fn store_unified_key(
            &mut self,
            entry: &::zewif::UnifiedKeyEntry,
        ) -> Result<(), Self::Error> {
            self.unified.push(entry.fvk().encoding().to_owned());
            Ok(())
        }
    }

    /// Creates an initialized empty wallet database on the test network.
    /// Returns the stored spending key custody of the standalone public key received at
    /// `address`.
    fn recorded_pubkey_custody<C: std::borrow::Borrow<rusqlite::Connection>, P, CL, R>(
        wdb: &WalletDb<C, P, CL, R>,
        address: &str,
    ) -> i64 {
        wdb.conn
            .borrow()
            .query_row(
                "SELECT imported_transparent_receiver_pubkey_custody FROM addresses
                 WHERE cached_transparent_receiver_address = :address",
                rusqlite::named_params![":address": address],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn test_wallet_db() -> (
        NamedTempFile,
        WalletDb<
            rusqlite::Connection,
            consensus::Network,
            crate::util::testing::FixedClock,
            rand_chacha::ChaChaRng,
        >,
    ) {
        let db_file = NamedTempFile::new().unwrap();
        let mut wdb =
            WalletDb::for_path(db_file.path(), TEST_NETWORK, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut wdb).unwrap();
        (db_file, wdb)
    }

    /// A regtest network that activates every upgrade at height 1, as a typical
    /// `regtest` node does.
    fn regtest_local_network() -> LocalNetwork {
        LocalNetwork::new(&[(NetworkUpgrade::Nu7, BlockHeight::from_u32(1))])
            .expect("a single step is in activation order")
    }

    /// Creates an initialized empty wallet database on a regtest network.
    fn regtest_wallet_db() -> (
        NamedTempFile,
        WalletDb<
            rusqlite::Connection,
            LocalNetwork,
            crate::util::testing::FixedClock,
            rand_chacha::ChaChaRng,
        >,
    ) {
        let db_file = NamedTempFile::new().unwrap();
        let mut wdb = WalletDb::for_path(
            db_file.path(),
            regtest_local_network(),
            test_clock(),
            test_rng(),
        )
        .unwrap();
        WalletMigrator::new().init_or_migrate(&mut wdb).unwrap();
        (db_file, wdb)
    }

    /// A regtest document network whose activation schedule assigns each of the
    /// given upgrades the specified height.
    fn regtest_network(activations: BTreeMap<u32, u32>) -> ::zewif::Network {
        ::zewif::Network::Regtest(::zewif::RegtestParams::new(activations))
    }

    #[test]
    fn regtest_empty_schedule_is_trusted() {
        let params = regtest_local_network();
        let regtest = ::zewif::RegtestParams::new(BTreeMap::new());
        assert!(
            verify_regtest_activations::<_, core::convert::Infallible>(&params, &regtest).is_ok()
        );
    }

    #[test]
    fn regtest_matching_schedule_is_accepted() {
        let params = regtest_local_network();
        let activations = BTreeMap::from([
            (u32::from(BranchId::Sapling), 1),
            (u32::from(BranchId::Nu5), 1),
            (u32::from(BranchId::Nu6_3), 1),
        ]);
        let regtest = ::zewif::RegtestParams::new(activations);
        assert!(
            verify_regtest_activations::<_, core::convert::Infallible>(&params, &regtest).is_ok()
        );
    }

    #[test]
    fn regtest_mismatched_height_is_rejected() {
        let params = regtest_local_network();
        let activations = BTreeMap::from([(u32::from(BranchId::Sapling), 2)]);
        let regtest = ::zewif::RegtestParams::new(activations);
        let err = verify_regtest_activations::<_, core::convert::Infallible>(&params, &regtest)
            .unwrap_err();
        assert!(matches!(
            err,
            ZewifImportError::RegtestActivationMismatch {
                branch_id,
                document_height: 2,
                expected: Some(1),
            } if branch_id == u32::from(BranchId::Sapling)
        ));
    }

    #[test]
    fn regtest_unknown_branch_id_is_rejected() {
        let params = regtest_local_network();
        let activations = BTreeMap::from([(0xDEAD_BEEFu32, 1)]);
        let regtest = ::zewif::RegtestParams::new(activations);
        let err = verify_regtest_activations::<_, core::convert::Infallible>(&params, &regtest)
            .unwrap_err();
        assert!(matches!(
            err,
            ZewifImportError::RegtestActivationMismatch {
                branch_id: 0xDEAD_BEEF,
                document_height: 1,
                expected: None,
            }
        ));
    }

    #[test]
    fn regtest_document_imports_against_regtest_params() {
        let (_file, mut wdb) = regtest_wallet_db();
        let (mut doc, wallet) = document(regtest_network(BTreeMap::new()));
        doc.add_wallet(wallet);

        let report = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();
        assert!(report.imported_accounts.is_empty());
        assert!(report.skipped_accounts.is_empty());
    }

    #[test]
    fn regtest_document_with_mismatched_schedule_is_rejected() {
        let (_file, mut wdb) = regtest_wallet_db();
        let activations = BTreeMap::from([(u32::from(BranchId::Sapling), 999)]);
        let (mut doc, wallet) = document(regtest_network(activations));
        doc.add_wallet(wallet);

        let err = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap_err();
        assert!(matches!(
            err,
            ZewifImportError::RegtestActivationMismatch { .. }
        ));
    }

    #[test]
    fn regtest_document_against_testnet_params_is_a_mismatch() {
        let (_file, mut wdb) = test_wallet_db();
        let (mut doc, wallet) = document(regtest_network(BTreeMap::new()));
        doc.add_wallet(wallet);

        let err = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap_err();
        assert!(matches!(err, ZewifImportError::NetworkMismatch { .. }));
    }

    /// Encodes a seed fingerprint in the canonical Bech32m form ZeWIF uses.
    fn encode_seed_fp(fp: &SeedFingerprint) -> String {
        bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse(SEED_FP_HRP).unwrap(), &fp.to_bytes())
            .unwrap()
    }

    /// A mnemonic-backed seed and the document/derived artifacts tests need.
    struct TestSeed {
        mnemonic_phrase: String,
        fingerprint_encoding: String,
        ufvk: UnifiedFullViewingKey,
    }

    fn test_seed(account_index: u32) -> TestSeed {
        let mnemonic = <Mnemonic<English>>::from_entropy([0xAB; 32]).unwrap();
        let seed = mnemonic.to_seed("");
        let fp = SeedFingerprint::from_seed(&seed).unwrap();
        let usk = UnifiedSpendingKey::from_seed(
            &TEST_NETWORK,
            &seed,
            zip32::AccountId::try_from(account_index).unwrap(),
        )
        .unwrap();
        TestSeed {
            mnemonic_phrase: mnemonic.phrase().to_owned(),
            fingerprint_encoding: encode_seed_fp(&fp),
            ufvk: usk.to_unified_full_viewing_key(),
        }
    }

    fn seed_entry(ts: &TestSeed) -> ::zewif::SeedEntry {
        ::zewif::SeedEntry::new(
            ::zewif::SeedFingerprint::new(ts.fingerprint_encoding.clone()),
            ::zewif::SeedMaterial::Bip39Mnemonic(::zewif::Bip39Mnemonic::new(
                ts.mnemonic_phrase.clone(),
                None,
            )),
        )
    }

    fn document(network: ::zewif::Network) -> (::zewif::Zewif, ::zewif::ZewifWallet) {
        let doc = ::zewif::Zewif::new(
            ::zewif::BlockHeight::from(3_000_000),
            ::zewif::BlockHash::from_bytes([0xEE; 32]),
        );
        let wallet = ::zewif::ZewifWallet::new(network);
        (doc, wallet)
    }

    #[test]
    fn network_mismatch_is_rejected() {
        let (_file, mut wdb) = test_wallet_db();
        let (mut doc, wallet) = document(::zewif::Network::Mainnet);
        doc.add_wallet(wallet);

        let result = import_wallet(&mut wdb, &doc, &mut DiscardSecrets);
        assert!(matches!(
            result,
            Err(ZewifImportError::NetworkMismatch { .. })
        ));
    }

    #[test]
    fn view_only_ufvk_account_with_chain_state_birthday() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::Ufvk(
            ::zewif::UnifiedFullViewingKey::new(ts.ufvk.encode(&TEST_NETWORK).unwrap()),
        ));
        account.set_name("viewing");
        account.set_birthday_height(::zewif::BlockHeight::from(2_600_000));
        let mut chain_state = ::zewif::ChainState::new(::zewif::BlockHeight::from(2_599_999));
        chain_state.set_block_hash(::zewif::BlockHash::from_bytes([0xBB; 32]));
        chain_state.set_sapling_tree(::zewif::Frontier::NonEmpty(
            ::zewif::FrontierData::from_parts(
                0,
                ::zewif::MerkleNode::new(::sapling::Node::empty_root(0.into()).to_bytes()),
                vec![],
            ),
        ));
        chain_state.set_orchard_tree(::zewif::Frontier::Empty);
        chain_state.set_ironwood_tree(::zewif::Frontier::Empty);
        account.set_birthday_chain_state(chain_state);
        account.set_recover_until_height(::zewif::BlockHeight::from(2_900_000));

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);

        let report = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();
        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.imported_accounts[0].name, "viewing");
        assert_eq!(
            report.imported_accounts[0].birthday_basis,
            BirthdayBasis::ChainState
        );

        let account_uuid = report.imported_accounts[0].account_uuid;
        let imported = wdb.get_account(account_uuid).unwrap().unwrap();
        assert!(matches!(
            imported.source(),
            AccountSource::Imported {
                derivation: None,
                ..
            }
        ));
        // The birthday is the height following the recorded prior chain state.
        assert_eq!(
            wdb.get_wallet_birthday().unwrap(),
            Some(consensus::BlockHeight::from(2_600_000))
        );
    }

    #[test]
    fn derived_account_is_imported_via_hd_derivation() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));

        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::Ufvk(
            ::zewif::UnifiedFullViewingKey::new(ts.ufvk.encode(&TEST_NETWORK).unwrap()),
        ));
        account.set_name("derived");
        account.set_birthday_height(::zewif::BlockHeight::from(2_600_000));
        account.set_key_source(::zewif::KeySource::Derived(::zewif::DerivedKeySource::new(
            ::zewif::SeedFingerprint::new(ts.fingerprint_encoding.clone()),
            0,
            None,
        )));

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let mut sink = RecordingSink::default();
        let report = import_wallet(&mut wdb, &doc, &mut sink).unwrap();

        assert_eq!(sink.seeds, vec![ts.fingerprint_encoding.clone()]);
        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(
            report.imported_accounts[0].birthday_basis,
            BirthdayBasis::BirthdayHeight
        );

        let account_uuid = report.imported_accounts[0].account_uuid;
        let imported = wdb.get_account(account_uuid).unwrap().unwrap();
        match imported.source() {
            AccountSource::Derived { derivation, .. } => {
                assert_eq!(
                    derivation.seed_fingerprint().to_bytes(),
                    SeedFingerprint::from_seed(
                        &<Mnemonic<English>>::from_phrase(&ts.mnemonic_phrase)
                            .unwrap()
                            .to_seed("")
                    )
                    .unwrap()
                    .to_bytes()
                );
                assert_eq!(derivation.account_index(), zip32::AccountId::ZERO);
            }
            other => panic!("expected a derived account, got {other:?}"),
        }
        // The account's UFVK is re-derived from the seed and matches the
        // document's record of it.
        assert!(
            imported
                .ufvk()
                .is_some_and(|k| k.is_equivalent_to(&ts.ufvk))
        );
    }

    #[test]
    fn sprout_accounts_are_skipped() {
        let (_file, mut wdb) = test_wallet_db();
        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::SproutViewingKey(
            ::zewif::sprout::SproutViewingKey::new("ZiVtTestViewingKey"),
        ));
        account.set_name("sprout");

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);

        let report = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();
        assert!(report.imported_accounts.is_empty());
        assert_eq!(report.skipped_accounts.len(), 1);
        assert_eq!(
            report.skipped_accounts[0].reason,
            AccountSkipReason::SproutViewingKey
        );
    }

    #[test]
    fn secrets_are_delivered_to_the_sink() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let secret_key = secp256k1::SecretKey::from_secret_bytes([0x42; 32]).unwrap();
        let pubkey = secret_key.public_key();
        let wif = Key::new(secret_key, true)
            .encode_base58(NetworkType::Test)
            .expose_secret()
            .to_owned();

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        store.add_transparent_key(::zewif::TransparentKeyEntry::new(
            ::zewif::transparent::TransparentPubKey::from_bytes(pubkey.serialize().to_vec())
                .unwrap(),
            ::zewif::transparent::TransparentSpendingKey::new(wif),
        ));
        store.add_sapling_key(::zewif::SaplingKeyEntry::new(
            ::zewif::sapling::SaplingExtendedFullViewingKey::new("zxviewtestsapling1aaaa"),
            ::zewif::sapling::SaplingExtendedSpendingKey::new("secret-extended-key-test1aaaa"),
        ));
        store.add_sprout_key(::zewif::SproutKeyEntry::new(
            "ztTestSproutAddress",
            ::zewif::sprout::SproutSpendingKey::new("SKTestSproutKey"),
        ));

        let (mut doc, wallet) = document(::zewif::Network::Testnet);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let mut sink = RecordingSink::default();
        let report = import_wallet(&mut wdb, &doc, &mut sink).unwrap();

        assert_eq!(sink.seeds.len(), 1);
        assert_eq!(sink.transparent.len(), 1);
        assert_eq!(sink.sapling.len(), 1);
        assert_eq!(sink.sprout.len(), 1);
        // The transparent key's address is under no account, so it is
        // delivered to the sink but not registered.
        assert_eq!(report.transparent_keys_registered, 0);
        assert_eq!(report.skipped_transparent_keys.len(), 1);
        assert_eq!(
            report.skipped_transparent_keys[0].reason,
            TransparentKeySkipReason::NoOwningAccount
        );
    }

    #[test]
    fn owned_transparent_key_is_registered_and_exposed() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let secret_key = secp256k1::SecretKey::from_secret_bytes([0x42; 32]).unwrap();
        let pubkey = secret_key.public_key();
        let address = TransparentAddress::from_pubkey(&pubkey).encode(&TEST_NETWORK);
        let wif = Key::new(secret_key, true)
            .encode_base58(NetworkType::Test)
            .expose_secret()
            .to_owned();

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        store.add_transparent_key(::zewif::TransparentKeyEntry::new(
            ::zewif::transparent::TransparentPubKey::from_bytes(pubkey.serialize().to_vec())
                .unwrap(),
            ::zewif::transparent::TransparentSpendingKey::new(wif),
        ));

        // The legacy-style account that owns the imported address.
        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::TransparentAddressSet);
        account.set_name("legacy");
        account.set_birthday_height(::zewif::BlockHeight::from(2_600_000));
        account.set_key_source(::zewif::KeySource::Derived(::zewif::DerivedKeySource::new(
            ::zewif::SeedFingerprint::new(ts.fingerprint_encoding.clone()),
            0x7FFF_FFFF,
            None,
        )));
        let mut taddr = ::zewif::transparent::Address::new(address.clone());
        taddr.set_pubkey(
            ::zewif::transparent::TransparentPubKey::from_bytes(pubkey.serialize().to_vec())
                .unwrap(),
        );
        let mut exposed = ::zewif::Address::new(::zewif::ProtocolAddress::Transparent(taddr));
        // This address was handed out, so it carries an exposure height and
        // should be marked exposed on import.
        exposed.set_exposed_at_height(::zewif::BlockHeight::from(2_600_050));
        account.add_address(exposed);

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let mut sink = RecordingSink::default();
        let report = import_wallet(&mut wdb, &doc, &mut sink).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.transparent_keys_registered, 1);
        assert!(report.skipped_transparent_keys.is_empty());
        assert_eq!(report.addresses_marked_exposed, 1);
        assert_eq!(report.addresses_not_recognized, 0);
        assert_eq!(report.addresses_never_exposed, 0);
        assert_eq!(
            recorded_pubkey_custody(&wdb, &address),
            SPENDING_KEY_CUSTODY_HELD
        );
    }

    /// An address recorded with no exposure height (for example a zcashd
    /// keypool reserve) must be registered as a receiver but left unexposed, so
    /// that it does not consume the transparent gap limit.
    #[test]
    fn unexposed_transparent_key_is_registered_but_not_exposed() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let secret_key = secp256k1::SecretKey::from_secret_bytes([0x42; 32]).unwrap();
        let pubkey = secret_key.public_key();
        let address = TransparentAddress::from_pubkey(&pubkey).encode(&TEST_NETWORK);
        let wif = Key::new(secret_key, true)
            .encode_base58(NetworkType::Test)
            .expose_secret()
            .to_owned();

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        store.add_transparent_key(::zewif::TransparentKeyEntry::new(
            ::zewif::transparent::TransparentPubKey::from_bytes(pubkey.serialize().to_vec())
                .unwrap(),
            ::zewif::transparent::TransparentSpendingKey::new(wif),
        ));

        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::TransparentAddressSet);
        account.set_name("legacy");
        account.set_birthday_height(::zewif::BlockHeight::from(2_600_000));
        account.set_key_source(::zewif::KeySource::Derived(::zewif::DerivedKeySource::new(
            ::zewif::SeedFingerprint::new(ts.fingerprint_encoding.clone()),
            0x7FFF_FFFF,
            None,
        )));
        let mut taddr = ::zewif::transparent::Address::new(address.clone());
        taddr.set_pubkey(
            ::zewif::transparent::TransparentPubKey::from_bytes(pubkey.serialize().to_vec())
                .unwrap(),
        );
        // No exposure height is set: this models a pre-generated keypool key
        // that was never handed out.
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(taddr),
        ));

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let mut sink = RecordingSink::default();
        let report = import_wallet(&mut wdb, &doc, &mut sink).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        // The key is still registered as a receiver of the account...
        assert_eq!(report.transparent_keys_registered, 1);
        assert!(report.skipped_transparent_keys.is_empty());
        // ...but the never-exposed reserve is not marked exposed.
        assert_eq!(report.addresses_marked_exposed, 0);
        assert_eq!(report.addresses_not_recognized, 0);
        assert_eq!(report.addresses_never_exposed, 1);
    }

    #[test]
    fn invalid_transparent_key_encoding_is_rejected_before_any_secret_reaches_the_sink() {
        let ts = test_seed(0);
        let secret_key = secp256k1::SecretKey::from_secret_bytes([0x42; 32]).unwrap();
        let pubkey = secret_key.public_key();
        let exp_address = TransparentAddress::from_pubkey(&pubkey).encode(&TEST_NETWORK);

        let mainnet_wif = Key::new(secret_key, true)
            .encode_base58(NetworkType::Main)
            .expose_secret()
            .to_owned();

        for bad_wif in [mainnet_wif, "not-valid-base58!!!".to_owned()] {
            let (_file, mut wdb) = test_wallet_db();
            let mut store = ::zewif::SecretStore::new();
            store.add_seed(seed_entry(&ts));
            store.add_transparent_key(::zewif::TransparentKeyEntry::new(
                ::zewif::transparent::TransparentPubKey::from_bytes(pubkey.serialize().to_vec())
                    .unwrap(),
                ::zewif::transparent::TransparentSpendingKey::new(bad_wif),
            ));

            let (mut doc, wallet) = document(::zewif::Network::Testnet);
            doc.add_wallet(wallet);
            doc.set_secrets(::zewif::Secrets::Plain(store));

            let mut sink = RecordingSink::default();
            let err = import_wallet(&mut wdb, &doc, &mut sink).unwrap_err();

            assert_matches!(
                err,
                ZewifImportError::InvalidTransparentKeyEncoding { address }
                    if address == exp_address
            );
            assert!(sink.seeds.is_empty());
            assert!(sink.transparent.is_empty());
        }
    }

    #[test]
    fn mismatched_transparent_key_is_rejected_before_any_secret_reaches_the_sink() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let recorded_key = secp256k1::SecretKey::from_secret_bytes([0x42; 32]).unwrap();
        let other_key = secp256k1::SecretKey::from_secret_bytes([0x43; 32]).unwrap();
        let pubkey = recorded_key.public_key();
        let exp_address = TransparentAddress::from_pubkey(&pubkey).encode(&TEST_NETWORK);
        let wif = Key::new(other_key, true)
            .encode_base58(NetworkType::Test)
            .expose_secret()
            .to_owned();

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        store.add_transparent_key(::zewif::TransparentKeyEntry::new(
            ::zewif::transparent::TransparentPubKey::from_bytes(pubkey.serialize().to_vec())
                .unwrap(),
            ::zewif::transparent::TransparentSpendingKey::new(wif),
        ));

        let (mut doc, wallet) = document(::zewif::Network::Testnet);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let mut sink = RecordingSink::default();
        let err = import_wallet(&mut wdb, &doc, &mut sink).unwrap_err();

        assert_matches!(
            err,
            ZewifImportError::TransparentKeyMismatch { address }
                if address == exp_address
        );
        assert!(sink.seeds.is_empty());
        assert!(sink.transparent.is_empty());
    }

    #[test]
    fn seed_that_does_not_match_its_fingerprint_is_rejected_before_it_reaches_the_sink() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);
        // Any fingerprint other than that of the seed in `ts`.
        let wrong_fingerprint = encode_seed_fp(&SeedFingerprint::from_bytes([0x42; 32]));

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(::zewif::SeedEntry::new(
            ::zewif::SeedFingerprint::new(wrong_fingerprint.clone()),
            ::zewif::SeedMaterial::Bip39Mnemonic(::zewif::Bip39Mnemonic::new(
                ts.mnemonic_phrase.clone(),
                None,
            )),
        ));

        let (mut doc, wallet) = document(::zewif::Network::Testnet);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let mut sink = RecordingSink::default();
        let err = import_wallet(&mut wdb, &doc, &mut sink).unwrap_err();

        assert_matches!(
            err,
            ZewifImportError::SeedFingerprintMismatch { claimed }
                if claimed == wrong_fingerprint
        );
        assert!(sink.seeds.is_empty());
    }

    proptest! {
        #[test]
        fn uncompressed_wif_for_a_compressed_public_key_is_a_mismatch(
            secret_key in uniform32(any::<u8>()).prop_filter_map(
                "not a valid secp256k1 secret key",
                |bytes| secp256k1::SecretKey::from_secret_bytes(bytes).ok(),
            ),
        ) {
            let pubkey = secret_key.public_key();
            let exp_address = TransparentAddress::from_pubkey(&pubkey).encode(&TEST_NETWORK);
            let pubkey_bytes = pubkey.serialize().to_vec();
            let recorded_pubkey = TransparentPubKey::from_bytes(pubkey_bytes).unwrap();
            let uncompressed_wif = Key::new(secret_key, false)
                .encode_base58(NetworkType::Test)
                .expose_secret()
                .to_owned();
            let spending_key = TransparentSpendingKey::new(uncompressed_wif);
            let entry = TransparentKeyEntry::new(recorded_pubkey, spending_key);

            let result =
                check_transparent_key::<_, core::convert::Infallible>(&TEST_NETWORK, &entry);

            let is_exp_mismatch = matches!(
                result,
                Err(ZewifImportError::TransparentKeyMismatch { address })
                    if address == exp_address
            );
            prop_assert!(is_exp_mismatch);
        }
    }

    /// Transparent addresses are handed out in child index order, so an address
    /// recorded without an exposure height is nonetheless exposed if an address
    /// at a higher index under the same account and key scope was exposed.
    /// Leaving such an address unexposed would strand it inside the gap window.
    #[test]
    fn address_below_an_exposed_index_is_exposed() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));

        let external_ivk = ts
            .ufvk
            .p2pkh()
            .expect("the test UFVK has a transparent component")
            .derive_external_ivk()
            .unwrap();
        let addr_at = |index: u32| {
            external_ivk
                .derive_address(NonHardenedChildIndex::from_index(index).unwrap())
                .unwrap()
                .encode(&TEST_NETWORK)
        };

        let mut account = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);
        // Indices 0 and 1 carry no exposure height, as zcashd records keypool
        // entries; index 2 was handed out at a known height. Index 4 is above
        // every exposure, and so is a genuine never-handed-out reserve.
        for index in [0, 1, 4] {
            account.add_address(::zewif::Address::new(
                ::zewif::ProtocolAddress::Transparent(::zewif::transparent::Address::new(addr_at(
                    index,
                ))),
            ));
        }
        let mut exposed = ::zewif::Address::new(::zewif::ProtocolAddress::Transparent(
            ::zewif::transparent::Address::new(addr_at(2)),
        ));
        exposed.set_exposed_at_height(::zewif::BlockHeight::from(2_600_050));
        account.add_address(exposed);

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let report = import_wallet(&mut wdb, &doc, &mut RecordingSink::default()).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.addresses_not_recognized, 0);
        // Indices 0, 1 and 2 are exposed; index 4 is left as a reserve.
        assert_eq!(report.addresses_marked_exposed, 3);
        assert_eq!(report.addresses_never_exposed, 1);

        // The indices below the recorded exposure take its height, which is an
        // upper bound on their own, while the reserve above it stays unexposed.
        let receivers = wdb
            .get_transparent_receivers(report.imported_accounts[0].account_uuid, true, true)
            .unwrap();
        let exposure_at = |index: u32| {
            receivers
                .get(
                    &TransparentAddress::decode(&TEST_NETWORK, &addr_at(index))
                        .unwrap()
                        .into(),
                )
                .expect("the address is a receiver of the imported account")
                .exposure()
        };
        for index in [0, 1, 2] {
            assert!(
                matches!(
                    exposure_at(index),
                    Exposure::Exposed { at_height, .. } if at_height == BlockHeight::from(2_600_050)
                ),
                "address at index {index} should be exposed at the recorded height, \
                 but was {:?}",
                exposure_at(index)
            );
        }
        assert!(!matches!(exposure_at(4), Exposure::Exposed { .. }));
    }

    /// A compressed-key WIF encoding under the testnet/regtest prefix.
    fn test_wif(secret_key: &secp256k1::SecretKey) -> String {
        let mut wif_payload = vec![0xEF];
        wif_payload.extend_from_slice(&secret_key.to_secret_bytes());
        wif_payload.push(0x01);
        bs58::encode(wif_payload).with_check().into_string()
    }

    /// A UFVK account with no corresponding spending material in the document.
    fn view_only_account(ts: &TestSeed) -> ::zewif::Account {
        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::Ufvk(
            ::zewif::UnifiedFullViewingKey::new(ts.ufvk.encode(&TEST_NETWORK).unwrap()),
        ));
        account.set_name("viewing");
        account.set_birthday_height(::zewif::BlockHeight::from(2_600_000));
        account
    }

    /// Builds an m-of-n multisig redeem script over the given public keys,
    /// returning the script bytes and its P2SH address string.
    fn multisig_script(required: u8, pubkeys: &[secp256k1::PublicKey]) -> (Vec<u8>, String) {
        let serialized: Vec<[u8; 33]> = pubkeys.iter().map(|pk| pk.serialize()).collect();
        let refs: Vec<&[u8]> = serialized.iter().map(|pk| &pk[..]).collect();
        let redeem: Redeem = Component(
            check_multisig(required, &refs, false)
                .unwrap()
                .into_iter()
                .collect(),
        );
        let script_pubkey = sh(&redeem).unwrap();
        let addr = TransparentAddress::from_script_pubkey(&script_pubkey)
            .unwrap()
            .encode(&TEST_NETWORK);
        (redeem.to_bytes(), addr)
    }

    /// A zewif transparent address record carrying the given redeem script.
    fn taddr_with_redeem_script(address: &str, script_bytes: &[u8]) -> ::zewif::Address {
        let mut taddr = ::zewif::transparent::Address::new(address.to_owned());
        taddr.set_redeem_script(::zewif::Script::from(::zewif::Data::from(
            script_bytes.to_vec(),
        )));
        ::zewif::Address::new(::zewif::ProtocolAddress::Transparent(taddr))
    }

    /// Watch-only transparent records — a bare address and a public key
    /// without a spending key — carried by an account imported as view-only
    /// are imported as standalone receivers of that account.
    #[test]
    fn watch_only_records_on_view_only_account_are_imported() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        // A public key recorded without its spending key, as zcashd's
        // `importpubkey` produces.
        let watched_key = secp256k1::SecretKey::from_secret_bytes([0x43; 32]).unwrap();
        let watched_pubkey = watched_key.public_key();
        let pubkey_addr = TransparentAddress::from_pubkey(&watched_pubkey).encode(&TEST_NETWORK);
        // A bare address watched with no key material at all, as zcashd's
        // `importaddress` produces.
        let bare_taddr = TransparentAddress::PublicKeyHash([0x77; 20]);
        let bare_addr = bare_taddr.encode(&TEST_NETWORK);

        let mut account = view_only_account(&ts);
        let mut with_pubkey = ::zewif::transparent::Address::new(pubkey_addr.clone());
        with_pubkey.set_pubkey(
            ::zewif::transparent::TransparentPubKey::from_bytes(
                watched_pubkey.serialize().to_vec(),
            )
            .unwrap(),
        );
        let mut exposed = ::zewif::Address::new(::zewif::ProtocolAddress::Transparent(with_pubkey));
        exposed.set_exposed_at_height(::zewif::BlockHeight::from(2_600_050));
        account.add_address(exposed);
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(::zewif::transparent::Address::new(
                bare_addr.clone(),
            )),
        ));

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);

        let report = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.watch_only_receivers_imported, 2);
        assert!(report.skipped_watch_only.is_empty());
        assert_eq!(report.addresses_not_recognized, 0);

        let receivers = wdb
            .get_transparent_receivers(report.imported_accounts[0].account_uuid, true, true)
            .unwrap();
        assert!(
            receivers.contains_key(
                &TransparentAddress::decode(&TEST_NETWORK, &pubkey_addr)
                    .unwrap()
                    .into()
            )
        );
        assert!(receivers.contains_key(&bare_taddr.into()));
        assert_eq!(
            recorded_pubkey_custody(&wdb, &pubkey_addr),
            SPENDING_KEY_CUSTODY_WATCH_ONLY
        );
    }

    /// A second import of a document leaves the watch-only records that the first
    /// import added in their account. The records include the address of a redeem
    /// script that the wallet cannot represent, which both imports add as a bare
    /// address.
    #[test]
    fn repeated_import_keeps_watch_only_records() {
        let (_file, mut wdb) = test_wallet_db();
        let bare_taddr = TransparentAddress::PublicKeyHash([0x77; 20]);
        let script_taddr = TransparentAddress::ScriptHash([0x78; 20]);
        // `OP_1`, which is not a multisig script.
        let unrepresentable_script = [0x51];

        let mut account = view_only_account(&test_seed(0));
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(::zewif::transparent::Address::new(
                bare_taddr.encode(&TEST_NETWORK),
            )),
        ));
        account.add_address(taddr_with_redeem_script(
            &script_taddr.encode(&TEST_NETWORK),
            &unrepresentable_script,
        ));
        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);

        let first = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();
        let account_uuid = first.imported_accounts[0].account_uuid;
        assert_eq!(first.watch_only_receivers_imported, 2);
        assert_eq!(first.redeem_scripts_not_representable, 1);
        let receivers = wdb
            .get_transparent_receivers(account_uuid, true, true)
            .unwrap();
        assert!(receivers.contains_key(&bare_taddr.into()));
        assert!(receivers.contains_key(&script_taddr.into()));

        let second = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();
        assert!(second.imported_accounts.is_empty());
        assert_eq!(second.known_accounts[0].account_uuid, account_uuid);
        assert!(second.skipped_watch_only.is_empty());
        let receivers_after = wdb
            .get_transparent_receivers(account_uuid, true, true)
            .unwrap();
        assert_eq!(
            receivers_after.keys().collect::<HashSet<_>>(),
            receivers.keys().collect::<HashSet<_>>()
        );
    }

    /// Watch-only transparent records carried by an account imported with spend
    /// authority are not imported — registering them would mix spend authority
    /// within the account — and are reported instead.
    #[test]
    fn watch_only_records_on_spending_account_are_skipped() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));

        let bare_taddr = TransparentAddress::PublicKeyHash([0x77; 20]);
        let bare_addr = bare_taddr.encode(&TEST_NETWORK);
        let mut account = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);
        let mut watched = ::zewif::Address::new(::zewif::ProtocolAddress::Transparent(
            ::zewif::transparent::Address::new(bare_addr.clone()),
        ));
        watched.set_exposed_at_height(::zewif::BlockHeight::from(2_600_050));
        account.add_address(watched);

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let report = import_wallet(&mut wdb, &doc, &mut RecordingSink::default()).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.watch_only_receivers_imported, 0);
        assert_eq!(report.skipped_watch_only.len(), 1);
        assert_eq!(report.skipped_watch_only[0].address, bare_addr);
        assert_eq!(report.skipped_watch_only[0].form, WatchOnlyForm::Address);
        // The skipped record is reported once; exposure marking does not
        // additionally count it as unrecognized.
        assert_eq!(report.addresses_not_recognized, 0);

        let receivers = wdb
            .get_transparent_receivers(report.imported_accounts[0].account_uuid, true, true)
            .unwrap();
        assert!(!receivers.contains_key(&bare_taddr.into()));
    }

    /// A viewing-key account whose spending key the document delivered is
    /// imported with spend authority, so watch-only records it carries are
    /// skipped.
    #[test]
    fn watch_only_records_on_account_with_delivered_key_are_skipped() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let mut store = ::zewif::SecretStore::new();
        store.add_unified_key(::zewif::UnifiedKeyEntry::new(
            ::zewif::UnifiedFullViewingKey::new(ts.ufvk.encode(&TEST_NETWORK).unwrap()),
            ::zewif::UnifiedSpendingKey::new("usk1testspendingkey"),
        ));

        let bare_taddr = TransparentAddress::PublicKeyHash([0x77; 20]);
        let bare_addr = bare_taddr.encode(&TEST_NETWORK);
        let mut account = view_only_account(&ts);
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(::zewif::transparent::Address::new(bare_addr)),
        ));

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let report = import_wallet(&mut wdb, &doc, &mut RecordingSink::default()).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.watch_only_receivers_imported, 0);
        assert_eq!(report.skipped_watch_only.len(), 1);
        assert_eq!(
            report.skipped_watch_only[0].address,
            bare_taddr.encode(&TEST_NETWORK)
        );
        assert_eq!(report.skipped_watch_only[0].form, WatchOnlyForm::Address);
    }

    /// A multisig redeem script is registered, and its member keys are
    /// registered under their own addresses, when the document's secret store
    /// holds a spending key for every member public key.
    #[test]
    fn multisig_with_all_member_keys_is_registered() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let member_keys: Vec<secp256k1::SecretKey> = [[0x44; 32], [0x45; 32]]
            .iter()
            .map(|bytes| secp256k1::SecretKey::from_secret_bytes(*bytes).unwrap())
            .collect();
        let member_pubkeys: Vec<secp256k1::PublicKey> =
            member_keys.iter().map(|sk| sk.public_key()).collect();
        let (script_bytes, p2sh_addr) = multisig_script(2, &member_pubkeys);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        let mut account = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);
        for (sk, pk) in member_keys.iter().zip(&member_pubkeys) {
            store.add_transparent_key(::zewif::TransparentKeyEntry::new(
                ::zewif::transparent::TransparentPubKey::from_bytes(pk.serialize().to_vec())
                    .unwrap(),
                ::zewif::transparent::TransparentSpendingKey::new(test_wif(sk)),
            ));
            account.add_address(::zewif::Address::new(
                ::zewif::ProtocolAddress::Transparent(::zewif::transparent::Address::new(
                    TransparentAddress::from_pubkey(pk).encode(&TEST_NETWORK),
                )),
            ));
        }
        account.add_address(taddr_with_redeem_script(&p2sh_addr, &script_bytes));

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let report = import_wallet(&mut wdb, &doc, &mut RecordingSink::default()).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.transparent_keys_registered, 2);
        assert_eq!(report.redeem_scripts_registered, 1);
        assert!(report.skipped_watch_only.is_empty());

        let receivers = wdb
            .get_transparent_receivers(report.imported_accounts[0].account_uuid, true, true)
            .unwrap();
        assert!(
            receivers.contains_key(
                &TransparentAddress::decode(&TEST_NETWORK, &p2sh_addr)
                    .unwrap()
                    .into()
            )
        );
    }

    /// A multisig redeem script recorded on an account imported with spend
    /// authority is watch-only material when any member public key lacks a
    /// verified spending key in the document's secret store; it is skipped and
    /// reported rather than registered, so that the account's spend authority
    /// stays pure.
    #[test]
    fn multisig_with_missing_member_keys_is_skipped_for_spending_account() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let held_key = secp256k1::SecretKey::from_secret_bytes([0x44; 32]).unwrap();
        let held_pubkey = held_key.public_key();
        let missing_pubkey = secp256k1::SecretKey::from_secret_bytes([0x45; 32])
            .unwrap()
            .public_key();
        let (script_bytes, p2sh_addr) = multisig_script(2, &[held_pubkey, missing_pubkey]);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        store.add_transparent_key(::zewif::TransparentKeyEntry::new(
            ::zewif::transparent::TransparentPubKey::from_bytes(held_pubkey.serialize().to_vec())
                .unwrap(),
            ::zewif::transparent::TransparentSpendingKey::new(test_wif(&held_key)),
        ));

        let mut account = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(::zewif::transparent::Address::new(
                TransparentAddress::from_pubkey(&held_pubkey).encode(&TEST_NETWORK),
            )),
        ));
        account.add_address(taddr_with_redeem_script(&p2sh_addr, &script_bytes));

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let report = import_wallet(&mut wdb, &doc, &mut RecordingSink::default()).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        // The held member key is still registered under its own address...
        assert_eq!(report.transparent_keys_registered, 1);
        // ...but the partially-owned script is not.
        assert_eq!(report.redeem_scripts_registered, 0);
        assert_eq!(report.skipped_watch_only.len(), 1);
        assert_eq!(report.skipped_watch_only[0].address, p2sh_addr);
        assert_eq!(
            report.skipped_watch_only[0].form,
            WatchOnlyForm::RedeemScript
        );

        let receivers = wdb
            .get_transparent_receivers(report.imported_accounts[0].account_uuid, true, true)
            .unwrap();
        assert!(
            !receivers.contains_key(
                &TransparentAddress::decode(&TEST_NETWORK, &p2sh_addr)
                    .unwrap()
                    .into()
            )
        );
    }

    /// A multisig redeem script is registered even when the document holds
    /// none of its member spending keys.
    #[test]
    fn multisig_without_member_keys_is_registered() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let member_pubkeys: Vec<secp256k1::PublicKey> = [[0x44; 32], [0x45; 32]]
            .iter()
            .map(|bytes| {
                secp256k1::SecretKey::from_secret_bytes(*bytes)
                    .unwrap()
                    .public_key()
            })
            .collect();
        let (script_bytes, p2sh_addr) = multisig_script(2, &member_pubkeys);

        let mut account = view_only_account(&ts);
        account.add_address(taddr_with_redeem_script(&p2sh_addr, &script_bytes));

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);

        let report = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.redeem_scripts_registered, 1);
        assert!(report.skipped_watch_only.is_empty());

        let receivers = wdb
            .get_transparent_receivers(report.imported_accounts[0].account_uuid, true, true)
            .unwrap();
        assert!(
            receivers.contains_key(
                &TransparentAddress::decode(&TEST_NETWORK, &p2sh_addr)
                    .unwrap()
                    .into()
            )
        );
    }

    /// A standalone record that another wallet account already holds fails the
    /// import with `StandaloneImportConflict`, rather than being attached to a
    /// second account.
    #[test]
    fn watch_only_record_held_by_another_account_fails_the_import() {
        let (_file, mut wdb) = test_wallet_db();

        let member_pubkeys: Vec<secp256k1::PublicKey> = [[0x44; 32], [0x45; 32]]
            .iter()
            .map(|bytes| {
                secp256k1::SecretKey::from_secret_bytes(*bytes)
                    .unwrap()
                    .public_key()
            })
            .collect();
        let (script_bytes, p2sh_addr) = multisig_script(2, &member_pubkeys);
        let bare_addr = TransparentAddress::PublicKeyHash([0x77; 20]).encode(&TEST_NETWORK);

        let watching_account = |ts: &TestSeed, name: &str| {
            let mut account = view_only_account(ts);
            account.set_name(name);
            account.add_address(::zewif::Address::new(
                ::zewif::ProtocolAddress::Transparent(::zewif::transparent::Address::new(
                    bare_addr.clone(),
                )),
            ));
            account.add_address(taddr_with_redeem_script(&p2sh_addr, &script_bytes));
            account
        };

        let (mut first_doc, mut first_wallet) = document(::zewif::Network::Testnet);
        first_wallet.add_account(watching_account(&test_seed(0), "first"));
        first_doc.add_wallet(first_wallet);
        let first = import_wallet(&mut wdb, &first_doc, &mut DiscardSecrets).unwrap();
        assert_eq!(first.watch_only_receivers_imported, 1);
        assert_eq!(first.redeem_scripts_registered, 1);

        let (mut second_doc, mut second_wallet) = document(::zewif::Network::Testnet);
        second_wallet.add_account(watching_account(&test_seed(1), "second"));
        second_doc.add_wallet(second_wallet);
        let second = import_wallet(&mut wdb, &second_doc, &mut DiscardSecrets);

        assert!(matches!(
            second,
            Err(ZewifImportError::Wallet(
                SqliteClientError::StandaloneImportConflict(_)
            ))
        ));
    }

    #[test]
    fn pubkey_for_another_accounts_address_only_receiver_rolls_back_import() {
        for custody in [SpendingKeyCustody::WatchOnly, SpendingKeyCustody::Held] {
            let (_file, mut wdb) = test_wallet_db();
            let secret_key = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
            let pubkey = secret_key.public_key();
            let taddr = TransparentAddress::from_pubkey(&pubkey);
            let address = taddr.encode(&TEST_NETWORK);
            let recorded_pubkey = || {
                ::zewif::transparent::TransparentPubKey::from_bytes(pubkey.serialize().to_vec())
                    .unwrap()
            };
            let make_doc = |seed, with_pubkey| {
                let mut record = ::zewif::transparent::Address::new(address.clone());
                if with_pubkey {
                    record.set_pubkey(recorded_pubkey());
                }
                let mut account = view_only_account(&test_seed(seed));
                account.add_address(::zewif::Address::new(
                    ::zewif::ProtocolAddress::Transparent(record),
                ));
                let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
                wallet.add_account(account);
                doc.add_wallet(wallet);
                if with_pubkey && custody == SpendingKeyCustody::Held {
                    let mut store = ::zewif::SecretStore::new();
                    store.add_transparent_key(::zewif::TransparentKeyEntry::new(
                        recorded_pubkey(),
                        ::zewif::transparent::TransparentSpendingKey::new(test_wif(&secret_key)),
                    ));
                    doc.set_secrets(::zewif::Secrets::Plain(store));
                }
                doc
            };

            let first = import_wallet(&mut wdb, &make_doc(0, false), &mut DiscardSecrets).unwrap();
            assert_eq!(first.watch_only_receivers_imported, 1);
            let owner = first.imported_accounts[0].account_uuid;
            let accounts_before = wdb.get_account_ids().unwrap();
            let addresses_before = wdb
                .conn
                .query_row("SELECT COUNT(*) FROM addresses", [], |row| {
                    row.get::<_, u32>(0)
                })
                .unwrap();

            assert!(matches!(
                import_wallet(&mut wdb, &make_doc(1, true), &mut DiscardSecrets),
                Err(ZewifImportError::Wallet(
                    SqliteClientError::StandaloneImportConflict(uuid)
                )) if uuid == owner.expose_uuid()
            ));
            assert_eq!(wdb.get_account_ids().unwrap(), accounts_before);
            assert_eq!(
                wdb.conn
                    .query_row("SELECT COUNT(*) FROM addresses", [], |row| {
                        row.get::<_, u32>(0)
                    })
                    .unwrap(),
                addresses_before
            );
            let receivers = wdb.get_transparent_receivers(owner, true, true).unwrap();
            assert!(matches!(
                receivers[&taddr.into()].source(),
                zcash_client_backend::wallet::TransparentAddressSource::StandaloneAddress
            ));

            // A corrected document can still import the second account.
            let (mut retry_doc, mut retry_wallet) = document(::zewif::Network::Testnet);
            retry_wallet.add_account(view_only_account(&test_seed(1)));
            retry_doc.add_wallet(retry_wallet);
            let retry = import_wallet(&mut wdb, &retry_doc, &mut DiscardSecrets).unwrap();
            assert_eq!(retry.imported_accounts.len(), 1);
            assert_eq!(
                wdb.get_account_ids().unwrap().len(),
                accounts_before.len() + 1
            );
        }
    }

    #[test]
    fn duplicate_standalone_record_in_document_rolls_back_import() {
        for with_pubkey in [false, true] {
            let (_file, mut wdb) = test_wallet_db();
            let pubkey = secp256k1::SecretKey::from_secret_bytes([7; 32])
                .unwrap()
                .public_key();
            let taddr = TransparentAddress::from_pubkey(&pubkey);
            let record = || {
                let mut address = ::zewif::transparent::Address::new(taddr.encode(&TEST_NETWORK));
                if with_pubkey {
                    address.set_pubkey(
                        ::zewif::transparent::TransparentPubKey::from_bytes(
                            pubkey.serialize().to_vec(),
                        )
                        .unwrap(),
                    );
                }
                ::zewif::Address::new(::zewif::ProtocolAddress::Transparent(address))
            };
            let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
            for seed in [test_seed(0), test_seed(1)] {
                let mut account = view_only_account(&seed);
                account.add_address(record());
                wallet.add_account(account);
            }
            doc.add_wallet(wallet);

            assert!(matches!(
                import_wallet(&mut wdb, &doc, &mut DiscardSecrets),
                Err(ZewifImportError::Wallet(
                    SqliteClientError::StandaloneImportConflict(_)
                ))
            ));
            assert!(wdb.get_account_ids().unwrap().is_empty());
            assert_eq!(
                wdb.conn
                    .query_row("SELECT COUNT(*) FROM addresses", [], |row| row
                        .get::<_, u32>(0))
                    .unwrap(),
                0
            );

            let (mut retry_doc, mut retry_wallet) = document(::zewif::Network::Testnet);
            let mut account = view_only_account(&test_seed(0));
            account.add_address(record());
            retry_wallet.add_account(account);
            retry_doc.add_wallet(retry_wallet);
            let report = import_wallet(&mut wdb, &retry_doc, &mut DiscardSecrets).unwrap();
            assert_eq!(report.imported_accounts.len(), 1);
            assert_eq!(report.watch_only_receivers_imported, 1);
            assert!(
                wdb.get_transparent_receivers(report.imported_accounts[0].account_uuid, true, true)
                    .unwrap()
                    .contains_key(&taddr.into())
            );
        }
    }

    /// A spending key with an uncompressed public key is reported as a skipped
    /// transparent key; the address the document records for it is watch-only
    /// material, and is skipped because the account was imported with spend
    /// authority.
    #[test]
    fn uncompressed_key_is_skipped_and_its_address_is_watch_only() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let secret_key = secp256k1::SecretKey::from_secret_bytes([0x46; 32]).unwrap();
        let uncompressed = secret_key.public_key().serialize_uncompressed();
        let recorded_pubkey =
            || ::zewif::transparent::TransparentPubKey::from_bytes(uncompressed.to_vec()).unwrap();

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        store.add_transparent_key(::zewif::TransparentKeyEntry::new(
            recorded_pubkey(),
            ::zewif::transparent::TransparentSpendingKey::new(test_wif(&secret_key)),
        ));

        // The wallet cannot derive the address of an uncompressed key, so the
        // recorded address stands in for it.
        let mut taddr = ::zewif::transparent::Address::new(
            TransparentAddress::PublicKeyHash([0x66; 20]).encode(&TEST_NETWORK),
        );
        taddr.set_pubkey(recorded_pubkey());
        taddr.set_spend_authority(::zewif::transparent::TransparentSpendAuthority::Imported);
        let mut account = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(taddr),
        ));

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let report = import_wallet(&mut wdb, &doc, &mut RecordingSink::default()).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.skipped_transparent_keys.len(), 1);
        assert_eq!(
            report.skipped_transparent_keys[0].reason,
            TransparentKeySkipReason::UncompressedPubKey
        );
        assert_eq!(report.watch_only_receivers_imported, 0);
        assert_eq!(report.skipped_watch_only.len(), 1);
        assert_eq!(
            report.skipped_watch_only[0].address,
            TransparentAddress::PublicKeyHash([0x66; 20]).encode(&TEST_NETWORK)
        );
        assert_eq!(report.skipped_watch_only[0].form, WatchOnlyForm::Pubkey);
        assert_eq!(report.addresses_not_recognized, 0);
    }

    /// An address recorded as derived is covered by its account only when the
    /// account's viewing key derives it at the recorded path; an address the
    /// account does not derive is imported as watch-only.
    #[test]
    fn derived_claim_is_verified_against_view_only_account() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        /// The external address index at which the account derives its own
        /// recorded address.
        const OWN_ADDRESS_INDEX: u32 = 3;
        /// The external address index claimed for an address the account does
        /// not derive.
        const FOREIGN_ADDRESS_INDEX: u32 = 5;

        let derived_at = |index: u32| {
            ::zewif::transparent::TransparentSpendAuthority::Derived(::zewif::DerivationInfo::new(
                ::zewif::NonHardenedChildIndex::from(0u32),
                ::zewif::NonHardenedChildIndex::from(index),
            ))
        };
        let own_taddr = TransparentAddress::from_pubkey(
            &ts.ufvk
                .p2pkh()
                .unwrap()
                .derive_address_pubkey(
                    TransparentKeyScope::EXTERNAL,
                    NonHardenedChildIndex::from_index(OWN_ADDRESS_INDEX).unwrap(),
                )
                .unwrap(),
        );
        let foreign_taddr = TransparentAddress::PublicKeyHash([0x77; 20]);

        let mut account = view_only_account(&ts);
        for (taddr, index) in [
            (own_taddr, OWN_ADDRESS_INDEX),
            (foreign_taddr, FOREIGN_ADDRESS_INDEX),
        ] {
            let mut record = ::zewif::transparent::Address::new(taddr.encode(&TEST_NETWORK));
            record.set_spend_authority(derived_at(index));
            account.add_address(::zewif::Address::new(
                ::zewif::ProtocolAddress::Transparent(record),
            ));
        }

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);

        let report = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.watch_only_receivers_imported, 1);
        assert!(report.skipped_watch_only.is_empty());
        assert_eq!(report.addresses_not_recognized, 0);

        let receivers = wdb
            .get_transparent_receivers(report.imported_accounts[0].account_uuid, true, true)
            .unwrap();
        assert!(receivers.contains_key(&own_taddr.into()));
        assert!(receivers.contains_key(&foreign_taddr.into()));
    }

    #[test]
    fn transactions_without_raw_data_are_counted() {
        let (_file, mut wdb) = test_wallet_db();
        let (mut doc, wallet) = document(::zewif::Network::Testnet);
        doc.add_wallet(wallet);
        let txid = ::zewif::TxId::from_bytes([0x11; 32]);
        doc.add_transaction(txid, ::zewif::Transaction::new(txid));

        let report = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();
        assert_eq!(report.transactions_without_raw_data, 1);
        assert_eq!(report.transactions_stored, 0);
        assert_eq!(report.transactions_without_wallet_relevance, 0);
    }

    /// The raw seed for a [`TestSeed`], as ZIP 32 derivation consumes it.
    fn test_seed_bytes(ts: &TestSeed) -> Vec<u8> {
        <Mnemonic<English>>::from_phrase(&ts.mnemonic_phrase)
            .unwrap()
            .to_seed("")
            .to_vec()
    }

    /// A derived-account document that re-derives account 0 of `ts` as an HD
    /// account, with the fingerprint spelled by `fingerprint_encoding` on the
    /// account's derivation record.
    fn hd_account(
        ts: &TestSeed,
        fingerprint_encoding: String,
        account_index: u32,
    ) -> ::zewif::Account {
        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::Ufvk(
            ::zewif::UnifiedFullViewingKey::new(ts.ufvk.encode(&TEST_NETWORK).unwrap()),
        ));
        account.set_name("hd");
        account.set_birthday_height(::zewif::BlockHeight::from(2_600_000));
        account.set_key_source(::zewif::KeySource::Derived(::zewif::DerivedKeySource::new(
            ::zewif::SeedFingerprint::new(fingerprint_encoding),
            account_index,
            None,
        )));
        account
    }

    #[test]
    fn seed_is_matched_by_a_case_differing_fingerprint_encoding() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));

        // The account records the same fingerprint as the secret store, but in
        // the uppercase Bech32m spelling; canonical matching must still resolve
        // it to the delivered seed and import the account via HD derivation.
        let account = hd_account(&ts, ts.fingerprint_encoding.to_uppercase(), 0);

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let mut sink = RecordingSink::default();
        let report = import_wallet(&mut wdb, &doc, &mut sink).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        let imported = wdb
            .get_account(report.imported_accounts[0].account_uuid)
            .unwrap()
            .unwrap();
        assert!(matches!(imported.source(), AccountSource::Derived { .. }));
    }

    #[test]
    fn hd_derivation_inconsistent_with_recorded_ufvk_is_rejected() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));

        // The account's recorded UFVK is account 0's, but its derivation record
        // claims account index 1; re-derivation must detect the mismatch.
        let account = hd_account(&ts, ts.fingerprint_encoding.clone(), 1);

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let result = import_wallet(&mut wdb, &doc, &mut RecordingSink::default());
        assert!(matches!(
            result,
            Err(ZewifImportError::DerivedKeyMismatch { .. })
        ));
    }

    /// Builds a transparent-only v5 transaction with one output per `(address, value)`
    /// pair, under the consensus rules in force at `height`, returning its txid and
    /// raw bytes. A zero `expiry_height` means that the transaction never expires.
    fn transparent_tx<P>(
        params: &P,
        outputs: &[(&TransparentAddress, u64)],
        height: BlockHeight,
        expiry_height: BlockHeight,
    ) -> (zcash_protocol::TxId, Vec<u8>)
    where
        P: consensus::Parameters,
    {
        let vin = vec![TxIn::from_parts(OutPoint::fake(), Script::default(), 0)];
        let vout = outputs
            .iter()
            .map(|(to, value)| TxOut::new(Zatoshis::const_from_u64(*value), to.script().into()))
            .collect();
        let bundle = transparent::bundle::Bundle::from_legacy_parts(vin, vout, Authorized);
        let tx = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::for_height(params, height),
            0,
            expiry_height,
            Some(bundle),
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap();

        let mut bytes = vec![];
        tx.write(&mut bytes).unwrap();
        (tx.txid(), bytes)
    }

    /// Builds a [`transparent_tx`] on the test network that expires 100 blocks after
    /// `height`.
    fn testnet_transparent_tx(
        outputs: &[(&TransparentAddress, u64)],
        height: u32,
    ) -> (zcash_protocol::TxId, Vec<u8>) {
        let height = BlockHeight::from(height);
        let expiry_height = height + 100;
        transparent_tx(&TEST_NETWORK, outputs, height, expiry_height)
    }

    /// Wraps raw transaction bytes as a mined ZeWIF transaction.
    fn raw_zewif_tx(
        txid: zcash_protocol::TxId,
        raw: &[u8],
        mined_height: u32,
    ) -> ::zewif::Transaction {
        let mut tx = ::zewif::Transaction::new(::zewif::TxId::from_bytes(*txid.as_ref()));
        tx.set_tx_data(::zewif::TransactionData::Raw(::zewif::RawTxData::new(
            ::zewif::Data::from_bytes(raw),
        )));
        tx.set_mined_height(::zewif::BlockHeight::from(mined_height));
        tx
    }

    #[test]
    fn raw_transaction_relevant_to_account_is_stored() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        // The account's default transparent receiver, which the imported HD
        // account will recognize.
        let seed = test_seed_bytes(&ts);
        let usk =
            UnifiedSpendingKey::from_seed(&TEST_NETWORK, &seed, zip32::AccountId::ZERO).unwrap();
        let (taddr, _) = usk.default_transparent_address();

        let height = 2_600_000;
        let (txid, raw) = testnet_transparent_tx(&[(&taddr, 100_000)], height);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        let account = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));
        let tx = raw_zewif_tx(txid, &raw, height);
        doc.add_transaction(tx.txid(), tx);

        let report = import_wallet(&mut wdb, &doc, &mut RecordingSink::default()).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.transactions_stored, 1);
        assert_eq!(report.transactions_without_wallet_relevance, 0);
        assert_eq!(report.transactions_without_raw_data, 0);
    }

    /// A transparent address recorded without an exposure height, but which
    /// appears as a recipient in a stored transaction, must be treated as
    /// exposed rather than as a never-handed-out keypool reserve.
    #[test]
    fn address_without_height_appearing_in_a_stored_transaction_is_exposed() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let seed = test_seed_bytes(&ts);
        let usk =
            UnifiedSpendingKey::from_seed(&TEST_NETWORK, &seed, zip32::AccountId::ZERO).unwrap();
        let (taddr, _) = usk.default_transparent_address();

        let height = 2_600_000;
        let (txid, raw) = testnet_transparent_tx(&[(&taddr, 100_000)], height);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        let mut account = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);
        // Record the account's transparent receiver with no exposure height, as
        // `zewif-zcashd` exports every address (including handed-out ones). The
        // transaction below pays to this address, so it was exposed on-chain.
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(::zewif::transparent::Address::new(
                taddr.encode(&TEST_NETWORK),
            )),
        ));

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));
        let tx = raw_zewif_tx(txid, &raw, height);
        doc.add_transaction(tx.txid(), tx);

        let report = import_wallet(&mut wdb, &doc, &mut RecordingSink::default()).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.transactions_stored, 1);
        // The address appears in a stored transaction, so it is not treated as a
        // never-exposed reserve...
        assert_eq!(report.addresses_never_exposed, 0);
        // ...and it is exposed (at the transaction's mined height) via the
        // transaction-import path.
        let receivers = wdb
            .get_transparent_receivers(report.imported_accounts[0].account_uuid, true, true)
            .unwrap();
        let exposure = receivers
            .get(&taddr.into())
            .expect("the receiver is tracked by the account")
            .exposure();
        assert!(
            matches!(exposure, Exposure::Exposed { at_height, .. } if at_height == BlockHeight::from(height)),
            "expected exposure at mined height, got {exposure:?}",
        );
    }

    /// A wallet-owned transparent change address that receives change in a
    /// stored outgoing payment is detected and marked exposed, just like a
    /// receive address: storing the transaction marks every wallet-owned output
    /// it pays exposed, change outputs included.
    #[test]
    fn wallet_owned_change_address_in_a_stored_payment_is_exposed() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        let seed = test_seed_bytes(&ts);
        let usk =
            UnifiedSpendingKey::from_seed(&TEST_NETWORK, &seed, zip32::AccountId::ZERO).unwrap();

        // The account's internal (change) transparent address.
        let change_addr = usk
            .transparent()
            .unwrap()
            .to_account_pubkey()
            .derive_internal_ivk()
            .unwrap()
            .derive_address(NonHardenedChildIndex::ZERO)
            .unwrap();
        // An unrelated external recipient, standing in for the payment's payee.
        let payee = TransparentAddress::PublicKeyHash([7u8; 20]);

        let height = 2_600_000;
        // An outgoing payment: one output to the payee, and one change output
        // back to the wallet's own change address.
        let (txid, raw) =
            testnet_transparent_tx(&[(&payee, 90_000), (&change_addr, 10_000)], height);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        let account = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));
        let tx = raw_zewif_tx(txid, &raw, height);
        doc.add_transaction(tx.txid(), tx);

        let report = import_wallet(&mut wdb, &doc, &mut RecordingSink::default()).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.transactions_stored, 1);

        // The internal-scope change address is exposed at the transaction's
        // mined height.
        let receivers = wdb
            .get_transparent_receivers(report.imported_accounts[0].account_uuid, true, true)
            .unwrap();
        let exposure = receivers
            .get(&change_addr.into())
            .expect("the change address is tracked by the account")
            .exposure();
        assert!(
            matches!(exposure, Exposure::Exposed { at_height, .. } if at_height == BlockHeight::from(height)),
            "expected the wallet-owned change address to be exposed, got {exposure:?}",
        );
    }

    #[test]
    fn transactions_are_deferred_when_no_account_establishes_a_chain_tip() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        // A raw transaction, but the document's only account is Sprout and so is
        // skipped; with no imported account there is no chain tip, and the
        // transaction must be deferred to the rescan rather than aborting.
        let seed = test_seed_bytes(&ts);
        let usk =
            UnifiedSpendingKey::from_seed(&TEST_NETWORK, &seed, zip32::AccountId::ZERO).unwrap();
        let (taddr, _) = usk.default_transparent_address();
        let height = 2_600_000;
        let (txid, raw) = testnet_transparent_tx(&[(&taddr, 100_000)], height);

        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::SproutViewingKey(
            ::zewif::sprout::SproutViewingKey::new("ZiVtTestViewingKey"),
        ));
        account.set_name("sprout");

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        let tx = raw_zewif_tx(txid, &raw, height);
        doc.add_transaction(tx.txid(), tx);

        let report = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();

        assert!(report.imported_accounts.is_empty());
        assert_eq!(report.transactions_stored, 0);
        assert_eq!(report.transactions_without_wallet_relevance, 0);
        assert_eq!(report.transactions_deferred_no_chain_tip, 1);
        assert_eq!(report.transactions_without_raw_data, 0);
    }

    /// A document whose only account has a birthday at Sapling activation (as
    /// for a pre-Sapling zcashd wallet) establishes no chain tip as a side
    /// effect of account import; the importer must seed one from the document
    /// so that the document's transactions — including unmined transactions
    /// with a zero expiry height, such as coinbase transactions recorded
    /// before any chain scan — are stored rather than deferred.
    #[test]
    fn pre_sapling_birthday_document_stores_unmined_zero_expiry_transaction() {
        let (_file, mut wdb) = regtest_wallet_db();
        let params = regtest_local_network();

        let mnemonic = <Mnemonic<English>>::from_entropy([0xAB; 32]).unwrap();
        let seed = mnemonic.to_seed("");
        let fp = SeedFingerprint::from_seed(&seed).unwrap();
        let fingerprint_encoding = encode_seed_fp(&fp);
        let usk = UnifiedSpendingKey::from_seed(&params, &seed, zip32::AccountId::ZERO).unwrap();
        let (taddr, _) = usk.default_transparent_address();

        let height = BlockHeight::from(100);
        let no_expiry = BlockHeight::from(0);
        let (txid, raw) = transparent_tx(&params, &[(&taddr, 100_000)], height, no_expiry);

        let mut store = ::zewif::SecretStore::new();
        store.add_seed(::zewif::SeedEntry::new(
            ::zewif::SeedFingerprint::new(fingerprint_encoding.clone()),
            ::zewif::SeedMaterial::Bip39Mnemonic(::zewif::Bip39Mnemonic::new(
                mnemonic.phrase(),
                None,
            )),
        ));

        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::Ufvk(
            ::zewif::UnifiedFullViewingKey::new(
                usk.to_unified_full_viewing_key().encode(&params).unwrap(),
            ),
        ));
        account.set_name("pre-sapling");
        // A birthday at Sapling activation (height 1 on regtest) writes no
        // scan queue entries as a side effect of account import.
        account.set_birthday_height(::zewif::BlockHeight::from(1));
        account.set_key_source(::zewif::KeySource::Derived(::zewif::DerivedKeySource::new(
            ::zewif::SeedFingerprint::new(fingerprint_encoding),
            0,
            None,
        )));

        let mut doc = ::zewif::Zewif::new(
            ::zewif::BlockHeight::from(100),
            ::zewif::BlockHash::from_bytes([0xEE; 32]),
        );
        let mut wallet = ::zewif::ZewifWallet::new(regtest_network(BTreeMap::new()));
        wallet.add_account(account);
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));

        let mut tx = ::zewif::Transaction::new(::zewif::TxId::from_bytes(*txid.as_ref()));
        tx.set_tx_data(::zewif::TransactionData::Raw(::zewif::RawTxData::new(
            ::zewif::Data::from_bytes(&raw),
        )));
        doc.add_transaction(tx.txid(), tx);

        let report = import_wallet(&mut wdb, &doc, &mut RecordingSink::default()).unwrap();

        assert_eq!(report.imported_accounts.len(), 1);
        assert_eq!(report.transactions_stored, 1);
        assert_eq!(report.transactions_deferred_no_chain_tip, 0);
        assert_eq!(report.transactions_without_wallet_relevance, 0);

        // The stored transaction can be read back despite being unmined with a
        // zero expiry height.
        let stored = wdb
            .get_transaction(txid)
            .unwrap()
            .expect("transaction was stored");
        assert_eq!(stored.txid(), txid);
        assert_eq!(stored.expiry_height(), consensus::BlockHeight::from(0));
    }

    /// Returns every row of every table of the wallet database, by table name.
    fn database_contents(conn: &rusqlite::Connection) -> BTreeMap<String, Vec<String>> {
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        tables
            .into_iter()
            .map(|table| {
                let mut stmt = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
                let columns = stmt.column_count();
                let mut rows: Vec<String> = stmt
                    .query_map([], |row| {
                        (0..columns)
                            .map(|i| row.get::<_, rusqlite::types::Value>(i))
                            .collect::<Result<Vec<_>, _>>()
                            .map(|values| format!("{values:?}"))
                    })
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                rows.sort();
                (table, rows)
            })
            .collect()
    }

    /// Returns an account of the document that contains `ufvk` and no derivation.
    fn ufvk_account(name: &str, ufvk: &UnifiedFullViewingKey) -> ::zewif::Account {
        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::Ufvk(
            ::zewif::UnifiedFullViewingKey::new(ufvk.encode(&TEST_NETWORK).unwrap()),
        ));
        account.set_name(name);
        account.set_birthday_height(::zewif::BlockHeight::from(2_600_000));
        account
    }

    /// Returns the secret store entry and the address of a standalone
    /// transparent key.
    fn standalone_key(secret: [u8; 32]) -> (::zewif::TransparentKeyEntry, TransparentAddress) {
        let secret_key = secp256k1::SecretKey::from_secret_bytes(secret).unwrap();
        let pubkey = secret_key.public_key();
        let wif = Key::new(secret_key, true).encode_base58(NetworkType::Test);
        let entry = TransparentKeyEntry::new(
            TransparentPubKey::from_bytes(pubkey.serialize().to_vec()).unwrap(),
            TransparentSpendingKey::new(wif.expose_secret().to_owned()),
        );
        (entry, TransparentAddress::from_pubkey(&pubkey))
    }

    /// Returns a document with the given accounts, secrets and transactions.
    fn document_with(
        accounts: Vec<::zewif::Account>,
        store: ::zewif::SecretStore,
        transactions: Vec<::zewif::Transaction>,
    ) -> ::zewif::Zewif {
        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        for account in accounts {
            wallet.add_account(account);
        }
        doc.add_wallet(wallet);
        doc.set_secrets(::zewif::Secrets::Plain(store));
        for tx in transactions {
            doc.add_transaction(tx.txid(), tx);
        }
        doc
    }

    proptest! {
        // Each case creates a wallet database.
        #![proptest_config(ProptestConfig::with_cases(8))]

        /// The document has a seed-derived account, an account with only a viewing
        /// key, a standalone address, a multisig script, and a transaction that pays
        /// the standalone address.
        #[test]
        fn a_repeated_import_changes_nothing(
            secret in uniform32(1u8..0xFF),
            value in 1_000u64..1_000_000,
            exposed in any::<bool>(),
            mined in any::<bool>(),
        ) {
            let (_file, mut wdb) = test_wallet_db();
            let ts = test_seed(0);
            let (entry, address) = standalone_key(secret);
            let (redeem_script, script_address) = {
                let pubkey = entry.pubkey().as_slice();
                // OP_1 <pubkey> OP_1 OP_CHECKMULTISIG
                let script = [&[0x51, 0x21][..], pubkey, &[0x51, 0xae]].concat();
                let hash = ::transparent::util::hash160::hash(&script);
                (script, TransparentAddress::ScriptHash(hash))
            };
            let mut store = ::zewif::SecretStore::new();
            store.add_seed(seed_entry(&ts));
            store.add_transparent_key(entry);

            let mut derived = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);
            let mut standalone = ::zewif::Address::new(::zewif::ProtocolAddress::Transparent(
                ::zewif::transparent::Address::new(address.encode(&TEST_NETWORK)),
            ));
            if exposed {
                standalone.set_exposed_at_height(::zewif::BlockHeight::from(2_600_050));
            }
            derived.add_address(standalone);
            let mut multisig =
                ::zewif::transparent::Address::new(script_address.encode(&TEST_NETWORK));
            multisig.set_redeem_script(::zewif::Script::from(::zewif::Data::from_bytes(&redeem_script)));
            derived.add_address(::zewif::Address::new(
                ::zewif::ProtocolAddress::Transparent(multisig),
            ));

            let height = 2_600_100;
            let (txid, raw) = testnet_transparent_tx(&[(&address, value)], height);
            let tx = if mined {
                raw_zewif_tx(txid, &raw, height)
            } else {
                let mut tx = ::zewif::Transaction::new(::zewif::TxId::from_bytes(*txid.as_ref()));
                tx.set_tx_data(::zewif::TransactionData::Raw(::zewif::RawTxData::new(
                    ::zewif::Data::from_bytes(&raw),
                )));
                tx.set_expiry_height(::zewif::BlockHeight::from(height + 100));
                tx
            };
            let doc = document_with(
                vec![derived, ufvk_account("viewing", &test_seed(1).ufvk)],
                store,
                vec![tx],
            );

            let first = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();
            let exp_contents = database_contents(&wdb.conn);
            let second = import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();

            prop_assert_eq!(first.imported_accounts.len(), 2);
            prop_assert_eq!(&first.known_accounts, &vec![]);
            prop_assert_eq!(first.transparent_keys_registered, 1);
            prop_assert_eq!(first.redeem_scripts_registered, 1);
            prop_assert_eq!(first.transactions_stored, 1);
            let exp_known: Vec<_> = first
                .imported_accounts
                .iter()
                .map(|a| KnownAccount { name: a.name.clone(), account_uuid: a.account_uuid })
                .collect();
            prop_assert_eq!(second.known_accounts, exp_known);
            prop_assert!(second.imported_accounts.is_empty());
            let contents = database_contents(&wdb.conn);
            for (table, exp_rows) in &exp_contents {
                prop_assert_eq!(&contents[table], exp_rows, "table {}", table);
            }
        }
    }

    #[test]
    fn a_later_export_adds_what_the_wallet_lacks() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);
        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        let account = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);
        let earlier = document_with(vec![account.clone()], store.clone(), vec![]);
        let first = import_wallet(&mut wdb, &earlier, &mut DiscardSecrets).unwrap();

        // The later export also has a standalone key, a transaction that pays its
        // address, and another account.
        let (entry, address) = standalone_key([0x42; 32]);
        store.add_transparent_key(entry);
        let mut account = account;
        account.add_address(::zewif::Address::new(
            ::zewif::ProtocolAddress::Transparent(::zewif::transparent::Address::new(
                address.encode(&TEST_NETWORK),
            )),
        ));
        let height = 2_600_100;
        let (txid, raw) = testnet_transparent_tx(&[(&address, 100_000)], height);
        let later = document_with(
            vec![account, ufvk_account("viewing", &test_seed(1).ufvk)],
            store,
            vec![raw_zewif_tx(txid, &raw, height)],
        );
        let mut sink = RecordingSink::default();
        let second = import_wallet(&mut wdb, &later, &mut sink).unwrap();

        let exp_account = first.imported_accounts[0].account_uuid;
        assert_eq!(second.known_accounts.len(), 1);
        assert_eq!(second.known_accounts[0].account_uuid, exp_account);
        assert_eq!(second.imported_accounts.len(), 1);
        assert_eq!(second.imported_accounts[0].name, "viewing");
        assert_eq!(second.transparent_keys_registered, 1);
        assert_eq!(second.transactions_stored, 1);
        assert_eq!(sink.transparent.len(), 1);
        let receivers = wdb
            .get_transparent_receivers(exp_account, true, true)
            .unwrap();
        assert!(receivers.contains_key(&address.into()));
    }

    #[test]
    fn a_payment_that_the_wallet_knows_exposes_the_addresses_below_it() {
        const HEIGHT: u32 = 2_600_100;
        const PAID: u32 = 5;
        let ts = test_seed(0);
        let mut store = ::zewif::SecretStore::new();
        store.add_seed(seed_entry(&ts));
        let external_ivk = ts.ufvk.p2pkh().unwrap().derive_external_ivk().unwrap();
        let addresses: Vec<TransparentAddress> = (0..8)
            .map(|index| NonHardenedChildIndex::from_index(index).unwrap())
            .map(|index| external_ivk.derive_address(index).unwrap())
            .collect();
        let account = hd_account(&ts, ts.fingerprint_encoding.clone(), 0);
        // zcashd records no exposure heights for its addresses.
        let mut with_addresses = account.clone();
        for address in &addresses {
            with_addresses.add_address(::zewif::Address::new(
                ::zewif::ProtocolAddress::Transparent(::zewif::transparent::Address::new(
                    address.encode(&TEST_NETWORK),
                )),
            ));
        }
        let paid = &addresses[PAID as usize];
        let (txid, raw) = testnet_transparent_tx(&[(paid, 100_000)], HEIGHT);
        let payment = vec![raw_zewif_tx(txid, &raw, HEIGHT)];

        // Imports the documents, and returns the height at which each address was exposed.
        let exposures = |documents: &[::zewif::Zewif]| -> Vec<Option<u32>> {
            let (_file, mut wdb) = test_wallet_db();
            for document in documents {
                import_wallet(&mut wdb, document, &mut DiscardSecrets).unwrap();
            }
            let account = wdb.get_account_ids().unwrap()[0];
            let receivers = wdb.get_transparent_receivers(account, true, true).unwrap();
            addresses
                .iter()
                .map(|address| match receivers[&(*address).into()].exposure() {
                    Exposure::Exposed { at_height, .. } => Some(u32::from(at_height)),
                    Exposure::Unknown | Exposure::CannotKnow => None,
                })
                .collect()
        };
        let document = |account: &::zewif::Account, transactions: &[_]| {
            document_with(vec![account.clone()], store.clone(), transactions.to_vec())
        };

        // The import of an account exposes its default address, and no address below it.
        let unpaid = exposures(&[document(&account, &[]), document(&with_addresses, &[])]);
        assert_eq!(unpaid, exposures(&[document(&account, &[])]));

        let exp_exposures: Vec<Option<u32>> = (0..)
            .zip(&unpaid)
            .map(|(index, default)| {
                let implied = (index <= PAID).then_some(HEIGHT);
                default.iter().copied().chain(implied).min()
            })
            .collect();
        let new = exposures(&[document(&with_addresses, &payment)]);
        // The wallet has the account and the payment before the import of the later export, which
        // can lack the payment.
        let earlier = document(&account, &payment);
        for later in [&payment[..], &[]] {
            let known = exposures(&[earlier.clone(), document(&with_addresses, later)]);
            assert_eq!(known, exp_exposures);
        }
        assert_eq!(new, exp_exposures);
    }

    #[test]
    fn a_repeated_import_keeps_the_mined_height_that_the_wallet_knows() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);
        let usk = UnifiedSpendingKey::from_seed(
            &TEST_NETWORK,
            &test_seed_bytes(&ts),
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let (address, _) = usk.default_transparent_address();
        let height = 2_600_100;
        let (txid, raw) = testnet_transparent_tx(&[(&address, 100_000)], height);
        let doc = document_with(
            vec![ufvk_account("viewing", &ts.ufvk)],
            ::zewif::SecretStore::new(),
            vec![raw_zewif_tx(txid, &raw, height)],
        );
        import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();
        let exp_height = BlockHeight::from(height + 3);
        wdb.set_transaction_status(txid, TransactionStatus::Mined(exp_height))
            .unwrap();

        import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();

        assert_eq!(wdb.get_tx_height(txid).unwrap(), Some(exp_height));
    }

    #[test]
    fn two_accounts_with_the_same_viewing_key_are_refused() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);
        let doc = document_with(
            vec![ufvk_account("a", &ts.ufvk), ufvk_account("b", &ts.ufvk)],
            ::zewif::SecretStore::new(),
            vec![],
        );

        let result = import_wallet(&mut wdb, &doc, &mut DiscardSecrets);

        assert!(matches!(
            result,
            Err(ZewifImportError::Wallet(
                SqliteClientError::AccountCollision(_)
            ))
        ));
    }

    #[test]
    fn a_failed_repeated_import_commits_nothing() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);
        let account = ufvk_account("viewing", &ts.ufvk);
        let store = ::zewif::SecretStore::new();
        let doc = document_with(vec![account.clone()], store.clone(), vec![]);
        import_wallet(&mut wdb, &doc, &mut DiscardSecrets).unwrap();
        let exp_contents = database_contents(&wdb.conn);

        // The import adds the second account, and then fails on a transaction that
        // is recorded under the wrong transaction ID.
        let (_, address) = standalone_key([0x42; 32]);
        let height = 2_600_100;
        let (_, raw) = testnet_transparent_tx(&[(&address, 100_000)], height);
        let wrong_txid = zcash_protocol::TxId::from_bytes([0xFF; 32]);
        let later = document_with(
            vec![account, ufvk_account("other", &test_seed(1).ufvk)],
            store,
            vec![raw_zewif_tx(wrong_txid, &raw, height)],
        );
        let result = import_wallet(&mut wdb, &later, &mut DiscardSecrets);

        assert!(matches!(result, Err(ZewifImportError::TxidMismatch { .. })));
        assert_eq!(database_contents(&wdb.conn), exp_contents);
    }

    #[test]
    fn a_failed_import_commits_nothing() {
        let (_file, mut wdb) = test_wallet_db();
        let ts = test_seed(0);

        // A valid view-only account followed by a transaction recorded under the
        // wrong txid. The account is imported first, then the txid mismatch
        // aborts the import; the whole import must roll back, leaving nothing
        // committed.
        let mut account = ::zewif::Account::new(::zewif::AccountViewingKey::Ufvk(
            ::zewif::UnifiedFullViewingKey::new(ts.ufvk.encode(&TEST_NETWORK).unwrap()),
        ));
        account.set_name("viewing");
        account.set_birthday_height(::zewif::BlockHeight::from(2_600_000));

        let seed = test_seed_bytes(&ts);
        let usk =
            UnifiedSpendingKey::from_seed(&TEST_NETWORK, &seed, zip32::AccountId::ZERO).unwrap();
        let (taddr, _) = usk.default_transparent_address();
        let height = 2_600_000;
        let (_txid, raw) = testnet_transparent_tx(&[(&taddr, 100_000)], height);
        // Record the transaction under a txid that does not match its bytes.
        let wrong_txid = zcash_protocol::TxId::from_bytes([0xFF; 32]);

        let (mut doc, mut wallet) = document(::zewif::Network::Testnet);
        wallet.add_account(account);
        doc.add_wallet(wallet);
        let tx = raw_zewif_tx(wrong_txid, &raw, height);
        doc.add_transaction(tx.txid(), tx);

        let result = import_wallet(&mut wdb, &doc, &mut DiscardSecrets);
        assert!(matches!(result, Err(ZewifImportError::TxidMismatch { .. })));

        // Nothing was committed, so the wallet has no account and no birthday.
        assert_eq!(wdb.get_wallet_birthday().unwrap(), None);
    }

    #[test]
    fn decode_seed_fingerprint_rejects_nonzero_padding() {
        let fp = SeedFingerprint::from_bytes([0x42; 32]);
        let encoded = encode_seed_fp(&fp);
        assert_eq!(decode_seed_fingerprint::<()>(&encoded).unwrap(), fp);

        // 32 bytes = 256 bits -> 52 5-bit groups with 4 trailing padding bits.
        let parsed = CheckedHrpstring::new::<Bech32m>(&encoded).unwrap();
        let mut groups = parsed
            .data_part_ascii_no_checksum()
            .iter()
            .map(|&c| Fe32::from_char(c.into()).unwrap())
            .collect::<Vec<_>>();
        let last = groups.last_mut().unwrap();
        *last = Fe32::try_from(last.to_u8() | 1).unwrap();
        let mutated: String = groups
            .into_iter()
            .with_checksum::<Bech32m>(&parsed.hrp())
            .chars()
            .collect();

        assert!(matches!(
            decode_seed_fingerprint::<()>(&mutated),
            Err(ZewifImportError::SeedFingerprintDecoding { .. })
        ));
    }
}
