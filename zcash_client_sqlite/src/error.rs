//! Error types for problems that may arise when reading or storing wallet data to SQLite.

use std::error;
use std::fmt;
use std::ops::Range;

#[cfg(feature = "orchard")]
use incrementalmerkletree::Position;
use nonempty::NonEmpty;
#[cfg(feature = "orchard")]
use shardtree::error::InsertionError;
use shardtree::error::ShardTreeError;

#[cfg(feature = "transparent-key-import")]
use uuid::Uuid;
use zcash_address::{ParseError, unified::Typecode};
use zcash_client_backend::data_api::NoteFilter;
use zcash_client_backend::data_api::PutBlocksError as WalletPutBlocksError;
use zcash_client_backend::data_api::error::RewindError;
use zcash_client_backend::data_api::ll;
use zcash_client_backend::data_api::ll::wallet::PutBlocksError;
use zcash_client_backend::wallet::OutputRef;
use zcash_keys::address::UnifiedAddress;
use zcash_keys::encoding::UnifiedEncodingError;
use zcash_keys::keys::{AddressGenerationError, IncomingViewingKeyError};
#[cfg(feature = "zip-48")]
use zcash_keys::keys::{DerivationError, transparent::zip48::MultipathDescriptorError};
use zcash_protocol::{PoolType, ShieldedPool, TxId, consensus::BlockHeight, value::BalanceError};
use zip32::DiversifierIndex;

use crate::{
    AccountUuid,
    wallet::{commitment_tree, common::ErrUnsupportedPool},
};

#[cfg(feature = "transparent-inputs")]
use {
    crate::wallet::transparent::SchedulingError,
    ::transparent::{address::TransparentAddress, bundle::OutPoint},
    std::ops::RangeInclusive,
    zcash_keys::{
        address::TransparentReceiver,
        encoding::{TransparentCodecError, UnifiedDecodingError},
        keys::{
            transparent::{
                TransparentKeyScope, gap_limits::GapAddressesError, window::SETTLEMENT_DEPTH,
            },
            zip273::PqKeyIndex,
        },
    },
    zcash_protocol::consensus::NetworkType,
};

/// The primary error type for the SQLite wallet backend.
#[derive(Debug)]
#[non_exhaustive]
pub enum SqliteClientError {
    /// Decoding of a stored value from its serialized form has failed.
    CorruptedData(String),

    /// A note commitment tree retains checkpoints both above and below a requested truncation
    /// height, but has no checkpoint at that height.
    DivergedCheckpoints {
        /// The shielded pool whose note commitment tree has diverged checkpoints.
        pool: ShieldedPool,
        /// The requested truncation height missing from the tree's checkpoints.
        height: BlockHeight,
    },

    /// An error occurred decoding a protobuf message.
    Protobuf(prost::DecodeError),

    /// The rcm value for a note cannot be decoded to a valid JubJub point.
    InvalidNote,

    /// Illegal attempt to reinitialize an already-initialized wallet database.
    TableNotEmpty,

    /// A Zcash key or address decoding error
    DecodingError(ParseError),

    /// An error produced in legacy transparent address derivation
    #[cfg(feature = "transparent-inputs")]
    TransparentDerivation(bip32::Error),

    /// An error encountered in decoding a transparent address from its
    /// serialized form.
    #[cfg(feature = "transparent-inputs")]
    TransparentAddress(TransparentCodecError),

    /// Wrapper for rusqlite errors.
    DbError(rusqlite::Error),

    /// Wrapper for errors from the IO subsystem
    Io(std::io::Error),

    /// A received memo cannot be interpreted as a UTF-8 string.
    InvalidMemo(zcash_protocol::memo::Error),

    /// An attempt to update block data would overwrite the current hash for a block with a
    /// different hash. This indicates that a required rewind was not performed.
    BlockConflict(BlockHeight),

    /// A range of blocks provided to the database as a unit was non-sequential
    NonSequentialBlocks,

    /// A requested rewind would violate invariants of the storage layer. The payload returned with
    /// this error is (safe rewind height, requested height). If no safe rewind height can be
    /// determined, the safe rewind height member will be `None`.
    RequestedRewindInvalid {
        /// The height to which it is possible to safely rewind, or `None` if no safe
        /// rewind height could be determined.
        safe_rewind_height: Option<BlockHeight>,
        /// The block height that was requested for the rewind.
        requested_height: BlockHeight,
    },

    /// A request to prune the scan queue named a height above the wallet birthday. Blocks at or
    /// above the wallet birthday may hold an account's notes, or the note commitments that the
    /// witnesses for those notes require, so the scan queue must keep them.
    PruneAboveWalletBirthday {
        /// The height below which the caller asked to prune the scan queue.
        requested_height: BlockHeight,
        /// The wallet birthday: the lowest birthday of any account in the wallet.
        wallet_birthday: BlockHeight,
    },

    /// An error occurred in generating a Zcash address.
    AddressGeneration(AddressGenerationError),

    /// A unified address or viewing key could not be encoded for storage.
    UnifiedEncoding(UnifiedEncodingError),

    /// `zcash_keys` cannot derive an incoming viewing key from the full viewing key of an
    /// account, so the wallet cannot detect every payment to the account.
    UnsupportedViewingKey(IncomingViewingKeyError),

    /// The viewing key of an account holds an item with this typecode, and the wallet database
    /// cannot store the item. The item is a post-quantum P2SH item of a full viewing key, or an
    /// index mapping of post-quantum P2SH receivers.
    UnsupportedViewingKeyItem(Typecode),

    /// The account for which information was requested does not belong to the wallet.
    AccountUnknown,

    /// The account being added collides with an existing account in the wallet with the given ID.
    /// The collision can be on the seed and ZIP-32 account index, or a shared IVK component.
    AccountCollision(AccountUuid),

    /// The account would begin scanning after the viewing key's birthday.
    AccountBirthdayAfterKeyBirthday {
        /// The supplied or retained account birthday.
        account_birthday: BlockHeight,
        /// The first block the viewing key recommends scanning.
        key_birthday: BlockHeight,
    },

    /// The account was imported, and ZIP-32 derivation information is not known for it.
    UnknownZip32Derivation,

    /// An error occurred deriving a spending key from a seed and a ZIP-32 account index.
    KeyDerivationError(zip32::AccountId),

    /// An error occurred while processing an account due to a failure in deriving the account's keys.
    BadAccountData(String),

    /// A caller attempted to construct a new account with an invalid ZIP 32 account identifier.
    Zip32AccountIndexOutOfRange,

    /// The address associated with a record being inserted was not recognized as
    /// belonging to the wallet.
    #[cfg(feature = "transparent-inputs")]
    AddressNotRecognized(TransparentReceiver),

    /// An attempt to store a transparent received output conflicted with different coin data
    /// (coin kind, recipient or script, or value) already recorded for the same outpoint.
    #[cfg(feature = "transparent-inputs")]
    TransparentOutputConflict(OutPoint),

    /// An error occurred in inserting data into or accessing data from one of the wallet's note
    /// commitment trees.
    CommitmentTree(ShardTreeError<commitment_tree::Error>),

    /// An error occurred while inserting the note commitment data for a range of scanned blocks
    /// into one of the wallet's note commitment trees during a `put_blocks` operation. The `pool`
    /// and `block_range` fields record the shielded pool whose note commitment tree was being
    /// updated and the range of block heights (start-inclusive, end-exclusive) that were being
    /// added to the wallet when the error occurred.
    PutBlocksCommitmentTree {
        /// The shielded pool whose note commitment tree was being updated when the error occurred.
        pool: ShieldedPool,
        /// The range of block heights that were being added to the wallet when the error
        /// occurred.
        block_range: Range<BlockHeight>,
        /// The underlying note commitment tree error.
        error: ShardTreeError<commitment_tree::Error>,
    },

    /// An error occurred in one of the wallet's note commitment trees while truncating the wallet
    /// to the specified block height. The `pool` and `height` fields record the shielded pool
    /// whose note commitment tree was being updated and the block height that the wallet was being
    /// truncated to when the error occurred.
    TruncateCommitmentTree {
        /// The shielded pool whose note commitment tree was being updated when the error occurred.
        pool: ShieldedPool,
        /// The block height that the wallet was being truncated to when the error occurred.
        height: BlockHeight,
        /// The underlying note commitment tree error.
        error: ShardTreeError<commitment_tree::Error>,
    },

    /// The caller-supplied frontier passed to an Orchard or Ironwood
    /// historical witness generation helper is inconsistent with the shard
    /// data reconstructed from the wallet at the requested height.
    ///
    /// [`WalletDb::generate_orchard_witnesses_at_historical_height`]:
    /// crate::WalletDb::generate_orchard_witnesses_at_historical_height
    /// [`WalletDb::generate_ironwood_witnesses_at_historical_height`]:
    /// crate::WalletDb::generate_ironwood_witnesses_at_historical_height
    #[cfg(feature = "orchard")]
    HistoricalFrontierInvalid(InsertionError),

    /// A witness could not be generated for the specified position at the
    /// specified historical height in a call to an Orchard or Ironwood
    /// historical witness generation helper.
    ///
    /// The wallet most likely has not synced through `height`, the checkpoint
    /// at `height` has been pruned, or `position` does not belong to the
    /// wallet.
    ///
    /// [`WalletDb::generate_orchard_witnesses_at_historical_height`]:
    /// crate::WalletDb::generate_orchard_witnesses_at_historical_height
    /// [`WalletDb::generate_ironwood_witnesses_at_historical_height`]:
    /// crate::WalletDb::generate_ironwood_witnesses_at_historical_height
    #[cfg(feature = "orchard")]
    HistoricalWitnessUnavailable {
        /// The note commitment tree position for which a witness was
        /// requested.
        position: Position,
        /// The historical height at which the witness was requested.
        height: BlockHeight,
    },

    /// The block at the specified height was not available from the block cache.
    CacheMiss(BlockHeight),

    /// The height of the chain was not available; a call to [`WalletWrite::update_chain_tip`] is
    /// required before the requested operation can succeed.
    ///
    /// [`WalletWrite::update_chain_tip`]:
    /// zcash_client_backend::data_api::WalletWrite::update_chain_tip
    ChainHeightUnknown,

    /// Unsupported pool type
    UnsupportedPoolType(PoolType),

    /// An error occurred in computing wallet balance
    BalanceError(BalanceError),

    /// A note selection query contained an invalid constant or was otherwise not supported.
    NoteFilterInvalid(NoteFilter),

    /// An address cannot be reserved, or a proposal cannot be constructed, until a payment to a
    /// previously reserved address is settled, that is, has [`SETTLEMENT_DEPTH`] confirmations.
    /// The error contains the index that could not safely be reserved.
    #[cfg(feature = "transparent-inputs")]
    ReachedGapLimit(TransparentKeyScope, u32),

    /// More than one of the addresses given to
    /// [`WalletWrite::expose_internal_addresses`] is an internal address of the account,
    /// whereas a transaction has at most one change output.
    ///
    /// [`WalletWrite::expose_internal_addresses`]: zcash_client_backend::data_api::WalletWrite::expose_internal_addresses
    #[cfg(feature = "zip-48")]
    MultipleChangeAddresses,

    /// The backend encountered an attempt to reuse a diversifier index to generate an address
    /// having different receivers from an address that had previously been exposed for that
    /// diversifier index. Returns the previously exposed address.
    DiversifierIndexReuse(DiversifierIndex, Box<UnifiedAddress>),

    /// The wallet attempted to create a transaction that would use of one of the wallet's
    /// previously-used addresses, potentially creating a problem with on-chain transaction
    /// linkability. The returned value contains the string encoding of the address and the txid(s)
    /// of the transactions in which it is known to have been used.
    AddressReuse(String, NonEmpty<TxId>),

    /// The wallet found one or more notes that given a certain context would be
    /// ineligible and shouldn't be considered in the involved db operation.
    IneligibleNotes,

    /// The wallet encountered an error when attempting to schedule wallet operations.
    #[cfg(feature = "transparent-inputs")]
    Scheduling(SchedulingError),

    /// An address that the wallet stores for an account is in a key scope from which the
    /// account's viewing key derives no addresses.
    #[cfg(feature = "transparent-inputs")]
    UnsupportedStoredAddressScope(TransparentKeyScope),

    /// The redeem script that the wallet stores for a standalone P2SH address cannot be parsed.
    #[cfg(feature = "transparent-inputs")]
    UnparsableRedeemScript(zcash_script::script::Error),

    /// The public key that the wallet stores for a standalone P2PKH address is not a 33-byte
    /// compressed encoding.
    #[cfg(feature = "transparent-inputs")]
    InvalidStoredPublicKeyLength,

    /// The wallet stores a standalone transparent address, which this build cannot read
    /// because the `transparent-key-import` feature is not enabled.
    #[cfg(feature = "transparent-inputs")]
    StandaloneAddressesNotSupported,

    /// The wallet cannot derive the redeem script of a stored [ZIP 48] address.
    ///
    /// [ZIP 48]: https://zips.z.cash/zip-0048
    #[cfg(feature = "transparent-inputs")]
    Zip48Address(Zip48AddressError),

    /// A ZIP 48 multisig account cannot be imported or read.
    #[cfg(feature = "zip-48")]
    Zip48(Zip48Error),

    /// The caller responded to a [`TransactionsInvolvingAddress`] request by querying a range of
    /// block heights ending at a height that did not match the (exclusive) end of the requested
    /// range.
    ///
    /// [`TransactionsInvolvingAddress`]: zcash_client_backend::data_api::TransactionsInvolvingAddress
    #[cfg(feature = "transparent-inputs")]
    NotificationMismatch {
        /// The expected ending block height.
        expected: BlockHeight,
        /// The actual ending block height returned.
        actual: BlockHeight,
    },

    /// The caller notified the completion of a [`TransactionsInvolvingAddress`] request for a
    /// post-quantum receiver with status filters that the wallet does not request for one. The
    /// wallet requests the history of a post-quantum receiver for mined transactions and all of
    /// their outputs.
    ///
    /// [`TransactionsInvolvingAddress`]: zcash_client_backend::data_api::TransactionsInvolvingAddress
    #[cfg(feature = "transparent-inputs")]
    PqHistoryFilterMismatch,

    /// An attempt to import a standalone transparent address failed because it had already been
    /// imported to a different account.
    #[cfg(feature = "transparent-key-import")]
    StandaloneImportConflict(Uuid),

    /// An error returned by a [`FeeRule`] during transparent input selection. The underlying
    /// error is boxed so the storage layer does not need to know every fee rule's error type.
    ///
    /// [`FeeRule`]: zcash_primitives::transaction::fees::FeeRule
    #[cfg(feature = "transparent-inputs")]
    FeeRuleError(Box<dyn error::Error + Send + Sync>),

    /// [`WalletWrite::store_pq_p2sh_receivers`] was given receivers that start at key index
    /// `start`, after `provisioned_end`, the first key index of the account without a stored
    /// receiver.
    ///
    /// [`WalletWrite::store_pq_p2sh_receivers`]: zcash_client_backend::data_api::WalletWrite::store_pq_p2sh_receivers
    #[cfg(feature = "transparent-inputs")]
    PqReceiverGap {
        /// The first key index of the account without a stored receiver.
        provisioned_end: PqKeyIndex,
        /// The key index of the first given receiver.
        start: PqKeyIndex,
    },

    /// A post-quantum P2SH receiver given for this key index differs from the receiver that
    /// the wallet stores at the same key index.
    #[cfg(feature = "transparent-inputs")]
    PqReceiverMismatch(PqKeyIndex),

    /// No receiver at this ZIP 333 index matches the registered spending key.
    #[cfg(feature = "transparent-inputs")]
    PqSpendingKeyMismatch(PqKeyIndex),

    /// A ZIP 333 spending key uses a different key mode than the account's registered keys.
    #[cfg(feature = "transparent-inputs")]
    PqSpendingKeyModeMismatch(PqKeyIndex),

    /// A post-quantum P2SH receiver given for this key index is already stored at another key
    /// index or for another account.
    #[cfg(feature = "transparent-inputs")]
    PqReceiverConflict(PqKeyIndex),

    /// The wallet cannot issue a post-quantum P2SH address, because it stores no receiver at
    /// these key indices of the account's issue window. The application obtains the receivers
    /// from the account's signer and stores them with [`WalletWrite::store_pq_p2sh_receivers`].
    ///
    /// [`WalletWrite::store_pq_p2sh_receivers`]: zcash_client_backend::data_api::WalletWrite::store_pq_p2sh_receivers
    #[cfg(feature = "transparent-inputs")]
    PqReceiversNotProvisioned(RangeInclusive<PqKeyIndex>),

    /// The wallet has issued the post-quantum P2SH receiver of every key index in the account's
    /// issue window. The window moves once a payment to an issued receiver has
    /// [`SETTLEMENT_DEPTH`] confirmations. The value holds the key indices of the window.
    #[cfg(feature = "transparent-inputs")]
    PqWindowFull(RangeInclusive<PqKeyIndex>),

    /// The policy given to [`WalletWrite::import_account_threshold_policy`] is for a network whose
    /// coin type is not the coin type of the network of the wallet.
    ///
    /// [`WalletWrite::import_account_threshold_policy`]: zcash_client_backend::data_api::WalletWrite::import_account_threshold_policy
    #[cfg(feature = "transparent-inputs")]
    ThresholdPolicyNetworkMismatch {
        /// The network of the wallet.
        expected: NetworkType,
        /// The network of the policy.
        actual: NetworkType,
    },

    /// The policy given to [`WalletWrite::import_account_threshold_policy`] has no address: at
    /// each child, one or more cosigners have contributed no key.
    ///
    /// [`WalletWrite::import_account_threshold_policy`]: zcash_client_backend::data_api::WalletWrite::import_account_threshold_policy
    #[cfg(feature = "transparent-inputs")]
    ThresholdPolicyWithoutAddress,

    /// The policy given to [`WalletWrite::extend_account_threshold_policy`] does not
    /// [extend] the policy that this account stores.
    ///
    /// [`WalletWrite::extend_account_threshold_policy`]: zcash_client_backend::data_api::WalletWrite::extend_account_threshold_policy
    /// [extend]: zcash_keys::keys::zip273::zip48::WalletPolicy::extends
    #[cfg(feature = "transparent-inputs")]
    ThresholdPolicyNotAnExtension(AccountUuid),

    /// This account, given to [`WalletWrite::extend_account_threshold_policy`], is not a policy
    /// account: the wallet stores no policy for it.
    ///
    /// [`WalletWrite::extend_account_threshold_policy`]: zcash_client_backend::data_api::WalletWrite::extend_account_threshold_policy
    #[cfg(feature = "transparent-inputs")]
    NotAThresholdPolicyAccount(AccountUuid),

    /// This account, given to [`WalletWrite::store_pq_p2sh_receivers`], is a policy account.
    /// The receivers of a policy account are the receivers of its policy, which
    /// [`WalletWrite::extend_account_threshold_policy`] stores.
    ///
    /// [`WalletWrite::store_pq_p2sh_receivers`]: zcash_client_backend::data_api::WalletWrite::store_pq_p2sh_receivers
    /// [`WalletWrite::extend_account_threshold_policy`]: zcash_client_backend::data_api::WalletWrite::extend_account_threshold_policy
    #[cfg(feature = "transparent-inputs")]
    ReceiversOfThresholdPolicyAccount(AccountUuid),

    /// This account, given to [`WalletWrite::get_next_available_address`] or
    /// [`WalletWrite::get_address_for_index`], is a policy account. The wallet issues no
    /// address of a policy account. [ZIP 48] forbids a wallet to show an address of a policy
    /// before the wallet has verified the threshold and the number of cosigners, and the user
    /// has confirmed a backup of the policy. The wallet database holds no record of these facts.
    ///
    /// [`WalletWrite::get_next_available_address`]: zcash_client_backend::data_api::WalletWrite::get_next_available_address
    /// [`WalletWrite::get_address_for_index`]: zcash_client_backend::data_api::WalletWrite::get_address_for_index
    /// [ZIP 48]: https://zips.z.cash/zip-0048
    #[cfg(feature = "transparent-inputs")]
    ThresholdPolicyAddressIssuance(AccountUuid),

    /// A `zcash_client_backend` error value carried a variant that this crate has no
    /// translation for; the wrapped value carries the error itself.
    ///
    /// Those error types are `#[non_exhaustive]`, so a variant introduced by a future
    /// `zcash_client_backend` release can reach this crate before there is a specific
    /// [`SqliteClientError`] counterpart for it. This error is therefore unreachable with
    /// the `zcash_client_backend` release this crate is built against; encountering it
    /// means this crate needs updating to translate the new variant.
    BackendError(BackendError),
}

/// The errors of deriving the redeem script of a stored [ZIP 48] address, as reported by
/// [`SqliteClientError::Zip48Address`].
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
#[cfg(feature = "transparent-inputs")]
#[derive(Debug)]
#[non_exhaustive]
pub enum Zip48AddressError {
    /// The stored address has no valid non-hardened child index.
    InvalidChildIndex(TransparentAddress),
    /// The account has a P2SH viewing key item, but the wallet stores no UFVK for it.
    MissingViewingKey(AccountUuid),
    /// The stored UFVK of the account cannot be decoded.
    UnparsableViewingKey(AccountUuid, UnifiedDecodingError),
    /// The stored UFVK of the account has no P2SH viewing key item.
    MissingP2shItem(AccountUuid),
    /// The address that the account derives at the stored scope and child index is not the
    /// stored address.
    DerivationMismatch(TransparentAddress),
}

#[cfg(feature = "transparent-inputs")]
impl fmt::Display for Zip48AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Zip48AddressError::InvalidChildIndex(address) => write!(
                f,
                "The stored ZIP 48 address {address:?} has no valid non-hardened child index"
            ),
            Zip48AddressError::MissingViewingKey(account) => write!(
                f,
                "Account {account:?} has a P2SH viewing key item but no stored UFVK"
            ),
            Zip48AddressError::UnparsableViewingKey(account, e) => write!(
                f,
                "The stored UFVK of account {account:?} cannot be decoded: {e}"
            ),
            Zip48AddressError::MissingP2shItem(account) => write!(
                f,
                "The stored UFVK of account {account:?} has no P2SH viewing key item"
            ),
            Zip48AddressError::DerivationMismatch(address) => write!(
                f,
                "The stored ZIP 48 address {address:?} does not match its derivation"
            ),
        }
    }
}

#[cfg(feature = "transparent-inputs")]
impl error::Error for Zip48AddressError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Zip48AddressError::UnparsableViewingKey(_, e) => Some(e),
            _ => None,
        }
    }
}

/// The errors of importing and reading a [ZIP 48] multisig account, as reported by
/// [`SqliteClientError::Zip48`].
///
/// [ZIP 48]: https://zips.z.cash/zip-0048
#[cfg(feature = "zip-48")]
#[derive(Debug)]
#[non_exhaustive]
pub enum Zip48Error {
    /// The full viewing key to import is not for the network of the wallet.
    ForeignNetwork(MultipathDescriptorError),
    /// The P2SH viewing key item of the full viewing key does not form a unified full viewing
    /// key.
    ViewingKey(DerivationError),
    /// The stored descriptor of the account cannot be parsed.
    UnparsableDescriptor(AccountUuid, MultipathDescriptorError),
    /// The stored descriptor of the account does not match the account's unified full viewing
    /// key.
    DescriptorMismatch(AccountUuid),
    /// The full viewing key to import has no key with the chain code, public key and derivation
    /// path of the given cosigner's key.
    CosignerNotParticipant,
    /// The stored cosigner of the account is not a key of the account's stored descriptor.
    InvalidStoredCosigner(AccountUuid),
}

#[cfg(feature = "zip-48")]
impl fmt::Display for Zip48Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Zip48Error::ForeignNetwork(e) => write!(
                f,
                "The ZIP 48 full viewing key is not for the network of the wallet: {e}"
            ),
            Zip48Error::ViewingKey(e) => write!(
                f,
                "The ZIP 48 full viewing key does not form a unified full viewing key: {e}"
            ),
            Zip48Error::UnparsableDescriptor(account, e) => write!(
                f,
                "The stored ZIP 48 descriptor of account {account:?} cannot be parsed: {e}"
            ),
            Zip48Error::DescriptorMismatch(account) => write!(
                f,
                "The stored ZIP 48 descriptor of account {account:?} does not match its viewing key"
            ),
            Zip48Error::CosignerNotParticipant => write!(
                f,
                "The ZIP 48 full viewing key does not hold the key of the cosigner at its derivation path"
            ),
            Zip48Error::InvalidStoredCosigner(account) => write!(
                f,
                "The stored cosigner of account {account:?} is not a key of its ZIP 48 descriptor"
            ),
        }
    }
}

#[cfg(feature = "zip-48")]
impl error::Error for Zip48Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Zip48Error::ForeignNetwork(e) => Some(e),
            Zip48Error::ViewingKey(e) => Some(e),
            Zip48Error::UnparsableDescriptor(_, e) => Some(e),
            Zip48Error::DescriptorMismatch(_)
            | Zip48Error::CosignerNotParticipant
            | Zip48Error::InvalidStoredCosigner(_) => None,
        }
    }
}

/// A `zcash_client_backend` error carrying a variant that this crate has no translation for,
/// as reported by [`SqliteClientError::BackendError`].
///
/// Each variant names the operation whose error type is wrapped. The errors are boxed because
/// both are generic over [`SqliteClientError`] itself.
#[derive(Debug)]
#[non_exhaustive]
pub enum BackendError {
    /// An error reported while inserting scanned blocks into the wallet.
    PutBlocks(Box<PutBlocksError<SqliteClientError, commitment_tree::Error>>),
    /// An error reported while rewinding the wallet to a previous chain state.
    Rewind(Box<RewindError<AccountUuid, SqliteClientError>>),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            BackendError::PutBlocks(_) => write!(f, "block insertion"),
            BackendError::Rewind(_) => write!(f, "rewind to a previous chain state"),
        }
    }
}

impl error::Error for SqliteClientError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match &self {
            SqliteClientError::InvalidMemo(e) => Some(e),
            SqliteClientError::DbError(e) => Some(e),
            SqliteClientError::Io(e) => Some(e),
            SqliteClientError::BalanceError(e) => Some(e),
            SqliteClientError::AddressGeneration(e) => Some(e),
            SqliteClientError::UnifiedEncoding(e) => Some(e),
            SqliteClientError::UnsupportedViewingKey(e) => Some(e),
            #[cfg(feature = "orchard")]
            SqliteClientError::HistoricalFrontierInvalid(e) => Some(e),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::FeeRuleError(e) => Some(&**e),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::Zip48Address(e) => Some(e),
            #[cfg(feature = "zip-48")]
            SqliteClientError::Zip48(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(feature = "transparent-inputs")]
impl From<GapAddressesError<SqliteClientError>> for SqliteClientError {
    fn from(err: GapAddressesError<SqliteClientError>) -> Self {
        match err {
            GapAddressesError::Storage(e) => e,
            GapAddressesError::AddressGeneration(e) => SqliteClientError::AddressGeneration(e),
            GapAddressesError::AccountUnknown => SqliteClientError::AccountUnknown,
        }
    }
}

impl fmt::Display for SqliteClientError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self {
            SqliteClientError::CorruptedData(reason) => {
                write!(f, "Data DB is corrupted: {reason}")
            }
            SqliteClientError::DivergedCheckpoints { pool, height } => write!(
                f,
                "Data DB is corrupted: the {pool:?} note commitment tree retains checkpoints both above and below height {height}, but none at that height to truncate to"
            ),
            SqliteClientError::Protobuf(e) => {
                write!(f, "Failed to parse protobuf-encoded record: {e}")
            }
            SqliteClientError::InvalidNote => write!(f, "Invalid note"),
            SqliteClientError::RequestedRewindInvalid {
                safe_rewind_height,
                requested_height,
            } => write!(
                f,
                "A rewind for your wallet may only target height {} or greater; the requested height was {}.",
                safe_rewind_height.map_or("<unavailable>".to_owned(), |h0| format!("{h0}")),
                requested_height
            ),
            SqliteClientError::PruneAboveWalletBirthday {
                requested_height,
                wallet_birthday,
            } => write!(
                f,
                "The scan queue may only be pruned below the wallet birthday {wallet_birthday}; the requested height was {requested_height}."
            ),
            SqliteClientError::DecodingError(e) => write!(f, "{e}"),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::TransparentDerivation(e) => write!(f, "{e:?}"),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::TransparentAddress(e) => write!(f, "{e}"),
            SqliteClientError::TableNotEmpty => write!(f, "Table is not empty"),
            SqliteClientError::DbError(e) => write!(f, "{e}"),
            SqliteClientError::Io(e) => write!(f, "{e}"),
            SqliteClientError::InvalidMemo(e) => write!(f, "{e}"),
            SqliteClientError::BlockConflict(h) => write!(
                f,
                "A block hash conflict occurred at height {}; rewind required.",
                u32::from(*h)
            ),
            SqliteClientError::NonSequentialBlocks => write!(
                f,
                "`put_blocks` requires that the provided block range be sequential"
            ),
            SqliteClientError::AddressGeneration(e) => write!(f, "{e}"),
            SqliteClientError::UnifiedEncoding(e) => write!(f, "{e}"),
            SqliteClientError::UnsupportedViewingKey(e) => write!(f, "{e}"),
            SqliteClientError::UnsupportedViewingKeyItem(t) => write!(
                f,
                "The wallet database cannot store a viewing key with an item of type {t:?}"
            ),
            SqliteClientError::AccountUnknown => write!(
                f,
                "The account with the given ID does not belong to this wallet."
            ),
            SqliteClientError::UnknownZip32Derivation => write!(
                f,
                "ZIP-32 derivation information is not known for this account."
            ),
            SqliteClientError::KeyDerivationError(zip32_index) => write!(
                f,
                "Key derivation failed for ZIP 32 account index {}",
                u32::from(*zip32_index)
            ),
            SqliteClientError::BadAccountData(e) => write!(f, "Failed to add account: {e}"),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::UnsupportedStoredAddressScope(scope) => write!(
                f,
                "The wallet stores an address in key scope {scope:?}, from which the account's viewing key derives no addresses."
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::UnparsableRedeemScript(e) => write!(
                f,
                "The stored redeem script of a standalone P2SH address cannot be parsed: {e:?}"
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::InvalidStoredPublicKeyLength => write!(
                f,
                "The stored public key of a standalone P2PKH address is not 33 bytes long."
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::StandaloneAddressesNotSupported => write!(
                f,
                "The wallet stores a standalone transparent address, which this build cannot read without the `transparent-key-import` feature."
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::Zip48Address(e) => write!(f, "{e}"),
            #[cfg(feature = "zip-48")]
            SqliteClientError::Zip48(e) => write!(f, "{e}"),
            SqliteClientError::Zip32AccountIndexOutOfRange => write!(
                f,
                "ZIP 32 account identifiers must be less than 0x7FFFFFFF."
            ),
            SqliteClientError::AccountBirthdayAfterKeyBirthday {
                account_birthday,
                key_birthday,
            } => write!(
                f,
                "Account birthday {account_birthday} is later than viewing key birthday {key_birthday}."
            ),
            SqliteClientError::AccountCollision(account_uuid) => write!(
                f,
                "An account corresponding to the data provided already exists in the wallet with UUID {account_uuid:?}."
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::AddressNotRecognized(_) => write!(
                f,
                "The address associated with a received txo is not identifiable as belonging to the wallet."
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::TransparentOutputConflict(outpoint) => write!(
                f,
                "Conflicting transparent output data for outpoint {}:{}",
                TxId::from_bytes(*outpoint.hash()),
                outpoint.n()
            ),
            SqliteClientError::CommitmentTree(err) => write!(
                f,
                "An error occurred accessing or updating note commitment tree data: {err}."
            ),
            SqliteClientError::PutBlocksCommitmentTree {
                pool,
                block_range,
                error,
            } => write!(
                f,
                "An error occurred updating the {pool:?} note commitment tree while adding blocks in the range {}..{}: {error}.",
                u32::from(block_range.start),
                u32::from(block_range.end),
            ),
            SqliteClientError::TruncateCommitmentTree {
                pool,
                height,
                error,
            } => write!(
                f,
                "An error occurred updating the {pool:?} note commitment tree while truncating the wallet to height {}: {error}.",
                u32::from(*height),
            ),
            #[cfg(feature = "orchard")]
            SqliteClientError::HistoricalFrontierInvalid(err) => write!(
                f,
                "The frontier supplied to historical witness generation is inconsistent with the wallet's shard data: {err}"
            ),
            #[cfg(feature = "orchard")]
            SqliteClientError::HistoricalWitnessUnavailable { position, height } => write!(
                f,
                "No witness is available for position {} at height {height} (the wallet may need to sync through this height).",
                u64::from(*position),
            ),
            SqliteClientError::CacheMiss(height) => write!(
                f,
                "Requested height {height} does not exist in the block cache."
            ),
            SqliteClientError::ChainHeightUnknown => {
                write!(f, "Chain height unknown; please call `update_chain_tip`")
            }
            SqliteClientError::UnsupportedPoolType(t) => {
                write!(f, "Pool type is not currently supported: {t}")
            }
            SqliteClientError::BalanceError(e) => write!(f, "Balance error: {e}"),
            SqliteClientError::NoteFilterInvalid(s) => {
                write!(f, "Could not evaluate filter query: {s:?}")
            }
            #[cfg(feature = "zip-48")]
            SqliteClientError::MultipleChangeAddresses => write!(
                f,
                "More than one of the given addresses is an internal address of the account."
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::ReachedGapLimit(key_scope, bad_index) => write!(
                f,
                "The proposal cannot be constructed until a payment to a previously reserved {} address is settled \
                 (has {SETTLEMENT_DEPTH} confirmations). The address at index {bad_index} could not be safely reserved.",
                match *key_scope {
                    TransparentKeyScope::EXTERNAL => "external transparent",
                    TransparentKeyScope::INTERNAL => "transparent change",
                    TransparentKeyScope::EPHEMERAL => "ephemeral transparent",
                    _ => panic!("Unsupported transparent key scope."),
                }
            ),
            SqliteClientError::DiversifierIndexReuse(i, _) => {
                write!(
                    f,
                    "An address has already been exposed for diversifier index {}",
                    u128::from(*i)
                )
            }
            SqliteClientError::AddressReuse(address_str, txids) => {
                write!(
                    f,
                    "The address {address_str} previously used in txid(s) {txids:?} would be reused."
                )
            }
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::Scheduling(err) => {
                write!(f, "The wallet was unable to schedule an event: {err}")
            }
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::NotificationMismatch { expected, actual } => {
                write!(
                    f,
                    "The client performed an address check over a block range that did not match the requested range; expected as_of_height: {expected}, actual as_of_height: {actual}"
                )
            }
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::PqHistoryFilterMismatch => write!(
                f,
                "The client notified a history check of a post-quantum receiver with filters other than mined transactions and all outputs"
            ),
            SqliteClientError::IneligibleNotes => {
                write!(
                    f,
                    "Query found notes that are considered ineligible in its context"
                )
            }
            #[cfg(feature = "transparent-key-import")]
            SqliteClientError::StandaloneImportConflict(uuid) => {
                write!(
                    f,
                    "The given standalone transparent address is already managed by account {uuid}"
                )
            }
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::FeeRuleError(e) => write!(f, "Fee rule error: {e}"),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::PqReceiverGap {
                provisioned_end,
                start,
            } => write!(
                f,
                "Post-quantum P2SH receivers starting at key index {} were given, but the wallet \
                 stores no receiver at key index {}",
                start.to_u32(),
                provisioned_end.to_u32()
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::PqReceiverMismatch(index) => write!(
                f,
                "The post-quantum P2SH receiver given for key index {} differs from the stored one",
                index.to_u32()
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::PqSpendingKeyMismatch(index) => write!(
                f,
                "The post-quantum public key does not match a stored receiver at index {}",
                index.to_u32()
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::PqSpendingKeyModeMismatch(index) => write!(
                f,
                "The post-quantum public key at index {} uses a different mode than the account",
                index.to_u32()
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::PqReceiverConflict(index) => write!(
                f,
                "The post-quantum P2SH receiver given for key index {} is already stored at \
                 another key index or for another account",
                index.to_u32()
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::PqReceiversNotProvisioned(indices) => write!(
                f,
                "The wallet stores no post-quantum P2SH receiver at key indices {} through {} of \
                 the issue window; the application must obtain them from the account's signer",
                indices.start().to_u32(),
                indices.end().to_u32()
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::PqWindowFull(indices) => write!(
                f,
                "Every post-quantum P2SH receiver of the issue window, key indices {} through \
                 {}, has been issued. A new receiver can be issued once a payment to an issued \
                 receiver is settled (has {SETTLEMENT_DEPTH} confirmations).",
                indices.start().to_u32(),
                indices.end().to_u32()
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::ThresholdPolicyNetworkMismatch { expected, actual } => write!(
                f,
                "The policy is for the network {actual:?}, whose coin type is not the coin type \
                 of the network {expected:?} of the wallet"
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::ThresholdPolicyWithoutAddress => write!(
                f,
                "The policy has no address: at each child, one or more cosigners have \
                 contributed no key"
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::ThresholdPolicyNotAnExtension(account_uuid) => write!(
                f,
                "The policy does not extend the policy that account {account_uuid:?} stores"
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::NotAThresholdPolicyAccount(account_uuid) => write!(
                f,
                "Account {account_uuid:?} is not a policy account: the wallet stores no policy \
                 for it"
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::ReceiversOfThresholdPolicyAccount(account_uuid) => write!(
                f,
                "Account {account_uuid:?} is a policy account: the wallet stores only the \
                 receivers of its policy for it"
            ),
            #[cfg(feature = "transparent-inputs")]
            SqliteClientError::ThresholdPolicyAddressIssuance(account_uuid) => write!(
                f,
                "Account {account_uuid:?} is a policy account: the wallet does not issue \
                 addresses for it"
            ),
            SqliteClientError::BackendError(e) => write!(
                f,
                "The zcash_client_backend error reported for {e} is not one this version of \
                 zcash_client_sqlite recognizes; this crate must be updated to handle it."
            ),
        }
    }
}

impl From<rusqlite::Error> for SqliteClientError {
    fn from(e: rusqlite::Error) -> Self {
        SqliteClientError::DbError(e)
    }
}

impl From<std::io::Error> for SqliteClientError {
    fn from(e: std::io::Error) -> Self {
        SqliteClientError::Io(e)
    }
}
impl From<ParseError> for SqliteClientError {
    fn from(e: ParseError) -> Self {
        SqliteClientError::DecodingError(e)
    }
}

impl From<prost::DecodeError> for SqliteClientError {
    fn from(e: prost::DecodeError) -> Self {
        SqliteClientError::Protobuf(e)
    }
}

#[cfg(feature = "transparent-inputs")]
impl From<bip32::Error> for SqliteClientError {
    fn from(e: bip32::Error) -> Self {
        SqliteClientError::TransparentDerivation(e)
    }
}

#[cfg(feature = "transparent-inputs")]
impl From<TransparentCodecError> for SqliteClientError {
    fn from(e: TransparentCodecError) -> Self {
        SqliteClientError::TransparentAddress(e)
    }
}

impl From<zcash_protocol::memo::Error> for SqliteClientError {
    fn from(e: zcash_protocol::memo::Error) -> Self {
        SqliteClientError::InvalidMemo(e)
    }
}

impl From<ShardTreeError<commitment_tree::Error>> for SqliteClientError {
    fn from(e: ShardTreeError<commitment_tree::Error>) -> Self {
        SqliteClientError::CommitmentTree(e)
    }
}

impl From<BalanceError> for SqliteClientError {
    fn from(e: BalanceError) -> Self {
        SqliteClientError::BalanceError(e)
    }
}

impl From<UnifiedEncodingError> for SqliteClientError {
    fn from(e: UnifiedEncodingError) -> Self {
        SqliteClientError::UnifiedEncoding(e)
    }
}

impl From<AddressGenerationError> for SqliteClientError {
    fn from(e: AddressGenerationError) -> Self {
        SqliteClientError::AddressGeneration(e)
    }
}

/// `zip317::FeeError` does not implement `std::error::Error`, so we wrap it in order to box
/// it as the payload of [`SqliteClientError::FeeRuleError`].
#[cfg(feature = "transparent-inputs")]
#[derive(Debug)]
struct FeeErrorWrapper(zcash_primitives::transaction::fees::zip317::FeeError);

#[cfg(feature = "transparent-inputs")]
impl fmt::Display for FeeErrorWrapper {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

#[cfg(feature = "transparent-inputs")]
impl error::Error for FeeErrorWrapper {}

#[cfg(feature = "transparent-inputs")]
impl From<zcash_primitives::transaction::fees::zip317::FeeError> for SqliteClientError {
    fn from(e: zcash_primitives::transaction::fees::zip317::FeeError) -> Self {
        SqliteClientError::FeeRuleError(Box::new(FeeErrorWrapper(e)))
    }
}

#[cfg(feature = "transparent-inputs")]
impl From<SchedulingError> for SqliteClientError {
    fn from(value: SchedulingError) -> Self {
        SqliteClientError::Scheduling(value)
    }
}

impl From<PutBlocksError<SqliteClientError, commitment_tree::Error>> for SqliteClientError {
    fn from(value: PutBlocksError<SqliteClientError, commitment_tree::Error>) -> Self {
        match value {
            ll::wallet::PutBlocksError::NonSequentialBlocks { .. } => {
                SqliteClientError::NonSequentialBlocks
            }
            ll::wallet::PutBlocksError::Storage(e) => e,
            ll::wallet::PutBlocksError::ShardTree(e) => SqliteClientError::from(e),
            ll::wallet::PutBlocksError::ShardTreeForBlockRange {
                pool,
                block_range,
                error,
            } => SqliteClientError::PutBlocksCommitmentTree {
                pool,
                block_range,
                error,
            },
            #[cfg(feature = "transparent-inputs")]
            ll::wallet::PutBlocksError::GapAddresses(e) => SqliteClientError::from(e),
            // `WalletWrite::put_blocks` reports `Continuity` through its own error type, so that
            // variant reaches this conversion only from other callers. `PutBlocksError` is
            // `#[non_exhaustive]`, so a variant that a future `zcash_client_backend` release adds
            // also reaches this arm. Both are reported unclassified rather than lost.
            other => SqliteClientError::BackendError(BackendError::PutBlocks(Box::new(other))),
        }
    }
}

impl ErrUnsupportedPool for SqliteClientError {
    fn unsupported_pool_type(pool_type: PoolType) -> Self {
        SqliteClientError::UnsupportedPoolType(pool_type)
    }
}

/// A local LockError type for which we can write a From<rusqlite::Error> impl.
pub(crate) enum LockError {
    /// Wrapper for storage errors.
    Storage(rusqlite::Error),
    /// The wrapped output reference was not found, or the output it refers to was already locked.
    LockFailure(OutputRef),
}

impl From<rusqlite::Error> for LockError {
    fn from(value: rusqlite::Error) -> Self {
        LockError::Storage(value)
    }
}

impl From<LockError> for zcash_client_backend::data_api::error::LockError<SqliteClientError> {
    fn from(value: LockError) -> Self {
        match value {
            LockError::Storage(error) => zcash_client_backend::data_api::error::LockError::Storage(
                SqliteClientError::from(error),
            ),
            LockError::LockFailure(output) => {
                zcash_client_backend::data_api::error::LockError::LockFailure(output)
            }
        }
    }
}

/// Carries the outcome of `WalletWrite::put_blocks` through `WalletDb::transactionally`, which
/// also needs somewhere to report the transaction's own failure to begin or commit.
pub(crate) enum PutBlocksTransactionError {
    /// The batch was rejected or could not be persisted.
    Batch(WalletPutBlocksError<SqliteClientError>),
    /// The enclosing transaction could not be begun or committed.
    Transaction(rusqlite::Error),
}

impl From<rusqlite::Error> for PutBlocksTransactionError {
    fn from(e: rusqlite::Error) -> Self {
        PutBlocksTransactionError::Transaction(e)
    }
}

impl PutBlocksTransactionError {
    /// Folds a transaction failure into the batch error's wallet-error case.
    pub(crate) fn into_put_blocks_error(self) -> WalletPutBlocksError<SqliteClientError> {
        match self {
            PutBlocksTransactionError::Batch(e) => e,
            PutBlocksTransactionError::Transaction(e) => {
                WalletPutBlocksError::Wallet(SqliteClientError::from(e))
            }
        }
    }
}
