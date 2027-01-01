//! Structs for building transactions.
//!
//! PCZT construction, including [`DeferredPcztBuilder`], does not require
//! `circuits`; `Builder::build` requires it.

use core::{cmp::Ordering, convert::Infallible, fmt};

use corez::io;
use incrementalmerkletree::Position;
use rand_core::{CryptoRng, Rng};

use ::sapling::{
    Note, PaymentAddress,
    builder::{Padding, SaplingMetadata},
};
use ::transparent::{
    address::TransparentAddress,
    builder::TransparentBuilder,
    bundle::{TxOut, pq},
};
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight, BranchId, Parameters, PoolClosure, PoolClosures},
    memo::MemoBytes,
    value::{BalanceError, ZatBalance, Zatoshis},
    zip218::ShieldedCounts,
};
use zcash_script::{op, opcode::PushValue, script};

use crate::transaction::{
    EffectsOnly, Transaction, TransactionData, TxVersion, check_v7_orchard_pool_balance, coinbase,
    components::orchard::bundle_version_for_branch,
    fees::{
        FeeRule,
        transparent::{InputView, OutputView},
    },
    zip248::{self, BundleType},
};

#[cfg(feature = "std")]
use std::sync::mpsc::Sender;

#[cfg(feature = "circuits")]
use {
    crate::transaction::{
        Authorization, Coinbase, Unauthorized,
        sighash::{PrecomputedSighashData, SignableInput, V7SighashData, V7SignatureContext},
    },
    ::sapling::prover::{OutputProver, SpendProver},
    ::transparent::{
        builder::{PqSigner, PqSigningOutcome, PqSigningRequest, TransparentSigningSet},
        bundle::{Bundle as TransactionTransparentBundle, pq::bonsai},
        sighash::{SighashType, SignableTransparentInput, TransparentAuthorizingContext},
    },
    alloc::vec::Vec,
};

#[cfg(feature = "transparent-inputs")]
use ::transparent::builder::{PqInputInfo, TransparentInputInfo};

use self::{
    forms::coinbase_shielded_counts,
    sides::{SideCounts, check_transaction_sides},
};
use super::components::sapling::zip212_enforcement;
use super::sighash::SighashError;

mod forms;
mod sides;

pub use self::forms::{
    ActionBundleForm, ActionOutputs, BundleContents, BundleForms, ShieldedContents,
    UnsatisfiableForm,
};

pub use zcash_protocol::zip315::{
    BLOSSOM_DEFAULT_TX_EXPIRY_DELTA, NU7_DEFAULT_TX_EXPIRY_DELTA,
    OVERWINTER_DEFAULT_TX_EXPIRY_DELTA, default_tx_expiry_delta,
};

/// The maximum length, in bytes, of the data in a transparent null-data (`OP_RETURN`)
/// output that nodes relay.
const MAX_OP_RETURN_RELAY_BYTES: usize = 80;

/// Errors that can occur during fee calculation.
#[derive(Debug)]
pub enum FeeError<FE> {
    FeeRule(FE),
    Bundle(&'static str),
}

impl<FE: fmt::Display> fmt::Display for FeeError<FE> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            FeeError::FeeRule(e) => write!(f, "An error occurred in fee calculation: {e}"),
            FeeError::Bundle(b) => write!(f, "Bundle structure invalid in fee calculation: {b}"),
        }
    }
}

impl<FE> From<UnsatisfiableForm> for FeeError<FE> {
    fn from(e: UnsatisfiableForm) -> Self {
        FeeError::Bundle(e.reason())
    }
}

/// Errors that can occur during transaction construction.
///
/// `FE` is the error type of the fee rule. `SE` is the error type of the PQ signer
/// passed to [`Builder::build`]; operations that sign no PQ input use [`Infallible`].
///
/// Match with a fallback arm to handle additional errors:
///
/// ```
/// use zcash_primitives::transaction::builder::Error;
///
/// fn describe<FE>(error: &Error<FE>) -> &'static str {
///     match error {
///         Error::InsufficientFunds(_) => "Additional inputs are required",
///         _ => "Transaction construction failed",
///     }
/// }
/// ```
#[cfg_attr(
    not(feature = "circuits"),
    doc = "",
    doc = "[`Builder::build`]: Builder"
)]
#[derive(Debug)]
#[non_exhaustive]
pub enum Error<FE, SE = Infallible> {
    /// Insufficient funds were provided to the transaction builder; the given
    /// additional amount is required in order to construct the transaction.
    InsufficientFunds(ZatBalance),
    /// PCZT does not preserve a nonzero ZIP 233 amount.
    Zip233UnsupportedByPczt,
    /// The transaction has inputs in excess of outputs and fees; the user must
    /// add a change output.
    ChangeRequired(ZatBalance),
    /// An error occurred in computing the fees for a transaction.
    Fee(FeeError<FE>),
    /// The transaction could not be serialized.
    Transaction(io::Error),
    /// Transaction digest precomputation failed.
    Digest(zip248::V7DigestError),
    /// The transaction could not be signed.
    Sighash(SighashError),
    /// A V7 bundle has more signatures than its indices can address.
    TooManySignatureIndices {
        /// The bundle with too many indexed signatures.
        bundle_type: zip248::BundleType,
        /// The number of indexed signatures.
        count: usize,
    },
    /// A V7 transparent bundle has more PQ inputs than the PQ signature indices can
    /// address.
    TooManyPqSignatureIndices {
        /// The number of PQ inputs.
        count: usize,
    },
    /// An overflow or underflow occurred when computing value balances
    Balance(BalanceError),
    /// An error occurred in constructing the transparent parts of a transaction.
    TransparentBuild(transparent::builder::Error),
    /// The data for a transparent null-data output is longer than the maximum length
    /// that is relayed.
    NullDataTooLong {
        /// The length of the data provided.
        actual: usize,
        /// The maximum length.
        limit: usize,
    },
    /// An error occurred in constructing the Sapling parts of a transaction.
    SaplingBuild(sapling::builder::Error),
    /// An error occurred in constructing the Orchard parts of a transaction.
    OrchardBuild(orchard::builder::BuildError),
    /// An error occurred in constructing the Ironwood parts of a transaction.
    IronwoodBuild(orchard::builder::BuildError),
    /// The transparent PCZT effects could not be extracted for V7 validation.
    TransparentPczt(transparent::pczt::TxExtractorError),
    /// The Sapling PCZT effects could not be extracted for V7 validation.
    SaplingPczt(sapling::pczt::TxExtractorError),
    /// The Orchard PCZT effects could not be extracted for V7 validation.
    OrchardPczt(orchard::pczt::TxExtractorError),
    /// The Ironwood PCZT effects could not be extracted for V7 validation.
    IronwoodPczt(orchard::pczt::TxExtractorError),
    /// The V7 PCZT effects do not balance with the supplied fee.
    PcztBalance(super::TransactionBalanceError),
    /// An error occurred in adding an Orchard Spend to a transaction.
    OrchardSpend(orchard::builder::SpendError),
    /// An error occurred in adding an Orchard Output to a transaction.
    OrchardRecipient(orchard::builder::OutputError),
    /// An error occurred in adding an Ironwood Spend to a transaction.
    IronwoodSpend(orchard::builder::SpendError),
    /// An Ironwood spend note used an unsupported note plaintext version.
    IronwoodSpendUnsupportedNoteVersion(orchard::NoteVersion),
    /// An error occurred in adding an Ironwood Output to a transaction.
    IronwoodRecipient(orchard::builder::OutputError),
    /// The builder was constructed without support for the Sapling pool, but a Sapling
    /// spend or output was added. Coinbase configurations have no Sapling support from
    /// NU8 activation onward.
    SaplingBuilderNotAvailable,
    /// The Sapling outputs are worth more than the Sapling spends, which would add value
    /// to the Sapling pool. [ZIP 219] forbids this from NU8 activation onward.
    ///
    /// [ZIP 219]: https://zips.z.cash/zip-0219
    SaplingPoolDeposit {
        /// The Sapling value balance (spends minus outputs), which is negative.
        value_balance: ZatBalance,
    },
    /// The Orchard change outputs are worth more than the Orchard spends, which would add value to
    /// the Orchard pool in a transaction of a version before V7. The consensus rules forbid this from
    /// NU6.3 activation onward. A builder returns [`Error::V7Consensus`] for a V7 transaction that
    /// breaks the rule.
    OrchardPoolDeposit {
        /// The Orchard value balance (spends minus outputs), which is negative.
        value_balance: ZatBalance,
    },
    /// The builder has no support for the Orchard pool, but an Orchard spend or output was added,
    /// or the form that the caller stated for the Orchard bundle requires the bundle. This is so
    /// for a target height before NU5 activation, without an Orchard anchor, for a
    /// [`BuildConfig::Coinbase`] configuration from NU6.3 activation onward, and for a
    /// [`BuildConfig::V7Coinbase`] configuration. If the caller stated the forms of the bundles,
    /// this is also so at the heights before NU6.2 activation at which the consensus rules disable
    /// the Orchard pool (see [`PoolClosures::at_height`]).
    OrchardBuilderNotAvailable,
    /// The builder has no support for the Ironwood pool, but an Ironwood spend or output was added,
    /// or the form that the caller stated for the Ironwood bundle requires the bundle. This is so
    /// for a target height before NU6.3 activation, and without an Ironwood anchor.
    IronwoodBuilderNotAvailable,
    /// The transaction has no transparent input, no Sapling Spend description, and no Orchard or
    /// Ironwood Action whose `enableSpends` flag is 1. For a transaction of a version before V7
    /// without JoinSplit descriptions, the consensus rules
    /// ([§ 7.1.2 Transaction Consensus Rules]) require such an input. The error holds the version
    /// of the transaction.
    ///
    /// Only a builder whose caller stated the forms of the bundles returns this error. A builder
    /// returns [`Error::V7Consensus`] for a V7 transaction without an input.
    ///
    /// [§ 7.1.2 Transaction Consensus Rules]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
    NoInputs(TxVersion),
    /// The transaction has no transparent output, no Sapling Output description, and no Orchard or
    /// Ironwood Action whose `enableOutputs` flag is 1. For a transaction of a version before V7
    /// without JoinSplit descriptions, the consensus rules
    /// ([§ 7.1.2 Transaction Consensus Rules]) require such an output. The error holds the version
    /// of the transaction.
    ///
    /// Only a builder whose caller stated the forms of the bundles returns this error. A builder
    /// returns [`Error::V7Consensus`] for a V7 transaction that has neither such an output nor a
    /// positive ZIP 233 amount, which the rule of V7 accepts in the place of an output.
    ///
    /// [§ 7.1.2 Transaction Consensus Rules]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
    NoOutputs(TxVersion),
    /// Anchors can be deferred to proving time only under a transaction version whose
    /// txid and sighash exclude shielded anchors (V6, NU6.3 onward); this version commits
    /// its signatures to the anchors, so they must be supplied at build time (use
    /// [`Builder`]).
    AnchorDeferralUnsupported(TxVersion),
    /// The witness of a Sapling spend can be deferred to proving time only in a V7 transaction. The
    /// PCZT format of an earlier version records the position of the spent note only in its witness,
    /// and a signer needs the position to check the nullifier ([ZIP 374]).
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    SaplingWitnessDeferralUnsupported(TxVersion),
    /// An error occurred in constructing a coinbase transaction.
    Coinbase(coinbase::Error),
    /// A coinbase transaction's expiry height does not match its target block height.
    CoinbaseExpiryHeightMismatch {
        target_height: BlockHeight,
        expiry_height: BlockHeight,
    },
    /// A V7 transaction's expiry height exceeds 499,999,999.
    InvalidExpiryHeight {
        /// The configured expiry height.
        expiry_height: BlockHeight,
    },
    /// The height-based lock time equals or exceeds the nonzero expiry height.
    EmptyMiningWindow {
        /// The transaction can be mined only after this height.
        lock_height: BlockHeight,
        /// The last height at which the transaction has not expired.
        expiry_height: BlockHeight,
    },
    /// A nonzero lock time was configured, but the transaction has no eligible
    /// transparent input whose non-final sequence number would make the lock time
    /// take effect.
    LockTimeWithoutEligibleInput {
        /// The configured lock time.
        lock_time: u32,
    },
    /// A v7 coinbase bundle's height differs from the target block height.
    CoinbaseBlockHeightMismatch {
        /// The builder's target height.
        target_height: BlockHeight,
        /// The height encoded in the bundle.
        block_height: BlockHeight,
    },
    /// A constructed v7 transaction violates a transaction-local consensus rule.
    V7Consensus(super::V7ConsensusError),
    /// Coinbase construction is not supported by the PCZT builder.
    CoinbaseUnsupportedByPczt,
    /// The proposed transaction version or the consensus branch id for the target height does not
    /// support a feature required by the transaction under construction, or the proposed
    /// transaction version is not supported on the given consensus branch.
    TargetIncompatible(BranchId, TxVersion, Option<PoolType>),
    /// The PQ signer holds the key for a PQ input but failed to sign it.
    PqSigner(SE),
}

impl<FE: fmt::Display, SE: fmt::Display> fmt::Display for Error<FE, SE> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::InsufficientFunds(amount) => write!(
                f,
                "Insufficient funds for transaction construction; need an additional {amount:?} zatoshis"
            ),
            Error::Zip233UnsupportedByPczt => {
                write!(f, "PCZT does not support a nonzero ZIP 233 amount")
            }
            Error::ChangeRequired(amount) => write!(
                f,
                "The transaction requires an additional change output of {amount:?} zatoshis"
            ),
            Error::Balance(e) => write!(f, "Invalid amount {e:?}"),
            Error::TransparentPczt(e) => write!(f, "Invalid transparent PCZT effects: {e:?}"),
            Error::SaplingPczt(e) => write!(f, "Invalid Sapling PCZT effects: {e}"),
            Error::OrchardPczt(e) => write!(f, "Invalid Orchard PCZT effects: {e}"),
            Error::IronwoodPczt(e) => write!(f, "Invalid Ironwood PCZT effects: {e}"),
            Error::PcztBalance(e) => write!(f, "Invalid PCZT balance: {e}"),
            Error::Fee(e) => write!(f, "An error occurred in fee calculation: {e}"),
            Error::Transaction(err) => write!(f, "Could not serialize transaction: {err}"),
            Error::Digest(err) => write!(f, "Could not compute transaction digests: {err}"),
            Error::Sighash(err) => write!(f, "Could not compute signature hash: {err}"),
            Error::TooManySignatureIndices { bundle_type, count } => write!(
                f,
                "{bundle_type:?} has too many V7 signature indices ({count})"
            ),
            Error::TooManyPqSignatureIndices { count } => write!(
                f,
                "The transparent bundle has too many V7 PQ signature indices ({count})"
            ),
            Error::TransparentBuild(err) => err.fmt(f),
            Error::NullDataTooLong { actual, limit } => write!(
                f,
                "Provided null data is longer than the maximum supported length (actual: {actual}, limit: {limit})"
            ),
            Error::SaplingBuild(err) => err.fmt(f),
            Error::OrchardBuild(err) => write!(f, "{err:?}"),
            Error::IronwoodBuild(err) => write!(f, "{err:?}"),
            Error::OrchardSpend(err) => write!(f, "Could not add Orchard spend: {err}"),
            Error::OrchardRecipient(err) => write!(f, "Could not add Orchard recipient: {err}"),
            Error::IronwoodSpend(err) => write!(f, "Could not add Ironwood spend: {err}"),
            Error::IronwoodSpendUnsupportedNoteVersion(version) => write!(
                f,
                "Could not add Ironwood spend: note version {version:?} is unsupported"
            ),
            Error::IronwoodRecipient(err) => {
                write!(f, "Could not add Ironwood recipient: {err}")
            }
            Error::SaplingBuilderNotAvailable => write!(
                f,
                "Cannot add Sapling spends or outputs without a Sapling anchor, or to a coinbase transaction from NU8 activation"
            ),
            Error::SaplingPoolDeposit { value_balance } => write!(
                f,
                "Sapling value balance {} would add value to the Sapling pool, which is forbidden from NU8 activation",
                i64::from(*value_balance)
            ),
            Error::OrchardPoolDeposit { value_balance } => write!(
                f,
                "Orchard value balance {} would add value to the Orchard pool, which is forbidden from NU6.3 activation",
                i64::from(*value_balance)
            ),
            Error::OrchardBuilderNotAvailable => write!(
                f,
                "Cannot create an Orchard bundle without an Orchard anchor, in a coinbase transaction from NU6.3 activation, or before NU5 activation"
            ),
            Error::IronwoodBuilderNotAvailable => write!(
                f,
                "Cannot create an Ironwood bundle without an Ironwood anchor, or before NU6.3 activation"
            ),
            Error::NoInputs(version) => write!(
                f,
                "A transaction of version {version:?} must have an input, but this transaction has none"
            ),
            Error::NoOutputs(version) => write!(
                f,
                "A transaction of version {version:?} must have an output, but this transaction has none"
            ),
            Error::AnchorDeferralUnsupported(version) => write!(
                f,
                "Transaction version {version:?} commits its signatures to shielded anchors, so anchors cannot be deferred to proving time"
            ),
            Error::SaplingWitnessDeferralUnsupported(version) => write!(
                f,
                "The PCZT format for transaction version {version:?} requires the witness of each Sapling spend at build time"
            ),
            Error::Coinbase(err) => write!(
                f,
                "An error occurred in constructing a coinbase transaction: {err}"
            ),
            Error::CoinbaseExpiryHeightMismatch {
                target_height,
                expiry_height,
            } => write!(
                f,
                "Coinbase transaction expiry height {expiry_height} does not match target block height {target_height}"
            ),
            Error::InvalidExpiryHeight { expiry_height } => write!(
                f,
                "Transaction expiry height {expiry_height} exceeds the ZIP 248 maximum"
            ),
            Error::EmptyMiningWindow {
                lock_height,
                expiry_height,
            } => write!(
                f,
                "Lock height {lock_height} must be below expiry height {expiry_height}"
            ),
            Error::LockTimeWithoutEligibleInput { lock_time } => write!(
                f,
                "Lock time {lock_time} requires at least one transparent input in a non-coinbase transaction"
            ),
            Error::CoinbaseBlockHeightMismatch {
                target_height,
                block_height,
            } => write!(
                f,
                "Coinbase bundle height {block_height} does not match target height {target_height}"
            ),
            Error::V7Consensus(err) => write!(f, "Invalid v7 transaction: {err}"),
            Error::CoinbaseUnsupportedByPczt => {
                f.write_str("PCZT construction does not support coinbase transactions")
            }
            Error::TargetIncompatible(branch_id, version, pool_type) => match pool_type {
                None => write!(
                    f,
                    "Proposed transaction version {version:?} is not valid for consensus branch {branch_id:?}"
                ),
                Some(t) => write!(
                    f,
                    "{t} is not supported for proposed transaction version {version:?} or consensus branch {branch_id:?}"
                ),
            },
            Error::PqSigner(err) => write!(f, "The PQ signer failed to sign a PQ input: {err}"),
        }
    }
}

#[cfg(feature = "std")]
impl<FE: fmt::Debug + fmt::Display, SE: fmt::Debug + fmt::Display> std::error::Error
    for Error<FE, SE>
{
}

impl<FE, SE> From<BalanceError> for Error<FE, SE> {
    fn from(e: BalanceError) -> Self {
        Error::Balance(e)
    }
}

impl<FE, SE> From<Infallible> for Error<FE, SE> {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

impl<FE, SE> From<transparent::builder::Error> for Error<FE, SE> {
    fn from(err: transparent::builder::Error) -> Self {
        Error::TransparentBuild(err)
    }
}

impl<FE, SE> From<FeeError<FE>> for Error<FE, SE> {
    fn from(e: FeeError<FE>) -> Self {
        Error::Fee(e)
    }
}

impl<FE, SE> From<sapling::builder::Error> for Error<FE, SE> {
    fn from(e: sapling::builder::Error) -> Self {
        Error::SaplingBuild(e)
    }
}

impl<FE, SE> From<orchard::builder::SpendError> for Error<FE, SE> {
    fn from(e: orchard::builder::SpendError) -> Self {
        Error::OrchardSpend(e)
    }
}

impl<FE, SE> From<coinbase::Error> for Error<FE, SE> {
    fn from(e: coinbase::Error) -> Self {
        Error::Coinbase(e)
    }
}

/// Reports on the progress made by the builder towards building a transaction.
pub struct Progress {
    /// The number of steps completed.
    cur: u32,
    /// The expected total number of steps (as of this progress update), if known.
    end: Option<u32>,
}

impl From<(u32, u32)> for Progress {
    fn from((cur, end): (u32, u32)) -> Self {
        Self {
            cur,
            end: Some(end),
        }
    }
}

impl Progress {
    /// Returns the number of steps completed so far while building the transaction.
    ///
    /// Note that each step may not be of the same complexity/duration.
    pub fn cur(&self) -> u32 {
        self.cur
    }

    /// Returns the total expected number of steps before this transaction will be ready,
    /// or `None` if the end is unknown as of this progress update.
    ///
    /// Note that each step may not be of the same complexity/duration.
    pub fn end(&self) -> Option<u32> {
        self.end
    }
}

/// The padding policy for a transactional Orchard-family (Orchard or Ironwood) bundle.
///
/// This selects only the parameters that vary between transactional bundles: whether a
/// bundle is produced even when empty, and the minimum action count it is padded to. It
/// deliberately cannot express an [`orchard::builder::BundleType::Coinbase`] bundle:
/// coinbase construction is a property of the whole transaction, selected by
/// [`BuildConfig::Coinbase`], never of an individual pool. Storing padding here rather
/// than a full `BundleType` keeps the per-pool coinbase state unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundlePadding {
    /// Produce a bundle even when no spends or outputs have been added; the resulting
    /// bundle then consists entirely of dummy actions.
    pub bundle_required: bool,
    /// The minimum number of actions to pad the bundle to. `None` uses the orchard
    /// builder's default 2-action minimum; `Some(1)` leaves the bundle unpadded, so its
    /// action count reveals the transaction shape (acceptable when that shape is already
    /// public, e.g. pool migrations).
    pub pad_to_minimum: Option<u8>,
}

impl BundlePadding {
    /// The default padding, matching [`orchard::builder::BundleType::DEFAULT`]: an empty
    /// bundle is not produced, and a non-empty bundle is padded to the default minimum.
    pub const DEFAULT: BundlePadding = BundlePadding {
        bundle_required: false,
        pad_to_minimum: None,
    };

    /// Unpadded transactional padding, matching [`orchard::builder::BundleType::UNPADDED`]:
    /// the bundle is padded only to the one-action consensus minimum, so it contains
    /// exactly the requested actions.
    pub const UNPADDED: BundlePadding = BundlePadding {
        bundle_required: false,
        pad_to_minimum: Some(1),
    };

    /// Returns the orchard [`BundleType`](orchard::builder::BundleType) selecting this
    /// padding. The result is always a `Transactional` bundle type.
    pub fn bundle_type(self) -> orchard::builder::BundleType {
        orchard::builder::BundleType::Transactional {
            bundle_required: self.bundle_required,
            pad_to_minimum: self.pad_to_minimum,
        }
    }
}

/// The coinbase bundle and gross fees collected from the other transactions in a block.
///
/// The caller supplies the block subsidy, per-lockbox deposits, miner data, and signals in
/// `bundle`. The builder derives the coinbase and fee value pool deltas and requires
/// the outputs to exhaust the subsidy less the total deposits, plus fees less the ZIP 235
/// contribution. The caller must verify these inputs against the block, issuance schedule,
/// and funding streams, including missing expected nonzero deposits.
#[derive(Clone, Debug)]
pub struct V7CoinbaseConfig {
    bundle: zip248::CoinbaseBundle,
    transaction_fees: Zatoshis,
}

impl V7CoinbaseConfig {
    /// Supplies a validated coinbase bundle and the block's gross transaction fees.
    pub fn new(bundle: zip248::CoinbaseBundle, transaction_fees: Zatoshis) -> Self {
        Self {
            bundle,
            transaction_fees,
        }
    }

    /// Returns the coinbase bundle.
    pub fn bundle(&self) -> &zip248::CoinbaseBundle {
        &self.bundle
    }

    /// Returns the gross fees collected from the other transactions in the block.
    pub fn transaction_fees(&self) -> Zatoshis {
        self.transaction_fees
    }
}

/// Rules for how the builder should be configured for each shielded pool or coinbase tx.
#[derive(Clone)]
pub enum BuildConfig {
    Standard {
        sapling_anchor: Option<sapling::Anchor>,
        orchard_anchor: Option<orchard::Anchor>,
        ironwood_anchor: Option<orchard::Anchor>,
        orchard_padding: BundlePadding,
        ironwood_padding: BundlePadding,
    },
    /// Builds a pre-v7 coinbase transaction with a transparent coinbase input.
    ///
    /// Sapling outputs are available only before NU8 activation, and Orchard outputs
    /// only before NU6.3 activation.
    Coinbase { miner_data: Option<PushValue> },
    /// Builds a v7 coinbase transaction without a transparent coinbase input.
    ///
    /// Selects `TxVersion::V7`. The bundle height must equal the builder's target
    /// height, and all available value must be paid through transparent or Ironwood
    /// outputs.
    V7Coinbase(V7CoinbaseConfig),
}

impl BuildConfig {
    /// Returns the Sapling bundle type and anchor for this configuration, for a
    /// transaction targeting the block at `target_height` on the network `params`.
    ///
    /// Returns `None` when this configuration cannot build a Sapling bundle: a
    /// [`BuildConfig::Standard`] configuration without a Sapling anchor, a
    /// [`BuildConfig::V7Coinbase`] configuration, or a [`BuildConfig::Coinbase`]
    /// configuration at or after NU8 activation, from which [ZIP 219] forbids Sapling
    /// outputs in coinbase transactions.
    ///
    /// [ZIP 219]: https://zips.z.cash/zip-0219
    pub fn sapling_builder_config<P: consensus::Parameters>(
        &self,
        params: &P,
        target_height: BlockHeight,
    ) -> Option<(sapling::builder::BundleType, sapling::Anchor)> {
        match self {
            BuildConfig::Standard { sapling_anchor, .. } => sapling_anchor
                .as_ref()
                .map(|a| (sapling::builder::BundleType::DEFAULT, *a)),
            BuildConfig::Coinbase { .. }
                if params.is_nu_active(consensus::NetworkUpgrade::Nu8, target_height) =>
            {
                None
            }
            BuildConfig::Coinbase { .. } => Some((
                sapling::builder::BundleType::Coinbase,
                sapling::Anchor::empty_tree(),
            )),
            BuildConfig::V7Coinbase(_) => None,
        }
    }

    /// Returns `true` if this configuration is for building a coinbase transaction.
    pub fn is_coinbase(&self) -> bool {
        match self {
            BuildConfig::Standard { .. } => false,
            BuildConfig::Coinbase { .. } => true,
            BuildConfig::V7Coinbase(_) => true,
        }
    }
}

/// Who chose the forms of the bundles of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FormOrigin {
    /// This crate chose the forms, except for the padding of an Orchard or an Ironwood bundle. The
    /// builder does not check that it can build a bundle that the padding requires, and does not
    /// check that the transaction has an input and an output.
    Default,
    /// The caller stated the forms. The builder refuses a transaction if it cannot build a required
    /// bundle, and a transaction without inputs or without outputs.
    Stated,
}

/// What a [`Builder`] builds.
enum TransactionKind {
    /// A transaction that is not a coinbase transaction.
    Standard {
        /// The forms of the shielded bundles.
        forms: BundleForms,
        origin: FormOrigin,
    },
    /// A coinbase transaction of a version before V7, as for [`BuildConfig::Coinbase`].
    Coinbase {
        // Only `Builder::build` reads the field, and that method requires `circuits`.
        #[cfg_attr(not(feature = "circuits"), allow(dead_code))]
        miner_data: Option<PushValue>,
    },
    /// A V7 coinbase transaction, as for [`BuildConfig::V7Coinbase`].
    V7Coinbase(
        // Only `Builder::build` reads the field, and that method requires `circuits`.
        #[cfg_attr(not(feature = "circuits"), allow(dead_code))] V7CoinbaseConfig,
    ),
}

impl TransactionKind {
    /// Returns `true` if the transaction is a coinbase transaction.
    fn is_coinbase(&self) -> bool {
        match self {
            TransactionKind::Standard { .. } => false,
            TransactionKind::Coinbase { .. } | TransactionKind::V7Coinbase(_) => true,
        }
    }
}

/// The anchor of each shielded bundle of a transaction that is not a coinbase transaction. A
/// transaction without an anchor for a value pool has no bundle of the pool.
///
/// Start from [`BundleAnchors::NONE`], and set each anchor with the method that names its value pool.
#[derive(Clone, Copy, Debug, Default)]
pub struct BundleAnchors {
    sapling: Option<sapling::Anchor>,
    orchard: Option<orchard::Anchor>,
    ironwood: Option<orchard::Anchor>,
}

impl BundleAnchors {
    /// No anchors, for a transaction without shielded bundles. This is the default.
    pub const NONE: Self = BundleAnchors {
        sapling: None,
        orchard: None,
        ironwood: None,
    };

    /// Returns these anchors with another anchor of the Sapling bundle, or without one.
    pub const fn with_sapling(self, sapling: Option<sapling::Anchor>) -> Self {
        BundleAnchors { sapling, ..self }
    }

    /// Returns these anchors with another anchor of the Orchard bundle, or without one.
    pub const fn with_orchard(self, orchard: Option<orchard::Anchor>) -> Self {
        BundleAnchors { orchard, ..self }
    }

    /// Returns these anchors with another anchor of the Ironwood bundle, or without one.
    pub const fn with_ironwood(self, ironwood: Option<orchard::Anchor>) -> Self {
        BundleAnchors { ironwood, ..self }
    }

    /// Returns the anchor of the Sapling bundle.
    pub const fn sapling(&self) -> Option<sapling::Anchor> {
        self.sapling
    }

    /// Returns the anchor of the Orchard bundle.
    pub const fn orchard(&self) -> Option<orchard::Anchor> {
        self.orchard
    }

    /// Returns the anchor of the Ironwood bundle.
    pub const fn ironwood(&self) -> Option<orchard::Anchor> {
        self.ironwood
    }

    /// Returns these anchors without those of the value pools that are not active: the pools in the
    /// state [`PoolClosure::NotActive`].
    fn of_active_pools(self, closures: &PoolClosures) -> Self {
        let is_active = |pool| match closures.closure(pool) {
            PoolClosure::Open | PoolClosure::FirstStage | PoolClosure::SecondStage => true,
            PoolClosure::NotActive => false,
        };
        BundleAnchors {
            sapling: self.sapling.filter(|_| is_active(ShieldedPool::Sapling)),
            orchard: self.orchard.filter(|_| is_active(ShieldedPool::Orchard)),
            ironwood: self.ironwood.filter(|_| is_active(ShieldedPool::Ironwood)),
        }
    }
}

/// The builders of the shielded bundles of a transaction. A transaction without a builder for a
/// value pool has no bundle of the pool.
struct BundleBuilders {
    sapling: Option<sapling::builder::Builder>,
    orchard: Option<orchard::builder::Builder>,
    ironwood: Option<orchard::builder::Builder>,
}

impl BundleBuilders {
    /// Returns the bundle builders of a transaction that is not a coinbase transaction.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `params`: the consensus parameters of the network.
    /// - `target_height`: the height of the block that the transaction targets.
    /// - `tx_version`: the version of the transaction.
    /// - `anchors`: the anchor of each bundle.
    /// - `forms`: the form of each bundle.
    ///
    /// Outputs: a builder for each value pool that has an anchor, without an Orchard builder if
    /// the consensus branch does not support the Orchard pool, and without an Ironwood builder if
    /// the transaction version has no Ironwood bundle. Returns [`Error::OrchardBuild`] or
    /// [`Error::IronwoodBuild`] if the flags of a bundle have no encoding. The flags of a form in
    /// which outputs are enabled always have one.
    ///
    /// Side effects: None.
    fn standard<P: consensus::Parameters, FE>(
        params: &P,
        target_height: BlockHeight,
        tx_version: TxVersion,
        anchors: BundleAnchors,
        forms: &BundleForms,
    ) -> Result<Self, Error<FE>> {
        let action_builder = |form: ActionBundleForm, bundle_version, anchor| {
            let flags = form.flags(bundle_version)?;
            let bundle_type = form.padding().bundle_type();
            orchard::builder::Builder::new(bundle_type, bundle_version, flags, anchor)
        };
        let sapling = anchors.sapling.map(|anchor| {
            sapling::builder::Builder::new(
                zip212_enforcement(params, target_height),
                forms.sapling_bundle_type(),
                anchor,
            )
        });
        let orchard = orchard_bundle_version(params, target_height)
            .zip(anchors.orchard)
            .map(|(version, anchor)| action_builder(forms.orchard(), version, anchor))
            .transpose()
            .map_err(Error::OrchardBuild)?;
        let ironwood = ironwood_bundle_version(tx_version)
            .zip(anchors.ironwood)
            .map(|(version, anchor)| action_builder(forms.ironwood(), version, anchor))
            .transpose()
            .map_err(Error::IronwoodBuild)?;
        Ok(BundleBuilders {
            sapling,
            orchard,
            ironwood,
        })
    }
}

/// Returns the forms of the bundles from a constructor that takes only the padding of the Orchard
/// and of the Ironwood bundle.
fn default_forms(orchard_padding: BundlePadding, ironwood_padding: BundlePadding) -> BundleForms {
    BundleForms::new(
        Padding::DEFAULT,
        ActionBundleForm::new(orchard_padding, ActionOutputs::Enabled),
        ActionBundleForm::new(ironwood_padding, ActionOutputs::Enabled),
    )
}

/// Returns the version of an Orchard bundle at this height, or `None` before NU5, where the Orchard
/// pool is not supported.
fn orchard_bundle_version<P: consensus::Parameters>(
    params: &P,
    target_height: BlockHeight,
) -> Option<orchard::bundle::BundleVersion> {
    let consensus_branch_id = BranchId::for_height(params, target_height);
    bundle_version_for_branch(consensus_branch_id, orchard::ValuePool::Orchard)
}

/// Returns the version of an Ironwood bundle, or `None` if a transaction of this version has no
/// Ironwood bundle.
fn ironwood_bundle_version(tx_version: TxVersion) -> Option<orchard::bundle::BundleVersion> {
    tx_version
        .has_ironwood()
        .then(orchard::bundle::BundleVersion::ironwood_v3)
}

/// Returns a builder of an Orchard or an Ironwood bundle in a coinbase transaction.
///
/// Preconditions: `bundle_version` permits transfers between addresses. Every version of a bundle
/// that a coinbase transaction can have does so: the Ironwood version, and the Orchard versions
/// before NU6.3.
fn coinbase_action_bundle_builder(
    bundle_version: orchard::bundle::BundleVersion,
) -> orchard::builder::Builder {
    orchard::builder::Builder::new(
        orchard::builder::BundleType::Coinbase,
        bundle_version,
        // Coinbase transactions have `enableSpends = 0`.
        orchard::bundle::Flags::SPENDS_DISABLED,
        orchard::Anchor::empty_tree(),
    )
    .expect("spends-disabled flags are valid for a version that permits cross-address transfers")
}

fn check_non_coinbase_expiry_height<FE, SE>(
    version: TxVersion,
    expiry_height: BlockHeight,
) -> Result<(), Error<FE, SE>> {
    if version == TxVersion::V7 && u32::from(expiry_height) > zip248::MAX_EXPIRY_HEIGHT {
        Err(Error::InvalidExpiryHeight { expiry_height })
    } else {
        Ok(())
    }
}

/// Returns the value of the Sapling spends minus the value of the Sapling outputs that a caller
/// added to a builder.
///
/// Preconditions: None.
///
/// Inputs:
/// - `builder`: the Sapling bundle builder, or `None` if the transaction can have no Sapling bundle.
///
/// Outputs: the value balance, which is zero without a bundle builder. If the value balance is
/// outside the range of a [`ZatBalance`], [`BalanceError::Overflow`] where it is positive, and
/// [`BalanceError::Underflow`] where it is negative.
///
/// Side effects: None.
fn sapling_value_balance(
    builder: Option<&sapling::builder::Builder>,
) -> Result<ZatBalance, BalanceError> {
    let value_balance = builder
        .map_or(Ok(0), |builder| builder.try_value_balance::<i64>())
        // A caller cannot reach this error: the bundle builder refuses a spend or an output that
        // would give a sum that does not fit an `i64`, and then keeps the sum that it had.
        .map_err(|_| BalanceError::Overflow)?;
    ZatBalance::from_i64(value_balance)
}

/// Refuses a Sapling value balance, the Sapling spends minus outputs, that adds value to the
/// Sapling pool where the closure state of the pool forbids this.
///
/// Preconditions: None.
///
/// Inputs:
/// - `params`: the consensus parameters of the network.
/// - `target_height`: the height of the block that the transaction targets.
/// - `value_balance`: the Sapling spends minus outputs of the transaction.
///
/// Outputs: nothing, or [`Error::SaplingPoolDeposit`] if `value_balance` is negative and Sapling
/// is in the state [`PoolClosure::FirstStage`] or [`PoolClosure::SecondStage`] at
/// `target_height`. The rule of [ZIP 219] applies to every transaction version.
///
/// Side effects: None.
///
/// [ZIP 219]: https://zips.z.cash/zip-0219
fn check_sapling_pool_deposit<P: consensus::Parameters, FE, SE>(
    params: &P,
    target_height: BlockHeight,
    value_balance: ZatBalance,
) -> Result<(), Error<FE, SE>> {
    if is_forbidden_deposit(params, target_height, ShieldedPool::Sapling, value_balance) {
        Err(Error::SaplingPoolDeposit { value_balance })
    } else {
        Ok(())
    }
}

/// Refuses an Orchard value balance, the Orchard spends minus outputs, that adds value to the
/// Orchard pool where the consensus rules forbid this.
///
/// Preconditions: A transaction of the version `version` is valid at `target_height`.
///
/// Inputs:
/// - `params`: the consensus parameters of the network.
/// - `target_height`: the height of the block that the transaction targets.
/// - `version`: the version of the transaction.
/// - `value_balance`: the Orchard spends minus outputs of the transaction.
///
/// Outputs: nothing, or an error if `value_balance` is negative:
/// - for a V7 transaction, [`Error::V7Consensus`] with
///   [`V7ConsensusError::OrchardPoolBalanceNegative`];
/// - for a transaction of an earlier version, [`Error::OrchardPoolDeposit`], if Orchard is in the
///   state [`PoolClosure::FirstStage`] or [`PoolClosure::SecondStage`] at `target_height`.
///
/// Side effects: None.
///
/// [`V7ConsensusError::OrchardPoolBalanceNegative`]: super::V7ConsensusError::OrchardPoolBalanceNegative
fn check_orchard_pool_deposit<P: consensus::Parameters, FE, SE>(
    params: &P,
    target_height: BlockHeight,
    version: TxVersion,
    value_balance: ZatBalance,
) -> Result<(), Error<FE, SE>> {
    if version == TxVersion::V7 {
        check_v7_orchard_pool_balance(value_balance).map_err(Error::V7Consensus)
    } else if is_forbidden_deposit(params, target_height, ShieldedPool::Orchard, value_balance) {
        Err(Error::OrchardPoolDeposit { value_balance })
    } else {
        Ok(())
    }
}

/// Returns whether a value balance, the spends minus outputs of one shielded value pool, adds value
/// to the pool at a height where the closure state of the pool forbids this.
fn is_forbidden_deposit<P: consensus::Parameters>(
    params: &P,
    target_height: BlockHeight,
    pool: ShieldedPool,
    value_balance: ZatBalance,
) -> bool {
    match PoolClosures::at_height(params, target_height).closure(pool) {
        PoolClosure::FirstStage | PoolClosure::SecondStage => value_balance < ZatBalance::zero(),
        PoolClosure::Open | PoolClosure::NotActive => false,
    }
}

/// Returns the value of the spends minus the value of the outputs that a caller added to the builder
/// of an Orchard or an Ironwood bundle, or zero without a bundle builder. Returns
/// [`BalanceError::Overflow`] if the value balance is outside the range of a [`ZatBalance`].
fn action_value_balance(
    builder: Option<&orchard::builder::Builder>,
) -> Result<ZatBalance, BalanceError> {
    builder.map_or(Ok(ZatBalance::zero()), |builder| {
        builder
            .value_balance::<ZatBalance>()
            .map_err(|_| BalanceError::Overflow)
    })
}

/// Refuses to defer the witness of a Sapling spend in a transaction of a version other than V7.
fn check_sapling_witness_deferral<FE, SE>(version: TxVersion) -> Result<(), Error<FE, SE>> {
    if version == TxVersion::V7 {
        Ok(())
    } else {
        Err(Error::SaplingWitnessDeferralUnsupported(version))
    }
}

/// A builder for V6 and later transactions constructed as PCZTs with their
/// shielded anchors DEFERRED to proving time, per [ZIP 374].
///
/// [`Builder`] requires each shielded pool's anchor in its [`BuildConfig`] and a Merkle
/// witness rooting to it for every spend it adds. This builder takes no anchors at all:
/// spends are added without a witness through the deferred-anchor support of the `orchard` and
/// `sapling-crypto` crates ([`orchard::builder::Builder::new_with_anchor_deferred`],
/// [`sapling::builder::Builder::new_with_anchor_deferred`]), and the
/// emitted PCZT carries ABSENT anchor and witness fields, which the PCZT Updater role
/// (`set_{sapling,orchard,ironwood}_anchor` / `set_*_spend_witnesses`) fills in at proving time,
/// after the transaction has been finalized and SIGNED. This is sound exactly for V6 and later
/// transaction formats, whose txid and sighash exclude Sapling and Orchard-family anchors (they are
/// committed only by the authorizing-data digest), so neither the transaction id nor any
/// signature commits to the deferred values; [`Self::new`] refuses any earlier format.
/// The witness-to-anchor consistency check that [`Builder`] performs per spend at
/// add-spend time is performed instead by the PCZT Prover role, once the real anchor and
/// witnesses are present.
///
/// An Orchard or Ironwood nullifier is derived from the note alone, so a spend of a note that is
/// not mined yet can be built and signed. A Sapling nullifier also commits to the note's position
/// in the commitment tree, so a Sapling spend can be built only once its note is mined, and only in
/// a V7 transaction, whose PCZT format records the position apart from the witness. Transparent
/// inputs are out of scope for the pre-signing flows this builder serves; use [`Builder`] for
/// those.
///
/// [ZIP 374]: https://zips.z.cash/zip-0374
pub struct DeferredPcztBuilder<P> {
    params: P,
    tx_version: TxVersion,
    consensus_branch_id: BranchId,
    target_height: BlockHeight,
    expiry_height: BlockHeight,
    /// The forms that the three bundle builders were constructed with.
    forms: BundleForms,
    form_origin: FormOrigin,
    sapling_builder: sapling::builder::Builder,
    orchard_builder: orchard::builder::Builder,
    ironwood_builder: orchard::builder::Builder,
}

impl<P: consensus::Parameters> DeferredPcztBuilder<P> {
    /// Creates a builder targeting the block at `target_height`, with the given
    /// transactional bundle padding for each Orchard-family pool. The padding of a Sapling bundle
    /// is [`Padding::DEFAULT`], unless the caller sets another one with
    /// [`Self::with_sapling_padding`].
    ///
    /// Uses the branch's suggested transaction version (V6 at NU8); override it
    /// with [`Self::propose_version`].
    ///
    /// The expiry height defaults to `target_height` plus the
    /// [`default_tx_expiry_delta`] for the consensus branch in effect at `target_height`;
    /// override it with [`Self::with_expiry_height`].
    ///
    /// Returns [`Error::AnchorDeferralUnsupported`] if the consensus branch in effect at
    /// `target_height` uses a transaction format older than V6, whose txid and sighash include
    /// Sapling and Orchard-family anchors; under those formats the anchors cannot outlive
    /// signing.
    pub fn new<FE>(
        params: P,
        target_height: BlockHeight,
        orchard_padding: BundlePadding,
        ironwood_padding: BundlePadding,
    ) -> Result<Self, Error<FE>> {
        let forms = default_forms(orchard_padding, ironwood_padding);
        Self::from_forms(params, target_height, forms, FormOrigin::Default)
    }

    /// Creates a builder like [`Self::new`], whose shielded bundles have the forms that the caller
    /// states.
    ///
    /// Use this constructor if another component, such as a transaction proposal, decides the
    /// structure of the transaction. [`Builder::new_with_forms`] describes what the builder adds to
    /// the requested spends and outputs, and which consensus rules it applies.
    ///
    /// A bundle with a spend needs an anchor that is valid on chain before proving, even if the only
    /// spends are dummies. Each dummy spend carries its own witness, which proving requires. If the
    /// witnesses are removed from the PCZT that a signer receives, combine the signed PCZT with the
    /// original one before proving.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `params`: the consensus parameters of the network.
    /// - `target_height`: the height of the block that the transaction targets.
    /// - `forms`: the form of each shielded bundle. The form of a bundle that the transaction does
    ///   not have is ignored, unless the form requires the bundle.
    ///
    /// Outputs: the builder, with the default version and expiry height that [`Self::new`]
    /// describes. Returns [`Error::AnchorDeferralUnsupported`] in the case that [`Self::new`]
    /// describes, and [`Error::OrchardBuild`] or [`Error::IronwoodBuild`] if the flags of a bundle
    /// have no encoding.
    ///
    /// The methods of this builder return these errors about a form:
    /// - [`Error::OrchardRecipient`] or [`Error::IronwoodRecipient`] for an output in a bundle whose
    ///   form disables outputs, when the caller adds the output;
    /// - [`Error::NoInputs`] or [`Error::NoOutputs`], or [`Error::V7Consensus`] for a V7
    ///   transaction, if the built transaction would have no input or no output.
    ///
    /// Side effects: None.
    pub fn new_with_forms<FE>(
        params: P,
        target_height: BlockHeight,
        forms: BundleForms,
    ) -> Result<Self, Error<FE>> {
        Self::from_forms(params, target_height, forms, FormOrigin::Stated)
    }

    /// Creates a builder with bundles of these forms. See [`Self::new`] for the other arguments and
    /// for the default values.
    fn from_forms<FE>(
        params: P,
        target_height: BlockHeight,
        forms: BundleForms,
        form_origin: FormOrigin,
    ) -> Result<Self, Error<FE>> {
        let consensus_branch_id = BranchId::for_height(&params, target_height);
        let tx_version = TxVersion::suggested_for_branch(consensus_branch_id);
        if !tx_version.has_ironwood() {
            return Err(Error::AnchorDeferralUnsupported(tx_version));
        }
        let orchard_bundle_version =
            bundle_version_for_branch(consensus_branch_id, orchard::ValuePool::Orchard)
                .expect("a branch with the V6 format supports the Orchard pool");
        let action_builder = |form: ActionBundleForm, bundle_version| {
            let flags = form.flags(bundle_version)?;
            orchard::builder::Builder::new_with_anchor_deferred(
                form.padding().bundle_type(),
                bundle_version,
                flags,
                orchard::bundle::TxVersion::V6,
            )
        };
        let orchard_builder =
            action_builder(forms.orchard(), orchard_bundle_version).map_err(Error::OrchardBuild)?;
        // Every shielded value pool is active where a transaction has the V6 format, so each pool has a
        // bundle builder.
        let ironwood_bundle_version = orchard::bundle::BundleVersion::ironwood_v3();
        let ironwood_builder = action_builder(forms.ironwood(), ironwood_bundle_version)
            .map_err(Error::IronwoodBuild)?;
        let sapling_builder = sapling::builder::Builder::new_with_anchor_deferred(
            zip212_enforcement(&params, target_height),
            forms.sapling_bundle_type(),
        );
        Ok(DeferredPcztBuilder {
            params,
            tx_version,
            consensus_branch_id,
            target_height,
            expiry_height: target_height + default_tx_expiry_delta(consensus_branch_id),
            forms,
            form_origin,
            sapling_builder,
            orchard_builder,
            ironwood_builder,
        })
    }

    /// Overrides the expiry height for the transaction under construction.
    ///
    /// A pre-signed transaction is often broadcast well after it is built, so the caller
    /// typically sets an expiry derived from the intended broadcast schedule rather than
    /// the build height; the signatures commit to it.
    pub fn with_expiry_height(mut self, expiry_height: BlockHeight) -> Self {
        self.expiry_height = expiry_height;
        self
    }

    /// Pads the Sapling bundle to at least the numbers of spends and outputs of `padding`. This has
    /// no effect on a transaction without Sapling spends or outputs. Each call replaces the padding
    /// that an earlier call set. Without a call, the padding is [`Padding::DEFAULT`], with a minimum
    /// of two outputs.
    ///
    /// The minimum number of outputs of `padding` can be less than two. If this minimum is 0 and the
    /// caller adds no Sapling output, the bundle has no Output description. An observer of the
    /// transaction can count the Output descriptions. An observer who sees fewer than two learns
    /// that the bundle has at most that many genuine outputs.
    ///
    /// If `padding` requires spends, a Sapling anchor that is valid on chain must be set before
    /// proving, even if the transaction has no genuine Sapling spend.
    ///
    /// Each dummy spend carries its own witness, which proving requires. If the witnesses are
    /// removed from the PCZT that a signer receives, combine the signed PCZT with the original one
    /// before proving.
    ///
    /// The dummies count toward the fee that [`Self::get_fee`] reports.
    pub fn with_sapling_padding(mut self, padding: Padding) -> Self {
        self.sapling_builder = self
            .sapling_builder
            .with_padding(padding)
            .expect("the Sapling bundle is transactional");
        self.forms = self.forms.with_sapling(padding);
        self
    }

    /// Selects V6 or V7 for the transaction under construction.
    ///
    /// Returns [`Error::AnchorDeferralUnsupported`] for earlier formats,
    /// [`Error::TargetIncompatible`] if the version is unavailable at the target
    /// height, [`Error::SaplingWitnessDeferralUnsupported`] if the version is not V7 and a
    /// Sapling spend was added, or [`Error::InvalidExpiryHeight`] if a V7 expiry height exceeds
    /// the ZIP 248 limit. On error, the selected version is unchanged.
    pub fn propose_version<FE>(&mut self, version: TxVersion) -> Result<(), Error<FE>> {
        if !version.has_ironwood() {
            return Err(Error::AnchorDeferralUnsupported(version));
        }
        if !self.sapling_builder.inputs().is_empty() {
            check_sapling_witness_deferral(version)?;
        }
        if !version.valid_in_branch(self.consensus_branch_id) {
            return Err(Error::TargetIncompatible(
                self.consensus_branch_id,
                version,
                None,
            ));
        }
        check_non_coinbase_expiry_height(version, self.expiry_height)?;
        self.tx_version = version;
        Ok(())
    }

    /// Adds a Sapling note to be spent in this bundle, WITHOUT a witness: the witness,
    /// like the bundle's anchor, is installed at proving time through the PCZT Updater
    /// role.
    ///
    /// `position` is the note's position in the note commitment tree, which its nullifier
    /// commits to. The note must therefore be mined. If a reorg moves it to another position,
    /// the spend and its signature are void, and the transaction must be built again.
    ///
    /// Returns [`Error::SaplingWitnessDeferralUnsupported`] unless V7 is selected (see
    /// [`Self::propose_version`]), and [`Error::SaplingBuild`] if the position lies beyond the
    /// note commitment tree or the value balance overflows.
    pub fn add_sapling_spend<FE>(
        &mut self,
        fvk: sapling::keys::FullViewingKey,
        note: Note,
        position: Position,
    ) -> Result<(), Error<FE>> {
        check_sapling_witness_deferral(self.tx_version)?;
        self.sapling_builder
            .add_spend_unwitnessed(fvk, note, position)
            .map_err(Error::SaplingBuild)
    }

    /// Adds a Sapling address to send funds to.
    pub fn add_sapling_output<FE>(
        &mut self,
        ovk: Option<sapling::keys::OutgoingViewingKey>,
        to: PaymentAddress,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.sapling_builder
            .add_output(
                ovk,
                to,
                sapling::value::NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::SaplingBuild)
    }

    /// Adds an Orchard note to be spent in this bundle, WITHOUT a witness: the witness,
    /// like the bundle's anchor, is installed at proving time through the PCZT Updater
    /// role.
    pub fn add_orchard_spend<FE>(
        &mut self,
        fvk: orchard::keys::FullViewingKey,
        note: orchard::Note,
    ) -> Result<(), Error<FE>> {
        self.orchard_builder.add_spend_unwitnessed(fvk, note)?;
        Ok(())
    }

    /// Adds an Orchard recipient to the transaction.
    pub fn add_orchard_output<FE>(
        &mut self,
        ovk: Option<orchard::keys::OutgoingViewingKey>,
        recipient: orchard::Address,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.orchard_builder
            .add_output(
                ovk,
                recipient,
                orchard::value::NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::OrchardRecipient)
    }

    /// Adds a wallet-controlled Orchard change output to the transaction.
    pub fn add_orchard_change_output<FE>(
        &mut self,
        fvk: orchard::keys::FullViewingKey,
        ovk: Option<orchard::keys::OutgoingViewingKey>,
        recipient: orchard::Address,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.orchard_builder
            .add_change_output(
                fvk,
                ovk,
                recipient,
                orchard::value::NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::OrchardRecipient)
    }

    /// Adds an Ironwood note to be spent in this bundle, WITHOUT a witness (see
    /// [`Self::add_orchard_spend`]).
    ///
    /// The note must use [`orchard::note::NoteVersion::V3`], the Ironwood note plaintext
    /// format.
    pub fn add_ironwood_spend<FE>(
        &mut self,
        fvk: orchard::keys::FullViewingKey,
        note: orchard::Note,
    ) -> Result<(), Error<FE>> {
        if note.version() != orchard::note::NoteVersion::V3 {
            return Err(Error::IronwoodSpendUnsupportedNoteVersion(note.version()));
        }
        self.ironwood_builder
            .add_spend_unwitnessed(fvk, note)
            .map_err(Error::IronwoodSpend)
    }

    /// Adds an Ironwood recipient to the transaction.
    ///
    /// This uses [`orchard::note::NoteVersion::V3`], the Ironwood note plaintext format.
    pub fn add_ironwood_output<FE>(
        &mut self,
        ovk: Option<orchard::keys::OutgoingViewingKey>,
        recipient: orchard::Address,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.ironwood_builder
            .add_output(
                ovk,
                recipient,
                orchard::value::NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::IronwoodRecipient)
    }

    /// Reports the calculated fee given the specified fee rule, as a function of the
    /// spends and outputs added so far. The counts of each pool include the dummies that pad its
    /// bundle. A caller sets the padding of the Sapling bundle with
    /// [`Self::with_sapling_padding`].
    pub fn get_fee<FR: FeeRule>(&self, fee_rule: &FR) -> Result<Zatoshis, FeeError<FR::Error>> {
        let counts = self.shielded_counts()?;
        fee_rule
            .fee_required(
                &self.params,
                self.target_height,
                core::iter::empty::<crate::transaction::fees::transparent::InputSize>(),
                core::iter::empty::<usize>(),
                counts.sapling_spends(),
                counts.sapling_outputs(),
                counts.orchard_actions(),
                counts.ironwood_actions(),
            )
            .map_err(FeeError::FeeRule)
    }

    /// Returns the numbers of spends, outputs and actions that the built bundles will have, dummies
    /// included, or the reason why no bundle can have the spends and outputs added so far.
    fn shielded_counts(&self) -> Result<ShieldedCounts, UnsatisfiableForm> {
        let contents = ShieldedContents::EMPTY
            .with_sapling(BundleContents::from(&self.sapling_builder))
            .with_orchard(BundleContents::from(&self.orchard_builder))
            .with_ironwood(BundleContents::from(&self.ironwood_builder));
        self.forms
            .shielded_counts(self.consensus_branch_id, &contents)
    }

    /// Builds the added spends and outputs into the parts of an unproven PCZT whose
    /// anchors and real-spend witnesses are ABSENT, deferred to proving time: pass the
    /// result to the PCZT Creator (`build_from_parts`), then finalize, sign, and — at
    /// proving time — install the real anchor and witnesses through the PCZT Updater
    /// role before proving.
    ///
    /// Returns [`Error::InvalidExpiryHeight`] if a V7 expiry height exceeds the ZIP 248 limit.
    /// Returns [`Error::Balance`] if the value of the Sapling spends minus the value of the Sapling
    /// outputs is outside the range of a [`ZatBalance`].
    /// For a value in this range, returns [`Error::SaplingPoolDeposit`] if NU8 is active at the
    /// target height and the Sapling outputs are worth more than the Sapling spends.
    /// If the Orchard change outputs are worth more than the Orchard spends, returns
    /// [`Error::OrchardPoolDeposit`], or [`Error::V7Consensus`] for a V7 transaction.
    /// If the caller stated the forms of the bundles, returns [`Error::NoInputs`] or
    /// [`Error::NoOutputs`] for a V6 transaction without inputs or without outputs.
    /// V7 parts satisfy the validation contract of [`Builder::build_for_pczt`],
    /// without requiring the deferred anchors, witnesses, proofs, or signatures.
    pub fn build_for_pczt<R: Rng + CryptoRng, FR: FeeRule>(
        self,
        mut rng: R,
        fee_rule: &FR,
    ) -> Result<PcztResult<P>, Error<FR::Error>> {
        check_non_coinbase_expiry_height(self.tx_version, self.expiry_height)?;
        let sapling_balance = sapling_value_balance(Some(&self.sapling_builder))?;
        check_sapling_pool_deposit(&self.params, self.target_height, sapling_balance)?;
        let counts = self
            .shielded_counts()
            .map_err(|e| Error::Fee(FeeError::from(e)))?;
        match self.form_origin {
            FormOrigin::Default => (),
            FormOrigin::Stated => {
                let transparent = 0;
                let inputs = SideCounts::inputs(transparent, &counts);
                let outputs = SideCounts::outputs(transparent, &counts, &self.forms);
                check_transaction_sides(self.tx_version, &inputs, &outputs)?;
            }
        }
        let fee = self.get_fee(fee_rule).map_err(Error::Fee)?;
        let orchard_balance = action_value_balance(Some(&self.orchard_builder))?;

        // After fees are accounted for, the value balance of the transaction must be zero.
        let value_balance = [
            sapling_balance,
            orchard_balance,
            action_value_balance(Some(&self.ironwood_builder))?,
        ]
        .into_iter()
        .sum::<Option<ZatBalance>>()
        .ok_or(BalanceError::Overflow)?;
        let balance_after_fees = (value_balance - fee).ok_or(BalanceError::Underflow)?;
        match balance_after_fees.cmp(&ZatBalance::zero()) {
            Ordering::Less => {
                return Err(Error::InsufficientFunds(-balance_after_fees));
            }
            Ordering::Greater => {
                return Err(Error::ChangeRequired(balance_after_fees));
            }
            Ordering::Equal => (),
        };
        // This check follows those of the fee and of the balance. A transaction that fails one of them
        // is refused with the same error whether or not it also fails this check.
        check_orchard_pool_deposit(
            &self.params,
            self.target_height,
            self.tx_version,
            orchard_balance,
        )?;

        let sapling_in_use =
            !self.sapling_builder.inputs().is_empty() || !self.sapling_builder.outputs().is_empty();
        let (sapling_bundle, sapling_meta) = if sapling_in_use {
            let (bundle, meta) = self
                .sapling_builder
                .build_for_pczt(&mut rng)
                .map_err(Error::SaplingBuild)?;
            (Some(bundle), meta)
        } else {
            (None, SaplingMetadata::empty())
        };
        // A required bundle has actions, and is paid for, even without spends or outputs.
        let (orchard_bundle, orchard_meta) = if counts.orchard_actions() > 0 {
            let (bundle, meta) = self
                .orchard_builder
                .build_for_pczt(&mut rng)
                .map_err(Error::OrchardBuild)?;
            (Some(bundle), meta)
        } else {
            (None, orchard::builder::BundleMetadata::empty())
        };
        let (ironwood_bundle, ironwood_meta) = if counts.ironwood_actions() > 0 {
            let (bundle, meta) = self
                .ironwood_builder
                .build_for_pczt(&mut rng)
                .map_err(Error::IronwoodBuild)?;
            (Some(bundle), meta)
        } else {
            (None, orchard::builder::BundleMetadata::empty())
        };

        let pczt_parts = PcztParts::from_parts(
            self.params,
            self.tx_version,
            self.consensus_branch_id,
            0,
            self.expiry_height,
            None,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        );
        let pczt_parts = pczt_parts.with_v7_amounts(pczt_fee(self.tx_version, fee), Zatoshis::ZERO);
        if pczt_parts.version == TxVersion::V7 {
            pczt_parts.check_v7_builder_rules_inner(self.target_height)?;
        }

        Ok(PcztResult {
            pczt_parts,
            sapling_meta,
            orchard_meta,
            ironwood_meta,
        })
    }
}

/// The result of a transaction build operation, which includes the resulting transaction along
/// with metadata describing how spends and outputs were shuffled in creating the transaction's
/// shielded bundles.
#[derive(Debug)]
pub struct BuildResult {
    transaction: Transaction,
    sapling_meta: SaplingMetadata,
    orchard_meta: orchard::builder::BundleMetadata,
    ironwood_meta: orchard::builder::BundleMetadata,
}

impl BuildResult {
    /// Returns the transaction that was constructed by the builder.
    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    /// Returns the mapping from Sapling inputs and outputs to their randomized positions in the
    /// Sapling bundle in the newly constructed transaction.
    pub fn sapling_meta(&self) -> &SaplingMetadata {
        &self.sapling_meta
    }

    /// Returns the mapping from Orchard inputs and outputs to the randomized positions of the
    /// Actions that contain them in the Orchard bundle in the newly constructed transaction.
    pub fn orchard_meta(&self) -> &orchard::builder::BundleMetadata {
        &self.orchard_meta
    }

    /// Returns the mapping from Ironwood inputs and outputs to the randomized
    /// positions of the Actions that contain them in the Ironwood bundle in
    /// the newly constructed transaction.
    pub fn ironwood_meta(&self) -> &orchard::builder::BundleMetadata {
        &self.ironwood_meta
    }
}

/// The result of [`Builder::build_for_pczt`].
///
/// It includes the PCZT components along with metadata describing how spends and outputs
/// were shuffled in creating the transaction's shielded bundles.
#[derive(Debug)]
pub struct PcztResult<P: Parameters> {
    pub pczt_parts: PcztParts<P>,
    pub sapling_meta: SaplingMetadata,
    pub orchard_meta: orchard::builder::BundleMetadata,
    pub ironwood_meta: orchard::builder::BundleMetadata,
}

/// The explicit fee carried into a PCZT: only V7 transactions state their fee.
fn pczt_fee(version: TxVersion, fee: Zatoshis) -> Zatoshis {
    if version == TxVersion::V7 {
        fee
    } else {
        Zatoshis::ZERO
    }
}

/// The components of a PCZT.
///
/// Construct these with [`Self::from_parts`], and set the explicit V7 amounts with
/// [`Self::with_v7_amounts`].
#[derive(Debug)]
#[non_exhaustive]
pub struct PcztParts<P: Parameters> {
    pub params: P,
    pub version: TxVersion,
    pub consensus_branch_id: BranchId,
    /// The transaction lock time to use if no input requires a different one.
    ///
    /// Setting this field directly after [`Builder::build_for_pczt`] does not make
    /// the transparent inputs non-final, so the lock time has no effect under ZIP 248.
    /// Use [`Builder::with_lock_time`] instead.
    pub lock_time: u32,
    pub expiry_height: BlockHeight,
    pub transparent: Option<transparent::pczt::Bundle<Zatoshis>>,
    pub sapling: Option<sapling::pczt::Bundle>,
    pub orchard: Option<orchard::pczt::Bundle>,
    pub ironwood: Option<orchard::pczt::Bundle>,
    fee: Zatoshis,
    zip233_amount: Zatoshis,
}

impl<P: Parameters> PcztParts<P> {
    /// Returns whether these parts contain a nonzero explicit fee or ZIP 233 amount.
    ///
    /// A consumer that cannot carry these amounts, such as an encoding of a transaction
    /// version before V7, must reject such parts rather than discard these values.
    pub fn has_nonzero_explicit_amounts(&self) -> bool {
        self.fee != Zatoshis::ZERO || self.zip233_amount != Zatoshis::ZERO
    }

    /// Constructs PCZT components with zero explicit fee and ZIP 233 amounts.
    ///
    /// These are partial transaction components; this constructor does not validate
    /// their balance or consensus validity. For V7, set the explicit amounts with
    /// [`Self::with_v7_amounts`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        params: P,
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
        transparent: Option<transparent::pczt::Bundle<Zatoshis>>,
        sapling: Option<sapling::pczt::Bundle>,
        orchard: Option<orchard::pczt::Bundle>,
        ironwood: Option<orchard::pczt::Bundle>,
    ) -> Self {
        Self {
            params,
            version,
            consensus_branch_id,
            lock_time,
            expiry_height,
            transparent,
            sapling,
            orchard,
            ironwood,
            fee: Zatoshis::ZERO,
            zip233_amount: Zatoshis::ZERO,
        }
    }

    /// Sets the explicit V7 fee and ZIP 233 amount.
    ///
    /// The PCZT consumer must reject nonzero explicit amounts for legacy versions,
    /// and check the balance of V7 components before authorization.
    pub fn with_v7_amounts(mut self, fee: Zatoshis, zip233_amount: Zatoshis) -> Self {
        self.fee = fee;
        self.zip233_amount = zip233_amount;
        self
    }

    /// Returns the explicit fee carried for V7 PCZT construction.
    pub fn fee(&self) -> Zatoshis {
        self.fee
    }

    /// Returns the ZIP 233 amount carried for V7 PCZT construction.
    pub fn zip233_amount(&self) -> Zatoshis {
        self.zip233_amount
    }
}

impl<P: Parameters> PcztParts<P> {
    /// Checks V7 effects and stored explicit amounts at the target height without
    /// requiring anchors, witnesses, proofs, or signatures.
    fn check_v7_builder_rules_inner<FE>(
        &self,
        target_height: BlockHeight,
    ) -> Result<(), Error<FE>> {
        let (fee, zip233_amount) = (self.fee(), self.zip233_amount());
        let mut prevouts =
            self.transparent.iter().flat_map(|b| {
                b.inputs()
                    .iter()
                    .map(|input| (input.prevout_txid(), *input.prevout_index(), *input.value()))
                    .chain(b.pq_inputs().iter().map(|input| {
                        (input.prevout_txid(), *input.prevout_index(), *input.value())
                    }))
            });
        let transparent_value_balance = transparent_balance_from_values(
            prevouts.clone().map(|(_, _, value)| value),
            self.transparent
                .iter()
                .flat_map(|b| b.outputs())
                .map(|output| *output.value())
                .chain(
                    self.transparent
                        .iter()
                        .flat_map(|b| b.pq_outputs())
                        .map(|output| *output.value()),
                ),
        )?;
        let tx = TransactionData::<EffectsOnly>::from_parts_v7(
            self.consensus_branch_id,
            self.lock_time,
            self.expiry_height,
            transparent_value_balance,
            |prevout| {
                let (txid, index, value) = prevouts.next()?;
                (txid == prevout.hash() && index == prevout.n()).then_some(value)
            },
            zip233_amount,
            fee,
            self.transparent
                .as_ref()
                .map(|b| b.extract_effects().map_err(Error::TransparentPczt))
                .transpose()?
                .flatten(),
            self.sapling
                .as_ref()
                .map(|b| b.extract_effects().map_err(Error::SaplingPczt))
                .transpose()?
                .flatten(),
            self.orchard
                .as_ref()
                .map(|b| b.extract_effects().map_err(Error::OrchardPczt))
                .transpose()?
                .flatten(),
            self.ironwood
                .as_ref()
                .map(|b| b.extract_effects().map_err(Error::IronwoodPczt))
                .transpose()?
                .flatten(),
        )
        .map_err(Error::PcztBalance)?;
        check_v7_signature_counts(&tx)?;
        tx.check_v7_contextual_rules(&self.params, target_height)
            .map_err(Error::V7Consensus)
    }
}

/// Generates a [`Transaction`] from its inputs and outputs.
pub struct Builder<P, U> {
    params: P,
    tx_version: TxVersion,
    consensus_branch_id: BranchId,
    kind: TransactionKind,
    target_height: BlockHeight,
    lock_time: u32,
    expiry_height: BlockHeight,
    zip233_amount: Zatoshis,
    transparent_builder: TransparentBuilder<Zatoshis>,
    sapling_builder: Option<sapling::builder::Builder>,
    orchard_builder: Option<orchard::builder::Builder>,
    ironwood_builder: Option<orchard::builder::Builder>,
    _progress_notifier: U,
}

impl<P, U> Builder<P, U> {
    /// Returns the network parameters that the builder has been configured for.
    pub fn params(&self) -> &P {
        &self.params
    }

    /// Returns the target height of the transaction under construction.
    pub fn target_height(&self) -> BlockHeight {
        self.target_height
    }

    /// Returns the lock time of the transaction under construction.
    ///
    /// A value of 0 means no lock time. Values below 500,000,000 are block heights;
    /// values of 500,000,000 or greater are Unix timestamps in seconds. See
    /// [`Self::with_lock_time`].
    pub fn lock_time(&self) -> u32 {
        self.lock_time
    }

    /// Returns the expiry height of the transaction under construction.
    ///
    /// A value of `BlockHeight::from(0)` means that the transaction does not expire.
    pub fn expiry_height(&self) -> BlockHeight {
        self.expiry_height
    }

    /// Returns the set of transparent inputs currently committed to be consumed
    /// by the transaction.
    #[cfg(feature = "transparent-inputs")]
    pub fn transparent_inputs(&self) -> &[TransparentInputInfo<Zatoshis>] {
        self.transparent_builder.inputs()
    }

    /// Returns the set of transparent outputs currently set to be produced by
    /// the transaction.
    pub fn transparent_outputs(&self) -> &[TxOut<Zatoshis>] {
        self.transparent_builder.outputs()
    }

    /// Returns the PQ inputs in their independent insertion order.
    #[cfg(feature = "transparent-inputs")]
    pub fn transparent_pq_inputs(&self) -> &[PqInputInfo<Zatoshis>] {
        self.transparent_builder.pq_inputs()
    }

    /// Returns the PQ outputs in insertion order.
    pub fn transparent_pq_outputs(&self) -> &[pq::Output<Zatoshis>] {
        self.transparent_builder.pq_outputs()
    }

    /// Returns the set of Sapling inputs currently committed to be consumed
    /// by the transaction.
    pub fn sapling_inputs(&self) -> &[sapling::builder::SpendInfo] {
        self.sapling_builder
            .as_ref()
            .map_or_else(|| &[][..], |b| b.inputs())
    }

    /// Returns the set of Sapling outputs currently set to be produced by
    /// the transaction.
    pub fn sapling_outputs(&self) -> &[sapling::builder::OutputInfo] {
        self.sapling_builder
            .as_ref()
            .map_or_else(|| &[][..], |b| b.outputs())
    }

    /// Returns `true` if any Orchard spend, output, or change output has been
    /// added to this builder (i.e. the transaction will carry an Orchard bundle).
    fn orchard_in_use(&self) -> bool {
        self.orchard_builder.as_ref().is_some_and(|b| {
            !b.spends().is_empty() || !b.outputs().is_empty() || !b.changes().is_empty()
        })
    }

    /// Returns `true` if any Ironwood spend, output, or change output has been
    /// added to this builder (i.e. the transaction will carry an Ironwood bundle).
    fn ironwood_in_use(&self) -> bool {
        self.ironwood_builder.as_ref().is_some_and(|b| {
            !b.spends().is_empty() || !b.outputs().is_empty() || !b.changes().is_empty()
        })
    }

    /// Checks that the given version supports all features required by the inputs and
    /// outputs already added to the builder, and by the forms of the bundles that the caller stated.
    fn check_version_compatibility<FE, SE>(&self, version: TxVersion) -> Result<(), Error<FE, SE>>
    where
        P: consensus::Parameters,
    {
        if !version.valid_in_branch(self.consensus_branch_id) {
            return Err(Error::TargetIncompatible(
                self.consensus_branch_id,
                version,
                None,
            ));
        }

        if self.transparent_builder.has_pq()
            && (version != TxVersion::V7
                || !self
                    .params
                    .is_nu_active(consensus::NetworkUpgrade::Nu8, self.target_height))
        {
            return Err(Error::TargetIncompatible(
                self.consensus_branch_id,
                version,
                Some(PoolType::ZIP273_TRANSPARENT),
            ));
        }

        if version == TxVersion::V7
            && !zip248::BundleType::TRANSPARENT.is_available(&self.params, self.target_height)
        {
            return Err(Error::TargetIncompatible(
                self.consensus_branch_id,
                version,
                None,
            ));
        }

        if !self.kind.is_coinbase() {
            check_non_coinbase_expiry_height(version, self.expiry_height)?;
        }

        if matches!(self.kind, TransactionKind::Coinbase { .. }) && version == TxVersion::V7
            || matches!(self.kind, TransactionKind::V7Coinbase(_)) && version != TxVersion::V7
        {
            return Err(Error::TargetIncompatible(
                self.consensus_branch_id,
                version,
                None,
            ));
        }

        if self.zip233_amount != Zatoshis::ZERO && !version.has_zip233(self.consensus_branch_id) {
            return Err(Error::TargetIncompatible(
                self.consensus_branch_id,
                version,
                None,
            ));
        }

        let sapling_available = version.has_sapling() && self.consensus_branch_id.has_sapling();
        if !sapling_available
            && (!self.sapling_inputs().is_empty() || !self.sapling_outputs().is_empty())
        {
            return Err(Error::TargetIncompatible(
                self.consensus_branch_id,
                version,
                Some(PoolType::SAPLING),
            ));
        }

        // The bundles that the forms require, and the pool that the error names for a bundle of the
        // Ironwood pool.
        let (orchard_required, ironwood_required, ironwood_pool) = match &self.kind {
            TransactionKind::Standard {
                forms,
                origin: FormOrigin::Stated,
            } => (
                forms.orchard().padding().bundle_required,
                forms.ironwood().padding().bundle_required,
                Some(PoolType::IRONWOOD),
            ),
            TransactionKind::Standard {
                origin: FormOrigin::Default,
                ..
            }
            | TransactionKind::Coinbase { .. }
            | TransactionKind::V7Coinbase(_) => (false, false, None),
        };

        let orchard_available = version.has_orchard() && self.consensus_branch_id.has_orchard();
        if !orchard_available && (self.orchard_in_use() || orchard_required) {
            return Err(Error::TargetIncompatible(
                self.consensus_branch_id,
                version,
                Some(PoolType::ORCHARD),
            ));
        }

        {
            // Ironwood is available only when the target version carries an Ironwood bundle
            // and the consensus branch is one in which Ironwood is active.
            let ironwood_branch =
                bundle_version_for_branch(self.consensus_branch_id, orchard::ValuePool::Ironwood)
                    .is_some();
            let ironwood_available = version.has_ironwood() && ironwood_branch;
            if !ironwood_available && (self.ironwood_in_use() || ironwood_required) {
                return Err(Error::TargetIncompatible(
                    self.consensus_branch_id,
                    version,
                    ironwood_pool,
                ));
            }
        }

        Ok(())
    }

    /// Proposes a specific transaction version.
    ///
    /// Validates that the proposed version supports all features required by
    /// the inputs and outputs already added to the builder, and has every bundle that
    /// a form stated in [`Self::new_with_forms`] requires. Returns
    /// [`Error::TargetIncompatible`] if validation fails.
    ///
    /// A [`BuildConfig::Coinbase`] builder rejects `TxVersion::V7`. Use
    /// `BuildConfig::V7Coinbase` to supply its coinbase bundle and collected fees.
    ///
    /// The same validation is performed at build time to catch inputs/outputs
    /// added after this call.
    ///
    /// Non-coinbase V7 transactions reject expiry heights above 499,999,999.
    /// V7 availability is checked at the target height, not the expiry height.
    pub fn propose_version<FE>(&mut self, version: TxVersion) -> Result<(), Error<FE>>
    where
        P: consensus::Parameters,
    {
        self.check_version_compatibility::<FE, Infallible>(version)?;
        self.tx_version = version;
        Ok(())
    }
}

impl<P: consensus::Parameters> Builder<P, ()> {
    /// Creates a new `Builder` targeted for inclusion in the block with the given height,
    /// using default values for general transaction fields.
    ///
    /// # Default values
    ///
    /// For a non-coinbase transaction, the expiry height is set to `target_height` plus the
    /// [`default_tx_expiry_delta`] for the consensus branch in effect at `target_height`. For a
    /// coinbase transaction, it is set to `target_height`. Override it with
    /// [`Self::with_expiry_height`].
    /// [`BuildConfig::V7Coinbase`] selects V7, and [`BuildConfig::Coinbase`] selects V6
    /// at NuTachyon. Otherwise the builder uses the branch's suggested version.
    pub fn new(params: P, target_height: BlockHeight, build_config: BuildConfig) -> Self {
        let consensus_branch_id = BranchId::for_height(&params, target_height);
        // Default transaction version for the branch.
        let tx_version = match &build_config {
            BuildConfig::V7Coinbase(_) => TxVersion::V7,
            #[cfg(zcash_unstable = "nutachyon")]
            BuildConfig::Coinbase { .. } if consensus_branch_id == BranchId::NuTachyon => {
                TxVersion::V6
            }
            _ => TxVersion::suggested_for_branch(consensus_branch_id),
        };

        let sapling_config = build_config.sapling_builder_config(&params, target_height);
        let (kind, builders) = match build_config {
            BuildConfig::Standard {
                sapling_anchor,
                orchard_anchor,
                ironwood_anchor,
                orchard_padding,
                ironwood_padding,
            } => {
                let anchors = BundleAnchors::NONE
                    .with_sapling(sapling_anchor)
                    .with_orchard(orchard_anchor)
                    .with_ironwood(ironwood_anchor);
                let forms = default_forms(orchard_padding, ironwood_padding);
                let builders = BundleBuilders::standard::<_, Infallible>(
                    &params,
                    target_height,
                    tx_version,
                    anchors,
                    &forms,
                )
                .expect("a transactional bundle type with default flags is always representable");
                // Without a bundle builder there is no bundle, whatever the padding requires.
                let forms = forms.with_required_bundles(
                    orchard_padding.bundle_required && builders.orchard.is_some(),
                    ironwood_padding.bundle_required && builders.ironwood.is_some(),
                );
                let origin = FormOrigin::Default;
                (TransactionKind::Standard { forms, origin }, builders)
            }
            BuildConfig::Coinbase { miner_data } => {
                let builders = BundleBuilders {
                    sapling: sapling_config.map(|(bundle_type, anchor)| {
                        sapling::builder::Builder::new(
                            zip212_enforcement(&params, target_height),
                            bundle_type,
                            anchor,
                        )
                    }),
                    // From NU6.3, a coinbase transaction has no Orchard bundle. Every earlier
                    // version of an Orchard bundle permits transfers between addresses.
                    orchard: orchard_bundle_version(&params, target_height)
                        .filter(|v| *v != orchard::bundle::BundleVersion::orchard_v3())
                        .map(coinbase_action_bundle_builder),
                    ironwood: ironwood_bundle_version(tx_version)
                        .map(coinbase_action_bundle_builder),
                };
                (TransactionKind::Coinbase { miner_data }, builders)
            }
            BuildConfig::V7Coinbase(config) => {
                let builders = BundleBuilders {
                    sapling: None,
                    orchard: None,
                    ironwood: ironwood_bundle_version(tx_version)
                        .map(coinbase_action_bundle_builder),
                };
                (TransactionKind::V7Coinbase(config), builders)
            }
        };

        Self::from_bundle_builders(params, target_height, tx_version, kind, builders)
    }

    /// Creates a new `Builder` for a transaction that is not a coinbase transaction, whose shielded
    /// bundles have the forms that the caller states.
    ///
    /// Use this constructor if another component, such as a transaction proposal, decides the
    /// structure of the transaction. The builder adds no spend, output or action beyond the
    /// requested ones and those that the forms state, except for the halves of the actions of an
    /// Orchard bundle from NU6.3 (see [`ActionBundleForm`]). It then applies the consensus rules at
    /// `target_height`, and refuses the transaction if the forms break one of them. Of all forms,
    /// [`BundleForms::UNPADDED`] gives the smallest bundles that this builder can construct for the
    /// requested spends and outputs. [`BundleForms::DEFAULT`] gives the padding of [`Self::new`] with
    /// [`BundlePadding::DEFAULT`] for both the Orchard and the Ironwood bundle.
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `params`: the consensus parameters of the network.
    /// - `target_height`: the height of the block that the transaction targets.
    /// - `anchors`: the anchor of each shielded bundle. A consensus rule can restrict the height of
    ///   an anchor, and the builder cannot check such a restriction.
    /// - `forms`: the form of each shielded bundle. The form of a bundle that the transaction does
    ///   not have is ignored, unless the form requires the bundle.
    ///
    /// Outputs: the builder, with the default values that [`Self::new`] describes. Returns
    /// [`Error::OrchardBuilderNotAvailable`] or [`Error::IronwoodBuilderNotAvailable`] if a form
    /// requires a bundle that has no anchor, or whose value pool is not active at `target_height`.
    /// Returns [`Error::OrchardBuild`] or [`Error::IronwoodBuild`] if the flags of a bundle have no
    /// encoding.
    ///
    /// The methods of this builder return these errors about a form:
    /// - [`Error::OrchardRecipient`] or [`Error::IronwoodRecipient`] for an output in a bundle whose
    ///   form disables outputs, when the caller adds the output;
    /// - [`Error::SaplingBuilderNotAvailable`], [`Error::OrchardBuilderNotAvailable`] or
    ///   [`Error::IronwoodBuilderNotAvailable`] for a spend or an output in a value pool that is not
    ///   active at `target_height`, when the caller adds it;
    /// - [`Error::TargetIncompatible`] if the transaction version has no bundle of a value pool, and
    ///   the form of the bundle requires the bundle. Both [`Self::propose_version`] and the methods
    ///   that build the transaction return this error;
    /// - [`Error::NoInputs`] or [`Error::NoOutputs`], if the built transaction is of a version before
    ///   V7, and would have no input or no output;
    /// - [`Error::V7Consensus`], if the built transaction is a V7 transaction, and would have no input,
    ///   or neither an output nor a positive ZIP 233 amount.
    ///
    /// Side effects: None.
    pub fn new_with_forms<FE>(
        params: P,
        target_height: BlockHeight,
        anchors: BundleAnchors,
        forms: BundleForms,
    ) -> Result<Self, Error<FE>> {
        let consensus_branch_id = BranchId::for_height(&params, target_height);
        let tx_version = TxVersion::suggested_for_branch(consensus_branch_id);
        // The consensus rules can forbid a bundle of a pool that the consensus branch supports.
        let closures = PoolClosures::at_height(&params, target_height);
        let anchors = anchors.of_active_pools(&closures);
        let builders =
            BundleBuilders::standard(&params, target_height, tx_version, anchors, &forms)?;
        if forms.orchard().padding().bundle_required && builders.orchard.is_none() {
            return Err(Error::OrchardBuilderNotAvailable);
        }
        if forms.ironwood().padding().bundle_required && builders.ironwood.is_none() {
            return Err(Error::IronwoodBuilderNotAvailable);
        }
        let origin = FormOrigin::Stated;
        let kind = TransactionKind::Standard { forms, origin };
        Ok(Self::from_bundle_builders(
            params,
            target_height,
            tx_version,
            kind,
            builders,
        ))
    }

    /// Creates a `Builder` with these bundle builders, and with the default values that
    /// [`Self::new`] describes.
    fn from_bundle_builders(
        params: P,
        target_height: BlockHeight,
        tx_version: TxVersion,
        kind: TransactionKind,
        builders: BundleBuilders,
    ) -> Self {
        let consensus_branch_id = BranchId::for_height(&params, target_height);

        // # Consensus Rules
        //
        // > [NU5 onward] The `nExpiryHeight` field of a coinbase transaction MUST be equal to its
        // > block height.
        //
        // ## Notes
        //
        // We set the expiry height for coinbase txs to the block height regardless of the network
        // upgrade.
        let expiry_height = if kind.is_coinbase() {
            target_height
        } else {
            target_height + default_tx_expiry_delta(consensus_branch_id)
        };

        Builder {
            params,
            tx_version,
            consensus_branch_id,
            kind,
            target_height,
            lock_time: 0,
            expiry_height,
            zip233_amount: Zatoshis::ZERO,
            transparent_builder: TransparentBuilder::empty(),
            sapling_builder: builders.sapling,
            orchard_builder: builders.orchard,
            ironwood_builder: builders.ironwood,
            _progress_notifier: (),
        }
    }

    /// Sets the notifier channel, where progress of building the transaction is sent.
    ///
    /// An update is sent after every Sapling Spend or Output is computed, and the `u32`
    /// sent represents the total steps completed so far. It will eventually send number
    /// of spends + outputs. If there's an error building the transaction, the channel is
    /// closed.
    #[cfg(feature = "std")]
    pub fn with_progress_notifier(
        self,
        _progress_notifier: Sender<Progress>,
    ) -> Builder<P, Sender<Progress>> {
        Builder {
            params: self.params,
            tx_version: self.tx_version,
            consensus_branch_id: self.consensus_branch_id,
            kind: self.kind,
            target_height: self.target_height,
            lock_time: self.lock_time,
            expiry_height: self.expiry_height,
            zip233_amount: self.zip233_amount,
            transparent_builder: self.transparent_builder,
            sapling_builder: self.sapling_builder,
            orchard_builder: self.orchard_builder,
            ironwood_builder: self.ironwood_builder,
            _progress_notifier,
        }
    }
}

impl<P: consensus::Parameters, U> Builder<P, U> {
    /// Overrides the expiry height for the transaction under construction.
    ///
    /// For non-coinbase transactions, setting this to `BlockHeight::from(0)`
    /// disables transaction expiry. Coinbase builders reject overridden expiry
    /// heights that do not match the target block height.
    /// Non-coinbase V7 builders reject heights above 499,999,999 at version proposal
    /// and build time.
    ///
    /// Disabling expiry by setting the height to `BlockHeight::from(0)` is not
    /// recommended: non-expiring transactions are not yet well tested
    /// end-to-end and are known to cause bugs elsewhere in the stack. Callers
    /// should avoid a zero expiry height unless they specifically need it.
    pub fn with_expiry_height(mut self, expiry_height: BlockHeight) -> Self {
        self.expiry_height = expiry_height;
        self
    }

    /// Sets the lock time of the transaction under construction.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: `lock_time` defaults to zero (no lock). A nonzero value below
    /// 500,000,000 is a block height. Values at or above 500,000,000
    /// are Unix timestamps in seconds.
    ///
    /// Outputs: The builder with the specified lock time. For a nonzero lock
    /// time, the block height or applicable block time must strictly exceed
    /// the lock time. The last eligible height is the [expiry height](Self::with_expiry_height)
    /// unless expiry is disabled.
    ///
    /// A nonzero lock time requires a non-coinbase transaction with at least one
    /// transparent input (legacy or post-quantum); otherwise building the transaction
    /// fails with [`Error::LockTimeWithoutEligibleInput`]. When the lock time is
    /// nonzero, transparent inputs are built with the non-final sequence number
    /// `0xffff_fffe` so that the lock time takes effect under ZIP 248. Setting the
    /// lock time back to 0 restores final sequences (`u32::MAX`).
    ///
    /// If a height-based lock time equals or exceeds a nonzero expiry height,
    /// building the transaction fails with [`Error::EmptyMiningWindow`].
    ///
    /// For PCZT construction, use this method rather than modifying
    /// [`PcztParts::lock_time`] after calling [`Self::build_for_pczt`].
    ///
    /// Side effects: None.
    pub fn with_lock_time(mut self, lock_time: u32) -> Self {
        self.lock_time = lock_time;
        self.transparent_builder
            .set_input_sequence(if lock_time == 0 {
                u32::MAX
            } else {
                u32::MAX - 1
            });
        self
    }

    /// Verifies that a coinbase transaction's expiry height matches its target
    /// block height, as required for coinbase transactions.
    fn check_coinbase_expiry_height<FE, SE>(&self) -> Result<(), Error<FE, SE>> {
        if self.kind.is_coinbase() && self.expiry_height != self.target_height {
            Err(Error::CoinbaseExpiryHeightMismatch {
                target_height: self.target_height,
                expiry_height: self.expiry_height,
            })
        } else {
            Ok(())
        }
    }

    /// Checks that a transparent input can enforce a nonzero lock time and
    /// that a height-based lock leaves at least one block before expiry.
    fn check_lock_time<FE, SE>(&self) -> Result<(), Error<FE, SE>> {
        if self.lock_time == 0 {
            return Ok(());
        }
        #[cfg(feature = "transparent-inputs")]
        let has_transparent_input = !self.transparent_builder.inputs().is_empty()
            || !self.transparent_builder.pq_inputs().is_empty();
        #[cfg(not(feature = "transparent-inputs"))]
        let has_transparent_input = false;

        if self.kind.is_coinbase() || !has_transparent_input {
            Err(Error::LockTimeWithoutEligibleInput {
                lock_time: self.lock_time,
            })
        } else if self.lock_time <= zip248::MAX_EXPIRY_HEIGHT
            && u32::from(self.expiry_height) != 0
            && self.lock_time >= u32::from(self.expiry_height)
        {
            Err(Error::EmptyMiningWindow {
                lock_height: BlockHeight::from_u32(self.lock_time),
                expiry_height: self.expiry_height,
            })
        } else {
            Ok(())
        }
    }

    /// Refuses Sapling outputs worth more than the Sapling spends when the closure state of
    /// Sapling at the target height forbids this.
    fn check_sapling_pool_deposit<FE, SE>(&self) -> Result<(), Error<FE, SE>>
    where
        P: consensus::Parameters,
    {
        let value_balance = sapling_value_balance(self.sapling_builder.as_ref())?;
        check_sapling_pool_deposit(&self.params, self.target_height, value_balance)
    }

    /// Refuses a transaction without inputs or without outputs, if the caller stated the forms of its
    /// bundles.
    ///
    /// Returns [`Error::NoInputs`] or [`Error::NoOutputs`] for such a transaction of a version before
    /// V7, and [`Error::Fee`] if a bundle cannot have the spends and outputs added so far. Another
    /// check refuses such a V7 transaction.
    fn check_transaction_sides<FE, SE>(&self) -> Result<(), Error<FE, SE>> {
        match &self.kind {
            TransactionKind::Standard {
                forms,
                origin: FormOrigin::Stated,
            } => {
                let counts = self
                    .shielded_counts()
                    .map_err(|e| Error::Fee(FeeError::from(e)))?;
                // The sums do not overflow: the length of a slice of a type that is not zero-sized
                // is at most `isize::MAX`.
                #[cfg(feature = "transparent-inputs")]
                let inputs = self.transparent_builder.inputs().len()
                    + self.transparent_builder.pq_inputs().len();
                #[cfg(not(feature = "transparent-inputs"))]
                let inputs = 0;
                let outputs = self.transparent_builder.outputs().len()
                    + self.transparent_builder.pq_outputs().len();
                check_transaction_sides(
                    self.tx_version,
                    &SideCounts::inputs(inputs, &counts),
                    &SideCounts::outputs(outputs, &counts, forms),
                )
            }
            TransactionKind::Standard {
                origin: FormOrigin::Default,
                ..
            }
            | TransactionKind::Coinbase { .. }
            | TransactionKind::V7Coinbase(_) => Ok(()),
        }
    }

    /// Adds an Orchard note to be spent in this bundle.
    ///
    /// Returns an error if the given Merkle path does not have the required anchor for
    /// the given note.
    pub fn add_orchard_spend<FE>(
        &mut self,
        fvk: orchard::keys::FullViewingKey,
        note: orchard::Note,
        merkle_path: orchard::tree::MerklePath,
    ) -> Result<(), Error<FE>> {
        if let Some(builder) = self.orchard_builder.as_mut() {
            builder.add_spend(fvk, note, merkle_path)?;
            Ok(())
        } else {
            Err(Error::OrchardBuilderNotAvailable)
        }
    }

    /// Adds an Orchard recipient to the transaction.
    pub fn add_orchard_output<FE>(
        &mut self,
        ovk: Option<orchard::keys::OutgoingViewingKey>,
        recipient: orchard::Address,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.orchard_builder
            .as_mut()
            .ok_or(Error::OrchardBuilderNotAvailable)?
            .add_output(
                ovk,
                recipient,
                orchard::value::NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::OrchardRecipient)
    }

    /// Adds a wallet-controlled Orchard change output to the transaction.
    ///
    /// Returns [`Error::OrchardBuilderNotAvailable`] if this builder is not
    /// configured with an Orchard bundle builder. Returns
    /// [`Error::OrchardRecipient`] if the Orchard builder rejects the recipient
    /// or cannot construct the output.
    pub fn add_orchard_change_output<FE>(
        &mut self,
        fvk: orchard::keys::FullViewingKey,
        ovk: Option<orchard::keys::OutgoingViewingKey>,
        recipient: orchard::Address,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.orchard_builder
            .as_mut()
            .ok_or(Error::OrchardBuilderNotAvailable)?
            .add_change_output(
                fvk,
                ovk,
                recipient,
                orchard::value::NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::OrchardRecipient)
    }

    /// Adds an Ironwood note to be spent in this bundle.
    ///
    /// The note must use [`orchard::note::NoteVersion::V3`], the Ironwood
    /// note plaintext format.
    ///
    /// Returns an error if the given note has an unsupported version, or if
    /// the given Merkle path does not have the required Ironwood anchor for the
    /// note.
    pub fn add_ironwood_spend<FE>(
        &mut self,
        fvk: orchard::keys::FullViewingKey,
        note: orchard::Note,
        merkle_path: orchard::tree::MerklePath,
    ) -> Result<(), Error<FE>> {
        let builder = self
            .ironwood_builder
            .as_mut()
            .ok_or(Error::IronwoodBuilderNotAvailable)?;

        if note.version() != orchard::note::NoteVersion::V3 {
            return Err(Error::IronwoodSpendUnsupportedNoteVersion(note.version()));
        }

        builder
            .add_spend(fvk, note, merkle_path)
            .map_err(Error::IronwoodSpend)?;
        Ok(())
    }

    /// Adds an Ironwood recipient to the transaction.
    ///
    /// This uses [`orchard::note::NoteVersion::V3`], the Ironwood note
    /// plaintext format.
    pub fn add_ironwood_output<FE>(
        &mut self,
        ovk: Option<orchard::keys::OutgoingViewingKey>,
        recipient: orchard::Address,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.ironwood_builder
            .as_mut()
            .ok_or(Error::IronwoodBuilderNotAvailable)?
            .add_output(
                ovk,
                recipient,
                orchard::value::NoteValue::from_raw(value.into()),
                memo.into_bytes(),
            )
            .map_err(Error::IronwoodRecipient)
    }

    /// Adds a Sapling note to be spent in this transaction.
    ///
    /// Returns an error if the given Merkle path does not have the same anchor as the
    /// paths for previous Sapling notes.
    pub fn add_sapling_spend<FE>(
        &mut self,
        fvk: sapling::keys::FullViewingKey,
        note: Note,
        merkle_path: sapling::MerklePath,
    ) -> Result<(), Error<FE>> {
        if let Some(builder) = self.sapling_builder.as_mut() {
            builder.add_spend(fvk, note, merkle_path)?;
            Ok(())
        } else {
            Err(Error::SaplingBuilderNotAvailable)
        }
    }

    /// Adds a Sapling address to send funds to.
    pub fn add_sapling_output<FE>(
        &mut self,
        ovk: Option<sapling::keys::OutgoingViewingKey>,
        to: PaymentAddress,
        value: Zatoshis,
        memo: MemoBytes,
    ) -> Result<(), Error<FE>> {
        self.sapling_builder
            .as_mut()
            .ok_or(Error::SaplingBuilderNotAvailable)?
            .add_output(
                ovk,
                to,
                sapling::value::NoteValue::from_raw(u64::from(value)),
                memo.into_bytes(),
            )
            .map_err(Error::SaplingBuild)
    }

    /// Adds a transparent coin to be spent in this transaction.
    #[cfg(feature = "transparent-inputs")]
    pub fn add_transparent_input(&mut self, input: TransparentInputInfo<Zatoshis>) {
        self.transparent_builder.add_input(input)
    }

    /// Adds a validated PQ coin to be spent, in independent PQ input order.
    ///
    /// Building requires V7 and NU8 activation. Select V7 explicitly with
    /// [`Self::propose_version`]. A coinbase transaction cannot spend a PQ coin, so
    /// building a [`BuildConfig::V7Coinbase`] transaction with a PQ input returns
    /// [`Error::V7Consensus`].
    #[cfg(feature = "transparent-inputs")]
    pub fn add_transparent_pq_input(&mut self, input: PqInputInfo<Zatoshis>) {
        self.transparent_builder.add_pq_input(input);
    }

    /// Adds a PQ output, in insertion order.
    ///
    /// Building requires V7 and NU8 activation. Select V7 explicitly with
    /// [`Self::propose_version`]; a [`BuildConfig::V7Coinbase`] builder always builds V7.
    pub fn add_transparent_pq_output(&mut self, output: pq::Output<Zatoshis>) {
        self.transparent_builder.add_pq_output(output);
    }

    /// Adds a transparent P2PKH coin to be spent in this transaction.
    #[cfg(feature = "transparent-inputs")]
    pub fn add_transparent_p2pkh_input(
        &mut self,
        pubkey: secp256k1::PublicKey,
        utxo: transparent::bundle::OutPoint,
        coin: TxOut<Zatoshis>,
    ) -> Result<(), transparent::builder::Error> {
        self.transparent_builder.add_p2pkh_input(pubkey, utxo, coin)
    }

    /// Adds a transparent P2SH coin to be spent in this transaction.
    #[cfg(feature = "transparent-inputs")]
    pub fn add_transparent_p2sh_input(
        &mut self,
        redeem_script: script::FromChain,
        utxo: transparent::bundle::OutPoint,
        coin: TxOut<Zatoshis>,
    ) -> Result<(), transparent::builder::Error> {
        self.transparent_builder
            .add_p2sh_input(redeem_script, utxo, coin)
    }

    /// Adds a transparent address to send funds to.
    pub fn add_transparent_output(
        &mut self,
        to: &TransparentAddress,
        value: Zatoshis,
    ) -> Result<(), transparent::builder::Error> {
        self.transparent_builder.add_output(to, value)
    }

    /// Adds a zero-value transparent "null data" (`OP_RETURN`) output that carries
    /// `data`.
    ///
    /// Returns [`Error::NullDataTooLong`] if `data` is longer than 80 bytes.
    pub fn add_transparent_null_data_output<FE>(&mut self, data: &[u8]) -> Result<(), Error<FE>> {
        if data.len() > MAX_OP_RETURN_RELAY_BYTES {
            return Err(Error::NullDataTooLong {
                actual: data.len(),
                limit: MAX_OP_RETURN_RELAY_BYTES,
            });
        }

        let script = script::Component(vec![
            op::RETURN,
            op::push_value(data).expect("length checked"),
        ]);

        self.transparent_builder
            .add_script_output(&script, Zatoshis::ZERO);
        Ok(())
    }

    /// Returns the sum of the transparent, Sapling, Orchard, Ironwood, and any
    /// experimental ZIP 233 value balances.
    fn value_balance(&self) -> Result<ZatBalance, BalanceError> {
        let value_balances = [
            transparent_value_balance(&self.transparent_builder)?,
            sapling_value_balance(self.sapling_builder.as_ref())?,
            action_value_balance(self.orchard_builder.as_ref())?,
            action_value_balance(self.ironwood_builder.as_ref())?,
            -ZatBalance::from(self.zip233_amount),
        ];

        value_balances
            .into_iter()
            .sum::<Option<_>>()
            .ok_or(BalanceError::Overflow)
    }

    /// Reports the calculated fee given the specified fee rule.
    ///
    /// This fee is a function of the spends and outputs that have been added to the builder,
    /// pursuant to the specified [`FeeRule`].
    pub fn get_fee<FR: FeeRule>(&self, fee_rule: &FR) -> Result<Zatoshis, FeeError<FR::Error>> {
        #[cfg(feature = "transparent-inputs")]
        let transparent_inputs = self.transparent_builder.inputs();

        #[cfg(not(feature = "transparent-inputs"))]
        let transparent_inputs: &[Infallible] = &[];

        let transparent_input_sizes = transparent_inputs
            .iter()
            .map(|i| i.serialized_size(self.tx_version));
        #[cfg(feature = "transparent-inputs")]
        let transparent_input_sizes = transparent_input_sizes.chain(
            self.transparent_builder
                .pq_inputs()
                .iter()
                .map(|i| i.serialized_size(self.tx_version)),
        );

        let counts = self.shielded_counts()?;

        fee_rule
            .fee_required(
                &self.params,
                self.target_height,
                transparent_input_sizes,
                self.transparent_builder
                    .outputs()
                    .iter()
                    .map(OutputView::serialized_size)
                    .chain(
                        self.transparent_builder
                            .pq_outputs()
                            .iter()
                            .map(OutputView::serialized_size),
                    ),
                counts.sapling_spends(),
                counts.sapling_outputs(),
                counts.orchard_actions(),
                counts.ironwood_actions(),
            )
            .map_err(FeeError::FeeRule)
    }

    /// Returns the numbers of spends, outputs and actions that the built bundles will have, dummies
    /// included, or the reason why no bundle can have the spends and outputs added so far.
    fn shielded_counts(&self) -> Result<ShieldedCounts, UnsatisfiableForm> {
        let action_contents = |builder: &Option<orchard::builder::Builder>| {
            builder
                .as_ref()
                .map_or_else(BundleContents::default, BundleContents::from)
        };
        let contents = ShieldedContents::EMPTY
            .with_sapling(
                self.sapling_builder
                    .as_ref()
                    .map_or_else(BundleContents::default, BundleContents::from),
            )
            .with_orchard(action_contents(&self.orchard_builder))
            .with_ironwood(action_contents(&self.ironwood_builder));
        match &self.kind {
            TransactionKind::Standard { forms, .. } => {
                forms.shielded_counts(self.consensus_branch_id, &contents)
            }
            TransactionKind::Coinbase { .. } | TransactionKind::V7Coinbase(_) => {
                coinbase_shielded_counts(&contents)
            }
        }
    }

    /// Sets the amount that the transaction removes from circulation under [ZIP 233].
    ///
    /// Inputs: `zip233_amount` is the amount to remove. The default is zero.
    ///
    /// Outputs: none. A nonzero amount is checked when the transaction is built:
    /// - With the `circuits` feature, `Self::build` returns
    ///   [`Error::TargetIncompatible`] if the target transaction version cannot carry the amount
    ///   in the target consensus branch. Only the V7 format can, so select it with
    ///   [`Self::propose_version`].
    /// - [`Self::build_for_pczt`] returns [`Error::Zip233UnsupportedByPczt`] unless
    ///   the transaction uses V7.
    ///
    /// Side effects: the amount counts as a transaction output when the builder balances
    /// the transaction.
    ///
    /// [ZIP 233]: https://zips.z.cash/zip-0233
    pub fn set_zip233_amount(&mut self, zip233_amount: Zatoshis) {
        self.zip233_amount = zip233_amount;
    }
}

/// Returns the value of the transparent inputs added to `builder`, minus the value of
/// its transparent outputs.
fn transparent_value_balance(
    builder: &TransparentBuilder<Zatoshis>,
) -> Result<ZatBalance, BalanceError> {
    #[cfg(feature = "transparent-inputs")]
    let inputs = builder
        .inputs()
        .iter()
        .map(InputView::value)
        .chain(builder.pq_inputs().iter().map(InputView::value));

    #[cfg(not(feature = "transparent-inputs"))]
    let inputs = core::iter::empty();

    transparent_balance_from_values(
        inputs,
        builder
            .outputs()
            .iter()
            .map(|output| output.value())
            .chain(builder.pq_outputs().iter().map(|output| output.value())),
    )
}

fn transparent_balance_from_values(
    inputs: impl Iterator<Item = Zatoshis>,
    outputs: impl Iterator<Item = Zatoshis>,
) -> Result<ZatBalance, BalanceError> {
    let input_sum = inputs
        .sum::<Option<Zatoshis>>()
        .ok_or(BalanceError::Overflow)?;
    let output_sum = outputs
        .sum::<Option<Zatoshis>>()
        .ok_or(BalanceError::Overflow)?;

    (ZatBalance::from(input_sum) - ZatBalance::from(output_sum)).ok_or(BalanceError::Underflow)
}

impl<P: consensus::Parameters, U: sapling::builder::ProverProgress> Builder<P, U> {
    /// Builds a transaction from the configured spends and outputs.
    ///
    /// Upon success, returns a [`BuildResult`] containing:
    ///
    /// - the [final transaction],
    /// - the [Sapling metadata], and
    /// - the [Orchard metadata]
    ///
    /// generated during the build process.
    ///
    /// Non-coinbase V7 transactions reject expiry heights above 499,999,999 before
    /// proving or signing. V7 coinbases must exhaust the available subsidy and fees.
    /// Coinbase builds ignore `fee_rule`; v7 collected fees come from their configuration.
    /// Returns `Error::CoinbaseBlockHeightMismatch` for a v7 bundle at the wrong height,
    /// or `Error::V7Consensus` for a transaction-local v7 rule violation.
    /// Returns [`Error::Balance`] if the value of the Sapling spends minus the value of the Sapling
    /// outputs is outside the range of a [`ZatBalance`].
    /// For a value in this range, and when NU8 is active at the target height, returns
    /// [`Error::SaplingPoolDeposit`] if the Sapling outputs are worth more than the Sapling
    /// spends. Both errors come before proving.
    /// When NU6.3 is active at the target height, and the Orchard change outputs are worth more than
    /// the Orchard spends, returns [`Error::OrchardPoolDeposit`], or [`Error::V7Consensus`] for a V7
    /// transaction. This error also comes before proving.
    /// If the caller stated the forms of the bundles, returns [`Error::NoInputs`] or
    /// [`Error::NoOutputs`] before proving for a transaction of a version before V7 without inputs
    /// or without outputs.
    /// Returns [`Error::Digest`] if digest precomputation fails, including when a V7
    /// effecting payload exceeds its per-entry size limit. Returns [`Error::Transaction`]
    /// if serialization fails, including for oversized authorizing payloads.
    /// `pq_signer` supplies PQ input signatures; callers without PQ inputs can pass
    /// [`transparent::builder::NoPqKeys`]. A missing key returns
    /// [`Error::TransparentBuild`] with [`transparent::builder::Error::MissingSigningKey`].
    /// A failure of `pq_signer` returns [`Error::PqSigner`] with the signer's error.
    /// A nonzero lock time without an eligible transparent input returns
    /// [`Error::LockTimeWithoutEligibleInput`].
    /// A height-based lock time at or above a nonzero expiry height returns
    /// [`Error::EmptyMiningWindow`].
    ///
    /// [Sapling metadata]: ::sapling::builder::SaplingMetadata
    /// [Orchard metadata]: ::orchard::builder::BundleMetadata
    /// [final transaction]: Transaction
    #[allow(clippy::too_many_arguments)]
    #[cfg(feature = "circuits")]
    pub fn build<
        R: Rng + CryptoRng,
        SP: SpendProver,
        OP: OutputProver,
        FR: FeeRule,
        S: PqSigner,
    >(
        self,
        transparent_signing_set: &TransparentSigningSet,
        pq_signer: &S,
        sapling_extsks: &[sapling::zip32::ExtendedSpendingKey],
        orchard_saks: &[orchard::keys::SpendAuthorizingKey],
        rng: R,
        spend_prover: &SP,
        output_prover: &OP,
        fee_rule: &FR,
    ) -> Result<BuildResult, Error<FR::Error, S::Error>> {
        self.check_lock_time::<FR::Error, S::Error>()?;
        match &self.kind {
            TransactionKind::V7Coinbase(_) => self.build_internal::<Unauthorized, _, _, _, _, _>(
                |b| Ok(b.build()),
                |b, sighash_data| {
                    authorize_transparent(b, sighash_data, transparent_signing_set, pq_signer)
                },
                &[],
                &[],
                rng,
                spend_prover,
                output_prover,
                None,
            ),
            TransactionKind::Coinbase { miner_data } => {
                let target_height = self.target_height;
                let miner_data = miner_data.clone();

                self.build_internal::<Coinbase, _, _, _, _, _>(
                    |b| {
                        coinbase::build_transparent_bundle(b, target_height, miner_data)
                            .map(Some)
                            .map_err(Error::Coinbase)
                    },
                    |b, _| Ok(b.clone().map_authorization(coinbase::Coinbase)),
                    &[],
                    &[],
                    rng,
                    spend_prover,
                    output_prover,
                    None,
                )
            }
            TransactionKind::Standard { .. } => {
                let fee = self.get_fee(fee_rule).map_err(Error::Fee)?;

                self.build_internal::<Unauthorized, _, _, _, _, _>(
                    |b| Ok(b.build()),
                    |b, sighash_data| {
                        authorize_transparent(b, sighash_data, transparent_signing_set, pq_signer)
                    },
                    sapling_extsks,
                    orchard_saks,
                    rng,
                    spend_prover,
                    output_prover,
                    Some(fee),
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(feature = "circuits")]
    fn build_internal<A, R, SP, OP, FE, SE>(
        self,
        build_transparent: impl FnOnce(
            TransparentBuilder<Zatoshis>,
        ) -> Result<
            Option<::transparent::bundle::Bundle<A::TransparentAuth, Zatoshis>>,
            Error<FE, SE>,
        >,
        authorize_transparent: impl FnOnce(
            &TransactionTransparentBundle<A::TransparentAuth, Zatoshis>,
            BuilderSighashData<'_, A>,
        ) -> Result<
            TransactionTransparentBundle<transparent::bundle::Authorized, Zatoshis>,
            Error<FE, SE>,
        >,
        sapling_extsks: &[sapling::zip32::ExtendedSpendingKey],
        orchard_saks: &[orchard::keys::SpendAuthorizingKey],
        mut rng: R,
        spend_prover: &SP,
        output_prover: &OP,
        fee: Option<Zatoshis>,
    ) -> Result<BuildResult, Error<FE, SE>>
    where
        A: Authorization<
                SaplingAuth = sapling::builder::InProgress<
                    sapling::builder::Proven,
                    sapling::builder::Unsigned,
                >,
                OrchardAuth = orchard::builder::InProgress<
                    orchard::builder::Unproven,
                    orchard::builder::Unauthorized,
                >,
            >,
        A::TransparentAuth: TransparentAuthorizingContext<Zatoshis>,
        R: Rng + CryptoRng,
        SP: SpendProver,
        OP: OutputProver,
    {
        self.check_version_compatibility::<FE, SE>(self.tx_version)?;
        self.check_coinbase_expiry_height::<FE, SE>()?;
        self.check_sapling_pool_deposit::<FE, SE>()?;
        self.check_transaction_sides::<FE, SE>()?;

        //
        // Consistency checks
        //

        assert_eq!(self.kind.is_coinbase(), fee.is_none());
        let coinbase_bundle = if let TransactionKind::V7Coinbase(config) = &self.kind {
            if config.bundle.block_height() != self.target_height {
                return Err(Error::CoinbaseBlockHeightMismatch {
                    target_height: self.target_height,
                    block_height: config.bundle.block_height(),
                });
            }
            // The consensus rule counts legacy and PQ inputs together.
            #[cfg(feature = "transparent-inputs")]
            {
                let tx_in_count = self.transparent_builder.inputs().len()
                    + self.transparent_builder.pq_inputs().len();
                if tx_in_count != 0 {
                    return Err(Error::V7Consensus(
                        super::V7ConsensusError::CoinbaseTransparentInputs { tx_in_count },
                    ));
                }
            }
            Some(config.bundle.clone())
        } else {
            None
        };
        let balance_after_fees = if let TransactionKind::V7Coinbase(config) = &self.kind {
            // Add the signed coinbase delta before fees so a negative delta does not
            // require an intermediate gross reward outside the monetary range.
            Some(
                (self.value_balance()? + config.bundle.value_pool_delta(config.transaction_fees))
                    .and_then(|balance| balance + config.transaction_fees)
                    .ok_or(BalanceError::Overflow)?,
            )
        } else {
            fee.map(|fee| (self.value_balance()? - fee).ok_or(BalanceError::Underflow))
                .transpose()?
        };
        if let Some(balance_after_fees) = balance_after_fees {
            // After fees are accounted for, the value balance of the transaction must be zero.
            match balance_after_fees.cmp(&ZatBalance::zero()) {
                Ordering::Less => {
                    return Err(Error::InsufficientFunds(-balance_after_fees));
                }
                Ordering::Greater => {
                    return Err(Error::ChangeRequired(balance_after_fees));
                }
                Ordering::Equal => (),
            };
        }
        // This check follows those of the fee and of the balance. A transaction that fails one of them
        // is refused with the same error whether or not it also fails this check.
        check_orchard_pool_deposit(
            &self.params,
            self.target_height,
            self.tx_version,
            action_value_balance(self.orchard_builder.as_ref())?,
        )?;

        // Captured before the builder is consumed: only the v7 value pool delta
        // map records the transparent pool's delta, and it is not recoverable
        // from the authorized bundle (which records no input values).
        let transparent_value_balance = transparent_value_balance(&self.transparent_builder)?;
        let transparent_bundle = build_transparent(self.transparent_builder)?;

        let (sapling_bundle, sapling_meta) = match self
            .sapling_builder
            .and_then(|builder| {
                builder
                    .build::<SP, OP, _, _>(sapling_extsks, &mut rng)
                    .map_err(Error::SaplingBuild)
                    .transpose()
                    .map(|res| {
                        res.map(|(bundle, sapling_meta)| {
                            // We need to create proofs before signatures, because we still support
                            // creating V4 transactions, which commit to the Sapling proofs in the
                            // transaction digest.
                            (
                                bundle.create_proofs(
                                    spend_prover,
                                    output_prover,
                                    &mut rng,
                                    self._progress_notifier,
                                ),
                                sapling_meta,
                            )
                        })
                    })
            })
            .transpose()?
        {
            Some((bundle, meta)) => (Some(bundle), meta),
            None => (None, SaplingMetadata::empty()),
        };

        let (orchard_bundle, orchard_meta) = match self
            .orchard_builder
            .and_then(|builder| {
                builder
                    .build(&mut rng)
                    .map_err(Error::OrchardBuild)
                    .transpose()
            })
            .transpose()?
        {
            Some((bundle, meta)) => (Some(bundle), meta),
            None => (None, orchard::builder::BundleMetadata::empty()),
        };

        let (ironwood_bundle, ironwood_meta) = match self
            .ironwood_builder
            .and_then(|builder| {
                builder
                    .build(&mut rng)
                    .map_err(Error::IronwoodBuild)
                    .transpose()
            })
            .transpose()?
        {
            Some((bundle, meta)) => (Some(bundle), meta),
            None => (None, orchard::builder::BundleMetadata::empty()),
        };

        // Build value pool deltas from bundle value_balances. The shielded
        // entries are derived for every version, because a legacy format can
        // only carry the entries its bundles imply. The transparent entry and
        // the fee entry are v7-only: legacy formats encode the fee implicitly.
        let is_v7 = self.tx_version == TxVersion::V7;
        let coinbase = match &self.kind {
            TransactionKind::V7Coinbase(config) => Some(config),
            _ => None,
        };
        let entries = [
            is_v7.then_some((zip248::BundleType::TRANSPARENT, transparent_value_balance)),
            sapling_bundle
                .as_ref()
                .map(|b| (zip248::BundleType::SAPLING, *b.value_balance())),
            orchard_bundle
                .as_ref()
                .map(|b| (zip248::BundleType::ORCHARD, *b.value_balance())),
            ironwood_bundle
                .as_ref()
                .map(|b| (zip248::BundleType::IRONWOOD, *b.value_balance())),
            coinbase.map(|c| {
                (
                    zip248::BundleType::COINBASE,
                    c.bundle.value_pool_delta(c.transaction_fees),
                )
            }),
            if let Some(config) = coinbase {
                Some((zip248::BundleType::FEE, config.transaction_fees.into()))
            } else {
                fee.filter(|_| is_v7)
                    .map(|value| (zip248::BundleType::FEE, -value))
            },
            Some((zip248::BundleType::ZIP233_NSM, -self.zip233_amount)),
        ];
        let vp_deltas = zip248::ValuePoolDeltas::from_entries(entries.into_iter().flatten().map(
            |(ty, value)| {
                (
                    zip248::BundleId::new(ty, zip248::BundleVariant::DEFAULT),
                    value,
                )
            },
        ))
        .expect("derived entries have distinct bundle types");

        // We don't support constructing Sprout bundles.
        //
        // # Consensus
        //
        // > A coinbase transaction MUST NOT have any JoinSplit descriptions.
        //
        // > A coinbase transaction MUST NOT have any Spend descriptions.
        //
        // <https://zips.z.cash/protocol/protocol.pdf#txnconsensus>
        let unauthed_tx: TransactionData<A> = TransactionData::from_parts_with_value_pool_deltas(
            self.tx_version,
            self.consensus_branch_id,
            self.lock_time,
            self.expiry_height,
            vp_deltas,
            transparent_bundle,
            None,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
            coinbase_bundle,
            Default::default(),
        )
        .expect("builder constructs only recognized bundles with empty unrecognized maps");
        if is_v7 {
            check_v7_signature_counts::<_, FE, SE>(&unauthed_tx)?;
            unauthed_tx
                .check_v7_contextual_rules(&self.params, self.target_height)
                .map_err(Error::V7Consensus)?;
        }

        //
        // Signatures -- everything but the signatures must already have been added.
        //
        // Version 7 signs a distinct digest per shielded Spend, action and binding
        // signature, so compute them before the transaction is consumed. Earlier versions
        // sign one digest shared by every shielded bundle and input.
        let (mut unauthed_tx, transparent_bundle, v7_shielded_sighashes, shielded_sig_commitment) =
            if is_v7 {
                let cache = V7SighashData::from_authorizing_context(&unauthed_tx, &())
                    .map_err(Error::Digest)?;
                let shielded = V7ShieldedSighashes {
                    sapling: unauthed_tx
                        .sapling_bundle()
                        .map(|b| {
                            per_index_sighashes(
                                &cache,
                                b.shielded_spends().len(),
                                |index| V7SignatureContext::SaplingSpend { index },
                                V7SignatureContext::SaplingBinding,
                            )
                        })
                        .transpose()
                        .map_err(Error::Sighash)?,
                    orchard: unauthed_tx
                        .orchard_bundle()
                        .map(|b| {
                            per_index_sighashes(
                                &cache,
                                b.actions().len(),
                                |index| V7SignatureContext::OrchardAction { index },
                                V7SignatureContext::OrchardBinding,
                            )
                        })
                        .transpose()
                        .map_err(Error::Sighash)?,
                    ironwood: unauthed_tx
                        .ironwood_bundle()
                        .map(|b| {
                            per_index_sighashes(
                                &cache,
                                b.actions().len(),
                                |index| V7SignatureContext::IronwoodAction { index },
                                V7SignatureContext::IronwoodBinding,
                            )
                        })
                        .transpose()
                        .map_err(Error::Sighash)?,
                };
                let transparent = unauthed_tx
                    .transparent_bundle()
                    .map(|b| authorize_transparent(b, BuilderSighashData::V7(&cache)))
                    .transpose()?;
                (unauthed_tx, transparent, Some(shielded), None)
            } else {
                let cache = PrecomputedSighashData::new(unauthed_tx, &()).map_err(Error::Digest)?;
                let shielded = *cache
                    .signature_hash(&SignableInput::Shielded)
                    .map_err(Error::Sighash)?
                    .as_ref();
                let transparent = cache
                    .tx()
                    .transparent_bundle()
                    .map(|b| authorize_transparent(b, BuilderSighashData::PreV7(&cache)))
                    .transpose()?;
                (cache.into_tx(), transparent, None, Some(shielded))
            };

        let sapling_asks = sapling_extsks
            .iter()
            .map(|extsk| extsk.expsk().ask().clone())
            .collect::<Vec<_>>();
        let sapling_bundle = unauthed_tx
            .take_sapling()
            .map(|b| {
                if let Some(sighashes) = v7_shielded_sighashes
                    .as_ref()
                    .and_then(|s| s.sapling.as_ref())
                {
                    return b.apply_signatures_with_sighashes(
                        &mut rng,
                        &sighashes.per_index,
                        sighashes.binding,
                        &sapling_asks,
                    );
                }
                b.apply_signatures(
                    &mut rng,
                    *shielded_sig_commitment
                        .as_ref()
                        .expect("pre-v7 signs a shared shielded digest"),
                    &sapling_asks,
                )
            })
            .transpose()
            .map_err(Error::SaplingBuild)?;

        // The Orchard and Ironwood circuit version is fixed by the transaction's
        // consensus branch (both pools share the post-NU6.3 circuit), so derive it
        // once from the branch rather than from a bundle. Only obtain the key when
        // an Orchard or Ironwood bundle is actually present.
        let orchard_circuit_version = {
            let build_proving_key =
                unauthed_tx.orchard_bundle().is_some() || unauthed_tx.ironwood_bundle().is_some();
            build_proving_key.then(|| {
                bundle_version_for_branch(
                    unauthed_tx.consensus_branch_id,
                    orchard::ValuePool::Orchard,
                )
                .expect("an Orchard or Ironwood bundle implies an NU5+ consensus branch")
                .circuit_version()
            })
        };

        // Reuse a process-wide cached proving key rather than reconstructing it on
        // every `build` call. See `cached_orchard_proving_key`.
        #[cfg(feature = "std")]
        let orchard_proving_key: Option<&orchard::circuit::ProvingKey> =
            orchard_circuit_version.map(cached_orchard_proving_key);
        // Without `std` there is no thread-safe cache; build the key once for this
        // transaction. (Proving requires `std` in practice, so this path does not
        // run when actually creating proofs.)
        #[cfg(not(feature = "std"))]
        let orchard_proving_key_storage =
            orchard_circuit_version.map(orchard::circuit::ProvingKey::build);
        #[cfg(not(feature = "std"))]
        let orchard_proving_key: Option<&orchard::circuit::ProvingKey> =
            orchard_proving_key_storage.as_ref();

        let orchard_bundle = unauthed_tx
            .take_orchard()
            .map(|b| {
                b.create_proof(
                    orchard_proving_key
                        .expect("proving key is built when an Orchard bundle is present"),
                    &mut rng,
                )
                .and_then(|b| {
                    if let Some(sighashes) = v7_shielded_sighashes
                        .as_ref()
                        .and_then(|s| s.orchard.as_ref())
                    {
                        return b.apply_signatures_with_sighashes(
                            &mut rng,
                            &sighashes.per_index,
                            sighashes.binding,
                            orchard_saks,
                        );
                    }
                    b.apply_signatures(
                        &mut rng,
                        *shielded_sig_commitment
                            .as_ref()
                            .expect("pre-v7 signs a shared shielded digest"),
                        orchard_saks,
                    )
                })
            })
            .transpose()
            .map_err(Error::OrchardBuild)?;

        let ironwood_bundle = unauthed_tx
            .take_ironwood()
            .map(|b| {
                b.create_proof(
                    orchard_proving_key
                        .expect("proving key is built when an Ironwood bundle is present"),
                    &mut rng,
                )
                .and_then(|b| {
                    // Ironwood actions use the Orchard bundle type and the same
                    // Orchard spend authority. The `IronwoodNu6_3Onward` pool
                    // restrictions select the Ironwood circuit and flag rules;
                    // `apply_signatures` only signs actions whose `ak` matches
                    // a supplied spend authorizing key.
                    if let Some(sighashes) = v7_shielded_sighashes
                        .as_ref()
                        .and_then(|s| s.ironwood.as_ref())
                    {
                        return b.apply_signatures_with_sighashes(
                            &mut rng,
                            &sighashes.per_index,
                            sighashes.binding,
                            orchard_saks,
                        );
                    }
                    b.apply_signatures(
                        &mut rng,
                        *shielded_sig_commitment
                            .as_ref()
                            .expect("pre-v7 signs a shared shielded digest"),
                        orchard_saks,
                    )
                })
            })
            .transpose()
            .map_err(Error::IronwoodBuild)?;

        // Reassemble the authorized bundles, preserving the value pool deltas
        // computed for the unauthorized transaction (they commit to the fee and
        // the shielded value balances, which authorization does not change).
        // We don't support constructing Sprout bundles.
        let authorized_tx = TransactionData::from_parts_with_value_pool_deltas(
            unauthed_tx.version(),
            unauthed_tx.consensus_branch_id(),
            unauthed_tx.lock_time(),
            unauthed_tx.expiry_height(),
            unauthed_tx.value_pool_deltas().clone(),
            transparent_bundle,
            None,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
            unauthed_tx.coinbase_bundle().cloned(),
            Default::default(),
        )
        .expect("builder constructs only recognized bundles with empty unrecognized maps");

        // V7 freezing also validates the serialized bundle payload sizes.
        Ok(BuildResult {
            transaction: authorized_tx.freeze().map_err(Error::Transaction)?,
            sapling_meta,
            orchard_meta,
            ironwood_meta,
        })
    }
}

impl<P: consensus::Parameters, U> Builder<P, U> {
    /// Builds a PCZT from the configured spends and outputs.
    ///
    /// Upon success, returns a struct containing the PCZT components, and the
    /// [`SaplingMetadata`] and [`orchard::builder::BundleMetadata`] generated during the
    /// build process.
    ///
    /// Nonzero ZIP 233 amounts require V7, which preserves both the amount and the
    /// explicit fee through PCZT extraction.
    /// V7 additionally rejects expiry heights above 499,999,999, unaddressable
    /// signature indices, and violations of
    /// [`TransactionData::check_v7_contextual_rules`] at the target height.
    /// These checks include input/output-side conditions and Orchard balance
    /// restrictions, and do not require proofs or signatures.
    ///
    /// This is not full consensus validation. The caller must verify proofs and
    /// signatures, reject repeated nullifiers, enforce transaction
    /// size and shielded count limits, and check UTXO values, anchor validity,
    /// finality, expiry, and other chain-context rules at the actual inclusion
    /// height. Public [`PcztParts`] fields can be modified or constructed without
    /// these builder checks. For modified or directly constructed V7 parts, the
    /// caller must check the intended fee and apply the contextual rules at the
    /// inclusion height.
    ///
    /// V7 validation failures return [`Error::V7Consensus`],
    /// [`Error::TooManySignatureIndices`], [`Error::PcztBalance`], or the
    /// pool-specific `Error::*Pczt` effects-extraction error.
    /// Coinbase configurations return [`Error::CoinbaseUnsupportedByPczt`].
    /// Returns [`Error::Balance`] if the value of the Sapling spends minus the value of the Sapling
    /// outputs is outside the range of a [`ZatBalance`].
    /// For a value in this range, and when NU8 is active at the target height, returns
    /// [`Error::SaplingPoolDeposit`] if the Sapling outputs are worth more than the Sapling
    /// spends.
    /// When NU6.3 is active at the target height, and the Orchard change outputs are worth more than
    /// the Orchard spends, returns [`Error::OrchardPoolDeposit`], or [`Error::V7Consensus`] for a V7
    /// transaction.
    /// If the caller stated the forms of the bundles, returns [`Error::NoInputs`] or
    /// [`Error::NoOutputs`] for a transaction of a version before V7 without inputs or without
    /// outputs.
    /// PQ inputs and outputs require V7 and NU8 activation at the target height;
    /// otherwise this method returns [`Error::TargetIncompatible`]. The default
    /// transaction version at NU8 is V6. A PQ coin with a scheme unsupported
    /// by PCZT v3 returns [`Error::TransparentBuild`]. A nonzero lock time without
    /// an eligible transparent input returns [`Error::LockTimeWithoutEligibleInput`].
    /// A height-based lock time at or above a nonzero expiry height returns
    /// [`Error::EmptyMiningWindow`].
    pub fn build_for_pczt<R: Rng + CryptoRng, FR: FeeRule>(
        self,
        mut rng: R,
        fee_rule: &FR,
    ) -> Result<PcztResult<P>, Error<FR::Error>> {
        if self.kind.is_coinbase() {
            return Err(Error::CoinbaseUnsupportedByPczt);
        }
        self.check_lock_time::<FR::Error, Infallible>()?;
        if self.zip233_amount != Zatoshis::ZERO && self.tx_version != TxVersion::V7 {
            return Err(Error::Zip233UnsupportedByPczt);
        }
        let fee = self.get_fee(fee_rule);
        self.check_version_compatibility::<FR::Error, Infallible>(self.tx_version)?;
        self.check_coinbase_expiry_height::<FR::Error, Infallible>()?;
        self.check_sapling_pool_deposit::<FR::Error, Infallible>()?;
        self.check_transaction_sides::<FR::Error, Infallible>()?;

        // Preserve accounting before consuming the transparent builder, but propagate
        // unsupported PQ schemes before any accounting error.
        let value_balance = self.value_balance();
        let transparent_bundle = self.transparent_builder.build_for_pczt()?;
        let fee = fee.map_err(Error::Fee)?;
        let value_balance = value_balance?;

        //
        // Consistency checks
        //

        // After fees are accounted for, the value balance of the transaction must be zero.
        let balance_after_fees = (value_balance - fee).ok_or(BalanceError::Underflow)?;

        match balance_after_fees.cmp(&ZatBalance::zero()) {
            Ordering::Less => {
                return Err(Error::InsufficientFunds(-balance_after_fees));
            }
            Ordering::Greater => {
                return Err(Error::ChangeRequired(balance_after_fees));
            }
            Ordering::Equal => (),
        };
        // This check follows those of the fee and of the balance. A transaction that fails one of them
        // is refused with the same error whether or not it also fails this check.
        check_orchard_pool_deposit(
            &self.params,
            self.target_height,
            self.tx_version,
            action_value_balance(self.orchard_builder.as_ref())?,
        )?;

        let (sapling_bundle, sapling_meta) = match self
            .sapling_builder
            .map(|builder| {
                builder
                    .build_for_pczt(&mut rng)
                    .map_err(Error::SaplingBuild)
            })
            .transpose()?
        {
            Some((bundle, meta)) => (Some(bundle), meta),
            None => (None, SaplingMetadata::empty()),
        };

        let (orchard_bundle, orchard_meta) = match self
            .orchard_builder
            .map(|builder| {
                builder
                    .build_for_pczt(&mut rng)
                    .map_err(Error::OrchardBuild)
            })
            .transpose()?
        {
            Some((bundle, meta)) => (Some(bundle), meta),
            None => (None, orchard::builder::BundleMetadata::empty()),
        };

        let (ironwood_bundle, ironwood_meta) = if self.tx_version.has_ironwood() {
            match self
                .ironwood_builder
                .map(|builder| {
                    builder
                        .build_for_pczt(&mut rng)
                        .map_err(Error::IronwoodBuild)
                })
                .transpose()?
            {
                Some((bundle, meta)) => (Some(bundle), meta),
                None => (None, orchard::builder::BundleMetadata::empty()),
            }
        } else {
            (None, orchard::builder::BundleMetadata::empty())
        };

        let pczt_parts = PcztParts::from_parts(
            self.params,
            self.tx_version,
            self.consensus_branch_id,
            self.lock_time,
            self.expiry_height,
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        );
        let pczt_parts =
            pczt_parts.with_v7_amounts(pczt_fee(self.tx_version, fee), self.zip233_amount);
        if pczt_parts.version == TxVersion::V7 {
            pczt_parts.check_v7_builder_rules_inner(self.target_height)?;
        }

        Ok(PcztResult {
            pczt_parts,
            sapling_meta,
            orchard_meta,
            ironwood_meta,
        })
    }
}

/// Returns a process-wide cached Orchard proving key for the given circuit version.
///
/// Building an Orchard proving key is expensive, and the transaction builder would
/// otherwise reconstruct it on every call to [`Builder::build`]. Callers that build
/// many transactions in a process therefore share a single key per circuit version.
///
/// The cache is keyed by [`orchard::circuit::OrchardCircuitVersion`] because the
/// verifying (and hence proving) keys differ between circuit versions; mixing them
/// would produce proofs against the wrong key.
///
/// This is only available when the `std` feature is enabled, as it relies on
/// [`std::sync::OnceLock`] for thread-safe lazy initialization. Proving requires
/// `std` in practice, so this covers the paths that actually create proofs.
#[cfg(all(feature = "circuits", feature = "std"))]
use {
    orchard::circuit::{OrchardCircuitVersion, ProvingKey},
    std::sync::OnceLock,
};

#[cfg(all(feature = "circuits", feature = "std"))]
pub fn cached_orchard_proving_key(
    circuit_version: orchard::circuit::OrchardCircuitVersion,
) -> &'static orchard::circuit::ProvingKey {
    static INSECURE_PRE_NU6_2: OnceLock<ProvingKey> = OnceLock::new();
    static FIXED_POST_NU6_2: OnceLock<ProvingKey> = OnceLock::new();
    static POST_NU6_3: OnceLock<ProvingKey> = OnceLock::new();

    let cell = match circuit_version {
        OrchardCircuitVersion::InsecurePreNu6_2 => &INSECURE_PRE_NU6_2,
        OrchardCircuitVersion::FixedPostNu6_2 => &FIXED_POST_NU6_2,
        OrchardCircuitVersion::PostNu6_3 => &POST_NU6_3,
    };
    cell.get_or_init(|| ProvingKey::build(circuit_version))
}

#[cfg(feature = "circuits")]
enum BuilderSighashData<'a, A: Authorization> {
    PreV7(&'a PrecomputedSighashData<A>),
    V7(&'a V7SighashData),
}

#[cfg(feature = "circuits")]
fn authorize_transparent<FE, S: PqSigner>(
    b: &TransactionTransparentBundle<transparent::builder::Unauthorized<Zatoshis>, Zatoshis>,
    sighash_data: BuilderSighashData<'_, Unauthorized>,
    transparent_signing_set: &TransparentSigningSet,
    pq_signer: &S,
) -> Result<
    TransactionTransparentBundle<transparent::bundle::Authorized, Zatoshis>,
    Error<FE, S::Error>,
> {
    // The builder binds each callback input to this bundle before signing.
    b.clone().try_apply_signatures(
        |input| match (&sighash_data, input) {
            (BuilderSighashData::PreV7(cache), SignableTransparentInput::Legacy(input)) => cache
                .signature_hash(&SignableInput::Transparent(input))
                .map(|hash| *hash.as_ref())
                .map_err(Error::Sighash),
            // A transaction before V7 has no PQ inputs.
            (BuilderSighashData::PreV7(_), SignableTransparentInput::Pq(_)) => {
                Err(transparent::builder::Error::UnsupportedPq.into())
            }
            (BuilderSighashData::V7(cache), SignableTransparentInput::Legacy(input)) => {
                if *input.hash_type() != SighashType::ALL {
                    Err(Error::Sighash(SighashError::UnsupportedV7SighashType(
                        *input.hash_type(),
                    )))
                } else {
                    cache
                        .signature_hash(&V7SignatureContext::Transparent {
                            index: *input.index(),
                        })
                        .map(|hash| *hash.as_ref())
                        .map_err(Error::Sighash)
                }
            }
            (BuilderSighashData::V7(cache), SignableTransparentInput::Pq(input)) => cache
                .signature_hash(&V7SignatureContext::Pq {
                    index: *input.index(),
                })
                .map(|hash| *hash.as_ref())
                .map_err(Error::Sighash),
        },
        transparent_signing_set,
        &TaggedPqSigner(pq_signer),
    )
}

/// A failure of the PQ signer that a caller passed to [`Builder::build`].
#[cfg(feature = "circuits")]
struct PqSignerFailure<SE>(SE);

#[cfg(feature = "circuits")]
impl<FE, SE> From<PqSignerFailure<SE>> for Error<FE, SE> {
    fn from(failure: PqSignerFailure<SE>) -> Self {
        Error::PqSigner(failure.0)
    }
}

/// A [`PqSigner`] that delegates to the signer it holds and wraps each failure of that
/// signer in [`PqSignerFailure`].
///
/// The wrapper lets [`Error`] convert a failure of any signer into [`Error::PqSigner`],
/// which a direct conversion from the signer's own error type cannot do without
/// overlapping the other conversions into [`Error`].
#[cfg(feature = "circuits")]
struct TaggedPqSigner<'a, S>(&'a S);

#[cfg(feature = "circuits")]
impl<S: PqSigner> PqSigner for TaggedPqSigner<'_, S> {
    type Error = PqSignerFailure<S::Error>;

    fn sign(&self, requests: &[PqSigningRequest]) -> Result<PqSigningOutcome, Self::Error> {
        self.0.sign(requests).map_err(PqSignerFailure)
    }

    fn held_keys(
        &self,
        candidates: &[bonsai::PublicKey],
    ) -> Result<Vec<bonsai::PublicKey>, Self::Error> {
        self.0.held_keys(candidates).map_err(PqSignerFailure)
    }
}

/// ZIP 248 encodes zero-based signature indices as two-byte unsigned integers.
const MAX_V7_SIGNATURE_COUNT: usize = u16::MAX as usize + 1;

fn check_v7_signature_counts<A: super::Authorization, FE, SE>(
    tx: &TransactionData<A>,
) -> Result<(), Error<FE, SE>> {
    for (bundle_type, count) in [
        (
            BundleType::TRANSPARENT,
            tx.transparent_bundle().map_or(0, |b| b.vin().len()),
        ),
        (
            BundleType::SAPLING,
            tx.sapling_bundle().map_or(0, |b| b.shielded_spends().len()),
        ),
        (
            BundleType::ORCHARD,
            tx.orchard_bundle().map_or(0, |b| b.actions().len()),
        ),
        (
            BundleType::IRONWOOD,
            tx.ironwood_bundle().map_or(0, |b| b.actions().len()),
        ),
    ] {
        if count > MAX_V7_SIGNATURE_COUNT {
            return Err(Error::TooManySignatureIndices { bundle_type, count });
        }
    }
    // PQ inputs have signature indices independent of the legacy inputs.
    let pq_count = tx.transparent_bundle().map_or(0, |b| b.pq_inputs().len());
    if pq_count > MAX_V7_SIGNATURE_COUNT {
        return Err(Error::TooManyPqSignatureIndices { count: pq_count });
    }
    Ok(())
}

/// The per-index and binding signature hashes of one shielded bundle of a version 7
/// transaction.
#[cfg(feature = "circuits")]
struct V7BundleSighashes {
    per_index: Vec<[u8; 32]>,
    binding: [u8; 32],
}

/// The shielded signature hashes of a version 7 transaction, per bundle.
#[cfg(feature = "circuits")]
struct V7ShieldedSighashes {
    sapling: Option<V7BundleSighashes>,
    orchard: Option<V7BundleSighashes>,
    ironwood: Option<V7BundleSighashes>,
}

/// Computes the signature hash of every Spend or action of a shielded bundle, plus that
/// of its binding signature.
#[cfg(feature = "circuits")]
fn per_index_sighashes(
    sighash_data: &V7SighashData,
    count: usize,
    index_context: impl Fn(usize) -> V7SignatureContext,
    binding_context: V7SignatureContext,
) -> Result<V7BundleSighashes, SighashError> {
    let per_index = (0..count)
        .map(|index| {
            sighash_data
                .signature_hash(&index_context(index))
                .map(|hash| *hash.as_ref())
        })
        .collect::<Result<_, _>>()?;
    let binding = *sighash_data.signature_hash(&binding_context)?.as_ref();
    Ok(V7BundleSighashes { per_index, binding })
}

#[cfg(all(any(test, feature = "test-dependencies"), feature = "circuits"))]
mod testing {
    use core::convert::Infallible;

    use rand_core::{Rng, TryCryptoRng, TryRng};

    use ::sapling::prover::mock::{MockOutputProver, MockSpendProver};
    use ::transparent::builder::TransparentSigningSet;
    use zcash_protocol::consensus;

    use super::{BuildResult, Builder, Error};
    use crate::transaction::fees::zip317;

    impl<P: consensus::Parameters, U: sapling::builder::ProverProgress> Builder<P, U> {
        /// Build the transaction using mocked randomness and proving capabilities.
        /// DO NOT USE EXCEPT FOR UNIT TESTING.
        pub fn mock_build<R: Rng>(
            self,
            transparent_signing_set: &TransparentSigningSet,
            sapling_extsks: &[sapling::zip32::ExtendedSpendingKey],
            orchard_saks: &[orchard::keys::SpendAuthorizingKey],
            rng: R,
        ) -> Result<BuildResult, Error<zip317::FeeError>> {
            struct FakeCryptoRng<R: Rng>(R);
            impl<R: Rng> TryRng for FakeCryptoRng<R> {
                type Error = Infallible;

                fn try_next_u32(&mut self) -> Result<u32, Infallible> {
                    Ok(self.0.next_u32())
                }

                fn try_next_u64(&mut self) -> Result<u64, Infallible> {
                    Ok(self.0.next_u64())
                }

                fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
                    self.0.fill_bytes(dest);
                    Ok(())
                }
            }
            impl<R: Rng> TryCryptoRng for FakeCryptoRng<R> {}

            self.build(
                transparent_signing_set,
                &transparent::builder::NoPqKeys,
                sapling_extsks,
                orchard_saks,
                FakeCryptoRng(rng),
                &MockSpendProver,
                &MockOutputProver,
                #[allow(deprecated)]
                &zip317::FeeRule::standard(),
            )
        }
    }
}

#[cfg(all(test, feature = "circuits"))]
mod balance_tests;

#[cfg(all(test, feature = "circuits"))]
mod closure_tests;

#[cfg(all(test, feature = "circuits"))]
mod coinbase_tests;

#[cfg(all(test, feature = "circuits"))]
mod form_tests;

#[cfg(test)]
mod pq_fee_tests;

#[cfg(test)]
mod pq_tests;

#[cfg(all(test, feature = "non-standard-fees"))]
mod pczt_tests;

#[cfg(all(
    test,
    zcash_unstable = "nutachyon",
    any(feature = "circuits", feature = "non-standard-fees")
))]
mod nutachyon_tests {
    use rand::rngs::SysRng;
    use rand_core::UnwrapErr;
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters},
        local_consensus::LocalNetwork,
        value::Zatoshis,
    };

    use super::{TxVersion, tests::nu8_test_network};

    #[cfg(feature = "circuits")]
    use {
        super::{BuildConfig, Builder, tests::standard_build_config},
        transparent::{address::TransparentAddress, builder::TransparentSigningSet},
    };

    #[cfg(feature = "non-standard-fees")]
    use {
        super::{BundlePadding, DeferredPcztBuilder, Error},
        crate::transaction::{fees::fixed, zip248::MAX_EXPIRY_HEIGHT},
        core::convert::Infallible,
    };

    fn nutachyon_test_network() -> (LocalNetwork, BlockHeight) {
        let nu8_network = nu8_test_network();
        let activation = nu8_network
            .activation_height(NetworkUpgrade::Nu8)
            .expect("the NU8 test network activates NU8")
            + 1;
        (
            nu8_network
                .activating_through(NetworkUpgrade::NuTachyon, activation)
                .expect("NuTachyon activates after NU8"),
            activation,
        )
    }

    #[cfg(feature = "circuits")]
    #[test]
    fn legacy_coinbase_builds_as_v6_while_standard_defaults_to_v7() {
        let (params, height) = nutachyon_test_network();
        let standard = Builder::new(params, height, standard_build_config());
        assert_eq!(standard.tx_version, TxVersion::V7);

        let mut coinbase = Builder::new(params, height, BuildConfig::Coinbase { miner_data: None });
        coinbase
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                Zatoshis::const_from_u64(50_000),
            )
            .unwrap();
        let result = coinbase
            .mock_build(&TransparentSigningSet::new(), &[], &[], UnwrapErr(SysRng))
            .unwrap();
        let tx = result.transaction();
        assert_eq!(tx.version(), TxVersion::V6);
        assert_eq!(tx.consensus_branch_id(), BranchId::NuTachyon);
    }

    #[cfg(feature = "non-standard-fees")]
    #[test]
    fn deferred_pczt_builder_enforces_v7_expiry_height_limit() {
        let (params, height) = nutachyon_test_network();
        let build = |expiry| {
            let mut builder = DeferredPcztBuilder::new::<Infallible>(
                params,
                height,
                BundlePadding::DEFAULT,
                BundlePadding::DEFAULT,
            )
            .unwrap()
            .with_expiry_height(expiry);
            let fvk = orchard::keys::FullViewingKey::from(
                &orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap(),
            );
            builder
                .add_ironwood_output::<Infallible>(
                    None,
                    fvk.address_at(0u32, orchard::keys::Scope::External),
                    Zatoshis::ZERO,
                    zcash_protocol::memo::MemoBytes::empty(),
                )
                .unwrap();
            builder.build_for_pczt(
                UnwrapErr(SysRng),
                &fixed::FeeRule::non_standard(Zatoshis::ZERO),
            )
        };

        let limit = BlockHeight::from_u32(MAX_EXPIRY_HEIGHT);
        let result = build(limit).unwrap();
        assert_eq!(result.pczt_parts.version, TxVersion::V7);
        assert_eq!(result.pczt_parts.consensus_branch_id, BranchId::NuTachyon);
        assert_eq!(result.pczt_parts.expiry_height, limit);

        let invalid = limit + 1;
        assert!(matches!(
            build(invalid),
            Err(Error::InvalidExpiryHeight { expiry_height }) if expiry_height == invalid
        ));
    }
}

#[cfg(test)]
mod tests {
    // Fixtures are pre-Revision-2 (no NU7 activation), where the fee is the 5000-zatoshi constant.
    #![allow(deprecated)]

    use {
        super::{BuildConfig, BundlePadding},
        zcash_protocol::{
            consensus::{BlockHeight, NetworkUpgrade},
            local_consensus::{LocalNetwork, testing::one_upgrade_per_height},
        },
    };

    #[cfg(all(not(feature = "circuits"), feature = "non-standard-fees"))]
    use {
        super::{Builder, DeferredPcztBuilder},
        crate::transaction::{TxVersion, fees::fixed},
        core::convert::Infallible,
        rand::rngs::SysRng,
        rand_core::UnwrapErr,
        zcash_protocol::{consensus::Parameters, value::Zatoshis},
    };

    #[cfg(all(not(feature = "circuits"), feature = "non-standard-fees"))]
    #[test]
    fn pczt_construction_without_circuits() {
        let params = nu6_3_test_network();
        let target_height = params.activation_height(NetworkUpgrade::Nu6_3).unwrap();
        let fee_rule = fixed::FeeRule::non_standard(Zatoshis::ZERO);
        let ordinary = Builder::new(params, target_height, standard_build_config())
            .build_for_pczt(UnwrapErr(SysRng), &fee_rule)
            .unwrap();
        assert_eq!(ordinary.pczt_parts.version, TxVersion::V6);

        let deferred = DeferredPcztBuilder::new::<Infallible>(
            params,
            target_height,
            BundlePadding::DEFAULT,
            BundlePadding::DEFAULT,
        )
        .unwrap()
        .build_for_pczt(UnwrapErr(SysRng), &fee_rule)
        .unwrap();
        assert_eq!(deferred.pczt_parts.version, TxVersion::V6);
    }

    #[cfg(all(not(feature = "circuits"), feature = "non-standard-fees"))]
    #[test]
    fn v7_pczt_expiry_height_without_circuits() {
        let params = nu8_test_network();
        let target_height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let invalid = BlockHeight::from_u32(crate::transaction::zip248::MAX_EXPIRY_HEIGHT + 1);
        let mut builder = Builder::new(params, target_height, standard_build_config());
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
        let result = builder.with_expiry_height(invalid).build_for_pczt(
            UnwrapErr(SysRng),
            &fixed::FeeRule::non_standard(Zatoshis::ZERO),
        );
        assert!(matches!(
            result,
            Err(super::Error::InvalidExpiryHeight { expiry_height }) if expiry_height == invalid
        ));
    }

    #[cfg(all(feature = "circuits", feature = "std"))]
    use {super::cached_orchard_proving_key, core::ptr, orchard::circuit::OrchardCircuitVersion};

    #[cfg(feature = "circuits")]
    use {
        super::{
            BLOSSOM_DEFAULT_TX_EXPIRY_DELTA, Builder, BundleContents, BundleForms,
            DeferredPcztBuilder, Error, MAX_OP_RETURN_RELAY_BYTES, NU7_DEFAULT_TX_EXPIRY_DELTA,
            ShieldedContents,
        },
        crate::transaction::fees::zip317::MINIMUM_FEE,
        ::sapling::{Node, Rseed, zip32::ExtendedSpendingKey},
        ::transparent::{address::TransparentAddress, builder::TransparentSigningSet},
        assert_matches::assert_matches,
        core::convert::Infallible,
        ff::Field,
        incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness},
        rand::rngs::SysRng,
        rand_core::UnwrapErr,
        zcash_protocol::{
            consensus::{Parameters, TEST_NETWORK},
            memo::MemoBytes,
            value::{BalanceError, ZatBalance, Zatoshis},
        },
    };

    #[cfg(all(feature = "transparent-inputs", feature = "circuits"))]
    use {
        crate::transaction::{
            TxVersion,
            builder::{
                self, FormOrigin, TransactionKind, TransparentBuilder, default_tx_expiry_delta,
            },
        },
        ::transparent::bundle::{OutPoint, TxOut},
        zcash_protocol::consensus::BranchId,
    };

    /// A fixed secp256k1 secret key for tests that need a spendable transparent coin.
    #[cfg(all(feature = "transparent-inputs", feature = "circuits"))]
    const TEST_TRANSPARENT_SECRET_KEY: [u8; 32] = [1; 32];

    #[test]
    #[cfg(all(feature = "transparent-inputs", feature = "circuits"))]
    fn builder_fees_account_for_v7_legacy_authorizations_at_nu8() {
        let params = nu8_test_network();
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let mut builder = Builder::new(params, height, standard_build_config());
        let sk = secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap();
        let pubkey = secp256k1::PublicKey::from_secret_key(&sk);
        let prev_coin = TxOut::new(
            Zatoshis::const_from_u64(100_000),
            TransparentAddress::from_pubkey(&pubkey).script().into(),
        );
        for index in 0..16 {
            builder
                .add_transparent_p2pkh_input(
                    pubkey,
                    OutPoint::new([0; 32], index),
                    prev_coin.clone(),
                )
                .unwrap();
        }
        let rule = crate::transaction::fees::zip317::FeeRule::standard();
        assert_eq!(builder.get_fee(&rule).unwrap().into_u64(), 15_000);
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
        assert_eq!(builder.get_fee(&rule).unwrap().into_u64(), 16_000);
    }

    // The Ironwood tests below reference `TxVersion`/`BranchId` directly; without the
    // `transparent-inputs` feature these are not otherwise in scope.
    #[cfg(all(feature = "circuits", not(feature = "transparent-inputs")))]
    use {crate::transaction::TxVersion, zcash_protocol::consensus::BranchId};

    #[cfg(feature = "circuits")]
    use {
        crate::transaction::sighash::{V7SighashData, V7SignatureContext},
        alloc::{collections::BTreeSet, vec::Vec},
    };

    #[cfg(all(
        feature = "circuits",
        feature = "transparent-inputs",
        feature = "non-standard-fees"
    ))]
    use {
        crate::transaction::{
            fees::{fixed, zip317::P2PKH_STANDARD_OUTPUT_SIZE},
            zip248::{BundleType, V7DigestError},
        },
        sapling::prover::mock::{MockOutputProver, MockSpendProver},
        zcash_protocol::constants::MAX_BLOCK_BYTES,
    };

    pub(super) fn nu6_3_test_network() -> LocalNetwork {
        one_upgrade_per_height(NetworkUpgrade::Nu6_3)
    }

    #[cfg(feature = "circuits")]
    fn nu7_test_network() -> LocalNetwork {
        one_upgrade_per_height(NetworkUpgrade::Nu7)
    }

    pub(super) fn standard_build_config() -> BuildConfig {
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        }
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn default_expiry_delta_increases_at_nu7_activation() {
        let params = nu7_test_network();
        let nu7_activation = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        let last_pre_nu7_height = nu7_activation - 1;

        let pre_nu7 = Builder::new(params, last_pre_nu7_height, standard_build_config());
        assert_eq!(
            pre_nu7.expiry_height(),
            last_pre_nu7_height + BLOSSOM_DEFAULT_TX_EXPIRY_DELTA
        );

        let post_nu7 = Builder::new(params, nu7_activation, standard_build_config());
        assert_eq!(
            post_nu7.expiry_height(),
            nu7_activation + NU7_DEFAULT_TX_EXPIRY_DELTA
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn deferred_pczt_builder_default_expiry_delta_increases_at_nu7_activation() {
        let params = nu7_test_network();
        let nu7_activation = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        let last_pre_nu7_height = nu7_activation - 1;

        let pre_nu7 = DeferredPcztBuilder::new::<Infallible>(
            params,
            last_pre_nu7_height,
            BundlePadding::DEFAULT,
            BundlePadding::DEFAULT,
        )
        .unwrap();
        assert_eq!(
            pre_nu7.expiry_height,
            last_pre_nu7_height + BLOSSOM_DEFAULT_TX_EXPIRY_DELTA
        );

        let post_nu7 = DeferredPcztBuilder::new::<Infallible>(
            params,
            nu7_activation,
            BundlePadding::DEFAULT,
            BundlePadding::DEFAULT,
        )
        .unwrap();
        assert_eq!(
            post_nu7.expiry_height,
            nu7_activation + NU7_DEFAULT_TX_EXPIRY_DELTA
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn coinbase_expiry_height_ignores_nu7_default_expiry_delta() {
        let params = nu7_test_network();
        let nu7_activation = params.activation_height(NetworkUpgrade::Nu7).unwrap();

        let builder = Builder::new(
            params,
            nu7_activation,
            BuildConfig::Coinbase { miner_data: None },
        );
        assert_eq!(builder.expiry_height(), nu7_activation);
    }

    /// `OP_RETURN`.
    #[cfg(feature = "circuits")]
    const OP_RETURN: u8 = 0x6a;

    /// `OP_PUSHDATA1`, which precedes a one-byte length and 76 to 255 bytes of data.
    #[cfg(feature = "circuits")]
    const OP_PUSHDATA1: u8 = 0x4c;

    /// An arbitrary byte that fills the data of a null-data output in tests.
    #[cfg(feature = "circuits")]
    const NULL_DATA_FILL: u8 = 0xab;

    /// Returns a standard builder at NU7 activation with no shielded components.
    #[cfg(feature = "circuits")]
    fn unshielded_test_builder() -> Builder<LocalNetwork, ()> {
        let params = nu7_test_network();
        let nu7_activation = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        Builder::new(params, nu7_activation, standard_build_config())
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn null_data_output_is_op_return_with_zero_value() {
        let mut builder = unshielded_test_builder();
        builder
            .add_transparent_null_data_output::<Infallible>(&[0xde, 0xad])
            .unwrap();

        let outputs = builder.transparent_outputs();
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].value(), Zatoshis::ZERO);
        // `OP_RETURN`, then a push of two bytes.
        assert_eq!(
            outputs[0].script_pubkey().0.0,
            [OP_RETURN, 0x02, 0xde, 0xad]
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn null_data_output_accepts_the_maximum_length() {
        let mut builder = unshielded_test_builder();
        builder
            .add_transparent_null_data_output::<Infallible>(
                &[NULL_DATA_FILL; MAX_OP_RETURN_RELAY_BYTES],
            )
            .unwrap();

        let outputs = builder.transparent_outputs();
        assert_eq!(outputs.len(), 1);
        // `OP_RETURN`, then `OP_PUSHDATA1` with a one-byte length, then the data.
        let mut expected = vec![OP_RETURN, OP_PUSHDATA1, MAX_OP_RETURN_RELAY_BYTES as u8];
        expected.extend_from_slice(&[NULL_DATA_FILL; MAX_OP_RETURN_RELAY_BYTES]);
        assert_eq!(outputs[0].script_pubkey().0.0, expected);
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn null_data_output_rejects_data_over_the_maximum_length() {
        let mut builder = unshielded_test_builder();
        assert_matches!(
            builder.add_transparent_null_data_output::<Infallible>(
                &[0u8; MAX_OP_RETURN_RELAY_BYTES + 1]
            ),
            Err(Error::NullDataTooLong { actual, limit })
                if actual == MAX_OP_RETURN_RELAY_BYTES + 1 && limit == MAX_OP_RETURN_RELAY_BYTES
        );
        assert!(builder.transparent_outputs().is_empty());
    }

    /// Fails unless the builder refuses an Orchard output that is not a change output, as the
    /// version of an Orchard bundle from NU6.3 does.
    #[cfg(feature = "circuits")]
    fn assert_refuses_cross_address_orchard_output(builder: &mut Builder<LocalNetwork, ()>) {
        let recipient = orchard::keys::FullViewingKey::from(
            &orchard::keys::SpendingKey::from_bytes([0; 32]).unwrap(),
        )
        .address_at(0u32, orchard::keys::Scope::External);
        let result = builder.add_orchard_output::<Infallible>(
            None,
            recipient,
            Zatoshis::const_from_u64(10_000),
            MemoBytes::empty(),
        );
        assert_matches!(
            result,
            Err(Error::OrchardRecipient(
                orchard::builder::OutputError::CrossAddressDisabled
            ))
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn nu6_3_standard_builder_uses_v6_orchard_protocol() {
        let mut builder = Builder::new(
            nu6_3_test_network(),
            zcash_protocol::consensus::BlockHeight::from_u32(10),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );

        assert_eq!(builder.tx_version, crate::transaction::TxVersion::V6);
        assert_refuses_cross_address_orchard_output(&mut builder);
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn nu6_3_standard_builder_preserves_branch_orchard_protocol_for_explicit_v5() {
        let mut builder = Builder::new(
            nu6_3_test_network(),
            zcash_protocol::consensus::BlockHeight::from_u32(10),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );

        builder
            .propose_version::<Infallible>(crate::transaction::TxVersion::V5)
            .unwrap();

        assert_refuses_cross_address_orchard_output(&mut builder);
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn nu6_3_coinbase_builder_does_not_expose_orchard() {
        let builder = Builder::new(
            nu6_3_test_network(),
            zcash_protocol::consensus::BlockHeight::from_u32(10),
            BuildConfig::Coinbase { miner_data: None },
        );

        assert!(builder.orchard_builder.is_none());
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn nu7_coinbase_builder_does_not_expose_orchard() {
        let builder = Builder::new(
            nu7_test_network(),
            zcash_protocol::consensus::BlockHeight::from_u32(11),
            BuildConfig::Coinbase { miner_data: None },
        );

        assert!(builder.orchard_builder.is_none());
    }

    /// The legacy coinbase configuration cannot supply a v7 coinbase bundle.
    #[test]
    #[cfg(feature = "circuits")]
    fn legacy_coinbase_config_rejects_v7_at_propose_version() {
        let mut builder = Builder::new(
            nu8_test_network(),
            BlockHeight::from_u32(11),
            BuildConfig::Coinbase { miner_data: None },
        );

        assert_matches!(
            builder.propose_version::<Infallible>(TxVersion::V7),
            Err(Error::TargetIncompatible(
                BranchId::Nu8,
                TxVersion::V7,
                None
            ))
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn legacy_coinbase_config_rejects_v7_at_build() {
        let mut builder = Builder::new(
            nu8_test_network(),
            BlockHeight::from_u32(11),
            BuildConfig::Coinbase { miner_data: None },
        );
        assert!(
            builder
                .propose_version::<Infallible>(TxVersion::V7)
                .is_err()
        );
        // The builder still targets V6 unless forced; prove the V7 build path
        // rejects the combination too.
        builder.tx_version = TxVersion::V7;
        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                Zatoshis::const_from_u64(50_000),
            )
            .unwrap();

        assert_matches!(
            builder.mock_build(&TransparentSigningSet::new(), &[], &[], UnwrapErr(SysRng)),
            Err(Error::TargetIncompatible(
                BranchId::Nu8,
                TxVersion::V7,
                None
            ))
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn legacy_coinbase_config_rejects_v7_at_build_for_pczt() {
        let mut builder = Builder::new(
            nu8_test_network(),
            BlockHeight::from_u32(11),
            BuildConfig::Coinbase { miner_data: None },
        );
        assert!(
            builder
                .propose_version::<Infallible>(TxVersion::V7)
                .is_err()
        );
        builder.tx_version = TxVersion::V7;

        assert_matches!(
            builder.build_for_pczt(
                UnwrapErr(SysRng),
                &crate::transaction::fees::zip317::FeeRule::standard()
            ),
            Err(Error::CoinbaseUnsupportedByPczt)
        );
    }

    /// Legacy coinbase construction uses a transparent coinbase input.
    #[test]
    #[cfg(feature = "circuits")]
    fn v6_coinbase_still_builds() {
        let target_height = BlockHeight::from_u32(10);
        let mut builder = Builder::new(
            nu6_3_test_network(),
            target_height,
            BuildConfig::Coinbase { miner_data: None },
        );
        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                Zatoshis::const_from_u64(50_000),
            )
            .unwrap();

        let result = builder
            .mock_build(&TransparentSigningSet::new(), &[], &[], UnwrapErr(SysRng))
            .unwrap();

        assert_eq!(result.transaction().version(), TxVersion::V6);
        assert_eq!(result.transaction().expiry_height(), target_height);
        assert!(result.transaction().transparent_bundle().is_some());
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn nu6_3_coinbase_builder_uses_ironwood_not_orchard() {
        let builder = Builder::new(
            nu6_3_test_network(),
            zcash_protocol::consensus::BlockHeight::from_u32(10),
            BuildConfig::Coinbase { miner_data: None },
        );

        assert!(builder.orchard_builder.is_none());
        assert_eq!(
            builder
                .ironwood_builder
                .as_ref()
                .map(|_| orchard::bundle::BundleVersion::ironwood_v3()),
            Some(orchard::bundle::BundleVersion::ironwood_v3())
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn nu6_3_coinbase_builder_has_ironwood_output_option() {
        let recipient = orchard::keys::FullViewingKey::from(
            &orchard::keys::SpendingKey::from_bytes([0; 32]).unwrap(),
        )
        .address_at(0u32, orchard::keys::Scope::External);
        let mut builder = Builder::new(
            nu6_3_test_network(),
            10u32.into(),
            BuildConfig::Coinbase { miner_data: None },
        );

        assert_matches!(
            builder.add_orchard_output::<Infallible>(
                None,
                recipient,
                Zatoshis::const_from_u64(10_000),
                MemoBytes::empty(),
            ),
            Err(Error::OrchardBuilderNotAvailable)
        );

        builder
            .add_ironwood_output::<Infallible>(
                None,
                recipient,
                Zatoshis::const_from_u64(10_000),
                MemoBytes::empty(),
            )
            .unwrap();
        assert_eq!(
            builder.ironwood_builder.as_ref().map(|b| b.outputs().len()),
            Some(1)
        );
        assert_eq!(builder.shielded_counts().unwrap().ironwood_actions(), 1);
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn build_for_pczt_rejects_nonzero_zip233_amount() {
        let mut builder = Builder::new(
            nu6_3_test_network(),
            10u32.into(),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder.set_zip233_amount(Zatoshis::const_from_u64(1));
        assert!(matches!(
            builder.check_version_compatibility::<Infallible, Infallible>(TxVersion::V6),
            Err(Error::TargetIncompatible(
                BranchId::Nu6_3,
                TxVersion::V6,
                None
            ))
        ));
        builder.consensus_branch_id = BranchId::Nu7;
        for version in [TxVersion::V5, TxVersion::V6] {
            assert!(matches!(
                builder.check_version_compatibility::<Infallible, Infallible>(version),
                Err(Error::TargetIncompatible(BranchId::Nu7, _, None))
            ));
        }
        assert!(matches!(
            builder.build_for_pczt(
                UnwrapErr(SysRng),
                &crate::transaction::fees::zip317::FeeRule::standard()
            ),
            Err(Error::Zip233UnsupportedByPczt)
        ));
    }

    #[test]
    #[cfg(all(feature = "circuits", feature = "transparent-inputs"))]
    fn build_for_pczt_preserves_explicit_v6_without_ironwood() {
        let mut builder = Builder::new(
            nu6_3_test_network(),
            10u32.into(),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .propose_version::<Infallible>(TxVersion::V6)
            .unwrap();

        let mut transparent_signing_set = TransparentSigningSet::new();
        let sk = secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap();
        let pubkey = transparent_signing_set.add_key(sk);
        let prev_coin = TxOut::new(
            Zatoshis::const_from_u64(50000),
            TransparentAddress::from_pubkey(&pubkey).script().into(),
        );

        builder
            .add_transparent_p2pkh_input(pubkey, OutPoint::fake(), prev_coin)
            .unwrap();
        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                Zatoshis::const_from_u64(40000),
            )
            .unwrap();

        let res = builder
            .build_for_pczt(
                UnwrapErr(SysRng),
                &crate::transaction::fees::zip317::FeeRule::standard(),
            )
            .unwrap();
        assert_eq!(res.pczt_parts.version, TxVersion::V6);
        assert_eq!(
            res.pczt_parts.consensus_branch_id,
            zcash_protocol::consensus::BranchId::Nu6_3
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn build_for_pczt_accepts_v6_when_ironwood_is_used() {
        let mut builder = Builder::new(
            nu6_3_test_network(),
            10u32.into(),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: Some(orchard::Anchor::empty_tree()),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        let recipient = orchard::keys::FullViewingKey::from(
            &orchard::keys::SpendingKey::from_bytes([0; 32]).unwrap(),
        )
        .address_at(0u32, orchard::keys::Scope::External);
        builder
            .add_ironwood_output::<crate::transaction::fees::zip317::FeeRule>(
                None,
                recipient,
                Zatoshis::const_from_u64(10_000),
                MemoBytes::empty(),
            )
            .unwrap();

        assert_matches!(
            builder.build_for_pczt(
                UnwrapErr(SysRng),
                &crate::transaction::fees::zip317::FeeRule::standard(),
            ),
            Err(Error::InsufficientFunds(_))
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn build_for_pczt_rejects_explicit_v5_when_ironwood_is_used() {
        let mut builder = Builder::new(
            nu6_3_test_network(),
            10u32.into(),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: Some(orchard::Anchor::empty_tree()),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .propose_version::<Infallible>(TxVersion::V5)
            .unwrap();

        let recipient = orchard::keys::FullViewingKey::from(
            &orchard::keys::SpendingKey::from_bytes([0; 32]).unwrap(),
        )
        .address_at(0u32, orchard::keys::Scope::External);
        builder
            .add_ironwood_output::<crate::transaction::fees::zip317::FeeRule>(
                None,
                recipient,
                Zatoshis::const_from_u64(10_000),
                MemoBytes::empty(),
            )
            .unwrap();

        assert_matches!(
            builder.build_for_pczt(
                UnwrapErr(SysRng),
                &crate::transaction::fees::zip317::FeeRule::standard(),
            ),
            Err(Error::TargetIncompatible(
                BranchId::Nu6_3,
                TxVersion::V5,
                None
            ))
        );
    }

    /// Returns a full viewing key, a note with the given plaintext version and value,
    /// and a dummy Merkle path.
    #[cfg(any(feature = "circuits", feature = "non-standard-fees"))]
    pub(super) fn orchard_note_with_version(
        version: orchard::note::NoteVersion,
        value: Zatoshis,
    ) -> (
        orchard::keys::FullViewingKey,
        orchard::Note,
        orchard::tree::MerklePath,
    ) {
        let sk = orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap();
        let fvk = orchard::keys::FullViewingKey::from(&sk);
        let recipient = fvk.address_at(0u32, orchard::keys::Scope::External);
        let value = orchard::value::NoteValue::from_raw(value.into_u64());
        let rho = orchard::note::Rho::from_bytes(&[1; 32]).unwrap();
        let rseed = (0u8..=255)
            .find_map(|b| orchard::note::RandomSeed::from_bytes([b; 32], &rho).into_option())
            .expect("at least one test rseed is valid");
        let note = orchard::Note::from_parts(recipient, value, rho, rseed, version).unwrap();
        let zero = orchard::tree::MerkleHashOrchard::from_bytes(&[0; 32]).unwrap();
        let merkle_path = orchard::tree::MerklePath::from_parts(0, [zero; 32]);

        (fvk, note, merkle_path)
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn note_commitment_and_nullifier_depend_on_note_version() {
        const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(99);
        let (fvk, v2_note, _) =
            orchard_note_with_version(orchard::note::NoteVersion::V2, NOTE_VALUE);
        let (_, v3_note, _) = orchard_note_with_version(orchard::note::NoteVersion::V3, NOTE_VALUE);

        // The notes share every field except the note plaintext version (lead byte
        // 0x02 vs 0x03), which must domain-separate both the commitment and the
        // nullifier.
        assert_ne!(
            orchard::note::ExtractedNoteCommitment::from(v2_note.commitment()).to_bytes(),
            orchard::note::ExtractedNoteCommitment::from(v3_note.commitment()).to_bytes(),
        );
        assert_ne!(
            v2_note.nullifier(&fvk).to_bytes(),
            v3_note.nullifier(&fvk).to_bytes(),
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn add_ironwood_spend_rejects_v2_note_version() {
        let mut builder = Builder::new(
            nu6_3_test_network(),
            10u32.into(),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: Some(orchard::Anchor::empty_tree()),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        let (fvk, note, merkle_path) =
            orchard_note_with_version(orchard::note::NoteVersion::V2, Zatoshis::const_from_u64(99));

        assert_matches!(
            builder.add_ironwood_spend::<Infallible>(fvk, note, merkle_path),
            Err(Error::IronwoodSpendUnsupportedNoteVersion(
                orchard::note::NoteVersion::V2
            ))
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn orchard_actions_use_cross_address_disabled_count() {
        let spend_sk = orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap();
        let spend_fvk = orchard::keys::FullViewingKey::from(&spend_sk);
        let spend_recipient = spend_fvk.address_at(0u32, orchard::keys::Scope::External);
        let rho = orchard::note::Rho::from_bytes(&[1; 32]).unwrap();
        let rseed = (0u8..=255)
            .find_map(|b| orchard::note::RandomSeed::from_bytes([b; 32], &rho).into_option())
            .expect("at least one test rseed is valid");
        let note = orchard::Note::from_parts(
            spend_recipient,
            orchard::value::NoteValue::from_raw(10_000),
            rho,
            rseed,
            orchard::note::NoteVersion::V2,
        )
        .unwrap();
        let leaf = orchard::tree::MerkleHashOrchard::from_cmx(&note.commitment().into());
        let mut tree = CommitmentTree::<orchard::tree::MerkleHashOrchard, 32>::empty();
        tree.append(leaf).unwrap();
        let witness = IncrementalWitness::from_tree(tree).unwrap();
        let anchor = witness.root().into();
        let merkle_path = witness.path().unwrap().into();

        let mut builder = orchard::builder::Builder::new(
            orchard::builder::BundleType::DEFAULT,
            orchard::bundle::BundleVersion::orchard_v3(),
            orchard::bundle::BundleVersion::orchard_v3().default_flags(),
            anchor,
        )
        .unwrap();

        builder.add_spend(spend_fvk, note, merkle_path).unwrap();

        for seed in [[8u8; 32], [9u8; 32]] {
            let change_fvk = orchard::keys::FullViewingKey::from(
                &orchard::keys::SpendingKey::from_bytes(seed).unwrap(),
            );
            let recipient = change_fvk.address_at(0u32, orchard::keys::Scope::Internal);
            builder
                .add_change_output(
                    change_fvk,
                    None,
                    recipient,
                    orchard::value::NoteValue::from_raw(1_000),
                    [0u8; 512],
                )
                .unwrap();
        }

        assert_eq!(builder.spends().len(), 1);
        assert_eq!(builder.changes().len(), 2);
        let forms = BundleForms::DEFAULT;
        let contents = ShieldedContents::EMPTY.with_orchard(BundleContents::from(&builder));
        let counts = forms.shielded_counts(BranchId::Nu6_3, &contents).unwrap();
        assert_eq!(counts.orchard_actions(), 3);
    }

    /// `BuildConfig::Standard`'s `orchard_padding` controls padding: the
    /// padded default counts a single-output bundle as 2 actions, while
    /// `UNPADDED` counts exactly the requested single action.
    #[test]
    #[cfg(feature = "circuits")]
    fn orchard_padding_controls_padding() {
        let recipient = orchard::keys::FullViewingKey::from(
            &orchard::keys::SpendingKey::from_bytes([0; 32]).unwrap(),
        )
        .address_at(0u32, orchard::keys::Scope::External);

        let config_with = |padding| BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: Some(orchard::Anchor::empty_tree()),
            ironwood_anchor: Some(orchard::Anchor::empty_tree()),
            orchard_padding: padding,
            ironwood_padding: BundlePadding::DEFAULT,
        };

        // NU6.2 here: from NU6.3, the Orchard pool disables cross-address transfers, so a bare
        // output cannot be added.
        let params = nu6_3_test_network();
        let nu6_2_height = params.activation_height(NetworkUpgrade::Nu6_2).unwrap();
        let count_for = |padding| {
            let mut builder = Builder::new(params, nu6_2_height, config_with(padding));
            builder
                .add_orchard_output::<Infallible>(
                    None,
                    recipient,
                    Zatoshis::const_from_u64(10_000),
                    MemoBytes::empty(),
                )
                .unwrap();
            builder.shielded_counts().unwrap().orchard_actions()
        };

        assert_eq!(count_for(BundlePadding::DEFAULT), 2);
        assert_eq!(count_for(BundlePadding::UNPADDED), 1);
    }

    /// Each Orchard protocol value pool's builder takes its padding from its
    /// own `BuildConfig::Standard` field.
    #[test]
    #[cfg(feature = "circuits")]
    fn orchard_protocol_padding_is_per_pool() {
        let bundle_types = |orchard_padding, ironwood_padding| {
            let builder = Builder::new(
                nu6_3_test_network(),
                zcash_protocol::consensus::BlockHeight::from_u32(10),
                BuildConfig::Standard {
                    sapling_anchor: None,
                    orchard_anchor: Some(orchard::Anchor::empty_tree()),
                    ironwood_anchor: Some(orchard::Anchor::empty_tree()),
                    orchard_padding,
                    ironwood_padding,
                },
            );

            (
                builder.orchard_builder.as_ref().unwrap().bundle_type(),
                builder.ironwood_builder.as_ref().unwrap().bundle_type(),
            )
        };

        for (orchard_padding, ironwood_padding) in [
            (BundlePadding::DEFAULT, BundlePadding::DEFAULT),
            (BundlePadding::UNPADDED, BundlePadding::DEFAULT),
            (BundlePadding::DEFAULT, BundlePadding::UNPADDED),
        ] {
            assert_eq!(
                bundle_types(orchard_padding, ironwood_padding),
                (
                    orchard_padding.bundle_type(),
                    ironwood_padding.bundle_type()
                ),
            );
        }
    }

    /// A network on which NU7 and NU8 both activate at height 11, so that no height is in the
    /// NU7 consensus branch.
    pub(super) fn nu8_test_network() -> LocalNetwork {
        nu6_3_test_network()
            .activating_through(NetworkUpgrade::Nu8, BlockHeight::from_u32(11))
            .expect("NU8 activates after NU6.3")
    }

    /// The ZIP 317 fee of a transaction of `logical_actions` logical actions that targets a
    /// height from NU8 activation on [`nu8_test_network`]. NU7 is active at those heights, so
    /// the Revision 2 marginal fee applies. `logical_actions` must be at least
    /// [`GRACE_ACTIONS`](crate::transaction::fees::zip317::GRACE_ACTIONS).
    #[cfg(feature = "circuits")]
    fn nu8_fee(logical_actions: usize) -> Zatoshis {
        let params = nu8_test_network();
        let nu8 = params
            .activation_height(NetworkUpgrade::Nu8)
            .expect("the NU8 test network activates NU8");
        (crate::transaction::fees::zip317::marginal_fee(&params, nu8) * logical_actions)
            .expect("the fee is in the valid monetary range")
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn v7_builder_availability_uses_target_height_not_expiry() {
        let params = nu8_test_network();
        let activation = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        for expiry in [0, 10_000].map(BlockHeight::from_u32) {
            let mut before = Builder::new(params, activation - 1, standard_build_config())
                .with_expiry_height(expiry);
            assert!(matches!(
                before.propose_version::<Infallible>(TxVersion::V7),
                Err(Error::TargetIncompatible(..)),
            ));
            before.consensus_branch_id = BranchId::Nu8;
            assert!(matches!(
                before.propose_version::<Infallible>(TxVersion::V7),
                Err(Error::TargetIncompatible(..)),
            ));
            for height in [activation, activation + 1] {
                let mut builder = Builder::new(params, height, standard_build_config())
                    .with_expiry_height(expiry);
                builder
                    .propose_version::<Infallible>(TxVersion::V7)
                    .unwrap();
            }
        }
    }

    /// From NU8, the builder refuses Sapling outputs worth more than the Sapling
    /// spends in every transaction version, before proving. Just before NU8 it
    /// reaches the balance check instead.
    #[test]
    #[cfg(feature = "circuits")]
    fn sapling_pool_deposit_is_refused_from_nu8() {
        let params = nu8_test_network();
        let activation = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let recipient = ExtendedSpendingKey::master(&[1; 32])
            .unwrap()
            .default_address()
            .1;
        let deposit = Zatoshis::const_from_u64(10_000);
        let builder = |height: BlockHeight, version: TxVersion| {
            let mut builder = Builder::new(
                params,
                height,
                BuildConfig::Standard {
                    sapling_anchor: Some(sapling::Anchor::empty_tree()),
                    orchard_anchor: None,
                    ironwood_anchor: None,
                    orchard_padding: BundlePadding::DEFAULT,
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            );
            builder.propose_version::<Infallible>(version).unwrap();
            builder
                .add_sapling_output::<Infallible>(None, recipient, deposit, MemoBytes::empty())
                .unwrap();
            builder
        };
        let build = |height, version| {
            builder(height, version).mock_build(
                &TransparentSigningSet::new(),
                &[],
                &[],
                UnwrapErr(SysRng),
            )
        };
        let build_for_pczt = |height, version| {
            builder(height, version).build_for_pczt(
                UnwrapErr(SysRng),
                &crate::transaction::fees::zip317::FeeRule::standard(),
            )
        };
        let expected = -ZatBalance::from(deposit);

        for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
            assert_matches!(
                build(activation, version),
                Err(Error::SaplingPoolDeposit { value_balance }) if value_balance == expected
            );
            assert_matches!(
                build_for_pczt(activation, version),
                Err(Error::SaplingPoolDeposit { value_balance }) if value_balance == expected
            );
        }
        for version in [TxVersion::V5, TxVersion::V6] {
            assert_matches!(
                build(activation - 1, version),
                Err(Error::InsufficientFunds(_))
            );
            assert_matches!(
                build_for_pczt(activation - 1, version),
                Err(Error::InsufficientFunds(_))
            );
        }
    }

    /// NU8 defaults to V6: ZIP 248 tells wallets to use the oldest valid format
    /// and V7 only when a feature requires it. An ordinary `Builder::new` must
    /// therefore stay V6, and V7 must remain available as a successful explicit
    /// opt-in.
    #[test]
    #[cfg(all(feature = "circuits", feature = "transparent-inputs"))]
    fn nu8_builder_defaults_to_v6_and_allows_explicit_v7() {
        let build = |version: Option<TxVersion>| {
            let mut transparent_signing_set = TransparentSigningSet::new();
            let sk = secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap();
            let pubkey = transparent_signing_set.add_key(sk);
            let prev_coin = TxOut::new(
                Zatoshis::const_from_u64(100_000),
                TransparentAddress::from_pubkey(&pubkey).script().into(),
            );

            let mut builder = Builder::new(
                nu8_test_network(),
                BlockHeight::from_u32(11),
                BuildConfig::Standard {
                    sapling_anchor: None,
                    orchard_anchor: None,
                    ironwood_anchor: None,
                    orchard_padding: BundlePadding::DEFAULT,
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            );
            if let Some(version) = version {
                builder
                    .propose_version::<Infallible>(version)
                    .expect("non-coinbase V7 is supported on NU8");
            }
            builder
                .add_transparent_p2pkh_input(pubkey, OutPoint::fake(), prev_coin)
                .unwrap();
            builder
                .add_transparent_output(
                    &TransparentAddress::PublicKeyHash([0; 20]),
                    (Zatoshis::const_from_u64(100_000) - nu8_fee(2)).unwrap(),
                )
                .unwrap();
            builder
                .mock_build(&transparent_signing_set, &[], &[], UnwrapErr(SysRng))
                .unwrap()
                .transaction()
                .version()
        };

        assert_eq!(build(None), TxVersion::V6);
        assert_eq!(build(Some(TxVersion::V7)), TxVersion::V7);
    }

    #[test]
    #[cfg(all(feature = "circuits", feature = "transparent-inputs"))]
    fn v7_builder_expiry_height_boundaries() {
        /// The synthetic funding coin pays the recipient and the standard minimum fee.
        const INPUT_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
        /// A zero expiry height disables transaction expiry.
        const EXPIRY_DISABLED: u32 = 0;
        let mut keys = TransparentSigningSet::new();
        let pubkey = keys
            .add_key(secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap());
        let recipient = TransparentAddress::from_pubkey(&pubkey);
        let fixture = |expiry_height| {
            let params = nu8_test_network();
            let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
            let mut builder = Builder::new(params, height, standard_build_config());
            builder
                .propose_version::<Infallible>(TxVersion::V7)
                .unwrap();
            builder
                .add_transparent_p2pkh_input(
                    pubkey,
                    OutPoint::fake(),
                    TxOut::new(INPUT_VALUE, recipient.script().into()),
                )
                .unwrap();
            builder
                .add_transparent_output(&recipient, (INPUT_VALUE - nu8_fee(2)).unwrap())
                .unwrap();
            builder.with_expiry_height(expiry_height)
        };
        let fee_rule = crate::transaction::fees::zip317::FeeRule::standard();
        for expiry in [
            EXPIRY_DISABLED,
            crate::transaction::zip248::MAX_EXPIRY_HEIGHT,
        ] {
            let expiry = BlockHeight::from_u32(expiry);
            let mut builder = fixture(expiry);
            builder
                .propose_version::<Infallible>(TxVersion::V7)
                .unwrap();
            let result = builder
                .mock_build(&keys, &[], &[], UnwrapErr(SysRng))
                .unwrap();
            assert_eq!(result.transaction().expiry_height(), expiry);
            result.transaction().check_v7_consensus_rules().unwrap();
            let parts = fixture(expiry)
                .build_for_pczt(UnwrapErr(SysRng), &fee_rule)
                .unwrap();
            assert_eq!(parts.pczt_parts.expiry_height, expiry);
        }

        let invalid = BlockHeight::from_u32(crate::transaction::zip248::MAX_EXPIRY_HEIGHT + 1);
        let mut builder = fixture(invalid);
        assert_matches!(
            builder.propose_version::<Infallible>(TxVersion::V7),
            Err(Error::InvalidExpiryHeight { expiry_height }) if expiry_height == invalid
        );
        assert_matches!(
            builder.mock_build(&keys, &[], &[], UnwrapErr(SysRng)),
            Err(Error::InvalidExpiryHeight { expiry_height }) if expiry_height == invalid
        );
        assert_matches!(
            fixture(invalid).build_for_pczt(UnwrapErr(SysRng), &fee_rule),
            Err(Error::InvalidExpiryHeight { expiry_height }) if expiry_height == invalid
        );
    }

    #[test]
    #[cfg(all(
        feature = "circuits",
        feature = "transparent-inputs",
        feature = "non-standard-fees"
    ))]
    fn v7_builder_rejects_oversized_payload() {
        /// Enough outputs to exceed the payload limit even without counts or inputs.
        const OUTPUT_COUNT: usize = MAX_BLOCK_BYTES / P2PKH_STANDARD_OUTPUT_SIZE + 1;
        let mut keys = TransparentSigningSet::new();
        let pubkey = keys
            .add_key(secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap());
        let recipient = TransparentAddress::from_pubkey(&pubkey);
        let params = nu8_test_network();
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let mut builder = Builder::new(params, height, standard_build_config());
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
        builder
            .add_transparent_p2pkh_input(
                pubkey,
                OutPoint::fake(),
                TxOut::new(MINIMUM_FEE, recipient.script().into()),
            )
            .unwrap();
        for _ in 0..OUTPUT_COUNT {
            builder
                .add_transparent_output(&recipient, Zatoshis::ZERO)
                .unwrap();
        }

        let result = builder.build(
            &keys,
            &transparent::builder::NoPqKeys,
            &[],
            &[],
            UnwrapErr(SysRng),
            &MockSpendProver,
            &MockOutputProver,
            &fixed::FeeRule::non_standard(MINIMUM_FEE),
        );
        assert_matches!(
            result,
            Err(Error::Digest(V7DigestError::EffectPayloadTooLarge { key }))
                if key.bundle_type() == BundleType::TRANSPARENT
        );
    }

    #[test]
    #[cfg(all(
        feature = "circuits",
        feature = "transparent-inputs",
        feature = "non-standard-fees"
    ))]
    fn v7_builder_rejects_unaddressable_transparent_input_before_signing() {
        const COUNT: usize = super::MAX_V7_SIGNATURE_COUNT + 1;
        let key = secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap();
        let pubkey = key.public_key();
        let recipient = TransparentAddress::from_pubkey(&pubkey);
        let params = nu8_test_network();
        let height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let mut builder = Builder::new(params, height, standard_build_config());
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
        for index in 0..COUNT {
            builder
                .add_transparent_p2pkh_input(
                    pubkey,
                    OutPoint::new([1; 32], u32::try_from(index).unwrap()),
                    TxOut::new(Zatoshis::ZERO, recipient.script().into()),
                )
                .unwrap();
        }
        // Signing even the first input would fail because no key is supplied.
        assert_matches!(
            builder.build(
                &TransparentSigningSet::new(),
                &transparent::builder::NoPqKeys,
                &[],
                &[],
                UnwrapErr(SysRng),
                &MockSpendProver,
                &MockOutputProver,
                &fixed::FeeRule::non_standard(Zatoshis::ZERO),
            ),
            Err(Error::TooManySignatureIndices {
                bundle_type: crate::transaction::zip248::BundleType::TRANSPARENT,
                count: COUNT,
            })
        );
    }

    /// [ZIP 248 §Cross-bundle and chain-context rules] requires the value pool
    /// deltas for each asset to sum to zero. A transaction that moves value
    /// through the transparent pool therefore needs a transparent delta, which
    /// only the builder can supply: the authorized bundle records no input
    /// values.
    ///
    /// [ZIP 248 §Cross-bundle and chain-context rules]: https://zips.z.cash/zip-0248
    #[test]
    #[cfg(all(feature = "circuits", feature = "transparent-inputs"))]
    fn v7_build_balances_the_transparent_value_pool() {
        let mut transparent_signing_set = TransparentSigningSet::new();
        let sk = secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap();
        let pubkey = transparent_signing_set.add_key(sk);
        let prev_coin = TxOut::new(
            Zatoshis::const_from_u64(100_000),
            TransparentAddress::from_pubkey(&pubkey).script().into(),
        );

        let mut builder = Builder::new(
            nu8_test_network(),
            BlockHeight::from_u32(11),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .expect("non-coinbase V7 is supported on NU8");
        builder
            .add_transparent_p2pkh_input(pubkey, OutPoint::fake(), prev_coin)
            .unwrap();
        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                (Zatoshis::const_from_u64(100_000) - nu8_fee(2)).unwrap(),
            )
            .unwrap();

        let result = builder
            .mock_build(&transparent_signing_set, &[], &[], UnwrapErr(SysRng))
            .unwrap();
        let data = result.transaction().clone().into_data();
        assert_eq!(data.version(), TxVersion::V7);
        assert_eq!(
            data.value_pool_deltas()
                .value_delta(crate::transaction::zip248::BundleType::TRANSPARENT),
            Some(ZatBalance::from(nu8_fee(2))),
        );
        data.check_v7_consensus_rules()
            .expect("the value pool deltas of a built v7 transaction must balance");
    }

    /// Every Spend, action and binding signature of a v7 transaction is created over
    /// its own [ZIP 248 variant 0] digest, so each must verify against its own context
    /// and none of them against a sibling's.
    ///
    /// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
    #[test]
    #[cfg(feature = "circuits")]
    fn v7_build_signs_each_shielded_input_and_binding_over_its_own_digest() {
        let spend_sk = orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap();
        let spend_fvk = orchard::keys::FullViewingKey::from(&spend_sk);
        let recipient = spend_fvk.address_at(0u32, orchard::keys::Scope::External);
        let rho = orchard::note::Rho::from_bytes(&[1; 32]).unwrap();
        let rseed = (0u8..=255)
            .find_map(|b| orchard::note::RandomSeed::from_bytes([b; 32], &rho).into_option())
            .expect("at least one test rseed is valid");
        let note = orchard::Note::from_parts(
            recipient,
            orchard::value::NoteValue::from_raw(100_000),
            rho,
            rseed,
            orchard::note::NoteVersion::V2,
        )
        .unwrap();
        let zero = orchard::tree::MerkleHashOrchard::from_bytes(&[0; 32]).unwrap();
        let merkle_path = orchard::tree::MerklePath::from_parts(0, [zero; 32]);
        let orchard_anchor = merkle_path.root(note.commitment().into());

        let mut builder = Builder::new(
            nu8_test_network(),
            BlockHeight::from_u32(11),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: Some(orchard_anchor),
                ironwood_anchor: Some(orchard::Anchor::empty_tree()),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .expect("non-coinbase V7 is supported on NU8");
        builder
            .add_orchard_spend::<Infallible>(spend_fvk, note, merkle_path)
            .unwrap();
        builder
            .add_ironwood_output::<Infallible>(
                None,
                recipient,
                (Zatoshis::const_from_u64(100_000) - nu8_fee(4)).unwrap(),
                MemoBytes::empty(),
            )
            .unwrap();

        let result = builder
            .mock_build(
                &TransparentSigningSet::new(),
                &[],
                &[orchard::keys::SpendAuthorizingKey::from(&spend_sk)],
                UnwrapErr(SysRng),
            )
            .unwrap();
        let tx = result.transaction();
        assert_eq!(tx.version(), TxVersion::V7);
        assert!(tx.transparent_bundle().is_none());
        // The Orchard spend funds the Ironwood output and the fee, so the fee is
        // only correct if the Ironwood value balance is counted.
        assert_eq!(
            tx.fee_paid(|_| Ok::<_, BalanceError>(None)).unwrap(),
            Some(nu8_fee(4)),
        );

        let txid = tx.txid();

        // The built transaction survives the byte-layer read path with the
        // same identifier and wire encoding.
        let mut encoded = Vec::new();
        tx.write(&mut encoded).unwrap();
        let parsed = crate::transaction::Transaction::read(&encoded[..], BranchId::Nu8).unwrap();
        assert_eq!(parsed.txid(), txid);
        let mut reserialized = Vec::new();
        parsed.write(&mut reserialized).unwrap();
        assert_eq!(reserialized, encoded);

        let sighash_data = V7SighashData::from_authorizing_context(
            &crate::transaction::tests::with_test_transparent_auth(
                tx.clone().into_data(),
                vec![],
                vec![],
            ),
            &(),
        )
        .unwrap();
        let mut seen = BTreeSet::new();
        let mut digests = |context: V7SignatureContext| {
            let digest = *sighash_data.signature_hash(&context).unwrap().as_ref();
            assert!(seen.insert(digest), "every signature digest is distinct");
            digest
        };

        for (bundle, action_context, binding_context) in [
            (
                tx.orchard_bundle(),
                (|index| V7SignatureContext::OrchardAction { index }) as fn(usize) -> _,
                V7SignatureContext::OrchardBinding,
            ),
            (
                tx.ironwood_bundle(),
                (|index| V7SignatureContext::IronwoodAction { index }) as fn(usize) -> _,
                V7SignatureContext::IronwoodBinding,
            ),
        ] {
            let bundle = bundle.expect("both Orchard-protocol bundles are present");
            // Padding gives every bundle at least two actions, so a shared digest
            // cannot pass this check.
            assert!(bundle.actions().len() >= 2);

            for (index, action) in bundle.actions().iter().enumerate() {
                let sighash = digests(action_context(index));
                action
                    .rk()
                    .verify(&sighash, action.authorization())
                    .expect("spend authorization signature verifies over its own digest");
            }

            let binding = digests(binding_context);
            bundle
                .binding_validating_key()
                .verify(&binding, bundle.authorization().binding_signature())
                .expect("binding signature verifies over its own digest");
        }
    }

    /// Two Sapling spends and two transparent inputs in one v7 transaction: every
    /// signature must verify only against its own builder-computed digest, so a
    /// bundle-wide or per-pool shared digest cannot pass.
    #[test]
    #[cfg(all(feature = "circuits", feature = "transparent-inputs"))]
    fn v7_build_signs_mixed_sapling_and_transparent_inputs_over_their_own_digests() {
        use sapling::value::CommitmentSum;

        let mut rng = UnwrapErr(SysRng);

        let tx_height = BlockHeight::from_u32(11);
        let extsk = ExtendedSpendingKey::master(&[]).expect("valid key");
        let dfvk = extsk.to_diversifiable_full_viewing_key();
        let ovk = Some(dfvk.fvk().ovk);
        let to = dfvk.default_address().1;

        // Two Sapling notes, both witnessed from the same anchor.
        let note1 = to.create_note(
            sapling::value::NoteValue::from_raw(59_999),
            Rseed::BeforeZip212(jubjub::Fr::random(&mut rng)),
        );
        let cmu1 = Node::from_cmu(&note1.cmu());
        let mut tree = CommitmentTree::<Node, 32>::empty();
        tree.append(cmu1).unwrap();
        let mut witness1 = IncrementalWitness::from_tree(tree.clone()).unwrap();

        let note2 = to.create_note(
            sapling::value::NoteValue::from_raw(1),
            Rseed::BeforeZip212(jubjub::Fr::random(&mut rng)),
        );
        let cmu2 = Node::from_cmu(&note2.cmu());
        tree.append(cmu2).unwrap();
        witness1.append(cmu2).unwrap();
        let witness2 = IncrementalWitness::from_tree(tree).unwrap();

        // Two distinct transparent P2PKH coins.
        let mut transparent_signing_set = TransparentSigningSet::new();
        let sk = secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap();
        let pubkey = transparent_signing_set.add_key(sk);
        let script: ::transparent::address::Script =
            TransparentAddress::from_pubkey(&pubkey).script().into();
        let amount = Zatoshis::const_from_u64(100_000);
        let outpoints = [OutPoint::new([1; 32], 0), OutPoint::new([2; 32], 1)];
        let prev_coins = outpoints
            .iter()
            .map(|_| TxOut::new(amount, script.clone()))
            .collect::<Vec<_>>();

        let mut builder = Builder::new(
            nu8_test_network(),
            tx_height,
            BuildConfig::Standard {
                sapling_anchor: Some(witness1.root().into()),
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .expect("non-coinbase V7 is supported on NU8");
        builder
            .add_sapling_spend::<Infallible>(dfvk.fvk().clone(), note1, witness1.path().unwrap())
            .unwrap();
        builder
            .add_sapling_spend::<Infallible>(dfvk.fvk().clone(), note2, witness2.path().unwrap())
            .unwrap();
        builder
            .add_sapling_output::<Infallible>(
                ovk,
                to,
                Zatoshis::const_from_u64(30_000),
                MemoBytes::empty(),
            )
            .unwrap();
        for (i, prev_coin) in prev_coins.into_iter().enumerate() {
            builder
                .add_transparent_p2pkh_input(pubkey, outpoints[i].clone(), prev_coin)
                .unwrap();
        }
        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                Zatoshis::const_from_u64(15_000),
            )
            .unwrap();
        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                // The value that the inputs leave after the other two outputs, less the fee.
                (Zatoshis::const_from_u64(215_000) - nu8_fee(4)).unwrap(),
            )
            .unwrap();

        let result = builder
            .mock_build(&transparent_signing_set, &[extsk], &[], UnwrapErr(SysRng))
            .unwrap();
        let tx = result.transaction();
        assert_eq!(tx.version(), TxVersion::V7);
        assert_eq!(tx.sapling_bundle().unwrap().shielded_spends().len(), 2);
        assert_eq!(tx.transparent_bundle().unwrap().vin().len(), 2);

        let scripts = [script.clone(), script];
        let sighash_data = V7SighashData::from_authorizing_context(
            &crate::transaction::tests::with_test_transparent_auth(
                tx.clone().into_data(),
                vec![amount; 2],
                scripts.to_vec(),
            ),
            &(),
        )
        .unwrap();
        let digest =
            |context: V7SignatureContext| *sighash_data.signature_hash(&context).unwrap().as_ref();
        let bundle = tx.transparent_bundle().unwrap();
        let transparent_context = |index| V7SignatureContext::Transparent { index };

        let sapling = tx.sapling_bundle().unwrap();
        let binding_digest = digest(V7SignatureContext::SaplingBinding);
        let transparent_digest = digest(transparent_context(0));
        let bvk = (sapling
            .shielded_spends()
            .iter()
            .map(|spend| spend.cv())
            .sum::<CommitmentSum>()
            - sapling
                .shielded_outputs()
                .iter()
                .map(|output| output.cv())
                .sum::<CommitmentSum>())
        .into_bvk(i64::from(*sapling.value_balance()));

        for (i, spend) in sapling.shielded_spends().iter().enumerate() {
            let own = digest(V7SignatureContext::SaplingSpend { index: i });
            spend
                .rk()
                .verify(&own, spend.spend_auth_sig())
                .expect("each Sapling spend verifies over its own digest");

            let sibling = digest(V7SignatureContext::SaplingSpend { index: 1 - i });
            assert_ne!(own, sibling);
            assert!(spend.rk().verify(&sibling, spend.spend_auth_sig()).is_err());
            assert!(
                spend
                    .rk()
                    .verify(&transparent_digest, spend.spend_auth_sig())
                    .is_err()
            );
        }
        bvk.verify(&binding_digest, &sapling.authorization().binding_sig)
            .expect("the Sapling binding signature verifies over its own digest");
        assert!(
            bvk.verify(
                &digest(V7SignatureContext::SaplingSpend { index: 0 }),
                &sapling.authorization().binding_sig
            )
            .is_err()
        );

        // Each transparent signature is DER-encoded with a trailing sighash type,
        // followed by the pushed public key.
        for (i, txin) in bundle.vin().iter().enumerate() {
            let script_sig = &txin.script_sig().0.0;
            let sig_len = script_sig[0] as usize;
            let mut sig_bytes = &script_sig[1..1 + sig_len];
            assert_eq!(sig_bytes.last(), Some(&::transparent::sighash::SIGHASH_ALL));
            sig_bytes = &sig_bytes[..sig_bytes.len() - 1];
            let sig = secp256k1::ecdsa::Signature::from_der(sig_bytes).unwrap();
            let key_len = script_sig[1 + sig_len] as usize;
            let tx_pubkey =
                secp256k1::PublicKey::from_slice(&script_sig[2 + sig_len..2 + sig_len + key_len])
                    .unwrap();

            let own = digest(transparent_context(i));
            let sibling = digest(transparent_context(1 - i));
            assert_ne!(own, sibling);
            tx_pubkey
                .verify(secp256k1::Message::from_digest(own), &sig)
                .expect("each transparent input verifies over its own digest");
            assert!(
                tx_pubkey
                    .verify(secp256k1::Message::from_digest(sibling), &sig)
                    .is_err()
            );
            assert!(
                tx_pubkey
                    .verify(secp256k1::Message::from_digest(binding_digest), &sig)
                    .is_err()
            );
        }
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn per_pool_bundle_types_build_two_plus_one_pczt() {
        let spend_fvk = orchard::keys::FullViewingKey::from(
            &orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap(),
        );
        let recipient = spend_fvk.address_at(0u32, orchard::keys::Scope::External);
        let rho = orchard::note::Rho::from_bytes(&[1; 32]).unwrap();
        let rseed = (0u8..=255)
            .find_map(|b| orchard::note::RandomSeed::from_bytes([b; 32], &rho).into_option())
            .expect("at least one test rseed is valid");
        let note = orchard::Note::from_parts(
            recipient,
            orchard::value::NoteValue::from_raw(100_000),
            rho,
            rseed,
            orchard::note::NoteVersion::V2,
        )
        .unwrap();
        let zero = orchard::tree::MerkleHashOrchard::from_bytes(&[0; 32]).unwrap();
        let merkle_path = orchard::tree::MerklePath::from_parts(0, [zero; 32]);
        let orchard_anchor = merkle_path.root(note.commitment().into());

        let mut builder = Builder::new(
            nu6_3_test_network(),
            zcash_protocol::consensus::BlockHeight::from_u32(10),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: Some(orchard_anchor),
                ironwood_anchor: Some(orchard::Anchor::empty_tree()),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::UNPADDED,
            },
        );
        builder
            .add_orchard_spend::<crate::transaction::fees::zip317::FeeRule>(
                spend_fvk,
                note,
                merkle_path,
            )
            .unwrap();
        builder
            .add_ironwood_output::<crate::transaction::fees::zip317::FeeRule>(
                None,
                recipient,
                Zatoshis::const_from_u64(85_000),
                MemoBytes::empty(),
            )
            .unwrap();

        let result = builder
            .build_for_pczt(
                UnwrapErr(SysRng),
                &crate::transaction::fees::zip317::FeeRule::standard(),
            )
            .unwrap();
        assert_eq!(
            result.pczt_parts.orchard.as_ref().unwrap().actions().len(),
            2
        );
        assert_eq!(
            result.pczt_parts.ironwood.as_ref().unwrap().actions().len(),
            1
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn add_orchard_change_output_records_change() {
        let target_height = TEST_NETWORK.activation_height(NetworkUpgrade::Nu5).unwrap();
        let mut builder = Builder::new(
            TEST_NETWORK,
            target_height,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        let fvk = orchard::keys::FullViewingKey::from(
            &orchard::keys::SpendingKey::from_bytes([0; 32]).unwrap(),
        );
        let recipient = fvk.address_at(0u32, orchard::keys::Scope::Internal);

        builder
            .add_orchard_change_output::<Infallible>(
                fvk,
                None,
                recipient,
                Zatoshis::const_from_u64(5_000),
                MemoBytes::empty(),
            )
            .unwrap();

        assert_eq!(
            builder.orchard_builder.as_ref().map(|b| b.changes().len()),
            Some(1)
        );
    }

    // This test only works with the transparent_inputs feature because we have to
    // be able to create a tx with a valid balance, without using Sapling inputs.
    #[test]
    #[cfg(all(feature = "transparent-inputs", feature = "circuits"))]
    fn binding_sig_absent_if_no_shielded_spend_or_output() {
        let sapling_activation_height = TEST_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .unwrap();

        // Create a builder with 0 fee, so we can construct t outputs
        let consensus_branch_id = BranchId::for_height(&TEST_NETWORK, sapling_activation_height);
        let mut builder = builder::Builder {
            params: TEST_NETWORK,
            tx_version: TxVersion::suggested_for_branch(consensus_branch_id),
            consensus_branch_id,
            kind: TransactionKind::Standard {
                forms: BundleForms::DEFAULT,
                origin: FormOrigin::Default,
            },
            target_height: sapling_activation_height,
            lock_time: 0,
            expiry_height: sapling_activation_height + default_tx_expiry_delta(consensus_branch_id),
            zip233_amount: Zatoshis::ZERO,
            transparent_builder: TransparentBuilder::empty(),
            sapling_builder: None,
            orchard_builder: None,
            ironwood_builder: None,
            _progress_notifier: (),
        };

        let mut transparent_signing_set = TransparentSigningSet::new();
        let sk = secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap();
        let pubkey = transparent_signing_set.add_key(sk);
        let prev_coin = TxOut::new(
            Zatoshis::const_from_u64(50000),
            TransparentAddress::from_pubkey(&pubkey).script().into(),
        );
        builder
            .add_transparent_p2pkh_input(pubkey, OutPoint::fake(), prev_coin)
            .unwrap();

        // Create a tx with only t output. No binding_sig should be present
        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                Zatoshis::const_from_u64(40000),
            )
            .unwrap();

        let res = builder
            .mock_build(&transparent_signing_set, &[], &[], UnwrapErr(SysRng))
            .unwrap();
        // No binding signature, because only t input and outputs
        assert!(res.transaction().sapling_bundle().is_none());
    }

    /// A standard non-coinbase V6 build still pays a fee through the implicit
    /// legacy balance, so the value pool delta map carries no fee entry.
    #[test]
    #[cfg(all(feature = "transparent-inputs", feature = "circuits"))]
    fn v6_build_omits_the_fee_value_pool_delta() {
        let tx_height = TEST_NETWORK.activation_height(NetworkUpgrade::Nu7).unwrap();
        let consensus_branch_id = BranchId::for_height(&TEST_NETWORK, tx_height);
        assert_eq!(
            TxVersion::suggested_for_branch(consensus_branch_id),
            TxVersion::V6
        );

        let mut builder = builder::Builder {
            params: TEST_NETWORK,
            tx_version: TxVersion::V6,
            consensus_branch_id,
            kind: TransactionKind::Standard {
                forms: BundleForms::DEFAULT,
                origin: FormOrigin::Default,
            },
            target_height: tx_height,
            lock_time: 0,
            expiry_height: tx_height + default_tx_expiry_delta(consensus_branch_id),
            zip233_amount: Zatoshis::ZERO,
            transparent_builder: TransparentBuilder::empty(),
            sapling_builder: None,
            orchard_builder: None,
            ironwood_builder: None,
            _progress_notifier: (),
        };

        let mut transparent_signing_set = TransparentSigningSet::new();
        let sk = secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap();
        let pubkey = transparent_signing_set.add_key(sk);
        let input_value = Zatoshis::const_from_u64(50000);
        let prev_coin = TxOut::new(
            input_value,
            TransparentAddress::from_pubkey(&pubkey).script().into(),
        );
        builder
            .add_transparent_p2pkh_input(pubkey, OutPoint::fake(), prev_coin)
            .unwrap();
        // One P2PKH output does not increase the existing input's logical action count.
        let fee = builder
            .get_fee(&crate::transaction::fees::zip317::FeeRule::standard())
            .unwrap();
        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                (input_value - fee).unwrap(),
            )
            .unwrap();

        let res = builder
            .mock_build(&transparent_signing_set, &[], &[], UnwrapErr(SysRng))
            .unwrap();
        let transaction = res.transaction();
        assert_eq!(transaction.version(), TxVersion::V6);
        assert_eq!(transaction.value_pool_deltas().fee(), None);
        assert_eq!(
            transaction
                .value_pool_deltas()
                .value_delta(crate::transaction::zip248::BundleType::TRANSPARENT),
            None
        );
    }

    #[test]
    #[cfg(all(feature = "circuits", feature = "transparent-inputs"))]
    fn build_uses_overridden_expiry_height() {
        let tx_height = TEST_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .unwrap();
        let build_config = BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        };
        let mut builder =
            Builder::new(TEST_NETWORK, tx_height, build_config).with_expiry_height(0u32.into());

        let mut transparent_signing_set = TransparentSigningSet::new();
        let sk = secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap();
        let pubkey = transparent_signing_set.add_key(sk);
        let prev_coin = TxOut::new(
            Zatoshis::const_from_u64(50_000),
            TransparentAddress::from_pubkey(&pubkey).script().into(),
        );
        builder
            .add_transparent_p2pkh_input(pubkey, OutPoint::fake(), prev_coin)
            .unwrap();
        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                Zatoshis::const_from_u64(40_000),
            )
            .unwrap();

        let res = builder
            .mock_build(&transparent_signing_set, &[], &[], UnwrapErr(SysRng))
            .unwrap();
        assert_eq!(res.transaction().expiry_height(), 0u32.into());
    }

    #[test]
    #[cfg(all(feature = "circuits", feature = "transparent-inputs"))]
    fn build_rejects_lock_time_without_transparent_inputs() {
        const LOCK_TIME: u32 = 100;
        let tx_height = TEST_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .unwrap();
        let build_config = BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        };
        let mut builder =
            Builder::new(TEST_NETWORK, tx_height, build_config).with_lock_time(LOCK_TIME);
        builder
            .add_transparent_output(&TransparentAddress::PublicKeyHash([0; 20]), Zatoshis::ZERO)
            .unwrap();

        assert!(matches!(
            builder.mock_build(
                &TransparentSigningSet::new(),
                &[],
                &[],
                UnwrapErr(SysRng),
            ),
            Err(Error::LockTimeWithoutEligibleInput { lock_time }) if lock_time == LOCK_TIME
        ));
    }

    #[test]
    #[cfg(all(feature = "circuits", feature = "transparent-inputs"))]
    fn build_uses_lock_time_with_non_final_input_sequences() {
        const LOCK_TIME: u32 = 100;
        let tx_height = TEST_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .unwrap();
        let build_config = BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        };
        let mut builder =
            Builder::new(TEST_NETWORK, tx_height, build_config).with_lock_time(LOCK_TIME);
        assert_eq!(builder.lock_time(), LOCK_TIME);

        let mut transparent_signing_set = TransparentSigningSet::new();
        let sk = secp256k1::SecretKey::from_secret_bytes(TEST_TRANSPARENT_SECRET_KEY).unwrap();
        let pubkey = transparent_signing_set.add_key(sk);
        let prev_coin = TxOut::new(
            Zatoshis::const_from_u64(50_000),
            TransparentAddress::from_pubkey(&pubkey).script().into(),
        );
        builder
            .add_transparent_p2pkh_input(pubkey, OutPoint::fake(), prev_coin)
            .unwrap();
        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                Zatoshis::const_from_u64(40_000),
            )
            .unwrap();

        let res = builder
            .mock_build(&transparent_signing_set, &[], &[], UnwrapErr(SysRng))
            .unwrap();
        let transaction = res.transaction();
        assert_eq!(transaction.lock_time(), LOCK_TIME);
        assert_eq!(
            transaction
                .transparent_bundle()
                .unwrap()
                .vin()
                .first()
                .unwrap()
                .sequence(),
            u32::MAX - 1
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn build_rejects_mismatched_coinbase_expiry_height() {
        let tx_height = TEST_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .unwrap();
        let build_config = BuildConfig::Coinbase { miner_data: None };
        let mut builder =
            Builder::new(TEST_NETWORK, tx_height, build_config).with_expiry_height(0u32.into());

        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                Zatoshis::const_from_u64(50_000),
            )
            .unwrap();

        assert_matches!(
            builder.mock_build(&TransparentSigningSet::new(), &[], &[], UnwrapErr(SysRng)),
            Err(Error::CoinbaseExpiryHeightMismatch {
                target_height,
                expiry_height,
            }) if target_height == tx_height && expiry_height == 0u32.into()
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn binding_sig_present_if_shielded_spend() {
        let extsk =
            ExtendedSpendingKey::master(&[]).expect("the derivation path yields a valid key");
        let dfvk = extsk.to_diversifiable_full_viewing_key();
        let to = dfvk.default_address().1;

        let mut rng = UnwrapErr(SysRng);

        let note1 = to.create_note(
            sapling::value::NoteValue::from_raw(50000),
            Rseed::BeforeZip212(jubjub::Fr::random(&mut rng)),
        );
        let cmu1 = Node::from_cmu(&note1.cmu());
        let mut tree = CommitmentTree::<Node, 32>::empty();
        tree.append(cmu1).unwrap();
        let witness1 = IncrementalWitness::from_tree(tree).unwrap();

        let tx_height = TEST_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .unwrap();

        let build_config = BuildConfig::Standard {
            sapling_anchor: Some(witness1.root().into()),
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        };
        let mut builder = Builder::new(TEST_NETWORK, tx_height, build_config);

        // Create a tx with a sapling spend. binding_sig should be present
        builder
            .add_sapling_spend::<Infallible>(dfvk.fvk().clone(), note1, witness1.path().unwrap())
            .unwrap();

        builder
            .add_transparent_output(
                &TransparentAddress::PublicKeyHash([0; 20]),
                Zatoshis::const_from_u64(35000),
            )
            .unwrap();

        // A binding signature (and bundle) is present because there is a Sapling spend.
        let res = builder
            .mock_build(
                &TransparentSigningSet::new(),
                &[extsk],
                &[],
                UnwrapErr(SysRng),
            )
            .unwrap();
        assert!(res.transaction().sapling_bundle().is_some());
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn fails_on_negative_change() {
        let mut rng = UnwrapErr(SysRng);

        // Just use the master key as the ExtendedSpendingKey for this test
        let extsk =
            ExtendedSpendingKey::master(&[]).expect("the derivation path yields a valid key");
        let tx_height = TEST_NETWORK
            .activation_height(NetworkUpgrade::Sapling)
            .unwrap();

        // Fails with no inputs or outputs
        // 0.0001 t-ZEC fee
        {
            let build_config = BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            };
            let builder = Builder::new(TEST_NETWORK, tx_height, build_config);
            assert_matches!(
                builder.mock_build(&TransparentSigningSet::new(), &[], &[], UnwrapErr(SysRng)),
                Err(Error::InsufficientFunds(expected)) if expected == MINIMUM_FEE.into()
            );
        }

        let dfvk = extsk.to_diversifiable_full_viewing_key();
        let ovk = Some(dfvk.fvk().ovk);
        let to = dfvk.default_address().1;

        let extsks = &[extsk];

        // Fail if there is only a Sapling output
        // 0.0005 z-ZEC out, 0.0001 t-ZEC fee
        {
            let build_config = BuildConfig::Standard {
                sapling_anchor: Some(sapling::Anchor::empty_tree()),
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            };
            let mut builder = Builder::new(TEST_NETWORK, tx_height, build_config);
            builder
                .add_sapling_output::<Infallible>(
                    ovk,
                    to,
                    Zatoshis::const_from_u64(50000),
                    MemoBytes::empty(),
                )
                .unwrap();
            assert_matches!(
                builder.mock_build(&TransparentSigningSet::new(), extsks, &[], UnwrapErr(SysRng)),
                Err(Error::InsufficientFunds(expected)) if
                    expected == (Zatoshis::const_from_u64(50000) + MINIMUM_FEE).unwrap().into()
            );
        }

        // Fail if there is only a transparent output
        // 0.0005 t-ZEC out, 0.0001 t-ZEC fee
        {
            let build_config = BuildConfig::Standard {
                sapling_anchor: Some(sapling::Anchor::empty_tree()),
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            };
            let mut builder = Builder::new(TEST_NETWORK, tx_height, build_config);
            builder
                .add_transparent_output(
                    &TransparentAddress::PublicKeyHash([0; 20]),
                    Zatoshis::const_from_u64(50000),
                )
                .unwrap();
            assert_matches!(
                builder.mock_build(&TransparentSigningSet::new(), extsks, &[], UnwrapErr(SysRng)),
                Err(Error::InsufficientFunds(expected)) if expected ==
                    (Zatoshis::const_from_u64(50000) + MINIMUM_FEE).unwrap().into()
            );
        }

        // Fail if there is only a burn
        // 0.0005 burned, 0.0001 t-ZEC fee
        {
            let build_config = BuildConfig::Standard {
                sapling_anchor: Some(sapling::Anchor::empty_tree()),
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            };
            let mut builder =
                Builder::new(nu7_test_network(), BlockHeight::from_u32(11), build_config);
            builder.set_zip233_amount(Zatoshis::const_from_u64(50000));

            assert_matches!(
                builder.mock_build(
                    &TransparentSigningSet::new(),
                    extsks,
                    &[],
                    UnwrapErr(SysRng)
                ),
                Err(Error::TargetIncompatible(BranchId::Nu7, _, None))
            );
        }

        let note1 = to.create_note(
            sapling::value::NoteValue::from_raw(59999),
            Rseed::BeforeZip212(jubjub::Fr::random(&mut rng)),
        );
        let cmu1 = Node::from_cmu(&note1.cmu());
        let mut tree = CommitmentTree::<Node, 32>::empty();
        tree.append(cmu1).unwrap();
        let mut witness1 = IncrementalWitness::from_tree(tree.clone()).unwrap();

        // Fail if there is insufficient input
        // 0.0003 z-ZEC out, 0.00015 t-ZEC out, 0.00015 t-ZEC fee, 0.00059999 z-ZEC in
        {
            let build_config = BuildConfig::Standard {
                sapling_anchor: Some(witness1.root().into()),
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            };
            let mut builder = Builder::new(TEST_NETWORK, tx_height, build_config);
            builder
                .add_sapling_spend::<Infallible>(
                    dfvk.fvk().clone(),
                    note1.clone(),
                    witness1.path().unwrap(),
                )
                .unwrap();
            builder
                .add_sapling_output::<Infallible>(
                    ovk,
                    to,
                    Zatoshis::const_from_u64(30000),
                    MemoBytes::empty(),
                )
                .unwrap();
            builder
                .add_transparent_output(
                    &TransparentAddress::PublicKeyHash([0; 20]),
                    Zatoshis::const_from_u64(15000),
                )
                .unwrap();
            assert_matches!(
                builder.mock_build(&TransparentSigningSet::new(), extsks, &[], UnwrapErr(SysRng)),
                Err(Error::InsufficientFunds(expected)) if expected == ZatBalance::const_from_i64(1)
            );
        }

        // Fail if there is insufficient input
        // 0.0003 z-ZEC out, 0.00005 t-ZEC out, 0.0001 burned, 0.00015 t-ZEC fee, 0.00059999 z-ZEC in
        {
            let build_config = BuildConfig::Standard {
                sapling_anchor: Some(witness1.root().into()),
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            };
            let mut builder =
                Builder::new(nu7_test_network(), BlockHeight::from_u32(11), build_config);
            builder
                .add_sapling_spend::<Infallible>(
                    dfvk.fvk().clone(),
                    note1.clone(),
                    witness1.path().unwrap(),
                )
                .unwrap();
            builder
                .add_sapling_output::<Infallible>(
                    ovk,
                    to,
                    Zatoshis::const_from_u64(30000),
                    MemoBytes::empty(),
                )
                .unwrap();
            builder
                .add_transparent_output(
                    &TransparentAddress::PublicKeyHash([0; 20]),
                    Zatoshis::const_from_u64(5000),
                )
                .unwrap();
            builder.set_zip233_amount(Zatoshis::const_from_u64(10000));
            assert_matches!(
                builder.mock_build(
                    &TransparentSigningSet::new(),
                    extsks,
                    &[],
                    UnwrapErr(SysRng)
                ),
                Err(Error::TargetIncompatible(BranchId::Nu7, _, None))
            );
        }

        let note2 = to.create_note(
            sapling::value::NoteValue::from_raw(1),
            Rseed::BeforeZip212(jubjub::Fr::random(&mut rng)),
        );
        let cmu2 = Node::from_cmu(&note2.cmu());
        tree.append(cmu2).unwrap();
        witness1.append(cmu2).unwrap();
        let witness2 = IncrementalWitness::from_tree(tree).unwrap();

        // Succeeds if there is sufficient input
        // 0.0003 z-ZEC out, 0.00015 t-ZEC out, 0.00015 t-ZEC fee, 0.0006 z-ZEC in
        {
            let build_config = BuildConfig::Standard {
                sapling_anchor: Some(witness1.root().into()),
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            };
            let mut builder = Builder::new(TEST_NETWORK, tx_height, build_config);
            builder
                .add_sapling_spend::<Infallible>(
                    dfvk.fvk().clone(),
                    note1.clone(),
                    witness1.path().unwrap(),
                )
                .unwrap();
            builder
                .add_sapling_spend::<Infallible>(
                    dfvk.fvk().clone(),
                    note2.clone(),
                    witness2.path().unwrap(),
                )
                .unwrap();
            builder
                .add_sapling_output::<Infallible>(
                    ovk,
                    to,
                    Zatoshis::const_from_u64(30000),
                    MemoBytes::empty(),
                )
                .unwrap();
            builder
                .add_transparent_output(
                    &TransparentAddress::PublicKeyHash([0; 20]),
                    Zatoshis::const_from_u64(15000),
                )
                .unwrap();
            let res = builder
                .mock_build(
                    &TransparentSigningSet::new(),
                    extsks,
                    &[],
                    UnwrapErr(SysRng),
                )
                .unwrap();
            assert_eq!(
                res.transaction()
                    .fee_paid(|_| Err(BalanceError::Overflow))
                    .unwrap(),
                Some(Zatoshis::const_from_u64(15_000))
            );
        }

        // NU7 rejects voluntary removal even when the inputs cover the requested amount.
        {
            let build_config = BuildConfig::Standard {
                sapling_anchor: Some(witness1.root().into()),
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            };
            let mut builder =
                Builder::new(nu7_test_network(), BlockHeight::from_u32(11), build_config);
            builder
                .add_sapling_spend::<Infallible>(
                    dfvk.fvk().clone(),
                    note1,
                    witness1.path().unwrap(),
                )
                .unwrap();
            builder
                .add_sapling_spend::<Infallible>(
                    dfvk.fvk().clone(),
                    note2,
                    witness2.path().unwrap(),
                )
                .unwrap();
            builder
                .add_sapling_output::<Infallible>(
                    ovk,
                    to,
                    Zatoshis::const_from_u64(30000),
                    MemoBytes::empty(),
                )
                .unwrap();
            builder
                .add_transparent_output(
                    &TransparentAddress::PublicKeyHash([0; 20]),
                    Zatoshis::const_from_u64(5000),
                )
                .unwrap();
            builder.set_zip233_amount(Zatoshis::const_from_u64(10000));
            assert_matches!(
                builder.mock_build(
                    &TransparentSigningSet::new(),
                    extsks,
                    &[],
                    UnwrapErr(SysRng)
                ),
                Err(Error::TargetIncompatible(BranchId::Nu7, _, None))
            );
        }
    }

    #[cfg(all(feature = "circuits", feature = "std"))]
    #[test]
    fn cached_orchard_proving_key_reuses_one_instance_per_version() {
        // Repeated calls for the same circuit version return the very same cached
        // key, so building many transactions does not reconstruct it each time.
        let first = cached_orchard_proving_key(OrchardCircuitVersion::FixedPostNu6_2);
        let second = cached_orchard_proving_key(OrchardCircuitVersion::FixedPostNu6_2);
        assert!(ptr::eq(first, second));

        // Distinct circuit versions are cached independently.
        let other = cached_orchard_proving_key(OrchardCircuitVersion::PostNu6_3);
        assert!(!ptr::eq(first, other));
    }
}
