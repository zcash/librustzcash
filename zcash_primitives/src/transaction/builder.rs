//! Structs for building transactions.
//!
//! PCZT construction does not require `circuits`. The feature is only required
//! to finalize transactions with shielded proofs.

use core::{cmp::Ordering, fmt};

use ::transparent::builder::TransparentBuilder as TransparentBundleBuilder;
use corez::io;
use zcash_protocol::{
    PoolType,
    consensus::{BlockHeight, BranchId, Parameters},
    value::{BalanceError, ZatBalance, Zatoshis},
};
use zcash_script::opcode::PushValue;

use crate::transaction::zip248;
use crate::transaction::{
    TransactionBalanceError, TransactionPartsError, TxVersion, coinbase,
    fees::{
        FeeRule,
        transparent::{InputView, OutputView},
    },
};

#[cfg(feature = "orchard")]
use {
    crate::transaction::components::orchard::bundle_version_for_branch,
    rand_core::{CryptoRng, Rng},
    zcash_protocol::memo::MemoBytes,
};

#[cfg(all(feature = "sapling", feature = "orchard"))]
use {crate::transaction::AllNativeTransaction, ::sapling::builder::SaplingMetadata};

#[cfg(not(feature = "transparent-inputs"))]
use core::convert::Infallible;

use super::sighash::SighashError;

#[cfg(all(feature = "orchard", feature = "circuits", feature = "std"))]
mod proving_key;

#[macro_use]
mod common;
mod signing;
mod transparent_builder;

pub use common::TransparentPcztParts;
pub use transparent_builder::{TransparentBuildConfig, TransparentBuilder, TransparentTransaction};

#[cfg(feature = "sapling")]
mod sapling_builder;

#[cfg(feature = "sapling")]
pub use sapling_builder::{
    SaplingBuildConfig, SaplingBuildResult, SaplingBuilder, SaplingPcztResult, SaplingTransaction,
};

#[cfg(feature = "orchard")]
#[macro_use]
mod orchard_builder;

#[cfg(feature = "orchard")]
pub use orchard_builder::{
    OrchardBuildConfig, OrchardBuildResult, OrchardBuilder, OrchardPcztResult, OrchardTransaction,
};

#[cfg(all(feature = "sapling", feature = "orchard"))]
mod mixed;

#[cfg(all(feature = "sapling", feature = "orchard"))]
pub use mixed::Builder;

#[cfg(all(feature = "orchard", feature = "circuits", feature = "std"))]
pub use proving_key::cached_orchard_proving_key;

pub use zcash_protocol::consensus::{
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

/// Errors that can occur during transaction construction.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error<FE> {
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
    /// An overflow or underflow occurred when computing value balances
    Balance(BalanceError),
    /// The constructed value pool accounting does not match the bundles.
    Accounting(TransactionBalanceError),
    /// Transaction parts disagree with one another.
    Parts(TransactionPartsError),
    /// An error occurred in constructing the transparent parts of a transaction.
    TransparentBuild(transparent::builder::Error),
    /// The legacy transparent signer was given a bundle containing PQ data.
    /// The data for a transparent null-data output is longer than the maximum length
    /// that is relayed.
    NullDataTooLong {
        /// The length of the data provided.
        actual: usize,
        /// The maximum length.
        limit: usize,
    },
    /// An error occurred in constructing the Sapling parts of a transaction.
    #[cfg(feature = "sapling")]
    SaplingBuild(sapling::builder::Error),
    /// An error occurred in constructing the Orchard parts of a transaction.
    #[cfg(feature = "orchard")]
    OrchardBuild(orchard::builder::BuildError),
    /// An error occurred in constructing the Ironwood parts of a transaction.
    #[cfg(feature = "orchard")]
    IronwoodBuild(orchard::builder::BuildError),
    /// An error occurred in adding an Orchard Spend to a transaction.
    #[cfg(feature = "orchard")]
    OrchardSpend(orchard::builder::SpendError),
    /// An error occurred in adding an Orchard Output to a transaction.
    #[cfg(feature = "orchard")]
    OrchardRecipient(orchard::builder::OutputError),
    /// An error occurred in adding an Ironwood Spend to a transaction.
    #[cfg(feature = "orchard")]
    IronwoodSpend(orchard::builder::SpendError),
    /// An Ironwood spend note used an unsupported note plaintext version.
    #[cfg(feature = "orchard")]
    IronwoodSpendUnsupportedNoteVersion(orchard::NoteVersion),
    /// An error occurred in adding an Ironwood Output to a transaction.
    #[cfg(feature = "orchard")]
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
    /// The builder was constructed with a target height before NU5 activation, but an Orchard
    /// spend or output was added.
    OrchardBuilderNotAvailable,
    /// The builder was constructed with a target height before NU6.3 activation,
    /// or without an Ironwood anchor, but an Ironwood spend or output was added.
    IronwoodBuilderNotAvailable,
    /// Anchors can be deferred to proving time only under a transaction version whose
    /// txid and sighash exclude shielded anchors (V6, NU6.3 onward); this version commits
    /// its signatures to the anchors, so they must be supplied at build time (use
    /// a builder with a fixed anchor).
    AnchorDeferralUnsupported(TxVersion),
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
}

impl<FE: fmt::Display> fmt::Display for Error<FE> {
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
            Error::Accounting(e) => write!(f, "Invalid transaction accounting: {e}"),
            Error::Parts(e) => write!(f, "Inconsistent transaction parts: {e}"),
            Error::Fee(e) => write!(f, "An error occurred in fee calculation: {e}"),
            Error::Transaction(err) => write!(f, "Could not serialize transaction: {err}"),
            Error::Digest(err) => write!(f, "Could not compute transaction digests: {err}"),
            Error::Sighash(err) => write!(f, "Could not compute signature hash: {err}"),
            Error::TooManySignatureIndices { bundle_type, count } => write!(
                f,
                "{bundle_type:?} has too many V7 signature indices ({count})"
            ),
            Error::TransparentBuild(err) => err.fmt(f),
            Error::NullDataTooLong { actual, limit } => write!(
                f,
                "Provided null data is longer than the maximum supported length (actual: {actual}, limit: {limit})"
            ),
            #[cfg(feature = "sapling")]
            Error::SaplingBuild(err) => err.fmt(f),
            #[cfg(feature = "orchard")]
            Error::OrchardBuild(err) => write!(f, "{err:?}"),
            #[cfg(feature = "orchard")]
            Error::IronwoodBuild(err) => write!(f, "{err:?}"),
            #[cfg(feature = "orchard")]
            Error::OrchardSpend(err) => write!(f, "Could not add Orchard spend: {err}"),
            #[cfg(feature = "orchard")]
            Error::OrchardRecipient(err) => write!(f, "Could not add Orchard recipient: {err}"),
            #[cfg(feature = "orchard")]
            Error::IronwoodSpend(err) => write!(f, "Could not add Ironwood spend: {err}"),
            #[cfg(feature = "orchard")]
            Error::IronwoodSpendUnsupportedNoteVersion(version) => write!(
                f,
                "Could not add Ironwood spend: note version {version:?} is unsupported"
            ),
            #[cfg(feature = "orchard")]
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
            Error::OrchardBuilderNotAvailable => write!(
                f,
                "Cannot create Orchard transactions without an Orchard anchor, or before NU5 activation"
            ),
            Error::IronwoodBuilderNotAvailable => write!(
                f,
                "Cannot create Ironwood transactions without an Ironwood anchor, or before NU6.3 activation"
            ),
            Error::AnchorDeferralUnsupported(version) => write!(
                f,
                "Transaction version {version:?} commits its signatures to shielded anchors, so anchors cannot be deferred to proving time"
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
        }
    }
}

impl<FE: fmt::Debug + fmt::Display> core::error::Error for Error<FE> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Transaction(error) => Some(error),
            Self::Digest(error) => Some(error),
            Self::Sighash(error) => Some(error),
            Self::Balance(error) => Some(error),
            Self::Accounting(error) => Some(error),
            Self::Parts(error) => Some(error),
            Self::TransparentBuild(error) => Some(error),
            Self::Coinbase(error) => Some(error),
            Self::V7Consensus(error) => Some(error),
            #[cfg(all(feature = "std", feature = "sapling"))]
            Self::SaplingBuild(error) => Some(error),
            #[cfg(all(feature = "std", feature = "orchard"))]
            Self::OrchardBuild(error) | Self::IronwoodBuild(error) => Some(error),
            #[cfg(all(feature = "std", feature = "orchard"))]
            Self::OrchardSpend(error) | Self::IronwoodSpend(error) => Some(error),
            #[cfg(all(feature = "std", feature = "orchard"))]
            Self::OrchardRecipient(error) | Self::IronwoodRecipient(error) => Some(error),
            _ => None,
        }
    }
}

impl<FE> From<BalanceError> for Error<FE> {
    fn from(e: BalanceError) -> Self {
        Error::Balance(e)
    }
}

impl<FE> From<transparent::builder::Error> for Error<FE> {
    fn from(err: transparent::builder::Error) -> Self {
        Error::TransparentBuild(err)
    }
}

impl<FE> From<FeeError<FE>> for Error<FE> {
    fn from(e: FeeError<FE>) -> Self {
        Error::Fee(e)
    }
}

#[cfg(feature = "sapling")]
impl<FE> From<sapling::builder::Error> for Error<FE> {
    fn from(e: sapling::builder::Error) -> Self {
        Error::SaplingBuild(e)
    }
}

#[cfg(feature = "orchard")]
impl<FE> From<orchard::builder::SpendError> for Error<FE> {
    fn from(e: orchard::builder::SpendError) -> Self {
        Error::OrchardSpend(e)
    }
}

impl<FE> From<coinbase::Error> for Error<FE> {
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
/// coinbase construction is a property of the whole transaction, selected by a
/// configuration such as [`OrchardBuildConfig::coinbase`], never by an individual pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(feature = "orchard")]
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

#[cfg(feature = "orchard")]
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
#[cfg(all(feature = "sapling", feature = "orchard"))]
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

#[cfg(all(feature = "sapling", feature = "orchard"))]
impl BuildConfig {
    /// Returns the Sapling bundle type and anchor at the target height.
    ///
    /// Coinbase configurations have no Sapling support from NU8 activation onward.
    pub fn sapling_builder_config<P: Parameters>(
        &self,
        params: &P,
        target_height: BlockHeight,
    ) -> Option<(sapling::builder::BundleType, sapling::Anchor)> {
        let anchor = match self {
            Self::Standard { sapling_anchor, .. } => *sapling_anchor,
            _ => None,
        };
        sapling_builder::bundle_config(params, target_height, self.kind(), anchor)
    }

    /// Returns `true` if this configuration is for building a coinbase transaction.
    pub fn is_coinbase(&self) -> bool {
        self.kind().is_coinbase()
    }

    fn kind(&self) -> BuildKind {
        match self {
            BuildConfig::Standard { .. } => BuildKind::Standard,
            BuildConfig::Coinbase { .. } => BuildKind::LegacyCoinbase,
            BuildConfig::V7Coinbase(_) => BuildKind::V7Coinbase,
        }
    }
}

#[derive(Clone, Copy)]
enum BuildKind {
    Standard,
    LegacyCoinbase,
    V7Coinbase,
}

impl BuildKind {
    fn is_coinbase(self) -> bool {
        !matches!(self, Self::Standard)
    }

    fn default_version(self, branch: BranchId) -> TxVersion {
        match self {
            Self::V7Coinbase => TxVersion::V7,
            #[cfg(zcash_unstable = "nutachyon")]
            Self::LegacyCoinbase if branch == BranchId::NuTachyon => TxVersion::V6,
            _ => TxVersion::suggested_for_branch(branch),
        }
    }

    fn default_expiry_height(self, branch: BranchId, target_height: BlockHeight) -> BlockHeight {
        if self.is_coinbase() {
            target_height
        } else {
            target_height + default_tx_expiry_delta(branch)
        }
    }

    fn allows_version(self, version: TxVersion) -> bool {
        match self {
            Self::Standard => true,
            Self::LegacyCoinbase => version != TxVersion::V7,
            Self::V7Coinbase => version == TxVersion::V7,
        }
    }
}

#[derive(Default)]
struct ShieldedPoolsInUse {
    sapling: bool,
    orchard: bool,
    ironwood: bool,
}

fn check_shielded_version<FE>(
    branch: BranchId,
    version: TxVersion,
    in_use: ShieldedPoolsInUse,
) -> Result<(), Error<FE>> {
    if in_use.sapling && !(version.has_sapling() && branch.has_sapling()) {
        return Err(Error::TargetIncompatible(
            branch,
            version,
            Some(PoolType::SAPLING),
        ));
    }

    if in_use.orchard && !(version.has_orchard() && branch.has_orchard()) {
        return Err(Error::TargetIncompatible(
            branch,
            version,
            Some(PoolType::ORCHARD),
        ));
    }

    let ironwood_branch = match branch {
        BranchId::Nu6_3 | BranchId::Nu7 | BranchId::Nu8 => true,
        #[cfg(zcash_unstable = "nutachyon")]
        BranchId::NuTachyon => true,
        _ => false,
    };
    if in_use.ironwood && !(version.has_ironwood() && ironwood_branch) {
        return Err(Error::TargetIncompatible(branch, version, None));
    }

    Ok(())
}

fn check_builder_version<P: Parameters, FE>(
    params: &P,
    branch: BranchId,
    target_height: BlockHeight,
    expiry_height: BlockHeight,
    kind: BuildKind,
    version: TxVersion,
) -> Result<(), Error<FE>> {
    if !version.valid_in_branch(branch)
        || version == TxVersion::V7
            && !zip248::BundleType::TRANSPARENT.is_available(params, target_height)
    {
        return Err(Error::TargetIncompatible(branch, version, None));
    }

    if !kind.is_coinbase() {
        check_non_coinbase_expiry_height(version, expiry_height)?;
    }

    if !kind.allows_version(version) {
        return Err(Error::TargetIncompatible(branch, version, None));
    }

    Ok(())
}

#[derive(Clone, Copy, Default)]
struct ShieldedFeeCounts {
    sapling_spends: usize,
    sapling_outputs: usize,
    orchard_actions: usize,
    ironwood_actions: usize,
}

fn fee_required<P: Parameters, FR: FeeRule>(
    params: &P,
    target_height: BlockHeight,
    transparent: Option<&TransparentBundleBuilder<Zatoshis>>,
    shielded: ShieldedFeeCounts,
    fee_rule: &FR,
) -> Result<Zatoshis, FeeError<FR::Error>> {
    #[cfg(feature = "transparent-inputs")]
    let transparent_inputs = transparent.map_or(&[][..], TransparentBundleBuilder::inputs);

    #[cfg(not(feature = "transparent-inputs"))]
    let transparent_inputs: &[Infallible] = &[];

    let transparent_outputs = transparent.map_or(&[][..], TransparentBundleBuilder::outputs);

    fee_rule
        .fee_required(
            params,
            target_height,
            transparent_inputs.iter().map(InputView::serialized_size),
            transparent_outputs.iter().map(OutputView::serialized_size),
            shielded.sapling_spends,
            shielded.sapling_outputs,
            shielded.orchard_actions,
            shielded.ironwood_actions,
        )
        .map_err(FeeError::FeeRule)
}

#[cfg(feature = "orchard")]
fn orchard_action_count(
    builder: &orchard::builder::Builder,
    is_coinbase: bool,
    bundle_version: orchard::bundle::BundleVersion,
) -> Result<usize, &'static str> {
    let num_spends = builder.spends().len();
    let num_outputs = builder
        .outputs()
        .len()
        .checked_add(builder.changes().len())
        .ok_or("num_outputs + num_changes overflowed")?;

    // The bundle type must match the one the builder was constructed with (see
    // `orchard_builder` / `ironwood_builder`); read it back from the builder so
    // the two cannot drift.
    let bundle_type = builder.bundle_type();

    // The flags must match those the builder constructs for each configuration (see
    // `orchard_builder`). For a `Coinbase` bundle `num_actions` ignores the flags, but supplying
    // the matching set keeps the two paths consistent.
    let flags = if is_coinbase {
        orchard::bundle::Flags::SPENDS_DISABLED
    } else {
        bundle_version.default_flags()
    };

    bundle_type.num_actions(flags, num_spends, num_outputs)
}

#[cfg(feature = "orchard")]
type OrchardPcztBundle = (
    Option<orchard::pczt::Bundle>,
    orchard::builder::BundleMetadata,
);

#[cfg(feature = "orchard")]
fn build_orchard_pczt<R: Rng + CryptoRng, FE>(
    builder: Option<orchard::builder::Builder>,
    rng: &mut R,
    map_err: impl FnOnce(orchard::builder::BuildError) -> Error<FE>,
) -> Result<OrchardPcztBundle, Error<FE>> {
    builder
        .map(|builder| builder.build_for_pczt(rng).map_err(map_err))
        .transpose()
        .map(|result| {
            result.map_or_else(
                || (None, orchard::builder::BundleMetadata::empty()),
                |(bundle, meta)| (Some(bundle), meta),
            )
        })
}

fn check_non_coinbase_expiry_height<FE>(
    version: TxVersion,
    expiry_height: BlockHeight,
) -> Result<(), Error<FE>> {
    if version == TxVersion::V7 && u32::from(expiry_height) > zip248::MAX_EXPIRY_HEIGHT {
        Err(Error::InvalidExpiryHeight { expiry_height })
    } else {
        Ok(())
    }
}

fn check_balance_after_fees<FE>(balance: ZatBalance) -> Result<(), Error<FE>> {
    match balance.cmp(&ZatBalance::zero()) {
        Ordering::Less => Err(Error::InsufficientFunds(-balance)),
        Ordering::Greater => Err(Error::ChangeRequired(balance)),
        Ordering::Equal => Ok(()),
    }
}

fn check_fee_balance<FE>(
    version: TxVersion,
    balances: impl IntoIterator<Item = ZatBalance>,
    fee: Zatoshis,
) -> Result<(), Error<FE>> {
    let balances = balances.into_iter();
    let balance = if version == TxVersion::V7 {
        // ZIP 248 balances individually bounded deltas together. Only the
        // final imbalance, if any, needs to fit in ZatBalance for reporting.
        let total = balances.map(i64::from).sum::<i64>();
        ZatBalance::from_i64(total - i64::from(ZatBalance::from(fee)))?
    } else {
        // Legacy fee accounting checks the running pool balance before
        // deducting the fee, in transaction pool order.
        let value_balance = balances.sum::<Option<_>>().ok_or(BalanceError::Overflow)?;
        (value_balance - fee).ok_or(BalanceError::Underflow)?
    };
    check_balance_after_fees(balance)
}

/// A builder for V6 and later transactions constructed as PCZTs with their
/// Orchard-family anchors DEFERRED to proving time, per [ZIP 374].
///
/// [`OrchardBuilder`] requires each shielded pool's anchor in its [`OrchardBuildConfig`] and a Merkle
/// witness rooting to it for every spend it adds. This builder takes no anchors at all:
/// spends are added as bare `(fvk, note)` pairs through the `orchard` crate's own
/// deferred-anchor support ([`orchard::builder::Builder::new_with_anchor_deferred`]), and the
/// emitted PCZT carries ABSENT anchor and witness fields, which the PCZT Updater role
/// (`set_{orchard,ironwood}_anchor` / `set_*_spend_witnesses`) fills in at proving time,
/// after the transaction has been finalized and SIGNED. This is sound exactly for V6 and later
/// transaction formats, whose txid and sighash exclude Sapling and Orchard-family anchors (they are
/// committed only by the authorizing-data digest), so neither the transaction id nor any
/// signature commits to the deferred values; [`Self::new`] refuses any earlier format.
/// The witness-to-anchor consistency check that [`OrchardBuilder`] performs per spend at
/// add-spend time is performed instead by the PCZT Prover role, once the real anchor and
/// witnesses are present.
///
/// The builder is deliberately restricted to the two Orchard-family pools (Orchard and
/// Ironwood): their nullifiers are derived from the note alone, so a spend can be signed
/// before its witness is known. A Sapling nullifier commits to the note's tree position,
/// so Sapling spends can never defer their witnesses, and transparent inputs are out of
/// scope for the pre-signing flows this builder serves.
///
/// [ZIP 374]: https://zips.z.cash/zip-0374
#[cfg(feature = "orchard")]
pub struct DeferredPcztBuilder<P> {
    params: P,
    tx_version: TxVersion,
    consensus_branch_id: BranchId,
    target_height: BlockHeight,
    expiry_height: BlockHeight,
    orchard_builder: orchard::builder::Builder,
    orchard_bundle_version: orchard::bundle::BundleVersion,
    ironwood_builder: orchard::builder::Builder,
}

#[cfg(feature = "orchard")]
impl<P: Parameters> DeferredPcztBuilder<P> {
    /// Creates a builder targeting the block at `target_height`, with the given
    /// transactional bundle padding for each Orchard-family pool.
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
        let consensus_branch_id = BranchId::for_height(&params, target_height);
        let tx_version = BuildKind::Standard.default_version(consensus_branch_id);
        if !tx_version.has_ironwood() {
            return Err(Error::AnchorDeferralUnsupported(tx_version));
        }
        let orchard_bundle_version =
            bundle_version_for_branch(consensus_branch_id, orchard::ValuePool::Orchard)
                .expect("a branch with the V6 format supports the Orchard pool");
        let orchard_builder = orchard::builder::Builder::new_with_anchor_deferred(
            orchard_padding.bundle_type(),
            orchard_bundle_version,
            orchard_bundle_version.default_flags(),
            orchard::bundle::TxVersion::V6,
        )
        .map_err(Error::OrchardBuild)?;
        let ironwood_bundle_version = orchard::bundle::BundleVersion::ironwood_v3();
        let ironwood_builder = orchard::builder::Builder::new_with_anchor_deferred(
            ironwood_padding.bundle_type(),
            ironwood_bundle_version,
            ironwood_bundle_version.default_flags(),
            orchard::bundle::TxVersion::V6,
        )
        .map_err(Error::IronwoodBuild)?;
        Ok(DeferredPcztBuilder {
            params,
            tx_version,
            consensus_branch_id,
            target_height,
            expiry_height: BuildKind::Standard
                .default_expiry_height(consensus_branch_id, target_height),
            orchard_builder,
            orchard_bundle_version,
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
    /// spends and outputs added so far (each pool's action count includes the padding its
    /// bundle type prescribes).
    pub fn get_fee<FR: FeeRule>(&self, fee_rule: &FR) -> Result<Zatoshis, FeeError<FR::Error>> {
        self.fee_with_counts(self.action_counts()?, fee_rule)
    }

    fn action_counts<FE>(&self) -> Result<ShieldedFeeCounts, FeeError<FE>> {
        Ok(ShieldedFeeCounts {
            orchard_actions: orchard_action_count(
                &self.orchard_builder,
                false,
                self.orchard_bundle_version,
            )
            .map_err(FeeError::Bundle)?,
            ironwood_actions: orchard_action_count(
                &self.ironwood_builder,
                false,
                orchard::bundle::BundleVersion::ironwood_v3(),
            )
            .map_err(FeeError::Bundle)?,
            ..ShieldedFeeCounts::default()
        })
    }

    fn fee_with_counts<FR: FeeRule>(
        &self,
        counts: ShieldedFeeCounts,
        fee_rule: &FR,
    ) -> Result<Zatoshis, FeeError<FR::Error>> {
        fee_required(&self.params, self.target_height, None, counts, fee_rule)
    }

    /// Builds the added spends and outputs into the parts of an unproven PCZT whose
    /// anchors and real-spend witnesses are absent. After finalization and signing,
    /// install the anchors and witnesses using the PCZT Updater role before proving.
    ///
    /// With both native protocol features, convert the result with `PcztResult::from`
    /// for a Creator that accepts the mixed PCZT parts.
    ///
    /// Returns [`Error::InvalidExpiryHeight`] if a V7 expiry height exceeds the ZIP 248 limit.
    pub fn build_for_pczt<R: Rng + CryptoRng, FR: FeeRule>(
        self,
        mut rng: R,
        fee_rule: &FR,
    ) -> Result<OrchardPcztResult<P>, Error<FR::Error>> {
        check_non_coinbase_expiry_height(self.tx_version, self.expiry_height)?;
        let counts = self.action_counts()?;
        let fee = self.fee_with_counts(counts, fee_rule).map_err(Error::Fee)?;

        // After fees are accounted for, the value balance of the transaction must be zero.
        let balances = [
            self.orchard_builder
                .value_balance::<ZatBalance>()
                .map_err(|_| BalanceError::Overflow)?,
            self.ironwood_builder
                .value_balance::<ZatBalance>()
                .map_err(|_| BalanceError::Overflow)?,
        ];
        check_fee_balance(self.tx_version, balances, fee)?;

        let (orchard_bundle, orchard_meta) = build_orchard_pczt(
            (counts.orchard_actions > 0).then_some(self.orchard_builder),
            &mut rng,
            Error::OrchardBuild,
        )?;
        let (ironwood_bundle, ironwood_meta) = build_orchard_pczt(
            (counts.ironwood_actions > 0).then_some(self.ironwood_builder),
            &mut rng,
            Error::IronwoodBuild,
        )?;

        Ok(OrchardPcztResult::new(
            TransparentPcztParts::new(
                self.params,
                self.tx_version,
                self.consensus_branch_id,
                self.expiry_height,
                None,
            ),
            orchard_bundle,
            ironwood_bundle,
            orchard_meta,
            ironwood_meta,
        ))
    }
}

/// The result of a transaction build operation, which includes the resulting transaction along
/// with metadata describing how spends and outputs were shuffled in creating the transaction's
/// shielded bundles.
#[derive(Debug)]
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub struct BuildResult {
    transaction: AllNativeTransaction,
    sapling_meta: SaplingMetadata,
    orchard_meta: orchard::builder::BundleMetadata,
    ironwood_meta: orchard::builder::BundleMetadata,
}

#[cfg(all(feature = "sapling", feature = "orchard"))]
impl BuildResult {
    /// Returns the transaction that was constructed by the builder.
    pub fn transaction(&self) -> &AllNativeTransaction {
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
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub struct PcztResult<P: Parameters> {
    pub pczt_parts: PcztParts<P>,
    pub sapling_meta: SaplingMetadata,
    pub orchard_meta: orchard::builder::BundleMetadata,
    pub ironwood_meta: orchard::builder::BundleMetadata,
}

/// The components of a PCZT.
#[derive(Debug)]
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub struct PcztParts<P: Parameters> {
    pub params: P,
    pub version: TxVersion,
    pub consensus_branch_id: BranchId,
    pub lock_time: u32,
    pub expiry_height: BlockHeight,
    pub transparent: Option<transparent::pczt::Bundle<Zatoshis>>,
    pub sapling: Option<sapling::pczt::Bundle>,
    pub orchard: Option<orchard::pczt::Bundle>,
    pub ironwood: Option<orchard::pczt::Bundle>,
}

#[cfg(all(feature = "sapling", feature = "orchard"))]
impl<P: Parameters> From<OrchardPcztResult<P>> for PcztResult<P> {
    fn from(result: OrchardPcztResult<P>) -> Self {
        let (parts, orchard, ironwood, orchard_meta, ironwood_meta) = result.into_parts();
        Self {
            pczt_parts: PcztParts {
                lock_time: parts.lock_time(),
                params: parts.params,
                version: parts.version,
                consensus_branch_id: parts.branch,
                expiry_height: parts.expiry_height,
                transparent: parts.transparent,
                sapling: None,
                orchard,
                ironwood,
            },
            sapling_meta: SaplingMetadata::empty(),
            orchard_meta,
            ironwood_meta,
        }
    }
}

/// Returns the value of the transparent inputs added to `builder`, minus the value of
/// its transparent outputs.
fn transparent_value_balance(
    builder: &TransparentBundleBuilder<Zatoshis>,
) -> Result<ZatBalance, BalanceError> {
    #[cfg(feature = "transparent-inputs")]
    let input_sum = builder
        .inputs()
        .iter()
        .map(|input| input.coin().value())
        .sum::<Option<Zatoshis>>()
        .ok_or(BalanceError::Overflow)?;

    #[cfg(not(feature = "transparent-inputs"))]
    let input_sum = Zatoshis::ZERO;

    let output_sum = builder
        .outputs()
        .iter()
        .map(|vo| vo.value())
        .sum::<Option<Zatoshis>>()
        .ok_or(BalanceError::Overflow)?;

    (ZatBalance::from(input_sum) - ZatBalance::from(output_sum)).ok_or(BalanceError::Underflow)
}

#[cfg(all(
    any(test, feature = "test-dependencies"),
    feature = "circuits",
    feature = "sapling",
    feature = "orchard"
))]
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

#[cfg(all(test, feature = "circuits", feature = "sapling", feature = "orchard"))]
mod coinbase_tests;

#[cfg(test)]
mod subset_tests;

#[cfg(all(
    test,
    feature = "sapling",
    feature = "orchard",
    zcash_unstable = "nutachyon",
    any(feature = "circuits", feature = "non-standard-fees")
))]
mod nutachyon_tests {
    use rand::rngs::SysRng;
    use rand_core::UnwrapErr;
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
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
        let activation = nu8_network.nu8.unwrap() + 1;
        (
            LocalNetwork {
                nu_tachyon: Some(activation),
                ..nu8_network
            },
            activation,
        )
    }

    #[cfg(feature = "circuits")]
    #[test]
    fn legacy_coinbase_builds_as_v6_while_standard_defaults_to_v7() {
        let (params, height) = nutachyon_test_network();
        let standard = Builder::new(params, height, standard_build_config());
        assert_eq!(standard.common.version, TxVersion::V7);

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
            DeferredPcztBuilder::new::<Infallible>(
                params,
                height,
                BundlePadding::DEFAULT,
                BundlePadding::DEFAULT,
            )
            .unwrap()
            .with_expiry_height(expiry)
            .build_for_pczt(
                UnwrapErr(SysRng),
                &fixed::FeeRule::non_standard(Zatoshis::ZERO),
            )
        };

        let limit = BlockHeight::from_u32(MAX_EXPIRY_HEIGHT);
        let result = build(limit).unwrap();
        assert_eq!(result.transparent_parts().version(), TxVersion::V7);
        assert_eq!(
            result.transparent_parts().consensus_branch_id(),
            BranchId::NuTachyon
        );
        assert_eq!(result.transparent_parts().expiry_height(), limit);

        let invalid = limit + 1;
        assert!(matches!(
            build(invalid),
            Err(Error::InvalidExpiryHeight { expiry_height }) if expiry_height == invalid
        ));
    }
}

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
mod tests {
    // Fixtures are pre-Revision-2 (no NU7 activation), where the fee is the 5000-zatoshi constant.
    #![allow(deprecated)]

    #[cfg(all(not(feature = "circuits"), feature = "non-standard-fees"))]
    use {
        super::{BuildConfig, Builder, BundlePadding, DeferredPcztBuilder},
        crate::transaction::{TxVersion, fees::fixed},
        core::convert::Infallible,
        rand::rngs::SysRng,
        rand_core::UnwrapErr,
        zcash_protocol::{
            consensus::{BlockHeight, NetworkUpgrade, Parameters},
            value::Zatoshis,
        },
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
        assert_eq!(deferred.transparent_parts().version(), TxVersion::V6);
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
            BLOSSOM_DEFAULT_TX_EXPIRY_DELTA, Builder, DeferredPcztBuilder, Error,
            MAX_OP_RETURN_RELAY_BYTES, NU7_DEFAULT_TX_EXPIRY_DELTA,
        },
        crate::transaction::{
            builder::{BuildConfig, BundlePadding},
            fees::zip317::MINIMUM_FEE,
        },
        ::sapling::{Node, Rseed, zip32::ExtendedSpendingKey},
        ::transparent::{address::TransparentAddress, builder::TransparentSigningSet},
        assert_matches::assert_matches,
        core::convert::Infallible,
        ff::Field,
        incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness},
        rand::rngs::SysRng,
        rand_core::UnwrapErr,
        zcash_protocol::{
            consensus::{BlockHeight, NetworkUpgrade, Parameters, TEST_NETWORK},
            memo::MemoBytes,
            value::{BalanceError, ZatBalance, Zatoshis},
        },
    };

    #[cfg(all(feature = "transparent-inputs", feature = "circuits"))]
    use {
        crate::transaction::{TxVersion, builder},
        ::transparent::bundle::{OutPoint, TxOut},
        zcash_protocol::consensus::BranchId,
    };

    /// A fixed secp256k1 secret key for tests that need a spendable transparent coin.
    #[cfg(all(feature = "transparent-inputs", feature = "circuits"))]
    const TEST_TRANSPARENT_SECRET_KEY: [u8; 32] = [1; 32];

    // The Ironwood tests below reference `TxVersion`/`BranchId` directly; without the
    // `transparent-inputs` feature these are not otherwise in scope.
    #[cfg(all(feature = "circuits", not(feature = "transparent-inputs")))]
    use {crate::transaction::TxVersion, zcash_protocol::consensus::BranchId};

    #[cfg(feature = "circuits")]
    use {
        crate::transaction::sighash::{V7SighashData, V7SignatureContext},
        ::transparent::sighash::TransparentSigningContext,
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

    #[cfg(any(feature = "circuits", feature = "non-standard-fees"))]
    fn nu6_3_test_network() -> zcash_protocol::local_consensus::LocalNetwork {
        zcash_protocol::local_consensus::LocalNetwork {
            overwinter: Some(BlockHeight::from_u32(1)),
            sapling: Some(BlockHeight::from_u32(2)),
            blossom: Some(BlockHeight::from_u32(3)),
            heartwood: Some(BlockHeight::from_u32(4)),
            canopy: Some(BlockHeight::from_u32(5)),
            nu5: Some(BlockHeight::from_u32(6)),
            nu6: Some(BlockHeight::from_u32(7)),
            nu6_1: Some(BlockHeight::from_u32(8)),
            nu6_2: Some(BlockHeight::from_u32(9)),
            nu6_3: Some(BlockHeight::from_u32(10)),
            nu7: None,
            nu8: None,
            #[cfg(zcash_unstable = "nutachyon")]
            nu_tachyon: None,
        }
    }

    #[cfg(feature = "circuits")]
    fn nu7_test_network() -> zcash_protocol::local_consensus::LocalNetwork {
        zcash_protocol::local_consensus::LocalNetwork {
            overwinter: Some(BlockHeight::from_u32(1)),
            sapling: Some(BlockHeight::from_u32(2)),
            blossom: Some(BlockHeight::from_u32(3)),
            heartwood: Some(BlockHeight::from_u32(4)),
            canopy: Some(BlockHeight::from_u32(5)),
            nu5: Some(BlockHeight::from_u32(6)),
            nu6: Some(BlockHeight::from_u32(7)),
            nu6_1: Some(BlockHeight::from_u32(8)),
            nu6_2: Some(BlockHeight::from_u32(9)),
            nu6_3: Some(BlockHeight::from_u32(10)),
            nu7: Some(BlockHeight::from_u32(11)),
            nu8: None,
            #[cfg(zcash_unstable = "nutachyon")]
            nu_tachyon: None,
        }
    }

    #[cfg(any(feature = "circuits", feature = "non-standard-fees"))]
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
    fn unshielded_test_builder() -> Builder<zcash_protocol::local_consensus::LocalNetwork, ()> {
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

    #[test]
    #[cfg(feature = "circuits")]
    fn nu6_3_standard_builder_uses_v6_orchard_protocol() {
        let builder = Builder::new(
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

        assert_eq!(builder.common.version, crate::transaction::TxVersion::V6);
        assert_eq!(
            builder.orchard.orchard_version,
            Some(orchard::bundle::BundleVersion::orchard_v3())
        );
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

        assert_eq!(
            builder.orchard.orchard_version,
            Some(orchard::bundle::BundleVersion::orchard_v3())
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn nu6_3_coinbase_builder_does_not_expose_orchard() {
        let builder = Builder::new(
            nu6_3_test_network(),
            zcash_protocol::consensus::BlockHeight::from_u32(10),
            BuildConfig::Coinbase { miner_data: None },
        );

        assert!(builder.orchard.orchard.is_none());
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn nu7_coinbase_builder_does_not_expose_orchard() {
        let builder = Builder::new(
            nu7_test_network(),
            zcash_protocol::consensus::BlockHeight::from_u32(11),
            BuildConfig::Coinbase { miner_data: None },
        );

        assert!(builder.orchard.orchard.is_none());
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
        builder.common.version = TxVersion::V7;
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
        builder.common.version = TxVersion::V7;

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

        assert!(builder.orchard.orchard.is_none());
        assert_eq!(
            builder
                .orchard
                .ironwood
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
            builder.orchard.ironwood.as_ref().map(|b| b.outputs().len()),
            Some(1)
        );
        assert_eq!(
            super::orchard_action_count(
                builder.orchard.ironwood.as_ref().unwrap(),
                true,
                orchard::bundle::BundleVersion::ironwood_v3()
            )
            .unwrap(),
            1
        );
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
            builder
                .common
                .check_version::<Infallible>(TxVersion::V6, super::ShieldedPoolsInUse::default()),
            Err(Error::TargetIncompatible(
                BranchId::Nu6_3,
                TxVersion::V6,
                None
            ))
        ));
        builder.common.branch = BranchId::Nu7;
        for version in [TxVersion::V5, TxVersion::V6] {
            assert!(matches!(
                builder
                    .common
                    .check_version::<Infallible>(version, super::ShieldedPoolsInUse::default()),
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

    /// Test helper: returns a full viewing key, an Orchard note carrying the given
    /// note plaintext `version`, and a dummy Merkle path, for exercising the
    /// Ironwood builder's note-version handling.
    #[cfg(feature = "circuits")]
    fn ironwood_note_with_version(
        version: orchard::note::NoteVersion,
    ) -> (
        orchard::keys::FullViewingKey,
        orchard::Note,
        orchard::tree::MerklePath,
    ) {
        let sk = orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap();
        let fvk = orchard::keys::FullViewingKey::from(&sk);
        let recipient = fvk.address_at(0u32, orchard::keys::Scope::External);
        let value = orchard::value::NoteValue::from_raw(99);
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
        let (fvk, v2_note, _) = ironwood_note_with_version(orchard::note::NoteVersion::V2);
        let (_, v3_note, _) = ironwood_note_with_version(orchard::note::NoteVersion::V3);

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
        let (fvk, note, merkle_path) = ironwood_note_with_version(orchard::note::NoteVersion::V2);

        assert_matches!(
            builder.add_ironwood_spend::<Infallible>(fvk, note, merkle_path),
            Err(Error::IronwoodSpendUnsupportedNoteVersion(
                orchard::note::NoteVersion::V2
            ))
        );
    }

    #[test]
    #[cfg(feature = "circuits")]
    fn orchard_action_count_uses_cross_address_disabled_count() {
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
        assert_eq!(
            super::orchard_action_count(
                &builder,
                false,
                orchard::bundle::BundleVersion::orchard_v3(),
            )
            .unwrap(),
            3
        );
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

        // `orchard_v2` here: the NU6.3 `orchard_v3` version disables cross-address
        // transfers, so a bare output cannot be added.
        let count_for = |padding| {
            let params = nu6_3_test_network();
            let target_height = params.activation_height(NetworkUpgrade::Nu6_2).unwrap();
            let mut builder = Builder::new(params, target_height, config_with(padding))
                .orchard
                .orchard
                .unwrap();
            builder
                .add_output(
                    None,
                    recipient,
                    orchard::value::NoteValue::from_raw(10_000),
                    [0u8; 512],
                )
                .unwrap();
            super::orchard_action_count(
                &builder,
                false,
                orchard::bundle::BundleVersion::orchard_v2(),
            )
            .unwrap()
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
                builder.orchard.orchard.as_ref().unwrap().bundle_type(),
                builder.orchard.ironwood.as_ref().unwrap().bundle_type(),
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

    /// A padded Orchard bundle and an unpadded Ironwood bundle can be combined in
    /// one transaction: one real Orchard spend pads to 2 actions while the single
    /// Ironwood output stays at 1.
    #[cfg(any(feature = "circuits", feature = "non-standard-fees"))]
    pub(super) fn nu8_test_network() -> zcash_protocol::local_consensus::LocalNetwork {
        zcash_protocol::local_consensus::LocalNetwork {
            nu8: Some(BlockHeight::from_u32(11)),
            ..nu6_3_test_network()
        }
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
            before.common.branch = BranchId::Nu8;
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

    /// From NU8, Sapling deposits are rejected before proving or PCZT construction.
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
                    Zatoshis::const_from_u64(90_000),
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
                .add_transparent_output(&recipient, (INPUT_VALUE - MINIMUM_FEE).unwrap())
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
        const COUNT: usize = super::signing::MAX_V7_SIGNATURE_COUNT + 1;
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
                Zatoshis::const_from_u64(90_000),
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
            Some(ZatBalance::from_i64(10_000).unwrap()),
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
                Zatoshis::const_from_u64(80_000),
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
            Some(Zatoshis::const_from_u64(20_000)),
        );

        let txid = tx.txid();

        // The built transaction survives the byte-layer read path with the
        // same identifier and wire encoding.
        let mut encoded = Vec::new();
        tx.write(&mut encoded).unwrap();
        let parsed =
            crate::transaction::AllNativeTransaction::read(&encoded[..], BranchId::Nu8).unwrap();
        assert_eq!(parsed.txid(), txid);
        let mut reserialized = Vec::new();
        parsed.write(&mut reserialized).unwrap();
        assert_eq!(reserialized, encoded);

        let sighash_data = V7SighashData::from_transaction(
            tx,
            &(),
            &TransparentSigningContext::new(vec![], vec![]),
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
                Zatoshis::const_from_u64(195_000),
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
        let context = TransparentSigningContext::new(
            tx.transparent_bundle()
                .unwrap()
                .vin()
                .iter()
                .zip(&scripts)
                .map(|(input, script)| {
                    (input.prevout().clone(), TxOut::new(amount, script.clone()))
                })
                .collect(),
            vec![],
        );
        let sighash_data = V7SighashData::from_transaction(tx, &(), &context).unwrap();
        let digest =
            |context: V7SignatureContext| *sighash_data.signature_hash(&context).unwrap().as_ref();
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
        for (i, txin) in tx.transparent_bundle().unwrap().vin().iter().enumerate() {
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
            builder.orchard.orchard.as_ref().map(|b| b.changes().len()),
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
        let mut builder = builder::Builder::new(
            TEST_NETWORK,
            sapling_activation_height,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );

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

        let mut builder = builder::Builder::new(
            TEST_NETWORK,
            tx_height,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );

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
