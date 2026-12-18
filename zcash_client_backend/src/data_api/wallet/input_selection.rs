//! Types related to the process of selecting inputs to be spent given a transaction request.
#[cfg(feature = "transparent-inputs")]
use {
    crate::{
        data_api::{Account, CoinbaseFilter, WalletRead, wallet::SpendPurpose},
        fees::{ChangeValue, StandardFeeRule, common::TransparentEconomics, zip317::Zip317FeeRule},
        proposal::{StepOutput, StepOutputIndex, estimated_transparent_input_bytes},
    },
    std::convert::Infallible,
    transparent::bundle::OutPoint,
    zcash_keys::keys::transparent::{TransparentKeyScope, pq::pq_receiver},
    zcash_primitives::transaction::fees::transparent as transparent_fees,
    zcash_protocol::constants::MAX_BLOCK_BYTES,
    zip321::Payment,
};

use core::marker::PhantomData;
use nonempty::NonEmpty;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    error,
    fmt::{self, Debug, Display},
};

use transparent::{
    address::TransparentAddress,
    bundle::{TxOut, pq},
};
use zcash_address::{ConversionError, ZcashAddress};
use zcash_keys::address::{Address, TransparentReceiver, UnifiedAddress};
use zcash_primitives::transaction::{
    TxVersion,
    builder::BundlePadding,
    fees::{
        FeeRule,
        transparent::{InputSize, OutputView, PQ_OUTPUT_DUST_THRESHOLD},
        zip317::P2PKH_STANDARD_OUTPUT_SIZE,
    },
};
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight},
    memo::MemoBytes,
    value::{BalanceError, MAX_MONEY, Zatoshis},
    zip218,
};
use zip321::TransactionRequest;

use crate::{
    data_api::{
        InputSource, MaxSpendMode, ReceivedNotes, SimpleNoteRetention, TargetValue,
        anchor_retention::PoolMigrationParams, wallet::TargetHeight,
    },
    fees::{
        ChangeError, ChangeStrategy, DustAction, EphemeralBalance, TransactionBalance, sapling,
    },
    proposal::{
        MaxTransactionSize, Proposal, ProposalError, ShieldedInputs, Step, TransactionSizeEstimate,
    },
    wallet::{ReceivedNote, WalletTransparentOutput},
};

pub use crate::data_api::locking::{LockFilter, LockedInputPolicy};

use super::ConfirmationsPolicy;

#[cfg(feature = "orchard")]
use crate::{data_api::wallet::ironwood_active_at, fees::orchard as orchard_fees};

/// Returns whether a transaction mined at `target_height` can pay a PQ receiver, which needs a
/// version 7 transaction.
pub(super) fn pq_receivers_supported<P: consensus::Parameters>(
    params: &P,
    target_height: TargetHeight,
) -> bool {
    TxVersion::V7.valid_in_branch(consensus::BranchId::for_height(
        params,
        BlockHeight::from(target_height),
    ))
}

pub(super) fn check_pq_payment_dust(
    payment_index: usize,
    value: Zatoshis,
) -> Result<(), ProposalError> {
    if value < PQ_OUTPUT_DUST_THRESHOLD {
        Err(ProposalError::PqPaymentBelowDustThreshold {
            payment_index,
            value,
        })
    } else {
        Ok(())
    }
}

/// A transparent payment of a proposed transaction, as its fee computation sees it.
#[derive(Debug)]
pub(super) struct TransparentPayment {
    value: Zatoshis,
    serialized_size: usize,
}

impl TransparentPayment {
    /// A payment of `value` to the legacy transparent address `address`.
    fn legacy(value: Zatoshis, address: &TransparentAddress) -> Self {
        Self {
            value,
            serialized_size: TxOut::new(value, address.script().into()).serialized_size(),
        }
    }

    /// A payment of `value` to a post-quantum P2SH receiver.
    pub(super) fn pq(value: Zatoshis) -> Self {
        Self {
            value,
            serialized_size: pq::OUTPUT_BYTES,
        }
    }
}

impl OutputView for TransparentPayment {
    fn value(&self) -> Zatoshis {
        self.value
    }

    fn serialized_size(&self) -> usize {
        self.serialized_size
    }
}

/// The type of errors that may be produced in input selection.
#[derive(Debug)]
#[non_exhaustive]
pub enum InputSelectorError<DbErrT, SelectorErrT, ChangeErrT, N> {
    /// An error occurred accessing the underlying data store.
    DataSource(DbErrT),
    /// An error occurred specific to the provided input selector's selection rules.
    Selection(SelectorErrT),
    /// An error occurred in computing the change or fee for the proposed transfer.
    Change(ChangeError<ChangeErrT, N>),
    /// Input selection attempted to generate an invalid transaction proposal.
    Proposal(ProposalError),
    /// An error occurred parsing the address from a payment request.
    Address(ConversionError<&'static str>),
    /// Insufficient funds were available to satisfy the payment request that inputs were being
    /// selected to attempt to satisfy.
    InsufficientFunds {
        available: Zatoshis,
        required: Zatoshis,
    },
    /// The data source has no target height or no anchor height for the transaction:
    /// [`WalletRead::get_target_and_anchor_heights`] returned `None`.
    ///
    /// [`WalletRead::get_target_and_anchor_heights`]: crate::data_api::WalletRead::get_target_and_anchor_heights
    SyncRequired,
}

impl<DE: fmt::Display, SE: fmt::Display, CE: fmt::Display, N: fmt::Display> fmt::Display
    for InputSelectorError<DE, SE, CE, N>
{
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self {
            InputSelectorError::DataSource(e) => {
                write!(
                    f,
                    "The underlying datasource produced the following error: {e}"
                )
            }
            InputSelectorError::Selection(e) => {
                write!(f, "Note selection encountered the following error: {e}")
            }
            InputSelectorError::Change(e) => write!(
                f,
                "Proposal generation failed due to an error in computing change or transaction fees: {e}"
            ),
            InputSelectorError::Proposal(e) => {
                write!(
                    f,
                    "Input selection attempted to generate an invalid proposal: {e}"
                )
            }
            InputSelectorError::Address(e) => {
                write!(
                    f,
                    "An error occurred decoding the address from a payment request: {e}."
                )
            }
            InputSelectorError::InsufficientFunds {
                available,
                required,
            } => write!(
                f,
                "Insufficient balance (have {}, need {} including fee)",
                u64::from(*available),
                u64::from(*required)
            ),
            InputSelectorError::SyncRequired => {
                write!(f, "Insufficient chain data is available, sync required.")
            }
        }
    }
}

impl<DE, SE, CE, N> error::Error for InputSelectorError<DE, SE, CE, N>
where
    DE: Debug + Display + error::Error + 'static,
    SE: Debug + Display + error::Error + 'static,
    CE: Debug + Display + error::Error + 'static,
    N: Debug + Display + 'static,
{
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match &self {
            Self::DataSource(e) => Some(e),
            Self::Selection(e) => Some(e),
            Self::Change(e) => Some(e),
            Self::Proposal(e) => Some(e),
            _ => None,
        }
    }
}

impl<E, S, F, N> From<ConversionError<&'static str>> for InputSelectorError<E, S, F, N> {
    fn from(value: ConversionError<&'static str>) -> Self {
        InputSelectorError::Address(value)
    }
}

impl<E, S, C, N> From<ChangeError<C, N>> for InputSelectorError<E, S, C, N> {
    fn from(err: ChangeError<C, N>) -> Self {
        InputSelectorError::Change(err)
    }
}

impl<E, S, C, N> From<ProposalError> for InputSelectorError<E, S, C, N> {
    fn from(err: ProposalError) -> Self {
        InputSelectorError::Proposal(err)
    }
}

/// A strategy for selecting transaction inputs and proposing transaction outputs.
///
/// Proposals should include only economically useful inputs, as determined by `Self::FeeRule`;
/// that is, do not return inputs that cause fees to increase by an amount greater than the value
/// of the input.
pub trait InputSelector {
    /// The type of errors that may be generated in input selection
    type Error;

    /// The type of data source that the input selector expects to access to obtain input notes.
    /// This associated type permits input selectors that may use specialized knowledge of the
    /// internals of a particular backing data store, if the generic API of `InputSource` does not
    /// provide sufficiently fine-grained operations for a particular backing store to optimally
    /// perform input selection.
    type InputSource: InputSource;

    /// Performs input selection and returns a proposal for transaction construction including
    /// change and fee outputs.
    ///
    /// Implementations of this method should return inputs sufficient to satisfy the given
    /// transaction request using a best-effort strategy to preserve user privacy, as follows:
    /// * If it is possible to satisfy the specified transaction request by creating
    ///   a fully-shielded transaction without requiring value to cross pool boundaries,
    ///   return the inputs necessary to construct such a transaction; otherwise
    /// * If it is possible to satisfy the transaction request by creating a fully-shielded
    ///   transaction with some amounts crossing between shielded pools, return the inputs
    ///   necessary.
    ///
    /// If insufficient funds are available to satisfy the required outputs for the shielding
    /// request, this operation must fail and return [`InputSelectorError::InsufficientFunds`].
    ///
    /// `spend_policy` controls which sources of funds the implementation may draw upon. It names
    /// the shielded pools from which notes may be selected — the implementation must not select
    /// notes from a pool the policy does not permit, returning
    /// [`InputSelectorError::InsufficientFunds`] rather than crossing into a non-permitted pool —
    /// and, behind the `transparent-inputs` feature flag, whether and from which addresses the
    /// account's transparent UTXOs may additionally be spent. Spending transparent funds, or
    /// combining notes across shielded pools, reduces privacy, so the caller must opt in
    /// explicitly by naming the permitted sources.
    ///
    /// When `proposed_version` is `Some`, the proposal must be buildable at that version. When it
    /// is `None`, the implementation may record on the proposal a version that its outputs
    /// require (see [`Proposal::proposed_version`]).
    ///
    /// `max_transaction_size` bounds the serialized size of each proposed transaction, as
    /// [`Proposal::check_transaction_size`] applies it. An implementation selects inputs within
    /// the bound, and returns [`ProposalError::TransactionTooLarge`] if no selection within it
    /// pays the request.
    #[allow(clippy::type_complexity)]
    #[allow(clippy::too_many_arguments)]
    fn propose_transaction<ParamsT, ChangeT>(
        &self,
        params: &ParamsT,
        wallet_db: &Self::InputSource,
        target_height: TargetHeight,
        anchor_height: BlockHeight,
        zip318: &PoolMigrationParams,
        confirmations_policy: ConfirmationsPolicy,
        account: <Self::InputSource as InputSource>::AccountId,
        transaction_request: TransactionRequest,
        change_strategy: &ChangeT,
        spend_policy: &SpendPolicy,
        proposed_version: Option<TxVersion>,
        max_transaction_size: MaxTransactionSize,
    ) -> Result<
        Proposal<<ChangeT as ChangeStrategy>::FeeRule, <Self::InputSource as InputSource>::NoteRef>,
        InputSelectorError<
            <Self::InputSource as InputSource>::Error,
            Self::Error,
            ChangeT::Error,
            <Self::InputSource as InputSource>::NoteRef,
        >,
    >
    where
        ParamsT: consensus::Parameters,
        ChangeT: ChangeStrategy<MetaSource = Self::InputSource>;
}

/// A strategy for selecting transaction inputs and proposing transaction outputs
/// for shielding-only transactions (transactions which spend transparent UTXOs and
/// send all transaction outputs to the wallet's shielded internal address(es)).
#[cfg(feature = "transparent-inputs")]
pub trait ShieldingSelector {
    /// The type of errors that may be generated in input selection
    type Error;
    /// The type of data source that the input selector expects to access to obtain input
    /// transparent UTXOs. This associated type permits input selectors that may use specialized
    /// knowledge of the internals of a particular backing data store, if the generic API of
    /// [`InputSource`] does not provide sufficiently fine-grained operations for a
    /// particular backing store to optimally perform input selection.
    type InputSource: InputSource;

    /// Performs input selection and returns a proposal for the construction of a shielding
    /// transaction.
    ///
    /// Implementations should return the maximum possible number of economically useful inputs
    /// required to supply at least the requested value, choosing only inputs received at the
    /// specified source receivers. A source receiver is either a legacy transparent address or a
    /// post-quantum P2SH receiver. If insufficient funds are available to satisfy the required
    /// outputs for the shielding request, this operation must fail and return
    /// [`InputSelectorError::InsufficientFunds`].
    ///
    /// The `output_filter` parameter controls which transparent outputs are eligible for
    /// inclusion in the proposal. See [`CoinbaseFilter`] for details.
    ///
    /// `max_transaction_size` bounds the serialized size of each proposed transaction, as
    /// [`Proposal::check_transaction_size`] applies it. An implementation selects inputs within
    /// the bound, and returns [`ProposalError::TransactionTooLarge`] if no selection within it
    /// pays the request.
    #[allow(clippy::type_complexity)]
    #[allow(clippy::too_many_arguments)]
    fn propose_shielding<ParamsT, ChangeT>(
        &self,
        params: &ParamsT,
        wallet_db: &Self::InputSource,
        change_strategy: &ChangeT,
        shielding_threshold: Zatoshis,
        source_receivers: &[TransparentReceiver],
        to_account: <Self::InputSource as InputSource>::AccountId,
        target_height: TargetHeight,
        anchor_height: BlockHeight,
        zip318: &PoolMigrationParams,
        confirmations_policy: ConfirmationsPolicy,
        output_filter: CoinbaseFilter,
        max_transaction_size: MaxTransactionSize,
    ) -> Result<
        Proposal<<ChangeT as ChangeStrategy>::FeeRule, Infallible>,
        InputSelectorError<
            <Self::InputSource as InputSource>::Error,
            Self::Error,
            ChangeT::Error,
            Infallible,
        >,
    >
    where
        ParamsT: consensus::Parameters,
        ChangeT: ChangeStrategy<MetaSource = Self::InputSource>;

    /// Performs input selection and returns a proposal for the construction of a transaction
    /// that shields coinbase transparent outputs to an arbitrary shielded recipient.
    ///
    /// This method differs from [`Self::propose_shielding`] in the following ways:
    ///
    /// - Only coinbase transparent outputs are eligible for inclusion in the proposal. This
    ///   restriction is hard-coded; callers cannot opt in to selecting non-coinbase outputs
    ///   via this method. Coinbase outputs are uniquely suited to being sent to arbitrary
    ///   shielded recipients because they have no prior transparent transaction graph that
    ///   could be exposed to the recipient.
    /// - The `to_address` argument specifies the destination of the shielded value. It must
    ///   be a shielded address (Sapling, or a Unified Address with a shielded receiver). It
    ///   may be an external address not belonging to any account we control.
    /// - The resulting proposal carries an explicit ZIP-321 payment to `to_address` for the
    ///   full available value (input total minus fee). **No change is produced**, in either
    ///   the transparent or any shielded pool. This is a privacy invariant: producing a
    ///   shielded change output would allow the recipient (or any chain observer) to learn
    ///   the sender's total selected-coinbase value by summing the public transparent input
    ///   values and subtracting the visible payment amount. Since this method targets the
    ///   `z_shieldcoinbase`-style "sweep coinbase to a recipient" workflow, where the
    ///   recipient may not belong to the sender's wallet, change is forbidden by design.
    ///
    /// Because no change is produced, this method takes a `fee_rule` directly rather than a
    /// [`ChangeStrategy`]: there is no change to compute, and no per-account metadata is
    /// required.
    ///
    /// The `memo` parameter is stored in the shielded output's memo field; it is always
    /// permitted because a shielded payment is always present.
    ///
    /// The `limit` parameter, when `Some(n)`, caps the number of transparent inputs to at
    /// most `n`, keeping the highest-value UTXOs (with a stable tiebreaker by outpoint).
    /// `Some(0)` selects no inputs and will therefore return
    /// [`InputSelectorError::InsufficientFunds`].
    ///
    /// If the total value of selected inputs (after any cap imposed by `limit`), minus the
    /// fee, is less than `shielding_threshold`, this method returns
    /// [`InputSelectorError::InsufficientFunds`].
    ///
    /// `max_transaction_size` bounds the serialized size of the transaction, as for
    /// [`ShieldingSelector::propose_shielding`].
    #[allow(clippy::type_complexity)]
    #[allow(clippy::too_many_arguments)]
    fn propose_shielding_coinbase<ParamsT, FeeRuleT>(
        &self,
        params: &ParamsT,
        wallet_db: &Self::InputSource,
        fee_rule: &FeeRuleT,
        shielding_threshold: Zatoshis,
        source_addrs: &[TransparentAddress],
        to_address: ZcashAddress,
        memo: Option<MemoBytes>,
        limit: Option<usize>,
        target_height: TargetHeight,
        anchor_height: BlockHeight,
        max_transaction_size: MaxTransactionSize,
    ) -> Result<
        Proposal<FeeRuleT, Infallible>,
        InputSelectorError<
            <Self::InputSource as InputSource>::Error,
            Self::Error,
            FeeRuleT::Error,
            Infallible,
        >,
    >
    where
        ParamsT: consensus::Parameters,
        FeeRuleT: FeeRule + Clone;
}

/// Errors that can occur as a consequence of greedy input selection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GreedyInputSelectorError {
    /// An intermediate value overflowed or underflowed the valid monetary range.
    Balance(BalanceError),
    /// A unified address did not contain a supported receiver.
    UnsupportedAddress(Box<UnifiedAddress>),
    /// Support for transparent-source-only (TEX) addresses requires the transparent-inputs feature.
    UnsupportedTexAddress,
    /// The change strategy reported insufficient funds with a requirement that the inputs it
    /// was given already cover, breaking the contract of [`ChangeStrategy::compute_balance`].
    RequirementCovered {
        /// The requirement the change strategy reported.
        required: Zatoshis,
        /// The value of the inputs it was given.
        available: Zatoshis,
    },
    /// The change strategy reported as dust an input it was not given, or no input at all,
    /// breaking the contract of [`ChangeStrategy::compute_balance`].
    DustInputsNotGiven,
    /// The data source returned a note it was asked to exclude, breaking the contract of
    /// [`InputSource::select_spendable_notes`] or
    /// [`InputSource::select_single_spendable_note`].
    ExcludedNoteSelected,
    /// The data source returned a note from a pool it was not asked to select from, breaking
    /// the contract of [`InputSource::select_spendable_notes`] or
    /// [`InputSource::select_single_spendable_note`].
    UnrequestedPoolSelected,
}

impl fmt::Display for GreedyInputSelectorError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self {
            GreedyInputSelectorError::Balance(e) => write!(
                f,
                "A balance calculation violated amount validity bounds: {e:?}."
            ),
            GreedyInputSelectorError::UnsupportedAddress(_) => {
                // we can't encode the UA to its string representation because we
                // don't have network parameters here
                write!(f, "Unified address contains no supported receivers.")
            }
            GreedyInputSelectorError::UnsupportedTexAddress => {
                write!(
                    f,
                    "Support for transparent-source-only (TEX) addresses requires the transparent-inputs feature."
                )
            }
            GreedyInputSelectorError::RequirementCovered {
                required,
                available,
            } => write!(
                f,
                "The change strategy required {} of inputs worth {}, which already cover it.",
                u64::from(*required),
                u64::from(*available)
            ),
            GreedyInputSelectorError::DustInputsNotGiven => {
                write!(
                    f,
                    "The change strategy reported as dust an input it was not given, or none at all."
                )
            }
            GreedyInputSelectorError::ExcludedNoteSelected => {
                write!(
                    f,
                    "The data source returned a note that input selection asked it to exclude."
                )
            }
            GreedyInputSelectorError::UnrequestedPoolSelected => {
                write!(
                    f,
                    "The data source returned a note from a pool that input selection did not ask for."
                )
            }
        }
    }
}

impl<DbErrT, ChangeErrT, N> From<GreedyInputSelectorError>
    for InputSelectorError<DbErrT, GreedyInputSelectorError, ChangeErrT, N>
{
    fn from(err: GreedyInputSelectorError) -> Self {
        InputSelectorError::Selection(err)
    }
}

impl<DbErrT, ChangeErrT, N> From<BalanceError>
    for InputSelectorError<DbErrT, GreedyInputSelectorError, ChangeErrT, N>
{
    fn from(err: BalanceError) -> Self {
        InputSelectorError::Selection(GreedyInputSelectorError::Balance(err))
    }
}

pub(crate) struct SaplingPayment(Zatoshis);

#[cfg(test)]
impl SaplingPayment {
    pub(crate) fn new(amount: Zatoshis) -> Self {
        SaplingPayment(amount)
    }
}

impl sapling::OutputView for SaplingPayment {
    fn value(&self) -> Zatoshis {
        self.0
    }
}

#[cfg(feature = "orchard")]
pub(crate) struct OrchardPayment(Zatoshis);

#[cfg(test)]
#[cfg(feature = "orchard")]
impl OrchardPayment {
    pub(crate) fn new(amount: Zatoshis) -> Self {
        OrchardPayment(amount)
    }
}

#[cfg(feature = "orchard")]
impl orchard_fees::OutputView for OrchardPayment {
    fn value(&self) -> Zatoshis {
        self.0
    }
}

/// The default maximum fraction of a block's space, as an integer percentage, that a single
/// shielding transaction's transparent inputs may occupy.
#[cfg(feature = "transparent-inputs")]
pub(super) const DEFAULT_SHIELDING_BLOCK_SPACE_PERCENT: u32 = 10;

/// A `BTreeSet` that is guaranteed to contain at least one element.
///
/// Non-emptiness is maintained by construction: every constructor requires at least one
/// element, and no mutating operations are exposed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonEmptyBTreeSet<T>(BTreeSet<T>);

impl<T: Ord> NonEmptyBTreeSet<T> {
    /// Constructs a set containing only the given element.
    pub fn singleton(value: T) -> Self {
        Self(BTreeSet::from_iter([value]))
    }

    /// Constructs a set containing the elements of the given non-empty list, collapsing
    /// duplicates.
    pub fn from_nonempty(values: NonEmpty<T>) -> Self {
        Self(values.into_iter().collect())
    }

    /// Constructs a set from the given `BTreeSet`, or returns `None` if the set is empty.
    pub fn from_set(values: BTreeSet<T>) -> Option<Self> {
        (!values.is_empty()).then_some(Self(values))
    }
}

impl<T> NonEmptyBTreeSet<T> {
    /// Returns a reference to the wrapped set.
    pub fn as_set(&self) -> &BTreeSet<T> {
        &self.0
    }

    /// Returns an iterator over the elements of the set, in ascending order.
    pub fn iter(&self) -> std::collections::btree_set::Iter<'_, T> {
        self.0.iter()
    }
}

/// The sources of funds an [`InputSelector`] is permitted to draw upon when satisfying a
/// transaction request.
///
/// Crossing a shielded pool boundary reduces privacy, so it must be an explicit choice of the
/// caller: the selector only spends notes from the shielded pools named in [`Self::shielded`], and
/// only spends transparent UTXOs when a [`TransparentSpendPolicy`] is provided. When a single
/// permitted pool cannot cover the request, the selector may combine the permitted pools (drawing
/// on the legacy Orchard pool last); if no combination of permitted sources suffices it returns
/// [`InputSelectorError::InsufficientFunds`] rather than reaching into a pool the caller did not
/// permit.
///
/// The default permits every shielded pool present in the build and no transparent spending,
/// preserving the historical fully-shielded behavior while letting a caller restrict the set to,
/// for example, `{Orchard}` to forbid pool crossing.
#[cfg_attr(
    not(feature = "transparent-inputs"),
    doc = "",
    doc = "[`TransparentSpendPolicy`]: self"
)]
#[derive(Clone, Debug)]
pub struct SpendPolicy {
    shielded: BTreeSet<ShieldedPool>,
    #[cfg(feature = "transparent-inputs")]
    transparent: Option<TransparentSpendPolicy>,
    locked_input_policy: LockedInputPolicy,
    note_selection: NoteSelection,
}

/// How an [`InputSelector`] chooses among eligible notes when funding a payment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NoteSelection {
    /// Accumulate the oldest eligible notes until the target value is covered.
    #[default]
    Accumulate,
    /// Prefer funding from a SINGLE note — the oldest eligible note whose value alone covers the
    /// target — falling back to accumulation when no such note exists.
    ///
    /// A ZIP 318 migration transfer spends exactly one note, so a canonical pool crossing is
    /// achievable only under single-note funding; multi-note funding is not an error, but the
    /// resulting proposal does not have the canonical shape.
    PreferSingle,
}

impl Default for SpendPolicy {
    fn default() -> Self {
        Self::shielded_pools([
            ShieldedPool::Sapling,
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard,
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood,
        ])
    }
}

impl SpendPolicy {
    /// Constructs a policy permitting selection from exactly the given shielded pools, with no
    /// transparent spending.
    pub fn shielded_pools(pools: impl IntoIterator<Item = ShieldedPool>) -> Self {
        Self {
            shielded: pools.into_iter().collect(),
            #[cfg(feature = "transparent-inputs")]
            transparent: None,
            locked_input_policy: LockedInputPolicy::Exclude,
            note_selection: NoteSelection::Accumulate,
        }
    }

    /// Returns whether notes may be selected from the given shielded pool.
    pub fn permits_shielded(&self, pool: ShieldedPool) -> bool {
        self.shielded.contains(&pool)
    }

    /// Returns the set of shielded pools from which notes may be selected.
    pub fn shielded(&self) -> &BTreeSet<ShieldedPool> {
        &self.shielded
    }

    /// Adds a transparent spend policy, permitting transparent UTXOs to be spent as described.
    #[cfg(feature = "transparent-inputs")]
    pub fn with_transparent(mut self, transparent: TransparentSpendPolicy) -> Self {
        self.transparent = Some(transparent);
        self
    }

    /// Returns the transparent spend policy, or `None` if transparent UTXOs may not be spent.
    #[cfg(feature = "transparent-inputs")]
    pub fn transparent(&self) -> Option<&TransparentSpendPolicy> {
        self.transparent.as_ref()
    }

    /// Sets how input selection treats locked outputs (default: `LockedInputPolicy::Exclude`).
    pub fn with_locked_input_policy(mut self, policy: LockedInputPolicy) -> Self {
        self.locked_input_policy = policy;
        self
    }

    /// Returns the policy governing selection of locked outputs.
    pub fn locked_input_policy(&self) -> &LockedInputPolicy {
        &self.locked_input_policy
    }

    /// Sets how the selector chooses among eligible notes (default:
    /// [`NoteSelection::Accumulate`]).
    pub fn with_note_selection(mut self, note_selection: NoteSelection) -> Self {
        self.note_selection = note_selection;
        self
    }

    /// Returns how the selector chooses among eligible notes.
    pub fn note_selection(&self) -> NoteSelection {
        self.note_selection
    }
}

/// The caller's choice of which coinbase transparent outputs a transparent spend may draw upon.
///
/// Consensus requires coinbase funds to be spent to a single shielded output with no change and
/// without being mixed with non-coinbase inputs, so a transparent spend commits to one or the
/// other rather than combining them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoinbasePolicy {
    /// Spend only coinbase transparent outputs.
    OnlyCoinbase,
    /// Spend only non-coinbase transparent outputs.
    NonCoinbase,
}

#[cfg(feature = "transparent-inputs")]
impl From<CoinbasePolicy> for CoinbaseFilter {
    fn from(policy: CoinbasePolicy) -> Self {
        match policy {
            CoinbasePolicy::OnlyCoinbase => CoinbaseFilter::CoinbaseOnly,
            CoinbasePolicy::NonCoinbase => CoinbaseFilter::NonCoinbaseOnly,
        }
    }
}

/// Specifies how transparent UTXOs may be spent in a transfer, when a [`SpendPolicy`] permits
/// transparent spending.
///
/// Spending transparent funds links the chosen transparent addresses on-chain, reducing privacy,
/// so a caller opts in by attaching this to a [`SpendPolicy`] via [`SpendPolicy::with_transparent`]
/// (the absence of a policy — the default — spends no transparent UTXOs). The policy names the
/// [`TransparentSource`] the UTXOs may be drawn from and, via [`CoinbasePolicy`], whether coinbase
/// or non-coinbase outputs are spent.
#[cfg(feature = "transparent-inputs")]
#[derive(Clone, Debug)]
pub struct TransparentSpendPolicy {
    source: TransparentSource,
    coinbase: CoinbasePolicy,
}

#[cfg(feature = "transparent-inputs")]
impl TransparentSpendPolicy {
    /// Spends non-coinbase legacy UTXOs from arbitrary addresses belonging to the account,
    /// as needed to satisfy the request. The proposer chooses the addresses, potentially linking
    /// them. (The legacy `ANY_TADDR` behavior.)
    pub fn any_account_addr() -> Self {
        Self {
            source: TransparentSource::AnyAccountAddr,
            coinbase: CoinbasePolicy::NonCoinbase,
        }
    }

    /// Spends non-coinbase ZIP 333 outputs from any receiver of the account, after shielded funds.
    pub fn any_account_pq_receiver() -> Self {
        Self {
            source: TransparentSource::AnyAccountPqReceiver,
            coinbase: CoinbasePolicy::NonCoinbase,
        }
    }

    /// Spends non-coinbase legacy or ZIP 333 outputs from any receiver of the account.
    /// ZIP 333 outputs are used only after exhausting eligible shielded and legacy funds.
    pub fn any_account_receiver() -> Self {
        Self {
            source: TransparentSource::AnyAccountReceiver,
            coinbase: CoinbasePolicy::NonCoinbase,
        }
    }

    /// Spends non-coinbase UTXOs only from the specified transparent addresses, intentionally
    /// linking them.
    pub fn from_addresses(taddrs: NonEmpty<TransparentAddress>) -> Self {
        Self::from_receivers(taddrs.map(TransparentReceiver::from))
    }

    /// Spends non-coinbase UTXOs only from a single transparent address.
    pub fn from_one_address(taddr: TransparentAddress) -> Self {
        Self::from_addresses(NonEmpty::singleton(taddr))
    }

    /// Spends non-coinbase UTXOs only from the specified legacy or post-quantum receivers,
    /// intentionally linking them.
    pub fn from_receivers(receivers: NonEmpty<TransparentReceiver>) -> Self {
        let receivers = NonEmptyBTreeSet::from_nonempty(receivers);
        Self {
            source: TransparentSource::FromAddresses(receivers),
            coinbase: CoinbasePolicy::NonCoinbase,
        }
    }

    /// Returns a copy of this policy with the given coinbase policy in effect.
    pub fn with_coinbase(mut self, coinbase: CoinbasePolicy) -> Self {
        self.coinbase = coinbase;
        self
    }

    /// Returns the transparent source from which UTXOs may be drawn.
    pub fn source(&self) -> &TransparentSource {
        &self.source
    }

    /// Returns the coinbase policy in effect for this transparent spend.
    pub fn coinbase(&self) -> CoinbasePolicy {
        self.coinbase
    }

    /// Returns the legacy receivers from which this policy permits outputs to be spent, or `None`
    /// if it permits no spending from legacy receivers.
    fn admitted_legacy_receivers(&self) -> Option<AdmittedReceivers> {
        match &self.source {
            TransparentSource::FromAddresses(receivers) => {
                let legacy = receivers.iter().filter(|receiver| receiver.is_legacy());
                AdmittedReceivers::from_named(legacy)
            }
            TransparentSource::AnyAccountAddr | TransparentSource::AnyAccountReceiver => {
                Some(AdmittedReceivers::Any)
            }
            TransparentSource::AnyAccountPqReceiver => None,
        }
    }

    /// Returns the post-quantum receivers from which this policy permits outputs to be spent, or
    /// `None` if it permits no spending from post-quantum receivers.
    fn admitted_pq_receivers(&self) -> Option<AdmittedReceivers> {
        match &self.source {
            TransparentSource::FromAddresses(receivers) => {
                let pq = receivers.iter().filter(|receiver| !receiver.is_legacy());
                AdmittedReceivers::from_named(pq)
            }
            TransparentSource::AnyAccountPqReceiver | TransparentSource::AnyAccountReceiver => {
                Some(AdmittedReceivers::Any)
            }
            TransparentSource::AnyAccountAddr => None,
        }
    }

    /// Returns the ephemeral addresses of `account` that [`Self::selectable_receivers`] leaves out
    /// although this policy admits any legacy address of the account. Returns no address if the
    /// policy does not admit any legacy address.
    pub(crate) fn unselected_ephemeral_addresses<DbT>(
        &self,
        wallet_db: &DbT,
        account: <DbT as WalletRead>::AccountId,
    ) -> Result<Vec<TransparentAddress>, <DbT as WalletRead>::Error>
    where
        DbT: WalletRead,
    {
        match self.admitted_legacy_receivers() {
            Some(AdmittedReceivers::Any) => {
                let ephemeral = {
                    // Every ephemeral address, however long ago it was exposed.
                    let exposure_depth = u32::MAX;
                    let exclude_used = false;
                    wallet_db.get_ephemeral_transparent_receivers(
                        account,
                        exposure_depth,
                        exclude_used,
                    )?
                };
                Ok(ephemeral.into_keys().collect())
            }
            Some(AdmittedReceivers::Named(_)) | None => Ok(vec![]),
        }
    }

    /// Returns the transparent receivers of `account` at which this policy permits outputs to
    /// be spent, sorted and without duplicates.
    ///
    /// A policy that names receivers yields those receivers. A policy that admits any legacy
    /// address yields the non-ephemeral legacy addresses that the wallet has derived for
    /// `account`, including change addresses. A policy that admits any post-quantum receiver
    /// yields the receivers of `account` for which a spending key is registered: an output at
    /// any other post-quantum receiver cannot be spent. An account without a ZIP 32 account
    /// index has no such receiver.
    pub(crate) fn selectable_receivers<DbT>(
        &self,
        wallet_db: &DbT,
        account: <DbT as WalletRead>::AccountId,
    ) -> Result<Vec<TransparentReceiver>, <DbT as WalletRead>::Error>
    where
        DbT: WalletRead,
    {
        let mut receivers = vec![];
        match self.admitted_legacy_receivers() {
            None => {}
            Some(AdmittedReceivers::Named(named)) => receivers.extend(named),
            Some(AdmittedReceivers::Any) => {
                let account_receivers = {
                    let include_change = true;
                    let include_standalone = true;
                    wallet_db.get_transparent_receivers(
                        account,
                        include_change,
                        include_standalone,
                    )?
                };
                let legacy = account_receivers
                    .into_keys()
                    .filter(|receiver| matches!(receiver, TransparentReceiver::Legacy(_)));
                receivers.extend(legacy);
            }
        }
        match self.admitted_pq_receivers() {
            None => {}
            Some(AdmittedReceivers::Named(named)) => receivers.extend(named),
            Some(AdmittedReceivers::Any) => {
                // Only an account with a ZIP 32 account index has post-quantum key origins.
                let has_zip32_index = wallet_db
                    .get_account(account)?
                    .is_some_and(|record| record.source().key_derivation().is_some());
                let origins = if has_zip32_index {
                    wallet_db.get_pq_spending_key_origins(account)?
                } else {
                    vec![]
                };
                let pq = origins
                    .into_iter()
                    .map(|(public_key, _)| TransparentReceiver::from(pq_receiver(&public_key)));
                receivers.extend(pq);
            }
        }
        receivers.sort();
        receivers.dedup();
        Ok(receivers)
    }
}

/// The legacy receivers, or the post-quantum receivers, that a [`TransparentSpendPolicy`] admits.
#[cfg(feature = "transparent-inputs")]
#[derive(Clone, Debug)]
enum AdmittedReceivers {
    /// Every receiver of the account.
    Any,
    /// Only these receivers, of which there is at least one.
    Named(Vec<TransparentReceiver>),
}

#[cfg(feature = "transparent-inputs")]
impl AdmittedReceivers {
    /// Returns the given receivers as the only ones admitted, or `None` if there are none.
    fn from_named<'a>(receivers: impl Iterator<Item = &'a TransparentReceiver>) -> Option<Self> {
        let named = receivers.copied().collect::<Vec<_>>();
        (!named.is_empty()).then_some(Self::Named(named))
    }

    /// Returns the receivers that the policy names, or `None` if it admits any receiver.
    fn named(&self) -> Option<&[TransparentReceiver]> {
        match self {
            Self::Any => None,
            Self::Named(receivers) => Some(receivers),
        }
    }
}

/// The transparent receivers a [`TransparentSpendPolicy`] may draw UTXOs from.
#[cfg(feature = "transparent-inputs")]
#[derive(Clone, Debug)]
pub enum TransparentSource {
    /// Any legacy address belonging to the account. The proposer chooses which, potentially
    /// linking them.
    AnyAccountAddr,
    /// Any ZIP 333 receiver belonging to the account.
    AnyAccountPqReceiver,
    /// Any legacy address or ZIP 333 receiver belonging to the account.
    AnyAccountReceiver,
    /// Only the specified legacy or post-quantum receivers.
    FromAddresses(NonEmptyBTreeSet<TransparentReceiver>),
}

/// An [`InputSelector`] implementation that uses a greedy strategy to select between available
/// notes.
///
/// This implementation performs input selection using methods available via the
/// [`InputSource`] interface.
pub struct GreedyInputSelector<DbT> {
    /// The maximum fraction of a block's space, as an integer percentage (0–100), that a
    /// single transaction's transparent inputs may occupy. Bounds both shielding
    /// transactions and the transparent gather performed for general (non-shielding)
    /// transfers when the active [`TransparentSpendPolicy`] requires it.
    #[cfg(feature = "transparent-inputs")]
    shielding_block_space_percent: u32,
    /// The policy governing whether the transparent UTXOs gathered by
    /// [`ShieldingSelector::propose_shielding`] and
    /// [`ShieldingSelector::propose_shielding_coinbase`] may be drawn from locked outputs.
    /// Defaults to [`LockedInputPolicy::Exclude`]. Unlike [`SpendPolicy::locked_input_policy`],
    /// which a caller supplies per call to [`InputSelector::propose_transaction`], shielding has
    /// no per-call policy argument, so this is configured once on the selector instance via
    /// [`Self::with_locked_input_policy`].
    #[cfg(feature = "transparent-inputs")]
    locked_input_policy: LockedInputPolicy,
    _ds_type: PhantomData<DbT>,
}

impl<DbT> GreedyInputSelector<DbT> {
    /// Constructs a new greedy input selector that uses the provided change strategy to determine
    /// change values and fee amounts.
    ///
    /// The [`ChangeStrategy`] provided must produce exactly one ephemeral change value when
    /// computing a transaction balance if an [`EphemeralBalance::Output`] value is provided for
    /// its ephemeral balance, or the resulting [`GreedyInputSelector`] will return an error when
    /// attempting to construct a transaction proposal that requires such an output.
    ///
    /// [`EphemeralBalance::Output`]: crate::fees::EphemeralBalance::Output
    pub fn new() -> Self {
        GreedyInputSelector {
            #[cfg(feature = "transparent-inputs")]
            shielding_block_space_percent: DEFAULT_SHIELDING_BLOCK_SPACE_PERCENT,
            #[cfg(feature = "transparent-inputs")]
            locked_input_policy: LockedInputPolicy::Exclude,
            _ds_type: PhantomData,
        }
    }

    /// Sets the maximum fraction of a block's space, as an integer percentage (0–100), that a
    /// single transaction's transparent inputs may occupy.
    ///
    /// When shielding gathers more spendable transparent outputs than will fit within this
    /// bound, the highest-value outputs are selected first and the remainder are left unspent,
    /// to be consolidated by a subsequent shielding transaction. When a general (non-shielding)
    /// transfer's transparent gather would otherwise require more inputs than fit within this
    /// bound, the gather stops at the cap even if the requested value has not yet been
    /// reached; the caller's input-selection loop surfaces this as an `InsufficientFunds`
    /// error, the same as for any other value shortfall. Values above 100 are clamped to 100.
    /// Defaults to 10. The share never exceeds the `max_transaction_size` that a proposal
    /// method is given.
    #[cfg(feature = "transparent-inputs")]
    pub fn with_shielding_block_space_percent(mut self, percent: u32) -> Self {
        self.shielding_block_space_percent = percent.min(100);
        self
    }

    /// Sets the policy governing whether shielding (via
    /// [`ShieldingSelector::propose_shielding`] and
    /// [`ShieldingSelector::propose_shielding_coinbase`]) may draw on transparent UTXOs locked
    /// by one of the given policy's owners (default: [`LockedInputPolicy::Exclude`], which never
    /// selects a locked output). This overrides a lock only for the purpose of *selecting through*
    /// it during shielding; it does not release the lock.
    #[cfg(feature = "transparent-inputs")]
    pub fn with_locked_input_policy(mut self, policy: LockedInputPolicy) -> Self {
        self.locked_input_policy = policy;
        self
    }

    #[cfg(feature = "transparent-inputs")]
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    fn gather_transparent<ChangeT>(
        &self,
        wallet_db: &DbT,
        target_height: TargetHeight,
        tx_version: TxVersion,
        confirmations_policy: ConfirmationsPolicy,
        account: <DbT as InputSource>::AccountId,
        address_allow_list: Option<&[TransparentReceiver]>,
        // Which coinbase outputs are eligible for selection.
        coinbase: CoinbaseFilter,
        transaction_request: &TransactionRequest,
        amount_at_transparent_gather: &mut Zatoshis,
        locked_input_policy: &LockedInputPolicy,
        max_transaction_size: MaxTransactionSize,
    ) -> Result<
        Vec<WalletTransparentOutput<()>>,
        InputSelectorError<
            <DbT as InputSource>::Error,
            <GreedyInputSelector<DbT> as InputSelector>::Error,
            <ChangeT as ChangeStrategy>::Error,
            <DbT as InputSource>::NoteRef,
        >,
    >
    where
        DbT: InputSource,
        ChangeT: ChangeStrategy<MetaSource = DbT>,
    {
        let max_money = Zatoshis::const_from_u64(zcash_protocol::value::MAX_MONEY);
        let mut total_opt: Option<Zatoshis> = Some(Zatoshis::ZERO);
        for payment in transaction_request.payments().values() {
            let Some(payment_amount) = payment.amount() else {
                total_opt = None;
                break;
            };
            if let Some(t) = total_opt {
                match t + payment_amount {
                    Some(sum) => total_opt = Some(sum),
                    None => {
                        return Err(InputSelectorError::InsufficientFunds {
                            available: Zatoshis::ZERO,
                            required: max_money,
                        });
                    }
                }
            }
        }
        let (target_value, amount_at_gather) = match total_opt {
            Some(z) => (TargetValue::AtLeast(z), z),
            None => (
                TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                Zatoshis::ZERO,
            ),
        };
        *amount_at_transparent_gather = amount_at_gather;
        // Input selection honors the caller's `SpendPolicy::locked_input_policy`: by default
        // (`Exclude`) a locked output is never drawn upon, since it belongs to another in-flight
        // proposal and spending it would recreate the conflict that locking exists to prevent; the
        // `PreferUnlocked`/`PreferLocked` overrides let a caller draw through a lock it recognizes
        // (e.g. its own pool-migration PCZTs).
        let max_inputs = shielding_max_inputs(
            transparent_input_bytes(self.shielding_block_space_percent, max_transaction_size),
            tx_version,
        );
        Ok(wallet_db
            .select_spendable_transparent_outputs(
                account,
                target_height,
                tx_version,
                confirmations_policy,
                coinbase,
                address_allow_list,
                target_value,
                max_inputs,
                &StandardFeeRule::Zip317,
                LockFilter::Policy(locked_input_policy),
            )
            .map_err(InputSelectorError::DataSource)?
            .into_iter()
            .map(|utxo| utxo.redact_account_data())
            .collect::<Vec<_>>())
    }
}

/// Returns the maximum number of transparent inputs that a single transaction may select,
/// given the number of bytes that its inputs may occupy (see [`transparent_input_bytes`]).
/// Used to bound both shielding transactions and the transparent gather for general
/// (non-shielding) transfers.
///
/// The bound counts each input at the standard P2PKH input size for `tx_version`.
#[cfg(feature = "transparent-inputs")]
pub(crate) fn shielding_max_inputs(input_bytes: usize, tx_version: TxVersion) -> usize {
    input_bytes / transparent_fees::standard_p2pkh_input_size(tx_version)
}

/// Returns the number of bytes that the transparent inputs of one transaction may occupy:
/// `block_space_percent` percent of a block, but no more than `max_transaction_size` leaves
/// beside the outputs of a shielding transaction.
#[cfg(feature = "transparent-inputs")]
pub(crate) fn transparent_input_bytes(
    block_space_percent: u32,
    max_transaction_size: MaxTransactionSize,
) -> usize {
    (MAX_BLOCK_BYTES.saturating_mul(block_space_percent as usize) / 100).min(
        TransactionSizeEstimate::shielding_input_allowance(max_transaction_size),
    )
}

impl<DbT> Default for GreedyInputSelector<DbT> {
    fn default() -> Self {
        Self::new()
    }
}

impl<DbT: InputSource> InputSelector for GreedyInputSelector<DbT> {
    type Error = GreedyInputSelectorError;
    type InputSource = DbT;

    #[allow(clippy::type_complexity)]
    fn propose_transaction<ParamsT, ChangeT>(
        &self,
        params: &ParamsT,
        wallet_db: &Self::InputSource,
        target_height: TargetHeight,
        anchor_height: BlockHeight,
        zip318: &PoolMigrationParams,
        confirmations_policy: ConfirmationsPolicy,
        account: <DbT as InputSource>::AccountId,
        transaction_request: TransactionRequest,
        change_strategy: &ChangeT,
        spend_policy: &SpendPolicy,
        proposed_version: Option<TxVersion>,
        max_transaction_size: MaxTransactionSize,
    ) -> Result<
        Proposal<<ChangeT as ChangeStrategy>::FeeRule, DbT::NoteRef>,
        InputSelectorError<<DbT as InputSource>::Error, Self::Error, ChangeT::Error, DbT::NoteRef>,
    >
    where
        ParamsT: consensus::Parameters,
        Self::InputSource: InputSource,
        ChangeT: ChangeStrategy<MetaSource = DbT>,
    {
        let (sapling_supported, orchard_supported) =
            proposed_version.map_or(Ok((true, true)), |v| {
                let branch_id =
                    consensus::BranchId::for_height(params, BlockHeight::from(target_height));
                if v.valid_in_branch(branch_id) {
                    Ok((
                        v.has_sapling(),
                        cfg!(feature = "orchard") && v.has_orchard(),
                    ))
                } else {
                    Err(ProposalError::IncompatibleTxVersion(branch_id))
                }
            })?;
        // Without the `orchard` feature there are no Orchard-family pools to select from, so
        // `orchard_supported` (always false) is only referenced by Orchard-gated code.
        #[cfg(not(feature = "orchard"))]
        let _ = orchard_supported;

        let pq_supported = pq_receivers_supported(params, target_height);
        let mut pays_pq_receiver = false;
        let mut transparent_outputs = vec![];
        let mut sapling_outputs = vec![];
        #[cfg(feature = "orchard")]
        let mut orchard_outputs = vec![];
        let mut payment_pools = BTreeMap::new();

        // In a ZIP 320 pair, tr0 refers to the first transaction request that
        // collects shielded value and sends it to an ephemeral address, and tr1
        // refers to the second transaction request that pays the TEX addresses.
        #[cfg(feature = "transparent-inputs")]
        let mut tr1_transparent_outputs = vec![];
        #[cfg(feature = "transparent-inputs")]
        let mut tr1_payments = vec![];
        #[cfg(feature = "transparent-inputs")]
        let mut tr1_payment_pools = BTreeMap::new();
        // This balance value is just used for overflow checking; the actual value of ephemeral
        // outputs will be computed from the constructed `tr1_transparent_outputs` value
        // constructed below.
        #[cfg(feature = "transparent-inputs")]
        let mut total_ephemeral = Zatoshis::ZERO;

        for (idx, payment) in transaction_request.payments() {
            let payment_amount = payment
                .amount()
                .ok_or(ProposalError::PaymentAmountMissing(*idx))?;
            let recipient_address: Address = payment
                .recipient_address()
                .clone()
                .convert_if_network(params.network_type())?;

            match recipient_address {
                Address::Transparent(addr) => {
                    payment_pools.insert(*idx, PoolType::TRANSPARENT);
                    transparent_outputs.push(TransparentPayment::legacy(payment_amount, &addr));
                }
                #[cfg(feature = "transparent-inputs")]
                Address::Tex(data) => {
                    let p2pkh_addr = TransparentAddress::PublicKeyHash(data);

                    tr1_payment_pools.insert(*idx, PoolType::TRANSPARENT);
                    tr1_transparent_outputs
                        .push(TxOut::new(payment_amount, p2pkh_addr.script().into()));
                    tr1_payments.push(
                        Payment::new(
                            payment.recipient_address().clone(),
                            payment.amount(),
                            None,
                            payment.label().cloned(),
                            payment.message().cloned(),
                            payment.other_params().to_vec(),
                        )
                        .expect("cannot fail because memo is None and amount is nonzero"),
                    );
                    total_ephemeral = (total_ephemeral + payment_amount)
                        .ok_or(GreedyInputSelectorError::Balance(BalanceError::Overflow))?;
                }
                #[cfg(not(feature = "transparent-inputs"))]
                Address::Tex(_) => {
                    return Err(InputSelectorError::Selection(
                        GreedyInputSelectorError::UnsupportedTexAddress,
                    ));
                }
                Address::Sapling(_) => {
                    payment_pools.insert(*idx, PoolType::SAPLING);
                    sapling_outputs.push(SaplingPayment(payment_amount));
                }
                Address::Unified(addr) => {
                    #[cfg(feature = "orchard")]
                    if addr.has_orchard() && orchard_supported {
                        // Represent an Orchard-receiver payment as an Ironwood-pool output once
                        // Ironwood is active (its value is accounted to the Ironwood bundle
                        // below), and as an Orchard-pool output otherwise.
                        let pool = if ironwood_active_at(params, target_height) {
                            // After NU6.3 the Orchard turnstile (a consensus rule) forbids adding
                            // value to the Orchard pool, so the payment must be delivered through
                            // the Ironwood bundle, which only a version 6 transaction carries. If a
                            // transaction version was explicitly requested that cannot carry an
                            // Ironwood bundle, reject the proposal here rather than constructing one
                            // that could only fail at build time.
                            if let Some(v) = proposed_version
                                && !v.has_ironwood()
                            {
                                return Err(
                                    ProposalError::OrchardReceiverRequiresIronwood(v).into()
                                );
                            }
                            PoolType::IRONWOOD
                        } else {
                            PoolType::ORCHARD
                        };
                        payment_pools.insert(*idx, pool);
                        orchard_outputs.push(OrchardPayment(payment_amount));
                        continue;
                    }

                    if addr.has_sapling() && sapling_supported {
                        payment_pools.insert(*idx, PoolType::SAPLING);
                        sapling_outputs.push(SaplingPayment(payment_amount));
                        continue;
                    }

                    match addr.transparent() {
                        Some(TransparentReceiver::Legacy(taddr)) => {
                            payment_pools.insert(*idx, PoolType::TRANSPARENT);
                            transparent_outputs
                                .push(TransparentPayment::legacy(payment_amount, taddr));
                            continue;
                        }
                        // A post-quantum P2SH receiver can be paid only by a version 7
                        // transaction; before that version is valid, the receiver is unusable.
                        Some(TransparentReceiver::PqP2sh(_)) if pq_supported => {
                            if let Some(v) = proposed_version
                                && v != TxVersion::V7
                            {
                                return Err(ProposalError::PqReceiverRequiresV7(v).into());
                            }
                            if change_strategy.dust_output_policy().action() == DustAction::Reject {
                                check_pq_payment_dust(*idx, payment_amount)?;
                            }
                            payment_pools.insert(*idx, PoolType::TRANSPARENT);
                            transparent_outputs.push(TransparentPayment::pq(payment_amount));
                            pays_pq_receiver = true;
                            continue;
                        }
                        _ => {}
                    }

                    return Err(InputSelectorError::Selection(
                        GreedyInputSelectorError::UnsupportedAddress(addr),
                    ));
                }
            }
        }

        let base_tx_version = proposed_version
            .or(pays_pq_receiver.then_some(TxVersion::V7))
            .unwrap_or_else(|| {
                TxVersion::suggested_for_height(params, BlockHeight::from(target_height))
            });

        #[cfg(not(feature = "transparent-inputs"))]
        let transparent_inputs: Vec<WalletTransparentOutput<()>> = vec![];
        #[cfg(feature = "transparent-inputs")]
        let mut amount_at_transparent_gather = Zatoshis::ZERO;
        #[cfg(feature = "transparent-inputs")]
        let legacy_source = spend_policy.transparent().and_then(|policy| {
            let receivers = policy.admitted_legacy_receivers()?;
            Some((policy, receivers))
        });
        #[cfg(feature = "transparent-inputs")]
        let pq_source = spend_policy
            .transparent()
            .filter(|_| pq_supported && proposed_version.is_none_or(|v| v == TxVersion::V7))
            .and_then(|policy| {
                let receivers = policy.admitted_pq_receivers()?;
                Some((policy, receivers))
            });
        #[cfg(feature = "transparent-inputs")]
        let mut pq_gather = None;
        #[cfg(feature = "transparent-inputs")]
        let mut transparent_inputs = match &legacy_source {
            None => {
                // No transparent spending is permitted; skip the gather entirely.
                Vec::new()
            }
            Some((transparent, receivers)) => {
                let coinbase = CoinbaseFilter::from(transparent.coinbase());
                self.gather_transparent::<ChangeT>(
                    wallet_db,
                    target_height,
                    base_tx_version,
                    confirmations_policy,
                    account,
                    receivers.named(),
                    coinbase,
                    &transaction_request,
                    &mut amount_at_transparent_gather,
                    spend_policy.locked_input_policy(),
                    max_transaction_size,
                )?
            }
        };
        // Outpoints of gathered transparent inputs that the change strategy has identified as
        // dust. Accumulated across loop iterations so that a re-gather (triggered by
        // `ChangeError::InsufficientFunds`, below) does not re-introduce previously pruned
        // outputs.
        #[cfg(feature = "transparent-inputs")]
        let mut transparent_dust: BTreeSet<OutPoint> = BTreeSet::new();

        let mut shielded_inputs = ReceivedNotes::empty();
        let mut amount_required = Zatoshis::ZERO;
        let mut exclude: Vec<DbT::NoteRef> = vec![];

        // The single pool-preference order that governs both which pools notes are
        // selected from and which of the selected notes are spent: the pool matching
        // the payment's outputs comes first, and later pools are drawn upon only when
        // the earlier ones cannot cover the required amount, so that pool crossing is
        // minimized. For a payment to an Orchard receiver the Orchard-family pools
        // lead: once NU6.3 is active such payments are constructed in the Ironwood
        // bundle — moving their value into the Ironwood pool — so Ironwood is
        // preferred, with the legacy Orchard pool last within the family.
        #[cfg(feature = "orchard")]
        let mut pool_preference = selectable_pool_preference(
            params,
            target_height,
            sapling_supported,
            orchard_supported,
            !orchard_outputs.is_empty(),
        );
        #[cfg(not(feature = "orchard"))]
        let mut pool_preference = {
            let mut pools = vec![];
            if sapling_supported {
                pools.push(ShieldedPool::Sapling);
            }
            pools
        };

        // Restrict selection to the shielded pools the caller's spend policy permits. Crossing a
        // pool boundary is privacy-breaking, so a pool the policy does not name is never drawn
        // upon — not even as a fallback when the permitted pools cannot cover the request, in
        // which case input selection reports `InsufficientFunds`.
        pool_preference.retain(|pool| spend_policy.permits_shielded(*pool));

        // Set when a balanced selection breaks a ZIP 218 shielded action limit or the transaction
        // size bound. From then on, select notes most valuable first, from one scope of pools and
        // lock tiers at a time, within both.
        let mut limited: Option<LimitedSelection<DbT::NoteRef>> = None;
        // A payment to a ZIP 320 address adds an ephemeral transparent output to the first
        // transaction.
        #[cfg(feature = "transparent-inputs")]
        let ephemeral_outputs = usize::from(!tr1_transparent_outputs.is_empty());
        #[cfg(not(feature = "transparent-inputs"))]
        let ephemeral_outputs = 0;
        let payment_outputs = SHIELDED_POOLS.map(|pool| {
            payment_pools
                .values()
                .filter(|&&output_pool| output_pool == PoolType::Shielded(pool))
                .count()
        });
        let start_limited_selection = |exceeded, exclude: &[DbT::NoteRef]| {
            let read_all_funds = |policy: &LockedInputPolicy| {
                wallet_db
                    .select_spendable_notes(
                        account,
                        TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                        &pool_preference,
                        target_height,
                        confirmations_policy,
                        exclude,
                        LockFilter::Policy(policy),
                    )
                    .map_err(InputSelectorError::DataSource)
            };
            let policy = spend_policy.locked_input_policy();
            let candidates = read_all_funds(policy)?;
            check_selection(&candidates, &pool_preference, exclude)?;
            let outside_preferred_tier = if policy.admits_locked() {
                let unlocked = read_all_funds(&LockedInputPolicy::Exclude)?;
                check_selection(&unlocked, &pool_preference, exclude)?;
                let unlocked_ids = note_ids(&unlocked);
                note_ids(&candidates)
                    .into_iter()
                    .filter(|id| unlocked_ids.contains(id) == policy.prefers_locked())
                    .collect()
            } else {
                BTreeSet::new()
            };
            let scopes = selection_scopes(&pool_preference, policy.admits_locked());
            Ok::<_, InputSelectorError<_, _, _, _>>(LimitedSelection {
                payment_outputs,
                change_outputs: None,
                transparent_change_outputs: 0,
                exceeded,
                candidates,
                outside_preferred_tier,
                scopes,
                scope: 0,
            })
        };

        // Every pass that continues advances a bounded measure. After `InsufficientFunds` the
        // requirement exceeds the value the balance was computed over, so the next selection,
        // trimmed to the pools in use, is worth more. After `DustInputs` a note the change
        // strategy was given is excluded, which happens at most once per note since the data
        // source never returns an excluded note, or a transparent input is pruned. Transparent
        // inputs are re-gathered only at a higher bound. The arms return an error when the
        // change strategy reports none of these, since the next pass would repeat this one,
        // and the check at the bottom returns `InsufficientFunds` when the data source offers
        // no more value toward the requirement.
        loop {
            let uses_pq = pays_pq_receiver
                || transparent_inputs
                    .iter()
                    .any(|input| matches!(input.recipient(), TransparentReceiver::PqP2sh(_)));
            let tx_version = if uses_pq {
                TxVersion::V7
            } else {
                base_tx_version
            };
            // `balance_input_value` is the value of the selected notes in the pools in use: the
            // value the balance below is computed over, and the one the check at the bottom
            // measures the next selection against.
            #[cfg(not(feature = "orchard"))]
            let sapling_bundle_required = true;
            #[cfg(not(feature = "orchard"))]
            let balance_input_value = shielded_inputs.total_value()?;
            #[cfg(feature = "orchard")]
            let (
                sapling_bundle_required,
                orchard_bundle_required,
                ironwood_bundle_required,
                balance_input_value,
            ) = {
                // Trim the selected notes to the pools that are actually needed: the first
                // pool (in `pool_preference` order) whose selected notes cover the required
                // amount is spent alone; otherwise pools are accumulated in preference order
                // until the running total covers the amount, or all pools are in use.
                let pool_values = [
                    (ShieldedPool::Sapling, shielded_inputs.sapling_value()?),
                    (ShieldedPool::Orchard, shielded_inputs.orchard_value()?),
                    (ShieldedPool::Ironwood, shielded_inputs.ironwood_value()?),
                ];
                let value_of = |pool: ShieldedPool| {
                    pool_values
                        .iter()
                        .find(|(p, _)| *p == pool)
                        .map(|(_, v)| *v)
                        .expect("all shielded pools are present in pool_values")
                };

                // A selection within the ZIP 218 limits already uses as few pools as it can, and
                // trimming it by value could drop the notes that pay its fee.
                let (use_pools, trimmed_value) = if limited.is_some() {
                    let total = shielded_inputs.total_value()?;
                    (pool_preference.clone(), total)
                } else if let Some(single) = pool_preference
                    .iter()
                    .find(|p| value_of(**p) >= amount_required)
                {
                    (vec![*single], value_of(*single))
                } else {
                    let mut running = Zatoshis::ZERO;
                    let mut used = vec![];
                    for pool in &pool_preference {
                        if running >= amount_required {
                            break;
                        }
                        running = (running + value_of(*pool))
                            .ok_or(GreedyInputSelectorError::Balance(BalanceError::Overflow))?;
                        used.push(*pool);
                    }
                    (used, running)
                };

                (
                    use_pools.contains(&ShieldedPool::Sapling),
                    use_pools.contains(&ShieldedPool::Orchard),
                    use_pools.contains(&ShieldedPool::Ironwood),
                    trimmed_value,
                )
            };

            let sapling_inputs = if sapling_bundle_required {
                shielded_inputs
                    .sapling()
                    .iter()
                    .map(|i| (*i.internal_note_id(), i.note().value()))
                    .collect()
            } else {
                vec![]
            };

            #[cfg(feature = "orchard")]
            let orchard_inputs = if orchard_bundle_required {
                shielded_inputs
                    .orchard()
                    .iter()
                    .map(|i| (*i.internal_note_id(), i.note().value()))
                    .collect()
            } else {
                vec![]
            };

            // Ironwood inputs are attributed to the Ironwood bundle for action-count and fee
            // purposes.
            #[cfg(feature = "orchard")]
            let ironwood_inputs = if ironwood_bundle_required {
                shielded_inputs
                    .ironwood()
                    .iter()
                    .map(|i| (*i.internal_note_id(), i.note().value()))
                    .collect()
            } else {
                vec![]
            };

            let selected_input_ids = sapling_inputs.iter().map(|(id, _)| id);
            #[cfg(feature = "orchard")]
            let selected_input_ids =
                selected_input_ids.chain(orchard_inputs.iter().map(|(id, _)| id));
            #[cfg(feature = "orchard")]
            let selected_input_ids =
                selected_input_ids.chain(ironwood_inputs.iter().map(|(id, _)| id));

            let selected_input_ids = selected_input_ids.cloned().collect::<Vec<_>>();

            let wallet_meta = change_strategy
                .fetch_wallet_meta(
                    params,
                    wallet_db,
                    account,
                    target_height,
                    &selected_input_ids,
                )
                .map_err(InputSelectorError::DataSource)?;

            #[cfg(not(feature = "transparent-inputs"))]
            let ephemeral_output_value = None;

            #[cfg(feature = "transparent-inputs")]
            let (ephemeral_output_value, tr1_balance_opt) = {
                if tr1_transparent_outputs.is_empty() {
                    (None, None)
                } else {
                    // The ephemeral input going into transaction 1 must be able to pay that
                    // transaction's fee, as well as the TEX address payments.

                    // Transaction 1 carries no shielded spends or outputs, but the change
                    // strategy may still model hypothetical shielded change against these
                    // views, so they carry the bundle versions in effect at the target
                    // height rather than a fixed default.
                    #[cfg(feature = "orchard")]
                    let empty_orchard_view = (
                        orchard_bundle_version_for_height(params, target_height),
                        &[] as &[Infallible],
                        &[] as &[Infallible],
                    );
                    #[cfg(feature = "orchard")]
                    let empty_ironwood_view = (
                        ironwood_bundle_version_for_height(params, target_height),
                        &[] as &[Infallible],
                        &[] as &[Infallible],
                    );

                    // First compute the required total with an additional zero input,
                    // catching the `InsufficientFunds` error to obtain the required amount
                    // given the provided change strategy. Ignore the change memo in order
                    // to avoid adding a change output.
                    let tr1_required_input_value = match change_strategy
                        .compute_balance::<_, DbT::NoteRef>(
                            params,
                            target_height,
                            tx_version,
                            anchor_height,
                            zip318,
                            &[] as &[WalletTransparentOutput<<DbT as InputSource>::AccountId>],
                            &tr1_transparent_outputs,
                            &sapling::EmptyBundleView,
                            #[cfg(feature = "orchard")]
                            &empty_orchard_view,
                            #[cfg(feature = "orchard")]
                            &empty_ironwood_view,
                            Some(EphemeralBalance::Input(Zatoshis::ZERO)),
                            &wallet_meta,
                        ) {
                        Err(ChangeError::InsufficientFunds { required, .. })
                            if required.is_positive() =>
                        {
                            required
                        }
                        // The zero-valued input covers no requirement but zero.
                        Err(ChangeError::InsufficientFunds { required, .. }) => {
                            return Err(InputSelectorError::Selection(
                                GreedyInputSelectorError::RequirementCovered {
                                    required,
                                    available: Zatoshis::ZERO,
                                },
                            ));
                        }
                        // No input was supplied, so none can be named as dust.
                        Err(ChangeError::DustInputs { .. }) => {
                            return Err(InputSelectorError::Selection(
                                GreedyInputSelectorError::DustInputsNotGiven,
                            ));
                        }
                        Err(other) => return Err(InputSelectorError::Change(other)),
                        Ok(_) => Zatoshis::ZERO, // shouldn't happen
                    };

                    // Now recompute to obtain the `TransactionBalance` and verify that it
                    // fully accounts for the required fees.
                    let tr1_balance = change_strategy.compute_balance::<_, DbT::NoteRef>(
                        params,
                        target_height,
                        tx_version,
                        anchor_height,
                        zip318,
                        &[] as &[WalletTransparentOutput<<DbT as InputSource>::AccountId>],
                        &tr1_transparent_outputs,
                        &sapling::EmptyBundleView,
                        #[cfg(feature = "orchard")]
                        &empty_orchard_view,
                        #[cfg(feature = "orchard")]
                        &empty_ironwood_view,
                        Some(EphemeralBalance::Input(tr1_required_input_value)),
                        &wallet_meta,
                    )?;
                    assert_eq!(tr1_balance.total(), tr1_balance.fee_required());

                    (Some(tr1_required_input_value), Some(tr1_balance))
                }
            };

            // The Orchard bundle keeps the Orchard (version 2) spends; its outputs move to the
            // Ironwood bundle when routing is active. The Ironwood bundle takes the Ironwood
            // (version 3) spends, and its outputs when routing is active. Attributing each pool's
            // spends to its own bundle keeps the action counts (and hence the fee) matching the
            // transaction the builder produces.
            #[cfg(feature = "orchard")]
            let orchard_view = (
                orchard_bundle_version_for_height(params, target_height),
                &orchard_inputs[..],
                if ironwood_active_at(params, target_height) {
                    &[]
                } else {
                    &orchard_outputs[..]
                },
            );
            #[cfg(feature = "orchard")]
            let ironwood_view = (
                ironwood_bundle_version_for_height(params, target_height),
                &ironwood_inputs[..],
                if ironwood_active_at(params, target_height) {
                    &orchard_outputs[..]
                } else {
                    &[]
                },
            );

            // Tracks whether this iteration's error handling changed the transparent input
            // set, either by re-gathering with a corrected value bound (`InsufficientFunds`)
            // or by pruning dust (`DustInputs`). A changed transparent input set is a valid
            // form of progress in its own right (distinct from the shielded-note progress
            // tracked by `balance_input_value`/`new_available` below): without this, an account
            // with no spendable shielded notes at all (or none beyond what's already
            // excluded) would spuriously report `InsufficientFunds` on the very next check
            // below, even though the changed transparent input set might already be
            // sufficient to satisfy the request on the next iteration. Termination is
            // preserved: `amount_at_transparent_gather` increases strictly across
            // re-gathers, and each outpoint can be pruned as dust at most once (pruned
            // outpoints accumulate in `transparent_dust` and are never re-gathered).
            #[cfg(not(feature = "transparent-inputs"))]
            let transparent_inputs_changed = false;
            #[cfg(feature = "transparent-inputs")]
            let mut transparent_inputs_changed = false;
            // Set when the change strategy names as dust a shielded note it was given. The next
            // selection lacks that note and may be worth less than this one, yet it has not
            // been balanced, so this too is progress.
            let mut shielded_dust_excluded = false;
            // Set when this balanced selection broke a ZIP 218 limit that no earlier selection
            // broke, or when selection moved to the next scope of pools and lock tiers. The next
            // selection may be worth less than this one, yet it has not been balanced, so this
            // too is progress.
            let mut limit_newly_applied = false;

            // In the ZIP 320 case, this is the balance for transaction 0, taking into account
            // the ephemeral output.
            let tr0_balance = change_strategy.compute_balance(
                params,
                target_height,
                tx_version,
                anchor_height,
                zip318,
                &transparent_inputs,
                &transparent_outputs,
                &(
                    ::sapling::builder::BundleType::DEFAULT,
                    &sapling_inputs[..],
                    &sapling_outputs[..],
                ),
                #[cfg(feature = "orchard")]
                &orchard_view,
                #[cfg(feature = "orchard")]
                &ironwood_view,
                ephemeral_output_value.map(EphemeralBalance::Output),
                &wallet_meta,
            );

            match tr0_balance {
                Ok(tr0_balance) => {
                    // At this point, we have enough input value to pay for everything, so we
                    // return here.
                    let shielded_inputs =
                        NonEmpty::from_vec(shielded_inputs.into_vec(&SimpleNoteRetention {
                            sapling: sapling_bundle_required,
                            #[cfg(feature = "orchard")]
                            orchard: orchard_bundle_required,
                            #[cfg(feature = "orchard")]
                            ironwood: ironwood_bundle_required,
                        }))
                        .map(ShieldedInputs::from_parts);

                    // The request, the payment pools and the transparent inputs are cloned,
                    // because a proposal that breaks a ZIP 218 limit leads to another pass.
                    let proposal = build_proposal(
                        change_strategy.fee_rule(),
                        tr0_balance,
                        target_height,
                        anchor_height,
                        confirmations_policy,
                        shielded_inputs,
                        transparent_inputs.clone(),
                        transaction_request.clone(),
                        payment_pools.clone(),
                        #[cfg(feature = "orchard")]
                        ironwood_active_at(params, target_height),
                        #[cfg(feature = "transparent-inputs")]
                        ephemeral_output_value.zip(tr1_balance_opt).map(
                            |(ephemeral_output_value, tr1_balance)| EphemeralStepConfig {
                                ephemeral_output_value,
                                tr1_balance,
                                tr1_payments: tr1_payments.clone(),
                                tr1_payment_pools: tr1_payment_pools.clone(),
                            },
                        ),
                    )
                    .map(|proposal| {
                        proposal.with_proposed_version(
                            proposed_version.or(uses_pq.then_some(TxVersion::V7)),
                        )
                    })
                    .map_err(InputSelectorError::Proposal)?;

                    let exceeded =
                        match proposal
                            .check_shielded_action_limits(params)
                            .and_then(|()| {
                                proposal.check_transaction_size(params, max_transaction_size)
                            }) {
                            Ok(()) => return Ok(proposal),
                            Err(
                                exceeded @ (ProposalError::ShieldedActionLimitExceeded(_)
                                | ProposalError::TransactionTooLarge { .. }),
                            ) => exceeded,
                            Err(other) => return Err(InputSelectorError::Proposal(other)),
                        };
                    match &mut limited {
                        Some(limited) => {
                            limited.exceeded = exceeded;
                            if limited.change_outputs.is_none() {
                                // Only retry with this change shape once, and only in this
                                // scope. A new selection can send change to a different pool.
                                let step = proposal.steps().first();
                                limited.change_outputs = Some(SHIELDED_POOLS.map(|pool| {
                                    step.change_count_in_pool(PoolType::Shielded(pool))
                                }));
                                limited.transparent_change_outputs =
                                    step.change_count_in_pool(PoolType::Transparent);
                            } else if limited.scope + 1 < limited.scopes.len() {
                                limited.advance_scope();
                            } else {
                                return Err(InputSelectorError::Proposal(limited.exceeded.clone()));
                            }
                        }
                        None => {
                            limited = Some(start_limited_selection(exceeded, &exclude)?);
                        }
                    }
                    limit_newly_applied = true;
                    // The required amount includes the fee for the notes of the selection that
                    // broke the limit, so the passes that follow determine it again.
                    amount_required = Zatoshis::ZERO;
                }
                Err(ChangeError::DustInputs {
                    #[cfg(feature = "transparent-inputs")]
                    transparent,
                    mut sapling,
                    #[cfg(feature = "orchard")]
                    mut orchard,
                    #[cfg(feature = "orchard")]
                    mut ironwood,
                    ..
                }) => {
                    // A named note the change strategy was given leaves the next selection once
                    // excluded; one it was not given breaks the strategy's contract.
                    let named = sapling.iter();
                    #[cfg(feature = "orchard")]
                    let named = named.chain(orchard.iter()).chain(ironwood.iter());
                    let mut other_named = false;
                    for note in named {
                        if selected_input_ids.contains(note) {
                            shielded_dust_excluded = true;
                        } else {
                            other_named = true;
                        }
                    }
                    exclude.append(&mut sapling);
                    #[cfg(feature = "orchard")]
                    exclude.append(&mut orchard);
                    #[cfg(feature = "orchard")]
                    exclude.append(&mut ironwood);
                    #[cfg(feature = "transparent-inputs")]
                    {
                        let len_before = transparent_inputs.len();
                        other_named |= transparent.iter().any(|outpoint| {
                            !transparent_inputs
                                .iter()
                                .any(|input| input.outpoint() == outpoint)
                        });
                        transparent_dust.extend(transparent);
                        transparent_inputs.retain(|i| !transparent_dust.contains(i.outpoint()));
                        // Pruning dust changes the balance computation, so give the loop a
                        // chance to re-evaluate the pruned set before concluding that funds
                        // are insufficient.
                        if transparent_inputs.len() != len_before {
                            transparent_inputs_changed = true;
                        }
                    }
                    // With no given input named, the next selection would be the one just
                    // balanced.
                    if other_named || (!shielded_dust_excluded && !transparent_inputs_changed) {
                        return Err(InputSelectorError::Selection(
                            GreedyInputSelectorError::DustInputsNotGiven,
                        ));
                    }
                }
                Err(ChangeError::InsufficientFunds { required, .. }) => {
                    // A requirement the inputs already cover cannot be met by selecting more.
                    let available = available_value(balance_input_value, &transparent_inputs)?;
                    if required <= available {
                        return Err(InputSelectorError::Selection(
                            GreedyInputSelectorError::RequirementCovered {
                                required,
                                available,
                            },
                        ));
                    }
                    amount_required = required;
                    // The initial transparent-input gather was bounded by the payouts
                    // alone, but `required` includes the fee. If the bound was too
                    // low, re-gather transparents with the corrected value as a
                    // defensive fallback. The common case (fee estimate was close) is
                    // a no-op.
                    #[cfg(feature = "transparent-inputs")]
                    if let Some((transparent, receivers)) = &legacy_source
                        && required > amount_at_transparent_gather
                    {
                        let coinbase = CoinbaseFilter::from(transparent.coinbase());
                        let target_value = TargetValue::AtLeast(required);
                        let max_inputs = shielding_max_inputs(
                            transparent_input_bytes(
                                self.shielding_block_space_percent,
                                max_transaction_size,
                            ),
                            tx_version,
                        );
                        let lock_filter = LockFilter::Policy(spend_policy.locked_input_policy());
                        // Honor the caller's `SpendPolicy::locked_input_policy`, as at the
                        // initial gather above.
                        let legacy_inputs = wallet_db
                            .select_spendable_transparent_outputs(
                                account,
                                target_height,
                                tx_version,
                                confirmations_policy,
                                coinbase,
                                receivers.named(),
                                target_value,
                                max_inputs,
                                &StandardFeeRule::Zip317,
                                lock_filter,
                            )
                            .map_err(InputSelectorError::DataSource)?
                            .into_iter()
                            // Do not re-introduce outputs previously pruned as dust; the
                            // value they would contribute is (approximately) consumed by
                            // their own fee cost, so their absence does not meaningfully
                            // reduce the gathered value.
                            .filter(|utxo| !transparent_dust.contains(utxo.outpoint()))
                            .map(|utxo| utxo.redact_account_data())
                            .collect::<Vec<_>>();
                        transparent_inputs.retain(|input| {
                            matches!(input.recipient(), TransparentReceiver::PqP2sh(_))
                        });
                        transparent_inputs.extend(legacy_inputs);
                        amount_at_transparent_gather = required;
                        transparent_inputs_changed = true;
                    }
                }
                Err(other) => return Err(InputSelectorError::Change(other)),
            }

            // Candidate notes are selected from the pools of `pool_preference` — the
            // same order the pool-usage trimming at the top of the loop applies — so
            // the notes offered for spending and the notes actually spent are governed
            // by one policy: pool crossing is minimized, and a payment to an Orchard
            // receiver draws on the pool its output is constructed in (the Ironwood
            // pool once NU6.3 is active).
            // Input selection honors the caller's `SpendPolicy::locked_input_policy`: by default
            // (`Exclude`) a locked output is never drawn upon, since it belongs to another
            // in-flight proposal and spending it would recreate the conflict that locking exists
            // to prevent; the `PreferUnlocked`/`PreferLocked` overrides let a caller draw through
            // a lock it recognizes (e.g. its own pool-migration PCZTs).
            //
            // Under `NoteSelection::PreferSingle`, the single oldest note covering the required
            // amount alone is tried first; when no pool holds one, selection falls back to
            // ordinary accumulation, which still funds the payment but cannot produce the
            // single-input shape the caller preferred.
            //
            // Within each ZIP 218 selection scope, start with the counts implied by only the
            // requested payments. Balance the new selection to determine its actual change and
            // padding. When the notes in one scope cannot pay, try the next scope. The last scope
            // keeps its most valuable selection for the post-quantum gather below.
            shielded_inputs = match &mut limited {
                Some(limited) => {
                    let branch_id = consensus::BranchId::for_height(params, target_height.into());
                    let action_limits_apply =
                        zip218::action_limits_apply(params, target_height.into());
                    let excluded = exclude.iter().cloned().collect::<BTreeSet<_>>();
                    let transparent_value = available_value(Zatoshis::ZERO, &transparent_inputs)?;
                    loop {
                        // The transparent inputs pay part of the required amount.
                        let target =
                            (amount_required - transparent_value).unwrap_or(Zatoshis::ZERO);
                        let (pools, preferred_tier_only) = match limited.scopes.get(limited.scope) {
                            Some(current) => (&current.pools[..], current.preferred_tier_only),
                            None => (&[][..], false),
                        };
                        let change_outputs = limited.change_outputs.unwrap_or_default();
                        // Start with a lower bound: a canonical crossing may omit the default
                        // Ironwood floor. For a retry with change, model the ordinary padding,
                        // never the dummy outputs recorded for the rejected spends.
                        let ironwood_padding = if limited.change_outputs.is_some() {
                            BundlePadding::DEFAULT
                        } else {
                            BundlePadding::UNPADDED
                        };
                        let transparent_output_count = transparent_outputs.len()
                            + ephemeral_outputs.max(limited.transparent_change_outputs);
                        let fits = |spends: &PoolCounts| {
                            let spend_count = |pool| spends[pool_index(pool)];
                            let output_count = |pool| {
                                let index = pool_index(pool);
                                limited.payment_outputs[index] + change_outputs[index]
                            };
                            let within_action_limits = if action_limits_apply {
                                Step::<DbT::NoteRef>::shielded_counts_for_shape(
                                    branch_id,
                                    spend_count,
                                    output_count,
                                    BundlePadding::DEFAULT,
                                    ironwood_padding,
                                )
                                .map(|counts| counts.check_transaction_limits().is_ok())
                            } else {
                                Ok(true)
                            };
                            let within_size = TransactionSizeEstimate::for_shape(
                                tx_version,
                                &transparent_inputs,
                                transparent_output_count,
                                spend_count,
                                output_count,
                            )
                            .remaining_bytes(tx_version, max_transaction_size)
                            .is_ok();
                            within_action_limits
                                .map(|within_action_limits| within_action_limits && within_size)
                                .map_err(InputSelectorError::Proposal)
                        };
                        let (selection, reached) = select_within_action_limits(
                            &limited.candidates,
                            |id| {
                                excluded.contains(id)
                                    || (preferred_tier_only
                                        && limited.outside_preferred_tier.contains(id))
                            },
                            pools,
                            if preferred_tier_only
                                || !spend_policy.locked_input_policy().admits_locked()
                            {
                                None
                            } else {
                                Some(&limited.outside_preferred_tier)
                            },
                            target,
                            ReplacementSearch::AtActionLimit,
                            fits,
                        )?;
                        if reached || limited.scope + 1 >= limited.scopes.len() {
                            break selection;
                        }
                        limited.advance_scope();
                        amount_required = Zatoshis::ZERO;
                        limit_newly_applied = true;
                    }
                }
                None => {
                    let single_note = match spend_policy.note_selection() {
                        NoteSelection::PreferSingle => Some(
                            wallet_db
                                .select_single_spendable_note(
                                    account,
                                    amount_required,
                                    &pool_preference,
                                    target_height,
                                    confirmations_policy,
                                    &exclude,
                                    LockFilter::Policy(spend_policy.locked_input_policy()),
                                )
                                .map_err(InputSelectorError::DataSource)?,
                        )
                        .filter(|notes| !notes.is_empty()),
                        NoteSelection::Accumulate => None,
                    };
                    let selection = match single_note {
                        Some(single) => single,
                        None => wallet_db
                            .select_spendable_notes(
                                account,
                                TargetValue::AtLeast(amount_required),
                                &pool_preference,
                                target_height,
                                confirmations_policy,
                                &exclude,
                                LockFilter::Policy(spend_policy.locked_input_policy()),
                            )
                            .map_err(InputSelectorError::DataSource)?,
                    };
                    // The loop rests on the data source selecting from the pools asked for and
                    // withholding excluded notes: a note outside those pools is never balanced
                    // yet counts below, and a note named as dust and returned again would be
                    // named again.
                    check_selection(&selection, &pool_preference, &exclude)?;
                    selection
                }
            };

            // Loop again only when selection progressed, a given shielded note was excluded,
            // the transparent input set changed this iteration, or a ZIP 218 limit newly
            // applied or selection moved to its next scope. Selection progresses when it offers
            // more value than the balance above was computed over.
            let new_available = shielded_inputs.total_value()?;
            if new_available <= balance_input_value
                && !transparent_inputs_changed
                && !shielded_dust_excluded
                && !limit_newly_applied
            {
                // An over-limit selection can stall in balancing before it produces a proposal,
                // for example if the last spend pays for itself but leaves dust change. Retry
                // from the capped scopes before treating that shortfall as insufficient funds.
                let height = target_height.into();
                if limited.is_none() {
                    let spends = |pool| match pool {
                        ShieldedPool::Sapling => sapling_inputs.len(),
                        #[cfg(feature = "orchard")]
                        ShieldedPool::Orchard => orchard_inputs.len(),
                        #[cfg(feature = "orchard")]
                        ShieldedPool::Ironwood => ironwood_inputs.len(),
                        #[cfg(not(feature = "orchard"))]
                        ShieldedPool::Orchard | ShieldedPool::Ironwood => 0,
                    };
                    let outputs = |pool| payment_outputs[pool_index(pool)];
                    let limit_exceeded = if zip218::action_limits_apply(params, height) {
                        let branch_id = consensus::BranchId::for_height(params, height);
                        Step::<DbT::NoteRef>::shielded_counts_for_shape(
                            branch_id,
                            spends,
                            outputs,
                            BundlePadding::DEFAULT,
                            BundlePadding::UNPADDED,
                        )
                        .map_err(InputSelectorError::Proposal)?
                        .check_transaction_limits()
                        .err()
                        .map(ProposalError::ShieldedActionLimitExceeded)
                    } else {
                        None
                    };
                    let transparent_output_count = transparent_outputs.len() + ephemeral_outputs;
                    let exceeded = limit_exceeded.or_else(|| {
                        TransactionSizeEstimate::for_shape(
                            tx_version,
                            &transparent_inputs,
                            transparent_output_count,
                            spends,
                            outputs,
                        )
                        .remaining_bytes(tx_version, max_transaction_size)
                        .err()
                    });
                    if let Some(exceeded) = exceeded {
                        limited = Some(start_limited_selection(exceeded, &exclude)?);
                        amount_required = Zatoshis::ZERO;
                        shielded_inputs = ReceivedNotes::empty();
                        continue;
                    }
                }
                #[cfg(feature = "transparent-inputs")]
                if let Some((policy, receivers)) = &pq_source {
                    let legacy_inputs = transparent_inputs.iter().filter(|input| {
                        matches!(input.recipient(), TransparentReceiver::Legacy(_))
                    });
                    let legacy_bytes = legacy_inputs.clone().fold(0usize, |total, input| {
                        let size = estimated_transparent_input_bytes(input, TxVersion::V7);
                        total.saturating_add(size)
                    });
                    let budget = transparent_input_bytes(
                        self.shielding_block_space_percent,
                        max_transaction_size,
                    )
                    .saturating_sub(legacy_bytes);
                    let covered = legacy_inputs
                        .map(WalletTransparentOutput::value)
                        .chain([balance_input_value])
                        .sum::<Option<_>>()
                        .ok_or(BalanceError::Overflow)?;
                    let shortfall = (amount_required - covered).unwrap_or(Zatoshis::ZERO);
                    let bound = (shortfall, budget, transparent_dust.len());
                    if pq_gather != Some(bound) && budget > 0 && shortfall.is_positive() {
                        pq_gather = Some(bound);
                        let pq_inputs = wallet_db
                            .select_spendable_pq_outputs(
                                account,
                                target_height,
                                confirmations_policy,
                                CoinbaseFilter::from(policy.coinbase()),
                                receivers.named(),
                                &transparent_dust,
                                TargetValue::AtLeast(shortfall),
                                budget,
                                LockFilter::Policy(spend_policy.locked_input_policy()),
                            )
                            .map_err(InputSelectorError::DataSource)?
                            .into_iter()
                            .map(WalletTransparentOutput::redact_account_data)
                            .collect::<Vec<_>>();
                        if !pq_inputs.is_empty() {
                            transparent_inputs.retain(|input| {
                                matches!(input.recipient(), TransparentReceiver::Legacy(_))
                            });
                            transparent_inputs.extend(pq_inputs);
                            // The new inputs can move change to another pool, invalidating the
                            // action-count shape cached for the previous transparent input set.
                            if let Some(limited) = &mut limited {
                                limited.change_outputs = None;
                            }
                            continue;
                        }
                    }
                }
                // Funds that one transaction cannot spend within the limits need several
                // transactions, unless even every candidate note cannot pay.
                let error = match &limited {
                    Some(limited) => {
                        let candidate_value = limited.candidates.total_value()?;
                        let available = available_value(candidate_value, &transparent_inputs)?;
                        if available < amount_required {
                            InputSelectorError::InsufficientFunds {
                                required: amount_required,
                                available,
                            }
                        } else {
                            InputSelectorError::Proposal(limited.exceeded.clone())
                        }
                    }
                    None => InputSelectorError::InsufficientFunds {
                        required: amount_required,
                        available: available_value(balance_input_value, &transparent_inputs)?,
                    },
                };
                return Err(error);
            }
        }
    }
}

/// Returns the value input selection reports as available: the shielded value a balance was
/// computed over plus the transparent inputs it was given.
fn available_value<AccountId>(
    shielded: Zatoshis,
    transparent_inputs: &[WalletTransparentOutput<AccountId>],
) -> Result<Zatoshis, BalanceError> {
    let transparent = transparent_inputs
        .iter()
        .map(|input| input.value())
        .sum::<Option<Zatoshis>>()
        .ok_or(BalanceError::Overflow)?;
    (shielded + transparent).ok_or(BalanceError::Overflow)
}

/// Checks a selection against the contract of [`InputSource`]: it holds no note from a pool
/// outside `sources` and no note in `exclude`.
fn check_selection<NoteRef: PartialEq>(
    notes: &ReceivedNotes<NoteRef>,
    sources: &[ShieldedPool],
    exclude: &[NoteRef],
) -> Result<(), GreedyInputSelectorError> {
    fn check_pool<NoteRef: PartialEq, NoteT>(
        notes: &[ReceivedNote<NoteRef, NoteT>],
        pool: ShieldedPool,
        sources: &[ShieldedPool],
        exclude: &[NoteRef],
    ) -> Result<(), GreedyInputSelectorError> {
        if !notes.is_empty() && !sources.contains(&pool) {
            return Err(GreedyInputSelectorError::UnrequestedPoolSelected);
        }
        if notes
            .iter()
            .any(|note| exclude.contains(note.internal_note_id()))
        {
            return Err(GreedyInputSelectorError::ExcludedNoteSelected);
        }
        Ok(())
    }
    check_pool(notes.sapling(), ShieldedPool::Sapling, sources, exclude)?;
    #[cfg(feature = "orchard")]
    {
        check_pool(notes.orchard(), ShieldedPool::Orchard, sources, exclude)?;
        check_pool(notes.ironwood(), ShieldedPool::Ironwood, sources, exclude)?;
    }
    Ok(())
}

/// A set of notes that a selection within the [ZIP 218] shielded action limits draws upon: the
/// notes of some pools, from one lock tier or from both.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
#[derive(Clone, Debug, PartialEq, Eq)]
struct SelectionScope {
    /// The pools to select from, in the order of preference.
    pools: Vec<ShieldedPool>,
    /// Whether the selection draws only on the lock tier that the locked-input policy prefers.
    preferred_tier_only: bool,
}

/// Returns the scopes that a selection within the ZIP 218 limits tries, in order.
///
/// The selection tries single pools, then pairs, then all pools, in preference order. If
/// `tiered`, it tries these scopes first in the preferred lock tier, then in both tiers.
fn selection_scopes(pool_preference: &[ShieldedPool], tiered: bool) -> Vec<SelectionScope> {
    let scopes_of_tier = |preferred_tier_only| {
        let mut scopes = pool_preference
            .iter()
            .map(|pool| SelectionScope {
                pools: vec![*pool],
                preferred_tier_only,
            })
            .collect::<Vec<_>>();
        if pool_preference.len() > 2 {
            for (index, first) in pool_preference.iter().enumerate() {
                for second in &pool_preference[index + 1..] {
                    scopes.push(SelectionScope {
                        pools: vec![*first, *second],
                        preferred_tier_only,
                    });
                }
            }
        }
        if pool_preference.len() > 1 {
            scopes.push(SelectionScope {
                pools: pool_preference.to_vec(),
                preferred_tier_only,
            });
        }
        scopes
    };
    let mut scopes = if tiered { scopes_of_tier(true) } else { vec![] };
    scopes.extend(scopes_of_tier(false));
    scopes
}

/// The state of a note selection after a balanced selection broke a [ZIP 218] shielded action
/// limit.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
struct LimitedSelection<NoteRef> {
    payment_outputs: PoolCounts,
    /// The change shape to try if the scope's first balanced selection exceeded a limit.
    change_outputs: Option<PoolCounts>,
    /// The transparent change outputs, ephemeral outputs included, of the scope's first
    /// balanced selection, once `change_outputs` is set.
    transparent_change_outputs: usize,
    /// The error for the limit that the latest balanced selection exceeded: a ZIP 218 action
    /// limit ([`ProposalError::ShieldedActionLimitExceeded`]) or the transaction size bound
    /// ([`ProposalError::TransactionTooLarge`]).
    exceeded: ProposalError,
    /// Every spendable note of the pools that the selection may draw upon.
    candidates: ReceivedNotes<NoteRef>,
    /// The notes of `candidates` outside the lock tier that the locked-input policy prefers.
    /// The set is empty if the policy admits one tier only.
    outside_preferred_tier: BTreeSet<NoteRef>,
    /// The scopes that the selection tries, in order.
    scopes: Vec<SelectionScope>,
    /// The index in `scopes` of the scope that the selection draws upon.
    scope: usize,
}

impl<NoteRef> LimitedSelection<NoteRef> {
    fn advance_scope(&mut self) {
        self.scope += 1;
        self.change_outputs = None;
        self.transparent_change_outputs = 0;
    }
}

/// Returns the identifiers of `notes`, in every pool.
fn note_ids<NoteRef: Clone + Ord>(notes: &ReceivedNotes<NoteRef>) -> BTreeSet<NoteRef> {
    let ids = notes
        .sapling()
        .iter()
        .map(|note| note.internal_note_id().clone());
    #[cfg(feature = "orchard")]
    let ids = ids
        .chain(
            notes
                .orchard()
                .iter()
                .map(|note| note.internal_note_id().clone()),
        )
        .chain(
            notes
                .ironwood()
                .iter()
                .map(|note| note.internal_note_id().clone()),
        );
    ids.collect()
}

pub(super) const SHIELDED_POOLS: [ShieldedPool; 3] = [
    ShieldedPool::Sapling,
    ShieldedPool::Orchard,
    ShieldedPool::Ironwood,
];

/// The number of inputs or outputs in each pool, in [`SHIELDED_POOLS`] order.
pub(super) type PoolCounts = [usize; SHIELDED_POOLS.len()];

/// Returns the index of `pool` in [`SHIELDED_POOLS`].
pub(super) fn pool_index(pool: ShieldedPool) -> usize {
    match pool {
        ShieldedPool::Sapling => 0,
        ShieldedPool::Orchard => 1,
        ShieldedPool::Ironwood => 2,
    }
}

pub(super) enum ReplacementSearch {
    AtActionLimit,
    #[cfg(feature = "transparent-inputs")]
    MinimizeChange,
}

/// The maximum number of successive value-reducing swaps per candidate. This is a bounded
/// local search: exact selections that require a non-greedy sequence of swaps can be missed.
const MAX_REPLACEMENT_ROUNDS: usize = 8;

/// Selects spendable notes, most valuable first, that a transaction can spend within the
/// [ZIP 218] shielded action limits.
///
/// Preconditions: None.
///
/// Inputs:
/// - `candidates`: the spendable notes.
/// - `excluded`: returns whether a note is not to be selected.
/// - `pools`: the pools to select from.
/// - `outside_preferred_tier`: the notes outside the lock tier to minimize in a mixed-tier scope,
///   or `None` if selection is not scoped by lock tier.
/// - `target`: the value to select.
/// - `replacement_search`: when to look for a lower-change selection at the same spend count.
/// - `fits`: returns whether a transaction that spends the given number of notes from each pool
///   is within the limits. Its result depends only on those counts for this call.
///
/// Outputs:
/// - The selected eligible notes from `pools`, and whether they reach `target`. Each candidate
///   starts with value-ordered selection up to `target` or the action limits.
/// - The error of `fits`, or [`BalanceError::Overflow`] if the total value overflows.
///
/// In a single pool and a fixed lock scope without a separate outside-tier cap, the `k` most
/// valuable eligible notes maximize gross value for any admissible spend count `k`. With the
/// outputs (including change) and other inputs fixed, the [ZIP 317] fee is the same for every
/// selection of that size. The first greedy prefix to cover payment plus its own fee thus
/// uses the fewest spends to cover that amount. If that prefix leaves zero or non-dust change,
/// it also uses the fewest spends for that output shape under the dust condition.
///
/// A more valuable prefix can leave dust even when another selection pays exactly. The bounded
/// same-count replacement search is best effort and can miss exact payments. Across pools the
/// fee can also vary at a fixed spend count, so the single-pool guarantee does not apply.
///
/// A pool's first spend can add padding, with subsequent spends filling already paid slots.
/// In a mixed scope, also try reserving the first spend in each pool before allocating the
/// remaining budget by value. Scopes with fewer pools are tried separately.
///
/// Side effects: None, except the calls of `fits`.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
/// [ZIP 317]: https://zips.z.cash/zip-0317
pub(super) fn select_within_action_limits<NoteRef, E>(
    candidates: &ReceivedNotes<NoteRef>,
    excluded: impl Fn(&NoteRef) -> bool,
    pools: &[ShieldedPool],
    outside_preferred_tier: Option<&BTreeSet<NoteRef>>,
    target: Zatoshis,
    replacement_search: ReplacementSearch,
    mut fits: impl FnMut(&PoolCounts) -> Result<bool, E>,
) -> Result<(ReceivedNotes<NoteRef>, bool), E>
where
    NoteRef: Clone + Ord,
    E: From<BalanceError>,
{
    // Each entry is a note: its value, its pool, its index in the notes of that pool, and whether
    // it is outside the preferred lock tier.
    let mut entries: Vec<(Zatoshis, ShieldedPool, usize, bool)> = vec![];
    for pool in pools {
        let notes: Vec<(&NoteRef, Zatoshis)> = match pool {
            ShieldedPool::Sapling => candidates
                .sapling()
                .iter()
                .map(|note| Ok((note.internal_note_id(), note.note_value()?)))
                .collect::<Result<_, BalanceError>>()?,
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard => candidates
                .orchard()
                .iter()
                .map(|note| Ok((note.internal_note_id(), note.note_value()?)))
                .collect::<Result<_, BalanceError>>()?,
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood => candidates
                .ironwood()
                .iter()
                .map(|note| Ok((note.internal_note_id(), note.note_value()?)))
                .collect::<Result<_, BalanceError>>()?,
            #[cfg(not(feature = "orchard"))]
            ShieldedPool::Orchard | ShieldedPool::Ironwood => vec![],
        };
        for (index, (note_ref, value)) in notes.into_iter().enumerate() {
            if !excluded(note_ref) {
                let outside_preferred =
                    outside_preferred_tier.is_some_and(|outside| outside.contains(note_ref));
                entries.push((value, *pool, index, outside_preferred));
            }
        }
    }
    // A stable sort keeps the order of `pools` among notes of equal value.
    entries.sort_by_key(|entry| Reverse(entry.0));

    let mut choose = |reserved: PoolCounts, outside_limit: Option<usize>| -> Result<_, E> {
        let mut spends = PoolCounts::default();
        let mut rejected_pools = [false; SHIELDED_POOLS.len()];
        let mut chosen = vec![];
        let mut outside_count = 0usize;
        let mut total = Zatoshis::ZERO;
        for &(value, pool, index, outside_preferred) in &entries {
            if total >= target {
                break;
            }
            let pool_idx = pool_index(pool);
            if rejected_pools[pool_idx]
                || (outside_preferred && outside_limit == Some(outside_count))
            {
                continue;
            }
            let mut with_note = spends;
            with_note[pool_idx] += 1;
            let budgeted = std::array::from_fn(|i| with_note[i].max(reserved[i]));
            if fits(&budgeted)? {
                spends = with_note;
                rejected_pools.fill(false);
                chosen.push((value, pool, index, outside_preferred));
                outside_count += usize::from(outside_preferred);
                total = (total + value).ok_or(BalanceError::Overflow)?;
            } else {
                // Until the spend counts change, another note in this pool has the same shape.
                rejected_pools[pool_idx] = true;
            }
        }

        // When no further note fits, try reducing change without raising the fee-only target to
        // the dust floor. PQ transfers can also benefit from eliminating a separate change bundle.
        if total > target {
            let selected_key = |pool, index| (pool_index(pool), index);
            let mut selected = chosen
                .iter()
                .map(|&(_, pool, index, _)| selected_key(pool, index))
                .collect::<BTreeSet<_>>();
            let mut at_cap = true;
            if matches!(replacement_search, ReplacementSearch::AtActionLimit) {
                for &(_, pool, index, outside_preferred) in &entries {
                    let pool_idx = pool_index(pool);
                    if rejected_pools[pool_idx]
                        || selected.contains(&selected_key(pool, index))
                        || (outside_preferred && outside_limit == Some(outside_count))
                    {
                        continue;
                    }
                    let mut with_note = spends;
                    with_note[pool_idx] += 1;
                    let budgeted = std::array::from_fn(|i| with_note[i].max(reserved[i]));
                    if fits(&budgeted)? {
                        at_cap = false;
                        break;
                    }
                    rejected_pools[pool_idx] = true;
                }
            }

            if !at_cap {
                return Ok((chosen, total));
            }
            for _ in 0..MAX_REPLACEMENT_ROUNDS {
                let mut best_swap = None;
                'swaps: for &(value, pool, index, outside_preferred) in &entries {
                    if selected.contains(&selected_key(pool, index)) {
                        continue;
                    }
                    for (position, &(old_value, old_pool, _, old_outside)) in
                        chosen.iter().enumerate()
                    {
                        if value >= old_value
                            || (outside_preferred
                                && !old_outside
                                && outside_limit == Some(outside_count))
                        {
                            continue;
                        }
                        let Some(new_total) =
                            (total - old_value).and_then(|remaining| remaining + value)
                        else {
                            continue;
                        };
                        if new_total < target {
                            continue;
                        }
                        if let Some((_, _, best_total, _)) = &best_swap
                            && new_total >= *best_total
                        {
                            continue;
                        }
                        let mut with_swap = spends;
                        with_swap[pool_index(old_pool)] -= 1;
                        with_swap[pool_index(pool)] += 1;
                        let budgeted = std::array::from_fn(|i| with_swap[i].max(reserved[i]));
                        if fits(&budgeted)? {
                            best_swap = Some((
                                position,
                                (value, pool, index, outside_preferred),
                                new_total,
                                with_swap,
                            ));
                            if new_total == target {
                                break 'swaps;
                            }
                        }
                    }
                }
                let Some((position, entry, new_total, new_spends)) = best_swap else {
                    break;
                };
                let (_, old_pool, old_index, old_outside) = chosen[position];
                selected.remove(&selected_key(old_pool, old_index));
                selected.insert(selected_key(entry.1, entry.2));
                outside_count = outside_count - usize::from(old_outside) + usize::from(entry.3);
                chosen[position] = entry;
                spends = new_spends;
                total = new_total;
                if total == target {
                    break;
                }
            }
        }

        Ok((chosen, total))
    };

    let mut reserved = PoolCounts::default();
    if pools.len() > 1 {
        for &(_, pool, _, _) in &entries {
            reserved[pool_index(pool)] = 1;
        }
    }
    let mut choose_candidate = |outside_limit| -> Result<_, E> {
        let (mut chosen, mut total) = choose(PoolCounts::default(), outside_limit)?;
        if pools.len() > 1 {
            let (alternative, alternative_total) = choose(reserved, outside_limit)?;
            // A lower-gross candidate can cost less in fees. Balance it rather than rejecting it
            // on gross value alone; if neither reaches the target, retain the larger one.
            if alternative_total >= target || alternative_total > total {
                chosen = alternative;
                total = alternative_total;
            }
        }
        Ok((chosen, total))
    };

    // In a mixed lock-tier scope, use fewer notes outside the preferred tier when they can reach
    // the target before falling back to value-first selection across both tiers.
    // The number of caps is bounded by the spend count of the unrestricted candidate. A failed
    // cap only scans entries: swaps start above the target and cannot take a candidate below it.
    // Thus only the unrestricted attempt and the first successful cap can search for swaps,
    // each in at most two reservation modes.
    let fallback = choose_candidate(None)?;
    let mut choice = fallback;
    if outside_preferred_tier.is_some() && choice.1 >= target {
        let outside_count = choice
            .0
            .iter()
            .filter(|(_, _, _, outside)| *outside)
            .count();
        for outside_limit in 1..outside_count {
            let candidate = choose_candidate(Some(outside_limit))?;
            if candidate.1 >= target {
                choice = candidate;
                break;
            }
        }
    }
    let (chosen, total) = choice;

    let notes_of = |pool| {
        chosen
            .iter()
            .filter(move |(_, chosen_pool, _, _)| *chosen_pool == pool)
            .map(|(_, _, index, _)| *index)
    };
    let notes = ReceivedNotes::new(
        notes_of(ShieldedPool::Sapling)
            .map(|index| candidates.sapling()[index].clone())
            .collect(),
        #[cfg(feature = "orchard")]
        notes_of(ShieldedPool::Orchard)
            .map(|index| candidates.orchard()[index].clone())
            .collect(),
        #[cfg(feature = "orchard")]
        notes_of(ShieldedPool::Ironwood)
            .map(|index| candidates.ironwood()[index].clone())
            .collect(),
    );
    Ok((notes, total >= target))
}

/// Returns the shielded pools from which the greedy input selector may spend at the
/// given target height, in preference order.
///
/// The pool family matching the payment's outputs comes first, so that single-pool
/// coverage avoids unnecessary pool crossings: for an Orchard-family payment this is
/// Ironwood (when active) and then Orchard — an Orchard-receiver payment is delivered
/// via the Ironwood bundle once Ironwood is active — and for other payments it is
/// Sapling. The legacy Orchard pool comes last otherwise, so that it is drawn upon
/// only when the more current pools cannot cover the required amount.
#[cfg(feature = "orchard")]
fn selectable_pool_preference<ParamsT: consensus::Parameters>(
    params: &ParamsT,
    target_height: TargetHeight,
    sapling_supported: bool,
    orchard_supported: bool,
    prefer_orchard_family: bool,
) -> Vec<ShieldedPool> {
    let ironwood_selectable = orchard_supported && ironwood_active_at(params, target_height);
    let mut preference = Vec::with_capacity(3);
    if prefer_orchard_family {
        if ironwood_selectable {
            preference.push(ShieldedPool::Ironwood);
        }
        if orchard_supported {
            preference.push(ShieldedPool::Orchard);
        }
        if sapling_supported {
            preference.push(ShieldedPool::Sapling);
        }
    } else {
        if sapling_supported {
            preference.push(ShieldedPool::Sapling);
        }
        if ironwood_selectable {
            preference.push(ShieldedPool::Ironwood);
        }
        if orchard_supported {
            preference.push(ShieldedPool::Orchard);
        }
    }
    preference
}

/// Returns the Orchard bundle version whose action-count policy applies to
/// transactions constructed for the given target height.
#[cfg(feature = "orchard")]
pub(super) fn orchard_bundle_version_for_height<
    ParamsT: consensus::Parameters,
    H: Into<BlockHeight>,
>(
    params: &ParamsT,
    target_height: H,
) -> ::orchard::bundle::BundleVersion {
    zcash_primitives::transaction::components::orchard::bundle_version_for_branch(
        consensus::BranchId::for_height(params, target_height.into()),
        ::orchard::ValuePool::Orchard,
    )
    // Orchard did not exist prior to NU5, so no Orchard bundle (and no Orchard
    // action) can be produced for a pre-NU5 target height; every bundle version
    // yields the correct action count (zero) for an empty bundle.
    .unwrap_or(::orchard::bundle::BundleVersion::orchard_insecure_v1())
}

/// Returns the Ironwood bundle version whose action-count policy applies to
/// transactions constructed for the given target height.
#[cfg(feature = "orchard")]
pub(super) fn ironwood_bundle_version_for_height<
    ParamsT: consensus::Parameters,
    H: Into<BlockHeight>,
>(
    params: &ParamsT,
    target_height: H,
) -> ::orchard::bundle::BundleVersion {
    zcash_primitives::transaction::components::orchard::bundle_version_for_branch(
        consensus::BranchId::for_height(params, target_height.into()),
        ::orchard::ValuePool::Ironwood,
    )
    // The Ironwood pool did not exist prior to NU6.3, so no Ironwood bundle (and
    // no Ironwood action) can be produced for an earlier target height; every
    // bundle version yields the correct action count (zero) for an empty bundle.
    .unwrap_or(::orchard::bundle::BundleVersion::ironwood_v3())
}

/// Padded shielded bundle counts used by the standard transaction builder and fee rule.
pub(super) struct ShieldedFeeCounts {
    pub(super) sapling_outputs: usize,
    pub(super) orchard_actions: usize,
    pub(super) ironwood_actions: usize,
}

pub(super) fn shielded_fee_counts<NoteRef>(
    params: &impl consensus::Parameters,
    target_height: TargetHeight,
    inputs: &ReceivedNotes<NoteRef>,
    sapling_outputs: usize,
    orchard_outputs: usize,
    ironwood_outputs: usize,
) -> Result<ShieldedFeeCounts, &'static str> {
    let sapling_outputs = ::sapling::builder::BundleType::DEFAULT
        .num_outputs(inputs.sapling().len(), sapling_outputs)?;
    #[cfg(feature = "orchard")]
    let orchard_actions = orchard_fees::transactional_action_count(
        ::orchard::builder::BundleType::DEFAULT,
        orchard_bundle_version_for_height(params, target_height),
        inputs.orchard().len(),
        orchard_outputs,
    )?;
    #[cfg(feature = "orchard")]
    let ironwood_actions = orchard_fees::transactional_action_count(
        ::orchard::builder::BundleType::DEFAULT,
        ironwood_bundle_version_for_height(params, target_height),
        inputs.ironwood().len(),
        ironwood_outputs,
    )?;
    #[cfg(not(feature = "orchard"))]
    let (orchard_actions, ironwood_actions) = {
        let _ = (params, target_height, orchard_outputs, ironwood_outputs);
        (0, 0)
    };
    Ok(ShieldedFeeCounts {
        sapling_outputs,
        orchard_actions,
        ironwood_actions,
    })
}

/// Returns the positive amount left after fees, or the minimum input value needed to pay it.
pub(super) fn positive_payment_after_fee(
    available: Zatoshis,
    fee: Zatoshis,
) -> Result<Zatoshis, Zatoshis> {
    (available - fee)
        .filter(|amount| *amount > Zatoshis::ZERO)
        .ok_or_else(|| {
            (fee + Zatoshis::const_from_u64(1)).unwrap_or(Zatoshis::const_from_u64(MAX_MONEY))
        })
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub(crate) fn propose_send_max<ParamsT, InputSourceT, FeeRuleT>(
    params: &ParamsT,
    wallet_db: &InputSourceT,
    fee_rule: &FeeRuleT,
    source_account: InputSourceT::AccountId,
    spend_pools: &[ShieldedPool],
    target_height: TargetHeight,
    anchor_height: BlockHeight,
    mode: MaxSpendMode,
    confirmations_policy: ConfirmationsPolicy,
    recipient: ZcashAddress,
    payment_receiver: PaymentReceiver,
    memo: Option<MemoBytes>,
    locked_input_policy: &LockedInputPolicy,
    #[cfg(feature = "transparent-inputs")] transparent: Option<TransparentSweepSource<'_>>,
) -> Result<
    Proposal<FeeRuleT, InputSourceT::NoteRef>,
    InputSelectorError<
        InputSourceT::Error,
        GreedyInputSelectorError,
        FeeRuleT::Error,
        InputSourceT::NoteRef,
    >,
>
where
    ParamsT: consensus::Parameters,
    InputSourceT: InputSource,
    FeeRuleT: FeeRule + Clone,
{
    // Input selection honors the caller's `locked_input_policy`: by default (`Exclude`) a
    // locked output is never drawn upon, since it belongs to another in-flight proposal and
    // spending it would recreate the conflict that locking exists to prevent; the
    // `PreferUnlocked`/`PreferLocked` overrides let a caller draw through a lock it recognizes
    // (e.g. its own pool-migration PCZTs).
    let spendable_notes = wallet_db
        .select_spendable_notes(
            source_account,
            TargetValue::AllFunds(mode),
            spend_pools,
            target_height,
            confirmations_policy,
            &[],
            LockFilter::Policy(locked_input_policy),
        )
        .map_err(InputSelectorError::DataSource)?;

    let mut payment_pools = BTreeMap::new();

    let delivery = {
        let recipient_address: Address = recipient
            .clone()
            .convert_if_network(params.network_type())?;
        SendMaxDelivery::of(params, target_height, &recipient_address, payment_receiver)?
    };
    let pays_pq_receiver = delivery.pays_pq_receiver();
    if let Some(pool) = delivery.payment_pool() {
        payment_pools.insert(0, pool);
    }

    let ShieldedFeeCounts {
        sapling_outputs: sapling_output_count,
        orchard_actions: orchard_action_count,
        ironwood_actions: ironwood_action_count,
    } = {
        let sapling_payments = delivery.payment_count_in_pool(ShieldedPool::Sapling);
        let orchard_payments = delivery.payment_count_in_pool(ShieldedPool::Orchard);
        let ironwood_payments = delivery.payment_count_in_pool(ShieldedPool::Ironwood);
        shielded_fee_counts(
            params,
            target_height,
            &spendable_notes,
            sapling_payments,
            orchard_payments,
            ironwood_payments,
        )
        .map_err(|e| InputSelectorError::Change(ChangeError::BundleError(e)))?
    };

    let sapling_bundle_required = !spendable_notes.sapling().is_empty() || sapling_output_count > 0;
    #[cfg(feature = "orchard")]
    let orchard_bundle_required = orchard_action_count > 0;
    #[cfg(feature = "orchard")]
    let ironwood_bundle_required = ironwood_action_count > 0;

    // The size of the transparent output of the first transaction: the payment itself, or for a
    // TEX recipient, the ephemeral output that the second transaction spends.
    let tr0_transparent_output = match delivery {
        SendMaxDelivery::Shielded(_) => None,
        SendMaxDelivery::LegacyTransparent => Some(P2PKH_STANDARD_OUTPUT_SIZE),
        SendMaxDelivery::PqP2sh => Some(pq::OUTPUT_BYTES),
        // Paying a TEX recipient requires a second, purely transparent transaction that
        // spends an ephemeral output of the first; constructing that ZIP 320 pair is
        // only supported when the `transparent-inputs` feature is enabled.
        #[cfg(not(feature = "transparent-inputs"))]
        SendMaxDelivery::ViaEphemeral => {
            return Err(InputSelectorError::Selection(
                GreedyInputSelectorError::UnsupportedTexAddress,
            ));
        }
        #[cfg(feature = "transparent-inputs")]
        SendMaxDelivery::ViaEphemeral => Some(P2PKH_STANDARD_OUTPUT_SIZE),
    };

    // The transparent outputs to spend, and the version that spending them requires. They are
    // selected for version 7 when the payment requires it, so that a legacy output is judged at
    // the size it has in the transaction that spends it.
    #[cfg(feature = "transparent-inputs")]
    let ShieldingInputs {
        inputs: transparent_inputs,
        required_version: inputs_version,
    } = match transparent {
        None => ShieldingInputs {
            inputs: vec![],
            required_version: None,
        },
        Some(source) => {
            let selection = {
                let outputs_version = OutputsVersion::of_payment(pays_pq_receiver);
                let room_beside_notes = {
                    // The transaction without its transparent inputs: the notes, the payment, and
                    // for a TEX recipient the ephemeral output.
                    let shape = {
                        let version = TxVersion::V7;
                        let transparent_inputs: [WalletTransparentOutput<()>; 0] = [];
                        let transparent_outputs = usize::from(tr0_transparent_output.is_some());
                        let spends = |pool| spendable_notes.count_in_pool(pool);
                        let shielded_outputs = |pool| delivery.payment_count_in_pool(pool);
                        TransactionSizeEstimate::for_shape(
                            version,
                            &transparent_inputs,
                            transparent_outputs,
                            spends,
                            shielded_outputs,
                        )
                    };
                    let suggested_version =
                        TxVersion::suggested_for_height(params, BlockHeight::from(target_height));
                    [TxVersion::V7, suggested_version]
                        .into_iter()
                        .map(|version| shape.remaining_bytes(version, source.max_transaction_size))
                        .try_fold(usize::MAX, |room, remaining| remaining.map(|r| room.min(r)))
                        .map_err(InputSelectorError::Proposal)?
                };
                source.select(
                    wallet_db,
                    params,
                    target_height,
                    confirmations_policy,
                    locked_input_policy,
                    outputs_version,
                    Some(room_beside_notes),
                )?
            };
            let has_shielded_inputs = !spendable_notes.is_empty();
            check_ephemeral_input_linkability(&selection.inputs, has_shielded_inputs)
                .map_err(InputSelectorError::Proposal)?;
            selection
        }
    };
    #[cfg(not(feature = "transparent-inputs"))]
    let (transparent_inputs, inputs_version) =
        (Vec::<WalletTransparentOutput<()>>::new(), None::<TxVersion>);

    let sapling_total = spendable_notes
        .sapling_value()
        .map_err(|e| InputSelectorError::Selection(GreedyInputSelectorError::Balance(e)))?;
    let input_total = {
        let shielded_total = spendable_notes
            .total_value()
            .map_err(|e| InputSelectorError::Selection(GreedyInputSelectorError::Balance(e)))?;
        transparent_inputs
            .iter()
            .map(WalletTransparentOutput::value)
            .try_fold(shielded_total, |total, value| total + value)
            .ok_or(InputSelectorError::Selection(
                GreedyInputSelectorError::Balance(BalanceError::Overflow),
            ))?
    };

    let height = BlockHeight::from(target_height);
    // The version that the proposal sets for all of its transactions: version 7 when a
    // post-quantum output is spent or a post-quantum receiver is paid, and otherwise none, so
    // that the transactions are built at the version suggested for the target height.
    let proposed_version = inputs_version.or(pays_pq_receiver.then_some(TxVersion::V7));
    #[cfg(feature = "transparent-inputs")]
    let tx_version =
        proposed_version.unwrap_or_else(|| TxVersion::suggested_for_height(params, height));
    let tr0_fee = {
        #[cfg(feature = "transparent-inputs")]
        let transparent_input_sizes = transparent_inputs
            .iter()
            .map(|input| transparent_fees::InputView::serialized_size(input, tx_version))
            .collect::<Vec<_>>();
        #[cfg(not(feature = "transparent-inputs"))]
        let transparent_input_sizes: [InputSize; 0] = [];

        fee_rule
            .fee_required(
                params,
                height,
                transparent_input_sizes,
                tr0_transparent_output,
                spendable_notes.sapling().len(),
                sapling_output_count,
                orchard_action_count,
                ironwood_action_count,
            )
            .map_err(|fee_error| {
                InputSelectorError::Change(ChangeError::StrategyError(fee_error))
            })?
    };
    // The second transaction of a TEX payment spends the ephemeral output, in a transaction of
    // the version that the proposal sets for all of its transactions.
    #[cfg(feature = "transparent-inputs")]
    let tr1_fee = match delivery {
        SendMaxDelivery::ViaEphemeral => Some(
            fee_rule
                .fee_required(
                    params,
                    height,
                    [InputSize::Legacy(
                        transparent_fees::standard_p2pkh_input_size(tx_version),
                    )],
                    [P2PKH_STANDARD_OUTPUT_SIZE],
                    0,
                    0,
                    0,
                    0,
                )
                .map_err(|fee_error| {
                    InputSelectorError::Change(ChangeError::StrategyError(fee_error))
                })?,
        ),
        SendMaxDelivery::Shielded(_)
        | SendMaxDelivery::LegacyTransparent
        | SendMaxDelivery::PqP2sh => None,
    };
    #[cfg(not(feature = "transparent-inputs"))]
    let tr1_fee: Option<Zatoshis> = None;

    // the total fee required for the all the involved transactions. For the case
    // of TEX it means the fee requied to send the max value to the ephemeral
    // address + the fee to send the value in that ephemeral change address to
    // the TEX address. The sum can only exceed the maximum monetary amount for a
    // fee rule that produces fees outside that amount's intended bounds.
    let total_fee_required = tr1_fee
        .iter()
        .try_fold(tr0_fee, |sum, fee| sum + *fee)
        .ok_or(InputSelectorError::Selection(
            GreedyInputSelectorError::Balance(BalanceError::Overflow),
        ))?;

    // the total amount involved in the "send max" operation. This is the total
    // spendable value present in the wallet minus the fees required to perform
    // the send max operation. The proposal must deliver a nonzero amount to the
    // recipient: a send-max operation on a wallet whose entire balance would be
    // consumed by fees is reported as insufficient funds rather than proposed as
    // a fee-only transaction.
    let total_to_recipient =
        positive_payment_after_fee(input_total, total_fee_required).map_err(|required| {
            InputSelectorError::InsufficientFunds {
                available: input_total,
                required,
            }
        })?;

    // From NU8 no transaction may add value to the Sapling pool, so a payment to a Sapling
    // receiver can be worth no more than the Sapling notes that the transaction spends.
    if delivery == SendMaxDelivery::Shielded(ShieldedPool::Sapling)
        && total_to_recipient > sapling_total
        && params.is_nu_active(consensus::NetworkUpgrade::Nu8, height)
    {
        return Err(InputSelectorError::Proposal(
            ProposalError::ShieldingPoolUnavailable(ShieldedPool::Sapling),
        ));
    }

    // Sending the maximum has no change strategy, and so no dust policy to relax this rule.
    if pays_pq_receiver {
        check_pq_payment_dust(0, total_to_recipient)?;
    }

    // when the recipient of the send max operation is a TEX address this is the
    // amount that will be needed to send the max available amount accounting the
    // fees needed to propose a transaction involving one transparent input and
    // one transparent output (the TEX address recipient.)
    #[cfg(feature = "transparent-inputs")]
    let ephemeral_output_value =
        tr1_fee.map(|fee| (total_to_recipient + fee).expect("overflow already checked"));

    #[cfg(feature = "transparent-inputs")]
    let tr0_change = ephemeral_output_value
        .into_iter()
        .map(ChangeValue::ephemeral_transparent)
        .collect();
    #[cfg(not(feature = "transparent-inputs"))]
    let tr0_change = vec![];

    // The transaction produces no change, unless this is a transaction to a TEX address; in this
    // case, the first transaction produces a single ephemeral change output.
    let tr0_balance = TransactionBalance::new(tr0_change, tr0_fee)
        .expect("the sum of an single-element vector of fee values cannot overflow");

    let payment = zip321::Payment::new(
        recipient,
        Some(total_to_recipient),
        memo,
        None,
        None,
        vec![],
    )
    .map_err(|e| InputSelectorError::Proposal(ProposalError::Zip321(e.with_index(0))))?;

    let transaction_request =
        TransactionRequest::new(vec![payment.clone()]).map_err(|payment_error| {
            InputSelectorError::Proposal(ProposalError::Zip321(payment_error))
        })?;

    let shielded_inputs = NonEmpty::from_vec(spendable_notes.into_vec(&SimpleNoteRetention {
        sapling: sapling_bundle_required,
        #[cfg(feature = "orchard")]
        orchard: orchard_bundle_required,
        #[cfg(feature = "orchard")]
        ironwood: ironwood_bundle_required,
    }))
    .map(ShieldedInputs::from_parts);

    build_proposal(
        fee_rule,
        tr0_balance,
        target_height,
        anchor_height,
        confirmations_policy,
        shielded_inputs,
        transparent_inputs,
        transaction_request,
        payment_pools,
        #[cfg(feature = "orchard")]
        ironwood_active_at(params, target_height),
        #[cfg(feature = "transparent-inputs")]
        ephemeral_output_value
            .zip(tr1_fee)
            .map(|(ephemeral_output_value, tr1_fee)| EphemeralStepConfig {
                ephemeral_output_value,
                tr1_balance: TransactionBalance::new(vec![], tr1_fee)
                    .expect("the sum of an empty vector of fee values cannot overflow"),
                tr1_payments: vec![payment],
                tr1_payment_pools: BTreeMap::from_iter([(0, PoolType::Transparent)]),
            }),
    )
    .map(|proposal| proposal.with_proposed_version(proposed_version))
    .map_err(InputSelectorError::Proposal)
}

/// The receiver of a recipient address that a payment must use.
///
/// An address can hold several receivers, and the receiver decides the pool that the payment
/// goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentReceiver {
    /// The receiver that this crate prefers: the Orchard receiver, or else the Sapling receiver,
    /// or else the transparent one.
    Preferred,
    /// The Orchard receiver. The payment goes to the Ironwood pool once it is active, and to the
    /// Orchard pool before.
    Orchard,
    /// The Sapling receiver.
    Sapling,
    /// The P2PKH or P2SH receiver, which includes that of a [ZIP 320] TEX address.
    ///
    /// [ZIP 320]: https://zips.z.cash/zip-0320
    LegacyTransparent,
    /// The post-quantum P2SH receiver, which can be paid from NU8.
    PqP2sh,
}

/// The output that pays the recipient of a [`propose_send_max`] proposal.
///
/// A [`PaymentReceiver`] is a request of the caller. This is its resolution for one address and
/// target height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SendMaxDelivery {
    /// An output of the given shielded pool.
    Shielded(ShieldedPool),
    /// An output to a P2PKH or P2SH receiver.
    LegacyTransparent,
    /// An output to a post-quantum P2SH receiver, which requires a version 7 transaction.
    PqP2sh,
    /// An output of a second transaction to a [ZIP 320] TEX address, which spends an ephemeral
    /// transparent output of the first.
    ///
    /// [ZIP 320]: https://zips.z.cash/zip-0320
    ViaEphemeral,
}

impl SendMaxDelivery {
    /// Returns the delivery of a payment to the given `receiver` of `recipient`, in a transaction
    /// mined at `target_height`.
    ///
    /// [`PaymentReceiver::Preferred`] skips the receivers that cannot be paid at that height or by
    /// this build.
    ///
    /// # Errors
    ///
    /// - [`GreedyInputSelectorError::UnsupportedAddress`] if the preferred receiver of a unified
    ///   address is requested, and none of its receivers can be paid.
    /// - [`ProposalError::PaymentReceiverUnavailable`] if `recipient` has no receiver of the
    ///   requested kind, or if that receiver cannot be paid.
    fn of<P, DbErrT, ChangeErrT, NoteRefT>(
        params: &P,
        target_height: TargetHeight,
        recipient: &Address,
        receiver: PaymentReceiver,
    ) -> Result<Self, InputSelectorError<DbErrT, GreedyInputSelectorError, ChangeErrT, NoteRefT>>
    where
        P: consensus::Parameters,
    {
        #[cfg(feature = "orchard")]
        let orchard_family = recipient.can_receive_as(PoolType::ORCHARD).then(|| {
            Self::Shielded(if ironwood_active_at(params, target_height) {
                ShieldedPool::Ironwood
            } else {
                ShieldedPool::Orchard
            })
        });
        #[cfg(not(feature = "orchard"))]
        let orchard_family = None;
        let sapling = recipient
            .can_receive_as(PoolType::SAPLING)
            .then_some(Self::Shielded(ShieldedPool::Sapling));
        let (legacy, pq) = match recipient {
            Address::Sapling(_) => (None, None),
            Address::Transparent(_) => (Some(Self::LegacyTransparent), None),
            Address::Tex(_) => (Some(Self::ViaEphemeral), None),
            Address::Unified(addr) => match addr.transparent() {
                Some(TransparentReceiver::Legacy(_)) => (Some(Self::LegacyTransparent), None),
                Some(TransparentReceiver::PqP2sh(_)) => {
                    let payable = pq_receivers_supported(params, target_height);
                    (None, payable.then_some(Self::PqP2sh))
                }
                None => (None, None),
            },
        };

        let delivery = match receiver {
            PaymentReceiver::Preferred => orchard_family.or(sapling).or(legacy).or(pq),
            PaymentReceiver::Orchard => orchard_family,
            PaymentReceiver::Sapling => sapling,
            PaymentReceiver::LegacyTransparent => legacy,
            PaymentReceiver::PqP2sh => pq,
        };
        delivery.ok_or_else(|| match (receiver, recipient) {
            (PaymentReceiver::Preferred, Address::Unified(addr)) => InputSelectorError::Selection(
                GreedyInputSelectorError::UnsupportedAddress(addr.clone()),
            ),
            _ => InputSelectorError::Proposal(ProposalError::PaymentReceiverUnavailable(receiver)),
        })
    }

    /// Returns the pool of the payment, or `None` if the first transaction does not contain it.
    fn payment_pool(self) -> Option<PoolType> {
        match self {
            Self::Shielded(pool) => Some(PoolType::Shielded(pool)),
            Self::LegacyTransparent | Self::PqP2sh => Some(PoolType::Transparent),
            Self::ViaEphemeral => None,
        }
    }

    /// Returns whether the payment is an output to a post-quantum P2SH receiver.
    fn pays_pq_receiver(self) -> bool {
        self == Self::PqP2sh
    }

    /// Returns the number of outputs of `pool` that the payment adds to the transaction.
    fn payment_count_in_pool(self, pool: ShieldedPool) -> usize {
        usize::from(self == Self::Shielded(pool))
    }
}

/// Returns the version that the outputs of a [`propose_send_max`] payment to the given `receiver`
/// of `recipient`, in a transaction mined at `target_height`, require.
#[cfg(feature = "transparent-inputs")]
pub(crate) fn send_max_outputs_version<P, DbErrT, ChangeErrT, NoteRefT>(
    params: &P,
    target_height: TargetHeight,
    recipient: &ZcashAddress,
    receiver: PaymentReceiver,
) -> Result<
    OutputsVersion,
    InputSelectorError<DbErrT, GreedyInputSelectorError, ChangeErrT, NoteRefT>,
>
where
    P: consensus::Parameters,
{
    let recipient_address: Address = recipient
        .clone()
        .convert_if_network(params.network_type())?;
    let delivery = SendMaxDelivery::of(params, target_height, &recipient_address, receiver)?;
    Ok(OutputsVersion::of_payment(delivery.pays_pq_receiver()))
}

/// The transparent outputs that [`propose_send_max`] may spend: the non-coinbase outputs at
/// `receivers` that `exclusions` does not name for the version of the proposed transaction,
/// within the share of a block that shielding uses and the room that `max_transaction_size`
/// leaves for transparent inputs.
#[cfg(feature = "transparent-inputs")]
#[derive(Clone, Copy)]
pub(crate) struct TransparentSweepSource<'a> {
    pub(crate) receivers: &'a [TransparentReceiver],
    pub(crate) exclusions: &'a ShieldingExclusions,
    pub(crate) max_transaction_size: MaxTransactionSize,
}

#[cfg(feature = "transparent-inputs")]
impl TransparentSweepSource<'_> {
    /// Selects the outputs of this source to spend in a transaction whose outputs require
    /// `outputs_version`, as [`select_shielding_inputs`] does. Only outputs with the
    /// confirmations that `confirmations_policy` requires of a payment are selected, and
    /// `locked_input_policy` decides whether a locked output may be. The inputs take no more
    /// than `room_beside_notes` bytes, when it is given: the room that the rest of the
    /// transaction leaves below the size bound.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    pub(crate) fn select<DbT, ParamsT, ChangeErrT, NoteRefT>(
        &self,
        wallet_db: &DbT,
        params: &ParamsT,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        locked_input_policy: &LockedInputPolicy,
        outputs_version: OutputsVersion,
        room_beside_notes: Option<usize>,
    ) -> Result<
        ShieldingInputs,
        InputSelectorError<
            <DbT as InputSource>::Error,
            GreedyInputSelectorError,
            ChangeErrT,
            NoteRefT,
        >,
    >
    where
        DbT: InputSource,
        ParamsT: consensus::Parameters,
    {
        let candidates = {
            let purpose = SpendPurpose::Payment;
            let output_filter = CoinbaseFilter::NonCoinbaseOnly;
            read_shielding_candidates(
                wallet_db,
                self.receivers,
                target_height,
                confirmations_policy,
                purpose,
                output_filter,
                locked_input_policy,
            )?
        };
        let share_bytes = transparent_input_bytes(
            DEFAULT_SHIELDING_BLOCK_SPACE_PERCENT,
            self.max_transaction_size,
        );
        let input_bytes = room_beside_notes.map_or(share_bytes, |room| share_bytes.min(room));
        let input_limit = None;
        select_shielding_inputs(
            &candidates,
            self.exclusions,
            params,
            target_height,
            input_bytes,
            input_limit,
            outputs_version,
        )
    }
}

#[cfg(feature = "transparent-inputs")]
struct EphemeralStepConfig {
    ephemeral_output_value: Zatoshis,
    tr1_balance: TransactionBalance,
    tr1_payments: Vec<Payment>,
    tr1_payment_pools: BTreeMap<usize, PoolType>,
}

#[allow(clippy::too_many_arguments)]
fn build_proposal<FeeRuleT: FeeRule + Clone, NoteRef>(
    fee_rule: &FeeRuleT,
    tr0_balance: TransactionBalance,
    target_height: TargetHeight,
    anchor_height: BlockHeight,
    confirmations_policy: ConfirmationsPolicy,
    shielded_inputs: Option<ShieldedInputs<NoteRef>>,
    transparent_inputs: Vec<WalletTransparentOutput<()>>,
    transaction_request: TransactionRequest,
    payment_pools: BTreeMap<usize, PoolType>,
    #[cfg(feature = "orchard")] ironwood_active: bool,
    #[cfg(feature = "transparent-inputs")] ephemeral_step_opt: Option<EphemeralStepConfig>,
) -> Result<Proposal<FeeRuleT, NoteRef>, ProposalError> {
    #[cfg(feature = "transparent-inputs")]
    if let Some(ephemeral_step) = ephemeral_step_opt {
        let tr1_balance = ephemeral_step.tr1_balance;
        // Construct two new `TransactionRequest`s:
        // * `tr0` excludes the TEX outputs, and in their place includes
        //   a single additional ephemeral output to the transparent pool.
        // * `tr1` spends from that ephemeral output to each TEX output.

        // Find exactly one ephemeral change output.
        let ephemeral_outputs = tr0_balance
            .proposed_change()
            .iter()
            .enumerate()
            .filter(|(_, c)| c.is_ephemeral())
            .collect::<Vec<_>>();

        let ephemeral_output_index = match &ephemeral_outputs[..] {
            [(i, change_value)]
                if change_value.value() == ephemeral_step.ephemeral_output_value =>
            {
                Ok(*i)
            }
            _ => Err(ProposalError::EphemeralOutputsInvalid),
        }?;

        let ephemeral_stepoutput =
            StepOutput::new(0, StepOutputIndex::Change(ephemeral_output_index));

        let tr0 = TransactionRequest::from_indexed(
            transaction_request
                .payments()
                .iter()
                .filter(|(idx, _payment)| !ephemeral_step.tr1_payment_pools.contains_key(idx))
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
        )
        .expect("removing payments from a TransactionRequest preserves validity");

        let mut steps = vec![];
        let step0 = Step::from_parts(
            &[],
            tr0,
            payment_pools,
            transparent_inputs,
            shielded_inputs,
            Some(anchor_height),
            vec![],
            tr0_balance,
            false,
            #[cfg(feature = "orchard")]
            ironwood_active,
        )?;
        steps.push(step0);

        let tr1 =
            TransactionRequest::new(ephemeral_step.tr1_payments).expect("valid by construction");
        let step1 = Step::from_parts(
            &steps,
            tr1,
            ephemeral_step.tr1_payment_pools,
            vec![],
            None,
            Some(anchor_height),
            vec![ephemeral_stepoutput],
            tr1_balance,
            false,
            #[cfg(feature = "orchard")]
            ironwood_active,
        )?;
        steps.push(step1);

        return Proposal::multi_step(
            fee_rule.clone(),
            target_height,
            confirmations_policy,
            NonEmpty::from_vec(steps).expect("steps is known to be nonempty"),
        );
    }

    Proposal::single_step(
        transaction_request,
        payment_pools,
        transparent_inputs,
        shielded_inputs,
        anchor_height,
        tr0_balance,
        fee_rule.clone(),
        target_height,
        confirmations_policy,
        false,
        #[cfg(feature = "orchard")]
        ironwood_active,
    )
}

#[cfg(feature = "transparent-inputs")]
impl<DbT: InputSource> GreedyInputSelector<DbT> {
    /// Returns the transparent outputs at `source_receivers` that
    /// [`ShieldingSelector::propose_shielding`] draws upon, and the transaction version that
    /// spending them requires.
    ///
    /// The outputs are those that `confirmations_policy`, `output_filter` and this selector's
    /// locked-input policy admit, and that `exclusions` does not exclude, at most as many as fit
    /// in its share of a block. See [`select_shielding_inputs`] for the order in which outputs
    /// fill that share.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(crate) fn shielding_inputs<ParamsT, ChangeErrT, NoteRefT>(
        &self,
        params: &ParamsT,
        wallet_db: &DbT,
        source_receivers: &[TransparentReceiver],
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        output_filter: CoinbaseFilter,
        exclusions: &ShieldingExclusions,
        max_transaction_size: MaxTransactionSize,
    ) -> Result<
        ShieldingInputs,
        InputSelectorError<DbT::Error, GreedyInputSelectorError, ChangeErrT, NoteRefT>,
    >
    where
        ParamsT: consensus::Parameters,
    {
        gather_shielding_inputs::<DbT, ParamsT, ChangeErrT, NoteRefT>(
            wallet_db,
            params,
            source_receivers,
            target_height,
            confirmations_policy,
            output_filter,
            exclusions,
            transparent_input_bytes(self.shielding_block_space_percent, max_transaction_size),
            None,
            &self.locked_input_policy,
        )
    }

    /// Proposes a shielding transaction that spends the transparent outputs at
    /// `source_receivers`. See [`ShieldingSelector::propose_shielding`].
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(crate) fn propose_shielding_from_receivers<ParamsT, ChangeT>(
        &self,
        params: &ParamsT,
        wallet_db: &DbT,
        change_strategy: &ChangeT,
        shielding_threshold: Zatoshis,
        source_receivers: &[TransparentReceiver],
        to_account: <DbT as InputSource>::AccountId,
        target_height: TargetHeight,
        anchor_height: BlockHeight,
        zip318: &PoolMigrationParams,
        confirmations_policy: ConfirmationsPolicy,
        output_filter: CoinbaseFilter,
        max_transaction_size: MaxTransactionSize,
    ) -> Result<
        Proposal<<ChangeT as ChangeStrategy>::FeeRule, Infallible>,
        InputSelectorError<
            <DbT as InputSource>::Error,
            GreedyInputSelectorError,
            ChangeT::Error,
            Infallible,
        >,
    >
    where
        ParamsT: consensus::Parameters,
        ChangeT: ChangeStrategy<MetaSource = DbT>,
    {
        let suggested_version =
            TxVersion::suggested_for_height(params, BlockHeight::from(target_height));
        let wallet_meta = change_strategy
            .fetch_wallet_meta(params, wallet_db, to_account, target_height, &[])
            .map_err(InputSelectorError::DataSource)?;

        // The change strategy names the inputs that cost more to spend than they are worth,
        // under its fee rule, in a transaction of the version that it was given. Each named input
        // is excluded for that version, and the outputs are selected again from the candidates
        // read once, so that the block space the input took goes to the next most valuable
        // output, and the version follows from the inputs that remain. Each pass excludes at
        // least one more output for one of the two versions, so the loop ends.
        let candidates = read_shielding_candidates::<DbT, ChangeT::Error, Infallible>(
            wallet_db,
            source_receivers,
            target_height,
            confirmations_policy,
            SpendPurpose::Shielding,
            output_filter,
            &self.locked_input_policy,
        )?;
        let mut exclusions = ShieldingExclusions::default();
        let (transparent_inputs, required_version, balance) = loop {
            let ShieldingInputs {
                inputs,
                required_version,
            } = select_shielding_inputs::<_, _, DbT::Error, ChangeT::Error, Infallible>(
                &candidates,
                &exclusions,
                params,
                target_height,
                transparent_input_bytes(self.shielding_block_space_percent, max_transaction_size),
                None,
                OutputsVersion::Any,
            )?;
            let tx_version = required_version.unwrap_or(suggested_version);
            match compute_shielding_balance::<DbT, ChangeT, ParamsT>(
                change_strategy,
                params,
                target_height,
                tx_version,
                anchor_height,
                zip318,
                &inputs,
                &wallet_meta,
            ) {
                Ok(balance) => break (inputs, required_version, balance),
                Err(ChangeError::DustInputs { transparent, .. }) => {
                    let selected = inputs
                        .iter()
                        .map(|input| input.outpoint())
                        .collect::<BTreeSet<_>>();
                    if transparent.is_empty()
                        || !transparent.iter().all(|dust| selected.contains(dust))
                    {
                        return Err(InputSelectorError::Selection(
                            GreedyInputSelectorError::DustInputsNotGiven,
                        ));
                    }
                    exclusions.exclude(required_version, transparent);
                }
                Err(other) => return Err(InputSelectorError::Change(other)),
            }
        };

        if balance.total() >= shielding_threshold {
            Proposal::single_step(
                TransactionRequest::empty(),
                BTreeMap::new(),
                transparent_inputs,
                None,
                anchor_height,
                balance,
                (*change_strategy.fee_rule()).clone(),
                target_height,
                confirmations_policy,
                true,
                #[cfg(feature = "orchard")]
                ironwood_active_at(params, target_height),
            )
            .map(|proposal| proposal.with_proposed_version(required_version))
            .map_err(InputSelectorError::Proposal)
        } else {
            Err(InputSelectorError::InsufficientFunds {
                available: balance.total(),
                required: shielding_threshold,
            })
        }
    }
}

/// The transaction version that the outputs of a transaction require, independently of the
/// transparent outputs it spends.
#[cfg(feature = "transparent-inputs")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutputsVersion {
    /// The outputs can be carried by a transaction of any version valid at the target height.
    Any,
    /// The outputs require a version 7 transaction, as a payment to a post-quantum receiver does.
    V7,
}

#[cfg(feature = "transparent-inputs")]
impl OutputsVersion {
    /// Returns the version that the outputs of a payment require: version 7 if
    /// `pays_pq_receiver`, since only that version has post-quantum outputs.
    pub(crate) fn of_payment(pays_pq_receiver: bool) -> Self {
        if pays_pq_receiver {
            Self::V7
        } else {
            Self::Any
        }
    }

    /// Returns the transaction version that the outputs require, if any.
    pub(crate) fn required_version(self) -> Option<TxVersion> {
        match self {
            Self::Any => None,
            Self::V7 => Some(TxVersion::V7),
        }
    }
}

/// The transparent outputs that a shielding transaction spends.
#[cfg(feature = "transparent-inputs")]
pub(crate) struct ShieldingInputs {
    /// The outputs to spend.
    pub(crate) inputs: Vec<WalletTransparentOutput<()>>,
    /// The transaction version that spending `inputs` requires, or `None` if the version
    /// suggested for the target height can spend them.
    pub(crate) required_version: Option<TxVersion>,
}

/// The transparent outputs that a shielding selection does not select, by the version of the
/// transaction that would spend them.
///
/// The serialized size of an input, and so its fee, depends on the transaction version, so an
/// output can cost more to spend than it is worth in a version 7 transaction and not in a
/// transaction of the suggested version.
#[cfg(feature = "transparent-inputs")]
#[derive(Clone, Debug, Default)]
pub(crate) struct ShieldingExclusions {
    /// The outputs not to select for a version 7 transaction.
    pub(crate) at_v7: BTreeSet<OutPoint>,
    /// The outputs not to select for a transaction of the version suggested for the target
    /// height.
    pub(crate) at_suggested_version: BTreeSet<OutPoint>,
}

#[cfg(feature = "transparent-inputs")]
impl ShieldingExclusions {
    /// Excludes the outputs of `candidates` that `economics` judges not worth spending, for each
    /// transaction version that could spend them.
    pub(crate) fn uneconomic<P, F, AccountId, NoteRefT>(
        economics: &TransparentEconomics<'_, P, F>,
        candidates: &[WalletTransparentOutput<AccountId>],
    ) -> Result<Self, ChangeError<F::Error, NoteRefT>>
    where
        P: consensus::Parameters,
        F: Zip317FeeRule,
        F::Error: From<BalanceError>,
        AccountId: Debug,
    {
        let mut exclusions = Self::default();
        for utxo in candidates {
            let is_economic_at_v7 = economics.at(TxVersion::V7, utxo)?;
            if !is_economic_at_v7 {
                exclusions.at_v7.insert(utxo.outpoint().clone());
            }
            if utxo.recipient().is_legacy() && !economics.of_receiver(utxo)? {
                exclusions
                    .at_suggested_version
                    .insert(utxo.outpoint().clone());
            }
        }
        Ok(exclusions)
    }

    /// Excludes `outpoints` for the transaction version `required_version`: version 7 if it is
    /// `Some`, and the suggested version otherwise.
    pub(crate) fn exclude(
        &mut self,
        required_version: Option<TxVersion>,
        outpoints: impl IntoIterator<Item = OutPoint>,
    ) {
        match required_version {
            Some(_) => self.at_v7.extend(outpoints),
            None => self.at_suggested_version.extend(outpoints),
        }
    }

    /// Excludes `outpoint` for every transaction version.
    pub(crate) fn exclude_at_every_version(&mut self, outpoint: OutPoint) {
        self.at_v7.insert(outpoint.clone());
        self.at_suggested_version.insert(outpoint);
    }
}

#[cfg(feature = "transparent-inputs")]
impl<DbT: InputSource> ShieldingSelector for GreedyInputSelector<DbT> {
    type Error = GreedyInputSelectorError;
    type InputSource = DbT;

    #[allow(clippy::type_complexity)]
    fn propose_shielding<ParamsT, ChangeT>(
        &self,
        params: &ParamsT,
        wallet_db: &Self::InputSource,
        change_strategy: &ChangeT,
        shielding_threshold: Zatoshis,
        source_receivers: &[TransparentReceiver],
        to_account: <Self::InputSource as InputSource>::AccountId,
        target_height: TargetHeight,
        anchor_height: BlockHeight,
        zip318: &PoolMigrationParams,
        confirmations_policy: ConfirmationsPolicy,
        output_filter: CoinbaseFilter,
        max_transaction_size: MaxTransactionSize,
    ) -> Result<
        Proposal<<ChangeT as ChangeStrategy>::FeeRule, Infallible>,
        InputSelectorError<<DbT as InputSource>::Error, Self::Error, ChangeT::Error, Infallible>,
    >
    where
        ParamsT: consensus::Parameters,
        ChangeT: ChangeStrategy<MetaSource = Self::InputSource>,
    {
        self.propose_shielding_from_receivers(
            params,
            wallet_db,
            change_strategy,
            shielding_threshold,
            source_receivers,
            to_account,
            target_height,
            anchor_height,
            zip318,
            confirmations_policy,
            output_filter,
            max_transaction_size,
        )
    }

    #[allow(clippy::type_complexity)]
    fn propose_shielding_coinbase<ParamsT, FeeRuleT>(
        &self,
        params: &ParamsT,
        wallet_db: &Self::InputSource,
        fee_rule: &FeeRuleT,
        shielding_threshold: Zatoshis,
        source_addrs: &[TransparentAddress],
        to_address: ZcashAddress,
        memo: Option<MemoBytes>,
        limit: Option<usize>,
        target_height: TargetHeight,
        anchor_height: BlockHeight,
        max_transaction_size: MaxTransactionSize,
    ) -> Result<
        Proposal<FeeRuleT, Infallible>,
        InputSelectorError<<DbT as InputSource>::Error, Self::Error, FeeRuleT::Error, Infallible>,
    >
    where
        ParamsT: consensus::Parameters,
        FeeRuleT: FeeRule + Clone,
    {
        // Coinbase-only is enforced here at the API boundary: callers cannot bypass
        // it. This is the privacy property that motivates having a dedicated method
        // rather than a more general "shield to address" path; only coinbase
        // outputs are eligible because they have no prior transparent transaction
        // graph that could be exposed to the shielded recipient.
        // The block-space cap and the caller-supplied `limit` (when present) both bound the number
        // of transparent inputs; `gather_shielding_inputs` applies the more restrictive of the two,
        // keeping the highest-value UTXOs first. When `limit` is `Some(0)` this empties the set, and
        // the subsequent `InsufficientFunds` check fires; this is the documented behavior.
        let source_receivers = source_addrs
            .iter()
            .copied()
            .map(TransparentReceiver::from)
            .collect::<Vec<_>>();
        let ShieldingInputs {
            inputs: transparent_inputs,
            required_version,
        } = gather_shielding_inputs::<DbT, ParamsT, FeeRuleT::Error, Infallible>(
            wallet_db,
            params,
            &source_receivers,
            target_height,
            // It doesn't matter here if we pass a 100 confirmations or 1 confirmations policy,
            // as coinbase txs require 100, which will be enforced by note selection.
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::CoinbaseOnly,
            &ShieldingExclusions::default(),
            transparent_input_bytes(self.shielding_block_space_percent, max_transaction_size),
            limit,
            &self.locked_input_policy,
        )?;
        let tx_version = required_version.unwrap_or_else(|| {
            TxVersion::suggested_for_height(params, BlockHeight::from(target_height))
        });

        let destination_pool = resolve_shielded_destination::<DbT, FeeRuleT::Error, ParamsT>(
            &to_address,
            params,
            target_height,
        )?;

        let (sapling_output_count, orchard_action_count, ironwood_action_count) =
            match destination_pool {
                PoolType::SAPLING => {
                    let count = ::sapling::builder::BundleType::DEFAULT
                        .num_outputs(0, 1)
                        .expect("sapling DEFAULT bundle type permits any (spends, outputs) count");
                    (count, 0usize, 0usize)
                }
                // A pre-NU6.3 payment to an Orchard receiver; after Ironwood activation,
                // `resolve_shielded_destination` assigns such payments to the Ironwood pool.
                #[cfg(feature = "orchard")]
                PoolType::ORCHARD => {
                    let count = orchard_fees::transactional_action_count(
                        ::orchard::builder::BundleType::DEFAULT,
                        orchard_bundle_version_for_height(params, target_height),
                        0,
                        1,
                    )
                    .expect("every Orchard bundle version permits spending and output creation");
                    (0usize, count, 0usize)
                }
                // A post-NU6.3 payment to an Orchard receiver, delivered via the Ironwood
                // bundle and charged to its action count.
                #[cfg(feature = "orchard")]
                PoolType::IRONWOOD => {
                    let count = orchard_fees::transactional_action_count(
                        ::orchard::builder::BundleType::DEFAULT,
                        ironwood_bundle_version_for_height(params, target_height),
                        0,
                        1,
                    )
                    .expect("the Ironwood bundle version permits spending and output creation");
                    (0usize, 0usize, count)
                }
                // Unreachable: `resolve_shielded_destination` rejects transparent
                // destinations earlier with `ShieldingRequiresShieldedRecipient`.
                _ => {
                    return Err(InputSelectorError::Proposal(
                        ProposalError::ShieldingRequiresShieldedRecipient,
                    ));
                }
            };

        let fee = fee_rule
            .fee_required(
                params,
                BlockHeight::from(target_height),
                transparent_inputs
                    .iter()
                    .map(|input| transparent_fees::InputView::serialized_size(input, tx_version)),
                std::iter::empty::<usize>(),
                0,
                sapling_output_count,
                orchard_action_count,
                ironwood_action_count,
            )
            // The `InputSelectorError::Change` variant is the only existing
            // carrier capable of holding an arbitrary fee-rule error
            // (`ChangeError::StrategyError` wraps `FeeRuleT::Error` in the
            // generic position). We reuse it here rather than introduce a new
            // top-level variant.
            .map_err(|e| InputSelectorError::Change(ChangeError::StrategyError(e)))?;

        // Route the full available value (input_total - fee) as an explicit
        // payment to the supplied destination. No change is produced.
        let input_total = transparent_inputs
            .iter()
            .map(|utxo| utxo.value())
            .try_fold(Zatoshis::ZERO, |acc, v| acc + v)
            .ok_or(InputSelectorError::Selection(
                GreedyInputSelectorError::Balance(BalanceError::Overflow),
            ))?;
        let payment_amount =
            (input_total - fee).ok_or_else(|| InputSelectorError::InsufficientFunds {
                available: input_total,
                required: fee,
            })?;

        if payment_amount < shielding_threshold {
            return Err(InputSelectorError::InsufficientFunds {
                available: payment_amount,
                required: shielding_threshold,
            });
        }

        let payment = Payment::new(to_address, Some(payment_amount), memo, None, None, vec![])
            .map_err(|payment_error| {
                InputSelectorError::Proposal(ProposalError::Zip321(payment_error.with_index(0)))
            })?;
        let request = TransactionRequest::new(vec![payment]).map_err(|payment_error| {
            InputSelectorError::Proposal(ProposalError::Zip321(payment_error))
        })?;
        let mut payment_pools = BTreeMap::new();
        payment_pools.insert(0usize, destination_pool);
        let final_balance = TransactionBalance::new(vec![], fee).map_err(|_| {
            InputSelectorError::Selection(GreedyInputSelectorError::Balance(BalanceError::Overflow))
        })?;

        // `is_shielding` is `false` because the proposal layer reserves
        // `is_shielding = true` for the legacy "no payment, all value in change"
        // shape produced by `propose_shielding`. From the wallet's perspective
        // this is still a transparent -> shielded transfer of coinbase value.
        Proposal::single_step(
            request,
            payment_pools,
            transparent_inputs,
            None,
            anchor_height,
            final_balance,
            fee_rule.clone(),
            target_height,
            // Coinbase shielding spends no shielded notes, so the anchor the resulting step defers
            // to is resolved from this policy at interpretation; the exact confirmation depth does
            // not matter for an input-less step.
            ConfirmationsPolicy::default(),
            false,
            #[cfg(feature = "orchard")]
            ironwood_active_at(params, target_height),
        )
        .map(|proposal| proposal.with_proposed_version(required_version))
        .map_err(InputSelectorError::Proposal)
    }
}

/// Reads and selects the spendable transparent outputs at the source receivers that one
/// shielding transaction spends: [`read_shielding_candidates`], then [`select_shielding_inputs`].
///
/// Shared between `propose_shielding` (for its `MaxSpendMode::Everything` check) and
/// `propose_shielding_coinbase`.
#[cfg(feature = "transparent-inputs")]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn gather_shielding_inputs<DbT, ParamsT, ChangeErrT, NoteRefT>(
    wallet_db: &DbT,
    params: &ParamsT,
    source_receivers: &[TransparentReceiver],
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    output_filter: CoinbaseFilter,
    exclusions: &ShieldingExclusions,
    input_bytes: usize,
    input_limit: Option<usize>,
    locked_input_policy: &LockedInputPolicy,
) -> Result<
    ShieldingInputs,
    InputSelectorError<<DbT as InputSource>::Error, GreedyInputSelectorError, ChangeErrT, NoteRefT>,
>
where
    DbT: InputSource,
    ParamsT: consensus::Parameters,
{
    let candidates = read_shielding_candidates::<DbT, ChangeErrT, NoteRefT>(
        wallet_db,
        source_receivers,
        target_height,
        confirmations_policy,
        SpendPurpose::Shielding,
        output_filter,
        locked_input_policy,
    )?;
    select_shielding_inputs(
        &candidates,
        exclusions,
        params,
        target_height,
        input_bytes,
        input_limit,
        OutputsVersion::Any,
    )
}

/// The spendable transparent outputs that a shielding selection draws upon, ordered most
/// valuable first, and by outpoint among outputs of equal value.
#[cfg(feature = "transparent-inputs")]
struct ShieldingCandidates<AccountId>(Vec<WalletTransparentOutput<AccountId>>);

#[cfg(feature = "transparent-inputs")]
impl<AccountId> ShieldingCandidates<AccountId> {
    /// Orders `outputs` most valuable first, and by outpoint among outputs of equal value.
    fn new(mut outputs: Vec<WalletTransparentOutput<AccountId>>) -> Self {
        outputs.sort_by(by_descending_value);
        Self(outputs)
    }

    /// Returns the candidates, most valuable first.
    fn iter(&self) -> impl Iterator<Item = &WalletTransparentOutput<AccountId>> {
        self.0.iter()
    }
}

/// Orders transparent outputs most valuable first, and by outpoint among outputs of equal value.
#[cfg(feature = "transparent-inputs")]
fn by_descending_value<AccountId>(
    a: &WalletTransparentOutput<AccountId>,
    b: &WalletTransparentOutput<AccountId>,
) -> core::cmp::Ordering {
    b.value()
        .cmp(&a.value())
        .then_with(|| a.outpoint().cmp(b.outpoint()))
}

/// Reads the spendable transparent outputs at `source_receivers` that `confirmations_policy`,
/// `output_filter` and `locked_input_policy` admit, for a transaction of the given `purpose`, in
/// one query.
#[cfg(feature = "transparent-inputs")]
#[allow(clippy::type_complexity)]
fn read_shielding_candidates<DbT, ChangeErrT, NoteRefT>(
    wallet_db: &DbT,
    source_receivers: &[TransparentReceiver],
    target_height: TargetHeight,
    confirmations_policy: ConfirmationsPolicy,
    purpose: SpendPurpose,
    output_filter: CoinbaseFilter,
    locked_input_policy: &LockedInputPolicy,
) -> Result<
    ShieldingCandidates<DbT::AccountId>,
    InputSelectorError<<DbT as InputSource>::Error, GreedyInputSelectorError, ChangeErrT, NoteRefT>,
>
where
    DbT: InputSource,
{
    // Gather the spendable UTXOs for every source address in a single query. This avoids issuing
    // one query per address (including for the many addresses that have no spendable outputs),
    // which is prohibitively expensive for wallets that hold large numbers of transparent
    // addresses.
    // Input selection honors the selector's configured `locked_input_policy` (see
    // `GreedyInputSelector::with_locked_input_policy`): by default (`Exclude`) a locked output is
    // never drawn upon, since it belongs to another in-flight proposal and spending it would
    // recreate the conflict that locking exists to prevent.
    wallet_db
        .get_spendable_transparent_outputs_for_addresses(
            source_receivers,
            target_height,
            confirmations_policy,
            purpose,
            output_filter,
            LockFilter::Policy(locked_input_policy),
        )
        .map(ShieldingCandidates::new)
        .map_err(InputSelectorError::DataSource)
}

/// Selects the outputs of `candidates` that one shielding transaction spends.
///
/// Preconditions: None.
///
/// Inputs:
/// - `candidates`: the spendable outputs, from [`read_shielding_candidates`].
/// - `exclusions`: the outputs not to select, for each transaction version.
/// - `params`, `target_height`: the network, and the height at which the transaction is expected
///   to be mined.
/// - `input_bytes`: the number of bytes that the transparent inputs of the transaction may
///   occupy, from [`transparent_input_bytes`].
/// - `input_limit`: an optional further bound on the number of inputs.
/// - `outputs_version`: the version that the outputs of the transaction require.
///
/// Outputs:
/// - The selected outputs, and the transaction version that spending them requires. The
///   function first selects for a version 7 transaction, from the candidates that
///   `exclusions.at_v7` does not name, if a post-quantum output is among them or `outputs_version`
///   is [`OutputsVersion::V7`]. The most valuable outputs are selected first, of either kind,
///   within two limits that the share of the block sets: an input count, which is the share divided
///   by the standard P2PKH input size at version 7; and a total serialized size, summed over the
///   selected inputs of both kinds at their estimated sizes at version 7. A legacy P2SH input
///   counts at the size of its known redeem script, and an input of unknown size at the largest
///   legacy input size, so a legacy input can take more of the share than the P2PKH size that the
///   input count assumes. An output that does not fit is skipped, and a less valuable output that
///   fits is still selected. If no post-quantum output is selected that way and the outputs do not
///   require version 7, the function selects the most valuable legacy outputs that
///   `exclusions.at_suggested_version` does not name, within the input count of the suggested
///   version, each counted at the standard P2PKH input size, with no limit on their total
///   serialized size.
/// - [`InputSelectorError::Proposal`] with [`ProposalError::IncompatibleTxVersion`] if a
///   post-quantum output is a candidate for version 7, or `outputs_version` is
///   [`OutputsVersion::V7`], but a version 7 transaction is not valid at `target_height`.
/// - [`InputSelectorError::Proposal`] with [`ProposalError::EphemeralAddressLinkability`] if
///   the selected outputs combine an ephemeral address with another receiver.
///
/// Side effects: None.
#[cfg(feature = "transparent-inputs")]
#[allow(clippy::type_complexity)]
fn select_shielding_inputs<AccountId, ParamsT, DbErrT, ChangeErrT, NoteRefT>(
    candidates: &ShieldingCandidates<AccountId>,
    exclusions: &ShieldingExclusions,
    params: &ParamsT,
    target_height: TargetHeight,
    input_bytes: usize,
    input_limit: Option<usize>,
    outputs_version: OutputsVersion,
) -> Result<
    ShieldingInputs,
    InputSelectorError<DbErrT, GreedyInputSelectorError, ChangeErrT, NoteRefT>,
>
where
    AccountId: Clone + Debug,
    ParamsT: consensus::Parameters,
{
    let height = BlockHeight::from(target_height);
    let max_inputs = |version| {
        input_limit
            .unwrap_or(usize::MAX)
            .min(shielding_max_inputs(input_bytes, version))
    };
    let v7_candidates = || {
        candidates
            .iter()
            .filter(|utxo| !exclusions.at_v7.contains(utxo.outpoint()))
    };

    let outputs_require_v7 = match outputs_version {
        OutputsVersion::Any => false,
        OutputsVersion::V7 => true,
    };
    let mut v7_selection = None;
    if outputs_require_v7 || v7_candidates().any(is_pq_input) {
        if !pq_receivers_supported(params, target_height) {
            let branch_id = consensus::BranchId::for_height(params, height);
            return Err(InputSelectorError::Proposal(
                ProposalError::IncompatibleTxVersion(branch_id),
            ));
        }
        // The input count bounds the legacy outputs, each counted at the standard P2PKH input
        // size. A post-quantum input is many times that size, so the serialized size of each
        // input also bounds the selection.
        let byte_limit = (TxVersion::V7, input_bytes);
        let mut fits = fits_byte_budget(Some(byte_limit));
        let selected = v7_candidates()
            .filter(|utxo| fits(utxo))
            .take(max_inputs(TxVersion::V7))
            .collect::<Vec<_>>();
        if outputs_require_v7 || selected.iter().any(|utxo| is_pq_input(utxo)) {
            v7_selection = Some(selected);
        }
    }
    // When no post-quantum output is selected, the transaction is not version 7, and the legacy
    // outputs are selected for the suggested version, which can admit more of them.
    let (selected, required_version) = match v7_selection {
        Some(selected) => (selected, Some(TxVersion::V7)),
        None => {
            let legacy = candidates.iter().filter(|utxo| {
                !is_pq_input(utxo) && !exclusions.at_suggested_version.contains(utxo.outpoint())
            });
            let suggested_version = TxVersion::suggested_for_height(params, height);
            let selected = legacy.take(max_inputs(suggested_version)).collect();
            (selected, None)
        }
    };

    let utxos = selected.into_iter().cloned().collect::<Vec<_>>();
    check_ephemeral_input_linkability(&utxos, false).map_err(InputSelectorError::Proposal)?;

    let inputs = utxos
        .into_iter()
        .map(|utxo| utxo.redact_account_data())
        .collect();
    Ok(ShieldingInputs {
        inputs,
        required_version,
    })
}

/// Returns whether `utxo` was received at a post-quantum P2SH receiver.
#[cfg(feature = "transparent-inputs")]
fn is_pq_input<AccountId>(utxo: &WalletTransparentOutput<AccountId>) -> bool {
    matches!(utxo.recipient(), TransparentReceiver::PqP2sh(_))
}

/// Keeps the most valuable inputs that fit the input count and optional byte budget.
#[cfg(feature = "transparent-inputs")]
pub(super) fn cap_transparent_inputs<AccountId: Debug>(
    utxos: &mut Vec<WalletTransparentOutput<AccountId>>,
    max_inputs: usize,
    byte_limit: Option<(TxVersion, usize)>,
) {
    utxos.sort_by(by_descending_value);
    utxos.retain(fits_byte_budget(byte_limit));
    utxos.truncate(max_inputs);
}

/// Returns a predicate that admits outputs while the inputs that spend them fit a byte budget.
///
/// Preconditions: the caller applies the predicate to the outputs in the order of preference,
/// once each.
///
/// Inputs:
/// - `byte_limit`: if `Some((version, bytes))`, the largest total serialized size of the
///   admitted inputs in a transaction of `version`; if `None`, no byte budget.
///
/// Outputs: a predicate that returns `true` for an output if its input fits in the bytes that
/// the outputs admitted before it leave. An output that does not fit is rejected, and a later
/// output that fits is still admitted.
///
/// Side effects: None. The predicate keeps the remaining budget as its own state.
#[cfg(feature = "transparent-inputs")]
fn fits_byte_budget<AccountId: Debug>(
    byte_limit: Option<(TxVersion, usize)>,
) -> impl FnMut(&WalletTransparentOutput<AccountId>) -> bool {
    let mut budget = byte_limit;
    move |utxo: &WalletTransparentOutput<AccountId>| match &mut budget {
        None => true,
        Some((version, remaining)) => {
            let bytes = estimated_transparent_input_bytes(utxo, *version);
            match remaining.checked_sub(bytes) {
                Some(rest) => {
                    *remaining = rest;
                    true
                }
                None => false,
            }
        }
    }
}

/// Rejects combining an ephemeral address with another address or shielded spends.
#[cfg(feature = "transparent-inputs")]
pub(super) fn check_ephemeral_input_linkability<AccountId>(
    utxos: &[WalletTransparentOutput<AccountId>],
    has_shielded_inputs: bool,
) -> Result<(), ProposalError> {
    if let Some(ephemeral) = utxos
        .iter()
        .find(|utxo| utxo.recipient_key_scope() == Some(TransparentKeyScope::EPHEMERAL))
        && (has_shielded_inputs
            || utxos
                .iter()
                .any(|utxo| utxo.recipient() != ephemeral.recipient()))
    {
        return Err(ProposalError::EphemeralAddressLinkability);
    }
    Ok(())
}

/// Resolves a [`ZcashAddress`] destination for a shielding proposal to the
/// shielded pool it should be received in.
///
/// Rejects transparent and TEX addresses with
/// [`ProposalError::ShieldingRequiresShieldedRecipient`], and rejects Unified
/// Addresses without a shielded receiver with
/// [`GreedyInputSelectorError::UnsupportedAddress`].
#[cfg(feature = "transparent-inputs")]
#[allow(clippy::type_complexity)]
fn resolve_shielded_destination<DbT, ChangeErrT, ParamsT>(
    addr: &ZcashAddress,
    params: &ParamsT,
    target_height: TargetHeight,
) -> Result<
    PoolType,
    InputSelectorError<
        <DbT as InputSource>::Error,
        GreedyInputSelectorError,
        ChangeErrT,
        Infallible,
    >,
>
where
    DbT: InputSource,
    ParamsT: consensus::Parameters,
{
    #[cfg(not(feature = "orchard"))]
    let _ = target_height;

    let resolved: Address = addr
        .clone()
        .convert_if_network(params.network_type())
        .map_err(InputSelectorError::Address)?;
    match resolved {
        Address::Sapling(_) => Ok(PoolType::SAPLING),
        // A payment to an Orchard-protocol receiver is an Ironwood-pool output once
        // Ironwood is active (delivered to the recipient's Orchard receiver via the
        // Ironwood bundle), and an Orchard-pool output otherwise.
        #[cfg(feature = "orchard")]
        Address::Unified(ua) if ua.has_orchard() => {
            Ok(if ironwood_active_at(params, target_height) {
                PoolType::IRONWOOD
            } else {
                PoolType::ORCHARD
            })
        }
        Address::Unified(ua) if ua.has_sapling() => Ok(PoolType::SAPLING),
        Address::Unified(ua) => Err(InputSelectorError::Selection(
            GreedyInputSelectorError::UnsupportedAddress(ua),
        )),
        Address::Transparent(_) | Address::Tex(_) => Err(InputSelectorError::Proposal(
            ProposalError::ShieldingRequiresShieldedRecipient,
        )),
    }
}

/// Helper for `propose_shielding`'s balance computation that calls
/// `change_strategy.compute_balance` with empty shielded bundle views, allowing
/// the change strategy to direct all available transparent input value into
/// change.
///
/// The empty Orchard-family views carry the bundle versions in effect at the
/// target height (rather than a fixed default), because the change the strategy
/// directs into a shielded pool is charged against that pool's bundle under its
/// version's action-count policy.
#[cfg(feature = "transparent-inputs")]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn compute_shielding_balance<DbT, ChangeT, ParamsT>(
    change_strategy: &ChangeT,
    params: &ParamsT,
    target_height: TargetHeight,
    tx_version: TxVersion,
    anchor_height: BlockHeight,
    zip318: &PoolMigrationParams,
    transparent_inputs: &[WalletTransparentOutput<()>],
    wallet_meta: &<ChangeT as ChangeStrategy>::AccountMetaT,
) -> Result<TransactionBalance, ChangeError<ChangeT::Error, Infallible>>
where
    DbT: InputSource,
    ChangeT: ChangeStrategy<MetaSource = DbT>,
    ParamsT: consensus::Parameters,
{
    #[cfg(feature = "orchard")]
    let empty_orchard_view = (
        orchard_bundle_version_for_height(params, target_height),
        &[] as &[Infallible],
        &[] as &[Infallible],
    );
    #[cfg(feature = "orchard")]
    let empty_ironwood_view = (
        ironwood_bundle_version_for_height(params, target_height),
        &[] as &[Infallible],
        &[] as &[Infallible],
    );

    change_strategy.compute_balance(
        params,
        target_height,
        tx_version,
        anchor_height,
        zip318,
        transparent_inputs,
        &[] as &[TxOut<Zatoshis>],
        &sapling::EmptyBundleView,
        #[cfg(feature = "orchard")]
        &empty_orchard_view,
        #[cfg(feature = "orchard")]
        &empty_ironwood_view,
        None,
        wallet_meta,
    )
}

#[cfg(all(test, feature = "transparent-inputs"))]
mod tests {
    use zcash_primitives::transaction::TxVersion;
    use zcash_protocol::constants::MAX_BLOCK_BYTES;

    use super::{shielding_max_inputs, transparent_input_bytes};
    use crate::proposal::{MaxTransactionSize, TransactionSizeEstimate};

    #[test]
    fn shielding_max_inputs_from_block_space_percent() {
        // max_inputs = (MAX_BLOCK_BYTES * percent / 100) / the standard P2PKH input size, while
        // that share of the block leaves room for the outputs of a shielding transaction.
        let max_inputs = |percent, version| {
            shielding_max_inputs(
                transparent_input_bytes(percent, MaxTransactionSize::BLOCK),
                version,
            )
        };
        for version in [TxVersion::V5, TxVersion::V6] {
            assert_eq!(max_inputs(0, version), 0);
            assert_eq!(max_inputs(1, version), 133); // 20_000 / 150
            assert_eq!(max_inputs(10, version), 1333); // 200_000 / 150
        }
        assert_eq!(max_inputs(1, TxVersion::V7), 132); // 20_000 / 151
        assert_eq!(max_inputs(10, TxVersion::V7), 1324); // 200_000 / 151
        // A whole block is capped by the room that the outputs need.
        let exp_block_allowance =
            TransactionSizeEstimate::shielding_input_allowance(MaxTransactionSize::BLOCK);
        for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
            let exp_max_inputs = shielding_max_inputs(exp_block_allowance, version);
            assert_eq!(max_inputs(100, version), exp_max_inputs);
            assert!(exp_block_allowance < MAX_BLOCK_BYTES);
        }
    }

    #[test]
    fn the_transaction_size_bound_caps_the_transparent_input_bytes() {
        let exp_allowance =
            TransactionSizeEstimate::shielding_input_allowance(MaxTransactionSize::default());

        let default_share = transparent_input_bytes(10, MaxTransactionSize::default());
        let whole_block = transparent_input_bytes(100, MaxTransactionSize::default());

        // The default share of a block is within the default bound.
        assert_eq!(default_share, MAX_BLOCK_BYTES / 10);
        // A larger share is capped by the bound, less room for the transaction's outputs.
        assert_eq!(whole_block, exp_allowance);
        assert!(exp_allowance < MaxTransactionSize::default().bytes());
    }
}

#[cfg(test)]
mod spend_policy_tests {
    use super::*;
    #[cfg(feature = "transparent-inputs")]
    use crate::data_api::CoinbaseFilter;
    use crate::wallet::LockOwner;

    // The default spend policy preserves the historical `ShieldedOnly` behavior: notes may be
    // selected from every shielded pool present in the build, and no transparent UTXOs are
    // spent. Restricting the set is what a caller does to prevent pool crossing.
    #[test]
    fn default_permits_all_shielded_pools_and_no_transparent() {
        let policy = SpendPolicy::default();
        assert!(policy.permits_shielded(ShieldedPool::Sapling));
        #[cfg(feature = "orchard")]
        {
            assert!(policy.permits_shielded(ShieldedPool::Orchard));
            assert!(policy.permits_shielded(ShieldedPool::Ironwood));
        }
        #[cfg(feature = "transparent-inputs")]
        assert!(policy.transparent().is_none());
    }

    // A caller can restrict selection to a single pool; other pools are then not permitted.
    #[test]
    fn shielded_pools_restricts_the_permitted_set() {
        let policy = SpendPolicy::shielded_pools([ShieldedPool::Orchard]);
        assert!(policy.permits_shielded(ShieldedPool::Orchard));
        assert!(!policy.permits_shielded(ShieldedPool::Sapling));
        assert!(!policy.permits_shielded(ShieldedPool::Ironwood));
    }

    // The caller-facing coinbase choice maps onto the internal `CoinbaseFilter` query control.
    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn coinbase_policy_maps_to_filter() {
        assert_eq!(
            CoinbaseFilter::from(CoinbasePolicy::OnlyCoinbase),
            CoinbaseFilter::CoinbaseOnly
        );
        assert_eq!(
            CoinbaseFilter::from(CoinbasePolicy::NonCoinbase),
            CoinbaseFilter::NonCoinbaseOnly
        );
    }

    // A transparent spend policy spends non-coinbase UTXOs by default, and `with_coinbase`
    // overrides that choice while preserving the source.
    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn transparent_policy_coinbase_defaults_and_override() {
        let policy = TransparentSpendPolicy::any_account_addr();
        assert_eq!(policy.coinbase(), CoinbasePolicy::NonCoinbase);

        let policy = policy.with_coinbase(CoinbasePolicy::OnlyCoinbase);
        assert_eq!(policy.coinbase(), CoinbasePolicy::OnlyCoinbase);
        assert!(matches!(policy.source(), TransparentSource::AnyAccountAddr));
    }

    // The default `SpendPolicy` excludes locked inputs, and `with_locked_input_policy` overrides
    // that choice.
    #[test]
    fn spend_policy_locked_input_policy_roundtrips() {
        let default = SpendPolicy::default();
        assert_eq!(default.locked_input_policy(), &LockedInputPolicy::Exclude);
        let owners = NonEmptyBTreeSet::singleton(LockOwner::new([9u8; 32]));
        let policy = SpendPolicy::default()
            .with_locked_input_policy(LockedInputPolicy::PreferLocked(owners.clone()));
        assert_eq!(
            policy.locked_input_policy(),
            &LockedInputPolicy::PreferLocked(owners)
        );
    }
}

#[cfg(test)]
mod greedy_selection_tests {
    use ::sapling::zip32::ExtendedSpendingKey;
    use zcash_primitives::transaction::fees::zip317::FeeRule as Zip317FeeRule;
    use zcash_protocol::consensus::{Network, NetworkUpgrade, Parameters};
    use zip321::Payment;

    use super::*;
    use crate::{
        data_api::{anchor_retention::AnchorRetentionInterval, testing::FixedNotes},
        fees::{DustOutputPolicy, zip317::SingleOutputChangeStrategy},
        proposal::MaxTransactionSize,
    };

    /// The account the fixture serves.
    const ACCOUNT: u32 = 0;
    /// More selections than any of these tests makes before the selector stops; a run that
    /// reaches it is looping over the same selection.
    const SELECTION_LIMIT: usize = 4;

    /// A payment that a Sapling note of `SAPLING_NOTE_VALUE` covers alone, with change under
    /// the ZIP 317 dust threshold.
    const PAYMENT_VALUE: Zatoshis = Zatoshis::const_from_u64(47_000);
    /// The value of a Sapling note that covers `PAYMENT_VALUE` alone.
    const SAPLING_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(60_000);
    const SAPLING_NOTE_ID: u32 = 0;

    /// How a proposal failed.
    #[derive(Debug, PartialEq, Eq)]
    enum Failure {
        InsufficientFunds {
            available: Zatoshis,
            required: Zatoshis,
        },
        Selection(GreedyInputSelectorError),
    }

    fn standard_strategy() -> SingleOutputChangeStrategy<Zip317FeeRule, FixedNotes> {
        SingleOutputChangeStrategy::new(
            Zip317FeeRule::standard(),
            None,
            ShieldedPool::Sapling,
            DustOutputPolicy::default(),
        )
    }

    /// Checks that a send max moves no value from another shielded pool into Sapling from NU8.
    #[cfg(feature = "orchard")]
    #[test]
    fn send_max_moves_no_shielded_value_into_sapling_from_nu8() {
        const NOTE_ID: u32 = 1;
        let params = Network::TestNetwork;
        let nu8 = params.activation_height(NetworkUpgrade::Nu8).unwrap();
        let recipient = {
            let seed = [];
            let (_, sapling_address) = ExtendedSpendingKey::master(&seed)
                .expect("the master key of the empty seed is valid")
                .default_address();
            Address::from(sapling_address).to_zcash_address(&params)
        };
        let fee_rule = Zip317FeeRule::standard();
        for pool in [ShieldedPool::Orchard, ShieldedPool::Ironwood] {
            let wallet = FixedNotes::new(&[(pool, NOTE_ID, SAPLING_NOTE_VALUE)]);

            let result = {
                let spend_pools = [pool];
                let target_height = TargetHeight::from(nu8);
                let anchor_height = nu8 - 1;
                let mode = MaxSpendMode::Everything;
                let confirmations_policy = ConfirmationsPolicy::default();
                let recipient = recipient.clone();
                let payment_receiver = PaymentReceiver::Preferred;
                let memo = None;
                let locked_input_policy = LockedInputPolicy::Exclude;
                #[cfg(feature = "transparent-inputs")]
                let transparent = None;
                propose_send_max(
                    &params,
                    &wallet,
                    &fee_rule,
                    ACCOUNT,
                    &spend_pools,
                    target_height,
                    anchor_height,
                    mode,
                    confirmations_policy,
                    recipient,
                    payment_receiver,
                    memo,
                    &locked_input_policy,
                    #[cfg(feature = "transparent-inputs")]
                    transparent,
                )
            };

            assert!(
                matches!(
                    result,
                    Err(InputSelectorError::Proposal(
                        ProposalError::ShieldingPoolUnavailable(ShieldedPool::Sapling)
                    ))
                ),
                "{pool:?}: {result:?}"
            );
        }
    }

    /// Proposes a payment of `payment` to a Sapling address from `wallet` with
    /// `change_strategy` under the default spend policy, returning the ids of the notes spent,
    /// or how the proposal failed.
    fn propose_payment<S>(
        wallet: &FixedNotes,
        payment: Zatoshis,
        change_strategy: &S,
    ) -> Result<Vec<u32>, Failure>
    where
        S: ChangeStrategy<MetaSource = FixedNotes>,
        S::Error: Debug,
    {
        propose_payment_under(wallet, payment, change_strategy, &SpendPolicy::default())
    }

    /// Proposes a payment of `payment` to a Sapling address from `wallet` with
    /// `change_strategy` under `spend_policy`, returning the ids of the notes spent, or how
    /// the proposal failed.
    fn propose_payment_under<S>(
        wallet: &FixedNotes,
        payment: Zatoshis,
        change_strategy: &S,
        spend_policy: &SpendPolicy,
    ) -> Result<Vec<u32>, Failure>
    where
        S: ChangeStrategy<MetaSource = FixedNotes>,
        S::Error: Debug,
    {
        let params = Network::TestNetwork;
        let anchor_height = params
            .activation_height(NetworkUpgrade::Nu5)
            .expect("NU5 is active on testnet");
        let (_, recipient) = ExtendedSpendingKey::master(&[])
            .expect("the master key of the empty seed is valid")
            .default_address();
        let recipient = Address::from(recipient).to_zcash_address(&params);
        let request = TransactionRequest::new(vec![Payment::without_memo(recipient, payment)])
            .expect("a single payment is a valid request");

        GreedyInputSelector::new()
            .propose_transaction(
                &params,
                wallet,
                TargetHeight::from(anchor_height + 1),
                anchor_height,
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                ConfirmationsPolicy::default(),
                ACCOUNT,
                request,
                change_strategy,
                spend_policy,
                None,
                MaxTransactionSize::default(),
            )
            .map(|proposal| {
                proposal
                    .steps()
                    .iter()
                    .flat_map(|step| step.shielded_inputs())
                    .flat_map(|inputs| inputs.notes().iter().map(|n| *n.internal_note_id()))
                    .collect()
            })
            .map_err(|e| match e {
                InputSelectorError::InsufficientFunds {
                    available,
                    required,
                } => Failure::InsufficientFunds {
                    available,
                    required,
                },
                InputSelectorError::Selection(e) => Failure::Selection(e),
                other => panic!("unexpected input selection error: {other:?}"),
            })
    }

    /// The scenario in which the notes that the source returns first are too many to spend in one
    /// transaction within the ZIP 218 shielded action limits.
    mod action_limits {
        use assert_matches::assert_matches;
        use proptest::prelude::*;
        use zcash_primitives::transaction::fees::zip317::marginal_fee;
        use zcash_protocol::zip218::{GLOBAL_SHIELDED_BUDGET, SAPLING_BLOCK_IO_LIMIT};

        #[cfg(feature = "non-standard-fees")]
        use zcash_primitives::transaction::fees::zip317::{
            GRACE_ACTIONS, P2PKH_STANDARD_INPUT_SIZE,
        };

        use super::*;
        use crate::{data_api::testing::FixedNotesError, wallet::LockOwner};

        #[cfg(feature = "orchard")]
        use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};

        #[cfg(feature = "transparent-inputs")]
        use {
            transparent::{address::TransparentAddress, bundle::testing::arb_outpoint},
            zcash_address::unified::{PqP2shReceiver, PqScheme},
            zcash_primitives::transaction::fees::transparent::testing::SINGLE_KEY_INPUT_BYTES,
        };

        /// More small notes than one transaction can spend within the limits.
        const SMALL_NOTE_COUNT: u32 = 400;
        /// The number of large notes, listed after the small notes.
        const LARGE_NOTE_COUNT: u32 = 3;
        /// The smallest and largest value of a small note: each is worth well over its fee.
        const SMALL_VALUES: core::ops::RangeInclusive<u64> = 100_000..=200_000;
        /// The smallest and largest multiple of the small note value that the payment is: more
        /// small notes than the global shielded budget admits, and fewer than the wallet holds.
        const PAYMENT_MULTIPLES: core::ops::RangeInclusive<u64> = 340..=360;
        /// The smallest and largest amount by which a large note exceeds the payment: more than
        /// the fee of a transaction that spends one note, with change above the dust threshold,
        /// so that a large note covers the payment alone.
        const LARGE_EXCESSES: core::ops::RangeInclusive<u64> = 100_000..=1_000_000;
        /// More selections than the selector makes: the selection of the source, and the read of
        /// every spendable note once a limit applies.
        const LIMITED_SELECTION_LIMIT: usize = 8;

        /// `SMALL_NOTE_COUNT` notes of `small_value` in `pool`, then a note of each of
        /// `large_values` in `pool`, with consecutive ids.
        fn wallet(
            pool: ShieldedPool,
            small_value: Zatoshis,
            large_values: &[Zatoshis],
        ) -> FixedNotes {
            let small = (0..SMALL_NOTE_COUNT).map(|id| (pool, id, small_value));
            let large = large_values
                .iter()
                .zip(SMALL_NOTE_COUNT..)
                .map(|(value, id)| (pool, id, *value));
            let notes = small.chain(large).collect::<Vec<_>>();
            FixedNotes::new(&notes).with_selection_limit(LIMITED_SELECTION_LIMIT)
        }

        /// A shielded pool that a wallet can spend from at NU7.
        fn arb_pool() -> impl Strategy<Value = ShieldedPool> {
            #[cfg(feature = "orchard")]
            return prop_oneof![Just(ShieldedPool::Sapling), Just(ShieldedPool::Ironwood)];
            #[cfg(not(feature = "orchard"))]
            return Just(ShieldedPool::Sapling);
        }

        type ProposalResult = Result<
            Proposal<Zip317FeeRule, u32>,
            InputSelectorError<
                FixedNotesError,
                GreedyInputSelectorError,
                <Zip317FeeRule as FeeRule>::Error,
                u32,
            >,
        >;

        /// Proposes a payment of `payment` to a Sapling address from `wallet`, at the activation
        /// height of `upgrade` on testnet, under the default spend policy.
        fn propose_at(
            wallet: &FixedNotes,
            payment: Zatoshis,
            upgrade: NetworkUpgrade,
        ) -> ProposalResult {
            propose_under(wallet, payment, upgrade, &SpendPolicy::default())
        }

        /// Proposes a payment of `payment` to a Sapling address from `wallet`, at the activation
        /// height of `upgrade` on testnet, under `spend_policy`.
        fn propose_under(
            wallet: &FixedNotes,
            payment: Zatoshis,
            upgrade: NetworkUpgrade,
            spend_policy: &SpendPolicy,
        ) -> ProposalResult {
            propose_with(wallet, payment, upgrade, spend_policy, &standard_strategy())
        }

        /// Proposes a payment of `payment` to a Sapling address from `wallet`, at the activation
        /// height of `upgrade` on testnet, under `spend_policy`, with `change_strategy`.
        fn propose_with(
            wallet: &FixedNotes,
            payment: Zatoshis,
            upgrade: NetworkUpgrade,
            spend_policy: &SpendPolicy,
            change_strategy: &SingleOutputChangeStrategy<Zip317FeeRule, FixedNotes>,
        ) -> ProposalResult {
            let params = Network::TestNetwork;
            let target_height = params
                .activation_height(upgrade)
                .expect("the upgrade activates on testnet");
            let (_, recipient) = ExtendedSpendingKey::master(&[])
                .expect("the master key of the empty seed is valid")
                .default_address();
            let recipient = Address::from(recipient).to_zcash_address(&params);
            let request = TransactionRequest::new(vec![Payment::without_memo(recipient, payment)])
                .expect("a single payment is a valid request");

            propose_request(
                wallet,
                request,
                target_height,
                spend_policy,
                change_strategy,
            )
        }

        fn propose_request(
            wallet: &FixedNotes,
            request: TransactionRequest,
            target_height: BlockHeight,
            spend_policy: &SpendPolicy,
            change_strategy: &SingleOutputChangeStrategy<Zip317FeeRule, FixedNotes>,
        ) -> ProposalResult {
            GreedyInputSelector::new().propose_transaction(
                &Network::TestNetwork,
                wallet,
                TargetHeight::from(target_height),
                target_height - 1,
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                ConfirmationsPolicy::default(),
                ACCOUNT,
                request,
                change_strategy,
                spend_policy,
                None,
                MaxTransactionSize::BLOCK,
            )
        }

        fn spent_ids(proposal: &Proposal<Zip317FeeRule, u32>) -> Vec<u32> {
            proposal
                .steps()
                .iter()
                .flat_map(|step| step.shielded_inputs())
                .flat_map(|inputs| inputs.notes().iter().map(|n| *n.internal_note_id()))
                .collect()
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn regression_limit_selection_prices_the_lower_gross_value_candidate() {
            const IRONWOOD_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            const SAPLING_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(99_500);
            const PAYMENT: Zatoshis = Zatoshis::const_from_u64(32_470_500);
            const EXPECTED_FEE: Zatoshis = Zatoshis::const_from_u64(329_000);
            const IRONWOOD_SPENDS: u32 = 327;
            let policy =
                SpendPolicy::shielded_pools([ShieldedPool::Sapling, ShieldedPool::Ironwood]);

            // The two Sapling outputs are already charged for, so the Sapling spend can
            // displace an Ironwood spend and save more in fees than it loses in gross value.
            let ironwood_notes =
                (0..IRONWOOD_SPENDS).map(|id| (ShieldedPool::Ironwood, id, IRONWOOD_NOTE_VALUE));
            let sapling_note = (ShieldedPool::Sapling, IRONWOOD_SPENDS, SAPLING_NOTE_VALUE);
            let witness_notes = ironwood_notes
                .clone()
                .chain([sapling_note])
                .collect::<Vec<_>>();
            let all_notes = ironwood_notes
                .chain(
                    (IRONWOOD_SPENDS + 1..=IRONWOOD_SPENDS + 2)
                        .map(|id| (ShieldedPool::Ironwood, id, IRONWOOD_NOTE_VALUE)),
                )
                .chain([sapling_note])
                .collect::<Vec<_>>();

            let witness = propose_under(
                &FixedNotes::new(&witness_notes),
                PAYMENT,
                NetworkUpgrade::Nu7,
                &policy,
            )
            .expect("the smaller wallet can pay");
            let step = witness.steps().first();
            assert_eq!(step.input_count_in_pool(PoolType::SAPLING), 1);
            assert_eq!(
                step.input_count_in_pool(PoolType::IRONWOOD),
                IRONWOOD_SPENDS as usize
            );
            assert_eq!(step.balance().fee_required(), EXPECTED_FEE);
            witness
                .check_shielded_action_limits(&Network::TestNetwork)
                .unwrap();

            let proposal = propose_under(
                &FixedNotes::new(&all_notes),
                PAYMENT,
                NetworkUpgrade::Nu7,
                &policy,
            )
            .expect("adding spendable notes must not make the same payment impossible");
            proposal
                .check_shielded_action_limits(&Network::TestNetwork)
                .unwrap();
        }

        #[test]
        fn regression_limit_selection_can_replace_notes_to_avoid_dust_change() {
            const OLDER_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(90_000);
            const EXACT_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            const ONE_ZATOSHI_LARGER: Zatoshis = Zatoshis::const_from_u64(100_001);
            const PAYMENT: Zatoshis = Zatoshis::const_from_u64(29_502_000);
            const EXPECTED_FEE: Zatoshis = Zatoshis::const_from_u64(298_000);
            let larger_note_id = SMALL_NOTE_COUNT + SAPLING_SPENDS_WITHIN_LIMIT as u32;
            let exact_notes = newer_note_ids()
                .map(|id| (ShieldedPool::Sapling, id, EXACT_NOTE_VALUE))
                .collect::<Vec<_>>();
            let all_notes = (0..SMALL_NOTE_COUNT)
                .map(|id| (ShieldedPool::Sapling, id, OLDER_NOTE_VALUE))
                .chain(exact_notes.iter().copied())
                .chain(
                    [larger_note_id, larger_note_id + 1]
                        .map(|id| (ShieldedPool::Sapling, id, ONE_ZATOSHI_LARGER)),
                )
                .collect::<Vec<_>>();

            let witness = propose_at(&FixedNotes::new(&exact_notes), PAYMENT, NetworkUpgrade::Nu7)
                .expect("298 equal notes can pay exactly");
            let step = witness.steps().first();
            assert_eq!(step.balance().fee_required(), EXPECTED_FEE);
            assert_eq!(step.balance().total(), EXPECTED_FEE);
            witness
                .check_shielded_action_limits(&Network::TestNetwork)
                .unwrap();

            let proposal = propose_at(&FixedNotes::new(&all_notes), PAYMENT, NetworkUpgrade::Nu7)
                .expect("both larger notes can be replaced to avoid dust change");
            let step = proposal.steps().first();
            assert_eq!(step.balance().fee_required(), EXPECTED_FEE);
            assert_eq!(step.balance().total(), EXPECTED_FEE);
            proposal
                .check_shielded_action_limits(&Network::TestNetwork)
                .unwrap();
        }

        #[test]
        fn regression_limit_selection_retries_after_uncapped_dust_stall() {
            const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            const OLDEST_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(1_001);
            const PAYMENT: Zatoshis = Zatoshis::const_from_u64(29_502_000);
            let exp_fee = Zatoshis::const_from_u64(298_000);
            let notes = std::iter::once((ShieldedPool::Sapling, 0, OLDEST_NOTE_VALUE))
                .chain(newer_note_ids().map(|id| (ShieldedPool::Sapling, id, NOTE_VALUE)))
                .collect::<Vec<_>>();
            let wallet = FixedNotes::new(&notes);

            let proposal = propose_at(&wallet, PAYMENT, NetworkUpgrade::Nu7)
                .expect("dropping the oldest note funds the payment exactly");
            let step = proposal.steps().first();

            assert_eq!(
                step.input_count_in_pool(PoolType::SAPLING),
                SAPLING_SPENDS_WITHIN_LIMIT as usize
            );
            assert_eq!(step.balance().fee_required(), exp_fee);
            assert_eq!(step.balance().total(), exp_fee);
            proposal
                .check_shielded_action_limits(&Network::TestNetwork)
                .unwrap();
        }

        #[test]
        fn regression_limit_selection_uses_only_the_locks_needed() {
            const UNLOCKED_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            const LOCKED_VALUE: Zatoshis = Zatoshis::const_from_u64(20_000_000);
            const PAYMENT: Zatoshis = Zatoshis::const_from_u64(34_000_000);
            let locked_ids = [SMALL_NOTE_COUNT, SMALL_NOTE_COUNT + 1];
            let locked_notes = locked_ids.map(|id| (ShieldedPool::Sapling, id, LOCKED_VALUE));
            let unlocked_notes =
                (0..SMALL_NOTE_COUNT).map(|id| (ShieldedPool::Sapling, id, UNLOCKED_VALUE));
            let policy = SpendPolicy::shielded_pools([ShieldedPool::Sapling])
                .with_locked_input_policy(LockedInputPolicy::PreferUnlocked(
                    NonEmptyBTreeSet::singleton(LockOwner::new([1; 32])),
                ));

            let witness_notes = unlocked_notes
                .clone()
                .take(142)
                .chain([locked_notes[0]])
                .collect::<Vec<_>>();
            let witness_wallet =
                FixedNotes::new(&witness_notes).with_locked_notes(&locked_ids[..1]);
            let witness = propose_under(&witness_wallet, PAYMENT, NetworkUpgrade::Nu7, &policy)
                .expect("one lock and 142 unlocked notes can pay");
            assert_eq!(
                witness
                    .steps()
                    .first()
                    .input_count_in_pool(PoolType::SAPLING),
                143
            );
            witness
                .check_shielded_action_limits(&Network::TestNetwork)
                .unwrap();

            let all_notes = unlocked_notes.chain(locked_notes).collect::<Vec<_>>();
            let wallet = FixedNotes::new(&all_notes).with_locked_notes(&locked_ids);
            let proposal = propose_under(&wallet, PAYMENT, NetworkUpgrade::Nu7, &policy).unwrap();
            proposal
                .check_shielded_action_limits(&Network::TestNetwork)
                .unwrap();
            let spent_locks = spent_ids(&proposal)
                .into_iter()
                .filter(|id| locked_ids.contains(id))
                .count();
            assert_eq!(spent_locks, 1, "PreferUnlocked needed only one lock");

            // Filling the preferred tier to the spend cap first would leave no room for the one
            // lock that makes up the shortfall. The newer notes are worth more than the older
            // ones, so value-first selection within the preferred tier spends only the former.
            const OLDER_UNLOCKED_VALUE: Zatoshis = Zatoshis::const_from_u64(50_000);
            const CAP_LOCKED_VALUE: Zatoshis = Zatoshis::const_from_u64(16_000_000);
            const CAP_PAYMENT: Zatoshis = Zatoshis::const_from_u64(30_000_000);
            let locked_ids = [
                SMALL_NOTE_COUNT + SAPLING_SPENDS_WITHIN_LIMIT as u32,
                SMALL_NOTE_COUNT + SAPLING_SPENDS_WITHIN_LIMIT as u32 + 1,
            ];
            let locked_notes = locked_ids.map(|id| (ShieldedPool::Sapling, id, CAP_LOCKED_VALUE));
            let notes = (0..SMALL_NOTE_COUNT)
                .map(|id| (ShieldedPool::Sapling, id, OLDER_UNLOCKED_VALUE))
                .chain(newer_note_ids().map(|id| (ShieldedPool::Sapling, id, UNLOCKED_VALUE)))
                .chain(locked_notes)
                .collect::<Vec<_>>();
            let wallet = FixedNotes::new(&notes).with_locked_notes(&locked_ids);

            let proposal =
                propose_under(&wallet, CAP_PAYMENT, NetworkUpgrade::Nu7, &policy).unwrap();
            assert_eq!(
                proposal
                    .steps()
                    .first()
                    .input_count_in_pool(PoolType::SAPLING),
                143
            );
            let spent_locks = spent_ids(&proposal)
                .into_iter()
                .filter(|id| locked_ids.contains(id))
                .count();
            assert_eq!(
                spent_locks, 1,
                "PreferUnlocked admitted only the needed lock"
            );
        }

        #[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
        #[test]
        fn regression_limit_selection_retries_change_shape_after_pq_gather() {
            const PAYMENT: Zatoshis = Zatoshis::const_from_u64(32_620_000);
            const PQ_VALUE: Zatoshis = Zatoshis::const_from_u64(40_000_000);
            const OLD_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(50_000);
            const NEW_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            let params = Network::TestNetwork;
            let nu8 = params.activation_height(NetworkUpgrade::Nu8).unwrap();
            let commitment = [1; pq::COMMITMENT_BYTES];
            let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, commitment);
            let outpoint = OutPoint::new([1; 32], 0);
            let output = WalletTransparentOutput::from_pq_parts(
                outpoint,
                pq::Output::new(
                    PQ_VALUE,
                    pq::Scheme::BONSAI,
                    pq::Commitment::from_bytes(commitment),
                ),
                receiver,
                None,
                Some(ACCOUNT),
                None,
                None,
            )
            .unwrap()
            .with_known_input_size(SINGLE_KEY_INPUT_BYTES);
            let source = TransparentSpendPolicy::from_receivers(NonEmpty::singleton(
                TransparentReceiver::from(receiver),
            ));
            let policy =
                SpendPolicy::shielded_pools([ShieldedPool::Orchard]).with_transparent(source);
            let recipient = Address::Transparent(TransparentAddress::PublicKeyHash([2; 20]))
                .to_zcash_address(&params);
            let request =
                TransactionRequest::new(vec![Payment::without_memo(recipient, PAYMENT)]).unwrap();
            let orchard_spends = GLOBAL_SHIELDED_BUDGET - 2;
            let newer_notes = (SMALL_NOTE_COUNT..)
                .take(GLOBAL_SHIELDED_BUDGET)
                .map(|id| (ShieldedPool::Orchard, id, NEW_NOTE_VALUE))
                .collect::<Vec<_>>();

            let witness_wallet = FixedNotes::new(&newer_notes[..orchard_spends])
                .with_transparent_outputs(vec![output.clone()]);
            let witness = propose_request(
                &witness_wallet,
                request.clone(),
                nu8,
                &policy,
                &standard_strategy(),
            )
            .expect("328 Orchard spends and one padded Ironwood change bundle fit");
            let step = witness.steps().first();
            assert_eq!(step.input_count_in_pool(PoolType::ORCHARD), orchard_spends);
            assert_eq!(step.change_count_in_pool(PoolType::IRONWOOD), 1);
            witness.check_shielded_action_limits(&params).unwrap();

            let all_notes = (0..SMALL_NOTE_COUNT)
                .map(|id| (ShieldedPool::Orchard, id, OLD_NOTE_VALUE))
                .chain(newer_notes)
                .collect::<Vec<_>>();
            let wallet = FixedNotes::new(&all_notes).with_transparent_outputs(vec![output]);
            let result = propose_request(&wallet, request, nu8, &policy, &standard_strategy());
            assert!(!wallet.transparent_gathers().is_empty());
            let proposal = result.expect("the PQ gather changes where the proposal sends change");
            proposal.check_shielded_action_limits(&params).unwrap();
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn a_selection_beyond_a_limit_can_skip_an_expensive_bundle() {
            // Three slots remain after the Ironwood spends. One Sapling spend would use
            // all three without paying enough; two Orchard spends and their change fit.
            const REMAINING_ACTIONS: usize = 3;
            const IRONWOOD_SPENDS: usize = GLOBAL_SHIELDED_BUDGET - REMAINING_ACTIONS;
            const OLDER_IRONWOOD_COUNT: usize = REMAINING_ACTIONS + 1;
            const IRONWOOD_VALUE: Zatoshis = Zatoshis::const_from_u64(10_000_000);
            const SAPLING_VALUE: Zatoshis = Zatoshis::const_from_u64(9_000_000);
            const ORCHARD_VALUE: Zatoshis = Zatoshis::const_from_u64(8_000_000);
            const OLDER_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            const REMAINING_PAYMENT: Zatoshis = Zatoshis::const_from_u64(13_000_000);

            let params = Network::TestNetwork;
            let nu7 = params.activation_height(NetworkUpgrade::Nu7).unwrap();
            let usk =
                UnifiedSpendingKey::from_seed(&params, &[0; 32], zip32::AccountId::ZERO).unwrap();
            let (recipient, _) = usk
                .to_unified_full_viewing_key()
                .default_address(UnifiedAddressRequest::ORCHARD)
                .unwrap();
            let recipient = Address::from(recipient).to_zcash_address(&params);
            let payment =
                ((IRONWOOD_VALUE * IRONWOOD_SPENDS).unwrap() + REMAINING_PAYMENT).unwrap();
            let request =
                TransactionRequest::new(vec![Payment::without_memo(recipient, payment)]).unwrap();

            let notes =
                std::iter::repeat_n((ShieldedPool::Ironwood, OLDER_VALUE), OLDER_IRONWOOD_COUNT)
                    .chain(std::iter::repeat_n(
                        (ShieldedPool::Ironwood, IRONWOOD_VALUE),
                        IRONWOOD_SPENDS,
                    ))
                    .chain([
                        (ShieldedPool::Sapling, SAPLING_VALUE),
                        (ShieldedPool::Orchard, ORCHARD_VALUE),
                        (ShieldedPool::Orchard, ORCHARD_VALUE),
                    ])
                    .zip(0..)
                    .map(|((pool, value), id)| (pool, id, value))
                    .collect::<Vec<_>>();
            let wallet = FixedNotes::new(&notes).with_selection_limit(LIMITED_SELECTION_LIMIT);

            let proposal = propose_request(
                &wallet,
                request,
                nu7,
                &SpendPolicy::default(),
                &standard_strategy(),
            )
            .unwrap();

            let step = proposal.steps().first();
            assert_eq!(step.input_count_in_pool(PoolType::SAPLING), 0);
            assert_eq!(step.input_count_in_pool(PoolType::ORCHARD), 2);
            assert_eq!(
                step.input_count_in_pool(PoolType::IRONWOOD),
                IRONWOOD_SPENDS
            );
            assert_eq!(step.change_count_in_pool(PoolType::ORCHARD), 1);
            assert!(proposal.check_shielded_action_limits(&params).is_ok());
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn a_selection_beyond_a_limit_can_drop_the_ironwood_bundle() {
            // The oldest-first selection uses enough Ironwood notes that retaining their
            // old padding would leave fewer than SAPLING_SPENDS_WITHIN_LIMIT Sapling spends.
            const OLDER_SAPLING_COUNT: u32 = 310;
            const OLDER_IRONWOOD_COUNT: u32 = 80;
            const OLDER_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            const NEWER_VALUE: Zatoshis = Zatoshis::const_from_u64(125_000);
            let params = Network::TestNetwork;
            let nu7 = params.activation_height(NetworkUpgrade::Nu7).unwrap();
            let newer_net = (NEWER_VALUE - marginal_fee(&params, nu7)).unwrap();
            let payment = (newer_net * SAPLING_SPENDS_WITHIN_LIMIT).unwrap();
            let notes = std::iter::repeat_n(
                (ShieldedPool::Sapling, OLDER_VALUE),
                OLDER_SAPLING_COUNT as usize,
            )
            .chain(std::iter::repeat_n(
                (ShieldedPool::Ironwood, OLDER_VALUE),
                OLDER_IRONWOOD_COUNT as usize,
            ))
            .chain(std::iter::repeat_n(
                (ShieldedPool::Sapling, NEWER_VALUE),
                SAPLING_SPENDS_WITHIN_LIMIT as usize,
            ))
            .zip(0..)
            .map(|((pool, value), id)| (pool, id, value))
            .collect::<Vec<_>>();
            let wallet = FixedNotes::new(&notes).with_selection_limit(LIMITED_SELECTION_LIMIT);

            let proposal = propose_at(&wallet, payment, NetworkUpgrade::Nu7).unwrap();

            let step = proposal.steps().first();
            assert_eq!(
                step.input_count_in_pool(PoolType::SAPLING),
                SAPLING_SPENDS_WITHIN_LIMIT as usize
            );
            assert_eq!(step.input_count_in_pool(PoolType::IRONWOOD), 0);
            assert_eq!(step.change_count_in_pool(PoolType::IRONWOOD), 0);
            assert!(proposal.check_shielded_action_limits(&params).is_ok());
        }

        /// A small note value, a payment of more small notes than the Sapling limit admits, and
        /// the values of the large notes, each of which covers the payment alone.
        fn arb_payment_and_notes() -> impl Strategy<Value = (Zatoshis, Zatoshis, Vec<Zatoshis>)> {
            (SMALL_VALUES, PAYMENT_MULTIPLES).prop_flat_map(|(small_value, multiple)| {
                let payment = small_value * multiple;
                let large_values = prop::collection::vec(
                    LARGE_EXCESSES
                        .prop_map(move |excess| Zatoshis::const_from_u64(payment + excess)),
                    LARGE_NOTE_COUNT as usize,
                );
                (
                    Just(Zatoshis::const_from_u64(small_value)),
                    Just(Zatoshis::const_from_u64(payment)),
                    large_values,
                )
            })
        }

        /// The outputs of a Sapling payment with Sapling change, or with the padding of a
        /// bundle without change.
        const SAPLING_PAYMENT_OUTPUTS: u64 = 2;
        /// The Sapling spends that a transaction with `SAPLING_PAYMENT_OUTPUTS` can hold within
        /// the Sapling limit.
        const SAPLING_SPENDS_WITHIN_LIMIT: u64 =
            SAPLING_BLOCK_IO_LIMIT as u64 - SAPLING_PAYMENT_OUTPUTS;
        /// The smallest and largest number of marginal fees by which the payment falls short of
        /// the value of `SAPLING_SPENDS_WITHIN_LIMIT` small notes: more than the fee for the
        /// outputs, and less than the fee for the spends.
        #[cfg(any(feature = "orchard", feature = "non-standard-fees"))]
        const RAW_REACH_SHORTFALL_FEES: core::ops::RangeInclusive<u64> =
            8..=SAPLING_SPENDS_WITHIN_LIMIT / 2;

        /// A small note value; a payment that the value of `SAPLING_SPENDS_WITHIN_LIMIT` small
        /// notes reaches, and their value less their fees does not; and the value of a note
        /// that covers the payment alone.
        #[cfg(feature = "orchard")]
        fn arb_payment_within_raw_reach() -> impl Strategy<Value = (Zatoshis, Zatoshis, Zatoshis)> {
            let params = Network::TestNetwork;
            let nu7 = params.activation_height(NetworkUpgrade::Nu7).unwrap();
            let marginal = marginal_fee(&params, nu7).into_u64();
            (SMALL_VALUES, RAW_REACH_SHORTFALL_FEES, LARGE_EXCESSES).prop_map(
                move |(small_value, shortfall_fees, excess)| {
                    let payment =
                        small_value * SAPLING_SPENDS_WITHIN_LIMIT - shortfall_fees * marginal;
                    (
                        Zatoshis::const_from_u64(small_value),
                        Zatoshis::const_from_u64(payment),
                        Zatoshis::const_from_u64(payment + excess),
                    )
                },
            )
        }

        /// The ids of the notes of [`exact_payment_notes`] that pay the payment exactly.
        fn newer_note_ids() -> impl Iterator<Item = u32> {
            SMALL_NOTE_COUNT..SMALL_NOTE_COUNT + SAPLING_SPENDS_WITHIN_LIMIT as u32
        }

        /// `SMALL_NOTE_COUNT` notes of `older_value` in `pool`, then `SAPLING_SPENDS_WITHIN_LIMIT`
        /// notes of `newer_value` in `pool`, with consecutive ids.
        fn exact_payment_notes(
            pool: ShieldedPool,
            older_value: Zatoshis,
            newer_value: Zatoshis,
        ) -> impl Iterator<Item = (ShieldedPool, u32, Zatoshis)> {
            let older = (0..SMALL_NOTE_COUNT).map(move |id| (pool, id, older_value));
            let newer = newer_note_ids().map(move |id| (pool, id, newer_value));
            older.chain(newer)
        }

        /// An older note value, a newer note value, and the payment that
        /// `SAPLING_SPENDS_WITHIN_LIMIT` newer notes pay exactly with the fee for their spends,
        /// at NU7 on testnet. The older notes are worth less, so that the oldest-first selection
        /// breaks the Sapling limit.
        fn arb_exact_payment() -> impl Strategy<Value = (Zatoshis, Zatoshis, Zatoshis)> {
            let params = Network::TestNetwork;
            let nu7 = params.activation_height(NetworkUpgrade::Nu7).unwrap();
            let marginal = marginal_fee(&params, nu7).into_u64();
            SMALL_VALUES.prop_flat_map(move |newer_value| {
                (SMALL_VALUES.start() / 2..newer_value).prop_map(move |older_value| {
                    let payment = (newer_value - marginal) * SAPLING_SPENDS_WITHIN_LIMIT;
                    (
                        Zatoshis::const_from_u64(older_value),
                        Zatoshis::const_from_u64(newer_value),
                        Zatoshis::const_from_u64(payment),
                    )
                })
            })
        }

        proptest! {
            // Each case balances selections of hundreds of notes.
            #![proptest_config(ProptestConfig::with_cases(16))]

            #[test]
            fn a_selection_beyond_a_limit_is_replaced_by_the_most_valuable_note(
                pool in arb_pool(),
                (small_value, payment, large_values) in arb_payment_and_notes(),
            ) {
                let wallet = wallet(pool, small_value, &large_values);
                // The most valuable large note, and the first of equal value.
                let (exp_index, _) = large_values
                    .iter()
                    .enumerate()
                    .rev()
                    .max_by_key(|(_, value)| **value)
                    .unwrap();
                let exp_spent = vec![SMALL_NOTE_COUNT + u32::try_from(exp_index).unwrap()];

                let proposal = propose_at(&wallet, payment, NetworkUpgrade::Nu7);

                let proposal = proposal.unwrap();
                prop_assert_eq!(spent_ids(&proposal), exp_spent);
                prop_assert!(proposal.check_shielded_action_limits(&Network::TestNetwork).is_ok());
            }

            /// When the notes within the limits cannot pay, a post-quantum output that the spend
            /// policy admits pays instead.
            #[cfg(feature = "transparent-inputs")]
            #[test]
            fn a_pq_output_pays_when_the_notes_within_the_limits_cannot(
                (small_value, payment, large_values) in arb_payment_and_notes(),
                pq_commitment in any::<[u8; pq::COMMITMENT_BYTES]>(),
                pq_outpoint in arb_outpoint(),
                payment_key_hash in any::<[u8; 20]>(),
            ) {
                let params = Network::TestNetwork;
                let nu8 = params.activation_height(NetworkUpgrade::Nu8).unwrap();
                let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, pq_commitment);
                let coin = pq::Output::new(
                    large_values[0],
                    pq::Scheme::BONSAI,
                    pq::Commitment::from_bytes(pq_commitment),
                );
                let pq_output = WalletTransparentOutput::from_pq_parts(
                    pq_outpoint.clone(), coin, receiver, None, Some(ACCOUNT), None, None,
                )
                .unwrap()
                .with_known_input_size(SINGLE_KEY_INPUT_BYTES);
                let notes = (0..SMALL_NOTE_COUNT)
                    .map(|id| (ShieldedPool::Sapling, id, small_value))
                    .collect::<Vec<_>>();
                let wallet = FixedNotes::new(&notes)
                    .with_selection_limit(LIMITED_SELECTION_LIMIT)
                    .with_transparent_outputs(vec![pq_output]);
                let source = TransparentSpendPolicy::from_receivers(NonEmpty::singleton(
                    TransparentReceiver::from(receiver),
                ));
                let spend_policy =
                    SpendPolicy::shielded_pools([ShieldedPool::Sapling]).with_transparent(source);
                let recipient = Address::Transparent(TransparentAddress::PublicKeyHash(
                    payment_key_hash,
                ))
                .to_zcash_address(&params);
                let request =
                    TransactionRequest::new(vec![Payment::without_memo(recipient, payment)])
                        .unwrap();

                let proposal = GreedyInputSelector::new().propose_transaction(
                    &params,
                    &wallet,
                    TargetHeight::from(nu8),
                    nu8 - 1,
                    &PoolMigrationParams::new(
                        zcash_protocol::zip318::BlockSpacing::UNIFORM,
                        AnchorRetentionInterval::ZIP_318,
                    ),
                    ConfirmationsPolicy::MIN,
                    ACCOUNT,
                    request,
                    &standard_strategy(),
                    &spend_policy,
                    None,
                    MaxTransactionSize::BLOCK,
                );

                let proposal = proposal.unwrap();
                let spends_pq_output = proposal.steps().head.transparent_inputs().iter().any(
                    |input| input.outpoint() == &pq_outpoint,
                );
                prop_assert!(spends_pq_output);
                prop_assert!(proposal.check_shielded_action_limits(&params).is_ok());
            }

            /// A selection within the limits prices a pool's notes against their own fees, so
            /// it does not combine pools when one note of a later pool pays alone.
            #[cfg(feature = "orchard")]
            #[test]
            fn a_selection_beyond_a_limit_does_not_cross_pools_needlessly(
                (small_value, payment, large_value) in arb_payment_within_raw_reach(),
            ) {
                let small = (0..SMALL_NOTE_COUNT).map(|id| (ShieldedPool::Sapling, id, small_value));
                let large = (ShieldedPool::Ironwood, SMALL_NOTE_COUNT, large_value);
                let notes = small.chain([large]).collect::<Vec<_>>();
                let wallet = FixedNotes::new(&notes).with_selection_limit(LIMITED_SELECTION_LIMIT);
                let exp_spent = vec![SMALL_NOTE_COUNT];

                let proposal = propose_at(&wallet, payment, NetworkUpgrade::Nu7);

                prop_assert_eq!(spent_ids(&proposal.unwrap()), exp_spent);
            }

            /// A selection within the limits draws on the lock tier that the locked-input
            /// policy prefers when that tier pays alone.
            #[test]
            fn a_selection_beyond_a_limit_keeps_the_preferred_lock_tier(
                (small_value, payment, large_values) in arb_payment_and_notes(),
                prefers_locked in any::<bool>(),
                lock_owner in any::<[u8; 32]>().prop_map(LockOwner::new),
            ) {
                // Two large notes that each pay alone; the less valuable is in the preferred tier.
                let mut large_values = large_values[..2].to_vec();
                large_values.sort();
                let preferred_id = SMALL_NOTE_COUNT;
                let other_id = SMALL_NOTE_COUNT + 1;
                let small = (0..SMALL_NOTE_COUNT).map(|id| (ShieldedPool::Sapling, id, small_value));
                let large = [
                    (ShieldedPool::Sapling, preferred_id, large_values[0]),
                    (ShieldedPool::Sapling, other_id, large_values[1]),
                ];
                let notes = small.chain(large).collect::<Vec<_>>();
                let locked_id = if prefers_locked { preferred_id } else { other_id };
                let wallet = FixedNotes::new(&notes)
                    .with_selection_limit(LIMITED_SELECTION_LIMIT)
                    .with_locked_notes(&[locked_id]);
                let owners = NonEmptyBTreeSet::singleton(lock_owner);
                let policy = if prefers_locked {
                    LockedInputPolicy::PreferLocked(owners)
                } else {
                    LockedInputPolicy::PreferUnlocked(owners)
                };
                let spend_policy = SpendPolicy::default().with_locked_input_policy(policy);
                let exp_spent = vec![preferred_id];

                let proposal = propose_under(&wallet, payment, NetworkUpgrade::Nu7, &spend_policy);

                prop_assert_eq!(spent_ids(&proposal.unwrap()), exp_spent);
            }

            /// Under a policy that prefers unlocked notes, a selection within the limits spends
            /// unlocked notes that pay the payment and its fee exactly, rather than a locked
            /// note that pays alone.
            #[test]
            fn a_selection_beyond_a_limit_spends_unlocked_notes_that_pay_exactly(
                (older_value, newer_value, payment) in arb_exact_payment(),
                locked_excess in LARGE_EXCESSES,
                lock_owner in any::<[u8; 32]>().prop_map(LockOwner::new),
            ) {
                let locked_value = Zatoshis::const_from_u64(payment.into_u64() + locked_excess);
                let locked_id = SMALL_NOTE_COUNT + SAPLING_SPENDS_WITHIN_LIMIT as u32;
                let notes = exact_payment_notes(ShieldedPool::Sapling, older_value, newer_value)
                    .chain([(ShieldedPool::Sapling, locked_id, locked_value)])
                    .collect::<Vec<_>>();
                let wallet = FixedNotes::new(&notes)
                    .with_selection_limit(LIMITED_SELECTION_LIMIT)
                    .with_locked_notes(&[locked_id]);
                let owners = NonEmptyBTreeSet::singleton(lock_owner);
                let spend_policy = SpendPolicy::default()
                    .with_locked_input_policy(LockedInputPolicy::PreferUnlocked(owners));
                let exp_spent = newer_note_ids().collect::<BTreeSet<_>>();

                let proposal = propose_under(&wallet, payment, NetworkUpgrade::Nu7, &spend_policy);

                let spent = spent_ids(&proposal.unwrap()).into_iter().collect::<BTreeSet<_>>();
                prop_assert_eq!(spent, exp_spent);
            }

            /// A selection within the limits spends notes of one pool that pay the payment and
            /// its fee exactly, rather than combining them with a note of another pool.
            #[cfg(feature = "orchard")]
            #[test]
            fn a_selection_beyond_a_limit_does_not_cross_pools_for_an_exact_payment(
                (older_value, newer_value, payment) in arb_exact_payment(),
                ironwood_value in (1..=*SMALL_VALUES.start()).prop_map(Zatoshis::const_from_u64),
            ) {
                let ironwood_id = SMALL_NOTE_COUNT + SAPLING_SPENDS_WITHIN_LIMIT as u32;
                let notes = exact_payment_notes(ShieldedPool::Sapling, older_value, newer_value)
                    .chain([(ShieldedPool::Ironwood, ironwood_id, ironwood_value)])
                    .collect::<Vec<_>>();
                let wallet = FixedNotes::new(&notes).with_selection_limit(LIMITED_SELECTION_LIMIT);
                let exp_spent = newer_note_ids().collect::<BTreeSet<_>>();

                let proposal = propose_at(&wallet, payment, NetworkUpgrade::Nu7);

                let spent = spent_ids(&proposal.unwrap()).into_iter().collect::<BTreeSet<_>>();
                prop_assert_eq!(spent, exp_spent);
            }

            /// A selection within the limits prices notes with the fee rule of the change
            /// strategy, so notes that are economic under that rule stay selectable.
            #[cfg(feature = "non-standard-fees")]
            #[test]
            fn a_selection_beyond_a_limit_uses_the_fee_rule_of_the_strategy(
                shortfall_fees in RAW_REACH_SHORTFALL_FEES,
            ) {
                /// The marginal fee of the fee rule: less than the standard one.
                const MARGINAL_FEE: Zatoshis = Zatoshis::const_from_u64(100);
                /// The value of the newer notes: above `MARGINAL_FEE` and below the standard
                /// marginal fee.
                const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(750);
                /// The value of the older notes: less than `NOTE_VALUE` by more than the payment
                /// leaves the newer notes after their fees.
                const OLDER_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(600);
                let fee_rule = Zip317FeeRule::non_standard(
                    MARGINAL_FEE,
                    GRACE_ACTIONS,
                    P2PKH_STANDARD_INPUT_SIZE,
                    P2PKH_STANDARD_OUTPUT_SIZE,
                )
                .unwrap();
                let change_strategy = SingleOutputChangeStrategy::new(
                    fee_rule,
                    None,
                    ShieldedPool::Sapling,
                    DustOutputPolicy::default(),
                );
                // `SAPLING_SPENDS_WITHIN_LIMIT` newer notes pay the payment and their fees, and as
                // many older notes do not, so the oldest-first selection breaks the limit.
                let newer_net = (NOTE_VALUE - MARGINAL_FEE).unwrap();
                let payment = ((newer_net * SAPLING_SPENDS_WITHIN_LIMIT).unwrap()
                    - (MARGINAL_FEE * shortfall_fees).unwrap())
                .unwrap();
                let notes = (0..SMALL_NOTE_COUNT)
                    .map(|id| (ShieldedPool::Sapling, id, OLDER_NOTE_VALUE))
                    .chain(newer_note_ids().map(|id| (ShieldedPool::Sapling, id, NOTE_VALUE)))
                    .collect::<Vec<_>>();
                let wallet = FixedNotes::new(&notes).with_selection_limit(LIMITED_SELECTION_LIMIT);

                let proposal = propose_with(
                    &wallet,
                    payment,
                    NetworkUpgrade::Nu7,
                    &SpendPolicy::default(),
                    &change_strategy,
                );

                let proposal = proposal.unwrap();
                prop_assert!(proposal.check_shielded_action_limits(&Network::TestNetwork).is_ok());
            }

            #[test]
            fn before_nu7_the_selection_of_the_source_is_kept(
                pool in arb_pool(),
                (small_value, payment, large_values) in arb_payment_and_notes(),
            ) {
                let wallet = wallet(pool, small_value, &large_values);

                let proposal = propose_at(&wallet, payment, NetworkUpgrade::Nu6_3);

                let spent = spent_ids(&proposal.unwrap());
                prop_assert!(spent.iter().all(|id| *id < SMALL_NOTE_COUNT));
                prop_assert!(spent.len() > GLOBAL_SHIELDED_BUDGET);
            }

            #[test]
            fn a_payment_that_only_too_many_notes_cover_is_rejected(
                pool in arb_pool(),
                (small_value, payment, _) in arb_payment_and_notes(),
            ) {
                let wallet = wallet(pool, small_value, &[]);

                let proposal = propose_at(&wallet, payment, NetworkUpgrade::Nu7);

                assert_matches!(
                    proposal,
                    Err(InputSelectorError::Proposal(ProposalError::ShieldedActionLimitExceeded(_)))
                );
            }
        }

        #[test]
        fn a_large_mixed_lock_scope_bounds_shape_checks() {
            const UNLOCKED_NOTES: u32 = 4_000;
            const LOCKED_VALUE: Zatoshis = Zatoshis::const_from_u64(300_000);
            const UNLOCKED_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            let cap = SAPLING_BLOCK_IO_LIMIT - SAPLING_PAYMENT_OUTPUTS as usize;
            let exp_locked_count = cap - 2;
            let target = ((LOCKED_VALUE * exp_locked_count).unwrap() + UNLOCKED_VALUE).unwrap();
            let locked = (0..cap as u32).collect::<BTreeSet<_>>();
            let notes = locked
                .iter()
                .map(|&id| (ShieldedPool::Sapling, id, LOCKED_VALUE))
                .chain(
                    (cap as u32..cap as u32 + UNLOCKED_NOTES)
                        .map(|id| (ShieldedPool::Sapling, id, UNLOCKED_VALUE)),
                )
                .collect::<Vec<_>>();
            let pools = [ShieldedPool::Sapling];
            let candidates = FixedNotes::new(&notes)
                .select_spendable_notes(
                    ACCOUNT,
                    TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                    &pools,
                    TargetHeight::from(BlockHeight::from_u32(1)),
                    ConfirmationsPolicy::default(),
                    &[],
                    LockFilter::Policy(&LockedInputPolicy::Exclude),
                )
                .unwrap();

            let mut shape_checks = 0;
            let (selection, reached) = select_within_action_limits::<_, BalanceError>(
                &candidates,
                |_| false,
                &pools,
                Some(&locked),
                target,
                ReplacementSearch::AtActionLimit,
                |spends| {
                    shape_checks += 1;
                    Ok(spends[pool_index(ShieldedPool::Sapling)] <= cap)
                },
            )
            .unwrap();

            assert!(reached);
            assert_eq!(selection.total_value().unwrap(), target);
            assert_eq!(
                selection
                    .sapling()
                    .iter()
                    .filter(|note| locked.contains(note.internal_note_id()))
                    .count(),
                exp_locked_count,
            );
            // At most `cap` attempts, with one check per accepted spend and at most one
            // rejection per attempt: subsequent notes cannot change that rejected shape.
            assert!(shape_checks <= cap * (cap + 1), "{shape_checks} checks");
        }

        /// The largest number of notes that the oracle of the selection enumerates the subsets of.
        const MAX_ENUMERATED_NOTES: usize = 10;
        /// The largest spend count per pool that the linear limits admit.
        const MAX_POOL_CAP: usize = 4;
        /// The largest total spend count that the linear limits admit.
        const MAX_GLOBAL_CAP: usize = 6;
        /// The largest value of a note of the enumerated sets.
        const MAX_NOTE_VALUE: u64 = 10_000;
        /// More than the value of any enumerated set.
        const MAX_TARGET: u64 = MAX_ENUMERATED_NOTES as u64 * MAX_NOTE_VALUE + 1;

        /// The shielded pools that a wallet can hold notes in.
        fn all_pools() -> Vec<ShieldedPool> {
            #[cfg(feature = "orchard")]
            return vec![
                ShieldedPool::Sapling,
                ShieldedPool::Orchard,
                ShieldedPool::Ironwood,
            ];
            #[cfg(not(feature = "orchard"))]
            return vec![ShieldedPool::Sapling];
        }

        /// At most `MAX_ENUMERATED_NOTES` notes in any of the pools, with distinct ids.
        fn arb_small_note_set() -> impl Strategy<Value = Vec<(ShieldedPool, u32, Zatoshis)>> {
            prop::collection::vec(
                (prop::sample::select(all_pools()), 1..=MAX_NOTE_VALUE),
                0..=MAX_ENUMERATED_NOTES,
            )
            .prop_map(|notes| {
                notes
                    .into_iter()
                    .zip(0u32..)
                    .map(|((pool, value), id)| (pool, id, Zatoshis::const_from_u64(value)))
                    .collect()
            })
        }

        proptest! {
            #[test]
            fn a_single_pool_greedy_prefix_covers_zip317_fees_with_the_fewest_spends(
                values in prop::collection::vec(1..=MAX_NOTE_VALUE, 0..=MAX_ENUMERATED_NOTES),
                cap in 0..=MAX_ENUMERATED_NOTES,
                payment in 1..=MAX_TARGET,
            ) {
                let params = Network::TestNetwork;
                let nu7 = params.activation_height(NetworkUpgrade::Nu7).unwrap();
                let fee_rule = Zip317FeeRule::standard();
                let dust_floor = marginal_fee(&params, nu7).into_u64();
                let targets = (0..=cap)
                    .map(|count| {
                        let fee = fee_rule
                            .fee_required(&params, nu7, [], [], count, SAPLING_PAYMENT_OUTPUTS as usize, 0, 0)
                            .unwrap();
                        payment + fee.into_u64()
                    })
                    .collect::<Vec<_>>();
                let dust_feasible = |change: u64| change == 0 || change >= dust_floor;
                let pools = [ShieldedPool::Sapling];
                let notes = values
                    .iter()
                    .zip(0u32..)
                    .map(|(&value, id)| (ShieldedPool::Sapling, id, Zatoshis::const_from_u64(value)))
                    .collect::<Vec<_>>();
                let candidates = FixedNotes::new(&notes)
                    .select_spendable_notes(
                        ACCOUNT,
                        TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                        &pools,
                        TargetHeight::from(nu7),
                        ConfirmationsPolicy::default(),
                        &[],
                        LockFilter::Policy(&LockedInputPolicy::Exclude),
                    )
                    .unwrap();

                // Use an unreachable target to obtain all greedy prefixes, without swaps.
                let (selection, _) = select_within_action_limits::<_, BalanceError>(
                    &candidates,
                    |_| false,
                    &pools,
                    None,
                    Zatoshis::const_from_u64(MAX_TARGET),
                    ReplacementSearch::AtActionLimit,
                    |spends| Ok(spends[pool_index(ShieldedPool::Sapling)] <= cap),
                )
                .unwrap();
                let prefix_values = selection.sapling().iter().scan(0u64, |total, note| {
                    *total += note.note_value().unwrap().into_u64();
                    Some(*total)
                });
                let prefix_change = std::iter::once(0)
                    .chain(prefix_values)
                    .zip(&targets)
                    .map(|(total, &target)| total.checked_sub(target))
                    .collect::<Vec<_>>();

                let mut exp_fewest_covering = None;
                let mut exp_fewest_feasible = None;
                for subset in 0u32..1 << values.len() {
                    let count = subset.count_ones() as usize;
                    let Some(&target) = targets.get(count) else {
                        continue;
                    };
                    let total = values
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| subset & (1 << index) != 0)
                        .map(|(_, value)| value)
                        .sum::<u64>();
                    if let Some(change) = total.checked_sub(target) {
                        exp_fewest_covering = Some(exp_fewest_covering.map_or(count, |k: usize| k.min(count)));
                        if dust_feasible(change) {
                            exp_fewest_feasible = Some(exp_fewest_feasible.map_or(count, |k: usize| k.min(count)));
                        }
                        // If a subset leaves non-dust change, the same-length greedy prefix does too.
                        if change >= dust_floor {
                            prop_assert!(prefix_change[count].is_some_and(|greedy| greedy >= dust_floor));
                        }
                    }
                }

                let fewest_covering = prefix_change.iter().position(Option::is_some);
                prop_assert_eq!(fewest_covering, exp_fewest_covering);
                // Exact alternatives can leave a dust remainder in the greedy prefix.
                // The fee-covering minimum is also the dust-feasible minimum if it passes the dust check.
                if let Some(count) = fewest_covering
                    && prefix_change[count].is_some_and(dust_feasible)
                {
                    prop_assert_eq!(Some(count), exp_fewest_feasible);
                }
            }

            #[test]
            fn under_linear_limits_the_selection_reaches_the_target_if_any_selection_does(
                notes in arb_small_note_set(),
                caps in prop::array::uniform3(0..=MAX_POOL_CAP),
                global_cap in 0..=MAX_GLOBAL_CAP,
                target in (0..=MAX_TARGET).prop_map(Zatoshis::const_from_u64),
            ) {
                let wallet = FixedNotes::new(&notes);
                let pools = all_pools();
                let candidates = wallet
                    .select_spendable_notes(
                        ACCOUNT,
                        TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                        &pools,
                        TargetHeight::from(BlockHeight::from_u32(1)),
                        ConfirmationsPolicy::default(),
                        &[],
                        LockFilter::Policy(&LockedInputPolicy::Exclude),
                    )
                    .unwrap();
                let fits_counts = |spends: &PoolCounts| {
                    spends.iter().zip(caps).all(|(count, cap)| *count <= cap)
                        && spends.iter().sum::<usize>() <= global_cap
                };
                // Whether some selection of the notes fits the limits and reaches the target.
                let exp_reachable = (0u32..1 << notes.len()).any(|subset| {
                    let chosen = notes
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| subset & (1 << index) != 0);
                    let mut spends = PoolCounts::default();
                    let mut total = 0u64;
                    for (_, (pool, _, value)) in chosen {
                        spends[pool_index(*pool)] += 1;
                        total += value.into_u64();
                    }
                    fits_counts(&spends) && total >= target.into_u64()
                });

                let (selection, reached) = select_within_action_limits::<_, BalanceError>(
                    &candidates,
                    |_| false,
                    &pools,
                    None,
                    target,
                    ReplacementSearch::AtActionLimit,
                    |spends| Ok(fits_counts(spends)),
                )
                .unwrap();

                let mut spends = PoolCounts::default();
                spends[pool_index(ShieldedPool::Sapling)] = selection.sapling().len();
                #[cfg(feature = "orchard")]
                {
                    spends[pool_index(ShieldedPool::Orchard)] = selection.orchard().len();
                    spends[pool_index(ShieldedPool::Ironwood)] = selection.ironwood().len();
                }
                prop_assert!(fits_counts(&spends));
                prop_assert_eq!(reached, exp_reachable);
                prop_assert_eq!(selection.total_value().unwrap() >= target, exp_reachable);
            }

        }
    }

    /// Selection within the bound on the serialized size of a transaction, at a height where
    /// the ZIP 218 action limits do not apply, so that only the size bound constrains it.
    mod size_bound {
        use assert_matches::assert_matches;
        use zcash_primitives::transaction::{
            components::sapling::SPEND_DESCRIPTION_SIZE, fees::zip317::marginal_fee,
        };

        use super::*;
        use crate::data_api::testing::FixedNotesError;

        /// The upgrade at whose activation height the tests propose: the last one before the
        /// ZIP 218 limits apply.
        const UPGRADE: NetworkUpgrade = NetworkUpgrade::Nu6;
        /// The value of each small note: twice the marginal fee, so that each one adds the
        /// marginal fee to the value of a selection, net of its own fee.
        const SMALL_NOTE_FEES: u64 = 2;
        /// More Sapling spends than a transaction within the default bound can hold.
        const SMALL_NOTE_COUNT: usize =
            MaxTransactionSize::ZIP_273_DEFAULT.bytes() / SPEND_DESCRIPTION_SIZE + 100;
        /// The number of small notes whose value, net of their fees, the payment needs: more
        /// than fit within the default bound, and fewer than the wallet holds.
        const SMALL_NOTES_NEEDED: usize = SMALL_NOTE_COUNT - 50;

        type ProposalResult = Result<
            Proposal<Zip317FeeRule, u32>,
            InputSelectorError<
                FixedNotesError,
                GreedyInputSelectorError,
                <Zip317FeeRule as FeeRule>::Error,
                u32,
            >,
        >;

        /// Returns the target height, the value of a small note, and a payment that the small
        /// notes can pay only with more spends than fit within the default bound.
        fn scenario() -> (BlockHeight, Zatoshis, Zatoshis) {
            let params = Network::TestNetwork;
            let target_height = params.activation_height(UPGRADE).unwrap();
            let marginal = marginal_fee(&params, target_height);
            let small_value = (marginal * SMALL_NOTE_FEES).unwrap();
            let payment = (marginal * SMALL_NOTES_NEEDED).unwrap();
            (target_height, small_value, payment)
        }

        /// `SMALL_NOTE_COUNT` small Sapling notes, followed by `large_value` if it is given.
        fn wallet(small_value: Zatoshis, large_value: Option<Zatoshis>) -> FixedNotes {
            let notes = std::iter::repeat_n(small_value, SMALL_NOTE_COUNT)
                .chain(large_value)
                .zip(0..)
                .map(|(value, id)| (ShieldedPool::Sapling, id, value))
                .collect::<Vec<_>>();
            FixedNotes::new(&notes)
        }

        /// Proposes `payment` to a Sapling address from `wallet` at `target_height`, with
        /// `selector`.
        fn propose(
            max_transaction_size: MaxTransactionSize,
            wallet: &FixedNotes,
            target_height: BlockHeight,
            payment: Zatoshis,
        ) -> ProposalResult {
            let params = Network::TestNetwork;
            let (_, recipient) = ExtendedSpendingKey::master(&[])
                .expect("the master key of the empty seed is valid")
                .default_address();
            let recipient = Address::from(recipient).to_zcash_address(&params);
            let request = TransactionRequest::new(vec![Payment::without_memo(recipient, payment)])
                .expect("a single payment is a valid request");
            GreedyInputSelector::new().propose_transaction(
                &params,
                wallet,
                TargetHeight::from(target_height),
                target_height - 1,
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                ConfirmationsPolicy::default(),
                ACCOUNT,
                request,
                &standard_strategy(),
                &SpendPolicy::default(),
                None,
                max_transaction_size,
            )
        }

        #[test]
        fn a_selection_beyond_the_size_bound_spends_the_most_valuable_notes() {
            let (target_height, small_value, payment) = scenario();
            // A note that pays the payment and its fee alone, newer than every small note.
            let large_value = (payment + small_value).unwrap();
            let exp_large_id = SMALL_NOTE_COUNT as u32;
            let wallet = wallet(small_value, Some(large_value));

            let proposal = propose(
                MaxTransactionSize::default(),
                &wallet,
                target_height,
                payment,
            )
            .expect("the large note pays within the bound");

            let step = proposal.steps().first();
            let spent = step
                .shielded_inputs()
                .into_iter()
                .flat_map(|inputs| inputs.notes().iter().map(|n| *n.internal_note_id()))
                .collect::<Vec<_>>();
            assert_eq!(spent, vec![exp_large_id]);
            assert_matches!(
                proposal
                    .check_transaction_size(&Network::TestNetwork, MaxTransactionSize::default()),
                Ok(())
            );
        }

        #[test]
        fn a_configured_bound_admits_a_larger_selection() {
            let (target_height, small_value, payment) = scenario();
            let large_value = (payment + small_value).unwrap();
            let wallet = wallet(small_value, Some(large_value));

            let proposal = propose(MaxTransactionSize::BLOCK, &wallet, target_height, payment)
                .expect("the small notes pay within a block");

            // The selection is the one that the data source offers, oldest first, as it is
            // without a size bound: more small notes than the default bound admits.
            let spends = proposal
                .steps()
                .first()
                .input_count_in_pool(PoolType::SAPLING);
            assert!(spends > MaxTransactionSize::ZIP_273_DEFAULT.bytes() / SPEND_DESCRIPTION_SIZE);
            assert_matches!(
                proposal
                    .check_transaction_size(&Network::TestNetwork, MaxTransactionSize::default()),
                Err(ProposalError::TransactionTooLarge { .. })
            );
        }

        #[test]
        fn a_payment_that_only_a_larger_transaction_can_fund_is_too_large() {
            let (target_height, small_value, payment) = scenario();
            let wallet = wallet(small_value, None);

            let result = propose(
                MaxTransactionSize::default(),
                &wallet,
                target_height,
                payment,
            );

            assert_matches!(
                result,
                Err(InputSelectorError::Proposal(ProposalError::TransactionTooLarge {
                    limit,
                    ..
                })) if limit == MaxTransactionSize::default().bytes()
            );
        }

        #[test]
        fn a_payment_beyond_the_balance_is_insufficient_funds() {
            let (target_height, small_value, _) = scenario();
            let wallet = wallet(small_value, None);
            // More than every small note is worth.
            let exp_available = (small_value * SMALL_NOTE_COUNT).unwrap();
            let payment = (exp_available + small_value).unwrap();

            let result = propose(
                MaxTransactionSize::default(),
                &wallet,
                target_height,
                payment,
            );

            assert_matches!(
                result,
                Err(InputSelectorError::InsufficientFunds { available, .. })
                    if available == exp_available
            );
        }
    }

    /// The scenario in which the change from the preferred pool's note alone would be dust, so
    /// a standard change strategy draws on a note in another pool as well.
    #[cfg(feature = "orchard")]
    mod across_pools {
        use super::*;

        /// The value of the Orchard note, which does not cover the payment alone.
        const ORCHARD_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(20_000);
        const ORCHARD_NOTE_ID: u32 = 1;

        /// The Orchard note is listed first, so a selection that reaches the Sapling note
        /// holds both, as a source that orders notes by value returns them.
        fn two_pool_notes() -> FixedNotes {
            FixedNotes::new(&[
                (ShieldedPool::Orchard, ORCHARD_NOTE_ID, ORCHARD_NOTE_VALUE),
                (ShieldedPool::Sapling, SAPLING_NOTE_ID, SAPLING_NOTE_VALUE),
            ])
            .with_selection_limit(SELECTION_LIMIT)
        }

        #[test]
        fn a_standard_strategy_spends_both_notes_at_a_dust_shortfall() {
            assert_eq!(
                propose_payment(&two_pool_notes(), PAYMENT_VALUE, &standard_strategy()),
                Ok(vec![SAPLING_NOTE_ID, ORCHARD_NOTE_ID])
            );
        }

        #[test]
        fn a_source_returning_a_pool_not_asked_for_is_a_contract_violation() {
            // Only Sapling may be spent, yet every selection returns the Orchard note too.
            let wallet = two_pool_notes().ignoring_sources();
            let spend_policy = SpendPolicy::shielded_pools([ShieldedPool::Sapling]);

            assert_eq!(
                propose_payment_under(&wallet, PAYMENT_VALUE, &standard_strategy(), &spend_policy),
                Err(Failure::Selection(
                    GreedyInputSelectorError::UnrequestedPoolSelected
                ))
            );
        }
    }

    /// The scenario in which the change strategy names a selected Sapling note as dust.
    mod dust_exclusion {
        // The fixture is pre-Revision-2 (no NU7 activation), where the fee is the 5000-zatoshi constant.
        #![allow(deprecated)]

        use zcash_primitives::transaction::fees::zip317::MARGINAL_FEE;
        use zcash_protocol::value::COIN;

        use super::*;

        /// A note of exactly the marginal fee, which the ZIP 317 change strategy reports as
        /// uneconomic once the transaction has more spends than outputs, counting the change
        /// output.
        const DUST_NOTE_VALUE: Zatoshis = MARGINAL_FEE;
        /// The value of each of the two notes that fund the payment. One of them, even with
        /// the dust note, falls short of a payment of this value plus its fee; both together
        /// cover it.
        const FUNDING_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(COIN);
        const DUST_NOTE_ID: u32 = 0;
        const FIRST_FUNDING_NOTE_ID: u32 = 1;
        const SECOND_FUNDING_NOTE_ID: u32 = 2;

        /// The ZIP 317 fee of a transaction with two logical actions.
        fn two_action_fee() -> Zatoshis {
            (MARGINAL_FEE + MARGINAL_FEE).expect("no overflow")
        }

        /// A dust note followed by the two funding notes, in selection order.
        fn dust_then_funding_notes() -> FixedNotes {
            FixedNotes::new(&[
                (ShieldedPool::Sapling, DUST_NOTE_ID, DUST_NOTE_VALUE),
                (
                    ShieldedPool::Sapling,
                    FIRST_FUNDING_NOTE_ID,
                    FUNDING_NOTE_VALUE,
                ),
                (
                    ShieldedPool::Sapling,
                    SECOND_FUNDING_NOTE_ID,
                    FUNDING_NOTE_VALUE,
                ),
            ])
            .with_selection_limit(SELECTION_LIMIT)
        }

        #[test]
        fn excluding_a_dust_note_retries_the_remaining_selection() {
            assert_eq!(
                propose_payment(
                    &dust_then_funding_notes(),
                    FUNDING_NOTE_VALUE,
                    &standard_strategy()
                ),
                Ok(vec![FIRST_FUNDING_NOTE_ID, SECOND_FUNDING_NOTE_ID])
            );
        }

        #[test]
        fn excluding_a_dust_note_still_reports_a_real_shortfall() {
            let funding_value = (FUNDING_NOTE_VALUE + FUNDING_NOTE_VALUE).expect("no overflow");
            // Two spends and one output cost the ZIP 317 minimum of two logical actions, so
            // the funding notes fall one marginal fee short of the payment and its fee.
            // Spending the dust note as well adds one marginal fee of value and one of fee,
            // so nothing covers the payment.
            let payment = (funding_value - MARGINAL_FEE).expect("no underflow");

            assert_eq!(
                propose_payment(&dust_then_funding_notes(), payment, &standard_strategy()),
                Err(Failure::InsufficientFunds {
                    available: funding_value,
                    required: (payment + two_action_fee()).expect("no overflow"),
                })
            );
        }

        #[test]
        fn a_source_returning_an_excluded_note_is_a_contract_violation() {
            // Every selection returns all three notes, so the dust note comes back after
            // being excluded.
            let wallet = dust_then_funding_notes().ignoring_exclude();

            assert_eq!(
                propose_payment(&wallet, FUNDING_NOTE_VALUE, &standard_strategy()),
                Err(Failure::Selection(
                    GreedyInputSelectorError::ExcludedNoteSelected
                ))
            );
        }
    }

    /// Change strategies that break the contract of `ChangeStrategy::compute_balance`.
    mod contract_violations {
        use transparent::bundle::OutPoint;
        use zcash_primitives::transaction::fees::{
            transparent as transparent_fees,
            zip317::{FeeError as Zip317FeeError, FeeRule as Zip317FeeRule},
        };

        use super::*;
        #[cfg(feature = "orchard")]
        use crate::fees::orchard::InputView as _;
        use crate::fees::{DustOutputPolicy, MetaSource, sapling::InputView as _};

        /// A single Sapling note that covers the payment.
        fn single_sapling_note() -> FixedNotes {
            FixedNotes::new(&[(ShieldedPool::Sapling, SAPLING_NOTE_ID, SAPLING_NOTE_VALUE)])
                .with_selection_limit(SELECTION_LIMIT)
        }

        /// The total value of the shielded inputs a change strategy was given.
        fn given_value<NoteRefT>(
            sapling: &impl sapling::BundleView<NoteRefT>,
            #[cfg(feature = "orchard")] orchard: &impl orchard_fees::BundleView<NoteRefT>,
            #[cfg(feature = "orchard")] ironwood: &impl orchard_fees::BundleView<NoteRefT>,
        ) -> Zatoshis {
            let given = sapling.inputs().iter().map(|input| input.value());
            #[cfg(feature = "orchard")]
            let given = given
                .chain(orchard.inputs().iter().map(|input| input.value()))
                .chain(ironwood.inputs().iter().map(|input| input.value()));
            given.sum::<Option<Zatoshis>>().expect("no overflow")
        }

        /// A change strategy that reports the payment as its requirement whatever it is
        /// given, as one that forgot the fee would: once the inputs cover the payment, the
        /// requirement no longer exceeds them.
        struct FeeBlindStrategy {
            fee_rule: Zip317FeeRule,
            dust_output_policy: DustOutputPolicy,
        }

        impl ChangeStrategy for FeeBlindStrategy {
            type FeeRule = Zip317FeeRule;
            type Error = Zip317FeeError;
            type MetaSource = FixedNotes;
            type AccountMetaT = ();

            fn fee_rule(&self) -> &Self::FeeRule {
                &self.fee_rule
            }

            fn dust_output_policy(&self) -> &DustOutputPolicy {
                &self.dust_output_policy
            }

            fn fetch_wallet_meta<P: consensus::Parameters>(
                &self,
                _params: &P,
                _meta_source: &Self::MetaSource,
                _account: <Self::MetaSource as MetaSource>::AccountId,
                _target_height: TargetHeight,
                _exclude: &[<Self::MetaSource as MetaSource>::NoteRef],
            ) -> Result<Self::AccountMetaT, <Self::MetaSource as MetaSource>::Error> {
                Ok(())
            }

            fn compute_balance<P: consensus::Parameters, NoteRefT: Clone>(
                &self,
                _params: &P,
                _target_height: TargetHeight,
                _tx_version: TxVersion,
                _anchor_height: BlockHeight,
                _zip318: &PoolMigrationParams,
                _transparent_inputs: &[impl transparent_fees::InputView],
                _transparent_outputs: &[impl transparent_fees::OutputView],
                sapling: &impl sapling::BundleView<NoteRefT>,
                #[cfg(feature = "orchard")] orchard: &impl orchard_fees::BundleView<NoteRefT>,
                #[cfg(feature = "orchard")] ironwood: &impl orchard_fees::BundleView<NoteRefT>,
                _ephemeral_balance: Option<EphemeralBalance>,
                _wallet_meta: &Self::AccountMetaT,
            ) -> Result<TransactionBalance, ChangeError<Self::Error, NoteRefT>> {
                Err(ChangeError::InsufficientFunds {
                    available: given_value(
                        sapling,
                        #[cfg(feature = "orchard")]
                        orchard,
                        #[cfg(feature = "orchard")]
                        ironwood,
                    ),
                    required: PAYMENT_VALUE,
                })
            }
        }

        /// A change strategy that reports the payment as its requirement when given nothing,
        /// and a `DustInputs` error otherwise: naming every Sapling input it was given when
        /// `names_given`, plus the transparent outpoints in `transparent`, which it is never
        /// given.
        struct DustNamingStrategy {
            fee_rule: Zip317FeeRule,
            dust_output_policy: DustOutputPolicy,
            names_given: bool,
            transparent: Vec<OutPoint>,
        }

        impl ChangeStrategy for DustNamingStrategy {
            type FeeRule = Zip317FeeRule;
            type Error = Zip317FeeError;
            type MetaSource = FixedNotes;
            type AccountMetaT = ();

            fn fee_rule(&self) -> &Self::FeeRule {
                &self.fee_rule
            }

            fn dust_output_policy(&self) -> &DustOutputPolicy {
                &self.dust_output_policy
            }

            fn fetch_wallet_meta<P: consensus::Parameters>(
                &self,
                _params: &P,
                _meta_source: &Self::MetaSource,
                _account: <Self::MetaSource as MetaSource>::AccountId,
                _target_height: TargetHeight,
                _exclude: &[<Self::MetaSource as MetaSource>::NoteRef],
            ) -> Result<Self::AccountMetaT, <Self::MetaSource as MetaSource>::Error> {
                Ok(())
            }

            fn compute_balance<P: consensus::Parameters, NoteRefT: Clone>(
                &self,
                _params: &P,
                _target_height: TargetHeight,
                _tx_version: TxVersion,
                _anchor_height: BlockHeight,
                _zip318: &PoolMigrationParams,
                _transparent_inputs: &[impl transparent_fees::InputView],
                _transparent_outputs: &[impl transparent_fees::OutputView],
                sapling: &impl sapling::BundleView<NoteRefT>,
                #[cfg(feature = "orchard")] orchard: &impl orchard_fees::BundleView<NoteRefT>,
                #[cfg(feature = "orchard")] ironwood: &impl orchard_fees::BundleView<NoteRefT>,
                _ephemeral_balance: Option<EphemeralBalance>,
                _wallet_meta: &Self::AccountMetaT,
            ) -> Result<TransactionBalance, ChangeError<Self::Error, NoteRefT>> {
                let given = given_value(
                    sapling,
                    #[cfg(feature = "orchard")]
                    orchard,
                    #[cfg(feature = "orchard")]
                    ironwood,
                );
                if given == Zatoshis::ZERO {
                    Err(ChangeError::InsufficientFunds {
                        available: given,
                        required: PAYMENT_VALUE,
                    })
                } else {
                    let sapling = if self.names_given {
                        sapling
                            .inputs()
                            .iter()
                            .map(|input| input.note_id().clone())
                            .collect()
                    } else {
                        vec![]
                    };
                    Err(ChangeError::DustInputs {
                        transparent: self.transparent.clone(),
                        sapling,
                        #[cfg(feature = "orchard")]
                        orchard: vec![],
                        #[cfg(feature = "orchard")]
                        ironwood: vec![],
                    })
                }
            }
        }

        #[test]
        fn a_requirement_the_inputs_cover_is_a_contract_violation() {
            let change_strategy = FeeBlindStrategy {
                dust_output_policy: DustOutputPolicy::default(),
                fee_rule: Zip317FeeRule::standard(),
            };

            assert_eq!(
                propose_payment(&single_sapling_note(), PAYMENT_VALUE, &change_strategy),
                Err(Failure::Selection(
                    GreedyInputSelectorError::RequirementCovered {
                        required: PAYMENT_VALUE,
                        available: SAPLING_NOTE_VALUE,
                    }
                ))
            );
        }

        #[test]
        fn dust_inputs_naming_nothing_is_a_contract_violation() {
            let change_strategy = DustNamingStrategy {
                dust_output_policy: DustOutputPolicy::default(),
                fee_rule: Zip317FeeRule::standard(),
                names_given: false,
                transparent: vec![],
            };

            assert_eq!(
                propose_payment(&single_sapling_note(), PAYMENT_VALUE, &change_strategy),
                Err(Failure::Selection(
                    GreedyInputSelectorError::DustInputsNotGiven
                ))
            );
        }

        #[cfg(feature = "transparent-inputs")]
        #[test]
        fn dust_inputs_naming_an_input_not_given_is_a_contract_violation() {
            let change_strategy = DustNamingStrategy {
                dust_output_policy: DustOutputPolicy::default(),
                fee_rule: Zip317FeeRule::standard(),
                names_given: true,
                transparent: vec![OutPoint::new([0; 32], 0)],
            };

            assert_eq!(
                propose_payment(&single_sapling_note(), PAYMENT_VALUE, &change_strategy),
                Err(Failure::Selection(
                    GreedyInputSelectorError::DustInputsNotGiven
                ))
            );
        }
    }

    /// Payments to a post-quantum P2SH receiver, on Testnet.
    mod pq_receiver {
        use assert_matches::assert_matches;
        use transparent::address::TransparentAddress;
        use zcash_address::{
            ToAddress as _,
            unified::{
                Address as EncodedUa, Encoding as _, PqP2shReceiver, PqScheme, Receiver, Revision,
                Uitem,
            },
        };
        use zcash_primitives::transaction::fees::zip317::marginal_fee;

        use super::*;
        use crate::data_api::testing::FixedNotesError;

        #[cfg(feature = "transparent-inputs")]
        use zcash_primitives::transaction::fees::transparent::testing::{
            NU8_SINGLE_KEY_INPUT_ACTIONS, SINGLE_KEY_INPUT_BYTES,
        };

        /// A payment that the Sapling note covers, with change above the dust threshold.
        const PAYMENT: Zatoshis = Zatoshis::const_from_u64(10_000);

        fn sapling_note() -> FixedNotes {
            FixedNotes::new(&[(ShieldedPool::Sapling, SAPLING_NOTE_ID, SAPLING_NOTE_VALUE)])
                .with_selection_limit(SELECTION_LIMIT)
        }

        fn strategy(action: DustAction) -> SingleOutputChangeStrategy<Zip317FeeRule, FixedNotes> {
            SingleOutputChangeStrategy::new(
                Zip317FeeRule::standard(),
                None,
                ShieldedPool::Sapling,
                DustOutputPolicy::new(action, None),
            )
        }

        /// A unified address whose only receiver is a post-quantum P2SH receiver of `scheme`.
        fn pq_address(scheme: PqScheme) -> ZcashAddress {
            let receiver = PqP2shReceiver::from_parts(scheme, [0x5a; 32]);
            Address::Unified(Box::new(UnifiedAddress::from_pq_p2sh_receiver(
                #[cfg(feature = "orchard")]
                None,
                receiver,
                None,
                None,
            )))
            .to_zcash_address(&Network::TestNetwork)
        }

        /// A unified address whose only receiver is a Bonsai post-quantum P2SH receiver.
        fn pq_only_address() -> ZcashAddress {
            pq_address(PqScheme::BONSAI)
        }

        fn orchard_pq_address() -> ZcashAddress {
            let orchard_bytes = {
                #[cfg(feature = "orchard")]
                {
                    let sk: ::orchard::keys::SpendingKey =
                        Option::from(::orchard::keys::SpendingKey::from_bytes([0x2a; 32])).unwrap();
                    ::orchard::keys::FullViewingKey::from(&sk)
                        .address_at(0u32, zip32::Scope::External)
                        .to_raw_address_bytes()
                }
                #[cfg(not(feature = "orchard"))]
                {
                    [1; 43]
                }
            };
            let ua = EncodedUa::try_from_items(
                Revision::R2,
                vec![
                    Uitem::Data(Receiver::Orchard(orchard_bytes)),
                    Uitem::Data(Receiver::PqP2sh(PqP2shReceiver::from_parts(
                        PqScheme::BONSAI,
                        [0x5a; 32],
                    ))),
                ],
            )
            .unwrap();
            ZcashAddress::from_unified(Network::TestNetwork.network_type(), ua)
        }

        type ProposalResult = Result<
            Proposal<Zip317FeeRule, u32>,
            InputSelectorError<
                FixedNotesError,
                GreedyInputSelectorError,
                <Zip317FeeRule as FeeRule>::Error,
                u32,
            >,
        >;

        /// Proposes a payment of `value` to `recipient` from the Sapling note, with a target
        /// height at the activation of `upgrade`.
        fn propose(
            recipient: ZcashAddress,
            value: Zatoshis,
            action: DustAction,
            upgrade: NetworkUpgrade,
            proposed_version: Option<TxVersion>,
        ) -> ProposalResult {
            propose_with_memo(recipient, value, None, action, upgrade, proposed_version)
        }

        fn propose_with_memo(
            recipient: ZcashAddress,
            value: Zatoshis,
            memo: Option<MemoBytes>,
            action: DustAction,
            upgrade: NetworkUpgrade,
            proposed_version: Option<TxVersion>,
        ) -> ProposalResult {
            let params = Network::TestNetwork;
            let target_height = params
                .activation_height(upgrade)
                .expect("the upgrade activates on testnet");
            let request = TransactionRequest::new(vec![
                Payment::new(recipient, Some(value), memo, None, None, vec![]).unwrap(),
            ])
            .unwrap();

            GreedyInputSelector::new().propose_transaction(
                &params,
                &sapling_note(),
                TargetHeight::from(target_height),
                target_height - 1,
                &PoolMigrationParams::new(
                    zcash_protocol::zip318::BlockSpacing::UNIFORM,
                    AnchorRetentionInterval::ZIP_318,
                ),
                ConfirmationsPolicy::default(),
                ACCOUNT,
                request,
                &strategy(action),
                &SpendPolicy::default(),
                proposed_version,
                MaxTransactionSize::default(),
            )
        }

        fn fee(proposal: &Proposal<Zip317FeeRule, u32>) -> Zatoshis {
            proposal.steps().head.balance().fee_required()
        }

        #[cfg(feature = "transparent-inputs")]
        #[test]
        fn explicit_pq_source_is_used_in_initial_and_retry_gathers() {
            let params = Network::TestNetwork;
            let nu8 = params.activation_height(NetworkUpgrade::Nu8).unwrap();
            let target_height = TargetHeight::from(nu8);
            let payment_value = Zatoshis::const_from_u64(1_000_000);
            let recipient = TransparentAddress::PublicKeyHash([7; 20]);
            let recipient_address = Address::Transparent(recipient).to_zcash_address(&params);
            let payment = Payment::without_memo(recipient_address, payment_value);
            let request = TransactionRequest::new(vec![payment]).unwrap();

            let commitment = [0x5a; pq::COMMITMENT_BYTES];
            let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, commitment);
            let make_pq_input = |index, value| {
                let outpoint = OutPoint::new([1; 32], index);
                let coin = pq::Output::new(
                    value,
                    pq::Scheme::BONSAI,
                    pq::Commitment::from_bytes(commitment),
                );
                WalletTransparentOutput::from_pq_parts(
                    outpoint,
                    coin,
                    receiver,
                    None,
                    Some(ACCOUNT),
                    None,
                    None,
                )
                .unwrap()
                .with_known_input_size(SINGLE_KEY_INPUT_BYTES)
            };
            let fee = (marginal_fee(&params, nu8) * (2 * NU8_SINGLE_KEY_INPUT_ACTIONS)).unwrap();
            let first = make_pq_input(
                0,
                (payment_value
                    + zcash_primitives::transaction::fees::zip317::minimum_fee(&params, nu8))
                .unwrap(),
            );
            let second = make_pq_input(1, fee);

            let legacy_outpoint = OutPoint::new([2; 32], 0);
            let legacy_value = (payment_value + fee).unwrap();
            let legacy_coin = TxOut::new(legacy_value, recipient.script().into());
            let legacy = WalletTransparentOutput::from_parts(
                legacy_outpoint,
                legacy_coin,
                None,
                Some(ACCOUNT),
                None,
                None,
            )
            .unwrap();
            let wallet = FixedNotes::new(&[]).with_transparent_outputs(vec![
                legacy,
                first.clone(),
                second.clone(),
            ]);

            let receiver = TransparentReceiver::from(receiver);
            let source = TransparentSpendPolicy::from_receivers(NonEmpty::singleton(receiver));
            let spend_policy = SpendPolicy::shielded_pools([]).with_transparent(source);
            let zip318 = PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            );
            let change_strategy = strategy(DustAction::Reject);
            let proposal = GreedyInputSelector::new()
                .propose_transaction(
                    &params,
                    &wallet,
                    target_height,
                    nu8 - 1,
                    &zip318,
                    ConfirmationsPolicy::MIN,
                    ACCOUNT,
                    request,
                    &change_strategy,
                    &spend_policy,
                    Some(TxVersion::V7),
                    MaxTransactionSize::default(),
                )
                .unwrap();
            let exp_allow_list = Some(vec![receiver]);
            assert_eq!(
                wallet.transparent_gathers(),
                [exp_allow_list.clone(), exp_allow_list]
            );
            let selected = proposal.steps().head.transparent_inputs();
            assert_eq!(
                selected,
                &[first.redact_account_data(), second.redact_account_data()]
            );
        }

        #[cfg(feature = "transparent-inputs")]
        #[test]
        fn zip333_fallback_respects_spend_policy_and_shielded_fee_coverage() {
            use crate::fees::TransparentChangePolicy;

            let params = Network::TestNetwork;
            let nu8 = params.activation_height(NetworkUpgrade::Nu8).unwrap();
            let target_height = TargetHeight::from(nu8);
            let zip318 = PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            );
            let change_strategy = strategy(DustAction::Reject)
                .with_transparent_change_policy(TransparentChangePolicy::TransparentChangeAllowed);
            let legacy = TransparentAddress::PublicKeyHash([1; 20]);
            let legacy_receiver = TransparentReceiver::from(legacy);
            let pq_receiver =
                PqP2shReceiver::from_parts(PqScheme::BONSAI, [2; pq::COMMITMENT_BYTES]);
            let pq_source = TransparentReceiver::from(pq_receiver);
            let other_receiver =
                PqP2shReceiver::from_parts(PqScheme::BONSAI, [3; pq::COMMITMENT_BYTES]);
            let exp_legacy = OutPoint::new([4; 32], 0);
            let exp_pq = OutPoint::new([5; 32], 0);
            let other_pq = OutPoint::new([6; 32], 0);
            let payment_value = Zatoshis::const_from_u64(1_000_000);
            let funded_value = (payment_value * 2u64).unwrap();
            let short_legacy = payment_value / std::num::NonZeroU64::new(2).unwrap();
            let legacy_output = WalletTransparentOutput::from_parts(
                exp_legacy.clone(),
                TxOut::new(short_legacy, legacy.script().into()),
                None,
                Some(ACCOUNT),
                None,
                None,
            )
            .unwrap();
            let make_pq = |outpoint, receiver: PqP2shReceiver| {
                let commitment = pq::Commitment::from_bytes(*receiver.commitment());
                let coin = pq::Output::new(funded_value, pq::Scheme::BONSAI, commitment);
                WalletTransparentOutput::from_pq_parts(
                    outpoint,
                    coin,
                    receiver,
                    None,
                    Some(ACCOUNT),
                    None,
                    None,
                )
                .unwrap()
                .with_known_input_size(SINGLE_KEY_INPUT_BYTES)
            };
            let pq_output = make_pq(exp_pq.clone(), pq_receiver);
            let other_output = make_pq(other_pq, other_receiver);

            let propose = |notes: &[(ShieldedPool, u32, Zatoshis)], policy: SpendPolicy| {
                let request = TransactionRequest::new(vec![Payment::without_memo(
                    Address::Transparent(legacy).to_zcash_address(&params),
                    payment_value,
                )])
                .unwrap();
                let wallet = FixedNotes::new(notes).with_transparent_outputs(vec![
                    legacy_output.clone(),
                    pq_output.clone(),
                    other_output.clone(),
                ]);
                GreedyInputSelector::new().propose_transaction(
                    &params,
                    &wallet,
                    target_height,
                    nu8 - 1,
                    &zip318,
                    ConfirmationsPolicy::MIN,
                    ACCOUNT,
                    request,
                    &change_strategy,
                    &policy,
                    None,
                    MaxTransactionSize::default(),
                )
            };
            let permission = TransparentSpendPolicy::any_account_pq_receiver();
            let with_shielded = SpendPolicy::shielded_pools([ShieldedPool::Sapling]);
            let funded_note = [(ShieldedPool::Sapling, SAPLING_NOTE_ID, funded_value)];
            let fee_shortfall_note = [(ShieldedPool::Sapling, SAPLING_NOTE_ID, payment_value)];
            let shielded_only = propose(
                &funded_note,
                with_shielded.clone().with_transparent(permission.clone()),
            )
            .unwrap();
            assert!(shielded_only.steps().head.transparent_inputs().is_empty());
            assert_ne!(shielded_only.proposed_version(), Some(TxVersion::V7));
            assert_matches!(
                propose(&fee_shortfall_note, with_shielded.clone()),
                Err(InputSelectorError::InsufficientFunds { .. })
            );

            let fallback = propose(
                &fee_shortfall_note,
                with_shielded.with_transparent(permission.clone()),
            )
            .unwrap();
            assert!(fallback.steps().head.shielded_inputs().is_some());
            let selected = |proposal: &Proposal<_, _>| {
                proposal
                    .steps()
                    .head
                    .transparent_inputs()
                    .iter()
                    .map(|input| input.outpoint().clone())
                    .collect::<Vec<_>>()
            };
            assert_eq!(selected(&fallback), std::slice::from_ref(&exp_pq));

            let no_shielded = SpendPolicy::shielded_pools([]);
            let pq_only = propose(
                &funded_note,
                no_shielded.clone().with_transparent(permission),
            )
            .unwrap();
            assert!(pq_only.steps().head.shielded_inputs().is_none());
            assert_eq!(selected(&pq_only), std::slice::from_ref(&exp_pq));
            assert_matches!(
                propose(
                    &funded_note,
                    no_shielded
                        .clone()
                        .with_transparent(TransparentSpendPolicy::any_account_addr()),
                ),
                Err(InputSelectorError::InsufficientFunds { .. })
            );

            let mixed = TransparentSpendPolicy::from_receivers(NonEmpty {
                head: legacy_receiver,
                tail: vec![pq_source],
            });
            let proposal = propose(&funded_note, no_shielded.with_transparent(mixed)).unwrap();
            assert_eq!(selected(&proposal), [exp_legacy, exp_pq]);
        }

        #[test]
        fn a_payment_to_a_pq_receiver_is_a_v7_transparent_payment() {
            let proposal = propose(
                pq_only_address(),
                PAYMENT,
                DustAction::Reject,
                NetworkUpgrade::Nu8,
                None,
            )
            .unwrap();

            assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));
            assert_eq!(
                proposal.steps().head.payment_pools().get(&0),
                Some(&PoolType::TRANSPARENT)
            );
        }

        #[test]
        fn a_pq_receiver_of_an_unknown_scheme_is_still_paid() {
            let proposal = propose(
                pq_address(PqScheme::from_u8(0xff)),
                PAYMENT,
                DustAction::Reject,
                NetworkUpgrade::Nu8,
                None,
            )
            .unwrap();

            assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn an_orchard_receiver_is_preferred_to_a_pq_receiver() {
            let sk: ::orchard::keys::SpendingKey =
                Option::from(::orchard::keys::SpendingKey::from_bytes([0x2a; 32]))
                    .expect("the fixed bytes are a valid spending key");
            let orchard =
                ::orchard::keys::FullViewingKey::from(&sk).address_at(0u32, zip32::Scope::External);
            let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x5a; 32]);
            let recipient = Address::Unified(Box::new(UnifiedAddress::from_pq_p2sh_receiver(
                Some(orchard),
                receiver,
                None,
                None,
            )))
            .to_zcash_address(&Network::TestNetwork);

            let proposal = propose(
                recipient,
                PAYMENT,
                DustAction::Reject,
                NetworkUpgrade::Nu8,
                None,
            )
            .unwrap();

            assert_ne!(
                proposal.steps().head.payment_pools().get(&0),
                Some(&PoolType::TRANSPARENT)
            );
            assert_eq!(proposal.proposed_version(), None);
        }

        #[cfg(not(feature = "orchard"))]
        #[test]
        fn orchard_pq_memo_is_rejected_when_pq_is_selected() {
            let recipient = orchard_pq_address();
            assert!(recipient.can_receive_memo());
            assert_matches!(
                propose_with_memo(
                    recipient,
                    PAYMENT,
                    Some(MemoBytes::empty()),
                    DustAction::Reject,
                    NetworkUpgrade::Nu8,
                    None,
                ),
                Err(InputSelectorError::Proposal(ProposalError::Zip321(
                    zip321::Zip321Error::TransparentMemo(0)
                )))
            );
        }

        #[test]
        fn direct_step_rejects_transparent_assigned_memo_at_its_payment_index() {
            let request = TransactionRequest::from_indexed(BTreeMap::from([(
                7,
                Payment::new(
                    orchard_pq_address(),
                    Some(PAYMENT),
                    Some(MemoBytes::empty()),
                    None,
                    None,
                    vec![],
                )
                .unwrap(),
            )]))
            .unwrap();
            assert_matches!(
                crate::proposal::Step::<u32>::from_parts(
                    &[],
                    request,
                    BTreeMap::from([(7, PoolType::TRANSPARENT)]),
                    vec![],
                    None,
                    None,
                    vec![],
                    TransactionBalance::new(vec![], Zatoshis::ZERO).unwrap(),
                    false,
                    #[cfg(feature = "orchard")]
                    false,
                ),
                Err(ProposalError::Zip321(zip321::Zip321Error::TransparentMemo(
                    7
                )))
            );
        }

        #[cfg(not(feature = "orchard"))]
        #[test]
        fn send_max_rejects_memo_on_orchard_pq_when_pq_is_selected() {
            let params = Network::TestNetwork;
            let target_height = params.activation_height(NetworkUpgrade::Nu8).unwrap();
            #[cfg(feature = "transparent-inputs")]
            let transparent = None;
            assert_matches!(
                propose_send_max(
                    &params,
                    &sapling_note(),
                    &Zip317FeeRule::standard(),
                    ACCOUNT,
                    &[ShieldedPool::Sapling],
                    TargetHeight::from(target_height),
                    target_height - 1,
                    MaxSpendMode::Everything,
                    ConfirmationsPolicy::default(),
                    orchard_pq_address(),
                    PaymentReceiver::Preferred,
                    Some(MemoBytes::empty()),
                    &LockedInputPolicy::Exclude,
                    #[cfg(feature = "transparent-inputs")]
                    transparent,
                ),
                Err(InputSelectorError::Proposal(ProposalError::Zip321(
                    zip321::Zip321Error::TransparentMemo(0)
                )))
            );
        }

        #[cfg(feature = "orchard")]
        #[test]
        fn orchard_pq_memo_is_accepted_for_shielded_delivery() {
            let proposal = propose_with_memo(
                orchard_pq_address(),
                PAYMENT,
                Some(MemoBytes::empty()),
                DustAction::Reject,
                NetworkUpgrade::Nu8,
                None,
            )
            .unwrap();
            assert_eq!(
                proposal.steps().head.payment_pools().get(&0),
                Some(&PoolType::IRONWOOD)
            );
        }

        #[test]
        fn a_pq_output_costs_two_transparent_actions() {
            // A 42-byte PQ output is two 34-byte units of ZIP 317, where a P2PKH output is one.
            let legacy = Address::Transparent(TransparentAddress::PublicKeyHash([7; 20]))
                .to_zcash_address(&Network::TestNetwork);
            let pq_fee = fee(&propose(
                pq_only_address(),
                PAYMENT,
                DustAction::Reject,
                NetworkUpgrade::Nu8,
                None,
            )
            .unwrap());
            let legacy_fee = fee(&propose(
                legacy,
                PAYMENT,
                DustAction::Reject,
                NetworkUpgrade::Nu8,
                None,
            )
            .unwrap());

            let nu8 = Network::TestNetwork
                .activation_height(NetworkUpgrade::Nu8)
                .expect("NU8 activates on testnet");
            assert_eq!(
                Some(pq_fee),
                legacy_fee + marginal_fee(&Network::TestNetwork, nu8)
            );
        }

        #[test]
        fn a_version_other_than_v7_cannot_pay_a_pq_receiver() {
            assert!(matches!(
                propose(
                    pq_only_address(),
                    PAYMENT,
                    DustAction::Reject,
                    NetworkUpgrade::Nu8,
                    Some(TxVersion::V6),
                ),
                Err(InputSelectorError::Proposal(
                    ProposalError::PqReceiverRequiresV7(TxVersion::V6)
                ))
            ));
        }

        #[test]
        fn a_pq_receiver_is_unusable_before_nu8() {
            assert!(matches!(
                propose(
                    pq_only_address(),
                    PAYMENT,
                    DustAction::Reject,
                    NetworkUpgrade::Nu7,
                    None,
                ),
                Err(InputSelectorError::Selection(
                    GreedyInputSelectorError::UnsupportedAddress(_)
                ))
            ));
        }

        #[test]
        fn a_dust_payment_to_a_pq_receiver_follows_the_dust_policy() {
            let dust = (PQ_OUTPUT_DUST_THRESHOLD - Zatoshis::const_from_u64(1)).unwrap();
            let propose_value = |value, action| {
                propose(pq_only_address(), value, action, NetworkUpgrade::Nu8, None)
            };

            assert!(matches!(
                propose_value(dust, DustAction::Reject),
                Err(InputSelectorError::Proposal(
                    ProposalError::PqPaymentBelowDustThreshold {
                        payment_index: 0,
                        value,
                    }
                )) if value == dust
            ));
            assert!(propose_value(dust, DustAction::AllowDustChange).is_ok());
            assert!(propose_value(dust, DustAction::AddDustToFee).is_ok());
            assert!(propose_value(PQ_OUTPUT_DUST_THRESHOLD, DustAction::Reject).is_ok());
        }
    }

    /// Shielding from legacy transparent addresses and post-quantum P2SH receivers together.
    #[cfg(feature = "transparent-inputs")]
    mod pq_shielding {
        use assert_matches::assert_matches;
        use proptest::prelude::*;
        use transparent::{
            address::{Script, TransparentAddress},
            bundle::{pq, testing::arb_outpoint},
        };
        use zcash_address::unified::{PqP2shReceiver, PqScheme};
        use zcash_keys::keys::transparent::pq::receiver_output;
        use zcash_primitives::transaction::fees::{
            transparent::testing::{NU8_SINGLE_KEY_INPUT_ACTIONS, SINGLE_KEY_INPUT_BYTES},
            zip317::marginal_fee,
        };

        use super::*;
        use crate::{
            data_api::wallet::check_shielding_complete, proposal::estimated_transparent_input_bytes,
        };

        #[cfg(feature = "non-standard-fees")]
        use zcash_primitives::transaction::fees::zip317::{
            GRACE_ACTIONS, REVISION_3_INPUT_BYTES_PER_ACTION,
            testing::{UNECONOMIC_PQ_VALUE, VERSION_SENSITIVE_VALUE, version_sensitive_fee_rule},
        };

        /// The share of a block that the selectors of these tests give the transparent inputs.
        const BLOCK_SPACE_PERCENT: u32 = 1;
        /// The address of every legacy output of these tests.
        const LEGACY_ADDRESS: TransparentAddress = TransparentAddress::PublicKeyHash([1; 20]);
        /// The commitment of the post-quantum receiver of these tests.
        const PQ_COMMITMENT: [u8; pq::COMMITMENT_BYTES] = [2; pq::COMMITMENT_BYTES];
        /// More legacy outputs than fit the input count of `BLOCK_SPACE_PERCENT`.
        const MAX_LEGACY_OUTPUTS: usize = 150;
        /// More post-quantum outputs than fit the space of `BLOCK_SPACE_PERCENT`.
        const MAX_PQ_OUTPUTS: usize = 4;
        /// An output value larger than the standard fee for any input of these tests, so that the
        /// generated values fall on both sides of that fee.
        const MAX_GENERATED_VALUE: u64 = 200_000;

        fn pq_receiver() -> PqP2shReceiver {
            PqP2shReceiver::from_parts(PqScheme::BONSAI, PQ_COMMITMENT)
        }

        fn sources() -> [TransparentReceiver; 2] {
            [
                TransparentReceiver::from(LEGACY_ADDRESS),
                TransparentReceiver::from(pq_receiver()),
            ]
        }

        fn legacy_output(outpoint: OutPoint, value: Zatoshis) -> WalletTransparentOutput<u32> {
            let script = Script::from(LEGACY_ADDRESS.script());
            let txout = TxOut::new(value, script);
            WalletTransparentOutput::from_parts(outpoint, txout, None, Some(ACCOUNT), None, None)
                .unwrap()
        }

        fn pq_output(outpoint: OutPoint, value: Zatoshis) -> WalletTransparentOutput<u32> {
            let receiver = pq_receiver();
            let coin = receiver_output(&receiver, value);
            WalletTransparentOutput::from_pq_coin(outpoint, coin, None, Some(ACCOUNT), None, None)
                .with_known_input_size(SINGLE_KEY_INPUT_BYTES)
        }

        /// Distinct outpoints for `count` legacy outputs and `count` post-quantum outputs.
        fn outpoint(kind: u8, index: u32) -> OutPoint {
            OutPoint::new([kind; 32], index)
        }

        /// The serialized size of the input that spends `utxo` in a version 7 transaction.
        fn bytes<AccountId: Debug>(utxo: &WalletTransparentOutput<AccountId>) -> usize {
            estimated_transparent_input_bytes(utxo, TxVersion::V7)
        }

        fn nu8_target_height(params: &Network) -> TargetHeight {
            TargetHeight::from(params.activation_height(NetworkUpgrade::Nu8).unwrap())
        }

        /// Returns whether `utxo` is economic under `fee_rule`, in the transaction version that
        /// spends an output of its kind: version 7 for a post-quantum output, and the suggested
        /// version for a legacy output.
        fn is_economic(
            params: &Network,
            fee_rule: &Zip317FeeRule,
            target_height: TargetHeight,
            utxo: &WalletTransparentOutput<impl Debug>,
        ) -> bool {
            TransparentEconomics::new(params, fee_rule, target_height)
                .of_receiver::<_, Infallible>(utxo)
                .unwrap()
        }

        /// Legacy and post-quantum outputs with distinct outpoints and values on both sides of
        /// the standard fee for their inputs, and a subset of their outpoints to exclude.
        fn arb_outputs()
        -> impl Strategy<Value = (Vec<WalletTransparentOutput<u32>>, BTreeSet<OutPoint>)> {
            (0..=MAX_LEGACY_OUTPUTS, 0..=MAX_PQ_OUTPUTS)
                .prop_flat_map(|(legacy_count, pq_count)| {
                    let count = legacy_count + pq_count;
                    (
                        prop::collection::btree_set(arb_outpoint(), count),
                        prop::collection::vec(0..=MAX_GENERATED_VALUE, count),
                        prop::collection::vec(any::<bool>(), count),
                        Just(legacy_count),
                    )
                })
                .prop_map(|(outpoints, values, exclude, legacy_count)| {
                    let excluded = outpoints
                        .iter()
                        .zip(&exclude)
                        .filter(|(_, exclude)| **exclude)
                        .map(|(outpoint, _)| outpoint.clone())
                        .collect();
                    let outputs = outpoints
                        .into_iter()
                        .zip(values)
                        .enumerate()
                        .map(|(i, (outpoint, value))| {
                            let value = Zatoshis::const_from_u64(value);
                            if i < legacy_count {
                                legacy_output(outpoint, value)
                            } else {
                                pq_output(outpoint, value)
                            }
                        })
                        .collect();
                    (outputs, excluded)
                })
        }

        proptest! {
            #[test]
            fn the_gather_selects_the_most_valuable_outputs_within_the_block_share(
                (outputs, excluded) in arb_outputs(),
            ) {
                let params = Network::TestNetwork;
                let target_height = nu8_target_height(&params);
                let wallet = FixedNotes::new(&[]).with_transparent_outputs(outputs.clone());

                let ShieldingInputs { inputs, required_version } =
                    gather_shielding_inputs::<_, _, Infallible, Infallible>(
                        &wallet,
                        &params,
                        &sources(),
                        target_height,
                        ConfirmationsPolicy::MIN,
                        CoinbaseFilter::AllTransparentOutputs,
                        &ShieldingExclusions {
                            at_v7: excluded.clone(),
                            at_suggested_version: excluded.clone(),
                        },
                        transparent_input_bytes(BLOCK_SPACE_PERCENT, MaxTransactionSize::BLOCK),
                        None,
                        &LockedInputPolicy::Exclude,
                    )
                    .unwrap();

                let selects_pq = inputs.iter().any(is_pq_input);
                prop_assert_eq!(required_version, selects_pq.then_some(TxVersion::V7));
                let version = required_version.unwrap_or_else(|| {
                    TxVersion::suggested_for_height(&params, BlockHeight::from(target_height))
                });
                let block_share = transparent_input_bytes(BLOCK_SPACE_PERCENT, MaxTransactionSize::BLOCK);
                let max_inputs = shielding_max_inputs(block_share, version);
                let selected_bytes = inputs.iter().map(bytes).sum::<usize>();
                let remaining_bytes =
                    block_share.saturating_sub(selected_bytes);

                // No selected output is excluded, and the selection fits the block share.
                prop_assert!(inputs.iter().all(|input| !excluded.contains(input.outpoint())));
                prop_assert!(inputs.len() <= max_inputs);
                if selects_pq {
                    prop_assert!(selected_bytes <= block_share);
                }

                let selected = inputs.iter().map(|input| input.outpoint()).collect::<BTreeSet<_>>();
                for left_out in outputs
                    .iter()
                    .filter(|utxo| !selected.contains(utxo.outpoint()))
                    .filter(|utxo| !excluded.contains(utxo.outpoint()))
                {
                    // An output that is not excluded is left out only when it does not fit.
                    let fits = inputs.len() < max_inputs
                        && (!selects_pq && !is_pq_input(left_out)
                            || bytes(left_out) <= remaining_bytes);
                    prop_assert!(!fits);
                    // A selected output that is less valuable than a left-out output is smaller.
                    for input in &inputs {
                        prop_assert!(
                            input.value() >= left_out.value() || bytes(input) < bytes(left_out)
                        );
                    }
                }
            }
        }

        /// Proposes shielding `outputs` under `fee_rule`, with a 1% block share and Ironwood
        /// change.
        fn propose(
            outputs: Vec<WalletTransparentOutput<u32>>,
            fee_rule: &Zip317FeeRule,
        ) -> Proposal<Zip317FeeRule, Infallible> {
            let params = Network::TestNetwork;
            let target_height = nu8_target_height(&params);
            let anchor_height = BlockHeight::from(target_height) - 1;
            let zip318 = PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            );
            #[cfg(feature = "orchard")]
            let change_pool = ShieldedPool::Ironwood;
            #[cfg(not(feature = "orchard"))]
            let change_pool = ShieldedPool::Sapling;
            let change_strategy = SingleOutputChangeStrategy::new(
                fee_rule.clone(),
                None,
                change_pool,
                DustOutputPolicy::default(),
            );
            let wallet = FixedNotes::new(&[]).with_transparent_outputs(outputs);
            GreedyInputSelector::new()
                .with_shielding_block_space_percent(BLOCK_SPACE_PERCENT)
                .propose_shielding_from_receivers(
                    &params,
                    &wallet,
                    &change_strategy,
                    Zatoshis::ZERO,
                    &sources(),
                    ACCOUNT,
                    target_height,
                    anchor_height,
                    &zip318,
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    MaxTransactionSize::default(),
                )
                .unwrap()
        }

        /// Checks that adding `pq_outputs`, each worth no more than the fee for its input under
        /// `fee_rule`, leaves the proposal for `legacy_outputs` unchanged.
        fn assert_uneconomic_pq_outputs_change_nothing_under(
            fee_rule: &Zip317FeeRule,
            legacy_outputs: Vec<WalletTransparentOutput<u32>>,
            pq_outputs: Vec<WalletTransparentOutput<u32>>,
        ) {
            let exp_proposal = propose(legacy_outputs.clone(), fee_rule);
            let all_outputs = legacy_outputs.into_iter().chain(pq_outputs).collect();

            let proposal = propose(all_outputs, fee_rule);

            let step = &proposal.steps().head;
            let exp_step = &exp_proposal.steps().head;
            assert_eq!(proposal.proposed_version(), None);
            assert_eq!(step.transparent_inputs(), exp_step.transparent_inputs());
            assert_eq!(
                step.balance().fee_required(),
                exp_step.balance().fee_required()
            );
            assert_eq!(
                step.balance().proposed_change(),
                exp_step.balance().proposed_change()
            );
        }

        /// As `assert_uneconomic_pq_outputs_change_nothing_under`, with the standard rule.
        fn assert_uneconomic_pq_outputs_change_nothing(
            legacy_outputs: Vec<WalletTransparentOutput<u32>>,
            pq_outputs: Vec<WalletTransparentOutput<u32>>,
        ) {
            assert_uneconomic_pq_outputs_change_nothing_under(
                &Zip317FeeRule::standard(),
                legacy_outputs,
                pq_outputs,
            );
        }

        fn nu8_pq_input_fee() -> Zatoshis {
            let params = Network::TestNetwork;
            let height = BlockHeight::from(nu8_target_height(&params));
            (marginal_fee(&params, height) * NU8_SINGLE_KEY_INPUT_ACTIONS).unwrap()
        }

        /// An uneconomic post-quantum output does not make the legacy inputs pay the version 7
        /// fee, which can leave too little change.
        #[test]
        fn an_uneconomic_pq_output_does_not_raise_the_fee_of_legacy_inputs() {
            /// At NU8, so many P2PKH inputs cost one action more at version 7 than at version 6.
            const LEGACY_INPUT_COUNT: u32 = 16;
            /// A value that leaves change above the dust threshold at version 6 only.
            const LEGACY_VALUE: Zatoshis = Zatoshis::const_from_u64(1_150);
            let legacy_outputs = (0..LEGACY_INPUT_COUNT)
                .map(|index| legacy_output(outpoint(3, index), LEGACY_VALUE))
                .collect();
            let pq_outputs = vec![pq_output(outpoint(4, 0), nu8_pq_input_fee())];

            assert_uneconomic_pq_outputs_change_nothing(legacy_outputs, pq_outputs);
        }

        /// Uneconomic post-quantum outputs do not take the block space of economic legacy
        /// outputs.
        #[test]
        fn uneconomic_pq_outputs_take_no_block_space() {
            /// More legacy inputs than fit beside two post-quantum inputs in 1% of a block.
            const LEGACY_INPUT_COUNT: u32 = 50;
            const LEGACY_VALUE: Zatoshis = Zatoshis::const_from_u64(9_000);
            let legacy_outputs = (0..LEGACY_INPUT_COUNT)
                .map(|index| legacy_output(outpoint(3, index), LEGACY_VALUE))
                .collect();
            let pq_outputs = (0..2)
                .map(|index| pq_output(outpoint(4, index), nu8_pq_input_fee()))
                .collect();

            assert_uneconomic_pq_outputs_change_nothing(legacy_outputs, pq_outputs);
        }

        /// An uneconomic post-quantum output does not lower the input count of legacy inputs to
        /// the count of version 7.
        #[test]
        fn an_uneconomic_pq_output_does_not_lower_the_legacy_input_count() {
            /// One more P2PKH input than 1% of a block holds at version 7, and no more than it
            /// holds at version 6.
            const LEGACY_INPUT_COUNT: u32 = 133;
            const LEGACY_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            let legacy_outputs = (0..LEGACY_INPUT_COUNT)
                .map(|index| legacy_output(outpoint(3, index), LEGACY_VALUE))
                .collect();
            let pq_outputs = vec![pq_output(outpoint(4, 0), nu8_pq_input_fee())];

            assert_uneconomic_pq_outputs_change_nothing(legacy_outputs, pq_outputs);
        }

        /// A fee rule that charges more than the standard rule: a marginal fee of 2,000
        /// zatoshis, under which a single-key post-quantum input costs 20,000 zatoshis.
        #[cfg(feature = "non-standard-fees")]
        fn costly_fee_rule() -> Zip317FeeRule {
            /// The marginal fee of the rule.
            const MARGINAL_FEE: Zatoshis = Zatoshis::const_from_u64(2_000);
            Zip317FeeRule::non_standard(
                MARGINAL_FEE,
                GRACE_ACTIONS,
                REVISION_3_INPUT_BYTES_PER_ACTION,
                P2PKH_STANDARD_OUTPUT_SIZE,
            )
            .unwrap()
        }

        /// The legacy and post-quantum outputs of the tests of `costly_fee_rule`: 50 P2PKH outputs
        /// that fit beside no post-quantum input in 1% of a block, and two post-quantum outputs
        /// that the standard rule finds economic and `costly_fee_rule` does not.
        #[cfg(feature = "non-standard-fees")]
        fn costly_fee_outputs() -> (
            Vec<WalletTransparentOutput<u32>>,
            Vec<WalletTransparentOutput<u32>>,
        ) {
            const LEGACY_INPUT_COUNT: u32 = 50;
            const LEGACY_VALUE: Zatoshis = Zatoshis::const_from_u64(9_000);
            let legacy_outputs = (0..LEGACY_INPUT_COUNT)
                .map(|index| legacy_output(outpoint(3, index), LEGACY_VALUE))
                .collect();
            let pq_outputs = (0..2)
                .map(|index| pq_output(outpoint(4, index), UNECONOMIC_PQ_VALUE))
                .collect();
            (legacy_outputs, pq_outputs)
        }

        /// Post-quantum outputs that the fee rule of the change strategy rejects take no block
        /// space, even when the standard rule finds them economic.
        #[cfg(feature = "non-standard-fees")]
        #[test]
        fn pq_outputs_that_the_fee_rule_rejects_take_no_block_space() {
            let fee_rule = costly_fee_rule();
            let (legacy_outputs, pq_outputs) = costly_fee_outputs();
            let params = Network::TestNetwork;
            let target_height = nu8_target_height(&params);
            let standard_rule = Zip317FeeRule::standard();
            assert!(pq_outputs.iter().all(|output| {
                is_economic(&params, &standard_rule, target_height, output)
                    && !is_economic(&params, &fee_rule, target_height, output)
            }));

            assert_uneconomic_pq_outputs_change_nothing_under(
                &fee_rule,
                legacy_outputs,
                pq_outputs,
            );
        }

        /// The selection that the completeness check of `MaxSpendMode::Everything` relies on:
        /// with the outputs that the fee rule rejects excluded, every other output is selectable,
        /// and nothing economic is left behind.
        #[cfg(feature = "non-standard-fees")]
        #[test]
        fn outputs_that_the_fee_rule_rejects_are_not_left_behind() {
            let fee_rule = costly_fee_rule();
            let (legacy_outputs, pq_outputs) = costly_fee_outputs();
            let params = Network::TestNetwork;
            let target_height = nu8_target_height(&params);
            let candidates = legacy_outputs
                .iter()
                .chain(&pq_outputs)
                .cloned()
                .collect::<Vec<_>>();
            let uneconomic_outpoints = candidates
                .iter()
                .filter(|utxo| !is_economic(&params, &fee_rule, target_height, *utxo))
                .map(|utxo| utxo.outpoint().clone())
                .collect::<BTreeSet<_>>();
            let uneconomic = ShieldingExclusions {
                at_v7: uneconomic_outpoints.clone(),
                at_suggested_version: uneconomic_outpoints,
            };
            let wallet = FixedNotes::new(&[]).with_transparent_outputs(candidates.clone());

            let selectable = GreedyInputSelector::new()
                .with_shielding_block_space_percent(BLOCK_SPACE_PERCENT)
                .shielding_inputs::<_, Infallible, Infallible>(
                    &params,
                    &wallet,
                    &sources(),
                    target_height,
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    &uneconomic,
                    MaxTransactionSize::default(),
                )
                .unwrap();
            let result = check_shielding_complete::<
                _,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
            >(&candidates, &selectable.inputs, |utxo| {
                Ok(is_economic(&params, &fee_rule, target_height, utxo))
            });

            let exp_selected = legacy_outputs
                .iter()
                .map(|output| output.outpoint())
                .collect::<BTreeSet<_>>();
            let selected = selectable
                .inputs
                .iter()
                .map(|input| input.outpoint())
                .collect::<BTreeSet<_>>();
            assert_eq!(selected, exp_selected);
            assert_matches!(result, Ok(()));
        }

        /// A legacy output that is uneconomic in a version 7 transaction, and economic in a
        /// transaction of the suggested version, is spent when the transaction falls back to
        /// the suggested version.
        #[cfg(feature = "non-standard-fees")]
        #[test]
        fn a_legacy_output_rejected_for_version_7_is_spent_at_the_suggested_version() {
            const LARGE_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            let fee_rule = version_sensitive_fee_rule();
            let legacy_outputs = vec![
                legacy_output(outpoint(3, 0), LARGE_VALUE),
                legacy_output(outpoint(3, 1), VERSION_SENSITIVE_VALUE),
            ];
            let pq_outputs = vec![pq_output(outpoint(4, 0), UNECONOMIC_PQ_VALUE)];

            assert_uneconomic_pq_outputs_change_nothing_under(
                &fee_rule,
                legacy_outputs,
                pq_outputs,
            );
        }

        /// Excluding uneconomic outputs does not read the wallet again: the selector reads the
        /// candidates once, however many of them it excludes.
        #[test]
        fn the_selector_reads_the_candidates_once() {
            /// Many more uneconomic post-quantum outputs than fit in one selection.
            const PQ_OUTPUT_COUNT: u32 = 40;
            const LEGACY_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            let params = Network::TestNetwork;
            let target_height = nu8_target_height(&params);
            let anchor_height = BlockHeight::from(target_height) - 1;
            let zip318 = PoolMigrationParams::new(
                zcash_protocol::zip318::BlockSpacing::UNIFORM,
                AnchorRetentionInterval::ZIP_318,
            );
            let outputs = std::iter::once(legacy_output(outpoint(3, 0), LEGACY_VALUE))
                .chain(
                    (0..PQ_OUTPUT_COUNT)
                        .map(|index| pq_output(outpoint(4, index), nu8_pq_input_fee())),
                )
                .collect();
            let wallet = FixedNotes::new(&[]).with_transparent_outputs(outputs);
            let change_strategy = SingleOutputChangeStrategy::new(
                Zip317FeeRule::standard(),
                None,
                ShieldedPool::Sapling,
                DustOutputPolicy::default(),
            );
            let exp_reads = sources().len();

            GreedyInputSelector::new()
                .with_shielding_block_space_percent(BLOCK_SPACE_PERCENT)
                .propose_shielding_from_receivers(
                    &params,
                    &wallet,
                    &change_strategy,
                    Zatoshis::ZERO,
                    &sources(),
                    ACCOUNT,
                    target_height,
                    anchor_height,
                    &zip318,
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    MaxTransactionSize::default(),
                )
                .unwrap();

            assert_eq!(wallet.transparent_address_reads(), exp_reads);
        }

        #[test]
        fn an_output_is_economic_when_worth_more_than_the_fee_of_its_own_input() {
            const LEGACY_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
            let params = Network::TestNetwork;
            let target_height = nu8_target_height(&params);
            let marginal = marginal_fee(&params, BlockHeight::from(target_height));
            let pq_input_fee = nu8_pq_input_fee();
            let above = |value: Zatoshis| (value + Zatoshis::const_from_u64(1)).unwrap();
            let fee_rule = Zip317FeeRule::standard();
            let economic = |utxo: &WalletTransparentOutput<u32>| {
                is_economic(&params, &fee_rule, target_height, utxo)
            };

            assert!(!economic(&pq_output(outpoint(4, 0), pq_input_fee)));
            assert!(economic(&pq_output(outpoint(4, 0), above(pq_input_fee))));
            assert!(!economic(&legacy_output(outpoint(3, 0), marginal)));
            assert!(economic(&legacy_output(outpoint(3, 0), above(marginal))));

            // Neither input is spent. Only the economic legacy output is left behind.
            let candidates = [
                pq_output(outpoint(4, 0), pq_input_fee),
                legacy_output(outpoint(3, 0), LEGACY_VALUE),
            ];
            let result = check_shielding_complete::<
                _,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
            >(
                &candidates,
                std::iter::empty::<&WalletTransparentOutput<()>>(),
                |utxo| Ok(economic(utxo)),
            );
            assert_matches!(
                result,
                Err(crate::data_api::error::Error::Proposal(
                    ProposalError::ShieldingIncomplete { value_left }
                )) if value_left == LEGACY_VALUE
            );
        }
    }
}
