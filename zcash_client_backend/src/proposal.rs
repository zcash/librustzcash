//! Types related to the construction and evaluation of transaction proposals.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Debug, Display},
};

use nonempty::NonEmpty;
use transparent::bundle::pq;
#[cfg(feature = "transparent-inputs")]
use zcash_keys::address::TransparentReceiver;
#[cfg(feature = "orchard")]
use zcash_primitives::transaction::components::orchard::{
    ACTION_SIZE as ORCHARD_ACTION_SIZE, BUNDLE_OVERHEAD as ORCHARD_BUNDLE_OVERHEAD,
    SPEND_AUTH_SIG_SIZE as ORCHARD_AUTH_SIG_SIZE,
};
use zcash_primitives::transaction::{
    TxId, TxVersion,
    builder::BundlePadding,
    components::sapling::{
        BUNDLE_OVERHEAD as SAPLING_BUNDLE_OVERHEAD, OUTPUT_DESCRIPTION_SIZE, SPEND_DESCRIPTION_SIZE,
    },
    fees::transparent as transparent_fees,
    fees::zip317::{P2PKH_STANDARD_OUTPUT_SIZE, TRANSPARENT_BUNDLE_OVERHEAD, TX_HEADER_SIZE},
};
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight, BranchId},
    constants::MAX_BLOCK_BYTES,
    value::{BalanceError, Zatoshis},
    zip218::{self, ShieldedCounts, ShieldedLimitExceeded},
};
use zip321::{TransactionRequest, Zip321Error};
#[cfg(feature = "orchard")]
use {
    orchard::{Proof, ValuePool},
    zcash_primitives::transaction::components::orchard::bundle_version_for_branch,
    zcash_protocol::zip318::PoolMigrationConstants,
};

use crate::{
    data_api::wallet::{ConfirmationsPolicy, TargetHeight, input_selection::PaymentReceiver},
    fees::TransactionBalance,
    wallet::{Note, OutputRef, ReceivedNote, WalletTransparentOutput},
};

#[cfg(feature = "orchard")]
use crate::fees::orchard as orchard_fees;

/// A bound on the serialized size of a transaction, in bytes, of at most [`MAX_BLOCK_BYTES`].
///
/// The default is [`MaxTransactionSize::ZIP_273_DEFAULT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MaxTransactionSize(usize);

impl MaxTransactionSize {
    /// The default maximum that the relay policy of [ZIP 273] asks nodes to accept into their
    /// mempools, for every transaction, whether or not it has post-quantum inputs.
    ///
    /// A larger transaction can be valid in a block, but nodes that follow that policy refuse to
    /// relay it, so a wallet that creates one may be unable to broadcast it.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    pub const ZIP_273_DEFAULT: Self = Self(320_000);

    /// The block size, [`MAX_BLOCK_BYTES`]: the bound that consensus imposes on every
    /// transaction.
    pub const BLOCK: Self = Self(MAX_BLOCK_BYTES);

    /// Returns the bound of `bytes` bytes, or `None` if `bytes` exceeds [`MAX_BLOCK_BYTES`].
    pub const fn new(bytes: usize) -> Option<Self> {
        if bytes <= MAX_BLOCK_BYTES {
            Some(Self(bytes))
        } else {
            None
        }
    }

    /// Returns the bound, in bytes.
    pub const fn bytes(self) -> usize {
        self.0
    }
}

/// Returns [`MaxTransactionSize::ZIP_273_DEFAULT`].
impl Default for MaxTransactionSize {
    fn default() -> Self {
        Self::ZIP_273_DEFAULT
    }
}

/// Errors that can occur in construction of a [`Step`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ProposalError {
    /// The total output value of the transaction request is not a valid Zcash amount.
    RequestTotalInvalid,
    /// The total of transaction inputs overflows the valid range of Zcash values.
    Overflow,
    /// The input total and output total of the payment request are not equal to one another. The
    /// sum of transaction outputs, change, and fees is required to be exactly equal to the value
    /// of provided inputs.
    BalanceError {
        input_total: Zatoshis,
        output_total: Zatoshis,
    },
    /// The `is_shielding` flag may only be set to `true` under the following conditions:
    /// * The total of transparent inputs is nonzero
    /// * There exist no Sapling inputs
    /// * There provided transaction request is empty; i.e. the only output values specified
    ///   are change and fee amounts.
    ShieldingInvalid,
    /// No anchor information could be obtained for the specified block height.
    AnchorNotFound(BlockHeight),
    /// A proposal step produces a shielded bundle — it spends shielded notes, pays to a shielded
    /// pool, or returns shielded change — but does not specify an anchor height against which its
    /// shielded-tree lookups are performed. Only a purely transparent step may omit its anchor.
    MissingShieldedAnchor,
    /// A reference to the output of a prior step is invalid.
    ReferenceError(StepOutput),
    /// An attempted double-spend of a prior step output was detected.
    StepDoubleSpend(StepOutput),
    /// An attempted double-spend of an output belonging to the wallet was detected.
    ChainDoubleSpend(OutputRef),
    /// An input selected by the proposal could not be locked, because a concurrent
    /// proposal or PCZT already holds a lock on it.
    ///
    /// This is a transient condition, not a defect in the proposal itself: the wrapped
    /// output was spendable when it was selected, but another in-flight proposal locked
    /// it first. Callers should treat this as "the account is busy" and retry proposal
    /// creation; the retry will select around the locked output (or fail with an
    /// insufficient-funds error if no other outputs are available).
    InputsLocked(OutputRef),
    /// There was a mismatch between the payments in the proposal's transaction request
    /// and the payment pool selection values.
    PaymentPoolsMismatch,
    /// The proposal tried to spend a change output. Mark the `ChangeValue` as ephemeral if this is intended.
    SpendsChange(StepOutput),
    /// The proposal results in an invalid payment request according to ZIP-321.
    Zip321(Zip321Error),
    /// The ZIP 321 payment request at the wrapped index lacked payment amount information.
    PaymentAmountMissing(usize),
    /// A proposal step created an ephemeral output that was not spent in any later step.
    #[cfg(feature = "transparent-inputs")]
    EphemeralOutputLeftUnspent(StepOutput),
    /// The proposal included a payment to a TEX address and a spend from a shielded input in the same step.
    #[cfg(feature = "transparent-inputs")]
    PaysTexFromShielded,
    /// The change strategy provided to input selection failed to correctly generate an ephemeral
    /// change output when needed for sending to a TEX address.
    #[cfg(feature = "transparent-inputs")]
    EphemeralOutputsInvalid,
    /// The requested proposal would link activity on an ephemeral address to other wallet
    /// activity.
    #[cfg(feature = "transparent-inputs")]
    EphemeralAddressLinkability,
    /// A shielding proposal was constructed with a destination address that has no shielded
    /// receiver. Shielding requires the destination to be able to receive shielded value.
    #[cfg(feature = "transparent-inputs")]
    ShieldingRequiresShieldedRecipient,
    /// A proposal was required to place value in the wrapped pool, but the value cannot go
    /// there: the account has no receiver in that pool, or the pool cannot accept deposits at
    /// the target height: Sapling is withdrawal-only from NU8, Orchard is unavailable before
    /// NU5 and withdrawal-only from NU6.3, and Ironwood is unavailable before NU6.3.
    ShieldingPoolUnavailable(ShieldedPool),
    /// A source address of a shielding or post-quantum transfer received funds on behalf of
    /// another account.
    #[cfg(feature = "transparent-inputs")]
    ShieldingSourceNotOwned(TransparentReceiver),
    /// A proposal was required to spend every eligible transparent output at its source
    /// receivers, but would leave outputs of the wrapped total value unspent.
    #[cfg(feature = "transparent-inputs")]
    ShieldingIncomplete {
        /// The total value of the outputs the proposal would leave unspent.
        value_left: Zatoshis,
    },
    /// The recipient of a payment has no receiver of the requested kind, or that receiver cannot
    /// be paid at the target height or by this build.
    PaymentReceiverUnavailable(PaymentReceiver),
    /// The account's post-quantum P2SH receiver at external key index zero is not provisioned.
    #[cfg(feature = "transparent-inputs")]
    PqTransferNoReceiver,
    /// The account has no internal Ironwood receiver for the change this transfer requires.
    #[cfg(feature = "transparent-inputs")]
    PqTransferNoIronwoodReceiver,
    /// The caller specified an exact legacy transparent source amount for a post-quantum transfer.
    #[cfg(feature = "transparent-inputs")]
    PqTransferExactLegacyUnsupported,
    /// The requested source pool for a post-quantum transfer is not supported by this build.
    #[cfg(feature = "transparent-inputs")]
    PqTransferSourceUnsupported(ShieldedPool),
    /// An exact or all-funds request exceeds the spendable value in a shielded source pool.
    #[cfg(feature = "transparent-inputs")]
    PqTransferInsufficientSource {
        /// The pool in which the wallet could not select enough notes.
        pool: ShieldedPool,
        /// The value selected from the pool.
        available: Zatoshis,
        /// The requested amount before fees.
        required: Zatoshis,
    },
    /// The transaction version requested is not compatible with the consensus branch for which the
    /// transaction is intended.
    IncompatibleTxVersion(BranchId),
    /// After NU6.3 activation, a payment to an Orchard receiver must be delivered through the
    /// Ironwood pool, which requires a version 6 transaction. The explicitly-requested transaction
    /// version has no Ironwood bundle, so it cannot carry the payment. (The Orchard turnstile is a
    /// consensus rule after NU6.3: no payment may add value to the Orchard pool, so such a payment
    /// cannot be delivered as a plain Orchard output either.)
    OrchardReceiverRequiresIronwood(TxVersion),
    /// A payment to a post-quantum P2SH receiver requires a version 7 transaction, and the
    /// explicitly-requested transaction version is a different one.
    PqReceiverRequiresV7(TxVersion),
    /// A payment to a post-quantum P2SH receiver is below the relay dust threshold of
    /// [ZIP 273], and the change strategy's dust output policy rejects dust.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273#relay-policy
    PqPaymentBelowDustThreshold {
        /// The index of the payment in the transaction request.
        payment_index: usize,
        /// The value of the payment.
        value: Zatoshis,
    },
    /// After Ironwood activation, a proposal step would create value in the Orchard pool.
    /// The turnstile only permits value to leave the pool: a step may return change to it
    /// only when strictly less value returns than the step's Orchard inputs remove.
    /// (Payments may never be directed to the Orchard pool after Ironwood activation;
    /// payment classification maintains that invariant, and step construction enforces it
    /// via [`ProposalError::OrchardPoolPayment`].)
    #[cfg(feature = "orchard")]
    OrchardPoolValueCreation {
        /// The total value of the Orchard notes spent by the step.
        input_total: Zatoshis,
        /// The total value of the Orchard-pool change outputs created by the step.
        output_total: Zatoshis,
    },
    /// After Ironwood activation, the payment at the wrapped index of the step's
    /// transaction request was directed to the Orchard pool. The turnstile only permits
    /// value to leave the pool, so no payment may be directed to it; payment
    /// classification routes Orchard-receiver payments to the Ironwood pool instead.
    #[cfg(feature = "orchard")]
    OrchardPoolPayment(usize),
    /// The transaction the step describes would exceed the bound on its serialized size. The
    /// serialized size of the step's transaction was estimated from its inputs, outputs, and
    /// change, using conservative per-element byte costs; the estimate exceeds `limit`.
    ///
    /// When a proposal is created, the bound is the one the caller passes, usually
    /// [`MaxTransactionSize::ZIP_273_DEFAULT`]: a larger transaction may not be relayed. When a
    /// transaction is built from a proposal, the bound is [`MaxTransactionSize::BLOCK`], since a
    /// larger transaction cannot be included in any block.
    ///
    /// `MAX_BLOCK_BYTES` is the *block* size limit, not a per-transaction limit: a
    /// transaction that fits just under it still cannot be mined, because the block must
    /// also carry its header and coinbase transaction. Passing the gate is therefore
    /// necessary but not sufficient for mineability near the boundary; the builder is the
    /// final authority.
    ///
    /// Recovery for a caller that receives this error: reduce the number of inputs by
    /// lowering the payment amount or by consolidating small notes via send-to-self
    /// transactions before retrying. Each consolidation round must be mined and its note
    /// commitments anchored before the resulting notes are spendable, so recovery spans
    /// multiple confirmations. For `propose_send_max` this error is a dead end — there is
    /// no smaller amount to back off to — and requires a multi-transaction strategy.
    ///
    /// [`MAX_BLOCK_BYTES`]: zcash_protocol::constants::MAX_BLOCK_BYTES
    TransactionTooLarge {
        /// The conservative upper-bound estimate of the step's serialized byte size.
        estimated_size: usize,
        /// The bound on the serialized size of the transaction, in bytes.
        limit: usize,
        /// The number of Sapling inputs the step spends, including prior-step inputs.
        /// Carried so a wallet can explain the situation in terms of notes rather than
        /// bytes; the different shielded pools have very different per-input costs.
        sapling_input_count: usize,
        /// The number of Orchard inputs the step spends, including prior-step inputs.
        #[cfg(feature = "orchard")]
        orchard_input_count: usize,
        /// The number of Ironwood inputs the step spends, including prior-step inputs.
        #[cfg(feature = "orchard")]
        ironwood_input_count: usize,
    },
    /// At a target height where NU7 is active, the transaction that a step describes exceeds a
    /// shielded action limit of [ZIP 218], and so cannot be included in any block.
    ///
    /// A caller that receives this error must pay the amount in several smaller transactions,
    /// or consolidate small notes first, so that each transaction spends fewer notes.
    ///
    /// [ZIP 218]: https://zips.z.cash/zip-0218#transactions-exceeding-a-block-limit
    ShieldedActionLimitExceeded(ShieldedLimitExceeded),
}

impl Display for ProposalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProposalError::RequestTotalInvalid => write!(
                f,
                "The total requested output value is not a valid Zcash amount."
            ),
            ProposalError::Overflow => write!(
                f,
                "The total of transaction inputs overflows the valid range of Zcash values."
            ),
            ProposalError::BalanceError {
                input_total,
                output_total,
            } => write!(
                f,
                "Balance error: the output total {} was not equal to the input total {}",
                u64::from(*output_total),
                u64::from(*input_total)
            ),
            ProposalError::ShieldingInvalid => write!(
                f,
                "The proposal violates the rules for a shielding transaction."
            ),
            ProposalError::AnchorNotFound(h) => {
                write!(f, "Unable to compute anchor for block height {h:?}")
            }
            ProposalError::MissingShieldedAnchor => write!(
                f,
                "A proposal step that produces a shielded bundle must specify an anchor height."
            ),
            ProposalError::ReferenceError(r) => {
                write!(f, "No prior step output found for reference {r:?}")
            }
            ProposalError::StepDoubleSpend(r) => write!(
                f,
                "The proposal uses the output of step {r:?} in more than one place."
            ),
            ProposalError::ChainDoubleSpend(output_ref) => write!(
                f,
                "The proposal attempts to spend the same output twice: {}, {}, {}",
                output_ref.pool(),
                output_ref.txid(),
                output_ref.output_index()
            ),
            ProposalError::InputsLocked(output_ref) => write!(
                f,
                "A selected input is locked by a concurrent proposal (retry later): {}, {}, {}",
                output_ref.pool(),
                output_ref.txid(),
                output_ref.output_index()
            ),
            ProposalError::PaymentPoolsMismatch => write!(
                f,
                "The chosen payment pools did not match the payments of the transaction request."
            ),
            ProposalError::SpendsChange(r) => write!(
                f,
                "The proposal attempts to spends the change output created at step {r:?}.",
            ),
            ProposalError::Zip321(r) => {
                write!(f, "The proposal results in an invalid payment {r:?}.",)
            }
            ProposalError::PaymentAmountMissing(idx) => {
                write!(
                    f,
                    "Payment amount not specified for requested payment at index {idx}."
                )
            }
            #[cfg(feature = "transparent-inputs")]
            ProposalError::EphemeralOutputLeftUnspent(r) => write!(
                f,
                "The proposal created an ephemeral output at step {r:?} that was not spent in any later step.",
            ),
            #[cfg(feature = "transparent-inputs")]
            ProposalError::PaysTexFromShielded => write!(
                f,
                "The proposal included a payment to a TEX address and a spend from a shielded input in the same step.",
            ),
            #[cfg(feature = "transparent-inputs")]
            ProposalError::EphemeralOutputsInvalid => write!(
                f,
                "The proposal generator failed to correctly generate an ephemeral change output when needed for sending to a TEX address."
            ),
            #[cfg(feature = "transparent-inputs")]
            ProposalError::EphemeralAddressLinkability => write!(
                f,
                "The proposal requested spending funds in a way that would link activity on an ephemeral address to other wallet activity."
            ),
            #[cfg(feature = "transparent-inputs")]
            ProposalError::ShieldingRequiresShieldedRecipient => write!(
                f,
                "A shielding proposal's destination must have a shielded receiver."
            ),
            ProposalError::ShieldingPoolUnavailable(pool) => write!(
                f,
                "The value cannot be placed in the {pool:?} pool at the target height."
            ),
            #[cfg(feature = "transparent-inputs")]
            ProposalError::ShieldingSourceNotOwned(_) => write!(
                f,
                "A source address received funds on behalf of another account."
            ),
            #[cfg(feature = "transparent-inputs")]
            ProposalError::ShieldingIncomplete { value_left } => write!(
                f,
                "The proposal would leave {} zatoshis of transparent outputs unspent.",
                u64::from(*value_left)
            ),
            ProposalError::PaymentReceiverUnavailable(receiver) => write!(
                f,
                "The {receiver:?} receiver of the recipient is missing, or cannot be paid."
            ),
            #[cfg(feature = "transparent-inputs")]
            ProposalError::PqTransferNoReceiver => {
                write!(
                    f,
                    "The account's post-quantum P2SH receiver at external key index zero is not provisioned."
                )
            }
            #[cfg(feature = "transparent-inputs")]
            ProposalError::PqTransferNoIronwoodReceiver => {
                write!(
                    f,
                    "The account has no internal Ironwood receiver for change."
                )
            }
            #[cfg(feature = "transparent-inputs")]
            ProposalError::PqTransferExactLegacyUnsupported => {
                write!(
                    f,
                    "A post-quantum transfer cannot take an exact legacy transparent amount."
                )
            }
            #[cfg(feature = "transparent-inputs")]
            ProposalError::PqTransferSourceUnsupported(pool) => {
                write!(
                    f,
                    "This build cannot spend {pool:?} notes in a post-quantum transfer."
                )
            }
            #[cfg(feature = "transparent-inputs")]
            ProposalError::PqTransferInsufficientSource {
                pool,
                available,
                required,
            } => write!(
                f,
                "The {pool:?} pool can supply only {} zatoshis of the requested {}.",
                u64::from(*available),
                u64::from(*required),
            ),
            #[cfg(feature = "orchard")]
            ProposalError::OrchardPoolValueCreation {
                input_total,
                output_total,
            } => write!(
                f,
                "After Ironwood activation, a step that spends {} zatoshis from the Orchard pool may not return {} zatoshis to it.",
                u64::from(*input_total),
                u64::from(*output_total),
            ),
            #[cfg(feature = "orchard")]
            ProposalError::OrchardPoolPayment(index) => write!(
                f,
                "After Ironwood activation, no payment may be directed to the Orchard pool (payment index {index})."
            ),
            ProposalError::IncompatibleTxVersion(branch_id) => write!(
                f,
                "The requested transaction version is incompatible with consensus branch {branch_id:?}"
            ),
            ProposalError::OrchardReceiverRequiresIronwood(version) => write!(
                f,
                "After NU6.3 activation, a payment to an Orchard receiver requires a version 6 (Ironwood) transaction, but version {version:?} was requested."
            ),
            ProposalError::PqReceiverRequiresV7(version) => write!(
                f,
                "A payment to a post-quantum P2SH receiver requires a version 7 transaction, but version {version:?} was requested."
            ),
            ProposalError::PqPaymentBelowDustThreshold {
                payment_index,
                value,
            } => write!(
                f,
                "Payment {payment_index} to a post-quantum P2SH receiver, of {} zatoshis, is below the relay dust threshold.",
                u64::from(*value)
            ),
            ProposalError::TransactionTooLarge {
                estimated_size,
                limit,
                sapling_input_count,
                #[cfg(feature = "orchard")]
                orchard_input_count,
                #[cfg(feature = "orchard")]
                ironwood_input_count,
            } => {
                #[cfg(feature = "orchard")]
                let _ = (orchard_input_count, ironwood_input_count);
                write!(
                    f,
                    "The proposed transaction's estimated serialized size ({estimated_size} bytes) exceeds the limit of {limit} bytes. It spends {sapling_input_count} Sapling inputs"
                )?;
                #[cfg(feature = "orchard")]
                {
                    write!(
                        f,
                        ", {orchard_input_count} Orchard inputs, {ironwood_input_count} Ironwood inputs"
                    )?;
                }
                write!(
                    f,
                    "; reduce the payment amount or consolidate small notes before retrying."
                )
            }
            ProposalError::ShieldedActionLimitExceeded(exceeded) => write!(f, "{exceeded}"),
        }
    }
}

impl std::error::Error for ProposalError {}

/// The Sapling inputs to a proposed transaction.
#[derive(Clone, PartialEq, Eq)]
pub struct ShieldedInputs<NoteRef> {
    notes: NonEmpty<ReceivedNote<NoteRef, Note>>,
}

impl<NoteRef> ShieldedInputs<NoteRef> {
    /// Constructs a [`ShieldedInputs`] from its constituent parts.
    pub fn from_parts(notes: NonEmpty<ReceivedNote<NoteRef, Note>>) -> Self {
        Self { notes }
    }

    /// Returns the list of Sapling notes to be used as inputs to the proposed transaction.
    pub fn notes(&self) -> &NonEmpty<ReceivedNote<NoteRef, Note>> {
        &self.notes
    }
}

/// A proposal for a series of transactions to be created.
///
/// Each step of the proposal represents a separate transaction to be created. At present, only
/// transparent outputs of earlier steps may be spent in later steps; the ability to chain shielded
/// transaction steps may be added in a future update.
#[derive(Clone, PartialEq, Eq)]
pub struct Proposal<FeeRuleT, NoteRef> {
    fee_rule: FeeRuleT,
    min_target_height: TargetHeight,
    /// The confirmations policy under which the proposal was constructed. It is used to resolve
    /// the anchor for a step that carries no explicit anchor height (a purely transparent step;
    /// see [`Step::anchor_height`]).
    confirmations_policy: ConfirmationsPolicy,
    steps: NonEmpty<Step<NoteRef>>,
    /// The transaction version to build, if one was requested or chosen during proposal
    /// construction. When `None`, the transaction is built at the version implied by the target
    /// height (version 6 from NU6.3 onward).
    proposed_version: Option<TxVersion>,
}

impl<FeeRuleT, NoteRef> Proposal<FeeRuleT, NoteRef> {
    /// Constructs a validated multi-step [`Proposal`].
    ///
    /// This operation validates the proposal for agreement between outputs and inputs
    /// in the case of multi-step proposals, and ensures that no double-spends are being
    /// proposed.
    ///
    /// Parameters:
    /// * `fee_rule`: The fee rule observed by the proposed transaction.
    /// * `min_target_height`: The minimum block height at which the transaction may be created.
    /// * `steps`: A vector of steps that make up the proposal.
    pub fn multi_step(
        fee_rule: FeeRuleT,
        min_target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        steps: NonEmpty<Step<NoteRef>>,
    ) -> Result<Self, ProposalError> {
        let mut consumed_chain_inputs: BTreeSet<OutputRef> = BTreeSet::new();
        let mut consumed_prior_inputs: BTreeSet<StepOutput> = BTreeSet::new();

        for (i, step) in steps.iter().enumerate() {
            for prior_ref in step.prior_step_inputs() {
                // check that there are no forward references
                if prior_ref.step_index() >= i {
                    return Err(ProposalError::ReferenceError(*prior_ref));
                }
                // check that the reference is valid
                let prior_step = &steps[prior_ref.step_index()];
                match prior_ref.output_index() {
                    StepOutputIndex::Payment(idx) => {
                        if prior_step.transaction_request().payments().len() <= idx {
                            return Err(ProposalError::ReferenceError(*prior_ref));
                        }
                    }
                    StepOutputIndex::Change(idx) => {
                        if prior_step.balance().proposed_change().len() <= idx {
                            return Err(ProposalError::ReferenceError(*prior_ref));
                        }
                    }
                }
                // check that there are no double-spends
                if !consumed_prior_inputs.insert(*prior_ref) {
                    return Err(ProposalError::StepDoubleSpend(*prior_ref));
                }
            }

            for t_out in step.transparent_inputs() {
                let output_ref = OutputRef::new(
                    TxId::from_bytes(*t_out.outpoint().hash()),
                    PoolType::TRANSPARENT,
                    t_out.outpoint().n(),
                );
                if !consumed_chain_inputs.insert(output_ref) {
                    return Err(ProposalError::ChainDoubleSpend(output_ref));
                }
            }

            for s_out in step.shielded_inputs().iter().flat_map(|i| i.notes().iter()) {
                let output_ref = OutputRef::new(
                    *s_out.txid(),
                    PoolType::Shielded(s_out.note().pool()),
                    s_out.output_index().into(),
                );
                if !consumed_chain_inputs.insert(output_ref) {
                    return Err(ProposalError::ChainDoubleSpend(output_ref));
                }
            }
        }

        Ok(Self {
            fee_rule,
            min_target_height,
            confirmations_policy,
            proposed_version: None,
            steps,
        })
    }

    /// Constructs a validated [`Proposal`] having only a single step from its constituent parts.
    ///
    /// This operation validates balance consistency, payment pool and memo compatibility,
    /// and agreement between the `is_shielding` flag and the structure of the proposal.
    ///
    /// Parameters:
    /// * `transaction_request`: The ZIP 321 transaction request describing the payments to be
    ///   made.
    /// * `payment_pools`: A map from payment index to pool type.
    /// * `transparent_inputs`: The set of previous transparent outputs to be spent.
    /// * `shielded_inputs`: The sets of previous shielded outputs to be spent.
    /// * `anchor_height`: See [`Step::from_parts`].
    /// * `balance`: The change outputs to be added the transaction and the fee to be paid.
    /// * `fee_rule`: The fee rule observed by the proposed transaction.
    /// * `min_target_height`: The minimum block height at which the transaction may be created.
    /// * `is_shielding`: A flag that identifies whether this is a wallet-internal shielding
    ///   transaction.
    /// * `ironwood_active`: See [`Step::from_parts`].
    #[allow(clippy::too_many_arguments)]
    pub fn single_step(
        transaction_request: TransactionRequest,
        payment_pools: BTreeMap<usize, PoolType>,
        transparent_inputs: Vec<WalletTransparentOutput<()>>,
        shielded_inputs: Option<ShieldedInputs<NoteRef>>,
        anchor_height: BlockHeight,
        balance: TransactionBalance,
        fee_rule: FeeRuleT,
        min_target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        is_shielding: bool,
        #[cfg(feature = "orchard")] ironwood_active: bool,
    ) -> Result<Self, ProposalError> {
        Ok(Self {
            fee_rule,
            min_target_height,
            confirmations_policy,
            proposed_version: None,
            steps: NonEmpty::singleton(Step::from_parts(
                &[],
                transaction_request,
                payment_pools,
                transparent_inputs,
                shielded_inputs,
                Some(anchor_height),
                vec![],
                balance,
                is_shielding,
                #[cfg(feature = "orchard")]
                ironwood_active,
            )?),
        })
    }

    /// Returns the fee rule to be used by the transaction builder.
    pub fn fee_rule(&self) -> &FeeRuleT {
        &self.fee_rule
    }

    /// Returns the target height for which the proposal was prepared.
    ///
    /// The chain must contain at least this many blocks in order for the proposal to
    /// be executed.
    pub fn min_target_height(&self) -> TargetHeight {
        self.min_target_height
    }

    /// Returns the confirmations policy under which the proposal was constructed. It is used to
    /// resolve the anchor for a step that carries no explicit anchor height (a purely transparent
    /// step; see [`Step::anchor_height`]).
    pub fn confirmations_policy(&self) -> ConfirmationsPolicy {
        self.confirmations_policy
    }

    /// Returns the transaction version to build, if one was requested or chosen during proposal
    /// construction. When `None`, the transaction is built at the version implied by the target height
    /// (version 6 from NU6.3 onward).
    pub fn proposed_version(&self) -> Option<TxVersion> {
        self.proposed_version
    }

    /// Returns this proposal with the transaction version to build set to the given value.
    ///
    /// This does not re-validate the proposal against the version.
    pub fn with_proposed_version(mut self, proposed_version: Option<TxVersion>) -> Self {
        self.proposed_version = proposed_version;
        self
    }

    /// Returns the steps of the proposal. Each step corresponds to an independent transaction to
    /// be generated as a result of this proposal.
    pub fn steps(&self) -> &NonEmpty<Step<NoteRef>> {
        &self.steps
    }

    /// Returns the total value that the proposal pays to its recipients: the sum of the payments
    /// of every step, except a payment that a later step of the proposal spends. The value that
    /// a ZIP 320 proposal forwards to a TEX address is therefore counted once.
    ///
    /// Returns `Err` if the sum is outside the range `0..=MAX_MONEY` zatoshis.
    pub fn payment_total(&self) -> Result<Zatoshis, BalanceError> {
        let spent_payments = self
            .steps
            .iter()
            .flat_map(|step| step.prior_step_inputs())
            .filter_map(|input| match input.output_index() {
                StepOutputIndex::Payment(index) => Some((input.step_index(), index)),
                StepOutputIndex::Change(_) => None,
            })
            .collect::<BTreeSet<_>>();
        let mut received_values = self
            .steps
            .iter()
            .enumerate()
            .flat_map(|(step_index, step)| {
                let spent_payments = &spent_payments;
                step.transaction_request()
                    .payments()
                    .iter()
                    .filter(move |(index, _)| !spent_payments.contains(&(step_index, **index)))
                    .map(|(_, payment)| {
                        // `Step::from_parts` rejects a payment without an amount.
                        payment
                            .amount()
                            .expect("all payments of a step have amount values")
                    })
            });
        received_values
            .try_fold(Zatoshis::ZERO, |total, value| total + value)
            .ok_or(BalanceError::Overflow)
    }

    /// Returns the transparent inputs of every step of the proposal, in step order.
    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn transparent_inputs(&self) -> impl Iterator<Item = &WalletTransparentOutput<()>> {
        self.steps.iter().flat_map(|step| step.transparent_inputs())
    }

    /// Returns the total number of inputs across all steps of this proposal that belong to the
    /// given pool.
    ///
    /// For a shielded pool this is the number of spent notes of that pool (Ironwood notes are
    /// counted for [`PoolType::IRONWOOD`], not [`PoolType::ORCHARD`]); for
    /// [`PoolType::Transparent`] it is the number of transparent inputs. See
    /// [`Step::input_count_in_pool`].
    pub fn input_count_in_pool(&self, pool_type: PoolType) -> usize {
        self.steps
            .iter()
            .map(|step| step.input_count_in_pool(pool_type))
            .sum()
    }

    /// Returns a conservative upper-bound estimate of the total serialized byte size
    /// of all transactions this proposal describes. Each step is estimated independently,
    /// so the total is the sum of the per-step serialized sizes, not the size of a
    /// single transaction.
    ///
    /// `params` selects the version implied by the target height when no version is
    /// explicitly proposed.
    ///
    /// The estimate never under-counts. A transaction whose estimate is at most
    /// [`MAX_BLOCK_BYTES`] does not exceed the block size limit when built, but it is not
    /// necessarily mineable: a block must also contain its header and coinbase transaction.
    ///
    /// [`MAX_BLOCK_BYTES`]: zcash_protocol::constants::MAX_BLOCK_BYTES
    pub fn estimated_serialized_size<P: consensus::Parameters>(&self, params: &P) -> usize {
        let steps = self.steps();
        let version = self.effective_version(params);
        steps
            .iter()
            .map(|step| {
                step.estimated_serialized_size(version, &|s_ref| {
                    Self::resolve_prior_output_pool(steps, s_ref)
                })
            })
            .sum()
    }

    fn effective_version<P: consensus::Parameters>(&self, params: &P) -> TxVersion {
        self.proposed_version.unwrap_or_else(|| {
            TxVersion::suggested_for_height(params, self.min_target_height.into())
        })
    }

    /// Checks whether every step's estimated serialized size fits within `max_size`, returning
    /// [`ProposalError::TransactionTooLarge`] for the first step that does not.
    ///
    /// `params` selects the version implied by the target height when no version is
    /// explicitly proposed. This is called by the public proposal functions of
    /// `data_api::wallet` and the `create_proposed_transactions` /
    /// `create_pczt_from_proposal` build entry points, so it protects all input selectors
    /// (including third-party ones) and all build paths. It is not called during proposal deserialization, so
    /// previously-persisted proposals remain recoverable.
    pub fn check_transaction_size<P: consensus::Parameters>(
        &self,
        params: &P,
        max_size: MaxTransactionSize,
    ) -> Result<(), ProposalError> {
        let steps = self.steps();
        let version = self.effective_version(params);
        for step in steps.iter() {
            step.size_estimate(version, &|s_ref| {
                Self::resolve_prior_output_pool(steps, s_ref)
            })
            .remaining_bytes(version, max_size)?;
        }
        Ok(())
    }

    /// Checks every step against the shielded action limits of [ZIP 218], if the limits apply
    /// at the target height of the proposal: if NU7 is active there.
    ///
    /// Returns [`ProposalError::ShieldedActionLimitExceeded`] for the first step whose
    /// transaction exceeds a limit, and [`ProposalError::IncompatibleTxVersion`] if the counts of
    /// a step cannot form the bundles of the consensus branch; see [`Step::shielded_counts`].
    /// This is called wherever [`Self::check_transaction_size`] is called.
    ///
    /// [ZIP 218]: https://zips.z.cash/zip-0218#transactions-exceeding-a-block-limit
    pub fn check_shielded_action_limits<P: consensus::Parameters>(
        &self,
        params: &P,
    ) -> Result<(), ProposalError> {
        self.check_shielded_action_limits_with_padding(params, BundlePadding::DEFAULT)
    }

    pub(crate) fn check_shielded_action_limits_with_padding<P: consensus::Parameters>(
        &self,
        params: &P,
        orchard_padding: BundlePadding,
    ) -> Result<(), ProposalError> {
        let height = BlockHeight::from(self.min_target_height);
        if !zip218::action_limits_apply(params, height) {
            return Ok(());
        }
        let branch_id = BranchId::for_height(params, height);
        let steps = self.steps();
        for step in steps {
            step.shielded_counts_with_padding(branch_id, orchard_padding, |reference| {
                Self::resolve_prior_output_pool(steps, reference)
            })?
            .check_transaction_limits()
            .map_err(ProposalError::ShieldedActionLimitExceeded)?;
        }
        Ok(())
    }

    /// Resolves the pool of a prior-step output referenced by `s_ref`, by looking up
    /// the referenced step in the proposal's step list.
    fn resolve_prior_output_pool(steps: &NonEmpty<Step<NoteRef>>, s_ref: &StepOutput) -> PoolType {
        let prior = &steps[s_ref.step_index()];
        match s_ref.output_index() {
            StepOutputIndex::Payment(i) => *prior
                .payment_pools()
                .get(&i)
                .expect("payment pool exists for referenced payment"),
            StepOutputIndex::Change(i) => prior.balance().proposed_change()[i].output_pool(),
        }
    }
}

impl<FeeRuleT: Debug, NoteRef> Debug for Proposal<FeeRuleT, NoteRef> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proposal")
            .field("fee_rule", &self.fee_rule)
            .field("min_target_height", &self.min_target_height)
            .field("proposed_version", &self.proposed_version)
            .field("steps", &self.steps)
            .finish()
    }
}

/// A reference to either a payment or change output within a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StepOutputIndex {
    Payment(usize),
    Change(usize),
}

/// A reference to the output of a step in a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StepOutput {
    step_index: usize,
    output_index: StepOutputIndex,
}

impl StepOutput {
    /// Constructs a new [`StepOutput`] from its constituent parts.
    pub fn new(step_index: usize, output_index: StepOutputIndex) -> Self {
        Self {
            step_index,
            output_index,
        }
    }

    /// Returns the step index to which this reference refers.
    pub fn step_index(&self) -> usize {
        self.step_index
    }

    /// Returns the identifier for the payment or change output within
    /// the referenced step.
    pub fn output_index(&self) -> StepOutputIndex {
        self.output_index
    }
}

/// The inputs to be consumed and outputs to be produced in a proposed transaction.
#[derive(Clone, PartialEq, Eq)]
pub struct Step<NoteRef> {
    transaction_request: TransactionRequest,
    payment_pools: BTreeMap<usize, PoolType>,
    transparent_inputs: Vec<WalletTransparentOutput<()>>,
    shielded_inputs: Option<ShieldedInputs<NoteRef>>,
    /// The anchor height that binds every shielded-tree lookup performed while building this
    /// step's transaction — both shielded-input witnesses and shielded-output anchors.
    ///
    /// This is `Some` for any step that produces a shielded bundle — one that spends shielded
    /// notes, pays to a shielded pool, or returns shielded change. The anchor is selected from the
    /// wallet's checkpoints at proposal construction time and applied to every shielded-tree
    /// lookup, so a transaction with only routed shielded outputs (for example an Orchard-receiver
    /// payment routed into the Ironwood bundle post-NU6.3) remains indistinguishable from one that
    /// spends real shielded notes. Only a purely transparent step may carry `None`.
    anchor_height: Option<BlockHeight>,
    prior_step_inputs: Vec<StepOutput>,
    balance: TransactionBalance,
    is_shielding: bool,
}

/// Returns whether a step produces any shielded bundle — it spends shielded notes, pays to a
/// shielded pool, or returns change to a shielded pool. Such a step performs shielded-tree lookups
/// (including the dummy spends that pad an output-only bundle so it is indistinguishable from one
/// that spends real notes), so it must bind a concrete anchor against which those lookups are made.
pub(crate) fn produces_shielded_bundle(
    has_shielded_inputs: bool,
    payment_pools: &BTreeMap<usize, PoolType>,
    balance: &TransactionBalance,
) -> bool {
    has_shielded_inputs
        || payment_pools
            .values()
            .any(|pool| matches!(pool, PoolType::Shielded(_)))
        || balance
            .proposed_change()
            .iter()
            .any(|change| matches!(change.output_pool(), PoolType::Shielded(_)))
}

impl<NoteRef> Step<NoteRef> {
    /// Constructs a validated [`Step`] from its constituent parts.
    ///
    /// This operation validates balance consistency, payment pool and memo compatibility,
    /// and agreement between the `is_shielding` flag and the structure of the proposal.
    ///
    /// Parameters:
    /// * `transaction_request`: The ZIP 321 transaction request describing the payments
    ///   to be made.
    /// * `payment_pools`: A map from payment index to pool type. The set of payment indices
    ///   provided here must exactly match the set of payment indices in the [`TransactionRequest`],
    ///   and the selected pool for an index must correspond to a valid receiver of the
    ///   address at that index (or the address itself in the case of bare transparent or Sapling
    ///   addresses).
    /// * `transparent_inputs`: The set of previous transparent outputs to be spent.
    /// * `shielded_inputs`: The sets of previous shielded outputs to be spent.
    /// * `anchor_height`: The anchor height that binds every shielded-tree lookup performed
    ///   while building this step's transaction — both shielded-input witnesses and
    ///   shielded-output anchors. A step that produces a shielded bundle (spends shielded notes,
    ///   pays to a shielded pool, or returns shielded change) must provide `Some`; only a purely
    ///   transparent step may pass `None`.
    /// * `balance`: The change outputs to be added the transaction and the fee to be paid.
    /// * `is_shielding`: A flag that identifies whether this is a wallet-internal shielding
    ///   transaction.
    /// * `ironwood_active`: Whether the Ironwood pool is active at the target height for
    ///   which this step is proposed. When active, the step is checked against the
    ///   Orchard turnstile: no payment may be directed to the Orchard pool, and change
    ///   may be returned to it only when strictly less value returns than the step's
    ///   Orchard inputs remove.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        prior_steps: &[Step<NoteRef>],
        transaction_request: TransactionRequest,
        payment_pools: BTreeMap<usize, PoolType>,
        transparent_inputs: Vec<WalletTransparentOutput<()>>,
        shielded_inputs: Option<ShieldedInputs<NoteRef>>,
        anchor_height: Option<BlockHeight>,
        prior_step_inputs: Vec<StepOutput>,
        balance: TransactionBalance,
        is_shielding: bool,
        #[cfg(feature = "orchard")] ironwood_active: bool,
    ) -> Result<Self, ProposalError> {
        // Verify that the set of payment pools matches exactly a set of valid payment recipients
        if transaction_request.payments().len() != payment_pools.len() {
            return Err(ProposalError::PaymentPoolsMismatch);
        }
        for (idx, pool) in &payment_pools {
            if let Some(payment) = transaction_request.payments().get(idx) {
                // Ironwood notes are Orchard-shaped and delivered to the recipient's Orchard
                // receiver, so an Ironwood-pool payment is valid whenever the recipient can
                // receive Orchard.
                let deliverable = payment.recipient_address().can_receive_as(*pool)
                    || (*pool == PoolType::IRONWOOD
                        && payment
                            .recipient_address()
                            .can_receive_as(PoolType::ORCHARD));
                if !deliverable {
                    return Err(ProposalError::PaymentPoolsMismatch);
                }
                if *pool == PoolType::TRANSPARENT && payment.memo().is_some() {
                    return Err(ProposalError::Zip321(Zip321Error::TransparentMemo(*idx)));
                }
                if payment.amount().is_none() {
                    return Err(ProposalError::PaymentAmountMissing(*idx));
                }
            } else {
                return Err(ProposalError::PaymentPoolsMismatch);
            }
        }

        let transparent_input_total = transparent_inputs
            .iter()
            .map(|out| out.value())
            .try_fold(Zatoshis::ZERO, |acc, a| {
                (acc + a).ok_or(ProposalError::Overflow)
            })?;

        let shielded_input_total = shielded_inputs
            .iter()
            .flat_map(|s_in| s_in.notes().iter())
            .map(|out| out.note().value())
            .try_fold(Zatoshis::ZERO, |acc, a| acc + a)
            .ok_or(ProposalError::Overflow)?;

        let prior_step_input_total = prior_step_inputs
            .iter()
            .map(|s_ref| {
                let step = prior_steps
                    .get(s_ref.step_index)
                    .ok_or(ProposalError::ReferenceError(*s_ref))?;
                Ok(match s_ref.output_index {
                    StepOutputIndex::Payment(i) => step
                        .transaction_request
                        .payments()
                        .get(&i)
                        .ok_or(ProposalError::ReferenceError(*s_ref))?
                        .amount()
                        .ok_or(ProposalError::PaymentAmountMissing(i))?,
                    StepOutputIndex::Change(i) => step
                        .balance
                        .proposed_change()
                        .get(i)
                        .ok_or(ProposalError::ReferenceError(*s_ref))?
                        .value(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .try_fold(Zatoshis::ZERO, |acc, a| acc + a)
            .ok_or(ProposalError::Overflow)?;

        let input_total = (transparent_input_total + shielded_input_total + prior_step_input_total)
            .ok_or(ProposalError::Overflow)?;

        let request_total = transaction_request
            .total()
            .map_err(|_| ProposalError::RequestTotalInvalid)?
            .expect("all payments previously checked to have amount values");
        let output_total = (request_total + balance.total()).ok_or(ProposalError::Overflow)?;

        if is_shielding
            && (transparent_input_total == Zatoshis::ZERO
                || shielded_input_total > Zatoshis::ZERO
                || request_total > Zatoshis::ZERO)
        {
            return Err(ProposalError::ShieldingInvalid);
        }

        // After Ironwood activation, the Orchard turnstile only permits value to leave
        // the pool: payments may not be directed to the Orchard pool, and change may be
        // returned to it only when strictly less value returns than the step's Orchard
        // inputs remove.
        #[cfg(feature = "orchard")]
        if ironwood_active {
            // With Ironwood active, payment classification routes every Orchard-receiver
            // payment to the Ironwood pool before a step is constructed, so a payment
            // directed to the Orchard pool here can only arise through direct misuse of
            // this public constructor; reject it rather than construct a step whose
            // transaction could never be mined. The only Orchard-pool outputs a step may
            // create are change, which is validated below. The untrusted decode path
            // rejects such a payment pool before calling `from_parts` (see
            // `try_into_standard_proposal`).
            if let Some((index, _)) = payment_pools
                .iter()
                .find(|(_, pool)| **pool == PoolType::ORCHARD)
            {
                return Err(ProposalError::OrchardPoolPayment(*index));
            }

            let orchard_input_total = shielded_inputs
                .iter()
                .flat_map(|s_in| s_in.notes().iter())
                .filter(|n| n.note().pool() == ShieldedPool::Orchard)
                .map(|n| n.note().value())
                .try_fold(Zatoshis::ZERO, |acc, a| acc + a)
                .ok_or(ProposalError::Overflow)?;

            let orchard_change_total = balance
                .proposed_change()
                .iter()
                .filter(|c| c.output_pool() == PoolType::ORCHARD)
                .map(|c| c.value())
                .try_fold(Zatoshis::ZERO, |acc, a| acc + a)
                .ok_or(ProposalError::Overflow)?;

            if orchard_change_total.is_positive() && orchard_change_total >= orchard_input_total {
                return Err(ProposalError::OrchardPoolValueCreation {
                    input_total: orchard_input_total,
                    output_total: orchard_change_total,
                });
            }
        }

        // A step that produces any shielded bundle must bind a concrete anchor: every shielded-tree
        // lookup it performs — including the dummy spends that pad an output-only bundle so it is
        // indistinguishable from one that spends real notes — is made against that anchor. Only a
        // purely transparent step may omit it. The untrusted decode path rejects this same
        // combination at the parse boundary (see `try_into_standard_proposal`).
        if anchor_height.is_none()
            && produces_shielded_bundle(shielded_inputs.is_some(), &payment_pools, &balance)
        {
            return Err(ProposalError::MissingShieldedAnchor);
        }

        if input_total == output_total {
            Ok(Self {
                transaction_request,
                payment_pools,
                transparent_inputs,
                shielded_inputs,
                anchor_height,
                prior_step_inputs,
                balance,
                is_shielding,
            })
        } else {
            Err(ProposalError::BalanceError {
                input_total,
                output_total,
            })
        }
    }

    /// Returns the transaction request that describes the payments to be made.
    pub fn transaction_request(&self) -> &TransactionRequest {
        &self.transaction_request
    }
    /// Returns the map from payment index to the pool that has been selected
    /// for the output that will fulfill that payment.
    pub fn payment_pools(&self) -> &BTreeMap<usize, PoolType> {
        &self.payment_pools
    }
    /// Returns the transparent inputs that have been selected to fund the transaction.
    pub fn transparent_inputs(&self) -> &[WalletTransparentOutput<()>] {
        &self.transparent_inputs
    }
    /// Returns the shielded inputs that have been selected to fund the transaction.
    pub fn shielded_inputs(&self) -> Option<&ShieldedInputs<NoteRef>> {
        self.shielded_inputs.as_ref()
    }
    /// Returns the anchor height that binds every shielded-tree lookup performed while building
    /// this step's transaction, or `None` for a purely transparent step that performs no such
    /// lookup.
    pub fn anchor_height(&self) -> Option<BlockHeight> {
        self.anchor_height
    }
    /// Returns the inputs that should be obtained from the outputs of the transaction
    /// created to satisfy a previous step of the proposal.
    pub fn prior_step_inputs(&self) -> &[StepOutput] {
        self.prior_step_inputs.as_ref()
    }
    /// Returns the change outputs to be added to the transaction and the fee to be paid.
    pub fn balance(&self) -> &TransactionBalance {
        &self.balance
    }
    /// Returns a flag indicating whether or not the proposed transaction
    /// is exclusively wallet-internal (if it does not involve any external
    /// recipients).
    pub fn is_shielding(&self) -> bool {
        self.is_shielding
    }

    /// Returns whether or not this proposal requires interaction with the specified pool.
    pub fn involves(&self, pool_type: PoolType) -> bool {
        self.input_in_pool(pool_type)
            || self.output_in_pool(pool_type)
            || self.change_in_pool(pool_type)
    }

    /// Returns whether or not this step spends any inputs from the given pool.
    ///
    /// For a shielded pool this is true when a note of that protocol is spent; for
    /// [`PoolType::Transparent`] it is true when the step is a shielding step or has any
    /// transparent inputs.
    pub fn input_in_pool(&self, pool_type: PoolType) -> bool {
        match pool_type {
            PoolType::Transparent => self.is_shielding() || !self.transparent_inputs().is_empty(),
            PoolType::SAPLING => self.shielded_inputs().iter().any(|s_in| {
                s_in.notes()
                    .iter()
                    .any(|note| matches!(note.note().pool(), ShieldedPool::Sapling))
            }),
            PoolType::ORCHARD => self.shielded_inputs().iter().any(|s_in| {
                s_in.notes()
                    .iter()
                    .any(|note| matches!(note.note().pool(), ShieldedPool::Orchard))
            }),
            PoolType::IRONWOOD => self.shielded_inputs().iter().any(|s_in| {
                s_in.notes()
                    .iter()
                    .any(|note| matches!(note.note().pool(), ShieldedPool::Ironwood))
            }),
        }
    }

    /// Returns whether or not this step directs any payment output to the given pool.
    ///
    /// This does not consider change outputs; use [`Step::change_in_pool`] for those.
    pub fn output_in_pool(&self, pool_type: PoolType) -> bool {
        self.payment_pools().values().any(|pool| *pool == pool_type)
    }

    /// Returns whether or not this step directs any change output to the given pool.
    pub fn change_in_pool(&self, pool_type: PoolType) -> bool {
        self.balance()
            .proposed_change()
            .iter()
            .any(|c| c.output_pool() == pool_type)
    }

    /// Returns the number of inputs to this step that belong to the given pool.
    ///
    /// For a shielded pool this is the number of spent notes of that protocol; for
    /// [`PoolType::Transparent`] it is the number of transparent inputs.
    pub fn input_count_in_pool(&self, pool_type: PoolType) -> usize {
        match pool_type {
            PoolType::Transparent => self.transparent_inputs().len(),
            PoolType::SAPLING => self
                .shielded_inputs()
                .iter()
                .flat_map(|s_in| s_in.notes())
                .filter(|note| note.note().pool() == ShieldedPool::Sapling)
                .count(),
            PoolType::ORCHARD => self
                .shielded_inputs()
                .iter()
                .flat_map(|s_in| s_in.notes())
                .filter(|note| note.note().pool() == ShieldedPool::Orchard)
                .count(),
            PoolType::IRONWOOD => self
                .shielded_inputs()
                .iter()
                .flat_map(|s_in| s_in.notes())
                .filter(|note| note.note().pool() == ShieldedPool::Ironwood)
                .count(),
        }
    }

    /// Returns the number of payment outputs of this step that are directed to the given pool.
    ///
    /// This does not include change outputs; use [`Step::change_count_in_pool`] for those.
    pub fn output_count_in_pool(&self, pool_type: PoolType) -> usize {
        self.payment_pools()
            .values()
            .filter(|pool| **pool == pool_type)
            .count()
    }

    /// Returns the number of change outputs of this step that are directed to the given pool.
    pub fn change_count_in_pool(&self, pool_type: PoolType) -> usize {
        self.balance()
            .proposed_change()
            .iter()
            .filter(|c| c.output_pool() == pool_type)
            .count()
    }

    /// The value of this step's sole Ironwood PAYMENT output, or `None` when the step has any
    /// number of Ironwood payment outputs other than exactly one, or when that output's value is
    /// not determined (a ZIP 321 payment may carry no amount).
    ///
    /// Change is deliberately not considered. The fee model must reach the same verdict as
    /// [`Step::is_canonical_crossing`] from the same data, and at the point it decides an Ironwood
    /// change value is precisely the unknown it is solving for. That costs nothing: a step with
    /// Ironwood change alongside an Ironwood payment has two real Ironwood outputs, so its bundle
    /// already meets the default action floor and the padding makes no difference.
    #[cfg(feature = "orchard")]
    fn sole_ironwood_payment_value(&self) -> Option<Zatoshis> {
        let mut payments = self
            .payment_pools()
            .iter()
            .filter(|(_, pool)| **pool == PoolType::IRONWOOD)
            .map(|(index, _)| {
                self.transaction_request()
                    .payments()
                    .get(index)
                    .and_then(|payment| payment.amount())
            });

        match (payments.next(), payments.next()) {
            (Some(value), None) => value,
            _ => None,
        }
    }

    /// Returns whether this step is a *canonical crossing*: a step whose whole shape is
    /// indistinguishable from a [ZIP 318] migration transfer, and which is therefore built with a
    /// single unpadded Ironwood action so that it joins that anonymity set. See
    /// [`Step::ironwood_bundle_padding`].
    ///
    /// A migration transfer spends one Orchard note, pads its Orchard bundle to the default
    /// two-action floor (the spend plus its change, or a dummy when the note's value exactly
    /// covers the crossing and its fee), outputs one canonical denomination into the Ironwood
    /// pool, and is proved against a boundary of the anchor bucket grid. Every one of those is
    /// required here:
    ///
    /// - exactly one Orchard input and at most one Orchard change output, so that the Orchard
    ///   bundle is exactly two actions;
    /// - no change in any other pool;
    /// - no Ironwood spends, a step funded from Ironwood crossing nothing;
    /// - no Ironwood change, leaving a single Ironwood output;
    /// - that output's value is a canonical denomination under `params`;
    /// - the step's anchor lies on `params`' anchor bucket grid;
    /// - the fee equals `canonical_fee`, which the caller obtains from
    ///   [`fees::canonical_crossing_fee`] for the consensus parameters and target height the
    ///   transaction will actually be built against.
    ///
    /// [`fees::canonical_crossing_fee`]: crate::fees::canonical_crossing_fee
    ///
    /// Dropping the Ironwood padding without the rest would not buy anonymity but destroy it: an
    /// unpadded Ironwood bundle beside an Orchard bundle of the wrong size, or against a
    /// chain-tip anchor, is a shape nothing else on the network emits — a fingerprint rather than
    /// a disguise.
    ///
    /// [ZIP 318]: https://zips.z.cash/zip-0318
    #[cfg(feature = "orchard")]
    pub fn is_canonical_crossing<P: PoolMigrationConstants>(
        &self,
        params: &P,
        canonical_fee: Zatoshis,
    ) -> bool {
        self.input_count_in_pool(PoolType::ORCHARD) == 1
            && self.input_count_in_pool(PoolType::IRONWOOD) == 0
            && self.change_count_in_pool(PoolType::IRONWOOD) == 0
            // At most ONE Orchard change output. The Orchard bundle must be exactly two actions,
            // and from NU6.3 a spend and an output no longer share one, so its count is
            // `spends + outputs`: a second change output makes three. A multi-output change
            // strategy produces exactly that from a single large note.
            && self.change_count_in_pool(PoolType::ORCHARD) <= 1
            // Change anywhere else adds a bundle no migration transfer carries.
            && self.change_count_in_pool(PoolType::SAPLING) == 0
            && self.change_count_in_pool(PoolType::TRANSPARENT) == 0
            && self
                .sole_ironwood_payment_value()
                .is_some_and(|value| params.is_canonical_denomination(value))
            && self
                .anchor_height()
                .is_some_and(|anchor| params.anchor_grid().is_boundary(anchor))
            // ZIP 318 forbids a non-standard fee, which would partition the anonymity set as
            // surely as a non-standard shape. A `ChangeStrategy` may be built on any fee rule,
            // including a fixed non-standard one, so a structurally perfect crossing can still
            // carry a distinguishing fee.
            //
            // This condition is deliberately absent from `ironwood_bundle_padding`: the fee model
            // decides that padding WHILE computing the fee, so it cannot test the result against a
            // target. Keeping the fee here makes this predicate a gate on whether to keep a
            // proposal at all, rather than an input the builder must reproduce.
            && self.balance().fee_required() == canonical_fee
    }

    /// The transactional bundle padding the transaction builder must use for this step's Ironwood
    /// bundle: the padding the [`ChangeStrategy`] recorded when it computed the fee.
    ///
    /// This is READ, not re-derived. The builder must produce exactly the action count the fee was
    /// charged against, and a second derivation could disagree with the first — which is precisely
    /// what happens for a condition only one of them can evaluate, such as whether the resulting
    /// fee is itself canonical.
    ///
    /// [`ChangeStrategy`]: crate::fees::ChangeStrategy
    #[cfg(feature = "orchard")]
    pub fn ironwood_bundle_padding(&self) -> BundlePadding {
        let Some(dummy_outputs) = self.balance().dummy_outputs() else {
            return BundlePadding::DEFAULT;
        };

        let ironwood_spends = self.input_count_in_pool(PoolType::IRONWOOD);
        let real_outputs = self.output_count_in_pool(PoolType::IRONWOOD)
            + self.change_count_in_pool(PoolType::IRONWOOD);
        let target_actions = real_outputs + dummy_outputs.ironwood();

        // `pad_to_minimum` is only an 8-bit floor. If the requested transaction is larger than
        // that, its real spends and outputs already force the required action count, so no floor
        // is needed.
        u8::try_from(target_actions).map_or(BundlePadding::UNPADDED, |minimum| BundlePadding {
            bundle_required: target_actions > 0 && ironwood_spends == 0 && real_outputs == 0,
            pad_to_minimum: Some(minimum.max(1)),
        })
    }

    #[cfg(feature = "orchard")]
    fn orchard_style_action_count(
        &self,
        pool_type: PoolType,
        spends: usize,
        padding: BundlePadding,
        bundle_version: ::orchard::bundle::BundleVersion,
    ) -> Result<usize, &'static str> {
        orchard_fees::transactional_action_count(
            padding.bundle_type(),
            bundle_version,
            spends,
            self.output_count_in_pool(pool_type) + self.change_count_in_pool(pool_type),
        )
    }

    /// Returns the number of actions the transaction builder will produce for this step's
    /// Orchard-pool bundle, given the bundle padding and version it will be configured with.
    ///
    /// The count depends upon the bundle version: prior to NU6.3, an action may carry both a
    /// spend and an output, so a bundle requires `max(spends, outputs)` actions; from NU6.3
    /// onwards the Orchard pool disables cross-address transfers, and each requested spend and
    /// output is instead paired with a fabricated zero-valued counterpart, so a bundle requires
    /// `spends + outputs` actions. The padding determines the floor applied on top of that count.
    ///
    /// The caller must pass the same padding and version the transaction builder will be
    /// configured with, otherwise the count will not match the bundle that is built.
    /// [`bundle_version_for_branch`] returns the version applicable to a given consensus branch
    /// and pool. Standard transactions use [`BundlePadding::DEFAULT`] for Orchard; PCZT
    /// creation accepts Orchard padding from the caller. [`Step::ironwood_bundle_padding`]
    /// derives the Ironwood padding.
    ///
    /// A step describes a wallet spend, which is never a coinbase transaction, so this takes a
    /// [`BundlePadding`] rather than a full bundle type: coinbase construction is a property of the
    /// whole transaction and is not representable here.
    ///
    /// # Errors
    ///
    /// Returns an error if this step's Orchard spend and output counts are incompatible with
    /// the given padding and version.
    ///
    /// [`bundle_version_for_branch`]: zcash_primitives::transaction::components::orchard::bundle_version_for_branch
    #[cfg(feature = "orchard")]
    pub fn orchard_action_count(
        &self,
        padding: BundlePadding,
        bundle_version: ::orchard::bundle::BundleVersion,
    ) -> Result<usize, &'static str> {
        let spends = self.input_count_in_pool(PoolType::ORCHARD);
        self.orchard_style_action_count(PoolType::ORCHARD, spends, padding, bundle_version)
    }

    /// Returns the number of actions the transaction builder will produce for this step's
    /// Ironwood-pool bundle, given the bundle padding and version it will be configured with.
    ///
    /// See [`Step::orchard_action_count`] for how the count is determined; the Ironwood pool
    /// permits cross-address transfers, so an Ironwood bundle requires
    /// `max(spends, outputs)` actions before padding.
    ///
    /// # Errors
    ///
    /// Returns an error if this step's Ironwood spend and output counts are incompatible with
    /// the given padding and version.
    #[cfg(feature = "orchard")]
    pub fn ironwood_action_count(
        &self,
        padding: BundlePadding,
        bundle_version: ::orchard::bundle::BundleVersion,
    ) -> Result<usize, &'static str> {
        let spends = self.input_count_in_pool(PoolType::IRONWOOD);
        self.orchard_style_action_count(PoolType::IRONWOOD, spends, padding, bundle_version)
    }

    /// Returns the counts of the shielded components of the transaction that this step
    /// describes, as [ZIP 218] counts them, for a transaction in the consensus branch
    /// `branch_id`.
    ///
    /// The counts are those of the bundles that the transaction builder produces:
    /// - the Sapling bundle with the padding of `sapling::builder::BundleType::DEFAULT`, counting
    ///   the dummy Sapling outputs that the change strategy recorded;
    /// - the Orchard bundle with [`BundlePadding::DEFAULT`];
    /// - the Ironwood bundle with the padding of [`Step::ironwood_bundle_padding`].
    ///
    /// A step creates no Sprout JoinSplit.
    /// This counts only direct inputs. Use [`Proposal::check_shielded_action_limits`] to
    /// account for references to prior steps.
    ///
    /// # Errors
    ///
    /// Returns [`ProposalError::IncompatibleTxVersion`] if the Orchard or Ironwood spends and
    /// outputs of the step cannot form a bundle of the version that `branch_id` uses for that
    /// pool.
    ///
    /// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "",
        doc = "[`BundlePadding::DEFAULT`]: Step"
    )]
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "[`Step::ironwood_bundle_padding`]: Step"
    )]
    pub fn shielded_counts(&self, branch_id: BranchId) -> Result<ShieldedCounts, ProposalError> {
        self.shielded_counts_with_padding(branch_id, BundlePadding::DEFAULT, |_| {
            PoolType::Transparent
        })
    }

    fn shielded_counts_with_padding(
        &self,
        branch_id: BranchId,
        orchard_padding: BundlePadding,
        resolve_prior_pool: impl Fn(&StepOutput) -> PoolType,
    ) -> Result<ShieldedCounts, ProposalError> {
        let spends = |pool| {
            let pool = PoolType::Shielded(pool);
            self.input_count_in_pool(pool)
                + self
                    .prior_step_inputs()
                    .iter()
                    .filter(|reference| resolve_prior_pool(reference) == pool)
                    .count()
        };
        let outputs = |pool| {
            let pool_type = PoolType::Shielded(pool);
            self.output_count_in_pool(pool_type)
                + self.change_count_in_pool(pool_type)
                + if pool == ShieldedPool::Sapling {
                    self.balance()
                        .dummy_outputs()
                        .map_or(0, |dummy| dummy.sapling())
                } else {
                    0
                }
        };
        #[cfg(feature = "orchard")]
        let ironwood_padding = self.ironwood_bundle_padding();
        #[cfg(not(feature = "orchard"))]
        let ironwood_padding = BundlePadding::DEFAULT;
        Self::shielded_counts_for_shape(
            branch_id,
            spends,
            outputs,
            orchard_padding,
            ironwood_padding,
        )
    }

    /// Counts the padded bundles for the given spends, outputs, and padding policies.
    /// `outputs` includes any explicitly requested dummy Sapling outputs.
    pub(crate) fn shielded_counts_for_shape(
        branch_id: BranchId,
        spends: impl Fn(ShieldedPool) -> usize,
        outputs: impl Fn(ShieldedPool) -> usize,
        _orchard_padding: BundlePadding,
        _ironwood_padding: BundlePadding,
    ) -> Result<ShieldedCounts, ProposalError> {
        let sapling_type = ::sapling::builder::BundleType::DEFAULT;
        let incompatible = |_| ProposalError::IncompatibleTxVersion(branch_id);
        let requested_sapling_spends = spends(ShieldedPool::Sapling);
        let requested_sapling_outputs = outputs(ShieldedPool::Sapling);
        let sapling_spends = sapling_type
            .num_spends(requested_sapling_spends)
            .map_err(incompatible)?;
        let sapling_outputs = sapling_type
            .num_outputs(requested_sapling_spends, requested_sapling_outputs)
            .map_err(incompatible)?;

        // A pool without a bundle version in `branch_id` can carry no spend or output.
        #[cfg(feature = "orchard")]
        let (orchard_actions, ironwood_actions) = {
            let orchard_spends = spends(ShieldedPool::Orchard);
            let ironwood_spends = spends(ShieldedPool::Ironwood);
            let orchard_outputs = outputs(ShieldedPool::Orchard);
            let ironwood_outputs = outputs(ShieldedPool::Ironwood);
            let has_orchard_bundle = orchard_spends + orchard_outputs > 0;
            let orchard_actions = match bundle_version_for_branch(branch_id, ValuePool::Orchard) {
                Some(version) if has_orchard_bundle => orchard_fees::transactional_action_count(
                    _orchard_padding.bundle_type(),
                    version,
                    orchard_spends,
                    orchard_outputs,
                )
                .map_err(incompatible)?,
                None if has_orchard_bundle => {
                    return Err(ProposalError::IncompatibleTxVersion(branch_id));
                }
                Some(_) | None => 0,
            };
            let ironwood_actions = match bundle_version_for_branch(branch_id, ValuePool::Ironwood) {
                Some(version) => orchard_fees::transactional_action_count(
                    _ironwood_padding.bundle_type(),
                    version,
                    ironwood_spends,
                    ironwood_outputs,
                )
                .map_err(incompatible)?,
                None if ironwood_spends + ironwood_outputs > 0 => {
                    return Err(ProposalError::IncompatibleTxVersion(branch_id));
                }
                None => 0,
            };
            (orchard_actions, ironwood_actions)
        };
        #[cfg(not(feature = "orchard"))]
        let (orchard_actions, ironwood_actions) = (0, 0);

        Ok(ShieldedCounts::new(
            sapling_spends,
            sapling_outputs,
            orchard_actions,
            ironwood_actions,
            0,
        ))
    }

    /// Returns a conservative upper-bound estimate of the serialized byte size of the
    /// transaction this step describes.
    ///
    /// `resolve_prior_pool` resolves the pool of each prior-step output this step spends.
    /// The caller passes the proposal's full step list so `step_index()` always resolves.
    ///
    /// The estimate sums the per-element byte costs of every input, output, and change
    /// output the step carries — including prior-step inputs and dummy outputs — plus
    /// the per-bundle overhead that each present bundle contributes (header fields,
    /// binding signatures, and the Orchard/Ironwood bundle proof). Each per-element cost
    /// is an upper bound:
    /// - Transparent inputs use their actual known serialized size (so P2SH inputs,
    ///   which can be larger than the P2PKH standard, are not under-counted), with the
    ///   consensus-maximum input size for inputs whose script size is unknown.
    /// - Sapling uses the v4 serialized form, which carries proofs and signatures
    ///   inline — a conservative upper bound, since v5 moves these to bundle-level
    ///   fields.
    /// - Orchard and Ironwood use [`ACTION_SIZE`] for each action description, plus
    ///   the per-action spend authorization signature and the per-action proof share,
    ///   computed via [`orchard::Proof::expected_proof_size`].
    ///
    /// The per-bundle overhead is added only when a bundle is present, so a
    /// purely-transparent transaction is not charged for Sapling or Orchard proof
    /// data it does not carry. Action counts account for both the default padding floor
    /// (`spends + outputs + 2`) and any dummy outputs the change strategy recorded via
    /// [`TransactionBalance::dummy_outputs`], taking the larger so a nonzero dummy count
    /// is never under-counted.
    ///
    /// For a v7 transaction, the estimate also counts the [ZIP 248] framing: the value pool
    /// deltas, the map entry headers of each bundle, the extra fields of the transparent
    /// bundle, and the sighash information of each shielded signature.
    ///
    /// The estimate is conservative (it never under-counts), so comparing it against
    /// [`MAX_BLOCK_BYTES`] is a safe size bound: a step whose estimate fits within a
    /// block will fit when built, and a step whose estimate exceeds a block may or may
    /// not fit, but rejecting the latter at proposal time prevents input selection from
    /// constructing a transaction that can never be mined. Passing the gate is necessary
    /// but not sufficient for mineability: `MAX_BLOCK_BYTES` is the *block* size limit,
    /// and a transaction that fits just under it still cannot be mined because the block
    /// must also carry its header and coinbase transaction. The builder is the final
    /// authority.
    ///
    /// [`ACTION_SIZE`]: zcash_primitives::transaction::components::orchard::ACTION_SIZE
    /// [`MAX_BLOCK_BYTES`]: zcash_protocol::constants::MAX_BLOCK_BYTES
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    pub(crate) fn estimated_serialized_size(
        &self,
        version: TxVersion,
        resolve_prior_pool: &impl Fn(&StepOutput) -> PoolType,
    ) -> usize {
        self.size_estimate(version, resolve_prior_pool)
            .serialized_size(version)
    }

    fn size_estimate(
        &self,
        version: TxVersion,
        resolve_prior_pool: &impl Fn(&StepOutput) -> PoolType,
    ) -> TransactionSizeEstimate {
        // Single-pass tally of shielded inputs by pool, counting both the step's own
        // shielded inputs and prior-step inputs that spend shielded outputs.
        let mut sapling_spends = 0usize;
        let mut orchard_spends = 0usize;
        let mut ironwood_spends = 0usize;

        if let Some(shielded) = self.shielded_inputs() {
            for note in shielded.notes().iter() {
                match note.note().pool() {
                    ShieldedPool::Sapling => sapling_spends += 1,
                    ShieldedPool::Orchard => orchard_spends += 1,
                    ShieldedPool::Ironwood => ironwood_spends += 1,
                }
            }
        }

        // Prior-step inputs: each references an output of a preceding step. The closure
        // resolves the pool of the referenced output. For transparent Payment-sourced
        // prior inputs, use the consensus maximum input size (the recipient could be
        // P2SH with a large scriptSig); for Change-sourced transparent prior inputs,
        // use the P2PKH standard (ephemeral change outputs are wallet-internal P2PKH).
        let mut prior_transparent_input_bytes = 0usize;
        for s_ref in self.prior_step_inputs() {
            let pool = resolve_prior_pool(s_ref);
            match pool {
                PoolType::Transparent => {
                    let size = match s_ref.output_index() {
                        StepOutputIndex::Payment(_) => {
                            transparent_fees::max_legacy_input_size(version)
                        }
                        StepOutputIndex::Change(_) => {
                            transparent_fees::standard_p2pkh_input_size(version)
                        }
                    };
                    prior_transparent_input_bytes += size;
                }
                PoolType::SAPLING => sapling_spends += 1,
                PoolType::ORCHARD => orchard_spends += 1,
                PoolType::IRONWOOD => ironwood_spends += 1,
            }
        }

        // Transparent inputs: use each input's actual serialized size where known, so
        // that P2SH inputs are not under-counted. For inputs whose script size is
        // unknown, use the consensus-maximum input size.
        let transparent_input_bytes = self
            .transparent_inputs()
            .iter()
            .map(|input| estimated_transparent_input_bytes(input, version))
            .sum::<usize>();

        // Transparent outputs. A transparent payment may be to a legacy address or to a
        // post-quantum P2SH receiver, so charge each one the larger of the two sizes.
        let transparent_payment_outputs =
            self.output_count_in_pool(PoolType::Transparent) * TRANSPARENT_PAYMENT_OUTPUT_SIZE;
        let pays_pq_change = self
            .transparent_inputs()
            .iter()
            .any(|input| matches!(input.coin(), crate::wallet::WalletTransparentCoin::Pq(_)));
        let transparent_change_outputs = self
            .balance()
            .proposed_change()
            .iter()
            .filter(|change| change.output_pool() == PoolType::Transparent)
            .map(|change| {
                if pays_pq_change && !change.is_ephemeral() {
                    pq::OUTPUT_BYTES
                } else {
                    P2PKH_STANDARD_OUTPUT_SIZE
                }
            })
            .sum::<usize>();
        let transparent_present = !self.transparent_inputs().is_empty()
            || prior_transparent_input_bytes > 0
            || transparent_payment_outputs > 0
            || transparent_change_outputs > 0;

        // Dummy outputs recorded by the change strategy. These pad the shielded bundles
        // beyond the default `spends + outputs + 2` floor; the estimate must charge for
        // them so a nonzero dummy count is never under-counted.
        let dummy = self.balance().dummy_outputs();
        #[cfg(not(feature = "orchard"))]
        let _ = (orchard_spends, ironwood_spends);

        TransactionSizeEstimate {
            transparent_input_bytes: transparent_input_bytes + prior_transparent_input_bytes,
            transparent_output_bytes: transparent_payment_outputs + transparent_change_outputs,
            transparent_present,
            sapling: BundleSizeEstimate {
                spends: sapling_spends,
                outputs: self.output_count_in_pool(PoolType::SAPLING)
                    + self.change_count_in_pool(PoolType::SAPLING),
                dummy: dummy.map_or(0, |d| d.sapling()),
            },
            #[cfg(feature = "orchard")]
            orchard: BundleSizeEstimate {
                spends: orchard_spends,
                outputs: self.output_count_in_pool(PoolType::ORCHARD)
                    + self.change_count_in_pool(PoolType::ORCHARD),
                dummy: dummy.map_or(0, |d| d.orchard()),
            },
            #[cfg(feature = "orchard")]
            ironwood: BundleSizeEstimate {
                spends: ironwood_spends,
                outputs: self.output_count_in_pool(PoolType::IRONWOOD)
                    + self.change_count_in_pool(PoolType::IRONWOOD),
                dummy: dummy.map_or(0, |d| d.ironwood()),
            },
        }
    }
}

/// The number of shielded outputs of a shielding transaction, its payment and its padding,
/// that [`TransactionSizeEstimate::shielding_input_allowance`] reserves room for.
#[cfg(feature = "transparent-inputs")]
const SHIELDING_OUTPUT_COUNT: usize = 2;

/// The size charged for a transparent payment output, which may be to a legacy address or to a
/// post-quantum P2SH receiver: the larger of the two sizes.
const TRANSPARENT_PAYMENT_OUTPUT_SIZE: usize = if pq::OUTPUT_BYTES > P2PKH_STANDARD_OUTPUT_SIZE {
    pq::OUTPUT_BYTES
} else {
    P2PKH_STANDARD_OUTPUT_SIZE
};

/// Returns the input's known size, or the consensus maximum for an unknown legacy input.
pub(crate) fn estimated_transparent_input_bytes(
    input: &impl transparent_fees::InputView,
    version: TxVersion,
) -> usize {
    match input.serialized_size(version) {
        transparent_fees::InputSize::Legacy(size) | transparent_fees::InputSize::Pq(size) => size,
        transparent_fees::InputSize::Unknown(_) => transparent_fees::max_legacy_input_size(version),
    }
}

/// The counts needed to estimate a shielded bundle's size.
pub(crate) struct BundleSizeEstimate {
    pub(crate) spends: usize,
    pub(crate) outputs: usize,
    pub(crate) dummy: usize,
}

/// The shape needed to bound a transaction's serialized size before constructing it.
pub(crate) struct TransactionSizeEstimate {
    pub(crate) transparent_input_bytes: usize,
    pub(crate) transparent_output_bytes: usize,
    pub(crate) transparent_present: bool,
    pub(crate) sapling: BundleSizeEstimate,
    #[cfg(feature = "orchard")]
    pub(crate) orchard: BundleSizeEstimate,
    #[cfg(feature = "orchard")]
    pub(crate) ironwood: BundleSizeEstimate,
}

impl TransactionSizeEstimate {
    /// Returns the estimate for a transaction that spends the given transparent inputs and
    /// `spends(pool)` notes of each shielded pool, has `transparent_outputs` transparent
    /// outputs (payments, ephemeral outputs, and change), and sends `shielded_outputs(pool)`
    /// outputs, payments and change, to each shielded pool. It has no dummy outputs beyond the
    /// default padding.
    pub(crate) fn for_shape(
        version: TxVersion,
        transparent_inputs: &[impl transparent_fees::InputView],
        transparent_outputs: usize,
        spends: impl Fn(ShieldedPool) -> usize,
        shielded_outputs: impl Fn(ShieldedPool) -> usize,
    ) -> Self {
        let bundle = |pool| BundleSizeEstimate {
            spends: spends(pool),
            outputs: shielded_outputs(pool),
            dummy: 0,
        };
        #[cfg(not(feature = "orchard"))]
        let _ = (
            spends(ShieldedPool::Orchard),
            spends(ShieldedPool::Ironwood),
        );
        TransactionSizeEstimate {
            transparent_input_bytes: transparent_inputs
                .iter()
                .map(|input| estimated_transparent_input_bytes(input, version))
                .sum(),
            transparent_output_bytes: transparent_outputs * TRANSPARENT_PAYMENT_OUTPUT_SIZE,
            transparent_present: !transparent_inputs.is_empty() || transparent_outputs > 0,
            sapling: bundle(ShieldedPool::Sapling),
            #[cfg(feature = "orchard")]
            orchard: bundle(ShieldedPool::Orchard),
            #[cfg(feature = "orchard")]
            ironwood: bundle(ShieldedPool::Ironwood),
        }
    }

    /// Returns the estimate for a transaction that spends transparent inputs (counted
    /// separately) and sends a shielding transaction's two outputs, its payment and its
    /// padding, to `pool`.
    #[cfg(feature = "transparent-inputs")]
    fn shielding_outputs(pool: ShieldedPool) -> Self {
        let bundle = |bundle_pool| BundleSizeEstimate {
            spends: 0,
            outputs: if bundle_pool == pool {
                SHIELDING_OUTPUT_COUNT
            } else {
                0
            },
            dummy: 0,
        };
        TransactionSizeEstimate {
            transparent_input_bytes: 0,
            transparent_output_bytes: 0,
            transparent_present: true,
            sapling: bundle(ShieldedPool::Sapling),
            #[cfg(feature = "orchard")]
            orchard: bundle(ShieldedPool::Orchard),
            #[cfg(feature = "orchard")]
            ironwood: bundle(ShieldedPool::Ironwood),
        }
    }

    /// Returns the bytes that the transparent inputs of a shielding transaction may occupy within
    /// `max_size`: the bound less the size of the rest of the transaction, framing and outputs,
    /// for the shielded pool and transaction version that make it largest.
    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn shielding_input_allowance(max_size: MaxTransactionSize) -> usize {
        let pools = [
            ShieldedPool::Sapling,
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard,
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood,
        ];
        let versions = [TxVersion::V5, TxVersion::V6, TxVersion::V7];
        let overhead = pools
            .iter()
            .flat_map(|pool| {
                versions
                    .iter()
                    .map(|version| Self::shielding_outputs(*pool).serialized_size(*version))
            })
            .max()
            .unwrap_or(0);
        max_size.bytes().saturating_sub(overhead)
    }

    /// Returns the bytes that remain below `max_size` after the estimated serialized size of the
    /// transaction.
    pub(crate) fn remaining_bytes(
        &self,
        version: TxVersion,
        max_size: MaxTransactionSize,
    ) -> Result<usize, ProposalError> {
        let limit = max_size.bytes();
        let estimated_size = self.serialized_size(version);
        limit
            .checked_sub(estimated_size)
            .ok_or(ProposalError::TransactionTooLarge {
                estimated_size,
                limit,
                sapling_input_count: self.sapling.spends,
                #[cfg(feature = "orchard")]
                orchard_input_count: self.orchard.spends,
                #[cfg(feature = "orchard")]
                ironwood_input_count: self.ironwood.spends,
            })
    }

    fn serialized_size(&self, version: TxVersion) -> usize {
        // The maximum padding the default Orchard/Ironwood bundle type applies.
        #[cfg(feature = "orchard")]
        const ORCHARD_PADDING_ACTIONS: usize = 2;

        // Sapling spends and outputs. The default bundle type pads to at least two
        // outputs when there are any spends or outputs; adding 2 to each count covers
        // the padding floor. If the change strategy recorded dummy Sapling outputs,
        // charge for those too.
        let BundleSizeEstimate {
            spends: sapling_spends,
            outputs: sapling_outputs,
            dummy: sapling_dummy,
        } = self.sapling;
        let sapling_bundle_present = sapling_spends > 0 || sapling_outputs > 0 || sapling_dummy > 0;
        let sapling_spend_bytes = if sapling_bundle_present {
            (sapling_spends + 2) * SPEND_DESCRIPTION_SIZE
        } else {
            0
        };
        let sapling_output_bytes = if sapling_bundle_present {
            (sapling_outputs + 2 + sapling_dummy) * OUTPUT_DESCRIPTION_SIZE
        } else {
            0
        };

        // Orchard and Ironwood bundles. Each action costs `ACTION_SIZE` plus the
        // per-action spend authorization signature; the bundle proof is
        // `Proof::expected_proof_size(num_actions)` (a fixed base plus a per-action
        // share), computed via the orchard crate's own `pub const fn`.
        #[cfg(feature = "orchard")]
        let orchard_actions = orchard_style_action_count(
            self.orchard.spends,
            self.orchard.outputs,
            self.orchard.dummy,
            ORCHARD_PADDING_ACTIONS,
        );
        #[cfg(feature = "orchard")]
        let ironwood_actions = orchard_style_action_count(
            self.ironwood.spends,
            self.ironwood.outputs,
            self.ironwood.dummy,
            ORCHARD_PADDING_ACTIONS,
        );
        #[cfg(not(feature = "orchard"))]
        let (orchard_actions, ironwood_actions) = (0usize, 0usize);
        #[cfg(feature = "orchard")]
        let (orchard_bundle_bytes, ironwood_bundle_bytes) = (
            orchard_style_bundle_bytes(orchard_actions),
            orchard_style_bundle_bytes(ironwood_actions),
        );
        #[cfg(not(feature = "orchard"))]
        let (orchard_bundle_bytes, ironwood_bundle_bytes) = (0usize, 0usize);

        // Each present bundle signs once for its binding signature, in addition to one
        // signature per Sapling spend or Orchard-family action.
        let binding_signature = |count: usize| count + usize::from(count > 0);
        let v7_framing = v7_framing_bytes(
            version,
            V7FramingShape {
                bundles: usize::from(self.transparent_present)
                    + usize::from(sapling_bundle_present)
                    + usize::from(orchard_actions > 0)
                    + usize::from(ironwood_actions > 0),
                transparent: self.transparent_present,
                shielded_signatures: binding_signature(if sapling_bundle_present {
                    sapling_spends + 2
                } else {
                    0
                }) + binding_signature(orchard_actions)
                    + binding_signature(ironwood_actions),
            },
        );

        TX_HEADER_SIZE
            + usize::from(self.transparent_present) * TRANSPARENT_BUNDLE_OVERHEAD
            + self.transparent_input_bytes
            + self.transparent_output_bytes
            + (sapling_bundle_present as usize) * SAPLING_BUNDLE_OVERHEAD
            + sapling_spend_bytes
            + sapling_output_bytes
            + orchard_bundle_bytes
            + ironwood_bundle_bytes
            + v7_framing
    }
}

/// Returns an upper bound on the number of actions in an Orchard-family bundle (Orchard or
/// Ironwood), given the number of shielded spends, real outputs, and dummy outputs the step
/// directs to that pool.
///
/// The count is zero when the step directs nothing to the pool, because the transaction then
/// has no bundle for it. Otherwise it is `max(spends + outputs + padding, outputs + dummy)`, so
/// a nonzero dummy count is never under-counted.
#[cfg(feature = "orchard")]
fn orchard_style_action_count(
    spends: usize,
    outputs: usize,
    dummy_outputs: usize,
    padding_actions: usize,
) -> usize {
    if spends == 0 && outputs == 0 && dummy_outputs == 0 {
        0
    } else {
        (spends + outputs + padding_actions).max(outputs + dummy_outputs)
    }
}

/// Returns the estimated byte size of an Orchard-family bundle with `num_actions` actions, or
/// zero when `num_actions` is zero.
#[cfg(feature = "orchard")]
fn orchard_style_bundle_bytes(num_actions: usize) -> usize {
    if num_actions > 0 {
        ORCHARD_BUNDLE_OVERHEAD
            + Proof::expected_proof_size(num_actions)
            + num_actions * (ORCHARD_ACTION_SIZE + ORCHARD_AUTH_SIG_SIZE)
    } else {
        0
    }
}

/// The parts of a step's transaction that determine the size of its v7 framing.
struct V7FramingShape {
    /// The number of bundles the transaction carries.
    bundles: usize,
    /// Whether the transaction carries a transparent bundle.
    transparent: bool,
    /// The number of Sapling, Orchard and Ironwood signatures, binding signatures included.
    shielded_signatures: usize,
}

/// The size of an `mValuePoolDeltas` entry of a v7 transaction: the one-byte compactSize
/// encodings of a registered `bundleType` and of `bundleVariant`, and the 8-byte value.
const V7_VALUE_POOL_DELTA_SIZE: usize = 1 + 1 + 8;

/// The number of bundle types with a value pool in the [ZIP 248] bundle type registry. A v7
/// transaction carries at most one `mValuePoolDeltas` entry for each.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
const V7_VALUE_POOL_BUNDLE_TYPES: usize = 7;

/// An upper bound on the key and length prefix of an `mEffectBundles` or `mAuthBundles` entry
/// of a v7 transaction: the one-byte compactSize encodings of a registered `bundleType` and of
/// `bundleVariant`, and the compactSize encoding of a payload length below 2^32.
const V7_BUNDLE_ENTRY_HEADER_SIZE: usize = 1 + 1 + 5;

/// The fields of a v7 transparent bundle that [`TRANSPARENT_BUNDLE_OVERHEAD`] does not cover:
/// the compactSize counts of the PQ input and PQ output lists, and the lock time.
const V7_TRANSPARENT_EXTRA_SIZE: usize = 9 + 9 + 4;

/// Returns an upper bound on the bytes that the [ZIP 248] encoding of a v7 transaction adds to
/// the per-element and per-bundle sizes that [`Step::estimated_serialized_size`] sums.
///
/// Preconditions: None.
///
/// Inputs:
/// - `version`: the version of the transaction.
/// - `shape`: the bundles and signatures of the transaction.
///
/// Outputs: zero for a version before v7. For v7, the sum of the `mValuePoolDeltas` entries,
/// the two map entry headers of each bundle, the extra transparent fields, and the sighash
/// information of each shielded signature. The v7 header and the three map counts fit in
/// [`TX_HEADER_SIZE`].
///
/// Side effects: None.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
fn v7_framing_bytes(version: TxVersion, shape: V7FramingShape) -> usize {
    match version {
        TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 | TxVersion::V5 | TxVersion::V6 => 0,
        TxVersion::V7 => {
            V7_VALUE_POOL_BUNDLE_TYPES * V7_VALUE_POOL_DELTA_SIZE
                + shape.bundles * 2 * V7_BUNDLE_ENTRY_HEADER_SIZE
                + usize::from(shape.transparent) * V7_TRANSPARENT_EXTRA_SIZE
                + shape.shielded_signatures * transparent_fees::sighash_info_size(version)
        }
    }
}

impl<NoteRef> Debug for Step<NoteRef> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Step")
            .field("transaction_request", &self.transaction_request)
            .field("transparent_inputs", &self.transparent_inputs)
            .field(
                "shielded_inputs",
                &self.shielded_inputs().map(|i| i.notes.len()),
            )
            .field("prior_step_inputs", &self.prior_step_inputs)
            .field("anchor_height", &self.anchor_height)
            .field("balance", &self.balance)
            .field("is_shielding", &self.is_shielding)
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "orchard"))]
mod tests {
    use std::collections::BTreeMap;

    use zcash_keys::address::{Address, UnifiedAddress};

    use incrementalmerkletree::Position;
    use nonempty::NonEmpty;
    use zcash_address::ZcashAddress;
    use zcash_primitives::transaction::{
        TxId, TxVersion,
        builder::BundlePadding,
        components::orchard::{ACTION_SIZE, SPEND_AUTH_SIG_SIZE, bundle_version_for_branch},
    };

    use crate::{
        data_api::{
            anchor_retention::{AnchorRetentionInterval, PoolMigrationParams},
            wallet::{ConfirmationsPolicy, TargetHeight},
        },
        fees::{ChangeValue, DummyOutputCounts, TransactionBalance},
        wallet::Note,
    };
    use zcash_protocol::{
        PoolType, ShieldedPool,
        consensus::{BlockHeight, BranchId, Network, NetworkUpgrade, Parameters},
        constants::MAX_BLOCK_BYTES,
        value::{COIN, Zatoshis},
        zip218::ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT,
        zip318::PoolMigrationConstants,
    };
    use zip321::{Payment, TransactionRequest};

    use orchard::{
        ValuePool,
        bundle::BundleVersion,
        keys::{FullViewingKey, SpendingKey},
        note::{Note as OrchardNote, NoteVersion, RandomSeed, Rho},
        value::NoteValue,
    };
    use proptest::prelude::*;

    use super::{
        MaxTransactionSize, Proposal, ProposalError, ShieldedInputs, Step, StepOutput,
        StepOutputIndex, V7FramingShape, v7_framing_bytes,
    };

    /// Returns the v7 framing of a transaction whose only bundle is a transparent bundle.
    fn transparent_only_v7_framing() -> usize {
        v7_framing_bytes(
            TxVersion::V7,
            V7FramingShape {
                bundles: 1,
                transparent: true,
                shielded_signatures: 0,
            },
        )
    }

    #[cfg(feature = "transparent-inputs")]
    use {
        crate::wallet::WalletTransparentOutput,
        transparent::{
            address::TransparentAddress,
            bundle::{OutPoint, TxOut},
        },
        zcash_primitives::transaction::fees::{
            transparent::{InputSize, InputView as _},
            zip317::{P2PKH_STANDARD_INPUT_SIZE, V7_P2PKH_STANDARD_INPUT_SIZE},
        },
    };

    // Builds an Orchard note of the given version and value. The recipient, rho, and rseed are
    // fixed; only the version and value vary, which is all `Note::pool`/`Note::protocol` depend on.
    fn orchard_note(value: u64, version: NoteVersion) -> Option<OrchardNote> {
        let sk: SpendingKey = Option::from(SpendingKey::from_bytes([0x2a; 32]))?;
        let recipient = FullViewingKey::from(&sk).address_at(0u32, zip32::Scope::External);
        let rho = Option::from(Rho::from_bytes(&[0; 32]))?;
        let rseed = Option::from(RandomSeed::from_bytes([0x1b; 32], &rho))?;
        Option::from(OrchardNote::from_parts(
            recipient,
            NoteValue::from_raw(value),
            rho,
            rseed,
            version,
        ))
    }

    // Wraps a list of notes as the shielded inputs of a step.
    fn shielded_inputs_for(notes: Vec<Note>) -> Option<ShieldedInputs<u32>> {
        let received = notes
            .into_iter()
            .enumerate()
            .map(|(i, note)| {
                crate::wallet::ReceivedNote::from_parts(
                    i as u32,
                    TxId::from_bytes([0; 32]),
                    i as u16,
                    note,
                    zip32::Scope::External,
                    Position::from(i as u64),
                    Some(BlockHeight::from_u32(100)),
                    None,
                )
            })
            .collect::<Vec<_>>();
        NonEmpty::from_vec(received).map(ShieldedInputs::from_parts)
    }

    // Wraps a list of notes into a single `Step` whose only inputs are those shielded notes.
    fn step_with_notes(notes: Vec<Note>) -> Step<u32> {
        step_with_notes_and_change(notes, vec![])
    }

    // Wraps a list of notes into a single `Step` spending those shielded notes and returning the
    // given change outputs. The step is constructed directly rather than via `Step::from_parts`,
    // so the change values need not be covered by the input values.
    fn step_with_notes_and_change(notes: Vec<Note>, change: Vec<ChangeValue>) -> Step<u32> {
        let shielded_inputs = shielded_inputs_for(notes);
        Step {
            transaction_request: TransactionRequest::empty(),
            payment_pools: BTreeMap::new(),
            transparent_inputs: vec![],
            shielded_inputs,
            anchor_height: Some(BlockHeight::from_u32(100)),
            prior_step_inputs: vec![],
            balance: TransactionBalance::new(change, Zatoshis::ZERO).unwrap(),
            is_shielding: false,
        }
    }

    // Constructs a validated step spending the given notes, with no payments.
    fn validated_step(
        notes: Vec<Note>,
        balance: TransactionBalance,
        ironwood_active: bool,
    ) -> Result<Step<u32>, ProposalError> {
        Step::from_parts(
            &[],
            TransactionRequest::empty(),
            BTreeMap::new(),
            vec![],
            shielded_inputs_for(notes),
            Some(BlockHeight::from_u32(100)),
            vec![],
            balance,
            false,
            ironwood_active,
        )
    }

    /// The canonical crossing fee under the mainnet parameters these tests use.
    fn canonical_fee() -> Zatoshis {
        crate::fees::canonical_crossing_fee(
            &zcash_protocol::consensus::MAIN_NETWORK,
            BlockHeight::from_u32(2_000_000),
        )
        .expect("the canonical shape is a valid input to the ZIP 317 rule")
    }

    /// The ZIP 318 parameters a wallet retaining the specified grid would report. Tests take their
    /// parameters from a wallet-shaped value, as production code does; there is deliberately no
    /// implementation of `PoolMigrationConstants` for a network type.
    fn zip318() -> PoolMigrationParams {
        PoolMigrationParams::new(
            zcash_protocol::zip318::BlockSpacing::UNIFORM,
            AnchorRetentionInterval::ZIP_318,
        )
    }

    fn shielded_change(pool: ShieldedPool, value: u64) -> ChangeValue {
        ChangeValue::shielded(pool, Zatoshis::const_from_u64(value), None)
    }

    // A step paying `value` into the Ironwood pool: one payment, routed to Ironwood, funded by
    // Orchard notes, with the given change. This is the shape of an ordinary post-NU6.3 payment
    // to an Orchard receiver, which is delivered through the Ironwood bundle.
    fn ironwood_payment_step(value: u64, change: Vec<ChangeValue>) -> Step<u32> {
        let recipient: ZcashAddress =
            "u1qpatys4zruk99pg59gcscrt7y6akvl9vrhcfyhm9yxvxz7h87q6n8cgrzzpe9zru68uq39uhmlpp5uefxu0su5uqyqfe5zp3tycn0ecl"
                .parse()
                .expect("a valid unified address");
        let request = TransactionRequest::new(vec![Payment::without_memo(
            recipient,
            Zatoshis::const_from_u64(value),
        )])
        .expect("a valid transaction request");

        Step {
            transaction_request: request,
            payment_pools: BTreeMap::from([(0usize, PoolType::IRONWOOD)]),
            transparent_inputs: vec![],
            shielded_inputs: shielded_inputs_for(orchard_and_ironwood_notes(
                (1, value + 100_000),
                (0, 0),
            )),
            // A boundary of the ZIP 318 grid: a canonical crossing must be anchored to one.
            anchor_height: Some(BlockHeight::from_u32(144)),
            prior_step_inputs: vec![],
            balance: TransactionBalance::new(change, canonical_fee())
                .unwrap()
                .with_dummy_outputs(DummyOutputCounts::new(0, 0, 0)),
            is_shielding: false,
        }
    }

    /// A crossing whose value is a canonical ZIP 318 denomination is built with a single unpadded
    /// Ironwood action, matching the shape of a migration transfer.
    #[test]
    fn canonical_crossing_is_unpadded() {
        for value in [COIN, COIN / 2, COIN / 100, 20 * COIN, 10_000 * COIN] {
            let step = ironwood_payment_step(value, vec![]);
            assert!(
                step.is_canonical_crossing(&zip318(), canonical_fee()),
                "{value} zatoshi should be a canonical crossing"
            );
            assert_eq!(step.ironwood_bundle_padding(), BundlePadding::UNPADDED);
            assert_eq!(
                step.ironwood_action_count(
                    step.ironwood_bundle_padding(),
                    BundleVersion::ironwood_v3()
                ),
                Ok(1)
            );
        }
    }

    /// One zatoshi off a canonical denomination, or outside the ZIP's bounds, is not a canonical
    /// crossing: it stays padded, since it would join no migration anonymity set.
    #[test]
    fn near_canonical_crossing_stays_padded() {
        for value in [COIN + 1, COIN - 1, 3 * COIN, 100_000, 20_000 * COIN] {
            let step = ironwood_payment_step(value, vec![]);
            assert!(
                !step.is_canonical_crossing(&zip318(), canonical_fee()),
                "{value} zatoshi should not be a canonical crossing"
            );
            assert_eq!(
                step.ironwood_action_count(BundlePadding::DEFAULT, BundleVersion::ironwood_v3()),
                Ok(2)
            );
        }
    }

    /// Ironwood change alongside a canonical payment is NOT a canonical crossing. The fee model
    /// cannot see a change value at the point it decides padding — that value is what it is
    /// solving for — so including change here would let the two disagree and break the builder's
    /// exact-balance check. It costs nothing: two real outputs already meet the default floor.
    #[test]
    fn ironwood_change_is_not_a_canonical_crossing() {
        let step = ironwood_payment_step(COIN, vec![shielded_change(ShieldedPool::Ironwood, 5000)]);
        assert!(!step.is_canonical_crossing(&zip318(), canonical_fee()));
    }

    /// A payment funded from Ironwood notes crosses nothing, so it is never a canonical crossing
    /// however canonical its value. Its bundle has two real actions regardless.
    #[test]
    fn ironwood_funded_payment_is_not_a_canonical_crossing() {
        let mut step = ironwood_payment_step(COIN, vec![]);
        step.shielded_inputs =
            shielded_inputs_for(orchard_and_ironwood_notes((0, 0), (1, 2 * COIN)));
        assert!(!step.is_canonical_crossing(&zip318(), canonical_fee()));
    }

    /// An anchor off the bucket grid is not a canonical crossing, however canonical the value and
    /// however migration-shaped the bundles. Unpadding here would produce an "unpadded Ironwood
    /// against a fresh anchor" shape that no migration transfer emits, which is a fingerprint
    /// rather than a disguise.
    #[test]
    fn unbucketed_anchor_is_not_a_canonical_crossing() {
        let mut step = ironwood_payment_step(COIN, vec![]);
        for height in [143u32, 145, 1, 2_000_000] {
            step.anchor_height = Some(BlockHeight::from_u32(height));
            assert!(
                !step.is_canonical_crossing(&zip318(), canonical_fee()),
                "anchor {height} is not a grid boundary"
            );
        }
        // The neighbouring boundaries are.
        for height in [144u32, 288, 1_999_872] {
            step.anchor_height = Some(BlockHeight::from_u32(height));
            assert!(step.is_canonical_crossing(&zip318(), canonical_fee()));
        }
    }

    /// A migration transfer spends exactly one Orchard note. A payment drawing on more leaves an
    /// Orchard bundle of the wrong size, so unpadding its Ironwood bundle would not resemble a
    /// migration transfer.
    #[test]
    fn multiple_orchard_inputs_are_not_a_canonical_crossing() {
        let mut step = ironwood_payment_step(COIN, vec![]);
        assert!(step.is_canonical_crossing(&zip318(), canonical_fee()));

        step.shielded_inputs = shielded_inputs_for(orchard_and_ironwood_notes((3, COIN), (0, 0)));
        assert!(!step.is_canonical_crossing(&zip318(), canonical_fee()));
    }

    /// Overridden ZIP 318 parameters narrow which crossings are canonical, and the padding follows.
    #[test]
    fn canonical_crossing_respects_overridden_parameters() {
        #[derive(Clone)]
        struct SmallCap;
        impl PoolMigrationConstants for SmallCap {
            fn block_spacing(&self) -> zcash_protocol::zip318::BlockSpacing {
                zcash_protocol::zip318::BlockSpacing::UNIFORM
            }

            fn denomination_cap(&self) -> Zatoshis {
                Zatoshis::const_from_u64(COIN)
            }
        }

        let step = ironwood_payment_step(2 * COIN, vec![]);
        assert!(step.is_canonical_crossing(&zip318(), canonical_fee()));
        assert!(!step.is_canonical_crossing(&SmallCap, canonical_fee()));
    }

    /// A step that produces any shielded bundle must bind a concrete anchor. Passing `None` (the
    /// decoded state of the wire-format zero sentinel) for such a step is rejected, whether the
    /// shielded bundle comes from spent notes or from shielded outputs. Only a purely transparent
    /// step may carry `None`.
    #[test]
    fn shielded_step_requires_anchor() {
        // A step that spends shielded notes with no anchor is rejected.
        assert_matches!(
            Step::from_parts(
                &[],
                TransactionRequest::empty(),
                BTreeMap::new(),
                vec![],
                shielded_inputs_for(orchard_and_ironwood_notes((1, 10_000), (0, 0))),
                None,
                vec![],
                TransactionBalance::new(vec![], Zatoshis::const_from_u64(10_000)).unwrap(),
                false,
                false,
            ),
            Err(ProposalError::MissingShieldedAnchor)
        );

        // A step with a shielded output but no shielded inputs must also bind an anchor: the dummy
        // spends padding the output bundle commit to it.
        assert_matches!(
            Step::from_parts(
                &[],
                TransactionRequest::empty(),
                BTreeMap::new(),
                vec![],
                None::<ShieldedInputs<u32>>,
                None,
                vec![],
                TransactionBalance::new(
                    vec![shielded_change(ShieldedPool::Orchard, 10_000)],
                    Zatoshis::ZERO,
                )
                .unwrap(),
                false,
                false,
            ),
            Err(ProposalError::MissingShieldedAnchor)
        );

        // A purely transparent step may carry no anchor.
        assert_matches!(
            Step::from_parts(
                &[],
                TransactionRequest::empty(),
                BTreeMap::new(),
                vec![],
                None::<ShieldedInputs<u32>>,
                None,
                vec![],
                TransactionBalance::new(vec![], Zatoshis::ZERO).unwrap(),
                false,
                false,
            ),
            Ok(step) if step.anchor_height().is_none()
        );
    }

    /// Proposal construction conserves value: the total output value of a step (payments +
    /// change + fee) may never exceed its total input value. A step whose outputs exceed its
    /// inputs is rejected with [`ProposalError::BalanceError`] rather than being constructed.
    /// This is the value-conservation floor that pool-selection policy builds on: no selection
    /// of inputs can ever be assembled into a proposal that spends more than it takes in.
    #[test]
    fn proposal_construction_conserves_value() {
        // Inputs: one 10_000 Orchard note. Outputs: 8_000 change + 4_000 fee = 12_000, which
        // exceeds the 10_000 of input value. (ironwood_active = false so the balance check,
        // not the turnstile, is what rejects this.)
        assert_matches!(
            validated_step(
                orchard_and_ironwood_notes((1, 10_000), (0, 0)),
                TransactionBalance::new(
                    vec![shielded_change(ShieldedPool::Orchard, 8_000)],
                    Zatoshis::const_from_u64(4_000),
                )
                .unwrap(),
                false,
            ),
            Err(ProposalError::BalanceError {
                input_total,
                output_total,
            }) if input_total == Zatoshis::const_from_u64(10_000)
                && output_total == Zatoshis::const_from_u64(12_000)
        );

        // The matching balanced step (6_000 change + 4_000 fee == 10_000 input) is accepted,
        // confirming the rejection above is due to the value imbalance and not some unrelated
        // constraint.
        assert_matches!(
            validated_step(
                orchard_and_ironwood_notes((1, 10_000), (0, 0)),
                TransactionBalance::new(
                    vec![shielded_change(ShieldedPool::Orchard, 6_000)],
                    Zatoshis::const_from_u64(4_000),
                )
                .unwrap(),
                false,
            ),
            Ok(_)
        );
    }

    /// A proposal whose estimated serialized size exceeds the maximum a Zcash block may
    /// carry is rejected by `Proposal::check_transaction_size`, rather than being allowed
    /// to reach the builder.
    ///
    /// `Step::from_parts` accepts the step (it does not enforce the size gate), and
    /// `Proposal::check_transaction_size` rejects it — confirming the gate is in the
    /// proposal-level check, not the constructor, so the decode path is not broken.
    #[test]
    fn proposal_exceeding_the_block_size_limit_is_rejected() {
        let proof_per_action =
            orchard::Proof::expected_proof_size(2) - orchard::Proof::expected_proof_size(1);
        let full_action_cost = ACTION_SIZE + 64 + proof_per_action;
        let oversize_spend_count = MAX_BLOCK_BYTES / full_action_cost + 1;

        let one_zato = Zatoshis::const_from_u64(1);
        let input_total = (one_zato * oversize_spend_count).unwrap();
        let change = ChangeValue::shielded(ShieldedPool::Orchard, input_total, None);
        let balance = TransactionBalance::new(vec![change], Zatoshis::ZERO).unwrap();

        // `from_parts` accepts the step (no size gate).
        let step = validated_step(
            orchard_and_ironwood_notes((oversize_spend_count, 1), (0, 0)),
            balance,
            false,
        )
        .expect("from_parts accepts oversized steps");

        let proposal = Proposal::multi_step(
            (),
            TargetHeight::from(100),
            ConfirmationsPolicy::default(),
            NonEmpty::singleton(step),
        )
        .expect("multi_step accepts a valid step");

        // `check_transaction_size` rejects it.
        assert_matches!(
            proposal.check_transaction_size(&Network::TestNetwork, MaxTransactionSize::BLOCK),
            Err(ProposalError::TransactionTooLarge {
                estimated_size,
                limit,
                sapling_input_count,
                #[cfg(feature = "orchard")]
                orchard_input_count,
                #[cfg(feature = "orchard")]
                ironwood_input_count,
            }) if limit == MAX_BLOCK_BYTES
                && estimated_size > MAX_BLOCK_BYTES
                && sapling_input_count == 0
                && orchard_input_count == oversize_spend_count
                && ironwood_input_count == 0
        );
    }

    /// A proposal whose estimated size fits within the block limit is accepted by
    /// `check_transaction_size`.
    #[test]
    fn proposal_fitting_within_the_block_size_limit_is_accepted() {
        let proof_per_action =
            orchard::Proof::expected_proof_size(2) - orchard::Proof::expected_proof_size(1);
        let full_action_cost = ACTION_SIZE + 64 + proof_per_action;
        let fitting_spend_count = MAX_BLOCK_BYTES / full_action_cost - 8;

        let one_zato = Zatoshis::const_from_u64(1);
        let input_total = (one_zato * fitting_spend_count).unwrap();
        let change = ChangeValue::shielded(ShieldedPool::Orchard, input_total, None);
        let balance = TransactionBalance::new(vec![change], Zatoshis::ZERO).unwrap();

        let step = validated_step(
            orchard_and_ironwood_notes((fitting_spend_count, 1), (0, 0)),
            balance,
            false,
        )
        .expect("from_parts accepts steps that fit");

        let proposal = Proposal::multi_step(
            (),
            TargetHeight::from(100),
            ConfirmationsPolicy::default(),
            NonEmpty::singleton(step),
        )
        .expect("multi_step accepts a valid step");

        assert_matches!(
            proposal.check_transaction_size(&Network::TestNetwork, MaxTransactionSize::BLOCK),
            Ok(())
        );
    }

    /// `check_transaction_size` applies the bound it is given.
    #[test]
    fn check_transaction_size_applies_the_given_bound() {
        /// A target height, as the neighboring tests use; the bounds under test do not depend on it.
        const TARGET_HEIGHT: u32 = 100;
        let proof_per_action =
            orchard::Proof::expected_proof_size(2) - orchard::Proof::expected_proof_size(1);
        let full_action_cost = ACTION_SIZE + SPEND_AUTH_SIG_SIZE + proof_per_action;
        // More actions than fit in the default bound, and fewer than fit in a block.
        let spend_count = MaxTransactionSize::ZIP_273_DEFAULT.bytes() / full_action_cost + 1;

        let one_zato = Zatoshis::const_from_u64(1);
        let input_total = (one_zato * spend_count).unwrap();
        let change = ChangeValue::shielded(ShieldedPool::Orchard, input_total, None);
        let balance = TransactionBalance::new(vec![change], Zatoshis::ZERO).unwrap();
        let step = validated_step(
            orchard_and_ironwood_notes((spend_count, 1), (0, 0)),
            balance,
            false,
        )
        .expect("from_parts accepts steps that fit");
        let proposal = Proposal::multi_step(
            (),
            TargetHeight::from(TARGET_HEIGHT),
            ConfirmationsPolicy::default(),
            NonEmpty::singleton(step),
        )
        .expect("multi_step accepts a valid step");
        let exp_size = proposal.estimated_serialized_size(&Network::TestNetwork);
        let exact_bound = MaxTransactionSize::new(exp_size).expect("the estimate is below a block");
        let tight_bound = MaxTransactionSize::new(exp_size - 1).expect("below a block");

        let at_default =
            proposal.check_transaction_size(&Network::TestNetwork, MaxTransactionSize::default());
        let at_size = proposal.check_transaction_size(&Network::TestNetwork, exact_bound);
        let below_size = proposal.check_transaction_size(&Network::TestNetwork, tight_bound);
        let at_block =
            proposal.check_transaction_size(&Network::TestNetwork, MaxTransactionSize::BLOCK);

        assert_matches!(
            at_default,
            Err(ProposalError::TransactionTooLarge { estimated_size, limit, .. })
                if estimated_size == exp_size
                    && limit == MaxTransactionSize::ZIP_273_DEFAULT.bytes()
        );
        assert_matches!(at_size, Ok(()));
        assert_matches!(
            below_size,
            Err(ProposalError::TransactionTooLarge { limit, .. }) if limit == exp_size - 1
        );
        assert_matches!(at_block, Ok(()));
    }

    /// A bound above the block size is refused, and the block size is accepted.
    #[test]
    fn max_transaction_size_is_at_most_a_block() {
        let at_block = MaxTransactionSize::new(MAX_BLOCK_BYTES);
        let above_block = MaxTransactionSize::new(MAX_BLOCK_BYTES + 1);

        assert_eq!(at_block, Some(MaxTransactionSize::BLOCK));
        assert_eq!(above_block, None);
    }

    #[test]
    #[cfg(feature = "transparent-inputs")]
    fn transparent_size_gate_uses_effective_version_at_the_block_limit() {
        // A number of P2PKH inputs whose size estimate fits in a block at the standard size for
        // version 6, and exceeds the block size at the standard size for v7.
        const INPUT_COUNT: u32 = 13_245;

        let address = TransparentAddress::PublicKeyHash([0; 20]);
        let inputs = (0..INPUT_COUNT)
            .map(|i| {
                WalletTransparentOutput::from_parts(
                    OutPoint::new([0; 32], i),
                    TxOut::new(Zatoshis::const_from_u64(1), address.script().into()),
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            inputs[0].serialized_size(TxVersion::V6),
            InputSize::Legacy(P2PKH_STANDARD_INPUT_SIZE)
        );
        assert_eq!(
            inputs[0].serialized_size(TxVersion::V7),
            InputSize::Legacy(V7_P2PKH_STANDARD_INPUT_SIZE)
        );

        let target_height = Network::TestNetwork
            .activation_height(NetworkUpgrade::Nu8)
            .unwrap();
        let step: Step<u32> = Step {
            transaction_request: TransactionRequest::empty(),
            payment_pools: BTreeMap::new(),
            transparent_inputs: inputs,
            shielded_inputs: None,
            anchor_height: None,
            prior_step_inputs: vec![],
            balance: TransactionBalance::new(
                vec![ChangeValue::transparent(Zatoshis::const_from_u64(
                    u64::from(INPUT_COUNT),
                ))],
                Zatoshis::ZERO,
            )
            .unwrap(),
            is_shielding: false,
        };
        let proposal = Proposal::multi_step(
            (),
            TargetHeight::from(u32::from(target_height)),
            ConfirmationsPolicy::default(),
            NonEmpty::singleton(step),
        )
        .unwrap();

        assert_matches!(
            proposal.check_transaction_size(&Network::TestNetwork, MaxTransactionSize::BLOCK),
            Ok(())
        );
        let explicit_v6 = proposal.clone().with_proposed_version(Some(TxVersion::V6));
        assert_eq!(
            proposal.estimated_serialized_size(&Network::TestNetwork),
            explicit_v6.estimated_serialized_size(&Network::TestNetwork)
        );
        let v7 = proposal.with_proposed_version(Some(TxVersion::V7));
        assert_matches!(
            v7.check_transaction_size(&Network::TestNetwork, MaxTransactionSize::BLOCK),
            Err(ProposalError::TransactionTooLarge { .. })
        );
        assert_eq!(
            v7.estimated_serialized_size(&Network::TestNetwork)
                - explicit_v6.estimated_serialized_size(&Network::TestNetwork),
            usize::try_from(INPUT_COUNT).unwrap()
                * (V7_P2PKH_STANDARD_INPUT_SIZE - P2PKH_STANDARD_INPUT_SIZE)
                + transparent_only_v7_framing()
        );
    }

    #[test]
    fn prior_transparent_inputs_use_the_transaction_version() {
        let mut step = step_with_notes(vec![]);
        step.prior_step_inputs = vec![
            StepOutput::new(0, StepOutputIndex::Payment(0)),
            StepOutput::new(0, StepOutputIndex::Change(0)),
        ];
        let estimate =
            |version| step.estimated_serialized_size(version, &|_| PoolType::Transparent);
        // Each prior transparent input grows in v7, the payment by its sighash information and
        // the change by the difference of the standard P2PKH sizes.
        assert_eq!(
            estimate(TxVersion::V7) - estimate(TxVersion::V6),
            3 + transparent_only_v7_framing()
        );
    }

    #[test]
    fn orchard_turnstile_permits_only_strict_pool_balance_decrease() {
        // Post-activation, change may return to Orchard when strictly less value returns
        // than the step's Orchard inputs remove: 6_000 change < 10_000 input.
        assert_matches!(
            validated_step(
                orchard_and_ironwood_notes((1, 10_000), (0, 0)),
                TransactionBalance::new(
                    vec![shielded_change(ShieldedPool::Orchard, 6_000)],
                    Zatoshis::const_from_u64(4_000),
                )
                .unwrap(),
                true,
            ),
            Ok(_)
        );

        // Post-activation, Orchard change equal to the Orchard input total would leave the
        // pool balance unchanged, which the turnstile forbids.
        assert_matches!(
            validated_step(
                orchard_and_ironwood_notes((1, 10_000), (1, 20_000)),
                TransactionBalance::new(
                    vec![
                        shielded_change(ShieldedPool::Orchard, 10_000),
                        shielded_change(ShieldedPool::Ironwood, 16_000),
                    ],
                    Zatoshis::const_from_u64(4_000),
                )
                .unwrap(),
                true,
            ),
            Err(ProposalError::OrchardPoolValueCreation {
                input_total,
                output_total,
            }) if input_total == Zatoshis::const_from_u64(10_000)
                && output_total == Zatoshis::const_from_u64(10_000)
        );

        // Post-activation, a step that spends no Orchard notes may not create Orchard
        // change at all.
        assert_matches!(
            validated_step(
                orchard_and_ironwood_notes((0, 0), (1, 20_000)),
                TransactionBalance::new(
                    vec![shielded_change(ShieldedPool::Orchard, 16_000)],
                    Zatoshis::const_from_u64(4_000),
                )
                .unwrap(),
                true,
            ),
            Err(ProposalError::OrchardPoolValueCreation {
                input_total,
                output_total,
            }) if input_total == Zatoshis::ZERO
                && output_total == Zatoshis::const_from_u64(16_000)
        );

        // Before activation, value may freely enter the Orchard pool: the same step is
        // valid.
        assert_matches!(
            validated_step(
                orchard_and_ironwood_notes((0, 0), (1, 20_000)),
                TransactionBalance::new(
                    vec![shielded_change(ShieldedPool::Orchard, 16_000)],
                    Zatoshis::const_from_u64(4_000),
                )
                .unwrap(),
                false,
            ),
            Ok(_)
        );
    }

    // Constructs a step that spends a 10_000-zatoshi Orchard note to pay 6_000 zatoshis to
    // an Orchard receiver, with the payment assigned to the given pool.
    fn orchard_payment_step(
        pool: PoolType,
        ironwood_active: bool,
    ) -> Result<Step<u32>, ProposalError> {
        let sk: SpendingKey = Option::from(SpendingKey::from_bytes([0x2a; 32])).unwrap();
        let recipient = FullViewingKey::from(&sk).address_at(0u32, zip32::Scope::External);
        let ua = UnifiedAddress::from_receivers(Some(recipient), None, None, None, None).unwrap();
        let to = Address::Unified(Box::new(ua)).to_zcash_address(&Network::TestNetwork);

        let request = TransactionRequest::new(vec![
            zip321::Payment::new(
                to,
                Some(Zatoshis::const_from_u64(6_000)),
                None,
                None,
                None,
                vec![],
            )
            .unwrap(),
        ])
        .unwrap();

        Step::from_parts(
            &[],
            request,
            BTreeMap::from([(0usize, pool)]),
            vec![],
            shielded_inputs_for(orchard_and_ironwood_notes((1, 10_000), (0, 0))),
            Some(BlockHeight::from_u32(100)),
            vec![],
            TransactionBalance::new(vec![], Zatoshis::const_from_u64(4_000)).unwrap(),
            false,
            ironwood_active,
        )
    }

    #[test]
    fn orchard_turnstile_permits_routed_and_pre_activation_payments() {
        // A payment routed through the Ironwood bundle (the post-activation representation
        // of an Orchard-receiver payment) is valid.
        assert_matches!(orchard_payment_step(PoolType::IRONWOOD, true), Ok(_));

        // Before activation, an Orchard-pool payment is valid.
        assert_matches!(orchard_payment_step(PoolType::ORCHARD, false), Ok(_));
    }

    // Post-activation, payment classification never assigns a payment to the Orchard pool,
    // so a step constructed with one can only arise through direct misuse of the public
    // constructor, which rejects it.
    #[test]
    fn orchard_pool_payment_with_ironwood_active_is_an_error() {
        assert_matches!(
            orchard_payment_step(PoolType::ORCHARD, true),
            Err(ProposalError::OrchardPoolPayment(0))
        );
    }

    // Builds `orchard.0` version-2 (Orchard) notes of value `orchard.1`, followed by `ironwood.0`
    // version-3 (Ironwood) notes of value `ironwood.1`.
    //
    // Every note of a given pool is identical, so each is derived once and cloned: deriving a full
    // viewing key per note makes the large-transaction cases below cost seconds rather than
    // milliseconds. Only the count and the pool of each note matter to an action count.
    fn orchard_and_ironwood_notes(
        (n, orchard_value): (usize, u64),
        (m, ironwood_value): (usize, u64),
    ) -> Vec<Note> {
        let mut notes = Vec::with_capacity(n + m);
        if n > 0 {
            let note = Note::Orchard {
                note: orchard_note(orchard_value, NoteVersion::V2).unwrap(),
                pool: ValuePool::Orchard,
            };
            notes.extend(std::iter::repeat_n(note, n));
        }
        if m > 0 {
            let note = Note::Orchard {
                note: orchard_note(ironwood_value, NoteVersion::V3).unwrap(),
                pool: ValuePool::Ironwood,
            };
            notes.extend(std::iter::repeat_n(note, m));
        }
        notes
    }

    // Note and change values, spanning a zero-valued note through a large one. An action count is a
    // function of how many notes and outputs a step has in each pool, never of what they are worth,
    // so every value here must give the same answer. The upper bound keeps the total value of even
    // the largest generated step well inside `MAX_MONEY`, so that `TransactionBalance` construction
    // cannot fail for a reason these tests are not about.
    fn arb_note_value() -> impl Strategy<Value = u64> {
        prop_oneof![
            1 => Just(0u64),
            8 => 1u64..1_000_000_000,
        ]
    }

    // An upper bound on the actions a single bundle can contain on-chain: a transaction may not
    // exceed a block, and each action costs at least its action description. The true ceiling is
    // lower, since `ACTION_SIZE` excludes each action's spend authorization signature and the
    // bundle's proof, but an over-estimate is what these tests want: it exercises counts at least
    // as large as anything buildable.
    const MAX_ACTIONS_PER_BUNDLE: usize = MAX_BLOCK_BYTES / ACTION_SIZE;

    // Spend and output counts spanning what a wallet can actually produce: ordinary payments, large
    // note-consolidation transactions, and bundles at the block ceiling. Each side is capped at
    // half the ceiling, because from NU6.3 an Orchard spend and an output no longer share an
    // action, so `spends + outputs` must itself fit. Small counts are weighted heavily: that is
    // where the padding floor binds, and where real transactions live.
    fn arb_note_count() -> impl Strategy<Value = usize> {
        prop_oneof![
            6 => 0usize..8,
            2 => 8usize..100,
            1 => 100usize..=MAX_ACTIONS_PER_BUNDLE / 2,
        ]
    }

    // The network upgrades at which the Orchard pool exists but still permits cross-address
    // transfers, so that a requested spend and a requested output may share an action.
    fn arb_pre_nu6_3_upgrade() -> impl Strategy<Value = NetworkUpgrade> {
        prop::sample::select(vec![
            NetworkUpgrade::Nu5,
            NetworkUpgrade::Nu6,
            NetworkUpgrade::Nu6_1,
            NetworkUpgrade::Nu6_2,
        ])
    }

    // The network upgrades from which the Orchard pool disables cross-address transfers.
    fn arb_nu6_3_or_later_upgrade() -> impl Strategy<Value = NetworkUpgrade> {
        prop::sample::select(vec![NetworkUpgrade::Nu6_3, NetworkUpgrade::Nu7])
    }

    // Resolves the bundle version applicable to a pool at an upgrade's testnet activation height,
    // the way the fee and builder paths do: height -> consensus branch -> `BundleVersion`.
    fn bundle_version_at(upgrade: NetworkUpgrade, pool: ValuePool) -> BundleVersion {
        let height = Network::TestNetwork.activation_height(upgrade).unwrap();
        bundle_version_for_branch(BranchId::for_height(&Network::TestNetwork, height), pool)
            .unwrap()
    }

    // A step that requires no actions in a pool produces no bundle in that pool, so it is charged
    // nothing, no matter how much padding the bundle type would otherwise apply. The exception is
    // a bundle type that requires a bundle: the builder then produces one consisting entirely of
    // dummy actions, padded to the type's minimum.
    #[test]
    fn uninvolved_pool_is_charged_nothing_unless_a_bundle_is_required() {
        let step = step_with_notes(vec![]);
        for bundle_type in [BundlePadding::DEFAULT, BundlePadding::UNPADDED] {
            assert_eq!(
                step.orchard_action_count(bundle_type, BundleVersion::orchard_v3()),
                Ok(0)
            );
            assert_eq!(
                step.ironwood_action_count(bundle_type, BundleVersion::ironwood_v3()),
                Ok(0)
            );
        }

        // `bundle_required` guarantees a bundle exists, padded to the type's minimum: two
        // all-dummy actions by default, or one when the type opts out of the default padding.
        let required = BundlePadding {
            bundle_required: true,
            pad_to_minimum: None,
        };
        assert_eq!(
            step.orchard_action_count(required, BundleVersion::orchard_v3()),
            Ok(2)
        );
        let required_unpadded = BundlePadding {
            bundle_required: true,
            pad_to_minimum: Some(1),
        };
        assert_eq!(
            step.orchard_action_count(required_unpadded, BundleVersion::orchard_v3()),
            Ok(1)
        );

        // A zero floor cannot suppress a required bundle: a bundle must contain at least one
        // action to exist at all, so the required-but-unpadded-to-zero case still yields one.
        let required_zero_floor = BundlePadding {
            bundle_required: true,
            pad_to_minimum: Some(0),
        };
        assert_eq!(
            step.orchard_action_count(required_zero_floor, BundleVersion::orchard_v3()),
            Ok(1)
        );

        // Without `bundle_required`, a zero floor leaves an uninvolved pool with no bundle.
        let zero_floor = BundlePadding {
            bundle_required: false,
            pad_to_minimum: Some(0),
        };
        assert_eq!(
            step.orchard_action_count(zero_floor, BundleVersion::orchard_v3()),
            Ok(0)
        );
    }

    // `spends_cannot_be_charged_to_a_coinbase_bundle` used to live here, asserting that a step
    // which spends notes is rejected when charged to a coinbase bundle of that pool. The action
    // counters now take a `BundlePadding`, which has no coinbase variant, so that case is
    // unrepresentable rather than merely rejected: a step describes a wallet spend, and a wallet
    // spend is never a coinbase transaction.

    // What NU6.3 costs a large transaction depends on its shape, and a wallet estimating fees at
    // scale has to get the difference right.
    #[test]
    fn nu6_3_action_growth_at_scale_depends_on_step_shape() {
        let balanced = |n| {
            step_with_notes_and_change(
                orchard_and_ironwood_notes((n, 10_000), (0, 0)),
                std::iter::repeat_n(shielded_change(ShieldedPool::Orchard, 10_000), n).collect(),
            )
        };

        // A consolidation -- sweeping many notes into a single change output -- pays for that
        // output's fabricated spend and nothing else: one extra action, however large it is.
        let consolidation = step_with_notes_and_change(
            orchard_and_ironwood_notes((MAX_ACTIONS_PER_BUNDLE, 10_000), (0, 0)),
            vec![shielded_change(ShieldedPool::Orchard, 10_000)],
        );
        // 2439 actions: the change output rides along in a spend's action, exactly filling a block.
        assert_eq!(
            consolidation
                .orchard_action_count(BundlePadding::UNPADDED, BundleVersion::orchard_v2()),
            Ok(MAX_ACTIONS_PER_BUNDLE)
        );
        // 2440 from NU6.3: one action over the ceiling, so the same sweep no longer fits.
        assert_eq!(
            consolidation
                .orchard_action_count(BundlePadding::UNPADDED, BundleVersion::orchard_v3()),
            Ok(MAX_ACTIONS_PER_BUNDLE + 1)
        );

        // A balanced step -- as many outputs as spends -- doubles instead, so the largest one that
        // fits in a block halves at NU6.3: 2439 spends paired with 2439 outputs before, 1219 of
        // each after. This is why `arb_note_count` caps each side at half the ceiling.
        let half = MAX_ACTIONS_PER_BUNDLE / 2;
        assert_eq!(
            balanced(MAX_ACTIONS_PER_BUNDLE)
                .orchard_action_count(BundlePadding::UNPADDED, BundleVersion::orchard_v2()),
            Ok(MAX_ACTIONS_PER_BUNDLE)
        );
        // 2438: the largest balanced step that still fits.
        assert_eq!(
            balanced(half)
                .orchard_action_count(BundlePadding::UNPADDED, BundleVersion::orchard_v3()),
            Ok(2 * half)
        );
        // 2440: one note more on each side and it does not.
        assert_eq!(
            balanced(half + 1)
                .orchard_action_count(BundlePadding::UNPADDED, BundleVersion::orchard_v3()),
            Ok(2 * half + 2)
        );
    }

    // A `Step` does not necessarily come from this wallet's own input selection: a proposal crosses
    // a trust boundary as a serialized message (see `proposal.proto` and
    // `Proposal::try_into_standard_proposal`), so a step's output and change counts are
    // attacker-influenced. A step claiming far more outputs than could ever fit on-chain must still
    // be counted exactly, so that the fee rule is handed an unaffordable action count and rejects
    // it, rather than a small wrapped-around one it would accept.
    //
    // The counts themselves cannot overflow `usize`: each is the length of an in-memory collection,
    // so reaching `usize::MAX` would require more notes than could be addressed.
    #[test]
    fn counts_beyond_the_block_limit_are_counted_exactly() {
        let spends = 4 * MAX_ACTIONS_PER_BUNDLE;
        let change = 4 * MAX_ACTIONS_PER_BUNDLE;
        let step = step_with_notes_and_change(
            orchard_and_ironwood_notes((spends, 10_000), (0, 0)),
            std::iter::repeat_n(shielded_change(ShieldedPool::Orchard, 10_000), change).collect(),
        );

        // Roughly eight times what a block can hold, reported exactly.
        assert!(spends + change > 8 * MAX_ACTIONS_PER_BUNDLE - 1);
        assert_eq!(
            step.orchard_action_count(BundlePadding::UNPADDED, BundleVersion::orchard_v3()),
            Ok(spends + change)
        );

        // Pre-NU6.3 the same step pairs, so it is charged half as much -- still far past the
        // ceiling, and still counted exactly.
        assert_eq!(
            step.orchard_action_count(BundlePadding::UNPADDED, BundleVersion::orchard_v2()),
            Ok(spends.max(change))
        );

        // Padding a step this size cannot reduce it, and the ZIP 317 floor is irrelevant here.
        assert_eq!(
            step.orchard_action_count(BundlePadding::DEFAULT, BundleVersion::orchard_v3()),
            Ok(spends + change)
        );
    }

    // A payment output counts towards the action count of the pool it is directed to, exactly as
    // a change output does. `orchard_payment_step` spends one Orchard note to make one payment.
    #[test]
    fn action_count_includes_payment_outputs() {
        // Pre-activation, the payment is an Orchard-pool output: one spend and one output share
        // an action, because the pre-NU6.3 Orchard bundle version permits cross-address transfers.
        let step = orchard_payment_step(PoolType::ORCHARD, false).unwrap();
        assert_eq!(
            step.orchard_action_count(BundlePadding::UNPADDED, BundleVersion::orchard_v2()),
            Ok(1)
        );
        assert_eq!(
            step.ironwood_action_count(BundlePadding::UNPADDED, BundleVersion::ironwood_v3()),
            Ok(0)
        );

        // Post-activation, the payment is routed to the Ironwood pool: the Orchard note spend is
        // charged to the Orchard bundle and the payment output to the Ironwood bundle, so neither
        // pool can pair them into one action.
        let step = orchard_payment_step(PoolType::IRONWOOD, true).unwrap();
        assert_eq!(
            step.orchard_action_count(BundlePadding::UNPADDED, BundleVersion::orchard_v3()),
            Ok(1)
        );
        assert_eq!(
            step.ironwood_action_count(BundlePadding::UNPADDED, BundleVersion::ironwood_v3()),
            Ok(1)
        );
    }

    proptest! {
        // The number of actions a step's Orchard-pool bundle requires depends upon the bundle
        // version: the pre-NU6.3 versions permit cross-address transfers, so a spend and an
        // output may share an action (`max(spends, outputs)`), while from NU6.3 onwards the
        // Orchard pool disables them, so each spend and output is paired with a fabricated
        // counterpart and occupies its own action (`spends + outputs`). The Ironwood pool
        // permits cross-address transfers at every version, so it always pairs.
        #[test]
        fn action_count_pairs_spends_and_outputs_only_when_cross_address_is_permitted(
            orchard_spends in arb_note_count(),
            ironwood_spends in arb_note_count(),
            orchard_change in arb_note_count(),
            ironwood_change in arb_note_count(),
            orchard_value in arb_note_value(),
            ironwood_value in arb_note_value(),
            change_value in arb_note_value(),
        ) {
            let change = std::iter::repeat_n(ShieldedPool::Orchard, orchard_change)
                .chain(std::iter::repeat_n(ShieldedPool::Ironwood, ironwood_change))
                .map(|pool| shielded_change(pool, change_value))
                .collect();
            let step = step_with_notes_and_change(
                orchard_and_ironwood_notes((orchard_spends, orchard_value), (ironwood_spends, ironwood_value)),
                change,
            );

            // `UNPADDED` pads only to the one-action consensus minimum, so for a non-empty
            // bundle its action count is exactly the number of requested actions.
            for version in [BundleVersion::orchard_insecure_v1(), BundleVersion::orchard_v2()] {
                prop_assert_eq!(
                    step.orchard_action_count(BundlePadding::UNPADDED, version),
                    Ok(orchard_spends.max(orchard_change))
                );
            }
            prop_assert_eq!(
                step.orchard_action_count(BundlePadding::UNPADDED, BundleVersion::orchard_v3()),
                Ok(orchard_spends + orchard_change)
            );
            prop_assert_eq!(
                step.ironwood_action_count(BundlePadding::UNPADDED, BundleVersion::ironwood_v3()),
                Ok(ironwood_spends.max(ironwood_change))
            );

            // The bundle type governs padding on top of that count: `DEFAULT` pads a non-empty
            // bundle up to the ZIP 317 two-action floor, and produces no bundle at all when the
            // step requires no actions in that pool.
            let pad = |requested: usize| if requested == 0 { 0 } else { requested.max(2) };
            prop_assert_eq!(
                step.orchard_action_count(BundlePadding::DEFAULT, BundleVersion::orchard_v3()),
                Ok(pad(orchard_spends + orchard_change))
            );
            prop_assert_eq!(
                step.ironwood_action_count(BundlePadding::DEFAULT, BundleVersion::ironwood_v3()),
                Ok(pad(ironwood_spends.max(ironwood_change)))
            );
        }

        // The action count a caller obtains for a real target height, resolving the bundle
        // version the way the fee and builder paths do: height -> consensus branch ->
        // `BundleVersion`. This is the scenario the legacy hardcoded `max(spends, outputs)`
        // formula got wrong: at a post-NU6.3 height it understated the Orchard action count
        // whenever a step had both spends and outputs, and so understated the ZIP 317 fee.
        #[test]
        fn orchard_action_count_grows_at_nu6_3_activation_height(
            spends in arb_note_count(),
            change in arb_note_count(),
            note_value in arb_note_value(),
            change_value in arb_note_value(),
            pre_nu6_3 in arb_pre_nu6_3_upgrade(),
            nu6_3_or_later in arb_nu6_3_or_later_upgrade(),
        ) {
            let orchard_step = step_with_notes_and_change(
                orchard_and_ironwood_notes((spends, note_value), (0, 0)),
                std::iter::repeat_n(shielded_change(ShieldedPool::Orchard, change_value), change)
                    .collect(),
            );

            // Pre-NU6.3, each change output shares an action with a spend: max(spends, change).
            prop_assert_eq!(
                orchard_step.orchard_action_count(
                    BundlePadding::UNPADDED,
                    bundle_version_at(pre_nu6_3, ValuePool::Orchard),
                ),
                Ok(spends.max(change))
            );

            // From NU6.3, the Orchard pool disables cross-address transfers: a change output's
            // corresponding dummy input must be signed with the spending key for the internal
            // IVK the change is sent to, so it cannot share an action with a spend of a note
            // belonging to a different address. Hence spends + change actions.
            prop_assert_eq!(
                orchard_step.orchard_action_count(
                    BundlePadding::UNPADDED,
                    bundle_version_at(nu6_3_or_later, ValuePool::Orchard),
                ),
                Ok(spends + change)
            );

            // The Ironwood pool retains cross-address transfers, so an equivalent Ironwood step
            // still pairs at a post-NU6.3 height.
            let ironwood_step = step_with_notes_and_change(
                orchard_and_ironwood_notes((0, 0), (spends, note_value)),
                std::iter::repeat_n(shielded_change(ShieldedPool::Ironwood, change_value), change)
                    .collect(),
            );
            prop_assert_eq!(
                ironwood_step.ironwood_action_count(
                    BundlePadding::UNPADDED,
                    bundle_version_at(nu6_3_or_later, ValuePool::Ironwood),
                ),
                Ok(spends.max(change))
            );
        }

        // A non-empty bundle is charged the greater of the actions it requests and the bundle
        // type's padding floor: padding never reduces the count, and the floor is never
        // undershot. A bundle that requests nothing is not produced at all, so it is charged
        // nothing however high the floor. `DEFAULT` (floor 2) and `UNPADDED` (floor 1) are the
        // floors the wallet itself uses; the whole `u8` range is covered here, including the
        // degenerate zero floor, since the bundle type is the caller's to choose.
        #[test]
        fn action_count_is_never_below_the_bundle_types_padding_floor(
            spends in arb_note_count(),
            change in arb_note_count(),
            note_value in arb_note_value(),
            change_value in arb_note_value(),
            pad_to_minimum in 0u8..=u8::MAX,
        ) {
            let step = step_with_notes_and_change(
                orchard_and_ironwood_notes((spends, note_value), (0, 0)),
                std::iter::repeat_n(shielded_change(ShieldedPool::Orchard, change_value), change)
                    .collect(),
            );
            let bundle_type = BundlePadding {
                bundle_required: false,
                pad_to_minimum: Some(pad_to_minimum),
            };

            // Post-NU6.3, so the requested count is `spends + change`.
            let requested = spends + change;
            let expected = if requested == 0 {
                0
            } else {
                requested.max(usize::from(pad_to_minimum))
            };
            prop_assert_eq!(
                step.orchard_action_count(bundle_type, BundleVersion::orchard_v3()),
                Ok(expected)
            );
        }

        // `Note::pool` reports the `ValuePool` recorded alongside an Orchard note.
        #[test]
        fn note_pool_reports_stored_value_pool(
            value in 1u64..1_000_000_000u64,
            is_ironwood in any::<bool>(),
        ) {
            let (version, pool, expected) = if is_ironwood {
                (NoteVersion::V3, ValuePool::Ironwood, ShieldedPool::Ironwood)
            } else {
                (NoteVersion::V2, ValuePool::Orchard, ShieldedPool::Orchard)
            };
            let Some(note) = orchard_note(value, version) else {
                // A handful of (value, rho, rseed) combinations do not form a valid note; skip them.
                return Err(TestCaseError::reject("invalid orchard note"));
            };
            let note = Note::Orchard { note, pool };
            prop_assert_eq!(note.pool(), expected);
        }

        // `Step::input_count_in_pool` returns the number of selected notes in each pool, splitting
        // Orchard (version 2) from Ironwood (version 3); Sapling is zero here. `input_in_pool`
        // agrees with `input_count_in_pool > 0`, and `Proposal::input_count_in_pool` sums the
        // per-step counts.
        #[test]
        fn step_and_proposal_input_counts_match_constructed_notes(
            n_orchard in 0usize..5,
            n_ironwood in 0usize..5,
            m_orchard in 0usize..5,
            m_ironwood in 0usize..5,
        ) {
            let step1 = step_with_notes(orchard_and_ironwood_notes((n_orchard, 10_000), (n_ironwood, 20_000)));
            prop_assert_eq!(step1.input_count_in_pool(PoolType::SAPLING), 0);
            prop_assert_eq!(step1.input_count_in_pool(PoolType::ORCHARD), n_orchard);
            prop_assert_eq!(step1.input_count_in_pool(PoolType::IRONWOOD), n_ironwood);

            for pool in [ShieldedPool::Sapling, ShieldedPool::Orchard, ShieldedPool::Ironwood] {
                let pool_type = PoolType::Shielded(pool);
                prop_assert_eq!(
                    step1.input_in_pool(pool_type),
                    step1.input_count_in_pool(pool_type) > 0
                );
            }

            let step2 = step_with_notes(orchard_and_ironwood_notes((m_orchard, 10_000), (m_ironwood, 20_000)));
            let proposal = Proposal::<(), u32> {
                fee_rule: (),
                min_target_height: TargetHeight::from(100u32),
                confirmations_policy: ConfirmationsPolicy::default(),
                proposed_version: None,
                steps: NonEmpty::from_vec(vec![step1, step2]).unwrap(),
            };
            prop_assert_eq!(proposal.input_count_in_pool(PoolType::SAPLING), 0);
            prop_assert_eq!(
                proposal.input_count_in_pool(PoolType::ORCHARD),
                n_orchard + m_orchard
            );
            prop_assert_eq!(
                proposal.input_count_in_pool(PoolType::IRONWOOD),
                n_ironwood + m_ironwood
            );
        }
    }

    /// The actions of an Orchard or Ironwood bundle with `spends` spends and no outputs, from
    /// NU6.3: one action per spend, padded to the two actions of `BundlePadding::DEFAULT`.
    fn spend_only_bundle_actions(spends: usize) -> usize {
        /// The minimum number of actions in a padded Orchard-protocol bundle.
        const PADDED_MINIMUM_ACTIONS: usize = 2;
        if spends == 0 {
            0
        } else {
            spends.max(PADDED_MINIMUM_ACTIONS)
        }
    }

    /// A proposal with one step spending `orchard_spends` Orchard notes and `ironwood_spends`
    /// Ironwood notes, with no outputs, at the activation height of `upgrade` on the test network.
    fn spend_only_proposal(
        orchard_spends: usize,
        ironwood_spends: usize,
        upgrade: NetworkUpgrade,
    ) -> Proposal<(), u32> {
        /// Every note of these proposals is worth one zatoshi; an action count does not depend
        /// on note values.
        const NOTE_VALUE: u64 = 1;
        let notes =
            orchard_and_ironwood_notes((orchard_spends, NOTE_VALUE), (ironwood_spends, NOTE_VALUE));
        let step = step_with_notes(notes);
        let height = Network::TestNetwork.activation_height(upgrade).unwrap();
        Proposal::multi_step(
            (),
            TargetHeight::from(height),
            ConfirmationsPolicy::default(),
            NonEmpty::singleton(step),
        )
        .unwrap()
    }

    /// Spend counts that reach past the ZIP 218 limits.
    fn arb_limit_spend_count() -> impl Strategy<Value = usize> {
        0..=2 * zcash_protocol::zip218::GLOBAL_SHIELDED_BUDGET
    }

    #[test]
    fn unpadded_orchard_can_fit_at_the_shielded_action_limit() {
        const ORCHARD_SPENDS: usize = 1;
        const IRONWOOD_SPENDS: usize =
            zcash_protocol::zip218::GLOBAL_SHIELDED_BUDGET - ORCHARD_SPENDS;
        let proposal = spend_only_proposal(ORCHARD_SPENDS, IRONWOOD_SPENDS, NetworkUpgrade::Nu7);
        let params = Network::TestNetwork;

        assert_matches::assert_matches!(
            proposal.check_shielded_action_limits(&params),
            Err(ProposalError::ShieldedActionLimitExceeded(_))
        );
        assert!(
            proposal
                .check_shielded_action_limits_with_padding(&params, BundlePadding::UNPADDED)
                .is_ok()
        );
    }

    #[test]
    fn zip218_counts_prior_step_shielded_payments_as_spends() {
        const NOTE_VALUE: u64 = 1;
        let params = Network::TestNetwork;
        let height = params.activation_height(NetworkUpgrade::Nu7).unwrap();
        let prior = orchard_payment_step(PoolType::IRONWOOD, true).unwrap();
        let prior_value = prior.transaction_request().total().unwrap().unwrap();
        let direct_spends = ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT;
        let notes = orchard_and_ironwood_notes((0, 0), (direct_spends, NOTE_VALUE));
        let direct_value = Zatoshis::from_u64(direct_spends as u64 * NOTE_VALUE).unwrap();
        let fee = (prior_value + direct_value).unwrap();
        let prior_steps = [prior];
        let spender = Step::from_parts(
            &prior_steps,
            TransactionRequest::empty(),
            BTreeMap::new(),
            vec![],
            shielded_inputs_for(notes),
            Some(height - 1),
            vec![StepOutput::new(0, StepOutputIndex::Payment(0))],
            TransactionBalance::new(vec![], fee).unwrap(),
            false,
            true,
        )
        .unwrap();
        let [prior] = prior_steps;
        let proposal = Proposal::multi_step(
            (),
            TargetHeight::from(height),
            ConfirmationsPolicy::default(),
            NonEmpty::from_vec(vec![prior, spender]).unwrap(),
        )
        .unwrap();
        let exp_actions = direct_spends + 1;

        assert_matches::assert_matches!(
            proposal.check_shielded_action_limits(&params),
            Err(ProposalError::ShieldedActionLimitExceeded(exceeded))
                if exceeded.counts().ironwood_actions() == exp_actions
        );
    }

    #[test]
    fn payment_total_excludes_a_payment_that_a_later_step_spends() {
        const NOTE_VALUE: u64 = 1;
        let height = {
            let params = Network::TestNetwork;
            params.activation_height(NetworkUpgrade::Nu7).unwrap()
        };
        let ironwood_active = true;
        let prior = orchard_payment_step(PoolType::IRONWOOD, ironwood_active).unwrap();
        let prior_value = prior.transaction_request().total().unwrap().unwrap();
        let notes = {
            let no_orchard_notes = (0, 0);
            let one_ironwood_note = (1, NOTE_VALUE);
            orchard_and_ironwood_notes(no_orchard_notes, one_ironwood_note)
        };
        let fee = {
            let note_value = Zatoshis::from_u64(NOTE_VALUE).unwrap();
            (prior_value + note_value).unwrap()
        };
        let prior_steps = [prior];
        let spender = {
            let transaction_request = TransactionRequest::empty();
            let payment_pools = BTreeMap::new();
            let transparent_inputs = vec![];
            let shielded_inputs = shielded_inputs_for(notes);
            let anchor_height = Some(height - 1);
            let prior_payment = {
                let step_index = 0;
                let output_index = StepOutputIndex::Payment(0);
                StepOutput::new(step_index, output_index)
            };
            let prior_step_inputs = vec![prior_payment];
            let balance = {
                let proposed_change = vec![];
                TransactionBalance::new(proposed_change, fee).unwrap()
            };
            let is_shielding = false;
            Step::from_parts(
                &prior_steps,
                transaction_request,
                payment_pools,
                transparent_inputs,
                shielded_inputs,
                anchor_height,
                prior_step_inputs,
                balance,
                is_shielding,
                ironwood_active,
            )
            .unwrap()
        };
        let [prior] = prior_steps;
        let single_step = Proposal::multi_step(
            (),
            TargetHeight::from(height),
            ConfirmationsPolicy::default(),
            NonEmpty::singleton(prior.clone()),
        )
        .unwrap();
        let two_steps = Proposal::multi_step(
            (),
            TargetHeight::from(height),
            ConfirmationsPolicy::default(),
            NonEmpty::from_vec(vec![prior, spender]).unwrap(),
        )
        .unwrap();

        assert_eq!(single_step.payment_total(), Ok(prior_value));
        assert_eq!(two_steps.payment_total(), Ok(Zatoshis::ZERO));
    }

    proptest! {
        #[test]
        fn a_proposal_is_checked_against_the_zip218_limits_from_nu7(
            orchard_spends in arb_limit_spend_count(),
            ironwood_spends in arb_limit_spend_count(),
        ) {
            use zcash_protocol::zip218::{GLOBAL_SHIELDED_BUDGET, ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT};
            let exp_orchard_actions = spend_only_bundle_actions(orchard_spends);
            let exp_ironwood_actions = spend_only_bundle_actions(ironwood_spends);
            let exp_within_limits = exp_orchard_actions <= ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT
                && exp_ironwood_actions <= ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT
                && exp_orchard_actions + exp_ironwood_actions <= GLOBAL_SHIELDED_BUDGET;
            let at_nu7 = spend_only_proposal(orchard_spends, ironwood_spends, NetworkUpgrade::Nu7);
            let before_nu7 =
                spend_only_proposal(orchard_spends, ironwood_spends, NetworkUpgrade::Nu6_3);

            let at_nu7_result = at_nu7.check_shielded_action_limits(&Network::TestNetwork);
            let before_nu7_result =
                before_nu7.check_shielded_action_limits(&Network::TestNetwork);

            prop_assert!(before_nu7_result.is_ok());
            match at_nu7_result {
                Ok(()) => prop_assert!(exp_within_limits),
                Err(ProposalError::ShieldedActionLimitExceeded(exceeded)) => {
                    prop_assert!(!exp_within_limits);
                    prop_assert_eq!(exceeded.counts().orchard_actions(), exp_orchard_actions);
                    prop_assert_eq!(exceeded.counts().ironwood_actions(), exp_ironwood_actions);
                }
                Err(other) => prop_assert!(false, "unexpected error: {other}"),
            }
        }
    }
}

#[cfg(all(test, feature = "transparent-inputs"))]
mod v7_size_tests {
    use std::collections::BTreeMap;

    use transparent::{
        address::{Script, TransparentAddress},
        bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
    };
    use zcash_primitives::transaction::{TransactionData, TxVersion};
    use zcash_protocol::{
        PoolType,
        consensus::{BlockHeight, BranchId},
        value::{ZatBalance, Zatoshis},
    };
    use zcash_script::script;
    use zip321::TransactionRequest;

    use super::Step;
    use crate::{
        fees::{ChangeValue, TransactionBalance},
        wallet::WalletTransparentOutput,
    };

    /// The length of the largest scriptSig of a P2PKH input with a compressed public key: a
    /// push of a DER signature of at most 72 bytes followed by its sighash type byte, and a
    /// push of a 33-byte public key.
    const MAX_P2PKH_SCRIPT_SIG_LEN: usize = 1 + 72 + 1 + 1 + 33;

    #[test]
    fn v7_transparent_estimate_covers_the_encoded_transaction() {
        const INPUT_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);
        const FEE: Zatoshis = Zatoshis::const_from_u64(10_000);
        let address = TransparentAddress::PublicKeyHash([7; 20]);

        for input_count in [1u32, 3, 300] {
            let outpoints = (0..input_count)
                .map(|index| OutPoint::new([1; 32], index))
                .collect::<Vec<_>>();
            let change = ((INPUT_VALUE * u64::from(input_count)).unwrap() - FEE).unwrap();

            let step: Step<u32> = Step {
                transaction_request: TransactionRequest::empty(),
                payment_pools: BTreeMap::new(),
                transparent_inputs: outpoints
                    .iter()
                    .map(|outpoint| {
                        WalletTransparentOutput::from_parts(
                            outpoint.clone(),
                            TxOut::new(INPUT_VALUE, address.script().into()),
                            None,
                            None,
                            None,
                            None,
                        )
                        .unwrap()
                    })
                    .collect(),
                shielded_inputs: None,
                anchor_height: None,
                prior_step_inputs: vec![],
                balance: TransactionBalance::new(vec![ChangeValue::transparent(change)], FEE)
                    .unwrap(),
                is_shielding: false,
            };
            let estimate =
                step.estimated_serialized_size(TxVersion::V7, &|_| PoolType::Transparent);

            let script_sig = Script(script::Code(vec![0; MAX_P2PKH_SCRIPT_SIG_LEN]));
            let bundle = Bundle::from_legacy_parts(
                outpoints
                    .iter()
                    .map(|outpoint| TxIn::from_parts(outpoint.clone(), script_sig.clone(), 0))
                    .collect(),
                vec![TxOut::new(change, address.script().into())],
                Authorized,
            );
            let tx = TransactionData::from_parts_v7(
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(1_000_000),
                ZatBalance::from(FEE),
                |_| Some(INPUT_VALUE),
                Zatoshis::ZERO,
                FEE,
                Some(bundle),
                None,
                None,
                None,
            )
            .unwrap()
            .freeze()
            .unwrap();
            let mut encoded = vec![];
            tx.write(&mut encoded).unwrap();

            assert!(
                estimate >= encoded.len(),
                "{input_count} inputs: estimate {estimate} < encoded length {}",
                encoded.len()
            );
        }
    }
}
