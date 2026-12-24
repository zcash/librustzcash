//! The migration engine: orchestrating a pool migration end to end through a wallet backend.
//!
//! The crate's other modules are the individual planners and builders: [`denomination`] decides the
//! denominations, [`preparation`] plans the transactions that mint them, [`scheduling`] shuffles and
//! times the phase-2 transfers, and the `build` module turns plans into PCZTs. This module ties
//! them together behind a [`MigrationBackend`] trait, so the engine drives the whole flow
//! (plan -> build -> sign -> schedule -> persist) without knowing how the wallet stores notes, resolves
//! witnesses, holds keys, or persists state.
//!
//! [`plan_migration`] decomposes the account's spendable balance into canonical denominations, plans the
//! preparation transactions, schedules the transfers, and reconciles the split against the preparation
//! fees (dropping the smallest denominations when the fees do not fit the balance), producing a
//! [`MigrationPlan`] preview for the user to consent to (ZIP 318 requires consent before any funds leave
//! the pool). After consent, [`commit_preparation`] builds and pre-signs EVERY transaction in one
//! pass, reading the account's note plaintexts through the backend traits, signing with the spend
//! authority the CALLER passes to it, and persisting each transaction through the store traits.
//! Spend authority is an argument to the two operations that sign — this one and
//! [`rebuild_expired_transfer`] — and to nothing else, so a backend is never asked to hold it: an
//! account whose key is on a hardware wallet uses [`build_preparation_unsigned`] and signs off
//! device. The concrete durable store, proving, and reconciliation-on-launch are grown by a later
//! slice.
//!
//! # The committed migration is stored as its transactions' PCZTs
//!
//! Planning is only the first phase, and the application that broadcasts is separate from the engine that
//! plans and signs. Once the user consents, the engine builds each preparation and transfer transaction
//! as a PCZT and pre-signs it (anchors and witnesses are deferred to proving time per ZIP 374, so a
//! spent note's PLAINTEXT fully determines the signed data — even for a note minted by an earlier,
//! still-unmined migration transaction, whose plaintext the engine recovers from the built bundle),
//! then hands each to the backend to PERSIST alongside its schedule: scheduled height, expiry, layer
//! and dependencies, drawn anchor boundary, and state. The whole migration — every preparation
//! layer, in topological order, and every transfer — is therefore built and signed in ONE signing
//! phase, before anything is broadcast; an external hardware signer receives the same transactions
//! UNSIGNED, split into sessions bounded only by its per-interaction action budget (see
//! [`batch_unsigned_by_action_budget`]), never by mining. The durable artifact is each transaction's PCZT
//! plus its schedule and state, not just the plan. The consuming application later reads the due
//! transactions back from the store, proves each transfer against its drawn boundary anchor —
//! installing the anchor and the funding note's witness through the PCZT Updater role (ZIP 374
//! defers both past signing) — broadcasts them at their scheduled heights, and reports the outcome
//! so the engine can advance each transaction's state. A
//! wallet closed between planning and broadcast, or restarted partway through, resumes from the stored
//! PCZTs.
//!
//! [`denomination`]: crate::denomination
//! [`preparation`]: crate::preparation
//! [`scheduling`]: crate::scheduling
#![cfg_attr(
    not(feature = "orchard"),
    doc = "",
    doc = "[`batch_unsigned_by_action_budget`]: self",
    doc = "[`build_preparation_unsigned`]: self",
    doc = "[`commit_preparation`]: self",
    doc = "[`rebuild_expired_transfer`]: self"
)]

#[cfg(feature = "orchard")]
use crate::build::{
    AccountDerivation, BuildError, TransferChange, build_prep_tx_for,
    build_transfer_pczt_with_change,
};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::{
    fmt,
    num::{NonZeroU32, NonZeroUsize},
};

use corez::io;

use getset::{CopyGetters, Getters};
use rand_core::Rng;
use zcash_protocol::{
    TxId,
    consensus::BlockHeight,
    value::{BalanceError, Zatoshis},
    zip315::TargetHeight,
};

use zcash_primitives::transaction::fees::zip317;

use crate::{
    denomination::{
        DenominationPlan, MIGRATION_MAX_PREPARED_NOTES_PER_RUN, balance_has_canonical_split,
        plan_denominations,
    },
    pools::crossing::{Crossing, Preparable},
    preparation::{PrepError, PrepInput, PrepOutput, PreparationPlan, plan_preparation_with},
    satisfiability::{ReorgSettleDepth, ReplanThreshold, StepSatisfiability, UnsatisfiableKind},
    scheduling::{self, Schedule},
    signing_rounds::{
        MinRounds, PREPARATION_ACTIONS, PlannedSigningRound, PlannedTx, RunShape,
        RunSigningCapacity, SigningRoundBudget, SigningRoundStrategy, TRANSFER_ACTIONS,
        largest_run_size_within, min_budget_for_rounds,
    },
};
#[cfg(feature = "orchard")]
use crate::{
    pczt_spends::RealSpendError,
    pczt_txid::TxIdError,
    pools::{
        Spendable,
        binding::BindingTime,
        crossing::{DestinationKey, SourceKey, SourceNote, SourceSpendingKey},
        sealed::{INTERNAL, PoolOps, SpendableOps},
    },
    preparation::PrepTransaction,
    satisfiability::{DuenessTargets, UnsatisfiableCause},
};
#[cfg(feature = "orchard")]
use {
    alloc::string::String,
    core::ops::ControlFlow,
    zcash_keys::keys::UnifiedFullViewingKey,
    zcash_protocol::consensus::{NetworkType, Parameters},
};

/// The estimated number of blocks for a preparation layer's LAST scheduled transaction to mine and
/// become spendable: mining latency plus the wallet's witness-sync and next-broadcast turnaround, a
/// few 75-second block intervals. Preparation transactions are fully shielded self-sends, so
/// successive layers need only TEMPORAL serialization (the predecessor mined and witnessable) —
/// they do not wait for anchor-bucket boundaries, which only the pool-crossing transfers anchor to.
/// Appended after each layer's last scheduled broadcast to base the next layer's schedule, and
/// after the final layer's to lower-bound the transfer schedule (see [`plan_migration`]).
///
/// This is an ESTIMATE, and preparations routinely mine later than it (a wallet asleep through a
/// broadcast window delays every layer behind it), so nothing final may rest on it. The commit-time
/// anchor draw uses it only as a PROVISIONAL lower bound; the boundary a transfer is actually
/// proved against is re-validated at proving time against the funding preparation's REAL mined
/// height, and re-drawn if the preparation out-mined the estimate (see [`prove_transfer`]). An
/// under-estimate therefore costs at most a proving-time re-draw; an over-estimate merely delays
/// the follow-on schedule.
#[cfg_attr(not(feature = "orchard"), doc = "", doc = "[`prove_transfer`]: self")]
const EST_PREP_LAYER_MINING_BLOCKS: u32 = 10;

/// What the migration engine needs from a wallet to PLAN a migration: the account's spendable notes and
/// the chain state. Following the `zcash_client_backend` pattern, a later slice replaces this with the
/// wallet's own note-source and chain-view traits (`WalletRead` / `InputSource`), so any such wallet is a
/// migration wallet; for now a backend implements it directly over its note store and chain view.
pub trait MigrationBackend {
    /// The backend's own error type (a store or chain-access failure).
    type Error;

    /// The crossing this backend's migrations perform: the pool funds move out of, and the pool
    /// they move into.
    type Crossing: Crossing;

    /// The values of the account's spendable notes in the crossing's source pool. The migration
    /// decomposes their total into denominations; the same notes are later spent by the preparation
    /// transactions, so the values must line up with what the build step will resolve to witnesses.
    fn spendable_source_note_values(&self) -> Result<Vec<Zatoshis>, Self::Error>;

    /// The current chain-tip height, from which the transfer schedule's delays accumulate.
    fn chain_tip_height(&self) -> Result<BlockHeight, Self::Error>;

    /// The parameters this backend's migrations are scheduled under: the anchor bucket grid and the
    /// transfer and preparation inter-arrival delays.
    ///
    /// The engine never takes these as its own argument; it asks the backend, because the anchor
    /// bucket interval is not free to choose. A transfer proves against the note commitment tree
    /// state at the boundary it anchored to, which requires the wallet to have RETAINED that
    /// boundary's checkpoint. Sourcing the interval from the same backend that performs the
    /// retention is what makes the two grids incapable of disagreeing; a backend that returns an
    /// interval it does not retain on will produce transfers it cannot prove.
    ///
    /// A backend on the production network must return [`SchedulingParams::ZIP_318`].
    ///
    /// [`SchedulingParams::ZIP_318`]: crate::scheduling::SchedulingParams::ZIP_318
    fn scheduling_params(&self) -> crate::scheduling::SchedulingParams;
}

/// Read access to a persisted pool migration: the store side of the migration interface, mirroring
/// `zcash_client_backend`'s `WalletRead`. A store implements this over its own tables
/// (`zcash_client_sqlite`'s `pool_migration` module does so over tables registered into its
/// `WalletDb` schema). The committed migration is a set of pre-signed PCZTs plus their schedule and
/// lifecycle state, so a wallet resumes a migration entirely from the store after being closed or
/// restarted.
pub trait PoolMigrationRead {
    /// The store's own error type.
    type Error;

    /// The crossing of the migrations this store holds. A store holds migrations of a single
    /// crossing: a backend that migrates along another crossing uses another store.
    type Crossing: Crossing;

    /// The migration currently in progress, if any: PENDING-ONLY. A migration whose status is
    /// terminal ([`MigrationStatus::is_terminal`]) is retained history and is NOT reported here —
    /// persisting a terminal state through
    /// [`replace_migration`](PoolMigrationWrite::replace_migration) is precisely how a migration
    /// leaves this accessor and enters whatever history reads the store offers.
    fn get_migration(&self) -> Result<Option<MigrationState>, Self::Error>;

    /// Report whether the environment this store lives in obstructs the given pre-signed
    /// transaction, as observed at the wallet's fully-scanned height. Implementations answer the
    /// MECHANICAL question — per cached spend nullifier
    /// ([`spend_nullifiers`](MigrationTransaction::spend_nullifiers)): is the note unspent, seen
    /// spent in a mined transaction, known with a dead unmined creator, or unknown; plus the
    /// transaction-level expiry judgment, and, for a broadcast-unmined transaction, whether its
    /// installed anchor survives on the current chain judged settled per `settle` — and compose
    /// [`classify_input_observations`]. The judgment of what to DO with an answer is made once,
    /// in this crate. An empty nullifier cache on a non-mined transaction is CORRUPTION (see
    /// [`classify_input_observations`]) and surfaces the store's own error, never an answer.
    ///
    /// # Precondition
    ///
    /// The store answers for the environment of the WALLET THAT COMMITTED the migration, and that
    /// wallet's scanned height does not regress in normal operation: a chain rollback reaches this
    /// state through [`MigrationState::truncate_to_height`], which withdraws the determinations
    /// resting on the discarded region rather than leaving the store to answer as though they were
    /// still backed. An implementation may therefore treat its `as_of_height` as monotone between
    /// truncations, and every answer it gives rests on evidence at or below that height. Asking a
    /// store about a migration committed by some other wallet is outside the contract: the two
    /// have neither the same notes nor the same scan history, so the answers would describe a
    /// different environment than the one the transaction must execute in.
    ///
    /// [`classify_input_observations`]: crate::satisfiability::classify_input_observations
    fn check_step_satisfiability(
        &self,
        tx: &MigrationTransaction,
        settle: ReorgSettleDepth,
    ) -> Result<StepSatisfiability, Self::Error>;

    /// The height at which this wallet's scan has observed the transaction `txid` mined, or `None`
    /// if it has not observed it mined.
    ///
    /// Which of a migration's transactions are mined is CHAIN-DERIVED, exactly like the
    /// unsatisfiability marks, and this is the roll-forward half of that: a rollback reaches the
    /// state through [`MigrationState::truncate_to_height`], and the promotion reaches it through
    /// [`advance_migration`](crate::satisfiability::advance_migration), which asks this question
    /// about every in-flight transaction it sweeps. A consumer driving through that function
    /// therefore never calls [`MigrationState::mark_mined`]: it broadcasts, records THAT, and the
    /// engine notices the mining on its own.
    ///
    /// # Precondition
    ///
    /// The same evidence discipline as [`check_step_satisfiability`](Self::check_step_satisfiability):
    /// report a height only once it lies at or below the wallet's fully-scanned height, so a
    /// rollback of the block carrying the transaction necessarily truncates below the height
    /// stamped on the row this promotes. A mined height learned AHEAD of scanning (from
    /// transaction-status polling, say) is withheld until scanning reaches it, exactly as evidence
    /// above `as_of_height` is withheld there — otherwise a promotion could rest on a block the
    /// wallet would not roll back, and `Mined` would outlive the chain state that justified it.
    ///
    /// # Consistency with the oracle
    ///
    /// This method and [`check_step_satisfiability`](Self::check_step_satisfiability) must answer
    /// from ONE view of the wallet's scan. Concretely: if the store reports a transaction's inputs
    /// seen spent in a mined transaction, and that spender IS the transaction being asked about,
    /// then this method must report that transaction mined. Both answers are already bounded by
    /// the same fully-scanned height, so an implementation deriving them from one scan gets this
    /// for free; one that could report the spend without the inclusion does not satisfy the
    /// contract.
    ///
    /// [`advance_migration`](crate::satisfiability::advance_migration) rests on exactly this to
    /// tell a FOREIGN spend from a transaction's own. Having asked this method first and been told
    /// the wallet has not seen the transaction mine, it reads a subsequent
    /// [`InputsSpent`](crate::satisfiability::UnsatisfiableCause::InputsSpent) answer as a spender
    /// other than this transaction, and marks on it. A store whose two answers can disagree would
    /// turn that into killing a transaction that is mining.
    fn mined_height(&self, txid: TxId) -> Result<Option<BlockHeight>, Self::Error>;
}

/// Write access to a persisted pool migration, mirroring `zcash_client_backend`'s `WalletWrite`.
pub trait PoolMigrationWrite: PoolMigrationRead {
    /// Persist a committed migration: every transaction as its pre-signed PCZT plus the metadata the
    /// application needs to prove, schedule, and broadcast it. Storing the pre-signed transactions, not
    /// just the plan, is what lets a wallet resume a migration after being closed or restarted.
    fn replace_migration(&mut self, state: &MigrationState) -> Result<(), Self::Error>;

    /// Advance one stored transaction's lifecycle state (for example after the application broadcasts
    /// it, or the chain mines it).
    ///
    /// `state` must agree with whether the transaction is built
    /// ([`MigrationTxState::is_built`]): building a [`Planned`](MigrationTxState::Planned)
    /// transaction replaces the migration ([`Self::replace_migration`]) rather than updating a row.
    /// A store may reject an update that disagrees.
    fn update_transaction(
        &mut self,
        id: MigrationTransferId,
        state: MigrationTxState,
    ) -> Result<(), Self::Error>;

    /// Record a successfully proved transaction — the [`ProvedTransaction`] carried out of
    /// [`prove_transfer`] / [`prove_preparation`] — on `state`, and persist.
    ///
    /// From the moment the proof exists, the transaction is FULLY CONSTRUCTED: its PCZT carries
    /// both signatures (installed at commit) and proofs, and extracting the broadcastable
    /// `Transaction` from it is purely mechanical. Every implementation does the same two things
    /// and nothing else: apply the proof to `state` with [`ProvedTransaction::apply`], then
    /// persist it with [`replace_migration`](Self::replace_migration).
    ///
    /// Deliberately NOT here: any record in the wallet's own transaction store. A
    /// proved-but-unbroadcast transaction is in no mempool and is scheduled future intent, not
    /// in-flight outgoing intent, so recording it wallet-side at prove would freeze its input
    /// notes out of the user's balance for the whole prove-to-broadcast window — days to weeks
    /// on the ZIP 318 schedule — in violation of the rule that the user always has full access
    /// to their funds. The prove-to-broadcast reservation is the ADVISORY lock taken by
    /// [`MigrationProver::lock_spent_notes`] (overridable, expiring with the transaction), and
    /// the wallet-side record is written by the store's own broadcast seam, atomically with
    /// handing the broadcastable bytes out (for `zcash_client_sqlite`, its
    /// `take_transaction_for_broadcast`), which is also the moment its transaction-status
    /// retrieval may begin without disclosing a never-broadcast txid.
    ///
    /// On an error the proof is lost with the value and `state` may or may not carry it (an
    /// implementation applies it before writing); the caller should re-read the migration from
    /// the store and retry the prove step, which is cheap relative to the ambiguity of guessing.
    #[cfg_attr(
        feature = "orchard",
        doc = "",
        doc = "[`prove_preparation`]: crate::engine::prove_preparation",
        doc = "[`prove_transfer`]: crate::engine::prove_transfer"
    )]
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "",
        doc = "[`MigrationProver::lock_spent_notes`]: self",
        doc = "[`prove_preparation`]: crate::engine",
        doc = "[`prove_transfer`]: crate::engine"
    )]
    fn store_proved_transaction(
        &mut self,
        state: &mut MigrationState,
        proven: ProvedTransaction,
    ) -> Result<(), Self::Error>;
}

/// A stable ordinal identifier for a migration transaction within a migration. This is a ROW KEY
/// into the persisted migration (usable before a transaction is built, when no [`TxId`] exists yet:
/// deferred preparation layers and transfers are recorded as unbuilt placeholders); it is NOT a
/// Zcash transaction id. The real [`TxId`] becomes available once a transaction is built and signed
/// (it commits only effecting data), and is carried by [`MigrationTxState::Broadcast`].
///
/// The two identities are not interchangeable, and this one is the one to key on. A [`TxId`]
/// identifies a single broadcast ATTEMPT: [`rebuild_expired_transfer`] keeps this id while
/// producing a new transaction with a new [`TxId`], so a consumer that keyed its own records on
/// the [`TxId`] loses track of the transfer exactly when it most needs to follow it. Use the
/// [`TxId`] to talk to the network about a transaction, and this id to talk about the transfer.
#[cfg_attr(
    not(feature = "orchard"),
    doc = "",
    doc = "[`rebuild_expired_transfer`]: self"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MigrationTransferId(pub(crate) u32);

impl MigrationTransferId {
    /// Wrap a stored ordinal as a migration-transaction row key (for a store reading a persisted
    /// migration back).
    pub const fn new(index: u32) -> Self {
        MigrationTransferId(index)
    }

    /// Writes this id as an unsigned 32-bit little-endian integer.
    pub fn write<W: io::Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_all(&self.0.to_le_bytes())
    }

    /// Reads an id written by [`write`](Self::write).
    pub fn read<R: io::Read>(mut reader: R) -> io::Result<Self> {
        let mut bytes = [0u8; 4];
        reader.read_exact(&mut bytes)?;
        Ok(MigrationTransferId::new(u32::from_le_bytes(bytes)))
    }
}

impl From<MigrationTransferId> for u32 {
    fn from(id: MigrationTransferId) -> u32 {
        id.0
    }
}

/// What a migration transaction does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationTxKind {
    /// A note-preparation transaction: the `index`-th transaction of preparation `layer`.
    Preparation { layer: usize, index: usize },
    /// A phase-2 pool-crossing transfer of the `crossing`-th funding note.
    Transfer { crossing: usize },
}

impl AsRef<str> for MigrationTxKind {
    /// The stable lowercase wire name of this kind, as a store persists it (the queryable
    /// discriminant); the per-variant indices are stored alongside and reattached by
    /// [`from_stored`](Self::from_stored).
    fn as_ref(&self) -> &str {
        match self {
            MigrationTxKind::Preparation { .. } => "preparation",
            MigrationTxKind::Transfer { .. } => "transfer",
        }
    }
}

impl MigrationTxKind {
    /// The `(layer, index)` of a [`Preparation`](Self::Preparation) kind (its stored indices), or
    /// `None` for a [`Transfer`](Self::Transfer).
    pub fn preparation_indices(&self) -> Option<(usize, usize)> {
        match self {
            MigrationTxKind::Preparation { layer, index } => Some((*layer, *index)),
            MigrationTxKind::Transfer { .. } => None,
        }
    }

    /// The `crossing` of a [`Transfer`](Self::Transfer) kind (its stored index), or `None` for a
    /// [`Preparation`](Self::Preparation).
    pub fn transfer_crossing(&self) -> Option<usize> {
        match self {
            MigrationTxKind::Transfer { crossing } => Some(*crossing),
            MigrationTxKind::Preparation { .. } => None,
        }
    }

    /// Reconstruct a kind from the stored discriminant (the [`AsRef<str>`](AsRef) value) and the
    /// per-variant index columns (each `None` for the variant that does not carry it). Errors on an
    /// unrecognized discriminant, or a discriminant whose index columns are absent.
    pub fn from_stored(
        kind: &str,
        layer: Option<usize>,
        index: Option<usize>,
        crossing: Option<usize>,
    ) -> Result<Self, ParseMigrationTxKindError> {
        Ok(match kind {
            "preparation" => MigrationTxKind::Preparation {
                layer: layer.ok_or(ParseMigrationTxKindError)?,
                index: index.ok_or(ParseMigrationTxKindError)?,
            },
            "transfer" => MigrationTxKind::Transfer {
                crossing: crossing.ok_or(ParseMigrationTxKindError)?,
            },
            _ => return Err(ParseMigrationTxKindError),
        })
    }
}

/// The error returned when a stored `(kind, layer, index, crossing)` tuple does not reconstruct a
/// [`MigrationTxKind`] (its [`from_stored`](MigrationTxKind::from_stored) constructor): an
/// unrecognized discriminant, or a variant missing its index columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseMigrationTxKindError;

impl fmt::Display for ParseMigrationTxKindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unrecognized or incomplete migration transaction kind")
    }
}

/// Where a migration transaction is in its lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationTxState {
    /// Committed but not yet built: the transaction has no PCZT and no transaction id. Its
    /// [`kind`](MigrationTransaction::kind) locates it in the migration's
    /// [`preparation`](MigrationState::preparation) plan and
    /// [`denominations`](MigrationState::denominations), which is everything needed to build it.
    Planned,
    /// Built and awaiting an EXTERNAL signature: its UNSIGNED PCZT is held in
    /// [`pczt`](MigrationTransaction::pczt), exported for a hardware or offline signer.
    /// [`apply_signature`](MigrationState::apply_signature) moves it to [`Signed`](Self::Signed) once the
    /// signed PCZT is returned. Only the external-signing path
    /// ([`build_preparation_unsigned`]) produces this state; the in-process commit function signs
    /// immediately and goes straight to [`Signed`](Self::Signed).
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "",
        doc = "[`build_preparation_unsigned`]: self"
    )]
    AwaitingSignature,
    /// Pre-signed (the account's spend authorization is attached), not yet proved.
    Signed,
    /// Proved against a real anchor, ready to broadcast.
    Proved,
    /// Broadcast to the network, with its transaction id.
    Broadcast { txid: TxId },
    /// Mined at the given height, with the transaction id it was broadcast under.
    Mined { txid: TxId, height: BlockHeight },
}

impl MigrationTxState {
    /// Whether a transaction in this state has been built, and so carries a
    /// [`BuiltTransaction`]. Every state except [`Planned`](Self::Planned) is built.
    pub fn is_built(&self) -> bool {
        !matches!(self, MigrationTxState::Planned)
    }
}

/// The built artifact of a migration transaction: its serialized PCZT and the id of the
/// transaction that PCZT describes.
///
/// The PCZT (`pczt::Pczt::serialize`) tracks the transaction's lifecycle: unsigned while it awaits
/// an external signature ([`AwaitingSignature`](MigrationTxState::AwaitingSignature)), then
/// pre-signed with anchors and witnesses deferred (ZIP 374), then proven, ready to broadcast. The
/// id is fixed from the moment the transaction is built: signing and proving add only authorizing
/// data, which the txid digest does not cover.
#[derive(Clone, Debug, PartialEq, Eq, Getters, CopyGetters)]
pub struct BuiltTransaction {
    /// The serialized PCZT.
    #[getset(get = "pub")]
    pub(crate) pczt: Vec<u8>,
    /// The id of the transaction the PCZT describes.
    #[getset(get_copy = "pub")]
    pub(crate) txid: TxId,
    /// The output position of each note that a preparation transaction mints for a later
    /// transaction of the migration to spend (its funding and intermediate outputs, not its
    /// change), in the order the preparation plan lists them. Empty for a transfer.
    #[getset(get = "pub")]
    pub(crate) minted_outputs: Vec<u32>,
}

impl BuiltTransaction {
    /// Assemble a built artifact from its stored parts. The caller is responsible for `txid`
    /// being the PCZT's own id, and for `minted_outputs` being the positions recorded when the
    /// transaction was built.
    pub fn from_parts(pczt: Vec<u8>, txid: TxId, minted_outputs: Vec<u32>) -> Self {
        Self {
            pczt,
            txid,
            minted_outputs,
        }
    }
}

/// The error returned by [`MigrationTransaction::from_parts`] when the built artifact disagrees
/// with the lifecycle state: a [`Planned`](MigrationTxState::Planned) transaction carrying a
/// [`BuiltTransaction`], or any other state without one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactStateMismatch {
    state: MigrationTxState,
}

impl ArtifactStateMismatch {
    /// The lifecycle state the artifact disagreed with.
    pub fn state(&self) -> MigrationTxState {
        self.state
    }
}

impl fmt::Display for ArtifactStateMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.state.is_built() {
            write!(
                f,
                "a migration transaction in state {:?} has no built PCZT",
                self.state
            )
        } else {
            f.write_str("a planned migration transaction carries a built PCZT")
        }
    }
}

/// The opaque token identifying the holder of the wallet-side locks on a migration transaction's
/// input notes.
///
/// This is the engine's mirror of `zcash_client_backend::wallet::LockOwner`, carried as its own
/// type because this pool-agnostic engine must not depend on `zcash_client_backend` (only
/// `wallet`-feature code does). The two are byte-identical and round-trip through
/// [`from_bytes`](Self::from_bytes) / [`as_bytes`](Self::as_bytes); a wallet adapter converts at
/// that boundary, and a store persists the bytes.
///
/// The token is not a secret: anything that can read the wallet database can read it. It exists so
/// that one flow cannot release, or accidentally reuse, another's reservation, and so that a
/// wallet can name the migration's own locks when it deliberately spends through them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MigrationLockOwner([u8; 32]);

impl MigrationLockOwner {
    /// Wrap raw token bytes, for a store reading a persisted lock owner back or a wallet adapter
    /// converting from its own lock-owner type.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw token bytes, for a store persisting the lock owner or a wallet adapter converting to
    /// its own lock-owner type.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for MigrationLockOwner {
    fn from(bytes: [u8; 32]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl From<MigrationLockOwner> for [u8; 32] {
    fn from(owner: MigrationLockOwner) -> Self {
        owner.0
    }
}

/// One transaction of a committed migration: its pre-signed PCZT plus the metadata the consuming
/// application needs to prove it against a fresh anchor, wait for its dependencies, broadcast it at
/// its scheduled height, and track its state.
#[derive(Clone, Debug, PartialEq, Eq, Getters, CopyGetters)]
pub struct MigrationTransaction {
    /// This transaction's stable id.
    #[getset(get_copy = "pub")]
    pub(crate) id: MigrationTransferId,
    /// What it does (a preparation transaction or a transfer).
    #[getset(get_copy = "pub")]
    pub(crate) kind: MigrationTxKind,
    /// The built artifact (the PCZT and the transaction id it describes), or `None` while the
    /// transaction is [`Planned`](MigrationTxState::Planned). Present exactly when
    /// [`state`](Self::state) is built ([`MigrationTxState::is_built`]).
    pub(crate) built: Option<BuiltTransaction>,
    /// The transactions that must be mined before this one may be broadcast (the preparation layer
    /// dependency graph; empty for an independent transaction).
    #[getset(get = "pub")]
    pub(crate) depends_on: Vec<MigrationTransferId>,
    /// The target height at which this transaction is scheduled: the first height at which it is
    /// to be mined, so it is broadcast once the chain tip is one below it (for a transfer; a
    /// preparation transaction waits for its dependencies to mine and a boundary to pass rather
    /// than a fixed height).
    #[getset(get_copy = "pub")]
    pub(crate) scheduled_height: TargetHeight,
    /// The height after which the transaction can no longer be mined (ZIP 203) and its part must
    /// be carried by an entirely new, freshly signed transaction: a transfer via
    /// [`rebuild_expired_transfer`] / [`rebuild_expired_transfer_unsigned`] (detection via
    /// [`MigrationState::expired_transactions`]); an expired preparation awaits its own
    /// remediation slice.
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "",
        doc = "[`rebuild_expired_transfer_unsigned`]: self",
        doc = "[`rebuild_expired_transfer`]: self"
    )]
    #[getset(get_copy = "pub")]
    pub(crate) expiry_height: BlockHeight,
    /// The boundary height whose tree state the transaction proves against. For a transfer this is
    /// always present, drawn at SCHEDULING time: `plan_migration` floors the schedule so a
    /// candidate boundary exists for every transfer. `None` only for a preparation transaction
    /// (which waits on its dependencies rather than anchoring to a drawn boundary).
    #[getset(get_copy = "pub")]
    pub(crate) anchor_boundary: Option<BlockHeight>,
    /// The standing determination that this transaction is UNSATISFIABLE — its inputs can never
    /// again all exist unspent on chain — as ONE value: the height of the chain state the
    /// observation rests on, paired with WHAT was observed. `None` while no such determination
    /// stands. Orthogonal to the lifecycle state (a `Proved` transfer keeps its proof and renders
    /// as "proved, inputs spent"), mirroring how expiry is orthogonal to lifecycle.
    ///
    /// The height is the one the observation RESTS ON rather than the one it was recorded at,
    /// which is what gives reorg truncation exact semantics: a rewind below it invalidates the
    /// observation itself. The kind rides along so a wallet can say what killed a transaction
    /// without re-consulting the oracle (whose answer would by then rest on a later chain state
    /// anyway): a direct observation records its cause's
    /// [`kind`](crate::satisfiability::UnsatisfiableCause::kind), a
    /// mark applied by the dependency closure records
    /// [`Inherited`](UnsatisfiableKind::Inherited). Holding them as one pair is what makes a
    /// stamp without a kind — or a kind without a stamp — unrepresentable.
    pub(crate) unsatisfiable: Option<(BlockHeight, UnsatisfiableKind)>,
    /// The standing BROADCAST-FAILURE REPORT: the chain tip the application observed from the
    /// node that REJECTED a broadcast of this transaction, or `None` while no rejection is
    /// outstanding. Recorded by [`MigrationState::report_broadcast_failure`] and discharged by
    /// the drive API once the wallet has scanned to that tip and could adjudicate the rejection.
    ///
    /// This is TESTIMONY, not evidence: another observer's report of chain state this wallet has
    /// not seen. It never produces an [`unsatisfiable`](Self::unsatisfiable) mark — marks rest on
    /// scanned state at or below an answer's `as_of_height`, which is what makes reorg truncation
    /// exact — and it carries no cause, because the engine verifies a rejection through channels
    /// it owns rather than trusting the node's stated reason. Its whole effect is to withhold the
    /// transaction from the broadcast queue and to hold the drive loop at
    /// [`Reevaluate`](crate::state::AdvanceStep::Reevaluate) until the wallet can answer.
    #[getset(get_copy = "pub")]
    pub(crate) broadcast_failure_at: Option<BlockHeight>,
    /// The nullifiers of this transaction's REAL spends — the deferred-witness actions; the
    /// padded dummy spends carry their own witnesses (ZIP 374) — extracted from the built PCZT
    /// when the migration is committed, BEFORE any proof. Proving replaces the stored bytes
    /// with the proven PCZT, whose real spends all carry installed witnesses and so are no
    /// longer identifiable there; from commit onward this cache is therefore the SOLE
    /// real-spend authority for the transaction's remaining life — consumers (the rebuild path,
    /// the unsatisfiability machinery) read it and never re-derive from the stored bytes. It
    /// also spares the feature-free state machine the `orchard`-gated `pczt` parsing.
    ///
    /// Raw `[u8; 32]` rather than `orchard::note::Nullifier`, for the same reason
    /// [`lock_owner`](Self::lock_owner) holds an opaque token: the typed nullifier lives behind
    /// this crate's optional `orchard` feature, while this state machine is `no_std` and
    /// feature-free and must round-trip a committed migration without it. The conversion to the
    /// typed form happens in the code that already depends on `orchard`, not here.
    #[getset(get = "pub")]
    pub(crate) spend_nullifiers: Vec<[u8; 32]>,
    /// The transaction's lifecycle state.
    #[getset(get_copy = "pub")]
    pub(crate) state: MigrationTxState,
    /// The opaque lock-owner token under which this transaction's input notes are locked, or
    /// `None` if it holds no lock. These are the raw bytes of a wallet's
    /// `zcash_client_backend::wallet::LockOwner` (its `LockOwner::as_bytes()` /
    /// `LockOwner::new()` round-trip) — carried here as an opaque `[u8; 32]` rather than the typed
    /// `LockOwner` because this `orchard`-gated engine module must not depend on
    /// `zcash_client_backend` (only `wallet`-feature code does); the conversion to/from `LockOwner`
    /// happens at that boundary, not here.
    ///
    /// Set when the transaction is PROVED: [`prove_transfer`] and [`prove_preparation`] ask the
    /// prover to lock the notes the transaction spends ([`MigrationProver::lock_spent_notes`]) and
    /// record the token it returns here, so a transaction holds a lock exactly while it is proved
    /// and awaiting broadcast. A transaction that is merely built and signed carries `None`, as
    /// does one proved by a prover that models no lock state.
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "",
        doc = "[`MigrationProver::lock_spent_notes`]: self",
        doc = "[`prove_preparation`]: self",
        doc = "[`prove_transfer`]: self"
    )]
    #[getset(get_copy = "pub")]
    pub(crate) lock_owner: Option<MigrationLockOwner>,
    /// The value this transaction returns to the Orchard pool as change, if any: a transfer's
    /// funding-note surplus over its crossing plus the fee in effect at its build height. `None`
    /// for a preparation transaction, whose Orchard outputs are all planned notes. A wallet MUST
    /// synchronize to recover that change before spending it, separated in time from the next
    /// migration broadcast (ZIP 318).
    #[getset(get_copy = "pub")]
    pub(crate) orchard_change: Option<Zatoshis>,
}

impl MigrationTransaction {
    /// Return this transaction to [`Planned`](MigrationTxState::Planned), discarding everything
    /// its build, signature and proof added, and yield the owner of the note locks it held. The
    /// plan's part (its dependencies, heights and anchor boundary) and any unsatisfiability mark
    /// are kept.
    ///
    /// This changes the state in memory only. The caller persists the migration, and releases the
    /// locks of the returned owner in the same database transaction.
    pub(crate) fn discard_build(&mut self) -> Option<MigrationLockOwner> {
        self.built = None;
        self.state = MigrationTxState::Planned;
        self.spend_nullifiers = Vec::new();
        self.orchard_change = None;
        self.broadcast_failure_at = None;
        self.lock_owner.take()
    }
}

impl MigrationTransaction {
    /// The standing unsatisfiability mark: the height of the chain state the observation rests on
    /// paired with what was observed, or `None` while this transaction is not determined
    /// unsatisfiable. [`unsatisfiable_at`](Self::unsatisfiable_at) and
    /// [`unsatisfiable_kind`](Self::unsatisfiable_kind) project its halves.
    pub fn unsatisfiable(&self) -> Option<(BlockHeight, UnsatisfiableKind)> {
        self.unsatisfiable
    }

    /// The height of the chain state a standing unsatisfiability observation rests on: the stamp
    /// half of [`unsatisfiable`](Self::unsatisfiable), and the height a truncation must reach
    /// below to clear the mark.
    pub fn unsatisfiable_at(&self) -> Option<BlockHeight> {
        self.unsatisfiable.map(|(at, _)| at)
    }

    /// WHY this transaction can never mine: the kind half of
    /// [`unsatisfiable`](Self::unsatisfiable), which a wallet renders without re-consulting the
    /// satisfiability oracle.
    pub fn unsatisfiable_kind(&self) -> Option<UnsatisfiableKind> {
        self.unsatisfiable.map(|(_, kind)| kind)
    }

    /// The built artifact, or `None` while the transaction is
    /// [`Planned`](MigrationTxState::Planned).
    pub fn built(&self) -> Option<&BuiltTransaction> {
        self.built.as_ref()
    }

    /// The serialized PCZT, or `None` while the transaction is
    /// [`Planned`](MigrationTxState::Planned).
    pub fn pczt(&self) -> Option<&[u8]> {
        self.built.as_ref().map(|b| b.pczt.as_slice())
    }

    /// The id of the transaction the PCZT describes, or `None` while the transaction is
    /// [`Planned`](MigrationTxState::Planned). Fixed once built; only
    /// [`rebuild_expired_transfer`] replaces it, because a rebuild is a different transaction.
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "",
        doc = "[`rebuild_expired_transfer`]: self"
    )]
    pub fn txid(&self) -> Option<TxId> {
        self.built.as_ref().map(|b| b.txid)
    }

    /// The positions of the notes this transaction mints for later transactions of the migration
    /// ([`BuiltTransaction::minted_outputs`]), empty while it is
    /// [`Planned`](MigrationTxState::Planned).
    pub fn minted_outputs(&self) -> &[u32] {
        self.built
            .as_ref()
            .map_or(&[], |built| built.minted_outputs.as_slice())
    }

    /// Reassemble a stored migration transaction from its persisted parts, exactly as a store read
    /// them back (the inverse of the accessors). A store that persists the unsatisfiability mark's
    /// halves in separate places must reject a row holding one without the other as corrupt on
    /// read, rather than reconstitute a pair here from half of one.
    ///
    /// `broadcast_failure_at` is independent of that mark in both directions: a rejected
    /// broadcast the wallet cannot yet explain carries no mark, and an adjudicated one carries a
    /// mark and no report.
    ///
    /// Returns [`ArtifactStateMismatch`] when `built` is present for a
    /// [`Planned`](MigrationTxState::Planned) state, or absent for any other state.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        id: MigrationTransferId,
        kind: MigrationTxKind,
        built: Option<BuiltTransaction>,
        depends_on: Vec<MigrationTransferId>,
        scheduled_height: TargetHeight,
        expiry_height: BlockHeight,
        anchor_boundary: Option<BlockHeight>,
        state: MigrationTxState,
        lock_owner: Option<MigrationLockOwner>,
        unsatisfiable: Option<(BlockHeight, UnsatisfiableKind)>,
        spend_nullifiers: Vec<[u8; 32]>,
        broadcast_failure_at: Option<BlockHeight>,
        orchard_change: Option<Zatoshis>,
    ) -> Result<Self, ArtifactStateMismatch> {
        if built.is_some() != state.is_built() {
            return Err(ArtifactStateMismatch { state });
        }
        Ok(Self {
            id,
            kind,
            built,
            depends_on,
            scheduled_height,
            expiry_height,
            anchor_boundary,
            state,
            lock_owner,
            unsatisfiable,
            spend_nullifiers,
            broadcast_failure_at,
            orchard_change,
        })
    }
}

/// The overall status of a migration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationStatus {
    /// Planned and previewed, not yet committed (nothing built or signed).
    Planning,
    /// Built, pre-signed, and persisted; ready for the application to prove and broadcast.
    Committed,
    /// Some transactions have been broadcast or mined.
    InProgress,
    /// Every crossing has been mined. Chain-derived — exactly as revocable as the chain it was
    /// derived from — unlike the policy determinations `Failed` and `Superseded`.
    Complete,
    /// The migration failed and needs attention.
    Failed,
    /// Superseded by a re-plan of the remaining balance: terminal, set by
    /// [`MigrationState::mark_superseded`] as the consumer's response to a migration whose
    /// remaining value must be carried by a new plan. Like `Failed`, a POLICY determination —
    /// never revisited by chain state.
    Superseded,
    /// Abandoned at the user's request: terminal, set by [`MigrationState::mark_cancelled`] as the
    /// consumer's response to a migration the user has chosen not to carry out. Like `Failed` and
    /// `Superseded`, a POLICY determination — never revisited by chain state, unlike the
    /// chain-derived `Complete`.
    ///
    /// Distinct from `Failed` on purpose: the two record different histories, and only this one
    /// says the wallet was working as intended. Collapsing them would leave nothing able to tell a
    /// deliberate abandonment from a migration that broke.
    Cancelled,
}

impl MigrationStatus {
    /// Every status, in lifecycle order. The enumeration a caller needs in order to talk about the
    /// status SET rather than one status: a store expressing terminality as a query
    /// (`WHERE status NOT IN (..)`) derives its list from here through [`is_terminal`], so the
    /// database's notion of terminal cannot drift from this crate's.
    ///
    /// [`is_terminal`]: Self::is_terminal
    pub const ALL: &'static [MigrationStatus] = &[
        MigrationStatus::Planning,
        MigrationStatus::Committed,
        MigrationStatus::InProgress,
        MigrationStatus::Complete,
        MigrationStatus::Failed,
        MigrationStatus::Superseded,
        MigrationStatus::Cancelled,
    ];

    /// Whether this status is TERMINAL: the migration has finished, one way or another, and a new
    /// migration may replace it. A non-terminal migration is still in progress.
    ///
    /// Written as an exhaustive match rather than a set lookup so that adding a status fails to
    /// compile until its terminality is decided here. That decision is load-bearing well beyond
    /// this function: it is what the commit guard admits a replacement on, and what a store
    /// excludes from anchor-checkpoint retention.
    pub fn is_terminal(self) -> bool {
        match self {
            MigrationStatus::Planning
            | MigrationStatus::Committed
            | MigrationStatus::InProgress => false,
            MigrationStatus::Complete
            | MigrationStatus::Failed
            | MigrationStatus::Superseded
            | MigrationStatus::Cancelled => true,
        }
    }

    /// The terminal statuses, for a caller that must name the whole set at once — a store
    /// restricting a query to migrations that are still live, for instance. Derived from
    /// [`is_terminal`](Self::is_terminal) over [`ALL`](Self::ALL) rather than listed again, so
    /// there is one place where terminality is decided.
    pub fn terminal() -> impl Iterator<Item = MigrationStatus> {
        Self::ALL.iter().copied().filter(|s| s.is_terminal())
    }

    /// The stable lowercase wire name of the status, as stored by a backend and parsed back with
    /// [`TryFrom<&str>`](Self): a `&'static str`, so a store can embed it in DDL or other
    /// `'static` text — which the [`AsRef<str>`](AsRef) impl cannot provide, its return lifetime
    /// being tied to `&self` by the trait's signature.
    pub const fn wire_name(self) -> &'static str {
        match self {
            MigrationStatus::Planning => "planning",
            MigrationStatus::Committed => "committed",
            MigrationStatus::InProgress => "in_progress",
            MigrationStatus::Complete => "complete",
            MigrationStatus::Failed => "failed",
            MigrationStatus::Superseded => "superseded",
            MigrationStatus::Cancelled => "cancelled",
        }
    }
}

impl AsRef<str> for MigrationStatus {
    /// The stable lowercase wire name of the status ([`wire_name`](MigrationStatus::wire_name)),
    /// for callers generic over `AsRef<str>`. Borrow-free: the delegate returns a `&'static str`,
    /// so encoding a status allocates nothing.
    fn as_ref(&self) -> &str {
        self.wire_name()
    }
}

/// The error returned when a string does not name a [`MigrationStatus`] (its [`TryFrom<&str>`] impl).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseMigrationStatusError;

impl fmt::Display for ParseMigrationStatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unrecognized migration status")
    }
}

impl TryFrom<&str> for MigrationStatus {
    type Error = ParseMigrationStatusError;

    /// Parses the lowercase wire name produced by [`AsRef<str>`](AsRef).
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Ok(match s {
            "planning" => MigrationStatus::Planning,
            "committed" => MigrationStatus::Committed,
            "in_progress" => MigrationStatus::InProgress,
            "complete" => MigrationStatus::Complete,
            "failed" => MigrationStatus::Failed,
            "superseded" => MigrationStatus::Superseded,
            "cancelled" => MigrationStatus::Cancelled,
            _ => return Err(ParseMigrationStatusError),
        })
    }
}

impl AsRef<str> for MigrationTxState {
    /// The stable lowercase wire name of the lifecycle state, as a store persists it (the queryable
    /// discriminant); the `Broadcast` txid and `Mined` height are stored alongside and reattached by
    /// [`from_stored`](Self::from_stored).
    fn as_ref(&self) -> &str {
        match self {
            MigrationTxState::Planned => "planned",
            MigrationTxState::AwaitingSignature => "awaiting_signature",
            MigrationTxState::Signed => "signed",
            MigrationTxState::Proved => "proved",
            MigrationTxState::Broadcast { .. } => "broadcast",
            MigrationTxState::Mined { .. } => "mined",
        }
    }
}

/// The error returned when a stored `(state, txid, mined_height)` triple does not reconstruct a
/// [`MigrationTxState`] (its [`from_stored`](MigrationTxState::from_stored) constructor): an
/// unrecognized discriminant, or a `broadcast`/`mined` row missing its txid/height payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseMigrationTxStateError;

impl fmt::Display for ParseMigrationTxStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unrecognized or incomplete migration transaction state")
    }
}

impl MigrationTxState {
    /// The transaction id of a [`Broadcast`](Self::Broadcast) or [`Mined`](Self::Mined) state (its
    /// stored payload), or `None` for any other state.
    pub fn broadcast_txid(&self) -> Option<[u8; 32]> {
        match self {
            MigrationTxState::Broadcast { txid } | MigrationTxState::Mined { txid, .. } => {
                Some(*txid.as_ref())
            }
            _ => None,
        }
    }

    /// The block height of a [`Mined`](Self::Mined) state (its stored payload), or `None` for any
    /// other state.
    pub fn mined_height(&self) -> Option<BlockHeight> {
        match self {
            MigrationTxState::Mined { height, .. } => Some(*height),
            _ => None,
        }
    }

    /// Reconstruct a state from a store: the lowercase discriminant produced by
    /// [`AsRef<str>`](AsRef), plus the `broadcast`/`mined` txid and `mined` height columns (each
    /// `None` for a state that does not carry it). Errors on an unrecognized discriminant, a
    /// `broadcast` discriminant missing its txid, or a `mined` discriminant missing either payload
    /// (a mined transaction is always broadcast under a txid first, so both are required together).
    pub fn from_stored(
        state: &str,
        txid: Option<[u8; 32]>,
        mined_height: Option<BlockHeight>,
    ) -> Result<Self, ParseMigrationTxStateError> {
        Ok(match state {
            "planned" => MigrationTxState::Planned,
            "awaiting_signature" => MigrationTxState::AwaitingSignature,
            "signed" => MigrationTxState::Signed,
            "proved" => MigrationTxState::Proved,
            "broadcast" => MigrationTxState::Broadcast {
                txid: TxId::from_bytes(txid.ok_or(ParseMigrationTxStateError)?),
            },
            "mined" => MigrationTxState::Mined {
                txid: TxId::from_bytes(txid.ok_or(ParseMigrationTxStateError)?),
                height: mined_height.ok_or(ParseMigrationTxStateError)?,
            },
            _ => return Err(ParseMigrationTxStateError),
        })
    }
}

/// The persisted state of a migration: the denomination plan (for the preview and residual accounting) and
/// every transaction, each as its pre-signed PCZT and metadata. A wallet resumes a migration entirely
/// from this state after being closed or restarted; this is what a [`MigrationBackend`] stores.
#[derive(Clone, Debug, PartialEq, Eq, Getters, CopyGetters)]
pub struct MigrationState {
    /// The overall status.
    #[getset(get_copy = "pub")]
    pub(crate) status: MigrationStatus,
    /// The denomination decomposition (the denominations and residual).
    #[getset(get = "pub")]
    pub(crate) denominations: DenominationPlan,
    /// The preparation plan (its layers and direct-funding notes), retained for auditability and
    /// for rebuilding expired PREPARATION transactions (a follow-on slice). A
    /// `Preparation { layer, index }` transaction's spends resolve against
    /// `preparation.layers()[layer][index]`.
    #[getset(get = "pub")]
    pub(crate) preparation: PreparationPlan,
    /// Every migration transaction, in dependency order.
    #[getset(get = "pub")]
    pub(crate) transactions: Vec<MigrationTransaction>,
    /// The anchor bucket grid this migration was COMMITTED under, recorded so a later change to the
    /// wallet's anchor retention interval is caught as a typed error rather than surfacing as an
    /// unexplained missing checkpoint.
    ///
    /// Every transfer's [`anchor_boundary`](MigrationTransaction::anchor_boundary) lies on this
    /// grid. If the wallet is subsequently reconfigured, it stops retaining these boundaries'
    /// checkpoints and they are pruned, at which point the committed transfers become unprovable —
    /// so [`prove_transfer`] and the rebuild path reject the mismatch up front.
    #[cfg_attr(not(feature = "orchard"), doc = "", doc = "[`prove_transfer`]: self")]
    #[getset(get_copy = "pub")]
    pub(crate) anchor_bucket_interval: crate::scheduling::AnchorBucketInterval,
    /// The replan threshold stamped when this migration was committed.
    #[getset(get_copy = "pub")]
    pub(crate) replan_threshold: ReplanThreshold,
}

impl MigrationState {
    /// Reassemble a persisted migration from its stored parts, exactly as a store read them back
    /// (the inverse of the accessors).
    pub fn from_parts(
        status: MigrationStatus,
        denominations: DenominationPlan,
        preparation: PreparationPlan,
        transactions: Vec<MigrationTransaction>,
        anchor_bucket_interval: crate::scheduling::AnchorBucketInterval,
        replan_threshold: ReplanThreshold,
    ) -> Self {
        Self {
            status,
            denominations,
            preparation,
            transactions,
            anchor_bucket_interval,
            replan_threshold,
        }
    }

    /// The transaction `id`, or `None` if this migration has none with that id.
    pub(crate) fn transaction(&self, id: MigrationTransferId) -> Option<&MigrationTransaction> {
        self.transactions.iter().find(|tx| tx.id == id)
    }

    /// The self-funding note values (in zatoshi), one per crossing: a `Transfer { crossing }`
    /// transaction SPENDS `funding_notes()[crossing]`, of which the fee buffer pays that
    /// transaction's own fee and the remainder crosses into the destination pool. Derived from the
    /// denomination plan (each crossing value plus the fee buffer), so a store persists only that
    /// plan.
    ///
    /// This is a SPEND-side value: it is neither what arrives in the destination pool nor the round
    /// denomination the user consented to. To report what a transfer moves, use
    /// [`crossing_values`](Self::crossing_values), or
    /// [`transfer_crossing_value`](Self::transfer_crossing_value) for a single transaction.
    pub fn funding_notes(&self) -> Vec<Zatoshis> {
        self.denominations.migration_outputs()
    }

    /// The values (in zatoshi) that cross into the destination pool, one per crossing and
    /// index-aligned with [`funding_notes`](Self::funding_notes): each is its funding note less the
    /// fee buffer that funds the transfer's own fee, and so is one of the round denominations the
    /// user was shown at proposal time.
    ///
    /// This is the value to display for a transfer, and the one the receiving wallet's own
    /// accounting will agree with once the transfer mines.
    pub fn crossing_values(&self) -> &[Zatoshis] {
        self.denominations.crossing_values()
    }

    /// The value transaction `tx` crosses into the destination pool, or `None` when `tx` is not a
    /// transfer (a preparation transaction crosses nothing).
    ///
    /// Equivalent to indexing [`crossing_values`](Self::crossing_values) by the transaction's
    /// [`transfer_crossing`](MigrationTxKind::transfer_crossing) — the accessor to reach for when
    /// marshaling one stored transaction into a user-facing amount, so consumers do not re-derive
    /// the funding-note-minus-buffer arithmetic and get it wrong by a fee.
    pub fn transfer_crossing_value(&self, tx: &MigrationTransaction) -> Option<Zatoshis> {
        tx.kind()
            .transfer_crossing()
            .and_then(|crossing| self.crossing_values().get(crossing).copied())
    }

    /// Replace transaction `id`'s stored PCZT with its proven bytes, record the lock owner its
    /// spent notes were reserved under, and move it to [`Proved`](MigrationTxState::Proved), so
    /// the artifact becomes the proven, ready-to-broadcast PCZT together with the token that
    /// releases its reservation.
    ///
    /// In the production flow this is reached only through [`ProvedTransaction::apply`], inside
    /// [`PoolMigrationWrite::store_proved_transaction`]: the proof travels from the prove step to
    /// the store as a value, and the state records it in the same act that persists it.
    ///
    /// `lock_owner` is `None` when the prover took no locks (see
    /// [`MigrationProver::lock_spent_notes`]). It is recorded in the same pass as the proven bytes
    /// so a store write persists the artifact and its lock token together: a caller that persists
    /// after proving can never end up with a proved transaction whose locks it can no longer name.
    ///
    /// Has no effect on a [`Planned`](MigrationTxState::Planned) transaction, which has no PCZT to
    /// replace.
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "",
        doc = "[`MigrationProver::lock_spent_notes`]: self"
    )]
    pub fn set_transaction_proved(
        &mut self,
        id: MigrationTransferId,
        proven_pczt: Vec<u8>,
        lock_owner: Option<MigrationLockOwner>,
    ) {
        if let Some(tx) = self.transactions.iter_mut().find(|t| t.id == id)
            && let Some(built) = tx.built.as_mut()
        {
            built.pczt = proven_pczt;
            tx.state = MigrationTxState::Proved;
            tx.lock_owner = lock_owner;
        }
    }

    /// Re-point transfer `id`'s drawn anchor boundary at `boundary`.
    ///
    /// The commit-time boundary is provisional for a dependency-funded transfer: it was drawn
    /// before the funding preparation mined, from an estimate of when it would. [`prove_transfer`]
    /// calls this when the preparation actually mined PAST that boundary — the funding note is not
    /// in the boundary's tree state, so no witness can ever be computed there — replacing it with a
    /// boundary re-drawn from the note's real creation height. Sound for a `Signed` transfer by
    /// construction: the PCZT's anchor and witnesses are deferred to proving (ZIP 374), so the
    /// stored artifact does not pin the boundary.
    #[cfg(feature = "orchard")]
    pub(crate) fn set_transfer_anchor_boundary(
        &mut self,
        id: MigrationTransferId,
        boundary: BlockHeight,
    ) {
        for tx in &mut self.transactions {
            if tx.id() == id {
                tx.anchor_boundary = Some(boundary);
                break;
            }
        }
    }
}

/// A planned migration, before anything is built, signed, or broadcast: the denomination split, the
/// preparation transactions that mint the funding notes, and the phase-2 transfer schedule. This is the
/// preview a wallet shows the user for consent (ZIP 318) to the pool-crossing amounts.
#[derive(Clone, Debug)]
pub struct MigrationPlan {
    denominations: DenominationPlan,
    preparation: PreparationPlan,
    prep_schedule: Vec<Vec<TargetHeight>>,
    schedule: Vec<Schedule>,
}

/// A note a plan's preparation phase mints (or a wallet note it funds a crossing with directly),
/// as [`assign_notes`] tracks it while working out which transaction spends which note: what the
/// note is worth, which transaction mints it (`None` for a wallet note that needs no preparation),
/// which of that transaction's minted notes it is (counting its non-change outputs in plan order,
/// the order of [`MigrationTransaction::minted_outputs`]), and whether a later transaction has
/// already claimed it.
///
/// The commit holds the same sequence with the note PLAINTEXTS it recovers from the built bundles
/// ([`MintedNote`]), grown in the same order, and spends by [`MintedOrdinal`] into it — so the note
/// a transaction spends is the note the plan assigned it, not one the commit found again.
#[cfg_attr(not(feature = "orchard"), doc = "", doc = "[`MintedNote`]: self")]
struct PlannedNote {
    value: Zatoshis,
    producer: Option<MigrationTransferId>,
    #[cfg_attr(not(feature = "orchard"), allow(dead_code))]
    output: usize,
    claimed: bool,
}

/// Which note every transaction of a migration spends, decided by one walk over its preparation
/// plan and its funding notes: the minted sequence itself, and the [`MintedOrdinal`]s each
/// transaction claims in it. A function of what a [`MigrationState`] persists, so a transaction
/// left [`Planned`](MigrationTxState::Planned) at commit is built later against the same
/// assignment the commit used.
///
/// Transaction ids follow the plan's order: the preparation transactions layer by layer, then one
/// transfer per funding note.
pub(crate) struct NoteAssignment {
    minted: Vec<PlannedNote>,
    prep_feeders: Vec<Vec<Option<MintedOrdinal>>>,
    transfer_funding: Vec<Option<MintedOrdinal>>,
}

impl NoteAssignment {
    /// The transactions that mint the notes the transaction `id` of kind `kind` spends. Empty for
    /// one that spends only wallet notes, even if it waits on an earlier preparation layer.
    pub(crate) fn producers(
        &self,
        id: MigrationTransferId,
        kind: MigrationTxKind,
    ) -> Vec<MigrationTransferId> {
        let spent: &[Option<MintedOrdinal>] = match kind {
            // A preparation transaction's id is its index into the feeder lists.
            MigrationTxKind::Preparation { .. } => usize::try_from(u32::from(id))
                .ok()
                .and_then(|row| self.prep_feeders.get(row))
                .map_or(&[], Vec::as_slice),
            MigrationTxKind::Transfer { crossing } => self
                .transfer_funding
                .get(crossing)
                .map_or(&[], core::slice::from_ref),
        };
        spent
            .iter()
            .flatten()
            .filter_map(|ordinal| self.minted.get(ordinal.0)?.producer)
            .collect()
    }
}

/// The note assignment of a migration whose preparation phase is `preparation` and whose crossings
/// spend `funding_notes`; see [`NoteAssignment`].
pub(crate) fn assign_notes(
    preparation: &PreparationPlan,
    funding_notes: &[Zatoshis],
) -> NoteAssignment {
    // The notes the preparation phase mints, in the order the commit pushes them, so an ordinal
    // into this sequence names the same note in the commit's own sequence.
    let mut minted: Vec<PlannedNote> = Vec::new();
    // Where each minted note came from, so a `Prior` input is resolved by the coordinate it NAMES
    // rather than by a second search for something of the right value.
    let mut minted_at: BTreeMap<MintedAt, MintedOrdinal> = BTreeMap::new();
    let mut prep_feeders: Vec<Vec<Option<MintedOrdinal>>> = Vec::new();
    let mut next = 0u32;
    for (layer, layer_txs) in preparation.layers().iter().enumerate() {
        for (index, prep_tx) in layer_txs.iter().enumerate() {
            let id = MigrationTransferId::new(next);
            next += 1;

            // Claim this transaction's feeder notes before recording its own outputs, exactly as
            // the commit resolves a transaction's spends before growing its pool with what that
            // transaction produces. (That order is also why a `Prior` naming this transaction's
            // own output, or a later one, resolves to nothing.) A claim that resolves to nothing
            // is RECORDED as the absence it is: the commit refuses such a plan (see
            // `PlannedRun`), rather than either side quietly spending some other note.
            let feeders = prep_tx
                .inputs()
                .iter()
                .filter_map(|input| match input {
                    PrepInput::Prior {
                        layer,
                        transaction,
                        output,
                        ..
                    } => Some(claim_planned_note_at(
                        &mut minted,
                        &minted_at,
                        (*layer, *transaction, *output),
                    )),
                    PrepInput::Wallet { .. } => None,
                })
                .collect();
            prep_feeders.push(feeders);

            let mut produced = 0;
            for (output_index, output) in prep_tx.outputs().iter().enumerate() {
                match output {
                    PrepOutput::Funding(value) | PrepOutput::Intermediate(value) => {
                        minted_at.insert((layer, index, output_index), MintedOrdinal(minted.len()));
                        minted.push(PlannedNote {
                            value: *value,
                            producer: Some(id),
                            output: produced,
                            claimed: false,
                        });
                        produced += 1;
                    }
                    // Change stays in the source pool: it funds no later transaction, so it gets
                    // no coordinate, and a `Prior` that names one is refused rather than silently
                    // served some other note.
                    PrepOutput::Change(_) => {}
                }
            }
        }
    }

    // A direct-funding wallet note already exists on chain, so the crossing it funds waits on no
    // producer. Appended after the minted notes, as the commit appends them.
    for &(_wallet_index, value) in preparation.direct_funding_notes() {
        minted.push(PlannedNote {
            value,
            producer: None,
            output: 0,
            claimed: false,
        });
    }

    let transfer_funding = funding_notes
        .iter()
        .map(|value| claim_planned_note(&mut minted, *value))
        .collect();

    NoteAssignment {
        minted,
        prep_feeders,
        transfer_funding,
    }
}

/// A note the preparation phase mints, addressed by its POSITION in the sequence of them.
///
/// The sequence is grown once per plan, in a fixed order — each preparation transaction's
/// non-change outputs as the plan declares them, layer by layer, then the directly-funded wallet
/// notes — and [`MigrationPlan::planned_run`] is the only thing that assigns positions in it. The
/// commit grows the same sequence with the real notes and INDEXES it, so an ordinal means the same
/// note on both sides by construction rather than by two searches agreeing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MintedOrdinal(usize);

/// Where a minted note came from: the `(layer, transaction, output)` coordinate of the plan output
/// that mints it, as [`PrepInput::Prior`] names it.
///
/// Only non-change outputs get one, because only those enter the minted sequence — which is what
/// makes a `Prior` naming a [`Change`](PrepOutput::Change) output a plan defect this can report
/// rather than a value match that quietly succeeds against some other note.
type MintedAt = (usize, usize, usize);

/// Claim the minted note the plan output at `coordinate` produces, yielding its position.
///
/// This is the FEEDER claim, and it is a lookup, not a search: [`PrepInput::Prior`] already names
/// the output it spends, so there is exactly one right answer and no rule for this walk to invent.
/// (An earlier version matched by value, which is a second answer to a question the plan had
/// already answered — two answers that agree only for the plans the crate's own planner happens to
/// produce.)
///
/// `None` when the coordinate names no minted note: it is out of range, it names a change output,
/// or it points at a transaction not yet built (its own, or a later one). Each is a malformed plan,
/// which [`commit_preparation`] refuses as [`CommitError::InconsistentPlan`].
#[cfg_attr(
    not(feature = "orchard"),
    doc = "",
    doc = "[`CommitError::InconsistentPlan`]: self",
    doc = "[`commit_preparation`]: self"
)]
fn claim_planned_note_at(
    minted: &mut [PlannedNote],
    minted_at: &BTreeMap<MintedAt, MintedOrdinal>,
    coordinate: MintedAt,
) -> Option<MintedOrdinal> {
    let ordinal = *minted_at.get(&coordinate)?;
    let note = minted.get_mut(ordinal.0)?;
    // A coordinate claimed twice is a plan that spends one note twice. The second claim resolves
    // to nothing, exactly as a coordinate naming no note does, so both are refused in the same
    // place — before the build starts — rather than one of them surfacing mid-commit.
    if note.claimed {
        return None;
    }
    note.claimed = true;
    Some(ordinal)
}

/// Claim the first unclaimed note of exactly `value` from `minted`, yielding its position. `None`
/// when no such note remains: the plan asks for a funding note it does not mint, and
/// [`commit_preparation`] refuses it as [`CommitError::InconsistentPlan`].
///
/// First-fit on value is used for the TRANSFER funding notes and nothing else, because that is the
/// one assignment the plan carries no coordinate for: a crossing names the value it needs, not the
/// output that mints it. It is decided here, once, and indexed downstream.
#[cfg_attr(
    not(feature = "orchard"),
    doc = "",
    doc = "[`CommitError::InconsistentPlan`]: self",
    doc = "[`commit_preparation`]: self"
)]
fn claim_planned_note(minted: &mut [PlannedNote], value: Zatoshis) -> Option<MintedOrdinal> {
    let ordinal = minted
        .iter()
        .position(|note| !note.claimed && note.value == value)?;
    minted[ordinal].claimed = true;
    Some(MintedOrdinal(ordinal))
}

/// A plan's transactions together with the note assignment that makes them buildable: the public
/// preview rows, and for each transaction the [`MintedOrdinal`]s it spends.
///
/// The two travel together because they are decided together, in one walk over the plan
/// ([`MigrationPlan::planned_run`]). [`MigrationPlan::planned_transactions`] publishes the rows;
/// [`commit_preparation`] takes both, which is what keeps "which transaction waits on which" and
/// "which note each spends" from being two independent answers.
#[cfg_attr(
    not(feature = "orchard"),
    doc = "",
    doc = "[`commit_preparation`]: self"
)]
struct PlannedRun {
    rows: Vec<PlannedTx>,
    /// Per preparation transaction, in row order: the note each of its
    /// [`Prior`](PrepInput::Prior) inputs claims, in input order.
    ///
    /// Read by the build, which is Orchard-only; the assignment is still MADE without the feature,
    /// because it is what the rows' dependencies are derived from.
    #[cfg_attr(not(feature = "orchard"), allow(dead_code))]
    prep_feeders: Vec<Vec<Option<MintedOrdinal>>>,
    /// Per crossing, in crossing order: the funding note it claims.
    #[cfg_attr(not(feature = "orchard"), allow(dead_code))]
    transfer_funding: Vec<Option<MintedOrdinal>>,
}

/// A [`PlannedRun`] whose every claim resolved: each spend names a note the plan mints.
///
/// The `Option`s are gone, which is the point — inside the build there is no "the plan named no
/// note for this" case to handle transaction by transaction, because a plan with one never reaches
/// it. [`PlannedRun::into_buildable`] is where that is established, before anything is built.
#[cfg(feature = "orchard")]
struct BuildableRun {
    rows: Vec<PlannedTx>,
    prep_feeders: Vec<Vec<MintedOrdinal>>,
    transfer_funding: Vec<MintedOrdinal>,
}

#[cfg(feature = "orchard")]
impl PlannedRun {
    /// Check that the plan names a note for every spend its transactions make, yielding the form
    /// the commit builds from.
    ///
    /// Unreachable for a plan [`plan_migration`] produced: its preparation phase mints exactly the
    /// funding notes the denomination split asks for, and each layer's feeders come from the layer
    /// before it. A plan that nonetheless asks a transaction to spend a note it does not mint is
    /// refused HERE — before the first transaction is built, rather than partway through a commit
    /// that has already signed some of them.
    fn into_buildable<E>(self) -> Result<BuildableRun, CommitError<E>> {
        let prep_feeders = self
            .prep_feeders
            .into_iter()
            .enumerate()
            .map(|(index, feeders)| {
                feeders
                    .into_iter()
                    .map(|claim| {
                        claim.ok_or_else(|| {
                            CommitError::InconsistentPlan(format!(
                                "preparation transaction {index} spends a note the plan does not \
                                 mint, or that an earlier transaction has already spent"
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let transfer_funding = self
            .transfer_funding
            .into_iter()
            .enumerate()
            .map(|(crossing, claim)| {
                claim.ok_or_else(|| {
                    CommitError::InconsistentPlan(format!(
                        "no minted funding note for crossing {crossing}"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(BuildableRun {
            rows: self.rows,
            prep_feeders,
            transfer_funding,
        })
    }
}

impl MigrationPlan {
    /// The denomination decomposition (the denominations and residual). It already reflects
    /// reconciliation against the preparation fees: when the fees did not fit the balance, the
    /// smallest denominations were dropped (left in the source pool) during the decomposition.
    pub fn denominations(&self) -> &DenominationPlan {
        &self.denominations
    }

    /// The funding-note values this migration will mint, one per phase-2 crossing. Derived from the
    /// denomination plan (each crossing value plus the fee buffer).
    ///
    /// A SPEND-side value, as on [`MigrationState::funding_notes`]: to display what a transfer
    /// moves, use [`crossing_values`](Self::crossing_values).
    pub fn funding_notes(&self) -> Vec<Zatoshis> {
        self.denominations.migration_outputs()
    }

    /// The values that cross into the destination pool, one per phase-2 crossing, index-aligned
    /// with both [`funding_notes`](Self::funding_notes) and [`schedule`](Self::schedule): each is
    /// its funding note less the fee buffer, and so is one of the round denominations to show the
    /// user for consent.
    pub fn crossing_values(&self) -> &[Zatoshis] {
        self.denominations.crossing_values()
    }

    /// The preparation transactions (in dependency layers) that mint the funding notes.
    pub fn preparation(&self) -> &PreparationPlan {
        &self.preparation
    }

    /// The preparation broadcast schedule, one height per preparation transaction, in the same
    /// `[layer][index]` shape as [`preparation`](Self::preparation)'s layers: exponential
    /// inter-arrival delays with the tighter preparation spacing (see
    /// [`SchedulingParams::preparation_delay`](scheduling::SchedulingParams::preparation_delay)),
    /// each layer based past
    /// the previous layer's last height plus a mining margin, so the transactions are temporally
    /// decoupled from one another while the layers stay serialized.
    pub fn prep_schedule(&self) -> &[Vec<TargetHeight>] {
        &self.prep_schedule
    }

    /// The phase-2 transfer schedule, one entry per funding note (its scheduled height and
    /// expiry), in SHUFFLED broadcast order (ZIP 318): the heights are deliberately not monotone
    /// in crossing index, so the on-chain temporal sequence of denominations is independent of
    /// the balance.
    pub fn schedule(&self) -> &[Schedule] {
        &self.schedule
    }

    /// Every transaction this plan will build, enumerated BEFORE building in the exact order the
    /// commit assigns [`MigrationTransferId`]s (each preparation layer in order, then each transfer by
    /// crossing), so a [`PlannedTx`]'s id equals the id the built transaction will carry.
    ///
    /// Each row carries everything the commit will stamp on the built transaction beyond its
    /// PCZT: its [`action_weight`](crate::signing_rounds::action_weight), the ids it
    /// [`depends_on`](PlannedTx::depends_on), and its
    /// [`scheduled_height`](PlannedTx::scheduled_height). Those last two are what make the run's
    /// EXECUTION SHAPE — which transactions wait on which, and when each is due — previewable from
    /// a plan the user has not consented to yet, through the same two accessors the committed
    /// [`MigrationTransaction`] answers with, so a consumer needs one rendering of a migration
    /// rather than one for the proposal and another for the stored run.
    ///
    /// This is where those three facts are DECIDED, for the preview and for the run alike:
    /// [`commit_preparation`] builds from these rows rather than working the ids, dependencies and
    /// heights out again as it goes, so a previewed run and the committed run cannot describe
    /// different things. It is a pure function of the plan, recomputed on demand, so planning
    /// stays unchanged and no preview can perturb what a later commit builds.
    ///
    /// The dependency rules:
    ///
    /// - A preparation transaction in layer 0 waits on nothing; one in a later layer waits on
    ///   EVERY id of the layer before it, not merely the transactions minting the notes it spends
    ///   (a layer is serialized against the one before it as a whole).
    /// - A transfer waits on the one preparation transaction that mints ITS funding note, so a
    ///   crossing releases as soon as its own note is on chain. Which note that is, is settled
    ///   here — by walking the minted notes in build order and claiming the first unclaimed one of
    ///   the required value — and the commit is HANDED that choice as a position in the sequence
    ///   rather than repeating the search, so the note it spends is necessarily the one this
    ///   dependency was read off. A crossing funded by a wallet note the plan spends directly
    ///   ([`PreparationPlan::direct_funding_notes`]) waits on nothing.
    ///
    /// [`PreparationPlan::direct_funding_notes`]: crate::preparation::PreparationPlan::direct_funding_notes
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "",
        doc = "[`commit_preparation`]: self"
    )]
    pub fn planned_transactions(&self) -> Vec<PlannedTx> {
        self.planned_run().rows
    }

    /// The preview rows AND the note assignment behind them: which minted note each transaction
    /// spends, as a [`MintedOrdinal`] into the sequence the preparation phase mints.
    ///
    /// One walk decides both, which is the point. The rows say what waits on what; the ordinals
    /// say which note each transaction spends — and the second is what the first is DERIVED from,
    /// since a crossing waits on whichever transaction mints the note it claims. A commit that
    /// took the rows but re-searched for the notes could spend a different note than the row's
    /// dependency names; it takes both, and indexes.
    fn planned_run(&self) -> PlannedRun {
        let assignment = assign_notes(&self.preparation, &self.funding_notes());
        let mut rows = Vec::with_capacity(self.total_transactions());
        let mut next = 0u32;
        let mut previous_layer: Vec<MigrationTransferId> = Vec::new();
        for (layer, layer_txs) in self.preparation.layers().iter().enumerate() {
            let mut this_layer: Vec<MigrationTransferId> = Vec::with_capacity(layer_txs.len());
            for index in 0..layer_txs.len() {
                let id = MigrationTransferId::new(next);
                next += 1;
                this_layer.push(id);
                rows.push(PlannedTx::new(
                    id,
                    MigrationTxKind::Preparation { layer, index },
                    if layer == 0 {
                        Vec::new()
                    } else {
                        previous_layer.clone()
                    },
                    self.prep_scheduled_height(layer, index),
                ));
            }
            previous_layer = this_layer;
        }

        for (crossing, claim) in assignment.transfer_funding.iter().enumerate() {
            let id = MigrationTransferId::new(next);
            next += 1;
            // The crossing waits on whatever mints the note it claimed — nothing, for a wallet
            // note the plan spends directly. A crossing that claimed NO note waits on nothing
            // either, but only because such a plan cannot be committed at all; the commit refuses
            // it before building rather than treating it as independent.
            let producer = claim.and_then(|ordinal| assignment.minted[ordinal.0].producer);
            rows.push(PlannedTx::new(
                id,
                MigrationTxKind::Transfer { crossing },
                producer.into_iter().collect(),
                self.schedule.get(crossing).map(Schedule::scheduled_height),
            ));
        }

        PlannedRun {
            rows,
            prep_feeders: assignment.prep_feeders,
            transfer_funding: assignment.transfer_funding,
        }
    }

    /// The drawn scheduled height of the preparation transaction at `[layer][index]`: the height
    /// the commit stamps on it, and whose canonical expiry window its pre-signature commits to.
    ///
    /// The schedule is index-aligned with the preparation layers by construction —
    /// [`plan_migration`] draws exactly one height per transaction of each layer, and a
    /// [`MigrationPlan`] cannot be built any other way — so this misses only for a plan
    /// [`commit_preparation`] would itself reject as [`CommitError::InconsistentPlan`]. Such a
    /// transaction still gets a row, with no height, rather than being dropped: every id after it,
    /// and every dependency naming one, is defined by its POSITION in the list.
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "",
        doc = "[`CommitError::InconsistentPlan`]: self",
        doc = "[`commit_preparation`]: self"
    )]
    fn prep_scheduled_height(&self, layer: usize, index: usize) -> Option<TargetHeight> {
        self.prep_schedule
            .get(layer)
            .and_then(|heights| heights.get(index))
            .copied()
    }

    /// The total number of transactions this plan builds and signs: its preparation transactions
    /// plus one pool-crossing transfer per funding note.
    pub fn total_transactions(&self) -> usize {
        self.preparation_tx_count() + self.transfer_tx_count()
    }

    /// The number of preparation transactions across all layers.
    pub fn preparation_tx_count(&self) -> usize {
        self.preparation.transaction_count()
    }

    /// The number of pool-crossing transfers (one per funding note).
    pub fn transfer_tx_count(&self) -> usize {
        self.denominations.migration_outputs().len()
    }

    /// The number of sequential preparation layers (the phase's wall-clock depth).
    pub fn preparation_layer_count(&self) -> usize {
        self.preparation.layer_count()
    }

    /// This plan's [`RunShape`]: the transaction counts every signer-facing quantity is derived
    /// from, so a caller can ask a plan the same questions it asks an estimate.
    pub fn shape(&self) -> RunShape {
        RunShape::new(self.preparation_tx_count(), self.transfer_tx_count())
    }

    /// The total Orchard-family actions across every transaction this plan builds.
    pub fn total_actions(&self) -> u32 {
        self.shape().total_actions()
    }

    /// The total value that migrates to the destination pool (the sum of the crossing values).
    pub fn value_migrated(&self) -> Zatoshis {
        self.denominations.total_migratable()
    }

    /// The source-pool value left untouched by this plan (change plus dust below a self-funding
    /// note); zero when the balance decomposed exactly.
    pub fn residual(&self) -> Zatoshis {
        self.denominations.change().unwrap_or(Zatoshis::ZERO)
    }

    /// Group this plan's transactions into signing ROUNDS for a signer bounded by `budget` total
    /// Orchard actions per interaction, using the optimal [`MinRounds`] packing (fewest signer
    /// interactions). The `budget` is the caller's per-round capacity (for example
    /// [`SigningRoundBudget::KEYSTONE`]); it is a QUERY parameter, so a plan can be evaluated for any
    /// signer without re-planning. See [`signing_rounds_with`](Self::signing_rounds_with) to choose
    /// a different [`SigningRoundStrategy`].
    pub fn signing_rounds(&self, budget: SigningRoundBudget) -> Vec<PlannedSigningRound> {
        self.signing_rounds_with(&MinRounds, budget)
    }

    /// Like [`signing_rounds`](Self::signing_rounds) but with an explicit packing `strategy` (the
    /// named solution of the round-packing problem).
    pub fn signing_rounds_with<S: SigningRoundStrategy>(
        &self,
        strategy: &S,
        budget: SigningRoundBudget,
    ) -> Vec<PlannedSigningRound> {
        strategy.pack(&self.planned_transactions(), budget)
    }

    /// The number of signing rounds this plan needs for a signer bounded by `budget` (the optimal
    /// [`MinRounds`] count), without materializing the packing.
    pub fn signing_round_count(&self, budget: SigningRoundBudget) -> usize {
        self.shape().signing_rounds(budget)
    }

    /// The smallest per-round budget that signs this whole plan in ONE round: the plan's total
    /// actions (never below [`SigningRoundBudget::minimum_feasible`]). For the signer-selection UX
    /// ("a signer supporting at least this many actions per round signs this in one interaction").
    pub fn min_budget_for_single_round(&self) -> NonZeroU32 {
        min_budget_for_rounds(
            self.preparation_tx_count(),
            self.transfer_tx_count(),
            NonZeroUsize::MIN,
        )
    }
}

/// Why a migration could not be planned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MigrationError<E> {
    /// The wallet backend failed (a store or chain-access error).
    Backend(E),
    /// The spendable notes cannot fund the planned migration (see [`PrepError`]).
    Preparation(PrepError),
    /// The account has no migratable balance.
    NothingToMigrate,
    /// The balance quantizes to at least one canonical part, but the wallet's current notes cannot
    /// fund ANY part of that split, so this run defers the whole balance. Reconciliation only ever
    /// drops parts of the canonical split (never substitutes smaller denominations — see
    /// [`DenominationStrategy::plan`](crate::denomination::DenominationStrategy::plan)), so a
    /// wallet whose notes cannot mint even the split's first part has no migratable decomposition
    /// until its spendable balance changes. The reachable shape is a wallet so fragmented that
    /// consolidating enough of it to mint even the split's largest part costs more in preparation
    /// fees than the balance can cover. Unlike
    /// [`NothingToMigrate`](Self::NothingToMigrate), this is NOT completion: value above the
    /// residual threshold remains, and an application should report it as deferred (until the
    /// spendable balance changes) rather than migrated.
    UnfundableSplit,
    /// The backend's note values do not form a valid balance (their sum exceeds the maximum money
    /// supply).
    InvalidBalance(BalanceError),
    /// Computing the canonical ZIP-317 fees from the canonical transaction shapes failed.
    Fee(zip317::FeeError),
    /// NU6.3 is not active on this network, so there is no destination pool to migrate into (and
    /// no anchor bucket above its activation to schedule against).
    Nu63NotActive,
}

impl<E: fmt::Display> fmt::Display for MigrationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MigrationError::Backend(e) => write!(f, "wallet backend error: {e}"),
            MigrationError::Preparation(e) => write!(f, "cannot prepare the migration: {e}"),
            MigrationError::NothingToMigrate => f.write_str("no migratable balance"),
            MigrationError::UnfundableSplit => f.write_str(
                "the wallet's notes cannot fund any part of the balance's canonical split",
            ),
            MigrationError::InvalidBalance(e) => write!(f, "invalid balance: {e}"),
            MigrationError::Fee(e) => write!(f, "fee computation failed: {e}"),
            MigrationError::Nu63NotActive => f.write_str("NU6.3 is not active on this network"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for MigrationError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            MigrationError::Backend(e) => Some(e),
            MigrationError::Preparation(e) => Some(e),
            MigrationError::NothingToMigrate => None,
            MigrationError::UnfundableSplit => None,
            // `BalanceError` (and `FeeError`, which wraps it) implements `Error` only with
            // `zcash_protocol/std`; the Display text above carries their messages instead.
            MigrationError::InvalidBalance(_) => None,
            MigrationError::Fee(_) => None,
            MigrationError::Nu63NotActive => None,
        }
    }
}

/// The fee of the canonical transfer of the crossing `C`, of shape [`Crossing::TRANSFER_SHAPE`],
/// under the standard ZIP 317 rule for a transaction expected to be mined at `target_height`.
pub(crate) fn canonical_transfer_fee<C, P>(
    params: &P,
    target_height: TargetHeight,
) -> Result<Zatoshis, zip317::FeeError>
where
    C: Crossing,
    P: zcash_protocol::consensus::Parameters,
{
    C::TRANSFER_SHAPE.zip317_fee(params, BlockHeight::from(target_height))
}

/// Fails to compile unless the crossing `C` has the signer weights of [`crate::signing_rounds`],
/// which size every run whatever its crossing, and no action that those weights do not count.
const fn assert_signer_weights<C>()
where
    C: Preparable,
{
    assert!(C::PREPARATION_SHAPE.orchard_family_actions() == PREPARATION_ACTIONS as u64);
    assert!(C::PREPARATION_SHAPE.logical_actions() == PREPARATION_ACTIONS as u64);
    assert!(C::TRANSFER_SHAPE.orchard_family_actions() == TRANSFER_ACTIONS as u64);
    assert!(C::TRANSFER_SHAPE.logical_actions() == TRANSFER_ACTIONS as u64);
}

/// The two canonical ZIP-317 fees of a migration along the crossing `C`: the fee of one preparation
/// transaction, of shape [`Preparable::PREPARATION_SHAPE`], and the transfer-fee buffer each
/// prepared note carries ([`canonical_transfer_fee`]).
fn canonical_fees<C, P>(
    params: &P,
    target_height: TargetHeight,
) -> Result<(Zatoshis, Zatoshis), zip317::FeeError>
where
    C: Preparable,
    P: zcash_protocol::consensus::Parameters,
{
    const { assert_signer_weights::<C>() };
    let prep_tx_fee = C::PREPARATION_SHAPE.zip317_fee(params, BlockHeight::from(target_height))?;
    let transfer_fee_buffer = canonical_transfer_fee::<C, P>(params, target_height)?;
    Ok((prep_tx_fee, transfer_fee_buffer))
}

/// Plan a migration for the account the `backend` represents: decompose its spendable balance into
/// canonical denominations, plan the preparation transactions that mint the self-funding notes, and
/// schedule the phase-2 transfers. The canonical ZIP-317 fees are computed here, once, from the two
/// canonical transaction shapes of the backend's crossing ([`Preparable::PREPARATION_SHAPE`] and
/// [`Crossing::TRANSFER_SHAPE`]) at the height after the chain tip, and reused throughout planning;
/// the fee rule is fixed (ZIP 318 requires the canonical fee, since a nonstandard fee would
/// partition the anonymity set), so it is not a parameter. The decomposition reserves the TRUE
/// preparation cost at each step, consulting the preparation planner as it grows the split. `rng`
/// must be a cryptographically secure RNG (the schedule's shuffle, delays, and the denomination
/// plan's optional randomization draw from it).
///
/// This is pure orchestration of the denomination, preparation, and scheduling planners: no cryptography,
/// and nothing is built, signed, or persisted. The result is the [`MigrationPlan`] preview to present
/// for user consent before committing the migration.
pub fn plan_migration<P, B, R>(
    params: &P,
    backend: &B,
    rng: &mut R,
) -> Result<MigrationPlan, MigrationError<B::Error>>
where
    P: zcash_protocol::consensus::Parameters,
    B: MigrationBackend,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    plan_migration_with(
        &crate::preparation::default_portfolio(),
        MIGRATION_MAX_PREPARED_NOTES_PER_RUN,
        params,
        backend,
        rng,
    )
}

/// As [`plan_migration`], planning the preparation transactions against a chosen set of strategies
/// rather than the ones the crate ships, and preparing at most `max_notes` notes in this run rather
/// than the crate's [`MIGRATION_MAX_PREPARED_NOTES_PER_RUN`] default.
///
/// The portfolio choice reaches the whole plan, not only its preparation transactions: the
/// denomination decomposition asks the preparation planner what it can mint at every step, so a
/// portfolio that can build fewer transaction shapes yields different crossings as well as
/// different preparations.
///
/// `max_notes` is the only denomination knob: the `{1, 2, 5} * 10^k` set and its
/// [`DENOM_CAP`](crate::denomination::DENOM_CAP) /
/// [`MAX_RESIDUAL_VALUE`](crate::denomination::MAX_RESIDUAL_VALUE) bounds are normative ZIP 318
/// values and are not settable. Whichever knobs are passed here must also be passed to
/// [`estimate_migration_runs_with`], or the preview will not describe the runs that get planned.
pub fn plan_migration_with<Pf, P, B, R>(
    portfolio: &Pf,
    max_notes: NonZeroUsize,
    params: &P,
    backend: &B,
    rng: &mut R,
) -> Result<MigrationPlan, MigrationError<B::Error>>
where
    Pf: crate::preparation::Portfolio,
    P: zcash_protocol::consensus::Parameters,
    B: MigrationBackend,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    plan_migration_sized_with(portfolio, RunSizing::Notes(max_notes), params, backend, rng)
}

/// As [`plan_migration`], sizing the run to what an external signer of `capacity` will sign rather
/// than to a fixed note count: the run is capped at the largest number of notes that keeps it within
/// the signer's rounds, so one run is one signing session.
///
/// This is the sizing to use with a capacity-limited hardware signer (for example
/// [`RunSigningCapacity::KEYSTONE`]). A note cap cannot express that bound: a run's actions are
/// `16 * preparations + 3 * transfers`, and the preparation count depends on how fragmented the
/// wallet is, so the same cap yields a one-round run for one wallet and a four-round run for
/// another. What remains un-migrated is migrated by the next run, exactly as when a run is bounded
/// by a note cap.
///
/// The resulting plan takes more than [`RunSigningCapacity::max_rounds`] rounds only when a
/// one-note run already exceeds the budget, which no smaller run can fix; check
/// [`MigrationPlan::signing_round_count`] if that case must be surfaced.
pub fn plan_migration_for_signer<P, B, R>(
    capacity: RunSigningCapacity,
    params: &P,
    backend: &B,
    rng: &mut R,
) -> Result<MigrationPlan, MigrationError<B::Error>>
where
    P: zcash_protocol::consensus::Parameters,
    B: MigrationBackend,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    plan_migration_for_signer_with(
        &crate::preparation::default_portfolio(),
        capacity,
        params,
        backend,
        rng,
    )
}

/// As [`plan_migration_for_signer`], planning the preparation transactions against a chosen set of
/// strategies rather than the ones the crate ships.
///
/// Sizing the run costs `O(log capacity.max_notes())` denomination and preparation planning passes
/// before the run is planned, so this is a few times the cost of [`plan_migration_with`]. Whichever
/// knobs are passed here must also be passed to [`estimate_migration_runs_for_signer_with`], or the
/// preview will not describe the runs that get planned.
pub fn plan_migration_for_signer_with<Pf, P, B, R>(
    portfolio: &Pf,
    capacity: RunSigningCapacity,
    params: &P,
    backend: &B,
    rng: &mut R,
) -> Result<MigrationPlan, MigrationError<B::Error>>
where
    Pf: crate::preparation::Portfolio,
    P: zcash_protocol::consensus::Parameters,
    B: MigrationBackend,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    plan_migration_sized_with(portfolio, RunSizing::Signer(capacity), params, backend, rng)
}

/// What bounds one migration run: a note COUNT, or an external signer's CAPACITY (an action budget
/// per interaction, and how many interactions a run may take).
///
/// The two are alternatives, and an application that lets the user choose between them stores this
/// and passes it to [`plan_migration_sized_with`] and [`estimate_migration_runs_sized_with`]. Each
/// also has its own entry points, so neither requires going through this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunSizing {
    /// Prepare at most this many notes, whatever that costs the signer.
    Notes(NonZeroUsize),
    /// Prepare as many notes as this signer signs within its rounds, at most
    /// [`RunSigningCapacity::max_notes`].
    Signer(RunSigningCapacity),
}

impl Default for RunSizing {
    /// The crate's default: [`MIGRATION_MAX_PREPARED_NOTES_PER_RUN`] notes.
    fn default() -> Self {
        Self::Notes(MIGRATION_MAX_PREPARED_NOTES_PER_RUN)
    }
}

/// The transaction counts a run capped at `max_notes` would have, over the note structure `notes`
/// (whose validated total is `balance`): what the denomination and preparation planners produce,
/// before anything is scheduled. The sizing probe of [`largest_run_size_within`].
/// The denomination plan for one run over the note structure `notes` (whose validated total is
/// `balance`), capped at `max_notes`: the canonical decomposition, reconciled against what the
/// preparation planner can actually mint from those notes.
///
/// The reconciliation needs to ask "how many preparation transactions would minting this multiset
/// take, and can it be minted at all", which is the one capability every caller of
/// [`plan_denominations`] in this module has to supply. Supplying it once here is what keeps the
/// sizing probe, the planner and the estimator asking the SAME question of the same wallet.
fn plan_run_denominations<Pf, R>(
    portfolio: &Pf,
    notes: &[Zatoshis],
    balance: Zatoshis,
    max_notes: NonZeroUsize,
    transfer_fee_buffer: Zatoshis,
    prep_tx_fee: Zatoshis,
    rng: &mut R,
) -> DenominationPlan
where
    Pf: crate::preparation::Portfolio,
    R: Rng + rand_core::CryptoRng,
{
    plan_denominations(
        balance,
        notes.len(),
        max_notes,
        transfer_fee_buffer,
        prep_tx_fee,
        &|funding: &[Zatoshis]| {
            plan_preparation_with(portfolio, notes, funding, prep_tx_fee)
                .ok()
                .map(|plan| plan.transaction_count())
        },
        rng,
    )
}

/// The shape a run capped at `max_notes` would have over the note structure `notes`, or `None` if
/// no such run can be built: the sizing probe of [`largest_run_size_within`].
///
/// `None` is what stops a cap the preparation planner rejects from being read as CHEAP. A rejected
/// multiset has no transaction count, and reporting zero preparation transactions would make the
/// shape the least expensive one available, so the search would prefer exactly the caps that
/// [`plan_migration_sized_with`] then fails to plan.
///
/// A run that migrates nothing is a different answer: it is genuinely signable, in zero rounds, at
/// every cap. The caller learns there is nothing to migrate when it plans, not from the sizing.
fn run_shape_at<Pf, R>(
    portfolio: &Pf,
    notes: &[Zatoshis],
    balance: Zatoshis,
    max_notes: NonZeroUsize,
    transfer_fee_buffer: Zatoshis,
    prep_tx_fee: Zatoshis,
    rng: &mut R,
) -> Option<RunShape>
where
    Pf: crate::preparation::Portfolio,
    R: Rng + rand_core::CryptoRng,
{
    let funding = plan_run_denominations(
        portfolio,
        notes,
        balance,
        max_notes,
        transfer_fee_buffer,
        prep_tx_fee,
        rng,
    )
    .migration_outputs();
    if funding.is_empty() {
        return Some(RunShape::new(0, 0));
    }
    plan_preparation_with(portfolio, notes, &funding, prep_tx_fee)
        .ok()
        .map(|plan| RunShape::new(plan.transaction_count(), funding.len()))
}

/// The note cap `sizing` chooses for a run over the note structure `notes` (whose validated total is
/// `balance`).
fn resolve_max_notes<Pf, R>(
    sizing: RunSizing,
    portfolio: &Pf,
    notes: &[Zatoshis],
    balance: Zatoshis,
    transfer_fee_buffer: Zatoshis,
    prep_tx_fee: Zatoshis,
    rng: &mut R,
) -> NonZeroUsize
where
    Pf: crate::preparation::Portfolio,
    R: Rng + rand_core::CryptoRng,
{
    match sizing {
        RunSizing::Notes(max_notes) => max_notes,
        RunSizing::Signer(capacity) => largest_run_size_within(capacity, |max_notes| {
            run_shape_at(
                portfolio,
                notes,
                balance,
                max_notes,
                transfer_fee_buffer,
                prep_tx_fee,
                rng,
            )
        }),
    }
}

/// As [`plan_migration`], with both knobs explicit: the preparation strategies to plan against, and
/// whichever [`RunSizing`] bounds the run. For an application that carries the user's choice of
/// bound as a value; the fixed-bound entry points ([`plan_migration_with`],
/// [`plan_migration_for_signer_with`]) are this function with one variant pre-chosen.
pub fn plan_migration_sized_with<Pf, P, B, R>(
    portfolio: &Pf,
    sizing: RunSizing,
    params: &P,
    backend: &B,
    rng: &mut R,
) -> Result<MigrationPlan, MigrationError<B::Error>>
where
    Pf: crate::preparation::Portfolio,
    P: zcash_protocol::consensus::Parameters,
    B: MigrationBackend,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    let notes = backend
        .spendable_source_note_values()
        .map_err(MigrationError::Backend)?;
    // Validate the balance once; every value the planners derive from it is bounded by it, so the
    // internal (planner-domain) u64 arithmetic below cannot re-exceed the money-supply cap.
    let balance = notes
        .iter()
        .copied()
        .sum::<Option<Zatoshis>>()
        .ok_or(MigrationError::InvalidBalance(BalanceError::Overflow))?;
    if balance == Zatoshis::ZERO {
        return Err(MigrationError::NothingToMigrate);
    }
    let commit_height = backend
        .chain_tip_height()
        .map_err(MigrationError::Backend)?;
    // The schedules are based at the target height at which the plan is committed, one above the
    // chain tip: no transaction is scheduled at a height that is already mined.
    let commit_target = TargetHeight::from(commit_height + 1);
    // The anchor grid and delay distributions come from the backend, not from this function's
    // caller: the grid must be the one the backend retains its anchor checkpoints on. The block
    // spacing comes from the network, and converts both into blocks at each height.
    let sched_params = backend.scheduling_params();
    let spacing = scheduling::BlockSpacing::for_network(params);
    let grid = scheduling::AnchorGrid::new(sched_params.anchor_bucket_interval(), spacing);

    // The canonical fees, computed once from the canonical transaction shapes and reused throughout,
    // at the height after the tip: the first a planned transaction can be mined at.
    let (prep_tx_fee, transfer_fee_buffer) =
        canonical_fees::<B::Crossing, P>(params, TargetHeight::from(commit_height + 1))
            .map_err(MigrationError::Fee)?;

    // This run's note cap: the caller's, or the largest one an external signer of the given capacity
    // signs within its rounds, measured over this wallet's current notes.
    let max_notes = resolve_max_notes(
        sizing,
        portfolio,
        &notes,
        balance,
        transfer_fee_buffer,
        prep_tx_fee,
        rng,
    );

    let denominations = plan_run_denominations(
        portfolio,
        &notes,
        balance,
        max_notes,
        transfer_fee_buffer,
        prep_tx_fee,
        rng,
    );
    let funding_notes = denominations.migration_outputs();
    if funding_notes.is_empty() {
        // An empty plan is COMPLETION when the balance itself quantizes to nothing (only residual
        // value remains), and DEFERRAL when the balance has a canonical split that this wallet's
        // note values cannot fund; the two need different reporting, so they are distinct errors.
        return Err(
            if balance_has_canonical_split(
                balance,
                notes.len(),
                max_notes,
                transfer_fee_buffer,
                prep_tx_fee,
            ) {
                MigrationError::UnfundableSplit
            } else {
                MigrationError::NothingToMigrate
            },
        );
    }

    // The decomposition's reconciliation verified this multiset against the preparation planner,
    // so this final planning pass succeeds by construction; the error path is kept for safety.
    let preparation =
        crate::preparation::plan_preparation_with(portfolio, &notes, &funding_notes, prep_tx_fee)
            .map_err(MigrationError::Preparation)?;

    // Schedule the PREPARATION broadcasts: each transaction gets its own drawn height (temporal
    // decoupling — a burst of identically shaped transactions from one wallet is a linkable
    // cluster), with the tighter preparation spacing since no anchor bucketing constrains them.
    // Each later layer's schedule bases past the previous layer's last height plus a mining
    // margin, keeping the layers serialized.
    let mut prep_schedule: Vec<Vec<TargetHeight>> = Vec::with_capacity(preparation.layer_count());
    let mut layer_base = commit_target;
    for layer in preparation.layers() {
        let heights = scheduling::schedule_prep_heights(
            &sched_params,
            &spacing,
            layer_base,
            layer.len(),
            rng,
        );
        layer_base = TargetHeight::from(
            heights.last().copied().unwrap_or(layer_base) + EST_PREP_LAYER_MINING_BLOCKS,
        );
        prep_schedule.push(heights);
    }
    // After the loop, `layer_base` estimates the height at which the last preparation transaction
    // has mined and its funding notes are witnessable.
    let est_last_prep_height = BlockHeight::from(layer_base);

    // Lower-bound the FIRST scheduled transfer so that every transfer is guaranteed a candidate
    // anchor boundary: the funding notes exist only once the preparation has mined, and a boundary
    // must then exist above their creation, observed by the tip each transfer is broadcast from
    // (see [`scheduling::earliest_scheduled_height`]). Basing the schedule at this bound, rather
    // than the commit target height, keeps the drawn inter-arrival gaps intact while making an
    // empty candidate set impossible for a plan committed at (or reasonably near) its planning
    // height.
    let nu63_activation = params
        .activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu6_3)
        .ok_or(MigrationError::Nu63NotActive)?;
    let schedule_base = commit_target.max(scheduling::earliest_scheduled_height(
        grid,
        nu63_activation,
        est_last_prep_height,
    ));
    // SHUFFLE (ZIP 318 MUST): the cumulative scheduled heights are non-decreasing in draw
    // order, and the split's crossing values are a non-increasing function of the balance, so
    // pairing them in order would broadcast the denominations largest-first — an on-chain
    // temporal sequence an observer could read the balance back out of. Drawing a uniform
    // permutation and assigning the i-th drawn slot to the permuted crossing makes the
    // broadcast order of denominations independent of the balance.
    let slots = scheduling::schedule(
        &sched_params,
        &spacing,
        schedule_base,
        funding_notes.len(),
        rng,
    );
    let mut schedule = slots.clone();
    for (slot, &crossing) in scheduling::shuffle_indices(funding_notes.len(), rng)
        .iter()
        .enumerate()
    {
        schedule[crossing] = slots[slot];
    }

    Ok(MigrationPlan {
        denominations,
        preparation,
        prep_schedule,
        schedule,
    })
}

/// A per-run entry of a [`MigrationRunEstimate`]: what one migration run migrates (the denomination
/// side) and what preparing it costs (the note-preparation side), so the two can be compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunEstimate {
    migratable: Zatoshis,
    crossings: usize,
    prep_layers: usize,
    prep_transactions: usize,
}

impl RunEstimate {
    /// The total value that crosses the turnstile in this run (the sum of its crossing denominations).
    pub fn migratable(&self) -> Zatoshis {
        self.migratable
    }

    /// The number of pool-crossing transfers this run makes: one per self-funding note the denomination plan
    /// produced for it.
    pub fn crossings(&self) -> usize {
        self.crossings
    }

    /// The number of sequential note-preparation layers this run needs — its wall-clock depth, since
    /// each layer waits for the previous one to mine before it can be broadcast.
    pub fn prep_layers(&self) -> usize {
        self.prep_layers
    }

    /// The number of note-preparation transactions this run builds across all its layers.
    pub fn prep_transactions(&self) -> usize {
        self.prep_transactions
    }

    /// The total number of transactions this run builds and signs: its preparation transactions plus
    /// one pool-crossing transfer per funding note.
    pub fn transactions(&self) -> usize {
        self.prep_transactions + self.crossings
    }

    /// The total Orchard-family ACTIONS a signer processes for this run: 16 per preparation
    /// transaction and 3 per transfer. This is the signing WORKLOAD (a proxy for signing time),
    /// distinct from the number of interactions ([`signing_rounds`](Self::signing_rounds)): combine
    /// it with the device's per-action time to estimate how long signing this run will take.
    pub fn actions(&self) -> u32 {
        self.shape().total_actions()
    }

    /// This run's [`RunShape`]: the transaction counts its signer-facing quantities are derived
    /// from, and the same value the sizing search measures a candidate run by.
    pub fn shape(&self) -> RunShape {
        RunShape::new(self.prep_transactions, self.crossings)
    }

    /// The number of signing ROUNDS this run needs when an external signer is bounded by `budget`
    /// total Orchard ACTIONS per interaction (for example a Keystone,
    /// [`SigningRoundBudget::KEYSTONE`]). This is the per-round-total-action model, NOT a
    /// per-transaction cap: a round holds any mix of preparation (16-action) and transfer (3-action)
    /// transactions summing to at most the budget. Computed as the optimal (minimum) packing, since
    /// all of a run's transactions are built and signed together (anchors and witnesses deferred to
    /// proving, [ZIP 374]) and are free to be grouped in any order.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    pub fn signing_rounds(&self, budget: SigningRoundBudget) -> usize {
        self.shape().signing_rounds(budget)
    }
}

/// An estimate of migrating a wallet's whole spendable balance across successive migration RUNS
/// ("rounds"): one [`RunEstimate`] per run and the value left un-migrated at the end.
///
/// A balance beyond one run's capacity (the note cap times the maximum denomination) migrates over
/// several runs, each run's spent notes and preparation residuals forming the next run's note
/// structure (see [`estimate_migration_runs`]). Each run carries BOTH sides so an application can
/// compare them: the denomination crossings it migrates and the note-preparation layers and
/// transactions it costs.
///
/// A capacity-limited external signer adds a third dimension: given the signer's per-interaction
/// action budget, [`total_signing_rounds`](Self::total_signing_rounds) gives the number of signing
/// interactions the whole migration requires. That budget is a query parameter, not part of the
/// estimate, so an SDK can evaluate it for any signer capacity without re-running the planners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationRunEstimate {
    runs: Vec<RunEstimate>,
    final_residual: Zatoshis,
}

impl MigrationRunEstimate {
    /// The expected number of migration runs ("rounds") to migrate the whole balance: zero when the
    /// balance is below the smallest self-funding note, so nothing migrates.
    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    /// The per-run estimates, in run order.
    pub fn runs(&self) -> &[RunEstimate] {
        &self.runs
    }

    /// The value left in the source pool after the last run — below the smallest self-funding note, so
    /// it never migrates. Zero when the balance divides exactly into self-funding notes and fees.
    pub fn final_residual(&self) -> Zatoshis {
        self.final_residual
    }

    /// The total value that migrates across all runs (the sum of each run's
    /// [`migratable`](RunEstimate::migratable)).
    pub fn total_migratable(&self) -> Zatoshis {
        self.runs
            .iter()
            .map(RunEstimate::migratable)
            .sum::<Option<Zatoshis>>()
            .expect("the per-run migratable totals sum to at most the validated balance")
    }

    /// The total number of pool-crossing transfers across all runs (the sum of each run's
    /// [`crossings`](RunEstimate::crossings)).
    pub fn total_crossings(&self) -> usize {
        self.runs.iter().map(RunEstimate::crossings).sum()
    }

    /// The total number of note-preparation layers across all runs (the sum of each run's
    /// [`prep_layers`](RunEstimate::prep_layers)).
    pub fn total_prep_layers(&self) -> usize {
        self.runs.iter().map(RunEstimate::prep_layers).sum()
    }

    /// The total number of note-preparation transactions across all runs (the sum of each run's
    /// [`prep_transactions`](RunEstimate::prep_transactions)).
    pub fn total_prep_transactions(&self) -> usize {
        self.runs.iter().map(RunEstimate::prep_transactions).sum()
    }

    /// The total number of transactions the whole migration builds and signs across all runs (the sum
    /// of each run's [`transactions`](RunEstimate::transactions); equivalently
    /// [`total_prep_transactions`](Self::total_prep_transactions) plus
    /// [`total_crossings`](Self::total_crossings)).
    pub fn total_transactions(&self) -> usize {
        self.runs.iter().map(RunEstimate::transactions).sum()
    }

    /// The total Orchard-family ACTIONS the whole migration asks the user to sign, across all runs
    /// (the sum of each run's [`actions`](RunEstimate::actions)). This is the total signing WORKLOAD,
    /// a proxy for how long the user will spend signing: multiply it by the device's per-action time
    /// to show a time estimate. Distinct from [`total_signing_rounds`](Self::total_signing_rounds),
    /// which counts the number of separate interactions.
    pub fn total_actions(&self) -> u32 {
        self.runs
            .iter()
            .map(RunEstimate::actions)
            .fold(0u32, |acc, a| acc.saturating_add(a))
    }

    /// The total number of signing ROUNDS the whole migration needs when an external signer is
    /// bounded by `budget` total Orchard actions per interaction — the number of times the user must
    /// interact with a capacity-limited hardware signer (for example a Keystone, whose limit the SDK
    /// passes in here).
    ///
    /// This is the SUM of each run's [`signing_rounds`](RunEstimate::signing_rounds), NOT the packing
    /// of `total_transactions` at once, because rounds cannot span runs: a later run's transactions
    /// spend notes an earlier run must mine first, so each run is signed on its own.
    pub fn total_signing_rounds(&self, budget: SigningRoundBudget) -> usize {
        self.runs.iter().map(|run| run.signing_rounds(budget)).sum()
    }
}

/// Estimate how the account the `backend` represents will migrate its whole spendable balance: the
/// number of migration RUNS ("rounds") it takes, and for each run BOTH what it migrates (the
/// denomination crossings) and what preparing it costs (the note-preparation layers and transactions),
/// so an application can preview and compare the two before anything is planned or committed.
///
/// A run prepares a bounded number of capped self-funding notes, so a balance beyond one run's
/// capacity migrates over several runs. The estimate depends on the wallet's NOTE STRUCTURE, not just
/// its total value: each run is decomposed with the REAL preparation planner over the current notes
/// (so its feasibility and fees are exact, exactly as [`plan_migration`] plans one run), and the notes
/// that run spends and the residuals it leaves form the next run's structure.
///
/// The denomination run count itself does NOT depend on an external signer's capacity. When a
/// capacity-limited hardware signer (for example a Keystone) is bounded by a per-interaction action
/// budget, pass that user-configured [`SigningRoundBudget`] to
/// [`MigrationRunEstimate::total_signing_rounds`] to get the number of signing interactions the
/// migration requires (each run is signed on its own; see that method). Because this iterates the
/// denomination and preparation planners once per run, its cost is roughly one [`plan_migration`] per
/// run.
///
/// A zero (or fully sub-quantum) balance yields a zero-run estimate rather than an error, since this
/// is a preview; so does a balance whose canonical split the wallet's notes cannot fund at all
/// (what [`plan_migration`] reports as [`MigrationError::UnfundableSplit`]) — either way, whatever
/// no run migrates is reported as the final residual. `rng` is drawn from only by a randomized
/// denomination strategy; the recommended canonical strategy ignores it.
pub fn estimate_migration_runs<P, B, R>(
    params: &P,
    backend: &B,
    rng: &mut R,
) -> Result<MigrationRunEstimate, MigrationError<B::Error>>
where
    P: zcash_protocol::consensus::Parameters,
    B: MigrationBackend,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    estimate_migration_runs_with(
        &crate::preparation::default_portfolio(),
        MIGRATION_MAX_PREPARED_NOTES_PER_RUN,
        params,
        backend,
        rng,
    )
}

/// As [`estimate_migration_runs`], estimating against a chosen set of preparation strategies rather
/// than the ones the crate ships, and with at most `max_notes` prepared notes per run rather than
/// the crate's [`MIGRATION_MAX_PREPARED_NOTES_PER_RUN`] default.
///
/// These are exactly [`plan_migration_with`]'s knobs, in the same order, because this previews the
/// runs that function will plan: the same values must be passed to both, or the preview will not
/// describe the runs that get planned.
///
/// Raising `max_notes` migrates more per run and so takes fewer runs; the whole estimate costs
/// roughly one [`plan_migration_with`] per run, so its cost scales INVERSELY with `max_notes`.
pub fn estimate_migration_runs_with<Pf, P, B, R>(
    portfolio: &Pf,
    max_notes: NonZeroUsize,
    params: &P,
    backend: &B,
    rng: &mut R,
) -> Result<MigrationRunEstimate, MigrationError<B::Error>>
where
    Pf: crate::preparation::Portfolio,
    P: zcash_protocol::consensus::Parameters,
    B: MigrationBackend,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    estimate_migration_runs_sized_with(portfolio, RunSizing::Notes(max_notes), params, backend, rng)
}

/// As [`estimate_migration_runs`], previewing the runs [`plan_migration_for_signer`] will plan: each
/// run is sized to what an external signer of `capacity` will sign, so the run count is the number
/// of signing sessions rather than a function of a note cap.
///
/// Sizing is per run, over that run's own note structure, so the runs are not uniform: a wallet
/// whose first runs consolidate deep fragmentation migrates fewer notes per run there than later,
/// once its notes are larger.
pub fn estimate_migration_runs_for_signer<P, B, R>(
    capacity: RunSigningCapacity,
    params: &P,
    backend: &B,
    rng: &mut R,
) -> Result<MigrationRunEstimate, MigrationError<B::Error>>
where
    P: zcash_protocol::consensus::Parameters,
    B: MigrationBackend,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    estimate_migration_runs_for_signer_with(
        &crate::preparation::default_portfolio(),
        capacity,
        params,
        backend,
        rng,
    )
}

/// As [`estimate_migration_runs_for_signer`], estimating against a chosen set of preparation
/// strategies rather than the ones the crate ships.
///
/// These are exactly [`plan_migration_for_signer_with`]'s knobs, because this previews the runs that
/// function will plan: the same values must be passed to both, or the preview will not describe the
/// runs that get planned.
pub fn estimate_migration_runs_for_signer_with<Pf, P, B, R>(
    portfolio: &Pf,
    capacity: RunSigningCapacity,
    params: &P,
    backend: &B,
    rng: &mut R,
) -> Result<MigrationRunEstimate, MigrationError<B::Error>>
where
    Pf: crate::preparation::Portfolio,
    P: zcash_protocol::consensus::Parameters,
    B: MigrationBackend,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    estimate_migration_runs_sized_with(portfolio, RunSizing::Signer(capacity), params, backend, rng)
}

/// As [`estimate_migration_runs`], with both knobs explicit: the preparation strategies to estimate
/// against, and whichever [`RunSizing`] bounds each run. The preview counterpart of
/// [`plan_migration_sized_with`], taking exactly its knobs.
pub fn estimate_migration_runs_sized_with<Pf, P, B, R>(
    portfolio: &Pf,
    sizing: RunSizing,
    params: &P,
    backend: &B,
    rng: &mut R,
) -> Result<MigrationRunEstimate, MigrationError<B::Error>>
where
    Pf: crate::preparation::Portfolio,
    P: zcash_protocol::consensus::Parameters,
    B: MigrationBackend,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    let height = backend
        .chain_tip_height()
        .map_err(MigrationError::Backend)?;
    // Priced at the height after the tip, as `plan_migration` prices the plan it estimates.
    let (prep_tx_fee, transfer_fee_buffer) =
        canonical_fees::<B::Crossing, P>(params, TargetHeight::from(height + 1))
            .map_err(MigrationError::Fee)?;
    // The note structure the migration works on, evolving run by run: initially the wallet's own
    // spendable notes, then each run's unspent notes plus its preparation residuals.
    let mut notes = backend
        .spendable_source_note_values()
        .map_err(MigrationError::Backend)?;

    let mut runs: Vec<RunEstimate> = Vec::new();
    loop {
        let balance = notes
            .iter()
            .copied()
            .sum::<Option<Zatoshis>>()
            .ok_or(MigrationError::InvalidBalance(BalanceError::Overflow))?;

        // This run's denomination plan, decomposing the CURRENT note set. Its per-step preparation cost and
        // feasibility are backed by the real preparation planner over the current notes, so the split
        // — and hence the whole run count — depends on the wallet's note structure, not just its
        // total value. The closure's borrow of `notes` is released with the block, before `notes` is
        // reassigned below.
        // This run's note cap, chosen over the note structure THIS run starts from: a signer-sized
        // migration re-sizes every run, since the wallet's fragmentation — and so a run's
        // preparation cost — changes as earlier runs consolidate it.
        let max_notes = resolve_max_notes(
            sizing,
            portfolio,
            &notes,
            balance,
            transfer_fee_buffer,
            prep_tx_fee,
            rng,
        );

        let denominations = plan_run_denominations(
            portfolio,
            &notes,
            balance,
            max_notes,
            transfer_fee_buffer,
            prep_tx_fee,
            rng,
        );

        let funding = denominations.migration_outputs();
        if funding.is_empty() {
            // Nothing more migrates from this note set: the remaining balance is the final residual
            // and the migration is complete.
            return Ok(MigrationRunEstimate {
                runs,
                final_residual: balance,
            });
        }

        // The preparation that mints this run's funding notes: its layer and transaction counts are
        // the note-preparation side of the estimate, and which notes it spends and which residuals it
        // leaves give the next run's note structure. The denomination plan only ever proposes a funding
        // multiset the preparation planner accepted, so this plan succeeds by construction.
        let preparation = plan_preparation_with(portfolio, &notes, &funding, prep_tx_fee)
            .map_err(MigrationError::Preparation)?;
        runs.push(RunEstimate {
            migratable: denominations.total_migratable(),
            crossings: funding.len(),
            prep_layers: preparation.layer_count(),
            prep_transactions: preparation.transaction_count(),
        });
        notes = source_pool_notes_after_run(&notes, &preparation);
    }
}

/// The source-pool notes that remain after a migration run, forming the next run's note structure: the
/// wallet notes the run's preparation did not spend (and did not use directly as a funding note, which
/// crosses out), plus the residual notes the preparation leaves behind. The run's minted funding notes
/// are crossed out by the transfers, so they do not remain.
fn source_pool_notes_after_run(
    wallet: &[Zatoshis],
    preparation: &PreparationPlan,
) -> Vec<Zatoshis> {
    let mut spent = vec![false; wallet.len()];
    for layer in preparation.layers() {
        for tx in layer {
            for input in tx.inputs() {
                if let PrepInput::Wallet { index, .. } = input
                    && let Some(flag) = spent.get_mut(*index)
                {
                    *flag = true;
                }
            }
        }
    }
    // Notes used directly as a funding note cross out with the transfers, so they do not remain.
    for &(index, _) in preparation.direct_funding_notes() {
        if let Some(flag) = spent.get_mut(index) {
            *flag = true;
        }
    }
    let mut remaining: Vec<Zatoshis> = wallet
        .iter()
        .copied()
        .zip(spent)
        .filter_map(|(value, is_spent)| (!is_spent).then_some(value))
        .collect();
    remaining.extend(preparation.residual_notes());
    remaining
}

/// The Orchard-specific wallet operations the engine needs to BUILD and PRE-SIGN a migration: the
/// account's viewing key, its spendable notes' plaintexts, and spend-authorization signing. Kept
/// separate from [`MigrationBackend`] so the planning and persistence parts stay pure; one wallet
/// implements both over the same account. Behind the `orchard` feature.
///
/// No anchors and no witnesses appear here: every migration transaction is built and signed with
/// its anchor and witnesses DEFERRED to proving time ([ZIP 374]) — a spent note's plaintext fully
/// determines the signed data, and its tree position matters only to the proof, which the consumer
/// creates through the PCZT `Updater` role once the note is mined.
///
/// [ZIP 374]: https://zips.z.cash/zip-0374
#[cfg(feature = "orchard")]
pub trait MigrationCrypto: MigrationBackend {
    /// The account's unified full viewing key.
    ///
    /// The crossing takes the account's key in each of its two pools from this one key, so a
    /// migration can only spend the account's notes and pay the account's own internal address in
    /// the destination pool: there is no way to name a key of another account for either side.
    ///
    /// Infallible, because a backend is HANDED this key rather than going to look for one:
    /// producing it does no work that can fail. A key with no component in one of the crossing's
    /// pools is an account nothing this crate does can serve; each entry point that needs that
    /// component reports its absence in its own error WHERE IT NEEDS IT.
    fn ufvk(&self) -> &UnifiedFullViewingKey;

    /// The ZIP 32 account the migration's notes belong to, or `None` if the account has no known
    /// derivation (an imported viewing key, say).
    ///
    /// The builders stamp this onto every spend a migration transaction still needs a signature
    /// for, which is how an EXTERNAL Signer recognizes those spends as the account's. A backend
    /// that returns `None` while signing is delegated to an external signer produces
    /// transactions no derivation-matching Signer can authorize, so return the derivation whenever
    /// the wallet knows it, even if it currently signs in process.
    fn account_derivation(&self) -> Result<Option<AccountDerivation>, Self::Error>;

    /// The plaintext of the spendable source-pool note at `index` (into
    /// [`MigrationBackend::spendable_source_note_values`]).
    fn resolve_wallet_note(&self, index: usize) -> Result<SourceNote<Self::Crossing>, Self::Error>;

    /// Whether the source-pool note that output `position` of the transaction `txid` pays to the
    /// account is among the account's unspent notes, with its plaintext if it is.
    ///
    /// `position` counts the outputs of the source pool's bundle, as
    /// [`BuiltTransaction::minted_outputs`] records them. A lock on the note is ignored: as for
    /// every migration transaction, the note is reserved when the transaction is proved.
    fn resolve_minted_note(
        &self,
        txid: TxId,
        position: u32,
    ) -> Result<MintedNoteObservation<SourceNote<Self::Crossing>>, Self::Error>;
}

/// What a wallet observes about a note that a migration transaction minted
/// ([`MigrationCrypto::resolve_minted_note`]).
///
/// The observation is of MEMBERSHIP in the account's unspent notes, as
/// [`ProveFailure::InputNotAvailable`] is: it does not separate a spent note from one the wallet
/// has not scanned yet. [`build_planned_transaction`] does, from the height it rests on.
#[cfg(feature = "orchard")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintedNoteObservation<N> {
    /// The note is unspent.
    Unspent(N),
    /// The note is not among the account's unspent notes.
    NotUnspent {
        /// The fully-scanned height the absence rests on, read before the lookup. `None` when the
        /// absence may not be final, in which case nothing is concluded from it: the wallet has
        /// scanned nothing, or the note is spent only by a pending transaction, which may expire.
        as_of: Option<BlockHeight>,
    },
}

/// A prover's typed failure: the one condition the engine handles — an input not among the
/// unspent set — distinguished from everything else. This seam observes only MEMBERSHIP, which
/// conflates "spent" with "not yet scanned"; the engine's dependency-coverage guard against
/// `as_of` sharpens it into positive spend evidence or a retry.
#[cfg(feature = "orchard")]
#[derive(Debug)]
pub enum ProveFailure<E> {
    /// A spend's nullifier matched no unspent note, as of the wallet's fully-scanned height.
    InputNotAvailable {
        /// The nullifier whose note was not among the unspent set.
        nullifier: [u8; 32],
        /// The fully-scanned height the absence observation rests on.
        as_of: BlockHeight,
    },
    /// Any other prover error.
    Other(E),
}

/// The outcome of a prove attempt the engine HANDLED — an error return would invite blind
/// retries of conditions that are not errors.
#[cfg(feature = "orchard")]
#[derive(Debug, PartialEq, Eq)]
pub enum ProveOutcome {
    /// The proof was created. The carried [`ProvedTransaction`] is the proven PCZT awaiting its
    /// persistence: hand it to [`PoolMigrationWrite::store_proved_transaction`], which records
    /// the transaction `Proved` and persists — for a wallet-database-backed store, atomically
    /// with the wallet's own record of the finalized transaction. Neither the in-memory state
    /// nor the store says `Proved` until that call; there is no other way to discharge the
    /// value.
    Proved(ProvedTransaction),
    /// An input was not available, and the wallet has not yet scanned past every dependency's
    /// mined height: nothing can be concluded. No state change; retry after further sync.
    NotYetProvable,
    /// An input was not available with every dependency's mined height covered by the wallet's
    /// scan — positive evidence of a spend. The transaction was marked unsatisfiable (with the
    /// dependency closure recorded); `replan_required` is the derived accessor's value after
    /// marking, so the caller can react without re-consulting the state.
    MarkedUnsatisfiable {
        /// [`MigrationState::replan_required`] as it stands after the mark.
        replan_required: bool,
    },
}

/// A successfully proved migration transaction awaiting its persistence: the proven PCZT — now
/// carrying both signatures (installed at commit) and proofs, ready to broadcast — together with
/// the id of the row it belongs to and the token its spent notes were reserved under.
///
/// Only a successful [`prove_transfer`] / [`prove_preparation`] produces one, and only
/// [`PoolMigrationWrite::store_proved_transaction`] consumes one (through
/// [`apply`](Self::apply), which a store implementation calls to record the proof on the state it
/// persists). Carrying the proof OUT of the prove step rather than writing it into the state
/// there is what makes "proved but never persisted to the wallet" unrepresentable: the state
/// cannot say [`Proved`](MigrationTxState::Proved) until the store method that also owns the
/// wallet-side record has run. It also keeps the prove seam free of any store borrow — a
/// wallet-backed prover and a wallet-database store borrow the same wallet mutably, so they can
/// only ever be used in sequence, never side by side in one call.
#[cfg_attr(
    not(feature = "orchard"),
    doc = "",
    doc = "[`prove_preparation`]: self",
    doc = "[`prove_transfer`]: self"
)]
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a proved transaction is not durable (and its wallet record does not exist) until \
              it is handed to `PoolMigrationWrite::store_proved_transaction`"]
pub struct ProvedTransaction {
    id: MigrationTransferId,
    pczt: Vec<u8>,
    lock_owner: Option<MigrationLockOwner>,
}

impl ProvedTransaction {
    /// The id of the migration transaction this proof belongs to.
    pub fn id(&self) -> MigrationTransferId {
        self.id
    }

    /// The proven PCZT's serialized bytes.
    pub fn pczt(&self) -> &[u8] {
        &self.pczt
    }

    /// The token the transaction's spent notes were reserved under at proving
    /// ([`MigrationProver::lock_spent_notes`]), or `None` when the prover models no lock state.
    ///
    /// Carried with the proof so the artifact and its reservation are recorded — and persisted —
    /// in the same act: a caller that persists after proving can never end up with a proved
    /// transaction whose locks it can no longer name.
    #[cfg_attr(
        not(feature = "orchard"),
        doc = "",
        doc = "[`MigrationProver::lock_spent_notes`]: self"
    )]
    pub fn lock_owner(&self) -> Option<MigrationLockOwner> {
        self.lock_owner
    }

    /// Record this proof on `state`: the proven PCZT replaces the stored bytes, the lock-owner
    /// token is recorded beside it, and the transaction becomes
    /// [`Proved`](MigrationTxState::Proved). This is the sole consumer of the value, called by
    /// [`PoolMigrationWrite::store_proved_transaction`] implementations on the state they are
    /// about to persist.
    pub fn apply(self, state: &mut MigrationState) {
        state.set_transaction_proved(self.id, self.pczt, self.lock_owner);
    }

    /// Reassemble a proved transaction from its parts, for exercising a store's
    /// [`store_proved_transaction`](PoolMigrationWrite::store_proved_transaction) without
    /// driving the whole prove pipeline. Test-only: production code obtains these exclusively
    /// from [`prove_transfer`] / [`prove_preparation`].
    #[cfg(any(test, feature = "test-dependencies"))]
    pub fn from_parts(id: MigrationTransferId, pczt: Vec<u8>) -> Self {
        Self {
            id,
            pczt,
            lock_owner: None,
        }
    }
}

/// The proving seam for a migration transfer: install a transfer's deferred anchors and witnesses
/// (ZIP 374) against the boundary its schedule drew, then prove it.
///
/// Proving is a CAPABILITY a consumer supplies, which is why it is a trait at all, and why it is
/// separate from both of the other two. Signing takes nothing but the account's spend authority,
/// which is why it is not a trait but an argument to the calls that sign; reading the account's
/// notes and keys is [`MigrationCrypto`], a cheap read-only (`&self`) borrow of a wallet. Proving
/// is neither: it needs MUTABLE access to the wallet's commitment tree of the source pool at a
/// historical checkpoint (resolving a witness caches into the tree) plus the proving keys of the
/// source and destination pools — a heavier capability, with a different lifetime, that a consumer
/// may want to place somewhere else entirely (another process, or a machine that holds the
/// parameters). Keeping it in its own trait lets a wallet be a migration backend without dragging
/// commitment-tree access and proving parameters into the same type.
#[cfg(feature = "orchard")]
pub trait MigrationProver {
    /// The prover's error type.
    type Error;

    /// The crossing whose transactions this prover proves: it resolves witnesses and anchors in
    /// the crossing's source and destination pools.
    type Crossing: Crossing;

    /// Prove a pre-signed transfer against the boundary its schedule drew.
    ///
    /// This is where a transfer's DEFERRED anchors and witnesses (ZIP 374) are finally resolved and
    /// installed: the implementation reads the root of the source pool's commitment tree at the
    /// `anchor_boundary` checkpoint (the source anchor) and the funding note's Merkle witness
    /// against it, installs both through the PCZT `Updater` role (`set_anchor` /
    /// `set_spend_witness`), installs the destination pool's anchor for the output bundle, then
    /// proves both bundles and returns the proven PCZT, ready to broadcast. The `anchor_boundary`
    /// is the boundary height drawn at SCHEDULING time and persisted on the transaction
    /// ([`MigrationTransaction::anchor_boundary`]); passing it here is what makes the drawn
    /// boundary, not the tip, the tree state the transfer proves against.
    ///
    /// Resolving the funding note's witness requires the boundary checkpoint to still exist in the
    /// wallet's commitment tree at proving time; a wallet backend keeps it alive through migration
    /// anchor-checkpoint retention (see issue #2700).
    ///
    /// Failure is typed: an implementation reports a spend whose nullifier matched no note in the
    /// account's UNSPENT set as [`ProveFailure::InputNotAvailable`], carrying that nullifier and
    /// the fully-scanned height the absence rests on, and every other failure as
    /// [`ProveFailure::Other`]. The distinction matters because absence from the unspent set is
    /// only a membership observation — a spent note and a note whose creator is not yet scanned
    /// look alike — so the engine, not the prover, decides what it means (see [`prove_transfer`]).
    /// The reported height must be one the observation genuinely rests on: it becomes the stamp a
    /// resulting unsatisfiability mark is truncated against on a reorg.
    fn prove_transfer(
        &mut self,
        pczt: pczt::Pczt,
        anchor_boundary: BlockHeight,
    ) -> Result<pczt::Pczt, ProveFailure<Self::Error>>;

    /// Prove a pre-signed PREPARATION transaction against a checkpoint at which its spent notes are
    /// witnessable.
    ///
    /// Like a transfer, a preparation transaction defers its source-pool anchor and its spends'
    /// witnesses to proving time (ZIP 374), but it carries NO drawn
    /// [`anchor_boundary`](MigrationTransaction::anchor_boundary) (it anchors to its already-mined
    /// dependencies, not to a bucketed boundary), so the `anchor` height is passed in: the caller
    /// proves a preparation once its inputs are mined and picks a checkpoint at or after that (for
    /// example the current chain tip). A preparation spends the wallet's own notes (layer 0) or
    /// feeder notes minted by an earlier layer — one or MANY, unlike a transfer's single funding
    /// note — and produces only a source-pool bundle (no output in the destination pool), so the
    /// implementation installs the anchor and every real spend's witness through the PCZT `Updater`
    /// role and proves that single bundle.
    ///
    /// Failure is typed exactly as for [`prove_transfer`](Self::prove_transfer): a spend absent
    /// from the account's unspent set is [`ProveFailure::InputNotAvailable`] with the height that
    /// observation rests on, anything else is [`ProveFailure::Other`].
    fn prove_preparation(
        &mut self,
        pczt: pczt::Pczt,
        anchor: BlockHeight,
    ) -> Result<pczt::Pczt, ProveFailure<Self::Error>>;

    /// The anchor bucket grid the wallet backing this prover currently retains its durable anchor
    /// checkpoints on.
    ///
    /// [`prove_transfer`] compares this against the grid the migration was committed under and
    /// refuses to prove a transfer whose boundary is no longer retained, so a reconfiguration
    /// mid-migration surfaces as [`ProveError::AnchorIntervalMismatch`] rather than as a bare
    /// missing checkpoint at witness-resolution time.
    fn anchor_bucket_interval(&self) -> crate::scheduling::AnchorBucketInterval;

    /// Lock, on the wallet side, the notes `pczt` spends, so that ordinary note selection does not
    /// hand them to another transaction while this one is proved and awaiting broadcast.
    ///
    /// [`prove_transfer`] and [`prove_preparation`] call this once the proof succeeds and record
    /// the returned token on the transaction, so the window in which the locks are held is exactly
    /// the window in which a broadcastable artifact exists that nothing else has yet invalidated:
    /// a `Signed` transaction still has no proof and may never acquire one, and a `Broadcast` one
    /// has already claimed its notes on the network.
    ///
    /// `pczt` is the transaction as STORED, with its witnesses still deferred, not the proven one
    /// returned by the prove call. The two commit to the same spends, but an implementation that
    /// picks out the real (non-padding) spends by their absent witnesses can only do so before
    /// proving installs them.
    ///
    /// `lock_expiry_height` is the transaction's own
    /// [`expiry_height`](MigrationTransaction::expiry_height): the notes are reserved for exactly
    /// as long as the transaction that spends them can still be mined (ZIP 203), so a migration
    /// that dies unbroadcast releases its claim on its own rather than stranding the balance.
    ///
    /// The locks are ADVISORY, which is what keeps the user in control: excluding them is only the
    /// DEFAULT of note selection, and a wallet that wants to spend the migration's notes anyway
    /// passes an owner-scoped override naming these tokens. The user is never blocked from
    /// spending by a migration in flight; they are only steered away from it by default. The
    /// migration discovers such a spend at its next prove or broadcast rather than being consulted
    /// about it.
    ///
    /// Returns the opaque owner token the locks were taken under, recorded on the transaction as
    /// [`MigrationTransaction::lock_owner`] so that a later cancel, or a restart, can release
    /// exactly these locks. An implementation over a wallet that models no lock state (a test
    /// mock, or a signing-only backend) returns `None`, and must do so deliberately: there is no
    /// default, because silently taking no locks would leave a prover's migration inputs
    /// spendable out from under it with nothing at the type level to say so.
    fn lock_spent_notes(
        &mut self,
        pczt: &pczt::Pczt,
        lock_expiry_height: BlockHeight,
    ) -> Result<Option<MigrationLockOwner>, Self::Error>;
}

/// Why committing a migration's preparation failed.
#[cfg(feature = "orchard")]
#[derive(Debug)]
pub enum CommitError<E> {
    /// A wallet backend operation (reading the account's key, its notes, or its storage) failed.
    /// NOT signing: the spend authority is the caller's argument, not the backend's, so a failed
    /// signature is a [`Build`](Self::Build).
    Backend(E),
    /// The account's unified key ([`MigrationCrypto::ufvk`]) has no component in the crossing's
    /// source pool, so there is nothing to build a migration against: every transaction of a run
    /// spends notes of that pool.
    NoSourceViewingKey,
    /// The account's unified key ([`MigrationCrypto::ufvk`]) has no component in the crossing's
    /// destination pool, so no transfer can be built.
    NoDestinationViewingKey,
    /// The spending key passed to this call is not the account's: the full viewing key it derives
    /// to is not the source-pool component of the account's unified key
    /// ([`MigrationCrypto::ufvk`]).
    ///
    /// Refused BEFORE anything is built, because signing cannot catch it. A migration PCZT
    /// contains spends this account's key is not meant to authorize — the padding dummies the
    /// builder adds, each with its own throwaway key — so
    /// [`sign_pczt`](crate::build::sign_pczt) must skip a spend its key does not match rather than
    /// fail, and it cannot tell that case from EVERY real spend being unauthorizable. A foreign
    /// key would therefore sign nothing, report success, and leave a run persisted as
    /// [`Signed`](MigrationTxState::Signed) whose transactions carry no signatures at all — a
    /// migration that can never be broadcast, discovered only when the first transfer is proved.
    /// Checking the key against the account's viewing key up front is what makes that
    /// unreachable.
    WrongSpendAuthority,
    /// Building a migration transaction failed, INCLUDING signing it with the authority the caller
    /// passed. Carries the structured builder error.
    Build(crate::build::BuildError),
    /// A built migration PCZT presents no well-formed set of real spends, so the real-spend
    /// nullifier cache ([`MigrationTransaction::spend_nullifiers`]) cannot be extracted from it.
    RealSpends(crate::pczt_spends::RealSpendError),
    /// A built PCZT's transaction id could not be derived, so the transaction could not be
    /// identified for the life of the migration.
    TxId(crate::pczt_txid::TxIdError),
    /// Serializing a built migration PCZT (for storage or an external signer) failed.
    Serialize(pczt::EncodingError),
    /// NU6.3 is not active on this network, so there is no destination pool to migrate into. The
    /// planning side models the same recoverable condition as
    /// [`MigrationError::Nu63NotActive`].
    Nu63NotActive,
    /// No committed migration was found to build the transfers for (nothing was loaded from storage).
    NoMigrationInProgress,
    /// The plan is stale and must be re-planned. Either a resolved wallet note's value no longer
    /// matches the value the plan recorded for it (the plan captures notes by their index into the
    /// spendable set at planning time, so any receipt or spend since planning shifts them), or the
    /// plan's transfer fee buffer is not the fee of the canonical crossing at `target_height`, or
    /// the build height has advanced past every candidate anchor boundary the schedule can prove
    /// against.
    StalePlan,
    /// A non-terminal migration is already stored. A committed migration is resumed from the
    /// store (or cancelled), never rebuilt over: overwriting it would orphan its pre-signed —
    /// and possibly already broadcast — transactions, and a rebuilt layer 0 would double-spend
    /// the same wallet notes.
    MigrationInProgress,
    /// The migration plan is internally inconsistent: two of its parallel structures disagree
    /// (for example a preparation layer has no matching entry in the preparation schedule), so
    /// it cannot be committed. A plan assembled through `from_parts` is not validated, so a
    /// malformed one reaches the commit boundary as this typed error rather than a panic; the
    /// string names which structure and index disagreed, for diagnosis.
    InconsistentPlan(alloc::string::String),
}

#[cfg(feature = "orchard")]
impl<E: fmt::Display> fmt::Display for CommitError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommitError::Backend(e) => write!(f, "wallet backend error: {e}"),
            CommitError::NoSourceViewingKey => {
                f.write_str("the account has no key in the migration's source pool")
            }
            CommitError::NoDestinationViewingKey => {
                f.write_str("the account has no key in the migration's destination pool")
            }
            CommitError::WrongSpendAuthority => {
                f.write_str("the spending key is not the account's")
            }
            CommitError::Build(e) => write!(f, "building the migration failed: {e}"),
            CommitError::RealSpends(e) => {
                write!(f, "a built migration transaction has no real spends: {e}")
            }
            CommitError::TxId(e) => {
                write!(f, "a built migration transaction has no derivable id: {e}")
            }
            CommitError::Serialize(e) => {
                write!(f, "serializing a migration transaction failed: {e:?}")
            }
            CommitError::Nu63NotActive => f.write_str("NU6.3 is not active on this network"),
            CommitError::NoMigrationInProgress => {
                f.write_str("no committed migration is in progress")
            }
            CommitError::StalePlan => f.write_str(
                "the plan no longer matches the wallet, the fee schedule or the build height and \
                 must be re-planned",
            ),
            CommitError::MigrationInProgress => f.write_str(
                "a non-terminal migration is already stored; resume or cancel it instead of \
                 committing a new one",
            ),
            CommitError::InconsistentPlan(m) => {
                write!(f, "the migration plan is internally inconsistent: {m}")
            }
        }
    }
}

#[cfg(feature = "orchard")]
impl<E: core::error::Error> core::error::Error for CommitError<E> {}

/// Why proving a migration transfer failed.
#[cfg(feature = "orchard")]
#[derive(Debug)]
pub enum ProveError<E> {
    /// No transaction with the given id belongs to the migration.
    UnknownTransaction(MigrationTransferId),
    /// The transaction is a preparation transaction, not a transfer; only transfers are proved
    /// against a drawn anchor boundary (a preparation transaction carries no boundary).
    NotATransfer(MigrationTransferId),
    /// The transaction is a transfer, not a preparation transaction; only preparation transactions
    /// are proved against a caller-supplied anchor (a transfer proves against its drawn boundary).
    NotAPreparation(MigrationTransferId),
    /// The transaction is not in the [`Signed`](MigrationTxState::Signed) state, so it is not ready
    /// to prove (it is unsigned, already proved, or already broadcast).
    NotReady(MigrationTransferId),
    /// A transfer carries no anchor boundary. Every transfer draws one at scheduling time, so this
    /// indicates a corrupt stored state rather than a normal condition.
    NoAnchorBoundary(MigrationTransferId),
    /// The network parameters report no NU6.3 activation height, so no anchor boundary can be
    /// re-drawn. A migration cannot be committed on such a network (its commit requires the same
    /// height), so this indicates mismatched parameters rather than a normal condition.
    Nu63NotActive,
    /// The wallet's anchor retention grid has changed since this migration was committed, so the
    /// boundaries its transfers anchored to are no longer retained and their checkpoints will have
    /// been pruned. The migration cannot be proved and must be re-planned under the current grid
    /// (or the wallet reconfigured back to the committed one).
    AnchorIntervalMismatch {
        /// The grid the migration was committed under.
        committed: crate::scheduling::AnchorBucketInterval,
        /// The grid the wallet retains on now.
        configured: crate::scheduling::AnchorBucketInterval,
    },
    /// The stored PCZT could not be parsed.
    Parse(pczt::ParseError),
    /// The proven PCZT could not be serialized.
    Serialize(pczt::EncodingError),
    /// The prover failed to resolve, install, or prove the transfer.
    Prover(E),
}

#[cfg(feature = "orchard")]
impl<E: fmt::Display> fmt::Display for ProveError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProveError::UnknownTransaction(id) => {
                write!(f, "no migration transaction with id {}", u32::from(*id))
            }
            ProveError::NotATransfer(id) => write!(
                f,
                "transaction {} is a preparation transaction, not a transfer",
                u32::from(*id)
            ),
            ProveError::NotAPreparation(id) => write!(
                f,
                "transaction {} is a transfer, not a preparation transaction",
                u32::from(*id)
            ),
            ProveError::NotReady(id) => {
                write!(
                    f,
                    "transaction {} is not signed and ready to prove",
                    u32::from(*id)
                )
            }
            ProveError::NoAnchorBoundary(id) => write!(
                f,
                "transfer {} has no drawn anchor boundary; the stored state is inconsistent",
                u32::from(*id)
            ),
            ProveError::Nu63NotActive => write!(
                f,
                "the network parameters report no NU6.3 activation height, so no anchor boundary \
                 can be re-drawn"
            ),
            ProveError::AnchorIntervalMismatch {
                committed,
                configured,
            } => write!(
                f,
                "the migration was committed against a {}-block anchor bucket grid, but the wallet \
                 now retains anchors on a {}-block grid; its transfers' anchors are no longer \
                 retained",
                committed.block_count(),
                configured.block_count()
            ),
            ProveError::Parse(e) => write!(f, "parsing the stored PCZT failed: {e}"),
            ProveError::Serialize(e) => write!(f, "serializing the proven PCZT failed: {e:?}"),
            ProveError::Prover(e) => write!(f, "proving the transfer failed: {e}"),
        }
    }
}

#[cfg(feature = "orchard")]
impl<E: core::error::Error> core::error::Error for ProveError<E> {}

/// Prove a pre-signed migration transfer against the boundary its schedule drew.
///
/// This is the step that finally consults a transfer's PERSISTED
/// [`anchor_boundary`](MigrationTransaction::anchor_boundary), drawn at scheduling time: it reads
/// that boundary and hands the stored PCZT and the boundary to [`MigrationProver::prove_transfer`],
/// which installs the source pool's anchor and the funding note's witness against that boundary and
/// the destination pool's anchor (through the PCZT `Updater` role), then proves both bundles. A
/// successful proof is returned as [`ProveOutcome::Proved`]'s [`ProvedTransaction`], which the
/// caller hands to [`PoolMigrationWrite::store_proved_transaction`] — the single step that records
/// the transaction [`Proved`](MigrationTxState::Proved) and persists it, for a wallet-backed store
/// atomically with the wallet's own record of the finalized transaction. Neither this function nor
/// anything else moves the state to `Proved`.
///
/// The CALLER decides WHEN to prove each transfer (once its funding note is mined and its drawn
/// anchor boundary has settled — [`advance_migration`] surfaces this as [`AdvanceStep::Prove`],
/// typically at a sync wake-up well before the scheduled height); this function performs the proof
/// for the one transfer `id`. It is idempotent only in the sense that a transaction not in
/// [`Signed`](MigrationTxState::Signed) is rejected with [`ProveError::NotReady`] rather than
/// re-proved.
///
/// # The proving-time boundary re-draw
///
/// The persisted boundary is PROVISIONAL for a dependency-funded transfer: the schedule drew it
/// before the funding preparation mined, from an estimate of when it would, and preparations routinely out-mine that estimate — a
/// wallet asleep through one broadcast window delays every layer behind it. A funding note mined
/// PAST the drawn boundary does not exist in the boundary's tree state, so no witness can ever be
/// computed there: proving against it defers forever rather than failing. ZIP 318 makes anchor
/// selection a proving-time rule for exactly this reason, so before handing the boundary to the
/// prover this function re-validates it against the funding preparations' REAL mined heights
/// (from the migration's own state) and, when the funding note postdates it, re-draws the
/// boundary from the note's actual creation height and `scanned_tip` — the chain tip the wallet
/// has observed and can witness at — persisting the fresh draw on the row. The re-draw is sound for a `Signed`
/// transfer by construction: the PCZT's anchor and witnesses are deferred to proving (ZIP 374),
/// so nothing about the stored artifact pins the old boundary. When no grid boundary at or past
/// the funding note's creation has settled within `scanned_tip` yet, there is nothing valid to
/// draw and the answer is [`NotYetProvable`](ProveOutcome::NotYetProvable) — retry after further
/// sync, exactly like any other not-yet-scanned condition. A transfer whose funding predates its
/// boundary (including every direct-funded transfer, whose notes existed before the commit) keeps
/// the boundary its schedule drew, so anchor cohorts are preserved wherever they are valid.
///
/// A prover that reports the funding note ABSENT from the account's unspent set
/// ([`ProveFailure::InputNotAvailable`]) is not an error: absence is a membership observation
/// that cannot by itself distinguish a SPENT input from one whose creating transaction the wallet
/// has not scanned yet, so the engine sharpens it into a [`ProveOutcome`] by DEPENDENCY COVERAGE.
/// If every transaction this one waits on is mined at or below the height the observation rests
/// on, the input note was necessarily scanned and its absence is positive evidence of a spend:
/// the observation is recorded (marking this transaction and, through the dependency closure,
/// everything stranded behind it) and answered
/// [`MarkedUnsatisfiable`](ProveOutcome::MarkedUnsatisfiable). Anything less — a dependency mined
/// above that height, or an unmined one — concludes nothing and answers
/// [`NotYetProvable`](ProveOutcome::NotYetProvable) with no state change; a false mark would
/// strand live value behind an observation only a reorg can clear, so the conservative reading is
/// always a retry.
///
/// The caller PERSISTS the outcome: a [`Proved`](ProveOutcome::Proved) answer through
/// [`PoolMigrationWrite::store_proved_transaction`] (which consumes the carried proof), and a
/// [`MarkedUnsatisfiable`](ProveOutcome::MarkedUnsatisfiable) one through
/// [`PoolMigrationWrite::replace_migration`] — the marks and the closure changed, and an
/// unpersisted mark would be lost on the next launch. (A boundary re-draw rides along with
/// whichever of the two follows; a [`NotYetProvable`](ProveOutcome::NotYetProvable) answer after
/// a re-draw is worth persisting for the same reason, though re-deriving it costs only a retry.)
///
/// [`advance_migration`]: crate::satisfiability::advance_migration
/// [`AdvanceStep::Prove`]: crate::state::AdvanceStep::Prove
#[cfg(feature = "orchard")]
pub fn prove_transfer<C, P, R>(
    params: &C,
    prover: &mut P,
    state: &mut MigrationState,
    id: MigrationTransferId,
    scanned_tip: BlockHeight,
    rng: &mut R,
) -> Result<ProveOutcome, ProveError<P::Error>>
where
    C: zcash_protocol::consensus::Parameters,
    P: MigrationProver,
    R: Rng + rand_core::CryptoRng,
{
    let tx = state
        .transaction(id)
        .ok_or(ProveError::UnknownTransaction(id))?;
    if !matches!(tx.kind(), MigrationTxKind::Transfer { .. }) {
        return Err(ProveError::NotATransfer(id));
    }
    if !matches!(tx.state(), MigrationTxState::Signed) {
        return Err(ProveError::NotReady(id));
    }
    let drawn_boundary = tx
        .anchor_boundary()
        .ok_or(ProveError::NoAnchorBoundary(id))?;
    // Owned copies so the redraw below can take the state mutably.
    //let depends_on = tx.depends_on().to_vec();
    //let pczt_bytes = tx.pczt().clone();

    // The stored boundary is only provable while the wallet still retains its checkpoint, which it
    // does only if it is still retaining on the grid the migration was committed under.
    let committed = state.anchor_bucket_interval();
    let configured = prover.anchor_bucket_interval();
    if committed != configured {
        return Err(ProveError::AnchorIntervalMismatch {
            committed,
            configured,
        });
    }

    // The funding note's actual creation height: the highest mined height among this transfer's
    // dependencies (the preparations that mint its inputs). `None` for a direct-funded transfer —
    // its notes existed before the commit, so the commit-time draw already respected them — and
    // when no dependency is mined yet, in which case the prover's own input lookup answers.
    let funding_creation = tx
        .depends_on()
        .iter()
        .filter_map(|dep| {
            state
                .transaction(*dep)
                .and_then(|producer| producer.state().mined_height())
        })
        .max();

    let new_anchor_boundary = match funding_creation {
        // The funding note postdates the drawn boundary: it is not in that tree state and can
        // never be witnessed there. Re-draw from reality (see the doc block above).
        Some(funding_height) if funding_height > drawn_boundary => {
            let nu63_activation = params
                .activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu6_3)
                .ok_or(ProveError::Nu63NotActive)?;
            match scheduling::draw_anchor_boundary(
                scheduling::AnchorGrid::new(
                    committed,
                    scheduling::BlockSpacing::for_network(params),
                ),
                nu63_activation,
                funding_height,
                // A proof made now is for a transaction whose target height is one above the
                // scanned tip.
                TargetHeight::from(scanned_tip + 1),
                rng,
            ) {
                Some(fresh) => Some(fresh),
                // No boundary at or past the funding note's creation has settled yet: nothing
                // valid to draw, retry after further sync.
                None => return Ok(ProveOutcome::NotYetProvable),
            }
        }
        _ => None,
    };

    // Read before the PCZT parse ends the borrow of `tx`: the locks on the spent notes live
    // exactly as long as the transaction that spends them can still be mined.
    let lock_expiry_height = tx.expiry_height();

    let pczt =
        pczt::Pczt::parse(tx.pczt().ok_or(ProveError::NotReady(id))?).map_err(ProveError::Parse)?;
    // Retained for the lock step below: proving installs the spend witnesses, which is exactly the
    // marker `lock_spent_notes` reads to tell a real spend from a padding dummy.
    let unproven = pczt.clone();
    let anchor_boundary = if let Some(fresh) = new_anchor_boundary {
        state.set_transfer_anchor_boundary(id, fresh);
        fresh
    } else {
        drawn_boundary
    };

    match prover.prove_transfer(pczt, anchor_boundary) {
        Ok(proven) => {
            // The reservation is taken only once a broadcastable artifact exists: a proof that
            // fails takes no locks, and a lock that fails (a rival owner: another flow committed
            // to one of these notes first) discards the proof and leaves the transaction
            // `Signed`.
            let lock_owner = prover
                .lock_spent_notes(&unproven, lock_expiry_height)
                .map_err(ProveError::Prover)?;
            let bytes = proven.serialize().map_err(ProveError::Serialize)?;
            Ok(ProveOutcome::Proved(ProvedTransaction {
                id,
                pczt: bytes,
                lock_owner,
            }))
        }
        Err(ProveFailure::InputNotAvailable { nullifier, as_of }) => {
            Ok(interpret_input_not_available(state, id, nullifier, as_of))
        }
        Err(ProveFailure::Other(e)) => Err(ProveError::Prover(e)),
    }
}

/// Decide what a prover's membership-only "input not among the unspent set" observation means for
/// the transaction `id`, and record it when it is conclusive ([`mark_inputs_spent`]).
#[cfg(feature = "orchard")]
fn interpret_input_not_available(
    state: &mut MigrationState,
    id: MigrationTransferId,
    nullifier: [u8; 32],
    as_of: BlockHeight,
) -> ProveOutcome {
    match mark_inputs_spent(state, id, vec![nullifier], as_of) {
        Some(replan_required) => ProveOutcome::MarkedUnsatisfiable { replan_required },
        None => ProveOutcome::NotYetProvable,
    }
}

/// Mark the transaction `id` unsatisfiable if the absence of one of its inputs from the account's
/// unspent notes, observed as of `as_of`, proves that the input was spent. Returns
/// [`MigrationState::replan_required`] after the mark, or `None` when nothing can be concluded, in
/// which case `state` is unchanged. `nullifiers` holds the absent inputs' nullifiers, and is empty
/// when they are not known.
///
/// The observation alone cannot distinguish a SPENT input from one whose creating transaction the
/// wallet has not yet scanned. What separates the two is DEPENDENCY COVERAGE: if every transaction
/// this one waits on is mined at a height the wallet has already scanned past (`<= as_of`), the
/// input note was necessarily scanned, so its absence from the unspent set is positive evidence
/// that it was spent. A transaction with no dependencies is covered trivially — it spends notes
/// that were spendable when the migration was committed, hence long since scanned. Anything less
/// (a dependency mined above `as_of`, or an UNMINED dependency, which means the drive layer
/// offered this transaction before its inputs existed) concludes nothing: the conservative reading
/// is a retry, never a mark, since a false mark strands live value behind a durable observation
/// only a reorg can clear.
///
/// A conclusive observation is recorded through the ordinary satisfiability mutator
/// ([`MigrationState::record_satisfiability`]), so it marks and closes over the dependency graph
/// exactly as an oracle-driven one does. Its [`DuenessTargets`] argument judges expiry for the
/// closure's expired sources, and the pair is degenerate here — `as_of` IS a scanned frontier, so
/// `at(as_of + 1)` is the honest next-block judgment at the height this observation rests on, with
/// no estimate to accelerate anything by.
#[cfg(feature = "orchard")]
fn mark_inputs_spent(
    state: &mut MigrationState,
    id: MigrationTransferId,
    nullifiers: Vec<[u8; 32]>,
    as_of: BlockHeight,
) -> Option<bool> {
    let deps_covered = state
        .transaction(id)
        // A transaction the state does not hold is unreachable here — every caller locates it
        // first — and reads as uncovered rather than panicking, the same conservative reading a
        // dangling dependency gets below.
        .is_some_and(|tx| {
            tx.depends_on().iter().all(|dep| {
                state
                    .transaction(*dep)
                    .and_then(|d| d.state().mined_height())
                    .is_some_and(|mined| mined <= as_of)
            })
        });
    if !deps_covered {
        return None;
    }

    let targets = DuenessTargets::at(TargetHeight::from(as_of + 1));
    let spent = StepSatisfiability::Unsatisfiable {
        cause: UnsatisfiableCause::InputsSpent { nullifiers },
        as_of_height: as_of,
    };
    state.record_satisfiability(targets, &[(id, spent)]);
    Some(state.replan_required())
}

/// Prove a pre-signed migration PREPARATION transaction against a checkpoint at which its spent
/// notes are witnessable.
///
/// A preparation transaction carries no drawn
/// [`anchor_boundary`](MigrationTransaction::anchor_boundary) (it anchors to its already-mined
/// dependencies, not to a bucketed boundary), so the `anchor` height is supplied by the caller: it
/// proves a preparation once the notes it spends are mined and picks a checkpoint at or after that
/// (for example the current chain tip). It hands the stored PCZT and the `anchor` to
/// [`MigrationProver::prove_preparation`], which installs the source pool's anchor and every real
/// spend's witness against that checkpoint (through the PCZT `Updater` role) and proves the single
/// source-pool bundle. As for [`prove_transfer`], a successful proof is returned as
/// [`ProveOutcome::Proved`]'s [`ProvedTransaction`], which the caller hands to
/// [`PoolMigrationWrite::store_proved_transaction`]; nothing else moves the state to
/// [`Proved`](MigrationTxState::Proved).
///
/// A transaction not in [`Signed`](MigrationTxState::Signed) is rejected with
/// [`ProveError::NotReady`] rather than re-proved; a transfer is rejected with
/// [`ProveError::NotAPreparation`].
///
/// As for [`prove_transfer`], a prover reporting a spend ABSENT from the account's unspent set
/// ([`ProveFailure::InputNotAvailable`]) is answered with a [`ProveOutcome`] rather than an error,
/// under the same dependency-coverage rule — which a layer-0 preparation, depending on nothing,
/// satisfies vacuously: the notes it spends were spendable when the migration was committed, hence
/// long since scanned. The caller PERSISTS the outcome as for [`prove_transfer`], including after
/// [`MarkedUnsatisfiable`](ProveOutcome::MarkedUnsatisfiable), which changed the marks and the
/// dependency closure.
#[cfg(feature = "orchard")]
pub fn prove_preparation<P>(
    prover: &mut P,
    state: &mut MigrationState,
    id: MigrationTransferId,
    anchor: BlockHeight,
) -> Result<ProveOutcome, ProveError<P::Error>>
where
    P: MigrationProver,
{
    let tx = state
        .transaction(id)
        .ok_or(ProveError::UnknownTransaction(id))?;
    if !matches!(tx.kind(), MigrationTxKind::Preparation { .. }) {
        return Err(ProveError::NotAPreparation(id));
    }
    if !matches!(tx.state(), MigrationTxState::Signed) {
        return Err(ProveError::NotReady(id));
    }

    // Read before the PCZT parse ends the borrow of `tx`: the locks on the spent notes live exactly
    // as long as the preparation that spends them can still be mined.
    let lock_expiry_height = tx.expiry_height();

    let pczt =
        pczt::Pczt::parse(tx.pczt().ok_or(ProveError::NotReady(id))?).map_err(ProveError::Parse)?;
    // Retained for the lock step below: proving installs the spend witnesses, which is exactly the
    // marker `lock_spent_notes` reads to tell a real spend from a padding dummy.
    let unproven = pczt.clone();
    match prover.prove_preparation(pczt, anchor) {
        Ok(proven) => {
            // The reservation is taken only once a broadcastable artifact exists: a proof that
            // fails takes no locks, and a lock that fails (a rival owner: another flow committed
            // to one of these notes first) discards the proof and leaves the transaction
            // `Signed`.
            let lock_owner = prover
                .lock_spent_notes(&unproven, lock_expiry_height)
                .map_err(ProveError::Prover)?;
            let bytes = proven.serialize().map_err(ProveError::Serialize)?;
            Ok(ProveOutcome::Proved(ProvedTransaction {
                id,
                pczt: bytes,
                lock_owner,
            }))
        }
        Err(ProveFailure::InputNotAvailable { nullifier, as_of }) => {
            Ok(interpret_input_not_available(state, id, nullifier, as_of))
        }
        Err(ProveFailure::Other(e)) => Err(ProveError::Prover(e)),
    }
}

/// Why rebuilding an expired migration transfer failed.
#[cfg(feature = "orchard")]
#[derive(Debug)]
pub enum RebuildError<E> {
    /// No transaction with the given id belongs to the migration.
    UnknownTransaction(MigrationTransferId),
    /// The transaction is a preparation transaction, not a transfer. Only a transfer — a leaf of
    /// the dependency graph — is rebuilt this way (with a fresh boundary anchor and canonical
    /// expiry). An expired preparation has no single-transaction rebuild: its dependents'
    /// pre-signatures commit to the notes it would have minted, so its remediation (re-signing the
    /// affected subtree) is a follow-on slice.
    NotATransfer(MigrationTransferId),
    /// The transaction has not expired at the current chain tip, so there is nothing to rebuild: it is
    /// still valid, or it has already mined. Guards against reissuing a live transaction as a second,
    /// double-spending copy.
    NotExpired(MigrationTransferId),
    /// The transfer's inputs can never again all exist unspent on chain: it is itself marked
    /// [`unsatisfiable_at`](MigrationTransaction::unsatisfiable_at), or a transaction it depends on
    /// is. A rebuild re-spends the SAME funding note under a fresh anchor and expiry, so it cannot
    /// cure a missing input — nothing a rebuild produces could ever be mined either. The remedy is
    /// the migration-level replan ([`AdvanceStep::Replan`]): mark the migration superseded and
    /// re-plan its remaining balance.
    ///
    /// Reported in preference to [`NotExpired`](Self::NotExpired) and ahead of the expiry check,
    /// because a dead transfer is usually also an expired one, and the more specific condition is
    /// the one a caller must act on.
    ///
    /// [`AdvanceStep::Replan`]: crate::state::AdvanceStep::Replan
    Unsatisfiable(MigrationTransferId),
    /// The stored migration state is internally inconsistent: the denomination plan carries no crossing or
    /// funding value for this transfer's crossing index, or the transfer's persisted nullifier
    /// cache ([`MigrationTransaction::spend_nullifiers`]) does not hold exactly the one funding
    /// nullifier a transfer spends, or holds bytes that are not a nullifier.
    InconsistentPlan(alloc::string::String),
    /// The transfer's funding note — the EXACT note its expired PCZT spends, matched by nullifier
    /// among the wallet's spendable notes — is no longer available. It should still be unspent
    /// (the expired transfer never mined); if it is gone (spent outside the migration), the
    /// remaining balance must be re-planned instead of this part rebuilt. A different spendable
    /// note of coincidentally equal value is deliberately not substituted: denominations repeat,
    /// so it may be a sibling transfer's funding note, and spending it would make the rebuilt
    /// transfer a double-spend of that still-valid sibling.
    FundingNoteUnavailable(Zatoshis),
    /// NU6.3 is not active on this network, so there is no destination pool and no boundary grid to
    /// draw an anchor from.
    Nu63NotActive,
    /// No candidate anchor boundary exists for the rebuilt schedule (the same stale condition
    /// [`CommitError::StalePlan`] models at commit time): the migration must be re-planned.
    NoCandidateAnchor,
    /// The backend's anchor bucket grid has changed since this migration was committed. Rebuilding
    /// would draw the replacement transfer's anchor from the NEW grid while its siblings remain on
    /// the old one, leaving the migration anchored to two grids of which the wallet retains only
    /// one. The migration must be re-planned instead.
    AnchorIntervalMismatch {
        /// The grid the migration was committed under.
        committed: crate::scheduling::AnchorBucketInterval,
        /// The grid the backend schedules against now.
        configured: crate::scheduling::AnchorBucketInterval,
    },
    /// Building the fresh transfer PCZT failed, INCLUDING signing it anew with the authority the
    /// caller passed (an expired transfer's signature hash covers its expiry, so the rebuild must
    /// re-sign). [`BuildError::Balance`] when the funding note
    /// does not cover the crossing plus the fee in effect at the replacement's scheduled height;
    /// the remedy is to re-plan the migration.
    Build(crate::build::BuildError),
    /// The rebuilt transfer PCZT presents no well-formed set of real spends, so the real-spend
    /// nullifier cache ([`MigrationTransaction::spend_nullifiers`]) cannot be refreshed from it.
    RealSpends(crate::pczt_spends::RealSpendError),
    /// A built PCZT's transaction id could not be derived, so the transaction could not be
    /// identified for the life of the migration.
    TxId(crate::pczt_txid::TxIdError),
    /// Serializing the rebuilt PCZT failed.
    Serialize(pczt::EncodingError),
    /// A wallet backend operation (reading the account's key or its notes) failed. NOT signing:
    /// the spend authority is the caller's argument, not the backend's, so a failed signature is a
    /// [`Build`](Self::Build).
    Backend(E),
    /// The account's unified key ([`MigrationCrypto::ufvk`]) has no component in the crossing's
    /// source pool, so the replacement transfer cannot be built.
    NoSourceViewingKey,
    /// The account's unified key ([`MigrationCrypto::ufvk`]) has no component in the crossing's
    /// destination pool, so the replacement transfer cannot be built.
    NoDestinationViewingKey,
    /// The spending key passed to this call is not the account's, so the rebuilt transfer would be
    /// stored as signed while carrying no signature — see [`CommitError::WrongSpendAuthority`] for
    /// why signing cannot catch this. Refused before the replacement is built.
    WrongSpendAuthority,
}

#[cfg(feature = "orchard")]
impl<E: fmt::Display> fmt::Display for RebuildError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RebuildError::UnknownTransaction(id) => {
                write!(f, "no migration transaction with id {}", u32::from(*id))
            }
            RebuildError::NotATransfer(id) => write!(
                f,
                "transaction {} is a preparation transaction, not a transfer",
                u32::from(*id)
            ),
            RebuildError::NotExpired(id) => write!(
                f,
                "transaction {} has not expired; there is nothing to rebuild",
                u32::from(*id)
            ),
            RebuildError::Unsatisfiable(id) => write!(
                f,
                "transfer {}'s inputs can never again all exist unspent, so no rebuild can revive \
                 it; the migration must be re-planned",
                u32::from(*id)
            ),
            RebuildError::InconsistentPlan(m) => {
                write!(f, "the migration plan is internally inconsistent: {m}")
            }
            RebuildError::FundingNoteUnavailable(v) => write!(
                f,
                "the transfer's funding note (funding value {}) is no longer spendable; the \
                 remaining balance must be re-planned",
                u64::from(*v)
            ),
            RebuildError::Nu63NotActive => f.write_str("NU6.3 is not active on this network"),
            RebuildError::NoCandidateAnchor => f.write_str(
                "no candidate anchor boundary exists for the rebuilt schedule; the migration must \
                 be re-planned",
            ),
            RebuildError::AnchorIntervalMismatch {
                committed,
                configured,
            } => write!(
                f,
                "the migration was committed against a {}-block anchor bucket grid, but the backend \
                 now schedules against a {}-block grid; the migration must be re-planned",
                committed.block_count(),
                configured.block_count()
            ),
            RebuildError::Build(e) => write!(f, "rebuilding the transfer failed: {e}"),
            RebuildError::RealSpends(e) => {
                write!(f, "the rebuilt transfer has no real spends: {e}")
            }
            RebuildError::TxId(e) => {
                write!(f, "the rebuilt transfer has no derivable id: {e}")
            }
            RebuildError::Serialize(e) => {
                write!(f, "serializing the rebuilt transfer failed: {e:?}")
            }
            RebuildError::Backend(e) => write!(f, "wallet backend error: {e}"),
            RebuildError::NoSourceViewingKey => {
                f.write_str("the account has no key in the migration's source pool")
            }
            RebuildError::NoDestinationViewingKey => {
                f.write_str("the account has no key in the migration's destination pool")
            }
            RebuildError::WrongSpendAuthority => {
                f.write_str("the spending key is not the account's")
            }
        }
    }
}

#[cfg(feature = "orchard")]
impl<E: core::error::Error> core::error::Error for RebuildError<E> {}

/// Rebuild an EXPIRED migration transfer as an entirely NEW pre-signed transaction, signed anew
/// IN-PROCESS with the wallet's spend authority and stored back in the transfer's slot as
/// [`Signed`](MigrationTxState::Signed), with a fresh boundary anchor and canonical expiry and an
/// unchanged denomination.
///
/// A transfer can only be included in a block at or below its expiry height (ZIP 203); once the
/// chain passes it, the pre-signed transaction is dead and [`advance_migration`] surfaces it as
/// [`AdvanceStep::Rebuild`]. NOTHING of the expired artifact is reusable — the signature hash
/// covers the expiry height, so its signatures cannot authorize any rescheduled copy. This is
/// ZIP 318's expired-transaction handling: "a new transaction with a fresh anchor and expiry is
/// constructed for the affected part, with its denomination unchanged".
///
/// This function performs that reconstruction: it reschedules the part with a fresh delay chained
/// onto the end of the pending transfer schedule (onto the current tip, when nothing later is
/// pending — expiry is canonical, so transfers expire in cohorts, and successive rebuilds of a
/// cohort extend the schedule as a running sum rather than each drawing independently from the
/// tip), derives the new canonical expiry, draws a fresh boundary anchor, builds
/// a new transfer PCZT against the same funding note and crossing value, signs it anew, and
/// replaces the stored PCZT. Anchors and witnesses stay DEFERRED (ZIP 374): the fresh anchor is
/// installed at proving time, exactly as for an originally committed transfer. The replacement
/// pays the ZIP 317 fee in effect at its new scheduled height and returns the funding note's
/// surplus over the crossing plus that fee as one Orchard change output, recorded in
/// [`MigrationTransaction::orchard_change`]; a note that does not cover them is
/// [`RebuildError::Build`] with [`BuildError::Balance`].
///
/// Signing anew is what distinguishes this step from the other steps of driving a migration: of
/// proving, broadcasting and advancing, none needs the account's SPEND AUTHORITY, and this one
/// does — which is why `sk` is a parameter here and of no other drive step. (The other place it
/// is taken at all is [`commit_preparation`], which signs the whole run once, up front.) A
/// migration signed by an EXTERNAL (hardware or offline) signer uses
/// [`rebuild_expired_transfer_unsigned`] instead, which takes no authority and leaves the rebuilt
/// transfer awaiting the device's signature.
///
/// The funding note is recovered by IDENTITY, not by value: the expired PCZT's one real spend
/// reveals the note's nullifier, which is matched among the wallet's spendable Orchard notes. The
/// note is still unspent (the expired transfer never mined), so the rebuilt transfer re-spends
/// exactly it — never a different spendable note of coincidentally equal value, which (since
/// denominations repeat) could be a sibling transfer's funding note and would make the rebuild a
/// double-spend of that sibling. If the exact note is gone (spent outside the migration), this
/// returns [`RebuildError::FundingNoteUnavailable`] and the remaining balance should be re-planned
/// rather than this part rebuilt.
///
/// When the source pool fixes nullifiers only once a note is mined, a transfer funded by a note the
/// migration minted finds it by the output that minted it, as [`build_planned_transaction`] does,
/// and the transfer may have expired while still [`Planned`](MigrationTxState::Planned). Only such
/// a transfer yields an outcome other than [`BuildOutcome::Built`].
///
/// A transfer funded by a note that was already in the wallet finds it by its recorded nullifier, in
/// every source pool. If a reorg moved the note to another position and its nullifier depends on the
/// position, the rebuild returns [`RebuildError::FundingNoteUnavailable`].
///
/// The caller persists the updated state afterwards (`replace_migration`), exactly as after proving.
///
/// [`advance_migration`]: crate::satisfiability::advance_migration
/// [`AdvanceStep::Rebuild`]: crate::state::AdvanceStep::Rebuild
#[cfg(feature = "orchard")]
pub fn rebuild_expired_transfer<P, B, R>(
    params: &P,
    backend: &B,
    sk: &SourceSpendingKey<B::Crossing>,
    state: &mut MigrationState,
    id: MigrationTransferId,
    rng: &mut R,
) -> Result<BuildOutcome<()>, RebuildError<<B as MigrationBackend>::Error>>
where
    P: zcash_protocol::consensus::Parameters,
    B: MigrationCrypto,
    R: Rng + rand_core::CryptoRng,
{
    let signing = Signing::InProcess(sk);
    rebuild_expired_transfer_inner::<B::Crossing, _, _, _>(params, backend, state, id, rng, signing)
        .map(|outcome| outcome.map(|_| ()))
}

/// Rebuild an EXPIRED migration transfer for an EXTERNAL signer: construct the same entirely new
/// transaction as [`rebuild_expired_transfer`], but leave it UNSIGNED in the
/// [`AwaitingSignature`](MigrationTxState::AwaitingSignature) state and return it as an
/// [`UnsignedMigrationTx`] to route to the signing device (split device-sized sessions with
/// [`batch_unsigned_by_action_budget`]), mirroring [`build_preparation_unsigned`].
///
/// An expired transaction must be signed ANEW — its signature hash covers the expiry height — and
/// for an externally signed migration the spend authority is on the device, not in-process: the
/// rebuild therefore requires a new signing session, unlike proving and broadcasting. Nothing
/// here takes a spend authority, so nothing here can sign. After the device signs, call
/// [`MigrationState::apply_signature`] with the returned PCZT (matched by
/// [`UnsignedMigrationTx::id`]) to move the transfer to [`Signed`](MigrationTxState::Signed), and
/// persist with `replace_migration`. A replacement that returns Orchard change
/// ([`MigrationTransaction::orchard_change`]) presents TWO Orchard spends to sign — the real spend
/// and the zero-valued one paired with the change output — where one without change presents one.
#[cfg(feature = "orchard")]
pub fn rebuild_expired_transfer_unsigned<P, B, R>(
    params: &P,
    backend: &B,
    state: &mut MigrationState,
    id: MigrationTransferId,
    rng: &mut R,
) -> Result<BuildOutcome<UnsignedMigrationTx>, RebuildError<<B as MigrationBackend>::Error>>
where
    P: zcash_protocol::consensus::Parameters,
    B: MigrationCrypto,
    R: Rng + rand_core::CryptoRng,
{
    let signing = Signing::External;
    rebuild_expired_transfer_inner::<B::Crossing, _, _, _>(params, backend, state, id, rng, signing)
        .map(|outcome| {
            outcome.map(|BuiltPlanned { pczt, actions }| UnsignedMigrationTx { id, pczt, actions })
        })
}

/// Shared body of [`rebuild_expired_transfer`] (with [`Signing::InProcess`]) and
/// [`rebuild_expired_transfer_unsigned`] (which defers signing to an external signer), generic over
/// the crossing.
#[cfg(feature = "orchard")]
fn rebuild_expired_transfer_inner<C, P, B, R>(
    params: &P,
    backend: &B,
    state: &mut MigrationState,
    id: MigrationTransferId,
    rng: &mut R,
    signing: Signing<'_, SourceSpendingKey<C>>,
) -> Result<BuildOutcome<BuiltPlanned>, RebuildError<<B as MigrationBackend>::Error>>
where
    C: Crossing,
    P: zcash_protocol::consensus::Parameters,
    B: MigrationCrypto<Crossing = C>,
    R: Rng + rand_core::CryptoRng,
{
    // A rebuilt transfer draws a fresh anchor. If the backend's grid has moved since the commit,
    // that anchor would sit on a different grid from its siblings', leaving the migration anchored
    // to two grids of which the wallet retains only one — so the whole migration must be re-planned.
    // This invalidates every transfer, not just this one, so it is checked before any condition
    // specific to `id`.
    let sched_params = backend.scheduling_params();
    let committed_interval = state.anchor_bucket_interval();
    if committed_interval != sched_params.anchor_bucket_interval() {
        return Err(RebuildError::AnchorIntervalMismatch {
            committed: committed_interval,
            configured: sched_params.anchor_bucket_interval(),
        });
    }

    // The height of the next block this transfer could be mined into, against which expiry is judged.
    let target_height =
        TargetHeight::from(backend.chain_tip_height().map_err(RebuildError::Backend)? + 1);

    // Read everything the rebuild needs from the persisted state before the mutable borrow below.
    let tx = state
        .transaction(id)
        .ok_or(RebuildError::UnknownTransaction(id))?;
    let crossing = match tx.kind {
        MigrationTxKind::Transfer { crossing } => crossing,
        MigrationTxKind::Preparation { .. } => return Err(RebuildError::NotATransfer(id)),
    };
    // A transfer whose inputs are gone is beyond rebuilding, and that is checked BEFORE expiry: a
    // dead transfer is usually an expired one too, and answering `NotExpired` (or, worse,
    // rebuilding) would send the caller down a remedy that cannot work. The rebuild re-spends the
    // SAME funding note — recovered by identity from the nullifier cache below — so it cannot cure
    // a missing input, and its own dead dependency would leave it re-anchored to notes that never
    // arrive. `advance_migration` never surfaces such a transfer as `AdvanceStep::Rebuild`, but
    // `expired_transactions` is public and a consumer may drive the rebuild from it directly, so
    // the guard belongs here rather than only in the planning kernel.
    let dead_dependency = tx.depends_on.iter().any(|d| {
        state
            .transactions
            .iter()
            .any(|t| t.id == *d && t.unsatisfiable.is_some())
    });
    if tx.unsatisfiable.is_some() || dead_dependency {
        return Err(RebuildError::Unsatisfiable(id));
    }
    // Only an expired, not-yet-mined transfer is rebuilt (the same condition the state machine reports
    // as expired): a still-valid or already-mined transfer is a typed error, not a silently reissued
    // double spend.
    let expiry = u32::from(tx.expiry_height);
    let expired = !matches!(tx.state, MigrationTxState::Mined { .. })
        && expiry != 0
        && expiry < u32::from(target_height);
    if !expired {
        return Err(RebuildError::NotExpired(id));
    }
    // A late-bound transfer is funded by a note that the migration minted, and names it by the
    // output that minted it: it has no nullifier until it is built, so a planned one records none.
    let assignment = assign_notes(&state.preparation, &state.funding_notes());
    let is_late_bound = C::Source::NULLIFIER_BINDING != BindingTime::Plan
        && !assignment.producers(id, tx.kind).is_empty();
    if is_late_bound && !state.deps_mined(&tx.depends_on) {
        return Ok(BuildOutcome::NotYetBuildable);
    }
    let nu63_activation = params
        .activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu6_3)
        .ok_or(RebuildError::Nu63NotActive)?;
    // The candidate anchor set starts at or after the funding note's creation height: the height its
    // producing preparation mined, or the NU6.3 activation for a wallet note used directly (no
    // producer).
    let funding_creation = tx
        .depends_on
        .iter()
        .filter_map(|dep| state.transaction(*dep))
        .filter_map(|producer| match producer.state {
            MigrationTxState::Mined { height, .. } => Some(height),
            _ => None,
        })
        .max()
        .unwrap_or(nu63_activation);

    let crossing_value = *state
        .denominations
        .crossing_values()
        .get(crossing)
        .ok_or_else(|| {
            RebuildError::InconsistentPlan(format!("no crossing value for transfer {crossing}"))
        })?;
    let funding_value = *state
        .denominations
        .migration_outputs()
        .get(crossing)
        .ok_or_else(|| {
            RebuildError::InconsistentPlan(format!("no funding value for transfer {crossing}"))
        })?;

    let fvk = C::Source::viewing_key(INTERNAL, backend.ufvk())
        .cloned()
        .ok_or(RebuildError::NoSourceViewingKey)?;
    let destination_fvk = C::Destination::viewing_key(INTERNAL, backend.ufvk())
        .cloned()
        .ok_or(RebuildError::NoDestinationViewingKey)?;
    // Before the replacement is built or signed: the key that will sign must be the account's own
    // (see `RebuildError::WrongSpendAuthority`).
    if let Signing::InProcess(sk) = signing
        && C::Source::derive_viewing_key(INTERNAL, sk) != fvk
    {
        return Err(RebuildError::WrongSpendAuthority);
    }
    let account_derivation = backend
        .account_derivation()
        .map_err(RebuildError::Backend)?;
    let note = if is_late_bound {
        let ordinal = assignment.transfer_funding.get(crossing).copied().flatten();
        let resolved = resolve_planned_note::<C, _, _>(
            backend,
            state,
            id,
            &assignment,
            ordinal,
            funding_value,
        )?;
        match resolved {
            ControlFlow::Continue(note) => note,
            ControlFlow::Break(outcome) => return Ok(outcome),
        }
    } else {
        recorded_funding_note::<C, _>(backend, &fvk, &tx.spend_nullifiers, funding_value)?
    };

    // Reschedule the part by chaining a fresh delay onto the END of the pending transfer
    // schedule (ZIP 318 CUMULATIVE MUST), and derive its new canonical expiry and a fresh
    // boundary anchor for that schedule. The chain base is the latest scheduled height among the
    // still-pending transfers, clamped below by the target: expiry heights are canonical (a
    // shared grid), so transfers expire in COHORTS, and a wallet reopening past a shared expiry
    // rebuilds the whole cohort against one tip. Drawing every fresh delay from the tip itself
    // would make the cohort's heights i.i.d. around it — a burst whose leading gaps compress by
    // the cohort's size, exactly the linkable cluster the drawn delays exist to prevent —
    // whereas chaining extends the schedule by one drawn gap per rebuild. A lone rebuild
    // (nothing pending at or above the target) chains from the target itself, the memoryless
    // draw this arm has always made.
    let chain_base = state
        .transactions
        .iter()
        .filter(|t| {
            matches!(t.kind, MigrationTxKind::Transfer { .. })
                && !matches!(t.state, MigrationTxState::Mined { .. })
                && t.unsatisfiable.is_none()
        })
        .map(|t| t.scheduled_height)
        .max()
        .map_or(target_height, |latest| latest.max(target_height));
    let spacing = scheduling::BlockSpacing::for_network(params);
    let scheduled_height = scheduling::advance_target(
        &spacing,
        chain_base,
        sched_params.transfer_delay().draw(&mut *rng),
    );
    let expiry_height = scheduling::expiry_height(&spacing, scheduled_height);
    let anchor_boundary = scheduling::draw_anchor_boundary(
        scheduling::AnchorGrid::new(sched_params.anchor_bucket_interval(), spacing),
        nu63_activation,
        funding_creation,
        scheduled_height,
        rng,
    )
    .ok_or(RebuildError::NoCandidateAnchor)?;

    // Build the entirely new transfer against the same funding note and crossing value; anchors
    // and witnesses stay deferred (installed at proving time, ZIP 374). The expired artifact
    // contributes nothing: the new expiry is covered by the signature hash, so the transaction is
    // signed anew below (in-process) or by the external signer. It is priced at the height it is
    // expected to be mined — its new scheduled height, which lies at or above the target — and
    // the funding note's surplus over the crossing plus that fee returns to the Orchard pool.
    let (pczt, orchard_change) = build_transfer_pczt_with_change::<C, _, _>(
        &mut *rng,
        params,
        scheduled_height,
        expiry_height,
        &fvk,
        &destination_fvk,
        note,
        crossing_value,
        account_derivation.as_ref(),
        TransferChange::ReturnToSource,
    )
    .map_err(RebuildError::Build)?;
    // Refresh the nullifier cache from the rebuilt PCZT, for uniformity with the commit path. The
    // rebuild spends the same funding note, so for a plan-bound transfer it does not change.
    let spend_nullifiers = spend_nullifier_cache::<C>(&pczt).map_err(RebuildError::RealSpends)?;
    let network = params.network_type();
    let (pczt, txid, new_state) = finish_built_pczt::<C, _>(&mut *rng, pczt, network, signing)?;
    let stored_pczt = pczt.clone();

    // Replace the expired transaction's PCZT and reschedule it on the fresh schedule.
    let tx = state
        .transactions
        .iter_mut()
        .find(|t| t.id == id)
        .expect("the transaction was found above");
    tx.scheduled_height = scheduled_height;
    tx.expiry_height = expiry_height;
    tx.anchor_boundary = Some(anchor_boundary);
    // A rebuild is a genuinely DIFFERENT transaction — fresh anchor, fresh expiry, signed anew —
    // so the stored id is replaced rather than carried over. This is the only place it changes.
    tx.built = Some(BuiltTransaction {
        pczt: stored_pczt,
        txid,
        minted_outputs: Vec::new(),
    });
    tx.state = new_state;
    tx.spend_nullifiers = spend_nullifiers;
    tx.orchard_change = orchard_change;
    let actions = signer_actions(C::TRANSFER_SHAPE);
    Ok(BuildOutcome::Built(BuiltPlanned { pczt, actions }))
}

/// The encoded nullifiers of `pczt`'s real source-pool spends, as a [`MigrationTransaction`] records
/// them.
#[cfg(feature = "orchard")]
fn spend_nullifier_cache<C>(pczt: &pczt::Pczt) -> Result<Vec<[u8; 32]>, RealSpendError>
where
    C: Crossing,
{
    let nullifiers = C::Source::real_spend_nullifiers(INTERNAL, pczt)?;
    Ok(nullifiers
        .into_iter()
        .map(|nullifier| C::Source::nullifier_bytes(INTERNAL, nullifier))
        .collect())
}

/// The wallet note of `value` whose nullifier an expired transfer records as its one real spend.
#[cfg(feature = "orchard")]
fn recorded_funding_note<C, B>(
    backend: &B,
    fvk: &SourceKey<C>,
    spend_nullifiers: &[[u8; 32]],
    funding_value: Zatoshis,
) -> Result<SourceNote<C>, RebuildError<<B as MigrationBackend>::Error>>
where
    C: Crossing,
    B: MigrationCrypto<Crossing = C>,
{
    // Recover the funding note's IDENTITY from the transaction's persisted nullifier cache: its
    // one real spend's nullifier names the exact note this part is funded by. Denominations
    // repeat across a migration, so matching the wallet's spendable notes by value alone could
    // grab a sibling transfer's funding note and turn the rebuilt transfer into a double-spend of
    // that still-valid sibling. The CACHE, not the stored PCZT, is the authority: proving
    // replaces the stored bytes with the PROVEN PCZT, whose real spend carries an installed
    // witness, so the deferred-witness rule no longer identifies it there — while the cache is
    // extracted when the transfer is built, before any proof.
    let funding_nullifier = match spend_nullifiers {
        [nf] => C::Source::nullifier_from_bytes(INTERNAL, nf).ok_or_else(|| {
            RebuildError::InconsistentPlan(
                "the transfer's nullifier cache holds bytes that are not a nullifier".into(),
            )
        })?,
        _ => {
            return Err(RebuildError::InconsistentPlan(
                "the transfer's nullifier cache does not hold exactly one funding nullifier".into(),
            ));
        }
    };

    // The exact note must still be among the wallet's spendable notes; if it is gone (spent
    // outside the migration), the remaining balance must be re-planned rather than this part
    // rebuilt, so a different note of coincidentally equal value is deliberately NOT substituted.
    let spendable_values = backend
        .spendable_source_note_values()
        .map_err(RebuildError::Backend)?;
    for (index, value) in spendable_values.iter().enumerate() {
        if *value != funding_value {
            continue;
        }
        let candidate = backend
            .resolve_wallet_note(index)
            .map_err(RebuildError::Backend)?;
        if C::Source::nullifier(INTERNAL, fvk, &candidate) == Some(funding_nullifier) {
            return Ok(candidate);
        }
    }
    Err(RebuildError::FundingNoteUnavailable(funding_value))
}

/// How a freshly built migration PCZT is finished by the commit functions: signed in-process with
/// the spend authority the caller PASSED IN, or left unsigned for an external (hardware or
/// offline) signer.
///
/// The authority rides on the in-process variant rather than being held by the backend, which is
/// what makes "sign in process, with no key" unrepresentable: the two arms of this enum are
/// exactly the two things a caller can supply, and only one of them can sign.
///
/// It is the SPENDING key, not the spend-authorizing key derived from it, because the spending key
/// is what the account's viewing key can be checked against — see
/// [`CommitError::WrongSpendAuthority`]. The authorizing key is derived where the signing happens.
#[cfg(feature = "orchard")]
enum Signing<'a, K> {
    /// Sign each built PCZT here, with the spend authority of this spending key.
    InProcess(&'a K),
    /// Leave the PCZT unsigned for an external signer; the caller receives it to sign out of band.
    External,
}

// Derived `Clone`/`Copy` would require `K: Copy`; the variants hold only a reference.
#[cfg(feature = "orchard")]
impl<K> Clone for Signing<'_, K> {
    fn clone(&self) -> Self {
        *self
    }
}

#[cfg(feature = "orchard")]
impl<K> Copy for Signing<'_, K> {}

/// An UNSIGNED migration transaction PCZT to route to an external (hardware or offline) signer, paired
/// with the id that [`MigrationState::apply_signature`] uses to store the signed PCZT it returns as.
///
/// Produced by [`build_preparation_unsigned`]. The `(id, pczt)` pairing MUST survive the
/// round-trip to the signer, because `apply_signature` matches the returned signed PCZT back to
/// its transaction by id; [`batch_unsigned_by_action_budget`] splits a migration's worth of these
/// into device-sized signing sessions.
#[cfg(feature = "orchard")]
#[derive(Clone, Debug, Getters, CopyGetters)]
pub struct UnsignedMigrationTx {
    /// The transaction's id in the committed migration.
    #[getset(get_copy = "pub")]
    pub(crate) id: MigrationTransferId,
    /// The serialized UNSIGNED PCZT to sign out of band.
    #[getset(get = "pub")]
    pub(crate) pczt: Vec<u8>,
    /// The number of Orchard-family actions the signer processes for this transaction (its
    /// padded action count), so signing sessions can be bounded by a device's action budget
    /// (see [`batch_unsigned_by_action_budget`]).
    #[getset(get_copy = "pub")]
    pub(crate) actions: usize,
}

#[cfg(feature = "orchard")]
impl UnsignedMigrationTx {
    /// Take the id and the unsigned PCZT bytes (to route the bytes to the external signer while
    /// keeping the id to match the signed result back; see
    /// [`MigrationState::apply_signature`](crate::engine::MigrationState)).
    pub fn into_parts(self) -> (MigrationTransferId, Vec<u8>) {
        (self.id, self.pczt)
    }
}

/// Split unsigned migration transactions into SIGNING ROUNDS: consecutive batches, preserving the
/// given order (the commit functions emit topological order), each holding at most `budget` total
/// [`actions`](UnsignedMigrationTx::actions) — except that a batch always holds at least one
/// transaction, so a single transaction larger than the budget still gets a round of its own. This
/// is the order-preserving [`NextFit`](crate::signing_rounds::NextFit) packing; for the fewest
/// signer interactions, use [`MigrationPlan::group_unsigned`], which packs optimally with the plan's
/// transaction kinds.
///
/// Every transaction is fully built and independent at signing time (anchors and witnesses are
/// deferred to proving; nothing waits on the chain), so a round boundary reflects only the signer's
/// per-interaction capacity — a hardware device's action budget — and each round's results are
/// applied back with [`MigrationState::apply_signature`] in any order.
#[cfg(feature = "orchard")]
pub fn batch_unsigned_by_action_budget(
    unsigned: Vec<UnsignedMigrationTx>,
    budget: SigningRoundBudget,
) -> Vec<Vec<UnsignedMigrationTx>> {
    let cap = budget.max_actions() as usize;
    let mut rounds: Vec<Vec<UnsignedMigrationTx>> = Vec::new();
    let mut current: Vec<UnsignedMigrationTx> = Vec::new();
    let mut current_actions = 0usize;
    for tx in unsigned {
        if !current.is_empty() && current_actions.saturating_add(tx.actions) > cap {
            rounds.push(core::mem::take(&mut current));
            current_actions = 0;
        }
        current_actions = current_actions.saturating_add(tx.actions);
        current.push(tx);
    }
    if !current.is_empty() {
        rounds.push(current);
    }
    rounds
}

#[cfg(feature = "orchard")]
impl MigrationPlan {
    /// Group this plan's built UNSIGNED transactions into signing rounds bounded by `budget`, using
    /// the optimal [`MinRounds`] packing (fewest signer interactions). The `unsigned` come from
    /// [`build_preparation_unsigned`] in commit order; each is matched back to its round by
    /// [`UnsignedMigrationTx::id`], so the rounds reflect the SAME grouping the plan's
    /// [`signing_rounds`](Self::signing_rounds) preview showed the user. Prefer this to
    /// [`batch_unsigned_by_action_budget`] (which packs order-preserving, not optimally) when driving
    /// a real signer.
    pub fn group_unsigned(
        &self,
        unsigned: Vec<UnsignedMigrationTx>,
        budget: SigningRoundBudget,
    ) -> Vec<Vec<UnsignedMigrationTx>> {
        let rounds = self.signing_rounds(budget);
        let mut round_of: BTreeMap<u32, usize> = BTreeMap::new();
        for (i, round) in rounds.iter().enumerate() {
            for tx in round.transactions() {
                round_of.insert(u32::from(tx.id()), i);
            }
        }
        let mut buckets: Vec<Vec<UnsignedMigrationTx>> =
            (0..rounds.len()).map(|_| Vec::new()).collect();
        // Any unsigned transaction the plan did not enumerate (never expected) becomes its own
        // trailing round rather than being dropped.
        let mut leftover: Vec<UnsignedMigrationTx> = Vec::new();
        for tx in unsigned {
            match round_of.get(&u32::from(tx.id())) {
                Some(&i) => buckets[i].push(tx),
                None => leftover.push(tx),
            }
        }
        if !leftover.is_empty() {
            buckets.push(leftover);
        }
        buckets.retain(|b| !b.is_empty());
        buckets
    }
}

/// Why finishing a freshly built PCZT ([`finish_built_pczt`]) failed.
#[cfg(feature = "orchard")]
enum FinishError {
    /// Signing failed.
    Build(BuildError),
    /// The transaction id could not be derived.
    TxId(TxIdError),
    /// Serializing the PCZT failed.
    Serialize(pczt::EncodingError),
}

#[cfg(feature = "orchard")]
impl<E> From<FinishError> for CommitError<E> {
    fn from(error: FinishError) -> Self {
        match error {
            FinishError::Build(e) => CommitError::Build(e),
            FinishError::TxId(e) => CommitError::TxId(e),
            FinishError::Serialize(e) => CommitError::Serialize(e),
        }
    }
}

#[cfg(feature = "orchard")]
impl<E> From<FinishError> for RebuildError<E> {
    fn from(error: FinishError) -> Self {
        match error {
            FinishError::Build(e) => RebuildError::Build(e),
            FinishError::TxId(e) => RebuildError::TxId(e),
            FinishError::Serialize(e) => RebuildError::Serialize(e),
        }
    }
}

#[cfg(feature = "orchard")]
impl<E> From<FinishError> for BuildPlannedError<E> {
    fn from(error: FinishError) -> Self {
        match error {
            FinishError::Build(e) => BuildPlannedError::Build(e),
            FinishError::TxId(e) => BuildPlannedError::TxId(e),
            FinishError::Serialize(e) => BuildPlannedError::Serialize(e),
        }
    }
}

/// Serialize a freshly built PCZT for storage. For [`Signing::InProcess`], sign it with the
/// authority that variant carries and return the signed bytes as
/// [`Signed`](MigrationTxState::Signed); for [`Signing::External`], return the unsigned bytes as
/// [`AwaitingSignature`](MigrationTxState::AwaitingSignature) (the caller also routes a copy of
/// those bytes to the external signer).
///
/// Takes no backend: signing an already-built PCZT needs nothing from the wallet but the key and
/// its network, and both arrive with the request.
#[cfg(feature = "orchard")]
fn finish_built_pczt<C, R>(
    rng: &mut R,
    pczt: ::pczt::Pczt,
    network: NetworkType,
    signing: Signing<'_, SourceSpendingKey<C>>,
) -> Result<(Vec<u8>, TxId, MigrationTxState), FinishError>
where
    C: Crossing,
    R: Rng + rand_core::CryptoRng,
{
    // Derived BEFORE signing, which is the only order that makes sense: signing needs the txid to
    // build its signature hash, so the id exists ahead of either arm below and neither can change
    // it. A migration built for an external signer is therefore as identifiable as one signed in
    // process, and stays so once the returned signature is applied.
    let txid = crate::pczt_txid::pczt_txid(&pczt).map_err(FinishError::TxId)?;
    match signing {
        Signing::InProcess(sk) => {
            let signed =
                C::Source::sign(INTERNAL, rng, pczt, network, sk).map_err(FinishError::Build)?;
            let bytes = signed.serialize().map_err(FinishError::Serialize)?;
            Ok((bytes, txid, MigrationTxState::Signed))
        }
        Signing::External => {
            let bytes = pczt.serialize().map_err(FinishError::Serialize)?;
            Ok((bytes, txid, MigrationTxState::AwaitingSignature))
        }
    }
}

/// The Orchard-family actions a signer processes for a transaction of `shape`.
#[cfg(feature = "orchard")]
fn signer_actions(shape: crate::pools::shape::BundleShape) -> usize {
    usize::try_from(shape.orchard_family_actions()).unwrap_or(usize::MAX)
}

/// Where a note a migration transaction spends comes from.
#[cfg(feature = "orchard")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpendOrigin {
    /// A note already in the wallet, hence mined.
    Wallet,
    /// A note an earlier transaction of the same migration mints.
    Minted,
}

/// When every nullifier of a transaction spending notes of `origins` in the source pool of the
/// crossing `C` is fixed, and with them its signature: the join over its spends, where a wallet
/// note is fixed at [`BindingTime::Plan`] and a minted note at the pool's
/// [`NULLIFIER_BINDING`](crate::pools::Spendable::NULLIFIER_BINDING).
#[cfg(feature = "orchard")]
fn signing_time<C, I>(origins: I) -> BindingTime
where
    C: Crossing,
    I: IntoIterator<Item = SpendOrigin>,
{
    origins
        .into_iter()
        .map(|origin| match origin {
            SpendOrigin::Wallet => BindingTime::Plan,
            SpendOrigin::Minted => C::Source::NULLIFIER_BINDING,
        })
        .fold(BindingTime::Plan, BindingTime::join)
}

/// What one input of a preparation transaction spends, under the plan's note assignment: a wallet
/// note by its index into the spendable set, or a minted note by its ordinal.
#[cfg(feature = "orchard")]
#[derive(Clone, Copy)]
enum AssignedInput {
    Wallet {
        index: usize,
        value: Zatoshis,
    },
    Minted {
        ordinal: MintedOrdinal,
        value: Zatoshis,
    },
}

/// The inputs of `prep_tx`, in order, each `Prior` one paired with the ordinal `feeders` assigns
/// it. `feeders` holds one ordinal per `Prior` input, in input order.
///
/// # Errors
///
/// [`CommitError::InconsistentPlan`] when `feeders` holds fewer or more ordinals than `prep_tx`
/// has `Prior` inputs: the assignment then describes some other transaction.
#[cfg(feature = "orchard")]
fn assigned_inputs<E>(
    prep_tx: &PrepTransaction,
    feeders: &[MintedOrdinal],
) -> Result<Vec<AssignedInput>, CommitError<E>> {
    let mut feeders = feeders.iter().copied();
    let mut inputs = Vec::with_capacity(prep_tx.inputs().len());
    for input in prep_tx.inputs() {
        let assigned = match *input {
            PrepInput::Wallet { index, value } => AssignedInput::Wallet { index, value },
            PrepInput::Prior { value, .. } => {
                let ordinal = feeders.next().ok_or_else(|| {
                    CommitError::InconsistentPlan(
                        "the plan assigned fewer feeder notes than this transaction spends".into(),
                    )
                })?;
                AssignedInput::Minted { ordinal, value }
            }
        };
        inputs.push(assigned);
    }
    if feeders.next().is_some() {
        return Err(CommitError::InconsistentPlan(
            "the plan assigned more feeder notes than this transaction spends".into(),
        ));
    }
    Ok(inputs)
}

/// A minted-pool note as a spend claims it: its plaintext (`None` while its producer is deferred)
/// and where it comes from.
#[cfg(feature = "orchard")]
type ClaimedNote<C> = (Option<SourceNote<C>>, SpendOrigin);

/// The error for a transaction that commit is building but whose spend names a note minted by a
/// deferred producer: only a transaction whose spends bind late spends such a note, and those are
/// never built at commit.
#[cfg(feature = "orchard")]
fn unbuilt_producer<E>() -> CommitError<E> {
    CommitError::InconsistentPlan(
        "a transaction built at commit spends a note whose producer is deferred".into(),
    )
}

#[cfg(feature = "orchard")]
impl MigrationTransaction {
    /// A committed transaction that is not built yet: the plan's row, with the heights and (for a
    /// transfer) the anchor boundary commit drew for it.
    fn planned(
        row: &PlannedTx,
        scheduled_height: TargetHeight,
        expiry_height: BlockHeight,
        anchor_boundary: Option<BlockHeight>,
    ) -> Self {
        let id = row.id();
        let kind = row.kind();
        let depends_on = row.depends_on().to_vec();
        Self {
            id,
            kind,
            built: None,
            depends_on,
            scheduled_height,
            expiry_height,
            anchor_boundary,
            state: MigrationTxState::Planned,
            lock_owner: None,
            unsatisfiable: None,
            spend_nullifiers: Vec::new(),
            broadcast_failure_at: None,
            // Known only once built, at the fee in effect at its build height.
            orchard_change: None,
        }
    }
}

/// A spendable note recovered from an already-built preparation transaction, or a direct-funding
/// wallet note, tracked by the commit so a later transaction can spend it before it is mined. Its
/// signable plaintext is fixed at build time (its `rho` is the paired spend's nullifier and its
/// `rseed` is drawn by the builder); only its tree position awaits mining, and that matters only to
/// the proof (deferred to proving time, ZIP 374).
///
/// The commit's counterpart to the [`PlannedNote`] the plan works over, carrying the recovered
/// plaintext the plan has no way to know. The two sequences are grown in the same order, and the
/// commit spends out of this one BY [`MintedOrdinal`] — the position the PLAN assigned — never by
/// looking for a note of the right value. That is the whole mechanism: the note spent here is the
/// note the plan assigned, so it cannot be a different note than the one the transaction's recorded
/// dependency was derived from. `value` is checked against the plan's expectation and `consumed`
/// against a second claim, but only to catch the two sequences having diverged, which is a defect
/// in the plan rather than something to resolve.
///
/// A note minted by a transaction the commit defers (see [`signing_time`]) has no plaintext yet:
/// its entry holds the slot, so later ordinals still name the notes the plan assigned them.
#[cfg(feature = "orchard")]
struct MintedNote<N> {
    value: Zatoshis,
    note: Option<N>,
    origin: SpendOrigin,
    consumed: bool,
}

/// Commit a planned migration: build and pre-sign EVERY transaction — each preparation layer, in
/// topological order, then every transfer — in this one pass, and persist the whole committed
/// migration through the backend. Anchors and witnesses are deferred to proving time (ZIP 374), so
/// a spent note's plaintext is all the builder needs: layer 0 spends the wallet's own notes, and
/// each later layer's feeders and each transfer's funding note are recovered from the built (still
/// unmined) bundles of the transactions that mint them. Mining gates only the BROADCAST order,
/// which the state machine walks by dependencies and scheduled heights; nothing is ever signed in
/// a second session because of on-chain state.
///
/// For an EXTERNAL signer (a hardware wallet), use [`build_preparation_unsigned`] instead, which
/// builds the same transactions but leaves them unsigned for the device.
///
/// Refuses to overwrite a stored non-terminal migration
/// ([`CommitError::MigrationInProgress`]): a committed migration is resumed from the store, or
/// cancelled, never rebuilt over.
///
/// `params` is the network, `rng` a cryptographically secure RNG, and `replan_threshold` the
/// policy stamped on the committed migration (see [`MigrationState::replan_threshold`]) — pass
/// [`ReplanThreshold::DEFAULT`] absent a specific policy. `target_height` MUST be
/// `chain_tip_height() + 1` (post-NU6.3): it prices the preparation transactions and floors the
/// transfers' pricing height, and a plan is priced at that same height, so with any other value a
/// plan re-made at the same tip is reported stale again. Each transfer is built at the later of
/// its scheduled height and `target_height`, paying the fee in effect there and returning the
/// funding note's surplus as one Orchard change output ([`MigrationTransaction::orchard_change`]);
/// a plan whose transfer fee buffer is not the canonical crossing fee at `target_height` is
/// [`CommitError::StalePlan`].
///
/// `sk` is the account's spending key in the source pool, and every transaction of the run is
/// signed with its spend authority before this returns. It is an argument rather than something
/// `backend` holds so that a wallet need not keep the key reachable in order to plan, build or
/// store a migration: the key is live for this call. A caller holding the account's
/// `UnifiedSpendingKey` passes its component in the source pool, such as `usk.orchard()`; a caller
/// that has no key (a watch-only account, or one whose key is on a device) uses
/// [`build_preparation_unsigned`], which takes none and hands the unsigned transactions out to be
/// signed elsewhere.
///
/// It is the SPENDING key rather than the spend-authorizing key derived from it so that this call
/// can check it is the ACCOUNT's: the full viewing key it derives to is compared against the one
/// `backend` reports, and a mismatch is [`CommitError::WrongSpendAuthority`], refused before
/// anything is built. Nothing here retains either key.
#[cfg(feature = "orchard")]
pub fn commit_preparation<P, B, R>(
    params: &P,
    target_height: TargetHeight,
    backend: &mut B,
    sk: &SourceSpendingKey<<B as MigrationBackend>::Crossing>,
    plan: &MigrationPlan,
    rng: &mut R,
    replan_threshold: ReplanThreshold,
) -> Result<MigrationState, CommitError<<B as MigrationBackend>::Error>>
where
    P: zcash_protocol::consensus::Parameters + Clone,
    B: MigrationCrypto
        + PoolMigrationRead<
            Error = <B as MigrationBackend>::Error,
            Crossing = <B as MigrationBackend>::Crossing,
        > + PoolMigrationWrite,
    <B as MigrationBackend>::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    commit_preparation_inner::<<B as MigrationBackend>::Crossing, _, _, _>(
        params,
        target_height,
        backend,
        plan,
        rng,
        Signing::InProcess(sk),
        replan_threshold,
    )
    .map(|output| output.state)
}

/// Commit a planned migration for an EXTERNAL signer: build EVERY transaction exactly as
/// [`commit_preparation`] does, but leave them UNSIGNED (in the
/// [`AwaitingSignature`](MigrationTxState::AwaitingSignature) state), persist the committed
/// migration, and return the state together with the unsigned PCZTs, in topological order, to
/// route to the signing device — split them into device-sized sessions with
/// [`batch_unsigned_by_action_budget`].
///
/// After the device signs, call [`MigrationState::apply_signature`] for each returned PCZT (matched by
/// [`UnsignedMigrationTx::id`]) to move it to [`Signed`](MigrationTxState::Signed), persist with
/// `replace_migration`, and drive the broadcasts through the normal state machine (proving remains a
/// consumer responsibility, at broadcast time).
///
/// `params`, `rng` and `replan_threshold` are as for [`commit_preparation`], and `target_height`
/// carries the same contract: it MUST be `chain_tip_height() + 1`, and a plan whose transfer fee
/// buffer is not the canonical crossing fee there is [`CommitError::StalePlan`]. A transfer that
/// returns Orchard change ([`MigrationTransaction::orchard_change`]) presents TWO Orchard spends to
/// sign — the real spend and the zero-valued one paired with the change output — where one without
/// change presents one; its [`UnsignedMigrationTx::actions`] is unchanged.
#[cfg(feature = "orchard")]
pub fn build_preparation_unsigned<P, B, R>(
    params: &P,
    target_height: TargetHeight,
    backend: &mut B,
    plan: &MigrationPlan,
    rng: &mut R,
    replan_threshold: ReplanThreshold,
) -> Result<(MigrationState, Vec<UnsignedMigrationTx>), CommitError<<B as MigrationBackend>::Error>>
where
    P: zcash_protocol::consensus::Parameters + Clone,
    B: MigrationCrypto
        + PoolMigrationRead<
            Error = <B as MigrationBackend>::Error,
            Crossing = <B as MigrationBackend>::Crossing,
        > + PoolMigrationWrite,
    <B as MigrationBackend>::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    commit_preparation_inner::<<B as MigrationBackend>::Crossing, _, _, _>(
        params,
        target_height,
        backend,
        plan,
        rng,
        Signing::External,
        replan_threshold,
    )
    .map(|output| (output.state, output.unsigned))
}

/// Shared body of [`commit_preparation`] (with [`Signing::InProcess`]) and
/// [`build_preparation_unsigned`] (with [`Signing::External`]). Layer-0 transactions are finished via
/// [`finish_built_pczt`]; the returned `Vec<UnsignedMigrationTx>` is empty for the in-process path.
///
/// A transaction is built and signed here only when its spends bind at
/// [`BindingTime::Plan`] ([`signing_time`]); one spending a note that a migration transaction
/// mints, along a crossing whose source fixes such a nullifier only once the note is mined, is
/// committed [`Planned`](MigrationTxState::Planned) instead, with no artifact. For the Orchard
/// source every spend binds at plan, so everything is built here.
#[cfg(feature = "orchard")]
fn commit_preparation_inner<C, P, B, R>(
    params: &P,
    target_height: TargetHeight,
    backend: &mut B,
    plan: &MigrationPlan,
    rng: &mut R,
    signing: Signing<'_, SourceSpendingKey<C>>,
    replan_threshold: ReplanThreshold,
) -> Result<CommitOutput<SourceNote<C>>, CommitError<<B as MigrationBackend>::Error>>
where
    C: Preparable,
    P: zcash_protocol::consensus::Parameters + Clone,
    B: MigrationCrypto<Crossing = C>
        + PoolMigrationRead<Error = <B as MigrationBackend>::Error, Crossing = C>
        + PoolMigrationWrite,
    R: Rng + rand_core::CryptoRng,
{
    // The run's shape — which transaction gets which id, what each waits on, when each is
    // scheduled, and which minted note each spends — is decided ONCE, by the plan, and the build
    // below reads it. The rows are the same list a consumer previews for consent, so what is
    // committed is literally what was shown; the note assignment travels with them, so the note a
    // transaction spends here is the one the row's dependency was derived from.
    let planned = plan.planned_run().into_buildable()?;
    // A plan buffered for a different fee schedule than the one in effect at `target_height` is
    // refused whole, before anything is built or signed: its funding notes would under- or
    // over-fund every transfer. Only the buffer is compared; the preparation fee follows the same
    // schedule.
    let transfer_fee_buffer = canonical_transfer_fee::<C, P>(params, target_height)
        .map_err(|e| CommitError::Build(crate::build::BuildError::Build(format!("fee: {e}"))))?;
    if plan.denominations().note_fee_buffer() != transfer_fee_buffer {
        return Err(CommitError::StalePlan);
    }
    let mut committer =
        Committer::<C, _, _, _>::start(params, target_height, backend, rng, signing)?;
    committer.build_preparation_layers(plan, &planned)?;
    committer.add_direct_funding(plan)?;
    committer.build_transfers(plan, &planned)?;
    // `into_state` consumes the committer, releasing its `&mut backend` reborrow, so the store
    // write below can borrow `backend` again.
    let output = committer.into_state(plan, replan_threshold);
    backend
        .replace_migration(&output.state)
        .map_err(CommitError::Backend)?;
    Ok(output)
}

/// Commit a planned migration in-process (as [`commit_preparation`]) and additionally return each
/// transfer paired with the funding note it spends. The funding notes are what a prover needs to
/// locate each transfer's spend in the wallet's Orchard commitment tree at proving time; a
/// production consumer recovers them from its own scanned note store, so this entry point exists
/// for tests (and downstream test harnesses) that drive real proving without a scanning wallet.
///
/// `replan_threshold` is the policy stamped on the committed migration (see
/// [`MigrationState::replan_threshold`]) — pass [`ReplanThreshold::DEFAULT`] absent a specific
/// policy; the other parameters are as [`commit_preparation`]'s, including `sk`, the account's
/// spending key in the source pool, with whose authority every transaction of the run is signed
/// before this returns, and which is checked against the account's viewing key first.
#[cfg(all(feature = "orchard", any(test, feature = "test-dependencies")))]
pub fn commit_preparation_with_funding<P, B, R>(
    params: &P,
    target_height: TargetHeight,
    backend: &mut B,
    sk: &SourceSpendingKey<<B as MigrationBackend>::Crossing>,
    plan: &MigrationPlan,
    rng: &mut R,
    replan_threshold: ReplanThreshold,
) -> Result<
    FundedCommit<<B as MigrationBackend>::Crossing>,
    CommitError<<B as MigrationBackend>::Error>,
>
where
    P: zcash_protocol::consensus::Parameters + Clone,
    B: MigrationCrypto
        + PoolMigrationRead<
            Error = <B as MigrationBackend>::Error,
            Crossing = <B as MigrationBackend>::Crossing,
        > + PoolMigrationWrite,
    <B as MigrationBackend>::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    commit_preparation_inner::<<B as MigrationBackend>::Crossing, _, _, _>(
        params,
        target_height,
        backend,
        plan,
        rng,
        Signing::InProcess(sk),
        replan_threshold,
    )
    .map(|output| (output.state, output.transfer_funding))
}

/// Hosts the shared mutable state that building a whole committed migration threads through its
/// stages: the accumulating `transactions`/`unsigned` outputs, and the `minted` pool of notes that
/// already-built preparation transactions (and direct-funding wallet notes) mint for later spends.
/// Owning the backend, rng, and resolved `fvk` lets each stage of [`commit_preparation_inner`] be a
/// method: [`Committer::start`] then [`Committer::build_preparation_layers`],
/// [`Committer::add_direct_funding`], [`Committer::build_transfers`], and finally
/// [`Committer::into_state`], which consumes the committer and returns the assembled state
/// (releasing the `&mut backend` reborrow so the caller can persist it).
///
/// It holds NO ids, dependency sets or scheduled heights of its own: those come from
/// [`MigrationPlan::planned_transactions`], whose rows each build stage walks. `plan` and those
/// rows are deliberately NOT fields: passing them as method parameters avoids borrowing `self`
/// both immutably (to read them) and mutably (to call the note resolvers) at once.
#[cfg(feature = "orchard")]
struct Committer<'a, C, P, B, R>
where
    C: Crossing,
{
    params: &'a P,
    target_height: TargetHeight,
    backend: &'a mut B,
    rng: &'a mut R,
    signing: Signing<'a, SourceSpendingKey<C>>,
    fvk: SourceKey<C>,
    /// The account's key in the destination pool, to whose internal address every transfer pays.
    destination_fvk: DestinationKey<C>,
    /// The ZIP 32 account every built transaction's spends are stamped with, so an external Signer
    /// can identify them. Resolved once in [`Committer::start`], alongside `fvk`.
    account_derivation: Option<AccountDerivation>,
    transactions: Vec<MigrationTransaction>,
    unsigned: Vec<UnsignedMigrationTx>,
    minted: Vec<MintedNote<SourceNote<C>>>,
    /// Each transfer paired with the funding note it spends, captured as the transfer is built.
    /// The commit path already recovers every funding note's plaintext to build the transfer; a
    /// prover needs it at proving time to locate the note in the wallet's commitment tree (in
    /// production the wallet finds it by nullifier in its own note store). Surfaced through
    /// [`commit_preparation_with_funding`]; the normal commit path drops it.
    #[cfg_attr(
        not(all(feature = "orchard", any(test, feature = "test-dependencies"))),
        doc = "",
        doc = "[`commit_preparation_with_funding`]: self"
    )]
    transfer_funding: Vec<(MigrationTransferId, SourceNote<C>)>,
}

#[cfg(feature = "orchard")]
impl<'a, C, P, B, R> Committer<'a, C, P, B, R>
where
    C: Preparable,
    P: zcash_protocol::consensus::Parameters + Clone,
    B: MigrationCrypto<Crossing = C>
        + PoolMigrationRead<Error = <B as MigrationBackend>::Error, Crossing = C>
        + PoolMigrationWrite,
    R: Rng + rand_core::CryptoRng,
{
    /// Open a commit: guard against overwriting a live migration, resolve the account's Orchard FVK,
    /// and initialize the empty accumulators.
    fn start(
        params: &'a P,
        target_height: TargetHeight,
        backend: &'a mut B,
        rng: &'a mut R,
        signing: Signing<'a, SourceSpendingKey<C>>,
    ) -> Result<Self, CommitError<<B as MigrationBackend>::Error>> {
        // A committed migration is resumed from the store (or cancelled), never rebuilt over (see
        // [`MigrationState::is_terminal`]): checked FIRST, before any signing work, so a crashed or
        // re-run consumer cannot orphan in-flight pre-signed transactions by re-committing.
        if backend
            .get_migration()
            .map_err(CommitError::Backend)?
            .is_some_and(|existing| !existing.is_terminal())
        {
            return Err(CommitError::MigrationInProgress);
        }

        let fvk = C::Source::viewing_key(INTERNAL, backend.ufvk())
            .cloned()
            .ok_or(CommitError::NoSourceViewingKey)?;
        let destination_fvk = C::Destination::viewing_key(INTERNAL, backend.ufvk())
            .cloned()
            .ok_or(CommitError::NoDestinationViewingKey)?;
        // Before ANYTHING is built or signed: the key that will sign must be the account's own.
        // See `CommitError::WrongSpendAuthority` for why this cannot be left to signing time.
        if let Signing::InProcess(sk) = signing
            && C::Source::derive_viewing_key(INTERNAL, sk) != fvk
        {
            return Err(CommitError::WrongSpendAuthority);
        }
        let account_derivation = backend.account_derivation().map_err(CommitError::Backend)?;

        Ok(Self {
            params,
            target_height,
            backend,
            rng,
            signing,
            fvk,
            destination_fvk,
            account_derivation,
            transactions: Vec::new(),
            unsigned: Vec::new(),
            minted: Vec::new(),
            transfer_funding: Vec::new(),
        })
    }

    /// Resolve the notes a preparation transaction spends: wallet notes from the backend (checking
    /// each against its planned value), and minted notes by the ORDINAL the plan assigned (marking
    /// each consumed).
    ///
    /// Indexing rather than searching by value is what makes the note spent here the note the plan
    /// assigned: a search could land on a different note of the same value than the plan's walk
    /// did, and the transaction's recorded dependency comes from the plan's walk.
    fn resolve_prep_spends(
        &mut self,
        inputs: &[AssignedInput],
    ) -> Result<Vec<SourceNote<C>>, CommitError<<B as MigrationBackend>::Error>> {
        let mut spends = Vec::with_capacity(inputs.len());
        for input in inputs {
            match *input {
                AssignedInput::Wallet { index, value } => {
                    let note = self
                        .backend
                        .resolve_wallet_note(index)
                        .map_err(CommitError::Backend)?;
                    // The plan captured this note by its index into the spendable set at
                    // PLANNING time; any receipt or spend since then shifts the indices,
                    // so a resolved note whose value differs from the planned one means
                    // the plan is stale — caught here as a typed error rather than as an
                    // opaque balance failure (or, for an equal-valued interloper, a
                    // silently signed spend of a note the plan reserved elsewhere).
                    if C::Source::note_value(INTERNAL, &note).ok() != Some(value) {
                        return Err(CommitError::StalePlan);
                    }
                    spends.push(note);
                }
                AssignedInput::Minted { ordinal, value } => {
                    // A feeder minted by an earlier layer, recovered when that layer was
                    // built above (the plan's layers are in topological order).
                    let (note, _) = self.claim_minted(ordinal, value)?;
                    let note = note.ok_or_else(unbuilt_producer)?;
                    spends.push(note);
                }
            }
        }
        Ok(spends)
    }

    /// Where the minted note at `ordinal` comes from, read without claiming it.
    fn minted_origin(
        &self,
        ordinal: MintedOrdinal,
    ) -> Result<SpendOrigin, CommitError<<B as MigrationBackend>::Error>> {
        self.minted
            .get(ordinal.0)
            .map(|minted| minted.origin)
            .ok_or_else(|| {
                CommitError::InconsistentPlan(format!(
                    "the plan claims minted note {} but only {} have been minted",
                    ordinal.0,
                    self.minted.len(),
                ))
            })
    }

    /// The origin of every note `inputs` spends, in order. Reads the assignment and the minted pool
    /// only, so the commit can decide when the transaction can be signed before resolving any note.
    fn prep_spend_origins(
        &self,
        inputs: &[AssignedInput],
    ) -> Result<Vec<SpendOrigin>, CommitError<<B as MigrationBackend>::Error>> {
        inputs
            .iter()
            .map(|input| match *input {
                AssignedInput::Wallet { .. } => Ok(SpendOrigin::Wallet),
                AssignedInput::Minted { ordinal, .. } => self.minted_origin(ordinal),
            })
            .collect()
    }

    /// The recovered plaintext of the minted note at `ordinal` (`None` while its producer is
    /// deferred), with its origin, marked consumed.
    ///
    /// The plan assigned this ordinal to this spend, so the checks are on the POOL agreeing with
    /// the plan, not on finding a note: an out-of-range ordinal, a note of the wrong value, or one
    /// a previous spend already took all mean the plan's sequence and the built one have diverged,
    /// which is a defect in the plan rather than a condition to recover from.
    fn claim_minted(
        &mut self,
        ordinal: MintedOrdinal,
        value: Zatoshis,
    ) -> Result<ClaimedNote<C>, CommitError<<B as MigrationBackend>::Error>> {
        let so_far = self.minted.len();
        let minted = self.minted.get_mut(ordinal.0).ok_or_else(|| {
            CommitError::InconsistentPlan(format!(
                "the plan claims minted note {} but only {so_far} have been minted",
                ordinal.0,
            ))
        })?;
        if minted.consumed {
            return Err(CommitError::InconsistentPlan(format!(
                "the plan claims minted note {} twice",
                ordinal.0
            )));
        }
        if minted.value != value {
            return Err(CommitError::InconsistentPlan(format!(
                "the plan claims minted note {} for a spend of {} zatoshis, but it holds {}",
                ordinal.0,
                u64::from(value),
                u64::from(minted.value),
            )));
        }
        minted.consumed = true;
        Ok((minted.note.clone(), minted.origin))
    }

    /// Build and pre-sign every preparation transaction `planned` names, in the order it names
    /// them (which is layer by layer in topological order), growing the `minted` pool with each
    /// transaction's recovered spendable outputs.
    ///
    /// `planned` is the plan's own [`BuildableRun`], and it — not this loop — decides each
    /// transaction's id, what it depends on, when it is scheduled, and which minted notes it
    /// spends. Each row's [`Preparation`](MigrationTxKind::Preparation) kind carries the
    /// `[layer][index]` coordinates this looks the plan's transaction up by, so the planned rows
    /// drive the walk and the plan answers what to build.
    fn build_preparation_layers(
        &mut self,
        plan: &MigrationPlan,
        planned: &BuildableRun,
    ) -> Result<(), CommitError<<B as MigrationBackend>::Error>> {
        for (position, planned_tx) in planned.rows.iter().enumerate() {
            let (layer, index) = match planned_tx.kind() {
                MigrationTxKind::Preparation { layer, index } => (layer, index),
                // The transfers, which `planned` lists after every preparation transaction, are
                // built by `build_transfers` once the notes funding them exist.
                MigrationTxKind::Transfer { .. } => continue,
            };
            let prep_tx = plan
                .preparation()
                .layers()
                .get(layer)
                .and_then(|prep_layer| prep_layer.get(index))
                .ok_or_else(|| {
                    CommitError::InconsistentPlan(format!(
                        "the plan has no preparation transaction at layer {layer} index {index}"
                    ))
                })?;
            let id = planned_tx.id();
            let depends_on = planned_tx.depends_on().to_vec();
            // The preparation rows come first and in order, so a preparation row's position is
            // its index into the plan's per-transaction feeder assignment.
            let feeders = planned.prep_feeders.get(position).ok_or_else(|| {
                CommitError::InconsistentPlan(format!(
                    "the plan assigns no feeder notes to preparation transaction {position}"
                ))
            })?;

            // When this transaction can be signed is a property of what it spends, known from the
            // plan alone: decided before any note is resolved.
            let inputs = assigned_inputs(prep_tx, feeders)?;
            let origins = self.prep_spend_origins(&inputs)?;

            // The drawn preparation schedule temporally decouples the transactions of a layer
            // from one another (see `MigrationPlan::prep_schedule`). The expiry the
            // pre-signature commits to must match that schedule, not the build height: the
            // canonical rolling window at the scheduled height. A plan holding no drawn height
            // for a transaction it contains is malformed — `planned` reports the absence rather
            // than dropping the transaction, and this is where it is refused.
            let scheduled_height = planned_tx.scheduled_height().ok_or_else(|| {
                CommitError::InconsistentPlan(format!(
                    "preparation schedule has no entry for layer {layer} transaction {index}"
                ))
            })?;
            let expiry_height = crate::scheduling::expiry_height(
                &crate::scheduling::BlockSpacing::for_network(self.params),
                scheduled_height,
            );

            if signing_time::<C, _>(origins) != BindingTime::Plan {
                self.defer_preparation(
                    planned_tx,
                    prep_tx,
                    &inputs,
                    scheduled_height,
                    expiry_height,
                )?;
                continue;
            }
            let spends = self.resolve_prep_spends(&inputs)?;

            // The field accesses `self.params`/`self.fvk`/`self.account_derivation`/`self.rng`
            // are DISJOINT, so the borrow checker accepts them together here — as long as no
            // whole-`self` method call (like `resolve_prep_spends` above) is interleaved.
            let (pczt, placed) = build_prep_tx_for::<C, _, _>(
                self.params,
                self.target_height,
                expiry_height,
                &self.fvk,
                spends,
                prep_tx.outputs(),
                self.account_derivation.as_ref(),
                &mut *self.rng,
            )
            .map_err(CommitError::Build)?;

            // Grow the minted pool with this transaction's recovered spendable outputs, in the
            // order the plan declares them, which is the order `planned` assumed when it decided
            // which crossing each note funds. Change outputs are excluded: they stay in the source
            // pool and must never be matched to a feeder or funding request of a coincidentally
            // equal value.
            let mut minted_outputs = Vec::new();
            for (position, output, note) in placed {
                match output {
                    PrepOutput::Funding(value) | PrepOutput::Intermediate(value) => {
                        minted_outputs.push(position);
                        self.minted.push(MintedNote {
                            value,
                            note: Some(note),
                            origin: SpendOrigin::Minted,
                            consumed: false,
                        });
                    }
                    PrepOutput::Change(_) => {}
                }
            }

            // Cache the real-spend nullifiers off the built PCZT before it is consumed by
            // signing/serialization, so the feature-free state machine never re-parses the
            // stored bytes.
            let spend_nullifiers =
                spend_nullifier_cache::<C>(&pczt).map_err(CommitError::RealSpends)?;
            let network = self.params.network_type();
            let (bytes, txid, tx_state) =
                finish_built_pczt::<C, _>(&mut *self.rng, pczt, network, self.signing)?;
            if matches!(self.signing, Signing::External) {
                self.unsigned.push(UnsignedMigrationTx {
                    id,
                    pczt: bytes.clone(),
                    actions: signer_actions(C::PREPARATION_SHAPE),
                });
            }
            self.transactions.push(MigrationTransaction {
                id,
                kind: planned_tx.kind(),
                built: Some(BuiltTransaction {
                    pczt: bytes,
                    txid,
                    minted_outputs,
                }),
                depends_on,
                scheduled_height,
                expiry_height,
                anchor_boundary: None,
                state: tx_state,
                // The engine does not yet acquire locks; a later slice that draws a
                // `LockOwner` for the commit would set this here.
                lock_owner: None,
                // A freshly committed transaction carries no spent-input observation.
                unsatisfiable: None,
                spend_nullifiers,
                // Nor a rejected broadcast: it has not been broadcast at all.
                broadcast_failure_at: None,
                // Its outputs are all planned Orchard notes; only a transfer returns change.
                orchard_change: None,
            });
        }
        Ok(())
    }

    /// Record preparation transaction `prep_tx` as [`Planned`](MigrationTxState::Planned): its
    /// spends bind only once the notes they spend are mined, so it is built later. Its feeders are
    /// claimed, so no other transaction can be assigned them, and each note it will mint for a
    /// later transaction takes its slot in the minted pool without a plaintext, so the ordinals the
    /// plan assigned after it still name their notes.
    ///
    /// A deferred transaction that also spends a WALLET note is refused: a wallet note is named by
    /// its index into the spendable set at planning time, which does not survive until the
    /// transaction is built.
    fn defer_preparation(
        &mut self,
        planned_tx: &PlannedTx,
        prep_tx: &PrepTransaction,
        inputs: &[AssignedInput],
        scheduled_height: TargetHeight,
        expiry_height: BlockHeight,
    ) -> Result<(), CommitError<<B as MigrationBackend>::Error>> {
        for input in inputs {
            match *input {
                AssignedInput::Wallet { .. } => {
                    return Err(CommitError::InconsistentPlan(
                        "a transaction whose spends bind late also spends a wallet note".into(),
                    ));
                }
                AssignedInput::Minted { ordinal, value } => {
                    self.claim_minted(ordinal, value)?;
                }
            }
        }
        for output in prep_tx.outputs() {
            match output {
                PrepOutput::Funding(value) | PrepOutput::Intermediate(value) => {
                    self.minted.push(MintedNote {
                        value: *value,
                        note: None,
                        origin: SpendOrigin::Minted,
                        consumed: false,
                    });
                }
                PrepOutput::Change(_) => {}
            }
        }
        let transaction =
            MigrationTransaction::planned(planned_tx, scheduled_height, expiry_height, None);
        self.transactions.push(transaction);
        Ok(())
    }

    /// Add the direct-funding wallet notes (already exactly a funding value; no preparation
    /// transaction mints them) to the `minted` pool the transfers draw from.
    fn add_direct_funding(
        &mut self,
        plan: &MigrationPlan,
    ) -> Result<(), CommitError<<B as MigrationBackend>::Error>> {
        for &(wallet_index, value) in plan.preparation().direct_funding_notes() {
            let note = self
                .backend
                .resolve_wallet_note(wallet_index)
                .map_err(CommitError::Backend)?;
            if C::Source::note_value(INTERNAL, &note).ok() != Some(value) {
                return Err(CommitError::StalePlan);
            }
            // Appended AFTER every minted note, as `MigrationPlan::planned_transactions` assumes
            // when it decides which crossing each note funds. A direct-funding wallet note already
            // exists on chain, so the crossing that claims it waits on nothing.
            self.minted.push(MintedNote {
                value,
                note: Some(note),
                origin: SpendOrigin::Wallet,
                consumed: false,
            });
        }
        Ok(())
    }

    /// Build and pre-sign every transfer `planned` names, spending each crossing's funding note
    /// out of the `minted` pool and drawing the boundary anchor it will prove against.
    ///
    /// `planned` is the plan's own [`BuildableRun`], which supplies each transfer's id,
    /// dependency, scheduled height and funding-note ORDINAL; this resolves only what the plan
    /// cannot know — that note's PLAINTEXT, recovered from the built preparation bundles. The
    /// ordinal is why the note spent here is necessarily the one whose producer the plan made this
    /// crossing wait on.
    fn build_transfers(
        &mut self,
        plan: &MigrationPlan,
        planned: &BuildableRun,
    ) -> Result<(), CommitError<<B as MigrationBackend>::Error>> {
        // Each transfer waits only for the preparation transaction that MINTS ITS OWN funding note
        // to be mined, not for the whole last layer: as soon as a transfer's own funding note is
        // on-chain it may broadcast at its scheduled height, independently of the other crossings'
        // preparation. This follows ZIP 318's
        // per-note availability MUST ("wait until the boundary that closes the anchor-height bucket
        // in which a note-preparation transaction was mined has passed before treating ITS output
        // notes as available for migration") and consciously RELAXES the more conservative SHOULD
        // that all note preparation complete before Phase 2 begins. The relaxation is safe: the
        // schedule is already floored at the estimated last-preparation height, and the
        // boundary-passed half of the MUST is still enforced downstream, since `draw_anchor_boundary`
        // yields an anchor only once a boundary at or after the note's creation exists, so a transfer
        // cannot be proved (hence broadcast) before then. A funding note used directly from the
        // wallet has no producer, so that transfer's dependency set is empty.

        // A PROVISIONAL boundary anchor is drawn for each transfer here, at scheduling time, from
        // what the schedule knows: the candidate set lies strictly above the NU6.3 activation, at
        // or after the height the funding notes are ESTIMATED to exist on-chain (the last drawn
        // preparation height plus the mining margin — the estimate `plan_migration` floored the
        // schedule on), and strictly below the most recent boundary at the tip the transfer is
        // broadcast from, one below its scheduled target height. The estimate is not reality: a
        // preparation that out-mines it leaves this boundary BELOW the funding note's actual
        // creation height, where the note can never be witnessed — which is why `prove_transfer`
        // re-validates the boundary against the funding preparation's real mined height at proving
        // time and re-draws it there when the note postdates it (ZIP 318 anchor selection is a
        // proving-time rule). The anchor and the funding note's witness are installed against the
        // validated boundary through the PCZT Updater role at proving time (ZIP 374); nothing here
        // needs them.
        //
        // `plan_migration` floors the first scheduled transfer on this same estimate, so every
        // transfer has a candidate boundary by construction; an empty draw therefore means the plan
        // has gone STALE (committed at a height far past the estimate the schedule was floored on)
        // and must be re-planned — it is an error, never a deferred fallback.
        let est_last_prep_height = plan
            .prep_schedule()
            .last()
            .and_then(|layer| layer.last())
            .map_or(BlockHeight::from(self.target_height), |&h| {
                h + EST_PREP_LAYER_MINING_BLOCKS
            });
        // The anchor draw needs the NU6.3 activation height; derive it from `params` here rather
        // than carrying it as a field (it is a pure function of the network).
        let nu63_activation = self
            .params
            .activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu6_3)
            .ok_or(CommitError::Nu63NotActive)?;
        // The grid to draw from is the backend's, so the boundary each transfer anchors to is one
        // whose checkpoint that backend retains.
        let anchor_grid = scheduling::AnchorGrid::new(
            self.backend.scheduling_params().anchor_bucket_interval(),
            scheduling::BlockSpacing::for_network(self.params),
        );
        let funding_notes = plan.funding_notes();
        for planned_tx in &planned.rows {
            let crossing = match planned_tx.kind() {
                MigrationTxKind::Transfer { crossing } => crossing,
                // Already built, in the pass that grew the minted pool these transfers spend from.
                MigrationTxKind::Preparation { .. } => continue,
            };
            let id = planned_tx.id();
            let depends_on = planned_tx.depends_on().to_vec();
            // The planned row has no height exactly when the plan has no schedule slot for this
            // crossing, which is the same malformed plan the expiry read below cannot serve
            // either; both are refused as one.
            let (scheduled_height, expiry_height) = planned_tx
                .scheduled_height()
                .zip(plan.schedule().get(crossing).map(Schedule::expiry_height))
                .ok_or_else(|| {
                    CommitError::InconsistentPlan(format!(
                        "the transfer schedule has no entry for crossing {crossing}"
                    ))
                })?;

            let funding_value = *funding_notes.get(crossing).ok_or_else(|| {
                CommitError::InconsistentPlan(format!(
                    "no funding note value for crossing {crossing}"
                ))
            })?;
            let ordinal = *planned.transfer_funding.get(crossing).ok_or_else(|| {
                CommitError::InconsistentPlan(format!(
                    "the plan assigns no funding note to crossing {crossing}"
                ))
            })?;
            // `claim_minted` returns an owned clone, so the `minted` borrow ends here — before the
            // disjoint-field build call below.
            let (note, origin) = self.claim_minted(ordinal, funding_value)?;
            if signing_time::<C, _>([origin]) != BindingTime::Plan {
                // Built once its funding note is mined. The boundary is drawn now, at scheduling
                // time, exactly as for a transfer built here.
                let anchor_boundary = scheduling::draw_anchor_boundary(
                    anchor_grid,
                    nu63_activation,
                    est_last_prep_height,
                    scheduled_height,
                    self.rng,
                )
                .ok_or(CommitError::StalePlan)?;
                let transaction = MigrationTransaction::planned(
                    planned_tx,
                    scheduled_height,
                    expiry_height,
                    Some(anchor_boundary),
                );
                self.transactions.push(transaction);
                continue;
            }
            let note = note.ok_or_else(unbuilt_producer)?;
            let funding_note = note.clone();
            let crossing_value = *plan
                .denominations()
                .crossing_values()
                .get(crossing)
                .ok_or_else(|| {
                    CommitError::InconsistentPlan(format!(
                        "no stored crossing value for transfer {crossing}"
                    ))
                })?;

            // Priced at the height the transfer is expected to be mined: its scheduled height, or
            // the commit target when the tip has already passed it (the schedule was drawn above
            // the planning tip, and nothing can be mined below the target). The funding note's
            // surplus over the crossing plus that fee returns to the Orchard pool as change.
            let (pczt, orchard_change) = build_transfer_pczt_with_change::<C, _, _>(
                &mut *self.rng,
                self.params,
                scheduled_height.max(self.target_height),
                expiry_height,
                &self.fvk,
                &self.destination_fvk,
                note,
                crossing_value,
                self.account_derivation.as_ref(),
                TransferChange::ReturnToSource,
            )
            .map_err(CommitError::Build)?;
            let anchor_boundary = scheduling::draw_anchor_boundary(
                anchor_grid,
                nu63_activation,
                est_last_prep_height,
                scheduled_height,
                self.rng,
            )
            .ok_or(CommitError::StalePlan)?;
            // Cache the real-spend nullifiers off the built PCZT before it is consumed by
            // signing/serialization, so the feature-free state machine never re-parses the
            // stored bytes.
            let spend_nullifiers =
                spend_nullifier_cache::<C>(&pczt).map_err(CommitError::RealSpends)?;
            let network = self.params.network_type();
            let (bytes, txid, tx_state) =
                finish_built_pczt::<C, _>(&mut *self.rng, pczt, network, self.signing)?;
            if matches!(self.signing, Signing::External) {
                self.unsigned.push(UnsignedMigrationTx {
                    id,
                    pczt: bytes.clone(),
                    actions: signer_actions(C::TRANSFER_SHAPE),
                });
            }
            self.transactions.push(MigrationTransaction {
                id,
                kind: planned_tx.kind(),
                built: Some(BuiltTransaction {
                    pczt: bytes,
                    txid,
                    minted_outputs: Vec::new(),
                }),
                depends_on,
                scheduled_height,
                expiry_height,
                anchor_boundary: Some(anchor_boundary),
                state: tx_state,
                // The engine does not yet acquire locks; a later slice that draws a
                // `LockOwner` for the commit would set this here.
                lock_owner: None,
                // A freshly committed transaction carries no spent-input observation.
                unsatisfiable: None,
                spend_nullifiers,
                // Nor a rejected broadcast: it has not been broadcast at all.
                broadcast_failure_at: None,
                orchard_change,
            });
            self.transfer_funding.push((id, funding_note));
        }
        Ok(())
    }

    /// Assemble the committed [`MigrationState`] from the accumulated transactions and return it
    /// with the unsigned PCZTs and each transfer's funding note. Consuming `self` releases the
    /// `&mut backend` reborrow, so the caller can persist the state through the backend afterward.
    fn into_state(
        self,
        plan: &MigrationPlan,
        replan_threshold: ReplanThreshold,
    ) -> CommitOutput<SourceNote<C>> {
        let state = MigrationState {
            status: MigrationStatus::Committed,
            denominations: plan.denominations().clone(),
            preparation: plan.preparation().clone(),
            transactions: self.transactions,
            // Stamp the grid the transfers were anchored to, so a later reconfiguration of the
            // backend is detectable rather than silently invalidating them.
            anchor_bucket_interval: self.backend.scheduling_params().anchor_bucket_interval(),
            // Stamp the replan policy in effect at commit, so every consumer of this migration
            // applies the same threshold.
            replan_threshold,
        };
        CommitOutput {
            state,
            unsigned: self.unsigned,
            transfer_funding: self.transfer_funding,
        }
    }
}

/// Each transfer paired with the funding note it spends, recovered from the built preparation
/// bundles during a commit pass. A prover needs it to locate each transfer's spend in the wallet's
/// commitment tree at proving time.
#[cfg(all(feature = "orchard", any(test, feature = "test-dependencies")))]
type TransferFunding<N> = Vec<(MigrationTransferId, N)>;

/// A committed migration along the crossing `C`, with the funding note of each transfer.
#[cfg(all(feature = "orchard", any(test, feature = "test-dependencies")))]
type FundedCommit<C> = (MigrationState, TransferFunding<SourceNote<C>>);

/// What one commit pass produces. The public commit entry points drop the parts they do not
/// surface.
#[cfg(feature = "orchard")]
struct CommitOutput<N> {
    state: MigrationState,
    unsigned: Vec<UnsignedMigrationTx>,
    #[cfg_attr(not(any(test, feature = "test-dependencies")), allow(dead_code))]
    transfer_funding: Vec<(MigrationTransferId, N)>,
}

/// The outcome of a [`Planned`](MigrationTxState::Planned) transaction's build attempt that the
/// engine HANDLED, as [`ProveOutcome`] is for a proof. `T` is what a successful build hands to the
/// caller: nothing when it was signed in process, the [`UnsignedMigrationTx`] when it was not.
#[cfg(feature = "orchard")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "the transaction is built only if the outcome is `Built`"]
pub enum BuildOutcome<T> {
    /// The transaction was built and recorded in the state.
    Built(T),
    /// A transaction minting one of its inputs is not mined, or the wallet has not yet scanned
    /// past the height where it was mined: nothing can be concluded. No state change; retry after
    /// further sync.
    NotYetBuildable,
    /// One of its inputs was spent outside the migration. The transaction was marked unsatisfiable
    /// (with the dependency closure recorded), so it is not offered again. Other transactions are
    /// unaffected.
    MarkedUnsatisfiable {
        /// [`MigrationState::replan_required`] as it stands after the mark.
        replan_required: bool,
    },
}

#[cfg(feature = "orchard")]
impl<T> BuildOutcome<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> BuildOutcome<U> {
        match self {
            BuildOutcome::Built(built) => BuildOutcome::Built(f(built)),
            BuildOutcome::NotYetBuildable => BuildOutcome::NotYetBuildable,
            BuildOutcome::MarkedUnsatisfiable { replan_required } => {
                BuildOutcome::MarkedUnsatisfiable { replan_required }
            }
        }
    }
}

/// Why building a [`Planned`](MigrationTxState::Planned) transaction failed.
#[cfg(feature = "orchard")]
#[derive(Debug)]
#[non_exhaustive]
pub enum BuildPlannedError<E> {
    /// No transaction with the given id belongs to the migration.
    UnknownTransaction(MigrationTransferId),
    /// The transaction is already built.
    NotPlanned(MigrationTransferId),
    /// The transaction can no longer be mined at `chain_tip_height() + 1`, so building it is
    /// useless. A transfer is rebuilt on a new schedule ([`rebuild_expired_transfer`]); the value of
    /// a preparation transaction is migrated by a re-plan.
    Expired(MigrationTransferId),
    /// The transaction is marked [`unsatisfiable_at`](MigrationTransaction::unsatisfiable_at).
    Unsatisfiable(MigrationTransferId),
    /// The account's unified key ([`MigrationCrypto::ufvk`]) has no component in the crossing's
    /// source pool.
    NoSourceViewingKey,
    /// The account's unified key ([`MigrationCrypto::ufvk`]) has no component in the crossing's
    /// destination pool.
    NoDestinationViewingKey,
    /// The spending key passed to this call is not the account's; see
    /// [`CommitError::WrongSpendAuthority`].
    WrongSpendAuthority,
    /// The state does not describe the migration its commit built; the string names what
    /// disagreed.
    InconsistentPlan(alloc::string::String),
    /// Building the transaction failed, INCLUDING signing it with the authority the caller passed.
    Build(BuildError),
    /// The built PCZT presents no well-formed set of real spends.
    RealSpends(RealSpendError),
    /// The built PCZT's transaction id could not be derived.
    TxId(TxIdError),
    /// Serializing the built PCZT failed.
    Serialize(pczt::EncodingError),
    /// A wallet backend operation failed.
    Backend(E),
}

#[cfg(feature = "orchard")]
impl<E: fmt::Display> fmt::Display for BuildPlannedError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildPlannedError::UnknownTransaction(id) => {
                write!(f, "no migration transaction with id {}", u32::from(*id))
            }
            BuildPlannedError::NotPlanned(id) => {
                write!(f, "transaction {} is already built", u32::from(*id))
            }
            BuildPlannedError::Expired(id) => write!(
                f,
                "transaction {} has expired and must be rebuilt, or its value re-planned",
                u32::from(*id)
            ),
            BuildPlannedError::Unsatisfiable(id) => write!(
                f,
                "transaction {}'s inputs can never again all exist unspent; its value must be \
                 re-planned",
                u32::from(*id)
            ),
            BuildPlannedError::NoSourceViewingKey => {
                f.write_str("the account's unified viewing key has no source-pool component")
            }
            BuildPlannedError::NoDestinationViewingKey => {
                f.write_str("the account's unified viewing key has no destination-pool component")
            }
            BuildPlannedError::WrongSpendAuthority => {
                f.write_str("the spending key is not the account's")
            }
            BuildPlannedError::InconsistentPlan(m) => {
                write!(f, "the migration plan is internally inconsistent: {m}")
            }
            BuildPlannedError::Build(e) => write!(f, "building the transaction failed: {e}"),
            BuildPlannedError::RealSpends(e) => {
                write!(f, "the built transaction has no real spends: {e}")
            }
            BuildPlannedError::TxId(e) => {
                write!(f, "deriving the built transaction's id failed: {e}")
            }
            BuildPlannedError::Serialize(e) => {
                write!(f, "serializing the built transaction failed: {e:?}")
            }
            BuildPlannedError::Backend(e) => write!(f, "a wallet backend operation failed: {e}"),
        }
    }
}

#[cfg(feature = "orchard")]
impl<E: core::error::Error> core::error::Error for BuildPlannedError<E> {}

/// Build the transaction `id`, which commit left [`Planned`](MigrationTxState::Planned), and sign
/// it with the spend authority of `sk`. This is how a migration acts on each id of
/// [`AdvanceStep::Build`](crate::state::AdvanceStep::Build).
///
/// The transaction spends the notes the commit assigned it, found by the output position its
/// producers recorded ([`BuiltTransaction::minted_outputs`]) through
/// [`MigrationCrypto::resolve_minted_note`], and keeps the schedule, expiry and anchor boundary
/// the commit drew. A preparation transaction is priced at `chain_tip_height() + 1`, and a
/// transfer at the later of that and its scheduled height, returning its funding note's surplus
/// as one change output, as at commit.
///
/// On [`BuildOutcome::Built`] the transaction is [`Signed`](MigrationTxState::Signed). The caller
/// persists `state` after every outcome that changed it, which includes
/// [`BuildOutcome::MarkedUnsatisfiable`].
///
/// # Errors
///
/// See [`BuildPlannedError`]. Nothing in `state` changes on an error.
#[cfg(feature = "orchard")]
pub fn build_planned_transaction<P, B, R>(
    params: &P,
    backend: &B,
    sk: &SourceSpendingKey<B::Crossing>,
    state: &mut MigrationState,
    id: MigrationTransferId,
    rng: &mut R,
) -> Result<BuildOutcome<()>, BuildPlannedError<<B as MigrationBackend>::Error>>
where
    P: Parameters,
    B: MigrationCrypto,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    let signing = Signing::InProcess(sk);
    build_planned_inner::<B::Crossing, _, _, _>(params, backend, state, id, rng, signing)
        .map(|outcome| outcome.map(|_| ()))
}

/// Build the transaction `id` as [`build_planned_transaction`] does, but leave it UNSIGNED in the
/// [`AwaitingSignature`](MigrationTxState::AwaitingSignature) state and return it for an external
/// signer. Persist `state` before handing it out, then apply the returned signature with
/// [`MigrationState::apply_signature`].
///
/// # Errors
///
/// As [`build_planned_transaction`], except that no spend authority is checked.
#[cfg(feature = "orchard")]
pub fn build_planned_transaction_unsigned<P, B, R>(
    params: &P,
    backend: &B,
    state: &mut MigrationState,
    id: MigrationTransferId,
    rng: &mut R,
) -> Result<BuildOutcome<UnsignedMigrationTx>, BuildPlannedError<<B as MigrationBackend>::Error>>
where
    P: Parameters,
    B: MigrationCrypto,
    B::Crossing: Preparable,
    R: Rng + rand_core::CryptoRng,
{
    let signing = Signing::External;
    build_planned_inner::<B::Crossing, _, _, _>(params, backend, state, id, rng, signing).map(
        |outcome| {
            outcome.map(|BuiltPlanned { pczt, actions }| UnsignedMigrationTx { id, pczt, actions })
        },
    )
}

/// The stored PCZT of a planned transaction once built, and its weight for a signer.
#[cfg(feature = "orchard")]
#[derive(Debug)]
struct BuiltPlanned {
    pczt: Vec<u8>,
    actions: usize,
}

/// Where a planned spend's note was minted: the mined transaction and the output position, for the
/// note `ordinal` names in `assignment`, which must be worth `value`.
#[cfg(feature = "orchard")]
fn locate_minted_note(
    state: &MigrationState,
    assignment: &NoteAssignment,
    ordinal: Option<MintedOrdinal>,
    value: Zatoshis,
) -> Result<(TxId, u32), String> {
    let ordinal =
        ordinal.ok_or_else(|| String::from("a planned spend names no note the plan mints"))?;
    let planned = assignment
        .minted
        .get(ordinal.0)
        .ok_or_else(|| format!("the plan mints no note {}", ordinal.0))?;
    if planned.value != value {
        return Err(format!(
            "minted note {} holds {} zatoshis, not the {} its spend expects",
            ordinal.0,
            u64::from(planned.value),
            u64::from(value),
        ));
    }
    // A planned transaction never spends a wallet note (commit refuses one that would), so every
    // note it spends has a producer.
    let producer_id = planned
        .producer
        .ok_or_else(|| String::from("a planned transaction spends a wallet note"))?;
    let producer = state
        .transaction(producer_id)
        .ok_or_else(|| format!("no transaction {}", u32::from(producer_id)))?;
    let MigrationTxState::Mined { txid, .. } = producer.state else {
        return Err(format!(
            "a planned spend's producer {} is not among its dependencies",
            u32::from(producer_id)
        ));
    };
    let position = *producer
        .minted_outputs()
        .get(planned.output)
        .ok_or_else(|| {
            format!(
                "transaction {} records no position for its minted note {}",
                u32::from(producer_id),
                planned.output,
            )
        })?;
    Ok((txid, position))
}

/// A resolved note of the source pool of `C`, or the outcome that ends the build without it.
#[cfg(feature = "orchard")]
type ResolvedNote<C, T> = ControlFlow<BuildOutcome<T>, SourceNote<C>>;

/// Why [`resolve_planned_note`] failed.
#[cfg(feature = "orchard")]
enum ResolveError<E> {
    InconsistentPlan(String),
    Backend(E),
}

#[cfg(feature = "orchard")]
impl<E> From<ResolveError<E>> for BuildPlannedError<E> {
    fn from(error: ResolveError<E>) -> Self {
        match error {
            ResolveError::InconsistentPlan(m) => BuildPlannedError::InconsistentPlan(m),
            ResolveError::Backend(e) => BuildPlannedError::Backend(e),
        }
    }
}

#[cfg(feature = "orchard")]
impl<E> From<ResolveError<E>> for RebuildError<E> {
    fn from(error: ResolveError<E>) -> Self {
        match error {
            ResolveError::InconsistentPlan(m) => RebuildError::InconsistentPlan(m),
            ResolveError::Backend(e) => RebuildError::Backend(e),
        }
    }
}

/// The note of `value` that `ordinal` names in `assignment`, which the transaction `id` spends, or
/// the outcome that ends the build when the wallet does not hold it unspent. Every transaction
/// `id` depends on is mined.
#[cfg(feature = "orchard")]
fn resolve_planned_note<C, B, T>(
    backend: &B,
    state: &mut MigrationState,
    id: MigrationTransferId,
    assignment: &NoteAssignment,
    ordinal: Option<MintedOrdinal>,
    value: Zatoshis,
) -> Result<ResolvedNote<C, T>, ResolveError<<B as MigrationBackend>::Error>>
where
    C: Crossing,
    B: MigrationCrypto<Crossing = C>,
{
    let (producer, position) = locate_minted_note(state, assignment, ordinal, value)
        .map_err(ResolveError::InconsistentPlan)?;
    let observation = backend
        .resolve_minted_note(producer, position)
        .map_err(ResolveError::Backend)?;
    let note = match observation {
        MintedNoteObservation::Unspent(note) => note,
        MintedNoteObservation::NotUnspent { as_of } => {
            // The note was never resolved, so its nullifier is not known.
            let marked = as_of.and_then(|as_of| mark_inputs_spent(state, id, Vec::new(), as_of));
            return Ok(ControlFlow::Break(match marked {
                Some(replan_required) => BuildOutcome::MarkedUnsatisfiable { replan_required },
                None => BuildOutcome::NotYetBuildable,
            }));
        }
    };
    if C::Source::note_value(INTERNAL, &note).ok() != Some(value) {
        return Err(ResolveError::InconsistentPlan(format!(
            "the note at output {position} of transaction {producer} is not worth {} zatoshis",
            u64::from(value)
        )));
    }
    Ok(ControlFlow::Continue(note))
}

/// Shared body of [`build_planned_transaction`] and [`build_planned_transaction_unsigned`], generic
/// over the crossing.
#[cfg(feature = "orchard")]
fn build_planned_inner<C, P, B, R>(
    params: &P,
    backend: &B,
    state: &mut MigrationState,
    id: MigrationTransferId,
    rng: &mut R,
    signing: Signing<'_, SourceSpendingKey<C>>,
) -> Result<BuildOutcome<BuiltPlanned>, BuildPlannedError<<B as MigrationBackend>::Error>>
where
    C: Preparable,
    P: Parameters,
    B: MigrationCrypto<Crossing = C>,
    R: Rng + rand_core::CryptoRng,
{
    let row = state
        .transactions
        .iter()
        .position(|t| t.id == id)
        .ok_or(BuildPlannedError::UnknownTransaction(id))?;
    let tx = &state.transactions[row];
    if tx.state != MigrationTxState::Planned {
        return Err(BuildPlannedError::NotPlanned(id));
    }
    if tx.unsatisfiable.is_some() {
        return Err(BuildPlannedError::Unsatisfiable(id));
    }
    let chain_tip = backend
        .chain_tip_height()
        .map_err(BuildPlannedError::Backend)?;
    let target_height = TargetHeight::from(chain_tip + 1);
    if MigrationState::is_expired(tx, target_height) {
        return Err(BuildPlannedError::Expired(id));
    }
    if !state.deps_mined(&tx.depends_on) {
        return Ok(BuildOutcome::NotYetBuildable);
    }
    let kind = tx.kind;
    let expiry_height = tx.expiry_height;
    let scheduled_height = tx.scheduled_height;

    let fvk = C::Source::viewing_key(INTERNAL, backend.ufvk())
        .cloned()
        .ok_or(BuildPlannedError::NoSourceViewingKey)?;
    let destination_fvk = C::Destination::viewing_key(INTERNAL, backend.ufvk())
        .cloned()
        .ok_or(BuildPlannedError::NoDestinationViewingKey)?;
    if let Signing::InProcess(sk) = signing
        && C::Source::derive_viewing_key(INTERNAL, sk) != fvk
    {
        return Err(BuildPlannedError::WrongSpendAuthority);
    }
    let account_derivation = backend
        .account_derivation()
        .map_err(BuildPlannedError::Backend)?;
    let account_derivation = account_derivation.as_ref();
    let network = params.network_type();

    let inconsistent = BuildPlannedError::InconsistentPlan;
    let funding_notes = state.funding_notes();
    let assignment = assign_notes(&state.preparation, &funding_notes);
    let planned_spends: Vec<(Option<MintedOrdinal>, Zatoshis)> = match kind {
        MigrationTxKind::Preparation { layer, index } => {
            // A preparation transaction's id is its index into the assignment's feeder lists.
            let feeders = usize::try_from(u32::from(id))
                .ok()
                .and_then(|row| assignment.prep_feeders.get(row))
                .ok_or_else(|| inconsistent(format!("no feeder notes for {}", u32::from(id))))?;
            let prep_tx = planned_preparation(state, layer, index)?;
            let mut feeders = feeders.iter().copied();
            prep_tx
                .inputs()
                .iter()
                .map(|input| match input {
                    PrepInput::Prior { value, .. } => Ok((feeders.next().flatten(), *value)),
                    PrepInput::Wallet { .. } => Err(inconsistent(
                        "a planned transaction spends a wallet note".into(),
                    )),
                })
                .collect::<Result<_, _>>()?
        }
        MigrationTxKind::Transfer { crossing } => {
            let value = *funding_notes.get(crossing).ok_or_else(|| {
                inconsistent(format!("no funding note value for crossing {crossing}"))
            })?;
            let ordinal = assignment.transfer_funding.get(crossing).copied().flatten();
            vec![(ordinal, value)]
        }
    };

    let mut notes = Vec::with_capacity(planned_spends.len());
    for (ordinal, value) in planned_spends {
        let resolved =
            resolve_planned_note::<C, _, _>(backend, state, id, &assignment, ordinal, value)?;
        match resolved {
            ControlFlow::Continue(note) => notes.push(note),
            ControlFlow::Break(outcome) => return Ok(outcome),
        }
    }

    let (pczt, minted_outputs, orchard_change, actions) = match kind {
        MigrationTxKind::Preparation { layer, index } => {
            let prep_tx = planned_preparation(state, layer, index)?;
            let (pczt, placed) = build_prep_tx_for::<C, _, _>(
                params,
                target_height,
                expiry_height,
                &fvk,
                notes,
                prep_tx.outputs(),
                account_derivation,
                &mut *rng,
            )
            .map_err(BuildPlannedError::Build)?;
            let minted_outputs = placed
                .into_iter()
                .filter_map(|(position, output, _)| match output {
                    PrepOutput::Funding(_) | PrepOutput::Intermediate(_) => Some(position),
                    PrepOutput::Change(_) => None,
                })
                .collect();
            let actions = signer_actions(C::PREPARATION_SHAPE);
            (pczt, minted_outputs, None, actions)
        }
        MigrationTxKind::Transfer { crossing } => {
            let crossing_value = *state
                .denominations
                .crossing_values()
                .get(crossing)
                .ok_or_else(|| {
                    inconsistent(format!("no crossing value for transfer {crossing}"))
                })?;
            let note = notes
                .pop()
                .ok_or_else(|| inconsistent(format!("transfer {crossing} spends no note")))?;
            let build_height = scheduled_height.max(target_height);
            let (pczt, orchard_change) = build_transfer_pczt_with_change::<C, _, _>(
                &mut *rng,
                params,
                build_height,
                expiry_height,
                &fvk,
                &destination_fvk,
                note,
                crossing_value,
                account_derivation,
                TransferChange::ReturnToSource,
            )
            .map_err(BuildPlannedError::Build)?;
            let actions = signer_actions(C::TRANSFER_SHAPE);
            (pczt, Vec::new(), orchard_change, actions)
        }
    };
    let spend_nullifiers =
        spend_nullifier_cache::<C>(&pczt).map_err(BuildPlannedError::RealSpends)?;
    let (pczt, txid, built_state) = finish_built_pczt::<C, _>(&mut *rng, pczt, network, signing)?;

    let stored_pczt = pczt.clone();
    let tx = &mut state.transactions[row];
    tx.built = Some(BuiltTransaction {
        pczt: stored_pczt,
        txid,
        minted_outputs,
    });
    tx.state = built_state;
    tx.spend_nullifiers = spend_nullifiers;
    tx.orchard_change = orchard_change;
    let built = BuiltPlanned { pczt, actions };
    Ok(BuildOutcome::Built(built))
}

/// The preparation plan's transaction `index` of `layer`.
#[cfg(feature = "orchard")]
fn planned_preparation<E>(
    state: &MigrationState,
    layer: usize,
    index: usize,
) -> Result<&PrepTransaction, BuildPlannedError<E>> {
    state
        .preparation
        .layers()
        .get(layer)
        .and_then(|txs| txs.get(index))
        .ok_or_else(|| {
            BuildPlannedError::InconsistentPlan(format!(
                "the plan has no preparation transaction {layer}/{index}"
            ))
        })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        denomination::{DENOM_CAP, MIGRATION_MAX_PREPARED_NOTES_PER_RUN},
        pools::crossing::OrchardToIronwood,
        satisfiability::{InputObservation, UnsatisfiableCause, classify_input_observations},
        signing_rounds::{SigningRoundBudget, min_signing_rounds},
        testing::{
            arb_migration_state, arb_migration_tx_state, assert_empty_is_none,
            assert_put_get_roundtrip, assert_update_transaction, first_transaction_id,
        },
    };
    use proptest::proptest;
    use rand_chacha::ChaCha8Rng;
    use rand_core::SeedableRng;
    use zcash_protocol::{
        consensus::NetworkUpgrade,
        local_consensus::{LocalNetwork, testing::one_upgrade_per_height},
        value::COIN,
    };

    /// Every `MigrationStatus` variant's wire name is pinned to its literal string, and
    /// `TryFrom<&str>` recovers the variant from the name `AsRef<str>` produces for it. Pinning the
    /// literal (rather than only round-tripping through the enum) is what catches a shared
    /// writer/reader typo in the two impls, which a round trip generated from the enum itself
    /// cannot. An unrecognized string is rejected.
    #[test]
    fn migration_status_wire_names_are_pinned() {
        assert_eq!(MigrationStatus::Planning.as_ref(), "planning");
        assert_eq!(MigrationStatus::Committed.as_ref(), "committed");
        assert_eq!(MigrationStatus::InProgress.as_ref(), "in_progress");
        assert_eq!(MigrationStatus::Complete.as_ref(), "complete");
        assert_eq!(MigrationStatus::Failed.as_ref(), "failed");
        assert_eq!(MigrationStatus::Superseded.as_ref(), "superseded");
        assert_eq!(MigrationStatus::Cancelled.as_ref(), "cancelled");

        for status in MigrationStatus::ALL.iter().copied() {
            assert_eq!(MigrationStatus::try_from(status.as_ref()), Ok(status));
        }

        assert!(MigrationStatus::try_from("not_a_status").is_err());
    }

    /// [`MigrationStatus::ALL`] really lists every variant, in the positions the exhaustive match
    /// below assigns. This matters beyond tidiness: a store derives the set of terminal statuses by
    /// filtering `ALL`, so a variant missing from it would be treated as non-terminal by every
    /// query built that way, however carefully [`MigrationStatus::is_terminal`] was written.
    ///
    /// The match is exhaustive, so adding a variant fails to compile here until it is given a
    /// position, and the assertions then check `ALL` agrees.
    #[test]
    fn migration_status_all_lists_every_variant() {
        fn position(status: MigrationStatus) -> usize {
            match status {
                MigrationStatus::Planning => 0,
                MigrationStatus::Committed => 1,
                MigrationStatus::InProgress => 2,
                MigrationStatus::Complete => 3,
                MigrationStatus::Failed => 4,
                MigrationStatus::Superseded => 5,
                MigrationStatus::Cancelled => 6,
            }
        }
        // Every entry sits where the match says it does. A variant omitted from `ALL` shifts each
        // later entry off its position, so this catches the omission rather than the count alone.
        for (i, status) in MigrationStatus::ALL.iter().copied().enumerate() {
            assert_eq!(position(status), i, "{status:?} is out of place in ALL");
        }
        // And nothing is missing from the END, where a shift would leave the survivors in place.
        assert_eq!(
            MigrationStatus::ALL.len(),
            position(MigrationStatus::Cancelled) + 1
        );
    }

    /// The terminal set is exactly the four finished statuses, and `terminal()` agrees with
    /// `is_terminal` (it is derived from it, so this pins the DERIVATION, and with it the set a
    /// store excludes from anchor-checkpoint retention).
    #[test]
    fn migration_status_terminal_set_is_the_finished_statuses() {
        let terminal: Vec<MigrationStatus> = MigrationStatus::terminal().collect();
        assert_eq!(
            terminal,
            vec![
                MigrationStatus::Complete,
                MigrationStatus::Failed,
                MigrationStatus::Superseded,
                MigrationStatus::Cancelled,
            ]
        );
        for status in MigrationStatus::ALL.iter().copied() {
            assert_eq!(status.is_terminal(), terminal.contains(&status));
        }
    }

    /// Every `UnsatisfiableKind` variant's wire name is pinned to its literal string, and
    /// `TryFrom<&str>` recovers the variant from the name `AsRef<str>` produces for it — pinning
    /// the literal is what catches a shared writer/reader typo. A name this build does not know is
    /// rejected, so a store reports it as corruption rather than reading it as "unmarked".
    #[test]
    fn unsatisfiable_kind_wire_names_are_pinned() {
        assert_eq!(UnsatisfiableKind::InputsSpent.as_ref(), "inputs_spent");
        assert_eq!(
            UnsatisfiableKind::InputsInvalidated.as_ref(),
            "inputs_invalidated"
        );
        assert_eq!(
            UnsatisfiableKind::AnchorInvalidated.as_ref(),
            "anchor_invalidated"
        );
        assert_eq!(UnsatisfiableKind::Inherited.as_ref(), "inherited");

        for kind in [
            UnsatisfiableKind::InputsSpent,
            UnsatisfiableKind::InputsInvalidated,
            UnsatisfiableKind::AnchorInvalidated,
            UnsatisfiableKind::Inherited,
        ] {
            assert_eq!(UnsatisfiableKind::try_from(kind.as_ref()), Ok(kind));
        }

        assert!(UnsatisfiableKind::try_from("not_a_kind").is_err());
    }

    /// Each cause maps to the kind a mark records for it, and `marks` agrees with `kind` by
    /// construction: the drive loop's termination rests on the mark decision being made once, and
    /// a cause that reports a kind but no mark (or the reverse) would break it. `Inherited` is
    /// never a cause's kind — it names a mark the dependency closure applied, not one observed.
    #[test]
    fn unsatisfiable_cause_kind_agrees_with_marks() {
        let cases = [
            (
                UnsatisfiableCause::InputsSpent {
                    nullifiers: vec![[1; 32]],
                },
                Some(UnsatisfiableKind::InputsSpent),
            ),
            (
                UnsatisfiableCause::InputsInvalidated { anchor: [2; 32] },
                Some(UnsatisfiableKind::InputsInvalidated),
            ),
            (
                UnsatisfiableCause::AnchorInvalidated,
                Some(UnsatisfiableKind::AnchorInvalidated),
            ),
            (UnsatisfiableCause::Expired, None),
        ];
        for (cause, kind) in cases {
            assert_eq!(cause.kind(), kind, "{cause:?}");
            assert_eq!(
                cause.marks(),
                kind.is_some(),
                "{cause:?}: marking and the recorded kind must agree"
            );
            assert_ne!(
                cause.kind(),
                Some(UnsatisfiableKind::Inherited),
                "{cause:?}: Inherited names a closure-applied mark, never an observed cause"
            );
        }
    }

    /// A `Mined` state's txid round-trips through `from_stored` alongside its height, and a stored
    /// `mined` row missing the txid payload is rejected rather than silently reconstructed
    /// without it.
    #[test]
    fn mined_state_round_trips_with_txid() {
        let txid = TxId::from_bytes([7; 32]);
        let s = MigrationTxState::Mined {
            txid,
            height: BlockHeight::from_u32(10),
        };
        assert_eq!(s.as_ref(), "mined");
        assert_eq!(
            MigrationTxState::from_stored("mined", s.broadcast_txid(), s.mined_height()),
            Ok(s)
        );
        // A mined row missing its txid does not reconstruct.
        assert!(
            MigrationTxState::from_stored("mined", None, Some(BlockHeight::from_u32(10))).is_err()
        );
    }

    /// The `Planned` wire name is pinned, it reconstructs without a txid or height, and it is the
    /// only state that is not built.
    #[test]
    fn planned_state_is_pinned_and_unbuilt() {
        assert_eq!(MigrationTxState::Planned.as_ref(), "planned");
        assert_eq!(
            MigrationTxState::from_stored("planned", None, None),
            Ok(MigrationTxState::Planned)
        );
        let txid = TxId::from_bytes([7; 32]);
        let built = [
            MigrationTxState::AwaitingSignature,
            MigrationTxState::Signed,
            MigrationTxState::Proved,
            MigrationTxState::Broadcast { txid },
            MigrationTxState::Mined {
                txid,
                height: BlockHeight::from_u32(10),
            },
        ];
        assert!(!MigrationTxState::Planned.is_built());
        assert!(built.iter().all(MigrationTxState::is_built));
    }

    /// `MigrationTransaction::from_parts` accepts a built artifact exactly when the state is
    /// built, and reports the state it disagreed with otherwise.
    #[test]
    fn from_parts_requires_the_artifact_exactly_when_built() {
        let artifact = || {
            Some(BuiltTransaction::from_parts(
                vec![1],
                TxId::from_bytes([7; 32]),
                Vec::new(),
            ))
        };
        let parts = |built: Option<BuiltTransaction>, state: MigrationTxState| {
            MigrationTransaction::from_parts(
                MigrationTransferId::new(0),
                MigrationTxKind::Transfer { crossing: 0 },
                built,
                Vec::new(),
                TargetHeight::from(0),
                BlockHeight::from_u32(0),
                None,
                state,
                None,
                None,
                Vec::new(),
                None,
                None,
            )
        };
        assert!(parts(None, MigrationTxState::Planned).is_ok());
        assert!(parts(artifact(), MigrationTxState::Signed).is_ok());
        assert_eq!(
            parts(artifact(), MigrationTxState::Planned).map_err(|e| e.state()),
            Err(MigrationTxState::Planned)
        );
        assert_eq!(
            parts(None, MigrationTxState::Signed).map_err(|e| e.state()),
            Err(MigrationTxState::Signed)
        );
    }

    /// A `SeenSpent` observation dominates every other answer, including the other PERMANENT
    /// input-level death: a recognized spend is the definitive on-chain fact, so it is the cause
    /// reported even when a dead anchor is also observed (and even when the transaction has
    /// expired besides).
    #[test]
    fn classify_seen_spent_dominates_invalidated() {
        let as_of_height = BlockHeight::from_u32(100);
        let got = classify_input_observations(
            as_of_height,
            true,
            &[
                ([1; 32], InputObservation::Invalidated([9; 32])),
                ([2; 32], InputObservation::SeenSpent),
            ],
        );
        assert_eq!(
            got,
            StepSatisfiability::Unsatisfiable {
                cause: UnsatisfiableCause::InputsSpent {
                    nullifiers: vec![[2; 32]]
                },
                as_of_height,
            }
        );
    }

    /// An `Invalidated` observation dominates expiry: a rebuild (expiry's remedy) cannot cure
    /// inputs that will never exist on chain, so the input-level cause is the one reported.
    #[test]
    fn classify_invalidated_dominates_expired() {
        let as_of_height = BlockHeight::from_u32(100);
        let got = classify_input_observations(
            as_of_height,
            true,
            &[
                ([1; 32], InputObservation::Unknown),
                ([2; 32], InputObservation::Invalidated([9; 32])),
            ],
        );
        assert_eq!(
            got,
            StepSatisfiability::Unsatisfiable {
                cause: UnsatisfiableCause::InputsInvalidated { anchor: [9; 32] },
                as_of_height,
            }
        );
    }

    /// Expiry dominates an `Unknown` observation: a definite permanent obstruction outranks
    /// "retry after further sync".
    #[test]
    fn classify_expired_dominates_unknown() {
        let as_of_height = BlockHeight::from_u32(100);
        let got = classify_input_observations(
            as_of_height,
            true,
            &[
                ([1; 32], InputObservation::Unknown),
                ([2; 32], InputObservation::Unspent),
            ],
        );
        assert_eq!(
            got,
            StepSatisfiability::Unsatisfiable {
                cause: UnsatisfiableCause::Expired,
                as_of_height,
            }
        );
    }

    /// An `Unknown` observation dominates all-`Unspent`: until every input's note is known
    /// unspent, the answer is "not yet", never "satisfiable".
    #[test]
    fn classify_unknown_dominates_unspent() {
        let as_of_height = BlockHeight::from_u32(100);
        let got = classify_input_observations(
            as_of_height,
            false,
            &[
                ([1; 32], InputObservation::Unspent),
                ([2; 32], InputObservation::Unknown),
            ],
        );
        assert_eq!(got, StepSatisfiability::NotYetSatisfiable { as_of_height });
    }

    /// All inputs known unspent and the transaction unexpired: satisfiable, at the observation
    /// height.
    #[test]
    fn classify_all_unspent_is_satisfiable() {
        let as_of_height = BlockHeight::from_u32(100);
        let got = classify_input_observations(
            as_of_height,
            false,
            &[
                ([1; 32], InputObservation::Unspent),
                ([2; 32], InputObservation::Unspent),
            ],
        );
        assert_eq!(got, StepSatisfiability::Satisfiable { as_of_height });
    }

    /// A mixed observation set collects ALL seen-spent nullifiers, in the cache's order, not just
    /// the first: the caller reports the complete set of dead inputs.
    #[test]
    fn classify_collects_every_spent_nullifier() {
        let as_of_height = BlockHeight::from_u32(100);
        let got = classify_input_observations(
            as_of_height,
            false,
            &[
                ([1; 32], InputObservation::SeenSpent),
                ([2; 32], InputObservation::Unspent),
                ([3; 32], InputObservation::SeenSpent),
            ],
        );
        assert_eq!(
            got,
            StepSatisfiability::Unsatisfiable {
                cause: UnsatisfiableCause::InputsSpent {
                    nullifiers: vec![[1; 32], [3; 32]]
                },
                as_of_height,
            }
        );
    }

    /// All four observation kinds at once, expired besides: `InputsSpent` still wins, pinning
    /// every precedence comparison against the top of the order in a single case (the pairwise
    /// tests above each pin one adjacent edge).
    #[test]
    fn classify_omnibus_seen_spent_tops_everything() {
        let as_of_height = BlockHeight::from_u32(100);
        let got = classify_input_observations(
            as_of_height,
            true,
            &[
                ([1; 32], InputObservation::Unspent),
                ([2; 32], InputObservation::SeenSpent),
                ([3; 32], InputObservation::Invalidated([9; 32])),
                ([4; 32], InputObservation::Unknown),
            ],
        );
        assert_eq!(
            got,
            StepSatisfiability::Unsatisfiable {
                cause: UnsatisfiableCause::InputsSpent {
                    nullifiers: vec![[2; 32]]
                },
                as_of_height,
            }
        );
    }

    /// The fold is TOTAL: empty observations and no expiry classify as satisfiable. Guarding
    /// against an empty nullifier cache (which is corruption on a non-mined transaction, never
    /// vacuous satisfiability) is the CALLER's obligation, per the function's contract.
    #[test]
    fn classify_empty_observations_unexpired_is_satisfiable() {
        let as_of_height = BlockHeight::from_u32(100);
        assert_eq!(
            classify_input_observations(as_of_height, false, &[]),
            StepSatisfiability::Satisfiable { as_of_height }
        );
    }

    /// A local network with NU6.3 active at a low height, matching the build test network, so the
    /// canonical fees and activation checks compute in planning tests.
    pub(crate) fn test_net() -> LocalNetwork {
        one_upgrade_per_height(NetworkUpgrade::Nu6_3)
    }

    /// A minimal in-memory backend: a fixed set of note values and a chain tip.
    pub(crate) struct MockBackend {
        notes: Vec<Zatoshis>,
        tip: BlockHeight,
        stored: Option<MigrationState>,
        sched_params: crate::scheduling::SchedulingParams,
    }

    impl MockBackend {
        pub(crate) fn new(notes: Vec<u64>, tip: u32) -> Self {
            MockBackend {
                notes: notes
                    .into_iter()
                    .map(|v| Zatoshis::from_u64(v).expect("test note values are valid"))
                    .collect(),
                tip: BlockHeight::from_u32(tip),
                stored: None,
                sched_params: crate::scheduling::SchedulingParams::ZIP_318,
            }
        }
    }

    impl MigrationBackend for MockBackend {
        type Error = core::convert::Infallible;

        type Crossing = OrchardToIronwood;

        fn spendable_source_note_values(&self) -> Result<Vec<Zatoshis>, Self::Error> {
            Ok(self.notes.clone())
        }

        fn chain_tip_height(&self) -> Result<BlockHeight, Self::Error> {
            Ok(self.tip)
        }

        fn scheduling_params(&self) -> crate::scheduling::SchedulingParams {
            self.sched_params
        }
    }

    impl PoolMigrationRead for MockBackend {
        type Error = core::convert::Infallible;

        type Crossing = OrchardToIronwood;

        fn get_migration(&self) -> Result<Option<MigrationState>, Self::Error> {
            // Pending-only, per the trait contract: a terminal state is history.
            Ok(self.stored.clone().filter(|s| !s.is_terminal()))
        }

        fn check_step_satisfiability(
            &self,
            _tx: &MigrationTransaction,
            _settle: ReorgSettleDepth,
        ) -> Result<StepSatisfiability, Self::Error> {
            // This mock models a wallet whose environment never obstructs a step; tests that
            // exercise the oracle configure the `zcash_pool_migration_memory` mocks instead.
            Ok(StepSatisfiability::Satisfiable {
                as_of_height: self.tip,
            })
        }

        /// This mock models a wallet whose scan has seen nothing mine; the drive loop's promotion
        /// is exercised against the `satisfiability` module's own store.
        fn mined_height(&self, _txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
            Ok(None)
        }
    }

    impl PoolMigrationWrite for MockBackend {
        fn replace_migration(&mut self, state: &MigrationState) -> Result<(), Self::Error> {
            self.stored = Some(state.clone());
            Ok(())
        }

        fn update_transaction(
            &mut self,
            id: MigrationTransferId,
            state: MigrationTxState,
        ) -> Result<(), Self::Error> {
            if let Some(stored) = &mut self.stored
                && let Some(tx) = stored.transactions.iter_mut().find(|t| t.id == id)
            {
                tx.state = state;
            }
            Ok(())
        }

        /// The contract's no-wallet-tables form: apply the proof and persist the state alone.
        fn store_proved_transaction(
            &mut self,
            state: &mut MigrationState,
            proven: ProvedTransaction,
        ) -> Result<(), Self::Error> {
            proven.apply(state);
            self.replace_migration(state)
        }
    }

    #[test]
    fn plans_a_migration_from_a_balance() {
        let backend = MockBackend::new(vec![100 * COIN, 40 * COIN], 2_000_000);
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        let plan =
            plan_migration(&test_net(), &backend, &mut rng).expect("a fundable balance plans");

        // Something is migrated; the schedule has one entry per funding note; the preparation mints
        // exactly the (reconciled) funding notes; and reconciliation only ever drops, never adds.
        assert!(!plan.funding_notes().is_empty());
        assert_eq!(plan.schedule().len(), plan.funding_notes().len());

        // The preparation schedule mirrors the layers' shape, is non-decreasing within each
        // layer, and each layer starts past the previous one (temporal decoupling with layer
        // serialization).
        assert_eq!(plan.prep_schedule().len(), plan.preparation().layer_count());
        let mut prev_layer_end = TargetHeight::from(2_000_000);
        for (layer, heights) in plan.preparation().layers().iter().zip(plan.prep_schedule()) {
            assert_eq!(heights.len(), layer.len());
            let mut prev = prev_layer_end;
            for &h in heights {
                assert!(h >= prev, "prep schedule is non-decreasing across layers");
                prev = h;
            }
            prev_layer_end = prev;
        }

        // The schedule floor: no transfer is scheduled before the earliest height at which a
        // candidate anchor boundary exists, given the drawn preparation schedule plus the mining
        // margin.
        let est_last_prep = plan
            .prep_schedule()
            .last()
            .and_then(|layer| layer.last())
            .copied()
            .unwrap_or(TargetHeight::from(2_000_000))
            + EST_PREP_LAYER_MINING_BLOCKS;
        let earliest = crate::scheduling::earliest_scheduled_height(
            crate::scheduling::AnchorGrid::new(
                crate::scheduling::SchedulingParams::ZIP_318.anchor_bucket_interval(),
                crate::scheduling::BlockSpacing::UNIFORM,
            ),
            BlockHeight::from_u32(10),
            est_last_prep,
        );
        assert!(
            plan.schedule()
                .iter()
                .all(|s| s.scheduled_height() >= earliest),
            "every scheduled transfer is at or after the anchor-viability floor"
        );
        assert_eq!(
            plan.preparation().funding_notes().len(),
            plan.funding_notes().len()
        );
    }

    /// SHUFFLE (ZIP 318): the crossings are non-increasing, so an unshuffled schedule would
    /// pair them with non-decreasing scheduled heights and the on-chain temporal sequence of
    /// denominations would spell out the balance. The drawn permutation makes the heights
    /// non-monotone in crossing index (deterministic for this seed).
    #[test]
    fn transfer_schedule_is_shuffled() {
        // A balance that splits into several denominations, so the order is observable.
        let backend = MockBackend::new(vec![78 * COIN], 2_000_000);
        let mut rng = ChaCha8Rng::seed_from_u64(3);
        let plan =
            plan_migration(&test_net(), &backend, &mut rng).expect("a fundable balance plans");
        assert!(
            plan.funding_notes().len() >= 4,
            "the balance splits into several transfers: {}",
            plan.funding_notes().len()
        );
        let heights: Vec<u32> = plan
            .schedule()
            .iter()
            .map(|s| u32::from(s.scheduled_height()))
            .collect();
        assert!(
            heights.windows(2).any(|w| w[0] > w[1]),
            "the transfer broadcast order is shuffled: {heights:?}"
        );
    }

    #[test]
    fn empty_balance_has_nothing_to_migrate() {
        let backend = MockBackend::new(Vec::new(), 2_000_000);
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        assert!(matches!(
            plan_migration(&test_net(), &backend, &mut rng),
            Err(MigrationError::NothingToMigrate)
        ));
    }

    /// A split the wallet cannot fund is DEFERRAL, not completion: the balance clears the smallest
    /// self-funding note plus its fee reserve, so it quantizes to a nonempty canonical split, but
    /// consolidating the wallet's dust costs more in preparation fees than the balance can cover —
    /// 120 notes of 10,000 zatoshi need at least eight consolidation transactions (15 inputs each)
    /// whose fees alone exceed half the balance, so no preparation can mint even the split's only
    /// part. The plan reports [`MigrationError::UnfundableSplit`] so an application can
    /// distinguish "deferred until the spendable balance changes" from
    /// [`MigrationError::NothingToMigrate`]'s "only residual value remains".
    #[test]
    fn a_split_the_wallet_cannot_fund_defers_rather_than_completes() {
        let backend = MockBackend::new(vec![10_000; 120], 2_000_000);
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        assert!(matches!(
            plan_migration(&test_net(), &backend, &mut rng),
            Err(MigrationError::UnfundableSplit)
        ));
    }

    /// A typical balance migrates in a single run, whose entry carries BOTH the denomination side
    /// (migratable value and crossing count) and the note-preparation side (layers and transactions),
    /// and the aggregates match the single run.
    #[test]
    fn estimates_a_single_run_with_both_sides() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        let backend = MockBackend::new(vec![142 * COIN], 2_000_000);
        let est = estimate_migration_runs(&test_net(), &backend, &mut rng)
            .expect("a valid balance estimates");

        assert_eq!(est.run_count(), 1);
        let run = est.runs()[0];
        // Denomination side: it crosses value in one or more canonical denominations.
        assert!(u64::from(run.migratable()) > 0);
        assert!(run.crossings() >= 1);
        // Note-preparation side: minting those notes costs at least one layer and one transaction.
        assert!(run.prep_layers() >= 1);
        assert!(run.prep_transactions() >= 1);
        // The aggregates reduce to the single run.
        assert_eq!(est.total_migratable(), run.migratable());
        assert_eq!(est.total_crossings(), run.crossings());
        assert_eq!(est.total_prep_layers(), run.prep_layers());
        assert_eq!(est.total_prep_transactions(), run.prep_transactions());
    }

    /// An empty (or fully sub-quantum) balance is a zero-run estimate, a preview rather than an error.
    #[test]
    fn empty_balance_estimates_zero_runs() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        let empty = MockBackend::new(Vec::new(), 2_000_000);
        let est = estimate_migration_runs(&test_net(), &empty, &mut rng)
            .expect("an empty balance estimates");
        assert_eq!(est.run_count(), 0);
        assert!(est.runs().is_empty());
        assert_eq!(est.total_migratable(), Zatoshis::ZERO);
        assert_eq!(est.final_residual(), Zatoshis::ZERO);
    }

    /// A whale beyond one run's capacity migrates over several runs; its first run crosses the per-run
    /// cap of 50 * 10,000 ZEC in 50 notes, and the aggregate crossings sum the per-run counts.
    #[test]
    fn whale_migrates_over_several_runs() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        let whale = MockBackend::new(vec![1_200_000 * COIN], 2_000_000);
        let est = estimate_migration_runs(&test_net(), &whale, &mut rng)
            .expect("a whale balance estimates");

        assert!(
            est.run_count() >= 2,
            "a whale migrates over several runs, got {}",
            est.run_count()
        );
        let per_run_cap = MIGRATION_MAX_PREPARED_NOTES_PER_RUN.get() as u64 * u64::from(DENOM_CAP);
        assert_eq!(u64::from(est.runs()[0].migratable()), per_run_cap);
        assert_eq!(
            est.runs()[0].crossings(),
            MIGRATION_MAX_PREPARED_NOTES_PER_RUN.get()
        );
        let summed: usize = est.runs().iter().map(|r| r.crossings()).sum();
        assert_eq!(est.total_crossings(), summed);
    }

    /// The estimate depends on the wallet's NOTE STRUCTURE, not just its total value: the same
    /// balance held as one note versus as many small notes costs strictly more note-preparation
    /// work when fragmented (consolidation), and may take more runs — the canonical split reserves
    /// preparation fees optimistically, and a wallet whose real preparation costs more pays for it
    /// by deferring the smallest parts to a later run rather than by publishing a different split.
    #[test]
    fn estimate_depends_on_wallet_note_structure() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        let one_note = MockBackend::new(vec![200 * COIN], 2_000_000);
        let fragmented = MockBackend::new(vec![COIN; 200], 2_000_000); // 200 ZEC as 200 x 1 ZEC

        let est_one = estimate_migration_runs(&test_net(), &one_note, &mut rng).expect("estimates");
        let est_frag =
            estimate_migration_runs(&test_net(), &fragmented, &mut rng).expect("estimates");

        assert_eq!(est_one.run_count(), 1);
        // The fragmented wallet's true consolidation fees exceed the optimistic reserve, so the
        // split's smallest parts defer to a second run (the estimate is deterministic: seeded RNG,
        // fixed wallet). A planner change that moves this is a behavior change to re-derive, not
        // noise to tolerate.
        assert_eq!(est_frag.run_count(), 2);
        assert!(
            est_frag.total_prep_transactions() > est_one.total_prep_transactions(),
            "a fragmented wallet needs more preparation: {} vs {}",
            est_frag.total_prep_transactions(),
            est_one.total_prep_transactions()
        );
    }

    /// The number of signing ROUNDS follows a capacity-limited signer's per-interaction ACTION budget
    /// (a Keystone-style hard limit, not a per-transaction cap): one round per run when the budget
    /// exceeds a whole run, monotonically more rounds as the budget tightens, and each run's rounds
    /// match the optimal packer. Rounds are summed per run (they cannot span runs).
    #[test]
    fn signing_rounds_follow_the_signer_budget() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        // A whale, so there are several runs, each with several transactions.
        let whale = MockBackend::new(vec![1_200_000 * COIN], 2_000_000);
        let est = estimate_migration_runs(&test_net(), &whale, &mut rng).expect("estimates");

        // Total transactions reconcile with the per-side aggregates.
        assert_eq!(
            est.total_transactions(),
            est.total_prep_transactions() + est.total_crossings()
        );

        let huge = SigningRoundBudget::new(NonZeroU32::new(1_000_000).unwrap());
        let keystone = SigningRoundBudget::KEYSTONE;
        let tiny = SigningRoundBudget::new(SigningRoundBudget::minimum_feasible());

        // A budget larger than any run's total actions: one round per run.
        assert_eq!(est.total_signing_rounds(huge), est.run_count());
        // A tighter budget never needs fewer rounds than a looser one.
        assert!(est.total_signing_rounds(keystone) >= est.total_signing_rounds(huge));
        assert!(est.total_signing_rounds(tiny) >= est.total_signing_rounds(keystone));

        // Per-run consistency: the total is the per-run sum, and each run matches the packer.
        let summed: usize = est.runs().iter().map(|r| r.signing_rounds(keystone)).sum();
        assert_eq!(est.total_signing_rounds(keystone), summed);
        for run in est.runs() {
            assert_eq!(
                run.transactions(),
                run.prep_transactions() + run.crossings()
            );
            assert_eq!(
                run.signing_rounds(keystone),
                min_signing_rounds(run.prep_transactions(), run.crossings(), keystone)
            );
        }
    }

    /// A plan whose layers mint two notes of EQUAL value, where a later transaction's
    /// [`PrepInput::Prior`] names the SECOND of them.
    ///
    /// The whole point of the fixture is that the coordinate and a first-fit-by-value search
    /// disagree: first-fit would hand the feeder the first note, the coordinate names the second.
    /// The crate's own planner does not produce such a plan (it emits feeders in claim order), but
    /// [`crate::preparation::PreparationPlan`] is public and validates coordinates —
    /// `PreparationPlan::is_valid` knows nothing of first-fit — so a third-party planner can, and
    /// then the note spent and the note the dependency names must still be the same one.
    ///
    /// `feeder` is the coordinate the layer-1 transaction spends, so a caller can also point it at
    /// something the plan does not mint.
    fn equal_valued_feeders_plan(
        feeder: (usize, usize, usize),
        with_change: bool,
    ) -> MigrationPlan {
        let value = Zatoshis::const_from_u64(10_000_000);
        let funding = Zatoshis::const_from_u64(9_000_000);
        // Two indistinguishable-by-value notes, from different producers. With `with_change`, each
        // minting transaction also returns a change output OF THE SAME VALUE — the shape that lets
        // a `Prior` name a change output and still satisfy `PreparationPlan::is_valid`, which
        // checks that the coordinate names an output of the claimed value, not what that output is
        // FOR.
        let mint = |wallet_index: usize| {
            let mut outputs = alloc::vec![PrepOutput::Intermediate(value)];
            let spend = if with_change {
                outputs.push(PrepOutput::Change(value));
                (value + value).expect("the doubled note value is representable")
            } else {
                value
            };
            crate::preparation::PrepTransaction::from_parts(
                alloc::vec![PrepInput::Wallet {
                    index: wallet_index,
                    value: spend,
                }],
                outputs,
            )
        };
        let (layer, transaction, output) = feeder;
        let spender = crate::preparation::PrepTransaction::from_parts(
            alloc::vec![PrepInput::Prior {
                layer,
                transaction,
                output,
                value,
            }],
            alloc::vec![PrepOutput::Funding(funding)],
        );
        let preparation = crate::preparation::PreparationPlan::from_parts(
            alloc::vec![alloc::vec![mint(0), mint(1)], alloc::vec![spender]],
            alloc::vec![],
        );
        // One crossing per minted note that survives the feeder claim: the funding note the
        // layer-1 transaction mints, and whichever equal-valued note it did NOT spend.
        let denominations = DenominationPlan::from_stored_parts(
            alloc::vec![funding, value],
            Zatoshis::ZERO,
            None,
            Zatoshis::ZERO,
            Zatoshis::const_from_u64(20_000_000),
            Zatoshis::const_from_u64(19_000_000),
        )
        .expect("the stored parts are consistent");
        let height = |h: u32| TargetHeight::from(2_000_000 + h);
        // Real drawn schedules, in the layers' shape: nothing here turns on the heights, but a
        // fixture that could not have been drawn is a fixture that proves less.
        let mut rng = ChaCha8Rng::seed_from_u64(41);
        MigrationPlan {
            denominations,
            preparation,
            prep_schedule: alloc::vec![alloc::vec![height(0), height(1)], alloc::vec![height(2)]],
            schedule: crate::scheduling::schedule(
                &crate::scheduling::SchedulingParams::ZIP_318,
                &crate::scheduling::BlockSpacing::UNIFORM,
                height(100),
                2,
                &mut rng,
            ),
        }
    }

    /// A `Prior` input spends the output its coordinate NAMES, not whichever unclaimed note
    /// happens to have the right value.
    ///
    /// The plan already answers "which note does this input spend" — `PrepInput::Prior` carries
    /// `(layer, transaction, output)` — so re-deriving it by value search would be a second answer
    /// to a settled question, and the two answers part company as soon as two minted notes share a
    /// value. This pins the resolution to the coordinate, in the case that discriminates: the
    /// spender names the SECOND of two equal-valued notes, so a first-fit walk would take the
    /// first.
    ///
    /// Both halves are asserted, because they fail differently. The feeder ordinal is the
    /// mechanism; the crossing's dependency is what a wallet SEES. A first-fit walk would not
    /// desynchronize the two — a crossing's dependency is read off the producer of the note it is
    /// handed, so the dependency and the spent note cannot part company — it would hand the
    /// crossing a DIFFERENT note, from the other producer, committing a differently shaped run
    /// than the plan describes: the feeder would spend the note the plan left for the crossing,
    /// and the crossing would wait on a transaction the plan never made it wait on.
    #[test]
    fn a_feeder_spends_the_output_its_coordinate_names() {
        // Layer 0's SECOND transaction, first output: minted-sequence ordinal 1, where a
        // value search would find ordinal 0.
        let plan = equal_valued_feeders_plan((0, 1, 0), false);
        let run = plan.planned_run();

        assert_eq!(
            run.prep_feeders,
            alloc::vec![
                alloc::vec![],
                alloc::vec![],
                alloc::vec![Some(MintedOrdinal(1))]
            ],
            "the feeder resolves to the coordinate's note, not the first of equal value",
        );

        let rows = &run.rows;
        let (t0, t2) = (rows[0].id(), rows[2].id());
        let leftover_crossing = rows
            .iter()
            .find(|row| matches!(row.kind(), MigrationTxKind::Transfer { crossing: 1 }))
            .expect("the plan has a second crossing");
        assert_eq!(
            leftover_crossing.depends_on(),
            &[t0],
            "the crossing waits on the producer of the note it is left, which is the note the \
             layer-1 transaction did NOT spend",
        );
        let funded_crossing = rows
            .iter()
            .find(|row| matches!(row.kind(), MigrationTxKind::Transfer { crossing: 0 }))
            .expect("the plan has a first crossing");
        assert_eq!(funded_crossing.depends_on(), &[t2]);
    }

    /// A `Prior` naming an output that mints NOTHING — a change output, which stays in the source
    /// pool — resolves to no note at all.
    ///
    /// `PreparationPlan::is_valid` accepts the coordinate this fixture uses: it checks that the
    /// named output carries the claimed value — which this change output deliberately does — and
    /// not what that output is FOR. The plan is nonetheless unbuildable, and the distinction
    /// matters because a value search would happily serve some OTHER note of that value and build
    /// a migration the plan never described. The absence is recorded, and `commit_preparation`
    /// refuses the plan (`PlannedRun::into_buildable`).
    #[test]
    fn a_feeder_naming_a_change_output_resolves_to_nothing() {
        // Layer 0's second transaction, SECOND output: its change, which never enters the minted
        // sequence — while a note of exactly that value is minted by both layer-0 transactions.
        let plan = equal_valued_feeders_plan((0, 1, 1), true);
        let run = plan.planned_run();

        assert_eq!(
            run.prep_feeders[2],
            alloc::vec![None],
            "a change output mints nothing, so the coordinate names nothing to spend",
        );
    }

    /// The in-crate mock store answers the same three questions every store is held to: an empty
    /// store reports nothing, a written migration reads back unchanged, and a transaction-state
    /// update persists.
    ///
    /// Drawn from [`arb_migration_state`] and asserted through the shared conformance suite rather
    /// than written out by hand: no particular field value is what makes any of these true, so
    /// pinning one only narrows what the round-trip is exercised over — and a hand-written fixture
    /// silently stops covering fields the persisted types later grow.
    #[test]
    fn stores_loads_and_updates_a_migration() {
        proptest!(|(
            state in arb_migration_state(),
            new_state in arb_migration_tx_state(),
        )| {
            let mut backend = MockBackend::new(Vec::new(), 0);
            assert_empty_is_none(&backend);
            assert_put_get_roundtrip(&mut backend, &state);
            if let Some(id) = first_transaction_id(&state) {
                assert_update_transaction(&mut backend, &state, id, new_state);
            }
        });
    }
}

#[cfg(all(test, feature = "orchard"))]
mod commit_tests {
    use super::*;
    use crate::{
        build::{
            sign_pczt,
            test_util::{
                TARGET_HEIGHT, account_derivation, assert_every_spend_is_identifiable,
                orchard_ufvk, regtest_network, single_note_witness, spend_signability,
                spending_key,
            },
        },
        denomination::DenominationPlan,
        preparation::{FUNDING_OUTPUTS_PER_TX, PREP_TX_ACTIONS, plan_preparation},
        scheduling::{
            AnchorBucketInterval, AnchorGrid, BlockSpacing, DelayDistribution, SchedulingParams,
        },
    };
    use rand_chacha::ChaCha8Rng;
    use rand_core::SeedableRng;
    use zcash_protocol::{
        consensus::NetworkUpgrade,
        local_consensus::LocalNetwork,
        value::COIN,
        zip318::{CROSSING_DESTINATION_ACTIONS, CROSSING_SOURCE_ACTIONS},
    };

    use orchard::keys::{FullViewingKey, SpendAuthorizingKey};
    use proptest::prelude::*;

    use crate::{
        pools::{crossing::OrchardToIronwood, late_bound::LateBoundCrossing},
        state::AdvanceStep,
        testing::minted_orchard_note,
    };

    /// The canonical fees on the regtest network at the build height, computed exactly as
    /// `plan_migration` computes them.
    fn commit_test_fees() -> (Zatoshis, Zatoshis) {
        let target_height = TargetHeight::from(TARGET_HEIGHT);
        canonical_fees::<OrchardToIronwood, _>(&regtest_network(true), target_height)
            .expect("the canonical fees compute")
    }

    fn prep_fee() -> Zatoshis {
        commit_test_fees().0
    }

    /// A wallet mock holding the account's key and its spendable notes' PLAINTEXTS — nothing
    /// more: with anchors and witnesses deferred to proving time (ZIP 374), building and signing
    /// an entire migration needs no tree access at all. It signs with its own spend-authorizing
    /// key and stores the migration in memory.
    struct CommitMock {
        wallet_notes: Vec<orchard::note::Note>,
        fvk: FullViewingKey,
        ufvk: UnifiedFullViewingKey,
        ask: SpendAuthorizingKey,
        account_derivation: Option<AccountDerivation>,
        stored: Option<MigrationState>,
        tip: BlockHeight,
        sched_params: crate::scheduling::SchedulingParams,
        /// Every anchor boundary handed to [`MigrationProver::prove_transfer`], in call order —
        /// what the proving-time re-draw tests assert against.
        prove_anchors: Vec<BlockHeight>,
        /// Minted notes, by producer and output position, absent from the wallet's unspent notes.
        spent_minted: Vec<(TxId, u32)>,
        scanned: Option<BlockHeight>,
    }

    impl CommitMock {
        /// A mock wallet holding single notes of the given values, derived from `seed`.
        fn new(seed: u64, values: &[u64]) -> Self {
            let sk = spending_key(seed);
            let fvk = FullViewingKey::from(&sk);
            let wallet_notes = values
                .iter()
                .enumerate()
                .map(|(i, &v)| single_note_witness(&fvk, v, seed.wrapping_add(i as u64)).0)
                .collect();
            CommitMock {
                wallet_notes,
                ufvk: orchard_ufvk(&fvk),
                fvk,
                ask: SpendAuthorizingKey::from(&sk),
                account_derivation: Some(account_derivation(seed)),
                stored: None,
                tip: BlockHeight::from_u32(2_000_000),
                sched_params: crate::scheduling::SchedulingParams::ZIP_318,
                prove_anchors: Vec::new(),
                spent_minted: Vec::new(),
                scanned: Some(BlockHeight::from_u32(2_000_000)),
            }
        }
    }

    impl MigrationBackend for CommitMock {
        type Error = core::convert::Infallible;

        type Crossing = OrchardToIronwood;

        fn spendable_source_note_values(&self) -> Result<Vec<Zatoshis>, Self::Error> {
            Ok(self
                .wallet_notes
                .iter()
                .map(|n| Zatoshis::from_u64(n.value().inner()).expect("test note values are valid"))
                .collect())
        }

        fn chain_tip_height(&self) -> Result<BlockHeight, Self::Error> {
            Ok(self.tip)
        }

        fn scheduling_params(&self) -> crate::scheduling::SchedulingParams {
            self.sched_params
        }
    }

    impl PoolMigrationRead for CommitMock {
        type Error = core::convert::Infallible;

        type Crossing = OrchardToIronwood;

        fn get_migration(&self) -> Result<Option<MigrationState>, Self::Error> {
            // Pending-only, per the trait contract: a terminal state is history.
            Ok(self.stored.clone().filter(|s| !s.is_terminal()))
        }

        fn check_step_satisfiability(
            &self,
            _tx: &MigrationTransaction,
            _settle: ReorgSettleDepth,
        ) -> Result<StepSatisfiability, Self::Error> {
            // This mock models a wallet whose environment never obstructs a step; tests that
            // exercise the oracle configure the `zcash_pool_migration_memory` mocks instead.
            Ok(StepSatisfiability::Satisfiable {
                as_of_height: self.tip,
            })
        }

        /// This mock models a wallet whose scan has seen nothing mine; the drive loop's promotion
        /// is exercised against the `satisfiability` module's own store.
        fn mined_height(&self, _txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
            Ok(None)
        }
    }

    impl PoolMigrationWrite for CommitMock {
        fn replace_migration(&mut self, state: &MigrationState) -> Result<(), Self::Error> {
            self.stored = Some(state.clone());
            Ok(())
        }

        fn update_transaction(
            &mut self,
            id: MigrationTransferId,
            state: MigrationTxState,
        ) -> Result<(), Self::Error> {
            if let Some(stored) = &mut self.stored
                && let Some(tx) = stored.transactions.iter_mut().find(|t| t.id == id)
            {
                tx.state = state;
            }
            Ok(())
        }

        /// The contract's no-wallet-tables form: apply the proof and persist the state alone.
        fn store_proved_transaction(
            &mut self,
            state: &mut MigrationState,
            proven: ProvedTransaction,
        ) -> Result<(), Self::Error> {
            proven.apply(state);
            self.replace_migration(state)
        }
    }

    impl MigrationCrypto for CommitMock {
        fn ufvk(&self) -> &UnifiedFullViewingKey {
            &self.ufvk
        }

        fn account_derivation(&self) -> Result<Option<AccountDerivation>, Self::Error> {
            Ok(self.account_derivation.clone())
        }

        fn resolve_wallet_note(&self, index: usize) -> Result<orchard::note::Note, Self::Error> {
            Ok(self.wallet_notes[index])
        }

        /// The note as the stored migration's producer built it: the wallet modelled here has
        /// scanned every block up to `scanned`, and holds every note it was not told is spent.
        fn resolve_minted_note(
            &self,
            txid: TxId,
            position: u32,
        ) -> Result<MintedNoteObservation<orchard::note::Note>, Self::Error> {
            let note = self
                .stored
                .as_ref()
                .filter(|_| !self.spent_minted.contains(&(txid, position)))
                .and_then(|state| minted_orchard_note(state, txid, position));
            Ok(match note {
                Some(note) => MintedNoteObservation::Unspent(note),
                None => MintedNoteObservation::NotUnspent {
                    as_of: self.scanned,
                },
            })
        }
    }

    /// Install a stand-in witness on every still-deferred spend of `pczt`, mimicking the one
    /// structural effect of real proving the engine itself can observe: a PROVEN PCZT carries no
    /// unwitnessed spends, so the deferred-witness rule no longer identifies its real spends.
    /// The path is arbitrary (a single-leaf tree), exactly like the builder's dummy witnesses;
    /// anchors and proofs need the commitment tree the mock does not model, and nothing in the
    /// engine inspects them.
    fn install_stand_in_witnesses(pczt: pczt::Pczt) -> pczt::Pczt {
        use incrementalmerkletree::{Hashable, Level};
        use orchard::tree::{MerkleHashOrchard, MerklePath};

        let witnesses: Vec<(usize, MerklePath)> = crate::pczt_spends::real_spend_nullifiers(&pczt)
            .expect("an unproven migration PCZT has real spends")
            .into_iter()
            .map(|(index, _)| {
                let auth_path = core::array::from_fn(|level| {
                    MerkleHashOrchard::empty_root(Level::from(level as u8))
                });
                (index, MerklePath::from_parts(0, auth_path))
            })
            .collect();
        pczt::roles::updater::Updater::new(pczt)
            .expect("valid PCZT")
            .set_orchard_spend_witnesses(witnesses)
            .expect("the stand-in witnesses install on the deferred spends")
            .finish()
    }

    impl MigrationProver for CommitMock {
        type Error = core::convert::Infallible;

        type Crossing = OrchardToIronwood;

        fn prove_transfer(
            &mut self,
            pczt: pczt::Pczt,
            anchor_boundary: BlockHeight,
        ) -> Result<pczt::Pczt, ProveFailure<Self::Error>> {
            self.prove_anchors.push(anchor_boundary);
            // A stand-in for proving. A real prover resolves the funding note's witness against
            // `anchor_boundary`, installs it and the Orchard source and Ironwood destination
            // anchors through the PCZT `Updater` role, and runs the Orchard + Ironwood provers.
            // Resolving the real witness requires commitment-tree access this mock does not
            // model, so it installs only a stand-in witness on each deferred spend
            // ([`install_stand_in_witnesses`]) — enough that the stored proven bytes, like real
            // proven bytes, no longer identify their real spends by deferred witness. The
            // engine's `prove_transfer` orchestration (reading and passing the persisted
            // `anchor_boundary`, and the Signed -> Proved transition) is what the tests exercise.
            Ok(install_stand_in_witnesses(pczt))
        }

        fn anchor_bucket_interval(&self) -> crate::scheduling::AnchorBucketInterval {
            self.sched_params.anchor_bucket_interval()
        }

        fn prove_preparation(
            &mut self,
            pczt: pczt::Pczt,
            _anchor: BlockHeight,
        ) -> Result<pczt::Pczt, ProveFailure<Self::Error>> {
            // A stand-in for proving, as `prove_transfer` above: a real prover installs the Orchard
            // anchor and every spend's witness and runs the Orchard prover (see
            // `WalletMigrationProver`). This mock models no commitment tree, so it installs only
            // the stand-in witnesses; the engine's `prove_preparation` orchestration is what the
            // tests exercise.
            Ok(install_stand_in_witnesses(pczt))
        }

        /// This mock models no note-lock state, so it reserves nothing and reports no owner; a
        /// transaction it proves therefore carries `lock_owner == None`. The prove-step tests
        /// below exercise the engine's orchestration, not the reservation.
        fn lock_spent_notes(
            &mut self,
            _pczt: &pczt::Pczt,
            _lock_expiry_height: BlockHeight,
        ) -> Result<Option<MigrationLockOwner>, Self::Error> {
            Ok(None)
        }
    }

    /// The account's Orchard SPENDING key, as a caller now hands it to the entry points that sign
    /// (`commit_preparation`, `rebuild_expired_transfer`). Derived from the same `seed` the mock
    /// wallet's key is, so it is that account's own — which those entry points check.
    fn sk(seed: u64) -> orchard::keys::SpendingKey {
        spending_key(seed)
    }

    /// A wallet note value that one preparation transaction splits into several funding notes.
    const SINGLE_NOTE_VALUE: u64 = 78 * COIN;

    /// The fewest crossings whose funding notes one preparation transaction cannot mint, so that
    /// their fan-out takes two layers.
    const TWO_LAYER_CROSSINGS: usize = FUNDING_OUTPUTS_PER_TX + 1;

    /// The most crossings a generated fan-out has: enough to span several preparation layers.
    const MAX_FANOUT_CROSSINGS: usize = 2 * TWO_LAYER_CROSSINGS;

    /// The largest balance the planning test draws: enough for several denominations, and for more
    /// than one run.
    const MAX_PLANNED_BALANCE: u64 = 10_000 * COIN;

    /// A planned single-note migration and the mock wallet that holds the note.
    fn single_note_setup(seed: u64, balance: u64) -> (CommitMock, MigrationPlan) {
        let backend = CommitMock::new(seed, &[balance]);
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&regtest_network(true), &backend, &mut rng)
            .expect("a fundable balance plans");
        (backend, plan)
    }

    /// [`CommitMock`] migrating along [`LateBoundCrossing`]: the same wallet and builders, but a
    /// source pool whose nullifiers are fixed only once the notes they spend are mined.
    struct LateBoundMock(CommitMock);

    impl MigrationBackend for LateBoundMock {
        type Error = core::convert::Infallible;

        type Crossing = LateBoundCrossing;

        fn spendable_source_note_values(&self) -> Result<Vec<Zatoshis>, Self::Error> {
            self.0.spendable_source_note_values()
        }

        fn chain_tip_height(&self) -> Result<BlockHeight, Self::Error> {
            self.0.chain_tip_height()
        }

        fn scheduling_params(&self) -> crate::scheduling::SchedulingParams {
            self.0.scheduling_params()
        }
    }

    impl PoolMigrationRead for LateBoundMock {
        type Error = core::convert::Infallible;

        type Crossing = LateBoundCrossing;

        fn get_migration(&self) -> Result<Option<MigrationState>, Self::Error> {
            self.0.get_migration()
        }

        fn check_step_satisfiability(
            &self,
            tx: &MigrationTransaction,
            settle: ReorgSettleDepth,
        ) -> Result<StepSatisfiability, Self::Error> {
            self.0.check_step_satisfiability(tx, settle)
        }

        fn mined_height(&self, txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
            self.0.mined_height(txid)
        }
    }

    impl PoolMigrationWrite for LateBoundMock {
        fn replace_migration(&mut self, state: &MigrationState) -> Result<(), Self::Error> {
            self.0.replace_migration(state)
        }

        fn update_transaction(
            &mut self,
            id: MigrationTransferId,
            state: MigrationTxState,
        ) -> Result<(), Self::Error> {
            self.0.update_transaction(id, state)
        }

        fn store_proved_transaction(
            &mut self,
            state: &mut MigrationState,
            proven: ProvedTransaction,
        ) -> Result<(), Self::Error> {
            self.0.store_proved_transaction(state, proven)
        }
    }

    impl MigrationCrypto for LateBoundMock {
        fn ufvk(&self) -> &UnifiedFullViewingKey {
            self.0.ufvk()
        }

        fn account_derivation(&self) -> Result<Option<AccountDerivation>, Self::Error> {
            self.0.account_derivation()
        }

        fn resolve_wallet_note(&self, index: usize) -> Result<orchard::note::Note, Self::Error> {
            self.0.resolve_wallet_note(index)
        }

        fn resolve_minted_note(
            &self,
            txid: TxId,
            position: u32,
        ) -> Result<MintedNoteObservation<orchard::note::Note>, Self::Error> {
            self.0.resolve_minted_note(txid, position)
        }
    }

    impl MigrationProver for LateBoundMock {
        type Error = core::convert::Infallible;

        type Crossing = LateBoundCrossing;

        fn prove_transfer(
            &mut self,
            pczt: pczt::Pczt,
            anchor_boundary: BlockHeight,
        ) -> Result<pczt::Pczt, ProveFailure<Self::Error>> {
            self.0.prove_transfer(pczt, anchor_boundary)
        }

        fn prove_preparation(
            &mut self,
            pczt: pczt::Pczt,
            anchor: BlockHeight,
        ) -> Result<pczt::Pczt, ProveFailure<Self::Error>> {
            self.0.prove_preparation(pczt, anchor)
        }

        fn anchor_bucket_interval(&self) -> crate::scheduling::AnchorBucketInterval {
            self.0.anchor_bucket_interval()
        }

        fn lock_spent_notes(
            &mut self,
            pczt: &pczt::Pczt,
            lock_expiry_height: BlockHeight,
        ) -> Result<Option<MigrationLockOwner>, Self::Error> {
            self.0.lock_spent_notes(pczt, lock_expiry_height)
        }
    }

    /// Commit `plan` in process along [`LateBoundCrossing`].
    fn commit_late_bound(
        backend: &mut LateBoundMock,
        plan: &MigrationPlan,
        seed: u64,
    ) -> Result<CommitOutput<orchard::note::Note>, CommitError<core::convert::Infallible>> {
        let key = sk(seed);
        commit_preparation_with_funding(
            &regtest_network(true),
            TargetHeight::from(TARGET_HEIGHT),
            backend,
            &key,
            plan,
            &mut ChaCha8Rng::seed_from_u64(seed + 1),
            ReplanThreshold::DEFAULT,
        )
        .map(|(state, transfer_funding)| CommitOutput {
            state,
            unsigned: Vec::new(),
            transfer_funding,
        })
    }

    /// A transaction's signing time is the join over its spends: a wallet note is fixed at plan,
    /// a minted note when the source pool fixes it.
    #[test]
    fn signing_time_is_the_join_over_spends() {
        use SpendOrigin::{Minted, Wallet};

        assert_eq!(
            signing_time::<OrchardToIronwood, _>([Wallet, Minted]),
            BindingTime::Plan
        );
        assert_eq!(signing_time::<LateBoundCrossing, _>([]), BindingTime::Plan);
        assert_eq!(
            signing_time::<LateBoundCrossing, _>([Wallet, Wallet]),
            BindingTime::Plan
        );
        assert_eq!(
            signing_time::<LateBoundCrossing, _>([Wallet, Minted]),
            BindingTime::InputsMined
        );
    }

    /// The planned-run facts a commit must preserve for every transaction, whether it builds the
    /// transaction or defers it: identity, kind, dependencies and heights.
    fn skeleton(
        state: &MigrationState,
    ) -> Vec<(
        MigrationTransferId,
        MigrationTxKind,
        Vec<MigrationTransferId>,
        TargetHeight,
        BlockHeight,
    )> {
        state
            .transactions
            .iter()
            .map(|t| {
                (
                    t.id,
                    t.kind,
                    t.depends_on.clone(),
                    t.scheduled_height,
                    t.expiry_height,
                )
            })
            .collect()
    }

    /// Everything a deferred transaction must carry, and nothing it must not: it is `Planned`,
    /// holds no artifact, caches no nullifier, records no minted output and no change, and a
    /// transfer still has the anchor boundary drawn at scheduling time.
    fn assert_planned_row(tx: &MigrationTransaction) {
        assert_eq!(tx.state, MigrationTxState::Planned);
        assert_eq!(tx.built, None);
        assert!(tx.spend_nullifiers.is_empty());
        assert_eq!(tx.orchard_change, None);
        assert_eq!(tx.lock_owner, None);
        assert_eq!(tx.unsatisfiable, None);
        assert_eq!(tx.broadcast_failure_at, None);
        assert_eq!(
            tx.anchor_boundary.is_some(),
            matches!(tx.kind, MigrationTxKind::Transfer { .. }),
            "only a transfer anchors to a drawn boundary"
        );
    }

    /// With a source pool whose nullifiers are fixed only once the spent notes are mined, every
    /// transfer spending a note the migration's own preparation mints is committed `Planned`,
    /// while the preparation, spending the wallet's note, is built and signed. The whole
    /// migration is persisted.
    #[test]
    fn a_late_bound_source_defers_spends_of_minted_notes() {
        let seed = 31u64;
        let (backend, plan) = single_note_setup(seed, SINGLE_NOTE_VALUE);
        assert_eq!(plan.preparation().layers().len(), 1);

        let mut backend = LateBoundMock(backend);
        let output = commit_late_bound(&mut backend, &plan, seed).expect("the migration commits");
        let state = &output.state;
        assert_eq!(
            backend.0.stored.as_ref(),
            Some(state),
            "the whole migration is persisted"
        );
        for tx in &state.transactions {
            match tx.kind {
                MigrationTxKind::Preparation { .. } => {
                    assert_eq!(tx.state, MigrationTxState::Signed);
                    assert!(!tx.minted_outputs().is_empty());
                }
                MigrationTxKind::Transfer { .. } => {
                    assert!(!tx.depends_on.is_empty(), "funded by the preparation");
                    assert_planned_row(tx);
                }
            }
        }
        assert!(
            output.transfer_funding.is_empty(),
            "a deferred transfer has no funding note yet"
        );
    }

    /// Deferring a layer keeps the plan's note numbering: a two-layer fan-out commits layer 0
    /// built and everything after it `Planned`, with the same identities, dependencies and
    /// heights the Orchard commit of the same plan records.
    #[test]
    fn a_late_bound_source_defers_every_layer_after_the_first() {
        let seed = 41u64;
        let (orchard_backend, plan, _) = two_layer_whale_setup(seed);
        let (late_backend, _, _) = two_layer_whale_setup(seed);

        let mut orchard_backend = orchard_backend;
        let orchard = commit_preparation(
            &regtest_network(true),
            TargetHeight::from(TARGET_HEIGHT),
            &mut orchard_backend,
            &sk(seed),
            &plan,
            &mut ChaCha8Rng::seed_from_u64(seed + 1),
            ReplanThreshold::DEFAULT,
        )
        .expect("the Orchard migration commits");
        let mut late_backend = LateBoundMock(late_backend);
        let late =
            commit_late_bound(&mut late_backend, &plan, seed).expect("the migration commits");

        assert_eq!(skeleton(&late.state), skeleton(&orchard));
        for tx in &late.state.transactions {
            let first_layer = matches!(tx.kind, MigrationTxKind::Preparation { layer: 0, .. });
            if first_layer {
                assert_eq!(tx.state, MigrationTxState::Signed);
            } else {
                assert_planned_row(tx);
            }
        }
        assert!(
            orchard
                .transactions
                .iter()
                .all(|t| t.state == MigrationTxState::Signed),
            "an Orchard source binds at plan, so it defers nothing"
        );
    }

    /// The direct-funding slots follow every minted slot, so a deferred producer must still hold
    /// its slots: with a two-layer fan-out deferred, the directly funded transfer is built at
    /// commit and spends exactly the direct wallet note.
    #[test]
    fn a_late_bound_commit_builds_a_direct_transfer_beside_a_deferred_fanout() {
        let seed = 53u64;
        let (backend, plan) = fanout_setup(seed, &[COIN; TWO_LAYER_CROSSINGS + 1], true);
        assert_eq!(plan.preparation().layers().len(), 2);
        assert_eq!(plan.preparation().direct_funding_notes().len(), 1);
        let direct_note = backend.wallet_notes[1];

        let mut backend = LateBoundMock(backend);
        let output = commit_late_bound(&mut backend, &plan, seed).expect("the migration commits");
        let built_transfers: Vec<&MigrationTransaction> = output
            .state
            .transactions
            .iter()
            .filter(|t| t.state.is_built() && matches!(t.kind, MigrationTxKind::Transfer { .. }))
            .collect();
        assert_eq!(
            built_transfers.len(),
            1,
            "only the direct transfer is built"
        );
        let transfer = built_transfers[0];
        assert!(transfer.depends_on.is_empty());
        assert_eq!(
            transfer.spend_nullifiers,
            vec![
                direct_note
                    .nullifier(&FullViewingKey::from(&sk(seed)))
                    .to_bytes()
            ],
            "it spends the direct note"
        );
        assert_eq!(output.transfer_funding, vec![(transfer.id, direct_note)]);
    }

    /// For an external signer, only the transactions built at commit are handed out to sign: a
    /// deferred one has nothing to sign yet.
    #[test]
    fn a_late_bound_external_commit_hands_out_only_built_transactions() {
        let seed = 43u64;
        let (backend, plan, _) = two_layer_whale_setup(seed);
        let mut backend = LateBoundMock(backend);
        let (state, unsigned) = build_preparation_unsigned(
            &regtest_network(true),
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &plan,
            &mut ChaCha8Rng::seed_from_u64(seed + 1),
            ReplanThreshold::DEFAULT,
        )
        .expect("the migration commits");
        let built: Vec<MigrationTransferId> = state
            .transactions
            .iter()
            .filter(|t| t.state.is_built())
            .map(|t| t.id)
            .collect();
        let handed_out: Vec<MigrationTransferId> = unsigned.iter().map(|u| u.id).collect();
        assert_eq!(handed_out, built);
        for tx in state.transactions.iter().filter(|t| t.state.is_built()) {
            assert_eq!(tx.state, MigrationTxState::AwaitingSignature);
        }
    }

    /// A deferred transaction cannot also spend a wallet note: its wallet input would be named by
    /// an index into the spendable set as it was at planning time. The commit refuses such a plan
    /// whole and persists nothing.
    #[test]
    fn a_late_bound_commit_refuses_a_deferred_spend_of_a_wallet_note() {
        let seed = 47u64;
        let (backend, plan, _) = two_layer_whale_setup(seed);
        let mut layers = plan.preparation().layers().to_vec();
        let mixed = layers[1]
            .first_mut()
            .expect("the second layer has a transaction");
        let mut inputs = mixed.inputs().to_vec();
        inputs.push(PrepInput::Wallet {
            index: 0,
            value: Zatoshis::const_from_u64(COIN),
        });
        let outputs = mixed.outputs().to_vec();
        *mixed = PrepTransaction::from_parts(inputs, outputs);
        let plan = MigrationPlan {
            preparation: PreparationPlan::from_parts(
                layers,
                plan.preparation().direct_funding_notes().to_vec(),
            ),
            ..plan
        };

        let mut backend = LateBoundMock(backend);
        let result = commit_late_bound(&mut backend, &plan, seed);
        assert!(
            matches!(&result, Err(CommitError::InconsistentPlan(_))),
            "a deferred transaction spending a wallet note is refused: {:?}",
            result.as_ref().err()
        );
        assert!(backend.0.stored.is_none(), "nothing is persisted");
    }

    /// A transfer funded directly by a wallet note spends a note that is already mined, so even a
    /// late-bound source pool fixes its nullifier at plan, and the migration commits.
    #[test]
    fn a_late_bound_source_commits_spends_of_wallet_notes() {
        let seed = 37u64;
        let (_, transfer_fee) = commit_test_fees();
        let (backend, plan) = single_note_setup(seed, COIN + u64::from(transfer_fee));
        assert!(
            plan.preparation().layers().is_empty(),
            "the note funds its crossing directly"
        );
        assert_eq!(plan.preparation().direct_funding_notes().len(), 1);

        let mut backend = LateBoundMock(backend);
        let output = commit_late_bound(&mut backend, &plan, seed).expect("the migration commits");
        assert_eq!(output.state.transactions.len(), 1);
        assert!(backend.0.stored.is_some(), "the migration is persisted");
    }

    /// A wallet note value: whole ZEC with a sub-ZEC remainder; exactly one funding value (a
    /// crossing plus the transfer fee), which the plan spends directly without preparation; or a
    /// note too small to fund a crossing, which preparation consolidates into a feeder that a
    /// later layer spends.
    fn arb_wallet_note() -> impl Strategy<Value = u64> {
        let (_, transfer_fee) = commit_test_fees();
        prop_oneof![
            (1u64..=12, 0..COIN).prop_map(|(whole, part)| whole * COIN + part),
            (COIN / 10)..COIN,
            (1u64..=5).prop_map(move |crossing| crossing * COIN + u64::from(transfer_fee)),
        ]
    }

    proptest! {
        // Each case plans and commits two whole migrations, building every transaction.
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// Committing the same plan along a crossing whose source binds late builds exactly the
        /// transactions that spend no minted note and defers the rest, and changes nothing else:
        /// every transaction keeps the identity, kind, dependencies and heights the Orchard
        /// commit records, a deferred one carries no built data, a built one carries its
        /// nullifiers and (for a preparation) its minted-output positions, and the persisted
        /// state is the returned one. An Orchard source defers nothing.
        #[test]
        fn a_late_bound_commit_defers_exactly_the_spends_of_minted_notes(
            notes in proptest::collection::vec(arb_wallet_note(), 1..=6),
            seed in 0u64..1_000,
        ) {
            let orchard_backend = CommitMock::new(seed, &notes);
            let plan = plan_migration(
                &regtest_network(true),
                &orchard_backend,
                &mut ChaCha8Rng::seed_from_u64(seed),
            );
            prop_assume!(plan.is_ok());
            let plan = plan.expect("checked above");

            check_late_bound_commit(seed, orchard_backend, CommitMock::new(seed, &notes), &plan)?;
        }

        /// The same property over fan-outs of up to [`MAX_FANOUT_CROSSINGS`] crossings, which span several preparation
        /// layers, with and without a crossing funded directly by a wallet note: the plans where
        /// a deferred producer's minted notes and a direct note share the minted pool.
        #[test]
        fn a_late_bound_fanout_defers_exactly_the_spends_of_minted_notes(
            crossings in arb_fanout_crossings(),
            direct in any::<bool>(),
            seed in 0u64..1_000,
        ) {
            let (orchard_backend, plan) = fanout_setup(seed, &crossings, direct);
            let (late_backend, _) = fanout_setup(seed, &crossings, direct);
            check_late_bound_commit(seed, orchard_backend, late_backend, &plan)?;
        }
    }

    /// Scheduling parameters under which every height is an anchor boundary and about half of the
    /// drawn delays are zero, so that a schedule reaches both of its lower limits: a transaction
    /// at the first height of its schedule, and a transfer scheduled exactly on a boundary.
    fn finest_grid_params() -> SchedulingParams {
        let one_block = NonZeroU32::MIN;
        let delay =
            DelayDistribution::new(one_block, one_block).expect("the cap is not below the mean");
        let interval = AnchorBucketInterval::custom(one_block);
        SchedulingParams::new(interval, delay, delay)
    }

    proptest! {
        // Each case derives a wallet and plans a whole migration.
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// A plan schedules nothing at or below the chain tip: those heights are already mined.
        #[test]
        fn a_plan_schedules_every_transaction_above_the_tip(
            notes in proptest::collection::vec(arb_wallet_note(), 1..=6),
            tip in 1_000u32..3_000_000,
            seed in any::<u64>(),
        ) {
            let mut backend = CommitMock::new(seed, &notes);
            backend.tip = BlockHeight::from_u32(tip);
            backend.sched_params = finest_grid_params();
            let mut rng = ChaCha8Rng::seed_from_u64(seed);

            let plan = plan_migration(&regtest_network(true), &backend, &mut rng);
            prop_assume!(plan.is_ok());
            let plan = plan.expect("checked above");

            let exp_earliest = TargetHeight::from(backend.tip + 1);
            for scheduled in plan.prep_schedule().iter().flatten() {
                prop_assert!(*scheduled >= exp_earliest);
            }
            for slot in plan.schedule() {
                prop_assert!(slot.scheduled_height() >= exp_earliest);
            }
        }
    }

    /// Check that every transfer of `state` has an anchor at least one boundary older than the
    /// most recent boundary at the tip it is broadcast from, one below its scheduled height.
    fn check_transfer_anchor_ages(state: &MigrationState) -> Result<(), TestCaseError> {
        let grid = AnchorGrid::new(state.anchor_bucket_interval(), BlockSpacing::UNIFORM);
        for tx in &state.transactions {
            if let MigrationTxKind::Transfer { .. } = tx.kind {
                let anchor = tx.anchor_boundary.expect("a transfer carries its boundary");
                let broadcast_tip = tx.scheduled_height.saturating_sub(1);
                let most_recent = grid.boundary_at_or_below(broadcast_tip);
                prop_assert!(
                    anchor < most_recent,
                    "transfer {:?} has anchor {}, but the most recent boundary at its broadcast \
                     tip {} is {}",
                    tx.id,
                    anchor,
                    broadcast_tip,
                    most_recent,
                );
            }
        }
        Ok(())
    }

    proptest! {
        // Each case plans a migration and commits it twice, building its transactions.
        #![proptest_config(ProptestConfig::with_cases(16))]

        /// A commit draws no age-0 anchor, for a transfer that it builds and for one whose build
        /// it defers.
        #[test]
        fn a_commit_never_draws_an_age_zero_anchor(
            notes in proptest::collection::vec(arb_wallet_note(), 1..=3),
            seed in 0u64..1_000,
        ) {
            let mut backend = CommitMock::new(seed, &notes);
            backend.sched_params = finest_grid_params();
            let mut late_backend = CommitMock::new(seed, &notes);
            late_backend.sched_params = finest_grid_params();
            let mut late_backend = LateBoundMock(late_backend);
            let params = regtest_network(true);
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let plan = plan_migration(&params, &backend, &mut rng);
            prop_assume!(plan.is_ok());
            let plan = plan.expect("checked above");

            let state = commit_preparation(
                &params,
                TargetHeight::from(TARGET_HEIGHT),
                &mut backend,
                &sk(seed),
                &plan,
                &mut rng,
                ReplanThreshold::DEFAULT,
            )
            .expect("the migration commits");
            let late_output = commit_late_bound(&mut late_backend, &plan, seed)
                .expect("the late-bound migration commits");

            check_transfer_anchor_ages(&state)?;
            check_transfer_anchor_ages(&late_output.state)?;
        }
    }

    proptest! {
        // Each case commits and rebuilds a transfer, building a transaction for each.
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// Rebuilding an expired transfer draws no age-0 anchor for its new schedule.
        #[test]
        fn a_rebuild_never_draws_an_age_zero_anchor(seed in 0u64..1_000) {
            let params = regtest_network(true);
            let (prep_fee, transfer_fee) = commit_test_fees();
            // One note that funds a crossing directly, and one that covers the preparation fee
            // the planner reserves.
            let notes = [COIN + u64::from(transfer_fee), u64::from(prep_fee)];
            let mut backend = CommitMock::new(seed, &notes);
            backend.sched_params = finest_grid_params();
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let plan =
                plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
            let mut state = commit_preparation(
                &params,
                TargetHeight::from(TARGET_HEIGHT),
                &mut backend,
                &sk(seed),
                &plan,
                &mut rng,
                ReplanThreshold::DEFAULT,
            )
            .expect("the migration commits");
            prop_assert_eq!(state.transactions.len(), 1);
            let expired = state.transactions[0].clone();
            backend.tip = expired.expiry_height + 1;

            rebuild_expired_transfer(
                &params,
                &backend,
                &sk(seed),
                &mut state,
                expired.id,
                &mut rng,
            )
            .map(expect_built)
            .expect("the expired transfer is rebuilt");

            let rebuilt = &state.transactions[0];
            prop_assert!(rebuilt.scheduled_height > expired.scheduled_height);
            check_transfer_anchor_ages(&state)?;
        }
    }

    proptest! {
        // Each case plans and commits a whole migration, building every transaction.
        #![proptest_config(ProptestConfig::with_cases(8))]

        /// The proving-time re-draw takes a boundary only once the wallet has scanned the boundary
        /// after it. With the funding note mined after the drawn boundary, the next boundary is
        /// the lowest candidate: there is nothing to draw one block before the boundary that
        /// follows it, and it is the only candidate at that boundary.
        #[test]
        fn the_proving_redraw_waits_for_the_boundary_after_its_anchor(
            funding_offset in 1..=AnchorBucketInterval::ZIP_318.block_count().get(),
            seed in 0u64..1_000,
        ) {
            let (mut backend, mut state, transfer_id, producer_id, drawn_boundary) =
                committed_with_prep_funded_transfer(seed);
            let params = regtest_network(true);
            let interval = state.anchor_bucket_interval().block_count().get();
            let exp_anchor = drawn_boundary + interval;
            let following_boundary = exp_anchor + interval;
            state.mark_mined(producer_id, drawn_boundary + funding_offset);
            let mut rng = ChaCha8Rng::seed_from_u64(seed);

            let before = prove_transfer(
                &params,
                &mut backend,
                &mut state,
                transfer_id,
                following_boundary - 1,
                &mut rng,
            )
            .expect("nothing to draw is a retry, not an error");
            let at = prove_transfer(
                &params,
                &mut backend,
                &mut state,
                transfer_id,
                following_boundary,
                &mut rng,
            )
            .expect("proves the transfer against the re-drawn boundary");

            prop_assert_eq!(before, ProveOutcome::NotYetProvable);
            prop_assert!(matches!(at, ProveOutcome::Proved(_)));
            prop_assert_eq!(backend.prove_anchors, vec![exp_anchor]);
        }
    }

    /// The crossing values of a fan-out of up to [`MAX_FANOUT_CROSSINGS`] crossings.
    fn arb_fanout_crossings() -> impl Strategy<Value = Vec<u64>> {
        proptest::collection::vec(
            prop_oneof![Just(COIN), Just(2 * COIN), Just(5 * COIN)],
            1..=MAX_FANOUT_CROSSINGS,
        )
    }

    /// Build, in process along [`LateBoundCrossing`], the planned transaction `id` of `state`.
    fn build_late_bound(
        backend: &LateBoundMock,
        state: &mut MigrationState,
        id: MigrationTransferId,
        seed: u64,
    ) -> Result<BuildOutcome<()>, BuildPlannedError<core::convert::Infallible>> {
        let key = sk(seed);
        let mut rng =
            ChaCha8Rng::seed_from_u64(seed.wrapping_mul(1_000) + u64::from(u32::from(id)));
        build_planned_transaction(&regtest_network(true), backend, &key, state, id, &mut rng)
    }

    /// Rebuild, in process along [`LateBoundCrossing`], the expired transfer `id` of `state`.
    fn rebuild_late_bound(
        backend: &LateBoundMock,
        state: &mut MigrationState,
        id: MigrationTransferId,
        seed: u64,
    ) -> Result<BuildOutcome<()>, RebuildError<core::convert::Infallible>> {
        let key = sk(seed);
        let mut rng = ChaCha8Rng::seed_from_u64(seed + u64::from(u32::from(id)));
        rebuild_expired_transfer(&regtest_network(true), backend, &key, state, id, &mut rng)
    }

    /// What a build that must succeed handed over.
    fn expect_built<T: fmt::Debug>(outcome: BuildOutcome<T>) -> T {
        match outcome {
            BuildOutcome::Built(built) => built,
            BuildOutcome::NotYetBuildable | BuildOutcome::MarkedUnsatisfiable { .. } => {
                panic!("the transaction builds, got {outcome:?}")
            }
        }
    }

    /// Move the tip of `backend`, and its scan, past the expiry of every transaction of `state`.
    fn expire_all(backend: &mut LateBoundMock, state: &MigrationState) {
        let last_expiry = state.transactions.iter().map(|t| t.expiry_height).max();
        let tip = last_expiry.expect("the migration has transactions") + 1;
        backend.0.tip = tip;
        backend.0.scanned = Some(tip);
    }

    /// The ids the kernel offers to build at the tip of `backend`.
    fn offered_builds(backend: &LateBoundMock, state: &MigrationState) -> Vec<MigrationTransferId> {
        let targets = DuenessTargets::at(TargetHeight::from(backend.0.tip + 1));
        match state.next_step(targets, &[]) {
            AdvanceStep::Build { ids } => ids,
            AdvanceStep::Prove { .. }
            | AdvanceStep::Broadcast { .. }
            | AdvanceStep::Rebuild { .. }
            | AdvanceStep::Replan
            | AdvanceStep::Reevaluate
            | AdvanceStep::Waiting
            | AdvanceStep::Complete => Vec::new(),
        }
    }

    /// Mark every built, unmined transaction of `state` mined in the next block, persist it through
    /// `backend` as a driver does, and return the ids mined.
    fn mine_built(
        backend: &mut LateBoundMock,
        state: &mut MigrationState,
    ) -> Vec<MigrationTransferId> {
        let ids: Vec<MigrationTransferId> = state
            .transactions
            .iter()
            .filter(|t| t.state.is_built() && t.state.mined_height().is_none())
            .map(|t| t.id)
            .collect();
        let height = backend.0.tip + 1;
        backend.0.tip = height;
        backend.0.scanned = Some(height);
        for id in &ids {
            state.mark_mined(*id, height);
        }
        backend
            .replace_migration(state)
            .expect("the mock store is infallible");
        ids
    }

    /// Drive a committed late-bound migration until nothing is planned: mine what is built, build
    /// what that makes buildable, and persist each step. Returns the ids each round built.
    fn build_to_completion(
        backend: &mut LateBoundMock,
        state: &mut MigrationState,
        seed: u64,
    ) -> Vec<Vec<MigrationTransferId>> {
        let mut rounds = Vec::new();
        while state
            .transactions
            .iter()
            .any(|t| t.state == MigrationTxState::Planned)
        {
            mine_built(backend, state);
            let ids = offered_builds(backend, state);
            assert!(
                !ids.is_empty(),
                "a round with planned work builds something"
            );
            for id in &ids {
                let outcome = build_late_bound(backend, state, *id, seed)
                    .expect("a planned transaction builds once its producers mine");
                assert!(matches!(outcome, BuildOutcome::Built(_)));
            }
            backend
                .replace_migration(state)
                .expect("the mock store is infallible");
            rounds.push(ids);
        }
        rounds
    }

    /// The nullifier of the note the plan assigned `ordinal`, read from the output its producer
    /// minted it at in `state`.
    fn assigned_nullifier(
        state: &MigrationState,
        assignment: &NoteAssignment,
        ordinal: Option<MintedOrdinal>,
        fvk: &FullViewingKey,
    ) -> [u8; 32] {
        let planned = &assignment.minted[ordinal.expect("the plan assigns every spend").0];
        let producer = state
            .transactions
            .iter()
            .find(|t| Some(t.id) == planned.producer)
            .expect("a deferred spend names a minted note");
        let position = producer.minted_outputs()[planned.output];
        let note = minted_orchard_note(
            state,
            producer.txid().expect("the producer is built"),
            position,
        )
        .expect("the producer mints the note at the recorded position");
        assert_eq!(note.value().inner(), u64::from(planned.value));
        note.nullifier(fvk).to_bytes()
    }

    /// Every transaction that spends a minted note spends exactly the notes the plan assigned it,
    /// as its producers minted them, and no note is spent twice across the migration.
    fn assert_spends_follow_the_assignment(state: &MigrationState, fvk: &FullViewingKey) {
        let assignment = assign_notes(&state.preparation, &state.funding_notes());
        let mut all = Vec::new();
        for tx in &state.transactions {
            assert!(tx.state.is_built(), "transaction {:?} is built", tx.id);
            let mut spent = tx.spend_nullifiers.clone();
            all.extend(spent.iter().copied());
            if tx.depends_on.is_empty() {
                continue;
            }
            let mut exp_spent: Vec<[u8; 32]> = match tx.kind {
                MigrationTxKind::Preparation { .. } => assignment.prep_feeders
                    [u32::from(tx.id) as usize]
                    .iter()
                    .map(|ordinal| assigned_nullifier(state, &assignment, *ordinal, fvk))
                    .collect(),
                MigrationTxKind::Transfer { crossing } => vec![assigned_nullifier(
                    state,
                    &assignment,
                    assignment.transfer_funding[crossing],
                    fvk,
                )],
            };
            spent.sort();
            exp_spent.sort();
            assert_eq!(
                spent, exp_spent,
                "transaction {:?} spends its assigned notes",
                tx.id
            );
        }
        let count = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), count, "no note is spent twice");
    }

    /// A transfer deferred at commit is built once the preparation minting its funding note is
    /// mined, and not before: it then spends exactly that note, keeps every height and the anchor
    /// boundary commit drew, and is signed as the Orchard commit signs it.
    #[test]
    fn a_late_bound_transfer_is_built_once_its_funding_note_mines() {
        let seed = 31u64;
        let (orchard_backend, plan) = single_note_setup(seed, SINGLE_NOTE_VALUE);
        let mut orchard_backend = orchard_backend;
        let orchard = commit_preparation(
            &regtest_network(true),
            TargetHeight::from(TARGET_HEIGHT),
            &mut orchard_backend,
            &sk(seed),
            &plan,
            &mut ChaCha8Rng::seed_from_u64(seed + 1),
            ReplanThreshold::DEFAULT,
        )
        .expect("the Orchard migration commits");
        let (late_backend, _) = single_note_setup(seed, SINGLE_NOTE_VALUE);
        let mut backend = LateBoundMock(late_backend);
        let mut state = commit_late_bound(&mut backend, &plan, seed)
            .expect("the migration commits")
            .state;
        let committed = state.clone();

        let exp_built: Vec<MigrationTransferId> = state
            .transactions
            .iter()
            .filter(|t| matches!(t.kind, MigrationTxKind::Transfer { .. }))
            .map(|t| t.id)
            .collect();
        for id in &exp_built {
            let outcome = build_late_bound(&backend, &mut state, *id, seed);
            assert!(matches!(outcome, Ok(BuildOutcome::NotYetBuildable)));
        }
        assert_eq!(
            state, committed,
            "nothing is built while the producer is unmined"
        );

        let rounds = build_to_completion(&mut backend, &mut state, seed);
        assert_eq!(rounds, vec![exp_built]);
        assert_eq!(skeleton(&state), skeleton(&committed));
        for (tx, before) in state.transactions.iter().zip(&committed.transactions) {
            assert_eq!(tx.anchor_boundary, before.anchor_boundary);
            if matches!(tx.kind, MigrationTxKind::Transfer { .. }) {
                assert_eq!(tx.state, MigrationTxState::Signed);
                assert_eq!(tx.spend_nullifiers.len(), 1);
                assert!(tx.minted_outputs().is_empty());
            }
        }
        assert_spends_follow_the_assignment(&state, &backend.0.fvk);
        // The preparation is built from the same randomness in both commits, so it mints the same
        // notes, and each transfer spends the same one the Orchard commit's transfer spends.
        for (late_tx, orchard_tx) in state.transactions.iter().zip(&orchard.transactions) {
            assert_eq!(late_tx.spend_nullifiers, orchard_tx.spend_nullifiers);
            assert_eq!(late_tx.orchard_change, orchard_tx.orchard_change);
        }
    }

    /// A two-layer fan-out is built layer by layer: each round builds exactly the transactions
    /// whose producers the previous round mined, and the finished migration spends every minted
    /// note where the plan assigned it.
    #[test]
    fn a_late_bound_fanout_is_built_layer_by_layer() {
        let seed = 41u64;
        let (late_backend, plan, _) = two_layer_whale_setup(seed);
        let mut backend = LateBoundMock(late_backend);
        let mut state = commit_late_bound(&mut backend, &plan, seed)
            .expect("the migration commits")
            .state;
        let committed = state.clone();

        let rounds = build_to_completion(&mut backend, &mut state, seed);
        assert_eq!(rounds.len(), plan.preparation_layer_count());
        for round in &rounds {
            for id in round {
                let before = &committed.transactions[u32::from(*id) as usize];
                assert_eq!(before.state, MigrationTxState::Planned);
            }
        }
        assert_eq!(skeleton(&state), skeleton(&committed));
        assert_spends_follow_the_assignment(&state, &backend.0.fvk);
        for tx in &state.transactions {
            assert!(tx.state.is_built());
            if let MigrationTxKind::Preparation { layer, index } = tx.kind {
                let outputs = &plan.preparation().layers()[layer][index].outputs();
                let exp_minted = outputs
                    .iter()
                    .filter(|o| !matches!(o, PrepOutput::Change(_)))
                    .count();
                assert_eq!(tx.minted_outputs().len(), exp_minted);
            }
        }
    }

    /// A committed late-bound migration of one note, with its preparation mined, and the ids of
    /// its planned transfers.
    fn mined_single_note_setup(
        seed: u64,
    ) -> (LateBoundMock, MigrationState, Vec<MigrationTransferId>) {
        let (late_backend, plan) = single_note_setup(seed, SINGLE_NOTE_VALUE);
        let mut backend = LateBoundMock(late_backend);
        let mut state = commit_late_bound(&mut backend, &plan, seed)
            .expect("the migration commits")
            .state;
        mine_built(&mut backend, &mut state);
        let planned = offered_builds(&backend, &state);
        assert!(planned.len() > 1, "the note splits into several transfers");
        (backend, state, planned)
    }

    /// The first note the first transaction of `state` minted, as the mock wallet names it.
    fn first_minted(state: &MigrationState) -> (TxId, u32) {
        let producer = &state.transactions[0];
        let txid = producer.txid().expect("the preparation is built");
        (txid, producer.minted_outputs()[0])
    }

    /// A planned transfer whose funding note was spent elsewhere is marked and never offered
    /// again, and every other transfer is still built.
    #[test]
    fn a_spent_minted_note_stops_only_its_own_transfer() {
        let seed = 31u64;
        let (mut backend, mut state, planned) = mined_single_note_setup(seed);
        backend.0.spent_minted.push(first_minted(&state));

        let mut marked = Vec::new();
        for id in &planned {
            match build_late_bound(&backend, &mut state, *id, seed).expect("the build is handled") {
                BuildOutcome::Built(_) => {}
                BuildOutcome::MarkedUnsatisfiable { replan_required } => {
                    assert_eq!(replan_required, state.replan_required());
                    marked.push(*id);
                }
                BuildOutcome::NotYetBuildable => panic!("the producer is mined and scanned"),
            }
        }

        assert_eq!(marked.len(), 1, "one transfer spends the note");
        for id in &planned {
            let tx = &state.transactions[u32::from(*id) as usize];
            assert_eq!(tx.state.is_built(), !marked.contains(id));
            let exp_kind = marked
                .contains(id)
                .then_some(UnsatisfiableKind::InputsSpent);
            assert_eq!(tx.unsatisfiable_kind(), exp_kind);
        }
        assert_eq!(offered_builds(&backend, &state), vec![]);
        assert!(matches!(
            build_late_bound(&backend, &mut state, marked[0], seed),
            Err(BuildPlannedError::Unsatisfiable(id)) if id == marked[0]
        ));
    }

    /// An absent note proves nothing until the wallet has scanned past its producer: the build is
    /// not possible yet, and the state does not change.
    #[test]
    fn an_absent_minted_note_concludes_nothing_before_its_producer_is_scanned() {
        let seed = 31u64;
        let (mut backend, state, planned) = mined_single_note_setup(seed);
        backend.0.spent_minted.push(first_minted(&state));
        let exp_state = state.clone();
        for scanned in [None, Some(backend.0.tip - 1)] {
            backend.0.scanned = scanned;
            let outcomes: Vec<bool> = planned
                .iter()
                .map(|id| {
                    let mut attempt = state.clone();
                    let outcome = build_late_bound(&backend, &mut attempt, *id, seed)
                        .expect("the build is handled");
                    let waits = matches!(outcome, BuildOutcome::NotYetBuildable);
                    if waits {
                        assert_eq!(attempt, exp_state, "waiting changes nothing");
                    }
                    waits
                })
                .collect();
            assert_eq!(outcomes.iter().filter(|waits| **waits).count(), 1);
        }
        assert_eq!(state, exp_state);
    }

    /// A late-bound migration before and after its `transfers` are built, for the tests that roll
    /// back the preparation that mints their notes, mined at `mined_at`.
    struct BuiltLateBound {
        backend: LateBoundMock,
        planned_state: MigrationState,
        built_state: MigrationState,
        transfers: Vec<MigrationTransferId>,
        mined_at: BlockHeight,
    }

    fn built_late_bound_setup(seed: u64) -> BuiltLateBound {
        let (backend, planned_state, transfers) = mined_single_note_setup(seed);
        let mut built_state = planned_state.clone();
        for id in &transfers {
            let outcome = build_late_bound(&backend, &mut built_state, *id, seed);
            assert!(matches!(outcome, Ok(BuildOutcome::Built(_))));
        }
        let mined_at = backend.0.tip;
        BuiltLateBound {
            backend,
            planned_state,
            built_state,
            transfers,
            mined_at,
        }
    }

    impl MigrationState {
        /// This migration with its transaction `id` in lifecycle state `tx_state`, holding note
        /// locks as `owner`.
        fn with_locked_transaction(
            &self,
            id: MigrationTransferId,
            tx_state: MigrationTxState,
            owner: MigrationLockOwner,
        ) -> MigrationState {
            let mut state = self.clone();
            let tx = state
                .transactions
                .iter_mut()
                .find(|tx| tx.id == id)
                .expect("the transaction exists");
            tx.state = tx_state;
            tx.lock_owner = Some(owner);
            state
        }

        /// The transactions that mint the notes `tx` spends, read from the plan's own coordinates,
        /// so that a test can compare them with what the engine derives.
        fn plan_producers(&self, tx: &MigrationTransaction) -> Vec<MigrationTransferId> {
            let MigrationTxKind::Preparation { layer, index } = tx.kind else {
                return tx.depends_on.clone();
            };
            self.preparation.layers()[layer][index]
                .inputs()
                .iter()
                .filter_map(|input| match input {
                    PrepInput::Prior {
                        layer, transaction, ..
                    } => {
                        let kind = MigrationTxKind::Preparation {
                            layer: *layer,
                            index: *transaction,
                        };
                        self.transactions.iter().find(|t| t.kind == kind)
                    }
                    PrepInput::Wallet { .. } => None,
                })
                .map(|t| t.id)
                .collect()
        }
    }

    /// The lifecycle states of a transaction that is built and not yet sent.
    const UNSENT_STATES: [MigrationTxState; 3] = [
        MigrationTxState::AwaitingSignature,
        MigrationTxState::Signed,
        MigrationTxState::Proved,
    ];

    /// The owner of the note locks in the rollback tests.
    const LOCK_OWNER: MigrationLockOwner = MigrationLockOwner::from_bytes([7; 32]);

    /// Rolling back the transaction that minted a late-bound transfer's note voids the transfer's
    /// signature: an unsent transfer is exactly as commit left it, and its locks are handed back.
    #[test]
    fn rolling_back_a_producer_returns_unsent_transfers_to_planned() {
        let setup = built_late_bound_setup(31);
        let id = setup.transfers[0];
        let exp_transfer = setup.planned_state.transaction(id);

        for tx_state in UNSENT_STATES {
            let mut state = setup
                .built_state
                .with_locked_transaction(id, tx_state, LOCK_OWNER);

            let released = state.truncate_to_height(setup.mined_at - 1, BindingTime::InputsMined);

            assert_eq!(released, vec![LOCK_OWNER]);
            assert_eq!(state.transaction(id), exp_transfer);
        }
    }

    /// A submitted transfer stays in flight under its txid when its producer is rolled back,
    /// because the network may still mine it.
    #[test]
    fn rolling_back_a_producer_keeps_submitted_transfers_in_flight() {
        let setup = built_late_bound_setup(31);
        let id = setup.transfers[0];
        let built = setup.built_state.transaction(id).expect("it exists");
        let txid = built.txid().expect("it is built");
        let height = setup.mined_at;
        let exp_state = MigrationTxState::Broadcast { txid };

        for tx_state in [exp_state, MigrationTxState::Mined { txid, height }] {
            let mut state = setup
                .built_state
                .with_locked_transaction(id, tx_state, LOCK_OWNER);

            let released = state.truncate_to_height(setup.mined_at - 1, BindingTime::InputsMined);

            let transfer = state.transaction(id).expect("it exists");
            assert_eq!(released, vec![]);
            assert_eq!(transfer.state(), exp_state);
            assert_eq!(transfer.built(), built.built());
        }
    }

    /// A signature is kept when the transaction that minted its note is still mined, and when the
    /// plan fixes the nullifiers.
    #[test]
    fn truncation_keeps_the_signatures_it_does_not_void() {
        let setup = built_late_bound_setup(31);
        let id = setup.transfers[0];

        for tx_state in UNSENT_STATES {
            let exp_state = setup
                .built_state
                .with_locked_transaction(id, tx_state, LOCK_OWNER);

            let mut still_mined = exp_state.clone();
            let released = still_mined.truncate_to_height(setup.mined_at, BindingTime::InputsMined);
            assert_eq!(released, vec![]);
            assert_eq!(still_mined, exp_state);

            let mut plan_bound = exp_state.clone();
            let released = plan_bound.truncate_to_height(setup.mined_at - 1, BindingTime::Plan);
            assert_eq!(released, vec![]);
            assert_eq!(plan_bound.transaction(id), exp_state.transaction(id));
        }
    }

    /// Transfers returned to `Planned` are offered for building again once their producer is
    /// mined again, and not before.
    #[test]
    fn voided_transfers_are_built_again_once_their_producer_is_mined() {
        let mut setup = built_late_bound_setup(31);
        let mut state = setup.built_state;

        let released = state.truncate_to_height(setup.mined_at - 1, BindingTime::InputsMined);
        assert_eq!(
            released,
            vec![],
            "nothing was proved, so nothing was locked"
        );
        assert_eq!(offered_builds(&setup.backend, &state), vec![]);

        mine_built(&mut setup.backend, &mut state);
        assert_eq!(offered_builds(&setup.backend, &state), setup.transfers);
    }

    /// Only a live, planned transaction is built.
    #[test]
    fn building_refuses_a_transaction_that_is_not_buildable() {
        let seed = 31u64;
        let (backend, mut state, planned) = mined_single_note_setup(seed);
        let exp_state = state.clone();
        let unknown = MigrationTransferId::new(u32::MAX);
        assert!(matches!(
            build_late_bound(&backend, &mut state, unknown, seed),
            Err(BuildPlannedError::UnknownTransaction(id)) if id == unknown
        ));
        let built = state.transactions[0].id;
        assert!(matches!(
            build_late_bound(&backend, &mut state, built, seed),
            Err(BuildPlannedError::NotPlanned(id)) if id == built
        ));
        assert_eq!(state, exp_state);

        let expired = planned[0];
        state.transactions[u32::from(expired) as usize].expiry_height = backend.0.tip;
        assert!(matches!(
            build_late_bound(&backend, &mut state, expired, seed),
            Err(BuildPlannedError::Expired(id)) if id == expired
        ));
    }

    /// Late-bound transfers that expired, whether still planned or already signed, are offered for
    /// rebuilding one by one. Each spends the note the plan assigned it, on a later schedule and a
    /// new anchor boundary that its funding note precedes.
    #[test]
    fn expired_late_bound_transfers_are_rebuilt() {
        let seed = 31u64;
        for signed_before_expiry in [false, true] {
            let (mut backend, mut state, planned) = mined_single_note_setup(seed);
            if signed_before_expiry {
                for id in &planned {
                    let outcome = build_late_bound(&backend, &mut state, *id, seed);
                    expect_built(outcome.expect("the transfer builds"));
                }
            }
            let expired = state.clone();
            let minted_at = state.transactions[0]
                .state
                .mined_height()
                .expect("the preparation is mined");
            expire_all(&mut backend, &state);
            let targets = DuenessTargets::at(TargetHeight::from(backend.0.tip + 1));

            let mut rebuilt = Vec::new();
            // A rebuilt transfer may be provable at once, which the kernel serves first.
            while let AdvanceStep::Rebuild { id } = state.next_step(targets, &rebuilt) {
                let outcome = rebuild_late_bound(&backend, &mut state, id, seed);
                expect_built(outcome.expect("the transfer is rebuilt"));
                rebuilt.push(id);

                let row = u32::from(id) as usize;
                let (old, new) = (&expired.transactions[row], &state.transactions[row]);
                assert_eq!(new.state, MigrationTxState::Signed);
                assert_eq!((new.kind, &new.depends_on), (old.kind, &old.depends_on));
                assert_ne!(new.txid(), old.txid());
                assert!(new.scheduled_height > TargetHeight::from(backend.0.tip));
                assert!(!MigrationState::is_expired(new, targets.scanned()));
                assert!(new.anchor_boundary.expect("a transfer has one") >= minted_at);
            }
            rebuilt.sort();
            assert_eq!(rebuilt, planned);
            assert_spends_follow_the_assignment(&state, &backend.0.fvk);
        }
    }

    /// A late-bound migration whose planned transfers have expired, and the transfer that spends the
    /// note [`first_minted`] names, which was spent elsewhere.
    fn expired_transfer_of_a_spent_note(
        seed: u64,
    ) -> (LateBoundMock, MigrationState, MigrationTransferId) {
        let (mut backend, state, planned) = mined_single_note_setup(seed);
        expire_all(&mut backend, &state);
        backend.0.spent_minted.push(first_minted(&state));

        let assignment = assign_notes(&state.preparation, &state.funding_notes());
        let spends_first_minted = |id: &MigrationTransferId| {
            let kind = state.transaction(*id).expect("it exists").kind;
            let MigrationTxKind::Transfer { crossing } = kind else {
                return false;
            };
            let ordinal = assignment.transfer_funding[crossing].expect("it is assigned");
            assignment.minted[ordinal.0].output == 0
        };
        let id = planned
            .into_iter()
            .find(spends_first_minted)
            .expect("a transfer spends the first minted note");
        (backend, state, id)
    }

    /// Rebuilding a late-bound transfer whose note was spent elsewhere marks the transfer.
    #[test]
    fn rebuilding_a_late_bound_transfer_marks_it_when_its_note_is_spent() {
        let seed = 31u64;
        let (backend, mut state, id) = expired_transfer_of_a_spent_note(seed);

        let outcome = rebuild_late_bound(&backend, &mut state, id, seed).expect("it is handled");

        let transfer = state.transaction(id).expect("it exists");
        let exp_kind = Some(UnsatisfiableKind::InputsSpent);
        assert!(matches!(outcome, BuildOutcome::MarkedUnsatisfiable { .. }));
        assert_eq!(transfer.unsatisfiable_kind(), exp_kind);
        assert_eq!(transfer.state, MigrationTxState::Planned);
    }

    /// Rebuilding a late-bound transfer changes nothing while the wallet has not scanned far enough
    /// to tell whether its note is spent.
    #[test]
    fn rebuilding_a_late_bound_transfer_waits_for_the_scan() {
        let seed = 31u64;
        let (mut backend, mut state, id) = expired_transfer_of_a_spent_note(seed);
        backend.0.scanned = None;
        let exp_state = state.clone();

        let outcome = rebuild_late_bound(&backend, &mut state, id, seed).expect("it is handled");

        assert!(matches!(outcome, BuildOutcome::NotYetBuildable));
        assert_eq!(state, exp_state);
    }

    /// Rebuilding a late-bound transfer changes nothing while the transaction that mints its note
    /// is not mined.
    #[test]
    fn rebuilding_a_late_bound_transfer_waits_for_its_producer() {
        let seed = 31u64;
        let (backend, mut state, id) = expired_transfer_of_a_spent_note(seed);
        let (txid, _) = first_minted(&state);
        state.transactions[0].state = MigrationTxState::Broadcast { txid };
        let exp_state = state.clone();

        let outcome = rebuild_late_bound(&backend, &mut state, id, seed).expect("it is handled");

        assert!(matches!(outcome, BuildOutcome::NotYetBuildable));
        assert_eq!(state, exp_state);
    }

    /// For an external signer, the planned transactions are built unsigned and handed out, and the
    /// device's signatures move them to `Signed`.
    #[test]
    fn planned_transactions_build_unsigned_for_an_external_signer() {
        let seed = 31u64;
        let (backend, mut state, planned) = mined_single_note_setup(seed);
        let network = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        for id in planned {
            let outcome =
                build_planned_transaction_unsigned(&network, &backend, &mut state, id, &mut rng)
                    .expect("the transfer builds");
            let BuildOutcome::Built(built) = outcome else {
                panic!("the transfer builds, got {outcome:?}");
            };
            let row = u32::from(id) as usize;
            let tx = &state.transactions[row];
            assert_eq!(tx.state, MigrationTxState::AwaitingSignature);
            assert_eq!(tx.pczt(), Some(built.pczt.as_slice()));
            assert_eq!(
                built.actions,
                signer_actions(LateBoundCrossing::TRANSFER_SHAPE)
            );
            let pczt = pczt::Pczt::parse(&built.pczt).expect("the PCZT parses");
            let signed = sign_pczt(&mut rng, pczt, network.network_type(), &backend.0.ask)
                .expect("the account signs")
                .serialize()
                .expect("the PCZT serializes");
            assert!(state.apply_signature(id, signed));
            assert_eq!(state.transactions[row].state, MigrationTxState::Signed);
        }
    }

    /// Building signs with the caller's key only if it is the account's.
    #[test]
    fn building_refuses_a_foreign_spend_authority() {
        let seed = 31u64;
        let (backend, mut state, planned) = mined_single_note_setup(seed);
        let exp_state = state.clone();
        let result = build_late_bound(&backend, &mut state, planned[0], seed + 1);
        assert!(matches!(
            result,
            Err(BuildPlannedError::WrongSpendAuthority)
        ));
        assert_eq!(state, exp_state);
    }

    /// An Orchard migration has nothing planned, so there is nothing to build.
    #[test]
    fn building_an_orchard_migration_changes_nothing() {
        let seed = 31u64;
        let (mut backend, plan) = single_note_setup(seed, SINGLE_NOTE_VALUE);
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &regtest_network(true),
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("the migration commits");
        let exp_state = state.clone();
        for tx in &exp_state.transactions {
            let result = build_planned_transaction(
                &regtest_network(true),
                &backend,
                &sk(seed),
                &mut state,
                tx.id,
                &mut rng,
            );
            assert!(matches!(
                result,
                Err(BuildPlannedError::NotPlanned(id)) if id == tx.id
            ));
        }
        assert_eq!(state, exp_state);
    }

    proptest! {
        // Each case plans, commits and builds a whole migration.
        #![proptest_config(ProptestConfig::with_cases(16))]

        /// Over fan-outs of up to [`MAX_FANOUT_CROSSINGS`] crossings, with and without a directly funded crossing, a
        /// late-bound migration built to completion keeps its committed skeleton, builds a
        /// transaction only once its producers mine, and spends every minted note exactly where
        /// the plan assigned it.
        #[test]
        fn a_late_bound_fanout_builds_to_its_assignment(
            crossings in arb_fanout_crossings(),
            direct in any::<bool>(),
            seed in 0u64..1_000,
        ) {
            let (late_backend, plan) = fanout_setup(seed, &crossings, direct);
            let mut backend = LateBoundMock(late_backend);
            let mut state = commit_late_bound(&mut backend, &plan, seed)
                .expect("the migration commits")
                .state;
            let committed = state.clone();
            let exp_deferred = committed
                .transactions
                .iter()
                .filter(|t| t.state == MigrationTxState::Planned)
                .count();

            let rounds = build_to_completion(&mut backend, &mut state, seed);
            prop_assert_eq!(rounds.iter().map(Vec::len).sum::<usize>(), exp_deferred);
            prop_assert_eq!(skeleton(&state), skeleton(&committed));
            for (round, ids) in rounds.iter().enumerate() {
                for id in ids {
                    let tx = &state.transactions[u32::from(*id) as usize];
                    // Built in the round after its last producer was built.
                    let exp_round = tx
                        .depends_on
                        .iter()
                        .map(|dep| {
                            rounds
                                .iter()
                                .position(|r| r.contains(dep))
                                .map_or(0, |r| r + 1)
                        })
                        .max()
                        .unwrap_or(0);
                    prop_assert_eq!(round, exp_round);
                }
            }
            assert_spends_follow_the_assignment(&state, &backend.0.fvk);
        }

        /// Wherever a reorg cuts a late-bound migration, the transactions it returns to `Planned`
        /// are exactly the unsent ones that spend a note whose producer is no longer mined, and
        /// the migration then builds to its assignment again.
        #[test]
        fn a_late_bound_fanout_recovers_from_a_reorg(
            crossings in arb_fanout_crossings(),
            direct in any::<bool>(),
            seed in 0u64..1_000,
            cut in any::<proptest::sample::Index>(),
        ) {
            let (late_backend, plan) = fanout_setup(seed, &crossings, direct);
            let mut backend = LateBoundMock(late_backend);
            let start = backend.0.tip;
            let committed = commit_late_bound(&mut backend, &plan, seed)
                .expect("the migration commits")
                .state;
            let mut state = committed.clone();
            build_to_completion(&mut backend, &mut state, seed);
            let before = state.clone();

            let blocks = usize::try_from(backend.0.tip - start).expect("a few blocks");
            let height = start + u32::try_from(cut.index(blocks + 1)).expect("a few blocks");
            let is_mined = |id: &MigrationTransferId| {
                before.transactions[u32::from(*id) as usize]
                    .state
                    .mined_height()
                    .is_some_and(|mined| mined <= height)
            };
            let released = state.truncate_to_height(height, BindingTime::InputsMined);
            prop_assert_eq!(released, vec![]);
            for (row, tx) in state.transactions.iter().enumerate() {
                let was = &before.transactions[row];
                let is_void = was.state == MigrationTxState::Signed
                    && !before.plan_producers(was).iter().all(is_mined);
                if is_void {
                    prop_assert_eq!(tx, &committed.transactions[row]);
                } else {
                    prop_assert_eq!(tx.built(), was.built());
                    prop_assert_eq!(tx.state.mined_height().is_some(), is_mined(&was.id));
                }
            }

            build_to_completion(&mut backend, &mut state, seed);
            prop_assert_eq!(skeleton(&state), skeleton(&committed));
            assert_spends_follow_the_assignment(&state, &backend.0.fvk);
        }
    }

    proptest! {
        /// Planning and estimating take the crossing from the backend: a crossing of the canonical
        /// Orchard shapes gets the plan and the estimate Orchard gets from the same wallet.
        #[test]
        fn a_second_crossing_of_the_same_shapes_plans_alike(
            seed in any::<u64>(),
            balance in COIN..=MAX_PLANNED_BALANCE,
        ) {
            let network = regtest_network(true);
            let orchard_backend = CommitMock::new(seed, &[balance]);
            let late_backend = LateBoundMock(CommitMock::new(seed, &[balance]));
            let rng = || ChaCha8Rng::seed_from_u64(seed);

            let exp_plan = plan_migration(&network, &orchard_backend, &mut rng())
                .expect("the Orchard migration plans");
            let exp_estimate = estimate_migration_runs(&network, &orchard_backend, &mut rng())
                .expect("the Orchard migration is estimated");

            let plan = plan_migration(&network, &late_backend, &mut rng())
                .expect("the late-bound migration plans");
            let estimate = estimate_migration_runs(&network, &late_backend, &mut rng())
                .expect("the late-bound migration is estimated");

            prop_assert_eq!(plan.planned_transactions(), exp_plan.planned_transactions());
            prop_assert_eq!(
                plan.denominations().note_fee_buffer(),
                exp_plan.denominations().note_fee_buffer()
            );
            prop_assert_eq!(estimate, exp_estimate);
        }
    }

    /// Proving takes the crossing from the prover: along [`LateBoundCrossing`], the preparation is
    /// proved, then a transfer built once that preparation is mined.
    #[test]
    fn a_second_crossing_proves_its_preparations_and_transfers() {
        let seed = 31u64;
        let network = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let (late_backend, plan) = single_note_setup(seed, SINGLE_NOTE_VALUE);
        let mut backend = LateBoundMock(late_backend);
        let mut state = commit_late_bound(&mut backend, &plan, seed)
            .expect("the migration commits")
            .state;
        let preparation = state.transactions[0].id;
        let anchor = backend.0.tip;

        let outcome = prove_preparation(&mut backend, &mut state, preparation, anchor)
            .expect("the preparation proves");
        let ProveOutcome::Proved(proven) = outcome else {
            panic!("the preparation proves, got {outcome:?}");
        };
        backend
            .store_proved_transaction(&mut state, proven)
            .expect("the mock store is infallible");
        assert_eq!(state.transactions[0].state, MigrationTxState::Proved);

        mine_built(&mut backend, &mut state);
        let transfer = offered_builds(&backend, &state)[0];
        let built =
            build_late_bound(&backend, &mut state, transfer, seed).expect("the transfer builds");
        assert!(matches!(built, BuildOutcome::Built(())));
        let scheduled = state
            .transaction(transfer)
            .expect("the transfer is in the state")
            .scheduled_height();
        let scanned_tip = BlockHeight::from(scheduled) - 1;

        let outcome = prove_transfer(
            &network,
            &mut backend,
            &mut state,
            transfer,
            scanned_tip,
            &mut rng,
        )
        .expect("the transfer proves");
        assert!(
            matches!(outcome, ProveOutcome::Proved(_)),
            "got {outcome:?}"
        );
    }

    /// The property both late-bound commit tests assert: commit `plan` along the Orchard crossing
    /// and along [`LateBoundCrossing`] from identical wallets, and compare.
    fn check_late_bound_commit(
        seed: u64,
        mut orchard_backend: CommitMock,
        late_backend: CommitMock,
        plan: &MigrationPlan,
    ) -> Result<(), TestCaseError> {
        {
            let orchard = commit_preparation(
                &regtest_network(true),
                TargetHeight::from(TARGET_HEIGHT),
                &mut orchard_backend,
                &sk(seed),
                plan,
                &mut ChaCha8Rng::seed_from_u64(seed + 1),
                ReplanThreshold::DEFAULT,
            )
            .expect("the Orchard migration commits");
            let mut late_backend = LateBoundMock(late_backend);
            let late = commit_late_bound(&mut late_backend, plan, seed)
                .expect("the late-bound migration commits");

            prop_assert_eq!(skeleton(&late.state), skeleton(&orchard));
            prop_assert_eq!(late_backend.0.stored.as_ref(), Some(&late.state));
            prop_assert!(
                orchard
                    .transactions
                    .iter()
                    .all(|t| t.state == MigrationTxState::Signed)
            );

            for (late_tx, orchard_tx) in late.state.transactions.iter().zip(&orchard.transactions) {
                // A transaction waits on producers exactly when it spends a minted note.
                if late_tx.depends_on.is_empty() {
                    prop_assert_eq!(late_tx.state, MigrationTxState::Signed);
                    prop_assert!(!late_tx.spend_nullifiers.is_empty());
                    prop_assert_eq!(
                        late_tx.minted_outputs().len(),
                        orchard_tx.minted_outputs().len()
                    );
                } else {
                    assert_planned_row(late_tx);
                }
                if let MigrationTxKind::Transfer { .. } = late_tx.kind {
                    prop_assert!(late_tx.minted_outputs().is_empty());
                    prop_assert!(late_tx.anchor_boundary.is_some());
                }
            }
            let built_transfers = late
                .state
                .transactions
                .iter()
                .filter(|t| {
                    t.state.is_built() && matches!(t.kind, MigrationTxKind::Transfer { .. })
                })
                .map(|t| t.id)
                .collect::<Vec<_>>();
            prop_assert_eq!(
                late.transfer_funding
                    .iter()
                    .map(|(id, _)| *id)
                    .collect::<Vec<_>>(),
                built_transfers
            );
        }
        Ok(())
    }

    /// The WHOLE migration — every preparation transaction and every transfer — is built and
    /// SIGNED in the one commit pass, before anything is broadcast or mined: the funding notes
    /// are recovered from the built preparation bundles, and every stored PCZT carries ABSENT
    /// anchors (ZIP 374), to be installed at proving time against each transaction's anchor.
    #[test]
    fn commits_the_whole_migration_in_one_pass() {
        let seed = 7u64;
        let (mut backend, plan) = single_note_setup(seed, 78 * COIN);
        // A single note funding a handful of denominations needs one preparation layer.
        assert_eq!(plan.preparation().layers().len(), 1);
        let params = regtest_network(true);
        let prep_count: usize = plan.preparation().layers().iter().map(|l| l.len()).sum();
        let transfer_count = plan.funding_notes().len();
        assert!(transfer_count >= 2, "several transfers: {transfer_count}");

        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");
        assert_eq!(state.status, MigrationStatus::Committed);
        assert_eq!(state.transactions.len(), prep_count + transfer_count);

        // The funding notes exist only once the last preparation transaction has mined; every
        // drawn boundary must lie at or after that estimate, exactly as the draw is floored.
        let est_last_prep = state
            .transactions
            .iter()
            .filter(|t| matches!(t.kind, MigrationTxKind::Preparation { .. }))
            .map(|t| t.scheduled_height)
            .max()
            .expect("the plan has a preparation")
            + EST_PREP_LAYER_MINING_BLOCKS;

        for tx in &state.transactions {
            // ONE signing phase: everything is signed at commit, before anything mines.
            assert_eq!(tx.state, MigrationTxState::Signed, "signed at commit");
            assert!(!tx.pczt().expect("the transaction is built").is_empty());
            let parsed = pczt::Pczt::parse(tx.pczt().expect("the transaction is built"))
                .expect("the stored PCZT parses");
            // Anchors are deferred (ZIP 374): every stored PCZT carries ABSENT anchors, and the
            // pre-signature commits to the stored canonical expiry for the drawn schedule.
            assert!(parsed.orchard().anchor().is_none());
            assert!(parsed.ironwood().anchor().is_none());
            assert_eq!(
                *parsed.global().expiry_height(),
                u32::from(tx.expiry_height),
                "the embedded expiry matches the stored schedule expiry"
            );
            match tx.kind {
                MigrationTxKind::Preparation { .. } => {
                    assert!(
                        tx.depends_on.is_empty(),
                        "single-layer preps are independent"
                    );
                    assert!(tx.anchor_boundary.is_none());
                }
                MigrationTxKind::Transfer { .. } => {
                    // A transfer depends only on the ONE preparation transaction that mints its
                    // funding note, so it releases as soon as its own note is mined, not once the
                    // whole last layer mines.
                    assert_eq!(
                        tx.depends_on.len(),
                        1,
                        "a transfer waits on exactly its funding note's producer"
                    );
                    let producer = tx.depends_on[0];
                    assert!(
                        state.transactions.iter().any(|p| p.id == producer
                            && matches!(p.kind, MigrationTxKind::Preparation { .. })),
                        "the dependency is a preparation transaction"
                    );
                    // The boundary anchor the transfer will PROVE against is drawn at commit
                    // time: on the boundary grid, strictly above the NU6.3 activation, at or
                    // after the estimated height the last preparation has mined, and strictly
                    // below the most recent boundary at the scheduled height.
                    let b = u32::from(
                        tx.anchor_boundary
                            .expect("every transfer carries its boundary"),
                    );
                    let interval =
                        crate::scheduling::SchedulingParams::ZIP_318.anchor_bucket_interval();
                    assert!(
                        crate::scheduling::AnchorGrid::new(
                            interval,
                            crate::scheduling::BlockSpacing::UNIFORM
                        )
                        .is_boundary(BlockHeight::from_u32(b))
                    );
                    assert!(b > 10, "boundary above the regtest NU6.3 activation");
                    assert!(
                        b >= u32::from(
                            crate::scheduling::AnchorGrid::new(
                                interval,
                                crate::scheduling::BlockSpacing::UNIFORM
                            )
                            .boundary_at_or_above(est_last_prep)
                        )
                    );
                    assert!(
                        b < u32::from(
                            crate::scheduling::AnchorGrid::new(
                                interval,
                                crate::scheduling::BlockSpacing::UNIFORM
                            )
                            .boundary_at_or_below(tx.scheduled_height.saturating_sub(1))
                        )
                    );
                }
            }
        }

        // Every committed transaction caches its real-spend nullifiers, matching the
        // deferred-witness identification the prover uses (ZIP 374: dummies carry witnesses).
        for tx in &state.transactions {
            let parsed = pczt::Pczt::parse(tx.pczt().expect("the transaction is built"))
                .expect("stored PCZT parses");
            let expected: Vec<[u8; 32]> = crate::pczt_spends::real_spend_nullifiers(&parsed)
                .expect("a committed transaction's stored PCZT has real spends")
                .into_iter()
                .map(|(_, nf)| nf.to_bytes())
                .collect();
            assert_eq!(tx.spend_nullifiers, expected);
            // The cache is non-empty by an independent count: a transfer spends exactly its one
            // funding note, and a preparation transaction spends at least one note.
            match tx.kind {
                MigrationTxKind::Transfer { .. } => assert_eq!(
                    tx.spend_nullifiers.len(),
                    1,
                    "a transfer's one real spend is its funding note"
                ),
                MigrationTxKind::Preparation { .. } => assert!(
                    !tx.spend_nullifiers.is_empty(),
                    "a preparation transaction has at least one real spend"
                ),
            }
        }
        assert!(backend.get_migration().unwrap().is_some());
    }

    /// Every transaction a commit hands to an EXTERNAL signer is identifiable to it: each spend
    /// still awaiting a signature carries the account's ZIP 32 derivation, and the only actions
    /// without it are the padding dummies the IO Finalizer already signed. A signer that matches
    /// spends by derivation path skips what it cannot recognize, so an unstamped spend is one no
    /// signature ever arrives for and the transaction can never be extracted.
    ///
    /// Covers the whole commit path — preparation layers and transfers alike — and its converse:
    /// a backend that reports no derivation produces transactions only an in-process signer, which
    /// matches by key, can authorize.
    #[test]
    fn externally_signed_migrations_identify_every_spend_to_the_signer() {
        let seed = 77u64;
        let params = regtest_network(true);
        // A balance large enough to need preparation, so both builders are exercised.
        let mut backend = CommitMock::new(seed, &[400 * COIN]);

        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        assert!(
            plan.preparation().transaction_count() > 0,
            "the balance needs preparation, so preparation transactions are built",
        );

        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let (state, unsigned) = build_preparation_unsigned(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration for external signing");
        assert!(
            !unsigned.is_empty(),
            "there is work for the external signer"
        );

        let mut spends_awaiting_signature = 0;
        for tx in &state.transactions {
            let pczt = pczt::Pczt::parse(tx.pczt().expect("the transaction is built"))
                .expect("a stored PCZT parses");
            spends_awaiting_signature += assert_every_spend_is_identifiable(&pczt);
        }
        assert!(
            spends_awaiting_signature > 0,
            "the external signer has spends to authorize",
        );

        // Without a known derivation nothing is stamped, so the same spends are left unidentifiable.
        let mut anonymous = CommitMock::new(seed, &[400 * COIN]);
        anonymous.account_derivation = None;
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let (anonymous_state, _) = build_preparation_unsigned(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut anonymous,
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration for external signing");
        let unidentifiable = anonymous_state
            .transactions
            .iter()
            .map(|tx| {
                let pczt = pczt::Pczt::parse(tx.pczt().expect("the transaction is built"))
                    .expect("a stored PCZT parses");
                spend_signability(&pczt).1
            })
            .sum::<usize>();
        assert_eq!(
            unidentifiable, spends_awaiting_signature,
            "a backend with no derivation leaves every awaiting spend unidentifiable",
        );
    }

    /// An expired transfer is rebuilt in place: rescheduled forward with a fresh boundary anchor and
    /// canonical expiry and re-signed against the same funding note, its denomination unchanged, and
    /// moved back to `Signed` ready to prove and broadcast on the new schedule (ZIP 318 error
    /// handling). A wallet holding exactly one funding note funds the transfer DIRECTLY (no
    /// preparation), so the note stays spendable for the rebuild to re-resolve by value. The extra
    /// fee-sized note covers the quantizer's optimistic preparation reserve, so the funding note
    /// itself stays an exact match; the reserve is released as change once no preparation runs.
    #[test]
    fn rebuild_expired_transfer_reschedules_and_resigns_in_place() {
        let seed = 99u64;
        let params = regtest_network(true);
        let buffer = u64::from(commit_test_fees().1);
        let funding_note = COIN + buffer; // one 1-ZEC crossing plus its fee buffer
        let mut backend = CommitMock::new(seed, &[funding_note, u64::from(prep_fee())]);

        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        // Direct funding: exactly one transfer, no preparation transactions.
        assert_eq!(
            plan.preparation()
                .layers()
                .iter()
                .map(|l| l.len())
                .sum::<usize>(),
            0,
            "the wallet note funds the transfer directly"
        );
        assert_eq!(plan.funding_notes().len(), 1);

        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");
        assert_eq!(state.transactions.len(), 1);
        let id = state.transactions[0].id;
        let old = state.transactions[0].clone();
        assert_eq!(old.state, MigrationTxState::Signed);
        assert!(
            old.depends_on.is_empty(),
            "a directly funded transfer has no producer"
        );

        // Advance the chain tip past the transfer's expiry, so it can no longer be mined.
        backend.tip = old.expiry_height + 1;
        let target = TargetHeight::from(backend.chain_tip_height().unwrap() + 1);
        assert!(
            state
                .expired_transactions(DuenessTargets::at(target))
                .contains(&id),
            "the transfer has expired at the new tip"
        );

        // Rebuild it.
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, id, &mut rng)
            .map(expect_built)
            .expect("rebuilds the expired transfer");

        let new = &state.transactions[0];
        // Same denomination and kind, back to Signed, with a fresh schedule, expiry, anchor, and PCZT.
        assert_eq!(
            new.kind, old.kind,
            "the denomination (crossing) is unchanged"
        );
        assert_eq!(new.state, MigrationTxState::Signed);
        assert!(
            new.scheduled_height > old.scheduled_height,
            "rescheduled forward from the new tip"
        );
        assert!(
            new.expiry_height > old.expiry_height,
            "a fresh, later canonical expiry"
        );
        assert_ne!(
            new.pczt().expect("the transaction is built"),
            old.pczt().expect("the transaction is built"),
            "a freshly built and re-signed PCZT"
        );
        // The refreshed nullifier cache equals the expired transaction's: rebuilding re-funds the
        // transfer with the same note IDENTITY, and a note's nullifier is schedule-independent.
        assert!(!new.spend_nullifiers.is_empty());
        assert_eq!(
            new.spend_nullifiers, old.spend_nullifiers,
            "the same funding note yields the same real-spend nullifier"
        );
        // The fresh anchor boundary is on the grid and within the rebuilt schedule's candidate set.
        let boundary = u32::from(
            new.anchor_boundary
                .expect("the rebuilt transfer carries a boundary"),
        );
        let interval = crate::scheduling::SchedulingParams::ZIP_318.anchor_bucket_interval();
        assert!(
            crate::scheduling::AnchorGrid::new(interval, crate::scheduling::BlockSpacing::UNIFORM)
                .is_boundary(BlockHeight::from_u32(boundary))
        );
        assert!(
            boundary
                < u32::from(
                    crate::scheduling::AnchorGrid::new(
                        interval,
                        crate::scheduling::BlockSpacing::UNIFORM
                    )
                    .boundary_at_or_below(new.scheduled_height.saturating_sub(1))
                )
        );

        // The rebuilt PCZT is a valid pre-signed transfer with deferred anchors and the new expiry.
        let parsed = pczt::Pczt::parse(new.pczt().expect("the transaction is built"))
            .expect("the rebuilt PCZT parses");
        assert!(parsed.orchard().anchor().is_none());
        assert!(parsed.ironwood().anchor().is_none());
        assert_eq!(
            *parsed.global().expiry_height(),
            u32::from(new.expiry_height)
        );

        // It is no longer expired at the tip it was rebuilt against.
        assert!(
            !state
                .expired_transactions(DuenessTargets::at(target))
                .contains(&id)
        );
    }

    /// A regtest network with NU6.3 active and the ZIP 317 fee reduction (NU7 on regtest) at
    /// `height`, which must not be below the NU6.3 activation height.
    fn network_reducing_fees_at(height: BlockHeight) -> LocalNetwork {
        regtest_network(true)
            .activating_through(NetworkUpgrade::Nu7, height)
            .expect("the fee reduction height is not below the NU6.3 activation height")
    }

    /// The fee a built migration PCZT pays: the net value its Orchard and Ironwood bundles release.
    fn pczt_fee(pczt: &pczt::Pczt) -> Zatoshis {
        fn signed(&(magnitude, negative): &(u64, bool)) -> i128 {
            let magnitude = i128::from(magnitude);
            if negative { -magnitude } else { magnitude }
        }
        let fee = signed(pczt.orchard().value_sum()) + signed(pczt.ironwood().value_sum());
        Zatoshis::from_u64(u64::try_from(fee).expect("a migration transaction releases a fee"))
            .expect("a migration transaction's fee is a valid amount")
    }

    /// A plan is priced at the height after the tip it is planned at, and a commit refuses — before
    /// anything is built or stored — a plan whose transfer fee buffer is not the canonical crossing
    /// fee at the commit target: a plan made two blocks below the fee reduction carries the earlier
    /// fees and is stale at the reduction height; re-planned one block below it, it carries the
    /// reduced fees, commits there, and every transfer balances exactly, returning no change.
    #[test]
    fn commit_of_pre_reduction_plan_at_reduction_height_is_stale() {
        /// The ZIP 317 marginal fee from the fee reduction of ZIP 2009 onward; a deliberate pin.
        const REDUCED_MARGINAL_FEE: Zatoshis = Zatoshis::const_from_u64(1_000);

        let seed = 23u64;
        let mut backend = CommitMock::new(seed, &[78 * COIN]);
        let reduction = backend.tip;
        let params = network_reducing_fees_at(reduction);
        let (prep_fee_before, buffer_before) =
            canonical_fees::<OrchardToIronwood, _>(&params, TargetHeight::from(reduction - 1))
                .expect("the fees compute");
        let (prep_fee_after, buffer_after) =
            canonical_fees::<OrchardToIronwood, _>(&params, TargetHeight::from(reduction))
                .expect("the fees compute");
        assert!(
            buffer_after < buffer_before,
            "the fee is reduced at the reduction height"
        );
        let prep_count = |plan: &MigrationPlan| {
            plan.preparation()
                .layers()
                .iter()
                .map(|l| l.len())
                .sum::<usize>()
        };

        // Planned two blocks below the reduction: priced at the height after the tip, where the
        // earlier fees still apply.
        backend.tip = reduction - 2;
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        assert_eq!(plan.denominations().note_fee_buffer(), buffer_before);
        assert_eq!(
            plan.denominations().prep_fees(),
            (prep_fee_before * prep_count(&plan)).expect("the fees are representable")
        );

        // Committed at the reduction height, its buffers no longer fund the canonical fee.
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        assert!(matches!(
            build_preparation_unsigned(
                &params,
                TargetHeight::from(reduction),
                &mut backend,
                &plan,
                &mut rng,
                ReplanThreshold::DEFAULT,
            ),
            Err(CommitError::StalePlan)
        ));
        assert!(
            backend.get_migration().unwrap().is_none(),
            "a stale plan stores nothing"
        );

        // Re-planned one block below the reduction: priced at the reduction height.
        backend.tip = reduction - 1;
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        assert_eq!(plan.denominations().note_fee_buffer(), buffer_after);
        assert_eq!(
            buffer_after,
            (REDUCED_MARGINAL_FEE * (CROSSING_SOURCE_ACTIONS + CROSSING_DESTINATION_ACTIONS))
                .expect("the fee is representable")
        );
        assert_eq!(
            plan.denominations().prep_fees(),
            (REDUCED_MARGINAL_FEE * (PREP_TX_ACTIONS * prep_count(&plan)))
                .expect("the fees are representable")
        );
        let state = commit_preparation(
            &params,
            TargetHeight::from(reduction),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("a plan priced at the commit target commits");
        for tx in state.transactions() {
            let pczt = pczt::Pczt::parse(tx.pczt().expect("the transaction is built"))
                .expect("the stored PCZT parses");
            let fee = match tx.kind() {
                MigrationTxKind::Preparation { .. } => prep_fee_after,
                MigrationTxKind::Transfer { .. } => buffer_after,
            };
            assert_eq!(pczt_fee(&pczt), fee, "{:?} pays the reduced fee", tx.kind());
            assert_eq!(
                tx.orchard_change(),
                None,
                "an exact buffer leaves no change"
            );
        }
    }

    /// Each transfer is priced at the later of its scheduled height and the commit target: a plan
    /// committed below the reduction whose schedule straddles it builds the transfers scheduled
    /// before the reduction at the earlier fee with no change, and those scheduled from it at the
    /// reduced fee, returning the buffer's surplus as ONE Orchard change output — paired with a
    /// zero-valued spend, so two spends to sign — while the Orchard side stays at two actions, the
    /// Ironwood side at one, and the nullifier cache holds the one real spend; preparations pay the
    /// fee at the target. The scheduler places every transfer above the planning tip, so the floor
    /// at the target cannot alter a fee the stale-plan check has pinned and is not exercised apart.
    #[test]
    fn commit_prices_each_transfer_at_the_later_of_scheduled_and_target_height() {
        let seed = 29u64;

        // (a) The reduction falls amid the drawn transfer schedule: probe the schedule the seed
        // draws on an unreduced network, then plan on the network whose reduction is the median
        // drawn height. Delays are drawn identically; only their conversion to blocks past the
        // reduction differs, which keeps each transfer on its side of it.
        let mut backend = CommitMock::new(seed, &[78 * COIN]);
        let target = TargetHeight::from(backend.tip + 1);
        let probe = plan_migration(
            &regtest_network(true),
            &backend,
            &mut ChaCha8Rng::seed_from_u64(seed),
        )
        .expect("a fundable balance plans");
        let mut drawn: Vec<TargetHeight> = probe
            .schedule()
            .iter()
            .map(scheduling::Schedule::scheduled_height)
            .collect();
        drawn.sort();
        let reduction = drawn[drawn.len() / 2];
        let params = network_reducing_fees_at(BlockHeight::from(reduction));
        let plan = plan_migration(&params, &backend, &mut ChaCha8Rng::seed_from_u64(seed))
            .expect("a fundable balance plans");
        let (prep_fee, buffer) =
            canonical_fees::<OrchardToIronwood, _>(&params, target).expect("the fees compute");
        assert_eq!(plan.denominations().note_fee_buffer(), buffer);
        let before = plan
            .schedule()
            .iter()
            .filter(|s| s.scheduled_height() < reduction)
            .count();
        assert!(
            before > 0 && before < plan.schedule().len(),
            "the schedule straddles the reduction: {before} of {} transfers before it",
            plan.schedule().len()
        );

        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let (state, _) = build_preparation_unsigned(
            &params,
            target,
            &mut backend,
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("a plan priced at the commit target commits");
        let statuses = state.transaction_statuses(DuenessTargets::at(target));
        let mut with_change = 0;
        for tx in state.transactions() {
            let pczt = pczt::Pczt::parse(tx.pczt().expect("the transaction is built"))
                .expect("the stored PCZT parses");
            let status = statuses
                .iter()
                .find(|s| s.id() == tx.id())
                .expect("every transaction has a status");
            assert_eq!(status.orchard_change(), tx.orchard_change());
            match tx.kind() {
                MigrationTxKind::Preparation { .. } => {
                    assert_eq!(pczt_fee(&pczt), prep_fee, "priced at the commit target");
                    assert_eq!(tx.orchard_change(), None);
                }
                MigrationTxKind::Transfer { .. } => {
                    assert!(
                        tx.scheduled_height() >= target,
                        "drawn above the planning tip"
                    );
                    let fee = canonical_transfer_fee::<OrchardToIronwood, _>(
                        &params,
                        tx.scheduled_height(),
                    )
                    .expect("the fee computes");
                    let surplus = (buffer - fee).expect("the buffer covers the fee");
                    assert_eq!(pczt_fee(&pczt), fee, "priced at its scheduled height");
                    assert_eq!(pczt.orchard().actions().len(), CROSSING_SOURCE_ACTIONS);
                    assert_eq!(
                        pczt.ironwood().actions().len(),
                        CROSSING_DESTINATION_ACTIONS
                    );
                    assert_eq!(tx.spend_nullifiers().len(), 1, "one real spend");
                    let spends_to_sign = assert_every_spend_is_identifiable(&pczt);
                    if tx.scheduled_height() < reduction {
                        assert_eq!(surplus, Zatoshis::ZERO);
                        assert_eq!(tx.orchard_change(), None);
                        assert_eq!(spends_to_sign, 1);
                    } else {
                        assert!(surplus > Zatoshis::ZERO);
                        assert_eq!(tx.orchard_change(), Some(surplus));
                        assert_eq!(spends_to_sign, 2, "the real spend and the change's pair");
                        with_change += 1;
                    }
                }
            }
        }
        assert_eq!(
            with_change,
            plan.schedule().len() - before,
            "every transfer scheduled from the reduction returns change"
        );
    }

    /// A rebuilt transfer is priced at the replacement's new scheduled height. From the same
    /// expired, pre-reduction transfer: (a) with the reduction far above any height the
    /// replacement can be scheduled at, it pays the earlier fee the buffer was sized for and
    /// returns no change; (b) with the reduction at the height after the tip — at or below the
    /// replacement's schedule however the delay is drawn — it pays the reduced fee and returns the
    /// buffer's surplus as one Orchard change output (two spends to sign, two Orchard actions, the
    /// one real nullifier cached), under a new id and PCZT; expired again past the reduction, it
    /// is rebuilt again the same way under another new id.
    #[test]
    fn rebuild_prices_the_replacement_at_its_scheduled_height() {
        /// Blocks above the tip at which a reduction lies beyond any rescheduled replacement.
        const FAR_ABOVE_THE_TIP: u32 = 1_000_000;

        let seed = 99u64;
        let params = regtest_network(true);
        let buffer = commit_test_fees().1;
        // One 1-ZEC crossing funded directly by a matching wallet note, plus the quantizer's
        // preparation reserve (released as change, since no preparation runs).
        let mut backend = CommitMock::new(seed, &[COIN + u64::from(buffer), u64::from(prep_fee())]);
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");
        assert_eq!(state.transactions().len(), 1);
        let committed = state.transactions()[0].clone();
        let id = committed.id();
        assert_eq!(committed.orchard_change(), None);

        // Expired below the reduction.
        backend.tip = committed.expiry_height() + 1;
        let tip = backend.tip;

        // (a) The reduction lies beyond the replacement's schedule: priced as the buffer was sized.
        let far = network_reducing_fees_at(tip + FAR_ABOVE_THE_TIP);
        let mut state_far = state.clone();
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        let unsigned =
            rebuild_expired_transfer_unsigned(&far, &backend, &mut state_far, id, &mut rng)
                .map(expect_built)
                .expect("rebuilds the expired transfer");
        let rebuilt = &state_far.transactions()[0];
        let pczt = pczt::Pczt::parse(unsigned.pczt()).expect("the unsigned PCZT parses");
        assert_eq!(
            canonical_transfer_fee::<OrchardToIronwood, _>(&far, rebuilt.scheduled_height())
                .expect("the fee computes"),
            buffer
        );
        assert_eq!(pczt_fee(&pczt), buffer);
        assert_eq!(rebuilt.orchard_change(), None);
        assert_eq!(assert_every_spend_is_identifiable(&pczt), 1);

        // (b) The reduction is the height after the tip, below the replacement's schedule: the
        // replacement pays the reduced fee and returns the surplus.
        let next = network_reducing_fees_at(tip + 1);
        let mut state_next = state;
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        let unsigned =
            rebuild_expired_transfer_unsigned(&next, &backend, &mut state_next, id, &mut rng)
                .map(expect_built)
                .expect("rebuilds the expired transfer");
        let rebuilt = state_next.transactions()[0].clone();
        assert!(rebuilt.scheduled_height() >= TargetHeight::from(tip + 1));
        let fee = canonical_transfer_fee::<OrchardToIronwood, _>(&next, rebuilt.scheduled_height())
            .expect("the fee computes");
        assert!(fee < buffer, "the replacement pays the reduced fee");
        let pczt = pczt::Pczt::parse(unsigned.pczt()).expect("the unsigned PCZT parses");
        assert_eq!(pczt_fee(&pczt), fee);
        assert_eq!(rebuilt.orchard_change(), buffer - fee);
        assert_eq!(pczt.orchard().actions().len(), CROSSING_SOURCE_ACTIONS);
        assert_eq!(
            unsigned.actions(),
            CROSSING_SOURCE_ACTIONS + CROSSING_DESTINATION_ACTIONS
        );
        assert_eq!(assert_every_spend_is_identifiable(&pczt), 2);
        assert_eq!(
            rebuilt.spend_nullifiers(),
            committed.spend_nullifiers(),
            "the same funding note yields the same one real-spend nullifier"
        );
        assert_ne!(rebuilt.txid(), committed.txid());
        assert_ne!(rebuilt.pczt(), committed.pczt());

        // Expired again, now past the reduction: rebuilt again the same way.
        backend.tip = rebuilt.expiry_height() + 1;
        rebuild_expired_transfer_unsigned(&next, &backend, &mut state_next, id, &mut rng)
            .map(expect_built)
            .expect("rebuilds the replacement");
        let again = &state_next.transactions()[0];
        assert_eq!(again.orchard_change(), rebuilt.orchard_change());
        assert_ne!(again.txid(), rebuilt.txid());
    }

    /// Rebuilding a BATCH of expired transfers at one tip must extend the pending schedule as a
    /// running sum (ZIP 318 CUMULATIVE MUST): each fresh height chains one drawn delay past the
    /// previous rebuild's, rather than every fresh height being drawn independently from the tip.
    /// Expiry is canonical — every transfer scheduled within one expiry window shares its expiry
    /// height — so a wallet reopening after a long sleep rebuilds a whole cohort against one
    /// target, and same-base draws would broadcast that cohort as a burst clustered at the tip
    /// (the leading gaps of `k` same-base exponential draws compress by a factor of `k`),
    /// unmaking the Poisson shape the delays exist to give the transfer stream.
    #[test]
    fn rebuilds_of_a_batch_of_expired_transfers_chain_their_fresh_schedules() {
        for seed in 0..8u64 {
            let params = regtest_network(true);
            let buffer = u64::from(commit_test_fees().1);
            // Three crossings (the canonical digit expansion of 3.5 ZEC), each directly funded
            // by a matching wallet note, so the committed run holds three transfers and no
            // preparation transactions.
            let mut backend = CommitMock::new(
                seed,
                &[
                    2 * COIN + buffer,
                    COIN + buffer,
                    COIN / 2 + buffer,
                    u64::from(prep_fee()),
                ],
            );

            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let plan =
                plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
            assert_eq!(
                plan.preparation()
                    .layers()
                    .iter()
                    .map(|l| l.len())
                    .sum::<usize>(),
                0,
                "every crossing is directly funded"
            );
            assert_eq!(plan.funding_notes().len(), 3);

            let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
            let mut state = commit_preparation(
                &params,
                TargetHeight::from(TARGET_HEIGHT),
                &mut backend,
                &sk(seed),
                &plan,
                &mut rng,
                ReplanThreshold::DEFAULT,
            )
            .expect("commits the migration");
            assert_eq!(state.transactions.len(), 3);

            // Sleep past the LATEST expiry, so the whole cohort expires at once.
            let last_expiry = state
                .transactions
                .iter()
                .map(|t| t.expiry_height)
                .max()
                .expect("three transfers");
            backend.tip = last_expiry + 1;
            let target = TargetHeight::from(backend.chain_tip_height().unwrap() + 1);

            // Rebuild the cohort in the order the drive loop serves it: earliest schedule first.
            let mut cohort = state.expired_transactions(DuenessTargets::at(target));
            assert_eq!(cohort.len(), 3, "the whole cohort has expired");
            cohort.sort_by_key(|id| {
                state
                    .transactions
                    .iter()
                    .find(|t| t.id == *id)
                    .expect("expired ids name stored transactions")
                    .scheduled_height
            });

            let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
            let cap = crate::scheduling::SchedulingParams::ZIP_318
                .transfer_delay()
                .cap()
                .get();
            let mut previous = target;
            for id in cohort {
                rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, id, &mut rng)
                    .map(expect_built)
                    .expect("rebuilds the expired transfer");
                let fresh = state
                    .transactions
                    .iter()
                    .find(|t| t.id == id)
                    .expect("the rebuilt transfer is stored in place")
                    .scheduled_height;
                let (fresh_height, previous_height) = (u32::from(fresh), u32::from(previous));
                assert!(
                    fresh >= previous,
                    "a rebuilt schedule chains past the previous one (seed {seed}): \
                     {fresh_height} < {previous_height}"
                );
                assert!(
                    fresh_height - previous_height <= cap,
                    "the chained gap is a single drawn delay (seed {seed}): \
                     {previous_height} -> {fresh_height}"
                );
                previous = fresh;
            }
        }
    }

    /// A transfer that was PROVED before it expired is still rebuildable. Proving replaces the
    /// stored bytes with the proven PCZT, whose real spend carries an installed witness, so the
    /// deferred-witness rule no longer identifies the funding note there — the rebuild must read
    /// the persisted nullifier cache instead. This is exactly the resumed-wallet scenario in
    /// which broadcast windows lapse after proving; were the rebuild to fail here, `next_step`
    /// would keep surfacing the same `Rebuild` for a permanently failing call (a livelock).
    #[test]
    fn rebuild_reads_the_nullifier_cache_for_a_proved_transfer() {
        let seed = 101u64;
        let params = regtest_network(true);
        let buffer = u64::from(commit_test_fees().1);
        let mut backend = CommitMock::new(seed, &[COIN + buffer, u64::from(prep_fee())]);

        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");
        assert_eq!(state.transactions.len(), 1, "one directly funded transfer");
        let id = state.transactions[0].id;

        // Prove the transfer and discharge the proof through the store, as a consumer does: the
        // PROVEN bytes replace the stored ones, and their real spend now carries a witness, so it
        // is no longer identifiable from the bytes.
        match prove_transfer(
            &params,
            &mut backend,
            &mut state,
            id,
            BlockHeight::from_u32(TARGET_HEIGHT),
            &mut rng,
        )
        .expect("proves the transfer")
        {
            ProveOutcome::Proved(proven) => backend
                .store_proved_transaction(&mut state, proven)
                .expect("stores the proof"),
            other => panic!("expected a proof, got {other:?}"),
        }
        let old = state.transactions[0].clone();
        assert!(matches!(old.state, MigrationTxState::Proved));
        let proven = pczt::Pczt::parse(old.pczt().expect("the transaction is built"))
            .expect("the proven PCZT parses");
        assert!(
            matches!(
                crate::pczt_spends::real_spend_nullifiers(&proven),
                Err(crate::pczt_spends::RealSpendError::NoRealSpends)
            ),
            "a proven PCZT's real spends are not identifiable by deferred witness"
        );

        // The proof went unused: the broadcast window lapsed and the transfer expired.
        backend.tip = old.expiry_height + 1;
        let target = TargetHeight::from(backend.chain_tip_height().unwrap() + 1);
        assert!(
            state
                .expired_transactions(DuenessTargets::at(target))
                .contains(&id)
        );

        // The rebuild recovers the funding note from the persisted nullifier cache.
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, id, &mut rng)
            .map(expect_built)
            .expect("rebuilds the expired proved transfer");
        let new = &state.transactions[0];
        assert_eq!(new.state, MigrationTxState::Signed);
        assert!(!new.spend_nullifiers.is_empty());
        assert_eq!(
            new.spend_nullifiers, old.spend_nullifiers,
            "the rebuilt transfer spends the same funding note"
        );
    }

    /// The nullifier of the one real spend (the action with no witness; ZIP 374 deferral leaves
    /// the padding dummy its arbitrary witness) of a stored transfer PCZT.
    fn real_spend_nullifier(pczt_bytes: &[u8]) -> [u8; 32] {
        let parsed = pczt::Pczt::parse(pczt_bytes).expect("the stored PCZT parses");
        let real: Vec<[u8; 32]> = parsed
            .orchard()
            .actions()
            .iter()
            .filter(|a| a.spend().witness().is_none())
            .map(|a| *a.spend().nullifier())
            .collect();
        assert_eq!(real.len(), 1, "a transfer has exactly one real spend");
        real[0]
    }

    /// Rebuilding re-funds the transfer with EXACTLY the note its expired PCZT spends (matched by
    /// nullifier), not whichever spendable note happens to share its value: migration
    /// denominations repeat, and re-funding from a sibling transfer's identical-value note would
    /// make the rebuilt transfer a double-spend of that still-valid sibling.
    #[test]
    fn rebuild_resolves_the_exact_funding_note_not_an_equal_value_sibling() {
        let seed = 103u64;
        let params = regtest_network(true);
        let buffer = u64::from(commit_test_fees().1);
        // TWO identical-denomination funding notes: two transfers of the same funding value. The
        // canonical split emits equal parts only where the digit expansion repeats a denomination,
        // so a 4 ZEC balance (`2 + 2`) is the smallest whole-ZEC shape with two equal crossings.
        let funding_note = 2 * COIN + buffer;
        let mut backend =
            CommitMock::new(seed, &[funding_note, funding_note, u64::from(prep_fee())]);

        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");
        // Direct funding: two transfers, no preparation transactions.
        assert_eq!(state.transactions.len(), 2);
        let victim = state
            .transactions
            .iter()
            .find(|t| matches!(t.kind, MigrationTxKind::Transfer { crossing: 1 }))
            .expect("the second crossing's transfer exists")
            .clone();

        // Expire every transfer.
        let latest_expiry = state
            .transactions
            .iter()
            .map(|t| t.expiry_height)
            .max()
            .expect("transactions exist");
        backend.tip = latest_expiry + 1;

        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        rebuild_expired_transfer(
            &params,
            &backend,
            &sk(seed),
            &mut state,
            victim.id,
            &mut rng,
        )
        .map(expect_built)
        .expect("rebuilds the expired transfer");

        let rebuilt = state
            .transactions
            .iter()
            .find(|t| t.id == victim.id)
            .expect("the rebuilt transfer is still stored");
        assert_eq!(
            real_spend_nullifier(rebuilt.pczt().expect("the transaction is built")),
            real_spend_nullifier(victim.pczt().expect("the transaction is built")),
            "the rebuilt transfer spends the same funding note its expired PCZT spent"
        );
    }

    /// When the exact funding note is gone (spent outside the migration), rebuilding fails with
    /// `FundingNoteUnavailable` even if the wallet holds a DIFFERENT spendable note of equal
    /// value: re-funding a part from an arbitrary note is re-planning, not a rebuild. A record that
    /// is not a nullifier fails with `InconsistentPlan` instead.
    #[test]
    fn rebuild_rejects_a_replaced_funding_note_of_equal_value() {
        let seed = 105u64;
        let params = regtest_network(true);
        let buffer = u64::from(commit_test_fees().1);
        let funding_note = COIN + buffer;
        let mut backend = CommitMock::new(seed, &[funding_note, u64::from(prep_fee())]);

        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");
        let tx = state.transactions[0].clone();

        // Replace the funding note with a different note of the SAME value, as if the original
        // was spent outside the migration and equal-value change arrived in its place.
        let replacement = single_note_witness(&backend.fvk, funding_note, seed + 777).0;
        backend.wallet_notes[0] = replacement;
        backend.tip = tx.expiry_height + 1;

        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        assert!(matches!(
            rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, tx.id, &mut rng),
            Err(RebuildError::FundingNoteUnavailable(v))
                if v == Zatoshis::from_u64(funding_note).expect("test value is valid")
        ));

        // Recorded bytes that are not a nullifier are corruption, not a missing note.
        state.transactions[0].spend_nullifiers = vec![[0xff; 32]];
        assert!(matches!(
            rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, tx.id, &mut rng),
            Err(RebuildError::InconsistentPlan(_))
        ));
    }

    /// For an EXTERNALLY signed migration (a hardware or offline signer), an expired transfer is
    /// rebuilt UNSIGNED, mirroring [`build_preparation_unsigned`]: it moves to
    /// `AwaitingSignature` holding the fresh unsigned PCZT, the same bytes come back as an
    /// [`UnsignedMigrationTx`] to route to the device (batchable by action budget), and
    /// [`MigrationState::apply_signature`] completes it to `Signed`. In-process signing never
    /// runs: the spend authority stays on the device.
    #[test]
    fn rebuild_expired_transfer_unsigned_awaits_the_external_signature() {
        let seed = 107u64;
        let params = regtest_network(true);
        let network = params.network_type();
        let buffer = u64::from(commit_test_fees().1);
        let funding_note = COIN + buffer;
        let mut backend = CommitMock::new(seed, &[funding_note, u64::from(prep_fee())]);

        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let (mut state, unsigned) = build_preparation_unsigned(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("builds the migration unsigned");
        // Sign out of band and apply, exactly as the external-signing caller does.
        for u in unsigned {
            let (id, bytes) = u.into_parts();
            let unsigned = pczt::Pczt::parse(&bytes).expect("the unsigned PCZT parses");
            let signed = sign_pczt(&mut rng, unsigned, network, &backend.ask)
                .expect("the external signer signs");
            assert!(state.apply_signature(id, signed.serialize().expect("serializes")));
        }
        let old = state.transactions[0].clone();
        assert_eq!(old.state, MigrationTxState::Signed);

        // Expire the transfer, then rebuild it UNSIGNED.
        backend.tip = old.expiry_height + 1;
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        let unsigned_rebuild =
            rebuild_expired_transfer_unsigned(&params, &backend, &mut state, old.id, &mut rng)
                .map(expect_built)
                .expect("rebuilds the expired transfer unsigned");

        // The transfer awaits the external signature, holding the fresh UNSIGNED bytes that were
        // also returned for routing to the signer.
        let rebuilt = state.transactions[0].clone();
        assert_eq!(rebuilt.state, MigrationTxState::AwaitingSignature);
        assert_eq!(unsigned_rebuild.id(), old.id);
        assert_eq!(
            *unsigned_rebuild.pczt(),
            rebuilt.pczt().expect("the transaction is built")
        );
        assert_eq!(
            unsigned_rebuild.actions(),
            CROSSING_SOURCE_ACTIONS + CROSSING_DESTINATION_ACTIONS
        );
        let parsed = pczt::Pczt::parse(rebuilt.pczt().expect("the transaction is built"))
            .expect("the rebuilt PCZT parses");
        assert_eq!(
            *parsed.global().expiry_height(),
            u32::from(rebuilt.expiry_height)
        );
        assert!(
            rebuilt.expiry_height > old.expiry_height,
            "a fresh, later canonical expiry"
        );
        // The builder signs its fabricated dummy spends with their throwaway keys; the account's
        // one REAL spend (the unwitnessed one, ZIP 374) is what must await the external signer.
        assert!(
            parsed
                .orchard()
                .actions()
                .iter()
                .filter(|a| a.spend().witness().is_none())
                .all(|a| a.spend().spend_auth_sig().is_none()),
            "the account's spend authorization was not attached in-process"
        );
        // Awaiting an external signer is only useful if that signer can RECOGNIZE the spend as
        // the account's: the rebuild stamps the account's ZIP 32 derivation on the one spend it
        // leaves unsigned.
        assert_eq!(assert_every_spend_is_identifiable(&parsed), 1);
        assert_eq!(
            real_spend_nullifier(rebuilt.pczt().expect("the transaction is built")),
            real_spend_nullifier(old.pczt().expect("the transaction is built")),
            "the same funding note funds the rebuilt transfer"
        );

        // A signature over the expired build arrives late, under the same id: it is refused, as are
        // bytes that are not a PCZT, and the rebuilt transfer keeps waiting for its own.
        assert_eq!(old.id, rebuilt.id);
        let expired = old.pczt().expect("the transaction is built").to_vec();
        assert!(!state.apply_signature(old.id, expired));
        assert!(!state.apply_signature(old.id, Vec::new()));
        assert_eq!(state.transactions[0], rebuilt);

        // The externally produced signature completes it back to Signed.
        let signed =
            sign_pczt(&mut rng, parsed, network, &backend.ask).expect("the external signer signs");
        assert!(state.apply_signature(old.id, signed.serialize().expect("serializes")));
        assert_eq!(state.transactions[0].state, MigrationTxState::Signed);
    }

    /// Rebuilding rejects a transaction that has not expired, a preparation transaction, and an
    /// unknown id, so a caller cannot reissue a still-valid transfer as a double-spending copy.
    #[test]
    fn rebuild_expired_transfer_rejects_ineligible_transactions() {
        let seed = 101u64;
        let params = regtest_network(true);
        let buffer = u64::from(commit_test_fees().1);
        let mut backend = CommitMock::new(seed, &[COIN + buffer, u64::from(prep_fee())]);
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");
        let id = state.transactions[0].id;

        // Not expired yet (the tip is far below the expiry): rejected.
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        assert!(matches!(
            rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, id, &mut rng),
            Err(RebuildError::NotExpired(rejected)) if rejected == id
        ));
        // An unknown id: rejected.
        let unknown = MigrationTransferId::new(9999);
        assert!(matches!(
            rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, unknown, &mut rng),
            Err(RebuildError::UnknownTransaction(rejected)) if rejected == unknown
        ));

        // A preparation transaction, even an expired one: rejected. Only a transfer (a leaf of the
        // dependency graph) is rebuilt this way; an expired preparation invalidates its dependents'
        // pre-signatures and needs its own remediation.
        state.transactions[0].kind = MigrationTxKind::Preparation { layer: 0, index: 0 };
        backend.tip = state.transactions[0].expiry_height + 1;
        assert!(matches!(
            rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, id, &mut rng),
            Err(RebuildError::NotATransfer(rejected)) if rejected == id
        ));
    }

    /// A transfer whose inputs can never again all exist unspent is beyond rebuilding, and is
    /// refused SPECIFICALLY: the rebuild re-spends the same funding note, so a fresh anchor and
    /// expiry cure nothing, and the caller must re-plan instead. The guard runs ahead of the
    /// expiry check, so a marked transfer reports `Unsatisfiable` whether or not it has expired —
    /// a dead transfer is usually an expired one too, and `NotExpired` would send the caller down
    /// a remedy that cannot work. A marked DEPENDENCY disqualifies an unmarked transfer the same
    /// way: the rebuild would re-anchor to inputs that never arrive.
    #[test]
    fn rebuild_rejects_an_unsatisfiable_transfer_or_dependency() {
        let seed = 109u64;
        let params = regtest_network(true);
        let buffer = u64::from(commit_test_fees().1);
        let mut backend = CommitMock::new(seed, &[COIN + buffer, u64::from(prep_fee())]);
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");
        assert_eq!(state.transactions.len(), 1, "one directly funded transfer");
        let id = state.transactions[0].id;
        let mark = BlockHeight::from_u32(TARGET_HEIGHT);

        // Marked while still UNEXPIRED: the specific condition wins over `NotExpired`.
        state.transactions[0].unsatisfiable = Some((mark, UnsatisfiableKind::InputsSpent));
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        assert!(matches!(
            rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, id, &mut rng),
            Err(RebuildError::Unsatisfiable(rejected)) if rejected == id
        ));

        // Marked AND expired — the ordinary shape of a dead transfer, and the one a consumer
        // driving from `expired_transactions` would hand to the rebuild. Still refused, rather
        // than rebuilt against a note the wallet has seen spent.
        backend.tip = state.transactions[0].expiry_height + 1;
        let target = TargetHeight::from(backend.chain_tip_height().unwrap() + 1);
        assert!(
            state
                .expired_transactions(DuenessTargets::at(target))
                .contains(&id),
            "the marked transfer is also expired, as a dead transfer usually is"
        );
        let before = state.transactions[0].clone();
        assert!(matches!(
            rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, id, &mut rng),
            Err(RebuildError::Unsatisfiable(rejected)) if rejected == id
        ));
        assert_eq!(
            state.transactions[0], before,
            "a refused rebuild leaves the transfer untouched"
        );

        // An UNMARKED expired transfer whose producer is marked: the funding note it would
        // re-spend is minted by a transaction that can never mine.
        state.transactions[0].unsatisfiable = None;
        let producer_id = MigrationTransferId::new(77);
        state.transactions[0].depends_on = vec![producer_id];
        state.transactions.push(
            MigrationTransaction::from_parts(
                producer_id,
                MigrationTxKind::Preparation { layer: 0, index: 0 },
                Some(BuiltTransaction::from_parts(
                    Vec::new(),
                    TxId::from_bytes([7; 32]),
                    Vec::new(),
                )),
                Vec::new(),
                TargetHeight::from(0),
                BlockHeight::from_u32(0),
                None,
                MigrationTxState::Broadcast {
                    txid: TxId::from_bytes([7; 32]),
                },
                None,
                Some((mark, UnsatisfiableKind::InputsSpent)),
                vec![[7u8; 32]],
                None,
                None,
            )
            .expect("the transaction is built"),
        );
        assert!(matches!(
            rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, id, &mut rng),
            Err(RebuildError::Unsatisfiable(rejected)) if rejected == id
        ));
    }

    /// A two-layer migration of 15 one-ZEC crossings funded by a single whale note, fanned out
    /// through a balanced tree, and the mock wallet holding the whale. Returns the number of
    /// crossings alongside.
    fn two_layer_whale_setup(seed: u64) -> (CommitMock, MigrationPlan, usize) {
        let crossings = [COIN; TWO_LAYER_CROSSINGS];
        let (backend, plan) = fanout_setup(seed, &crossings, false);
        assert_eq!(
            plan.preparation().layers().len(),
            2,
            "the funding notes fan out across two layers"
        );
        (backend, plan, crossings.len())
    }

    /// A migration of `crossings` (one transfer each), planned the way `plan_migration` plans it
    /// but from these exact crossing values, and the mock wallet funding it: a whale note
    /// generously larger than the balanced fan-out needs, and, with `direct`, a second note of
    /// exactly the first crossing's funding value, which the plan spends directly.
    fn fanout_setup(seed: u64, crossings: &[u64], direct: bool) -> (CommitMock, MigrationPlan) {
        // Each funding note is self-funding (a crossing value plus the transfer fee buffer), so
        // its transfer balances.
        let buffer = u64::from(commit_test_fees().1);
        let funding: Vec<u64> = crossings.iter().map(|&c| c + buffer).collect();
        let fanned_out = if direct { &funding[1..] } else { &funding[..] };
        let whale =
            fanned_out.iter().sum::<u64>() + (fanned_out.len() as u64 + 2) * u64::from(prep_fee());
        let mut wallet = vec![whale];
        if direct {
            wallet.push(funding[0]);
        }
        let wallet_zats: Vec<Zatoshis> = wallet
            .iter()
            .map(|&v| Zatoshis::from_u64(v).expect("test wallet values are valid"))
            .collect();
        let funding_zats: Vec<Zatoshis> = funding
            .iter()
            .map(|&v| Zatoshis::from_u64(v).expect("test funding values are valid"))
            .collect();
        let preparation = plan_preparation(&wallet_zats, &funding_zats, prep_fee())
            .expect("a fundable wallet plans");

        let denominations = DenominationPlan::from_stored_parts(
            crossings
                .iter()
                .map(|&v| Zatoshis::from_u64(v).expect("test crossings are valid"))
                .collect(),
            Zatoshis::from_u64(buffer).expect("the buffer is valid"),
            None,
            Zatoshis::from_u64(preparation.transaction_count() as u64 * u64::from(prep_fee()))
                .expect("the reserved fees are valid"),
            Zatoshis::from_u64(wallet.iter().sum()).expect("the wallet total is valid"),
            Zatoshis::from_u64(crossings.iter().sum()).expect("the crossing total is valid"),
        )
        .expect("a consistent stored plan reconstructs");
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        // A drawn preparation schedule in the layers' shape, each layer based past the previous
        // one, exactly as `plan_migration` draws it.
        let mut prep_schedule: Vec<Vec<TargetHeight>> = Vec::new();
        let mut layer_base = TargetHeight::from(2_000_000);
        for layer in preparation.layers() {
            let heights = crate::scheduling::schedule_prep_heights(
                &crate::scheduling::SchedulingParams::ZIP_318,
                &crate::scheduling::BlockSpacing::UNIFORM,
                layer_base,
                layer.len(),
                &mut rng,
            );
            layer_base = TargetHeight::from(
                heights.last().copied().unwrap_or(layer_base) + EST_PREP_LAYER_MINING_BLOCKS,
            );
            prep_schedule.push(heights);
        }
        // Floor the transfer schedule so every transfer has a candidate anchor boundary above
        // the estimated last-preparation mining height, exactly as `plan_migration` floors it.
        let nu63_activation = {
            regtest_network(true)
                .activation_height(NetworkUpgrade::Nu6_3)
                .expect("NU6.3 is active on the test network")
        };
        let schedule_base = crate::scheduling::earliest_scheduled_height(
            crate::scheduling::AnchorGrid::new(
                crate::scheduling::SchedulingParams::ZIP_318.anchor_bucket_interval(),
                crate::scheduling::BlockSpacing::UNIFORM,
            ),
            nu63_activation,
            BlockHeight::from(layer_base),
        );
        let schedule = crate::scheduling::schedule(
            &crate::scheduling::SchedulingParams::ZIP_318,
            &crate::scheduling::BlockSpacing::UNIFORM,
            schedule_base,
            funding.len(),
            &mut rng,
        );
        let plan = MigrationPlan {
            denominations,
            preparation,
            prep_schedule,
            schedule,
        };

        let backend = CommitMock::new(seed, &wallet);
        (backend, plan)
    }

    /// A lone whale fanning out into more funding notes than one transaction holds needs a
    /// MULTI-LAYER preparation — and it still signs in the SAME single pass: the later layer's
    /// feeder spends and the transfers' funding notes are recovered from the earlier layers'
    /// built (unmined) bundles. Mining then gates only the broadcast order, which the state
    /// machine walks layer by layer.
    #[test]
    fn commits_a_multi_layer_migration_in_one_pass() {
        let seed = 11u64;
        let sk = spending_key(seed);
        let (mut backend, plan, transfer_count) = two_layer_whale_setup(seed);
        let params = regtest_network(true);
        let prep_count = plan.preparation().transaction_count();

        // ONE pass builds and signs both layers and every transfer.
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk,
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");
        assert_eq!(state.transactions.len(), prep_count + transfer_count);
        for tx in &state.transactions {
            assert_eq!(tx.state, MigrationTxState::Signed, "signed at commit");
            assert!(!tx.pczt().expect("the transaction is built").is_empty());
        }
        // Each preparation transaction records where it placed every note it mints for a later
        // transaction: one position per planned funding or intermediate output, in plan order,
        // and the output at that position carries the planned value.
        for tx in &state.transactions {
            let MigrationTxKind::Preparation { layer, index } = tx.kind else {
                assert!(tx.minted_outputs().is_empty(), "a transfer mints nothing");
                continue;
            };
            let planned: Vec<Zatoshis> = plan.preparation().layers()[layer][index]
                .outputs()
                .iter()
                .filter_map(|output| match output {
                    PrepOutput::Funding(value) | PrepOutput::Intermediate(value) => Some(*value),
                    PrepOutput::Change(_) => None,
                })
                .collect();
            assert_eq!(tx.minted_outputs().len(), planned.len());
            let pczt = pczt::Pczt::parse(tx.pczt().expect("the transaction is built"))
                .expect("the stored PCZT parses");
            for (position, value) in tx.minted_outputs().iter().zip(&planned) {
                let action = &pczt.orchard().actions()[*position as usize];
                assert_eq!(action.output().value(), &Some(u64::from(*value)));
            }
        }
        let layer0_ids: Vec<MigrationTransferId> = state
            .transactions
            .iter()
            .filter(|t| matches!(t.kind, MigrationTxKind::Preparation { layer: 0, .. }))
            .map(|t| t.id)
            .collect();
        assert_eq!(layer0_ids.len(), 1, "one root transaction in layer 0");
        for tx in &state.transactions {
            match tx.kind {
                MigrationTxKind::Preparation { layer, .. } if layer > 0 => {
                    assert_eq!(
                        tx.depends_on, layer0_ids,
                        "a later layer broadcasts only after its predecessor mines"
                    );
                }
                _ => {}
            }
        }

        // The state machine walks the broadcasts in dependency order: layer 0 first; layer 1
        // only once layer 0 mines; each transfer once its own funding note's producer mines (here
        // the whole last layer is mined at once, so every transfer becomes broadcastable).
        let mut state = state;
        // A height past every scheduled broadcast (so each transaction is due, not blocked on the
        // schedule) but within every expiry window (so none is expired and offered for rebuild): the
        // latest scheduled height. This exercises the dependency-ordering walk, not expiry handling.
        let target = state
            .transactions
            .iter()
            .map(|t| t.scheduled_height)
            .max()
            .expect("the committed migration has transactions");
        match state.next_step(DuenessTargets::at(target), &[]) {
            crate::state::AdvanceStep::Prove { transactions } => {
                assert!(
                    transactions.iter().all(|t| layer0_ids.contains(&t.id())),
                    "layer 0 proves first"
                )
            }
            crate::state::AdvanceStep::Broadcast { id } => {
                assert!(layer0_ids.contains(&id), "layer 0 broadcasts first")
            }
            other => panic!("expected a broadcast step, got {other:?}"),
        }
        for id in &layer0_ids {
            state.mark_mined(*id, BlockHeight::from_u32(2_000_010));
        }
        let layer1_ids: Vec<MigrationTransferId> = state
            .transactions
            .iter()
            .filter(|t| matches!(t.kind, MigrationTxKind::Preparation { layer: 1, .. }))
            .map(|t| t.id)
            .collect();
        match state.next_step(DuenessTargets::at(target), &[]) {
            crate::state::AdvanceStep::Prove { transactions } => {
                assert!(
                    transactions.iter().all(|t| layer1_ids.contains(&t.id())),
                    "layer 1 proves once layer 0 mines"
                )
            }
            crate::state::AdvanceStep::Broadcast { id } => {
                assert!(
                    layer1_ids.contains(&id),
                    "layer 1 broadcasts once layer 0 mines"
                )
            }
            other => panic!("expected a broadcast step, got {other:?}"),
        }
        for id in &layer1_ids {
            state.mark_mined(*id, BlockHeight::from_u32(2_000_020));
        }
        match state.next_step(DuenessTargets::at(target), &[]) {
            step @ (crate::state::AdvanceStep::Prove { .. }
            | crate::state::AdvanceStep::Broadcast { .. }) => {
                let id = match &step {
                    crate::state::AdvanceStep::Prove { transactions } => transactions[0].id(),
                    crate::state::AdvanceStep::Broadcast { id } => *id,
                    _ => unreachable!(),
                };
                let tx = state
                    .transactions
                    .iter()
                    .find(|t| t.id == id)
                    .expect("the step names a stored transaction");
                assert!(
                    matches!(tx.kind, MigrationTxKind::Transfer { .. }),
                    "a transfer broadcasts once its funding note's producer mines"
                );
            }
            other => panic!("expected a broadcast step, got {other:?}"),
        }
    }

    /// A crossing releases as soon as ITS OWN funding note's producer mines — not once the whole
    /// preparation completes. A two-layer whale's funding notes come from more than one producer, so
    /// mining ONE producer makes the crossings it funds releasable while the crossings funded by the
    /// other, still-unmined producer stay blocked.
    #[test]
    fn a_crossing_releases_when_its_own_producer_mines() {
        let seed = 11u64;
        let (mut backend, plan) = single_note_setup(seed, 1_000 * COIN);
        assert_eq!(
            plan.preparation().layers().len(),
            2,
            "the whale fans out across two layers"
        );
        let params = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");

        // The crossings are funded by more than one preparation transaction (each transfer depends
        // on exactly its own producer).
        let mut producers: Vec<MigrationTransferId> = state
            .transactions
            .iter()
            .filter(|t| matches!(t.kind, MigrationTxKind::Transfer { .. }))
            .map(|t| t.depends_on[0])
            .collect();
        producers.sort_by_key(|p| u32::from(*p));
        producers.dedup();
        assert!(
            producers.len() >= 2,
            "the whale's crossings come from at least two producers, got {}",
            producers.len()
        );
        let (p1, p2) = (producers[0], producers[1]);
        // Each producer funds at least one crossing.
        assert!(state
            .transactions
            .iter()
            .any(|t| matches!(t.kind, MigrationTxKind::Transfer { .. }) && t.depends_on == [p1]));
        assert!(state
            .transactions
            .iter()
            .any(|t| matches!(t.kind, MigrationTxKind::Transfer { .. }) && t.depends_on == [p2]));

        // Before anything mines, crossings from neither producer are releasable.
        assert!(!state.deps_mined(&[p1]));
        assert!(!state.deps_mined(&[p2]));

        // Mine ONLY the first producer.
        state.mark_mined(p1, BlockHeight::from_u32(2_000_000));

        // Crossings funded by p1 are releasable; crossings funded by the still-unmined p2 stay
        // blocked — a crossing does NOT wait for the whole preparation.
        assert!(
            state.deps_mined(&[p1]),
            "a crossing releases once its own producer mines"
        );
        assert!(
            !state.deps_mined(&[p2]),
            "a crossing whose producer has not mined stays blocked"
        );
    }

    /// Consolidating many small notes needs a DEEP preparation — here four layers — and the state
    /// machine still walks the broadcasts strictly layer by layer: each preparation layer depends on
    /// the whole layer before it and broadcasts only once that predecessor mines, and the transfers
    /// come only after the last layer.
    #[test]
    fn commits_a_deep_multi_layer_migration() {
        let seed = 11u64;
        // Thirty 100-ZEC notes consolidate through four preparation layers.
        let mut backend = CommitMock::new(seed, &[100 * COIN; 30]);
        let params = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        let layer_count = plan.preparation().layers().len();
        assert_eq!(
            layer_count, 4,
            "deep consolidation fans through four layers"
        );

        let mut rng2 = ChaCha8Rng::seed_from_u64(seed + 1);
        let state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng2,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");

        let layer_ids = |s: &MigrationState, layer: usize| -> Vec<MigrationTransferId> {
            s.transactions
                .iter()
                .filter(|t| {
                    matches!(t.kind, MigrationTxKind::Preparation { layer: l, .. } if l == layer)
                })
                .map(|t| t.id)
                .collect()
        };

        // Every preparation layer after the first depends on the WHOLE layer before it.
        for layer in 1..layer_count {
            let prev = layer_ids(&state, layer - 1);
            for tx in state.transactions.iter().filter(
                |t| matches!(t.kind, MigrationTxKind::Preparation { layer: l, .. } if l == layer),
            ) {
                assert_eq!(
                    tx.depends_on,
                    prev,
                    "layer {layer} depends on the whole layer {}",
                    layer - 1
                );
            }
        }

        // The state machine broadcasts each preparation layer in order — a layer only once its
        // predecessor has mined — then, once the last layer mines, the transfers.
        let mut state = state;
        // A height past every scheduled broadcast (so each transaction is due, not blocked on the
        // schedule) but within every expiry window (so none is expired and offered for rebuild): the
        // latest scheduled height. This exercises the dependency-ordering walk, not expiry handling.
        let target = state
            .transactions
            .iter()
            .map(|t| t.scheduled_height)
            .max()
            .expect("the committed migration has transactions");
        let mut height = 2_000_000u32;
        for layer in 0..layer_count {
            let ids = layer_ids(&state, layer);
            match state.next_step(DuenessTargets::at(target), &[]) {
                // The batch carries EVERYTHING provable: the newly unblocked layer, and any
                // transfer whose funding producer has already mined. What the dependency walk
                // guarantees is that no LATER preparation layer proves before its predecessor
                // mines.
                crate::state::AdvanceStep::Prove {
                    transactions: named,
                } => assert!(
                    named.iter().all(|t| {
                        matches!(t.kind(), MigrationTxKind::Transfer { .. })
                            || ids.contains(&t.id())
                    }),
                    "layer {layer} (with any ready transfers) is proved once its predecessor has mined"
                ),
                crate::state::AdvanceStep::Broadcast { id } => assert!(
                    ids.contains(&id),
                    "layer {layer} is proved or broadcast once its predecessor has mined"
                ),
                other => panic!("expected a layer-{layer} broadcast, got {other:?}"),
            }
            // The others stay BLOCKED: every LATER preparation layer still depends (transitively)
            // on a layer that has not mined, so none of them is broadcastable yet.
            for later in (layer + 1)..layer_count {
                for later_id in layer_ids(&state, later) {
                    let deps = state
                        .transactions
                        .iter()
                        .find(|t| t.id == later_id)
                        .expect("a stored preparation transaction")
                        .depends_on
                        .clone();
                    assert!(
                        !state.deps_mined(&deps),
                        "layer {later} must not be broadcastable before layer {layer} mines"
                    );
                }
            }
            height += 10;
            for id in &ids {
                state.mark_mined(*id, BlockHeight::from_u32(height));
            }
        }
        match state.next_step(DuenessTargets::at(target), &[]) {
            step @ (crate::state::AdvanceStep::Prove { .. }
            | crate::state::AdvanceStep::Broadcast { .. }) => {
                let id = match &step {
                    crate::state::AdvanceStep::Prove { transactions } => transactions[0].id(),
                    crate::state::AdvanceStep::Broadcast { id } => *id,
                    _ => unreachable!(),
                };
                let tx = state.transactions.iter().find(|t| t.id == id).unwrap();
                assert!(
                    matches!(tx.kind, MigrationTxKind::Transfer { .. }),
                    "the transfers broadcast after the last preparation layer mines"
                );
            }
            other => panic!("expected a transfer broadcast, got {other:?}"),
        }
    }

    /// The EXTERNAL path builds the whole migration unsigned in the same one pass, and the
    /// unsigned transactions split into signing sessions bounded by the device's action budget —
    /// consecutive topological prefixes, never gated on mining.
    #[test]
    fn external_signing_batches_by_action_budget() {
        let seed = 19u64;
        let (mut backend, plan) = single_note_setup(seed, 78 * COIN);
        let params = regtest_network(true);
        let network = params.network_type();

        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let (mut state, unsigned) = build_preparation_unsigned(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("builds the migration unsigned");
        assert_eq!(unsigned.len(), state.transactions.len());
        for tx in &state.transactions {
            assert_eq!(tx.state, MigrationTxState::AwaitingSignature);
        }

        // Rounds are consecutive prefixes bounded by the action budget; a preparation is
        // PREP_TX_ACTIONS actions, so a budget of one preparation plus one transfer splits the
        // list without ever exceeding the budget (every round is non-empty and within budget).
        let budget_actions =
            PREP_TX_ACTIONS + CROSSING_SOURCE_ACTIONS + CROSSING_DESTINATION_ACTIONS;
        let budget = crate::signing_rounds::SigningRoundBudget::new(
            core::num::NonZeroU32::new(budget_actions as u32).unwrap(),
        );
        let total = unsigned.len();
        let sessions = batch_unsigned_by_action_budget(unsigned, budget);
        assert!(sessions.len() > 1, "several rounds: {}", sessions.len());
        assert_eq!(sessions.iter().map(|s| s.len()).sum::<usize>(), total);
        for session in &sessions {
            assert!(!session.is_empty());
            assert!(session.iter().map(|tx| tx.actions()).sum::<usize>() <= budget_actions);
        }

        // Sign every session out of band and apply the signatures back; the whole migration is
        // then Signed without anything having been broadcast or mined.
        let ask = SpendAuthorizingKey::from(&spending_key(seed));
        for session in sessions {
            for unsigned_tx in session {
                let (id, bytes) = unsigned_tx.into_parts();
                let unsigned = pczt::Pczt::parse(&bytes).expect("the unsigned PCZT parses");
                let signed = sign_pczt(&mut rng, unsigned, network, &ask)
                    .expect("the device signs the transaction");
                assert!(state.apply_signature(id, signed.serialize().expect("serializes")));
            }
        }
        backend.replace_migration(&state).unwrap();
        for tx in &state.transactions {
            assert_eq!(tx.state, MigrationTxState::Signed);
        }
    }

    /// The plan exposes its transactions and signing rounds as a QUERY (no re-planning): the
    /// enumerated `PlannedTx` ids match the ids the build assigns, `signing_rounds(budget)` is a
    /// valid partition within the budget, and `group_unsigned` buckets the built PCZTs into that
    /// same grouping.
    #[test]
    fn plan_exposes_signing_rounds_and_groups_unsigned() {
        let seed = 23u64;
        let (mut backend, plan) = single_note_setup(seed, 78 * COIN);
        let params = regtest_network(true);

        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let (_state, unsigned) = build_preparation_unsigned(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("builds the migration unsigned");

        // The planned enumeration matches the built transactions one-for-one, in id order.
        let planned = plan.planned_transactions();
        assert_eq!(planned.len(), plan.total_transactions());
        assert_eq!(planned.len(), unsigned.len());
        let planned_ids: Vec<u32> = planned.iter().map(|t| u32::from(t.id())).collect();
        let mut built_ids: Vec<u32> = unsigned.iter().map(|u| u32::from(u.id())).collect();
        built_ids.sort_unstable();
        assert_eq!(planned_ids, (0..planned.len() as u32).collect::<Vec<_>>());
        assert_eq!(built_ids, planned_ids);

        // A tight budget (one preparation + one transfer) forces several rounds.
        let budget = SigningRoundBudget::new(
            NonZeroU32::new(
                crate::preparation::PREP_TX_ACTIONS as u32
                    + crate::signing_rounds::TRANSFER_ACTIONS,
            )
            .unwrap(),
        );
        let rounds = plan.signing_rounds(budget);
        assert_eq!(rounds.len(), plan.signing_round_count(budget));

        // The rounds are a valid partition of every planned transaction, within the budget.
        let mut round_ids: Vec<u32> = rounds
            .iter()
            .flat_map(|r| r.transactions().iter().map(|t| u32::from(t.id())))
            .collect();
        round_ids.sort_unstable();
        assert_eq!(round_ids, planned_ids);
        for r in &rounds {
            assert!(!r.is_empty());
            if r.len() > 1 {
                assert!(r.total_actions() <= budget.max_actions());
            }
        }

        // group_unsigned buckets the built PCZTs into the SAME rounds (same ids per round).
        let grouped = plan.group_unsigned(unsigned, budget);
        assert_eq!(grouped.len(), rounds.len());
        for (bucket, round) in grouped.iter().zip(rounds.iter()) {
            let bucket_ids: Vec<u32> = bucket.iter().map(|u| u32::from(u.id())).collect();
            let round_ids: Vec<u32> = round
                .transactions()
                .iter()
                .map(|t| u32::from(t.id()))
                .collect();
            assert_eq!(
                bucket_ids, round_ids,
                "each unsigned round matches the planned round"
            );
            assert!(
                bucket.iter().map(|u| u.actions()).sum::<usize>() <= budget.max_actions() as usize
            );
        }
    }

    /// A spending key that is not the account's is refused BEFORE anything is built, by both entry
    /// points that sign — and the store is left untouched.
    ///
    /// This is the one failure mode signing cannot report. A migration PCZT carries padding dummy
    /// spends the account's key is not meant to authorize, so `build::sign_pczt` skips a spend
    /// whose authorizing key does not match instead of failing; with a foreign key EVERY real
    /// spend is skipped, the signer returns `Ok`, and the commit records
    /// `MigrationTxState::Signed` for transactions carrying no signature at all. Such a run is
    /// unbroadcastable, and nothing would notice until its first transfer was proved and
    /// submitted. The check that closes it compares the key's full viewing key against the
    /// account's, which is why these calls take the SPENDING key rather than the authorizing key
    /// derived from it.
    ///
    /// The happy path is asserted in the same test, against the same fixtures, so what the check
    /// costs a legitimate caller is visible next to what it refuses.
    #[test]
    fn a_foreign_spending_key_is_refused_before_anything_is_built() {
        let seed = 41u64;
        let params = regtest_network(true);
        // Another account entirely: same shape, different key.
        let foreign = sk(seed + 1_000);
        assert_ne!(
            orchard::keys::FullViewingKey::from(&foreign),
            orchard::keys::FullViewingKey::from(&sk(seed)),
            "the fixture's two accounts really are different",
        );

        // --- commit_preparation
        let (mut backend, plan) = single_note_setup(seed, 78 * COIN);
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let refused = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &foreign,
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        );
        assert!(
            matches!(refused, Err(CommitError::WrongSpendAuthority)),
            "a foreign key is refused, not silently used: {refused:?}",
        );
        assert!(
            backend
                .get_migration()
                .expect("the mock store answers")
                .is_none(),
            "nothing was persisted: the refusal precedes the first build",
        );

        // The account's own key still commits, and commits SIGNED.
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("the account's own key commits");
        assert!(
            state
                .transactions()
                .iter()
                .all(|tx| tx.state() == MigrationTxState::Signed),
            "and every transaction is signed",
        );

        // --- rebuild_expired_transfer, over a committed run whose transfer has expired.
        let seed = 43u64;
        let buffer = u64::from(commit_test_fees().1);
        let mut backend = CommitMock::new(seed, &[COIN + buffer, u64::from(prep_fee())]);
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let plan = plan_migration(&params, &backend, &mut rng).expect("a fundable balance plans");
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");
        let id = state.transactions[0].id;
        let before = state.transactions[0].clone();
        backend.tip = before.expiry_height + 1;

        let foreign = sk(seed + 1_000);
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        let refused =
            rebuild_expired_transfer(&params, &backend, &foreign, &mut state, id, &mut rng);
        assert!(
            matches!(refused, Err(RebuildError::WrongSpendAuthority)),
            "a foreign key is refused here too: {refused:?}",
        );
        assert_eq!(
            state.transactions[0], before,
            "and the stored transaction is untouched — not rebuilt, not re-signed, not rescheduled",
        );

        // The account's own key rebuilds it.
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, id, &mut rng)
            .map(expect_built)
            .expect("the account's own key rebuilds");
        assert_eq!(state.transactions[0].state, MigrationTxState::Signed);
        assert_ne!(
            state.transactions[0]
                .pczt()
                .expect("the transaction is built"),
            before.pczt().expect("the transaction is built"),
            "the rebuild really did replace the artifact",
        );
    }

    /// A committed migration must be resumed, never rebuilt over: a second commit while the
    /// stored migration is non-terminal is refused (its pre-signed transactions may already be
    /// broadcast, and a rebuilt migration would double-spend the same notes); a terminal
    /// (failed/cancelled) migration may be replaced.
    #[test]
    fn commit_preparation_refuses_to_overwrite_a_live_migration() {
        let seed = 13u64;
        let (mut backend, plan) = single_note_setup(seed, 78 * COIN);
        let params = regtest_network(true);

        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");

        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        assert!(matches!(
            commit_preparation(
                &params,
                TargetHeight::from(TARGET_HEIGHT),
                &mut backend,
                &sk(seed),
                &plan,
                &mut rng,
                ReplanThreshold::DEFAULT,
            ),
            Err(CommitError::MigrationInProgress)
        ));

        // A terminal (cancelled) migration may be replaced.
        let mut stored = backend.get_migration().unwrap().expect("stored");
        stored.status = MigrationStatus::Failed;
        backend.replace_migration(&stored).unwrap();
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 3);
        commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("replaces a terminal migration");
    }

    /// A wallet note is resolved by its index into the CURRENT spendable set; if that set
    /// changed since planning (the value at the planned index no longer matches), the commit
    /// reports a stale plan instead of building against the wrong note.
    #[test]
    fn commit_preparation_detects_a_stale_plan() {
        let seed = 17u64;
        let (_, plan) = single_note_setup(seed, 78 * COIN);

        // The spendable set shifted between planning and commit: the note at index 0 now has a
        // different value than the plan recorded.
        let mut backend = CommitMock::new(seed, &[78 * COIN + COIN]);
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        assert!(matches!(
            commit_preparation(
                &regtest_network(true),
                TargetHeight::from(TARGET_HEIGHT),
                &mut backend,
                &sk(seed),
                &plan,
                &mut rng,
                ReplanThreshold::DEFAULT,
            ),
            Err(CommitError::StalePlan)
        ));
    }

    /// Proving a due transfer consults the anchor boundary the schedule DREW and persisted on the
    /// transaction (not the tip), moving it `Signed -> Proved`. This exercises the engine
    /// orchestration of [`prove_transfer`]: it reads the persisted `anchor_boundary`, hands it to
    /// the crypto backend (here the in-memory mock stands in for the real prover), stores the
    /// returned PCZT, and advances the state. It also checks the guards: a preparation transaction
    /// is not a transfer, and an already-proved transfer is not re-proved.
    #[test]
    fn prove_transfer_consults_the_persisted_anchor_boundary() {
        let seed = 7u64;
        let (mut backend, plan) = single_note_setup(seed, 78 * COIN);
        let params = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");

        // Every transfer is Signed and carries a drawn anchor boundary after commit.
        let transfer_id = state
            .transactions
            .iter()
            .find(|t| matches!(t.kind, MigrationTxKind::Transfer { .. }))
            .map(|t| {
                assert!(
                    t.anchor_boundary.is_some(),
                    "a transfer carries the boundary its schedule drew"
                );
                assert!(matches!(t.state, MigrationTxState::Signed));
                t.id
            })
            .expect("a committed migration has transfers");

        // Proving reads the persisted boundary and proves; discharging the returned proof through
        // the store is what advances Signed -> Proved.
        match prove_transfer(
            &params,
            &mut backend,
            &mut state,
            transfer_id,
            BlockHeight::from_u32(TARGET_HEIGHT),
            &mut rng,
        )
        .expect("proves the due transfer")
        {
            ProveOutcome::Proved(proven) => backend
                .store_proved_transaction(&mut state, proven)
                .expect("stores the proof"),
            other => panic!("expected a proof, got {other:?}"),
        }
        let proved = state
            .transactions
            .iter()
            .find(|t| t.id == transfer_id)
            .expect("the transfer is still present");
        assert!(
            matches!(proved.state, MigrationTxState::Proved),
            "the transfer is proved"
        );

        // An already-proved transfer is not re-proved.
        assert!(matches!(
            prove_transfer(
                &params,
                &mut backend,
                &mut state,
                transfer_id,
                BlockHeight::from_u32(TARGET_HEIGHT),
                &mut rng,
            ),
            Err(ProveError::NotReady(_))
        ));

        // A preparation transaction is not a transfer: it anchors to its dependencies, not a drawn
        // boundary, so it is rejected rather than proved.
        let prep_id = state
            .transactions
            .iter()
            .find(|t| matches!(t.kind, MigrationTxKind::Preparation { .. }))
            .expect("a committed migration has preparation transactions")
            .id;
        assert!(matches!(
            prove_transfer(
                &params,
                &mut backend,
                &mut state,
                prep_id,
                BlockHeight::from_u32(TARGET_HEIGHT),
                &mut rng,
            ),
            Err(ProveError::NotATransfer(_))
        ));
    }

    /// Shared prologue of the proving-time re-draw tests: a committed single-note migration and
    /// its first dependency-funded transfer — the shape the commit-time estimate can betray —
    /// with the transfer's id, its funding preparation's id, and the boundary the schedule drew.
    fn committed_with_prep_funded_transfer(
        seed: u64,
    ) -> (
        CommitMock,
        MigrationState,
        MigrationTransferId,
        MigrationTransferId,
        BlockHeight,
    ) {
        let (mut backend, plan) = single_note_setup(seed, 78 * COIN);
        let params = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");

        let (transfer_id, producer_id, drawn_boundary) = state
            .transactions
            .iter()
            .find_map(
                |t| match (&t.kind, t.depends_on.first(), t.anchor_boundary) {
                    (MigrationTxKind::Transfer { .. }, Some(dep), Some(boundary)) => {
                        Some((t.id, *dep, boundary))
                    }
                    _ => None,
                },
            )
            .expect("a single-note migration funds its transfers from minted preparation notes");
        (backend, state, transfer_id, producer_id, drawn_boundary)
    }

    /// A funding preparation that mined PAST the transfer's drawn boundary makes that boundary
    /// permanently unwitnessable — the note is not in its tree state — so proving re-draws the
    /// boundary from the note's REAL creation height and hands the prover the fresh one, persisting
    /// it on the row. This is the field shape that wedged a live migration: the commit-time draw
    /// trusted `EST_PREP_LAYER_MINING_BLOCKS` and the preparations out-mined it.
    #[test]
    fn prove_transfer_redraws_a_boundary_the_funding_note_postdates() {
        let (mut backend, mut state, transfer_id, producer_id, drawn_boundary) =
            committed_with_prep_funded_transfer(23);
        let step = state.anchor_bucket_interval().block_count().get();

        // The preparation mines 30 blocks PAST the drawn boundary (the estimate was short), and
        // the wallet has scanned far enough past the mined height for a fresh boundary to have
        // settled.
        let funding_mined = drawn_boundary + 30;
        state.mark_mined(producer_id, funding_mined);
        let scanned_tip = funding_mined + 2 * step;

        let params = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(24);
        assert!(matches!(
            prove_transfer(
                &params,
                &mut backend,
                &mut state,
                transfer_id,
                scanned_tip,
                &mut rng,
            )
            .expect("proves the transfer against the re-drawn boundary"),
            ProveOutcome::Proved(_)
        ));

        let &[proved_against] = backend.prove_anchors.as_slice() else {
            panic!("exactly one prove call reaches the prover");
        };
        assert!(
            proved_against >= funding_mined,
            "the re-drawn boundary ({proved_against}) is at or past the funding note's creation \
             ({funding_mined}) — the old one ({drawn_boundary}) could never witness it"
        );
        assert!(
            proved_against < scanned_tip,
            "the re-drawn boundary is one the wallet has scanned and can witness at"
        );
        assert!(
            crate::scheduling::AnchorGrid::new(
                state.anchor_bucket_interval(),
                crate::scheduling::BlockSpacing::UNIFORM
            )
            .is_boundary(proved_against),
            "the re-drawn boundary stays on the anchor bucket grid"
        );
        assert_eq!(
            state
                .transactions
                .iter()
                .find(|t| t.id == transfer_id)
                .expect("the transfer is present")
                .anchor_boundary,
            Some(proved_against),
            "the fresh boundary is persisted on the row"
        );
    }

    /// With the funding note mined past the drawn boundary but NO fresh grid boundary settled at
    /// or past it yet, there is nothing valid to draw: the answer is `NotYetProvable` — retry
    /// after further sync — never a prove attempt against the impossible stored boundary.
    #[test]
    fn redraw_reports_not_yet_provable_until_a_boundary_past_the_funding_settles() {
        let (mut backend, mut state, transfer_id, producer_id, drawn_boundary) =
            committed_with_prep_funded_transfer(29);

        // The preparation out-mined the boundary, but the wallet's scan stands exactly at the
        // mined height: every settled grid boundary is behind the funding note.
        let funding_mined = drawn_boundary + 30;
        state.mark_mined(producer_id, funding_mined);

        let params = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(30);
        assert_eq!(
            prove_transfer(
                &params,
                &mut backend,
                &mut state,
                transfer_id,
                funding_mined,
                &mut rng,
            )
            .expect("nothing to draw is a retry, not an error"),
            ProveOutcome::NotYetProvable
        );
        assert!(
            backend.prove_anchors.is_empty(),
            "the impossible stored boundary is never handed to the prover"
        );
        assert_eq!(
            state
                .transactions
                .iter()
                .find(|t| t.id == transfer_id)
                .expect("the transfer is present")
                .anchor_boundary,
            Some(drawn_boundary),
            "the stored boundary is untouched until a valid draw exists"
        );
    }

    /// A boundary the funding note PREDATES is healthy — the note is in its tree state — and is
    /// NOT re-drawn: the commit-time draw stands, so anchor cohorts survive wherever they are
    /// valid.
    #[test]
    fn prove_transfer_keeps_a_boundary_the_funding_note_predates() {
        let (mut backend, mut state, transfer_id, producer_id, drawn_boundary) =
            committed_with_prep_funded_transfer(31);
        let step = state.anchor_bucket_interval().block_count().get();

        // The preparation mined BEFORE the drawn boundary, as the schedule assumed.
        state.mark_mined(producer_id, drawn_boundary - 1);

        let params = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(32);
        assert!(matches!(
            prove_transfer(
                &params,
                &mut backend,
                &mut state,
                transfer_id,
                drawn_boundary + 2 * step,
                &mut rng,
            )
            .expect("proves the transfer against the drawn boundary"),
            ProveOutcome::Proved(_)
        ));
        assert_eq!(
            backend.prove_anchors,
            vec![drawn_boundary],
            "the healthy drawn boundary is handed to the prover unchanged"
        );
        assert_eq!(
            state
                .transactions
                .iter()
                .find(|t| t.id == transfer_id)
                .expect("the transfer is present")
                .anchor_boundary,
            Some(drawn_boundary),
            "no re-draw was persisted"
        );
    }

    /// A committed migration records the anchor bucket grid it was scheduled against, and both the
    /// proving and rebuild paths refuse to act once the backend's grid has moved.
    ///
    /// Without this, a wallet reconfigured mid-migration would stop retaining the boundaries its
    /// transfers anchored to; the failure would only appear much later, as an unexplained missing
    /// checkpoint at witness-resolution time.
    #[test]
    fn a_changed_anchor_grid_is_rejected_rather_than_left_unprovable() {
        let seed = 7u64;
        let (mut backend, plan) = single_note_setup(seed, 78 * COIN);
        let params = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let mut state = commit_preparation(
            &params,
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");

        // The grid the backend was committed under is recorded on the state.
        let committed = AnchorBucketInterval::ZIP_318;
        assert_eq!(state.anchor_bucket_interval(), committed);

        // Reconfigure the backend onto a different grid, as an application would by changing its
        // wallet's anchor retention interval.
        let moved = AnchorBucketInterval::custom(NonZeroU32::new(12).expect("nonzero"));
        backend.sched_params = SchedulingParams::new(
            moved,
            SchedulingParams::ZIP_318.transfer_delay(),
            SchedulingParams::ZIP_318.preparation_delay(),
        );

        let transfer_id = state
            .transactions
            .iter()
            .find(|t| matches!(t.kind, MigrationTxKind::Transfer { .. }))
            .expect("a committed migration has transfers")
            .id;

        // Proving reports the mismatch instead of resolving a boundary the wallet no longer retains.
        let mut prove_rng = ChaCha8Rng::seed_from_u64(seed + 3);
        assert!(matches!(
            prove_transfer(
                &params,
                &mut backend,
                &mut state,
                transfer_id,
                BlockHeight::from_u32(TARGET_HEIGHT),
                &mut prove_rng,
            ),
            Err(ProveError::AnchorIntervalMismatch {
                committed: c,
                configured: g,
            }) if c == committed && g == moved
        ));

        // Rebuilding is rejected too, ahead of any per-transfer condition: a fresh anchor would
        // come from the new grid while the siblings' remain on the old one, so the whole migration
        // is invalid rather than this transfer being repairable.
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 2);
        assert!(matches!(
            rebuild_expired_transfer(&params, &backend, &sk(seed), &mut state, transfer_id, &mut rng),
            Err(RebuildError::AnchorIntervalMismatch {
                committed: c,
                configured: g,
            }) if c == committed && g == moved
        ));

        // Restoring the committed grid makes the migration provable again.
        backend.sched_params = SchedulingParams::ZIP_318;
        assert!(matches!(
            prove_transfer(
                &params,
                &mut backend,
                &mut state,
                transfer_id,
                BlockHeight::from_u32(TARGET_HEIGHT),
                &mut prove_rng,
            )
            .expect("the transfer proves once the grid matches again"),
            ProveOutcome::Proved(_)
        ));
    }

    /// The `FailingProver`'s "anything else went wrong" error, which the engine must pass through
    /// untouched.
    #[derive(Debug, PartialEq, Eq)]
    struct MockProveError;

    impl fmt::Display for MockProveError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("the mock prover failed")
        }
    }

    /// A prover that never proves, standing in for one whose wallet cannot locate a spend's note:
    /// it reports [`ProveFailure::InputNotAvailable`] for the configured nullifier and backing
    /// height, or [`ProveFailure::Other`] when none is configured. It answers the anchor-grid
    /// question with the grid these tests commit under, so a transfer reaches the prove call rather
    /// than being turned back by the grid guard.
    struct FailingProver {
        input_not_available: Option<([u8; 32], BlockHeight)>,
    }

    impl FailingProver {
        fn input_not_available(nullifier: [u8; 32], as_of: u32) -> Self {
            FailingProver {
                input_not_available: Some((nullifier, BlockHeight::from_u32(as_of))),
            }
        }

        fn other() -> Self {
            FailingProver {
                input_not_available: None,
            }
        }

        fn failure(&self) -> ProveFailure<MockProveError> {
            match self.input_not_available {
                Some((nullifier, as_of)) => ProveFailure::InputNotAvailable { nullifier, as_of },
                None => ProveFailure::Other(MockProveError),
            }
        }
    }

    impl MigrationProver for FailingProver {
        type Error = MockProveError;

        type Crossing = OrchardToIronwood;

        fn prove_transfer(
            &mut self,
            _pczt: pczt::Pczt,
            _anchor_boundary: BlockHeight,
        ) -> Result<pczt::Pczt, ProveFailure<Self::Error>> {
            Err(self.failure())
        }

        fn prove_preparation(
            &mut self,
            _pczt: pczt::Pczt,
            _anchor: BlockHeight,
        ) -> Result<pczt::Pczt, ProveFailure<Self::Error>> {
            Err(self.failure())
        }

        fn anchor_bucket_interval(&self) -> crate::scheduling::AnchorBucketInterval {
            crate::scheduling::SchedulingParams::ZIP_318.anchor_bucket_interval()
        }

        /// Never reached: every prove call above fails first, which is precisely the ordering
        /// these tests pin — a failed proof takes no locks.
        fn lock_spent_notes(
            &mut self,
            _pczt: &pczt::Pczt,
            _lock_expiry_height: BlockHeight,
        ) -> Result<Option<MigrationLockOwner>, Self::Error> {
            Ok(None)
        }
    }

    /// A freshly committed migration over one wallet note: its state, one layer-0 preparation
    /// transaction (which depends on nothing), and the transfers that preparation funds.
    fn committed_for_prove_failures() -> (
        MigrationState,
        MigrationTransferId,
        Vec<MigrationTransferId>,
    ) {
        let seed = 7u64;
        let (mut backend, plan) = single_note_setup(seed, 78 * COIN);
        let mut rng = ChaCha8Rng::seed_from_u64(seed + 1);
        let state = commit_preparation(
            &regtest_network(true),
            TargetHeight::from(TARGET_HEIGHT),
            &mut backend,
            &sk(seed),
            &plan,
            &mut rng,
            ReplanThreshold::DEFAULT,
        )
        .expect("commits the migration");

        let prep_id = state
            .transactions
            .iter()
            .find(|t| matches!(t.kind, MigrationTxKind::Preparation { .. }))
            .expect("a committed migration has preparation transactions")
            .id;
        assert!(
            state
                .transactions
                .iter()
                .all(|t| t.depends_on.is_empty() || t.depends_on == vec![prep_id]),
            "this fixture has a single preparation layer, so every dependent waits on it alone"
        );
        let transfer_ids: Vec<MigrationTransferId> = state
            .transactions
            .iter()
            .filter(|t| matches!(t.kind, MigrationTxKind::Transfer { .. }))
            .map(|t| t.id)
            .collect();
        assert!(!transfer_ids.is_empty());
        (state, prep_id, transfer_ids)
    }

    fn stamp(state: &MigrationState, id: MigrationTransferId) -> Option<BlockHeight> {
        state
            .transactions
            .iter()
            .find(|t| t.id == id)
            .expect("the transaction is present")
            .unsatisfiable_at()
    }

    /// A prover reporting an input ABSENT from the unspent set, with every dependency's mined
    /// height inside the wallet's scan, is positive evidence that the input was spent: the engine
    /// records it through the ordinary satisfiability mutator instead of surfacing an error, so
    /// the transaction is marked at the observation's height and the dependency closure strands
    /// its dependents at the same stamp. A layer-0 preparation depends on nothing, which is
    /// coverage vacuously: the notes it spends were spendable when the migration was committed.
    #[test]
    fn prove_input_not_available_with_deps_covered_marks_unsatisfiable() {
        let (mut state, prep_id, transfer_ids) = committed_for_prove_failures();
        let nullifier = state
            .transactions
            .iter()
            .find(|t| t.id == prep_id)
            .expect("the preparation is present")
            .spend_nullifiers[0];
        const AS_OF: u32 = 1_500_000;

        let mut prover = FailingProver::input_not_available(nullifier, AS_OF);
        let outcome = prove_preparation(
            &mut prover,
            &mut state,
            prep_id,
            BlockHeight::from_u32(AS_OF),
        )
        .expect("an unavailable input is handled, not surfaced as an error");

        let ProveOutcome::MarkedUnsatisfiable { replan_required } = outcome else {
            panic!("expected the observation to be recorded, got {outcome:?}");
        };
        // The payload is the derived accessor's value AFTER marking, so a caller can act on it
        // without re-consulting the state.
        assert_eq!(replan_required, state.replan_required());
        assert!(
            replan_required,
            "the whole migration's transfer value is stranded behind the one preparation"
        );
        assert_eq!(stamp(&state, prep_id), Some(BlockHeight::from_u32(AS_OF)));
        for id in transfer_ids {
            assert_eq!(
                stamp(&state, id),
                Some(BlockHeight::from_u32(AS_OF)),
                "the closure strands every transfer the dead preparation funds"
            );
        }
        // The preparation kept its lifecycle state: unsatisfiability is orthogonal to it, and no
        // proof was produced.
        assert!(matches!(
            state
                .transactions
                .iter()
                .find(|t| t.id == prep_id)
                .expect("the preparation is present")
                .state,
            MigrationTxState::Signed
        ));
    }

    /// With a dependency mined ABOVE the height the observation rests on, the input's absence is
    /// equally consistent with a note the wallet has not scanned yet: nothing is concluded and
    /// nothing is marked. One block further of scan — the dependency's mined height exactly — and
    /// the same observation becomes conclusive, which pins the coverage comparison at its
    /// boundary.
    #[test]
    fn prove_input_not_available_with_a_dep_above_as_of_concludes_nothing() {
        let (mut state, prep_id, transfer_ids) = committed_for_prove_failures();
        let transfer_id = transfer_ids[0];
        let nullifier = state
            .transactions
            .iter()
            .find(|t| t.id == transfer_id)
            .expect("the transfer is present")
            .spend_nullifiers[0];
        const MINED: u32 = 1_500_000;
        state.mark_mined(prep_id, BlockHeight::from_u32(MINED));

        // Far enough past the dependency's mined height that the proving-time boundary re-draw
        // (if the mined height out-ran the drawn boundary) has a settled candidate to pick.
        let scanned_tip = BlockHeight::from_u32(MINED + 288);
        let params = regtest_network(true);
        let mut rng = ChaCha8Rng::seed_from_u64(41);

        let mut prover = FailingProver::input_not_available(nullifier, MINED - 1);
        assert_eq!(
            prove_transfer(
                &params,
                &mut prover,
                &mut state,
                transfer_id,
                scanned_tip,
                &mut rng,
            )
            .expect("an unavailable input is handled, not surfaced as an error"),
            ProveOutcome::NotYetProvable
        );
        assert_eq!(stamp(&state, transfer_id), None, "nothing is marked");
        assert_eq!(stamp(&state, prep_id), None);

        // Scanned exactly as far as the dependency's mined height, the input was necessarily
        // scanned, so its absence is conclusive.
        let mut prover = FailingProver::input_not_available(nullifier, MINED);
        assert!(matches!(
            prove_transfer(
                &params,
                &mut prover,
                &mut state,
                transfer_id,
                scanned_tip,
                &mut rng,
            )
            .expect("an unavailable input is handled, not surfaced as an error"),
            ProveOutcome::MarkedUnsatisfiable { .. }
        ));
        assert_eq!(
            stamp(&state, transfer_id),
            Some(BlockHeight::from_u32(MINED))
        );
    }

    /// An UNMINED dependency means the drive layer offered this transaction before its inputs
    /// could exist: the absence says nothing about a spend, so it is read conservatively as a
    /// retry rather than as evidence.
    #[test]
    fn prove_input_not_available_with_an_unmined_dep_concludes_nothing() {
        let (mut state, prep_id, transfer_ids) = committed_for_prove_failures();
        let transfer_id = transfer_ids[0];

        let mut prover = FailingProver::input_not_available([9; 32], 1_500_000);
        assert_eq!(
            prove_transfer(
                &regtest_network(true),
                &mut prover,
                &mut state,
                transfer_id,
                BlockHeight::from_u32(TARGET_HEIGHT),
                &mut ChaCha8Rng::seed_from_u64(42),
            )
            .expect("an unavailable input is handled, not surfaced as an error"),
            ProveOutcome::NotYetProvable
        );
        assert_eq!(stamp(&state, transfer_id), None);
        assert_eq!(stamp(&state, prep_id), None);
    }

    /// Every other prover failure is still an error, carried through untouched: only the one
    /// condition the engine can interpret is handled.
    #[test]
    fn prove_other_prover_failures_still_surface_as_errors() {
        let (mut state, prep_id, transfer_ids) = committed_for_prove_failures();
        let transfer_id = transfer_ids[0];

        let mut prover = FailingProver::other();
        assert!(matches!(
            prove_transfer(
                &regtest_network(true),
                &mut prover,
                &mut state,
                transfer_id,
                BlockHeight::from_u32(TARGET_HEIGHT),
                &mut ChaCha8Rng::seed_from_u64(43),
            ),
            Err(ProveError::Prover(MockProveError))
        ));
        assert!(matches!(
            prove_preparation(
                &mut prover,
                &mut state,
                prep_id,
                BlockHeight::from_u32(TARGET_HEIGHT),
            ),
            Err(ProveError::Prover(MockProveError))
        ));
        assert_eq!(stamp(&state, transfer_id), None);
        assert_eq!(stamp(&state, prep_id), None);
    }
}
