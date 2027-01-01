//! This module contains generated code for handling light client protobuf structs.

use incrementalmerkletree::frontier::CommitmentTree;
use nonempty::NonEmpty;
use std::{
    array::TryFromSliceError,
    collections::BTreeMap,
    fmt::{self, Display},
    io,
    num::NonZeroU32,
};
use zcash_address::unified::{self, Encoding};

use self::proposal::proposed_input;
// `parse_standard_proposal` matches the input value's variants bare.
use self::proposal::proposed_input::Value::*;
use self::proposal::{PriorStepChange, PriorStepOutput, ReceivedOutput};

use sapling::{self, Node, builder::Padding, note::ExtractedNoteCommitment};
use zcash_note_encryption::EphemeralKeyBytes;
use zcash_primitives::{
    block::{BlockHash, BlockHeader},
    merkle_tree::read_commitment_tree,
    transaction::{
        TxId, TxVersion,
        builder::{ActionBundleForm, ActionOutputs, BundleForms, BundlePadding},
    },
};
use zcash_protocol::{
    PoolType, ShieldedPool, TransparentPool,
    consensus::{self, BlockHeight, NetworkType},
    memo::{self, MemoBytes},
    value::Zatoshis,
};
use zip321::{TransactionRequest, Zip321Error};

use crate::{
    data_api::{
        InputSource,
        chain::ChainState,
        wallet::{ConfirmationsPolicy, TargetHeight, input_selection::LockFilter},
    },
    fees::{ChangeValue, StandardFeeRule, TransactionBalance},
    proposal::{
        Proposal, ProposalError, ShieldedInputs, Step, StepOutput, StepOutputIndex,
        produces_shielded_bundle,
    },
};

#[cfg(feature = "transparent-inputs")]
use transparent::bundle::OutPoint;

#[cfg(feature = "orchard")]
use orchard::tree::MerkleHashOrchard;

#[rustfmt::skip]
#[allow(unknown_lints)]
#[allow(clippy::derive_partial_eq_without_eq)]
#[allow(clippy::doc_overindented_list_items)]
pub mod compact_formats;

#[rustfmt::skip]
#[allow(unknown_lints)]
#[allow(clippy::derive_partial_eq_without_eq)]
#[allow(clippy::doc_overindented_list_items)]
pub mod proposal;

#[rustfmt::skip]
#[allow(unknown_lints)]
#[allow(clippy::derive_partial_eq_without_eq)]
#[allow(clippy::doc_overindented_list_items)]
pub mod service;

impl compact_formats::CompactBlock {
    /// Returns the [`BlockHash`] for this block.
    ///
    /// # Panics
    ///
    /// This function will panic if [`field@Self::header`] is not set and
    /// [`field@Self::hash`] is not exactly 32 bytes.
    pub fn hash(&self) -> BlockHash {
        if let Some(header) = self.header() {
            header.hash()
        } else {
            BlockHash::from_slice(&self.hash)
        }
    }

    /// Returns the [`BlockHash`] for this block's parent.
    ///
    /// # Panics
    ///
    /// This function will panic if [`field@Self::header`] is not set and
    /// [`field@Self::prev_hash`] is not exactly 32 bytes.
    pub fn prev_hash(&self) -> BlockHash {
        if let Some(header) = self.header() {
            header.prev_block
        } else {
            BlockHash::from_slice(&self.prev_hash)
        }
    }

    /// Returns the [`BlockHeight`] value for this block
    ///
    /// # Panics
    ///
    /// This function will panic if [`field@Self::height`] is not representable within a
    /// `u32`.
    pub fn height(&self) -> BlockHeight {
        self.height.try_into().unwrap()
    }

    /// Returns the [`BlockHeader`] for this block if present.
    ///
    /// A convenience method that parses [`field@Self::header`] if present.
    pub fn header(&self) -> Option<BlockHeader> {
        if self.header.is_empty() {
            None
        } else {
            BlockHeader::read(&self.header[..]).ok()
        }
    }
}

impl compact_formats::CompactTx {
    /// Returns the transaction Id
    pub fn txid(&self) -> TxId {
        let mut txid_bytes = [0u8; 32];
        txid_bytes.copy_from_slice(&self.txid);
        TxId::from_bytes(txid_bytes)
    }
}

/// An error indicating that a field of a compact format structure could not be parsed.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum CompactFormatError {
    /// A byte slice had an invalid length for the expected field.
    InvalidLength(TryFromSliceError),
    /// A field value did not represent a valid protocol element.
    InvalidValue,
}

impl Display for CompactFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompactFormatError::InvalidLength(e) => write!(f, "Invalid compact format field: {e}"),
            CompactFormatError::InvalidValue => {
                write!(f, "Compact format field is not a valid protocol element")
            }
        }
    }
}

impl compact_formats::CompactSaplingOutput {
    /// Returns the note commitment for this output.
    ///
    /// A convenience method that parses [`field@Self::cmu`].
    pub fn cmu(&self) -> Result<ExtractedNoteCommitment, CompactFormatError> {
        let mut repr = [0; 32];
        repr.copy_from_slice(&self.cmu[..]);
        Option::from(ExtractedNoteCommitment::from_bytes(&repr))
            .ok_or(CompactFormatError::InvalidValue)
    }

    /// Returns the ephemeral public key for this output.
    ///
    /// A convenience method that parses [`field@Self::ephemeral_key`].
    pub fn ephemeral_key(&self) -> Result<EphemeralKeyBytes, CompactFormatError> {
        self.ephemeral_key[..]
            .try_into()
            .map(EphemeralKeyBytes)
            .map_err(CompactFormatError::InvalidLength)
    }
}

impl<Proof> From<&sapling::bundle::OutputDescription<Proof>>
    for compact_formats::CompactSaplingOutput
{
    fn from(
        out: &sapling::bundle::OutputDescription<Proof>,
    ) -> compact_formats::CompactSaplingOutput {
        compact_formats::CompactSaplingOutput {
            cmu: out.cmu().to_bytes().to_vec(),
            ephemeral_key: out.ephemeral_key().as_ref().to_vec(),
            ciphertext: out.enc_ciphertext()[..sapling::note_encryption::COMPACT_NOTE_SIZE]
                .to_vec(),
        }
    }
}

impl TryFrom<compact_formats::CompactSaplingOutput>
    for sapling::note_encryption::CompactOutputDescription
{
    type Error = CompactFormatError;

    fn try_from(value: compact_formats::CompactSaplingOutput) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&compact_formats::CompactSaplingOutput>
    for sapling::note_encryption::CompactOutputDescription
{
    type Error = CompactFormatError;

    fn try_from(value: &compact_formats::CompactSaplingOutput) -> Result<Self, Self::Error> {
        Ok(sapling::note_encryption::CompactOutputDescription {
            cmu: value.cmu()?,
            ephemeral_key: value.ephemeral_key()?,
            enc_ciphertext: value.ciphertext[..]
                .try_into()
                .map_err(CompactFormatError::InvalidLength)?,
        })
    }
}

impl compact_formats::CompactSaplingSpend {
    /// Returns the nullifier for this spend.
    ///
    /// A convenience method that parses [`field@Self::nf`].
    pub fn nf(&self) -> Result<sapling::Nullifier, CompactFormatError> {
        sapling::Nullifier::from_slice(&self.nf).map_err(CompactFormatError::InvalidLength)
    }
}

#[cfg(feature = "transparent-inputs")]
impl compact_formats::CompactTxIn {
    /// Returns the outpoint of the transparent output that this input spends.
    ///
    /// A convenience method that parses [`field@Self::prevout_txid`] and
    /// [`field@Self::prevout_index`].
    pub fn prevout(&self) -> Result<transparent::bundle::OutPoint, CompactFormatError> {
        Ok(transparent::bundle::OutPoint::new(
            self.prevout_txid[..]
                .try_into()
                .map_err(CompactFormatError::InvalidLength)?,
            self.prevout_index,
        ))
    }
}

#[cfg(feature = "transparent-inputs")]
impl compact_formats::TxOut {
    /// Returns the transparent output that this message describes.
    ///
    /// A convenience method that parses [`field@Self::value`] and [`field@Self::script_pub_key`].
    ///
    /// # Errors
    /// Returns [`CompactFormatError::InvalidValue`] if the value is not a valid amount of
    /// zatoshis.
    pub fn to_txout(&self) -> Result<transparent::bundle::TxOut<Zatoshis>, CompactFormatError> {
        Ok(transparent::bundle::TxOut::new(
            Zatoshis::from_u64(self.value).map_err(|_| CompactFormatError::InvalidValue)?,
            transparent::address::Script(zcash_script::script::Code(self.script_pub_key.clone())),
        ))
    }
}

#[cfg(feature = "orchard")]
impl TryFrom<&compact_formats::CompactOrchardAction> for orchard::note_encryption::CompactAction {
    type Error = CompactFormatError;

    fn try_from(value: &compact_formats::CompactOrchardAction) -> Result<Self, Self::Error> {
        Ok(orchard::note_encryption::CompactAction::from_parts(
            value.nf()?,
            value.cmx()?,
            value.ephemeral_key()?,
            value.ciphertext[..]
                .try_into()
                .map_err(CompactFormatError::InvalidLength)?,
        ))
    }
}

#[cfg(feature = "orchard")]
impl compact_formats::CompactOrchardAction {
    /// Returns the note commitment for the output of this action.
    ///
    /// A convenience method that parses [`field@Self::cmx`].
    pub fn cmx(&self) -> Result<orchard::note::ExtractedNoteCommitment, CompactFormatError> {
        Option::from(orchard::note::ExtractedNoteCommitment::from_bytes(
            &self.cmx[..]
                .try_into()
                .map_err(CompactFormatError::InvalidLength)?,
        ))
        .ok_or(CompactFormatError::InvalidValue)
    }

    /// Returns the nullifier for the spend of this action.
    ///
    /// A convenience method that parses [`field@Self::nullifier`].
    pub fn nf(&self) -> Result<orchard::note::Nullifier, CompactFormatError> {
        let nf_bytes: [u8; 32] = self.nullifier[..]
            .try_into()
            .map_err(CompactFormatError::InvalidLength)?;
        Option::from(orchard::note::Nullifier::from_bytes(&nf_bytes))
            .ok_or(CompactFormatError::InvalidValue)
    }

    /// Returns the ephemeral public key for the output of this action.
    ///
    /// A convenience method that parses [`field@Self::ephemeral_key`].
    pub fn ephemeral_key(&self) -> Result<EphemeralKeyBytes, CompactFormatError> {
        self.ephemeral_key[..]
            .try_into()
            .map(EphemeralKeyBytes)
            .map_err(CompactFormatError::InvalidLength)
    }
}

impl<A: sapling::bundle::Authorization> From<&sapling::bundle::SpendDescription<A>>
    for compact_formats::CompactSaplingSpend
{
    fn from(spend: &sapling::bundle::SpendDescription<A>) -> compact_formats::CompactSaplingSpend {
        compact_formats::CompactSaplingSpend {
            nf: spend.nullifier().to_vec(),
        }
    }
}

#[cfg(feature = "orchard")]
impl<SpendAuth> From<&orchard::Action<SpendAuth>> for compact_formats::CompactOrchardAction {
    fn from(action: &orchard::Action<SpendAuth>) -> compact_formats::CompactOrchardAction {
        compact_formats::CompactOrchardAction {
            nullifier: action.nullifier().to_bytes().to_vec(),
            cmx: action.cmx().to_bytes().to_vec(),
            ephemeral_key: action.encrypted_note().epk_bytes.to_vec(),
            ciphertext: action.encrypted_note().enc_ciphertext.0
                [..orchard::note_encryption::COMPACT_NOTE_SIZE]
                .to_vec(),
        }
    }
}

impl service::LightdInfo {
    /// Returns the network type for the chain this server is following, or `None` if it
    /// is not recognised.
    pub fn chain_name(&self) -> Option<NetworkType> {
        match self.chain_name.as_str() {
            "main" => Some(NetworkType::Main),
            "test" => Some(NetworkType::Test),
            "regtest" => Some(NetworkType::Regtest),
            _ => None,
        }
    }

    /// Returns the Sapling activation height for the chain this server is following.
    ///
    /// # Panics
    ///
    /// This function will panic if [`field@Self::sapling_activation_height`] is not
    /// representable within a `u32`.
    pub fn sapling_activation_height(&self) -> BlockHeight {
        self.sapling_activation_height
            .try_into()
            .expect("lightwalletd should provide in-range heights")
    }

    /// Returns the current consensus branch ID for the chain tip of the chain this server
    /// is following, or `None` if it is not recognised.
    pub fn consensus_branch_id(&self) -> Option<consensus::BranchId> {
        u32::from_str_radix(&self.consensus_branch_id, 16)
            .ok()?
            .try_into()
            .ok()
    }

    /// Returns the chain tip height reported by the full node backing this server.
    ///
    /// If the full node is still syncing, this may not be the network's chain tip; in
    /// this case, [`Self::estimated_height`] will report a larger height.
    ///
    /// # Panics
    ///
    /// This function will panic if [`field@Self::block_height`] is not representable
    /// within a `u32`.
    pub fn block_height(&self) -> BlockHeight {
        self.block_height
            .try_into()
            .expect("lightwalletd should provide in-range heights")
    }

    /// Returns the estimated chain tip height for the chain this server is following.
    ///
    /// If the full node backing this server is fully synced, this is always equal to
    /// [`Self::block_height`].
    ///
    /// # Panics
    ///
    /// This function will panic if [`field@Self::estimated_height`] is not representable
    /// within a `u32`.
    pub fn estimated_height(&self) -> BlockHeight {
        self.estimated_height
            .try_into()
            .expect("lightwalletd should provide in-range heights")
    }

    /// Returns the donation address for this server.
    ///
    /// Returns `None` if:
    /// - no donation address was provided.
    /// - the provided donation address is not a valid [`unified::Address`].
    /// - the provided donation address is for a different chain.
    pub fn donation_address(&self) -> Option<unified::Address> {
        if self.donation_address.is_empty() {
            None
        } else {
            let (network_type, _revision, address) =
                unified::Address::decode(&self.donation_address).ok()?;
            (Some(network_type) == self.chain_name()).then_some(address)
        }
    }
}

impl service::TreeState {
    /// Deserializes and returns the Sapling note commitment tree field of the tree state.
    pub fn sapling_tree(
        &self,
    ) -> io::Result<CommitmentTree<Node, { sapling::NOTE_COMMITMENT_TREE_DEPTH }>> {
        if self.sapling_tree.is_empty() {
            Ok(CommitmentTree::empty())
        } else {
            let sapling_tree_bytes = hex::decode(&self.sapling_tree).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Hex decoding of Sapling tree bytes failed: {e:?}"),
                )
            })?;
            read_commitment_tree::<Node, _, { sapling::NOTE_COMMITMENT_TREE_DEPTH }>(
                &sapling_tree_bytes[..],
            )
        }
    }

    /// Deserializes and returns the Sapling note commitment tree field of the tree state.
    #[cfg(feature = "orchard")]
    pub fn orchard_tree(
        &self,
    ) -> io::Result<CommitmentTree<MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>>
    {
        if self.orchard_tree.is_empty() {
            Ok(CommitmentTree::empty())
        } else {
            let orchard_tree_bytes = hex::decode(&self.orchard_tree).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Hex decoding of Orchard tree bytes failed: {e:?}"),
                )
            })?;
            read_commitment_tree::<
                MerkleHashOrchard,
                _,
                { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
            >(&orchard_tree_bytes[..])
        }
    }

    /// Deserializes and returns the Ironwood note commitment tree field of the tree state.
    ///
    /// The Ironwood tree is Orchard-shaped, but Ironwood is a distinct pool tracked separately
    /// from Orchard. An empty field yields an empty tree, which is the correct treestate at the
    /// Ironwood pool's activation.
    #[cfg(feature = "orchard")]
    pub fn ironwood_tree(
        &self,
    ) -> io::Result<CommitmentTree<MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>>
    {
        if self.ironwood_tree.is_empty() {
            Ok(CommitmentTree::empty())
        } else {
            let ironwood_tree_bytes = hex::decode(&self.ironwood_tree).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Hex decoding of Ironwood tree bytes failed: {e:?}"),
                )
            })?;
            read_commitment_tree::<
                MerkleHashOrchard,
                _,
                { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
            >(&ironwood_tree_bytes[..])
        }
    }

    /// Parses this tree state into a [`ChainState`] for use with [`scan_cached_blocks`].
    ///
    /// [`scan_cached_blocks`]: crate::data_api::chain::scan_cached_blocks
    pub fn to_chain_state(&self) -> io::Result<ChainState> {
        let hash = BlockHash::from_hex(&self.hash).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid block hash: {e}"),
            )
        })?;

        Ok(ChainState::new(
            self.height
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid block height"))?,
            hash,
            self.sapling_tree()?.to_frontier(),
            #[cfg(feature = "orchard")]
            self.orchard_tree()?.to_frontier(),
            #[cfg(feature = "orchard")]
            self.ironwood_tree()?.to_frontier(),
        ))
    }
}

/// Constant for the V2 proposal serialization version, the only version that this crate writes and
/// reads.
pub const PROPOSAL_SER_V2: u32 = 2;

/// Errors that can occur in the process of decoding a [`Proposal`] from its protobuf
/// representation.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ProposalDecodingError<DbError> {
    /// The encoded proposal contained no steps.
    NoSteps,
    /// The ZIP 321 transaction request URI was invalid.
    Zip321(Zip321Error),
    /// A proposed input was null.
    NullInput(usize),
    /// A transaction identifier string did not decode to a valid transaction ID.
    TxIdInvalid(TryFromSliceError),
    /// An invalid value pool identifier was encountered.
    ValuePoolNotSupported(i32),
    /// A failure occurred trying to retrieve an unspent note or UTXO from the wallet database.
    InputRetrieval(DbError),
    /// The unspent note or UTXO corresponding to a proposal input was not found in the wallet
    /// database.
    InputNotFound(TxId, PoolType, u32),
    /// The transaction balance, or a component thereof, failed to decode correctly.
    BalanceInvalid,
    /// Failed to decode a ZIP-302-compliant memo from the provided memo bytes.
    MemoInvalid(memo::Error),
    /// The serialization version returned by the protobuf was not recognized.
    VersionInvalid(u32),
    /// The fee rule specified by the proposal is not supported by the wallet.
    FeeRuleNotSupported(proposal::FeeRule),
    /// The proposal violated balance or structural constraints.
    ProposalInvalid(ProposalError),
    /// An inputs field for the given protocol was present, but contained no input note references.
    EmptyShieldedInputs(ShieldedPool),
    /// A memo field was provided for a transparent output.
    TransparentMemo,
    /// Change outputs to the specified pool are not supported.
    InvalidChangeRecipient(PoolType),
    /// Ephemeral outputs to the specified pool are not supported.
    InvalidEphemeralRecipient(PoolType),
    /// The encoded confirmations policy was not valid (for example, a zero confirmation count or
    /// trusted confirmations exceeding untrusted).
    ConfirmationsPolicyInvalid,
    /// A payment was directed to the Orchard pool while Ironwood is active at the proposal's target
    /// height. Once Ironwood is active, Orchard-receiver payments target the Ironwood pool and only
    /// change may return to Orchard, so such a payment cannot appear in a well-formed proposal.
    OrchardPaymentProhibited,
    /// A proposal step produces a shielded bundle (it spends shielded notes, pays to a shielded
    /// pool, or returns shielded change) but its encoded anchor height is the zero sentinel. Every
    /// shielded-tree lookup the step performs — including the dummy spends that pad an output-only
    /// bundle — must be bound to a real anchor, so this combination cannot appear in a well-formed
    /// proposal.
    MissingShieldedAnchor,
    /// The proposal specified an explicit transaction version header that the wallet does not
    /// recognize.
    ProposedVersionInvalid(u32),
}

impl<E> From<Zip321Error> for ProposalDecodingError<E> {
    fn from(value: Zip321Error) -> Self {
        Self::Zip321(value)
    }
}

impl<E: Display> Display for ProposalDecodingError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProposalDecodingError::NoSteps => write!(f, "The proposal had no steps."),
            ProposalDecodingError::Zip321(err) => write!(f, "Transaction request invalid: {err}"),
            ProposalDecodingError::NullInput(i) => {
                write!(f, "Proposed input was null at index {i}")
            }
            ProposalDecodingError::TxIdInvalid(err) => {
                write!(f, "Invalid transaction id: {err:?}")
            }
            ProposalDecodingError::ValuePoolNotSupported(id) => {
                write!(f, "Invalid value pool identifier: {id:?}")
            }
            ProposalDecodingError::InputRetrieval(err) => {
                write!(f, "An error occurred retrieving a transaction input: {err}")
            }
            ProposalDecodingError::InputNotFound(txid, pool, idx) => {
                write!(f, "No {pool} input found for txid {txid}, index {idx}")
            }
            ProposalDecodingError::BalanceInvalid => {
                write!(f, "An error occurred decoding the proposal balance.")
            }
            ProposalDecodingError::MemoInvalid(err) => {
                write!(f, "An error occurred decoding a proposed memo: {err}")
            }
            ProposalDecodingError::VersionInvalid(v) => {
                write!(f, "Unrecognized proposal version {v}")
            }
            ProposalDecodingError::FeeRuleNotSupported(r) => {
                write!(
                    f,
                    "Fee calculation using the {r:?} fee rule is not supported."
                )
            }
            ProposalDecodingError::ProposalInvalid(err) => write!(f, "{err}"),
            ProposalDecodingError::EmptyShieldedInputs(protocol) => write!(
                f,
                "An inputs field was present for {protocol:?}, but contained no note references."
            ),
            ProposalDecodingError::TransparentMemo => {
                write!(f, "Transparent outputs cannot have memos.")
            }
            ProposalDecodingError::InvalidChangeRecipient(pool_type) => write!(
                f,
                "Change outputs to the {pool_type} pool are not supported."
            ),
            ProposalDecodingError::InvalidEphemeralRecipient(pool_type) => write!(
                f,
                "Ephemeral outputs to the {pool_type} pool are not supported."
            ),
            ProposalDecodingError::ConfirmationsPolicyInvalid => {
                write!(f, "The encoded confirmations policy was not valid.")
            }
            ProposalDecodingError::OrchardPaymentProhibited => write!(
                f,
                "A payment may not be directed to the Orchard pool once Ironwood is active."
            ),
            ProposalDecodingError::MissingShieldedAnchor => write!(
                f,
                "A proposal step that produces a shielded bundle must specify an anchor height."
            ),
            ProposalDecodingError::ProposedVersionInvalid(header) => write!(
                f,
                "The proposal specified an unrecognized transaction version header {header:#x}."
            ),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for ProposalDecodingError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ProposalDecodingError::Zip321(e) => Some(e),
            ProposalDecodingError::InputRetrieval(e) => Some(e),
            ProposalDecodingError::MemoInvalid(e) => Some(e),
            _ => None,
        }
    }
}

fn pool_type<T>(pool_id: i32) -> Result<PoolType, ProposalDecodingError<T>> {
    match proposal::ValuePool::try_from(pool_id) {
        Ok(proposal::ValuePool::Transparent) => Ok(PoolType::LEGACY_TRANSPARENT),
        Ok(proposal::ValuePool::Zip273PqTransparent) => Ok(PoolType::ZIP273_TRANSPARENT),
        Ok(proposal::ValuePool::Sapling) => Ok(PoolType::SAPLING),
        Ok(proposal::ValuePool::Orchard) => Ok(PoolType::ORCHARD),
        Ok(proposal::ValuePool::Ironwood) => Ok(PoolType::IRONWOOD),
        _ => Err(ProposalDecodingError::ValuePoolNotSupported(pool_id)),
    }
}

impl proposal::ReceivedOutput {
    pub fn parse_txid(&self) -> Result<TxId, TryFromSliceError> {
        Ok(TxId::from_bytes(self.txid[..].try_into()?))
    }

    pub fn pool_type<T>(&self) -> Result<PoolType, ProposalDecodingError<T>> {
        pool_type(self.value_pool)
    }
}

impl proposal::ChangeValue {
    pub fn pool_type<T>(&self) -> Result<PoolType, ProposalDecodingError<T>> {
        pool_type(self.value_pool)
    }
}

impl From<PoolType> for proposal::ValuePool {
    fn from(value: PoolType) -> Self {
        match value {
            PoolType::Transparent(TransparentPool::Legacy) => proposal::ValuePool::Transparent,
            PoolType::Transparent(TransparentPool::Zip273) => {
                proposal::ValuePool::Zip273PqTransparent
            }
            PoolType::Shielded(p) => p.into(),
        }
    }
}

impl From<ShieldedPool> for proposal::ValuePool {
    fn from(value: ShieldedPool) -> Self {
        match value {
            ShieldedPool::Sapling => proposal::ValuePool::Sapling,
            ShieldedPool::Orchard => proposal::ValuePool::Orchard,
            ShieldedPool::Ironwood => proposal::ValuePool::Ironwood,
        }
    }
}

/// Returns the protobuf representation of the forms of the shielded bundles of a transaction.
fn encode_bundle_forms(forms: &BundleForms) -> proposal::BundleForms {
    let encode_action_form = |form: ActionBundleForm| {
        let BundlePadding {
            bundle_required,
            pad_to_minimum,
        } = form.padding();
        proposal::ActionBundleForm {
            bundle_required,
            pad_to_minimum: pad_to_minimum.map(u32::from),
            outputs_enabled: match form.outputs() {
                ActionOutputs::Enabled => true,
                ActionOutputs::Disabled => false,
            },
        }
    };
    proposal::BundleForms {
        sapling: Some(proposal::SaplingBundleForm {
            min_spends: forms.sapling().min_spends().into(),
            min_outputs: forms.sapling().min_outputs().into(),
        }),
        orchard: Some(encode_action_form(forms.orchard())),
        ironwood: Some(encode_action_form(forms.ironwood())),
    }
}

/// Returns the forms of the shielded bundles of a transaction from their protobuf representation, or
/// `None` if the form of a bundle is absent, or if a minimum exceeds [`u8::MAX`].
fn decode_bundle_forms(forms: &proposal::BundleForms) -> Option<BundleForms> {
    let decode_action_form = |form: &proposal::ActionBundleForm| {
        let pad_to_minimum = form.pad_to_minimum.map(u8::try_from).transpose().ok()?;
        let padding = BundlePadding {
            bundle_required: form.bundle_required,
            pad_to_minimum,
        };
        let outputs = if form.outputs_enabled {
            ActionOutputs::Enabled
        } else {
            ActionOutputs::Disabled
        };
        Some(ActionBundleForm::new(padding, outputs))
    };
    let sapling = forms.sapling.as_ref()?;
    let min_spends = u8::try_from(sapling.min_spends).ok()?;
    let min_outputs = u8::try_from(sapling.min_outputs).ok()?;
    let orchard = forms.orchard.as_ref().and_then(decode_action_form)?;
    let ironwood = forms.ironwood.as_ref().and_then(decode_action_form)?;
    Some(BundleForms::new(
        Padding::new(min_spends, min_outputs),
        orchard,
        ironwood,
    ))
}

impl proposal::Proposal {
    /// Serializes a [`Proposal`] based upon a supported [`StandardFeeRule`] to its protobuf
    /// representation.
    pub fn from_standard_proposal<NoteRef>(value: &Proposal<StandardFeeRule, NoteRef>) -> Self {
        let steps = value
            .steps()
            .iter()
            .map(|step| {
                let transaction_request = step.transaction_request().to_uri();

                // A decoded legacy step that defers its anchor encodes as the zero sentinel.
                let anchor_height = step.anchor_height().map_or(0, u32::from);

                let inputs = step
                    .transparent_inputs()
                    .iter()
                    .map(|utxo| {
                        let pool = PoolType::Transparent(utxo.coin().pool());
                        let value_pool = i32::from(proposal::ValuePool::from(pool));
                        proposal::ProposedInput {
                            value: Some(proposed_input::Value::ReceivedOutput(ReceivedOutput {
                                txid: utxo.outpoint().hash().to_vec(),
                                value_pool,
                                index: utxo.outpoint().n(),
                                value: utxo.value().into(),
                            })),
                        }
                    })
                    .chain(step.shielded_inputs().iter().flat_map(|s_in| {
                        s_in.notes().iter().map(|rec_note| proposal::ProposedInput {
                            value: Some(proposed_input::Value::ReceivedOutput(ReceivedOutput {
                                txid: rec_note.txid().as_ref().to_vec(),
                                value_pool: proposal::ValuePool::from(rec_note.note().pool())
                                    .into(),
                                index: rec_note.output_index().into(),
                                value: rec_note.note().value().into(),
                            })),
                        })
                    }))
                    .chain(step.prior_step_inputs().iter().map(|p_in| {
                        match p_in.output_index() {
                            StepOutputIndex::Payment(i) => proposal::ProposedInput {
                                value: Some(proposed_input::Value::PriorStepOutput(
                                    PriorStepOutput {
                                        step_index: p_in
                                            .step_index()
                                            .try_into()
                                            .expect("Step index fits into a u32"),
                                        payment_index: i
                                            .try_into()
                                            .expect("Payment index fits into a u32"),
                                    },
                                )),
                            },
                            StepOutputIndex::Change(i) => proposal::ProposedInput {
                                value: Some(proposed_input::Value::PriorStepChange(
                                    PriorStepChange {
                                        step_index: p_in
                                            .step_index()
                                            .try_into()
                                            .expect("Step index fits into a u32"),
                                        change_index: i
                                            .try_into()
                                            .expect("Payment index fits into a u32"),
                                    },
                                )),
                            },
                        }
                    }))
                    .collect();

                let payment_output_pools = step
                    .payment_pools()
                    .iter()
                    .map(|(idx, pool_type)| proposal::PaymentOutputPool {
                        payment_index: u32::try_from(*idx).expect("Payment index fits into a u32"),
                        value_pool: proposal::ValuePool::from(*pool_type).into(),
                    })
                    .collect();

                let balance = Some(proposal::TransactionBalance {
                    proposed_change: step
                        .balance()
                        .proposed_change()
                        .iter()
                        .map(|change| proposal::ChangeValue {
                            value: change.value().into(),
                            value_pool: proposal::ValuePool::from(change.output_pool()).into(),
                            memo: change.memo().map(|memo_bytes| proposal::MemoBytes {
                                value: memo_bytes.as_slice().to_vec(),
                            }),
                            is_ephemeral: change.is_ephemeral(),
                        })
                        .collect(),
                    fee_required: step.balance().fee_required().into(),
                    bundle_forms: Some(encode_bundle_forms(&step.bundle_forms())),
                });

                proposal::ProposalStep {
                    transaction_request,
                    payment_output_pools,
                    anchor_height,
                    inputs,
                    balance,
                    is_shielding: step.is_shielding(),
                }
            })
            .collect();

        let confirmations_policy = value.confirmations_policy();
        proposal::Proposal {
            proto_version: PROPOSAL_SER_V2,
            fee_rule: match value.fee_rule() {
                StandardFeeRule::Zip317 => proposal::FeeRule::Zip317,
            }
            .into(),
            min_target_height: value.min_target_height().into(),
            steps,
            confirmations_policy: Some(proposal::ConfirmationsPolicy {
                trusted: confirmations_policy.trusted().into(),
                untrusted: confirmations_policy.untrusted().into(),
                #[cfg(feature = "transparent-inputs")]
                allow_zero_conf_shielding: confirmations_policy.allow_zero_conf_shielding(),
                #[cfg(not(feature = "transparent-inputs"))]
                allow_zero_conf_shielding: true,
            }),
            proposed_version: value.proposed_version().map(|v| v.header()),
        }
    }

    /// Attempts to parse a [`Proposal`] based upon a supported [`StandardFeeRule`] from its
    /// protobuf representation.
    pub fn try_into_standard_proposal<ParamsT, DbT, DbError>(
        &self,
        params: &ParamsT,
        wallet_db: &DbT,
    ) -> Result<Proposal<StandardFeeRule, DbT::NoteRef>, ProposalDecodingError<DbError>>
    where
        ParamsT: consensus::Parameters,
        DbT: InputSource<Error = DbError>,
    {
        match self.proto_version {
            PROPOSAL_SER_V2 => {
                let fee_rule = match self.fee_rule() {
                    proposal::FeeRule::Zip317 => StandardFeeRule::Zip317,
                    other => {
                        return Err(ProposalDecodingError::FeeRuleNotSupported(other));
                    }
                };

                let target_height = TargetHeight::from(self.min_target_height);

                // A proposal created with `lock_for_blocks` locks its own inputs, so
                // input retrieval during decoding must not filter locked outputs;
                // otherwise a locked proposal would fail to round-trip through its
                // serialized form. Double-spend protection is enforced when the
                // proposal's transactions are created, not here.
                let lock_filter = LockFilter::Unfiltered;

                // Steps are checked against the Orchard turnstile when Ironwood is
                // active at the height for which the proposal was constructed.
                #[cfg(feature = "orchard")]
                let ironwood_active = params.is_nu_active(
                    consensus::NetworkUpgrade::Nu6_3,
                    BlockHeight::from(target_height),
                );
                #[cfg(not(feature = "orchard"))]
                let _ = params;

                let mut steps = Vec::with_capacity(self.steps.len());
                for step in &self.steps {
                    let transaction_request =
                        TransactionRequest::from_uri(&step.transaction_request)?;

                    let payment_pools = step
                        .payment_output_pools
                        .iter()
                        .map(|pop| {
                            Ok((
                                usize::try_from(pop.payment_index)
                                    .expect("Payment index fits into a usize"),
                                pool_type(pop.value_pool)?,
                            ))
                        })
                        .collect::<Result<BTreeMap<usize, PoolType>, ProposalDecodingError<DbError>>>()?;

                    // With Ironwood active, no payment may be directed to the Orchard pool: an
                    // Orchard-receiver payment targets the Ironwood pool, and only change may
                    // return to Orchard. Reject such a payment from untrusted or legacy input here,
                    // rather than letting it reach the `debug_assert!` in `Step::from_parts`.
                    #[cfg(feature = "orchard")]
                    if ironwood_active
                        && payment_pools
                            .values()
                            .any(|pool| *pool == PoolType::ORCHARD)
                    {
                        return Err(ProposalDecodingError::OrchardPaymentProhibited);
                    }

                    #[allow(unused_mut)]
                    let mut transparent_inputs = vec![];
                    let mut received_notes = vec![];
                    let mut prior_step_inputs = vec![];
                    for (i, input) in step.inputs.iter().enumerate() {
                        match input
                            .value
                            .as_ref()
                            .ok_or(ProposalDecodingError::NullInput(i))?
                        {
                            ReceivedOutput(out) => {
                                let txid = out
                                    .parse_txid()
                                    .map_err(ProposalDecodingError::TxIdInvalid)?;

                                match out.pool_type()? {
                                    PoolType::Transparent(_pool) => {
                                        #[cfg(not(feature = "transparent-inputs"))]
                                        return Err(ProposalDecodingError::ValuePoolNotSupported(
                                            out.value_pool,
                                        ));

                                        // The wallet's coin at the outpoint must hold value of
                                        // the pool that the proposal names.
                                        #[cfg(feature = "transparent-inputs")]
                                        {
                                            let outpoint = OutPoint::new(txid.into(), out.index);
                                            transparent_inputs.push(
                                                wallet_db
                                                    .get_unspent_transparent_output(
                                                        &outpoint,
                                                        target_height,
                                                    )
                                                    .map_err(ProposalDecodingError::InputRetrieval)?
                                                    .filter(|output| output.coin().pool() == _pool)
                                                    .ok_or({
                                                        ProposalDecodingError::InputNotFound(
                                                            txid,
                                                            PoolType::Transparent(_pool),
                                                            out.index,
                                                        )
                                                    })?
                                                    .redact_account_data(),
                                            );
                                        }
                                    }
                                    PoolType::Shielded(protocol) => received_notes.push(
                                        wallet_db
                                            .get_spendable_note(
                                                &txid,
                                                protocol,
                                                out.index,
                                                target_height,
                                                lock_filter,
                                            )
                                            .map_err(ProposalDecodingError::InputRetrieval)
                                            .and_then(|opt| {
                                                opt.ok_or({
                                                    ProposalDecodingError::InputNotFound(
                                                        txid,
                                                        PoolType::Shielded(protocol),
                                                        out.index,
                                                    )
                                                })
                                            })?,
                                    ),
                                }
                            }
                            PriorStepOutput(s_ref) => {
                                prior_step_inputs.push(StepOutput::new(
                                    s_ref
                                        .step_index
                                        .try_into()
                                        .expect("Step index fits into a usize"),
                                    StepOutputIndex::Payment(
                                        s_ref
                                            .payment_index
                                            .try_into()
                                            .expect("Payment index fits into a usize"),
                                    ),
                                ));
                            }
                            PriorStepChange(s_ref) => {
                                prior_step_inputs.push(StepOutput::new(
                                    s_ref
                                        .step_index
                                        .try_into()
                                        .expect("Step index fits into a usize"),
                                    StepOutputIndex::Change(
                                        s_ref
                                            .change_index
                                            .try_into()
                                            .expect("Payment index fits into a usize"),
                                    ),
                                ));
                            }
                        }
                    }

                    let shielded_inputs =
                        NonEmpty::from_vec(received_notes).map(ShieldedInputs::from_parts);

                    let proto_balance = step
                        .balance
                        .as_ref()
                        .ok_or(ProposalDecodingError::BalanceInvalid)?;
                    let bundle_forms = proto_balance
                        .bundle_forms
                        .as_ref()
                        .and_then(decode_bundle_forms)
                        .ok_or(ProposalDecodingError::BalanceInvalid)?;
                    let balance = TransactionBalance::new(
                        proto_balance
                            .proposed_change
                            .iter()
                            .map(|cv| -> Result<ChangeValue, ProposalDecodingError<_>> {
                                let value = Zatoshis::from_u64(cv.value)
                                    .map_err(|_| ProposalDecodingError::BalanceInvalid)?;
                                let memo = cv
                                    .memo
                                    .as_ref()
                                    .map(|bytes| {
                                        MemoBytes::from_bytes(&bytes.value)
                                            .map_err(ProposalDecodingError::MemoInvalid)
                                    })
                                    .transpose()?;
                                match (cv.pool_type()?, cv.is_ephemeral) {
                                    (PoolType::Shielded(ShieldedPool::Sapling), false) => {
                                        Ok(ChangeValue::sapling(value, memo))
                                    }
                                    #[cfg(feature = "orchard")]
                                    (PoolType::Shielded(ShieldedPool::Orchard), false) => {
                                        Ok(ChangeValue::orchard(value, memo))
                                    }
                                    #[cfg(feature = "orchard")]
                                    (PoolType::Shielded(ShieldedPool::Ironwood), false) => Ok(
                                        ChangeValue::shielded(ShieldedPool::Ironwood, value, memo),
                                    ),
                                    (
                                        PoolType::Transparent(
                                            TransparentPool::Legacy | TransparentPool::Zip273,
                                        ),
                                        _,
                                    ) if memo.is_some() => {
                                        Err(ProposalDecodingError::TransparentMemo)
                                    }
                                    #[cfg(feature = "transparent-inputs")]
                                    (PoolType::Transparent(TransparentPool::Legacy), true) => {
                                        Ok(ChangeValue::ephemeral_transparent(value))
                                    }
                                    #[cfg(feature = "transparent-inputs")]
                                    (PoolType::Transparent(TransparentPool::Legacy), false) => {
                                        Ok(ChangeValue::legacy_transparent(value))
                                    }
                                    #[cfg(feature = "transparent-inputs")]
                                    (PoolType::Transparent(TransparentPool::Zip273), false) => {
                                        Ok(ChangeValue::zip273_pq_transparent(value))
                                    }
                                    // When all pool features are enabled, the explicit arms above
                                    // are exhaustive over the non-ephemeral cases; this fallback
                                    // remains reachable when some pool features are disabled.
                                    #[allow(unreachable_patterns)]
                                    (pool, false) => {
                                        Err(ProposalDecodingError::InvalidChangeRecipient(pool))
                                    }
                                    (pool, true) => {
                                        Err(ProposalDecodingError::InvalidEphemeralRecipient(pool))
                                    }
                                }
                            })
                            .collect::<Result<Vec<_>, _>>()?,
                        Zatoshis::from_u64(proto_balance.fee_required)
                            .map_err(|_| ProposalDecodingError::BalanceInvalid)?,
                        bundle_forms,
                    )
                    .map_err(|_| ProposalDecodingError::BalanceInvalid)?;

                    // The `anchorHeight` field's zero value is the wire sentinel for a step that
                    // carries no anchor. Only a purely transparent step may lack one: any step that
                    // produces a shielded bundle binds every shielded-tree lookup — including the
                    // dummy spends that pad an output-only bundle — to a real anchor. Reject the
                    // invalid combination here at the parse boundary rather than letting it reach
                    // `Step::from_parts`.
                    let anchor_height = match step.anchor_height {
                        0 if produces_shielded_bundle(
                            shielded_inputs.is_some(),
                            &payment_pools,
                            &balance,
                        ) =>
                        {
                            return Err(ProposalDecodingError::MissingShieldedAnchor);
                        }
                        0 => None,
                        h => Some(BlockHeight::from_u32(h)),
                    };

                    let step = Step::from_parts(
                        &steps,
                        transaction_request,
                        payment_pools,
                        transparent_inputs,
                        shielded_inputs,
                        anchor_height,
                        prior_step_inputs,
                        balance,
                        step.is_shielding,
                        #[cfg(feature = "orchard")]
                        ironwood_active,
                    )
                    .map_err(ProposalDecodingError::ProposalInvalid)?;

                    steps.push(step);
                }

                // Reconstruct the confirmations policy the proposal was built under. Proposals
                // serialized before this field existed omit it and are interpreted using the
                // default policy.
                let confirmations_policy = match &self.confirmations_policy {
                    Some(cp) => ConfirmationsPolicy::new(
                        NonZeroU32::new(cp.trusted)
                            .ok_or(ProposalDecodingError::ConfirmationsPolicyInvalid)?,
                        NonZeroU32::new(cp.untrusted)
                            .ok_or(ProposalDecodingError::ConfirmationsPolicyInvalid)?,
                        #[cfg(feature = "transparent-inputs")]
                        cp.allow_zero_conf_shielding,
                    )
                    .map_err(|_| ProposalDecodingError::ConfirmationsPolicyInvalid)?,
                    None => ConfirmationsPolicy::default(),
                };

                // Recover the explicitly-requested transaction version, if any. Proposals
                // serialized before this field existed, or built without a version request, omit
                // it and fall back to the version implied by the target height.
                let proposed_version = self
                    .proposed_version
                    .map(|header| {
                        [TxVersion::V5, TxVersion::V6, TxVersion::V7]
                            .into_iter()
                            .find(|version| version.header() == header)
                            .ok_or(ProposalDecodingError::ProposedVersionInvalid(header))
                    })
                    .transpose()?;

                Proposal::multi_step(
                    fee_rule,
                    target_height,
                    confirmations_policy,
                    NonEmpty::from_vec(steps).ok_or(ProposalDecodingError::NoSteps)?,
                )
                .map(|proposal| proposal.with_proposed_version(proposed_version))
                .map_err(ProposalDecodingError::ProposalInvalid)
            }
            other => Err(ProposalDecodingError::VersionInvalid(other)),
        }
    }
}

#[cfg(feature = "lightwalletd-tonic-transport")]
impl service::compact_tx_streamer_client::CompactTxStreamerClient<tonic::transport::Channel> {
    /// Attempt to create a new client by connecting to a given endpoint.
    pub async fn connect<D>(dst: D) -> Result<Self, tonic::transport::Error>
    where
        D: TryInto<tonic::transport::Endpoint>,
        D::Error: Into<tonic::codegen::StdError>,
    {
        let conn = tonic::transport::Endpoint::new(dst)?.connect().await?;
        Ok(Self::new(conn))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use assert_matches::assert_matches;
    use proptest::prelude::*;
    use prost::Message as _;
    use zcash_primitives::{
        block::BlockHash,
        transaction::builder::{BundleForms, testing::arb_bundle_forms},
    };
    use zcash_protocol::{
        consensus::{Network, NetworkUpgrade},
        value::Zatoshis,
    };
    use zip321::TransactionRequest;

    use super::{
        PROPOSAL_SER_V2, ProposalDecodingError,
        proposal::{self, ActionBundleForm, SaplingBundleForm},
        service,
    };
    use crate::{
        data_api::{
            testing::MockWalletDb,
            wallet::{ConfirmationsPolicy, TargetHeight},
        },
        fees::{
            StandardFeeRule, TransactionBalance,
            tests::{LOCAL_ACTIVATION, network_through},
        },
        proposal::Proposal,
    };

    /// The least number that exceeds the range of the minimums of a form.
    const ABOVE_RANGE: u32 = u8::MAX as u32 + 1;

    /// Returns the encoding of a proposal without inputs and outputs, whose bundles have the given
    /// forms.
    fn encoded_proposal(bundle_forms: BundleForms) -> proposal::Proposal {
        let balance = TransactionBalance::new(vec![], Zatoshis::ZERO, bundle_forms).unwrap();
        let proposal = Proposal::<_, u32>::single_step(
            TransactionRequest::empty(),
            BTreeMap::new(),
            vec![],
            None,
            LOCAL_ACTIVATION,
            balance,
            StandardFeeRule::Zip317,
            TargetHeight::from(LOCAL_ACTIVATION),
            ConfirmationsPolicy::MIN,
            false,
            #[cfg(feature = "orchard")]
            true,
        )
        .unwrap();
        proposal::Proposal::from_standard_proposal(&proposal)
    }

    /// Returns the encoded balance of the only step of a proposal.
    fn balance_mut(encoded: &mut proposal::Proposal) -> &mut proposal::TransactionBalance {
        encoded.steps[0].balance.as_mut().unwrap()
    }

    /// Encodes a proposal, and decodes it from its bytes.
    fn decode(
        encoded: &proposal::Proposal,
    ) -> Result<Proposal<StandardFeeRule, u32>, ProposalDecodingError<()>> {
        decode_bytes(&encoded.encode_to_vec())
    }

    /// Decodes a proposal from its bytes.
    fn decode_bytes(
        bytes: &[u8],
    ) -> Result<Proposal<StandardFeeRule, u32>, ProposalDecodingError<()>> {
        let wallet = MockWalletDb::new(Network::TestNetwork);
        proposal::Proposal::decode(bytes)
            .expect("the bytes are those of a proposal")
            .try_into_standard_proposal(&network_through(NetworkUpgrade::Nu6_3), &wallet)
    }

    /// A proposal in version 1 of the serialization format, without the optional fields.
    #[derive(Clone, PartialEq, prost::Message)]
    struct VersionOneProposal {
        #[prost(uint32, tag = "1")]
        proto_version: u32,
        #[prost(enumeration = "proposal::FeeRule", tag = "2")]
        fee_rule: i32,
        #[prost(uint32, tag = "3")]
        min_target_height: u32,
        #[prost(message, repeated, tag = "4")]
        steps: Vec<VersionOneStep>,
    }

    /// A step of a [`VersionOneProposal`] without inputs and payments.
    #[derive(Clone, PartialEq, prost::Message)]
    struct VersionOneStep {
        #[prost(string, tag = "1")]
        transaction_request: String,
        #[prost(uint32, tag = "3")]
        anchor_height: u32,
        #[prost(message, optional, tag = "5")]
        balance: Option<VersionOneBalance>,
    }

    /// The balance of a [`VersionOneStep`] without change. Version 2 reserves field 3.
    #[derive(Clone, PartialEq, prost::Message)]
    struct VersionOneBalance {
        #[prost(uint64, tag = "2")]
        fee_required: u64,
        #[prost(message, optional, tag = "3")]
        dummy_outputs: Option<VersionOneDummyOutputs>,
    }

    /// The number of dummy outputs in each shielded bundle, which a [`VersionOneBalance`] states.
    #[derive(Clone, PartialEq, prost::Message)]
    struct VersionOneDummyOutputs {
        #[prost(uint32, tag = "1")]
        sapling: u32,
        #[prost(uint32, tag = "2")]
        orchard: u32,
        #[prost(uint32, tag = "3")]
        ironwood: u32,
    }

    proptest! {
        #[test]
        fn a_version_1_proposal_with_dummy_outputs_is_refused_for_its_version(
            fee_required in any::<u64>(),
            [sapling, orchard, ironwood] in any::<[u32; 3]>(),
        ) {
            const VERSION_1: u32 = 1;
            let dummy_outputs = VersionOneDummyOutputs { sapling, orchard, ironwood };
            let balance = VersionOneBalance {
                fee_required,
                dummy_outputs: Some(dummy_outputs),
            };
            let step = VersionOneStep {
                transaction_request: TransactionRequest::empty().to_uri(),
                anchor_height: u32::from(LOCAL_ACTIVATION),
                balance: Some(balance),
            };
            let encoded = VersionOneProposal {
                proto_version: VERSION_1,
                fee_rule: proposal::FeeRule::Zip317.into(),
                min_target_height: u32::from(LOCAL_ACTIVATION),
                steps: vec![step],
            };
            let bytes = encoded.encode_to_vec();

            let result = decode_bytes(&bytes);

            prop_assert!(
                matches!(result, Err(ProposalDecodingError::VersionInvalid(VERSION_1)))
            );
        }

        #[test]
        fn bundle_forms_survive_the_encoding_of_a_proposal(
            exp_forms in arb_bundle_forms(u8::MAX),
        ) {
            let encoded = encoded_proposal(exp_forms);

            let decoded = decode(&encoded).unwrap();

            prop_assert_eq!(encoded.proto_version, PROPOSAL_SER_V2);
            prop_assert_eq!(decoded.steps().first().bundle_forms(), exp_forms);
        }

        #[test]
        fn a_proposal_of_another_version_is_refused(
            version in prop_oneof![Just(1), any::<u32>()]
                .prop_filter("the version is another one", |v| *v != PROPOSAL_SER_V2),
        ) {
            let encoded = proposal::Proposal {
                proto_version: version,
                ..encoded_proposal(BundleForms::DEFAULT)
            };

            let result = decode(&encoded);

            prop_assert!(
                matches!(result, Err(ProposalDecodingError::VersionInvalid(v)) if v == version)
            );
        }

        #[test]
        fn a_form_with_a_minimum_above_255_is_refused(
            forms in arb_bundle_forms(u8::MAX),
            above_range in prop_oneof![Just(ABOVE_RANGE), ABOVE_RANGE..],
            field in 0..4,
        ) {
            let mut encoded = encoded_proposal(forms);
            let encoded_forms = balance_mut(&mut encoded).bundle_forms.as_mut().unwrap();
            let sapling = encoded_forms.sapling.unwrap();
            let action_form = |form: Option<ActionBundleForm>| {
                form.map(|form| ActionBundleForm {
                    pad_to_minimum: Some(above_range),
                    ..form
                })
            };
            match field {
                0 => {
                    let form = SaplingBundleForm { min_spends: above_range, ..sapling };
                    encoded_forms.sapling = Some(form);
                }
                1 => {
                    let form = SaplingBundleForm { min_outputs: above_range, ..sapling };
                    encoded_forms.sapling = Some(form);
                }
                2 => encoded_forms.orchard = action_form(encoded_forms.orchard),
                _ => encoded_forms.ironwood = action_form(encoded_forms.ironwood),
            }

            let result = decode(&encoded);

            prop_assert!(matches!(result, Err(ProposalDecodingError::BalanceInvalid)));
        }
    }

    #[test]
    fn a_balance_without_the_form_of_every_bundle_is_refused() {
        let encoded = encoded_proposal(BundleForms::DEFAULT);
        let all_forms = encoded.steps[0]
            .balance
            .as_ref()
            .unwrap()
            .bundle_forms
            .unwrap();
        for bundle_forms in [
            None,
            Some(proposal::BundleForms {
                sapling: None,
                ..all_forms
            }),
            Some(proposal::BundleForms {
                orchard: None,
                ..all_forms
            }),
            Some(proposal::BundleForms {
                ironwood: None,
                ..all_forms
            }),
        ] {
            let mut incomplete = encoded.clone();
            balance_mut(&mut incomplete).bundle_forms = bundle_forms;

            assert_matches!(
                decode(&incomplete),
                Err(ProposalDecodingError::BalanceInvalid),
                "{bundle_forms:?}"
            );
        }
    }

    /// An arbitrary block height for the tree states under test.
    const TREE_STATE_HEIGHT: u64 = 415_000;

    #[test]
    fn to_chain_state_parses_block_hash() {
        /// A block hash whose bytes in internal (little-endian) order are `0x00, 0x01, ..., 0x1f`.
        const ASCENDING_BLOCK_HASH: BlockHash = BlockHash([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ]);

        /// [`ASCENDING_BLOCK_HASH`] in the byte-reversed hex form served by lightwalletd.
        const ASCENDING_BLOCK_HASH_HEX: &str =
            "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";

        let tree_state = service::TreeState {
            height: TREE_STATE_HEIGHT,
            hash: ASCENDING_BLOCK_HASH_HEX.into(),
            ..Default::default()
        };
        let chain_state = tree_state.to_chain_state().unwrap();
        assert_eq!(chain_state.block_hash(), ASCENDING_BLOCK_HASH);
    }

    #[test]
    fn to_chain_state_rejects_malformed_block_hash() {
        let one_byte_short = "00".repeat(31);
        let not_hex = "zz".repeat(32);
        for hash in ["", "00", one_byte_short.as_str(), not_hex.as_str()] {
            let tree_state = service::TreeState {
                height: TREE_STATE_HEIGHT,
                hash: hash.into(),
                ..Default::default()
            };
            assert!(tree_state.to_chain_state().is_err(), "accepted {hash:?}");
        }
    }
}
