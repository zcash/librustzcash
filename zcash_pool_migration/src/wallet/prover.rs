//! The provers of a transfer's source bundle, one for each source pool.

use alloc::{format, string::String, vec::Vec};
use core::fmt;

use ::orchard::{
    Anchor as OrchardAnchor, circuit::OrchardCircuitVersion, tree::MerklePath as OrchardMerklePath,
};
use ::pczt::roles::{prover::Prover, updater::Updater};
use incrementalmerkletree::{Hashable, MerklePath, Position};
use rand_core::{CryptoRng, Rng};
use sapling::{
    Anchor as SaplingAnchor,
    prover::{OutputProver, SpendProver},
};
use shardtree::{ShardTree, store::ShardStore};
use zcash_client_backend::data_api::{
    InputSource, WalletCommitmentTrees, WalletRead, locking::OutputLockStore,
};
use zcash_client_backend::wallet::OutputRef;
use zcash_primitives::transaction::builder::cached_orchard_proving_key;
use zcash_protocol::consensus::BlockHeight;

use super::{ProverError, WalletProveError, source::WalletSource};
use crate::pools::{
    crossing::{Crossing, OrchardToIronwood, SaplingToIronwood},
    orchard_family::Orchard,
    sapling::Sapling,
    sealed::{Internal, SpendableOps},
};

use sealed::ResolvedSpend;

/// Holds the operations the adapter needs from a [`SourceProver`]. As for the pool traits, code
/// outside this crate can neither implement nor call them.
pub(crate) mod sealed {
    use super::*;

    /// One deferred-witness source-pool spend of a migration transaction, resolved against the
    /// account's unspent notes: which spend it is, where the note sits in the commitment tree (to
    /// witness it), and how the wallet refers to the note (to lock it).
    pub struct ResolvedSpend {
        /// The index of the spend in the source bundle, as the PCZT `Updater` role addresses it
        /// when installing the witness.
        pub(crate) index: usize,
        /// The spent note's position in the source pool's note commitment tree.
        pub(crate) position: Position,
        /// The spent note as the wallet's lock tables key it: the output its creating transaction
        /// produced.
        pub(crate) output: OutputRef,
    }

    /// The operations of a [`SourceProver`].
    pub trait SourceProverOps {
        /// Installs in `updater` the anchor of the source pool at `anchor_height`, and the witness
        /// of each of `spends`.
        ///
        /// # Errors
        ///
        /// Returns an error if `wallet` has no root or no witness at `anchor_height`, or if the
        /// PCZT rejects them.
        fn install_witnesses<W, NF>(
            &self,
            _: Internal,
            wallet: &mut W,
            updater: Updater,
            anchor_height: BlockHeight,
            spends: &[ResolvedSpend],
        ) -> Result<Updater, ProverError<W, NF>>
        where
            W: WalletCommitmentTrees + InputSource + WalletRead + OutputLockStore;

        /// Creates the proofs of the source bundle.
        ///
        /// # Errors
        ///
        /// Returns a description of the failure if a proof cannot be created.
        fn create_proofs<R>(&self, _: Internal, rng: R, prover: Prover) -> Result<Prover, String>
        where
            R: Rng + CryptoRng;
    }
}

/// What [`WalletMigrationProver`] needs to prove the source bundle of a crossing's transactions.
///
/// [`WalletMigrationProver`]: super::WalletMigrationProver
pub trait SourceProver: sealed::SourceProverOps {
    /// The pool of the bundle.
    type Source: WalletSource;

    /// The crossing whose transactions this proves.
    type Crossing: Crossing<Source = Self::Source, Nullifier = <Self::Source as SpendableOps>::Nullifier>;
}

/// The root of `tree` at `anchor_height`, and the witness at that height of each of `spends`.
#[allow(clippy::type_complexity)]
fn anchor_and_witnesses<S, H, const DEPTH: u8, const SHARD_HEIGHT: u8, NE, RE, LE, NF>(
    tree: &mut ShardTree<S, DEPTH, SHARD_HEIGHT>,
    anchor_height: BlockHeight,
    spends: &[ResolvedSpend],
) -> Result<(H, Vec<(usize, MerklePath<H, DEPTH>)>), WalletProveError<S::Error, NE, RE, LE, NF>>
where
    S: ShardStore<H = H, CheckpointId = BlockHeight>,
    H: Hashable + Clone + PartialEq,
{
    let root = tree
        .root_at_checkpoint_id(&anchor_height)?
        .ok_or(WalletProveError::AnchorNotFound(anchor_height))?;
    let witnesses = spends
        .iter()
        .map(|spend| {
            let path = tree
                .witness_at_checkpoint_id_caching(spend.position, &anchor_height)?
                .ok_or(WalletProveError::WitnessNotFound(anchor_height))?;
            Ok((spend.index, path))
        })
        .collect::<Result<Vec<_>, WalletProveError<S::Error, NE, RE, LE, NF>>>()?;
    Ok((root, witnesses))
}

/// Proves the Orchard bundles of an [`OrchardToIronwood`] migration.
#[derive(Clone, Copy, Debug)]
pub struct OrchardProver;

impl SourceProver for OrchardProver {
    type Source = Orchard;

    type Crossing = OrchardToIronwood;
}

impl sealed::SourceProverOps for OrchardProver {
    fn install_witnesses<W, NF>(
        &self,
        _: Internal,
        wallet: &mut W,
        updater: Updater,
        anchor_height: BlockHeight,
        spends: &[ResolvedSpend],
    ) -> Result<Updater, ProverError<W, NF>>
    where
        W: WalletCommitmentTrees + InputSource + WalletRead + OutputLockStore,
    {
        let (root, witnesses) =
            wallet.with_orchard_tree_mut::<_, _, ProverError<W, NF>>(|tree| {
                anchor_and_witnesses(tree, anchor_height, spends)
            })?;
        let witnesses = witnesses
            .into_iter()
            .map(|(index, path)| (index, OrchardMerklePath::from(path)));
        let anchor = OrchardAnchor::from(root);
        updater
            .set_orchard_anchor(anchor)
            .map_err(WalletProveError::Anchor)?
            .set_orchard_spend_witnesses(witnesses)
            .map_err(WalletProveError::Witness)
    }

    fn create_proofs<R>(&self, _: Internal, rng: R, prover: Prover) -> Result<Prover, String>
    where
        R: Rng + CryptoRng,
    {
        let key = cached_orchard_proving_key(OrchardCircuitVersion::PostNu6_3);
        prover
            .create_orchard_proof(rng, key)
            .map_err(|e| format!("orchard proof: {e:?}"))
    }
}

/// Proves the Sapling bundles of a [`SaplingToIronwood`] migration, with the Sapling proving
/// parameters that `S` and `O` hold.
pub struct SaplingProver<'p, S, O> {
    spend_prover: &'p S,
    output_prover: &'p O,
}

// Deriving these would require the same of `S` and `O`, which are only borrowed.
impl<S, O> Clone for SaplingProver<'_, S, O> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S, O> Copy for SaplingProver<'_, S, O> {}

impl<S, O> fmt::Debug for SaplingProver<'_, S, O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaplingProver").finish_non_exhaustive()
    }
}

impl<'p, S, O> SaplingProver<'p, S, O> {
    /// A prover of Sapling bundles that creates spend proofs with `spend_prover`, and output
    /// proofs with `output_prover`.
    pub fn new(spend_prover: &'p S, output_prover: &'p O) -> Self {
        Self {
            spend_prover,
            output_prover,
        }
    }
}

impl<S, O> SourceProver for SaplingProver<'_, S, O>
where
    S: SpendProver,
    O: OutputProver,
{
    type Source = Sapling;

    type Crossing = SaplingToIronwood;
}

impl<S, O> sealed::SourceProverOps for SaplingProver<'_, S, O>
where
    S: SpendProver,
    O: OutputProver,
{
    fn install_witnesses<W, NF>(
        &self,
        _: Internal,
        wallet: &mut W,
        updater: Updater,
        anchor_height: BlockHeight,
        spends: &[ResolvedSpend],
    ) -> Result<Updater, ProverError<W, NF>>
    where
        W: WalletCommitmentTrees + InputSource + WalletRead + OutputLockStore,
    {
        let (root, witnesses) =
            wallet.with_sapling_tree_mut::<_, _, ProverError<W, NF>>(|tree| {
                anchor_and_witnesses(tree, anchor_height, spends)
            })?;
        let anchor = SaplingAnchor::from(root);
        updater
            .set_sapling_anchor(anchor)
            .map_err(WalletProveError::Anchor)?
            .set_sapling_spend_witnesses(witnesses)
            .map_err(WalletProveError::Witness)
    }

    /// Fails if a spend has no proof generation key. Signing sets it.
    fn create_proofs<R>(&self, _: Internal, rng: R, prover: Prover) -> Result<Prover, String>
    where
        R: Rng + CryptoRng,
    {
        prover
            .create_sapling_proofs(rng, self.spend_prover, self.output_prover)
            .map_err(|e| format!("sapling proofs: {e:?}"))
    }
}
