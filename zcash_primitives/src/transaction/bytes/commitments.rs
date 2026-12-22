use blake2b_simd::Hash as Blake2bHash;

use crate::transaction::{
    IronwoodBundle, OrchardBundle, SaplingBundle, Transaction, TransactionDigest,
    TransparentBundle,
    parts::{Bundles, CheckV7Effects, ShieldedBalance, TransparentAccounting},
    txid::BlockTxCommitmentDigester,
    zip248::{BundleDigestProvider, V7DigestError},
};

impl<B: Bundles> Transaction<B>
where
    B::Transparent: TransparentAccounting + CheckV7Effects<TransparentBundle<B>>,
    B::Sapling: ShieldedBalance<SaplingBundle<B>> + CheckV7Effects<SaplingBundle<B>>,
    B::Orchard: ShieldedBalance<OrchardBundle<B>> + CheckV7Effects<OrchardBundle<B>>,
    B::Ironwood: ShieldedBalance<IronwoodBundle<B>> + CheckV7Effects<IronwoodBundle<B>>,
    BlockTxCommitmentDigester: TransactionDigest<B, Digest = Blake2bHash>,
{
    /// Computes the transaction's authorizing-data commitment.
    ///
    /// This uses [ZIP 248] for V7 and [ZIP 244], with the [ZIP 229] extension
    /// for V6, for earlier formats. Pre-V7 transactions do not consult `provider`.
    ///
    /// [ZIP 229]: https://zips.z.cash/zip-0229
    /// [ZIP 244]: https://zips.z.cash/zip-0244
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    ///
    /// # Errors
    ///
    /// Returns an error if a bundle cannot be committed to in the transaction's
    /// format, or if `provider` does not supply a required, valid retained
    /// authorization digest.
    ///
    /// Effects-only representations do not implement the authorizing capabilities:
    ///
    /// ```compile_fail
    /// use zcash_primitives::transaction::{Transaction, parts::V7ByteEffectsBundles};
    /// fn auth_commitment(tx: &Transaction<V7ByteEffectsBundles>) {
    ///     tx.auth_commitment(&()).unwrap();
    /// }
    /// ```
    pub fn auth_commitment(
        &self,
        provider: &impl BundleDigestProvider,
    ) -> Result<Blake2bHash, V7DigestError> {
        self.digest(BlockTxCommitmentDigester, provider)
    }
}
