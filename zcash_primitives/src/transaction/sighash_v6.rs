use blake2b_simd::Hash as Blake2bHash;

use crate::transaction::{
    TransactionData, Zip244Digests,
    parts::Bundles,
    sighash::{SignableInput, TransparentSigningData},
    sighash_v5::{TransparentInputsDigests, transparent_sig_digest},
    txid::to_hash_v6,
};

/// Implements the version 6 transaction signature hash, using the `txid_parts` and
/// transparent `inputs_digests` of `tx`.
pub(crate) fn v6_signature_hash_precomputed<B: Bundles>(
    tx: &TransactionData<B>,
    signable_input: &SignableInput<'_>,
    txid_parts: &Zip244Digests<Blake2bHash>,
    inputs_digests: Option<&TransparentInputsDigests>,
    transparent: Option<&TransparentSigningData>,
) -> Blake2bHash {
    // The caller must provide the transparent digests if and only if the
    // transaction has a transparent component.
    assert_eq!(
        tx.transparent_bundle().is_some(),
        txid_parts.transparent_digests.is_some()
    );

    to_hash_v6(
        tx.consensus_branch_id(),
        txid_parts.header_digest,
        transparent_sig_digest(
            transparent.zip(txid_parts.transparent_digests.as_ref()),
            inputs_digests,
            signable_input,
        ),
        txid_parts.sapling_digest,
        txid_parts.orchard_digest,
        txid_parts.ironwood_digest,
    )
}

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
pub(crate) fn v6_signature_hash<B: Bundles>(
    tx: &TransactionData<B>,
    signable_input: &SignableInput<'_>,
    txid_parts: &Zip244Digests<Blake2bHash>,
    inputs_digests: Option<&TransparentInputsDigests>,
) -> Blake2bHash
where
    B::Transparent: super::parts::TransparentSigningPart,
{
    let transparent = tx
        .transparent_bundle()
        .map(|b| TransparentSigningData::new::<B::Transparent>(b, tx.version()).unwrap());
    v6_signature_hash_precomputed(
        tx,
        signable_input,
        txid_parts,
        inputs_digests,
        transparent.as_ref(),
    )
}
