use blake2b_simd::Hash as Blake2bHash;
use corez::io::Write;
use zcash_encoding::CompactSize;
#[cfg(test)]
use {crate::transaction::sighash::TransparentAuthorizingContext, zcash_protocol::value::Zatoshis};

use crate::transaction::{
    Authorization, TransactionData, TxId,
    components::transparent::{write_outpoint, write_script},
    sighash::V7SignatureContext,
    sighash_v5::TransparentInputsDigests,
    txid::hasher,
    zip248::BundleId,
};

#[cfg(test)]
use crate::transaction::zip248::BundleVariant;

/// The personalization of every [ZIP 248 variant 0] signature digest.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
const ZCASH_V7_SIGHASH_PERSONALIZATION: &[u8; 16] = b"ZcashSigHash_v7_";

/// [ZIP 248 §S.1]: the only defined sighash variant.
///
/// [ZIP 248 §S.1]: https://zips.z.cash/zip-0248#signature-digest
const V7_SIGHASH_VARIANT: u8 = 0x00;
/// Domain separator for the 100-byte PQ input context.
const PQ_SIGNATURE_CONTEXT: &[u8; 16] = b"ZTxPqSigContext_";

/// Computes a [ZIP 248 variant 0] signature digest.
///
/// The preimage is `sighashVariant || txid_digest || amounts_sig_digest ||
/// scriptpubkeys_sig_digest || pq_spent_outputs_digest || compactSize(bundleType) ||
/// compactSize(bundleVariant) ||
/// signature_context`, hashed under the `ZcashSigHash_v7_` personalization. The
/// signature context is the final field, with no length prefix.
///
/// `context` selects the bundle, the signing position within it and the context bytes;
/// see [`V7SignatureContext`]. `txid_digest` is the cached [ZIP 248 §S.2] digest.
/// `inputs_digests` are the [ZIP 248 §S.3], [§S.4], and S.4b
/// digests of every spent transparent coin, which every signature
/// commits to regardless of its bundle, including the personalized empty-list hashes
/// when the transaction has no transparent inputs.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
/// [ZIP 248 §S.2]: https://zips.z.cash/zip-0248#s-2-txid_digest
/// [ZIP 248 §S.3]: https://zips.z.cash/zip-0248#s-3-amounts_sig_digest
/// [§S.4]: https://zips.z.cash/zip-0248#s-4-scriptpubkeys_sig_digest
pub(crate) fn v7_signature_hash_precomputed<A: Authorization>(
    tx: &TransactionData<A>,
    bundle: BundleId,
    context: &V7SignatureContext<'_>,
    index: Option<u16>,
    txid_digest: &TxId,
    inputs_digests: &TransparentInputsDigests,
) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_SIGHASH_PERSONALIZATION);
    h.write_all(&[V7_SIGHASH_VARIANT])
        .expect("writing to a hasher is infallible");
    h.write_all(txid_digest.as_ref())
        .expect("writing to a hasher is infallible");
    h.write_all(inputs_digests.amounts().as_bytes())
        .expect("writing to a hasher is infallible");
    h.write_all(inputs_digests.scripts().as_bytes())
        .expect("writing to a hasher is infallible");
    h.write_all(inputs_digests.pq_spent_outputs().as_bytes())
        .expect("writing to a hasher is infallible");

    // S.5 and S.6.
    CompactSize::write_unbounded(&mut h, bundle.bundle_type().to_u64())
        .expect("writing to a hasher is infallible");
    CompactSize::write_unbounded(&mut h, bundle.bundle_variant().to_u64())
        .expect("writing to a hasher is infallible");

    // S.7.
    if let V7SignatureContext::Transparent(input) = context {
        write_outpoint(&mut h, input.prevout()).expect("writing to a hasher is infallible");
        h.write_all(&input.value().to_i64_le_bytes())
            .expect("writing to a hasher is infallible");
        // The matching previous-output script was encoded during precomputation.
        write_script(&mut h, input.script_pubkey()).expect("precomputed script is encodable");
        h.write_all(&input.sequence().to_le_bytes())
            .expect("writing to a hasher is infallible");
    }
    if let V7SignatureContext::Pq { index } = context {
        let txin = &tx
            .transparent_bundle()
            .expect("PQ context requires a transparent bundle")
            .pq_inputs()[*index];
        let coin = inputs_digests.pq_coin(*index);
        h.write_all(PQ_SIGNATURE_CONTEXT).expect("infallible");
        write_outpoint(&mut h, txin.prevout()).expect("infallible");
        super::bytes::PqOutputBytes::from(coin)
            .write(&mut h)
            .expect("infallible");
        h.write_all(&txin.sequence().to_le_bytes())
            .expect("infallible");
    }
    if let Some(index) = index {
        h.write_all(&index.to_le_bytes())
            .expect("writing to a hasher is infallible");
    }

    h.finalize()
}

/// Computes uncached digests for direct digest-vector tests.
#[cfg(test)]
pub(crate) fn v7_signature_hash<
    TA: TransparentAuthorizingContext<Zatoshis>,
    A: Authorization<TransparentAuth = TA>,
>(
    tx: &TransactionData<A>,
    context: &V7SignatureContext<'_>,
    txid_parts: &crate::transaction::Zip244Digests<Blake2bHash>,
    inputs_digests: Option<&TransparentInputsDigests>,
) -> Blake2bHash {
    let txid = crate::transaction::txid::to_txid_v7(tx.consensus_branch_id.into(), txid_parts);
    let empty_inputs;
    let inputs_digests = match inputs_digests {
        Some(digests) => digests,
        None => {
            empty_inputs = TransparentInputsDigests::empty();
            &empty_inputs
        }
    };
    v7_signature_hash_precomputed(
        tx,
        BundleId::new(context.bundle_type(), BundleVariant::DEFAULT),
        context,
        context.index().map(|index| u16::try_from(index).unwrap()),
        &txid,
        inputs_digests,
    )
}
