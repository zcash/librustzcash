use ::transparent::bundle::{OutPoint, TxOut, pq};
use blake2b_simd::Hash as Blake2bHash;
use corez::io::Write;
use zcash_encoding::CompactSize;
use zcash_protocol::value::Zatoshis;

use crate::transaction::{
    TxId,
    components::transparent::{write_outpoint, write_script},
    sighash_v5::TransparentInputsDigests,
    txid::hasher,
    zip248::BundleId,
};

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

/// Validated per-signature S.7 data borrowed from the owned signing cache.
///
/// Shared commitments are supplied separately to [`v7_signature_hash_core`].
/// Each index is local to its legacy input, PQ input, Spend, or action list.
pub(super) enum SignatureContext<'a> {
    LegacyTransparent(LegacyTransparentContext<'a>),
    Pq(PqContext<'a>),
    ShieldedIndexed(u16),
    Binding,
}

/// A legacy input paired with its bound previous output and checked index.
pub(super) struct LegacyTransparentContext<'a> {
    pub(super) outpoint: &'a OutPoint,
    pub(super) sequence: u32,
    pub(super) prevout: &'a TxOut<Zatoshis>,
    pub(super) index: u16,
}

/// A PQ input paired with its outpoint-bound spent coin and checked PQ-list index.
pub(super) struct PqContext<'a> {
    pub(super) outpoint: &'a OutPoint,
    pub(super) sequence: u32,
    pub(super) coin: &'a pq::Output<Zatoshis>,
    pub(super) index: u16,
}

/// Computes a [ZIP 248 variant 0] signature digest.
///
/// The preimage is `0x00 || txid_digest || amounts_sig_digest ||
/// scriptpubkeys_sig_digest || pq_spent_outputs_digest || compactSize(bundleType) ||
/// compactSize(bundleVariant) || signature_context`, hashed with BLAKE2b-256
/// under the `ZcashSigHash_v7_` personalization. The S.7 context has no length prefix:
///
/// - [Legacy transparent]: wire outpoint, previous output value (8 bytes, little-endian),
///   CompactSize-prefixed scriptPubKey, sequence (4 bytes, little-endian), and legacy
///   input index.
/// - [PQ]: `ZTxPqSigContext_`, wire outpoint, serialized spent PQ output (8-byte
///   little-endian value, format byte, scheme byte, commitment), sequence (4 bytes,
///   little-endian), and PQ input index.
/// - Indexed shielded: local Spend or action index alone.
/// - Binding: empty.
///
/// Indices are unsigned 16-bit little-endian integers. `txid_digest` is the [S.2 digest];
/// `inputs_digests` commits every signature to all previous outputs through [S.3 amounts],
/// [S.4 scriptPubKeys], and the [S.4b PQ spent-output digest], including personalized hashes
/// for empty lists.
///
/// This function encodes and hashes the preimage without validating the signing request.
/// The signing path must establish that the bundle and position exist, the index fits in
/// `u16`, and the selected signature supports variant 0. The txid, shared digests, and
/// context must correspond to the same transaction and its spent outputs, and the legacy
/// context's scriptPubKey must be encodable.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
/// [S.2 digest]: https://zips.z.cash/zip-0248#txid-digest
/// [S.3 amounts]: https://zips.z.cash/zip-0248#s-3-amounts-sig-digest
/// [S.4 scriptPubKeys]: https://zips.z.cash/zip-0248#s-4-scriptpubkeys-sig-digest
/// [Legacy transparent]: https://zips.z.cash/zip-0248#s-7-transparent-signature-context
/// [S.4b PQ spent-output digest]: https://github.com/zcash/zips/blob/a63a018340c2b7fd0c5e8022f6dc3603951764a8/zips/zip-0248.rst#L1915-L1930
/// [PQ]: https://github.com/zcash/zips/blob/a63a018340c2b7fd0c5e8022f6dc3603951764a8/zips/zip-0248.rst#L1947-L1961
pub(super) fn v7_signature_hash_core(
    bundle: BundleId,
    context: SignatureContext<'_>,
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
    match context {
        SignatureContext::LegacyTransparent(LegacyTransparentContext {
            outpoint,
            sequence,
            prevout,
            index,
        }) => {
            write_outpoint(&mut h, outpoint).expect("writing to a hasher is infallible");
            h.write_all(&prevout.value().to_i64_le_bytes())
                .expect("writing to a hasher is infallible");
            // The matching previous-output script was encoded during precomputation.
            write_script(&mut h, prevout.script_pubkey()).expect("precomputed script is encodable");
            h.write_all(&sequence.to_le_bytes())
                .expect("writing to a hasher is infallible");
            h.write_all(&index.to_le_bytes())
                .expect("writing to a hasher is infallible");
        }
        SignatureContext::Pq(PqContext {
            outpoint,
            sequence,
            coin,
            index,
        }) => {
            h.write_all(PQ_SIGNATURE_CONTEXT).expect("infallible");
            write_outpoint(&mut h, outpoint).expect("infallible");
            super::bytes::PqOutputBytes::from(coin)
                .write(&mut h)
                .expect("infallible");
            h.write_all(&sequence.to_le_bytes()).expect("infallible");
            h.write_all(&index.to_le_bytes()).expect("infallible");
        }
        SignatureContext::ShieldedIndexed(index) => h
            .write_all(&index.to_le_bytes())
            .expect("writing to a hasher is infallible"),
        SignatureContext::Binding => {}
    }

    h.finalize()
}
