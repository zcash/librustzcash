use crate::transaction::{
    Authorization, TransactionData, TxId,
    bytes::V7EffectBundleBytes,
    components::{
        OrchardPart as _, SaplingPart as _,
        transparent::{write_outpoint, write_script},
    },
    parts::TransparentPart,
    sighash::V7SignatureContext,
    sighash_v5::TransparentInputsDigests,
    txid::hasher,
    zip248::{BundleType, BundleVariant},
};
use blake2b_simd::Hash as Blake2bHash;
use corez::io::{self, Write};
use zcash_encoding::CompactSize;

/// The personalization of every [ZIP 248 variant 0] signature digest.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
const ZCASH_V7_SIGHASH_PERSONALIZATION: &[u8; 16] = b"ZcashSigHash_v7_";

/// [ZIP 248 §S.1]: the only defined sighash variant.
///
/// [ZIP 248 §S.1]: https://zips.z.cash/zip-0248#signature-digest
const V7_SIGHASH_VARIANT: u8 = 0x00;

/// Writes an input index as the two-byte little-endian encoding that [ZIP 248] uses in
/// every signature context.
///
/// Returns `InvalidInput` if `index` exceeds the two-byte encoding.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248#variant-0-signature-digest
fn write_index<W: Write>(mut writer: W, index: usize) -> corez::io::Result<()> {
    let index = u16::try_from(index)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "signature index exceeds u16"))?;
    writer.write_all(&index.to_le_bytes())
}

/// Writes `value` with a compactSize encoding.
fn write_compact_size<W: Write>(writer: W, value: u64) -> corez::io::Result<()> {
    CompactSize::write(
        writer,
        usize::try_from(value).expect("bundle keys fit in usize"),
    )
}

/// Computes a [ZIP 248 variant 0] signature digest.
///
/// The preimage is `sighashVariant || txid_digest || amounts_sig_digest ||
/// scriptpubkeys_sig_digest || compactSize(bundleType) || compactSize(bundleVariant) ||
/// signature_context`, hashed under the `ZcashSigHash_v7_` personalization. The
/// signature context is the final field, with no length prefix.
///
/// `context` selects the bundle, the signing position within it and the context bytes;
/// see [`V7SignatureContext`]. `txid_digest` is the cached [ZIP 248 §S.2] digest.
/// `inputs_digests` are the [ZIP 248 §S.3] and [§S.4]
/// digests of every transparent input of the transaction, which every signature
/// commits to regardless of its bundle, including the personalized empty-list hashes
/// when the transaction has no transparent inputs.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
/// [ZIP 248 §S.2]: https://zips.z.cash/zip-0248#s-2-txid_digest
/// [ZIP 248 §S.3]: https://zips.z.cash/zip-0248#s-3-amounts_sig_digest
/// [§S.4]: https://zips.z.cash/zip-0248#s-4-scriptpubkeys_sig_digest
pub(crate) fn v7_signature_hash_precomputed<A: Authorization>(
    tx: &TransactionData<A>,
    context: &V7SignatureContext<'_>,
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

    // S.5 and S.6.
    write_compact_size(&mut h, context.bundle_type().to_u64())
        .expect("bundle types are in CompactSize range");
    write_compact_size(&mut h, BundleVariant::DEFAULT.to_u64())
        .expect("bundle variants are in CompactSize range");

    // A per-input context must name a position that exists, so that its index
    // is the index the signer actually used. Binding contexts have no position.
    let retained = |ty| tx.uninterpreted_bundles().get(&ty).map(|b| b.effects());
    let position = match context {
        V7SignatureContext::SaplingSpend { index } => Some((
            *index,
            tx.sapling_bundle()
                .map(A::Sapling::spend_count)
                .or_else(|| {
                    if let Some(V7EffectBundleBytes::Sapling(bundle)) =
                        retained(BundleType::SAPLING)
                    {
                        Some(bundle.spends().len())
                    } else {
                        None
                    }
                }),
        )),
        V7SignatureContext::OrchardAction { index } => Some((
            *index,
            tx.orchard_bundle()
                .map(A::Orchard::action_count)
                .or_else(|| {
                    if let Some(V7EffectBundleBytes::Orchard(bundle)) =
                        retained(BundleType::ORCHARD)
                    {
                        Some(bundle.actions().len())
                    } else {
                        None
                    }
                }),
        )),
        V7SignatureContext::IronwoodAction { index } => Some((
            *index,
            tx.ironwood_bundle()
                .map(A::Ironwood::action_count)
                .or_else(|| {
                    if let Some(V7EffectBundleBytes::Ironwood(bundle)) =
                        retained(BundleType::IRONWOOD)
                    {
                        Some(bundle.actions().len())
                    } else {
                        None
                    }
                }),
        )),
        _ => None,
    };
    if let Some((index, count)) = position {
        let count = count.expect("a shielded input context requires its variant-0 bundle");
        assert!(
            index < count,
            "shielded input index {index} is out of range for a bundle of {count} input(s)"
        );
    }

    // S.7.
    if let V7SignatureContext::Transparent(input) = context {
        let bundle = tx
            .transparent_bundle()
            .expect("a transparent context requires a transparent bundle");
        let (prevout, sequence) =
            A::Transparent::input(bundle, *input.index()).expect("input index is in range");
        write_outpoint(&mut h, &prevout).expect("writing to a hasher is infallible");
        h.write_all(&input.value().to_i64_le_bytes())
            .expect("writing to a hasher is infallible");
        write_script(&mut h, input.script_pubkey()).expect("writing to a hasher is infallible");
        h.write_all(&sequence.to_le_bytes())
            .expect("writing to a hasher is infallible");
    }
    if let Some(index) = context.index() {
        write_index(&mut h, index).expect("signature index must fit in two bytes");
    }

    h.finalize()
}

/// Computes uncached digests for direct digest-vector tests.
#[cfg(all(test, feature = "sapling", feature = "orchard"))]
pub(crate) fn v7_signature_hash<A: Authorization>(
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
    v7_signature_hash_precomputed(tx, context, &txid, inputs_digests)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use corez::io::ErrorKind;

    use super::write_index;

    #[test]
    fn signature_index_encoding_checks_the_two_byte_boundary() {
        let mut encoded = Vec::new();
        let last_index = usize::from(u16::MAX);
        write_index(&mut encoded, last_index).unwrap();
        assert_eq!(encoded, u16::MAX.to_le_bytes());

        encoded.clear();
        assert_eq!(
            write_index(&mut encoded, last_index + 1)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput,
        );
        assert!(
            encoded.is_empty(),
            "overflow must not write a truncated index"
        );
    }
}
