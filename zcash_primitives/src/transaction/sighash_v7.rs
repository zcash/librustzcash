use crate::transaction::{
    Authorization, TransactionData, TxId,
    bytes::V7EffectBundleBytes,
    components::{
        OrchardPart as _, SaplingPart as _,
        transparent::{write_outpoint, write_script},
    },
    parts::{RetainedTransparentPart, TransparentPart},
    sighash::{SignatureHashError, V7SignatureContext, transparent_input},
    sighash_v5::TransparentInputsDigests,
    txid::hasher,
    zip248::{BundleType, BundleVariant},
};
use blake2b_simd::Hash as Blake2bHash;
use corez::io::Write;
use transparent::sighash::SighashType;
use zcash_encoding::CompactSize;

/// The personalization of every [ZIP 248 variant 0] signature digest.
///
/// [ZIP 248 variant 0]: https://zips.z.cash/zip-0248#variant-0-signature-digest
const ZCASH_V7_SIGHASH_PERSONALIZATION: &[u8; 16] = b"ZcashSigHash_v7_";

/// [ZIP 248 §S.1]: the only defined sighash variant.
///
/// [ZIP 248 §S.1]: https://zips.z.cash/zip-0248#signature-digest
const V7_SIGHASH_VARIANT: u8 = 0x00;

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
) -> Result<Blake2bHash, SignatureHashError> {
    let bundle_type = context.bundle_type();
    let index = context
        .index()
        .map(|index| u16::try_from(index).map_err(|_| SignatureHashError::IndexOverflow { index }))
        .transpose()?;
    let retained = tx.uninterpreted_bundles().get(&bundle_type);
    let (variant, count) = if let Some(bundle) = retained {
        let count = match bundle.effects() {
            V7EffectBundleBytes::Transparent(bundle) => bundle.inputs().len(),
            V7EffectBundleBytes::Sapling(bundle) => bundle.spends().len(),
            V7EffectBundleBytes::Orchard(bundle) | V7EffectBundleBytes::Ironwood(bundle) => {
                bundle.actions().len()
            }
            _ => return Err(SignatureHashError::UnsupportedBundle(bundle.id())),
        };
        (bundle.id().bundle_variant(), count)
    } else {
        let count = match context {
            V7SignatureContext::Transparent(_) => {
                tx.transparent_bundle().map(A::Transparent::input_count)
            }
            V7SignatureContext::SaplingSpend { .. } | V7SignatureContext::SaplingBinding => {
                tx.sapling_bundle().map(A::Sapling::spend_count)
            }
            V7SignatureContext::OrchardAction { .. } | V7SignatureContext::OrchardBinding => {
                tx.orchard_bundle().map(A::Orchard::action_count)
            }
            V7SignatureContext::IronwoodAction { .. } | V7SignatureContext::IronwoodBinding => {
                tx.ironwood_bundle().map(A::Ironwood::action_count)
            }
        };
        // Typed slots, including custom representations, use the default variant.
        (
            BundleVariant::DEFAULT,
            count.ok_or(SignatureHashError::MissingBundle(bundle_type))?,
        )
    };
    if let Some(index) = index.map(usize::from)
        && index >= count
    {
        return Err(SignatureHashError::IndexOutOfRange { bundle_type, index });
    }
    // Every v7 signature commits to all transparent previous outputs. An opaque
    // transparent bundle does not tell us how to enumerate those inputs.
    if let Some(bundle) = tx.uninterpreted_bundles().get(&BundleType::TRANSPARENT)
        && matches!(bundle.effects(), V7EffectBundleBytes::Opaque(_))
    {
        return Err(SignatureHashError::UnsupportedBundle(bundle.id()));
    }
    let transparent_context = if let V7SignatureContext::Transparent(input) = context {
        if *input.hash_type() != SighashType::ALL {
            return Err(SignatureHashError::InvalidV7HashType);
        }
        let (prevout, sequence) = if let Some(bundle) = tx.transparent_bundle() {
            transparent_input::<A::Transparent>(bundle, *input.index())?
        } else if let Some(V7EffectBundleBytes::Transparent(bundle)) =
            retained.map(|bundle| bundle.effects())
        {
            transparent_input::<RetainedTransparentPart>(bundle, *input.index())?
        } else {
            return Err(SignatureHashError::MissingBundle(bundle_type));
        };
        inputs_digests.check_prevout(input)?;
        Some((input, prevout, sequence))
    } else {
        None
    };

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
    write_compact_size(&mut h, bundle_type.to_u64())
        .expect("bundle types are in CompactSize range");
    write_compact_size(&mut h, variant.to_u64()).expect("bundle variants are in CompactSize range");

    // S.7.
    if let Some((input, prevout, sequence)) = transparent_context {
        write_outpoint(&mut h, &prevout).expect("writing to a hasher is infallible");
        h.write_all(&input.value().to_i64_le_bytes())
            .expect("writing to a hasher is infallible");
        write_script(&mut h, input.script_pubkey()).expect("writing to a hasher is infallible");
        h.write_all(&sequence.to_le_bytes())
            .expect("writing to a hasher is infallible");
    }
    if let Some(index) = index {
        h.write_all(&index.to_le_bytes())
            .expect("writing to a hasher is infallible");
    }

    Ok(h.finalize())
}
