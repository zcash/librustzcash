use blake2b_simd::Hash as Blake2bHash;
use corez::io::Write;

use ::transparent::sighash::{SIGHASH_ANYONECANPAY, SIGHASH_MASK, SIGHASH_NONE, SIGHASH_SINGLE};
use zcash_protocol::value::ZatBalance;

use super::{
    TransactionData, TransparentDigests, Zip143Digests,
    components::transparent::{write_outpoint, write_script},
    parts::{Bundles, SaplingV4SigningPart},
    sighash::{SignableInput, SproutV3SigningPart, TransparentSigningData},
    txid::hasher,
    zip248::V7DigestError,
};

const ZCASH_SIGHASH_PERSONALIZATION_PREFIX: &[u8; 12] = b"ZcashSigHash";
const ZCASH_PREVOUTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZcashPrevoutHash";
const ZCASH_SEQUENCE_HASH_PERSONALIZATION: &[u8; 16] = b"ZcashSequencHash";
pub(super) const V4_OUTPUTS_PERSONALIZATION: &[u8; 16] = b"ZcashOutputsHash";
pub(super) const V4_JOINSPLITS_PERSONALIZATION: &[u8; 16] = b"ZcashJSplitsHash";
pub(super) const V4_SHIELDED_SPENDS_PERSONALIZATION: &[u8; 16] = b"ZcashSSpendsHash";
pub(super) const V4_SHIELDED_OUTPUTS_PERSONALIZATION: &[u8; 16] = b"ZcashSOutputHash";

macro_rules! update_hash {
    ($h:expr, $cond:expr, $value:expr) => {
        if $cond {
            $h.0.update($value.as_ref());
        } else {
            $h.0.update(&[0; 32]);
        }
    };
}

/// Computes the digests of `tx` that [ZIP 143] and [ZIP 243] signature hashes commit to,
/// in time linear in the size of `tx`.
///
/// [ZIP 143]: https://zips.z.cash/zip-0143
/// [ZIP 243]: https://zips.z.cash/zip-0243
pub(crate) fn zip143_digests_precomputed<B: Bundles>(
    tx: &TransactionData<B>,
    transparent: Option<&TransparentSigningData>,
) -> Result<Zip143Digests<Blake2bHash>, V7DigestError>
where
    B::Sprout: SproutV3SigningPart,
    B::Sapling: SaplingV4SigningPart,
{
    let mut prevouts = hasher(ZCASH_PREVOUTS_HASH_PERSONALIZATION);
    let mut sequences = hasher(ZCASH_SEQUENCE_HASH_PERSONALIZATION);
    for input in transparent.map_or(&[][..], TransparentSigningData::inputs) {
        write_outpoint(&mut prevouts, input.prevout()).unwrap();
        sequences
            .write_all(&input.sequence().to_le_bytes())
            .unwrap();
    }
    let (sapling_spends, sapling_outputs) = tx
        .sapling_bundle()
        .map(B::Sapling::v4_sighash_digests)
        .transpose()?
        .unwrap_or((None, None));
    Ok(Zip143Digests {
        transparent: TransparentDigests::from_parts(
            prevouts.finalize(),
            sequences.finalize(),
            transparent
                .and_then(TransparentSigningData::legacy_outputs)
                .unwrap_or_else(|| hasher(V4_OUTPUTS_PERSONALIZATION).finalize()),
        ),
        joinsplits: tx
            .sprout_bundle()
            .map(|b| B::Sprout::joinsplit_sighash_digest(b, tx.consensus_branch_id()))
            .transpose()?
            .flatten(),
        sapling_spends,
        sapling_outputs,
    })
}

/// Implements the [ZIP 143] and [ZIP 243] signature hash, using the `digests` of `tx`.
///
/// # Panics
///
/// The public boundary checks that `tx` and `signable_input` are compatible.
///
/// [ZIP 143]: https://zips.z.cash/zip-0143
/// [ZIP 243]: https://zips.z.cash/zip-0243
pub(crate) fn v4_signature_hash_precomputed<B: Bundles>(
    tx: &TransactionData<B>,
    signable_input: &SignableInput<'_>,
    digests: &Zip143Digests<Blake2bHash>,
    transparent: Option<&TransparentSigningData>,
    sapling_balance: ZatBalance,
) -> Blake2bHash {
    let hash_type = signable_input.hash_type();
    if tx.version.has_overwinter() {
        let mut personal = [0; 16];
        personal[..12].copy_from_slice(ZCASH_SIGHASH_PERSONALIZATION_PREFIX);
        personal[12..].copy_from_slice(&u32::from(tx.consensus_branch_id).to_le_bytes());

        let mut h = hasher(&personal);

        h.0.update(&tx.version.header().to_le_bytes());
        h.0.update(&tx.version.version_group_id().to_le_bytes());
        update_hash!(
            h,
            hash_type & SIGHASH_ANYONECANPAY == 0,
            digests.transparent.prevouts_digest
        );
        update_hash!(
            h,
            (hash_type & SIGHASH_ANYONECANPAY) == 0
                && (hash_type & SIGHASH_MASK) != SIGHASH_SINGLE
                && (hash_type & SIGHASH_MASK) != SIGHASH_NONE,
            digests.transparent.sequence_digest
        );

        if (hash_type & SIGHASH_MASK) != SIGHASH_SINGLE
            && (hash_type & SIGHASH_MASK) != SIGHASH_NONE
        {
            h.0.update(digests.transparent.outputs_digest.as_bytes());
        } else if (hash_type & SIGHASH_MASK) == SIGHASH_SINGLE {
            let output = match signable_input {
                SignableInput::Transparent(input) => {
                    transparent.and_then(|b| b.single_output(*input.index()))
                }
                _ => None,
            };
            h.0.update(output.as_ref().map_or(&[0; 32], |hash| hash.as_bytes()));
        } else {
            h.0.update(&[0; 32]);
        };

        h.0.update(
            digests
                .joinsplits
                .as_ref()
                .map_or(&[0; 32][..], |d| d.as_bytes()),
        );

        if tx.version.has_sapling() {
            h.0.update(
                digests
                    .sapling_spends
                    .as_ref()
                    .map_or(&[0; 32][..], |d| d.as_bytes()),
            );
            h.0.update(
                digests
                    .sapling_outputs
                    .as_ref()
                    .map_or(&[0; 32][..], |d| d.as_bytes()),
            );
        }
        h.0.update(&tx.lock_time.to_le_bytes());
        h.0.update(&u32::from(tx.expiry_height).to_le_bytes());
        if tx.version.has_sapling() {
            h.0.update(&sapling_balance.to_i64_le_bytes());
        }
        h.0.update(&u32::from(hash_type).to_le_bytes());

        match signable_input {
            SignableInput::Shielded => (),
            SignableInput::Transparent(input) => {
                write_outpoint(&mut h, input.prevout()).unwrap();
                write_script(&mut h, input.script_code()).unwrap();
                h.write_all(&input.value().to_i64_le_bytes()).unwrap();
                h.write_all(&input.sequence().to_le_bytes()).unwrap();
            }
        }

        h.finalize()
    } else {
        panic!("Signature hashing for pre-overwinter transactions is not supported.")
    }
}

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
pub(crate) fn zip143_digests<B: Bundles>(tx: &TransactionData<B>) -> Zip143Digests<Blake2bHash>
where
    B::Transparent: super::parts::TransparentSigningPart,
    B::Sprout: SproutV3SigningPart,
    B::Sapling: SaplingV4SigningPart,
{
    let transparent = tx
        .transparent_bundle()
        .map(|b| TransparentSigningData::new::<B::Transparent>(b, tx.version()).unwrap());
    zip143_digests_precomputed(tx, transparent.as_ref()).unwrap()
}

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
pub(crate) fn v4_signature_hash<B: Bundles>(
    tx: &TransactionData<B>,
    signable_input: &SignableInput<'_>,
    digests: &Zip143Digests<Blake2bHash>,
) -> Blake2bHash
where
    B::Transparent: super::parts::TransparentSigningPart,
    B::Sapling: super::parts::ShieldedBalance<super::SaplingBundle<B>>,
{
    let transparent = tx
        .transparent_bundle()
        .map(|b| TransparentSigningData::new::<B::Transparent>(b, tx.version()).unwrap());
    v4_signature_hash_precomputed(
        tx,
        signable_input,
        digests,
        transparent.as_ref(),
        tx.sapling_bundle().map_or_else(
            ZatBalance::zero,
            <B::Sapling as super::parts::ShieldedBalance<_>>::value_balance,
        ),
    )
}
