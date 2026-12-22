use alloc::{collections::BTreeMap, vec::Vec};
use core::convert::TryFrom;

use ::transparent::bundle as transparent;
use blake2b_simd::{Hash as Blake2bHash, Params};
use corez::io::Write;
use zcash_encoding::CompactSize;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::Zatoshis,
};

use super::{
    IronwoodBundle, OrchardBundle, SaplingBundle, TransactionDigest, TransparentBundle,
    TransparentDigests, TxId, TxVersion, Zip244Digests,
    bytes::{
        CoinbaseBundleBytes, LegacyTransparentBundleBytes, OrchardActionBytes, OrchardBundleBytes,
        SaplingBundleBytes, SaplingOutputBytes, TransparentAuthBytes, TransparentOutputBytes,
        TransparentOutputValueBytes, V7OrchardAuthBytes, V7OrchardBundleBytes, V7SaplingAuthBytes,
        V7SaplingBundleBytes, ValuePoolDeltaBytes, transparent::TransparentEffectsBytes,
    },
    components::transparent::write_script,
    parts::{
        AuthDigest, BundleContext, Bundles, ShieldedEffectDigest, Transparent,
        TransparentEffectDigest, TransparentEffects,
    },
    uninterpreted,
    zip248::{
        BUNDLE_DIGEST_LENGTH, BundleDigestProvider, BundleId, BundleType, BundleVariant,
        V7DigestError,
    },
};
use crate::encoding::{StateWrite, WriteBytesExt};

#[cfg(feature = "orchard")]
use ::orchard::{
    ValuePool,
    bundle::{self as orchard, TxVersion as OrchardTxVersion},
};
#[cfg(all(test, feature = "sapling", feature = "orchard"))]
use ::sapling::bundle::SpendDescription;
#[cfg(any(feature = "sapling", feature = "orchard"))]
use zcash_protocol::value::ZatBalance;
#[cfg(feature = "sapling")]
use {::sapling::bundle::OutputDescription, ff::PrimeField};

mod bundle_digests;

/// TxId tree root personalization
const ZCASH_TX_PERSONALIZATION_PREFIX: &[u8; 12] = b"ZcashTxHash_";

// TxId level 1 node personalization
const ZCASH_HEADERS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdHeadersHash";
pub(crate) const ZCASH_TRANSPARENT_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdTranspaHash";
const ZCASH_SAPLING_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSaplingHash";

// TxId transparent level 2 node personalization
pub(crate) const ZCASH_PREVOUTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdPrevoutHash";
/// ZIP 248 commitment to the serialized PQ effecting lists.
const ZCASH_PQ_EFFECTS_PERSONALIZATION: &[u8; 16] = b"ZTxIdPqTrnspHash";
/// ZIP 248 commitment to the PQ authorizing records.
const ZCASH_PQ_AUTH_PERSONALIZATION: &[u8; 16] = b"ZTxAuthPqTrnHash";
pub(crate) const ZCASH_SEQUENCE_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSequencHash";
pub(crate) const ZCASH_OUTPUTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdOutputsHash";

// TxId sapling level 2 node personalization
const ZCASH_SAPLING_SPENDS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSSpendsHash";
const ZCASH_SAPLING_SPENDS_COMPACT_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSSpendCHash";
const ZCASH_SAPLING_SPENDS_NONCOMPACT_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSSpendNHash";
const ZCASH_SAPLING_SPENDS_V6_NONCOMPACT_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSSpendNH_v6";

const ZCASH_SAPLING_OUTPUTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSOutputHash";
const ZCASH_SAPLING_OUTPUTS_COMPACT_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSOutC__Hash";
const ZCASH_SAPLING_OUTPUTS_MEMOS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSOutM__Hash";
const ZCASH_SAPLING_OUTPUTS_NONCOMPACT_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSOutN__Hash";

pub(crate) const ZCASH_AUTH_PERSONALIZATION_PREFIX: &[u8; 12] = b"ZTxAuthHash_";
const ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxAuthTransHash";
const ZCASH_SAPLING_SIGS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxAuthSapliHash";
const ZCASH_SAPLING_V6_SIGS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxAuthSapliH_v6";

/// Selects the personalization for the Sapling spends non-compact digest.
///
/// [ZIP 244 §T.3a.ii] and [ZIP 229]'s v5 form hash `cv || anchor || rk` per
/// spend under `ZTxIdSSpendNHash`. ZIP 229's v6 digest, which ZIP 248 §T.3.2a.ii
/// adopts for v7, hashes `cv || rk` under `ZTxIdSSpendNH_v6`, because the
/// anchor is authorizing data from v6 onward.
///
/// [ZIP 229]: https://zips.z.cash/zip-0229
/// [ZIP 244 §T.3a.ii]: https://zips.z.cash/zip-0244#t-3a-ii-sapling-spends-noncompact-digest
/// [ZIP 248 §T.3.2a.ii]: https://zips.z.cash/zip-0248#t-3-2a-ii-sapling-spends-noncompact-digest
fn sapling_spends_noncompact_personalization(version: TxVersion) -> &'static [u8; 16] {
    match version {
        TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 | TxVersion::V5 => {
            ZCASH_SAPLING_SPENDS_NONCOMPACT_HASH_PERSONALIZATION
        }
        TxVersion::V6 => ZCASH_SAPLING_SPENDS_V6_NONCOMPACT_HASH_PERSONALIZATION,
        TxVersion::V7 => ZCASH_SAPLING_SPENDS_V6_NONCOMPACT_HASH_PERSONALIZATION,
    }
}

fn sapling_auth_personalization(version: TxVersion) -> &'static [u8; 16] {
    match version {
        TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 | TxVersion::V5 => {
            ZCASH_SAPLING_SIGS_HASH_PERSONALIZATION
        }
        TxVersion::V6 => ZCASH_SAPLING_V6_SIGS_HASH_PERSONALIZATION,
        // Unreachable for v7, whose authorizing data commitment is built by
        // `hash_v7_sapling_auth` under `ZTxAuthSapliH_v7`.
        TxVersion::V7 => ZCASH_V7_SAPLING_AUTH_HASH_PERSONALIZATION,
    }
}

fn sapling_auth_includes_anchor(version: TxVersion) -> bool {
    match version {
        TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 | TxVersion::V5 => false,
        TxVersion::V6 => true,
        TxVersion::V7 => true,
    }
}

/// Selects the `(value pool, orchard tx version)` pair identifying the
/// `BundleCommitmentDomain` used for Orchard-slot commitments in the given
/// transaction version. The value pool here is only used for empty-bundle
/// commitments (which hash no flags); present bundles compute their commitments
/// from the `BundleVersion` each bundle carries.
#[cfg(feature = "orchard")]
fn orchard_commitment_domain(version: TxVersion) -> (ValuePool, OrchardTxVersion) {
    match version {
        TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 | TxVersion::V5 => {
            (ValuePool::Orchard, OrchardTxVersion::V5)
        }
        TxVersion::V6 => (ValuePool::Orchard, OrchardTxVersion::V6),
        TxVersion::V7 => (ValuePool::Orchard, OrchardTxVersion::V6),
    }
}

#[cfg(feature = "orchard")]
fn ironwood_v6_domain() -> (ValuePool, OrchardTxVersion) {
    (ValuePool::Ironwood, OrchardTxVersion::V6)
}

// ZIP 248 v7-specific personalization strings
//
// The Sapling and Orchard digests are personalized differently from their
// ZIP 244 counterparts because what they hash has changed: the value balance
// moved to `value_pool_deltas_digest`, and the anchor moved from the effecting
// data to the authorizing data.
/// The v7 common-header digest domain, excluding the transparent lock time.
const ZCASH_V7_HEADERS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdHeadersH_v7";
/// The v7 transparent effects domain, including lock time exactly when inputs exist.
const ZCASH_V7_TRANSPARENT_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdTranspaH_v7";
/// The v7 transparent authorizing data domain, distinct from the v5/v6 `scriptSig` digest domain.
const ZCASH_V7_TRANSPARENT_AUTH_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxAuthTransH_v7";
pub(crate) const ZCASH_V7_VP_DELTAS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdVPDeltaHash";
const ZCASH_V7_COINBASE_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdCoinbasHash";
const ZCASH_V7_SAPLING_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdSaplingH_v7";
const ZCASH_V7_SAPLING_AUTH_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxAuthSapliH_v7";
const ZCASH_V7_ORCHARD_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdOrchardH_v7";
const ZCASH_V7_ORCHARD_AUTH_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxAuthOrchaH_v7";
const ZCASH_V7_IRONWOOD_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdIronwd_Hash";
const ZCASH_V7_IRONWOOD_AUTH_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxAuthIrnwdHash";
pub(crate) const ZCASH_V7_EFFECTS_BUNDLES_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdEffBnd_Hash";
pub(crate) const ZCASH_V7_AUTH_BUNDLES_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxAuthBnd__Hash";

pub(crate) fn hasher(personal: &[u8; 16]) -> StateWrite {
    StateWrite(
        Params::new()
            .hash_length(BUNDLE_DIGEST_LENGTH)
            .personal(personal)
            .to_state(),
    )
}

/// Builds the 16-byte BLAKE2b personalization used for txid and sighash
/// top-level hashes: `"ZcashTxHash_" || LE32(consensus_branch_id)`.
pub(crate) fn tx_hash_personalization(consensus_branch_id: BranchId) -> [u8; 16] {
    tx_hash_personalization_raw(consensus_branch_id.into())
}

/// Builds the 16-byte BLAKE2b personalization used for txid and sighash
/// top-level hashes from a raw `nConsensusBranchId` value:
/// `"ZcashTxHash_" || LE32(consensus_branch_id)`.
///
/// The raw form is used where the branch ID is committed to verbatim, without
/// requiring it to name a branch this implementation recognizes.
pub(crate) fn tx_hash_personalization_raw(consensus_branch_id: u32) -> [u8; 16] {
    let mut personal = [0; 16];
    personal[..12].copy_from_slice(ZCASH_TX_PERSONALIZATION_PREFIX);
    (&mut personal[12..])
        .write_u32_le(consensus_branch_id)
        .unwrap();
    personal
}

/// The fields of a Sapling spend that the effects digest commits to.
///
/// `anchor` is only committed to by v5 and earlier effects digests. From v6
/// onward the anchor is authorizing data and is committed to by the auth
/// digest instead, but the field remains part of this struct in every
/// transaction version because the types are shared.
pub(crate) struct SaplingSpendDigestParts {
    pub cv: [u8; 32],
    pub nullifier: [u8; 32],
    pub anchor: Option<[u8; 32]>,
    pub rk: [u8; 32],
}

/// Implements [ZIP 244 section T.3a](https://zips.z.cash/zip-0244#t-3a-sapling-spends-digest);
/// the v6 variant is specified in [ZIP 229](https://zips.z.cash/zip-0229), and
/// the v7 variant in [ZIP 248 §T.3.2a](https://zips.z.cash/zip-0248#t-3-2a-sapling-spends-digest).
///
/// Write disjoint parts of each Sapling shielded spend to a pair of hashes:
/// * \[nullifier*\] - personalized with ZCASH_SAPLING_SPENDS_COMPACT_HASH_PERSONALIZATION
/// * \[(cv, anchor, rk)*\] for v5 and earlier transactions (v4 is not handled
///   here), personalized with ZCASH_SAPLING_SPENDS_NONCOMPACT_HASH_PERSONALIZATION
/// * \[(cv, rk)*\] for v6 and v7 transactions, personalized with
///   ZCASH_SAPLING_SPENDS_V6_NONCOMPACT_HASH_PERSONALIZATION
///
/// Then, hash these together personalized by ZCASH_SAPLING_SPENDS_HASH_PERSONALIZATION
pub(crate) fn hash_sapling_spends_parts(
    version: TxVersion,
    spends: impl IntoIterator<Item = SaplingSpendDigestParts>,
) -> Result<Blake2bHash, V7DigestError> {
    let mut h = hasher(ZCASH_SAPLING_SPENDS_HASH_PERSONALIZATION);
    let mut ch = hasher(ZCASH_SAPLING_SPENDS_COMPACT_HASH_PERSONALIZATION);
    let mut nh = hasher(sapling_spends_noncompact_personalization(version));
    let mut any = false;
    for spend in spends {
        any = true;
        // we build the hash of nullifiers separately for compact blocks.
        ch.write_all(&spend.nullifier).unwrap();

        nh.write_all(&spend.cv).unwrap();
        // [ZIP 248 §T.3.2a.ii]: the bundle-wide anchor is authorizing data from
        // v6 onward, so the non-compact spends digest only hashes it for v5 and
        // earlier, where ZIP 244 put it in the effecting data.
        let write_anchor = match version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 | TxVersion::V5 => true,
            TxVersion::V6 => false,
            TxVersion::V7 => false,
        };
        if write_anchor {
            nh.write_all(&spend.anchor.ok_or(V7DigestError::MissingEffectingAnchor)?)
                .unwrap();
        }
        nh.write_all(&spend.rk).unwrap();
    }

    if any {
        h.write_all(ch.finalize().as_bytes()).unwrap();
        h.write_all(nh.finalize().as_bytes()).unwrap();
    }
    Ok(h.finalize())
}

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
pub(crate) fn hash_sapling_spends<A: sapling::bundle::Authorization>(
    version: TxVersion,
    shielded_spends: &[SpendDescription<A>],
) -> Blake2bHash {
    hash_sapling_spends_parts(
        version,
        shielded_spends
            .iter()
            .map(|s_spend| SaplingSpendDigestParts {
                cv: s_spend.cv().to_bytes(),
                nullifier: s_spend.nullifier().0,
                anchor: Into::<Option<jubjub::Base>>::into(*s_spend.anchor())
                    .map(|anchor| anchor.to_repr()),
                rk: <[u8; 32]>::from(*s_spend.rk()),
            }),
    )
    .expect("test spends carry effecting anchors")
}

/// The fields of a Sapling output that the effects digest commits to.
pub(crate) struct SaplingOutputDigestParts {
    pub cv: [u8; 32],
    pub cmu: [u8; 32],
    pub ephemeral_key: [u8; 32],
    pub enc_ciphertext: [u8; 580],
    pub out_ciphertext: [u8; 80],
}

/// Implements [ZIP 244 section T.3b](https://zips.z.cash/zip-0244#t-3b-sapling-outputs-digest)
///
/// Write disjoint parts of each Sapling shielded output as 3 separate hashes:
/// * \[(cmu, epk, enc_ciphertext\[..52\])*\] personalized with ZCASH_SAPLING_OUTPUTS_COMPACT_HASH_PERSONALIZATION
/// * \[enc_ciphertext\[52..564\]*\] (memo ciphertexts) personalized with ZCASH_SAPLING_OUTPUTS_MEMOS_HASH_PERSONALIZATION
/// * \[(cv, enc_ciphertext\[564..\], out_ciphertext)*\] personalized with ZCASH_SAPLING_OUTPUTS_NONCOMPACT_HASH_PERSONALIZATION
///
/// Then, hash these together personalized with ZCASH_SAPLING_OUTPUTS_HASH_PERSONALIZATION
pub(crate) fn hash_sapling_outputs_parts(
    outputs: impl IntoIterator<Item = SaplingOutputDigestParts>,
) -> Blake2bHash {
    let mut h = hasher(ZCASH_SAPLING_OUTPUTS_HASH_PERSONALIZATION);
    let mut ch = hasher(ZCASH_SAPLING_OUTPUTS_COMPACT_HASH_PERSONALIZATION);
    let mut mh = hasher(ZCASH_SAPLING_OUTPUTS_MEMOS_HASH_PERSONALIZATION);
    let mut nh = hasher(ZCASH_SAPLING_OUTPUTS_NONCOMPACT_HASH_PERSONALIZATION);
    let mut any = false;
    for output in outputs {
        any = true;
        ch.write_all(&output.cmu).unwrap();
        ch.write_all(&output.ephemeral_key).unwrap();
        ch.write_all(&output.enc_ciphertext[..52]).unwrap();

        mh.write_all(&output.enc_ciphertext[52..564]).unwrap();

        nh.write_all(&output.cv).unwrap();
        nh.write_all(&output.enc_ciphertext[564..]).unwrap();
        nh.write_all(&output.out_ciphertext).unwrap();
    }

    if any {
        h.write_all(ch.finalize().as_bytes()).unwrap();
        h.write_all(mh.finalize().as_bytes()).unwrap();
        h.write_all(nh.finalize().as_bytes()).unwrap();
    }
    h.finalize()
}

#[cfg(feature = "sapling")]
fn sapling_output_parts<A>(s_out: &OutputDescription<A>) -> SaplingOutputDigestParts {
    SaplingOutputDigestParts {
        cv: s_out.cv().to_bytes(),
        cmu: s_out.cmu().to_bytes(),
        ephemeral_key: s_out.ephemeral_key().0,
        enc_ciphertext: *s_out.enc_ciphertext(),
        out_ciphertext: *s_out.out_ciphertext(),
    }
}

/// The txid commits to the hash of all transparent outputs. The
/// prevout and sequence_hash components of txid
fn transparent_digests<A: transparent::Authorization>(
    bundle: &transparent::Bundle<A, Zatoshis>,
) -> TransparentDigests<Blake2bHash> {
    transparent_digests_from_effects::<Transparent<A>>(bundle)
}

fn transparent_digests_from_effects<P: TransparentEffects>(
    bundle: &P::Bundle,
) -> TransparentDigests<Blake2bHash> {
    let mut prevouts = hasher(ZCASH_PREVOUTS_HASH_PERSONALIZATION);
    let mut sequences = hasher(ZCASH_SEQUENCE_HASH_PERSONALIZATION);
    for input in P::legacy_input_effects(bundle) {
        input.prevout().write(&mut prevouts).unwrap();
        sequences.write_u32_le(input.sequence()).unwrap();
    }
    let mut outputs = hasher(ZCASH_OUTPUTS_HASH_PERSONALIZATION);
    for (value, script) in P::legacy_outputs(bundle) {
        TransparentOutputBytes::write_components(
            &mut outputs,
            TransparentOutputValueBytes::from_i64(i64::from_le_bytes(value.to_i64_le_bytes())),
            script,
        )
        .expect("validated transparent output encodes to the hasher");
    }
    TransparentDigests::from_parts(
        prevouts.finalize(),
        sequences.finalize(),
        outputs.finalize(),
    )
}

/// Implements [ZIP 244 section T.1](https://zips.z.cash/zip-0244#t-1-header-digest)
fn hash_header_txid_data(
    version: TxVersion,
    // we commit to the consensus branch ID with the header
    consensus_branch_id: BranchId,
    lock_time: u32,
    expiry_height: BlockHeight,
) -> Blake2bHash {
    let mut h = hasher(ZCASH_HEADERS_HASH_PERSONALIZATION);

    h.write_u32_le(version.header()).unwrap();
    h.write_u32_le(version.version_group_id()).unwrap();
    h.write_u32_le(consensus_branch_id.into()).unwrap();
    h.write_u32_le(lock_time).unwrap();
    h.write_u32_le(expiry_height.into()).unwrap();

    h.finalize()
}

/// Implements [ZIP 244 section T.2](https://zips.z.cash/zip-0244#t-2-transparent-digest)
pub(crate) fn hash_transparent_txid_data(
    t_digests: Option<&TransparentDigests<Blake2bHash>>,
) -> Blake2bHash {
    let mut h = hasher(ZCASH_TRANSPARENT_HASH_PERSONALIZATION);
    if let Some(d) = t_digests {
        h.write_all(d.prevouts_digest.as_bytes()).unwrap();
        h.write_all(d.sequence_digest.as_bytes()).unwrap();
        h.write_all(d.outputs_digest.as_bytes()).unwrap();
    }
    h.finalize()
}

/// Implements [ZIP 244 section T.3](https://zips.z.cash/zip-0244#t-3-sapling-digest);
/// for v6 transactions the Sapling digest follows
/// [ZIP 229](https://zips.z.cash/zip-0229).
#[cfg(feature = "sapling")]
pub(crate) fn hash_sapling_txid_data<A: sapling::bundle::Authorization>(
    version: TxVersion,
    bundle: &sapling::Bundle<A, ZatBalance>,
) -> Result<Blake2bHash, V7DigestError> {
    hash_sapling_effects_parts(
        version,
        i64::from(*bundle.value_balance()),
        bundle
            .shielded_spends()
            .iter()
            .map(|spend| SaplingSpendDigestParts {
                cv: spend.cv().to_bytes(),
                nullifier: spend.nullifier().0,
                anchor: Into::<Option<jubjub::Base>>::into(*spend.anchor())
                    .map(|anchor| anchor.to_repr()),
                rk: (*spend.rk()).into(),
            }),
        bundle.shielded_outputs().iter().map(sapling_output_parts),
    )
}

fn hash_sapling_txid_empty() -> Blake2bHash {
    hasher(ZCASH_SAPLING_HASH_PERSONALIZATION).finalize()
}

// ---------------------------------------------------------------------------
// ZIP 248 v7-specific digest functions
// ---------------------------------------------------------------------------

/// Implements [ZIP 248 §T.1](https://zips.z.cash/zip-0248#t-1-header-digest).
///
/// Value pool deltas, including the fee and ZIP 233 amount, are committed
/// separately by [ZIP 248 §T.2](https://zips.z.cash/zip-0248#t-2-value-pool-deltas-digest).
///
/// Fields committed: `header || nVersionGroupId || nConsensusBranchId ||
/// nExpiryHeight`.
///
/// `nConsensusBranchId` is committed as its raw little-endian wire value, so a
/// transaction on a branch this implementation does not recognize still has a
/// well-defined header digest.
pub(crate) fn hash_v7_header(
    version: TxVersion,
    consensus_branch_id: u32,
    expiry_height: BlockHeight,
) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_HEADERS_HASH_PERSONALIZATION);
    h.write_u32_le(version.header()).unwrap();
    h.write_u32_le(version.version_group_id()).unwrap();
    // The consensus branch ID is committed here so that the txid is
    // chain-specific, preventing replay across forks.
    h.write_u32_le(consensus_branch_id).unwrap();
    h.write_u32_le(expiry_height.into()).unwrap();
    h.finalize()
}

/// Implements [ZIP 248 §T.2](https://zips.z.cash/zip-0248#t-2-value-pool-deltas-digest).
///
/// Hashes every value-pool delta entry -- both known pool types (transparent,
/// sapling, orchard) and any unknown/future pool types the transaction may
/// carry -- into a single digest.
///
/// `ValuePoolDeltas::to_wire_entries` is the key piece: it emits known and
/// unknown entries in `bundleType` canonical order so that every implementation
/// produces an identical byte sequence regardless of insertion order. This
/// canonicalization is critical because the digest must be deterministic for
/// txid stability -- two implementations that parse the same wire bytes must
/// always compute the same digest.
///
/// Each entry is serialized as `bundleType || bundleVariant || value` using the
/// wire encoding (`compactSize` for type/variant, then an 8-byte little-endian
/// signed value).
pub(crate) fn hash_v7_value_pool_deltas(vp: &super::zip248::ValuePoolDeltas) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_VP_DELTAS_HASH_PERSONALIZATION);
    for entry in vp.to_wire_entries() {
        entry.write(&mut h).unwrap();
    }
    h.finalize()
}

/// Implements [ZIP 248 §T.3.1](https://zips.z.cash/zip-0248#t-3-1-coinbase-effects-digest).
///
/// Hashes the coinbase bundle's effecting data in its field encoding: the block
/// height, the block subsidy, the deposit count and each CompactSize lockbox
/// identifier and little-endian value, the length-prefixed `coinbaseData`, the miner-signal count and
/// entries, and the poll digest when the signals are nonempty. The zero signal
/// count is committed even when there are no signals.
///
/// Unlike the other per-bundle digests there is no empty-bundle sentinel: a
/// transaction that has no coinbase bundle contributes no entry for it to
/// `effects_bundles_digest` at all.
pub(crate) fn hash_v7_coinbase_effects(bundle: &super::zip248::CoinbaseBundle) -> Blake2bHash {
    hash_v7_coinbase_fields(&super::bytes::CoinbaseBundleBytes::from(bundle))
}

/// Hashes a coinbase bundle's field encoding into a fresh personalized hasher.
fn hash_v7_coinbase_fields(bundle: &super::bytes::CoinbaseBundleBytes) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_COINBASE_HASH_PERSONALIZATION);
    bundle
        .write(&mut h)
        .expect("writing to a hasher is infallible");
    h.finalize()
}

/// Implements [ZIP 248 §T.3.2](https://zips.z.cash/zip-0248#t-3-2-sapling-effects-digest).
///
/// Produces `spends_digest || outputs_digest`.
///
/// # Correctness
///
/// `valueBalanceSapling` is deliberately NOT included here, even though the
/// analogous [ZIP 244 §T.3](https://zips.z.cash/zip-0244#t-3-sapling-digest)
/// `hash_sapling_txid_data` does include it. In v7, all value-balance
/// fields live in the value-pool-deltas digest
/// ([ZIP 248 §T.2](https://zips.z.cash/zip-0248#t-2-value-pool-deltas-digest))
/// so they are committed exactly once rather than being split across per-
/// bundle digests. Including `valueBalanceSapling` here would double-commit
/// and create a consensus mismatch with the spec.
///
/// `anchorSapling` is likewise excluded from the bundle-level digest: it is
/// authorizing data in v7 and is committed by [`hash_v7_sapling_auth`]. Nor
/// does the per-spend non-compact digest hash it, since v7 adopts the v6 form
/// (see [`hash_sapling_spends_parts`]).
#[cfg(feature = "sapling")]
fn hash_v7_sapling_effects<A: sapling::bundle::Authorization>(
    bundle: &sapling::Bundle<A, ZatBalance>,
) -> Blake2bHash {
    hash_sapling_effects_parts(
        TxVersion::V7,
        i64::from(*bundle.value_balance()),
        bundle
            .shielded_spends()
            .iter()
            .map(|spend| SaplingSpendDigestParts {
                cv: spend.cv().to_bytes(),
                nullifier: spend.nullifier().0,
                anchor: None,
                rk: (*spend.rk()).into(),
            }),
        bundle.shielded_outputs().iter().map(sapling_output_parts),
    )
    .expect("version 7 does not commit to anchors")
}

pub(crate) fn hash_sapling_effects_parts(
    version: TxVersion,
    value_balance: i64,
    spends: impl IntoIterator<Item = SaplingSpendDigestParts>,
    outputs: impl IntoIterator<Item = SaplingOutputDigestParts>,
) -> Result<Blake2bHash, V7DigestError> {
    let mut spends = spends.into_iter().peekable();
    let mut outputs = outputs.into_iter().peekable();
    let is_v7 = version == TxVersion::V7;
    let personalization = if is_v7 {
        ZCASH_V7_SAPLING_HASH_PERSONALIZATION
    } else {
        ZCASH_SAPLING_HASH_PERSONALIZATION
    };
    let mut h = hasher(personalization);
    if spends.peek().is_some() || outputs.peek().is_some() {
        h.write_all(hash_sapling_spends_parts(version, spends)?.as_bytes())
            .unwrap();
        h.write_all(hash_sapling_outputs_parts(outputs).as_bytes())
            .unwrap();
        if !is_v7 {
            h.write_all(&value_balance.to_le_bytes()).unwrap();
        }
    }
    Ok(h.finalize())
}

/// Implements [ZIP 248 §T.3.3](https://zips.z.cash/zip-0248#t-3-3-orchard-effects-digest).
///
/// Produces `actions_compact || actions_memos || actions_noncompact ||
/// flags`, mirroring the structure of
/// [ZIP 244's orchard digest](https://zips.z.cash/zip-0244#t-4-orchard-digest)
/// but without `valueBalanceOrchard`.
///
/// # Correctness
///
/// Neither `valueBalanceOrchard` nor `anchorOrchard` is included -- the same
/// rationale as for sapling (see [`hash_v7_sapling_effects`]). All value
/// balances are committed once in the value-pool-deltas digest
/// ([ZIP 248 §T.2](https://zips.z.cash/zip-0248#t-2-value-pool-deltas-digest)),
/// and the anchor is committed by [`hash_v7_orchard_auth`].
///
/// We cannot reuse the orchard crate's `commitment()` / `hash_bundle_txid_data`
/// because those implement the ZIP 244 form which includes `valueBalanceOrchard`
/// and the anchor.
/// Instead we re-derive the per-action sub-hashes inline using the same
/// BLAKE2b personalizations so the sub-digests are byte-identical to
/// ZIP 244 -- only the final composition differs (no value balance appended).
#[cfg(feature = "orchard")]
fn hash_v7_orchard_effects(
    bundle: &orchard::Bundle<impl orchard::Authorization, ZatBalance>,
) -> Blake2bHash {
    hash_v7_orchard_protocol_effects(bundle, &ORCHARD_POOL_PERSONALIZATIONS)
}

/// Implements [ZIP 248 §T.3.4](https://zips.z.cash/zip-0248#t-3-4-ironwood-effects-digest).
///
/// The Ironwood bundle uses the same effecting data encoding as the Orchard
/// bundle, so its digest is computed exactly as `orchard_effects_digest` is,
/// with each personalization string replaced by its Ironwood counterpart.
/// The strings differ so that the digest of a bundle acting on one pool
/// cannot be reused as the digest of a bundle acting on the other.
#[cfg(feature = "orchard")]
pub(crate) fn hash_v7_ironwood_effects(
    bundle: &orchard::Bundle<impl orchard::Authorization, ZatBalance>,
) -> Blake2bHash {
    hash_v7_orchard_protocol_effects(bundle, &IRONWOOD_POOL_PERSONALIZATIONS)
}

/// The BLAKE2b personalizations of one Orchard protocol pool's digests.
///
/// The *Orchard pool* and the *Ironwood pool* are acted on by bundle types
/// that share an encoding, and so share a digest shape; only these strings
/// distinguish them.
struct OrchardPoolPersonalizations {
    effects: &'static [u8; 16],
    actions_compact: &'static [u8; 16],
    actions_memos: &'static [u8; 16],
    actions_noncompact: &'static [u8; 16],
    auth: &'static [u8; 16],
}

const ORCHARD_POOL_PERSONALIZATIONS: OrchardPoolPersonalizations = OrchardPoolPersonalizations {
    effects: ZCASH_V7_ORCHARD_HASH_PERSONALIZATION,
    actions_compact: b"ZTxIdOrcActCHash",
    actions_memos: b"ZTxIdOrcActMHash",
    actions_noncompact: b"ZTxIdOrcActNHash",
    auth: ZCASH_V7_ORCHARD_AUTH_HASH_PERSONALIZATION,
};

// [ZIP 248 §T.3.4]: the Ironwood child digests keep the v6 personalizations
// for their inputs, which are unchanged from ZIP 229; the effects root uses
// its own string.
const ZCASH_V7_IRONWOOD_ACTIONS_COMPACT_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdIrnActCH_v6";
const ZCASH_V7_IRONWOOD_ACTIONS_MEMOS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdIrnActMH_v6";
const ZCASH_V7_IRONWOOD_ACTIONS_NONCOMPACT_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdIrnActNH_v6";

const IRONWOOD_POOL_PERSONALIZATIONS: OrchardPoolPersonalizations = OrchardPoolPersonalizations {
    effects: ZCASH_V7_IRONWOOD_HASH_PERSONALIZATION,
    actions_compact: ZCASH_V7_IRONWOOD_ACTIONS_COMPACT_HASH_PERSONALIZATION,
    actions_memos: ZCASH_V7_IRONWOOD_ACTIONS_MEMOS_HASH_PERSONALIZATION,
    actions_noncompact: ZCASH_V7_IRONWOOD_ACTIONS_NONCOMPACT_HASH_PERSONALIZATION,
    auth: ZCASH_V7_IRONWOOD_AUTH_HASH_PERSONALIZATION,
};

const ORCHARD_V5_PERSONALIZATIONS: OrchardPoolPersonalizations = OrchardPoolPersonalizations {
    effects: b"ZTxIdOrchardHash",
    auth: b"ZTxAuthOrchaHash",
    ..ORCHARD_POOL_PERSONALIZATIONS
};

const ORCHARD_V6_PERSONALIZATIONS: OrchardPoolPersonalizations = OrchardPoolPersonalizations {
    effects: b"ZTxIdOrchardH_v6",
    auth: b"ZTxAuthOrchaH_v6",
    ..ORCHARD_POOL_PERSONALIZATIONS
};

const IRONWOOD_V6_PERSONALIZATIONS: OrchardPoolPersonalizations = OrchardPoolPersonalizations {
    effects: b"ZTxIdIronwd_H_v6",
    auth: b"ZTxAuthIrnwdH_v6",
    ..IRONWOOD_POOL_PERSONALIZATIONS
};

fn orchard_personalizations(version: TxVersion) -> &'static OrchardPoolPersonalizations {
    match version {
        TxVersion::V7 => &ORCHARD_POOL_PERSONALIZATIONS,
        TxVersion::V6 => &ORCHARD_V6_PERSONALIZATIONS,
        _ => &ORCHARD_V5_PERSONALIZATIONS,
    }
}

/// The fields of an Orchard-protocol action that the effects digest commits to.
pub(crate) struct OrchardActionDigestParts {
    pub cv: [u8; 32],
    pub nullifier: [u8; 32],
    pub rk: [u8; 32],
    pub cmx: [u8; 32],
    pub ephemeral_key: [u8; 32],
    pub enc_ciphertext: [u8; 580],
    pub out_ciphertext: [u8; 80],
}

fn hash_orchard_actions_parts(
    actions: impl IntoIterator<Item = OrchardActionDigestParts>,
    flags: u8,
    personalizations: &OrchardPoolPersonalizations,
) -> StateWrite {
    let mut h = hasher(personalizations.effects);

    // Per ZIP 248 §T.3.3: the three sub-hashes partition each action's fields
    // into compact (lightweight-client-relevant), memo, and non-compact groups,
    // exactly as ZIP 244 does. The orchard crate's `hash_bundle_txid_data` is
    // the ZIP 244 form and includes valueBalanceOrchard, so we cannot delegate
    // to it and must re-implement the sub-hashes here.
    let mut compact_h = hasher(personalizations.actions_compact);
    let mut memos_h = hasher(personalizations.actions_memos);
    let mut noncompact_h = hasher(personalizations.actions_noncompact);
    let mut any = false;

    for action in actions {
        any = true;
        // Compact fields: these are the minimum needed by light clients
        // to trial-decrypt and identify relevant transactions.
        compact_h.write_all(&action.nullifier).unwrap();
        compact_h.write_all(&action.cmx).unwrap();
        compact_h.write_all(&action.ephemeral_key).unwrap();
        compact_h.write_all(&action.enc_ciphertext[..52]).unwrap();

        // Memo field: the encrypted memo portion of enc_ciphertext,
        // separated so that memo-trimming nodes can omit it.
        memos_h.write_all(&action.enc_ciphertext[52..564]).unwrap();

        // Non-compact fields: value commitment, re-randomized key, the
        // remainder of enc_ciphertext, and the out_ciphertext. These are
        // only needed for full verification.
        noncompact_h.write_all(&action.cv).unwrap();
        noncompact_h.write_all(&action.rk).unwrap();
        noncompact_h
            .write_all(&action.enc_ciphertext[564..])
            .unwrap();
        noncompact_h.write_all(&action.out_ciphertext).unwrap();
    }

    if any {
        h.write_all(compact_h.finalize().as_bytes()).unwrap();
        h.write_all(memos_h.finalize().as_bytes()).unwrap();
        h.write_all(noncompact_h.finalize().as_bytes()).unwrap();
        // The flags byte follows the three sub-digests.
        h.write_all(&[flags]).unwrap();
    }
    h
}

#[cfg(feature = "orchard")]
fn hash_v7_orchard_protocol_effects(
    bundle: &orchard::Bundle<impl orchard::Authorization, ZatBalance>,
    personalizations: &OrchardPoolPersonalizations,
) -> Blake2bHash {
    hash_orchard_actions_parts(
        bundle.actions().iter().map(typed_orchard_action_parts),
        bundle.flag_byte(),
        personalizations,
    )
    .finalize()
}

#[cfg(feature = "orchard")]
pub(crate) fn hash_orchard_txid_data(
    version: TxVersion,
    pool: ValuePool,
    bundle: &orchard::Bundle<impl orchard::Authorization, ZatBalance>,
) -> Result<Blake2bHash, V7DigestError> {
    if version == TxVersion::V7 {
        return Ok(match pool {
            ValuePool::Orchard => hash_v7_orchard_effects(bundle),
            ValuePool::Ironwood => hash_v7_ironwood_effects(bundle),
        });
    }
    let (_, tx_version) = match pool {
        ValuePool::Orchard => orchard_commitment_domain(version),
        ValuePool::Ironwood if version == TxVersion::V6 => ironwood_v6_domain(),
        ValuePool::Ironwood => return Err(V7DigestError::EffectsVersionMismatch),
    };
    bundle
        .commitment(tx_version)
        .map(|commitment| commitment.0)
        .map_err(|error| match error {
            ::orchard::bundle::CommitmentError::MissingAnchor => {
                V7DigestError::MissingEffectingAnchor
            }
            _ => V7DigestError::EffectsVersionMismatch,
        })
}

#[cfg(feature = "orchard")]
fn typed_orchard_action_parts<A>(action: &::orchard::Action<A>) -> OrchardActionDigestParts {
    OrchardActionDigestParts {
        cv: action.cv_net().to_bytes(),
        nullifier: action.nullifier().to_bytes(),
        rk: action.rk().into(),
        cmx: action.cmx().to_bytes(),
        ephemeral_key: action.encrypted_note().epk_bytes,
        enc_ciphertext: action.encrypted_note().enc_ciphertext.0,
        out_ciphertext: action.encrypted_note().out_ciphertext,
    }
}

/// Implements [ZIP 248 §A.1.0](https://zips.z.cash/zip-0248#a-1-0-transparent-auth-digest).
///
/// Hashes, for each legacy transparent input, the `TransparentSighashInfo` field
/// encoding followed by the `scriptSig` field encoding (a `compactSize`-
/// prefixed byte array). When either input list is nonempty, the hash input then
/// ends with `pq_auth_digest` (A.1.0c). That digest is a BLAKE2b-256 hash, with
/// personalization `ZTxAuthPqTrnHash`, of the same two field encodings for each
/// PQ input. When there are no transparent inputs, this function returns
/// `BLAKE2b-256("ZTxAuthTransH_v7", [])`.
///
/// The `sighashInfo` prefix (`[0x01, 0x00]`) is
/// prepended to every input's scriptSig so that the auth digest commits to
/// the sighash variant in use. This enables future sighash variants to be
/// introduced without ambiguity -- a verifier can always determine which
/// sighash algorithm was used to produce each signature. Without this
/// prefix, a transaction produced under sighash v1 could be confused with
/// one produced under v0 (if such a version were ever defined).
pub(crate) fn hash_v7_transparent_auth(
    transparent_bundle: Option<&transparent::Bundle<transparent::Authorized, Zatoshis>>,
) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_TRANSPARENT_AUTH_HASH_PERSONALIZATION);
    if let Some(bundle) = transparent_bundle {
        for txin in bundle.vin() {
            super::bytes::TransparentInputAuthBytes::write_v0(&mut h, txin.script_sig())
                .expect("infallible");
        }
        if bundle.has_inputs() {
            let mut pq = hasher(ZCASH_PQ_AUTH_PERSONALIZATION);
            for input in bundle.pq_inputs() {
                super::bytes::TransparentInputAuthBytes::write_v0(&mut pq, input.script_sig())
                    .expect("infallible");
            }
            h.write_all(pq.finalize().as_bytes()).expect("infallible");
        }
    }
    h.finalize()
}

/// Implements [ZIP 248 §A.1.2](https://zips.z.cash/zip-0248#a-1-2-sapling-auth-digest).
///
/// Hashes the anchor (when there are spends), the spend proofs, the spend-auth
/// signatures (each wrapped as a sighash variant 0 `SaplingSignature`), the
/// output proofs, and the binding signature (also as a `SaplingSignature`).
/// When there are no spends and no outputs, returns
/// `BLAKE2b-256("ZTxAuthSapliH_v7", [])`.
///
/// The ordering follows the spec: all spend proofs first, then all spend-auth
/// signatures (each prefixed with `sighashInfo`), then all output proofs,
/// and finally the binding signature (also prefixed with `sighashInfo`).
/// Grouping proofs separately from signatures allows a verifier to batch-
/// verify all Groth16 proofs in one pass without interleaving signature
/// checks -- a significant performance win for nodes processing blocks.
#[cfg(feature = "sapling")]
fn hash_v7_sapling_auth(
    sapling_bundle: Option<&sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>,
) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_SAPLING_AUTH_HASH_PERSONALIZATION);
    if let Some(bundle) = sapling_bundle {
        // [ZIP 248 §A.1.2a]: anchorSapling, present iff the bundle has spends.
        // All spends share one anchor, so the first spend carries it.
        if let Some(spend) = bundle.shielded_spends().first() {
            h.write_all(spend.anchor().to_repr().as_ref())
                .expect("infallible");
        }
        // [ZIP 248 §A.1.2b]: all spend proofs, concatenated. Proofs are
        // grouped first so batch verification can process them contiguously.
        for spend in bundle.shielded_spends() {
            h.write_all(spend.zkproof()).expect("infallible");
        }
        // [ZIP 248 §A.1.2c]: each spend-auth signature, prefixed with
        // sighashInfo to bind it to sighash variant 0.
        for spend in bundle.shielded_spends() {
            h.write_all(super::zip248::V7_SIGHASH_V0_INFO_WIRE)
                .expect("infallible");
            h.write_all(&<[u8; 64]>::from(*spend.spend_auth_sig()))
                .expect("infallible");
        }
        // [ZIP 248 §A.1.2d]: all output proofs, concatenated.
        for output in bundle.shielded_outputs() {
            h.write_all(output.zkproof()).expect("infallible");
        }
        // [ZIP 248 §A.1.2e]: binding signature, prefixed with sighashInfo.
        // Only present when the bundle has at least one spend or output,
        // because an empty bundle has no value flow to bind.
        if !(bundle.shielded_spends().is_empty() && bundle.shielded_outputs().is_empty()) {
            h.write_all(super::zip248::V7_SIGHASH_V0_INFO_WIRE)
                .expect("infallible");
            h.write_all(&<[u8; 64]>::from(bundle.authorization().binding_sig))
                .expect("infallible");
        }
    }
    h.finalize()
}

/// Implements [ZIP 248 §A.1.3](https://zips.z.cash/zip-0248#a-1-3-orchard-auth-digest).
///
/// Hashes `anchorOrchard`, the aggregated Halo 2 proof bytes, then each
/// per-action spend-auth signature wrapped as a sighash variant 0
/// `OrchardSignature`, then the binding signature (also as an
/// `OrchardSignature`). When there are no actions, returns
/// `BLAKE2b-256("ZTxAuthOrchaH_v7", [])`.
#[cfg(feature = "orchard")]
fn hash_v7_orchard_auth(
    orchard_bundle: Option<&orchard::Bundle<orchard::Authorized, ZatBalance>>,
) -> Blake2bHash {
    hash_v7_orchard_protocol_auth(orchard_bundle, &ORCHARD_POOL_PERSONALIZATIONS)
}

/// Implements [ZIP 248 §A.1.4](https://zips.z.cash/zip-0248#a-1-4-ironwood-auth-digest).
///
/// Computed over the Ironwood bundle's authorizing data exactly as
/// `orchard_auth_digest` is, including its commitment to the anchor, with the
/// `ZTxAuthIrnwdHash` personalization in place of `ZTxAuthOrchaH_v7`.
#[cfg(feature = "orchard")]
fn hash_v7_ironwood_auth(
    ironwood_bundle: Option<&orchard::Bundle<orchard::Authorized, ZatBalance>>,
) -> Blake2bHash {
    hash_v7_orchard_protocol_auth(ironwood_bundle, &IRONWOOD_POOL_PERSONALIZATIONS)
}

#[cfg(feature = "orchard")]
fn hash_v7_orchard_protocol_auth(
    orchard_bundle: Option<&orchard::Bundle<orchard::Authorized, ZatBalance>>,
    personalizations: &OrchardPoolPersonalizations,
) -> Blake2bHash {
    let mut h = hasher(personalizations.auth);
    if let Some(bundle) = orchard_bundle {
        // [ZIP 248 §A.1.3a]: anchorOrchard.
        h.write_all(&bundle.anchor().to_bytes())
            .expect("infallible");
        // [ZIP 248 §A.1.3b]: the single aggregated proof for all actions.
        h.write_all(bundle.authorization().proof().as_ref())
            .expect("infallible");
        // [ZIP 248 §A.1.3c]: each per-action spend-auth signature, prefixed
        // with sighashInfo to bind it to sighash variant 0.
        for action in bundle.actions().iter() {
            h.write_all(super::zip248::V7_SIGHASH_V0_INFO_WIRE)
                .expect("infallible");
            h.write_all(&<[u8; 64]>::from(action.authorization()))
                .expect("infallible");
        }
        // [ZIP 248 §A.1.3d]: binding signature, also prefixed with sighashInfo.
        h.write_all(super::zip248::V7_SIGHASH_V0_INFO_WIRE)
            .expect("infallible");
        h.write_all(&<[u8; 64]>::from(
            bundle.authorization().binding_signature(),
        ))
        .expect("infallible");
    }
    h.finalize()
}

/// Hashes a sequence of tagged per-bundle digests under the given personalization.
///
/// Each entry is serialized as:
///   `compactSize(bundleType) || compactSize(bundleVariant) || digest`
///
/// This "tagged-entry" pattern allows the digest to be extensible: unknown
/// bundle types from future network upgrades are hashed with the same
/// `(bundleType, bundleVariant, digest)` structure as known types. As long
/// as entries are provided in strictly increasing `(bundleType, bundleVariant)`
/// order (which the caller must guarantee), the digest is canonical and
/// forward-compatible.
///
/// Entries use raw `u64` wire values rather than an enum so that unknown
/// bundle types can participate in the digest without requiring code changes.
fn hash_v7_tagged_bundle_digests<'a, I>(personalization: &[u8; 16], entries: I) -> Blake2bHash
where
    I: IntoIterator<Item = ((u64, u64), &'a Blake2bHash)>,
{
    let mut h = hasher(personalization);
    for ((bt, bv), digest) in entries {
        // Each tagged entry: bundleType || bundleVariant || 32-byte digest.
        // bundleType and bundleVariant are compactSize-encoded so that small
        // values (all currently defined types) use a single byte each.
        // Infallible: writing to a hasher cannot fail, and both keys are
        // within the compactSize range by construction.
        CompactSize::write(&mut h, bt as usize).expect("wire key is in range");
        CompactSize::write(&mut h, bv as usize).expect("wire key is in range");
        h.write_all(digest.as_bytes()).expect("infallible");
    }
    h.finalize()
}

/// v7 effects bundles digest per ZIP 248 §T.3 `effects_bundles_digest`.
pub(crate) fn hash_v7_effects_bundles<'a, I>(entries: I) -> Blake2bHash
where
    I: IntoIterator<Item = ((u64, u64), &'a Blake2bHash)>,
{
    hash_v7_tagged_bundle_digests(ZCASH_V7_EFFECTS_BUNDLES_HASH_PERSONALIZATION, entries)
}

/// v7 auth bundles digest per ZIP 248 §A.1 `auth_bundles_digest`.
pub(crate) fn hash_v7_auth_bundles<'a, I>(entries: I) -> Blake2bHash
where
    I: IntoIterator<Item = ((u64, u64), &'a Blake2bHash)>,
{
    hash_v7_tagged_bundle_digests(ZCASH_V7_AUTH_BUNDLES_HASH_PERSONALIZATION, entries)
}

// ---------------------------------------------------------------------------
// Byte-level v7 digest leaves
//
// These compute the same leaves as the typed functions above, but from the
// byte-layer bundle representations. They share the personalizations and the
// Sapling/Orchard leaf helpers so that the two paths cannot drift.
// ---------------------------------------------------------------------------

/// [ZIP 248 §T.2](https://zips.z.cash/zip-0248#t-2-value-pool-deltas-digest)
/// over the byte-layer value pool delta entries.
pub(crate) fn hash_v7_value_pool_deltas_bytes(entries: &[ValuePoolDeltaBytes]) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_VP_DELTAS_HASH_PERSONALIZATION);
    for entry in entries {
        entry
            .write(&mut h)
            .expect("writing to a hasher is infallible");
    }
    h.finalize()
}

/// The transparent effect sub-digests of a byte-layer bundle.
///
/// The bundle's outputs must have passed wire encoding validation.
pub(crate) fn transparent_digests_bytes(
    bundle: &TransparentEffectsBytes,
) -> TransparentDigests<Blake2bHash> {
    let mut prevouts = hasher(ZCASH_PREVOUTS_HASH_PERSONALIZATION);
    let mut sequences = hasher(ZCASH_SEQUENCE_HASH_PERSONALIZATION);
    for input in bundle.inputs() {
        input
            .prevout()
            .write(&mut prevouts)
            .expect("writing to a hasher is infallible");
        sequences
            .write_u32_le(input.sequence())
            .expect("writing to a hasher is infallible");
    }

    let mut outputs = hasher(ZCASH_OUTPUTS_HASH_PERSONALIZATION);
    for output in bundle.outputs() {
        output
            .write(&mut outputs)
            .expect("validated transparent output encodes to the hasher");
    }

    let mut pq = hasher(ZCASH_PQ_EFFECTS_PERSONALIZATION);
    bundle
        .write_pq(&mut pq)
        .expect("writing to a hasher is infallible");
    TransparentDigests::from_v7_parts(
        prevouts.finalize(),
        sequences.finalize(),
        outputs.finalize(),
        pq.finalize(),
        bundle.has_inputs().then_some(bundle.lock_time()),
    )
}

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
fn legacy_transparent_digests_bytes(
    bundle: &LegacyTransparentBundleBytes,
) -> TransparentDigests<Blake2bHash> {
    let mut prevouts = hasher(ZCASH_PREVOUTS_HASH_PERSONALIZATION);
    let mut sequences = hasher(ZCASH_SEQUENCE_HASH_PERSONALIZATION);
    for input in bundle.inputs() {
        input.prevout().write(&mut prevouts).unwrap();
        sequences.write_u32_le(input.sequence()).unwrap();
    }
    let mut outputs = hasher(ZCASH_OUTPUTS_HASH_PERSONALIZATION);
    for output in bundle.outputs() {
        output.write(&mut outputs).unwrap();
    }
    TransparentDigests::from_parts(
        prevouts.finalize(),
        sequences.finalize(),
        outputs.finalize(),
    )
}

fn legacy_transparent_auth_bytes(bundle: &LegacyTransparentBundleBytes) -> Blake2bHash {
    let mut h = hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION);
    for input in bundle.inputs() {
        input.script_sig().write(&mut h).unwrap();
    }
    h.finalize()
}

/// [ZIP 248 §T.3.0](https://zips.z.cash/zip-0248#t-3-0-transparent_effects_digest)
/// over a byte-layer transparent bundle.
pub(crate) fn hash_v7_transparent_effects_bytes(bundle: &TransparentEffectsBytes) -> Blake2bHash {
    hash_v7_transparent_effects(&transparent_digests_bytes(bundle))
        .expect("V7 byte-layer digests include the PQ effects commitment")
}

/// Hashes the v7 transparent sub-digests and its conditional lock time.
fn hash_v7_transparent_effects(digests: &TransparentDigests<Blake2bHash>) -> Option<Blake2bHash> {
    let mut h = hasher(ZCASH_V7_TRANSPARENT_HASH_PERSONALIZATION);
    h.write_all(digests.prevouts_digest.as_bytes()).unwrap();
    h.write_all(digests.sequence_digest.as_bytes()).unwrap();
    h.write_all(digests.outputs_digest.as_bytes()).unwrap();
    h.write_all(digests.pq_effects_digest?.as_bytes()).unwrap();
    if let Some(lock_time) = digests.lock_time {
        h.write_u32_le(lock_time).unwrap();
    }
    Some(h.finalize())
}

/// [ZIP 248 §T.3.1](https://zips.z.cash/zip-0248#t-3-1-coinbase-effects-digest)
/// over a byte-layer coinbase bundle.
///
/// Shares the field encoding with the typed digest: the whole bundle is written
/// through [`CoinbaseBundleBytes::write`](super::bytes::CoinbaseBundleBytes::write),
/// including the miner signals and the conditional poll digest.
pub(crate) fn hash_v7_coinbase_effects_bytes(bundle: &CoinbaseBundleBytes) -> Blake2bHash {
    hash_v7_coinbase_fields(bundle)
}

/// [ZIP 248 §T.3.2](https://zips.z.cash/zip-0248#t-3-2-sapling-effects-digest)
/// over a byte-layer Sapling bundle.
pub(crate) fn hash_v7_sapling_effects_bytes(bundle: &V7SaplingBundleBytes) -> Blake2bHash {
    hash_sapling_effects_parts(
        TxVersion::V7,
        0,
        bundle.spends().iter().map(|spend| SaplingSpendDigestParts {
            cv: *spend.cv(),
            nullifier: *spend.nullifier(),
            // The anchor is authorizing data in v7 and does not take part
            // in the effects digest.
            anchor: None,
            rk: *spend.rk(),
        }),
        bundle.outputs().iter().map(sapling_output_parts_bytes),
    )
    .expect("version 7 does not commit to anchors")
}

fn sapling_output_parts_bytes(output: &SaplingOutputBytes) -> SaplingOutputDigestParts {
    SaplingOutputDigestParts {
        cv: *output.cv(),
        cmu: *output.cmu(),
        ephemeral_key: *output.ephemeral_key(),
        enc_ciphertext: *output.enc_ciphertext(),
        out_ciphertext: *output.out_ciphertext(),
    }
}

fn legacy_sapling_effects_bytes(
    version: TxVersion,
    bundle: &SaplingBundleBytes,
) -> Result<Blake2bHash, V7DigestError> {
    hash_sapling_effects_parts(
        version,
        bundle.value_balance(),
        bundle.spends().iter().map(|spend| SaplingSpendDigestParts {
            cv: *spend.cv(),
            nullifier: *spend.nullifier(),
            anchor: bundle.anchor().copied(),
            rk: *spend.rk(),
        }),
        bundle.outputs().iter().map(sapling_output_parts_bytes),
    )
}

fn legacy_sapling_auth_bytes(version: TxVersion, bundle: &SaplingBundleBytes) -> Blake2bHash {
    let mut h = hasher(sapling_auth_personalization(version));
    for proof in bundle.spend_proofs() {
        h.write_all(proof).unwrap();
    }
    for sig in bundle.spend_auth_sigs() {
        h.write_all(sig).unwrap();
    }
    for proof in bundle.output_proofs() {
        h.write_all(proof).unwrap();
    }
    if let Some(sig) = bundle.binding_sig() {
        h.write_all(sig).unwrap();
    }
    if sapling_auth_includes_anchor(version)
        && let Some(anchor) = bundle.anchor()
    {
        h.write_all(anchor).unwrap();
    }
    h.finalize()
}

/// [ZIP 248 §T.3.3](https://zips.z.cash/zip-0248#t-3-3-orchard-effects-digest)
/// over a byte-layer Orchard bundle.
pub(crate) fn hash_v7_orchard_effects_bytes(bundle: &V7OrchardBundleBytes) -> Blake2bHash {
    hash_orchard_actions_parts(
        bundle.actions().iter().map(orchard_action_parts),
        bundle.flags(),
        &ORCHARD_POOL_PERSONALIZATIONS,
    )
    .finalize()
}

/// [ZIP 248 §T.3.4](https://zips.z.cash/zip-0248#t-3-4-ironwood-effects-digest)
/// over a byte-layer Ironwood bundle.
pub(crate) fn hash_v7_ironwood_effects_bytes(bundle: &V7OrchardBundleBytes) -> Blake2bHash {
    hash_orchard_actions_parts(
        bundle.actions().iter().map(orchard_action_parts),
        bundle.flags(),
        &IRONWOOD_POOL_PERSONALIZATIONS,
    )
    .finalize()
}

fn legacy_orchard_effects_bytes(
    version: TxVersion,
    ironwood: bool,
    bundle: &OrchardBundleBytes,
) -> Blake2bHash {
    let personalizations = if ironwood {
        &IRONWOOD_V6_PERSONALIZATIONS
    } else {
        orchard_personalizations(version)
    };
    let mut h = hash_orchard_actions_parts(
        bundle.actions().iter().map(orchard_action_parts),
        bundle.flags(),
        personalizations,
    );
    h.write_all(&bundle.value_balance().to_le_bytes()).unwrap();
    if version == TxVersion::V5 {
        h.write_all(bundle.anchor()).unwrap();
    }
    h.finalize()
}

fn legacy_orchard_auth_bytes(
    version: TxVersion,
    ironwood: bool,
    bundle: &OrchardBundleBytes,
) -> Blake2bHash {
    let personalizations = if ironwood {
        &IRONWOOD_V6_PERSONALIZATIONS
    } else {
        orchard_personalizations(version)
    };
    let mut h = hasher(personalizations.auth);
    h.write_all(bundle.proof()).unwrap();
    for sig in bundle.spend_auth_sigs() {
        h.write_all(sig).unwrap();
    }
    h.write_all(bundle.binding_sig()).unwrap();
    if version == TxVersion::V6 {
        h.write_all(bundle.anchor()).unwrap();
    }
    h.finalize()
}

fn orchard_action_parts(action: &OrchardActionBytes) -> OrchardActionDigestParts {
    OrchardActionDigestParts {
        cv: *action.cv(),
        nullifier: *action.nullifier(),
        rk: *action.rk(),
        cmx: *action.cmx(),
        ephemeral_key: *action.ephemeral_key(),
        enc_ciphertext: *action.enc_ciphertext(),
        out_ciphertext: *action.out_ciphertext(),
    }
}

/// [ZIP 248 §A.1.0](https://zips.z.cash/zip-0248#a-1-0-transparent-auth-digest)
/// over a byte-layer transparent bundle that has passed wire encoding validation.
pub(crate) fn hash_v7_transparent_auth_bytes(bundle: &TransparentAuthBytes) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_TRANSPARENT_AUTH_HASH_PERSONALIZATION);
    for input in bundle.inputs() {
        input
            .sighash_info()
            .write(&mut h)
            .expect("validated sighash information encodes to the hasher");
        input
            .script_sig()
            .write(&mut h)
            .expect("validated transparent script encodes to the hasher");
    }
    let mut pq = hasher(ZCASH_PQ_AUTH_PERSONALIZATION);
    for input in bundle.pq_inputs() {
        input
            .write(&mut pq)
            .expect("writing to a hasher is infallible");
    }
    h.write_all(pq.finalize().as_bytes())
        .expect("writing to a hasher is infallible");
    h.finalize()
}

/// [ZIP 248 §A.1.2](https://zips.z.cash/zip-0248#a-1-2-sapling-auth-digest)
/// over a byte-layer Sapling bundle.
pub(crate) fn hash_v7_sapling_auth_bytes(bundle: &V7SaplingAuthBytes) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_SAPLING_AUTH_HASH_PERSONALIZATION);
    if let Some(anchor) = bundle.anchor() {
        h.write_all(anchor)
            .expect("writing to a hasher is infallible");
    }
    for proof in bundle.spend_proofs() {
        h.write_all(proof)
            .expect("writing to a hasher is infallible");
    }
    for sig in bundle.spend_auth_sigs() {
        sig.sighash_info()
            .write(&mut h)
            .expect("writing to a hasher is infallible");
        h.write_all(sig.signature())
            .expect("writing to a hasher is infallible");
    }
    for proof in bundle.output_proofs() {
        h.write_all(proof)
            .expect("writing to a hasher is infallible");
    }
    if let Some(binding_sig) = bundle.binding_sig() {
        binding_sig
            .sighash_info()
            .write(&mut h)
            .expect("writing to a hasher is infallible");
        h.write_all(binding_sig.signature())
            .expect("writing to a hasher is infallible");
    }
    h.finalize()
}

/// [ZIP 248 §A.1.3](https://zips.z.cash/zip-0248#a-1-3-orchard-auth-digest)
/// over a byte-layer Orchard bundle.
pub(crate) fn hash_v7_orchard_auth_bytes(bundle: &V7OrchardAuthBytes) -> Blake2bHash {
    hash_v7_orchard_protocol_auth_bytes(bundle, &ORCHARD_POOL_PERSONALIZATIONS)
}

/// [ZIP 248 §A.1.4](https://zips.z.cash/zip-0248#a-1-4-ironwood-auth-digest)
/// over a byte-layer Ironwood bundle.
pub(crate) fn hash_v7_ironwood_auth_bytes(bundle: &V7OrchardAuthBytes) -> Blake2bHash {
    hash_v7_orchard_protocol_auth_bytes(bundle, &IRONWOOD_POOL_PERSONALIZATIONS)
}

fn hash_v7_orchard_protocol_auth_bytes(
    bundle: &V7OrchardAuthBytes,
    personalizations: &OrchardPoolPersonalizations,
) -> Blake2bHash {
    let mut h = hasher(personalizations.auth);
    if let Some(anchor) = bundle.anchor() {
        h.write_all(anchor)
            .expect("writing to a hasher is infallible");
    }
    h.write_all(bundle.proof())
        .expect("writing to a hasher is infallible");
    for sig in bundle.spend_auth_sigs() {
        sig.sighash_info()
            .write(&mut h)
            .expect("writing to a hasher is infallible");
        h.write_all(sig.signature())
            .expect("writing to a hasher is infallible");
    }
    if let Some(binding_sig) = bundle.binding_sig() {
        binding_sig
            .sighash_info()
            .write(&mut h)
            .expect("writing to a hasher is infallible");
        h.write_all(binding_sig.signature())
            .expect("writing to a hasher is infallible");
    }
    h.finalize()
}

// ---------------------------------------------------------------------------

/// A TransactionDigest implementation that commits to all of the effecting
/// data of a transaction to produce a nonmalleable transaction identifier.
///
/// This expects and relies upon the existence of canonical encodings for
/// each effecting component of a transaction.
///
/// This implements transaction ID digests for v5 transactions ([ZIP 244]), v6
/// transactions ([ZIP 229]), and v7 transactions ([ZIP 248]). It cannot be used
/// to compute the transaction ID for v4 or earlier transactions; those used
/// `SHA-256(SHA-256(tx_encoding))` and are malleable.
///
/// [ZIP 244]: https://zips.z.cash/zip-0244#txid-digest
/// [ZIP 229]: https://zips.z.cash/zip-0229#transactionidentifiersauthdigestsandsignaturedigests
/// [ZIP 248]: https://zips.z.cash/zip-0248#txid-digest
pub struct TxIdDigester;

impl<B: Bundles> TransactionDigest<B> for TxIdDigester
where
    B::Transparent: TransparentEffectDigest,
    B::Sapling: ShieldedEffectDigest<SaplingBundle<B>>,
    B::Orchard: ShieldedEffectDigest<OrchardBundle<B>>,
    B::Ironwood: ShieldedEffectDigest<IronwoodBundle<B>>,
{
    type HeaderDigest = Blake2bHash;
    type TransparentDigest = Option<TransparentDigests<Blake2bHash>>;
    type SaplingDigest = Option<Blake2bHash>;
    type OrchardDigest = Option<Blake2bHash>;
    type IronwoodDigest = Option<Blake2bHash>;
    type CoinbaseDigest = Option<Blake2bHash>;
    type ValuePoolDeltasDigest = Option<Blake2bHash>;
    type UnrecognizedBundleDigest = Vec<(BundleId, Blake2bHash)>;

    type Digest = Zip244Digests<Blake2bHash>;

    fn digest_header(
        &self,
        version: TxVersion,
        consensus_branch_id: BranchId,
        lock_time: u32,
        expiry_height: BlockHeight,
    ) -> Self::HeaderDigest {
        if version == TxVersion::V7 {
            return hash_v7_header(version, consensus_branch_id.into(), expiry_height);
        }
        hash_header_txid_data(version, consensus_branch_id, lock_time, expiry_height)
    }

    fn digest_transparent(
        &self,
        context: BundleContext,
        transparent_bundle: Option<&TransparentBundle<B>>,
    ) -> Result<Self::TransparentDigest, V7DigestError> {
        transparent_bundle
            .map(|bundle| B::Transparent::effect_digest(bundle, context))
            .transpose()
    }

    fn digest_sapling(
        &self,
        context: BundleContext,
        sapling_bundle: Option<&SaplingBundle<B>>,
    ) -> Result<Self::SaplingDigest, V7DigestError> {
        sapling_bundle
            .map(|bundle| B::Sapling::effect_digest(bundle, context))
            .transpose()
    }

    fn digest_orchard(
        &self,
        context: BundleContext,
        orchard_bundle: Option<&OrchardBundle<B>>,
    ) -> Result<Self::OrchardDigest, V7DigestError> {
        orchard_bundle
            .map(|bundle| B::Orchard::effect_digest(bundle, context))
            .transpose()
    }

    fn digest_ironwood(
        &self,
        context: BundleContext,
        ironwood_bundle: Option<&IronwoodBundle<B>>,
    ) -> Result<Self::IronwoodDigest, V7DigestError> {
        ironwood_bundle
            .map(|bundle| B::Ironwood::effect_digest(bundle, context))
            .transpose()
    }

    fn digest_coinbase(
        &self,
        version: TxVersion,
        coinbase_bundle: Option<&super::zip248::CoinbaseBundle>,
    ) -> Self::CoinbaseDigest {
        if version == TxVersion::V7 {
            coinbase_bundle.map(hash_v7_coinbase_effects)
        } else {
            None
        }
    }

    fn digest_value_pool_deltas(
        &self,
        version: TxVersion,
        value_pool_deltas: &super::zip248::ValuePoolDeltas,
    ) -> Self::ValuePoolDeltasDigest {
        (version == TxVersion::V7).then(|| hash_v7_value_pool_deltas(value_pool_deltas))
    }

    fn digest_unrecognized_bundles(
        &self,
        bundles: &BTreeMap<BundleType, uninterpreted::Bundle>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self::UnrecognizedBundleDigest, V7DigestError> {
        let mut digests = Vec::with_capacity(bundles.len());
        for bundle in bundles.values() {
            digests.push((bundle.id(), bundle.effects().effects_digest(provider)?));
        }
        Ok(digests)
    }

    #[allow(clippy::too_many_arguments)]
    fn combine(
        &self,
        header_digest: Self::HeaderDigest,
        transparent_digests: Self::TransparentDigest,
        sapling_digest: Self::SaplingDigest,
        orchard_digest: Self::OrchardDigest,
        ironwood_digest: Self::IronwoodDigest,
        coinbase_digest: Self::CoinbaseDigest,
        value_pool_deltas_digest: Self::ValuePoolDeltasDigest,
        unrecognized_bundle_digest: Self::UnrecognizedBundleDigest,
    ) -> Self::Digest {
        Zip244Digests {
            header_digest,
            transparent_digests,
            sapling_digest,
            orchard_digest,
            ironwood_digest,
            coinbase_digest,
            value_pool_deltas_digest,
            unknown_effect_digests: unrecognized_bundle_digest,
        }
    }
}

pub(crate) fn to_hash(
    txversion: TxVersion,
    consensus_branch_id: BranchId,
    header_digest: Blake2bHash,
    transparent_digest: Blake2bHash,
    sapling_digest: Option<Blake2bHash>,
    orchard_digest: Option<Blake2bHash>,
) -> Blake2bHash {
    let personal = tx_hash_personalization(consensus_branch_id);

    let mut h = hasher(&personal);
    h.write_all(header_digest.as_bytes()).unwrap();
    h.write_all(transparent_digest.as_bytes()).unwrap();
    h.write_all(
        sapling_digest
            .unwrap_or_else(hash_sapling_txid_empty)
            .as_bytes(),
    )
    .unwrap();
    h.write_all(
        orchard_digest
            .unwrap_or_else(|| hasher(orchard_personalizations(txversion).effects).finalize())
            .as_bytes(),
    )
    .unwrap();

    h.finalize()
}

pub(crate) fn to_hash_v6(
    consensus_branch_id: BranchId,
    header_digest: Blake2bHash,
    transparent_digest: Blake2bHash,
    sapling_digest: Option<Blake2bHash>,
    orchard_digest: Option<Blake2bHash>,
    ironwood_digest: Option<Blake2bHash>,
) -> Blake2bHash {
    let mut personal = [0; 16];
    personal[..12].copy_from_slice(ZCASH_TX_PERSONALIZATION_PREFIX);
    (&mut personal[12..])
        .write_u32_le(consensus_branch_id.into())
        .unwrap();

    let mut h = hasher(&personal);
    h.write_all(header_digest.as_bytes()).unwrap();
    h.write_all(transparent_digest.as_bytes()).unwrap();
    h.write_all(
        sapling_digest
            .unwrap_or_else(hash_sapling_txid_empty)
            .as_bytes(),
    )
    .unwrap();
    h.write_all(
        orchard_digest
            .unwrap_or_else(|| hasher(ORCHARD_V6_PERSONALIZATIONS.effects).finalize())
            .as_bytes(),
    )
    .unwrap();
    h.write_all(
        ironwood_digest
            .unwrap_or_else(|| hasher(IRONWOOD_V6_PERSONALIZATIONS.effects).finalize())
            .as_bytes(),
    )
    .unwrap();

    h.finalize()
}

/// Combines transaction component digests into a transaction ID.
///
/// Returns `None` if `txversion` is incompatible with `digests`.
/// A present V7 transparent bundle must include its PQ effects commitment.
///
/// V6 and later transactions include the Ironwood bundle digest as a separate
/// Orchard-shaped digest using Ironwood personalization. If any shielded bundle digest is
/// absent, this substitutes the protocol-defined empty bundle digest for that pool.
pub fn to_txid(
    txversion: TxVersion,
    consensus_branch_id: BranchId,
    digests: &Zip244Digests<Blake2bHash>,
) -> Option<TxId> {
    let txid_digest = match txversion {
        // These versions cannot produce a txid just from digests, because they use
        // SHA-256d over the entire tx encoding which is unavailable here.
        TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => return None,
        TxVersion::V5 => to_hash(
            txversion,
            consensus_branch_id,
            digests.header_digest,
            hash_transparent_txid_data(digests.transparent_digests.as_ref()),
            digests.sapling_digest,
            digests.orchard_digest,
        ),
        // v6 (ZIP 229) commits to the Ironwood bundle as a fourth
        // shielded digest alongside transparent, Sapling and Orchard.
        TxVersion::V6 => to_hash_v6(
            consensus_branch_id,
            digests.header_digest,
            hash_transparent_txid_data(digests.transparent_digests.as_ref()),
            digests.sapling_digest,
            digests.orchard_digest,
            digests.ironwood_digest,
        ),
        TxVersion::V7 => to_hash_v7(consensus_branch_id.into(), digests)?,
    };

    Some(TxId::from_bytes(
        <[u8; 32]>::try_from(txid_digest.as_bytes()).unwrap(),
    ))
}

/// Combines a version 7 transaction's digests into its transaction ID.
///
/// This is the domain-free subset of [`to_txid`]: it needs no shielded
/// protocol crate because the v7 digest tree is computed entirely from the
/// byte layer's digests.
pub(crate) fn to_txid_v7(consensus_branch_id: u32, digests: &Zip244Digests<Blake2bHash>) -> TxId {
    let txid_digest = to_hash_v7(consensus_branch_id, digests)
        .expect("V7 digests include value pool deltas and any applicable PQ effects commitment");
    TxId::from_bytes(<[u8; 32]>::try_from(txid_digest.as_bytes()).unwrap())
}

/// Implements [ZIP 248 §txid_digest](https://zips.z.cash/zip-0248#txid-digest).
///
/// Computes the v7 transaction ID as:
///   `BLAKE2b-256(personal, header_digest || vp_deltas_digest || effects_bundles_digest)`
///
/// This is a three-part Merkle-like tree:
///   1. **header_digest** ([ZIP 248 §T.1](https://zips.z.cash/zip-0248#t-1-header-digest)):
///      consensus metadata (version, branch id, expiry).
///   2. **vp_deltas_digest** ([ZIP 248 §T.2](https://zips.z.cash/zip-0248#t-2-value-pool-deltas-digest)):
///      all value-pool balance changes across every bundle.
///   3. **effects_bundles_digest** ([ZIP 248 §T.3](https://zips.z.cash/zip-0248#t-3-effects-bundles-digest)):
///      per-bundle effects (transparent, sapling, orchard, unknown),
///      each tagged with `(bundleType, bundleVariant)` for extensibility.
///
/// Personalization is `"ZcashTxHash_" || LE32(consensus_branch_id)`, the
/// same scheme as ZIP 244 so that txids are fork-specific. `consensus_branch_id`
/// is the raw `nConsensusBranchId` value, so a future branch's transaction can
/// be identified without naming the branch.
fn to_hash_v7(
    consensus_branch_id: u32,
    digests: &Zip244Digests<Blake2bHash>,
) -> Option<Blake2bHash> {
    let personal = tx_hash_personalization_raw(consensus_branch_id);

    // A v7 digest tree must include the value pool deltas digest. Only a tree
    // built for a v7 transaction (for example by `TxIdDigester`) has one, so a
    // tree assembled by hand without it cannot produce a v7 txid.
    let vp_deltas_digest = digests.value_pool_deltas_digest?;

    // The transparent digest is computed from its sub-digests (prevouts,
    // sequences, outputs) and only included in the tagged entries when the
    // transparent bundle is actually present.
    let transparent_digest = match &digests.transparent_digests {
        Some(transparent) => Some(hash_v7_transparent_effects(transparent)?),
        None => None,
    };

    // Merge known and unknown bundle digests in strictly increasing
    // (bundleType, bundleVariant) order, then hash them as tagged entries.
    let effects_bundles_digest = hash_v7_effects_bundles(v7_bundle_digest_entries(
        transparent_digest.as_ref(),
        digests.coinbase_digest.as_ref(),
        digests.sapling_digest.as_ref(),
        digests.orchard_digest.as_ref(),
        digests.ironwood_digest.as_ref(),
        &digests.unknown_effect_digests,
    ));

    // Final txid preimage: header || vp_deltas || effects_bundles.
    let mut h = hasher(&personal);
    h.write_all(digests.header_digest.as_bytes()).unwrap();
    h.write_all(vp_deltas_digest.as_bytes()).unwrap();
    h.write_all(effects_bundles_digest.as_bytes()).unwrap();
    Some(h.finalize())
}

/// Builds `((bundleType, bundleVariant), &Blake2bHash)` entries for a v7
/// per-bundle digest, merging typed bundle digests with retained byte-layer
/// bundle digests in strictly increasing `(bundleType, bundleVariant)` order.
///
/// Each bundle must occur in exactly one typed slot or retained entry.
///
/// Absent bundles (e.g. a transaction with no transparent component) are
/// simply omitted -- they do not contribute a zero-digest entry.
pub(crate) fn v7_bundle_digest_entries<'a>(
    transparent_digest: Option<&'a Blake2bHash>,
    coinbase_digest: Option<&'a Blake2bHash>,
    sapling_digest: Option<&'a Blake2bHash>,
    orchard_digest: Option<&'a Blake2bHash>,
    ironwood_digest: Option<&'a Blake2bHash>,
    retained: &'a [(BundleId, Blake2bHash)],
) -> Vec<((u64, u64), &'a Blake2bHash)> {
    let mut entries = Vec::new();
    // Known bundles, pushed in the natural order of their wire keys.
    if let Some(d) = transparent_digest {
        entries.push((
            BundleId::new(BundleType::TRANSPARENT, BundleVariant::DEFAULT).wire_key(),
            d,
        ));
    }
    if let Some(d) = coinbase_digest {
        entries.push((
            BundleId::new(BundleType::COINBASE, BundleVariant::DEFAULT).wire_key(),
            d,
        ));
    }
    if let Some(d) = sapling_digest {
        entries.push((
            BundleId::new(BundleType::SAPLING, BundleVariant::DEFAULT).wire_key(),
            d,
        ));
    }
    if let Some(d) = orchard_digest {
        entries.push((
            BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT).wire_key(),
            d,
        ));
    }
    if let Some(d) = ironwood_digest {
        entries.push((
            BundleId::new(BundleType::IRONWOOD, BundleVariant::DEFAULT).wire_key(),
            d,
        ));
    }
    // Retained entries carry their exact wire key, including non-default variants.
    for (key, digest) in retained {
        entries.push((key.wire_key(), digest));
    }
    // Sort to guarantee the strictly-increasing order required by ZIP 248.
    entries.sort_by_key(|(key, _)| *key);
    entries
}

/// Digester which constructs a digest of only the witness data.
/// This does not internally commit to the txid, so if that is
/// desired it should be done using the result of this digest
/// function.
///
/// For version 7 transactions this produces the [ZIP 248] authorizing-data
/// commitment ([§ A.1]), including each bundle's `sighashInfo` and the
/// bundle-tagged auth map. For earlier versions it produces the [ZIP 244] or
/// [ZIP 229] witness commitment.
///
/// The digester requires an authorizing digest capability in each applicable slot.
///
/// [ZIP 229]: https://zips.z.cash/zip-0229
/// [ZIP 244]: https://zips.z.cash/zip-0244
/// [ZIP 248]: https://zips.z.cash/zip-0248
/// [§ A.1]: https://zips.z.cash/zip-0248#a-1-auth_bundles_digest
pub struct BlockTxCommitmentDigester;

/// The pre-v7 transparent witness digest: every input's `scriptSig`.
fn transparent_witness_digest(
    transparent_bundle: Option<&transparent::Bundle<transparent::Authorized, Zatoshis>>,
) -> Blake2bHash {
    let mut h = hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION);
    if let Some(bundle) = transparent_bundle {
        for txin in bundle.vin() {
            write_script(&mut h, txin.script_sig()).unwrap();
        }
    }
    h.finalize()
}

/// The pre-v7 Sapling witness digest: proofs, spend auth sigs, and binding sig,
/// followed by the anchor from v6 onward.
#[cfg(feature = "sapling")]
fn sapling_witness_digest(
    version: TxVersion,
    sapling_bundle: Option<&sapling::Bundle<sapling::bundle::Authorized, ZatBalance>>,
) -> Blake2bHash {
    let mut h = hasher(sapling_auth_personalization(version));
    if let Some(bundle) = sapling_bundle {
        for spend in bundle.shielded_spends() {
            h.write_all(spend.zkproof()).unwrap();
        }

        for spend in bundle.shielded_spends() {
            h.write_all(&<[u8; 64]>::from(*spend.spend_auth_sig()))
                .unwrap();
        }

        for output in bundle.shielded_outputs() {
            h.write_all(output.zkproof()).unwrap();
        }

        h.write_all(&<[u8; 64]>::from(bundle.authorization().binding_sig))
            .unwrap();

        if sapling_auth_includes_anchor(version) && !bundle.shielded_spends().is_empty() {
            h.write_all(bundle.shielded_spends()[0].anchor().to_repr().as_ref())
                .unwrap();
        }
    }
    h.finalize()
}

impl<B: Bundles> TransactionDigest<B> for BlockTxCommitmentDigester
where
    B::Transparent: AuthDigest<TransparentBundle<B>>,
    B::Sapling: AuthDigest<SaplingBundle<B>>,
    B::Orchard: AuthDigest<OrchardBundle<B>>,
    B::Ironwood: AuthDigest<IronwoodBundle<B>>,
{
    /// We use the header digest to pass the transaction version and consensus
    /// branch ID into where they need to be used for personalization string
    /// construction.
    type HeaderDigest = (TxVersion, BranchId);
    type TransparentDigest = Option<Blake2bHash>;
    type SaplingDigest = Option<Blake2bHash>;
    type OrchardDigest = Option<Blake2bHash>;
    type IronwoodDigest = Option<Blake2bHash>;

    type Digest = Blake2bHash;
    /// The coinbase bundle has no authorizing data, so it contributes no entry.
    type CoinbaseDigest = ();
    type ValuePoolDeltasDigest = ();
    type UnrecognizedBundleDigest = Vec<(BundleId, Blake2bHash)>;

    fn digest_header(
        &self,
        version: TxVersion,
        consensus_branch_id: BranchId,
        _lock_time: u32,
        _expiry_height: BlockHeight,
    ) -> Self::HeaderDigest {
        (version, consensus_branch_id)
    }

    fn digest_transparent(
        &self,
        context: BundleContext,
        transparent_bundle: Option<&TransparentBundle<B>>,
    ) -> Result<Self::TransparentDigest, V7DigestError> {
        transparent_bundle
            .map(|bundle| B::Transparent::auth_digest(bundle, context))
            .transpose()
            .map(Option::flatten)
    }

    fn digest_sapling(
        &self,
        context: BundleContext,
        sapling_bundle: Option<&SaplingBundle<B>>,
    ) -> Result<Self::SaplingDigest, V7DigestError> {
        sapling_bundle
            .map(|bundle| B::Sapling::auth_digest(bundle, context))
            .transpose()
            .map(Option::flatten)
    }

    fn digest_orchard(
        &self,
        context: BundleContext,
        orchard_bundle: Option<&OrchardBundle<B>>,
    ) -> Result<Self::OrchardDigest, V7DigestError> {
        orchard_bundle
            .map(|bundle| B::Orchard::auth_digest(bundle, context))
            .transpose()
            .map(Option::flatten)
    }

    fn digest_ironwood(
        &self,
        context: BundleContext,
        ironwood_bundle: Option<&IronwoodBundle<B>>,
    ) -> Result<Self::IronwoodDigest, V7DigestError> {
        ironwood_bundle
            .map(|bundle| B::Ironwood::auth_digest(bundle, context))
            .transpose()
            .map(Option::flatten)
    }

    fn digest_coinbase(
        &self,
        _version: TxVersion,
        _coinbase_bundle: Option<&super::zip248::CoinbaseBundle>,
    ) -> Self::CoinbaseDigest {
    }

    fn digest_value_pool_deltas(
        &self,
        _version: TxVersion,
        _value_pool_deltas: &super::zip248::ValuePoolDeltas,
    ) -> Self::ValuePoolDeltasDigest {
    }

    fn digest_unrecognized_bundles(
        &self,
        bundles: &BTreeMap<BundleType, uninterpreted::Bundle>,
        provider: &impl BundleDigestProvider,
    ) -> Result<Self::UnrecognizedBundleDigest, V7DigestError> {
        let mut digests = Vec::with_capacity(bundles.len());
        for bundle in bundles.values().filter_map(uninterpreted::Bundle::auth) {
            digests.push((bundle.digest_key(), bundle.auth_digest(provider)?));
        }
        Ok(digests)
    }

    #[allow(clippy::too_many_arguments)]
    fn combine(
        &self,
        tx_context: Self::HeaderDigest,
        transparent_digest: Self::TransparentDigest,
        sapling_digest: Self::SaplingDigest,
        orchard_digest: Self::OrchardDigest,
        ironwood_digest: Self::IronwoodDigest,
        _coinbase_digest: Self::CoinbaseDigest,
        _value_pool_deltas_digest: Self::ValuePoolDeltasDigest,
        unrecognized_bundle_digest: Self::UnrecognizedBundleDigest,
    ) -> Self::Digest {
        let (txversion, consensus_branch_id) = tx_context;

        if txversion == TxVersion::V7 {
            // ZIP 248 §A.1: tagged bundle entries under the auth-bundles
            // personalization, then the branch-personalized outer hash.
            let auth_bundles_digest = hash_v7_auth_bundles(v7_bundle_digest_entries(
                transparent_digest.as_ref(),
                // The coinbase bundle has no authorizing data.
                None,
                sapling_digest.as_ref(),
                orchard_digest.as_ref(),
                ironwood_digest.as_ref(),
                &unrecognized_bundle_digest,
            ));

            let mut personal = [0; 16];
            personal[..12].copy_from_slice(ZCASH_AUTH_PERSONALIZATION_PREFIX);
            (&mut personal[12..])
                .write_u32_le(consensus_branch_id.into())
                .unwrap();

            let mut h = hasher(&personal);
            h.write_all(auth_bundles_digest.as_bytes()).unwrap();
            return h.finalize();
        }

        // Pre-v7: concatenate the per-protocol witness digests.
        let mut personal = [0; 16];
        personal[..12].copy_from_slice(ZCASH_AUTH_PERSONALIZATION_PREFIX);
        (&mut personal[12..])
            .write_u32_le(consensus_branch_id.into())
            .unwrap();

        let mut h = hasher(&personal);
        h.write_all(
            transparent_digest
                .unwrap_or_else(|| {
                    hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION).finalize()
                })
                .as_bytes(),
        )
        .unwrap();
        h.write_all(
            sapling_digest
                .unwrap_or_else(|| hasher(sapling_auth_personalization(txversion)).finalize())
                .as_bytes(),
        )
        .unwrap();
        h.write_all(
            orchard_digest
                .unwrap_or_else(|| hasher(orchard_personalizations(txversion).auth).finalize())
                .as_bytes(),
        )
        .unwrap();

        if txversion.has_ironwood() {
            h.write_all(
                ironwood_digest
                    .unwrap_or_else(|| hasher(IRONWOOD_V6_PERSONALIZATIONS.auth).finalize())
                    .as_bytes(),
            )
            .unwrap();
        }

        h.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ZCASH_SAPLING_SPENDS_NONCOMPACT_HASH_PERSONALIZATION,
        ZCASH_SAPLING_SPENDS_V6_NONCOMPACT_HASH_PERSONALIZATION,
        sapling_spends_noncompact_personalization,
    };
    use crate::transaction::TxVersion;

    #[cfg(feature = "orchard")]
    #[test]
    fn orchard_empty_domains_match_native_commitments() {
        for (pool, version, domains) in [
            (
                super::ValuePool::Orchard,
                super::OrchardTxVersion::V5,
                &super::ORCHARD_V5_PERSONALIZATIONS,
            ),
            (
                super::ValuePool::Orchard,
                super::OrchardTxVersion::V6,
                &super::ORCHARD_V6_PERSONALIZATIONS,
            ),
            (
                super::ValuePool::Ironwood,
                super::OrchardTxVersion::V6,
                &super::IRONWOOD_V6_PERSONALIZATIONS,
            ),
        ] {
            assert_eq!(
                super::hasher(domains.effects).finalize(),
                super::orchard::commitments::hash_bundle_txid_empty(pool, version).unwrap(),
            );
            assert_eq!(
                super::hasher(domains.auth).finalize(),
                super::orchard::commitments::hash_bundle_auth_empty(pool, version).unwrap(),
            );
        }
    }

    /// [ZIP 248 §T.3.2a.ii] hashes `cv || rk` per spend under ZIP 229's
    /// `ZTxIdSSpendNH_v6` personalization. Only v5 and earlier hash
    /// `cv || anchor || rk`, under ZIP 244's `ZTxIdSSpendNHash`.
    ///
    /// Selecting the wrong personalization for v7 produces a transaction
    /// identifier that no other implementation agrees with, and nothing else in
    /// the test suite can see it, so assert the mapping directly.
    ///
    /// [ZIP 229]: https://zips.z.cash/zip-0229
    /// [ZIP 244 §T.3a.ii]: https://zips.z.cash/zip-0244#t-3a-ii-sapling-spends-noncompact-digest
    /// [ZIP 248 §T.3.2a.ii]: https://zips.z.cash/zip-0248#t-3-2a-ii-sapling-spends-noncompact-digest
    #[test]
    fn sapling_spends_personalization_follows_the_transaction_version() {
        assert_eq!(
            sapling_spends_noncompact_personalization(TxVersion::V5),
            ZCASH_SAPLING_SPENDS_NONCOMPACT_HASH_PERSONALIZATION,
        );
        assert_eq!(
            sapling_spends_noncompact_personalization(TxVersion::V6),
            ZCASH_SAPLING_SPENDS_V6_NONCOMPACT_HASH_PERSONALIZATION,
        );
        assert_eq!(
            sapling_spends_noncompact_personalization(TxVersion::V7),
            ZCASH_SAPLING_SPENDS_V6_NONCOMPACT_HASH_PERSONALIZATION,
            "v7 hashes cv || rk, so it uses ZIP 229's Sapling spends personalization",
        );
    }
}

#[cfg(all(test, feature = "sapling", feature = "orchard"))]
mod digest_path_tests {
    use alloc::{collections::BTreeMap, vec, vec::Vec};

    use ::transparent::bundle::Bundle;
    use ::transparent::{
        address::Script,
        bundle::{OutPoint, TxIn, TxOut},
    };
    use zcash_protocol::{consensus::BranchId, value::Zatoshis};

    use super::{
        BlockTxCommitmentDigester, TxIdDigester, hash_v7_transparent_auth,
        hash_v7_transparent_effects_bytes, to_txid_v7, transparent_digests_bytes,
        transparent_witness_digest,
    };
    use crate::transaction::{
        Authorized, Transaction, TransactionData, TransactionDigest, TxVersion, V7ValidationError,
        bytes::{
            OrchardActionBytes, OrchardBundleBytes, OrchardSignatureBytes, SaplingSignatureBytes,
            SaplingSpendBytes, SighashInfo, TransactionBytes, TransparentEffectsBytes,
            TransparentOutputBytes, TransparentOutputValueBytes, TransparentScriptBytes,
            V7AuthBundleBytes, V7EffectBundleBytes, V7OrchardAuthBytes, V7OrchardBundleBytes,
            V7SaplingAuthBytes, V7SaplingBundleBytes, V7TransactionBodyBytes,
        },
        components::GROTH_PROOF_SIZE,
        parts::{BundleContext, NativeBundles},
        tests::data::zip_0244,
        uninterpreted,
        zip248::{SuppliedBundleDigests, ValuePoolDeltas},
    };

    fn context(version: TxVersion, slot: super::BundleType) -> BundleContext {
        BundleContext::new(
            version,
            BranchId::Nu8,
            super::BundleId::new(slot, super::BundleVariant::DEFAULT),
            0,
        )
    }

    #[test]
    fn v7_orchard_protocol_commitments_do_not_require_an_active_branch() {
        let branch = BranchId::Nu5;
        let fixture = zip_0244::make_test_vectors()
            .into_iter()
            .find_map(|vector| {
                TransactionBytes::read(&vector.tx[..])
                    .unwrap()
                    .body()
                    .as_v5()
                    .unwrap()
                    .orchard()
                    .cloned()
            })
            .unwrap();
        let wire = OrchardBundleBytes::from_parts(
            vec![fixture.actions()[0].clone()],
            fixture.flags(),
            0,
            *fixture.anchor(),
            vec![0; ::orchard::Proof::expected_proof_size(1)],
            vec![[0; 64]],
            [0; 64],
        )
        .unwrap();
        let orchard = wire
            .to_authorized(Some(::orchard::bundle::BundleVersion::orchard_v3()))
            .unwrap();
        let ironwood = wire
            .to_authorized(Some(::orchard::bundle::BundleVersion::ironwood_v3()))
            .unwrap();
        let native =
            TransactionData::<NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
                TxVersion::V7,
                branch,
                0,
                0.into(),
                ValuePoolDeltas::empty(),
                None,
                None,
                None,
                Some(orchard),
                Some(ironwood),
                None,
                Default::default(),
            )
            .unwrap();
        let bytes = native.to_bytes().unwrap();
        let effect_digests = native.txid_digests(&()).unwrap();
        assert_eq!(
            to_txid_v7(branch.into(), &effect_digests),
            bytes.v7_txid(&()).unwrap(),
        );
        assert_eq!(
            native.digest(BlockTxCommitmentDigester, &()).unwrap(),
            bytes.v7_auth_commitment(&()).unwrap(),
        );
        assert!(matches!(
            bytes.validate_v7(),
            Err(V7ValidationError::NotActivated { branch_id }) if branch_id == branch
        ));
    }

    #[test]
    fn legacy_byte_leaves_match_native_zip244_vectors() {
        let mut checked = [false; 3];
        for vector in zip_0244::make_test_vectors() {
            let tx = Transaction::<NativeBundles<Authorized>>::read(&vector.tx[..], BranchId::Nu5)
                .unwrap();
            let raw = TransactionBytes::read(&vector.tx[..]).unwrap();
            let wire = raw.body().as_v5().unwrap();
            if let Some(bundle) = tx.transparent_bundle() {
                let expected = super::transparent_digests(bundle);
                let actual = super::legacy_transparent_digests_bytes(wire.transparent());
                assert_eq!(expected.prevouts_digest, actual.prevouts_digest);
                assert_eq!(expected.sequence_digest, actual.sequence_digest);
                assert_eq!(expected.outputs_digest, actual.outputs_digest);
                assert_eq!(
                    transparent_witness_digest(Some(bundle)),
                    super::legacy_transparent_auth_bytes(wire.transparent()),
                );
                checked[0] = true;
            }
            if let (Some(bundle), Some(bytes)) = (tx.sapling_bundle(), wire.sapling()) {
                for version in [TxVersion::V5, TxVersion::V6] {
                    assert_eq!(
                        super::hash_sapling_txid_data(version, bundle).unwrap(),
                        super::legacy_sapling_effects_bytes(version, bytes).unwrap(),
                    );
                    assert_eq!(
                        super::sapling_witness_digest(version, Some(bundle)),
                        super::legacy_sapling_auth_bytes(version, bytes),
                    );
                }
                checked[1] = true;
            }
            if let (Some(bundle), Some(bytes)) = (tx.orchard_bundle(), wire.orchard()) {
                for (version, orchard_version) in [
                    (TxVersion::V5, super::OrchardTxVersion::V5),
                    (TxVersion::V6, super::OrchardTxVersion::V6),
                ] {
                    assert_eq!(
                        bundle.commitment(orchard_version).unwrap().0,
                        super::legacy_orchard_effects_bytes(version, false, bytes),
                    );
                    assert_eq!(
                        bundle.authorizing_commitment(orchard_version).unwrap().0,
                        super::legacy_orchard_auth_bytes(version, false, bytes),
                    );
                }
                checked[2] = true;
            }
        }
        assert!(checked.into_iter().all(core::convert::identity));
    }

    #[test]
    fn transparent_auth_digest_selects_only_the_transaction_version() {
        let bundle = Bundle::from_legacy_parts(
            vec![TxIn::from_parts(
                OutPoint::new([1; 32], 0),
                Script::default(),
                u32::MAX,
            )],
            vec![],
            ::transparent::bundle::Authorized,
        );
        for version in [TxVersion::V5, TxVersion::V6] {
            let legacy = <BlockTxCommitmentDigester as TransactionDigest<
                NativeBundles<Authorized>,
            >>::digest_transparent(
                &BlockTxCommitmentDigester,
                context(version, super::BundleType::TRANSPARENT),
                Some(&bundle),
            )
            .unwrap();
            assert_eq!(legacy, Some(transparent_witness_digest(Some(&bundle))));
        }
        let context = context(TxVersion::V7, super::BundleType::TRANSPARENT);
        let digest = <BlockTxCommitmentDigester as TransactionDigest<NativeBundles<Authorized>>>::digest_transparent(
            &BlockTxCommitmentDigester, context, Some(&bundle),
        ).unwrap();
        assert_eq!(digest, Some(hash_v7_transparent_auth(Some(&bundle))));
        let absent = <BlockTxCommitmentDigester as TransactionDigest<NativeBundles<Authorized>>>::digest_transparent(
            &BlockTxCommitmentDigester, context, None,
        ).unwrap();
        assert!(absent.is_none());
    }
    #[test]
    fn v7_transparent_effects_use_the_same_structural_digest() {
        let effects =
            TransparentEffectsBytes::from_parts(Vec::new(), Vec::new(), vec![], vec![], 0);
        assert_eq!(
            hash_v7_transparent_effects_bytes(&effects),
            super::hash_v7_transparent_effects(&transparent_digests_bytes(&effects)).unwrap(),
        );
    }

    #[test]
    fn v7_public_transparent_digest_paths_agree() {
        /// A minimal output amount; the digest parity does not depend on its value.
        const OUTPUT_VALUE: i64 = 1;
        let effects = TransparentEffectsBytes::from_parts(
            Vec::new(),
            vec![TransparentOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(OUTPUT_VALUE),
                TransparentScriptBytes::default(),
            )],
            vec![],
            vec![],
            0,
        );
        let provider = SuppliedBundleDigests::new();
        let expected = hash_v7_transparent_effects_bytes(&effects);
        let body = V7TransactionBodyBytes::from_parts(
            Vec::new(),
            vec![V7EffectBundleBytes::Transparent(effects)],
            Vec::new(),
        )
        .unwrap();
        let expected_bundles = body.effects_bundles_digest(&provider).unwrap();
        let bytes = TransactionBytes::from_v7_parts(BranchId::Nu8.into(), 0.into(), body).unwrap();
        let mut digests = bytes.v7_txid_digests(&provider).unwrap();
        let transparent =
            super::hash_v7_transparent_effects(digests.transparent_digests.as_ref().unwrap())
                .unwrap();
        assert_eq!(transparent, expected);
        let bundles = super::hash_v7_effects_bundles(super::v7_bundle_digest_entries(
            Some(&transparent),
            None,
            None,
            None,
            None,
            &[],
        ));
        assert_eq!(bundles, expected_bundles);
        assert_eq!(
            bytes.v7_txid(&provider).unwrap(),
            super::to_txid_v7(BranchId::Nu8.into(), &digests),
        );

        let transparent = digests.transparent_digests.take().unwrap();
        digests.transparent_digests = Some(super::TransparentDigests::from_parts(
            transparent.prevouts_digest,
            transparent.sequence_digest,
            transparent.outputs_digest,
        ));
        assert_eq!(super::to_txid(TxVersion::V7, BranchId::Nu8, &digests), None);
    }

    #[test]
    fn v7_retained_shielded_byte_digests_merge_with_typed_effects_without_provider() {
        let info = SighashInfo::Unrecognized {
            variant: core::num::NonZeroU8::MIN,
            associated_data: vec![],
        };
        let sapling_signature = SaplingSignatureBytes::from_parts(info.clone(), [0; 64]);
        let sapling = V7SaplingBundleBytes::from_parts(
            vec![SaplingSpendBytes::from_parts([0; 32], [0; 32], [0; 32])],
            vec![],
        );
        let sapling_auth = V7SaplingAuthBytes::from_parts(
            Some([0; 32]),
            vec![[0; GROTH_PROOF_SIZE]],
            vec![sapling_signature.clone()],
            vec![],
            Some(sapling_signature),
        );
        let orchard_signature = OrchardSignatureBytes::from_parts(info, [0; 64]);
        let orchard = V7OrchardBundleBytes::from_parts(
            vec![OrchardActionBytes::from_parts(
                [0; 32], [0; 32], [0; 32], [0; 32], [0; 32], [0; 580], [0; 80],
            )],
            0,
        );
        let orchard_auth = V7OrchardAuthBytes::from_parts(
            Some([0; 32]),
            vec![0; ::orchard::Proof::expected_proof_size(orchard.actions().len())],
            vec![orchard_signature.clone()],
            Some(orchard_signature),
        );
        let effects = [
            V7EffectBundleBytes::Sapling(sapling),
            V7EffectBundleBytes::Orchard(orchard.clone()),
            V7EffectBundleBytes::Ironwood(orchard),
        ];
        let auth = [
            V7AuthBundleBytes::Sapling(sapling_auth),
            V7AuthBundleBytes::Orchard(orchard_auth.clone()),
            V7AuthBundleBytes::Ironwood(orchard_auth),
        ];
        let retained: BTreeMap<_, _> = effects
            .iter()
            .zip(&auth)
            .map(|(effects, auth)| {
                (
                    effects.bundle_type(),
                    uninterpreted::Bundle::from_parts(effects.clone(), Some(auth.clone())).unwrap(),
                )
            })
            .collect();

        let effect_digests =
            <TxIdDigester as TransactionDigest<NativeBundles<Authorized>>>::digest_unrecognized_bundles(
                &TxIdDigester,
                &retained,
                &(),
            )
            .unwrap();
        let auth_digests = <BlockTxCommitmentDigester as TransactionDigest<
            NativeBundles<Authorized>,
        >>::digest_unrecognized_bundles(
            &BlockTxCommitmentDigester, &retained, &()
        )
        .unwrap();
        assert_eq!(effect_digests.len(), effects.len());
        assert_eq!(auth_digests.len(), auth.len());
        for (entry, (key, digest)) in effects.iter().zip(effect_digests) {
            assert_eq!(key, entry.digest_key());
            assert_eq!(digest, entry.effects_digest(&()).unwrap());
        }
        for (entry, (key, digest)) in auth.iter().zip(auth_digests) {
            assert_eq!(key, entry.digest_key());
            assert_eq!(digest, entry.auth_digest(&()).unwrap());
        }

        let transparent = TransparentEffectsBytes::from_parts(
            vec![],
            vec![TransparentOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(0),
                TransparentScriptBytes::default(),
            )],
            vec![],
            vec![],
            0,
        );
        let bytes = TransactionBytes::from_v7_parts(
            BranchId::Nu8.into(),
            0.into(),
            V7TransactionBodyBytes::from_parts(
                vec![],
                core::iter::once(V7EffectBundleBytes::Transparent(transparent))
                    .chain(effects)
                    .collect(),
                auth.into(),
            )
            .unwrap(),
        )
        .unwrap();
        let data = TransactionData::<NativeBundles<Authorized>>::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            0.into(),
            ValuePoolDeltas::empty(),
            Some(Bundle::from_legacy_parts(
                vec![],
                vec![TxOut::new(Zatoshis::ZERO, Script::default())],
                ::transparent::bundle::Authorized,
            )),
            None,
            None,
            None,
            None,
            None,
            retained,
        )
        .unwrap();
        assert_eq!(
            to_txid_v7(BranchId::Nu8.into(), &data.txid_digests(&()).unwrap()),
            bytes.v7_txid(&()).unwrap()
        );
        assert_eq!(
            data.digest(BlockTxCommitmentDigester, &()).unwrap(),
            bytes.v7_auth_commitment(&()).unwrap()
        );
    }

    #[test]
    fn shielded_auth_callbacks_select_only_the_transaction_version() {
        for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
            {
                let v7 = <BlockTxCommitmentDigester as TransactionDigest<
                    NativeBundles<Authorized>,
                >>::digest_sapling(
                    &BlockTxCommitmentDigester,
                    context(version, super::BundleType::SAPLING),
                    None,
                )
                .unwrap();
                assert!(v7.is_none(), "absent bundles have no tagged auth entry");
            }
            {
                let v7 = <BlockTxCommitmentDigester as TransactionDigest<
                    NativeBundles<Authorized>,
                >>::digest_orchard(
                    &BlockTxCommitmentDigester,
                    context(version, super::BundleType::ORCHARD),
                    None,
                )
                .unwrap();
                assert!(v7.is_none(), "absent bundles have no tagged auth entry");
                let v7 = <BlockTxCommitmentDigester as TransactionDigest<
                    NativeBundles<Authorized>,
                >>::digest_ironwood(
                    &BlockTxCommitmentDigester,
                    context(version, super::BundleType::IRONWOOD),
                    None,
                )
                .unwrap();
                assert!(v7.is_none(), "absent bundles have no tagged auth entry");
            }
            let _ = version;
        }
    }

    #[test]
    fn present_sapling_auth_callback_selects_only_the_transaction_version() {
        let mut checked = false;
        for vector in zip_0244::make_test_vectors() {
            let tx = Transaction::<NativeBundles<Authorized>>::read(&vector.tx[..], BranchId::Nu5)
                .unwrap();
            if let Some(bundle) = tx.sapling_bundle() {
                for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
                    let selected = <BlockTxCommitmentDigester as TransactionDigest<
                        NativeBundles<Authorized>,
                    >>::digest_sapling(
                        &BlockTxCommitmentDigester,
                        context(version, super::BundleType::SAPLING),
                        Some(bundle),
                    )
                    .unwrap();
                    if version == TxVersion::V7 {
                        assert_eq!(selected, Some(super::hash_v7_sapling_auth(Some(bundle))));
                    } else {
                        assert_eq!(
                            selected,
                            Some(super::sapling_witness_digest(version, Some(bundle)))
                        );
                    }
                }
                checked = true;
            }
        }
        assert!(checked, "vectors must cover a present Sapling bundle");
    }
}
