use blake2b_simd::{Hash as Blake2bHash, Params as Blake2bParams};
#[cfg(feature = "sapling")]
use ff::PrimeField;

#[cfg(feature = "sapling")]
use ::sapling::bundle::{GrothProofBytes, OutputDescription, SpendDescription};
use ::transparent::sighash::{SIGHASH_ANYONECANPAY, SIGHASH_MASK, SIGHASH_NONE, SIGHASH_SINGLE};
use corez::io::Write;

#[cfg(feature = "sapling")]
use super::components::{Sapling, sapling as sapling_serialization};
use super::{
    Authorization, TransactionData, Zip143Digests,
    bytes::{SproutBundleBytes, V4SaplingBundleBytes},
    components::{
        NoSapling, RejectSprout, RetainSprout, SaplingPart, Sprout, SproutPart,
        transparent::{write_outpoint, write_script},
    },
    parts::TransparentPart,
    sighash::SignableInput,
};

const ZCASH_SIGHASH_PERSONALIZATION_PREFIX: &[u8; 12] = b"ZcashSigHash";
const ZCASH_PREVOUTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZcashPrevoutHash";
const ZCASH_SEQUENCE_HASH_PERSONALIZATION: &[u8; 16] = b"ZcashSequencHash";
const ZCASH_OUTPUTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZcashOutputsHash";
const ZCASH_JOINSPLITS_HASH_PERSONALIZATION: &[u8; 16] = b"ZcashJSplitsHash";
const ZCASH_SHIELDED_SPENDS_HASH_PERSONALIZATION: &[u8; 16] = b"ZcashSSpendsHash";
const ZCASH_SHIELDED_OUTPUTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZcashSOutputHash";

macro_rules! update_hash {
    ($h:expr, $cond:expr, $value:expr) => {
        if $cond {
            $h.update(&$value.as_ref());
        } else {
            $h.update(&[0; 32]);
        }
    };
}

fn joinsplits_hash<J>(
    joinsplits: &[J],
    joinsplit_pubkey: &[u8; 32],
    write: impl Fn(&J, &mut crate::encoding::StateWrite) -> corez::io::Result<()>,
) -> Blake2bHash {
    let mut hash = super::txid::hasher(ZCASH_JOINSPLITS_HASH_PERSONALIZATION);
    for js in joinsplits {
        write(js, &mut hash).unwrap();
    }
    hash.write_all(joinsplit_pubkey).unwrap();
    hash.finalize()
}

/// A Sprout part that can compute the JoinSplit digest for ZIP 143 or ZIP 243.
pub trait SproutV4Part: SproutPart {
    /// Digests JoinSplit descriptions and their public key, excluding the signature.
    /// Returns `None` for an empty bundle.
    fn joinsplits_digest(bundle: &Self::Bundle) -> Option<Blake2bHash>;
}

impl SproutV4Part for Sprout {
    fn joinsplits_digest(bundle: &Self::Bundle) -> Option<Blake2bHash> {
        (!bundle.joinsplits.is_empty()).then(|| {
            joinsplits_hash(&bundle.joinsplits, &bundle.joinsplit_pubkey, |js, w| {
                js.write(w)
            })
        })
    }
}

impl SproutV4Part for RetainSprout {
    fn joinsplits_digest(bundle: &SproutBundleBytes) -> Option<Blake2bHash> {
        Some(joinsplits_hash(
            bundle.joinsplits(),
            bundle.joinsplit_pubkey(),
            |js, w| js.write(w),
        ))
    }
}

impl SproutV4Part for RejectSprout {
    fn joinsplits_digest(bundle: &Self::Bundle) -> Option<Blake2bHash> {
        match *bundle {}
    }
}

#[cfg(feature = "sapling")]
fn sapling_spends_hash<
    A: sapling::bundle::Authorization<
            Anchor = jubjub::Base,
            SpendProof = GrothProofBytes,
            OutputProof = GrothProofBytes,
        >,
>(
    spends: &[SpendDescription<A>],
) -> Blake2bHash {
    sapling_v4_spends_digest(spends.iter().map(|spend| {
        (
            spend.cv().to_bytes(),
            spend.anchor().to_repr(),
            spend.nullifier().0,
            (*spend.rk()).into(),
            spend.zkproof().as_slice(),
        )
    }))
}

fn sapling_v4_spends_digest<'a>(
    spends: impl IntoIterator<Item = ([u8; 32], [u8; 32], [u8; 32], [u8; 32], &'a [u8])>,
) -> Blake2bHash {
    let mut hash = Blake2bParams::new()
        .hash_length(32)
        .personal(ZCASH_SHIELDED_SPENDS_HASH_PERSONALIZATION)
        .to_state();
    for (cv, anchor, nullifier, rk, proof) in spends {
        hash.update(&cv)
            .update(&anchor)
            .update(&nullifier)
            .update(&rk)
            .update(proof);
    }
    hash.finalize()
}

#[cfg(feature = "sapling")]
fn sapling_outputs_hash(outputs: &[OutputDescription<GrothProofBytes>]) -> Blake2bHash {
    let mut hash = super::txid::hasher(ZCASH_SHIELDED_OUTPUTS_HASH_PERSONALIZATION);
    for output in outputs {
        sapling_serialization::write_output_v4(&mut hash, output).unwrap();
    }
    hash.finalize()
}

pub(super) fn v4_sapling_digests(
    bundle: &V4SaplingBundleBytes,
) -> (Option<Blake2bHash>, Option<Blake2bHash>) {
    let spends = bundle.spends();
    let outputs = bundle.outputs();
    (
        (!spends.is_empty()).then(|| {
            sapling_v4_spends_digest(spends.iter().map(|spend| {
                (
                    *spend.cv(),
                    *spend.anchor(),
                    *spend.nullifier(),
                    *spend.rk(),
                    &spend.zkproof()[..],
                )
            }))
        }),
        (!outputs.is_empty()).then(|| {
            let mut hash = super::txid::hasher(ZCASH_SHIELDED_OUTPUTS_HASH_PERSONALIZATION);
            for output in outputs {
                output.write(&mut hash).unwrap();
            }
            hash.finalize()
        }),
    )
}

/// A Sapling part that can compute the commitments required by legacy
/// [ZIP 143] and [ZIP 243] signature hashing.
///
/// [ZIP 143]: https://zips.z.cash/zip-0143
/// [ZIP 243]: https://zips.z.cash/zip-0243
pub trait SaplingV4Part: SaplingPart {
    /// Computes the separate spend and output commitments, omitting empty lists.
    fn v4_digests(bundle: &Self::Bundle) -> (Option<Blake2bHash>, Option<Blake2bHash>);
    /// Returns the signed little-endian Sapling value balance as encoded in v4.
    fn v4_balance(bundle: &Self::Bundle) -> [u8; 8];
}

impl<const RETAIN: bool> SaplingV4Part for NoSapling<RETAIN> {
    fn v4_digests(bundle: &Self::Bundle) -> (Option<Blake2bHash>, Option<Blake2bHash>) {
        match *bundle {}
    }
    fn v4_balance(bundle: &Self::Bundle) -> [u8; 8] {
        match *bundle {}
    }
}

#[cfg(feature = "sapling")]
impl<A> SaplingV4Part for Sapling<A>
where
    A: sapling::bundle::Authorization<
            Anchor = jubjub::Base,
            SpendProof = GrothProofBytes,
            OutputProof = GrothProofBytes,
        >,
{
    fn v4_digests(bundle: &Self::Bundle) -> (Option<Blake2bHash>, Option<Blake2bHash>) {
        let spends = bundle.shielded_spends();
        let outputs = bundle.shielded_outputs();
        (
            (!spends.is_empty()).then(|| sapling_spends_hash(spends)),
            (!outputs.is_empty()).then(|| sapling_outputs_hash(outputs)),
        )
    }
    fn v4_balance(bundle: &Self::Bundle) -> [u8; 8] {
        bundle.value_balance().to_i64_le_bytes()
    }
}

/// Computes the digest components for [ZIP 143](https://zips.z.cash/zip-0143).
pub(crate) fn zip143_digests<A: Authorization>(
    tx: &TransactionData<A>,
) -> Zip143Digests<Blake2bHash>
where
    A::Sapling: SaplingV4Part,
    A::Sprout: SproutV4Part,
{
    let (sapling_spends, sapling_outputs) = tx
        .sapling_bundle()
        .map_or((None, None), A::Sapling::v4_digests);

    Zip143Digests {
        transparent: super::txid::transparent_digests::<A::Transparent>(
            tx.transparent_bundle(),
            [
                ZCASH_PREVOUTS_HASH_PERSONALIZATION,
                ZCASH_SEQUENCE_HASH_PERSONALIZATION,
                ZCASH_OUTPUTS_HASH_PERSONALIZATION,
            ],
        ),
        joinsplits: tx.sprout_bundle().and_then(A::Sprout::joinsplits_digest),
        sapling_spends,
        sapling_outputs,
        sapling_balance: tx.sapling_bundle().map_or([0; 8], A::Sapling::v4_balance),
    }
}

/// Implements the [ZIP 143] and [ZIP 243] signature hash, using the `digests` of `tx`.
///
/// # Panics
///
/// Panics if `tx` is a pre-Overwinter transaction, or if `signable_input` is a transparent
/// input and `tx` has no transparent bundle.
///
/// [ZIP 143]: https://zips.z.cash/zip-0143
/// [ZIP 243]: https://zips.z.cash/zip-0243
pub(crate) fn v4_signature_hash<A: Authorization>(
    tx: &TransactionData<A>,
    signable_input: &SignableInput<'_>,
    digests: &Zip143Digests<Blake2bHash>,
) -> Blake2bHash {
    let hash_type = signable_input.hash_type();
    if tx.version.has_overwinter() {
        let mut personal = [0; 16];
        personal[..12].copy_from_slice(ZCASH_SIGHASH_PERSONALIZATION_PREFIX);
        personal[12..].copy_from_slice(&u32::from(tx.consensus_branch_id).to_le_bytes());

        let mut h = Blake2bParams::new()
            .hash_length(32)
            .personal(&personal)
            .to_state();

        h.update(&tx.version.header().to_le_bytes());
        h.update(&tx.version.version_group_id().to_le_bytes());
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
            h.update(digests.transparent.outputs_digest.as_bytes());
        } else if (hash_type & SIGHASH_MASK) == SIGHASH_SINGLE {
            match (tx.transparent_bundle(), signable_input) {
                (Some(b), SignableInput::Transparent(input))
                    if *input.index() < A::Transparent::output_count(b) =>
                {
                    let mut output = super::txid::hasher(ZCASH_OUTPUTS_HASH_PERSONALIZATION);
                    A::Transparent::write_output(b, *input.index(), &mut output).unwrap();
                    h.update(output.finalize().as_bytes())
                }
                _ => h.update(&[0; 32]),
            };
        } else {
            h.update(&[0; 32]);
        };

        h.update(
            digests
                .joinsplits
                .as_ref()
                .map_or(&[0; 32][..], |d| d.as_bytes()),
        );

        if tx.version.has_sapling() {
            h.update(
                digests
                    .sapling_spends
                    .as_ref()
                    .map_or(&[0; 32][..], |d| d.as_bytes()),
            );
            h.update(
                digests
                    .sapling_outputs
                    .as_ref()
                    .map_or(&[0; 32][..], |d| d.as_bytes()),
            );
        }
        h.update(&tx.lock_time.to_le_bytes());
        h.update(&u32::from(tx.expiry_height).to_le_bytes());
        if tx.version.has_sapling() {
            h.update(&digests.sapling_balance);
        }
        h.update(&u32::from(hash_type).to_le_bytes());

        match signable_input {
            SignableInput::Shielded => (),
            // A v4 transaction is never v7, so a v7 context signs as a shielded input
            // here; its transparent variant is unreachable through this path.
            SignableInput::V7(_) => (),
            SignableInput::Transparent(input) => {
                if let Some(bundle) = tx.transparent_bundle() {
                    let mut data = vec![];
                    let (prevout, sequence) = A::Transparent::input(bundle, *input.index())
                        .expect("input index is in range");
                    write_outpoint(&mut data, &prevout).unwrap();
                    write_script(&mut data, input.script_code()).unwrap();
                    data.extend_from_slice(&input.value().to_i64_le_bytes());
                    data.extend_from_slice(&sequence.to_le_bytes());
                    h.update(&data);
                } else {
                    panic!(
                        "A request has been made to sign a transparent input, but none are present."
                    );
                }
            }
        }

        h.finalize()
    } else {
        panic!("Signature hashing for pre-overwinter transactions is not supported.")
    }
}
