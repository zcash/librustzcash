//! The digests by which a [ZIP 248] transaction commits to its post-quantum (PQ)
//! inputs and outputs, and to the PQ coins that it spends.
//!
//! Each digest exists in every version 7 transaction, also when the list that it
//! hashes is empty:
//!
//! - T.3.0d, `pq_effects_digest`, is part of the transparent effects digest;
//! - A.1.0c, `pq_auth_digest`, ends the preimage of the transparent auth digest;
//! - S.4b, `pq_spent_outputs_digest`, is part of every signature digest.
//!
//! [ZIP 248]: https://zips.z.cash/zip-0248

use alloc::vec::Vec;

use blake2b_simd::Hash as Blake2bHash;
use corez::io::{self, Write};
use zcash_encoding::CompactSize;

use ::transparent::bundle::{Authorization, Authorized};

use super::{PqParts, PqTxOut};
use crate::transaction::{
    self, TransactionData,
    bytes::{
        PqOutputBytes, TransparentInputAuthBytes, TransparentInputEffectingBytes,
        V7EffectBundleBytes,
    },
    components::transparent::write_outpoint,
    txid::hasher,
    zip248::{BundleType, V7_SIGHASH_V0_INFO_WIRE, V7DigestError},
};

/// The personalization of [ZIP 248 §T.3.0d].
///
/// [ZIP 248 §T.3.0d]: https://zips.z.cash/zip-0248#t-3-0d-pq-effects-digest
const ZCASH_V7_PQ_EFFECTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxIdPqTrnspHash";

/// The personalization of the `pq_auth_digest` of [ZIP 248 §A.1.0].
///
/// [ZIP 248 §A.1.0]: https://zips.z.cash/zip-0248#a-1-0-transparent-auth-digest
const ZCASH_V7_PQ_AUTH_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxAuthPqTrnHash";

/// The personalization of [ZIP 248 §S.4b].
///
/// [ZIP 248 §S.4b]: https://zips.z.cash/zip-0248#s-4b-pq-spent-outputs-digest
const ZCASH_V7_PQ_SPENT_OUTPUTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxPqSpentOutHsh";

/// The 16 bytes that the signature context of a PQ input starts with, P.1 of
/// [ZIP 248 §S.7]. No signature context of a legacy input starts with them in a
/// valid transaction, so the two kinds of input never sign the same digest.
///
/// [ZIP 248 §S.7]: https://zips.z.cash/zip-0248#s-7-transparent-signature-context
const ZCASH_V7_PQ_SIGNATURE_CONTEXT_TAG: &[u8; 16] = b"ZTxPqSigContext_";

/// Writes the number of entries of a list, or the length of a byte string, as a
/// `compactSize`.
///
/// The writers of the transaction encoding refuse a `compactSize` above
/// `MAX_COMPACT_SIZE`. A digest must not: lists and scripts that are built in memory
/// can be longer, and hashing them has no way to report an error. So this fails only
/// if `writer` does.
fn write_count<W: Write>(writer: W, count: usize) -> io::Result<()> {
    CompactSize::write_unbounded(
        writer,
        u64::try_from(count).expect("the length of a list in memory fits in 64 bits"),
    )
}

/// Writes `bytes` behind their length. This fails only if `writer` does; see
/// [`write_count`].
fn write_var_bytes<W: Write>(mut writer: W, bytes: &[u8]) -> io::Result<()> {
    write_count(&mut writer, bytes.len())?;
    writer.write_all(bytes)
}

/// Computes [ZIP 248 §T.3.0d] over byte-layer PQ lists: the hash of `pq_in_count`, the
/// PQ inputs, `pq_out_count` and the PQ outputs, exactly as serialized.
///
/// [ZIP 248 §T.3.0d]: https://zips.z.cash/zip-0248#t-3-0d-pq-effects-digest
pub(crate) fn hash_pq_effects_bytes(
    pq_inputs: &[TransparentInputEffectingBytes],
    pq_outputs: &[PqOutputBytes],
) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_PQ_EFFECTS_HASH_PERSONALIZATION);
    write_count(&mut h, pq_inputs.len()).expect("writing to a hasher is infallible");
    for input in pq_inputs {
        input
            .write(&mut h)
            .expect("writing to a hasher is infallible");
    }
    write_count(&mut h, pq_outputs.len()).expect("writing to a hasher is infallible");
    for output in pq_outputs {
        output
            .write(&mut h)
            .expect("writing to a hasher is infallible");
    }
    h.finalize()
}

/// Computes [ZIP 248 §T.3.0d] over typed PQ parts. With no PQ input and no PQ output
/// this is the hash of the two zero counts.
///
/// [ZIP 248 §T.3.0d]: https://zips.z.cash/zip-0248#t-3-0d-pq-effects-digest
pub(crate) fn hash_pq_effects<A: Authorization>(parts: &PqParts<A>) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_PQ_EFFECTS_HASH_PERSONALIZATION);
    write_count(&mut h, parts.inputs().len()).expect("writing to a hasher is infallible");
    for input in parts.inputs() {
        write_outpoint(&mut h, input.prevout()).expect("writing to a hasher is infallible");
        h.write_all(&input.sequence().to_le_bytes())
            .expect("writing to a hasher is infallible");
    }
    write_count(&mut h, parts.outputs().len()).expect("writing to a hasher is infallible");
    for output in parts.outputs() {
        output
            .write(&mut h)
            .expect("writing to a hasher is infallible");
    }
    h.finalize()
}

/// Computes the `pq_auth_digest` of [ZIP 248 §A.1.0] over byte-layer records: the hash
/// of the `sighashInfo` and `scriptSig` field encodings of each PQ input, with no
/// count.
///
/// [ZIP 248 §A.1.0]: https://zips.z.cash/zip-0248#a-1-0-transparent-auth-digest
pub(crate) fn hash_pq_auth_bytes(pq_inputs: &[TransparentInputAuthBytes]) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_PQ_AUTH_HASH_PERSONALIZATION);
    for input in pq_inputs {
        write_var_bytes(&mut h, input.sighash_info().as_bytes())
            .expect("writing to a hasher is infallible");
        write_var_bytes(&mut h, input.script_sig().as_bytes())
            .expect("writing to a hasher is infallible");
    }
    h.finalize()
}

/// Computes the `pq_auth_digest` of [ZIP 248 §A.1.0] over typed PQ parts. A typed PQ
/// input always has sighash variant 0. With no PQ input this is the hash of the empty
/// string.
///
/// [ZIP 248 §A.1.0]: https://zips.z.cash/zip-0248#a-1-0-transparent-auth-digest
pub(crate) fn hash_pq_auth(parts: &PqParts<Authorized>) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_PQ_AUTH_HASH_PERSONALIZATION);
    for input in parts.inputs() {
        h.write_all(V7_SIGHASH_V0_INFO_WIRE)
            .expect("writing to a hasher is infallible");
        write_var_bytes(&mut h, &input.script_sig().0.0)
            .expect("writing to a hasher is infallible");
    }
    h.finalize()
}

/// Computes [ZIP 248 §S.4b]: the hash of the 42-byte encoding of each PQ coin that a
/// PQ input spends, in the order of the PQ inputs, with no count. With no PQ input
/// this is the hash of the empty string.
///
/// [ZIP 248 §S.4b]: https://zips.z.cash/zip-0248#s-4b-pq-spent-outputs-digest
pub(crate) fn hash_pq_spent_outputs(coins: &[PqTxOut]) -> Blake2bHash {
    let mut h = hasher(ZCASH_V7_PQ_SPENT_OUTPUTS_HASH_PERSONALIZATION);
    for coin in coins {
        coin.write(&mut h)
            .expect("writing to a hasher is infallible");
    }
    h.finalize()
}

/// Computes [ZIP 248 §S.4b] for the signature digests of `tx`, from the coins that
/// its PQ inputs spend, in the order of those inputs.
///
/// Returns [`V7DigestError::MismatchedPqSpentOutputs`] unless there is exactly one
/// coin for each PQ input of `tx`: a signature digest must commit to every coin that
/// the transaction spends. Returns [`V7DigestError::EffectsVersionMismatch`] if `tx`
/// has PQ inputs or outputs and is of a version before 7, whose signature digests
/// cannot commit to them.
///
/// [ZIP 248 §S.4b]: https://zips.z.cash/zip-0248#s-4b-pq-spent-outputs-digest
pub(crate) fn pq_spent_outputs_digest<A: transaction::Authorization>(
    tx: &TransactionData<A>,
    coins: &[PqTxOut],
) -> Result<Blake2bHash, V7DigestError> {
    if tx.has_pq_parts_unsupported_by(tx.version()) {
        return Err(V7DigestError::EffectsVersionMismatch);
    }
    let expected = pq_input_count(tx);
    if coins.len() != expected {
        return Err(V7DigestError::MismatchedPqSpentOutputs {
            expected,
            supplied: coins.len(),
        });
    }
    Ok(hash_pq_spent_outputs(coins))
}

/// Returns the number of PQ inputs of `tx`.
///
/// Transaction data built by hand can hold PQ inputs in a second place: in a
/// transparent bundle that it retains as bytes, which the transaction ID covers.
/// Data that has both cannot be digested, so at most one of the two counts is not
/// zero where a signature digest exists.
fn pq_input_count<A: transaction::Authorization>(tx: &TransactionData<A>) -> usize {
    let retained = match tx
        .uninterpreted_effect_bundles()
        .get(&BundleType::TRANSPARENT)
    {
        Some(V7EffectBundleBytes::Transparent(effects)) => effects.pq_inputs().len(),
        _ => 0,
    };
    tx.pq_parts().inputs().len().saturating_add(retained)
}

/// The coins that the PQ inputs of a transaction spend, in the order of those inputs,
/// and their [ZIP 248 §S.4b] digest.
///
/// [ZIP 248 §S.4b]: https://zips.z.cash/zip-0248#s-4b-pq-spent-outputs-digest
#[derive(Clone, Debug)]
pub(crate) struct PqSpentOutputs {
    coins: Vec<PqTxOut>,
    digest: Blake2bHash,
}

impl PqSpentOutputs {
    /// Checks `coins` against the PQ inputs of `tx` and computes their digest.
    ///
    /// Returns the errors of [`pq_spent_outputs_digest`].
    pub(crate) fn for_tx<A: transaction::Authorization>(
        tx: &TransactionData<A>,
        coins: &[PqTxOut],
    ) -> Result<Self, V7DigestError> {
        Ok(Self {
            digest: pq_spent_outputs_digest(tx, coins)?,
            coins: coins.to_vec(),
        })
    }

    /// Returns the [ZIP 248 §S.4b] digest of the coins.
    ///
    /// [ZIP 248 §S.4b]: https://zips.z.cash/zip-0248#s-4b-pq-spent-outputs-digest
    pub(crate) fn digest(&self) -> &Blake2bHash {
        &self.digest
    }

    /// Writes the signature context of the PQ input at `index` of `tx`, without the
    /// index that ends it: P.1 to P.7 of [ZIP 248 §S.7]. That is the tag, the prevout
    /// and the sequence number of the input, and between them the value, the format,
    /// the scheme and the commitment of the coin that the input spends.
    ///
    /// `self` must have been made for `tx`. Returns an error only if `writer` fails.
    ///
    /// # Panics
    ///
    /// Panics if `index` is not the position of a PQ input of `tx`.
    ///
    /// [ZIP 248 §S.7]: https://zips.z.cash/zip-0248#s-7-transparent-signature-context
    pub(crate) fn write_signature_context<A: transaction::Authorization, W: Write>(
        &self,
        mut writer: W,
        tx: &TransactionData<A>,
        index: usize,
    ) -> io::Result<()> {
        let inputs = tx.pq_parts().inputs();
        assert!(
            index < inputs.len(),
            "PQ input index {index} is out of range for {} PQ input(s)",
            inputs.len(),
        );
        let input = &inputs[index];
        let coin = self.coins.get(index).expect(
            "there is one coin for each PQ input of the transaction that these coins were \
             checked against",
        );
        writer.write_all(ZCASH_V7_PQ_SIGNATURE_CONTEXT_TAG)?;
        write_outpoint(&mut writer, input.prevout())?;
        coin.write(&mut writer)?;
        writer.write_all(&input.sequence().to_le_bytes())
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec, vec::Vec};

    use blake2b_simd::Params;
    use proptest::prelude::*;

    use ::transparent::{
        address::Script,
        bundle::{Authorized, OutPoint},
        sighash::TransparentSigningContext,
    };
    use zcash_encoding::MAX_COMPACT_SIZE;
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        value::Zatoshis,
    };
    use zcash_script::script;

    use super::{
        hash_pq_auth, hash_pq_auth_bytes, hash_pq_effects, hash_pq_effects_bytes,
        hash_pq_spent_outputs, pq_spent_outputs_digest,
    };
    use crate::transaction::{
        EffectsOnly, TransactionData, TxId, TxVersion,
        bytes::{
            PqOutputBytes, TransparentEffectsBytes, TransparentInputAuthBytes,
            TransparentInputEffectingBytes, TransparentOutPointBytes, TransparentOutputValueBytes,
            TransparentScriptBytes, TransparentSighashInfoBytes, V7EffectBundleBytes,
        },
        pq::{PqParts, PqTxIn, PqTxOut, fixtures, testing::arb_pq_parts},
        sighash::{PrecomputedSighashData, Zip244Error},
        zip248::{BundleType, V7DigestError, ValuePoolDeltas},
    };

    /// One more than `MAX_COMPACT_SIZE`, the largest `compactSize` that the transaction
    /// encoding writes.
    const OVER_COMPACT_SIZE_LIMIT: usize = 0x0200_0001;

    /// The `compactSize` encoding of [`OVER_COMPACT_SIZE_LIMIT`].
    const OVER_COMPACT_SIZE_LIMIT_ENCODING: [u8; 5] = [0xfe, 0x01, 0x00, 0x00, 0x02];

    /// A version 7 transaction that has no typed bundle and retains `effects` as bytes.
    /// Only a caller that builds transaction data by hand can make one: the readers
    /// never retain a transparent bundle of the default variant.
    fn retaining(effects: Option<&TransparentEffectsBytes>) -> TransactionData<EffectsOnly> {
        TransactionData::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(100),
            ValuePoolDeltas::empty(),
            None,
            None,
            #[cfg(feature = "sapling")]
            None,
            #[cfg(feature = "orchard")]
            None,
            #[cfg(feature = "orchard")]
            None,
            None,
            effects
                .map(|effects| {
                    (
                        BundleType::TRANSPARENT,
                        V7EffectBundleBytes::Transparent(effects.clone()),
                    )
                })
                .into_iter()
                .collect(),
            BTreeMap::new(),
        )
        .unwrap()
    }

    /// The typed form of byte-layer PQ lists whose records all have sighash variant 0.
    fn typed(
        pq_inputs: &[TransparentInputEffectingBytes],
        pq_records: &[TransparentInputAuthBytes],
        pq_outputs: &[PqOutputBytes],
    ) -> PqParts<Authorized> {
        PqParts::from_parts(
            pq_inputs
                .iter()
                .zip(pq_records)
                .map(|(input, record)| {
                    assert!(record.sighash_info().is_v0());
                    PqTxIn::from_parts(
                        OutPoint::new(*input.prevout().hash().as_ref(), input.prevout().index()),
                        Script(script::Code(record.script_sig().as_bytes().to_vec())),
                        input.sequence(),
                    )
                })
                .collect(),
            pq_outputs
                .iter()
                .map(|output| {
                    PqTxOut::from_parts(
                        Zatoshis::from_nonnegative_i64(output.value().to_i64()).unwrap(),
                        output.format(),
                        output.scheme(),
                        *output.commitment(),
                    )
                })
                .collect(),
        )
    }

    /// The byte-layer form of typed PQ parts.
    fn bytes(
        parts: &PqParts<Authorized>,
    ) -> (
        Vec<TransparentInputEffectingBytes>,
        Vec<TransparentInputAuthBytes>,
        Vec<PqOutputBytes>,
    ) {
        (
            parts
                .inputs()
                .iter()
                .map(|input| {
                    TransparentInputEffectingBytes::from_parts(
                        TransparentOutPointBytes::from_parts(
                            TxId::from_bytes(*input.prevout().hash()),
                            input.prevout().n(),
                        ),
                        input.sequence(),
                    )
                })
                .collect(),
            parts
                .inputs()
                .iter()
                .map(|input| {
                    TransparentInputAuthBytes::from_parts(
                        TransparentSighashInfoBytes::v0(),
                        TransparentScriptBytes::from_bytes(input.script_sig().0.0.clone()),
                    )
                })
                .collect(),
            parts
                .outputs()
                .iter()
                .map(|output| {
                    PqOutputBytes::from_parts(
                        TransparentOutputValueBytes::from_i64(i64::from_le_bytes(
                            output.value().to_i64_le_bytes(),
                        )),
                        output.format(),
                        output.scheme(),
                        *output.commitment(),
                    )
                })
                .collect(),
        )
    }

    #[test]
    fn digests_of_empty_lists_have_the_specified_values() {
        // S.4b of no coins is given in ZIP 248. The other two were computed with
        // Python's `hashlib`: BLAKE2b-256 of `00 00` under `ZTxIdPqTrnspHash`, and of
        // the empty string under `ZTxAuthPqTrnHash`.
        const EMPTY_PQ_EFFECTS: &str =
            "454212529eb8d49edf5fe3c9fcb451054459502ccf3f5b9cc94a9129ddb33740";
        const EMPTY_PQ_AUTH: &str =
            "532a18fefec9098eeb71168fd70a831e2a2b1b1b9666bb286020237106008571";
        const EMPTY_PQ_SPENT_OUTPUTS: &str =
            "a75ca9c4c29a38765ce37eeae16602daa650c1b1e89c2b08373602761da37aa9";

        let empty = PqParts::<Authorized>::empty();
        assert_eq!(
            hex::encode(hash_pq_effects(&empty).as_bytes()),
            EMPTY_PQ_EFFECTS
        );
        assert_eq!(
            hex::encode(hash_pq_effects_bytes(&[], &[]).as_bytes()),
            EMPTY_PQ_EFFECTS
        );
        assert_eq!(hex::encode(hash_pq_auth(&empty).as_bytes()), EMPTY_PQ_AUTH);
        assert_eq!(
            hex::encode(hash_pq_auth_bytes(&[]).as_bytes()),
            EMPTY_PQ_AUTH
        );
        assert_eq!(
            hex::encode(hash_pq_spent_outputs(&[]).as_bytes()),
            EMPTY_PQ_SPENT_OUTPUTS
        );
    }

    #[test]
    fn digests_of_the_mixed_fixture_match_independent_values() {
        let fixture = fixtures::mixed();
        let (pq_inputs, pq_records, pq_outputs) = (
            fixtures::pq_inputs(),
            fixtures::pq_records(),
            fixtures::pq_outputs(),
        );
        let parts = typed(&pq_inputs, &pq_records, &pq_outputs);

        for digest in [
            hash_pq_effects_bytes(&pq_inputs, &pq_outputs),
            hash_pq_effects(&parts),
        ] {
            assert_eq!(
                hex::encode(digest.as_bytes()),
                fixture.node("pq-effects-leaf")
            );
        }
        for digest in [hash_pq_auth_bytes(&pq_records), hash_pq_auth(&parts)] {
            assert_eq!(hex::encode(digest.as_bytes()), fixture.node("pq-auth-leaf"));
        }
        assert_eq!(
            hex::encode(hash_pq_spent_outputs(&fixtures::pq_spent_coins()).as_bytes()),
            fixture.node("pq-spent-outputs")
        );
    }

    #[test]
    fn spent_outputs_digest_hashes_each_coin_in_order_without_a_count() {
        let coins = fixtures::pq_spent_coins();
        // Value, format, scheme, then commitment, for each coin.
        let preimage = [
            &700i64.to_le_bytes()[..],
            &[0x00, 0x01],
            &[0x33; 32],
            &800i64.to_le_bytes(),
            &[0x00, 0x01],
            &[0x44; 32],
        ]
        .concat();
        assert_eq!(preimage.len(), 2 * PqTxOut::SERIALIZED_SIZE);
        let expected = Params::new()
            .hash_length(32)
            .personal(b"ZTxPqSpentOutHsh")
            .hash(&preimage);
        assert_eq!(hash_pq_spent_outputs(&coins), expected);

        let [first, second] = coins;
        assert_ne!(hash_pq_spent_outputs(&[second, first]), expected);
        assert_ne!(hash_pq_spent_outputs(&[first]), expected);
    }

    #[test]
    fn spent_outputs_digest_requires_one_coin_for_each_pq_input() {
        let coins = fixtures::pq_spent_coins();
        let mismatch = |expected, supplied| {
            Err(V7DigestError::MismatchedPqSpentOutputs { expected, supplied })
        };

        // Two PQ inputs, with and without a legacy input.
        for fixture in [fixtures::mixed(), fixtures::pq_only()] {
            let tx = retaining(Some(&fixture.effects));
            assert_eq!(
                pq_spent_outputs_digest(&tx, &coins).map(|digest| hex::encode(digest.as_bytes())),
                Ok(fixtures::mixed().node("pq-spent-outputs")),
                "{}",
                fixture.name
            );
            assert_eq!(pq_spent_outputs_digest(&tx, &[]), mismatch(2, 0));
            assert_eq!(pq_spent_outputs_digest(&tx, &coins[..1]), mismatch(2, 1));
            assert_eq!(
                pq_spent_outputs_digest(&tx, &[coins[0], coins[1], coins[0]]),
                mismatch(2, 3)
            );
        }

        // No PQ input: PQ outputs only, or no transparent bundle at all.
        for tx in [
            retaining(Some(&fixtures::pq_outputs_only().effects)),
            retaining(Some(&fixtures::coinbase().effects)),
            retaining(None),
        ] {
            assert_eq!(
                pq_spent_outputs_digest(&tx, &[]),
                Ok(hash_pq_spent_outputs(&[]))
            );
            assert_eq!(pq_spent_outputs_digest(&tx, &coins[..1]), mismatch(0, 1));
        }
    }

    #[test]
    fn signature_hashing_refuses_pq_inputs_whose_coins_it_cannot_get() {
        let no_legacy_coins = TransparentSigningContext::new(vec![]);
        let precompute = |effects: &TransparentEffectsBytes| {
            PrecomputedSighashData::new_zip244_with_context(
                retaining(Some(effects)),
                &(),
                &no_legacy_coins,
            )
        };

        // The transaction ID covers the PQ inputs of a retained bundle. S.4b of no
        // coins would not cover the coins that they spend.
        for fixture in [fixtures::mixed(), fixtures::pq_only()] {
            assert!(
                retaining(Some(&fixture.effects)).txid_digests(&()).is_ok(),
                "{}",
                fixture.name
            );
            assert!(
                matches!(
                    precompute(&fixture.effects),
                    Err(Zip244Error::Digest(
                        V7DigestError::MismatchedPqSpentOutputs {
                            expected: 2,
                            supplied: 0,
                        }
                    ))
                ),
                "{}",
                fixture.name
            );
        }

        // PQ outputs spend nothing.
        for fixture in [fixtures::pq_outputs_only(), fixtures::coinbase()] {
            assert!(precompute(&fixture.effects).is_ok(), "{}", fixture.name);
        }
    }

    #[test]
    fn auth_digests_take_scripts_longer_than_the_encoding_allows() {
        // A script of this length cannot be serialized, but data built in memory can
        // hold one, and its digest is the hash of the same field encodings.
        assert_eq!(
            u64::try_from(OVER_COMPACT_SIZE_LIMIT).unwrap(),
            u64::from(MAX_COMPACT_SIZE) + 1
        );
        let long = vec![0x6a; OVER_COMPACT_SIZE_LIMIT];
        let preimage = |sighash_info: &[u8], script_sig: &[u8]| {
            let length = |bytes: &[u8]| {
                if bytes.len() == OVER_COMPACT_SIZE_LIMIT {
                    OVER_COMPACT_SIZE_LIMIT_ENCODING.to_vec()
                } else {
                    vec![u8::try_from(bytes.len()).unwrap()]
                }
            };
            Params::new()
                .hash_length(32)
                .personal(b"ZTxAuthPqTrnHash")
                .hash(
                    &[
                        &length(sighash_info)[..],
                        sighash_info,
                        &length(script_sig),
                        script_sig,
                    ]
                    .concat(),
                )
        };

        let long_script = preimage(&[0x00], &long);
        assert_eq!(
            hash_pq_auth_bytes(&[TransparentInputAuthBytes::from_parts(
                TransparentSighashInfoBytes::v0(),
                TransparentScriptBytes::from_bytes(long.clone()),
            )]),
            long_script
        );
        assert_eq!(
            hash_pq_auth(&PqParts::from_parts(
                vec![PqTxIn::from_parts(
                    OutPoint::new([0x02; 32], 5),
                    Script(script::Code(long.clone())),
                    0,
                )],
                vec![],
            )),
            long_script
        );

        // The byte layer keeps any `sighashInfo`, so that field can be as long.
        assert_eq!(
            hash_pq_auth_bytes(&[TransparentInputAuthBytes::from_parts(
                TransparentSighashInfoBytes::from_bytes(long.clone()),
                TransparentScriptBytes::from_bytes(vec![0x51]),
            )]),
            preimage(&long, &[0x51])
        );
    }

    /// Hashes `first`, then `count` copies of `entry`, then `last`, under the T.3.0d
    /// personalization, without building the preimage in memory.
    fn pq_effects_digest_of_repeated(
        first: &[u8],
        entry: &[u8],
        count: usize,
        last: &[u8],
    ) -> blake2b_simd::Hash {
        const ENTRIES_PER_UPDATE: usize = 4096;
        let block = entry.repeat(ENTRIES_PER_UPDATE);
        let mut state = Params::new()
            .hash_length(32)
            .personal(b"ZTxIdPqTrnspHash")
            .to_state();
        state.update(first);
        for _ in 0..count / ENTRIES_PER_UPDATE {
            state.update(&block);
        }
        state.update(&block[..(count % ENTRIES_PER_UPDATE) * entry.len()]);
        state.update(last);
        state.finalize()
    }

    // Each list is more than a gigabyte in memory.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn effects_digest_takes_lists_longer_than_the_encoding_allows() {
        // Lists of this length cannot be serialized, but data built in memory can hold
        // them, and their digest is the hash of the same counts and entries.
        let input = fixtures::pq_inputs().remove(0);
        let mut encoded_input = Vec::new();
        input.write(&mut encoded_input).unwrap();
        assert_eq!(
            hash_pq_effects_bytes(&vec![input; OVER_COMPACT_SIZE_LIMIT], &[]),
            pq_effects_digest_of_repeated(
                &OVER_COMPACT_SIZE_LIMIT_ENCODING,
                &encoded_input,
                OVER_COMPACT_SIZE_LIMIT,
                &[0x00],
            )
        );

        let output = fixtures::pq_outputs()[0];
        let mut encoded_output = Vec::new();
        output.write(&mut encoded_output).unwrap();
        assert_eq!(
            hash_pq_effects_bytes(&[], &vec![output; OVER_COMPACT_SIZE_LIMIT]),
            pq_effects_digest_of_repeated(
                &[&[0x00][..], &OVER_COMPACT_SIZE_LIMIT_ENCODING].concat(),
                &encoded_output,
                OVER_COMPACT_SIZE_LIMIT,
                &[],
            )
        );
    }

    proptest! {
        #[test]
        fn typed_and_byte_layer_digests_agree(parts in arb_pq_parts()) {
            let (pq_inputs, pq_records, pq_outputs) = bytes(&parts);
            prop_assert_eq!(
                hash_pq_effects(&parts),
                hash_pq_effects_bytes(&pq_inputs, &pq_outputs)
            );
            prop_assert_eq!(hash_pq_auth(&parts), hash_pq_auth_bytes(&pq_records));
            prop_assert_eq!(&typed(&pq_inputs, &pq_records, &pq_outputs), &parts);
        }

        #[test]
        fn spent_outputs_digest_commits_to_every_field(
            parts in arb_pq_parts().prop_filter("a coin", |parts| !parts.outputs().is_empty()),
            index in any::<prop::sample::Index>(),
            byte in 0usize..PqTxOut::SERIALIZED_SIZE,
            bit in 0u8..8,
        ) {
            let coins = parts.outputs().to_vec();
            let index = index.index(coins.len());
            let mut encoded = coins[index].to_bytes();
            encoded[byte] ^= 1 << bit;
            // A flipped bit can take the value out of range; such a coin does not exist.
            if let Ok(changed) = PqTxOut::read(&encoded[..]) {
                let mut changed_coins = coins.clone();
                changed_coins[index] = changed;
                prop_assert_ne!(
                    hash_pq_spent_outputs(&changed_coins),
                    hash_pq_spent_outputs(&coins)
                );
            }
        }
    }
}
