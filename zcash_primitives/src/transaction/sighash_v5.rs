use alloc::vec::Vec;

use blake2b_simd::{Hash as Blake2bHash, Params};
use corez::io::Write;

use ::transparent::{
    bundle::{self as transparent, OutPoint, TxOut},
    sighash::{
        SIGHASH_ANYONECANPAY, SIGHASH_MASK, SIGHASH_NONE, SIGHASH_SINGLE,
        TransparentAuthorizingContext,
    },
};
use zcash_protocol::value::Zatoshis;

use crate::{
    encoding::StateWrite,
    transaction::{
        Authorization, TransactionData, TransparentDigests, Zip244Digests,
        bytes::TransparentOutPointBytes,
        coinbase::transparent_bundle_is_coinbase,
        components::transparent::{write_outpoint, write_script},
        sighash::SignableInput,
        txid::{
            ZCASH_TRANSPARENT_HASH_PERSONALIZATION, hash_transparent_txid_data, to_hash,
            transparent_outputs_hash, transparent_prevout_hash, transparent_sequence_hash,
        },
        zip248::V7DigestError,
    },
};

const ZCASH_TRANSPARENT_INPUT_HASH_PERSONALIZATION: &[u8; 16] = b"Zcash___TxInHash";
const ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxTrAmountsHash";
const ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxTrScriptsHash";

fn hasher(personal: &[u8; 16]) -> StateWrite {
    StateWrite(Params::new().hash_length(32).personal(personal).to_state())
}

/// Shared digests of legacy input amounts and `scriptPubKey`s ([ZIP 244]), with
/// the validated coin for each input.
///
/// [ZIP 244]: https://zips.z.cash/zip-0244#s-2c-amounts-sig-digest
#[derive(Clone, Debug)]
pub(crate) struct TransparentInputsDigests {
    amounts: Blake2bHash,
    scripts: Blake2bHash,
    prevouts: Vec<TxOut<Zatoshis>>,
}

impl TransparentInputsDigests {
    /// Computes the spent-output digests and binds supplied outpoints to the input list.
    pub(crate) fn for_inputs<'a>(
        legacy: impl ExactSizeIterator<Item = TransparentOutPointBytes>,
        legacy_coins: impl ExactSizeIterator<Item = (&'a OutPoint, &'a TxOut<Zatoshis>)>,
    ) -> Result<Self, V7DigestError> {
        if legacy_coins.len() != legacy.len() {
            return Err(V7DigestError::MissingTransparentInputContext {
                expected: legacy.len(),
                actual: legacy_coins.len(),
            });
        }
        let mut amounts = hasher(ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION);
        let mut scripts = hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION);
        let mut prevouts = Vec::with_capacity(legacy.len());
        for (index, ((outpoint, coin), expected)) in legacy_coins.zip(legacy).enumerate() {
            if TransparentOutPointBytes::from(outpoint) != expected {
                return Err(V7DigestError::MismatchedTransparentInputContext { index });
            }
            amounts.write_all(&coin.value().to_i64_le_bytes()).unwrap();
            let script = coin.script_pubkey();
            // The hash writer is infallible; only the CompactSize script length can fail.
            write_script(&mut scripts, script).map_err(|_| {
                V7DigestError::TransparentInputScriptTooLarge {
                    index,
                    length: script.0.0.len(),
                }
            })?;
            prevouts.push(coin.clone());
        }

        Ok(TransparentInputsDigests {
            amounts: amounts.finalize(),
            scripts: scripts.finalize(),
            prevouts,
        })
    }

    /// Validates the previous-output context and computes the V5/V6 input commitments.
    ///
    /// Returns `None` for a bundle with no inputs or a coinbase bundle.
    ///
    /// [ZIP 244]: https://zips.z.cash/zip-0244#s-2-transparent-sig-digest
    pub(crate) fn for_bundle<A: transparent::Authorization>(
        bundle: Option<&transparent::Bundle<A, Zatoshis>>,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Option<Self>, V7DigestError> {
        if bundle.is_some_and(|bundle| bundle.has_pq()) {
            return Err(V7DigestError::EffectsVersionMismatch);
        }
        if bundle.is_some_and(transparent_bundle_is_coinbase) {
            return Ok(None);
        }
        let inputs = bundle.map_or(&[][..], |bundle| bundle.vin());
        let pq_coins = context.spent_pq_outputs().len();
        if pq_coins != 0 {
            return Err(V7DigestError::MissingPqInputContext {
                expected: 0,
                actual: pq_coins,
            });
        }
        Self::for_inputs(
            inputs.iter().map(|input| input.prevout().into()),
            context.spent_outputs(),
        )
        .map(|digests| (!inputs.is_empty()).then_some(digests))
    }

    /// Returns the digests of a transaction with no transparent inputs: a personalized
    /// hash of the empty byte array for each field.
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        TransparentInputsDigests {
            amounts: hasher(ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION).finalize(),
            scripts: hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION).finalize(),
            prevouts: Vec::new(),
        }
    }

    pub(crate) fn prevout(&self, index: usize) -> Option<&TxOut<Zatoshis>> {
        self.prevouts.get(index)
    }

    /// Returns [ZIP 248 §S.3] amounts sig digest.
    ///
    /// [ZIP 248 §S.3]: https://zips.z.cash/zip-0248#s-3-amounts_sig_digest
    pub(crate) fn amounts(&self) -> &Blake2bHash {
        &self.amounts
    }

    /// Returns [ZIP 248 §S.4] scriptpubkeys sig digest.
    ///
    /// [ZIP 248 §S.4]: https://zips.z.cash/zip-0248#s-4-scriptpubkeys_sig_digest
    pub(crate) fn scripts(&self) -> &Blake2bHash {
        &self.scripts
    }
}

/// Implements [ZIP 244 section S.2](https://zips.z.cash/zip-0244#s-2-transparent-sig-digest).
///
/// `inputs_digests` are the digests of the inputs of the bundle in `tx_data`, as computed
/// by [`TransparentInputsDigests::for_bundle`]. They are required for non-coinbase
/// inputs unless `SIGHASH_ANYONECANPAY` is selected.
pub(super) fn transparent_sig_digest<A: transparent::Authorization>(
    tx_data: Option<(
        &transparent::Bundle<A, Zatoshis>,
        &TransparentDigests<Blake2bHash>,
    )>,
    inputs_digests: Option<&TransparentInputsDigests>,
    input: &SignableInput<'_>,
) -> Blake2bHash {
    transparent_sig_digest_inner(tx_data, inputs_digests, input)
}

fn transparent_sig_digest_inner<A: transparent::Authorization>(
    tx_data: Option<(
        &transparent::Bundle<A, Zatoshis>,
        &TransparentDigests<Blake2bHash>,
    )>,
    inputs_digests: Option<&TransparentInputsDigests>,
    input: &SignableInput<'_>,
) -> Blake2bHash {
    match tx_data {
        // No transparent inputs or outputs.
        None => hash_transparent_txid_data(None),
        // No transparent inputs, or coinbase.
        Some((bundle, txid_digests))
            if transparent_bundle_is_coinbase(bundle) || bundle.vin().is_empty() =>
        {
            hash_transparent_txid_data(Some(txid_digests))
        }
        // Some transparent inputs, and not coinbase.
        Some((bundle, txid_digests)) => {
            let hash_type = input.hash_type();
            let flag_anyonecanpay = hash_type & SIGHASH_ANYONECANPAY != 0;
            let flag_single = hash_type & SIGHASH_MASK == SIGHASH_SINGLE;
            let flag_none = hash_type & SIGHASH_MASK == SIGHASH_NONE;

            let prevouts_digest = if flag_anyonecanpay {
                transparent_prevout_hash::<A>(&[])
            } else {
                txid_digests.prevouts_digest
            };

            let (amounts_digest, scripts_digest) = if flag_anyonecanpay {
                (
                    hasher(ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION).finalize(),
                    hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION).finalize(),
                )
            } else {
                match inputs_digests {
                    Some(digests) => (digests.amounts, digests.scripts),
                    None => {
                        // The public hashing boundary checks the cached previous-output
                        // digests before dispatching to ZIP 244 or ZIP 229.
                        unreachable!("transparent input digests have been checked")
                    }
                }
            };

            let sequence_digest = if flag_anyonecanpay {
                transparent_sequence_hash::<A>(&[])
            } else {
                txid_digests.sequence_digest
            };

            let outputs_digest = if let SignableInput::Transparent(input) = input {
                if flag_single {
                    if *input.index() < bundle.vout().len() {
                        transparent_outputs_hash(&[&bundle.vout()[*input.index()]])
                    } else {
                        transparent_outputs_hash::<TxOut<Zatoshis>>(&[])
                    }
                } else if flag_none {
                    transparent_outputs_hash::<TxOut<Zatoshis>>(&[])
                } else {
                    txid_digests.outputs_digest
                }
            } else {
                txid_digests.outputs_digest
            };

            //S.2g.i:   prevout      (field encoding)
            //S.2g.ii:  value        (8-byte signed little-endian)
            //S.2g.iii: scriptPubKey (field encoding)
            //S.2g.iv:  nSequence    (4-byte unsigned little-endian)
            let mut ch = hasher(ZCASH_TRANSPARENT_INPUT_HASH_PERSONALIZATION);
            if let SignableInput::Transparent(input) = input {
                let txin = &bundle.vin()[*input.index()];
                write_outpoint(&mut ch, txin.prevout()).unwrap();
                ch.write_all(&input.value().to_i64_le_bytes()).unwrap();
                write_script(&mut ch, input.script_pubkey()).unwrap();
                ch.write_all(&txin.sequence().to_le_bytes()).unwrap();
            }
            let txin_sig_digest = ch.finalize();

            let mut h = hasher(ZCASH_TRANSPARENT_HASH_PERSONALIZATION);
            h.write_all(&[hash_type]).unwrap();
            h.write_all(prevouts_digest.as_bytes()).unwrap();
            h.write_all(amounts_digest.as_bytes()).unwrap();
            h.write_all(scripts_digest.as_bytes()).unwrap();
            h.write_all(sequence_digest.as_bytes()).unwrap();
            h.write_all(outputs_digest.as_bytes()).unwrap();
            h.write_all(txin_sig_digest.as_bytes()).unwrap();
            h.finalize()
        }
    }
}

/// Implements the [Signature Digest section of ZIP 244](https://zips.z.cash/zip-0244#signature-digest),
/// using the `txid_parts` and transparent `inputs_digests` of `tx`.
pub(crate) fn v5_signature_hash<
    TA: transparent::Authorization,
    A: Authorization<TransparentAuth = TA>,
>(
    tx: &TransactionData<A>,
    signable_input: &SignableInput<'_>,
    txid_parts: &Zip244Digests<Blake2bHash>,
    inputs_digests: Option<&TransparentInputsDigests>,
) -> Blake2bHash {
    // The caller must provide the transparent digests if and only if the transaction has a
    // transparent component.
    assert_eq!(
        tx.transparent_bundle().is_some(),
        txid_parts.transparent_digests.is_some()
    );

    to_hash(
        tx.version,
        tx.consensus_branch_id,
        txid_parts.header_digest,
        transparent_sig_digest(
            tx.transparent_bundle()
                .zip(txid_parts.transparent_digests.as_ref()),
            inputs_digests,
            signable_input,
        ),
        txid_parts.sapling_digest,
        txid_parts.orchard_digest,
    )
}
