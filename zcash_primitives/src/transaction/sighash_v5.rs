use alloc::vec::Vec;

use blake2b_simd::{Hash as Blake2bHash, Params};
use corez::io::Write;

use ::transparent::sighash::{
    SIGHASH_ANYONECANPAY, SIGHASH_MASK, SIGHASH_NONE, SIGHASH_SINGLE, TransparentAuthorizingContext,
};
use ::transparent::{address::Script, sighash::SignableInput as TransparentInput};
use zcash_encoding::Array;
use zcash_protocol::value::Zatoshis;

use crate::{
    encoding::StateWrite,
    transaction::{
        Authorization, TransactionData, TransparentDigests, TxVersion, Zip244Digests,
        coinbase::transparent_parts_are_coinbase,
        components::transparent::{write_outpoint, write_script},
        parts::TransparentPart,
        sighash::{SignableInput, SignatureHashError, transparent_input},
        txid::{
            TRANSPARENT_TXID_DOMAINS, ZCASH_TRANSPARENT_HASH_PERSONALIZATION,
            hash_transparent_txid_data, to_hash,
        },
        zip248::{BundleType, V7DigestError},
    },
};

const ZCASH_TRANSPARENT_INPUT_HASH_PERSONALIZATION: &[u8; 16] = b"Zcash___TxInHash";
const ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxTrAmountsHash";
const ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxTrScriptsHash";

fn hasher(personal: &[u8; 16]) -> StateWrite {
    StateWrite(Params::new().hash_length(32).personal(personal).to_state())
}

/// Digests over the transparent input amounts and `scriptPubKey`s that every [ZIP 244]
/// signature hash of a transaction shares.
///
/// [ZIP 244]: https://zips.z.cash/zip-0244#s-2c-amounts-sig-digest
#[derive(Clone, Debug)]
pub(crate) struct TransparentInputsDigests {
    amounts: Blake2bHash,
    scripts: Blake2bHash,
    input_amounts: Vec<Zatoshis>,
    input_scripts: Vec<Script>,
}

impl TransparentInputsDigests {
    /// Computes the digests for the inputs of `bundle`, in time linear in the number of
    /// inputs.
    fn new<P: TransparentPart>(
        bundle: &P::Bundle,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Self, V7DigestError> {
        let input_amounts = context.input_amounts();
        let input_scripts = context.input_scriptpubkeys();
        let count = P::input_count(bundle);
        if input_amounts.len() != count || input_scripts.len() != count {
            return Err(V7DigestError::MissingTransparentInputContext {
                expected: count,
                amounts: input_amounts.len(),
                scripts: input_scripts.len(),
            });
        }
        if let Some(outpoints) = context.input_outpoints() {
            if outpoints.len() != count {
                return Err(V7DigestError::MismatchedTransparentInputContext {
                    index: outpoints.len().min(count),
                });
            }
            for (index, outpoint) in outpoints.iter().enumerate() {
                if P::input(bundle, index).is_none_or(|(prevout, _)| prevout != *outpoint) {
                    return Err(V7DigestError::MismatchedTransparentInputContext { index });
                }
            }
        }
        let mut amounts = hasher(ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION);
        Array::write(&mut amounts, &input_amounts, |w, amount| {
            w.write_all(&amount.to_i64_le_bytes())
        })
        .unwrap();

        let mut scripts = hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION);
        Array::write(&mut scripts, &input_scripts, |w, script| {
            write_script(w, script)
        })
        .unwrap();

        Ok(TransparentInputsDigests {
            amounts: amounts.finalize(),
            scripts: scripts.finalize(),
            input_amounts,
            input_scripts,
        })
    }

    /// Computes the digests for `bundle` if a [ZIP 244] signature hash of a transaction
    /// containing `bundle` commits to them.
    ///
    /// Returns `None` if `bundle` has no inputs, or is a pre-v7 coinbase bundle.
    /// Version 7 determines coinbase status from a separate bundle, not a null prevout.
    ///
    /// [ZIP 244]: https://zips.z.cash/zip-0244#s-2-transparent-sig-digest
    pub(crate) fn for_part<P: TransparentPart>(
        version: TxVersion,
        bundle: &P::Bundle,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Option<Self>, V7DigestError> {
        if version != TxVersion::V7 && transparent_parts_are_coinbase::<P>(bundle) {
            Ok(None)
        } else {
            Self::new::<P>(bundle, context)
                .map(|digests| (P::input_count(bundle) != 0).then_some(digests))
        }
    }

    #[cfg(all(test, feature = "sapling", feature = "orchard"))]
    pub(crate) fn for_bundle<A: ::transparent::bundle::Authorization>(
        version: TxVersion,
        bundle: &::transparent::bundle::Bundle<A, Zatoshis>,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Option<Self>, V7DigestError> {
        Self::for_part::<super::parts::Transparent<A>>(version, bundle, context)
    }

    /// Returns the digests of a transaction with no transparent inputs: a personalized
    /// hash of the empty byte array for each field.
    pub(crate) fn empty() -> Self {
        TransparentInputsDigests {
            amounts: hasher(ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION).finalize(),
            scripts: hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION).finalize(),
            input_amounts: Vec::new(),
            input_scripts: Vec::new(),
        }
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

    /// Checks that the per-input data matches the data committed to by the shared digests.
    pub(super) fn check_prevout(
        &self,
        input: &TransparentInput<'_, Zatoshis>,
    ) -> Result<(), SignatureHashError> {
        let index = *input.index();
        if self.input_amounts.get(index) == Some(input.value())
            && self.input_scripts.get(index) == Some(input.script_pubkey())
        {
            Ok(())
        } else {
            Err(SignatureHashError::PrevoutMismatch { index })
        }
    }
}

/// Implements [ZIP 244 section S.2](https://zips.z.cash/zip-0244#s-2-transparent-sig-digest).
///
/// `inputs_digests` are the digests of the inputs of the bundle in `tx_data`, as computed
/// by [`TransparentInputsDigests::for_part`]. They are required for non-coinbase
/// inputs unless `SIGHASH_ANYONECANPAY` is selected.
pub(super) fn transparent_sig_digest<P: TransparentPart>(
    tx_data: Option<(&P::Bundle, &TransparentDigests<Blake2bHash>)>,
    inputs_digests: Option<&TransparentInputsDigests>,
    input: &SignableInput<'_>,
) -> Result<Blake2bHash, SignatureHashError> {
    let signing_position = if let SignableInput::Transparent(input) = input {
        let (bundle, _) =
            tx_data.ok_or(SignatureHashError::MissingBundle(BundleType::TRANSPARENT))?;
        let (prevout, sequence) = transparent_input::<P>(bundle, *input.index())?;
        if transparent_parts_are_coinbase::<P>(bundle) {
            return Err(SignatureHashError::CoinbaseInput);
        }
        // Every non-coinbase bundle with inputs caches its previous outputs,
        // including when this particular signature uses ANYONECANPAY.
        inputs_digests
            .expect("non-coinbase transparent inputs have precomputed previous outputs")
            .check_prevout(input)?;
        Some((input, prevout, sequence))
    } else {
        None
    };
    Ok(match tx_data {
        // No transparent inputs or outputs.
        None => hash_transparent_txid_data(None),
        // No transparent inputs, or coinbase.
        Some((bundle, txid_digests))
            if transparent_parts_are_coinbase::<P>(bundle) || P::input_count(bundle) == 0 =>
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
                hasher(TRANSPARENT_TXID_DOMAINS[0]).finalize()
            } else {
                txid_digests.prevouts_digest
            };

            let (amounts_digest, scripts_digest) = if flag_anyonecanpay {
                (
                    hasher(ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION).finalize(),
                    hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION).finalize(),
                )
            } else {
                // Empty and pre-v7 coinbase bundles returned above. Precomputation
                // requires a complete context for every other transparent bundle.
                let digests = inputs_digests
                    .expect("non-coinbase transparent inputs have precomputed previous outputs");
                (digests.amounts, digests.scripts)
            };

            let sequence_digest = if flag_anyonecanpay {
                hasher(TRANSPARENT_TXID_DOMAINS[1]).finalize()
            } else {
                txid_digests.sequence_digest
            };

            let outputs_digest = if let SignableInput::Transparent(input) = input {
                if flag_single {
                    let mut h = hasher(TRANSPARENT_TXID_DOMAINS[2]);
                    if *input.index() < P::output_count(bundle) {
                        P::write_output(bundle, *input.index(), &mut h)
                            .map_err(|_| SignatureHashError::TransparentOutputEncoding)?;
                    }
                    h.finalize()
                } else if flag_none {
                    hasher(TRANSPARENT_TXID_DOMAINS[2]).finalize()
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
            if let Some((input, prevout, sequence)) = signing_position {
                write_outpoint(&mut ch, &prevout).unwrap();
                ch.write_all(&input.value().to_i64_le_bytes()).unwrap();
                write_script(&mut ch, input.script_pubkey()).unwrap();
                ch.write_all(&sequence.to_le_bytes()).unwrap();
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
    })
}

/// Implements the [Signature Digest section of ZIP 244](https://zips.z.cash/zip-0244#signature-digest),
/// using the `txid_parts` and transparent `inputs_digests` of `tx`.
pub(crate) fn v5_signature_hash<A: Authorization>(
    tx: &TransactionData<A>,
    signable_input: &SignableInput<'_>,
    txid_parts: &Zip244Digests<Blake2bHash>,
    inputs_digests: Option<&TransparentInputsDigests>,
) -> Result<Blake2bHash, SignatureHashError> {
    // The caller must provide the transparent digests if and only if the transaction has a
    // transparent component.
    assert_eq!(
        tx.transparent_bundle().is_some(),
        txid_parts.transparent_digests.is_some()
    );

    Ok(to_hash(
        tx.version,
        tx.consensus_branch_id,
        txid_parts.header_digest,
        transparent_sig_digest::<A::Transparent>(
            tx.transparent_bundle()
                .zip(txid_parts.transparent_digests.as_ref()),
            inputs_digests,
            signable_input,
        )?,
        txid_parts.sapling_digest,
        txid_parts.orchard_digest,
    ))
}
