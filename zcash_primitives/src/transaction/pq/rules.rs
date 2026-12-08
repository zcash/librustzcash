//! Transaction-local rules for the post-quantum (PQ) inputs and outputs of a version 7
//! transaction.
//!
//! [`TransactionData::check_v7_consensus_rules`] applies each rule for transparent
//! inputs and outputs to the legacy and the PQ entries together. The parts of those
//! rules that read the PQ lists are here, so that the check itself only calls them.
//! Rules that need the spent coins, a block height or the evaluation of a script are
//! left to the consumer, as they are for legacy entries.
//!
//! [`TransactionData::check_v7_consensus_rules`]: crate::transaction::TransactionData::check_v7_consensus_rules

use alloc::collections::BTreeSet;

use ::transparent::bundle::{Authorization, Bundle, OutPoint};
use zcash_protocol::value::Zatoshis;

use super::{MAX_V7_TRANSPARENT_INPUTS_PER_LIST, PqFormat, PqParts, PqScheme, pq_parameters};
use crate::transaction::V7ConsensusError;

/// Checks that a coinbase transaction has no PQ input.
///
/// [ZIP 248 §Bundle-local rules]: a coinbase transaction must not spend any
/// transparent output, so its transparent bundle must have `pq_in_count = 0`.
pub(crate) fn check_coinbase<A: Authorization>(
    pq_parts: &PqParts<A>,
) -> Result<(), V7ConsensusError> {
    let pq_in_count = pq_parts.inputs().len();
    if pq_in_count > 0 {
        return Err(V7ConsensusError::CoinbasePqInputs { pq_in_count });
    }
    Ok(())
}

/// Returns `true` if a PQ input refers to the null outpoint.
///
/// [ZIP 248 §Transparent Effecting Data]: a PQ input must not reference the null
/// outpoint.
pub(crate) fn has_null_prevout<A: Authorization>(pq_parts: &PqParts<A>) -> bool {
    pq_parts
        .inputs()
        .iter()
        .any(|input| input.prevout() == &OutPoint::NULL)
}

/// Returns the total value of the PQ outputs, in zatoshis.
///
/// The sum cannot overflow: each value is at most `MAX_MONEY`, which is below 2^51,
/// and a list in memory has fewer than 2^64 entries.
pub(crate) fn output_total<A: Authorization>(pq_parts: &PqParts<A>) -> i128 {
    pq_parts
        .outputs()
        .iter()
        .map(|output| i128::from(output.value().into_u64()))
        .sum()
}

/// Checks that each of `pairs`, the (format, scheme) pairs of the PQ outputs of a
/// transaction in order, is defined.
///
/// "PQ outputs" of the draft ZIP "Post-Quantum Transparent Protocol": a transaction
/// that contains a PQ output with an undefined pair is invalid.
pub(crate) fn check_output_pairs(
    pairs: impl IntoIterator<Item = (PqFormat, PqScheme)>,
) -> Result<(), V7ConsensusError> {
    for (index, (format, scheme)) in pairs.into_iter().enumerate() {
        if pq_parameters(format, scheme).is_none() {
            return Err(V7ConsensusError::UndefinedPqParameters {
                index,
                format,
                scheme,
            });
        }
    }
    Ok(())
}

/// Checks that every PQ output has a defined (format, scheme) pair; see
/// [`check_output_pairs`].
///
/// A transaction that is read from bytes has only defined pairs. Typed data that is
/// built in memory can have any pair, so the rule is also applied here.
pub(crate) fn check_output_parameters<A: Authorization>(
    pq_parts: &PqParts<A>,
) -> Result<(), V7ConsensusError> {
    check_output_pairs(
        pq_parts
            .outputs()
            .iter()
            .map(|output| (output.format(), output.scheme())),
    )
}

/// Checks three rules for the transparent inputs and outputs of a version 7
/// transaction that are proposed amendments to [ZIP 248] and not yet part of it.
///
/// They apply to every version 7 transaction, with or without PQ entries. They are
/// together in this function so that each can be changed or removed in one place.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
pub(crate) fn check_v7_transparent_draft_rules<A: Authorization>(
    legacy: Option<&Bundle<A, Zatoshis>>,
    pq_parts: &PqParts<A>,
) -> Result<(), V7ConsensusError> {
    let (legacy_inputs, legacy_outputs) = legacy.map_or((&[][..], &[][..]), |bundle| {
        (&bundle.vin[..], &bundle.vout[..])
    });

    // TODO: valargroup/zips pull request 30 proposes this rule. Remove it if the ZIP
    // does not adopt it.
    //
    // A signature digest commits to the position of its input in two bytes. In a
    // longer list, an input whose script checks no signature would be valid at a
    // position that no digest can name.
    let tx_in_count = legacy_inputs.len();
    let pq_in_count = pq_parts.inputs().len();
    if tx_in_count > MAX_V7_TRANSPARENT_INPUTS_PER_LIST
        || pq_in_count > MAX_V7_TRANSPARENT_INPUTS_PER_LIST
    {
        return Err(V7ConsensusError::TooManyTransparentInputs {
            tx_in_count,
            pq_in_count,
        });
    }

    // TODO: valargroup/zips pull request 31 proposes this rule. Remove it if the ZIP
    // does not adopt it.
    //
    // Legacy and PQ outputs are both transparent outputs, so the limit is on their
    // total. `Zatoshis` addition fails above `MAX_MONEY`, so no number of outputs can
    // wrap the sum.
    let output_total: Option<Zatoshis> = legacy_outputs
        .iter()
        .map(|output| output.value())
        .chain(pq_parts.outputs().iter().map(|output| output.value()))
        .sum();
    if output_total.is_none() {
        return Err(V7ConsensusError::TransparentOutputTotalTooLarge);
    }

    // TODO: valargroup/zips pull request 32 proposes this rule. Remove it if the ZIP
    // does not adopt it.
    //
    // Both kinds of input spend from one set of coins, so a previous output that is
    // repeated within either list, or across the two, would be spent twice.
    let mut seen = BTreeSet::new();
    let prevouts = legacy_inputs
        .iter()
        .map(|input| input.prevout())
        .chain(pq_parts.inputs().iter().map(|input| input.prevout()));
    for prevout in prevouts {
        if !seen.insert(prevout) {
            return Err(V7ConsensusError::DuplicateTransparentPrevout);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, format, string::ToString, vec, vec::Vec};

    use corez::io;
    use orchard::bundle::{BundleVersion, Flags};
    use proptest::{
        prelude::*,
        strategy::ValueTree,
        test_runner::{Config, TestRunner},
    };
    use zcash_protocol::{
        consensus::{BlockHeight, BranchId},
        constants::MAX_BLOCK_BYTES,
        value::{MAX_MONEY, ZatBalance, Zatoshis},
    };
    use zcash_script::script;

    use ::transparent::{
        address::Script,
        bundle::{Authorized as TransparentAuthorized, Bundle, OutPoint, TxIn, TxOut},
        sighash::TransparentSigningContext,
    };

    use super::super::{
        MAX_V7_TRANSPARENT_INPUTS_PER_LIST, PQ_FORMAT_0, PQ_SCHEME_BONSAI, PqCommitment, PqFormat,
        PqParts, PqScheme, PqTxIn, PqTxOut, fixtures, testing::arb_pq_parts,
    };
    use crate::transaction::{
        Authorized, Transaction, TransactionData, TxId, TxVersion, V7ConsensusError,
        V7ValidationError,
        bytes::{
            PqOutputBytes, TransactionBytes, TransparentAuthBytes, TransparentEffectsBytes,
            TransparentInputAuthBytes, TransparentInputEffectingBytes, TransparentOutPointBytes,
            TransparentOutputValueBytes, TransparentScriptBytes, TransparentSighashInfoBytes,
        },
        components::orchard::testing as orchard_testing,
        sighash::{PrecomputedSighashData, SignableInput, V7SignatureContext},
        zip248::{BundleId, BundleType, BundleVariant, CoinbaseBundle, ValuePoolDeltas},
    };

    /// The expiry height of the transactions that are not coinbase transactions.
    const EXPIRY_HEIGHT: u32 = 100;

    /// The block height, and so the expiry height, of the coinbase transactions.
    const COINBASE_HEIGHT: u32 = 3_000_001;

    /// The `flagsOrchard` byte with `enableSpends` and `enableOutputs` set.
    const SPENDS_AND_OUTPUTS_ENABLED: u8 = 0b11;

    /// The (format, scheme) pairs that the tests use as undefined ones: another format,
    /// another scheme of format 0, and scheme 0 of format 0.
    const UNDEFINED_PAIRS: [(u8, u8); 3] = [(1, 1), (0, 2), (0, 0)];

    /// The encoded size of the effecting data of one input: a 36-byte outpoint and a
    /// 4-byte sequence number.
    const INPUT_EFFECTING_SIZE: usize = 40;

    /// The position of the format byte of the second PQ output in the encoding of the
    /// `pq-outputs` fixture, by ZIP 248 "Transaction Format" and "Transparent Effecting
    /// Data": a 16-byte header; a count and two 10-byte value pool deltas; the count of
    /// the effecting map and the type, variant and length of its entry; `tx_in_count`
    /// and one input; `tx_out_count`, `pq_in_count` and `pq_out_count`; the first
    /// 42-byte PQ output; the 8-byte value of the second.
    const PQ_OUTPUTS_SECOND_PAIR_OFFSET: usize =
        16 + (1 + 2 * 10) + 4 + (1 + INPUT_EFFECTING_SIZE) + 3 + 42 + 8;

    type LegacyBundle = Bundle<TransparentAuthorized, Zatoshis>;

    fn outpoint(txid_byte: u8, index: u32) -> OutPoint {
        OutPoint::new([txid_byte; 32], index)
    }

    fn script_sig() -> Script {
        Script(script::Code(vec![0x51]))
    }

    fn zat(value: u64) -> Zatoshis {
        Zatoshis::from_u64(value).unwrap()
    }

    /// A legacy bundle that spends `inputs` and has outputs worth `outputs`, or `None`
    /// without either: typed data has no bundle then.
    fn legacy(inputs: &[OutPoint], outputs: &[u64]) -> Option<LegacyBundle> {
        (!(inputs.is_empty() && outputs.is_empty())).then(|| Bundle {
            vin: inputs
                .iter()
                .map(|prevout| TxIn::from_parts(prevout.clone(), script_sig(), u32::MAX))
                .collect(),
            vout: outputs
                .iter()
                .map(|&value| TxOut::new(zat(value), script_sig()))
                .collect(),
            authorization: TransparentAuthorized,
        })
    }

    /// A PQ output of `value` with the pair (`format`, `scheme`).
    fn pq_output(value: u64, format: u8, scheme: u8) -> PqTxOut {
        PqTxOut::from_parts(
            zat(value),
            PqFormat::new(format),
            PqScheme::new(scheme),
            PqCommitment::new([0x11; 32]),
        )
    }

    /// PQ parts that spend `inputs` and have outputs worth `outputs`, each with the
    /// defined pair.
    fn pq(inputs: &[OutPoint], outputs: &[u64]) -> PqParts<TransparentAuthorized> {
        PqParts::from_parts(
            inputs
                .iter()
                .map(|prevout| PqTxIn::from_parts(prevout.clone(), script_sig(), u32::MAX))
                .collect(),
            outputs
                .iter()
                .map(|&value| pq_output(value, PQ_FORMAT_0.to_u8(), PQ_SCHEME_BONSAI.to_u8()))
                .collect(),
        )
    }

    /// Version 7 data with the given parts and nothing else.
    fn data(
        deltas: ValuePoolDeltas,
        legacy: Option<LegacyBundle>,
        pq_parts: PqParts<TransparentAuthorized>,
        orchard: Option<orchard::Bundle<orchard::bundle::Authorized, ZatBalance>>,
        coinbase: Option<CoinbaseBundle>,
    ) -> TransactionData<Authorized> {
        let expiry_height = if coinbase.is_some() {
            COINBASE_HEIGHT
        } else {
            EXPIRY_HEIGHT
        };
        TransactionData::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(expiry_height),
            deltas,
            legacy,
            None,
            None,
            orchard,
            None,
            coinbase,
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .unwrap()
        .with_pq_parts(pq_parts)
        .unwrap()
    }

    /// A transaction whose transparent inputs pay for its transparent outputs: every
    /// value pool delta is zero. The rules accept a zero transparent delta for any
    /// outputs when there is an input, because they do not know what the inputs are
    /// worth.
    fn spending(
        legacy: Option<LegacyBundle>,
        pq_parts: PqParts<TransparentAuthorized>,
    ) -> TransactionData<Authorized> {
        data(ValuePoolDeltas::empty(), legacy, pq_parts, None, None)
    }

    /// A transaction that moves `value` out of the Orchard pool and into its
    /// transparent entries: its transparent delta is `-value`.
    fn funded_by_orchard(
        value: u64,
        legacy: Option<LegacyBundle>,
        pq_parts: PqParts<TransparentAuthorized>,
    ) -> TransactionData<Authorized> {
        let balance = ZatBalance::from_u64(value).unwrap();
        let mut runner = TestRunner::deterministic();
        let arbitrary = orchard_testing::arb_bundle(1)
            .new_tree(&mut runner)
            .unwrap()
            .current();
        let version = BundleVersion::orchard_v3();
        let bundle = orchard::Bundle::try_from_parts(
            arbitrary.actions().clone(),
            Flags::from_byte(SPENDS_AND_OUTPUTS_ENABLED, version).unwrap(),
            balance,
            *arbitrary.anchor(),
            arbitrary.authorization().clone(),
            version,
        )
        .unwrap();

        let mut deltas = ValuePoolDeltas::empty();
        deltas.set_transparent(-balance).unwrap();
        deltas
            .set_zec_value(
                BundleId::new(BundleType::ORCHARD, BundleVariant::DEFAULT),
                balance,
            )
            .unwrap();
        data(deltas, legacy, pq_parts, Some(bundle), None)
    }

    /// A coinbase transaction of a block whose subsidy is `payout`, with no lockbox
    /// deposit and no fees: its coinbase delta is `payout` and its transparent delta
    /// is `-payout`.
    fn coinbase(
        payout: u64,
        legacy: Option<LegacyBundle>,
        pq_parts: PqParts<TransparentAuthorized>,
    ) -> TransactionData<Authorized> {
        let bundle = CoinbaseBundle::from_parts(
            BlockHeight::from_u32(COINBASE_HEIGHT),
            zat(payout),
            vec![],
            vec![],
            vec![],
            None,
        )
        .unwrap();
        let balance = ZatBalance::from_u64(payout).unwrap();
        let mut deltas = ValuePoolDeltas::empty();
        deltas.set_transparent(-balance).unwrap();
        deltas.set_coinbase(balance).unwrap();
        data(deltas, legacy, pq_parts, None, Some(bundle))
    }

    /// Writes `data` and reads it back at the byte layer.
    fn to_bytes(data: TransactionData<Authorized>) -> (Transaction, TransactionBytes) {
        let tx = data.freeze().unwrap();
        let mut encoded = Vec::new();
        tx.write(&mut encoded).unwrap();
        let bytes = TransactionBytes::read(&encoded[..]).unwrap();
        (tx, bytes)
    }

    /// Asserts that the typed check accepts `data`, and that the byte-layer validator
    /// accepts its encoding.
    #[track_caller]
    fn accepted(data: TransactionData<Authorized>) {
        assert_eq!(data.check_v7_consensus_rules(), Ok(()));
        let (tx, bytes) = to_bytes(data);
        assert_eq!(bytes.validate_v7().map(|valid| valid.txid()), Ok(tx.txid()));
    }

    /// Asserts that the typed check refuses `data` with `expected`, and that the
    /// byte-layer validator refuses its encoding with the same error. The encoding
    /// still reads: the rules are not parsing rules.
    #[track_caller]
    fn refused(data: TransactionData<Authorized>, expected: V7ConsensusError) {
        assert_eq!(data.check_v7_consensus_rules(), Err(expected.clone()));
        let (tx, bytes) = to_bytes(data);
        assert_eq!(bytes.v7_txid(&()).unwrap(), tx.txid());
        assert_eq!(
            bytes.validate_v7().map(|valid| valid.txid()),
            Err(V7ValidationError::Consensus(expected))
        );
    }

    /// `count` distinct outpoints of the transaction whose ID is 32 `txid_byte` bytes.
    fn outpoints(txid_byte: u8, count: usize) -> Vec<OutPoint> {
        (0..count)
            .map(|index| outpoint(txid_byte, u32::try_from(index).unwrap()))
            .collect()
    }

    #[test]
    fn a_coinbase_transaction_cannot_spend_a_pq_coin() {
        let a = || outpoint(1, 0);
        let b = || outpoint(2, 0);

        // PQ outputs are allowed, alone or beside legacy outputs.
        accepted(coinbase(900, None, pq(&[], &[900])));
        accepted(coinbase(900, legacy(&[], &[500]), pq(&[], &[400])));

        refused(
            coinbase(900, None, pq(&[a()], &[900])),
            V7ConsensusError::CoinbasePqInputs { pq_in_count: 1 },
        );
        refused(
            coinbase(900, legacy(&[], &[500]), pq(&[a(), b()], &[400])),
            V7ConsensusError::CoinbasePqInputs { pq_in_count: 2 },
        );
        // With an input of each kind, the error is the one for legacy inputs.
        refused(
            coinbase(900, legacy(&[a()], &[500]), pq(&[b()], &[400])),
            V7ConsensusError::CoinbaseTransparentInputs { tx_in_count: 1 },
        );
    }

    #[test]
    fn the_byte_layer_refuses_a_coinbase_pq_input_before_converting_bundles() {
        // The coinbase fixture, with one PQ input whose authorizing record names
        // signature hash variant 1. Typed conversion refuses that record, so the error
        // below can only come from the check on the bytes.
        let mut fixture = fixtures::coinbase();
        fixture.effects = TransparentEffectsBytes::from_parts_with_pq(
            vec![],
            vec![],
            vec![fixtures::pq_inputs()[0].clone()],
            fixture.effects.pq_outputs().to_vec(),
        )
        .with_lock_time(fixtures::LOCK_TIME);
        fixture.auth = Some(TransparentAuthBytes::from_parts_with_pq(
            vec![],
            vec![TransparentInputAuthBytes::from_parts(
                TransparentSighashInfoBytes::from_bytes(vec![0x01]),
                TransparentScriptBytes::from_bytes(vec![0x51]),
            )],
        ));
        let bytes = fixture.transaction();
        assert!(TransactionData::<Authorized>::from_bytes(bytes.clone(), BranchId::Nu8).is_err());
        assert_eq!(
            bytes.validate_v7().map(|valid| valid.txid()),
            Err(V7ValidationError::Consensus(
                V7ConsensusError::CoinbasePqInputs { pq_in_count: 1 }
            ))
        );
    }

    #[test]
    fn pq_inputs_need_authorizing_data() {
        // PQ inputs only: the error names their number.
        let mut pq_only = fixtures::pq_only();
        pq_only.auth = None;
        let bytes = pq_only.transaction();
        let mut encoded = Vec::new();
        bytes.write(&mut encoded).unwrap();
        // The byte layer reads the transaction; the rule is a consensus rule.
        assert_eq!(TransactionBytes::read(&encoded[..]).unwrap(), bytes);
        assert_eq!(
            bytes.validate_v7().map(|valid| valid.txid()),
            Err(V7ValidationError::MissingPqInputAuth { pq_in_count: 2 })
        );
        assert!(Transaction::read(&encoded[..], BranchId::Nu8).is_err());

        // With a legacy input as well, the error is the one for legacy inputs.
        let mut mixed = fixtures::mixed();
        mixed.auth = None;
        assert_eq!(
            mixed.transaction().validate_v7().map(|valid| valid.txid()),
            Err(V7ValidationError::MissingTransparentAuth { tx_in_count: 1 })
        );

        // PQ outputs need none.
        let outputs_only = fixtures::coinbase();
        assert!(outputs_only.auth.is_none());
        assert!(outputs_only.transaction().validate_v7().is_ok());
    }

    #[test]
    fn a_pq_input_cannot_spend_the_null_outpoint() {
        let a = || outpoint(1, 0);
        let b = || outpoint(2, 0);
        for (legacy_inputs, pq_inputs) in [
            (vec![], vec![OutPoint::NULL]),
            (vec![a()], vec![OutPoint::NULL]),
            (vec![a()], vec![b(), OutPoint::NULL]),
        ] {
            refused(
                spending(legacy(&legacy_inputs, &[500]), pq(&pq_inputs, &[400])),
                V7ConsensusError::NullPrevout,
            );
        }
        // The null outpoint is the all-zero transaction ID with the highest index.
        // Either half alone is an ordinary outpoint.
        accepted(spending(
            legacy(&[a()], &[500]),
            pq(
                &[outpoint(0, 0), OutPoint::new([0xff; 32], u32::MAX)],
                &[400],
            ),
        ));
    }

    #[test]
    fn pq_entries_meet_the_input_side_and_output_side_conditions() {
        let a = || outpoint(1, 0);
        let b = || outpoint(2, 0);

        // A PQ input is an input, and a PQ output is an output.
        accepted(spending(None, pq(&[a()], &[400])));
        accepted(spending(legacy(&[a()], &[]), pq(&[], &[400])));
        accepted(spending(legacy(&[], &[500]), pq(&[a()], &[])));

        // Outputs of both kinds and no input; inputs of both kinds and no output.
        refused(
            spending(legacy(&[], &[500]), pq(&[], &[400])),
            V7ConsensusError::MissingInputSideCondition,
        );
        refused(
            spending(None, pq(&[a()], &[])),
            V7ConsensusError::MissingOutputSideCondition,
        );
        refused(
            spending(legacy(&[a()], &[]), pq(&[b()], &[])),
            V7ConsensusError::MissingOutputSideCondition,
        );
    }

    #[test]
    fn a_transparent_delta_needs_a_legacy_or_a_pq_entry() {
        // The coinbase transaction pays PQ outputs only, so typed data has no legacy
        // bundle, and its transparent delta still has its effecting bundle.
        let paid = coinbase(900, None, pq(&[], &[900]));
        assert!(paid.transparent_bundle().is_none());
        accepted(paid);

        // Without an entry of either kind there is no bundle for the delta.
        assert_eq!(
            coinbase(900, None, PqParts::empty()).check_v7_consensus_rules(),
            Err(V7ConsensusError::MissingEffectBundle {
                bundle_type: BundleType::TRANSPARENT.to_u64()
            })
        );
    }

    #[test]
    fn the_transparent_delta_covers_legacy_and_pq_outputs() {
        let a = || outpoint(1, 0);
        let b = || outpoint(2, 0);

        // With an input of either kind, the delta takes at most the value of the
        // outputs out of the transaction: 500 of legacy outputs and 1,000 of PQ
        // outputs.
        for inputs in [
            (vec![a()], vec![]),
            (vec![], vec![a()]),
            (vec![a()], vec![b()]),
        ] {
            let with_delta = |value| {
                funded_by_orchard(value, legacy(&inputs.0, &[500]), pq(&inputs.1, &[400, 600]))
            };
            accepted(with_delta(1_500));
            // Less is fine: the inputs pay the rest.
            accepted(with_delta(1_499));
            refused(
                with_delta(1_501),
                V7ConsensusError::TransparentDeltaMismatch,
            );
        }

        // Without inputs of either kind, the delta is exactly the negated value of the
        // outputs: 500 of legacy outputs and 400 of PQ outputs, or 900 of PQ outputs.
        for (legacy_outputs, pq_outputs) in [(&[500][..], &[400][..]), (&[], &[400, 500])] {
            let orchard =
                |value| funded_by_orchard(value, legacy(&[], legacy_outputs), pq(&[], pq_outputs));
            let coinbase =
                |value| coinbase(value, legacy(&[], legacy_outputs), pq(&[], pq_outputs));
            accepted(orchard(900));
            accepted(coinbase(900));
            for value in [899, 901] {
                refused(orchard(value), V7ConsensusError::TransparentDeltaMismatch);
                refused(coinbase(value), V7ConsensusError::TransparentDeltaMismatch);
            }
        }
    }

    #[test]
    fn a_pq_output_needs_a_defined_format_and_scheme() {
        let a = || outpoint(1, 0);
        for (format, scheme) in UNDEFINED_PAIRS {
            let undefined = pq_output(400, format, scheme);
            let defined = pq_output(600, PQ_FORMAT_0.to_u8(), PQ_SCHEME_BONSAI.to_u8());
            let error = |index| V7ConsensusError::UndefinedPqParameters {
                index,
                format: PqFormat::new(format),
                scheme: PqScheme::new(scheme),
            };
            // A reader of typed data names the first undefined pair, which is
            // (`format`, `scheme`) in each case below.
            let reader_error =
                format!("PQ output format {format} and scheme {scheme} are not a defined pair");

            // The error names the first such output.
            for (outputs, index) in [
                (vec![undefined], 0),
                (vec![defined, undefined], 1),
                (vec![defined, undefined, pq_output(1, 7, 7)], 1),
            ] {
                let tx = spending(legacy(&[a()], &[500]), PqParts::from_parts(vec![], outputs));
                // The typed data was built in memory. Its encoding is not read back as
                // typed data, so the pair cannot come from the wire; the byte layer
                // reads the encoding and writes the same bytes.
                let mut encoded = Vec::new();
                tx.clone().freeze().unwrap().write(&mut encoded).unwrap();
                let read_error = Transaction::read(&encoded[..], BranchId::Nu8).unwrap_err();
                assert_eq!(read_error.kind(), io::ErrorKind::InvalidData);
                assert_eq!(read_error.to_string(), reader_error);
                let bytes = TransactionBytes::read(&encoded[..]).unwrap();
                let mut rewritten = Vec::new();
                bytes.write(&mut rewritten).unwrap();
                assert_eq!(rewritten, encoded);
                assert_eq!(
                    TransactionData::from_bytes(bytes.clone(), BranchId::Nu8)
                        .unwrap_err()
                        .to_string(),
                    reader_error
                );
                assert_eq!(
                    TransactionData::from_effects_bytes(bytes, BranchId::Nu8)
                        .unwrap_err()
                        .to_string(),
                    reader_error
                );
                refused(tx, error(index));
            }
        }
    }

    #[test]
    fn an_undefined_pair_on_the_wire_is_held_as_bytes_and_refused_as_typed_data() {
        // The `pq-outputs` fixture with the pair of its second output replaced in the
        // byte layer, so that the typed layer is not what puts it there.
        for (format, scheme) in UNDEFINED_PAIRS {
            let mut fixture = fixtures::pq_outputs_only();
            let outputs = fixture.effects.pq_outputs();
            let replaced = PqOutputBytes::from_parts(
                outputs[1].value(),
                PqFormat::new(format),
                PqScheme::new(scheme),
                *outputs[1].commitment(),
            );
            fixture.effects = TransparentEffectsBytes::from_parts_with_pq(
                fixture.effects.inputs().to_vec(),
                vec![],
                vec![],
                vec![outputs[0], replaced],
            )
            .with_lock_time(fixtures::LOCK_TIME);
            let bytes = fixture.transaction();

            // The byte layer reads the transaction, writes the same bytes and has a
            // transaction ID for it.
            let mut encoded = Vec::new();
            bytes.write(&mut encoded).unwrap();
            assert_eq!(TransactionBytes::read(&encoded[..]).unwrap(), bytes);
            assert_eq!(
                encoded[PQ_OUTPUTS_SECOND_PAIR_OFFSET..][..2],
                [format, scheme]
            );
            assert!(bytes.v7_txid(&()).is_ok());

            // The validator names the rule and the output.
            assert_eq!(
                bytes.validate_v7().map(|valid| valid.txid()),
                Err(V7ValidationError::Consensus(
                    V7ConsensusError::UndefinedPqParameters {
                        index: 1,
                        format: PqFormat::new(format),
                        scheme: PqScheme::new(scheme),
                    }
                ))
            );

            // Every reader of typed data refuses the transaction.
            let expected =
                format!("PQ output format {format} and scheme {scheme} are not a defined pair");
            for error in [
                Transaction::read(&encoded[..], BranchId::Nu8).unwrap_err(),
                TransactionData::from_bytes(bytes.clone(), BranchId::Nu8).unwrap_err(),
                TransactionData::from_effects_bytes(bytes, BranchId::Nu8).unwrap_err(),
            ] {
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                assert_eq!(error.to_string(), expected);
            }
        }
    }

    #[test]
    fn each_input_list_holds_at_most_65_536_entries() {
        const MAX: usize = 65_536;
        assert_eq!(MAX_V7_TRANSPARENT_INPUTS_PER_LIST, MAX);
        // The cap is the number of positions that two bytes can name.
        assert_eq!(MAX - 1, usize::from(u16::MAX));

        // These transactions are too large to encode, so only the typed check sees
        // them.
        let with_inputs = |tx_in_count, pq_in_count| {
            spending(
                legacy(&outpoints(1, tx_in_count), &[500]),
                pq(&outpoints(2, pq_in_count), &[400]),
            )
            .check_v7_consensus_rules()
        };
        assert_eq!(with_inputs(MAX, MAX), Ok(()));
        for (tx_in_count, pq_in_count) in [(MAX + 1, 0), (0, MAX + 1), (MAX + 1, MAX), (1, MAX + 1)]
        {
            assert_eq!(
                with_inputs(tx_in_count, pq_in_count),
                Err(V7ConsensusError::TooManyTransparentInputs {
                    tx_in_count,
                    pq_in_count
                })
            );
        }
    }

    /// The digest that the signature of PQ input `index` signs, in a transaction with
    /// `pq_in_count` PQ inputs and no legacy input.
    fn pq_signature_digest(pq_in_count: usize, index: usize) -> [u8; 32] {
        let tx = spending(None, pq(&outpoints(2, pq_in_count), &[400]));
        let coins =
            vec![pq_output(700, PQ_FORMAT_0.to_u8(), PQ_SCHEME_BONSAI.to_u8()); pq_in_count];
        let prepared = PrecomputedSighashData::new_zip244_with_pq_context(
            tx,
            &(),
            &TransparentSigningContext::new(vec![]),
            &coins,
        )
        .unwrap();
        *prepared
            .signature_hash(&SignableInput::V7(V7SignatureContext::PqInput { index }))
            .as_ref()
    }

    #[test]
    fn the_last_position_of_a_full_input_list_has_a_signature_digest() {
        let last = MAX_V7_TRANSPARENT_INPUTS_PER_LIST - 1;
        assert_ne!(
            pq_signature_digest(MAX_V7_TRANSPARENT_INPUTS_PER_LIST, last),
            pq_signature_digest(MAX_V7_TRANSPARENT_INPUTS_PER_LIST, last - 1)
        );
    }

    /// The rules refuse a list this long. Data that skips them has an input that no
    /// signature digest can name.
    #[test]
    #[should_panic(expected = "signature index must fit in two bytes")]
    fn the_position_after_a_full_input_list_has_no_signature_digest() {
        pq_signature_digest(
            MAX_V7_TRANSPARENT_INPUTS_PER_LIST + 1,
            MAX_V7_TRANSPARENT_INPUTS_PER_LIST,
        );
    }

    /// The signature digest of an input panics if the position of the input has no
    /// two-byte encoding. No transaction read from bytes has such an input, because one
    /// bundle entry is at most `MAX_BLOCK_BYTES` long. If this fails, that is no longer
    /// so, and the readers need the limit that the rules have.
    #[test]
    fn an_input_list_read_from_bytes_is_shorter_than_the_cap() {
        let most_inputs_in_an_entry = MAX_BLOCK_BYTES / INPUT_EFFECTING_SIZE;
        assert!(most_inputs_in_an_entry < MAX_V7_TRANSPARENT_INPUTS_PER_LIST);
    }

    #[test]
    fn transparent_outputs_are_worth_at_most_max_money_together() {
        let half = MAX_MONEY / 2;
        let with_outputs = |legacy_outputs: &[u64], pq_outputs: &[u64]| {
            spending(
                legacy(&[outpoint(1, 0)], legacy_outputs),
                pq(&[outpoint(2, 0)], pq_outputs),
            )
        };

        // Up to the limit, whichever list has the value. Outputs of no value count for
        // nothing.
        for (legacy_outputs, pq_outputs) in [
            (&[0][..], &[0][..]),
            (&[0, 0], &[0, 0]),
            (&[MAX_MONEY], &[0]),
            (&[0], &[MAX_MONEY]),
            (&[MAX_MONEY], &[]),
            (&[], &[MAX_MONEY]),
            (&[half], &[MAX_MONEY - half]),
            (&[MAX_MONEY - 1], &[1]),
            (&[half, 0], &[0, MAX_MONEY - half]),
        ] {
            accepted(with_outputs(legacy_outputs, pq_outputs));
        }

        // One zatoshi more, including totals that neither list reaches alone.
        for (legacy_outputs, pq_outputs) in [
            (&[MAX_MONEY][..], &[1][..]),
            (&[1], &[MAX_MONEY]),
            (&[half + 1], &[MAX_MONEY - half]),
            (&[MAX_MONEY, 1], &[]),
            (&[], &[MAX_MONEY, 1]),
            (&[MAX_MONEY], &[MAX_MONEY]),
        ] {
            refused(
                with_outputs(legacy_outputs, pq_outputs),
                V7ConsensusError::TransparentOutputTotalTooLarge,
            );
        }

        // The rule holds for a transaction with no PQ entry at all.
        refused(
            spending(legacy(&[outpoint(1, 0)], &[MAX_MONEY, 1]), PqParts::empty()),
            V7ConsensusError::TransparentOutputTotalTooLarge,
        );
    }

    #[test]
    fn an_output_total_past_64_bits_is_refused_without_wrapping() {
        // This many outputs of `MAX_MONEY` are worth more than `i64::MAX` and more than
        // `u64::MAX`.
        const PAST_I64: usize = 4_393;
        const PAST_U64: usize = 8_785;
        let total = |count: usize| u128::from(MAX_MONEY) * u128::try_from(count).unwrap();
        assert!(total(PAST_I64) > u128::try_from(i64::MAX).unwrap());
        assert!(total(PAST_U64) > u128::from(u64::MAX));

        for count in [PAST_I64, PAST_U64] {
            for legacy_count in [0, count / 2, count] {
                let tx = spending(
                    legacy(&[outpoint(1, 0)], &vec![MAX_MONEY; legacy_count]),
                    pq(&[outpoint(2, 0)], &vec![MAX_MONEY; count - legacy_count]),
                );
                assert_eq!(
                    tx.check_v7_consensus_rules(),
                    Err(V7ConsensusError::TransparentOutputTotalTooLarge),
                    "{legacy_count} legacy outputs of {count}"
                );
            }
        }
    }

    #[test]
    fn no_previous_output_is_spent_twice() {
        let a = || outpoint(1, 0);
        let b = || outpoint(2, 0);
        let c = || outpoint(3, 0);
        let spends = |legacy_inputs: &[OutPoint], pq_inputs: &[OutPoint]| {
            spending(legacy(legacy_inputs, &[500]), pq(pq_inputs, &[400]))
        };

        for (legacy_inputs, pq_inputs) in [
            // Within the legacy list, also when there is no PQ input.
            (vec![a(), a()], vec![]),
            (vec![a(), a()], vec![b()]),
            (vec![a(), b(), a()], vec![c()]),
            // Within the PQ list, also when there is no legacy input.
            (vec![], vec![a(), a()]),
            (vec![b()], vec![a(), a()]),
            (vec![c()], vec![a(), b(), a()]),
            // Across the two lists.
            (vec![a()], vec![a()]),
            (vec![b(), a()], vec![c(), a()]),
            // Three times, in both lists.
            (vec![a(), b()], vec![a(), c(), a()]),
        ] {
            refused(
                spends(&legacy_inputs, &pq_inputs),
                V7ConsensusError::DuplicateTransparentPrevout,
            );
        }

        // Outpoints that share a transaction ID or an output index are distinct.
        let a0 = || outpoint(1, 0);
        let a1 = || outpoint(1, 1);
        let b0 = || outpoint(2, 0);
        let b1 = || outpoint(2, 1);
        for (legacy_inputs, pq_inputs) in [
            (vec![a0(), a1()], vec![b0(), b1()]),
            (vec![a0(), b0()], vec![a1(), b1()]),
            (vec![a0(), b1()], vec![a1(), b0()]),
            (vec![a0(), a1(), b0(), b1()], vec![]),
            (vec![], vec![a0(), a1(), b0(), b1()]),
        ] {
            accepted(spends(&legacy_inputs, &pq_inputs));
        }
    }

    #[test]
    fn the_proposed_rules_are_reported_after_every_other_rule() {
        let a = || outpoint(1, 0);

        // A repeated outpoint that is the null outpoint.
        refused(
            spending(
                legacy(&[OutPoint::NULL, OutPoint::NULL], &[500]),
                pq(&[], &[400]),
            ),
            V7ConsensusError::NullPrevout,
        );
        // A repeated outpoint in a transaction with no output.
        refused(
            spending(legacy(&[a()], &[]), pq(&[a()], &[])),
            V7ConsensusError::MissingOutputSideCondition,
        );
        // Outputs worth more than `MAX_MONEY` that the transparent delta does not
        // match.
        refused(
            coinbase(MAX_MONEY, None, pq(&[], &[MAX_MONEY, 1])),
            V7ConsensusError::TransparentDeltaMismatch,
        );
        // A repeated outpoint beside an output with an undefined pair.
        refused(
            spending(
                legacy(&[a(), a()], &[500]),
                PqParts::from_parts(vec![], vec![pq_output(400, 0, 0)]),
            ),
            V7ConsensusError::UndefinedPqParameters {
                index: 0,
                format: PqFormat::new(0),
                scheme: PqScheme::new(0),
            },
        );
    }

    #[test]
    fn the_byte_layer_takes_a_repeated_outpoint_from_the_wire_to_the_rules() {
        // The `pq-mixed` fixture with its second PQ input spending the coin of its
        // legacy input.
        let mut fixture = fixtures::mixed();
        let effects = &fixture.effects;
        let repeated = TransparentInputEffectingBytes::from_parts(
            TransparentOutPointBytes::from_parts(TxId::from_bytes([0x01; 32]), 0),
            effects.pq_inputs()[1].sequence(),
        );
        assert_eq!(repeated.prevout(), effects.inputs()[0].prevout());
        fixture.effects = TransparentEffectsBytes::from_parts_with_pq(
            effects.inputs().to_vec(),
            effects.outputs().to_vec(),
            vec![effects.pq_inputs()[0].clone(), repeated],
            effects.pq_outputs().to_vec(),
        )
        .with_lock_time(fixtures::LOCK_TIME);
        assert_eq!(
            fixture
                .transaction()
                .validate_v7()
                .map(|valid| valid.txid()),
            Err(V7ValidationError::Consensus(
                V7ConsensusError::DuplicateTransparentPrevout
            ))
        );
    }

    #[test]
    fn a_pq_output_value_outside_the_monetary_range_does_not_reach_the_rules() {
        // The rules hold PQ output values as `Zatoshis`. A value outside the range is
        // refused when the bundle is converted, before the rules run.
        for value in [i64::try_from(MAX_MONEY).unwrap() + 1, -1, i64::MIN] {
            let mut fixture = fixtures::pq_outputs_only();
            let outputs = fixture.effects.pq_outputs();
            let replaced = PqOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(value),
                outputs[1].format(),
                outputs[1].scheme(),
                *outputs[1].commitment(),
            );
            fixture.effects = TransparentEffectsBytes::from_parts_with_pq(
                fixture.effects.inputs().to_vec(),
                vec![],
                vec![],
                vec![outputs[0], replaced],
            )
            .with_lock_time(fixtures::LOCK_TIME);
            assert!(matches!(
                fixture.transaction().validate_v7(),
                Err(V7ValidationError::InvalidBundle { .. })
            ));
        }
    }

    proptest! {
        #![proptest_config(Config::with_cases(64))]

        /// The typed check and the byte-layer validator give the same verdict for
        /// arbitrary PQ parts, beside a legacy bundle of each shape.
        #[test]
        fn the_typed_check_and_the_byte_layer_validator_agree(
            pq_parts in arb_pq_parts(),
            legacy_inputs in 0usize..2,
            legacy_outputs in 0usize..2,
        ) {
            let tx = spending(
                legacy(&outpoints(1, legacy_inputs), &vec![500; legacy_outputs]),
                pq_parts,
            );
            let typed = tx.check_v7_consensus_rules();
            let (frozen, bytes) = to_bytes(tx);
            prop_assert_eq!(
                bytes.validate_v7().map(|valid| valid.txid()),
                typed
                    .map(|()| frozen.txid())
                    .map_err(V7ValidationError::Consensus)
            );
        }
    }
}
