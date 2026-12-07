//! Byte-level codec for the post-quantum (PQ) lists of a v7 transparent bundle.
//!
//! [ZIP 248 §Transparent Effecting Data] puts the PQ inputs and the PQ outputs after
//! the legacy outputs, each list behind a count that is always encoded. A PQ input has
//! the encoding of a legacy input's effecting data, so it is held as a
//! [`TransparentInputEffectingBytes`]. A PQ output has an encoding of its own,
//! [`PqOutputBytes`].
//!
//! [ZIP 248 §Transparent Effecting Data]: https://zips.z.cash/zip-0248#transparent-effecting-data

use alloc::vec::Vec;
use corez::io::{self, Read, Write};
use zcash_encoding::Vector;

use super::{
    read_fixed, read_vector,
    transparent::{TransparentInputEffectingBytes, TransparentOutputValueBytes},
};
use crate::{
    encoding::ReadBytesExt,
    transaction::pq::{PqCommitment, PqFormat, PqScheme},
};

/// A PQ output in its wire representation.
///
/// The encoding is the value as a little-endian `int64`, the format byte, the scheme
/// byte, then the 32-byte commitment: 42 bytes, as "PQ outputs" of the draft ZIP
/// "Post-Quantum Transparent Protocol" defines it. Nothing is interpreted: the value
/// may be outside the monetary range and the (format, scheme) pair may be undefined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqOutputBytes {
    value: TransparentOutputValueBytes,
    format: PqFormat,
    scheme: PqScheme,
    commitment: PqCommitment,
}

impl PqOutputBytes {
    /// Constructs a PQ output from its wire fields.
    pub const fn from_parts(
        value: TransparentOutputValueBytes,
        format: PqFormat,
        scheme: PqScheme,
        commitment: PqCommitment,
    ) -> Self {
        Self {
            value,
            format,
            scheme,
            commitment,
        }
    }

    /// Returns the output value as encoded on the wire.
    pub const fn value(&self) -> TransparentOutputValueBytes {
        self.value
    }

    /// Returns the format byte.
    pub const fn format(&self) -> PqFormat {
        self.format
    }

    /// Returns the scheme byte.
    pub const fn scheme(&self) -> PqScheme {
        self.scheme
    }

    /// Returns the commitment.
    pub const fn commitment(&self) -> &PqCommitment {
        &self.commitment
    }

    /// Reads a PQ output from its 42-byte encoding.
    ///
    /// Returns an error only if the reader fails or the input is truncated.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let value = TransparentOutputValueBytes::read(&mut reader)?;
        let format = PqFormat::new(reader.read_u8()?);
        let scheme = PqScheme::new(reader.read_u8()?);
        let commitment = PqCommitment::new(read_fixed(&mut reader)?);
        Ok(Self::from_parts(value, format, scheme, commitment))
    }

    /// Writes this PQ output in its 42-byte encoding.
    ///
    /// Returns an error only if `writer` fails.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.value.write(&mut writer)?;
        writer.write_all(&[self.format.to_u8(), self.scheme.to_u8()])?;
        writer.write_all(self.commitment.as_bytes())
    }
}

/// The PQ inputs and the PQ outputs of a transparent bundle's effecting data.
pub(crate) type PqListsBytes = (Vec<TransparentInputEffectingBytes>, Vec<PqOutputBytes>);

/// Reads `pq_in_count`, the PQ inputs, `pq_out_count` and the PQ outputs.
///
/// Both counts must be present, also when they are zero.
pub(crate) fn read_pq_lists<R: Read>(reader: &mut R) -> io::Result<PqListsBytes> {
    let pq_inputs = read_vector(reader, |r| TransparentInputEffectingBytes::read(r))?;
    let pq_outputs = read_vector(reader, |r| PqOutputBytes::read(r))?;
    Ok((pq_inputs, pq_outputs))
}

/// Writes `pq_in_count`, the PQ inputs, `pq_out_count` and the PQ outputs.
///
/// These are the bytes that the [ZIP 248 §T.3.0d] digest hashes. Returns an error if
/// `writer` fails, or if a list has more entries than a `compactSize` of the
/// transaction encoding can count.
///
/// [ZIP 248 §T.3.0d]: https://zips.z.cash/zip-0248#t-3-0d-pq-effects-digest
pub(crate) fn write_pq_lists<W: Write>(
    mut writer: W,
    pq_inputs: &[TransparentInputEffectingBytes],
    pq_outputs: &[PqOutputBytes],
) -> io::Result<()> {
    Vector::write(&mut writer, pq_inputs, |w, input| input.write(w))?;
    Vector::write(&mut writer, pq_outputs, |w, output| output.write(w))
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec, vec::Vec};

    use blake2b_simd::Params;
    use proptest::{collection, prelude::*};
    use zcash_encoding::{CompactSize, Vector};
    use zcash_protocol::{TxId, consensus::BranchId, value::MAX_MONEY};

    use super::{PqOutputBytes, read_pq_lists, write_pq_lists};
    use crate::transaction::{
        EffectsOnly, Transaction, TransactionData,
        bytes::{
            TransactionBytes, TransparentAuthBytes, TransparentBundleBytes,
            TransparentEffectsBytes, TransparentInputAuthBytes, TransparentInputEffectingBytes,
            TransparentOutPointBytes, TransparentOutputBytes, TransparentOutputValueBytes,
            TransparentScriptBytes, TransparentSighashInfoBytes, V7TransactionBodyBytes,
        },
        pq::{
            PQ_FORMAT_0, PQ_SCHEME_BONSAI, PqCommitment, PqFormat, PqScheme, PqTxOut,
            digest::{hash_pq_auth_bytes, hash_pq_effects_bytes},
            fixtures,
        },
        txid::{hash_v7_transparent_auth_bytes, hash_v7_transparent_effects_bytes},
    };

    /// The size in bytes of an encoded input's effecting data, legacy or PQ.
    const INPUT_SIZE: usize = 40;

    /// The size in bytes of an encoded lock time.
    const LOCK_TIME_SIZE: usize = 4;

    fn input(txid_byte: u8, index: u32, sequence: u32) -> TransparentInputEffectingBytes {
        TransparentInputEffectingBytes::from_parts(
            TransparentOutPointBytes::from_parts(TxId::from_bytes([txid_byte; 32]), index),
            sequence,
        )
    }

    fn record(script_sig: &[u8]) -> TransparentInputAuthBytes {
        TransparentInputAuthBytes::from_parts(
            TransparentSighashInfoBytes::v0(),
            TransparentScriptBytes::from_bytes(script_sig.to_vec()),
        )
    }

    fn legacy_output(value: i64, script_pubkey: &[u8]) -> TransparentOutputBytes {
        TransparentOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(value),
            TransparentScriptBytes::from_bytes(script_pubkey.to_vec()),
        )
    }

    fn pq_output(value: i64, commitment_byte: u8) -> PqOutputBytes {
        PqOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(value),
            PQ_FORMAT_0,
            PQ_SCHEME_BONSAI,
            PqCommitment::new([commitment_byte; 32]),
        )
    }

    fn effects_bytes(effects: &TransparentEffectsBytes) -> Vec<u8> {
        let mut encoded = Vec::new();
        effects.write(&mut encoded).unwrap();
        encoded
    }

    fn auth_bytes(auth: &TransparentAuthBytes) -> Vec<u8> {
        let mut encoded = Vec::new();
        auth.write(&mut encoded).unwrap();
        encoded
    }

    fn h(personal: &[u8; 16], data: &[u8]) -> Vec<u8> {
        Params::new()
            .hash_length(32)
            .personal(personal)
            .hash(data)
            .as_bytes()
            .to_vec()
    }

    #[test]
    fn pq_output_is_42_bytes_in_the_order_of_the_draft() {
        // The worked output of "PQ outputs" in the draft ZIP: 100 ZEC to format 0,
        // scheme 1.
        const ENCODED: &str = "00e40b5402000000\
                               00\
                               01\
                               28e3c0184c4c19c99ba71f135629cc9be25f4ecd0dc8429265e1c6e6cb70012e";
        let encoded = hex::decode(ENCODED).unwrap();
        assert_eq!(encoded.len(), PqTxOut::SERIALIZED_SIZE);

        let output = PqOutputBytes::read(&encoded[..]).unwrap();
        assert_eq!(output.value().to_i64(), 10_000_000_000);
        assert_eq!(output.format(), PQ_FORMAT_0);
        assert_eq!(output.scheme(), PQ_SCHEME_BONSAI);
        assert_eq!(output.commitment().as_bytes()[..], encoded[10..]);

        let mut written = Vec::new();
        output.write(&mut written).unwrap();
        assert_eq!(written, encoded);

        for length in 0..encoded.len() {
            assert!(PqOutputBytes::read(&encoded[..length]).is_err(), "{length}");
        }
    }

    #[test]
    fn pq_output_bytes_keep_values_and_pairs_that_are_not_valid() {
        let max_money = i64::try_from(MAX_MONEY).unwrap();
        for value in [-1, i64::MIN, max_money + 1, i64::MAX] {
            for (format, scheme) in [(1, 1), (0, 2), (0, 0), (0xff, 0xff)] {
                let output = PqOutputBytes::from_parts(
                    TransparentOutputValueBytes::from_i64(value),
                    PqFormat::new(format),
                    PqScheme::new(scheme),
                    PqCommitment::new([0x5a; 32]),
                );
                let mut encoded = Vec::new();
                output.write(&mut encoded).unwrap();
                assert_eq!(encoded[..8], value.to_le_bytes());
                assert_eq!(encoded[8..10], [format, scheme]);
                assert_eq!(PqOutputBytes::read(&encoded[..]).unwrap(), output);
            }
        }
    }

    /// The transaction of the `pq-mixed` fixture, field by field in the order of
    /// ZIP 248 "Transaction Format" and "Transparent Effecting Data".
    fn mixed_wire() -> Vec<u8> {
        let mut wire = Vec::new();
        let mut put = |bytes: &[u8]| wire.extend_from_slice(bytes);
        // The header: version 7 with the overwintered bit, the version group ID, the
        // NU8 branch ID, expiry height 100.
        put(&[0x07, 0x00, 0x00, 0x80]);
        put(&[0x20, 0xa3, 0x87, 0x87]);
        put(&[0x92, 0x30, 0xe1, 0x42]);
        put(&100u32.to_le_bytes());
        // Two value pool deltas: transparent +1000 and fee -1000.
        put(&[0x02]);
        put(&[0x00, 0x00]);
        put(&1000i64.to_le_bytes());
        put(&[0x05, 0x00]);
        put(&(-1000i64).to_le_bytes());
        // One effecting bundle: transparent, variant 0, 232 bytes.
        put(&[0x01, 0x00, 0x00, 232]);
        // tx_in_count and the legacy input.
        put(&[0x01]);
        put(&[0x01; 32]);
        put(&0u32.to_le_bytes());
        put(&u32::MAX.to_le_bytes());
        // tx_out_count and the legacy outputs.
        put(&[0x02]);
        put(&300i64.to_le_bytes());
        put(&[0x01, 0x52]);
        put(&200i64.to_le_bytes());
        put(&[0x01, 0x53]);
        // pq_in_count and the PQ inputs.
        put(&[0x02]);
        put(&[0x02; 32]);
        put(&5u32.to_le_bytes());
        put(&0xffff_fffeu32.to_le_bytes());
        put(&[0x03; 32]);
        put(&1u32.to_le_bytes());
        put(&0u32.to_le_bytes());
        // pq_out_count and the PQ outputs.
        put(&[0x02]);
        put(&400i64.to_le_bytes());
        put(&[0x00, 0x01]);
        put(&[0x11; 32]);
        put(&600i64.to_le_bytes());
        put(&[0x00, 0x01]);
        put(&[0x22; 32]);
        // The lock time, after the PQ lists.
        put(&fixtures::LOCK_TIME.to_le_bytes());
        // One authorizing bundle: transparent, variant 0, 17 bytes. The record of the
        // legacy input, then the records of the PQ inputs, with no count.
        put(&[0x01, 0x00, 0x00, 17]);
        put(&[0x01, 0x00, 0x01, 0x51]);
        put(&[0x01, 0x00, 0x05, 0x02, 0xaa, 0xbb, 0x01, 0x51]);
        put(&[0x01, 0x00, 0x02, 0x01, 0x51]);
        wire
    }

    #[test]
    fn mixed_transaction_has_the_wire_layout_of_zip_248() {
        let wire = mixed_wire();
        assert_eq!(wire.len(), 294);

        let mut written = Vec::new();
        fixtures::mixed().transaction().write(&mut written).unwrap();
        assert_eq!(hex::encode(&written), hex::encode(&wire));

        let read = TransactionBytes::read(&wire[..]).unwrap();
        assert_eq!(read, fixtures::mixed().transaction());
        assert_eq!(read.lock_time(), fixtures::LOCK_TIME);
        let body = read.body().as_v7().unwrap();
        let effects = body.transparent().unwrap();
        assert_eq!(effects.inputs(), fixtures::legacy_inputs());
        assert_eq!(effects.outputs(), fixtures::legacy_outputs());
        assert_eq!(effects.pq_inputs(), fixtures::pq_inputs());
        assert_eq!(effects.pq_outputs(), fixtures::pq_outputs());
        // The records are split by the two counts of the effecting data.
        let auth = body.transparent_auth().unwrap();
        assert_eq!(auth.inputs(), [record(&[0x51])]);
        assert_eq!(auth.pq_inputs(), fixtures::pq_records());
        assert_eq!(auth.len(), 3);
    }

    #[test]
    fn pq_fixtures_match_independent_digests() {
        for fixture in fixtures::all() {
            let name = fixture.name;
            let tx = fixture.transaction();

            let mut wire = Vec::new();
            tx.write(&mut wire).unwrap();
            let read = TransactionBytes::read(&wire[..]).unwrap();
            assert_eq!(read, tx, "{name}");

            assert_eq!(
                hex::encode(hash_v7_transparent_effects_bytes(&fixture.effects).as_bytes()),
                fixture.node("effects-leaf"),
                "{name}"
            );
            assert_eq!(
                hex::encode(
                    hash_pq_effects_bytes(
                        fixture.effects.pq_inputs(),
                        fixture.effects.pq_outputs()
                    )
                    .as_bytes()
                ),
                fixture.node("pq-effects-leaf"),
                "{name}"
            );
            if let Some(auth) = &fixture.auth {
                assert_eq!(
                    hex::encode(hash_v7_transparent_auth_bytes(auth).as_bytes()),
                    fixture.node("auth-leaf"),
                    "{name}"
                );
                assert_eq!(
                    hex::encode(hash_pq_auth_bytes(auth.pq_inputs()).as_bytes()),
                    fixture.node("pq-auth-leaf"),
                    "{name}"
                );
            }
            assert_eq!(
                hex::encode(read.v7_txid(&()).unwrap().as_ref()),
                fixture.node("txid"),
                "{name}"
            );
            assert_eq!(
                hex::encode(read.v7_auth_commitment(&()).unwrap().as_bytes()),
                fixture.node("auth"),
                "{name}"
            );

            // The lock time is on the wire exactly when there is an input of either
            // kind, and the authorizing entry is present exactly then.
            let has_inputs = fixture.effects.has_inputs();
            assert_eq!(
                read.lock_time(),
                if has_inputs { fixtures::LOCK_TIME } else { 0 }
            );
            assert_eq!(fixture.auth.is_some(), has_inputs, "{name}");

            // Typed transaction data has no PQ lists, so the typed readers refuse the
            // transaction instead of dropping what its digests commit to.
            for error in [
                Transaction::read(&wire[..], BranchId::Nu8).unwrap_err(),
                TransactionData::<EffectsOnly>::from_effects_bytes(read.clone(), BranchId::Nu8)
                    .unwrap_err(),
            ] {
                assert!(
                    error.to_string().contains("post-quantum"),
                    "{name}: {error}"
                );
            }
            #[cfg(all(feature = "sapling", feature = "orchard"))]
            assert!(
                matches!(
                    read.validate_v7(),
                    Err(crate::transaction::V7ValidationError::InvalidBundle { ref message })
                        if message.contains("post-quantum")
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn transparent_digest_preimages_have_the_pq_digests() {
        // PQ entries only: T.3.0a, b and c are over empty lists, T.3.0d is over the PQ
        // lists as serialized, and the lock time is committed to because there is a PQ
        // input. A.1.0 is over A.1.0c alone.
        let fixture = fixtures::pq_only();
        let mut pq_lists = Vec::new();
        write_pq_lists(
            &mut pq_lists,
            &fixtures::pq_inputs(),
            &fixtures::pq_outputs(),
        )
        .unwrap();
        assert_eq!(
            pq_lists.len(),
            1 + 2 * INPUT_SIZE + 1 + 2 * PqTxOut::SERIALIZED_SIZE
        );
        let pq_effects = h(b"ZTxIdPqTrnspHash", &pq_lists);
        assert_eq!(hex::encode(&pq_effects), fixture.node("pq-effects-leaf"));

        let effects_preimage = [
            h(b"ZTxIdPrevoutHash", &[]),
            h(b"ZTxIdSequencHash", &[]),
            h(b"ZTxIdOutputsHash", &[]),
            pq_effects,
            fixtures::LOCK_TIME.to_le_bytes().to_vec(),
        ]
        .concat();
        assert_eq!(effects_preimage.len(), 4 * 32 + LOCK_TIME_SIZE);
        assert_eq!(
            hash_v7_transparent_effects_bytes(&fixture.effects)
                .as_bytes()
                .to_vec(),
            h(b"ZTxIdTranspaH_v7", &effects_preimage)
        );

        let pq_auth = h(
            b"ZTxAuthPqTrnHash",
            &[
                &[0x01, 0x00, 0x05][..],
                fixtures::PQ_SCRIPT_SIGS[0],
                &[0x01, 0x00, 0x02],
                fixtures::PQ_SCRIPT_SIGS[1],
            ]
            .concat(),
        );
        assert_eq!(hex::encode(&pq_auth), fixture.node("pq-auth-leaf"));
        assert_eq!(
            hash_v7_transparent_auth_bytes(fixture.auth.as_ref().unwrap())
                .as_bytes()
                .to_vec(),
            h(b"ZTxAuthTransHash", &pq_auth)
        );

        // Legacy and PQ inputs: A.1.0 is over the legacy record, then A.1.0c once.
        let fixture = fixtures::mixed();
        assert_eq!(fixture.node("pq-auth-leaf"), hex::encode(&pq_auth));
        assert_eq!(
            hash_v7_transparent_auth_bytes(fixture.auth.as_ref().unwrap())
                .as_bytes()
                .to_vec(),
            h(
                b"ZTxAuthTransHash",
                &[&[0x01, 0x00, 0x01, 0x51][..], &pq_auth].concat()
            )
        );

        // PQ outputs and no PQ input: the authorizing digest is that of the same legacy
        // input in a bundle with no PQ entry.
        let fixture = fixtures::pq_outputs_only();
        assert_eq!(
            hash_v7_transparent_auth_bytes(fixture.auth.as_ref().unwrap()),
            hash_v7_transparent_auth_bytes(&TransparentAuthBytes::from_parts(vec![record(&[
                0x51
            ])]))
        );

        // A PQ output and no input: four digests and no lock time.
        let fixture = fixtures::coinbase();
        let mut pq_lists = Vec::new();
        write_pq_lists(&mut pq_lists, &[], fixture.effects.pq_outputs()).unwrap();
        let effects_preimage = [
            h(b"ZTxIdPrevoutHash", &[]),
            h(b"ZTxIdSequencHash", &[]),
            h(b"ZTxIdOutputsHash", &[]),
            h(b"ZTxIdPqTrnspHash", &pq_lists),
        ]
        .concat();
        assert_eq!(
            hash_v7_transparent_effects_bytes(&fixture.effects)
                .as_bytes()
                .to_vec(),
            h(b"ZTxIdTranspaH_v7", &effects_preimage)
        );
    }

    #[test]
    fn digests_commit_to_every_pq_field() {
        let base = fixtures::mixed();
        let effects_digest = |pq_inputs, pq_outputs| {
            hash_v7_transparent_effects_bytes(
                &TransparentEffectsBytes::from_parts_with_pq(
                    fixtures::legacy_inputs(),
                    fixtures::legacy_outputs(),
                    pq_inputs,
                    pq_outputs,
                )
                .with_lock_time(fixtures::LOCK_TIME),
            )
        };
        let expected = hash_v7_transparent_effects_bytes(&base.effects);
        assert_eq!(
            effects_digest(fixtures::pq_inputs(), fixtures::pq_outputs()),
            expected
        );

        let mut changed_inputs = vec![
            vec![input(0x04, 5, 0xffff_fffe), input(0x03, 1, 0)],
            vec![input(0x02, 6, 0xffff_fffe), input(0x03, 1, 0)],
            vec![input(0x02, 5, 0xffff_ffff), input(0x03, 1, 0)],
            vec![input(0x02, 5, 0xffff_fffe)],
        ];
        let mut swapped = fixtures::pq_inputs();
        swapped.reverse();
        changed_inputs.push(swapped);
        for pq_inputs in changed_inputs {
            assert_ne!(effects_digest(pq_inputs, fixtures::pq_outputs()), expected);
        }

        let other = |format, scheme, value, commitment_byte| {
            PqOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(value),
                PqFormat::new(format),
                PqScheme::new(scheme),
                PqCommitment::new([commitment_byte; 32]),
            )
        };
        let mut changed_outputs = vec![
            vec![other(0, 1, 401, 0x11), pq_output(600, 0x22)],
            vec![other(1, 1, 400, 0x11), pq_output(600, 0x22)],
            vec![other(0, 2, 400, 0x11), pq_output(600, 0x22)],
            vec![other(0, 1, 400, 0x12), pq_output(600, 0x22)],
            vec![pq_output(400, 0x11)],
        ];
        let mut swapped = fixtures::pq_outputs();
        swapped.reverse();
        changed_outputs.push(swapped);
        for pq_outputs in changed_outputs {
            assert_ne!(effects_digest(fixtures::pq_inputs(), pq_outputs), expected);
        }

        // An entry is not the same in the other list of its kind: moving the PQ inputs
        // to the legacy inputs changes the digest.
        assert_ne!(
            hash_v7_transparent_effects_bytes(
                &TransparentEffectsBytes::from_parts_with_pq(
                    [fixtures::legacy_inputs(), fixtures::pq_inputs()].concat(),
                    fixtures::legacy_outputs(),
                    vec![],
                    fixtures::pq_outputs(),
                )
                .with_lock_time(fixtures::LOCK_TIME)
            ),
            expected
        );

        // The authorizing digest commits to each PQ input script and its sighash
        // information, and tells a PQ record from a legacy one.
        let auth_digest = |inputs: Vec<_>, pq_inputs: Vec<_>| {
            hash_v7_transparent_auth_bytes(&TransparentAuthBytes::from_parts_with_pq(
                inputs, pq_inputs,
            ))
        };
        let expected = hash_v7_transparent_auth_bytes(base.auth.as_ref().unwrap());
        let legacy = vec![record(&[0x51])];
        assert_eq!(
            auth_digest(legacy.clone(), fixtures::pq_records()),
            expected
        );
        let variant_1 = TransparentInputAuthBytes::from_parts(
            TransparentSighashInfoBytes::from_bytes(vec![0x01]),
            TransparentScriptBytes::from_bytes(fixtures::PQ_SCRIPT_SIGS[0].to_vec()),
        );
        for pq_records in [
            vec![
                record(&[0x02, 0xaa, 0xbb, 0x01, 0x52]),
                record(&[0x01, 0x51]),
            ],
            vec![record(&[0x02, 0xaa, 0xbb, 0x01, 0x51]), record(&[0x01])],
            vec![variant_1, record(&[0x01, 0x51])],
            vec![
                record(&[0x01, 0x51]),
                record(&[0x02, 0xaa, 0xbb, 0x01, 0x51]),
            ],
        ] {
            assert_ne!(auth_digest(legacy.clone(), pq_records), expected);
        }
        assert_ne!(
            auth_digest([legacy, fixtures::pq_records()].concat(), vec![]),
            expected
        );
    }

    #[test]
    fn pq_counts_are_always_encoded() {
        // A bundle with no PQ entry has the two zero counts between its legacy outputs
        // and its lock time.
        let legacy = TransparentEffectsBytes::from_parts(
            fixtures::legacy_inputs(),
            vec![legacy_output(1000, &[0x51])],
        )
        .with_lock_time(fixtures::LOCK_TIME);
        let encoded = effects_bytes(&legacy);
        let pq_counts = encoded.len() - LOCK_TIME_SIZE - 2;
        assert_eq!(encoded[pq_counts..pq_counts + 2], [0, 0]);
        assert_eq!(encoded[pq_counts + 2..], fixtures::LOCK_TIME.to_le_bytes());

        // The encoding of ZIP 248 before the PQ lists, in three shapes: inputs with a
        // zero lock time, inputs with a nonzero lock time, and outputs only.
        let old_layout = |effects: &TransparentEffectsBytes| {
            let mut encoded = effects_bytes(effects);
            let end = encoded.len()
                - if effects.has_inputs() {
                    LOCK_TIME_SIZE
                } else {
                    0
                };
            encoded.drain(end - 2..end);
            encoded
        };
        for effects in [
            legacy.clone().with_lock_time(0),
            legacy,
            TransparentEffectsBytes::from_parts(vec![], vec![legacy_output(1000, &[0x51])]),
        ] {
            let encoded = old_layout(&effects);
            assert!(TransparentEffectsBytes::read(&encoded[..]).is_err());
            assert!(TransparentBundleBytes::read(&encoded, None).is_err());
        }

        // The PQ output count is required after the PQ inputs.
        let pq_inputs_only = TransparentEffectsBytes::from_parts_with_pq(
            vec![],
            vec![],
            fixtures::pq_inputs(),
            vec![],
        )
        .with_lock_time(fixtures::LOCK_TIME);
        let encoded = effects_bytes(&pq_inputs_only);
        let pq_out_count = encoded.len() - LOCK_TIME_SIZE - 1;
        assert_eq!(encoded[pq_out_count], 0);
        assert!(TransparentEffectsBytes::read(&encoded[..pq_out_count]).is_err());
        let mut without_count = encoded.clone();
        without_count.remove(pq_out_count);
        assert!(TransparentEffectsBytes::read(&without_count[..]).is_err());
    }

    #[test]
    fn four_empty_lists_must_be_omitted() {
        let empty = TransparentEffectsBytes::from_parts_with_pq(vec![], vec![], vec![], vec![]);
        assert!(empty.is_empty());
        assert!(empty.write(Vec::new()).is_err());
        assert!(TransparentEffectsBytes::read(&[0, 0, 0, 0][..]).is_err());
        assert!(TransparentBundleBytes::from_parts(empty, None).is_err());

        // One entry in any of the four lists is enough.
        for effects in [
            TransparentEffectsBytes::from_parts_with_pq(
                fixtures::legacy_inputs(),
                vec![],
                vec![],
                vec![],
            ),
            TransparentEffectsBytes::from_parts_with_pq(
                vec![],
                fixtures::legacy_outputs(),
                vec![],
                vec![],
            ),
            TransparentEffectsBytes::from_parts_with_pq(
                vec![],
                vec![],
                fixtures::pq_inputs(),
                vec![],
            ),
            TransparentEffectsBytes::from_parts_with_pq(
                vec![],
                vec![],
                vec![],
                fixtures::pq_outputs(),
            ),
        ] {
            assert!(!effects.is_empty());
            let encoded = effects_bytes(&effects);
            assert_eq!(
                TransparentEffectsBytes::read(&encoded[..]).unwrap(),
                effects
            );
        }
    }

    #[test]
    fn lock_time_is_encoded_exactly_when_either_input_list_is_not_empty() {
        /// A nonzero lock time with distinguishable bytes.
        const LOCK_TIME: u32 = 0x0102_0304;

        // PQ inputs only: the lock time is kept, written last, and required.
        let effects = TransparentEffectsBytes::from_parts_with_pq(
            vec![],
            vec![],
            fixtures::pq_inputs(),
            vec![],
        )
        .with_lock_time(LOCK_TIME);
        assert!(effects.has_inputs());
        assert_eq!(effects.lock_time(), LOCK_TIME);
        let encoded = effects_bytes(&effects);
        let lock_offset = encoded.len() - LOCK_TIME_SIZE;
        assert_eq!(encoded[lock_offset..], LOCK_TIME.to_le_bytes());
        assert_eq!(
            TransparentEffectsBytes::read(&encoded[..])
                .unwrap()
                .lock_time(),
            LOCK_TIME
        );
        for length in lock_offset..encoded.len() {
            assert!(TransparentEffectsBytes::read(&encoded[..length]).is_err());
        }

        // PQ outputs only: the lock time is zero and is not written, and four more
        // bytes are not part of the bundle.
        let effects = TransparentEffectsBytes::from_parts_with_pq(
            vec![],
            vec![],
            vec![],
            fixtures::pq_outputs(),
        )
        .with_lock_time(LOCK_TIME);
        assert!(!effects.has_inputs());
        assert_eq!(effects.lock_time(), 0);
        let mut encoded = effects_bytes(&effects);
        assert_eq!(encoded.len(), 2 + 1 + 1 + 2 * PqTxOut::SERIALIZED_SIZE);
        assert!(TransparentBundleBytes::read(&encoded, None).is_ok());
        encoded.extend_from_slice(&LOCK_TIME.to_le_bytes());
        assert!(TransparentBundleBytes::read(&encoded, None).is_err());
        let mut reader = &encoded[..];
        TransparentEffectsBytes::read(&mut reader).unwrap();
        assert_eq!(reader, LOCK_TIME.to_le_bytes());
    }

    #[test]
    fn pq_counts_must_be_canonical_and_entries_complete() {
        let effects = fixtures::mixed().effects;
        let encoded = effects_bytes(&effects);
        // Each legacy output of the fixture is a value, a one-byte script length and a
        // one-byte script.
        let legacy_output_size = 8 + 1 + 1;
        let pq_in_count = 1 + INPUT_SIZE + 1 + 2 * legacy_output_size;
        let pq_out_count = pq_in_count + 1 + 2 * INPUT_SIZE;
        assert_eq!(encoded[pq_in_count], 2);
        assert_eq!(encoded[pq_out_count], 2);

        // `fd 02 00` is a three-byte encoding of 2.
        for offset in [pq_in_count, pq_out_count] {
            let mut non_canonical = encoded.clone();
            non_canonical.splice(offset..offset + 1, [0xfd, 0x02, 0x00]);
            assert!(TransparentEffectsBytes::read(&non_canonical[..]).is_err());
        }

        // A PQ input of 39 bytes and a PQ output of 41 bytes.
        for (offset, size) in [
            (pq_in_count + 1, INPUT_SIZE),
            (pq_out_count + 1, PqTxOut::SERIALIZED_SIZE),
        ] {
            let mut short = encoded.clone();
            short.remove(offset + size - 1);
            assert!(TransparentBundleBytes::read(&short, None).is_err());
        }

        // A count that the data cannot satisfy fails on the first missing entry.
        let mut excessive = Vec::new();
        excessive.extend_from_slice(&[0, 0]);
        CompactSize::write(&mut excessive, 0x0200_0000).unwrap();
        assert!(TransparentEffectsBytes::read(&excessive[..]).is_err());
        let mut reader = &excessive[2..];
        assert!(read_pq_lists(&mut reader).is_err());
    }

    #[test]
    fn authorizing_data_has_one_record_per_input_of_either_kind() {
        let fixture = fixtures::mixed();
        let effects = effects_bytes(&fixture.effects);
        let auth = auth_bytes(fixture.auth.as_ref().unwrap());
        assert!(TransparentBundleBytes::read(&effects, Some(&auth)).is_ok());

        // One record fewer, and one more.
        let last_record = auth_bytes(&TransparentAuthBytes::from_parts(vec![record(
            fixtures::PQ_SCRIPT_SIGS[1],
        )]));
        let short = &auth[..auth.len() - last_record.len()];
        assert!(TransparentBundleBytes::read(&effects, Some(short)).is_err());
        let long = [&auth[..], &last_record].concat();
        assert!(TransparentBundleBytes::read(&effects, Some(&long)).is_err());

        // The count of each kind must match, not only their sum.
        let legacy = vec![record(&[0x51])];
        for (inputs, pq_inputs) in [
            (legacy.clone(), vec![record(&[0x01])]),
            (vec![], fixtures::pq_records()),
            (
                [legacy.clone(), legacy.clone()].concat(),
                vec![record(&[0x01])],
            ),
            (legacy.clone(), vec![]),
        ] {
            let auth = TransparentAuthBytes::from_parts_with_pq(inputs, pq_inputs);
            assert!(
                TransparentBundleBytes::from_parts(fixture.effects.clone(), Some(auth)).is_err()
            );
        }

        // The byte layer reads PQ inputs without an authorizing entry, as it reads
        // legacy inputs without one.
        let pq_only = fixtures::pq_only();
        let effects = effects_bytes(&pq_only.effects);
        let read = TransparentBundleBytes::read(&effects, None).unwrap();
        assert!(read.auth().is_none());
        let auth = auth_bytes(pq_only.auth.as_ref().unwrap());
        assert_eq!(
            TransparentBundleBytes::read(&effects, Some(&auth))
                .unwrap()
                .auth(),
            pq_only.auth.as_ref()
        );
        assert_eq!(
            TransparentAuthBytes::read_with_pq(&auth[..], 0, 2).unwrap(),
            pq_only.auth.unwrap()
        );
        assert!(TransparentAuthBytes::read_with_pq(&[][..], 0, 0).is_err());

        // PQ outputs alone have no authorizing entry.
        let outputs_only = TransparentEffectsBytes::from_parts_with_pq(
            vec![],
            vec![],
            vec![],
            fixtures::pq_outputs(),
        );
        let effects = effects_bytes(&outputs_only);
        assert!(TransparentBundleBytes::read(&effects, Some(&[])).is_err());
        assert!(TransparentBundleBytes::read(&effects, Some(&last_record)).is_err());
        assert!(
            TransparentBundleBytes::from_parts(
                outputs_only,
                Some(TransparentAuthBytes::from_parts_with_pq(vec![], vec![]))
            )
            .is_err()
        );

        let empty = TransparentAuthBytes::from_parts_with_pq(vec![], vec![]);
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.write(Vec::new()).is_err());
        let pq_record_only = TransparentAuthBytes::from_parts_with_pq(vec![], vec![record(&[])]);
        assert!(!pq_record_only.is_empty());
        assert_eq!(pq_record_only.len(), 1);
    }

    #[test]
    fn typed_conversion_refuses_pq_entries() {
        let legacy = TransparentBundleBytes::from_parts(
            TransparentEffectsBytes::from_parts(
                fixtures::legacy_inputs(),
                fixtures::legacy_outputs(),
            ),
            Some(TransparentAuthBytes::from_parts(vec![record(&[0x51])])),
        )
        .unwrap();
        assert!(legacy.to_authorized().unwrap().is_some());
        assert!(legacy.effects().clone().into_effects().unwrap().is_some());

        // The legacy entries of each bundle below convert on their own, so each is
        // refused for its PQ entries.
        for (pq_inputs, pq_outputs, pq_records) in [
            (vec![], fixtures::pq_outputs(), vec![]),
            (fixtures::pq_inputs(), vec![], fixtures::pq_records()),
            (
                fixtures::pq_inputs(),
                fixtures::pq_outputs(),
                fixtures::pq_records(),
            ),
        ] {
            let bundle = TransparentBundleBytes::from_parts(
                TransparentEffectsBytes::from_parts_with_pq(
                    fixtures::legacy_inputs(),
                    fixtures::legacy_outputs(),
                    pq_inputs,
                    pq_outputs,
                ),
                Some(TransparentAuthBytes::from_parts_with_pq(
                    vec![record(&[0x51])],
                    pq_records,
                )),
            )
            .unwrap();
            for error in [
                bundle.to_authorized().unwrap_err(),
                bundle.effects().clone().into_effects().unwrap_err(),
            ] {
                assert!(error.to_string().contains("post-quantum"), "{error}");
            }
        }
    }

    #[test]
    fn pq_lists_round_trip_through_a_transaction_body() {
        // A bundle with PQ entries is read through the bundle map, and a payload with
        // bytes after the bundle is refused there.
        for fixture in fixtures::all() {
            let tx = fixture.transaction();
            let body = tx.body().as_v7().unwrap();
            let mut encoded = Vec::new();
            body.write(&mut encoded).unwrap();
            assert_eq!(&V7TransactionBodyBytes::read(&encoded[..]).unwrap(), body);
        }
    }

    prop_compose! {
        fn arb_input()(txid in any::<[u8; 32]>(), index in any::<u32>(), sequence in any::<u32>())
            -> TransparentInputEffectingBytes
        {
            TransparentInputEffectingBytes::from_parts(
                TransparentOutPointBytes::from_parts(TxId::from_bytes(txid), index),
                sequence,
            )
        }
    }

    prop_compose! {
        fn arb_legacy_output()(value in any::<i64>(), script in collection::vec(any::<u8>(), 0..40))
            -> TransparentOutputBytes
        {
            legacy_output(value, &script)
        }
    }

    prop_compose! {
        fn arb_pq_output()(
            value in any::<i64>(),
            format in any::<u8>(),
            scheme in any::<u8>(),
            commitment in any::<[u8; 32]>(),
        ) -> PqOutputBytes {
            PqOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(value),
                PqFormat::new(format),
                PqScheme::new(scheme),
                PqCommitment::new(commitment),
            )
        }
    }

    prop_compose! {
        /// A record with any sighash information and a script of up to 300 bytes, so
        /// that script lengths of one and of three bytes both occur.
        fn arb_record()(
            sighash_info in collection::vec(any::<u8>(), 0..4),
            script in collection::vec(any::<u8>(), 0..300),
        ) -> TransparentInputAuthBytes {
            TransparentInputAuthBytes::from_parts(
                TransparentSighashInfoBytes::from_bytes(sighash_info),
                TransparentScriptBytes::from_bytes(script),
            )
        }
    }

    prop_compose! {
        /// A bundle in which each of the four lists is empty or not, independently,
        /// except that not all four are empty.
        fn arb_bundle()(
            inputs in collection::vec((arb_input(), arb_record()), 0..3),
            outputs in collection::vec(arb_legacy_output(), 0..3),
            pq_inputs in collection::vec((arb_input(), arb_record()), 0..3),
            pq_outputs in collection::vec(arb_pq_output(), 0..3),
            fallback in arb_pq_output(),
            lock_time in any::<u32>(),
        ) -> TransparentBundleBytes {
            let (inputs, records): (Vec<_>, Vec<_>) = inputs.into_iter().unzip();
            let (pq_inputs, pq_records): (Vec<_>, Vec<_>) = pq_inputs.into_iter().unzip();
            let pq_outputs = if inputs.is_empty()
                && outputs.is_empty()
                && pq_inputs.is_empty()
                && pq_outputs.is_empty()
            {
                vec![fallback]
            } else {
                pq_outputs
            };
            let effects =
                TransparentEffectsBytes::from_parts_with_pq(inputs, outputs, pq_inputs, pq_outputs)
                    .with_lock_time(lock_time);
            let auth = effects
                .has_inputs()
                .then(|| TransparentAuthBytes::from_parts_with_pq(records, pq_records));
            TransparentBundleBytes::from_parts(effects, auth).unwrap()
        }
    }

    proptest! {
        #[test]
        fn bundles_with_pq_lists_round_trip(bundle in arb_bundle()) {
            let effects = effects_bytes(bundle.effects());
            let auth = bundle.auth().map(auth_bytes);
            prop_assert_eq!(
                &TransparentBundleBytes::read(&effects, auth.as_deref()).unwrap(),
                &bundle
            );

            // The effecting data is the four lists and then the lock time, exactly
            // when there is an input of either kind.
            let has_inputs =
                !(bundle.effects().inputs().is_empty() && bundle.effects().pq_inputs().is_empty());
            prop_assert_eq!(bundle.effects().has_inputs(), has_inputs);
            prop_assert_eq!(bundle.auth().is_some(), has_inputs);
            let mut lists = Vec::new();
            Vector::write(&mut lists, bundle.effects().inputs(), |w, input| input.write(w))
                .unwrap();
            Vector::write(&mut lists, bundle.effects().outputs(), |w, output| output.write(w))
                .unwrap();
            write_pq_lists(&mut lists, bundle.effects().pq_inputs(), bundle.effects().pq_outputs())
                .unwrap();
            if has_inputs {
                lists.extend_from_slice(&bundle.effects().lock_time().to_le_bytes());
            } else {
                prop_assert_eq!(bundle.effects().lock_time(), 0);
            }
            prop_assert_eq!(&effects, &lists);

            // No strict prefix of either payload is a bundle.
            for length in 0..effects.len() {
                prop_assert!(
                    TransparentBundleBytes::read(&effects[..length], auth.as_deref()).is_err()
                );
            }
            if let Some(auth) = &auth {
                for length in 0..auth.len() {
                    prop_assert!(
                        TransparentBundleBytes::read(&effects, Some(&auth[..length])).is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn long_pq_lists_and_scripts_round_trip() {
        // 253 PQ outputs and 253 PQ inputs take three-byte counts.
        let count = 253usize;
        let effects = TransparentEffectsBytes::from_parts_with_pq(
            vec![],
            vec![],
            (0..count)
                .map(|i| input(0x07, u32::try_from(i).unwrap(), 0))
                .collect(),
            (0..count)
                .map(|i| pq_output(i64::try_from(i).unwrap(), 0x09))
                .collect(),
        );
        let encoded = effects_bytes(&effects);
        assert_eq!(encoded[..5], [0, 0, 0xfd, 253, 0]);
        let pq_out_count = 2 + 3 + count * INPUT_SIZE;
        assert_eq!(encoded[pq_out_count..pq_out_count + 3], [0xfd, 253, 0]);
        assert_eq!(
            TransparentEffectsBytes::read(&encoded[..]).unwrap(),
            effects
        );

        // PQ input scripts are opaque: no length limit applies below the limit of a
        // `compactSize`. These lengths straddle its one-, three- and five-byte forms.
        for length in [0usize, 252, 253, 65_535, 65_536, 200_000] {
            let auth =
                TransparentAuthBytes::from_parts_with_pq(vec![], vec![record(&vec![0x6a; length])]);
            let encoded = auth_bytes(&auth);
            assert_eq!(
                TransparentAuthBytes::read_with_pq(&encoded[..], 0, 1).unwrap(),
                auth,
                "{length}"
            );
        }
    }
}
