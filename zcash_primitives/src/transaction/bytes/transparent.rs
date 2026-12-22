//! Byte-level codecs for transparent transaction components.
//!
//! The types in this module are the wire representation of a transparent
//! bundle. They deliberately do not construct [`transparent::bundle`] domain values
//! while parsing: a transparent bundle can be read, retained, and re-serialized
//! without interpreting its scripts or checking any consensus rule. Explicit
//! conversions to and from the domain types are provided alongside each type.
//!
//! Two wire layouts are covered:
//!
//! - The legacy layout used by transaction versions before v7, in which each
//!   input carries its `scriptSig` inline ([`LegacyTransparentBundleBytes`]).
//! - The [ZIP 248] v7 layout, which splits the bundle into `TransparentEffectsBytes`
//!   and `TransparentAuthBytes`, carried in separate bundle maps in a
//!   `TransparentBundleBytes`.
//!
//! [ZIP 248]: https://zips.z.cash/zip-0248#transparent-bundle

use alloc::vec::Vec;
use core::borrow::Borrow;
use corez::io::{self, Read, Write};
use zcash_encoding::Vector;
use zcash_protocol::{TxId, value::Zatoshis};
use zcash_script::script;

use ::transparent::{
    address::Script,
    bundle::{Authorization, Authorized, Bundle, OutPoint, TxIn, TxOut, pq},
};

use super::read_vector;
use crate::transaction::parts::{
    Transparent, TransparentEffects, TransparentInputEffects, TransparentPqOutput,
};

use {
    super::read_array,
    crate::encoding::{ReadBytesExt, WriteBytesExt},
};

/// The size in bytes of a transparent prevout index.
const PREVOUT_INDEX_BYTE_SIZE: usize = 4;
/// The size in bytes of a transparent sequence number.
const SEQUENCE_BYTE_SIZE: usize = 4;
/// The size in bytes of a transparent output value.
const VALUE_BYTE_SIZE: usize = 8;

/// A PQ output's wire fields, retained without monetary or protocol validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqOutputBytes {
    value: TransparentOutputValueBytes,
    format: pq::Format,
    scheme: pq::Scheme,
    commitment: pq::Commitment,
}

impl PqOutputBytes {
    /// Constructs a wire output, including unassigned format/scheme pairs.
    pub fn from_parts(
        value: TransparentOutputValueBytes,
        format: pq::Format,
        scheme: pq::Scheme,
        commitment: pq::Commitment,
    ) -> Self {
        Self {
            value,
            format,
            scheme,
            commitment,
        }
    }

    /// Returns the encoded amount.
    pub fn value(&self) -> TransparentOutputValueBytes {
        self.value
    }
    /// Returns the commitment format.
    pub fn format(&self) -> pq::Format {
        self.format
    }
    /// Returns the signature scheme.
    pub fn scheme(&self) -> pq::Scheme {
        self.scheme
    }
    /// Returns the body commitment.
    pub fn commitment(&self) -> &pq::Commitment {
        &self.commitment
    }

    /// Reads the fixed-size wire output without interpreting its fields.
    ///
    /// Returns an error on truncation or an I/O failure.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let value = TransparentOutputValueBytes::read(&mut reader)?;
        let mut protocol = [0; 2];
        reader.read_exact(&mut protocol)?;
        let mut commitment = [0; pq::COMMITMENT_BYTES];
        reader.read_exact(&mut commitment)?;
        Ok(Self::from_parts(
            value,
            pq::Format::from_byte(protocol[0]),
            pq::Scheme::from_byte(protocol[1]),
            pq::Commitment::from_bytes(commitment),
        ))
    }

    /// Writes the fixed-size wire output.
    ///
    /// Returns an error if the writer fails.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.value.write(&mut writer)?;
        writer.write_all(&[self.format.to_byte(), self.scheme.to_byte()])?;
        writer.write_all(self.commitment.as_bytes())
    }
}

impl From<&pq::Output<Zatoshis>> for PqOutputBytes {
    fn from(output: &pq::Output<Zatoshis>) -> Self {
        Self::from_parts(
            TransparentOutputValueBytes::from_i64(i64::from_le_bytes(
                output.value().to_i64_le_bytes(),
            )),
            pq::Format::V0,
            output.scheme(),
            *output.commitment(),
        )
    }
}

impl From<TransparentPqOutput<'_>> for PqOutputBytes {
    fn from(output: TransparentPqOutput<'_>) -> Self {
        Self::from_parts(
            TransparentOutputValueBytes::from_i64(i64::from_le_bytes(
                output.value().to_i64_le_bytes(),
            )),
            output.format(),
            output.scheme(),
            *output.commitment(),
        )
    }
}

impl TryFrom<PqOutputBytes> for pq::Output<Zatoshis> {
    type Error = io::Error;
    fn try_from(output: PqOutputBytes) -> io::Result<Self> {
        if output.format != pq::Format::V0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported PQ commitment format",
            ));
        }
        Ok(Self::new(
            output_value_from_bytes(output.value)?,
            output.scheme,
            output.commitment,
        ))
    }
}

/// Writes raw script bytes with their CompactSize length prefix.
pub(crate) fn write_script_bytes<W: Write>(mut writer: W, bytes: &[u8]) -> io::Result<()> {
    Vector::write_bytes(&mut writer, bytes)
}

/// Opaque script bytes from a transparent input or output.
///
/// The bytes are retained verbatim. Interpreting them as a script, or checking
/// that they are well-formed, is a domain concern handled by the conversion
/// methods rather than by the wire codec.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransparentScriptBytes {
    bytes: Vec<u8>,
}

impl TransparentScriptBytes {
    /// Constructs script bytes from their raw encoding.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Returns the raw script bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes this value, returning the raw script bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Reads a CompactSize-prefixed script.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        Ok(Self::from_bytes(Vector::read_bytes(&mut reader)?))
    }

    /// Writes this script with its CompactSize length prefix.
    pub fn write<W: Write>(&self, writer: W) -> io::Result<()> {
        write_script_bytes(writer, &self.bytes)
    }
}

impl From<&Script> for TransparentScriptBytes {
    fn from(script: &Script) -> Self {
        Self::from_bytes(script.0.0.clone())
    }
}

impl From<TransparentScriptBytes> for Script {
    fn from(bytes: TransparentScriptBytes) -> Self {
        Script(script::Code(bytes.into_bytes()))
    }
}

/// A transparent output's value as it appears on the wire.
///
/// The value is a signed 64-bit integer. The monetary range check is a
/// consensus rule, so it is applied when converting to [`TxOut`] rather than
/// while parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransparentOutputValueBytes {
    value: i64,
}

impl TransparentOutputValueBytes {
    /// Constructs a wire value from its signed 64-bit encoding.
    pub const fn from_i64(value: i64) -> Self {
        Self { value }
    }

    /// Returns the signed 64-bit encoding of this value.
    pub const fn to_i64(self) -> i64 {
        self.value
    }

    /// Reads a wire value from its little-endian 8-byte encoding.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let mut value = [0u8; VALUE_BYTE_SIZE];
        reader.read_exact(&mut value)?;
        Ok(Self::from_i64(i64::from_le_bytes(value)))
    }

    /// Writes this wire value in its little-endian 8-byte encoding.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_all(&self.value.to_le_bytes())
    }
}

/// A transparent outpoint in its wire representation.
///
/// The hash is the transaction ID of the output being spent, and the index is
/// its position within that transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransparentOutPointBytes {
    hash: TxId,
    index: u32,
}

impl TransparentOutPointBytes {
    /// Constructs an outpoint from its wire fields.
    pub const fn from_parts(hash: TxId, index: u32) -> Self {
        Self { hash, index }
    }

    /// Returns the transaction ID of the output being spent.
    pub const fn hash(&self) -> &TxId {
        &self.hash
    }

    /// Returns the index of the output being spent within its transaction.
    pub const fn index(&self) -> u32 {
        self.index
    }

    /// Reads an outpoint from its canonical binary encoding: a 32-byte txid
    /// followed by the output index as a little-endian `u32`.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let hash = TxId::read(&mut reader)?;
        let mut index = [0u8; PREVOUT_INDEX_BYTE_SIZE];
        reader.read_exact(&mut index)?;
        Ok(Self::from_parts(hash, u32::from_le_bytes(index)))
    }

    /// Writes this outpoint in its canonical binary encoding.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.hash.write(&mut writer)?;
        writer.write_all(&self.index.to_le_bytes())
    }
}

impl From<&OutPoint> for TransparentOutPointBytes {
    fn from(outpoint: &OutPoint) -> Self {
        Self::from_parts(TxId::from_bytes(*outpoint.hash()), outpoint.n())
    }
}

impl From<TransparentOutPointBytes> for OutPoint {
    fn from(outpoint: TransparentOutPointBytes) -> Self {
        OutPoint::new(*outpoint.hash().as_ref(), outpoint.index())
    }
}

/// A transparent output in its wire representation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransparentOutputBytes {
    value: TransparentOutputValueBytes,
    script_pubkey: TransparentScriptBytes,
}

impl TransparentOutputBytes {
    /// Constructs an output from its wire fields.
    pub fn from_parts(
        value: TransparentOutputValueBytes,
        script_pubkey: TransparentScriptBytes,
    ) -> Self {
        Self {
            value,
            script_pubkey,
        }
    }

    /// Returns the output value as encoded on the wire.
    pub const fn value(&self) -> TransparentOutputValueBytes {
        self.value
    }

    /// Returns the raw `scriptPubKey` bytes.
    pub const fn script_pubkey(&self) -> &TransparentScriptBytes {
        &self.script_pubkey
    }

    /// Reads an output from its canonical binary encoding: an 8-byte
    /// little-endian value followed by a CompactSize-prefixed script.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let value = TransparentOutputValueBytes::read(&mut reader)?;
        let script_pubkey = TransparentScriptBytes::read(&mut reader)?;
        Ok(Self::from_parts(value, script_pubkey))
    }

    /// Writes this output in its canonical binary encoding.
    pub fn write<W: Write>(&self, writer: W) -> io::Result<()> {
        Self::write_components(writer, self.value, self.script_pubkey.as_bytes())
    }

    /// Encodes an output while borrowing its script.
    pub(crate) fn write_components<W: Write>(
        mut writer: W,
        value: TransparentOutputValueBytes,
        script_pubkey: &[u8],
    ) -> io::Result<()> {
        value.write(&mut writer)?;
        write_script_bytes(writer, script_pubkey)
    }
}

impl From<&TxOut<Zatoshis>> for TransparentOutputBytes {
    fn from(txout: &TxOut<Zatoshis>) -> Self {
        Self::from_parts(
            TransparentOutputValueBytes::from_i64(
                i64::try_from(u64::from(txout.value())).expect("Zatoshis fits in i64"),
            ),
            TransparentScriptBytes::from(txout.script_pubkey()),
        )
    }
}

impl TryFrom<TransparentOutputBytes> for TxOut<Zatoshis> {
    type Error = io::Error;

    fn try_from(output: TransparentOutputBytes) -> io::Result<Self> {
        Ok(TxOut::new(
            output_value_from_bytes(output.value())?,
            Script::from(output.script_pubkey),
        ))
    }
}

/// A transparent input in the legacy (pre-v7) wire representation.
///
/// The `scriptSig` is carried inline with the outpoint and sequence number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyTransparentInputBytes {
    prevout: TransparentOutPointBytes,
    script_sig: TransparentScriptBytes,
    sequence: u32,
}

impl LegacyTransparentInputBytes {
    /// Constructs an input from its wire fields.
    pub fn from_parts(
        prevout: TransparentOutPointBytes,
        script_sig: TransparentScriptBytes,
        sequence: u32,
    ) -> Self {
        Self {
            prevout,
            script_sig,
            sequence,
        }
    }

    /// Returns the outpoint being spent.
    pub const fn prevout(&self) -> &TransparentOutPointBytes {
        &self.prevout
    }

    /// Returns the raw `scriptSig` bytes.
    pub const fn script_sig(&self) -> &TransparentScriptBytes {
        &self.script_sig
    }

    /// Returns the input's sequence number.
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Reads an input from its canonical binary encoding: an outpoint, a
    /// CompactSize-prefixed `scriptSig`, and a little-endian `u32` sequence.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let prevout = TransparentOutPointBytes::read(&mut reader)?;
        let script_sig = TransparentScriptBytes::read(&mut reader)?;
        let mut sequence = [0u8; SEQUENCE_BYTE_SIZE];
        reader.read_exact(&mut sequence)?;
        Ok(Self::from_parts(
            prevout,
            script_sig,
            u32::from_le_bytes(sequence),
        ))
    }

    /// Writes this input in its canonical binary encoding.
    pub fn write<W: Write>(&self, writer: W) -> io::Result<()> {
        Self::write_components(
            writer,
            &self.prevout,
            self.script_sig.as_bytes(),
            self.sequence,
        )
    }

    /// Encodes an input while borrowing its script.
    pub(crate) fn write_components<W: Write>(
        mut writer: W,
        prevout: &TransparentOutPointBytes,
        script_sig: &[u8],
        sequence: u32,
    ) -> io::Result<()> {
        prevout.write(&mut writer)?;
        write_script_bytes(&mut writer, script_sig)?;
        writer.write_all(&sequence.to_le_bytes())
    }
}

impl From<&TxIn<Authorized>> for LegacyTransparentInputBytes {
    fn from(txin: &TxIn<Authorized>) -> Self {
        Self::from_parts(
            TransparentOutPointBytes::from(txin.prevout()),
            TransparentScriptBytes::from(txin.script_sig()),
            txin.sequence(),
        )
    }
}

impl From<LegacyTransparentInputBytes> for TxIn<Authorized> {
    fn from(input: LegacyTransparentInputBytes) -> Self {
        TxIn::from_parts(
            OutPoint::from(*input.prevout()),
            Script::from(input.script_sig),
            input.sequence,
        )
    }
}

/// A transparent bundle in the legacy (pre-v7) wire representation.
///
/// The legacy layout is `vin` followed by `vout`, each a CompactSize-prefixed
/// vector. An empty bundle is encoded as two zero counts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyTransparentBundleBytes {
    inputs: Vec<LegacyTransparentInputBytes>,
    outputs: Vec<TransparentOutputBytes>,
}

impl LegacyTransparentBundleBytes {
    /// Constructs a legacy bundle from its wire fields.
    pub fn from_parts(
        inputs: Vec<LegacyTransparentInputBytes>,
        outputs: Vec<TransparentOutputBytes>,
    ) -> Self {
        Self { inputs, outputs }
    }

    /// Returns the bundle's inputs.
    pub fn inputs(&self) -> &[LegacyTransparentInputBytes] {
        &self.inputs
    }

    /// Returns the bundle's outputs.
    pub fn outputs(&self) -> &[TransparentOutputBytes] {
        &self.outputs
    }

    /// Returns `true` if the bundle has neither inputs nor outputs.
    pub fn is_empty(&self) -> bool {
        self.inputs.is_empty() && self.outputs.is_empty()
    }

    /// Reads a legacy transparent bundle from its canonical binary encoding.
    ///
    /// This reads exactly the bundle's bytes; any following bytes belong to the
    /// enclosing transaction and are left unread.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let inputs = read_vector(&mut reader, |r| LegacyTransparentInputBytes::read(r))?;
        let outputs = read_vector(&mut reader, |r| TransparentOutputBytes::read(r))?;
        Ok(Self::from_parts(inputs, outputs))
    }

    /// Writes this legacy bundle in its canonical binary encoding.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        Vector::write(&mut writer, &self.inputs, |w, input| input.write(w))?;
        Vector::write(&mut writer, &self.outputs, |w, output| output.write(w))
    }

    /// Converts this byte representation to the transparent domain type.
    ///
    /// Returns `None` for an empty bundle, matching the representation used by
    /// `TransactionData`. Returns an error if an output value is outside the
    /// monetary range.
    pub fn to_authorized(&self) -> io::Result<Option<Bundle<Authorized, Zatoshis>>> {
        self.clone().into_authorized()
    }

    /// Interprets this bundle, moving its script buffers into the domain type.
    pub(crate) fn into_authorized(self) -> io::Result<Option<Bundle<Authorized, Zatoshis>>> {
        if self.is_empty() {
            return Ok(None);
        }

        let vin = self.inputs.into_iter().map(TxIn::from).collect();
        let vout = self
            .outputs
            .into_iter()
            .map(TxOut::try_from)
            .collect::<io::Result<Vec<_>>>()?;

        Ok(Some(Bundle::from_legacy_parts(vin, vout, Authorized)))
    }
}

impl TryFrom<&Bundle<Authorized, Zatoshis>> for LegacyTransparentBundleBytes {
    type Error = io::Error;

    /// Rejects a bundle containing PQ data rather than dropping either PQ list.
    fn try_from(bundle: &Bundle<Authorized, Zatoshis>) -> io::Result<Self> {
        if bundle.has_pq() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "legacy transparent encoding cannot contain PQ data",
            ));
        }
        Ok(Self::from_parts(
            bundle
                .vin()
                .iter()
                .map(LegacyTransparentInputBytes::from)
                .collect(),
            bundle
                .vout()
                .iter()
                .map(TransparentOutputBytes::from)
                .collect(),
        ))
    }
}

/// Writes a native transparent bundle without copying its scripts.
pub(super) fn write_legacy_bundle<W: Write>(
    mut writer: W,
    bundle: Option<&Bundle<Authorized, Zatoshis>>,
) -> io::Result<()> {
    if bundle.is_some_and(Bundle::has_pq) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PQ data has no legacy transparent encoding",
        ));
    }
    let (inputs, outputs) =
        bundle.map_or((&[][..], &[][..]), |bundle| (bundle.vin(), bundle.vout()));
    Vector::write(&mut writer, inputs, |writer, input| {
        crate::transaction::components::transparent::write_txin(writer, input)
    })?;
    Vector::write(writer, outputs, |writer, output| {
        crate::transaction::components::transparent::write_txout(writer, output)
    })
}

/// A transparent input's outpoint and sequence, independent of transaction version.
///
/// [ZIP 248 §TransparentInputEffecting](https://zips.z.cash/zip-0248#transparentinputeffecting)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransparentInputEffectingBytes {
    prevout: TransparentOutPointBytes,
    sequence: u32,
}

impl TransparentInputEffectingBytes {
    /// Constructs an input's effecting data from its wire fields.
    pub const fn from_parts(prevout: TransparentOutPointBytes, sequence: u32) -> Self {
        Self { prevout, sequence }
    }

    /// Returns the outpoint being spent.
    pub const fn prevout(&self) -> &TransparentOutPointBytes {
        &self.prevout
    }

    /// Returns the input's sequence number.
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Reads an input's effecting data: an outpoint followed by a
    /// little-endian `u32` sequence.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let prevout = TransparentOutPointBytes::read(&mut reader)?;
        let mut sequence = [0u8; SEQUENCE_BYTE_SIZE];
        reader.read_exact(&mut sequence)?;
        Ok(Self::from_parts(prevout, u32::from_le_bytes(sequence)))
    }

    /// Writes this input's effecting data.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.prevout.write(&mut writer)?;
        writer.write_all(&self.sequence.to_le_bytes())
    }
}

impl<A: Authorization> From<&TxIn<A>> for TransparentInputEffectingBytes {
    fn from(input: &TxIn<A>) -> Self {
        Self::from_parts(input.prevout().into(), input.sequence())
    }
}

impl<A: Authorization> From<&pq::Input<A>> for TransparentInputEffectingBytes {
    fn from(input: &pq::Input<A>) -> Self {
        Self::from_parts(input.prevout().into(), input.sequence())
    }
}

/// An opaque CompactSize-prefixed transparent `sighashInfo` value.
///
/// [ZIP 248 §Transparent Sighash Information](https://zips.z.cash/zip-0248#transparent-sighash-information-transparentsighashinfo)
///
/// See [`super::sapling::SighashInfo`].
pub type TransparentSighashInfo = super::sapling::SighashInfo;

/// A transparent input's authorizing data in a v7 transaction.
///
/// [ZIP 248 §TransparentInputAuth](https://zips.z.cash/zip-0248#transparentinputauth)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransparentInputAuthBytes {
    sighash_info: TransparentSighashInfo,
    script_sig: TransparentScriptBytes,
}

impl TransparentInputAuthBytes {
    fn from_script_sig(script_sig: &Script) -> Self {
        Self::from_parts(TransparentSighashInfo::V0, script_sig.into())
    }

    /// Writes the variant-0 authorization record without copying the script.
    pub(crate) fn write_v0<W: Write>(mut writer: W, script_sig: &Script) -> io::Result<()> {
        writer.write_all(crate::transaction::zip248::V7_SIGHASH_V0_INFO_WIRE)?;
        Vector::write_bytes(writer, &script_sig.0.0)
    }

    /// Constructs an input's authorizing data from its wire fields.
    pub fn from_parts(
        sighash_info: TransparentSighashInfo,
        script_sig: TransparentScriptBytes,
    ) -> Self {
        Self {
            sighash_info,
            script_sig,
        }
    }

    /// Returns the input's sighash information.
    pub const fn sighash_info(&self) -> &TransparentSighashInfo {
        &self.sighash_info
    }

    /// Returns the raw `scriptSig` bytes.
    pub const fn script_sig(&self) -> &TransparentScriptBytes {
        &self.script_sig
    }

    /// Reads an input's authorizing data: a `sighashInfo` value followed by a
    /// CompactSize-prefixed `scriptSig`.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let sighash_info = TransparentSighashInfo::read(&mut reader)?;
        let script_sig = TransparentScriptBytes::read(&mut reader)?;
        Ok(Self::from_parts(sighash_info, script_sig))
    }

    /// Writes this input's authorizing data.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.sighash_info.write(&mut writer)?;
        self.script_sig.write(&mut writer)
    }
}

/// The effecting data of a v7 transparent bundle.
///
/// [ZIP 248 §Transparent Effecting Data](https://zips.z.cash/zip-0248#transparent-effecting-data)
///
/// The layout is the count-prefixed legacy input and output lists, followed by the
/// count-prefixed PQ input and output lists. Lock time follows if either input list
/// is nonempty. The two PQ counts are encoded even when both are zero.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransparentEffectsBytes {
    inputs: Vec<TransparentInputEffectingBytes>,
    outputs: Vec<TransparentOutputBytes>,
    pq_inputs: Vec<TransparentInputEffectingBytes>,
    pq_outputs: Vec<PqOutputBytes>,
    lock_time: u32,
}

impl TransparentEffectsBytes {
    /// Interprets effects without authorization data or previous-output context.
    ///
    /// Returns an error for an empty bundle or an output outside the monetary range.
    pub(crate) fn into_effects(
        self,
    ) -> io::Result<Option<Bundle<::transparent::bundle::EffectsOnly, Zatoshis>>> {
        if self.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty transparent effects",
            ));
        }
        Ok(Some(Bundle::from_parts(
            self.inputs
                .into_iter()
                .map(|input| TxIn::from_parts(OutPoint::from(input.prevout), (), input.sequence))
                .collect(),
            self.outputs
                .into_iter()
                .map(TxOut::try_from)
                .collect::<io::Result<_>>()?,
            self.pq_inputs
                .into_iter()
                .map(|input| {
                    pq::Input::new(OutPoint::from(input.prevout), (), input.sequence)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
                })
                .collect::<io::Result<_>>()?,
            self.pq_outputs
                .into_iter()
                .map(pq::Output::try_from)
                .collect::<io::Result<_>>()?,
            ::transparent::bundle::EffectsOnly,
        )))
    }

    /// Constructs effecting data with both sets of input and output lists.
    ///
    /// The lock time is normalized to zero when neither input list is populated.
    /// Empty data cannot be serialized or included in a V7 transaction body.
    pub fn from_parts(
        inputs: Vec<TransparentInputEffectingBytes>,
        outputs: Vec<TransparentOutputBytes>,
        pq_inputs: Vec<TransparentInputEffectingBytes>,
        pq_outputs: Vec<PqOutputBytes>,
        lock_time: u32,
    ) -> Self {
        let lock_time = if inputs.is_empty() && pq_inputs.is_empty() {
            0
        } else {
            lock_time
        };
        Self {
            inputs,
            outputs,
            pq_inputs,
            pq_outputs,
            lock_time,
        }
    }

    /// Sets the lock time if inputs are present, and otherwise keeps it zero.
    pub fn with_lock_time(mut self, lock_time: u32) -> Self {
        self.lock_time = if self.has_inputs() { lock_time } else { 0 };
        self
    }

    /// Returns the PQ input effects.
    pub fn pq_inputs(&self) -> &[TransparentInputEffectingBytes] {
        &self.pq_inputs
    }
    /// Returns the PQ outputs.
    pub fn pq_outputs(&self) -> &[PqOutputBytes] {
        &self.pq_outputs
    }
    /// Returns whether either input list is nonempty.
    pub fn has_inputs(&self) -> bool {
        self.input_count() != 0
    }

    /// Returns the total number of legacy and PQ inputs.
    pub fn input_count(&self) -> usize {
        self.inputs.len() + self.pq_inputs.len()
    }

    /// Returns the total number of legacy and PQ outputs.
    pub fn output_count(&self) -> usize {
        self.outputs.len() + self.pq_outputs.len()
    }

    /// Returns the effecting data for each legacy input.
    pub fn inputs(&self) -> &[TransparentInputEffectingBytes] {
        &self.inputs
    }

    /// Returns the bundle's legacy outputs.
    pub fn outputs(&self) -> &[TransparentOutputBytes] {
        &self.outputs
    }

    /// Returns the lock time, or zero when there are no inputs.
    pub fn lock_time(&self) -> u32 {
        self.lock_time
    }

    /// Returns `true` if the effecting data has neither inputs nor outputs.
    ///
    /// Empty effecting data must be omitted from `mEffectBundles`.
    pub fn is_empty(&self) -> bool {
        !self.has_inputs() && self.output_count() == 0
    }

    pub(super) fn validate(&self) -> io::Result<()> {
        if self.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty transparent effecting data must be omitted",
            ));
        }
        Ok(())
    }

    /// Reads effecting data from its canonical binary encoding.
    ///
    /// This reads exactly the effecting data's bytes; any following bytes
    /// belong to the enclosing bundle map and are left unread.
    /// Returns an error if all four input and output lists are empty.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let inputs = read_vector(&mut reader, |r| TransparentInputEffectingBytes::read(r))?;
        let outputs = read_vector(&mut reader, |r| TransparentOutputBytes::read(r))?;
        let pq_inputs = read_vector(&mut reader, |r| TransparentInputEffectingBytes::read(r))?;
        let pq_outputs = read_vector(&mut reader, |r| PqOutputBytes::read(r))?;
        let lock_time = if inputs.is_empty() && pq_inputs.is_empty() {
            0
        } else {
            reader.read_u32_le()?
        };
        let effects = Self::from_parts(inputs, outputs, pq_inputs, pq_outputs, lock_time);
        effects
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(effects)
    }

    /// Writes this effecting data in its canonical binary encoding.
    ///
    /// Returns an error if both input and output sequences are empty.
    pub fn write<W: Write>(&self, writer: W) -> io::Result<()> {
        self.validate()?;
        Self::write_fields(
            writer,
            self.inputs.iter(),
            self.outputs
                .iter()
                .map(|output| (output.value(), output.script_pubkey().as_bytes())),
            self.pq_inputs.iter(),
            self.pq_outputs.iter(),
            self.lock_time,
        )
    }

    /// Writes a nonempty typed bundle's effects without copying its scripts.
    pub(super) fn write_from_bundle<W: Write, A: Authorization>(
        writer: W,
        bundle: &Bundle<A, Zatoshis>,
        lock_time: u32,
    ) -> io::Result<()> {
        Self::write_fields(
            writer,
            Transparent::<A>::legacy_input_effects(bundle),
            Transparent::<A>::legacy_outputs(bundle).map(|(value, script)| {
                (
                    TransparentOutputValueBytes::from_i64(i64::from_le_bytes(
                        value.to_i64_le_bytes(),
                    )),
                    script,
                )
            }),
            Transparent::<A>::pq_input_effects(bundle),
            Transparent::<A>::pq_outputs(bundle).map(PqOutputBytes::from),
            lock_time,
        )
    }

    fn write_fields<'a, W: Write>(
        mut writer: W,
        inputs: impl ExactSizeIterator<Item = impl Borrow<TransparentInputEffectingBytes>>,
        outputs: impl ExactSizeIterator<Item = (TransparentOutputValueBytes, &'a [u8])>,
        pq_inputs: impl ExactSizeIterator<Item = impl Borrow<TransparentInputEffectingBytes>>,
        pq_outputs: impl ExactSizeIterator<Item = impl Borrow<PqOutputBytes>>,
        lock_time: u32,
    ) -> io::Result<()> {
        let has_inputs = inputs.len() != 0 || pq_inputs.len() != 0;
        Vector::write_sized(&mut writer, inputs, |w, input| input.borrow().write(w))?;
        Vector::write_sized(&mut writer, outputs, |w, (value, script)| {
            TransparentOutputBytes::write_components(w, value, script)
        })?;
        Vector::write_sized(&mut writer, pq_inputs, |w, input| input.borrow().write(w))?;
        Vector::write_sized(&mut writer, pq_outputs, |w, output| {
            output.borrow().write(w)
        })?;
        if has_inputs {
            writer.write_u32_le(lock_time)?;
        }
        Ok(())
    }

    /// Writes the two count-prefixed PQ lists, the preimage of `pq_effects_digest`.
    pub(crate) fn write_pq<W: Write>(&self, mut writer: W) -> io::Result<()> {
        Vector::write(&mut writer, &self.pq_inputs, |w, input| input.write(w))?;
        Vector::write(&mut writer, &self.pq_outputs, |w, output| output.write(w))
    }
}

/// The authorizing data of a v7 transparent bundle.
///
/// [ZIP 248 §Transparent Authorizing Data](https://zips.z.cash/zip-0248#transparent-authorizing-data)
///
/// The layout is one [`TransparentInputAuthBytes`] per legacy input followed by one
/// per PQ input. Neither count is encoded here; both come from the effecting data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransparentAuthBytes {
    inputs: Vec<TransparentInputAuthBytes>,
    pq_inputs: Vec<TransparentInputAuthBytes>,
}

impl TransparentAuthBytes {
    /// Constructs authorizing data from its wire fields.
    ///
    /// Empty data cannot be serialized or included in a v7 transaction body.
    pub fn from_parts(
        inputs: Vec<TransparentInputAuthBytes>,
        pq_inputs: Vec<TransparentInputAuthBytes>,
    ) -> Self {
        Self { inputs, pq_inputs }
    }
    /// Returns the authorizing records for PQ inputs.
    pub fn pq_inputs(&self) -> &[TransparentInputAuthBytes] {
        &self.pq_inputs
    }

    /// Returns the authorizing data for each legacy input.
    pub fn inputs(&self) -> &[TransparentInputAuthBytes] {
        &self.inputs
    }

    /// Returns the number of inputs with authorizing data.
    pub fn len(&self) -> usize {
        self.input_count()
    }

    /// Returns the total number of legacy and PQ authorization records.
    pub fn input_count(&self) -> usize {
        self.inputs.len() + self.pq_inputs.len()
    }

    /// Returns `true` if there is no authorizing data.
    pub fn is_empty(&self) -> bool {
        self.input_count() == 0
    }

    fn validate(&self) -> io::Result<()> {
        if self.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transparent authorizing data with no inputs must be omitted",
            ));
        }
        Ok(())
    }

    pub(in crate::transaction) fn validate_for(
        &self,
        effects: &TransparentEffectsBytes,
    ) -> io::Result<()> {
        self.validate()?;
        if self.inputs.len() != effects.inputs.len()
            || self.pq_inputs.len() != effects.pq_inputs.len()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transparent authorizing data does not have one entry per input",
            ));
        }
        Ok(())
    }

    /// Reads one record per legacy input followed by one per PQ input.
    ///
    /// The counts are taken from the effecting data. An empty total is an error.
    pub fn read<R: Read>(
        mut reader: R,
        input_count: usize,
        pq_input_count: usize,
    ) -> io::Result<Self> {
        let inputs = read_array(&mut reader, input_count, |r| {
            TransparentInputAuthBytes::read(r)
        })?;
        let pq_inputs = read_array(&mut reader, pq_input_count, |r| {
            TransparentInputAuthBytes::read(r)
        })?;
        let auth = Self::from_parts(inputs, pq_inputs);
        auth.validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(auth)
    }

    /// Writes this authorizing data in its canonical binary encoding.
    ///
    /// Returns an error if there are no inputs.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.validate()?;
        for input in self.inputs.iter().chain(&self.pq_inputs) {
            input.write(&mut writer)?;
        }
        Ok(())
    }
}

/// A v7 transparent bundle, retaining its effecting and authorizing data
/// separately.
///
/// [ZIP 248 §Transparent Bundle](https://zips.z.cash/zip-0248#transparent-bundle)
///
/// The two halves travel in different bundle maps: effecting data in
/// `mEffectBundles` and authorizing data in `mAuthBundles`. When the
/// authorizing entry is present it has one entry per input. A bundle with no
/// inputs must omit its authorizing entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransparentBundleBytes {
    effects: TransparentEffectsBytes,
    auth: Option<TransparentAuthBytes>,
}

impl TransparentBundleBytes {
    /// Constructs a bundle from its effecting and authorizing data.
    ///
    /// Returns an error if the effecting data is empty, or present authorizing
    /// data has no inputs or does not contain exactly one entry per input.
    /// Authorizing data may be absent even when the effecting
    /// data has inputs; requiring it is a consensus rule enforced by typed
    /// conversion rather than by the byte layer.
    pub fn from_parts(
        effects: TransparentEffectsBytes,
        auth: Option<TransparentAuthBytes>,
    ) -> io::Result<Self> {
        effects.validate()?;
        if let Some(auth) = &auth {
            auth.validate_for(&effects)?;
        }
        Ok(Self { effects, auth })
    }

    /// Returns the bundle's effecting data.
    pub const fn effects(&self) -> &TransparentEffectsBytes {
        &self.effects
    }

    /// Returns the bundle's authorizing data, if it has any.
    pub const fn auth(&self) -> Option<&TransparentAuthBytes> {
        self.auth.as_ref()
    }

    pub(super) fn check_complete_authorization(&self) -> io::Result<()> {
        match self.auth() {
            Some(auth) => auth.validate_for(self.effects()),
            None if !self.effects.has_inputs() => Ok(()),
            None => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "transparent effecting data has inputs but no authorizing data",
            )),
        }
    }

    /// Separates the effecting and authorizing data without copying them.
    pub fn into_parts(self) -> (TransparentEffectsBytes, Option<TransparentAuthBytes>) {
        (self.effects, self.auth)
    }

    /// Returns `true` if the effecting data has neither inputs nor outputs.
    pub fn is_empty(&self) -> bool {
        self.effects.is_empty()
    }

    /// Reads a bundle from its `mEffectBundles` and `mAuthBundles` payloads.
    ///
    /// Both payloads must be consumed exactly; trailing bytes are rejected.
    /// The authorizing payload's input count is taken from the effecting data.
    pub fn read(effects: &[u8], auth: Option<&[u8]>) -> io::Result<Self> {
        let mut effects_reader = effects;
        let effects = TransparentEffectsBytes::read(&mut effects_reader)?;
        if !effects_reader.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in v7 transparent effecting data",
            ));
        }

        let auth = match auth {
            Some(auth_bytes) => {
                let mut auth_reader = auth_bytes;
                let auth = TransparentAuthBytes::read(
                    &mut auth_reader,
                    effects.inputs.len(),
                    effects.pq_inputs.len(),
                )?;
                if !auth_reader.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing bytes in v7 transparent authorizing data",
                    ));
                }
                Some(auth)
            }
            None => None,
        };

        Self::from_parts(effects, auth)
    }

    /// Writes the bundle's effecting data.
    pub fn write_effects<W: Write>(&self, writer: W) -> io::Result<()> {
        self.effects.write(writer)
    }

    /// Writes the bundle's authorizing data, if it has any.
    pub fn write_auth<W: Write>(&self, writer: W) -> io::Result<()> {
        match &self.auth {
            Some(auth) => auth.write(writer),
            None => Ok(()),
        }
    }

    /// Converts this byte representation to the transparent domain type.
    ///
    /// Returns an error for an empty bundle or for a present authorizing entry
    /// with no inputs. Also returns an error for missing or mismatched input
    /// authorizations, unsupported sighash information, null PQ prevouts,
    /// unsupported PQ commitment formats, or unrepresentable output values.
    pub fn to_authorized(&self) -> io::Result<Option<Bundle<Authorized, Zatoshis>>> {
        self.clone().into_authorized()
    }

    /// Interprets this bundle, moving its script buffers into the domain type.
    pub(crate) fn into_authorized(self) -> io::Result<Option<Bundle<Authorized, Zatoshis>>> {
        if self.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "an empty transparent bundle has no typed representation",
            ));
        }
        self.check_complete_authorization()?;
        let (auth_inputs, pq_auth_inputs) = self.auth.map_or_else(
            || (Vec::new(), Vec::new()),
            |auth| (auth.inputs, auth.pq_inputs),
        );

        let vin = self
            .effects
            .inputs
            .into_iter()
            .zip(auth_inputs)
            .map(|(input, auth)| {
                if !matches!(auth.sighash_info, TransparentSighashInfo::V0) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported transparent sighash variant",
                    ));
                }
                Ok(TxIn::from_parts(
                    OutPoint::from(*input.prevout()),
                    Script::from(auth.script_sig),
                    input.sequence,
                ))
            })
            .collect::<io::Result<Vec<_>>>()?;

        let vout = self
            .effects
            .outputs
            .into_iter()
            .map(TxOut::try_from)
            .collect::<io::Result<Vec<_>>>()?;

        let pq_vin = self
            .effects
            .pq_inputs
            .into_iter()
            .zip(pq_auth_inputs)
            .map(|(input, auth)| {
                if !matches!(auth.sighash_info, TransparentSighashInfo::V0) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported PQ sighash variant",
                    ));
                }
                pq::Input::new(
                    OutPoint::from(input.prevout),
                    Script::from(auth.script_sig),
                    input.sequence,
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
            })
            .collect::<io::Result<_>>()?;
        let pq_vout = self
            .effects
            .pq_outputs
            .into_iter()
            .map(pq::Output::try_from)
            .collect::<io::Result<_>>()?;
        Ok(Some(Bundle::from_parts(
            vin, vout, pq_vin, pq_vout, Authorized,
        )))
    }
}

impl TransparentBundleBytes {
    /// Encodes a typed bundle with its transaction's lock time.
    ///
    /// The lock time is omitted when the bundle has no inputs.
    pub fn from_bundle(bundle: &Bundle<Authorized, Zatoshis>, lock_time: u32) -> Self {
        let effects = TransparentEffectsBytes::from_parts(
            Transparent::<Authorized>::legacy_input_effects(bundle).collect(),
            Transparent::<Authorized>::legacy_outputs(bundle)
                .map(|(value, script)| {
                    TransparentOutputBytes::from_parts(
                        TransparentOutputValueBytes::from_i64(i64::from_le_bytes(
                            value.to_i64_le_bytes(),
                        )),
                        TransparentScriptBytes::from_bytes(script.to_vec()),
                    )
                })
                .collect(),
            Transparent::<Authorized>::pq_input_effects(bundle).collect(),
            Transparent::<Authorized>::pq_outputs(bundle)
                .map(PqOutputBytes::from)
                .collect(),
            lock_time,
        );

        let auth = if !bundle.has_inputs() {
            None
        } else {
            Some(TransparentAuthBytes::from_parts(
                bundle
                    .vin()
                    .iter()
                    .map(|txin| TransparentInputAuthBytes::from_script_sig(txin.script_sig()))
                    .collect(),
                bundle
                    .pq_inputs()
                    .iter()
                    .map(|input| TransparentInputAuthBytes::from_script_sig(input.script_sig()))
                    .collect(),
            ))
        };

        Self { effects, auth }
    }
}

/// Converts a raw output value to the domain type, applying the monetary range
/// check that the byte layer deliberately does not enforce.
pub(super) fn output_value_from_bytes(value: TransparentOutputValueBytes) -> io::Result<Zatoshis> {
    Zatoshis::from_nonnegative_i64_le_bytes(value.to_i64().to_le_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "output value out of range"))
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroU8;

    use proptest::prelude::*;
    use zcash_encoding::CompactSize;
    use zcash_protocol::value::Zatoshis;
    use zcash_script::script;

    use ::transparent::{
        address::Script,
        bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
    };

    use super::*;
    use crate::transaction::{
        bytes::sapling::{SighashInfo, SighashInfoError},
        components::transparent::{read_txin, read_txout, write_txin, write_txout},
    };

    fn outpoint(byte: u8, index: u32) -> TransparentOutPointBytes {
        TransparentOutPointBytes::from_parts(TxId::from_bytes([byte; 32]), index)
    }

    fn output(value: i64, script: &[u8]) -> TransparentOutputBytes {
        TransparentOutputBytes::from_parts(
            TransparentOutputValueBytes::from_i64(value),
            TransparentScriptBytes::from_bytes(script.to_vec()),
        )
    }

    fn legacy_input(
        byte: u8,
        index: u32,
        script: &[u8],
        sequence: u32,
    ) -> LegacyTransparentInputBytes {
        LegacyTransparentInputBytes::from_parts(
            outpoint(byte, index),
            TransparentScriptBytes::from_bytes(script.to_vec()),
            sequence,
        )
    }

    #[test]
    fn legacy_round_trip_empty() {
        let bundle = LegacyTransparentBundleBytes::default();
        assert!(bundle.is_empty());

        let mut encoded = Vec::new();
        bundle.write(&mut encoded).unwrap();
        assert_eq!(encoded, [0x00, 0x00]);

        let decoded = LegacyTransparentBundleBytes::read(&encoded[..]).unwrap();
        assert_eq!(decoded, bundle);
    }

    #[test]
    fn well_formed_sighash_info_round_trips_through_its_encoding() {
        /// First payload length requiring a multibyte CompactSize prefix.
        const MULTIBYTE_LENGTH: usize = 253;
        let long = [0xff; MULTIBYTE_LENGTH];
        for (raw, info) in [
            (&[0][..], SighashInfo::V0),
            (
                &[1][..],
                SighashInfo::Unrecognized {
                    variant: NonZeroU8::new(1).unwrap(),
                    associated_data: vec![],
                },
            ),
            (
                &long[..],
                SighashInfo::Unrecognized {
                    variant: NonZeroU8::new(0xff).unwrap(),
                    associated_data: long[1..].to_vec(),
                },
            ),
        ] {
            let mut expected = if raw.len() == MULTIBYTE_LENGTH {
                vec![0xfd, 0xfd, 0]
            } else {
                vec![u8::try_from(raw.len()).unwrap()]
            };
            expected.extend_from_slice(raw);
            assert_eq!(SighashInfo::from_bytes(raw), Ok(info.clone()));
            assert_eq!(info.to_bytes(), raw);
            let mut encoded = Vec::new();
            info.write(&mut encoded).unwrap();
            assert_eq!(encoded, expected);
            assert_eq!(TransparentSighashInfo::read(&encoded[..]).unwrap(), info);
            assert!(TransparentSighashInfo::read(&encoded[..encoded.len() - 1]).is_err());
        }
    }

    #[test]
    fn malformed_sighash_info_is_rejected_when_parsed() {
        for (raw, error) in [
            (&[][..], SighashInfoError::Empty),
            (&[0, 1][..], SighashInfoError::Variant0WithAssociatedData),
        ] {
            assert_eq!(SighashInfo::from_bytes(raw), Err(error));
            let mut encoded = vec![u8::try_from(raw.len()).unwrap()];
            encoded.extend_from_slice(raw);
            assert_eq!(
                TransparentSighashInfo::read(&encoded[..])
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    proptest! {
        #[test]
        fn sighash_info_parses_every_well_formed_encoding_back_to_its_bytes(
            raw in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            match SighashInfo::from_bytes(&raw) {
                Ok(info) => prop_assert_eq!(info.to_bytes(), raw),
                Err(SighashInfoError::Empty) => prop_assert!(raw.is_empty()),
                Err(SighashInfoError::Variant0WithAssociatedData) => {
                    prop_assert!(raw[0] == 0 && raw.len() > 1)
                }
            }
        }
    }

    #[test]
    fn legacy_round_trip_populated() {
        let bundle = LegacyTransparentBundleBytes::from_parts(
            vec![
                legacy_input(1, 2, &[0x51], 3),
                legacy_input(4, 5, &[], u32::MAX),
            ],
            vec![output(1000, &[0x51, 0x52]), output(0, &[])],
        );

        let mut encoded = Vec::new();
        bundle.write(&mut encoded).unwrap();
        let decoded = LegacyTransparentBundleBytes::read(&encoded[..]).unwrap();
        assert_eq!(decoded, bundle);
    }

    #[test]
    fn legacy_owned_conversion_moves_scripts() {
        /// A nonempty script whose allocation must survive typed conversion.
        const SCRIPT: &[u8] = &[0x51];
        let bytes = LegacyTransparentBundleBytes::from_parts(
            vec![legacy_input(1, 2, SCRIPT, 3)],
            vec![output(0, SCRIPT)],
        );
        let script_sig = bytes.inputs[0].script_sig.as_bytes().as_ptr();
        let script_pubkey = bytes.outputs[0].script_pubkey.as_bytes().as_ptr();
        let bundle = bytes.into_authorized().unwrap().unwrap();
        assert_eq!(bundle.vin()[0].script_sig().0.0.as_ptr(), script_sig);
        assert_eq!(bundle.vout()[0].script_pubkey().0.0.as_ptr(), script_pubkey);
    }

    #[test]
    fn legacy_truncation_is_rejected() {
        let bundle = LegacyTransparentBundleBytes::from_parts(
            vec![legacy_input(1, 2, &[0x51], 3)],
            vec![output(1000, &[0x51])],
        );
        let mut encoded = Vec::new();
        bundle.write(&mut encoded).unwrap();

        for len in 0..encoded.len() {
            assert!(
                LegacyTransparentBundleBytes::read(&encoded[..len]).is_err(),
                "truncation at {len} bytes was accepted"
            );
        }
    }

    fn v7_bundle(
        inputs: Vec<(u8, u32, u32, &[u8])>,
        outputs: Vec<(i64, &[u8])>,
    ) -> TransparentBundleBytes {
        let effects = TransparentEffectsBytes::from_parts(
            inputs
                .iter()
                .map(|&(byte, index, sequence, _)| {
                    TransparentInputEffectingBytes::from_parts(outpoint(byte, index), sequence)
                })
                .collect(),
            outputs
                .iter()
                .map(|&(value, script)| output(value, script))
                .collect(),
            vec![],
            vec![],
            0,
        );
        let auth = if inputs.is_empty() {
            None
        } else {
            Some(TransparentAuthBytes::from_parts(
                inputs
                    .iter()
                    .map(|&(_, _, _, script)| {
                        TransparentInputAuthBytes::from_parts(
                            TransparentSighashInfo::V0,
                            TransparentScriptBytes::from_bytes(script.to_vec()),
                        )
                    })
                    .collect(),
                vec![],
            ))
        };
        TransparentBundleBytes::from_parts(effects, auth).unwrap()
    }

    fn encode_v7(bundle: &TransparentBundleBytes) -> (Vec<u8>, Option<Vec<u8>>) {
        let mut effects = Vec::new();
        bundle.write_effects(&mut effects).unwrap();
        let auth = bundle.auth().map(|_| {
            let mut auth = Vec::new();
            bundle.write_auth(&mut auth).unwrap();
            auth
        });
        (effects, auth)
    }

    #[test]
    fn v7_empty_effects_are_rejected() {
        let effects = TransparentEffectsBytes::default();
        assert!(effects.write(Vec::new()).is_err());
        assert!(TransparentEffectsBytes::read(&[0, 0][..]).is_err());
        assert!(TransparentBundleBytes::from_parts(effects.clone(), None).is_err());
        assert!(
            TransparentBundleBytes::from_parts(effects, Some(TransparentAuthBytes::default()))
                .is_err()
        );
        assert!(TransparentBundleBytes::read(&[0, 0], None).is_err());
        assert!(TransparentBundleBytes::read(&[0, 0], Some(&[])).is_err());
    }

    #[test]
    fn v7_round_trip_outputs_only() {
        let bundle = v7_bundle(vec![], vec![(1000, &[0x51]), (0, &[])]);
        assert!(!bundle.is_empty());
        assert!(bundle.auth().is_none());

        let (effects, auth) = encode_v7(&bundle);
        let decoded = TransparentBundleBytes::read(&effects, auth.as_deref()).unwrap();
        assert_eq!(decoded, bundle);
    }

    #[test]
    fn v7_round_trip_inputs_only() {
        let bundle = v7_bundle(vec![(1, 2, 3, &[0x51])], vec![]);
        assert!(!bundle.is_empty());
        assert!(bundle.auth().is_some());

        let (effects, auth) = encode_v7(&bundle);
        let decoded = TransparentBundleBytes::read(&effects, auth.as_deref()).unwrap();
        assert_eq!(decoded, bundle);
    }

    #[test]
    fn v7_lock_time_is_encoded_exactly_when_inputs_are_present() {
        /// A nonzero lock time with distinguishable bytes.
        const LOCK_TIME: u32 = 0x0102_0304;
        for outputs in [vec![], vec![(1000, &[0x51][..])]] {
            let bundle = v7_bundle(vec![(1, 2, 3, &[0x51])], outputs);
            let effects = bundle.effects().clone().with_lock_time(LOCK_TIME);
            let bundle =
                TransparentBundleBytes::from_parts(effects, bundle.auth().cloned()).unwrap();
            let (effects, auth) = encode_v7(&bundle);
            let lock_offset = effects.len() - core::mem::size_of::<u32>();
            assert_eq!(&effects[lock_offset..], &LOCK_TIME.to_le_bytes());
            let decoded = TransparentBundleBytes::read(&effects, auth.as_deref()).unwrap();
            assert_eq!(decoded.effects().lock_time(), LOCK_TIME);
            assert_eq!(decoded, bundle);
            for length in lock_offset..effects.len() {
                assert!(TransparentBundleBytes::read(&effects[..length], auth.as_deref()).is_err());
            }
        }

        let bundle = v7_bundle(vec![], vec![(1000, &[0x51])]);
        let effects = bundle.effects().clone().with_lock_time(LOCK_TIME);
        assert_eq!(effects.lock_time(), 0);
        assert_eq!(&effects, bundle.effects());
        let (mut encoded, _) = encode_v7(&bundle);
        encoded.extend_from_slice(&LOCK_TIME.to_le_bytes());
        assert!(TransparentBundleBytes::read(&encoded, None).is_err());
    }

    #[test]
    fn v7_round_trip_inputs_and_outputs() {
        let bundle = v7_bundle(
            vec![(1, 2, 3, &[0x51]), (4, 5, u32::MAX, &[])],
            vec![(1000, &[0x51, 0x52]), (0, &[])],
        );

        let (effects, auth) = encode_v7(&bundle);
        let decoded = TransparentBundleBytes::read(&effects, auth.as_deref()).unwrap();
        assert_eq!(decoded, bundle);
    }

    #[test]
    fn v7_owned_conversion_moves_scripts() {
        /// A nonempty script whose allocation must survive typed conversion.
        const SCRIPT: &[u8] = &[0x51];
        let bytes = v7_bundle(vec![(1, 2, 3, SCRIPT)], vec![(0, SCRIPT)]);
        let script_sig = bytes.auth.as_ref().unwrap().inputs[0]
            .script_sig
            .as_bytes()
            .as_ptr();
        let script_pubkey = bytes.effects.outputs[0].script_pubkey.as_bytes().as_ptr();
        let bundle = bytes.into_authorized().unwrap().unwrap();
        assert_eq!(bundle.vin()[0].script_sig().0.0.as_ptr(), script_sig);
        assert_eq!(bundle.vout()[0].script_pubkey().0.0.as_ptr(), script_pubkey);
    }

    #[test]
    fn v7_effects_trailing_data_is_rejected() {
        let bundle = v7_bundle(vec![], vec![(1000, &[0x51])]);
        let (mut effects, auth) = encode_v7(&bundle);
        effects.push(0x00);

        assert!(TransparentBundleBytes::read(&effects, auth.as_deref()).is_err());
    }

    #[test]
    fn v7_auth_trailing_data_is_rejected() {
        let bundle = v7_bundle(vec![(1, 2, 3, &[0x51])], vec![]);
        let (effects, mut auth) = encode_v7(&bundle);
        auth.as_mut().unwrap().push(0x00);

        assert!(TransparentBundleBytes::read(&effects, auth.as_deref()).is_err());
    }

    #[test]
    fn v7_auth_count_mismatch_is_rejected() {
        let bundle = v7_bundle(vec![(1, 2, 3, &[0x51]), (4, 5, 6, &[0x52])], vec![]);
        let (effects, auth) = encode_v7(&bundle);
        let auth = auth.unwrap();

        // One entry too few.
        let mut short = auth.clone();
        let mut reader = &short[..];
        let first = TransparentInputAuthBytes::read(&mut reader).unwrap();
        let mut short_encoded = Vec::new();
        first.write(&mut short_encoded).unwrap();
        assert!(TransparentBundleBytes::read(&effects, Some(&short_encoded)).is_err());

        // One entry too many.
        let mut long = auth.clone();
        long.extend_from_slice(&short_encoded);
        assert!(TransparentBundleBytes::read(&effects, Some(&long)).is_err());

        // The original is accepted.
        assert!(TransparentBundleBytes::read(&effects, Some(&auth)).is_ok());
        short.clear();
    }

    #[test]
    fn v7_auth_without_inputs_is_rejected() {
        let bundle = v7_bundle(vec![], vec![(1000, &[0x51])]);
        let (effects, _) = encode_v7(&bundle);

        assert!(TransparentBundleBytes::read(&effects, Some(&[])).is_err());
        assert!(TransparentAuthBytes::read(&[][..], 0, 0).is_err());
        assert!(TransparentAuthBytes::default().write(Vec::new()).is_err());

        // A non-empty authorizing payload has no input to correspond to.
        let mut auth = Vec::new();
        TransparentInputAuthBytes::from_parts(
            TransparentSighashInfo::V0,
            TransparentScriptBytes::from_bytes(vec![0x51]),
        )
        .write(&mut auth)
        .unwrap();
        assert!(TransparentBundleBytes::read(&effects, Some(&auth)).is_err());
    }

    #[test]
    fn v7_inputs_without_auth_round_trip() {
        let bundle = v7_bundle(vec![(1, 2, 3, &[0x51])], vec![]);
        let (effects, _) = encode_v7(&bundle);

        // The byte layer accepts effecting data without authorizing data.
        let decoded = TransparentBundleBytes::read(&effects, None).unwrap();
        assert_eq!(decoded.effects(), bundle.effects());
        assert!(decoded.auth().is_none());

        // Typed conversion still requires authorizing data for inputs.
        assert!(decoded.to_authorized().is_err());
    }

    #[test]
    fn v7_truncation_is_rejected() {
        let bundle = v7_bundle(vec![(1, 2, 3, &[0x51])], vec![(1000, &[0x51, 0x52])]);
        let (effects, auth) = encode_v7(&bundle);
        let auth = auth.unwrap();

        for len in 0..effects.len() {
            assert!(
                TransparentBundleBytes::read(&effects[..len], Some(&auth)).is_err(),
                "effect truncation at {len} bytes was accepted"
            );
        }
        for len in 0..auth.len() {
            assert!(
                TransparentBundleBytes::read(&effects, Some(&auth[..len])).is_err(),
                "auth truncation at {len} bytes was accepted"
            );
        }
    }

    #[test]
    fn compact_size_boundaries_round_trip() {
        // Script lengths that straddle each CompactSize width boundary.
        for len in [0usize, 1, 252, 253, 65_535, 65_536] {
            let script = vec![0x51; len];
            let bundle = v7_bundle(vec![], vec![(1000, &script)]);
            let (effects, auth) = encode_v7(&bundle);
            let decoded = TransparentBundleBytes::read(&effects, auth.as_deref()).unwrap();
            assert_eq!(decoded, bundle, "script length {len}");
        }

        // Input and output counts that straddle the one-byte boundary.
        for count in [1usize, 252, 253] {
            let inputs: Vec<_> = (0..count)
                .map(|i| (i as u8, i as u32, i as u32, &[][..]))
                .collect();
            let outputs: Vec<_> = (0..count).map(|i| (i as i64, &[][..])).collect();
            let bundle = v7_bundle(inputs, outputs);
            let (effects, auth) = encode_v7(&bundle);
            let decoded = TransparentBundleBytes::read(&effects, auth.as_deref()).unwrap();
            assert_eq!(decoded, bundle, "count {count}");
        }
    }

    #[test]
    fn excessive_counts_do_not_allocate() {
        // A count at the CompactSize limit with no elements behind it must fail
        // on the first element read, not by reserving for the claimed count.
        let mut effects = Vec::new();
        CompactSize::write(&mut effects, 0x0200_0000).unwrap();
        assert!(TransparentEffectsBytes::read(&effects[..]).is_err());

        // The same for a script length.
        let mut output = Vec::new();
        output.extend_from_slice(&0i64.to_le_bytes());
        CompactSize::write(&mut output, 0x0200_0000).unwrap();
        assert!(TransparentOutputBytes::read(&output[..]).is_err());

        // And for the legacy input vector.
        let mut legacy = Vec::new();
        CompactSize::write(&mut legacy, 0x0200_0000).unwrap();
        assert!(LegacyTransparentBundleBytes::read(&legacy[..]).is_err());
    }

    #[test]
    fn oversized_and_non_canonical_compact_sizes_are_rejected() {
        // 0x02000001 exceeds MAX_COMPACT_SIZE.
        let mut effects = Vec::new();
        effects.push(0xfe);
        effects.extend_from_slice(&0x0200_0001u32.to_le_bytes());
        assert!(TransparentEffectsBytes::read(&effects[..]).is_err());

        // 0xfd 0x01 0x00 is a non-canonical encoding of 1.
        let mut effects = Vec::new();
        effects.push(0xfd);
        effects.extend_from_slice(&1u16.to_le_bytes());
        assert!(TransparentEffectsBytes::read(&effects[..]).is_err());
    }

    #[test]
    fn domain_round_trip_v7() {
        let bundle = Bundle::from_legacy_parts(
            vec![
                TxIn::from_parts(OutPoint::new([1; 32], 2), Script::default(), 3),
                TxIn::from_parts(OutPoint::new([4; 32], 5), Script::default(), u32::MAX),
            ],
            vec![TxOut::new(
                Zatoshis::from_u64(1000).unwrap(),
                Script::default(),
            )],
            Authorized,
        );

        let bytes = TransparentBundleBytes::from_bundle(&bundle, 0);
        let (effects, auth) = encode_v7(&bytes);
        let decoded = TransparentBundleBytes::read(&effects, auth.as_deref()).unwrap();
        assert_eq!(decoded.to_authorized().unwrap(), Some(bundle));
    }

    #[test]
    fn domain_round_trip_v7_outputs_only() {
        let bundle = Bundle::from_legacy_parts(
            vec![],
            vec![TxOut::new(
                Zatoshis::from_u64(1000).unwrap(),
                Script::default(),
            )],
            Authorized,
        );

        let bytes = TransparentBundleBytes::from_bundle(&bundle, 0);
        let (effects, auth) = encode_v7(&bytes);
        let decoded = TransparentBundleBytes::read(&effects, auth.as_deref()).unwrap();
        assert_eq!(decoded.to_authorized().unwrap(), Some(bundle));
    }

    #[test]
    fn domain_round_trip_legacy() {
        let bundle = Bundle::from_legacy_parts(
            vec![TxIn::from_parts(
                OutPoint::new([1; 32], 2),
                Script::default(),
                3,
            )],
            vec![TxOut::new(
                Zatoshis::from_u64(1000).unwrap(),
                Script::default(),
            )],
            Authorized,
        );

        let bytes = LegacyTransparentBundleBytes::try_from(&bundle).unwrap();
        let mut encoded = Vec::new();
        bytes.write(&mut encoded).unwrap();
        let decoded = LegacyTransparentBundleBytes::read(&encoded[..]).unwrap();
        assert_eq!(decoded.to_authorized().unwrap(), Some(bundle));
    }

    #[test]
    fn domain_conversion_rejects_non_v0_sighash() {
        let effects = TransparentEffectsBytes::from_parts(
            vec![TransparentInputEffectingBytes::from_parts(
                outpoint(1, 2),
                3,
            )],
            vec![],
            vec![],
            vec![],
            0,
        );
        let auth = TransparentAuthBytes::from_parts(
            vec![TransparentInputAuthBytes::from_parts(
                TransparentSighashInfo::Unrecognized {
                    variant: NonZeroU8::new(1).unwrap(),
                    associated_data: vec![],
                },
                TransparentScriptBytes::from_bytes(vec![]),
            )],
            vec![],
        );
        let bundle = TransparentBundleBytes::from_parts(effects, Some(auth)).unwrap();
        assert!(bundle.to_authorized().is_err());
    }

    #[test]
    fn domain_conversion_rejects_out_of_range_output_value() {
        let bundle = LegacyTransparentBundleBytes::from_parts(vec![], vec![output(-1, &[])]);
        assert!(bundle.to_authorized().is_err());
    }

    #[test]
    fn domain_codecs_match_raw_encoding() {
        let script = Script(script::Code(vec![0x51, 0x52]));
        let txin = TxIn::from_parts(OutPoint::new([7; 32], 9), script.clone(), 42);
        let txout = TxOut::new(Zatoshis::from_u64(1234).unwrap(), script);

        let mut raw = Vec::new();
        LegacyTransparentInputBytes::from(&txin)
            .write(&mut raw)
            .unwrap();
        let mut domain = Vec::new();
        write_txin(&mut domain, &txin).unwrap();
        assert_eq!(raw, domain);
        assert_eq!(read_txin(&mut &domain[..]).unwrap(), txin);

        let mut raw = Vec::new();
        TransparentOutputBytes::from(&txout)
            .write(&mut raw)
            .unwrap();
        let mut domain = Vec::new();
        write_txout(&mut domain, &txout).unwrap();
        assert_eq!(raw, domain);
        assert_eq!(read_txout(&mut &domain[..]).unwrap(), txout);
    }

    #[test]
    fn txout_read_rejects_out_of_range_value() {
        let mut encoded = Vec::new();
        TransparentOutputValueBytes::from_i64(-1)
            .write(&mut encoded)
            .unwrap();
        TransparentScriptBytes::from_bytes(vec![])
            .write(&mut encoded)
            .unwrap();
        assert!(read_txout(&mut &encoded[..]).is_err());
    }
}
