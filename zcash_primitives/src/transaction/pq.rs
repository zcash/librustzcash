//! Post-quantum (PQ) transparent outputs and inputs of version 7 transactions.
//!
//! A PQ output locks a value to a 32-byte commitment under a format and a signature
//! scheme, instead of to a script. A PQ input spends one. Both are entries of the
//! transparent bundle of a [ZIP 248] transaction, in lists of their own, as the draft ZIP
//! "Post-Quantum Transparent Protocol" defines them.
//!
//! This module has the types, the 42-byte output encoding, the table of defined
//! (format, scheme) pairs, the position of a PQ output in its transaction's outpoint
//! space, and the message that a PQ signature signs. It does not evaluate input scripts
//! and does not verify signatures.
//!
//! [ZIP 248]: https://zips.z.cash/zip-0248

use alloc::{format, vec::Vec};
use core::fmt;

use ::transparent::bundle::{Authorization, OutPoint};
use corez::io::{self, Read, Write};
use zcash_protocol::{consensus::NetworkType, value::Zatoshis};

use crate::encoding::ReadBytesExt;

pub(crate) mod digest;
#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(all(feature = "sapling", feature = "orchard"))]
pub(crate) mod rules;
#[cfg(all(test, feature = "sapling", feature = "orchard"))]
mod transaction_tests;

/// The size in bytes of the commitment of a PQ output.
pub const PQ_COMMITMENT_SIZE: usize = 32;

/// The largest number of entries that each of the two transparent input lists of a
/// version 7 transaction may have: the legacy inputs, and the PQ inputs.
///
/// A signature digest commits to the position of its input in two bytes, so a list has
/// at most 2^16 positions that can be signed. [ZIP 248] itself sets no limit; this one
/// is a proposed amendment to it.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
pub const MAX_V7_TRANSPARENT_INPUTS_PER_LIST: usize = 1 << 16;

/// The size in bytes of the value of an encoded PQ output.
const VALUE_SIZE: usize = 8;

/// The position of the format byte in an encoded PQ output.
const FORMAT_OFFSET: usize = VALUE_SIZE;

/// The position of the scheme byte in an encoded PQ output.
const SCHEME_OFFSET: usize = FORMAT_OFFSET + 1;

/// The position of the commitment in an encoded PQ output.
const COMMITMENT_OFFSET: usize = SCHEME_OFFSET + 1;

/// The size in bytes of a Bonsai public key, from "Constants" of the draft ZIP
/// "Post-Quantum Transparent Protocol".
const BONSAI_PUBLIC_KEY_SIZE: usize = 40;

/// The size in bytes of a Bonsai signature, from "Constants" of the draft ZIP
/// "Post-Quantum Transparent Protocol". The hash type byte that follows a signature in an
/// input script is not counted.
const BONSAI_SIGNATURE_SIZE: usize = 7812;

/// The bytes that every PQ signing context starts with.
const SIGNING_CONTEXT_PREFIX: &[u8] = b"ZCASH/PQ/OUT/";

/// The format byte of a PQ output.
///
/// The format selects how the output is read and spent: the hash and the length of its
/// commitment, and the rules of a spend. Any byte can be held; [`pq_parameters`] tells
/// which values are defined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqFormat(u8);

impl PqFormat {
    /// Constructs a format from its wire value.
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

impl From<u8> for PqFormat {
    fn from(value: u8) -> Self {
        Self::new(value)
    }
}

/// The scheme byte of a PQ output.
///
/// The scheme selects, within the output's format, the signature scheme that a spend
/// uses. The same value can mean a different scheme in another format. Any byte can be
/// held; [`pq_parameters`] tells which values are defined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqScheme(u8);

impl PqScheme {
    /// Constructs a scheme from its wire value.
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

impl From<u8> for PqScheme {
    fn from(value: u8) -> Self {
        Self::new(value)
    }
}

/// The only defined format. Its commitment is the SHA-256 hash of the script that a spend
/// must reveal.
pub const PQ_FORMAT_0: PqFormat = PqFormat::new(0);

/// The Bonsai signature scheme, in [`PQ_FORMAT_0`].
pub const PQ_SCHEME_BONSAI: PqScheme = PqScheme::new(1);

/// The commitment of a PQ output to the script that a spend must reveal and satisfy.
///
/// The bytes are not interpreted here: how they are computed depends on the output's
/// format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqCommitment([u8; PQ_COMMITMENT_SIZE]);

impl PqCommitment {
    /// Constructs a commitment from its wire bytes.
    pub const fn new(bytes: [u8; PQ_COMMITMENT_SIZE]) -> Self {
        Self(bytes)
    }

    /// Returns the wire bytes.
    pub const fn to_bytes(self) -> [u8; PQ_COMMITMENT_SIZE] {
        self.0
    }

    /// Returns a reference to the wire bytes.
    pub const fn as_bytes(&self) -> &[u8; PQ_COMMITMENT_SIZE] {
        &self.0
    }
}

impl From<[u8; PQ_COMMITMENT_SIZE]> for PqCommitment {
    fn from(bytes: [u8; PQ_COMMITMENT_SIZE]) -> Self {
        Self::new(bytes)
    }
}

/// The rules that a defined (format, scheme) pair of a PQ output selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqParameters {
    /// Format 0 with the Bonsai signature scheme.
    Bonsai,
}

impl PqParameters {
    /// Returns the format byte of the pair.
    pub const fn format(&self) -> PqFormat {
        match self {
            Self::Bonsai => PQ_FORMAT_0,
        }
    }

    /// Returns the scheme byte of the pair.
    pub const fn scheme(&self) -> PqScheme {
        match self {
            Self::Bonsai => PQ_SCHEME_BONSAI,
        }
    }

    /// Returns the size in bytes of a public key of the signature scheme.
    pub const fn public_key_len(&self) -> usize {
        match self {
            Self::Bonsai => BONSAI_PUBLIC_KEY_SIZE,
        }
    }

    /// Returns the size in bytes of a signature of the signature scheme, without the hash
    /// type byte that follows it in an input script.
    pub const fn signature_len(&self) -> usize {
        match self {
            Self::Bonsai => BONSAI_SIGNATURE_SIZE,
        }
    }
}

/// Returns the rules that `format` and `scheme` select, or `None` if the pair is not
/// defined.
///
/// A transaction with a PQ output of an undefined pair is invalid. This function is the
/// only place that says which pairs are defined.
pub const fn pq_parameters(format: PqFormat, scheme: PqScheme) -> Option<PqParameters> {
    match (format, scheme) {
        (PQ_FORMAT_0, PQ_SCHEME_BONSAI) => Some(PqParameters::Bonsai),
        _ => None,
    }
}

/// Checks that an encoded PQ output with `format` and `scheme` can be read as a
/// [`PqTxOut`].
///
/// "PQ outputs" of the draft ZIP "Post-Quantum Transparent Protocol": a transaction
/// that contains a PQ output with an undefined pair is invalid. Every reader of typed
/// data applies that here, so that such a transaction is refused when it is read.
///
/// Returns [`io::ErrorKind::InvalidData`] if the pair is not defined.
pub(crate) fn require_defined_pair(format: PqFormat, scheme: PqScheme) -> io::Result<()> {
    match pq_parameters(format, scheme) {
        Some(_) => Ok(()),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "PQ output format {} and scheme {} are not a defined pair",
                format.to_u8(),
                scheme.to_u8()
            ),
        )),
    }
}

/// A PQ output: a value locked to a commitment, under a format and a scheme.
///
/// This is also the form of the coin that a PQ input spends.
///
/// The format and the scheme are held as they appear on the wire.
/// [`PqTxOut::from_parts`] takes any pair, and [`PqTxOut::parameters`] tells whether
/// the pair is defined. An output that is read from its encoding has a defined pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqTxOut {
    value: Zatoshis,
    format: PqFormat,
    scheme: PqScheme,
    commitment: PqCommitment,
}

impl PqTxOut {
    /// The size in bytes of an encoded PQ output.
    pub const SERIALIZED_SIZE: usize = COMMITMENT_OFFSET + PQ_COMMITMENT_SIZE;

    /// Constructs a PQ output from its parts.
    ///
    /// The (format, scheme) pair is not checked. A transaction with an output of an
    /// undefined pair is invalid, and no reader returns such an output.
    pub const fn from_parts(
        value: Zatoshis,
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

    /// Returns the value of the output.
    pub const fn value(&self) -> Zatoshis {
        self.value
    }

    /// Returns the format byte of the output.
    pub const fn format(&self) -> PqFormat {
        self.format
    }

    /// Returns the scheme byte of the output.
    pub const fn scheme(&self) -> PqScheme {
        self.scheme
    }

    /// Returns the commitment of the output.
    pub const fn commitment(&self) -> &PqCommitment {
        &self.commitment
    }

    /// Returns the rules that the format and the scheme of the output select, or `None`
    /// if the pair is not defined.
    pub const fn parameters(&self) -> Option<PqParameters> {
        pq_parameters(self.format, self.scheme)
    }

    /// Returns the encoding of the output: the value as a little-endian `int64`, the
    /// format byte, the scheme byte, then the commitment.
    pub fn to_bytes(&self) -> [u8; Self::SERIALIZED_SIZE] {
        let mut bytes = [0u8; Self::SERIALIZED_SIZE];
        bytes[..VALUE_SIZE].copy_from_slice(&self.value.to_i64_le_bytes());
        bytes[FORMAT_OFFSET] = self.format.to_u8();
        bytes[SCHEME_OFFSET] = self.scheme.to_u8();
        bytes[COMMITMENT_OFFSET..].copy_from_slice(self.commitment.as_bytes());
        bytes
    }

    /// Reads an output from its encoding; see [`PqTxOut::to_bytes`].
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if the value is negative or exceeds the
    /// maximum money supply, or if the (format, scheme) pair is not defined; see
    /// [`pq_parameters`]. Returns an error if the reader fails or the input is
    /// truncated.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let mut value = [0u8; VALUE_SIZE];
        reader.read_exact(&mut value)?;
        let value = Zatoshis::from_nonnegative_i64_le_bytes(value).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "PQ output value out of range")
        })?;
        let format = PqFormat::new(reader.read_u8()?);
        let scheme = PqScheme::new(reader.read_u8()?);
        require_defined_pair(format, scheme)?;
        let mut commitment = [0u8; PQ_COMMITMENT_SIZE];
        reader.read_exact(&mut commitment)?;
        Ok(Self::from_parts(
            value,
            format,
            scheme,
            PqCommitment::new(commitment),
        ))
    }

    /// Writes the encoding of the output; see [`PqTxOut::to_bytes`].
    ///
    /// Returns an error only if `writer` fails.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_all(&self.to_bytes())
    }
}

/// A PQ input: the PQ output that it spends, its input script in the form that the
/// authorization state `A` gives it, and its sequence number.
///
/// The input script of an authorized input is held as bytes and is not interpreted.
pub struct PqTxIn<A: Authorization> {
    prevout: OutPoint,
    script_sig: A::ScriptSig,
    sequence: u32,
}

// `Clone`, `Debug` and `PartialEq` are written by hand for `PqTxIn` and `PqParts`. A derive
// would require each trait of `A` itself, and an authorization state need not have them.
// `Authorization` promises all three of `A::ScriptSig`.

impl<A: Authorization> Clone for PqTxIn<A> {
    fn clone(&self) -> Self {
        Self {
            prevout: self.prevout.clone(),
            script_sig: self.script_sig.clone(),
            sequence: self.sequence,
        }
    }
}

impl<A: Authorization> fmt::Debug for PqTxIn<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqTxIn")
            .field("prevout", &self.prevout)
            .field("script_sig", &self.script_sig)
            .field("sequence", &self.sequence)
            .finish()
    }
}

impl<A: Authorization> PartialEq for PqTxIn<A> {
    fn eq(&self, other: &Self) -> bool {
        self.prevout == other.prevout
            && self.script_sig == other.script_sig
            && self.sequence == other.sequence
    }
}

impl<A: Authorization> PqTxIn<A> {
    /// Constructs a PQ input from its parts.
    pub fn from_parts(prevout: OutPoint, script_sig: A::ScriptSig, sequence: u32) -> Self {
        Self {
            prevout,
            script_sig,
            sequence,
        }
    }

    /// Returns the PQ output that this input spends.
    pub fn prevout(&self) -> &OutPoint {
        &self.prevout
    }

    /// Returns the input script.
    pub fn script_sig(&self) -> &A::ScriptSig {
        &self.script_sig
    }

    /// Returns the sequence number of the input.
    pub fn sequence(&self) -> u32 {
        self.sequence
    }
}

/// The PQ inputs and the PQ outputs of a transaction, each in the order of its list.
///
/// `A` is the authorization state of the transparent bundle of the transaction: the
/// legacy and the PQ inputs of a transaction are authorized together.
pub struct PqParts<A: Authorization> {
    inputs: Vec<PqTxIn<A>>,
    outputs: Vec<PqTxOut>,
}

impl<A: Authorization> Clone for PqParts<A> {
    fn clone(&self) -> Self {
        Self {
            inputs: self.inputs.clone(),
            outputs: self.outputs.clone(),
        }
    }
}

impl<A: Authorization> fmt::Debug for PqParts<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqParts")
            .field("inputs", &self.inputs)
            .field("outputs", &self.outputs)
            .finish()
    }
}

impl<A: Authorization> PartialEq for PqParts<A> {
    fn eq(&self, other: &Self) -> bool {
        self.inputs == other.inputs && self.outputs == other.outputs
    }
}

impl<A: Authorization> Default for PqParts<A> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<A: Authorization> PqParts<A> {
    /// Returns the parts of a transaction with no PQ input and no PQ output.
    pub const fn empty() -> Self {
        Self {
            inputs: Vec::new(),
            outputs: Vec::new(),
        }
    }

    /// Constructs the parts from the PQ inputs and the PQ outputs.
    pub fn from_parts(inputs: Vec<PqTxIn<A>>, outputs: Vec<PqTxOut>) -> Self {
        Self { inputs, outputs }
    }

    /// Returns the PQ inputs.
    pub fn inputs(&self) -> &[PqTxIn<A>] {
        &self.inputs
    }

    /// Returns the PQ outputs.
    pub fn outputs(&self) -> &[PqTxOut] {
        &self.outputs
    }

    /// Returns `true` if there is no PQ input and no PQ output.
    pub fn is_empty(&self) -> bool {
        self.inputs.is_empty() && self.outputs.is_empty()
    }

    /// Converts the parts to the authorization state `B`, mapping the input script of
    /// each PQ input with `f`, in order. Everything else is kept.
    pub fn map_script_sigs<B: Authorization>(
        self,
        mut f: impl FnMut(A::ScriptSig) -> B::ScriptSig,
    ) -> PqParts<B> {
        PqParts {
            inputs: self
                .inputs
                .into_iter()
                .map(|input| PqTxIn {
                    prevout: input.prevout,
                    script_sig: f(input.script_sig),
                    sequence: input.sequence,
                })
                .collect(),
            outputs: self.outputs,
        }
    }
}

/// Returns the output index, in an [`OutPoint`], of PQ output `j` of a transaction with
/// `legacy_output_count` legacy transparent outputs.
///
/// The legacy and the PQ outputs of a transaction share one outpoint space, with the
/// legacy outputs first; see [ZIP 248 §Transparent Bundle].
///
/// Returns `None` if the index does not fit in the 32 bits of an outpoint.
///
/// [ZIP 248 §Transparent Bundle]: https://zips.z.cash/zip-0248#transparent-bundle
pub fn pq_output_index(legacy_output_count: usize, j: usize) -> Option<u32> {
    legacy_output_count
        .checked_add(j)
        .and_then(|index| u32::try_from(index).ok())
}

/// Returns the name of `network` in a PQ signing context.
const fn signing_context_network_name(network: NetworkType) -> &'static [u8] {
    match network {
        NetworkType::Main => b"main",
        NetworkType::Test => b"test",
        NetworkType::Regtest => b"regtest",
    }
}

/// Returns the signing context of a spend of a PQ coin with the given format and scheme
/// on `network`: the ASCII string `ZCASH/PQ/OUT/`, the network name (`main`, `test` or
/// `regtest`), the format byte, then the scheme byte.
///
/// The pair need not be defined. See "Signed message" in the draft ZIP "Post-Quantum
/// Transparent Protocol".
pub fn signing_context(network: NetworkType, format: PqFormat, scheme: PqScheme) -> Vec<u8> {
    [
        SIGNING_CONTEXT_PREFIX,
        signing_context_network_name(network),
        &[format.to_u8(), scheme.to_u8()],
    ]
    .concat()
}

/// Returns the message that the signature of a PQ input signs: the length of the
/// [`signing_context`] as one byte, the signing context, then `sighash`.
///
/// `sighash` is the signature digest of the PQ input. `format` and `scheme` are those of
/// the PQ coin that the input spends. See "Signed message" in the draft ZIP "Post-Quantum
/// Transparent Protocol".
pub fn signed_message(
    network: NetworkType,
    format: PqFormat,
    scheme: PqScheme,
    sighash: &[u8; 32],
) -> Vec<u8> {
    let context = signing_context(network, format, scheme);
    let context_len = u8::try_from(context.len()).expect(
        "a signing context is 22 bytes at most: a 13-byte prefix, a network name of 7 bytes \
         at most, the format byte and the scheme byte",
    );
    [&[context_len], context.as_slice(), sighash.as_slice()].concat()
}

/// Strategies that generate PQ outputs and inputs.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::{collection::vec, prelude::*};

    use ::transparent::{
        address::Script,
        bundle::{Authorized, testing::arb_outpoint},
    };
    use zcash_protocol::value::testing::arb_zatoshis;
    use zcash_script::script;

    use super::{
        PQ_COMMITMENT_SIZE, PQ_FORMAT_0, PQ_SCHEME_BONSAI, PqCommitment, PqParts, PqTxIn, PqTxOut,
    };

    /// The longest input script that [`arb_pq_tx_in`] generates. It is above 252 bytes,
    /// so that lengths encoded in one byte and in three bytes are both generated.
    const MAX_SCRIPT_SIG_LEN: usize = 300;

    /// One more than the largest number of PQ inputs, and of PQ outputs, that
    /// [`arb_pq_parts`] generates.
    const PQ_LIST_LEN_END: usize = 4;

    prop_compose! {
        /// Generates a PQ output with the defined (format, scheme) pair, so that a
        /// transaction with it can be read back.
        pub fn arb_pq_tx_out()(
            value in arb_zatoshis(),
            commitment in prop::array::uniform32(any::<u8>()),
        ) -> PqTxOut {
            let commitment: [u8; PQ_COMMITMENT_SIZE] = commitment;
            PqTxOut::from_parts(
                value,
                PQ_FORMAT_0,
                PQ_SCHEME_BONSAI,
                PqCommitment::new(commitment),
            )
        }
    }

    prop_compose! {
        /// Generates an authorized PQ input. Its input script is arbitrary bytes, and may
        /// be empty.
        pub fn arb_pq_tx_in()(
            prevout in arb_outpoint(),
            script_sig in vec(any::<u8>(), 0..=MAX_SCRIPT_SIG_LEN),
            sequence in any::<u32>(),
        ) -> PqTxIn<Authorized> {
            PqTxIn::from_parts(prevout, Script(script::Code(script_sig)), sequence)
        }
    }

    prop_compose! {
        /// Generates authorized PQ inputs and PQ outputs. Either list may be empty.
        pub fn arb_pq_parts()(
            inputs in vec(arb_pq_tx_in(), 0..PQ_LIST_LEN_END),
            outputs in vec(arb_pq_tx_out(), 0..PQ_LIST_LEN_END),
        ) -> PqParts<Authorized> {
            PqParts::from_parts(inputs, outputs)
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::ToString, vec, vec::Vec};
    use core::fmt;

    use ::transparent::{
        address::Script,
        bundle::{Authorization, Authorized, EffectsOnly, OutPoint},
    };
    use corez::io;
    use proptest::prelude::*;
    use zcash_protocol::{
        consensus::NetworkType,
        value::{MAX_MONEY, Zatoshis},
    };
    use zcash_script::script;

    use super::{
        PQ_COMMITMENT_SIZE, PQ_FORMAT_0, PQ_SCHEME_BONSAI, PqCommitment, PqFormat, PqParameters,
        PqParts, PqScheme, PqTxIn, PqTxOut, pq_output_index, pq_parameters, signed_message,
        signing_context,
        testing::{arb_pq_parts, arb_pq_tx_out},
    };

    /// The commitment of the worked example of the draft ZIP "Post-Quantum Transparent
    /// Protocol".
    const EXAMPLE_COMMITMENT: &str =
        "28e3c0184c4c19c99ba71f135629cc9be25f4ecd0dc8429265e1c6e6cb70012e";

    /// The PQ output of the worked example of the draft ZIP: 100 ZEC to
    /// [`EXAMPLE_COMMITMENT`] under format 0 and scheme 1.
    const EXAMPLE_OUTPUT: &str =
        "00e40b5402000000000128e3c0184c4c19c99ba71f135629cc9be25f4ecd0dc8429265e1c6e6cb70012e";

    /// The value of the worked example of the draft ZIP, 100 ZEC, in zatoshis.
    const EXAMPLE_VALUE: u64 = 10_000_000_000;

    /// "Signed message" of the draft ZIP: the length byte and the signing context of
    /// format 0 and scheme 1, on each network.
    const SIGNING_CONTEXTS: [(NetworkType, &str); 3] = [
        (
            NetworkType::Main,
            "135a434153482f50512f4f55542f6d61696e0001",
        ),
        (
            NetworkType::Test,
            "135a434153482f50512f4f55542f746573740001",
        ),
        (
            NetworkType::Regtest,
            "165a434153482f50512f4f55542f726567746573740001",
        ),
    ];

    /// An authorization state with none of the traits that a derive on [`PqTxIn`] or
    /// [`PqParts`] would require of it, other than the `Debug` that [`Authorization`]
    /// itself requires.
    struct Bare;

    impl fmt::Debug for Bare {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Bare")
        }
    }

    impl Authorization for Bare {
        type ScriptSig = u8;
    }

    fn output(value: u64, format: u8, scheme: u8, commitment: [u8; 32]) -> PqTxOut {
        PqTxOut::from_parts(
            Zatoshis::from_u64(value).expect("the test value is in range"),
            PqFormat::new(format),
            PqScheme::new(scheme),
            PqCommitment::new(commitment),
        )
    }

    fn script(bytes: &[u8]) -> Script {
        Script(script::Code(bytes.to_vec()))
    }

    /// An encoded output with the given value bytes, and the defined pair.
    fn encoding_with_value(value: [u8; 8]) -> Vec<u8> {
        let mut bytes = value.to_vec();
        bytes.extend_from_slice(&[0, 1]);
        bytes.extend_from_slice(&[0x5a; PQ_COMMITMENT_SIZE]);
        bytes
    }

    #[test]
    fn the_worked_example_output_of_the_draft_zip_encodes_as_specified() {
        let commitment: [u8; 32] = hex::decode(EXAMPLE_COMMITMENT).unwrap().try_into().unwrap();
        let example = output(EXAMPLE_VALUE, 0, 1, commitment);
        let expected = hex::decode(EXAMPLE_OUTPUT).unwrap();

        assert_eq!(PqTxOut::SERIALIZED_SIZE, 42);
        assert_eq!(example.to_bytes().as_slice(), expected.as_slice());

        let mut written = Vec::new();
        example.write(&mut written).unwrap();
        assert_eq!(written, expected);

        let read = PqTxOut::read(&expected[..]).unwrap();
        assert_eq!(read, example);
        assert_eq!(read.value().into_u64(), EXAMPLE_VALUE);
        assert_eq!(read.format(), PQ_FORMAT_0);
        assert_eq!(read.scheme(), PQ_SCHEME_BONSAI);
        assert_eq!(read.commitment().as_bytes(), &commitment);
        assert_eq!(read.commitment().to_bytes(), commitment);
        assert_eq!(read.parameters(), Some(PqParameters::Bonsai));
    }

    /// Each field is at its own position: no two fields can be swapped without changing
    /// the bytes.
    #[test]
    fn an_encoded_output_is_value_then_format_then_scheme_then_commitment() {
        let mut commitment = [0u8; 32];
        for (i, byte) in commitment.iter_mut().enumerate() {
            *byte = 0xa0 + u8::try_from(i).unwrap();
        }
        let bytes = output(0x0001_0203_0405_0607, 0xf0, 0x0f, commitment).to_bytes();

        assert_eq!(bytes[..8], [0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00]);
        assert_eq!(bytes[8], 0xf0);
        assert_eq!(bytes[9], 0x0f);
        assert_eq!(bytes[10..], commitment);
    }

    #[test]
    fn reading_an_output_accepts_exactly_the_values_from_zero_to_max_money() {
        for value in [0, 1, MAX_MONEY - 1, MAX_MONEY] {
            let read = PqTxOut::read(&encoding_with_value(value.to_le_bytes())[..]).unwrap();
            assert_eq!(read.value().into_u64(), value);
        }

        // The last three have the top bit set: they are negative as an `int64`.
        for value in [
            MAX_MONEY + 1,
            u64::try_from(i64::MAX).unwrap(),
            1 << 63,
            (1 << 63) | 1,
            u64::MAX,
        ] {
            let error = PqTxOut::read(&encoding_with_value(value.to_le_bytes())[..]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "value {value:#x}");
        }
    }

    #[test]
    fn reading_an_output_refuses_every_truncated_encoding() {
        let bytes = hex::decode(EXAMPLE_OUTPUT).unwrap();
        for len in 0..bytes.len() {
            let error = PqTxOut::read(&bytes[..len]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "length {len}");
        }
    }

    #[test]
    fn reading_an_output_consumes_exactly_its_encoding() {
        let mut bytes = hex::decode(EXAMPLE_OUTPUT).unwrap();
        bytes.extend_from_slice(&[0xee, 0xff]);
        let mut reader = &bytes[..];
        PqTxOut::read(&mut reader).unwrap();
        assert_eq!(reader, [0xee, 0xff]);
    }

    #[test]
    fn only_format_0_with_scheme_1_is_defined() {
        for format in 0..=u8::MAX {
            for scheme in 0..=u8::MAX {
                let expected = ((format, scheme) == (0, 1)).then_some(PqParameters::Bonsai);
                assert_eq!(
                    pq_parameters(PqFormat::new(format), PqScheme::new(scheme)),
                    expected,
                    "format {format}, scheme {scheme}"
                );
            }
        }
        assert_eq!(
            pq_parameters(PQ_FORMAT_0, PQ_SCHEME_BONSAI),
            Some(PqParameters::Bonsai)
        );
    }

    /// "Constants" of the draft ZIP: `PQFormat0`, `PQSchemeBonsai`, `PublicKeyBytes` and
    /// `SignatureBytes`.
    #[test]
    fn bonsai_has_the_identifiers_and_sizes_of_the_draft_zip() {
        assert_eq!(PQ_FORMAT_0.to_u8(), 0);
        assert_eq!(PQ_SCHEME_BONSAI.to_u8(), 1);
        assert_eq!(PqParameters::Bonsai.format(), PQ_FORMAT_0);
        assert_eq!(PqParameters::Bonsai.scheme(), PQ_SCHEME_BONSAI);
        assert_eq!(PqParameters::Bonsai.public_key_len(), 40);
        assert_eq!(PqParameters::Bonsai.signature_len(), 7812);
        assert_eq!(PQ_COMMITMENT_SIZE, 32);
        assert_eq!(PqFormat::from(7), PqFormat::new(7));
        assert_eq!(PqScheme::from(9), PqScheme::new(9));
        assert_eq!(PqCommitment::from([3; 32]), PqCommitment::new([3; 32]));
    }

    /// An output with an undefined pair can be built from parts and encoded, so that
    /// the rules can name it. It has no parameters.
    #[test]
    fn an_output_built_with_an_undefined_pair_keeps_it_and_has_no_parameters() {
        for (format, scheme) in [(1, 1), (0, 2), (0, 0), (1, 0), (0xff, 0xff)] {
            let undefined = output(5, format, scheme, [0x11; 32]);
            assert_eq!(undefined.format().to_u8(), format);
            assert_eq!(undefined.scheme().to_u8(), scheme);
            assert_eq!(
                undefined.parameters(),
                None,
                "format {format}, scheme {scheme}"
            );
            assert_eq!(undefined.to_bytes()[8..10], [format, scheme]);
        }
    }

    /// "PQ outputs" of the draft ZIP: only format 0 with scheme 1 is defined, and an
    /// output with any other pair is invalid.
    #[test]
    fn reading_an_output_refuses_every_undefined_pair() {
        for format in 0..=u8::MAX {
            for scheme in 0..=u8::MAX {
                let bytes = output(5, format, scheme, [0x11; 32]).to_bytes();
                let read = PqTxOut::read(&bytes[..]);
                if (format, scheme) == (0, 1) {
                    assert_eq!(read.unwrap().to_bytes(), bytes);
                } else {
                    let error = read.unwrap_err();
                    assert_eq!(
                        error.kind(),
                        io::ErrorKind::InvalidData,
                        "format {format}, scheme {scheme}"
                    );
                    assert_eq!(
                        error.to_string(),
                        format!(
                            "PQ output format {format} and scheme {scheme} are not a defined pair"
                        )
                    );
                }
            }
        }
    }

    /// The pair is refused where it is read: the commitment after it is not needed.
    #[test]
    fn reading_an_output_refuses_an_undefined_pair_before_its_commitment() {
        let bytes = output(5, 0, 2, [0x11; 32]).to_bytes();
        let error = PqTxOut::read(&bytes[..10]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_pq_output_is_numbered_after_the_legacy_outputs() {
        assert_eq!(pq_output_index(0, 0), Some(0));
        assert_eq!(pq_output_index(2, 0), Some(2));
        assert_eq!(pq_output_index(2, 1), Some(3));
        assert_eq!(pq_output_index(0, 7), Some(7));

        let max = usize::try_from(u32::MAX).unwrap();
        assert_eq!(pq_output_index(max, 0), Some(u32::MAX));
        assert_eq!(pq_output_index(max - 1, 1), Some(u32::MAX));
        assert_eq!(pq_output_index(0, max), Some(u32::MAX));
        assert_eq!(pq_output_index(max, 1), None);
        assert_eq!(pq_output_index(1, max), None);
        assert_eq!(pq_output_index(usize::MAX, 1), None);
        assert_eq!(pq_output_index(1, usize::MAX), None);
    }

    #[test]
    fn signing_contexts_match_the_draft_zip_on_every_network() {
        for (network, expected) in SIGNING_CONTEXTS {
            let expected = hex::decode(expected).unwrap();
            let context = signing_context(network, PQ_FORMAT_0, PQ_SCHEME_BONSAI);
            assert_eq!(usize::from(expected[0]), context.len(), "{network:?}");
            assert_eq!(context, expected[1..], "{network:?}");
        }
    }

    #[test]
    fn the_signed_message_is_the_length_the_context_and_the_digest() {
        let sighash: [u8; 32] = core::array::from_fn(|i| 0xc0 + u8::try_from(i).unwrap());
        for (network, prefix, len) in [
            (NetworkType::Main, SIGNING_CONTEXTS[0].1, 52),
            (NetworkType::Test, SIGNING_CONTEXTS[1].1, 52),
            (NetworkType::Regtest, SIGNING_CONTEXTS[2].1, 55),
        ] {
            let mut expected = hex::decode(prefix).unwrap();
            expected.extend_from_slice(&sighash);
            let message = signed_message(network, PQ_FORMAT_0, PQ_SCHEME_BONSAI, &sighash);
            assert_eq!(message, expected, "{network:?}");
            assert_eq!(message.len(), len, "{network:?}");
        }
    }

    /// The format is the byte before the scheme, and both are taken as given, also for a
    /// pair that is not defined.
    #[test]
    fn the_signing_context_ends_with_the_format_then_the_scheme() {
        let context = signing_context(NetworkType::Main, PqFormat::new(2), PqScheme::new(3));
        assert_eq!(context, b"ZCASH/PQ/OUT/main\x02\x03");

        let message = signed_message(
            NetworkType::Regtest,
            PqFormat::new(0xfe),
            PqScheme::new(0xff),
            &[0; 32],
        );
        assert_eq!(message[..23], *b"\x16ZCASH/PQ/OUT/regtest\xfe\xff");
        assert_eq!(message[23..], [0; 32]);
    }

    #[test]
    fn a_pq_input_returns_the_parts_it_was_built_from() {
        let prevout = OutPoint::new([0x21; 32], 4);
        let input =
            PqTxIn::<Authorized>::from_parts(prevout.clone(), script(&[0x01, 0x51]), 0xffff_fffe);
        assert_eq!(input.prevout(), &prevout);
        assert_eq!(input.script_sig(), &script(&[0x01, 0x51]));
        assert_eq!(input.sequence(), 0xffff_fffe);
    }

    #[test]
    fn pq_inputs_differ_when_any_part_differs() {
        let input = |n, script_sig, sequence| {
            PqTxIn::<Bare>::from_parts(OutPoint::new([0x21; 32], n), script_sig, sequence)
        };
        let base = input(4, 9, 1);
        assert_eq!(base, base.clone());
        assert_eq!(base, input(4, 9, 1));
        assert_ne!(base, input(5, 9, 1));
        assert_ne!(base, input(4, 8, 1));
        assert_ne!(base, input(4, 9, 2));
        assert!(format!("{base:?}").starts_with("PqTxIn {"));
    }

    #[test]
    fn pq_parts_are_empty_only_without_inputs_and_outputs() {
        let input = PqTxIn::<Bare>::from_parts(OutPoint::new([0x21; 32], 4), 9, 1);
        let out = output(5, 0, 1, [0x11; 32]);

        assert!(PqParts::<Bare>::empty().is_empty());
        assert!(PqParts::<Bare>::default().is_empty());
        assert_eq!(PqParts::<Bare>::default(), PqParts::empty());
        assert_eq!(
            PqParts::<Bare>::from_parts(vec![], vec![]),
            PqParts::empty()
        );

        let inputs_only = PqParts::from_parts(vec![input.clone()], vec![]);
        let outputs_only = PqParts::<Bare>::from_parts(vec![], vec![out]);
        let both = PqParts::from_parts(vec![input.clone()], vec![out]);
        assert!(!inputs_only.is_empty());
        assert!(!outputs_only.is_empty());
        assert!(!both.is_empty());

        assert_eq!(both.inputs(), [input].as_slice());
        assert_eq!(both.outputs(), [out].as_slice());
        assert_eq!(both, both.clone());
        assert_ne!(both, inputs_only);
        assert_ne!(both, outputs_only);
        assert_ne!(inputs_only, PqParts::empty());
        assert_ne!(outputs_only, PqParts::empty());
        assert!(format!("{both:?}").starts_with("PqParts {"));
    }

    #[test]
    fn mapping_input_scripts_keeps_everything_else_in_order() {
        let first = PqTxIn::<Authorized>::from_parts(OutPoint::new([1; 32], 0), script(&[0xaa]), 7);
        let second =
            PqTxIn::<Authorized>::from_parts(OutPoint::new([2; 32], 1), script(&[0xbb, 0xcc]), 8);
        let outputs = vec![output(1, 0, 1, [3; 32]), output(2, 9, 9, [4; 32])];
        let parts = PqParts::from_parts(vec![first, second], outputs.clone());

        // `f` is called once for each input, in order.
        let mut seen = Vec::new();
        let lengths: PqParts<Bare> = parts.clone().map_script_sigs(|script_sig| {
            seen.push(script_sig.0.0.clone());
            u8::try_from(script_sig.0.0.len()).unwrap()
        });
        assert_eq!(seen, vec![vec![0xaa], vec![0xbb, 0xcc]]);
        assert_eq!(
            lengths,
            PqParts::from_parts(
                vec![
                    PqTxIn::from_parts(OutPoint::new([1; 32], 0), 1, 7),
                    PqTxIn::from_parts(OutPoint::new([2; 32], 1), 2, 8),
                ],
                outputs.clone(),
            )
        );

        // `EffectsOnly` has no `PartialEq`, and its input scripts are `()`.
        let effects: PqParts<EffectsOnly> = parts.map_script_sigs(|_| ());
        assert_eq!(
            effects,
            PqParts::from_parts(
                vec![
                    PqTxIn::from_parts(OutPoint::new([1; 32], 0), (), 7),
                    PqTxIn::from_parts(OutPoint::new([2; 32], 1), (), 8),
                ],
                outputs,
            )
        );
    }

    proptest! {
        #[test]
        fn an_output_is_read_back_from_its_encoding(out in arb_pq_tx_out()) {
            let bytes = out.to_bytes();
            let mut written = Vec::new();
            out.write(&mut written).unwrap();
            prop_assert_eq!(written.as_slice(), bytes.as_slice());

            let mut reader = &bytes[..];
            prop_assert_eq!(PqTxOut::read(&mut reader).unwrap(), out);
            prop_assert!(reader.is_empty());

            let value = out.value().into_u64().to_le_bytes();
            prop_assert_eq!(&bytes[..8], value.as_slice());
            prop_assert_eq!(bytes[8], out.format().to_u8());
            prop_assert_eq!(bytes[9], out.scheme().to_u8());
            prop_assert_eq!(&bytes[10..], out.commitment().as_bytes().as_slice());
        }

        #[test]
        fn mapping_input_scripts_to_themselves_changes_nothing(parts in arb_pq_parts()) {
            let mapped: PqParts<Authorized> = parts.clone().map_script_sigs(|script_sig| script_sig);
            prop_assert_eq!(mapped, parts);
        }
    }
}
