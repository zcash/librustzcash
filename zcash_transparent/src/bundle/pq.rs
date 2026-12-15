//! Post-quantum transparent transaction components.

use alloc::vec::Vec;
use core::fmt;

use zcash_script::{
    opcode::push_value::SmallValue,
    pq::{MAX_ARGUMENT_BYTES, MAX_BODY_BYTES, MAX_INPUT_SCRIPT_BYTES},
    script,
};

use super::{Authorization, OutPoint, TxIn};
use crate::address::Script;

pub mod bonsai;
pub mod threshold;
#[cfg(feature = "pq-verification")]
pub mod verification;

/// The size of a format-0 commitment.
pub const COMMITMENT_BYTES: usize = zcash_script::pq::COMMITMENT_BYTES;
/// The size of an encoded PQ output.
pub const OUTPUT_BYTES: usize = 42;
/// The size of a Bonsai public key, as specified in ZIP 274; the same as
/// [`bonsai::PUBLIC_KEY_BYTES`].
pub const BONSAI_PUBLIC_KEY_BYTES: usize = bonsai::PUBLIC_KEY_BYTES;

/// The Bonsai signing context of every PQ input signature, as specified in [ZIP 273].
///
/// The message that the signature signs is the input's ZIP 248 variant 0 signature
/// digest. The context is the same on every network and for every format and scheme.
///
/// [ZIP 273]: https://zips.z.cash/zip-0273#signed-message
pub const SIGNING_CONTEXT: &[u8; 6] = b"ZcashT";
/// The size of the signature digest that a PQ input's signatures sign.
#[cfg(feature = "pq-verification")]
const SIGNATURE_DIGEST_BYTES: usize = 32;

/// The commitment of a PQ output to the body that may spend it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Commitment([u8; COMMITMENT_BYTES]);

impl Commitment {
    /// Constructs a commitment from its hash encoding.
    pub const fn from_bytes(bytes: [u8; COMMITMENT_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the hash encoding.
    pub const fn as_bytes(&self) -> &[u8; COMMITMENT_BYTES] {
        &self.0
    }

    /// Returns the format-0 commitment to `body`: its BLAKE2b-256 hash with
    /// personalization `ZcashIP273Script`, as specified in [ZIP 273].
    ///
    /// The commitment places no constraint on `body`. A body that no input can spend,
    /// which [`zcash_script::pq::check_body`] partially detects, gives an output that
    /// can never be spent.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273#pq-outputs
    pub fn from_body(body: &[u8]) -> Self {
        Self(zcash_script::pq::script_commitment(body))
    }
}

/// The commitment format byte of a PQ output.
///
/// This can represent unassigned formats. The transaction's consensus rules
/// check assignment and activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Format(u8);

impl Format {
    /// Format 0, whose commitment is the BLAKE2b-256 hash of the spending body with
    /// personalization `ZcashIP273Script`, as specified in [ZIP 273].
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    pub const V0: Self = Self(0);

    /// Constructs a format from its wire encoding.
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    /// Returns the wire encoding.
    pub const fn to_byte(self) -> u8 {
        self.0
    }
}

/// A signature scheme byte within PQ output format 0.
///
/// This can represent unassigned schemes. The transaction's consensus rules
/// check assignment and activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Scheme(u8);

impl Scheme {
    /// The scheme byte for Bonsai signatures.
    pub const BONSAI: Self = Self(1);

    /// Constructs a scheme from its wire encoding.
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    /// Returns the wire encoding.
    pub const fn to_byte(self) -> u8 {
        self.0
    }
}

/// The number of key indices in a scope: 2<sup>31</sup>, the number of hardened child
/// indices in ZIP 32.
const KEY_INDEX_COUNT: u32 = 1 << 31;

/// The index of a post-quantum transparent key within its scope, as specified in
/// [ZIP 333]: below 2<sup>31</sup>. ZIP 333 derives the key at the hardened child of
/// this index, so it is a different quantity from a BIP 44 address index.
///
/// [ZIP 333]: https://zips.z.cash/zip-0333#key-origin
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqKeyIndex(u32);

impl PqKeyIndex {
    /// The first key index.
    pub const ZERO: Self = Self(0);

    /// The last key index, 2<sup>31</sup> - 1.
    pub const MAX: Self = Self(KEY_INDEX_COUNT - 1);

    /// Returns the key index `index`, or `None` if it is 2<sup>31</sup> or more.
    pub const fn from_u32(index: u32) -> Option<Self> {
        if index < KEY_INDEX_COUNT {
            Some(Self(index))
        } else {
            None
        }
    }

    /// Returns the index as an integer.
    pub const fn to_u32(self) -> u32 {
        self.0
    }
}

/// An error constructing a PQ transaction component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A PQ input cannot spend the null outpoint.
    NullPrevout,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NullPrevout => f.write_str("null PQ prevout"),
        }
    }
}

impl core::error::Error for Error {}

/// The most pushes that a PQ input script may hold, as specified in [ZIP 273].
///
/// [ZIP 273]: https://zips.z.cash/zip-0273#input-script
pub const MAX_INPUT_PUSHES: usize = 1_000;

/// `OP_0`, which pushes an empty item.
const OP_0: u8 = SmallValue::OP_0 as u8;
// `zcash_script` does not export the bare length opcodes, so these three are defined here.
/// The largest item that a single opcode byte pushes directly; the opcode is its length.
const MAX_DIRECT_PUSH: usize = 0x4b;
/// `OP_PUSHDATA1`, followed by a one-byte length.
const OP_PUSHDATA1: u8 = 0x4c;
/// `OP_PUSHDATA2`, followed by a two-byte little-endian length.
pub(crate) const OP_PUSHDATA2: u8 = 0x4d;
/// `OP_1NEGATE`, which pushes [`NEGATIVE_ONE`].
const OP_1NEGATE: u8 = SmallValue::OP_1NEGATE as u8;
/// The one-byte item that `OP_1NEGATE` pushes, the script encoding of -1.
const NEGATIVE_ONE: u8 = 0x81;
/// `OP_1`. `OP_1` through `OP_16` push the one-byte items 1 through
/// [`MAX_SMALL_VALUE`].
const OP_1: u8 = SmallValue::OP_1 as u8;
/// The largest one-byte item that an `OP_1` through `OP_16` opcode pushes.
const MAX_SMALL_VALUE: u8 = SmallValue::OP_16 as u8 - OP_1 + 1;

// Every item that `input_script` accepts fits an `OP_PUSHDATA2` length.
const _: () = assert!(MAX_ARGUMENT_BYTES <= u16::MAX as usize);
const _: () = assert!(MAX_BODY_BYTES <= u16::MAX as usize);

/// An error encoding a PQ input script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InputScriptError {
    /// The script would hold more than [`MAX_INPUT_PUSHES`] pushes, the body's included.
    TooManyPushes {
        /// The number of pushes, the body's included.
        count: usize,
    },
    /// An argument is longer than [`MAX_ARGUMENT_BYTES`].
    ArgumentTooLong {
        /// The argument's position in the argument list.
        index: usize,
        /// The argument's length.
        len: usize,
    },
    /// The body is longer than [`MAX_BODY_BYTES`].
    BodyTooLong {
        /// The body's length.
        len: usize,
    },
    /// The encoded script is longer than [`MAX_INPUT_SCRIPT_BYTES`].
    TooLong {
        /// The encoded script's length.
        len: usize,
    },
}

impl fmt::Display for InputScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyPushes { count } => write!(
                f,
                "PQ input script would hold {count} pushes, more than {MAX_INPUT_PUSHES}"
            ),
            Self::ArgumentTooLong { index, len } => write!(
                f,
                "PQ argument {index} is {len} bytes, more than {MAX_ARGUMENT_BYTES}"
            ),
            Self::BodyTooLong { len } => {
                write!(f, "PQ body is {len} bytes, more than {MAX_BODY_BYTES}")
            }
            Self::TooLong { len } => write!(
                f,
                "PQ input script is {len} bytes, more than {MAX_INPUT_SCRIPT_BYTES}"
            ),
        }
    }
}

impl core::error::Error for InputScriptError {}

/// The shortest push of an item, as the legacy minimal-push rule defines it.
enum Push {
    /// A single opcode that pushes the item itself: `OP_0`, `OP_1NEGATE`, or `OP_1`
    /// through `OP_16`.
    Opcode(u8),
    /// An opcode that gives the item's length, then the item.
    Direct(u8),
    /// `OP_PUSHDATA1` and a one-byte length, then the item.
    OneByteLength(u8),
    /// `OP_PUSHDATA2` and a two-byte length, then the item.
    TwoByteLength(u16),
}

impl Push {
    /// Returns the shortest push of `item`, which must be at most [`u16::MAX`] bytes.
    fn shortest(item: &[u8]) -> Self {
        match item {
            [] => Self::Opcode(OP_0),
            [NEGATIVE_ONE] => Self::Opcode(OP_1NEGATE),
            [value @ 1..=MAX_SMALL_VALUE] => Self::Opcode(OP_1 + value - 1),
            _ => match u8::try_from(item.len()) {
                Ok(len) if usize::from(len) <= MAX_DIRECT_PUSH => Self::Direct(len),
                Ok(len) => Self::OneByteLength(len),
                Err(_) => Self::TwoByteLength(
                    u16::try_from(item.len()).expect("the caller bounds the item's length"),
                ),
            },
        }
    }

    /// Returns the length of this push of `item`, `item` included.
    fn len(&self, item: &[u8]) -> usize {
        match self {
            Self::Opcode(_) => 1,
            Self::Direct(_) => 1 + item.len(),
            Self::OneByteLength(_) => 2 + item.len(),
            Self::TwoByteLength(_) => 3 + item.len(),
        }
    }

    /// Appends this push of `item` to `script`.
    fn write(&self, item: &[u8], script: &mut Vec<u8>) {
        match self {
            Self::Opcode(opcode) => script.push(*opcode),
            Self::Direct(len) => {
                script.push(*len);
                script.extend_from_slice(item);
            }
            Self::OneByteLength(len) => {
                script.extend_from_slice(&[OP_PUSHDATA1, *len]);
                script.extend_from_slice(item);
            }
            Self::TwoByteLength(len) => {
                script.push(OP_PUSHDATA2);
                script.extend_from_slice(&len.to_le_bytes());
                script.extend_from_slice(item);
            }
        }
    }
}

/// A body that a spend can satisfy with Bonsai signatures alone: a single-key body or a
/// threshold body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpendBody {
    /// A single-key body: its key must sign.
    SingleKey(bonsai::PublicKey),
    /// A threshold body: [`threshold::ThresholdBody::required`] of its keys must sign.
    Threshold(threshold::ThresholdBody),
}

impl SpendBody {
    /// Parses `body` as a Bonsai single-key body or a threshold body.
    ///
    /// # Errors
    ///
    /// - [`threshold::ThresholdBodyError::NotThresholdBody`] if `body` is neither a
    ///   single-key body nor a script of the threshold template.
    /// - The other errors of [`threshold::ThresholdBody::parse`] if `body` is a script of
    ///   the threshold template with an invalid key count, a key that occurs twice or an
    ///   invalid threshold.
    pub fn parse(body: &script::Code) -> Result<Self, threshold::ThresholdBodyError> {
        Self::parse_bytes(&body.0)
    }

    /// Parses the script with the bytes `body`, as [`Self::parse`] does. A caller that
    /// holds the body as bytes uses this to parse it without a copy.
    pub(crate) fn parse_bytes(body: &[u8]) -> Result<Self, threshold::ThresholdBodyError> {
        match bonsai::parse_single_key_body(body) {
            Some(key) => Ok(Self::SingleKey(bonsai::PublicKey::from_array(*key))),
            None => threshold::ThresholdBody::parse_bytes(body).map(Self::Threshold),
        }
    }

    /// Returns the body script.
    ///
    /// For a body that [`Self::parse`] returned, this is the script that it parsed:
    /// `parse` accepts only the exact encoding of each template.
    pub fn to_body(&self) -> script::Code {
        match self {
            Self::SingleKey(key) => script::Code(key.single_key_body().to_vec()),
            Self::Threshold(threshold) => threshold.to_body(),
        }
    }

    /// Returns the format-0 commitment to the body script, with its keys in the order of
    /// the body.
    pub fn commitment(&self) -> Commitment {
        match self {
            Self::SingleKey(key) => Commitment::from_body(&key.single_key_body()),
            Self::Threshold(threshold) => threshold.commitment(),
        }
    }

    /// Returns the keys of the body, in the order of the body.
    pub fn keys(&self) -> &[bonsai::PublicKey] {
        match self {
            Self::SingleKey(key) => core::slice::from_ref(key),
            Self::Threshold(threshold) => threshold.keys(),
        }
    }

    /// Returns whether `key` is a key of the body.
    pub fn contains(&self, key: &bonsai::PublicKey) -> bool {
        self.keys().contains(key)
    }

    /// Returns the size in bytes of the input script that spends the body with exactly the
    /// signatures that it requires.
    pub fn spend_script_size(&self) -> usize {
        match self {
            Self::SingleKey(key) => {
                let signature = [0; bonsai::SIGNATURE_BYTES];
                let body = key.single_key_body();
                Push::shortest(&signature).len(&signature) + Push::shortest(&body).len(&body)
            }
            Self::Threshold(threshold) => threshold.spend_script_size(),
        }
    }
}

/// Returns the PQ input script that reveals `body` and supplies `arguments`, in order, as
/// specified in [ZIP 273]: the shortest push of each argument, then the shortest push of
/// the body.
///
/// The script satisfies every limit that ZIP 273 places on an input script's encoding. It
/// spends a PQ output only if the output commits to `body` and `body` accepts
/// `arguments`.
///
/// # Errors
///
/// - [`InputScriptError::TooManyPushes`] if there are more than [`MAX_INPUT_PUSHES`] − 1
///   arguments.
/// - [`InputScriptError::ArgumentTooLong`] for the first argument longer than
///   [`MAX_ARGUMENT_BYTES`].
/// - [`InputScriptError::BodyTooLong`] if `body` is longer than [`MAX_BODY_BYTES`].
/// - [`InputScriptError::TooLong`] if the script would be longer than
///   [`MAX_INPUT_SCRIPT_BYTES`].
///
/// [ZIP 273]: https://zips.z.cash/zip-0273#input-script
pub fn input_script(arguments: &[&[u8]], body: &script::Code) -> Result<Script, InputScriptError> {
    let body = &body.0[..];
    let items = || arguments.iter().copied().chain(core::iter::once(body));
    let count = arguments.len() + 1;
    if count > MAX_INPUT_PUSHES {
        Err(InputScriptError::TooManyPushes { count })
    } else if let Some((index, argument)) = arguments
        .iter()
        .enumerate()
        .find(|(_, argument)| argument.len() > MAX_ARGUMENT_BYTES)
    {
        Err(InputScriptError::ArgumentTooLong {
            index,
            len: argument.len(),
        })
    } else if body.len() > MAX_BODY_BYTES {
        Err(InputScriptError::BodyTooLong { len: body.len() })
    } else {
        let len = items()
            .map(|item| Push::shortest(item).len(item))
            .sum::<usize>();
        if len > MAX_INPUT_SCRIPT_BYTES {
            Err(InputScriptError::TooLong { len })
        } else {
            let mut script = Vec::with_capacity(len);
            for item in items() {
                Push::shortest(item).write(item, &mut script);
            }
            Ok(Script(script::Code(script)))
        }
    }
}

/// A format-0 PQ output. `V` is the amount type used by the consuming protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output<V> {
    value: V,
    scheme: Scheme,
    commitment: Commitment,
}

impl<V> Output<V> {
    /// Constructs an output paying the committed body under `scheme`.
    pub fn new(value: V, scheme: Scheme, commitment: Commitment) -> Self {
        Self {
            value,
            scheme,
            commitment,
        }
    }

    /// Returns the committed signature scheme.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// Returns the commitment to the spending body.
    pub fn commitment(&self) -> &Commitment {
        &self.commitment
    }
}

impl<V: Copy> Output<V> {
    /// Returns the output value.
    pub fn value(&self) -> V {
        self.value
    }
}

/// An input spending a PQ coin, never a legacy coin.
#[derive(Clone, Debug, PartialEq)]
pub struct Input<A: Authorization>(TxIn<A>);

impl<A: Authorization> Input<A> {
    /// Constructs an input, rejecting [`OutPoint::NULL`].
    pub fn new(prevout: OutPoint, script_sig: A::ScriptSig, sequence: u32) -> Result<Self, Error> {
        if prevout == OutPoint::NULL {
            return Err(Error::NullPrevout);
        }
        Ok(Self(TxIn::from_parts(prevout, script_sig, sequence)))
    }

    /// Returns the PQ output being spent.
    pub fn prevout(&self) -> &OutPoint {
        self.0.prevout()
    }

    /// Returns the input's authorizing script.
    pub fn script_sig(&self) -> &A::ScriptSig {
        self.0.script_sig()
    }

    /// Returns the sequence number.
    pub fn sequence(&self) -> u32 {
        self.0.sequence()
    }

    pub(crate) fn map_script_sig<B: Authorization>(
        self,
        map: impl FnOnce(A::ScriptSig) -> B::ScriptSig,
    ) -> Input<B> {
        Input(self.0.map_script_sig(map))
    }
}

/// Strategies for post-quantum transparent components.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::prelude::*;

    use super::{COMMITMENT_BYTES, Commitment, Input, InputScriptError, Output, Scheme};
    use crate::bundle::{
        Authorized, OutPoint,
        testing::{arb_outpoint, arb_script_sig},
    };

    /// Generates a format-0 PQ output, including unassigned scheme bytes.
    pub fn arb_output<V: core::fmt::Debug>(
        value: impl Strategy<Value = V>,
    ) -> impl Strategy<Value = Output<V>> {
        (value, any::<u8>(), any::<[u8; COMMITMENT_BYTES]>()).prop_map(
            |(value, scheme, commitment)| {
                Output::new(
                    value,
                    Scheme::from_byte(scheme),
                    Commitment::from_bytes(commitment),
                )
            },
        )
    }

    /// Generates an authorized PQ input with a non-null prevout.
    pub fn arb_input() -> impl Strategy<Value = Input<Authorized>> {
        (
            arb_outpoint().prop_filter("PQ prevouts are non-null", |p| *p != OutPoint::NULL),
            arb_script_sig(),
            any::<u32>(),
        )
            .prop_map(|(prevout, script, sequence)| Input::new(prevout, script, sequence).unwrap())
    }

    /// Generates an [`InputScriptError`] of any variant, with arbitrary fields.
    pub fn arb_input_script_error() -> impl Strategy<Value = InputScriptError> {
        prop_oneof![
            any::<usize>().prop_map(|count| InputScriptError::TooManyPushes { count }),
            (any::<usize>(), any::<usize>())
                .prop_map(|(index, len)| InputScriptError::ArgumentTooLong { index, len }),
            any::<usize>().prop_map(|len| InputScriptError::BodyTooLong { len }),
            any::<usize>().prop_map(|len| InputScriptError::TooLong { len }),
        ]
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use proptest::{collection, prelude::*};
    use zcash_script::{
        Opcode, op,
        opcode::{Bad, PossiblyBad},
        pattern::push_num,
        pq::{
            MAX_ARGUMENT_BYTES, MAX_BODY_BYTES, MAX_INPUT_SCRIPT_BYTES, OP_CHECKPQSIG,
            OP_CHECKPQSIGADD, SpendingInput,
        },
        pv,
        script::{self, Evaluable as _},
    };

    use super::{
        COMMITMENT_BYTES, Commitment, Format, Input, InputScriptError, MAX_INPUT_PUSHES, Output,
        Scheme, SpendBody, bonsai, input_script, threshold,
    };
    use crate::{
        address::Script,
        bundle::{Authorization, Authorized, Bundle, EffectsOnly, OutPoint, TxIn, TxOut},
    };

    /// The lengths at which the shortest push changes form, and the limits.
    const BOUNDARY_LENGTHS: [usize; 9] = [0, 1, 2, 0x4b, 0x4c, 0xff, 0x100, 520, 521];

    /// An item of a length where the shortest push changes form, or of any short length,
    /// including every one-byte item.
    fn arb_item() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            collection::vec(any::<u8>(), 0..4),
            proptest::sample::select(BOUNDARY_LENGTHS.to_vec())
                .prop_flat_map(|len| collection::vec(any::<u8>(), len)),
        ]
    }

    /// `zcash_script`'s own minimal push of `item`, which exists only up to 520 bytes.
    fn reference_push(item: &[u8]) -> Option<Vec<u8>> {
        pv::push_value(item)
            .map(|value| script::Component(vec![Opcode::PushValue(value)]).to_bytes())
    }

    /// Returns the script of the threshold template with the threshold `required` and the
    /// keys `keys`, in the order given.
    fn threshold_template(required: u8, keys: &[[u8; bonsai::PUBLIC_KEY_BYTES]]) -> script::Code {
        let key_entries = keys.iter().enumerate().flat_map(|(position, key)| {
            let check = if position == 0 {
                OP_CHECKPQSIG
            } else {
                OP_CHECKPQSIGADD
            };
            [
                PossiblyBad::from(pv::push_value(key).unwrap()),
                PossiblyBad::from(Bad::Unknown(check)),
            ]
        });
        let threshold = [
            PossiblyBad::from(push_num(i64::from(required))),
            PossiblyBad::from(op::NUMEQUAL),
        ];
        script::Code(script::Component(key_entries.chain(threshold).collect::<Vec<_>>()).to_bytes())
    }

    /// A script that `SpendBody::parse` accepts: a single-key body, or a threshold body
    /// with its keys in any order.
    fn arb_spend_body_script() -> impl Strategy<Value = script::Code> {
        prop_oneof![
            bonsai::testing::arb_public_key()
                .prop_map(|key| script::Code(key.single_key_body().to_vec())),
            collection::btree_set(
                any::<[u8; bonsai::PUBLIC_KEY_BYTES]>(),
                threshold::MIN_KEYS..=threshold::MAX_KEYS,
            )
            .prop_map(|keys| keys.into_iter().collect::<Vec<_>>())
            .prop_shuffle()
            .prop_flat_map(|keys| {
                let key_count = u8::try_from(keys.len()).unwrap();
                (1..=key_count, Just(keys))
            })
            .prop_map(|(required, keys)| threshold_template(required, &keys)),
        ]
    }

    proptest! {
        #[test]
        fn a_parsed_spend_body_gives_back_the_script_that_it_parsed(
            exp_body in arb_spend_body_script(),
        ) {
            let body = SpendBody::parse(&exp_body).unwrap().to_body();

            prop_assert_eq!(body.0, exp_body.0);
        }

        #[test]
        fn a_spend_body_commits_to_its_script(script in arb_spend_body_script()) {
            let exp_commitment = Commitment::from_body(&script.0);
            let body = SpendBody::parse(&script).unwrap();

            let commitment = body.commitment();

            prop_assert_eq!(commitment, exp_commitment);
        }
    }

    #[test]
    fn key_index_is_below_the_hardened_range() {
        assert_eq!(
            super::PqKeyIndex::from_u32(0),
            Some(super::PqKeyIndex::ZERO)
        );
        let last = super::KEY_INDEX_COUNT - 1;
        assert_eq!(
            super::PqKeyIndex::from_u32(last).map(super::PqKeyIndex::to_u32),
            Some(last)
        );
        assert_eq!(super::PqKeyIndex::from_u32(super::KEY_INDEX_COUNT), None);
    }

    proptest! {
        #[test]
        fn input_script_matches_zcash_script_pushes(
            arguments in collection::vec(arb_item(), 0..4),
            body in arb_item(),
        ) {
            let arguments = arguments.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let reference = arguments
                .iter()
                .chain([&body.as_slice()])
                .map(|item| reference_push(item))
                .collect::<Option<Vec<_>>>();
            if let Some(reference) = reference {
                prop_assert_eq!(
                    input_script(&arguments, &script::Code(body)).unwrap().0.0,
                    reference.concat()
                );
            }
        }

        #[test]
        fn scanning_an_input_script_recovers_its_body(
            arguments in collection::vec(arb_item(), 0..4),
            body in arb_item(),
        ) {
            let arguments = arguments.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let script = input_script(&arguments, &script::Code(body.clone())).unwrap();
            let spend = SpendingInput::scan(&script.0.0).unwrap();
            prop_assert_eq!(spend.body(), &body[..]);
            prop_assert_eq!(spend.input_bytes(), script.0.0.len());
            // The arguments are exactly the script without the body's push.
            prop_assert_eq!(
                [spend.arguments(), &input_script(&[], &script::Code(body)).unwrap().0.0].concat(),
                script.0.0
            );
        }
    }

    #[test]
    fn input_script_pushes_every_one_byte_item_minimally() {
        for byte in u8::MIN..=u8::MAX {
            assert_eq!(
                input_script(&[], &script::Code(vec![byte])).unwrap().0.0,
                reference_push(&[byte]).unwrap(),
                "{byte:#04x}"
            );
        }
    }

    #[test]
    fn input_script_pushes_items_at_the_limits() {
        let argument = vec![0xa5; MAX_ARGUMENT_BYTES];
        let body = vec![0x5a; MAX_BODY_BYTES];
        let script = input_script(&[&argument], &script::Code(body.clone())).unwrap();
        let spend = SpendingInput::scan(&script.0.0).unwrap();
        assert_eq!(spend.body(), &body[..]);
        assert_eq!(
            script.0.0.len(),
            3 + MAX_ARGUMENT_BYTES + 3 + MAX_BODY_BYTES
        );
    }

    #[test]
    fn single_key_input_script_matches_the_zip_273_worked_example() {
        // The worked example's public key; the signature's bytes do not affect the encoding.
        let public_key = bonsai::PublicKey::from_bytes(
            &hex::decode(
                "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
            )
            .unwrap(),
        )
        .unwrap();
        let body = public_key.single_key_body();
        let script = input_script(
            &[&[0xa5; bonsai::SIGNATURE_BYTES]],
            &script::Code(body.to_vec()),
        )
        .unwrap();
        // ZIP 273 gives the size of this input script.
        assert_eq!(script.0.0.len(), 7_858);
        // `OP_PUSHDATA2` and the signature's length, 7,812, little-endian.
        assert_eq!(script.0.0[..3], [0x4d, 0x84, 0x1e]);
        assert_eq!(
            script.0.0[3 + bonsai::SIGNATURE_BYTES..],
            [&[u8::try_from(body.len()).unwrap()][..], &body].concat()
        );
    }

    #[test]
    fn input_script_enforces_each_limit() {
        let long_argument = vec![0; MAX_ARGUMENT_BYTES + 1];
        assert_eq!(
            input_script(&[&[], &long_argument], &script::Code(vec![])),
            Err(InputScriptError::ArgumentTooLong {
                index: 1,
                len: MAX_ARGUMENT_BYTES + 1
            })
        );
        assert_eq!(
            input_script(&[], &script::Code(vec![0; MAX_BODY_BYTES + 1])),
            Err(InputScriptError::BodyTooLong {
                len: MAX_BODY_BYTES + 1
            })
        );
        let empty: [&[u8]; MAX_INPUT_PUSHES] = [&[]; MAX_INPUT_PUSHES];
        let most_pushes = input_script(&empty[1..], &script::Code(vec![])).unwrap();
        assert!(SpendingInput::scan(&most_pushes.0.0).is_ok());
        assert_eq!(
            input_script(&empty, &script::Code(vec![])),
            Err(InputScriptError::TooManyPushes {
                count: MAX_INPUT_PUSHES + 1
            })
        );
        // Each full argument takes 3 + MAX_ARGUMENT_BYTES bytes, so enough of them
        // overflow the script without exceeding any other limit.
        let argument = vec![0; MAX_ARGUMENT_BYTES];
        let count = MAX_INPUT_SCRIPT_BYTES / (3 + MAX_ARGUMENT_BYTES) + 1;
        let arguments = vec![argument.as_slice(); count];
        assert_eq!(
            input_script(&arguments, &script::Code(vec![])),
            Err(InputScriptError::TooLong {
                len: count * (3 + MAX_ARGUMENT_BYTES) + 1
            })
        );
    }

    #[test]
    fn mapping_authorization_preserves_pq_data() {
        let bundle = Bundle::from_parts(
            vec![],
            vec![],
            vec![Input::new(OutPoint::fake(), Script::default(), u32::MAX).unwrap()],
            vec![Output::new(
                1u64,
                Scheme::BONSAI,
                Commitment::from_bytes([0; COMMITMENT_BYTES]),
            )],
            Authorized,
        );
        assert_eq!(bundle.clone().map_authorization(()), bundle);
    }

    #[test]
    fn mapping_authorization_visits_both_lists_in_order() {
        #[derive(Debug)]
        struct Numbered;
        impl Authorization for Numbered {
            type ScriptSig = usize;
        }

        let legacy_prevout = OutPoint::new([1; 32], 0);
        let pq_prevout = OutPoint::new([2; 32], 1);
        let bundle = Bundle::from_parts(
            vec![TxIn::<EffectsOnly>::from_parts(
                legacy_prevout.clone(),
                (),
                1,
            )],
            vec![TxOut::new(1u64, Script::default())],
            vec![Input::<EffectsOnly>::new(pq_prevout.clone(), (), 2).unwrap()],
            vec![Output::new(
                2u64,
                Scheme::BONSAI,
                Commitment::from_bytes([0; COMMITMENT_BYTES]),
            )],
            EffectsOnly,
        );
        let mut next = 0;
        let mapped = bundle.map_authorization_with(
            |()| {
                next += 1;
                next
            },
            |_| Numbered,
        );
        assert_eq!(next, 2);
        assert_eq!(*mapped.vin()[0].script_sig(), 1);
        assert_eq!(*mapped.pq_inputs()[0].script_sig(), 2);
        assert_eq!(
            mapped.prevouts().collect::<Vec<_>>(),
            vec![&legacy_prevout, &pq_prevout]
        );
        assert_eq!(mapped.output_values().collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!((mapped.input_count(), mapped.output_count()), (2, 2));
        assert_eq!(mapped.pq_output_index(0), Some(1));
    }

    #[test]
    fn all_format_bytes_round_trip() {
        for format in u8::MIN..=u8::MAX {
            assert_eq!(Format::from_byte(format).to_byte(), format);
        }
    }

    #[test]
    fn all_scheme_bytes_round_trip() {
        for scheme in u8::MIN..=u8::MAX {
            assert_eq!(Scheme::from_byte(scheme).to_byte(), scheme);
        }
    }
}
