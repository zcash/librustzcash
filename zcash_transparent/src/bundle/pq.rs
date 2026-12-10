//! Post-quantum transparent transaction components.

use core::fmt;

use super::{Authorization, OutPoint, TxIn};

pub mod bonsai;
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

    use super::{COMMITMENT_BYTES, Commitment, Input, Output, Scheme};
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
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::{COMMITMENT_BYTES, Commitment, Format, Input, Output, Scheme};
    use crate::{
        address::Script,
        bundle::{Authorization, Authorized, Bundle, EffectsOnly, OutPoint, TxIn, TxOut},
    };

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
