//! Structs representing the components within Zcash transactions.

use alloc::vec::Vec;
use core::fmt::{self, Debug};
use zcash_script::{script, solver};

use crate::address::{Script, TransparentAddress};

pub mod pq;

pub trait Authorization: Debug {
    type ScriptSig: Debug + Clone + PartialEq;
}

/// Marker type for a bundle without authorizing data.
#[derive(Clone, Copy, Debug)]
pub struct EffectsOnly;

impl Authorization for EffectsOnly {
    type ScriptSig = ();
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Authorized;

impl Authorization for Authorized {
    type ScriptSig = Script;
}

pub trait MapAuth<A: Authorization, B: Authorization> {
    fn map_script_sig(&self, s: A::ScriptSig) -> B::ScriptSig;
    fn map_authorization(&self, s: A) -> B;
}

/// The identity map.
impl MapAuth<Authorized, Authorized> for () {
    fn map_script_sig(
        &self,
        s: <Authorized as Authorization>::ScriptSig,
    ) -> <Authorized as Authorization>::ScriptSig {
        s
    }

    fn map_authorization(&self, s: Authorized) -> Authorized {
        s
    }
}

/// The transparent part of a transaction, including separate legacy and PQ lists.
///
/// `V` is the type of the value of each output; see [`TxOut`].
#[derive(Debug, Clone, PartialEq)]
pub struct Bundle<A: Authorization, V> {
    pub(crate) vin: Vec<TxIn<A>>,
    pub(crate) vout: Vec<TxOut<V>>,
    pub(crate) pq_vin: Vec<pq::Input<A>>,
    pub(crate) pq_vout: Vec<pq::Output<V>>,
    pub(crate) authorization: A,
}

impl<A: Authorization, V> Bundle<A, V> {
    /// Constructs a bundle from separate legacy and PQ lists. Nonempty PQ lists require V7.
    pub fn from_parts(
        vin: Vec<TxIn<A>>,
        vout: Vec<TxOut<V>>,
        pq_vin: Vec<pq::Input<A>>,
        pq_vout: Vec<pq::Output<V>>,
        authorization: A,
    ) -> Self {
        Self {
            vin,
            vout,
            pq_vin,
            pq_vout,
            authorization,
        }
    }

    /// Constructs a bundle containing only legacy inputs and outputs.
    pub fn from_legacy_parts(vin: Vec<TxIn<A>>, vout: Vec<TxOut<V>>, authorization: A) -> Self {
        Self::from_parts(vin, vout, Vec::new(), Vec::new(), authorization)
    }

    /// Returns the legacy transparent inputs in wire order.
    pub fn vin(&self) -> &[TxIn<A>] {
        &self.vin
    }

    /// Returns the legacy transparent outputs in wire order.
    pub fn vout(&self) -> &[TxOut<V>] {
        &self.vout
    }

    /// Returns the bundle authorization.
    pub fn authorization(&self) -> &A {
        &self.authorization
    }

    /// Returns the PQ inputs in wire order.
    pub fn pq_inputs(&self) -> &[pq::Input<A>] {
        &self.pq_vin
    }

    /// Returns the PQ outputs in wire order.
    pub fn pq_outputs(&self) -> &[pq::Output<V>] {
        &self.pq_vout
    }

    /// Returns all spent outpoints, legacy first, followed by PQ, in each list's wire order.
    pub fn prevouts(&self) -> impl Iterator<Item = &OutPoint> {
        self.vin
            .iter()
            .map(TxIn::prevout)
            .chain(self.pq_vin.iter().map(pq::Input::prevout))
    }

    /// Returns the total number of legacy and PQ inputs.
    pub fn input_count(&self) -> usize {
        self.vin.len() + self.pq_vin.len()
    }

    /// Returns the total number of legacy and PQ outputs.
    pub fn output_count(&self) -> usize {
        self.vout.len() + self.pq_vout.len()
    }

    /// Returns whether either input list is nonempty.
    pub fn has_inputs(&self) -> bool {
        self.input_count() != 0
    }

    /// Returns whether all four lists are empty.
    pub fn is_empty(&self) -> bool {
        !self.has_inputs() && self.output_count() == 0
    }

    /// Returns whether the bundle creates or spends PQ coins.
    pub fn has_pq(&self) -> bool {
        !self.pq_vin.is_empty() || !self.pq_vout.is_empty()
    }

    /// Returns a PQ output's index in the shared legacy-first outpoint space.
    ///
    /// Returns `None` if `index` is outside the PQ output list or the result exceeds `u32`.
    pub fn pq_output_index(&self, index: usize) -> Option<u32> {
        (index < self.pq_vout.len())
            .then(|| {
                self.vout
                    .len()
                    .checked_add(index)
                    .and_then(|n| u32::try_from(n).ok())
            })
            .flatten()
    }

    /// Returns each output of this bundle with its outpoint index, in index order.
    ///
    /// Legacy outputs and PQ outputs share one index space, with the legacy outputs first.
    /// An [`OutPoint`] that refers to the output at index `i` has [`OutPoint::n`] equal to
    /// `i`.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: each output with its index. No [`OutPoint`] can refer to an output at
    /// position `2^32` or above, so the iterator ends before such an output.
    ///
    /// Side effects: None.
    pub fn outputs_with_index(&self) -> impl Iterator<Item = (u32, OutputRef<'_, V>)> {
        (0..=u32::MAX).zip(
            self.vout
                .iter()
                .map(OutputRef::Legacy)
                .chain(self.pq_vout.iter().map(OutputRef::Pq)),
        )
    }

    /// Returns the output that an [`OutPoint`] with [`OutPoint::n`] equal to `index`
    /// refers to.
    ///
    /// This function is the inverse of [`Bundle::outputs_with_index`].
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `index`: the outpoint index of the output.
    ///
    /// Outputs: the output, or `None` if `index` is not less than
    /// [`Bundle::output_count`].
    ///
    /// Side effects: None.
    pub fn output(&self, index: u32) -> Option<OutputRef<'_, V>> {
        let index = usize::try_from(index).ok()?;
        match index.checked_sub(self.vout.len()) {
            None => self.vout.get(index).map(OutputRef::Legacy),
            Some(pq_index) => self.pq_vout.get(pq_index).map(OutputRef::Pq),
        }
    }

    /// Maps both sets of input scripts and the bundle authorization, preserving effects.
    pub fn map_authorization<B: Authorization, F: MapAuth<A, B>>(self, f: F) -> Bundle<B, V> {
        self.map_authorization_with(|s| f.map_script_sig(s), |a| f.map_authorization(a))
    }

    /// Maps input scripts in legacy-first order and replaces the bundle authorization,
    /// preserving all effects.
    pub fn map_authorization_with<B: Authorization>(
        self,
        mut map_script_sig: impl FnMut(A::ScriptSig) -> B::ScriptSig,
        map_authorization: impl FnOnce(A) -> B,
    ) -> Bundle<B, V> {
        Bundle {
            vin: self
                .vin
                .into_iter()
                .map(|txin| txin.map_script_sig(&mut map_script_sig))
                .collect(),
            vout: self.vout,
            pq_vin: self
                .pq_vin
                .into_iter()
                .map(|input| input.map_script_sig(&mut map_script_sig))
                .collect(),
            pq_vout: self.pq_vout,
            authorization: map_authorization(self.authorization),
        }
    }
}

impl<A: Authorization, V: Copy> Bundle<A, V> {
    /// Returns all output values, legacy first, followed by PQ, in each list's wire order.
    pub fn output_values(&self) -> impl Iterator<Item = V> + '_ {
        self.vout
            .iter()
            .map(TxOut::value)
            .chain(self.pq_vout.iter().map(pq::Output::value))
    }
}

/// A reference to an output of a transparent bundle: a legacy output or a PQ output.
#[derive(Debug, PartialEq, Eq)]
pub enum OutputRef<'a, V> {
    /// An output in the legacy output list.
    Legacy(&'a TxOut<V>),
    /// An output in the PQ output list.
    Pq(&'a pq::Output<V>),
}

// A derived implementation would require `V: Clone`, which a reference does not need.
impl<V> Clone for OutputRef<'_, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<V> Copy for OutputRef<'_, V> {}

impl<'a, V> OutputRef<'a, V> {
    /// Returns the legacy output, or `None` for a PQ output.
    pub fn legacy(self) -> Option<&'a TxOut<V>> {
        match self {
            OutputRef::Legacy(txout) => Some(txout),
            OutputRef::Pq(_) => None,
        }
    }

    /// Returns the PQ output, or `None` for a legacy output.
    pub fn pq(self) -> Option<&'a pq::Output<V>> {
        match self {
            OutputRef::Legacy(_) => None,
            OutputRef::Pq(output) => Some(output),
        }
    }
}

impl<V: Copy> OutputRef<'_, V> {
    /// Returns the value of the output.
    pub fn value(self) -> V {
        match self {
            OutputRef::Legacy(txout) => txout.value(),
            OutputRef::Pq(output) => output.value(),
        }
    }
}

/// A pointer to a transparent Zcash transaction output.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    /// The txid of the transaction containing the output being pointed to.
    pub(crate) hash: [u8; 32],
    /// The index of the output being pointed to within its transaction.
    pub(crate) n: u32,
}

impl fmt::Debug for OutPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The txid is shown as byte-reversed hex, which is the form that RPC methods and
        // block explorers use.
        let mut txid = self.hash;
        txid.reverse();
        f.debug_struct("OutPoint")
            .field("hash", &hex::encode(txid))
            .field("n", &self.n)
            .finish()
    }
}

impl OutPoint {
    /// Returns the null [`OutPoint`] in the Bitcoin sense:
    /// - the txid is set to all-zeroes, and
    /// - the output index is set to [`u32::MAX`].
    pub const NULL: OutPoint = OutPoint {
        hash: [0u8; 32],
        n: u32::MAX,
    };

    /// Constructs an `OutPoint` for the output at index `n` in the transaction
    /// with txid `hash`.
    ///
    /// `hash` is the txid in its internal byte order, as it appears in the transaction
    /// encoding. That is the reverse of the hex form that RPC methods and block explorers
    /// show.
    pub const fn new(hash: [u8; 32], n: u32) -> Self {
        OutPoint { hash, n }
    }

    /// Constructs a fake `OutPoint` for use in tests.
    #[cfg(any(test, feature = "test-dependencies"))]
    pub const fn fake() -> Self {
        OutPoint {
            hash: [1u8; 32],
            n: 1,
        }
    }

    /// Returns the output index of this `OutPoint`.
    pub fn n(&self) -> u32 {
        self.n
    }

    /// Returns the txid of the transaction containing this `OutPoint`, in internal byte
    /// order. That is the reverse of its displayed hex form.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TxIn<A: Authorization> {
    #[deprecated(since = "0.4.1", note = "use the prevout() accessor instead.")]
    pub prevout: OutPoint,
    #[deprecated(since = "0.4.1", note = "use the script_sig() accessor instead.")]
    pub script_sig: A::ScriptSig,
    #[deprecated(since = "0.4.1", note = "use the sequence() accessor instead.")]
    pub sequence: u32,
}

#[allow(deprecated)]
impl<A: Authorization> TxIn<A> {
    /// Maps the input script, preserving its outpoint and sequence.
    pub fn map_script_sig<B: Authorization>(
        self,
        map: impl FnOnce(A::ScriptSig) -> B::ScriptSig,
    ) -> TxIn<B> {
        TxIn::from_parts(self.prevout, map(self.script_sig), self.sequence)
    }

    /// Constructs a new [`TxIn`] from its constituent parts.
    pub fn from_parts(prevout: OutPoint, script_sig: A::ScriptSig, sequence: u32) -> Self {
        Self {
            prevout,
            script_sig,
            sequence,
        }
    }

    /// Accessor for the previous transparent output that this input spends.
    pub fn prevout(&self) -> &OutPoint {
        &self.prevout
    }

    /// The signature being used to spend the input.
    pub fn script_sig(&self) -> &A::ScriptSig {
        &self.script_sig
    }

    /// The sequence number of the input (no Zcash protocol use as of NU6).
    pub fn sequence(&self) -> u32 {
        self.sequence
    }
}

/// A transparent transaction output.
///
/// `V` is the type of the output's value. This crate stores and returns the value
/// without interpreting it. A Zcash consumer instantiates `V` with a type that represents
/// a non-negative amount of zatoshis, such as `zcash_protocol::value::Zatoshis`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut<V> {
    #[deprecated(since = "0.4.1", note = "use the value() accessor instead.")]
    pub value: V,
    #[deprecated(since = "0.4.1", note = "use the script_pubkey() accessor instead.")]
    pub script_pubkey: Script,
}

#[allow(deprecated)]
impl<V> TxOut<V> {
    // Constructs a new `TxOut` from its constituent parts.
    pub fn new(value: V, script_pubkey: Script) -> Self {
        Self {
            value,
            script_pubkey,
        }
    }

    /// Returns the address to which the TxOut was sent, if this is a valid P2SH or P2PKH output.
    pub fn recipient_address(&self) -> Option<TransparentAddress> {
        self.script_kind()
            .as_ref()
            .and_then(TransparentAddress::from_script_kind)
    }

    pub fn script_pubkey(&self) -> &Script {
        &self.script_pubkey
    }

    /// Returns the kind of script to which the TxOut was sent, if this is a valid output.
    pub fn script_kind(&self) -> Option<solver::ScriptKind> {
        script::PubKey::parse(&self.script_pubkey.0)
            .ok()
            .as_ref()
            .and_then(solver::standard)
    }
}

#[allow(deprecated)]
impl<V: Copy> TxOut<V> {
    /// Returns the value of this output.
    pub fn value(&self) -> V {
        self.value
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest::sample::select;
    use zcash_script::script;

    use crate::address::Script;

    use super::{Authorized, Bundle, OutPoint, TxIn, TxOut, pq};

    pub const VALID_OPCODES: [u8; 8] = [
        0x00, // OP_0,
        0x51, // OP_1,
        0x52, // OP_2,
        0x53, // OP_3,
        0xac, // OP_CHECKSIG,
        0x63, // OP_IF,
        0x65, // OP_VERIF,
        0x6a, // OP_RETURN,
    ];

    prop_compose! {
        pub fn arb_outpoint()(hash in prop::array::uniform32(0u8..), n in 0..100u32) -> OutPoint {
            OutPoint::new(hash, n)
        }
    }

    prop_compose! {
        pub fn arb_script_sig()(v in vec(select(&VALID_OPCODES[..]), 1..256)) -> Script {
            Script(script::Code(v))
        }
    }

    prop_compose! {
        pub fn arb_script_pubkey()(v in vec(select(&VALID_OPCODES[..]), 1..256)) -> Script {
            Script(script::Code(v))
        }
    }

    prop_compose! {
        pub fn arb_txin()(
            prevout in arb_outpoint(),
            script_sig in arb_script_sig(),
            sequence in any::<u32>()
        ) -> TxIn<Authorized> {
            TxIn::from_parts(prevout, script_sig, sequence)
        }
    }

    /// Generates an arbitrary [`TxOut`] whose value is drawn from `arb_value`.
    pub fn arb_txout<V: core::fmt::Debug>(
        arb_value: impl Strategy<Value = V>,
    ) -> impl Strategy<Value = TxOut<V>> {
        (arb_value, arb_script_pubkey())
            .prop_map(|(value, script_pubkey)| TxOut::new(value, script_pubkey))
    }

    /// Generates an arbitrary authorized bundle whose output values are drawn from
    /// `arb_value`, or `None` if the generated bundle would be empty.
    pub fn arb_bundle<V: core::fmt::Debug>(
        arb_value: impl Strategy<Value = V>,
    ) -> impl Strategy<Value = Option<Bundle<Authorized, V>>> {
        (vec(arb_txin(), 0..10), vec(arb_txout(arb_value), 0..10)).prop_map(|(vin, vout)| {
            if vin.is_empty() && vout.is_empty() {
                None
            } else {
                Some(Bundle::from_legacy_parts(vin, vout, Authorized))
            }
        })
    }

    /// Generates a V7 bundle with PQ inputs and outputs, optionally mixed with legacy data.
    pub fn arb_v7_bundle<V: core::fmt::Debug, S: Strategy<Value = V>>(
        arb_value: impl Fn() -> S,
    ) -> impl Strategy<Value = Bundle<Authorized, V>> {
        (
            proptest::option::of((vec(arb_txin(), 1..4), vec(arb_txout(arb_value()), 1..4))),
            vec(pq::testing::arb_input(), 1..4),
            vec(pq::testing::arb_output(arb_value()), 1..4),
        )
            .prop_map(|(legacy, pq_vin, pq_vout)| {
                let (vin, vout) = legacy.unwrap_or_default();
                Bundle::from_parts(vin, vout, pq_vin, pq_vout, Authorized)
            })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use proptest::prelude::*;

    use super::{
        OutPoint, OutputRef,
        testing::{arb_bundle, arb_v7_bundle},
    };
    use crate::{address::TransparentAddress, builder::TransparentBuilder};

    proptest! {
        #[test]
        fn outputs_with_index_numbers_legacy_outputs_before_pq_outputs(
            bundle in arb_v7_bundle(any::<u64>)
        ) {
            let outputs = bundle.outputs_with_index().collect::<Vec<_>>();
            let expected = bundle
                .vout()
                .iter()
                .map(OutputRef::Legacy)
                .chain(bundle.pq_outputs().iter().map(OutputRef::Pq))
                .collect::<Vec<_>>();

            prop_assert_eq!(outputs.len(), bundle.output_count());
            for (position, ((index, output), expected)) in
                outputs.into_iter().zip(expected).enumerate()
            {
                prop_assert_eq!(usize::try_from(index).unwrap(), position);
                prop_assert_eq!(output, expected);
            }
            for position in 0..bundle.pq_outputs().len() {
                let index = bundle.pq_output_index(position).unwrap();
                prop_assert_eq!(
                    bundle.output(index),
                    Some(OutputRef::Pq(&bundle.pq_outputs()[position]))
                );
            }
        }

        #[test]
        fn output_is_the_inverse_of_outputs_with_index(bundle in arb_v7_bundle(any::<u64>)) {
            for (index, output) in bundle.outputs_with_index() {
                prop_assert_eq!(bundle.output(index), Some(output));
            }
            let count = u32::try_from(bundle.output_count()).unwrap();
            prop_assert_eq!(bundle.output(count), None);
            prop_assert_eq!(bundle.output(u32::MAX), None);
        }

        #[test]
        fn a_legacy_bundle_has_only_legacy_outputs(bundle in arb_bundle(any::<u64>())) {
            if let Some(bundle) = bundle {
                for (index, output) in bundle.outputs_with_index() {
                    let position = usize::try_from(index).unwrap();
                    prop_assert_eq!(output.legacy(), Some(&bundle.vout()[position]));
                    prop_assert_eq!(output.pq(), None);
                    prop_assert_eq!(output.value(), bundle.vout()[position].value());
                }
            }
        }
    }

    /// A value type that implements nothing but `Debug`.
    #[derive(Debug)]
    struct OpaqueValue;

    /// An arbitrary public key hash for a recipient address.
    const RECIPIENT_PUBKEY_HASH: [u8; 20] = [7; 20];

    #[test]
    fn building_a_bundle_does_not_copy_the_value() {
        let recipient = TransparentAddress::PublicKeyHash(RECIPIENT_PUBKEY_HASH);
        let mut builder = TransparentBuilder::<OpaqueValue>::empty();
        builder.add_output(&recipient, OpaqueValue).unwrap();

        let bundle = builder.build().unwrap();
        assert_eq!(bundle.vout.len(), 1);
        assert_eq!(bundle.vout[0].recipient_address(), Some(recipient));
    }

    /// The first byte of the txid in the test below. It is the last byte of the txid as
    /// displayed.
    const FIRST_TXID_BYTE: u8 = 0x01;

    /// The last byte of the txid in the test below. It is the first byte of the txid as
    /// displayed.
    const LAST_TXID_BYTE: u8 = 0xff;

    /// The output index in the test below.
    const OUTPUT_INDEX: u32 = 7;

    /// The number of zero bytes between the first and last bytes of the 32-byte txid.
    const MIDDLE_TXID_BYTES: usize = 30;

    #[test]
    fn outpoint_debug_shows_the_txid_as_byte_reversed_hex() {
        let mut hash = [0u8; 32];
        hash[0] = FIRST_TXID_BYTE;
        hash[hash.len() - 1] = LAST_TXID_BYTE;
        let outpoint = OutPoint::new(hash, OUTPUT_INDEX);

        assert_eq!(
            format!("{outpoint:?}"),
            format!(
                "OutPoint {{ hash: \"ff{}01\", n: {OUTPUT_INDEX} }}",
                "00".repeat(MIDDLE_TXID_BYTES)
            )
        );
    }
}
