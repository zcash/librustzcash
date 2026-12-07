use alloc::vec::Vec;
use core::fmt;
use getset::Getters;

use crate::{
    address::Script,
    bundle::{Authorization, Bundle, OutPoint, TxOut, pq},
};

pub const SIGHASH_ALL: u8 = 0x01;
pub const SIGHASH_NONE: u8 = 0x02;
pub const SIGHASH_SINGLE: u8 = 0x03;
pub const SIGHASH_MASK: u8 = 0x1f;
pub const SIGHASH_ANYONECANPAY: u8 = 0x80;

/// A [ZIP 244] sighash type.
///
/// [ZIP 244]: https://zips.z.cash/zip-0244#s-2a-hash-type
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SighashType(u8);

impl SighashType {
    pub const ALL: Self = Self(SIGHASH_ALL);
    pub const NONE: Self = Self(SIGHASH_NONE);
    pub const SINGLE: Self = Self(SIGHASH_SINGLE);
    pub const ALL_ANYONECANPAY: Self = Self(SIGHASH_ALL | SIGHASH_ANYONECANPAY);
    pub const NONE_ANYONECANPAY: Self = Self(SIGHASH_NONE | SIGHASH_ANYONECANPAY);
    pub const SINGLE_ANYONECANPAY: Self = Self(SIGHASH_SINGLE | SIGHASH_ANYONECANPAY);

    /// Parses the given `hash_type` using the [ZIP 244] rules.
    ///
    /// [ZIP 244]: https://zips.z.cash/zip-0244#s-2a-hash-type
    pub fn parse(hash_type: u8) -> Option<Self> {
        match hash_type & !SIGHASH_ANYONECANPAY {
            SIGHASH_ALL | SIGHASH_NONE | SIGHASH_SINGLE => Some(Self(hash_type)),
            _ => None,
        }
    }

    /// Constructs a `SighashType` from a raw pre-V5 `hash_type` byte
    /// without applying ZIP 244 strictness.
    pub fn from_raw(hash_type: u8) -> Self {
        Self(hash_type)
    }

    /// Encodes this `SighashType` using the [ZIP 244] rules.
    ///
    /// [ZIP 244]: https://zips.z.cash/zip-0244#s-2a-hash-type
    pub fn encode(&self) -> u8 {
        // Correct by construction.
        self.0
    }
}

/// A set of [ZIP 244] sighash types.
///
/// A signature that does not use [`SighashType::ALL`] does not commit to some part of the
/// transaction that it authorizes: a `SIGHASH_NONE` signature commits to none of the
/// outputs, and a `SIGHASH_ANYONECANPAY` signature commits to no other input. Such a
/// signature can be lifted out of the transaction it was created for and reused in a
/// different one, so an entity that signs or finalizes on a user’s behalf should only
/// produce or accept one when the surrounding protocol calls for it.
///
/// This type is how that decision is made explicit: the default is
/// [`SighashPolicy::ALL_ONLY`], and a wider policy has to be opted into.
///
/// [ZIP 244]: https://zips.z.cash/zip-0244#s-2a-hash-type
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SighashPolicy(u8);

impl Default for SighashPolicy {
    fn default() -> Self {
        Self::ALL_ONLY
    }
}

impl SighashPolicy {
    /// The empty policy, permitting no sighash type at all.
    ///
    /// Every input is refused under this policy, [`SighashType::ALL`] included, so it is
    /// useful only as the base that [`SighashPolicy::permitting`] builds on.
    pub const EMPTY: Self = Self(0);

    /// Permits only [`SighashType::ALL`].
    ///
    /// This is the default policy, and the only one under which a signature is guaranteed
    /// to commit to every input and output of the transaction it authorizes.
    pub const ALL_ONLY: Self = Self::EMPTY.permitting(SighashType::ALL);

    /// Permits every [ZIP 244] sighash type.
    ///
    /// Only use this if the surrounding protocol needs signatures that do not commit to
    /// the whole transaction, and it is the protocol rather than the counterparty that
    /// decides which sighash type each input uses.
    ///
    /// [ZIP 244]: https://zips.z.cash/zip-0244#s-2a-hash-type
    pub const ANY: Self = Self::ALL_ONLY
        .permitting(SighashType::NONE)
        .permitting(SighashType::SINGLE)
        .permitting(SighashType::ALL_ANYONECANPAY)
        .permitting(SighashType::NONE_ANYONECANPAY)
        .permitting(SighashType::SINGLE_ANYONECANPAY);

    /// Returns the bit representing `hash_type` within the policy.
    const fn bit(hash_type: SighashType) -> u8 {
        // `SighashType` is correct by construction, so the masked value is always one of
        // `SIGHASH_ALL`, `SIGHASH_NONE`, or `SIGHASH_SINGLE`, i.e. 1, 2, or 3;
        // `SIGHASH_ANYONECANPAY` shifts it into the upper half of the mask.
        1 << ((hash_type.0 & !SIGHASH_ANYONECANPAY) - 1 + (hash_type.0 >> 7) * 3)
    }

    /// Returns a policy permitting everything this policy permits, and `hash_type`.
    pub const fn permitting(self, hash_type: SighashType) -> Self {
        Self(self.0 | Self::bit(hash_type))
    }

    /// Returns whether this policy permits `hash_type`.
    pub const fn permits(&self, hash_type: SighashType) -> bool {
        (self.0 & Self::bit(hash_type)) != 0
    }
}

/// Additional context that is needed to compute signature hashes
/// for transactions that include transparent inputs or outputs.
pub trait TransparentAuthorizingContext<V> {
    /// Legacy previous output identifiers, when available, in legacy input order.
    fn input_outpoints(&self) -> Option<Vec<OutPoint>> {
        None
    }
    /// Returns the list of legacy transparent input amounts, provided
    /// so that wallets can commit to the transparent input breakdown
    /// without requiring the full data of the previous transactions
    /// providing these inputs.
    fn input_amounts(&self) -> Vec<V>;
    /// Returns the list of legacy transparent input scriptPubKeys, provided
    /// so that wallets can commit to the transparent input breakdown
    /// without requiring the full data of the previous transactions
    /// providing these inputs.
    fn input_scriptpubkeys(&self) -> Vec<Script>;

    /// Returns each spent PQ coin and its outpoint, in PQ input order.
    ///
    /// Every PQ coin is required even when signing a legacy input or a shielded bundle.
    fn pq_inputs(&self) -> Vec<(OutPoint, pq::Output<V>)> {
        Vec::new()
    }
}

/// Outpoint-bound previous outputs in the independent legacy and PQ input orders.
#[derive(Clone, Debug)]
pub struct TransparentSigningContext<V> {
    inputs: Vec<(OutPoint, TxOut<V>)>,
    pq_inputs: Vec<(OutPoint, pq::Output<V>)>,
}

impl<V> TransparentSigningContext<V> {
    /// Supplies all previous outputs with their outpoints, in each input list's wire order.
    pub fn new(
        inputs: Vec<(OutPoint, TxOut<V>)>,
        pq_inputs: Vec<(OutPoint, pq::Output<V>)>,
    ) -> Self {
        Self { inputs, pq_inputs }
    }
}

impl<V: Copy> TransparentAuthorizingContext<V> for TransparentSigningContext<V> {
    fn input_outpoints(&self) -> Option<Vec<OutPoint>> {
        Some(
            self.inputs
                .iter()
                .map(|(outpoint, _)| outpoint.clone())
                .collect(),
        )
    }
    fn input_amounts(&self) -> Vec<V> {
        self.inputs
            .iter()
            .map(|(_, output)| output.value())
            .collect()
    }
    fn input_scriptpubkeys(&self) -> Vec<Script> {
        self.inputs
            .iter()
            .map(|(_, output)| output.script_pubkey().clone())
            .collect()
    }

    fn pq_inputs(&self) -> Vec<(OutPoint, pq::Output<V>)> {
        self.pq_inputs.clone()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidInputIndex {
    pub index: usize,
    pub input_count: usize,
}

impl fmt::Display for InvalidInputIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "transparent input index {} is out of range for bundle with {} inputs",
            self.index, self.input_count
        )
    }
}

impl core::error::Error for InvalidInputIndex {}

/// A transparent input that is signable because we know its value and `script_pubkey`.
#[derive(Debug, Getters)]
#[getset(get = "pub")]
pub struct SignableInput<'a, V> {
    pub(crate) hash_type: SighashType,
    pub(crate) index: usize,
    /// The outpoint spent by this input.
    pub(crate) prevout: OutPoint,
    /// The sequence number of this input.
    pub(crate) sequence: u32,
    pub(crate) script_code: &'a Script,
    pub(crate) script_pubkey: &'a Script,
    pub(crate) value: V,
}

impl<'a, V> SignableInput<'a, V> {
    /// Constructs a signable input, recording the outpoint and sequence at `index`.
    ///
    /// Returns an error if `index` is out of range for `bundle`.
    pub fn from_parts<A: Authorization>(
        bundle: &Bundle<A, V>,
        hash_type: SighashType,
        index: usize,
        script_code: &'a Script,
        script_pubkey: &'a Script,
        value: V,
    ) -> Result<Self, InvalidInputIndex> {
        Self::from_inputs(
            bundle.vin(),
            hash_type,
            index,
            script_code,
            script_pubkey,
            value,
        )
    }

    /// Constructs a signable input from the legacy input list.
    ///
    /// Returns an error if `index` is out of range for `inputs`.
    pub fn from_inputs<A: Authorization>(
        inputs: &[crate::bundle::TxIn<A>],
        hash_type: SighashType,
        index: usize,
        script_code: &'a Script,
        script_pubkey: &'a Script,
        value: V,
    ) -> Result<Self, InvalidInputIndex> {
        let txin = inputs.get(index).ok_or(InvalidInputIndex {
            index,
            input_count: inputs.len(),
        })?;

        Ok(Self {
            hash_type,
            index,
            prevout: txin.prevout().clone(),
            sequence: txin.sequence(),
            script_code,
            script_pubkey,
            value,
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{
        InvalidInputIndex, SighashPolicy, SighashType, SignableInput,
        TransparentAuthorizingContext, TransparentSigningContext,
    };
    use crate::{
        address::Script,
        bundle::{Bundle, EffectsOnly, OutPoint, TxIn, TxOut, pq},
    };

    /// The value of the input in the test below. The test does not depend on it.
    const INPUT_VALUE: u64 = 0;

    #[test]
    fn signing_context_preserves_previous_output_order() {
        let outpoints = vec![OutPoint::new([1; 32], 0), OutPoint::new([2; 32], 1)];
        let values = vec![1u64, 2];
        let scripts = vec![
            Script::default(),
            Script(zcash_script::script::Code(vec![0x51])),
        ];
        let inputs = outpoints
            .iter()
            .zip(&values)
            .zip(&scripts)
            .map(|((outpoint, value), script)| {
                (outpoint.clone(), TxOut::new(*value, script.clone()))
            })
            .collect();
        let context = TransparentSigningContext::new(inputs, vec![]);
        assert_eq!(context.input_outpoints(), Some(outpoints));
        assert_eq!(context.input_amounts(), values);
        assert_eq!(context.input_scriptpubkeys(), scripts);
        let absent = TransparentSigningContext::<u64>::new(vec![], vec![]);
        assert_eq!(absent.input_outpoints(), Some(vec![]));
        assert!(absent.input_amounts().is_empty());
        assert!(absent.input_scriptpubkeys().is_empty());
        assert!(absent.pq_inputs().is_empty());
    }

    #[test]
    fn signing_context_preserves_independent_pq_order() {
        let coins = vec![
            (
                OutPoint::new([3; 32], 2),
                pq::Output::new(
                    3u64,
                    pq::Scheme::BONSAI,
                    pq::Commitment::from_bytes([3; pq::COMMITMENT_BYTES]),
                ),
            ),
            (
                OutPoint::new([4; 32], 3),
                pq::Output::new(
                    4u64,
                    pq::Scheme::from_byte(0xff),
                    pq::Commitment::from_bytes([4; pq::COMMITMENT_BYTES]),
                ),
            ),
        ];
        for inputs in [
            vec![],
            vec![(OutPoint::fake(), TxOut::new(1u64, Script::default()))],
        ] {
            let context = TransparentSigningContext::new(inputs.clone(), coins.clone());
            assert_eq!(context.pq_inputs(), coins);
            assert_eq!(
                context.input_outpoints(),
                Some(
                    inputs
                        .iter()
                        .map(|(outpoint, _)| outpoint.clone())
                        .collect()
                )
            );
            assert_eq!(
                context.input_amounts(),
                inputs
                    .iter()
                    .map(|(_, output)| output.value())
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn signable_input_rejects_out_of_range_index() {
        let bundle: Bundle<EffectsOnly, u64> = Bundle::from_legacy_parts(
            vec![TxIn::from_parts(OutPoint::fake(), (), u32::MAX)],
            vec![],
            EffectsOnly,
        );
        let script = Script::default();

        let err =
            SignableInput::from_parts(&bundle, SighashType::ALL, 1, &script, &script, INPUT_VALUE)
                .unwrap_err();

        assert_eq!(
            err,
            InvalidInputIndex {
                index: 1,
                input_count: 1,
            }
        );
    }

    /// Every sighash type that [`SighashType::parse`] accepts.
    const EVERY_TYPE: [SighashType; 6] = [
        SighashType::ALL,
        SighashType::NONE,
        SighashType::SINGLE,
        SighashType::ALL_ANYONECANPAY,
        SighashType::NONE_ANYONECANPAY,
        SighashType::SINGLE_ANYONECANPAY,
    ];

    #[test]
    fn every_type_has_a_distinct_bit() {
        let mut seen = 0;
        for hash_type in EVERY_TYPE {
            let bit = SighashPolicy::bit(hash_type);
            assert_eq!(seen & bit, 0, "{hash_type:?} collides with an earlier type");
            seen |= bit;
        }
        assert_eq!(seen, SighashPolicy::ANY.0);
    }

    #[test]
    fn empty_permits_nothing() {
        for hash_type in EVERY_TYPE {
            assert!(!SighashPolicy::EMPTY.permits(hash_type));
        }
    }

    #[test]
    fn all_only_permits_only_all() {
        for hash_type in EVERY_TYPE {
            assert_eq!(
                SighashPolicy::ALL_ONLY.permits(hash_type),
                hash_type == SighashType::ALL,
            );
        }
    }

    #[test]
    fn any_permits_everything() {
        for hash_type in EVERY_TYPE {
            assert!(SighashPolicy::ANY.permits(hash_type));
        }
    }

    #[test]
    fn permitting_adds_exactly_one_type() {
        let policy = SighashPolicy::ALL_ONLY.permitting(SighashType::NONE_ANYONECANPAY);
        for hash_type in EVERY_TYPE {
            assert_eq!(
                policy.permits(hash_type),
                hash_type == SighashType::ALL || hash_type == SighashType::NONE_ANYONECANPAY,
            );
        }
    }

    #[test]
    fn default_is_all_only() {
        assert_eq!(SighashPolicy::default(), SighashPolicy::ALL_ONLY);
    }
}
