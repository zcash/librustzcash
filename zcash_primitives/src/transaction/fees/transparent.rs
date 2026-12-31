//! Types related to computation of fees and change related to the transparent components
//! of a transaction.

use core::convert::Infallible;

use transparent::bundle::{Authorized, OutPoint, TxOut, pq};
use zcash_protocol::{
    TransparentPool,
    value::{BalanceError, MAX_MONEY, Zatoshis},
};

use crate::transaction::{
    TxVersion,
    components::transparent::script_serialized_size,
    fees::zip317::{
        MAX_TRANSPARENT_INPUT_SIZE, P2PKH_STANDARD_INPUT_SIZE, P2PKH_STANDARD_OUTPUT_SIZE,
        V7_P2PKH_STANDARD_INPUT_SIZE,
    },
    zip248::V7_SIGHASH_V0_INFO_WIRE,
};

#[cfg(feature = "transparent-inputs")]
use {
    core::iter,
    transparent::builder::{PqInputInfo, SpendInfo, TransparentInputInfo},
    zcash_encoding::CompactSize,
    zcash_script::{pattern::push_script, pv, script, script::Evaluable as _, solver},
};

/// The size in bytes that the dust formula assumes for an input that spends the output.
const DUST_SPENDING_INPUT_BYTES: u64 = 148;

/// The rate of the dust formula, in zatoshis per [`DUST_RATE_UNIT_BYTES`]. This rate is one
/// third of the rate of the dust threshold.
const ONE_THIRD_DUST_THRESHOLD_RATE: u64 = 100;

/// The number of bytes for which [`ONE_THIRD_DUST_THRESHOLD_RATE`] is given.
const DUST_RATE_UNIT_BYTES: u64 = 1000;

/// The factor from the amount at [`ONE_THIRD_DUST_THRESHOLD_RATE`] to the dust threshold.
/// [`relay_dust_threshold`] multiplies by this factor after the division has rounded down.
const DUST_THRESHOLD_RATE_FACTOR: u64 = 3;

/// Returns the smallest value that a transparent output of the given size can have without
/// being dust.
///
/// Preconditions: None.
///
/// Inputs:
/// - `output_size`: the serialized size of the output, in bytes, as
///   [`OutputView::serialized_size`] gives it.
///
/// Outputs: the threshold of the recommended relay policy, which is
/// [`3 * floor(100 * (output_size + 148) / 1000)`][formula] zatoshis. A node that follows that
/// policy does not relay a transaction with an output worth less than the threshold
/// ([ZIP 273]). The threshold is not a consensus rule. This function sees only the size, and
/// makes no exception for any script. zcashd does make one: it gives a threshold of zero to
/// an output with an unspendable script, such as a script that starts with `OP_RETURN`.
/// Returns [`BalanceError::Overflow`] if a step of the computation exceeds the range of `u64`,
/// or if the threshold is greater than [`MAX_MONEY`].
///
/// Side effects: None.
///
/// [formula]: https://github.com/zcash/zcash/blob/v6.10.0/src/primitives/transaction.cpp#L67-L80
/// [ZIP 273]: https://zips.z.cash/zip-0273#relaypolicy
pub const fn relay_dust_threshold(output_size: usize) -> Result<Zatoshis, BalanceError> {
    // Lossless: `usize` is at most 64 bits wide.
    let Some(bytes) = (output_size as u64).checked_add(DUST_SPENDING_INPUT_BYTES) else {
        return Err(BalanceError::Overflow);
    };
    let Some(scaled) = bytes.checked_mul(ONE_THIRD_DUST_THRESHOLD_RATE) else {
        return Err(BalanceError::Overflow);
    };
    let one_third = scaled / DUST_RATE_UNIT_BYTES;
    let Some(threshold) = one_third.checked_mul(DUST_THRESHOLD_RATE_FACTOR) else {
        return Err(BalanceError::Overflow);
    };
    if threshold <= MAX_MONEY {
        Ok(Zatoshis::const_from_u64(threshold))
    } else {
        Err(BalanceError::Overflow)
    }
}

/// The smallest value of a PQ output that is not dust under the relay policy of [ZIP 273].
///
/// This is not a consensus rule.
///
/// [ZIP 273]: https://zips.z.cash/zip-0273#relaypolicy
pub const PQ_OUTPUT_DUST_THRESHOLD: Zatoshis = match relay_dust_threshold(pq::OUTPUT_BYTES) {
    Ok(threshold) => threshold,
    // Evaluated at compile time: this arm can only stop the build.
    Err(BalanceError::Overflow | BalanceError::Underflow) => {
        panic!("the size of a PQ output has a dust threshold")
    }
};

/// The size of a transparent input, or the outpoint corresponding to the input
/// if the size of the script required to spend that input is unknown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputSize {
    /// The serialized size of a legacy transparent input, in bytes.
    Legacy(usize),
    /// The serialized size of a post-quantum transparent input, in bytes.
    Pq(usize),
    /// The size of the script required to spend this input (and therefore the txin size)
    /// is unknown.
    Unknown(OutPoint),
}

impl InputSize {
    /// The [ZIP 317] standard size of a P2PKH input in a transaction of version 6 or earlier.
    ///
    /// [`standard_p2pkh_input_size`] gives the standard size for any version.
    ///
    /// [ZIP 317]: https://zips.z.cash/zip-0317
    pub const STANDARD_P2PKH: InputSize = InputSize::Legacy(P2PKH_STANDARD_INPUT_SIZE);
}

/// Returns the size of the sighash information that each signature carries in a transaction
/// of the given version: the authorization of a legacy transparent input, or a Sapling,
/// Orchard or Ironwood signature.
///
/// Preconditions: None.
///
/// Inputs:
/// - `version`: the version of the transaction that contains the signature.
///
/// Outputs: the size in bytes. A v7 signature carries the variant-0 sighash information of
/// [ZIP 248]; a signature in an earlier version carries none.
///
/// Side effects: None.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248
pub fn sighash_info_size(version: TxVersion) -> usize {
    match version {
        TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 | TxVersion::V5 | TxVersion::V6 => 0,
        TxVersion::V7 => SIGHASH_INFO_SIZE,
    }
}

/// Returns the [ZIP 317] standard size of a P2PKH input in a transaction of the given version.
///
/// Preconditions: None.
///
/// Inputs:
/// - `version`: the version of the transaction that contains the input.
///
/// Outputs: the size in bytes: [`P2PKH_STANDARD_INPUT_SIZE`] for version 6 or earlier, and
/// [`V7_P2PKH_STANDARD_INPUT_SIZE`] for v7. Each size is at least the size of any P2PKH input
/// with a compressed public key in that version.
///
/// Side effects: None.
///
/// [ZIP 317]: https://zips.z.cash/zip-0317
pub fn standard_p2pkh_input_size(version: TxVersion) -> usize {
    match version {
        TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 | TxVersion::V5 | TxVersion::V6 => {
            P2PKH_STANDARD_INPUT_SIZE
        }
        TxVersion::V7 => V7_P2PKH_STANDARD_INPUT_SIZE,
    }
}

/// Returns the consensus upper bound on the size of a legacy transparent input in a
/// transaction of the given version.
///
/// Preconditions: None.
///
/// Inputs:
/// - `version`: the version of the transaction that contains the input.
///
/// Outputs: the size in bytes: [`MAX_TRANSPARENT_INPUT_SIZE`] plus the
/// [`sighash_info_size`] of `version`.
///
/// Side effects: None.
pub fn max_legacy_input_size(version: TxVersion) -> usize {
    MAX_TRANSPARENT_INPUT_SIZE + sighash_info_size(version)
}

/// Returns the size in bytes that fee and size estimates charge for a transparent output of
/// the given pool.
///
/// A legacy output is charged [`P2PKH_STANDARD_OUTPUT_SIZE`], which is at least the size of
/// any P2PKH or P2SH output. A post-quantum output is charged [`pq::OUTPUT_BYTES`], the size
/// of every post-quantum output.
pub fn standard_output_size(pool: TransparentPool) -> usize {
    match pool {
        TransparentPool::Legacy => P2PKH_STANDARD_OUTPUT_SIZE,
        TransparentPool::Zip273 => pq::OUTPUT_BYTES,
    }
}

impl From<&pq::Input<Authorized>> for InputSize {
    /// Counts the outpoint, sequence, variant-0 sighash info, and length-prefixed script.
    fn from(input: &pq::Input<Authorized>) -> Self {
        Self::Pq(FIXED_PQ_INPUT_BYTES + script_serialized_size(input.script_sig()))
    }
}

/// Maximum size of a DER-encoded ECDSA signature (72 bytes) plus one SIGHASH type byte.
#[cfg(feature = "transparent-inputs")]
const MAX_SIG_SIZE: usize = 72 + 1;

/// Size of a serialized outpoint: transaction hash (32 bytes) + output index (4 bytes).
const PREVOUT_SIZE: usize = 32 + 4;

/// Size of a serialized sequence number (u32).
const SEQUENCE_SIZE: usize = 4;

/// Size of the serialized V7 variant-0 sighash information.
const SIGHASH_INFO_SIZE: usize = V7_SIGHASH_V0_INFO_WIRE.len();

/// The outpoint, sequence, and variant-0 sighash info of a PQ input.
const FIXED_PQ_INPUT_BYTES: usize = PREVOUT_SIZE + SEQUENCE_SIZE + SIGHASH_INFO_SIZE;

/// Returns an upper bound, in bytes, on the serialized size of a P2SH input that spends
/// via `redeem_script`, assuming signatures of the maximum length.
///
/// Returns `None` if the redeem script is not a recognized P2SH script kind (currently
/// only P2MS-in-P2SH is supported).
#[cfg(feature = "transparent-inputs")]
pub fn p2sh_input_serialized_len(redeem_script: &script::FromChain) -> Option<usize> {
    let fake_sig = pv::push_value(&[0; MAX_SIG_SIZE]).expect("short enough");

    let script_len = redeem_script
        .refine()
        .ok()
        .as_ref()
        .and_then(solver::standard)
        .and_then(|spend_info| match spend_info {
            solver::ScriptKind::MultiSig { required, .. } => Some(
                script::Component(
                    iter::empty()
                        .chain(Some(pv::_0))
                        .chain(iter::repeat_n(fake_sig, usize::from(required)))
                        .chain(push_script(redeem_script))
                        .collect(),
                )
                .byte_len(),
            ),
            _ => None,
        })?;

    let script_sig_len = CompactSize::serialized_size(script_len) + script_len;
    Some(PREVOUT_SIZE + script_sig_len + SEQUENCE_SIZE)
}

/// This trait provides a minimized view of a transparent input suitable for use in
/// fee and change computation.
pub trait InputView: core::fmt::Debug {
    /// The outpoint to which the input refers.
    fn outpoint(&self) -> &OutPoint;

    /// The value of the previous output being spent.
    fn value(&self) -> Zatoshis;

    /// Returns an upper bound on the serialized size of this input, as used in [ZIP 317].
    ///
    /// Preconditions: None.
    ///
    /// Inputs:
    /// - `version`: the version of the transaction that spends this input. A post-quantum
    ///   input occurs only in a v7 transaction, so its size does not depend on `version`.
    ///
    /// Outputs: [`InputSize::Legacy`] or [`InputSize::Pq`] with the bound in bytes, or
    /// [`InputSize::Unknown`] with the outpoint if the implementation cannot bound the size.
    ///
    /// Side effects: None.
    ///
    /// [ZIP 317]: https://zips.z.cash/zip-0317#rationale-for-the-chosen-parameters
    fn serialized_size(&self, version: TxVersion) -> InputSize;
}

#[cfg(feature = "transparent-inputs")]
impl InputView for TransparentInputInfo<Zatoshis> {
    fn outpoint(&self) -> &OutPoint {
        self.outpoint()
    }

    fn value(&self) -> Zatoshis {
        self.coin().value()
    }

    fn serialized_size(&self, version: TxVersion) -> InputSize {
        // For P2PKH inputs, return the ZIP 317 standard size rather than the exact
        // serialized size, which can be smaller. The proposal layer accounts for fees using
        // the standard size; the builder must agree, otherwise a shielding transaction with
        // enough P2PKH inputs to cross an input-action boundary fails with `ChangeRequired`.
        match self.spend_info() {
            SpendInfo::P2pkh { .. } => InputSize::Legacy(standard_p2pkh_input_size(version)),
            SpendInfo::P2sh { redeem_script } => p2sh_input_serialized_len(redeem_script)
                .map_or(InputSize::Unknown(self.outpoint().clone()), |size| {
                    InputSize::Legacy(size + sighash_info_size(version))
                }),
        }
    }
}

#[cfg(feature = "transparent-inputs")]
impl InputView for PqInputInfo<Zatoshis> {
    fn outpoint(&self) -> &OutPoint {
        self.outpoint()
    }

    fn value(&self) -> Zatoshis {
        self.coin().value()
    }

    fn serialized_size(&self, _version: TxVersion) -> InputSize {
        // A threshold body is spent with exactly its threshold of signatures.
        let script_len = (self.coin().scheme() == pq::Scheme::BONSAI)
            .then(|| pq::SpendBody::parse(self.body()).ok())
            .flatten()
            .map(|body| body.spend_script_size());
        match script_len {
            Some(script_len) => InputSize::Pq(
                FIXED_PQ_INPUT_BYTES + CompactSize::serialized_size(script_len) + script_len,
            ),
            None => InputSize::Unknown(self.outpoint().clone()),
        }
    }
}

impl InputView for Infallible {
    fn outpoint(&self) -> &OutPoint {
        unreachable!()
    }
    fn value(&self) -> Zatoshis {
        unreachable!()
    }
    fn serialized_size(&self, _version: TxVersion) -> InputSize {
        unreachable!()
    }
}

/// This trait provides a minimized view of a transparent output suitable for use in
/// fee and change computation.
pub trait OutputView: core::fmt::Debug {
    /// Returns the value of the output being created.
    fn value(&self) -> Zatoshis;

    /// Returns the serialized size of the txout.
    fn serialized_size(&self) -> usize;
}

impl OutputView for TxOut<Zatoshis> {
    fn value(&self) -> Zatoshis {
        self.value()
    }

    fn serialized_size(&self) -> usize {
        size_of::<u64>() + script_serialized_size(self.script_pubkey())
    }
}

impl OutputView for pq::Output<Zatoshis> {
    fn value(&self) -> Zatoshis {
        self.value()
    }

    fn serialized_size(&self) -> usize {
        pq::OUTPUT_BYTES
    }
}

/// Reference values for testing ZIP 317 fees for a single-key Bonsai input.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    /// The size in bytes of the single-key input in the ZIP 273 worked example.
    pub const SINGLE_KEY_INPUT_BYTES: usize = 7_903;
    /// The logical actions of that input before NU8, with 150 bytes per action.
    pub const PRE_NU8_SINGLE_KEY_INPUT_ACTIONS: u64 = 53;
    /// The logical actions of that input from NU8, with 800 bytes per action.
    pub const NU8_SINGLE_KEY_INPUT_ACTIONS: u64 = 10;
}

#[cfg(all(test, feature = "transparent-inputs"))]
pub(crate) mod pq_tests {
    use alloc::{vec, vec::Vec};
    use core::iter;

    use secp256k1::{PublicKey, SecretKey};
    use transparent::{
        address::{Script, TransparentAddress},
        builder::{PqInputInfo, SpendInfo, TransparentInputInfo},
        bundle::{Authorized, OutPoint, TxOut, pq},
        util::hash160,
    };
    use zcash_protocol::{
        consensus::{BlockHeight, MAIN_NETWORK, NetworkUpgrade, Parameters as _, TEST_NETWORK},
        value::Zatoshis,
    };
    use zcash_script::{
        opcode::push_value::{LargeValue, SmallValue},
        pq::OP_CHECKPQSIG,
        script,
    };
    use zpq_blake2_160::{KeyMode, SIGNATURE_BYTES, SigningKey, params::N};

    use super::{
        InputSize, InputView, OutputView,
        testing::{
            NU8_SINGLE_KEY_INPUT_ACTIONS, PRE_NU8_SINGLE_KEY_INPUT_ACTIONS, SINGLE_KEY_INPUT_BYTES,
        },
    };
    use crate::transaction::{
        TxVersion,
        fees::{FeeRule as _, zip317},
    };

    /// The rows of the "Size and fees" table of the draft Revision 1 of ZIP 48: the
    /// threshold, the number of keys, and the size of the input in bytes.
    const ZIP_48_INPUT_SIZE_TABLE: [(u8, u8, usize); 4] = [
        (2, 2, 15_763),
        (2, 3, 15_806),
        (3, 5, 23_706),
        (20, 20, 157_193),
    ];
    /// The height used by fee fixtures, before the ZIP 2009 fee reduction and before NU8.
    const TARGET_HEIGHT: BlockHeight = BlockHeight::from_u32(1);
    /// The version of the transactions that spend fixture inputs; PQ inputs require v7.
    const VERSION: TxVersion = TxVersion::V7;
    /// The value of fixture coins and outputs.
    const VALUE: Zatoshis = Zatoshis::const_from_u64(1_000_000);

    fn single_key_body() -> script::Code {
        let public_key = hex::decode(
            "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
        )
        .unwrap();
        let mut body = Vec::from(&LargeValue::PushdataBytelength(
            public_key.try_into().unwrap(),
        ));
        body.push(OP_CHECKPQSIG);
        script::Code(body)
    }

    fn input(body: script::Code) -> PqInputInfo<Zatoshis> {
        PqInputInfo::from_parts(
            OutPoint::fake(),
            pq::Output::new(
                VALUE,
                pq::Scheme::BONSAI,
                pq::Commitment::from_body(&body.0),
            ),
            body,
        )
        .unwrap()
    }

    fn fee(
        inputs: impl IntoIterator<Item = InputSize>,
        outputs: impl IntoIterator<Item = usize>,
    ) -> Zatoshis {
        zip317::FeeRule::standard()
            .fee_required(&MAIN_NETWORK, TARGET_HEIGHT, inputs, outputs, 0, 0, 0, 0)
            .unwrap()
    }

    #[test]
    fn pq_single_key_input_costs_zip273_actions_before_nu8() {
        let input = input(single_key_body());
        assert_eq!(input.value(), VALUE);
        assert_eq!(InputView::outpoint(&input), input.outpoint());
        assert_eq!(
            input.serialized_size(VERSION),
            InputSize::Pq(SINGLE_KEY_INPUT_BYTES)
        );
        assert_eq!(
            fee([input.serialized_size(VERSION)], []),
            (zip317::marginal_fee(&MAIN_NETWORK, TARGET_HEIGHT) * PRE_NU8_SINGLE_KEY_INPUT_ACTIONS)
                .unwrap()
        );
    }

    #[test]
    fn pq_single_key_input_costs_revision_3_actions_from_nu8() {
        let input = input(single_key_body());
        let nu8 = TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap();
        let fee_at = |height| {
            zip317::FeeRule::standard()
                .fee_required(
                    &TEST_NETWORK,
                    height,
                    [input.serialized_size(VERSION)],
                    [],
                    0,
                    0,
                    0,
                    0,
                )
                .unwrap()
        };
        assert_eq!(
            fee_at(nu8),
            (zip317::marginal_fee(&TEST_NETWORK, nu8) * NU8_SINGLE_KEY_INPUT_ACTIONS).unwrap()
        );
        assert_eq!(
            fee_at(nu8 - 1),
            (zip317::marginal_fee(&TEST_NETWORK, nu8 - 1) * PRE_NU8_SINGLE_KEY_INPUT_ACTIONS)
                .unwrap()
        );
    }

    #[test]
    fn pq_single_key_unsigned_size_matches_signed_input() {
        let key = SigningKey::from_seed(KeyMode::Regular, &mut [1; 2 * N], [2; N]);
        let mut body = Vec::from(&LargeValue::PushdataBytelength(
            key.public_key().to_vec().try_into().unwrap(),
        ));
        body.push(OP_CHECKPQSIG);
        let input = input(script::Code(body));
        let signature = key.sign(&[3; 32], pq::SIGNING_CONTEXT).unwrap();
        assert_eq!(signature.len(), SIGNATURE_BYTES);

        // PQ arguments exceed the legacy script builder's 520-byte push limit.
        let mut script_sig = vec![0x4d]; // OP_PUSHDATA2
        script_sig.extend_from_slice(&u16::try_from(signature.len()).unwrap().to_le_bytes());
        script_sig.extend_from_slice(&signature);
        script_sig.extend(Vec::from(&LargeValue::PushdataBytelength(
            input.body().0.clone().try_into().unwrap(),
        )));
        assert_eq!(script_sig.len(), 7_858);
        let signed = pq::Input::<Authorized>::new(
            input.outpoint().clone(),
            Script(script::Code(script_sig)),
            u32::MAX,
        )
        .unwrap();
        assert_eq!(input.serialized_size(VERSION), InputSize::from(&signed));
    }

    #[test]
    fn pq_threshold_input_sizes_match_the_size_table_of_zip_48() {
        for (required, key_count, exp_input_bytes) in ZIP_48_INPUT_SIZE_TABLE {
            let keys = (1..=key_count)
                .map(|id| pq::bonsai::PublicKey::from_array([id; pq::bonsai::PUBLIC_KEY_BYTES]))
                .collect();
            let threshold = pq::threshold::ThresholdBody::new(required, keys).unwrap();
            let body = threshold.to_body();

            let input_size = input(body).serialized_size(VERSION);

            assert_eq!(input_size, InputSize::Pq(exp_input_bytes));
        }
    }

    #[test]
    fn pq_other_bodies_have_unknown_input_size() {
        let mut trailing_opcode = single_key_body();
        trailing_opcode.0.push(SmallValue::OP_1 as u8);
        for body in [
            script::Code(vec![]),
            script::Code(vec![SmallValue::OP_1 as u8]),
            trailing_opcode,
        ] {
            let input = input(body);
            let size = input.serialized_size(VERSION);
            assert_eq!(size, InputSize::Unknown(input.outpoint().clone()));
            assert_eq!(
                zip317::FeeRule::standard().fee_required(
                    &MAIN_NETWORK,
                    TARGET_HEIGHT,
                    [size],
                    [],
                    0,
                    0,
                    0,
                    0,
                ),
                Err(zip317::FeeError::UnknownInputSizes(vec![
                    input.outpoint().clone()
                ]))
            );
        }
    }

    #[test]
    fn pq_output_value_and_size() {
        let input = input(single_key_body());
        let output = input.coin();
        assert_eq!(OutputView::value(output), VALUE);
        assert_eq!(output.serialized_size(), pq::OUTPUT_BYTES);
        assert_eq!(output.serialized_size(), 42);
        // Three PQ outputs occupy 126 bytes: ceil(126 / 34) = 4 actions.
        assert_eq!(
            fee([], iter::repeat_n(output.serialized_size(), 3)),
            (zip317::marginal_fee(&MAIN_NETWORK, TARGET_HEIGHT) * 4usize).unwrap()
        );
    }

    #[test]
    fn pq_mixed_legacy_and_pq_fee() {
        let sk = SecretKey::from_secret_bytes([1; 32]).unwrap();
        let pubkey = PublicKey::from_secret_key(&sk);
        let address = TransparentAddress::PublicKeyHash(hash160::hash(&pubkey.serialize()));
        let legacy_output = TxOut::new(VALUE, address.script().into());
        let legacy_input = TransparentInputInfo::from_parts(
            OutPoint::fake(),
            legacy_output.clone(),
            SpendInfo::P2pkh { pubkey },
        )
        .unwrap();
        let pq_input = input(single_key_body());
        let pq_output = pq_input.coin();

        assert_eq!(
            legacy_input.serialized_size(VERSION),
            InputSize::Legacy(zip317::V7_P2PKH_STANDARD_INPUT_SIZE)
        );
        assert_eq!(
            legacy_output.serialized_size(),
            zip317::P2PKH_STANDARD_OUTPUT_SIZE
        );
        // Inputs: 2 * 151 + 7903 = 8205 bytes, or 55 actions.
        let inputs = || {
            [
                legacy_input.serialized_size(VERSION),
                legacy_input.serialized_size(VERSION),
                pq_input.serialized_size(VERSION),
            ]
        };
        // Outputs: 34 + 42 = 76 bytes, or 3 actions. Inputs dominate.
        assert_eq!(
            fee(
                inputs(),
                [legacy_output.serialized_size(), pq_output.serialized_size()]
            ),
            (zip317::marginal_fee(&MAIN_NETWORK, TARGET_HEIGHT) * 55usize).unwrap()
        );
        // Outputs: 34 + 45 * 42 = 1924 bytes, or 57 actions. Outputs dominate.
        assert_eq!(
            fee(
                inputs(),
                iter::once(legacy_output.serialized_size())
                    .chain(iter::repeat_n(pq_output.serialized_size(), 45))
            ),
            (zip317::marginal_fee(&MAIN_NETWORK, TARGET_HEIGHT) * 57usize).unwrap()
        );
    }
}

#[cfg(test)]
mod output_size_tests {
    use proptest::prelude::*;
    use transparent::{
        address::{Script, TransparentAddress, testing::arb_transparent_addr},
        bundle::{TxOut, pq, pq::testing::arb_output},
    };
    use zcash_protocol::{
        TransparentPool,
        value::{BalanceError, Zatoshis, testing::arb_zatoshis},
    };

    use super::{OutputView, PQ_OUTPUT_DUST_THRESHOLD, relay_dust_threshold, standard_output_size};
    use crate::transaction::fees::zip317::P2PKH_STANDARD_OUTPUT_SIZE;

    #[cfg(target_pointer_width = "64")]
    use {super::ONE_THIRD_DUST_THRESHOLD_RATE, zcash_protocol::value::MAX_MONEY};

    /// The threshold that the Zebra dust formula gives for a P2PKH or a P2SH output.
    const EXP_ZEBRA_LEGACY_THRESHOLD: Zatoshis = Zatoshis::const_from_u64(54);
    /// The threshold that the relay policy of ZIP 273 gives for a post-quantum output.
    const EXP_ZIP_273_PQ_THRESHOLD: Zatoshis = Zatoshis::const_from_u64(57);
    /// The serialized size of a P2SH output: the value, the script length, and the script.
    const EXP_P2SH_OUTPUT_BYTES: usize = 8 + 1 + 23;
    /// The greatest size whose threshold is 54 zatoshis: one byte less than the size of a
    /// post-quantum output.
    const GREATEST_SIZE_WITH_LEGACY_THRESHOLD: usize = 41;
    /// The greatest size that has a threshold. The threshold of a size `s` is
    /// `3 * floor((s + 148) / 10)`, and `MAX_MONEY` is three times 700,000,000,000,000. For
    /// this size, `s + 148` is 7,000,000,000,000,009, the greatest number with that quotient.
    #[cfg(target_pointer_width = "64")]
    const GREATEST_SIZE_WITH_A_THRESHOLD: usize = 6_999_999_999_999_861;
    /// A growth in size that adds exactly one to the quotient of the dust formula.
    const ONE_QUOTIENT_STEP_BYTES: usize = 10;
    /// The growth of the threshold when the quotient of the dust formula grows by one.
    const EXP_ONE_QUOTIENT_STEP_THRESHOLD: Zatoshis = Zatoshis::const_from_u64(3);

    /// Generates output sizes of several magnitudes.
    ///
    /// Preconditions: None.
    ///
    /// Inputs: None.
    ///
    /// Outputs: a strategy for sizes in bytes. On 64-bit targets the sizes include some that
    /// have no threshold. On 32-bit targets every size has a threshold.
    ///
    /// Side effects: None.
    fn arb_output_size() -> impl Strategy<Value = usize> {
        prop_oneof![
            any::<u16>().prop_map(usize::from),
            any::<u32>().prop_map(|size| size as usize),
            any::<usize>(),
        ]
    }

    #[test]
    fn a_p2pkh_output_has_the_threshold_of_the_zebra_formula() {
        let threshold = relay_dust_threshold(P2PKH_STANDARD_OUTPUT_SIZE);

        assert_eq!(threshold, Ok(EXP_ZEBRA_LEGACY_THRESHOLD));
    }

    #[test]
    fn a_pq_output_has_the_threshold_of_zip_273() {
        let threshold = relay_dust_threshold(pq::OUTPUT_BYTES);

        assert_eq!(threshold, Ok(EXP_ZIP_273_PQ_THRESHOLD));
        assert_eq!(threshold, Ok(PQ_OUTPUT_DUST_THRESHOLD));
    }

    #[test]
    fn the_greatest_size_with_a_threshold_of_54_zatoshis_is_one_byte_below_a_pq_output() {
        let threshold = relay_dust_threshold(GREATEST_SIZE_WITH_LEGACY_THRESHOLD);

        assert_eq!(threshold, Ok(EXP_ZEBRA_LEGACY_THRESHOLD));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn the_greatest_size_with_a_threshold_has_the_greatest_amount_as_threshold() {
        let threshold = relay_dust_threshold(GREATEST_SIZE_WITH_A_THRESHOLD);

        let exp_threshold = Zatoshis::const_from_u64(MAX_MONEY);
        assert_eq!(threshold, Ok(exp_threshold));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_threshold_above_the_greatest_amount_is_an_overflow() {
        let output_size = GREATEST_SIZE_WITH_A_THRESHOLD + 1;

        let threshold = relay_dust_threshold(output_size);

        assert_eq!(threshold, Err(BalanceError::Overflow));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_size_that_overflows_the_multiplication_by_the_rate_is_an_overflow() {
        // The addition of the input size fits in `u64`, and the product with the rate does not.
        let output_size = (u64::MAX / ONE_THIRD_DUST_THRESHOLD_RATE) as usize + 1;

        let threshold = relay_dust_threshold(output_size);

        assert_eq!(threshold, Err(BalanceError::Overflow));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn the_greatest_size_is_an_overflow() {
        let threshold = relay_dust_threshold(usize::MAX);

        assert_eq!(threshold, Err(BalanceError::Overflow));
    }

    proptest! {
        #[test]
        fn a_pq_output_has_the_standard_size_of_its_pool(output in arb_output(arb_zatoshis())) {
            let size = OutputView::serialized_size(&output);

            let exp_size = standard_output_size(TransparentPool::Zip273);
            prop_assert_eq!(size, exp_size);
        }

        #[test]
        fn a_legacy_output_is_no_larger_than_the_standard_size_of_its_pool(
            value in arb_zatoshis(),
            address in arb_transparent_addr(),
        ) {
            let script_pubkey = Script::from(address.script());
            let output = TxOut::new(value, script_pubkey);

            let size = OutputView::serialized_size(&output);

            let size_bound = standard_output_size(TransparentPool::Legacy);
            prop_assert!(size <= size_bound);
        }

        #[test]
        fn a_p2sh_output_has_the_threshold_of_the_zebra_formula(
            value in arb_zatoshis(),
            script_hash in any::<[u8; 20]>(),
        ) {
            let address = TransparentAddress::ScriptHash(script_hash);
            let script_pubkey = Script::from(address.script());
            let output = TxOut::new(value, script_pubkey);
            let size = OutputView::serialized_size(&output);

            let threshold = relay_dust_threshold(size);

            prop_assert_eq!(size, EXP_P2SH_OUTPUT_BYTES);
            prop_assert_eq!(threshold, Ok(EXP_ZEBRA_LEGACY_THRESHOLD));
        }

        #[test]
        fn ten_more_bytes_add_three_zatoshis_to_the_threshold(size in arb_output_size()) {
            let larger_size = size.checked_add(ONE_QUOTIENT_STEP_BYTES);
            prop_assume!(larger_size.is_some());
            let larger_size = larger_size.unwrap();

            let threshold = relay_dust_threshold(size);
            let larger_threshold = relay_dust_threshold(larger_size);

            prop_assume!(threshold.is_ok() && larger_threshold.is_ok());
            let exp_larger_threshold = threshold.unwrap() + EXP_ONE_QUOTIENT_STEP_THRESHOLD;
            prop_assert_eq!(larger_threshold.ok(), exp_larger_threshold);
        }

        #[test]
        fn the_threshold_never_falls_when_the_size_grows(
            first in arb_output_size(),
            second in arb_output_size(),
        ) {
            let (smaller_size, larger_size) = (first.min(second), first.max(second));

            let smaller = relay_dust_threshold(smaller_size);
            let larger = relay_dust_threshold(larger_size);

            // A size with a threshold implies that every smaller size has one.
            if let Ok(larger) = larger {
                prop_assert!(smaller.is_ok_and(|smaller| smaller <= larger));
            }
        }

        #[test]
        fn every_size_has_a_threshold_or_an_overflow(size in any::<usize>()) {
            let threshold = relay_dust_threshold(size);

            prop_assert!(matches!(threshold, Ok(_) | Err(BalanceError::Overflow)));
        }
    }
}

#[cfg(all(test, feature = "transparent-inputs"))]
mod tests {
    use secp256k1::{
        PublicKey, SecretKey,
        constants::{PUBLIC_KEY_SIZE, SECRET_KEY_SIZE},
    };
    use transparent::address::TransparentAddress;
    use transparent::{
        builder::{SpendInfo, TransparentInputInfo},
        bundle::{OutPoint, TxOut},
    };
    use zcash_protocol::value::Zatoshis;
    use zcash_script::{
        pattern::check_multisig,
        script::{Component, Evaluable as _, FromChain},
    };

    use super::{
        InputView as _, MAX_SIG_SIZE, PREVOUT_SIZE, SEQUENCE_SIZE, p2sh_input_serialized_len,
    };
    use crate::transaction::TxVersion;

    /// The parts of a serialized input whose size does not depend on the script: the
    /// outpoint and the sequence number.
    const FIXED_INPUT_LEN: usize = PREVOUT_SIZE + SEQUENCE_SIZE;

    /// `OP_0`, the dummy element that `OP_CHECKMULTISIG` consumes.
    const DUMMY_LEN: usize = 1;

    /// The cost of pushing at most 75 bytes of data: one opcode byte that gives the length.
    const DIRECT_PUSH_OVERHEAD: usize = 1;

    /// The cost of pushing 76 to 255 bytes of data: `OP_PUSHDATA1` and one length byte.
    const PUSHDATA1_OVERHEAD: usize = 2;

    /// The length of the CompactSize encoding of a value of at most 252.
    const COMPACT_SIZE_ONE_BYTE_LEN: usize = 1;

    /// The length of the CompactSize encoding of a value from 253 to 65535.
    const COMPACT_SIZE_THREE_BYTE_LEN: usize = 3;

    /// A direct push of a signature placeholder of the maximum length.
    const SIG_PUSH_LEN: usize = DIRECT_PUSH_OVERHEAD + MAX_SIG_SIZE;

    /// A direct push of a compressed public key.
    const PUBKEY_PUSH_LEN: usize = DIRECT_PUSH_OVERHEAD + PUBLIC_KEY_SIZE;

    /// The threshold opcode, the key-count opcode, and `OP_CHECKMULTISIG`.
    const MULTISIG_OPCODES_LEN: usize = 3;

    fn pubkey(seed: u8) -> [u8; PUBLIC_KEY_SIZE] {
        let sk = SecretKey::from_secret_bytes([seed; SECRET_KEY_SIZE]).unwrap();
        PublicKey::from_secret_key(&sk).serialize()
    }

    #[test]
    fn p2sh_2_of_2_input_len() {
        let (k1, k2) = (pubkey(1), pubkey(2));
        let redeem_script: FromChain =
            Component(check_multisig(2, &[&k1, &k2], false).unwrap()).weaken();
        // The 71-byte redeem script fits a direct push (at most 75 bytes), and the
        // 221-byte scriptSig fits a 1-byte CompactSize (at most 252).
        let redeem_len = MULTISIG_OPCODES_LEN + 2 * PUBKEY_PUSH_LEN;
        let script_sig_len = DUMMY_LEN + 2 * SIG_PUSH_LEN + (DIRECT_PUSH_OVERHEAD + redeem_len);
        assert_eq!(
            p2sh_input_serialized_len(&redeem_script),
            Some(FIXED_INPUT_LEN + COMPACT_SIZE_ONE_BYTE_LEN + script_sig_len)
        );
        let legacy_size = p2sh_input_serialized_len(&redeem_script).unwrap();
        let p2sh = TransparentInputInfo::from_parts(
            OutPoint::fake(),
            TxOut::new(
                Zatoshis::const_from_u64(100_000),
                TransparentAddress::ScriptHash(transparent::util::hash160::hash(
                    &redeem_script.to_bytes(),
                ))
                .script()
                .into(),
            ),
            SpendInfo::P2sh { redeem_script },
        )
        .unwrap();
        assert_eq!(
            p2sh.serialized_size(TxVersion::V6),
            super::InputSize::Legacy(legacy_size)
        );
        assert_eq!(
            p2sh.serialized_size(TxVersion::V7),
            super::InputSize::Legacy(legacy_size + super::SIGHASH_INFO_SIZE)
        );
    }

    #[test]
    fn p2sh_2_of_3_input_len() {
        let (k1, k2, k3) = (pubkey(1), pubkey(2), pubkey(3));
        let redeem_script: FromChain =
            Component(check_multisig(2, &[&k1, &k2, &k3], false).unwrap()).weaken();
        // The 105-byte redeem script needs OP_PUSHDATA1 (opcode plus length byte), and
        // the 256-byte scriptSig needs a 3-byte CompactSize.
        let redeem_len = MULTISIG_OPCODES_LEN + 3 * PUBKEY_PUSH_LEN;
        let script_sig_len = DUMMY_LEN + 2 * SIG_PUSH_LEN + (PUSHDATA1_OVERHEAD + redeem_len);
        assert_eq!(
            p2sh_input_serialized_len(&redeem_script),
            Some(FIXED_INPUT_LEN + COMPACT_SIZE_THREE_BYTE_LEN + script_sig_len)
        );
    }

    #[test]
    fn non_multisig_redeem_script_has_unknown_len() {
        let p2pkh = TransparentAddress::PublicKeyHash([0; 20]).script().weaken();
        assert_eq!(p2sh_input_serialized_len(&p2pkh), None);
    }
}
