use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use bip32::ChildNumber;
use zcash_script::script;

use crate::bundle::pq::{self, bonsai};
use crate::sighash::SighashType;

use super::{Bip32Derivation, Bundle, Input, Output, PqInput, PqKeyOrigin, PqOutput};

/// Maximum size of a script push-value (`LargeValue::MAX_SIZE`, 520 bytes).
/// `partial_signatures` entries are pushed as single script elements during
/// spend finalization, so they cannot exceed this.
pub(super) const MAX_SCRIPT_PUSH_VALUE_LEN: usize = 520;

/// The least `nLockTime` value that denotes a UNIX timestamp; smaller nonzero values denote
/// block heights (`LOCKTIME_THRESHOLD` in the Bitcoin and `zcashd` sources).
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

impl<V> Bundle<V> {
    /// Parses a PCZT bundle from its component parts.
    pub fn parse(inputs: Vec<Input<V>>, outputs: Vec<Output<V>>) -> Result<Self, ParseError> {
        Self::parse_with_pq(inputs, outputs, Vec::new(), Vec::new())
    }

    /// Parses both legacy and post-quantum transparent components.
    pub fn parse_with_pq(
        inputs: Vec<Input<V>>,
        outputs: Vec<Output<V>>,
        pq_inputs: Vec<PqInput<V>>,
        pq_outputs: Vec<PqOutput<V>>,
    ) -> Result<Self, ParseError> {
        Ok(Self {
            inputs,
            outputs,
            pq_inputs,
            pq_outputs,
        })
    }
}

fn check_lock_times(
    required_time_lock_time: Option<u32>,
    required_height_lock_time: Option<u32>,
) -> Result<(), ParseError> {
    match required_time_lock_time {
        None | Some(LOCKTIME_THRESHOLD..) => Ok(()),
        Some(_) => Err(ParseError::InvalidRequiredTimeLocktime),
    }?;
    match required_height_lock_time {
        None | Some(1..LOCKTIME_THRESHOLD) => Ok(()),
        Some(_) => Err(ParseError::InvalidRequiredHeightLocktime),
    }
}

fn check_pq_format(format: u8, scheme: u8) -> Result<(pq::Format, pq::Scheme), ParseError> {
    if format != pq::Format::V0.to_byte() {
        return Err(ParseError::InvalidPqFormat);
    }
    if scheme != pq::Scheme::BONSAI.to_byte() {
        return Err(ParseError::InvalidPqScheme);
    }
    Ok((pq::Format::V0, pq::Scheme::BONSAI))
}

/// Checks that `commitment` is the commitment to `body`, when the PCZT holds the body.
fn check_pq_body(commitment: &pq::Commitment, body: Option<&[u8]>) -> Result<(), ParseError> {
    match body {
        Some(body) if pq::Commitment::from_body(body) != *commitment => {
            Err(ParseError::WrongPqBody)
        }
        Some(_) | None => Ok(()),
    }
}

impl<V: TryFrom<u64>> PqInput<V> {
    /// Parses a PQ input, rejecting an invalid value, format, scheme or lock time, and a
    /// body whose commitment is not `commitment`.
    #[allow(clippy::too_many_arguments)]
    pub fn parse(
        prevout_txid: [u8; 32],
        prevout_index: u32,
        sequence: Option<u32>,
        required_time_lock_time: Option<u32>,
        required_height_lock_time: Option<u32>,
        input_script: Option<Vec<u8>>,
        value: u64,
        format: u8,
        scheme: u8,
        commitment: [u8; 32],
        body: Option<Vec<u8>>,
        partial_signatures: BTreeMap<[u8; bonsai::PUBLIC_KEY_BYTES], [u8; bonsai::SIGNATURE_BYTES]>,
        key_origins: BTreeMap<[u8; bonsai::PUBLIC_KEY_BYTES], PqKeyOrigin>,
        proprietary: BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, ParseError> {
        check_lock_times(required_time_lock_time, required_height_lock_time)?;
        let (format, scheme) = check_pq_format(format, scheme)?;
        let commitment = pq::Commitment::from_bytes(commitment);
        check_pq_body(&commitment, body.as_deref())?;
        Ok(Self {
            prevout_txid,
            prevout_index,
            sequence,
            required_time_lock_time,
            required_height_lock_time,
            input_script,
            value: V::try_from(value).map_err(|_| ParseError::InvalidValue)?,
            format,
            scheme,
            commitment,
            body,
            partial_signatures,
            key_origins,
            proprietary,
        })
    }
}

impl<V: TryFrom<u64>> PqOutput<V> {
    /// Parses a PQ output, rejecting an invalid value, format or scheme, and a body whose
    /// commitment is not `commitment`.
    #[allow(clippy::too_many_arguments)]
    pub fn parse(
        value: u64,
        format: u8,
        scheme: u8,
        commitment: [u8; 32],
        body: Option<Vec<u8>>,
        key_origins: BTreeMap<[u8; bonsai::PUBLIC_KEY_BYTES], PqKeyOrigin>,
        user_address: Option<String>,
        proprietary: BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, ParseError> {
        let (format, scheme) = check_pq_format(format, scheme)?;
        let commitment = pq::Commitment::from_bytes(commitment);
        check_pq_body(&commitment, body.as_deref())?;
        Ok(Self {
            value: V::try_from(value).map_err(|_| ParseError::InvalidValue)?,
            format,
            scheme,
            commitment,
            body,
            key_origins,
            user_address,
            proprietary,
        })
    }
}

impl PqKeyOrigin {
    /// Parses a PQ key origin without rejecting other registered ZIP 32 paths.
    ///
    /// `path` holds the unhardened path elements after `zip_number`, from the coin type to
    /// the key index. A caller checks them with `PqKeyOrigin::check`, which the
    /// `pq-verification` feature enables.
    pub fn parse(
        seed_fingerprint: [u8; 32],
        zip_number: u32,
        path: Vec<u32>,
        scheme: u8,
        mode: u8,
    ) -> Self {
        Self {
            seed_fingerprint,
            zip_number,
            path,
            scheme,
            mode,
        }
    }
}

impl<V: TryFrom<u64>> Input<V> {
    /// Parses a PCZT input from its component parts.
    ///
    /// Returns [`ParseError::InvalidValue`] if `V::try_from(value)` fails.
    #[allow(clippy::too_many_arguments)]
    pub fn parse(
        prevout_txid: [u8; 32],
        prevout_index: u32,
        sequence: Option<u32>,
        required_time_lock_time: Option<u32>,
        required_height_lock_time: Option<u32>,
        script_sig: Option<Vec<u8>>,
        value: u64,
        script_pubkey: Vec<u8>,
        redeem_script: Option<Vec<u8>>,
        partial_signatures: BTreeMap<[u8; 33], Vec<u8>>,
        sighash_type: u8,
        bip32_derivation: BTreeMap<[u8; 33], Bip32Derivation>,
        ripemd160_preimages: BTreeMap<[u8; 20], Vec<u8>>,
        sha256_preimages: BTreeMap<[u8; 32], Vec<u8>>,
        hash160_preimages: BTreeMap<[u8; 20], Vec<u8>>,
        hash256_preimages: BTreeMap<[u8; 32], Vec<u8>>,
        proprietary: BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, ParseError> {
        check_lock_times(required_time_lock_time, required_height_lock_time)?;

        let script_sig = script_sig
            .map(|s| parse_script_sig(s).ok_or(ParseError::InvalidScriptSig))
            .transpose()?;

        let value = V::try_from(value).map_err(|_| ParseError::InvalidValue)?;

        let script_pubkey =
            parse_script_from_chain(script_pubkey).ok_or(ParseError::InvalidScriptPubkey)?;

        let redeem_script = redeem_script
            .map(|s| parse_script_from_chain(s).ok_or(ParseError::InvalidRedeemScript))
            .transpose()?;

        let sighash_type =
            SighashType::parse(sighash_type).ok_or(ParseError::InvalidSighashType)?;

        // Each `partial_signatures` value is pushed as a single script element
        // during spend finalization and cannot exceed the script push-value
        // limit. Reject oversized entries at the parse boundary so no downstream
        // role can be driven to panic on them.
        for sig in partial_signatures.values() {
            if sig.len() > MAX_SCRIPT_PUSH_VALUE_LEN {
                return Err(ParseError::InvalidPartialSignature);
            }
        }

        Ok(Self {
            prevout_txid,
            prevout_index,
            sequence,
            required_time_lock_time,
            required_height_lock_time,
            script_sig,
            value,
            script_pubkey,
            redeem_script,
            partial_signatures,
            sighash_type,
            bip32_derivation,
            ripemd160_preimages,
            sha256_preimages,
            hash160_preimages,
            hash256_preimages,
            proprietary,
        })
    }
}

impl<V: TryFrom<u64>> Output<V> {
    /// Parses a PCZT output from its component parts.
    ///
    /// Returns [`ParseError::InvalidValue`] if `V::try_from(value)` fails.
    pub fn parse(
        value: u64,
        script_pubkey: Vec<u8>,
        redeem_script: Option<Vec<u8>>,
        bip32_derivation: BTreeMap<[u8; 33], Bip32Derivation>,
        user_address: Option<String>,
        proprietary: BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, ParseError> {
        let value = V::try_from(value).map_err(|_| ParseError::InvalidValue)?;

        let script_pubkey =
            parse_script_pubkey(script_pubkey).ok_or(ParseError::InvalidScriptPubkey)?;

        let redeem_script = redeem_script
            .map(|s| parse_script_pubkey(s).ok_or(ParseError::InvalidRedeemScript))
            .transpose()?;

        Ok(Self {
            value,
            script_pubkey,
            redeem_script,
            bip32_derivation,
            user_address,
            proprietary,
        })
    }
}

impl Bip32Derivation {
    /// Parses a BIP 32 derivation path from its component parts.
    pub fn parse(
        seed_fingerprint: [u8; 32],
        derivation_path: Vec<u32>,
    ) -> Result<Self, ParseError> {
        Ok(Self {
            seed_fingerprint,
            derivation_path: derivation_path.into_iter().map(ChildNumber).collect(),
        })
    }
}

fn parse_script_from_chain(script_code: Vec<u8>) -> Option<script::FromChain> {
    script::FromChain::parse(&script::Code(script_code)).ok()
}

fn parse_script_pubkey(script_pubkey: Vec<u8>) -> Option<script::PubKey> {
    script::PubKey::parse(&script::Code(script_pubkey)).ok()
}

fn parse_script_sig(script_sig: Vec<u8>) -> Option<script::Sig> {
    script::Sig::parse(&script::Code(script_sig)).ok()
}

/// Errors that can occur while parsing a PCZT bundle.
#[derive(Debug)]
#[non_exhaustive]
pub enum ParseError {
    /// An invalid `redeem_script` was provided.
    InvalidRedeemScript,
    InvalidRequiredHeightLocktime,
    InvalidRequiredTimeLocktime,
    /// An invalid `script_pubkey` was provided.
    InvalidScriptPubkey,
    /// An invalid `script_sig` was provided.
    InvalidScriptSig,
    /// A `partial_signatures` entry exceeded the maximum script element size.
    InvalidPartialSignature,
    /// The PQ coin's format is not supported by PCZT v3.
    InvalidPqFormat,
    /// The PQ coin's scheme is not supported by PCZT v3.
    InvalidPqScheme,
    /// The PQ coin's body is present, and the coin's commitment is not the commitment to
    /// the body.
    WrongPqBody,
    /// An invalid `sighash_type` was provided.
    InvalidSighashType,
    /// An invalid `value` was provided.
    InvalidValue,
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidRedeemScript => "invalid `redeem_script`",
            Self::InvalidRequiredHeightLocktime => "invalid `required_height_lock_time`",
            Self::InvalidRequiredTimeLocktime => "invalid `required_time_lock_time`",
            Self::InvalidScriptPubkey => "invalid `script_pubkey`",
            Self::InvalidScriptSig => "invalid `script_sig`",
            Self::InvalidPartialSignature => {
                "partial signature exceeds the maximum script element size"
            }
            Self::InvalidPqFormat => "invalid PQ format",
            Self::InvalidPqScheme => "invalid PQ scheme",
            Self::WrongPqBody => "the PQ body does not match the commitment of its coin",
            Self::InvalidSighashType => "invalid `sighash_type`",
            Self::InvalidValue => "invalid `value`",
        })
    }
}

impl core::error::Error for ParseError {}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::vec;
    use alloc::vec::Vec;

    use proptest::{collection::vec, prelude::*};
    use zcash_protocol::{TxId, testing::arb_txid};
    use zcash_script::script::Evaluable;

    use crate::address::TransparentAddress;
    use crate::bundle::pq::{Commitment, Format, Scheme};
    use crate::sighash::SIGHASH_ALL;

    use super::{Input, LOCKTIME_THRESHOLD, ParseError, PqInput, PqOutput};

    /// Parses a minimal P2PKH input carrying the given required lock times.
    fn parse_with_lock_times(
        required_time_lock_time: Option<u32>,
        required_height_lock_time: Option<u32>,
    ) -> Result<Input<u64>, ParseError> {
        Input::<u64>::parse(
            [0; 32],
            0,
            None,
            required_time_lock_time,
            required_height_lock_time,
            None,
            1000,
            TransparentAddress::PublicKeyHash([0; 20])
                .script()
                .to_bytes(),
            None,
            BTreeMap::new(),
            SIGHASH_ALL,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        )
    }

    #[test]
    fn input_parse_enforces_lock_time_threshold() {
        assert!(parse_with_lock_times(None, None).is_ok());

        assert!(parse_with_lock_times(Some(LOCKTIME_THRESHOLD), None).is_ok());
        assert!(matches!(
            parse_with_lock_times(Some(LOCKTIME_THRESHOLD - 1), None),
            Err(ParseError::InvalidRequiredTimeLocktime)
        ));

        assert!(parse_with_lock_times(None, Some(1)).is_ok());
        assert!(parse_with_lock_times(None, Some(LOCKTIME_THRESHOLD - 1)).is_ok());
        assert!(matches!(
            parse_with_lock_times(None, Some(0)),
            Err(ParseError::InvalidRequiredHeightLocktime)
        ));
        assert!(matches!(
            parse_with_lock_times(None, Some(LOCKTIME_THRESHOLD)),
            Err(ParseError::InvalidRequiredHeightLocktime)
        ));
    }

    #[test]
    fn input_parse_rejects_oversized_partial_signature() {
        let script_pubkey = TransparentAddress::PublicKeyHash([0; 20])
            .script()
            .to_bytes();
        let mut partial_signatures = BTreeMap::new();
        partial_signatures.insert([2; 33], vec![0; 521]);

        assert!(matches!(
            Input::<u64>::parse(
                [0; 32],
                0,
                None,
                None,
                None,
                None,
                1000,
                script_pubkey,
                None,
                partial_signatures,
                SIGHASH_ALL,
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
            Err(ParseError::InvalidPartialSignature)
        ));
    }

    #[test]
    fn pq_coin_parse_rejects_unsupported_format_scheme_value_and_lock_time() {
        struct BoundedValue;
        impl TryFrom<u64> for BoundedValue {
            type Error = ();
            fn try_from(value: u64) -> Result<Self, Self::Error> {
                (value <= 10).then_some(Self).ok_or(())
            }
        }
        let input = |format, scheme, value, required_height_lock_time| {
            PqInput::<BoundedValue>::parse(
                [1; 32],
                0,
                None,
                None,
                required_height_lock_time,
                None,
                value,
                format,
                scheme,
                [2; 32],
                None,
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
            )
        };
        assert!(input(0, 1, 1, None).is_ok());
        assert!(matches!(
            input(1, 1, 1, None),
            Err(ParseError::InvalidPqFormat)
        ));
        assert!(matches!(
            input(0, 2, 1, None),
            Err(ParseError::InvalidPqScheme)
        ));
        assert!(matches!(
            input(0, 1, 1, Some(0)),
            Err(ParseError::InvalidRequiredHeightLocktime)
        ));
        assert!(matches!(
            input(0, 1, 11, None),
            Err(ParseError::InvalidValue)
        ));

        let output = |format, scheme| {
            PqOutput::<u64>::parse(
                1,
                format,
                scheme,
                [3; 32],
                None,
                BTreeMap::new(),
                None,
                BTreeMap::new(),
            )
        };
        assert!(output(0, 1).is_ok());
        assert!(matches!(output(1, 1), Err(ParseError::InvalidPqFormat)));
        assert!(matches!(output(0, 0), Err(ParseError::InvalidPqScheme)));
    }

    /// The largest body that the body tests generate.
    const MAX_TEST_BODY_BYTES: usize = 64;

    /// The fields of a PQ input and a PQ output that the body tests do not depend on.
    #[derive(Debug)]
    struct PqCoinFields {
        prevout_txid: TxId,
        prevout_index: u32,
        input_value: u64,
        output_value: u64,
    }

    prop_compose! {
        fn arb_pq_coin_fields()(
            prevout_txid in arb_txid(),
            prevout_index in any::<u32>(),
            input_value in any::<u64>(),
            output_value in any::<u64>(),
        ) -> PqCoinFields {
            PqCoinFields { prevout_txid, prevout_index, input_value, output_value }
        }
    }

    /// Parses a PQ input and a PQ output with the fields `fields`, which commit to
    /// `committed_body` and hold `body`.
    fn parse_pq_coins(
        fields: &PqCoinFields,
        committed_body: &[u8],
        body: Option<Vec<u8>>,
    ) -> (
        Result<PqInput<u64>, ParseError>,
        Result<PqOutput<u64>, ParseError>,
    ) {
        let commitment = *Commitment::from_body(committed_body).as_bytes();
        let input = PqInput::<u64>::parse(
            <[u8; 32]>::from(fields.prevout_txid),
            fields.prevout_index,
            None,
            None,
            None,
            None,
            fields.input_value,
            Format::V0.to_byte(),
            Scheme::BONSAI.to_byte(),
            commitment,
            body.clone(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let output = PqOutput::<u64>::parse(
            fields.output_value,
            Format::V0.to_byte(),
            Scheme::BONSAI.to_byte(),
            commitment,
            body,
            BTreeMap::new(),
            None,
            BTreeMap::new(),
        );
        (input, output)
    }

    proptest! {
        #[test]
        fn pq_coin_parse_accepts_its_own_body_or_none(
            fields in arb_pq_coin_fields(),
            body in vec(any::<u8>(), 0..=MAX_TEST_BODY_BYTES),
            holds_body in any::<bool>(),
        ) {
            let held = holds_body.then(|| body.clone());

            let (input, output) = parse_pq_coins(&fields, &body, held);

            prop_assert!(input.is_ok());
            prop_assert!(output.is_ok());
        }

        #[test]
        fn pq_coin_parse_rejects_a_body_of_another_commitment(
            fields in arb_pq_coin_fields(),
            (committed_body, body) in (
                vec(any::<u8>(), 0..=MAX_TEST_BODY_BYTES),
                vec(any::<u8>(), 0..=MAX_TEST_BODY_BYTES),
            ).prop_filter("the bodies differ", |(committed, held)| committed != held),
        ) {
            let (input, output) = parse_pq_coins(&fields, &committed_body, Some(body));

            prop_assert!(matches!(input, Err(ParseError::WrongPqBody)));
            prop_assert!(matches!(output, Err(ParseError::WrongPqBody)));
        }
    }
}
