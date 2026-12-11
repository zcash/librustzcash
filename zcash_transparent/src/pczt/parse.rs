use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use bip32::ChildNumber;
use zcash_script::script;

use crate::sighash::SighashType;

use super::{Bip32Derivation, Bundle, Input, Output};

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
        Ok(Self { inputs, outputs })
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
        match required_time_lock_time {
            None | Some(LOCKTIME_THRESHOLD..) => Ok(()),
            Some(_) => Err(ParseError::InvalidRequiredTimeLocktime),
        }?;

        match required_height_lock_time {
            None | Some(1..LOCKTIME_THRESHOLD) => Ok(()),
            Some(_) => Err(ParseError::InvalidRequiredHeightLocktime),
        }?;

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

    use zcash_script::script::Evaluable;

    use crate::address::TransparentAddress;
    use crate::sighash::SIGHASH_ALL;

    use super::{Input, LOCKTIME_THRESHOLD, ParseError};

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
}
