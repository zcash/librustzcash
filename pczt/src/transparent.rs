//! The transparent fields of a PCZT.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::{
    common::{Global, Zip32Derivation},
    roles::combiner::{merge_map, merge_optional},
};

use getset::Getters;
use serde::{Deserialize, Serialize};
use serde_with::serde_as;

#[cfg(feature = "transparent")]
use zcash_script::script::Evaluable;

use zcash_protocol::value::{BalanceError, ZatBalance, Zatoshis};

/// PCZT fields that are specific to producing the transaction's transparent bundle (if
/// any).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Getters)]
pub struct Bundle {
    #[getset(get = "pub")]
    pub(crate) inputs: Vec<Input>,
    #[getset(get = "pub")]
    pub(crate) outputs: Vec<Output>,
    #[getset(get = "pub")]
    pub(crate) pq_inputs: Vec<PqInput>,
    #[getset(get = "pub")]
    pub(crate) pq_outputs: Vec<PqOutput>,
}

/// The canonical empty transparent bundle: the form the transparent bundle of a PCZT
/// takes when it carries no transparent data.
pub(crate) const EMPTY_BUNDLE: Bundle = Bundle {
    inputs: Vec::new(),
    outputs: Vec::new(),
    pq_inputs: Vec::new(),
    pq_outputs: Vec::new(),
};

/// Frozen v1/v2 bundle layout. Input and output fields are serialization-critical
/// and shared by the legacy encodings.
/// The sequence number of an input whose `sequence` field is absent.
pub(crate) const FINAL_SEQUENCE: u32 = u32::MAX;

pub(crate) mod legacy {
    use alloc::vec::Vec;

    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub(crate) struct Bundle {
        inputs: Vec<super::Input>,
        outputs: Vec<super::Output>,
    }

    impl TryFrom<super::Bundle> for Bundle {
        type Error = crate::EncodingError;

        fn try_from(bundle: super::Bundle) -> Result<Self, Self::Error> {
            if !bundle.pq_inputs.is_empty() || !bundle.pq_outputs.is_empty() {
                return Err(crate::EncodingError::RequiresV3);
            }
            Ok(Self {
                inputs: bundle.inputs,
                outputs: bundle.outputs,
            })
        }
    }

    impl From<Bundle> for super::Bundle {
        fn from(bundle: Bundle) -> Self {
            Self {
                inputs: bundle.inputs,
                outputs: bundle.outputs,
                pq_inputs: Vec::new(),
                pq_outputs: Vec::new(),
            }
        }
    }
}

/// An input spending a post-quantum transparent coin in a v3 PCZT.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Getters)]
#[getset(get = "pub")]
pub struct PqInput {
    /// The ID of the previous transaction containing the PQ coin being spent by this
    /// input, in internal byte order. That is the reverse of its displayed hex form.
    pub(crate) prevout_txid: [u8; 32],

    /// The outpoint index of the PQ coin being spent by this input.
    ///
    /// The legacy outputs and the PQ outputs of a transaction share one sequence of
    /// outpoint indices, in which the legacy outputs come first. This field holds the
    /// outpoint index, and not the position of the coin in the list of PQ outputs.
    pub(crate) prevout_index: u32,

    /// The sequence number of this input.
    ///
    /// - This is set by the Constructor.
    /// - If omitted, the sequence number is assumed to be the final sequence number
    ///   (`0xffffffff`).
    pub(crate) sequence: Option<u32>,

    /// The minimum Unix timestamp that this input requires to be set as the transaction's
    /// lock time.
    ///
    /// - This is set by the Constructor.
    /// - This must be greater than or equal to 500000000.
    pub(crate) required_time_lock_time: Option<u32>,

    /// The minimum block height that this input requires to be set as the transaction's
    /// lock time.
    ///
    /// - This is set by the Constructor.
    /// - This must be greater than 0 and less than 500000000.
    pub(crate) required_height_lock_time: Option<u32>,

    /// The input script of this input, as [ZIP 273] defines it: the pushes of the
    /// arguments of the spend, followed by the push of `body`.
    ///
    /// This is set by the Spend Finalizer.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    pub(crate) input_script: Option<Vec<u8>>,

    /// The value of the PQ coin being spent, in zatoshis.
    ///
    /// This is set by the Constructor.
    pub(crate) value: u64,

    /// The format of the PQ coin being spent. This must be 0.
    ///
    /// This is set by the Constructor.
    pub(crate) format: u8,

    /// The signature scheme of the PQ coin being spent. This must be 1 (Bonsai).
    ///
    /// This is set by the Constructor.
    pub(crate) scheme: u8,

    /// The commitment of the PQ coin being spent to its body.
    ///
    /// This is set by the Constructor.
    pub(crate) commitment: [u8; 32],

    /// The body of the PQ coin being spent. `commitment` is a hash of the body, as
    /// [ZIP 273] specifies.
    ///
    /// - This is set by the Constructor or by an Updater.
    /// - A Signer of this input and the Spend Finalizer need this field.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    pub(crate) body: Option<Vec<u8>>,

    /// A map from a Bonsai public key to a Bonsai signature made with the corresponding
    /// private key.
    ///
    /// - Each public key should appear in `body`.
    /// - Each entry is set by a Signer.
    /// - The Spend Finalizer needs these signatures to assemble `input_script`.
    #[serde_as(as = "BTreeMap<[_; 40], [_; 7812]>")]
    pub(crate) partial_signatures: BTreeMap<[u8; 40], [u8; 7812]>,

    /// A map from a Bonsai public key to the key origin from which a Signer can derive
    /// the corresponding private key.
    ///
    /// - The public keys should appear in `body`. Parsing does not check this. A reader
    ///   that uses an entry checks that `body` pushes its key, for example with
    ///   `zcash_transparent::pczt::pq_key_in_body`.
    /// - Each entry is set by an Updater.
    /// - Individual entries may be required by a Signer.
    /// - The map does not need an entry for every public key in `body`.
    #[serde_as(as = "BTreeMap<[_; 40], _>")]
    pub(crate) key_origins: BTreeMap<[u8; 40], PqKeyOrigin>,

    /// Proprietary fields related to the PQ coin being spent.
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

/// A post-quantum transparent output in a v3 PCZT.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Getters)]
#[getset(get = "pub")]
pub struct PqOutput {
    /// The value of the output, in zatoshis.
    ///
    /// This is set by the Constructor.
    pub(crate) value: u64,

    /// The format of the output. This must be 0.
    ///
    /// This is set by the Constructor.
    pub(crate) format: u8,

    /// The signature scheme of the output. This must be 1 (Bonsai).
    ///
    /// This is set by the Constructor.
    pub(crate) scheme: u8,

    /// The commitment of the output to its body.
    ///
    /// This is set by the Constructor.
    pub(crate) commitment: [u8; 32],

    /// The body of the output, if an Updater has provided it. `commitment` is a hash of
    /// the body, as [ZIP 273] specifies.
    ///
    /// On the block chain, the body of a PQ output is not public until a transaction
    /// spends the output.
    ///
    /// [ZIP 273]: https://zips.z.cash/zip-0273
    pub(crate) body: Option<Vec<u8>>,

    /// A map from a Bonsai public key to the key origin from which a Signer can derive
    /// the corresponding private key.
    ///
    /// - The public keys should appear in `body`. Parsing does not check this. A reader
    ///   that uses an entry checks that `body` pushes its key, for example with
    ///   `zcash_transparent::pczt::pq_key_in_body`.
    /// - Each entry is set by an Updater.
    /// - The map does not need an entry for every public key in `body`.
    #[serde_as(as = "BTreeMap<[_; 40], _>")]
    pub(crate) key_origins: BTreeMap<[u8; 40], PqKeyOrigin>,

    /// The user-facing address to which this output is being sent, if any.
    ///
    /// - This is set by an Updater.
    /// - Signers must parse this address (if present) and confirm that it contains a PQ
    ///   receiver whose scheme and commitment are equal to `scheme` and `commitment`.
    pub(crate) user_address: Option<String>,

    /// Proprietary fields related to the PQ output being created.
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

/// A ZIP 32 registered derivation path and seed fingerprint for a Bonsai key.
///
/// The path has the following form, in which every element is hardened, and `n` is the
/// number of elements of `path`:
///
/// ```text
/// m_pq / zip_number' / path[0]' / … / (path[n-1]', [scheme, mode])
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Getters)]
#[getset(get = "pub")]
pub struct PqKeyOrigin {
    /// The [ZIP 32 seed fingerprint](https://zips.z.cash/zip-0032#seed-fingerprints) of
    /// the seed from which the key is derived.
    pub(crate) seed_fingerprint: [u8; 32],

    /// The number of the ZIP that specifies the key derivation. This is 333 for a key
    /// that is derived as [ZIP 333] specifies.
    ///
    /// [ZIP 333]: https://zips.z.cash/zip-0333
    pub(crate) zip_number: u32,

    /// The unhardened path elements after `zip_number`, from the SLIP 44 coin type to the
    /// key index.
    ///
    /// [ZIP 374] requires the first element to be equal to the coin type in the global
    /// fields of the PCZT. Parsing does not check this. A signer does not derive a key
    /// from an origin whose first element is another coin type.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    pub(crate) path: Vec<u32>,

    /// The signature scheme of the key. This must be 1 (Bonsai).
    pub(crate) scheme: u8,

    /// The Bonsai mode of the key: 0 for the regular mode, or 1 for the high-volume mode.
    pub(crate) mode: u8,
}

/// Information about a transparent input within a transaction.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Getters)]
pub struct Input {
    //
    // Transparent effecting data.
    //
    // These are required fields that are part of the final transaction, and are filled in
    // by the Constructor when adding an output.
    //
    #[getset(get = "pub")]
    pub(crate) prevout_txid: [u8; 32],
    #[getset(get = "pub")]
    pub(crate) prevout_index: u32,

    /// The sequence number of this input.
    ///
    /// - This is set by the Constructor.
    /// - If omitted, the sequence number is assumed to be the final sequence number
    ///   (`0xffffffff`).
    #[getset(get = "pub")]
    pub(crate) sequence: Option<u32>,

    /// The minimum Unix timstamp that this input requires to be set as the transaction's
    /// lock time.
    ///
    /// - This is set by the Constructor.
    /// - This must be greater than or equal to 500000000.
    pub(crate) required_time_lock_time: Option<u32>,

    /// The minimum block height that this input requires to be set as the transaction's
    /// lock time.
    ///
    /// - This is set by the Constructor.
    /// - This must be greater than 0 and less than 500000000.
    pub(crate) required_height_lock_time: Option<u32>,

    /// A satisfying witness for the `script_pubkey` of the input being spent.
    ///
    /// This is set by the Spend Finalizer.
    pub(crate) script_sig: Option<Vec<u8>>,

    // These are required by the Transaction Extractor, to derive the shielded sighash
    // needed for computing the binding signatures.
    #[getset(get = "pub")]
    pub(crate) value: u64,
    #[getset(get = "pub")]
    pub(crate) script_pubkey: Vec<u8>,

    /// The script required to spend this output, if it is P2SH.
    ///
    /// Set to `None` if this is a P2PKH output.
    pub(crate) redeem_script: Option<Vec<u8>>,

    /// A map from a pubkey to a signature created by it.
    ///
    /// - Each pubkey should appear in `script_pubkey` or `redeem_script`.
    /// - Each entry is set by a Signer, and should contain an ECDSA signature that is
    ///   valid under the corresponding pubkey.
    /// - These are required by the Spend Finalizer to assemble `script_sig`.
    #[serde_as(as = "BTreeMap<[_; 33], _>")]
    pub(crate) partial_signatures: BTreeMap<[u8; 33], Vec<u8>>,

    /// The sighash type to be used for this input.
    ///
    /// - Signers must use this sighash type to produce their signatures. Signers that
    ///   cannot produce signatures for this sighash type must not provide a signature.
    /// - Spend Finalizers must fail to finalize inputs which have signatures not matching
    ///   this sighash type.
    pub(crate) sighash_type: u8,

    /// A map from a pubkey to the BIP 32 derivation path at which its corresponding
    /// spending key can be found.
    ///
    /// - The pubkeys should appear in `script_pubkey` or `redeem_script`.
    /// - Each entry is set by an Updater.
    /// - Individual entries may be required by a Signer.
    /// - It is not required that the map include entries for all of the used pubkeys.
    ///   In particular, it is not possible to include entries for non-BIP-32 pubkeys.
    #[serde_as(as = "BTreeMap<[_; 33], _>")]
    pub(crate) bip32_derivation: BTreeMap<[u8; 33], Zip32Derivation>,

    /// Mappings of the form `key = RIPEMD160(value)`.
    ///
    /// - These may be used by the Signer to inspect parts of `script_pubkey` or
    ///   `redeem_script`.
    pub(crate) ripemd160_preimages: BTreeMap<[u8; 20], Vec<u8>>,

    /// Mappings of the form `key = SHA256(value)`.
    ///
    /// - These may be used by the Signer to inspect parts of `script_pubkey` or
    ///   `redeem_script`.
    pub(crate) sha256_preimages: BTreeMap<[u8; 32], Vec<u8>>,

    /// Mappings of the form `key = RIPEMD160(SHA256(value))`.
    ///
    /// - These may be used by the Signer to inspect parts of `script_pubkey` or
    ///   `redeem_script`.
    pub(crate) hash160_preimages: BTreeMap<[u8; 20], Vec<u8>>,

    /// Mappings of the form `key = SHA256(SHA256(value))`.
    ///
    /// - These may be used by the Signer to inspect parts of `script_pubkey` or
    ///   `redeem_script`.
    pub(crate) hash256_preimages: BTreeMap<[u8; 32], Vec<u8>>,

    /// Proprietary fields related to the note being spent.
    #[getset(get = "pub")]
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

/// Information about a transparent output within a transaction.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Getters)]
pub struct Output {
    //
    // Transparent effecting data.
    //
    // These are required fields that are part of the final transaction, and are filled in
    // by the Constructor when adding an output.
    //
    #[getset(get = "pub")]
    pub(crate) value: u64,
    #[getset(get = "pub")]
    pub(crate) script_pubkey: Vec<u8>,

    /// The script required to spend this output, if it is P2SH.
    ///
    /// Set to `None` if this is a P2PKH output.
    pub(crate) redeem_script: Option<Vec<u8>>,

    /// A map from a pubkey to the BIP 32 derivation path at which its corresponding
    /// spending key can be found.
    ///
    /// - The pubkeys should appear in `script_pubkey` or `redeem_script`.
    /// - Each entry is set by an Updater.
    /// - Individual entries may be required by a Signer.
    /// - It is not required that the map include entries for all of the used pubkeys.
    ///   In particular, it is not possible to include entries for non-BIP-32 pubkeys.
    #[serde_as(as = "BTreeMap<[_; 33], _>")]
    pub(crate) bip32_derivation: BTreeMap<[u8; 33], Zip32Derivation>,

    /// The user-facing address to which this output is being sent, if any.
    ///
    /// - This is set by an Updater.
    /// - Signers must parse this address (if present) and confirm that it contains
    ///   `recipient` (either directly, or e.g. as a receiver within a Unified Address).
    #[getset(get = "pub")]
    pub(crate) user_address: Option<String>,

    /// Proprietary fields related to the note being spent.
    #[getset(get = "pub")]
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

impl Bundle {
    /// Returns the net value that the inputs and outputs move through the transparent
    /// pool, as a ZIP 248 value pool delta.
    ///
    /// - Preconditions: none.
    /// - Inputs: none.
    /// - Outputs: the total of the legacy and PQ input values, minus the total of the
    ///   legacy and PQ output values. The errors are:
    ///   - [`ValueBalanceError::Output`] if an output value or the total of the output
    ///     values is above `MAX_MONEY`;
    ///   - [`ValueBalanceError::Input`] if the outputs are in range, and an input value
    ///     or the total of the input values is above `MAX_MONEY`.
    /// - Side effects: none.
    pub(crate) fn value_balance(&self) -> Result<ZatBalance, ValueBalanceError> {
        fn total(mut values: impl Iterator<Item = u64>) -> Result<ZatBalance, BalanceError> {
            // `Iterator::try_reduce` is still unstable, so fold explicitly.
            values.try_fold(ZatBalance::zero(), |acc, value| {
                (acc + ZatBalance::from(Zatoshis::from_u64(value)?)).ok_or(BalanceError::Overflow)
            })
        }
        // The outputs come first: an out-of-range output total is a fault of the
        // transaction itself, and it is reported even if the input values are also
        // out of range.
        let outputs = total(
            self.outputs
                .iter()
                .map(|output| output.value)
                .chain(self.pq_outputs.iter().map(|output| output.value)),
        )
        .map_err(|_| ValueBalanceError::Output)?;
        let inputs = total(
            self.inputs
                .iter()
                .map(|input| input.value)
                .chain(self.pq_inputs.iter().map(|input| input.value)),
        )
        .map_err(|_| ValueBalanceError::Input)?;
        // Each total is from 0 to `MAX_MONEY`, so the difference is a valid balance and
        // this error cannot occur.
        (inputs - outputs).ok_or(ValueBalanceError::Input)
    }

    /// Merges this bundle with another.
    ///
    /// Returns `None` if the bundles have conflicting data.
    pub(crate) fn merge(
        mut self,
        other: Self,
        self_global: &Global,
        other_global: &Global,
    ) -> Option<Self> {
        // Destructure `other` to ensure we handle everything.
        let Self {
            mut inputs,
            mut outputs,
            mut pq_inputs,
            mut pq_outputs,
        } = other;

        match (
            self_global.inputs_modifiable(),
            other_global.inputs_modifiable(),
            self.inputs.len().cmp(&inputs.len()),
        ) {
            // Fail if the merge would add inputs to a non-modifiable bundle.
            (false, _, Ordering::Less) | (_, false, Ordering::Greater) => return None,
            // If the other bundle has more inputs than us, move them over; these cannot
            // conflict by construction.
            (true, _, Ordering::Less) => self.inputs.extend(inputs.drain(self.inputs.len()..)),
            // Do nothing otherwise.
            (_, _, Ordering::Equal) | (_, true, Ordering::Greater) => (),
        }

        match (
            self_global.outputs_modifiable(),
            other_global.outputs_modifiable(),
            self.outputs.len().cmp(&outputs.len()),
        ) {
            // Fail if the merge would add outputs to a non-modifiable bundle.
            (false, _, Ordering::Less) | (_, false, Ordering::Greater) => return None,
            // If the other bundle has more outputs than us, move them over; these cannot
            // conflict by construction.
            (true, _, Ordering::Less) => self.outputs.extend(outputs.drain(self.outputs.len()..)),
            // Do nothing otherwise.
            (_, _, Ordering::Equal) | (_, true, Ordering::Greater) => (),
        }

        match (
            self_global.inputs_modifiable(),
            other_global.inputs_modifiable(),
            self.pq_inputs.len().cmp(&pq_inputs.len()),
        ) {
            (false, _, Ordering::Less) | (_, false, Ordering::Greater) => return None,
            (true, _, Ordering::Less) => self
                .pq_inputs
                .extend(pq_inputs.drain(self.pq_inputs.len()..)),
            (_, _, Ordering::Equal) | (_, true, Ordering::Greater) => (),
        }

        match (
            self_global.outputs_modifiable(),
            other_global.outputs_modifiable(),
            self.pq_outputs.len().cmp(&pq_outputs.len()),
        ) {
            (false, _, Ordering::Less) | (_, false, Ordering::Greater) => return None,
            (true, _, Ordering::Less) => self
                .pq_outputs
                .extend(pq_outputs.drain(self.pq_outputs.len()..)),
            (_, _, Ordering::Equal) | (_, true, Ordering::Greater) => (),
        }

        // Leverage the early-exit behaviour of zip to confirm that the remaining data in
        // the other bundle matches this one.
        for (lhs, rhs) in self.inputs.iter_mut().zip(inputs) {
            // Destructure `rhs` to ensure we handle everything.
            let Input {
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
            } = rhs;

            if lhs.prevout_txid != prevout_txid
                || lhs.prevout_index != prevout_index
                || lhs.value != value
                || lhs.script_pubkey != script_pubkey
                || lhs.sighash_type != sighash_type
                || lhs.sequence.unwrap_or(FINAL_SEQUENCE) != sequence.unwrap_or(FINAL_SEQUENCE)
                || lhs.required_time_lock_time != required_time_lock_time
                || lhs.required_height_lock_time != required_height_lock_time
            {
                return None;
            }

            lhs.sequence = lhs.sequence.or(sequence);

            if !(merge_optional(&mut lhs.script_sig, script_sig)
                && merge_optional(&mut lhs.redeem_script, redeem_script)
                && merge_map(&mut lhs.partial_signatures, partial_signatures)
                && merge_map(&mut lhs.bip32_derivation, bip32_derivation)
                && merge_map(&mut lhs.ripemd160_preimages, ripemd160_preimages)
                && merge_map(&mut lhs.sha256_preimages, sha256_preimages)
                && merge_map(&mut lhs.hash160_preimages, hash160_preimages)
                && merge_map(&mut lhs.hash256_preimages, hash256_preimages)
                && merge_map(&mut lhs.proprietary, proprietary))
            {
                return None;
            }
        }

        for (lhs, rhs) in self.outputs.iter_mut().zip(outputs) {
            // Destructure `rhs` to ensure we handle everything.
            let Output {
                value,
                script_pubkey,
                redeem_script,
                bip32_derivation,
                user_address,
                proprietary,
            } = rhs;

            if lhs.value != value || lhs.script_pubkey != script_pubkey {
                return None;
            }

            if !(merge_optional(&mut lhs.redeem_script, redeem_script)
                && merge_map(&mut lhs.bip32_derivation, bip32_derivation)
                && merge_optional(&mut lhs.user_address, user_address)
                && merge_map(&mut lhs.proprietary, proprietary))
            {
                return None;
            }
        }

        for (lhs, rhs) in self.pq_inputs.iter_mut().zip(pq_inputs) {
            let PqInput {
                prevout_txid,
                prevout_index,
                sequence,
                required_time_lock_time,
                required_height_lock_time,
                input_script,
                value,
                format,
                scheme,
                commitment,
                body,
                partial_signatures,
                key_origins,
                proprietary,
            } = rhs;
            if lhs.prevout_txid != prevout_txid
                || lhs.prevout_index != prevout_index
                || lhs.sequence.unwrap_or(FINAL_SEQUENCE) != sequence.unwrap_or(FINAL_SEQUENCE)
                || lhs.required_time_lock_time != required_time_lock_time
                || lhs.required_height_lock_time != required_height_lock_time
                || lhs.value != value
                || lhs.format != format
                || lhs.scheme != scheme
                || lhs.commitment != commitment
            {
                return None;
            }
            lhs.sequence = lhs.sequence.or(sequence);
            if !(merge_optional(&mut lhs.input_script, input_script)
                && merge_optional(&mut lhs.body, body)
                && merge_map(&mut lhs.partial_signatures, partial_signatures)
                && merge_map(&mut lhs.key_origins, key_origins)
                && merge_map(&mut lhs.proprietary, proprietary))
            {
                return None;
            }
        }

        for (lhs, rhs) in self.pq_outputs.iter_mut().zip(pq_outputs) {
            let PqOutput {
                value,
                format,
                scheme,
                commitment,
                body,
                key_origins,
                user_address,
                proprietary,
            } = rhs;
            if lhs.value != value
                || lhs.format != format
                || lhs.scheme != scheme
                || lhs.commitment != commitment
            {
                return None;
            }
            if !(merge_optional(&mut lhs.body, body)
                && merge_map(&mut lhs.key_origins, key_origins)
                && merge_optional(&mut lhs.user_address, user_address)
                && merge_map(&mut lhs.proprietary, proprietary))
            {
                return None;
            }
        }

        Some(self)
    }
}

/// The source of an unrepresentable transparent value balance.
#[derive(Debug)]
pub(crate) enum ValueBalanceError {
    /// The value of a spent coin, or the total of those values, is out of range.
    Input,
    /// The value of an output, or the total of the output values, is out of range.
    Output,
}

#[cfg(feature = "transparent")]
impl Bundle {
    pub(crate) fn into_parsed(
        self,
    ) -> Result<
        transparent::pczt::Bundle<zcash_protocol::value::Zatoshis>,
        transparent::pczt::ParseError,
    > {
        let inputs = self
            .inputs
            .into_iter()
            .map(|input| {
                transparent::pczt::Input::parse(
                    input.prevout_txid,
                    input.prevout_index,
                    input.sequence,
                    input.required_time_lock_time,
                    input.required_height_lock_time,
                    input.script_sig,
                    input.value,
                    input.script_pubkey,
                    input.redeem_script,
                    input.partial_signatures,
                    input.sighash_type,
                    input
                        .bip32_derivation
                        .into_iter()
                        .map(|(k, v)| {
                            transparent::pczt::Bip32Derivation::parse(
                                v.seed_fingerprint,
                                v.derivation_path,
                            )
                            .map(|v| (k, v))
                        })
                        .collect::<Result<_, _>>()?,
                    input.ripemd160_preimages,
                    input.sha256_preimages,
                    input.hash160_preimages,
                    input.hash256_preimages,
                    input.proprietary,
                )
            })
            .collect::<Result<_, _>>()?;

        let outputs = self
            .outputs
            .into_iter()
            .map(|output| {
                transparent::pczt::Output::parse(
                    output.value,
                    output.script_pubkey,
                    output.redeem_script,
                    output
                        .bip32_derivation
                        .into_iter()
                        .map(|(k, v)| {
                            transparent::pczt::Bip32Derivation::parse(
                                v.seed_fingerprint,
                                v.derivation_path,
                            )
                            .map(|v| (k, v))
                        })
                        .collect::<Result<_, _>>()?,
                    output.user_address,
                    output.proprietary,
                )
            })
            .collect::<Result<_, _>>()?;

        let pq_inputs = self
            .pq_inputs
            .into_iter()
            .map(|input| {
                transparent::pczt::PqInput::parse(
                    input.prevout_txid,
                    input.prevout_index,
                    input.sequence,
                    input.required_time_lock_time,
                    input.required_height_lock_time,
                    input.input_script,
                    input.value,
                    input.format,
                    input.scheme,
                    input.commitment,
                    input.body,
                    input.partial_signatures,
                    input
                        .key_origins
                        .into_iter()
                        .map(|(k, v)| (k, v.to_parsed()))
                        .collect(),
                    input.proprietary,
                )
            })
            .collect::<Result<_, _>>()?;

        let pq_outputs = self
            .pq_outputs
            .into_iter()
            .map(|output| {
                transparent::pczt::PqOutput::parse(
                    output.value,
                    output.format,
                    output.scheme,
                    output.commitment,
                    output.body,
                    output
                        .key_origins
                        .into_iter()
                        .map(|(k, v)| (k, v.to_parsed()))
                        .collect(),
                    output.user_address,
                    output.proprietary,
                )
            })
            .collect::<Result<_, _>>()?;

        transparent::pczt::Bundle::parse_with_pq(inputs, outputs, pq_inputs, pq_outputs)
    }

    pub(crate) fn serialize_from(
        bundle: transparent::pczt::Bundle<zcash_protocol::value::Zatoshis>,
    ) -> Self {
        let inputs = bundle
            .inputs()
            .iter()
            .map(|input| Input {
                prevout_txid: *input.prevout_txid(),
                prevout_index: *input.prevout_index(),
                sequence: *input.sequence(),
                required_time_lock_time: *input.required_time_lock_time(),
                required_height_lock_time: *input.required_height_lock_time(),
                script_sig: input
                    .script_sig()
                    .as_ref()
                    .map(|script_sig| script_sig.to_bytes()),
                value: input.value().into_u64(),
                script_pubkey: input.script_pubkey().to_bytes(),
                redeem_script: input
                    .redeem_script()
                    .as_ref()
                    .map(|redeem_script| redeem_script.to_bytes()),
                partial_signatures: input.partial_signatures().clone(),
                sighash_type: input.sighash_type().encode(),
                bip32_derivation: input
                    .bip32_derivation()
                    .iter()
                    .map(|(k, v)| {
                        (
                            *k,
                            Zip32Derivation {
                                seed_fingerprint: *v.seed_fingerprint(),
                                derivation_path: v
                                    .derivation_path()
                                    .iter()
                                    .copied()
                                    .map(u32::from)
                                    .collect(),
                            },
                        )
                    })
                    .collect(),
                ripemd160_preimages: input.ripemd160_preimages().clone(),
                sha256_preimages: input.sha256_preimages().clone(),
                hash160_preimages: input.hash160_preimages().clone(),
                hash256_preimages: input.hash256_preimages().clone(),
                proprietary: input.proprietary().clone(),
            })
            .collect();

        let outputs = bundle
            .outputs()
            .iter()
            .map(|output| Output {
                value: output.value().into_u64(),
                script_pubkey: output.script_pubkey().to_bytes(),
                redeem_script: output
                    .redeem_script()
                    .as_ref()
                    .map(|redeem_script| redeem_script.to_bytes()),
                bip32_derivation: output
                    .bip32_derivation()
                    .iter()
                    .map(|(k, v)| {
                        (
                            *k,
                            Zip32Derivation {
                                seed_fingerprint: *v.seed_fingerprint(),
                                derivation_path: v
                                    .derivation_path()
                                    .iter()
                                    .copied()
                                    .map(u32::from)
                                    .collect(),
                            },
                        )
                    })
                    .collect(),
                user_address: output.user_address().clone(),
                proprietary: output.proprietary().clone(),
            })
            .collect();

        let pq_inputs = bundle
            .pq_inputs()
            .iter()
            .map(|input| PqInput {
                prevout_txid: *input.prevout_txid(),
                prevout_index: *input.prevout_index(),
                sequence: *input.sequence(),
                required_time_lock_time: *input.required_time_lock_time(),
                required_height_lock_time: *input.required_height_lock_time(),
                input_script: input.input_script().clone(),
                value: input.value().into_u64(),
                format: input.format().to_byte(),
                scheme: input.scheme().to_byte(),
                commitment: *input.commitment().as_bytes(),
                body: input.body().clone(),
                partial_signatures: input.partial_signatures().clone(),
                key_origins: input
                    .key_origins()
                    .iter()
                    .map(|(k, v)| (*k, PqKeyOrigin::serialize_from(v)))
                    .collect(),
                proprietary: input.proprietary().clone(),
            })
            .collect();

        let pq_outputs = bundle
            .pq_outputs()
            .iter()
            .map(|output| PqOutput {
                value: output.value().into_u64(),
                format: output.format().to_byte(),
                scheme: output.scheme().to_byte(),
                commitment: *output.commitment().as_bytes(),
                body: output.body().clone(),
                key_origins: output
                    .key_origins()
                    .iter()
                    .map(|(k, v)| (*k, PqKeyOrigin::serialize_from(v)))
                    .collect(),
                user_address: output.user_address().clone(),
                proprietary: output.proprietary().clone(),
            })
            .collect();

        Self {
            inputs,
            outputs,
            pq_inputs,
            pq_outputs,
        }
    }
}

#[cfg(feature = "transparent")]
impl PqKeyOrigin {
    /// Returns this key origin as the type that `zcash_transparent` defines.
    pub(crate) fn to_parsed(&self) -> transparent::pczt::PqKeyOrigin {
        transparent::pczt::PqKeyOrigin::parse(
            self.seed_fingerprint,
            self.zip_number,
            self.path.clone(),
            self.scheme,
            self.mode,
        )
    }

    #[cfg(feature = "transparent")]
    pub(crate) fn serialize_from(origin: &transparent::pczt::PqKeyOrigin) -> Self {
        Self {
            seed_fingerprint: *origin.seed_fingerprint(),
            zip_number: *origin.zip_number(),
            path: origin.path().clone(),
            scheme: *origin.scheme(),
            mode: *origin.mode(),
        }
    }
}

#[cfg(feature = "transparent")]
impl From<transparent::pczt::PqKeyOrigin> for PqKeyOrigin {
    fn from(origin: transparent::pczt::PqKeyOrigin) -> Self {
        Self::serialize_from(&origin)
    }
}

/// Shared fixtures and proptest strategies for transparent PCZT data.
#[cfg(test)]
pub(crate) mod testing {
    use alloc::{
        collections::{BTreeMap, BTreeSet},
        vec::Vec,
    };

    use ::transparent::bundle::testing::arb_outpoint;
    use proptest::{collection, option, prelude::*};
    use zcash_protocol::value::Zatoshis;

    use super::{Bundle, FINAL_SEQUENCE, Input, Output, PqInput, PqOutput};
    use crate::common::testing::{
        MAX_BYTES, MAX_ENTRIES, arb_bytes, arb_derivations, arb_proprietary,
    };

    /// The output length of RIPEMD-160 and of HASH160.
    const HASH160_LEN: usize = 20;
    /// The output length of SHA-256 and of HASH256.
    const HASH256_LEN: usize = 32;

    /// An unsigned PQ input of `value` that spends the output `prevout_index` of a filler
    /// transaction, with a filler commitment.
    pub(crate) fn pq_input(value: Zatoshis, prevout_index: u32) -> PqInput {
        PqInput {
            prevout_txid: [1; 32],
            prevout_index,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            input_script: None,
            value: value.into_u64(),
            format: 0,
            scheme: 1,
            commitment: [2; 32],
            body: None,
            partial_signatures: BTreeMap::new(),
            key_origins: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        }
    }

    /// A PQ output of `value` with a filler commitment.
    pub(crate) fn pq_output(value: Zatoshis) -> PqOutput {
        PqOutput {
            value: value.into_u64(),
            format: 0,
            scheme: 1,
            commitment: [2; 32],
            body: None,
            key_origins: BTreeMap::new(),
            user_address: None,
            proprietary: BTreeMap::new(),
        }
    }

    /// A preimage map keyed by an `N`-byte hash.
    fn arb_preimages<const N: usize>() -> impl Strategy<Value = BTreeMap<[u8; N], Vec<u8>>> {
        collection::btree_map(
            prop::array::uniform(any::<u8>()),
            arb_bytes(),
            0..=MAX_ENTRIES,
        )
    }

    /// A sequence number, drawing the final sequence number (which an absent field
    /// means) as often as absence or any other value.
    fn arb_sequence() -> impl Strategy<Value = Option<u32>> {
        prop_oneof![
            Just(None),
            Just(Some(FINAL_SEQUENCE)),
            any::<u32>().prop_map(Some)
        ]
    }

    /// An input spending `outpoint`, with every other field arbitrary.
    pub(crate) fn arb_input(outpoint: ([u8; 32], u32)) -> impl Strategy<Value = Input> {
        (
            (
                arb_sequence(),
                option::of(any::<u32>()),
                option::of(any::<u32>()),
                option::of(arb_bytes()),
                any::<u64>(),
                arb_bytes(),
                option::of(arb_bytes()),
            ),
            (
                collection::btree_map(
                    prop::array::uniform(any::<u8>()),
                    arb_bytes(),
                    0..=MAX_ENTRIES,
                ),
                any::<u8>(),
                arb_derivations(),
                arb_preimages::<HASH160_LEN>(),
                arb_preimages::<HASH256_LEN>(),
                arb_preimages::<HASH160_LEN>(),
                arb_preimages::<HASH256_LEN>(),
                arb_proprietary(),
            ),
        )
            .prop_map(
                move |(
                    (
                        sequence,
                        required_time_lock_time,
                        required_height_lock_time,
                        script_sig,
                        value,
                        script_pubkey,
                        redeem_script,
                    ),
                    (
                        partial_signatures,
                        sighash_type,
                        bip32_derivation,
                        ripemd160_preimages,
                        sha256_preimages,
                        hash160_preimages,
                        hash256_preimages,
                        proprietary,
                    ),
                )| Input {
                    prevout_txid: outpoint.0,
                    prevout_index: outpoint.1,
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
                },
            )
    }

    /// An output with every field arbitrary.
    pub(crate) fn arb_output() -> impl Strategy<Value = Output> {
        (
            any::<u64>(),
            arb_bytes(),
            option::of(arb_bytes()),
            arb_derivations(),
            option::of(collection::vec(any::<char>(), 0..=MAX_BYTES)),
            arb_proprietary(),
        )
            .prop_map(
                |(
                    value,
                    script_pubkey,
                    redeem_script,
                    bip32_derivation,
                    user_address,
                    proprietary,
                )| {
                    Output {
                        value,
                        script_pubkey,
                        redeem_script,
                        bip32_derivation,
                        user_address: user_address.map(|chars| chars.into_iter().collect()),
                        proprietary,
                    }
                },
            )
    }

    /// Fixtures for the tests that sign or finalize a transparent P2PKH input.
    #[cfg(feature = "spend-finalizer")]
    pub(crate) mod p2pkh {
        use alloc::{collections::BTreeMap, vec};

        use ::transparent::sighash::{SighashPolicy, SighashType};
        use ripemd::Ripemd160;
        use secp256k1::{PublicKey, SecretKey};
        use sha2::{Digest, Sha256};
        use zcash_protocol::value::Zatoshis;

        use super::{HASH160_LEN, Input, Output};

        /// The value of a [`p2pkh_input`].
        pub(crate) const P2PKH_INPUT_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000);
        /// The value of a [`spendable_output`].
        pub(crate) const SPENDABLE_OUTPUT_VALUE: Zatoshis = Zatoshis::const_from_u64(500);

        /// The key that can spend a [`p2pkh_input`].
        pub(crate) fn p2pkh_secret_key() -> SecretKey {
            SecretKey::from_secret_bytes([1; 32]).unwrap()
        }

        /// The HASH160 of the encoding of `pubkey`.
        pub(crate) fn pubkey_hash(pubkey: &PublicKey) -> [u8; HASH160_LEN] {
            Ripemd160::digest(Sha256::digest(pubkey.serialize())).into()
        }

        /// An unsigned P2PKH input of [`P2PKH_INPUT_VALUE`] that [`p2pkh_secret_key`] can spend.
        pub(crate) fn p2pkh_input(sighash_type: SighashType) -> Input {
            let hash160 = pubkey_hash(&p2pkh_secret_key().public_key());
            let mut script_pubkey = vec![0x76, 0xa9, 0x14];
            script_pubkey.extend_from_slice(&hash160);
            script_pubkey.extend_from_slice(&[0x88, 0xac]);

            Input {
                prevout_txid: [1; 32],
                prevout_index: 0,
                sequence: None,
                required_time_lock_time: None,
                required_height_lock_time: None,
                script_sig: None,
                value: P2PKH_INPUT_VALUE.into_u64(),
                script_pubkey,
                redeem_script: None,
                partial_signatures: BTreeMap::new(),
                sighash_type: sighash_type.encode(),
                bip32_derivation: BTreeMap::new(),
                ripemd160_preimages: BTreeMap::new(),
                sha256_preimages: BTreeMap::new(),
                hash160_preimages: BTreeMap::new(),
                hash256_preimages: BTreeMap::new(),
                proprietary: BTreeMap::new(),
            }
        }

        /// A [`p2pkh_input`] with a partial signature of placeholder bytes, which the Spend
        /// Finalizer does not verify.
        pub(crate) fn signed_p2pkh_input(sighash_type: SighashType) -> Input {
            let pubkey = p2pkh_secret_key().public_key().serialize();
            // 64 signature bytes plus the sighash type byte.
            let mut signature = vec![0xab; 64];
            signature.push(sighash_type.encode());

            Input {
                partial_signatures: BTreeMap::from([(pubkey, signature)]),
                ..p2pkh_input(sighash_type)
            }
        }

        /// An output of [`SPENDABLE_OUTPUT_VALUE`] whose script is `OP_1`.
        pub(crate) fn spendable_output() -> Output {
            Output {
                value: SPENDABLE_OUTPUT_VALUE.into_u64(),
                script_pubkey: vec![0x51],
                redeem_script: None,
                bip32_derivation: BTreeMap::new(),
                user_address: None,
                proprietary: BTreeMap::new(),
            }
        }

        /// A policy excluding `ALL`, built on top of the empty policy.
        pub(crate) fn non_all_policy() -> SighashPolicy {
            SighashPolicy::EMPTY.permitting(SighashType::NONE)
        }
    }

    /// A bundle whose inputs spend pairwise distinct outpoints, as every role requires.
    pub(crate) fn arb_bundle() -> impl Strategy<Value = Bundle> {
        (
            collection::btree_set(
                arb_outpoint().prop_map(|outpoint| (*outpoint.hash(), outpoint.n())),
                0..=MAX_ENTRIES,
            ),
            collection::vec(arb_output(), 0..=MAX_ENTRIES),
        )
            .prop_flat_map(|(outpoints, outputs): (BTreeSet<_>, _)| {
                (
                    outpoints
                        .into_iter()
                        .map(arb_input)
                        .collect::<Vec<_>>()
                        .prop_shuffle(),
                    Just(outputs),
                )
            })
            .prop_map(|(inputs, outputs)| Bundle {
                inputs,
                outputs,
                pq_inputs: Vec::new(),
                pq_outputs: Vec::new(),
            })
    }
}

#[cfg(test)]
mod balance_tests {
    use alloc::{collections::BTreeMap, vec};

    use zcash_protocol::value::MAX_MONEY;

    use super::{Bundle, Input, Output, PqInput, PqOutput};

    #[test]
    fn mixed_legacy_and_pq_values_count_once_and_remain_bounded() {
        let mut bundle = Bundle {
            inputs: vec![Input {
                prevout_txid: [1; 32],
                prevout_index: 0,
                sequence: None,
                required_time_lock_time: None,
                required_height_lock_time: None,
                script_sig: None,
                value: 20,
                script_pubkey: vec![],
                redeem_script: None,
                partial_signatures: BTreeMap::new(),
                sighash_type: 1,
                bip32_derivation: BTreeMap::new(),
                ripemd160_preimages: BTreeMap::new(),
                sha256_preimages: BTreeMap::new(),
                hash160_preimages: BTreeMap::new(),
                hash256_preimages: BTreeMap::new(),
                proprietary: BTreeMap::new(),
            }],
            outputs: vec![Output {
                value: 5,
                script_pubkey: vec![],
                redeem_script: None,
                bip32_derivation: BTreeMap::new(),
                user_address: None,
                proprietary: BTreeMap::new(),
            }],
            pq_inputs: vec![PqInput {
                prevout_txid: [2; 32],
                prevout_index: 1,
                sequence: None,
                required_time_lock_time: None,
                required_height_lock_time: None,
                input_script: None,
                value: 40,
                format: 0,
                scheme: 1,
                commitment: [3; 32],
                body: None,
                partial_signatures: BTreeMap::new(),
                key_origins: BTreeMap::new(),
                proprietary: BTreeMap::new(),
            }],
            pq_outputs: vec![PqOutput {
                value: 15,
                format: 0,
                scheme: 1,
                commitment: [4; 32],
                body: None,
                key_origins: BTreeMap::new(),
                user_address: None,
                proprietary: BTreeMap::new(),
            }],
        };
        assert_eq!(i64::from(bundle.value_balance().unwrap()), 40);

        let corruptions: [fn(&mut Bundle); 4] = [
            |bundle: &mut Bundle| bundle.inputs[0].value = MAX_MONEY + 1,
            |bundle: &mut Bundle| bundle.outputs[0].value = MAX_MONEY + 1,
            |bundle: &mut Bundle| bundle.pq_inputs[0].value = MAX_MONEY + 1,
            |bundle: &mut Bundle| bundle.pq_outputs[0].value = MAX_MONEY + 1,
        ];
        for corrupt in corruptions {
            let mut invalid = bundle.clone();
            corrupt(&mut invalid);
            assert!(invalid.value_balance().is_err());
        }
        bundle.pq_inputs[0].value = MAX_MONEY;
        assert!(bundle.value_balance().is_err());
    }
}
