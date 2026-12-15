//! PCZT support for transparent Zcash.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use bip32::ChildNumber;
use getset::Getters;
use zcash_script::script;

use crate::bundle::pq::bonsai;
use crate::sighash::SighashType;

mod parse;
pub use parse::ParseError;

mod verify;
pub use verify::VerifyError;
#[cfg(feature = "pq-verification")]
pub use verify::{PqMetadataError, verify_pq_metadata};

mod updater;
pub use updater::{InputUpdater, OutputUpdater, Updater, UpdaterError};
#[cfg(feature = "pq-verification")]
pub use updater::{PqInputUpdater, PqOutputUpdater, pq_key_in_body, supported_pq_coin};

#[cfg(feature = "transparent-inputs")]
mod signer;
#[cfg(feature = "transparent-inputs")]
pub use signer::{SignatureStatus, SignatureStatusError, SignerError};

mod spend_finalizer;
#[cfg(feature = "pq-verification")]
pub use spend_finalizer::PqSignatureStatus;
pub use spend_finalizer::SpendFinalizerError;

mod tx_extractor;
pub use tx_extractor::{TxExtractorError, Unbound};

/// PCZT fields that are specific to producing the transaction's transparent bundle (if
/// any).
///
/// This struct is for representing Sapling in a partially-created transaction. If you
/// have a fully-created transaction, use [the regular `Bundle` struct].
///
/// [the regular `Bundle` struct]: crate::bundle::Bundle
#[derive(Debug, Getters)]
#[getset(get = "pub")]
pub struct Bundle<V> {
    /// The transparent inputs in this bundle.
    ///
    /// Entries are added by the Constructor, and modified by an Updater, IO Finalizer,
    /// Signer, Combiner, or Spend Finalizer.
    pub(crate) inputs: Vec<Input<V>>,

    /// The transparent outputs in this bundle.
    ///
    /// Entries are added by the Constructor, and modified by an Updater, IO Finalizer,
    /// Signer, Combiner, or Spend Finalizer.
    pub(crate) outputs: Vec<Output<V>>,
    /// Post-quantum transparent inputs in transaction order.
    pub(crate) pq_inputs: Vec<PqInput<V>>,
    /// Post-quantum transparent outputs in transaction order.
    pub(crate) pq_outputs: Vec<PqOutput<V>>,
}

impl<V> Bundle<V> {
    /// Returns a mutable reference to the inputs in this bundle.
    ///
    /// This is used by Signers to apply signatures with `Input::sign`.
    pub fn inputs_mut(&mut self) -> &mut [Input<V>] {
        &mut self.inputs
    }

    /// Returns mutable post-quantum inputs for signing or finalization.
    pub fn pq_inputs_mut(&mut self) -> &mut [PqInput<V>] {
        &mut self.pq_inputs
    }

    /// Returns mutable post-quantum outputs for updating.
    pub fn pq_outputs_mut(&mut self) -> &mut [PqOutput<V>] {
        &mut self.pq_outputs
    }
}

/// PCZT information for an input spending a post-quantum transparent coin.
#[derive(Debug, Getters)]
#[getset(get = "pub")]
pub struct PqInput<V> {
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

    /// The value of the PQ coin being spent.
    ///
    /// This is set by the Constructor.
    pub(crate) value: V,

    /// The format of the PQ coin being spent.
    ///
    /// This is set by the Constructor.
    pub(crate) format: crate::bundle::pq::Format,

    /// The signature scheme of the PQ coin being spent.
    ///
    /// This is set by the Constructor.
    pub(crate) scheme: crate::bundle::pq::Scheme,

    /// The commitment of the PQ coin being spent to its body.
    ///
    /// This is set by the Constructor.
    pub(crate) commitment: crate::bundle::pq::Commitment,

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
    pub(crate) partial_signatures:
        BTreeMap<[u8; bonsai::PUBLIC_KEY_BYTES], [u8; bonsai::SIGNATURE_BYTES]>,

    /// A map from a Bonsai public key to the key origin from which a Signer can derive
    /// the corresponding private key.
    ///
    /// - The public keys should appear in `body`.
    /// - Each entry is set by an Updater.
    /// - Individual entries may be required by a Signer.
    /// - The map does not need an entry for every public key in `body`.
    pub(crate) key_origins: BTreeMap<[u8; bonsai::PUBLIC_KEY_BYTES], PqKeyOrigin>,

    /// Proprietary fields related to the PQ coin being spent.
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

/// PCZT information for a post-quantum transparent output.
#[derive(Debug, Getters)]
#[getset(get = "pub")]
pub struct PqOutput<V> {
    /// The value of the output.
    ///
    /// This is set by the Constructor.
    pub(crate) value: V,

    /// The format of the output.
    ///
    /// This is set by the Constructor.
    pub(crate) format: crate::bundle::pq::Format,

    /// The signature scheme of the output.
    ///
    /// This is set by the Constructor.
    pub(crate) scheme: crate::bundle::pq::Scheme,

    /// The commitment of the output to its body.
    ///
    /// This is set by the Constructor.
    pub(crate) commitment: crate::bundle::pq::Commitment,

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
    /// - The public keys should appear in `body`.
    /// - Each entry is set by an Updater.
    /// - The map does not need an entry for every public key in `body`.
    pub(crate) key_origins: BTreeMap<[u8; bonsai::PUBLIC_KEY_BYTES], PqKeyOrigin>,

    /// The user-facing address to which this output is being sent, if any.
    ///
    /// - This is set by an Updater.
    /// - Signers must parse this address (if present) and confirm that it contains a PQ
    ///   receiver whose scheme and commitment are equal to `scheme` and `commitment`.
    pub(crate) user_address: Option<String>,

    /// Proprietary fields related to the PQ output being created.
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

/// The seed fingerprint and the ZIP 32 registered derivation path of a Bonsai key.
///
/// The path is `m_pq / zip_number' / path[0]' / … / (path[n-1]', [scheme, mode])`, where
/// `m_pq` is the key that ZIP 32 registered key derivation computes from the seed and a
/// context string. The ZIP that has the number `zip_number` names the context string.
/// Every element is hardened, and the last element has the tag `[scheme, mode]`. The
/// values in `path` are unhardened.
///
/// The first element of `path` is the SLIP 44 coin type, and the last element is the key
/// index. The ZIP that has the number `zip_number` specifies the elements between them.
///
/// `PqKeyOrigin::parse` accepts an origin that breaks these rules. A caller checks the
/// rules that do not depend on `zip_number` with `PqKeyOrigin::check`, which the
/// `pq-verification` feature enables.
#[derive(Clone, Debug, Getters, PartialEq, Eq)]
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

    /// The unhardened path elements from coin type to key index.
    pub(crate) path: Vec<u32>,

    /// The byte of the signature scheme. This is 1 for Bonsai.
    pub(crate) scheme: u8,

    /// The Bonsai mode of the key: 0 for the regular mode, or 1 for the high-volume mode.
    pub(crate) mode: u8,
}

/// The fewest elements that the `path` of a valid [`PqKeyOrigin`] can have: the coin type
/// and the key index. `PqKeyOrigin::check` returns `false` for a shorter path.
pub const MIN_PQ_KEY_PATH_ELEMENTS: usize = 2;

/// The most elements that the `path` of a valid [`PqKeyOrigin`] can have, as the draft of
/// ZIP 374 specifies. The longest path that a ZIP defines today has 5 elements.
/// `PqKeyOrigin::check` returns `false` for a longer path. `PqKeyOrigin::parse` accepts a
/// path of any length.
pub const MAX_PQ_KEY_PATH_ELEMENTS: usize = 8;

/// Information about a transparent spend within a transaction.
///
/// This struct is for representing transparent spends in a partially-created transaction.
/// If you have a fully-created transaction, use [the regular `TxIn` struct].
///
/// [the regular `TxIn` struct]: crate::bundle::TxIn
#[derive(Debug, Getters)]
#[getset(get = "pub")]
pub struct Input<V> {
    /// The ID of the previous transaction containing the transparent coin being spent by
    /// this input, in internal byte order. That is the reverse of its displayed hex form.
    pub(crate) prevout_txid: [u8; 32],

    /// The index of the entry in the `vout` field of the previous transaction containing
    /// the transparent coin being spent by this input.
    pub(crate) prevout_index: u32,

    /// The sequence number of this input.
    ///
    /// - This is set by the Constructor.
    /// - If omitted, the sequence number is assumed to be the final sequence number
    ///   (`0xffffffff`).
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
    pub(crate) script_sig: Option<script::Sig>,

    /// The value of the input being spent.
    ///
    /// - This is set by the Constructor.
    /// - This is required by the IO Finalizer and Transaction Extractor, to derive the
    ///   shielded sighash needed for computing the binding signatures.
    pub(crate) value: V,

    /// The `script_pubkey` of the input being spent.
    ///
    /// - This is set by the Constructor.
    /// - This is required by the IO Finalizer and Transaction Extractor, to derive the
    ///   shielded sighash needed for computing the binding signatures.
    pub(crate) script_pubkey: script::FromChain,

    /// The script required to spend this output, if it is P2SH.
    ///
    /// Set to `None` if this is a P2PKH output.
    pub(crate) redeem_script: Option<script::FromChain>,

    /// A map from a pubkey to a signature created by it.
    ///
    /// - Each pubkey should appear in `script_pubkey` or `redeem_script`.
    /// - Each entry is set by a Signer, and should contain an ECDSA signature that is
    ///   valid under the corresponding pubkey.
    /// - These are required by the Spend Finalizer to assemble `script_sig`.
    pub(crate) partial_signatures: BTreeMap<[u8; 33], Vec<u8>>,

    /// The sighash type to be used for this input.
    ///
    /// - Signers must use this sighash type to produce their signatures. Signers that
    ///   cannot produce signatures for this sighash type must not provide a signature.
    /// - Spend Finalizers must fail to finalize inputs which have signatures that do not
    ///   match this sighash type.
    pub(crate) sighash_type: SighashType,

    /// A map from a pubkey to the BIP 32 derivation path at which its corresponding
    /// spending key can be found.
    ///
    /// - The pubkeys should appear in `script_pubkey` or `redeem_script`.
    /// - Each entry is set by an Updater.
    /// - Individual entries may be required by a Signer.
    /// - It is not required that the map include entries for all of the used pubkeys.
    ///   In particular, it is not possible to include entries for non-BIP-32 pubkeys.
    pub(crate) bip32_derivation: BTreeMap<[u8; 33], Bip32Derivation>,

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

    /// Proprietary fields related to the transparent coin being spent.
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

/// Information about a transparent output within a transaction.
///
/// This struct is for representing transparent outputs in a partially-created
/// transaction. If you have a fully-created transaction, use
/// [the regular `TxOut` struct].
///
/// [the regular `TxOut` struct]: crate::bundle::TxOut
#[derive(Debug, Getters)]
#[getset(get = "pub")]
pub struct Output<V> {
    /// The value of the output.
    pub(crate) value: V,

    /// The script constraining how spending of this output must be authorized.
    pub(crate) script_pubkey: script::PubKey,

    /// The script required to spend this output, if it is P2SH.
    ///
    /// Set to `None` if this is a P2PKH output, or a P2SH with an unknown redeem script.
    pub(crate) redeem_script: Option<script::Redeem>,

    /// A map from a pubkey to the BIP 32 derivation path at which its corresponding
    /// spending key can be found.
    ///
    /// - The pubkeys should appear in `script_pubkey` or `redeem_script`.
    /// - Each entry is set by an Updater.
    /// - Individual entries may be required by a Signer.
    /// - It is not required that the map include entries for all of the used pubkeys.
    ///   In particular, it is not possible to include entries for non-BIP-32 pubkeys.
    pub(crate) bip32_derivation: BTreeMap<[u8; 33], Bip32Derivation>,

    /// The user-facing address to which this output is being sent, if any.
    ///
    /// - This is set by an Updater.
    /// - Signers must parse this address (if present) and confirm that it contains
    ///   `recipient` (either directly, or e.g. as a receiver within a Unified Address).
    pub(crate) user_address: Option<String>,

    /// Proprietary fields related to the transparent coin being created.
    pub(crate) proprietary: BTreeMap<String, Vec<u8>>,
}

/// The BIP 32 derivation path at which a key can be found.
#[derive(Debug, Getters, PartialEq, Eq)]
#[getset(get = "pub")]
pub struct Bip32Derivation {
    /// The [ZIP 32 seed fingerprint](https://zips.z.cash/zip-0032#seed-fingerprints).
    seed_fingerprint: [u8; 32],

    /// The sequence of indices corresponding to the HD path.
    derivation_path: Vec<ChildNumber>,
}

#[cfg(test)]
pub(crate) mod testing {
    //! Helpers shared between the tests of this module's submodules.

    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    use zcash_script::{
        pattern,
        script::{self, Evaluable},
    };

    use crate::{address::TransparentAddress, sighash::SighashType, util::hash160};

    use super::Input;

    /// The value of the coin that [`input`] spends. Its value is arbitrary.
    pub(crate) const INPUT_VALUE: u64 = 1_000_000;

    /// The P2PKH `script_pubkey` paying to `pubkey`.
    pub(crate) fn p2pkh(pubkey: &[u8; 33]) -> script::FromChain {
        TransparentAddress::PublicKeyHash(hash160::hash(pubkey))
            .script()
            .weaken()
    }

    /// The P2SH `script_pubkey` committing to `redeem_script`.
    pub(crate) fn p2sh(redeem_script: &script::FromChain) -> script::FromChain {
        TransparentAddress::ScriptHash(hash160::hash(&redeem_script.to_bytes()))
            .script()
            .weaken()
    }

    /// A bare `required`-of-`pubkeys.len()` P2MS script.
    pub(crate) fn p2ms(required: u8, pubkeys: &[&[u8; 33]]) -> script::FromChain {
        let pubkeys = pubkeys.iter().map(|pubkey| &pubkey[..]).collect::<Vec<_>>();
        script::Component(pattern::check_multisig(required, &pubkeys, false).expect("valid"))
            .weaken()
    }

    /// A bare P2PK script.
    ///
    /// Only the Signer supports these, and it is compiled only with
    /// `transparent-inputs`.
    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn p2pk(pubkey: &[u8; 33]) -> script::FromChain {
        script::Component(pattern::pay_to_pubkey(pubkey).expect("valid").to_vec()).weaken()
    }

    /// An input spending a coin with the given script, carrying no signatures.
    pub(crate) fn input(
        script_pubkey: script::FromChain,
        redeem_script: Option<script::FromChain>,
        sighash_type: SighashType,
    ) -> Input<u64> {
        Input {
            prevout_txid: [0; 32],
            prevout_index: 0,
            sequence: None,
            required_time_lock_time: None,
            required_height_lock_time: None,
            script_sig: None,
            value: INPUT_VALUE,
            script_pubkey,
            redeem_script,
            partial_signatures: BTreeMap::new(),
            sighash_type,
            bip32_derivation: BTreeMap::new(),
            ripemd160_preimages: BTreeMap::new(),
            sha256_preimages: BTreeMap::new(),
            hash160_preimages: BTreeMap::new(),
            hash256_preimages: BTreeMap::new(),
            proprietary: BTreeMap::new(),
        }
    }
}
