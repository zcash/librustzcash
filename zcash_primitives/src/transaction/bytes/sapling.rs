//! Byte-level Sapling bundle representations.

use alloc::vec::Vec;
use core::{borrow::Borrow, fmt, num::NonZeroU8};

#[cfg(feature = "sapling")]
use ::sapling::bundle::{Authorized, Bundle, GrothProofBytes, OutputDescription, SpendDescription};
use corez::io::{self, Read, Write};
#[cfg(feature = "sapling")]
use ff::PrimeField;
use zcash_encoding::{Array, CompactSize, Vector};
#[cfg(feature = "sapling")]
use zcash_protocol::value::ZatBalance;

use crate::transaction::components::GROTH_PROOF_SIZE;

use super::{read_array, read_fixed, read_vector, v7::PayloadCounter};

/// The size in bytes of a Sapling value commitment.
const VALUE_COMMITMENT_SIZE: usize = 32;
/// The size in bytes of a Sapling nullifier.
const NULLIFIER_SIZE: usize = 32;
/// The size in bytes of a Sapling randomized validating key.
const RK_SIZE: usize = 32;
/// The size in bytes of a Sapling anchor.
const ANCHOR_SIZE: usize = 32;
/// The size in bytes of a Sapling extracted note commitment.
const CMU_SIZE: usize = 32;
/// The size in bytes of a Sapling ephemeral key.
const EPHEMERAL_KEY_SIZE: usize = 32;
/// The size in bytes of a Sapling encrypted note ciphertext.
const ENC_CIPHERTEXT_SIZE: usize = 580;
/// The size in bytes of a Sapling encrypted outgoing ciphertext.
const OUT_CIPHERTEXT_SIZE: usize = 80;
/// The size in bytes of a Sapling spend authorization signature.
const SPEND_AUTH_SIG_SIZE: usize = 64;
/// The size in bytes of a Sapling binding signature.
const BINDING_SIG_SIZE: usize = 64;
/// The `sighashVariant` byte of [ZIP 248] sighash variant 0.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248#sighash-variants
const SIGHASH_VARIANT_0: u8 = 0x00;

/// A Sapling spend description's effecting data.
///
/// This is the `SaplingSpendEffecting` encoding used by version 5 and later
/// transactions: the value commitment, nullifier, and randomized validating
/// key. The anchor, proof, and spend authorization signature are authorizing
/// data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaplingSpendBytes {
    cv: [u8; VALUE_COMMITMENT_SIZE],
    nullifier: [u8; NULLIFIER_SIZE],
    rk: [u8; RK_SIZE],
}

impl SaplingSpendBytes {
    /// Constructs a spend's effecting data from its wire fields.
    pub fn from_parts(
        cv: [u8; VALUE_COMMITMENT_SIZE],
        nullifier: [u8; NULLIFIER_SIZE],
        rk: [u8; RK_SIZE],
    ) -> Self {
        Self { cv, nullifier, rk }
    }

    /// Returns the value commitment.
    pub fn cv(&self) -> &[u8; VALUE_COMMITMENT_SIZE] {
        &self.cv
    }

    /// Returns the nullifier.
    pub fn nullifier(&self) -> &[u8; NULLIFIER_SIZE] {
        &self.nullifier
    }

    /// Returns the randomized validating key.
    pub fn rk(&self) -> &[u8; RK_SIZE] {
        &self.rk
    }

    /// Reads a spend's effecting data.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        Ok(Self {
            cv: read_fixed::<VALUE_COMMITMENT_SIZE, _>(&mut reader)?,
            nullifier: read_fixed::<NULLIFIER_SIZE, _>(&mut reader)?,
            rk: read_fixed::<RK_SIZE, _>(&mut reader)?,
        })
    }

    /// Writes a spend's effecting data.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_all(&self.cv)?;
        writer.write_all(&self.nullifier)?;
        writer.write_all(&self.rk)
    }

    /// Constructs a spend's effecting data from a version 5 Sapling spend.
    #[cfg(feature = "sapling")]
    pub(crate) fn from_spend_v5(spend: &SpendDescription<Authorized>) -> Self {
        Self {
            cv: spend.cv().to_bytes(),
            nullifier: spend.nullifier().0,
            rk: <[u8; RK_SIZE]>::from(*spend.rk()),
        }
    }
}

/// A Sapling output description.
///
/// This is the `SaplingOutput` encoding used by version 5 and later
/// transactions. The proof is authorizing data and is not part of this
/// structure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaplingOutputBytes {
    cv: [u8; VALUE_COMMITMENT_SIZE],
    cmu: [u8; CMU_SIZE],
    ephemeral_key: [u8; EPHEMERAL_KEY_SIZE],
    enc_ciphertext: [u8; ENC_CIPHERTEXT_SIZE],
    out_ciphertext: [u8; OUT_CIPHERTEXT_SIZE],
}

impl SaplingOutputBytes {
    /// Constructs an output description from its wire fields.
    pub fn from_parts(
        cv: [u8; VALUE_COMMITMENT_SIZE],
        cmu: [u8; CMU_SIZE],
        ephemeral_key: [u8; EPHEMERAL_KEY_SIZE],
        enc_ciphertext: [u8; ENC_CIPHERTEXT_SIZE],
        out_ciphertext: [u8; OUT_CIPHERTEXT_SIZE],
    ) -> Self {
        Self {
            cv,
            cmu,
            ephemeral_key,
            enc_ciphertext,
            out_ciphertext,
        }
    }

    /// Returns the value commitment.
    pub fn cv(&self) -> &[u8; VALUE_COMMITMENT_SIZE] {
        &self.cv
    }

    /// Returns the extracted note commitment.
    pub fn cmu(&self) -> &[u8; CMU_SIZE] {
        &self.cmu
    }

    /// Returns the ephemeral key.
    pub fn ephemeral_key(&self) -> &[u8; EPHEMERAL_KEY_SIZE] {
        &self.ephemeral_key
    }

    /// Returns the encrypted note ciphertext.
    pub fn enc_ciphertext(&self) -> &[u8; ENC_CIPHERTEXT_SIZE] {
        &self.enc_ciphertext
    }

    /// Returns the encrypted outgoing ciphertext.
    pub fn out_ciphertext(&self) -> &[u8; OUT_CIPHERTEXT_SIZE] {
        &self.out_ciphertext
    }

    /// Reads an output description.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        Ok(Self {
            cv: read_fixed::<VALUE_COMMITMENT_SIZE, _>(&mut reader)?,
            cmu: read_fixed::<CMU_SIZE, _>(&mut reader)?,
            ephemeral_key: read_fixed::<EPHEMERAL_KEY_SIZE, _>(&mut reader)?,
            enc_ciphertext: read_fixed::<ENC_CIPHERTEXT_SIZE, _>(&mut reader)?,
            out_ciphertext: read_fixed::<OUT_CIPHERTEXT_SIZE, _>(&mut reader)?,
        })
    }

    /// Writes an output description.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_all(&self.cv)?;
        writer.write_all(&self.cmu)?;
        writer.write_all(&self.ephemeral_key)?;
        writer.write_all(&self.enc_ciphertext)?;
        writer.write_all(&self.out_ciphertext)
    }

    /// Constructs an output description from a version 5 Sapling output.
    #[cfg(feature = "sapling")]
    pub(crate) fn from_output_v5(output: &OutputDescription<GrothProofBytes>) -> Self {
        Self {
            cv: output.cv().to_bytes(),
            cmu: output.cmu().to_bytes(),
            ephemeral_key: output.ephemeral_key().0,
            enc_ciphertext: *output.enc_ciphertext(),
            out_ciphertext: *output.out_ciphertext(),
        }
    }
}

/// A version 4 Sapling spend description.
///
/// Version 4 carries the anchor, proof, and spend authorization signature
/// inline with each spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaplingSpendV4Bytes {
    cv: [u8; VALUE_COMMITMENT_SIZE],
    anchor: [u8; ANCHOR_SIZE],
    nullifier: [u8; NULLIFIER_SIZE],
    rk: [u8; RK_SIZE],
    zkproof: [u8; GROTH_PROOF_SIZE],
    spend_auth_sig: [u8; SPEND_AUTH_SIG_SIZE],
}

impl SaplingSpendV4Bytes {
    /// Constructs a version 4 spend description from its wire fields.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        cv: [u8; VALUE_COMMITMENT_SIZE],
        anchor: [u8; ANCHOR_SIZE],
        nullifier: [u8; NULLIFIER_SIZE],
        rk: [u8; RK_SIZE],
        zkproof: [u8; GROTH_PROOF_SIZE],
        spend_auth_sig: [u8; SPEND_AUTH_SIG_SIZE],
    ) -> Self {
        Self {
            cv,
            anchor,
            nullifier,
            rk,
            zkproof,
            spend_auth_sig,
        }
    }

    /// Returns the value commitment.
    pub fn cv(&self) -> &[u8; VALUE_COMMITMENT_SIZE] {
        &self.cv
    }

    /// Returns the anchor.
    pub fn anchor(&self) -> &[u8; ANCHOR_SIZE] {
        &self.anchor
    }

    /// Returns the nullifier.
    pub fn nullifier(&self) -> &[u8; NULLIFIER_SIZE] {
        &self.nullifier
    }

    /// Returns the randomized validating key.
    pub fn rk(&self) -> &[u8; RK_SIZE] {
        &self.rk
    }

    /// Returns the proof.
    pub fn zkproof(&self) -> &[u8; GROTH_PROOF_SIZE] {
        &self.zkproof
    }

    /// Returns the spend authorization signature.
    pub fn spend_auth_sig(&self) -> &[u8; SPEND_AUTH_SIG_SIZE] {
        &self.spend_auth_sig
    }

    /// Reads a version 4 spend description.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        Ok(Self {
            cv: read_fixed::<VALUE_COMMITMENT_SIZE, _>(&mut reader)?,
            anchor: read_fixed::<ANCHOR_SIZE, _>(&mut reader)?,
            nullifier: read_fixed::<NULLIFIER_SIZE, _>(&mut reader)?,
            rk: read_fixed::<RK_SIZE, _>(&mut reader)?,
            zkproof: read_fixed::<GROTH_PROOF_SIZE, _>(&mut reader)?,
            spend_auth_sig: read_fixed::<SPEND_AUTH_SIG_SIZE, _>(&mut reader)?,
        })
    }

    /// Writes a version 4 spend description.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_all(&self.cv)?;
        writer.write_all(&self.anchor)?;
        writer.write_all(&self.nullifier)?;
        writer.write_all(&self.rk)?;
        writer.write_all(&self.zkproof)?;
        writer.write_all(&self.spend_auth_sig)
    }

    /// Constructs a version 4 spend description from a Sapling spend.
    #[cfg(feature = "sapling")]
    pub(crate) fn from_spend_v4(spend: &SpendDescription<Authorized>) -> Self {
        Self {
            cv: spend.cv().to_bytes(),
            anchor: spend.anchor().to_repr(),
            nullifier: spend.nullifier().0,
            rk: <[u8; RK_SIZE]>::from(*spend.rk()),
            zkproof: *spend.zkproof(),
            spend_auth_sig: <[u8; SPEND_AUTH_SIG_SIZE]>::from(*spend.spend_auth_sig()),
        }
    }
}

/// A version 4 Sapling output description.
///
/// Version 4 carries the proof inline with each output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaplingOutputV4Bytes {
    cv: [u8; VALUE_COMMITMENT_SIZE],
    cmu: [u8; CMU_SIZE],
    ephemeral_key: [u8; EPHEMERAL_KEY_SIZE],
    enc_ciphertext: [u8; ENC_CIPHERTEXT_SIZE],
    out_ciphertext: [u8; OUT_CIPHERTEXT_SIZE],
    zkproof: [u8; GROTH_PROOF_SIZE],
}

impl SaplingOutputV4Bytes {
    /// Constructs a version 4 output description from its wire fields.
    pub fn from_parts(
        cv: [u8; VALUE_COMMITMENT_SIZE],
        cmu: [u8; CMU_SIZE],
        ephemeral_key: [u8; EPHEMERAL_KEY_SIZE],
        enc_ciphertext: [u8; ENC_CIPHERTEXT_SIZE],
        out_ciphertext: [u8; OUT_CIPHERTEXT_SIZE],
        zkproof: [u8; GROTH_PROOF_SIZE],
    ) -> Self {
        Self {
            cv,
            cmu,
            ephemeral_key,
            enc_ciphertext,
            out_ciphertext,
            zkproof,
        }
    }

    /// Returns the value commitment.
    pub fn cv(&self) -> &[u8; VALUE_COMMITMENT_SIZE] {
        &self.cv
    }

    /// Returns the extracted note commitment.
    pub fn cmu(&self) -> &[u8; CMU_SIZE] {
        &self.cmu
    }

    /// Returns the ephemeral key.
    pub fn ephemeral_key(&self) -> &[u8; EPHEMERAL_KEY_SIZE] {
        &self.ephemeral_key
    }

    /// Returns the encrypted note ciphertext.
    pub fn enc_ciphertext(&self) -> &[u8; ENC_CIPHERTEXT_SIZE] {
        &self.enc_ciphertext
    }

    /// Returns the encrypted outgoing ciphertext.
    pub fn out_ciphertext(&self) -> &[u8; OUT_CIPHERTEXT_SIZE] {
        &self.out_ciphertext
    }

    /// Returns the proof.
    pub fn zkproof(&self) -> &[u8; GROTH_PROOF_SIZE] {
        &self.zkproof
    }

    /// Reads a version 4 output description.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        Ok(Self {
            cv: read_fixed::<VALUE_COMMITMENT_SIZE, _>(&mut reader)?,
            cmu: read_fixed::<CMU_SIZE, _>(&mut reader)?,
            ephemeral_key: read_fixed::<EPHEMERAL_KEY_SIZE, _>(&mut reader)?,
            enc_ciphertext: read_fixed::<ENC_CIPHERTEXT_SIZE, _>(&mut reader)?,
            out_ciphertext: read_fixed::<OUT_CIPHERTEXT_SIZE, _>(&mut reader)?,
            zkproof: read_fixed::<GROTH_PROOF_SIZE, _>(&mut reader)?,
        })
    }

    /// Writes a version 4 output description.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_all(&self.cv)?;
        writer.write_all(&self.cmu)?;
        writer.write_all(&self.ephemeral_key)?;
        writer.write_all(&self.enc_ciphertext)?;
        writer.write_all(&self.out_ciphertext)?;
        writer.write_all(&self.zkproof)
    }

    /// Constructs a version 4 output description from a Sapling output.
    #[cfg(feature = "sapling")]
    pub(crate) fn from_output_v4(output: &OutputDescription<GrothProofBytes>) -> Self {
        Self {
            cv: output.cv().to_bytes(),
            cmu: output.cmu().to_bytes(),
            ephemeral_key: output.ephemeral_key().0,
            enc_ciphertext: *output.enc_ciphertext(),
            out_ciphertext: *output.out_ciphertext(),
            zkproof: *output.zkproof(),
        }
    }
}

/// A version 4 Sapling bundle in its wire representation.
///
/// The wire layout is `value_balance || spends || outputs`. The binding
/// signature is a transaction-level field that follows the Sprout bundle, so
/// it is carried by [`LegacyTransactionBodyBytes`](super::LegacyTransactionBodyBytes)
/// rather than here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V4SaplingBundleBytes {
    value_balance: i64,
    spends: Vec<SaplingSpendV4Bytes>,
    outputs: Vec<SaplingOutputV4Bytes>,
}

impl V4SaplingBundleBytes {
    /// Constructs a version 4 Sapling bundle from its wire fields.
    pub fn from_parts(
        value_balance: i64,
        spends: Vec<SaplingSpendV4Bytes>,
        outputs: Vec<SaplingOutputV4Bytes>,
    ) -> Self {
        Self {
            value_balance,
            spends,
            outputs,
        }
    }

    /// Returns the value balance.
    pub fn value_balance(&self) -> i64 {
        self.value_balance
    }

    /// Returns the spend descriptions.
    pub fn spends(&self) -> &[SaplingSpendV4Bytes] {
        &self.spends
    }

    /// Returns the output descriptions.
    pub fn outputs(&self) -> &[SaplingOutputV4Bytes] {
        &self.outputs
    }

    /// Returns `true` if the bundle has neither spends nor outputs.
    pub fn is_empty(&self) -> bool {
        self.spends.is_empty() && self.outputs.is_empty()
    }

    /// Reads a version 4 Sapling bundle.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let value_balance = read_balance(&mut reader)?;
        let spends = read_vector(&mut reader, |r| SaplingSpendV4Bytes::read(r))?;
        let outputs = read_vector(&mut reader, |r| SaplingOutputV4Bytes::read(r))?;
        Ok(Self {
            value_balance,
            spends,
            outputs,
        })
    }

    /// Writes a version 4 Sapling bundle.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        writer.write_all(&self.value_balance.to_le_bytes())?;
        Vector::write(&mut writer, &self.spends, |w, spend| spend.write(w))?;
        Vector::write(&mut writer, &self.outputs, |w, output| output.write(w))
    }

    /// Constructs a version 4 Sapling bundle from a typed bundle.
    #[cfg(feature = "sapling")]
    pub(crate) fn from_bundle(bundle: &Bundle<Authorized, ZatBalance>) -> Self {
        Self {
            value_balance: i64::from_le_bytes(bundle.value_balance().to_i64_le_bytes()),
            spends: bundle
                .shielded_spends()
                .iter()
                .map(SaplingSpendV4Bytes::from_spend_v4)
                .collect(),
            outputs: bundle
                .shielded_outputs()
                .iter()
                .map(SaplingOutputV4Bytes::from_output_v4)
                .collect(),
        }
    }
}

/// A version 5 or 6 Sapling bundle in its wire representation.
///
/// The wire layout is `spends || outputs || value_balance? || anchor? ||
/// spend_proofs || spend_auth_sigs || output_proofs || binding_sig?`, where
/// the optional fields are present exactly when the bundle is non-empty (and
/// the anchor only when there is at least one spend).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaplingBundleBytes {
    spends: Vec<SaplingSpendBytes>,
    outputs: Vec<SaplingOutputBytes>,
    value_balance: i64,
    anchor: Option<[u8; ANCHOR_SIZE]>,
    spend_proofs: Vec<[u8; GROTH_PROOF_SIZE]>,
    spend_auth_sigs: Vec<[u8; SPEND_AUTH_SIG_SIZE]>,
    output_proofs: Vec<[u8; GROTH_PROOF_SIZE]>,
    binding_sig: Option<[u8; BINDING_SIG_SIZE]>,
}

impl SaplingBundleBytes {
    /// Constructs a version 5 or 6 Sapling bundle from its wire fields.
    ///
    /// Returns an error if the anchor, proofs, signatures, or binding
    /// signature do not correspond to the spend and output counts.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        spends: Vec<SaplingSpendBytes>,
        outputs: Vec<SaplingOutputBytes>,
        value_balance: i64,
        anchor: Option<[u8; ANCHOR_SIZE]>,
        spend_proofs: Vec<[u8; GROTH_PROOF_SIZE]>,
        spend_auth_sigs: Vec<[u8; SPEND_AUTH_SIG_SIZE]>,
        output_proofs: Vec<[u8; GROTH_PROOF_SIZE]>,
        binding_sig: Option<[u8; BINDING_SIG_SIZE]>,
    ) -> io::Result<Self> {
        if spends.is_empty() && outputs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an empty Sapling bundle is encoded as two zero counts",
            ));
        }
        let nonempty = !spends.is_empty() || !outputs.is_empty();
        if nonempty != binding_sig.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a Sapling binding signature is present exactly when the bundle is non-empty",
            ));
        }
        if spends.is_empty() != anchor.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a Sapling anchor is present exactly when there is at least one spend",
            ));
        }
        if spend_proofs.len() != spends.len()
            || spend_auth_sigs.len() != spends.len()
            || output_proofs.len() != outputs.len()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sapling proofs and signatures must correspond one-to-one with spends and outputs",
            ));
        }
        Ok(Self {
            spends,
            outputs,
            value_balance,
            anchor,
            spend_proofs,
            spend_auth_sigs,
            output_proofs,
            binding_sig,
        })
    }

    /// Returns the spend descriptions.
    pub fn spends(&self) -> &[SaplingSpendBytes] {
        &self.spends
    }

    /// Returns the output descriptions.
    pub fn outputs(&self) -> &[SaplingOutputBytes] {
        &self.outputs
    }

    /// Returns the value balance.
    pub fn value_balance(&self) -> i64 {
        self.value_balance
    }

    /// Returns the anchor, if the bundle has spends.
    pub fn anchor(&self) -> Option<&[u8; ANCHOR_SIZE]> {
        self.anchor.as_ref()
    }

    /// Returns the spend proofs.
    pub fn spend_proofs(&self) -> &[[u8; GROTH_PROOF_SIZE]] {
        &self.spend_proofs
    }

    /// Returns the spend authorization signatures.
    pub fn spend_auth_sigs(&self) -> &[[u8; SPEND_AUTH_SIG_SIZE]] {
        &self.spend_auth_sigs
    }

    /// Returns the output proofs.
    pub fn output_proofs(&self) -> &[[u8; GROTH_PROOF_SIZE]] {
        &self.output_proofs
    }

    /// Returns the binding signature, if the bundle is non-empty.
    pub fn binding_sig(&self) -> Option<&[u8; BINDING_SIG_SIZE]> {
        self.binding_sig.as_ref()
    }

    /// Reads a version 5 or 6 Sapling bundle, returning `None` for an empty
    /// one.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Option<Self>> {
        let spends = read_vector(&mut reader, |r| SaplingSpendBytes::read(r))?;
        let outputs = read_vector(&mut reader, |r| SaplingOutputBytes::read(r))?;
        if spends.is_empty() && outputs.is_empty() {
            return Ok(None);
        }

        let value_balance = read_balance(&mut reader)?;
        let anchor = if spends.is_empty() {
            None
        } else {
            Some(read_fixed::<ANCHOR_SIZE, _>(&mut reader)?)
        };
        let spend_proofs = read_array(&mut reader, spends.len(), |r| {
            read_fixed::<GROTH_PROOF_SIZE, _>(r)
        })?;
        let spend_auth_sigs = read_array(&mut reader, spends.len(), |r| {
            read_fixed::<SPEND_AUTH_SIG_SIZE, _>(r)
        })?;
        let output_proofs = read_array(&mut reader, outputs.len(), |r| {
            read_fixed::<GROTH_PROOF_SIZE, _>(r)
        })?;
        let binding_sig = Some(read_fixed::<BINDING_SIG_SIZE, _>(&mut reader)?);

        Ok(Some(Self {
            spends,
            outputs,
            value_balance,
            anchor,
            spend_proofs,
            spend_auth_sigs,
            output_proofs,
            binding_sig,
        }))
    }

    /// Writes a version 5 or 6 Sapling bundle, or two zero counts if `bundle`
    /// is `None`.
    pub fn write_opt<W: Write>(mut writer: W, bundle: Option<&Self>) -> io::Result<()> {
        match bundle {
            Some(bundle) => Self::write_components(
                writer,
                bundle.spends.iter(),
                bundle.outputs.iter(),
                bundle.value_balance,
                bundle.anchor,
                bundle.spend_proofs.iter(),
                bundle.spend_auth_sigs.iter().copied(),
                bundle.output_proofs.iter(),
                bundle.binding_sig,
            ),
            None => {
                CompactSize::write(&mut writer, 0)?;
                CompactSize::write(&mut writer, 0)
            }
        }
    }

    /// Encodes borrowed bundle fields without collecting descriptions, proofs, or signatures.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_components<'a, W: Write>(
        mut writer: W,
        spends: impl ExactSizeIterator<Item = impl Borrow<SaplingSpendBytes>>,
        outputs: impl ExactSizeIterator<Item = impl Borrow<SaplingOutputBytes>>,
        value_balance: i64,
        anchor: Option<[u8; ANCHOR_SIZE]>,
        spend_proofs: impl Iterator<Item = &'a [u8; GROTH_PROOF_SIZE]>,
        spend_auth_sigs: impl Iterator<Item = [u8; SPEND_AUTH_SIG_SIZE]>,
        output_proofs: impl Iterator<Item = &'a [u8; GROTH_PROOF_SIZE]>,
        binding_sig: Option<[u8; BINDING_SIG_SIZE]>,
    ) -> io::Result<()> {
        Vector::write_sized(&mut writer, spends, |w, spend| spend.borrow().write(w))?;
        Vector::write_sized(&mut writer, outputs, |w, output| output.borrow().write(w))?;
        writer.write_all(&value_balance.to_le_bytes())?;
        if let Some(anchor) = anchor {
            writer.write_all(&anchor)?;
        }
        Array::write(&mut writer, spend_proofs, |w, proof| w.write_all(*proof))?;
        Array::write(&mut writer, spend_auth_sigs, |w, sig| w.write_all(sig))?;
        Array::write(&mut writer, output_proofs, |w, proof| w.write_all(*proof))?;
        if let Some(binding_sig) = binding_sig {
            writer.write_all(&binding_sig)?;
        }
        Ok(())
    }

    /// Constructs a version 5 or 6 Sapling bundle from a typed bundle.
    #[cfg(feature = "sapling")]
    pub(crate) fn from_bundle(bundle: &Bundle<Authorized, ZatBalance>) -> Self {
        Self {
            spends: bundle
                .shielded_spends()
                .iter()
                .map(SaplingSpendBytes::from_spend_v5)
                .collect(),
            outputs: bundle
                .shielded_outputs()
                .iter()
                .map(SaplingOutputBytes::from_output_v5)
                .collect(),
            value_balance: i64::from_le_bytes(bundle.value_balance().to_i64_le_bytes()),
            anchor: bundle
                .shielded_spends()
                .first()
                .map(|spend| spend.anchor().to_repr()),
            spend_proofs: bundle
                .shielded_spends()
                .iter()
                .map(|spend| *spend.zkproof())
                .collect(),
            spend_auth_sigs: bundle
                .shielded_spends()
                .iter()
                .map(|spend| <[u8; SPEND_AUTH_SIG_SIZE]>::from(*spend.spend_auth_sig()))
                .collect(),
            output_proofs: bundle
                .shielded_outputs()
                .iter()
                .map(|output| *output.zkproof())
                .collect(),
            binding_sig: Some(<[u8; BINDING_SIG_SIZE]>::from(
                bundle.authorization().binding_sig,
            )),
        }
    }
}

/// A `sighashInfo` value: a sighash variant and the associated data that the
/// variant requires, as specified in [ZIP 248].
///
/// This type represents the `sighashInfo` fields of the transparent, Sapling,
/// Orchard, and Ironwood bundles at `bundleVariant = 0`. Those bundles define
/// sighash variant 0 with empty associated data, so its encoding is the single
/// byte `0x00`. Variant 0 is the only variant that this crate implements.
///
/// [ZIP 248]: https://zips.z.cash/zip-0248#sighash-variants
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SighashInfo {
    /// Sighash variant 0.
    V0,
    /// A nonzero sighash variant that this crate does not implement.
    ///
    /// A network upgrade can define a new sighash variant for an existing bundle
    /// type. Parsing keeps the variant and its associated data, so that
    /// re-encoding reproduces the original bytes.
    Unrecognized {
        /// The `sighashVariant` byte.
        variant: NonZeroU8,
        /// The `associatedData` that follows the `sighashVariant` byte.
        associated_data: Vec<u8>,
    },
}

/// The reason that a byte string is not a well-formed `sighashInfo` encoding
/// for the bundles that [`SighashInfo`] represents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum SighashInfoError {
    /// The byte string is empty, so it has no `sighashVariant` byte.
    Empty,
    /// The byte string specifies sighash variant 0 and has associated data.
    Variant0WithAssociatedData,
}

impl fmt::Display for SighashInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "sighashInfo has no sighash variant"),
            Self::Variant0WithAssociatedData => {
                write!(f, "sighashInfo for sighash variant 0 has associated data")
            }
        }
    }
}

impl core::error::Error for SighashInfoError {}

impl From<SighashInfoError> for io::Error {
    fn from(error: SighashInfoError) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, error)
    }
}

impl SighashInfo {
    /// Parses a `sighashInfo` value from its encoding, without a length prefix.
    ///
    /// This parser applies the ZIP 248 rule that sighash variant 0 has empty
    /// associated data. That rule holds only for the bundles that [`SighashInfo`]
    /// represents. A later bundle type or variant can define sighash variant 0
    /// with associated data. Applied unchanged to such a bundle, this parser
    /// rejects its valid `sighashInfo` fields.
    ///
    /// - Preconditions: `bytes` comes from the authorizing data of a bundle that
    ///   [`SighashInfo`] represents.
    /// - Inputs: `bytes` is the `sighashInfo` field, without its CompactSize
    ///   length prefix.
    /// - Outputs: the parsed value, [`SighashInfoError::Empty`] for an empty
    ///   byte string, or [`SighashInfoError::Variant0WithAssociatedData`] for
    ///   sighash variant 0 followed by further bytes.
    /// - Side effects: none.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, SighashInfoError> {
        let (&variant, associated_data) = bytes.split_first().ok_or(SighashInfoError::Empty)?;
        match NonZeroU8::new(variant) {
            None if associated_data.is_empty() => Ok(Self::V0),
            None => Err(SighashInfoError::Variant0WithAssociatedData),
            Some(variant) => Ok(Self::Unrecognized {
                variant,
                associated_data: associated_data.to_vec(),
            }),
        }
    }

    /// Returns the encoding of this value, without a length prefix.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::V0 => alloc::vec![SIGHASH_VARIANT_0],
            Self::Unrecognized {
                variant,
                associated_data,
            } => core::iter::once(variant.get())
                .chain(associated_data.iter().copied())
                .collect(),
        }
    }

    /// Reads a CompactSize-prefixed `sighashInfo` value.
    ///
    /// The parsing rules and their limits are those of [`Self::from_bytes`].
    ///
    /// - Preconditions: the reader is positioned at a `sighashInfo` field in the
    ///   authorizing data of a bundle that [`SighashInfo`] represents.
    /// - Inputs: `reader`, the source of the encoded field.
    /// - Outputs: the parsed value, or an I/O error. A malformed value gives an
    ///   error of kind [`io::ErrorKind::InvalidData`].
    /// - Side effects: consumes the field's bytes from `reader`.
    pub(crate) fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let bytes = Vector::read_bytes(&mut reader)?;
        Ok(Self::from_bytes(&bytes)?)
    }

    /// Writes this `sighashInfo` value with its CompactSize length prefix.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        Vector::write_bytes(&mut writer, &self.to_bytes())
    }
}

/// A Sapling signature with its `sighashInfo` prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaplingSignatureBytes {
    sighash_info: SighashInfo,
    signature: [u8; SPEND_AUTH_SIG_SIZE],
}

impl SaplingSignatureBytes {
    /// Constructs a Sapling signature from its wire fields.
    pub fn from_parts(sighash_info: SighashInfo, signature: [u8; SPEND_AUTH_SIG_SIZE]) -> Self {
        Self {
            sighash_info,
            signature,
        }
    }

    /// Returns the `sighashInfo` value.
    pub fn sighash_info(&self) -> &SighashInfo {
        &self.sighash_info
    }

    /// Returns the signature bytes.
    pub fn signature(&self) -> &[u8; SPEND_AUTH_SIG_SIZE] {
        &self.signature
    }

    /// Reads a Sapling signature.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let sighash_info = SighashInfo::read(&mut reader)?;
        let signature = read_fixed::<SPEND_AUTH_SIG_SIZE, _>(&mut reader)?;
        Ok(Self {
            sighash_info,
            signature,
        })
    }

    /// Writes a Sapling signature.
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.sighash_info.write(&mut writer)?;
        writer.write_all(&self.signature)
    }
}

/// The effecting data of a version 7 Sapling bundle.
///
/// [ZIP 248 §Sapling Effecting Data](https://zips.z.cash/zip-0248#sapling-effecting-data)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V7SaplingBundleBytes {
    spends: Vec<SaplingSpendBytes>,
    outputs: Vec<SaplingOutputBytes>,
}

impl V7SaplingBundleBytes {
    /// Constructs Sapling effecting data from its wire fields.
    ///
    /// Empty data cannot be serialized or included in a v7 transaction body.
    pub fn from_parts(spends: Vec<SaplingSpendBytes>, outputs: Vec<SaplingOutputBytes>) -> Self {
        Self { spends, outputs }
    }

    /// Returns the spend descriptions.
    pub fn spends(&self) -> &[SaplingSpendBytes] {
        &self.spends
    }

    /// Returns the output descriptions.
    pub fn outputs(&self) -> &[SaplingOutputBytes] {
        &self.outputs
    }

    pub(super) fn validate(&self) -> io::Result<()> {
        if self.spends.is_empty() && self.outputs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty Sapling effecting data must be omitted",
            ));
        }
        Ok(())
    }

    /// Counts only the encoded effecting fields; the authorization is separate.
    pub(super) fn count_effects(
        counter: &mut PayloadCounter,
        spends: usize,
        outputs: usize,
    ) -> io::Result<()> {
        const SPEND_SIZE: usize = VALUE_COMMITMENT_SIZE + NULLIFIER_SIZE + RK_SIZE;
        const OUTPUT_SIZE: usize = VALUE_COMMITMENT_SIZE
            + CMU_SIZE
            + EPHEMERAL_KEY_SIZE
            + ENC_CIPHERTEXT_SIZE
            + OUT_CIPHERTEXT_SIZE;
        counter.add_fixed_vector(spends, SPEND_SIZE)?;
        counter.add_fixed_vector(outputs, OUTPUT_SIZE)
    }

    /// Reads nonempty Sapling effecting data, rejecting trailing bytes.
    pub fn read(effects: &[u8]) -> io::Result<Self> {
        let mut reader = effects;
        let spends = read_vector(&mut reader, |r| SaplingSpendBytes::read(r))?;
        let outputs = read_vector(&mut reader, |r| SaplingOutputBytes::read(r))?;
        if !reader.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in v7 Sapling effecting data",
            ));
        }
        let effects = Self::from_parts(spends, outputs);
        effects
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(effects)
    }

    /// Writes the effecting data.
    ///
    /// Returns an error if both spend and output sequences are empty.
    pub fn write_effects<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.validate()?;
        Vector::write(&mut writer, &self.spends, |w, spend| spend.write(w))?;
        Vector::write(&mut writer, &self.outputs, |w, output| output.write(w))
    }

    /// Constructs version 7 Sapling effecting data from a typed bundle.
    #[cfg(feature = "sapling")]
    pub(crate) fn from_bundle(bundle: &Bundle<Authorized, ZatBalance>) -> Self {
        Self {
            spends: bundle
                .shielded_spends()
                .iter()
                .map(SaplingSpendBytes::from_spend_v5)
                .collect(),
            outputs: bundle
                .shielded_outputs()
                .iter()
                .map(SaplingOutputBytes::from_output_v5)
                .collect(),
        }
    }
}

/// The authorizing data of a version 7 Sapling bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V7SaplingAuthBytes {
    anchor: Option<[u8; ANCHOR_SIZE]>,
    spend_proofs: Vec<[u8; GROTH_PROOF_SIZE]>,
    spend_auth_sigs: Vec<SaplingSignatureBytes>,
    output_proofs: Vec<[u8; GROTH_PROOF_SIZE]>,
    binding_sig: Option<SaplingSignatureBytes>,
}

impl V7SaplingAuthBytes {
    pub(super) fn validate_for(&self, effects: &V7SaplingBundleBytes) -> io::Result<()> {
        if effects.spends().is_empty() != self.anchor.is_none()
            || self.spend_proofs.len() != effects.spends().len()
            || self.spend_auth_sigs.len() != effects.spends().len()
            || self.output_proofs.len() != effects.outputs().len()
            || self.binding_sig.is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sapling authorizing fields do not correspond to effecting fields",
            ));
        }
        Ok(())
    }

    /// Constructs Sapling authorizing data from its wire fields.
    ///
    /// The enclosing transaction body checks that these fields correspond to
    /// the effecting data's spends and outputs.
    pub fn from_parts(
        anchor: Option<[u8; ANCHOR_SIZE]>,
        spend_proofs: Vec<[u8; GROTH_PROOF_SIZE]>,
        spend_auth_sigs: Vec<SaplingSignatureBytes>,
        output_proofs: Vec<[u8; GROTH_PROOF_SIZE]>,
        binding_sig: Option<SaplingSignatureBytes>,
    ) -> Self {
        Self {
            anchor,
            spend_proofs,
            spend_auth_sigs,
            output_proofs,
            binding_sig,
        }
    }

    /// Returns the anchor, if the bundle has spends.
    pub fn anchor(&self) -> Option<&[u8; ANCHOR_SIZE]> {
        self.anchor.as_ref()
    }

    /// Returns the spend proofs.
    pub fn spend_proofs(&self) -> &[[u8; GROTH_PROOF_SIZE]] {
        &self.spend_proofs
    }

    /// Returns the spend authorization signatures.
    pub fn spend_auth_sigs(&self) -> &[SaplingSignatureBytes] {
        &self.spend_auth_sigs
    }

    /// Returns the output proofs.
    pub fn output_proofs(&self) -> &[[u8; GROTH_PROOF_SIZE]] {
        &self.output_proofs
    }

    /// Returns the binding signature, if the bundle is non-empty.
    pub fn binding_sig(&self) -> Option<&SaplingSignatureBytes> {
        self.binding_sig.as_ref()
    }

    /// Reads Sapling authorizing data for the given effect-side counts.
    ///
    /// Returns an error if both counts are zero.
    pub fn read(auth: &[u8], spend_count: usize, output_count: usize) -> io::Result<Self> {
        let empty = spend_count == 0 && output_count == 0;
        if empty {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "authorizing data for an empty Sapling bundle must be omitted",
            ));
        }

        let mut reader = auth;
        let anchor = if spend_count == 0 {
            None
        } else {
            Some(read_fixed::<ANCHOR_SIZE, _>(&mut reader)?)
        };
        let spend_proofs = read_array(&mut reader, spend_count, |r| {
            read_fixed::<GROTH_PROOF_SIZE, _>(r)
        })?;
        let spend_auth_sigs =
            read_array(&mut reader, spend_count, |r| SaplingSignatureBytes::read(r))?;
        let output_proofs = read_array(&mut reader, output_count, |r| {
            read_fixed::<GROTH_PROOF_SIZE, _>(r)
        })?;
        let binding_sig = SaplingSignatureBytes::read(&mut reader)?;
        if !reader.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in v7 Sapling authorizing data",
            ));
        }

        Ok(Self::from_parts(
            anchor,
            spend_proofs,
            spend_auth_sigs,
            output_proofs,
            Some(binding_sig),
        ))
    }

    /// Writes the authorizing data.
    ///
    /// Returns an error if both proof sequences are empty, the binding
    /// signature is missing, the spend proofs, signatures, and anchor disagree,
    /// or a signature's `sighashInfo` exceeds the CompactSize length limit.
    pub fn write_auth<W: Write>(&self, mut writer: W) -> io::Result<()> {
        if (self.spend_proofs.is_empty() && self.output_proofs.is_empty())
            || self.binding_sig.is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sapling authorizing data requires spends or outputs and a binding signature",
            ));
        }
        if self.spend_proofs.len() != self.spend_auth_sigs.len()
            || self.spend_proofs.is_empty() != self.anchor.is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sapling spend proofs, signatures, and anchor do not correspond",
            ));
        }
        if let Some(anchor) = &self.anchor {
            writer.write_all(anchor)?;
        }
        Array::write(&mut writer, &self.spend_proofs, |w, proof| {
            w.write_all(&proof[..])
        })?;
        for sig in &self.spend_auth_sigs {
            sig.write(&mut writer)?;
        }
        Array::write(&mut writer, &self.output_proofs, |w, proof| {
            w.write_all(&proof[..])
        })?;
        match &self.binding_sig {
            Some(binding_sig) => binding_sig.write(&mut writer),
            None => Ok(()),
        }
    }

    /// Constructs version 7 Sapling authorizing data from a typed bundle.
    ///
    /// ZIP 248 encodes a single bundle-wide anchor, so every spend must share
    /// one.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if the bundle's spends have
    /// different anchors.
    #[cfg(feature = "sapling")]
    pub(crate) fn from_bundle(bundle: &Bundle<Authorized, ZatBalance>) -> io::Result<Self> {
        let anchor = match bundle.shielded_spends().first() {
            Some(first) => {
                let anchor = first.anchor().to_repr();
                if bundle
                    .shielded_spends()
                    .iter()
                    .any(|spend| spend.anchor().to_repr() != anchor)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "v7 Sapling serialization requires every spend to share one anchor",
                    ));
                }
                Some(anchor)
            }
            None => None,
        };

        Ok(Self {
            anchor,
            spend_proofs: bundle
                .shielded_spends()
                .iter()
                .map(|spend| *spend.zkproof())
                .collect(),
            spend_auth_sigs: bundle
                .shielded_spends()
                .iter()
                .map(|spend| {
                    SaplingSignatureBytes::from_parts(
                        SighashInfo::V0,
                        <[u8; SPEND_AUTH_SIG_SIZE]>::from(*spend.spend_auth_sig()),
                    )
                })
                .collect(),
            output_proofs: bundle
                .shielded_outputs()
                .iter()
                .map(|output| *output.zkproof())
                .collect(),
            binding_sig: Some(SaplingSignatureBytes::from_parts(
                SighashInfo::V0,
                <[u8; BINDING_SIG_SIZE]>::from(bundle.authorization().binding_sig),
            )),
        })
    }
}

/// Reads a signed 64-bit value balance without narrowing it to the monetary
/// domain.
fn read_balance<R: Read>(mut reader: R) -> io::Result<i64> {
    let mut bytes = [0u8; 8];
    reader.read_exact(&mut bytes)?;
    Ok(i64::from_le_bytes(bytes))
}
