use core::convert::Infallible;

use blake2b_simd::Hash;
use corez::io::Write;
use zcash_protocol::consensus::BranchId;

use super::SproutV3SigningPart;
use crate::transaction::{
    bytes::{CheckedShieldedBundle, SproutBundleBytes, SproutProofBytes},
    parts::{Absent, ByteSapling, ByteSprout, SaplingV4SigningPart, SaplingWire, Sprout},
    sighash_v4::{
        V4_JOINSPLITS_PERSONALIZATION, V4_SHIELDED_OUTPUTS_PERSONALIZATION,
        V4_SHIELDED_SPENDS_PERSONALIZATION,
    },
    txid::hasher,
    zip248::V7DigestError,
};

#[cfg(feature = "sapling")]
use {
    crate::transaction::{components::sapling as sapling_serialization, parts::Sapling},
    ::sapling::bundle::GrothProofBytes,
    ff::PrimeField,
};

impl SproutV3SigningPart for Absent {
    fn joinsplit_sighash_digest(
        bundle: &Infallible,
        _: BranchId,
    ) -> Result<Option<Hash>, V7DigestError> {
        match *bundle {}
    }
}

impl SproutV3SigningPart for Sprout {
    fn joinsplit_sighash_digest(
        bundle: &crate::transaction::components::sprout::Bundle,
        branch: BranchId,
    ) -> Result<Option<Hash>, V7DigestError> {
        if bundle.joinsplits.is_empty() {
            return Ok(None);
        }
        let mut h = hasher(V4_JOINSPLITS_PERSONALIZATION);
        for js in &bundle.joinsplits {
            if js.groth_proof_bytes().is_some() != branch.sprout_uses_groth_proofs() {
                return Err(V7DigestError::EffectsVersionMismatch);
            }
            js.write(&mut h)
                .map_err(|_| V7DigestError::EffectsVersionMismatch)?;
        }
        h.write_all(&bundle.joinsplit_pubkey).unwrap();
        Ok(Some(h.finalize()))
    }
}

impl SproutV3SigningPart for ByteSprout {
    fn joinsplit_sighash_digest(
        bundle: &SproutBundleBytes,
        branch: BranchId,
    ) -> Result<Option<Hash>, V7DigestError> {
        if bundle.joinsplits().is_empty() {
            return Ok(None);
        }
        let mut h = hasher(V4_JOINSPLITS_PERSONALIZATION);
        for js in bundle.joinsplits() {
            if matches!(js.proof(), SproutProofBytes::Groth(_)) != branch.sprout_uses_groth_proofs()
            {
                return Err(V7DigestError::EffectsVersionMismatch);
            }
            js.write(&mut h)
                .map_err(|_| V7DigestError::EffectsVersionMismatch)?;
        }
        h.write_all(bundle.joinsplit_pubkey()).unwrap();
        Ok(Some(h.finalize()))
    }
}

impl SaplingV4SigningPart for Absent {
    fn v4_sighash_digests(
        bundle: &Infallible,
    ) -> Result<(Option<Hash>, Option<Hash>), V7DigestError> {
        match *bundle {}
    }
}

impl SaplingV4SigningPart for ByteSapling {
    fn v4_sighash_digests(
        bundle: &CheckedShieldedBundle<SaplingWire>,
    ) -> Result<(Option<Hash>, Option<Hash>), V7DigestError> {
        let SaplingWire::V4(bundle, _) = bundle.wire() else {
            return Err(V7DigestError::EffectsVersionMismatch);
        };
        let mut spends = hasher(V4_SHIELDED_SPENDS_PERSONALIZATION);
        for spend in bundle.spends() {
            spends.write_all(spend.cv()).unwrap();
            spends.write_all(spend.anchor()).unwrap();
            spends.write_all(spend.nullifier()).unwrap();
            spends.write_all(spend.rk()).unwrap();
            spends.write_all(spend.zkproof()).unwrap();
        }
        let mut outputs = hasher(V4_SHIELDED_OUTPUTS_PERSONALIZATION);
        for output in bundle.outputs() {
            output.write(&mut outputs).unwrap();
        }
        Ok((
            (!bundle.spends().is_empty()).then(|| spends.finalize()),
            (!bundle.outputs().is_empty()).then(|| outputs.finalize()),
        ))
    }
}

#[cfg(feature = "sapling")]
impl<A> SaplingV4SigningPart for Sapling<A>
where
    A: sapling::bundle::Authorization<
            Anchor = jubjub::Base,
            SpendProof = GrothProofBytes,
            OutputProof = GrothProofBytes,
        >,
{
    fn v4_sighash_digests(
        bundle: &sapling::Bundle<A, zcash_protocol::value::ZatBalance>,
    ) -> Result<(Option<Hash>, Option<Hash>), V7DigestError> {
        let mut spends = hasher(V4_SHIELDED_SPENDS_PERSONALIZATION);
        for spend in bundle.shielded_spends() {
            spends.write_all(&spend.cv().to_bytes()).unwrap();
            spends.write_all(&spend.anchor().to_repr()).unwrap();
            spends.write_all(spend.nullifier().as_ref()).unwrap();
            spends.write_all(&<[u8; 32]>::from(*spend.rk())).unwrap();
            spends.write_all(spend.zkproof()).unwrap();
        }
        let mut outputs = hasher(V4_SHIELDED_OUTPUTS_PERSONALIZATION);
        for output in bundle.shielded_outputs() {
            sapling_serialization::write_output_v4(&mut outputs, output).unwrap();
        }
        Ok((
            (!bundle.shielded_spends().is_empty()).then(|| spends.finalize()),
            (!bundle.shielded_outputs().is_empty()).then(|| outputs.finalize()),
        ))
    }
}
