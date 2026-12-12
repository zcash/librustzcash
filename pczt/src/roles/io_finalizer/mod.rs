//! The IO Finalizer role (anyone can execute).
//!
//! - Sets the appropriate bits in `Global.tx_modifiable` to 0.
//! - Updates the various bsk values using the rcv information from spends and outputs.

use rand_core::{CryptoRng, Rng};
use zcash_primitives::transaction::sighash::{SignableInput, V7SignatureContext};

use crate::{ExtractError, ParsedPczt, Pczt, PcztSighashData, precompute_sighash_data};

pub struct IoFinalizer {
    pczt: Pczt,
}

impl IoFinalizer {
    /// Instantiates the IO Finalizer role with the given PCZT.
    pub fn new(pczt: Pczt) -> Self {
        Self { pczt }
    }

    /// Finalizes the IO of the PCZT.
    ///
    /// `rng` provides the randomness for the signatures of any dummy shielded spends.
    ///
    /// With `unstable-pczt-v3`, a positive V7 ZIP 233 amount satisfies the output
    /// requirement even if there are no ordinary outputs.
    ///
    /// Returns [`Error::Extract`] if a shielded delta of a V7 transaction is outside the
    /// range that ZIP 248 permits for its pool.
    pub fn finalize_io<R: Rng + CryptoRng>(self, mut rng: R) -> Result<Pczt, Error> {
        let Self { pczt } = self;
        pczt.validate_v7_shielded_deltas()
            .map_err(ExtractError::InvalidPczt)?;

        let has_orchard_actions = !pczt.orchard.actions.is_empty();
        let has_ironwood_actions = !pczt.ironwood.actions.is_empty();
        let has_sapling_spends = !pczt.sapling.spends.is_empty();
        let has_shielded_spends = has_sapling_spends || has_orchard_actions || has_ironwood_actions;
        let has_shielded_outputs =
            !(pczt.sapling.outputs.is_empty() && !has_orchard_actions && !has_ironwood_actions);
        #[cfg(feature = "unstable-pczt-v3")]
        let has_zip233_output = pczt.global.is_v7()
            && pczt.global.zip233_amount > zcash_protocol::value::Zatoshis::ZERO;
        #[cfg(not(feature = "unstable-pczt-v3"))]
        let has_zip233_output = false;

        // We can't build a transaction that has no spends or outputs.
        // However, we don't attempt to reject an entirely dummy transaction.
        #[cfg(feature = "unstable-pczt-v3")]
        let has_pq_spends = !pczt.transparent.pq_inputs.is_empty();
        #[cfg(not(feature = "unstable-pczt-v3"))]
        let has_pq_spends = false;
        #[cfg(feature = "unstable-pczt-v3")]
        let has_pq_outputs = !pczt.transparent.pq_outputs.is_empty();
        #[cfg(not(feature = "unstable-pczt-v3"))]
        let has_pq_outputs = false;
        if pczt.transparent.inputs.is_empty() && !has_pq_spends && !has_shielded_spends {
            return Err(Error::NoSpends);
        }
        if pczt.transparent.outputs.is_empty()
            && !has_pq_outputs
            && !has_shielded_outputs
            && !has_zip233_output
        {
            return Err(Error::NoOutputs);
        }

        let anchor_requirement =
            crate::common::AnchorRequirement::for_pre_authorization(pczt.global.tx_version);

        let ParsedPczt {
            mut global,
            transparent,
            mut sapling,
            mut orchard,
            mut ironwood,
            tx_data,
        } = pczt.extract_tx_data(
            anchor_requirement,
            |t| {
                t.extract_effects()
                    .map_err(ExtractError::TransparentExtract)
            },
            |s| {
                crate::extract_sapling_effects(s, anchor_requirement)
                    .map_err(ExtractError::SaplingExtract)
            },
            |o| {
                crate::extract_orchard_effects(o, anchor_requirement)
                    .map_err(ExtractError::OrchardExtract)
            },
            |i| {
                crate::extract_orchard_effects(i, anchor_requirement)
                    .map_err(ExtractError::IronwoodExtract)
            },
        )?;

        // After shielded IO finalization, the transaction effects cannot be modified
        // because dummy spends will have been signed.
        if has_shielded_spends || has_shielded_outputs || global.is_v7() {
            global.freeze_modifications();
        }
        let sighash_data = precompute_sighash_data(&global, tx_data, &transparent)?;

        // The Sapling bundle is always finalized: unlike the Orchard-protocol
        // Transaction Extractor, the Sapling one requires `bsk` to be set even when
        // the bundle is empty.
        // An empty Orchard-protocol bundle carries no value commitment information
        // and contributes nothing to the transaction; leave its `bsk` unset so that
        // it stays in its canonical empty form (and so remains omissible by, or
        // representable in, the serialization formats).
        match &sighash_data {
            PcztSighashData::PreV7(data) => {
                let shielded_sighash = *data
                    .signature_hash(&SignableInput::Shielded)
                    .map_err(ExtractError::Sighash)?
                    .as_ref();
                sapling
                    .bundle
                    .finalize_io(shielded_sighash, &mut rng)
                    .map_err(Error::SaplingFinalize)?;
                if has_orchard_actions {
                    orchard
                        .bundle
                        .finalize_io(shielded_sighash, &mut rng)
                        .map_err(Error::OrchardFinalize)?;
                }
                if has_ironwood_actions {
                    ironwood
                        .bundle
                        .finalize_io(shielded_sighash, &mut rng)
                        .map_err(Error::IronwoodFinalize)?;
                }
            }
            PcztSighashData::V7(data) => {
                let spend_sighashes = (0..sapling.bundle.spends().len())
                    .map(|index| {
                        data.signature_hash(&V7SignatureContext::SaplingSpend { index })
                            .map(|hash| *hash.as_ref())
                            .map_err(ExtractError::Sighash)
                    })
                    .collect::<Result<alloc::vec::Vec<_>, _>>()?;
                sapling
                    .bundle
                    .finalize_io_with_sighashes(&spend_sighashes, &mut rng)
                    .map_err(Error::SaplingFinalize)?;

                macro_rules! finalize_orchard_pool {
                    ($bundle:expr, $action:ident, $finalize:ident) => {{
                        let bundle = &mut $bundle;
                        let action_sighashes = (0..bundle.bundle.actions().len())
                            .map(|index| {
                                data.signature_hash(&V7SignatureContext::$action { index })
                                    .map(|hash| *hash.as_ref())
                                    .map_err(ExtractError::Sighash)
                            })
                            .collect::<Result<alloc::vec::Vec<_>, _>>()?;
                        bundle
                            .bundle
                            .finalize_io_with_sighashes(&action_sighashes, &mut rng)
                            .map_err(Error::$finalize)?;
                    }};
                }

                if has_orchard_actions {
                    finalize_orchard_pool!(orchard, OrchardAction, OrchardFinalize);
                }
                if has_ironwood_actions {
                    finalize_orchard_pool!(ironwood, IronwoodAction, IronwoodFinalize);
                }
            }
        }

        Ok(Pczt {
            global,
            transparent: crate::transparent::Bundle::serialize_from(transparent),
            sapling: sapling.reserialize(),
            orchard: orchard.reserialize(),
            ironwood: ironwood.reserialize(),
        })
    }
}

/// Errors that can occur while finalizing the IO of a PCZT.
#[derive(Debug)]
pub enum Error {
    Extract(crate::ExtractError),
    NoOutputs,
    NoSpends,
    IronwoodFinalize(orchard::pczt::IoFinalizerError),
    OrchardFinalize(orchard::pczt::IoFinalizerError),
    SaplingFinalize(sapling::pczt::IoFinalizerError),
}

impl From<crate::ExtractError> for Error {
    fn from(e: crate::ExtractError) -> Self {
        Error::Extract(e)
    }
}
