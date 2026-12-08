//! The IO Finalizer role (anyone can execute).
//!
//! - Sets the appropriate bits in `Global.tx_modifiable` to 0.
//! - Updates the various bsk values using the rcv information from spends and outputs.

use rand_core::{CryptoRng, Rng};
use zcash_primitives::transaction::sighash::{SignableInput, SignatureHashError};

use zcash_primitives::transaction::sighash::V7SignatureContext;

use crate::{
    ExtractError, ParsedPczt, Pczt,
    common::{
        FLAG_SHIELDED_MODIFIABLE, FLAG_TRANSPARENT_INPUTS_MODIFIABLE,
        FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE,
    },
    is_v7_version, precompute_sighash_data, sighash,
};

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
    pub fn finalize_io<R: Rng + CryptoRng>(self, mut rng: R) -> Result<Pczt, Error> {
        let Self { pczt } = self;

        let has_orchard_actions = !pczt.orchard.actions.is_empty();
        let has_ironwood_actions = !pczt.ironwood.actions.is_empty();
        let has_sapling_spends = !pczt.sapling.spends.is_empty();
        let has_shielded_spends = has_sapling_spends || has_orchard_actions || has_ironwood_actions;
        let has_shielded_outputs =
            !(pczt.sapling.outputs.is_empty() && !has_orchard_actions && !has_ironwood_actions);

        // We can't build a transaction that has no spends or outputs.
        // However, we don't attempt to reject an entirely dummy transaction.
        if pczt.transparent.inputs.is_empty() && !has_shielded_spends {
            return Err(Error::NoSpends);
        }
        if pczt.transparent.outputs.is_empty() && !has_shielded_outputs {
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
        if has_shielded_spends || has_shielded_outputs {
            global.tx_modifiable &= !(FLAG_TRANSPARENT_INPUTS_MODIFIABLE
                | FLAG_TRANSPARENT_OUTPUTS_MODIFIABLE
                | FLAG_SHIELDED_MODIFIABLE);
        }
        let sighash_data = precompute_sighash_data(&global, tx_data, &transparent)?;
        let is_v7 = is_v7_version(global.tx_version);
        let shielded_sighash = (!is_v7)
            .then(|| sighash(&sighash_data, &SignableInput::Shielded))
            .transpose()?;

        // The Sapling bundle is always finalized: unlike the Orchard-protocol
        // Transaction Extractor, the Sapling one requires `bsk` to be set even when
        // the bundle is empty.
        if is_v7 {
            {
                // Every Spend has its own index, so the bundle needs one digest per Spend.
                // An empty bundle finalizes from an empty vector.
                let spend_sighashes = (0..sapling.bundle.spends().len())
                    .map(|index| {
                        sighash(
                            &sighash_data,
                            &SignableInput::V7(V7SignatureContext::SaplingSpend { index }),
                        )
                    })
                    .collect::<Result<alloc::vec::Vec<_>, _>>()?;
                sapling
                    .bundle
                    .finalize_io_with_sighashes(&spend_sighashes, &mut rng)
                    .map_err(Error::SaplingFinalize)?;
            }
        } else {
            sapling
                .bundle
                .finalize_io(
                    shielded_sighash.expect("pre-v7 signs a shared shielded digest"),
                    &mut rng,
                )
                .map_err(Error::SaplingFinalize)?;
        }

        macro_rules! finalize_orchard_pool {
            ($bundle:expr, $action:ident, $finalize:ident) => {{
                let bundle = &mut $bundle;
                if is_v7 {
                    {
                        // Every action has its own index, so the bundle needs one digest
                        // per action.
                        let action_sighashes = (0..bundle.bundle.actions().len())
                            .map(|index| {
                                sighash(
                                    &sighash_data,
                                    &SignableInput::V7(V7SignatureContext::$action { index }),
                                )
                            })
                            .collect::<Result<alloc::vec::Vec<_>, _>>()?;
                        bundle
                            .bundle
                            .finalize_io_with_sighashes(&action_sighashes, &mut rng)
                            .map_err(Error::$finalize)?;
                    }
                } else {
                    bundle
                        .bundle
                        .finalize_io(
                            shielded_sighash.expect("pre-v7 signs a shared shielded digest"),
                            &mut rng,
                        )
                        .map_err(Error::$finalize)?;
                }
            }};
        }

        // An empty Orchard-protocol bundle carries no value commitment information
        // and contributes nothing to the transaction; leave its `bsk` unset so that
        // it stays in its canonical empty form (and so remains omissible by, or
        // representable in, the serialization formats).
        if has_orchard_actions {
            finalize_orchard_pool!(orchard, OrchardAction, OrchardFinalize);
        }
        if has_ironwood_actions {
            finalize_orchard_pool!(ironwood, IronwoodAction, IronwoodFinalize);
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
    /// A signing context could not be hashed.
    SignatureHash(SignatureHashError),
}

impl From<crate::ExtractError> for Error {
    fn from(e: crate::ExtractError) -> Self {
        Error::Extract(e)
    }
}

impl From<SignatureHashError> for Error {
    fn from(error: SignatureHashError) -> Self {
        Self::SignatureHash(error)
    }
}
