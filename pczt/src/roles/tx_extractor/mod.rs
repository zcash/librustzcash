//! The Transaction Extractor role (anyone can execute).
//!
//! - Creates bindingSig and extracts the final transaction.

use alloc::vec::Vec;
use core::{cell::RefCell, marker::PhantomData};

use rand_core::{CryptoRng, Rng};

use zcash_primitives::transaction::{
    AllTransaction as Transaction, Authorization,
    components::{Bundles, Orchard, Sapling},
    sighash::{PrecomputedSighashData, SignableInput, SignatureHashError},
};

use ::transparent::sighash::TransparentAuthorizingContext;

use zcash_primitives::transaction::sighash::V7SignatureContext;

use crate::Pczt;

/// A borrowed view of the digests covering the signatures of one shielded bundle.
#[derive(Clone, Copy)]
enum ShieldedSighashes<'a> {
    /// Every spend or action and the binding signature sign one digest shared by every
    /// shielded bundle.
    Shared(&'a [u8; 32]),
    /// Each spend or action and the binding signature sign their own digest.
    PerItem {
        items: &'a [[u8; 32]],
        binding: &'a [u8; 32],
    },
}

/// The digests the shielded signatures of a transaction are created against.
enum ExtractorSighashes {
    /// Every shielded input of a pre-v7 transaction signs one shared digest.
    Shared([u8; 32]),
    /// Each bundle of a v7 transaction has its own per-item and binding digests.
    V7 {
        sapling: Option<PerItemSighashes>,
        orchard: Option<PerItemSighashes>,
        ironwood: Option<PerItemSighashes>,
    },
}

struct PerItemSighashes {
    items: Vec<[u8; 32]>,
    binding: [u8; 32],
}

impl PerItemSighashes {
    fn view(&self) -> ShieldedSighashes<'_> {
        ShieldedSighashes::PerItem {
            items: &self.items,
            binding: &self.binding,
        }
    }
}

impl ExtractorSighashes {
    fn sapling(&self) -> Option<ShieldedSighashes<'_>> {
        match self {
            Self::Shared(sighash) => Some(ShieldedSighashes::Shared(sighash)),
            Self::V7 { sapling, .. } => sapling.as_ref().map(PerItemSighashes::view),
        }
    }

    fn orchard(&self) -> Option<ShieldedSighashes<'_>> {
        match self {
            Self::Shared(sighash) => Some(ShieldedSighashes::Shared(sighash)),
            Self::V7 { orchard, .. } => orchard.as_ref().map(PerItemSighashes::view),
        }
    }

    fn ironwood(&self) -> Option<ShieldedSighashes<'_>> {
        match self {
            Self::Shared(sighash) => Some(ShieldedSighashes::Shared(sighash)),
            Self::V7 { ironwood, .. } => ironwood.as_ref().map(PerItemSighashes::view),
        }
    }
}

mod orchard;
pub use self::orchard::OrchardError;
pub type IronwoodError = OrchardError;

mod sapling;
pub use self::sapling::SaplingError;

mod transparent;
pub use self::transparent::TransparentError;

pub struct TransactionExtractor<'a> {
    pczt: Pczt,
    sapling_vk: Option<(
        &'a ::sapling::circuit::SpendVerifyingKey,
        &'a ::sapling::circuit::OutputVerifyingKey,
    )>,
    orchard_vk: Option<&'a ::orchard::circuit::VerifyingKey>,
    _unused: PhantomData<&'a ()>,
}

impl<'a> TransactionExtractor<'a> {
    /// Instantiates the Transaction Extractor role with the given PCZT.
    pub fn new(pczt: Pczt) -> Self {
        Self {
            pczt,
            sapling_vk: None,
            orchard_vk: None,
            _unused: PhantomData,
        }
    }

    /// Provides the Sapling Spend and Output verifying keys for validating the Sapling
    /// proofs (if any).
    ///
    /// If not provided, and the PCZT has a Sapling bundle, [`Self::extract`] will return
    /// an error.
    pub fn with_sapling(
        mut self,
        spend_vk: &'a ::sapling::circuit::SpendVerifyingKey,
        output_vk: &'a ::sapling::circuit::OutputVerifyingKey,
    ) -> Self {
        self.sapling_vk = Some((spend_vk, output_vk));
        self
    }

    /// Provides an existing Orchard verifying key for validating the Orchard proof (if
    /// any).
    ///
    /// If not provided, and the PCZT has an Orchard bundle, an Orchard verifying key will
    /// be generated on the fly.
    pub fn with_orchard(mut self, orchard_vk: &'a ::orchard::circuit::VerifyingKey) -> Self {
        self.orchard_vk = Some(orchard_vk);
        self
    }

    /// Attempts to extract a valid transaction from the PCZT.
    ///
    /// `rng` provides the randomness for the binding signatures and for the batch
    /// validation of the extracted transaction.
    ///
    /// Returns [`Error::Transaction`] if the transaction cannot be serialized.
    pub fn extract<R: Rng + CryptoRng>(self, mut rng: R) -> Result<Transaction, Error> {
        let Self {
            pczt,
            sapling_vk,
            orchard_vk,
            _unused,
        } = self;

        let crate::ParsedPczt { tx_data, .. } = pczt.extract_tx_data::<Unbound, Error>(
            crate::common::AnchorRequirement::Required,
            |t| {
                t.extract()
                    .map_err(|e| Error::Transparent(TransparentError::Extract(e)))
            },
            |s| {
                s.extract()
                    .map_err(|e| Error::Sapling(SaplingError::Extract(e)))
            },
            |o| {
                o.extract()
                    .map_err(|e| Error::Orchard(OrchardError::Extract(e)))
            },
            |i| {
                i.extract()
                    .map_err(|e| Error::Ironwood(IronwoodError::Extract(e)))
            },
        )?;

        // The commitment being signed is shared across all shielded inputs before
        // version 7; version 7 gives each Spend, action and binding signature its own
        // digest, so compute those before the transaction is consumed.
        let sighash_data =
            PrecomputedSighashData::new(tx_data, &()).map_err(crate::ExtractError::Digest)?;
        let is_v7 = matches!(
            sighash_data.tx().version(),
            zcash_primitives::transaction::TxVersion::V7
        );

        let sighashes = if is_v7 {
            ExtractorSighashes::V7 {
                sapling: sighash_data
                    .tx()
                    .sapling_bundle()
                    .map(|b| {
                        v7_bundle_sighashes(
                            &sighash_data,
                            b.shielded_spends().len(),
                            |index| V7SignatureContext::SaplingSpend { index },
                            V7SignatureContext::SaplingBinding,
                        )
                    })
                    .transpose()?,
                orchard: sighash_data
                    .tx()
                    .orchard_bundle()
                    .map(|b| {
                        v7_bundle_sighashes(
                            &sighash_data,
                            b.actions().len(),
                            |index| V7SignatureContext::OrchardAction { index },
                            V7SignatureContext::OrchardBinding,
                        )
                    })
                    .transpose()?,
                ironwood: sighash_data
                    .tx()
                    .ironwood_bundle()
                    .map(|b| {
                        v7_bundle_sighashes(
                            &sighash_data,
                            b.actions().len(),
                            |index| V7SignatureContext::IronwoodAction { index },
                            V7SignatureContext::IronwoodBinding,
                        )
                    })
                    .transpose()?,
            }
        } else {
            ExtractorSighashes::Shared(
                *sighash_data
                    .signature_hash(&SignableInput::Shielded)?
                    .as_ref(),
            )
        };

        let tx_data = sighash_data.into_tx();

        let sapling_sighashes = sighashes.sapling();
        let orchard_sighashes = sighashes.orchard();
        let ironwood_sighashes = sighashes.ironwood();

        // Create the binding signatures. The bundle mappers each need the RNG, and
        // `try_map_bundles` calls them one at a time.
        let binding_rng = RefCell::new(&mut rng);
        let map_orchard_protocol =
            |bundle: Option<::orchard::Bundle<::orchard::pczt::Unbound, _>>,
             sighashes: Option<ShieldedSighashes<'_>>| {
                bundle
                    .map(|bundle| match sighashes.ok_or(Error::SighashMismatch)? {
                        ShieldedSighashes::Shared(sighash) => bundle
                            .apply_binding_signature(*sighash, &mut **binding_rng.borrow_mut())
                            .ok_or(Error::SighashMismatch),
                        ShieldedSighashes::PerItem { items, binding } => bundle
                            .apply_binding_signature_with_sighashes(
                                items,
                                *binding,
                                &mut **binding_rng.borrow_mut(),
                            )
                            .ok_or(Error::SighashMismatch),
                    })
                    .transpose()
            };
        let tx_data = tx_data.try_map_bundles(
            |t| Ok(t.map(|t| t.map_authorization(transparent::RemoveInputInfo))),
            |s| {
                s.map(|s| match sapling_sighashes.ok_or(Error::SighashMismatch)? {
                    ShieldedSighashes::Shared(sighash) => s
                        .apply_binding_signature(*sighash, &mut **binding_rng.borrow_mut())
                        .ok_or(Error::SighashMismatch),
                    ShieldedSighashes::PerItem { items, binding } => s
                        .apply_binding_signature_with_sighashes(
                            items,
                            *binding,
                            &mut **binding_rng.borrow_mut(),
                        )
                        .ok_or(Error::SighashMismatch),
                })
                .transpose()
            },
            |o| map_orchard_protocol(o, orchard_sighashes),
            |i| map_orchard_protocol(i, ironwood_sighashes),
        )?;

        let tx = tx_data.freeze().map_err(Error::Transaction)?;

        // Now that we have a supposedly fully-authorized transaction, verify it.
        if let Some(bundle) = tx.sapling_bundle() {
            let (spend_vk, output_vk) = sapling_vk.ok_or(Error::SaplingRequired)?;

            sapling::verify_bundle(
                &mut rng,
                bundle,
                spend_vk,
                output_vk,
                sapling_sighashes.ok_or(Error::SighashMismatch)?,
            )
            .map_err(Error::Sapling)?;
        }
        if let Some(bundle) = tx.orchard_bundle() {
            orchard::verify_bundle(
                &mut rng,
                bundle,
                orchard_vk,
                orchard_sighashes.ok_or(Error::SighashMismatch)?,
            )
            .map_err(Error::Orchard)?;
        }
        if let Some(bundle) = tx.ironwood_bundle() {
            orchard::verify_bundle(
                &mut rng,
                bundle,
                orchard_vk,
                ironwood_sighashes.ok_or(Error::SighashMismatch)?,
            )
            .map_err(Error::Ironwood)?;
        }

        Ok(tx)
    }
}

/// Computes the signature hash of every Spend or action of a bundle, plus that of its
/// binding signature.
fn v7_bundle_sighashes<TA, A>(
    sighash_data: &PrecomputedSighashData<A>,
    count: usize,
    index_context: impl Fn(usize) -> V7SignatureContext<'static>,
    binding_context: V7SignatureContext<'static>,
) -> Result<PerItemSighashes, SignatureHashError>
where
    TA: TransparentAuthorizingContext<zcash_protocol::value::Zatoshis>,
    A: Authorization<Transparent = zcash_primitives::transaction::parts::Transparent<TA>>,
    TA: ::transparent::bundle::Authorization,
{
    let spends = (0..count)
        .map(|index| {
            sighash_data
                .signature_hash(&SignableInput::V7(index_context(index)))
                .map(|hash| *hash.as_ref())
        })
        .collect::<Result<_, _>>()?;
    let binding = *sighash_data
        .signature_hash(&SignableInput::V7(binding_context))?
        .as_ref();
    Ok(PerItemSighashes {
        items: spends,
        binding,
    })
}

struct Unbound;

impl Authorization for Unbound {}

impl Bundles for Unbound {
    type Transparent = zcash_primitives::transaction::parts::Transparent<
        ::transparent::pczt::Unbound<zcash_protocol::value::Zatoshis>,
    >;
    type Sprout = zcash_primitives::transaction::components::Sprout;
    type Sapling = Sapling<::sapling::pczt::Unbound>;
    type Orchard = Orchard<::orchard::pczt::Unbound>;
    type Ironwood = Self::Orchard;
}

/// Errors that can occur while extracting a transaction from a PCZT.
#[derive(Debug)]
pub enum Error {
    Extract(crate::ExtractError),
    Ironwood(IronwoodError),
    Orchard(OrchardError),
    Sapling(SaplingError),
    SaplingRequired,
    /// A signing context could not be hashed.
    SignatureHash(SignatureHashError),
    SighashMismatch,
    /// The extracted transaction cannot be serialized.
    Transaction(corez::io::Error),
    Transparent(TransparentError),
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
