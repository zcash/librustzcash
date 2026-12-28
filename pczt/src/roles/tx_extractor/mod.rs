//! The Transaction Extractor role (anyone can execute).
//!
//! - Creates bindingSig and extracts the final transaction.

use alloc::vec::Vec;
use core::{cell::RefCell, marker::PhantomData};

use rand_core::{CryptoRng, Rng};

use ::transparent::{
    bundle::pq::verification::{BonsaiSignatureChecker, SpendError},
    sighash::TransparentAuthorizingContext,
};
use zcash_primitives::transaction::{
    Authorization, Transaction, TxVersion, V7ConsensusError,
    sighash::{PrecomputedSighashData, SignableInput, V7SighashData, V7SignatureContext},
};

use crate::{Pczt, validation::BranchPolicy};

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
    /// Returns [`Error::V7Consensus`] for errors from
    /// [`TransactionData::check_v7_consensus_rules`](zcash_primitives::transaction::TransactionData::check_v7_consensus_rules).
    /// Earlier PCZT validation,
    /// including expiry-height validation, returns [`Error::Extract`].
    /// Returns [`Error::PqContextMismatch`] if the outpoint of a PQ input differs from
    /// the outpoint of its spent coin in the extracted transparent bundle.
    /// Returns [`Error::PqSpend`] if the input script of a PQ input does not authorize
    /// the spend of its coin.
    /// Block- and UTXO-context checks remain the caller's responsibility.
    pub fn extract<R: Rng + CryptoRng>(self, mut rng: R) -> Result<Transaction, Error> {
        let Self {
            pczt,
            sapling_vk,
            orchard_vk,
            _unused,
        } = self;

        // Checked here but reported after the bundle-independent extraction checks.
        let sighashes = pczt.validate_v7_sighashes();
        let crate::ParsedPczt { tx_data, .. } = pczt.extract_tx_data::<Unbound, Error>(
            BranchPolicy::RecognizedOnly,
            crate::common::AnchorRequirement::Required,
            |t| {
                sighashes.map_err(Error::InvalidPczt)?;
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
        let (tx_data, sighashes) = if tx_data.version() == TxVersion::V7 {
            tx_data
                .check_v7_consensus_rules()
                .map_err(Error::V7Consensus)?;
            let sighash_data = V7SighashData::from_authorizing_context(&tx_data, &())
                .map_err(crate::ExtractError::Digest)?;
            if let Some(bundle) = tx_data.transparent_bundle() {
                let spent_pq_outputs = bundle.authorization().spent_pq_outputs();
                for (index, (input, (prevout, coin))) in
                    bundle.pq_inputs().iter().zip(spent_pq_outputs).enumerate()
                {
                    if input.prevout() != prevout {
                        return Err(Error::PqContextMismatch { index });
                    }
                    let digest = sighash_data
                        .signature_hash(&V7SignatureContext::Pq { index })
                        .map_err(crate::ExtractError::Sighash)?;
                    coin.verify_spend(
                        input.script_sig(),
                        &BonsaiSignatureChecker::new(
                            *digest.as_ref(),
                            tx_data.lock_time(),
                            input.sequence(),
                        ),
                    )
                    .map_err(|error| Error::PqSpend { index, error })?;
                }
            }
            let sighashes = ExtractorSighashes::V7 {
                sapling: tx_data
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
                orchard: tx_data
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
                ironwood: tx_data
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
            };
            (tx_data, sighashes)
        } else {
            let sighash_data =
                PrecomputedSighashData::new(tx_data, &()).map_err(crate::ExtractError::Digest)?;
            let sighashes = ExtractorSighashes::Shared(
                *sighash_data
                    .signature_hash(&SignableInput::Shielded)
                    .map_err(crate::ExtractError::Sighash)?
                    .as_ref(),
            );
            (sighash_data.into_tx(), sighashes)
        };

        let sapling_sighashes = sighashes.sapling();
        let orchard_sighashes = sighashes.orchard();
        let ironwood_sighashes = sighashes.ironwood();

        // Create the binding signatures. The bundle mappers each need the RNG, and
        // `try_map_bundles` calls them one at a time.
        let binding_rng = RefCell::new(&mut rng);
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
            |o| {
                // `try_map_bundles` applies this closure to the Orchard bundle and then
                // the Ironwood bundle, which have distinct digests. The bundle's own pool
                // selects which set applies.
                o.map(|o| {
                    let value_pool = o.bundle_version().value_pool();
                    let sighashes = match value_pool {
                        ::orchard::ValuePool::Orchard => orchard_sighashes,
                        ::orchard::ValuePool::Ironwood => ironwood_sighashes,
                    }
                    .ok_or(Error::SighashMismatch)?;
                    match sighashes {
                        ShieldedSighashes::Shared(sighash) => o
                            .apply_binding_signature(*sighash, &mut **binding_rng.borrow_mut())
                            .ok_or(Error::SighashMismatch),
                        ShieldedSighashes::PerItem { items, binding } => o
                            .apply_binding_signature_with_sighashes(
                                items,
                                *binding,
                                &mut **binding_rng.borrow_mut(),
                            )
                            .map_err(|e| match value_pool {
                                ::orchard::ValuePool::Orchard => {
                                    Error::Orchard(OrchardError::Extract(e))
                                }
                                ::orchard::ValuePool::Ironwood => {
                                    Error::Ironwood(IronwoodError::Extract(e))
                                }
                            }),
                    }
                })
                .transpose()
            },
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
fn v7_bundle_sighashes(
    sighash_data: &V7SighashData,
    count: usize,
    index_context: impl Fn(usize) -> V7SignatureContext,
    binding_context: V7SignatureContext,
) -> Result<PerItemSighashes, crate::ExtractError> {
    let spends = (0..count)
        .map(|index| {
            sighash_data
                .signature_hash(&index_context(index))
                .map(|hash| *hash.as_ref())
                .map_err(crate::ExtractError::Sighash)
        })
        .collect::<Result<_, _>>()?;
    let binding = *sighash_data
        .signature_hash(&binding_context)
        .map_err(crate::ExtractError::Sighash)?
        .as_ref();
    Ok(PerItemSighashes {
        items: spends,
        binding,
    })
}

struct Unbound;

impl Authorization for Unbound {
    type TransparentAuth = ::transparent::pczt::Unbound<zcash_protocol::value::Zatoshis>;
    type SaplingAuth = ::sapling::pczt::Unbound;
    type OrchardAuth = ::orchard::pczt::Unbound;
}

/// Errors that can occur while extracting a transaction from a PCZT.
///
/// Match with a fallback arm to handle additional errors:
///
/// ```
/// use pczt::roles::tx_extractor::Error;
///
/// fn describe(error: &Error) -> &'static str {
///     match error {
///         Error::SaplingRequired => "Sapling verifying keys are required",
///         _ => "Transaction extraction failed",
///     }
/// }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The PCZT violates a transaction-wide invariant.
    InvalidPczt(crate::ValidationError),
    Extract(crate::ExtractError),
    Ironwood(IronwoodError),
    Orchard(OrchardError),
    Sapling(SaplingError),
    SaplingRequired,
    /// A PQ input's outpoint does not match the spent-coin context.
    PqContextMismatch {
        /// The position of the input in the list of PQ inputs.
        index: usize,
    },
    /// A PQ input's final script does not authorize its spent coin.
    PqSpend {
        /// The position of the input in the list of PQ inputs.
        index: usize,
        /// The reason that the script does not authorize the spend.
        error: SpendError,
    },
    SighashMismatch,
    /// The extracted transaction cannot be serialized.
    Transaction(corez::io::Error),
    Transparent(TransparentError),
    /// An error from
    /// [`TransactionData::check_v7_consensus_rules`](zcash_primitives::transaction::TransactionData::check_v7_consensus_rules).
    ///
    /// Earlier PCZT validation errors, including invalid expiry heights, use [`Error::Extract`].
    V7Consensus(V7ConsensusError),
}

impl Error {
    /// Reports whether this extraction error is a transaction-local V7 consensus
    /// violation.
    ///
    /// - **Preconditions:** None.
    /// - **Inputs:** None.
    /// - **Outputs:** `true` for these errors:
    ///   - [`Error::V7Consensus`], from
    ///     [`TransactionData::check_v7_consensus_rules`](zcash_primitives::transaction::TransactionData::check_v7_consensus_rules);
    ///   - [`ExtractError::V7NotActivated`](crate::ExtractError::V7NotActivated):
    ///     the consensus branch does not permit V7 transactions;
    ///   - [`ExtractError::InvalidExpiryHeight`](crate::ExtractError::InvalidExpiryHeight):
    ///     the expiry height is above the V7 bound;
    ///   - [`ExtractError::TransparentValueBalance`](crate::ExtractError::TransparentValueBalance):
    ///     a transparent output or the combined output total exceeds MAX_MONEY;
    ///   - [`ExtractError::TooManySignatureIndices`](crate::ExtractError::TooManySignatureIndices):
    ///     a pool has more signatures than V7 signature indices can address;
    ///   - [`ExtractError::TooManyPqSignatureIndices`](crate::ExtractError::TooManyPqSignatureIndices):
    ///     the PQ transparent list exceeds the same signature index range;
    ///   - [`ExtractError::TransactionBalance`](crate::ExtractError::TransactionBalance)
    ///     with `ValueImbalance` or `FeeOutOfRange`: the value balances do not
    ///     give a fee in the monetary range, or do not match the stored fee.
    ///
    ///   `false` for every other error, including PCZT format and completeness
    ///   errors, invalid spent-coin value metadata
    ///   ([`ValidationError::ValueOutOfRange`](crate::ValidationError::ValueOutOfRange)
    ///   for the transparent pool), and failed proof or signature verification. A
    ///   `false` result does not show that the transaction is valid.
    /// - **Side effects:** None.
    pub fn is_v7_consensus_violation(&self) -> bool {
        matches!(
            self,
            Self::V7Consensus(_)
                | Self::Extract(
                    crate::ExtractError::V7NotActivated
                        | crate::ExtractError::InvalidExpiryHeight
                        | crate::ExtractError::TransparentValueBalance(_)
                        | crate::ExtractError::TooManySignatureIndices { .. }
                        | crate::ExtractError::TooManyPqSignatureIndices { .. }
                        | crate::ExtractError::TransactionBalance(
                            zcash_primitives::transaction::TransactionBalanceError::ValueImbalance
                                | zcash_primitives::transaction::TransactionBalanceError::FeeOutOfRange(_)
                        )
                )
        )
    }
}

impl From<crate::ExtractError> for Error {
    fn from(e: crate::ExtractError) -> Self {
        Error::Extract(e)
    }
}
