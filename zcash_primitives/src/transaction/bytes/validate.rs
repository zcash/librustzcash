//! Transaction-local validation of version 7 transactions.
//!
//! The byte parser in this module's parent enforces only the ZIP 248 parsing
//! rules and the bundle encodings. This module adds the consensus rules that
//! can be checked from a single transaction, including the registry rules for
//! entries the byte layer retains without interpretation. It then converts
//! every known bundle to its typed representation, which enforces the bundle's
//! domain and canonical field checks, and applies the typed transaction-local
//! consensus rules.

use transparent::bundle::OutPoint;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Parameters},
    value::Zatoshis,
};

use crate::transaction::{
    Transaction, TxVersion, V7BundleMap, V7ConsensusError, V7ValidationError,
    bytes::{TransactionBytes, V7TransactionBodyBytes},
    check_pq_output_protocol,
    zip248::{self, BundleType, BundleVariant},
};

impl TransactionBytes {
    /// Validates a version 7 transaction against the transaction-local
    /// consensus rules of [ZIP 248] and returns its typed representation.
    ///
    /// The byte parser has already enforced the parsing rules. This method
    /// additionally enforces:
    ///
    /// - registration of every `(bundleType, bundleVariant)` in any map and
    ///   compatibility of version 7 with the encoded consensus branch;
    /// - the registry's prohibited map columns, including the coinbase
    ///   authorizing column and the fee and ZIP 233 NSM effecting and
    ///   authorizing columns;
    /// - a corresponding effecting bundle for every value pool delta entry
    ///   whose bundle type has effecting data;
    /// - authorizing data for a transparent bundle with inputs and for every
    ///   Sapling, Orchard, or Ironwood effecting bundle, and supported
    ///   signature-hash information in every authorizing entry;
    /// - assigned coinbase lockbox identifiers, coinbase spend restrictions, the
    ///   [ZIP 219] ban on Sapling outputs in coinbase transactions, nonnegative
    ///   Orchard and Sapling pool balances, the Orchard `enableCrossAddress`
    ///   restriction, fee delta signs, the coinbase value pool delta relation,
    ///   equality of coinbase expiry and encoded block heights, value conservation,
    ///   and the input- and output-side conditions.
    ///
    /// Every known bundle is converted to its typed representation, so the
    /// bundle's domain and canonical field checks (curve points, proof
    /// encodings, flag bits) are applied. A bundle whose type or
    /// variant is not registered is rejected rather than converted.
    /// Network activation requires [`Self::validate_v7_at`], using the actual
    /// containing or target block height. The encoded branch ID and expiry height
    /// alone do not establish activation.
    ///
    /// The coinbase relation `coinbaseDelta = blockSubsidy - sum(mLockboxDeposits) -
    /// floor(6 * feeDelta / 10)` is checked using the encoded values. Block
    /// context is still required to verify that `feeDelta` equals the actual
    /// aggregate fees, so that the derived ZIP 235 NSM contribution and miner
    /// fees are correct for the block. This method also leaves coinbase placement
    /// and the coinbase's expiry height and `blockHeight`, `blockSubsidy`, and
    /// per-lockbox deposits matching the block, issuance schedule, and funding
    /// streams to the caller, including the presence of every expected nonzero
    /// deposit and absence of deposits into lockboxes with no funding at that height.
    ///
    /// The transparent delta must equal the negated output total when there are no
    /// inputs, and cannot be less than that total otherwise. With inputs, the caller
    /// must additionally check the delta against the referenced UTXO values.
    /// Null transparent prevouts and Orchard-family bundles enabling neither
    /// spends nor outputs are rejected. The NU6.3 ban on Orchard-pool actions
    /// in coinbase transactions also applies to version 7.
    /// The variant-0 transparent `SIGHASH_ALL` rule is also delegated: identifying
    /// signatures passed to `OP_CHECKSIG*` and `OP_CHECKMULTISIG*` requires the
    /// referenced `scriptPubKey` and script execution.
    /// PQ inputs additionally require UTXO-kind checks and execution of the committed
    /// body, including its hash, script limits, signature budget, and Bonsai
    /// signatures. Coinbase maturity and shielding restrictions apply to both kinds
    /// of transparent coin and also require UTXO context.
    ///
    /// # Errors
    ///
    /// Returns [`V7ValidationError::NotV7`] if this is not a version 7
    /// transaction, [`V7ValidationError::UnrecognizedBranchId`] if the encoded
    /// consensus branch ID is not a recognized
    /// [`BranchId`],
    /// [`V7ValidationError::NotActivated`] if version 7 is incompatible with the
    /// encoded consensus branch, [`V7ValidationError::UnsupportedSighashInfo`]
    /// for unsupported signature-hash information, and the other
    /// [`V7ValidationError`] variants for the rules listed above.
    ///
    /// [ZIP 219]: https://zips.z.cash/zip-0219
    /// [ZIP 248]: https://zips.z.cash/zip-0248
    pub fn validate_v7(&self) -> Result<Transaction, V7ValidationError> {
        if self.version() != TxVersion::V7 {
            return Err(V7ValidationError::NotV7);
        }
        let raw_branch_id = self
            .raw_consensus_branch_id()
            .ok_or(V7ValidationError::NotV7)?;
        let branch_id = BranchId::try_from(raw_branch_id).map_err(|_| {
            V7ValidationError::UnrecognizedBranchId {
                branch_id: raw_branch_id,
            }
        })?;
        if !TxVersion::V7.valid_in_branch(branch_id) {
            return Err(V7ValidationError::NotActivated { branch_id });
        }
        let expiry_height = u32::from(self.expiry_height());
        let body = self.body().as_v7().ok_or(V7ValidationError::NotV7)?;
        if body.coinbase().is_none() && expiry_height > zip248::MAX_EXPIRY_HEIGHT {
            return Err(V7ValidationError::InvalidExpiryHeight { expiry_height });
        }

        check_registry(body)?;
        check_required_effects(body)?;
        check_required_auth(body)?;
        check_coinbase_restrictions(body)?;
        check_orchard_cross_address(body)?;

        for auth in body.auth_bundles() {
            if auth.has_unsupported_sighash_info() {
                return Err(V7ValidationError::UnsupportedSighashInfo {
                    bundle: auth.digest_key(),
                });
            }
        }

        if let Some(transparent) = body.transparent() {
            for (index, output) in transparent.pq_outputs().iter().enumerate() {
                check_pq_output_protocol(index, output.format(), output.scheme())
                    .map_err(V7ValidationError::Consensus)?;
                Zatoshis::from_nonnegative_i64_le_bytes(output.value().to_i64().to_le_bytes())
                    .map_err(|_| {
                        V7ValidationError::Consensus(V7ConsensusError::InvalidPqOutputValue {
                            index,
                        })
                    })?;
            }
            for (index, input) in transparent.pq_inputs().iter().enumerate() {
                if OutPoint::from(*input.prevout()) == OutPoint::NULL {
                    return Err(V7ValidationError::Consensus(
                        V7ConsensusError::NullPqPrevout { index },
                    ));
                }
            }
        }

        let transaction =
            Transaction::from_v7_body_ref(body, branch_id, self.lock_time(), self.expiry_height())?;

        transaction
            .check_v7_consensus_rules()
            .map_err(V7ValidationError::Consensus)?;

        Ok(transaction)
    }

    /// Validates V7 transaction-local rules and availability on a network.
    ///
    /// `height` is the containing or target block height, not the expiry height.
    /// Checks [`Self::validate_v7`] and
    /// [`Transaction::check_v7_contextual_rules`](crate::transaction::TransactionData::check_v7_contextual_rules).
    /// Other block- and UTXO-context checks described by [`Self::validate_v7`]
    /// remain the caller's responsibility.
    ///
    /// Returns the errors of [`Self::validate_v7`] and contextual errors wrapped
    /// in [`V7ValidationError::Consensus`].
    pub fn validate_v7_at<P: Parameters>(
        &self,
        params: &P,
        height: BlockHeight,
    ) -> Result<Transaction, V7ValidationError> {
        if self.version() != TxVersion::V7 {
            return Err(V7ValidationError::NotV7);
        }
        let raw_branch_id = self
            .raw_consensus_branch_id()
            .ok_or(V7ValidationError::NotV7)?;
        let branch_id = BranchId::try_from(raw_branch_id).map_err(|_| {
            V7ValidationError::UnrecognizedBranchId {
                branch_id: raw_branch_id,
            }
        })?;
        crate::transaction::check_v7_network_context(params, height, branch_id)
            .map_err(V7ValidationError::Consensus)?;
        let transaction = self.validate_v7()?;
        transaction
            .check_v7_contextual_rules(params, height)
            .map_err(V7ValidationError::Consensus)?;
        Ok(transaction)
    }
}

/// Checks that every entry in every map names a registered bundle type and
/// variant, and that the entry's map is permitted by the registry.
fn check_registry(body: &V7TransactionBodyBytes) -> Result<(), V7ValidationError> {
    for entry in body.value_pool_deltas() {
        check_registry_entry(
            entry.bundle_type(),
            entry.bundle_variant(),
            V7BundleMap::ValuePoolDeltas,
        )?;
    }
    for bundle in body.effect_bundles() {
        check_registry_entry(
            bundle.bundle_type(),
            bundle.bundle_variant(),
            V7BundleMap::EffectBundles,
        )?;
    }
    for bundle in body.auth_bundles() {
        check_registry_entry(
            bundle.bundle_type(),
            bundle.bundle_variant(),
            V7BundleMap::AuthBundles,
        )?;
    }
    Ok(())
}

/// Checks one `(bundleType, bundleVariant)` entry against the registry.
fn check_registry_entry(
    bundle_type: BundleType,
    bundle_variant: BundleVariant,
    map: V7BundleMap,
) -> Result<(), V7ValidationError> {
    if !bundle_type.is_known() {
        return Err(V7ValidationError::UnknownBundleType { bundle_type });
    }
    if !bundle_variant.is_known() {
        return Err(V7ValidationError::UnknownBundleVariant {
            bundle_type,
            bundle_variant,
        });
    }
    let Some(row) = zip248::bundle_registry_row(bundle_type) else {
        return Err(V7ValidationError::UnknownBundleType { bundle_type });
    };
    if row.reserved {
        return Err(V7ValidationError::ReservedBundleType { bundle_type });
    }
    let permitted = match map {
        V7BundleMap::ValuePoolDeltas => row.value_pool_deltas,
        V7BundleMap::EffectBundles => row.effect_bundles,
        V7BundleMap::AuthBundles => row.auth_bundles,
    };
    if !permitted {
        return Err(V7ValidationError::ProhibitedBundleEntry { bundle_type, map });
    }
    Ok(())
}

/// Checks that every value pool delta entry whose bundle type has effecting
/// data has a corresponding effecting bundle.
fn check_required_effects(body: &V7TransactionBodyBytes) -> Result<(), V7ValidationError> {
    for entry in body.value_pool_deltas() {
        let bundle_type = entry.bundle_type();
        if !bundle_type.is_known() {
            // The registry check reports the unknown type.
            continue;
        }
        let present = match bundle_type {
            BundleType::TRANSPARENT => body.transparent().is_some(),
            BundleType::COINBASE => body.coinbase().is_some(),
            BundleType::SAPLING => body.sapling().is_some(),
            BundleType::ORCHARD => body.orchard().is_some(),
            BundleType::IRONWOOD => body.ironwood().is_some(),
            BundleType::FEE | BundleType::ZIP233_NSM => true,
            _ => true,
        };
        if !present {
            return Err(V7ValidationError::MissingEffectBundle { bundle_type });
        }
    }
    Ok(())
}

/// Checks that every effecting bundle that requires authorizing data has it.
///
/// Every Sapling, Orchard, or Ironwood effecting entry requires a matching
/// authorizing entry. Empty shielded effecting entries are rejected by the byte layer.
fn check_required_auth(body: &V7TransactionBodyBytes) -> Result<(), V7ValidationError> {
    if let Some(transparent) = body.transparent() {
        let tx_in_count = transparent.input_count();
        if tx_in_count > 0 && body.transparent_auth().is_none() {
            return Err(V7ValidationError::MissingTransparentAuth { tx_in_count });
        }
    }
    if body.sapling().is_some() && body.sapling_auth().is_none() {
        return Err(V7ValidationError::MissingShieldedAuth {
            bundle_type: BundleType::SAPLING,
        });
    }
    for (bundle_type, present) in [
        (BundleType::ORCHARD, body.orchard().is_some()),
        (BundleType::IRONWOOD, body.ironwood().is_some()),
    ] {
        if present && body.auth_bundle(bundle_type).is_none() {
            return Err(V7ValidationError::MissingShieldedAuth { bundle_type });
        }
    }
    Ok(())
}

/// Checks the coinbase spend restrictions at the byte layer.
///
/// The typed consensus check repeats these for directly constructed transaction
/// data; checking them here gives a rule-specific error before conversion and
/// covers bundles whose domain fields are invalid.
fn check_coinbase_restrictions(body: &V7TransactionBodyBytes) -> Result<(), V7ValidationError> {
    if body.coinbase().is_none() {
        return Ok(());
    }

    if let Some(transparent) = body.transparent() {
        let tx_in_count = transparent.input_count();
        if tx_in_count > 0 {
            return Err(V7ValidationError::Consensus(
                crate::transaction::V7ConsensusError::CoinbaseTransparentInputs { tx_in_count },
            ));
        }
    }

    if let Some(sapling) = body.sapling() {
        let spend_count = sapling.spends().len();
        if spend_count > 0 {
            return Err(V7ValidationError::Consensus(
                crate::transaction::V7ConsensusError::CoinbaseSaplingSpends { spend_count },
            ));
        }
        let output_count = sapling.outputs().len();
        if output_count > 0 {
            return Err(V7ValidationError::Consensus(
                crate::transaction::V7ConsensusError::CoinbaseSaplingOutputs { output_count },
            ));
        }
    }

    /// The `enableSpends` bit of `flagsOrchard`.
    const FLAG_SPENDS_ENABLED: u8 = 0b0000_0001;

    for bundle in [body.orchard(), body.ironwood()].into_iter().flatten() {
        if bundle.flags() & FLAG_SPENDS_ENABLED != 0 {
            return Err(V7ValidationError::Consensus(
                crate::transaction::V7ConsensusError::CoinbaseEnableSpendsOrchardSet,
            ));
        }
    }

    Ok(())
}

/// Checks the Orchard `enableCrossAddress` restriction at the byte layer.
///
/// The bit is unrestricted in an Ironwood bundle. Typed conversion also
/// enforces this rule; checking it here gives a rule-specific error before
/// conversion.
fn check_orchard_cross_address(body: &V7TransactionBodyBytes) -> Result<(), V7ValidationError> {
    /// The `enableCrossAddress` bit of `flagsOrchard`.
    const FLAG_CROSS_ADDRESS_ENABLED: u8 = 0b0000_0100;

    if let Some(orchard) = body.orchard()
        && orchard.flags() & FLAG_CROSS_ADDRESS_ENABLED != 0
    {
        return Err(V7ValidationError::Consensus(
            crate::transaction::V7ConsensusError::OrchardEnableCrossAddressSet,
        ));
    }
    Ok(())
}
