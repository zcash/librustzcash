//! Transaction-local validation of version 7 transactions.
//!
//! The byte parser in this module's parent enforces only the ZIP 248 parsing
//! rules and the bundle encodings. This module adds the consensus rules that
//! can be checked from a single transaction. Native field interpretation is a
//! separate capability and is required by the full validation entry points.

mod fields;

use blake2b_simd::Hash as Blake2bHash;

use transparent::bundle::OutPoint;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Parameters},
    value::Zatoshis,
};

use crate::transaction::{
    IronwoodBundle, OrchardBundle, SaplingBundle, Transaction, TransactionDigest,
    TransparentBundle, TxVersion, V7BundleMap, V7ConsensusError, V7ValidationError, Zip244Digests,
    bytes::{TransactionBytes, V7TransactionBodyBytes},
    check_pq_output_protocol,
    parts::{
        BundleFieldValidators, Bundles, ByteBundles, CheckV7Effects, DecodeBundle, EncodeBundle,
        OrchardWire, SaplingWire, ShieldedBalance, TransparentAccounting, TransparentWire,
        ValidateBundleFields,
    },
    txid::TxIdDigester,
    zip248::{self, BundleType, BundleVariant},
};

#[cfg(all(feature = "sapling", feature = "orchard"))]
use crate::transaction::{
    AllNativeTransaction, Authorized,
    parts::{
        NativeBundles, NativeIronwoodFields, NativeOrchardFields, NativeSaplingFields,
        NativeTransparentFields,
    },
};

impl TransactionBytes {
    /// Checks the wire, structural, and transaction-local consensus rules of [ZIP 248].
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
    /// These checks use byte-backed rule facts. Native field validity, proof and
    /// signature verification are excluded. A bundle whose type or
    /// variant is not registered is rejected rather than converted.
    /// Network activation requires [`Self::check_v7_rules_at`], using the actual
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
    pub fn check_v7_rules(&self) -> Result<(), V7ValidationError> {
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

        let transaction = Transaction::<ByteBundles>::from_v7_body_ref(
            body,
            branch_id,
            self.lock_time(),
            self.expiry_height(),
        )?;

        transaction
            .check_v7_consensus_rules()
            .map_err(V7ValidationError::Consensus)?;

        Ok(())
    }

    /// Checks V7 wire and transaction-local rules and network availability.
    ///
    /// `height` is the containing or target block height, not the expiry height.
    /// Checks [`Self::check_v7_rules`] and
    /// [`Transaction::check_v7_contextual_rules`](crate::transaction::TransactionData::check_v7_contextual_rules).
    /// Native field validity, proof and signature verification, and other block-
    /// and UTXO-context checks described by [`Self::check_v7_rules`]
    /// remain the caller's responsibility.
    ///
    /// Returns the errors of [`Self::check_v7_rules`] and contextual errors wrapped
    /// in [`V7ValidationError::Consensus`].
    pub fn check_v7_rules_at<P: Parameters>(
        &self,
        params: &P,
        height: BlockHeight,
    ) -> Result<(), V7ValidationError> {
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
        self.check_v7_rules()?;
        let body = self.body().as_v7().ok_or(V7ValidationError::NotV7)?;
        for bundle_type in body
            .value_pool_deltas()
            .iter()
            .map(|entry| entry.bundle_type())
            .chain(
                body.effect_bundles()
                    .iter()
                    .map(|entry| entry.bundle_type()),
            )
        {
            if !bundle_type.is_available(params, height) {
                return Err(V7ValidationError::Consensus(
                    V7ConsensusError::BundleNotActivated { bundle_type },
                ));
            }
        }
        Ok(())
    }
}

impl TransactionBytes {
    /// Validates V7 local rules and native fields, retaining the selected representations.
    ///
    /// Includes [`Self::check_v7_rules`] and native domain and canonical-field
    /// checks for every present selected bundle using `validators`. Byte-backed
    /// storage is retained. Validators are selected independently of storage and
    /// enabled features; absent slots are skipped. An unavailable validator
    /// returns an error for present data.
    /// Unsupported signing declarations and uninterpreted entries are rejected.
    /// This does not verify proofs or signatures, establish network activation,
    /// or perform the block- and UTXO-context checks documented by
    /// [`Self::check_v7_rules`].
    ///
    /// Returns rule, conversion, digest, and typed field-validation errors.
    ///
    /// ```
    /// use zcash_primitives::transaction::{
    ///     bytes::TransactionBytes,
    ///     parts::{BundleFieldValidators, ByteBundles, NativeTransparentFields, UnavailableFields},
    /// };
    ///
    /// # fn validate(bytes: &TransactionBytes) -> Result<(), zcash_primitives::transaction::V7ValidationError> {
    /// let validators = BundleFieldValidators::new(
    ///     NativeTransparentFields, UnavailableFields, UnavailableFields, UnavailableFields,
    /// );
    /// // Present shielded data reports unavailable, even with native features enabled.
    /// let transaction = bytes.validate_v7_as::<ByteBundles>(&validators)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn validate_v7_as<B: Bundles>(
        &self,
        validators: &BundleFieldValidators<
            impl ValidateBundleFields<TransparentWire>,
            impl ValidateBundleFields<SaplingWire>,
            impl ValidateBundleFields<OrchardWire>,
            impl ValidateBundleFields<OrchardWire>,
        >,
    ) -> Result<Transaction<B>, V7ValidationError>
    where
        B::Transparent: TransparentAccounting
            + CheckV7Effects<TransparentBundle<B>>
            + DecodeBundle<TransparentWire, TransparentBundle<B>>
            + EncodeBundle<TransparentWire, TransparentBundle<B>>,
        B::Sapling: ShieldedBalance<SaplingBundle<B>>
            + CheckV7Effects<SaplingBundle<B>>
            + DecodeBundle<SaplingWire, SaplingBundle<B>>
            + EncodeBundle<SaplingWire, SaplingBundle<B>>,
        B::Orchard: ShieldedBalance<OrchardBundle<B>>
            + CheckV7Effects<OrchardBundle<B>>
            + DecodeBundle<OrchardWire, OrchardBundle<B>>
            + EncodeBundle<OrchardWire, OrchardBundle<B>>,
        B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
            + CheckV7Effects<IronwoodBundle<B>>
            + DecodeBundle<OrchardWire, IronwoodBundle<B>>
            + EncodeBundle<OrchardWire, IronwoodBundle<B>>,
        TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
    {
        self.check_v7_rules()?;
        let transaction = Transaction::<B>::from_v7_body_ref(
            self.body().as_v7().ok_or(V7ValidationError::NotV7)?,
            self.consensus_branch_id().ok_or(V7ValidationError::NotV7)?,
            self.lock_time(),
            self.expiry_height(),
        )?;
        fields::validate_transaction_fields(&transaction, validators)?;
        Ok(transaction)
    }

    /// Validates V7 local rules, native fields, and activation at the inclusion height.
    ///
    /// Returns the errors of [`Self::validate_v7_as`] and [`Self::check_v7_rules_at`].
    /// Proof, signature, and remaining block- and UTXO-context checks are excluded.
    pub fn validate_v7_as_at<B: Bundles, P: Parameters>(
        &self,
        params: &P,
        height: BlockHeight,
        validators: &BundleFieldValidators<
            impl ValidateBundleFields<TransparentWire>,
            impl ValidateBundleFields<SaplingWire>,
            impl ValidateBundleFields<OrchardWire>,
            impl ValidateBundleFields<OrchardWire>,
        >,
    ) -> Result<Transaction<B>, V7ValidationError>
    where
        B::Transparent: TransparentAccounting
            + CheckV7Effects<TransparentBundle<B>>
            + DecodeBundle<TransparentWire, TransparentBundle<B>>
            + EncodeBundle<TransparentWire, TransparentBundle<B>>,
        B::Sapling: ShieldedBalance<SaplingBundle<B>>
            + CheckV7Effects<SaplingBundle<B>>
            + DecodeBundle<SaplingWire, SaplingBundle<B>>
            + EncodeBundle<SaplingWire, SaplingBundle<B>>,
        B::Orchard: ShieldedBalance<OrchardBundle<B>>
            + CheckV7Effects<OrchardBundle<B>>
            + DecodeBundle<OrchardWire, OrchardBundle<B>>
            + EncodeBundle<OrchardWire, OrchardBundle<B>>,
        B::Ironwood: ShieldedBalance<IronwoodBundle<B>>
            + CheckV7Effects<IronwoodBundle<B>>
            + DecodeBundle<OrchardWire, IronwoodBundle<B>>
            + EncodeBundle<OrchardWire, IronwoodBundle<B>>,
        TxIdDigester: TransactionDigest<B, Digest = Zip244Digests<Blake2bHash>>,
    {
        self.check_v7_rules_at(params, height)?;
        self.validate_v7_as::<B>(validators)
    }

    /// Validates V7 local rules and native fields and constructs all-native bundles.
    ///
    /// See [`Self::validate_v7_as`] for checks and errors. No proof or signature
    /// verification is performed.
    #[cfg(all(feature = "sapling", feature = "orchard"))]
    pub fn validate_v7(&self) -> Result<AllNativeTransaction, V7ValidationError> {
        self.validate_v7_as::<NativeBundles<Authorized>>(&BundleFieldValidators::new(
            NativeTransparentFields,
            NativeSaplingFields,
            NativeOrchardFields,
            NativeIronwoodFields,
        ))
    }

    /// Validates V7 local rules, native fields, and network activation.
    ///
    /// See [`Self::validate_v7_as_at`] for checks and errors.
    #[cfg(all(feature = "sapling", feature = "orchard"))]
    pub fn validate_v7_at<P: Parameters>(
        &self,
        params: &P,
        height: BlockHeight,
    ) -> Result<AllNativeTransaction, V7ValidationError> {
        self.validate_v7_as_at::<NativeBundles<Authorized>, P>(
            params,
            height,
            &BundleFieldValidators::new(
                NativeTransparentFields,
                NativeSaplingFields,
                NativeOrchardFields,
                NativeIronwoodFields,
            ),
        )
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

#[cfg(test)]
mod tests {
    use core::num::NonZeroU8;

    use zcash_protocol::consensus::{BlockHeight, BranchId, MAIN_NETWORK};

    use crate::transaction::{
        V7ConsensusError, V7ValidationError,
        bytes::{
            CoinbaseBundleBytes, OrchardActionBytes, OrchardSignatureBytes, SaplingOutputBytes,
            SaplingSignatureBytes, SighashInfo, TransactionBytes, TransparentEffectsBytes,
            TransparentOutputBytes, TransparentOutputValueBytes, TransparentScriptBytes,
            V7AuthBundleBytes, V7EffectBundleBytes, V7OrchardAuthBytes, V7OrchardBundleBytes,
            V7SaplingAuthBytes, V7SaplingBundleBytes, V7TransactionBodyBytes,
        },
        parts::{
            Absent, BundleFieldValidationError, BundleFieldValidators, BundleSet, ByteBundles,
            NativeTransparentFields, Transparent, UnavailableFields,
        },
        zip248::BundleType,
    };

    /// A height encoded identically by the expiry and coinbase fields.
    const HEIGHT: BlockHeight = BlockHeight::from_u32(1);

    const TRANSPARENT_FIELDS: BundleFieldValidators<
        NativeTransparentFields,
        UnavailableFields,
        UnavailableFields,
        UnavailableFields,
    > = BundleFieldValidators::new(
        NativeTransparentFields,
        UnavailableFields,
        UnavailableFields,
        UnavailableFields,
    );

    fn coinbase() -> V7EffectBundleBytes {
        V7EffectBundleBytes::Coinbase(
            CoinbaseBundleBytes::from_parts(HEIGHT, 0, vec![], vec![], None).unwrap(),
        )
    }

    fn bytes(
        effects: alloc::vec::Vec<V7EffectBundleBytes>,
        auth: alloc::vec::Vec<V7AuthBundleBytes>,
    ) -> TransactionBytes {
        TransactionBytes::from_v7_parts(
            BranchId::Nu8.into(),
            HEIGHT,
            V7TransactionBodyBytes::from_parts(vec![], effects, auth).unwrap(),
        )
        .unwrap()
    }

    fn sapling(sighash_info: SighashInfo) -> TransactionBytes {
        bytes(
            vec![
                coinbase(),
                V7EffectBundleBytes::Sapling(V7SaplingBundleBytes::from_parts(
                    vec![],
                    vec![SaplingOutputBytes::from_parts(
                        [0xff; 32], [0; 32], [0; 32], [0; 580], [0; 80],
                    )],
                )),
            ],
            vec![V7AuthBundleBytes::Sapling(V7SaplingAuthBytes::from_parts(
                None,
                vec![],
                vec![],
                vec![[0; 192]],
                Some(SaplingSignatureBytes::from_parts(sighash_info, [0; 64])),
            ))],
        )
    }

    fn check_field_error_source(error: &V7ValidationError) {
        let source = core::error::Error::source(error)
            .unwrap()
            .downcast_ref::<BundleFieldValidationError>()
            .unwrap();
        match source {
            BundleFieldValidationError::Unavailable => {
                assert!(core::error::Error::source(source).is_none());
            }
            BundleFieldValidationError::InvalidFields(_) => {
                assert!(
                    core::error::Error::source(source)
                        .unwrap()
                        .is::<corez::io::Error>()
                );
            }
        }
    }

    #[test]
    fn transparent_full_validation_needs_no_native_shielded_features() {
        let transaction = bytes(
            vec![
                V7EffectBundleBytes::Transparent(TransparentEffectsBytes::from_parts(
                    vec![],
                    vec![TransparentOutputBytes::from_parts(
                        TransparentOutputValueBytes::from_i64(0),
                        TransparentScriptBytes::from_bytes(vec![]),
                    )],
                    vec![],
                    vec![],
                    0,
                )),
                coinbase(),
            ],
            vec![],
        );
        transaction.check_v7_rules().unwrap();
        let checked = transaction
            .validate_v7_as::<ByteBundles>(&TRANSPARENT_FIELDS)
            .unwrap();
        assert!(checked.transparent_bundle().is_some());
        assert!(checked.sapling_bundle().is_none());

        type Selected =
            BundleSet<Transparent<transparent::bundle::Authorized>, Absent, Absent, Absent, Absent>;
        let selected = transaction
            .validate_v7_as::<Selected>(&TRANSPARENT_FIELDS)
            .unwrap();
        assert_eq!(selected.txid(), checked.txid());
        let mut encoded = alloc::vec::Vec::new();
        transaction.write(&mut encoded).unwrap();
        let read = crate::transaction::Transaction::<Selected>::read_and_validate_v7(
            &encoded[..],
            &TRANSPARENT_FIELDS,
        )
        .unwrap();
        assert_eq!(read.txid(), selected.txid());
        let mut transparent = alloc::vec::Vec::new();
        read.write_transparent(&mut transparent).unwrap();
        assert!(!transparent.is_empty());
        let unavailable = BundleFieldValidators::new(
            UnavailableFields,
            UnavailableFields,
            UnavailableFields,
            UnavailableFields,
        );
        assert!(matches!(
            transaction.validate_v7_as::<Selected>(&unavailable),
            Err(V7ValidationError::BundleFields {
                source: BundleFieldValidationError::Unavailable,
                ..
            }),
        ));
    }

    #[cfg(feature = "sapling")]
    #[test]
    fn explicit_native_sapling_fields_preserve_byte_storage() {
        let fixture = include_str!("../tests/data/zip_0248/signature_effects.txt")
            .lines()
            .find_map(|line| line.strip_prefix("sapling="))
            .unwrap();
        let effects = V7SaplingBundleBytes::read(&hex::decode(fixture).unwrap()).unwrap();
        let transaction = bytes(
            vec![
                coinbase(),
                V7EffectBundleBytes::Sapling(V7SaplingBundleBytes::from_parts(
                    vec![],
                    vec![effects.outputs()[0].clone()],
                )),
            ],
            vec![V7AuthBundleBytes::Sapling(V7SaplingAuthBytes::from_parts(
                None,
                vec![],
                vec![],
                vec![[0; 192]],
                Some(SaplingSignatureBytes::from_parts(SighashInfo::V0, [0; 64])),
            ))],
        );
        transaction.check_v7_rules().unwrap();
        assert!(matches!(
            transaction.validate_v7_as::<ByteBundles>(&TRANSPARENT_FIELDS),
            Err(V7ValidationError::BundleFields {
                source: BundleFieldValidationError::Unavailable,
                ..
            }),
        ));
        let native = BundleFieldValidators::new(
            UnavailableFields,
            crate::transaction::parts::NativeSaplingFields,
            UnavailableFields,
            UnavailableFields,
        );
        let checked = transaction.validate_v7_as::<ByteBundles>(&native).unwrap();
        assert_eq!(checked.to_bytes().unwrap(), transaction);
        type Selected =
            BundleSet<Absent, Absent, crate::transaction::parts::ByteSapling, Absent, Absent>;
        let selected = transaction.validate_v7_as::<Selected>(&native).unwrap();
        assert_eq!(selected.to_bytes().unwrap(), transaction);
        assert_eq!(selected.txid(), checked.txid());
    }

    #[test]
    fn structural_validation_does_not_claim_native_sapling_fields() {
        let transaction = sapling(SighashInfo::V0);
        transaction.check_v7_rules().unwrap();
        let error = transaction
            .validate_v7_as::<ByteBundles>(&TRANSPARENT_FIELDS)
            .unwrap_err();
        check_field_error_source(&error);
        let V7ValidationError::BundleFields { bundle, source } = error else {
            panic!("expected typed native field failure, got {error:?}");
        };
        assert_eq!(bundle.bundle_type(), BundleType::SAPLING);
        assert!(matches!(source, BundleFieldValidationError::Unavailable));
        #[cfg(feature = "sapling")]
        {
            let native = BundleFieldValidators::new(
                NativeTransparentFields,
                crate::transaction::parts::NativeSaplingFields,
                UnavailableFields,
                UnavailableFields,
            );
            let error = transaction
                .validate_v7_as::<ByteBundles>(&native)
                .unwrap_err();
            check_field_error_source(&error);
            assert!(matches!(
                error,
                V7ValidationError::BundleFields {
                    source: BundleFieldValidationError::InvalidFields(_),
                    ..
                },
            ));
        }
    }

    #[test]
    fn structural_validation_does_not_claim_native_ironwood_fields() {
        let transaction = bytes(
            vec![
                coinbase(),
                V7EffectBundleBytes::Ironwood(V7OrchardBundleBytes::from_parts(
                    vec![OrchardActionBytes::from_parts(
                        [0xff; 32], [0; 32], [0; 32], [0; 32], [0; 32], [0; 580], [0; 80],
                    )],
                    0b0000_0010,
                )),
            ],
            vec![V7AuthBundleBytes::Ironwood(V7OrchardAuthBytes::from_parts(
                Some([0; 32]),
                vec![0; crate::transaction::bytes::orchard::expected_proof_size(1).unwrap()],
                vec![OrchardSignatureBytes::from_parts(SighashInfo::V0, [0; 64])],
                Some(OrchardSignatureBytes::from_parts(SighashInfo::V0, [0; 64])),
            ))],
        );
        transaction.check_v7_rules().unwrap();
        let error = transaction
            .validate_v7_as::<ByteBundles>(&TRANSPARENT_FIELDS)
            .unwrap_err();
        check_field_error_source(&error);
        let V7ValidationError::BundleFields { bundle, source } = error else {
            panic!("expected typed native field failure, got {error:?}");
        };
        assert_eq!(bundle.bundle_type(), BundleType::IRONWOOD);
        assert!(matches!(source, BundleFieldValidationError::Unavailable));
        #[cfg(feature = "orchard")]
        {
            let native = BundleFieldValidators::new(
                NativeTransparentFields,
                UnavailableFields,
                UnavailableFields,
                crate::transaction::parts::NativeIronwoodFields,
            );
            let error = transaction
                .validate_v7_as::<ByteBundles>(&native)
                .unwrap_err();
            check_field_error_source(&error);
            assert!(matches!(
                error,
                V7ValidationError::BundleFields {
                    source: BundleFieldValidationError::InvalidFields(_),
                    ..
                },
            ));
        }
    }

    #[test]
    fn structural_validation_rejects_unsupported_known_sighash_declarations() {
        let transaction = sapling(SighashInfo::Unrecognized {
            variant: NonZeroU8::new(1).unwrap(),
            associated_data: vec![],
        });
        assert!(matches!(
            transaction.check_v7_rules(),
            Err(V7ValidationError::UnsupportedSighashInfo { .. })
        ));
        assert!(matches!(
            transaction.validate_v7_as::<ByteBundles>(&TRANSPARENT_FIELDS),
            Err(V7ValidationError::UnsupportedSighashInfo { .. })
        ));
    }

    #[test]
    fn contextual_validation_checks_activation_before_native_fields() {
        let transaction = sapling(SighashInfo::V0);
        assert!(matches!(
            transaction.check_v7_rules_at(&MAIN_NETWORK, HEIGHT),
            Err(V7ValidationError::Consensus(
                V7ConsensusError::NotActivatedAtHeight { .. }
            ))
        ));
        assert!(matches!(
            transaction.validate_v7_as_at::<ByteBundles, _>(
                &MAIN_NETWORK,
                HEIGHT,
                &TRANSPARENT_FIELDS
            ),
            Err(V7ValidationError::Consensus(
                V7ConsensusError::NotActivatedAtHeight { .. }
            ))
        ));
    }
}
