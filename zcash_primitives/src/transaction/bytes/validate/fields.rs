//! Rule facts and native field validation for selected bundle representations.

use crate::transaction::{
    IronwoodBundle, OrchardBundle, SaplingBundle, Transaction, TransparentBundle, V7ConsensusError,
    V7ValidationError,
    bytes::{CheckedShieldedBundle, V7OrchardBundleBytes},
    parts::{
        BundleCodecError, BundleContext, BundleFieldValidationError, BundleFieldValidators,
        Bundles, ByteIronwood, ByteOrchard, ByteSapling, DecodeBundle, EncodeBundle,
        NativeTransparentFields, OrchardV7Facts, OrchardV7Rules, OrchardWire, SaplingV7Rules,
        SaplingWire, Transparent, TransparentAccounting, TransparentWire, V7ByteIronwoodEffects,
        V7ByteOrchardEffects, V7ByteSaplingEffects, V7ShieldedEffects, ValidateBundleFields,
    },
    zip248::BundleType,
};

#[cfg(feature = "sapling")]
use crate::transaction::parts::{NativeSaplingFields, Sapling};

#[cfg(feature = "orchard")]
use crate::transaction::parts::{Ironwood, NativeIronwoodFields, NativeOrchardFields, Orchard};

impl SaplingV7Rules for ByteSapling {
    fn counts(bundle: &Self::Bundle) -> (usize, usize) {
        match bundle.wire() {
            SaplingWire::V4(wire, _) => (wire.spends().len(), wire.outputs().len()),
            SaplingWire::V5OrV6(wire) => (wire.spends().len(), wire.outputs().len()),
            SaplingWire::V7(wire, _) => (
                wire.effects().spends().len(),
                wire.effects().outputs().len(),
            ),
        }
    }
}

impl SaplingV7Rules for V7ByteSaplingEffects {
    fn counts(bundle: &Self::Bundle) -> (usize, usize) {
        (
            bundle.effects().spends().len(),
            bundle.effects().outputs().len(),
        )
    }
}

/// The Orchard-family flag enabling spends.
const FLAG_SPENDS_ENABLED: u8 = 0b0000_0001;
/// The Orchard-family flag enabling outputs.
const FLAG_OUTPUTS_ENABLED: u8 = 0b0000_0010;
/// The Orchard-family flag enabling cross-address transfers.
const FLAG_CROSS_ADDRESS_ENABLED: u8 = 0b0000_0100;

fn orchard_facts(actions: usize, flags: u8, matching_version: bool) -> OrchardV7Facts {
    OrchardV7Facts::new(
        actions,
        flags & FLAG_SPENDS_ENABLED != 0,
        flags & FLAG_OUTPUTS_ENABLED != 0,
        flags & FLAG_CROSS_ADDRESS_ENABLED != 0,
        matching_version,
    )
}

macro_rules! impl_byte_orchard_rules {
    ($part:ty) => {
        impl OrchardV7Rules<CheckedShieldedBundle<OrchardWire>> for $part {
            fn facts(bundle: &CheckedShieldedBundle<OrchardWire>) -> OrchardV7Facts {
                match bundle.wire() {
                    OrchardWire::V7(wire, _) => {
                        orchard_facts(wire.effects().actions().len(), wire.effects().flags(), true)
                    }
                    OrchardWire::V5OrV6(wire) => {
                        orchard_facts(wire.actions().len(), wire.flags(), false)
                    }
                }
            }
        }
    };
}

impl_byte_orchard_rules!(ByteOrchard);
impl_byte_orchard_rules!(ByteIronwood);

macro_rules! impl_orchard_effect_rules {
    ($part:ty) => {
        impl OrchardV7Rules<V7ShieldedEffects<V7OrchardBundleBytes>> for $part {
            fn facts(bundle: &V7ShieldedEffects<V7OrchardBundleBytes>) -> OrchardV7Facts {
                orchard_facts(
                    bundle.effects().actions().len(),
                    bundle.effects().flags(),
                    true,
                )
            }
        }
    };
}

impl_orchard_effect_rules!(V7ByteOrchardEffects);
impl_orchard_effect_rules!(V7ByteIronwoodEffects);

fn field_error(source: BundleCodecError) -> BundleFieldValidationError {
    match source {
        BundleCodecError::InvalidEncoding(source) => {
            BundleFieldValidationError::InvalidFields(source)
        }
        BundleCodecError::BundleUnavailable { .. } | BundleCodecError::SproutUnavailable => {
            BundleFieldValidationError::Unavailable
        }
    }
}

impl ValidateBundleFields<TransparentWire> for NativeTransparentFields {
    fn validate_bundle_fields(
        &self,
        wire: &TransparentWire,
        context: BundleContext,
    ) -> Result<(), BundleFieldValidationError> {
        Transparent::<transparent::bundle::Authorized>::decode_bundle(wire.clone(), context)
            .map(|_| ())
            .map_err(field_error)
    }
}

#[cfg(feature = "sapling")]
impl ValidateBundleFields<SaplingWire> for NativeSaplingFields {
    fn validate_bundle_fields(
        &self,
        wire: &SaplingWire,
        context: BundleContext,
    ) -> Result<(), BundleFieldValidationError> {
        Sapling::<sapling::bundle::Authorized>::decode_bundle(wire.clone(), context)
            .map(|_| ())
            .map_err(field_error)
    }
}

#[cfg(feature = "orchard")]
macro_rules! impl_orchard_field_validation {
    ($validator:ty, $native:ident) => {
        impl ValidateBundleFields<OrchardWire> for $validator {
            fn validate_bundle_fields(
                &self,
                wire: &OrchardWire,
                context: BundleContext,
            ) -> Result<(), BundleFieldValidationError> {
                $native::<orchard::bundle::Authorized>::decode_bundle(wire.clone(), context)
                    .map(|_| ())
                    .map_err(field_error)
            }
        }
    };
}

#[cfg(feature = "orchard")]
impl_orchard_field_validation!(NativeOrchardFields, Orchard);
#[cfg(feature = "orchard")]
impl_orchard_field_validation!(NativeIronwoodFields, Ironwood);

pub(super) fn validate_transaction_fields<B: Bundles>(
    transaction: &Transaction<B>,
    validators: &BundleFieldValidators<
        impl ValidateBundleFields<TransparentWire>,
        impl ValidateBundleFields<SaplingWire>,
        impl ValidateBundleFields<OrchardWire>,
        impl ValidateBundleFields<OrchardWire>,
    >,
) -> Result<(), V7ValidationError>
where
    B::Transparent: TransparentAccounting + EncodeBundle<TransparentWire, TransparentBundle<B>>,
    B::Sapling: EncodeBundle<SaplingWire, SaplingBundle<B>>,
    B::Orchard: EncodeBundle<OrchardWire, OrchardBundle<B>>,
    B::Ironwood: EncodeBundle<OrchardWire, IronwoodBundle<B>>,
{
    if !transaction.uninterpreted_bundles().is_empty() {
        return Err(V7ValidationError::Consensus(
            V7ConsensusError::UnsupportedBundles,
        ));
    }
    let context = |bundle_type| transaction.bundle_context(transaction.version(), bundle_type);
    let convert_error = |bundle_type, source| V7ValidationError::BundleFields {
        bundle: context(bundle_type).bundle_id(),
        source,
    };
    if let Some(bundle) = transaction.transparent_bundle() {
        let context = context(BundleType::TRANSPARENT);
        B::Transparent::encode_bundle(bundle, context)
            .map_err(field_error)
            .and_then(|wire| {
                validators
                    .transparent()
                    .validate_bundle_fields(&wire, context)
            })
            .map_err(|source| convert_error(BundleType::TRANSPARENT, source))?;
    }
    if let Some(bundle) = transaction.sapling_bundle() {
        let context = context(BundleType::SAPLING);
        B::Sapling::encode_bundle(bundle, context)
            .map_err(field_error)
            .and_then(|wire| validators.sapling().validate_bundle_fields(&wire, context))
            .map_err(|source| convert_error(BundleType::SAPLING, source))?;
    }
    if let Some(bundle) = transaction.orchard_bundle() {
        let context = context(BundleType::ORCHARD);
        B::Orchard::encode_bundle(bundle, context)
            .map_err(field_error)
            .and_then(|wire| validators.orchard().validate_bundle_fields(&wire, context))
            .map_err(|source| convert_error(BundleType::ORCHARD, source))?;
    }
    if let Some(bundle) = transaction.ironwood_bundle() {
        let context = context(BundleType::IRONWOOD);
        B::Ironwood::encode_bundle(bundle, context)
            .map_err(field_error)
            .and_then(|wire| validators.ironwood().validate_bundle_fields(&wire, context))
            .map_err(|source| convert_error(BundleType::IRONWOOD, source))?;
    }
    Ok(())
}
