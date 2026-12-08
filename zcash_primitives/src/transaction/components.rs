//! Structs representing the components within Zcash transactions.
use core::{convert::Infallible, fmt::Debug};

use blake2b_simd::Hash;
use zcash_protocol::{consensus::BranchId, value::ZatBalance};

use super::{TxVersion, zip248::V7DigestError};

pub use super::parts::{
    AuthorizedOrchardPart, AuthorizedSaplingPart, EffectsOrchardPart, EffectsSaplingPart,
    TransparentPart,
};

#[cfg(any(feature = "sapling", feature = "orchard"))]
use core::marker::PhantomData;

#[cfg(feature = "orchard")]
pub mod orchard;
#[cfg(feature = "sapling")]
pub mod sapling;
pub mod sprout;
pub mod transparent;

pub use self::sprout::JsDescription;

// π_A + π_B + π_C
pub const GROTH_PROOF_SIZE: usize = 48 + 96 + 48;

/// Selects the types used to interpret the shielded parts of a transaction.
pub trait Bundles {
    /// The transparent part.
    type Transparent: TransparentPart;
    /// The Sprout part.
    type Sprout: SproutPart;
    /// The Sapling part.
    type Sapling: SaplingPart;
    /// The Orchard part.
    type Orchard: OrchardPart;
    /// The Ironwood part.
    type Ironwood: OrchardPart;
}

/// The representation and basic inspection of a Sprout bundle.
pub trait SproutPart: Sized {
    /// The selected representation, or an uninhabited type for a rejecting part.
    type Bundle: Debug;
    /// Whether the part can retain a bundle.
    type Retention: RetentionPolicy;
    /// The net value leaving the Sprout pool, or `None` if it is out of range.
    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance>;
}

/// Selects the Sprout protocol's native JoinSplit representation.
#[derive(Clone, Copy, Debug)]
pub struct Sprout;

impl SproutPart for Sprout {
    type Bundle = sprout::Bundle;
    type Retention = RetainEntries;

    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance> {
        bundle.value_balance()
    }
}

/// Selects uninterpreted Sprout wire fields.
#[derive(Clone, Copy, Debug)]
pub struct RetainSprout;

impl SproutPart for RetainSprout {
    type Bundle = super::bytes::SproutBundleBytes;
    type Retention = RetainEntries;

    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance> {
        bundle
            .joinsplits()
            .iter()
            .try_fold(ZatBalance::zero(), |acc, js| {
                let old = zcash_protocol::value::Zatoshis::from_u64(js.vpub_old()).ok()?;
                let new = zcash_protocol::value::Zatoshis::from_u64(js.vpub_new()).ok()?;
                acc + (ZatBalance::from(new) - ZatBalance::from(old))?
            })
    }
}

/// Rejects any present Sprout bundle.
#[derive(Clone, Copy, Debug)]
pub struct RejectSprout;

impl SproutPart for RejectSprout {
    type Bundle = Infallible;
    type Retention = RejectEntries;

    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance> {
        match *bundle {}
    }
}

/// The Sapling representation, its effecting data, and its retention policy.
///
/// Implementing this trait does not grant complete-transaction capabilities or
/// establish consensus validity. A bundle's effects must not change through a
/// shared reference: a transaction may cache the identifier derived from them.
pub trait SaplingPart: Sized {
    /// The Sapling bundle type, or an uninhabited type if not interpreted.
    type Bundle: Debug;
    /// Policy for uninterpreted entries of this protocol, including deltas.
    type Retention: RetentionPolicy;
    /// Whether wire conversion passes recognized v7 payloads to the part.
    const INTERPRET: bool = true;

    /// Whether the representation supports effects in the selected format.
    fn matches_version(_bundle: &Self::Bundle, _version: TxVersion) -> bool {
        true
    }
    /// Checks bundle-local v7 encoding constraints not guaranteed by this
    /// representation. Effects-only bundles need not contain authorization.
    ///
    /// Returns an error when the bundle cannot be encoded in v7. Implementors
    /// must override this if their bundle can contain unencodable fields, such
    /// as differing spend anchors.
    fn validate_v7(_bundle: &Self::Bundle) -> Result<(), V7DigestError> {
        Ok(())
    }
    /// Returns the net amount leaving the Sapling value pool, or `None` if it
    /// is outside the monetary range.
    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance>;
    /// Returns whether the bundle has neither spends nor outputs.
    fn is_empty(bundle: &Self::Bundle) -> bool;
    /// Returns the number of spends.
    fn spend_count(bundle: &Self::Bundle) -> usize;
    /// Computes the Sapling effecting commitment for `version`.
    ///
    /// Returns an error if the representation cannot commit to all effects
    /// required by that format.
    fn txid_digest(version: TxVersion, bundle: &Self::Bundle) -> Result<Hash, V7DigestError>;
}

/// The Orchard-protocol representation, its effecting data, and its retention
/// policy. Orchard and Ironwood use distinct commitment domains.
///
/// Implementing this trait does not grant complete-transaction capabilities or
/// establish consensus validity. A bundle's effects must not change through a
/// shared reference: a transaction may cache the identifier derived from them.
pub trait OrchardPart: Sized {
    /// The Orchard protocol bundle type, or an uninhabited type if not interpreted.
    type Bundle: Debug;
    /// Policy for uninterpreted entries of this protocol, including deltas.
    type Retention: RetentionPolicy;
    /// Whether wire conversion passes recognized v7 payloads to the part.
    const INTERPRET: bool = true;

    /// Returns the net amount leaving this bundle's value pool, or `None` if it
    /// is outside the monetary range.
    fn value_balance(bundle: &Self::Bundle) -> Option<ZatBalance>;
    /// Tests whether the bundle's encoding belongs in the requested legacy slot.
    fn matches_legacy_slot(
        bundle: &Self::Bundle,
        version: TxVersion,
        branch_id: BranchId,
        ironwood: bool,
    ) -> bool;
    /// Tests whether the bundle's encoding belongs in the requested v7 slot.
    fn matches_v7_slot(bundle: &Self::Bundle, ironwood: bool) -> bool;
    /// Checks bundle-local v7 encoding constraints not guaranteed by this
    /// representation. Effects-only bundles need not contain authorization.
    ///
    /// Returns an error when the bundle cannot be encoded in the selected v7
    /// pool. Implementors must override this if their bundle can contain
    /// unencodable fields.
    fn validate_v7(_bundle: &Self::Bundle, _ironwood: bool) -> Result<(), V7DigestError> {
        Ok(())
    }
    /// Returns the number of actions.
    fn action_count(bundle: &Self::Bundle) -> usize;
    /// Computes the effecting commitment for `version` and the selected pool.
    ///
    /// Returns an error if the representation cannot commit to all effects
    /// required by that format.
    fn txid_digest(
        version: TxVersion,
        bundle: &Self::Bundle,
        ironwood: bool,
    ) -> Result<Hash, V7DigestError>;
}

/// The handling of uninterpreted v7 entries for a protocol part.
pub trait RetentionPolicy: private::Policy {
    /// Whether uninterpreted entries, including value pool deltas, are allowed.
    const RETAIN: bool;
}

/// A policy permitting uninterpreted v7 entries.
pub struct RetainEntries;

impl RetentionPolicy for RetainEntries {
    const RETAIN: bool = true;
}

/// A policy prohibiting uninterpreted v7 entries.
pub struct RejectEntries;

impl RetentionPolicy for RejectEntries {
    const RETAIN: bool = false;
}

/// Whether mapping into `Target` preserves the source's ability to retain
/// uninterpreted entries. This relation is defined by the selected policies,
/// not by the bundle representation.
pub trait CanTransferTo<Target: RetentionPolicy>: RetentionPolicy {}

impl<P: RetentionPolicy> CanTransferTo<RetainEntries> for P {}
impl<P: RetentionPolicy> CanTransferTo<private::LegacyPolicy<true>> for P {}
impl CanTransferTo<RejectEntries> for RejectEntries {}
impl CanTransferTo<RejectEntries> for private::LegacyPolicy<false> {}
impl CanTransferTo<private::LegacyPolicy<false>> for RejectEntries {}
impl CanTransferTo<private::LegacyPolicy<false>> for private::LegacyPolicy<false> {}

/// Does not interpret Sapling bundles. By default, retains v7 Sapling wire
/// entries and rejects nonempty legacy Sapling bundles.
///
/// Use [`RejectSapling`] to reject retained Sapling entries as well.
#[derive(Clone, Copy, Debug)]
pub struct NoSapling<const RETAIN: bool = true>;

/// Does not interpret Orchard or Ironwood bundles. By default, retains their
/// v7 wire entries and rejects nonempty legacy Orchard and Ironwood bundles.
///
/// Use [`RejectOrchard`] to reject retained Orchard and Ironwood entries as well.
#[derive(Clone, Copy, Debug)]
pub struct NoOrchard<const RETAIN: bool = true>;

/// Rejects Sapling entries of any variant, including value pool deltas and
/// retained v7 entries.
///
/// A map cannot assert absence of a protocol held in a retain-capable part.
/// Construct or parse the rejecting type directly instead.
///
/// ```compile_fail
/// use zcash_primitives::transaction::{Authorized, TransactionData, components::RejectSapling};
///
/// fn narrow(tx: TransactionData<Authorized>) {
///     tx.map_bundles::<Authorized<RejectSapling>>(|b| b, |_| None, |b| b, |b| b);
/// }
/// ```
pub type RejectSapling = NoSapling<false>;

/// Rejects Orchard and Ironwood entries of any variant, including value pool
/// deltas and retained v7 entries.
pub type RejectOrchard = NoOrchard<false>;

/// Interprets Sapling bundles using the native protocol implementation.
#[cfg(feature = "sapling")]
#[derive(Clone, Debug)]
pub struct Sapling<A>(PhantomData<A>);

/// Interprets Orchard and Ironwood bundles using the native protocol implementation.
#[cfg(feature = "orchard")]
#[derive(Clone, Debug)]
pub struct Orchard<A>(PhantomData<A>);

/// A Sapling part that can be mapped to `Target` without discarding retained
/// Sapling entries or invalidating the target's retention policy.
pub trait MapSaplingTo<Target: SaplingPart>:
    SaplingPart<Retention: CanTransferTo<Target::Retention>>
{
}

impl<S, T> MapSaplingTo<T> for S
where
    S: SaplingPart<Retention: CanTransferTo<T::Retention>>,
    T: SaplingPart,
{
}

/// An Orchard part that can be mapped to `Target` without discarding retained
/// Orchard or Ironwood entries or invalidating the target's retention policy.
pub trait MapOrchardTo<Target: OrchardPart>:
    OrchardPart<Retention: CanTransferTo<Target::Retention>>
{
}

impl<O, T> MapOrchardTo<T> for O
where
    O: OrchardPart<Retention: CanTransferTo<T::Retention>>,
    T: OrchardPart,
{
}

/// A transparent part whose retention policy can be carried into `Target`.
pub trait MapTransparentTo<Target: TransparentPart>:
    TransparentPart<Retention: CanTransferTo<Target::Retention>>
{
}

impl<S: TransparentPart<Retention: CanTransferTo<T::Retention>>, T: TransparentPart>
    MapTransparentTo<T> for S
{
}

/// An anchor-preserving Sapling authorization mapper.
///
/// For native parts, use a `components::sapling::MapAuth` implementation. For two
/// uninterpreted parts, use `()`.
pub trait MapSaplingAuth<Source: SaplingPart, Target: SaplingPart> {
    /// Maps the bundle's authorization while preserving its effects.
    fn map_bundle(&mut self, bundle: Source::Bundle) -> Target::Bundle;
}

/// An anchor-preserving authorization mapper for both Orchard and Ironwood.
///
/// For native parts, use a `components::orchard::MapAuth` implementation. For two
/// uninterpreted parts, use `()`.
pub trait MapOrchardAuth<Source: OrchardPart, Target: OrchardPart> {
    /// Maps the bundle's authorization while preserving its effects.
    fn map_bundle(&mut self, bundle: Source::Bundle) -> Target::Bundle;
}

pub(crate) mod private {
    use super::*;

    pub trait Policy {}
    impl Policy for RetainEntries {}
    impl Policy for RejectEntries {}

    pub struct LegacyPolicy<const RETAIN: bool>;
    impl<const RETAIN: bool> Policy for LegacyPolicy<RETAIN> {}
    impl<const RETAIN: bool> RetentionPolicy for LegacyPolicy<RETAIN> {
        const RETAIN: bool = RETAIN;
    }
}

impl<const RETAIN: bool> SaplingPart for NoSapling<RETAIN> {
    type Bundle = Infallible;
    type Retention = private::LegacyPolicy<RETAIN>;
    const INTERPRET: bool = false;

    fn value_balance(bundle: &<Self as SaplingPart>::Bundle) -> Option<ZatBalance> {
        match *bundle {}
    }

    fn is_empty(bundle: &<Self as SaplingPart>::Bundle) -> bool {
        match *bundle {}
    }

    fn spend_count(bundle: &<Self as SaplingPart>::Bundle) -> usize {
        match *bundle {}
    }

    fn txid_digest(
        _: TxVersion,
        bundle: &<Self as SaplingPart>::Bundle,
    ) -> Result<Hash, V7DigestError> {
        match *bundle {}
    }
}

impl<const RETAIN: bool> OrchardPart for NoOrchard<RETAIN> {
    type Bundle = Infallible;
    type Retention = private::LegacyPolicy<RETAIN>;
    const INTERPRET: bool = false;

    fn value_balance(bundle: &<Self as OrchardPart>::Bundle) -> Option<ZatBalance> {
        match *bundle {}
    }

    fn matches_legacy_slot(
        bundle: &<Self as OrchardPart>::Bundle,
        _: TxVersion,
        _: BranchId,
        _: bool,
    ) -> bool {
        match *bundle {}
    }

    fn matches_v7_slot(bundle: &<Self as OrchardPart>::Bundle, _: bool) -> bool {
        match *bundle {}
    }

    fn action_count(bundle: &<Self as OrchardPart>::Bundle) -> usize {
        match *bundle {}
    }

    fn txid_digest(
        _: TxVersion,
        bundle: &<Self as OrchardPart>::Bundle,
        _: bool,
    ) -> Result<Hash, V7DigestError> {
        match *bundle {}
    }
}

#[cfg(feature = "sapling")]
impl<A: ::sapling::bundle::Authorization> SaplingPart for Sapling<A> {
    type Bundle = ::sapling::Bundle<A, ZatBalance>;
    type Retention = RetainEntries;

    fn validate_v7(bundle: &Self::Bundle) -> Result<(), V7DigestError> {
        sapling::v7_shared_anchor(bundle).map(|_| ())
    }

    fn value_balance(bundle: &<Self as SaplingPart>::Bundle) -> Option<ZatBalance> {
        Some(*bundle.value_balance())
    }

    fn is_empty(bundle: &<Self as SaplingPart>::Bundle) -> bool {
        bundle.shielded_spends().is_empty() && bundle.shielded_outputs().is_empty()
    }

    fn spend_count(bundle: &<Self as SaplingPart>::Bundle) -> usize {
        bundle.shielded_spends().len()
    }

    fn txid_digest(
        version: TxVersion,
        bundle: &<Self as SaplingPart>::Bundle,
    ) -> Result<Hash, V7DigestError> {
        if version == TxVersion::V7 {
            Ok(super::txid::hash_v7_sapling_effects(bundle))
        } else {
            super::txid::hash_sapling_txid_data(version, bundle)
        }
    }
}

#[cfg(feature = "orchard")]
impl<A: ::orchard::bundle::Authorization> OrchardPart for Orchard<A> {
    type Bundle = ::orchard::Bundle<A, ZatBalance>;
    type Retention = RetainEntries;

    fn value_balance(bundle: &<Self as OrchardPart>::Bundle) -> Option<ZatBalance> {
        Some(*bundle.value_balance())
    }

    fn matches_legacy_slot(
        bundle: &<Self as OrchardPart>::Bundle,
        version: TxVersion,
        branch_id: BranchId,
        ironwood: bool,
    ) -> bool {
        let pool = if ironwood {
            ::orchard::ValuePool::Ironwood
        } else {
            ::orchard::ValuePool::Orchard
        };
        Some(bundle.bundle_version()) == orchard::bundle_version_for_branch(branch_id, pool)
            && (version != TxVersion::V6 || Self::matches_v7_slot(bundle, ironwood))
    }

    fn matches_v7_slot(bundle: &<Self as OrchardPart>::Bundle, ironwood: bool) -> bool {
        let expected = if ironwood {
            ::orchard::bundle::BundleVersion::ironwood_v3()
        } else {
            ::orchard::bundle::BundleVersion::orchard_v3()
        };
        bundle.bundle_version() == expected
    }

    fn action_count(bundle: &<Self as OrchardPart>::Bundle) -> usize {
        bundle.actions().len()
    }

    fn txid_digest(
        version: TxVersion,
        bundle: &<Self as OrchardPart>::Bundle,
        ironwood: bool,
    ) -> Result<Hash, V7DigestError> {
        let pool = if ironwood {
            ::orchard::ValuePool::Ironwood
        } else {
            ::orchard::ValuePool::Orchard
        };
        super::txid::hash_orchard_txid_data(version, pool, bundle)
    }
}

impl<const SOURCE: bool, const TARGET: bool> MapSaplingAuth<NoSapling<SOURCE>, NoSapling<TARGET>>
    for ()
{
    fn map_bundle(&mut self, bundle: Infallible) -> Infallible {
        match bundle {}
    }
}

impl<const SOURCE: bool, const TARGET: bool> MapOrchardAuth<NoOrchard<SOURCE>, NoOrchard<TARGET>>
    for ()
{
    fn map_bundle(&mut self, bundle: Infallible) -> Infallible {
        match bundle {}
    }
}

#[cfg(feature = "sapling")]
impl<A, B, M> MapSaplingAuth<Sapling<A>, Sapling<B>> for M
where
    A: ::sapling::bundle::Authorization,
    B: ::sapling::bundle::Authorization<Anchor = A::Anchor>,
    M: sapling::MapAuth<A, B>,
{
    fn map_bundle(
        &mut self,
        bundle: ::sapling::Bundle<A, ZatBalance>,
    ) -> ::sapling::Bundle<B, ZatBalance> {
        bundle.map_authorization(
            self,
            |f, p| f.map_spend_proof(p),
            |f, p| f.map_output_proof(p),
            |f, s| f.map_auth_sig(s),
            |f, a| f.map_authorization(a),
        )
    }
}

#[cfg(feature = "orchard")]
impl<A, B, M> MapOrchardAuth<Orchard<A>, Orchard<B>> for M
where
    A: ::orchard::bundle::Authorization,
    B: ::orchard::bundle::Authorization<Anchor = A::Anchor>,
    M: orchard::MapAuth<A, B>,
{
    fn map_bundle(
        &mut self,
        bundle: ::orchard::Bundle<A, ZatBalance>,
    ) -> ::orchard::Bundle<B, ZatBalance> {
        bundle.map_authorization(
            self,
            |f, _, s| f.map_spend_auth(s),
            |f, a| f.map_authorization(a),
        )
    }
}
