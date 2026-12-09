//! The value pools a migration moves funds between, and the operations its transaction builders
//! need from each.
//!
//! A [`Crossing`](crossing::Crossing) names a source and a destination pool, and the canonical
//! shapes of the transactions that move value between them. Every trait here is sealed: the pools
//! and crossings a migration supports are the ones this crate implements.

pub mod binding;
pub mod crossing;
#[cfg(all(test, feature = "orchard"))]
pub(crate) mod late_bound;
#[cfg(feature = "orchard")]
pub mod orchard_family;
pub mod shape;

/// Seals the pool and crossing traits, so that only this crate implements them.
mod sealed {
    pub trait Sealed {}
}

#[cfg(feature = "orchard")]
use {
    crate::{build::BuildError, pczt_spends::RealSpendError},
    alloc::vec::Vec,
    binding::BindingTime,
    rand_core::{CryptoRng, Rng},
    shape::BundleShape,
    zcash_primitives::transaction::{
        builder::{DeferredPcztBuilder, Error as BuilderError, PcztResult},
        fees::zip317::FeeError as Zip317FeeError,
    },
    zcash_protocol::{
        ShieldedPool,
        consensus::Parameters,
        value::{BalanceError, ZatBalance, Zatoshis},
    },
};

/// A shielded value pool, as the migration builders address it.
#[cfg(feature = "orchard")]
pub trait Pool: sealed::Sealed {
    /// The shielded pool this is.
    const POOL: ShieldedPool;

    /// The account's key in this pool, from which its internal address and internal outgoing
    /// viewing key derive.
    type ViewingKey: Clone + PartialEq;

    /// The shape of `pczt`'s bundle in this pool, padding included; [`BundleShape::EMPTY`] if it
    /// has none.
    fn bundle_shape(pczt: &pczt::Pczt) -> BundleShape;

    /// The net value `pczt`'s bundle in this pool releases: the value of its spends minus the
    /// value of its outputs.
    ///
    /// # Errors
    ///
    /// Returns an error if the value exceeds the valid range of [`ZatBalance`].
    fn value_balance(pczt: &pczt::Pczt) -> Result<ZatBalance, BalanceError>;
}

/// A pool a migration spends from.
#[cfg(feature = "orchard")]
pub trait Spendable: Pool {
    /// A note of this pool.
    type Note: Clone;

    /// The key that authorizes spends of this pool's notes.
    type SpendingKey;

    /// When the nullifier of a spend of a note a migration transaction mints is fixed, and with
    /// it the signature over every transaction spending that note. A note already in the wallet
    /// is mined, so a spend of it is fixed at [`BindingTime::Plan`] whatever this is.
    const NULLIFIER_BINDING: BindingTime;

    /// The viewing key of the account `sk` spends for.
    fn viewing_key(sk: &Self::SpendingKey) -> Self::ViewingKey;

    /// Signs every spend of this pool in `pczt` that `sk` authorizes.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Build`] if a spend cannot be signed.
    fn sign<R>(rng: R, pczt: pczt::Pczt, sk: &Self::SpendingKey) -> Result<pczt::Pczt, BuildError>
    where
        R: Rng + CryptoRng;

    /// The value of `note`.
    ///
    /// # Errors
    ///
    /// Returns an error if the value exceeds the valid range of [`Zatoshis`].
    fn note_value(note: &Self::Note) -> Result<Zatoshis, BalanceError>;

    /// Adds to `builder` a spend of `note`, whose witness and anchor are deferred to proving time.
    ///
    /// # Errors
    ///
    /// Returns the builder's error if it rejects the spend.
    fn add_spend<P>(
        builder: &mut DeferredPcztBuilder<P>,
        key: &Self::ViewingKey,
        note: Self::Note,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters;

    /// Adds to `builder` an output of `value` to the account's internal address in this pool,
    /// recoverable with its internal outgoing viewing key, as change in a bundle that spends
    /// from this pool.
    ///
    /// # Errors
    ///
    /// Returns the builder's error if it rejects the output.
    fn add_change_output<P>(
        builder: &mut DeferredPcztBuilder<P>,
        key: &Self::ViewingKey,
        value: Zatoshis,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters;

    /// The shape a bundle of this pool occupies, before padding, when it holds `spends` spends
    /// and `change_outputs` change outputs.
    fn occupied_shape(spends: usize, change_outputs: usize) -> BundleShape;

    /// The notes of the change outputs a built transaction carries in this pool, in the order
    /// they were added to its builder, each with its index in the built bundle. `values` are the
    /// outputs' values, in that order.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Build`] if the built bundle does not hold those outputs.
    fn recover_change_outputs<P>(
        built: &PcztResult<P>,
        values: &[Zatoshis],
    ) -> Result<Vec<(u32, Self::Note)>, BuildError>
    where
        P: Parameters;

    /// The nullifiers of `pczt`'s real spends in this pool, the ones whose witness is deferred,
    /// in bundle order.
    ///
    /// # Errors
    ///
    /// Returns a [`RealSpendError`] if a deferred-witness spend's nullifier is malformed, or if
    /// there is none.
    fn real_spend_nullifiers(pczt: &pczt::Pczt) -> Result<Vec<[u8; 32]>, RealSpendError>;
}

/// A pool a migration moves value into.
#[cfg(feature = "orchard")]
pub trait Receivable: Pool {
    /// Adds to `builder` an output of `value` to the account's internal address in this pool,
    /// recoverable with its internal outgoing viewing key.
    ///
    /// # Errors
    ///
    /// Returns the builder's error if it rejects the output.
    fn add_internal_output<P>(
        builder: &mut DeferredPcztBuilder<P>,
        key: &Self::ViewingKey,
        value: Zatoshis,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters;
}
