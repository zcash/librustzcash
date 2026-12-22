//! The value pools a migration moves funds between.
//!
//! A [`Crossing`](crossing::Crossing) names a source and a destination pool, and the canonical
//! shapes of the transactions that move value between them. Every trait here is sealed: the pools
//! and crossings a migration supports are the ones this crate implements, and the operations its
//! transaction builders need from them are internal to this crate.

pub mod binding;
pub mod crossing;
#[cfg(all(test, feature = "orchard"))]
pub(crate) mod late_bound;
#[cfg(feature = "orchard")]
pub mod orchard_family;
#[cfg(feature = "orchard")]
pub mod sapling;
pub mod shape;

#[cfg(feature = "orchard")]
use binding::BindingTime;

/// Seals the pool and crossing traits, and holds the operations the migration builders need
/// from them.
///
/// Every trait here is public, so the pool and crossing traits can name them as supertraits, but
/// the module is not reachable from outside this crate, so code there cannot implement the pool
/// and crossing traits. That alone does not keep it from calling the operations: a generic
/// `S: Spendable` brings the methods of `Spendable`'s supertraits into scope. Every operation
/// therefore also takes an [`Internal`], which only this crate can construct.
/// Only the pools' and crossings' names, associated types and constants are public API, and the
/// operations can change without breaking it.
#[cfg_attr(feature = "orchard", doc = "", doc = "[`Internal`]: sealed::Internal")]
#[cfg_attr(not(feature = "orchard"), doc = "", doc = "[`Internal`]: sealed")]
pub(crate) mod sealed {
    #[cfg(feature = "orchard")]
    use {
        super::{Pool, Spendable, shape::BundleShape},
        crate::{build::BuildError, pczt_spends::RealSpendError},
        alloc::vec::Vec,
        core::fmt::Debug,
        rand_core::{CryptoRng, Rng},
        zcash_keys::keys::UnifiedFullViewingKey,
        zcash_primitives::transaction::{
            builder::{DeferredPcztBuilder, Error as BuilderError, PcztResult},
            fees::zip317::FeeError as Zip317FeeError,
        },
        zcash_protocol::{
            consensus::{BlockHeight, NetworkType, Parameters},
            value::{BalanceError, ZatBalance, Zatoshis},
        },
    };

    /// Implemented only by this crate's pools and crossings.
    pub trait Sealed {}

    /// The proof that a caller of a pool or crossing operation is this crate: its field is
    /// private, and [`INTERNAL`] is the only value.
    #[cfg(feature = "orchard")]
    #[derive(Clone, Copy, Debug)]
    pub struct Internal(());

    /// The only [`Internal`].
    #[cfg(feature = "orchard")]
    pub(crate) const INTERNAL: Internal = Internal(());

    /// A real spend of a PCZT, as opposed to a padding dummy, whose witness is not installed yet.
    #[cfg(feature = "orchard")]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RealSpend<N> {
        /// The index of the spend in its bundle, where its witness is installed. Padding dummies
        /// count. This is not the position of the note in the commitment tree.
        pub(crate) index: usize,
        /// The nullifier that the spend reveals.
        pub(crate) nullifier: N,
    }

    /// The operations of a [`Pool`].
    #[cfg(feature = "orchard")]
    pub trait PoolOps {
        /// The account's key in this pool, taken from its unified full viewing key, or `None` if
        /// `ufvk` has no component in this pool.
        ///
        /// Both pools of a crossing take their key from the same unified key, so a migration can
        /// only move value between two pools of one account.
        fn viewing_key(
            _: Internal,
            ufvk: &UnifiedFullViewingKey,
        ) -> Option<&<Self as Pool>::ViewingKey>
        where
            Self: Pool;

        /// The shape of `pczt`'s bundle in this pool, padding included; [`BundleShape::EMPTY`] if
        /// it has none.
        fn bundle_shape(_: Internal, pczt: &pczt::Pczt) -> BundleShape;

        /// The net value `pczt`'s bundle in this pool releases: the value of its spends minus the
        /// value of its outputs.
        ///
        /// # Errors
        ///
        /// Returns an error if the value exceeds the valid range of [`ZatBalance`].
        fn value_balance(_: Internal, pczt: &pczt::Pczt) -> Result<ZatBalance, BalanceError>;
    }

    /// The operations of a [`Spendable`] pool.
    #[cfg(feature = "orchard")]
    pub trait SpendableOps {
        /// The nullifier of a note of this pool.
        type Nullifier: Copy + Debug + Eq;

        /// The viewing key of the account `sk` spends for.
        fn derive_viewing_key(
            _: Internal,
            sk: &<Self as Spendable>::SpendingKey,
        ) -> <Self as Pool>::ViewingKey
        where
            Self: Spendable;

        /// Signs every spend of this pool in `pczt` that `sk` authorizes. `network` is the
        /// network of `sk`.
        ///
        /// # Errors
        ///
        /// Returns [`BuildError::Build`] if `pczt` is a PCZT of another network, or if a
        /// spend cannot be signed.
        fn sign<R>(
            _: Internal,
            rng: R,
            pczt: pczt::Pczt,
            network: NetworkType,
            sk: &<Self as Spendable>::SpendingKey,
        ) -> Result<pczt::Pczt, BuildError>
        where
            Self: Spendable,
            R: Rng + CryptoRng;

        /// The value of `note`.
        ///
        /// # Errors
        ///
        /// Returns an error if the value exceeds the valid range of [`Zatoshis`].
        fn note_value(
            _: Internal,
            note: &<Self as Spendable>::Note,
        ) -> Result<Zatoshis, BalanceError>
        where
            Self: Spendable;

        /// Adds to `builder` a spend of `note`, whose witness and anchor are deferred to proving
        /// time.
        ///
        /// # Errors
        ///
        /// Returns the builder's error if it rejects the spend.
        fn add_spend<P>(
            _: Internal,
            builder: &mut DeferredPcztBuilder<P>,
            key: &<Self as Pool>::ViewingKey,
            note: <Self as Spendable>::Note,
        ) -> Result<(), BuilderError<Zip317FeeError>>
        where
            Self: Spendable,
            P: Parameters;

        /// Adds to `builder` an output of `value` to the account's internal address in this pool,
        /// recoverable with its internal outgoing viewing key, as change in a bundle that spends
        /// from this pool.
        ///
        /// # Errors
        ///
        /// Returns the builder's error if it rejects the output.
        fn add_change_output<P>(
            _: Internal,
            builder: &mut DeferredPcztBuilder<P>,
            key: &<Self as Pool>::ViewingKey,
            value: Zatoshis,
        ) -> Result<(), BuilderError<Zip317FeeError>>
        where
            Self: Spendable,
            P: Parameters;

        /// The shape a bundle of this pool occupies, before padding, when it holds `spends` spends
        /// and `change_outputs` change outputs.
        fn occupied_shape(_: Internal, spends: usize, change_outputs: usize) -> BundleShape;

        /// The notes of the change outputs a built transaction carries in this pool, in the order
        /// they were added to its builder, each with its index in the built bundle. `values` are
        /// the outputs' values, in that order.
        ///
        /// # Errors
        ///
        /// Returns [`BuildError::Build`] if the built bundle does not hold those outputs.
        fn recover_change_outputs<P>(
            _: Internal,
            built: &PcztResult<P>,
            values: &[Zatoshis],
        ) -> Result<Vec<(u32, <Self as Spendable>::Note)>, BuildError>
        where
            Self: Spendable,
            P: Parameters;

        /// The nullifier of `note`, held by the account of `key`, or `None` if it is not fixed yet.
        ///
        /// `note` must be a note of that account. Not every pool checks it: a pool that does
        /// returns `None` for another account's note, and `Some` does not prove ownership.
        fn nullifier(
            _: Internal,
            key: &<Self as Pool>::ViewingKey,
            note: &<Self as Spendable>::Note,
        ) -> Option<Self::Nullifier>
        where
            Self: Spendable;

        /// The encoding of `nullifier` in a transaction.
        fn nullifier_bytes(_: Internal, nullifier: Self::Nullifier) -> [u8; 32];

        /// The nullifier that `bytes` encode, as [`Self::nullifier_bytes`] does, or `None` if they
        /// encode none.
        fn nullifier_from_bytes(_: Internal, bytes: &[u8; 32]) -> Option<Self::Nullifier>;

        /// The real spends of `pczt` in this pool, the ones whose witness is deferred, in bundle
        /// order.
        ///
        /// # Errors
        ///
        /// Returns a [`RealSpendError`] if a deferred-witness spend's nullifier is malformed, or if
        /// there is none.
        fn real_spends(
            _: Internal,
            pczt: &pczt::Pczt,
        ) -> Result<Vec<RealSpend<Self::Nullifier>>, RealSpendError>;
    }

    /// The operations of a [`Receivable`](super::Receivable) pool.
    #[cfg(feature = "orchard")]
    pub trait ReceivableOps {
        /// Adds to `builder` an output of `value` to the account's internal address in this pool,
        /// recoverable with its internal outgoing viewing key.
        ///
        /// # Errors
        ///
        /// Returns the builder's error if it rejects the output.
        fn add_internal_output<P>(
            _: Internal,
            builder: &mut DeferredPcztBuilder<P>,
            key: &<Self as Pool>::ViewingKey,
            value: Zatoshis,
        ) -> Result<(), BuilderError<Zip317FeeError>>
        where
            Self: Pool,
            P: Parameters;
    }

    /// The operations of a [`Crossing`](super::crossing::Crossing).
    pub trait CrossingOps {
        /// An empty builder for a transfer expected to be mined at `target_height`, with each
        /// pool's bundle padded to its part of the crossing's transfer shape.
        ///
        /// # Errors
        ///
        /// Returns the builder's error if the transaction format in effect at `target_height`
        /// cannot defer anchors to proving time.
        #[cfg(feature = "orchard")]
        fn transfer_builder<P>(
            _: Internal,
            params: P,
            target_height: BlockHeight,
        ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
        where
            P: Parameters;
    }

    /// The operations of a [`Preparable`](super::crossing::Preparable) crossing.
    pub trait PreparableOps {
        /// An empty builder for a preparation transaction expected to be mined at
        /// `target_height`, with its source-pool bundle padded to the crossing's preparation
        /// shape.
        ///
        /// # Errors
        ///
        /// Returns the builder's error if the transaction format in effect at `target_height`
        /// cannot defer anchors to proving time.
        #[cfg(feature = "orchard")]
        fn preparation_builder<P>(
            _: Internal,
            params: P,
            target_height: BlockHeight,
        ) -> Result<DeferredPcztBuilder<P>, BuilderError<Zip317FeeError>>
        where
            P: Parameters;
    }
}

/// A shielded value pool, as the migration builders address it.
#[cfg(feature = "orchard")]
pub trait Pool: sealed::Sealed + sealed::PoolOps {
    /// The account's key in this pool, from which its internal address and internal outgoing
    /// viewing key derive.
    type ViewingKey: Clone + PartialEq;
}

/// A pool a migration spends from.
///
/// Its operations are internal to this crate, even to code generic over it: each takes an
/// `Internal` token that code outside this crate cannot name or construct.
///
/// ```compile_fail,E0603
/// use zcash_pool_migration::pools::Spendable;
///
/// fn occupied<S: Spendable>() {
///     let _ = S::occupied_shape(zcash_pool_migration::pools::sealed::INTERNAL, 1, 1);
/// }
/// ```
#[cfg(feature = "orchard")]
pub trait Spendable: Pool + sealed::SpendableOps {
    /// A note of this pool.
    type Note: Clone;

    /// The key that authorizes spends of this pool's notes.
    type SpendingKey;

    /// When the nullifier of a spend of a note a migration transaction mints is fixed, and with
    /// it the signature over every transaction spending that note. A note already in the wallet
    /// is mined, so a spend of it is fixed at [`BindingTime::Plan`] whatever this is.
    const NULLIFIER_BINDING: BindingTime;
}

/// A pool a migration moves value into.
#[cfg(feature = "orchard")]
pub trait Receivable: Pool + sealed::ReceivableOps {}
