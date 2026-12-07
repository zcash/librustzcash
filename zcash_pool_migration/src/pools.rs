//! Pool-level descriptions of migration transactions, shared by every source and destination
//! pool a migration can involve.

pub(crate) mod crossing;
#[cfg(feature = "orchard")]
pub(crate) mod orchard_family;
pub(crate) mod shape;

#[cfg(feature = "orchard")]
use {
    zcash_primitives::transaction::{
        builder::{DeferredPcztBuilder, Error as BuilderError},
        fees::zip317::FeeError as Zip317FeeError,
    },
    zcash_protocol::{
        consensus::Parameters,
        value::{BalanceError, Zatoshis},
    },
};

/// A shielded value pool, as the migration builders address it.
#[cfg(feature = "orchard")]
pub(crate) trait Pool {
    /// The account's key in this pool, from which its internal address and internal outgoing
    /// viewing key derive.
    type ViewingKey;
}

/// A pool a migration spends from.
#[cfg(feature = "orchard")]
pub(crate) trait Spendable: Pool {
    /// A note of this pool.
    type Note;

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
}

/// A pool a migration moves value into.
#[cfg(feature = "orchard")]
pub(crate) trait Receivable: Pool {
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
