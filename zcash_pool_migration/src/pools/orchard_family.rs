//! The Orchard-family pools, Orchard and Ironwood, which share Orchard keys and addresses.

use orchard::keys::{FullViewingKey, Scope};
use zcash_primitives::transaction::{
    builder::{DeferredPcztBuilder, Error as BuilderError},
    fees::zip317::FeeError as Zip317FeeError,
};
use zcash_protocol::{
    consensus::Parameters,
    memo::MemoBytes,
    value::{BalanceError, Zatoshis},
};

use super::{Pool, Receivable, Spendable};

/// The internal-scope diversifier index of the account's own address in the Orchard-family
/// pools, to which every migration output is sent.
pub(crate) const INTERNAL_ADDRESS_INDEX: u32 = 0;

/// The account's internal address in the Orchard-family pools.
pub(crate) fn internal_address(key: &FullViewingKey) -> orchard::Address {
    key.address_at(INTERNAL_ADDRESS_INDEX, Scope::Internal)
}

/// The Orchard pool.
pub(crate) struct Orchard;

/// The Ironwood pool.
pub(crate) struct Ironwood;

impl Pool for Orchard {
    type ViewingKey = FullViewingKey;
}

impl Spendable for Orchard {
    type Note = orchard::Note;

    fn note_value(note: &Self::Note) -> Result<Zatoshis, BalanceError> {
        Zatoshis::from_u64(note.value().inner())
    }

    fn add_spend<P>(
        builder: &mut DeferredPcztBuilder<P>,
        key: &FullViewingKey,
        note: Self::Note,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        builder.add_orchard_spend(key.clone(), note)
    }

    fn add_change_output<P>(
        builder: &mut DeferredPcztBuilder<P>,
        key: &FullViewingKey,
        value: Zatoshis,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        builder.add_orchard_change_output(
            key.clone(),
            Some(key.to_ovk(Scope::Internal)),
            internal_address(key),
            value,
            MemoBytes::empty(),
        )
    }
}

impl Pool for Ironwood {
    type ViewingKey = FullViewingKey;
}

impl Receivable for Ironwood {
    fn add_internal_output<P>(
        builder: &mut DeferredPcztBuilder<P>,
        key: &FullViewingKey,
        value: Zatoshis,
    ) -> Result<(), BuilderError<Zip317FeeError>>
    where
        P: Parameters,
    {
        builder.add_ironwood_output(
            Some(key.to_ovk(Scope::Internal)),
            internal_address(key),
            value,
            MemoBytes::empty(),
        )
    }
}
