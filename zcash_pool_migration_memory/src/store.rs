//! [`MemoryStore`]: an in-memory store of the migration of a wallet, for the `WalletMigration`
//! adapter to plan, commit and build over while the wallet keeps its other data elsewhere.

use std::convert::Infallible;

use zcash_pool_migration::{
    engine::{
        MigrationState, MigrationTransaction, MigrationTransferId, MigrationTxState,
        PoolMigrationRead, PoolMigrationWrite, ProvedTransaction,
    },
    pools::crossing::Crossing,
    satisfiability::{ReorgSettleDepth, StepSatisfiability},
};
use zcash_protocol::{TxId, consensus::BlockHeight};

/// A store that holds the migration of a wallet, if any, in memory.
///
/// It is for the `WalletMigration` adapter, which borrows the wallet while it plans and commits, so
/// a store over the same database cannot borrow it mutably. Planning, committing and building only
/// read and replace the migration itself. Every other method panics, so driving or proving a
/// migration through an adapter over this store panics too.
pub struct MemoryStore<C>(Option<MigrationState<C>>)
where
    C: Crossing;

impl<C> MemoryStore<C>
where
    C: Crossing,
{
    /// A store that holds `migration`.
    pub fn new(migration: Option<MigrationState<C>>) -> Self {
        Self(migration)
    }
}

impl<C> PoolMigrationRead for MemoryStore<C>
where
    C: Crossing,
{
    type Error = Infallible;

    type Crossing = C;

    fn get_migration(&self) -> Result<Option<MigrationState<Self::Crossing>>, Self::Error> {
        // The trait returns only a pending migration.
        Ok(self.0.clone().filter(|state| !state.is_terminal()))
    }

    fn check_step_satisfiability(
        &self,
        _tx: &MigrationTransaction<Self::Crossing>,
        _settle: ReorgSettleDepth,
    ) -> Result<StepSatisfiability<Self::Crossing>, Self::Error> {
        panic!("the adapter checks no step")
    }

    fn mined_height(&self, _txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
        panic!("the adapter reads no height")
    }
}

impl<C> PoolMigrationWrite for MemoryStore<C>
where
    C: Crossing,
{
    fn replace_migration(
        &mut self,
        state: &mut MigrationState<Self::Crossing>,
    ) -> Result<(), Self::Error> {
        self.0 = Some(state.clone());
        Ok(())
    }

    fn update_transaction(
        &mut self,
        _id: MigrationTransferId,
        _state: MigrationTxState,
    ) -> Result<(), Self::Error> {
        panic!("the adapter updates no transaction")
    }

    fn store_proved_transaction(
        &mut self,
        _state: &mut MigrationState<Self::Crossing>,
        _proven: ProvedTransaction,
    ) -> Result<(), Self::Error> {
        panic!("the adapter proves no transaction")
    }
}
