//! What the integration tests of the pool migrations share.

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
/// It is for [`WalletMigration`], which borrows the wallet while it plans and commits, so the SQLite
/// store cannot borrow the same database mutably. The adapter only reads and replaces the migration
/// itself; every other method panics.
///
/// [`WalletMigration`]: zcash_pool_migration::wallet::WalletMigration
pub struct MemoryStore<C: Crossing>(pub Option<MigrationState<C>>);

impl<C: Crossing> PoolMigrationRead for MemoryStore<C> {
    type Error = Infallible;

    type Crossing = C;

    fn get_migration(&self) -> Result<Option<MigrationState<Self::Crossing>>, Self::Error> {
        Ok(self.0.clone())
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

impl<C: Crossing> PoolMigrationWrite for MemoryStore<C> {
    fn replace_migration(
        &mut self,
        state: &MigrationState<Self::Crossing>,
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
