//! A wallet with funds, on a simulated chain.

use transparent::address::TransparentAddress;
use zcash_client_backend::data_api::{
    Account as _, WalletRead as _,
    testing::{AddressType, FakeCompactOutput, IronwoodFvk, TestBuilder, TestState},
};
use zcash_client_sqlite::{
    AccountUuid,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
};
use zcash_keys::{address::TransparentReceiver, keys::UnifiedAddressRequest};
use zcash_primitives::{block::BlockHash, transaction::TxId};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters as _},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};

// The funds of each pool. The values differ, so that a test that confuses two pools fails.
pub(crate) const TRANSPARENT_FUNDS: Zatoshis = Zatoshis::const_from_u64(1_000_000);
pub(crate) const SAPLING_FUNDS: Zatoshis = Zatoshis::const_from_u64(2_000_000);
pub(crate) const ORCHARD_FUNDS: Zatoshis = Zatoshis::const_from_u64(4_000_000);
pub(crate) const IRONWOOD_FUNDS: Zatoshis = Zatoshis::const_from_u64(8_000_000);

/// A wallet with one account, which has funds in every pool except the post-quantum one. The
/// next block is the first NU8 block.
pub(crate) struct Wallet {
    /// The wallet database and the simulated chain.
    pub(crate) st: TestState<BlockCache, TestDb, LocalNetwork>,
    pub(crate) account: AccountUuid,
    pub(crate) network: LocalNetwork,
}

impl Wallet {
    pub(crate) fn new() -> Self {
        let network = {
            let default_network = TestBuilder::<(), ()>::DEFAULT_NETWORK;
            let activation = |upgrade| default_network.activation_height(upgrade).unwrap();
            let overwinter = activation(NetworkUpgrade::Overwinter);
            let sapling = activation(NetworkUpgrade::Sapling);
            // Each shielded pool receives its funds while it accepts deposits.
            LocalNetwork::new(&[
                (NetworkUpgrade::Overwinter, overwinter),
                (NetworkUpgrade::Sapling, sapling),
                (NetworkUpgrade::Nu6_2, sapling + 1),
                (NetworkUpgrade::Nu6_3, sapling + 2),
                (NetworkUpgrade::Nu8, sapling + 4),
            ])
            .unwrap()
        };
        let st = TestBuilder::new()
            .with_data_store_factory(TestDbFactory::default())
            .with_block_cache(BlockCache::new())
            .with_network(network)
            .with_account_from_sapling_activation(BlockHash([0; 32]))
            .build();
        let account = st.test_account().unwrap().id();
        let mut wallet = Self {
            st,
            account,
            network,
        };
        let ufvk = {
            let usk = wallet.st.test_account().unwrap().usk().clone();
            usk.to_unified_full_viewing_key()
        };
        let external = AddressType::DefaultExternal;
        let (first, _, _) = {
            let sapling_note = {
                let sapling_fvk = ufvk.sapling().unwrap().clone();
                FakeCompactOutput::new(sapling_fvk, external, SAPLING_FUNDS)
            };
            wallet.st.generate_next_block_multi(&[sapling_note])
        };
        let orchard_fvk = ufvk.orchard().unwrap();
        wallet
            .st
            .generate_next_block(orchard_fvk, external, ORCHARD_FUNDS);
        {
            let ironwood_fvk = IronwoodFvk(orchard_fvk.clone());
            wallet
                .st
                .generate_next_block(&ironwood_fvk, external, IRONWOOD_FUNDS);
        }
        {
            let limit = 3;
            wallet.st.scan_cached_blocks(first, limit);
        }
        wallet.receive_transparent(TRANSPARENT_FUNDS);
        wallet
    }

    /// Returns the Orchard receiver of the account, which also receives Ironwood funds.
    pub(crate) fn orchard_receiver(&self) -> [u8; 43] {
        let usk = self.st.test_account().unwrap().usk().clone();
        let ufvk = usk.to_unified_full_viewing_key();
        let fvk = ufvk.orchard().unwrap();
        let diversifier_index = 0u32;
        fvk.address_at(diversifier_index, orchard::keys::Scope::External)
            .to_raw_address_bytes()
    }

    /// Returns the legacy transparent address of the account.
    pub(crate) fn transparent_address(&self) -> TransparentAddress {
        *self
            .st
            .wallet()
            .get_last_generated_address_matching(
                self.account,
                UnifiedAddressRequest::AllAvailableKeys,
            )
            .unwrap()
            .unwrap()
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .unwrap()
    }

    /// Receives `value` at the legacy transparent address of the account, in a new block.
    pub(crate) fn receive_transparent(&mut self, value: Zatoshis) {
        let (height, _, _) = {
            let address = self.transparent_address();
            let vin = [];
            let vout = [(address, value)];
            self.st.generate_next_block_transparent(&vin, &vout)
        };
        let limit = 1;
        self.st.scan_cached_blocks(height, limit);
    }

    /// Mines `txid`, which the wallet built, in the next block of the chain. The wallet does not
    /// learn of the block until it syncs.
    pub(crate) fn mine(&mut self, txid: TxId) -> BlockHeight {
        let (height, _) = self.st.generate_next_block_including(txid);
        height
    }
}
