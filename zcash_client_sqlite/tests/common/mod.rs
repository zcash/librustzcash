//! The wallet that the pool migration tests of Sapling notes start from.

use incrementalmerkletree::frontier::Frontier;
use zcash_client_backend::data_api::{
    anchor_retention::AnchorRetentionInterval,
    chain::ChainState,
    testing::{InitialChainState, TestBuilder, TestState},
};
use zcash_client_sqlite::testing::{
    BlockCache,
    db::{TestDb, TestDbFactory},
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    consensus::{NetworkUpgrade, Parameters, ZIP212_GRACE_PERIOD},
    local_consensus::LocalNetwork,
};

pub type State = TestState<BlockCache, TestDb, LocalNetwork>;

/// A wallet whose first block is the first of NU8, past the ZIP 212 grace period, within which a
/// PCZT cannot hold Sapling outputs. `prior_hash` is the hash of the block before it. The wallet
/// retains its anchor checkpoints on the grid `retention`.
pub fn empty_sapling_wallet(prior_hash: BlockHash, retention: AnchorRetentionInterval) -> State {
    let default = TestBuilder::<(), ()>::DEFAULT_NETWORK;
    let canopy = default
        .activation_height(NetworkUpgrade::Canopy)
        .expect("Canopy activates");
    let first_block = canopy + ZIP212_GRACE_PERIOD;
    let network = default
        .activating_through(NetworkUpgrade::Nu8, first_block)
        .expect("the activation heights are in activation order");
    TestBuilder::new()
        .with_network(network)
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_anchor_retention_interval(retention)
        .with_initial_chain_state(move |_, _| InitialChainState {
            chain_state: ChainState::new(
                first_block - 1,
                prior_hash,
                Frontier::empty(),
                Frontier::empty(),
                Frontier::empty(),
            ),
            prior_sapling_roots: vec![],
            prior_orchard_roots: vec![],
        })
        .with_account_having_current_birthday()
        .build()
}
