use std::{
    cmp::Eq,
    collections::HashSet,
    convert::Infallible,
    hash::Hash,
    num::{NonZeroU8, NonZeroU32, NonZeroU64, NonZeroUsize},
};

use assert_matches::assert_matches;
use incrementalmerkletree::{Hashable, Level, Position, frontier::Frontier};
use rand::{Rng, RngExt};
use secrecy::{ExposeSecret, Secret};
use shardtree::error::ShardTreeError;
use subtle::ConditionallySelectable;

use transparent::address::TransparentAddress;
use zcash_keys::{
    address::{Address, TransparentReceiver, UnifiedAddress},
    keys::{UnifiedAddressRequest, UnifiedSpendingKey},
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        Transaction,
        fees::zip317::{FeeRule as Zip317FeeRule, marginal_fee, minimum_fee},
    },
};
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, BlockHeight, BranchId, NetworkUpgrade, Parameters},
    local_consensus::LocalNetwork,
    memo::{Memo, MemoBytes},
    value::{COIN, MAX_MONEY, Zatoshis},
    zip315::{
        BLOSSOM_DEFAULT_TX_EXPIRY_DELTA, Epoch, NU7_DEFAULT_TX_EXPIRY_DELTA,
        default_tx_expiry_delta,
    },
};
use zip32::{DiversifierIndex, Scope};
use zip321::{Payment, TransactionRequest};

use crate::{
    data_api::{
        self, Account as _, AccountBirthday, AccountPurpose, BoundedU8, DecryptedTransaction,
        InputSource, MaxSpendMode, NoteFilter, Ratio, SAPLING_SHARD_HEIGHT, TargetValue,
        WalletCommitmentTrees, WalletRead, WalletSummary, WalletTest, WalletWrite,
        anchor_retention::AnchorRetentionInterval,
        chain::{self, BlockSource, ChainState, CommitmentTreeRoot, ScanSummary},
        error::{AddressExpiryError, Error},
        scanning::ScanPriority,
        testing::{
            AddressType, CacheInsertionResult, FakeCompactOutput, InitialChainState, TestBuilder,
            single_output_change_strategy,
        },
        wallet::{
            ConfirmationsPolicy, SpendPurpose, TargetHeight, TransferErrT,
            decrypt_and_store_transaction,
            input_selection::{GreedyInputSelector, LockFilter},
        },
    },
    decrypt_transaction,
    fees::{
        self, DustOutputPolicy, SplitPolicy, StandardFeeRule,
        standard::{self, SingleOutputChangeStrategy},
    },
    proposal::MaxTransactionSize,
    scanning::ScanError,
    wallet::{Note, NoteId, OvkPolicy, ReceivedNote},
};

use super::{DataStoreFactory, Reset, TestCache, TestFvk, TestState};

#[cfg(all(feature = "transparent-inputs", feature = "test-dependencies"))]
mod shielding;

use crate::data_api::ll::wallet::PRUNING_DEPTH;
use crate::data_api::wallet::input_selection::GreedyInputSelectorError;
use crate::{
    data_api::BlockMetadata,
    scanning::{
        ScanningKeys, SpendIdentifiers,
        full::{decrypt_block, scan_block},
    },
};
use incrementalmerkletree::Retention;
use nonempty::NonEmpty;
use shardtree::{ShardTree, store::ShardStore};
use std::collections::BTreeSet;
use zcash_primitives::block::{Block, BlockHeaderData};
use zcash_protocol::PoolType;

#[cfg(feature = "orchard")]
use {
    super::orchard::OrchardPoolTester,
    crate::data_api::{ORCHARD_SHARD_HEIGHT, wallet::propose_transfer},
    zcash_primitives::transaction::builder::BundlePadding,
    zcash_protocol::zip318::{AnchorBucketInterval, MAX_RESIDUAL_VALUE},
};

#[cfg(not(feature = "orchard"))]
use zcash_address::{
    ZcashAddress,
    unified::{self, Encoding as _, Receiver, Revision, Uitem},
};

// `ProposalError` also reaches this module through the `transparent-inputs` group below,
// so this arm covers only the configuration in which that group is absent.
#[cfg(all(feature = "orchard", not(feature = "transparent-inputs")))]
use crate::proposal::ProposalError;

// `SpendPolicy`, `BTreeMap` and `TxVersion` are used only by scenarios behind one of these two
// features.
#[cfg(any(feature = "orchard", feature = "transparent-inputs"))]
use {
    crate::data_api::wallet::input_selection::SpendPolicy, std::collections::BTreeMap,
    zcash_primitives::transaction::TxVersion,
};

#[cfg(feature = "transparent-inputs")]
use {
    super::{ironwood_active_network, transparent::settle_payment_at},
    crate::{
        data_api::{
            CoinbaseFilter, OutputOfSentTx, TransactionDataRequest, TransactionExpiry,
            TransactionStatus,
            wallet::{SpendingKeys, input_selection::TransparentSpendPolicy},
        },
        fees::ChangeValue,
        proposal::{Proposal, ProposalError, StepOutput, StepOutputIndex},
        wallet::{Exposure, TransparentAddressSource, WalletTransparentOutput},
    },
    proptest::{
        collection::vec,
        prelude::*,
        test_runner::{Config as ProptestConfig, TestRunner},
    },
    std::str::FromStr,
    transparent::bundle::{OutPoint, TxOut},
    zcash_keys::keys::transparent::{
        NonHardenedChildIndex, TransparentKeyScope, gap_limits::GapLimits, window::SETTLEMENT_DEPTH,
    },
    zcash_primitives::transaction::fees::{FeeRule, transparent::InputSize, zip317},
    zcash_protocol::{
        TxId,
        consensus::COINBASE_MATURITY_BLOCKS,
        value::{BalanceError, ZatBalance},
    },
};

#[cfg(feature = "pczt")]
use {
    crate::data_api::wallet::{SignerView, redact_pczt_for_batch_signer, redact_pczt_for_signer},
    pczt::roles::{combiner::Combiner, prover::Prover, signer::Signer},
    rand::rngs::SysRng,
    rand_core::UnwrapErr,
    transparent::builder::TransparentSigningSet,
    zcash_primitives::transaction::builder::{BuildConfig, Builder},
    zcash_proofs::prover::LocalTxProver,
    zcash_protocol::consensus::ZIP212_GRACE_PERIOD,
    zcash_script::opcode::PushValue,
};

#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
use {
    crate::data_api::wallet::input_selection::LockedInputPolicy,
    rand::SeedableRng,
    rand_chacha::ChaChaRng,
    transparent::{address::Script, sighash::TransparentAuthorizingContext},
};

pub mod dsl;
use dsl::{TestDsl, TestNoteConfig, TestScenario};

pub mod locking;
pub use locking::*;

#[cfg(feature = "orchard")]
pub mod pq_p2sh;

/// Value of the single wallet note placed in shard 1 by the
/// [`build_stable_shard_fixture`] and [`build_tip_shard_fixture`] fixtures.
pub(crate) const SHARD_1_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(150_000);

/// Number of empty cached (but unscanned) blocks that
/// [`build_shard_1_note_fixture`] places *below* the account birthday, so
/// that a rewind which lowers the account birthday can recover by re-scanning
/// genuine cached blocks. Deliberately not aligned with any rewind target or
/// window boundary used by the tests, so boundary off-by-one errors cannot be
/// masked by coincidentally-matching fixture geometry.
pub(crate) const PRE_BIRTHDAY_BLOCKS: u32 = 55;

/// Value of account A's wallet note (placed in the interior of completed
/// shard 1) in the [`build_two_account_recovery_fixture`] fixture.
const RECOVERY_A_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(150_000);

/// Value of account B's wallet note (placed in the chain-tip shard) in the
/// [`build_two_account_recovery_fixture`] fixture.
const RECOVERY_B_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(80_000);

/// The order in which [`build_shard_1_note_fixture`] scans the block holding the wallet note
/// (Block A) and the block completing shard 1 (Block B).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shard1ScanOrder {
    /// Scan Block A, then Block B, then record shard 1's root. The wallet discovers the note while
    /// shard 1 is open.
    NoteFirst,
    /// Scan Block B, record shard 1's root, then scan Block A. The wallet discovers the note in a
    /// completed shard.
    CompletionFirst,
}

/// The number of leaves between the shard 1 fixtures' initial frontier and the end of shard 1.
/// The frontier ends at position 131000, so shard 1's last position is 131071.
const SHARD_1_FRONTIER_GAP: u32 = 71;

/// Builds the starting state shared by the shard 1 fixtures: note commitment trees whose
/// frontier lies [`SHARD_1_FRONTIER_GAP`] leaves short of shard 1's end,
/// [`PRE_BIRTHDAY_BLOCKS`] cached empty blocks below the birthday, and an account imported
/// at the birthday. Returns the test state, the account's id, its spending key, and its
/// viewing key for pool `T`.
fn build_shard_1_prefix_fixture<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) -> (
    TestState<impl TestCache, Dsf::DataStore, LocalNetwork>,
    <Dsf as DataStoreFactory>::AccountId,
    UnifiedSpendingKey,
    T::Fvk,
)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    // Sapling and Orchard shards have the same height, so one shard size positions the
    // frontier of each pool.
    const SHARD_POSITIONS: u32 = 1 << SAPLING_SHARD_HEIGHT;
    #[cfg(feature = "orchard")]
    const _: () = assert!(SAPLING_SHARD_HEIGHT == ORCHARD_SHARD_HEIGHT);

    // Matches the hard-coded seed used by
    // `TestBuilder::with_account_having_current_birthday`, so the imported
    // account carries the keys that builder-created accounts would have.
    const TEST_SEED: [u8; 32] = [0u8; 32];

    // The frontier is unaligned with shard boundaries; a boundary-aligned
    // frontier would cause `prior_subtree_roots` to cache shard 1 and then
    // `insert_frontier` would fail trying to reinstall its leaf into the
    // cached-leaf-form shard.
    let initial_tree_size: u32 = 2 * SHARD_POSITIONS - SHARD_1_FRONTIER_GAP;

    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_initial_chain_state(|rng, network| {
            let birthday_height = network.activation_height(NetworkUpgrade::Nu5).unwrap() + 1000;

            let (prior_sapling_roots, sapling_initial_tree) =
                Frontier::random_with_prior_subtree_roots(
                    rng,
                    initial_tree_size.into(),
                    NonZeroU8::new(SAPLING_SHARD_HEIGHT).unwrap(),
                );
            let prior_sapling_roots = prior_sapling_roots
                .into_iter()
                .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 500, root))
                .collect::<Vec<_>>();

            #[cfg(feature = "orchard")]
            let (prior_orchard_roots, orchard_initial_tree) =
                Frontier::random_with_prior_subtree_roots(
                    rng,
                    initial_tree_size.into(),
                    NonZeroU8::new(ORCHARD_SHARD_HEIGHT).unwrap(),
                );
            #[cfg(feature = "orchard")]
            let prior_orchard_roots = prior_orchard_roots
                .into_iter()
                .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 500, root))
                .collect::<Vec<_>>();

            // Ironwood is not active at these test heights, so its tree is empty.
            #[cfg(feature = "orchard")]
            let ironwood_initial_tree = Frontier::empty();

            InitialChainState {
                chain_state: ChainState::new(
                    birthday_height - 1 - PRE_BIRTHDAY_BLOCKS,
                    BlockHash([5; 32]),
                    sapling_initial_tree,
                    #[cfg(feature = "orchard")]
                    orchard_initial_tree,
                    #[cfg(feature = "orchard")]
                    ironwood_initial_tree,
                ),
                prior_sapling_roots,
                #[cfg(feature = "orchard")]
                prior_orchard_roots,
            }
        })
        .build();

    // Pre-birthday history: empty blocks at
    // `[birthday - PRE_BIRTHDAY_BLOCKS, birthday - 1]`, cached but never
    // scanned during fixture setup. Empty blocks leave the note commitment
    // trees untouched, so the chain state at `birthday - 1` carries the same
    // frontier the initial chain state installed.
    for _ in 0..PRE_BIRTHDAY_BLOCKS {
        st.generate_empty_block();
    }

    // Import the wallet account with birthday `birthday_height`, anchored on
    // the chain state of the cached block at `birthday - 1`. This decouples
    // the account birthday from the cache floor: the cache extends
    // `PRE_BIRTHDAY_BLOCKS` below the birthday.
    let usk = UnifiedSpendingKey::from_seed(st.network(), &TEST_SEED, zip32::AccountId::ZERO)
        .expect("account USK derivation from seed should succeed");
    let dfvk = T::sk_to_fvk(T::usk_to_sk(&usk));
    let birthday_prior_chain_state = st
        .latest_cached_block()
        .expect("pre-birthday blocks have been cached")
        .chain_state()
        .clone();
    let birthday = AccountBirthday::from_parts(birthday_prior_chain_state, None);
    let seed = Secret::new(TEST_SEED.to_vec());
    let (account, _) = st
        .wallet_mut()
        .import_account_hd("primary", &seed, zip32::AccountId::ZERO, &birthday, None)
        .expect("account import should succeed");
    let account_id = account.id();

    (st, account_id, usk, dfvk)
}

/// Shared construction for the stable- and tip-shard fixtures. Both fixtures
/// use the same initial chain state and two real blocks (Block A places a
/// wallet note in shard 1's interior, Block B's scan completes shard 1 via
/// real leaves and spills 9 leaves into shard 2). They differ only in how
/// many trailing filler blocks are scanned past Block B:
/// * [`build_stable_shard_fixture`] appends `PRUNING_DEPTH + 10` trailing
///   blocks, pushing the pruning floor above shard 1's `subtree_end_height`
///   so the note stabilizes against the completed-shard interpretation.
/// * [`build_tip_shard_fixture`] appends only 5 trailing blocks, leaving
///   the wallet's birthday inside the chain-tip pruning window so the note
///   stabilizes against the active-shard interpretation.
///
/// `scan_order` selects whether the wallet discovers the note before or after shard 1 completes.
///
/// The block cache also holds [`PRE_BIRTHDAY_BLOCKS`] empty blocks *below*
/// the account birthday. These are never scanned during fixture setup —
/// mirroring production, where the chain always has (unscanned) history
/// below any account's birthday — but they give a rewind-then-rescan flow
/// real cached blocks to re-scan when a rewind lowers the account birthday.
/// To decouple the account birthday from the cache floor, the account is
/// imported mid-fixture (once the pre-birthday blocks exist) rather than
/// created by `TestBuilder`; its birthday frontier is the chain state of the
/// cached block at `birthday - 1`.
///
/// All block sizes here are well within plausible mainnet limits (the
/// 300-output-per-block ceiling we use as our model upper bound), and every
/// block is generated, so the block cache is contiguous from
/// `birthday - PRE_BIRTHDAY_BLOCKS` to `chain_tip` and any
/// rewind-then-rescan flow can drive a continuous re-scan.
///
/// In the diagram, `X` is the wallet's note commitment, `f` counts
/// non-wallet filler commitments, `P` is [`PRE_BIRTHDAY_BLOCKS`], and `N` is
/// `trailing_filler_blocks`. The shard 1/2 boundary falls inside Block B,
/// whose 30 leaves split 21/9 across it.
///
/// ```text
/// blocks:  |<-(faked state)->|<--P empty blk-->|<------A------>|<------B------>|<-----N blk----->|
///     birthday-P-1      birthday-P         birthday        birthday+1      birthday+2        chain_tip
/// leaves:  |<---(2^17-71)--->|<-------0------->|<----X+49f---->|<-----30f----->|<------N f------>|
/// shards:  |<shard 0>|<--------------------shard 1--------------------->|<-------shard 2------>|...
/// ```
///
/// Wallet notes placed by this fixture:
///
/// | height     | position | shard | value      |
/// |------------|----------|-------|------------|
/// | `birthday` | 131001   | 1     | 150 000    |
fn build_shard_1_note_fixture<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
    trailing_filler_blocks: u32,
    scan_order: Shard1ScanOrder,
) -> (
    TestState<impl TestCache, Dsf::DataStore, LocalNetwork>,
    <Dsf as DataStoreFactory>::AccountId,
    UnifiedSpendingKey,
)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let (mut st, account_id, usk, dfvk) = build_shard_1_prefix_fixture::<T, Dsf>(ds_factory, cache);

    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let filler_value = Zatoshis::const_from_u64(1000);

    // Block A at `birthday`: 50 outputs at positions 131001..131050. The
    // first output is the wallet note (position 131001); outputs 2..50 are
    // non-wallet fillers. The note sits deep in shard 1's interior, well
    // away from any shard boundary.
    let mut block_a_outputs = Vec::with_capacity(50);
    block_a_outputs.push(FakeCompactOutput::new(
        dfvk.clone(),
        AddressType::DefaultExternal,
        SHARD_1_NOTE_VALUE,
    ));
    for _ in 1..50 {
        block_a_outputs.push(FakeCompactOutput::new(
            not_our_key.clone(),
            AddressType::DefaultExternal,
            filler_value,
        ));
    }
    let (block_a_height, _, _) = st.generate_next_block_multi(&block_a_outputs);
    if scan_order == Shard1ScanOrder::NoteFirst {
        st.scan_cached_blocks(block_a_height, 1);
    }

    // Block B at `birthday + 1`: 30 outputs at positions 131051..131080.
    // Outputs 1..21 fill the remaining slots of shard 1 (positions
    // 131051..131071); outputs 22..30 land in shard 2 (positions
    // 131072..131080). Output 21 fills shard 1's last slot.
    let block_b_outputs: Vec<_> = (0..30)
        .map(|_| {
            FakeCompactOutput::new(
                not_our_key.clone(),
                AddressType::DefaultExternal,
                filler_value,
            )
        })
        .collect();
    let (block_b_height, _, _) = st.generate_next_block_multi(&block_b_outputs);
    st.scan_cached_blocks(block_b_height, 1);

    // Declare shard 1 complete at `block_b_height` (= `birthday + 1`).
    // Scanning Block B fills shard 1's last leaf, but the wallet's scanning
    // path does not on its own write `subtree_end_height` into the
    // `*_tree_shards` table; that's the caller's responsibility (modelling
    // the server-cap-sync path in production). Without this call,
    // `mark_stabilized_notes` would never see a non-NULL
    // `subtree_end_height` for shard 1 and the wallet note would never
    // stabilize.
    let shard_1_root = T::shard_root(&mut st, 1).unwrap();
    T::put_subtree_roots(
        &mut st,
        1,
        &[CommitmentTreeRoot::from_parts(block_b_height, shard_1_root)],
    )
    .unwrap();
    if scan_order == Shard1ScanOrder::CompletionFirst {
        st.scan_cached_blocks(block_a_height, 1);
    }

    // Trailing filler blocks past Block B, each adding 1 non-wallet output to
    // shard 2.
    if trailing_filler_blocks > 0 {
        for _ in 0..trailing_filler_blocks {
            st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
        }
        st.scan_cached_blocks(block_b_height + 1, trailing_filler_blocks as usize);
    }

    (st, account_id, usk)
}

/// Builds a fixture in which the wallet's shard 1 contains a real wallet
/// note at position 131001, the shard completes via real scanning at
/// `birthday + 1`, and `PRUNING_DEPTH + 10` trailing filler blocks push the
/// pruning floor above shard 1's `subtree_end_height`. Under the corrected
/// spendability rule the note is stabilized with `witness_settled_height =
/// birthday + 1` (the completed-shard `subtree_end_height`).
///
/// Final state:
///   `chain_tip = birthday + PRUNING_DEPTH + 11`
///   `pruning_floor = birthday + 11`
///   shard 1: complete (positions 65536..131071), `subtree_end_height = birthday + 1`
///   shard 2: partial (positions 131072..131072 + 8 + PRUNING_DEPTH + 10)
pub(crate) fn build_stable_shard_fixture<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) -> (
    TestState<impl TestCache, Dsf::DataStore, LocalNetwork>,
    <Dsf as DataStoreFactory>::AccountId,
    UnifiedSpendingKey,
)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    build_shard_1_note_fixture::<T, Dsf>(
        ds_factory,
        cache,
        PRUNING_DEPTH + 10,
        Shard1ScanOrder::NoteFirst,
    )
}

/// Builds a fixture in which the wallet's shard 1 contains a real wallet
/// note at position 131001 and the shard completes via real scanning at
/// `birthday + 1`, but only 5 trailing filler blocks follow -- keeping the
/// chain tip close enough to the birthday that the birthday height sits
/// *inside* the chain-tip pruning window. Under the corrected spendability
/// rule the note is stabilized via the active-shard interpretation:
/// `witness_settled_height = birthday` (= `t.block`, Block A's height, not
/// the shard's `subtree_end_height`).
///
/// Final state:
///   `chain_tip = birthday + 6`
///   `pruning_floor = birthday - 94`  (chain_tip - PRUNING_DEPTH)
///   `lowest_window_checkpoint = birthday - 93`  (pruning_floor + 1)
///   birthday sits inside the pruning window; shard 1 is complete but its
///   `subtree_end_height` (= birthday + 1) is above the pruning floor.
pub(crate) fn build_tip_shard_fixture<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) -> (
    TestState<impl TestCache, Dsf::DataStore, LocalNetwork>,
    <Dsf as DataStoreFactory>::AccountId,
    UnifiedSpendingKey,
)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    build_shard_1_note_fixture::<T, Dsf>(ds_factory, cache, 5, Shard1ScanOrder::NoteFirst)
}

/// Builds a two-account fixture backed by a single contiguous run of real blocks, used by the
/// rewind-recovery tests that need genuine chain history on *both* sides of a wallet birthday.
///
/// Account A is the wallet's primary account (zip32 index 0 on seed `[0u8; 32]`, created by
/// `TestBuilder`); account B is derived from the same seed at zip32 index 1 and imported once the
/// chain has been scanned up to the block before B's birthday. Importing B mid-fixture is what
/// lets B's own note be created in a block that the fixture generates.
///
/// In the diagram, `A` is account A's note commitment, `B` is account B's note commitment, and `f`
/// counts non-wallet filler commitments. Heights are `b_A = Nu5 + 1000` (account A's birthday) and
/// `b_A + 5` (account B's birthday, also denoted `b_B`); the trailing `PRUNING_DEPTH + 10` blocks
/// push the pruning floor (`chain_tip - PRUNING_DEPTH`) above shard 1's `subtree_end_height`.
///
/// ```text
/// blocks:  |<-(faked state)->|<----A1----->|<----A2---->|<---3 blk--->|<----B----->|<---PD+10 blk--->|
///       nu5+999             b_A          b_A+1        b_A+2      (b_A+5;b_B)     b_B+4           chain_tip
/// leaves:  |<---2^17 - 71--->|<---A+34f--->|<----36f--->|<----3f----->|<---B+4f--->|<----PD+10 f---->|
/// shards:  |<shard 0>|<----------shard 1--------------->|<------------------shard 2------------------>..
/// ```
///
/// * Shard 1 is completed by Block A2's last leaf and declared at
///   `subtree_end_height = H_A + 1` via `put_subtree_roots`. Account A's note
///   sits in its interior (position 131001), clear of any shard boundary.
/// * Shard 2 is the partial chain-tip shard; account B's note (position
///   131075) sits in its interior.
/// * Blocks A1, A2, the three fillers, Block B, and the trailing fillers form
///   one gap-free cached run, so a rewind to any height above `H_A` can be
///   recovered by re-scanning real blocks rather than faked tree state.
///
/// Wallet notes placed by this fixture:
///
/// | account | height    | position | shard | value   |
/// |---------|-----------|----------|-------|---------|
/// | A       | `H_A`     | 131001   | 1     | 150 000 |
/// | B       | `H_A + 5` | 131075   | 2     |  80 000 |
fn build_two_account_recovery_fixture<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) -> (
    TestState<impl TestCache, Dsf::DataStore, LocalNetwork>,
    <Dsf as DataStoreFactory>::AccountId,
    UnifiedSpendingKey,
)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    // Sapling and Orchard shards have the same height, so one shard size positions the
    // frontier of each pool.
    const SHARD_POSITIONS: u32 = 1 << SAPLING_SHARD_HEIGHT;
    #[cfg(feature = "orchard")]
    const _: () = assert!(SAPLING_SHARD_HEIGHT == ORCHARD_SHARD_HEIGHT);

    // Matches the hard-coded seed used by
    // `TestBuilder::with_account_having_current_birthday`, so account B can
    // be derived from the same seed at zip32 index 1.
    const TEST_SEED: [u8; 32] = [0u8; 32];

    // Initial frontier 71 positions short of shard 1's end (position
    // 131000); see [`build_shard_1_note_fixture`] for why the frontier is
    // kept off the shard boundary.
    let initial_tree_size: u32 = 2 * SHARD_POSITIONS - 71;

    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_initial_chain_state(|rng, network| {
            let birthday_height = network.activation_height(NetworkUpgrade::Nu5).unwrap() + 1000;

            let (prior_sapling_roots, sapling_initial_tree) =
                Frontier::random_with_prior_subtree_roots(
                    rng,
                    initial_tree_size.into(),
                    NonZeroU8::new(SAPLING_SHARD_HEIGHT).unwrap(),
                );
            let prior_sapling_roots = prior_sapling_roots
                .into_iter()
                .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 500, root))
                .collect::<Vec<_>>();

            #[cfg(feature = "orchard")]
            let (prior_orchard_roots, orchard_initial_tree) =
                Frontier::random_with_prior_subtree_roots(
                    rng,
                    initial_tree_size.into(),
                    NonZeroU8::new(ORCHARD_SHARD_HEIGHT).unwrap(),
                );
            #[cfg(feature = "orchard")]
            let prior_orchard_roots = prior_orchard_roots
                .into_iter()
                .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 500, root))
                .collect::<Vec<_>>();

            // Ironwood is not active at these test heights, so its tree is empty.
            #[cfg(feature = "orchard")]
            let ironwood_initial_tree = Frontier::empty();

            InitialChainState {
                chain_state: ChainState::new(
                    birthday_height - 1,
                    BlockHash([5; 32]),
                    sapling_initial_tree,
                    #[cfg(feature = "orchard")]
                    orchard_initial_tree,
                    #[cfg(feature = "orchard")]
                    ironwood_initial_tree,
                ),
                prior_sapling_roots,
                #[cfg(feature = "orchard")]
                prior_orchard_roots,
            }
        })
        .with_account_having_current_birthday()
        .build();

    let dfvk_a = T::test_account_fvk(&st);
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let filler_value = Zatoshis::const_from_u64(1000);

    // Derive account B's viewing key ahead of any scanning so Block B can
    // carry a B-destined output.
    let zip32_index_b = zip32::AccountId::ZERO.next().unwrap();
    let usk_b = UnifiedSpendingKey::from_seed(st.network(), &TEST_SEED, zip32_index_b)
        .expect("account B USK derivation from seed should succeed");
    let fvk_b = T::sk_to_fvk(T::usk_to_sk(&usk_b));

    // Block A1 at `H_A`: 35 outputs at positions 131001..131035. Output #1 is
    // account A's wallet note (position 131001); the rest are non-wallet
    // fillers.
    let mut block_a1_outputs = Vec::with_capacity(35);
    block_a1_outputs.push(FakeCompactOutput::new(
        dfvk_a.clone(),
        AddressType::DefaultExternal,
        RECOVERY_A_NOTE_VALUE,
    ));
    for _ in 1..35 {
        block_a1_outputs.push(FakeCompactOutput::new(
            not_our_key.clone(),
            AddressType::DefaultExternal,
            filler_value,
        ));
    }
    let (block_a1_height, _, _) = st.generate_next_block_multi(&block_a1_outputs);

    // Block A2 at `H_A + 1`: 36 non-wallet outputs at positions
    // 131036..131071. Output #36 fills shard 1's last leaf.
    let block_a2_outputs: Vec<_> = (0..36)
        .map(|_| {
            FakeCompactOutput::new(
                not_our_key.clone(),
                AddressType::DefaultExternal,
                filler_value,
            )
        })
        .collect();
    let (block_a2_height, _, _) = st.generate_next_block_multi(&block_a2_outputs);
    st.scan_cached_blocks(block_a1_height, 2);

    // Declare shard 1 complete at `H_A + 1`; scanning alone does not write
    // `subtree_end_height` (see [`build_shard_1_note_fixture`]).
    let shard_1_root = T::shard_root(&mut st, 1).unwrap();
    T::put_subtree_roots(
        &mut st,
        1,
        &[CommitmentTreeRoot::from_parts(
            block_a2_height,
            shard_1_root,
        )],
    )
    .unwrap();

    // Three filler blocks at `H_A + 2 ..= H_A + 4`, one non-wallet output
    // each (positions 131072..131074, the start of shard 2).
    for _ in 0..3 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
    }
    st.scan_cached_blocks(block_a2_height + 1, 3);

    // Import account B with a birthday one block above the current tip
    // (`H_A + 5`). The prior chain state is taken from the latest cached
    // block so B's birthday frontier reflects real scanned history.
    let b_prior_chain_state = st
        .latest_cached_block()
        .expect("blocks have been scanned")
        .chain_state()
        .clone();
    let b_birthday = AccountBirthday::from_parts(b_prior_chain_state, None);
    let seed = Secret::new(TEST_SEED.to_vec());
    let (account_b, _) = st
        .wallet_mut()
        .import_account_hd("account B", &seed, zip32_index_b, &b_birthday, None)
        .expect("account B import should succeed");
    let account_b_id = account_b.id();

    // Block B at `H_A + 5`: 5 outputs at positions 131075..131079. Output #1
    // is account B's wallet note (position 131075); the rest are fillers.
    let mut block_b_outputs = Vec::with_capacity(5);
    block_b_outputs.push(FakeCompactOutput::new(
        fvk_b.clone(),
        AddressType::DefaultExternal,
        RECOVERY_B_NOTE_VALUE,
    ));
    for _ in 1..5 {
        block_b_outputs.push(FakeCompactOutput::new(
            not_our_key.clone(),
            AddressType::DefaultExternal,
            filler_value,
        ));
    }
    let (block_b_height, _, _) = st.generate_next_block_multi(&block_b_outputs);

    // `PRUNING_DEPTH + 10` trailing filler blocks push the pruning floor
    // above shard 1's `subtree_end_height`.
    let trailing_filler_blocks = PRUNING_DEPTH + 10;
    for _ in 0..trailing_filler_blocks {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
    }
    st.scan_cached_blocks(block_b_height, 1 + trailing_filler_blocks as usize);

    (st, account_b_id, usk_b)
}

/// Asserts that a send-max-spendable proposal for `account` consumes exactly
/// `expected_balance`: the proposal's output amounts plus its required fee
/// must sum to `expected_balance`. Catches the case where the spend path can
/// see fewer notes than the balance path reported.
pub(crate) fn assert_send_max_consumes_balance<T, Cache, DbT, ParamsT, AccountIdT, ErrT>(
    st: &mut TestState<Cache, DbT, ParamsT>,
    account_id: AccountIdT,
    expected_balance: Zatoshis,
) where
    T: ShieldedPoolTester,
    Cache: TestCache,
    <Cache::BlockSource as BlockSource>::Error: std::fmt::Debug,
    ParamsT: consensus::Parameters + Send + 'static,
    AccountIdT: std::fmt::Debug + std::cmp::Eq + std::hash::Hash,
    ErrT: std::fmt::Debug,
    DbT: InputSource<AccountId = AccountIdT, Error = ErrT>
        + WalletTest
        + WalletWrite
        + WalletRead<AccountId = AccountIdT, Error = ErrT>
        + WalletCommitmentTrees,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + 'static,
{
    let send_max_recipient = T::sk_default_address(&T::sk(&[0xdd; 32]));
    let proposal = st
        .propose_send_max_transfer(
            account_id,
            &Zip317FeeRule::standard(),
            send_max_recipient.to_zcash_address(st.network()),
            None,
            MaxSpendMode::MaxSpendable,
            ConfirmationsPolicy::MIN,
        )
        .expect("send-max proposal should succeed when spendable balance is non-zero");
    let step = proposal.steps().first();
    let total_payments: Zatoshis = step
        .transaction_request()
        .payments()
        .values()
        .map(|p| p.amount().expect("send-max proposal payments have amounts"))
        .sum::<Option<Zatoshis>>()
        .expect("send-max payments should not overflow");
    let fee = step.balance().fee_required();
    assert_eq!(
        (total_payments + fee).expect("payments + fee should not overflow"),
        expected_balance,
        "send-max proposal outputs + fee must equal the spendable balance",
    );
}

/// Trait that exposes the pool-specific types and operations necessary to run the
/// single-shielded-pool tests on a given pool.
///
/// You should not need to implement this yourself; instead use [`SaplingPoolTester`] or
/// [`OrchardPoolTester`] as appropriate.
///
/// [`SaplingPoolTester`]: super::sapling::SaplingPoolTester
#[cfg_attr(
    feature = "orchard",
    doc = "[`OrchardPoolTester`]: super::orchard::OrchardPoolTester"
)]
#[cfg_attr(
    not(feature = "orchard"),
    doc = "[`OrchardPoolTester`]: https://github.com/zcash/librustzcash/blob/0777cbc2def6ba6b99f96333eaf96c314c1f3a37/zcash_client_backend/src/data_api/testing/orchard.rs#L33"
)]
pub trait ShieldedPoolTester {
    const SHIELDED_PROTOCOL: ShieldedPool;

    type Sk;
    type Fvk: TestFvk;
    type MerkleTreeHash;
    type Note;

    fn test_account_fvk<Cache, DbT: WalletTest, P: consensus::Parameters>(
        st: &TestState<Cache, DbT, P>,
    ) -> Self::Fvk;
    fn usk_to_sk(usk: &UnifiedSpendingKey) -> &Self::Sk;
    fn sk(seed: &[u8]) -> Self::Sk;
    fn sk_to_fvk(sk: &Self::Sk) -> Self::Fvk;
    fn sk_default_address(sk: &Self::Sk) -> Address;
    fn fvk_default_address(fvk: &Self::Fvk) -> Address;
    fn fvks_equal(a: &Self::Fvk, b: &Self::Fvk) -> bool;

    fn random_fvk(mut rng: impl Rng) -> Self::Fvk {
        let sk = {
            let mut sk_bytes = vec![0; 32];
            rng.fill_bytes(&mut sk_bytes);
            Self::sk(&sk_bytes)
        };

        Self::sk_to_fvk(&sk)
    }
    fn random_address(rng: impl Rng) -> Address {
        Self::fvk_default_address(&Self::random_fvk(rng))
    }

    fn empty_tree_leaf() -> Self::MerkleTreeHash;
    fn empty_tree_root(level: Level) -> Self::MerkleTreeHash;

    fn put_subtree_roots<Cache, DbT: WalletTest + WalletCommitmentTrees, P>(
        st: &mut TestState<Cache, DbT, P>,
        start_index: u64,
        roots: &[CommitmentTreeRoot<Self::MerkleTreeHash>],
    ) -> Result<(), ShardTreeError<<DbT as WalletCommitmentTrees>::Error>>;

    /// Computes the actual root of the `shard_index`-th shard from the wallet's local
    /// shardtree state, reading whatever leaves and cached annotations are currently
    /// stored. Used by tests that need to call [`Self::put_subtree_roots`] with a root
    /// that matches the shard's actual computed root — for example, when declaring a
    /// shard complete after filling its last position via `scan_cached_blocks`.
    fn shard_root<Cache, DbT: WalletTest + WalletCommitmentTrees, P>(
        st: &mut TestState<Cache, DbT, P>,
        shard_index: u64,
    ) -> Result<Self::MerkleTreeHash, ShardTreeError<<DbT as WalletCommitmentTrees>::Error>>;

    fn next_subtree_index<A: Hash + Eq>(s: &WalletSummary<A>) -> u64;

    fn note_value(note: &Self::Note) -> Zatoshis;

    #[allow(clippy::type_complexity)]
    fn select_spendable_notes<Cache, DbT: InputSource + WalletTest, P>(
        st: &TestState<Cache, DbT, P>,
        account: <DbT as InputSource>::AccountId,
        target_value: TargetValue,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        exclude: &[DbT::NoteRef],
    ) -> Result<Vec<ReceivedNote<DbT::NoteRef, Self::Note>>, <DbT as InputSource>::Error>;

    #[allow(clippy::type_complexity)]
    fn select_unspent_notes<Cache, DbT: InputSource + WalletTest, P>(
        st: &TestState<Cache, DbT, P>,
        account: <DbT as InputSource>::AccountId,
        target_height: TargetHeight,
        exclude: &[DbT::NoteRef],
    ) -> Result<Vec<ReceivedNote<DbT::NoteRef, Self::Note>>, <DbT as InputSource>::Error>;

    fn decrypted_pool_outputs_count<A>(d_tx: &DecryptedTransaction<Transaction, A>) -> usize;

    fn with_decrypted_pool_memos<A>(
        d_tx: &DecryptedTransaction<Transaction, A>,
        f: impl FnMut(&MemoBytes),
    );

    fn try_output_recovery<P: consensus::Parameters>(
        params: &P,
        height: BlockHeight,
        tx: &Transaction,
        fvk: &Self::Fvk,
    ) -> Option<(Note, Address, MemoBytes)>;

    fn received_note_count(summary: &ScanSummary) -> usize;

    #[cfg(feature = "pczt")]
    fn add_proof_generation_keys(
        pczt: pczt::Pczt,
        usk: &UnifiedSpendingKey,
    ) -> Result<pczt::Pczt, pczt::roles::updater::SaplingError>;

    #[cfg(feature = "pczt")]
    fn apply_signatures_to_pczt(
        signer: &mut Signer,
        usk: &UnifiedSpendingKey,
    ) -> Result<(), pczt::roles::signer::Error>;
}

/// The boundaries of `interval` on the chain that `network` describes.
fn anchor_grid<P: consensus::Parameters>(
    network: &P,
    interval: zcash_protocol::zip318::AnchorBucketInterval,
) -> zcash_protocol::zip318::AnchorGrid {
    zcash_protocol::zip318::AnchorGrid::new(
        interval,
        zcash_protocol::zip318::BlockSpacing::for_network(network),
    )
}

/// Tests that [`WalletRead::get_received_outputs`] returns, for a transaction that the wallet
/// sent, only the outputs that the wallet received: its change output, and not its payment to a
/// recipient outside the wallet.
///
/// [`WalletRead::get_received_outputs`]: crate::data_api::WalletRead::get_received_outputs
pub fn received_outputs_exclude_outputs_to_outside_recipients<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();
    let (h, _, _) = st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60000));

    let to: Address = T::sk_default_address(&T::sk(&[0xf5; 32]));
    let payment_value = Zatoshis::const_from_u64(10000);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        payment_value,
    )])
    .unwrap();
    let change_strategy = standard::SingleOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        T::SHIELDED_PROTOCOL,
        DustOutputPolicy::default(),
    );
    let account = st.get_account();
    let proposal = st
        .propose_transfer(
            account.id(),
            &GreedyInputSelector::new(),
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    let sent_tx_id = st.create_proposed_expecting(&proposal, 1)[0];

    // The transaction has two outputs: the payment and the change.
    let change_value = proposal.steps().head.balance().proposed_change()[0].value();
    let outputs = st
        .wallet()
        .get_received_outputs(
            sent_tx_id,
            TargetHeight::from(h + 1),
            ConfirmationsPolicy::default(),
            SpendPurpose::Payment,
        )
        .unwrap();
    assert_eq!(outputs.len(), 1, "only the change output is received");
    assert_eq!(
        outputs[0].pool_type(),
        PoolType::Shielded(T::SHIELDED_PROTOCOL)
    );
    assert_eq!(outputs[0].value(), change_value);
}

/// Tests sending funds within the given shielded pool in a single transaction.
///
/// The test:
/// - Adds funds to the wallet in a single note.
/// - Checks that the wallet balances are correct.
/// - Constructs a request to spend part of that balance to an external address in the
///   same pool.
/// - Builds the transaction.
/// - Checks that the transaction was stored, and that the outputs are decryptable and
///   have the expected details.
pub fn send_single_step_proposed_transfer<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in a single note
    let (h, _, _) = st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60000));

    let to_extsk = T::sk(&[0xf5; 32]);
    let to: Address = T::sk_default_address(&to_extsk);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        Zatoshis::const_from_u64(10000),
    )])
    .unwrap();

    let fee_rule = StandardFeeRule::Zip317;

    let change_memo = "Test change memo".parse::<Memo>().unwrap();
    let change_strategy = standard::SingleOutputChangeStrategy::new(
        fee_rule,
        Some(change_memo.clone().into()),
        T::SHIELDED_PROTOCOL,
        DustOutputPolicy::default(),
    );
    let input_selector = GreedyInputSelector::new();

    let account = st.get_account();
    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let sent_tx_id = st.create_proposed_expecting(&proposal, 1)[0];

    // Verify that the sent transaction was stored and that we can decrypt the memos
    let tx = st
        .wallet()
        .get_transaction(sent_tx_id)
        .unwrap()
        .expect("Created transaction was stored.");
    let ufvks = [(account.id(), account.usk().to_unified_full_viewing_key())]
        .into_iter()
        .collect();
    let d_tx = decrypt_transaction(st.network(), None, Some(h), &tx, &ufvks);
    assert_eq!(T::decrypted_pool_outputs_count(&d_tx), 2);

    let mut found_tx_change_memo = false;
    let mut found_tx_empty_memo = false;
    T::with_decrypted_pool_memos(&d_tx, |memo| {
        if Memo::try_from(memo).unwrap() == change_memo {
            found_tx_change_memo = true
        }
        if Memo::try_from(memo).unwrap() == Memo::Empty {
            found_tx_empty_memo = true
        }
    });
    assert!(found_tx_change_memo);
    assert!(found_tx_empty_memo);

    // Verify that the stored sent notes match what we're expecting
    let sent_note_ids = st
        .wallet()
        .get_sent_note_ids(&sent_tx_id, T::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(sent_note_ids.len(), 2);

    // The sent memo should be the empty memo for the sent output, and the
    // change output's memo should be as specified.
    let mut found_sent_change_memo = false;
    let mut found_sent_empty_memo = false;
    for sent_note_id in sent_note_ids {
        match st
            .wallet()
            .get_memo(sent_note_id)
            .expect("Note id is valid")
            .as_ref()
        {
            Some(m) if m == &change_memo => {
                found_sent_change_memo = true;
            }
            Some(m) if m == &Memo::Empty => {
                found_sent_empty_memo = true;
            }
            Some(other) => panic!("Unexpected memo value: {other:?}"),
            None => panic!("Memo should not be stored as NULL"),
        }
    }
    assert!(found_sent_change_memo);
    assert!(found_sent_empty_memo);

    // Check that querying for a nonexistent sent note returns None
    assert_matches!(
        st.wallet()
            .get_memo(NoteId::new(sent_tx_id, T::SHIELDED_PROTOCOL, 12345)),
        Ok(None)
    );

    let tx_history = st.wallet().get_tx_history().unwrap();
    assert_eq!(tx_history.len(), 2);
    {
        let tx_0 = &tx_history[0];
        assert_eq!(tx_0.total_spent(), Zatoshis::const_from_u64(0));
        assert_eq!(tx_0.total_received(), Zatoshis::const_from_u64(60000));
    }

    {
        let tx_1 = &tx_history[1];
        assert_eq!(tx_1.total_spent(), Zatoshis::const_from_u64(60000));
        assert_eq!(tx_1.total_received(), Zatoshis::const_from_u64(40000));
    }

    let network = *st.network();
    assert_matches!(
        decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None),
        Ok(_)
    );
}

/// Builds a real transaction via the proposal/creation path, assembles it into a full
/// block, and verifies that [`decrypt_block`] followed by [`scan_block`] detects the
/// wallet output (the change note) that it contains.
///
/// [`decrypt_block`]: crate::scanning::full::decrypt_block
/// [`scan_block`]: crate::scanning::full::scan_block
pub fn scan_full_block_detects_outputs<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in a single note.
    let (h, _, _) = st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60000));

    // Propose and create a transfer to an external recipient. The resulting transaction
    // has two shielded outputs: the payment, and the change returned to the wallet.
    let to_extsk = T::sk(&[0xf5; 32]);
    let to: Address = T::sk_default_address(&to_extsk);
    let request = TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        Zatoshis::const_from_u64(10000),
    )])
    .unwrap();

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let input_selector = GreedyInputSelector::new();

    let account = st.get_account();
    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let txids = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap();
    assert_eq!(txids.len(), 1);

    let tx = st
        .wallet()
        .get_transaction(*txids.first())
        .unwrap()
        .expect("the created transaction was stored");

    // Build a `ScanningKeys` set for the wallet account. The account identifier used for
    // scanning is independent of the wallet database's account identifier.
    let ufvk = account.usk().to_unified_full_viewing_key();
    let scanning_keys = ScanningKeys::from_account_ufvks([(zip32::AccountId::ZERO, ufvk)]);

    // Assemble a single-transaction block containing the created transaction. The block
    // is scanned in isolation, so we treat the note commitment trees as empty as of the
    // immediately preceding block.
    let network = *st.network();
    let header = BlockHeaderData {
        version: 4,
        prev_block: BlockHash([0; 32]),
        merkle_root: [0; 32],
        final_sapling_root: [0; 32],
        time: 0,
        bits: 0,
        nonce: [0; 32],
        solution: vec![],
    }
    .freeze()
    .unwrap();
    let block = Block::from_parts(header, NonEmpty::singleton(tx), h);

    let prior_block_metadata = BlockMetadata::from_parts(
        h - 1,
        BlockHash([0; 32]),
        Some(0),
        #[cfg(feature = "orchard")]
        Some(0),
        #[cfg(feature = "orchard")]
        Some(0),
    );

    // Phase 1: decrypt the block's shielded outputs.
    let (header, vtx) = decrypt_block(&network, block, &scanning_keys);

    // Phase 2: scan the decrypted block.
    #[cfg(feature = "transparent-inputs")]
    let scanned = scan_block(
        &network,
        h,
        &header,
        vtx,
        &scanning_keys,
        &SpendIdentifiers::empty(),
        Some(&prior_block_metadata),
        |_addr| Ok::<_, Infallible>(None),
    )
    .expect("scanning the block succeeds");
    #[cfg(not(feature = "transparent-inputs"))]
    let scanned = scan_block::<_, _, _, Infallible>(
        &network,
        h,
        &header,
        vtx,
        &scanning_keys,
        &SpendIdentifiers::empty(),
        Some(&prior_block_metadata),
    )
    .expect("scanning the block succeeds");

    // The wallet should have detected exactly the change output returned to its internal
    // address; the payment output was sent to a recipient outside the wallet.
    assert_eq!(scanned.transactions().len(), 1);
    let received_outputs: usize = scanned
        .transactions()
        .iter()
        .map(|wtx| {
            let n = wtx.sapling_outputs().len();
            #[cfg(feature = "orchard")]
            let n = n + wtx.orchard_outputs().len();
            n
        })
        .sum();
    assert_eq!(received_outputs, 1);

    // The note commitment tree should have grown by exactly the two shielded outputs in
    // the block's single transaction (the payment and the change), starting from the
    // empty prior tree. The outputs all belong to the pool under test; the other pool (if
    // compiled in) sees no outputs.
    let total_commitments = scanned.sapling().commitments().len();
    #[cfg(feature = "orchard")]
    let total_commitments = total_commitments + scanned.orchard().commitments().len();
    assert_eq!(total_commitments, 2);

    let total_final_tree_size = scanned.sapling().final_tree_size();
    #[cfg(feature = "orchard")]
    let total_final_tree_size = total_final_tree_size + scanned.orchard().final_tree_size();
    assert_eq!(total_final_tree_size, 2);

    // The final note added in the block must be marked as a checkpoint at this block
    // height; this is what lets the wallet anchor witnesses to the block. Getting the
    // "last outputs in the block" boundary wrong is the most error-prone part of position
    // tracking, so we assert it explicitly.
    let last_retention = scanned.sapling().commitments().last().map(|(_, r)| *r);
    #[cfg(feature = "orchard")]
    let last_retention = scanned
        .orchard()
        .commitments()
        .last()
        .map(|(_, r)| *r)
        .or(last_retention);
    assert!(
        matches!(last_retention, Some(Retention::Checkpoint { id, .. }) if id == h),
        "final note commitment should be a checkpoint at height {h:?}, got {last_retention:?}",
    );
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct ConfirmationStep {
    i: u32,
    confirmation_requirement: u32,
    number_of_confirmations: u32,
    pending_balance: Zatoshis,
    spendable_balance: Zatoshis,
    total_balance: Zatoshis,
}

/// An enumeration of mechanisms for generating transaction inputs for confirmations policy
/// testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputTrust {
    /// Generate a wallet-internal output.
    Internal,
    /// Generate an output as if it was sent to the wallet by an untrusted counterparty.
    ExternalUntrusted,
    /// Generate an output as if it was sent to the wallet by a trusted counterparty.
    ExternalTrusted,
}

/// Tests that inputs from a source can be spent according to the default
/// `ConfirmationsPolicy`.
///
/// The test:
/// - Adds funds to the wallet in a single note from an certain source.
/// - Checks that the wallet balances are correct after N confirmations, according to
///   the policy.
pub fn zip_315_confirmations_test_steps<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
    input_trust: InputTrust,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();
    let account = st.test_account().cloned().unwrap();
    let starting_balance = Zatoshis::const_from_u64(60_000);

    // Add funds to the wallet in a single note, owned by the internal spending key,
    // which will have one confirmation.
    let confirmations_policy = ConfirmationsPolicy::default();
    let (address_type, min_confirmations) = match input_trust {
        InputTrust::Internal => (AddressType::Internal, confirmations_policy.trusted()),
        InputTrust::ExternalUntrusted => (
            AddressType::DefaultExternal,
            confirmations_policy.untrusted(),
        ),
        InputTrust::ExternalTrusted => {
            (AddressType::DefaultExternal, confirmations_policy.trusted())
        }
    };
    let min_confirmations = u32::from(min_confirmations);

    let (_, r, _) = st.add_a_single_note_checking_balance(
        TestNoteConfig::from(starting_balance).with_address_type(address_type),
    );
    let txid = r.txids()[0];

    // Mark the external input as explicitly trusted, if so requested
    let trusted = input_trust == InputTrust::ExternalTrusted;
    if trusted {
        st.wallet_mut().set_tx_trust(txid, true).unwrap();
    }

    let add_confirmation = |i: u32| {
        let (h, _) = st.generate_empty_block();
        st.scan_cached_blocks(h, 1);
        // The purpose of the spend has no effect on the confirmations of a shielded output.
        for spend_purpose in [SpendPurpose::Payment, SpendPurpose::Shielding] {
            let outputs = st
                .wallet()
                .get_received_outputs(
                    txid,
                    TargetHeight::from(h + 1),
                    confirmations_policy,
                    spend_purpose,
                )
                .unwrap();
            assert_eq!(outputs.len(), 1);
            assert_eq!(
                outputs[0].confirmations_until_spendable(),
                u32::from(if trusted {
                    confirmations_policy.trusted()
                } else {
                    confirmations_policy.untrusted()
                })
                .saturating_sub(i + 1),
                "{spend_purpose:?}",
            );
        }
        ConfirmationStep {
            i,
            confirmation_requirement: min_confirmations,
            number_of_confirmations: 1 + i,
            pending_balance: st.get_pending_shielded_balance(account.id(), confirmations_policy),
            spendable_balance: st.get_spendable_balance(account.id(), confirmations_policy),
            total_balance: st.get_total_balance(account.id()),
        }
    };

    // Generate N confirmations by mining blocks
    let steps = (1u32..min_confirmations)
        .map(add_confirmation)
        .collect::<Vec<_>>();

    assert!(
        steps
            .iter()
            .filter(|step| step.number_of_confirmations < min_confirmations)
            .all(|step| step.spendable_balance == Zatoshis::ZERO),
        "spendable balance is equal to starting balance until we have sufficient confirmations"
    );

    let to = T::random_address(st.rng_mut());
    // Now that the funds are spendable, propose a transaction
    let proposed = st.propose_standard_transfer::<Infallible>(
        account.id(),
        StandardFeeRule::Zip317,
        confirmations_policy,
        &to,
        Zatoshis::const_from_u64(10_000),
        None,
        None,
        T::SHIELDED_PROTOCOL,
    );
    assert!(
        proposed.is_ok(),
        "Could not spend funds by confirmation policy ({input_trust:?}): {proposed:#?}\n\
        steps: {steps:#?}",
    );
}

/// Tests max spendable funds within the given shielded pool in a
/// single transaction.
///
/// The test:
/// - Adds funds to the wallet in two notes with different confirmation heights
/// - Checks that the wallet balances are correct.
/// - Constructs a request to spend the whole balance to an external address in the
///   same pool.
/// - Builds the transaction.
/// - Checks that the transaction was stored, and that the outputs are decryptable and
///   have the expected details.
pub fn spend_max_spendable_single_step_proposed_transfer<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in two notes over 5 blocks
    let value = Zatoshis::const_from_u64(60000);
    let h = st
        .add_notes_checking_balance([Some(value), None, None, None, Some(value)])
        .block_height()
        .unwrap();

    // Spendable balance matches total balance
    let account = st.test_account().cloned().unwrap();
    let confirmation_policy = ConfirmationsPolicy::new_symmetrical(
        NonZeroU32::new(2).expect("2 is not zero"),
        #[cfg(feature = "transparent-inputs")]
        false,
    );
    assert_eq!(
        st.get_spendable_balance(account.id(), confirmation_policy),
        value
    );

    let to_extsk = T::sk(&[0xf5; 32]);
    let to: Address = T::sk_default_address(&to_extsk);

    let fee_rule = StandardFeeRule::Zip317;

    let send_max_memo = "Test Send Max memo".parse::<Memo>().unwrap();

    let addy = to.to_zcash_address(st.network());
    let proposal = st
        .propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            Some(MemoBytes::from(send_max_memo.clone())),
            MaxSpendMode::MaxSpendable,
            confirmation_policy,
        )
        .unwrap();

    let sent_tx_id = st.create_proposed_expecting(&proposal, 1)[0];

    // Verify that the sent transaction was stored and that we can decrypt the memos
    let tx = st
        .wallet()
        .get_transaction(sent_tx_id)
        .unwrap()
        .expect("Created transaction was stored.");
    let ufvks = [(account.id(), account.usk().to_unified_full_viewing_key())]
        .into_iter()
        .collect();
    let d_tx = decrypt_transaction(st.network(), None, Some(h), &tx, &ufvks);
    assert_eq!(T::decrypted_pool_outputs_count(&d_tx), 1);

    let mut found_send_max_memo = false;
    let mut found_tx_empty_memo = false;
    T::with_decrypted_pool_memos(&d_tx, |memo| {
        if Memo::try_from(memo).unwrap() == send_max_memo {
            found_send_max_memo = true
        }
        if Memo::try_from(memo).unwrap() == Memo::Empty {
            found_tx_empty_memo = true
        }
    });
    assert!(found_send_max_memo);
    assert!(!found_tx_empty_memo); // there's no empty memo in this case

    // Verify that the stored sent notes match what we're expecting
    let sent_note_ids = st
        .wallet()
        .get_sent_note_ids(&sent_tx_id, T::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(sent_note_ids.len(), 1);

    // The sent memo should the specified memo for the sent output
    let mut found_sent_empty_memo = false;
    let mut found_sent_max_memo = false;
    for sent_note_id in sent_note_ids {
        match st
            .wallet()
            .get_memo(sent_note_id)
            .expect("Memo retrieval should succeed")
            .as_ref()
        {
            Some(m) if m == &Memo::Empty => {
                found_sent_empty_memo = true;
            }
            Some(m) if m == &send_max_memo => {
                found_sent_max_memo = true;
            }
            Some(other) => panic!("Unexpected memo value: {other:?}"),
            None => panic!("Memo should not be stored as NULL"),
        }
    }

    assert!(found_sent_max_memo);
    assert!(!found_sent_empty_memo);

    // Check that querying for a nonexistent sent note returns None
    assert_matches!(
        st.wallet()
            .get_memo(NoteId::new(sent_tx_id, T::SHIELDED_PROTOCOL, 12345)),
        Ok(None)
    );

    let tx_history = st.wallet().get_tx_history().unwrap();
    assert_eq!(tx_history.len(), 3);
    {
        let tx_0 = &tx_history[0];
        assert_eq!(tx_0.total_spent(), Zatoshis::const_from_u64(0));
        assert_eq!(tx_0.total_received(), Zatoshis::const_from_u64(60000));
    }
    {
        let tx_1 = &tx_history[1];
        assert_eq!(tx_1.total_spent(), Zatoshis::const_from_u64(0));
        assert_eq!(tx_1.total_received(), Zatoshis::const_from_u64(60000));
    }
    {
        let tx_2 = &tx_history[2];
        assert_eq!(tx_2.total_spent(), Zatoshis::const_from_u64(60000));
        assert_eq!(tx_2.total_received(), Zatoshis::const_from_u64(0));
    }

    let network = *st.network();
    assert_matches!(
        decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None),
        Ok(_)
    );
}

/// Tests sending every piece of spendable funds within the given shielded pool in a
/// single transaction.
///
/// The test:
/// - Adds funds to the wallet in a single note.
/// - Checks that the wallet balances are correct.
/// - Constructs a request to spend the whole balance to an external address in the
///   same pool.
/// - Builds the transaction.
/// - Checks that the transaction was stored, and that the outputs are decryptable and
///   have the expected details.
pub fn spend_everything_single_step_proposed_transfer<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();

    // Add funds to the wallet in a single note
    let (h, _, _) = st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60000));

    let to_extsk = T::sk(&[0xf5; 32]);
    let to: Address = T::sk_default_address(&to_extsk);

    let fee_rule = StandardFeeRule::Zip317;

    let send_max_memo = "Test Send Max memo".parse::<Memo>().unwrap();

    let addy = to.to_zcash_address(st.network());
    let proposal = st
        .propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            Some(MemoBytes::from(send_max_memo.clone())),
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let sent_tx_id = st.create_proposed_expecting(&proposal, 1)[0];

    // Verify that the sent transaction was stored and that we can decrypt the memos
    let tx = st
        .wallet()
        .get_transaction(sent_tx_id)
        .unwrap()
        .expect("Created transaction was stored.");
    let ufvks = [(account.id(), account.usk().to_unified_full_viewing_key())]
        .into_iter()
        .collect();
    let d_tx = decrypt_transaction(st.network(), None, Some(h), &tx, &ufvks);
    assert_eq!(T::decrypted_pool_outputs_count(&d_tx), 1);

    let mut found_send_max_memo = false;
    let mut found_tx_empty_memo = false;
    T::with_decrypted_pool_memos(&d_tx, |memo| {
        if Memo::try_from(memo).unwrap() == send_max_memo {
            found_send_max_memo = true
        }
        if Memo::try_from(memo).unwrap() == Memo::Empty {
            found_tx_empty_memo = true
        }
    });
    assert!(found_send_max_memo);
    assert!(!found_tx_empty_memo); // there's no empty memo in this case

    // Verify that the stored sent notes match what we're expecting
    let sent_note_ids = st
        .wallet()
        .get_sent_note_ids(&sent_tx_id, T::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(sent_note_ids.len(), 1);

    // The sent memo should the specified memo for the sent output
    let mut found_sent_empty_memo = false;
    let mut found_sent_max_memo = false;
    for sent_note_id in sent_note_ids {
        match st
            .wallet()
            .get_memo(sent_note_id)
            .expect("Memo retrieval should succeed")
            .as_ref()
        {
            Some(m) if m == &Memo::Empty => {
                found_sent_empty_memo = true;
            }
            Some(m) if m == &send_max_memo => {
                found_sent_max_memo = true;
            }
            Some(other) => panic!("Unexpected memo value: {other:?}"),
            None => panic!("Memo should not be stored as NULL"),
        }
    }

    assert!(found_sent_max_memo);
    assert!(!found_sent_empty_memo);

    // Check that querying for a nonexistent sent note returns None
    assert_matches!(
        st.wallet()
            .get_memo(NoteId::new(sent_tx_id, T::SHIELDED_PROTOCOL, 12345)),
        Ok(None)
    );

    let tx_history = st.wallet().get_tx_history().unwrap();
    assert_eq!(tx_history.len(), 2);
    {
        let tx_0 = &tx_history[0];
        assert_eq!(tx_0.total_spent(), Zatoshis::const_from_u64(0));
        assert_eq!(tx_0.total_received(), Zatoshis::const_from_u64(60000));
    }

    {
        let tx_1 = &tx_history[1];
        assert_eq!(tx_1.total_spent(), Zatoshis::const_from_u64(60000));
        assert_eq!(tx_1.total_received(), Zatoshis::const_from_u64(0));
    }

    let network = *st.network();
    assert_matches!(
        decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None),
        Ok(_)
    );
}

/// Tests that sending all the spendable funds within the given shielded pool in a
/// single transaction to a transparent address with a memo fails.
///
/// The test:
/// - Adds funds to the wallet in a single note.
/// - Checks that the wallet balances are correct.
/// - Tries to propose a send max transaction to a T-address with a memo
/// - Fails gracefully with Zip321Error.
#[cfg(feature = "transparent-inputs")]
pub fn fails_to_send_max_spendable_to_transparent_with_memo<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in a single note
    st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60000));

    let account = st.test_account().cloned().unwrap();
    let (default_addr, _) = account.usk().default_transparent_address();

    let to: Address = Address::Transparent(default_addr);

    let fee_rule = StandardFeeRule::Zip317;

    let send_max_memo = "Test Send Max memo".parse::<Memo>().unwrap();

    let addy = to.to_zcash_address(st.network());
    assert_matches!(
        st.propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            Some(MemoBytes::from(send_max_memo.clone())),
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN
        ),
        Err(data_api::error::Error::Payment(
            zip321::PaymentError::TransparentMemo
        ))
    );
}

/// Tests that sending all the spendable funds within the given shielded pool to a
/// transparent (non-TEX) recipient succeeds.
///
/// The test:
/// - Adds funds to the wallet in a single note.
/// - Proposes a send-max transaction to a transparent address, without a memo.
/// - Verifies that the proposal consists of a single step paying the whole balance,
///   less the fee, to the transparent recipient.
/// - Builds the transaction.
#[cfg(feature = "transparent-inputs")]
pub fn send_max_spendable_to_transparent<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in a single note
    let value = Zatoshis::const_from_u64(60000);
    st.add_a_single_note_checking_balance(value);

    let account = st.test_account().cloned().unwrap();
    let to: Address = Address::Transparent(TransparentAddress::PublicKeyHash([0x7f; 20]));

    let fee_rule = StandardFeeRule::Zip317;

    // The proposed transaction carries one shielded spend (padded to two shielded
    // outputs) and one transparent output.
    let expected_fee = (marginal_fee_at_target(&st) * 3u64).unwrap();
    let expected_payment = (value - expected_fee).unwrap();

    let addy = to.to_zcash_address(st.network());
    let proposal = st
        .propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let steps: Vec<_> = proposal.steps().iter().cloned().collect();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].balance().fee_required(), expected_fee);
    assert_eq!(steps[0].balance().proposed_change(), []);
    assert_eq!(
        steps[0].payment_pools(),
        &std::collections::BTreeMap::from([(0, PoolType::LEGACY_TRANSPARENT)])
    );
    assert_matches!(
        steps[0].transaction_request().payments().get(&0),
        Some(payment) if payment.amount() == Some(expected_payment)
    );

    st.create_proposed_expecting(&proposal, 1);
}

/// Tests that a send-max proposal whose total required fee overflows the maximum
/// monetary amount fails with a balance error rather than panicking.
#[cfg(feature = "transparent-inputs")]
pub fn send_max_fee_overflow_is_an_error<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    /// A fee rule that requires the maximum monetary amount for every transaction.
    #[derive(Clone, Debug)]
    struct MaxMoneyFeeRule;

    impl FeeRule for MaxMoneyFeeRule {
        type Error = Infallible;

        fn fee_required<P: consensus::Parameters>(
            &self,
            _params: &P,
            _target_height: BlockHeight,
            _transparent_input_sizes: impl IntoIterator<Item = InputSize>,
            _transparent_output_sizes: impl IntoIterator<Item = usize>,
            _sapling_input_count: usize,
            _sapling_output_count: usize,
            _orchard_action_count: usize,
            _ironwood_action_count: usize,
        ) -> Result<Zatoshis, Self::Error> {
            Ok(Zatoshis::const_from_u64(MAX_MONEY))
        }
    }

    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in a single note
    st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60000));

    let account = st.test_account().cloned().unwrap();

    // A TEX recipient requires a second transaction, so the total required fee is the
    // sum of two per-transaction fees, which overflows the maximum monetary amount.
    let tex_addr = Address::Tex([0x4; 20]);
    let addy = tex_addr.to_zcash_address(st.network());

    assert_matches!(
        st.propose_send_max_transfer(
            account.id(),
            &MaxMoneyFeeRule,
            addy,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        ),
        Err(data_api::error::Error::NoteSelection(
            GreedyInputSelectorError::Balance(BalanceError::Overflow)
        ))
    );
}

/// Tests that a send-max proposal spends notes from multiple shielded pools in a single
/// transaction when the wallet's funds are split across pools.
///
/// The test:
/// - Adds one note in each of the `P0` and `P1` pools.
/// - Proposes a send-max transaction to an external `P1` recipient, so that the value of
///   the `P0` note crosses pools.
/// - Verifies that the proposal consists of a single step spending both notes and paying
///   the whole balance, less the fee, to the recipient.
/// - Builds the transaction, mines it, and verifies that the wallet is left empty.
#[cfg(feature = "orchard")]
pub fn send_max_spends_inputs_across_pools<P0: ShieldedPoolTester, P1: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<P0>();
    let account = st.test_account().cloned().unwrap();

    // Add one note in each of the P0 and P1 pools.
    let p0_fvk = P0::test_account_fvk(&st);
    let p1_fvk = P1::test_account_fvk(&st);
    let note_value = Zatoshis::const_from_u64(350000);
    st.generate_next_block(&p0_fvk, AddressType::DefaultExternal, note_value);
    st.generate_next_block(&p1_fvk, AddressType::DefaultExternal, note_value);
    st.scan_cached_blocks(account.birthday().height(), 2);

    let total = (note_value * 2u64).unwrap();
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        total
    );

    let to: Address = P1::sk_default_address(&P1::sk(&[0xf5; 32]));
    let fee_rule = StandardFeeRule::Zip317;

    // The proposed transaction spends one note in each pool and pays a single shielded
    // output; under ZIP 317, each of the two shielded bundles is padded to two logical
    // actions.
    let expected_fee = (marginal_fee_at_target(&st) * 4u64).unwrap();
    let expected_payment = (total - expected_fee).unwrap();

    let addy = to.to_zcash_address(st.network());
    let proposal = st
        .propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let steps: Vec<_> = proposal.steps().iter().cloned().collect();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].balance().fee_required(), expected_fee);
    assert_eq!(steps[0].balance().proposed_change(), []);
    assert_eq!(
        steps[0].payment_pools(),
        &BTreeMap::from([(0, PoolType::Shielded(P1::SHIELDED_PROTOCOL))])
    );
    assert_matches!(
        steps[0].transaction_request().payments().get(&0),
        Some(payment) if payment.amount() == Some(expected_payment)
    );

    // The proposal spends both notes, one from each pool.
    let input_notes = steps[0]
        .shielded_inputs()
        .expect("the proposal has shielded inputs")
        .notes();
    assert_eq!(input_notes.len(), 2);
    let input_pools = input_notes
        .iter()
        .map(|n| n.note().pool())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        input_pools,
        BTreeSet::from([P0::SHIELDED_PROTOCOL, P1::SHIELDED_PROTOCOL])
    );

    let txids = st.create_proposed_expecting(&proposal, 1);

    // Mine the transaction and verify that the entire balance has been spent.
    let (h, _) = st.generate_next_block_including(txids[0]);
    st.scan_cached_blocks(h, 1);
    assert_eq!(st.get_total_balance(account.id()), Zatoshis::ZERO);
}

/// The value of the `P0` note of the across-pools dust shortfall scenario, which covers the
/// payment alone.
#[cfg(feature = "orchard")]
const DUST_SHORTFALL_P0_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(60_000);
/// The payment of the across-pools dust shortfall scenario. The `P0` note alone would leave
/// change of 3000 zatoshis, below the dust threshold of one marginal fee, so the `P1` note is
/// drawn on as well: two bundles, each padded to two logical actions.
#[cfg(feature = "orchard")]
const DUST_SHORTFALL_PAYMENT: Zatoshis = Zatoshis::const_from_u64(47_000);
/// A `P1` note that covers its bundle's share of the two-bundle fee, so that both notes
/// together fund the payment.
#[cfg(feature = "orchard")]
const DUST_SHORTFALL_P1_NOTE_COVERING_FEE: Zatoshis = Zatoshis::const_from_u64(20_000);
/// A `P1` note that falls short of its bundle's share of the two-bundle fee, so that both
/// notes together fall 1000 zatoshis short of the payment plus that fee.
#[cfg(feature = "orchard")]
const DUST_SHORTFALL_P1_NOTE_BELOW_FEE: Zatoshis = Zatoshis::const_from_u64(6_000);

/// Returns the ZIP 317 marginal fee in effect at the [`proposal_target_height`] of `st`.
fn marginal_fee_at_target<C: TestCache, D: WalletTest + WalletWrite, P: Parameters>(
    st: &TestState<C, D, P>,
) -> Zatoshis {
    marginal_fee(st.network(), proposal_target_height(st))
}

/// Returns the ZIP 317 minimum conventional fee in effect at the [`proposal_target_height`] of
/// `st`.
fn minimum_fee_at_target<C: TestCache, D: WalletTest + WalletWrite, P: Parameters>(
    st: &TestState<C, D, P>,
) -> Zatoshis {
    minimum_fee(st.network(), proposal_target_height(st))
}

/// Returns the target height the wallet of `st` assigns to a transaction proposed now.
fn proposal_target_height<C: TestCache, D: WalletTest + WalletWrite, P: Parameters>(
    st: &TestState<C, D, P>,
) -> BlockHeight {
    st.wallet()
        .get_target_and_anchor_heights(NonZeroU32::MIN)
        .expect("the wallet can be read")
        .expect("the wallet knows its chain tip")
        .0
        .into()
}

/// The ZIP 317 fee of a transaction spending from two shielded pools, each bundle padded to
/// two logical actions.
#[cfg(feature = "orchard")]
fn two_bundle_fee<C: TestCache, D: WalletTest + WalletWrite, P: Parameters>(
    st: &TestState<C, D, P>,
) -> Zatoshis {
    const BUNDLES: u64 = 2;
    const PADDED_ACTIONS_PER_BUNDLE: u64 = 2;
    (marginal_fee_at_target(st) * (BUNDLES * PADDED_ACTIONS_PER_BUNDLE)).unwrap()
}

/// The across-pools dust shortfall scenario: an account holding a `P0` note and a smaller `P1`
/// note, and a transfer to a `P0` recipient of an amount the `P0` note covers alone, but whose
/// change from that note alone would fall below the dust threshold.
#[cfg(feature = "orchard")]
struct DustShortfallScenario<P0: ShieldedPoolTester, Cache, Dsf: DataStoreFactory> {
    st: TestDsl<dsl::TestScenario<P0, Cache, Dsf>>,
    recipient: Address,
    amount: Zatoshis,
    /// The value of both notes.
    total: Zatoshis,
}

/// Builds the across-pools dust shortfall scenario with a `P1` note of `p1_note_value`, both
/// notes scanned into the wallet.
#[cfg(feature = "orchard")]
fn dust_shortfall_across_pools<P0, P1, Cache, Dsf>(
    ds_factory: Dsf,
    cache: Cache,
    p1_note_value: Zatoshis,
) -> DustShortfallScenario<P0, Cache, Dsf>
where
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
    Cache: TestCache,
    Dsf: DataStoreFactory,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<P0>();
    let account = st.test_account().cloned().unwrap();

    let p0_fvk = P0::test_account_fvk(&st);
    let p1_fvk = P1::test_account_fvk(&st);
    st.generate_next_block(
        &p0_fvk,
        AddressType::DefaultExternal,
        DUST_SHORTFALL_P0_NOTE_VALUE,
    );
    st.generate_next_block(&p1_fvk, AddressType::DefaultExternal, p1_note_value);
    st.scan_cached_blocks(account.birthday().height(), 2);

    DustShortfallScenario {
        st,
        recipient: P0::sk_default_address(&P0::sk(&[0xf5; 32])),
        amount: DUST_SHORTFALL_PAYMENT,
        total: (DUST_SHORTFALL_P0_NOTE_VALUE + p1_note_value).unwrap(),
    }
}

/// Tests that a transfer whose change from the preferred pool's note would be dust draws on
/// a note in another pool instead of failing.
///
/// The test:
/// - Builds the across-pools dust shortfall scenario with a `P1` note that covers the
///   two-bundle fee.
/// - Verifies that the proposal spends both notes, at the two-bundle fee, and that the
///   change is the remainder of both.
/// - Builds and mines the transaction, and verifies that the change is all that remains.
#[cfg(feature = "orchard")]
pub fn transfer_grows_across_pools_at_a_dust_shortfall<
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let DustShortfallScenario {
        mut st,
        recipient,
        amount,
        total,
    } = dust_shortfall_across_pools::<P0, P1, _, _>(
        ds_factory,
        cache,
        DUST_SHORTFALL_P1_NOTE_COVERING_FEE,
    );

    let expected_fee = two_bundle_fee(&st);
    let expected_change = (total - amount - expected_fee).unwrap();

    let proposal = st.propose_transfer_to(&recipient, amount);

    assert_eq!(proposal.steps().len(), 1);
    let step = &proposal.steps().head;
    assert_eq!(step.balance().fee_required(), expected_fee);
    assert_matches!(
        step.transaction_request().payments().get(&0),
        Some(payment) if payment.amount() == Some(amount)
    );
    let input_pools = step
        .shielded_inputs()
        .expect("the proposal has shielded inputs")
        .notes()
        .iter()
        .map(|n| n.note().pool())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        input_pools,
        BTreeSet::from([P0::SHIELDED_PROTOCOL, P1::SHIELDED_PROTOCOL])
    );
    let change = step.balance().proposed_change();
    assert_eq!(change.len(), 1);
    assert_eq!(change[0].value(), expected_change);

    let txids = st.create_proposed_expecting(&proposal, 1);
    let (h, _) = st.generate_next_block_including(txids[0]);
    st.scan_cached_blocks(h, 1);
    assert_eq!(st.get_total_balance(st.get_account().id()), expected_change);
}

/// Tests that a transfer which draws on a second pool at a dust shortfall reports
/// `InsufficientFunds` over both pools when the second note cannot cover the two-bundle fee.
///
/// The test:
/// - Builds the across-pools dust shortfall scenario with a `P1` note too small for the
///   two-bundle fee.
/// - Verifies that the proposal fails with `InsufficientFunds`, requiring the amount plus
///   the two-bundle fee and reporting the value of both notes as available.
#[cfg(feature = "orchard")]
pub fn transfer_fails_across_pools_at_a_dust_shortfall<
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let DustShortfallScenario {
        mut st,
        recipient,
        amount,
        total,
    } = dust_shortfall_across_pools::<P0, P1, _, _>(
        ds_factory,
        cache,
        DUST_SHORTFALL_P1_NOTE_BELOW_FEE,
    );

    let required = (amount + two_bundle_fee(&st)).unwrap();

    st.expect_insufficient_funds(&recipient, amount, total, required);
}

/// Tests that proposing a send-max transfer to a TEX recipient fails with a meaningful
/// error when the `transparent-inputs` feature is not enabled.
#[cfg(not(feature = "transparent-inputs"))]
pub fn send_max_to_tex_fails_without_transparent_inputs<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in a single note
    st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60000));

    let account = st.test_account().cloned().unwrap();
    let tex_addr = Address::Tex([0x4; 20]);
    let fee_rule = StandardFeeRule::Zip317;

    let addy = tex_addr.to_zcash_address(st.network());
    assert_matches!(
        st.propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        ),
        Err(data_api::error::Error::NoteSelection(
            GreedyInputSelectorError::UnsupportedTexAddress
        ))
    );
}

/// Tests that a send-max proposal to a unified address having both Sapling and Orchard
/// receivers is delivered via the Sapling receiver when the `orchard` feature is not
/// enabled, rather than failing.
#[cfg(not(feature = "orchard"))]
pub fn send_max_delivers_via_sapling_when_orchard_is_unavailable<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in a single note
    let value = Zatoshis::const_from_u64(60000);
    st.add_a_single_note_checking_balance(value);

    let account = st.test_account().cloned().unwrap();

    // Construct a unified address carrying both a Sapling receiver and an Orchard
    // receiver. Without the `orchard` feature, the Orchard receiver's contents are
    // not parsed, so arbitrary receiver bytes suffice.
    let sapling_receiver = match T::sk_default_address(&T::sk(&[0xf5; 32])) {
        Address::Sapling(addr) => addr.to_bytes(),
        _ => panic!("expected a Sapling address"),
    };
    let ua = unified::Address::try_from_items(
        Revision::R0,
        vec![
            Uitem::Data(Receiver::Sapling(sapling_receiver)),
            Uitem::Data(Receiver::Orchard([0xab; 43])),
        ],
    )
    .unwrap();
    let addy = ZcashAddress::try_from_encoded(&ua.encode(&st.network().network_type())).unwrap();

    let fee_rule = StandardFeeRule::Zip317;

    // The proposed transaction carries one Sapling spend and one requested Sapling
    // output (padded to two logical actions under ZIP 317).
    let expected_fee = minimum_fee_at_target(&st);
    let expected_payment = (value - expected_fee).unwrap();

    let proposal = st
        .propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let steps: Vec<_> = proposal.steps().iter().cloned().collect();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].balance().fee_required(), expected_fee);
    assert_eq!(
        steps[0].payment_pools(),
        &std::collections::BTreeMap::from([(0, PoolType::SAPLING)])
    );
    assert_matches!(
        steps[0].transaction_request().payments().get(&0),
        Some(payment) if payment.amount() == Some(expected_payment)
    );

    st.create_proposed_expecting(&proposal, 1);
}

/// Tests that a send-max proposal to a unified address whose only receiver cannot be
/// paid by this build (an Orchard-only address, without the `orchard` feature) fails
/// with `GreedyInputSelectorError::UnsupportedAddress`.
#[cfg(not(feature = "orchard"))]
pub fn send_max_to_orchard_only_ua_fails_without_orchard<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in a single note
    st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60000));

    let account = st.test_account().cloned().unwrap();

    // Without the `orchard` feature, the Orchard receiver's contents are not parsed,
    // so arbitrary receiver bytes suffice.
    let ua = unified::Address::try_from_items(
        Revision::R0,
        vec![Uitem::Data(Receiver::Orchard([0xab; 43]))],
    )
    .unwrap();
    let addy = ZcashAddress::try_from_encoded(&ua.encode(&st.network().network_type())).unwrap();

    let fee_rule = StandardFeeRule::Zip317;

    assert_matches!(
        st.propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        ),
        Err(data_api::error::Error::NoteSelection(
            GreedyInputSelectorError::UnsupportedAddress(_)
        ))
    );
}

/// Tests that a send-max proposal fails with `InsufficientFunds` when the entire wallet
/// balance would be consumed by fees, rather than proposing a transaction that delivers
/// nothing to the recipient.
pub fn send_max_fails_when_balance_is_consumed_by_fees<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds equal to the exact fee of a send-max transaction spending a single note
    // to a same-pool recipient (two logical actions under ZIP 317).
    let account = st.test_account().cloned().unwrap();
    let value = minimum_fee(st.network(), account.birthday().height() + 1);
    st.add_a_single_note_checking_balance(value);

    let to: Address = T::sk_default_address(&T::sk(&[0xf5; 32]));
    let fee_rule = StandardFeeRule::Zip317;

    let addy = to.to_zcash_address(st.network());
    assert_matches!(
        st.propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        ),
        Err(data_api::error::Error::InsufficientFunds { available, required })
            if available == value && required > value
    );
}

/// Returns a number of spends from `pool` whose serialized size alone exceeds the maximum
/// serialized size of a block.
///
/// The count divides the block size by a lower bound on the size of one spend: a Sapling spend
/// description, or an Orchard-family action with its share of the bundle proof.
fn spend_count_exceeding_block_size(pool: ShieldedPool) -> usize {
    use zcash_primitives::transaction::components::sapling::SPEND_DESCRIPTION_SIZE;
    use zcash_protocol::constants::MAX_BLOCK_BYTES;

    let spend_size = match pool {
        ShieldedPool::Sapling => SPEND_DESCRIPTION_SIZE,
        #[cfg(feature = "orchard")]
        ShieldedPool::Orchard | ShieldedPool::Ironwood => {
            zcash_primitives::transaction::components::orchard::ACTION_SIZE
                + orchard::Proof::expected_proof_size(2)
                - orchard::Proof::expected_proof_size(1)
        }
        #[cfg(not(feature = "orchard"))]
        ShieldedPool::Orchard | ShieldedPool::Ironwood => {
            panic!("{pool:?} spends require the `orchard` feature")
        }
    };
    MAX_BLOCK_BYTES / spend_size + 1
}

/// Tests that a send-max proposal whose transaction would exceed the block size limit returns
/// [`ProposalError::TransactionTooLarge`] in both [`MaxSpendMode`]s, and locks none of the notes
/// it selected.
///
/// [`ProposalError::TransactionTooLarge`]: crate::proposal::ProposalError::TransactionTooLarge
pub fn send_max_exceeding_the_block_size_limit_is_an_error<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();
    let account = st.test_account().cloned().unwrap();

    // Each note is worth twice its marginal fee, so the payment after fees is positive.
    let note_count = spend_count_exceeding_block_size(T::SHIELDED_PROTOCOL);
    let note_value = Zatoshis::const_from_u64(10_000);
    st.add_notes_checking_balance([vec![note_value; note_count]]);

    let to = T::sk_default_address(&T::sk(&[0xf5; 32])).to_zcash_address(st.network());
    let network = *st.network();
    let lock = crate::data_api::locking::LockRequest::new(
        crate::data_api::locking::LockOwner::new([0x13; 32]),
        10,
    );
    // Every note is spendable, so both modes select all of them.
    for mode in [MaxSpendMode::MaxSpendable, MaxSpendMode::Everything] {
        let result = crate::data_api::wallet::propose_send_max_transfer::<_, _, _, Infallible>(
            st.wallet_mut(),
            &network,
            account.id(),
            &[T::SHIELDED_PROTOCOL],
            &StandardFeeRule::Zip317,
            to.clone(),
            None,
            mode,
            ConfirmationsPolicy::MIN,
            &crate::data_api::wallet::input_selection::LockedInputPolicy::Exclude,
            MaxTransactionSize::BLOCK,
            Some(lock),
        );
        match result {
            Err(Error::Proposal(crate::proposal::ProposalError::TransactionTooLarge {
                estimated_size,
                limit,
                sapling_input_count,
                #[cfg(feature = "orchard")]
                orchard_input_count,
                #[cfg(feature = "orchard")]
                ironwood_input_count,
            })) => {
                #[cfg(feature = "orchard")]
                let input_count = sapling_input_count + orchard_input_count + ironwood_input_count;
                #[cfg(not(feature = "orchard"))]
                let input_count = sapling_input_count;
                assert!(estimated_size > limit);
                assert_eq!(limit, MaxTransactionSize::BLOCK.bytes());
                assert_eq!(input_count, note_count);
            }
            other => panic!("{mode:?}: expected `TransactionTooLarge`, got {other:?}"),
        }
        assert!(
            crate::data_api::OutputLockStore::get_locked_outputs(st.wallet(), account.id())
                .unwrap()
                .is_empty()
        );
    }
}

/// Tests that attempting to send all the spendable funds within the given shielded pool in a
/// single transaction fail if there are funds that are not yet confirmed.
///
/// The test:
/// - Adds funds to the wallet in a single note.
/// - Checks that the wallet balances are correct.
/// - Mine empty blocks
/// - Add more funds
/// - Attempts to construct a request to spend the whole balance to an external address in the
///   same pool.
/// - catches failure
/// - verifies the failure is the one expected
pub fn spend_everything_proposal_fails_when_unconfirmed_funds_present<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();
    st.add_notes_checking_balance([
        Some(Zatoshis::const_from_u64(60000)),
        None,
        None,
        Some(Zatoshis::const_from_u64(123456)),
    ]);

    // Spendable balance doesn't match total balance
    let account = st.test_account().cloned().unwrap();
    let total_balance = st.get_total_balance(account.id());
    let spendable_balance = st.get_spendable_balance(
        account.id(),
        ConfirmationsPolicy::new_symmetrical_unchecked(
            2,
            #[cfg(feature = "transparent-inputs")]
            true,
        ),
    );
    assert_ne!(total_balance, spendable_balance);

    let to_extsk = T::sk(&[0xf5; 32]);
    let to: Address = T::sk_default_address(&to_extsk);

    let fee_rule = StandardFeeRule::Zip317;

    let send_max_memo = "Test Send Max memo".parse::<Memo>().unwrap();

    let addy = to.to_zcash_address(st.network());
    assert_matches!(
        st.propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            Some(MemoBytes::from(send_max_memo.clone())),
            MaxSpendMode::Everything,
            ConfirmationsPolicy::new_symmetrical_unchecked(
                2,
                #[cfg(feature = "transparent-inputs")]
                true
            )
        ),
        Err(data_api::error::Error::DataSource(_))
    );
}

/// Tests that attempting to send `MaxSpendable` funds within the given shielded pool in a
/// single transaction succeeds if there are funds that are not yet confirmed.
///
/// The test:
/// - Adds funds to the wallet in a single note.
/// - Checks that the wallet balances are correct.
/// - Mine empty blocks
/// - Add more funds
/// - Attempts to construct a request to spend the whole balance to an external address in the
///   same pool.
/// - succeeds at doing so
pub fn send_max_spendable_proposal_succeeds_when_unconfirmed_funds_present<
    T: ShieldedPoolTester,
>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();
    let h = st
        .add_notes_checking_balance([
            Some(Zatoshis::const_from_u64(60000)),
            None,
            None,
            Some(Zatoshis::const_from_u64(123456)),
        ])
        .block_height()
        .unwrap();

    // Spendable balance doesn't match total balance
    let account = st.test_account().cloned().unwrap();
    let total_balance = st.get_total_balance(account.id());
    let spendable_balance = st.get_spendable_balance(
        account.id(),
        ConfirmationsPolicy::new_symmetrical_unchecked(
            2,
            #[cfg(feature = "transparent-inputs")]
            true,
        ),
    );
    assert_ne!(total_balance, spendable_balance);

    let to_extsk = T::sk(&[0xf5; 32]);
    let to: Address = T::sk_default_address(&to_extsk);

    let fee_rule = StandardFeeRule::Zip317;

    let send_max_memo = "Test Send Max memo".parse::<Memo>().unwrap();

    let addy = to.to_zcash_address(st.network());
    let proposal = st
        .propose_send_max_transfer(
            account.id(),
            &fee_rule,
            addy,
            Some(MemoBytes::from(send_max_memo.clone())),
            MaxSpendMode::MaxSpendable,
            ConfirmationsPolicy::new_symmetrical_unchecked(
                2,
                #[cfg(feature = "transparent-inputs")]
                true,
            ),
        )
        .unwrap();

    let sent_tx_id = st.create_proposed_expecting(&proposal, 1)[0];

    // Verify that the sent transaction was stored and that we can decrypt the memos
    let tx = st
        .wallet()
        .get_transaction(sent_tx_id)
        .unwrap()
        .expect("Created transaction was stored.");
    let ufvks = [(account.id(), account.usk().to_unified_full_viewing_key())]
        .into_iter()
        .collect();
    let d_tx = decrypt_transaction(st.network(), None, Some(h), &tx, &ufvks);
    assert_eq!(T::decrypted_pool_outputs_count(&d_tx), 1);

    let mut found_send_max_memo = false;
    let mut found_tx_empty_memo = false;
    T::with_decrypted_pool_memos(&d_tx, |memo| {
        if Memo::try_from(memo).unwrap() == send_max_memo {
            found_send_max_memo = true
        }
        if Memo::try_from(memo).unwrap() == Memo::Empty {
            found_tx_empty_memo = true
        }
    });
    assert!(found_send_max_memo);
    assert!(!found_tx_empty_memo); // there's no empty memo in this case

    // Verify that the stored sent notes match what we're expecting
    let sent_note_ids = st
        .wallet()
        .get_sent_note_ids(&sent_tx_id, T::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(sent_note_ids.len(), 1);

    // The sent memo should the specified memo for the sent output
    let mut found_sent_empty_memo = false;
    let mut found_sent_max_memo = false;
    for sent_note_id in sent_note_ids {
        match st
            .wallet()
            .get_memo(sent_note_id)
            .expect("Memo retrieval should succeed")
            .as_ref()
        {
            Some(m) if m == &Memo::Empty => {
                found_sent_empty_memo = true;
            }
            Some(m) if m == &send_max_memo => {
                found_sent_max_memo = true;
            }
            Some(other) => panic!("Unexpected memo value: {other:?}"),
            None => panic!("Memo should not be stored as NULL"),
        }
    }

    assert!(found_sent_max_memo);
    assert!(!found_sent_empty_memo);

    // Check that querying for a nonexistent sent note returns None
    assert_matches!(
        st.wallet()
            .get_memo(NoteId::new(sent_tx_id, T::SHIELDED_PROTOCOL, 12345)),
        Ok(None)
    );

    let tx_history = st.wallet().get_tx_history().unwrap();
    assert_eq!(tx_history.len(), 2);
    {
        let tx_0 = &tx_history[0];
        assert_eq!(tx_0.total_spent(), Zatoshis::const_from_u64(0));
        assert_eq!(tx_0.total_received(), Zatoshis::const_from_u64(60000));
    }

    {
        let tx_1 = &tx_history[1];
        assert_eq!(tx_1.total_spent(), Zatoshis::const_from_u64(60000));
        assert_eq!(tx_1.total_received(), Zatoshis::const_from_u64(0));
    }

    let network = *st.network();
    assert_matches!(
        decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None),
        Ok(_)
    );
}

/// The ephemeral gap limit of the multi-step transfer tests: small, so that a test fills the
/// ephemeral window with a few transactions.
#[cfg(feature = "transparent-inputs")]
const MULTI_STEP_EPHEMERAL_GAP_LIMIT: NonZeroU32 = NonZeroU32::new(3).unwrap();

/// Returns the gap limits of the multi-step transfer tests: the default external and internal
/// limits, and [`MULTI_STEP_EPHEMERAL_GAP_LIMIT`].
#[cfg(feature = "transparent-inputs")]
fn multi_step_gap_limits() -> GapLimits {
    let defaults = GapLimits::default();
    GapLimits::new(
        defaults.external(),
        defaults.internal(),
        MULTI_STEP_EPHEMERAL_GAP_LIMIT,
        defaults.pq_external(),
    )
}

/// This test attempts to send the max spendable funds to a TEX address recipient
/// checks that the transactions were stored and that the amounts involved are correct
#[cfg(feature = "transparent-inputs")]
pub fn spend_everything_multi_step_single_note_proposed_transfer<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache)
        .map(|builder| builder.with_gap_limits(multi_step_gap_limits()))
        .build::<T>();

    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();

    let value = Zatoshis::const_from_u64(100000);

    // Add funds to the wallet.
    st.add_a_single_note_checking_balance(value);
    let initial_balance = value;
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        initial_balance
    );

    let expected_step0_fee = (marginal_fee_at_target(&st) * 3u64).unwrap();
    let expected_step1_fee = minimum_fee_at_target(&st);
    let expected_ephemeral_spend = (value - expected_step0_fee - expected_step1_fee).unwrap();
    let expected_ephemeral_balance = (value - expected_step0_fee).unwrap();
    let expected_step0_change = (value - expected_step0_fee).unwrap();

    let total_sent = (expected_step0_fee + expected_step1_fee + expected_ephemeral_spend).unwrap();

    // check that the napkin math is Ok. Total value send should be the whole
    // value of the wallet
    assert_eq!(total_sent, value);

    // Generate a ZIP 320 proposal, sending to an external TEX address.
    let tex_addr = Address::Tex([0x4; 20]);

    // TODO: Do we want to allow shielded change memos in ephemeral transfers?
    //let change_memo = Memo::from_str("change").expect("valid memo").encode();
    let fee_rule = StandardFeeRule::Zip317;

    // We use `st.propose_standard_transfer` here in order to also test round-trip
    // serialization of the proposal.
    let addy = tex_addr.to_zcash_address(st.network());
    let proposal = st
        .propose_send_max_transfer(
            account_id,
            &fee_rule,
            addy,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let steps: Vec<_> = proposal.steps().iter().cloned().collect();
    assert_eq!(steps.len(), 2);

    assert_eq!(steps[0].balance().fee_required(), expected_step0_fee);
    assert_eq!(steps[1].balance().fee_required(), expected_step1_fee);
    assert_eq!(
        steps[0].balance().proposed_change(),
        [
            // TODO: Do we want to allow shielded change memos in ephemeral transfers?
            //ChangeValue::shielded(
            //    T::SHIELDED_PROTOCOL,
            //    expected_step0_change,
            //    Some(change_memo)
            //),
            ChangeValue::ephemeral_transparent(
                (total_sent - expected_step0_fee).expect("value is non-zero")
            ),
        ]
    );
    assert_eq!(steps[1].balance().proposed_change(), []);

    let txids = st.create_proposed_expecting(&proposal, 2);

    // Mine the created transactions.
    for txid in txids.iter() {
        let (h, _) = st.generate_next_block_including(*txid);
        st.scan_cached_blocks(h, 1);
    }

    // Check that there are sent outputs with the correct values.
    let confirmed_sent: Vec<Vec<_>> = txids
        .iter()
        .map(|sent_txid| st.wallet().get_sent_outputs(sent_txid).unwrap())
        .collect();

    // Verify that a status request has been generated for the second transaction of
    // the ZIP 320 pair.
    let tx_data_requests = st.wallet().transaction_data_requests().unwrap();
    assert!(tx_data_requests.contains(&TransactionDataRequest::GetStatus(*txids.last())));

    assert!(expected_step0_change > expected_ephemeral_spend);
    assert_eq!(confirmed_sent.len(), 2);
    assert_eq!(confirmed_sent[0].len(), 1);
    assert_eq!(confirmed_sent[0][0].value, expected_step0_change);
    let OutputOfSentTx {
        value: ephemeral_v, ..
    } = confirmed_sent[0][0].clone();
    assert_eq!(ephemeral_v, expected_ephemeral_balance);

    assert_eq!(confirmed_sent[1].len(), 1);
    assert_matches!(
            &confirmed_sent[1][0],
            OutputOfSentTx { value: sent_v, external_recipient: sent_to_addr, ephemeral_address: None }
            if sent_v == &expected_ephemeral_spend && sent_to_addr == &Some(tex_addr));

    // Check that the transaction history matches what we expect.
    let tx_history = st.wallet().get_tx_history().unwrap();

    let tx_0 = tx_history
        .iter()
        .find(|tx| tx.txid() == *txids.first())
        .unwrap();
    let tx_1 = tx_history
        .iter()
        .find(|tx| tx.txid() == *txids.last())
        .unwrap();

    assert_eq!(tx_0.account_id(), &account_id);
    assert!(!tx_0.expired_unmined());
    assert_eq!(tx_0.has_change(), expected_step0_change.is_zero());
    assert!(!tx_0.is_shielding());
    assert_eq!(
        tx_0.account_value_delta(),
        -ZatBalance::from(expected_step0_fee),
    );

    assert_eq!(tx_1.account_id(), &account_id);
    assert!(!tx_1.expired_unmined());
    assert!(!tx_1.has_change());
    assert!(!tx_0.is_shielding());
    assert_eq!(
        tx_1.account_value_delta(),
        -ZatBalance::from(expected_ephemeral_balance),
    );

    let ending_balance = st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN);
    assert_eq!(initial_balance - total_sent, ending_balance.into());
}

/// This test attempts to send the max spendable funds to a TEX address recipient
/// checks that the transactions were stored and that the amounts involved are correct
#[cfg(feature = "transparent-inputs")]
pub fn spend_everything_multi_step_many_notes_proposed_transfer<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache)
        .map(|builder| builder.with_gap_limits(multi_step_gap_limits()))
        .build::<T>();

    let number_of_notes = 3u64;
    let note_value = Zatoshis::const_from_u64(100000);
    let value = (note_value * number_of_notes).unwrap();

    // Add funds to the wallet.
    for _ in 0..number_of_notes {
        st.add_a_single_note_checking_balance(note_value);
    }

    let initial_balance = value;
    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        initial_balance
    );

    let expected_step0_fee = (marginal_fee_at_target(&st) * 4u64).unwrap();
    let expected_step1_fee = minimum_fee_at_target(&st);
    let expected_ephemeral_spend = (value - expected_step0_fee - expected_step1_fee).unwrap();
    let expected_ephemeral_balance = (value - expected_step0_fee).unwrap();
    let expected_step0_change = (value - expected_step0_fee).unwrap();

    let total_sent = (expected_step0_fee + expected_step1_fee + expected_ephemeral_spend).unwrap();

    // check that the napkin math is Ok. Total value send should be the whole
    // value of the wallet
    assert_eq!(total_sent, value);

    // Generate a ZIP 320 proposal, sending to an external TEX address.
    let tex_addr = Address::Tex([0x4; 20]);
    let fee_rule = StandardFeeRule::Zip317;

    // We use `st.propose_standard_transfer` here in order to also test round-trip
    // serialization of the proposal.
    let addy = tex_addr.to_zcash_address(st.network());
    let proposal = st
        .propose_send_max_transfer(
            account_id,
            &fee_rule,
            addy,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let steps: Vec<_> = proposal.steps().iter().cloned().collect();
    assert_eq!(steps.len(), 2);

    assert_eq!(steps[0].balance().fee_required(), expected_step0_fee);
    assert_eq!(steps[1].balance().fee_required(), expected_step1_fee);
    assert_eq!(
        steps[0].balance().proposed_change(),
        [ChangeValue::ephemeral_transparent(
            (total_sent - expected_step0_fee).expect("value is non-zero")
        ),]
    );
    assert_eq!(steps[1].balance().proposed_change(), []);

    let txids = st.create_proposed_expecting(&proposal, 2);

    // Mine the created transactions.
    for txid in txids.iter() {
        let (h, _) = st.generate_next_block_including(*txid);
        st.scan_cached_blocks(h, 1);
    }

    // Check that there are sent outputs with the correct values.
    let confirmed_sent: Vec<Vec<_>> = txids
        .iter()
        .map(|sent_txid| st.wallet().get_sent_outputs(sent_txid).unwrap())
        .collect();

    // Verify that a status request has been generated for the second transaction of
    // the ZIP 320 pair.
    let tx_data_requests = st.wallet().transaction_data_requests().unwrap();
    assert!(tx_data_requests.contains(&TransactionDataRequest::GetStatus(*txids.last())));

    assert!(expected_step0_change > expected_ephemeral_spend);
    assert_eq!(confirmed_sent.len(), 2);
    assert_eq!(confirmed_sent[0].len(), 1);
    assert_eq!(confirmed_sent[0][0].value, expected_step0_change);
    let OutputOfSentTx {
        value: ephemeral_v, ..
    } = confirmed_sent[0][0].clone();
    assert_eq!(ephemeral_v, expected_ephemeral_balance);

    assert_eq!(confirmed_sent[1].len(), 1);
    assert_matches!(
            &confirmed_sent[1][0],
            OutputOfSentTx { value: sent_v, external_recipient: sent_to_addr, ephemeral_address: None }
            if sent_v == &expected_ephemeral_spend && sent_to_addr == &Some(tex_addr));

    // Check that the transaction history matches what we expect.
    let tx_history = st.wallet().get_tx_history().unwrap();

    let tx_0 = tx_history
        .iter()
        .find(|tx| tx.txid() == *txids.first())
        .unwrap();
    let tx_1 = tx_history
        .iter()
        .find(|tx| tx.txid() == *txids.last())
        .unwrap();

    assert_eq!(tx_0.account_id(), &account_id);
    assert!(!tx_0.expired_unmined());
    assert_eq!(tx_0.has_change(), expected_step0_change.is_zero());
    assert!(!tx_0.is_shielding());
    assert_eq!(
        tx_0.account_value_delta(),
        -ZatBalance::from(expected_step0_fee),
    );

    assert_eq!(tx_1.account_id(), &account_id);
    assert!(!tx_1.expired_unmined());
    assert!(!tx_1.has_change());
    assert!(!tx_0.is_shielding());
    assert_eq!(
        tx_1.account_value_delta(),
        -ZatBalance::from(expected_ephemeral_balance),
    );

    let ending_balance = st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN);
    assert_eq!(initial_balance - total_sent, ending_balance.into());
}

/// This test attempts to send the max spendable funds to a TEX address recipient.
/// The wallet contains many notes denominated with the marginal fee value.
/// Checks that the transactions were stored and that the amounts involved are correct
#[cfg(feature = "transparent-inputs")]
pub fn spend_everything_multi_step_with_marginal_notes_proposed_transfer<
    T: ShieldedPoolTester,
    Dsf,
>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache)
        .map(|builder| builder.with_gap_limits(multi_step_gap_limits()))
        .build::<T>();

    let number_of_notes = 10u64;
    let note_value = Zatoshis::const_from_u64(100000);
    let non_marginal_notes_value =
        (note_value * number_of_notes).expect("sum of notes should not fail.");

    for _ in 0..number_of_notes {
        st.add_a_single_note_checking_balance(note_value);
        let marginal_fee = marginal_fee_at_target(&st);
        st.add_a_single_note_checking_balance(marginal_fee);
    }

    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        non_marginal_notes_value
    );

    let expected_step0_fee = (marginal_fee_at_target(&st) * (number_of_notes + 1)).unwrap();
    let expected_step1_fee = minimum_fee_at_target(&st);
    let expected_ephemeral_spend =
        (non_marginal_notes_value - expected_step0_fee - expected_step1_fee).unwrap();
    let expected_ephemeral_balance = (non_marginal_notes_value - expected_step0_fee).unwrap();
    let expected_step0_change = (non_marginal_notes_value - expected_step0_fee).unwrap();

    let total_sent = (expected_step0_fee + expected_step1_fee + expected_ephemeral_spend).unwrap();

    // check that the napkin math is Ok. Total value send should be the whole
    // value of the wallet
    assert_eq!(total_sent, non_marginal_notes_value);

    // Generate a ZIP 320 proposal, sending to an external TEX address.
    let tex_addr = Address::Tex([0x4; 20]);

    let fee_rule = StandardFeeRule::Zip317;

    // We use `st.propose_standard_transfer` here in order to also test round-trip
    // serialization of the proposal.
    let addy = tex_addr.to_zcash_address(st.network());
    let proposal = st
        .propose_send_max_transfer(
            account_id,
            &fee_rule,
            addy,
            None,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let steps: Vec<_> = proposal.steps().iter().cloned().collect();
    assert_eq!(steps.len(), 2);

    assert_eq!(
        steps[0].shielded_inputs().unwrap().notes().len() as u64,
        number_of_notes
    );
    assert_eq!(steps[0].balance().fee_required(), expected_step0_fee);
    assert_eq!(steps[1].balance().fee_required(), expected_step1_fee);
    assert_eq!(
        steps[0].balance().proposed_change(),
        [ChangeValue::ephemeral_transparent(
            (total_sent - expected_step0_fee).expect("value is non-zero")
        ),]
    );
    assert_eq!(steps[1].balance().proposed_change(), []);

    let txids = st.create_proposed_expecting(&proposal, 2);

    // Mine the created transactions.
    for txid in txids.iter() {
        let (h, _) = st.generate_next_block_including(*txid);
        st.scan_cached_blocks(h, 1);
    }

    // Check that there are sent outputs with the correct values.
    let confirmed_sent: Vec<Vec<_>> = txids
        .iter()
        .map(|sent_txid| st.wallet().get_sent_outputs(sent_txid).unwrap())
        .collect();

    // Verify that a status request has been generated for the second transaction of
    // the ZIP 320 pair.
    let tx_data_requests = st.wallet().transaction_data_requests().unwrap();
    assert!(tx_data_requests.contains(&TransactionDataRequest::GetStatus(*txids.last())));

    assert!(expected_step0_change > expected_ephemeral_spend);
    assert_eq!(confirmed_sent.len(), 2);
    assert_eq!(confirmed_sent[0].len(), 1);
    assert_eq!(confirmed_sent[0][0].value, expected_step0_change);
    let OutputOfSentTx {
        value: ephemeral_v, ..
    } = confirmed_sent[0][0].clone();
    assert_eq!(ephemeral_v, expected_ephemeral_balance);

    assert_eq!(confirmed_sent[1].len(), 1);
    assert_matches!(
            &confirmed_sent[1][0],
            OutputOfSentTx { value: sent_v, external_recipient: sent_to_addr, ephemeral_address: None }
            if sent_v == &expected_ephemeral_spend && sent_to_addr == &Some(tex_addr));

    // Check that the transaction history matches what we expect.
    let tx_history = st.wallet().get_tx_history().unwrap();

    let tx_0 = tx_history
        .iter()
        .find(|tx| tx.txid() == *txids.first())
        .unwrap();
    let tx_1 = tx_history
        .iter()
        .find(|tx| tx.txid() == *txids.last())
        .unwrap();

    assert_eq!(tx_0.account_id(), &account_id);
    assert!(!tx_0.expired_unmined());
    assert_eq!(tx_0.has_change(), expected_step0_change.is_zero());
    assert!(!tx_0.is_shielding());
    assert_eq!(
        tx_0.account_value_delta(),
        -ZatBalance::from(expected_step0_fee),
    );

    assert_eq!(tx_1.account_id(), &account_id);
    assert!(!tx_1.expired_unmined());
    assert!(!tx_1.has_change());
    assert!(!tx_0.is_shielding());
    assert_eq!(
        tx_1.account_value_delta(),
        -ZatBalance::from(expected_ephemeral_balance),
    );

    let ending_balance = st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN);
    assert_eq!(ending_balance, Zatoshis::ZERO); // ending balance should be zero
}

/// Tests that the `InsufficientFunds` error of a transfer permitted to spend the account's
/// transparent outputs reports the value of those outputs as available, alongside the notes.
///
/// The test:
/// - Adds a shielded note and a transparent UTXO to the account.
/// - Proposes a transfer exceeding their combined value, permitting transparent spends.
/// - Verifies that `available` is the sum of the note and the UTXO, and that `required` is
///   the payment plus the fee for spending both.
#[cfg(feature = "transparent-inputs")]
pub fn insufficient_funds_counts_transparent_inputs<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    let note_value = Zatoshis::const_from_u64(50_000);
    let (h, _, _) = st.add_a_single_note_checking_balance(note_value);

    let account = st.test_account().cloned().unwrap();
    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    let utxo_value = Zatoshis::const_from_u64(30_000);
    let utxo = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        TxOut::new(utxo_value, taddr.script().into()),
        Some(h),
        Some(account.id()),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    let to: Address = T::sk_default_address(&T::sk(&[0xf5; 32]));
    let amount = Zatoshis::const_from_u64(100_000);
    let request = TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        amount,
    )])
    .unwrap();

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);

    // The transaction would spend the transparent input and the note, paying the recipient
    // and a change output in the note's pool: one transparent logical action plus two
    // shielded ones.
    let expected_required = (amount + (marginal_fee_at_target(&st) * 3u64).unwrap()).unwrap();
    let expected_available = (note_value + utxo_value).unwrap();

    assert_matches!(
        st.propose_transfer_with_policy(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
            &SpendPolicy::default().with_transparent(TransparentSpendPolicy::any_account_addr()),
        ),
        Err(Error::InsufficientFunds { available, required })
            if available == expected_available && required == expected_required
    );
}

pub fn send_with_multiple_change_outputs<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in a single note
    let value = Zatoshis::const_from_u64(650_0000);
    let (h, _, _) = st.add_a_single_note_checking_balance(value);

    let to_extsk = T::sk(&[0xf5; 32]);
    let to: Address = T::sk_default_address(&to_extsk);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        Zatoshis::const_from_u64(100_0000),
    )])
    .unwrap();

    let input_selector = GreedyInputSelector::new();
    let change_memo = "Test change memo".parse::<Memo>().unwrap();
    let change_strategy = fees::zip317::MultiOutputChangeStrategy::new(
        Zip317FeeRule::standard(),
        Some(change_memo.clone().into()),
        T::SHIELDED_PROTOCOL,
        DustOutputPolicy::default(),
        SplitPolicy::with_min_output_value(
            NonZeroUsize::new(2).unwrap(),
            Zatoshis::const_from_u64(100_0000),
        ),
    );

    let account = st.test_account().cloned().unwrap();
    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request.clone(),
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let step = &proposal.steps().head;
    assert_eq!(step.balance().proposed_change().len(), 2);

    let create_proposed_result = st.create_proposed_transactions::<Infallible, _, Infallible, _>(
        account.usk(),
        OvkPolicy::Sender,
        &proposal,
    );
    assert_matches!(&create_proposed_result, Ok(txids) if txids.len() == 1);

    let sent_tx_id = create_proposed_result.unwrap()[0];

    // Verify that the sent transaction was stored and that we can decrypt the memos
    let tx = st
        .wallet()
        .get_transaction(sent_tx_id)
        .unwrap()
        .expect("Created transaction was stored.");
    let ufvks = [(account.id(), account.usk().to_unified_full_viewing_key())]
        .into_iter()
        .collect();
    let d_tx = decrypt_transaction(st.network(), None, Some(h), &tx, &ufvks);
    assert_eq!(T::decrypted_pool_outputs_count(&d_tx), 3);

    let mut found_tx_change_memo = false;
    let mut found_tx_empty_memo = false;
    T::with_decrypted_pool_memos(&d_tx, |memo| {
        if Memo::try_from(memo).unwrap() == change_memo {
            found_tx_change_memo = true
        }
        if Memo::try_from(memo).unwrap() == Memo::Empty {
            found_tx_empty_memo = true
        }
    });
    assert!(found_tx_change_memo);
    assert!(found_tx_empty_memo);

    // Verify that the stored sent notes match what we're expecting
    let sent_note_ids = st
        .wallet()
        .get_sent_note_ids(&sent_tx_id, T::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(sent_note_ids.len(), 3);

    // The sent memo should be the empty memo for the sent output, and each
    // change output's memo should be as specified.
    let mut change_memo_count = 0;
    let mut found_sent_empty_memo = false;
    for sent_note_id in sent_note_ids {
        match st
            .wallet()
            .get_memo(sent_note_id)
            .expect("Note id is valid")
            .as_ref()
        {
            Some(m) if m == &change_memo => {
                change_memo_count += 1;
            }
            Some(m) if m == &Memo::Empty => {
                found_sent_empty_memo = true;
            }
            Some(other) => panic!("Unexpected memo value: {other:?}"),
            None => panic!("Memo should not be stored as NULL"),
        }
    }
    assert_eq!(change_memo_count, 2);
    assert!(found_sent_empty_memo);

    let tx_history = st.wallet().get_tx_history().unwrap();
    assert_eq!(tx_history.len(), 2);
    {
        let tx_0 = &tx_history[0];
        assert_eq!(tx_0.total_spent(), Zatoshis::const_from_u64(0));
        assert_eq!(tx_0.total_received(), Zatoshis::const_from_u64(650_0000));
    }

    {
        let tx_1 = &tx_history[1];
        assert_eq!(tx_1.total_spent(), Zatoshis::const_from_u64(650_0000));
        assert_eq!(tx_1.total_received(), Zatoshis::const_from_u64(548_5000));
        assert_eq!(tx_1.fee_paid(), Some(Zatoshis::const_from_u64(15000)));
    }

    let network = *st.network();
    assert_matches!(
        decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None),
        Ok(_)
    );

    let (h, _) = st.generate_next_block_including(sent_tx_id);
    st.scan_cached_blocks(h, 1);

    // Now, create another proposal with more outputs requested. We have two change notes;
    // we'll spend one of them, and then we'll generate 7 splits.
    let change_strategy = fees::zip317::MultiOutputChangeStrategy::new(
        Zip317FeeRule::standard(),
        Some(change_memo.into()),
        T::SHIELDED_PROTOCOL,
        DustOutputPolicy::default(),
        SplitPolicy::with_min_output_value(
            NonZeroUsize::new(8).unwrap(),
            Zatoshis::const_from_u64(10_0000),
        ),
    );

    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let step = &proposal.steps().head;
    assert_eq!(step.balance().proposed_change().len(), 7);
}

#[cfg(feature = "transparent-inputs")]
pub fn send_multi_step_proposed_transfer<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
    is_reached_gap_limit: impl Fn(&<Dsf::DataStore as WalletRead>::Error, Dsf::AccountId, u32) -> bool,
) where
    Dsf: DataStoreFactory,
{
    let gap_limits = multi_step_gap_limits();
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache)
        .map(|builder| builder.with_gap_limits(gap_limits))
        .build::<T>();

    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();
    let dfvk = T::test_account_fvk(&st);
    let tex_addr = Address::Tex([0x4; 20]);

    let add_funds = |st: &mut TestState<_, Dsf::DataStore, _>, value| {
        let (h, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        st.scan_cached_blocks(h, 1);

        assert_eq!(
            st.wallet()
                .block_max_scanned()
                .unwrap()
                .unwrap()
                .block_height(),
            h
        );
        h
    };

    let value = Zatoshis::const_from_u64(100000);
    let transfer_amount = Zatoshis::const_from_u64(50000);

    let run_test = |st: &mut TestState<_, Dsf::DataStore, _>, expected_index, prior_balance| {
        // Add funds to the wallet.
        add_funds(st, value);
        let initial_balance: Option<Zatoshis> = prior_balance + value;
        assert_eq!(
            st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
            initial_balance.unwrap()
        );

        let expected_step0_fee = (marginal_fee_at_target(st) * 3u64).unwrap();
        let expected_step1_fee = minimum_fee_at_target(st);
        let expected_ephemeral = (transfer_amount + expected_step1_fee).unwrap();
        let expected_step0_change =
            (initial_balance - expected_ephemeral - expected_step0_fee).expect("sufficient funds");
        assert!(expected_step0_change.is_positive());

        let total_sent = (expected_step0_fee + expected_step1_fee + transfer_amount).unwrap();

        // Generate a ZIP 320 proposal, sending to another wallet's default transparent address
        // expressed as a TEX address.
        let change_memo = Some(Memo::from_str("change").expect("valid memo").encode());

        // We use `st.propose_standard_transfer` here in order to also test round-trip
        // serialization of the proposal.
        let proposal = st
            .propose_standard_transfer::<Infallible>(
                account_id,
                StandardFeeRule::Zip317,
                ConfirmationsPolicy::MIN,
                &tex_addr,
                transfer_amount,
                None,
                change_memo.clone(),
                T::SHIELDED_PROTOCOL,
            )
            .unwrap();

        let steps: Vec<_> = proposal.steps().iter().cloned().collect();
        assert_eq!(steps.len(), 2);

        assert_eq!(steps[0].balance().fee_required(), expected_step0_fee);
        assert_eq!(steps[1].balance().fee_required(), expected_step1_fee);
        assert_eq!(
            steps[0].balance().proposed_change(),
            [
                ChangeValue::shielded(T::SHIELDED_PROTOCOL, expected_step0_change, change_memo),
                ChangeValue::ephemeral_transparent(expected_ephemeral),
            ]
        );
        assert_eq!(steps[1].balance().proposed_change(), []);

        // There should be no ephemeral addresses exposed at the current chain height
        let exposed_at_tip = st
            .wallet()
            .get_ephemeral_transparent_receivers(account.account().id(), 1, false)
            .unwrap();
        assert_eq!(exposed_at_tip.len(), 0);

        let create_proposed_result = st
            .create_proposed_transactions::<Infallible, _, Infallible, _>(
                account.usk(),
                OvkPolicy::Sender,
                &proposal,
            );
        assert_matches!(&create_proposed_result, Ok(txids) if txids.len() == 2);
        let txids = create_proposed_result.unwrap();

        // After creation, there should be a new ephemeral address exposed.
        let exposed_at_tip = st
            .wallet()
            .get_ephemeral_transparent_receivers(account.account().id(), 1, false)
            .unwrap();
        assert_eq!(exposed_at_tip.len(), 1);
        let cur_height = st.wallet().chain_height().unwrap().unwrap();
        assert_matches!(
            exposed_at_tip.values().next().map(|m0| m0.exposure()),
            Some(Exposure::Exposed { at_height, .. }) if at_height == cur_height
        );

        // There should be no unused transparent receivers in this range
        let exposed_at_tip = st
            .wallet()
            .get_ephemeral_transparent_receivers(account.account().id(), 1, true)
            .unwrap();
        assert!(exposed_at_tip.is_empty());

        // Mine the created transactions.
        for txid in txids.iter() {
            let (h, _) = st.generate_next_block_including(*txid);
            st.scan_cached_blocks(h, 1);
        }

        // Check that there are sent outputs with the correct values.
        let confirmed_sent: Vec<Vec<_>> = txids
            .iter()
            .map(|sent_txid| st.wallet().get_sent_outputs(sent_txid).unwrap())
            .collect();

        // Verify that a status request has been generated for the second transaction of
        // the ZIP 320 pair.
        let tx_data_requests = st.wallet().transaction_data_requests().unwrap();
        assert!(tx_data_requests.contains(&TransactionDataRequest::GetStatus(*txids.last())));

        assert!(expected_step0_change < expected_ephemeral);
        assert_eq!(confirmed_sent.len(), 2);
        assert_eq!(confirmed_sent[0].len(), 2);
        assert_eq!(confirmed_sent[0][0].value, expected_step0_change);
        let OutputOfSentTx {
            value: ephemeral_v,
            external_recipient: to_addr,
            ephemeral_address,
        } = confirmed_sent[0][1].clone();
        assert_eq!(ephemeral_v, expected_ephemeral);
        assert!(to_addr.is_some());
        assert_eq!(
            ephemeral_address,
            to_addr.map(|addr| (
                addr,
                NonHardenedChildIndex::const_from_index(expected_index)
            )),
        );

        assert_eq!(confirmed_sent[1].len(), 1);
        assert_matches!(
            &confirmed_sent[1][0],
            OutputOfSentTx { value: sent_v, external_recipient: sent_to_addr, ephemeral_address: None }
            if sent_v == &transfer_amount && sent_to_addr.as_ref() == Some(&tex_addr));

        // Check that the transaction history matches what we expect.
        let tx_history = st.wallet().get_tx_history().unwrap();

        let tx_0 = tx_history
            .iter()
            .find(|tx| tx.txid() == *txids.first())
            .unwrap();
        let tx_1 = tx_history
            .iter()
            .find(|tx| tx.txid() == *txids.last())
            .unwrap();

        assert_eq!(tx_0.account_id(), &account_id);
        assert!(!tx_0.expired_unmined());
        assert_eq!(tx_0.has_change(), expected_step0_change.is_positive());
        assert!(!tx_0.is_shielding());
        assert_eq!(
            tx_0.account_value_delta(),
            -ZatBalance::from(expected_step0_fee),
        );

        assert_eq!(tx_1.account_id(), &account_id);
        assert!(!tx_1.expired_unmined());
        assert!(!tx_1.has_change());
        assert!(!tx_0.is_shielding());
        assert_eq!(
            tx_1.account_value_delta(),
            -ZatBalance::from(expected_ephemeral),
        );

        let ending_balance = st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN);
        assert_eq!(initial_balance - total_sent, ending_balance.into());

        (ephemeral_address.unwrap().0, txids, ending_balance)
    };

    // Each transfer should use a different ephemeral address.
    let (ephemeral0, _, bal_0) = run_test(&mut st, 0, Zatoshis::ZERO);
    let (ephemeral1, _, _) = run_test(&mut st, 1, bal_0);
    assert_ne!(ephemeral0, ephemeral1);

    add_funds(&mut st, value);

    assert_matches!(
        ephemeral0,
        Address::Transparent(TransparentAddress::PublicKeyHash(_))
    );

    // Simulate another wallet sending to an ephemeral address with an index
    // within the current gap limit.
    let known_addrs = st
        .wallet()
        .get_known_ephemeral_addresses(account_id, None)
        .unwrap();
    assert_eq!(
        known_addrs.len(),
        usize::try_from(gap_limits.ephemeral().get() + 2).unwrap()
    );

    // Check that the addresses are all distinct.
    let known_set: HashSet<_> = known_addrs.iter().map(|(addr, _)| addr).collect();
    assert_eq!(known_set.len(), known_addrs.len());
    // Check that the metadata is as expected.
    for (i, (_, meta)) in known_addrs.iter().enumerate() {
        assert_eq!(
            meta.source(),
            &TransparentAddressSource::Derived {
                scope: TransparentKeyScope::EPHEMERAL,
                address_index: NonHardenedChildIndex::from_index(i.try_into().unwrap()).unwrap(),
            }
        );
    }

    let (colliding_addr, _) =
        &known_addrs[usize::try_from(gap_limits.ephemeral().get() - 1).unwrap()];
    let utxo_value = (value - minimum_fee_at_target(&st)).unwrap();
    let to = Address::from(*colliding_addr);
    let proposal = st.propose_transfer_to(&to, utxo_value);

    // Create the transaction. This will cause the the gap start to move & a new
    // `gap_limits.ephemeral()` of addresses to be created.
    let txids = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap();

    // Mine the transaction & update its status to advance the gap. We have to manually update the
    // status because scanning will not detect the transparent outputs.
    let (h, _) = st.generate_next_block_including(txids.head);
    st.scan_cached_blocks(h, 1);
    st.wallet_mut()
        .set_transaction_status(txids.head, TransactionStatus::Mined(h))
        .unwrap();

    // The wallet issues ephemeral addresses only within the window over settled payments, so
    // mine blocks until the payments to the ephemeral addresses have `SETTLEMENT_DEPTH`
    // confirmations.
    settle_payment_at::<Dsf>(&mut st, h);

    // At this point the start of the gap should be at index `gap_limits.ephemeral()` and the new
    // size of the known address set should be `gap_limits.ephemeral() * 2`.
    let new_known_addrs = st
        .wallet()
        .get_known_ephemeral_addresses(account_id, None)
        .unwrap();
    assert_eq!(
        new_known_addrs.len(),
        usize::try_from(gap_limits.ephemeral().get() * 2).unwrap()
    );

    // check that known_addrs is a prefix of new_known_addrs; we have already checked their
    // lengths.
    assert!(
        new_known_addrs
            .iter()
            .map(|a| a.0)
            .zip(known_addrs.iter().map(|a| a.0))
            .all(|(a, b)| a == b),
        "new_known_addrs must have known_addrs as its prefix"
    );

    let reservation_should_succeed = |st: &mut TestState<_, Dsf::DataStore, _>, n: u32| {
        let reserved = st
            .wallet_mut()
            .reserve_next_n_ephemeral_addresses(
                account_id,
                n.try_into().unwrap(),
                TransactionExpiry::NEVER,
            )
            .unwrap();
        assert_eq!(reserved.len(), usize::try_from(n).unwrap());
        reserved
    };
    let reservation_should_fail =
        |st: &mut TestState<_, Dsf::DataStore, _>, n: u32, expected_bad_index| {
            assert_matches!(st
            .wallet_mut()
            .reserve_next_n_ephemeral_addresses(
                account_id,
                n.try_into().unwrap(),
                TransactionExpiry::NEVER,
            ),
            Err(e) if is_reached_gap_limit(&e, account_id, expected_bad_index));
        };

    assert_matches!(
        known_addrs[usize::try_from(gap_limits.ephemeral().get()).unwrap()]
            .1
            .exposure(),
        Exposure::Unknown
    );

    let next_reserved = reservation_should_succeed(&mut st, 1);

    // By reserving the address, its exposure has transitioned from "unknown" to "exposed".
    let gap_position = 0;
    let expected = &known_addrs[usize::try_from(gap_limits.ephemeral().get()).unwrap()];
    let actual = &next_reserved[usize::try_from(gap_position).unwrap()];
    assert_eq!(actual.0, expected.0);
    assert_eq!(actual.1.source(), expected.1.source());
    assert_eq!(expected.1.exposure(), Exposure::Unknown);
    assert_eq!(
        actual.1.exposure(),
        Exposure::Exposed {
            at_height: st.latest_block_height.unwrap(),
            gap_metadata: crate::wallet::GapMetadata::InGap {
                gap_position,
                gap_limit: gap_limits.ephemeral().get(),
            }
        }
    );

    // The range of address indices that are safe to reserve now is
    // 0..(gap_limits.ephemeral() * 2 - 1)`, and we have already reserved or used
    // `gap_limits.ephemeral() + 1`, addresses, so trying to reserve another
    // `gap_limits.ephemeral()` should fail.
    reservation_should_fail(
        &mut st,
        gap_limits.ephemeral().get(),
        gap_limits.ephemeral().get() * 2,
    );
    reservation_should_succeed(&mut st, gap_limits.ephemeral().get() - 1);
    // Now we've reserved everything we can, we can't reserve one more
    reservation_should_fail(&mut st, 1, gap_limits.ephemeral().get() * 2);
}

/// Tests spending all funds within the given shielded pool in a single transaction.
///
/// The test:
/// - Adds funds to the wallet in a single note.
/// - Checks that the wallet balances are correct.
/// - Constructs a request to spend all of that balance to an external address in the
///   same pool.
/// - Builds the transaction.
/// - Checks that the transaction was stored, and that the outputs are decryptable and
///   have the expected details.
pub fn spend_all_funds_single_step_proposed_transfer<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in a single note
    let value = Zatoshis::const_from_u64(60000);
    let (h, _, _) = st.add_a_single_note_checking_balance(value);

    let spend_amount = Zatoshis::const_from_u64(50000);
    let to_extsk = T::sk(&[0xf5; 32]);
    let to: Address = T::sk_default_address(&to_extsk);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        spend_amount,
    )])
    .unwrap();

    let fee_rule = StandardFeeRule::Zip317;

    let change_memo = "Test change memo".parse::<Memo>().unwrap();
    let change_strategy = standard::SingleOutputChangeStrategy::new(
        fee_rule,
        Some(change_memo.clone().into()),
        T::SHIELDED_PROTOCOL,
        DustOutputPolicy::default(),
    );
    let input_selector = GreedyInputSelector::new();

    let account = st.test_account().cloned().unwrap();
    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let sent_tx_id = st.create_proposed_expecting(&proposal, 1)[0];

    // Verify that the sent transaction was stored and that we can decrypt the memos
    let tx = st
        .wallet()
        .get_transaction(sent_tx_id)
        .unwrap()
        .expect("Created transaction was stored.");
    let ufvks = [(account.id(), account.usk().to_unified_full_viewing_key())]
        .into_iter()
        .collect();
    let d_tx = decrypt_transaction(st.network(), None, Some(h), &tx, &ufvks);
    assert_eq!(T::decrypted_pool_outputs_count(&d_tx), 2);

    let mut found_tx_change_memo = false;
    let mut found_tx_empty_memo = false;
    T::with_decrypted_pool_memos(&d_tx, |memo| {
        if Memo::try_from(memo).unwrap() == change_memo {
            found_tx_change_memo = true
        }
        if Memo::try_from(memo).unwrap() == Memo::Empty {
            found_tx_empty_memo = true
        }
    });
    assert!(found_tx_change_memo);
    assert!(found_tx_empty_memo);

    // Verify that the stored sent notes match what we're expecting
    let sent_note_ids = st
        .wallet()
        .get_sent_note_ids(&sent_tx_id, T::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(sent_note_ids.len(), 2);

    // The sent memo should be the empty memo for the sent output, and the
    // change output's memo should be as specified.
    let mut found_sent_change_memo = false;
    let mut found_sent_empty_memo = false;
    for sent_note_id in sent_note_ids {
        match st
            .wallet()
            .get_memo(sent_note_id)
            .expect("Note id is valid")
            .as_ref()
        {
            Some(m) if m == &change_memo => {
                found_sent_change_memo = true;
            }
            Some(m) if m == &Memo::Empty => {
                found_sent_empty_memo = true;
            }
            Some(other) => panic!("Unexpected memo value: {other:?}"),
            None => panic!("Memo should not be stored as NULL"),
        }
    }
    assert!(found_sent_change_memo);
    assert!(found_sent_empty_memo);

    // Check that querying for a nonexistent sent note returns None
    assert_matches!(
        st.wallet()
            .get_memo(NoteId::new(sent_tx_id, T::SHIELDED_PROTOCOL, 12345)),
        Ok(None)
    );

    let tx_history = st.wallet().get_tx_history().unwrap();
    assert_eq!(tx_history.len(), 2);
    {
        let tx_0 = &tx_history[0];
        assert_eq!(tx_0.total_spent(), Zatoshis::const_from_u64(0));
        assert_eq!(tx_0.total_received(), Zatoshis::const_from_u64(60000));
    }

    {
        let tx_1 = &tx_history[1];
        assert_eq!(tx_1.total_spent(), Zatoshis::const_from_u64(60000));
        assert_eq!(tx_1.total_received(), Zatoshis::ZERO);
    }

    let network = *st.network();
    assert_matches!(
        decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None),
        Ok(_)
    );
}
/// Test attempts to sweep a wallet into a TEX address
///
/// 1. funds wallet with 100000 Zatoshis
/// 2. sets that spend amount will be 75000 Zatoshi
/// 3. proposes a transaction to a TEX address spending 75000 Zatoshi
/// 4. attempts to perform the proposal
/// 5. proposes the transaction
/// 6. "mines" the transaction.
/// 7. checks that all funds have been spent by the two involved transactions
///
/// Desired effects:
/// - all funds are spent
/// - Fees are the least possible: in this case 15000 for tr0 and 10000 Zats for tr1
#[cfg(feature = "transparent-inputs")]
pub fn spend_all_funds_multi_step_proposed_transfer<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache)
        .map(|builder| builder.with_gap_limits(multi_step_gap_limits()))
        .build::<T>();

    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();
    let dfvk = T::test_account_fvk(&st);

    let value = Zatoshis::const_from_u64(100000);
    let transfer_amount = Zatoshis::const_from_u64(75000);

    // Add funds to the wallet.
    let (h, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(h, 1);

    let initial_balance = value;
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        initial_balance
    );

    let expected_step0_fee = (marginal_fee_at_target(&st) * 3u64).unwrap();
    let expected_step1_fee = minimum_fee_at_target(&st);
    let expected_ephemeral = (transfer_amount + expected_step1_fee).unwrap();
    let expected_step0_change =
        (initial_balance - expected_ephemeral - expected_step0_fee).expect("sufficient funds");
    assert!(expected_step0_change.is_zero());

    let total_sent = (expected_step0_fee + expected_step1_fee + transfer_amount).unwrap();

    // Generate a ZIP 320 proposal, sending to an external TEX address.
    let tex_addr = Address::Tex([0x4; 20]);

    let change_memo: Option<MemoBytes> = None;
    // `propose_transfer_to` proposes a standard transfer, so this also tests
    // round-trip serialization of the proposal.
    let proposal = st.propose_transfer_to(&tex_addr, transfer_amount);

    let steps: Vec<_> = proposal.steps().iter().cloned().collect();
    assert_eq!(steps.len(), 2);

    assert_eq!(steps[0].balance().fee_required(), expected_step0_fee);
    assert_eq!(steps[1].balance().fee_required(), expected_step1_fee);
    assert_eq!(
        steps[0].balance().proposed_change(),
        [
            ChangeValue::shielded(T::SHIELDED_PROTOCOL, expected_step0_change, change_memo),
            ChangeValue::ephemeral_transparent(expected_ephemeral),
        ]
    );
    assert_eq!(steps[1].balance().proposed_change(), []);

    let txids = st.create_proposed_expecting(&proposal, 2);

    // Mine the created transactions.
    for txid in txids.iter() {
        let (h, _) = st.generate_next_block_including(*txid);
        st.scan_cached_blocks(h, 1);
    }

    // Check that there are sent outputs with the correct values.
    let confirmed_sent: Vec<Vec<_>> = txids
        .iter()
        .map(|sent_txid| st.wallet().get_sent_outputs(sent_txid).unwrap())
        .collect();

    // Verify that a status request has been generated for the second transaction of
    // the ZIP 320 pair.
    let tx_data_requests = st.wallet().transaction_data_requests().unwrap();
    assert!(tx_data_requests.contains(&TransactionDataRequest::GetStatus(*txids.last())));

    assert!(expected_step0_change < expected_ephemeral);
    assert_eq!(confirmed_sent.len(), 2);
    assert_eq!(confirmed_sent[0].len(), 2);
    assert_eq!(confirmed_sent[0][0].value, expected_step0_change);
    let OutputOfSentTx {
        value: ephemeral_v,
        external_recipient: to_addr,
        ephemeral_address: _,
    } = confirmed_sent[0][1].clone();
    assert_eq!(ephemeral_v, expected_ephemeral);
    assert!(to_addr.is_some());

    assert_eq!(confirmed_sent[1].len(), 1);
    assert_matches!(
            &confirmed_sent[1][0],
            OutputOfSentTx { value: sent_v, external_recipient: sent_to_addr, ephemeral_address: None }
            if sent_v == &transfer_amount && sent_to_addr == &Some(tex_addr));

    // Check that the transaction history matches what we expect.
    let tx_history = st.wallet().get_tx_history().unwrap();

    let tx_0 = tx_history
        .iter()
        .find(|tx| tx.txid() == *txids.first())
        .unwrap();
    let tx_1 = tx_history
        .iter()
        .find(|tx| tx.txid() == *txids.last())
        .unwrap();

    assert_eq!(tx_0.account_id(), &account_id);
    assert!(!tx_0.expired_unmined());
    assert_eq!(tx_0.has_change(), expected_step0_change.is_zero());
    assert!(!tx_0.is_shielding());
    assert_eq!(
        tx_0.account_value_delta(),
        -ZatBalance::from(expected_step0_fee),
    );

    assert_eq!(tx_1.account_id(), &account_id);
    assert!(!tx_1.expired_unmined());
    assert!(!tx_1.has_change());
    assert!(!tx_0.is_shielding());
    assert_eq!(
        tx_1.account_value_delta(),
        -ZatBalance::from(expected_ephemeral),
    );

    let ending_balance = st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN);
    assert_eq!(initial_balance - total_sent, ending_balance.into());
}

/// Sends an unmined ZIP 320 transfer to a TEX address, funded by a shielded note of the test
/// account.
///
/// Preconditions: the wallet has scanned every block of the block cache.
///
/// Inputs: the test state.
///
/// Outputs: the txids of the two transactions of the transfer, the child index of the
/// ephemeral address that the first transaction pays, and the expiry height of the first
/// transaction.
///
/// Side effects: mines and scans a block that funds the test account, and stores the two
/// transactions of the transfer unmined. Panics if any step fails.
#[cfg(feature = "transparent-inputs")]
fn send_unmined_shielded_funded_tex_transfer<T: ShieldedPoolTester, Dsf: DataStoreFactory>(
    st: &mut TestState<impl TestCache, Dsf::DataStore, LocalNetwork>,
) -> (NonEmpty<TxId>, NonHardenedChildIndex, BlockHeight) {
    let account = st.test_account().cloned().unwrap();
    let dfvk = T::test_account_fvk(st);
    let (h, _, _) = st.generate_next_block(
        &dfvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(100_000),
    );
    st.scan_cached_blocks(h, 1);

    let proposal = st
        .propose_standard_transfer::<Infallible>(
            account.id(),
            StandardFeeRule::Zip317,
            ConfirmationsPolicy::MIN,
            &Address::Tex([0x4; 20]),
            Zatoshis::const_from_u64(50_000),
            None,
            None,
            T::SHIELDED_PROTOCOL,
        )
        .unwrap();
    let txids = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap();
    assert_eq!(txids.len(), 2);

    let ephemeral_index = st
        .wallet()
        .get_sent_outputs(txids.first())
        .unwrap()
        .into_iter()
        .find_map(|output| output.ephemeral_address.map(|(_, index)| index))
        .expect("the first transaction pays an ephemeral address");
    let expiry = st
        .wallet()
        .get_transaction(*txids.first())
        .unwrap()
        .expect("the wallet stores the transaction it sent")
        .expiry_height();

    (txids, ephemeral_index, expiry)
}

/// Responds to each status request that the wallet emits, reporting that the chain does not
/// hold the transaction.
#[cfg(feature = "transparent-inputs")]
fn report_requested_transactions_absent<Dsf: DataStoreFactory>(
    st: &mut TestState<impl TestCache, Dsf::DataStore, LocalNetwork>,
) {
    for request in st.wallet().transaction_data_requests().unwrap() {
        if let TransactionDataRequest::GetStatus(txid) = request {
            st.wallet_mut()
                .set_transaction_status(txid, TransactionStatus::TxidNotRecognized)
                .unwrap();
        }
    }
}

/// Tests that the wallet releases the ephemeral address of a ZIP 320 transfer funded from a
/// shielded note once the first transaction of the transfer expires unmined, when the caller
/// answers only the transaction data requests that the wallet emits.
#[cfg(feature = "transparent-inputs")]
pub fn expired_shielded_funded_tex_transfer_releases_its_ephemeral_address<
    T: ShieldedPoolTester,
    Dsf,
>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let account_id = st.test_account().cloned().unwrap().id();
    let (txids, ephemeral_index, expiry) =
        send_unmined_shielded_funded_tex_transfer::<T, Dsf>(&mut st);

    // Compact-block scanning observes neither transaction, and the block at the expiry height
    // gets SETTLEMENT_DEPTH confirmations.
    settle_payment_at::<Dsf>(&mut st, expiry);

    // Without an observation of absence, the address stays reserved.
    let held = st
        .wallet_mut()
        .reserve_next_n_ephemeral_addresses(account_id, 1, TransactionExpiry::NEVER)
        .unwrap();
    assert_ne!(held[0].1.address_index(), Some(ephemeral_index));

    // The wallet requests the status of the shielded-funded transaction, and the answers
    // release the address.
    assert!(
        st.wallet()
            .transaction_data_requests()
            .unwrap()
            .contains(&TransactionDataRequest::GetStatus(*txids.first()))
    );
    report_requested_transactions_absent::<Dsf>(&mut st);
    let again = st
        .wallet_mut()
        .reserve_next_n_ephemeral_addresses(account_id, 1, TransactionExpiry::NEVER)
        .unwrap();
    assert_eq!(again[0].1.address_index(), Some(ephemeral_index));
}

/// Tests that an observation of absence made on blocks that a reorg discards does not release
/// the ephemeral address of a ZIP 320 transfer, even after the chain tip advances past the
/// settlement depth and before the wallet scans the replacement blocks, and that the wallet
/// requests the status of the transaction again.
#[cfg(feature = "transparent-inputs")]
pub fn absence_observed_on_a_discarded_chain_does_not_release_an_ephemeral_address<
    T: ShieldedPoolTester,
    Dsf,
>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let account_id = st.test_account().cloned().unwrap().id();
    let (txids, ephemeral_index, expiry) =
        send_unmined_shielded_funded_tex_transfer::<T, Dsf>(&mut st);

    // Mine and scan empty blocks up to the expiry height, and observe the transactions absent
    // at that tip.
    let tip = st.latest_cached_block().unwrap().height();
    let blocks = usize::try_from(u32::from(expiry) - u32::from(tip)).unwrap();
    for _ in 0..blocks {
        st.generate_empty_block();
    }
    st.scan_cached_blocks(tip + 1, blocks);
    report_requested_transactions_absent::<Dsf>(&mut st);

    // A reorg replaces the block at the expiry height. The chain tip then advances so that the
    // expiry height has SETTLEMENT_DEPTH confirmations, but the wallet scans no replacement
    // block.
    st.truncate_to_height(expiry - 1);
    st.wallet_mut()
        .update_chain_tip(expiry + (SETTLEMENT_DEPTH - 1))
        .unwrap();

    let held = st
        .wallet_mut()
        .reserve_next_n_ephemeral_addresses(account_id, 1, TransactionExpiry::NEVER)
        .unwrap();
    assert_ne!(held[0].1.address_index(), Some(ephemeral_index));
    assert!(
        st.wallet()
            .transaction_data_requests()
            .unwrap()
            .contains(&TransactionDataRequest::GetStatus(*txids.first()))
    );
}

#[cfg(feature = "transparent-inputs")]
pub fn proposal_fails_if_not_all_ephemeral_outputs_consumed<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();
    let dfvk = T::test_account_fvk(&st);

    let add_funds = |st: &mut TestState<_, Dsf::DataStore, _>, value| {
        let (h, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
        st.scan_cached_blocks(h, 1);

        assert_eq!(
            st.wallet()
                .block_max_scanned()
                .unwrap()
                .unwrap()
                .block_height(),
            h
        );
        assert_eq!(
            st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
            value
        );
    };

    let value = Zatoshis::const_from_u64(100000);
    let transfer_amount = Zatoshis::const_from_u64(50000);

    // Add funds to the wallet.
    add_funds(&mut st, value);

    // Generate a ZIP 320 proposal, sending to an external TEX address.
    let tex_addr = Address::Tex([0x4; 20]);
    let proposal = st.propose_transfer_to(&tex_addr, transfer_amount);

    // This is somewhat redundant with `send_multi_step_proposed_transfer`,
    // but tests the case with no change memo and ensures we haven't messed
    // up the test setup.
    let create_proposed_result = st.create_proposed_transactions::<Infallible, _, Infallible, _>(
        account.usk(),
        OvkPolicy::Sender,
        &proposal,
    );
    assert_matches!(create_proposed_result, Ok(_));

    // Frobnicate the proposal to make it invalid because it does not consume
    // the ephemeral output, by truncating it to the first step.
    let frobbed_proposal = Proposal::multi_step(
        *proposal.fee_rule(),
        proposal.min_target_height(),
        proposal.confirmations_policy(),
        NonEmpty::singleton(proposal.steps().first().clone()),
    )
    .unwrap();

    let create_proposed_result = st.create_proposed_transactions::<Infallible, _, Infallible, _>(
        account.usk(),
        OvkPolicy::Sender,
        &frobbed_proposal,
    );
    assert_matches!(
        create_proposed_result,
        Err(Error::Proposal(ProposalError::EphemeralOutputLeftUnspent(so)))
        if so == StepOutput::new(0, StepOutputIndex::Change(1))
    );
}

pub fn create_to_address_fails_on_incorrect_usk<T: ShieldedPoolTester, Dsf: DataStoreFactory>(
    ds_factory: Dsf,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, ()).build::<T>();
    let dfvk = T::test_account_fvk(&st);
    let to = T::fvk_default_address(&dfvk);

    // Create a USK that doesn't exist in the wallet
    let acct1 = zip32::AccountId::try_from(1).unwrap();
    let usk1 = UnifiedSpendingKey::from_seed(st.network(), &[1u8; 32], acct1).unwrap();

    let input_selector = GreedyInputSelector::<Dsf::DataStore>::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);

    let req = TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        Zatoshis::const_from_u64(1),
    )])
    .unwrap();

    // Attempting to spend with a USK that is not in the wallet results in an error
    assert_matches!(
        st.spend(
            &input_selector,
            &change_strategy,
            &usk1,
            req,
            OvkPolicy::Sender,
            ConfirmationsPolicy::MIN,
        ),
        Err(data_api::error::Error::KeyNotRecognized)
    );
}

pub fn proposal_fails_with_no_blocks<T: ShieldedPoolTester, Dsf>(ds_factory: Dsf)
where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, ()).build::<T>();

    let account_id = st.test_account().unwrap().id();
    let dfvk = T::test_account_fvk(&st);
    let to = T::fvk_default_address(&dfvk);

    // Wallet summary is not yet available
    assert_eq!(st.get_wallet_summary(ConfirmationsPolicy::MIN), None);

    // We cannot do anything if we aren't synchronised
    assert_matches!(
        st.propose_standard_transfer::<Infallible>(
            account_id,
            StandardFeeRule::Zip317,
            ConfirmationsPolicy::MIN,
            &to,
            Zatoshis::const_from_u64(1),
            None,
            None,
            T::SHIELDED_PROTOCOL,
        ),
        Err(data_api::error::Error::ScanRequired)
    );
}

pub fn spend_fails_on_unverified_notes<T: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();
    let dfvk = T::test_account_fvk(&st);

    // Add funds to the wallet in a single note
    let value = Zatoshis::const_from_u64(50000);
    st.add_a_single_note_checking_balance(value);

    // Value is considered pending at 10 confirmations.
    assert_eq!(
        st.get_pending_shielded_balance(account_id, ConfirmationsPolicy::default()),
        value
    );
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::default()),
        Zatoshis::ZERO
    );

    // If none of the wallet's accounts have a recover-until height, then there
    // is no recovery phase for the wallet, and therefore the denominator in the
    // resulting ratio (the number of notes in the recovery range) is zero.
    let no_recovery = Some(Ratio::new(0, 0));

    // Wallet is fully scanned
    let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN);
    assert_eq!(
        summary.as_ref().and_then(|s| s.progress().recovery()),
        no_recovery,
    );
    assert_eq!(summary.map(|s| s.progress().scan()), Some(Ratio::new(1, 1)));

    // Add more funds to the wallet in a second note
    let (h2, _, _) = st.add_a_single_note_checking_balance(value);

    // Verified balance does not include the second note
    let total = (value + value).unwrap();
    assert_eq!(
        st.get_spendable_balance(
            account_id,
            ConfirmationsPolicy::new_symmetrical_unchecked(
                2,
                #[cfg(feature = "transparent-inputs")]
                false
            )
        ),
        value
    );
    assert_eq!(
        st.get_pending_shielded_balance(
            account_id,
            ConfirmationsPolicy::new_symmetrical_unchecked(
                2,
                #[cfg(feature = "transparent-inputs")]
                false
            )
        ),
        value
    );
    assert_eq!(st.get_total_balance(account_id), total);

    // Wallet is still fully scanned
    let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN);
    assert_eq!(
        summary.as_ref().and_then(|s| s.progress().recovery()),
        no_recovery
    );
    assert_eq!(summary.map(|s| s.progress().scan()), Some(Ratio::new(2, 2)));

    // Spend fails because there are insufficient verified notes
    let extsk2 = T::sk(&[0xf5; 32]);
    let to = T::sk_default_address(&extsk2);
    st.expect_insufficient_funds_with(
        &to,
        Zatoshis::const_from_u64(70000),
        ConfirmationsPolicy::new_symmetrical_unchecked(
            2,
            #[cfg(feature = "transparent-inputs")]
            false,
        ),
        Zatoshis::const_from_u64(50000),
        Zatoshis::const_from_u64(80000),
    );

    // Mine blocks SAPLING_ACTIVATION_HEIGHT + 2 to 9 until just before the second
    // note is verified
    for _ in 2..10 {
        st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
    }
    st.scan_cached_blocks(h2 + 1, 8);

    // Total balance is value * number of blocks scanned (10).
    assert_eq!(st.get_total_balance(account_id), (value * 10u64).unwrap());

    // Spend still fails
    st.expect_insufficient_funds_with(
        &to,
        Zatoshis::const_from_u64(70000),
        ConfirmationsPolicy::default(),
        Zatoshis::const_from_u64(50000),
        Zatoshis::const_from_u64(80000),
    );

    // Mine block 11 so that the second note becomes verified
    let (h11, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(h11, 1);

    // Total balance is value * number of blocks scanned (11).
    assert_eq!(st.get_total_balance(account_id), (value * 11u64).unwrap());
    // Spendable balance at 10 confirmations is value * 2.
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::default()),
        (value * 2u64).unwrap()
    );
    assert_eq!(
        st.get_pending_shielded_balance(account_id, ConfirmationsPolicy::default()),
        (value * 9u64).unwrap()
    );

    // Should now be able to generate a proposal
    let amount_sent = Zatoshis::from_u64(70000).unwrap();
    let proposal = st
        .propose_standard_transfer::<Infallible>(
            account_id,
            StandardFeeRule::Zip317,
            ConfirmationsPolicy::default(),
            &to,
            amount_sent,
            None,
            None,
            T::SHIELDED_PROTOCOL,
        )
        .unwrap();

    // Executing the proposal should succeed
    let txid = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap()[0];

    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);

    // TODO: send to an account so that we can check its balance.
    assert_eq!(
        st.get_total_balance(account_id),
        ((value * 11u64).unwrap() - (amount_sent + Zatoshis::from_u64(10000).unwrap()).unwrap())
            .unwrap()
    );
}

pub fn ovk_policy_prevents_recovery_from_chain<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();
    let dfvk = T::test_account_fvk(&st);

    // Add funds to the wallet in a single note
    let value = Zatoshis::const_from_u64(50000);
    let (h1, _, _) = st.add_a_single_note_checking_balance(value);

    let extsk2 = T::sk(&[0xf5; 32]);
    let addr2 = T::sk_default_address(&extsk2);

    let fee_rule = StandardFeeRule::Zip317;

    #[allow(clippy::type_complexity)]
    let send_and_recover_with_policy = |st: &mut TestState<_, Dsf::DataStore, _>,
                                        ovk_policy|
     -> Result<
        Option<(Note, Address, MemoBytes)>,
        TransferErrT<
            Dsf::DataStore,
            GreedyInputSelector<Dsf::DataStore>,
            SingleOutputChangeStrategy<Dsf::DataStore>,
        >,
    > {
        let proposal = st.propose_standard_transfer(
            account_id,
            fee_rule,
            ConfirmationsPolicy::MIN,
            &addr2,
            Zatoshis::const_from_u64(15000),
            None,
            None,
            T::SHIELDED_PROTOCOL,
        )?;

        // Executing the proposal should succeed
        let txid = st.create_proposed_transactions(account.usk(), ovk_policy, &proposal)?[0];

        // Fetch the transaction from the database
        let tx = st
            .wallet()
            .get_transaction(txid)
            .map_err(Error::DataSource)?
            .unwrap();

        Ok(T::try_output_recovery(st.network(), h1, &tx, &dfvk))
    };

    // Send some of the funds to another address, keeping history.
    // The recipient output is decryptable by the sender.
    assert_matches!(
        send_and_recover_with_policy(&mut st, OvkPolicy::Sender),
        Ok(Some((_, recovered_to, _))) if recovered_to == addr2
    );

    // Mine blocks SAPLING_ACTIVATION_HEIGHT + 1 to 42 (that don't send us funds)
    // so that the first transaction expires
    for i in 1..=42 {
        st.generate_next_block(
            &T::sk_to_fvk(&T::sk(&[i as u8; 32])),
            AddressType::DefaultExternal,
            value,
        );
    }
    st.scan_cached_blocks(h1 + 1, 42);

    // Send the funds again, discarding history.
    // Neither transaction output is decryptable by the sender.
    assert_matches!(
        send_and_recover_with_policy(&mut st, OvkPolicy::Discard),
        Ok(None)
    );
}

pub fn spend_succeeds_to_t_addr_zero_change<T: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    // Add funds to the wallet in a single note
    let value = Zatoshis::const_from_u64(70000);
    st.add_a_single_note_checking_balance(value);

    // TODO: generate_next_block_from_tx does not currently support transparent outputs.
    let to = TransparentAddress::PublicKeyHash([7; 20]).into();
    let account = st.test_account().cloned().unwrap();
    let amount_sent = Zatoshis::const_from_u64(50000);
    let proposal = st.propose_transfer_to(&to, amount_sent);

    // Executing the proposal should succeed
    assert_matches!(
        st.create_proposed_transactions::<Infallible, _, Infallible, _>(account.usk(), OvkPolicy::Sender, &proposal),
        Ok(txids) if txids.len() == 1
    );
}

/// Checks that a restored wallet attributes an outgoing transparent payment to
/// the account that spent the shielded note, before and after mining.
pub fn z_to_t_account_detection<T: ShieldedPoolTester, Dsf: DataStoreFactory>(
    ds_factory: Dsf,
    cache: impl TestCache,
    recipient: TransparentAddress,
    amount: Zatoshis,
) where
    Dsf::DataStore: Reset,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let seed = Secret::new(st.test_seed().unwrap().expose_secret().clone());
    let account = st.get_account();
    let birthday = account.birthday();
    // Leave enough for the fee and a non-dust change output.
    let value = (amount + Zatoshis::const_from_u64(COIN)).unwrap();
    let (funding_height, _, _) = st.add_a_single_note_checking_balance(value);
    let txid = st.spend_to(&Address::Transparent(recipient), amount);
    let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
    let (mined_height, _) = st.generate_next_block_including(txid);

    // Discard sent outputs recorded at creation. Only the funding note is
    // known when the restored wallet first sees the full transaction.
    st.reset();
    let (exp_account, _) = st
        .wallet_mut()
        .create_account("restored", &seed, birthday, None)
        .unwrap();
    st.scan_cached_blocks(funding_height, 1);
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, None).unwrap();

    let pending = st.get_tx_from_history(txid).unwrap().unwrap();
    assert_eq!(pending.account_id(), &exp_account);
    assert_eq!(pending.sent_note_count(), 1);
    assert_eq!(pending.mined_height(), None);
    assert!(pending.has_change());

    st.scan_cached_blocks(mined_height, 1);
    let mined = st.get_tx_from_history(txid).unwrap().unwrap();
    assert_eq!(mined.account_id(), &exp_account);
    assert_eq!(mined.sent_note_count(), 1);
    assert_eq!(mined.mined_height(), Some(mined_height));
    assert!(mined.has_change());

    let fee = mined.fee_paid().unwrap();
    let exp_balance = (value - amount - fee).unwrap();
    assert_eq!(st.get_total_balance(exp_account), exp_balance);
}

pub fn change_note_spends_succeed<T: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    // Add funds to the wallet in a single note owned by the internal spending key
    let value = Zatoshis::const_from_u64(70000);
    st.add_a_single_note_checking_balance(
        TestNoteConfig::from(value).with_address_type(AddressType::Internal),
    );

    // Value is considered pending at 10 confirmations.
    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();
    assert_eq!(
        st.get_pending_shielded_balance(account_id, ConfirmationsPolicy::default()),
        value
    );
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::default()),
        Zatoshis::ZERO
    );

    let change_note_scope = st
        .wallet()
        .get_notes(T::SHIELDED_PROTOCOL)
        .unwrap()
        .iter()
        .find_map(|note| (note.note().value() == value).then_some(note.spending_key_scope()));
    assert_matches!(change_note_scope, Some(Scope::Internal));

    // TODO: generate_next_block_from_tx does not currently support transparent outputs.
    let to = TransparentAddress::PublicKeyHash([7; 20]).into();
    let amount_sent = Zatoshis::const_from_u64(50000);
    let proposal = st.propose_transfer_to(&to, amount_sent);

    // Executing the proposal should succeed
    assert_matches!(
        st.create_proposed_transactions::<Infallible, _, Infallible, _>(account.usk(), OvkPolicy::Sender, &proposal),
        Ok(txids) if txids.len() == 1
    );
}

pub fn account_deletion<T: ShieldedPoolTester, DSF>(ds_factory: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
    <DSF as DataStoreFactory>::DataStore: Reset,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .build();

    // Add two accounts to the wallet.
    let seed = Secret::new([0u8; 32].to_vec());
    let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));
    let (account1, usk) = st
        .wallet_mut()
        .create_account("account1", &seed, &birthday, None)
        .unwrap();
    let dfvk = T::sk_to_fvk(T::usk_to_sk(&usk));

    let (account2, usk2) = st
        .wallet_mut()
        .create_account("account2", &seed, &birthday, None)
        .unwrap();
    let dfvk2 = T::sk_to_fvk(T::usk_to_sk(&usk2));

    // Add funds to the account 0 in a single note
    let value = Zatoshis::from_u64(100000).unwrap();
    let (h, b0_result, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(h, 1);
    let txid0 = *b0_result
        .txids()
        .first()
        .expect("A transaction was created.");

    // Spendable balance matches total balance
    assert_eq!(st.get_total_balance(account1), value);
    assert_eq!(
        st.get_spendable_balance(account1, ConfirmationsPolicy::MIN),
        value
    );
    assert_eq!(st.get_total_balance(account2), Zatoshis::ZERO);

    let bal_2 = Zatoshis::from_u64(50000).unwrap();
    let addr2 = T::fvk_default_address(&dfvk2);
    let req = TransactionRequest::new(vec![
        // payment to an account 2
        Payment::without_memo(addr2.to_zcash_address(st.network()), bal_2),
    ])
    .unwrap();

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let input_selector = GreedyInputSelector::new();

    let txid1 = st
        .spend(
            &input_selector,
            &change_strategy,
            &usk,
            req,
            OvkPolicy::Sender,
            ConfirmationsPolicy::MIN,
        )
        .unwrap()[0];

    let bal_1 = (value - (bal_2 + minimum_fee_at_target(&st)).unwrap()).unwrap();
    assert_eq!(st.get_total_balance(account1), bal_1);

    let (h, _) = st.generate_next_block_including(txid1);
    st.scan_cached_blocks(h, 1);

    assert_eq!(st.get_total_balance(account2), bal_2);
    assert_eq!(st.get_total_balance(account1), bal_1);

    // txid0 should exist; we haven't enhanced it so we'll have the mined height, but not the raw
    // transaction data.
    assert_matches!(st.wallet_mut().get_tx_height(txid0), Ok(Some(_)));

    // delete account 1
    assert_matches!(st.wallet_mut().delete_account(account1), Ok(_));

    // txid0 should no longer exist in the wallet at all, because it only involved account1
    assert_matches!(st.wallet_mut().get_tx_height(txid0), Ok(None));

    // txid1 should exist in the wallet, as it involves account 2
    assert_matches!(st.wallet_mut().get_transaction(txid1), Ok(Some(_)));

    let summary = st
        .wallet()
        .get_wallet_summary(ConfirmationsPolicy::MIN)
        .unwrap()
        .unwrap();
    assert!(summary.account_balances().get(&account1).is_none());
    assert_eq!(
        summary.account_balances().get(&account2).unwrap().total(),
        bal_2
    );
    assert_eq!(
        summary
            .account_balances()
            .get(&account2)
            .unwrap()
            .spendable_value(),
        bal_2
    );

    // Create a third account
    let (account3, usk3) = st
        .wallet_mut()
        .create_account("account3", &seed, &birthday, None)
        .unwrap();
    let dfvk3 = T::sk_to_fvk(T::usk_to_sk(&usk3));

    // Creating a new account with the original birthday forces a rescan.
    st.scan_cached_blocks(birthday.height(), 2);

    let bal_3 = Zatoshis::from_u64(20000).unwrap();
    let addr3 = T::fvk_default_address(&dfvk3);
    let req = TransactionRequest::new(vec![
        // payment to an account 3
        Payment::without_memo(addr3.to_zcash_address(st.network()), bal_3),
    ])
    .unwrap();

    let txid2 = st
        .spend(
            &input_selector,
            &change_strategy,
            &usk2,
            req,
            OvkPolicy::Sender,
            ConfirmationsPolicy::MIN,
        )
        .unwrap()[0];

    let bal_2_final = (bal_2 - (bal_3 + minimum_fee_at_target(&st)).unwrap()).unwrap();
    assert_eq!(st.get_total_balance(account2), bal_2_final);

    let (h, _) = st.generate_next_block_including(txid2);
    st.scan_cached_blocks(h, 1);

    assert_eq!(st.get_total_balance(account2), bal_2_final);
    assert_eq!(st.get_total_balance(account3), bal_3);

    // txid2 should exist; we haven't enhanced it so we'll have the mined height, but not the raw
    // transaction data.
    assert_matches!(st.wallet_mut().get_tx_height(txid2), Ok(Some(_)));

    // delete account 3
    assert_matches!(st.wallet_mut().delete_account(account3), Ok(_));

    // txid2 should still exist in the wallet, as it involves account 2
    assert_matches!(st.wallet_mut().get_transaction(txid2), Ok(Some(_)));

    let summary = st
        .wallet()
        .get_wallet_summary(ConfirmationsPolicy::default())
        .unwrap()
        .unwrap();
    assert!(summary.account_balances().get(&account3).is_none());
    assert_eq!(
        summary.account_balances().get(&account2).unwrap().total(),
        bal_2_final
    );
}

/// Regression test for a bug in which [`WalletWrite::delete_account`] failed with a
/// `rusqlite::Error::InvalidParameterName(":address")` panic when the account being
/// deleted was referenced by a `sent_notes` row via its `to_account_id` column.
///
/// The triggering state is reached when a transaction is sent from one account in the
/// wallet to an address belonging to a second account in the same wallet, and the
/// transaction is then decrypted via [`decrypt_and_store_transaction`] so that the
/// cross-account transfer is recorded with a non-null `to_account_id` and a received
/// output that has an associated address. Deleting the recipient account then exercises
/// the `sent_notes` update path inside `delete_account`.
///
/// [`WalletWrite::delete_account`]: crate::data_api::WalletWrite::delete_account
pub fn account_deletion_with_internal_transfer<T: ShieldedPoolTester, DSF>(
    ds_factory: DSF,
    cache: impl TestCache,
) where
    DSF: DataStoreFactory,
    <DSF as DataStoreFactory>::DataStore: Reset,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .build();

    // Add two accounts to the wallet, derived from the same seed.
    let seed = Secret::new([0u8; 32].to_vec());
    let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));
    let (account1, usk1) = st
        .wallet_mut()
        .create_account("account1", &seed, &birthday, None)
        .unwrap();
    let dfvk1 = T::sk_to_fvk(T::usk_to_sk(&usk1));

    let (account2, usk2) = st
        .wallet_mut()
        .create_account("account2", &seed, &birthday, None)
        .unwrap();
    let dfvk2 = T::sk_to_fvk(T::usk_to_sk(&usk2));

    // Add funds to account 1 in a single note.
    let value = Zatoshis::from_u64(100000).unwrap();
    let (h, _, _) = st.generate_next_block(&dfvk1, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(h, 1);

    assert_eq!(st.get_total_balance(account1), value);
    assert_eq!(st.get_total_balance(account2), Zatoshis::ZERO);

    // Send funds from account 1 to an address belonging to account 2.
    let bal_2 = Zatoshis::from_u64(50000).unwrap();
    let addr2 = T::fvk_default_address(&dfvk2);
    let req = TransactionRequest::new(vec![Payment::without_memo(
        addr2.to_zcash_address(st.network()),
        bal_2,
    )])
    .unwrap();

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let input_selector = GreedyInputSelector::new();

    let txid = st
        .spend(
            &input_selector,
            &change_strategy,
            &usk1,
            req,
            OvkPolicy::Sender,
            ConfirmationsPolicy::MIN,
        )
        .unwrap()[0];

    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);

    assert_eq!(st.get_total_balance(account2), bal_2);

    // Decrypt and store the transaction. Because the wallet owns the funding inputs
    // (account 1) and the output is received by account 2, this records the send as an
    // internal cross-account transfer, setting `sent_notes.to_account_id` to account 2
    // and associating the received output with account 2's address. This is the state
    // that triggers the `delete_account` bug.
    let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), &tx, Some(h)).unwrap();

    // Deleting account 2, the recipient of the internal transfer, must succeed. Prior to
    // the fix this failed with `rusqlite::Error::InvalidParameterName(":address")` because
    // the `sent_notes` update statement bound the wrong parameter name.
    assert_matches!(st.wallet_mut().delete_account(account2), Ok(_));

    // account 1 should still exist and retain its change balance.
    let summary = st
        .wallet()
        .get_wallet_summary(ConfirmationsPolicy::MIN)
        .unwrap()
        .unwrap();
    assert!(summary.account_balances().get(&account2).is_none());
    assert!(summary.account_balances().contains_key(&account1));
}

/// Verifies that [`WalletWrite::set_account_name`] replaces the name of the given account,
/// leaves the names of other accounts unchanged, and permits two accounts to share a name.
///
/// [`WalletWrite::set_account_name`]: crate::data_api::WalletWrite::set_account_name
pub fn account_rename<T: ShieldedPoolTester, DSF>(ds_factory: DSF, cache: impl TestCache)
where
    DSF: DataStoreFactory,
    <DSF as DataStoreFactory>::DataStore: Reset,
{
    /// The initial name of the first account.
    const ACCOUNT1_NAME: &str = "account1";
    /// The initial name of the second account.
    const ACCOUNT2_NAME: &str = "account2";
    /// The name that both accounts are renamed to.
    const RENAMED_NAME: &str = "renamed";

    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .build();

    // Add two accounts to the wallet, derived from the same seed.
    let seed = Secret::new([0u8; 32].to_vec());
    let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));
    let (account1, _) = st
        .wallet_mut()
        .create_account(ACCOUNT1_NAME, &seed, &birthday, None)
        .unwrap();
    let (account2, _) = st
        .wallet_mut()
        .create_account(ACCOUNT2_NAME, &seed, &birthday, None)
        .unwrap();

    // Renaming account 1 changes only its name.
    assert_matches!(
        st.wallet_mut().set_account_name(account1, RENAMED_NAME),
        Ok(())
    );
    let renamed1 = st.wallet().get_account(account1).unwrap().unwrap();
    let untouched2 = st.wallet().get_account(account2).unwrap().unwrap();
    assert_eq!(renamed1.name(), Some(RENAMED_NAME));
    assert_eq!(untouched2.name(), Some(ACCOUNT2_NAME));

    // Account names are not required to be unique.
    assert_matches!(
        st.wallet_mut().set_account_name(account2, RENAMED_NAME),
        Ok(())
    );
    let renamed1 = st.wallet().get_account(account1).unwrap().unwrap();
    let renamed2 = st.wallet().get_account(account2).unwrap().unwrap();
    assert_eq!(renamed1.name(), Some(RENAMED_NAME));
    assert_eq!(renamed2.name(), Some(RENAMED_NAME));
}

pub fn external_address_change_spends_detected_in_restore_from_seed<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::DataStore: Reset,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .build();

    // Add two accounts to the wallet.
    let seed = Secret::new([0u8; 32].to_vec());
    let birthday = AccountBirthday::from_sapling_activation(st.network(), BlockHash([0; 32]));
    let (account1, usk) = st
        .wallet_mut()
        .create_account("account1", &seed, &birthday, None)
        .unwrap();
    let dfvk = T::sk_to_fvk(T::usk_to_sk(&usk));

    let (account2, usk2) = st
        .wallet_mut()
        .create_account("account2", &seed, &birthday, None)
        .unwrap();
    let dfvk2 = T::sk_to_fvk(T::usk_to_sk(&usk2));

    // Add funds to the wallet in a single note
    let value = Zatoshis::from_u64(100000).unwrap();
    let (h, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(h, 1);

    // Spendable balance matches total balance
    assert_eq!(st.get_total_balance(account1), value);
    assert_eq!(
        st.get_spendable_balance(account1, ConfirmationsPolicy::MIN),
        value
    );
    assert_eq!(st.get_total_balance(account2), Zatoshis::ZERO);

    let amount_sent = Zatoshis::from_u64(20000).unwrap();
    let amount_legacy_change = Zatoshis::from_u64(30000).unwrap();
    let addr = T::fvk_default_address(&dfvk);
    let addr2 = T::fvk_default_address(&dfvk2);
    let req = TransactionRequest::new(vec![
        // payment to an external recipient
        Payment::without_memo(addr2.to_zcash_address(st.network()), amount_sent),
        // payment back to the originating wallet, simulating legacy change
        Payment::without_memo(addr.to_zcash_address(st.network()), amount_legacy_change),
    ])
    .unwrap();

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let input_selector = GreedyInputSelector::new();

    let txid = st
        .spend(
            &input_selector,
            &change_strategy,
            &usk,
            req,
            OvkPolicy::Sender,
            ConfirmationsPolicy::MIN,
        )
        .unwrap()[0];

    let amount_left = (value
        - (amount_sent + minimum_fee_at_target(&st) + marginal_fee_at_target(&st)).unwrap())
    .unwrap();
    let pending_change = (amount_left - amount_legacy_change).unwrap();

    // The "legacy change" is not counted by get_pending_change().
    assert_eq!(
        st.get_pending_change(account1, ConfirmationsPolicy::MIN),
        pending_change
    );
    // We spent the only note so we only have pending change.
    assert_eq!(st.get_total_balance(account1), pending_change);

    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);

    assert_eq!(st.get_total_balance(account2), amount_sent,);
    assert_eq!(st.get_total_balance(account1), amount_left);

    st.reset();

    // Account creation and DFVK derivation should be deterministic.
    let (account1, restored_usk) = st
        .wallet_mut()
        .create_account("account1_restored", &seed, &birthday, None)
        .unwrap();
    assert!(T::fvks_equal(
        &T::sk_to_fvk(T::usk_to_sk(&restored_usk)),
        &dfvk,
    ));

    let (account2, restored_usk2) = st
        .wallet_mut()
        .create_account("account2_restored", &seed, &birthday, None)
        .unwrap();
    assert!(T::fvks_equal(
        &T::sk_to_fvk(T::usk_to_sk(&restored_usk2)),
        &dfvk2,
    ));

    st.scan_cached_blocks(st.sapling_activation_height(), 2);

    assert_eq!(st.get_total_balance(account2), amount_sent);
    assert_eq!(st.get_total_balance(account1), amount_left);
}

#[allow(dead_code)]
pub fn zip317_spend<T: ShieldedPoolTester, Dsf: DataStoreFactory>(
    ds_factory: Dsf,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();
    let account_id = account.id();
    let dfvk = T::test_account_fvk(&st);

    // Add funds to the wallet
    st.add_notes_checking_balance([Some(Zatoshis::const_from_u64(50000))]);

    // Add 10 uneconomic (dust) notes to the wallet
    for _ in 1..=10 {
        st.add_notes_checking_balance([Some(Zatoshis::const_from_u64(1000))]);
    }

    // Spendable balance matches total balance
    let total = Zatoshis::const_from_u64(60000);
    assert_eq!(st.get_total_balance(account_id), total);
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        total
    );

    let input_selector = GreedyInputSelector::<Dsf::DataStore>::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);

    // This first request will fail due to insufficient non-dust funds
    let req = TransactionRequest::new(vec![Payment::without_memo(
        T::fvk_default_address(&dfvk).to_zcash_address(st.network()),
        Zatoshis::const_from_u64(50000),
    )])
    .unwrap();

    assert_matches!(
        st.spend(
            &input_selector,
            &change_strategy,
            account.usk(),
            req,
            OvkPolicy::Sender,
            ConfirmationsPolicy::MIN,
        ),
        Err(Error::InsufficientFunds { available, required })
            if available == Zatoshis::const_from_u64(51000)
            && required == Zatoshis::const_from_u64(60000)
    );

    // This request will succeed, spending a single dust input to pay the 10000
    // ZAT fee in addition to the 41000 ZAT output to the recipient
    let req = TransactionRequest::new(vec![Payment::without_memo(
        T::fvk_default_address(&dfvk).to_zcash_address(st.network()),
        Zatoshis::const_from_u64(41000),
    )])
    .unwrap();

    let txid = st
        .spend(
            &input_selector,
            &change_strategy,
            account.usk(),
            req,
            OvkPolicy::Sender,
            ConfirmationsPolicy::MIN,
        )
        .unwrap()[0];

    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);

    // TODO: send to an account so that we can check its balance.
    // We sent back to the same account so the amount_sent should be included
    // in the total balance.
    assert_eq!(
        st.get_total_balance(account_id),
        (total - Zatoshis::const_from_u64(10000)).unwrap()
    );
}

#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent<T: ShieldedPoolTester, Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    Dsf: DataStoreFactory,
    <<Dsf as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();
    let dfvk = T::test_account_fvk(&st);

    let uaddr = st
        .wallet()
        .get_last_generated_address_matching(
            account.id(),
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap();
    let taddr = uaddr
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    // Ensure that the wallet has at least one block
    let (h, _, _) = st.generate_next_block(
        &dfvk,
        AddressType::Internal,
        Zatoshis::const_from_u64(50000),
    );
    st.scan_cached_blocks(h, 1);

    let spent_outpoint = OutPoint::fake();
    let utxo = WalletTransparentOutput::from_parts(
        spent_outpoint.clone(),
        TxOut::new(Zatoshis::const_from_u64(100000), taddr.script().into()),
        Some(h),
        Some(account.id()),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();

    let res0 = st.wallet_mut().put_received_transparent_utxo(&utxo);
    assert_matches!(res0, Ok(_));

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);

    let spending_keys = SpendingKeys::from_unified_spending_key(account.usk().clone());
    let txids = st
        .shield_transparent_funds(
            &input_selector,
            &change_strategy,
            Zatoshis::from_u64(10000).unwrap(),
            &spending_keys,
            &[TransparentReceiver::from(*taddr)],
            account.id(),
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    assert_eq!(txids.len(), 1);
    let shielding_txid = *txids.first();

    assert!(
        !st.wallet()
            .transaction_data_requests()
            .unwrap()
            .contains(&TransactionDataRequest::GetStatus(shielding_txid)),
        "a wallet-owned shielded output makes the transaction observable by scanning",
    );

    let tx_summary = st.get_tx_from_history(shielding_txid).unwrap().unwrap();
    assert_eq!(tx_summary.spent_note_count(), 1);
    assert!(tx_summary.has_change());
    assert_eq!(tx_summary.received_note_count(), 0);
    assert_eq!(tx_summary.sent_note_count(), 0);
    assert!(tx_summary.is_shielding());

    // Generate and scan the block including the transaction
    let (h, _) = st.generate_next_block_including(shielding_txid);
    let scan_result = st.scan_cached_blocks(h, 1);

    // Ensure that the transaction metadata is still correct after the update produced by scanning.
    let tx_summary = st.get_tx_from_history(shielding_txid).unwrap().unwrap();
    assert_eq!(tx_summary.spent_note_count(), 1);
    assert!(tx_summary.has_change());
    assert_eq!(tx_summary.received_note_count(), 0);
    assert_eq!(tx_summary.sent_note_count(), 0);
    assert!(tx_summary.is_shielding());

    // Use `decrypt_and_store_transaction` for the side effect of creating enhancement requests for
    // the transparent inputs of the transaction.
    let tx = st
        .wallet()
        .get_transaction(*txids.first())
        .unwrap()
        .unwrap();
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), &tx, Some(h)).unwrap();

    // Verify that a transaction enhancement request for the received transaction was created
    let requests = st.wallet().transaction_data_requests().unwrap();
    assert!(
        requests.iter().any(|req| req
            == &TransactionDataRequest::Enhancement(TxId::from_bytes(*spent_outpoint.hash())))
    );

    // Now advance the chain by the pre-NU7 default expiry delta; even though a record for the transaction that created
    // `spent_outpoint` exists in the wallet database, the transaction can't be enhanced because
    // the outpoint was fake. Advancing the chain will cause the request for enhancement to expire.
    for _ in 0..BLOSSOM_DEFAULT_TX_EXPIRY_DELTA {
        st.generate_next_block(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10000),
        );
    }
    st.scan_cached_blocks(
        scan_result.scanned_range().end,
        usize::try_from(BLOSSOM_DEFAULT_TX_EXPIRY_DELTA).unwrap(),
    );

    // Simulate the situation where the enhancement request results in `TxidNotRecognized`
    st.wallet_mut()
        .set_transaction_status(
            TxId::from_bytes(*spent_outpoint.hash()),
            data_api::TransactionStatus::TxidNotRecognized,
        )
        .unwrap();

    // Verify that the transaction enhancement request for the invalid txid has been deleted.
    let requests = st.wallet().transaction_data_requests().unwrap();
    assert!(
        !requests.iter().any(|req| req
            == &TransactionDataRequest::Enhancement(TxId::from_bytes(*spent_outpoint.hash())))
    );
}

/// The value of the transparent UTXO that the `shield_transparent_to_pool` tests shield.
#[cfg(feature = "transparent-inputs")]
const SHIELD_TO_POOL_UTXO_VALUE: Zatoshis = Zatoshis::const_from_u64(100_000);

/// The value of the shielded note that the `shield_transparent_to_pool` tests mine before
/// shielding, so that the wallet has a scanned chain tip.
#[cfg(feature = "transparent-inputs")]
const SHIELD_TO_POOL_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(50_000);

/// The number of blocks for which the `shield_transparent_to_pool` tests lock inputs.
#[cfg(feature = "transparent-inputs")]
const SHIELD_TO_POOL_LOCK_BLOCKS: u32 = 10;

/// Builds a wallet on `network` whose account holds one mined shielded note of
/// [`SHIELD_TO_POOL_NOTE_VALUE`] in `T`'s pool and one transparent UTXO of
/// [`SHIELD_TO_POOL_UTXO_VALUE`] at its default transparent address, as the output
/// `OutPoint::fake()`. Returns the wallet, that address, and the height of the block both
/// were mined in.
#[cfg(feature = "transparent-inputs")]
fn wallet_with_shieldable_utxo<T, Dsf, C>(
    ds_factory: Dsf,
    cache: C,
    network: LocalNetwork,
) -> (
    TestDsl<TestScenario<T, C, Dsf>>,
    TransparentAddress,
    BlockHeight,
)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    C: TestCache,
{
    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<T>();

    let account_id = st.test_account().unwrap().id();
    let dfvk = T::test_account_fvk(&st);
    let taddr = *st
        .wallet()
        .get_last_generated_address_matching(
            account_id,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();

    let (h, _, _) = st.generate_next_block(&dfvk, AddressType::Internal, SHIELD_TO_POOL_NOTE_VALUE);
    st.scan_cached_blocks(h, 1);

    let utxo = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        TxOut::new(SHIELD_TO_POOL_UTXO_VALUE, taddr.script().into()),
        Some(h),
        Some(account_id),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    (st, taddr, h)
}

/// Records a transparent UTXO of `value` at `taddr`, received by `account_id` in the block at
/// `height`, as the only output of a fake transaction identified by `n`; returns its
/// outpoint.
#[cfg(feature = "transparent-inputs")]
fn receive_utxo<DbT>(
    wallet: &mut DbT,
    account_id: <DbT as WalletRead>::AccountId,
    taddr: TransparentAddress,
    value: Zatoshis,
    height: BlockHeight,
    n: u32,
) -> OutPoint
where
    DbT: WalletWrite,
    <DbT as WalletRead>::Error: std::fmt::Debug,
{
    receive_utxo_in_scope(
        wallet,
        account_id,
        taddr,
        TransparentKeyScope::EXTERNAL,
        value,
        height,
        n,
    )
}

/// Records a transparent UTXO as [`receive_utxo`] does, at an address of the given key scope.
#[cfg(feature = "transparent-inputs")]
fn receive_utxo_in_scope<DbT>(
    wallet: &mut DbT,
    account_id: <DbT as WalletRead>::AccountId,
    taddr: TransparentAddress,
    key_scope: TransparentKeyScope,
    value: Zatoshis,
    height: BlockHeight,
    n: u32,
) -> OutPoint
where
    DbT: WalletWrite,
    <DbT as WalletRead>::Error: std::fmt::Debug,
{
    let mut txid = [0xa5; 32];
    txid[..4].copy_from_slice(&n.to_le_bytes());
    let outpoint = OutPoint::new(txid, 0);
    let utxo = WalletTransparentOutput::from_parts(
        outpoint.clone(),
        TxOut::new(value, taddr.script().into()),
        Some(height),
        Some(account_id),
        Some(key_scope),
        None,
    )
    .unwrap();
    wallet.put_received_transparent_utxo(&utxo).unwrap();
    outpoint
}

/// Returns the outpoints of the transparent inputs the proposal spends.
#[cfg(feature = "transparent-inputs")]
fn proposal_outpoints<FeeRuleT, NoteRef>(
    proposal: &Proposal<FeeRuleT, NoteRef>,
) -> BTreeSet<OutPoint> {
    proposal
        .steps()
        .iter()
        .flat_map(|step| step.transparent_inputs())
        .map(|utxo| utxo.outpoint().clone())
        .collect()
}

/// Returns the total value the account holds in `pool`, according to `summary`.
#[cfg(feature = "transparent-inputs")]
fn pool_total<AccountId>(
    summary: &WalletSummary<AccountId>,
    account_id: AccountId,
    pool: ShieldedPool,
) -> Zatoshis
where
    AccountId: std::hash::Hash + Eq,
{
    let balance = summary.account_balances().get(&account_id).unwrap();
    match pool {
        ShieldedPool::Sapling => balance.sapling_balance().total(),
        ShieldedPool::Orchard => balance.orchard_balance().total(),
        ShieldedPool::Ironwood => balance.ironwood_balance().total(),
    }
}

/// Shields a transparent UTXO into `to_pool` end to end, and spends the result.
///
/// Proposes with `propose_shielding_to_pool`, checks that the whole value less the fee is a
/// single change note in `to_pool`, builds and mines the transaction, and checks that the
/// UTXO is spent and the note is in the wallet's `to_pool` balance. It then sends
/// everything in `to_pool` to an external transparent address, which spends the new note,
/// and checks that the pool is emptied. Ironwood is exercised on a network where NU6.3 is
/// active, every other pool on one where it is not.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
    to_pool: ShieldedPool,
) where
    Dsf: DataStoreFactory,
{
    let network = match to_pool {
        ShieldedPool::Ironwood => ironwood_active_network(),
        ShieldedPool::Sapling | ShieldedPool::Orchard => TestBuilder::<(), ()>::DEFAULT_NETWORK,
    };
    let (mut st, taddr, _) = wallet_with_shieldable_utxo::<T, _, _>(ds_factory, cache, network);
    let account = st.test_account().cloned().unwrap();
    let pool_total_before = pool_total(
        &st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap(),
        account.id(),
        to_pool,
    );

    let proposal = st
        .propose_shielding_to_pool(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[TransparentReceiver::from(taddr)],
            account.id(),
            to_pool,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            None,
        )
        .unwrap();

    assert_eq!(proposal.steps().len(), 1);
    let balance = proposal.steps().first().balance();
    let [change] = balance.proposed_change() else {
        panic!("expected a single change output");
    };
    assert_eq!(change.output_pool(), PoolType::Shielded(to_pool));
    let shielded_value = change.value();
    assert_eq!(
        Some(shielded_value),
        SHIELD_TO_POOL_UTXO_VALUE - balance.fee_required()
    );

    let txids = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap();
    assert_eq!(txids.len(), 1);
    let shielding_txid = *txids.first();

    let (h, _) = st.generate_next_block_including(shielding_txid);
    st.scan_cached_blocks(h, 1);

    let tx_summary = st.get_tx_from_history(shielding_txid).unwrap().unwrap();
    assert!(tx_summary.is_shielding());
    assert!(tx_summary.has_change());
    assert_eq!(tx_summary.sent_note_count(), 0);

    let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap();
    let account_balance = summary.account_balances().get(&account.id()).unwrap();
    assert_eq!(account_balance.unshielded_balance().total(), Zatoshis::ZERO);
    let pool_total_after_shielding = pool_total(
        &st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap(),
        account.id(),
        to_pool,
    );
    assert_eq!(
        Some(pool_total_after_shielding),
        pool_total_before + shielded_value
    );

    // Spend everything in `to_pool`, which includes the note the shielding created.
    let recipient = Address::Transparent(TransparentAddress::PublicKeyHash([0x5a; 20]))
        .to_zcash_address(st.network());
    let network = *st.network();
    let spend = crate::data_api::wallet::propose_send_max_transfer::<_, _, _, Infallible>(
        st.wallet_mut(),
        &network,
        account.id(),
        &[to_pool],
        &StandardFeeRule::Zip317,
        recipient,
        None,
        MaxSpendMode::Everything,
        ConfirmationsPolicy::MIN,
        &crate::data_api::wallet::input_selection::LockedInputPolicy::default(),
        MaxTransactionSize::default(),
        None,
    )
    .unwrap();
    let spend_step = spend.steps().first();
    let spent_value = spend_step
        .payment_pools()
        .keys()
        .map(|i| {
            spend_step.transaction_request().payments()[i]
                .amount()
                .unwrap()
        })
        .sum::<Option<Zatoshis>>()
        .unwrap();
    assert_eq!(
        Some(spent_value),
        pool_total_after_shielding - spend_step.balance().fee_required()
    );

    let txids = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &spend,
        )
        .unwrap();
    let (h, _) = st.generate_next_block_including(*txids.first());
    st.scan_cached_blocks(h, 1);

    assert_eq!(
        pool_total(
            &st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap(),
            account.id(),
            to_pool,
        ),
        Zatoshis::ZERO
    );
}

/// Checks that Sapling shielding succeeds immediately before NU8, and is rejected without
/// locking inputs at NU8 activation and afterward.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_follows_nu8_activation<Dsf, C>(
    ds_factory: impl Fn() -> Dsf,
    cache: impl Fn() -> C,
) where
    Dsf: DataStoreFactory,
    C: TestCache,
{
    let default_network = TestBuilder::<(), ()>::DEFAULT_NETWORK;
    let overwinter = default_network
        .activation_height(NetworkUpgrade::Overwinter)
        .expect("the default test network activates Overwinter");
    let sapling = default_network
        .activation_height(NetworkUpgrade::Sapling)
        .expect("the default test network activates Sapling");
    let network = LocalNetwork::new(&[
        (NetworkUpgrade::Overwinter, overwinter),
        (NetworkUpgrade::Sapling, sapling),
        (NetworkUpgrade::Blossom, sapling + 1),
        (NetworkUpgrade::Heartwood, sapling + 2),
        (NetworkUpgrade::Canopy, sapling + 3),
        (NetworkUpgrade::Nu5, sapling + 4),
        (NetworkUpgrade::Nu6, sapling + 5),
        (NetworkUpgrade::Nu6_1, sapling + 6),
        (NetworkUpgrade::Nu6_2, sapling + 7),
        (NetworkUpgrade::Nu6_3, sapling + 8),
        (NetworkUpgrade::Nu7, sapling + 9),
        (NetworkUpgrade::Nu8, sapling + 11),
    ])
    .expect("the activation heights are in activation order");
    let nu8 = network.activation_height(NetworkUpgrade::Nu8).unwrap();
    for target in [nu8 - 1, nu8, nu8 + 1] {
        let (mut st, taddr, h) = wallet_with_shieldable_utxo::<
            super::sapling::SaplingPoolTester,
            _,
            _,
        >(ds_factory(), cache(), network);
        st.generate_and_scan_empty_blocks(usize::try_from(target - (h + 1)).unwrap());
        let account = st.test_account().cloned().unwrap();
        let lock = crate::data_api::locking::LockRequest::new(
            crate::data_api::locking::LockOwner::new([0x13; 32]),
            SHIELD_TO_POOL_LOCK_BLOCKS,
        );
        let result = st.propose_shielding_to_pool(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[TransparentReceiver::from(taddr)],
            account.id(),
            ShieldedPool::Sapling,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            Some(lock),
        );
        if target < nu8 {
            let proposal = result.unwrap();
            assert_eq!(BlockHeight::from(proposal.min_target_height()), target);
            assert_eq!(
                proposal_outpoints(&proposal),
                BTreeSet::from([OutPoint::fake()])
            );
            let [change] = proposal.steps().first().balance().proposed_change() else {
                panic!("expected a single change output");
            };
            assert_eq!(change.output_pool(), PoolType::SAPLING);
            assert!(change.value() > Zatoshis::ZERO);
            st.create_proposed_transactions::<Infallible, _, Infallible, _>(
                account.usk(),
                OvkPolicy::Sender,
                &proposal,
            )
            .unwrap();
        } else {
            assert_matches!(
                result,
                Err(Error::Proposal(ProposalError::ShieldingPoolUnavailable(
                    ShieldedPool::Sapling
                )))
            );
            assert!(
                crate::data_api::OutputLockStore::get_locked_outputs(st.wallet(), account.id())
                    .unwrap()
                    .is_empty()
            );
        }
    }
}

/// Checks that `propose_shielding_to_pool` rejects a pool that cannot accept value at the
/// target height before NU5, and permits an Orchard transaction at NU5 activation.
#[cfg(all(feature = "transparent-inputs", feature = "orchard"))]
pub fn shield_transparent_to_pool_follows_nu5_activation<Dsf, C>(
    ds_factory: impl Fn() -> Dsf,
    cache: impl Fn() -> C,
) where
    Dsf: DataStoreFactory,
    C: TestCache,
{
    let default_network = TestBuilder::<(), ()>::DEFAULT_NETWORK;
    let overwinter = default_network
        .activation_height(NetworkUpgrade::Overwinter)
        .expect("the default test network activates Overwinter");
    let sapling = default_network
        .activation_height(NetworkUpgrade::Sapling)
        .expect("the default test network activates Sapling");
    let target = sapling + 1;
    for nu5 in [target + 1, target] {
        // Every upgrade from Sapling through Canopy activates at the default Sapling height.
        let network = LocalNetwork::new(&[
            (NetworkUpgrade::Overwinter, overwinter),
            (NetworkUpgrade::Canopy, sapling),
            (NetworkUpgrade::Nu5, nu5),
        ])
        .expect("the activation heights are in activation order");
        // The funding note is Sapling, which is active before NU5.
        let (mut st, taddr, _) = wallet_with_shieldable_utxo::<
            super::sapling::SaplingPoolTester,
            _,
            _,
        >(ds_factory(), cache(), network);
        let account = st.test_account().cloned().unwrap();
        let lock = crate::data_api::locking::LockRequest::new(
            crate::data_api::locking::LockOwner::new([0x12; 32]),
            SHIELD_TO_POOL_LOCK_BLOCKS,
        );
        let result = st.propose_shielding_to_pool(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[TransparentReceiver::from(taddr)],
            account.id(),
            ShieldedPool::Orchard,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            Some(lock),
        );
        if nu5 > target {
            assert_matches!(
                result,
                Err(Error::Proposal(ProposalError::ShieldingPoolUnavailable(
                    ShieldedPool::Orchard
                )))
            );
            assert!(
                crate::data_api::OutputLockStore::get_locked_outputs(st.wallet(), account.id())
                    .unwrap()
                    .is_empty()
            );
        } else {
            let proposal = result.unwrap();
            assert_eq!(BlockHeight::from(proposal.min_target_height()), nu5);
            assert_eq!(
                proposal.steps().first().balance().proposed_change()[0].output_pool(),
                PoolType::ORCHARD
            );
            st.create_proposed_transactions::<Infallible, _, Infallible, _>(
                account.usk(),
                OvkPolicy::Sender,
                &proposal,
            )
            .unwrap();
        }
    }
}

/// Checks that `propose_shielding_to_pool` rejects a pool that cannot accept value at the
/// target height (the Ironwood pool before NU6.3 activation, and the Orchard pool after it)
/// without locking the inputs it selected, and accepts the pool that can.
///
/// Each case builds a fresh wallet from `ds_factory` and `cache`.
#[cfg(all(feature = "transparent-inputs", feature = "orchard"))]
pub fn shield_transparent_to_pool_follows_ironwood_activation<T: ShieldedPoolTester, Dsf, C>(
    ds_factory: impl Fn() -> Dsf,
    cache: impl Fn() -> C,
) where
    Dsf: DataStoreFactory,
    C: TestCache,
{
    // The wallet's single block is mined at the Sapling activation height, so every proposal
    // targets the next height. NU6.3 activating exactly at that target height makes the target
    // the first Ironwood block; activating one block later leaves it the last Orchard block.
    let sapling_activation = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activation_height(NetworkUpgrade::Sapling)
        .expect("the default test network activates Sapling");
    let target = sapling_activation + 1;
    // Every upgrade from NU6 through NU6.2 activates at the Sapling activation height, as on
    // `ironwood_active_network`.
    let nu6_3_at = |height| {
        TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_2, sapling_activation)
            .and_then(|network| network.activating_through(NetworkUpgrade::Nu6_3, height))
            .expect("the activation heights are in activation order")
    };

    for (network, to_pool, accepted) in [
        (
            TestBuilder::<(), ()>::DEFAULT_NETWORK,
            ShieldedPool::Ironwood,
            false,
        ),
        (
            TestBuilder::<(), ()>::DEFAULT_NETWORK,
            ShieldedPool::Orchard,
            true,
        ),
        (ironwood_active_network(), ShieldedPool::Orchard, false),
        (ironwood_active_network(), ShieldedPool::Ironwood, true),
        (nu6_3_at(target), ShieldedPool::Orchard, false),
        (nu6_3_at(target), ShieldedPool::Ironwood, true),
        (nu6_3_at(target + 1), ShieldedPool::Orchard, true),
        (nu6_3_at(target + 1), ShieldedPool::Ironwood, false),
    ] {
        let (mut st, taddr, _) =
            wallet_with_shieldable_utxo::<T, _, _>(ds_factory(), cache(), network);
        let account_id = st.test_account().unwrap().id();
        let lock = crate::data_api::locking::LockRequest::new(
            crate::data_api::locking::LockOwner::new([0x11; 32]),
            SHIELD_TO_POOL_LOCK_BLOCKS,
        );

        let result = st.propose_shielding_to_pool(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[TransparentReceiver::from(taddr)],
            account_id,
            to_pool,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            Some(lock),
        );

        if accepted {
            let proposal = result.unwrap();
            assert_eq!(BlockHeight::from(proposal.min_target_height()), target);
            let change = proposal.steps().first().balance().proposed_change();
            assert!(
                change
                    .iter()
                    .all(|c| c.output_pool() == PoolType::Shielded(to_pool))
            );
        } else {
            assert_matches!(
                result,
                Err(Error::Proposal(ProposalError::ShieldingPoolUnavailable(pool)))
                    if pool == to_pool
            );
            // The rejected proposal locked nothing: the UTXO is still available to a
            // shielding that can succeed.
            st.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(taddr)],
                account_id,
                ShieldedPool::Sapling,
                MaxSpendMode::Everything,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                Some(lock),
            )
            .unwrap();
        }
    }
}

/// Checks that `propose_shielding_to_pool` consolidates every UTXO at every source address
/// into a single note, and leaves UTXOs at other addresses of the account untouched, also
/// under [`MaxSpendMode::Everything`].
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_consolidates_source_addresses<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, taddr1, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account = st.test_account().cloned().unwrap();
    let mut next_taddrs = (0..2).map(|_| {
        *st.wallet_mut()
            .get_next_available_address(
                account.id(),
                UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
            )
            .unwrap()
            .unwrap()
            .0
            .transparent()
            .and_then(TransparentReceiver::legacy)
            .unwrap()
    });
    let taddr2 = next_taddrs.next().unwrap();
    let taddr3 = next_taddrs.next().unwrap();
    drop(next_taddrs);

    let value1 = Zatoshis::const_from_u64(30_000);
    let value2 = Zatoshis::const_from_u64(40_000);
    let untouched_value = Zatoshis::const_from_u64(50_000);
    let second_at_1 = receive_utxo(st.wallet_mut(), account.id(), taddr1, value1, h, 1);
    let first_at_2 = receive_utxo(st.wallet_mut(), account.id(), taddr2, value2, h, 2);
    let untouched = receive_utxo(st.wallet_mut(), account.id(), taddr3, untouched_value, h, 3);

    let proposal = st
        .propose_shielding_to_pool(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[
                TransparentReceiver::from(taddr1),
                TransparentReceiver::from(taddr2),
            ],
            account.id(),
            T::SHIELDED_PROTOCOL,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            None,
        )
        .unwrap();

    let spent = proposal_outpoints(&proposal);
    assert_eq!(
        spent,
        BTreeSet::from([OutPoint::fake(), second_at_1, first_at_2])
    );
    assert!(!spent.contains(&untouched));
    let balance = proposal.steps().first().balance();
    let [change] = balance.proposed_change() else {
        panic!("expected a single change output");
    };
    let input_total = (SHIELD_TO_POOL_UTXO_VALUE + value1 + value2).unwrap();
    assert_eq!(Some(change.value()), input_total - balance.fee_required());

    let txids = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap();
    let (h, _) = st.generate_next_block_including(*txids.first());
    st.scan_cached_blocks(h, 1);

    let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap();
    let account_balance = summary.account_balances().get(&account.id()).unwrap();
    assert_eq!(
        account_balance.unshielded_balance().total(),
        untouched_value
    );
}

/// Checks how `propose_shielding_to_pool` treats a small balance: `shielding_threshold` is
/// compared with the total value of the selected inputs, and a UTXO worth no more than the fee
/// to spend it is neither spent nor counted by [`MaxSpendMode::Everything`], because the wallet
/// does not consider it spendable.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_threshold_and_dust<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account_id = st.test_account().unwrap().id();
    macro_rules! propose {
        ($threshold:expr, $mode:expr) => {
            st.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                $threshold,
                &[TransparentReceiver::from(taddr)],
                account_id,
                T::SHIELDED_PROTOCOL,
                $mode,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
        };
    }

    propose!(SHIELD_TO_POOL_UTXO_VALUE, MaxSpendMode::Everything).unwrap();
    let above_threshold = (SHIELD_TO_POOL_UTXO_VALUE + Zatoshis::const_from_u64(1)).unwrap();
    assert_matches!(
        propose!(above_threshold, MaxSpendMode::Everything),
        Err(Error::InsufficientFunds { available, required })
            if available == SHIELD_TO_POOL_UTXO_VALUE && required == above_threshold
    );

    // Worth less than the ZIP 317 marginal fee its input would add.
    let dust_value = Zatoshis::const_from_u64(1_000);
    let dust = receive_utxo(st.wallet_mut(), account_id, taddr, dust_value, h, 1);

    for mode in [MaxSpendMode::MaxSpendable, MaxSpendMode::Everything] {
        let proposal = propose!(Zatoshis::ZERO, mode).unwrap();
        let spent = proposal_outpoints(&proposal);
        assert_eq!(spent, BTreeSet::from([OutPoint::fake()]));
        assert!(!spent.contains(&dust));
    }
}

/// Checks that [`MaxSpendMode::Everything`] counts the UTXOs that `propose_shielding_to_pool`
/// skips because another proposal locked them or because they lack the confirmations the
/// policy requires, while [`MaxSpendMode::MaxSpendable`] shields the rest.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_counts_locked_and_unconfirmed<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account_id = st.test_account().unwrap().id();
    let dfvk = T::test_account_fvk(&st);
    // Two confirmations, with no zero-confirmation shielding: a UTXO mined in the chain tip's
    // block has one confirmation and is not eligible.
    let two_confirmations = ConfirmationsPolicy::new_symmetrical_unchecked(2, false);
    macro_rules! propose {
        ($mode:expr, $confirmations_policy:expr, $lock_inputs:expr) => {
            st.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(taddr)],
                account_id,
                T::SHIELDED_PROTOCOL,
                $mode,
                $confirmations_policy,
                CoinbaseFilter::AllTransparentOutputs,
                $lock_inputs,
            )
        };
    }

    // Another proposal locks the UTXO the wallet was built with.
    let lock = crate::data_api::locking::LockRequest::new(
        crate::data_api::locking::LockOwner::new([0x22; 32]),
        SHIELD_TO_POOL_LOCK_BLOCKS,
    );
    propose!(
        MaxSpendMode::MaxSpendable,
        ConfirmationsPolicy::MIN,
        Some(lock)
    )
    .unwrap();

    let confirmed_value = Zatoshis::const_from_u64(60_000);
    let confirmed = receive_utxo(st.wallet_mut(), account_id, taddr, confirmed_value, h, 1);
    let (tip, _, _) =
        st.generate_next_block(&dfvk, AddressType::Internal, SHIELD_TO_POOL_NOTE_VALUE);
    st.scan_cached_blocks(tip, 1);
    let unconfirmed_value = Zatoshis::const_from_u64(70_000);
    receive_utxo(
        st.wallet_mut(),
        account_id,
        taddr,
        unconfirmed_value,
        tip,
        2,
    );

    let proposal = propose!(MaxSpendMode::MaxSpendable, two_confirmations, None).unwrap();
    assert_eq!(proposal_outpoints(&proposal), BTreeSet::from([confirmed]));

    let left = (SHIELD_TO_POOL_UTXO_VALUE + unconfirmed_value).unwrap();
    assert_matches!(
        propose!(MaxSpendMode::Everything, two_confirmations, None),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
            if value_left == left
    );
}

/// Checks that `propose_shielding_to_pool` spends at most as many UTXOs as fit the input
/// selector's share of a block, keeping the most valuable, and that
/// [`MaxSpendMode::Everything`] reports the rest.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_input_cap<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    const BLOCK_SPACE_PERCENT: u32 = 1;

    let (mut st, taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );

    // The cap for the version of the shielding transaction, which sets no proposed version.
    let max_inputs = u32::try_from(
        crate::data_api::wallet::input_selection::shielding_max_inputs(
            crate::data_api::wallet::input_selection::transparent_input_bytes(
                BLOCK_SPACE_PERCENT,
                MaxTransactionSize::default(),
            ),
            TxVersion::suggested_for_height(st.network(), h),
        ),
    )
    .unwrap();
    let account_id = st.test_account().unwrap().id();

    // `max_inputs` further UTXOs, so that one more than the cap is available. The least
    // valuable is the one left unspent.
    let smallest_value = Zatoshis::const_from_u64(20_000);
    let mut outpoints = vec![];
    for n in 1..=max_inputs {
        let value = (smallest_value + Zatoshis::from_u64(u64::from(n - 1)).unwrap()).unwrap();
        outpoints.push(receive_utxo(
            st.wallet_mut(),
            account_id,
            taddr,
            value,
            h,
            n,
        ));
    }
    let smallest = outpoints.first().unwrap().clone();

    let input_selector =
        GreedyInputSelector::new().with_shielding_block_space_percent(BLOCK_SPACE_PERCENT);
    macro_rules! propose {
        ($mode:expr) => {
            st.propose_shielding_to_pool(
                &input_selector,
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(taddr)],
                account_id,
                T::SHIELDED_PROTOCOL,
                $mode,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
        };
    }

    let proposal = propose!(MaxSpendMode::MaxSpendable).unwrap();
    let spent = proposal_outpoints(&proposal);
    assert_eq!(spent.len(), usize::try_from(max_inputs).unwrap());
    assert!(!spent.contains(&smallest));

    assert_matches!(
        propose!(MaxSpendMode::Everything),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
            if value_left == smallest_value
    );
}

/// Checks that `propose_shielding_to_pool` refuses a source address at which another account
/// of the wallet received funds, rather than shielding them into `account`.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_rejects_foreign_source<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account_id = st.test_account().unwrap().id();

    // Born at the chain tip, so that importing it does not require a rescan.
    let birthday = AccountBirthday::from_parts(
        st.latest_cached_block().unwrap().chain_state().clone(),
        None,
    );
    let other_usk =
        UnifiedSpendingKey::from_seed(st.network(), &[0x2d; 32], zip32::AccountId::ZERO).unwrap();
    let other_id = st
        .wallet_mut()
        .import_account_ufvk(
            "other",
            &other_usk.to_unified_full_viewing_key(),
            &birthday,
            crate::data_api::AccountPurpose::ViewOnly,
            None,
        )
        .unwrap()
        .id();
    let foreign_taddr = *st
        .wallet()
        .get_last_generated_address_matching(
            other_id,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();
    receive_utxo(
        st.wallet_mut(),
        other_id,
        foreign_taddr,
        Zatoshis::const_from_u64(80_000),
        h,
        1,
    );

    macro_rules! propose {
        ($from_addrs:expr) => {
            st.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                $from_addrs,
                account_id,
                T::SHIELDED_PROTOCOL,
                MaxSpendMode::Everything,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
        };
    }

    for from_addrs in [
        &[
            TransparentReceiver::from(taddr),
            TransparentReceiver::from(foreign_taddr),
        ][..],
        &[TransparentReceiver::from(foreign_taddr)][..],
    ] {
        assert_matches!(
            propose!(from_addrs),
            Err(Error::Proposal(ProposalError::ShieldingSourceNotOwned(address)))
                if address == foreign_taddr.into(),
            "from {from_addrs:?}"
        );
    }
    assert_eq!(
        proposal_outpoints(&propose!(&[TransparentReceiver::from(taddr)]).unwrap()),
        BTreeSet::from([OutPoint::fake()])
    );
}

/// Checks the ownership check that `propose_shielding_to_pool` applies after selection, to the
/// inputs that its first read of the source addresses did not contain, as when a UTXO is
/// recorded between that read and selection.
///
/// A proposal spending another account's UTXO, which `propose_shielding` builds without any
/// ownership check, is rejected unless that UTXO was among the outputs already checked, and a
/// proposal spending only the account's own UTXOs passes whether or not they were.
/// With `test-dependencies`, a saved candidate read also exercises this check through the
/// public proposal function, without locking any rejected inputs.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_checks_inputs_selected_after_read<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account_id = st.test_account().unwrap().id();

    // Born at the chain tip, so that importing it does not require a rescan.
    let birthday = AccountBirthday::from_parts(
        st.latest_cached_block().unwrap().chain_state().clone(),
        None,
    );
    let other_usk =
        UnifiedSpendingKey::from_seed(st.network(), &[0x4d; 32], zip32::AccountId::ZERO).unwrap();
    let other_id = st
        .wallet_mut()
        .import_account_ufvk(
            "other",
            &other_usk.to_unified_full_viewing_key(),
            &birthday,
            crate::data_api::AccountPurpose::ViewOnly,
            None,
        )
        .unwrap()
        .id();
    let foreign_taddr = *st
        .wallet()
        .get_last_generated_address_matching(
            other_id,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();
    let foreign = receive_utxo(
        st.wallet_mut(),
        other_id,
        foreign_taddr,
        Zatoshis::const_from_u64(80_000),
        h,
        1,
    );

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let mut proposals = vec![];
    for from_addr in [taddr, foreign_taddr] {
        proposals.push(
            st.propose_shielding(
                &GreedyInputSelector::new(),
                &change_strategy,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(from_addr)],
                account_id,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
            )
            .unwrap(),
        );
    }
    let [own_proposal, foreign_proposal] = &proposals[..] else {
        unreachable!("one proposal per address");
    };
    assert_eq!(
        proposal_outpoints(foreign_proposal),
        BTreeSet::from([foreign.clone()])
    );

    let target_height = foreign_proposal.min_target_height();
    macro_rules! check {
        ($proposal:expr, $candidates:expr) => {
            crate::data_api::wallet::check_shielding_inputs_owned::<
                _,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
            >(
                st.wallet(),
                $candidates,
                $proposal
                    .steps()
                    .iter()
                    .flat_map(|step| step.transparent_inputs()),
                &account_id,
                target_height,
            )
        };
    }

    let own = st
        .wallet()
        .get_unspent_transparent_output(&OutPoint::fake(), target_height)
        .unwrap()
        .unwrap();
    assert_matches!(check!(own_proposal, &[]), Ok(()));
    assert_matches!(check!(own_proposal, &[own]), Ok(()));
    assert_matches!(
        check!(foreign_proposal, &[]),
        Err(Error::Proposal(ProposalError::ShieldingSourceNotOwned(address)))
            if address == foreign_taddr.into()
    );
    let foreign_input = &foreign_proposal.steps().first().transparent_inputs()[0];
    let unknown_owner = WalletTransparentOutput::from_parts(
        foreign,
        foreign_input.txout().clone(),
        foreign_input.mined_height(),
        None,
        foreign_input.recipient_key_scope(),
        None,
    )
    .unwrap();
    assert_matches!(
        check!(foreign_proposal, &[unknown_owner]),
        Err(Error::Proposal(ProposalError::ShieldingSourceNotOwned(address)))
            if address == foreign_taddr.into()
    );

    #[cfg(feature = "test-dependencies")]
    {
        let network = *st.network();
        let own_snapshot = st
            .wallet()
            .get_spendable_transparent_outputs_for_addresses(
                &[taddr.into()],
                target_height,
                ConfirmationsPolicy::MIN,
                SpendPurpose::Shielding,
                CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Unfiltered,
            )
            .unwrap();
        // Replay the candidate read from before the foreign output became visible. The
        // selector and the post-selection lookup read the current wallet, including it.
        let mut wallet = shielding::InputSnapshots::new(st.wallet_mut(), [own_snapshot]);
        let lock = crate::data_api::locking::LockRequest::new(
            crate::data_api::locking::LockOwner::new([0x31; 32]),
            SHIELD_TO_POOL_LOCK_BLOCKS,
        );
        assert_matches!(
            crate::data_api::wallet::propose_shielding_to_pool::<_, _, _, Infallible>(
                &mut wallet,
                &network,
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(taddr), TransparentReceiver::from(foreign_taddr)],
                account_id,
                T::SHIELDED_PROTOCOL,
                MaxSpendMode::MaxSpendable,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                MaxTransactionSize::default(),
                Some(lock),
            ),
            Err(Error::Proposal(ProposalError::ShieldingSourceNotOwned(address)))
                if address == foreign_taddr.into()
        );
        wallet.assert_snapshots_consumed();
        for account in [account_id, other_id] {
            assert!(
                crate::data_api::OutputLockStore::get_locked_outputs(&wallet, account)
                    .unwrap()
                    .is_empty()
            );
        }
    }
}

/// Checks the completeness check that `propose_shielding_to_pool` applies under
/// [`MaxSpendMode::Everything`] after selection, against the inputs the proposal actually
/// spends, as when another proposal locks an output between the first read of the source
/// addresses and selection.
///
/// A proposal that leaves out an output read at the source addresses is reported with the
/// output's value, and one that spends every output is not. A dust output that the proposal
/// leaves out is not counted.
/// With `test-dependencies`, saved unlocked reads also exercise the public proposal function
/// against an output locked before final selection, without locking the remaining inputs.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_checks_everything_against_spent_inputs<
    T: ShieldedPoolTester,
    Dsf,
>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, taddr_a, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account_id = st.test_account().unwrap().id();
    let taddr_b = next_external_taddr(st.wallet_mut(), account_id);
    let value_b = Zatoshis::const_from_u64(70_000);
    receive_utxo(st.wallet_mut(), account_id, taddr_b, value_b, h, 1);

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let mut proposals = vec![];
    for from_addrs in [
        &[TransparentReceiver::from(taddr_a)][..],
        &[
            TransparentReceiver::from(taddr_a),
            TransparentReceiver::from(taddr_b),
        ][..],
    ] {
        proposals.push(
            st.propose_shielding(
                &GreedyInputSelector::new(),
                &change_strategy,
                Zatoshis::ZERO,
                from_addrs,
                account_id,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
            )
            .unwrap(),
        );
    }
    let [partial, complete] = &proposals[..] else {
        unreachable!("one proposal per source list");
    };
    let target_height = complete.min_target_height();

    // An output at the second address that no proposal spends, worth more than the standard
    // marginal fee, so that the wallet returns it, but no more than the marginal fee of a fee
    // rule charging more, under which it is dust.
    let dust_value = (marginal_fee(st.network(), target_height.into())
        + Zatoshis::const_from_u64(1_000))
    .unwrap();
    let fee_rule_marginal_fee = dust_value;
    receive_utxo(st.wallet_mut(), account_id, taddr_b, dust_value, h, 2);
    let candidates = st
        .wallet()
        .get_spendable_transparent_outputs_for_addresses(
            &[taddr_a.into(), taddr_b.into()],
            target_height,
            ConfirmationsPolicy::MIN,
            SpendPurpose::Shielding,
            CoinbaseFilter::AllTransparentOutputs,
            crate::data_api::locking::LockFilter::Unfiltered,
        )
        .unwrap();
    macro_rules! check {
        ($proposal:expr) => {{
            let spent = $proposal
                .steps()
                .iter()
                .flat_map(|step| step.transparent_inputs());
            crate::data_api::wallet::check_shielding_complete::<
                _,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
                Infallible,
            >(&candidates, spent, |utxo| {
                Ok(utxo.value() > fee_rule_marginal_fee)
            })
        }};
    }

    assert_matches!(
        check!(partial),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
            if value_left == value_b
    );
    assert_eq!(candidates.len(), 3);
    assert_matches!(check!(complete), Ok(()));

    #[cfg(feature = "test-dependencies")]
    {
        let network = *st.network();
        let outpoint_b = candidates
            .iter()
            .find(|utxo| *utxo.recipient_address() == taddr_b && utxo.value() == value_b)
            .unwrap()
            .outpoint();
        let locked = crate::wallet::OutputRef::new(
            TxId::from_bytes(*outpoint_b.hash()),
            PoolType::LEGACY_TRANSPARENT,
            outpoint_b.n(),
        );
        crate::data_api::OutputLockStore::lock_outputs(
            st.wallet_mut(),
            std::slice::from_ref(&locked),
            crate::data_api::locking::LockOwner::new([0x32; 32]),
            BlockHeight::from(target_height) + SHIELD_TO_POOL_LOCK_BLOCKS,
        )
        .unwrap();
        // Both the candidate read and Everything's precheck see the saved unlocked state.
        // Final selection reads the real database, where B is now locked by another owner.
        let mut wallet =
            shielding::InputSnapshots::new(st.wallet_mut(), [candidates.clone(), candidates]);
        let lock = crate::data_api::locking::LockRequest::new(
            crate::data_api::locking::LockOwner::new([0x33; 32]),
            SHIELD_TO_POOL_LOCK_BLOCKS,
        );
        assert_matches!(
            crate::data_api::wallet::propose_shielding_to_pool::<_, _, _, Infallible>(
                &mut wallet,
                &network,
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(taddr_a), TransparentReceiver::from(taddr_b)],
                account_id,
                T::SHIELDED_PROTOCOL,
                MaxSpendMode::Everything,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                MaxTransactionSize::default(),
                Some(lock),
            ),
            Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
                if value_left == value_b
        );
        wallet.assert_snapshots_consumed();
        assert_eq!(
            crate::data_api::OutputLockStore::get_locked_outputs(&wallet, account_id).unwrap(),
            vec![locked],
        );
    }
}

/// Checks that [`MaxSpendMode::Everything`] reports a coinbase output at a source address that
/// has not reached maturity, as it does an output that lacks confirmations, and spends it once
/// it has matured. [`MaxSpendMode::MaxSpendable`] leaves the immature output unspent, and an
/// output filter that does not admit coinbase outputs does not count it.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_counts_immature_coinbase<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, taddr, _) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account_id = st.test_account().unwrap().id();

    let coinbase_value = Zatoshis::const_from_u64(60_000);
    let coinbase_tx = super::transparent::fake_transparent_coinbase_tx(0, coinbase_value, &taddr);
    let coinbase = OutPoint::new(*coinbase_tx.txid().as_ref(), 0);
    let (h, _) = st.generate_next_block_from_tx(0, &coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &coinbase_tx, Some(h)).unwrap();

    macro_rules! propose {
        ($mode:expr, $output_filter:expr) => {
            st.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(taddr)],
                account_id,
                T::SHIELDED_PROTOCOL,
                $mode,
                ConfirmationsPolicy::MIN,
                $output_filter,
                None,
            )
        };
    }

    assert_matches!(
        propose!(MaxSpendMode::Everything, CoinbaseFilter::AllTransparentOutputs),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
            if value_left == coinbase_value
    );
    for (mode, output_filter) in [
        (
            MaxSpendMode::MaxSpendable,
            CoinbaseFilter::AllTransparentOutputs,
        ),
        (MaxSpendMode::Everything, CoinbaseFilter::NonCoinbaseOnly),
    ] {
        assert_eq!(
            proposal_outpoints(&propose!(mode, output_filter).unwrap()),
            BTreeSet::from([OutPoint::fake()]),
            "{mode:?} with {output_filter:?}"
        );
    }

    for _ in 0..COINBASE_MATURITY_BLOCKS {
        st.generate_empty_block();
    }
    st.scan_cached_blocks(h + 1, COINBASE_MATURITY_BLOCKS as usize);
    assert_eq!(
        proposal_outpoints(
            &propose!(
                MaxSpendMode::Everything,
                CoinbaseFilter::AllTransparentOutputs
            )
            .unwrap()
        ),
        BTreeSet::from([OutPoint::fake(), coinbase])
    );
}

/// Checks that `propose_shielding_to_pool` rejects a pool in which the account has no
/// receiver, rather than shielding into another pool: an account imported from a viewing
/// key with transparent and Sapling components cannot shield into the Orchard pool, but can
/// shield into the Sapling pool, and an account imported from a viewing key with only a
/// transparent component cannot shield into any pool.
#[cfg(all(feature = "transparent-inputs", feature = "orchard"))]
pub fn shield_transparent_to_pool_without_receiver_fails<Dsf, C>(ds_factory: Dsf, cache: C)
where
    Dsf: DataStoreFactory,
    C: TestCache,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .build();

    let birthday = AccountBirthday::from_parts(
        ChainState::empty(st.sapling_activation_height() - 1, BlockHash([0; 32])),
        None,
    );
    let usk =
        UnifiedSpendingKey::from_seed(st.network(), &[0x2c; 32], zip32::AccountId::ZERO).unwrap();
    let full_ufvk = usk.to_unified_full_viewing_key();
    let ufvk = zcash_keys::keys::UnifiedFullViewingKey::new(
        full_ufvk.p2pkh().cloned(),
        full_ufvk.sapling().cloned(),
        None,
    )
    .unwrap();
    let account_id = st
        .wallet_mut()
        .import_account_ufvk(
            "no orchard",
            &ufvk,
            &birthday,
            crate::data_api::AccountPurpose::Spending { derivation: None },
            None,
        )
        .unwrap()
        .id();

    let dfvk = ufvk.sapling().unwrap().clone();
    let (h, _, _) = st.generate_next_block(&dfvk, AddressType::Internal, SHIELD_TO_POOL_NOTE_VALUE);
    st.scan_cached_blocks(h, 1);

    let taddr = *st
        .wallet()
        .get_last_generated_address_matching(
            account_id,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();
    let utxo = WalletTransparentOutput::from_parts(
        OutPoint::fake(),
        TxOut::new(SHIELD_TO_POOL_UTXO_VALUE, taddr.script().into()),
        Some(h),
        Some(account_id),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    let mut propose = |to_pool| {
        st.propose_shielding_to_pool(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[TransparentReceiver::from(taddr)],
            account_id,
            to_pool,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            None,
        )
    };

    assert_matches!(
        propose(ShieldedPool::Orchard),
        Err(Error::Proposal(ProposalError::ShieldingPoolUnavailable(
            ShieldedPool::Orchard
        )))
    );
    let proposal = propose(ShieldedPool::Sapling).unwrap();
    assert!(
        proposal
            .steps()
            .first()
            .balance()
            .proposed_change()
            .iter()
            .all(|c| c.output_pool() == PoolType::Shielded(ShieldedPool::Sapling))
    );

    // Born at the chain tip, so that importing it does not require a rescan.
    let birthday = AccountBirthday::from_parts(
        st.latest_cached_block().unwrap().chain_state().clone(),
        None,
    );
    let transparent_usk =
        UnifiedSpendingKey::from_seed(st.network(), &[0x2e; 32], zip32::AccountId::ZERO).unwrap();
    let transparent_ufvk = zcash_keys::keys::UnifiedFullViewingKey::new(
        transparent_usk
            .to_unified_full_viewing_key()
            .p2pkh()
            .cloned(),
        None,
        None,
    )
    .unwrap();
    let transparent_id = st
        .wallet_mut()
        .import_account_ufvk(
            "transparent only",
            &transparent_ufvk,
            &birthday,
            crate::data_api::AccountPurpose::Spending { derivation: None },
            None,
        )
        .unwrap()
        .id();
    let transparent_taddr = *st
        .wallet()
        .get_last_generated_address_matching(
            transparent_id,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap();
    receive_utxo(
        st.wallet_mut(),
        transparent_id,
        transparent_taddr,
        SHIELD_TO_POOL_UTXO_VALUE,
        h,
        1,
    );
    for to_pool in [ShieldedPool::Sapling, ShieldedPool::Orchard] {
        assert_matches!(
            st.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(transparent_taddr)],
                transparent_id,
                to_pool,
                MaxSpendMode::Everything,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            ),
            Err(Error::Proposal(ProposalError::ShieldingPoolUnavailable(pool)))
                if pool == to_pool,
            "{to_pool:?}"
        );
    }
}

/// Shields transparent UTXOs into `to_pool` through the PCZT flow, as a hardware wallet
/// such as Keystone would: the proposal from `propose_shielding_to_pool` becomes a PCZT,
/// which is proven and signed out of band, then extracted, stored, mined and scanned.
///
/// The UTXOs are at three addresses of different derivation paths (two external, one
/// internal), so the signer must sign each input with the key of the receiver it spends from.
///
/// Checks that the PCZT carries the change output in the bundle of `to_pool` and in no
/// other, that the extracted transaction spends exactly the proposed UTXOs, and that the
/// wallet then holds the shielded value in `to_pool` and nothing transparent. Ironwood is
/// exercised on a network where NU6.3 is active, every other pool on one where it is not.
#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
pub fn shield_transparent_to_pool_via_pczt<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
    to_pool: ShieldedPool,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: serde::Serialize + serde::de::DeserializeOwned,
{
    let network = match to_pool {
        ShieldedPool::Ironwood => ironwood_active_network(),
        ShieldedPool::Sapling | ShieldedPool::Orchard => TestBuilder::<(), ()>::DEFAULT_NETWORK,
    };
    // A PCZT with Sapling outputs requires ZIP 212 to be enforced, so the wallet's birthday
    // is past the end of its grace period.
    let mut st = TestBuilder::new()
        .with_network(network)
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_initial_chain_state(|_, network| {
            let birthday_height = std::cmp::max(
                network.activation_height(NetworkUpgrade::Nu5).unwrap(),
                network.activation_height(NetworkUpgrade::Canopy).unwrap() + ZIP212_GRACE_PERIOD,
            );
            InitialChainState {
                chain_state: ChainState::new(
                    birthday_height - 1,
                    BlockHash([5; 32]),
                    Frontier::empty(),
                    #[cfg(feature = "orchard")]
                    Frontier::empty(),
                    #[cfg(feature = "orchard")]
                    Frontier::empty(),
                ),
                prior_sapling_roots: vec![],
                #[cfg(feature = "orchard")]
                prior_orchard_roots: vec![],
            }
        })
        .with_account_having_current_birthday()
        .build();
    let account = st.test_account().cloned().unwrap();
    let dfvk = T::test_account_fvk(&st);
    let (h, _, _) = st.generate_next_block(&dfvk, AddressType::Internal, SHIELD_TO_POOL_NOTE_VALUE);
    st.scan_cached_blocks(h, 1);

    // UTXOs at three addresses of different derivation paths: the default external address,
    // a further external address, and an internal one.
    let (taddr, _) = account.usk().default_transparent_address();
    let second_taddr = next_external_taddr(st.wallet_mut(), account.id());
    let internal_taddr = st
        .wallet()
        .get_transparent_receivers(account.id(), true, false)
        .unwrap()
        .into_iter()
        .find_map(|(address, metadata)| {
            (metadata.scope() == Some(TransparentKeyScope::INTERNAL))
                .then(|| address.legacy().copied())
                .flatten()
        })
        .expect("the wallet tracks internal addresses within the gap limit");
    let second_value = Zatoshis::const_from_u64(40_000);
    let internal_value = Zatoshis::const_from_u64(30_000);
    let outpoints = BTreeSet::from([
        receive_utxo(
            st.wallet_mut(),
            account.id(),
            taddr,
            SHIELD_TO_POOL_UTXO_VALUE,
            h,
            0,
        ),
        receive_utxo(
            st.wallet_mut(),
            account.id(),
            second_taddr,
            second_value,
            h,
            1,
        ),
        receive_utxo_in_scope(
            st.wallet_mut(),
            account.id(),
            internal_taddr,
            TransparentKeyScope::INTERNAL,
            internal_value,
            h,
            2,
        ),
    ]);
    let input_total = (SHIELD_TO_POOL_UTXO_VALUE + second_value + internal_value).unwrap();
    let pool_total_before = pool_total(
        &st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap(),
        account.id(),
        to_pool,
    );

    let proposal = st
        .propose_shielding_to_pool(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[
                TransparentReceiver::from(taddr),
                TransparentReceiver::from(second_taddr),
                TransparentReceiver::from(internal_taddr),
            ],
            account.id(),
            to_pool,
            MaxSpendMode::Everything,
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
            None,
        )
        .unwrap();
    assert_eq!(proposal_outpoints(&proposal), outpoints);
    let balance = proposal.steps().first().balance();
    let shielded_value = shielded_value(&proposal);
    assert_eq!(Some(shielded_value), input_total - balance.fee_required());

    // The signer holds the account's transparent key and nothing about the wallet's addresses,
    // so it derives the key of each input from the receiver its previous output pays.
    let signing_keys = st
        .wallet()
        .get_transparent_receivers(account.id(), true, false)
        .unwrap()
        .into_iter()
        .filter_map(|(address, metadata)| {
            // The account's transparent key signs only for its legacy receivers.
            let address = address.legacy()?;
            let sk = account
                .usk()
                .transparent()
                .unwrap()
                .derive_secret_key(metadata.scope().unwrap(), metadata.address_index().unwrap())
                .unwrap();
            Some((address.script().into(), sk))
        })
        .collect::<Vec<(Script, _)>>();

    // A shielding proposal spends no notes, so its note reference type is `Infallible`
    // rather than the store's, which `TestState::create_pczt_from_proposal` requires.
    let network = *st.network();
    let clock = st.clock().clone();
    let mut rng = ChaChaRng::from_seed([0x5c; 32]);
    let pczt =
        crate::data_api::wallet::create_pczt_from_proposal::<_, _, Infallible, _, Infallible, _>(
            st.wallet_mut(),
            &network,
            &clock,
            &mut rng,
            account.id(),
            OvkPolicy::Sender,
            &proposal,
            None,
            zcash_primitives::transaction::builder::BundlePadding::DEFAULT,
        )
        .unwrap();
    assert_eq!(pczt.transparent().inputs().len(), outpoints.len());
    assert!(pczt.transparent().outputs().is_empty());
    let has_outputs = |pool| match pool {
        ShieldedPool::Sapling => !pczt.sapling().outputs().is_empty(),
        ShieldedPool::Orchard => !pczt.orchard().actions().is_empty(),
        ShieldedPool::Ironwood => !pczt.ironwood().actions().is_empty(),
    };
    for pool in [
        ShieldedPool::Sapling,
        ShieldedPool::Orchard,
        ShieldedPool::Ironwood,
    ] {
        assert_eq!(has_outputs(pool), pool == to_pool, "bundle of {pool:?}");
    }

    let branch_id = consensus::BranchId::try_from(*pczt.global().consensus_branch_id()).unwrap();
    let prover = Prover::new(pczt).expect("valid PCZT");
    let prover = match to_pool {
        ShieldedPool::Sapling => {
            let sapling_prover = LocalTxProver::bundled();
            prover
                .create_sapling_proofs(UnwrapErr(SysRng), &sapling_prover, &sapling_prover)
                .unwrap()
        }
        // Post-NU6.3 one proving key, selected by the Orchard pool's circuit version, governs
        // both the Orchard and the Ironwood bundles.
        ShieldedPool::Orchard | ShieldedPool::Ironwood => {
            let orchard_pk = zcash_primitives::transaction::builder::cached_orchard_proving_key(
                zcash_primitives::transaction::components::orchard::bundle_version_for_branch(
                    branch_id,
                    ::orchard::ValuePool::Orchard,
                )
                .unwrap()
                .circuit_version(),
            );
            if to_pool == ShieldedPool::Orchard {
                prover
                    .create_orchard_proof(UnwrapErr(SysRng), orchard_pk)
                    .unwrap()
            } else {
                prover
                    .create_ironwood_proof(UnwrapErr(SysRng), orchard_pk)
                    .unwrap()
            }
        }
    };
    let pczt_proven = prover.finish();

    let input_scripts = pczt_proven
        .transparent_signing_context()
        .unwrap()
        .spent_outputs()
        .map(|(_, output)| output.script_pubkey().clone())
        .collect::<Vec<_>>();
    let network = st.network().network_type();
    let mut signer = Signer::new(pczt_proven, network).unwrap();
    for (index, script) in input_scripts.iter().enumerate() {
        let (_, sk) = signing_keys
            .iter()
            .find(|(receiver, _)| receiver == script)
            .expect("every input pays a receiver of the account");
        signer.sign_transparent(index, sk).unwrap();
    }
    // A change output in a vanilla pool can be paired with a wallet-controlled zero-value
    // spend, which the account's spend authorizing key signs.
    #[cfg(feature = "orchard")]
    {
        let ask = ::orchard::keys::SpendAuthorizingKey::from(account.usk().orchard().unwrap());
        for index in 0.. {
            let result = match to_pool {
                ShieldedPool::Ironwood => signer.sign_ironwood(UnwrapErr(SysRng), index, &ask),
                _ => signer.sign_orchard(UnwrapErr(SysRng), index, &ask),
            };
            match result {
                Err(pczt::roles::signer::Error::InvalidIndex) => break,
                Ok(())
                | Err(pczt::roles::signer::Error::OrchardSign(
                    ::orchard::pczt::SignerError::WrongSpendAuthorizingKey,
                ))
                | Err(pczt::roles::signer::Error::IronwoodSign(
                    ::orchard::pczt::SignerError::WrongSpendAuthorizingKey,
                )) => (),
                Err(e) => panic!("unexpected signing error: {e:?}"),
            }
        }
    }
    let pczt_authorized = signer.finish();

    let txid = st
        .extract_and_store_transaction_from_pczt(pczt_authorized)
        .unwrap();
    let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
    let spent = tx
        .transparent_bundle()
        .unwrap()
        .vin()
        .iter()
        .map(|txin| txin.prevout().clone())
        .collect::<BTreeSet<_>>();
    assert_eq!(spent, proposal_outpoints(&proposal));

    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);

    let tx_summary = st.get_tx_from_history(txid).unwrap().unwrap();
    assert!(tx_summary.is_shielding());
    assert_eq!(tx_summary.fee_paid(), Some(balance.fee_required()));

    let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap();
    let account_balance = summary.account_balances().get(&account.id()).unwrap();
    assert_eq!(account_balance.unshielded_balance().total(), Zatoshis::ZERO);
    assert_eq!(
        Some(pool_total(&summary, account.id(), to_pool)),
        pool_total_before + shielded_value
    );
}

/// Shields transparent UTXOs into `T`'s pool under a non-standard ZIP 317 fee rule, end to
/// end.
///
/// The rule charges a marginal fee that is not a multiple of the standard one and grants a
/// number of grace actions different from the standard two. Two cases are checked: one where
/// the grace actions dominate (one input and a padded change bundle, three logical actions
/// against four grace actions), and one where the logical actions do (three inputs, five
/// logical actions). In each case the proposal charges exactly
/// that fee, shields the rest, and the mined transaction pays exactly that fee.
#[cfg(all(feature = "transparent-inputs", feature = "non-standard-fees"))]
pub fn shield_transparent_to_pool_with_custom_fee_rule<T: ShieldedPoolTester, Dsf, C>(
    ds_factory: impl Fn() -> Dsf,
    cache: impl Fn() -> C,
) where
    Dsf: DataStoreFactory,
    C: TestCache,
{
    const MARGINAL_FEE: Zatoshis = Zatoshis::const_from_u64(7_000);
    const GRACE_ACTIONS: usize = 4;
    const P2PKH_INPUT_SIZE: usize = 150;
    const P2PKH_OUTPUT_SIZE: usize = 34;
    let fee_rule = Zip317FeeRule::non_standard(
        MARGINAL_FEE,
        GRACE_ACTIONS,
        P2PKH_INPUT_SIZE,
        P2PKH_OUTPUT_SIZE,
    )
    .unwrap();
    let to_pool = T::SHIELDED_PROTOCOL;

    // Each UTXO costs one transparent logical action. The change note costs two shielded
    // ones, as its bundle is padded to two Sapling outputs or two Orchard actions.
    const PADDED_CHANGE_ACTIONS: usize = 2;
    for utxo_count in [1u32, 3] {
        let logical_actions = usize::try_from(utxo_count).unwrap() + PADDED_CHANGE_ACTIONS;
        let expected_fee =
            (MARGINAL_FEE * u64::try_from(logical_actions.max(GRACE_ACTIONS)).unwrap()).unwrap();

        let (mut st, taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
            ds_factory(),
            cache(),
            TestBuilder::<(), ()>::DEFAULT_NETWORK,
        );
        let account = st.test_account().cloned().unwrap();
        let mut total = SHIELD_TO_POOL_UTXO_VALUE;
        for n in 1..utxo_count {
            receive_utxo(
                st.wallet_mut(),
                account.id(),
                taddr,
                SHIELD_TO_POOL_UTXO_VALUE,
                h,
                n,
            );
            total = (total + SHIELD_TO_POOL_UTXO_VALUE).unwrap();
        }
        let pool_total_before = pool_total(
            &st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap(),
            account.id(),
            to_pool,
        );

        let proposal = st
            .propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &fee_rule,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(taddr)],
                account.id(),
                to_pool,
                MaxSpendMode::Everything,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
            .unwrap();
        assert_eq!(
            proposal_outpoints(&proposal).len(),
            usize::try_from(utxo_count).unwrap()
        );
        let balance = proposal.steps().first().balance();
        assert_eq!(balance.fee_required(), expected_fee, "{utxo_count} UTXOs");
        let [change] = balance.proposed_change() else {
            panic!("expected a single change output");
        };
        assert_eq!(Some(change.value()), total - expected_fee);

        let txids = st
            .create_proposed_transactions::<Infallible, _, Infallible, _>(
                account.usk(),
                OvkPolicy::Sender,
                &proposal,
            )
            .unwrap();
        let txid = *txids.first();
        let (h, _) = st.generate_next_block_including(txid);
        st.scan_cached_blocks(h, 1);

        let tx_summary = st.get_tx_from_history(txid).unwrap().unwrap();
        assert_eq!(tx_summary.fee_paid(), Some(expected_fee));
        assert_eq!(
            Some(pool_total(
                &st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap(),
                account.id(),
                to_pool,
            )),
            pool_total_before + change.value()
        );
    }
}

/// Under a fee rule whose marginal fee exceeds the standard one, a UTXO worth more than the
/// standard marginal fee but no more than the rule's is uneconomic to spend: the proposal leaves
/// it unspent, and [`MaxSpendMode::Everything`] does not count it as left behind.
#[cfg(all(feature = "transparent-inputs", feature = "non-standard-fees"))]
pub fn shield_transparent_to_pool_ignores_fee_rule_dust<T: ShieldedPoolTester, Dsf, C>(
    ds_factory: impl Fn() -> Dsf,
    cache: impl Fn() -> C,
) where
    Dsf: DataStoreFactory,
    C: TestCache,
{
    const MARGINAL_FEE: Zatoshis = Zatoshis::const_from_u64(7_000);
    const GRACE_ACTIONS: usize = 4;
    const P2PKH_INPUT_SIZE: usize = 150;
    const P2PKH_OUTPUT_SIZE: usize = 34;
    let fee_rule = Zip317FeeRule::non_standard(
        MARGINAL_FEE,
        GRACE_ACTIONS,
        P2PKH_INPUT_SIZE,
        P2PKH_OUTPUT_SIZE,
    )
    .unwrap();

    // Above the standard marginal fee, so the wallet reports it as spendable, but no more than
    // `MARGINAL_FEE`, so spending it under `fee_rule` costs more than it is worth.
    const FEE_RULE_DUST: Zatoshis = Zatoshis::const_from_u64(6_000);
    // With the change note's two padded actions, three inputs exceed `GRACE_ACTIONS`, so the
    // dust input would add a marginal fee rather than ride in a grace action.
    const ECONOMIC_UTXOS: u32 = 3;

    for mode in [MaxSpendMode::MaxSpendable, MaxSpendMode::Everything] {
        let (mut st, taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
            ds_factory(),
            cache(),
            TestBuilder::<(), ()>::DEFAULT_NETWORK,
        );
        let account = st.test_account().cloned().unwrap();
        for n in 1..ECONOMIC_UTXOS {
            receive_utxo(
                st.wallet_mut(),
                account.id(),
                taddr,
                SHIELD_TO_POOL_UTXO_VALUE,
                h,
                n,
            );
        }
        let dust = receive_utxo(
            st.wallet_mut(),
            account.id(),
            taddr,
            FEE_RULE_DUST,
            h,
            ECONOMIC_UTXOS,
        );

        let proposal = st
            .propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &fee_rule,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(taddr)],
                account.id(),
                T::SHIELDED_PROTOCOL,
                mode,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
            .unwrap_or_else(|e| panic!("{mode:?}: {e:?}"));
        let spent = proposal_outpoints(&proposal);
        assert_eq!(spent.len(), usize::try_from(ECONOMIC_UTXOS).unwrap());
        assert!(!spent.contains(&dust));
    }
}

/// Checks that `propose_shielding_to_pool` never proposes a note worth less than the
/// marginal fee, including a zero-valued one, which would make the transaction's only effect
/// paying the fee: with a single selectable UTXO worth the fee, or the fee plus one zatoshi
/// less than the marginal fee, it returns the same `ChangeError::InsufficientFunds`; worth the
/// fee plus the marginal fee, it shields exactly the marginal fee.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_refuses_uneconomic_note<T: ShieldedPoolTester, Dsf, C>(
    ds_factory: impl Fn() -> Dsf,
    cache: impl Fn() -> C,
) where
    Dsf: DataStoreFactory,
    C: TestCache,
{
    let lock = crate::data_api::locking::LockRequest::new(
        crate::data_api::locking::LockOwner::new([0x44; 32]),
        SHIELD_TO_POOL_LOCK_BLOCKS,
    );
    let one_zatoshi = Zatoshis::const_from_u64(1);

    // The fee and marginal fee of a shielding that spends one UTXO, which every case below
    // proposes.
    let (fee, marginal) = {
        let (mut st, taddr, _) = wallet_with_shieldable_utxo::<T, _, _>(
            ds_factory(),
            cache(),
            TestBuilder::<(), ()>::DEFAULT_NETWORK,
        );
        let account_id = st.test_account().unwrap().id();
        let proposal = st
            .propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(taddr)],
                account_id,
                T::SHIELDED_PROTOCOL,
                MaxSpendMode::MaxSpendable,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
            .unwrap();
        let target_height = BlockHeight::from(proposal.min_target_height());
        (
            proposal.steps().first().balance().fee_required(),
            marginal_fee(st.network(), target_height),
        )
    };
    let refused_below = (fee + marginal).unwrap();

    for (value, shielded) in [
        (fee, None),
        ((refused_below - one_zatoshi).unwrap(), None),
        (refused_below, Some(marginal)),
    ] {
        let (mut st, taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
            ds_factory(),
            cache(),
            TestBuilder::<(), ()>::DEFAULT_NETWORK,
        );
        let account_id = st.test_account().unwrap().id();
        macro_rules! propose {
            ($lock_inputs:expr) => {
                st.propose_shielding_to_pool(
                    &GreedyInputSelector::new(),
                    &StandardFeeRule::Zip317,
                    Zatoshis::ZERO,
                    &[TransparentReceiver::from(taddr)],
                    account_id,
                    T::SHIELDED_PROTOCOL,
                    MaxSpendMode::MaxSpendable,
                    ConfirmationsPolicy::MIN,
                    CoinbaseFilter::AllTransparentOutputs,
                    $lock_inputs,
                )
            };
        }

        // Lock the UTXO the wallet was built with, so that only the one below is selectable.
        propose!(Some(lock)).unwrap();
        receive_utxo(st.wallet_mut(), account_id, taddr, value, h, 1);

        let result = propose!(None);
        match shielded {
            None => assert_matches!(
                result,
                Err(Error::Change(crate::fees::ChangeError::InsufficientFunds {
                    available,
                    required,
                })) if available == value && required == refused_below
            ),
            Some(shielded) => {
                let proposal = result.unwrap();
                let [change] = proposal.steps().first().balance().proposed_change() else {
                    panic!("expected a single change output");
                };
                assert_eq!(change.value(), shielded);
            }
        }
    }
}

/// Checks that [`MaxSpendMode::Everything`] reports the funds at the source addresses that
/// `propose_shielding_to_pool` can select none of, because every UTXO there is locked by
/// another proposal or lacks the confirmations the policy requires, as left behind rather
/// than as insufficient funds. [`MaxSpendMode::MaxSpendable`] still reports insufficient funds.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_everything_reports_unselectable_funds<
    T: ShieldedPoolTester,
    Dsf,
    C,
>(
    ds_factory: impl Fn() -> Dsf,
    cache: impl Fn() -> C,
) where
    Dsf: DataStoreFactory,
    C: TestCache,
{
    // Two confirmations, with no zero-confirmation shielding: the wallet's UTXO, mined in the
    // chain tip's block, has one confirmation and is not eligible.
    let two_confirmations = ConfirmationsPolicy::new_symmetrical_unchecked(2, false);
    let lock = crate::data_api::locking::LockRequest::new(
        crate::data_api::locking::LockOwner::new([0x55; 32]),
        SHIELD_TO_POOL_LOCK_BLOCKS,
    );

    for locked in [true, false] {
        let (mut st, taddr, _) = wallet_with_shieldable_utxo::<T, _, _>(
            ds_factory(),
            cache(),
            TestBuilder::<(), ()>::DEFAULT_NETWORK,
        );
        let account_id = st.test_account().unwrap().id();
        let confirmations_policy = if locked {
            ConfirmationsPolicy::MIN
        } else {
            two_confirmations
        };
        macro_rules! propose {
            ($mode:expr, $lock_inputs:expr) => {
                st.propose_shielding_to_pool(
                    &GreedyInputSelector::new(),
                    &StandardFeeRule::Zip317,
                    Zatoshis::ZERO,
                    &[TransparentReceiver::from(taddr)],
                    account_id,
                    T::SHIELDED_PROTOCOL,
                    $mode,
                    confirmations_policy,
                    CoinbaseFilter::AllTransparentOutputs,
                    $lock_inputs,
                )
            };
        }

        if locked {
            // Another proposal locks the only UTXO.
            propose!(MaxSpendMode::MaxSpendable, Some(lock)).unwrap();
        }

        assert_matches!(
            propose!(MaxSpendMode::Everything, None),
            Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
                if value_left == SHIELD_TO_POOL_UTXO_VALUE,
            "locked: {locked}"
        );
        assert_matches!(
            propose!(MaxSpendMode::MaxSpendable, None),
            Err(Error::Change(crate::fees::ChangeError::InsufficientFunds {
                available,
                ..
            })) if available == Zatoshis::ZERO,
            "locked: {locked}"
        );
    }
}

/// Returns the value of the single change output of a single-step shielding proposal.
#[cfg(feature = "transparent-inputs")]
fn shielded_value<FeeRuleT, NoteRef>(proposal: &Proposal<FeeRuleT, NoteRef>) -> Zatoshis {
    let [change] = proposal.steps().first().balance().proposed_change() else {
        panic!("expected a single change output");
    };
    change.value()
}

/// Returns a further external transparent address of `account_id`, never returned before.
#[cfg(feature = "transparent-inputs")]
fn next_external_taddr<DbT>(
    wallet: &mut DbT,
    account_id: <DbT as WalletRead>::AccountId,
) -> TransparentAddress
where
    DbT: WalletWrite,
    <DbT as WalletRead>::Error: std::fmt::Debug,
{
    *wallet
        .get_next_available_address(
            account_id,
            UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252),
        )
        .unwrap()
        .unwrap()
        .0
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .unwrap()
}

/// Returns the funds `available` that an insufficient-funds error reports, whether the input
/// selector or the change strategy raised it, and `None` for any other outcome.
#[cfg(feature = "transparent-inputs")]
macro_rules! insufficient_funds_available {
    ($result:expr) => {
        match $result {
            Err(Error::InsufficientFunds { available, .. })
            | Err(Error::Change(crate::fees::ChangeError::InsufficientFunds {
                available, ..
            })) => Some(available),
            _ => None,
        }
    };
}

/// Drains UTXOs spread over two source addresses, more than one transaction can spend, as a
/// wallet holding many small receipts (mining payouts, exchange withdrawals) does: each call
/// with [`MaxSpendMode::MaxSpendable`] shields what fits, and once the rest fits,
/// [`MaxSpendMode::Everything`] shields it.
///
/// The input cap is applied across the source addresses, not per address: with one UTXO more
/// than the cap, the least valuable is left out whichever address holds it, and
/// [`MaxSpendMode::Everything`] reports exactly its value.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_drains_input_cap_across_addresses<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    const BLOCK_SPACE_PERCENT: u32 = 1;

    let (mut st, taddr1, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );

    // The cap for the version of the shielding transaction, which sets no proposed version.
    let max_inputs = u32::try_from(
        crate::data_api::wallet::input_selection::shielding_max_inputs(
            crate::data_api::wallet::input_selection::transparent_input_bytes(
                BLOCK_SPACE_PERCENT,
                MaxTransactionSize::default(),
            ),
            TxVersion::suggested_for_height(st.network(), h),
        ),
    )
    .unwrap();
    let account = st.test_account().cloned().unwrap();
    let taddr2 = next_external_taddr(st.wallet_mut(), account.id());

    // `max_inputs` further UTXOs alternating between the two addresses, so that one more than
    // the cap is available. The least valuable, at the second address, is the one left out.
    let smallest_value = Zatoshis::const_from_u64(30_000);
    let mut outpoints = vec![];
    for n in 1..=max_inputs {
        let taddr = if n % 2 == 1 { taddr2 } else { taddr1 };
        let value = (smallest_value + Zatoshis::from_u64(u64::from(n - 1)).unwrap()).unwrap();
        outpoints.push(receive_utxo(
            st.wallet_mut(),
            account.id(),
            taddr,
            value,
            h,
            n,
        ));
    }
    let smallest = outpoints.first().unwrap().clone();
    let all_outpoints = outpoints
        .iter()
        .cloned()
        .chain([OutPoint::fake()])
        .collect::<BTreeSet<_>>();

    let input_selector =
        GreedyInputSelector::new().with_shielding_block_space_percent(BLOCK_SPACE_PERCENT);
    macro_rules! propose {
        ($mode:expr) => {
            st.propose_shielding_to_pool(
                &input_selector,
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[
                    TransparentReceiver::from(taddr1),
                    TransparentReceiver::from(taddr2),
                ],
                account.id(),
                T::SHIELDED_PROTOCOL,
                $mode,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
        };
    }
    macro_rules! shield {
        ($proposal:expr) => {{
            let txids = st
                .create_proposed_transactions::<Infallible, _, Infallible, _>(
                    account.usk(),
                    OvkPolicy::Sender,
                    &$proposal,
                )
                .unwrap();
            let (h, _) = st.generate_next_block_including(*txids.first());
            st.scan_cached_blocks(h, 1);
        }};
    }

    assert_matches!(
        propose!(MaxSpendMode::Everything),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
            if value_left == smallest_value
    );
    let first = propose!(MaxSpendMode::MaxSpendable).unwrap();
    let mut first_spent = all_outpoints.clone();
    first_spent.remove(&smallest);
    assert_eq!(proposal_outpoints(&first), first_spent);
    shield!(first);

    let rest = propose!(MaxSpendMode::Everything).unwrap();
    assert_eq!(proposal_outpoints(&rest), BTreeSet::from([smallest]));
    shield!(rest);

    let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap();
    let account_balance = summary.account_balances().get(&account.id()).unwrap();
    assert_eq!(account_balance.unshielded_balance().total(), Zatoshis::ZERO);
    assert_matches!(
        insufficient_funds_available!(propose!(MaxSpendMode::Everything)),
        Some(available) if available == Zatoshis::ZERO
    );
}

/// Checks that [`MaxSpendMode::Everything`] adds up the funds left behind at every source
/// address, as when a background auto-shielding proposal has locked one address's UTXOs, another
/// address has only just been paid, and the user asks to shield all of them.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_sums_funds_left_across_addresses<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, locked_taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account_id = st.test_account().unwrap().id();
    let dfvk = T::test_account_fvk(&st);
    let unconfirmed_taddr = next_external_taddr(st.wallet_mut(), account_id);
    let ready_taddr = next_external_taddr(st.wallet_mut(), account_id);
    // Two confirmations, with no zero-confirmation shielding: a UTXO mined in the chain tip's
    // block has one confirmation and is not eligible.
    let two_confirmations = ConfirmationsPolicy::new_symmetrical_unchecked(2, false);
    let background_lock = crate::data_api::locking::LockRequest::new(
        crate::data_api::locking::LockOwner::new([0x61; 32]),
        SHIELD_TO_POOL_LOCK_BLOCKS,
    );
    let user_lock = crate::data_api::locking::LockRequest::new(
        crate::data_api::locking::LockOwner::new([0x62; 32]),
        SHIELD_TO_POOL_LOCK_BLOCKS,
    );
    macro_rules! propose {
        ($from_addrs:expr, $mode:expr, $confirmations_policy:expr, $lock_inputs:expr) => {
            st.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                $from_addrs,
                account_id,
                T::SHIELDED_PROTOCOL,
                $mode,
                $confirmations_policy,
                CoinbaseFilter::AllTransparentOutputs,
                $lock_inputs,
            )
        };
    }

    propose!(
        &[TransparentReceiver::from(locked_taddr)],
        MaxSpendMode::MaxSpendable,
        ConfirmationsPolicy::MIN,
        Some(background_lock)
    )
    .unwrap();
    let ready_value = Zatoshis::const_from_u64(60_000);
    let ready = receive_utxo(st.wallet_mut(), account_id, ready_taddr, ready_value, h, 1);
    let (tip, _, _) =
        st.generate_next_block(&dfvk, AddressType::Internal, SHIELD_TO_POOL_NOTE_VALUE);
    st.scan_cached_blocks(tip, 1);
    let unconfirmed_value = Zatoshis::const_from_u64(70_000);
    receive_utxo(
        st.wallet_mut(),
        account_id,
        unconfirmed_taddr,
        unconfirmed_value,
        tip,
        2,
    );

    let every_source =
        [locked_taddr, unconfirmed_taddr, ready_taddr].map(TransparentReceiver::from);
    let left_unselectable = (SHIELD_TO_POOL_UTXO_VALUE + unconfirmed_value).unwrap();
    assert_matches!(
        propose!(&every_source, MaxSpendMode::Everything, two_confirmations, None),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
            if value_left == left_unselectable
    );
    // Neither of these two addresses has a selectable UTXO: their funds are still reported as
    // left behind rather than as missing.
    assert_matches!(
        propose!(
            &[TransparentReceiver::from(locked_taddr), TransparentReceiver::from(unconfirmed_taddr)],
            MaxSpendMode::Everything,
            two_confirmations,
            None
        ),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
            if value_left == left_unselectable
    );
    assert_matches!(
        insufficient_funds_available!(propose!(
            &[TransparentReceiver::from(locked_taddr), TransparentReceiver::from(unconfirmed_taddr)],
            MaxSpendMode::MaxSpendable,
            two_confirmations,
            None
        )),
        Some(available) if available == Zatoshis::ZERO
    );

    // The user's own proposal takes what is selectable and locks it, so that a further
    // proposal finds every source address's funds unselectable.
    let user = propose!(
        &every_source,
        MaxSpendMode::MaxSpendable,
        two_confirmations,
        Some(user_lock)
    )
    .unwrap();
    assert_eq!(proposal_outpoints(&user), BTreeSet::from([ready]));
    assert_matches!(
        propose!(&every_source, MaxSpendMode::Everything, two_confirmations, None),
        Err(Error::Proposal(ProposalError::ShieldingIncomplete { value_left }))
            if Some(value_left) == left_unselectable + ready_value
    );
}

/// Shields each source address in a transaction of its own, as a wallet does to avoid linking
/// its addresses on chain: one locked proposal per address, both built before either is mined.
///
/// Checks that each transaction spends exactly its own address's UTXOs, and that once both are
/// mined the account holds nothing transparent and both shielded values in the pool.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_one_address_per_transaction<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, taddr_a, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account = st.test_account().cloned().unwrap();
    let taddr_b = next_external_taddr(st.wallet_mut(), account.id());
    let second_at_a = receive_utxo(
        st.wallet_mut(),
        account.id(),
        taddr_a,
        Zatoshis::const_from_u64(40_000),
        h,
        1,
    );
    let at_b = receive_utxo(
        st.wallet_mut(),
        account.id(),
        taddr_b,
        Zatoshis::const_from_u64(80_000),
        h,
        2,
    );
    let pool_total_before = pool_total(
        &st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap(),
        account.id(),
        T::SHIELDED_PROTOCOL,
    );

    let mut proposals = vec![];
    for (taddr, owner) in [(taddr_a, [0x71; 32]), (taddr_b, [0x72; 32])] {
        let lock = crate::data_api::locking::LockRequest::new(
            crate::data_api::locking::LockOwner::new(owner),
            SHIELD_TO_POOL_LOCK_BLOCKS,
        );
        proposals.push(
            st.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                &[TransparentReceiver::from(taddr)],
                account.id(),
                T::SHIELDED_PROTOCOL,
                MaxSpendMode::Everything,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                Some(lock),
            )
            .unwrap(),
        );
    }
    let [proposal_a, proposal_b] = &proposals[..] else {
        unreachable!("one proposal per address");
    };
    assert_eq!(
        proposal_outpoints(proposal_a),
        BTreeSet::from([OutPoint::fake(), second_at_a])
    );
    assert_eq!(proposal_outpoints(proposal_b), BTreeSet::from([at_b]));

    let mut txids = vec![];
    for proposal in &proposals {
        txids.push(
            *st.create_proposed_transactions::<Infallible, _, Infallible, _>(
                account.usk(),
                OvkPolicy::Sender,
                proposal,
            )
            .unwrap()
            .first(),
        );
    }
    for (txid, proposal) in txids.iter().zip(&proposals) {
        let tx = st.wallet().get_transaction(*txid).unwrap().unwrap();
        let spent = tx
            .transparent_bundle()
            .unwrap()
            .vin()
            .iter()
            .map(|txin| txin.prevout().clone())
            .collect::<BTreeSet<_>>();
        assert_eq!(spent, proposal_outpoints(proposal));
    }
    let (first_height, _) = st.generate_next_block_including(txids[0]);
    st.generate_next_block_including(txids[1]);
    st.scan_cached_blocks(first_height, 2);

    let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap();
    let account_balance = summary.account_balances().get(&account.id()).unwrap();
    assert_eq!(account_balance.unshielded_balance().total(), Zatoshis::ZERO);
    assert_eq!(
        Some(pool_total(&summary, account.id(), T::SHIELDED_PROTOCOL)),
        pool_total_before + shielded_value(proposal_a) + shielded_value(proposal_b)
    );
}

/// Shields UTXOs received at an internal (change) address and at an ephemeral address, end
/// to end: funds a wallet may hold at its change addresses (for instance after importing a
/// `zcashd` wallet) or at an ephemeral address (for instance a refund of a payment to a TEX
/// address).
///
/// An internal address is shielded together with an external one. An ephemeral address is
/// never spent from together with another address, since that would link it to the rest of
/// the wallet: listing it with others is refused with
/// [`ProposalError::EphemeralAddressLinkability`], so its funds are shielded on their own.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_from_internal_and_ephemeral_addresses<
    T: ShieldedPoolTester,
    Dsf,
>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account = st.test_account().cloned().unwrap();
    let internal_taddr = st
        .wallet()
        .get_transparent_receivers(account.id(), true, false)
        .unwrap()
        .into_iter()
        .find_map(|(address, metadata)| {
            (metadata.scope() == Some(TransparentKeyScope::INTERNAL))
                .then(|| address.legacy().copied())
                .flatten()
        })
        .expect("the wallet tracks internal addresses within the gap limit");
    let [(ephemeral_taddr, _)] = &st
        .wallet_mut()
        .reserve_next_n_ephemeral_addresses(account.id(), 1, TransactionExpiry::NEVER)
        .unwrap()[..]
    else {
        panic!("expected one ephemeral address");
    };
    let ephemeral_taddr = *ephemeral_taddr;

    let internal_value = Zatoshis::const_from_u64(60_000);
    let ephemeral_value = Zatoshis::const_from_u64(70_000);
    let at_internal = receive_utxo_in_scope(
        st.wallet_mut(),
        account.id(),
        internal_taddr,
        TransparentKeyScope::INTERNAL,
        internal_value,
        h,
        1,
    );
    let at_ephemeral = receive_utxo_in_scope(
        st.wallet_mut(),
        account.id(),
        ephemeral_taddr,
        TransparentKeyScope::EPHEMERAL,
        ephemeral_value,
        h,
        2,
    );

    macro_rules! propose {
        ($from_addrs:expr) => {
            st.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                $from_addrs,
                account.id(),
                T::SHIELDED_PROTOCOL,
                MaxSpendMode::Everything,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
        };
    }
    macro_rules! shield {
        ($proposal:expr) => {{
            let txids = st
                .create_proposed_transactions::<Infallible, _, Infallible, _>(
                    account.usk(),
                    OvkPolicy::Sender,
                    &$proposal,
                )
                .unwrap();
            let (h, _) = st.generate_next_block_including(*txids.first());
            st.scan_cached_blocks(h, 1);
        }};
    }

    for from_addrs in [
        &[
            TransparentReceiver::from(taddr),
            TransparentReceiver::from(internal_taddr),
            TransparentReceiver::from(ephemeral_taddr),
        ][..],
        &[
            TransparentReceiver::from(internal_taddr),
            TransparentReceiver::from(ephemeral_taddr),
        ][..],
    ] {
        assert_matches!(
            propose!(from_addrs),
            Err(Error::Proposal(ProposalError::EphemeralAddressLinkability)),
            "from {from_addrs:?}"
        );
    }

    let proposal = propose!(&[
        TransparentReceiver::from(taddr),
        TransparentReceiver::from(internal_taddr)
    ])
    .unwrap();
    assert_eq!(
        proposal_outpoints(&proposal),
        BTreeSet::from([OutPoint::fake(), at_internal])
    );
    let input_total = (SHIELD_TO_POOL_UTXO_VALUE + internal_value).unwrap();
    assert_eq!(
        Some(shielded_value(&proposal)),
        input_total - proposal.steps().first().balance().fee_required()
    );
    shield!(proposal);

    let proposal = propose!(&[TransparentReceiver::from(ephemeral_taddr)]).unwrap();
    assert_eq!(
        proposal_outpoints(&proposal),
        BTreeSet::from([at_ephemeral])
    );
    shield!(proposal);

    let summary = st.get_wallet_summary(ConfirmationsPolicy::MIN).unwrap();
    let account_balance = summary.account_balances().get(&account.id()).unwrap();
    assert_eq!(account_balance.unshielded_balance().total(), Zatoshis::ZERO);
}

/// Checks how `propose_shielding_to_pool` reads the list of source addresses, as a "shield
/// all" action builds it from every receiver the wallet knows: an address listed twice, an
/// address without UTXOs, and an address the wallet does not know change nothing, and an empty
/// list, or one with no funds, is insufficient funds rather than an error of its own.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_reads_source_list_as_set<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let (mut st, taddr, _) = wallet_with_shieldable_utxo::<T, _, _>(
        ds_factory,
        cache,
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
    );
    let account_id = st.test_account().unwrap().id();
    let every_receiver = st
        .wallet()
        .get_transparent_receivers(account_id, true, false)
        .unwrap()
        .into_keys()
        .collect::<Vec<_>>();
    assert!(every_receiver.contains(&taddr.into()));
    assert!(every_receiver.len() > 1);
    let unknown_taddr =
        UnifiedSpendingKey::from_seed(st.network(), &[0x3e; 32], zip32::AccountId::ZERO)
            .unwrap()
            .default_transparent_address()
            .0;
    assert!(!every_receiver.contains(&unknown_taddr.into()));

    macro_rules! propose {
        ($from_addrs:expr, $mode:expr) => {
            st.propose_shielding_to_pool(
                &GreedyInputSelector::new(),
                &StandardFeeRule::Zip317,
                Zatoshis::ZERO,
                $from_addrs,
                account_id,
                T::SHIELDED_PROTOCOL,
                $mode,
                ConfirmationsPolicy::MIN,
                CoinbaseFilter::AllTransparentOutputs,
                None,
            )
        };
    }

    let expected = propose!(
        &[TransparentReceiver::from(taddr)],
        MaxSpendMode::Everything
    )
    .unwrap();
    let every_legacy_address = every_receiver
        .into_iter()
        .filter(|receiver| receiver.legacy().is_some())
        .collect();
    for (case, from_addrs) in [
        ("duplicate", vec![TransparentReceiver::from(taddr); 2]),
        ("every receiver", every_legacy_address),
        (
            "unknown address",
            vec![
                TransparentReceiver::from(unknown_taddr),
                TransparentReceiver::from(taddr),
            ],
        ),
    ] {
        let proposal = propose!(&from_addrs, MaxSpendMode::Everything).unwrap();
        assert_eq!(
            proposal_outpoints(&proposal),
            proposal_outpoints(&expected),
            "{case}"
        );
        assert_eq!(
            shielded_value(&proposal),
            shielded_value(&expected),
            "{case}"
        );
    }

    for mode in [MaxSpendMode::MaxSpendable, MaxSpendMode::Everything] {
        for from_addrs in [&[][..], &[TransparentReceiver::from(unknown_taddr)][..]] {
            assert_matches!(
                insufficient_funds_available!(propose!(from_addrs, mode)),
                Some(available) if available == Zatoshis::ZERO,
                "{mode:?} from {from_addrs:?}"
            );
        }
    }
}

/// The most addresses of the account that [`shield_transparent_to_pool_matches_model`] draws.
#[cfg(feature = "transparent-inputs")]
const MODEL_MAX_ADDRESSES: usize = 4;

/// The most UTXOs that [`shield_transparent_to_pool_matches_model`] draws for one address.
#[cfg(feature = "transparent-inputs")]
const MODEL_MAX_UTXOS_PER_ADDRESS: usize = 3;

/// The largest UTXO value that [`shield_transparent_to_pool_matches_model`] draws.
#[cfg(feature = "transparent-inputs")]
const MODEL_MAX_UTXO_VALUE: u64 = 60_000;

/// One address of the account in [`shield_transparent_to_pool_matches_model`]: whether it is
/// passed as a source address, whether another proposal locks its UTXOs first, and its UTXOs,
/// each a value and whether it has the confirmations the proposals under test require.
#[cfg(feature = "transparent-inputs")]
#[derive(Clone, Debug)]
struct ModelAddress {
    is_source: bool,
    locked: bool,
    utxos: Vec<(Zatoshis, bool)>,
}

/// A UTXO value: worth no more than `marginal_fee` (dust the wallet does not consider
/// spendable) one time in five, and more than it otherwise.
#[cfg(feature = "transparent-inputs")]
fn arb_model_utxo_value(marginal_fee: Zatoshis) -> impl Strategy<Value = Zatoshis> {
    let marginal_fee = u64::from(marginal_fee);
    prop_oneof![
        1 => 1..=marginal_fee,
        4 => (marginal_fee + 1)..=MODEL_MAX_UTXO_VALUE,
    ]
    .prop_map(|value| Zatoshis::from_u64(value).unwrap())
}

#[cfg(feature = "transparent-inputs")]
fn arb_model_address(marginal_fee: Zatoshis) -> impl Strategy<Value = ModelAddress> {
    (
        any::<bool>(),
        any::<bool>(),
        vec(
            (arb_model_utxo_value(marginal_fee), any::<bool>()),
            0..=MODEL_MAX_UTXOS_PER_ADDRESS,
        ),
    )
        .prop_map(|(is_source, locked, utxos)| ModelAddress {
            is_source,
            locked,
            utxos,
        })
}

/// Checks `propose_shielding_to_pool` against a model of which UTXOs it may spend, over random
/// sets of addresses of one account, some passed as sources and some not, some locked by an
/// earlier proposal, holding UTXOs that are confirmed or not, dust or not.
///
/// The model: the eligible UTXOs are those at a source address that are confirmed, unlocked and
/// worth more than the marginal fee; the economic ones are those at a source address worth more
/// than the marginal fee. Then:
///
/// - [`MaxSpendMode::MaxSpendable`] spends exactly the eligible UTXOs, into a note worth their
///   total less the ZIP 317 fee, when that note is worth at least the marginal fee, and
///   otherwise reports their total as the funds available;
/// - [`MaxSpendMode::Everything`] reports the economic value it leaves behind, the economic
///   total less the eligible total, when there is any, and otherwise behaves as
///   [`MaxSpendMode::MaxSpendable`].
///
/// Each case builds a fresh wallet from `ds_factory` and `cache`. `config` sets the number of
/// cases and the other settings of the property test runner.
#[cfg(feature = "transparent-inputs")]
pub fn shield_transparent_to_pool_matches_model<T: ShieldedPoolTester, Dsf, C>(
    ds_factory: impl Fn() -> Dsf,
    cache: impl Fn() -> C,
    config: ProptestConfig,
) where
    Dsf: DataStoreFactory,
    C: TestCache,
{
    /// The actions of a single change note: one Sapling output or Orchard action, padded to
    /// two.
    const PADDED_CHANGE_ACTIONS: usize = 2;
    // Every proposal targets the block after the chain tip, which is one block past the
    // wallet's single block at the Sapling activation height.
    let network = TestBuilder::<(), ()>::DEFAULT_NETWORK;
    let marginal_fee = marginal_fee(
        &network,
        network
            .activation_height(NetworkUpgrade::Sapling)
            .expect("the default test network activates Sapling")
            + 2,
    );
    let fee_for = |inputs: usize| {
        (marginal_fee * zip317::GRACE_ACTIONS.max(inputs + PADDED_CHANGE_ACTIONS)).unwrap()
    };
    let total =
        |values: &mut dyn Iterator<Item = Zatoshis>| values.sum::<Option<Zatoshis>>().unwrap();
    // Two confirmations, with no zero-confirmation shielding: a UTXO mined in the chain tip's
    // block has one confirmation and is not eligible.
    let two_confirmations = ConfirmationsPolicy::new_symmetrical_unchecked(2, false);

    let mut runner = TestRunner::new(config);
    runner
        .run(
            &vec(arb_model_address(marginal_fee), 1..=MODEL_MAX_ADDRESSES),
            |addresses| {
                let (mut st, default_taddr, h) = wallet_with_shieldable_utxo::<T, _, _>(
                    ds_factory(),
                    cache(),
                    TestBuilder::<(), ()>::DEFAULT_NETWORK,
                );
                let account_id = st.test_account().unwrap().id();
                let dfvk = T::test_account_fvk(&st);
                let mut taddrs = vec![default_taddr];
                while taddrs.len() < addresses.len() {
                    taddrs.push(next_external_taddr(st.wallet_mut(), account_id));
                }

                // Each UTXO as its outpoint, value, address and whether it is confirmed. The
                // wallet already holds one, confirmed, at the first address.
                let mut utxos = vec![(OutPoint::fake(), SHIELD_TO_POOL_UTXO_VALUE, 0, true)];
                let mut n = 0;
                for (index, address) in addresses.iter().enumerate() {
                    for (value, _) in address.utxos.iter().filter(|(_, confirmed)| *confirmed) {
                        n += 1;
                        let outpoint =
                            receive_utxo(st.wallet_mut(), account_id, taddrs[index], *value, h, n);
                        utxos.push((outpoint, *value, index, true));
                    }
                }
                let (tip, _, _) =
                    st.generate_next_block(&dfvk, AddressType::Internal, SHIELD_TO_POOL_NOTE_VALUE);
                st.scan_cached_blocks(tip, 1);
                for (index, address) in addresses.iter().enumerate() {
                    for (value, _) in address.utxos.iter().filter(|(_, confirmed)| !*confirmed) {
                        n += 1;
                        let outpoint = receive_utxo(
                            st.wallet_mut(),
                            account_id,
                            taddrs[index],
                            *value,
                            tip,
                            n,
                        );
                        utxos.push((outpoint, *value, index, false));
                    }
                }

                macro_rules! propose {
                    ($from_addrs:expr, $mode:expr, $confirmations_policy:expr, $lock_inputs:expr) => {
                        st.propose_shielding_to_pool(
                            &GreedyInputSelector::new(),
                            &StandardFeeRule::Zip317,
                            Zatoshis::ZERO,
                            $from_addrs,
                            account_id,
                            T::SHIELDED_PROTOCOL,
                            $mode,
                            $confirmations_policy,
                            CoinbaseFilter::AllTransparentOutputs,
                            $lock_inputs,
                        )
                    };
                }

                // Another proposal for each locked address locks what it selects there, which
                // is nothing when the address cannot pay for a shielding transaction.
                let mut locked = BTreeSet::new();
                for (index, address) in addresses.iter().enumerate() {
                    if address.locked {
                        let lock = crate::data_api::locking::LockRequest::new(
                            crate::data_api::locking::LockOwner::new(
                                [u8::try_from(index).unwrap(); 32],
                            ),
                            SHIELD_TO_POOL_LOCK_BLOCKS,
                        );
                        if let Ok(proposal) = propose!(
                            &[TransparentReceiver::from(taddrs[index])],
                            MaxSpendMode::MaxSpendable,
                            ConfirmationsPolicy::MIN,
                            Some(lock)
                        ) {
                            locked.extend(proposal_outpoints(&proposal));
                        }
                    }
                }

                let from_addrs = addresses
                    .iter()
                    .zip(&taddrs)
                    .filter(|(address, _)| address.is_source)
                    .map(|(_, taddr)| TransparentReceiver::from(*taddr))
                    .collect::<Vec<_>>();
                let economic = utxos
                    .iter()
                    .filter(|(_, value, index, _)| {
                        addresses[*index].is_source && *value > marginal_fee
                    })
                    .collect::<Vec<_>>();
                let eligible = economic
                    .iter()
                    .filter(|(outpoint, _, _, confirmed)| *confirmed && !locked.contains(outpoint))
                    .map(|(outpoint, value, _, _)| (outpoint.clone(), *value))
                    .collect::<BTreeMap<_, _>>();
                let eligible_total = total(&mut eligible.values().copied());
                let economic_total = total(&mut economic.iter().map(|(_, value, _, _)| *value));
                let fee = fee_for(eligible.len());
                let shieldable = !eligible.is_empty()
                    && Some(eligible_total) >= fee + marginal_fee;
                let value_left = (economic_total - eligible_total).unwrap();

                let max_spendable =
                    propose!(&from_addrs, MaxSpendMode::MaxSpendable, two_confirmations, None);
                let everything =
                    propose!(&from_addrs, MaxSpendMode::Everything, two_confirmations, None);
                for (mode, result) in [("MaxSpendable", max_spendable), ("Everything", everything)]
                {
                    if mode == "Everything" && value_left > Zatoshis::ZERO {
                        prop_assert!(
                            matches!(
                                result,
                                Err(Error::Proposal(ProposalError::ShieldingIncomplete {
                                    value_left: reported
                                })) if reported == value_left
                            ),
                            "{mode}: expected {value_left:?} left behind"
                        );
                    } else if shieldable {
                        let proposal = result.unwrap();
                        prop_assert_eq!(
                            proposal_outpoints(&proposal),
                            eligible.keys().cloned().collect::<BTreeSet<_>>(),
                            "{}", mode
                        );
                        prop_assert_eq!(
                            proposal.steps().first().balance().fee_required(),
                            fee,
                            "{}", mode
                        );
                        prop_assert_eq!(
                            Some(shielded_value(&proposal)),
                            eligible_total - fee,
                            "{}", mode
                        );
                    } else {
                        prop_assert_eq!(
                            insufficient_funds_available!(result),
                            Some(eligible_total),
                            "{}", mode
                        );
                    }
                }
                Ok(())
            },
        )
        .unwrap();
}

// FIXME: This requires fixes to the test framework.
#[allow(dead_code)]
pub fn birthday_in_anchor_shard<T: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    // Set up the following situation:
    //
    //        |<------ 500 ------->|<--- 10 --->|<--- 10 --->|
    // last_shard_start   wallet_birthday  received_tx  anchor_height
    //
    // We set the Sapling and Orchard frontiers at the birthday block initial state to 1234
    // notes beyond the end of the first shard.
    let frontier_tree_size: u32 = (0x1 << 16) + 1234;
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_initial_chain_state(|rng, network| {
            let birthday_height = network.activation_height(NetworkUpgrade::Nu5).unwrap() + 1000;

            // Construct a fake chain state for the end of the block with the given
            // birthday_offset from the Nu5 birthday.
            let (prior_sapling_roots, sapling_initial_tree) =
                Frontier::random_with_prior_subtree_roots(
                    rng,
                    frontier_tree_size.into(),
                    NonZeroU8::new(16).unwrap(),
                );
            // There will only be one prior root
            let prior_sapling_roots = prior_sapling_roots
                .into_iter()
                .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 500, root))
                .collect::<Vec<_>>();

            #[cfg(feature = "orchard")]
            let (prior_orchard_roots, orchard_initial_tree) =
                Frontier::random_with_prior_subtree_roots(
                    rng,
                    frontier_tree_size.into(),
                    NonZeroU8::new(16).unwrap(),
                );
            // There will only be one prior root
            #[cfg(feature = "orchard")]
            let prior_orchard_roots = prior_orchard_roots
                .into_iter()
                .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 500, root))
                .collect::<Vec<_>>();

            // Ironwood is not active at these test heights, so its tree is empty.
            #[cfg(feature = "orchard")]
            let ironwood_initial_tree = Frontier::empty();

            InitialChainState {
                chain_state: ChainState::new(
                    birthday_height - 1,
                    BlockHash([5; 32]),
                    sapling_initial_tree,
                    #[cfg(feature = "orchard")]
                    orchard_initial_tree,
                    #[cfg(feature = "orchard")]
                    ironwood_initial_tree,
                ),
                prior_sapling_roots,
                #[cfg(feature = "orchard")]
                prior_orchard_roots,
            }
        })
        .with_account_having_current_birthday()
        .build();

    // Generate 9 blocks that have no value for us, starting at the birthday height.
    let not_our_value = Zatoshis::const_from_u64(10000);
    let not_our_key = T::random_fvk(st.rng_mut());
    let (initial_height, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    for _ in 1..9 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }

    // Now, generate a block that belongs to our wallet
    let (received_tx_height, _, _) = st.generate_next_block(
        &T::test_account_fvk(&st),
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(500000),
    );

    // Generate some more blocks to get above our anchor height
    for _ in 0..15 {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    }

    // Scan a block range that includes our received note, but skips some blocks we need to
    // make it spendable.
    st.scan_cached_blocks(initial_height + 5, 20);

    // Verify that the received note is not considered spendable
    let account = st.test_account().unwrap();
    let account_id = account.id();
    let spendable = T::select_spendable_notes(
        &st,
        account_id,
        TargetValue::AtLeast(Zatoshis::const_from_u64(300000)),
        TargetHeight::from(received_tx_height + 10),
        ConfirmationsPolicy::default(),
        &[],
    )
    .unwrap();

    assert_eq!(spendable.len(), 0);

    // Scan the blocks we skipped
    st.scan_cached_blocks(initial_height, 5);

    // Verify that the received note is now considered spendable
    let spendable = T::select_spendable_notes(
        &st,
        account_id,
        TargetValue::AtLeast(Zatoshis::const_from_u64(300000)),
        TargetHeight::from(received_tx_height + 10),
        ConfirmationsPolicy::default(),
        &[],
    )
    .unwrap();

    assert_eq!(spendable.len(), 1);
}

/// A gap in scanned coverage directly below the policy depth withholds the anchor: the wallet
/// cannot know that its latest checkpoint carries the tree state at that depth. Scanning the
/// gap restores the anchor without any new checkpoint, since the gap's blocks add no
/// commitments.
pub fn checkpoint_gaps<T: ShieldedPoolTester, Dsf: DataStoreFactory>(
    ds_factory: Dsf,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500000));

    let account = st.test_account().cloned().unwrap();
    let birthday = account.birthday().height();
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let not_our_value = Zatoshis::const_from_u64(10000);

    // Nine empty blocks, then a block carrying a foreign output. Scanning only the last leaves
    // the wallet with checkpoints at `birthday` and `birthday + 10` and no scanned coverage in
    // between.
    const GAP_BLOCKS: u32 = 9;
    for _ in 0..GAP_BLOCKS {
        st.generate_empty_block();
    }
    let (checkpoint_above_gap, _, _) =
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, not_our_value);
    assert_eq!(checkpoint_above_gap, birthday + GAP_BLOCKS + 1);
    st.scan_cached_blocks(checkpoint_above_gap, 1);

    let selection_policy = ConfirmationsPolicy::new_unchecked(
        1,
        5,
        #[cfg(feature = "transparent-inputs")]
        false,
    );
    let spend_policy = ConfirmationsPolicy::new_symmetrical_unchecked(
        5,
        #[cfg(feature = "transparent-inputs")]
        false,
    );
    let input_selector = GreedyInputSelector::<Dsf::DataStore>::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let to = T::fvk_default_address(&not_our_key).to_zcash_address(st.network());
    let request = || {
        TransactionRequest::new(vec![Payment::without_memo(
            to.clone(),
            Zatoshis::const_from_u64(10000),
        )])
        .unwrap()
    };

    // The policy depth lies inside the gap: there is no anchor, so nothing is selectable and
    // a spend is refused rather than built against the older checkpoint.
    let spendable = T::select_spendable_notes(
        &st,
        account.id(),
        TargetValue::AtLeast(Zatoshis::const_from_u64(300000)),
        TargetHeight::from(birthday + 5),
        selection_policy,
        &[],
    )
    .unwrap();
    assert!(
        spendable.is_empty(),
        "the policy depth lies in the unscanned gap, so there is no anchor"
    );
    assert_matches!(
        st.spend(
            &input_selector,
            &change_strategy,
            account.usk(),
            request(),
            OvkPolicy::Sender,
            spend_policy,
        ),
        Err(Error::ScanRequired)
    );

    // Scanning the gap restores the anchor: the checkpoint at `birthday` carries the tree
    // state at every height through `birthday + 9`.
    st.scan_cached_blocks(birthday + 1, GAP_BLOCKS as usize);

    let spendable = T::select_spendable_notes(
        &st,
        account.id(),
        TargetValue::AtLeast(Zatoshis::const_from_u64(300000)),
        TargetHeight::from(birthday + 5),
        selection_policy,
        &[],
    )
    .unwrap();
    assert_eq!(spendable.len(), 1);
    assert_matches!(
        st.spend(
            &input_selector,
            &change_strategy,
            account.usk(),
            request(),
            OvkPolicy::Sender,
            spend_policy,
        ),
        Ok(_)
    );
}

/// Reads, from any pool's note commitment tree, whether a witness for `note_position` as of
/// `anchor_height` is still constructible, the set of surviving checkpoint heights, and the set
/// of retained-anchor heights.
#[allow(clippy::type_complexity)]
fn tree_anchor_state<S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &mut ShardTree<S, DEPTH, SHARD_HEIGHT>,
    note_position: Position,
    anchor_height: BlockHeight,
) -> Result<(bool, BTreeSet<BlockHeight>, BTreeSet<BlockHeight>), ShardTreeError<S::Error>>
where
    S: ShardStore<CheckpointId = BlockHeight>,
    S::H: Hashable + Clone + PartialEq,
{
    let witness_computable = tree
        .witness_at_checkpoint_id(note_position, &anchor_height)?
        .is_some();
    let retained = tree
        .store()
        .retained_checkpoints()
        .map_err(ShardTreeError::Storage)?;
    let checkpoint_count = tree
        .store()
        .checkpoint_count()
        .map_err(ShardTreeError::Storage)?;
    let mut survivors = BTreeSet::new();
    tree.store()
        .for_each_checkpoint(checkpoint_count, |cid, _| {
            survivors.insert(*cid);
            Ok(())
        })
        .map_err(ShardTreeError::Storage)?;
    Ok((witness_computable, survivors, retained))
}

/// A wallet-level test for note-commitment-tree *anchor retention*: once NU6.3 (Ironwood) is
/// active, checkpoints on the anchor-retention interval are retained as durable anchors, exempt
/// from the ordinary `PRUNING_DEPTH`-checkpoint pruning budget, so that their roots and the
/// witnesses anchored to them remain computable even after they age far behind the chain tip.
///
/// The interval is supplied by the caller (the pruning depth is read from
/// `crate::data_api::ll::wallet`, so this test tracks whatever value the implementation defines).
/// Passing a short interval keeps the test cheap: the scan must reach a boundary more than
/// `PRUNING_DEPTH` checkpoints behind the tip, which at the ZIP 318 interval means generating
/// several hundred blocks.
///
/// The test:
/// - Activates NU6.3 from the Sapling activation height, so anchor retention is live and its
///   floor equals the account birthday.
/// - Receives a single note early, capturing its note-commitment-tree position.
/// - Scans forward in a single batch until an interval-aligned anchor has aged *more than
///   `PRUNING_DEPTH` checkpoints* behind the chain tip — so it would have been pruned to enforce
///   the checkpoint budget had it not been retained.
/// - Proves survival behaviorally: a witness for the received note *as of that buried anchor* is
///   still constructible (it would be `None` if the anchor checkpoint had been pruned).
/// - Confirms the anchors did not consume the pruning budget: the ordinary checkpoint immediately
///   above the buried anchor *was* pruned, exactly the interval-aligned anchors at/above the floor
///   are retained, and the full `PRUNING_DEPTH` window of checkpoints at the chain tip survives.
pub fn anchor_checkpoints_retained_across_deep_scan<
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
>(
    ds_factory: Dsf,
    cache: impl TestCache,
    interval: AnchorRetentionInterval,
) {
    let interval_blocks = interval.block_count().get();

    // A network on which NU6.3 (Ironwood) is active from the Sapling activation height, so anchor
    // retention is live with its floor at the account birthday.
    let activation = BlockHeight::from_u32(100_000);
    let ironwood_active_network = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, activation)
        .expect("the activation heights are in activation order");

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_anchor_retention_interval(interval)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<T>();

    // Receive a single note; its position is captured after it is deeply confirmed, below.
    let (received_height, _, _) =
        st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
    let received = u32::from(received_height);
    let floor = u32::from(activation);

    // The first interval-aligned anchor height at or above the retention floor and strictly above
    // the received note, so the note's position precedes the anchor's checkpoint.
    let mut anchor = u32::from(
        anchor_grid(st.network(), interval).boundary_at_or_above(BlockHeight::from(floor)),
    );
    while anchor <= received {
        anchor += interval_blocks;
    }

    // Scan forward in a single batch so the anchor ages more than `PRUNING_DEPTH` checkpoints
    // behind the tip: without retention it would be pruned to enforce the checkpoint budget.
    let tip = anchor + PRUNING_DEPTH + 10;

    // Fillers pay a non-wallet key, so each block still adds a commitment (and thus a checkpoint)
    // without changing the received note's position or the wallet's spendable set.
    let not_our_fvk = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let filler_count = tip - received;
    for _ in 0..filler_count {
        st.generate_next_block(
            &not_our_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
    }
    st.scan_cached_blocks(received_height + 1, filler_count as usize);

    // Capture the received note's commitment-tree position now that it is deeply confirmed.
    let account_id = st.get_account().id();
    let spendable = T::select_spendable_notes(
        &st,
        account_id,
        TargetValue::AtLeast(Zatoshis::const_from_u64(1)),
        TargetHeight::from(BlockHeight::from(tip + 1)),
        ConfirmationsPolicy::MIN,
        &[],
    )
    .unwrap();
    let note_position = spendable
        .first()
        .expect("the received note is spendable")
        .note_commitment_tree_position();

    let anchor_height = BlockHeight::from(anchor);
    let (witness_computable, survivors, retained) = match T::SHIELDED_PROTOCOL {
        ShieldedPool::Sapling => st
            .wallet_mut()
            .with_sapling_tree_mut(|tree| tree_anchor_state(tree, note_position, anchor_height))
            .unwrap(),
        #[cfg(feature = "orchard")]
        ShieldedPool::Orchard => st
            .wallet_mut()
            .with_orchard_tree_mut(|tree| tree_anchor_state(tree, note_position, anchor_height))
            .unwrap(),
        other => {
            unreachable!("anchor retention test covers only Sapling and Orchard, got {other:?}")
        }
    };

    // The witness for the received note, anchored at the buried anchor, must still be computable —
    // impossible if that checkpoint had been pruned.
    assert!(
        witness_computable,
        "a witness for the received note as of the retained anchor at height {anchor} \
         must still be constructible",
    );

    // Exactly the interval-aligned checkpoints at or above the retention floor are retained.
    let expected_anchors: BTreeSet<BlockHeight> = (floor..=tip)
        .map(BlockHeight::from)
        .filter(|h| anchor_grid(st.network(), interval).is_boundary(*h))
        .collect();
    assert_eq!(
        retained, expected_anchors,
        "only the interval-aligned anchors at/above the NU6.3 floor should be retained",
    );

    // The buried anchor survives, but the ordinary checkpoint immediately above it was pruned — so
    // its survival is due to retention, not to pruning having failed to run.
    assert!(
        survivors.contains(&anchor_height),
        "the buried anchor checkpoint must survive",
    );
    assert!(
        !survivors.contains(&BlockHeight::from(anchor + 1)),
        "the ordinary checkpoint just above the buried anchor must have been pruned",
    );

    // The anchors did not consume the pruning budget: the full `PRUNING_DEPTH` window of
    // checkpoints at the chain tip is still retained.
    for h in (tip - PRUNING_DEPTH + 1)..=tip {
        assert!(
            survivors.contains(&BlockHeight::from(h)),
            "checkpoint at tip-window height {h} must be retained",
        );
    }
}

/// A grid boundary that lands on a block containing no note commitments in ANY pool must still be
/// checkpointed and retained. Scanning checkpoints a block only at its last note commitment, so
/// such a block produces no checkpoint of its own in any tree and the cross-pool ensure step has
/// nothing to copy; unless the retained heights are ensured explicitly, the retained grid gains a
/// permanent hole there — on mainnet a sizeable fraction of blocks carry no shielded outputs —
/// and a ZIP 318 crossing anchored to the hole can never be proved.
///
/// The scan must cover the boundaries in a SINGLE batch: scanning block-by-block masks the gap,
/// because every batch checkpoints its starting frontier, so each height gets a checkpoint as the
/// next block's batch begins.
#[cfg(feature = "orchard")]
pub fn empty_boundary_blocks_are_checkpointed_and_retained<
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
>(
    ds_factory: Dsf,
    cache: impl TestCache,
    interval: AnchorRetentionInterval,
) {
    let interval_blocks = interval.block_count().get();

    // A network on which NU6.3 (Ironwood) is active from the Sapling activation height, so anchor
    // retention is live with its floor at the account birthday.
    let activation = BlockHeight::from_u32(100_000);
    let ironwood_active_network = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, activation)
        .expect("the activation heights are in activation order");

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_anchor_retention_interval(interval)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<T>();

    // Receive a single note; its position is captured after the batch scan, below.
    let (received_height, _, _) =
        st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
    let received = u32::from(received_height);

    // The first two boundaries strictly above the received note, plus slack so neither boundary
    // is the final block of the batch.
    let first_boundary = {
        let mut b = u32::from(anchor_grid(st.network(), interval).boundary_at_or_above(activation));
        while b <= received {
            b += interval_blocks;
        }
        b
    };
    let boundaries = [first_boundary, first_boundary + interval_blocks];
    let tip = boundaries[1] + 2;

    // Fillers pay a non-wallet key so that ordinary blocks each carry a commitment, but every
    // BOUNDARY block is generated empty: no note commitments in any pool, and so no checkpoint
    // of its own.
    let not_our_fvk = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    for height in (received + 1)..=tip {
        let generated =
            if anchor_grid(st.network(), interval).is_boundary(BlockHeight::from_u32(height)) {
                st.generate_empty_block().0
            } else {
                st.generate_next_block(
                    &not_our_fvk,
                    AddressType::DefaultExternal,
                    Zatoshis::const_from_u64(10_000),
                )
                .0
            };
        assert_eq!(u32::from(generated), height, "cache height must track");
    }
    // One batch, covering both boundaries.
    st.scan_cached_blocks(received_height + 1, (tip - received) as usize);

    // Capture the received note's commitment-tree position.
    let account_id = st.get_account().id();
    let spendable = T::select_spendable_notes(
        &st,
        account_id,
        TargetValue::AtLeast(Zatoshis::const_from_u64(1)),
        TargetHeight::from(BlockHeight::from_u32(tip + 1)),
        ConfirmationsPolicy::MIN,
        &[],
    )
    .unwrap();
    let note_position = spendable
        .first()
        .expect("the received note is spendable")
        .note_commitment_tree_position();

    for boundary in boundaries {
        let anchor_height = BlockHeight::from_u32(boundary);
        let (witness_computable, survivors, retained) = match T::SHIELDED_PROTOCOL {
            ShieldedPool::Sapling => st
                .wallet_mut()
                .with_sapling_tree_mut(|tree| tree_anchor_state(tree, note_position, anchor_height))
                .unwrap(),
            ShieldedPool::Orchard => st
                .wallet_mut()
                .with_orchard_tree_mut(|tree| tree_anchor_state(tree, note_position, anchor_height))
                .unwrap(),
            other => {
                unreachable!("this test covers only Sapling and Orchard, got {other:?}")
            }
        };

        assert!(
            survivors.contains(&anchor_height),
            "the empty boundary block at height {boundary} must be checkpointed",
        );
        assert!(
            retained.contains(&anchor_height),
            "the checkpoint at the empty boundary height {boundary} must be retained",
        );
        // The checkpoint must be USABLE as an anchor: it commits to the tree state as of the last
        // note commitment at or before the boundary, so the received note has a witness there.
        assert!(
            witness_computable,
            "a witness for the received note as of the empty boundary at height {boundary} \
             must be constructible",
        );
    }

    // The pool-crossing destination tree gains the same retained checkpoints even though it holds
    // no commitments at all, keeping the cross-pool checkpoint sets consistent.
    let ironwood_retained = st
        .wallet_mut()
        .with_ironwood_tree_mut(|tree| {
            tree.store()
                .retained_checkpoints()
                .map_err(ShardTreeError::Storage)
        })
        .unwrap()
        .expect("the data store maintains an Ironwood tree");
    for boundary in boundaries {
        assert!(
            ironwood_retained.contains(&BlockHeight::from_u32(boundary)),
            "the Ironwood tree must retain the empty boundary at height {boundary}",
        );
    }
}

/// The order in which [`retained_boundaries_below_window_are_usable_anchors`] scans the batch
/// that holds the anchor-retention boundaries.
#[cfg(feature = "orchard")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundaryScanOrder {
    /// The wallet learns of a distant chain tip, then scans the batch that holds the boundaries.
    /// The boundaries lie below the checkpoint window.
    Forward,
    /// The wallet scans the checkpoint window at the chain tip first, which fills the checkpoint
    /// budget, and then scans the older batch that holds the boundaries.
    TipFirst,
}

/// Whether a tree holds a checkpoint at an anchor height, retains it, and can compute a note's
/// witness at it.
#[cfg(feature = "orchard")]
#[derive(Debug, PartialEq, Eq)]
struct RetainedAnchorState {
    checkpointed: bool,
    retained: bool,
    witness_computable: bool,
}

/// Returns the [`RetainedAnchorState`] of `tree` at `anchor_height` for the note at
/// `note_position`. A witness that the tree cannot compute, for any reason, counts as not
/// computable.
#[cfg(feature = "orchard")]
fn retained_anchor_state<S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &mut ShardTree<S, DEPTH, SHARD_HEIGHT>,
    note_position: Position,
    anchor_height: BlockHeight,
) -> Result<RetainedAnchorState, ShardTreeError<S::Error>>
where
    S: ShardStore<CheckpointId = BlockHeight>,
    S::H: Hashable + Clone + PartialEq,
{
    let checkpointed = tree
        .store()
        .get_checkpoint(&anchor_height)
        .map_err(ShardTreeError::Storage)?
        .is_some();
    let retained = tree
        .store()
        .retained_checkpoints()
        .map_err(ShardTreeError::Storage)?
        .contains(&anchor_height);
    let witness_computable = matches!(
        tree.witness_at_checkpoint_id(note_position, &anchor_height),
        Ok(Some(_))
    );
    Ok(RetainedAnchorState {
        checkpointed,
        retained,
        witness_computable,
    })
}

/// Returns, for each retained checkpoint of `tree`, whether the tree can compute its root.
#[cfg(feature = "orchard")]
fn retained_checkpoint_roots<S, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &mut ShardTree<S, DEPTH, SHARD_HEIGHT>,
) -> Result<BTreeMap<BlockHeight, bool>, ShardTreeError<S::Error>>
where
    S: ShardStore<CheckpointId = BlockHeight>,
    S::H: Hashable + Clone + PartialEq,
{
    let retained = tree
        .store()
        .retained_checkpoints()
        .map_err(ShardTreeError::Storage)?;
    let mut roots = BTreeMap::new();
    for height in retained {
        let computable = matches!(tree.root_at_checkpoint_id(&height), Ok(Some(_)));
        roots.insert(height, computable);
    }
    Ok(roots)
}

/// Anchor-retention boundaries that lie below the checkpoint window, on blocks that carry no
/// note commitment, are checkpointed and retained in every tree, and each such checkpoint is a
/// usable anchor: its root is computable, and the received note has a witness there. This holds
/// whether the wallet scans the boundaries before or after the checkpoint window at the tip.
#[cfg(feature = "orchard")]
pub fn retained_boundaries_below_window_are_usable_anchors<
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
>(
    ds_factory: Dsf,
    cache: impl TestCache,
    interval: AnchorRetentionInterval,
    scan_order: BoundaryScanOrder,
) {
    /// The number of blocks between the last boundary and the bottom of the checkpoint window.
    const BLOCKS_BELOW_WINDOW: u32 = 20;
    /// The number of blocks by which the chain tip advances after the wallet scans the
    /// checkpoint window, in the tip-first order. The advance creates enough checkpoints to
    /// exceed the checkpoint budget, so the oldest checkpoints are pruned.
    const TIP_ADVANCE: u32 = 20;

    let interval_blocks = interval.block_count().get();

    // A network on which NU6.3 (Ironwood) is active from the Sapling activation height, so anchor
    // retention is live with its floor at the account birthday.
    let activation = BlockHeight::from_u32(100_000);
    let ironwood_active_network = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, activation)
        .expect("the activation heights are in activation order");

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_anchor_retention_interval(interval)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<T>();

    let (received_height, _, _) =
        st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
    let received = u32::from(received_height);
    let account_id = st.get_account().id();
    let note_position = T::select_spendable_notes(
        &st,
        account_id,
        TargetValue::AtLeast(Zatoshis::const_from_u64(1)),
        TargetHeight::from(received_height + 1),
        ConfirmationsPolicy::MIN,
        &[],
    )
    .unwrap()
    .first()
    .expect("the received note is selectable")
    .note_commitment_tree_position();

    // Boundaries strictly above the received note. Every boundary block is empty, so it has no
    // checkpoint of its own, and the block below it carries between one and
    // `MAX_OUTPUTS_BELOW_BOUNDARY` commitments, so the leaf that ends it falls at varying
    // positions within its subtree.
    const BOUNDARY_COUNT: u32 = 6;
    const MAX_OUTPUTS_BELOW_BOUNDARY: u32 = 3;
    let first_boundary = {
        let mut b = u32::from(anchor_grid(st.network(), interval).boundary_at_or_above(activation));
        while b <= received + 1 {
            b += interval_blocks;
        }
        b
    };
    let boundaries = (0..BOUNDARY_COUNT)
        .map(|i| first_boundary + i * interval_blocks)
        .collect::<Vec<_>>();
    let batch_end = boundaries[boundaries.len() - 1] + 2;
    let tip = batch_end + BLOCKS_BELOW_WINDOW + PRUNING_DEPTH;

    // Above the boundary batch every block carries a commitment, so scanning the checkpoint
    // window creates a checkpoint at each of its heights and exceeds the checkpoint budget.
    let not_our_fvk = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let filler = || {
        FakeCompactOutput::new(
            not_our_fvk.clone(),
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        )
    };
    for height in (received + 1)..=(tip + TIP_ADVANCE) {
        let below_batch_end = height <= batch_end;
        let generated = if below_batch_end
            && anchor_grid(st.network(), interval).is_boundary(BlockHeight::from_u32(height))
        {
            st.generate_empty_block().0
        } else if let Some(index) = boundaries
            .iter()
            .position(|boundary| below_batch_end && *boundary == height + 1)
        {
            let output_count = (index as u32 % MAX_OUTPUTS_BELOW_BOUNDARY) + 1;
            let outputs = (0..output_count).map(|_| filler()).collect::<Vec<_>>();
            st.generate_next_block_multi(&outputs).0
        } else {
            st.generate_next_block_multi(&[filler()]).0
        };
        assert_eq!(u32::from(generated), height, "cache height must track");
    }

    st.wallet_mut()
        .update_chain_tip(BlockHeight::from_u32(tip))
        .unwrap();
    let window_start = tip - (PRUNING_DEPTH - 1);
    if scan_order == BoundaryScanOrder::TipFirst {
        st.scan_cached_blocks(BlockHeight::from_u32(window_start), PRUNING_DEPTH as usize);
        st.wallet_mut()
            .update_chain_tip(BlockHeight::from_u32(tip + TIP_ADVANCE))
            .unwrap();
        st.scan_cached_blocks(BlockHeight::from_u32(tip + 1), TIP_ADVANCE as usize);
        let min_checkpoint = match T::SHIELDED_PROTOCOL {
            ShieldedPool::Sapling => st
                .wallet_mut()
                .with_sapling_tree_mut(|tree| {
                    tree.store()
                        .min_checkpoint_id()
                        .map_err(ShardTreeError::Storage)
                })
                .unwrap(),
            ShieldedPool::Orchard => st
                .wallet_mut()
                .with_orchard_tree_mut(|tree| {
                    tree.store()
                        .min_checkpoint_id()
                        .map_err(ShardTreeError::Storage)
                })
                .unwrap(),
            other => {
                unreachable!("this test covers only Sapling and Orchard, got {other:?}")
            }
        };
        assert!(
            min_checkpoint > Some(BlockHeight::from_u32(batch_end)),
            "test invariant: the oldest checkpoint must lie above the boundary batch, \
             found {min_checkpoint:?}",
        );
    }
    // One batch, covering both boundaries, entirely below the checkpoint window.
    st.scan_cached_blocks(received_height + 1, (batch_end - received) as usize);

    for &boundary in &boundaries {
        let anchor_height = BlockHeight::from_u32(boundary);
        let state = match T::SHIELDED_PROTOCOL {
            ShieldedPool::Sapling => st
                .wallet_mut()
                .with_sapling_tree_mut(|tree| {
                    retained_anchor_state(tree, note_position, anchor_height)
                })
                .unwrap(),
            ShieldedPool::Orchard => st
                .wallet_mut()
                .with_orchard_tree_mut(|tree| {
                    retained_anchor_state(tree, note_position, anchor_height)
                })
                .unwrap(),
            other => {
                unreachable!("this test covers only Sapling and Orchard, got {other:?}")
            }
        };
        assert_eq!(
            state,
            RetainedAnchorState {
                checkpointed: true,
                retained: true,
                witness_computable: true,
            },
            "the empty boundary at height {boundary} must be a retained checkpoint at which the \
             received note has a witness ({scan_order:?})",
        );
    }

    // Each callback must be a closure: `with_*_tree_mut` requires a callback that is generic over
    // the lifetime of the tree it receives, which a function item does not satisfy.
    #[allow(clippy::redundant_closure)]
    let roots = [
        (
            "Sapling",
            st.wallet_mut()
                .with_sapling_tree_mut(|tree| retained_checkpoint_roots(tree))
                .unwrap(),
        ),
        (
            "Orchard",
            st.wallet_mut()
                .with_orchard_tree_mut(|tree| retained_checkpoint_roots(tree))
                .unwrap(),
        ),
        (
            "Ironwood",
            st.wallet_mut()
                .with_ironwood_tree_mut(|tree| retained_checkpoint_roots(tree))
                .unwrap()
                .expect("the data store maintains an Ironwood tree"),
        ),
    ];
    for (pool, roots) in roots {
        for &boundary in &boundaries {
            assert!(
                roots.contains_key(&BlockHeight::from_u32(boundary)),
                "the {pool} tree must retain the boundary at height {boundary} ({scan_order:?})",
            );
        }
        let unusable = roots
            .iter()
            .filter(|(_, computable)| !**computable)
            .map(|(height, _)| *height)
            .collect::<Vec<_>>();
        assert!(
            unusable.is_empty(),
            "the {pool} tree cannot compute the root of retained checkpoints {unusable:?} \
             ({scan_order:?})",
        );
    }
}

#[cfg(feature = "orchard")]
pub fn pool_crossing_required<P0: ShieldedPoolTester, P1: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    // TODO: Allow for Orchard activation after Sapling
    // Here we choose P0, but this has no effect since we supply the viewing keys
    // and generate the blocks directly on the state.
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<P0>();

    let account = st.test_account().cloned().unwrap();

    let p0_fvk = P0::test_account_fvk(&st);

    let p1_fvk = P1::test_account_fvk(&st);
    let p1_to = P1::fvk_default_address(&p1_fvk);

    let note_value = Zatoshis::const_from_u64(350000);
    st.generate_next_block(&p0_fvk, AddressType::DefaultExternal, note_value);
    st.scan_cached_blocks(account.birthday().height(), 2);

    let initial_balance = note_value;
    assert_eq!(st.get_total_balance(account.id()), initial_balance);
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        initial_balance
    );

    let transfer_amount = Zatoshis::const_from_u64(200000);
    let p0_to_p1 = TransactionRequest::new(vec![Payment::without_memo(
        p1_to.to_zcash_address(st.network()),
        transfer_amount,
    )])
    .unwrap();

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, P1::SHIELDED_PROTOCOL);
    let proposal0 = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            p0_to_p1,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let _min_target_height = proposal0.min_target_height();
    assert_eq!(proposal0.steps().len(), 1);
    let step0 = &proposal0.steps().head;

    // We expect 4 logical actions, two per pool (due to padding).
    let expected_fee = Zatoshis::const_from_u64(20000);
    assert_eq!(step0.balance().fee_required(), expected_fee);

    let expected_change = (note_value - transfer_amount - expected_fee).unwrap();
    let proposed_change = step0.balance().proposed_change();
    assert_eq!(proposed_change.len(), 1);
    let change_output = proposed_change.first().unwrap();
    // Since this is a cross-pool transfer, change will be sent to the preferred pool.
    assert_eq!(
        change_output.output_pool(),
        PoolType::Shielded(std::cmp::max(ShieldedPool::Sapling, ShieldedPool::Orchard))
    );
    assert_eq!(change_output.value(), expected_change);

    let txids = st.create_proposed_expecting(&proposal0, 1);

    let (h, _) = st.generate_next_block_including(txids[0]);
    st.scan_cached_blocks(h, 1);

    assert_eq!(
        st.get_total_balance(account.id()),
        (initial_balance - expected_fee).unwrap()
    );
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        (initial_balance - expected_fee).unwrap()
    );
}

#[cfg(feature = "orchard")]
pub fn fully_funded_fully_private<P0: ShieldedPoolTester, P1: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    // TODO: Allow for Orchard activation after Sapling
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<P0>();

    let account = st.test_account().cloned().unwrap();

    let p0_fvk = P0::test_account_fvk(&st);

    let p1_fvk = P1::test_account_fvk(&st);
    let p1_to = P1::fvk_default_address(&p1_fvk);

    let note_value = Zatoshis::const_from_u64(350000);
    st.generate_next_block(&p0_fvk, AddressType::DefaultExternal, note_value);
    st.generate_next_block(&p1_fvk, AddressType::DefaultExternal, note_value);
    st.scan_cached_blocks(account.birthday().height(), 2);

    let initial_balance = (note_value * 2u64).unwrap();
    assert_eq!(st.get_total_balance(account.id()), initial_balance);
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        initial_balance
    );

    let transfer_amount = Zatoshis::const_from_u64(200000);
    let p0_to_p1 = TransactionRequest::new(vec![Payment::without_memo(
        p1_to.to_zcash_address(st.network()),
        transfer_amount,
    )])
    .unwrap();

    let input_selector = GreedyInputSelector::new();
    // We set the default change output pool to P0, because we want to verify later that
    // change is actually sent to P1 (as the transaction is fully fundable from P1).
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, P0::SHIELDED_PROTOCOL);
    let proposal0 = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            p0_to_p1,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let _min_target_height = proposal0.min_target_height();
    assert_eq!(proposal0.steps().len(), 1);
    let step0 = &proposal0.steps().head;

    // We expect 2 logical actions, since either pool can pay the full balance required
    // and note selection should choose the fully-private path.
    let expected_fee = Zatoshis::const_from_u64(10000);
    assert_eq!(step0.balance().fee_required(), expected_fee);

    let expected_change = (note_value - transfer_amount - expected_fee).unwrap();
    let proposed_change = step0.balance().proposed_change();
    assert_eq!(proposed_change.len(), 1);
    let change_output = proposed_change.first().unwrap();
    // Since there are sufficient funds in either pool, change is kept in the same pool as
    // the source note (the target pool), and does not necessarily follow preference order.
    assert_eq!(
        change_output.output_pool(),
        PoolType::Shielded(P1::SHIELDED_PROTOCOL)
    );
    assert_eq!(change_output.value(), expected_change);

    let txids = st.create_proposed_expecting(&proposal0, 1);

    let (h, _) = st.generate_next_block_including(txids[0]);
    st.scan_cached_blocks(h, 1);

    assert_eq!(
        st.get_total_balance(account.id()),
        (initial_balance - expected_fee).unwrap()
    );
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        (initial_balance - expected_fee).unwrap()
    );
}

#[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
pub fn fully_funded_send_to_t<P0: ShieldedPoolTester, P1: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    // TODO: Allow for Orchard activation after Sapling
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<P0>();

    let account = st.test_account().cloned().unwrap();

    let p0_fvk = P0::test_account_fvk(&st);
    let p1_fvk = P1::test_account_fvk(&st);
    let (p1_to, _) = account.usk().default_transparent_address();

    let note_value = Zatoshis::const_from_u64(350000);
    st.generate_next_block(&p0_fvk, AddressType::DefaultExternal, note_value);
    st.generate_next_block(&p1_fvk, AddressType::DefaultExternal, note_value);
    st.scan_cached_blocks(account.birthday().height(), 2);

    let initial_balance = (note_value * 2u64).unwrap();
    assert_eq!(st.get_total_balance(account.id()), initial_balance);
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        initial_balance
    );

    let transfer_amount = Zatoshis::const_from_u64(200000);
    let p0_to_p1 = TransactionRequest::new(vec![Payment::without_memo(
        Address::Transparent(p1_to).to_zcash_address(st.network()),
        transfer_amount,
    )])
    .unwrap();

    let input_selector = GreedyInputSelector::new();
    // We set the default change output pool to P0, because we want to verify later that
    // change is actually sent to P1 (as the transaction is fully fundable from P1).
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, P0::SHIELDED_PROTOCOL);
    let proposal0 = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            p0_to_p1,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let _min_target_height = proposal0.min_target_height();
    assert_eq!(proposal0.steps().len(), 1);
    let step0 = &proposal0.steps().head;

    // We expect 3 logical actions, one for the transparent output and two for the source pool.
    let expected_fee = Zatoshis::const_from_u64(15000);
    assert_eq!(step0.balance().fee_required(), expected_fee);

    let expected_change = (note_value - transfer_amount - expected_fee).unwrap();
    let proposed_change = step0.balance().proposed_change();
    assert_eq!(proposed_change.len(), 1);
    let change_output = proposed_change.first().unwrap();
    // Since there are sufficient funds in either pool, change is kept in the same pool as
    // the source note (the target pool), and does not necessarily follow preference order.
    // The source note will always be sapling, as we spend Sapling funds preferentially.
    assert_eq!(change_output.output_pool(), PoolType::SAPLING);
    assert_eq!(change_output.value(), expected_change);

    let txids = st.create_proposed_expecting(&proposal0, 1);

    let (h, _) = st.generate_next_block_including(txids[0]);
    st.scan_cached_blocks(h, 1);

    // Since the recipient address is in the same account, the total balance includes the transfer
    // amount.
    assert_eq!(
        st.get_total_balance(account.id()),
        (initial_balance - expected_fee).unwrap()
    );
    // The spendable balance doesn't include the transparent value, so it excludes the transfer
    // amount.
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        (initial_balance - transfer_amount - expected_fee).unwrap()
    );
}

#[cfg(feature = "orchard")]
pub fn multi_pool_checkpoint<P0: ShieldedPoolTester, P1: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    // TODO: Allow for Orchard activation after Sapling
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<P0>();

    let account = st.test_account().cloned().unwrap();
    let acct_id = account.id();

    let p0_fvk = P0::test_account_fvk(&st);
    let p1_fvk = P1::test_account_fvk(&st);

    // Add some funds to the wallet; we add two notes to allow successive spends. Also,
    // we will generate a note in the P1 pool to ensure that we have some tree state.
    let note_value = Zatoshis::const_from_u64(500000);
    let (start_height, _, _) =
        st.generate_next_block(&p0_fvk, AddressType::DefaultExternal, note_value);
    st.generate_next_block(&p0_fvk, AddressType::DefaultExternal, note_value);
    st.generate_next_block(&p1_fvk, AddressType::DefaultExternal, note_value);
    let scanned = st.scan_cached_blocks(start_height, 3);

    let next_to_scan = scanned.scanned_range().end;

    let initial_balance = (note_value * 3u64).unwrap();
    assert_eq!(st.get_total_balance(acct_id), initial_balance);
    assert_eq!(
        st.get_spendable_balance(acct_id, ConfirmationsPolicy::MIN),
        initial_balance
    );

    // Generate several empty blocks
    for _ in 0..10 {
        st.generate_empty_block();
    }

    // Scan into the middle of the empty range
    let scanned = st.scan_cached_blocks(next_to_scan, 5);
    let next_to_scan = scanned.scanned_range().end;

    // The initial balance should be unchanged.
    assert_eq!(st.get_total_balance(acct_id), initial_balance);
    assert_eq!(
        st.get_spendable_balance(acct_id, ConfirmationsPolicy::MIN),
        initial_balance
    );

    // Set up the fee rule and input selector we'll use for all the transfers.
    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, P1::SHIELDED_PROTOCOL);

    // First, send funds just to P0
    let transfer_amount = Zatoshis::const_from_u64(200000);
    let p0_transfer = TransactionRequest::new(vec![Payment::without_memo(
        P0::random_address(st.rng_mut()).to_zcash_address(st.network()),
        transfer_amount,
    )])
    .unwrap();
    let res = st
        .spend(
            &input_selector,
            &change_strategy,
            account.usk(),
            p0_transfer,
            OvkPolicy::Sender,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    st.generate_next_block_including(*res.first());

    let expected_fee = Zatoshis::const_from_u64(10000);
    let expected_change = (note_value - transfer_amount - expected_fee).unwrap();
    assert_eq!(
        st.get_total_balance(acct_id),
        ((note_value * 2u64).unwrap() + expected_change).unwrap()
    );
    assert_eq!(
        st.get_pending_change(acct_id, ConfirmationsPolicy::MIN),
        expected_change
    );

    // In the next block, send funds to both P0 and P1
    let both_transfer = TransactionRequest::new(vec![
        Payment::without_memo(
            P0::random_address(st.rng_mut()).to_zcash_address(st.network()),
            transfer_amount,
        ),
        Payment::without_memo(
            P1::random_address(st.rng_mut()).to_zcash_address(st.network()),
            transfer_amount,
        ),
    ])
    .unwrap();
    let res = st
        .spend(
            &input_selector,
            &change_strategy,
            account.usk(),
            both_transfer,
            OvkPolicy::Sender,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    st.generate_next_block_including(*res.first());

    // Generate a few more empty blocks
    for _ in 0..5 {
        st.generate_empty_block();
    }

    // Generate another block with funds for us
    let (max_height, _, _) =
        st.generate_next_block(&p0_fvk, AddressType::DefaultExternal, note_value);

    // Scan everything.
    st.scan_cached_blocks(
        next_to_scan,
        usize::try_from(u32::from(max_height) - u32::from(next_to_scan) + 1).unwrap(),
    );

    let expected_final = (initial_balance + note_value
        - (transfer_amount * 3u64).unwrap()
        - (expected_fee * 3u64).unwrap())
    .unwrap();
    assert_eq!(st.get_total_balance(acct_id), expected_final);

    // Every scanned height lies within `PRUNING_DEPTH` of the chain tip, so each one carries a
    // checkpoint in both trees, at the position of the nearest preceding commitment in that
    // tree.
    let expected_checkpoints_p0: Vec<(BlockHeight, Option<Position>)> = [(99999u32, None)]
        .into_iter()
        .chain([(100000, Some(0u64))])
        .chain((100001..=100012).map(|h| (h, Some(1))))
        .chain([(100013, Some(3))])
        .chain((100014..=100019).map(|h| (h, Some(5))))
        .chain([(100020, Some(6))])
        .map(|(h, pos)| (BlockHeight::from(h), pos.map(Position::from)))
        .collect();

    let expected_checkpoints_p1: Vec<(BlockHeight, Option<Position>)> = [(99999u32, None)]
        .into_iter()
        .chain([(100000, None), (100001, None)])
        .chain((100002..=100013).map(|h| (h, Some(0u64))))
        .chain((100014..=100020).map(|h| (h, Some(2))))
        .map(|(h, pos)| (BlockHeight::from(h), pos.map(Position::from)))
        .collect();

    let p0_checkpoints = st
        .wallet()
        .get_checkpoint_history(&P0::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(p0_checkpoints.to_vec(), expected_checkpoints_p0);

    let p1_checkpoints = st
        .wallet()
        .get_checkpoint_history(&P1::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(p1_checkpoints.to_vec(), expected_checkpoints_p1);
}

#[cfg(feature = "orchard")]
pub fn multi_pool_checkpoints_with_pruning<P0: ShieldedPoolTester, P1: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    // TODO: Allow for Orchard activation after Sapling
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<P0>();

    let account = st.test_account().cloned().unwrap();

    let p0_fvk = P0::random_fvk(st.rng_mut());
    let p1_fvk = P1::random_fvk(st.rng_mut());

    let note_value = Zatoshis::const_from_u64(10000);
    // Generate 100 P0 blocks, then 100 P1 blocks, then another 100 P0 blocks.
    for _ in 0..10 {
        for _ in 0..10 {
            st.generate_next_block(&p0_fvk, AddressType::DefaultExternal, note_value);
        }
        for _ in 0..10 {
            st.generate_next_block(&p1_fvk, AddressType::DefaultExternal, note_value);
        }
    }
    st.scan_cached_blocks(account.birthday().height(), 200);
    for _ in 0..100 {
        st.generate_next_block(&p0_fvk, AddressType::DefaultExternal, note_value);
        st.generate_next_block(&p1_fvk, AddressType::DefaultExternal, note_value);
    }
    st.scan_cached_blocks(account.birthday().height() + 200, 200);
}

pub fn valid_chain_states<T: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let dfvk = T::test_account_fvk(&st);

    // Empty chain should return None
    assert_matches!(st.wallet().chain_height(), Ok(None));

    // Create a fake CompactBlock sending value to the address
    let (h1, _, _) = st.generate_next_block(
        &dfvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(5),
    );

    // Scan the cache
    st.scan_cached_blocks(h1, 1);

    // Create a second fake CompactBlock sending more value to the address
    let (h2, _, _) = st.generate_next_block(
        &dfvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(7),
    );

    // Scanning should detect no inconsistencies
    st.scan_cached_blocks(h2, 1);
}

// FIXME: This requires fixes to the test framework.
#[allow(dead_code)]
pub fn invalid_chain_cache_disconnected<T: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let dfvk = T::test_account_fvk(&st);

    // Create some fake CompactBlocks
    let (h, _, _) = st.generate_next_block(
        &dfvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(5),
    );
    let (last_contiguous_height, _, _) = st.generate_next_block(
        &dfvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(7),
    );

    // Scanning the cache should find no inconsistencies
    st.scan_cached_blocks(h, 2);

    // Create more fake CompactBlocks that don't connect to the scanned ones
    let disconnect_height = last_contiguous_height + 1;
    st.generate_block_at(
        disconnect_height,
        BlockHash([1; 32]),
        &[FakeCompactOutput::new(
            &dfvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(8),
        )],
        2,
        2,
        0,
        true,
    );
    st.generate_next_block(
        &dfvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(3),
    );

    // Data+cache chain should be invalid at the data/cache boundary
    assert_matches!(
        st.try_scan_cached_blocks(
            disconnect_height,
            2
        ),
        Err(chain::error::Error::Scan(ScanError::PrevHashMismatch { at_height }))
            if at_height == disconnect_height
    );
}

pub fn data_db_truncation<T: ShieldedPoolTester, Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();
    let dfvk = T::test_account_fvk(&st);

    // Wallet summary is not yet available
    assert_eq!(st.get_wallet_summary(ConfirmationsPolicy::MIN), None);

    // Create fake CompactBlocks sending value to the address
    let value = Zatoshis::const_from_u64(50000);
    let value2 = Zatoshis::const_from_u64(70000);
    let (h, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
    st.generate_next_block(&dfvk, AddressType::DefaultExternal, value2);

    // Scan the cache
    st.scan_cached_blocks(h, 2);

    // Spendable balance should reflect both received notes
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        (value + value2).unwrap()
    );

    // "Rewind" to height of last scanned block (this is a no-op)
    st.wallet_mut().truncate_to_height(h + 1).unwrap();

    // Spendable balance should be unaltered
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        (value + value2).unwrap()
    );

    // Rewind so that one block is dropped
    st.wallet_mut().truncate_to_height(h).unwrap();

    // Spendable balance should only contain the first received note;
    // the rest should be pending.
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        value
    );
    assert_eq!(
        st.get_pending_shielded_balance(account.id(), ConfirmationsPolicy::MIN),
        value2
    );

    // Scan the cache again
    st.scan_cached_blocks(h, 2);

    // Account balance should again reflect both received notes
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        (value + value2).unwrap()
    );
}

pub fn truncate_to_chain_state<T: ShieldedPoolTester, Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    // Test plan:
    // 1. Set up test environment with account
    // 2. Generate and scan initial blocks to populate the note commitment tree
    // 3. Capture the chain state at a specific height
    // 4. Generate and scan blocks beyond PRUNING_DEPTH to ensure early checkpoints are pruned
    // 5. Verify that normal truncate_to_height fails due to missing checkpoints
    // 6. Test that truncate_to_chain_state succeeds using the captured chain state
    // 7. Verify wallet state after truncation

    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let sapling_activation = st
        .network()
        .activation_height(consensus::NetworkUpgrade::Sapling)
        .unwrap();

    // Step 2: Generate and scan initial blocks to populate the note commitment tree.
    // The first block pays the wallet's own account, so the wallet holds a witnessed note
    // below the capture height; without one, a store may satisfy the step-5 truncation by
    // emptying the pool's tree outright (which is tolerated when no witness data would be
    // lost). The remaining blocks use an "other" fvk so that their notes won't be tracked
    // by the wallet (keeping the test focused on tree state rather than wallet balances).
    let account_fvk = T::test_account_fvk(&st);
    let seed = [1u8; 32];
    let other_sk = T::sk(&seed);
    let other_fvk = T::sk_to_fvk(&other_sk);

    let initial_block_count = 8u32;
    st.generate_next_block(
        &account_fvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(10000),
    );
    for _ in 1..initial_block_count {
        st.generate_next_block(
            &other_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10000),
        );
    }
    let scan_start = sapling_activation;
    st.scan_cached_blocks(scan_start, initial_block_count as usize);

    // Step 3: Capture the chain state at the current tip. The CachedBlock tracks the
    // exact frontier that corresponds to the end of each generated block.
    let capture_height = sapling_activation + initial_block_count - 1;
    let captured_chain_state = st
        .latest_cached_block()
        .expect("should have cached blocks")
        .chain_state()
        .clone();
    assert_eq!(captured_chain_state.block_height(), capture_height);

    // Step 4: Generate and scan blocks well beyond PRUNING_DEPTH so that the checkpoint
    // at capture_height is pruned from the note commitment tree.
    let extra_blocks = PRUNING_DEPTH + 10;
    for _ in 0..extra_blocks {
        st.generate_next_block(
            &other_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5000),
        );
    }
    st.scan_cached_blocks(capture_height + 1, extra_blocks as usize);

    let tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should be set");
    assert!(
        tip >= capture_height + PRUNING_DEPTH,
        "tip should be beyond pruning depth from capture height"
    );

    // Step 5: Verify that truncate_to_height fails at capture_height: the checkpoint there
    // has been pruned, and the wallet holds a witnessed note below that height, so the
    // truncation cannot be satisfied by emptying the tree either.
    let truncation_result = st.wallet_mut().truncate_to_height(capture_height);
    assert!(
        truncation_result.is_err(),
        "truncate_to_height should fail when checkpoint has been pruned"
    );

    // Step 6: truncate_to_chain_state should succeed because it inserts the frontier
    // as a checkpoint before truncating.
    st.wallet_mut()
        .truncate_to_chain_state(captured_chain_state.clone())
        .expect("truncate_to_chain_state should succeed");

    // Step 7: Verify wallet state after truncation.
    // The chain tip should now be at the capture height.
    let new_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should still be set after truncation");
    assert_eq!(new_tip, capture_height);

    // The block hash at capture_height should match what was in the captured chain state.
    let hash_at_capture = st
        .wallet()
        .get_block_hash(capture_height)
        .unwrap()
        .expect("block hash should exist at capture height");
    assert_eq!(hash_at_capture, captured_chain_state.block_hash());

    // Blocks above the capture height should have been removed.
    assert_eq!(
        st.wallet().get_block_hash(capture_height + 1).unwrap(),
        None,
        "blocks above capture height should be removed"
    );
}

pub fn truncate_to_chain_state_below_birthday<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    // Regression test: truncate_to_chain_state should succeed when truncating to a height
    // below the wallet birthday (where no entry exists in the blocks table). Previously,
    // this would fail with RequestedRewindInvalid because select_truncation_height requires
    // the target height to have an entry in the blocks table.

    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_initial_chain_state(|rng, network| {
            let birthday_height = network.activation_height(NetworkUpgrade::Sapling).unwrap() + 200;

            let (prior_sapling_roots, sapling_initial_tree) =
                Frontier::random_with_prior_subtree_roots(rng, 1u64, NonZeroU8::new(16).unwrap());
            let prior_sapling_roots = prior_sapling_roots
                .into_iter()
                .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 100, root))
                .collect::<Vec<_>>();

            #[cfg(feature = "orchard")]
            let (prior_orchard_roots, orchard_initial_tree) =
                Frontier::random_with_prior_subtree_roots(rng, 1u64, NonZeroU8::new(16).unwrap());
            #[cfg(feature = "orchard")]
            let prior_orchard_roots = prior_orchard_roots
                .into_iter()
                .map(|root| CommitmentTreeRoot::from_parts(birthday_height - 100, root))
                .collect::<Vec<_>>();

            // Ironwood is not active at these test heights, so its tree is empty.
            #[cfg(feature = "orchard")]
            let ironwood_initial_tree = Frontier::empty();

            InitialChainState {
                chain_state: ChainState::new(
                    birthday_height - 1,
                    BlockHash([5; 32]),
                    sapling_initial_tree,
                    #[cfg(feature = "orchard")]
                    orchard_initial_tree,
                    #[cfg(feature = "orchard")]
                    ironwood_initial_tree,
                ),
                prior_sapling_roots,
                #[cfg(feature = "orchard")]
                prior_orchard_roots,
            }
        })
        .with_account_having_current_birthday()
        .build();

    // Generate and scan a few initial blocks from the birthday height.
    let other_fvk = T::random_fvk(st.rng_mut());
    let birthday_height = st.test_account().unwrap().birthday().height();

    for _ in 0..5 {
        st.generate_next_block(
            &other_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10000),
        );
    }
    st.scan_cached_blocks(birthday_height, 5);

    // Generate and scan blocks well beyond PRUNING_DEPTH to ensure early checkpoints
    // are pruned from the note commitment tree.
    let extra_blocks = PRUNING_DEPTH + 10;
    for _ in 0..extra_blocks {
        st.generate_next_block(
            &other_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5000),
        );
    }
    st.scan_cached_blocks(birthday_height + 5, extra_blocks as usize);

    // Get the prior chain state from the account birthday. This chain state is at
    // birthday_height - 1, which has valid tree frontiers but NO entry in the blocks
    // table (since the wallet never scanned a block at that height).
    let prior_chain_state = st
        .test_account()
        .unwrap()
        .birthday()
        .prior_chain_state()
        .clone();

    // This should succeed. On the buggy code, this fails with RequestedRewindInvalid
    // because select_truncation_height cannot find an entry in the blocks table at the
    // target height.
    let _target_height = prior_chain_state.block_height();
    st.wallet_mut()
        .truncate_to_chain_state(prior_chain_state)
        .expect("truncate_to_chain_state below birthday should succeed");

    // All blocks were above the target height, so they should have been removed.
    assert_eq!(
        st.wallet().get_block_hash(birthday_height).unwrap(),
        None,
        "blocks at birthday height should be removed after truncating below birthday"
    );
}

/// `truncate_to_chain_state` recovers a wallet whose history below its birthday is replaced by a
/// chain reorg: truncating to the chain state at the fork point leaves no tree state of the old
/// chain, so the new chain can be scanned to its tip.
///
/// The wallet's account has a birthday just below the chain tip, so the only tree state it holds
/// below the birthday is the checkpoint for the birthday's prior chain state. The reorg replaces
/// the block at that height, both with the same number of note commitments as the old chain (so
/// the tree position at that height is unchanged) and with more.
///
/// `new_commitments` is the number of note commitments in the new chain's replacement block.
pub fn truncate_to_chain_state_after_reorg_below_birthday<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
    new_commitments: u64,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .build();
    let other_fvk = T::random_fvk(st.rng_mut());
    let sapling_activation = st.sapling_activation_height();

    // History shared by both chains: one note commitment, at `sapling_activation + 1`.
    st.generate_empty_block();
    st.generate_next_block(
        &other_fvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(10000),
    );
    st.generate_empty_block();
    let fork_point = st.latest_cached_block().unwrap().chain_state().clone();

    // The old chain adds one note commitment in the block before the birthday.
    st.generate_next_block(
        &other_fvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(20000),
    );
    let birthday = AccountBirthday::from_parts(
        st.latest_cached_block().unwrap().chain_state().clone(),
        None,
    );
    let ufvk = UnifiedSpendingKey::from_seed(st.network(), &[7; 32], zip32::AccountId::ZERO)
        .unwrap()
        .to_unified_full_viewing_key();
    st.wallet_mut()
        .import_account_ufvk("restored", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
        .unwrap();
    st.generate_empty_block();
    st.generate_empty_block();
    let old_tip = st.latest_cached_block().unwrap().height();
    st.wallet_mut().update_chain_tip(old_tip).unwrap();
    st.scan_cached_blocks(birthday.height(), 2);

    // Reorg back to the fork point. The new chain replaces the block before the birthday
    // with one carrying `new_commitments` note commitments.
    st.truncate_cache_to_height(fork_point.block_height());
    let outputs = (0..new_commitments)
        .map(|i| {
            FakeCompactOutput::new(
                other_fvk.clone(),
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(30000 + i),
            )
        })
        .collect::<Vec<_>>();
    st.generate_next_block_multi(&outputs);
    for _ in 0..4 {
        st.generate_empty_block();
    }
    let new_tip = st.latest_cached_block().unwrap().height();
    assert_eq!(new_tip, sapling_activation + 7);

    st.wallet_mut()
        .truncate_to_chain_state(fork_point.clone())
        .unwrap();

    for _ in 0..8 {
        st.wallet_mut().update_chain_tip(new_tip).unwrap();
        let ranges = st.wallet().suggest_scan_ranges().unwrap();
        let Some(range) = ranges.first().cloned() else {
            break;
        };
        st.scan_cached_blocks(range.block_range().start, range.len());
    }
    assert_eq!(
        st.wallet()
            .block_fully_scanned()
            .unwrap()
            .map(|meta| meta.block_height()),
        Some(new_tip),
        "new_commitments = {new_commitments}"
    );
}

pub fn truncate_to_chain_state_above_scanned<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    // Regression test: when truncate_to_chain_state is called with a target height above
    // the max scanned height, the frontier insertion must be skipped (it would introduce
    // a subtree root discontinuity) but the scan queue must still be trimmed. Without the
    // fix, inserting a frontier in shard 2 when the wallet only has shard 0 fails because
    // shard 1's subtree root is unknown.

    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let birthday_height = st.test_account().unwrap().birthday().height();

    // Generate and scan initial blocks, then scan beyond PRUNING_DEPTH to ensure
    // early checkpoints are pruned.
    let other_fvk = T::random_fvk(st.rng_mut());
    let initial_blocks = 5u32;
    for _ in 0..initial_blocks {
        st.generate_next_block(
            &other_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10000),
        );
    }
    st.scan_cached_blocks(birthday_height, initial_blocks as usize);

    let extra_blocks = PRUNING_DEPTH + 10;
    for _ in 0..extra_blocks {
        st.generate_next_block(
            &other_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5000),
        );
    }
    st.scan_cached_blocks(birthday_height + initial_blocks, extra_blocks as usize);
    let max_scanned = birthday_height + initial_blocks + extra_blocks - 1;

    // Simulate downloading subtree roots from the network: add a known subtree root
    // for shard 0 only. This creates a state where shard 0 exists in the shard store
    // but shard 1 does not.
    T::put_subtree_roots(
        &mut st,
        0,
        &[CommitmentTreeRoot::from_parts(
            birthday_height,
            T::empty_tree_leaf(),
        )],
    )
    .unwrap();

    // Extend the scan queue beyond max_scanned.
    let chain_tip = max_scanned + 500;
    st.wallet_mut().update_chain_tip(chain_tip).unwrap();

    // Construct a ChainState above max_scanned with a frontier in shard 2. The wallet
    // has shard 0 (from put_subtree_roots above) but does NOT have shard 1. Inserting a
    // frontier in shard 2 introduces a discontinuity because shard 1's subtree root is
    // unknown.
    let target_height = max_scanned + 50;
    let shard_2_tree_size: u64 = (0x2 << 16) + 2;
    let (_, shard2_sapling_frontier) = Frontier::random_with_prior_subtree_roots(
        st.rng_mut(),
        shard_2_tree_size,
        NonZeroU8::new(16).unwrap(),
    );
    #[cfg(feature = "orchard")]
    let (_, shard2_orchard_frontier) = Frontier::random_with_prior_subtree_roots(
        st.rng_mut(),
        shard_2_tree_size,
        NonZeroU8::new(16).unwrap(),
    );
    // Ironwood is not active at these test heights, so its tree is empty.
    #[cfg(feature = "orchard")]
    let shard2_ironwood_frontier = Frontier::empty();

    let target_chain_state = ChainState::new(
        target_height,
        BlockHash([7; 32]),
        shard2_sapling_frontier,
        #[cfg(feature = "orchard")]
        shard2_orchard_frontier,
        #[cfg(feature = "orchard")]
        shard2_ironwood_frontier,
    );

    // Verify the scan queue extends beyond the target.
    let pre_truncation_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should be set");
    assert!(pre_truncation_tip > target_height);

    // Truncate to the target height, which is above max_scanned. With the fix, this
    // skips the frontier insertion (avoiding the discontinuity) and trims the scan queue.
    // Without the fix, this would fail because inserting a frontier in shard 2 requires
    // shard 1's subtree root, which is unknown.
    st.wallet_mut()
        .truncate_to_chain_state(target_chain_state)
        .expect("truncate_to_chain_state above max scanned should succeed");

    // The scan queue should have been trimmed to the target height.
    let post_truncation_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should still be set after truncation");
    assert_eq!(
        post_truncation_tip, target_height,
        "scan queue should be trimmed to target height, not extend to the old chain tip"
    );

    // Existing blocks below max_scanned should be preserved.
    assert!(
        st.wallet().get_block_hash(max_scanned).unwrap().is_some(),
        "blocks at max_scanned should be preserved"
    );
}

pub fn rewind_to_chain_state_deep<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    // Deep-rewind test plan:
    // 1. Set up a birthday-aligned account.
    // 2. Generate and scan initial blocks to populate the note commitment tree.
    // 3. Pick a rewind target well below the future prune floor.
    // 4. Generate and scan more than PRUNING_DEPTH extra blocks so that the checkpoint at the
    //    target is pruned AND the target lies below `tip - PRUNING_DEPTH` (the "deep" branch).
    // 5. Call `rewind_to_chain_state(target)` and verify:
    //    - the scan queue is rewound all the way to `target`;
    //    - blocks, transactions, tx_locator_map entries, and note commitment trees are
    //      only rewound to `tip - (PRUNING_DEPTH - 1)` (the oldest retained checkpoint).

    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let sapling_activation = st
        .network()
        .activation_height(consensus::NetworkUpgrade::Sapling)
        .unwrap();

    // Generate and scan initial blocks using an "other" fvk so notes are not tracked
    // by the wallet.
    let seed = [1u8; 32];
    let other_fvk = T::sk_to_fvk(&T::sk(&seed));

    let initial_block_count = 8u32;
    for _ in 0..initial_block_count {
        st.generate_next_block(
            &other_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10000),
        );
    }
    st.scan_cached_blocks(sapling_activation, initial_block_count as usize);

    // The rewind target is the tip of the initial range.
    let rewind_target = sapling_activation + initial_block_count - 1;

    // Scan more than PRUNING_DEPTH extra blocks so that the checkpoint at rewind_target is pruned
    // AND rewind_target is below `tip - PRUNING_DEPTH`.
    let extra_blocks = PRUNING_DEPTH + 10;
    for _ in 0..extra_blocks {
        st.generate_next_block(
            &other_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5000),
        );
    }
    st.scan_cached_blocks(rewind_target + 1, extra_blocks as usize);

    let pre_rewind_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should be set");
    assert!(
        pre_rewind_tip > rewind_target + PRUNING_DEPTH,
        "tip should be strictly beyond pruning depth from the rewind target"
    );

    // Capture the block hash at the prune boundary so we can assert it survives the rewind
    // unchanged (rather than merely that something exists at that height).
    let prune_boundary = pre_rewind_tip - (PRUNING_DEPTH - 1);
    let boundary_hash_before = st
        .wallet()
        .get_block_hash(prune_boundary)
        .unwrap()
        .expect("block at prune boundary should be present before rewind");

    // `rewind_to_chain_state` must succeed at the same target.
    st.wallet_mut()
        .rewind_to_chain_state(
            ChainState::empty(rewind_target, BlockHash([0; 32])),
            HashSet::new(),
        )
        .expect("rewind_to_chain_state should succeed for a deep target");

    // The chain tip (derived from scan_queue) should still report the pre-rewind tip:
    // `rewind_to_chain_state` overwrites the scan-queue range above the rewind target
    // with a `Historic` rescan range that extends up to the pre-rewind tip.
    let new_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should still be set after rewind");
    assert_eq!(new_tip, pre_rewind_tip);

    // A deep rewind preserves block, transaction, tx_locator_map, and note commitment tree
    // data only as far back as the oldest retained checkpoint at `tip - (PRUNING_DEPTH - 1)`.
    // Data at that boundary is kept (so stabilized notes remain spendable); data above it is
    // removed.
    let wallet = st.wallet();
    assert_eq!(
        wallet.get_block_hash(prune_boundary).unwrap(),
        Some(boundary_hash_before),
        "block hash at (tip - (PRUNING_DEPTH - 1)) should be preserved unchanged by a deep rewind"
    );
    assert!(
        wallet.get_block_hash(prune_boundary + 1).unwrap().is_none(),
        "block entries above (tip - (PRUNING_DEPTH - 1)) must be removed by a deep rewind"
    );
    assert!(
        wallet.get_block_hash(pre_rewind_tip).unwrap().is_none(),
        "block entries up to the pre-rewind tip must be removed by a deep rewind"
    );
    assert_eq!(
        wallet
            .block_max_scanned()
            .unwrap()
            .map(|m| m.block_height()),
        Some(prune_boundary),
        "block_max_scanned should equal (tip - (PRUNING_DEPTH - 1)) after a deep rewind"
    );
}

pub fn rewind_to_chain_state_shallow<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    // Shallow-rewind test plan:
    // 1. Set up a birthday-aligned account.
    // 2. Generate and scan initial blocks to populate the note commitment tree.
    // 3. Pick a rewind target.
    // 4. Generate and scan `PRUNING_DEPTH - 1` extra blocks so that the target sits at
    //    the shallow boundary (`target == tip - (PRUNING_DEPTH - 1)`, exactly the oldest
    //    retained checkpoint).
    // 5. Call `rewind_to_chain_state(target)` and verify all wallet data is rewound to the
    //    target: data at the target is preserved, anything above is removed.

    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let sapling_activation = st
        .network()
        .activation_height(consensus::NetworkUpgrade::Sapling)
        .unwrap();

    let seed = [1u8; 32];
    let other_fvk = T::sk_to_fvk(&T::sk(&seed));

    let initial_block_count = 8u32;
    for _ in 0..initial_block_count {
        st.generate_next_block(
            &other_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10000),
        );
    }
    st.scan_cached_blocks(sapling_activation, initial_block_count as usize);

    let rewind_target = sapling_activation + initial_block_count - 1;

    // Scan `PRUNING_DEPTH - 1` extra blocks so the target sits at the shallow boundary
    // (`target == tip - (PRUNING_DEPTH - 1)`, exactly the oldest retained checkpoint
    // given the tree's `max_checkpoints = PRUNING_DEPTH`).
    let extra_blocks = PRUNING_DEPTH - 1;
    for _ in 0..extra_blocks {
        st.generate_next_block(
            &other_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5000),
        );
    }
    st.scan_cached_blocks(rewind_target + 1, extra_blocks as usize);

    let tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should be set");
    assert_eq!(
        tip,
        rewind_target + (PRUNING_DEPTH - 1),
        "tip should be exactly at the shallow boundary from the rewind target"
    );

    let target_hash_before = st
        .wallet()
        .get_block_hash(rewind_target)
        .unwrap()
        .expect("block at the rewind target should be present before rewind");

    st.wallet_mut()
        .rewind_to_chain_state(
            ChainState::empty(rewind_target, BlockHash([0; 32])),
            HashSet::new(),
        )
        .expect("rewind_to_chain_state should succeed for a shallow target");

    // The chain tip (derived from scan_queue) should still report the pre-rewind tip:
    // `rewind_to_chain_state` overwrites the scan-queue range above the rewind target with
    // a `Historic` rescan range that extends up to the pre-rewind tip.
    let new_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should still be set after rewind");
    assert_eq!(new_tip, tip);

    // A shallow rewind truncates blocks, tx_locator_map, and note commitment trees
    // directly to the rewind target: data at the target is preserved (with the same
    // content it had before), anything above is removed.
    let wallet = st.wallet();
    assert_eq!(
        wallet.get_block_hash(rewind_target).unwrap(),
        Some(target_hash_before),
        "block hash at the rewind target should be preserved unchanged"
    );
    assert!(
        wallet.get_block_hash(rewind_target + 1).unwrap().is_none(),
        "block entries above the rewind target should be removed by a shallow rewind"
    );
    assert_eq!(
        wallet
            .block_max_scanned()
            .unwrap()
            .map(|m| m.block_height()),
        Some(rewind_target),
        "block_max_scanned should equal the rewind target after a shallow rewind"
    );
}

pub fn rewind_after_non_contiguous_scan<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    // Regression test: after the scan scheduler processes a `ChainTip` range before a
    // lower `Historic` range, `MAX(height) FROM blocks` points into one scanned region
    // while `last_scanned - (PRUNING_DEPTH - 1)` lands inside the unscanned gap between
    // the two regions. `rewind_to_chain_state` must still succeed: an implementation that
    // expected a checkpoint at exactly the PD floor would return `CorruptedData` via
    // `truncate_to_checkpoint`; clamping forward to the lowest checkpoint inside the
    // prune window keeps us aligned with a real checkpoint.

    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let sapling_activation = st
        .network()
        .activation_height(consensus::NetworkUpgrade::Sapling)
        .unwrap();

    // Scan is always sequential in cache order, but `scan_cached_blocks` is happy to be
    // invoked on subranges out of order. We pre-generate a contiguous chain of blocks
    // and scan it in two disjoint segments with a gap in between.
    let seed = [1u8; 32];
    let other_fvk = T::sk_to_fvk(&T::sk(&seed));
    let filler_value = Zatoshis::const_from_u64(10_000);

    let low_count: u32 = 10;
    let gap_size: u32 = PRUNING_DEPTH + 5; // must exceed PD so the PD floor lands in the gap
    let high_count: u32 = 10;
    let total_generated = low_count + gap_size + high_count;

    for _ in 0..total_generated {
        st.generate_next_block(&other_fvk, AddressType::DefaultExternal, filler_value);
    }

    let low_start = sapling_activation;
    let low_end_inclusive = low_start + low_count - 1;
    let high_start = low_end_inclusive + gap_size + 1;

    // Scan the low range first (simulating a historic range).
    st.scan_cached_blocks(low_start, low_count as usize);

    // Scan the high range next (simulating a chain-tip range), leaving `gap_size` blocks
    // in the middle unscanned. Because `high_start > low_end_inclusive + PRUNING_DEPTH`,
    // the PD floor after this scan (`high_end_inclusive - (PRUNING_DEPTH - 1)`) lands
    // inside the unscanned gap.
    st.scan_cached_blocks(high_start, high_count as usize);

    let max_scanned_height = st
        .wallet()
        .block_max_scanned()
        .unwrap()
        .map(|m| m.block_height())
        .expect("block_max_scanned should report the high-range tip");
    let high_end_inclusive = high_start + high_count - 1;
    assert_eq!(max_scanned_height, high_end_inclusive);
    let pd_floor = max_scanned_height - (PRUNING_DEPTH - 1);
    assert!(
        pd_floor > low_end_inclusive && pd_floor < high_start,
        "test invariant: PD floor must lie in the unscanned gap (got {pd_floor}, \
         gap is ({low_end_inclusive}, {high_start}))"
    );

    // `rewind_to_chain_state` must return `Ok(_)` rather than `CorruptedData`: clamping
    // forward to the lowest checkpoint inside the window (which sits at `high_start`)
    // keeps us aligned with a real checkpoint.
    st.wallet_mut()
        .rewind_to_chain_state(
            ChainState::empty(low_end_inclusive, BlockHash([0; 32])),
            HashSet::new(),
        )
        .expect("rewind_to_chain_state should succeed across a non-contiguous scan");
}

/// Helper: drive the value-conservation checks once a recovery sequence
/// claims the note is spendable again. Run a send-max proposal (consume
/// exactly the reported balance) and a real fixed-value spend that must
/// construct a transaction end-to-end.
fn assert_recovered_balance_spends<T, Cache, DbT, ParamsT, AccountIdT, ErrT>(
    st: &mut TestState<Cache, DbT, ParamsT>,
    account_id: AccountIdT,
    usk: &UnifiedSpendingKey,
    expected_balance: Zatoshis,
) where
    T: ShieldedPoolTester,
    Cache: TestCache,
    <Cache::BlockSource as BlockSource>::Error: std::fmt::Debug,
    ParamsT: consensus::Parameters + Send + 'static,
    AccountIdT: std::fmt::Debug + std::cmp::Eq + std::hash::Hash + Copy,
    ErrT: std::fmt::Debug,
    DbT: InputSource<AccountId = AccountIdT, Error = ErrT>
        + WalletTest
        + WalletWrite
        + WalletRead<AccountId = AccountIdT, Error = ErrT>
        + WalletCommitmentTrees,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
    <DbT as WalletRead>::Account: data_api::Account<AccountId = AccountIdT>,
{
    // Send-max consumes exactly the reported balance.
    assert_send_max_consumes_balance::<T, _, _, _, _, _>(st, account_id, expected_balance);

    // A small fixed-value spend must construct a transaction.
    let to_extsk = T::sk(&[0xcc; 32]);
    let to: Address = T::sk_default_address(&to_extsk);
    let send_value = Zatoshis::const_from_u64(10_000);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        send_value,
    )])
    .unwrap();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let input_selector = GreedyInputSelector::new();
    let proposal = st
        .propose_transfer(
            account_id,
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("propose_transfer should succeed against stabilized notes after the recovery scan");
    let txids = st
        .create_proposed_transactions::<std::convert::Infallible, _, std::convert::Infallible, _>(
            usk,
            OvkPolicy::Sender,
            &proposal,
        )
        .expect("transaction construction should succeed");
    assert_eq!(
        txids.len(),
        1,
        "the spend should produce exactly one transaction",
    );
}

/// A note in the chain-tip shard stays recoverable across a rewind to below
/// its account's birthday, as long as the chain has real history there to
/// re-scan.
///
/// Uses `build_two_account_recovery_fixture`: account B's birthday is
/// `H_A + 5`, and account A contributes the real blocks `H_A ..= H_A + 4`.
/// The rewind targets `H_A + 2` -- below B's birthday but inside A's history
/// -- so the recovery re-scan covers genuine cached blocks rather than faked
/// tree state (the `CacheMiss` failure mode of an all-faked pre-birthday
/// fixture).
///
///   1. Baseline: both accounts' notes are spendable.
///   2. After the rewind: B's balance is zero (its chain-tip shard is
///      re-dirtied and the pruning window has `Anchor` priority).
///   3. After re-scanning the dirty range: B's note is spendable again and
///      value conservation holds.
pub fn b_note_stable_across_rewind_below_birthday<T, Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let (mut st, account_b_id, usk_b) =
        build_two_account_recovery_fixture::<T, Dsf>(ds_factory, cache);
    let account_a = st.test_account().unwrap().clone();
    let birthday_a = account_a.birthday().height();
    let birthday_b = birthday_a + 5;

    // (1) Baseline: both notes spendable.
    assert_eq!(
        st.get_spendable_balance(account_a.id(), ConfirmationsPolicy::MIN),
        RECOVERY_A_NOTE_VALUE,
        "account A's note must be spendable in the freshly-built fixture",
    );
    assert_eq!(
        st.get_spendable_balance(account_b_id, ConfirmationsPolicy::MIN),
        RECOVERY_B_NOTE_VALUE,
        "account B's note must be spendable in the freshly-built fixture",
    );

    // (2) Rewind to `H_A + 2`: below B's birthday (`H_A + 5`) but within the
    // run of real blocks contributed by account A.
    let rewind_target = birthday_a + 2;
    assert!(
        rewind_target < birthday_b,
        "the rewind target must sit below account B's birthday",
    );
    st.wallet_mut()
        .rewind_to_chain_state(
            ChainState::empty(rewind_target, BlockHash([0; 32])),
            HashSet::from([account_b_id]),
        )
        .expect("rewind_to_chain_state should succeed");

    assert_eq!(
        st.get_spendable_balance(account_b_id, ConfirmationsPolicy::MIN),
        Zatoshis::ZERO,
        "immediately after the rewind account B's note must not be spendable",
    );

    // (3) Re-scan every dirtied block. `H_A + 3 ..= chain_tip` is a
    // contiguous run of real cached blocks, so the re-scan completes without
    // a `CacheMiss`.
    let chain_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should still be set after rewind");
    let rescan_from = rewind_target + 1;
    let rescan_count = u32::from(chain_tip) - u32::from(rescan_from) + 1;
    st.scan_cached_blocks(rescan_from, rescan_count as usize);

    assert_eq!(
        st.get_spendable_balance(account_b_id, ConfirmationsPolicy::MIN),
        RECOVERY_B_NOTE_VALUE,
        "after re-scanning the dirty range account B's note must be spendable again",
    );
    assert_eq!(
        st.get_spendable_balance(account_a.id(), ConfirmationsPolicy::MIN),
        RECOVERY_A_NOTE_VALUE,
        "account A's note is unaffected by a rewind that stays above its shard",
    );

    assert_recovered_balance_spends::<T, _, _, _, _, _>(
        &mut st,
        account_b_id,
        &usk_b,
        RECOVERY_B_NOTE_VALUE,
    );
}

/// A rewind below an account's birthday requeues every block above the rewind target for
/// scanning, but it truncates only the chain-tip pruning window. The witness data that the wallet
/// holds below the window for a note in a completed shard is unaffected, so the note is spendable
/// again as soon as the pruning window is rescanned, while its own shard's blocks are still
/// queued.
///
/// Uses `build_two_account_recovery_fixture`. Account A's note sits at the start of shard 1,
/// which Block A2 completes. The rewind targets `H_A - 1`:
///
///   1. Baseline: A's note is spendable.
///   2. After the rewind: A's balance is zero, because the pruning window is unscanned.
///   3. After rescanning only the pruning window: A's note is spendable, while Blocks A1 and A2
///      remain queued for scanning.
pub fn completed_shard_note_spendable_after_rewind_once_window_rescanned<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let (mut st, account_b_id, _) = build_two_account_recovery_fixture::<T, Dsf>(ds_factory, cache);
    let account_a = st.test_account().unwrap().clone();
    let birthday_a = account_a.birthday().height();
    let block_a1_height = birthday_a;

    // (1) Baseline.
    assert_eq!(
        st.get_spendable_balance(account_a.id(), ConfirmationsPolicy::MIN),
        RECOVERY_A_NOTE_VALUE,
        "account A's note must be spendable in the freshly-built fixture",
    );

    // (2) Rewind below A's birthday. Both accounts' birthdays sit above the target, so both are
    // reset.
    let rewind_target = birthday_a - 1;
    st.wallet_mut()
        .rewind_to_chain_state(
            ChainState::empty(rewind_target, BlockHash([0; 32])),
            HashSet::from([account_a.id(), account_b_id]),
        )
        .expect("rewind_to_chain_state should succeed");

    assert_eq!(
        st.get_spendable_balance(account_a.id(), ConfirmationsPolicy::MIN),
        Zatoshis::ZERO,
        "immediately after the rewind account A's note must not be spendable",
    );

    // (3) Rescan only the chain-tip pruning window.
    let chain_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should still be set after rewind");
    let pruning_window_start = chain_tip - (PRUNING_DEPTH - 1);
    st.scan_cached_blocks(pruning_window_start, PRUNING_DEPTH as usize);

    let unscanned = st.wallet().suggest_scan_ranges().unwrap();
    assert!(
        unscanned
            .iter()
            .any(|range| range.block_range().contains(&block_a1_height)),
        "test invariant: Block A1 must still be queued for scanning: {unscanned:?}",
    );
    assert_eq!(
        st.get_spendable_balance(account_a.id(), ConfirmationsPolicy::MIN),
        RECOVERY_A_NOTE_VALUE,
        "once the pruning window is rescanned account A's note is spendable again",
    );

    assert_recovered_balance_spends::<T, _, _, _, _, _>(
        &mut st,
        account_a.id(),
        account_a.usk(),
        RECOVERY_A_NOTE_VALUE,
    );
}

/// Imports an account whose birthday lies `PRE_BIRTHDAY_BLOCKS / 2` blocks below the wallet
/// birthday, which requeues every block above the new birthday for scanning. The account's seed
/// differs from the seed of every fixture account.
fn import_account_below_wallet_birthday<Cache, DbT, ParamsT>(
    st: &mut TestState<Cache, DbT, ParamsT>,
) where
    Cache: TestCache,
    DbT: WalletTest + WalletWrite,
    ParamsT: consensus::Parameters + Send + 'static,
{
    const IMPORTED_SEED: [u8; 32] = [7u8; 32];
    let wallet_birthday = st
        .wallet()
        .get_wallet_birthday()
        .unwrap()
        .expect("the wallet has a birthday");
    let prior_height = wallet_birthday - PRE_BIRTHDAY_BLOCKS / 2 - 1;
    let prior_chain_state = st
        .cached_blocks
        .get(&prior_height)
        .expect("the block below the new birthday is cached")
        .chain_state()
        .clone();
    let birthday = AccountBirthday::from_parts(prior_chain_state, None);
    st.wallet_mut()
        .import_account_hd(
            "imported",
            &Secret::new(IMPORTED_SEED.to_vec()),
            zip32::AccountId::ZERO,
            &birthday,
            None,
        )
        .expect("account import should succeed");
}

/// Importing an account whose birthday lies below the wallet birthday requeues the blocks above
/// the new birthday so that they are scanned with the new account's keys. The witness data that
/// the wallet holds for an existing note in a completed shard is unaffected, so the note is
/// spendable again as soon as the chain-tip pruning window is rescanned.
pub fn completed_shard_note_spendable_across_older_birthday_import<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let (mut st, account_id, usk) = build_stable_shard_fixture::<T, Dsf>(ds_factory, cache);
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        SHARD_1_NOTE_VALUE
    );

    import_account_below_wallet_birthday(&mut st);
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        Zatoshis::ZERO,
        "immediately after the import the pruning window is unscanned",
    );

    let chain_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip is known");
    let pruning_window_start = chain_tip - (PRUNING_DEPTH - 1);
    st.scan_cached_blocks(pruning_window_start, PRUNING_DEPTH as usize);

    let unscanned = st.wallet().suggest_scan_ranges().unwrap();
    assert!(
        unscanned
            .iter()
            .any(|range| range.block_range().start < pruning_window_start),
        "test invariant: blocks below the pruning window must remain queued: {unscanned:?}",
    );
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        SHARD_1_NOTE_VALUE,
        "once the pruning window is rescanned the completed-shard note is spendable again",
    );
    assert_recovered_balance_spends::<T, _, _, _, _, _>(
        &mut st,
        account_id,
        &usk,
        SHARD_1_NOTE_VALUE,
    );
}

/// As [`completed_shard_note_spendable_across_older_birthday_import`] describes, an import below
/// the wallet birthday requeues the blocks above the new birthday. A note in the open chain-tip
/// shard, buried deeper than the pruning window, has its witness data settled through the pruning
/// floor, so it too is spendable again as soon as the pruning window is rescanned.
pub fn open_shard_note_spendable_across_older_birthday_import<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    const OPEN_SHARD_NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(70_000);

    let (mut st, account_id, usk) = build_stable_shard_fixture::<T, Dsf>(ds_factory, cache);
    let dfvk = T::sk_to_fvk(T::usk_to_sk(&usk));

    // Place a note in the open shard 2, then bury it deeper than the pruning window with empty
    // blocks, so that shard 2 stays open.
    let (note_height, _, _) =
        st.generate_next_block(&dfvk, AddressType::DefaultExternal, OPEN_SHARD_NOTE_VALUE);
    let burial = PRUNING_DEPTH + 10;
    for _ in 0..burial {
        st.generate_empty_block();
    }
    st.scan_cached_blocks(note_height, (burial + 1) as usize);
    let total = (SHARD_1_NOTE_VALUE + OPEN_SHARD_NOTE_VALUE).unwrap();
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        total
    );

    import_account_below_wallet_birthday(&mut st);
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        Zatoshis::ZERO,
        "immediately after the import the pruning window is unscanned",
    );

    let chain_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip is known");
    let pruning_window_start = chain_tip - (PRUNING_DEPTH - 1);
    st.scan_cached_blocks(pruning_window_start, PRUNING_DEPTH as usize);

    let unscanned = st.wallet().suggest_scan_ranges().unwrap();
    assert!(
        unscanned
            .iter()
            .any(|range| range.block_range().start < pruning_window_start),
        "test invariant: blocks below the pruning window must remain queued: {unscanned:?}",
    );
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        total,
        "once the pruning window is rescanned both existing notes are spendable again",
    );
    assert_recovered_balance_spends::<T, _, _, _, _, _>(&mut st, account_id, &usk, total);
}

/// R2: rewind to a height above shard 1's end (stable-shard fixture).
///
/// The rewind target sits *above* `shard 1`'s `subtree_end_height`
/// (= `birthday + 1`). The force-rewrite covers
/// `(new_birthday = target + 1, chain_tip + 1]` as `Historic`; that range
/// starts above shard 1's end and therefore does *not* overlap shard 1's
/// extent. `mark_anchor_priority_window` upgrades the pruning window
/// portion of the rewrite to `Anchor`.
///
/// Class 2 (target between shard end and pruning floor) and Class 3 (target
/// inside pruning window) of the previous test suite collapse here: in both
/// cases the rewrite range starts above shard 1 and so leaves the shard's
/// scan-state untouched. We pick `birthday + 5` as a representative target.
///
/// The note's settled height is shard 1's end, below the truncation height, so
/// the rewind keeps it, and only the chain-tip pruning window needs to be
/// rescanned to restore the note's `spendable` status.
pub fn stabilized_note_rewind_above_shard_end<T, Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let (mut st, account_id, usk) = build_stable_shard_fixture::<T, Dsf>(ds_factory, cache);
    let birthday_height = st
        .wallet()
        .get_wallet_birthday()
        .unwrap()
        .expect("account birthday should be set");

    // Baseline.
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        SHARD_1_NOTE_VALUE,
        "fixture must report the stabilized note as spendable",
    );

    // Rewind to a height above shard 1's end (= birthday + 1). Picking
    // `birthday + 5` lands in the Historic territory below the pruning
    // window; any choice in `(birthday + 1, chain_tip]` would exercise the
    // same regime.
    let rewind_target = birthday_height + 5;
    st.wallet_mut()
        .rewind_to_chain_state(
            ChainState::empty(rewind_target, BlockHash([0; 32])),
            HashSet::new(),
        )
        .expect("rewind_to_chain_state should succeed");

    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        Zatoshis::ZERO,
        "immediately after rewind the window's `Anchor` priority blocks the balance",
    );

    // Rescan only the chain-tip pruning window. Shard 1's extent
    // `(shard_0_end, birthday + 1]` sits below the rewrite range, so the
    // note's settled height survives the rewind, and rescanning the window
    // restores the note to `spendable`.
    let chain_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip should still be set after rewind");
    let pruning_window_start = chain_tip - (PRUNING_DEPTH - 1);
    st.scan_cached_blocks(pruning_window_start, PRUNING_DEPTH as usize);

    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        SHARD_1_NOTE_VALUE,
        "shard 1's extent is below the rewrite range; pruning-window rescan must restore the note",
    );

    assert_recovered_balance_spends::<T, _, _, _, _, _>(
        &mut st,
        account_id,
        &usk,
        SHARD_1_NOTE_VALUE,
    );
}

/// R3: rewind un-mines the shard-completion block (tip-shard fixture).
///
/// The tip-shard fixture leaves the wallet's birthday inside the chain-tip
/// pruning window (`chain_tip = birthday + 6`,
/// `pruning_floor = birthday - 94`,
/// `lowest_window_checkpoint = birthday - 93`). A rewind target below the
/// birthday therefore drives `truncation_target` to
/// `max(target, birthday - 93)`; with `target = birthday - 50` the
/// truncation lands at the lowest checkpoint at or above `birthday - 50`,
/// which is the account's birthday-frontier checkpoint at `birthday - 1`
/// (the pre-birthday blocks are unscanned and so carry no checkpoints).
/// Truncation removes shardtree state strictly above `birthday - 1`, which
/// discards the leaves inserted by Blocks A and B (positions
/// 131001..131080). Shard 1's last leaf (position 131071) is among those
/// discarded, so shard 1 reverts from complete to partial.
///
/// The truncation clears the note's settled height, so the note must not be
/// reported as spendable. Recovery requires rescanning from the lowered
/// birthday through the chain tip — all genuine cached blocks — so that
/// shard 1's leaves are reinserted and the note stabilizes again.
pub fn stabilized_note_rewind_un_mines_shard_completion<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let (mut st, account_id, usk) = build_tip_shard_fixture::<T, Dsf>(ds_factory, cache);
    let birthday_height = st
        .wallet()
        .get_wallet_birthday()
        .unwrap()
        .expect("account birthday should be set");

    // Baseline: the note is stabilized via the active-shard interpretation
    // (witness_settled_height = birthday = Block A's height), and the rule
    // accepts it because every block above that height has been scanned.
    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        SHARD_1_NOTE_VALUE,
        "tip-shard fixture must report the active-shard-stabilized note as spendable",
    );

    // Rewind to a height well below the birthday, acknowledging that this
    // lowers the account birthday to `rewind_target + 1`. Truncation lands at
    // the lowest tree checkpoint at or above the target — the account's
    // birthday-frontier checkpoint at `birthday - 1` — removing both Block
    // A's and Block B's leaves and reverting shard 1 to partial. The rewind
    // target sits above the cache floor
    // (`birthday - PRE_BIRTHDAY_BLOCKS`), so the whole post-rewind scan
    // range is backed by genuine cached blocks.
    let rewind_target = birthday_height - 50;
    st.wallet_mut()
        .rewind_to_chain_state(
            ChainState::empty(rewind_target, BlockHash([0; 32])),
            HashSet::from([account_id]),
        )
        .expect("rewind_to_chain_state should succeed");

    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        Zatoshis::ZERO,
        "after rewind the cleared settled height withholds the note",
    );

    // Recover by re-scanning every cached block from the lowered birthday
    // (`rewind_target + 1`) through the chain tip: 49 pre-birthday empty
    // blocks, Block A, Block B, and the 5 trailing fillers. The block cache
    // is contiguous across the original birthday, so a single
    // `scan_cached_blocks` call drives the full re-scan. After this, shard 1
    // is complete and the note has a settled height again.
    let new_birthday = rewind_target + 1;
    let recovery_block_count = 49 + 1 + 1 + 5;
    st.scan_cached_blocks(new_birthday, recovery_block_count as usize);

    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::MIN),
        SHARD_1_NOTE_VALUE,
        "after re-scanning from the lowered birthday through the chain tip, shard 1 is \
         complete and the note is spendable again",
    );

    assert_recovered_balance_spends::<T, _, _, _, _, _>(
        &mut st,
        account_id,
        &usk,
        SHARD_1_NOTE_VALUE,
    );
}

/// A stabilized note must remain spendable across a chain-tip advance smaller than the
/// trusted anchor depth, and must stop being spendable once the advance reaches that
/// depth.
///
/// `update_chain_tip` queues the unscanned extension `(max_scanned, new_tip]` at
/// `ChainTip` priority. The anchor the wallet will select for a spend is derived from
/// the *new* tip (`target - min_confirmations(trusted)`); while the tip has advanced by
/// fewer than `min_confirmations` blocks, that anchor still lies within scanned history:
/// the tree structure between the note's settled height and the anchor is fully
/// known and a witness against exactly that anchor's root is constructable, so the
/// unscanned extension — which lies entirely *above* the anchor and cannot participate
/// in the witness — must not veto spendability.
///
/// Once the advance reaches the anchor depth, the policy anchor lies in unscanned
/// territory, so the wallet has no anchor and must report zero spendable value until it
/// has scanned forward.
pub fn stabilized_note_spendable_across_small_tip_advance<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let (mut st, account_id, _usk) = build_stable_shard_fixture::<T, Dsf>(ds_factory, cache);

    let policy = ConfirmationsPolicy::default();
    let anchor_depth = u32::from(policy.trusted());
    assert!(
        anchor_depth > 1,
        "this test requires a trusted anchor depth of at least 2 so that a nonzero tip \
         advance can stay below it",
    );

    // Baseline: the wallet is fully scanned and the stabilized note is spendable.
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        SHARD_1_NOTE_VALUE,
        "fixture must report the stabilized note as spendable under the default policy",
    );

    let scanned_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip is known");

    // Advance the chain tip by one block fewer than the trusted anchor depth, without
    // scanning. The policy anchor against the new tip
    // (`new_tip + 1 - anchor_depth = scanned_tip - 1`) is still within scanned history,
    // so the note must remain spendable.
    st.wallet_mut()
        .update_chain_tip(scanned_tip + (anchor_depth - 1))
        .unwrap();
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        SHARD_1_NOTE_VALUE,
        "a tip advance smaller than the anchor depth must not suspend spendability",
    );

    // Advance the tip by exactly the anchor depth. The policy anchor
    // (`new_tip + 1 - anchor_depth = scanned_tip + 1`) now lies in the unscanned
    // extension, so nothing may be reported spendable until the wallet scans forward.
    st.wallet_mut()
        .update_chain_tip(scanned_tip + anchor_depth)
        .unwrap();
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        Zatoshis::ZERO,
        "a tip advance reaching the anchor depth must suspend spendability until the \
         wallet has scanned to the new anchor",
    );
}

/// A note that the wallet discovers in a shard completed within the last `min_confirmations`
/// blocks has a settled height at the shard's end, above the anchor height. The note is
/// spendable, and a transaction spending it can be built, as soon as it has the required
/// confirmations.
pub fn note_in_recently_completed_shard_spendable_once_confirmed<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let confirmations = ConfirmationsPolicy::default().untrusted();
    let policy = ConfirmationsPolicy::new_symmetrical(
        confirmations,
        #[cfg(feature = "transparent-inputs")]
        false,
    );

    // The fixture's chain tip is `birthday + 1 + trailing_blocks`, and the note is mined at
    // `birthday`, so the note has `trailing_blocks + 2` confirmations: one fewer than required.
    let trailing_blocks = confirmations.get() - 3;
    let (mut st, account_id, usk) = build_shard_1_note_fixture::<T, Dsf>(
        ds_factory,
        cache,
        trailing_blocks,
        Shard1ScanOrder::CompletionFirst,
    );
    assert_eq!(st.get_spendable_balance(account_id, policy), Zatoshis::ZERO);

    // One more block confirms the note. The anchor height is then the note's own block, below
    // shard 1's end at `birthday + 1`.
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let (h, _, _) = st.generate_next_block(
        &not_our_key,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(1000),
    );
    st.scan_cached_blocks(h, 1);
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        SHARD_1_NOTE_VALUE
    );

    let to = T::sk_default_address(&T::sk(&[0xcc; 32]));
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        Zatoshis::const_from_u64(10_000),
    )])
    .unwrap();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let proposal = st
        .propose_transfer(
            account_id,
            &GreedyInputSelector::new(),
            &change_strategy,
            request,
            policy,
        )
        .unwrap();
    let txids = st
        .create_proposed_transactions::<std::convert::Infallible, _, std::convert::Infallible, _>(
            &usk,
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap();
    assert_eq!(txids.len(), 1);
}

/// The anchor for a new transaction is the tree state `trusted` confirmations below the
/// target, or absent. The wallet never substitutes an older tree state: an anchor older than
/// the policy depth would publish, on chain, how far behind the tip the wallet was when it
/// spent. Every height within the pruning window is checkpointed, so scanned empty blocks do
/// not move the anchor below the policy depth.
pub fn anchor_is_policy_depth_state_or_absent<T, Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let (mut st, account_id, _usk) = build_stable_shard_fixture::<T, Dsf>(ds_factory, cache);
    let policy = ConfirmationsPolicy::default();

    // Synced to the tip: the anchor sits exactly `trusted` below the target.
    let (target, anchor) = st
        .wallet()
        .get_target_and_anchor_heights(policy.trusted())
        .unwrap()
        .expect("a synced wallet has an anchor");
    assert_eq!(anchor, policy.anchor_height(target));
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        SHARD_1_NOTE_VALUE
    );

    // Reopen after an offline period longer than the pruning window. The sync loop's first
    // act is `update_chain_tip`; nothing above the old tip has been scanned.
    let scanned_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip is known");
    let advance = PRUNING_DEPTH + 10;
    st.wallet_mut()
        .update_chain_tip(scanned_tip + advance)
        .unwrap();

    assert_eq!(
        st.wallet()
            .get_target_and_anchor_heights(policy.trusted())
            .unwrap(),
        None,
        "no checkpoint exists at the policy anchor, so there must be no anchor at all",
    );
    assert_eq!(st.get_spendable_balance(account_id, policy), Zatoshis::ZERO);

    let to = T::sk_default_address(&T::sk(&[0xf5; 32]));
    let request = TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        Zatoshis::const_from_u64(10000),
    )])
    .unwrap();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let input_selector = GreedyInputSelector::new();
    assert_matches!(
        st.propose_transfer(
            account_id,
            &input_selector,
            &change_strategy,
            request,
            policy
        ),
        Err(Error::ScanRequired)
    );

    // Catch up. Once the block at the policy anchor is scanned, the anchor returns at exactly
    // `trusted` below the new target and the note is spendable again.
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    for _ in 0..advance {
        st.generate_next_block(
            &not_our_key,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(1000),
        );
    }
    st.scan_cached_blocks(scanned_tip + 1, advance as usize);
    let (target, anchor) = st
        .wallet()
        .get_target_and_anchor_heights(policy.trusted())
        .unwrap()
        .expect("a caught-up wallet has an anchor");
    assert_eq!(anchor, policy.anchor_height(target));
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        SHARD_1_NOTE_VALUE
    );

    // Scanned empty blocks carry no new commitments, but every height within the pruning
    // window is checkpointed, so the anchor stays at the policy depth once it lies among them.
    let last_filler = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip is known");
    let empty_blocks = u32::from(policy.trusted()) + 2;
    for _ in 0..empty_blocks {
        st.generate_empty_block();
    }
    st.scan_cached_blocks(last_filler + 1, empty_blocks as usize);
    let (target, anchor) = st
        .wallet()
        .get_target_and_anchor_heights(policy.trusted())
        .unwrap()
        .expect("a wallet synced across empty blocks has an anchor");
    assert!(
        policy.anchor_height(target) > last_filler,
        "test invariant: the policy depth must lie among the empty blocks",
    );
    assert_eq!(anchor, policy.anchor_height(target));
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        SHARD_1_NOTE_VALUE
    );
}

/// The spendable balance that the wallet summary reports equals the value of the notes that note
/// selection returns for the same confirmations policy, through both selection paths, in each of
/// several wallet states: confirmed notes, an unconfirmed note, a chain tip advance shorter than
/// the anchor depth, a chain tip advance far beyond the pruning window, and after the wallet
/// scans to the new tip.
pub fn spendable_balance_agrees_with_note_selection<T, Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    /// The number of wallet notes received before the first comparison.
    const RECEIVED_NOTES: u32 = 3;
    /// The number of blocks by which a small chain tip advance moves the tip; fewer than the
    /// trusted confirmations of the default policy.
    const SMALL_TIP_ADVANCE: u32 = 2;
    /// The number of blocks beyond the pruning depth by which a far chain tip advance moves the
    /// tip.
    const FAR_TIP_ADVANCE_BEYOND_WINDOW: u32 = 20;

    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let account_id = st.test_account().unwrap().id();
    let policy = ConfirmationsPolicy::default();
    let fvk = T::test_account_fvk(&st);
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let note_value = Zatoshis::const_from_u64(100_000);
    let filler_value = Zatoshis::const_from_u64(1000);

    macro_rules! assert_agreement {
        ($state:expr) => {{
            let chain_tip = st
                .wallet()
                .chain_height()
                .unwrap()
                .expect("chain tip is known");
            let target_height = TargetHeight::from(chain_tip + 1);
            let summary = st.get_spendable_balance(account_id, policy);
            let selected_value = |target_value| {
                T::select_spendable_notes(&st, account_id, target_value, target_height, policy, &[])
                    .unwrap()
                    .iter()
                    .map(|note| T::note_value(note.note()))
                    .try_fold(Zatoshis::ZERO, |sum, value| sum + value)
                    .expect("the selected value is in range")
            };
            assert_eq!(
                selected_value(TargetValue::AllFunds(MaxSpendMode::MaxSpendable)),
                summary,
                "selection of all spendable funds disagrees with the summary: {}",
                $state,
            );
            assert_eq!(
                selected_value(TargetValue::AtLeast(Zatoshis::const_from_u64(MAX_MONEY))),
                summary,
                "value-targeted selection disagrees with the summary: {}",
                $state,
            );
            summary
        }};
    }

    let first_note_height = st
        .wallet()
        .chain_height()
        .unwrap()
        .map_or_else(|| st.sapling_activation_height(), |tip| tip + 1);
    for _ in 0..RECEIVED_NOTES {
        st.generate_next_block(&fvk, AddressType::DefaultExternal, note_value);
    }
    let confirming_blocks = u32::from(policy.untrusted());
    for _ in 0..confirming_blocks {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
    }
    st.scan_cached_blocks(
        first_note_height,
        (RECEIVED_NOTES + confirming_blocks) as usize,
    );
    let confirmed_balance = assert_agreement!("confirmed notes");
    assert!(
        confirmed_balance > Zatoshis::ZERO,
        "test invariant: the confirmed notes must be spendable",
    );

    let (unconfirmed_height, _, _) =
        st.generate_next_block(&fvk, AddressType::DefaultExternal, note_value);
    st.scan_cached_blocks(unconfirmed_height, 1);
    assert_agreement!("an unconfirmed note");

    let tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip is known");
    st.wallet_mut()
        .update_chain_tip(tip + SMALL_TIP_ADVANCE)
        .unwrap();
    assert_agreement!("a chain tip advance shorter than the anchor depth");

    let far_tip = tip + PRUNING_DEPTH + FAR_TIP_ADVANCE_BEYOND_WINDOW;
    st.wallet_mut().update_chain_tip(far_tip).unwrap();
    assert_eq!(
        assert_agreement!("a chain tip advance far beyond the pruning window"),
        Zatoshis::ZERO,
        "test invariant: no note is spendable before the wallet scans to the new tip",
    );

    for _ in u32::from(tip)..u32::from(far_tip) {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
    }
    st.scan_cached_blocks(tip + 1, (far_tip - tip) as usize);
    assert!(
        assert_agreement!("after the wallet scans to the new tip") > confirmed_balance,
        "test invariant: every received note must be spendable once the wallet is synced",
    );
}

/// Shard completeness is a property of the scan queue, not of the subtree-root table. A note
/// stabilized in the open tip shard, whose shard the server later reports complete while the
/// blocks between the wallet's scanned tip and the shard's end remain unscanned, must not be
/// reported spendable: the wallet holds no leaves for that region, so no witness against any
/// later anchor can be built. Scanning the region restores spendability.
pub fn shard_completeness_derives_from_scan_queue<T, Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let value = Zatoshis::const_from_u64(500_000);
    let (note_height, _, _) = st.add_a_single_note_checking_balance(value);
    let account_id = st.test_account().unwrap().id();
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let filler_value = Zatoshis::const_from_u64(1000);
    let policy = ConfirmationsPolicy::default();

    // Bury the note beyond the pruning depth so that it stabilizes while its shard is open.
    let buried_blocks = PRUNING_DEPTH + 10;
    for _ in 0..buried_blocks {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
    }
    st.scan_cached_blocks(note_height + 1, buried_blocks as usize);
    let scanned_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip is known");
    assert_eq!(st.get_spendable_balance(account_id, policy), value);

    // Offline: the server reports the note's shard complete at `shard_end`, the tip advances
    // to `new_tip`, and the wallet scans only the pruning window at the new tip. The blocks
    // between the old tip and `shard_end` stay unscanned.
    let shard_end = scanned_tip + 300;
    let new_tip = scanned_tip + 400;
    T::put_subtree_roots(
        &mut st,
        0,
        &[CommitmentTreeRoot::from_parts(
            shard_end,
            T::empty_tree_leaf(),
        )],
    )
    .unwrap();
    st.wallet_mut().update_chain_tip(new_tip).unwrap();
    for _ in 0..(new_tip - scanned_tip) {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
    }
    let window_start = new_tip - (PRUNING_DEPTH - 1);
    st.scan_cached_blocks(window_start, PRUNING_DEPTH as usize);

    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        Zatoshis::ZERO,
        "the note's shard has unscanned blocks below the pruning window, so the note is not \
         witnessable and must not be reported spendable",
    );

    // Scanning the unscanned region makes the note spendable.
    st.scan_cached_blocks(scanned_tip + 1, (window_start - scanned_tip - 1) as usize);
    assert_eq!(st.get_spendable_balance(account_id, policy), value);
}

/// A chain tip advance that leaves the wallet more than the pruning window behind schedules the
/// window ahead of the rest of the unscanned range. Scanning only the ranges scheduled above
/// [`ScanPriority::ChainTip`] makes a note in a completed shard spendable again, while blocks
/// between the previously scanned tip and the window remain unscanned.
pub fn completed_shard_note_spendable_after_scanning_anchor_window<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let (mut st, account_id, usk) = build_stable_shard_fixture::<T, Dsf>(ds_factory, cache);
    let policy = ConfirmationsPolicy::default();
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        SHARD_1_NOTE_VALUE
    );

    // Fall behind the chain by twice the pruning window, as a wallet does when it is reopened
    // after a period offline.
    let scanned_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip is known");
    let advance = 2 * PRUNING_DEPTH;
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let filler_value = Zatoshis::const_from_u64(1000);
    for _ in 0..advance {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
    }
    let new_tip = scanned_tip + advance;
    st.wallet_mut().update_chain_tip(new_tip).unwrap();
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        Zatoshis::ZERO,
        "nothing is spendable until the wallet has scanned to the policy anchor",
    );

    // Scan, in suggested order, only the ranges scheduled ahead of ordinary forward sync.
    while let Some(range) = st
        .wallet()
        .suggest_scan_ranges()
        .unwrap()
        .into_iter()
        .find(|range| range.priority() > ScanPriority::ChainTip)
    {
        st.scan_cached_blocks(range.block_range().start, range.len());
    }

    let window_start = new_tip - (PRUNING_DEPTH - 1);
    let unscanned = st.wallet().suggest_scan_ranges().unwrap();
    assert!(
        unscanned
            .iter()
            .any(|range| range.block_range().start < window_start),
        "test invariant: blocks below the pruning window must remain unscanned: {unscanned:?}",
    );
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        SHARD_1_NOTE_VALUE,
        "once the pruning window is scanned, the completed-shard note must be spendable",
    );
    assert_recovered_balance_spends::<T, _, _, _, _, _>(
        &mut st,
        account_id,
        &usk,
        SHARD_1_NOTE_VALUE,
    );
}

/// `Checkpoint` retention covers every height within `PRUNING_DEPTH` of the chain tip, so a
/// commitment-free stretch of blocks never leaves the wallet without an anchor at the policy
/// depth. A note in the open tip shard, whose settled height advances with the pruning floor,
/// therefore stays spendable across such a stretch.
pub fn open_shard_note_spendable_across_commitment_free_stretch<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let value = Zatoshis::const_from_u64(500_000);
    let (note_height, _, _) = st.add_a_single_note_checking_balance(value);
    let account_id = st.test_account().unwrap().id();
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let policy = ConfirmationsPolicy::default();

    // Bury the note beyond the pruning depth so that it stabilizes while its shard is open.
    let buried_blocks = PRUNING_DEPTH + 10;
    for _ in 0..buried_blocks {
        st.generate_next_block(
            &not_our_key,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(1000),
        );
    }
    st.scan_cached_blocks(note_height + 1, buried_blocks as usize);
    let last_commitment = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip is known");
    assert_eq!(st.get_spendable_balance(account_id, policy), value);

    // More than `PRUNING_DEPTH` blocks without a shielded output in any pool, scanned as one
    // batch, so no block-end checkpoint is created for any of them.
    let stretch = PRUNING_DEPTH + 10;
    for _ in 0..stretch {
        st.generate_empty_block();
    }
    st.scan_cached_blocks(last_commitment + 1, stretch as usize);

    let (target, anchor) = st
        .wallet()
        .get_target_and_anchor_heights(policy.trusted())
        .unwrap()
        .expect("a synced wallet has an anchor");
    assert_eq!(
        anchor,
        policy.anchor_height(target),
        "every height within the pruning window is checkpointed, so the anchor is the policy \
         depth even though no block there carries a commitment",
    );
    assert_eq!(st.get_spendable_balance(account_id, policy), value);
}

/// A note's in-shard witness needs every leaf to its right through the shard's end, and none
/// to its left beyond what the frontier inserted when its block was scanned already supplies.
/// A note found in the block that completes its shard is therefore spendable while the earlier
/// block of that shard remains unscanned.
pub fn completed_shard_note_spendable_with_unscanned_gap_below_it<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    /// The number of non-wallet outputs in Block A1, which precede the wallet note in shard 1.
    const BLOCK_A1_FILLERS: u32 = 35;
    const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(150_000);

    let (mut st, account_id, usk, dfvk) = build_shard_1_prefix_fixture::<T, Dsf>(ds_factory, cache);

    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let filler_value = Zatoshis::const_from_u64(1000);

    // Block A1 at the birthday: the first `BLOCK_A1_FILLERS` positions of the gap below the
    // end of shard 1, all non-wallet fillers.
    let block_a1_outputs: Vec<_> = (0..BLOCK_A1_FILLERS)
        .map(|_| {
            FakeCompactOutput::new(
                not_our_key.clone(),
                AddressType::DefaultExternal,
                filler_value,
            )
        })
        .collect();
    let (block_a1_height, _, _) = st.generate_next_block_multi(&block_a1_outputs);

    // Block A2: the wallet note, then fillers through the last position of shard 1.
    let block_a2_output_count = SHARD_1_FRONTIER_GAP - BLOCK_A1_FILLERS;
    let mut block_a2_outputs = Vec::with_capacity(block_a2_output_count as usize);
    block_a2_outputs.push(FakeCompactOutput::new(
        dfvk.clone(),
        AddressType::DefaultExternal,
        NOTE_VALUE,
    ));
    for _ in 1..block_a2_output_count {
        block_a2_outputs.push(FakeCompactOutput::new(
            not_our_key.clone(),
            AddressType::DefaultExternal,
            filler_value,
        ));
    }
    let (block_a2_height, _, _) = st.generate_next_block_multi(&block_a2_outputs);

    // Bury shard 1 beyond the pruning depth.
    let trailing_blocks = PRUNING_DEPTH + 10;
    for _ in 0..trailing_blocks {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
    }
    let chain_tip = block_a2_height + trailing_blocks;

    // Scan from Block A2 onward only, leaving Block A1 unscanned below the note.
    st.wallet_mut().update_chain_tip(chain_tip).unwrap();
    st.scan_cached_blocks(block_a2_height, 1);
    let shard_1_root = T::shard_root(&mut st, 1).unwrap();
    T::put_subtree_roots(
        &mut st,
        1,
        &[CommitmentTreeRoot::from_parts(
            block_a2_height,
            shard_1_root,
        )],
    )
    .unwrap();
    st.scan_cached_blocks(block_a2_height + 1, trailing_blocks as usize);

    let unscanned = st.wallet().suggest_scan_ranges().unwrap();
    assert!(
        unscanned
            .iter()
            .any(|range| range.block_range().contains(&block_a1_height)),
        "test invariant: Block A1 must remain unscanned: {unscanned:?}",
    );

    assert_eq!(
        st.get_spendable_balance(account_id, ConfirmationsPolicy::default()),
        NOTE_VALUE,
        "every leaf after the note through its shard's end is present, so the note is \
         witnessable and must be spendable",
    );
    assert_recovered_balance_spends::<T, _, _, _, _, _>(&mut st, account_id, &usk, NOTE_VALUE);
}

/// A note's settled height (`witness_settled_height`) is a claim about the chain the wallet
/// was observing when the height was written: every block bearing on the note's witness
/// context up to that height has been scanned, so the wallet's determination of witness
/// constructability is grounded in chain data it has verified. A rewind that truncates wallet
/// state below a settled height discards the scanned blocks and tree data backing that claim,
/// so the claim must not survive the truncation.
///
/// This test drives the false positive that arises if it does. A change note is mined at
/// the chain tip and stabilizes with its settled height at its own mined height. A reorg then
/// rewinds the wallet three blocks below that height, and the same transaction is
/// re-mined two blocks lower on the new chain, with a non-wallet output in the block
/// directly above it that the wallet does not (yet) scan. Once the new chain advances far
/// enough that the unscanned block falls below the chain-tip pruning window, the
/// window-scanned check no longer sees the gap, and the stale settled height — exactly at
/// the gap's upper boundary — vouches that the region between the note and the window is
/// durably scanned. Every spendability check then passes and the wallet reports the note
/// spendable, even though that determination rests on blocks that exist only on the
/// reorged-away chain: the unscanned gap on the new chain has been neither
/// hash-chain-verified nor checked for spends of the wallet's notes.
///
/// The truncation must instead clear the settled height. The note then re-stabilizes from
/// new-chain data only once the gap is scanned, so the wallet reports zero
/// spendable value while the gap remains, and the note becomes spendable when the gap is
/// scanned.
pub fn stabilized_note_settled_height_invalidated_by_reorg<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let (mut st, account_id, usk) = build_stable_shard_fixture::<T, Dsf>(ds_factory, cache);
    let policy = ConfirmationsPolicy::default();

    // Baseline: the fixture note is stabilized and spendable.
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        SHARD_1_NOTE_VALUE,
        "fixture must report the stabilized note as spendable under the default policy",
    );

    // Spend the fixture note, producing a wallet transaction whose change note carries
    // the settled height under test. (A received note cannot be used here: re-mining
    // the *same* transaction at a different height is what lets the note row keep its
    // settled height across the reorg, and only wallet-created transactions can be mined
    // into the fake chain twice.) The proposal is created against the fixture chain
    // state, before the additional blocks below are generated, so input selection can
    // only see the fixture note.
    let to = T::sk_default_address(&T::sk(&[0xf5; 32]));
    let request = TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        Zatoshis::const_from_u64(10000),
    )])
    .unwrap();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let input_selector = GreedyInputSelector::new();
    let proposal = st
        .propose_transfer(
            account_id,
            &input_selector,
            &change_strategy,
            request,
            policy,
        )
        .unwrap();
    let txid = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            &usk,
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap()[0];

    // Extend the old chain by three scanned blocks: a second wallet note, a non-wallet
    // filler, and the transaction created above. The second wallet note is structural:
    // it occupies the first note-commitment-tree position that the upcoming rewind
    // truncates away. A marked (wallet-note) leaf keeps its pruned sibling's hash stored
    // explicitly, so truncating at its boundary cleanly splits the pair; were the leaf a
    // pruned non-wallet commitment, truncation would leave behind a merged hash node
    // spanning the boundary, and re-scanning the divergent chain would hit a note
    // commitment tree insertion conflict instead of exercising the spendability rule.
    let dfvk = T::sk_to_fvk(T::usk_to_sk(&usk));
    let extra_note_value = Zatoshis::const_from_u64(25000);
    let (extra_height, _, _) =
        st.generate_next_block(&dfvk, AddressType::DefaultExternal, extra_note_value);

    let not_our_fvk = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let filler_value = Zatoshis::const_from_u64(1000);
    st.generate_next_block(&not_our_fvk, AddressType::DefaultExternal, filler_value);

    let (tx_height, _) = st.generate_next_block_including(txid);

    // Scan all three blocks in a single batch. This matters for the tree surgery below:
    // scanning in one batch writes no batch-boundary frontier (and thus no cached
    // interior-node hash annotations) above the rewind target, so truncating there and
    // re-scanning the divergent chain does not conflict with stale annotations. The
    // change note lands in the open chain-tip shard, which has no unscanned range after
    // the batch, so it stabilizes immediately with its settled height at its own mined
    // height (above the pruning floor).
    st.scan_cached_blocks(extra_height, 3);

    // The wallet's whole balance is now the change note plus the second wallet note (the
    // fixture note is spent). The reorg below permanently un-mines the second note, so
    // the recovered balance at the end of the test is the change value alone.
    let change_value = (st.get_total_balance(account_id) - extra_note_value)
        .expect("balance covers the extra note value");
    assert!(change_value > Zatoshis::ZERO);

    // Reorg: rewind the wallet to three blocks below the transaction's mined height —
    // just below the second wallet note. This truncates the tree data above the rewind
    // target, including everything the change note's settled height vouches for, and
    // un-mines both the transaction and the second note. The block cache is truncated
    // separately so that the chain regenerated below diverges from the reorged-away one.
    let rewind_target = tx_height - 3;
    st.wallet_mut()
        .rewind_to_chain_state(
            ChainState::empty(rewind_target, BlockHash([0; 32])),
            HashSet::new(),
        )
        .expect("rewind_to_chain_state should succeed");
    st.truncate_cache_to_height(rewind_target);

    // On the new chain, the same transaction is re-mined two blocks lower than before
    // (the second wallet note is not re-mined at all)...
    let (remine_height, _) = st.generate_next_block_including(txid);
    assert_eq!(remine_height, tx_height - 2);

    // ...with a non-wallet output in the block directly above it. The output makes the
    // gap material: the wallet can obtain that commitment's value only by scanning the
    // gap block or by trusting a server-supplied frontier, and until the block is
    // scanned it may conceal spends of the wallet's notes.
    let (gap_height, _, _) =
        st.generate_next_block(&not_our_fvk, AddressType::DefaultExternal, filler_value);
    assert_eq!(gap_height, tx_height - 1);

    // Extend the new chain with single-output filler blocks (empty blocks would leave
    // the note commitment tree without checkpoints at the new heights, clamping the
    // wallet's anchor selection below the region under test) until the gap block sits
    // just below the pruning window of the new tip
    // (`new_tip - PRUNING_DEPTH = gap_height + 1`).
    let mut new_tip = gap_height;
    for _ in 0..(PRUNING_DEPTH + 1) {
        new_tip = st
            .generate_next_block(&not_our_fvk, AddressType::DefaultExternal, filler_value)
            .0;
    }

    // Scan the re-mined transaction's block, then everything above the gap block, which
    // is deliberately left unscanned: it is the only hole in the wallet's view of the
    // new chain, and it lies below the pruning window, where only the note's settled
    // height guards against it.
    st.scan_cached_blocks(remine_height, 1);
    st.wallet_mut().update_chain_tip(new_tip).unwrap();
    st.scan_cached_blocks(gap_height + 1, (PRUNING_DEPTH + 1) as usize);

    // The change note's old settled height (its old-chain mined height) sits exactly at
    // the top of the unscanned gap; were it to survive the truncation, it would vouch that
    // the gap does not matter and the note would be reported spendable. The truncation
    // must instead have cleared it, and the note must not have re-stabilized while its
    // shard holds the unscanned gap.
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        Zatoshis::ZERO,
        "a settled height written on the reorged-away chain must not vouch for \
         spendability while the new chain has an unscanned gap below the pruning window",
    );

    // Scanning the gap block closes the hole: the change note re-stabilizes from
    // new-chain data and becomes spendable.
    st.scan_cached_blocks(gap_height, 1);
    assert_eq!(
        st.get_spendable_balance(account_id, policy),
        change_value,
        "closing the gap must restore spendability of the change note",
    );
}

pub fn reorg_to_checkpoint<T: ShieldedPoolTester, Dsf, C>(ds_factory: Dsf, cache: C)
where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
    C: TestCache,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();

    // Create a sequence of blocks to serve as the foundation of our chain state.
    let p0_fvk = T::random_fvk(st.rng_mut());
    let gen_random_block = |st: &mut TestState<C, Dsf::DataStore, LocalNetwork>,
                            output_count: usize| {
        let fake_outputs =
            std::iter::repeat_with(|| FakeCompactOutput::random(st.rng_mut(), p0_fvk.clone()))
                .take(output_count)
                .collect::<Vec<_>>();
        st.generate_next_block_multi(&fake_outputs[..]);
        output_count
    };

    // The stable portion of the tree will contain 20 notes.
    for _ in 0..10 {
        gen_random_block(&mut st, 4);
    }

    // We will reorg to this height.
    let reorg_height = account.birthday().height() + 4;
    let reorg_position = Position::from(19);

    // Scan the first 5 blocks. The last block in this sequence will be where we simulate a
    // reorg.
    st.scan_cached_blocks(account.birthday().height(), 5);
    assert_eq!(
        st.wallet()
            .block_max_scanned()
            .unwrap()
            .unwrap()
            .block_height(),
        reorg_height
    );

    // There will be 6 checkpoints: one for the prior block frontier, and then one for each scanned
    // block.
    let checkpoints = st
        .wallet()
        .get_checkpoint_history(&T::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(checkpoints.len(), 6);
    assert_eq!(
        checkpoints.last(),
        Some(&(reorg_height, Some(reorg_position)))
    );

    // Scan another block, then simulate a reorg.
    st.scan_cached_blocks(reorg_height + 1, 1);
    assert_eq!(
        st.wallet()
            .block_max_scanned()
            .unwrap()
            .unwrap()
            .block_height(),
        reorg_height + 1
    );
    let checkpoints = st
        .wallet()
        .get_checkpoint_history(&T::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(checkpoints.len(), 7);
    assert_eq!(
        checkpoints.last(),
        Some(&(reorg_height + 1, Some(reorg_position + 4)))
    );

    //        /\  /\  /\
    //  .... /\/\/\/\/\/\
    //          c   d   e

    // Truncate back to the reorg height, but retain the block cache.
    st.truncate_to_height_retaining_cache(reorg_height);

    // The following error-prone tree state is generated by the a previous (buggy) truncate
    // implementation:
    //        /\  /\
    //  .... /\/\/\/\
    //          c

    // We have pruned back to the original checkpoints & tree state.
    let checkpoints = st
        .wallet()
        .get_checkpoint_history(&T::SHIELDED_PROTOCOL)
        .unwrap();
    assert_eq!(checkpoints.len(), 6);
    assert_eq!(
        checkpoints.last(),
        Some(&(reorg_height, Some(reorg_position)))
    );

    // Skip two blocks, then (re) scan the same block.
    st.scan_cached_blocks(reorg_height + 2, 1);

    // Given the buggy truncation, this would result in this the following tree state:
    //        /\  /\   \  /\
    //  .... /\/\/\/\   \/\/\
    //          c       e   f

    let checkpoints = st
        .wallet()
        .get_checkpoint_history(&T::SHIELDED_PROTOCOL)
        .unwrap();
    // Even though we only scanned one block, we get a checkpoint at both the start and the end of
    // the block due to the insertion of the prior block frontier.
    assert_eq!(checkpoints.len(), 8);
    assert_eq!(
        checkpoints.last(),
        Some(&(reorg_height + 2, Some(reorg_position + 8)))
    );

    // Now, fully truncate back to the reorg height. This should leave the tree in a state
    // where it can be added to with arbitrary notes.
    st.truncate_to_height(reorg_height);

    // Generate some new random blocks
    for _ in 0..10 {
        let output_count = st.rng_mut().random_range(2..10);
        gen_random_block(&mut st, output_count);
    }

    // The previous truncation retained the cache, so re-scanning the same blocks would have
    // resulted in the same note commitment tree state, and hence no conflicts; could occur. Now
    // that we have cleared the cache and generated a different sequence blocks, if truncation did
    // not completely clear the tree state this would generates a note commitment tree conflict.
    st.scan_cached_blocks(reorg_height + 1, 1);
}

pub fn scan_cached_blocks_allows_blocks_out_of_order<T: ShieldedPoolTester>(
    ds_factory: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();
    let dfvk = T::test_account_fvk(&st);

    let value = Zatoshis::const_from_u64(50000);
    let (h1, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
    st.scan_cached_blocks(h1, 1);
    assert_eq!(st.get_total_balance(account.id()), value);

    // Create blocks to reach height + 2
    let (h2, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
    let (h3, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);

    // Scan the later block first
    st.scan_cached_blocks(h3, 1);

    // Now scan the block of height height + 1
    st.scan_cached_blocks(h2, 1);
    assert_eq!(
        st.get_total_balance(account.id()),
        Zatoshis::const_from_u64(150_000)
    );

    // We can spend the received notes
    let req = TransactionRequest::new(vec![Payment::without_memo(
        T::fvk_default_address(&dfvk).to_zcash_address(st.network()),
        Zatoshis::const_from_u64(110_000),
    )])
    .unwrap();

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);

    assert_matches!(
        st.spend(
            &input_selector,
            &change_strategy,
            account.usk(),
            req,
            OvkPolicy::Sender,
            ConfirmationsPolicy::MIN,
        ),
        Ok(_)
    );
}

pub fn scan_cached_blocks_finds_received_notes<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();
    let dfvk = T::test_account_fvk(&st);

    // Wallet summary is not yet available
    assert_eq!(st.get_wallet_summary(ConfirmationsPolicy::MIN), None);

    // Create a fake CompactBlock sending value to the address
    let value = Zatoshis::const_from_u64(50000);
    let (h1, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);

    // Scan the cache
    let summary = st.scan_cached_blocks(h1, 1);
    assert_eq!(summary.scanned_range().start, h1);
    assert_eq!(summary.scanned_range().end, h1 + 1);
    assert_eq!(T::received_note_count(&summary), 1);

    // Account balance should reflect the received note
    assert_eq!(st.get_total_balance(account.id()), value);

    // Create a second fake CompactBlock sending more value to the address
    let value2 = Zatoshis::const_from_u64(70000);
    let (h2, _, _) = st.generate_next_block(&dfvk, AddressType::DefaultExternal, value2);

    // Scan the cache again
    let summary = st.scan_cached_blocks(h2, 1);
    assert_eq!(summary.scanned_range().start, h2);
    assert_eq!(summary.scanned_range().end, h2 + 1);
    assert_eq!(T::received_note_count(&summary), 1);

    // Account balance should reflect both received notes
    assert_eq!(
        st.get_total_balance(account.id()),
        (value + value2).unwrap()
    );
}

pub fn scan_cached_blocks_finds_change_notes<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();
    let dfvk = T::test_account_fvk(&st);

    // Wallet summary is not yet available
    assert_eq!(st.get_wallet_summary(ConfirmationsPolicy::MIN), None);

    // Create a fake CompactBlock sending value to the address
    let value = Zatoshis::const_from_u64(50000);
    let (_, _, nf) = st.add_a_single_note_checking_balance(value);

    // Create a second fake CompactBlock spending value from the address
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let to2 = T::fvk_default_address(&not_our_key);
    let value2 = Zatoshis::const_from_u64(20000);
    let (spent_height, _) = st.generate_next_block_spending(&dfvk, (nf, value), to2, value2);

    // Scan the cache again
    st.scan_cached_blocks(spent_height, 1);

    // Account balance should equal the change
    assert_eq!(
        st.get_total_balance(account.id()),
        (value - value2).unwrap()
    );
}

pub fn scan_cached_blocks_detects_spends_out_of_order<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let account = st.test_account().cloned().unwrap();
    let dfvk = T::test_account_fvk(&st);

    // Wallet summary is not yet available
    assert_eq!(st.get_wallet_summary(ConfirmationsPolicy::MIN), None);

    // Create a fake CompactBlock sending value to the address
    let value = Zatoshis::const_from_u64(50000);
    let (received_height, _, nf) =
        st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);

    // Create a second fake CompactBlock spending value from the address
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let to2 = T::fvk_default_address(&not_our_key);
    let value2 = Zatoshis::const_from_u64(20000);
    let (spent_height, _) = st.generate_next_block_spending(&dfvk, (nf, value), to2, value2);

    // Scan the spending block first.
    st.scan_cached_blocks(spent_height, 1);

    // Account balance should equal the change
    assert_eq!(
        st.get_total_balance(account.id()),
        (value - value2).unwrap()
    );

    // Now scan the block in which we received the note that was spent.
    st.scan_cached_blocks(received_height, 1);

    // Account balance should be the same.
    assert_eq!(
        st.get_total_balance(account.id()),
        (value - value2).unwrap()
    );
}

/// Note selection draws the OLDEST eligible notes first, where age is chain order — the note's
/// commitment tree position — not discovery order. Priority scanning discovers recent blocks
/// before back-filling history, so a restored wallet's newest notes carry its lowest row ids;
/// ordering by id would spend fresh change while far older notes sat idle. The ordering must
/// therefore survive scanning blocks out of order.
pub fn oldest_note_is_selected_first<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let account = st.test_account().cloned().unwrap();
    let dfvk = T::test_account_fvk(&st);

    // Two notes; the OLDER one is larger, so which note a small selection returns identifies
    // the ordering in use.
    let older_value = Zatoshis::const_from_u64(500_000);
    let newer_value = Zatoshis::const_from_u64(300_000);
    let (older_height, _, _) =
        st.generate_next_block(&dfvk, AddressType::DefaultExternal, older_value);
    let (newer_height, _, _) =
        st.generate_next_block(&dfvk, AddressType::DefaultExternal, newer_value);

    // Scan the NEWER block first: its note is discovered first and takes the lower row id,
    // exactly as happens to recent notes when a restored wallet syncs tip-first.
    st.scan_cached_blocks(newer_height, 1);
    st.scan_cached_blocks(older_height, 1);

    // Either note alone covers the target, so selection returns exactly one — the OLDER.
    let selected = T::select_spendable_notes(
        &st,
        account.id(),
        TargetValue::AtLeast(Zatoshis::const_from_u64(200_000)),
        TargetHeight::from(newer_height + 1),
        ConfirmationsPolicy::MIN,
        &[],
    )
    .unwrap();
    assert_eq!(selected.len(), 1, "a single note covers the target");
    assert_eq!(
        T::note_value(selected.first().expect("nonempty").note()),
        older_value,
        "the oldest sufficient note must be drawn first, not the first-discovered"
    );
}

pub fn metadata_queries_exclude_unwanted_notes<T: ShieldedPoolTester, Dsf, TC>(
    ds_factory: Dsf,
    cache: TC,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
    TC: TestCache,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    // Create 10 blocks with successively increasing value
    let note_values = (1..=10)
        .map(|i| Zatoshis::const_from_u64(i * 100_0000))
        .collect::<Vec<_>>();
    let h0 = st
        .add_notes_checking_balance(note_values.clone().into_iter().map(Some))
        .first_block_height()
        .unwrap();

    let target_height = TargetHeight::from(h0 + 10);
    let account = st.test_account().cloned().unwrap();
    let test_meta = |st: &TestState<TC, Dsf::DataStore, LocalNetwork>, query, expected_count| {
        let metadata = st
            .wallet()
            .get_account_metadata(
                account.id(),
                &query,
                target_height,
                &[],
                LockFilter::Unfiltered,
            )
            .unwrap();

        assert_eq!(metadata.note_count(T::SHIELDED_PROTOCOL), expected_count);
    };

    test_meta(
        &st,
        NoteFilter::ExceedsMinValue(Zatoshis::const_from_u64(1000_0000)),
        Some(0),
    );
    test_meta(
        &st,
        NoteFilter::ExceedsMinValue(Zatoshis::const_from_u64(500_0000)),
        Some(5),
    );
    test_meta(
        &st,
        NoteFilter::ExceedsBalancePercentage(BoundedU8::new_const(10)),
        Some(5),
    );

    // We haven't sent any funds yet, so we can't evaluate this query
    test_meta(
        &st,
        NoteFilter::ExceedsPriorSendPercentile(BoundedU8::new_const(50)),
        None,
    );

    // Spend half of each one of our notes, so that we can get a distribution of sent note values.
    // FIXME: This test is currently excessively specialized to the `zcash_client_sqlite::WalletDb`
    // implmentation of the `InputSource` trait. A better approach would be to create a test input
    // source that can select a set of notes directly based upon their nullifiers.
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let to = T::fvk_default_address(&not_our_key).to_zcash_address(st.network());
    let nz2 = NonZeroU64::new(2).unwrap();

    for value in &note_values {
        let txids = st
            .create_standard_transaction(&account, to.clone(), *value / nz2)
            .unwrap();
        st.generate_next_block_including(txids.head);
    }
    st.scan_cached_blocks(h0 + 10, 10);

    // Since we've spent half our notes, our remaining notes each have approximately half their
    // original value. The 50th percentile of our spends should be 250_0000 ZAT, and half of our
    // remaining notes should have value greater than that.
    test_meta(
        &st,
        NoteFilter::ExceedsPriorSendPercentile(BoundedU8::new_const(50)),
        Some(5),
    );
}

#[cfg(feature = "pczt")]
pub fn pczt_single_step<P0: ShieldedPoolTester, P1: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
    pin_expiry_above_target: Option<u32>,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: serde::Serialize + serde::de::DeserializeOwned,
{
    let mut st = TestBuilder::new()
        .with_data_store_factory(ds_factory)
        .with_block_cache(cache)
        .with_initial_chain_state(|_, network| {
            // Initialize the chain state to after ZIP 212 became enforced.
            let birthday_height = std::cmp::max(
                network.activation_height(NetworkUpgrade::Nu5).unwrap(),
                network.activation_height(NetworkUpgrade::Canopy).unwrap() + ZIP212_GRACE_PERIOD,
            );

            // Ironwood is not active at these test heights, so its tree is empty.
            #[cfg(feature = "orchard")]
            let ironwood_initial_tree = Frontier::empty();

            InitialChainState {
                chain_state: ChainState::new(
                    birthday_height - 1,
                    BlockHash([5; 32]),
                    Frontier::empty(),
                    #[cfg(feature = "orchard")]
                    Frontier::empty(),
                    #[cfg(feature = "orchard")]
                    ironwood_initial_tree,
                ),
                prior_sapling_roots: vec![],
                #[cfg(feature = "orchard")]
                prior_orchard_roots: vec![],
            }
        })
        .with_account_having_current_birthday()
        .build();

    let account = st.test_account().cloned().unwrap();

    let p0_fvk = P0::test_account_fvk(&st);

    let p1_fvk = P1::test_account_fvk(&st);
    let p1_to = P1::fvk_default_address(&p1_fvk);

    // Only mine a block in P0 to ensure the transactions source is there.
    let note_value = Zatoshis::const_from_u64(350000);
    st.generate_next_block(&p0_fvk, AddressType::DefaultExternal, note_value);
    st.scan_cached_blocks(account.birthday().height(), 1);

    assert_eq!(st.get_total_balance(account.id()), note_value);
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        note_value
    );

    let transfer_amount = Zatoshis::const_from_u64(200000);
    let p0_to_p1 = TransactionRequest::new(vec![Payment::without_memo(
        p1_to.to_zcash_address(st.network()),
        transfer_amount,
    )])
    .unwrap();

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, P0::SHIELDED_PROTOCOL);
    let proposal0 = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            p0_to_p1,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();

    let min_target_height = proposal0.min_target_height();
    assert_eq!(proposal0.steps().len(), 1);

    let expiry_height =
        pin_expiry_above_target.map(|delta| BlockHeight::from(min_target_height) + delta);

    if expiry_height.is_some() {
        // This is rejected before transaction building, so the successful call below
        // can reuse the same proposal.
        assert_matches!(
            st.create_pczt_from_proposal::<Infallible, _, Infallible>(
                account.id(),
                OvkPolicy::Sender,
                &proposal0,
                Some(min_target_height.saturating_sub(1)),
            ),
            Err(Error::ExpiryHeightBelowTargetHeight { .. })
        );
    }

    let create_proposed_result = st.create_pczt_from_proposal::<Infallible, _, Infallible>(
        account.id(),
        OvkPolicy::Sender,
        &proposal0,
        expiry_height,
    );
    assert_matches!(&create_proposed_result, Ok(_));
    let pczt_created = create_proposed_result.unwrap();
    let pczt_branch_id =
        consensus::BranchId::try_from(*pczt_created.global().consensus_branch_id())
            .expect("the PCZT carries a valid consensus branch ID");

    // Signability invariant: the test account's derivation is known, so every
    // shielded spend must be signable by SOME party: already signed
    // (IO-finalized protocol dummies), carrying the dummy key that lets the IO
    // Finalizer sign it, or exposing the ZIP 32 derivation metadata by which
    // an external Signer identifies the spend as its own. A spend meeting none
    // of these is unsignable and dooms transaction extraction.
    fn assert_signable_orchard_bundle(bundle: &orchard::pczt::Bundle) {
        for action in bundle.actions() {
            assert!(
                action.spend().spend_auth_sig().is_some()
                    || action.spend().dummy_sk().is_some()
                    || action.spend().zip32_derivation().is_some(),
                "unsignable Orchard-protocol spend: no signature, dummy key, or derivation",
            );
        }
    }
    pczt::roles::verifier::Verifier::new(pczt_created.clone())
        .expect("valid PCZT")
        .with_orchard::<Infallible, _>(|bundle| {
            assert_signable_orchard_bundle(bundle);
            Ok(())
        })
        .unwrap()
        .with_ironwood::<Infallible, _>(|bundle| {
            assert_signable_orchard_bundle(bundle);
            Ok(())
        })
        .unwrap()
        .with_sapling::<Infallible, _>(|bundle| {
            for spend in bundle.spends() {
                assert!(
                    spend.spend_auth_sig().is_some()
                        || spend.proof_generation_key().is_some()
                        || spend.zip32_derivation().is_some(),
                    "unsignable Sapling spend: no signature, dummy proving material, or derivation",
                );
            }
            Ok(())
        })
        .unwrap();

    // If we don't create proofs or signatures, we will fail to extract a transaction.
    assert_matches!(
        st.extract_and_store_transaction_from_pczt(pczt_created.clone()),
        Err(Error::Pczt(data_api::error::PcztError::Extraction(_)))
    );

    // Add proof generation keys to Sapling spends.
    let pczt_updated = P0::add_proof_generation_keys(pczt_created, account.usk()).unwrap();

    // Create proofs, using the circuit that governs the Orchard pool under the
    // consensus branch the PCZT was created for. (The test network's most recent
    // upgrade is NU5, so this is currently the historical pre-NU6.2 circuit;
    // modernizing the test network fixture is part of the broader Ironwood test
    // coverage work.)
    let sapling_prover = LocalTxProver::bundled();
    let orchard_pk = zcash_primitives::transaction::builder::cached_orchard_proving_key(
        zcash_primitives::transaction::components::orchard::bundle_version_for_branch(
            pczt_branch_id,
            ::orchard::ValuePool::Orchard,
        )
        .expect("the PCZT's consensus branch supports the Orchard pool")
        .circuit_version(),
    );
    let pczt_proven = Prover::new(pczt_updated)
        .expect("valid PCZT")
        .create_orchard_proof(UnwrapErr(SysRng), orchard_pk)
        .unwrap()
        .create_sapling_proofs(UnwrapErr(SysRng), &sapling_prover, &sapling_prover)
        .unwrap()
        .finish();

    // The signer view of a v5 PCZT commits to the same transaction effects. V5
    // anchors are retained, while Orchard effecting fields are compacted using
    // the v2 PCZT encoding. Passing the proof-bearing authoritative copy also
    // exercises redaction of data that the external Signer does not need.
    let network = st.network().network_type();
    let original_sighash = Signer::new(pczt_proven.clone(), network)
        .unwrap()
        .shielded_sighash()
        .unwrap();
    let original_len = pczt_proven.clone().serialize().unwrap().len();
    let signer_view = redact_pczt_for_signer(&pczt_proven, SignerView::Compact);
    assert_eq!(
        *signer_view.global().tx_version(),
        zcash_protocol::constants::V5_TX_VERSION,
    );
    assert_eq!(
        signer_view.sapling().anchor(),
        pczt_proven.sapling().anchor()
    );
    assert_eq!(
        signer_view.orchard().anchor(),
        pczt_proven.orchard().anchor()
    );
    if !signer_view.orchard().actions().is_empty() {
        assert!(pczt::v1::Pczt::try_from(signer_view.clone()).is_err());
        assert!(
            signer_view
                .orchard()
                .actions()
                .iter()
                .all(|action| action.cv_net().is_none() && action.output().cmx().is_none())
        );
    }

    let signer_view_bytes = signer_view.serialize().unwrap();
    assert!(signer_view_bytes.len() < original_len);
    let signer_view = pczt::Pczt::parse(&signer_view_bytes).unwrap();
    assert_eq!(
        Signer::new(signer_view.clone(), network)
            .unwrap()
            .shielded_sighash()
            .unwrap(),
        original_sighash,
    );

    // The full signer view is for receivers that predate the compact view:
    // it commits to the same transaction effects, retains proofs and anchors,
    // clears witnesses and dummy signing keys, and (for v5 transactions)
    // remains representable in the v1 PCZT encoding.
    let full_view = redact_pczt_for_signer(&pczt_proven, SignerView::Full);
    assert_eq!(
        Signer::new(full_view.clone(), network)
            .unwrap()
            .shielded_sighash()
            .unwrap(),
        original_sighash,
    );
    assert_eq!(full_view.orchard().anchor(), pczt_proven.orchard().anchor());
    assert_eq!(full_view.sapling().anchor(), pczt_proven.sapling().anchor());
    assert_eq!(
        full_view.orchard().zkproof().is_some(),
        pczt_proven.orchard().zkproof().is_some(),
    );
    assert!(full_view.orchard().actions().iter().all(|action| {
        action.spend().witness().is_none() && action.spend().dummy_sk().is_none()
    }));
    assert!(
        full_view
            .sapling()
            .spends()
            .iter()
            .all(|spend| spend.witness().is_none())
    );
    // Redaction's primary purpose is removing the wallet's proprietary metadata,
    // which the Signer has no use for and should never see.
    assert!(
        !full_view
            .global()
            .proprietary()
            .contains_key("zcash_client_backend:proposal_info")
    );
    for bundle in [full_view.orchard(), full_view.ironwood()] {
        assert!(bundle.actions().iter().all(|action| {
            !action
                .output()
                .proprietary()
                .contains_key("zcash_client_backend:output_info")
        }));
    }
    assert!(full_view.sapling().outputs().iter().all(|output| {
        !output
            .proprietary()
            .contains_key("zcash_client_backend:output_info")
    }));
    assert!(full_view.transparent().outputs().iter().all(|output| {
        !output
            .proprietary()
            .contains_key("zcash_client_backend:output_info")
    }));
    if *full_view.global().tx_version() == zcash_protocol::constants::V5_TX_VERSION {
        let full_view_bytes = full_view.clone().serialize().unwrap();
        assert!(pczt::v1::Pczt::try_from(full_view).is_ok());
        assert_eq!(
            u32::from_le_bytes(full_view_bytes[4..8].try_into().unwrap()),
            1,
            "the full signer view of a v5 PCZT serializes in the v1 encoding",
        );
    }

    // Apply signatures to the transported signer view, then combine the
    // contribution with the proof-bearing authoritative copy.
    let mut signer = Signer::new(signer_view, network).unwrap();
    P0::apply_signatures_to_pczt(&mut signer, account.usk()).unwrap();
    let pczt_authorized = Combiner::new(vec![pczt_proven, signer.finish()])
        .combine()
        .unwrap();

    // Now we can extract the transaction.
    let extract_and_store_result = st.extract_and_store_transaction_from_pczt(pczt_authorized);
    assert_matches!(&extract_and_store_result, Ok(_));
    let txid = extract_and_store_result.unwrap();

    if let Some(expiry_height) = expiry_height {
        let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
        assert_eq!(tx.expiry_height(), expiry_height);
    }

    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);
}

/// Ensure that wallet recovery recomputes fees.
///
/// Callers must provide an `intervene` function that deletes fee information for the specified
/// txid from the database. This deletion is checked and the test will fail if fee information is
/// not deleted.
#[cfg(feature = "transparent-inputs")]
pub fn wallet_recovery_computes_fees<T: ShieldedPoolTester, DsF: DataStoreFactory>(
    ds_factory: DsF,
    cache: impl TestCache,
    mut intervene: impl FnMut(&mut DsF::DataStore, TxId) -> Result<(), DsF::DsError>,
) {
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();

    let seed = Secret::new(st.test_seed().unwrap().expose_secret().clone());
    let source_account = st.test_account().cloned().unwrap();
    let (dest_account_id, dest_usk) = st
        .wallet_mut()
        .create_account("dest", &seed, source_account.birthday(), None)
        .unwrap();

    let (to, _) = dest_usk.default_transparent_address();

    // Get some funds in the source account
    let note_value = Zatoshis::const_from_u64(350000);
    let _summary = st.add_notes_checking_balance([Some(note_value), Some(note_value)]);

    // Create two transactions sending from the source account to a transparent address in the
    // destination account.
    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let transfer_amount = Zatoshis::const_from_u64(200000);
    let request = TransactionRequest::new(vec![Payment::without_memo(
        Address::from(to).to_zcash_address(st.network()),
        transfer_amount,
    )])
    .unwrap();

    let mut send_transparent = || {
        let p0 = st
            .propose_transfer(
                source_account.id(),
                &input_selector,
                &change_strategy,
                request.clone(),
                ConfirmationsPolicy::MIN,
            )
            .unwrap();
        let result0 = st
            .create_proposed_transactions::<Infallible, _, Infallible, _>(
                source_account.usk(),
                OvkPolicy::Sender,
                &p0,
            )
            .unwrap();
        assert_eq!(result0.len(), 1);
        let txid = result0[0];
        let (h, _) = st.generate_next_block_including(txid);
        st.scan_cached_blocks(h, 1);

        // Make the destination account aware of the received UTXOs
        let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
        let t_bundle = tx.transparent_bundle().unwrap();
        assert_eq!(t_bundle.vout().len(), 1);

        let outpoint = OutPoint::new(*txid.as_ref(), 0);
        let utxo = WalletTransparentOutput::from_parts(
            outpoint,
            t_bundle.vout()[0].clone(),
            Some(h),
            Some(dest_account_id),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        st.wallet_mut()
            .put_received_transparent_utxo(&utxo)
            .unwrap();

        (txid, h)
    };

    send_transparent();
    let (input_tx_1_txid, input_tx_1_height) = send_transparent();

    assert_eq!(
        st.get_total_balance(dest_account_id),
        (transfer_amount + transfer_amount).unwrap()
    );

    // Shield the funds in the destination account
    let p1 = st
        .propose_shielding(
            &input_selector,
            &change_strategy,
            Zatoshis::const_from_u64(10000),
            &[TransparentReceiver::from(to)],
            dest_account_id,
            ConfirmationsPolicy::MIN,
            CoinbaseFilter::AllTransparentOutputs,
        )
        .unwrap();
    let result1 = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            &dest_usk,
            OvkPolicy::Sender,
            &p1,
        )
        .unwrap();
    assert_eq!(result1.len(), 1);
    let txid = result1[0];
    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);

    // Since our wallet constructed the transaction, we have the fee information;
    // we will need to wipe it out via a backend-level intervention in order to simulate
    // what happens in recovery.
    let shielding_tx = st.get_tx_from_history(txid).unwrap().unwrap();
    assert_matches!(shielding_tx.fee_paid, Some(_));
    let created_fee = shielding_tx.fee_paid.unwrap();

    intervene(st.wallet_mut(), txid).unwrap();

    // Verify that the intervention removed the fee information for the transaction.
    let shielding_tx = st.get_tx_from_history(txid).unwrap().unwrap();
    assert_matches!(shielding_tx.fee_paid, None);

    // Run `decrypt_and_store_transaction; this should restore the fee, since the wallet has all of
    // the necessary input and output data.
    let tx = st.wallet().get_transaction(txid).unwrap().unwrap();
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, Some(h)).unwrap();

    // Verify that the fee information has been restored.
    let shielding_tx = st.get_tx_from_history(txid).unwrap().unwrap();
    assert_eq!(shielding_tx.fee_paid, Some(created_fee));

    // Wipe the fee information again; calling `decrypt_and_store_transaction` with the *input* tx
    // should also cause the fees to be restored.
    intervene(st.wallet_mut(), txid).unwrap();

    let shielding_tx = st.get_tx_from_history(txid).unwrap().unwrap();
    assert_matches!(shielding_tx.fee_paid, None);

    // Run `decrypt_and_store_transaction with one of the inputs; this should also restore the fee,
    // since the wallet has all of the necessary input and output data.
    let tx = st
        .wallet()
        .get_transaction(input_tx_1_txid)
        .unwrap()
        .unwrap();
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, Some(input_tx_1_height)).unwrap();

    // Verify that the fee information has been restored.
    let shielding_tx = st.get_tx_from_history(txid).unwrap().unwrap();
    assert_eq!(shielding_tx.fee_paid, Some(created_fee));
}

/// Tests that the wallet correctly reports balance with two notes that are identical
/// other than their note randomness.
pub fn receive_two_notes_with_same_value<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet in two identical notes
    let value = Zatoshis::const_from_u64(60000);
    let h = st
        .add_notes_checking_balance([[value, value]])
        .block_height()
        .unwrap();

    // Spendable balance matches total balance.
    let account = st.test_account().cloned().unwrap();
    let total_value = (value + value).unwrap();
    assert_eq!(
        st.get_spendable_balance(account.id(), ConfirmationsPolicy::MIN),
        total_value
    );

    let target_height = (h + 1).into();

    // Both notes are unspent.
    let unspent_notes = T::select_unspent_notes(&st, account.id(), target_height, &[]).unwrap();
    assert_eq!(unspent_notes.len(), 2);
    for note in unspent_notes {
        assert_eq!(T::note_value(note.note()), value);
    }

    // Both notes are spendable with 1 confirmation.
    let spendable_notes = T::select_spendable_notes(
        &st,
        account.id(),
        TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
        target_height,
        ConfirmationsPolicy::MIN,
        &[],
    )
    .unwrap();
    assert_eq!(spendable_notes.len(), 2);
    for note in spendable_notes {
        assert_eq!(T::note_value(note.note()), value);
    }
}

#[cfg(feature = "pczt")]
fn build_transparent_coinbase_tx(
    network: &LocalNetwork,
    target_height: TargetHeight,
    value: Zatoshis,
    recipient: TransparentAddress,
    miner_data: Option<PushValue>,
) -> zcash_primitives::transaction::builder::BuildResult {
    let build_config = BuildConfig::Coinbase { miner_data };
    let mut builder = Builder::new(*network, BlockHeight::from(target_height), build_config);

    // Add transparent output to recipient
    builder.add_transparent_output(&recipient, value).unwrap();

    // Build the transaction (coinbase transactions don't need provers)
    builder
        .build(
            // unused internally
            &TransparentSigningSet::new(),
            &transparent::builder::NoPqKeys,
            // unused internally
            &[],
            // unused internally
            &[],
            UnwrapErr(SysRng),
            &LocalTxProver::bundled(),
            &LocalTxProver::bundled(),
            // unused internally
            &StandardFeeRule::Zip317,
        )
        .unwrap()
}

#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
/// Tests that immature coinbase outputs are excluded from note selection.
pub fn immature_coinbase_outputs_are_excluded_from_note_selection<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Get the default transparent address
    let (t_addr, _) = st.get_account().usk().default_transparent_address();

    let coinbase_value = Zatoshis::const_from_u64(50000);

    // Get the height where the coinbase tx will be mined
    let coinbase_height = st.sapling_activation_height();

    // Construct the coinbase transaction and mine the block
    let coinbase_build_result = build_transparent_coinbase_tx(
        st.network(),
        TargetHeight::from(coinbase_height),
        coinbase_value,
        t_addr,
        None,
    );
    let coinbase_tx = coinbase_build_result.transaction();
    let (h, _) = st.generate_next_block_from_tx(0, coinbase_tx);
    st.scan_cached_blocks(h, 1);

    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), coinbase_tx, Some(h)).unwrap();

    for i in 1..=99 {
        let latest_block_height = st.add_empty_blocks(1);

        // Verify the coinbase UTXO is **not** spendable
        let spendable_utxos = st
            .wallet()
            .get_spendable_transparent_outputs(
                &t_addr.into(),
                TargetHeight::from(h + i),
                ConfirmationsPolicy::default(),
                SpendPurpose::Shielding,
                CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Policy(&LockedInputPolicy::Exclude),
            )
            .unwrap();
        let confirmations = latest_block_height - h;
        assert!(
            spendable_utxos.is_empty(),
            "{i}: Immature coinbase output is spendable at blockheight {latest_block_height} \
            with {confirmations} confirmations \
            (should only be spendable at 100):\n \
            {spendable_utxos:#?}"
        );
    }

    // Add the last block and ensure that the coinbase transaction is spendable
    let latest_height = st.add_empty_blocks(1);
    let confirmations = latest_height - h;
    let target_height = TargetHeight::from(latest_height + 1);
    let spendable_utxos = st
        .wallet()
        .get_spendable_transparent_outputs(
            &t_addr.into(),
            target_height,
            ConfirmationsPolicy::default(),
            SpendPurpose::Shielding,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )
        .unwrap();
    assert!(
        !spendable_utxos.is_empty(),
        "Coinbase output should be spendable at blockheight {latest_height} \
        with {confirmations} confirmations since the coinbase tx was mined (at {h})\n \
        target_height {target_height:?} - coinbase_tx.mined_height {h} = {}",
        u32::from(target_height) - u32::from(h)
    );

    // Verify we can propose shielding the coinbase utxo
    let account = st.get_account().id();
    let _proposal = st
        .propose_shielding(
            &GreedyInputSelector::new(),
            &single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL),
            Zatoshis::from_u64(10000).unwrap(),
            &[TransparentReceiver::from(t_addr)],
            account,
            ConfirmationsPolicy::default(),
            CoinbaseFilter::AllTransparentOutputs,
        )
        .unwrap();
}

#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
/// Tests that `CoinbaseFilter::CoinbaseOnly` excludes non-coinbase outputs and
/// `CoinbaseFilter::NonCoinbaseOnly` excludes coinbase outputs from UTXO selection and
/// shielding proposals, and that `CoinbaseOnly` still allows proposing shielding when only
/// coinbase UTXOs are available.
pub fn coinbase_only_filtering<T: ShieldedPoolTester, Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    Dsf: DataStoreFactory,
    <<Dsf as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let (t_addr, _) = st.get_account().usk().default_transparent_address();
    let account = st.get_account().id();

    // 1. Create a coinbase UTXO (50,000 zats)
    let coinbase_value = Zatoshis::const_from_u64(50000);
    let coinbase_height = st.sapling_activation_height();
    let coinbase_build_result = build_transparent_coinbase_tx(
        st.network(),
        TargetHeight::from(coinbase_height),
        coinbase_value,
        t_addr,
        None,
    );
    let coinbase_tx = coinbase_build_result.transaction();
    // The coinbase transaction has a single transparent output at index 0.
    let coinbase_outpoint = OutPoint::new(coinbase_tx.txid().into(), 0);
    let (h, _) = st.generate_next_block_from_tx(0, coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), coinbase_tx, Some(h)).unwrap();

    // 2. Create a non-coinbase UTXO (60,000 zats)
    // Inserted via put_received_transparent_utxo, which sets tx_index = NULL.
    // NULL tx_index is treated as non-coinbase by the filter.
    let non_coinbase_value = Zatoshis::const_from_u64(60000);
    let non_coinbase_outpoint = OutPoint::fake();
    let utxo = WalletTransparentOutput::from_parts(
        non_coinbase_outpoint.clone(),
        TxOut::new(non_coinbase_value, t_addr.script().into()),
        Some(h),
        Some(account),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();

    // 3. Wait for coinbase maturity (100 confirmations)
    st.add_empty_blocks(100);
    let target_height = TargetHeight::from(h + 101);

    // 4. CoinbaseFilter::All returns both UTXOs
    let all_utxos = st
        .wallet()
        .get_spendable_transparent_outputs(
            &t_addr.into(),
            target_height,
            ConfirmationsPolicy::default(),
            SpendPurpose::Shielding,
            CoinbaseFilter::AllTransparentOutputs,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )
        .unwrap();
    assert_eq!(
        all_utxos.len(),
        2,
        "Expected both coinbase and non-coinbase UTXOs with CoinbaseFilter::AllTransparentOutputs"
    );
    let all_utxos_value = all_utxos
        .iter()
        .map(|utxo| utxo.value().into_u64())
        .sum::<u64>();
    assert_eq!(
        all_utxos_value,
        coinbase_value.into_u64() + non_coinbase_value.into_u64(),
        "Unexpected total UTXO value when querying for all transparent transactions"
    );

    // 5. CoinbaseFilter::CoinbaseOnly returns only the coinbase UTXO
    let coinbase_utxos = st
        .wallet()
        .get_spendable_transparent_outputs(
            &t_addr.into(),
            target_height,
            ConfirmationsPolicy::default(),
            SpendPurpose::Shielding,
            CoinbaseFilter::CoinbaseOnly,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )
        .unwrap();
    assert_eq!(
        coinbase_utxos.len(),
        1,
        "Expected only the coinbase UTXO with CoinbaseFilter::CoinbaseOnly"
    );
    assert_eq!(coinbase_utxos[0].value(), coinbase_value);
    assert_eq!(coinbase_utxos[0].outpoint(), &coinbase_outpoint);

    // 5b. CoinbaseFilter::NonCoinbaseOnly returns only the non-coinbase UTXO.
    // The non-coinbase UTXO was inserted with tx_index = NULL, which the filter treats as
    // non-coinbase, so it must be included here.
    let non_coinbase_utxos = st
        .wallet()
        .get_spendable_transparent_outputs(
            &t_addr.into(),
            target_height,
            ConfirmationsPolicy::default(),
            SpendPurpose::Shielding,
            CoinbaseFilter::NonCoinbaseOnly,
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )
        .unwrap();
    assert_eq!(
        non_coinbase_utxos.len(),
        1,
        "Expected only the non-coinbase UTXO with CoinbaseFilter::NonCoinbaseOnly"
    );
    assert_eq!(non_coinbase_utxos[0].value(), non_coinbase_value);
    assert_eq!(non_coinbase_utxos[0].outpoint(), &non_coinbase_outpoint);

    // 6. propose_shielding with CoinbaseOnly includes only the coinbase input
    let proposal = st
        .propose_shielding(
            &GreedyInputSelector::new(),
            &single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL),
            Zatoshis::from_u64(10000).unwrap(),
            &[TransparentReceiver::from(t_addr)],
            account,
            ConfirmationsPolicy::default(),
            CoinbaseFilter::CoinbaseOnly,
        )
        .unwrap();
    let coinbase_inputs = proposal.steps().first().transparent_inputs();
    assert_eq!(
        coinbase_inputs.len(),
        1,
        "CoinbaseOnly proposal should contain exactly one transparent input"
    );
    assert_eq!(coinbase_inputs[0].value(), coinbase_value);
    assert_eq!(coinbase_inputs[0].outpoint(), &coinbase_outpoint);

    // 6b. propose_shielding with NonCoinbaseOnly includes only the non-coinbase input
    let proposal_non_coinbase = st
        .propose_shielding(
            &GreedyInputSelector::new(),
            &single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL),
            Zatoshis::from_u64(10000).unwrap(),
            &[TransparentReceiver::from(t_addr)],
            account,
            ConfirmationsPolicy::default(),
            CoinbaseFilter::NonCoinbaseOnly,
        )
        .unwrap();
    let non_coinbase_inputs = proposal_non_coinbase.steps().first().transparent_inputs();
    assert_eq!(
        non_coinbase_inputs.len(),
        1,
        "NonCoinbaseOnly proposal should contain exactly one transparent input"
    );
    assert_eq!(non_coinbase_inputs[0].value(), non_coinbase_value);
    assert_eq!(non_coinbase_inputs[0].outpoint(), &non_coinbase_outpoint);

    // 7. propose_shielding with All includes both inputs
    let proposal_all = st
        .propose_shielding(
            &GreedyInputSelector::new(),
            &single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL),
            Zatoshis::from_u64(10000).unwrap(),
            &[TransparentReceiver::from(t_addr)],
            account,
            ConfirmationsPolicy::default(),
            CoinbaseFilter::AllTransparentOutputs,
        )
        .unwrap();
    let all_inputs = proposal_all.steps().first().transparent_inputs();
    assert_eq!(
        all_inputs.len(),
        2,
        "All proposal should contain both transparent inputs"
    );
    // Input ordering is not guaranteed, so compare the set of outpoints.
    let all_outpoints = all_inputs
        .iter()
        .map(|input| input.outpoint().clone())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        all_outpoints,
        BTreeSet::from([coinbase_outpoint, non_coinbase_outpoint]),
        "All proposal should contain both the coinbase and non-coinbase outpoints"
    );
}

/// Verifies that `propose_shielding_coinbase` with a shielded destination produces
/// a proposal containing a single ZIP-321 payment to the supplied address for the
/// full available value (input total minus fee), with no change.
#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
pub fn propose_shielding_coinbase_succeeds<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <<Dsf as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let (t_addr, _) = st.get_account().usk().default_transparent_address();
    let coinbase_value = Zatoshis::const_from_u64(50000);
    let coinbase_build_result = build_transparent_coinbase_tx(
        st.network(),
        TargetHeight::from(st.sapling_activation_height()),
        coinbase_value,
        t_addr,
        None,
    );
    let coinbase_tx = coinbase_build_result.transaction();
    let (h, _) = st.generate_next_block_from_tx(0, coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), coinbase_tx, Some(h)).unwrap();
    // Coinbase outputs require 100 confirmations.
    st.add_empty_blocks(100);

    // The destination is a shielded address controlled by a separate spending key
    // (i.e. potentially in a different wallet).
    let to_extsk = T::sk(&[0xab; 32]);
    let to_address = T::sk_default_address(&to_extsk).to_zcash_address(st.network());

    let proposal = st
        .propose_shielding_coinbase(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[t_addr],
            to_address.clone(),
            None,
            None,
        )
        .expect("propose_shielding_coinbase with a shielded destination should succeed");

    let step = proposal.steps().first();
    assert_eq!(
        step.transparent_inputs().len(),
        1,
        "Expected exactly one coinbase transparent input"
    );
    let payments = step.transaction_request().payments();
    assert_eq!(
        payments.len(),
        1,
        "Expected exactly one payment in proposal"
    );
    let (idx, payment) = payments.iter().next().unwrap();
    assert_eq!(*idx, 0);
    assert_eq!(payment.recipient_address(), &to_address);
    assert_eq!(
        step.balance().proposed_change().len(),
        0,
        "Coinbase shielding must produce no change"
    );

    let fee = step.balance().fee_required();
    let payment_amount = payment.amount().expect("payment must have an amount");
    assert_eq!(
        (payment_amount + fee).unwrap(),
        coinbase_value,
        "payment_amount + fee must equal coinbase input value"
    );
}

/// A newly constructed shielding proposal preserves the checkpoint selected by the wallet, even
/// though it spends no shielded notes. A proposal serialized without the confirmations-policy
/// field (as an older library version would have produced) decodes using the default policy and,
/// because it still carries that real anchor, builds. Separately, a shielding step produces a
/// shielded bundle, so a proposal that encodes such a step with the zero anchor sentinel is
/// rejected at the parse boundary.
#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
pub fn proposal_without_confirmations_policy_builds<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <<Dsf as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let (t_addr, _) = st.get_account().usk().default_transparent_address();
    let coinbase_value = Zatoshis::const_from_u64(50000);
    let coinbase_build_result = build_transparent_coinbase_tx(
        st.network(),
        TargetHeight::from(st.sapling_activation_height()),
        coinbase_value,
        t_addr,
        None,
    );
    let coinbase_tx = coinbase_build_result.transaction();
    let (h, _) = st.generate_next_block_from_tx(0, coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), coinbase_tx, Some(h)).unwrap();
    // Coinbase outputs require 100 confirmations.
    st.add_empty_blocks(100);

    let to_extsk = T::sk(&[0xab; 32]);
    let to_address = T::sk_default_address(&to_extsk).to_zcash_address(st.network());

    let proposal = st
        .propose_shielding_coinbase(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[t_addr],
            to_address,
            None,
            None,
        )
        .expect("coinbase shielding proposal should succeed");

    // The shielding step keeps the checkpoint selected by input selection.
    let selected_anchor = proposal
        .steps()
        .first()
        .anchor_height()
        .expect("a shielding step must preserve its selected checkpoint");

    let proto = crate::proto::proposal::Proposal::from_standard_proposal(&proposal);
    assert_eq!(
        proto.steps[0].anchor_height,
        u32::from(selected_anchor),
        "a shielding step must serialize its selected checkpoint",
    );

    // The zero anchor is the wire sentinel for "no anchor". A shielding step produces a shielded
    // bundle, so decoding must reject a zero anchor at the parse boundary rather than accepting a
    // step whose dummy spends would commit to no real anchor. (Checked before building below, which
    // spends the input the proposal decodes against.)
    let mut zero_anchor = proto.clone();
    zero_anchor.steps[0].anchor_height = 0;
    assert_matches!(
        zero_anchor.try_into_standard_proposal(&params, st.wallet()),
        Err(crate::proto::ProposalDecodingError::MissingShieldedAnchor)
    );

    // A proposal serialized before the confirmations-policy field existed omits it, so decoding
    // must fall back to the default policy. The real anchor is preserved, so the step still builds.
    let mut without_policy = proto;
    without_policy.confirmations_policy = None;
    let decoded = without_policy
        .try_into_standard_proposal(&params, st.wallet())
        .expect("a proposal without a confirmations policy must decode");
    assert_eq!(
        decoded.confirmations_policy(),
        ConfirmationsPolicy::default(),
        "a missing confirmations policy must decode as the default",
    );
    assert_eq!(
        decoded.steps().first().anchor_height(),
        Some(selected_anchor),
        "decoding must preserve the serialized anchor",
    );
    assert_eq!(
        decoded.min_target_height(),
        proposal.min_target_height(),
        "decoding must preserve the target height the proposal's fee was computed at",
    );

    let usk = st.get_account().usk().clone();
    st.create_proposed_transactions::<Infallible, _, Infallible, _>(
        &usk,
        OvkPolicy::Sender,
        &decoded,
    )
    .expect("a proposal that carries its selected anchor must build");
}

/// Verifies that `propose_shielding_coinbase` rejects a transparent destination
/// with [`ProposalError::ShieldingRequiresShieldedRecipient`].
#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
pub fn propose_shielding_coinbase_transparent_recipient_rejected<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <<Dsf as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let (t_addr, _) = st.get_account().usk().default_transparent_address();
    let coinbase_value = Zatoshis::const_from_u64(50000);
    let coinbase_build_result = build_transparent_coinbase_tx(
        st.network(),
        TargetHeight::from(st.sapling_activation_height()),
        coinbase_value,
        t_addr,
        None,
    );
    let coinbase_tx = coinbase_build_result.transaction();
    let (h, _) = st.generate_next_block_from_tx(0, coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), coinbase_tx, Some(h)).unwrap();
    st.add_empty_blocks(100);

    let bad_to_address = Address::Transparent(TransparentAddress::PublicKeyHash([7; 20]))
        .to_zcash_address(st.network());

    let result = st.propose_shielding_coinbase(
        &GreedyInputSelector::new(),
        &StandardFeeRule::Zip317,
        Zatoshis::ZERO,
        &[t_addr],
        bad_to_address,
        None,
        None,
    );

    assert_matches!(
        result,
        Err(Error::Proposal(
            ProposalError::ShieldingRequiresShieldedRecipient
        ))
    );
}

/// Verifies that `propose_shielding_coinbase` propagates the supplied `memo`
/// into the resulting payment's memo field.
#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
pub fn propose_shielding_coinbase_with_memo_succeeds<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <<Dsf as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let (t_addr, _) = st.get_account().usk().default_transparent_address();
    let coinbase_value = Zatoshis::const_from_u64(50000);
    let coinbase_build_result = build_transparent_coinbase_tx(
        st.network(),
        TargetHeight::from(st.sapling_activation_height()),
        coinbase_value,
        t_addr,
        None,
    );
    let coinbase_tx = coinbase_build_result.transaction();
    let (h, _) = st.generate_next_block_from_tx(0, coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), coinbase_tx, Some(h)).unwrap();
    st.add_empty_blocks(100);

    let to_extsk = T::sk(&[0xcd; 32]);
    let to_address = T::sk_default_address(&to_extsk).to_zcash_address(st.network());

    let memo_text = "shielding to external wallet";
    let memo_bytes = MemoBytes::from(memo_text.parse::<Memo>().unwrap());

    let proposal = st
        .propose_shielding_coinbase(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[t_addr],
            to_address,
            Some(memo_bytes.clone()),
            None,
        )
        .expect("propose_shielding_coinbase with memo should succeed");

    let payments = proposal.steps().first().transaction_request().payments();
    let (_, payment) = payments.iter().next().unwrap();
    assert_eq!(payment.memo(), Some(&memo_bytes));
}

/// Verifies that `propose_shielding_coinbase` with `limit = Some(n)` selects at
/// most `n` UTXOs, preferring the highest-value coinbase outputs.
#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
pub fn propose_shielding_coinbase_with_limit_truncates_inputs<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <<Dsf as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let (t_addr, _) = st.get_account().usk().default_transparent_address();

    // Mine three coinbase transactions to the same recipient at successive heights,
    // with distinct values so we can verify the highest-value-first selection.
    let values = [
        Zatoshis::const_from_u64(30000),
        Zatoshis::const_from_u64(70000),
        Zatoshis::const_from_u64(50000),
    ];
    let mut first_h = None;
    for v in values {
        let coinbase_height = if let Some(h) = first_h {
            h + values.len() as u32 // arbitrary; only first_h matters for maturity
        } else {
            st.sapling_activation_height()
        };
        let build = build_transparent_coinbase_tx(
            st.network(),
            TargetHeight::from(coinbase_height),
            v,
            t_addr,
            None,
        );
        let tx = build.transaction();
        let (h, _) = st.generate_next_block_from_tx(0, tx);
        st.scan_cached_blocks(h, 1);
        let params = *st.network();
        decrypt_and_store_transaction(&params, st.wallet_mut(), tx, Some(h)).unwrap();
        if first_h.is_none() {
            first_h = Some(h);
        }
    }
    // Mature all three.
    st.add_empty_blocks(100);

    let to_extsk = T::sk(&[0x55; 32]);
    let to_address = T::sk_default_address(&to_extsk).to_zcash_address(st.network());

    let proposal = st
        .propose_shielding_coinbase(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[t_addr],
            to_address,
            None,
            Some(2),
        )
        .expect("propose_shielding_coinbase with limit=Some(2) should succeed");

    let inputs = proposal.steps().first().transparent_inputs();
    assert_eq!(
        inputs.len(),
        2,
        "limit=Some(2) should select exactly 2 inputs"
    );

    // The two highest-value coinbase UTXOs are 70000 and 50000.
    let mut selected_values: Vec<u64> = inputs.iter().map(|i| i.value().into_u64()).collect();
    selected_values.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(selected_values, vec![70000, 50000]);
}

/// Verifies that `propose_shielding_coinbase` with `limit = Some(0)` selects no
/// inputs, returning [`InputSelectorError::InsufficientFunds`].
///
/// [`InputSelectorError::InsufficientFunds`]: crate::data_api::wallet::input_selection::InputSelectorError::InsufficientFunds
#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
pub fn propose_shielding_coinbase_with_zero_limit_insufficient_funds<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <<Dsf as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let (t_addr, _) = st.get_account().usk().default_transparent_address();
    let coinbase_value = Zatoshis::const_from_u64(50000);
    let coinbase_build_result = build_transparent_coinbase_tx(
        st.network(),
        TargetHeight::from(st.sapling_activation_height()),
        coinbase_value,
        t_addr,
        None,
    );
    let coinbase_tx = coinbase_build_result.transaction();
    let (h, _) = st.generate_next_block_from_tx(0, coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), coinbase_tx, Some(h)).unwrap();
    st.add_empty_blocks(100);

    let to_extsk = T::sk(&[0x66; 32]);
    let to_address = T::sk_default_address(&to_extsk).to_zcash_address(st.network());

    let shielding_threshold = Zatoshis::const_from_u64(10000);
    let result = st.propose_shielding_coinbase(
        &GreedyInputSelector::new(),
        &StandardFeeRule::Zip317,
        shielding_threshold,
        &[t_addr],
        to_address,
        None,
        Some(0),
    );

    // With no inputs selected, `payment_amount = input_total - fee` underflows
    // (input_total = 0, fee > 0), producing `Error::InsufficientFunds` with
    // `available: 0, required: fee`.
    assert_matches!(result, Err(Error::InsufficientFunds { .. }));
}

/// Regression test for the propose-fee/build-fee mismatch fixed in #2376.
///
/// Both `sapling::builder::BundleType::DEFAULT` and
/// `orchard::builder::BundleType::DEFAULT` pad up to a minimum of 2
/// outputs/actions (`MIN_SHIELDED_OUTPUTS` / `MIN_ACTIONS`). Before the fix,
/// `propose_shielding_coinbase` hardcoded `(1, 0)` / `(0, 1)` when asking the
/// fee rule what fee to charge, so the proposal underestimated the fee by
/// exactly one ZIP-317 marginal unit (5000 zat). The proposal succeeded, but
/// `create_proposed_transactions` then failed at build time with
/// `Insufficient funds for transaction construction; need an additional ZatBalance(5000) zatoshis`.
///
/// This test verifies the propose-and-build round trip succeeds for both
/// Sapling and Orchard destinations (parameterized by `T`).
#[cfg(all(feature = "pczt", feature = "transparent-inputs"))]
pub fn propose_and_build_shielding_coinbase_succeeds<T: ShieldedPoolTester, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <<Dsf as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let account = st.get_account();
    let (t_addr, _) = account.usk().default_transparent_address();
    let coinbase_value = Zatoshis::const_from_u64(50000);
    let coinbase_build_result = build_transparent_coinbase_tx(
        st.network(),
        TargetHeight::from(st.sapling_activation_height()),
        coinbase_value,
        t_addr,
        None,
    );
    let coinbase_tx = coinbase_build_result.transaction();
    let (h, _) = st.generate_next_block_from_tx(0, coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), coinbase_tx, Some(h)).unwrap();
    // Coinbase outputs require 100 confirmations.
    st.add_empty_blocks(COINBASE_MATURITY_BLOCKS as usize);

    // The destination is a shielded address controlled by a separate spending key.
    let to_extsk = T::sk(&[0xcd; 32]);
    let to_address = T::sk_default_address(&to_extsk).to_zcash_address(st.network());

    let proposal = st
        .propose_shielding_coinbase(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[t_addr],
            to_address,
            None,
            None,
        )
        .expect("propose_shielding_coinbase should succeed");

    // Prior to #2376 this would fail at build time with `Insufficient funds for transaction
    // construction; need an additional ZatBalance(5000) zatoshis` because the proposal-stage fee
    // was computed assuming N output/action slots but the builder materializes N+1 (after `MIN_*`
    // padding).
    let build_result = st.create_proposed_transactions::<Infallible, _, Infallible, _>(
        account.usk(),
        OvkPolicy::Sender,
        &proposal,
    );
    assert_matches!(
        &build_result,
        Ok(txids) if txids.len() == 1,
        "create_proposed_transactions must succeed for proposal {:?}",
        proposal,
    );
}

/// Verifies that once Ironwood is active, `propose_shielding_coinbase` resolves a destination
/// with an Orchard receiver to the Ironwood pool — the payment is delivered to the Orchard
/// receiver via the Ironwood bundle — and that the proposed transaction builds.
#[cfg(all(feature = "orchard", feature = "pczt", feature = "transparent-inputs"))]
pub fn shielding_coinbase_to_orchard_receiver_delivers_via_ironwood<Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <<Dsf as DataStoreFactory>::DataStore as WalletWrite>::UtxoRef: std::fmt::Debug,
{
    // A network on which Ironwood (NU6.3) is active from the Sapling activation height.
    let ironwood_active_network = {
        let activation = BlockHeight::from_u32(100_000);
        TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_3, activation)
            .expect("the activation heights are in activation order")
    };

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();
    let account = st.get_account();
    let (t_addr, _) = account.usk().default_transparent_address();
    let coinbase_value = Zatoshis::const_from_u64(100000);
    let coinbase_build_result = build_transparent_coinbase_tx(
        st.network(),
        TargetHeight::from(st.sapling_activation_height()),
        coinbase_value,
        t_addr,
        None,
    );
    let coinbase_tx = coinbase_build_result.transaction();
    let (h, _) = st.generate_next_block_from_tx(0, coinbase_tx);
    st.scan_cached_blocks(h, 1);
    let params = *st.network();
    decrypt_and_store_transaction(&params, st.wallet_mut(), coinbase_tx, Some(h)).unwrap();
    // Coinbase outputs require 100 confirmations.
    st.add_empty_blocks(COINBASE_MATURITY_BLOCKS as usize);

    // The destination has an Orchard receiver controlled by a separate spending key.
    let to_extsk = OrchardPoolTester::sk(&[0xcd; 32]);
    let to_address =
        OrchardPoolTester::sk_default_address(&to_extsk).to_zcash_address(st.network());

    let proposal = st
        .propose_shielding_coinbase(
            &GreedyInputSelector::new(),
            &StandardFeeRule::Zip317,
            Zatoshis::ZERO,
            &[t_addr],
            to_address,
            None,
            None,
        )
        .expect("propose_shielding_coinbase to an Orchard receiver should succeed post-NU6.3");

    // The Orchard-receiver payment is represented as an Ironwood-pool output, matching the
    // bundle the builder will deliver it through; an Orchard-pool payment would violate the
    // Orchard turnstile.
    assert_eq!(
        proposal.steps().head.payment_pools().get(&0),
        Some(&PoolType::IRONWOOD),
    );

    let build_result = st.create_proposed_transactions::<Infallible, _, Infallible, _>(
        account.usk(),
        OvkPolicy::Sender,
        &proposal,
    );
    assert_matches!(
        &build_result,
        Ok(txids) if txids.len() == 1,
        "create_proposed_transactions must succeed for proposal {:?}",
        proposal,
    );
    let sent_txid = build_result.unwrap().head;

    // This transaction has a shielded bundle, but it is not observable by this wallet through
    // compact-block scanning: it has only transparent wallet inputs, its shielded output belongs
    // to another wallet, and it has no change. The sender therefore requires a txid-based status
    // request to learn its outcome.
    assert!(
        st.wallet()
            .transaction_data_requests()
            .unwrap()
            .contains(&TransactionDataRequest::GetStatus(sent_txid))
    );

    let (mined_height, _) = st.generate_next_block_including(sent_txid);
    st.scan_cached_blocks(mined_height, 1);
    assert_eq!(
        st.get_tx_from_history(sent_txid)
            .unwrap()
            .expect("sent transaction is in history")
            .mined_height(),
        None,
        "compact scanning cannot detect an external shielding transaction",
    );

    st.wallet_mut()
        .set_transaction_status(sent_txid, TransactionStatus::Mined(mined_height))
        .unwrap();
    assert_eq!(
        st.get_tx_from_history(sent_txid)
            .unwrap()
            .expect("sent transaction is in history")
            .mined_height(),
        Some(mined_height),
    );
    assert!(
        !st.wallet()
            .transaction_data_requests()
            .unwrap()
            .contains(&TransactionDataRequest::GetStatus(sent_txid)),
        "status intent is dormant while the transaction is mined",
    );

    st.truncate_to_height(mined_height - 1);
    assert_eq!(
        st.get_tx_from_history(sent_txid)
            .unwrap()
            .expect("sent transaction is retained across the rewind")
            .mined_height(),
        None,
    );
    assert!(
        st.wallet()
            .transaction_data_requests()
            .unwrap()
            .contains(&TransactionDataRequest::GetStatus(sent_txid)),
        "rewinding the mined block reactivates the durable status intent",
    );
}

/// After NU6.3 activation, a payment to an Orchard receiver must be delivered through the
/// Ironwood pool, which requires a version 6 transaction. Explicitly requesting a version 5
/// transaction — which has no Ironwood bundle — for such a payment must be rejected at proposal
/// time with [`ProposalError::OrchardReceiverRequiresIronwood`], rather than producing a proposal
/// that could only fail later at build time.
#[cfg(feature = "orchard")]
pub fn propose_v5_payment_to_orchard_receiver_is_rejected<Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    // A network on which Ironwood (NU6.3) is active from the Sapling activation height.
    let ironwood_active_network = {
        let activation = BlockHeight::from_u32(100_000);
        TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_3, activation)
            .expect("the activation heights are in activation order")
    };

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    // Fund the wallet with a single spendable Orchard note.
    st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60_000));

    // The destination has an Orchard receiver controlled by a separate spending key.
    let to_extsk = OrchardPoolTester::sk(&[0xf5; 32]);
    let to = OrchardPoolTester::sk_default_address(&to_extsk);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        Zatoshis::const_from_u64(10_000),
    )])
    .unwrap();

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let input_selector = GreedyInputSelector::new();

    let account = st.get_account();
    let network = *st.network();
    let result = propose_transfer::<_, _, _, _, Infallible>(
        st.wallet_mut(),
        &network,
        account.id(),
        &input_selector,
        &change_strategy,
        request,
        ConfirmationsPolicy::MIN,
        &SpendPolicy::default(),
        MaxTransactionSize::default(),
        None,
        Some(TxVersion::V5),
    );

    assert_matches!(
        result,
        Err(Error::Proposal(
            ProposalError::OrchardReceiverRequiresIronwood(TxVersion::V5)
        ))
    );
}

/// PCZT construction supports the version 6 transaction format, including its Ironwood bundle.
/// After NU6.3 a payment to an Orchard receiver is delivered through the Ironwood pool, so
/// `create_pczt_from_proposal` realizes such a proposal as a version 6 PCZT that carries a
/// populated Ironwood bundle.
#[cfg(all(feature = "orchard", feature = "pczt"))]
pub fn create_pczt_supports_ironwood_output<Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: serde::Serialize + serde::de::DeserializeOwned,
{
    // A network on which NU6.3 — the version 6 transaction format — is active from height 100_000.
    let ironwood_active_network = {
        let activation = BlockHeight::from_u32(100_000);
        TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_3, activation)
            .expect("the activation heights are in activation order")
    };

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    // Fund the wallet with a single spendable Orchard note.
    st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60_000));

    // The destination has an Orchard receiver controlled by a separate spending key; post-NU6.3 the
    // payment is routed through the Ironwood pool.
    let to_extsk = OrchardPoolTester::sk(&[0xf5; 32]);
    let to = OrchardPoolTester::sk_default_address(&to_extsk);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        Zatoshis::const_from_u64(10_000),
    )])
    .unwrap();

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let input_selector = GreedyInputSelector::new();

    let account_id = st.get_account().id();
    let proposal = st
        .propose_transfer(
            account_id,
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("proposal construction succeeds; the Orchard-receiver payment routes to Ironwood");

    // The payment routes to the Ironwood pool, so the resulting PCZT must carry an Ironwood bundle.
    assert_eq!(
        proposal.steps().head.payment_pools().get(&0),
        Some(&PoolType::IRONWOOD),
    );

    let pczt = st
        .create_pczt_from_proposal::<Infallible, _, Infallible>(
            account_id,
            OvkPolicy::Sender,
            &proposal,
            None,
        )
        .expect("an Ironwood-routed payment builds as a version 6 PCZT");

    // The PCZT is a version 6 transaction carrying a populated Ironwood bundle.
    assert_eq!(
        *pczt.global().tx_version(),
        zcash_protocol::constants::V6_TX_VERSION,
    );
    assert!(
        !pczt.ironwood().actions().is_empty(),
        "the PCZT carries an Ironwood bundle for the Ironwood-routed payment",
    );

    // The Ironwood output carries the wallet's recipient metadata (the only proprietary field set
    // on Ironwood outputs), confirming the bundle is populated during construction rather than left
    // as an empty shell.
    assert!(
        pczt.ironwood()
            .actions()
            .iter()
            .any(|action| !action.output().proprietary().is_empty()),
        "the Ironwood output carries recipient metadata",
    );

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct SpendState {
        has_fvk: bool,
        has_signature: bool,
        has_alpha: bool,
        has_derivation: bool,
        value: Option<u64>,
    }

    fn spend_states(pczt: pczt::Pczt) -> (Vec<SpendState>, Vec<SpendState>) {
        fn for_bundle(bundle: &orchard::pczt::Bundle) -> Vec<SpendState> {
            bundle
                .actions()
                .iter()
                .map(|action| SpendState {
                    has_fvk: action.spend().fvk().is_some(),
                    has_signature: action.spend().spend_auth_sig().is_some(),
                    has_alpha: action.spend().alpha().is_some(),
                    has_derivation: action.spend().zip32_derivation().is_some(),
                    value: action.spend().value().as_ref().map(|value| value.inner()),
                })
                .collect()
        }

        let mut orchard = vec![];
        let mut ironwood = vec![];
        pczt::roles::verifier::Verifier::new(pczt)
            .expect("valid PCZT")
            .with_orchard::<Infallible, _>(|bundle| {
                orchard = for_bundle(bundle);
                Ok(())
            })
            .unwrap()
            .with_ironwood::<Infallible, _>(|bundle| {
                ironwood = for_bundle(bundle);
                Ok(())
            })
            .unwrap();
        (orchard, ironwood)
    }

    let network = st.network().network_type();
    let original_sighash = Signer::new(pczt.clone(), network)
        .unwrap()
        .shielded_sighash()
        .unwrap();
    let original_spend_states = spend_states(pczt.clone());

    // Every action in both bundles is either already signed (a pre-signed protocol padding
    // dummy, cleared by the IO Finalizer) or carries ZIP 32 derivation metadata so that an
    // external Signer that matches by derivation path can identify and sign it. Real spends
    // and the wallet-controlled zero-value spends the builder pairs with vanilla-pool change
    // outputs (post-NU6.3 cross-address rule) both need the derivation; only the pre-signed
    // dummies are allowed to lack it.
    for state in original_spend_states
        .0
        .iter()
        .chain(original_spend_states.1.iter())
    {
        assert!(
            state.has_signature || state.has_derivation,
            "every action must be either pre-signed or identifiable by an external signer \
             via ZIP 32 derivation: {state:?}",
        );
    }
    // Confirm this scenario actually exercises a wallet-controlled zero-value spend: the
    // vanilla Orchard-pool bundle pairs a zero-value dummy spend (unsigned, carrying `alpha`)
    // with the change output, and it is this spend that regressed by being left unsignable.
    assert!(
        original_spend_states
            .0
            .iter()
            .any(|state| state.value == Some(0) && !state.has_signature),
        "expected at least one unsigned zero-value Orchard spend (the wallet-controlled \
         change-pairing dummy)",
    );

    let original_len = pczt.clone().serialize().unwrap().len();
    let signer_view = redact_pczt_for_signer(&pczt, SignerView::Compact);
    let signer_view_bytes = signer_view.serialize().unwrap();
    assert!(signer_view_bytes.len() < original_len);
    let signer_view = pczt::Pczt::parse(&signer_view_bytes).unwrap();
    assert_eq!(spend_states(signer_view.clone()), original_spend_states);

    // The backend metadata belongs to the authoritative wallet copy, not the
    // external Signer.
    assert!(
        signer_view
            .global()
            .proprietary()
            .get("zcash_client_backend:proposal_info")
            .is_none()
    );
    assert!(
        pczt.global()
            .proprietary()
            .contains_key("zcash_client_backend:proposal_info")
    );

    // V6 signatures do not commit to shielded anchors. Orchard action fields
    // that resolve_fields can restore are omitted from the signer view.
    assert!(signer_view.sapling().anchor().is_none());
    assert!(signer_view.orchard().anchor().is_none());
    assert!(signer_view.ironwood().anchor().is_none());

    let assert_redacted_bundle =
        |original: &pczt::orchard::Bundle, redacted: &pczt::orchard::Bundle| {
            assert_eq!(redacted.actions().len(), original.actions().len());
            let mut memo_plaintexts = 0;
            for (redacted, original) in redacted.actions().iter().zip(original.actions()) {
                assert!(redacted.cv_net().is_none());
                assert!(redacted.output().cmx().is_none());
                assert_eq!(redacted.spend().nullifier(), original.spend().nullifier());
                assert_eq!(redacted.spend().rk(), original.spend().rk());
                assert_eq!(
                    redacted.spend().spend_auth_sig(),
                    original.spend().spend_auth_sig()
                );
                assert_eq!(
                    redacted.output().ephemeral_key(),
                    original.output().ephemeral_key()
                );
                assert_eq!(
                    redacted.output().out_ciphertext(),
                    original.output().out_ciphertext()
                );
                assert_eq!(
                    redacted.output().user_address(),
                    original.output().user_address()
                );
                assert!(
                    redacted
                        .output()
                        .proprietary()
                        .get("zcash_client_backend:output_info")
                        .is_none()
                );
                if matches!(
                    redacted.output().enc_ciphertext(),
                    pczt::orchard::EncCiphertext::MemoPlaintext(_)
                ) {
                    memo_plaintexts += 1;
                }
            }
            memo_plaintexts
        };

    let memo_plaintexts = assert_redacted_bundle(pczt.orchard(), signer_view.orchard())
        + assert_redacted_bundle(pczt.ironwood(), signer_view.ironwood());
    assert!(memo_plaintexts > 0);

    // The full signer view (for receivers that predate the compact view) commits to
    // the same transaction effects and, unlike the compact view, retains v6 anchors.
    let full_view = redact_pczt_for_signer(&pczt, SignerView::Full);
    assert_eq!(
        Signer::new(full_view.clone(), network)
            .unwrap()
            .shielded_sighash()
            .unwrap(),
        original_sighash,
    );
    assert!(full_view.ironwood().actions().iter().all(|action| {
        action.spend().witness().is_none() && action.spend().dummy_sk().is_none()
    }));
    assert_eq!(full_view.ironwood().anchor(), pczt.ironwood().anchor());
    assert!(
        !full_view
            .global()
            .proprietary()
            .contains_key("zcash_client_backend:proposal_info")
    );
    for bundle in [full_view.orchard(), full_view.ironwood()] {
        assert!(bundle.actions().iter().all(|action| {
            !action
                .output()
                .proprietary()
                .contains_key("zcash_client_backend:output_info")
        }));
    }
    assert!(full_view.sapling().outputs().iter().all(|output| {
        !output
            .proprietary()
            .contains_key("zcash_client_backend:output_info")
    }));
    assert!(full_view.transparent().outputs().iter().all(|output| {
        !output
            .proprietary()
            .contains_key("zcash_client_backend:output_info")
    }));

    let batch_view = redact_pczt_for_batch_signer(&pczt);
    let batch_view_bytes = batch_view.serialize().unwrap();
    assert!(batch_view_bytes.len() < signer_view_bytes.len());
    let batch_view = pczt::Pczt::parse(&batch_view_bytes).unwrap();
    let batch_spend_states = spend_states(batch_view.clone());

    let mut preauthorized_actions = 0;
    let mut unsigned_zero_value_actions = 0;
    for (original_bundle, batch_bundle) in [
        (&original_spend_states.0, &batch_spend_states.0),
        (&original_spend_states.1, &batch_spend_states.1),
    ] {
        assert_eq!(batch_bundle.len(), original_bundle.len());
        for (original, batch) in original_bundle.iter().zip(batch_bundle) {
            assert!(!batch.has_fvk);
            assert!(!batch.has_signature);
            assert_eq!(
                batch.has_alpha,
                original.has_alpha && !original.has_signature
            );

            if original.has_signature {
                preauthorized_actions += 1;
            } else if original.value == Some(0) && original.has_alpha {
                unsigned_zero_value_actions += 1;
            }
        }
    }
    assert!(preauthorized_actions > 0);
    assert!(unsigned_zero_value_actions > 0);

    // Resolving either compact representation restores byte-identical effecting
    // fields and therefore the same shielded signature digest.
    for compact_view in [&signer_view, &batch_view] {
        let mut resolved = (*compact_view).clone();
        resolved.resolve_fields().unwrap();
        for (resolved_bundle, original_bundle) in [
            (resolved.orchard(), pczt.orchard()),
            (resolved.ironwood(), pczt.ironwood()),
        ] {
            for (resolved, original) in resolved_bundle
                .actions()
                .iter()
                .zip(original_bundle.actions())
            {
                assert_eq!(resolved.cv_net(), original.cv_net());
                assert_eq!(resolved.output().cmx(), original.output().cmx());
                assert_eq!(
                    resolved.output().enc_ciphertext(),
                    original.output().enc_ciphertext()
                );
            }
        }
        assert_eq!(
            Signer::new((*compact_view).clone(), network)
                .unwrap()
                .shielded_sighash()
                .unwrap(),
            original_sighash,
        );
    }

    let signable_indices = |states: &[SpendState]| {
        states
            .iter()
            .enumerate()
            .filter_map(|(index, state)| (!state.has_signature && state.has_alpha).then_some(index))
            .collect::<Vec<_>>()
    };
    let orchard_signable = signable_indices(&original_spend_states.0);
    let ironwood_signable = signable_indices(&original_spend_states.1);
    assert!(
        orchard_signable
            .iter()
            .any(|&index| original_spend_states.0[index].value == Some(0))
    );

    // The transported request contains no existing signatures. The batch Signer
    // contributes signatures for every unsigned action, including the wallet
    // controlled zero value spend, and returns only those new signatures.
    let request = pczt::roles::signer::batch::BatchSignRequest::new(vec![batch_view]);
    let request =
        pczt::roles::signer::batch::BatchSignRequest::parse(&request.serialize().unwrap()).unwrap();
    assert_eq!(request.pczts().len(), 1);
    let transported_view = request.pczts()[0].clone();
    assert_eq!(spend_states(transported_view.clone()), batch_spend_states);

    let usk = st.get_account().usk().clone();
    let ask = orchard::keys::SpendAuthorizingKey::from(OrchardPoolTester::usk_to_sk(&usk));
    let signed_view = pczt::roles::low_level_signer::Signer::new(transported_view)
        .expect("valid PCZT")
        .sign_orchard_with::<pczt::roles::low_level_signer::OrchardParseError, _>(|_, bundle, _| {
            for &index in &orchard_signable {
                bundle.actions_mut()[index]
                    .sign(original_sighash, &ask, UnwrapErr(SysRng))
                    .unwrap();
            }
            Ok(())
        })
        .unwrap()
        .sign_ironwood_with::<pczt::roles::low_level_signer::OrchardParseError, _>(
            |_, bundle, _| {
                for &index in &ironwood_signable {
                    bundle.actions_mut()[index]
                        .sign(original_sighash, &ask, UnwrapErr(SysRng))
                        .unwrap();
                }
                Ok(())
            },
        )
        .unwrap()
        .finish();

    let signatures = pczt::roles::signer::extract_orchard_spend_auth_signatures(&signed_view);
    let expected_signature_positions = orchard_signable
        .iter()
        .copied()
        .map(|index| (orchard::ValuePool::Orchard, index))
        .chain(
            ironwood_signable
                .iter()
                .copied()
                .map(|index| (orchard::ValuePool::Ironwood, index)),
        )
        .collect::<Vec<_>>();
    let signature_positions = signatures
        .iter()
        .map(|signature| (signature.value_pool(), signature.action_index()))
        .collect::<Vec<_>>();
    assert_eq!(signature_positions, expected_signature_positions);

    let response = pczt::roles::signer::batch::BatchSignResponse::new(vec![signatures]);
    let response =
        pczt::roles::signer::batch::BatchSignResponse::parse(&response.serialize().unwrap())
            .unwrap();
    assert_eq!(response.signatures().len(), 1);

    let mut signer = Signer::new(pczt.clone(), network).unwrap();
    for signature in &response.signatures()[0] {
        signer
            .apply_orchard_spend_auth_signature(signature)
            .unwrap();
    }
    let authorized = signer.finish();
    assert_eq!(
        authorized.global().proprietary(),
        pczt.global().proprietary()
    );

    let authorized_spend_states = spend_states(authorized.clone());
    for (original_bundle, authorized_bundle) in [
        (&original_spend_states.0, &authorized_spend_states.0),
        (&original_spend_states.1, &authorized_spend_states.1),
    ] {
        for (original, authorized) in original_bundle.iter().zip(authorized_bundle) {
            assert_eq!(authorized.has_fvk, original.has_fvk);
            assert_eq!(authorized.has_alpha, original.has_alpha);
            assert!(authorized.has_signature);
        }
    }
    for (authorized, original) in authorized
        .orchard()
        .actions()
        .iter()
        .zip(pczt.orchard().actions())
        .chain(
            authorized
                .ironwood()
                .actions()
                .iter()
                .zip(pczt.ironwood().actions()),
        )
    {
        if original.spend().spend_auth_sig().is_some() {
            assert_eq!(
                authorized.spend().spend_auth_sig(),
                original.spend().spend_auth_sig()
            );
        }
        assert_eq!(
            authorized.output().proprietary(),
            original.output().proprietary()
        );
    }

    // Prove both bundles — a single Orchard proving key governs both pools post-NU6.3, selected
    // by the circuit version the PCZT's consensus branch implies — then extract the final
    // transaction and store it. The stored record must carry the IRONWOOD payment output (the
    // payment itself, which post-NU6.3 travels in the Ironwood bundle) alongside the Orchard
    // change; the Ironwood outputs were previously dropped from the stored `SentTransaction`
    // entirely (issue #2890).
    let pczt_branch_id = consensus::BranchId::try_from(*authorized.global().consensus_branch_id())
        .expect("the PCZT carries a valid consensus branch ID");
    let orchard_pk = zcash_primitives::transaction::builder::cached_orchard_proving_key(
        zcash_primitives::transaction::components::orchard::bundle_version_for_branch(
            pczt_branch_id,
            ::orchard::ValuePool::Orchard,
        )
        .expect("the PCZT's consensus branch supports the Orchard pool")
        .circuit_version(),
    );
    let proven = Prover::new(authorized)
        .expect("valid PCZT")
        .create_orchard_proof(UnwrapErr(SysRng), orchard_pk)
        .unwrap()
        .create_ironwood_proof(UnwrapErr(SysRng), orchard_pk)
        .unwrap()
        .finish();

    let txid = st
        .extract_and_store_transaction_from_pczt(proven)
        .expect("extracts, verifies, and stores the finalized transaction");

    // The Ironwood payment output is recorded among the transaction's sent outputs, carrying the
    // payment value and the external recipient address.
    let sent_outputs = st.wallet().get_sent_outputs(&txid).unwrap();
    assert!(
        sent_outputs.iter().any(|output| {
            output.value() == Zatoshis::const_from_u64(10_000)
                && output.external_recipient().is_some()
        }),
        "the Ironwood payment output is recorded among the sent outputs: {sent_outputs:?}",
    );
    assert!(
        !st.wallet()
            .get_sent_note_ids(&txid, ShieldedPool::Ironwood)
            .unwrap()
            .is_empty(),
        "the payment's sent-note record belongs to the Ironwood pool",
    );
}

/// The transaction history entry for a payment funded from the Orchard pool and delivered
/// through the Ironwood pool reports the amount that left the account (payment plus fee) as
/// its balance delta, not the total value of the notes spent, which would ignore the change
/// returned to the wallet.
#[cfg(feature = "orchard")]
pub fn orchard_to_ironwood_payment_reports_net_value_delta<Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    // A network on which NU6.3, the version 6 transaction format, is active from height 100_000.
    let ironwood_active_network = {
        let activation = BlockHeight::from_u32(100_000);
        TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_3, activation)
            .expect("the activation heights are in activation order")
    };

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    // Fund the wallet with a single spendable Orchard note.
    let note_value = Zatoshis::const_from_u64(60_000);
    st.add_a_single_note_checking_balance(note_value);

    // The destination has an Orchard receiver controlled by a separate spending key; post-NU6.3 the
    // payment is routed through the Ironwood pool.
    let to_extsk = OrchardPoolTester::sk(&[0xf5; 32]);
    let to = OrchardPoolTester::sk_default_address(&to_extsk);
    let transfer_amount = Zatoshis::const_from_u64(10_000);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        transfer_amount,
    )])
    .unwrap();

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let input_selector = GreedyInputSelector::new();

    let account = st.get_account();
    let account_id = account.id();
    let usk = account.usk().clone();
    let proposal = st
        .propose_transfer(
            account_id,
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("proposal construction succeeds; the Orchard-receiver payment routes to Ironwood");

    // The payment crosses from the Orchard pool into the Ironwood pool.
    assert_eq!(
        proposal.steps().head.payment_pools().get(&0),
        Some(&PoolType::IRONWOOD),
    );
    let fee = proposal.steps().head.balance().fee_required();
    let expected_change = (note_value - transfer_amount - fee).unwrap();

    let txids = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            &usk,
            OvkPolicy::Sender,
            &proposal,
        )
        .expect("an Ironwood-routed payment builds successfully");
    let txid = *txids.first();

    // The amount that left the account is the payment plus the fee; the value of the change
    // note returned to the wallet must not be counted as spent.
    let expected_delta = -zcash_protocol::value::ZatBalance::from((transfer_amount + fee).unwrap());
    macro_rules! check_history {
        ($phase:literal) => {{
            let tx_history = st.wallet().get_tx_history().unwrap();
            let tx = tx_history
                .iter()
                .find(|tx| tx.txid() == txid)
                .expect("the created transaction appears in the transaction history");
            assert_eq!(
                tx.account_value_delta(),
                expected_delta,
                "account_value_delta ({}) reflects the payment plus fee",
                $phase,
            );
            assert_eq!(
                tx.total_spent(),
                note_value,
                "total_spent ({}) is the total value of the notes spent",
                $phase,
            );
            assert_eq!(
                tx.total_received(),
                expected_change,
                "total_received ({}) is the change returned to the wallet",
                $phase,
            );
            assert!(tx.has_change(), "the transaction has change ({})", $phase);
            // The payment has an external recipient, so it is not a pool crossing even though
            // its value moves from the Orchard pool into the Ironwood pool.
            assert_eq!(
                tx.pool_crossing_value(),
                None,
                "a payment to an external recipient is not a pool crossing ({})",
                $phase,
            );
        }};
    }

    // The history entry is correct as soon as the transaction is stored...
    check_history!("before mining");

    // ...and remains correct once the transaction is mined and scanned...
    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);
    check_history!("after mining");

    // ...and remains correct after transaction enhancement, in which the wallet retrieves the
    // full transaction and re-stores it via `decrypt_and_store_transaction` (as the mobile
    // SDKs do to recover memos and fee information).
    let tx = st
        .wallet()
        .get_transaction(txid)
        .unwrap()
        .expect("the created transaction can be retrieved");
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, Some(h)).unwrap();
    check_history!("after enhancement");
}

/// A migration of the wallet's own funds from the Orchard pool to the Ironwood pool, namely a
/// payment to the wallet's own external Orchard receiver delivered through the Ironwood pool, leaves
/// the account balance unchanged except for the fee. The payment output returned to the wallet
/// is not recorded at transaction-creation time (it is an address payment, which the wallet
/// expects to detect by scanning), so this exercises detection of the wallet's own Ironwood
/// outputs in the scanning path.
#[cfg(feature = "orchard")]
pub fn orchard_to_ironwood_self_migration_reports_fee_only_delta<Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
{
    // A network on which NU6.3, the version 6 transaction format, is active from height 100_000.
    let ironwood_active_network = {
        let activation = BlockHeight::from_u32(100_000);
        TestBuilder::<(), ()>::DEFAULT_NETWORK
            .activating_through(NetworkUpgrade::Nu6_3, activation)
            .expect("the activation heights are in activation order")
    };

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    // Fund the wallet with a single spendable Orchard note.
    let note_value = Zatoshis::const_from_u64(60_000);
    st.add_a_single_note_checking_balance(note_value);

    // The payment destination is the wallet's own external Orchard receiver; post-NU6.3 the
    // payment is routed through the Ironwood pool.
    let own_fvk = OrchardPoolTester::test_account_fvk(&st);
    let own_address = OrchardPoolTester::fvk_default_address(&own_fvk);
    let transfer_amount = Zatoshis::const_from_u64(40_000);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        own_address.to_zcash_address(st.network()),
        transfer_amount,
    )])
    .unwrap();

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let input_selector = GreedyInputSelector::new();

    let account = st.get_account();
    let account_id = account.id();
    let usk = account.usk().clone();
    let proposal = st
        .propose_transfer(
            account_id,
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("proposal construction succeeds; the Orchard-receiver payment routes to Ironwood");

    // The payment crosses from the Orchard pool into the Ironwood pool.
    assert_eq!(
        proposal.steps().head.payment_pools().get(&0),
        Some(&PoolType::IRONWOOD),
    );
    let fee = proposal.steps().head.balance().fee_required();

    let txids = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            &usk,
            OvkPolicy::Sender,
            &proposal,
        )
        .expect("an Ironwood-routed payment builds successfully");
    let txid = *txids.first();

    // Once the transaction is mined and scanned, every non-fee output has returned to the
    // wallet: the payment output via scanning, and the change output. The account has lost
    // only the fee.
    let (h, _) = st.generate_next_block_including(txid);
    st.scan_cached_blocks(h, 1);

    macro_rules! check_history {
        ($phase:literal) => {{
            let tx_history = st.wallet().get_tx_history().unwrap();
            let tx = tx_history
                .iter()
                .find(|tx| tx.txid() == txid)
                .expect("the created transaction appears in the transaction history");
            assert_eq!(
                tx.total_spent(),
                note_value,
                "total_spent ({}) is the total value of the notes spent",
                $phase,
            );
            assert_eq!(
                tx.total_received(),
                (note_value - fee).unwrap(),
                "total_received ({}) covers both the migrated value and the change",
                $phase,
            );
            assert_eq!(
                tx.account_value_delta(),
                -zcash_protocol::value::ZatBalance::from(fee),
                "the migration ({}) reduces the account balance only by the fee",
                $phase,
            );
            // Once the wallet has observed the payment output returning to its own account
            // (the scanner marks such outputs as change), the transaction presents as a
            // wallet-internal transfer between pools, and is classified as a pool crossing
            // whose crossing value is the migrated payment amount, the quantity a wallet
            // should display for it.
            assert!(
                tx.is_pool_crossing(),
                "a mined payment to the wallet's own address is a pool crossing ({})",
                $phase,
            );
            assert_eq!(
                tx.pool_crossing_value(),
                Some(transfer_amount),
                "pool_crossing_value ({}) is the migrated payment amount",
                $phase,
            );
        }};
    }

    check_history!("after mining");
    assert_eq!(
        st.get_total_balance(account_id),
        (note_value - fee).unwrap(),
        "the account retains all funds except the fee",
    );

    // The history entry remains correct after transaction enhancement, in which the wallet
    // retrieves the full transaction and re-stores it via `decrypt_and_store_transaction`
    // (as the mobile SDKs do to recover memos and fee information).
    let tx = st
        .wallet()
        .get_transaction(txid)
        .unwrap()
        .expect("the created transaction can be retrieved");
    let network = *st.network();
    decrypt_and_store_transaction(&network, st.wallet_mut(), &tx, Some(h)).unwrap();
    check_history!("after enhancement");
}

/// The transaction version requested at proposal time is recorded on the proposal and preserved
/// across serialization, so that transaction building honors it. A proposal serialized without a
/// version request (as older serializers produced) decodes with no requested version and falls
/// back to the target-height version at build time.
#[cfg(feature = "orchard")]
pub fn proposal_records_and_serializes_proposed_version<Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    Dsf: DataStoreFactory,
{
    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    // Fund the wallet with a single spendable Orchard note.
    st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(60_000));

    let to_extsk = OrchardPoolTester::sk(&[0xf5; 32]);
    let to = OrchardPoolTester::sk_default_address(&to_extsk);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        to.to_zcash_address(st.network()),
        Zatoshis::const_from_u64(10_000),
    )])
    .unwrap();

    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let input_selector = GreedyInputSelector::new();

    let account_id = st.get_account().id();
    let network = *st.network();
    // The test network's most recent upgrade is NU5, so version 5 is a valid explicit request.
    let proposal = propose_transfer::<_, _, _, _, Infallible>(
        st.wallet_mut(),
        &network,
        account_id,
        &input_selector,
        &change_strategy,
        request,
        ConfirmationsPolicy::MIN,
        &SpendPolicy::default(),
        MaxTransactionSize::default(),
        None,
        Some(TxVersion::V5),
    )
    .expect("proposal construction succeeds");

    // The requested version is recorded on the proposal.
    assert_eq!(proposal.proposed_version(), Some(TxVersion::V5));

    // ... and is preserved across a round-trip through the proposal's serialized (proto) form.
    let proto = crate::proto::proposal::Proposal::from_standard_proposal(&proposal);
    let decoded = proto
        .try_into_standard_proposal(&network, st.wallet())
        .expect("the serialized proposal decodes");
    assert_eq!(decoded.proposed_version(), Some(TxVersion::V5));

    // A proposal serialized without the field (as an older serializer produced) decodes with no
    // requested version.
    let mut legacy_proto = crate::proto::proposal::Proposal::from_standard_proposal(&proposal);
    legacy_proto.proposed_version = None;
    let decoded_legacy = legacy_proto
        .try_into_standard_proposal(&network, st.wallet())
        .expect("a legacy proposal without a requested version must decode");
    assert_eq!(decoded_legacy.proposed_version(), None);
}

/// A payment whose value is a canonical ZIP 318 denomination, fundable from a single Orchard note,
/// is proposed against a bucketed anchor and built with a single unpadded Ironwood action — the
/// shape of a ZIP 318 migration transfer. Everything else keeps the ordinary anchor and the
/// two-action floor.
#[cfg(feature = "orchard")]
pub fn canonical_crossing_is_bucketed_and_unpadded<Dsf: DataStoreFactory>(
    ds_factory: Dsf,
    cache: impl TestCache,
) {
    // A short grid, so the test need not mine 144 blocks to cross a boundary.
    let interval = AnchorBucketInterval::custom(NonZeroU32::new(12).expect("nonzero"));
    let activation = BlockHeight::from_u32(100_000);
    let ironwood_active_network = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, activation)
        .expect("the activation heights are in activation order");

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_anchor_retention_interval(interval)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    let account = st.test_account().cloned().unwrap();
    let fvk = OrchardPoolTester::test_account_fvk(&st);
    let recipient = OrchardPoolTester::fvk_default_address(&fvk).to_zcash_address(st.network());

    // One Orchard note, comfortably larger than a canonical denomination plus fees.
    let note_value = Zatoshis::const_from_u64(10_000_000);
    let (received_height, _, _) = st.add_a_single_note_checking_balance(note_value);

    // Mine well past the next boundary, so the note is spendable at the bucketed anchor and a
    // usable boundary exists at or below the ordinary anchor. This is a COUNTED loop over a
    // precomputed block count: `generate_next_block` appends to the block cache, whereas
    // `chain_height` reads the wallet and only advances on `scan_cached_blocks`, so looping until
    // the wallet's height reaches a target would never terminate.
    let received = u32::from(received_height);
    let interval_blocks = interval.block_count().get();
    // Deliberately OFF a boundary: the ordinary anchor must not be a grid boundary by accident,
    // or an assertion that a canonical crossing was bucketed would pass trivially.
    let tip = u32::from(anchor_grid(st.network(), interval).boundary_at_or_above(received_height))
        + 3 * interval_blocks
        + 5;
    let filler_count = tip - received;

    // Fillers pay a non-wallet key, so each block adds a commitment (and thus a checkpoint)
    // without changing the wallet's spendable set.
    let not_our_fvk = OrchardPoolTester::sk_to_fvk(&OrchardPoolTester::sk(&[0xf5; 32]));
    for _ in 0..filler_count {
        st.generate_next_block(
            &not_our_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
    }
    st.scan_cached_blocks(received_height + 1, filler_count as usize);

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);

    let propose = |st: &mut TestState<_, _, _>, amount: Zatoshis| {
        let request =
            TransactionRequest::new(vec![Payment::without_memo(recipient.clone(), amount)])
                .unwrap();
        st.propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
    };

    // (1) A canonical denomination: bucketed anchor, one Orchard input, one Ironwood action.
    let canonical = propose(&mut st, MAX_RESIDUAL_VALUE).expect("the wallet can fund this");
    assert_eq!(canonical.steps().len(), 1);
    let canonical_fee = crate::fees::canonical_crossing_fee(
        st.network(),
        BlockHeight::from(canonical.min_target_height()),
    )
    .expect("the canonical shape is a valid input to the ZIP 317 rule");

    let step = canonical.steps().first();
    let anchor = step
        .anchor_height()
        .expect("a shielded step binds an anchor");
    assert!(
        anchor_grid(st.network(), interval).is_boundary(anchor),
        "a canonical crossing must anchor to a grid boundary, got {anchor:?}"
    );
    assert_eq!(step.input_count_in_pool(PoolType::ORCHARD), 1);
    assert_eq!(step.input_count_in_pool(PoolType::IRONWOOD), 0);
    assert!(step.is_canonical_crossing(
        &st.wallet().pool_migration_params(st.network()),
        canonical_fee
    ));
    assert_eq!(
        step.ironwood_action_count(
            step.ironwood_bundle_padding(),
            ::orchard::bundle::BundleVersion::ironwood_v3()
        ),
        Ok(1),
        "the Ironwood bundle must be a single unpadded action"
    );

    // (2) One zatoshi off a canonical denomination: ordinary anchor, padded Ironwood bundle.
    let off_by_one = propose(
        &mut st,
        (MAX_RESIDUAL_VALUE + Zatoshis::const_from_u64(1)).unwrap(),
    )
    .unwrap();
    let step = off_by_one.steps().first();
    assert!(!step.is_canonical_crossing(
        &st.wallet().pool_migration_params(st.network()),
        canonical_fee
    ));
    assert_eq!(
        step.ironwood_action_count(
            step.ironwood_bundle_padding(),
            ::orchard::bundle::BundleVersion::ironwood_v3()
        ),
        Ok(2)
    );
    assert!(
        !anchor_grid(st.network(), interval).is_boundary(step.anchor_height().unwrap()),
        "a non-canonical payment must not pay for a bucketed anchor"
    );

    // Building the canonical proposal is left until last: it spends the wallet's only note, so the
    // comparison above must be proposed while funds remain. The built transaction takes the ZIP 318
    // rolling expiry rather than the builder's per-transaction one — every crossing in the same
    // modulus period shares it, so it identifies nothing.
    // ROUND TRIP. The proposal records the exact dummy outputs costed by the fee model; the
    // builder reads that transaction shape back rather than deciding again.
    assert_eq!(
        canonical
            .steps()
            .first()
            .balance()
            .dummy_outputs()
            .expect("the fee model records dummy outputs")
            .ironwood(),
        0,
        "a canonical crossing has no Ironwood dummy output"
    );
    assert_eq!(
        canonical.steps().first().ironwood_bundle_padding(),
        BundlePadding::UNPADDED,
        "and the step must report the recorded value to the builder"
    );

    // The proposal crosses the FFI boundary before it is built as a PCZT. Preserve all per-pool
    // dummy-output counts through that serialization round-trip.
    let proto = crate::proto::proposal::Proposal::from_standard_proposal(&canonical);
    let serialized_dummy_outputs = proto.steps[0]
        .balance
        .as_ref()
        .expect("a proposal step carries a balance")
        .dummy_outputs
        .as_ref()
        .expect("new proposals serialize their dummy outputs");
    assert_eq!(
        (
            serialized_dummy_outputs.sapling,
            serialized_dummy_outputs.orchard,
            serialized_dummy_outputs.ironwood,
        ),
        (0, 1, 0)
    );
    let canonical = proto
        .try_into_standard_proposal(st.network(), st.wallet())
        .expect("the canonical proposal must deserialize");
    assert_eq!(
        canonical
            .steps()
            .first()
            .balance()
            .dummy_outputs()
            .expect("dummy outputs survive proposal decoding")
            .ironwood(),
        0,
        "the PCZT proposal round-trip must preserve the Ironwood dummy-output count"
    );

    let txids = st.create_proposed_expecting(&canonical, 1);
    let built = st
        .wallet()
        .get_transaction(txids[0])
        .unwrap()
        .expect("the transaction was stored");
    assert_eq!(
        built
            .ironwood_bundle()
            .expect("a crossing carries an Ironwood bundle")
            .actions()
            .len(),
        1,
        "the BUILT Ironwood bundle must have the single action the fee was charged for"
    );

    let tx = st.get_tx_from_history(txids[0]).unwrap().unwrap();
    assert_eq!(
        tx.expiry_height(),
        Some(zcash_protocol::zip318::expiry_height(
            &zcash_protocol::zip318::BlockSpacing::for_network(st.network()),
            BlockHeight::from(canonical.min_target_height())
        )),
        "a canonical crossing must carry the ZIP 318 rolling expiry"
    );
    assert_eq!(
        tx.fee_paid(),
        Some(canonical_fee),
        "and the canonical ZIP 317 fee that shape costs"
    );
}

/// A canonical crossing whose bucketed anchor falls on a block with no shielded outputs must
/// still build. Note eligibility at the bucketed anchor is a height comparison, so the proposal
/// selects and anchors there regardless; unless the boundary checkpoint was ensured at scan time
/// — the boundary block itself contributed no note commitment to create one — building would
/// fail attempting to construct witnesses at a checkpoint that does not exist.
#[cfg(feature = "orchard")]
pub fn canonical_crossing_builds_at_empty_boundary_block<Dsf: DataStoreFactory>(
    ds_factory: Dsf,
    cache: impl TestCache,
) {
    // A short grid, so the test need not mine 144 blocks to cross a boundary.
    let interval = AnchorRetentionInterval::custom(NonZeroU32::new(12).expect("nonzero"));
    let activation = BlockHeight::from_u32(100_000);
    let ironwood_active_network = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, activation)
        .expect("the activation heights are in activation order");

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(ironwood_active_network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_anchor_retention_interval(interval)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    let account = st.test_account().cloned().unwrap();
    let fvk = OrchardPoolTester::test_account_fvk(&st);
    let recipient = OrchardPoolTester::fvk_default_address(&fvk).to_zcash_address(st.network());

    // One Orchard note, comfortably larger than a canonical denomination plus fees.
    let note_value = Zatoshis::const_from_u64(10_000_000);
    let (received_height, _, _) = st.add_a_single_note_checking_balance(note_value);
    let received = u32::from(received_height);
    let interval_blocks = interval.block_count().get();

    // Mine well past the next boundary, deliberately ending OFF a boundary, exactly as in
    // `canonical_crossing_is_bucketed_and_unpadded` — but here every BOUNDARY block is generated
    // empty, while the other fillers pay a non-wallet key. The bucketed anchor the proposal picks
    // is a boundary, and every boundary in the range is an empty block, so the anchor necessarily
    // lands on one.
    let tip = u32::from(anchor_grid(st.network(), interval).boundary_at_or_above(received_height))
        + 3 * interval_blocks
        + 5;
    let not_our_fvk = OrchardPoolTester::sk_to_fvk(&OrchardPoolTester::sk(&[0xf5; 32]));
    let mut empty_heights = Vec::new();
    for height in (received + 1)..=tip {
        if anchor_grid(st.network(), interval).is_boundary(BlockHeight::from_u32(height)) {
            let (h, _) = st.generate_empty_block();
            empty_heights.push(h);
        } else {
            st.generate_next_block(
                &not_our_fvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(10_000),
            );
        }
    }
    // One batch: block-by-block scanning would checkpoint every height via batch frontiers,
    // masking the missing-boundary-checkpoint condition this test exercises.
    st.scan_cached_blocks(received_height + 1, (tip - received) as usize);

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let request = TransactionRequest::new(vec![Payment::without_memo(
        recipient.clone(),
        MAX_RESIDUAL_VALUE,
    )])
    .unwrap();
    let canonical = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("the wallet can fund this");

    let canonical_fee = crate::fees::canonical_crossing_fee(
        st.network(),
        BlockHeight::from(canonical.min_target_height()),
    )
    .expect("the canonical shape is a valid input to the ZIP 317 rule");
    let step = canonical.steps().first();
    let anchor = step
        .anchor_height()
        .expect("a shielded step binds an anchor");
    assert!(
        step.is_canonical_crossing(
            &st.wallet().pool_migration_params(st.network()),
            canonical_fee
        ),
        "the payment must be recognized as a canonical crossing"
    );
    assert!(
        empty_heights.contains(&anchor),
        "the bucketed anchor {anchor:?} must be one of the empty boundary blocks {empty_heights:?}"
    );

    // Building must succeed: the anchor's checkpoint was ensured when the batch was scanned, even
    // though the boundary block itself contributed no commitment.
    let txids = st.create_proposed_expecting(&canonical, 1);
    let built = st
        .wallet()
        .get_transaction(txids[0])
        .unwrap()
        .expect("the transaction was stored");
    assert_eq!(
        built
            .ironwood_bundle()
            .expect("a crossing carries an Ironwood bundle")
            .actions()
            .len(),
        1,
        "the BUILT Ironwood bundle must have the single action of the canonical shape"
    );
}

/// A canonical amount that cannot be funded from a single Orchard note is NOT a canonical
/// crossing, and must not pay for a bucketed anchor it gains nothing from.
///
/// A migration transfer spends exactly one note, so a multi-input transaction resembles none. The
/// decision is therefore made before the proposal is kept: had it been made by falling back only
/// on insufficient funds, this transaction would have funded perfectly well from several notes and
/// been left carrying an anchor up to a full interval older than necessary, for no benefit.
#[cfg(feature = "orchard")]
pub fn multi_note_crossing_is_not_bucketed<Dsf: DataStoreFactory>(
    ds_factory: Dsf,
    cache: impl TestCache,
) {
    let interval = AnchorBucketInterval::custom(NonZeroU32::new(12).expect("nonzero"));
    let activation = BlockHeight::from_u32(100_000);
    let network = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, activation)
        .expect("the activation heights are in activation order");

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_anchor_retention_interval(interval)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    let account = st.test_account().cloned().unwrap();
    let fvk = OrchardPoolTester::test_account_fvk(&st);
    let recipient = OrchardPoolTester::fvk_default_address(&fvk).to_zcash_address(st.network());

    // Three notes, none individually able to cover the payment plus its fee.
    let note_value = Zatoshis::const_from_u64(400_000);
    let (first_height, _, _) = st.add_a_single_note_checking_balance(note_value);
    for _ in 0..2 {
        st.generate_next_block(&fvk, AddressType::DefaultExternal, note_value);
    }
    st.scan_cached_blocks(first_height + 1, 2);

    let interval_blocks = interval.block_count().get();
    let tip = u32::from(anchor_grid(st.network(), interval).boundary_at_or_above(first_height))
        + 3 * interval_blocks
        + 5;
    let not_our_fvk = OrchardPoolTester::sk_to_fvk(&OrchardPoolTester::sk(&[0xf5; 32]));
    let filler_count = tip - u32::from(first_height) - 2;
    for _ in 0..filler_count {
        st.generate_next_block(
            &not_our_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
    }
    st.scan_cached_blocks(first_height + 3, filler_count as usize);

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let request =
        TransactionRequest::new(vec![Payment::without_memo(recipient, MAX_RESIDUAL_VALUE)])
            .unwrap();

    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("three notes together can fund the payment");

    let step = proposal.steps().first();
    let zip318 = st.wallet().pool_migration_params(st.network());
    let canonical_fee = crate::fees::canonical_crossing_fee(
        st.network(),
        BlockHeight::from(proposal.min_target_height()),
    )
    .expect("the canonical shape is a valid input to the ZIP 317 rule");
    assert!(
        step.input_count_in_pool(PoolType::ORCHARD) > 1,
        "this scenario is only meaningful if funding needs several notes"
    );
    assert!(!step.is_canonical_crossing(&zip318, canonical_fee));
    assert!(
        !anchor_grid(st.network(), interval).is_boundary(step.anchor_height().unwrap()),
        "a multi-input transaction must not pay for a bucketed anchor"
    );
    assert_eq!(
        step.ironwood_action_count(
            step.ironwood_bundle_padding(),
            ::orchard::bundle::BundleVersion::ironwood_v3()
        ),
        Ok(2)
    );
}

/// A canonical payment is funded from the single oldest covering note even when accumulation
/// would have reached the target through several smaller notes first.
///
/// Oldest-first accumulation crosses the target through small notes whenever the oldest notes
/// are small, funding the payment while losing the single-input canonical shape. The canonical
/// attempt therefore PREFERS single-note funding ([`NoteSelection::PreferSingle`]): when any
/// single eligible note covers the payment and its fee, that note is chosen and the transaction
/// takes the migration shape. Ordinary (non-canonical) payments keep accumulating.
///
/// [`NoteSelection::PreferSingle`]:
///     crate::data_api::wallet::input_selection::NoteSelection::PreferSingle
#[cfg(feature = "orchard")]
pub fn canonical_crossing_prefers_single_note<Dsf: DataStoreFactory>(
    ds_factory: Dsf,
    cache: impl TestCache,
) {
    let interval = AnchorRetentionInterval::custom(NonZeroU32::new(12).expect("nonzero"));
    let activation = BlockHeight::from_u32(100_000);
    let network = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, activation)
        .expect("the activation heights are in activation order");

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_anchor_retention_interval(interval)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    let account = st.test_account().cloned().unwrap();
    let fvk = OrchardPoolTester::test_account_fvk(&st);
    let recipient = OrchardPoolTester::fvk_default_address(&fvk).to_zcash_address(st.network());

    // Two OLDER notes that together cover the payment, then one LARGER note that covers it
    // alone. Accumulation reaches the target at the second note and never touches the third,
    // so which shape the proposal takes distinguishes the two selection behaviors.
    let small_value = Zatoshis::const_from_u64(600_000);
    let large_value = Zatoshis::const_from_u64(1_200_000);
    let (first_height, _, _) = st.add_a_single_note_checking_balance(small_value);
    st.generate_next_block(&fvk, AddressType::DefaultExternal, small_value);
    st.generate_next_block(&fvk, AddressType::DefaultExternal, large_value);
    st.scan_cached_blocks(first_height + 1, 2);

    let interval_blocks = interval.block_count().get();
    let tip = u32::from(anchor_grid(st.network(), interval).boundary_at_or_above(first_height))
        + 3 * interval_blocks
        + 5;
    let not_our_fvk = OrchardPoolTester::sk_to_fvk(&OrchardPoolTester::sk(&[0xf5; 32]));
    let filler_count = tip - u32::from(first_height) - 2;
    for _ in 0..filler_count {
        st.generate_next_block(
            &not_our_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
    }
    st.scan_cached_blocks(first_height + 3, filler_count as usize);

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let propose = |st: &mut TestState<_, _, _>, amount: Zatoshis| {
        let request =
            TransactionRequest::new(vec![Payment::without_memo(recipient.clone(), amount)])
                .unwrap();
        st.propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
    };

    // The canonical payment takes the single-note shape, spending the LARGE note.
    let canonical = propose(&mut st, MAX_RESIDUAL_VALUE).expect("the wallet can fund this");
    let step = canonical.steps().first();
    let zip318 = st.wallet().pool_migration_params(st.network());
    let canonical_fee = crate::fees::canonical_crossing_fee(
        st.network(),
        BlockHeight::from(canonical.min_target_height()),
    )
    .expect("the canonical shape is a valid input to the ZIP 317 rule");
    assert_eq!(
        step.input_count_in_pool(PoolType::ORCHARD),
        1,
        "the canonical payment must be funded from a single note"
    );
    assert!(step.is_canonical_crossing(&zip318, canonical_fee));
    let spent = step
        .shielded_inputs()
        .expect("a shielded step spends notes")
        .notes()
        .first()
        .note()
        .value();
    assert_eq!(
        spent, large_value,
        "the single covering note funds the payment, not the older small notes"
    );

    // An ordinary payment of a NON-canonical amount still accumulates the oldest notes.
    let ordinary = propose(
        &mut st,
        (MAX_RESIDUAL_VALUE + Zatoshis::const_from_u64(1)).unwrap(),
    )
    .expect("the wallet can fund this too");
    let step = ordinary.steps().first();
    assert!(
        step.input_count_in_pool(PoolType::ORCHARD) > 1,
        "single-note preference must not leak into ordinary selection"
    );
}

/// A canonical payment whose bucketed anchor checkpoint is MISSING from the wallet falls back to
/// an ordinary crossing instead of failing at build time.
///
/// A wallet that scanned past NU6.3 activation before boundary checkpointing was repaired is
/// permanently missing the grid boundaries whose blocks carried no shielded outputs, and the
/// holes cannot be backfilled from local state: the tree prunes node data that no retained
/// checkpoint references, so reconstruction would require refetching subtree data from a light
/// wallet server. Note eligibility at the bucketed anchor is a height comparison, so without a
/// checkpoint-existence gate the canonical proposal is kept and the BUILD fails with
/// `ProposalError::AnchorNotFound` — a hard send failure where every other miss in the canonical
/// path degrades gracefully.
///
/// `remove_checkpoint` deletes the wallet's checkpoint records at the given height, simulating
/// the legacy wallet state; it is supplied by the backend-specific caller because corrupting
/// stored state is necessarily a backend-level operation.
#[cfg(feature = "orchard")]
pub fn canonical_crossing_abandoned_without_anchor_checkpoint<Dsf, TC>(
    ds_factory: Dsf,
    cache: TC,
    remove_checkpoint: impl FnOnce(&mut TestState<TC, Dsf::DataStore, LocalNetwork>, BlockHeight),
) where
    Dsf: DataStoreFactory,
    TC: TestCache,
{
    let interval = AnchorRetentionInterval::custom(NonZeroU32::new(12).expect("nonzero"));
    let activation = BlockHeight::from_u32(100_000);
    let network = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, activation)
        .expect("the activation heights are in activation order");

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_anchor_retention_interval(interval)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    let account = st.test_account().cloned().unwrap();
    let fvk = OrchardPoolTester::test_account_fvk(&st);
    let recipient = OrchardPoolTester::fvk_default_address(&fvk).to_zcash_address(st.network());

    // One Orchard note, comfortably larger than a canonical denomination plus fees, mined well
    // before the bucketed anchor.
    let (received_height, _, _) =
        st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(10_000_000));
    let received = u32::from(received_height);
    let interval_blocks = interval.block_count().get();
    let tip = u32::from(anchor_grid(st.network(), interval).boundary_at_or_above(received_height))
        + 3 * interval_blocks
        + 5;
    let not_our_fvk = OrchardPoolTester::sk_to_fvk(&OrchardPoolTester::sk(&[0xf5; 32]));
    let filler_count = tip - received;
    for _ in 0..filler_count {
        st.generate_next_block(
            &not_our_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
    }
    st.scan_cached_blocks(received_height + 1, filler_count as usize);

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let propose = |st: &mut TestState<_, _, _>| {
        let request = TransactionRequest::new(vec![Payment::without_memo(
            recipient.clone(),
            MAX_RESIDUAL_VALUE,
        )])
        .unwrap();
        st.propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("the wallet can fund this")
    };

    // With the checkpoint intact the payment is canonical; the anchor it binds is the boundary
    // whose checkpoint the second half of the test removes. Reading it off the proposal keeps
    // the test's idea of "the bucketed anchor" identical to production's, rather than
    // reimplementing the arithmetic.
    let canonical = propose(&mut st);
    let step = canonical.steps().first();
    let zip318 = st.wallet().pool_migration_params(st.network());
    let canonical_fee = crate::fees::canonical_crossing_fee(
        st.network(),
        BlockHeight::from(canonical.min_target_height()),
    )
    .expect("the canonical shape is a valid input to the ZIP 317 rule");
    assert!(step.is_canonical_crossing(&zip318, canonical_fee));
    let boundary = step
        .anchor_height()
        .expect("a shielded step binds an anchor");
    assert!(
        st.wallet()
            .anchor_computable(ShieldedPool::Orchard, boundary)
            .unwrap(),
        "an anchor is computable at the boundary before removal"
    );

    // Simulate the legacy wallet: the boundary's checkpoint records are gone.
    remove_checkpoint(&mut st, boundary);
    assert!(
        !st.wallet()
            .anchor_computable(ShieldedPool::Orchard, boundary)
            .unwrap(),
        "no anchor is computable at the boundary after removal"
    );

    // The payment now falls back to an ordinary crossing: proposed against the ordinary anchor,
    // padded, and — decisively — BUILDABLE. Without the gate the canonical proposal would be
    // kept and building would fail with `AnchorNotFound`.
    let fallback = propose(&mut st);
    let step = fallback.steps().first();
    assert!(
        !step.is_canonical_crossing(&zip318, canonical_fee),
        "the attempt must be abandoned when its anchor cannot be proved"
    );
    assert_ne!(
        step.anchor_height()
            .expect("a shielded step binds an anchor"),
        boundary,
        "the fallback anchors at the ordinary height, not the unprovable boundary"
    );
    st.create_proposed_expecting(&fallback, 1);
}

/// Self-migration does not stall once the wallet holds Ironwood notes.
///
/// A user moving their own funds across the turnstile sends themselves canonical amounts
/// repeatedly. After the first crossing the wallet holds an Ironwood note, and the ordinary
/// selector — which prefers to avoid crossing pools — would fund the next Ironwood-destined
/// payment from Ironwood, crossing nothing and capping the total that can ever be migrated. The
/// canonical path selects from Orchard only, so each transfer keeps moving value across.
#[cfg(feature = "orchard")]
pub fn self_migration_keeps_spending_orchard<Dsf: DataStoreFactory>(
    ds_factory: Dsf,
    cache: impl TestCache,
) {
    let interval = AnchorBucketInterval::custom(NonZeroU32::new(12).expect("nonzero"));
    let activation = BlockHeight::from_u32(100_000);
    let network = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, activation)
        .expect("the activation heights are in activation order");

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_anchor_retention_interval(interval)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    let account = st.test_account().cloned().unwrap();
    let fvk = OrchardPoolTester::test_account_fvk(&st);
    let recipient = OrchardPoolTester::fvk_default_address(&fvk).to_zcash_address(st.network());

    let (received_height, _, _) =
        st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(10_000_000));

    let interval_blocks = interval.block_count().get();
    let not_our_fvk = OrchardPoolTester::sk_to_fvk(&OrchardPoolTester::sk(&[0xf5; 32]));
    let advance = |st: &mut TestState<_, _, _>, from: BlockHeight, count: u32| {
        for _ in 0..count {
            st.generate_next_block(
                &not_our_fvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(10_000),
            );
        }
        st.scan_cached_blocks(from, count as usize);
    };

    let tip = u32::from(anchor_grid(st.network(), interval).boundary_at_or_above(received_height))
        + 3 * interval_blocks
        + 5;
    advance(
        &mut st,
        received_height + 1,
        tip - u32::from(received_height),
    );

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let zip318 = st.wallet().pool_migration_params(st.network());

    // First crossing: funded from the original Orchard note.
    let request = TransactionRequest::new(vec![Payment::without_memo(
        recipient.clone(),
        MAX_RESIDUAL_VALUE,
    )])
    .unwrap();
    let first = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("the wallet can fund the first crossing");
    let canonical_fee = crate::fees::canonical_crossing_fee(
        st.network(),
        BlockHeight::from(first.min_target_height()),
    )
    .expect("the canonical shape is a valid input to the ZIP 317 rule");
    assert!(
        first
            .steps()
            .first()
            .is_canonical_crossing(&zip318, canonical_fee)
    );

    // Mine it, so the wallet now holds an Ironwood note alongside its Orchard change.
    let txids = st.create_proposed_expecting(&first, 1);
    let (mined_height, _) = st.generate_next_block_including(txids[0]);
    st.scan_cached_blocks(mined_height, 1);

    // Advance past another boundary so a bucketed anchor is available for the second crossing.
    advance(&mut st, mined_height + 1, 2 * interval_blocks + 1);

    // The precondition this test exists to exercise: the wallet really does hold an Ironwood note
    // now, so the assertion below that none is spent is not vacuously true.
    let summary = st
        .get_wallet_summary(ConfirmationsPolicy::MIN)
        .expect("the wallet is synced");
    let balances = summary
        .account_balances()
        .get(&account.id())
        .expect("the account is known");
    assert!(
        balances.ironwood_balance().total().is_positive(),
        "the first crossing must have left an Ironwood note for the selector to prefer"
    );
    assert!(
        balances.orchard_balance().total().is_positive(),
        "and Orchard change to fund the second crossing from"
    );

    // Second crossing: the wallet now holds Ironwood, which the ordinary selector would prefer.
    let request =
        TransactionRequest::new(vec![Payment::without_memo(recipient, MAX_RESIDUAL_VALUE)])
            .unwrap();
    let second = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("the wallet can fund the second crossing");

    let step = second.steps().first();
    assert_eq!(
        step.input_count_in_pool(PoolType::IRONWOOD),
        0,
        "the Ironwood note must be left alone, or self-migration stalls here"
    );
    assert_eq!(step.input_count_in_pool(PoolType::ORCHARD), 1);
    assert!(
        step.is_canonical_crossing(&zip318, canonical_fee),
        "the second crossing must still be canonical"
    );
}

/// Tests that payment construction enforces the ZIP 316 Revision 2 address expiration
/// rules: a payment to an address whose expiry height conflicts with the transaction's
/// expiry height is refused, a payment to an address whose expiry time has passed is
/// refused (for any recipient of a multi-recipient transaction), and a payment to an
/// address with unexpired metadata succeeds.
pub fn create_to_address_respects_recipient_expiry<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let mut st = TestDsl::with_sapling_birthday_account(dsf, cache).build::<T>();

    // Add funds to the wallet: one note for each payment expected to succeed. The
    // payments expected to be refused are checked first, while every note is unspent.
    st.add_notes_checking_balance([
        [Zatoshis::const_from_u64(100_000)],
        [Zatoshis::const_from_u64(100_000)],
        [Zatoshis::const_from_u64(100_000)],
    ]);

    let account = st.test_account().cloned().unwrap();
    let birthday = account.birthday().height();
    let chain_tip = st.wallet().chain_height().unwrap().unwrap();

    // Construct recipient addresses carrying expiry metadata from the account's own
    // default address, so that every receiver is valid for the active pool set.
    let (default_addr, _) = account
        .usk()
        .to_unified_full_viewing_key()
        .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
        .unwrap();
    let with_expiry = |expiry_height: Option<BlockHeight>, expiry_time: Option<u64>| {
        UnifiedAddress::from_receivers(
            #[cfg(feature = "orchard")]
            default_addr.orchard().copied(),
            default_addr.sapling().copied(),
            default_addr
                .transparent()
                .and_then(TransparentReceiver::legacy)
                .copied(),
            expiry_height,
            expiry_time,
        )
        .expect("the default address has at least one receiver")
    };

    let payment_value = Zatoshis::const_from_u64(20_000);
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, T::SHIELDED_PROTOCOL);
    let input_selector = GreedyInputSelector::new();

    // An address is expired only once the chain has advanced *past* its expiry height,
    // so one expiring at exactly the chain tip is not yet expired. It is refused because
    // the transaction's default expiry height lies beyond it.
    let expired_by_height = with_expiry(Some(chain_tip), None);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        Address::from(expired_by_height.clone()).to_zcash_address(st.network()),
        payment_value,
    )])
    .unwrap();
    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    assert_matches!(
        st.create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal
        ),
        Err(Error::RecipientAddressExpiry {
            payment_index: 0,
            error: AddressExpiryError::ExpiryHeightConflict { .. },
        })
    );

    // An expiry time before the current time makes the address expired; the constraint
    // applies to every recipient of a multi-recipient transaction.
    /// One second past the Unix epoch, long before the test clock's current time.
    const EXPIRY_TIME_IN_PAST: u64 = 1;
    let valid_far_future = with_expiry(
        Some(birthday + 10_000),
        Some(super::TEST_CLOCK_EPOCH_OFFSET.as_secs() + 10_000),
    );
    let expired_by_time = with_expiry(None, Some(EXPIRY_TIME_IN_PAST));
    let request = zip321::TransactionRequest::new(vec![
        Payment::without_memo(
            Address::from(valid_far_future.clone()).to_zcash_address(st.network()),
            payment_value,
        ),
        Payment::without_memo(
            Address::from(expired_by_time.clone()).to_zcash_address(st.network()),
            payment_value,
        ),
    ])
    .unwrap();
    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    assert_matches!(
        st.create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal
        ),
        Err(Error::RecipientAddressExpiry {
            payment_index: 1,
            error: AddressExpiryError::TimeExpired { .. },
        })
    );

    // A payment to an address with unexpired metadata succeeds.
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        Address::from(valid_far_future.clone()).to_zcash_address(st.network()),
        payment_value,
    )])
    .unwrap();
    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    assert_matches!(
        st.create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal
        ),
        Ok(_)
    );

    // One block below the tip, the chain has advanced past the address's expiry height, so
    // the address is expired and the payment is refused on that ground rather than for a
    // transaction-expiry conflict.
    let recipient = with_expiry(Some(chain_tip - 1), None);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        Address::from(recipient).to_zcash_address(st.network()),
        payment_value,
    )])
    .unwrap();
    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    assert_matches!(
        st.create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal
        ),
        Err(Error::RecipientAddressExpiry {
            payment_index: 0,
            error: AddressExpiryError::HeightExpired { .. },
        })
    );

    // The transaction's expiry height may equal the address's expiry height; only a
    // transaction expiry strictly greater than the address's is forbidden. The default
    // transaction expiry is the target height plus the default expiry delta for the
    // consensus branch in effect there, and the target height is the block after the chain tip.
    let target_height = chain_tip + 1;
    let default_expiry_height =
        target_height + default_tx_expiry_delta(BranchId::for_height(st.network(), target_height));
    let recipient = with_expiry(Some(default_expiry_height), None);
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        Address::from(recipient).to_zcash_address(st.network()),
        payment_value,
    )])
    .unwrap();
    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    assert_matches!(
        st.create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal
        ),
        Ok(_)
    );

    // An address carrying only an expiry time is expired only once the current time is
    // *after* it, so one expiring at exactly the current time is still valid.
    let recipient = with_expiry(None, Some(super::TEST_CLOCK_EPOCH_OFFSET.as_secs()));
    let request = zip321::TransactionRequest::new(vec![Payment::without_memo(
        Address::from(recipient).to_zcash_address(st.network()),
        payment_value,
    )])
    .unwrap();
    let proposal = st
        .propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .unwrap();
    assert_matches!(
        st.create_proposed_transactions::<Infallible, _, Infallible, _>(
            account.usk(),
            OvkPolicy::Sender,
            &proposal
        ),
        Ok(_)
    );
}

/// The number of blocks between Sapling activation and NU7 activation on the network used by the
/// NU7 default-expiry tests. It leaves room for the funding blocks below NU7 activation.
const NU7_ACTIVATION_OFFSET: u32 = 10;

/// Returns a test network on which every upgrade through NU6.3 activates at Sapling activation,
/// and NU7 activates [`NU7_ACTIVATION_OFFSET`] blocks later. On a regtest network the fee
/// reduction of [ZIP 2009] takes effect at the NU7 activation height.
///
/// [ZIP 2009]: https://zips.z.cash/zip-2009
pub(crate) fn nu7_activating_network() -> LocalNetwork {
    let activation = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activation_height(NetworkUpgrade::Sapling)
        .expect("the default test network activates Sapling");
    TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_3, activation)
        .and_then(|network| {
            network.activating_through(NetworkUpgrade::Nu7, activation + NU7_ACTIVATION_OFFSET)
        })
        .expect("the activation heights are in activation order")
}

/// Builds a wallet on [`nu7_activating_network`] that holds two spendable notes, with its chain
/// tip two blocks below NU7 activation. The next transaction then targets the block before
/// activation.
fn nu7_default_expiry_scenario<T: ShieldedPoolTester, Cache: TestCache, Dsf: DataStoreFactory>(
    dsf: Dsf,
    cache: Cache,
) -> (TestDsl<TestScenario<T, Cache, Dsf>>, BlockHeight) {
    let network = nu7_activating_network();
    let nu7_activation = network
        .activation_height(NetworkUpgrade::Nu7)
        .expect("the test network activates NU7");
    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(dsf)
            .with_block_cache(cache)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<T>();

    st.add_notes_checking_balance([
        [Zatoshis::const_from_u64(100_000)],
        [Zatoshis::const_from_u64(100_000)],
    ]);
    let tip = st.wallet().chain_height().unwrap().unwrap();
    let blocks_to_add = u32::from(nu7_activation) - 2 - u32::from(tip);
    st.add_empty_blocks(usize::try_from(blocks_to_add).expect("block count fits in a usize"));
    (st, nu7_activation)
}

/// Tests that a transaction that the wallet creates with no explicit expiry height expires after
/// the default expiry delta for its target height: 40 blocks before NU7 activation, and 120 blocks
/// from NU7 activation onward.
pub fn create_proposed_transactions_uses_nu7_default_expiry<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let (mut st, nu7_activation) = nu7_default_expiry_scenario::<T, _, _>(dsf, cache);
    let recipient = T::fvk_default_address(&T::sk_to_fvk(&T::sk(&[0xf5; 32])));
    let payment_value = Zatoshis::const_from_u64(20_000);

    for (expected_target_height, expected_delta) in [
        (nu7_activation - 1, BLOSSOM_DEFAULT_TX_EXPIRY_DELTA),
        (nu7_activation, NU7_DEFAULT_TX_EXPIRY_DELTA),
    ] {
        let proposal = st.propose_transfer_to(&recipient, payment_value);
        let target_height = BlockHeight::from(proposal.min_target_height());
        assert_eq!(target_height, expected_target_height);

        let txids = st.create_proposed_expecting(&proposal, 1);
        let tx = st
            .wallet()
            .get_transaction(txids[0])
            .unwrap()
            .expect("the created transaction is stored");
        assert_eq!(
            tx.expiry_height(),
            target_height + expected_delta,
            "default expiry height for target height {target_height}",
        );

        st.add_empty_blocks(1);
    }
}

/// Tests that a PCZT that the wallet creates with no explicit expiry height expires after the
/// default expiry delta for its target height: 40 blocks before NU7 activation, and 120 blocks
/// from NU7 activation onward.
///
/// The test network's heights lie in the ZIP 212 grace period, in which the wallet cannot create a
/// PCZT with Sapling outputs. `T` must therefore not be the Sapling pool.
#[cfg(feature = "pczt")]
pub fn create_pczt_uses_nu7_default_expiry<T: ShieldedPoolTester, Dsf>(
    dsf: Dsf,
    cache: impl TestCache,
) where
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: serde::Serialize + serde::de::DeserializeOwned,
{
    let (mut st, nu7_activation) = nu7_default_expiry_scenario::<T, _, _>(dsf, cache);
    let account_id = st.get_account().id();
    let recipient = T::fvk_default_address(&T::sk_to_fvk(&T::sk(&[0xf5; 32])));
    let payment_value = Zatoshis::const_from_u64(20_000);

    for (expected_target_height, expected_delta) in [
        (nu7_activation - 1, BLOSSOM_DEFAULT_TX_EXPIRY_DELTA),
        (nu7_activation, NU7_DEFAULT_TX_EXPIRY_DELTA),
    ] {
        let proposal = st.propose_transfer_to(&recipient, payment_value);
        let target_height = BlockHeight::from(proposal.min_target_height());
        assert_eq!(target_height, expected_target_height);

        let pczt = st
            .create_pczt_from_proposal::<Infallible, _, Infallible>(
                account_id,
                OvkPolicy::Sender,
                &proposal,
                None,
            )
            .unwrap();
        assert_eq!(
            *pczt.global().expiry_height(),
            u32::from(target_height + expected_delta),
            "default expiry height for target height {target_height}",
        );

        st.add_empty_blocks(1);
    }
}

/// A proposal's fee is the ZIP 317 fee in effect at its target height, and the transaction built
/// from it pays that fee even when the chain crosses the fee reduction height of [ZIP 2009]
/// between proposal and build; a proposal made from that height onward pays the reduced fee.
///
/// [ZIP 2009]: https://zips.z.cash/zip-2009
pub fn proposal_fee_is_fixed_at_its_target_height_across_fee_reduction<T: ShieldedPoolTester>(
    dsf: impl DataStoreFactory,
    cache: impl TestCache,
) {
    let (mut st, nu7_activation) = nu7_default_expiry_scenario::<T, _, _>(dsf, cache);
    // On a regtest network the fee reduction takes effect at NU7 activation.
    let reduction_height = nu7_activation;
    let recipient = T::fvk_default_address(&T::sk_to_fvk(&T::sk(&[0xf5; 32])));
    let payment_value = Zatoshis::const_from_u64(20_000);

    // Proposed with the block before the reduction as its target: a whole number of the marginal
    // fees in effect there. The number of logical actions charged depends on the pool's bundle
    // shape, so it is read from this proposal; the proposal made after the reduction below has
    // the same shape (one input, the payment and change).
    let proposal = st.propose_transfer_to(&recipient, payment_value);
    let target_height = BlockHeight::from(proposal.min_target_height());
    assert_eq!(target_height, reduction_height - 1);
    let pre_reduction_fee = proposal.steps().first().balance().fee_required();
    let logical_actions =
        u64::from(pre_reduction_fee) / u64::from(marginal_fee(st.network(), target_height));
    assert_eq!(
        (marginal_fee(st.network(), target_height) * logical_actions).unwrap(),
        pre_reduction_fee
    );

    // The chain crosses the reduction height before the proposal is built. The built transaction
    // pays the fee the proposal was priced at, not the fee in effect at the new tip.
    let tip = st.add_empty_blocks(2);
    assert!(tip >= reduction_height);
    let txids = st.create_proposed_expecting(&proposal, 1);
    let tx = st
        .get_tx_from_history(txids[0])
        .unwrap()
        .expect("the built transaction is in the history");
    assert_eq!(tx.fee_paid(), Some(pre_reduction_fee));

    // A proposal of the same shape made from the reduction height onward charges the same
    // logical actions at the reduced marginal fee.
    let proposal = st.propose_transfer_to(&recipient, payment_value);
    let target_height = BlockHeight::from(proposal.min_target_height());
    assert!(target_height >= reduction_height);
    let reduced_fee = proposal.steps().first().balance().fee_required();
    assert_eq!(
        reduced_fee,
        (marginal_fee(st.network(), target_height) * logical_actions).unwrap()
    );
    assert!(reduced_fee < pre_reduction_fee);
}

/// The wallet classifies a note as uneconomic by the ZIP 317 marginal fee in effect at the target
/// height: a note worth the marginal fee before the fee reduction height of [ZIP 2009] is reported
/// as uneconomic and left out of selection and proposals while the target height is below that
/// height, and is spendable and selected from it.
///
/// [ZIP 2009]: https://zips.z.cash/zip-2009
pub fn dust_threshold_follows_marginal_fee_at_target_height<T, Dsf>(dsf: Dsf, cache: impl TestCache)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
{
    let network = nu7_activating_network();
    // On a regtest network the fee reduction takes effect at NU7 activation.
    let reduction_height = network
        .activation_height(NetworkUpgrade::Nu7)
        .expect("the test network activates NU7");
    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(dsf)
            .with_block_cache(cache)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<T>();
    let account_id = st.get_account().id();
    let recipient = T::fvk_default_address(&T::sk_to_fvk(&T::sk(&[0xf5; 32])));
    let policy = ConfirmationsPolicy::MIN;

    // A note worth one coin, then a note worth exactly the marginal fee before the reduction: at
    // the threshold there, and above the reduced one. It is received second, so that accumulation
    // draws on the large note first and reaches it only when the large note does not suffice.
    let large_value = Zatoshis::const_from_u64(COIN);
    let small_value = marginal_fee(st.network(), reduction_height - 1);
    assert!(small_value > marginal_fee(st.network(), reduction_height));
    st.add_notes_checking_balance([[large_value], [small_value]]);

    // The summary buckets and both selection paths (every spendable note, and accumulation
    // towards a value) at the target height of a transaction built at the current tip.
    macro_rules! assert_classified {
        ($uneconomic:expr, $spendable:expr) => {{
            let tip = st
                .wallet()
                .chain_height()
                .unwrap()
                .expect("the chain tip is known");
            let target_height = TargetHeight::from(tip + 1);
            let balance = st
                .get_account_balance(policy)
                .expect("the wallet has scanned blocks");
            assert_eq!(balance.uneconomic_value(), $uneconomic);
            assert_eq!(balance.spendable_value(), $spendable);
            for target_value in [
                TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
                TargetValue::AtLeast(Zatoshis::const_from_u64(MAX_MONEY)),
            ] {
                let selected = T::select_spendable_notes(
                    &st,
                    account_id,
                    target_value,
                    target_height,
                    policy,
                    &[],
                )
                .unwrap()
                .iter()
                .map(|note| T::note_value(note.note()))
                .try_fold(Zatoshis::ZERO, |sum, value| sum + value)
                .expect("the selected value is in range");
                assert_eq!(
                    selected, $spendable,
                    "{target_value:?} at {target_height:?}"
                );
            }
        }};
    }

    // Advance the tip to two blocks below the reduction, so that the next transaction targets the
    // block before it.
    let tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("the chain tip is known");
    let blocks_to_add = u32::from(reduction_height) - 2 - u32::from(tip);
    let tip =
        st.add_empty_blocks(usize::try_from(blocks_to_add).expect("block count fits in a usize"));
    assert_eq!(tip, reduction_height - 2);

    // Below the reduction, the small note is uneconomic: a payment of the large note's whole
    // value, whose fee only the small note could cover, cannot be funded.
    assert_classified!(small_value, large_value);
    assert_matches!(
        st.propose_standard_transfer::<Infallible>(
            account_id,
            StandardFeeRule::Zip317,
            policy,
            &recipient,
            large_value,
            None,
            None,
            T::SHIELDED_PROTOCOL,
        ),
        Err(Error::InsufficientFunds { available, .. }) if available == large_value
    );

    // From the reduction height, the small note is spendable, and that payment spends both notes.
    st.add_empty_blocks(1);
    assert_classified!(Zatoshis::ZERO, (large_value + small_value).unwrap());
    let proposal = st.propose_transfer_to(&recipient, large_value);
    assert_eq!(
        BlockHeight::from(proposal.min_target_height()),
        reduction_height
    );
    let mut input_values = proposal
        .steps()
        .first()
        .shielded_inputs()
        .expect("the payment is funded from shielded notes")
        .notes()
        .iter()
        .map(|note| note.note().value())
        .collect::<Vec<_>>();
    input_values.sort();
    assert_eq!(input_values, vec![small_value, large_value]);
}

/// A canonical ZIP 318 crossing pays the canonical fee in effect at its target height
/// ([`fees::canonical_crossing_fee`]): the fee before the fee reduction height of [ZIP 2009]
/// when it targets the block before it, even if built after the chain has crossed it, and the
/// reduced fee from it.
///
/// [ZIP 2009]: https://zips.z.cash/zip-2009
#[cfg(feature = "orchard")]
pub fn canonical_crossing_fee_follows_marginal_fee_at_target_height<Dsf: DataStoreFactory>(
    ds_factory: Dsf,
    cache: impl TestCache,
) {
    // A short grid, so the test need not mine 144 blocks to cross a boundary.
    let interval = AnchorBucketInterval::custom(NonZeroU32::new(12).expect("nonzero"));
    /// One block per Orchard funding note.
    const FUNDING_BLOCKS: u32 = 2;
    let nu5_activation = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activation_height(NetworkUpgrade::Nu5)
        .expect("the default test network activates NU5");
    let ironwood_activation = nu5_activation + FUNDING_BLOCKS;
    let ironwood_active_network = TestBuilder::<(), ()>::DEFAULT_NETWORK
        .activating_through(NetworkUpgrade::Nu6_2, nu5_activation)
        .and_then(|network| network.activating_through(NetworkUpgrade::Nu6_3, ironwood_activation))
        .expect("the activation heights are in activation order");

    // The Orchard funding notes are received from NU5 activation until NU6.2, before NU6.3
    // activates Ironwood, and the tip is then set well past the next grid boundary and deliberately OFF a boundary, as in
    // `canonical_crossing_is_bucketed_and_unpadded`, so that a bucketed anchor exists. The grid
    // is uniform below the fee reduction height, so it can be computed before that height is
    // chosen: two blocks above this tip, so that the first proposal targets the block before it.
    // On a regtest network the fee reduction height is the NU7 activation height.
    let interval_blocks = interval.block_count().get();
    let pre_reduction_tip = anchor_grid(&ironwood_active_network, interval)
        .boundary_at_or_above(ironwood_activation)
        + (3 * interval_blocks + 5);
    let reduction_height = pre_reduction_tip + 2;
    let network = ironwood_active_network
        .activating_through(NetworkUpgrade::Nu7, reduction_height)
        .expect("NU7 activates above the NU6.3 activation height");

    let mut st = TestDsl::from(
        TestBuilder::new()
            .with_network(network)
            .with_data_store_factory(ds_factory)
            .with_block_cache(cache)
            .with_anchor_retention_interval(interval)
            .with_account_from_sapling_activation(BlockHash([0; 32])),
    )
    .build::<OrchardPoolTester>();

    let account = st.test_account().cloned().unwrap();
    let fvk = OrchardPoolTester::test_account_fvk(&st);
    let recipient = OrchardPoolTester::fvk_default_address(&fvk).to_zcash_address(st.network());
    let zip318 = st.wallet().pool_migration_params(st.network());

    let pre_reduction_fee = fees::canonical_crossing_fee(st.network(), reduction_height - 1)
        .expect("the canonical shape is a valid input to the ZIP 317 rule");
    let reduced_fee = fees::canonical_crossing_fee(st.network(), reduction_height)
        .expect("the canonical shape is a valid input to the ZIP 317 rule");
    assert!(reduced_fee < pre_reduction_fee);

    // Two notes comfortably larger than a canonical denomination plus fees, one per crossing.
    let note_value = Zatoshis::const_from_u64(10_000_000);
    let funded = st.add_notes_checking_balance([[note_value], [note_value]]);
    assert_eq!(funded.first_block_height(), Some(nu5_activation));
    let funded_height = funded.block_height().expect("blocks were added");
    assert!(funded_height < ironwood_activation);

    // Fillers pay a non-wallet key, so each block adds a commitment (and thus a checkpoint)
    // without changing the wallet's spendable set.
    let not_our_fvk = OrchardPoolTester::sk_to_fvk(&OrchardPoolTester::sk(&[0xf5; 32]));
    let filler_count = u32::from(pre_reduction_tip) - u32::from(funded_height);
    for _ in 0..filler_count {
        st.generate_next_block(
            &not_our_fvk,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
    }
    st.scan_cached_blocks(funded_height + 1, filler_count as usize);
    assert_eq!(st.wallet().chain_height().unwrap(), Some(pre_reduction_tip));

    let input_selector = GreedyInputSelector::new();
    let change_strategy =
        single_output_change_strategy(StandardFeeRule::Zip317, None, ShieldedPool::Orchard);
    let propose = |st: &mut TestState<_, _, _>| {
        let request = TransactionRequest::new(vec![Payment::without_memo(
            recipient.clone(),
            MAX_RESIDUAL_VALUE,
        )])
        .unwrap();
        st.propose_transfer(
            account.id(),
            &input_selector,
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("the wallet can fund this")
    };
    // The proposal is canonical at `$fee`, and the transaction built from it keeps the single
    // unpadded Ironwood action of the canonical shape and pays `$fee`.
    macro_rules! assert_canonical_built {
        ($proposal:expr, $fee:expr) => {{
            assert_eq!($proposal.steps().len(), 1);
            let step = $proposal.steps().first();
            assert_eq!(step.balance().fee_required(), $fee);
            assert!(
                step.is_canonical_crossing(&zip318, $fee),
                "the payment must be recognized as a canonical crossing"
            );
            let txids = st.create_proposed_expecting(&$proposal, 1);
            let built = st
                .wallet()
                .get_transaction(txids[0])
                .unwrap()
                .expect("the transaction was stored");
            assert_eq!(
                built
                    .ironwood_bundle()
                    .expect("a crossing carries an Ironwood bundle")
                    .actions()
                    .len(),
                1,
                "the BUILT Ironwood bundle must have the single action of the canonical shape"
            );
            let tx = st.get_tx_from_history(txids[0]).unwrap().unwrap();
            assert_eq!(tx.fee_paid(), Some($fee));
        }};
    }

    // Targeting the block before the reduction: the canonical fee in effect there, kept by the
    // transaction built after the chain has crossed the reduction height.
    let pre_reduction_proposal = propose(&mut st);
    assert_eq!(
        BlockHeight::from(pre_reduction_proposal.min_target_height()),
        reduction_height - 1
    );
    let tip = st.add_empty_blocks(2);
    assert_eq!(tip, reduction_height);
    assert_canonical_built!(pre_reduction_proposal, pre_reduction_fee);

    // Targeting a height from the reduction onward: the reduced canonical fee.
    let reduced_proposal = propose(&mut st);
    assert!(BlockHeight::from(reduced_proposal.min_target_height()) >= reduction_height);
    assert_canonical_built!(reduced_proposal, reduced_fee);
}

/// The nullifier that [`TestState::generate_next_block`] returns is the one of the note it
/// generates, whichever address of the account receives the note: once a block reveals that
/// nullifier, the wallet no longer holds the note.
pub fn generated_notes_are_spent_by_their_nullifiers<T, Dsf>(ds_factory: Dsf, cache: impl TestCache)
where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
{
    /// The value of each generated note.
    const NOTE_VALUE: Zatoshis = Zatoshis::const_from_u64(COIN);

    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let account = st.test_account().expect("the test account exists").id();
    let fvk = T::test_account_fvk(&st);
    let outsider = T::fvk_default_address(&T::sk_to_fvk(&T::sk(&[0xf5; 32])));
    let address_types = [
        AddressType::DefaultExternal,
        AddressType::DiversifiedExternal(DiversifierIndex::from(1u32)),
        AddressType::Internal,
    ];

    for address_type in address_types {
        let (received_height, _, nullifier) =
            st.generate_next_block(&fvk, address_type, NOTE_VALUE);
        st.scan_cached_blocks(received_height, 1);
        let received = st.get_total_balance(account);

        let note = (nullifier, NOTE_VALUE);
        let (spent_height, _) =
            st.generate_next_block_spending(&fvk, note, outsider.clone(), NOTE_VALUE);
        st.scan_cached_blocks(spent_height, 1);
        let remaining = st.get_total_balance(account);

        assert_eq!(received, NOTE_VALUE, "{address_type:?}");
        assert_eq!(remaining, Zatoshis::ZERO, "{address_type:?}");
    }
}

/// A block downloaded for a height the wallet has already scanned, carrying a different hash,
/// is a chain reorg. Scanning must report it as a continuity error before any wallet state is
/// written, so that the sync loop rewinds, rather than surface it from the storage layer as a
/// conflict the loop cannot classify.
pub fn reorg_below_scanned_height_is_a_continuity_error<T, Dsf>(
    ds_factory: Dsf,
    cache: impl TestCache,
) where
    T: ShieldedPoolTester,
    Dsf: DataStoreFactory,
    <Dsf as DataStoreFactory>::AccountId: std::fmt::Debug,
{
    use crate::data_api::chain::error::Error as ChainError;

    let mut st = TestDsl::with_sapling_birthday_account(ds_factory, cache).build::<T>();
    let (note_height, _, _) =
        st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(500_000));
    let not_our_key = T::sk_to_fvk(&T::sk(&[0xf5; 32]));
    let filler_value = Zatoshis::const_from_u64(1000);

    const SCANNED_BLOCKS: u32 = 10;
    for _ in 0..SCANNED_BLOCKS {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
    }
    st.scan_cached_blocks(note_height + 1, SCANNED_BLOCKS as usize);
    let scanned_tip = st
        .wallet()
        .chain_height()
        .unwrap()
        .expect("chain tip is known");

    // Replace the three blocks above the fork with different ones, leaving the wallet's rows
    // for those heights in place.
    const REORG_DEPTH: u32 = 3;
    let fork_height = scanned_tip - REORG_DEPTH;
    st.truncate_cache_to_height(fork_height);
    for _ in 0..REORG_DEPTH {
        st.generate_next_block(&not_our_key, AddressType::DefaultExternal, filler_value);
    }
    let stored_hash = st
        .wallet()
        .block_metadata(fork_height + 1)
        .unwrap()
        .expect("the block above the fork was scanned")
        .block_hash();

    let result = st.try_scan_cached_blocks(fork_height + 1, REORG_DEPTH as usize);
    assert_matches!(
        result,
        Err(ChainError::Scan(ref err)) if err.is_continuity_error() && err.at_height() == fork_height + 1
    );

    // Nothing was written: the recorded tip and the stored block are as before.
    assert_eq!(st.wallet().chain_height().unwrap(), Some(scanned_tip));
    assert_eq!(
        st.wallet()
            .block_metadata(fork_height + 1)
            .unwrap()
            .map(|meta| meta.block_hash()),
        Some(stored_hash),
    );
}
