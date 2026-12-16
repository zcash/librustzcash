//! Implementation of the synchronization flow described in the crate root.
//!
//! This is currently a simple implementation that does not yet implement a few features:
//!
//! - Block batches are not downloaded in parallel with scanning.
//! - Transactions are not enhanced once detected (that is, after an output is detected in
//!   a transaction, the full transaction is not downloaded and scanned).
//! - There is no mechanism for notifying the caller of progress updates.
//! - There is no mechanism for interrupting the synchronization flow, other than ending
//!   the process.

#[cfg(feature = "sync")]
use {
    crate::{
        data_api::{
            WalletCommitmentTrees, WalletRead, WalletWrite,
            chain::{
                BlockCache, ChainState, CommitmentTreeRoot, error::Error as ChainError,
                scan_cached_blocks,
            },
            scanning::{ScanPriority, ScanRange},
        },
        proto::service::{self, BlockId, compact_tx_streamer_client::CompactTxStreamerClient},
        scanning::ScanError,
    },
    futures_util::TryStreamExt,
    shardtree::error::ShardTreeError,
    std::fmt,
    subtle::ConditionallySelectable,
    tonic::{
        body::Body as TonicBody,
        client::GrpcService,
        codegen::{Body, Bytes, StdError},
    },
    tracing::{debug, info},
    zcash_primitives::merkle_tree::HashSer,
    zcash_protocol::consensus::{BlockHeight, Parameters},
};

#[cfg(all(feature = "sync", feature = "orchard"))]
use orchard::tree::MerkleHashOrchard;

#[cfg(all(feature = "sync", feature = "transparent-inputs"))]
use {
    crate::wallet::WalletTransparentOutput,
    ::transparent::{
        address::Script,
        bundle::{OutPoint, TxOut, pq},
    },
    std::collections::HashSet,
    zcash_keys::address::{Address, TransparentReceiver},
    zcash_protocol::value::Zatoshis,
    zcash_script::script,
};

#[cfg(feature = "sync-decryptor")]
pub mod decryptor;

/// Scans the chain until the wallet is up-to-date.
#[cfg(feature = "sync")]
pub async fn run<P, ChT, CaT, DbT>(
    client: &mut CompactTxStreamerClient<ChT>,
    params: &P,
    db_cache: &CaT,
    db_data: &mut DbT,
    batch_size: u32,
) -> Result<(), Error<CaT::Error, <DbT as WalletRead>::Error, <DbT as WalletCommitmentTrees>::Error>>
where
    P: Parameters + Send + 'static,
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    CaT: BlockCache,
    CaT::Error: std::error::Error + Send + Sync + 'static,
    DbT: WalletWrite + WalletCommitmentTrees,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
    <DbT as WalletRead>::Error: std::error::Error + Send + Sync + 'static,
    <DbT as WalletCommitmentTrees>::Error: std::error::Error + Send + Sync + 'static,
{
    // 1) Download note commitment tree data from lightwalletd
    // 2) Pass the commitment tree data to the database.
    update_subtree_roots(client, db_data).await?;

    #[cfg(feature = "transparent-inputs")]
    let pq_supported = match client.get_lightd_info(service::Empty {}).await {
        Ok(info) => info.get_ref().pq_transparent_support,
        Err(status) if status.code() == tonic::Code::Unimplemented => false,
        Err(status) => return Err(status.into()),
    };

    while running(
        client,
        params,
        db_cache,
        db_data,
        batch_size,
        #[cfg(feature = "transparent-inputs")]
        pq_supported,
    )
    .await?
    {}

    Ok(())
}

#[cfg(feature = "sync")]
async fn running<P, ChT, CaT, DbT, TrErr>(
    client: &mut CompactTxStreamerClient<ChT>,
    params: &P,
    db_cache: &CaT,
    db_data: &mut DbT,
    batch_size: u32,
    #[cfg(feature = "transparent-inputs")] pq_supported: bool,
) -> Result<bool, Error<CaT::Error, <DbT as WalletRead>::Error, TrErr>>
where
    P: Parameters + Send + 'static,
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    CaT: BlockCache,
    CaT::Error: std::error::Error + Send + Sync + 'static,
    DbT: WalletWrite,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
    <DbT as WalletRead>::Error: std::error::Error + Send + Sync + 'static,
{
    // 3) Download chain tip metadata from lightwalletd
    // 4) Notify the wallet of the updated chain tip.
    update_chain_tip(client, db_data).await?;

    // Refresh UTXOs for the accounts in the wallet. We do this before we perform
    // any shielded scanning, to ensure that we discover any UTXOs between the old
    // fully-scanned height and the current chain tip.
    #[cfg(feature = "transparent-inputs")]
    for account_id in db_data.get_account_ids().map_err(Error::Wallet)? {
        refresh_utxos(params, client, db_data, account_id, pq_supported).await?;
    }

    // 5) Get the suggested scan ranges from the wallet database
    let mut scan_ranges = db_data.suggest_scan_ranges().map_err(Error::Wallet)?;

    // Store the handles to cached block deletions (which we spawn into separate
    // tasks to allow us to continue downloading and scanning other ranges).
    let mut block_deletions = vec![];

    // 6) Run the following loop until the wallet's view of the chain tip as of
    //    the previous wallet session is valid.
    loop {
        // If there is a range of blocks that needs to be verified, it will always
        // be returned as the first element of the vector of suggested ranges.
        match scan_ranges.first() {
            Some(scan_range) if scan_range.priority() == ScanPriority::Verify => {
                // Download the blocks in `scan_range` into the block source,
                // overwriting any existing blocks in this range.
                download_blocks(client, db_cache, scan_range).await?;

                let chain_state =
                    download_chain_state(client, scan_range.block_range().start - 1).await?;

                // Scan the downloaded blocks and check for scanning errors that
                // indicate the wallet's chain tip is out of sync with blockchain
                // history.
                let scan_ranges_updated =
                    scan_blocks(params, db_cache, db_data, &chain_state, scan_range).await?;

                // Delete the now-scanned blocks, because keeping the entire chain
                // in CompactBlock files on disk is horrendous for the filesystem.
                block_deletions.push(db_cache.delete(scan_range.clone()));

                if scan_ranges_updated {
                    // The suggested scan ranges have been updated, so we re-request.
                    scan_ranges = db_data.suggest_scan_ranges().map_err(Error::Wallet)?;
                } else {
                    // At this point, the cache and scanned data are locally
                    // consistent (though not necessarily consistent with the
                    // latest chain tip - this would be discovered the next time
                    // this codepath is executed after new blocks are received) so
                    // we can break out of the loop.
                    break;
                }
            }
            _ => {
                // Nothing to verify; break out of the loop
                break;
            }
        }
    }

    // 7) Loop over the remaining suggested scan ranges, retrieving the requested data
    //    and calling `scan_cached_blocks` on each range.
    let scan_ranges = db_data.suggest_scan_ranges().map_err(Error::Wallet)?;
    debug!("Suggested ranges: {:?}", scan_ranges);
    for scan_range in scan_ranges.into_iter().flat_map(|r| {
        // Limit the number of blocks we download and scan at any one time.
        (0..).scan(r, |acc, _| {
            if acc.is_empty() {
                None
            } else if let Some((cur, next)) = acc.split_at(acc.block_range().start + batch_size) {
                *acc = next;
                Some(cur)
            } else {
                let cur = acc.clone();
                let end = acc.block_range().end;
                *acc = ScanRange::from_parts(end..end, acc.priority());
                Some(cur)
            }
        })
    }) {
        // Download the blocks in `scan_range` into the block source.
        download_blocks(client, db_cache, &scan_range).await?;

        let chain_state = download_chain_state(client, scan_range.block_range().start - 1).await?;

        // Scan the downloaded blocks.
        let scan_ranges_updated =
            scan_blocks(params, db_cache, db_data, &chain_state, &scan_range).await?;

        // Delete the now-scanned blocks.
        block_deletions.push(db_cache.delete(scan_range));

        if scan_ranges_updated {
            // The suggested scan ranges have been updated (either due to a continuity
            // error or because a higher priority range has been added).
            info!("Waiting for cached blocks to be deleted...");
            for deletion in block_deletions {
                deletion.await.map_err(Error::Cache)?;
            }
            return Ok(true);
        }
    }

    info!("Waiting for cached blocks to be deleted...");
    for deletion in block_deletions {
        deletion.await.map_err(Error::Cache)?;
    }
    Ok(false)
}

#[cfg(feature = "sync")]
async fn download_subtree_roots<ChT, H>(
    client: &mut CompactTxStreamerClient<ChT>,
    protocol: service::ShieldedProtocol,
) -> Result<Vec<CommitmentTreeRoot<H>>, tonic::Status>
where
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    H: HashSer,
{
    let mut request = service::GetSubtreeRootsArg::default();
    request.set_shielded_protocol(protocol);

    client
        .get_subtree_roots(request)
        .await?
        .into_inner()
        .and_then(|root| async move {
            let root_hash = H::read(&root.root_hash[..])?;
            Ok(CommitmentTreeRoot::from_parts(
                BlockHeight::from_u32(root.completing_block_height as u32),
                root_hash,
            ))
        })
        .try_collect()
        .await
}

#[cfg(feature = "sync")]
async fn update_subtree_roots<ChT, DbT, CaErr, DbErr>(
    client: &mut CompactTxStreamerClient<ChT>,
    db_data: &mut DbT,
) -> Result<(), Error<CaErr, DbErr, <DbT as WalletCommitmentTrees>::Error>>
where
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    DbT: WalletCommitmentTrees,
    <DbT as WalletCommitmentTrees>::Error: std::error::Error + Send + Sync + 'static,
{
    let sapling_roots: Vec<CommitmentTreeRoot<sapling::Node>> =
        download_subtree_roots(client, service::ShieldedProtocol::Sapling).await?;

    info!("Sapling tree has {} subtrees", sapling_roots.len());
    db_data
        .put_sapling_subtree_roots(0, &sapling_roots)
        .map_err(Error::WalletTrees)?;

    #[cfg(feature = "orchard")]
    {
        let orchard_roots: Vec<CommitmentTreeRoot<MerkleHashOrchard>> =
            download_subtree_roots(client, service::ShieldedProtocol::Orchard).await?;

        info!("Orchard tree has {} subtrees", orchard_roots.len());
        db_data
            .put_orchard_subtree_roots(0, &orchard_roots)
            .map_err(Error::WalletTrees)?;

        let ironwood_roots: Vec<CommitmentTreeRoot<MerkleHashOrchard>> =
            download_subtree_roots(client, service::ShieldedProtocol::Ironwood).await?;

        info!("Ironwood tree has {} subtrees", ironwood_roots.len());
        db_data
            .put_ironwood_subtree_roots(0, &ironwood_roots)
            .map_err(Error::WalletTrees)?;
    }

    Ok(())
}

#[cfg(feature = "sync")]
async fn update_chain_tip<ChT, DbT, CaErr, TrErr>(
    client: &mut CompactTxStreamerClient<ChT>,
    db_data: &mut DbT,
) -> Result<(), Error<CaErr, <DbT as WalletRead>::Error, TrErr>>
where
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    DbT: WalletWrite,
    <DbT as WalletRead>::Error: std::error::Error + Send + Sync + 'static,
{
    let tip_height: BlockHeight = client
        .get_latest_block(service::ChainSpec::default())
        .await?
        .get_ref()
        .height
        .try_into()
        .map_err(|_| Error::MisbehavingServer)?;

    info!("Latest block height is {}", tip_height);
    db_data
        .update_chain_tip(tip_height)
        .map_err(Error::Wallet)?;

    Ok(())
}

#[cfg(feature = "sync")]
async fn download_blocks<ChT, CaT, DbErr, TrErr>(
    client: &mut CompactTxStreamerClient<ChT>,
    db_cache: &CaT,
    scan_range: &ScanRange,
) -> Result<(), Error<CaT::Error, DbErr, TrErr>>
where
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    CaT: BlockCache,
    CaT::Error: std::error::Error + Send + Sync + 'static,
{
    info!("Fetching {}", scan_range);
    let mut start = service::BlockId::default();
    start.height = scan_range.block_range().start.into();
    let mut end = service::BlockId::default();
    end.height = (scan_range.block_range().end - 1).into();
    let range = service::BlockRange {
        start: Some(start),
        end: Some(end),
        pool_types: vec![],
    };
    let compact_blocks = client
        .get_block_range(range)
        .await?
        .into_inner()
        .try_collect::<Vec<_>>()
        .await?;

    db_cache
        .insert(compact_blocks)
        .await
        .map_err(Error::Cache)?;

    Ok(())
}

#[cfg(feature = "sync")]
async fn download_chain_state<ChT, CaErr, DbErr, TrErr>(
    client: &mut CompactTxStreamerClient<ChT>,
    block_height: BlockHeight,
) -> Result<ChainState, Error<CaErr, DbErr, TrErr>>
where
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let tree_state = client
        .get_tree_state(BlockId {
            height: block_height.into(),
            hash: vec![],
        })
        .await?;

    tree_state
        .into_inner()
        .to_chain_state()
        .map_err(|_| Error::MisbehavingServer)
}

/// Scans the given block range and checks for scanning errors that indicate the wallet's
/// chain tip is out of sync with blockchain history.
///
/// Returns `true` if scanning these blocks materially changed the suggested scan ranges.
#[cfg(feature = "sync")]
async fn scan_blocks<P, CaT, DbT, TrErr>(
    params: &P,
    db_cache: &CaT,
    db_data: &mut DbT,
    initial_chain_state: &ChainState,
    scan_range: &ScanRange,
) -> Result<bool, Error<CaT::Error, <DbT as WalletRead>::Error, TrErr>>
where
    P: Parameters + Send + 'static,
    CaT: BlockCache,
    CaT::Error: std::error::Error + Send + Sync + 'static,
    DbT: WalletWrite,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
    <DbT as WalletRead>::Error: std::error::Error + Send + Sync + 'static,
{
    info!("Scanning {}", scan_range);
    let scan_result = scan_cached_blocks(
        params,
        db_cache,
        db_data,
        scan_range.block_range().start,
        initial_chain_state,
        scan_range.len(),
    );

    match scan_result {
        Err(ChainError::Scan(err)) if err.is_continuity_error() => {
            // Pick a height to rewind to, which must be at least one block before the
            // height at which the error occurred, but may be an earlier height determined
            // based on heuristics such as the platform, available bandwidth, size of
            // recent CompactBlocks, etc.
            let rewind_height = err.at_height().saturating_sub(10);
            info!(
                "Chain reorg detected at {}, rewinding to {}",
                err.at_height(),
                rewind_height,
            );

            // Rewind to the chosen height.
            db_data
                .truncate_to_height(rewind_height)
                .map_err(Error::Wallet)?;

            // Delete cached blocks from rewind_height onwards.
            //
            // This does imply that assumed-valid blocks will be re-downloaded, but it is
            // also possible that in the intervening time, a chain reorg has occurred that
            // orphaned some of those blocks.
            db_cache
                .truncate(rewind_height)
                .await
                .map_err(Error::Cache)?;

            // The database was truncated, invalidating prior suggested ranges.
            Ok(true)
        }
        Ok(_) => {
            // If scanning these blocks caused a suggested range to be added that has a
            // higher priority than the current range, invalidate the current ranges.
            let latest_ranges = db_data.suggest_scan_ranges().map_err(Error::Wallet)?;

            Ok(if let Some(range) = latest_ranges.first() {
                range.priority() > scan_range.priority()
            } else {
                false
            })
        }
        Err(e) => Err(e.into()),
    }
}

/// Refreshes the given account's view of UTXOs.
///
/// ## Note about UTXO tracking
///
/// (Extracted from [a comment in the Android SDK].)
///
/// We no longer clear UTXOs here, as `WalletDb::put_received_transparent_utxo` now uses
/// an upsert instead of an insert. This means that now-spent UTXOs would previously have
/// been deleted, but now are left in the database (like shielded notes).
///
/// Due to the fact that the `lightwalletd` query only returns _current_ UTXOs, we don't
/// learn about recently-spent UTXOs here, so the transparent balance does not get updated
/// here.
///
/// Instead, when a received shielded note is "enhanced" by downloading the full
/// transaction, we mark any UTXOs spent in that transaction as spent in the database.
/// This relies on two current properties:
/// - UTXOs are only ever spent in shielding transactions.
/// - At least one shielded note from each shielding transaction is always enhanced.
///
/// However, for greater reliability, we may want to alter the Data Access API to support
/// "inferring spentness" from what is _not_ returned as a UTXO, or alternatively fetch
/// TXOs from `lightwalletd` instead of just UTXOs.
///
/// [a comment in the Android SDK]: https://github.com/Electric-Coin-Company/zcash-android-wallet-sdk/blob/855204fc8ae4057fdac939f98df4aa38c8e662f1/sdk-lib/src/main/java/cash/z/ecc/android/sdk/block/processor/CompactBlockProcessor.kt#L979-L991
#[cfg(all(feature = "sync", feature = "transparent-inputs"))]
async fn refresh_utxos<P, ChT, DbT, CaErr, TrErr>(
    params: &P,
    client: &mut CompactTxStreamerClient<ChT>,
    db_data: &mut DbT,
    account_id: <DbT as WalletRead>::AccountId,
    pq_supported: bool,
) -> Result<(), Error<CaErr, <DbT as WalletRead>::Error, TrErr>>
where
    P: Parameters + Send + 'static,
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    DbT: WalletWrite,
    <DbT as WalletRead>::Error: std::error::Error + Send + Sync + 'static,
{
    let legacy_height = db_data
        .utxo_query_height(account_id)
        .map_err(Error::Wallet)?;
    refresh_utxo_queries(
        db_data,
        legacy_height,
        pq_supported,
        |db| {
            db.get_transparent_receivers(account_id, true, true)
                .map(|receivers| receivers.into_keys())
                .map_err(Error::Wallet)
        },
        |db| db.get_account_birthday(account_id).map_err(Error::Wallet),
        async |db, start_height, requested| {
            info!(
                "Refreshing UTXOs for {:?} from height {}",
                account_id, start_height
            );
            let request = service::GetAddressUtxosArg {
                addresses: requested
                    .iter()
                    .map(|r| Address::from(*r).encode(params))
                    .collect(),
                start_height: start_height.into(),
                max_entries: 0,
            };
            let mut replies = client.get_address_utxos_stream(request).await?.into_inner();
            while let Some(reply) = replies.message().await? {
                let output = decode_utxo(params, account_id, requested, start_height, reply)
                    .ok_or(Error::MisbehavingServer)?;
                db.put_received_transparent_utxo(&output)
                    .map_err(Error::Wallet)?;
            }
            Ok(())
        },
    )
    .await
}

#[cfg(all(feature = "sync", feature = "transparent-inputs"))]
async fn refresh_utxo_queries<Db, I: Iterator<Item = TransparentReceiver>, E>(
    db: &mut Db,
    legacy_height: BlockHeight,
    pq_supported: bool,
    watched: impl Fn(&Db) -> Result<I, E>,
    account_birthday: impl FnOnce(&Db) -> Result<BlockHeight, E>,
    mut refresh: impl AsyncFnMut(&mut Db, BlockHeight, &HashSet<TransparentReceiver>) -> Result<(), E>,
) -> Result<(), E> {
    let legacy = watched(db)?
        .filter(TransparentReceiver::is_legacy)
        .collect::<HashSet<_>>();
    if !legacy.is_empty() {
        refresh(db, legacy_height, &legacy).await?;
    }
    if pq_supported {
        // Storing receipts can extend the watch window. Query each newly
        // watched PQ receiver from the birthday, regardless of legacy activity.
        let mut pq = watched(db)?
            .filter(|r| !r.is_legacy())
            .collect::<HashSet<_>>();
        if pq.is_empty() {
            return Ok(());
        }
        let birthday = account_birthday(db)?;
        let mut queried = HashSet::new();
        while !pq.is_empty() {
            refresh(db, birthday, &pq).await?;
            queried.extend(pq.drain());
            pq.extend(watched(db)?.filter(|r| !r.is_legacy() && !queried.contains(r)));
        }
    }
    Ok(())
}

#[cfg(all(feature = "sync", feature = "transparent-inputs"))]
fn decode_utxo<AccountId>(
    params: &impl Parameters,
    account_id: AccountId,
    requested: &HashSet<TransparentReceiver>,
    start_height: BlockHeight,
    reply: service::GetAddressUtxosReply,
) -> Option<WalletTransparentOutput<AccountId>> {
    let height = BlockHeight::try_from(reply.height).ok()?;
    if height < start_height {
        return None;
    }
    let outpoint = OutPoint::new(reply.txid.try_into().ok()?, reply.index.try_into().ok()?);
    let value = Zatoshis::from_nonnegative_i64(reply.value_zat).ok()?;
    let output = match reply.pq {
        Some(data) => {
            if !reply.script.is_empty() || data.format != u32::from(pq::Format::V0.to_byte()) {
                return None;
            }
            let scheme = pq::Scheme::from_byte(data.scheme.try_into().ok()?);
            let commitment = pq::Commitment::from_bytes(data.commitment.try_into().ok()?);
            let coin = pq::Output::new(value, scheme, commitment);
            WalletTransparentOutput::from_pq_coin(
                outpoint,
                coin,
                Some(height),
                Some(account_id),
                None,
                None,
            )
        }
        None => {
            let txout = TxOut::new(value, Script(script::Code(reply.script)));
            WalletTransparentOutput::from_parts(
                outpoint,
                txout,
                Some(height),
                Some(account_id),
                None,
                None,
            )?
        }
    };

    // A legacy server may omit the address; the script still identifies the
    // recipient. A PQ reply must name the canonical lookup address.
    let recipient = output.recipient();
    (requested.contains(&recipient)
        && ((recipient.is_legacy() && reply.address.is_empty())
            || reply.address == Address::from(recipient).encode(params)))
    .then_some(output)
}

/// Errors that can occur while syncing.
#[cfg(feature = "sync")]
#[derive(Debug)]
#[non_exhaustive]
pub enum Error<CaErr, DbErr, TrErr> {
    /// An error while interacting with a [`BlockCache`].
    Cache(CaErr),
    /// The lightwalletd server returned invalid information, and is misbehaving.
    MisbehavingServer,
    /// An error while scanning blocks.
    Scan(ScanError),
    /// An error while communicating with the lightwalletd server.
    Server(tonic::Status),
    /// An error while interacting with a wallet database via [`WalletRead`] or
    /// [`WalletWrite`].
    Wallet(DbErr),
    /// An error while interacting with a wallet database via [`WalletCommitmentTrees`].
    WalletTrees(ShardTreeError<TrErr>),
}

#[cfg(feature = "sync")]
impl<CaErr, DbErr, TrErr> fmt::Display for Error<CaErr, DbErr, TrErr>
where
    CaErr: fmt::Display,
    DbErr: fmt::Display,
    TrErr: fmt::Display,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Cache(e) => write!(f, "Error while interacting with block cache: {e}"),
            Error::MisbehavingServer => write!(f, "lightwalletd server is misbehaving"),
            Error::Scan(e) => write!(f, "Error while scanning blocks: {e}"),
            Error::Server(e) => {
                write!(f, "Error while communicating with lightwalletd server: {e}")
            }
            Error::Wallet(e) => write!(f, "Error while interacting with wallet database: {e}"),
            Error::WalletTrees(e) => write!(
                f,
                "Error while interacting with wallet commitment trees: {e}"
            ),
        }
    }
}

#[cfg(feature = "sync")]
impl<CaErr, DbErr, TrErr> std::error::Error for Error<CaErr, DbErr, TrErr>
where
    CaErr: std::error::Error,
    DbErr: std::error::Error,
    TrErr: std::error::Error,
{
}

#[cfg(feature = "sync")]
impl<CaErr, DbErr, TrErr> From<ChainError<DbErr, CaErr>> for Error<CaErr, DbErr, TrErr> {
    fn from(e: ChainError<DbErr, CaErr>) -> Self {
        match e {
            ChainError::Wallet(e) => Error::Wallet(e),
            ChainError::BlockSource(e) => Error::Cache(e),
            ChainError::Scan(e) => Error::Scan(e),
        }
    }
}

#[cfg(feature = "sync")]
impl<CaErr, DbErr, TrErr> From<tonic::Status> for Error<CaErr, DbErr, TrErr> {
    fn from(status: tonic::Status) -> Self {
        Error::Server(status)
    }
}

#[cfg(all(test, feature = "sync", feature = "orchard"))]
mod tests {
    use std::{
        convert::Infallible,
        future::{Ready, ready},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
    };

    use tonic::{
        body::Body as TonicBody,
        codegen::{Service, http::Request, http::Response},
    };
    use zcash_protocol::consensus::Network;

    use crate::{
        data_api::testing::MockWalletDb,
        proto::service::compact_tx_streamer_client::CompactTxStreamerClient,
    };

    use super::update_subtree_roots;

    #[derive(Clone)]
    struct CountingGrpcService(Arc<AtomicUsize>);

    impl Service<Request<TonicBody>> for CountingGrpcService {
        type Response = Response<TonicBody>;
        type Error = Infallible;
        type Future = Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _request: Request<TonicBody>) -> Self::Future {
            self.0.fetch_add(1, Ordering::Relaxed);
            ready(Ok(Response::builder()
                .header("content-type", "application/grpc")
                .header("grpc-status", "0")
                .body(TonicBody::empty())
                .unwrap()))
        }
    }

    #[test]
    fn subtree_root_sync_requests_all_pools() {
        let request_count = Arc::new(AtomicUsize::new(0));
        let mut client =
            CompactTxStreamerClient::new(CountingGrpcService(Arc::clone(&request_count)));
        let mut wallet = MockWalletDb::new(Network::TestNetwork);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            update_subtree_roots::<_, _, Infallible, Infallible>(&mut client, &mut wallet)
                .await
                .unwrap();
        });

        assert_eq!(request_count.load(Ordering::Relaxed), 3);
    }
}

#[cfg(all(test, feature = "sync", feature = "transparent-inputs"))]
mod utxo_tests {
    use std::collections::HashSet;

    use ::transparent::{address::testing::arb_transparent_addr, bundle::testing::arb_outpoint};
    use futures_util::FutureExt;
    use proptest::prelude::*;
    use prost::Message;
    use zcash_address::unified::testing::arb_pq_p2sh_receiver;
    use zcash_keys::address::{Address, TransparentReceiver};
    use zcash_protocol::{
        consensus::{TEST_NETWORK, testing::arb_block_height},
        value::testing::arb_zatoshis,
    };
    use zcash_script::script::Evaluable;

    use super::{decode_utxo, refresh_utxo_queries, service};

    proptest! {
        #[test]
        fn refresh_queries_respect_server_support_and_account_birthday(
            legacy in arb_transparent_addr(),
            pq in prop::collection::vec(arb_pq_p2sh_receiver(), 3),
            birthday in arb_block_height(),
        ) {
            let legacy = TransparentReceiver::from(legacy);
            let pq: Vec<_> = pq.into_iter().map(TransparentReceiver::from).collect();
            prop_assume!(pq.iter().collect::<HashSet<_>>().len() == pq.len());
            let later_legacy_height = birthday + 2;
            let exp_legacy_query = (later_legacy_height, HashSet::from([legacy]));

            // A pre-PQ server omits the capability field.
            let old_server = service::LightdInfo::decode(&[][..]).unwrap();
            for supported in [old_server.pq_transparent_support, true] {
                let mut watched = vec![legacy, pq[0]];
                let mut queries = vec![];
                refresh_utxo_queries(
                    &mut watched, later_legacy_height, supported,
                    |watched| Ok(watched.clone().into_iter()),
                    |_| supported.then_some(birthday).ok_or(()),
                    async |watched, height, requested| {
                        // Storing a receipt at the edge exposes the next receiver.
                        for pair in pq.windows(2) {
                            if requested.contains(&pair[0]) {
                                watched.push(pair[1]);
                            }
                        }
                        queries.push((height, requested.clone()));
                        Ok(())
                    },
                ).now_or_never().unwrap().unwrap();
                let mut exp_queries = vec![exp_legacy_query.clone()];
                if supported {
                    exp_queries.extend(pq.iter().map(|r| (birthday, HashSet::from([*r]))));
                }
                prop_assert_eq!(queries, exp_queries);
            }
        }

        #[test]
        fn utxo_reply_must_pay_a_requested_receiver(
            legacy in arb_transparent_addr(),
            pq in arb_pq_p2sh_receiver(),
            outpoint in arb_outpoint(),
            height in arb_block_height(),
            value in arb_zatoshis(),
        ) {
            let pq_receiver = TransparentReceiver::from(pq);
            let legacy_receiver = TransparentReceiver::from(legacy);
            let requested = HashSet::from([pq_receiver, legacy_receiver]);
            let decode = |reply| decode_utxo(&TEST_NETWORK, (), &requested, height, reply);
            let pq_address = Address::from(pq_receiver).encode(&TEST_NETWORK);
            let legacy_address = Address::from(legacy_receiver).encode(&TEST_NETWORK);
            let data = service::PqOutputData {
                format: u32::from(::transparent::bundle::pq::Format::V0.to_byte()),
                scheme: u32::from(pq.scheme().to_u8()),
                commitment: pq.commitment().to_vec(),
            };
            let mut reply = service::GetAddressUtxosReply {
                txid: outpoint.hash().to_vec(),
                index: outpoint.n().try_into().unwrap(),
                value_zat: value.into_u64().try_into().unwrap(),
                height: height.into(),
                address: pq_address.clone(),
                script: vec![],
                pq: Some(data.clone()),
            };
            let output = decode(reply.clone()).unwrap();
            prop_assert_eq!(output.recipient(), pq_receiver);
            prop_assert_eq!(output.outpoint(), &outpoint);
            prop_assert_eq!(output.value(), value);
            prop_assert!(decode_utxo(&TEST_NETWORK, (), &requested, height + 1, reply.clone()).is_none());

            let mut wrong_commitment = data.commitment.clone();
            wrong_commitment[0] ^= 1;
            for invalid in [
                service::PqOutputData { format: data.format + 1, ..data.clone() },
                service::PqOutputData { scheme: data.scheme ^ 1, ..data.clone() },
                service::PqOutputData { commitment: wrong_commitment, ..data.clone() },
                service::PqOutputData { commitment: vec![], ..data.clone() },
            ] {
                reply.pq = Some(invalid);
                prop_assert!(decode(reply.clone()).is_none());
            }
            reply.pq = Some(data);
            reply.address = legacy_address.clone();
            prop_assert!(decode(reply.clone()).is_none());
            reply.address = pq_address;
            reply.script = legacy.script().to_bytes();
            prop_assert!(decode(reply.clone()).is_none());
            reply.pq = None;
            prop_assert!(decode(reply.clone()).is_none());

            reply.address = legacy_address;
            prop_assert_eq!(decode(reply.clone()).unwrap().recipient(), legacy_receiver);
            reply.address.clear();
            prop_assert_eq!(decode(reply.clone()).unwrap().recipient(), legacy_receiver);
            let other_request = HashSet::from([pq_receiver]);
            prop_assert!(decode_utxo(&TEST_NETWORK, (), &other_request, height, reply).is_none());
        }
    }
}
