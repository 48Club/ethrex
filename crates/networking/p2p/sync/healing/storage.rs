use crate::{
    metrics::{CurrentStepValue, METRICS},
    peer_handler::PeerHandler,
    peer_table::PeerTableServerProtocol as _,
    rlpx::{
        p2p::SNAP1_ONLY_CAPABILITIES,
        snap::{GetTrieNodes, TrieNodes},
    },
    snap::{
        RequestStorageTrieNodesError,
        client::request_storage_trienodes_with_timeout,
        constants::{
            HEALING_QUEUE_SOFT_LIMIT, MAX_IN_FLIGHT_REQUESTS, SHOW_PROGRESS_INTERVAL_DURATION,
            STORAGE_BATCH_SIZE,
        },
        telemetry::SNAP_TELEMETRY,
    },
    sync::{AccountStorageRoots, SyncError},
    utils::current_unix_time,
};

use bytes::Bytes;
use ethrex_common::{H256, types::AccountState};
use ethrex_crypto::NativeCrypto;
use ethrex_rlp::{decode::RLPDecode, encode::RLPEncode, error::RLPDecodeError};
use ethrex_storage::{Store, error::StoreError};
use ethrex_trie::{EMPTY_TRIE_HASH, Nibbles, Node};
use rand::random;
use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use std::{
    cmp::Ordering as CmpOrdering,
    collections::{BinaryHeap, HashMap, HashSet},
    sync::atomic::Ordering,
    time::Instant,
};
use tokio::{sync::mpsc::error::TryRecvError, task::JoinSet};
use tokio::{
    sync::mpsc::{Sender, error::TrySendError},
    task::yield_now,
};
use tracing::{debug, info, trace, warn};

/// This struct stores the metadata we need when we request a node
#[derive(Debug, Clone)]
pub struct NodeResponse {
    /// Who is this node
    node: Node,
    /// What did we ask for
    node_request: NodeRequest,
}

/// This struct stores the metadata we need when we store a node in the memory bank before storing
#[derive(Debug, Clone)]
pub struct StorageHealingQueueEntry {
    /// What this node is
    node_response: NodeResponse,
    /// How many missing children this node has
    /// if this number is 0, it should be flushed to the db, not stored in memory
    pending_children_count: usize,
}

/// The healing queue key represents the account path and the storage path
type StorageHealingQueueKey = (Nibbles, Nibbles);

pub type StorageHealingQueue = HashMap<StorageHealingQueueKey, StorageHealingQueueEntry>;

#[derive(Debug, Clone)]
pub struct InflightRequest {
    requests: Vec<NodeRequest>,
    peer_id: H256,
    started_at: Instant,
}

#[derive(Debug, Clone)]
pub struct StorageHealer {
    last_update: Instant,
    /// Fast-lane download queue: initial root checks (`depth == 0`) and lightweight delta
    /// contracts (`<= FAST_CONTRACT_NODE_THRESHOLD` missing nodes).
    download_queue: BinaryHeap<DepthOrderedRequest>,
    /// Medium-lane download queue: medium contracts (`FAST_CONTRACT_NODE_THRESHOLD < expanded <=
    /// MEGA_CONTRACT_NODE_THRESHOLD` missing nodes), prioritized ahead of mega-contracts so
    /// thousand-node contracts finish within the current pivot instead of starving behind
    /// million-node contracts.
    medium_download_queue: BinaryHeap<DepthOrderedRequest>,
    /// Heavy-lane download queue: missing nodes belonging to mega-contracts that expanded past
    /// `MEGA_CONTRACT_NODE_THRESHOLD` in the current pass.
    heavy_download_queue: BinaryHeap<DepthOrderedRequest>,
    /// Per-account count of missing trie nodes expanded during this pass (present from initial
    /// root enqueue until root commit or parking).
    expanded_per_account: HashMap<Nibbles, usize>,
    /// Set of currently open mega-contracts (`expanded > MEGA_CONTRACT_NODE_THRESHOLD`) whose root
    /// has not yet committed in this pass (bounded to `MAX_CONCURRENT_MEGA_CONTRACTS`).
    active_mega_accounts: HashSet<Nibbles>,
    /// Excess mega-contracts parked for the remainder of this pivot once `active_mega_accounts`
    /// reaches `MAX_CONCURRENT_MEGA_CONTRACTS`, keeping `heavy_download_queue` focused while the
    /// Fast/Medium sweep continues uninterrupted.
    parked_mega_accounts: HashSet<Nibbles>,
    /// Accounts whose storage root already committed during this pass (awaiting or completed async
    /// `db_joinset` RocksDB flush), preventing duplicate re-seeding before `db_joinset` retires
    /// them from `healed_accounts` / `mega_healed_accounts`.
    completed_in_pass: HashSet<H256>,
    /// Arc<dyn> to the db, clone freely
    store: Store,
    /// Memory of everything stored
    healing_queue: StorageHealingQueue,
    /// With this we track how many requests are inflight to our peer
    /// This allows us to know if one is wildly out of time
    requests: HashMap<u64, InflightRequest>,
    /// When we ask if we have finished, we check is the staleness
    /// If stale we stop
    staleness_timestamp: u64,
    /// What state tree is our pivot at
    state_root: H256,

    /// Data for analytics
    maximum_length_seen: usize,
    leafs_healed: usize,
    roots_healed: usize,
    succesful_downloads: usize,
    failed_downloads: usize,
    empty_count: usize,
    disconnected_count: usize,
    /// Count of loop iterations where dispatch was skipped because
    /// `healing_queue.len() >= HEALING_QUEUE_SOFT_LIMIT`. Reset every
    /// progress interval — the logged value is a per-interval rate, not a
    /// cumulative total.
    backpressure_stalls: usize,
}

/// This struct stores the metadata we need when we request a node
#[derive(Debug, Clone, Default)]
pub struct NodeRequest {
    /// What account this belongs too (so what is the storage tree)
    acc_path: Nibbles,
    /// Where in the tree is this node located
    storage_path: Nibbles,
    /// What node needs this node
    parent: Nibbles,
    /// What hash was requested. We use this for validation
    hash: H256,
}

/// `NodeRequest` ordered by `storage_path` depth, deepest first.
///
/// Used inside a `BinaryHeap` (max-heap) so the dispatcher pops the deepest
/// pending node available. Depth-first draining is what shrinks `healing_queue`
/// fastest: committing a leaf cascades up through its ancestors via
/// `commit_node`, freeing pending parents. Shallow-first would instead keep
/// expanding the frontier and grow the queue without bound.
#[derive(Debug, Clone)]
struct DepthOrderedRequest(NodeRequest);

/// Post-order leftmost-subtree DFS comparator on nibble paths (isomorphic to reverse
/// lexicographical order over `{0..=15, EOS=16}`):
/// - Between two paths that diverge at nibble `i`, the smaller nibble (`0` before `1..=15`) pops
///   FIRST, draining and cascade-committing 100% of subtree `"00..."` to RocksDB before expanding
///   sibling subtrees `"01..."`, `"1..."`, etc.
/// - When one path is a prefix of the other, the deeper path (`nibble < EOS=16`) pops FIRST.
#[inline]
fn trie_dfs_cmp(a: &[u8], b: &[u8]) -> CmpOrdering {
    for (&na, &nb) in a.iter().zip(b.iter()) {
        if na != nb {
            return nb.cmp(&na);
        }
    }
    a.len().cmp(&b.len())
}

impl PartialEq for DepthOrderedRequest {
    fn eq(&self, other: &Self) -> bool {
        self.0.acc_path.as_ref() == other.0.acc_path.as_ref()
            && self.0.storage_path.as_ref() == other.0.storage_path.as_ref()
    }
}

impl Eq for DepthOrderedRequest {}

impl PartialOrd for DepthOrderedRequest {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for DepthOrderedRequest {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        other
            .0
            .acc_path
            .as_ref()
            .cmp(self.0.acc_path.as_ref())
            .then_with(|| trie_dfs_cmp(self.0.storage_path.as_ref(), other.0.storage_path.as_ref()))
    }
}

/// This algorithm 'heals' the storage trie. That is to say, it downloads data until all accounts have the storage indicated
/// by the storage root in their account state
/// We receive a list of the counts that we want to save, we heal by chunks of accounts.
/// We assume these accounts are not empty hash tries, but may or may not have their
/// Algorithmic rules:
/// Target number of concurrently active Fast/Medium contracts (`<= MEGA_CONTRACT_NODE_THRESHOLD`
/// expanded nodes) kept in flight so newly modified 1-to-10-slot contracts sweep at thousands of
/// contracts per second without ever backing up behind mega-contracts.
const MAX_ACTIVE_FAST_MEDIUM_CONTRACTS: usize = 256;

/// Maximum concurrently pinned mega-contracts (`> MEGA_CONTRACT_NODE_THRESHOLD` expanded nodes)
/// drilled across consecutive pivots until completion. Any 3rd+ mega-contract discovered mid-pivot
/// is recorded in `AccountStorageRoots::mega_healed_accounts` and parked for later pivots so hot
/// mega-contracts (e.g. BEP-20 USDT) finish in 1–2 consecutive pivots instead of decaying across
/// multi-hour ring rotations.
const MAX_CONCURRENT_MEGA_CONTRACTS: usize = 2;

/// Cap total `healed_accounts` inspected per `get_initial_downloads_batch` call so pruning tens of
/// thousands of EOA / already-complete entries stays sub-second.
const MAX_INSPECTED_PER_HEAL_WAVE: usize = 4_096;

/// Missing-node threshold separating the Fast lane (`<= 128` nodes) from the Medium lane.
const FAST_CONTRACT_NODE_THRESHOLD: usize = 128;

/// Missing-node threshold separating the Medium lane (`<= 4_096` nodes) from the Mega/Heavy lane.
const MEGA_CONTRACT_NODE_THRESHOLD: usize = 4_096;

/// Maximum ready `TrieNodes` responses drained and child-checked together in one Rayon parallel
/// batch per event-loop turn.
const MAX_RESPONSES_PER_DRAIN_BATCH: usize = 32;

/// Periodic RocksDB flush cadence during storage healing so completed roots, subtrees, and healed
/// leaves are durably committed frequently inside fast-block pivot windows (e.g. BSC 50s).
const STORAGE_HEAL_WRITE_FLUSH_NODES: usize = 10_000;

/// - If a nodehash is present in the db, it and all of its children are present in the db
/// - If we are missing a node, we queue to download them.
/// - When a node is downloaded:
///    - if it has no missing children, we store it in the db
///    - if the node has missing children, we store it in our healing_queue, which is preserved between calls
#[allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::expect_used,
    clippy::too_many_arguments
)]
pub async fn heal_storage_trie_with_barrier(
    state_root: H256,
    storage_accounts: &mut AccountStorageRoots,
    peers: &mut PeerHandler,
    store: Store,
    healing_queue: StorageHealingQueue,
    staleness_timestamp: u64,
    global_leafs_healed: &mut u64,
    cycle_barrier: Option<std::sync::Arc<tokio::sync::RwLock<()>>>,
) -> Result<bool, SyncError> {
    let mut cursor = H256::zero();
    heal_storage_trie_with_cursor(
        state_root,
        storage_accounts,
        peers,
        store,
        healing_queue,
        staleness_timestamp,
        global_leafs_healed,
        cycle_barrier,
        &mut cursor,
    )
    .await
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::expect_used,
    clippy::too_many_arguments
)]
pub async fn heal_storage_trie_with_cursor(
    state_root: H256,
    storage_accounts: &mut AccountStorageRoots,
    peers: &mut PeerHandler,
    store: Store,
    healing_queue: StorageHealingQueue,
    staleness_timestamp: u64,
    global_leafs_healed: &mut u64,
    cycle_barrier: Option<std::sync::Arc<tokio::sync::RwLock<()>>>,
    heal_cursor: &mut H256,
) -> Result<bool, SyncError> {
    METRICS.current_step.set(CurrentStepValue::HealingStorage);
    let mut ordered_ring =
        build_rotated_healed_ring(&storage_accounts.healed_accounts, *heal_cursor);
    let mut ring_idx: usize = 0;
    let mut expanded_per_account = HashMap::new();
    let mut active_mega_accounts = HashSet::new();
    let parked_mega_accounts = HashSet::new();
    let completed_in_pass = HashSet::new();
    let mut heavy_download_queue = BinaryHeap::new();
    seed_pinned_mega_contracts(
        &store,
        state_root,
        staleness_timestamp,
        storage_accounts,
        &mut expanded_per_account,
        &mut active_mega_accounts,
        &parked_mega_accounts,
        &completed_in_pass,
        &mut heavy_download_queue,
    );
    let download_queue = get_initial_downloads_batch(
        &store,
        state_root,
        staleness_timestamp,
        storage_accounts,
        &ordered_ring,
        &mut ring_idx,
        heal_cursor,
        &mut expanded_per_account,
        &parked_mega_accounts,
        &completed_in_pass,
        MAX_ACTIVE_FAST_MEDIUM_CONTRACTS,
    );
    debug!(
        initial_accounts_count = download_queue.len(),
        pinned_mega_count = active_mega_accounts.len(),
        remaining_healed_accounts = storage_accounts.healed_accounts.len(),
        "Started Storage Healing",
    );
    let mut state = StorageHealer {
        last_update: Instant::now(),
        download_queue,
        medium_download_queue: BinaryHeap::new(),
        heavy_download_queue,
        expanded_per_account,
        active_mega_accounts,
        parked_mega_accounts,
        completed_in_pass,
        store,
        healing_queue,
        requests: HashMap::new(),
        staleness_timestamp,
        state_root,
        maximum_length_seen: Default::default(),
        leafs_healed: Default::default(),
        roots_healed: Default::default(),
        succesful_downloads: Default::default(),
        failed_downloads: Default::default(),
        empty_count: Default::default(),
        disconnected_count: Default::default(),
        backpressure_stalls: Default::default(),
    };

    // With this we track what's going on with the tasks in flight
    // Only really relevant right now for debugging purposes.
    // TODO: think if this is a better way to receiver the data
    // Not in the state because it's not clonable
    let mut requests_task_joinset: JoinSet<
        Result<u64, TrySendError<Result<TrieNodes, RequestStorageTrieNodesError>>>,
    > = JoinSet::new();

    let mut nodes_to_write: HashMap<H256, Vec<(Nibbles, Node)>> = HashMap::new();
    let mut completed_roots_pending_flush: Vec<(H256, H256)> = Vec::new();
    let mut db_joinset: tokio::task::JoinSet<Result<Vec<(H256, H256)>, SyncError>> =
        tokio::task::JoinSet::new();

    // channel to send the tasks to the peers
    let (task_sender, mut task_receiver) =
        tokio::sync::mpsc::channel::<Result<TrieNodes, RequestStorageTrieNodesError>>(1000);

    let mut logged_no_free_peers_count = 0;
    let mut dispatch_seq: u64 = 0;
    let mut pending_recv: Option<Result<TrieNodes, RequestStorageTrieNodesError>> = None;

    loop {
        yield_now().await;
        if state.last_update.elapsed() >= SHOW_PROGRESS_INTERVAL_DURATION {
            METRICS
                .global_storage_tries_leafs_healed
                .store(*global_leafs_healed, Ordering::Relaxed);
            METRICS
                .healing_empty_try_recv
                .store(state.empty_count as u64, Ordering::Relaxed);
            state.last_update = Instant::now();
            let snap_peer_count = peers
                .peer_table
                .peer_count_by_capabilities(SNAP1_ONLY_CAPABILITIES.to_vec())
                .await
                .unwrap_or(0);
            info!(
                snap_peer_count,
                inflight_requests = state.requests.len(),
                active_accounts = state.expanded_per_account.len(),
                active_mega = state.active_mega_accounts.len(),
                known_mega = storage_accounts.mega_healed_accounts.len(),
                download_queue_len = state.download_queue.len(),
                medium_queue_len = state.medium_download_queue.len(),
                heavy_queue_len = state.heavy_download_queue.len(),
                healing_queue_len = state.healing_queue.len(),
                leaves_healed = state.leafs_healed,
                global_leaves_healed = *global_leafs_healed,
                roots_healed = state.roots_healed,
                remaining_healed_accounts = storage_accounts.healed_accounts.len(),
                "Snap storage healing progress",
            );
            debug!(
                snap_peer_count,
                inflight_requests = state.requests.len(),
                download_queue_len = state.download_queue.len(),
                medium_queue_len = state.medium_download_queue.len(),
                heavy_queue_len = state.heavy_download_queue.len(),
                healing_queue_len = state.healing_queue.len(),
                backpressure_stalls = state.backpressure_stalls,
                maximum_depth = state.maximum_length_seen,
                leaves_healed = state.leafs_healed,
                global_leaves_healed = global_leafs_healed,
                roots_healed = state.roots_healed,
                succesful_downloads = state.succesful_downloads,
                succesful_downloads_percentage = state.succesful_downloads as f64
                    / (state.succesful_downloads as f64 + state.failed_downloads as f64),
                empty_count = state.empty_count,
                disconnected_count = state.disconnected_count,
                "We are storage healing",
            );
            state.succesful_downloads = 0;
            state.failed_downloads = 0;
            state.empty_count = 0;
            state.disconnected_count = 0;
            state.backpressure_stalls = 0;
        }

        // Step 1: Drain ready peer responses and parallelize RocksDB child lookups via Rayon.
        let mut ready_messages = Vec::new();
        if let Some(first) = pending_recv.take() {
            ready_messages.push(first);
        }
        while ready_messages.len() < MAX_RESPONSES_PER_DRAIN_BATCH {
            match task_receiver.try_recv() {
                Ok(msg) => ready_messages.push(msg),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    state.disconnected_count += 1;
                    break;
                }
            }
        }
        let drained_any = !ready_messages.is_empty();
        if drained_any {
            let mut combined_nodes: Vec<NodeResponse> = Vec::new();
            for trie_nodes_result in ready_messages {
                match trie_nodes_result {
                    Ok(trie_nodes) => {
                        if let Some(nodes_from_peer) = zip_requeue_node_responses_score_peer(
                            &mut state.requests,
                            peers,
                            &mut state.download_queue,
                            &mut state.medium_download_queue,
                            &mut state.heavy_download_queue,
                            &state.expanded_per_account,
                            &state.parked_mega_accounts,
                            &trie_nodes,
                            &mut state.succesful_downloads,
                            &mut state.failed_downloads,
                        )
                        .await?
                        {
                            combined_nodes.extend(nodes_from_peer);
                        }
                    }
                    Err(RequestStorageTrieNodesError {
                        request_id,
                        source: _err,
                    }) => {
                        let inflight_request = state
                            .requests
                            .remove(&request_id)
                            .expect("request disappeared");
                        state.failed_downloads += 1;
                        let peer_id = inflight_request.peer_id;
                        requeue_requests_by_lane(
                            inflight_request.requests,
                            &mut state.download_queue,
                            &mut state.medium_download_queue,
                            &mut state.heavy_download_queue,
                            &state.expanded_per_account,
                            &state.parked_mega_accounts,
                        );
                        peers.snap_scheduler.record_timeout_or_empty(
                            peer_id,
                            inflight_request.started_at.elapsed(),
                            Instant::now(),
                        );
                        peers.peer_table.record_failure(peer_id)?;
                    }
                }
            }
            if !combined_nodes.is_empty() {
                process_node_responses(
                    &combined_nodes,
                    &mut state.download_queue,
                    &mut state.medium_download_queue,
                    &mut state.heavy_download_queue,
                    &mut state.expanded_per_account,
                    &mut state.active_mega_accounts,
                    &mut state.parked_mega_accounts,
                    &mut state.completed_in_pass,
                    &mut storage_accounts.mega_healed_accounts,
                    &state.store,
                    &mut state.healing_queue,
                    &mut state.leafs_healed,
                    global_leafs_healed,
                    &mut state.roots_healed,
                    &mut state.maximum_length_seen,
                    &mut nodes_to_write,
                    &mut completed_roots_pending_flush,
                )
                .expect("We shouldn't be getting store errors");
            }
        }

        while requests_task_joinset.try_join_next().is_some() {}

        let fast_lane_empty = state.download_queue.is_empty();
        let all_queues_empty = fast_lane_empty
            && state.medium_download_queue.is_empty()
            && state.heavy_download_queue.is_empty();
        let all_drained = state.requests.is_empty() && all_queues_empty;
        let is_stale = current_unix_time() > state.staleness_timestamp;

        if nodes_to_write.values().map(Vec::len).sum::<usize>() > STORAGE_HEAL_WRITE_FLUSH_NODES
            || (!completed_roots_pending_flush.is_empty() && fast_lane_empty)
            || all_drained
            || is_stale
        {
            let to_write: Vec<_> = nodes_to_write.drain().collect();
            let roots_in_batch: Vec<(H256, H256)> =
                std::mem::take(&mut completed_roots_pending_flush);
            let store = state.store.clone();
            // NOTE: we keep only a single task in the background to avoid out of order deletes
            if let Some(result) = db_joinset.join_next().await {
                for (acct, root) in result?? {
                    storage_accounts.healed_accounts.remove(&acct);
                    storage_accounts.incomplete_bulk_accounts.remove(&acct);
                    storage_accounts.mega_healed_accounts.remove(&acct);
                    storage_accounts.verified_storage_roots.insert(acct, root);
                }
            }
            if !to_write.is_empty() || !roots_in_batch.is_empty() {
                let write_guard = match &cycle_barrier {
                    Some(b) => Some(b.clone().read_owned().await),
                    None => None,
                };
                db_joinset.spawn_blocking(move || -> Result<Vec<(H256, H256)>, SyncError> {
                    let _guard = write_guard;
                    if !to_write.is_empty() {
                        let mut encoded_to_write = vec![];
                        let mut persisted_leaves: u64 = 0;
                        for (hashed_account, nodes) in to_write {
                            let mut account_nodes = vec![];
                            for (path, node) in nodes {
                                if matches!(node, Node::Leaf(_)) {
                                    persisted_leaves += 1;
                                }
                                for i in 0..path.len() {
                                    account_nodes.push((path.slice(0, i), vec![]));
                                }
                                account_nodes.push((path, node.encode_to_vec()));
                            }
                            encoded_to_write.push((hashed_account, account_nodes));
                        }
                        let write_start = Instant::now();
                        spawned_rt::tasks::block_on(
                            store.write_storage_trie_nodes_batch(encoded_to_write),
                        )?;
                        SNAP_TELEMETRY.record_disk_write(write_start.elapsed());
                        SNAP_TELEMETRY.record_persisted_slots(persisted_leaves);
                    }
                    Ok(roots_in_batch)
                });
            }
        }

        // Step 2a: Immediately fill any freed pinned mega-contract slot (`< MAX_CONCURRENT_MEGA_CONTRACTS`)
        // in deterministic `BTreeSet` order so mega-contracts drill continuously to completion.
        if state.active_mega_accounts.len() < MAX_CONCURRENT_MEGA_CONTRACTS
            && !storage_accounts.mega_healed_accounts.is_empty()
            && !is_stale
            && state.healing_queue.len() < HEALING_QUEUE_SOFT_LIMIT / 2
        {
            seed_pinned_mega_contracts(
                &state.store,
                state.state_root,
                state.staleness_timestamp,
                storage_accounts,
                &mut state.expanded_per_account,
                &mut state.active_mega_accounts,
                &state.parked_mega_accounts,
                &state.completed_in_pass,
                &mut state.heavy_download_queue,
            );
        }

        // Step 2b: Keep up to `MAX_ACTIVE_FAST_MEDIUM_CONTRACTS` Fast/Medium contracts sweeping
        // WITHOUT pausing on `active_mega_accounts` (any excess mega-contract encountered is
        // recorded in `mega_healed_accounts` and parked cleanly for later pivots).
        let non_mega_active = state
            .expanded_per_account
            .len()
            .saturating_sub(state.active_mega_accounts.len());
        if non_mega_active < MAX_ACTIVE_FAST_MEDIUM_CONTRACTS / 2
            && ring_idx < ordered_ring.len()
            && !is_stale
            && state.healing_queue.len() < HEALING_QUEUE_SOFT_LIMIT / 2
        {
            let want = MAX_ACTIVE_FAST_MEDIUM_CONTRACTS.saturating_sub(non_mega_active);
            let next_batch = get_initial_downloads_batch(
                &state.store,
                state.state_root,
                state.staleness_timestamp,
                storage_accounts,
                &ordered_ring,
                &mut ring_idx,
                heal_cursor,
                &mut state.expanded_per_account,
                &state.parked_mega_accounts,
                &state.completed_in_pass,
                want,
            );
            state.download_queue.extend(next_batch);
        }

        if state.requests.is_empty()
            && state.download_queue.is_empty()
            && state.medium_download_queue.is_empty()
            && state.heavy_download_queue.is_empty()
            && !is_stale
        {
            state.expanded_per_account.clear();
            state.active_mega_accounts.clear();
            state.parked_mega_accounts.clear();
            while let Some(result) = db_joinset.join_next().await {
                for (acct, root) in result?? {
                    storage_accounts.healed_accounts.remove(&acct);
                    storage_accounts.incomplete_bulk_accounts.remove(&acct);
                    storage_accounts.mega_healed_accounts.remove(&acct);
                    storage_accounts.verified_storage_roots.insert(acct, root);
                }
            }
            seed_pinned_mega_contracts(
                &state.store,
                state.state_root,
                state.staleness_timestamp,
                storage_accounts,
                &mut state.expanded_per_account,
                &mut state.active_mega_accounts,
                &state.parked_mega_accounts,
                &state.completed_in_pass,
                &mut state.heavy_download_queue,
            );
            if ring_idx < ordered_ring.len() {
                state.download_queue = get_initial_downloads_batch(
                    &state.store,
                    state.state_root,
                    state.staleness_timestamp,
                    storage_accounts,
                    &ordered_ring,
                    &mut ring_idx,
                    heal_cursor,
                    &mut state.expanded_per_account,
                    &state.parked_mega_accounts,
                    &state.completed_in_pass,
                    MAX_ACTIVE_FAST_MEDIUM_CONTRACTS,
                );
            }
            if !state.download_queue.is_empty()
                || !state.heavy_download_queue.is_empty()
                || ring_idx < ordered_ring.len()
            {
                continue;
            }
            if !storage_accounts.healed_accounts.is_empty() {
                ordered_ring =
                    build_rotated_healed_ring(&storage_accounts.healed_accounts, *heal_cursor);
                ring_idx = 0;
                seed_pinned_mega_contracts(
                    &state.store,
                    state.state_root,
                    state.staleness_timestamp,
                    storage_accounts,
                    &mut state.expanded_per_account,
                    &mut state.active_mega_accounts,
                    &state.parked_mega_accounts,
                    &state.completed_in_pass,
                    &mut state.heavy_download_queue,
                );
                let retry_batch = get_initial_downloads_batch(
                    &state.store,
                    state.state_root,
                    state.staleness_timestamp,
                    storage_accounts,
                    &ordered_ring,
                    &mut ring_idx,
                    heal_cursor,
                    &mut state.expanded_per_account,
                    &state.parked_mega_accounts,
                    &state.completed_in_pass,
                    MAX_ACTIVE_FAST_MEDIUM_CONTRACTS,
                );
                if !retry_batch.is_empty()
                    || !state.heavy_download_queue.is_empty()
                    || ring_idx < ordered_ring.len()
                {
                    state.download_queue = retry_batch;
                    continue;
                }
            }
            return Ok(storage_accounts.healed_accounts.is_empty());
        }

        if is_stale {
            while let Some(result) = db_joinset.join_next().await {
                for (acct, root) in result?? {
                    storage_accounts.healed_accounts.remove(&acct);
                    storage_accounts.incomplete_bulk_accounts.remove(&acct);
                    storage_accounts.mega_healed_accounts.remove(&acct);
                    storage_accounts.verified_storage_roots.insert(acct, root);
                }
            }
            state.healing_queue = HashMap::new();
            return Ok(false);
        }

        // Step 3: Saturate all eligible snap peers up to `MAX_IN_FLIGHT_REQUESTS`.
        let mut dispatched_any = false;
        if state.healing_queue.len() < HEALING_QUEUE_SOFT_LIMIT || state.requests.is_empty() {
            while (state.requests.len() as u32) < MAX_IN_FLIGHT_REQUESTS {
                let total_q = state
                    .download_queue
                    .len()
                    .saturating_add(state.medium_download_queue.len())
                    .saturating_add(state.heavy_download_queue.len());
                if total_q == 0 {
                    break;
                }
                if state.healing_queue.len() >= HEALING_QUEUE_SOFT_LIMIT
                    && !state.requests.is_empty()
                {
                    state.backpressure_stalls += 1;
                    break;
                }
                let prefer_heavy_for_backpressure = state.healing_queue.len()
                    >= HEALING_QUEUE_SOFT_LIMIT / 2
                    && (!state.heavy_download_queue.is_empty()
                        || !state.medium_download_queue.is_empty());
                let interleave_heavy = (dispatch_seq & 1) == 0;
                if !ask_peers_for_nodes(
                    &mut state.download_queue,
                    &mut state.medium_download_queue,
                    &mut state.heavy_download_queue,
                    prefer_heavy_for_backpressure,
                    interleave_heavy,
                    &mut state.requests,
                    &mut requests_task_joinset,
                    peers,
                    state.state_root,
                    &task_sender,
                    &mut logged_no_free_peers_count,
                )
                .await
                {
                    break;
                }
                dispatch_seq = dispatch_seq.wrapping_add(1);
                dispatched_any = true;
            }
        } else {
            state.backpressure_stalls += 1;
        }

        // Step 4: Reactive wakeup as soon as any in-flight request completes (zero 10ms polling
        // delay when peers are actively serving).
        if !drained_any && !dispatched_any {
            if !state.requests.is_empty() {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(10),
                    task_receiver.recv(),
                )
                .await
                {
                    Ok(Some(msg)) => {
                        pending_recv = Some(msg);
                    }
                    Ok(None) => {
                        state.disconnected_count += 1;
                    }
                    Err(_) => {
                        state.empty_count += 1;
                    }
                }
            } else {
                let wait_start = Instant::now();
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                SNAP_TELEMETRY.record_wait_peer(wait_start.elapsed());
            }
        }
    }
}

fn requeue_requests_by_lane(
    reqs: impl IntoIterator<Item = NodeRequest>,
    fast_queue: &mut BinaryHeap<DepthOrderedRequest>,
    medium_queue: &mut BinaryHeap<DepthOrderedRequest>,
    heavy_queue: &mut BinaryHeap<DepthOrderedRequest>,
    expanded_per_account: &HashMap<Nibbles, usize>,
    parked_mega_accounts: &HashSet<Nibbles>,
) {
    for req in reqs {
        if parked_mega_accounts.contains(&req.acc_path) {
            continue;
        }
        let expanded = expanded_per_account
            .get(&req.acc_path)
            .copied()
            .unwrap_or(0);
        if expanded > MEGA_CONTRACT_NODE_THRESHOLD {
            heavy_queue.push(DepthOrderedRequest(req));
        } else if expanded > FAST_CONTRACT_NODE_THRESHOLD {
            medium_queue.push(DepthOrderedRequest(req));
        } else {
            fast_queue.push(DepthOrderedRequest(req));
        }
    }
}

/// Dispatches one adaptive batch of storage trie node requests to the best eligible snap peer.
/// Returns `true` if a batch was dispatched, or `false` if no eligible peer slot is currently free.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::too_many_arguments
)]
async fn ask_peers_for_nodes(
    download_queue: &mut BinaryHeap<DepthOrderedRequest>,
    medium_download_queue: &mut BinaryHeap<DepthOrderedRequest>,
    heavy_download_queue: &mut BinaryHeap<DepthOrderedRequest>,
    prefer_heavy: bool,
    interleave_heavy: bool,
    requests: &mut HashMap<u64, InflightRequest>,
    requests_task_joinset: &mut JoinSet<
        Result<u64, TrySendError<Result<TrieNodes, RequestStorageTrieNodesError>>>,
    >,
    peers: &mut PeerHandler,
    state_root: H256,
    task_sender: &Sender<Result<TrieNodes, RequestStorageTrieNodesError>>,
    logged_no_free_peers_count: &mut u32,
) -> bool {
    let total_queued = download_queue
        .len()
        .saturating_add(medium_download_queue.len())
        .saturating_add(heavy_download_queue.len());
    if (requests.len() as u32) >= MAX_IN_FLIGHT_REQUESTS || total_queued == 0 {
        return false;
    }
    let Some((peer_id, connection, permit, tuning, sched_guard)) = peers
        .select_snap_peer(&SNAP1_ONLY_CAPABILITIES)
        .await
        .inspect_err(|err| debug!(?err, "Error requesting a peer to perform storage healing"))
        .unwrap_or(None)
    else {
        if *logged_no_free_peers_count == 0 {
            trace!("We are missing peers in heal_storage_trie");
            *logged_no_free_peers_count = 1000;
        }
        *logged_no_free_peers_count -= 1;
        return false;
    };
    let batch_size = tuning.storage_batch_size.min(STORAGE_BATCH_SIZE);
    let mut download_chunk: Vec<NodeRequest> = Vec::with_capacity(batch_size.min(total_queued));
    let (first_q, second_q, third_q) = if prefer_heavy {
        (heavy_download_queue, medium_download_queue, download_queue)
    } else if interleave_heavy {
        (download_queue, heavy_download_queue, medium_download_queue)
    } else {
        (download_queue, medium_download_queue, heavy_download_queue)
    };
    while download_chunk.len() < batch_size {
        if let Some(DepthOrderedRequest(req)) = first_q.pop() {
            download_chunk.push(req);
        } else if let Some(DepthOrderedRequest(req)) = second_q.pop() {
            download_chunk.push(req);
        } else if let Some(DepthOrderedRequest(req)) = third_q.pop() {
            download_chunk.push(req);
        } else {
            break;
        }
    }
    if download_chunk.is_empty() {
        return false;
    }
    let req_id: u64 = random();
    let (paths, inflight_requests_data) = create_node_requests(download_chunk);
    requests.insert(
        req_id,
        InflightRequest {
            requests: inflight_requests_data,
            peer_id,
            started_at: Instant::now(),
        },
    );
    let gtn = GetTrieNodes {
        id: req_id,
        root_hash: state_root,
        paths,
        bytes: tuning.response_bytes,
    };

    let tx = task_sender.clone();

    requests_task_joinset.spawn(async move {
        let req_id = gtn.id;
        let response =
            request_storage_trienodes_with_timeout(connection, permit, gtn, tuning.timeout).await;
        drop(sched_guard);
        tx.try_send(response)
            .inspect_err(|err| debug!(error=?err, "Failed to send state trie nodes response"))?;
        Ok(req_id)
    });
    true
}

fn create_node_requests(node_requests: Vec<NodeRequest>) -> (Vec<Vec<Bytes>>, Vec<NodeRequest>) {
    let mut mapped_requests: HashMap<Nibbles, Vec<NodeRequest>> = HashMap::new();

    for request in node_requests {
        mapped_requests
            .entry(request.acc_path.clone())
            .or_default()
            .push(request);
    }

    let mut inflight_request: Vec<NodeRequest> = Vec::new();

    let result: Vec<Vec<Bytes>> = mapped_requests
        .into_iter()
        .map(|(acc_path, request_vec)| {
            let response = [
                vec![Bytes::from(acc_path.to_bytes())],
                request_vec
                    .iter()
                    .map(|node_req| Bytes::from(node_req.storage_path.encode_compact()))
                    .collect(),
            ]
            .concat();
            inflight_request.extend(request_vec);
            response
        })
        .collect();

    (result, inflight_request)
}

#[allow(clippy::arithmetic_side_effects, clippy::too_many_arguments)]
async fn zip_requeue_node_responses_score_peer(
    requests: &mut HashMap<u64, InflightRequest>,
    peer_handler: &mut PeerHandler,
    download_queue: &mut BinaryHeap<DepthOrderedRequest>,
    medium_download_queue: &mut BinaryHeap<DepthOrderedRequest>,
    heavy_download_queue: &mut BinaryHeap<DepthOrderedRequest>,
    expanded_per_account: &HashMap<Nibbles, usize>,
    parked_mega_accounts: &HashSet<Nibbles>,
    trie_nodes: &TrieNodes,
    succesful_downloads: &mut usize,
    failed_downloads: &mut usize,
) -> Result<Option<Vec<NodeResponse>>, SyncError> {
    trace!(
        trie_response_len=?trie_nodes.nodes.len(),
        "We are processing the nodes",
    );
    let Some(request) = requests.remove(&trie_nodes.id) else {
        debug!(
            ?trie_nodes,
            "No matching request found for received response"
        );
        return Ok(None);
    };

    let rtt = request.started_at.elapsed();
    let nodes_size = trie_nodes.nodes.len();
    if nodes_size == 0 {
        *failed_downloads += 1;
        peer_handler
            .snap_scheduler
            .record_timeout_or_empty(request.peer_id, rtt, Instant::now());
        peer_handler.peer_table.record_failure(request.peer_id)?;

        requeue_requests_by_lane(
            request.requests,
            download_queue,
            medium_download_queue,
            heavy_download_queue,
            expanded_per_account,
            parked_mega_accounts,
        );
        return Ok(None);
    }

    if request.requests.len() < nodes_size {
        warn!(
            peer = ?request.peer_id,
            requested = request.requests.len(),
            received = nodes_size,
            "Peer responded with more trie nodes than requested"
        );
        *failed_downloads += 1;
        peer_handler
            .snap_scheduler
            .record_invalid_proof(request.peer_id, Instant::now());
        peer_handler
            .peer_table
            .record_critical_failure(request.peer_id)?;
        requeue_requests_by_lane(
            request.requests,
            download_queue,
            medium_download_queue,
            heavy_download_queue,
            expanded_per_account,
            parked_mega_accounts,
        );
        return Ok(None);
    }

    let verified_bytes = u64::try_from(trie_nodes.nodes.length()).unwrap_or(u64::MAX);
    let verify_start = Instant::now();
    let decoded = request
        .requests
        .iter()
        .zip(trie_nodes.nodes.clone())
        .map(|(node_request, node_bytes)| {
            let node = Node::decode(&node_bytes).inspect_err(|err| {
                trace!(
                    peer=?request.peer_id,
                    ?node_request,
                    error=?err,
                    ?node_bytes,
                    "Decode Failed"
                )
            })?;

            if node.compute_hash(&NativeCrypto).finalize(&NativeCrypto) != node_request.hash {
                trace!(
                    peer=?request.peer_id,
                    ?node_request,
                    ?node_bytes,
                    "Node Hash failed"
                );
                Err(RLPDecodeError::MalformedData)
            } else {
                Ok(NodeResponse {
                    node_request: node_request.clone(),
                    node,
                })
            }
        })
        .collect::<Result<Vec<NodeResponse>, RLPDecodeError>>();
    SNAP_TELEMETRY.record_verify_cpu(verify_start.elapsed());

    if let Ok(nodes) = decoded {
        if request.requests.len() > nodes_size {
            requeue_requests_by_lane(
                request.requests.into_iter().skip(nodes_size),
                download_queue,
                medium_download_queue,
                heavy_download_queue,
                expanded_per_account,
                parked_mega_accounts,
            );
        }
        *succesful_downloads += 1;
        peer_handler.snap_scheduler.record_success(
            request.peer_id,
            verified_bytes,
            rtt,
            Instant::now(),
        );
        SNAP_TELEMETRY.record_verified_network_bytes(verified_bytes);
        peer_handler.peer_table.record_success(request.peer_id)?;
        Ok(Some(nodes))
    } else {
        *failed_downloads += 1;
        peer_handler
            .snap_scheduler
            .record_invalid_proof(request.peer_id, Instant::now());
        peer_handler
            .peer_table
            .record_critical_failure(request.peer_id)?;
        requeue_requests_by_lane(
            request.requests,
            download_queue,
            medium_download_queue,
            heavy_download_queue,
            expanded_per_account,
            parked_mega_accounts,
        );
        Ok(None)
    }
}

#[allow(clippy::arithmetic_side_effects, clippy::too_many_arguments)]
fn process_node_responses(
    node_responses: &[NodeResponse],
    download_queue: &mut BinaryHeap<DepthOrderedRequest>,
    medium_download_queue: &mut BinaryHeap<DepthOrderedRequest>,
    heavy_download_queue: &mut BinaryHeap<DepthOrderedRequest>,
    expanded_per_account: &mut HashMap<Nibbles, usize>,
    active_mega_accounts: &mut HashSet<Nibbles>,
    parked_mega_accounts: &mut HashSet<Nibbles>,
    completed_in_pass: &mut HashSet<H256>,
    mega_healed_accounts: &mut std::collections::BTreeSet<H256>,
    store: &Store,
    healing_queue: &mut StorageHealingQueue,
    leafs_healed: &mut usize,
    global_leafs_healed: &mut u64,
    roots_healed: &mut usize,
    maximum_length_seen: &mut usize,
    to_write: &mut HashMap<H256, Vec<(Nibbles, Node)>>,
    completed_roots: &mut Vec<(H256, H256)>,
) -> Result<(), StoreError> {
    let active_responses: Vec<&NodeResponse> = node_responses
        .iter()
        .filter(|nr| !parked_mega_accounts.contains(&nr.node_request.acc_path))
        .collect();
    if active_responses.is_empty() {
        return Ok(());
    }

    let resolved_children: Vec<(Vec<NodeRequest>, usize)> = active_responses
        .par_iter()
        .map(|node_response| {
            determine_pending_children(node_response, store).inspect_err(|err| {
                debug!(
                    error=?err,
                    ?node_response,
                    "Error in determine_pending_children"
                )
            })
        })
        .collect::<Result<Vec<_>, StoreError>>()?;

    for (node_response, (pending_children_nibbles, pending_children_count)) in
        active_responses.into_iter().zip(resolved_children)
    {
        if parked_mega_accounts.contains(&node_response.node_request.acc_path) {
            continue;
        }
        trace!(?node_response, "We are processing node response");
        if let Node::Leaf(_) = &node_response.node {
            *leafs_healed += 1;
            *global_leafs_healed += 1;
        }

        *maximum_length_seen = usize::max(
            *maximum_length_seen,
            node_response.node_request.storage_path.len(),
        );

        if pending_children_count == 0 {
            commit_node(
                node_response,
                healing_queue,
                expanded_per_account,
                active_mega_accounts,
                completed_in_pass,
                roots_healed,
                to_write,
                completed_roots,
            )
            .inspect_err(|err| {
                debug!(
                    error=?err,
                    ?node_response,
                    "Error in commit_node"
                )
            })?;
        } else {
            let acc_path = node_response.node_request.acc_path.clone();
            let next_expanded = expanded_per_account
                .get(&acc_path)
                .copied()
                .unwrap_or(0)
                .saturating_add(pending_children_count);
            if next_expanded > MEGA_CONTRACT_NODE_THRESHOLD {
                let hashed_account = H256::from_slice(&acc_path.to_bytes());
                mega_healed_accounts.insert(hashed_account);
                if !active_mega_accounts.contains(&acc_path)
                    && active_mega_accounts.len() >= MAX_CONCURRENT_MEGA_CONTRACTS
                {
                    // Park this excess mega-contract cleanly for a future pivot so `heavy_download_queue`
                    // stays dedicated to the `MAX_CONCURRENT_MEGA_CONTRACTS` pinned mega-contracts
                    // while the Fast/Medium sweep continues without blocking.
                    parked_mega_accounts.insert(acc_path.clone());
                    expanded_per_account.remove(&acc_path);
                    healing_queue.retain(|(k_acc, _), _| k_acc != &acc_path);
                    download_queue.retain(|r| r.0.acc_path != acc_path);
                    medium_download_queue.retain(|r| r.0.acc_path != acc_path);
                    heavy_download_queue.retain(|r| r.0.acc_path != acc_path);
                    continue;
                }
                active_mega_accounts.insert(acc_path.clone());
            }
            expanded_per_account.insert(acc_path.clone(), next_expanded);
            let target_queue = if next_expanded > MEGA_CONTRACT_NODE_THRESHOLD {
                &mut *heavy_download_queue
            } else if next_expanded > FAST_CONTRACT_NODE_THRESHOLD {
                &mut *medium_download_queue
            } else {
                &mut *download_queue
            };
            let key = (acc_path, node_response.node_request.storage_path.clone());
            healing_queue.insert(
                key,
                StorageHealingQueueEntry {
                    node_response: node_response.clone(),
                    pending_children_count,
                },
            );
            target_queue.extend(
                pending_children_nibbles
                    .into_iter()
                    .map(DepthOrderedRequest),
            );
        }
    }

    Ok(())
}

fn build_rotated_healed_ring(healed_accounts: &HashSet<H256>, cursor: H256) -> Vec<H256> {
    let mut ring: Vec<H256> = healed_accounts.iter().copied().collect();
    ring.sort_unstable();
    if !ring.is_empty() {
        let split = ring.partition_point(|h| *h < cursor);
        let rot = split.checked_rem(ring.len()).unwrap_or(0);
        if rot > 0 {
            ring.rotate_left(rot);
        }
    }
    ring
}

enum InitialHealOutcome {
    NeedsDiskCheck(H256, H256),
    RetireEmptyOrVerified(H256, Option<H256>),
}

#[allow(clippy::expect_used, clippy::too_many_arguments)]
fn seed_pinned_mega_contracts(
    store: &Store,
    state_root: H256,
    staleness_timestamp: u64,
    account_paths: &mut AccountStorageRoots,
    expanded_per_account: &mut HashMap<Nibbles, usize>,
    active_mega_accounts: &mut HashSet<Nibbles>,
    parked_mega_accounts: &HashSet<Nibbles>,
    completed_in_pass: &HashSet<H256>,
    heavy_download_queue: &mut BinaryHeap<DepthOrderedRequest>,
) {
    if active_mega_accounts.len() >= MAX_CONCURRENT_MEGA_CONTRACTS
        || account_paths.mega_healed_accounts.is_empty()
        || current_unix_time() > staleness_timestamp
    {
        return;
    }
    account_paths
        .mega_healed_accounts
        .retain(|acc| account_paths.healed_accounts.contains(acc));
    if account_paths.mega_healed_accounts.is_empty() {
        return;
    }

    let trie = store
        .open_locked_state_trie(state_root)
        .expect("We should be able to open the store");
    let candidates: Vec<H256> = account_paths.mega_healed_accounts.iter().copied().collect();
    let mut retired: Vec<(H256, Option<H256>, bool)> = Vec::new();

    for acc in candidates {
        if active_mega_accounts.len() >= MAX_CONCURRENT_MEGA_CONTRACTS
            || current_unix_time() > staleness_timestamp
        {
            break;
        }
        if completed_in_pass.contains(&acc) {
            continue;
        }
        let acc_nibbles = Nibbles::from_bytes(&acc.0);
        if expanded_per_account.contains_key(&acc_nibbles)
            || parked_mega_accounts.contains(&acc_nibbles)
        {
            continue;
        }
        let Some(rlp) = trie
            .get(acc.as_bytes())
            .expect("We should be able to open the store")
        else {
            retired.push((acc, None, false));
            continue;
        };
        let account = AccountState::decode(&rlp).expect("We should have a valid account");
        if account.storage_root == EMPTY_TRIE_HASH {
            retired.push((acc, None, false));
            continue;
        }
        if account_paths.is_verified_for_root(acc, account.storage_root) {
            retired.push((acc, Some(account.storage_root), false));
            continue;
        }
        let already_complete = store
            .filter_complete_storage_roots_batch(&[(acc, account.storage_root)])
            .ok()
            .and_then(|v| v.first().copied())
            .unwrap_or(false);
        if already_complete {
            retired.push((acc, Some(account.storage_root), true));
            continue;
        }
        active_mega_accounts.insert(acc_nibbles.clone());
        expanded_per_account.insert(acc_nibbles.clone(), MEGA_CONTRACT_NODE_THRESHOLD + 1);
        heavy_download_queue.push(DepthOrderedRequest(NodeRequest {
            acc_path: acc_nibbles,
            storage_path: Nibbles::default(),
            parent: Nibbles::default(),
            hash: account.storage_root,
        }));
    }

    for (acc, maybe_root, reused) in retired {
        account_paths.healed_accounts.remove(&acc);
        account_paths.incomplete_bulk_accounts.remove(&acc);
        account_paths.mega_healed_accounts.remove(&acc);
        if let Some(root) = maybe_root {
            account_paths.verified_storage_roots.insert(acc, root);
        }
        if reused {
            account_paths.record_reused_storage();
        }
    }
}

#[allow(clippy::expect_used, clippy::too_many_arguments)]
fn get_initial_downloads_batch(
    store: &Store,
    state_root: H256,
    staleness_timestamp: u64,
    account_paths: &mut AccountStorageRoots,
    ordered_ring: &[H256],
    ring_idx: &mut usize,
    heal_cursor: &mut H256,
    expanded_per_account: &mut HashMap<Nibbles, usize>,
    parked_mega_accounts: &HashSet<Nibbles>,
    completed_in_pass: &HashSet<H256>,
    max_batch: usize,
) -> BinaryHeap<DepthOrderedRequest> {
    if max_batch == 0 {
        return BinaryHeap::new();
    }
    let trie = store
        .open_locked_state_trie(state_root)
        .expect("We should be able to open the store");
    let mut heap = BinaryHeap::new();
    let mut inspected = 0usize;
    while heap.len() < max_batch
        && inspected < MAX_INSPECTED_PER_HEAL_WAVE
        && *ring_idx < ordered_ring.len()
        && current_unix_time() <= staleness_timestamp
    {
        let remaining_inspect = MAX_INSPECTED_PER_HEAL_WAVE.saturating_sub(inspected);
        let take_cap = max_batch
            .saturating_sub(heap.len())
            .max(1)
            .min(remaining_inspect);
        let mut candidates: Vec<H256> = Vec::with_capacity(take_cap);
        while candidates.len() < take_cap && *ring_idx < ordered_ring.len() {
            let Some(&acc) = ordered_ring.get(*ring_idx) else {
                break;
            };
            *ring_idx = ring_idx.saturating_add(1);
            *heal_cursor = acc;
            if !account_paths.healed_accounts.contains(&acc)
                || account_paths.mega_healed_accounts.contains(&acc)
                || completed_in_pass.contains(&acc)
            {
                continue;
            }
            let acc_nibbles = Nibbles::from_bytes(&acc.0);
            if !expanded_per_account.contains_key(&acc_nibbles)
                && !parked_mega_accounts.contains(&acc_nibbles)
            {
                candidates.push(acc);
            }
        }
        if candidates.is_empty() {
            break;
        }
        inspected = inspected.saturating_add(candidates.len());
        let outcomes: Vec<InitialHealOutcome> = candidates
            .par_iter()
            .map(|acc_path| {
                let Some(rlp) = trie
                    .get(acc_path.as_bytes())
                    .expect("We should be able to open the store")
                else {
                    return InitialHealOutcome::RetireEmptyOrVerified(*acc_path, None);
                };
                let account = AccountState::decode(&rlp).expect("We should have a valid account");
                if account.storage_root == EMPTY_TRIE_HASH {
                    return InitialHealOutcome::RetireEmptyOrVerified(*acc_path, None);
                }
                if account_paths.is_verified_for_root(*acc_path, account.storage_root) {
                    return InitialHealOutcome::RetireEmptyOrVerified(
                        *acc_path,
                        Some(account.storage_root),
                    );
                }
                InitialHealOutcome::NeedsDiskCheck(*acc_path, account.storage_root)
            })
            .collect();

        let mut to_check_disk: Vec<(H256, H256)> = Vec::with_capacity(outcomes.len());
        for outcome in outcomes {
            match outcome {
                InitialHealOutcome::NeedsDiskCheck(acc, root) => to_check_disk.push((acc, root)),
                InitialHealOutcome::RetireEmptyOrVerified(acc, maybe_root) => {
                    account_paths.healed_accounts.remove(&acc);
                    account_paths.incomplete_bulk_accounts.remove(&acc);
                    account_paths.mega_healed_accounts.remove(&acc);
                    if let Some(root) = maybe_root {
                        account_paths.verified_storage_roots.insert(acc, root);
                    }
                }
            }
        }

        if !to_check_disk.is_empty() {
            let matched = store
                .filter_complete_storage_roots_batch(&to_check_disk)
                .unwrap_or_else(|_| vec![false; to_check_disk.len()]);
            for ((acc, storage_root), is_complete) in to_check_disk.into_iter().zip(matched) {
                if is_complete {
                    account_paths.healed_accounts.remove(&acc);
                    account_paths.incomplete_bulk_accounts.remove(&acc);
                    account_paths.mega_healed_accounts.remove(&acc);
                    account_paths
                        .verified_storage_roots
                        .insert(acc, storage_root);
                    account_paths.record_reused_storage();
                } else {
                    let acc_nibbles = Nibbles::from_bytes(&acc.0);
                    expanded_per_account.insert(acc_nibbles.clone(), 1);
                    heap.push(DepthOrderedRequest(NodeRequest {
                        acc_path: acc_nibbles,
                        storage_path: Nibbles::default(),
                        parent: Nibbles::default(),
                        hash: storage_root,
                    }));
                }
            }
        }
    }
    heap
}

/// Returns the full paths to the node's missing children and grandchildren
/// and the number of direct missing children
#[allow(clippy::arithmetic_side_effects, clippy::as_conversions)]
pub fn determine_pending_children(
    node_response: &NodeResponse,
    store: &Store,
) -> Result<(Vec<NodeRequest>, usize), StoreError> {
    let mut paths = Vec::new();
    let mut count = 0;
    let node = node_response.node.clone();
    let trie = store
        .open_direct_storage_trie(
            H256::from_slice(&node_response.node_request.acc_path.to_bytes()),
            EMPTY_TRIE_HASH,
        )
        .inspect_err(|_| {
            debug!("Malformed data when opening the storage trie in determine missing children")
        })?;
    let trie_state = trie.db();

    match &node {
        Node::Branch(node) => {
            for (index, child) in node.choices.iter().enumerate() {
                let child_path = node_response
                    .node_request
                    .storage_path
                    .append_new(index as u8);
                if !child.is_valid() {
                    continue;
                }
                let validity = child
                    .get_node_checked(trie_state, child_path.clone())
                    .inspect_err(|_| {
                        debug!("Malformed data when doing get child of a branch node")
                    })?
                    .is_some();

                if validity {
                    continue;
                }
                count += 1;

                paths.extend(vec![NodeRequest {
                    acc_path: node_response.node_request.acc_path.clone(),
                    storage_path: child_path,
                    parent: node_response.node_request.storage_path.clone(),
                    hash: child.compute_hash(&NativeCrypto).finalize(&NativeCrypto),
                }]);
            }
        }
        Node::Extension(node) => {
            let child_path = node_response.node_request.storage_path.concat(&node.prefix);
            if !node.child.is_valid() {
                return Ok((vec![], 0));
            }
            let validity = node
                .child
                .get_node_checked(trie_state, child_path.clone())
                .inspect_err(|_| debug!("Malformed data when doing get child of a branch node"))?
                .is_some();

            if validity {
                return Ok((vec![], 0));
            }
            count += 1;

            paths.extend(vec![NodeRequest {
                acc_path: node_response.node_request.acc_path.clone(),
                storage_path: child_path,
                parent: node_response.node_request.storage_path.clone(),
                hash: node
                    .child
                    .compute_hash(&NativeCrypto)
                    .finalize(&NativeCrypto),
            }]);
        }
        _ => {}
    }
    Ok((paths, count))
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::too_many_arguments
)]
fn commit_node(
    node: &NodeResponse,
    healing_queue: &mut StorageHealingQueue,
    expanded_per_account: &mut HashMap<Nibbles, usize>,
    active_mega_accounts: &mut HashSet<Nibbles>,
    completed_in_pass: &mut HashSet<H256>,
    roots_healed: &mut usize,
    to_write: &mut HashMap<H256, Vec<(Nibbles, Node)>>,
    completed_roots: &mut Vec<(H256, H256)>,
) -> Result<(), StoreError> {
    let hashed_account = H256::from_slice(&node.node_request.acc_path.to_bytes());

    to_write
        .entry(hashed_account)
        .or_default()
        .push((node.node_request.storage_path.clone(), node.node.clone()));

    // Special case, we have just commited the root, we stop
    if node.node_request.storage_path == node.node_request.parent {
        trace!(
            "We have the parent of an account, this means we are the root. Storage healing should end."
        );
        expanded_per_account.remove(&node.node_request.acc_path);
        active_mega_accounts.remove(&node.node_request.acc_path);
        completed_in_pass.insert(hashed_account);
        *roots_healed += 1;
        completed_roots.push((hashed_account, node.node_request.hash));
        return Ok(());
    }

    let parent_key = (
        node.node_request.acc_path.clone(),
        node.node_request.parent.clone(),
    );

    let mut parent_entry = healing_queue
        .remove(&parent_key)
        .expect("We are missing the parent from the healing_queue!");

    parent_entry.pending_children_count -= 1;

    if parent_entry.pending_children_count == 0 {
        commit_node(
            &parent_entry.node_response,
            healing_queue,
            expanded_per_account,
            active_mega_accounts,
            completed_in_pass,
            roots_healed,
            to_write,
            completed_roots,
        )
    } else {
        healing_queue.insert(parent_key, parent_entry);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_at_depth(depth: usize) -> NodeRequest {
        NodeRequest {
            acc_path: Nibbles::default(),
            storage_path: Nibbles::from_bytes(&vec![0u8; depth.div_ceil(2)]).slice(0, depth),
            parent: Nibbles::default(),
            hash: H256::zero(),
        }
    }

    #[test]
    fn binary_heap_pops_deepest_first() {
        let depths = [1usize, 5, 3, 2, 4, 0, 7, 6];
        let mut heap: BinaryHeap<DepthOrderedRequest> = depths
            .iter()
            .map(|&d| DepthOrderedRequest(request_at_depth(d)))
            .collect();

        let mut popped = Vec::new();
        while let Some(DepthOrderedRequest(req)) = heap.pop() {
            popped.push(req.storage_path.len());
        }

        let mut expected: Vec<usize> = depths.to_vec();
        expected.sort_by(|a, b| b.cmp(a));
        assert_eq!(popped, expected);
    }

    #[test]
    fn equal_depth_pops_without_panic() {
        let mut heap: BinaryHeap<DepthOrderedRequest> = (0..10)
            .map(|_| DepthOrderedRequest(request_at_depth(4)))
            .collect();
        let mut count = 0;
        while heap.pop().is_some() {
            count += 1;
        }
        assert_eq!(count, 10);
    }

    #[test]
    fn rotated_healed_ring_advances_from_cursor_and_wraps() {
        let a1 = H256::from_low_u64_be(10);
        let a2 = H256::from_low_u64_be(20);
        let a3 = H256::from_low_u64_be(30);
        let a4 = H256::from_low_u64_be(40);
        let set: HashSet<H256> = [a3, a1, a4, a2].into_iter().collect();

        let ring = build_rotated_healed_ring(&set, H256::from_low_u64_be(25));
        assert_eq!(ring, vec![a3, a4, a1, a2]);

        let wrapped = build_rotated_healed_ring(&set, H256::from_low_u64_be(99));
        assert_eq!(wrapped, vec![a1, a2, a3, a4]);
    }

    #[test]
    fn requeue_routes_contracts_across_three_lanes_and_drops_parked() {
        let fast_acc = Nibbles::from_bytes(&[0x11; 32]);
        let medium_acc = Nibbles::from_bytes(&[0x22; 32]);
        let heavy_acc = Nibbles::from_bytes(&[0x33; 32]);
        let parked_acc = Nibbles::from_bytes(&[0x44; 32]);
        let mut expanded = HashMap::new();
        expanded.insert(fast_acc.clone(), FAST_CONTRACT_NODE_THRESHOLD);
        expanded.insert(medium_acc.clone(), FAST_CONTRACT_NODE_THRESHOLD + 1);
        expanded.insert(heavy_acc.clone(), MEGA_CONTRACT_NODE_THRESHOLD + 1);
        let mut parked = HashSet::new();
        parked.insert(parked_acc.clone());

        let mut fast_q = BinaryHeap::new();
        let mut medium_q = BinaryHeap::new();
        let mut heavy_q = BinaryHeap::new();
        requeue_requests_by_lane(
            vec![
                NodeRequest {
                    acc_path: fast_acc,
                    storage_path: Nibbles::default(),
                    parent: Nibbles::default(),
                    hash: H256::zero(),
                },
                NodeRequest {
                    acc_path: medium_acc,
                    storage_path: Nibbles::default(),
                    parent: Nibbles::default(),
                    hash: H256::zero(),
                },
                NodeRequest {
                    acc_path: heavy_acc,
                    storage_path: Nibbles::default(),
                    parent: Nibbles::default(),
                    hash: H256::zero(),
                },
                NodeRequest {
                    acc_path: parked_acc,
                    storage_path: Nibbles::default(),
                    parent: Nibbles::default(),
                    hash: H256::zero(),
                },
            ],
            &mut fast_q,
            &mut medium_q,
            &mut heavy_q,
            &expanded,
            &parked,
        );
        assert_eq!(fast_q.len(), 1);
        assert_eq!(medium_q.len(), 1);
        assert_eq!(heavy_q.len(), 1);
    }

    #[test]
    fn trie_dfs_order_completes_leftmost_subtree_and_obeys_total_order() {
        let samples: &[&[u8]] = &[
            &[],
            &[0],
            &[0, 0],
            &[0, 0, 0],
            &[0, 0, 15],
            &[0, 1],
            &[0, 15, 15, 15],
            &[1],
            &[1, 0],
            &[15],
        ];
        // Exhaustive total-order axioms across all triples.
        for a in samples {
            assert_eq!(trie_dfs_cmp(a, a), CmpOrdering::Equal);
            for b in samples {
                assert_eq!(trie_dfs_cmp(a, b), trie_dfs_cmp(b, a).reverse());
                for c in samples {
                    if trie_dfs_cmp(a, b) == CmpOrdering::Greater
                        && trie_dfs_cmp(b, c) == CmpOrdering::Greater
                    {
                        assert_eq!(trie_dfs_cmp(a, c), CmpOrdering::Greater);
                    }
                }
            }
        }

        // Verify left-to-right subtree completion order on an antichain.
        let antichain: &[&[u8]] = &[&[1], &[0, 1], &[0, 0, 15], &[0, 0, 0]];
        let mut heap: BinaryHeap<DepthOrderedRequest> = antichain
            .iter()
            .map(|s| {
                DepthOrderedRequest(NodeRequest {
                    acc_path: Nibbles::default(),
                    storage_path: Nibbles::from_hex(s.to_vec()),
                    parent: Nibbles::default(),
                    hash: H256::zero(),
                })
            })
            .collect();
        let mut popped: Vec<Vec<u8>> = Vec::new();
        while let Some(DepthOrderedRequest(r)) = heap.pop() {
            popped.push(r.storage_path.as_ref().to_vec());
        }
        assert_eq!(
            popped,
            vec![vec![0, 0, 0], vec![0, 0, 15], vec![0, 1], vec![1]]
        );
    }
}
