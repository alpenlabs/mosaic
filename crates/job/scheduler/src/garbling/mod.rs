//! Garbling coordinator for synchronized circuit reading.
//!
//! Garbling operations read a ~130 GB v5c circuit file. Concurrent readers at
//! different offsets cause disk thrashing. Sequential reads are dramatically
//! faster.
//!
//! # Architecture
//!
//! The coordinator has a **main thread** that reads the circuit file and
//! **N worker threads** that process sessions in parallel:
//!
//! ```text
//! ┌─────────────────────────────────────────────────────┐
//! │           Main thread (coordinator_loop)             │
//! │  collect jobs → create sessions → read circuit       │
//! │                                                     │
//! │  For each chunk:                                    │
//! │    read → Arc<OwnedChunk> ──broadcast──┬──┬──┬──┐  │
//! │                                        │  │  │  │  │
//! │    wait for all reports ◄──barrier──────┘──┘──┘──┘  │
//! └─────────────────────────────────────────────────────┘
//!         │           │           │           │
//!    ┌────▼───┐  ┌────▼───┐  ┌────▼───┐  ┌────▼───┐
//!    │Worker 0│  │Worker 1│  │Worker 2│  │Worker 3│
//!    │sessions│  │sessions│  │sessions│  │sessions│
//!    │ A, E   │  │ B, F   │  │ C, G   │  │ D, H   │
//!    └────────┘  └────────┘  └────────┘  └────────┘
//! ```
//!
//! # Pass Lifecycle
//!
//! 1. Collect [`PendingCircuitJob`]s from the front of a FIFO backlog fed by the submission
//!    channel. Jobs that bounce (transient failure, eviction, finish retry) re-enter the backlog at
//!    the *back*, behind everything already waiting — retries never pre-empt fresh work.
//!    Submissions duplicating a live job (same peer, same action) are dropped at intake, so backlog
//!    depth tracks outstanding work rather than how often waiting peers re-request.
//! 2. Create live [`CircuitSession`]s via the [`SessionFactory`]. Jobs that fail with
//!    [`CircuitError::StorageUnavailable`] bounce back to the backlog — **no action is ever
//!    silently dropped**.
//! 3. Distribute sessions across worker threads (round-robin, spread-first).
//! 4. Read the circuit file once via [`ReaderV5c`], converting blocks into [`Arc<OwnedChunk>`] and
//!    broadcasting to all workers.
//! 5. Workers process their sessions concurrently. Per-session timeout evicts slow consumers (e.g.
//!    G8 with a congested peer) without blocking others. Evicted actions go to the retry list.
//! 6. After all blocks: workers finalize sessions, report completions, and the coordinator forwards
//!    them to the SM.
//!
//! [`ReaderV5c`]: ckt_fmtv5_types::v5::c::ReaderV5c
//! [`CircuitSession`]: mosaic_job_api::CircuitSession
//! [`SessionFactory`]: mosaic_job_api::SessionFactory
//! [`PendingCircuitJob`]: mosaic_job_api::PendingCircuitJob
//! [`CircuitAction`]: mosaic_job_api::CircuitAction
//! [`Arc<OwnedChunk>`]: mosaic_job_api::OwnedChunk

use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{self, Read},
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use ckt_fmtv5_types::v5::c::{Block, ReaderV5c, get_block_num_gates};
use ckt_fmtv6::{MAGIC as V6_MAGIC, ReaderV6};
use mosaic_job_api::{
    BatchedCircuitSession, CircuitAction, CircuitError, CircuitSession, HandlerOutcome,
    JobCompletion, OwnedBlock, OwnedChunk, PendingCircuitJob, SessionFactory, short_id,
};
use mosaic_net_svc_api::PeerId;
use tracing::Instrument;

use crate::SchedulerFault;

const V5C_MAGIC: [u8; 4] = *b"Zk2u";

fn panic_payload_to_string(payload: Box<dyn std::any::Any + Send>) -> String {
    match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => match payload.downcast::<&'static str>() {
            Ok(message) => (*message).to_string(),
            Err(_) => "thread panicked".to_string(),
        },
    }
}

/// Size of each v5c gate record in bytes (3 × u32).
const GATE_SIZE: usize = 12;

/// Maximum time the coordinator waits for a worker to finish its pass
/// (`FinishPass` → `FinishDone`).
///
/// Must exceed `mosaic_job_executors::circuit_sessions::DRAIN_FINISH_TIMEOUT`
/// (600 s) by at least 30 s so a slow transfer drain can flush or cancel and
/// reset its stream before the coordinator times out the worker and requeues.
pub const COORDINATOR_FINISH_TIMEOUT: Duration = Duration::from_secs(630);

/// Maximum time the coordinator waits for a worker to abort active sessions
/// after a circuit read error (`AbortPass` → `PassAborted`).
const COORDINATOR_ABORT_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum time the coordinator waits to enqueue a command onto a worker's
/// bounded command channel. Healthy workers are either idle at
/// `command_rx.recv()` or have capacity in the 2-slot channel, so hitting
/// this timeout means the worker is stalled and must not hang the coordinator.
const WORKER_COMMAND_SEND_TIMEOUT: Duration = Duration::from_secs(5);

// ════════════════════════════════════════════════════════════════════════════
// Configuration
// ════════════════════════════════════════════════════════════════════════════

/// Configuration for the garbling coordinator.
#[derive(Debug, Clone)]
pub struct GarblingConfig {
    /// Number of worker threads for concurrent session processing.
    /// Each worker runs its own monoio runtime. Default: 4.
    pub worker_threads: usize,
    /// Maximum concurrent compute sessions (G3/E3) per pass.
    ///
    /// Compute passes perform no network or table-store I/O during chunks, so
    /// they can admit higher concurrency without affecting the evaluator's
    /// bulk-read timeout budget. Sessions are distributed round-robin across
    /// worker threads. Default: 16.
    pub max_concurrent_compute: usize,
    /// Maximum concurrent I/O sessions (G8/E8) per pass.
    ///
    /// I/O passes contend for network uplinks and table-store reads and set
    /// the co-resident session count used to scale chunk stall timeouts.
    /// Sessions are distributed round-robin across worker threads. Default: 8.
    pub max_concurrent_io: usize,
    /// Path to the v5c circuit file.
    pub circuit_path: PathBuf,
    /// Maximum time to wait for more jobs before starting a pass with fewer
    /// than the lead class's concurrency cap. A full batch never waits this
    /// out.
    ///
    /// Sized against the cost of a fragmented pass, not against latency: a
    /// pass reads the full circuit file regardless of how many sessions it
    /// serves, and nothing can join once it starts. Transfer actions arrive
    /// as a trickle (one per inbound table request), so a short window
    /// degenerates into one-session passes. Waiting 20s to coalesce is
    /// noise next to a minutes-long pass.
    pub batch_timeout: Duration,
    /// Per-session, per-chunk timeout. Each expiry without progress on the
    /// current chunk counts one strike against the session (see
    /// [`chunk_stall_strikes`](Self::chunk_stall_strikes)).
    pub chunk_timeout: Duration,
    /// Number of consecutive `chunk_timeout` expiries a session may accrue
    /// on a single chunk before it is evicted from the pass and its action
    /// placed on the retry list. Strikes extend the budget without
    /// cancelling the in-flight chunk; a value of 1 reproduces the old
    /// evict-on-first-timeout behaviour. Default: 3.
    pub chunk_stall_strikes: u32,
}

impl Default for GarblingConfig {
    fn default() -> Self {
        Self {
            worker_threads: 4,
            max_concurrent_compute: 16,
            max_concurrent_io: 8,
            circuit_path: PathBuf::new(),
            batch_timeout: Duration::from_secs(20),
            chunk_timeout: Duration::from_secs(30),
            chunk_stall_strikes: 3,
        }
    }
}

impl GarblingConfig {
    /// Upper bound on how many I/O sessions a single worker can be assigned.
    fn max_io_sessions_per_worker(&self) -> usize {
        self.max_concurrent_io
            .max(1)
            .div_ceil(self.worker_threads.max(1))
    }

    /// The per-session chunk timeout workers actually enforce.
    ///
    /// A worker drives its I/O sessions concurrently, so co-resident I/O
    /// sessions contend for the same uplink: a chunk that had the link to
    /// itself takes proportionally longer in wall-clock once its siblings are
    /// pushing too. Scaling the configured budget by co-resident I/O sessions
    /// per worker keeps each transfer's effective allowance independent of
    /// packing without coupling Compute-pass concurrency (`max_concurrent_compute`)
    /// to the evaluator's bulk-read timeout.
    ///
    /// Erring long is the right side to err on: a spurious eviction throws
    /// away a partially-sent table and re-garbles it from scratch, whereas a
    /// late eviction only delays the retry of a transfer that was already
    /// doomed.
    fn session_chunk_timeout(&self) -> Duration {
        let sessions = u32::try_from(self.max_io_sessions_per_worker()).unwrap_or(u32::MAX);
        self.chunk_timeout.saturating_mul(sessions)
    }

    /// Worst-case time that one chunk can stall before the pass evicts its
    /// session.
    ///
    /// This is the per-session chunk timeout, scaled for co-resident I/O
    /// sessions per worker (`max_concurrent_io`), multiplied by the
    /// stall-strike budget. It sizes the per-chunk report wait of the
    /// coordinator. The mosaic binary also checks it against the bulk read
    /// timeout of the evaluator at startup.
    pub fn max_chunk_stall_duration(&self) -> Duration {
        self.session_chunk_timeout()
            .saturating_mul(self.chunk_stall_strikes.max(1))
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Active session (lives during a pass)
// ════════════════════════════════════════════════════════════════════════════

/// A live session being driven through a pass, paired with the original action
/// descriptor so we can retry if the session is evicted.
struct ActiveSession {
    /// The peer this session belongs to.
    peer_id: PeerId,
    /// Original action descriptor — preserved for retry on eviction.
    job: PendingCircuitJob,
    /// The live session driven block-by-block.
    session: Box<dyn CircuitSession>,
}

/// A live unit assigned to a worker during a pass: either one standalone
/// [`ActiveSession`] or a lockstep batch of homogeneous compute (`G3`/`E3`)
/// sessions executing in tandem.
enum WorkerUnit {
    Single(ActiveSession),
    Batch {
        jobs: Vec<PendingCircuitJob>,
        session: Box<dyn BatchedCircuitSession>,
    },
}

impl WorkerUnit {
    fn clone_jobs(&self, out: &mut Vec<PendingCircuitJob>) {
        match self {
            Self::Single(active) => out.push(active.job.clone()),
            Self::Batch { jobs, .. } => out.extend(jobs.iter().cloned()),
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Worker protocol
// ════════════════════════════════════════════════════════════════════════════

/// Commands sent from the main coordinator thread to worker threads.
enum WorkerCommand {
    /// Assign work units for the upcoming pass. Replaces any previous units.
    AssignSessions {
        /// Coordinator-wide pass sequence number, echoed in worker logs so
        /// strike/eviction warns join the pass's `circuit.pass` lines.
        pass: u64,
        units: Vec<WorkerUnit>,
    },
    /// Process this chunk for all assigned sessions.
    ProcessChunk(Arc<OwnedChunk>),
    /// Abort all active sessions cleanly and return their jobs for retry
    /// (used when the circuit reader fails to open or errors mid-pass).
    AbortPass,
    /// All blocks processed — finalize sessions and report completions.
    FinishPass,
    /// Shut down the worker thread permanently.
    Shutdown,
}

/// Report sent from a worker thread back to the main coordinator thread,
/// tagged with the pass sequence number from `AssignSessions` so late reports
/// from a timed-out prior pass are discarded instead of desynchronizing the
/// active pass.
struct WorkerReport {
    /// Coordinator-wide pass sequence number this report belongs to.
    pass: u64,
    /// Payload for the completed worker phase.
    kind: WorkerReportKind,
}

/// Phase-specific payload carried by [`WorkerReport`].
enum WorkerReportKind {
    /// Chunk processing complete.
    ChunkDone(ChunkReport),
    /// Pass abort complete; carries all aborted jobs ready for retry.
    PassAborted(Vec<PendingCircuitJob>),
    /// Pass finalization complete.
    FinishDone(FinishReport),
}

/// Sent after processing one chunk.
struct ChunkReport {
    /// Jobs whose sessions were evicted (timeout or error).
    evicted_jobs: Vec<PendingCircuitJob>,
    /// Jobs whose sessions remain active on this worker after the chunk.
    remaining_jobs: Vec<PendingCircuitJob>,
    /// Wall-clock each session spent in `process_chunk` for this chunk
    /// (including just-evicted sessions). The coordinator accumulates these
    /// per peer to name the pass straggler; deltas — not cumulative totals —
    /// so nothing is lost when a session is evicted mid-pass.
    peer_busy: Vec<(PeerId, Duration)>,
}

/// Sent after finalizing all sessions at end of pass.
struct FinishReport {
    /// Completed results produced during finish.
    completions: Vec<JobCompletion>,
    /// Jobs whose sessions finished with [`HandlerOutcome::Retry`].
    retry_jobs: Vec<PendingCircuitJob>,
}

// ════════════════════════════════════════════════════════════════════════════
// Worker handle (main thread's view of a worker)
// ════════════════════════════════════════════════════════════════════════════

/// Handle to a worker thread, held by the coordinator's main thread.
struct WorkerHandle {
    id: usize,
    command_tx: kanal::AsyncSender<WorkerCommand>,
    report_rx: kanal::AsyncReceiver<WorkerReport>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WorkerHandle {
    /// Spawn a new worker thread with its own monoio runtime.
    fn spawn(
        id: usize,
        chunk_timeout: Duration,
        stall_strikes: u32,
        fault_tx: kanal::AsyncSender<SchedulerFault>,
    ) -> Self {
        // Bounded channels: main sends at most 1 command before waiting for
        // a report, so capacity 2 provides adequate headroom.
        let (command_tx, command_rx) = kanal::bounded_async(2);
        let (report_tx, report_rx) = kanal::bounded_async(2);

        let thread_name = format!("garbling-worker-{id}");
        let thread = std::thread::Builder::new()
            .name(thread_name.clone())
            .spawn(move || {
                let run_result = catch_unwind(AssertUnwindSafe(|| {
                    monoio::RuntimeBuilder::<monoio::FusionDriver>::new()
                        .enable_timer()
                        .build()
                        .expect("failed to build monoio runtime for garbling worker")
                        .block_on(worker_loop(id, chunk_timeout, stall_strikes, command_rx, report_tx));
                }));

                if let Err(payload) = run_result {
                    let reason = panic_payload_to_string(payload);
                    tracing::error!(worker = id, %reason, "garbling worker thread exited due to panic");
                    let _ = fault_tx.to_sync().send(SchedulerFault::ThreadExited {
                        source: "garbling_worker",
                        thread: thread_name,
                        reason,
                    });
                }
            })
            .expect("failed to spawn garbling worker thread");

        Self {
            id,
            command_tx,
            report_rx,
            thread: Some(thread),
        }
    }

    /// Send a command to the worker with the default liveness timeout.
    async fn send(&self, cmd: WorkerCommand) -> bool {
        self.send_with_timeout(cmd, WORKER_COMMAND_SEND_TIMEOUT)
            .await
    }

    /// Send a command to the worker, bounding the wait so a dead or stalled
    /// worker cannot hang the coordinator indefinitely.
    async fn send_with_timeout(&self, cmd: WorkerCommand, timeout: Duration) -> bool {
        if self
            .thread
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
        {
            tracing::error!(worker = self.id, "worker thread exited before command send");
            return false;
        }
        match monoio::time::timeout(timeout, self.command_tx.send(cmd)).await {
            Ok(Ok(())) => true,
            Ok(Err(_)) => {
                tracing::error!(worker = self.id, "worker command channel closed");
                false
            }
            Err(_) => {
                tracing::error!(
                    worker = self.id,
                    timeout_ms = timeout.as_millis(),
                    "timed out sending command to stalled worker"
                );
                false
            }
        }
    }

    /// Drain any stale reports buffered from earlier passes before assigning
    /// `next_pass`, unblocking a worker whose bounded report channel filled up
    /// after a prior timeout.
    fn drain_stale_reports(&self, next_pass: u64) {
        while let Ok(Some(stale)) = self.report_rx.try_recv() {
            tracing::warn!(
                worker = self.id,
                next_pass,
                report_pass = stale.pass,
                "discarding buffered stale worker report before assigning new pass"
            );
        }
    }

    /// Receive the next report for `expected_pass` from the worker, within
    /// `timeout`.
    ///
    /// Stale reports from prior passes (`report.pass != expected_pass`) are
    /// logged and discarded while continuing to wait within the remaining
    /// deadline. Returns `None` if the worker is dead (channel closed) or the
    /// deadline expires.
    async fn recv_report(&self, expected_pass: u64, timeout: Duration) -> Option<WorkerReportKind> {
        let deadline = monoio::time::Instant::now() + timeout;
        loop {
            match self.report_rx.try_recv() {
                Ok(Some(report)) if report.pass == expected_pass => return Some(report.kind),
                Ok(Some(stale)) => {
                    tracing::warn!(
                        worker = self.id,
                        expected_pass,
                        report_pass = stale.pass,
                        "discarding stale worker report from prior pass"
                    );
                    continue;
                }
                Err(_) => {
                    tracing::error!(
                        worker = self.id,
                        expected_pass,
                        "worker report channel closed"
                    );
                    return None;
                }
                Ok(None) => {}
            }

            let remaining = deadline.saturating_duration_since(monoio::time::Instant::now());
            if remaining.is_zero() {
                tracing::error!(
                    worker = self.id,
                    expected_pass,
                    "timed out waiting for worker report"
                );
                return None;
            }

            match monoio::time::timeout(remaining, self.report_rx.recv()).await {
                Ok(Ok(report)) if report.pass == expected_pass => return Some(report.kind),
                Ok(Ok(stale)) => {
                    tracing::warn!(
                        worker = self.id,
                        expected_pass,
                        report_pass = stale.pass,
                        "discarding stale worker report from prior pass"
                    );
                }
                Ok(Err(_)) => {
                    tracing::error!(
                        worker = self.id,
                        expected_pass,
                        "worker report channel closed"
                    );
                    return None;
                }
                Err(_) => {
                    tracing::error!(
                        worker = self.id,
                        expected_pass,
                        "timed out waiting for worker report"
                    );
                    return None;
                }
            }
        }
    }

    /// Shut down the worker gracefully.
    fn shutdown(&mut self) {
        // Send shutdown command (best effort — worker may already be dead).
        let _ = self.command_tx.try_send(WorkerCommand::Shutdown);
        let _ = self.command_tx.close();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Coordinator (public API)
// ════════════════════════════════════════════════════════════════════════════

/// Coordinates garbling jobs to share sequential circuit reads.
///
/// The scheduler submits [`PendingCircuitJob`]s via [`submit`](Self::submit).
/// The coordinator creates sessions internally (with retry for transient
/// failures), distributes them across worker threads, and drives them through
/// the circuit file block-by-block.
pub struct GarblingCoordinator {
    /// Channel for submitting jobs from the scheduler (async — never blocks
    /// the scheduler thread).
    submit_tx: kanal::AsyncSender<PendingCircuitJob>,
    /// Handle to the coordinator's main thread.
    thread: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for GarblingCoordinator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GarblingCoordinator")
            .finish_non_exhaustive()
    }
}

impl GarblingCoordinator {
    /// Create and start the garbling coordinator.
    ///
    /// Spawns a dedicated main thread (which in turn spawns worker threads).
    /// Jobs submitted via [`submit`](Self::submit) are collected into batches,
    /// sessions are created via the `factory`, and workers process them
    /// concurrently.
    pub(crate) fn new(
        config: GarblingConfig,
        factory: Arc<dyn SessionFactory>,
        completion_tx: kanal::AsyncSender<JobCompletion>,
        fault_tx: kanal::AsyncSender<SchedulerFault>,
    ) -> Self {
        // Unbounded: the scheduler dispatch loop forwards each circuit
        // action through this channel inline. Bounding it head-of-line
        // blocks unrelated dispatch when a garbling pass is in progress
        // (see #182). Volume is bounded upstream by per-peer protocol-message
        // rate limiting (#220).
        let (submit_tx, submit_rx) = kanal::unbounded_async();

        let coordinator_thread_name = "garbling-coordinator".to_string();
        let thread = std::thread::Builder::new()
            .name(coordinator_thread_name.clone())
            .spawn(move || {
                let run_result = catch_unwind(AssertUnwindSafe(|| {
                    monoio::RuntimeBuilder::<monoio::FusionDriver>::new()
                        .enable_timer()
                        .build()
                        .expect("failed to build monoio runtime for garbling coordinator")
                        .block_on(coordinator_loop(
                            config,
                            factory,
                            submit_rx,
                            completion_tx,
                            fault_tx.clone(),
                        ));
                }));

                if let Err(payload) = run_result {
                    let reason = panic_payload_to_string(payload);
                    tracing::error!(%reason, "garbling coordinator thread exited due to panic");
                    let _ = fault_tx.to_sync().send(SchedulerFault::ThreadExited {
                        source: "garbling_coordinator",
                        thread: coordinator_thread_name,
                        reason,
                    });
                }
            })
            .expect("failed to spawn garbling coordinator thread");

        Self {
            submit_tx,
            thread: Some(thread),
        }
    }

    /// Submit a circuit job to be executed in the next pass.
    ///
    /// This is an **async** operation — it never blocks the scheduler thread.
    /// If the coordinator is mid-pass, the job queues up for the next one.
    /// A submission duplicating a job that is still queued or running is
    /// dropped at intake; once that job completes or is dropped, an
    /// identical submission mints a fresh job again.
    pub async fn submit(&self, job: PendingCircuitJob) {
        if self.submit_tx.send(job).await.is_err() {
            tracing::error!("garbling coordinator channel closed — job dropped");
        }
    }

    /// Shut down the coordinator gracefully.
    ///
    /// Closes the submission channel, waits for the current pass to finish
    /// (workers are shut down internally), then joins the coordinator thread.
    pub fn shutdown(&mut self) {
        let _ = self.submit_tx.close();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Coordinator main loop
// ════════════════════════════════════════════════════════════════════════════

/// Main loop running on the coordinator's dedicated thread.
///
/// Spawns worker threads, collects jobs into batches, creates sessions
/// (retrying transient failures), distributes them across workers, and
/// orchestrates passes through the circuit file.
async fn coordinator_loop(
    config: GarblingConfig,
    factory: Arc<dyn SessionFactory>,
    submit_rx: kanal::AsyncReceiver<PendingCircuitJob>,
    completion_tx: kanal::AsyncSender<JobCompletion>,
    fault_tx: kanal::AsyncSender<SchedulerFault>,
) {
    let n_workers = config.worker_threads.max(1);
    let max_concurrent_compute = config.max_concurrent_compute.max(1);
    let max_concurrent_io = config.max_concurrent_io.max(1);
    let span = tracing::info_span!(
        "job_scheduler.garbling_coordinator",
        worker_threads = n_workers,
        max_concurrent_compute,
        max_concurrent_io,
        circuit_path = %config.circuit_path.display()
    );
    async move {
        // Spawn persistent worker threads.
        let mut workers: Vec<WorkerHandle> = (0..n_workers)
            .map(|id| {
                WorkerHandle::spawn(
                    id,
                    config.session_chunk_timeout(),
                    config.chunk_stall_strikes.max(1),
                    fault_tx.clone(),
                )
            })
            .collect();

        tracing::info!(
            worker_threads = n_workers,
            max_concurrent_compute,
            max_concurrent_io,
            circuit_path = %config.circuit_path.display(),
            "garbling coordinator started"
        );

        // FIFO backlog of jobs awaiting a pass slot. Fresh submissions are
        // appended as they are drained from the channel; jobs that bounce
        // (transient session-creation failure, mid-pass eviction, finish
        // retry) are re-appended at requeue time — behind everything that
        // was already waiting. Retries therefore go to the back of the
        // queue rather than pre-empting fresh work, which previously let a
        // full retry set starve new submissions indefinitely.
        let mut backlog: VecDeque<PendingCircuitJob> = VecDeque::new();

        // Monotonic pass counter. Included in every pass-scoped log line
        // (`circuit.pass`, strike/eviction warns) so within-node joins are
        // exact rather than timestamp-based.
        let mut pass_seq: u64 = 0;

        loop {
            // ── 1. Collect a batch of jobs ───────────────────────────────
            let Some(jobs) = collect_batch(
                &mut backlog,
                &submit_rx,
                max_concurrent_compute,
                max_concurrent_io,
                config.batch_timeout,
            )
            .await
            else {
                break; // Channel closed and backlog empty — shut down.
            };

            tracing::debug!(
                jobs = jobs.len(),
                backlog = backlog.len(),
                "garbling coordinator collected pass batch"
            );

            // Jobs that bounce this cycle; re-enter the backlog at the
            // back via requeue_bounced below.
            let mut pending_retry: Vec<PendingCircuitJob> = Vec::new();

            // ── 2. Create sessions from collected jobs ───────────────────
            let (sessions, concluded) =
                create_sessions(factory.as_ref(), jobs, &mut pending_retry).await;
            forward_concluded(concluded, &completion_tx, &fault_tx).await;

            if sessions.is_empty() {
                if !pending_retry.is_empty() {
                    // All jobs failed this round — requeue and sleep so
                    // instant create-failures don't hot-loop.
                    tracing::debug!(
                        pending = pending_retry.len(),
                        "no sessions created — sleeping before retry"
                    );
                    requeue_bounced(&mut backlog, &submit_rx, &mut pending_retry);
                    monoio::time::sleep(Duration::from_millis(500)).await;
                }
                continue;
            }

            // ── 3. Run the pass ──────────────────────────────────────────
            let session_count = sessions.len();
            pass_seq += 1;
            run_pass(
                &config,
                factory.as_ref(),
                pass_seq,
                sessions,
                &mut workers,
                &completion_tx,
                &fault_tx,
                &mut pending_retry,
            )
            .instrument(tracing::info_span!(
                "job_scheduler.garbling_pass",
                pass = pass_seq,
                sessions = session_count
            ))
            .await;

            requeue_bounced(&mut backlog, &submit_rx, &mut pending_retry);
        }

        // ── Shutdown workers ─────────────────────────────────────────────
        for worker in &mut workers {
            worker.shutdown();
        }

        if !backlog.is_empty() {
            tracing::warn!(
                count = backlog.len(),
                "garbling coordinator shutting down with jobs still in the backlog"
            );
        }

        tracing::info!("garbling coordinator shut down");
    }
    .instrument(span)
    .await;
}

// ════════════════════════════════════════════════════════════════════════════
// Pass execution (multi-threaded)
// ════════════════════════════════════════════════════════════════════════════

/// Group homogeneous compute sessions (`G3`/`E3`) assigned to one worker into
/// CPU-adaptive lockstep SIMD batches (`8 -> 4 -> 2 -> 1`, bounded by
/// [`SessionFactory::preferred_lockstep_width`]) via
/// [`SessionFactory::try_batch_compute_sessions`].
///
/// Evaluation (`E8`) and Transfer (`G8`) passes are never batched and always
/// remain individual [`WorkerUnit::Single`] units.
fn pack_worker_units(
    factory: &dyn SessionFactory,
    is_compute_pass: bool,
    assignment: Vec<ActiveSession>,
) -> Vec<WorkerUnit> {
    let target_width = factory.preferred_lockstep_width();
    if !is_compute_pass || target_width < 2 || assignment.len() < 2 {
        return assignment.into_iter().map(WorkerUnit::Single).collect();
    }

    let mut units = Vec::with_capacity(assignment.len());
    let mut remaining = VecDeque::from(assignment);

    for width in [8usize, 4usize, 2usize] {
        if width > target_width {
            continue;
        }
        while remaining.len() >= width {
            let mut group_jobs = Vec::with_capacity(width);
            let mut group_sessions = Vec::with_capacity(width);
            for _ in 0..width {
                let active = remaining
                    .pop_front()
                    .expect("remaining.len() checked >= width");
                group_jobs.push(active.job);
                group_sessions.push(active.session);
            }
            match factory.try_batch_compute_sessions(group_sessions) {
                Ok(batch) => {
                    debug_assert_eq!(batch.len(), width);
                    units.push(WorkerUnit::Batch {
                        jobs: group_jobs,
                        session: batch,
                    });
                }
                Err(returned_sessions) => {
                    for (job, session) in group_jobs.into_iter().zip(returned_sessions) {
                        units.push(WorkerUnit::Single(ActiveSession {
                            peer_id: job.peer_id,
                            job,
                            session,
                        }));
                    }
                }
            }
        }
    }

    for active in remaining {
        units.push(WorkerUnit::Single(active));
    }

    units
}

/// Run a single pass: distribute sessions across workers, read the circuit
/// file once, broadcast chunks, and collect results.
///
/// Evicted sessions have their original action moved to `pending_retry`.
/// Surviving sessions are finalized by workers; completions go to the SM.
#[allow(clippy::too_many_arguments)]
async fn run_pass(
    config: &GarblingConfig,
    factory: &dyn SessionFactory,
    pass_seq: u64,
    sessions: Vec<ActiveSession>,
    workers: &mut [WorkerHandle],
    completion_tx: &kanal::AsyncSender<JobCompletion>,
    fault_tx: &kanal::AsyncSender<SchedulerFault>,
    pending_retry: &mut Vec<PendingCircuitJob>,
) {
    let n_workers = workers.len();

    // Passes are class-homogeneous (see collect_batch); the lead session
    // names the class on the pass progress line, since a barrier-gated pass
    // means "slow peer/store" for I/O but "slow CPU" for compute.
    let pass_class = sessions.first().map(|s| session_class(&s.job.action));
    let is_compute_pass = pass_class == Some(SessionClass::Compute);
    let class_label = match pass_class {
        Some(SessionClass::Compute) => "compute",
        Some(SessionClass::Evaluation) => "evaluation",
        Some(SessionClass::Transfer) => "transfer",
        None => "none",
    };
    let session_count = sessions.len();

    // ── Distribute sessions round-robin (spread-first) ──────────────
    // With 7 sessions across 4 workers: [2, 2, 2, 1] sessions each.
    let mut assignments: Vec<Vec<ActiveSession>> = (0..n_workers).map(|_| Vec::new()).collect();
    for (i, session) in sessions.into_iter().enumerate() {
        assignments[i % n_workers].push(session);
    }

    // Send assignments to workers and track which ones have sessions.
    let mut active_worker_ids: Vec<usize> = Vec::with_capacity(n_workers);
    let mut active_jobs_by_worker: HashMap<usize, Vec<PendingCircuitJob>> = HashMap::new();
    for (wid, assignment) in assignments.into_iter().enumerate() {
        if !assignment.is_empty() {
            let tracked_jobs: Vec<PendingCircuitJob> =
                assignment.iter().map(|active| active.job.clone()).collect();
            let units = pack_worker_units(factory, is_compute_pass, assignment);
            workers[wid].drain_stale_reports(pass_seq);
            if workers[wid]
                .send(WorkerCommand::AssignSessions {
                    pass: pass_seq,
                    units,
                })
                .await
            {
                active_worker_ids.push(wid);
                log_pass_assignment(pass_seq, class_label, wid, &tracked_jobs);
                active_jobs_by_worker.insert(wid, tracked_jobs);
            } else {
                tracing::error!(
                    worker = wid,
                    "failed to assign sessions — worker dead or stalled"
                );
                pending_retry.extend(tracked_jobs);
            }
        }
    }

    if active_worker_ids.is_empty() {
        tracing::error!("no active workers — aborting pass");
        return;
    }

    // ── Open the shared circuit reader (auto-detect v5c vs CKT6) ─────
    let mut source = match CircuitChunkSource::open(&config.circuit_path) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(
                %e,
                "failed to open circuit file — aborting pass and requeueing all sessions"
            );
            collect_abort_reports(
                pass_seq,
                &active_worker_ids,
                &mut active_jobs_by_worker,
                workers,
                pending_retry,
            )
            .await;
            return;
        }
    };

    drive_pass_chunks(
        config,
        pass_seq,
        class_label,
        session_count,
        &mut source,
        active_worker_ids,
        &mut active_jobs_by_worker,
        workers,
        completion_tx,
        fault_tx,
        pending_retry,
    )
    .await;
}

/// Drive chunk broadcast, pipelined prefetch, and pass termination against an
/// abstract [`ChunkSource`].
///
/// Clean EOF finalizes all surviving sessions via `FinishPass`. Any circuit
/// read error fails closed: active sessions are aborted via `AbortPass` and
/// their jobs returned to `pending_retry` without finalizing truncated state.
#[allow(clippy::too_many_arguments)]
async fn drive_pass_chunks<S: ChunkSource>(
    config: &GarblingConfig,
    pass_seq: u64,
    class_label: &'static str,
    session_count: usize,
    source: &mut S,
    mut active_worker_ids: Vec<usize>,
    active_jobs_by_worker: &mut HashMap<usize, Vec<PendingCircuitJob>>,
    workers: &mut [WorkerHandle],
    completion_tx: &kanal::AsyncSender<JobCompletion>,
    fault_tx: &kanal::AsyncSender<SchedulerFault>,
    pending_retry: &mut Vec<PendingCircuitJob>,
) {
    // Timeout for waiting on worker reports. A worker's sessions are driven
    // concurrently, so one session-timeout covers the chunk for all of them,
    // plus a margin: sessions that never await (commitment and evaluation do
    // no network I/O) still complete one after another inside the join.
    let report_timeout = config
        .max_chunk_stall_duration()
        .saturating_add(Duration::from_secs(5));

    // ── Pass-level time attribution ──────────────────────────────────
    // The read is pipelined against the barrier below, so the pass advances
    // at max(read, barrier) per chunk and the per-side busy totals overlap.
    // The meter therefore also tracks each side's per-chunk *excess* over
    // the other — the additive numbers that name what actually set the pace
    // (see [`PassMeter`] for the busy-vs-gated reading).
    let mut meter = PassMeter::new(pass_seq, class_label, session_count);

    // ── Read blocks and broadcast to workers (pipelined) ─────────────
    //
    // The read+convert of chunk N+1 overlaps the barrier wait for chunk N:
    // while workers process a chunk, the coordinator uses the otherwise-idle
    // wait to have the next broadcast ready the moment the barrier clears.
    // Without the overlap, disk latency and worker latency were paid in
    // series on every chunk of the pass.
    let read_started = Instant::now();
    let mut next_chunk = source.next_chunk().await;
    meter.on_initial_read(read_started.elapsed());

    loop {
        match next_chunk {
            ChunkReadResult::Chunk(shared) => {
                meter.on_chunk(&shared);

                // Broadcast chunk to all active workers. Drop and immediately
                // requeue any dead/stalled worker so the barrier never waits
                // on a command that was never delivered.
                let mut dispatched_workers: Vec<usize> =
                    Vec::with_capacity(active_worker_ids.len());
                for &wid in &active_worker_ids {
                    if workers[wid]
                        .send(WorkerCommand::ProcessChunk(Arc::clone(&shared)))
                        .await
                    {
                        dispatched_workers.push(wid);
                    } else {
                        tracing::error!(
                            worker = wid,
                            pass = pass_seq,
                            "failed to send chunk — worker dead or stalled, requeueing jobs"
                        );
                        if let Some(jobs) = active_jobs_by_worker.remove(&wid) {
                            pending_retry.extend(jobs);
                        }
                    }
                }

                if dispatched_workers.is_empty() {
                    tracing::warn!("all workers failed chunk dispatch — ending pass early");
                    meter.summary();
                    return;
                }

                // ── Prefetch next chunk while the barrier waits ──────
                let read = async {
                    let started = Instant::now();
                    let chunk = source.next_chunk().await;
                    (chunk, started.elapsed())
                };
                let barrier = async {
                    let started = Instant::now();
                    let still_active = collect_chunk_reports(
                        pass_seq,
                        &dispatched_workers,
                        active_jobs_by_worker,
                        workers,
                        report_timeout,
                        pending_retry,
                        &mut meter.peer_busy,
                    )
                    .await;
                    (still_active, started.elapsed())
                };
                let ((prefetched, read_elapsed), (still_active, barrier_elapsed)) =
                    futures::future::join(read, barrier).await;
                next_chunk = prefetched;
                active_worker_ids = still_active;
                meter.on_joined(read_elapsed, barrier_elapsed);
                meter.maybe_log();

                if active_worker_ids.is_empty() {
                    tracing::warn!("all workers idle — ending pass early");
                    meter.summary();
                    return;
                }
            }
            ChunkReadResult::Eof => {
                meter.summary();
                break;
            }
            ChunkReadResult::Error => {
                tracing::error!(
                    pass = pass_seq,
                    "circuit read error mid-pass — aborting active sessions and requeueing jobs"
                );
                meter.summary();
                collect_abort_reports(
                    pass_seq,
                    &active_worker_ids,
                    active_jobs_by_worker,
                    workers,
                    pending_retry,
                )
                .await;
                return;
            }
        }
    }

    // ── Finalize surviving sessions ──────────────────────────────────
    collect_finish_reports_with_timeout(
        pass_seq,
        &active_worker_ids,
        active_jobs_by_worker,
        workers,
        completion_tx,
        fault_tx,
        COORDINATOR_FINISH_TIMEOUT,
        pending_retry,
    )
    .await;
}

/// Minimum interval between pass-level progress lines.
const PASS_PROGRESS_PERIOD: Duration = Duration::from_secs(30);

/// Log one `circuit.pass assign` line per session at pass start: the pass's
/// composition (who shares the batch with whom, on which worker), each job's
/// bounce count and how long it waited in the queue. Runs once per pass, off
/// the chunk path.
fn log_pass_assignment(pass_seq: u64, class: &str, worker: usize, jobs: &[PendingCircuitJob]) {
    for job in jobs {
        tracing::info!(
            target: "mosaic_progress",
            phase = "circuit.pass",
            "circuit.pass assign pass={} class={} worker={} peer={} {} attempts={} queue_wait={}s",
            pass_seq,
            class,
            worker,
            short_id(job.peer_id.as_ref()),
            action_log_fields(&job.action),
            job.attempts,
            job.queued_at.elapsed().as_secs(),
        );
    }
}

/// Render a [`CircuitAction`]'s identity as `key=value` log fields.
///
/// `(peer, circuit_index)` identifies a table, so assignment lines join
/// against the executor-side meters on those two alone. Garbling seeds are
/// protocol secrets and never appear here, not even shortened — a
/// transfer's `circuit_index` lands moments later on its `table.upload`
/// line.
fn action_log_fields(action: &CircuitAction) -> String {
    match action {
        CircuitAction::GarblerCommitment { index, .. } => {
            format!("action=garbler_commitment circuit_index={index}")
        }
        CircuitAction::GarblerTransfer { .. } => "action=garbler_transfer".to_string(),
        CircuitAction::EvaluatorCommitment { index, .. } => {
            format!("action=evaluator_commitment circuit_index={index}")
        }
        CircuitAction::EvaluatorEvaluation { index, .. } => {
            format!("action=evaluator_evaluation circuit_index={index}")
        }
    }
}

/// Pass-level wall-clock attribution across the pipelined read/barrier loop,
/// logged as `circuit.pass` on the `mosaic_progress` target.
///
/// The two pairs answer different questions. `read_gated` / `barrier_gated`
/// are *attribution*: each side's per-chunk excess over the other, additive
/// shares of wall-clock — whichever dominates names what paces the pass
/// ("our circuit volume is too slow" vs "a session — and so a peer, or that
/// peer's object store — gates every table"), and its value is the
/// first-order win from fixing that side. `read_busy` / `barrier_busy` are
/// *utilization*: each side's raw busy time, overlapped under pipelining
/// (together they can approach 200% of elapsed) — they say how loaded each
/// side already is, i.e. the floor you hit after fixing the current gate.
/// `straggler_peer` names the peer whose session accumulated the most
/// busy time processing chunks — the session that held the barrier longest.
struct PassMeter {
    /// Coordinator-wide pass sequence number.
    pass: u64,
    /// Session class this pass serves (passes are class-homogeneous).
    class: &'static str,
    sessions: usize,
    started: Instant,
    last_log: Instant,
    bytes_read: u64,
    read_busy: Duration,
    barrier_busy: Duration,
    read_gated: Duration,
    barrier_gated: Duration,
    /// Cumulative per-peer busy time in `process_chunk`, accumulated from
    /// worker [`ChunkReport`]s (see [`collect_chunk_reports`]). Measured
    /// inside the worker per session, so it is free of the coordinator's
    /// in-order report-collection skew.
    peer_busy: HashMap<PeerId, Duration>,
}

impl PassMeter {
    fn new(pass: u64, class: &'static str, sessions: usize) -> Self {
        let now = Instant::now();
        Self {
            pass,
            class,
            sessions,
            started: now,
            last_log: now,
            bytes_read: 0,
            read_busy: Duration::ZERO,
            barrier_busy: Duration::ZERO,
            read_gated: Duration::ZERO,
            barrier_gated: Duration::ZERO,
            peer_busy: HashMap::new(),
        }
    }

    /// The first read has no barrier to hide behind — it gates the pass in
    /// full.
    fn on_initial_read(&mut self, read: Duration) {
        self.read_busy += read;
        self.read_gated += read;
    }

    fn on_chunk(&mut self, chunk: &OwnedChunk) {
        self.bytes_read = self.bytes_read.saturating_add(chunk.approx_gate_bytes());
    }

    /// Record one pipelined read/barrier pair. Both sides poll on one
    /// thread, so CPU spent by one (convert) can inflate the other's
    /// elapsed — noise next to the I/O both sides spend their time in.
    fn on_joined(&mut self, read: Duration, barrier: Duration) {
        self.read_busy += read;
        self.barrier_busy += barrier;
        self.read_gated += read.saturating_sub(barrier);
        self.barrier_gated += barrier.saturating_sub(read);
    }

    fn maybe_log(&mut self) {
        if self.last_log.elapsed() < PASS_PROGRESS_PERIOD {
            return;
        }
        self.emit("progress");
        self.last_log = Instant::now();
    }

    fn summary(&self) {
        self.emit("summary");
    }

    fn emit(&self, event: &str) {
        let secs = self.started.elapsed().as_secs_f64().max(1e-3);
        let pct = |d: Duration| d.as_secs_f64() * 100.0 / secs;

        let straggler = self
            .peer_busy
            .iter()
            .max_by_key(|(_, d)| **d)
            .map(|(peer_id, d)| {
                format!(
                    " straggler_peer={}({:.0}s)",
                    short_id(peer_id.as_ref()),
                    d.as_secs_f64()
                )
            })
            .unwrap_or_default();

        tracing::info!(
            target: "mosaic_progress",
            phase = "circuit.pass",
            "circuit.pass {} pass={} class={} sessions={} read={:.1}GiB avg={:.1}MB/s elapsed={:.0}s \
             read_gated={:.0}s({:.0}%) barrier_gated={:.0}s({:.0}%) \
             read_busy={:.0}s({:.0}%) barrier_busy={:.0}s({:.0}%){}",
            event,
            self.pass,
            self.class,
            self.sessions,
            self.bytes_read as f64 / (1024.0 * 1024.0 * 1024.0),
            self.bytes_read as f64 / secs / 1.0e6,
            secs,
            self.read_gated.as_secs_f64(),
            pct(self.read_gated),
            self.barrier_gated.as_secs_f64(),
            pct(self.barrier_gated),
            self.read_busy.as_secs_f64(),
            pct(self.read_busy),
            self.barrier_busy.as_secs_f64(),
            pct(self.barrier_busy),
            straggler,
        );
    }
}

/// Collect chunk-phase reports from all active workers.
///
/// Returns the set of workers that still have active sessions after processing
/// the chunk. Any worker that fails to report has its tracked jobs requeued.
async fn collect_chunk_reports(
    pass_seq: u64,
    active_worker_ids: &[usize],
    active_jobs_by_worker: &mut HashMap<usize, Vec<PendingCircuitJob>>,
    workers: &mut [WorkerHandle],
    report_timeout: Duration,
    pending_retry: &mut Vec<PendingCircuitJob>,
    peer_busy: &mut HashMap<PeerId, Duration>,
) -> Vec<usize> {
    let mut still_active: Vec<usize> = Vec::with_capacity(active_worker_ids.len());

    for &wid in active_worker_ids {
        let report = workers[wid].recv_report(pass_seq, report_timeout).await;
        match report {
            Some(WorkerReportKind::ChunkDone(report)) => {
                // Workers measure each session's chunk busy time in place,
                // so this attribution has no report-ordering skew.
                for (peer_id, busy) in report.peer_busy {
                    *peer_busy.entry(peer_id).or_default() += busy;
                }
                pending_retry.extend(report.evicted_jobs);
                if report.remaining_jobs.is_empty() {
                    active_jobs_by_worker.remove(&wid);
                    tracing::debug!(
                        worker = wid,
                        "all sessions evicted — worker idle for rest of pass"
                    );
                } else {
                    active_jobs_by_worker.insert(wid, report.remaining_jobs);
                    still_active.push(wid);
                }
            }
            Some(WorkerReportKind::PassAborted(_)) => {
                tracing::error!(
                    worker = wid,
                    pass = pass_seq,
                    "unexpected PassAborted during chunk processing"
                );
                if let Some(jobs) = active_jobs_by_worker.remove(&wid) {
                    pending_retry.extend(jobs);
                }
            }
            Some(WorkerReportKind::FinishDone(_)) => {
                tracing::error!(
                    worker = wid,
                    pass = pass_seq,
                    "unexpected FinishDone during chunk processing"
                );
                if let Some(jobs) = active_jobs_by_worker.remove(&wid) {
                    pending_retry.extend(jobs);
                }
            }
            None => {
                tracing::error!(
                    worker = wid,
                    pass = pass_seq,
                    "worker failed to report — requeueing sessions assigned to this worker"
                );
                if let Some(jobs) = active_jobs_by_worker.remove(&wid) {
                    pending_retry.extend(jobs);
                }
            }
        }
    }

    still_active
}

/// Send [`WorkerCommand::AbortPass`] to all active workers and collect their
/// aborted jobs for retry.
async fn collect_abort_reports(
    pass_seq: u64,
    active_worker_ids: &[usize],
    active_jobs_by_worker: &mut HashMap<usize, Vec<PendingCircuitJob>>,
    workers: &mut [WorkerHandle],
    pending_retry: &mut Vec<PendingCircuitJob>,
) {
    collect_abort_reports_with_timeout(
        pass_seq,
        active_worker_ids,
        active_jobs_by_worker,
        workers,
        COORDINATOR_ABORT_TIMEOUT,
        pending_retry,
    )
    .await;
}

/// Send [`WorkerCommand::AbortPass`] to all active workers and collect their
/// aborted jobs for retry, using the provided timeout.
async fn collect_abort_reports_with_timeout(
    pass_seq: u64,
    active_worker_ids: &[usize],
    active_jobs_by_worker: &mut HashMap<usize, Vec<PendingCircuitJob>>,
    workers: &mut [WorkerHandle],
    abort_timeout: Duration,
    pending_retry: &mut Vec<PendingCircuitJob>,
) {
    let mut awaiting_workers: Vec<usize> = Vec::with_capacity(active_worker_ids.len());
    for &wid in active_worker_ids {
        if workers[wid].send(WorkerCommand::AbortPass).await {
            awaiting_workers.push(wid);
        } else {
            tracing::error!(
                worker = wid,
                pass = pass_seq,
                "failed to send AbortPass — worker dead or stalled"
            );
            if let Some(jobs) = active_jobs_by_worker.remove(&wid) {
                pending_retry.extend(jobs);
            }
        }
    }

    for wid in awaiting_workers {
        match workers[wid].recv_report(pass_seq, abort_timeout).await {
            Some(WorkerReportKind::PassAborted(aborted_jobs)) => {
                active_jobs_by_worker.remove(&wid);
                pending_retry.extend(aborted_jobs);
            }
            Some(WorkerReportKind::ChunkDone(_)) | Some(WorkerReportKind::FinishDone(_)) => {
                tracing::error!(
                    worker = wid,
                    pass = pass_seq,
                    "unexpected report during abort phase"
                );
                if let Some(jobs) = active_jobs_by_worker.remove(&wid) {
                    pending_retry.extend(jobs);
                }
            }
            None => {
                tracing::error!(
                    worker = wid,
                    pass = pass_seq,
                    "worker failed to report abort — requeueing sessions assigned to this worker"
                );
                if let Some(jobs) = active_jobs_by_worker.remove(&wid) {
                    pending_retry.extend(jobs);
                }
            }
        }
    }
}

/// Send [`WorkerCommand::FinishPass`] to all active workers and collect
/// their [`FinishReport`]s.
#[cfg(test)]
async fn collect_finish_reports(
    pass_seq: u64,
    active_worker_ids: &[usize],
    active_jobs_by_worker: &mut HashMap<usize, Vec<PendingCircuitJob>>,
    workers: &mut [WorkerHandle],
    completion_tx: &kanal::AsyncSender<JobCompletion>,
    fault_tx: &kanal::AsyncSender<SchedulerFault>,
    pending_retry: &mut Vec<PendingCircuitJob>,
) {
    collect_finish_reports_with_timeout(
        pass_seq,
        active_worker_ids,
        active_jobs_by_worker,
        workers,
        completion_tx,
        fault_tx,
        COORDINATOR_FINISH_TIMEOUT,
        pending_retry,
    )
    .await;
}

/// Send [`WorkerCommand::FinishPass`] to all active workers and collect
/// their [`FinishReport`]s, using the provided timeout.
#[allow(clippy::too_many_arguments)]
async fn collect_finish_reports_with_timeout(
    pass_seq: u64,
    active_worker_ids: &[usize],
    active_jobs_by_worker: &mut HashMap<usize, Vec<PendingCircuitJob>>,
    workers: &mut [WorkerHandle],
    completion_tx: &kanal::AsyncSender<JobCompletion>,
    fault_tx: &kanal::AsyncSender<SchedulerFault>,
    finish_timeout: Duration,
    pending_retry: &mut Vec<PendingCircuitJob>,
) {
    // Send finish command to all active workers; only await reports from
    // workers that actually received it.
    let mut awaiting_workers: Vec<usize> = Vec::with_capacity(active_worker_ids.len());
    for &wid in active_worker_ids {
        if workers[wid].send(WorkerCommand::FinishPass).await {
            awaiting_workers.push(wid);
        } else {
            tracing::error!(
                worker = wid,
                pass = pass_seq,
                "failed to send FinishPass — worker dead or stalled"
            );
            if let Some(jobs) = active_jobs_by_worker.remove(&wid) {
                pending_retry.extend(jobs);
            }
        }
    }

    // Collect finish reports.
    for wid in awaiting_workers {
        match workers[wid].recv_report(pass_seq, finish_timeout).await {
            Some(WorkerReportKind::FinishDone(report)) => {
                active_jobs_by_worker.remove(&wid);
                for completion in report.completions {
                    let peer_id = completion.peer_id;
                    if completion_tx.send(completion).await.is_err() {
                        tracing::error!(
                            worker = wid,
                            "completion channel closed while forwarding finish report"
                        );
                        let _ = fault_tx
                            .send(SchedulerFault::CompletionChannelClosed {
                                source: "garbling_coordinator",
                                peer_id,
                            })
                            .await;
                        return;
                    }
                }
                pending_retry.extend(report.retry_jobs);
            }
            Some(WorkerReportKind::ChunkDone(_)) | Some(WorkerReportKind::PassAborted(_)) => {
                tracing::error!(
                    worker = wid,
                    pass = pass_seq,
                    "unexpected report during finish phase"
                );
                if let Some(jobs) = active_jobs_by_worker.remove(&wid) {
                    pending_retry.extend(jobs);
                }
            }
            None => {
                tracing::error!(
                    worker = wid,
                    pass = pass_seq,
                    "worker failed to report finish — requeueing sessions assigned to this worker"
                );
                if let Some(jobs) = active_jobs_by_worker.remove(&wid) {
                    pending_retry.extend(jobs);
                }
            }
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Batch intake
// ════════════════════════════════════════════════════════════════════════════

/// I/O profile of a circuit action inside a pass.
///
/// The pass barrier makes every session in a batch advance at the pace of
/// the slowest one, so mixing profiles is expensive:
/// - [`Self::Compute`] (`G3`/`E3`): pure CPU, no external I/O, eligible for lockstep SIMD batching.
/// - [`Self::Evaluation`] (`E8`): Critical withdrawal-dispute evaluation reading stored ciphertexts
///   from `TableStore`. Decoupled from [`Self::Transfer`] so slow WAN peers never head-of-line
///   block dispute evaluation.
/// - [`Self::Transfer`] (`G8`): Normal WAN table streaming to peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionClass {
    /// `process_chunk` never awaits external I/O: garbling commitment
    /// generation (G3) and verification re-garbling (E3).
    Compute,
    /// `process_chunk` reads stored ciphertext from `TableStore` during
    /// Critical withdrawal dispute evaluation (E8).
    Evaluation,
    /// `process_chunk` streams garbled ciphertext to a peer over WAN (G8).
    Transfer,
}

fn session_class(action: &CircuitAction) -> SessionClass {
    match action {
        CircuitAction::GarblerCommitment { .. } | CircuitAction::EvaluatorCommitment { .. } => {
            SessionClass::Compute
        }
        CircuitAction::EvaluatorEvaluation { .. } => SessionClass::Evaluation,
        CircuitAction::GarblerTransfer { .. } => SessionClass::Transfer,
    }
}

/// Identity of a job's work for duplicate suppression.
type JobKey = (PeerId, CircuitAction);

fn job_key(job: &PendingCircuitJob) -> JobKey {
    (job.peer_id, job.action.clone())
}

/// Push a fresh arrival unless an identical job (same peer, same action) is
/// already live, counting the suppression instead.
///
/// A waiting evaluator re-sends its table transfer request on a timer, and
/// the STF deliberately serves every request — so without suppression each
/// repeat minted another queued copy of the same job, growing the backlog
/// with elapsed wait time (~60 copies per real table) instead of
/// outstanding work, and letting whichever peer waited longest fill entire
/// passes with its own duplicates.
fn admit(
    backlog: &mut VecDeque<PendingCircuitJob>,
    live: &mut HashSet<JobKey>,
    suppressed: &mut usize,
    job: PendingCircuitJob,
) {
    if live.insert(job_key(&job)) {
        backlog.push_back(job);
    } else {
        *suppressed += 1;
    }
}

/// One counter line per intake drain, never a line per suppression — a
/// retry storm must not become a log storm.
fn log_suppressed(suppressed: usize, backlog: &VecDeque<PendingCircuitJob>) {
    if suppressed > 0 {
        tracing::info!(
            suppressed,
            backlog = backlog.len(),
            "suppressed duplicate submissions of live circuit jobs"
        );
    }
}

/// Collect the next pass batch from the backlog and the submission channel.
///
/// Blocks until at least one job is available, then keeps the batch window
/// (`batch_timeout`) open for further arrivals, starting the pass early the
/// moment the lead session class's concurrency cap (`max_concurrent_compute`
/// for [`SessionClass::Compute`], `max_concurrent_io` for
/// [`SessionClass::Evaluation`] and [`SessionClass::Transfer`])
/// is on hand. Selection is the backlog front — plain FIFO, where position is
/// set by when a job entered the backlog (fresh arrival or requeue). Arrivals
/// duplicating a job already in the backlog are dropped (see [`admit`]).
///
/// Returns `None` when the submission channel is closed and the backlog is
/// empty: shutdown.
async fn collect_batch(
    backlog: &mut VecDeque<PendingCircuitJob>,
    submit_rx: &kanal::AsyncReceiver<PendingCircuitJob>,
    max_concurrent_compute: usize,
    max_concurrent_io: usize,
    batch_timeout: Duration,
) -> Option<Vec<PendingCircuitJob>> {
    // Clamp both caps to >= 1 so a programmatically constructed zero cap can
    // never return empty batches and spin the coordinator loop at 100% CPU.
    let max_concurrent_compute = max_concurrent_compute.max(1);
    let max_concurrent_io = max_concurrent_io.max(1);
    let cap_for = |class: SessionClass| match class {
        SessionClass::Compute => max_concurrent_compute,
        SessionClass::Evaluation | SessionClass::Transfer => max_concurrent_io,
    };

    // Intake happens only between passes, so everything live is in the
    // backlog right now: jobs from the last pass have completed, been
    // dropped, or re-entered via `requeue_bounced`.
    let mut live: HashSet<JobKey> = backlog.iter().map(job_key).collect();
    let mut suppressed = 0usize;

    if backlog.is_empty() {
        match submit_rx.recv().await {
            Ok(job) => admit(backlog, &mut live, &mut suppressed, job),
            Err(_) => return None,
        }
    }

    let deadline = monoio::time::Instant::now() + batch_timeout;
    loop {
        // A full backlog is not necessarily the next batch: a more urgent
        // job may already be waiting in the submission channel. Move all
        // currently available arrivals into the backlog before priority and
        // class selection so they can influence the pass that starts now.
        while let Ok(Some(job)) = submit_rx.try_recv() {
            admit(backlog, &mut live, &mut suppressed, job);
        }

        // Priority sorting below determines which class leads the pass.
        // Only that class can fill this batch: counting other-class jobs
        // would end the window early and re-fragment passes.
        let lead_class = session_class(
            &backlog
                .iter()
                .min_by_key(|job| job.priority)
                .expect("backlog non-empty after blocking recv")
                .action,
        );
        let lead_cap = cap_for(lead_class);
        let lead_count = backlog
            .iter()
            .filter(|job| session_class(&job.action) == lead_class)
            .count();
        if lead_count >= lead_cap {
            break;
        }

        let remaining = deadline.saturating_duration_since(monoio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match monoio::time::timeout(remaining, submit_rx.recv()).await {
            Ok(Ok(job)) => admit(backlog, &mut live, &mut suppressed, job),
            Ok(Err(_)) => break, // Channel closed — run what we have.
            Err(_) => break,     // Window elapsed — start the pass.
        }
    }
    log_suppressed(suppressed, backlog);

    // Most urgent first (`Critical = 0` sorts lowest). The sort is stable,
    // so FIFO order — including retries-at-the-back — is preserved within
    // each priority class.
    backlog.make_contiguous().sort_by_key(|job| job.priority);

    // One pass serves one session class. The lead job (most urgent, then
    // oldest) picks the class; other-class jobs keep their backlog
    // positions and lead a subsequent pass. This costs an extra circuit
    // read per class but keeps compute passes at CPU pace instead of the
    // pace of whichever peer is slowest — and it cannot starve: skipped
    // jobs only ever move toward the front.
    let lead_class = session_class(
        &backlog
            .front()
            .expect("backlog non-empty after blocking recv")
            .action,
    );
    let lead_cap = cap_for(lead_class);
    let mut batch = Vec::with_capacity(lead_cap);
    let mut rest = VecDeque::with_capacity(backlog.len());
    for job in backlog.drain(..) {
        if batch.len() < lead_cap && session_class(&job.action) == lead_class {
            batch.push(job);
        } else {
            rest.push_back(job);
        }
    }
    *backlog = rest;
    Some(batch)
}

/// Re-enter bounced jobs (transient create failures, evictions, finish
/// retries) at the back of the backlog.
///
/// The channel is drained first: anything submitted while the pass ran
/// arrived *before* these jobs bounced, so it belongs ahead of them.
/// Without the drain, requeues would slot in ahead of work that had been
/// waiting in the channel for the whole pass.
///
/// Bounced jobs count as live for duplicate suppression: a re-request that
/// raced the bounce must not double the job across the requeue.
fn requeue_bounced(
    backlog: &mut VecDeque<PendingCircuitJob>,
    submit_rx: &kanal::AsyncReceiver<PendingCircuitJob>,
    bounced: &mut Vec<PendingCircuitJob>,
) {
    let mut live: HashSet<JobKey> = backlog.iter().chain(bounced.iter()).map(job_key).collect();
    let mut suppressed = 0usize;
    while let Ok(Some(job)) = submit_rx.try_recv() {
        admit(backlog, &mut live, &mut suppressed, job);
    }
    log_suppressed(suppressed, backlog);
    backlog.extend(bounced.drain(..).map(|mut job| {
        // Each bounce is a fresh queue stint: `queue_wait` on the next
        // assignment line measures this stint, `attempts` counts the bounces.
        job.attempts += 1;
        job.queued_at = Instant::now();
        job
    }));
}

/// Create live sessions for a batch, concurrently.
///
/// Session creation is far from free — for a transfer it is storage reads,
/// the ~1 GB session allocation, a scheduler hint, a bulk-stream open and
/// the translation writes, all against a remote peer. Run serially, a
/// batch paid those latencies end to end while every worker sat idle
/// (worst case minutes per pass); `join_all` overlaps them so the pass
/// starts after the slowest creation, not the sum.
///
/// Failure handling per job: `AlreadyComplete` drops the job (idempotent
/// success), transient failures push it to `pending_retry` (re-entering the
/// backlog at the back via `requeue_bounced`), `Concluded` returns the
/// completion for delivery without a pass, and permanent failures are logged
/// and dropped.
async fn create_sessions(
    factory: &dyn SessionFactory,
    jobs: Vec<PendingCircuitJob>,
    pending_retry: &mut Vec<PendingCircuitJob>,
) -> (Vec<ActiveSession>, Vec<JobCompletion>) {
    let creations = futures::future::join_all(jobs.into_iter().map(|job| async move {
        let result = factory.create_session(&job).await;
        (job, result)
    }))
    .await;

    let mut sessions: Vec<ActiveSession> = Vec::with_capacity(creations.len());
    let mut concluded: Vec<JobCompletion> = Vec::new();
    for (job, result) in creations {
        match result {
            Ok(session) => {
                sessions.push(ActiveSession {
                    peer_id: job.peer_id,
                    job,
                    session,
                });
            }
            Err(CircuitError::AlreadyComplete) => {
                // The state machine no longer needs this work — either it
                // already recorded it as done (e.g. a duplicate transfer
                // job for a table the evaluator receipted) or it has moved
                // past the step (incl. aborted setups). Idempotent success
                // — drop the job. No completion is sent: the SM treats
                // these completions as informational and has moved on.
                tracing::info!(
                    peer = %job.peer_id,
                    action = ?job.action,
                    "action no longer required per state machine — dropping job"
                );
            }
            Err(CircuitError::StorageUnavailable) => {
                // Transient — data not yet written by STF. Keep for retry.
                tracing::debug!(
                    peer = %job.peer_id,
                    action = ?job.action,
                    "session storage unavailable — will retry next pass"
                );
                pending_retry.push(job);
            }
            Err(CircuitError::TransientFailure(reason)) => {
                // Transient — e.g. peer not ready for bulk stream. Keep for retry.
                tracing::debug!(
                    peer = %job.peer_id,
                    action = ?job.action,
                    reason,
                    "transient setup failure — will retry next pass"
                );
                pending_retry.push(job);
            }
            Err(CircuitError::Concluded(completion)) => {
                // Setup already determined the result (e.g. a stored table
                // failed an integrity check). A retry cannot change it, so
                // deliver the completion and drop the job.
                tracing::info!(
                    peer = %job.peer_id,
                    action = ?job.action,
                    "session setup concluded without a pass — delivering completion"
                );
                concluded.push(JobCompletion {
                    peer_id: job.peer_id,
                    completion: *completion,
                });
            }
            Err(e) => {
                // Permanent failure (SetupFailed, ChunkFailed during setup).
                // This is a programming error — the action cannot be retried.
                tracing::error!(
                    ?e,
                    peer = %job.peer_id,
                    action = ?job.action,
                    "permanent session creation failure — action dropped"
                );
            }
        }
    }
    (sessions, concluded)
}

/// Deliver completions that session setup produced without a pass.
async fn forward_concluded(
    concluded: Vec<JobCompletion>,
    completion_tx: &kanal::AsyncSender<JobCompletion>,
    fault_tx: &kanal::AsyncSender<SchedulerFault>,
) {
    for completion in concluded {
        let peer_id = completion.peer_id;
        if completion_tx.send(completion).await.is_err() {
            tracing::error!("completion channel closed while forwarding a concluded session setup");
            let _ = fault_tx
                .send(SchedulerFault::CompletionChannelClosed {
                    source: "garbling_coordinator",
                    peer_id,
                })
                .await;
            return;
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Worker thread
// ════════════════════════════════════════════════════════════════════════════

/// Drive `process_chunk` on every session concurrently, returning the
/// ascending indices of sessions that errored or timed out.
///
/// The sessions are polled as one interleaved set rather than one after
/// another. This is load-bearing for transfer sessions: their
/// `process_chunk` awaits a network write that blocks on the peer's
/// receive window, and garbling outruns the wire by roughly an order of
/// magnitude, so in steady state essentially every write blocks. Driven
/// sequentially, N sessions on one worker serve their peers in strict
/// alternation and each peer gets ~1/N of the worker's throughput even
/// though the peers are entirely independent. Driven concurrently, all N
/// peers drain at once for the duration of the chunk.
///
/// This removes the serialization *within* a chunk only. The coordinator
/// still barriers across workers between chunks (see [`run_pass`]), so a
/// slow peer continues to gate the pass at chunk granularity.
///
/// # Eviction: strike budget, never mid-chunk cancellation between strikes
///
/// A pass covers tens of thousands of chunks, so eviction policy is
/// survival math: killing a session on its *first* slow chunk makes table
/// completion probability `(1 - p)^n_chunks` — brutal even for tiny per-
/// chunk stall probabilities, and an evicted transfer restarts from block
/// zero (no resumption yet). Instead a session gets `stall_strikes`
/// consecutive `chunk_timeout` intervals: each expiry logs a strike and
/// **keeps polling the same future**; only the final strike drops it.
///
/// Cancelling and re-running `process_chunk` between strikes would be
/// unsound for transfer sessions — the future is dropped at an await point
/// mid-write, and re-garbling the chunk onto the same stream would emit
/// duplicate bytes. Eviction (dropping the whole session and its stream)
/// is the only safe response to a cancelled chunk, which is why strikes
/// extend the budget *without* cancelling.
/// Drive `process_chunk` on every worker unit concurrently, returning the
/// ascending indices of units that errored or timed out.
async fn process_chunk_on_units(
    worker_id: usize,
    pass: u64,
    units: &mut [WorkerUnit],
    chunk: &Arc<OwnedChunk>,
    chunk_timeout: Duration,
    stall_strikes: u32,
) -> (Vec<usize>, Vec<(PeerId, Duration)>) {
    let stall_strikes = stall_strikes.max(1);
    let results = futures::future::join_all(units.iter_mut().enumerate().map(
        |(index, unit)| async move {
            let started = Instant::now();
            let (peers, mut fut): (Vec<PeerId>, _) = match unit {
                WorkerUnit::Single(active) => {
                    (vec![active.peer_id], active.session.process_chunk(chunk))
                }
                WorkerUnit::Batch { jobs, session } => (
                    jobs.iter().map(|j| j.peer_id).collect(),
                    session.process_chunk(chunk),
                ),
            };
            let lead_peer = peers[0];
            let mut strikes = 0u32;
            let result = loop {
                match monoio::time::timeout(chunk_timeout, &mut fut).await {
                    Ok(res) => break Some(res),
                    Err(_) => {
                        strikes += 1;
                        if strikes >= stall_strikes {
                            break None;
                        }
                        tracing::warn!(
                            worker = worker_id,
                            pass,
                            peer = %lead_peer,
                            lanes = peers.len(),
                            strikes,
                            budget = stall_strikes,
                            timeout_ms = chunk_timeout.as_millis(),
                            "session slow on chunk — striking, still polling"
                        );
                    }
                }
            };
            (index, peers, result, started.elapsed())
        },
    ))
    .await;

    let mut evicted_indices = Vec::new();
    let mut peer_busy = Vec::with_capacity(results.len());
    for (index, peers, result, busy) in results {
        let lead_peer = peers[0];
        let lanes = peers.len();
        for peer_id in peers {
            peer_busy.push((peer_id, busy));
        }
        match result {
            Some(Ok(())) => { /* unit keeping up */ }
            Some(Err(e)) => {
                tracing::warn!(
                    worker = worker_id,
                    pass,
                    ?e,
                    peer = %lead_peer,
                    lanes,
                    "session error — evicting for retry"
                );
                evicted_indices.push(index);
            }
            None => {
                tracing::warn!(
                    worker = worker_id,
                    pass,
                    peer = %lead_peer,
                    lanes,
                    strikes = stall_strikes,
                    "session exhausted its stall budget on one chunk — evicting for retry"
                );
                evicted_indices.push(index);
            }
        }
    }
    evicted_indices.sort_unstable();
    (evicted_indices, peer_busy)
}

#[cfg(test)]
async fn process_chunk_on_sessions(
    _worker_id: usize,
    _pass: u64,
    sessions: &mut [ActiveSession],
    chunk: &Arc<OwnedChunk>,
    chunk_timeout: Duration,
    stall_strikes: u32,
) -> (Vec<usize>, Vec<(PeerId, Duration)>) {
    let stall_strikes = stall_strikes.max(1);
    let results =
        futures::future::join_all(sessions.iter_mut().enumerate().map(|(index, active)| {
            let peer_id = active.peer_id;
            let session = &mut active.session;
            async move {
                let started = Instant::now();
                let mut fut = session.process_chunk(chunk);
                let mut strikes = 0u32;
                let result = loop {
                    match monoio::time::timeout(chunk_timeout, &mut fut).await {
                        Ok(res) => break Some(res),
                        Err(_) => {
                            strikes += 1;
                            if strikes >= stall_strikes {
                                break None;
                            }
                        }
                    }
                };
                (index, peer_id, result, started.elapsed())
            }
        }))
        .await;

    let mut evicted_indices = Vec::new();
    let mut peer_busy = Vec::with_capacity(results.len());
    for (index, peer_id, result, busy) in results {
        peer_busy.push((peer_id, busy));
        if !matches!(result, Some(Ok(()))) {
            evicted_indices.push(index);
        }
    }
    evicted_indices.sort_unstable();
    (evicted_indices, peer_busy)
}

/// Finalize a worker's units concurrently, splitting outcomes into completions
/// and retry jobs (input order preserved).
async fn finish_units(
    worker_id: usize,
    units: Vec<WorkerUnit>,
) -> (Vec<JobCompletion>, Vec<PendingCircuitJob>) {
    let unit_outcomes = futures::future::join_all(units.into_iter().map(|unit| async move {
        match unit {
            WorkerUnit::Single(ActiveSession {
                peer_id,
                job,
                session,
            }) => vec![(peer_id, job, session.finish().await)],
            WorkerUnit::Batch { jobs, session } => {
                let outcomes = session.finish().await;
                let mut paired = Vec::with_capacity(jobs.len());
                let mut outcome_iter = outcomes.into_iter();
                for job in jobs {
                    let outcome = outcome_iter.next().unwrap_or_else(|| {
                        tracing::error!(
                            worker = worker_id,
                            peer = %job.peer_id,
                            "batched compute session returned fewer outcomes than jobs — requeueing"
                        );
                        HandlerOutcome::Retry
                    });
                    paired.push((job.peer_id, job, outcome));
                }
                paired
            }
        }
    }))
    .await;

    let mut completions: Vec<JobCompletion> = Vec::new();
    let mut retry_jobs: Vec<PendingCircuitJob> = Vec::new();
    for (peer_id, job, outcome) in unit_outcomes.into_iter().flatten() {
        match outcome {
            HandlerOutcome::Done(completion) => {
                completions.push(JobCompletion {
                    peer_id,
                    completion,
                });
            }
            HandlerOutcome::Retry => {
                tracing::debug!(
                    worker = worker_id,
                    ?peer_id,
                    "session finished with Retry — requeueing"
                );
                retry_jobs.push(job);
            }
        }
    }
    (completions, retry_jobs)
}

#[cfg(test)]
async fn finish_sessions(
    worker_id: usize,
    sessions: Vec<ActiveSession>,
) -> (Vec<JobCompletion>, Vec<PendingCircuitJob>) {
    finish_units(
        worker_id,
        sessions.into_iter().map(WorkerUnit::Single).collect(),
    )
    .await
}

/// Abort evicted units concurrently and return their jobs only after all
/// asynchronous teardown has completed.
async fn abort_units(worker_id: usize, units: Vec<WorkerUnit>) -> Vec<PendingCircuitJob> {
    let aborted = futures::future::join_all(units.into_iter().map(|unit| async move {
        match unit {
            WorkerUnit::Single(ActiveSession {
                peer_id,
                job,
                session,
            }) => {
                session.abort().await;
                tracing::debug!(
                    worker = worker_id,
                    ?peer_id,
                    "evicted session teardown complete"
                );
                vec![job]
            }
            WorkerUnit::Batch { jobs, session } => {
                session.abort().await;
                tracing::debug!(
                    worker = worker_id,
                    lanes = jobs.len(),
                    "evicted batched compute session teardown complete"
                );
                jobs
            }
        }
    }))
    .await;

    aborted.into_iter().flatten().collect()
}

#[cfg(test)]
async fn abort_sessions(worker_id: usize, sessions: Vec<ActiveSession>) -> Vec<PendingCircuitJob> {
    abort_units(
        worker_id,
        sessions.into_iter().map(WorkerUnit::Single).collect(),
    )
    .await
}

/// Main loop for a garbling worker thread.
///
/// Receives sessions and chunk commands from the coordinator's main thread.
/// Processes its own sessions concurrently per chunk, in parallel with the
/// other workers. Reports completed results back to the coordinator.
async fn worker_loop(
    id: usize,
    chunk_timeout: Duration,
    stall_strikes: u32,
    command_rx: kanal::AsyncReceiver<WorkerCommand>,
    report_tx: kanal::AsyncSender<WorkerReport>,
) {
    async move {
        tracing::debug!(
            chunk_timeout_ms = chunk_timeout.as_millis(),
            "garbling worker started"
        );

        let mut units: Vec<WorkerUnit> = Vec::new();
        let mut current_pass: u64 = 0;

        loop {
            let command = match command_rx.recv().await {
                Ok(cmd) => cmd,
                Err(_) => break, // Channel closed — coordinator shutting down.
            };

            match command {
                WorkerCommand::AssignSessions {
                    pass,
                    units: new_units,
                } => {
                    if !units.is_empty() {
                        // A prior pass timed out in the coordinator before
                        // sending FinishPass/AbortPass; abort abandoned
                        // sessions cleanly so transfer streams reset rather
                        // than dropping with FIN.
                        let stale = std::mem::take(&mut units);
                        let _ = abort_units(id, stale).await;
                    }
                    tracing::debug!(
                        worker = id,
                        pass,
                        units = new_units.len(),
                        "received session assignment"
                    );
                    units = new_units;
                    current_pass = pass;
                }

                WorkerCommand::ProcessChunk(chunk) => {
                    let (evicted_indices, peer_busy) = process_chunk_on_units(
                        id,
                        current_pass,
                        &mut units,
                        &chunk,
                        chunk_timeout,
                        stall_strikes,
                    )
                    .await;

                    // Remove evicted units (reverse order for stable indices)
                    // and collect their jobs for retry.
                    let mut evicted_units: Vec<WorkerUnit> =
                        Vec::with_capacity(evicted_indices.len());
                    for &idx in evicted_indices.iter().rev() {
                        evicted_units.push(units.remove(idx));
                    }
                    let evicted_jobs = abort_units(id, evicted_units).await;

                    let mut remaining_jobs = Vec::new();
                    for unit in &units {
                        unit.clone_jobs(&mut remaining_jobs);
                    }

                    let report = WorkerReport {
                        pass: current_pass,
                        kind: WorkerReportKind::ChunkDone(ChunkReport {
                            evicted_jobs,
                            remaining_jobs,
                            peer_busy,
                        }),
                    };
                    if report_tx.send(report).await.is_err() {
                        tracing::error!(worker = id, "report channel closed — exiting");
                        break;
                    }
                }

                WorkerCommand::AbortPass => {
                    let aborted_jobs = abort_units(id, std::mem::take(&mut units)).await;

                    let report = WorkerReport {
                        pass: current_pass,
                        kind: WorkerReportKind::PassAborted(aborted_jobs),
                    };
                    if report_tx.send(report).await.is_err() {
                        tracing::error!(worker = id, "report channel closed — exiting");
                        break;
                    }
                }

                WorkerCommand::FinishPass => {
                    let (completions, retry_jobs) =
                        finish_units(id, std::mem::take(&mut units)).await;

                    let report = WorkerReport {
                        pass: current_pass,
                        kind: WorkerReportKind::FinishDone(FinishReport {
                            completions,
                            retry_jobs,
                        }),
                    };
                    if report_tx.send(report).await.is_err() {
                        tracing::error!(worker = id, "report channel closed — exiting");
                        break;
                    }
                }

                WorkerCommand::Shutdown => {
                    tracing::debug!(worker = id, "received shutdown command");
                    break;
                }
            }
        }

        // If we exit with sessions still assigned (e.g. channel closed mid-pass),
        // the coordinator still holds recoverable job ownership and can requeue them.
        if !units.is_empty() {
            tracing::warn!(
                worker = id,
                units = units.len(),
                "worker exiting with active sessions"
            );
        }

        tracing::debug!("garbling worker shut down");
    }
    .instrument(tracing::debug_span!(
        "job_scheduler.garbling_worker",
        worker = id
    ))
    .await;
}

// ════════════════════════════════════════════════════════════════════════════
// Block conversion & dual-format circuit chunk sources
// ════════════════════════════════════════════════════════════════════════════

/// Result of reading the next circuit chunk during a pass.
enum ChunkReadResult {
    /// Successfully read a chunk of circuit gates (v5c blocks or zero-copy CKT6 batch).
    Chunk(Arc<OwnedChunk>),
    /// Reached clean end-of-file for the circuit.
    Eof,
    /// Encountered a read, checksum, or decode error mid-pass; abort fail-closed.
    Error,
}

/// Source of sequential circuit chunks for [`drive_pass_chunks`].
trait ChunkSource {
    async fn next_chunk(&mut self) -> ChunkReadResult;
}

/// Dual-format [`ChunkSource`] auto-detecting `CKT v6` (`"ckt-Zk2u"`) and
/// legacy `v5c` (`"Zk2u"`) circuit files.
enum CircuitChunkSource {
    V5c(Box<V5cChunkSource>),
    V6(Box<V6ChunkSource>),
}

impl CircuitChunkSource {
    /// Open `path` by inspecting its leading 8 magic bytes.
    fn open(path: &Path) -> io::Result<Self> {
        let mut f = std::fs::File::open(path)?;
        let mut magic = [0u8; 8];
        f.read_exact(&mut magic)?;
        drop(f);

        if magic == V6_MAGIC {
            let reader = ReaderV6::open(path).map_err(|e| match e {
                ckt_fmtv6::V6Error::Io(io_err) => io_err,
                other => io::Error::new(io::ErrorKind::InvalidData, other),
            })?;
            Ok(Self::V6(Box::new(V6ChunkSource { reader })))
        } else if magic[..4] == V5C_MAGIC {
            let reader = ReaderV5c::open(path)?;
            let total_gates = reader.header().total_gates();
            Ok(Self::V5c(Box::new(V5cChunkSource {
                reader,
                total_gates,
                block_idx: 0,
            })))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unrecognized circuit file magic: {magic:?}"),
            ))
        }
    }
}

impl ChunkSource for CircuitChunkSource {
    async fn next_chunk(&mut self) -> ChunkReadResult {
        match self {
            Self::V5c(s) => s.next_chunk().await,
            Self::V6(s) => s.next_chunk().await,
        }
    }
}

/// [`ChunkSource`] backed by a [`ReaderV5c`].
struct V5cChunkSource {
    reader: ReaderV5c,
    total_gates: u64,
    block_idx: usize,
}

impl ChunkSource for V5cChunkSource {
    async fn next_chunk(&mut self) -> ChunkReadResult {
        read_next_chunk(&mut self.reader, self.total_gates, &mut self.block_idx).await
    }
}

/// Zero-copy [`ChunkSource`] backed by a [`ReaderV6`].
///
/// Streams pre-decoded, checksum-verified `Arc<DecodedBatch>` values directly
/// into [`OwnedChunk::V6`] without any `convert_block` memcpy, and propagates
/// every checksum, decode, or I/O error fail-closed as [`ChunkReadResult::Error`].
struct V6ChunkSource {
    reader: ReaderV6,
}

impl ChunkSource for V6ChunkSource {
    async fn next_chunk(&mut self) -> ChunkReadResult {
        match self.reader.next_batch_async().await {
            Ok(Some(batch)) => ChunkReadResult::Chunk(Arc::new(OwnedChunk::from_v6_batch(batch))),
            Ok(None) => ChunkReadResult::Eof,
            Err(e) => {
                tracing::error!(%e, "CKT6 circuit read/decode error mid-pass");
                ChunkReadResult::Error
            }
        }
    }
}

/// Read and convert the next v5c circuit chunk, distinguishing clean EOF from a
/// read error so the coordinator aborts fail-closed rather than finalizing
/// truncated passes.
async fn read_next_chunk(
    reader: &mut ReaderV5c,
    total_gates: u64,
    block_idx: &mut usize,
) -> ChunkReadResult {
    match reader.next_blocks_chunk().await {
        Ok(Some(reader_chunk)) => {
            // Convert borrowed blocks to owned, wrap in Arc for sharing.
            let owned = convert_chunk(&reader_chunk, total_gates, block_idx);
            ChunkReadResult::Chunk(Arc::new(owned))
        }
        Ok(None) => ChunkReadResult::Eof,
        Err(e) => {
            tracing::error!(%e, "circuit read error mid-pass");
            ChunkReadResult::Error
        }
    }
}

/// Convert a borrowed chunk of blocks from the circuit reader into an owned
/// [`OwnedChunk`] suitable for sharing across workers via [`Arc`].
fn convert_chunk(
    reader_chunk: &ckt_fmtv5_types::v5::c::Chunk<'_>,
    total_gates: u64,
    block_idx: &mut usize,
) -> OwnedChunk {
    let mut blocks = Vec::new();

    for block in reader_chunk.blocks_iter() {
        let num_gates = get_block_num_gates(total_gates, *block_idx);
        *block_idx += 1;

        blocks.push(convert_block(block, num_gates));
    }

    OwnedChunk::from_v5c_blocks(blocks)
}

/// Convert a single borrowed [`Block`] into an [`OwnedBlock`].
///
/// Copies the gate data (in1, in2, out as raw bytes) and gate type bits.
/// Each block is ~256 KiB — this copy is negligible compared to the
/// garbling/evaluation work done by sessions.
fn convert_block(block: &Block, num_gates: usize) -> OwnedBlock {
    // Copy gate data: num_gates × 12 bytes (3 × u32 LE).
    let gate_bytes = num_gates * GATE_SIZE;
    let gate_ptr = block.gates.as_ptr() as *const u8;
    // SAFETY: `Block::gates` is a contiguous array of `Gate` structs, each
    // containing three `u32` fields (in1, in2, out) with no padding (same-
    // sized fields guarantee no inter-field padding on all targets). The
    // resulting byte slice is immediately copied into a Vec, so no aliasing
    // concerns. `gate_bytes = num_gates * 12` never exceeds the allocation
    // because `num_gates <= block.gates.len()` (enforced by the caller via
    // `get_block_num_gates`).
    let gate_data = unsafe { std::slice::from_raw_parts(gate_ptr, gate_bytes) }.to_vec();

    // Copy gate type bits: ceil(num_gates / 8) bytes.
    let type_bytes = num_gates.div_ceil(8);
    let gate_types = block.types[..type_bytes].to_vec();

    OwnedBlock {
        gate_data,
        gate_types,
        num_gates,
    }
}

#[cfg(test)]
mod v6_parity_tests;

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        future::Future,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::Poll,
        time::Duration,
    };

    use mosaic_cac_types::{
        GarblingSeed, Index, Seed,
        state_machine::garbler::{ActionId, ActionResult},
    };
    use mosaic_job_api::{
        ActionCompletion, CircuitAction, CreateSessionFuture, HandlerOutcome, PendingCircuitJob,
        Priority,
    };

    use super::*;

    struct NoopSession;

    struct NoBatchFactory;

    impl SessionFactory for NoBatchFactory {
        fn create_session<'a>(&'a self, _job: &'a PendingCircuitJob) -> CreateSessionFuture<'a> {
            Box::pin(async { Ok(Box::new(NoopSession) as Box<dyn CircuitSession>) })
        }
    }

    impl CircuitSession for NoopSession {
        fn process_chunk(
            &mut self,
            _chunk: &Arc<OwnedChunk>,
        ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }

        fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
            Box::pin(async {
                HandlerOutcome::Done(ActionCompletion::Garbler {
                    id: ActionId::SendCommitMsgHeader,
                    result: ActionResult::CommitMsgHeaderAcked,
                })
            })
        }
    }

    fn run_monoio<F>(future: F)
    where
        F: Future<Output = ()> + 'static,
    {
        monoio::RuntimeBuilder::<monoio::FusionDriver>::new()
            .enable_timer()
            .build()
            .expect("build monoio runtime")
            .block_on(future);
    }

    fn sample_job(peer_byte: u8) -> PendingCircuitJob {
        sample_job_with_priority(peer_byte, Priority::Normal)
    }

    fn sample_job_with_priority(peer_byte: u8, priority: Priority) -> PendingCircuitJob {
        PendingCircuitJob::new(
            PeerId::from([peer_byte; 32]),
            CircuitAction::GarblerTransfer {
                seed: GarblingSeed::from([peer_byte; 32]),
            },
            priority,
        )
    }

    fn sample_completion(peer_id: PeerId) -> JobCompletion {
        JobCompletion {
            peer_id,
            completion: ActionCompletion::Garbler {
                id: ActionId::GeneratePolynomialCommitments(
                    Seed::from([9; 32]),
                    mosaic_cac_types::state_machine::garbler::Wire::Output,
                ),
                result: ActionResult::CommitMsgHeaderAcked,
            },
        }
    }

    #[test]
    fn run_pass_requeues_jobs_when_assignment_fails() {
        run_monoio(async {
            let (command_tx, _command_rx) = kanal::bounded_async(1);
            let (report_tx, report_rx) = kanal::bounded_async(1);
            let _ = command_tx.close();
            drop(report_tx);

            let mut workers = vec![WorkerHandle {
                id: 0,
                command_tx,
                report_rx,
                thread: None,
            }];

            let job = sample_job(1);
            let sessions = vec![ActiveSession {
                peer_id: job.peer_id,
                job: job.clone(),
                session: Box::new(NoopSession),
            }];

            let (completion_tx, _completion_rx) = kanal::bounded_async(1);
            let (fault_tx, _fault_rx) = kanal::bounded_async(1);
            let mut pending_retry = Vec::new();
            run_pass(
                &GarblingConfig {
                    worker_threads: 1,
                    max_concurrent_compute: 1,
                    max_concurrent_io: 1,
                    circuit_path: PathBuf::new(),
                    batch_timeout: Duration::from_millis(1),
                    chunk_timeout: Duration::from_millis(1),
                    chunk_stall_strikes: 1,
                },
                &NoBatchFactory,
                1,
                sessions,
                &mut workers,
                &completion_tx,
                &fault_tx,
                &mut pending_retry,
            )
            .await;

            assert_eq!(pending_retry.len(), 1);
            assert_eq!(pending_retry[0].peer_id, job.peer_id);
        });
    }

    #[test]
    fn collect_chunk_reports_requeues_jobs_when_worker_misses_report() {
        run_monoio(async {
            let (command_tx, _command_rx) = kanal::bounded_async(1);
            let (_report_tx, report_rx) = kanal::bounded_async(1);

            let mut workers = vec![WorkerHandle {
                id: 0,
                command_tx,
                report_rx,
                thread: None,
            }];

            let job = sample_job(2);
            let mut active_jobs_by_worker = HashMap::from([(0usize, vec![job.clone()])]);
            let mut pending_retry = Vec::new();
            let still_active = collect_chunk_reports(
                1,
                &[0],
                &mut active_jobs_by_worker,
                &mut workers,
                Duration::from_millis(1),
                &mut pending_retry,
                &mut HashMap::new(),
            )
            .await;

            assert!(still_active.is_empty());
            assert!(active_jobs_by_worker.is_empty());
            assert_eq!(pending_retry.len(), 1);
            assert_eq!(pending_retry[0].peer_id, job.peer_id);
        });
    }

    #[test]
    fn collect_finish_reports_forwards_completions_and_requeues_retries() {
        run_monoio(async {
            let (command_tx, _command_rx) = kanal::bounded_async(1);
            let (report_tx, report_rx) = kanal::bounded_async(1);

            let peer_id = PeerId::from([3; 32]);
            let retry_job = sample_job(4);
            report_tx
                .send(WorkerReport {
                    pass: 7,
                    kind: WorkerReportKind::FinishDone(FinishReport {
                        completions: vec![sample_completion(peer_id)],
                        retry_jobs: vec![retry_job.clone()],
                    }),
                })
                .await
                .expect("send finish report");

            let mut workers = vec![WorkerHandle {
                id: 0,
                command_tx,
                report_rx,
                thread: None,
            }];

            let mut active_jobs_by_worker = HashMap::from([(0usize, vec![sample_job(5)])]);
            let (completion_tx, completion_rx) = kanal::bounded_async(2);
            let (fault_tx, _fault_rx) = kanal::bounded_async(1);
            let mut pending_retry = Vec::new();

            collect_finish_reports(
                7,
                &[0],
                &mut active_jobs_by_worker,
                &mut workers,
                &completion_tx,
                &fault_tx,
                &mut pending_retry,
            )
            .await;

            assert!(active_jobs_by_worker.is_empty());
            assert_eq!(pending_retry.len(), 1);
            assert_eq!(pending_retry[0].peer_id, retry_job.peer_id);

            let forwarded = completion_rx
                .recv()
                .await
                .expect("receive forwarded completion");
            assert_eq!(forwarded.peer_id, peer_id);
        });
    }

    #[test]
    fn collect_finish_reports_requeues_jobs_when_worker_misses_finish_report() {
        run_monoio(async {
            let (command_tx, _command_rx) = kanal::bounded_async(1);
            let (_report_tx, report_rx) = kanal::bounded_async(1);

            let mut workers = vec![WorkerHandle {
                id: 0,
                command_tx,
                report_rx,
                thread: None,
            }];

            let job = sample_job(6);
            let mut active_jobs_by_worker = HashMap::from([(0usize, vec![job.clone()])]);
            let (completion_tx, _completion_rx) = kanal::bounded_async(1);
            let (fault_tx, _fault_rx) = kanal::bounded_async(1);
            let mut pending_retry = Vec::new();

            collect_finish_reports_with_timeout(
                1,
                &[0],
                &mut active_jobs_by_worker,
                &mut workers,
                &completion_tx,
                &fault_tx,
                Duration::from_millis(1),
                &mut pending_retry,
            )
            .await;

            assert!(active_jobs_by_worker.is_empty());
            assert_eq!(pending_retry.len(), 1);
            assert_eq!(pending_retry[0].peer_id, job.peer_id);
        });
    }

    #[test]
    fn closed_completion_channel_reports_scheduler_fault() {
        run_monoio(async {
            let peer_id = PeerId::from([11; 32]);
            let (command_tx, _command_rx) = kanal::bounded_async(2);
            let (report_tx, report_rx) = kanal::bounded_async(2);
            let (completion_tx, completion_rx) = kanal::bounded_async(1);
            let (fault_tx, fault_rx) = kanal::bounded_async(1);
            drop(completion_rx);

            report_tx
                .send(WorkerReport {
                    pass: 3,
                    kind: WorkerReportKind::FinishDone(FinishReport {
                        completions: vec![JobCompletion {
                            peer_id,
                            completion: ActionCompletion::Garbler {
                                id: ActionId::SendCommitMsgChunk(0),
                                result: ActionResult::CommitMsgChunkAcked,
                            },
                        }],
                        retry_jobs: vec![],
                    }),
                })
                .await
                .expect("send finish report");

            let mut workers = vec![WorkerHandle {
                id: 0,
                command_tx,
                report_rx,
                thread: None,
            }];
            let mut active_jobs_by_worker = HashMap::from([(
                0usize,
                vec![PendingCircuitJob::new(
                    peer_id,
                    CircuitAction::GarblerTransfer {
                        seed: GarblingSeed::from([5; 32]),
                    },
                    Priority::Normal,
                )],
            )]);
            let mut pending_retry = Vec::new();

            collect_finish_reports_with_timeout(
                3,
                &[0],
                &mut active_jobs_by_worker,
                &mut workers,
                &completion_tx,
                &fault_tx,
                Duration::from_millis(1),
                &mut pending_retry,
            )
            .await;

            let fault = monoio::time::timeout(Duration::from_secs(2), fault_rx.recv())
                .await
                .expect("timed out waiting for scheduler fault")
                .expect("fault channel should stay open");
            assert!(matches!(
                fault,
                SchedulerFault::CompletionChannelClosed {
                    source: "garbling_coordinator",
                    peer_id: fault_peer,
                } if fault_peer == peer_id
            ));
        });
    }

    // ── Concurrent session processing within one worker ──────────────

    /// Yields exactly once: `Pending` on the first poll (waking itself),
    /// `Ready` on the second. `Send`, and deterministic — no timers.
    struct YieldOnce(bool);

    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<()> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    /// Session that records the peak number of sessions simultaneously
    /// inside `process_chunk`.
    struct ConcurrencyProbe {
        active: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }

    impl CircuitSession for ConcurrencyProbe {
        fn process_chunk(
            &mut self,
            _chunk: &Arc<OwnedChunk>,
        ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
            let active = Arc::clone(&self.active);
            let peak = Arc::clone(&self.peak);
            Box::pin(async move {
                let in_flight = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(in_flight, Ordering::SeqCst);
                // `join_all` polls every one of its futures before it
                // yields, so all N siblings reach this await — and so all N
                // have incremented `active` — before any of them resumes.
                // Driven concurrently `peak` reaches N; driven one at a
                // time it never exceeds 1. No timing dependence.
                //
                // That polling behaviour is an implementation detail of
                // `join_all` rather than a documented guarantee, but the
                // dependency is safe: were it to change, this test would
                // fail loudly rather than silently stop checking anything.
                YieldOnce(false).await;
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            })
        }

        fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
            Box::pin(async {
                HandlerOutcome::Done(ActionCompletion::Garbler {
                    id: ActionId::SendCommitMsgHeader,
                    result: ActionResult::CommitMsgHeaderAcked,
                })
            })
        }
    }

    /// Session that never completes — models a peer whose receive window
    /// has stalled indefinitely. Only `chunk_timeout` frees it.
    struct StalledSession;

    impl CircuitSession for StalledSession {
        fn process_chunk(
            &mut self,
            _chunk: &Arc<OwnedChunk>,
        ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
            Box::pin(async {
                std::future::pending::<()>().await;
                Ok(())
            })
        }

        fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
            Box::pin(async { HandlerOutcome::Retry })
        }
    }

    /// Session whose chunk processing always errors.
    struct FailingSession;

    impl CircuitSession for FailingSession {
        fn process_chunk(
            &mut self,
            _chunk: &Arc<OwnedChunk>,
        ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
            Box::pin(async { Err(CircuitError::ChunkFailed("test failure".into())) })
        }

        fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
            Box::pin(async { HandlerOutcome::Retry })
        }
    }

    fn active_session(byte: u8, session: Box<dyn CircuitSession>) -> ActiveSession {
        ActiveSession {
            peer_id: PeerId::from([byte; 32]),
            job: sample_job(byte),
            session,
        }
    }

    fn empty_chunk() -> Arc<OwnedChunk> {
        Arc::new(OwnedChunk::empty())
    }

    fn probe(active: &Arc<AtomicUsize>, peak: &Arc<AtomicUsize>) -> Box<dyn CircuitSession> {
        Box::new(ConcurrencyProbe {
            active: Arc::clone(active),
            peak: Arc::clone(peak),
        })
    }

    #[test]
    fn worker_drives_its_sessions_concurrently() {
        run_monoio(async {
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let mut sessions: Vec<ActiveSession> = (0u8..4)
                .map(|i| active_session(i, probe(&active, &peak)))
                .collect();

            let (evicted, _peer_busy) = process_chunk_on_sessions(
                0,
                1,
                &mut sessions,
                &empty_chunk(),
                Duration::from_secs(5),
                1,
            )
            .await;

            assert!(evicted.is_empty(), "no session should be evicted");
            assert_eq!(
                peak.load(Ordering::SeqCst),
                4,
                "sessions did not overlap — they are still being driven one at a time"
            );
            assert_eq!(active.load(Ordering::SeqCst), 0, "all sessions finished");
        });
    }

    #[test]
    fn stalled_sessions_are_evicted_without_blocking_siblings() {
        const CHUNK_TIMEOUT: Duration = Duration::from_millis(300);

        run_monoio(async {
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let mut sessions = vec![
                active_session(0, probe(&active, &peak)),
                active_session(1, Box::new(StalledSession)),
                active_session(2, probe(&active, &peak)),
                active_session(3, Box::new(StalledSession)),
            ];

            let started = std::time::Instant::now();
            let (evicted, _peer_busy) =
                process_chunk_on_sessions(0, 1, &mut sessions, &empty_chunk(), CHUNK_TIMEOUT, 1)
                    .await;
            let elapsed = started.elapsed();

            assert_eq!(evicted, vec![1, 3], "only the stalled sessions are evicted");
            assert_eq!(
                peak.load(Ordering::SeqCst),
                2,
                "healthy sessions should have run alongside the stalled ones"
            );
            // Per-session timeouts run concurrently: two stalled sessions
            // cost one timeout (~1x), not two (~2x). Threshold sits midway
            // between so neither scheduling slop nor a loaded machine can
            // flip it. `peak` above is the deterministic check; this one
            // guards the timeouts specifically.
            assert!(
                elapsed < CHUNK_TIMEOUT * 3 / 2,
                "chunk took {elapsed:?} for two stalled sessions at a \
                 {CHUNK_TIMEOUT:?} timeout — timeouts are running one after another"
            );
        });
    }

    // ── Batch intake ─────────────────────────────────────────────────

    fn job_peer(job: &PendingCircuitJob) -> u8 {
        job.peer_id.as_bytes()[0]
    }

    #[test]
    fn collect_batch_caps_at_max_concurrent_and_leaves_rest() {
        run_monoio(async {
            let (_tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            let mut backlog: VecDeque<PendingCircuitJob> = (0u8..5).map(sample_job).collect();

            let batch = collect_batch(&mut backlog, &rx, 3, 3, Duration::from_millis(10))
                .await
                .expect("batch");

            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [0, 1, 2]);
            assert_eq!(backlog.iter().map(job_peer).collect::<Vec<_>>(), [3, 4]);
        });
    }

    #[test]
    fn collect_batch_full_backlog_skips_the_window() {
        run_monoio(async {
            let (_tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            let mut backlog: VecDeque<PendingCircuitJob> = (0u8..4).map(sample_job).collect();

            let started = std::time::Instant::now();
            // A pathologically long window must not delay a full batch.
            let batch = collect_batch(&mut backlog, &rx, 4, 4, Duration::from_secs(60))
                .await
                .expect("batch");

            assert_eq!(batch.len(), 4);
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "full batch waited out the window"
            );
        });
    }

    #[test]
    fn collect_batch_inspects_queued_priority_before_full_batch_start() {
        run_monoio(async {
            let (tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            let mut backlog = VecDeque::from([sample_compute_job(1), sample_compute_job(2)]);

            tx.send(sample_job_with_priority(3, Priority::Critical))
                .await
                .expect("send Critical job");
            drop(tx);

            let batch = collect_batch(&mut backlog, &rx, 2, 2, Duration::from_secs(60))
                .await
                .expect("batch");

            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [3]);
            assert_eq!(backlog.iter().map(job_peer).collect::<Vec<_>>(), [1, 2]);
        });
    }

    #[test]
    fn collect_batch_waits_for_a_full_lead_class_batch() {
        run_monoio(async {
            let (tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            let mut backlog = VecDeque::from([sample_job(1)]);

            // The compute arrival fills the total capacity but cannot join
            // the I/O-led pass. Intake must continue to the second I/O job.
            tx.send(sample_compute_job(2)).await.expect("send compute");
            tx.send(sample_job(3)).await.expect("send I/O");

            let batch = collect_batch(&mut backlog, &rx, 2, 2, Duration::from_secs(60))
                .await
                .expect("batch");

            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [1, 3]);
            assert_eq!(backlog.iter().map(job_peer).collect::<Vec<_>>(), [2]);
        });
    }

    #[test]
    fn collect_batch_returns_none_on_closed_channel_with_empty_backlog() {
        run_monoio(async {
            let (tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            drop(tx);
            let mut backlog = VecDeque::new();
            assert!(
                collect_batch(&mut backlog, &rx, 4, 4, Duration::from_millis(10))
                    .await
                    .is_none()
            );
        });
    }

    fn sample_compute_job(peer_byte: u8) -> PendingCircuitJob {
        PendingCircuitJob::new(
            PeerId::from([peer_byte; 32]),
            CircuitAction::GarblerCommitment {
                index: Index::new(1).expect("valid index"),
                seed: GarblingSeed::from([peer_byte; 32]),
            },
            Priority::Normal,
        )
    }

    #[test]
    fn collect_batch_serves_one_class_per_pass() {
        run_monoio(async {
            let (_tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            // Arrival order: transfer, commitment, commitment, transfer.
            let mut backlog: VecDeque<PendingCircuitJob> = VecDeque::from(vec![
                sample_job(1),
                sample_compute_job(2),
                sample_compute_job(3),
                sample_job(4),
            ]);

            // Lead is the transfer at the front — the batch takes only the
            // I/O-class jobs; compute jobs keep their positions.
            let batch = collect_batch(&mut backlog, &rx, 4, 4, Duration::from_millis(10))
                .await
                .expect("batch");
            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [1, 4]);
            assert_eq!(backlog.iter().map(job_peer).collect::<Vec<_>>(), [2, 3]);

            // Next pass leads with the compute class.
            let batch = collect_batch(&mut backlog, &rx, 4, 4, Duration::from_millis(10))
                .await
                .expect("batch");
            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [2, 3]);
            assert!(backlog.is_empty());
        });
    }

    #[test]
    fn pack_worker_units_honors_preferred_lockstep_width() {
        struct StubBatch(usize);
        impl BatchedCircuitSession for StubBatch {
            fn len(&self) -> usize {
                self.0
            }
            fn process_chunk(
                &mut self,
                _chunk: &Arc<OwnedChunk>,
            ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
                Box::pin(async { Ok(()) })
            }
            fn finish(
                self: Box<Self>,
            ) -> Pin<Box<dyn Future<Output = Vec<HandlerOutcome>> + Send>> {
                Box::pin(async move { Vec::new() })
            }
        }

        struct WidthFactory(usize);
        impl SessionFactory for WidthFactory {
            fn create_session<'a>(
                &'a self,
                _job: &'a PendingCircuitJob,
            ) -> CreateSessionFuture<'a> {
                Box::pin(async { Ok(Box::new(NoopSession) as Box<dyn CircuitSession>) })
            }
            fn preferred_lockstep_width(&self) -> usize {
                self.0
            }
            fn try_batch_compute_sessions(
                &self,
                sessions: Vec<Box<dyn CircuitSession>>,
            ) -> Result<Box<dyn BatchedCircuitSession>, Vec<Box<dyn CircuitSession>>> {
                Ok(Box::new(StubBatch(sessions.len())))
            }
        }

        let make_assignment = |count: u8| -> Vec<ActiveSession> {
            (1..=count)
                .map(|i| {
                    let job = sample_compute_job(i);
                    ActiveSession {
                        peer_id: job.peer_id,
                        job,
                        session: Box::new(NoopSession),
                    }
                })
                .collect()
        };
        let widths = |units: &[WorkerUnit]| -> Vec<usize> {
            units
                .iter()
                .map(|u| match u {
                    WorkerUnit::Single(_) => 1,
                    WorkerUnit::Batch { jobs, .. } => jobs.len(),
                })
                .collect()
        };

        assert_eq!(
            widths(&pack_worker_units(
                &WidthFactory(8),
                true,
                make_assignment(15)
            )),
            vec![8, 4, 2, 1]
        );
        assert_eq!(
            widths(&pack_worker_units(
                &WidthFactory(4),
                true,
                make_assignment(11)
            )),
            vec![4, 4, 2, 1]
        );
        assert_eq!(
            widths(&pack_worker_units(
                &WidthFactory(2),
                true,
                make_assignment(5)
            )),
            vec![2, 2, 1]
        );
        assert_eq!(
            widths(&pack_worker_units(
                &WidthFactory(1),
                true,
                make_assignment(8)
            )),
            vec![1; 8]
        );
        // Non-compute passes (Evaluation/Transfer) NEVER batch even when target_width = 8.
        assert_eq!(
            widths(&pack_worker_units(
                &WidthFactory(8),
                false,
                make_assignment(8)
            )),
            vec![1; 8]
        );
    }

    #[test]
    fn collect_batch_decouples_evaluation_from_transfer() {
        run_monoio(async {
            let (_tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            let eval_job = |peer: u8, priority: Priority| {
                PendingCircuitJob::new(
                    PeerId::from([peer; 32]),
                    CircuitAction::EvaluatorEvaluation {
                        index: Index::new(1).expect("index"),
                        commitment: mosaic_cac_types::GarblingTableCommitment::from([peer; 32]),
                    },
                    priority,
                )
            };

            // Arrival order: Normal G8 transfer, Critical E8 eval, Normal G8 transfer, Critical E8
            // eval.
            let mut backlog: VecDeque<PendingCircuitJob> = VecDeque::from(vec![
                sample_job_with_priority(1, Priority::Normal),
                eval_job(2, Priority::Critical),
                sample_job_with_priority(3, Priority::Normal),
                eval_job(4, Priority::Critical),
            ]);

            // Critical E8 leads ahead of Normal G8 and NEVER co-schedules G8 transfers.
            let pass1 = collect_batch(&mut backlog, &rx, 16, 8, Duration::from_millis(10))
                .await
                .expect("evaluation pass");
            assert_eq!(pass1.iter().map(job_peer).collect::<Vec<_>>(), [2, 4]);
            assert!(
                pass1
                    .iter()
                    .all(|j| session_class(&j.action) == SessionClass::Evaluation)
            );
            assert_eq!(backlog.iter().map(job_peer).collect::<Vec<_>>(), [1, 3]);

            // Second pass serves only the remaining G8 transfers.
            let pass2 = collect_batch(&mut backlog, &rx, 16, 8, Duration::from_millis(10))
                .await
                .expect("transfer pass");
            assert_eq!(pass2.iter().map(job_peer).collect::<Vec<_>>(), [1, 3]);
            assert!(
                pass2
                    .iter()
                    .all(|j| session_class(&j.action) == SessionClass::Transfer)
            );
            assert!(backlog.is_empty());

            // Even at equal priority, Transfer and Evaluation are never mixed in one pass.
            let mut equal_prio = VecDeque::from(vec![
                sample_job_with_priority(10, Priority::Normal),
                eval_job(11, Priority::Normal),
                sample_job_with_priority(12, Priority::Normal),
                eval_job(13, Priority::Normal),
            ]);
            let first = collect_batch(&mut equal_prio, &rx, 16, 8, Duration::from_millis(10))
                .await
                .expect("first pass");
            assert_eq!(first.iter().map(job_peer).collect::<Vec<_>>(), [10, 12]);
            let second = collect_batch(&mut equal_prio, &rx, 16, 8, Duration::from_millis(10))
                .await
                .expect("second pass");
            assert_eq!(second.iter().map(job_peer).collect::<Vec<_>>(), [11, 13]);
            assert!(equal_prio.is_empty());
        });
    }

    #[test]
    fn collect_batch_priority_picks_the_lead_class() {
        run_monoio(async {
            let (_tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            // A Critical transfer behind a Normal commitment: urgency wins
            // the lead, so the pass is I/O-class.
            let mut backlog: VecDeque<PendingCircuitJob> = VecDeque::from(vec![
                sample_compute_job(1),
                sample_job_with_priority(2, Priority::Critical),
            ]);

            let batch = collect_batch(&mut backlog, &rx, 4, 4, Duration::from_millis(10))
                .await
                .expect("batch");
            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [2]);
            assert_eq!(backlog.iter().map(job_peer).collect::<Vec<_>>(), [1]);
        });
    }

    #[test]
    fn collect_batch_selects_by_priority_then_fifo() {
        run_monoio(async {
            let (_tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            // Arrival order: two Normals, a Critical, a High, a Normal.
            let mut backlog: VecDeque<PendingCircuitJob> = VecDeque::from(vec![
                sample_job_with_priority(1, Priority::Normal),
                sample_job_with_priority(2, Priority::Normal),
                sample_job_with_priority(3, Priority::Critical),
                sample_job_with_priority(4, Priority::High),
                sample_job_with_priority(5, Priority::Normal),
            ]);

            let batch = collect_batch(&mut backlog, &rx, 3, 3, Duration::from_millis(10))
                .await
                .expect("batch");

            // Critical first, then High, then the oldest Normal — a
            // withdrawal-dispute evaluation must not queue behind setup.
            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [3, 4, 1]);
            // Remaining Normals keep FIFO order.
            assert_eq!(backlog.iter().map(job_peer).collect::<Vec<_>>(), [2, 5]);
        });
    }

    #[test]
    fn requeue_bounced_lands_behind_channel_arrivals() {
        run_monoio(async {
            let (tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            let mut backlog = VecDeque::new();

            // Fresh job 1 arrived (in the channel) while the pass ran;
            // job 9 bounced out of that pass.
            tx.send(sample_job(1)).await.expect("send");
            let mut bounced = vec![sample_job(9)];
            requeue_bounced(&mut backlog, &rx, &mut bounced);

            assert_eq!(backlog.iter().map(job_peer).collect::<Vec<_>>(), [1, 9]);
            assert!(bounced.is_empty());

            // And the next batch serves the fresh job first.
            let batch = collect_batch(&mut backlog, &rx, 1, 1, Duration::from_millis(10))
                .await
                .expect("batch");
            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [1]);
        });
    }

    #[test]
    fn collect_batch_suppresses_duplicate_submissions() {
        run_monoio(async {
            let (tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            let mut backlog = VecDeque::from([sample_job(1)]);

            // A retry storm re-sends peer 1's request; peer 2 is real work.
            tx.send(sample_job(1)).await.expect("send");
            tx.send(sample_job(1)).await.expect("send");
            tx.send(sample_job(2)).await.expect("send");

            let batch = collect_batch(&mut backlog, &rx, 2, 2, Duration::from_secs(60))
                .await
                .expect("batch");

            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [1, 2]);
            assert!(backlog.is_empty());
        });
    }

    #[test]
    fn requeue_bounced_suppresses_duplicates_of_bounced_jobs() {
        run_monoio(async {
            let (tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            let mut backlog = VecDeque::new();

            // Peer 9 re-requested while its job was in the pass; the job
            // then bounced. The bounced instance stays, the repeat drops.
            tx.send(sample_job(9)).await.expect("send");
            let mut bounced = vec![sample_job(9)];
            requeue_bounced(&mut backlog, &rx, &mut bounced);

            assert_eq!(backlog.iter().map(job_peer).collect::<Vec<_>>(), [9]);
            assert_eq!(backlog[0].attempts, 1);
        });
    }

    #[test]
    fn rerequest_after_job_leaves_the_queue_mints_a_new_job() {
        run_monoio(async {
            let (tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            let mut backlog = VecDeque::from([sample_job(1)]);

            let batch = collect_batch(&mut backlog, &rx, 1, 1, Duration::from_millis(10))
                .await
                .expect("batch");
            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [1]);

            // The job completed and left the system — a genuine re-request
            // (e.g. after a failed transfer) must produce a fresh job.
            tx.send(sample_job(1)).await.expect("send");
            let batch = collect_batch(&mut backlog, &rx, 1, 1, Duration::from_millis(10))
                .await
                .expect("batch");
            assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [1]);
        });
    }

    #[test]
    fn backlog_stays_bounded_under_retry_storm() {
        run_monoio(async {
            let (tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();
            let mut backlog = VecDeque::new();

            tx.send(sample_job(1)).await.expect("send");
            let mut batch = collect_batch(&mut backlog, &rx, 1, 1, Duration::from_millis(10))
                .await
                .expect("batch");

            // Each round: the evaluator re-requests twice while the pass
            // runs, then the job bounces. Depth stays at the one real job.
            for round in 1..=5u32 {
                tx.send(sample_job(1)).await.expect("send");
                tx.send(sample_job(1)).await.expect("send");
                requeue_bounced(&mut backlog, &rx, &mut batch);
                assert_eq!(backlog.len(), 1, "round {round}");

                batch = collect_batch(&mut backlog, &rx, 1, 1, Duration::from_millis(10))
                    .await
                    .expect("batch");
                assert_eq!(batch.iter().map(job_peer).collect::<Vec<_>>(), [1]);
                assert_eq!(batch[0].attempts, round);
                assert!(backlog.is_empty());
            }
        });
    }

    #[test]
    fn collect_batch_decouples_compute_and_io_concurrency_caps() {
        run_monoio(async {
            let (_tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();

            // 20 compute jobs: a compute pass admits up to 16 immediately
            // without waiting out a long batch window.
            let mut compute_backlog: VecDeque<PendingCircuitJob> =
                (1u8..=20).map(sample_compute_job).collect();
            let started = std::time::Instant::now();
            let compute_batch =
                collect_batch(&mut compute_backlog, &rx, 16, 8, Duration::from_secs(60))
                    .await
                    .expect("compute batch");
            assert_eq!(compute_batch.len(), 16);
            assert_eq!(compute_backlog.len(), 4);
            assert!(started.elapsed() < Duration::from_secs(5));

            // 12 I/O jobs: an I/O pass caps at 8 immediately.
            let mut io_backlog: VecDeque<PendingCircuitJob> = (1u8..=12).map(sample_job).collect();
            let started = std::time::Instant::now();
            let io_batch = collect_batch(&mut io_backlog, &rx, 16, 8, Duration::from_secs(60))
                .await
                .expect("io batch");
            assert_eq!(io_batch.len(), 8);
            assert_eq!(io_backlog.len(), 4);
            assert!(started.elapsed() < Duration::from_secs(5));
        });
    }

    #[test]
    fn stall_duration_couples_only_to_max_concurrent_io() {
        let base = GarblingConfig::default();
        assert_eq!(base.max_concurrent_compute, 16);
        assert_eq!(base.max_concurrent_io, 8);
        // 8 I/O sessions / 4 workers = 2 per worker -> 30s * 2 * 3 = 180s.
        assert_eq!(base.max_chunk_stall_duration(), Duration::from_secs(180));

        // Raising max_concurrent_compute must not inflate the I/O stall budget.
        let higher_compute = GarblingConfig {
            max_concurrent_compute: 64,
            ..base.clone()
        };
        assert_eq!(
            higher_compute.max_chunk_stall_duration(),
            base.max_chunk_stall_duration()
        );

        // Raising max_concurrent_io DOES scale the stall budget.
        let higher_io = GarblingConfig {
            max_concurrent_io: 12,
            ..base
        };
        // 12 / 4 = 3 per worker -> 30s * 3 * 3 = 270s.
        assert_eq!(
            higher_io.max_chunk_stall_duration(),
            Duration::from_secs(270)
        );
    }

    // ── Fail-closed mid-pass circuit read errors ─────────────────────

    struct ScriptedChunkSource {
        items: VecDeque<ChunkReadResult>,
    }

    impl ChunkSource for ScriptedChunkSource {
        async fn next_chunk(&mut self) -> ChunkReadResult {
            self.items.pop_front().unwrap_or(ChunkReadResult::Eof)
        }
    }

    struct LifecycleProbe {
        chunks_seen: Arc<AtomicUsize>,
        aborts: Arc<AtomicUsize>,
        finishes: Arc<AtomicUsize>,
    }

    impl CircuitSession for LifecycleProbe {
        fn process_chunk(
            &mut self,
            _chunk: &Arc<OwnedChunk>,
        ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
            self.chunks_seen.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn abort(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            self.aborts.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        }

        fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
            self.finishes.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                HandlerOutcome::Done(ActionCompletion::Garbler {
                    id: ActionId::SendCommitMsgHeader,
                    result: ActionResult::CommitMsgHeaderAcked,
                })
            })
        }
    }

    #[test]
    fn mid_pass_read_error_aborts_and_requeues_without_finishing() {
        run_monoio(async {
            let (fault_tx, _fault_rx) = kanal::bounded_async(4);
            let mut workers = vec![
                WorkerHandle::spawn(0, Duration::from_secs(5), 1, fault_tx.clone()),
                WorkerHandle::spawn(1, Duration::from_secs(5), 1, fault_tx.clone()),
            ];

            let chunks_seen = Arc::new(AtomicUsize::new(0));
            let aborts = Arc::new(AtomicUsize::new(0));
            let finishes = Arc::new(AtomicUsize::new(0));

            let job0 = sample_job(10);
            let job1 = sample_job(11);
            let s0 = ActiveSession {
                peer_id: job0.peer_id,
                job: job0.clone(),
                session: Box::new(LifecycleProbe {
                    chunks_seen: Arc::clone(&chunks_seen),
                    aborts: Arc::clone(&aborts),
                    finishes: Arc::clone(&finishes),
                }),
            };
            let s1 = ActiveSession {
                peer_id: job1.peer_id,
                job: job1.clone(),
                session: Box::new(LifecycleProbe {
                    chunks_seen: Arc::clone(&chunks_seen),
                    aborts: Arc::clone(&aborts),
                    finishes: Arc::clone(&finishes),
                }),
            };

            assert!(
                workers[0]
                    .send(WorkerCommand::AssignSessions {
                        pass: 1,
                        units: vec![WorkerUnit::Single(s0)],
                    })
                    .await
            );
            assert!(
                workers[1]
                    .send(WorkerCommand::AssignSessions {
                        pass: 1,
                        units: vec![WorkerUnit::Single(s1)],
                    })
                    .await
            );

            let mut active_jobs_by_worker =
                HashMap::from([(0usize, vec![job0.clone()]), (1usize, vec![job1.clone()])]);
            let (completion_tx, completion_rx) = kanal::bounded_async(4);
            let mut pending_retry = Vec::new();
            let mut source = ScriptedChunkSource {
                items: VecDeque::from([
                    ChunkReadResult::Chunk(empty_chunk()),
                    ChunkReadResult::Error,
                ]),
            };

            drive_pass_chunks(
                &GarblingConfig {
                    worker_threads: 2,
                    max_concurrent_compute: 16,
                    max_concurrent_io: 8,
                    circuit_path: PathBuf::new(),
                    batch_timeout: Duration::from_millis(10),
                    chunk_timeout: Duration::from_secs(5),
                    chunk_stall_strikes: 1,
                },
                1,
                "io",
                2,
                &mut source,
                vec![0, 1],
                &mut active_jobs_by_worker,
                &mut workers,
                &completion_tx,
                &fault_tx,
                &mut pending_retry,
            )
            .await;

            for w in &mut workers {
                w.shutdown();
            }

            assert_eq!(chunks_seen.load(Ordering::SeqCst), 2);
            assert_eq!(aborts.load(Ordering::SeqCst), 2);
            assert_eq!(
                finishes.load(Ordering::SeqCst),
                0,
                "mid-pass read error must never invoke finish() on truncated sessions"
            );
            assert!(
                completion_rx.try_recv().unwrap().is_none(),
                "no bogus completion may be delivered on mid-pass read error"
            );
            assert_eq!(
                pending_retry.iter().map(job_peer).collect::<Vec<_>>(),
                vec![10, 11]
            );
            assert!(active_jobs_by_worker.is_empty());
        });
    }

    #[test]
    fn clean_eof_finishes_sessions_and_delivers_completions() {
        run_monoio(async {
            let (fault_tx, _fault_rx) = kanal::bounded_async(4);
            let mut workers = vec![WorkerHandle::spawn(
                0,
                Duration::from_secs(5),
                1,
                fault_tx.clone(),
            )];

            let chunks_seen = Arc::new(AtomicUsize::new(0));
            let aborts = Arc::new(AtomicUsize::new(0));
            let finishes = Arc::new(AtomicUsize::new(0));

            let job0 = sample_job(20);
            let s0 = ActiveSession {
                peer_id: job0.peer_id,
                job: job0.clone(),
                session: Box::new(LifecycleProbe {
                    chunks_seen: Arc::clone(&chunks_seen),
                    aborts: Arc::clone(&aborts),
                    finishes: Arc::clone(&finishes),
                }),
            };

            assert!(
                workers[0]
                    .send(WorkerCommand::AssignSessions {
                        pass: 1,
                        units: vec![WorkerUnit::Single(s0)],
                    })
                    .await
            );

            let mut active_jobs_by_worker = HashMap::from([(0usize, vec![job0.clone()])]);
            let (completion_tx, completion_rx) = kanal::bounded_async(4);
            let mut pending_retry = Vec::new();
            let mut source = ScriptedChunkSource {
                items: VecDeque::from([
                    ChunkReadResult::Chunk(empty_chunk()),
                    ChunkReadResult::Eof,
                ]),
            };

            drive_pass_chunks(
                &GarblingConfig {
                    worker_threads: 1,
                    max_concurrent_compute: 16,
                    max_concurrent_io: 8,
                    circuit_path: PathBuf::new(),
                    batch_timeout: Duration::from_millis(10),
                    chunk_timeout: Duration::from_secs(5),
                    chunk_stall_strikes: 1,
                },
                1,
                "io",
                1,
                &mut source,
                vec![0],
                &mut active_jobs_by_worker,
                &mut workers,
                &completion_tx,
                &fault_tx,
                &mut pending_retry,
            )
            .await;

            for w in &mut workers {
                w.shutdown();
            }

            assert_eq!(chunks_seen.load(Ordering::SeqCst), 1);
            assert_eq!(aborts.load(Ordering::SeqCst), 0);
            assert_eq!(finishes.load(Ordering::SeqCst), 1);
            assert!(pending_retry.is_empty());
            let completion = completion_rx
                .try_recv()
                .unwrap()
                .expect("expected completion on clean EOF");
            assert_eq!(completion.peer_id, job0.peer_id);
        });
    }

    #[test]
    fn reader_open_failure_aborts_and_requeues_without_finishing() {
        run_monoio(async {
            let (fault_tx, _fault_rx) = kanal::bounded_async(4);
            let mut workers = vec![WorkerHandle::spawn(
                0,
                Duration::from_secs(5),
                1,
                fault_tx.clone(),
            )];

            let chunks_seen = Arc::new(AtomicUsize::new(0));
            let aborts = Arc::new(AtomicUsize::new(0));
            let finishes = Arc::new(AtomicUsize::new(0));

            let job0 = sample_job(30);
            let sessions = vec![ActiveSession {
                peer_id: job0.peer_id,
                job: job0.clone(),
                session: Box::new(LifecycleProbe {
                    chunks_seen: Arc::clone(&chunks_seen),
                    aborts: Arc::clone(&aborts),
                    finishes: Arc::clone(&finishes),
                }),
            }];

            let (completion_tx, completion_rx) = kanal::bounded_async(4);
            let mut pending_retry = Vec::new();

            run_pass(
                &GarblingConfig {
                    worker_threads: 1,
                    max_concurrent_compute: 16,
                    max_concurrent_io: 8,
                    circuit_path: PathBuf::from("/nonexistent/mosaic-test-circuit.v5c"),
                    batch_timeout: Duration::from_millis(10),
                    chunk_timeout: Duration::from_secs(5),
                    chunk_stall_strikes: 1,
                },
                &NoBatchFactory,
                1,
                sessions,
                &mut workers,
                &completion_tx,
                &fault_tx,
                &mut pending_retry,
            )
            .await;

            for w in &mut workers {
                w.shutdown();
            }

            assert_eq!(chunks_seen.load(Ordering::SeqCst), 0);
            assert_eq!(aborts.load(Ordering::SeqCst), 1);
            assert_eq!(finishes.load(Ordering::SeqCst), 0);
            assert!(completion_rx.try_recv().unwrap().is_none());
            assert_eq!(
                pending_retry.iter().map(job_peer).collect::<Vec<_>>(),
                vec![30]
            );
        });
    }

    // ── Concurrent create/finish ─────────────────────────────────────

    /// Factory whose create futures record overlap and classify by peer
    /// byte: 0 → AlreadyComplete, 1 → StorageUnavailable, 4 → Concluded,
    /// else Ok.
    struct ProbeFactory {
        active: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }

    impl SessionFactory for ProbeFactory {
        fn create_session<'a>(&'a self, job: &'a PendingCircuitJob) -> CreateSessionFuture<'a> {
            let active = Arc::clone(&self.active);
            let peak = Arc::clone(&self.peak);
            let byte = job.peer_id.as_bytes()[0];
            Box::pin(async move {
                let in_flight = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(in_flight, Ordering::SeqCst);
                YieldOnce(false).await;
                active.fetch_sub(1, Ordering::SeqCst);
                match byte {
                    0 => Err(CircuitError::AlreadyComplete),
                    1 => Err(CircuitError::StorageUnavailable),
                    4 => Err(CircuitError::Concluded(Box::new(
                        ActionCompletion::Garbler {
                            id: ActionId::SendCommitMsgHeader,
                            result: ActionResult::CommitMsgHeaderAcked,
                        },
                    ))),
                    _ => Ok(Box::new(NoopSession) as Box<dyn CircuitSession>),
                }
            })
        }
    }

    #[test]
    fn create_sessions_overlap_and_classify_failures() {
        run_monoio(async {
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let factory = ProbeFactory {
                active: Arc::clone(&active),
                peak: Arc::clone(&peak),
            };
            let jobs: Vec<PendingCircuitJob> = (0u8..5).map(sample_job).collect();
            let mut pending_retry = Vec::new();

            let (sessions, concluded) = create_sessions(&factory, jobs, &mut pending_retry).await;

            assert_eq!(
                peak.load(Ordering::SeqCst),
                5,
                "session creations did not overlap"
            );
            assert_eq!(sessions.len(), 2, "peers 2 and 3 create successfully");
            assert_eq!(
                pending_retry.iter().map(job_peer).collect::<Vec<_>>(),
                [1],
                "only the StorageUnavailable job is retried; AlreadyComplete and Concluded drop"
            );
            let [concluded] = concluded.as_slice() else {
                panic!("exactly one concluded setup, got {}", concluded.len());
            };
            assert_eq!(
                concluded.peer_id,
                PeerId::from([4; 32]),
                "a concluded setup delivers its completion instead of vanishing"
            );
            assert!(
                matches!(
                    &concluded.completion,
                    ActionCompletion::Garbler {
                        id: ActionId::SendCommitMsgHeader,
                        result: ActionResult::CommitMsgHeaderAcked,
                    }
                ),
                "the completion from session setup must be delivered unchanged"
            );
        });
    }

    /// Session whose finish future records overlap; retries when asked.
    struct FinishProbe {
        active: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        retry: bool,
    }

    impl CircuitSession for FinishProbe {
        fn process_chunk(
            &mut self,
            _chunk: &Arc<OwnedChunk>,
        ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }

        fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
            let active = Arc::clone(&self.active);
            let peak = Arc::clone(&self.peak);
            let retry = self.retry;
            Box::pin(async move {
                let in_flight = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(in_flight, Ordering::SeqCst);
                YieldOnce(false).await;
                active.fetch_sub(1, Ordering::SeqCst);
                if retry {
                    HandlerOutcome::Retry
                } else {
                    HandlerOutcome::Done(ActionCompletion::Garbler {
                        id: ActionId::SendCommitMsgHeader,
                        result: ActionResult::CommitMsgHeaderAcked,
                    })
                }
            })
        }
    }

    #[test]
    fn finish_sessions_overlap_and_split_outcomes() {
        run_monoio(async {
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let probe = |retry| {
                Box::new(FinishProbe {
                    active: Arc::clone(&active),
                    peak: Arc::clone(&peak),
                    retry,
                }) as Box<dyn CircuitSession>
            };
            let sessions = vec![
                active_session(2, probe(false)),
                active_session(3, probe(true)),
                active_session(4, probe(false)),
            ];

            let (completions, retry_jobs) = finish_sessions(0, sessions).await;

            assert_eq!(peak.load(Ordering::SeqCst), 3, "finishes did not overlap");
            assert_eq!(
                completions
                    .iter()
                    .map(|c| c.peer_id.as_bytes()[0])
                    .collect::<Vec<_>>(),
                [2, 4]
            );
            assert_eq!(retry_jobs.iter().map(job_peer).collect::<Vec<_>>(), [3]);
        });
    }

    struct AbortProbe {
        started: Arc<AtomicUsize>,
        release_rx: kanal::AsyncReceiver<()>,
    }

    impl CircuitSession for AbortProbe {
        fn process_chunk(
            &mut self,
            _chunk: &Arc<OwnedChunk>,
        ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }

        fn abort(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async move {
                self.started.fetch_add(1, Ordering::SeqCst);
                let _ = self.release_rx.recv().await;
            })
        }

        fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
            Box::pin(async { HandlerOutcome::Retry })
        }
    }

    #[test]
    fn evicted_jobs_wait_for_session_teardown_before_retry() {
        run_monoio(async {
            let started = Arc::new(AtomicUsize::new(0));
            let (release_tx, release_rx) = kanal::bounded_async(1);
            let sessions = vec![active_session(
                7,
                Box::new(AbortProbe {
                    started: Arc::clone(&started),
                    release_rx,
                }),
            )];

            let mut abort = Box::pin(abort_sessions(0, sessions));
            assert!(
                monoio::time::timeout(Duration::from_millis(10), abort.as_mut())
                    .await
                    .is_err(),
                "evicted job returned before session teardown completed"
            );
            assert_eq!(
                started.load(Ordering::SeqCst),
                1,
                "session abort was not started"
            );

            release_tx.send(()).await.expect("release abort");
            let jobs = abort.await;
            assert_eq!(jobs.iter().map(job_peer).collect::<Vec<_>>(), [7]);
        });
    }

    /// Session whose chunk future completes when signalled externally,
    /// recording how many times `process_chunk` was entered.
    struct SlowThenOkSession {
        entered: Arc<AtomicUsize>,
        ready_rx: kanal::AsyncReceiver<()>,
    }

    impl CircuitSession for SlowThenOkSession {
        fn process_chunk(
            &mut self,
            _chunk: &Arc<OwnedChunk>,
        ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let rx = self.ready_rx.clone();
            Box::pin(async move {
                let _ = rx.recv().await;
                Ok(())
            })
        }

        fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
            Box::pin(async { HandlerOutcome::Retry })
        }
    }

    #[test]
    fn slow_session_survives_stall_strikes_without_restart() {
        run_monoio(async {
            let entered = Arc::new(AtomicUsize::new(0));
            let (ready_tx, ready_rx) = kanal::bounded_async(1);
            let mut sessions = vec![ActiveSession {
                peer_id: PeerId::from([1u8; 32]),
                job: sample_job(1),
                session: Box::new(SlowThenOkSession {
                    entered: Arc::clone(&entered),
                    ready_rx,
                }),
            }];

            // Complete the chunk from a thread after ~2.5 strike intervals.
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(250));
                let _ = ready_tx.to_sync().send(());
            });

            let (evicted, _peer_busy) = process_chunk_on_sessions(
                0,
                1,
                &mut sessions,
                &empty_chunk(),
                Duration::from_millis(100),
                5,
            )
            .await;

            assert!(
                evicted.is_empty(),
                "session accrued strikes below the budget and must survive"
            );
            // The load-bearing assertion: strikes must keep polling the SAME
            // future. Re-entering process_chunk between strikes would mean
            // the chunk was cancelled and restarted — unsound for transfer
            // sessions mid-stream.
            assert_eq!(
                entered.load(Ordering::SeqCst),
                1,
                "process_chunk was re-entered — chunk cancelled between strikes"
            );
        });
    }

    #[test]
    fn session_evicted_only_after_strike_budget() {
        run_monoio(async {
            let mut sessions = vec![active_session(0, Box::new(StalledSession))];
            let started = std::time::Instant::now();
            let (evicted, _peer_busy) = process_chunk_on_sessions(
                0,
                1,
                &mut sessions,
                &empty_chunk(),
                Duration::from_millis(100),
                3,
            )
            .await;
            let elapsed = started.elapsed();

            assert_eq!(evicted, vec![0]);
            // 3 strikes at 100ms each: eviction cannot land before 300ms.
            assert!(
                elapsed >= Duration::from_millis(300),
                "evicted after {elapsed:?} — struck out before the budget elapsed"
            );
        });
    }

    #[test]
    fn evicted_indices_are_ascending() {
        run_monoio(async {
            let mut sessions = vec![
                active_session(0, Box::new(NoopSession)),
                active_session(1, Box::new(FailingSession)),
                active_session(2, Box::new(NoopSession)),
                active_session(3, Box::new(FailingSession)),
            ];

            let (evicted, _peer_busy) = process_chunk_on_sessions(
                0,
                1,
                &mut sessions,
                &empty_chunk(),
                Duration::from_secs(5),
                1,
            )
            .await;

            // The caller removes evicted sessions by index in reverse, which
            // is only index-stable if these are sorted ascending.
            assert_eq!(evicted, vec![1, 3]);
        });
    }

    #[test]
    fn collect_chunk_reports_discards_stale_pass_reports_within_deadline() {
        run_monoio(async {
            let (command_tx, _command_rx) = kanal::bounded_async(2);
            let (report_tx, report_rx) = kanal::bounded_async(4);

            let current_job = sample_job(42);
            // Queue a stale FinishDone from pass 1 and a stale ChunkDone from
            // pass 1, then send the valid pass-2 ChunkDone asynchronously.
            report_tx
                .send(WorkerReport {
                    pass: 1,
                    kind: WorkerReportKind::FinishDone(FinishReport {
                        completions: vec![sample_completion(PeerId::from([99; 32]))],
                        retry_jobs: vec![sample_job(99)],
                    }),
                })
                .await
                .expect("send stale finish report");
            report_tx
                .send(WorkerReport {
                    pass: 1,
                    kind: WorkerReportKind::ChunkDone(ChunkReport {
                        evicted_jobs: vec![sample_job(98)],
                        remaining_jobs: vec![],
                        peer_busy: vec![],
                    }),
                })
                .await
                .expect("send stale chunk report");

            let delayed_tx = report_tx.clone();
            let delayed_job = current_job.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(20));
                let _ = delayed_tx.to_sync().send(WorkerReport {
                    pass: 2,
                    kind: WorkerReportKind::ChunkDone(ChunkReport {
                        evicted_jobs: vec![],
                        remaining_jobs: vec![delayed_job],
                        peer_busy: vec![(PeerId::from([42; 32]), Duration::from_millis(5))],
                    }),
                });
            });

            let mut workers = vec![WorkerHandle {
                id: 0,
                command_tx,
                report_rx,
                thread: None,
            }];
            let mut active_jobs_by_worker = HashMap::from([(0usize, vec![current_job.clone()])]);
            let mut pending_retry = Vec::new();
            let mut peer_busy = HashMap::new();

            let still_active = collect_chunk_reports(
                2,
                &[0],
                &mut active_jobs_by_worker,
                &mut workers,
                Duration::from_millis(500),
                &mut pending_retry,
                &mut peer_busy,
            )
            .await;

            assert_eq!(still_active, vec![0]);
            assert!(
                pending_retry.is_empty(),
                "stale pass-1 evictions must be discarded, not requeued"
            );
            assert_eq!(active_jobs_by_worker[&0].len(), 1);
            assert_eq!(active_jobs_by_worker[&0][0].peer_id, current_job.peer_id);
            assert_eq!(
                peer_busy.get(&PeerId::from([42; 32])),
                Some(&Duration::from_millis(5))
            );
        });
    }

    #[test]
    fn collect_finish_reports_discards_stale_pass_reports() {
        run_monoio(async {
            let (command_tx, _command_rx) = kanal::bounded_async(2);
            let (report_tx, report_rx) = kanal::bounded_async(4);

            let stale_peer = PeerId::from([10; 32]);
            let live_peer = PeerId::from([20; 32]);

            // Stale pass-4 FinishDone arrives ahead of pass-5 FinishDone.
            report_tx
                .send(WorkerReport {
                    pass: 4,
                    kind: WorkerReportKind::FinishDone(FinishReport {
                        completions: vec![sample_completion(stale_peer)],
                        retry_jobs: vec![sample_job(10)],
                    }),
                })
                .await
                .expect("send stale finish report");
            report_tx
                .send(WorkerReport {
                    pass: 5,
                    kind: WorkerReportKind::FinishDone(FinishReport {
                        completions: vec![sample_completion(live_peer)],
                        retry_jobs: vec![],
                    }),
                })
                .await
                .expect("send live finish report");

            let mut workers = vec![WorkerHandle {
                id: 0,
                command_tx,
                report_rx,
                thread: None,
            }];
            let mut active_jobs_by_worker = HashMap::from([(0usize, vec![sample_job(20)])]);
            let (completion_tx, completion_rx) = kanal::bounded_async(4);
            let (fault_tx, _fault_rx) = kanal::bounded_async(1);
            let mut pending_retry = Vec::new();

            collect_finish_reports_with_timeout(
                5,
                &[0],
                &mut active_jobs_by_worker,
                &mut workers,
                &completion_tx,
                &fault_tx,
                Duration::from_millis(200),
                &mut pending_retry,
            )
            .await;

            assert!(active_jobs_by_worker.is_empty());
            assert!(
                pending_retry.is_empty(),
                "stale retry job from pass 4 must not leak into pass 5"
            );
            let forwarded = completion_rx
                .try_recv()
                .unwrap()
                .expect("pass-5 completion must be forwarded");
            assert_eq!(forwarded.peer_id, live_peer);
            assert!(
                completion_rx.try_recv().unwrap().is_none(),
                "stale pass-4 completion must not be forwarded"
            );
        });
    }

    #[test]
    fn worker_handle_send_times_out_when_worker_command_channel_is_stalled() {
        run_monoio(async {
            let (command_tx, _command_rx) = kanal::bounded_async(1);
            let (_report_tx, report_rx) = kanal::bounded_async(1);
            // Fill the bounded command channel so no receiver drains it.
            command_tx
                .send(WorkerCommand::FinishPass)
                .await
                .expect("fill command channel");

            let worker = WorkerHandle {
                id: 0,
                command_tx,
                report_rx,
                thread: None,
            };

            let started = std::time::Instant::now();
            let sent = worker
                .send_with_timeout(WorkerCommand::AbortPass, Duration::from_millis(25))
                .await;
            assert!(!sent, "stalled worker command send must time out");
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "send_with_timeout must bound the wait"
            );
        });
    }

    #[test]
    fn collect_batch_clamps_zero_concurrency_caps_to_one() {
        run_monoio(async {
            let (_tx, rx) = kanal::unbounded_async::<PendingCircuitJob>();

            let mut compute_backlog =
                VecDeque::from([sample_compute_job(1), sample_compute_job(2)]);
            let compute_batch =
                collect_batch(&mut compute_backlog, &rx, 0, 0, Duration::from_secs(60))
                    .await
                    .expect("compute batch");
            assert_eq!(
                compute_batch.iter().map(job_peer).collect::<Vec<_>>(),
                [1],
                "zero compute cap must clamp to 1 instead of returning an empty batch"
            );
            assert_eq!(
                compute_backlog.iter().map(job_peer).collect::<Vec<_>>(),
                [2]
            );

            let mut io_backlog = VecDeque::from([sample_job(3), sample_job(4)]);
            let io_batch = collect_batch(&mut io_backlog, &rx, 0, 0, Duration::from_secs(60))
                .await
                .expect("io batch");
            assert_eq!(
                io_batch.iter().map(job_peer).collect::<Vec<_>>(),
                [3],
                "zero I/O cap must clamp to 1 instead of returning an empty batch"
            );
            assert_eq!(io_backlog.iter().map(job_peer).collect::<Vec<_>>(), [4]);
        });
    }

    #[test]
    fn coordinator_finish_timeout_exceeds_drain_budget() {
        assert_eq!(COORDINATOR_FINISH_TIMEOUT, Duration::from_secs(630));
    }
}
