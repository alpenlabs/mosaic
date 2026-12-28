//! Executors for evaluator state machine actions.

use std::time::{Duration, Instant};

use bitvec::vec::BitVec;
use ckt_gobble::{
    Ciphertext, Engine, InputTranslationMaterial, Label,
    traits::{EvaluationInstanceConfig, GobbleEngine},
    translate_input,
};
use mosaic_cac_types::{
    Adaptor, ChallengeIndices, CircuitInputShares, DepositAdaptors, GarblingTableCommitment,
    TableTransferReceiptMsg, TableTransferRequestMsg, WideLabelWirePolynomialCommitments,
    state_machine::evaluator::{
        ActionId, ActionResult, ChunkIndex, StateRead as _, Step, StepPhase,
    },
};
use mosaic_common::constants::{
    N_CIRCUITS, N_DEPOSIT_INPUT_WIRES, N_INPUT_WIRES, N_OPEN_CIRCUITS, N_SETUP_INPUT_WIRES,
    WIDE_LABEL_VALUE_COUNT, WITHDRAWAL_WIRES_PER_ADAPTOR_CHUNK,
};
use mosaic_heap_array::HeapArray;
use mosaic_job_api::{ActionCompletion, CircuitError, HandlerOutcome};
use mosaic_net_client::{BulkReadError, BulkReceiveError};
use mosaic_net_svc_api::PeerId;
use mosaic_storage_api::{
    StorageProvider,
    table_store::{TableId, TableReader as _, TableStore, TableWriter as _},
};
use mosaic_vs3::{Index, Share, batch_verify_shares, interpolate};
use tracing::{debug, error, warn};

use super::MosaicExecutor;
use crate::{
    circuit_sessions::{CiphertextReaderAdapter, EvaluationSession, short_id},
    garbling::{compute_commitment, hash_garbling_params},
    progress::{HEARTBEAT_PERIOD, HeartbeatTracker, ProgressUnit, StageBreakdown},
};

const BULK_OPEN_WARN_AFTER: Duration = Duration::from_secs(5);
/// How long the evaluator waits for the sender's bulk stream to appear
/// after registering the expectation and sending the `TableTransferRequest`.
///
/// Sized to cover the sender-side queue latency: the sender's
/// `TransferGarblingTable` action may wait in its scheduler for up to
/// tens of seconds under load before `begin_table_transfer` runs. The
/// `TransferStarting` scheduler hint (see `garbler::begin_table_transfer`)
/// only fires once the sender's action is already executing, so the hint
/// tightens the sender-ready-to-receiver-ready gap but does NOT cover the
/// upstream queue wait — the timeout still has to.
const BULK_OPEN_TIMEOUT: Duration = Duration::from_secs(60);
const BULK_READ_WARN_AFTER: Duration = Duration::from_secs(5);
/// How long the evaluator waits for one bulk read.
///
/// This constant is public because the mosaic binary checks it at startup
/// against the chunk timeout and the stall-strike budget of the garbler (see
/// `MosaicConfig::validate`). If a session stalls for longer than this on the
/// garbler side, the bulk reads of every other concurrent transfer here also
/// time out.
pub const BULK_READ_TIMEOUT: Duration = Duration::from_secs(240);

/// Build a successful evaluator completion from an action ID and result.
fn completed(id: ActionId, result: ActionResult) -> HandlerOutcome {
    HandlerOutcome::Done(ActionCompletion::Evaluator { id, result })
}

/// Load opened input shares for challenged circuits.
pub(crate) async fn load_opened_input_shares<SP: StorageProvider>(
    storage: &SP,
    peer_id: &PeerId,
    challenge_indices: &ChallengeIndices,
) -> Result<Vec<CircuitInputShares>, CircuitError> {
    let mut items = Vec::with_capacity(N_OPEN_CIRCUITS);
    let store = storage
        .evaluator_state(peer_id)
        .await
        .map_err(|_| CircuitError::StorageUnavailable)?;

    for challenge_idx in challenge_indices {
        let circuit_idx = challenge_idx.get() as u16;
        let ckt_shares = store
            .get_opened_input_shares_for_circuit(circuit_idx)
            .await
            .map_err(|_| CircuitError::StorageUnavailable)?
            .ok_or(CircuitError::StorageUnavailable)?;
        items.push(ckt_shares);
    }

    Ok(items)
}

/// Load input polynomial commitments for all wires.
pub(crate) async fn load_polynomial_commitments<SP: StorageProvider>(
    storage: &SP,
    peer_id: &PeerId,
) -> Result<Vec<WideLabelWirePolynomialCommitments>, CircuitError> {
    let mut items = Vec::with_capacity(N_INPUT_WIRES);
    let store = storage
        .evaluator_state(peer_id)
        .await
        .map_err(|_| CircuitError::StorageUnavailable)?;

    for wire_idx in 0..N_INPUT_WIRES as u16 {
        let commitment = store
            .get_input_polynomial_commitments_for_wire(wire_idx)
            .await
            .map_err(|_| CircuitError::StorageUnavailable)?
            .ok_or(CircuitError::StorageUnavailable)?;
        items.push(commitment);
    }

    Ok(items)
}

// ============================================================================

pub(crate) async fn handle_send_challenge_msg<SP: StorageProvider, TS: TableStore>(
    ctx: &MosaicExecutor<SP, TS>,
    peer_id: &PeerId,
    msg: &mosaic_cac_types::ChallengeMsg,
) -> HandlerOutcome {
    match ctx.net_client.send(*peer_id, msg.clone()).await {
        Ok(_ack) => completed(ActionId::SendChallengeMsg, ActionResult::ChallengeMsgAcked),
        Err(e) => {
            tracing::warn!(%e, "send challenge msg failed, will retry");
            HandlerOutcome::Retry
        }
    }
}

pub(crate) async fn handle_send_table_transfer_receipt<SP: StorageProvider, TS: TableStore>(
    ctx: &MosaicExecutor<SP, TS>,
    peer_id: &PeerId,
    msg: &TableTransferReceiptMsg,
) -> HandlerOutcome {
    match ctx.net_client.send(*peer_id, msg.clone()).await {
        Ok(_ack) => completed(
            ActionId::SendTableTransferReceipt(msg.garbling_table_commitment),
            ActionResult::TableTransferReceiptAcked,
        ),
        Err(e) => {
            tracing::warn!(%e, "send garbling table transfer receipt msg failed, will retry");
            HandlerOutcome::Retry
        }
    }
}

pub(crate) async fn handle_send_adaptor_msg_chunk<SP: StorageProvider, TS: TableStore>(
    ctx: &MosaicExecutor<SP, TS>,
    peer_id: &PeerId,
    deposit_id: mosaic_cac_types::DepositId,
    chunk: &mosaic_cac_types::AdaptorMsgChunk,
) -> HandlerOutcome {
    let id = ActionId::DepositSendAdaptorMsgChunk(deposit_id, chunk.chunk_index);
    match ctx.net_client.send(*peer_id, chunk.clone()).await {
        Ok(_ack) => completed(id, ActionResult::DepositAdaptorChunkSent(deposit_id)),
        Err(e) => {
            tracing::warn!(%e, "send adaptor chunk failed, will retry");
            HandlerOutcome::Retry
        }
    }
}

// ============================================================================
// Heavy handlers (Setup)
// ============================================================================

pub(crate) async fn handle_verify_opened_input_shares<SP: StorageProvider, TS: TableStore>(
    ctx: &MosaicExecutor<SP, TS>,
    peer_id: &PeerId,
) -> HandlerOutcome {
    use mosaic_common::constants::{N_INPUT_WIRES, N_OPEN_CIRCUITS, WIDE_LABEL_VALUE_COUNT};

    let eval_state = match ctx.storage.evaluator_state(peer_id).await {
        Ok(state) => state,
        Err(_) => return HandlerOutcome::Retry,
    };

    // Load all three data sets from storage. Retry if any are not yet available.
    let Some(challenge_indices) = eval_state.get_challenge_indices().await.ok().flatten() else {
        return HandlerOutcome::Retry;
    };
    let Ok(opened_input_shares) =
        load_opened_input_shares(&ctx.storage, peer_id, &challenge_indices).await
    else {
        return HandlerOutcome::Retry;
    };

    let Ok(commitments) = load_polynomial_commitments(&ctx.storage, peer_id).await else {
        return HandlerOutcome::Retry;
    };

    // Batch-verify opened shares against their polynomial commitments in
    // bounded chunks. The previous implementation materialized all
    // `N_INPUT_WIRES * WIDE_LABEL_VALUE_COUNT * N_OPEN_CIRCUITS` shares plus
    // a matching point/scalar vector before any verification ran, which
    // under production constants is on the order of several million points
    // and is a memory-pressure DoS vector for an authenticated peer (the
    // verifier path is reachable with peer-supplied shares that fail late).
    //
    // Chunking preserves correctness: `batch_verify_shares` already uses an
    // RLC-based check whose soundness error is `N / |F|`; running it on
    // independent windows just yields a per-window check at the same
    // soundness, with peak memory bounded by the chunk size.
    let failure_reason = {
        // Tunable. Each chunk holds roughly
        //   VERIFY_CHUNK_PAIRS * (N_OPEN_CIRCUITS shares + N_COEFFICIENTS points + scalars)
        // so a chunk of 256 pairs is on the order of MBs at production sizes.
        const VERIFY_CHUNK_PAIRS: usize = 256;
        let total_pairs = N_INPUT_WIRES * WIDE_LABEL_VALUE_COUNT;
        let mut rng = rand::rngs::OsRng;
        let mut result: Option<String> = None;

        let mut chunk_shares: Vec<Vec<Share>> = Vec::with_capacity(VERIFY_CHUNK_PAIRS);
        let mut chunk_pair_idx: Vec<(usize, usize)> = Vec::with_capacity(VERIFY_CHUNK_PAIRS);

        for chunk_start in (0..total_pairs).step_by(VERIFY_CHUNK_PAIRS) {
            let chunk_end = (chunk_start + VERIFY_CHUNK_PAIRS).min(total_pairs);
            chunk_shares.clear();
            chunk_pair_idx.clear();

            for pair_idx in chunk_start..chunk_end {
                let wire = pair_idx / WIDE_LABEL_VALUE_COUNT;
                let val = pair_idx % WIDE_LABEL_VALUE_COUNT;
                let shares: Vec<Share> = (0..N_OPEN_CIRCUITS)
                    .map(|idx| opened_input_shares[idx][wire][val])
                    .collect();
                chunk_shares.push(shares);
                chunk_pair_idx.push((wire, val));
            }

            let pairs: Vec<_> = chunk_pair_idx
                .iter()
                .zip(chunk_shares.iter())
                .map(|(&(wire, val), buf)| (&commitments[wire][val], buf.as_slice()))
                .collect();

            if batch_verify_shares(&pairs, &mut rng).is_err() {
                result = Some("batch verification of opened input shares failed".to_string());
                break;
            }
        }

        result
    };

    completed(
        ActionId::VerifyOpenedInputShares,
        ActionResult::VerifyOpenedInputSharesResult(failure_reason),
    )
}

// ============================================================================
// Network handler (E4 — pool action, not circuit session)
// ============================================================================

/// Minimal stream interface used by [`drain_table_payload`]. Lets tests inject
/// a scripted chunk source without spinning up a real QUIC stream.
trait PayloadStream {
    async fn read_with_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<mosaic_net_svc_api::PayloadBuf, BulkReadError>;
}

impl PayloadStream for mosaic_net_client::BulkReceiver {
    async fn read_with_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<mosaic_net_svc_api::PayloadBuf, BulkReadError> {
        mosaic_net_client::BulkReceiver::read_with_timeout(self, timeout).await
    }
}

/// Outcome of [`drain_table_payload`]. The caller maps these onto
/// `HandlerOutcome` + stream/store cleanup; the helper itself is I/O-free
/// beyond the trait read.
#[derive(Debug)]
enum DrainOutcome {
    /// Stream sent exactly `translation_size + expected_ciphertext_bytes`
    /// bytes followed by FIN (or an empty frame), and every chunk was
    /// successfully forwarded to the writer.
    Complete {
        translation_buf: Vec<u8>,
        translate_hash: blake3::Hash,
        ct_hash: blake3::Hash,
    },
    /// Stream sent more ciphertext bytes than the circuit header allowed.
    OversizedCiphertext { received: usize, expected: usize },
    /// Stream closed before all translation bytes were received.
    TranslationIncomplete { remaining: usize },
    /// Stream closed cleanly but the ciphertext count was short.
    LengthMismatch { received: usize, expected: usize },
    /// Writer rejected a chunk.
    WriteFailed {
        /// `true` if the failing chunk was the ciphertext spill-over from the
        /// same frame that completed the translation segment; `false` for a
        /// steady-state ciphertext chunk. Preserved so the caller can keep
        /// the two paths distinguishable in logs/alerting.
        during_translation_overflow: bool,
    },
    /// `read_with_timeout` returned `TimedOut` before the next chunk arrived.
    ReadTimedOut,
}

/// Receive-side stage meter owned by [`drain_table_payload`].
///
/// This leg was previously unmetered, which made a slow object store
/// indistinguishable from a slow peer: the writer feeds a bounded channel, so
/// when the upload falls behind `write_ciphertext` blocks, the drain loop
/// stops reading, and the backpressure surfaces on the *garbler's* rate
/// instead of here. Splitting `net_wait` (peer has not sent) from
/// `store_blocked` (our upload is behind) names the side that is actually
/// responsible. The meter lives inside the drain helper so every exit path —
/// timeout, oversize, write failure — emits its final attribution line,
/// which is precisely when the split matters most.
struct ReceiveMeter {
    heartbeat: HeartbeatTracker,
    stages: StageBreakdown,
    bytes: u64,
}

impl ReceiveMeter {
    fn new(peer_id: &PeerId, index: Index, total_bytes: u64) -> Self {
        Self {
            heartbeat: HeartbeatTracker::new(
                "table.receive",
                format!("peer={} circuit_index={index}", short_id(peer_id.as_ref())),
                Some(total_bytes),
                ProgressUnit::Bytes,
                HEARTBEAT_PERIOD,
            ),
            stages: StageBreakdown::default(),
            bytes: 0,
        }
    }

    /// A read wait with no delivered chunk — the timeout that kills the
    /// transfer, or the tail wait for FIN. Counting it keeps `net_wait`
    /// honest on exactly the paths where the attribution matters most.
    fn on_read_wait(&mut self, waited: Duration) {
        self.stages.net_wait += waited;
    }

    fn on_read(&mut self, waited: Duration, len: usize) {
        self.on_read_wait(waited);
        self.bytes = self.bytes.saturating_add(len as u64);
        self.heartbeat.maybe_log_staged(self.bytes, &self.stages);
    }

    fn on_store(&mut self, blocked: Duration) {
        self.stages.store_blocked += blocked;
    }

    fn finish(mut self) {
        self.heartbeat.done_staged(self.bytes, &self.stages);
    }
}

/// Consume a bulk stream carrying translation bytes followed by ciphertext
/// bytes, hashing each domain and forwarding the ciphertext to `writer`.
///
/// Termination is via:
/// - `BulkReadError::Closed` (FIN) → fall through to the post-loop length checks; either
///   `Complete`, `TranslationIncomplete`, or `LengthMismatch`.
/// - Empty chunk → treated as Closed.
/// - `BulkReadError::TimedOut` → returns `ReadTimedOut` immediately.
/// - Trailing bytes past `expected_ciphertext_bytes` → returns `OversizedCiphertext` immediately
///   (closing the trailing-garbage acceptance hole that earlier versions had with an early-equality
///   `break`).
#[allow(clippy::too_many_arguments)]
async fn drain_table_payload<S, W>(
    stream: &mut S,
    writer: &mut W,
    translation_size: usize,
    expected_ciphertext_bytes: usize,
    read_timeout: Duration,
    read_warn_after: Duration,
    peer_id: &PeerId,
    index: Index,
) -> DrainOutcome
where
    S: PayloadStream,
    W: mosaic_storage_api::table_store::TableWriter,
{
    // The stream carries translation bytes first, then ciphertext.
    let total_bytes = (translation_size + expected_ciphertext_bytes) as u64;
    let mut meter = ReceiveMeter::new(peer_id, index, total_bytes);
    let outcome = drain_table_payload_inner(
        stream,
        writer,
        translation_size,
        expected_ciphertext_bytes,
        read_timeout,
        read_warn_after,
        peer_id,
        index,
        &mut meter,
    )
    .await;
    meter.finish();
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn drain_table_payload_inner<S, W>(
    stream: &mut S,
    writer: &mut W,
    translation_size: usize,
    expected_ciphertext_bytes: usize,
    read_timeout: Duration,
    read_warn_after: Duration,
    peer_id: &PeerId,
    index: Index,
    meter: &mut ReceiveMeter,
) -> DrainOutcome
where
    S: PayloadStream,
    W: mosaic_storage_api::table_store::TableWriter,
{
    let mut translate_hasher = blake3::Hasher::new();
    let mut ct_hasher = blake3::Hasher::new();
    let mut translation_buf = Vec::with_capacity(translation_size);
    let mut translation_remaining = translation_size;
    let mut ciphertext_bytes_received = 0usize;

    loop {
        let read_started = Instant::now();
        let chunk = match stream.read_with_timeout(read_timeout).await {
            Ok(data) => {
                let elapsed = read_started.elapsed();
                if elapsed >= read_warn_after {
                    warn!(
                        %peer_id,
                        ?index,
                        ?elapsed,
                        "bulk stream read was slower than expected for receive_garbling_table"
                    );
                }
                data
            }
            Err(BulkReadError::TimedOut) => {
                meter.on_read_wait(read_started.elapsed());
                return DrainOutcome::ReadTimedOut;
            }
            Err(BulkReadError::Closed(_)) => {
                meter.on_read_wait(read_started.elapsed());
                break;
            }
        };

        meter.on_read(read_started.elapsed(), chunk.len());

        if chunk.is_empty() {
            break;
        }

        if translation_remaining > 0 {
            // Still reading translation material; split the chunk on the
            // boundary so each domain hashes independently.
            let take = chunk.len().min(translation_remaining);
            let (translate_part, ct_part) = chunk.split_at(take);

            translation_buf.extend_from_slice(translate_part);
            translate_hasher.update(translate_part);
            translation_remaining -= take;

            if !ct_part.is_empty() {
                let next_ciphertext_bytes = ciphertext_bytes_received + ct_part.len();
                if next_ciphertext_bytes > expected_ciphertext_bytes {
                    return DrainOutcome::OversizedCiphertext {
                        received: next_ciphertext_bytes,
                        expected: expected_ciphertext_bytes,
                    };
                }
                ciphertext_bytes_received = next_ciphertext_bytes;
                ct_hasher.update(ct_part);
                let write_started = Instant::now();
                let write_res = writer.write_ciphertext(ct_part).await;
                meter.on_store(write_started.elapsed());
                if write_res.is_err() {
                    return DrainOutcome::WriteFailed {
                        during_translation_overflow: true,
                    };
                }
            }
        } else {
            // Translation already consumed — everything else is ciphertext.
            // Don't break on equality with `expected`; let the next iteration's
            // `>` check catch any trailing bytes and exit via `Closed` /
            // empty-chunk / timeout otherwise.
            let next_ciphertext_bytes = ciphertext_bytes_received + chunk.len();
            if next_ciphertext_bytes > expected_ciphertext_bytes {
                return DrainOutcome::OversizedCiphertext {
                    received: next_ciphertext_bytes,
                    expected: expected_ciphertext_bytes,
                };
            }
            ciphertext_bytes_received = next_ciphertext_bytes;
            ct_hasher.update(&chunk);
            let write_started = Instant::now();
            let write_res = writer.write_ciphertext(&chunk).await;
            meter.on_store(write_started.elapsed());
            if write_res.is_err() {
                return DrainOutcome::WriteFailed {
                    during_translation_overflow: false,
                };
            }
        }
    }

    if translation_remaining > 0 {
        return DrainOutcome::TranslationIncomplete {
            remaining: translation_remaining,
        };
    }
    if ciphertext_bytes_received != expected_ciphertext_bytes {
        return DrainOutcome::LengthMismatch {
            received: ciphertext_bytes_received,
            expected: expected_ciphertext_bytes,
        };
    }

    DrainOutcome::Complete {
        translation_buf,
        translate_hash: translate_hasher.finalize(),
        ct_hash: ct_hasher.finalize(),
    }
}

pub(crate) async fn handle_receive_garbling_table<SP: StorageProvider, TS: TableStore>(
    ctx: &MosaicExecutor<SP, TS>,
    peer_id: &PeerId,
    expected_commitment: mosaic_cac_types::GarblingTableCommitment,
) -> HandlerOutcome {
    use mosaic_storage_api::table_store::{TableId, TableMetadata};

    let eval_state = match ctx.storage.evaluator_state(peer_id).await {
        Ok(state) => state,
        Err(e) => {
            warn!(%peer_id, ?e, "failed to load evaluator state for receive_garbling_table");
            return HandlerOutcome::Retry;
        }
    };

    // Resolve the commitment → circuit index from the evaluator root state.
    let Some(root_state) = eval_state.get_root_state().await.ok().flatten() else {
        warn!(%peer_id, "root state not available for receive_garbling_table");
        return HandlerOutcome::Retry;
    };
    let (eval_indices, eval_commitments) = match &root_state.step {
        mosaic_cac_types::state_machine::evaluator::Step::ReceivingGarblingTables {
            eval_indices,
            eval_commitments,
            ..
        } => (*eval_indices, eval_commitments.clone()),
        _ => {
            warn!(%peer_id, step = ?root_state.step, "unexpected step in receive_garbling_table");
            return HandlerOutcome::Retry;
        }
    };

    let Some(pos) = eval_commitments
        .iter()
        .position(|c| *c == expected_commitment)
    else {
        // Commitment not found — stale action or state mismatch.
        warn!(%peer_id, "commitment not found in eval_commitments for receive_garbling_table");
        return HandlerOutcome::Retry;
    };
    let index = eval_indices[pos];
    let expected_ciphertext_bytes = match ctx.expected_table_ciphertext_bytes().await {
        Ok(bytes) => bytes,
        Err(e) => {
            warn!(%peer_id, ?index, ?e, "failed to compute expected ciphertext length for receive_garbling_table");
            return HandlerOutcome::Retry;
        }
    };

    // Register to receive the bulk transfer using the commitment as identifier.
    let identifier: [u8; 32] = expected_commitment
        .as_ref()
        .try_into()
        .expect("commitment is 32 bytes");

    let expectation = ctx
        .net_client
        .expect_bulk_receiver(*peer_id, identifier)
        .await;

    let expectation = match expectation {
        Ok(expectation) => expectation,
        Err(error) => {
            warn!(%peer_id, ?index, %expected_commitment, %error, "bulk receiver registration failed for receive_garbling_table");
            return HandlerOutcome::Retry;
        }
    };

    // Registration succeeded — now tell the garbler to start the transfer.
    let request_msg = TableTransferRequestMsg::new(expected_commitment);
    if let Err(e) = ctx.net_client.send(*peer_id, request_msg).await {
        tracing::warn!(%e, "send table transfer request failed, will retry");
        return HandlerOutcome::Retry;
    }

    // Wait for the garbler to open the stream.
    let open_started = Instant::now();
    let mut stream = match expectation.recv_with_timeout(BULK_OPEN_TIMEOUT).await {
        Ok(stream) => {
            let elapsed = open_started.elapsed();
            if elapsed >= BULK_OPEN_WARN_AFTER {
                warn!(
                    %peer_id,
                    ?index,
                    ?elapsed,
                    "bulk stream open was slower than expected for receive_garbling_table"
                );
            }
            stream
        }
        Err(BulkReceiveError::TimedOut) => {
            warn!(
                %peer_id,
                ?index,
                timeout = ?BULK_OPEN_TIMEOUT,
                "timed out waiting for bulk stream in receive_garbling_table"
            );
            return HandlerOutcome::Retry;
        }
        Err(BulkReceiveError::Closed) => {
            warn!(%peer_id, ?index, "bulk stream receive failed for receive_garbling_table");
            return HandlerOutcome::Retry;
        }
    };

    // The garbler sends: translation bytes first, then ciphertext data.
    // Translation covers ALL input wires (setup + deposit + withdrawal).
    let translation_size: usize = N_INPUT_WIRES * TRANSLATION_BYTES_PER_WIRE;

    // Open a table writer for persistent storage.
    let table_id = TableId {
        peer_id: *peer_id,
        index,
    };
    let writer = ctx.table_store.create(&table_id).await;
    let Ok(mut writer) = writer else {
        warn!(%peer_id, "table writer creation failed for receive_garbling_table");
        return HandlerOutcome::Retry;
    };

    // Drain the bulk stream into `writer` and the translation buffer, hashing
    // each domain along the way. The helper returns one of several outcomes;
    // we apply stream-reset / table cleanup at this layer based on the outcome
    // so the helper itself stays I/O-free below the read trait.
    let (translation_buf, translate_hash, ct_hash) = match drain_table_payload(
        &mut stream,
        &mut writer,
        translation_size,
        expected_ciphertext_bytes,
        BULK_READ_TIMEOUT,
        BULK_READ_WARN_AFTER,
        peer_id,
        index,
    )
    .await
    {
        DrainOutcome::Complete {
            translation_buf,
            translate_hash,
            ct_hash,
        } => (translation_buf, translate_hash, ct_hash),
        DrainOutcome::ReadTimedOut => {
            warn!(
                %peer_id,
                ?index,
                timeout = ?BULK_READ_TIMEOUT,
                "timed out waiting for bulk payload in receive_garbling_table"
            );
            stream.reset(0).await;
            let _ = ctx.table_store.delete(&table_id).await;
            return HandlerOutcome::Retry;
        }
        DrainOutcome::OversizedCiphertext { received, expected } => {
            error!(
                %peer_id,
                ?index,
                received,
                expected,
                "received oversized ciphertext stream for receive_garbling_table"
            );
            stream.reset(0).await;
            let _ = ctx.table_store.delete(&table_id).await;
            return HandlerOutcome::Retry;
        }
        DrainOutcome::WriteFailed {
            during_translation_overflow,
        } => {
            if during_translation_overflow {
                error!(
                    %peer_id,
                    "ciphertext write failed (translation overflow) for receive_garbling_table"
                );
            } else {
                error!(%peer_id, "ciphertext write failed for receive_garbling_table");
            }
            let _ = ctx.table_store.delete(&table_id).await;
            return HandlerOutcome::Retry;
        }
        DrainOutcome::TranslationIncomplete { remaining } => {
            error!(
                %peer_id,
                translation_remaining = remaining,
                "incomplete translation data for receive_garbling_table"
            );
            let _ = ctx.table_store.delete(&table_id).await;
            return HandlerOutcome::Retry;
        }
        DrainOutcome::LengthMismatch { received, expected } => {
            error!(
                %peer_id,
                ?index,
                received,
                expected,
                "ciphertext length mismatch for receive_garbling_table"
            );
            let _ = ctx.table_store.delete(&table_id).await;
            return HandlerOutcome::Retry;
        }
    };

    // Load metadata from evaluator state. These were stored when the garbler's
    // CommitMsgHeader (aes keys, public S) and ChallengeResponseMsgHeader
    // (output label ciphertexts) were processed by the STF.
    let Some(aes_key) = eval_state.get_aes128_key(index).await.ok().flatten() else {
        warn!(%peer_id, ?index, "aes128_key not available for receive_garbling_table");
        let _ = ctx.table_store.delete(&table_id).await;
        return HandlerOutcome::Retry;
    };
    let Some(public_s) = eval_state.get_public_s(index).await.ok().flatten() else {
        warn!(%peer_id, ?index, "public_s not available for receive_garbling_table");
        let _ = ctx.table_store.delete(&table_id).await;
        return HandlerOutcome::Retry;
    };
    let Some(output_label_ct) = eval_state.get_output_label_ct(index).await.ok().flatten() else {
        warn!(%peer_id, ?index, "output_label_ct not available for receive_garbling_table");
        let _ = ctx.table_store.delete(&table_id).await;
        return HandlerOutcome::Retry;
    };
    let Some(constant_zero) = eval_state
        .get_constant_zero_label(index)
        .await
        .ok()
        .flatten()
    else {
        warn!(%peer_id, ?index, "constant_zero_label not available for receive_garbling_table");
        let _ = ctx.table_store.delete(&table_id).await;
        return HandlerOutcome::Retry;
    };
    let Some(constant_one) = eval_state
        .get_constant_one_label(index)
        .await
        .ok()
        .flatten()
    else {
        warn!(%peer_id, ?index, "constant_one_label not available for receive_garbling_table");
        let _ = ctx.table_store.delete(&table_id).await;
        return HandlerOutcome::Retry;
    };
    // Verify the received data matches the expected commitment.
    let params_hash = hash_garbling_params(&aes_key, &public_s, &constant_one, &constant_zero);
    let computed = compute_commitment(&ct_hash, &translate_hash, &output_label_ct, &params_hash);
    if computed != expected_commitment {
        // The result carries the computed (mismatched) commitment rather
        // than expected_commitment — `handle_table_received` in the
        // evaluator STF compares the two and aborts the deposit on
        // mismatch.
        error!(%peer_id, ?index, "commitment mismatch in receive_garbling_table");
        let _ = ctx.table_store.delete(&table_id).await;
        return completed(
            ActionId::ReceiveGarblingTable(expected_commitment),
            ActionResult::GarblingTableReceived(index, computed),
        );
    }
    let metadata = TableMetadata {
        output_label_ct,
        aes_key,
        public_s,
    };

    if writer.finish(&translation_buf, metadata).await.is_err() {
        error!(%peer_id, ?index, "table writer finish failed for receive_garbling_table");
        let _ = ctx.table_store.delete(&table_id).await;
        return HandlerOutcome::Retry;
    }
    completed(
        ActionId::ReceiveGarblingTable(expected_commitment),
        ActionResult::GarblingTableReceived(index, expected_commitment),
    )
}

// ============================================================================
// Heavy handlers (Deposit)
// ============================================================================

pub(crate) async fn handle_generate_deposit_adaptors<SP: StorageProvider, TS: TableStore>(
    ctx: &MosaicExecutor<SP, TS>,
    peer_id: &PeerId,
    deposit_id: mosaic_cac_types::DepositId,
) -> HandlerOutcome {
    let eval_state = match ctx.storage.evaluator_state(peer_id).await {
        Ok(state) => state,
        Err(_) => return HandlerOutcome::Retry,
    };

    // Load required data. Retry if any reads return None (data not yet written by STF).
    let Some(deposit_state) = eval_state.get_deposit(&deposit_id).await.ok().flatten() else {
        return HandlerOutcome::Retry;
    };
    let Some(sighashes) = eval_state
        .get_deposit_sighashes(&deposit_id)
        .await
        .ok()
        .flatten()
    else {
        return HandlerOutcome::Retry;
    };
    let Some(deposit_inputs) = eval_state
        .get_deposit_inputs(&deposit_id)
        .await
        .ok()
        .flatten()
    else {
        return HandlerOutcome::Retry;
    };

    let Ok(deposit_input_wire_zero_coefficients) = eval_state
        .get_input_polynomial_zeroth_coefficients(
            // deposit input wire range
            N_SETUP_INPUT_WIRES..N_SETUP_INPUT_WIRES + N_DEPOSIT_INPUT_WIRES,
        )
        .await
    else {
        return HandlerOutcome::Retry;
    };

    let sk = deposit_state.sk.0;
    let pk = deposit_state.sk.to_pubkey().0;
    let mut rng = rand::rngs::OsRng;

    // Generate one adaptor per deposit wire, using the share commitment at
    // reserved index (= zeroth polynomial coefficient) for the wire's input value.
    let mut adaptors = Vec::with_capacity(N_DEPOSIT_INPUT_WIRES);
    for deposit_wire in 0..N_DEPOSIT_INPUT_WIRES {
        let val = deposit_inputs[deposit_wire] as usize;
        // Zeroth coefficient of commitment polynomial = commitment to share at index 0
        let share_commitment = deposit_input_wire_zero_coefficients[deposit_wire][val];
        let adaptor = Adaptor::generate(
            &mut rng,
            share_commitment,
            sk,
            pk,
            sighashes[deposit_wire].0.as_ref(),
        )
        .expect("adaptor generation should not fail with valid inputs");
        adaptors.push(adaptor);
    }

    let deposit_adaptors: DepositAdaptors = HeapArray::from_vec(adaptors);
    completed(
        ActionId::GenerateDepositAdaptors(deposit_id),
        ActionResult::DepositAdaptorsGenerated(deposit_id, deposit_adaptors),
    )
}

pub(crate) async fn handle_generate_withdrawal_adaptors_chunk<
    SP: StorageProvider,
    TS: TableStore,
>(
    ctx: &MosaicExecutor<SP, TS>,
    peer_id: &PeerId,
    deposit_id: mosaic_cac_types::DepositId,
    chunk_idx: &ChunkIndex,
) -> HandlerOutcome {
    let eval_state = match ctx.storage.evaluator_state(peer_id).await {
        Ok(state) => state,
        Err(_) => return HandlerOutcome::Retry,
    };

    // Load required data. Retry if any reads return None.
    let Some(deposit_state) = eval_state.get_deposit(&deposit_id).await.ok().flatten() else {
        return HandlerOutcome::Retry;
    };
    let Some(sighashes) = eval_state
        .get_deposit_sighashes(&deposit_id)
        .await
        .ok()
        .flatten()
    else {
        return HandlerOutcome::Retry;
    };

    // Each chunk covers WITHDRAWAL_WIRES_PER_ADAPTOR_CHUNK consecutive withdrawal wires.
    let chunk_offset = chunk_idx.get() as usize * WITHDRAWAL_WIRES_PER_ADAPTOR_CHUNK;

    // load only coefficients corresponding to chunk range
    let withdrawal_offset = N_SETUP_INPUT_WIRES + N_DEPOSIT_INPUT_WIRES;
    let chunk_range_start = withdrawal_offset + chunk_offset;
    let chunk_range_end = chunk_range_start + WITHDRAWAL_WIRES_PER_ADAPTOR_CHUNK;
    let Ok(chunk_zero_coefficients) = eval_state
        .get_input_polynomial_zeroth_coefficients(
            // withdrawal input wire range for current chunk
            chunk_range_start..chunk_range_end,
        )
        .await
    else {
        return HandlerOutcome::Retry;
    };

    let sk = deposit_state.sk.0;
    let pk = deposit_state.sk.to_pubkey().0;
    let mut rng = rand::rngs::OsRng;

    let mut wires = Vec::with_capacity(WITHDRAWAL_WIRES_PER_ADAPTOR_CHUNK);
    #[expect(clippy::needless_range_loop, reason = "uniformity")]
    for wire_in_chunk in 0..WITHDRAWAL_WIRES_PER_ADAPTOR_CHUNK {
        let withdrawal_wire = chunk_offset + wire_in_chunk;
        let sighash_idx = N_DEPOSIT_INPUT_WIRES + withdrawal_wire;

        let mut wire_adaptors = Vec::with_capacity(WIDE_LABEL_VALUE_COUNT);
        for val in 0..WIDE_LABEL_VALUE_COUNT {
            // Zeroth coefficient = commitment to share at reserved index
            let share_commitment = chunk_zero_coefficients[wire_in_chunk][val];
            let adaptor = Adaptor::generate(
                &mut rng,
                share_commitment,
                sk,
                pk,
                sighashes[sighash_idx].0.as_ref(),
            )
            .expect("adaptor generation should not fail with valid inputs");
            wire_adaptors.push(adaptor);
        }
        wires.push(HeapArray::from_vec(wire_adaptors));
    }

    let chunk = HeapArray::from_vec(wires);
    completed(
        ActionId::GenerateWithdrawalAdaptorsChunk(deposit_id, chunk_idx.get()),
        ActionResult::WithdrawalAdaptorsChunkGenerated(
            deposit_id,
            ChunkIndex(chunk_idx.get()),
            chunk,
        ),
    )
}

// ============================================================================
// Circuit session setup (called by MosaicExecutor trait impls)
// ============================================================================
/// Classify an evaluator table-verification job against the evaluator
/// root state.
///
/// Verification jobs must be idempotent: after a restart, restore may
/// re-emit verification actions whose completions were already recorded,
/// and duplicate jobs can also be queued while an earlier one is in
/// flight. Classifying here skips the (expensive) re-garbling pass.
///
/// - [`CircuitError::AlreadyComplete`] — the SM has already recorded this circuit as verified, or
///   has moved past the verification step entirely. The coordinator drops the job.
/// - [`CircuitError::StorageUnavailable`] — the SM hasn't reached the verification step yet; the
///   STF will write the state shortly. Retry.
/// - [`CircuitError::SetupFailed`] — the index is not in the opened challenge indices (programming
///   error; the STF only emits verification actions for opened circuits).
pub(crate) fn resolve_pending_evaluator_commitment(
    step: &Step,
    index: Index,
) -> Result<(), CircuitError> {
    let (opened_indices, verified) = match step {
        Step::VerifyingTableCommitments {
            opened_indices,
            verified,
            ..
        } => (opened_indices, verified),
        step if step.phase() > StepPhase::VerifyingTableCommitments => {
            return Err(CircuitError::AlreadyComplete);
        }
        // Steps before the verification phase. In practice unreachable —
        // the STF only emits verification actions while in the verification
        // step and the SM never moves backward — but kept as defense: if a
        // job did arrive early, retrying until the SM advances is correct.
        _ => return Err(CircuitError::StorageUnavailable),
    };

    // Same lookup as the STF's completion handler (opened_indices is
    // sorted — it comes from the deterministic challenge selection).
    let Ok(pos) = opened_indices.binary_search(&index) else {
        return Err(CircuitError::SetupFailed(
            "index not in opened challenge indices".into(),
        ));
    };

    if verified[pos] {
        return Err(CircuitError::AlreadyComplete);
    }

    Ok(())
}

/// Classify an `EvaluateGarblingTable` job against the evaluator root
/// state.
///
/// Evaluation jobs must be idempotent: after a restart, restore may
/// re-emit evaluation actions whose completions were already recorded,
/// and duplicate jobs can also be queued while an earlier one is in
/// flight.
///
/// - [`CircuitError::AlreadyComplete`] — the circuit has already been evaluated, or the SM has
///   moved past the evaluation step entirely. The coordinator drops the job.
/// - [`CircuitError::StorageUnavailable`] — the SM hasn't reached the evaluation step yet; the STF
///   will write the state shortly. Retry.
/// - [`CircuitError::SetupFailed`] — the index is not in the evaluation indices (programming
///   error).
pub(crate) fn resolve_pending_evaluator_evaluation(
    step: &Step,
    index: Index,
) -> Result<(), CircuitError> {
    let (eval_indices, evaluated) = match step {
        Step::EvaluatingTables {
            eval_indices,
            evaluated,
            ..
        } => (eval_indices, evaluated),
        step if step.phase() > StepPhase::EvaluatingTables => {
            return Err(CircuitError::AlreadyComplete);
        }
        // Steps before the evaluation phase (including SetupComplete,
        // which precedes it). In practice unreachable — the STF only
        // emits evaluation actions while in the evaluation step and the
        // SM never moves backward — but kept as defense: if a job did
        // arrive early, retrying until the SM advances is correct.
        _ => return Err(CircuitError::StorageUnavailable),
    };

    let pos = eval_indices
        .iter()
        .position(|&idx| idx == index)
        .ok_or_else(|| CircuitError::SetupFailed("index not in evaluation indices".into()))?;

    if evaluated[pos] {
        return Err(CircuitError::AlreadyComplete);
    }

    Ok(())
}

/// Set up an [`EvaluationSession`] for E8 (`EvaluateGarblingTable`).
///
/// Performs all setup work (share interpolation, label translation, evaluation
/// instance creation, table reader opening) and returns the session for the
/// garbling coordinator to drive block-by-block.
///
/// This is the most complex session setup because it must:
/// 1. Interpolate shares across opened + committed circuits to find labels at the target evaluation
///    index.
/// 2. Load and parse input translation material from the table store.
/// 3. Translate byte-level labels to bit-level labels for the evaluation instance.
/// 4. Create the `EvaluationInstance` with all configuration.
/// 5. Leave the table reader positioned at ciphertext data for streaming during `process_chunk`.
pub(crate) async fn setup_evaluation_session<SP: StorageProvider, TS: TableStore>(
    ctx: &MosaicExecutor<SP, TS>,
    peer_id: &PeerId,
    index: Index,
    commitment: GarblingTableCommitment,
) -> Result<EvaluationSession, CircuitError> {
    let eval_state = ctx
        .storage
        .evaluator_state(peer_id)
        .await
        .map_err(|_| CircuitError::StorageUnavailable)?;

    // ── Classify against the SM step (idempotency guard) ────────────────
    let root_state = eval_state
        .get_root_state()
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;

    resolve_pending_evaluator_evaluation(&root_state.step, index)?;

    // ── Resolve deposit_id from root state ──────────────────────────────
    let deposit_id = match &root_state.step {
        Step::EvaluatingTables { deposit_id, .. } => *deposit_id,
        // Unreachable: the resolver above only accepts EvaluatingTables on
        // this same root-state snapshot. Return rather than panic so a
        // future loosening of the resolver can't crash the operator.
        _ => return Err(CircuitError::StorageUnavailable),
    };

    // ── Load all data needed for interpolation ──────────────────────────
    let root_config = root_state
        .config
        .as_ref()
        .ok_or(CircuitError::StorageUnavailable)?;
    let setup_input = root_config.setup_inputs;

    let challenge_indices = eval_state
        .get_challenge_indices()
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let deposit_inputs = eval_state
        .get_deposit_inputs(&deposit_id)
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let withdrawal_inputs = eval_state
        .get_withdrawal_inputs(&deposit_id)
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let reserved_setup_shares = eval_state
        .get_reserved_setup_input_shares()
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let deposit_adaptors = eval_state
        .get_deposit_adaptors(&deposit_id)
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let withdrawal_adaptors = eval_state
        .get_withdrawal_adaptors(&deposit_id)
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let signatures = eval_state
        .get_completed_signatures(&deposit_id)
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let opened_input_shares =
        load_opened_input_shares(&ctx.storage, peer_id, &challenge_indices).await?;
    // ── Build selected input values (which value index per wire) ────────
    let mut selected_input: [u8; N_INPUT_WIRES] = [0; N_INPUT_WIRES];
    selected_input[..N_SETUP_INPUT_WIRES].copy_from_slice(&setup_input);
    selected_input[N_SETUP_INPUT_WIRES..N_SETUP_INPUT_WIRES + N_DEPOSIT_INPUT_WIRES]
        .copy_from_slice(&deposit_inputs);
    selected_input[N_SETUP_INPUT_WIRES + N_DEPOSIT_INPUT_WIRES..]
        .copy_from_slice(&withdrawal_inputs);

    debug!(%peer_id, %index, ?selected_input, "selected input values for evaluation");

    // ── Select opened shares at the known input values ──────────────────
    let selected_opened: Vec<[Share; N_INPUT_WIRES]> = (0..N_OPEN_CIRCUITS)
        .map(|i| {
            std::array::from_fn(|wire| {
                let val = selected_input[wire] as usize;
                opened_input_shares[i][wire][val]
            })
        })
        .collect();

    // ── Extract committed shares from signatures via adaptors ───────────
    let mut committed: Vec<Share> = reserved_setup_shares.to_vec();
    for (wire, adaptor) in deposit_adaptors.iter().enumerate() {
        let share_value = adaptor.extract_share(&signatures[wire]);
        committed.push(Share::new(Index::reserved(), share_value));
    }
    for (wire, wire_adaptors) in withdrawal_adaptors.iter().enumerate() {
        let val = withdrawal_inputs[wire] as usize;
        let share_value =
            wire_adaptors[val].extract_share(&signatures[N_DEPOSIT_INPUT_WIRES + wire]);
        committed.push(Share::new(Index::reserved(), share_value));
    }

    // ── Interpolate to find shares at missing (evaluation) indices ───────
    let challenged: Vec<usize> = challenge_indices.iter().map(|ci| ci.get()).collect();
    let eval_indices: Vec<usize> = (1..=N_CIRCUITS)
        .filter(|i| !challenged.contains(i))
        .collect();

    if !eval_indices.iter().any(|&i| i == index.get()) {
        return Err(CircuitError::SetupFailed(
            "index not in evaluation indices".into(),
        ));
    }

    let mut input_labels: Vec<Label> = Vec::with_capacity(N_INPUT_WIRES);

    for wire in 0..N_INPUT_WIRES {
        // Combine opened + committed shares for this wire.
        let mut shares_for_wire: Vec<Share> = Vec::with_capacity(N_OPEN_CIRCUITS + 1);
        for opened_circuit in selected_opened.iter().take(N_OPEN_CIRCUITS) {
            shares_for_wire.push(opened_circuit[wire]);
        }
        shares_for_wire.push(committed[wire]);

        let missing = interpolate(&shares_for_wire).map_err(|_| {
            CircuitError::SetupFailed(format!("interpolation failed for wire {wire}"))
        })?;

        // Find the share for our specific circuit index.
        let share =
            missing
                .iter()
                .find(|s| s.index() == index)
                .ok_or(CircuitError::SetupFailed(format!(
                    "interpolation did not produce share for index {}",
                    index.get()
                )))?;

        // Truncate share scalar to 16-byte label for all input wires.
        input_labels.push(share.truncate());
    }

    // ── Load evaluation parameters from state ───────────────────────────
    let aes_key = eval_state
        .get_aes128_key(index)
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let public_s = eval_state
        .get_public_s(index)
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let constant_zero = eval_state
        .get_constant_zero_label(index)
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let constant_one = eval_state
        .get_constant_one_label(index)
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;
    let output_label_ct = eval_state
        .get_output_label_ct(index)
        .await
        .ok()
        .flatten()
        .ok_or(CircuitError::StorageUnavailable)?;

    // ── Reuse cached circuit metadata + outputs ─────────────────────────
    // The coordinator handles actual block reading via the shared reader.
    let metadata = ctx.circuit_metadata().await?;
    let outputs = metadata.outputs().to_vec();
    if outputs.len() != 1 {
        return Err(CircuitError::SetupFailed(format!(
            "expected single output wire, got {}",
            outputs.len()
        )));
    }
    let expected_primary = (N_INPUT_WIRES as u64)
        .checked_mul(8)
        .ok_or_else(|| CircuitError::SetupFailed("primary input bit count overflow".into()))?;
    if metadata.primary_inputs() > expected_primary {
        return Err(CircuitError::SetupFailed(format!(
            "circuit primary_inputs ({}) exceeds supported input bits ({expected_primary})",
            metadata.primary_inputs()
        )));
    }
    let min_scratch = metadata
        .primary_inputs()
        .checked_add(2)
        .ok_or_else(|| CircuitError::SetupFailed("primary_inputs + 2 overflow".into()))?;
    if metadata.scratch_space() < min_scratch {
        return Err(CircuitError::SetupFailed(format!(
            "circuit scratch_space ({}) is smaller than 2 + primary_inputs ({min_scratch})",
            metadata.scratch_space()
        )));
    }

    // ── Load translation material from table store ──────────────────────
    let table_id = TableId {
        peer_id: *peer_id,
        index,
    };
    let mut table_reader = ctx
        .table_store
        .open(&table_id)
        .await
        .map_err(|_e| CircuitError::StorageUnavailable)?;
    let translation_bytes = table_reader
        .read_translation()
        .await
        .map_err(|e| CircuitError::SetupFailed(format!("translation read: {e}")))?;

    // ── Parse translation material from bytes ───────────────────────────
    let translation_material = match parse_translation_material(&translation_bytes) {
        Ok(material) => material,
        Err(reason) => {
            error!(%peer_id, ?index, %commitment, %reason, "stored garbling table failed integrity check");
            return Err(CircuitError::Concluded(Box::new(
                ActionCompletion::Evaluator {
                    id: ActionId::EvaluateGarblingTable(index),
                    result: ActionResult::TableIntegrityFailure(commitment, reason),
                },
            )));
        }
    };

    // ── Translate byte labels → bit labels ──────────────────────────────
    let num_primary = metadata.primary_inputs() as usize;
    let mut bit_labels: Vec<[u8; 16]> = Vec::with_capacity(num_primary);
    let mut input_values_bits = BitVec::new();
    let mut bit_count = 0;

    for byte_pos in 0..N_INPUT_WIRES {
        let byte_label = input_labels[byte_pos];
        let byte_value = selected_input[byte_pos];

        let translated = translate_input(
            byte_pos as u64,
            byte_label,
            byte_value,
            translation_material[byte_pos],
        );

        for (bit_pos, translated_label) in translated.iter().enumerate() {
            if bit_count >= num_primary {
                break;
            }
            let bit_value = ((byte_value >> bit_pos) & 1) == 1;
            input_values_bits.push(bit_value);
            bit_labels.push((*translated_label).into());
            bit_count += 1;
        }
        if bit_count >= num_primary {
            break;
        }
    }

    // ── Create evaluation instance ──────────────────────────────────────
    let config = EvaluationInstanceConfig {
        scratch_space: u32::try_from(metadata.scratch_space())
            .map_err(|_| CircuitError::SetupFailed("scratch_space exceeds u32".into()))?,
        selected_primary_input_labels: &bit_labels,
        selected_primary_input_values: &input_values_bits,
        aes128_key: aes_key,
        public_s,
        constant_zero_label: constant_zero,
        constant_one_label: constant_one,
    };

    let engine = Engine::new();
    let instance = engine.new_evaluation_instance(config);

    // ── Wrap table reader for ciphertext streaming ──────────────────────
    // The reader has already delivered translation material. Subsequent
    // read_ciphertext calls will stream AND-gate ciphertexts in circuit
    // execution order, synchronized with the coordinator's block delivery.
    let ct_reader = Box::new(CiphertextReaderAdapter::new(table_reader));

    let output_label_ct_bytes: [u8; 32] = output_label_ct.into();

    Ok(EvaluationSession::new(
        instance,
        ct_reader,
        peer_id,
        index,
        commitment,
        outputs,
        output_label_ct_bytes,
        metadata.total_gates(),
    ))
}

/// Bytes of input translation material for one input wire: 256 rows of 8
/// ciphertexts of 16 bytes each.
const TRANSLATION_BYTES_PER_WIRE: usize = 256 * 8 * 16;

/// Parse stored input translation material into one table per input wire.
///
/// Stored material holds exactly `N_INPUT_WIRES` wires. Any other length
/// means the stored table is corrupt. The function then returns the reason
/// instead of reading out of bounds.
fn parse_translation_material(bytes: &[u8]) -> Result<Vec<InputTranslationMaterial>, String> {
    let expected = N_INPUT_WIRES * TRANSLATION_BYTES_PER_WIRE;
    if bytes.len() != expected {
        return Err(format!(
            "translation material has {} bytes, expected {expected}",
            bytes.len()
        ));
    }

    let bytes_per_ct = 16usize;
    let cts_per_row = 8usize;
    let mut translation_material: Vec<InputTranslationMaterial> = Vec::with_capacity(N_INPUT_WIRES);
    for wire in 0..N_INPUT_WIRES {
        let wire_offset = wire * TRANSLATION_BYTES_PER_WIRE;
        let mut material = [[Ciphertext::from([0u8; 16]); 8]; 256];
        for (row_idx, material_row) in material.iter_mut().enumerate() {
            for (ct_idx, ciphertext) in material_row.iter_mut().enumerate() {
                let offset = wire_offset + (row_idx * cts_per_row + ct_idx) * bytes_per_ct;
                let mut ct_bytes = [0u8; 16];
                ct_bytes.copy_from_slice(&bytes[offset..offset + bytes_per_ct]);
                *ciphertext = Ciphertext::from(ct_bytes);
            }
        }
        translation_material.push(material);
    }
    Ok(translation_material)
}

// ============================================================================
// Tests for the bulk-payload drain helper
// ============================================================================

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use mosaic_common::constants::N_EVAL_CIRCUITS;
    use mosaic_storage_api::table_store::{TableMetadata, TableWriter};

    use super::*;

    // Tests for parse_translation_material

    #[test]
    fn translation_material_with_wrong_length_is_an_integrity_failure() {
        let expected = N_INPUT_WIRES * TRANSLATION_BYTES_PER_WIRE;
        for len in [0, expected - 1, expected + 16] {
            let reason = parse_translation_material(&vec![0u8; len])
                .expect_err("a wrong length must not parse");
            assert!(reason.contains(&len.to_string()), "got: {reason}");
        }
    }

    #[test]
    fn translation_material_parses_one_table_per_wire_in_order() {
        let bytes: Vec<u8> = (0..N_INPUT_WIRES * TRANSLATION_BYTES_PER_WIRE)
            .map(|i| (i / 16) as u8)
            .collect();
        let material = parse_translation_material(&bytes).expect("exact length parses");
        assert_eq!(material.len(), N_INPUT_WIRES);

        // Ciphertext k of the stream is row k / 8, column k % 8 of its wire.
        let last_wire = N_INPUT_WIRES - 1;
        let k = last_wire * 256 * 8 + 9;
        assert_eq!(<[u8; 16]>::from(material[last_wire][1][1]), [k as u8; 16]);
    }

    // Tests for resolve_pending_evaluator_commitment

    /// Circuit indices are 1-based; helper for readable tests.
    fn index(i: usize) -> Index {
        Index::new(i).expect("test index in range")
    }

    /// Verification step with opened indices 1..=N_OPEN_CIRCUITS (sorted,
    /// as the deterministic challenge selection produces them).
    fn commitment_verification_step(verified_mask: &[bool]) -> Step {
        assert_eq!(verified_mask.len(), N_OPEN_CIRCUITS);
        Step::VerifyingTableCommitments {
            opened_indices: mosaic_cac_types::ChallengeIndices::new(|i| index(i + 1)),
            opened_seeds: mosaic_cac_types::OpenedGarblingSeeds::new(|_| {
                mosaic_cac_types::GarblingSeed::from([0u8; 32])
            }),
            opened_commitments: mosaic_cac_types::OpenedGarblingTableCommitments::new(|_| {
                [0u8; 32].into()
            }),
            verified: HeapArray::new(|i| verified_mask[i]),
        }
    }

    #[test]
    fn resolve_evaluator_commitment_proceeds_for_unverified_circuit() {
        let step = commitment_verification_step(&[false; N_OPEN_CIRCUITS]);
        assert!(
            resolve_pending_evaluator_commitment(&step, index(N_OPEN_CIRCUITS)).is_ok(),
            "should proceed for opened index during verification step"
        );
    }

    #[test]
    fn resolve_evaluator_commitment_already_complete_for_verified_circuit() {
        // The STF already recorded this circuit as verified: a duplicate
        // job resolves AlreadyComplete while others still proceed.
        let mut mask = [false; N_OPEN_CIRCUITS];
        mask[N_OPEN_CIRCUITS - 1] = true;
        let step = commitment_verification_step(&mask);
        assert!(matches!(
            resolve_pending_evaluator_commitment(&step, index(N_OPEN_CIRCUITS)),
            Err(CircuitError::AlreadyComplete)
        ));
        assert!(resolve_pending_evaluator_commitment(&step, index(1)).is_ok());
    }

    #[test]
    fn resolve_evaluator_commitment_already_complete_after_step_advances() {
        // SM moved past the verification phase: any straggler job should
        // resolve AlreadyComplete instead of StorageUnavailable.
        assert!(matches!(
            resolve_pending_evaluator_commitment(&Step::SetupComplete, index(1)),
            Err(CircuitError::AlreadyComplete)
        ));
        assert!(matches!(
            resolve_pending_evaluator_commitment(
                &Step::ReceivingGarblingTables {
                    eval_indices: std::array::from_fn(|i| index(i + 1)),
                    eval_commitments: mosaic_cac_types::EvalGarblingTableCommitments::new(|_| {
                        [0u8; 32].into()
                    }),
                    received: HeapArray::new(|_| false),
                    receipt_acked: HeapArray::new(|_| false),
                },
                index(1)
            ),
            Err(CircuitError::AlreadyComplete)
        ));
    }

    #[test]
    fn resolve_evaluator_commitment_already_complete_for_aborted_setup() {
        // Aborted phases after the verification step in the variant order:
        // stale jobs for an aborted setup must drop, not retry forever.
        assert!(matches!(
            resolve_pending_evaluator_commitment(
                &Step::Aborted {
                    reason: "test".into(),
                },
                index(1)
            ),
            Err(CircuitError::AlreadyComplete)
        ));
    }

    #[test]
    fn resolve_evaluator_commitment_handles_non_contiguous_opened_indices() {
        // Opened indices in production are a sorted-but-non-contiguous
        // subset of 1..=N_CIRCUITS. Exercise the binary_search lookup with
        // a gap: {1, 3, 4, ..., N_OPEN_CIRCUITS + 1} — index 2 is skipped.
        // (Bounded by N_OPEN_CIRCUITS + 1 <= N_CIRCUITS in both circuit
        // configurations.)
        let step = Step::VerifyingTableCommitments {
            opened_indices: mosaic_cac_types::ChallengeIndices::new(|i| {
                if i == 0 { index(1) } else { index(i + 2) }
            }),
            opened_seeds: mosaic_cac_types::OpenedGarblingSeeds::new(|_| {
                mosaic_cac_types::GarblingSeed::from([0u8; 32])
            }),
            opened_commitments: mosaic_cac_types::OpenedGarblingTableCommitments::new(|_| {
                [0u8; 32].into()
            }),
            verified: HeapArray::new(|_| false),
        };
        // In the set (index 3): proceeds.
        assert!(resolve_pending_evaluator_commitment(&step, index(3)).is_ok());
        // In the gap (index 2): SetupFailed.
        assert!(matches!(
            resolve_pending_evaluator_commitment(&step, index(2)),
            Err(CircuitError::SetupFailed(_))
        ));
    }

    #[test]
    fn resolve_evaluator_commitment_storage_unavailable_before_verification_step() {
        // SM not yet at the verification step: state genuinely missing,
        // retry is correct.
        assert!(matches!(
            resolve_pending_evaluator_commitment(
                &Step::WaitingForCommit {
                    header: false,
                    chunks: HeapArray::new(|_| false),
                },
                index(1)
            ),
            Err(CircuitError::StorageUnavailable)
        ));
    }

    #[test]
    fn resolve_evaluator_commitment_setup_failed_for_index_not_in_challenges() {
        // Opened indices are 1..=N_OPEN_CIRCUITS; the next index up is a
        // valid Index but not an opened circuit.
        let step = commitment_verification_step(&[false; N_OPEN_CIRCUITS]);
        assert!(matches!(
            resolve_pending_evaluator_commitment(&step, index(N_OPEN_CIRCUITS + 1)),
            Err(CircuitError::SetupFailed(_))
        ));
    }

    // Tests for resolve_pending_evaluator_evaluation

    /// Evaluation step with eval indices 1..=N_EVAL_CIRCUITS.
    fn evaluation_step(evaluated_mask: &[bool]) -> Step {
        assert_eq!(evaluated_mask.len(), N_EVAL_CIRCUITS);
        Step::EvaluatingTables {
            deposit_id: mosaic_cac_types::DepositId::from([0u8; 32]),
            eval_indices: std::array::from_fn(|i| index(i + 1)),
            eval_commitments: mosaic_cac_types::EvalGarblingTableCommitments::new(|i| {
                [i as u8; 32].into()
            }),
            evaluated: HeapArray::new(|i| evaluated_mask[i]),
        }
    }

    #[test]
    fn resolve_evaluator_evaluation_proceeds_for_unevaluated_circuit() {
        let step = evaluation_step(&[false; N_EVAL_CIRCUITS]);
        assert!(
            resolve_pending_evaluator_evaluation(&step, index(N_EVAL_CIRCUITS)).is_ok(),
            "should proceed for circuit that hasn't been evaluated yet"
        );
    }

    #[test]
    fn resolve_evaluator_evaluation_already_complete_for_evaluated_circuit() {
        // Circuit was already evaluated: should resolve AlreadyComplete,
        // while other circuits still proceed.
        let mut mask = [false; N_EVAL_CIRCUITS];
        mask[N_EVAL_CIRCUITS - 1] = true;
        let step = evaluation_step(&mask);
        assert!(matches!(
            resolve_pending_evaluator_evaluation(&step, index(N_EVAL_CIRCUITS)),
            Err(CircuitError::AlreadyComplete)
        ));
        assert!(resolve_pending_evaluator_evaluation(&step, index(1)).is_ok());
    }

    #[test]
    fn resolve_evaluator_evaluation_already_complete_after_step_advances() {
        // SM moved past the evaluation phase: any straggler evaluation job
        // should resolve AlreadyComplete instead of StorageUnavailable.
        assert!(matches!(
            resolve_pending_evaluator_evaluation(
                &Step::SetupConsumed {
                    deposit_id: mosaic_cac_types::DepositId::from([0u8; 32]),
                    success: true,
                },
                index(1)
            ),
            Err(CircuitError::AlreadyComplete)
        ));
    }

    #[test]
    fn resolve_evaluator_evaluation_already_complete_for_aborted_setup() {
        assert!(matches!(
            resolve_pending_evaluator_evaluation(
                &Step::Aborted {
                    reason: "test".into(),
                },
                index(1)
            ),
            Err(CircuitError::AlreadyComplete)
        ));
    }

    #[test]
    fn resolve_evaluator_evaluation_storage_unavailable_before_evaluation_step() {
        // SetupComplete precedes EvaluatingTables (evaluation only starts
        // when a deposit dispute arrives): state genuinely missing, retry
        // is correct.
        assert!(matches!(
            resolve_pending_evaluator_evaluation(&Step::SetupComplete, index(1)),
            Err(CircuitError::StorageUnavailable)
        ));
    }

    #[test]
    fn resolve_evaluator_evaluation_setup_failed_for_index_not_in_eval_indices() {
        // Eval indices are 1..=N_EVAL_CIRCUITS; the next index up is a
        // valid Index but not an eval circuit.
        let step = evaluation_step(&[false; N_EVAL_CIRCUITS]);
        assert!(matches!(
            resolve_pending_evaluator_evaluation(&step, index(N_EVAL_CIRCUITS + 1)),
            Err(CircuitError::SetupFailed(_))
        ));
    }

    /// Scripted `PayloadStream` for tests. Each `read_with_timeout` call pops
    /// from the front of the queue; an empty queue returns `Closed` (FIN).
    struct ScriptedStream {
        chunks: VecDeque<StreamReply>,
    }

    enum StreamReply {
        Chunk(Vec<u8>),
        TimedOut,
    }

    impl ScriptedStream {
        fn from_chunks<I>(chunks: I) -> Self
        where
            I: IntoIterator<Item = Vec<u8>>,
        {
            Self {
                chunks: chunks.into_iter().map(StreamReply::Chunk).collect(),
            }
        }
    }

    impl PayloadStream for ScriptedStream {
        async fn read_with_timeout(
            &mut self,
            _timeout: Duration,
        ) -> Result<mosaic_net_svc_api::PayloadBuf, BulkReadError> {
            match self.chunks.pop_front() {
                Some(StreamReply::Chunk(c)) => Ok(c),
                Some(StreamReply::TimedOut) => Err(BulkReadError::TimedOut),
                // Empty queue = FIN. Build a `Closed(StreamClosed)` via the
                // PeerFinished variant which models a clean stream close.
                None => Err(BulkReadError::Closed(
                    mosaic_net_svc_api::StreamClosed::PeerFinished,
                )),
            }
        }
    }

    /// In-memory [`TableWriter`] that just records what was written. Lets us
    /// verify the helper passed every accepted ciphertext byte through to the
    /// writer in order.
    struct CollectingWriter {
        ciphertext: Vec<u8>,
        /// When set, `write_ciphertext` returns `Err` after this many calls
        /// (used to test the WriteFailed outcome).
        fail_after_calls: Option<usize>,
        calls: usize,
    }

    impl CollectingWriter {
        fn new() -> Self {
            Self {
                ciphertext: Vec::new(),
                fail_after_calls: None,
                calls: 0,
            }
        }
        fn failing_at(call: usize) -> Self {
            Self {
                ciphertext: Vec::new(),
                fail_after_calls: Some(call),
                calls: 0,
            }
        }
    }

    #[derive(Debug, thiserror::Error)]
    #[error("collecting-writer test failure")]
    struct CollectingWriterError;

    impl TableWriter for CollectingWriter {
        type Error = CollectingWriterError;

        async fn write_ciphertext(&mut self, data: &[u8]) -> Result<(), Self::Error> {
            self.calls += 1;
            if let Some(threshold) = self.fail_after_calls
                && self.calls > threshold
            {
                return Err(CollectingWriterError);
            }
            self.ciphertext.extend_from_slice(data);
            Ok(())
        }

        async fn finish(
            &mut self,
            _translation: &[u8],
            _metadata: TableMetadata,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    fn peer() -> PeerId {
        PeerId::from_bytes([0xAB; 32])
    }
    fn idx() -> Index {
        Index::new(1).unwrap()
    }

    const TRANSLATION_SIZE: usize = 32;
    const READ_TIMEOUT: Duration = Duration::from_secs(1);
    const READ_WARN: Duration = Duration::from_secs(1);

    fn translation_input() -> Vec<u8> {
        (0..TRANSLATION_SIZE as u8).collect()
    }

    fn ciphertext_input(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i as u8).wrapping_mul(7)).collect()
    }

    #[tokio::test]
    async fn complete_on_exact_bytes_with_fin() {
        let translation = translation_input();
        let ciphertext = ciphertext_input(48);
        let mut stream = ScriptedStream::from_chunks([translation.clone(), ciphertext.clone()]);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            ciphertext.len(),
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        match outcome {
            DrainOutcome::Complete {
                translation_buf,
                translate_hash,
                ct_hash,
            } => {
                assert_eq!(translation_buf, translation);
                assert_eq!(translate_hash, blake3::hash(&translation));
                assert_eq!(ct_hash, blake3::hash(&ciphertext));
                assert_eq!(writer.ciphertext, ciphertext);
            }
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn oversized_ciphertext_in_later_frame_is_rejected() {
        // This is the trailing-bytes attack from the codex P2 finding: peer
        // sends exactly the expected count, then a *separate* trailing frame.
        let translation = translation_input();
        let ciphertext = ciphertext_input(48);
        let trailing = vec![0xCC; 8];
        let mut stream =
            ScriptedStream::from_chunks([translation, ciphertext.clone(), trailing.clone()]);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            ciphertext.len(),
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        match outcome {
            DrainOutcome::OversizedCiphertext { received, expected } => {
                assert_eq!(expected, ciphertext.len());
                assert_eq!(received, ciphertext.len() + trailing.len());
            }
            other => panic!("expected OversizedCiphertext, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn oversized_ciphertext_in_same_frame_is_rejected() {
        // Single chunk that includes trailing bytes past the expected count.
        let translation = translation_input();
        let mut combined = ciphertext_input(48);
        combined.extend_from_slice(&[0xDD; 4]);
        let mut stream = ScriptedStream::from_chunks([translation, combined]);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            48,
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        assert!(
            matches!(outcome, DrainOutcome::OversizedCiphertext { .. }),
            "expected OversizedCiphertext, got {outcome:?}"
        );
    }

    #[tokio::test]
    async fn translation_ciphertext_boundary_within_a_single_chunk() {
        // One chunk straddles the translation/ciphertext boundary: the
        // helper must hash the first `TRANSLATION_SIZE` bytes into
        // `translate_hasher` and the rest into `ct_hasher`.
        let translation = translation_input();
        let ciphertext = ciphertext_input(16);
        let mut combined = translation.clone();
        combined.extend_from_slice(&ciphertext);
        let mut stream = ScriptedStream::from_chunks([combined]);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            ciphertext.len(),
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        match outcome {
            DrainOutcome::Complete {
                translation_buf,
                translate_hash,
                ct_hash,
            } => {
                assert_eq!(translation_buf, translation);
                assert_eq!(translate_hash, blake3::hash(&translation));
                assert_eq!(ct_hash, blake3::hash(&ciphertext));
                assert_eq!(writer.ciphertext, ciphertext);
            }
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn translation_incomplete_when_stream_closes_early() {
        // Stream closes after partial translation.
        let mut partial = vec![0u8; TRANSLATION_SIZE - 4];
        partial[0] = 0x10;
        let mut stream = ScriptedStream::from_chunks([partial]);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            16,
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        match outcome {
            DrainOutcome::TranslationIncomplete { remaining } => assert_eq!(remaining, 4),
            other => panic!("expected TranslationIncomplete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn length_mismatch_when_ciphertext_short_then_close() {
        let translation = translation_input();
        let short = ciphertext_input(40);
        let mut stream = ScriptedStream::from_chunks([translation, short]);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            48,
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        match outcome {
            DrainOutcome::LengthMismatch { received, expected } => {
                assert_eq!(received, 40);
                assert_eq!(expected, 48);
            }
            other => panic!("expected LengthMismatch, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn write_failed_surfaces_writer_error() {
        let translation = translation_input();
        let ciphertext = ciphertext_input(48);
        let mut stream = ScriptedStream::from_chunks([translation, ciphertext.clone()]);
        // Fail on the very first ciphertext write call.
        let mut writer = CollectingWriter::failing_at(0);

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            ciphertext.len(),
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        assert!(
            matches!(
                outcome,
                DrainOutcome::WriteFailed {
                    during_translation_overflow: false,
                }
            ),
            "expected WriteFailed{{during_translation_overflow: false}}, got {outcome:?}"
        );
    }

    #[tokio::test]
    async fn write_failed_during_translation_overflow_keeps_discriminator() {
        // Single chunk straddling the translation/ciphertext boundary, so the
        // first ciphertext write happens inside the translation-still-remaining
        // branch. The writer is rigged to fail on that very call.
        let mut combined = translation_input();
        combined.extend_from_slice(&ciphertext_input(8));
        let mut stream = ScriptedStream::from_chunks([combined]);
        let mut writer = CollectingWriter::failing_at(0);

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            8,
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        assert!(
            matches!(
                outcome,
                DrainOutcome::WriteFailed {
                    during_translation_overflow: true,
                }
            ),
            "expected WriteFailed{{during_translation_overflow: true}}, got {outcome:?}"
        );
    }

    #[tokio::test]
    async fn boundary_byte_lands_in_ciphertext_hash_not_translation() {
        // Negative-direction boundary check: put a distinctive sentinel byte
        // at the *first* ciphertext position in a chunk that straddles the
        // translation/ciphertext boundary. If `split_at(take)` were ever
        // flipped or off-by-one'd, the sentinel would leak into the
        // translation hash instead of the ciphertext hash.
        let translation = translation_input();
        let mut chunk = translation.clone();
        let sentinel: u8 = 0xAA;
        chunk.push(sentinel); // first ciphertext byte
        chunk.extend_from_slice(&[0u8; 7]); // pad to 8 bytes of ciphertext
        let expected_ct: Vec<u8> = std::iter::once(sentinel).chain([0u8; 7]).collect();

        let mut stream = ScriptedStream::from_chunks([chunk]);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            8,
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        match outcome {
            DrainOutcome::Complete {
                translation_buf,
                translate_hash,
                ct_hash,
            } => {
                assert_eq!(translation_buf, translation);
                // Translation hash must NOT include the sentinel.
                assert_eq!(translate_hash, blake3::hash(&translation));
                // Ciphertext hash MUST include the sentinel as its first byte.
                assert_eq!(ct_hash, blake3::hash(&expected_ct));
                assert_eq!(writer.ciphertext, expected_ct);
                assert_eq!(writer.ciphertext[0], sentinel);
            }
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_timed_out_returns_timeout_outcome() {
        let translation = translation_input();
        let mut stream = ScriptedStream {
            chunks: [StreamReply::Chunk(translation), StreamReply::TimedOut]
                .into_iter()
                .collect(),
        };
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            16,
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        assert!(
            matches!(outcome, DrainOutcome::ReadTimedOut),
            "expected ReadTimedOut, got {outcome:?}"
        );
    }

    #[tokio::test]
    async fn empty_chunk_terminates_loop_like_fin() {
        let translation = translation_input();
        let ciphertext = ciphertext_input(16);
        let mut stream = ScriptedStream::from_chunks([
            translation.clone(),
            ciphertext.clone(),
            Vec::new(), // empty frame = treat as FIN
        ]);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            ciphertext.len(),
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        match outcome {
            DrainOutcome::Complete {
                translation_buf,
                translate_hash,
                ct_hash,
            } => {
                assert_eq!(translation_buf, translation);
                assert_eq!(translate_hash, blake3::hash(&translation));
                assert_eq!(ct_hash, blake3::hash(&ciphertext));
            }
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn zero_expected_ciphertext_completes_on_translation_only() {
        // Edge case: a circuit with zero AND gates produces
        // `expected_ciphertext_bytes == 0`. Stream sends only translation
        // bytes followed by FIN; the helper must accept it.
        let translation = translation_input();
        let mut stream = ScriptedStream::from_chunks([translation.clone()]);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            0,
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        match outcome {
            DrainOutcome::Complete {
                translation_buf,
                ct_hash,
                ..
            } => {
                assert_eq!(translation_buf, translation);
                assert_eq!(ct_hash, blake3::hash(b""));
                assert!(writer.ciphertext.is_empty());
            }
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn zero_expected_ciphertext_rejects_any_trailing_bytes() {
        let mut combined = translation_input();
        combined.push(0xFF); // one extra byte past translation
        let mut stream = ScriptedStream::from_chunks([combined]);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            0,
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        match outcome {
            DrainOutcome::OversizedCiphertext { received, expected } => {
                assert_eq!(received, 1);
                assert_eq!(expected, 0);
            }
            other => panic!("expected OversizedCiphertext, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn many_small_chunks_accumulate_correctly() {
        let translation = translation_input();
        let ciphertext = ciphertext_input(64);
        // Break each into 4-byte pieces to stress the chunk-handling loop.
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        for c in translation.chunks(4) {
            chunks.push(c.to_vec());
        }
        for c in ciphertext.chunks(4) {
            chunks.push(c.to_vec());
        }
        let mut stream = ScriptedStream::from_chunks(chunks);
        let mut writer = CollectingWriter::new();

        let outcome = drain_table_payload(
            &mut stream,
            &mut writer,
            TRANSLATION_SIZE,
            ciphertext.len(),
            READ_TIMEOUT,
            READ_WARN,
            &peer(),
            idx(),
        )
        .await;

        match outcome {
            DrainOutcome::Complete {
                translation_buf,
                translate_hash,
                ct_hash,
            } => {
                assert_eq!(translation_buf, translation);
                assert_eq!(translate_hash, blake3::hash(&translation));
                assert_eq!(ct_hash, blake3::hash(&ciphertext));
                assert_eq!(writer.ciphertext, ciphertext);
            }
            other => panic!("expected Complete, got {other:?}"),
        }
    }
}
