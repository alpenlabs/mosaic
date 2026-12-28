//! Concrete [`CircuitSession`] implementations for the garbling coordinator.
//!
//! Each session type wraps a `ckt-gobble` garbling or evaluation instance and
//! processes [`OwnedChunk`] data block-by-block as driven by the coordinator.
//!
//! - [`CommitmentSession`] — G3/E3: hashes ciphertext output for commitment.
//! - [`TransferSession`] — G8: streams ciphertexts to peer via bulk transfer.
//! - [`EvaluationSession`] — E8: evaluates circuit with stored ciphertexts.
//!
//! E4 (`ReceiveGarblingTable`) is a pool action — it receives data from the
//! network and does not need the shared circuit reader.
//!
//! # Enum Wrappers
//!
//! [`GarblerCircuitSession`] and [`EvaluatorCircuitSession`] unify the
//! different session types per role into a single `type Session` for the
//! `ExecuteGarblerJob` / `ExecuteEvaluatorJob` traits.

use std::{
    any::Any,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicIsize, Ordering},
    },
    time::{Duration, Instant},
};

use ark_ff::PrimeField;
use bitvec::vec::BitVec;
use blake3::Hasher;
use ckt_fmtv6::ValidatedChunk;
use ckt_gobble::{
    Label, LockstepGarbler, OutputTranslationMaterial,
    traits::{EvaluationInstance as EvaluationInstanceTrait, GarblingInstanceConfig},
    translate_output,
};
use cynosure::site_d::{mpsc_light, oneshot};
use futures::{
    FutureExt,
    future::{Either, select},
    pin_mut,
};
use mosaic_cac_types::{
    GarblingSeed, GarblingTableCommitment,
    state_machine::{
        evaluator::{ActionId as EvaluatorActionId, ActionResult as EvaluatorActionResult},
        garbler::{
            ActionId as GarblerActionId, ActionResult as GarblerActionResult, GarblingMetadata,
        },
    },
};
pub(crate) use mosaic_job_api::short_id;
use mosaic_job_api::{
    ActionCompletion, BatchedCircuitSession, CircuitError, CircuitSession, HandlerOutcome,
    OwnedBlock, OwnedChunk,
};
use mosaic_net_client::BulkSender;
use mosaic_net_svc_api::PeerId;
use mosaic_storage_api::table_store::TableReader;
use mosaic_vs3::{Index, Scalar, Share};

use crate::{
    garbling::{
        DerivedGarblingParams, GarblingSession, GarblingSetup, compute_commitment,
        encrypt_output_share, hash_garbling_params,
    },
    progress::{HEARTBEAT_PERIOD, HeartbeatTracker, ProgressUnit, StageBreakdown},
};

// ════════════════════════════════════════════════════════════════════════════
// Hoisted block & SoA gate execution helpers
// ════════════════════════════════════════════════════════════════════════════

/// Count AND gates in a bit-packed gate-type bitmap, ignoring trailing unused
/// bits in the final byte.
fn count_and_gates_bitmap(gate_types: &[u8], num_gates: usize) -> Result<usize, CircuitError> {
    let required_bytes = num_gates.div_ceil(8);
    if gate_types.len() < required_bytes {
        return Err(CircuitError::ChunkFailed(format!(
            "gate_types too short: need {required_bytes} bytes for {num_gates} gates, got {}",
            gate_types.len()
        )));
    }
    if num_gates == 0 {
        return Ok(0);
    }
    let full_bytes = num_gates / 8;
    let rem_bits = num_gates % 8;
    let mut count: usize = gate_types[..full_bytes]
        .iter()
        .map(|b| b.count_ones() as usize)
        .sum();
    if rem_bits != 0 {
        let mask = (1u8 << rem_bits) - 1;
        count += (gate_types[full_bytes] & mask).count_ones() as usize;
    }
    Ok(count)
}

/// View an [`OwnedBlock`]'s raw little-endian gate buffer as `&[[u32; 3]]`.
///
/// Uses a zero-copy borrow on little-endian targets when `gate_data` is 4-byte
/// aligned and falls back cleanly to a local decode buffer otherwise.
fn with_v5c_gates<R>(
    block: &OwnedBlock,
    f: impl FnOnce(&[[u32; 3]]) -> Result<R, CircuitError>,
) -> Result<R, CircuitError> {
    let required_bytes = block
        .num_gates
        .checked_mul(12)
        .ok_or_else(|| CircuitError::ChunkFailed("v5c gate byte length overflow".into()))?;
    if block.gate_data.len() < required_bytes {
        return Err(CircuitError::ChunkFailed(format!(
            "gate_data too short: need {required_bytes} bytes for {} gates, got {}",
            block.num_gates,
            block.gate_data.len()
        )));
    }
    let raw = &block.gate_data[..required_bytes];

    #[cfg(target_endian = "little")]
    {
        // SAFETY: `[u32; 3]` is plain old data with no invalid bit patterns;
        // `align_to` verifies 4-byte alignment and only places whole aligned
        // `[u32; 3]` elements in the middle slice.
        let (prefix, gates, suffix) = unsafe { raw.align_to::<[u32; 3]>() };
        if prefix.is_empty() && suffix.is_empty() && gates.len() == block.num_gates {
            return f(gates);
        }
    }

    let mut decoded = Vec::with_capacity(block.num_gates);
    for chunk in raw.as_chunks::<12>().0 {
        let in1 = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let in2 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let out = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
        decoded.push([in1, in2, out]);
    }
    f(&decoded)
}

/// Unpack a legacy `v5c` [`OwnedBlock`] into reusable SoA address lanes for
/// [`LockstepGarbler`].
fn unpack_v5c_block_soa(
    block: &OwnedBlock,
    in1: &mut Vec<u32>,
    in2: &mut Vec<u32>,
    out: &mut Vec<u32>,
) -> Result<(), CircuitError> {
    let required_bytes = block
        .num_gates
        .checked_mul(12)
        .ok_or_else(|| CircuitError::ChunkFailed("v5c gate byte length overflow".into()))?;
    if block.gate_data.len() < required_bytes {
        return Err(CircuitError::ChunkFailed(format!(
            "gate_data too short: need {required_bytes} bytes for {} gates, got {}",
            block.num_gates,
            block.gate_data.len()
        )));
    }
    in1.clear();
    in2.clear();
    out.clear();
    in1.reserve(block.num_gates);
    in2.reserve(block.num_gates);
    out.reserve(block.num_gates);

    for chunk in block.gate_data[..required_bytes].as_chunks::<12>().0 {
        in1.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        in2.push(u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]));
        out.push(u32::from_le_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11],
        ]));
    }
    Ok(())
}

/// Process a `v5c` [`OwnedBlock`] through a hoisted block-level **garbling**
/// kernel, appending AND gate ciphertexts to `ct_buffer`.
fn process_owned_block_garble(
    instance: &mut ckt_gobble::GarblingInstance,
    block: &OwnedBlock,
    ct_buffer: &mut Vec<u8>,
) -> Result<usize, CircuitError> {
    let and_count = count_and_gates_bitmap(&block.gate_types, block.num_gates)?;
    let added_bytes = and_count
        .checked_mul(16)
        .ok_or_else(|| CircuitError::ChunkFailed("ciphertext byte count overflow".into()))?;
    let start_len = ct_buffer.len();
    ct_buffer.resize(start_len + added_bytes, 0);

    let res = with_v5c_gates(block, |gates| {
        let (ct_chunks, remainder) = ct_buffer[start_len..].as_chunks_mut::<16>();
        debug_assert!(remainder.is_empty());
        instance
            .garble_block_v5c(gates, &block.gate_types, ct_chunks)
            .map_err(|e| CircuitError::ChunkFailed(format!("garble_block_v5c: {e}")))
    });

    match res {
        Ok(written) => {
            debug_assert_eq!(written, and_count);
            Ok(written)
        }
        Err(e) => {
            ct_buffer.truncate(start_len);
            Err(e)
        }
    }
}

/// Process a `CKT6` [`ValidatedChunk`] through the pre-validated hoisted SoA
/// **garbling** kernel, appending AND gate ciphertexts to `ct_buffer`.
fn process_v6_chunk_garble(
    instance: &mut ckt_gobble::GarblingInstance,
    chunk: &ValidatedChunk,
    ct_buffer: &mut Vec<u8>,
) -> Result<usize, CircuitError> {
    instance
        .garble_soa_block_prevalidated(
            chunk.in1(),
            chunk.in2(),
            chunk.out(),
            chunk.types(),
            chunk.and_count() as usize,
            chunk.scratch_space(),
            ct_buffer,
        )
        .map_err(|e| CircuitError::ChunkFailed(format!("garble_soa_block_prevalidated: {e}")))
}

/// Process a `v5c` [`OwnedBlock`] through a hoisted block-level **evaluation**
/// kernel, consuming pre-read ciphertext data for AND gates.
fn process_owned_block_eval(
    instance: &mut ckt_gobble::EvaluationInstance,
    block: &OwnedBlock,
    ct_data: &[u8],
    ct_offset: &mut usize,
) -> Result<usize, CircuitError> {
    let and_count = count_and_gates_bitmap(&block.gate_types, block.num_gates)?;
    let ct_bytes = and_count
        .checked_mul(16)
        .ok_or_else(|| CircuitError::ChunkFailed("ciphertext byte count overflow".into()))?;
    let end = ct_offset
        .checked_add(ct_bytes)
        .ok_or_else(|| CircuitError::ChunkFailed("ciphertext offset overflow".into()))?;
    if end > ct_data.len() {
        return Err(CircuitError::ChunkFailed(format!(
            "ciphertext slice too short: need {ct_bytes} bytes at offset {}, have {}",
            *ct_offset,
            ct_data.len()
        )));
    }

    let (ct_chunks, remainder) = ct_data[*ct_offset..end].as_chunks::<16>();
    debug_assert!(remainder.is_empty());

    let consumed = with_v5c_gates(block, |gates| {
        instance
            .eval_block_v5c(gates, &block.gate_types, ct_chunks)
            .map_err(|e| CircuitError::ChunkFailed(format!("eval_block_v5c: {e}")))
    })?;
    debug_assert_eq!(consumed, and_count);
    *ct_offset = end;
    Ok(consumed)
}

/// Process a `CKT6` [`ValidatedChunk`] through the pre-validated hoisted SoA
/// **evaluation** kernel, consuming pre-read ciphertext bytes for AND gates.
fn process_v6_chunk_eval(
    instance: &mut ckt_gobble::EvaluationInstance,
    chunk: &ValidatedChunk,
    ct_data: &[u8],
) -> Result<usize, CircuitError> {
    instance
        .eval_soa_block_prevalidated(
            chunk.in1(),
            chunk.in2(),
            chunk.out(),
            chunk.types(),
            chunk.and_count() as usize,
            chunk.scratch_space(),
            ct_data,
        )
        .map_err(|e| CircuitError::ChunkFailed(format!("eval_soa_block_prevalidated: {e}")))
}

// ════════════════════════════════════════════════════════════════════════════
// Type-erased ciphertext reader (for EvaluationSession)
// ════════════════════════════════════════════════════════════════════════════

/// Dyn-compatible wrapper around [`TableReader::read_ciphertext`].
///
/// The [`EvaluationSession`] needs to stream ciphertexts from storage during
/// `process_chunk`, but `TableReader` uses `impl Future` returns (not
/// dyn-compatible). This trait provides a boxed-future alternative so the
/// session can hold a `Box<dyn DynCiphertextReader>` without knowing the
/// concrete storage backend.
pub(crate) trait DynCiphertextReader: Send {
    /// Read the next chunk of ciphertext data into `buf`.
    ///
    /// Returns the number of bytes read. Returns `0` at EOF.
    fn read_ciphertext<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, CircuitError>> + Send + 'a>>;
}

/// Adapts any [`TableReader`] into a `DynCiphertextReader`.
pub(crate) struct CiphertextReaderAdapter<R> {
    reader: R,
}

impl<R> CiphertextReaderAdapter<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self { reader }
    }
}

impl<R: TableReader + Send> DynCiphertextReader for CiphertextReaderAdapter<R> {
    fn read_ciphertext<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, CircuitError>> + Send + 'a>> {
        Box::pin(async move {
            self.reader
                .read_ciphertext(buf)
                .await
                .map_err(|e| CircuitError::ChunkFailed(format!("ciphertext read: {e}")))
        })
    }
}

// ════════════════════════════════════════════════════════════════════════════
// CommitmentSession (G3/E3) & Compute-Only Lockstep BatchedCommitmentSession
// ════════════════════════════════════════════════════════════════════════════

/// Execution backing for [`CommitmentSession`].
///
/// Sessions created via [`CommitmentSession::from_params`] start in
/// [`Self::Pending`] without allocating a working space so the coordinator can
/// pack homogeneous compute sessions into a [`BatchedCommitmentSession`] with
/// zero wasted allocations. Driving a session standalone lazily materializes
/// [`Self::Single`] on the first chunk (or on `finish` for empty circuits).
enum CommitmentEngine {
    Pending(Box<DerivedGarblingParams>),
    Single(Box<GarblingSession>),
}

/// Circuit session that garbles and hashes ciphertext output for commitment
/// computation. Used by both garbler (G3) and evaluator (E3) — the algorithm
/// is identical, only the data source differs.
pub struct CommitmentSession {
    // Debug impl is manual because GarblingSession/Hasher don't derive Debug.
    /// Underlying garbling engine (lazy params or materialized single instance).
    engine: CommitmentEngine,
    /// Running blake3 hasher for the ciphertext stream.
    ct_hasher: Hasher,
    /// blake3 hash of the translation material (computed at creation).
    translate_hash: blake3::Hash,
    /// Output wire IDs from the circuit file (needed for finish).
    output_wire_ids: Vec<u32>,
    /// The circuit index this session is garbling for.
    index: Index,
    /// Whether this is a garbler (G3) or evaluator (E3) session — determines
    /// which ActionId/ActionResult variant to use in the completion.
    is_garbler: bool,
    /// Reusable buffer for ciphertext bytes per chunk.
    ct_buffer: Vec<u8>,
    /// Heartbeat progress tracker for operator visibility.
    heartbeat: HeartbeatTracker,
    /// Cumulative gates processed so far.
    gates_processed: u64,
}

impl std::fmt::Debug for CommitmentSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitmentSession")
            .field("index", &self.index)
            .field("is_garbler", &self.is_garbler)
            .finish_non_exhaustive()
    }
}

impl CommitmentSession {
    /// Create a new commitment session from an already-materialized garbling setup.
    ///
    /// `output_wire_ids` should come from the circuit metadata's `outputs()`.
    pub fn new(
        setup: GarblingSetup,
        output_wire_ids: Vec<u32>,
        peer_id: &PeerId,
        index: Index,
        is_garbler: bool,
        total_gates: u64,
    ) -> Self {
        let translate_hash = blake3::hash(&setup.translation_bytes);
        let heartbeat = commitment_heartbeat(peer_id, index, is_garbler, total_gates);

        Self {
            engine: CommitmentEngine::Single(Box::new(setup.session)),
            ct_hasher: Hasher::new(),
            translate_hash,
            output_wire_ids,
            index,
            is_garbler,
            ct_buffer: Vec::new(),
            heartbeat,
            gates_processed: 0,
        }
    }

    /// Create a new commitment session from derived garbling parameters without
    /// eagerly allocating a `GarblingInstance` working space.
    ///
    /// Eligible for zero-waste lockstep packing into [`BatchedCommitmentSession`]
    /// before any chunk is processed.
    pub fn from_params(
        mut params: DerivedGarblingParams,
        output_wire_ids: Vec<u32>,
        peer_id: &PeerId,
        index: Index,
        is_garbler: bool,
    ) -> Self {
        let translate_hash = blake3::hash(&params.translation_bytes);
        // Free the 4 MiB translation buffer immediately once hashed.
        params.translation_bytes = Vec::new();
        let heartbeat = commitment_heartbeat(peer_id, index, is_garbler, params.total_gates);

        Self {
            engine: CommitmentEngine::Pending(Box::new(params)),
            ct_hasher: Hasher::new(),
            translate_hash,
            output_wire_ids,
            index,
            is_garbler,
            ct_buffer: Vec::new(),
            heartbeat,
            gates_processed: 0,
        }
    }

    fn ensure_single_session(&mut self) -> &mut GarblingSession {
        if matches!(self.engine, CommitmentEngine::Pending(_)) {
            let placeholder = CommitmentEngine::Pending(Box::new(DerivedGarblingParams {
                scratch_space: 0,
                total_gates: 0,
                delta: [0u8; 16],
                primary_input_false_labels: Vec::new(),
                aes128_key: [0u8; 16],
                public_s: [0u8; 16],
                constant_zero_label: [0u8; 16],
                constant_one_label: [0u8; 16],
                output_share_bytes: [0u8; 32],
                translation_bytes: Vec::new(),
            }));
            let prev = std::mem::replace(&mut self.engine, placeholder);
            let CommitmentEngine::Pending(params) = prev else {
                unreachable!("just checked CommitmentEngine::Pending");
            };
            self.engine = CommitmentEngine::Single(Box::new(params.into_setup().session));
        }

        match &mut self.engine {
            CommitmentEngine::Single(session) => session,
            CommitmentEngine::Pending(_) => unreachable!("just materialized Single"),
        }
    }

    fn pending_scratch_space(&self) -> Option<u32> {
        if self.gates_processed != 0 {
            return None;
        }
        match &self.engine {
            CommitmentEngine::Pending(params) => Some(params.scratch_space),
            CommitmentEngine::Single(_) => None,
        }
    }
}

fn commitment_heartbeat(
    peer_id: &PeerId,
    index: Index,
    is_garbler: bool,
    total_gates: u64,
) -> HeartbeatTracker {
    let label = if is_garbler {
        "garbling.commit"
    } else {
        "garbling.verify"
    };
    HeartbeatTracker::new(
        label,
        format!("peer={} circuit_index={index}", short_id(peer_id.as_ref())),
        Some(total_gates),
        ProgressUnit::Blocks,
        HEARTBEAT_PERIOD,
    )
}

fn build_commitment_outcome(
    index: Index,
    is_garbler: bool,
    commitment: GarblingTableCommitment,
    metadata: GarblingMetadata,
) -> HandlerOutcome {
    if is_garbler {
        HandlerOutcome::Done(ActionCompletion::Garbler {
            id: GarblerActionId::GenerateTableCommitment(index),
            result: GarblerActionResult::TableCommitmentGenerated(index, commitment, metadata),
        })
    } else {
        HandlerOutcome::Done(ActionCompletion::Evaluator {
            id: EvaluatorActionId::GenerateTableCommitment(index),
            result: EvaluatorActionResult::TableCommitmentGenerated(index, commitment),
        })
    }
}

impl CircuitSession for CommitmentSession {
    fn process_chunk(
        &mut self,
        chunk: &Arc<OwnedChunk>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
        let chunk = Arc::clone(chunk);
        Box::pin(async move {
            let ct_buffer = &mut self.ct_buffer;
            let ct_hasher = &mut self.ct_hasher;
            let gates_processed = &mut self.gates_processed;
            let heartbeat = &mut self.heartbeat;
            let engine = &mut self.engine;

            if matches!(engine, CommitmentEngine::Pending(_)) {
                let placeholder = CommitmentEngine::Pending(Box::new(DerivedGarblingParams {
                    scratch_space: 0,
                    total_gates: 0,
                    delta: [0u8; 16],
                    primary_input_false_labels: Vec::new(),
                    aes128_key: [0u8; 16],
                    public_s: [0u8; 16],
                    constant_zero_label: [0u8; 16],
                    constant_one_label: [0u8; 16],
                    output_share_bytes: [0u8; 32],
                    translation_bytes: Vec::new(),
                }));
                let prev = std::mem::replace(engine, placeholder);
                let CommitmentEngine::Pending(params) = prev else {
                    unreachable!("just checked CommitmentEngine::Pending");
                };
                *engine = CommitmentEngine::Single(Box::new(params.into_setup().session));
            }
            let CommitmentEngine::Single(session) = engine else {
                unreachable!("just materialized Single");
            };

            match chunk.as_ref() {
                OwnedChunk::V5c { blocks } => {
                    for block in blocks {
                        ct_buffer.clear();
                        process_owned_block_garble(&mut session.instance, block, ct_buffer)?;
                        ct_hasher.update(ct_buffer);
                        *gates_processed = gates_processed.saturating_add(block.num_gates as u64);
                    }
                }
                OwnedChunk::V6(batch) => {
                    for validated in &batch.chunks {
                        ct_buffer.clear();
                        process_v6_chunk_garble(&mut session.instance, validated, ct_buffer)?;
                        ct_hasher.update(ct_buffer);
                        *gates_processed =
                            gates_processed.saturating_add(validated.gate_count() as u64);
                    }
                }
            }
            heartbeat.maybe_log(*gates_processed);
            Ok(())
        })
    }

    fn finish(mut self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
        self.heartbeat.done(self.gates_processed);
        Box::pin(async move {
            let ct_hash = self.ct_hasher.finalize();
            let _ = self.ensure_single_session();
            let CommitmentEngine::Single(session) = self.engine else {
                unreachable!("ensure_single_session guarantees Single");
            };

            let finish = match session.finish(&self.output_wire_ids) {
                Ok(finish) => finish,
                Err(e) => {
                    tracing::error!(?e, index = %self.index, "commitment session finish failed");
                    return HandlerOutcome::Retry;
                }
            };
            let params_hash = hash_garbling_params(
                &finish.aes128_key,
                &finish.public_s,
                &finish.constant_one_label,
                &finish.constant_zero_label,
            );
            let commitment = compute_commitment(
                &ct_hash,
                &self.translate_hash,
                &finish.output_label_ct,
                &params_hash,
            );

            build_commitment_outcome(
                self.index,
                self.is_garbler,
                commitment,
                GarblingMetadata {
                    aes128_key: finish.aes128_key,
                    public_s: finish.public_s,
                    constant_zero_label: finish.constant_zero_label,
                    constant_one_label: finish.constant_one_label,
                    output_label_ct: finish.output_label_ct,
                },
            )
        })
    }

    fn as_any(&self) -> Option<&(dyn Any + Send)> {
        Some(self)
    }

    fn into_any(self: Box<Self>) -> Option<Box<dyn Any + Send>> {
        Some(self)
    }
}

struct CommitmentLane {
    ct_hasher: Hasher,
    translate_hash: blake3::Hash,
    output_wire_ids: Vec<u32>,
    index: Index,
    is_garbler: bool,
    output_share_bytes: [u8; 32],
    aes128_key: [u8; 16],
    public_s: [u8; 16],
    constant_zero_label: [u8; 16],
    constant_one_label: [u8; 16],
    heartbeat: HeartbeatTracker,
}

/// Compute-only (`G3`/`E3`) lockstep SIMD session running `N` (`2`, `4`, or `8`)
/// homogeneous commitment sessions in tandem via [`LockstepGarbler`].
///
/// Produces bit-exact [`GarblingTableCommitment`] and [`GarblingMetadata`]
/// matching `N` independent [`CommitmentSession`] executions while sharing
/// decoded circuit streams and interleaving AES rounds across all `N` lanes.
pub struct BatchedCommitmentSession<const N: usize> {
    lockstep: LockstepGarbler<N>,
    scratch_space: u32,
    lanes: [CommitmentLane; N],
    ct_buffers: [Vec<u8>; N],
    v5c_in1: Vec<u32>,
    v5c_in2: Vec<u32>,
    v5c_out: Vec<u32>,
    gates_processed: u64,
}

impl<const N: usize> std::fmt::Debug for BatchedCommitmentSession<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchedCommitmentSession")
            .field("lanes", &N)
            .field("gates_processed", &self.gates_processed)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> BatchedCommitmentSession<N> {
    /// Construct a lockstep batch from `N` unstarted [`CommitmentSession`]s
    /// sharing identical `scratch_space`.
    ///
    /// Returns `Err(sessions)` without mutating them if any session was not
    /// created via [`CommitmentSession::from_params`], has already processed
    /// chunks, or has a `scratch_space` that disagrees with the other lanes.
    pub fn try_from_sessions(
        sessions: [Box<CommitmentSession>; N],
    ) -> Result<Self, [Box<CommitmentSession>; N]> {
        if N == 0 {
            return Err(sessions);
        }
        let Some(expected_scratch) = sessions[0].pending_scratch_space() else {
            return Err(sessions);
        };
        if !sessions
            .iter()
            .all(|s| s.pending_scratch_space() == Some(expected_scratch))
        {
            return Err(sessions);
        }

        let mut params_vec: Vec<Box<DerivedGarblingParams>> = Vec::with_capacity(N);
        let mut lanes_vec: Vec<CommitmentLane> = Vec::with_capacity(N);

        for session in sessions {
            let CommitmentSession {
                engine,
                ct_hasher,
                translate_hash,
                output_wire_ids,
                index,
                is_garbler,
                heartbeat,
                ..
            } = *session;
            let CommitmentEngine::Pending(params) = engine else {
                unreachable!("validated Pending above");
            };
            lanes_vec.push(CommitmentLane {
                ct_hasher,
                translate_hash,
                output_wire_ids,
                index,
                is_garbler,
                output_share_bytes: params.output_share_bytes,
                aes128_key: params.aes128_key,
                public_s: params.public_s,
                constant_zero_label: params.constant_zero_label,
                constant_one_label: params.constant_one_label,
                heartbeat,
            });
            params_vec.push(params);
        }

        let configs: [GarblingInstanceConfig<'_>; N] =
            std::array::from_fn(|l| params_vec[l].as_instance_config());
        let lockstep = LockstepGarbler::<N>::new(&configs);
        let lanes: [CommitmentLane; N] = lanes_vec
            .try_into()
            .unwrap_or_else(|_| unreachable!("lanes_vec has exact length N"));

        Ok(Self {
            lockstep,
            scratch_space: expected_scratch,
            lanes,
            ct_buffers: std::array::from_fn(|_| Vec::new()),
            v5c_in1: Vec::new(),
            v5c_in2: Vec::new(),
            v5c_out: Vec::new(),
            gates_processed: 0,
        })
    }
}

impl<const N: usize> BatchedCircuitSession for BatchedCommitmentSession<N> {
    fn len(&self) -> usize {
        N
    }

    fn process_chunk(
        &mut self,
        chunk: &Arc<OwnedChunk>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
        let chunk = Arc::clone(chunk);
        Box::pin(async move {
            match chunk.as_ref() {
                OwnedChunk::V6(batch) => {
                    for validated in &batch.chunks {
                        for buf in &mut self.ct_buffers {
                            buf.clear();
                        }
                        self.lockstep
                            .garble_soa_block_prevalidated(
                                validated.in1(),
                                validated.in2(),
                                validated.out(),
                                validated.types(),
                                validated.and_count() as usize,
                                validated.scratch_space(),
                                &mut self.ct_buffers,
                            )
                            .map_err(|e| {
                                CircuitError::ChunkFailed(format!(
                                    "lockstep garble_soa_block_prevalidated: {e}"
                                ))
                            })?;
                        for l in 0..N {
                            self.lanes[l].ct_hasher.update(&self.ct_buffers[l]);
                        }
                        self.gates_processed = self
                            .gates_processed
                            .saturating_add(validated.gate_count() as u64);
                    }
                }
                OwnedChunk::V5c { blocks } => {
                    for block in blocks {
                        unpack_v5c_block_soa(
                            block,
                            &mut self.v5c_in1,
                            &mut self.v5c_in2,
                            &mut self.v5c_out,
                        )?;
                        for buf in &mut self.ct_buffers {
                            buf.clear();
                        }
                        self.lockstep
                            .garble_soa_block(
                                &self.v5c_in1,
                                &self.v5c_in2,
                                &self.v5c_out,
                                &block.gate_types,
                                &mut self.ct_buffers,
                            )
                            .map_err(|e| {
                                CircuitError::ChunkFailed(format!("lockstep garble_soa_block: {e}"))
                            })?;
                        for l in 0..N {
                            self.lanes[l].ct_hasher.update(&self.ct_buffers[l]);
                        }
                        self.gates_processed =
                            self.gates_processed.saturating_add(block.num_gates as u64);
                    }
                }
            }
            for lane in &mut self.lanes {
                lane.heartbeat.maybe_log(self.gates_processed);
            }
            Ok(())
        })
    }

    fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = Vec<HandlerOutcome>> + Send>> {
        Box::pin(async move {
            let Self {
                lockstep,
                scratch_space,
                lanes,
                gates_processed,
                ..
            } = *self;

            let mut outcomes = Vec::with_capacity(N);
            for (lane_idx, mut lane) in lanes.into_iter().enumerate() {
                lane.heartbeat.done(gates_processed);
                let ct_hash = lane.ct_hasher.finalize();

                let outcome =
                    finalize_lockstep_lane(&lockstep, scratch_space, lane_idx, &lane, &ct_hash)
                        .unwrap_or_else(|e| {
                            tracing::error!(
                                ?e,
                                lane = lane_idx,
                                index = %lane.index,
                                "batched commitment lane finish failed"
                            );
                            HandlerOutcome::Retry
                        });
                outcomes.push(outcome);
            }
            outcomes
        })
    }
}

fn finalize_lockstep_lane<const N: usize>(
    lockstep: &LockstepGarbler<N>,
    scratch_space: u32,
    lane_idx: usize,
    lane: &CommitmentLane,
    ct_hash: &blake3::Hash,
) -> Result<HandlerOutcome, CircuitError> {
    let [output_wire] = *lane.output_wire_ids.as_slice() else {
        return Err(CircuitError::ChunkFailed(format!(
            "expected single output wire, got {}",
            lane.output_wire_ids.len()
        )));
    };
    if output_wire >= scratch_space {
        return Err(CircuitError::ChunkFailed(format!(
            "output wire {output_wire} exceeds scratch_space {scratch_space}"
        )));
    }

    let wire_ids = [output_wire as u64];
    let output_values = BitVec::repeat(false, 1);
    let mut output_labels = [[0u8; 16]; 1];
    lockstep.get_selected_labels(lane_idx, &wire_ids, &output_values, &mut output_labels);

    let output_label_ct = encrypt_output_share(output_labels[0], lane.output_share_bytes)?;
    let params_hash = hash_garbling_params(
        &lane.aes128_key,
        &lane.public_s,
        &lane.constant_one_label,
        &lane.constant_zero_label,
    );
    let commitment = compute_commitment(
        ct_hash,
        &lane.translate_hash,
        &output_label_ct,
        &params_hash,
    );

    Ok(build_commitment_outcome(
        lane.index,
        lane.is_garbler,
        commitment,
        GarblingMetadata {
            aes128_key: lane.aes128_key,
            public_s: lane.public_s,
            constant_zero_label: lane.constant_zero_label,
            constant_one_label: lane.constant_one_label,
            output_label_ct,
        },
    ))
}

/// Extract the pending `scratch_space` of a session if it is an unstarted
/// commitment session eligible for lockstep batching.
fn pending_commitment_scratch(session: &dyn CircuitSession) -> Option<u32> {
    let any = session.as_any()?;
    if let Some(g) = any.downcast_ref::<GarblerCircuitSession>() {
        return match g {
            GarblerCircuitSession::Commitment(c) => c.pending_scratch_space(),
            GarblerCircuitSession::Transfer(_) => None,
        };
    }
    if let Some(e) = any.downcast_ref::<EvaluatorCircuitSession>() {
        return match e {
            EvaluatorCircuitSession::Commitment(c) => c.pending_scratch_space(),
            EvaluatorCircuitSession::Evaluation(_) => None,
        };
    }
    if let Some(c) = any.downcast_ref::<CommitmentSession>() {
        return c.pending_scratch_space();
    }
    None
}

fn take_commitment(session: Box<dyn CircuitSession>) -> Box<CommitmentSession> {
    let any = session
        .into_any()
        .expect("verified eligible via as_any before consuming");
    let any = match any.downcast::<GarblerCircuitSession>() {
        Ok(g) => match *g {
            GarblerCircuitSession::Commitment(c) => return c,
            GarblerCircuitSession::Transfer(_) => {
                unreachable!("verified Commitment via as_any before consuming")
            }
        },
        Err(any) => any,
    };
    let any = match any.downcast::<EvaluatorCircuitSession>() {
        Ok(e) => match *e {
            EvaluatorCircuitSession::Commitment(c) => return c,
            EvaluatorCircuitSession::Evaluation(_) => {
                unreachable!("verified Commitment via as_any before consuming")
            }
        },
        Err(any) => any,
    };
    any.downcast::<CommitmentSession>()
        .expect("verified CommitmentSession via as_any before consuming")
}

/// Attempt to pack `2`, `4`, or `8` homogeneous compute-only (`G3`/`E3`)
/// sessions into a lockstep SIMD [`BatchedCommitmentSession`].
///
/// Rejects `TransferSession` (`G8`), `EvaluationSession` (`E8`), already-started
/// sessions, unsupported batch widths, and mismatched `scratch_space`, returning
/// the exact original sessions untouched in `Err(sessions)`.
pub fn try_batch_commitment_sessions(
    sessions: Vec<Box<dyn CircuitSession>>,
) -> Result<Box<dyn BatchedCircuitSession>, Vec<Box<dyn CircuitSession>>> {
    let n = sessions.len();
    if n != 8 && n != 4 && n != 2 {
        return Err(sessions);
    }

    // Pass 1: verify every session is an unstarted CommitmentSession with
    // identical scratch_space before taking ownership of any element.
    let Some(expected_scratch) = pending_commitment_scratch(sessions[0].as_ref()) else {
        return Err(sessions);
    };
    if !sessions
        .iter()
        .all(|s| pending_commitment_scratch(s.as_ref()) == Some(expected_scratch))
    {
        return Err(sessions);
    }

    // Pass 2: consume and pack into LockstepGarbler<N>.
    let commitments: Vec<Box<CommitmentSession>> =
        sessions.into_iter().map(take_commitment).collect();

    match n {
        8 => {
            let arr: [Box<CommitmentSession>; 8] = commitments
                .try_into()
                .unwrap_or_else(|_| unreachable!("n == 8"));
            let batched = BatchedCommitmentSession::<8>::try_from_sessions(arr)
                .unwrap_or_else(|_| unreachable!("pre-validated eligible in pass 1"));
            Ok(Box::new(batched))
        }
        4 => {
            let arr: [Box<CommitmentSession>; 4] = commitments
                .try_into()
                .unwrap_or_else(|_| unreachable!("n == 4"));
            let batched = BatchedCommitmentSession::<4>::try_from_sessions(arr)
                .unwrap_or_else(|_| unreachable!("pre-validated eligible in pass 1"));
            Ok(Box::new(batched))
        }
        2 => {
            let arr: [Box<CommitmentSession>; 2] = commitments
                .try_into()
                .unwrap_or_else(|_| unreachable!("n == 2"));
            let batched = BatchedCommitmentSession::<2>::try_from_sessions(arr)
                .unwrap_or_else(|_| unreachable!("pre-validated eligible in pass 1"));
            Ok(Box::new(batched))
        }
        _ => unreachable!("n validated to be 2, 4, or 8"),
    }
}

// ════════════════════════════════════════════════════════════════════════════
// TransferSession (G8)
// ════════════════════════════════════════════════════════════════════════════

/// Circuit session that garbles and streams ciphertext to a peer via bulk
/// transfer.
///
/// The commitment is NOT recomputed — it was already computed by G3 and is
/// looked up from storage. This session only produces the ciphertext byte
/// stream. Translation material is sent during session creation (before the
/// coordinator starts reading blocks), so `process_chunk` only handles
/// ciphertext.
///
/// Created by `ExecuteGarblerJob::begin_table_transfer`, which:
/// 1. Loads shares from storage
/// 2. Resolves seed → commitment from SM root state
/// 3. Creates a [`GarblingSession`]
/// 4. Opens a bulk transfer stream to the peer
/// 5. Sends translation material over the stream
/// 6. Returns this session for the coordinator to drive block-by-block
pub struct TransferSession {
    // Debug impl is manual because GarblingSession/Stream don't derive Debug.
    /// The garbling session that processes blocks.
    session: GarblingSession,
    /// Bulk transfer stream to the evaluator peer. Moved into the drain
    /// task when the outbox spawns on the first ciphertext-bearing chunk;
    /// `Some` until then (and forever, for a table with no AND gates).
    stream: Option<Box<dyn OutboxStream>>,
    /// Outbox decoupling garbling from the wire (see [`TransferOutbox`]).
    outbox: Option<TransferOutbox>,
    /// The garbling seed (for the completion's ActionId).
    seed: GarblingSeed,
    /// Pre-computed commitment from G3 (for the completion's ActionResult).
    commitment: GarblingTableCommitment,
    /// Output wire IDs from the circuit file.
    output_wire_ids: Vec<u32>,
    /// Reusable buffer for ciphertext bytes per block.
    ct_buffer: Vec<u8>,
    /// Outbox depth in garbled chunks, applied when the drain spawns.
    outbox_depth: usize,
    /// Producer-side observability (`table.upload`). All logging state and
    /// timing logic lives behind this meter; the fields above are the
    /// operational state.
    meter: UploadMeter,
}

/// Bounded outbox between garbling and the wire, plus the drain task's
/// completion signal.
///
/// Garbling outruns the wire by roughly an order of magnitude, and the
/// coordinator's per-chunk barrier means a session that waits on the wire
/// inside `process_chunk` holds its whole pass hostage to the slowest
/// peer's momentary pace. The outbox absorbs that jitter: `process_chunk`
/// completes as soon as a chunk's ciphertext is *enqueued*, the drain task
/// writes at the peer's own pace during barrier waits, and read (commit
/// pipelining), garble, and transfer all overlap. A peer that is slow for
/// longer than the buffer can absorb fills it, `send` parks, and the
/// worker's strike budget takes over — sustained slowness still evicts,
/// transient slowness no longer couples sessions.
///
/// Teardown uses channel signals in both directions. Clean finish closes
/// `ct_tx` while retaining `abort_tx`, so the drain flushes the tail and
/// sends FIN. Eviction or finish timeout sends `abort_tx`, so the
/// drain cancels its current write and resets the stream. Drain death closes
/// `ct_tx`'s receiver, which surfaces to the producer as a send error
/// (`ChunkFailed` → normal eviction path).
struct TransferOutbox {
    /// Cancels the drain and resets its stream. Clean finish retains this
    /// sender until `done_rx` resolves; eviction sends it to cancel.
    ///
    /// Declared first so implicit field drop signals cancellation before
    /// closing the ciphertext lane.
    abort_tx: oneshot::Sender<()>,
    /// Garbled ciphertext buffers awaiting the wire.
    ct_tx: mpsc_light::Sender<Vec<u8>>,
    /// Spent buffers coming back from the drain for reuse (keeps the
    /// steady state alloc-free, like the old buffer-swap write).
    recycle_rx: mpsc_light::Receiver<Vec<u8>>,
    /// Resolves once the drain has flushed everything and dropped the
    /// stream (FIN on success), or reports the write error.
    done_rx: oneshot::Receiver<Result<(), String>>,
}

/// Default outbox depth in garbled chunks (~350 KiB of ciphertext each at
/// the production circuit's AND-gate density): ~2.8 MiB of slack per
/// transfer session, noise next to its ~1 GB garbling instance.
/// Configurable via [`crate::MosaicExecutor::with_transfer_outbox_depth`].
pub(crate) const TRANSFER_OUTBOX_DEPTH: usize = 8;

/// Maximum time a single ciphertext write may wait for the peer to return
/// its buffer. A stalled-but-live peer can otherwise hold the QUIC flow-control
/// window closed indefinitely, leaking the drain thread and bulk stream.
const TRANSFER_CHUNK_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long `finish` waits for the drain to flush the outbox tail and FIN.
///
/// Sized for flushing up to `transfer_outbox_depth + 1` buffered chunks to a
/// slow peer while `TRANSFER_CHUNK_WRITE_TIMEOUT` stays at 30 s per chunk
/// write. Must remain below `COORDINATOR_FINISH_TIMEOUT` with at least 30 s
/// of headroom for drain cancellation and stream reset; on expiry the table
/// retries (idempotent — a receipted table drops as `AlreadyComplete`).
pub const DRAIN_FINISH_TIMEOUT: Duration = Duration::from_secs(600);

/// Wire-side stage meter owned by the outbox drain, logged as `table.wire`.
///
/// The outbox decouples garbling from the wire: the producer's
/// `table.upload` line reports enqueue pace, and its `outbox_full` stage
/// only accrues once the peer is a full outbox behind. This meter reports
/// the wire truth from the drain itself — `net_blocked` is time inside the
/// stream write (the peer's pace), `feed_wait` is time waiting on the
/// garbler for the next buffer. Whichever dominates names the side that
/// set this transfer's pace.
struct WireMeter {
    heartbeat: HeartbeatTracker,
    stages: StageBreakdown,
    bytes: u64,
    /// Live outbox occupancy, shared with the producer's [`UploadMeter`].
    /// Decremented here on every buffer the drain takes off the queue, so
    /// the producer's high-water mark reads true queue depth. Signed: the
    /// two sides race with `Relaxed` ordering, so the count may transiently
    /// dip below zero; the producer clamps when reading.
    outbox_occupancy: Arc<AtomicIsize>,
}

impl WireMeter {
    fn new(ids: String, total_bytes: u64, outbox_occupancy: Arc<AtomicIsize>) -> Self {
        Self {
            heartbeat: HeartbeatTracker::new(
                "table.wire",
                ids,
                Some(total_bytes),
                ProgressUnit::Bytes,
                HEARTBEAT_PERIOD,
            ),
            stages: StageBreakdown::default(),
            bytes: 0,
            outbox_occupancy,
        }
    }

    fn on_recv(&mut self, waited: Duration) {
        self.outbox_occupancy.fetch_sub(1, Ordering::Relaxed);
        self.stages.feed_wait += waited;
    }

    fn on_write(&mut self, wrote: Duration, len: usize) {
        self.stages.net_blocked += wrote;
        self.bytes = self.bytes.saturating_add(len as u64);
        self.heartbeat.maybe_log_staged(self.bytes, &self.stages);
    }

    /// A write that stalled until timeout/cancel is the most peer-blocked
    /// moment of the transfer — attribute it even though no bytes landed.
    fn on_stalled_write(&mut self, wrote: Duration) {
        self.stages.net_blocked += wrote;
    }

    /// Emit the final attribution line. Called on every drain exit —
    /// clean flush, write failure, and cancellation alike.
    fn finish(mut self) {
        self.heartbeat.done_staged(self.bytes, &self.stages);
    }
}

/// Producer-side stage meter for a transfer session, logged as
/// `table.upload`.
///
/// Owns every observability field of [`TransferSession`] so the operational
/// code only calls the named hooks below. `compute` is time garbling blocks;
/// `outbox_full` is time parked in the outbox `send` — sustained
/// peer-induced backpressure, since `send` only parks once the peer has
/// fallen a full outbox behind. The wire itself is timed by the drain's
/// [`WireMeter`].
struct UploadMeter {
    heartbeat: HeartbeatTracker,
    stages: StageBreakdown,
    /// Cumulative ciphertext bytes garbled and enqueued to the outbox.
    /// Wire progress trails this by at most the outbox depth.
    bytes_enqueued: u64,
    /// Set while an outbox `send` is parked. The worker drops the chunk
    /// future at that await when the stall-strike budget runs out, so
    /// [`time_send`](Self::time_send) never resumes; [`summary`](Self::summary)
    /// reconciles the interval into `outbox_full` instead of losing it —
    /// without this, an evicted transfer would look CPU-bound or idle.
    send_parked_since: Option<Instant>,
    /// Expected total ciphertext bytes (AND gates × 16); also the total for
    /// the drain's `table.wire` meter.
    total_bytes: u64,
    /// Configured outbox depth, printed next to the high-water mark.
    outbox_depth: usize,
    /// Live outbox occupancy: incremented on enqueue here, decremented by
    /// the drain's [`WireMeter::on_recv`]. `None` until the drain spawns.
    outbox_occupancy: Option<Arc<AtomicIsize>>,
    /// Highest occupancy observed, in buffers. Answers whether the
    /// configured depth was actually used — `outbox_full` alone cannot
    /// distinguish a near-full outbox from an empty one.
    outbox_hwm: usize,
}

impl UploadMeter {
    fn new(ids: String, total_bytes: u64, outbox_depth: usize) -> Self {
        Self {
            heartbeat: HeartbeatTracker::new(
                "table.upload",
                ids,
                Some(total_bytes),
                ProgressUnit::Bytes,
                HEARTBEAT_PERIOD,
            ),
            stages: StageBreakdown::default(),
            bytes_enqueued: 0,
            send_parked_since: None,
            total_bytes,
            outbox_depth,
            outbox_occupancy: None,
            outbox_hwm: 0,
        }
    }

    /// Wire up the occupancy counter shared with the drain. Called when the
    /// drain spawns (first non-empty block).
    fn attach_outbox(&mut self, occupancy: Arc<AtomicIsize>) {
        self.outbox_occupancy = Some(occupancy);
    }

    /// Time a synchronous garbling step into `compute`.
    fn time_compute<T>(&mut self, f: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let out = f();
        self.stages.compute += started.elapsed();
        out
    }

    /// Drive an outbox `send`, timing the parked interval into `outbox_full`
    /// and counting `n` bytes as enqueued on success. Cancellation-tolerant:
    /// if the future is dropped mid-`send`, the interval is reconciled by
    /// [`summary`](Self::summary).
    async fn time_send<T, E>(
        &mut self,
        n: u64,
        send: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        self.send_parked_since = Some(Instant::now());
        let res = send.await;
        if let Some(parked) = self.send_parked_since.take() {
            self.stages.outbox_full += parked.elapsed();
        }
        if res.is_ok() {
            self.bytes_enqueued = self.bytes_enqueued.saturating_add(n);
            if let Some(occupancy) = &self.outbox_occupancy {
                // One Relaxed RMW per ~346 KiB block; the clamp covers the
                // benign race with the drain's decrement.
                let now = occupancy.fetch_add(1, Ordering::Relaxed) + 1;
                self.outbox_hwm = self.outbox_hwm.max(now.max(0) as usize);
            }
        }
        res
    }

    /// Periodic heartbeat tick — call once per processed chunk.
    fn on_chunk_done(&mut self) {
        self.heartbeat
            .maybe_log_staged(self.bytes_enqueued, &self.stages);
    }

    /// Emit the final attribution line, first reconciling any parked
    /// interval left behind by a chunk future dropped mid-`send`.
    ///
    /// The outbox high-water mark is formatted here, once — the per-chunk
    /// path only tracks the integer.
    fn summary(&mut self) {
        if let Some(parked) = self.send_parked_since.take() {
            self.stages.outbox_full += parked.elapsed();
        }
        if self.outbox_occupancy.is_some() {
            self.heartbeat.set_extra(format!(
                "outbox_hwm={}/{}",
                self.outbox_hwm, self.outbox_depth
            ));
        }
        self.heartbeat
            .done_staged(self.bytes_enqueued, &self.stages);
    }

    /// Mint the drain-side wire meter for this transfer, sharing the
    /// producer's identity string and occupancy counter.
    fn mint_wire_meter(&self, occupancy: Arc<AtomicIsize>) -> WireMeter {
        WireMeter::new(
            self.heartbeat.ids().to_string(),
            self.total_bytes,
            occupancy,
        )
    }
}

/// Stream surface used by the outbox drain.
///
/// Keeping the drain generic makes its timeout and teardown paths testable
/// without constructing a live net service.
trait OutboxStream: Send + 'static {
    fn write(
        &mut self,
        buf: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>>;

    fn reset(self: Box<Self>, code: u32) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

impl OutboxStream for BulkSender {
    fn write(
        &mut self,
        buf: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>> {
        Box::pin(
            BulkSender::write(self, buf)
                .map(|result| result.map_err(|error| format!("stream write: {error:?}"))),
        )
    }

    fn reset(self: Box<Self>, code: u32) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(BulkSender::reset(*self, code))
    }
}

impl OutboxStream for Box<dyn OutboxStream> {
    fn write(
        &mut self,
        buf: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>> {
        (**self).write(buf)
    }

    fn reset(self: Box<Self>, code: u32) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        (*self).reset(code)
    }
}

async fn write_outbox_chunk<S: OutboxStream>(
    stream: &mut S,
    payload: Vec<u8>,
    timeout: Duration,
    abort_rx: Pin<&mut oneshot::Receiver<()>>,
) -> Result<Vec<u8>, String> {
    let write_or_timeout = async {
        let write = stream.write(payload);
        let delay = futures_timer::Delay::new(timeout)
            .map(move |_| Err(format!("stream write timed out after {timeout:?}")));
        pin_mut!(write);
        pin_mut!(delay);
        match select(write, delay).await {
            Either::Left((result, _)) | Either::Right((result, _)) => result,
        }
    };
    pin_mut!(write_or_timeout);
    match select(abort_rx, write_or_timeout).await {
        Either::Left(_) => Err("transfer drain cancelled".to_string()),
        Either::Right((result, _)) => result,
    }
}

async fn drain_transfer_outbox<S: OutboxStream>(
    mut stream: S,
    mut ct_rx: mpsc_light::Receiver<Vec<u8>>,
    recycle_tx: mpsc_light::Sender<Vec<u8>>,
    abort_rx: oneshot::Receiver<()>,
    write_timeout: Duration,
    mut meter: WireMeter,
) -> Result<(), String> {
    pin_mut!(abort_rx);
    let result = loop {
        let recv_started = Instant::now();
        let recv = ct_rx.recv();
        pin_mut!(recv);
        let buf = match select(abort_rx.as_mut(), recv).await {
            Either::Left(_) => break Err("transfer drain cancelled".to_string()),
            Either::Right((Some(buf), _)) => buf,
            Either::Right((None, _)) => break Ok(()),
        };
        meter.on_recv(recv_started.elapsed());

        let len = buf.len();
        let write_started = Instant::now();
        match write_outbox_chunk(&mut stream, buf, write_timeout, abort_rx.as_mut()).await {
            // Hand the spent buffer back for reuse; if the recycle lane is
            // full or its receiver is gone, just drop it.
            Ok(spent) => {
                meter.on_write(write_started.elapsed(), len);
                let _ = recycle_tx.try_send(spent);
            }
            Err(error) => {
                meter.on_stalled_write(write_started.elapsed());
                break Err(error);
            }
        }
    };
    meter.finish();

    match result {
        Ok(()) => {
            // Clean finish closed the producer and the queue is drained.
            // Dropping sends FIN after the final successful write.
            drop(stream);
            Ok(())
        }
        Err(error) => {
            // A plain drop sends FIN, which makes a truncated table look
            // like a clean short transfer. Reset explicitly so the peer
            // observes failure and no drain survives into a retry.
            Box::new(stream).reset(0).await;
            Err(error)
        }
    }
}

impl std::fmt::Debug for TransferSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferSession")
            .field("seed", &self.seed)
            .finish_non_exhaustive()
    }
}

impl TransferSession {
    /// Create a new transfer session.
    ///
    /// `session` is the garbling session (translation already sent by caller).
    /// `stream` is an open bulk transfer stream to the evaluator.
    /// `outbox_depth` sets the capacity of the bounded outbox, in garbled
    /// chunks.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session: GarblingSession,
        stream: BulkSender,
        peer_id: &PeerId,
        circuit_index: Index,
        seed: GarblingSeed,
        commitment: GarblingTableCommitment,
        output_wire_ids: Vec<u32>,
        total_and_gates: u64,
        outbox_depth: usize,
    ) -> Self {
        Self::with_outbox_stream(
            session,
            Box::new(stream),
            peer_id,
            circuit_index,
            seed,
            commitment,
            output_wire_ids,
            total_and_gates,
            outbox_depth,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_outbox_stream(
        session: GarblingSession,
        stream: Box<dyn OutboxStream>,
        peer_id: &PeerId,
        circuit_index: Index,
        seed: GarblingSeed,
        commitment: GarblingTableCommitment,
        output_wire_ids: Vec<u32>,
        total_and_gates: u64,
        outbox_depth: usize,
    ) -> Self {
        // Each AND gate emits 16 ciphertext bytes on the wire.
        let total_bytes = total_and_gates.saturating_mul(16);
        let meter = UploadMeter::new(
            format!(
                "peer={} circuit_index={circuit_index}",
                short_id(peer_id.as_ref())
            ),
            total_bytes,
            outbox_depth,
        );
        Self {
            session,
            stream: Some(stream),
            outbox: None,
            seed,
            commitment,
            output_wire_ids,
            ct_buffer: Vec::new(),
            outbox_depth,
            meter,
        }
    }

    /// Spawn the drain on a dedicated thread, moving the stream into it.
    ///
    /// A thread (driving its future with `futures::executor::block_on`)
    /// rather than a runtime task keeps this crate runtime-agnostic —
    /// sessions are created on the coordinator's runtime, driven on worker
    /// runtimes, and driven under tokio in tests. Everything the drain
    /// awaits is channel-based, so no reactor is needed, and there are at
    /// most `max_concurrent_io` drains alive. Precedent: the circuit-metadata
    /// read in `MosaicExecutor::circuit_metadata` uses the same pattern.
    fn spawn_drain(&mut self) {
        let stream = self
            .stream
            .take()
            .expect("spawn_drain called once, before any stream take");
        let (ct_tx, ct_rx) = mpsc_light::bounded::<Vec<u8>>(self.outbox_depth);
        let (recycle_tx, recycle_rx) = mpsc_light::bounded::<Vec<u8>>(self.outbox_depth);
        let (done_tx, done_rx) = oneshot::oneshot();
        let (abort_tx, abort_rx) = oneshot::oneshot();
        let occupancy = Arc::new(AtomicIsize::new(0));
        self.meter.attach_outbox(Arc::clone(&occupancy));
        let meter = self.meter.mint_wire_meter(occupancy);

        let drain = async move {
            let result = drain_transfer_outbox(
                stream,
                ct_rx,
                recycle_tx,
                abort_rx,
                TRANSFER_CHUNK_WRITE_TIMEOUT,
                meter,
            )
            .await;
            let _ = done_tx.send(result);
            // Dropping ct_rx flips the channel closed: a producer still
            // garbling gets a send error and evicts through the normal
            // path.
        };

        if let Err(e) = std::thread::Builder::new()
            .name("mosaic-drain".to_string())
            .spawn(move || futures::executor::block_on(drain))
        {
            // Thread spawn failure: leave the outbox senders in place; the
            // first send errors (receiver dropped with `drain`) and the
            // session evicts for retry.
            tracing::error!(%e, "failed to spawn transfer drain thread");
        }

        self.outbox = Some(TransferOutbox {
            abort_tx,
            ct_tx,
            recycle_rx,
            done_rx,
        });
    }
    /// Enqueue `self.ct_buffer` onto the bounded transfer outbox if non-empty,
    /// spawning the drain thread on the first ciphertext-bearing slice.
    async fn enqueue_ct_buffer(&mut self) -> Result<(), CircuitError> {
        if self.ct_buffer.is_empty() {
            return Ok(());
        }
        if self.outbox.is_none() {
            self.spawn_drain();
        }
        let outbox = self.outbox.as_mut().expect("outbox just spawned");

        let n = self.ct_buffer.len() as u64;
        let out = std::mem::take(&mut self.ct_buffer);
        self.meter
            .time_send(n, outbox.ct_tx.send(out))
            .await
            .map_err(|_| {
                CircuitError::ChunkFailed("transfer drain closed — peer write failed".to_string())
            })?;

        // Reuse a spent buffer when the drain has returned one.
        if let Ok(spent) = outbox.recycle_rx.try_recv() {
            self.ct_buffer = spent;
        }
        Ok(())
    }
}

impl CircuitSession for TransferSession {
    fn process_chunk(
        &mut self,
        chunk: &Arc<OwnedChunk>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
        let chunk = Arc::clone(chunk);
        Box::pin(async move {
            // Garble each block or validated slice into the outbox. Enqueueing
            // (not wire delivery) completes the chunk: the drain task owns the
            // wire and writes at the peer's pace, overlapping the coordinator's
            // barrier waits. `send` only parks once the peer has fallen a full
            // outbox behind. Each slice stays <= 1.0 MiB ciphertext (Tier-4).
            match chunk.as_ref() {
                OwnedChunk::V5c { blocks } => {
                    for block in blocks {
                        self.ct_buffer.clear();
                        let session = &mut self.session;
                        let ct_buffer = &mut self.ct_buffer;
                        self.meter.time_compute(|| {
                            process_owned_block_garble(&mut session.instance, block, ct_buffer)
                        })?;
                        self.enqueue_ct_buffer().await?;
                    }
                }
                OwnedChunk::V6(batch) => {
                    for validated in &batch.chunks {
                        self.ct_buffer.clear();
                        let session = &mut self.session;
                        let ct_buffer = &mut self.ct_buffer;
                        self.meter.time_compute(|| {
                            process_v6_chunk_garble(&mut session.instance, validated, ct_buffer)
                        })?;
                        self.enqueue_ct_buffer().await?;
                    }
                }
            }
            self.meter.on_chunk_done();
            Ok(())
        })
    }

    fn abort(mut self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        // Eviction is a normal path under the strike budget — emit the final
        // attribution line for the work that did happen before teardown.
        self.meter.summary();
        Box::pin(async move {
            let Some(outbox) = self.outbox.take() else {
                // No drain was spawned yet, so this session still owns the
                // bulk stream (which already carries translation material).
                // Reset explicitly rather than dropping so the peer observes
                // a reset instead of a truncated clean FIN.
                if let Some(stream) = self.stream.take() {
                    stream.reset(0).await;
                }
                return;
            };
            let TransferOutbox {
                abort_tx,
                ct_tx,
                recycle_rx,
                done_rx,
            } = outbox;

            let _ = abort_tx.send(());
            drop(ct_tx);
            drop(recycle_rx);

            // Preserve the coordinator's max-concurrent bound: the worker
            // must not report this job for retry until the old drain has
            // reset its stream and terminated.
            match done_rx.await {
                Ok(Ok(())) => {
                    tracing::debug!("evicted transfer drain finished before cancellation");
                }
                Ok(Err(e)) => {
                    tracing::debug!(%e, "evicted transfer drain terminated");
                }
                Err(_) => {
                    tracing::warn!("evicted transfer drain dropped without result");
                }
            }
        })
    }

    fn finish(mut self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
        // NB: this summary marks "garbling done, all ciphertext enqueued".
        // The outbox tail may still be in flight; the drain's `table.wire`
        // summary marks bytes-on-wire FIN.
        self.meter.summary();
        Box::pin(async move {
            // Finalize the garbling session to release its working space. We
            // discard the output — the commitment was pre-computed by G3. The
            // drain keeps flushing concurrently.
            if let Err(e) = self.session.finish(&self.output_wire_ids) {
                tracing::error!(?e, "transfer session garbling finish failed");
            }

            let done = ActionCompletion::Garbler {
                id: GarblerActionId::TransferGarblingTable(self.seed),
                result: GarblerActionResult::GarblingTableTransferred(self.seed, self.commitment),
            };

            match self.outbox.take() {
                Some(outbox) => {
                    let TransferOutbox {
                        ct_tx,
                        recycle_rx,
                        done_rx,
                        abort_tx,
                    } = outbox;
                    // Close the ciphertext lane while retaining abort_tx:
                    // recv() drains the tail then returns None, and the
                    // drain FINs the stream. Only then is the table complete
                    // on the wire — Done must not race the tail.
                    drop(ct_tx);
                    drop(recycle_rx);

                    let delay = futures_timer::Delay::new(DRAIN_FINISH_TIMEOUT);
                    pin_mut!(done_rx);
                    pin_mut!(delay);
                    match select(done_rx, delay).await {
                        Either::Left((Ok(Ok(())), _)) => HandlerOutcome::Done(done),
                        Either::Left((Ok(Err(e)), _)) => {
                            tracing::warn!(%e, "transfer drain failed — retrying table");
                            HandlerOutcome::Retry
                        }
                        Either::Left((Err(_), _)) => {
                            tracing::warn!(
                                "transfer drain dropped without result — retrying table"
                            );
                            HandlerOutcome::Retry
                        }
                        Either::Right((_, done_rx)) => {
                            tracing::warn!(
                                timeout = ?DRAIN_FINISH_TIMEOUT,
                                "transfer drain flush timed out — cancelling"
                            );
                            let _ = abort_tx.send(());
                            // Do not start a retry until the old drain has
                            // reset the stream and terminated.
                            match done_rx.await {
                                Ok(Ok(())) => HandlerOutcome::Done(done),
                                Ok(Err(e)) => {
                                    tracing::warn!(
                                        %e,
                                        "transfer drain cancelled — retrying table"
                                    );
                                    HandlerOutcome::Retry
                                }
                                Err(_) => {
                                    tracing::warn!(
                                        "cancelled transfer drain dropped without result — \
                                         retrying table"
                                    );
                                    HandlerOutcome::Retry
                                }
                            }
                        }
                    }
                }
                // No ciphertext was ever produced: dropping self (and the
                // stream still inside it) FINs the empty table body.
                None => HandlerOutcome::Done(done),
            }
        })
    }
}

// ════════════════════════════════════════════════════════════════════════════
// EvaluationSession (E8)
// ════════════════════════════════════════════════════════════════════════════

/// Circuit session that evaluates a stored garbling table.
///
/// Needs both the circuit gate structure (from the shared reader, delivered
/// via `process_chunk`) AND stored ciphertext data (from `TableStore`,
/// read via the `DynCiphertextReader`).
///
/// For each chunk of blocks the coordinator delivers:
/// 1. Count AND gates across all blocks in the chunk.
/// 2. Pre-read exactly that many ciphertexts (16 bytes each) from storage.
/// 3. Feed gates + ciphertexts to the `EvaluationInstance`.
///
/// This keeps the number of storage reads proportional to circuit chunks
/// (~34K reads), not individual AND gates (~2.9B).
///
/// Created by `ExecuteEvaluatorJob::begin_evaluation`, which performs all
/// setup work (share interpolation, label translation, instance creation)
/// before returning this session.
pub struct EvaluationSession {
    // Debug impl is manual because EvaluationInstance/DynCiphertextReader don't derive Debug.
    /// The ckt-gobble evaluation instance (~1 GB working space).
    instance: ckt_gobble::EvaluationInstance,
    /// Type-erased ciphertext reader for streaming AND gate ciphertexts
    /// from the table store.
    ct_reader: Box<dyn DynCiphertextReader>,
    /// The circuit index being evaluated.
    index: Index,
    /// The expected commitment (returned in the completion).
    commitment: GarblingTableCommitment,
    /// Output wire IDs from the circuit file.
    output_wire_ids: Vec<u32>,
    /// Output label ciphertext for translating the evaluation result back
    /// to a share value. Stored as raw bytes ([u8; 32]) since Byte32 may
    /// not be Copy.
    output_label_ct: [u8; 32],
    /// Heartbeat progress tracker for operator visibility.
    heartbeat: HeartbeatTracker,
    /// Cumulative gates evaluated so far (matches `HeaderV5c::total_gates`).
    gates_processed: u64,
    /// Reusable ciphertext buffer across chunks (grows only when a chunk needs
    /// more bytes than any previous chunk, avoiding per-chunk heap allocation
    /// and zero-fill churn across the table).
    ct_buffer: Vec<u8>,
    /// Reason set when the stored ciphertext ends before the circuit does.
    ///
    /// The table is then truncated or corrupt, and every later read fails the
    /// same way, so a retry cannot help. Once the reason is set,
    /// `process_chunk` does nothing for the rest of the pass, and `finish`
    /// reports [`EvaluatorActionResult::TableIntegrityFailure`] instead of
    /// querying the incompletely fed evaluation instance.
    integrity_failure: Option<String>,
}

impl std::fmt::Debug for EvaluationSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvaluationSession")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

impl EvaluationSession {
    /// Create a new evaluation session backed by any [`TableReader`].
    #[allow(clippy::too_many_arguments)]
    pub fn with_table_reader<R: TableReader + Send + 'static>(
        instance: ckt_gobble::EvaluationInstance,
        table_reader: R,
        peer_id: &PeerId,
        index: Index,
        commitment: GarblingTableCommitment,
        output_wire_ids: Vec<u32>,
        output_label_ct: [u8; 32],
        total_gates: u64,
    ) -> Self {
        Self::new(
            instance,
            Box::new(CiphertextReaderAdapter::new(table_reader)),
            peer_id,
            index,
            commitment,
            output_wire_ids,
            output_label_ct,
            total_gates,
        )
    }

    /// Create a new evaluation session.
    ///
    /// All setup (share interpolation, label translation, instance creation,
    /// table reader opening) is done by the caller before constructing this.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        instance: ckt_gobble::EvaluationInstance,
        ct_reader: Box<dyn DynCiphertextReader>,
        peer_id: &PeerId,
        index: Index,
        commitment: GarblingTableCommitment,
        output_wire_ids: Vec<u32>,
        output_label_ct: [u8; 32],
        total_gates: u64,
    ) -> Self {
        let heartbeat = HeartbeatTracker::new(
            "table.eval",
            format!("peer={} circuit_index={index}", short_id(peer_id.as_ref())),
            Some(total_gates),
            ProgressUnit::Blocks,
            HEARTBEAT_PERIOD,
        );
        Self {
            instance,
            ct_reader,
            index,
            commitment,
            output_wire_ids,
            output_label_ct,
            heartbeat,
            gates_processed: 0,
            ct_buffer: Vec::new(),
            integrity_failure: None,
        }
    }
    /// Read exactly `ct_bytes_needed` ciphertext bytes into `self.ct_buffer`.
    ///
    /// Returns `Ok(true)` if all bytes were read, `Ok(false)` if the stored
    /// table ended early (`self.integrity_failure` is recorded), or `Err` on a
    /// transient backend read error.
    async fn read_ciphertexts_into_buffer(
        &mut self,
        ct_bytes_needed: usize,
    ) -> Result<bool, CircuitError> {
        if ct_bytes_needed == 0 {
            return Ok(true);
        }
        if self.ct_buffer.len() < ct_bytes_needed {
            self.ct_buffer.resize(ct_bytes_needed, 0);
        }
        let mut filled = 0;
        while filled < ct_bytes_needed {
            let n = self
                .ct_reader
                .read_ciphertext(&mut self.ct_buffer[filled..ct_bytes_needed])
                .await?;
            if n == 0 {
                // The stored table is truncated or corrupt. A read error stays
                // a `ChunkFailed` for retry, but an early end is permanent:
                // the coordinator must not evict and re-read this table forever.
                let reason = format!(
                    "stored ciphertext ended early: got {filled} of {ct_bytes_needed} bytes for the chunk after {} gates",
                    self.gates_processed
                );
                tracing::error!(
                    index = %self.index,
                    commitment = %self.commitment,
                    reason,
                    "stored garbling table failed integrity check"
                );
                self.integrity_failure = Some(reason);
                return Ok(false);
            }
            filled += n;
        }
        Ok(true)
    }
}

impl CircuitSession for EvaluationSession {
    fn process_chunk(
        &mut self,
        chunk: &Arc<OwnedChunk>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
        let chunk = Arc::clone(chunk);
        Box::pin(async move {
            // The stored table already ended early. Let the pass run to its
            // end so that `finish` reports the integrity failure.
            if self.integrity_failure.is_some() {
                return Ok(());
            }

            match chunk.as_ref() {
                OwnedChunk::V5c { blocks } => {
                    // Count AND gates across all blocks in this chunk so we can
                    // pre-read exactly the right number of ciphertexts in one call.
                    let mut and_count = 0usize;
                    for block in blocks {
                        let block_ands =
                            count_and_gates_bitmap(&block.gate_types, block.num_gates)?;
                        and_count = and_count.checked_add(block_ands).ok_or_else(|| {
                            CircuitError::ChunkFailed("AND gate count overflow".into())
                        })?;
                    }
                    let ct_bytes_needed = and_count.checked_mul(16).ok_or_else(|| {
                        CircuitError::ChunkFailed("ciphertext byte count overflow".into())
                    })?;
                    if !self.read_ciphertexts_into_buffer(ct_bytes_needed).await? {
                        return Ok(());
                    }

                    let ct_data = &self.ct_buffer[..ct_bytes_needed];
                    let mut ct_offset = 0;
                    for block in blocks {
                        process_owned_block_eval(
                            &mut self.instance,
                            block,
                            ct_data,
                            &mut ct_offset,
                        )?;
                        self.gates_processed =
                            self.gates_processed.saturating_add(block.num_gates as u64);
                    }
                    debug_assert_eq!(ct_offset, ct_bytes_needed);
                    self.heartbeat.maybe_log(self.gates_processed);
                }
                OwnedChunk::V6(batch) => {
                    // Stream one Tier-4 ValidatedChunk (<= 1.0 MiB ciphertext) at
                    // a time into the single reusable buffer with cooperative
                    // `.await` preemption between slices.
                    for validated in &batch.chunks {
                        let ct_bytes_needed = (validated.and_count() as usize)
                            .checked_mul(16)
                            .ok_or_else(|| {
                                CircuitError::ChunkFailed("ciphertext byte count overflow".into())
                            })?;
                        if !self.read_ciphertexts_into_buffer(ct_bytes_needed).await? {
                            return Ok(());
                        }
                        let ct_data = &self.ct_buffer[..ct_bytes_needed];
                        let consumed =
                            process_v6_chunk_eval(&mut self.instance, validated, ct_data)?;
                        debug_assert_eq!(consumed, validated.and_count() as usize);
                        self.gates_processed = self
                            .gates_processed
                            .saturating_add(validated.gate_count() as u64);
                    }
                    self.heartbeat.maybe_log(self.gates_processed);
                }
            }

            Ok(())
        })
    }

    fn finish(mut self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
        self.heartbeat.done(self.gates_processed);
        Box::pin(async move {
            if let Some(reason) = self.integrity_failure.take() {
                return HandlerOutcome::Done(ActionCompletion::Evaluator {
                    id: EvaluatorActionId::EvaluateGarblingTable(self.index),
                    result: EvaluatorActionResult::TableIntegrityFailure(self.commitment, reason),
                });
            }

            // Extract output labels and values from the evaluation instance.
            let wire_ids: Vec<u64> = self.output_wire_ids.iter().map(|&w| w as u64).collect();
            let n = self.output_wire_ids.len();
            let mut output_labels = vec![[0u8; 16]; n];
            let mut output_values = vec![false; n];
            self.instance.get_labels(&wire_ids, &mut output_labels);
            self.instance.get_values(&wire_ids, &mut output_values);

            // Build output translation material from the stored output label
            // ciphertext and translate the evaluation result back to a share.
            let output_translation_material: OutputTranslationMaterial = vec![self.output_label_ct];
            let label_vec: Vec<Label> = output_labels.iter().map(|l| Label::from(*l)).collect();
            let translate_result =
                translate_output(&label_vec, &output_values, &output_translation_material);

            let output_share = match translate_result {
                Ok(ref results) if !results.is_empty() => results[0].as_ref().map(|bytes| {
                    let scalar = Scalar::from_le_bytes_mod_order(bytes);
                    Share::new(self.index, scalar)
                }),
                _ => None,
            };

            HandlerOutcome::Done(ActionCompletion::Evaluator {
                id: EvaluatorActionId::EvaluateGarblingTable(self.index),
                result: EvaluatorActionResult::TableEvaluationResult(self.commitment, output_share),
            })
        })
    }
}

// ════════════════════════════════════════════════════════════════════════════
// GarblerCircuitSession — enum wrapper for garbler circuit sessions
// ════════════════════════════════════════════════════════════════════════════

/// Unifies garbler circuit session types into a single associated type for
/// `ExecuteGarblerJob::Session`.
///
/// - G3 (`GenerateTableCommitment`) → [`CommitmentSession`]
/// - G8 (`TransferGarblingTable`) → [`TransferSession`]
#[derive(Debug)]
pub enum GarblerCircuitSession {
    /// Garbling for commitment computation (G3).
    Commitment(Box<CommitmentSession>),
    /// Garbling for bulk transfer to evaluator (G8).
    Transfer(Box<TransferSession>),
}

impl CircuitSession for GarblerCircuitSession {
    fn process_chunk(
        &mut self,
        chunk: &Arc<OwnedChunk>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
        match self {
            Self::Commitment(s) => s.process_chunk(chunk),
            Self::Transfer(s) => s.as_mut().process_chunk(chunk),
        }
    }

    /// Forward to the variant. Without this arm the trait default runs, and
    /// [`TransferSession::abort`] never executes: an evicted transfer then
    /// requeues before its drain resets the stream.
    fn abort(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        match *self {
            Self::Commitment(s) => s.abort(),
            Self::Transfer(s) => s.abort(),
        }
    }

    fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
        match *self {
            Self::Commitment(s) => s.finish(),
            Self::Transfer(s) => s.finish(),
        }
    }

    fn as_any(&self) -> Option<&(dyn Any + Send)> {
        Some(self)
    }

    fn into_any(self: Box<Self>) -> Option<Box<dyn Any + Send>> {
        Some(self)
    }
}

// ════════════════════════════════════════════════════════════════════════════
// EvaluatorCircuitSession — enum wrapper for evaluator circuit sessions
// ════════════════════════════════════════════════════════════════════════════

/// Unifies evaluator circuit session types into a single associated type for
/// `ExecuteEvaluatorJob::Session`.
///
/// - E3 (`GenerateTableCommitment`) → [`CommitmentSession`]
/// - E8 (`EvaluateGarblingTable`) → [`EvaluationSession`]
///
/// E4 (`ReceiveGarblingTable`) is a pool action, not a circuit session.
#[derive(Debug)]
pub enum EvaluatorCircuitSession {
    /// Re-garbling for commitment verification (E3).
    Commitment(Box<CommitmentSession>),
    /// Evaluation of a stored garbling table (E8).
    Evaluation(Box<EvaluationSession>),
}

impl CircuitSession for EvaluatorCircuitSession {
    fn process_chunk(
        &mut self,
        chunk: &Arc<OwnedChunk>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
        match self {
            Self::Commitment(s) => s.process_chunk(chunk),
            Self::Evaluation(s) => s.as_mut().process_chunk(chunk),
        }
    }

    /// Forward to the variant. No evaluator session overrides `abort` today,
    /// so each arm runs the trait default. The arm keeps the enum correct if
    /// one later gains asynchronous teardown.
    fn abort(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        match *self {
            Self::Commitment(s) => s.abort(),
            Self::Evaluation(s) => s.abort(),
        }
    }

    fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
        match *self {
            Self::Commitment(s) => s.finish(),
            Self::Evaluation(s) => s.finish(),
        }
    }

    fn as_any(&self) -> Option<&(dyn Any + Send)> {
        Some(self)
    }

    fn into_any(self: Box<Self>) -> Option<Box<dyn Any + Send>> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    use super::*;

    struct ProbeStream {
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        reset: Arc<AtomicBool>,
        stall: bool,
    }

    impl OutboxStream for ProbeStream {
        fn write(
            &mut self,
            mut buf: Vec<u8>,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>> {
            if self.stall {
                Box::pin(futures::future::pending())
            } else {
                self.writes.lock().expect("writes lock").push(buf.clone());
                buf.clear();
                Box::pin(async move { Ok(buf) })
            }
        }

        fn reset(self: Box<Self>, _code: u32) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async move {
                self.reset.store(true, Ordering::SeqCst);
            })
        }
    }

    #[test]
    fn outbox_drain_flushes_and_recycles_buffers() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let reset = Arc::new(AtomicBool::new(false));
        let (ct_tx, ct_rx) = mpsc_light::bounded(2);
        let (recycle_tx, mut recycle_rx) = mpsc_light::bounded(2);
        let (_abort_tx, abort_rx) = oneshot::oneshot();
        ct_tx.try_send(vec![1, 2]).expect("enqueue first buffer");
        ct_tx.try_send(vec![3]).expect("enqueue second buffer");
        drop(ct_tx);

        let stream = ProbeStream {
            writes: Arc::clone(&writes),
            reset: Arc::clone(&reset),
            stall: false,
        };
        let result = std::thread::spawn(move || {
            futures::executor::block_on(drain_transfer_outbox(
                stream,
                ct_rx,
                recycle_tx,
                abort_rx,
                Duration::from_secs(1),
                WireMeter::new("0xtest".to_string(), 0, Arc::new(AtomicIsize::new(0))),
            ))
        })
        .join()
        .expect("drain thread");

        assert_eq!(result, Ok(()));
        assert_eq!(
            *writes.lock().expect("writes lock"),
            vec![vec![1, 2], vec![3]]
        );
        assert!(!reset.load(Ordering::SeqCst));
        assert_eq!(recycle_rx.try_recv().expect("first recycled buffer"), []);
        assert_eq!(recycle_rx.try_recv().expect("second recycled buffer"), []);
    }

    #[test]
    fn outbox_drain_times_out_resets_and_closes_the_queue() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let reset = Arc::new(AtomicBool::new(false));
        let (ct_tx, ct_rx) = mpsc_light::bounded(1);
        let (recycle_tx, _recycle_rx) = mpsc_light::bounded(1);
        let (_abort_tx, abort_rx) = oneshot::oneshot();
        ct_tx.try_send(vec![1]).expect("enqueue buffer");

        let stream = ProbeStream {
            writes,
            reset: Arc::clone(&reset),
            stall: true,
        };
        let result = std::thread::spawn(move || {
            futures::executor::block_on(drain_transfer_outbox(
                stream,
                ct_rx,
                recycle_tx,
                abort_rx,
                Duration::from_millis(10),
                WireMeter::new("0xtest".to_string(), 0, Arc::new(AtomicIsize::new(0))),
            ))
        })
        .join()
        .expect("drain thread");

        assert!(
            result
                .expect_err("stalled write must fail")
                .contains("timed out")
        );
        assert!(reset.load(Ordering::SeqCst));
        assert!(
            futures::executor::block_on(ct_tx.send(vec![2])).is_err(),
            "producer must observe the dead drain"
        );
    }

    #[test]
    fn outbox_drain_cancellation_resets_and_terminates() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let reset = Arc::new(AtomicBool::new(false));
        let (ct_tx, ct_rx) = mpsc_light::bounded(1);
        let (recycle_tx, _recycle_rx) = mpsc_light::bounded(1);
        let (abort_tx, abort_rx) = oneshot::oneshot();
        ct_tx.try_send(vec![1]).expect("enqueue buffer");

        let stream = ProbeStream {
            writes,
            reset: Arc::clone(&reset),
            stall: true,
        };
        let drain = std::thread::spawn(move || {
            futures::executor::block_on(drain_transfer_outbox(
                stream,
                ct_rx,
                recycle_tx,
                abort_rx,
                Duration::from_secs(60),
                WireMeter::new("0xtest".to_string(), 0, Arc::new(AtomicIsize::new(0))),
            ))
        });

        abort_tx.send(()).expect("cancel drain");
        let result = drain.join().expect("drain thread");

        assert_eq!(
            result.expect_err("cancelled drain must fail"),
            "transfer drain cancelled"
        );
        assert!(reset.load(Ordering::SeqCst));
        assert!(
            futures::executor::block_on(ct_tx.send(vec![2])).is_err(),
            "producer must observe the cancelled drain"
        );
    }

    #[tokio::test]
    async fn transfer_session_abort_before_outbox_spawn_resets_stream() {
        struct ResetCodeStream {
            reset_code: Arc<Mutex<Option<u32>>>,
        }

        impl OutboxStream for ResetCodeStream {
            fn write(
                &mut self,
                buf: Vec<u8>,
            ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>> {
                Box::pin(async move { Ok(buf) })
            }

            fn reset(self: Box<Self>, code: u32) -> Pin<Box<dyn Future<Output = ()> + Send>> {
                Box::pin(async move {
                    *self.reset_code.lock().expect("reset code lock") = Some(code);
                })
            }
        }

        let reset_code = Arc::new(Mutex::new(None));
        let mut header = ckt_fmtv5_types::v5::c::HeaderV5c::new();
        header.primary_inputs = 0;
        header.scratch_space = 3;
        header.num_outputs = 1;

        let setup = GarblingSession::begin(
            GarblingSeed::from([42u8; 32]),
            &[],
            &Share::new(Index::new(1).expect("index in range"), Scalar::from(1u64)),
            &header,
        )
        .expect("valid garbling setup");
        let session = TransferSession::with_outbox_stream(
            setup.session,
            Box::new(ResetCodeStream {
                reset_code: Arc::clone(&reset_code),
            }),
            &PeerId::from([5u8; 32]),
            Index::new(1).expect("index in range"),
            GarblingSeed::from([42u8; 32]),
            GarblingTableCommitment::from([7u8; 32]),
            vec![2],
            1,
            TRANSFER_OUTBOX_DEPTH,
        );

        assert!(session.outbox.is_none());
        assert!(session.stream.is_some());

        Box::new(session).abort().await;

        assert_eq!(
            *reset_code.lock().expect("reset code lock"),
            Some(0),
            "abort before outbox spawn must explicitly reset(0) the stream instead of dropping with FIN"
        );
    }

    #[test]
    fn drain_finish_timeout_matches_slow_peer_budget() {
        assert_eq!(DRAIN_FINISH_TIMEOUT, Duration::from_secs(600));
        assert_eq!(TRANSFER_CHUNK_WRITE_TIMEOUT, Duration::from_secs(30));
    }

    // ── EvaluationSession: stored ciphertext ends early ──────────────────

    /// Ciphertext reader with a scripted outcome: a read error on every
    /// read, or up to `partial` bytes on the first read and then EOF.
    struct ScriptedCiphertextReader {
        fail: bool,
        partial: usize,
    }

    impl DynCiphertextReader for ScriptedCiphertextReader {
        fn read_ciphertext<'a>(
            &'a mut self,
            buf: &'a mut [u8],
        ) -> Pin<Box<dyn Future<Output = Result<usize, CircuitError>> + Send + 'a>> {
            let fail = self.fail;
            let n = self.partial.min(buf.len());
            self.partial = 0;
            Box::pin(async move {
                if fail {
                    Err(CircuitError::ChunkFailed("backend read failed".into()))
                } else {
                    Ok(n)
                }
            })
        }
    }

    fn evaluation_session(
        commitment: GarblingTableCommitment,
        reader: ScriptedCiphertextReader,
    ) -> EvaluationSession {
        use ckt_gobble::traits::{EvaluationInstanceConfig, GobbleEngine};

        let config = EvaluationInstanceConfig {
            scratch_space: 3,
            selected_primary_input_labels: &[],
            selected_primary_input_values: &bitvec::vec::BitVec::new(),
            aes128_key: [0u8; 16],
            public_s: [0u8; 16],
            constant_zero_label: [0u8; 16],
            constant_one_label: [0u8; 16],
        };
        let instance = ckt_gobble::Engine::new().new_evaluation_instance(config);

        EvaluationSession::new(
            instance,
            Box::new(reader),
            &PeerId::from([1u8; 32]),
            Index::new(1).expect("index in range"),
            commitment,
            Vec::new(),
            [0u8; 32],
            1,
        )
    }

    /// A chunk with one AND gate (`in1=0, in2=1, out=2`), so the session must
    /// read one ciphertext.
    fn one_and_gate_chunk() -> Arc<OwnedChunk> {
        let mut gate_data = Vec::with_capacity(12);
        gate_data.extend_from_slice(&0u32.to_le_bytes());
        gate_data.extend_from_slice(&1u32.to_le_bytes());
        gate_data.extend_from_slice(&2u32.to_le_bytes());
        Arc::new(OwnedChunk::from_v5c_blocks(vec![OwnedBlock {
            gate_data,
            gate_types: vec![0b0000_0001],
            num_gates: 1,
        }]))
    }

    #[tokio::test]
    async fn evaluation_session_reports_early_ciphertext_end_as_integrity_failure() {
        let commitment = GarblingTableCommitment::from([7u8; 32]);
        // The table holds half of the one ciphertext the chunk needs.
        let reader = ScriptedCiphertextReader {
            fail: false,
            partial: 8,
        };
        let mut session = evaluation_session(commitment, reader);

        // An early end must not evict the session for a retry that reads the
        // same truncated table again.
        let first = session.process_chunk(&one_and_gate_chunk()).await;
        assert!(first.is_ok(), "early end must not evict: {first:?}");
        let second = session.process_chunk(&one_and_gate_chunk()).await;
        assert!(second.is_ok(), "later chunks must be skipped: {second:?}");

        match Box::new(session).finish().await {
            HandlerOutcome::Done(ActionCompletion::Evaluator {
                id,
                result: EvaluatorActionResult::TableIntegrityFailure(c, reason),
            }) => {
                assert_eq!(
                    id,
                    EvaluatorActionId::EvaluateGarblingTable(Index::new(1).expect("in range"))
                );
                assert_eq!(c, commitment);
                assert!(reason.contains("got 8 of 16 bytes"), "got: {reason}");
            }
            other => panic!("expected a table integrity failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn evaluation_session_read_error_stays_retryable() {
        let commitment = GarblingTableCommitment::from([7u8; 32]);
        let reader = ScriptedCiphertextReader {
            fail: true,
            partial: 0,
        };
        let mut session = evaluation_session(commitment, reader);

        let result = session.process_chunk(&one_and_gate_chunk()).await;
        assert!(
            matches!(result, Err(CircuitError::ChunkFailed(_))),
            "a backend read error must evict the session for retry, got {result:?}"
        );
    }

    /// Ciphertext reader serving a byte stream in bounded pieces to exercise
    /// multi-chunk reuse, partial reads, and mid-stream EOF.
    struct StreamCiphertextReader {
        data: Vec<u8>,
        offset: usize,
        max_read: usize,
    }

    impl DynCiphertextReader for StreamCiphertextReader {
        fn read_ciphertext<'a>(
            &'a mut self,
            buf: &'a mut [u8],
        ) -> Pin<Box<dyn Future<Output = Result<usize, CircuitError>> + Send + 'a>> {
            let remaining = self.data.len().saturating_sub(self.offset);
            let n = remaining.min(buf.len()).min(self.max_read);
            buf[..n].copy_from_slice(&self.data[self.offset..self.offset + n]);
            self.offset += n;
            Box::pin(async move { Ok(n) })
        }
    }

    /// Build a chunk containing `and_gates` AND gates and `xor_gates` XOR gates.
    fn mixed_gate_chunk(and_gates: usize, xor_gates: usize) -> Arc<OwnedChunk> {
        let num_gates = and_gates + xor_gates;
        let mut gate_data = Vec::with_capacity(num_gates * 12);
        let mut gate_types = vec![0u8; num_gates.div_ceil(8)];
        for i in 0..num_gates {
            gate_data.extend_from_slice(&0u32.to_le_bytes());
            gate_data.extend_from_slice(&1u32.to_le_bytes());
            gate_data.extend_from_slice(&2u32.to_le_bytes());
            if i < and_gates {
                gate_types[i / 8] |= 1 << (i % 8);
            }
        }
        Arc::new(OwnedChunk::from_v5c_blocks(vec![OwnedBlock {
            gate_data,
            gate_types,
            num_gates,
        }]))
    }

    fn evaluation_session_with_reader(
        commitment: GarblingTableCommitment,
        reader: Box<dyn DynCiphertextReader>,
    ) -> EvaluationSession {
        use ckt_gobble::traits::{EvaluationInstanceConfig, GobbleEngine};

        let config = EvaluationInstanceConfig {
            scratch_space: 3,
            selected_primary_input_labels: &[],
            selected_primary_input_values: &bitvec::vec::BitVec::new(),
            aes128_key: [0u8; 16],
            public_s: [0u8; 16],
            constant_zero_label: [0u8; 16],
            constant_one_label: [0u8; 16],
        };
        let instance = ckt_gobble::Engine::new().new_evaluation_instance(config);

        EvaluationSession::new(
            instance,
            reader,
            &PeerId::from([1u8; 32]),
            Index::new(1).expect("index in range"),
            commitment,
            Vec::new(),
            [0u8; 32],
            10,
        )
    }

    #[tokio::test]
    async fn evaluation_session_reuses_ciphertext_buffer_across_chunks() {
        let commitment = GarblingTableCommitment::from([9u8; 32]);
        // Chunk sizes: 2 AND (32B), 1 AND (16B), 4 AND (64B), 2 AND (32B), 0 AND (0B).
        let mut stream_bytes = Vec::new();
        stream_bytes.extend_from_slice(&[0x11; 32]);
        stream_bytes.extend_from_slice(&[0x22; 16]);
        stream_bytes.extend_from_slice(&[0x33; 64]);
        stream_bytes.extend_from_slice(&[0x44; 32]);

        let reader = StreamCiphertextReader {
            data: stream_bytes,
            offset: 0,
            max_read: 10, // force multi-read assembly inside each chunk
        };
        let mut session = evaluation_session_with_reader(commitment, Box::new(reader));

        // Chunk 1: 2 AND gates (32 bytes) -> allocates buffer.
        session
            .process_chunk(&mixed_gate_chunk(2, 1))
            .await
            .expect("chunk 1");
        assert_eq!(&session.ct_buffer[..32], &[0x11; 32]);
        let ptr_after_1 = session.ct_buffer.as_ptr();
        let cap_after_1 = session.ct_buffer.capacity();

        // Chunk 2: 1 AND gate (16 bytes <= 32) -> reuses allocation in place.
        session
            .process_chunk(&mixed_gate_chunk(1, 0))
            .await
            .expect("chunk 2");
        assert_eq!(session.ct_buffer.as_ptr(), ptr_after_1);
        assert_eq!(session.ct_buffer.capacity(), cap_after_1);
        assert_eq!(&session.ct_buffer[..16], &[0x22; 16]);

        // Chunk 3: 4 AND gates (64 bytes > 32) -> grows to fit.
        session
            .process_chunk(&mixed_gate_chunk(4, 2))
            .await
            .expect("chunk 3");
        assert!(session.ct_buffer.len() >= 64);
        assert_eq!(&session.ct_buffer[..64], &[0x33; 64]);
        let ptr_after_3 = session.ct_buffer.as_ptr();
        let cap_after_3 = session.ct_buffer.capacity();

        // Chunk 4: 2 AND gates (32 bytes <= 64) -> reuses grown allocation in place.
        session
            .process_chunk(&mixed_gate_chunk(2, 0))
            .await
            .expect("chunk 4");
        assert_eq!(session.ct_buffer.as_ptr(), ptr_after_3);
        assert_eq!(session.ct_buffer.capacity(), cap_after_3);
        assert_eq!(&session.ct_buffer[..32], &[0x44; 32]);

        // Chunk 5: 0 AND gates (XOR-only) -> no reads, keeps buffer intact.
        session
            .process_chunk(&mixed_gate_chunk(0, 3))
            .await
            .expect("chunk 5");
        assert_eq!(session.ct_buffer.as_ptr(), ptr_after_3);
        assert_eq!(session.gates_processed, 15);
    }

    #[tokio::test]
    async fn evaluation_session_mid_stream_truncation_after_reuse_is_integrity_failure() {
        let commitment = GarblingTableCommitment::from([10u8; 32]);
        // Enough bytes for chunk 1 (32B), plus only 12 of 16 bytes for chunk 2.
        let mut stream_bytes = vec![0xAA; 32];
        stream_bytes.extend_from_slice(&[0xBB; 12]);

        let reader = StreamCiphertextReader {
            data: stream_bytes,
            offset: 0,
            max_read: 64,
        };
        let mut session = evaluation_session_with_reader(commitment, Box::new(reader));

        session
            .process_chunk(&mixed_gate_chunk(2, 0))
            .await
            .expect("chunk 1 succeeds");
        session
            .process_chunk(&mixed_gate_chunk(1, 0))
            .await
            .expect("truncated chunk 2 must record integrity failure, not evict");

        match Box::new(session).finish().await {
            HandlerOutcome::Done(ActionCompletion::Evaluator {
                result: EvaluatorActionResult::TableIntegrityFailure(c, reason),
                ..
            }) => {
                assert_eq!(c, commitment);
                assert!(
                    reason.contains("got 12 of 16 bytes") && reason.contains("after 2 gates"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("expected TableIntegrityFailure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn evaluation_session_v6_reuses_buffer_and_detects_truncation() {
        use ckt_fmtv6::{DecodedBatch, NO_SINK_SLOT, ValidatedChunk};

        let chunk_a = ValidatedChunk::validate_and_new(
            vec![0, 1],
            vec![1, 0],
            vec![2, 2],
            vec![0b11],
            0,
            2,
            2,
            3,
            0,
            NO_SINK_SLOT,
        )
        .unwrap();
        let chunk_b = ValidatedChunk::validate_and_new(
            vec![0, 1],
            vec![1, 2],
            vec![2, 2],
            vec![0b01],
            2,
            2,
            1,
            3,
            0,
            NO_SINK_SLOT,
        )
        .unwrap();
        let batch = Arc::new(DecodedBatch {
            chunks: vec![chunk_a, chunk_b],
            total_gates: 4,
            total_and_gates: 3,
        });

        let commitment = GarblingTableCommitment::from([11u8; 32]);
        // Full 32 bytes for chunk_a, truncated (10 of 16 bytes) for chunk_b.
        let mut data = vec![0xCC; 32];
        data.extend_from_slice(&[0xDD; 10]);
        let reader = StreamCiphertextReader {
            data,
            offset: 0,
            max_read: 64,
        };
        let mut session = evaluation_session_with_reader(commitment, Box::new(reader));

        session
            .process_chunk(&Arc::new(OwnedChunk::from_v6_batch(batch)))
            .await
            .expect("truncated CKT6 slice must record TableIntegrityFailure, not evict");

        match Box::new(session).finish().await {
            HandlerOutcome::Done(ActionCompletion::Evaluator {
                result: EvaluatorActionResult::TableIntegrityFailure(c, reason),
                ..
            }) => {
                assert_eq!(c, commitment);
                assert!(
                    reason.contains("got 10 of 16 bytes") && reason.contains("after 2 gates"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("expected TableIntegrityFailure, got {other:?}"),
        }
    }

    #[test]
    fn try_batch_commitment_sessions_accepts_g3_e3_and_rejects_io_sessions() {
        let make_commitment =
            |tag: u8, is_garbler: bool, scratch_space: u64| -> Box<dyn CircuitSession> {
                let params = DerivedGarblingParams::derive(
                    GarblingSeed::from([tag; 32]),
                    &[],
                    &Share::new(Index::new(1).unwrap(), Scalar::from(tag as u64)),
                    0,
                    scratch_space,
                    1,
                    1,
                )
                .expect("valid params");
                let c = Box::new(CommitmentSession::from_params(
                    params,
                    vec![2],
                    &PeerId::from([tag; 32]),
                    Index::new(1).unwrap(),
                    is_garbler,
                ));
                if is_garbler {
                    Box::new(GarblerCircuitSession::Commitment(c))
                } else {
                    Box::new(EvaluatorCircuitSession::Commitment(c))
                }
            };

        // 8 homogeneous G3/E3 sessions pack into BatchedCommitmentSession<8>.
        let eight: Vec<_> = (1u8..=8)
            .map(|tag| make_commitment(tag, tag % 2 == 1, 4))
            .collect();
        let batched8 = try_batch_commitment_sessions(eight)
            .ok()
            .expect("8 homogeneous pending commitment sessions must batch");
        assert_eq!(batched8.len(), 8);

        // 4 homogeneous G3/E3 sessions pack into BatchedCommitmentSession<4>.
        let four = vec![
            make_commitment(1, true, 4),
            make_commitment(2, false, 4),
            make_commitment(3, true, 4),
            make_commitment(4, false, 4),
        ];
        let batched4 = try_batch_commitment_sessions(four)
            .ok()
            .expect("4 homogeneous pending commitment sessions must batch");
        assert_eq!(batched4.len(), 4);

        // 2 homogeneous sessions pack into BatchedCommitmentSession<2>.
        let two = vec![make_commitment(5, true, 4), make_commitment(6, false, 4)];
        let batched2 = try_batch_commitment_sessions(two)
            .ok()
            .expect("2 homogeneous pending commitment sessions must batch");
        assert_eq!(batched2.len(), 2);

        // Mismatched scratch_space is rejected with all sessions returned intact.
        let mismatched = vec![make_commitment(7, true, 4), make_commitment(8, true, 5)];
        let returned = try_batch_commitment_sessions(mismatched)
            .err()
            .expect("mismatched scratch_space must not batch");
        assert_eq!(returned.len(), 2);

        // EvaluationSession (E8) is NEVER batched.
        let eval = Box::new(EvaluatorCircuitSession::Evaluation(Box::new(
            evaluation_session(
                GarblingTableCommitment::from([1u8; 32]),
                ScriptedCiphertextReader {
                    fail: false,
                    partial: 0,
                },
            ),
        ))) as Box<dyn CircuitSession>;
        let with_eval = vec![make_commitment(9, true, 3), eval];
        let returned_eval = try_batch_commitment_sessions(with_eval)
            .err()
            .expect("EvaluationSession must never be lockstep-batched");
        assert_eq!(returned_eval.len(), 2);

        // TransferSession (G8) is NEVER batched.
        let mut header = ckt_fmtv5_types::v5::c::HeaderV5c::new();
        header.primary_inputs = 0;
        header.scratch_space = 3;
        header.num_outputs = 1;
        let setup = GarblingSession::begin(
            GarblingSeed::from([10u8; 32]),
            &[],
            &Share::new(Index::new(1).unwrap(), Scalar::from(1u64)),
            &header,
        )
        .expect("valid garbling setup");
        let transfer = Box::new(GarblerCircuitSession::Transfer(Box::new(
            TransferSession::with_outbox_stream(
                setup.session,
                Box::new(ProbeStream {
                    writes: Arc::new(Mutex::new(Vec::new())),
                    reset: Arc::new(AtomicBool::new(false)),
                    stall: false,
                }),
                &PeerId::from([10u8; 32]),
                Index::new(1).unwrap(),
                GarblingSeed::from([10u8; 32]),
                GarblingTableCommitment::from([10u8; 32]),
                vec![2],
                1,
                TRANSFER_OUTBOX_DEPTH,
            ),
        ))) as Box<dyn CircuitSession>;
        let with_transfer = vec![make_commitment(11, true, 3), transfer];
        let returned_transfer = try_batch_commitment_sessions(with_transfer)
            .err()
            .expect("TransferSession must never be lockstep-batched");
        assert_eq!(returned_transfer.len(), 2);
    }

    #[tokio::test]
    async fn batched_commitment_finish_handles_invalid_outputs_without_panicking() {
        let make_lane = |tag: u8, output_wires: Vec<u32>| -> Box<dyn CircuitSession> {
            let params = DerivedGarblingParams::derive(
                GarblingSeed::from([tag; 32]),
                &[],
                &Share::new(Index::new(1).unwrap(), Scalar::from(tag as u64)),
                0,
                4,
                1,
                1,
            )
            .expect("valid params");
            Box::new(CommitmentSession::from_params(
                params,
                output_wires,
                &PeerId::from([tag; 32]),
                Index::new(1).unwrap(),
                true,
            ))
        };

        // Lane 0 has valid output wire [2]; lane 1 has empty outputs [] (must return Retry, never
        // panic).
        let batched =
            try_batch_commitment_sessions(vec![make_lane(1, vec![2]), make_lane(2, vec![])])
                .ok()
                .expect("pack 2 lanes");
        let outcomes = batched.finish().await;
        assert_eq!(outcomes.len(), 2);
        assert!(matches!(outcomes[0], HandlerOutcome::Done(_)));
        assert!(matches!(outcomes[1], HandlerOutcome::Retry));
    }
}
