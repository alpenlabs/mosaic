//! Action executor implementations for the Mosaic job scheduler.
//!
//! Provides [`MosaicExecutor`], the concrete implementation of the
//! `JobExecutor` trait defined in `mosaic-job-api`.
//!
//! This crate provides [`MosaicExecutor`], the concrete implementation of the
//! `JobExecutor` trait. The scheduler is generic over `JobExecutor` and has
//! no compile-time dependency on the execution logic in this crate.
//!
//! # Modules
//!
//! - [`garbler`] / [`evaluator`] — per-role action execution.
//! - [`garbling`] — reusable [`GarblingSession`](garbling::GarblingSession) for circuit garbling
//!   (shared by commitment and transfer actions).
//! - [`polynomial_cache`] — bounded cache for polynomial data during setup.

use std::{
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::Arc,
};

pub mod circuit_sessions;
pub mod evaluator;
pub mod garbler;
pub mod garbling;
pub mod polynomial_cache;
pub mod progress;

use ckt_fmtv5_types::v5::c::{
    ALIGNMENT, BLOCK_SIZE, HEADER_SIZE, HeaderV5c, OUTPUT_ENTRY_SIZE, padded_size,
};
use ckt_fmtv6::{CircuitMetadataV6, MAGIC as V6_MAGIC, V6Error};
use mosaic_cac_types::state_machine::{evaluator::StateRead as _, garbler::StateRead as _};
use mosaic_job_api::{
    BatchedCircuitSession, CircuitError, CircuitSession, ExecuteEvaluatorJob, ExecuteGarblerJob,
    HandlerOutcome,
};
use mosaic_net_svc_api::PeerId;
use mosaic_storage_api::{StorageProvider, TableStore};
use mosaic_vs3::Index;

use crate::polynomial_cache::PolynomialCache;

const V5C_MAGIC: [u8; 4] = *b"Zk2u";

/// Immutable circuit metadata and output wire IDs cached across sessions.
///
/// Auto-detects `CKT v6` (`"ckt-Zk2u"`) and legacy `v5c` (`"Zk2u"`) circuit
/// files from the leading magic bytes. Loading metadata directly from the
/// circuit file avoids allocating streaming buffers or spawning background
/// reader threads on every session creation.
#[derive(Debug, Clone)]
pub struct CircuitMetadata {
    inner: CircuitMetadataInner,
}

#[derive(Debug, Clone)]
enum CircuitMetadataInner {
    V5c {
        header: HeaderV5c,
        outputs: Vec<u32>,
    },
    V6(CircuitMetadataV6),
}

fn v6_error_to_io(err: V6Error) -> io::Error {
    match err {
        V6Error::Io(io_err) => io_err,
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

impl CircuitMetadata {
    /// Load and validate circuit metadata (header/meta and outputs) from `path`.
    ///
    /// Auto-detects the circuit format from its leading 8 bytes:
    /// - `"ckt-Zk2u"`: opens and validates the v6 container via [`CircuitMetadataV6::open`].
    /// - `"Zk2u"` (first 4 bytes): performs full `v5c` header, output-address, and gate-region
    ///   structural checks without spawning a reader thread.
    pub fn load(path: &Path) -> io::Result<Self> {
        let mut f = std::fs::File::open(path)?;
        let mut magic = [0u8; 8];
        f.read_exact(&mut magic)?;

        if magic == V6_MAGIC {
            drop(f);
            let v6 = CircuitMetadataV6::open(path).map_err(v6_error_to_io)?;
            Ok(Self {
                inner: CircuitMetadataInner::V6(v6),
            })
        } else if magic[..4] == V5C_MAGIC {
            f.seek(SeekFrom::Start(0))?;
            Self::load_v5c(&mut f)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unrecognized circuit file magic: {magic:?}"),
            ))
        }
    }

    fn load_v5c(f: &mut std::fs::File) -> io::Result<Self> {
        let mut hdr_bytes = [0u8; HEADER_SIZE];
        f.read_exact(&mut hdr_bytes)?;
        let header = HeaderV5c::from_bytes(&hdr_bytes)?;
        header
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let file_size = f.metadata()?.len();
        let outputs_offset = ALIGNMENT as u64;
        let outputs_bytes_len = usize::try_from(header.num_outputs)
            .ok()
            .and_then(|n| n.checked_mul(OUTPUT_ENTRY_SIZE))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "outputs length overflow"))?;

        let outputs_end = outputs_offset
            .checked_add(outputs_bytes_len as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "outputs end overflow"))?;
        if outputs_end > file_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file truncated before outputs end",
            ));
        }

        let outputs_padded_size = padded_size(outputs_bytes_len) as u64;
        let gate_region_start =
            outputs_offset
                .checked_add(outputs_padded_size)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "gate region offset overflow")
                })?;
        let gate_region_bytes = file_size.checked_sub(gate_region_start).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "file truncated before outputs boundary",
            )
        })?;
        if !gate_region_bytes.is_multiple_of(BLOCK_SIZE as u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gate region size is not a multiple of 256 KiB",
            ));
        }
        let expected_gate_region_bytes = header
            .try_total_blocks()
            .and_then(|blocks| blocks.checked_mul(BLOCK_SIZE as u64))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected gate region size overflow",
                )
            })?;
        if gate_region_bytes != expected_gate_region_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "gate region size mismatch: got {gate_region_bytes} bytes, expected \
                     {expected_gate_region_bytes} bytes ({} blocks of {BLOCK_SIZE} bytes)",
                    header.total_blocks()
                ),
            ));
        }

        f.seek(SeekFrom::Start(outputs_offset))?;
        let mut outputs_raw = vec![0u8; outputs_bytes_len];
        if outputs_bytes_len > 0 {
            f.read_exact(&mut outputs_raw)?;
        }

        let mut outputs = Vec::with_capacity(outputs_bytes_len / OUTPUT_ENTRY_SIZE);
        let (chunks, remainder) = outputs_raw.as_chunks::<OUTPUT_ENTRY_SIZE>();
        debug_assert!(remainder.is_empty());
        for (i, chunk) in chunks.iter().enumerate() {
            let addr = u32::from_le_bytes(*chunk);
            if addr as u64 >= header.scratch_space {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "output {i} address {addr} exceeds scratch_space {}",
                        header.scratch_space
                    ),
                ));
            }
            outputs.push(addr);
        }

        Ok(Self {
            inner: CircuitMetadataInner::V5c { header, outputs },
        })
    }

    /// Return the total gate count (`xor_gates + and_gates`).
    pub fn total_gates(&self) -> u64 {
        match &self.inner {
            CircuitMetadataInner::V5c { header, .. } => header.total_gates(),
            CircuitMetadataInner::V6(meta) => meta
                .meta()
                .total_gates()
                .expect("CircuitMetadataV6 validated total_gates at open"),
        }
    }

    /// Return the total XOR gate count.
    pub fn xor_gates(&self) -> u64 {
        match &self.inner {
            CircuitMetadataInner::V5c { header, .. } => header.xor_gates,
            CircuitMetadataInner::V6(meta) => meta.meta().xor_gates,
        }
    }

    /// Return the total AND gate count.
    pub fn and_gates(&self) -> u64 {
        match &self.inner {
            CircuitMetadataInner::V5c { header, .. } => header.and_gates,
            CircuitMetadataInner::V6(meta) => meta.meta().and_gates,
        }
    }

    /// Return the number of primary input bit wires.
    pub fn primary_inputs(&self) -> u64 {
        match &self.inner {
            CircuitMetadataInner::V5c { header, .. } => header.primary_inputs,
            CircuitMetadataInner::V6(meta) => meta.meta().primary_inputs,
        }
    }

    /// Return the wire working-space size required to execute or garble the circuit.
    pub fn scratch_space(&self) -> u64 {
        match &self.inner {
            CircuitMetadataInner::V5c { header, .. } => header.scratch_space,
            CircuitMetadataInner::V6(meta) => meta.meta().scratch_space,
        }
    }

    /// Return the circuit output wire addresses.
    pub fn outputs(&self) -> &[u32] {
        match &self.inner {
            CircuitMetadataInner::V5c { outputs, .. } => outputs,
            CircuitMetadataInner::V6(meta) => meta.outputs(),
        }
    }

    /// Return the verifying-key hash (or circuit memo) recorded in the container.
    pub fn vk_hash(&self) -> [u8; 32] {
        match &self.inner {
            CircuitMetadataInner::V5c { header, .. } => header.memo,
            CircuitMetadataInner::V6(meta) => meta.meta().vk_hash,
        }
    }

    /// Return `true` when loaded from a `CKT6` container, or `false` for `v5c`.
    pub fn is_v6(&self) -> bool {
        matches!(self.inner, CircuitMetadataInner::V6(_))
    }

    /// Return the representation-invariant `circuit_semantic_id` for `CKT6` files,
    /// or `None` for legacy `v5c` files.
    pub fn circuit_semantic_id(&self) -> Option<[u8; 32]> {
        match &self.inner {
            CircuitMetadataInner::V5c { .. } => None,
            CircuitMetadataInner::V6(meta) => Some(meta.meta().circuit_semantic_id),
        }
    }

    /// Return the underlying `v5c` header if loaded from a `v5c` file.
    pub fn header_v5c(&self) -> Option<&HeaderV5c> {
        match &self.inner {
            CircuitMetadataInner::V5c { header, .. } => Some(header),
            CircuitMetadataInner::V6(_) => None,
        }
    }

    /// Return the underlying [`CircuitMetadataV6`] if loaded from a `CKT6` file.
    pub fn metadata_v6(&self) -> Option<&CircuitMetadataV6> {
        match &self.inner {
            CircuitMetadataInner::V5c { .. } => None,
            CircuitMetadataInner::V6(meta) => Some(meta),
        }
    }

    /// Return the exact ciphertext byte length for one garbling table
    /// (`and_gates * 16`).
    pub fn expected_table_ciphertext_bytes(&self) -> Result<usize, CircuitError> {
        usize::try_from(self.and_gates())
            .map_err(|_| CircuitError::SetupFailed("and gate count does not fit in usize".into()))?
            .checked_mul(16)
            .ok_or_else(|| CircuitError::SetupFailed("ciphertext byte count overflow".into()))
    }
}

/// Concrete executor for Mosaic job actions.
///
/// Holds all resources needed by action executors: network client, polynomial
/// cache, and a [`StorageProvider`] for reading state machine data.
///
/// Generic over [`StorageProvider`] for SM state access and [`TableStore`]
/// for garbling table persistence.
pub struct MosaicExecutor<SP: StorageProvider, TS: TableStore> {
    /// Typed network client for protocol message sends and acks.
    pub net_client: mosaic_net_client::NetClient,
    /// Polynomial cache for garbler setup (generate-once, read-many-times).
    pub polynomial_cache: PolynomialCache,
    /// Per-peer storage provider for reading state machine data.
    pub storage: SP,
    /// Persistent storage for garbling tables (ciphertexts, translation, metadata).
    pub table_store: TS,
    /// Path to the v5c circuit file used for garbling and evaluation.
    pub circuit_path: PathBuf,
    /// Outbox depth for transfer sessions, in garbled chunks. The default
    /// is 8. To change it, use [`Self::with_transfer_outbox_depth`].
    pub transfer_outbox_depth: usize,
    /// Cached immutable circuit metadata (header + output wire IDs), loaded
    /// once from `circuit_path` or supplied via [`Self::with_circuit_metadata`].
    circuit_metadata: parking_lot::Mutex<Option<Arc<CircuitMetadata>>>,
}

impl<SP: StorageProvider, TS: TableStore> MosaicExecutor<SP, TS> {
    /// Create a new executor with default polynomial cache size.
    pub fn new(
        net_client: mosaic_net_client::NetClient,
        storage: SP,
        table_store: TS,
        circuit_path: PathBuf,
    ) -> Self {
        Self {
            net_client,
            polynomial_cache: PolynomialCache::new(4),
            storage,
            table_store,
            circuit_path,
            transfer_outbox_depth: crate::circuit_sessions::TRANSFER_OUTBOX_DEPTH,
            circuit_metadata: parking_lot::Mutex::new(None),
        }
    }

    /// Create a new executor with a custom polynomial cache size.
    pub fn with_cache_size(
        net_client: mosaic_net_client::NetClient,
        storage: SP,
        table_store: TS,
        circuit_path: PathBuf,
        max_cache_entries: usize,
    ) -> Self {
        Self {
            net_client,
            polynomial_cache: PolynomialCache::new(max_cache_entries),
            storage,
            table_store,
            circuit_path,
            transfer_outbox_depth: crate::circuit_sessions::TRANSFER_OUTBOX_DEPTH,
            circuit_metadata: parking_lot::Mutex::new(None),
        }
    }

    /// Pre-populate the cached circuit metadata so session setup never touches
    /// the filesystem to read the circuit header or outputs.
    pub fn with_circuit_metadata(self, metadata: Arc<CircuitMetadata>) -> Self {
        *self.circuit_metadata.lock() = Some(metadata);
        self
    }

    /// Override the transfer outbox depth (default: 8 garbled chunks).
    pub fn with_transfer_outbox_depth(mut self, depth: usize) -> Self {
        self.transfer_outbox_depth = depth;
        self
    }

    /// Return the cached [`CircuitMetadata`], loading it once from
    /// [`Self::circuit_path`] on a dedicated OS thread if not yet cached.
    pub(crate) async fn circuit_metadata(&self) -> Result<Arc<CircuitMetadata>, CircuitError> {
        load_or_get_circuit_metadata(&self.circuit_metadata, &self.circuit_path).await
    }

    async fn expected_table_ciphertext_bytes(&self) -> Result<usize, CircuitError> {
        self.circuit_metadata()
            .await?
            .expected_table_ciphertext_bytes()
    }
}

async fn load_or_get_circuit_metadata(
    cache: &parking_lot::Mutex<Option<Arc<CircuitMetadata>>>,
    circuit_path: &Path,
) -> Result<Arc<CircuitMetadata>, CircuitError> {
    if let Some(metadata) = cache.lock().as_ref() {
        return Ok(Arc::clone(metadata));
    }

    // Loading metadata performs synchronous file I/O. Run it on a
    // dedicated OS thread so it cannot stall the calling runtime
    // (workers run on a thread-per-core monoio, where blocking I/O
    // halts every cooperatively-scheduled task on that thread).
    let path = circuit_path.to_path_buf();
    let (tx, rx) = kanal::bounded_async(1);
    std::thread::Builder::new()
        .name("mosaic-circuit-metadata".to_string())
        .spawn(move || {
            let result = CircuitMetadata::load(&path).map_err(|e| match e.kind() {
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
                    CircuitError::SetupFailed(format!("circuit open: {e}"))
                }
                _ => CircuitError::TransientFailure(format!("circuit open: {e}")),
            });
            let _ = tx.to_sync().send(result);
        })
        .map_err(|e| {
            CircuitError::TransientFailure(format!(
                "failed to spawn circuit metadata loader thread: {e}"
            ))
        })?;
    let loaded = rx.recv().await.map_err(|_| {
        CircuitError::TransientFailure("circuit metadata loader thread exited".into())
    })??;

    // Cache only verified metadata so transient I/O errors never poison later retries.
    let mut cached = cache.lock();
    Ok(Arc::clone(cached.get_or_insert_with(|| Arc::new(loaded))))
}

impl<SP: StorageProvider, TS: TableStore> std::fmt::Debug for MosaicExecutor<SP, TS> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MosaicExecutor").finish_non_exhaustive()
    }
}

impl<SP: StorageProvider, TS: TableStore> ExecuteGarblerJob for MosaicExecutor<SP, TS> {
    type Session = circuit_sessions::GarblerCircuitSession;

    fn generate_polynomial_commitments(
        &self,
        _peer_id: &PeerId,
        seed: mosaic_cac_types::Seed,
        wire: mosaic_cac_types::state_machine::garbler::Wire,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        garbler::handle_generate_polynomial_commitments(self, seed, wire)
    }

    fn generate_shares(
        &self,
        _peer_id: &PeerId,
        seed: mosaic_cac_types::Seed,
        index: mosaic_vs3::Index,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        garbler::handle_generate_shares(self, seed, index)
    }

    fn send_commit_msg_header(
        &self,
        peer_id: &PeerId,
        header: &mosaic_cac_types::CommitMsgHeader,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        garbler::handle_send_commit_msg_header(self, peer_id, header)
    }

    fn send_commit_msg_chunk(
        &self,
        peer_id: &PeerId,
        wire_idx: u16,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        garbler::handle_send_commit_msg_chunk(self, peer_id, wire_idx)
    }

    fn send_challenge_response_header(
        &self,
        peer_id: &PeerId,
        header: &mosaic_cac_types::ChallengeResponseMsgHeader,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        garbler::handle_send_challenge_response_header(self, peer_id, header)
    }

    fn send_challenge_response_chunk(
        &self,
        peer_id: &PeerId,
        index: &Index,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        garbler::handle_send_challenge_response_chunk(self, peer_id, index)
    }

    fn deposit_verify_adaptors(
        &self,
        peer_id: &PeerId,
        deposit_id: mosaic_cac_types::DepositId,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        garbler::handle_verify_adaptors(self, peer_id, deposit_id)
    }

    fn complete_adaptor_signatures(
        &self,
        peer_id: &PeerId,
        deposit_id: mosaic_cac_types::DepositId,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        garbler::handle_complete_adaptor_signatures(self, peer_id, deposit_id)
    }

    fn begin_table_commitment(
        &self,
        peer_id: &PeerId,
        index: mosaic_vs3::Index,
        seed: mosaic_cac_types::GarblingSeed,
    ) -> impl Future<Output = Result<Self::Session, CircuitError>> + Send {
        let peer_id = *peer_id;
        async move {
            let garb_state = self
                .storage
                .garbler_state(&peer_id)
                .await
                .map_err(|_| CircuitError::StorageUnavailable)?;

            // Idempotency guard: skip the (expensive) garbling pass for
            // circuits the STF has already recorded, and drop stragglers
            // whose step has advanced or aborted. Shares persist across
            // step advances, so without this a stale job would run the
            // full pass only for its completion to be discarded.
            let root_state = garb_state
                .get_root_state()
                .await
                .ok()
                .flatten()
                .ok_or(CircuitError::StorageUnavailable)?;

            garbler::resolve_pending_garbler_commitment(&root_state.step, index)?;

            let input_shares = garb_state
                .get_input_shares_for_circuit(&index)
                .await
                .ok()
                .flatten()
                .ok_or(CircuitError::StorageUnavailable)?;
            let output_share = garb_state
                .get_output_share_for_circuit(&index)
                .await
                .ok()
                .flatten()
                .ok_or(CircuitError::StorageUnavailable)?;

            let metadata = self.circuit_metadata().await?;
            let outputs = metadata.outputs().to_vec();

            let params = garbling::DerivedGarblingParams::derive(
                seed,
                input_shares.as_ref(),
                &output_share,
                metadata.primary_inputs(),
                metadata.scratch_space(),
                metadata.total_gates(),
                outputs.len(),
            )?;

            Ok(circuit_sessions::GarblerCircuitSession::Commitment(
                Box::new(circuit_sessions::CommitmentSession::from_params(
                    params, outputs, &peer_id, index, true,
                )),
            ))
        }
    }

    fn begin_table_transfer(
        &self,
        peer_id: &PeerId,
        seed: mosaic_cac_types::GarblingSeed,
    ) -> impl Future<Output = Result<Self::Session, CircuitError>> + Send {
        let peer_id = *peer_id;
        async move {
            let session = garbler::setup_transfer_session(self, &peer_id, seed).await?;
            Ok(circuit_sessions::GarblerCircuitSession::Transfer(Box::new(
                session,
            )))
        }
    }

    fn preferred_lockstep_width(&self) -> usize {
        ckt_gobble::preferred_lockstep_width()
    }

    fn try_batch_compute_sessions(
        &self,
        sessions: Vec<Box<dyn CircuitSession>>,
    ) -> Result<Box<dyn BatchedCircuitSession>, Vec<Box<dyn CircuitSession>>> {
        circuit_sessions::try_batch_commitment_sessions(sessions)
    }
}

impl<SP: StorageProvider, TS: TableStore> ExecuteEvaluatorJob for MosaicExecutor<SP, TS> {
    type Session = circuit_sessions::EvaluatorCircuitSession;

    fn send_challenge_msg(
        &self,
        peer_id: &PeerId,
        msg: &mosaic_cac_types::ChallengeMsg,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        evaluator::handle_send_challenge_msg(self, peer_id, msg)
    }

    fn verify_opened_input_shares(
        &self,
        peer_id: &PeerId,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        evaluator::handle_verify_opened_input_shares(self, peer_id)
    }

    fn send_table_transfer_receipt(
        &self,
        peer_id: &PeerId,
        msg: &mosaic_cac_types::TableTransferReceiptMsg,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        evaluator::handle_send_table_transfer_receipt(self, peer_id, msg)
    }

    fn generate_deposit_adaptors(
        &self,
        peer_id: &PeerId,
        deposit_id: mosaic_cac_types::DepositId,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        evaluator::handle_generate_deposit_adaptors(self, peer_id, deposit_id)
    }

    fn generate_withdrawal_adaptors_chunk(
        &self,
        peer_id: &PeerId,
        deposit_id: mosaic_cac_types::DepositId,
        chunk_idx: &mosaic_cac_types::state_machine::evaluator::ChunkIndex,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        evaluator::handle_generate_withdrawal_adaptors_chunk(self, peer_id, deposit_id, chunk_idx)
    }

    fn deposit_send_adaptor_msg_chunk(
        &self,
        peer_id: &PeerId,
        deposit_id: mosaic_cac_types::DepositId,
        chunk: &mosaic_cac_types::AdaptorMsgChunk,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        evaluator::handle_send_adaptor_msg_chunk(self, peer_id, deposit_id, chunk)
    }

    fn begin_table_commitment(
        &self,
        peer_id: &PeerId,
        index: mosaic_vs3::Index,
        seed: mosaic_cac_types::GarblingSeed,
    ) -> impl Future<Output = Result<Self::Session, CircuitError>> + Send {
        let peer_id = *peer_id;
        async move {
            let eval_state = self
                .storage
                .evaluator_state(&peer_id)
                .await
                .map_err(|_| CircuitError::StorageUnavailable)?;

            // Idempotency guard: skip the (expensive) re-garbling pass for
            // circuits the STF has already recorded as verified, and drop
            // stragglers whose step has advanced or aborted.
            let root_state = eval_state
                .get_root_state()
                .await
                .ok()
                .flatten()
                .ok_or(CircuitError::StorageUnavailable)?;

            evaluator::resolve_pending_evaluator_commitment(&root_state.step, index)?;

            let challenge_indices = eval_state
                .get_challenge_indices()
                .await
                .ok()
                .flatten()
                .ok_or(CircuitError::StorageUnavailable)?;
            let opened_output_shares = eval_state
                .get_opened_output_shares()
                .await
                .ok()
                .flatten()
                .ok_or(CircuitError::StorageUnavailable)?;
            let opened_input_shares =
                evaluator::load_opened_input_shares(&self.storage, &peer_id, &challenge_indices)
                    .await?;
            let pos = challenge_indices.iter().position(|ci| *ci == index).ok_or(
                CircuitError::SetupFailed("index not in challenge indices".into()),
            )?;

            let output_share = &opened_output_shares[pos];

            let metadata = self.circuit_metadata().await?;
            let outputs = metadata.outputs().to_vec();

            let params = garbling::DerivedGarblingParams::derive(
                seed,
                opened_input_shares[pos].as_ref(),
                output_share,
                metadata.primary_inputs(),
                metadata.scratch_space(),
                metadata.total_gates(),
                outputs.len(),
            )?;

            Ok(circuit_sessions::EvaluatorCircuitSession::Commitment(
                Box::new(circuit_sessions::CommitmentSession::from_params(
                    params, outputs, &peer_id, index, false,
                )),
            ))
        }
    }

    fn receive_garbling_table(
        &self,
        peer_id: &PeerId,
        commitment: mosaic_cac_types::GarblingTableCommitment,
    ) -> impl Future<Output = HandlerOutcome> + Send {
        evaluator::handle_receive_garbling_table(self, peer_id, commitment)
    }

    fn begin_evaluation(
        &self,
        peer_id: &PeerId,
        index: mosaic_vs3::Index,
        commitment: mosaic_cac_types::GarblingTableCommitment,
    ) -> impl Future<Output = Result<Self::Session, CircuitError>> + Send {
        let peer_id = *peer_id;
        async move {
            let session =
                evaluator::setup_evaluation_session(self, &peer_id, index, commitment).await?;
            Ok(circuit_sessions::EvaluatorCircuitSession::Evaluation(
                Box::new(session),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        sync::atomic::{AtomicU64, Ordering},
    };

    use ckt_fmtv5_types::v5::c::{HeaderV5c, ReaderV5c};

    use super::*;

    struct TempCircuitFile(PathBuf);

    impl TempCircuitFile {
        fn new(bytes: &[u8]) -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "mosaic-circuit-metadata-test-{}-{id}.v5c",
                std::process::id()
            ));
            let mut file = std::fs::File::create(&path).expect("create temp circuit file");
            file.write_all(bytes).expect("write temp circuit file");
            file.sync_all().expect("sync temp circuit file");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempCircuitFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn build_valid_v5c_bytes(outputs: &[u32], and_gates: u64, xor_gates: u64) -> Vec<u8> {
        let mut header = HeaderV5c::new();
        header.primary_inputs = 8;
        header.xor_gates = xor_gates;
        header.and_gates = and_gates;
        header.scratch_space = 32;
        header.num_outputs = outputs.len() as u64;

        let outputs_len = outputs.len() * OUTPUT_ENTRY_SIZE;
        let outputs_padded = padded_size(outputs_len);
        let num_blocks = header.total_blocks() as usize;
        let total_size = ALIGNMENT + outputs_padded + num_blocks * BLOCK_SIZE;

        let mut buf = vec![0u8; total_size];
        buf[..HEADER_SIZE].copy_from_slice(&header.to_bytes());
        for (i, &out) in outputs.iter().enumerate() {
            let offset = ALIGNMENT + i * OUTPUT_ENTRY_SIZE;
            buf[offset..offset + OUTPUT_ENTRY_SIZE].copy_from_slice(&out.to_le_bytes());
        }
        buf
    }

    #[test]
    fn circuit_metadata_matches_reader_v5c_open() {
        let bytes = build_valid_v5c_bytes(&[10, 11], 5, 3);
        let temp = TempCircuitFile::new(&bytes);

        let metadata = CircuitMetadata::load(temp.path()).expect("load metadata");
        let reader = ReaderV5c::open(temp.path()).expect("open reader");

        assert!(!metadata.is_v6());
        assert_eq!(metadata.circuit_semantic_id(), None);
        assert_eq!(metadata.xor_gates(), reader.header().xor_gates);
        assert_eq!(metadata.and_gates(), reader.header().and_gates);
        assert_eq!(metadata.total_gates(), reader.header().total_gates());
        assert_eq!(metadata.primary_inputs(), reader.header().primary_inputs);
        assert_eq!(metadata.scratch_space(), reader.header().scratch_space);
        assert_eq!(metadata.vk_hash(), reader.header().memo);
        assert_eq!(metadata.outputs(), reader.outputs());
        assert_eq!(metadata.expected_table_ciphertext_bytes().unwrap(), 5 * 16);
    }

    #[test]
    fn circuit_metadata_rejects_out_of_bounds_output_address() {
        // scratch_space is 32, so output address 32 is out of bounds.
        let bytes = build_valid_v5c_bytes(&[32], 1, 0);
        let temp = TempCircuitFile::new(&bytes);

        let err = CircuitMetadata::load(temp.path()).expect_err("OOB output must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds scratch_space"));
    }

    #[test]
    fn circuit_metadata_rejects_truncated_gate_region() {
        let mut bytes = build_valid_v5c_bytes(&[10], 1, 0);
        bytes.pop();
        let temp = TempCircuitFile::new(&bytes);

        let err = CircuitMetadata::load(temp.path()).expect_err("unaligned gate region must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("multiple of 256 KiB"));
    }

    #[test]
    fn circuit_metadata_rejects_gate_region_block_count_mismatch() {
        // Missing an entire 256 KiB block: still aligned to BLOCK_SIZE, but
        // shorter than header.total_blocks() * BLOCK_SIZE.
        let valid = build_valid_v5c_bytes(&[10], 1, 0);
        let short = &valid[..valid.len() - BLOCK_SIZE];
        let short_file = TempCircuitFile::new(short);
        let err = CircuitMetadata::load(short_file.path())
            .expect_err("gate region missing whole block must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("gate region size mismatch"),
            "unexpected error: {err}"
        );

        // Extra trailing 256 KiB block: still aligned to BLOCK_SIZE, but
        // longer than header.total_blocks() * BLOCK_SIZE.
        let mut extra = valid;
        extra.extend(std::iter::repeat_n(0u8, BLOCK_SIZE));
        let extra_file = TempCircuitFile::new(&extra);
        let err = CircuitMetadata::load(extra_file.path())
            .expect_err("gate region with trailing whole block must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("gate region size mismatch"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn circuit_metadata_cache_does_not_poison_on_transient_io_error() {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "mosaic-circuit-metadata-retry-{}-{id}.v5c",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        let cache = parking_lot::Mutex::new(None);

        // First load hits a missing file (transient I/O error) and must not
        // poison the cache.
        let err = load_or_get_circuit_metadata(&cache, &path)
            .await
            .expect_err("missing circuit file must fail");
        assert!(
            matches!(err, CircuitError::TransientFailure(_)),
            "expected TransientFailure on missing file, got {err:?}"
        );
        assert!(cache.lock().is_none(), "failed load must leave cache empty");

        // Once the file appears, retrying must succeed and populate the cache.
        let bytes = build_valid_v5c_bytes(&[9], 3, 1);
        {
            let mut file = std::fs::File::create(&path).expect("create circuit file");
            file.write_all(&bytes).expect("write circuit file");
            file.sync_all().expect("sync circuit file");
        }
        let first = load_or_get_circuit_metadata(&cache, &path)
            .await
            .expect("retry after file becomes readable must succeed");
        let _ = std::fs::remove_file(&path);
        assert!(!path.exists());

        // Subsequent calls reuse the cached Arc without re-reading disk.
        let second = load_or_get_circuit_metadata(&cache, &path)
            .await
            .expect("cached lookup must succeed");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(second.outputs(), &[9]);
        assert_eq!(second.and_gates(), 3);
    }

    #[tokio::test]
    async fn circuit_metadata_cache_loads_once_and_reuses_arc() {
        let bytes = build_valid_v5c_bytes(&[7], 4, 2);
        let temp = TempCircuitFile::new(&bytes);
        let path = temp.path().to_path_buf();
        let cache = parking_lot::Mutex::new(None);

        let first = load_or_get_circuit_metadata(&cache, &path)
            .await
            .expect("first load");
        // Remove the underlying file; subsequent lookups must hit the cache.
        drop(temp);
        assert!(!path.exists());

        let second = load_or_get_circuit_metadata(&cache, &path)
            .await
            .expect("cached lookup must succeed without re-reading disk");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(second.outputs(), &[7]);
        assert_eq!(second.and_gates(), 4);
    }

    #[test]
    fn circuit_metadata_loads_v6_flat_and_gdgt_and_matches_v5c() {
        use ckt_fmtv6::{
            DEFAULT_ZSTD_LEVEL, GadgetCall, GadgetDef, NO_SINK_SLOT, WireBinding, WriterV6,
        };

        // 8 primary inputs (wires 2..10), 1 output wire (13), scratch_space = 16.
        // Repeated 2-gate subcircuit: t = in1 AND in2; out = t XOR in3.
        // Instance 1: in=(2,3,4), tmp=10, out=11
        // Instance 2: in=(5,6,7), tmp=10, out=12
        // Final gate: 13 = 11 AND 12
        let flat_gates: &[(u32, u32, u32, bool)] = &[
            (2, 3, 10, true),
            (10, 4, 11, false),
            (5, 6, 10, true),
            (10, 7, 12, false),
            (11, 12, 13, true),
        ];
        let vk_hash = [0xABu8; 32];
        let outputs = [13u32];

        // 1. Write v5c reference
        let mut header = HeaderV5c::new();
        header.primary_inputs = 8;
        header.xor_gates = 2;
        header.and_gates = 3;
        header.scratch_space = 16;
        header.num_outputs = 1;
        header.memo = vk_hash;
        let outputs_padded = padded_size(OUTPUT_ENTRY_SIZE);
        let mut v5c_bytes = vec![0u8; ALIGNMENT + outputs_padded + BLOCK_SIZE];
        v5c_bytes[..HEADER_SIZE].copy_from_slice(&header.to_bytes());
        v5c_bytes[ALIGNMENT..ALIGNMENT + 4].copy_from_slice(&outputs[0].to_le_bytes());
        let v5c_file = TempCircuitFile::new(&v5c_bytes);

        // 2. Write flat CKT v6
        let flat_path =
            std::env::temp_dir().join(format!("mosaic-meta-v6-flat-{}.v6", std::process::id()));
        {
            let mut w = WriterV6::create(&flat_path, 8, vk_hash, DEFAULT_ZSTD_LEVEL).unwrap();
            for &(a, b, o, is_and) in flat_gates {
                w.write_gate(a, b, o, is_and).unwrap();
            }
            w.finalize(16, NO_SINK_SLOT, &outputs).unwrap();
        }

        // 3. Write GDGT CKT v6 for the exact same gate stream
        let gdgt_path =
            std::env::temp_dir().join(format!("mosaic-meta-v6-gdgt-{}.v6", std::process::id()));
        {
            // Local slots: 0=const0, 1=const1, 2..5=inputs(3), 5=output(1), 6=tmp(1)
            let gadget =
                GadgetDef::new(3, 1, 7, vec![2, 6], vec![3, 4], vec![6, 5], vec![0b01]).unwrap();
            let mut w = WriterV6::create(&gdgt_path, 8, vk_hash, DEFAULT_ZSTD_LEVEL).unwrap();
            let gadget_idx = w.register_gadget(gadget).unwrap();
            w.write_gadget_call(GadgetCall {
                gadget_idx,
                local_scratch_base: 10,
                inputs: vec![WireBinding::Span { start: 2, len: 3 }],
                outputs: vec![WireBinding::Span { start: 11, len: 1 }],
            })
            .unwrap();
            w.write_gadget_call(GadgetCall {
                gadget_idx,
                local_scratch_base: 10,
                inputs: vec![WireBinding::Span { start: 5, len: 3 }],
                outputs: vec![WireBinding::Span { start: 12, len: 1 }],
            })
            .unwrap();
            w.write_gate(11, 12, 13, true).unwrap();
            w.finalize(16, NO_SINK_SLOT, &outputs).unwrap();
        }

        let m_v5 = CircuitMetadata::load(v5c_file.path()).expect("load v5c");
        let m_flat = CircuitMetadata::load(&flat_path).expect("load flat v6");
        let m_gdgt = CircuitMetadata::load(&gdgt_path).expect("load gdgt v6");

        let _ = std::fs::remove_file(&flat_path);
        let _ = std::fs::remove_file(&gdgt_path);

        assert!(!m_v5.is_v6());
        assert!(m_flat.is_v6());
        assert!(m_gdgt.is_v6());
        assert!(m_v5.circuit_semantic_id().is_none());
        assert!(m_flat.circuit_semantic_id().is_some());
        assert_eq!(
            m_flat.circuit_semantic_id(),
            m_gdgt.circuit_semantic_id(),
            "flat and GDGT representations of the same circuit must share circuit_semantic_id"
        );
        assert!(m_flat.metadata_v6().unwrap().gadget_table().is_none());
        assert_eq!(
            m_gdgt
                .metadata_v6()
                .unwrap()
                .gadget_table()
                .expect("GDGT table present")
                .len(),
            1
        );
        assert!(
            m_gdgt
                .metadata_v6()
                .unwrap()
                .chunk_index()
                .iter()
                .any(|c| matches!(c.kind(), Ok(ckt_fmtv6::ChunkKind::GadgetCalls)))
        );

        for m in [&m_flat, &m_gdgt] {
            assert_eq!(m.total_gates(), m_v5.total_gates());
            assert_eq!(m.xor_gates(), m_v5.xor_gates());
            assert_eq!(m.and_gates(), m_v5.and_gates());
            assert_eq!(m.primary_inputs(), m_v5.primary_inputs());
            assert_eq!(m.scratch_space(), m_v5.scratch_space());
            assert_eq!(m.outputs(), m_v5.outputs());
            assert_eq!(m.vk_hash(), m_v5.vk_hash());
            assert_eq!(
                m.expected_table_ciphertext_bytes().unwrap(),
                m_v5.expected_table_ciphertext_bytes().unwrap()
            );
        }
    }

    #[test]
    fn circuit_metadata_rejects_unknown_magic_and_corrupt_v6_footer() {
        use ckt_fmtv6::{DEFAULT_ZSTD_LEVEL, NO_SINK_SLOT, WriterV6};

        let bad_magic = TempCircuitFile::new(b"BAD!0000");
        let err = CircuitMetadata::load(bad_magic.path()).expect_err("bad magic must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let v6_path =
            std::env::temp_dir().join(format!("mosaic-meta-v6-corrupt-{}.v6", std::process::id()));
        {
            let mut w = WriterV6::create(&v6_path, 2, [0u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
            w.write_gate(2, 3, 4, true).unwrap();
            w.finalize(5, NO_SINK_SLOT, &[4]).unwrap();
        }
        let mut bytes = std::fs::read(&v6_path).unwrap();
        // Flip a byte in the trailing 32-byte container_checksum.
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&v6_path, &bytes).unwrap();

        let err = CircuitMetadata::load(&v6_path).expect_err("corrupt v6 checksum must fail");
        let _ = std::fs::remove_file(&v6_path);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
