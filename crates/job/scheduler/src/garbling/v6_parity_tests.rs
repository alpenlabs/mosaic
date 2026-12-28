use std::{
    collections::HashMap,
    fs::File,
    future::Future,
    io::Write,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bitvec::vec::BitVec;
use ckt_fmtv5_types::v5::c::{
    ALIGNMENT, BLOCK_SIZE, Block, GATES_PER_BLOCK, HEADER_SIZE, HeaderV5c, OUTPUT_ENTRY_SIZE,
    padded_size,
};
use ckt_fmtv6::{
    CircuitMetadataV6, DEFAULT_ZSTD_LEVEL, GadgetCall, GadgetDef, NO_SINK_SLOT, WireBinding,
    WriterV6,
};
use ckt_gobble::{
    Engine, InputTranslationMaterial,
    traits::{
        EvaluationInstanceConfig, ExecutionInstance as ExecutionInstanceTrait,
        ExecutionInstanceConfig, GobbleEngine,
    },
    translate_input,
};
use mosaic_cac_types::{
    GarblingSeed, GarblingTableCommitment, WideLabelWireShares,
    state_machine::{
        evaluator::{ActionId as EvaluatorActionId, ActionResult as EvaluatorActionResult},
        garbler::{
            ActionId as GarblerActionId, ActionResult as GarblerActionResult, GarblingMetadata,
        },
    },
};
use mosaic_job_api::{
    ActionCompletion, BatchedCircuitSession, CircuitAction, CircuitError, CircuitSession,
    CreateSessionFuture, HandlerOutcome, PendingCircuitJob, Priority, SessionFactory,
};
use mosaic_job_executors::{
    CircuitMetadata,
    circuit_sessions::{
        CommitmentSession, EvaluationSession, EvaluatorCircuitSession, GarblerCircuitSession,
        try_batch_commitment_sessions,
    },
    garbling::{DerivedGarblingParams, GarblingSession, compute_commitment, hash_garbling_params},
};
use mosaic_net_svc_api::PeerId;
use mosaic_storage_api::table_store::{TableMetadata, TableReader};
use mosaic_vs3::{Index, Scalar, Share};

use super::*;

const PRIMARY_INPUTS: u64 = 16; // 2 input bytes
const N_INPUT_BYTES: usize = 2;
const SCRATCH_SPACE: u64 = 64;
const OUTPUT_WIRE: u32 = 60;
const VK_HASH: [u8; 32] = [0x99u8; 32];

fn run_monoio<F, R>(future: F) -> R
where
    F: Future<Output = R> + 'static,
{
    monoio::RuntimeBuilder::<monoio::FusionDriver>::new()
        .enable_timer()
        .build()
        .expect("build monoio runtime")
        .block_on(future)
}

struct TempFile(PathBuf);

impl TempFile {
    fn new(stem: &str, ext: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "mosaic-v6-parity-{stem}-{}-{id}.{ext}",
            std::process::id()
        ));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Gate tuple `(in1, in2, out, is_and)`.
type GateSpec = (u32, u32, u32, bool);

/// Build a non-trivial circuit with 16 primary inputs (wires 2..18), 1 output
/// wire (60), and both flat gates and 12 repeated gadget instances so the
/// exact same gate sequence can be written as `.v5c`, flat `.v6`, and
/// `GDGT` `.v6`.
struct ParityCircuit {
    flat_gates: Vec<GateSpec>,
    gadget: GadgetDef,
    preamble: Vec<GateSpec>,
    calls: Vec<GadgetCall>,
    epilogue: Vec<GateSpec>,
}

impl ParityCircuit {
    fn build() -> Self {
        // Gadget: 4 inputs (local 2..6), 2 outputs (local 6..8), 2 internal
        // scratch slots (local 8..10) => local_scratch_space = 10.
        // 6 gates exercising AND, XOR, constant wires 0/1, and in-place reuse:
        //   0: 8 = 2 AND 3
        //   1: 9 = 4 XOR 5
        //   2: 8 = 8 XOR 1     (in-place XOR with const 1)
        //   3: 6 = 8 AND 9
        //   4: 9 = 2 XOR 4
        //   5: 7 = 9 AND 6
        let gadget = GadgetDef::new(
            4,
            2,
            10,
            vec![2, 4, 8, 8, 2, 9],
            vec![3, 5, 1, 9, 4, 6],
            vec![8, 9, 8, 6, 9, 7],
            vec![0b0010_1001], // gates 0, 3, 5 are AND
        )
        .expect("valid gadget");

        // Preamble: mix inputs into wires 18..26
        let preamble: Vec<GateSpec> = vec![
            (2, 10, 18, true),
            (3, 11, 19, false),
            (4, 12, 20, true),
            (5, 13, 21, false),
            (6, 14, 22, true),
            (7, 15, 23, false),
            (8, 16, 24, true),
            (9, 17, 25, false),
            (18, 19, 26, true),
            (20, 21, 27, false),
            (22, 23, 28, true),
            (24, 25, 29, false),
        ];

        // 12 prototype calls alternating Span and Scatter wire bindings,
        // writing outputs into 30..54 and using internal scratch base 54..56.
        let mut calls = Vec::new();
        for round in 0..12u32 {
            let out_base = 30 + round * 2;
            let inputs = if round % 2 == 0 {
                let start = 2 + (round % 12);
                vec![WireBinding::Span { start, len: 4 }]
            } else {
                vec![WireBinding::Scatter(vec![
                    18 + (round % 8),
                    26 + (round % 4),
                    2 + ((round * 3) % 16),
                    1,
                ])]
            };
            let outputs = if round % 3 == 0 {
                vec![WireBinding::Scatter(vec![out_base, out_base + 1])]
            } else {
                vec![WireBinding::Span {
                    start: out_base,
                    len: 2,
                }]
            };
            calls.push(GadgetCall {
                gadget_idx: 0,
                local_scratch_base: 54,
                inputs,
                outputs,
            });
        }

        // Epilogue: fold wires 30..54 down to OUTPUT_WIRE (60).
        let mut epilogue: Vec<GateSpec> = Vec::new();
        epilogue.push((30, 31, 56, true));
        for w in 32..54u32 {
            let is_and = w % 3 == 0;
            epilogue.push((56, w, 56, is_and));
        }
        // Final mixing with primary inputs 2 and 3 so changing input bit 0
        // predictably flips output polarity.
        epilogue.push((56, 2, 57, false));
        epilogue.push((57, 3, 58, true));
        epilogue.push((58, 2, OUTPUT_WIRE, false));

        // Expand exact flat gate stream matching preamble + calls + epilogue.
        let mut flat_gates = preamble.clone();
        for call in &calls {
            let mut in_wires = Vec::new();
            for b in &call.inputs {
                match b {
                    WireBinding::Span { start, len } => {
                        for k in 0..(*len as u32) {
                            in_wires.push(start + k);
                        }
                    }
                    WireBinding::Scatter(ws) => in_wires.extend_from_slice(ws),
                    WireBinding::ConstBits { bit_len, bits } => {
                        for k in 0..usize::from(*bit_len) {
                            let bit = (bits[k / 8] >> (k % 8)) & 1;
                            in_wires.push(u32::from(bit));
                        }
                    }
                }
            }
            let mut out_wires = Vec::new();
            for b in &call.outputs {
                match b {
                    WireBinding::Span { start, len } => {
                        for k in 0..(*len as u32) {
                            out_wires.push(start + k);
                        }
                    }
                    WireBinding::Scatter(ws) => out_wires.extend_from_slice(ws),
                    WireBinding::ConstBits { .. } => {
                        unreachable!("ConstBits cannot bind mutable gadget outputs")
                    }
                }
            }
            let mut slot_map = vec![0u32; gadget.local_scratch_space as usize];
            slot_map[0] = 0;
            slot_map[1] = 1;
            slot_map[2..6].copy_from_slice(&in_wires);
            slot_map[6..8].copy_from_slice(&out_wires);
            slot_map[8] = call.local_scratch_base;
            slot_map[9] = call.local_scratch_base + 1;

            for i in 0..gadget.in1.len() {
                let is_and = ((gadget.types[i >> 3] >> (i & 7)) & 1) != 0;
                flat_gates.push((
                    slot_map[gadget.in1[i] as usize],
                    slot_map[gadget.in2[i] as usize],
                    slot_map[gadget.out[i] as usize],
                    is_and,
                ));
            }
        }
        flat_gates.extend_from_slice(&epilogue);

        Self {
            flat_gates,
            gadget,
            preamble,
            calls,
            epilogue,
        }
    }

    fn build_v5c_block(&self) -> Box<Block> {
        // SAFETY: `Block` is a fixed-size POD struct of `[Gate; N]` + `[u8; M]`,
        // where all-zero bits are a valid initialized representation.
        let mut block: Box<Block> = Box::new(unsafe { std::mem::zeroed() });
        assert!(self.flat_gates.len() <= GATES_PER_BLOCK);
        for (i, &(in1, in2, out, is_and)) in self.flat_gates.iter().enumerate() {
            block.gates[i].in1 = in1;
            block.gates[i].in2 = in2;
            block.gates[i].out = out;
            if is_and {
                block.types[i / 8] |= 1 << (i % 8);
            }
        }
        block
    }

    fn write_v5c(&self, path: &Path) {
        let and_gates = self.flat_gates.iter().filter(|g| g.3).count() as u64;
        let xor_gates = self.flat_gates.len() as u64 - and_gates;

        let mut header = HeaderV5c::new();
        header.primary_inputs = PRIMARY_INPUTS;
        header.xor_gates = xor_gates;
        header.and_gates = and_gates;
        header.scratch_space = SCRATCH_SPACE;
        header.num_outputs = 1;
        header.memo = VK_HASH;

        let outputs_padded = padded_size(OUTPUT_ENTRY_SIZE);
        let num_blocks = header.total_blocks() as usize;
        assert_eq!(num_blocks, 1, "test circuit fits inside 1 v5c block");

        let mut buf = vec![0u8; ALIGNMENT + outputs_padded + num_blocks * BLOCK_SIZE];
        buf[..HEADER_SIZE].copy_from_slice(&header.to_bytes());
        buf[ALIGNMENT..ALIGNMENT + 4].copy_from_slice(&OUTPUT_WIRE.to_le_bytes());

        let block = self.build_v5c_block();

        let block_start = ALIGNMENT + outputs_padded;
        // SAFETY: `Block` is a repr(C) fixed-size 256 KiB POD struct matching v5c's on-disk layout.
        let block_bytes = unsafe {
            std::slice::from_raw_parts((&*block as *const Block).cast::<u8>(), BLOCK_SIZE)
        };
        buf[block_start..block_start + BLOCK_SIZE].copy_from_slice(block_bytes);

        let mut file = File::create(path).expect("create v5c");
        file.write_all(&buf).expect("write v5c");
        file.sync_all().expect("sync v5c");
    }

    fn write_v6_flat(&self, path: &Path) {
        let mut w = WriterV6::create(path, PRIMARY_INPUTS, VK_HASH, DEFAULT_ZSTD_LEVEL)
            .expect("create flat v6");
        // Small chunk size forces multi-chunk decoding across parallel workers.
        w.set_chunk_gates(17).expect("set chunk gates");
        for &(in1, in2, out, is_and) in &self.flat_gates {
            w.write_gate(in1, in2, out, is_and).expect("write gate");
        }
        w.finalize(SCRATCH_SPACE, NO_SINK_SLOT, &[OUTPUT_WIRE])
            .expect("finalize flat v6");
    }

    fn write_v6_gdgt(&self, path: &Path) {
        let mut w = WriterV6::create(path, PRIMARY_INPUTS, VK_HASH, DEFAULT_ZSTD_LEVEL)
            .expect("create gdgt v6");
        w.set_chunk_gates(17).expect("set chunk gates");
        let idx = w
            .register_gadget(self.gadget.clone())
            .expect("register gadget");
        assert_eq!(idx, 0);

        for &(in1, in2, out, is_and) in &self.preamble {
            w.write_gate(in1, in2, out, is_and).expect("write preamble");
        }
        for call in &self.calls {
            w.write_gadget_call(call.clone())
                .expect("write gadget call");
        }
        for &(in1, in2, out, is_and) in &self.epilogue {
            w.write_gate(in1, in2, out, is_and).expect("write epilogue");
        }
        w.finalize(SCRATCH_SPACE, NO_SINK_SLOT, &[OUTPUT_WIRE])
            .expect("finalize gdgt v6");
    }

    fn eval_cleartext(&self, input_bytes: [u8; N_INPUT_BYTES]) -> bool {
        let mut bits = BitVec::with_capacity(PRIMARY_INPUTS as usize);
        for b in input_bytes {
            for bit_pos in 0..8 {
                bits.push(((b >> bit_pos) & 1) == 1);
            }
        }
        let mut exec = Engine::new().new_execution_instance(ExecutionInstanceConfig {
            scratch_space: SCRATCH_SPACE as u32,
            input_values: &bits,
        });
        for &(in1, in2, out, is_and) in &self.flat_gates {
            if is_and {
                exec.feed_and_gate(in1 as usize, in2 as usize, out as usize);
            } else {
                exec.feed_xor_gate(in1 as usize, in2 as usize, out as usize);
            }
        }
        let mut out_val = [false];
        exec.get_values(&[OUTPUT_WIRE as u64], &mut out_val);
        out_val[0]
    }
}

fn deterministic_input_shares(tag: u8, index: Index) -> Vec<WideLabelWireShares> {
    (0..N_INPUT_BYTES)
        .map(|wire| {
            let shares: Vec<Share> = (0..256u64)
                .map(|val| {
                    let s = Scalar::from((tag as u64) * 100_003 + (wire as u64) * 1_009 + val + 7);
                    Share::new(index, s)
                })
                .collect();
            WideLabelWireShares::from_vec(shares)
        })
        .collect()
}

struct CommitmentSpec {
    peer_id: PeerId,
    index: Index,
    seed: GarblingSeed,
    is_garbler: bool,
    input_shares: Vec<WideLabelWireShares>,
    output_share: Share,
}

struct ParityCommitmentFactory {
    metadata: Arc<CircuitMetadata>,
    specs: HashMap<(PeerId, Index), Arc<CommitmentSpec>>,
    lockstep_width: usize,
    batch_calls: Arc<AtomicUsize>,
    batched_lanes_total: Arc<AtomicUsize>,
}

impl SessionFactory for ParityCommitmentFactory {
    fn create_session<'a>(&'a self, job: &'a PendingCircuitJob) -> CreateSessionFuture<'a> {
        let metadata = Arc::clone(&self.metadata);
        let (index, is_garbler) = match job.action {
            CircuitAction::GarblerCommitment { index, .. } => (index, true),
            CircuitAction::EvaluatorCommitment { index, .. } => (index, false),
            _ => panic!("ParityCommitmentFactory only handles G3/E3"),
        };
        let spec = Arc::clone(
            self.specs
                .get(&(job.peer_id, index))
                .expect("spec registered for job"),
        );

        Box::pin(async move {
            let params = DerivedGarblingParams::derive(
                spec.seed,
                &spec.input_shares,
                &spec.output_share,
                metadata.primary_inputs(),
                metadata.scratch_space(),
                metadata.total_gates(),
                metadata.outputs().len(),
            )?;
            let session = Box::new(CommitmentSession::from_params(
                params,
                metadata.outputs().to_vec(),
                &spec.peer_id,
                spec.index,
                is_garbler,
            ));
            let boxed: Box<dyn CircuitSession> = if is_garbler {
                Box::new(GarblerCircuitSession::Commitment(session))
            } else {
                Box::new(EvaluatorCircuitSession::Commitment(session))
            };
            Ok(boxed)
        })
    }

    fn preferred_lockstep_width(&self) -> usize {
        self.lockstep_width
    }

    fn try_batch_compute_sessions(
        &self,
        sessions: Vec<Box<dyn CircuitSession>>,
    ) -> Result<Box<dyn BatchedCircuitSession>, Vec<Box<dyn CircuitSession>>> {
        if self.lockstep_width < 2 {
            return Err(sessions);
        }
        let width = sessions.len();
        let res = try_batch_commitment_sessions(sessions);
        if res.is_ok() {
            self.batch_calls.fetch_add(1, Ordering::SeqCst);
            self.batched_lanes_total.fetch_add(width, Ordering::SeqCst);
        }
        res
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RecordedCommitment {
    Garbler(GarblingTableCommitment, GarblingMetadata),
    Evaluator(GarblingTableCommitment),
}

fn run_commitment_pass(
    circuit_path: &Path,
    specs: &[Arc<CommitmentSpec>],
    lockstep_width: usize,
) -> (HashMap<(PeerId, Index), RecordedCommitment>, usize, usize) {
    let metadata = Arc::new(CircuitMetadata::load(circuit_path).expect("load circuit metadata"));
    let mut spec_map = HashMap::new();
    for s in specs {
        spec_map.insert((s.peer_id, s.index), Arc::clone(s));
    }

    let batch_calls = Arc::new(AtomicUsize::new(0));
    let batched_lanes_total = Arc::new(AtomicUsize::new(0));
    let factory = Arc::new(ParityCommitmentFactory {
        metadata,
        specs: spec_map,
        lockstep_width,
        batch_calls: Arc::clone(&batch_calls),
        batched_lanes_total: Arc::clone(&batched_lanes_total),
    });

    let (completion_tx, completion_rx) = kanal::bounded_async(specs.len() + 4);
    let (fault_tx, fault_rx) = kanal::bounded_async(4);

    let config = GarblingConfig {
        // 1 worker so all 4 (or 2) compute sessions land on one worker and pack
        // into a single lockstep batch when `allow_batching` is true.
        worker_threads: 1,
        max_concurrent_compute: specs.len(),
        max_concurrent_io: 4,
        circuit_path: circuit_path.to_path_buf(),
        batch_timeout: Duration::from_secs(5),
        chunk_timeout: Duration::from_secs(30),
        chunk_stall_strikes: 1,
    };

    let specs_clone: Vec<Arc<CommitmentSpec>> = specs.to_vec();
    let expected = specs.len();

    let results = run_monoio(async move {
        let mut results = HashMap::new();
        let mut coord = GarblingCoordinator::new(config, factory, completion_tx, fault_tx);
        for spec in &specs_clone {
            let action = if spec.is_garbler {
                CircuitAction::GarblerCommitment {
                    index: spec.index,
                    seed: spec.seed,
                }
            } else {
                CircuitAction::EvaluatorCommitment {
                    index: spec.index,
                    seed: spec.seed,
                }
            };
            coord
                .submit(PendingCircuitJob::new(
                    spec.peer_id,
                    action,
                    Priority::Normal,
                ))
                .await;
        }

        for _ in 0..expected {
            let completion = monoio::time::timeout(Duration::from_secs(30), completion_rx.recv())
                .await
                .expect("timed out waiting for commitment completion")
                .expect("completion channel closed");
            match completion.completion {
                ActionCompletion::Garbler {
                    id: GarblerActionId::GenerateTableCommitment(idx),
                    result: GarblerActionResult::TableCommitmentGenerated(r_idx, comm, meta),
                } => {
                    assert_eq!(idx, r_idx);
                    results.insert(
                        (completion.peer_id, idx),
                        RecordedCommitment::Garbler(comm, meta),
                    );
                }
                ActionCompletion::Evaluator {
                    id: EvaluatorActionId::GenerateTableCommitment(idx),
                    result: EvaluatorActionResult::TableCommitmentGenerated(r_idx, comm),
                } => {
                    assert_eq!(idx, r_idx);
                    results.insert(
                        (completion.peer_id, idx),
                        RecordedCommitment::Evaluator(comm),
                    );
                }
                other => panic!("unexpected completion: {other:?}"),
            }
        }

        coord.shutdown();
        assert!(
            !matches!(fault_rx.try_recv(), Ok(Some(_))),
            "no scheduler faults expected"
        );
        results
    });

    (
        results,
        batch_calls.load(Ordering::SeqCst),
        batched_lanes_total.load(Ordering::SeqCst),
    )
}

#[derive(Debug)]
struct MemTableError;

impl std::fmt::Display for MemTableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("in-memory table reader error")
    }
}

impl std::error::Error for MemTableError {}

struct MemTableReader {
    ciphertexts: Vec<u8>,
    offset: usize,
    translation: Vec<u8>,
    metadata: TableMetadata,
}

impl TableReader for MemTableReader {
    type Error = MemTableError;

    async fn read_translation(&mut self) -> Result<Vec<u8>, Self::Error> {
        Ok(self.translation.clone())
    }

    async fn metadata(&mut self) -> Result<TableMetadata, Self::Error> {
        Ok(self.metadata)
    }

    async fn read_ciphertext(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let remaining = self.ciphertexts.len().saturating_sub(self.offset);
        let n = remaining.min(buf.len()).min(37); // force multi-read assembly
        buf[..n].copy_from_slice(&self.ciphertexts[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

struct ParityEvalFactory {
    metadata: Arc<CircuitMetadata>,
    ciphertexts: Vec<u8>,
    translation_bytes: Vec<u8>,
    finish_meta: GarblingMetadata,
    input_shares: Vec<WideLabelWireShares>,
    input_bytes: [u8; N_INPUT_BYTES],
    batch_calls: Arc<AtomicUsize>,
}

impl SessionFactory for ParityEvalFactory {
    fn create_session<'a>(&'a self, job: &'a PendingCircuitJob) -> CreateSessionFuture<'a> {
        let (index, commitment) = match job.action {
            CircuitAction::EvaluatorEvaluation { index, commitment } => (index, commitment),
            _ => panic!("ParityEvalFactory only handles E8"),
        };
        let peer_id = job.peer_id;
        let metadata = Arc::clone(&self.metadata);
        let ciphertexts = self.ciphertexts.clone();
        let translation_bytes = self.translation_bytes.clone();
        let finish_meta = self.finish_meta;
        let input_shares = self.input_shares.clone();
        let input_bytes = self.input_bytes;

        Box::pin(async move {
            // Parse translation tables (256 × 8 × 16 bytes per wire).
            let bytes_per_wire = 256 * 8 * 16;
            let mut tables: Vec<InputTranslationMaterial> = Vec::with_capacity(N_INPUT_BYTES);
            for w in 0..N_INPUT_BYTES {
                let slice = &translation_bytes[w * bytes_per_wire..(w + 1) * bytes_per_wire];
                let mut mat: InputTranslationMaterial =
                    [[ckt_gobble::Ciphertext::default(); 8]; 256];
                for (row, mat_row) in mat.iter_mut().enumerate() {
                    for (bit, cell) in mat_row.iter_mut().enumerate() {
                        let off = (row * 8 + bit) * 16;
                        let ct: [u8; 16] = slice[off..off + 16].try_into().unwrap();
                        *cell = ckt_gobble::Ciphertext::from(ct);
                    }
                }
                tables.push(mat);
            }

            // Translate selected byte labels into bit labels.
            let mut bit_labels = Vec::with_capacity(PRIMARY_INPUTS as usize);
            let mut bit_values = BitVec::with_capacity(PRIMARY_INPUTS as usize);
            for w in 0..N_INPUT_BYTES {
                let byte_val = input_bytes[w];
                let selected_byte_label = input_shares[w][byte_val as usize].truncate();
                let translated =
                    translate_input(w as u64, selected_byte_label, byte_val, tables[w]);
                for (bit_pos, lbl) in translated.iter().enumerate() {
                    bit_values.push(((byte_val >> bit_pos) & 1) == 1);
                    bit_labels.push((*lbl).into());
                }
            }

            let eval_instance = Engine::new().new_evaluation_instance(EvaluationInstanceConfig {
                scratch_space: metadata.scratch_space() as u32,
                selected_primary_input_labels: &bit_labels,
                selected_primary_input_values: &bit_values,
                aes128_key: finish_meta.aes128_key,
                public_s: finish_meta.public_s,
                constant_zero_label: finish_meta.constant_zero_label,
                constant_one_label: finish_meta.constant_one_label,
            });

            let reader = MemTableReader {
                ciphertexts,
                offset: 0,
                translation: translation_bytes,
                metadata: TableMetadata {
                    output_label_ct: finish_meta.output_label_ct,
                    aes_key: finish_meta.aes128_key,
                    public_s: finish_meta.public_s,
                },
            };

            let session = EvaluationSession::with_table_reader(
                eval_instance,
                reader,
                &peer_id,
                index,
                commitment,
                metadata.outputs().to_vec(),
                finish_meta.output_label_ct.into(),
                metadata.total_gates(),
            );
            Ok(
                Box::new(EvaluatorCircuitSession::Evaluation(Box::new(session)))
                    as Box<dyn CircuitSession>,
            )
        })
    }

    fn try_batch_compute_sessions(
        &self,
        sessions: Vec<Box<dyn CircuitSession>>,
    ) -> Result<Box<dyn BatchedCircuitSession>, Vec<Box<dyn CircuitSession>>> {
        self.batch_calls.fetch_add(1, Ordering::SeqCst);
        try_batch_commitment_sessions(sessions)
    }
}

fn run_eval_pass(
    circuit_path: &Path,
    ciphertexts: &[u8],
    translation_bytes: &[u8],
    finish_meta: &GarblingMetadata,
    commitment: GarblingTableCommitment,
    input_shares: &[WideLabelWireShares],
    input_bytes: [u8; N_INPUT_BYTES],
) -> (Option<Share>, usize) {
    let metadata = Arc::new(CircuitMetadata::load(circuit_path).expect("load eval metadata"));
    let batch_calls = Arc::new(AtomicUsize::new(0));
    let factory = Arc::new(ParityEvalFactory {
        metadata,
        ciphertexts: ciphertexts.to_vec(),
        translation_bytes: translation_bytes.to_vec(),
        finish_meta: *finish_meta,
        input_shares: input_shares.to_vec(),
        input_bytes,
        batch_calls: Arc::clone(&batch_calls),
    });

    let (completion_tx, completion_rx) = kanal::bounded_async(4);
    let (fault_tx, fault_rx) = kanal::bounded_async(4);
    let config = GarblingConfig {
        worker_threads: 1,
        max_concurrent_compute: 4,
        max_concurrent_io: 2,
        circuit_path: circuit_path.to_path_buf(),
        batch_timeout: Duration::from_millis(50),
        chunk_timeout: Duration::from_secs(30),
        chunk_stall_strikes: 1,
    };

    let out_share = run_monoio(async move {
        let mut out_share: Option<Option<Share>> = None;
        let mut coord = GarblingCoordinator::new(config, factory, completion_tx, fault_tx);
        // Submit 2 identical-class E8 jobs (different indices) to prove I/O
        // passes never invoke lockstep compute batching.
        for idx_num in [1usize, 2usize] {
            let idx = Index::new(idx_num).unwrap();
            coord
                .submit(PendingCircuitJob::new(
                    PeerId::from([idx_num as u8; 32]),
                    CircuitAction::EvaluatorEvaluation {
                        index: idx,
                        commitment,
                    },
                    Priority::Critical,
                ))
                .await;
        }

        for _ in 0..2 {
            let completion = monoio::time::timeout(Duration::from_secs(30), completion_rx.recv())
                .await
                .expect("timed out waiting for eval completion")
                .expect("completion channel closed");
            match completion.completion {
                ActionCompletion::Evaluator {
                    id: EvaluatorActionId::EvaluateGarblingTable(idx),
                    result: EvaluatorActionResult::TableEvaluationResult(c, share),
                } => {
                    assert_eq!(c, commitment);
                    if idx == Index::new(1).unwrap() {
                        out_share = Some(share);
                    }
                }
                other => panic!("unexpected eval completion: {other:?}"),
            }
        }

        coord.shutdown();
        assert!(
            !matches!(fault_rx.try_recv(), Ok(Some(_))),
            "no scheduler faults expected"
        );
        out_share
    });

    (
        out_share.expect("received evaluation result"),
        batch_calls.load(Ordering::SeqCst),
    )
}

#[test]
fn end_to_end_v5c_v6_flat_gdgt_lockstep_commitment_and_eval_parity() {
    let circuit = ParityCircuit::build();

    let v5c_file = TempFile::new("circuit", "v5c");
    let v6_flat_file = TempFile::new("flat", "v6");
    let v6_gdgt_file = TempFile::new("gdgt", "v6");

    circuit.write_v5c(v5c_file.path());
    circuit.write_v6_flat(v6_flat_file.path());
    circuit.write_v6_gdgt(v6_gdgt_file.path());

    // Sanity check metadata parity across all three files.
    let m_v5 = CircuitMetadata::load(v5c_file.path()).expect("v5c meta");
    let m_flat = CircuitMetadata::load(v6_flat_file.path()).expect("flat v6 meta");
    let m_gdgt = CircuitMetadata::load(v6_gdgt_file.path()).expect("gdgt v6 meta");
    assert!(!m_v5.is_v6());
    assert!(m_flat.is_v6());
    assert!(m_gdgt.is_v6());
    assert_eq!(m_flat.circuit_semantic_id(), m_gdgt.circuit_semantic_id());
    assert_eq!(m_v5.total_gates(), m_flat.total_gates());
    assert_eq!(m_v5.and_gates(), m_gdgt.and_gates());

    // 8 heterogeneous G3/E3 compute sessions with distinct seeds and shares
    // (using distinct peer IDs so circuit indices stay within reduced-circuits bounds).
    let specs: Vec<Arc<CommitmentSpec>> = (1u8..=8u8)
        .map(|i| {
            let index = Index::new(1).unwrap();
            Arc::new(CommitmentSpec {
                peer_id: PeerId::from([i; 32]),
                index,
                seed: GarblingSeed::from([i.wrapping_mul(17); 32]),
                is_garbler: i % 2 == 1, // 4 G3 + 4 E3 in the same Compute pass
                input_shares: deterministic_input_shares(i, index),
                output_share: Share::new(index, Scalar::from(10_000u64 + i as u64)),
            })
        })
        .collect();

    // Standalone passes (lockstep_width = 1): v5c, flat CKT v6, GDGT CKT v6.
    let (v5_single, bc0, _) = run_commitment_pass(v5c_file.path(), &specs, 1);
    let (flat_single, bc1, _) = run_commitment_pass(v6_flat_file.path(), &specs, 1);
    let (gdgt_single, bc2, _) = run_commitment_pass(v6_gdgt_file.path(), &specs, 1);
    assert_eq!((bc0, bc1, bc2), (0, 0, 0));

    // 8-wide lockstep passes (BatchedCommitmentSession<8>): v5c, flat CKT v6, GDGT CKT v6.
    let (v5_lock8, bc_v5_8, lanes_v5_8) = run_commitment_pass(v5c_file.path(), &specs, 8);
    let (flat_lock8, bc_flat_8, lanes_flat_8) = run_commitment_pass(v6_flat_file.path(), &specs, 8);
    let (gdgt_lock8, bc_gdgt_8, lanes_gdgt_8) = run_commitment_pass(v6_gdgt_file.path(), &specs, 8);
    assert_eq!(
        (bc_v5_8, lanes_v5_8),
        (1, 8),
        "v5c compute pass must pack 8 sessions into 1 LockstepGarbler<8>"
    );
    assert_eq!(
        (bc_flat_8, lanes_flat_8),
        (1, 8),
        "flat CKT v6 compute pass must pack 8 sessions into 1 LockstepGarbler<8>"
    );
    assert_eq!(
        (bc_gdgt_8, lanes_gdgt_8),
        (1, 8),
        "GDGT CKT v6 compute pass must pack 8 sessions into 1 LockstepGarbler<8>"
    );

    // 4-wide lockstep passes (BatchedCommitmentSession<4>): v5c, flat CKT v6, GDGT CKT v6.
    let (v5_lock4, bc_v5, lanes_v5) = run_commitment_pass(v5c_file.path(), &specs[..4], 4);
    let (flat_lock4, bc_flat, lanes_flat) =
        run_commitment_pass(v6_flat_file.path(), &specs[..4], 4);
    let (gdgt_lock4, bc_gdgt, lanes_gdgt) =
        run_commitment_pass(v6_gdgt_file.path(), &specs[..4], 4);
    assert_eq!(
        (bc_v5, lanes_v5),
        (1, 4),
        "v5c compute pass must pack 4 sessions into 1 LockstepGarbler<4>"
    );
    assert_eq!(
        (bc_flat, lanes_flat),
        (1, 4),
        "flat CKT v6 compute pass must pack 4 sessions into 1 LockstepGarbler<4>"
    );
    assert_eq!(
        (bc_gdgt, lanes_gdgt),
        (1, 4),
        "GDGT CKT v6 compute pass must pack 4 sessions into 1 LockstepGarbler<4>"
    );

    // 2-wide lockstep pass (BatchedCommitmentSession<2>) on GDGT CKT v6.
    let (gdgt_lock2, bc_pair, lanes_pair) =
        run_commitment_pass(v6_gdgt_file.path(), &specs[..2], 2);
    assert_eq!((bc_pair, lanes_pair), (1, 2));

    // Assert 100% bit-exact commitment & metadata parity across ALL representations!
    assert_eq!(v5_single, flat_single);
    assert_eq!(v5_single, gdgt_single);
    assert_eq!(v5_single, v5_lock8);
    assert_eq!(v5_single, flat_lock8);
    assert_eq!(v5_single, gdgt_lock8);
    for s in &specs[..4] {
        let key = (s.peer_id, s.index);
        assert_eq!(v5_lock4.get(&key), v5_single.get(&key));
        assert_eq!(flat_lock4.get(&key), v5_single.get(&key));
        assert_eq!(gdgt_lock4.get(&key), v5_single.get(&key));
    }
    for s in &specs[..2] {
        let key = (s.peer_id, s.index);
        assert_eq!(gdgt_lock2.get(&key), v5_single.get(&key));
    }

    // Now produce a full garbled table for spec[0] and evaluate it through
    // GarblingCoordinator across v5c, flat CKT v6, and GDGT CKT v6.
    let s0 = &specs[0];
    let mut setup =
        GarblingSession::begin_for_metadata(s0.seed, &s0.input_shares, &s0.output_share, &m_flat)
            .expect("valid garbling setup");
    let block = circuit.build_v5c_block();
    let ct_bytes = setup.session.process_block(&block).to_vec();
    let ct_hash = blake3::hash(&ct_bytes);
    let translate_hash = blake3::hash(&setup.translation_bytes);
    let finish = setup
        .session
        .finish(m_flat.outputs())
        .expect("garbling finish");
    let params_hash = hash_garbling_params(
        &finish.aes128_key,
        &finish.public_s,
        &finish.constant_one_label,
        &finish.constant_zero_label,
    );
    let commitment = compute_commitment(
        &ct_hash,
        &translate_hash,
        &finish.output_label_ct,
        &params_hash,
    );
    let finish_meta = GarblingMetadata {
        aes128_key: finish.aes128_key,
        public_s: finish.public_s,
        constant_zero_label: finish.constant_zero_label,
        constant_one_label: finish.constant_one_label,
        output_label_ct: finish.output_label_ct,
    };

    // Verify our direct garble commitment matches the coordinator's commitment bit-for-bit.
    assert_eq!(
        v5_single.get(&(s0.peer_id, s0.index)),
        Some(&RecordedCommitment::Garbler(commitment, finish_meta))
    );

    // Find one input vector evaluating to `false` (recovers output_share) and
    // one evaluating to `true` (yields None).
    let mut false_witness = None;
    let mut true_witness = None;
    for b0 in 0u8..=255 {
        let candidate = [b0, 0x5Au8];
        if circuit.eval_cleartext(candidate) {
            if true_witness.is_none() {
                true_witness = Some(candidate);
            }
        } else if false_witness.is_none() {
            false_witness = Some(candidate);
        }
        if false_witness.is_some() && true_witness.is_some() {
            break;
        }
    }
    let false_witness = false_witness.expect("circuit must have a false-output witness");
    let true_witness = true_witness.expect("circuit must have a true-output witness");

    for (witness, expected_share) in [(false_witness, Some(s0.output_share)), (true_witness, None)]
    {
        for path in [v5c_file.path(), v6_flat_file.path(), v6_gdgt_file.path()] {
            let (got_share, io_batch_calls) = run_eval_pass(
                path,
                &ct_bytes,
                &setup.translation_bytes,
                &finish_meta,
                commitment,
                &s0.input_shares,
                witness,
            );
            assert_eq!(
                io_batch_calls, 0,
                "I/O pass (EvaluationSession) must NEVER invoke try_batch_compute_sessions"
            );
            assert_eq!(
                got_share,
                expected_share,
                "evaluated output share mismatch on {}",
                path.display()
            );
        }
    }
}

#[test]
fn corrupt_ckt6_chunk_hash_fails_closed_in_coordinator() {
    let circuit = ParityCircuit::build();
    let v6_file = TempFile::new("corrupt-chunk", "v6");
    circuit.write_v6_flat(v6_file.path());

    // Locate the second CHKS chunk so chunk 0 succeeds and chunk 1 fails
    // mid-pass on `chunk_blake3_128` verification while `container_checksum`
    // remains valid at `ReaderV6::open`.
    let meta = CircuitMetadataV6::open(v6_file.path()).expect("open clean v6");
    assert!(
        meta.chunk_index().len() >= 2,
        "test circuit must span >= 2 CKT6 chunks"
    );
    let target_chunk = meta.chunk_index()[1];
    let corrupt_offset = (meta.chks_offset() + target_chunk.byte_offset) as usize;
    drop(meta);

    let mut raw = std::fs::read(v6_file.path()).expect("read v6");
    raw[corrupt_offset] ^= 0x80;
    std::fs::write(v6_file.path(), &raw).expect("write tampered v6");

    // Confirm metadata open still passes (tail sections + container_checksum intact),
    // proving the mid-pass chunk digest check catches the corruption.
    assert!(CircuitMetadataV6::open(v6_file.path()).is_ok());

    struct LifecycleProbe {
        aborts: Arc<AtomicUsize>,
        finishes: Arc<AtomicUsize>,
    }

    impl CircuitSession for LifecycleProbe {
        fn process_chunk(
            &mut self,
            _chunk: &Arc<OwnedChunk>,
        ) -> Pin<Box<dyn Future<Output = Result<(), CircuitError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }

        fn abort(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async move {
                self.aborts.fetch_add(1, Ordering::SeqCst);
            })
        }

        fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = HandlerOutcome> + Send>> {
            Box::pin(async move {
                self.finishes.fetch_add(1, Ordering::SeqCst);
                HandlerOutcome::Done(ActionCompletion::Garbler {
                    id: GarblerActionId::SendCommitMsgHeader,
                    result: GarblerActionResult::CommitMsgHeaderAcked,
                })
            })
        }
    }

    struct ProbeFactory;
    impl SessionFactory for ProbeFactory {
        fn create_session<'a>(&'a self, _job: &'a PendingCircuitJob) -> CreateSessionFuture<'a> {
            unreachable!("not called directly in run_pass")
        }
    }

    run_monoio(async move {
        let (fault_tx, _fault_rx) = kanal::bounded_async(4);
        let mut workers = vec![
            WorkerHandle::spawn(0, Duration::from_secs(5), 1, fault_tx.clone()),
            WorkerHandle::spawn(1, Duration::from_secs(5), 1, fault_tx.clone()),
        ];

        let aborts = Arc::new(AtomicUsize::new(0));
        let finishes = Arc::new(AtomicUsize::new(0));

        let job0 = PendingCircuitJob::new(
            PeerId::from([41u8; 32]),
            CircuitAction::GarblerCommitment {
                index: Index::new(1).unwrap(),
                seed: GarblingSeed::from([1u8; 32]),
            },
            Priority::Normal,
        );
        let job1 = PendingCircuitJob::new(
            PeerId::from([42u8; 32]),
            CircuitAction::GarblerCommitment {
                index: Index::new(2).unwrap(),
                seed: GarblingSeed::from([2u8; 32]),
            },
            Priority::Normal,
        );
        let sessions = vec![
            ActiveSession {
                peer_id: job0.peer_id,
                job: job0.clone(),
                session: Box::new(LifecycleProbe {
                    aborts: Arc::clone(&aborts),
                    finishes: Arc::clone(&finishes),
                }),
            },
            ActiveSession {
                peer_id: job1.peer_id,
                job: job1.clone(),
                session: Box::new(LifecycleProbe {
                    aborts: Arc::clone(&aborts),
                    finishes: Arc::clone(&finishes),
                }),
            },
        ];

        let (completion_tx, completion_rx) = kanal::bounded_async(4);
        let mut pending_retry = Vec::new();

        run_pass(
            &GarblingConfig {
                worker_threads: 2,
                max_concurrent_compute: 16,
                max_concurrent_io: 8,
                circuit_path: v6_file.path().to_path_buf(),
                batch_timeout: Duration::from_millis(10),
                chunk_timeout: Duration::from_secs(5),
                chunk_stall_strikes: 1,
            },
            &ProbeFactory,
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

        assert_eq!(
            aborts.load(Ordering::SeqCst),
            2,
            "corrupt CKT6 chunk hash must abort all active sessions"
        );
        assert_eq!(
            finishes.load(Ordering::SeqCst),
            0,
            "corrupt CKT6 chunk hash must NEVER invoke FinishPass"
        );
        assert!(
            completion_rx.try_recv().unwrap().is_none(),
            "no completions may be emitted after CKT6 chunk hash failure"
        );
        assert_eq!(
            pending_retry.len(),
            2,
            "all aborted sessions must be requeued for retry"
        );
    });
}
