//! Garbling core — a reusable [`GarblingSession`] that drives circuit garbling
//! block-by-block, yielding ciphertext data for the caller to hash, stream, or
//! store as needed.
//!
//! # Design
//!
//! The session separates garbling logic from I/O:
//!
//! ```text
//! let setup = GarblingSession::begin(seed, shares, output_share, &header);
//! // setup.translation_bytes — caller hashes, sends, or stores
//!
//! let mut session = setup.session;
//! for each block from the circuit reader {
//!     let ct_bytes = session.process_block(block);
//!     // ct_bytes — caller hashes, sends, or stores
//! }
//!
//! let finish = session.finish(&output_wire_ids);
//! // finish.output_label_ct, finish.aes128_key, finish.public_s
//! ```
//!
//! This serves:
//! - **G3/E3** (`GenerateTableCommitment`): caller hashes everything with blake3.
//! - **G8** (`TransferGarblingTable`): caller streams everything to the network.
//!
//! # Commitment Format
//!
//! `commitment = blake3(ct_hash ‖ translate_hash ‖ output_label_ct)`
//!
//! [`compute_commitment`] combines the three components. The caller is
//! responsible for hashing the ciphertext stream and translation bytes
//! separately, then combining here.

use ark_ff::{BigInteger, PrimeField};
use bitvec::vec::BitVec;
use ckt_fmtv5_types::{
    GateType,
    v5::c::{Block, HeaderV5c, get_block_num_gates},
};
use ckt_gobble::{
    BitLabel, ByteLabel, Engine, Label, generate_input_translation_material,
    generate_output_translation_material,
    traits::{GarblingInstance as GarblingInstanceTrait, GarblingInstanceConfig, GobbleEngine},
    xor_bytes,
};
use mosaic_cac_types::{GarblingSeed, GarblingTableCommitment, WideLabelWireShares};
use mosaic_common::Byte32;
use mosaic_job_api::CircuitError;
use mosaic_vs3::Share;
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore, SeedableRng},
};

// ════════════════════════════════════════════════════════════════════════════
// Public types
// ════════════════════════════════════════════════════════════════════════════

/// Deterministically derived parameters for one garbling instance, prior to
/// allocating the `GarblingInstance` or `LockstepGarbler` working space.
///
/// Keeping derivation separate from working-space allocation lets compute
/// commitment sessions (`G3`/`E3`) be packed into a [`ckt_gobble::LockstepGarbler`]
/// without allocating and discarding single-session working spaces.
pub struct DerivedGarblingParams {
    pub(crate) scratch_space: u32,
    pub(crate) total_gates: u64,
    pub(crate) delta: [u8; 16],
    pub(crate) primary_input_false_labels: Vec<[u8; 16]>,
    pub(crate) aes128_key: [u8; 16],
    pub(crate) public_s: [u8; 16],
    pub(crate) constant_zero_label: [u8; 16],
    pub(crate) constant_one_label: [u8; 16],
    pub(crate) output_share_bytes: [u8; 32],
    /// Serialised input translation material (256 × 8 × 16 bytes per wire).
    pub translation_bytes: Vec<u8>,
}

impl std::fmt::Debug for DerivedGarblingParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedGarblingParams")
            .field("scratch_space", &self.scratch_space)
            .field("total_gates", &self.total_gates)
            .finish_non_exhaustive()
    }
}

impl DerivedGarblingParams {
    /// Derive all deterministic garbling parameters and input translation
    /// material from `seed`, `input_shares`, `output_share`, and circuit layout.
    ///
    /// # Errors
    ///
    /// Returns [`CircuitError::SetupFailed`] if `num_outputs != 1`,
    /// `primary_inputs != input_shares.len() * 8`, `scratch_space > u32::MAX`,
    /// or `scratch_space < 2 + primary_inputs`.
    pub fn derive(
        seed: GarblingSeed,
        input_shares: &[WideLabelWireShares],
        output_share: &Share,
        primary_inputs: u64,
        scratch_space: u64,
        total_gates: u64,
        num_outputs: usize,
    ) -> Result<Self, CircuitError> {
        if num_outputs != 1 {
            return Err(CircuitError::SetupFailed(format!(
                "expected single output wire, got {num_outputs}"
            )));
        }

        let n_input_wires = input_shares.len();
        let expected_primary = n_input_wires
            .checked_mul(8)
            .ok_or_else(|| CircuitError::SetupFailed("primary input bit count overflow".into()))?;
        if primary_inputs != expected_primary as u64 {
            return Err(CircuitError::SetupFailed(format!(
                "circuit primary_inputs ({primary_inputs}) must equal input_shares.len() * 8 ({expected_primary})"
            )));
        }

        let scratch_space_u32 = u32::try_from(scratch_space).map_err(|_| {
            CircuitError::SetupFailed(format!(
                "circuit scratch_space ({scratch_space}) exceeds u32::MAX"
            ))
        })?;
        let min_scratch = primary_inputs
            .checked_add(2)
            .ok_or_else(|| CircuitError::SetupFailed("primary_inputs + 2 overflow".into()))?;
        if scratch_space < min_scratch {
            return Err(CircuitError::SetupFailed(format!(
                "circuit scratch_space ({scratch_space}) is smaller than 2 + primary_inputs ({min_scratch})"
            )));
        }

        // All randomness is derived from this single seeded RNG. The draw
        // order defines the protocol and must not change.
        let mut rng = ChaCha20Rng::from_seed(seed.into());

        // FreeXOR global delta.
        let mut delta_bytes = [0u8; 16];
        rng.fill_bytes(&mut delta_bytes);

        // Byte-level labels: truncate each share's scalar to 16 bytes.
        let byte_labels: Vec<ByteLabel> = (0..n_input_wires)
            .map(|wire| {
                ByteLabel::new(std::array::from_fn(|val| {
                    input_shares[wire][val].truncate()
                }))
            })
            .collect();

        // Bit-level labels (FreeXOR: true_label = false_label ⊕ delta).
        let mut bit_labels_all: Vec<[BitLabel; 8]> = Vec::with_capacity(n_input_wires);
        for _wire in 0..n_input_wires {
            let default_label = Label::default();
            let mut bits = [BitLabel::new([default_label, default_label]); 8];
            for bit in &mut bits {
                let mut false_bytes = [0u8; 16];
                rng.fill_bytes(&mut false_bytes);
                let false_label = Label::from(false_bytes);
                let true_label = Label::from(xor_bytes(false_bytes, delta_bytes));
                *bit = BitLabel::new([false_label, true_label]);
            }
            bit_labels_all.push(bits);
        }

        // Input translation material (byte→bit label mapping).
        //
        // Serialised into a flat byte buffer so the caller can hash and/or
        // send it in one shot. Each wire contributes 256 × 8 × 16 = 32 KiB.
        let bytes_per_wire: usize = 256 * 8 * 16;
        let mut translation_bytes = Vec::with_capacity(n_input_wires * bytes_per_wire);

        for wire in 0..n_input_wires {
            let material = generate_input_translation_material(
                wire as u64,
                byte_labels[wire],
                bit_labels_all[wire],
            );
            for byte_row in &material {
                for ciphertext in byte_row {
                    let ct_bytes: [u8; 16] = (*ciphertext).into();
                    translation_bytes.extend_from_slice(&ct_bytes);
                }
            }
        }

        // Primary input false labels (one per circuit bit input).
        let num_primary = expected_primary;
        let mut primary_input_false_labels: Vec<[u8; 16]> = Vec::with_capacity(num_primary);
        let mut count = 0;
        'outer: for bits in &bit_labels_all {
            for bit in bits {
                if count >= num_primary {
                    break 'outer;
                }
                primary_input_false_labels.push(bit.get_label(false).into());
                count += 1;
            }
        }
        debug_assert_eq!(primary_input_false_labels.len(), num_primary);

        // AES key and public S for the CCRND hash function.
        let mut aes128_key = [0u8; 16];
        rng.fill_bytes(&mut aes128_key);
        let mut public_s = [0u8; 16];
        rng.fill_bytes(&mut public_s);

        // Labels for constant wires (wire 0 = false, wire 1 = true).
        let mut constant_zero_label = [0u8; 16];
        rng.fill_bytes(&mut constant_zero_label);
        let mut constant_one_label = [0u8; 16];
        rng.fill_bytes(&mut constant_one_label);

        Ok(Self {
            scratch_space: scratch_space_u32,
            total_gates,
            delta: delta_bytes,
            primary_input_false_labels,
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
            output_share_bytes: scalar_to_le_bytes(&output_share.value()),
            translation_bytes,
        })
    }

    /// Borrow a [`GarblingInstanceConfig`] referencing these derived parameters.
    pub(crate) fn as_instance_config(&self) -> GarblingInstanceConfig<'_> {
        GarblingInstanceConfig {
            scratch_space: self.scratch_space,
            delta: self.delta,
            primary_input_false_labels: &self.primary_input_false_labels,
            aes128_key: self.aes128_key,
            public_s: self.public_s,
            constant_zero_label: self.constant_zero_label,
            constant_one_label: self.constant_one_label,
        }
    }

    /// Materialize a single-session [`GarblingSetup`] from these derived parameters.
    pub fn into_setup(self) -> GarblingSetup {
        let engine = Engine::new();
        let instance = engine.new_garbling_instance(self.as_instance_config());

        let session = GarblingSession {
            instance,
            scratch_space: self.scratch_space,
            ct_buffer: Vec::new(),
            block_idx: 0,
            total_gates: self.total_gates,
            output_share_bytes: self.output_share_bytes,
            aes128_key: self.aes128_key,
            public_s: self.public_s,
            constant_zero_label: self.constant_zero_label,
            constant_one_label: self.constant_one_label,
        };

        GarblingSetup {
            session,
            translation_bytes: self.translation_bytes,
        }
    }
}

/// Returned by [`GarblingSession::begin`]. Contains the session and the
/// serialised translation material produced during setup.
#[derive(Debug)]
pub struct GarblingSetup {
    /// The garbling session, ready to process blocks.
    pub session: GarblingSession,
    /// Serialised input translation material. The caller should hash this
    /// (for commitment) and/or send it (for transfer).
    pub translation_bytes: Vec<u8>,
}

/// Returned by [`GarblingSession::finish`] after all blocks are processed.
#[derive(Debug)]
pub struct GarblingFinish {
    /// Output label ciphertext (32 bytes). Encrypts the output share under
    /// the garbler's output label so the evaluator can recover the share.
    pub output_label_ct: Byte32,
    /// AES-128 key used by this garbling instance.
    pub aes128_key: [u8; 16],
    /// Public S value used in the CCRND hash function.
    pub public_s: [u8; 16],
    /// Constant wire label for value 0 (wire 0 in the circuit).
    pub constant_zero_label: [u8; 16],
    /// Constant wire label for value 1 (wire 1 in the circuit).
    pub constant_one_label: [u8; 16],
}

/// A garbling session that processes a circuit block-by-block.
///
/// Created via [`begin`](Self::begin). The caller feeds blocks from the v5c
/// circuit reader via [`process_block`](Self::process_block) and collects
/// the ciphertext bytes yielded by each call. After all blocks are processed,
/// call [`finish`](Self::finish) to extract output label material.
pub struct GarblingSession {
    /// The gobble garbling instance.
    pub(crate) instance: ckt_gobble::GarblingInstance,
    /// Wire working-space size (`working_space.len()`), kept for bounds checks in [`finish`].
    scratch_space: u32,
    /// Reusable buffer for ciphertext output from a single block.
    ct_buffer: Vec<u8>,
    /// Running block index for [`get_block_num_gates`].
    block_idx: usize,
    /// Total gates in the circuit.
    total_gates: u64,
    /// Output share as little-endian bytes, kept for [`finish`].
    output_share_bytes: [u8; 32],
    /// AES-128 key, kept for [`finish`].
    aes128_key: [u8; 16],
    /// Public S, kept for [`finish`].
    public_s: [u8; 16],
    /// Constant zero label, kept for [`finish`].
    constant_zero_label: [u8; 16],
    /// Constant one label, kept for [`finish`].
    constant_one_label: [u8; 16],
}

impl std::fmt::Debug for GarblingSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GarblingSession")
            .field("block_idx", &self.block_idx)
            .field("total_gates", &self.total_gates)
            .finish_non_exhaustive()
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Session lifecycle
// ════════════════════════════════════════════════════════════════════════════

impl GarblingSession {
    /// Initialise a garbling session.
    ///
    /// All garbling parameters (delta, labels, AES keys, constant wire labels)
    /// are derived deterministically from `seed` via a ChaCha20 RNG, so
    /// garbling the same circuit with the same seed always produces identical
    /// output.
    ///
    /// Returns a [`GarblingSetup`] containing the ready-to-use session and
    /// the serialised translation material.
    pub fn begin(
        seed: GarblingSeed,
        input_shares: &[WideLabelWireShares],
        output_share: &Share,
        header: &HeaderV5c,
    ) -> Result<GarblingSetup, CircuitError> {
        let total_gates = header
            .try_total_gates()
            .ok_or_else(|| CircuitError::SetupFailed("v5c total_gates overflow".into()))?;
        let num_outputs = usize::try_from(header.num_outputs)
            .map_err(|_| CircuitError::SetupFailed("v5c num_outputs exceeds usize".into()))?;
        Ok(DerivedGarblingParams::derive(
            seed,
            input_shares,
            output_share,
            header.primary_inputs,
            header.scratch_space,
            total_gates,
            num_outputs,
        )?
        .into_setup())
    }

    /// Initialise a garbling session from format-agnostic [`crate::CircuitMetadata`].
    pub fn begin_for_metadata(
        seed: GarblingSeed,
        input_shares: &[WideLabelWireShares],
        output_share: &Share,
        metadata: &crate::CircuitMetadata,
    ) -> Result<GarblingSetup, CircuitError> {
        Ok(DerivedGarblingParams::derive(
            seed,
            input_shares,
            output_share,
            metadata.primary_inputs(),
            metadata.scratch_space(),
            metadata.total_gates(),
            metadata.outputs().len(),
        )?
        .into_setup())
    }

    /// Process one block of gates from the circuit.
    ///
    /// Returns a byte slice containing the ciphertexts produced by AND gates
    /// in this block (16 bytes per AND gate). XOR gates produce no output
    /// (FreeXOR). The returned slice is valid until the next call to
    /// `process_block`.
    pub fn process_block(&mut self, block: &Block) -> &[u8] {
        let gates_in_block = get_block_num_gates(self.total_gates, self.block_idx);
        self.block_idx += 1;
        self.ct_buffer.clear();

        for i in 0..gates_in_block {
            let gate = &block.gates[i];
            let in1 = gate.in1 as usize;
            let in2 = gate.in2 as usize;
            let out = gate.out as usize;

            match block.gate_type(i) {
                GateType::XOR => {
                    self.instance.feed_xor_gate(in1, in2, out);
                }
                GateType::AND => {
                    let ct = self.instance.feed_and_gate(in1, in2, out);
                    let ct_bytes: [u8; 16] = ct.into();
                    self.ct_buffer.extend_from_slice(&ct_bytes);
                }
            }
        }

        &self.ct_buffer
    }

    /// Finalise the session after all blocks have been processed.
    ///
    /// Extracts the garbler's output labels and produces the output
    /// translation material that encrypts the output share under the label.
    ///
    /// `output_wire_ids` comes from the circuit metadata's `outputs()`.
    ///
    /// # Errors
    ///
    /// Returns [`CircuitError::ChunkFailed`] if `output_wire_ids.len() != 1`,
    /// the output wire exceeds `scratch_space`, or output translation fails.
    pub fn finish(self, output_wire_ids: &[u32]) -> Result<GarblingFinish, CircuitError> {
        let [output_wire] = *output_wire_ids else {
            return Err(CircuitError::ChunkFailed(format!(
                "expected single output wire, got {}",
                output_wire_ids.len()
            )));
        };
        if output_wire >= self.scratch_space {
            return Err(CircuitError::ChunkFailed(format!(
                "output wire {output_wire} exceeds scratch_space {}",
                self.scratch_space
            )));
        }

        let wire_ids = [output_wire as u64];
        let output_values = BitVec::repeat(false, 1);
        let mut output_labels = [[0u8; 16]; 1];
        self.instance
            .get_selected_labels(&wire_ids, &output_values, &mut output_labels);

        let output_label_ct = encrypt_output_share(output_labels[0], self.output_share_bytes)?;

        Ok(GarblingFinish {
            output_label_ct,
            aes128_key: self.aes128_key,
            public_s: self.public_s,
            constant_zero_label: self.constant_zero_label,
            constant_one_label: self.constant_one_label,
        })
    }
}

/// Encrypt a single output share under the garbler's false output wire label.
pub(crate) fn encrypt_output_share(
    output_label: [u8; 16],
    output_share_bytes: [u8; 32],
) -> Result<Byte32, CircuitError> {
    let output_translation = generate_output_translation_material(
        &[BitLabel::new([
            Label::from(output_label),
            Label::from(output_label),
        ])],
        &[output_share_bytes],
    )
    .map_err(|e| CircuitError::ChunkFailed(format!("output translation generation failed: {e}")))?;

    let [ct] = output_translation.as_slice() else {
        return Err(CircuitError::ChunkFailed(format!(
            "expected single output translation ciphertext, got {}",
            output_translation.len()
        )));
    };
    Ok((*ct).into())
}

// ════════════════════════════════════════════════════════════════════════════
// Commitment
// ════════════════════════════════════════════════════════════════════════════

/// `commitment = blake3(ct_hash ‖ translate_hash ‖ output_label_ct ‖ params_hash)`
///
/// The caller hashes the ciphertext stream, translation bytes, and garbling
/// parameters separately, then combines them here.
///
/// The 4th component (`params_hash`) binds the commitment to the garbling
/// parameters (AES key, public S, constant labels), ensuring the evaluator
/// can verify the garbler used the claimed parameters.
pub fn compute_commitment(
    ct_hash: &blake3::Hash,
    translate_hash: &blake3::Hash,
    output_label_ct: &Byte32,
    garbling_params_hash: &blake3::Hash,
) -> GarblingTableCommitment {
    let mut data = Vec::with_capacity(32 + 32 + 32 + 32);
    data.extend_from_slice(ct_hash.as_bytes());
    data.extend_from_slice(translate_hash.as_bytes());
    data.extend_from_slice(output_label_ct.as_ref());
    data.extend_from_slice(garbling_params_hash.as_bytes());
    Byte32::from(*blake3::hash(&data).as_bytes())
}

/// Hash garbling parameters for inclusion in the commitment.
///
/// `params_hash = blake3(aes128_key ‖ public_s ‖ constant_one_label ‖ constant_zero_label)`
///
/// Note: the order is ONE before ZERO, matching the reference implementation.
pub fn hash_garbling_params(
    aes128_key: &[u8; 16],
    public_s: &[u8; 16],
    constant_one_label: &[u8; 16],
    constant_zero_label: &[u8; 16],
) -> blake3::Hash {
    let mut data = Vec::with_capacity(64);
    data.extend_from_slice(aes128_key);
    data.extend_from_slice(public_s);
    data.extend_from_slice(constant_one_label);
    data.extend_from_slice(constant_zero_label);
    blake3::hash(&data)
}

// ════════════════════════════════════════════════════════════════════════════
// Scalar / label helpers
// ════════════════════════════════════════════════════════════════════════════

/// Serialize a scalar to 32 little-endian bytes via ark's `BigInteger`.
fn scalar_to_le_bytes(scalar: &mosaic_vs3::Scalar) -> [u8; 32] {
    scalar
        .into_bigint()
        .to_bytes_le()
        .try_into()
        .expect("scalar encodes to exactly 32 bytes")
}

#[cfg(test)]
mod tests {
    use mosaic_vs3::{Index, Scalar};

    use super::*;

    fn dummy_share() -> Share {
        Share::new(Index::new(1).expect("index"), Scalar::from(7u64))
    }

    #[test]
    fn derive_rejects_scratch_space_exceeding_u32_max() {
        let err = DerivedGarblingParams::derive(
            GarblingSeed::from([1u8; 32]),
            &[],
            &dummy_share(),
            0,
            u32::MAX as u64 + 1,
            1,
            1,
        )
        .expect_err("scratch_space > u32::MAX must return SetupFailed without panicking");
        assert!(
            matches!(err, CircuitError::SetupFailed(ref msg) if msg.contains("u32::MAX")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn derive_rejects_mismatched_primary_inputs() {
        let err = DerivedGarblingParams::derive(
            GarblingSeed::from([2u8; 32]),
            &[],
            &dummy_share(),
            8,
            16,
            1,
            1,
        )
        .expect_err("mismatched primary_inputs must return SetupFailed without panicking");
        assert!(
            matches!(err, CircuitError::SetupFailed(ref msg) if msg.contains("primary_inputs")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn derive_and_finish_reject_non_single_output_wire_count() {
        for bad_outputs in [0usize, 2usize] {
            let err = DerivedGarblingParams::derive(
                GarblingSeed::from([3u8; 32]),
                &[],
                &dummy_share(),
                0,
                4,
                1,
                bad_outputs,
            )
            .expect_err("outputs.len() != 1 must return SetupFailed without panicking");
            assert!(
                matches!(err, CircuitError::SetupFailed(ref msg) if msg.contains("single output wire")),
                "unexpected error for {bad_outputs} outputs: {err:?}"
            );
        }

        // Also verify GarblingSession::finish rejects invalid output slices without panicking.
        for bad_wires in [&[][..], &[2u32, 3u32][..], &[4u32][..]] {
            let setup = DerivedGarblingParams::derive(
                GarblingSeed::from([4u8; 32]),
                &[],
                &dummy_share(),
                0,
                4,
                1,
                1,
            )
            .expect("valid params")
            .into_setup();
            let err = setup
                .session
                .finish(bad_wires)
                .expect_err("invalid output_wire_ids must return Err without panicking");
            assert!(
                matches!(err, CircuitError::ChunkFailed(_)),
                "unexpected error for {bad_wires:?}: {err:?}"
            );
        }
    }
}
