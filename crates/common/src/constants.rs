//! shared constants

// Garbling table count constants

#[cfg(not(feature = "reduced-circuits"))]
mod values {
    // Full circuit size. This MUST have Log2(C(N_CIRCUITS, N_OPEN_CIRCUITS)) >= 40 to meet our
    // 40-bit security target.
    pub(super) const N_CIRCUITS: usize = 181;
    pub(super) const N_OPEN_CIRCUITS: usize = 174;
}

#[cfg(feature = "reduced-circuits")]
mod values {
    // Smaller circuit sizes for tests. These are NOT secure and should never be used outside
    // testing.

    pub(super) const N_CIRCUITS: usize = 5;
    pub(super) const N_OPEN_CIRCUITS: usize = 3;
}

/// Number of circuits in a tableset. (N)
pub const N_CIRCUITS: usize = values::N_CIRCUITS;
/// Number of circuits opened during CaC for verification. (K)
pub const N_OPEN_CIRCUITS: usize = values::N_OPEN_CIRCUITS;
/// Number of circuits for evaluation. (N - K)
pub const N_EVAL_CIRCUITS: usize = N_CIRCUITS - N_OPEN_CIRCUITS;

// Garbling table wires constants

/// Number of bits in a single wide label
pub const WIDE_LABEL_WIDTH: usize = 8;
/// Total number of values represented by a single wide label
pub const WIDE_LABEL_VALUE_COUNT: usize = 1 << WIDE_LABEL_WIDTH;
/// Type for a wide label value
pub type WideLabelValue = u8;

const _: () = assert!(
    WIDE_LABEL_WIDTH <= WideLabelValue::BITS as usize,
    "WideLabelValue type is too small for WIDE_LABEL_WIDTH"
);

// NOTE: *_INPUT_WIRES are groups of `WIDE_LABEL_WIDTH` wires.

/// Number of setup input wire groups.
pub const N_SETUP_INPUT_WIRES: usize = 32;
/// Number of deposit input wire groups.
pub const N_DEPOSIT_INPUT_WIRES: usize = 4;
/// Number of withdrawal input wire groups: one per byte of a compressed BLS12-381 Groth16
/// proof (`A` 48 bytes, `B` 96 bytes, `C` 48 bytes).
pub const N_WITHDRAWAL_INPUT_WIRES: usize = 192;
/// Total number of input wire groups.
pub const N_INPUT_WIRES: usize =
    N_SETUP_INPUT_WIRES + N_DEPOSIT_INPUT_WIRES + N_WITHDRAWAL_INPUT_WIRES;

/// Number of chunks of commit message
pub const N_COMMIT_MSG_CHUNKS: usize = N_INPUT_WIRES;
/// Number of chunks of challenge response message
pub const N_CHALLENGE_RESPONSE_CHUNKS: usize = N_OPEN_CIRCUITS;
/// Number of chunks of adaptor message
pub const N_ADAPTOR_MSG_CHUNKS: usize = N_DEPOSIT_INPUT_WIRES;

/// Number of withdrawal wires per AdaptorMsgChunk.
/// This divides evenly: 192 / 4 = 48 wires per chunk.
pub const WITHDRAWAL_WIRES_PER_ADAPTOR_CHUNK: usize =
    N_WITHDRAWAL_INPUT_WIRES / N_DEPOSIT_INPUT_WIRES;

#[expect(clippy::manual_is_multiple_of)]
const _: () = assert!(
    N_WITHDRAWAL_INPUT_WIRES % N_DEPOSIT_INPUT_WIRES == 0,
    "N_WITHDRAWAL_INPUT_WIRES must be divisible by N_DEPOSIT_INPUT_WIRES for clean chunking"
);

// Context strings used for deriving seeds
// These _MUST_ be distinct across use cases, but are otherwise arbitrary
/// Seed derivation context for challenge indices
pub const SEED_CONTEXT_SAMPLE_CHALLENGE_INDICES: &str = "sample_challenge_indices";
/// Seed derivation context for polynomial generation
pub const SEED_CONTEXT_GENERATE_POLYNOMIAL: &str = "generate_polynomial";
/// Seed derivation context for garbling table seeds
pub const SEED_CONTEXT_GENERATE_GARBLING_TABLE_SEEDS: &str = "generate_garbling_table_seeds";
/// Seed derivation context for (indexed) deposit keypairs
/// This _MUST_ be used with a distinct deposit index
pub const SEED_CONTEXT_INDEXED_DEPOSIT_KEYPAIR: &str = "deposit";
