use std::{
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

use ckt_fmtv5_types::v5::c::{HEADER_SIZE, HeaderV5c};
use ckt_fmtv6::{CircuitMetadataV6, MAGIC as V6_MAGIC, V6Error};
use serde::{Deserialize, Serialize};

use crate::RpcByte32;

const V5C_MAGIC: [u8; 4] = *b"Zk2u";

/// Entry in the response for a configured circuit.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RpcCircuitInfoEntry {
    /// human readable identifier
    pub name: String,
    /// commitment to check circuit integrity
    pub commitment: RpcByte32,
    /// vk hash the circuit was generated for, taken from the circuit header
    /// (all-zero for circuits generated without a vk, e.g. the test circuit).
    pub vk_hash: RpcByte32,
    /// additional metadata about the circuit
    pub info: RpcCircuitInfo,
}

impl RpcCircuitInfoEntry {
    /// Create circuit info by reading the circuit header from `path`.
    ///
    /// Auto-detects `CKT v6` (`"ckt-Zk2u"`) and legacy `v5c` (`"Zk2u"`) circuit files.
    pub fn from_circuit_file(path: &Path) -> io::Result<Self> {
        let mut f = std::fs::File::open(path)?;
        let mut magic = [0u8; 8];
        f.read_exact(&mut magic)?;

        let file_size = std::fs::metadata(path)?.len();
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();

        if magic == V6_MAGIC {
            drop(f);
            let v6 = CircuitMetadataV6::open(path).map_err(|e| match e {
                V6Error::Io(io_err) => io_err,
                other => io::Error::new(io::ErrorKind::InvalidData, other),
            })?;
            let meta = v6.meta();
            let total_gates = meta
                .total_gates()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

            Ok(Self {
                name,
                commitment: v6.footer().container_checksum.into(),
                vk_hash: meta.vk_hash.into(),
                info: RpcCircuitInfo {
                    total_size_bytes: file_size,
                    total_gates,
                    xor_gates: meta.xor_gates,
                    and_gates: meta.and_gates,
                    num_input_wires: meta.primary_inputs,
                    num_output_wires: meta.num_outputs,
                },
            })
        } else if magic[..4] == V5C_MAGIC {
            f.seek(SeekFrom::Start(0))?;
            let mut header_bytes = [0u8; HEADER_SIZE];
            f.read_exact(&mut header_bytes)?;
            let header = HeaderV5c::from_bytes(&header_bytes)?;
            header
                .validate()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let total_gates = header.try_total_gates().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "v5c total_gates overflow")
            })?;

            Ok(Self {
                name,
                commitment: header.checksum.into(),
                vk_hash: header.memo.into(),
                info: RpcCircuitInfo {
                    total_size_bytes: file_size,
                    total_gates,
                    xor_gates: header.xor_gates,
                    and_gates: header.and_gates,
                    num_input_wires: header.primary_inputs,
                    num_output_wires: header.num_outputs,
                },
            })
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unrecognized circuit file magic: {magic:?}"),
            ))
        }
    }
}

/// Info about a circuit that's been configured.
///
/// Consumers can use this to sanity check that the table we have is the same as
/// the table they're expecting and also maybe get an idea of how long it's
/// going to take to work with it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RpcCircuitInfo {
    /// total circuit file size in bytes
    pub total_size_bytes: u64,
    /// total number of gates (xor + and)
    pub total_gates: u64,
    /// number of XOR gates
    pub xor_gates: u64,
    /// number of AND gates
    pub and_gates: u64,
    /// number of primary input wires
    pub num_input_wires: u64,
    /// number of output wires
    pub num_output_wires: u64,
}

#[cfg(test)]
mod tests {
    use ckt_fmtv6::{DEFAULT_ZSTD_LEVEL, NO_SINK_SLOT, WriterV6};

    use super::*;

    #[test]
    fn from_circuit_file_supports_ckt6() {
        let path =
            std::env::temp_dir().join(format!("mosaic-rpc-circuit-info-{}.v6", std::process::id()));
        let vk_hash = [0x42u8; 32];
        {
            let mut w = WriterV6::create(&path, 8, vk_hash, DEFAULT_ZSTD_LEVEL).unwrap();
            w.write_gate(2, 3, 10, true).unwrap();
            w.write_gate(10, 4, 11, false).unwrap();
            w.finalize(12, NO_SINK_SLOT, &[11]).unwrap();
        }

        let entry = RpcCircuitInfoEntry::from_circuit_file(&path).expect("read CKT6 info");
        let _ = std::fs::remove_file(&path);

        assert_eq!(entry.vk_hash, vk_hash.into());
        assert_eq!(entry.info.total_gates, 2);
        assert_eq!(entry.info.and_gates, 1);
        assert_eq!(entry.info.xor_gates, 1);
        assert_eq!(entry.info.num_input_wires, 8);
        assert_eq!(entry.info.num_output_wires, 1);
    }

    #[test]
    fn from_circuit_file_rejects_corrupt_v5c_gate_count_overflow() {
        let path = std::env::temp_dir().join(format!(
            "mosaic-rpc-corrupt-v5c-overflow-{}.v5c",
            std::process::id()
        ));
        let mut header = HeaderV5c::new();
        header.xor_gates = u64::MAX;
        header.and_gates = 1;
        header.primary_inputs = 8;
        header.scratch_space = 16;
        header.num_outputs = 1;
        std::fs::write(&path, header.to_bytes()).expect("write corrupt v5c header");

        let err = RpcCircuitInfoEntry::from_circuit_file(&path)
            .expect_err("overflowing v5c header must be rejected without panicking");
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
