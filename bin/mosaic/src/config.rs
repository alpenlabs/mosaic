use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::SigningKey;
use mosaic_job_executors::{circuit_sessions::DRAIN_FINISH_TIMEOUT, evaluator::BULK_READ_TIMEOUT};
use mosaic_job_scheduler::{
    COORDINATOR_FINISH_TIMEOUT, GarblingConfig, JobSchedulerConfig, PoolConfig,
};
use mosaic_net_client::NetClientConfig;
use mosaic_net_svc::{CongestionController, NetServiceConfig, PeerConfig, PeerId};
use mosaic_sm_executor_api::SmExecutorConfig;
use mosaic_storage_fdb::FdbStorageConfig;
use object_store::ClientOptions;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MosaicConfig {
    pub(crate) logging: LoggingConfig,
    pub(crate) circuit: CircuitConfig,
    pub(crate) network: NetworkConfig,
    pub(crate) storage: StorageConfig,
    pub(crate) table_store: TableStoreConfig,
    pub(crate) job_scheduler: JobSchedulerSection,
    pub(crate) sm_executor: SmExecutorSection,
    pub(crate) rpc: RpcConfig,
}

impl MosaicConfig {
    pub(crate) fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        toml::from_str(&raw)
            .with_context(|| format!("failed to parse config file {}", path.display()))
    }

    pub(crate) fn known_peers(&self) -> Result<Vec<PeerId>> {
        self.network
            .peers
            .iter()
            .map(PeerEntry::peer_id)
            .collect::<Result<Vec<_>>>()
    }

    pub(crate) fn build_net_service_config(&self) -> Result<NetServiceConfig> {
        let signing_key = decode_signing_key(&self.network.signing_key_hex)?;
        let bind_addr = parse_socket_addr(&self.network.bind_addr)?;
        let peers = self
            .network
            .peers
            .iter()
            .map(PeerEntry::to_peer_config)
            .collect::<Result<Vec<_>>>()?;

        NetServiceConfig::new(signing_key, bind_addr, peers)
            .with_keep_alive_interval(Duration::from_secs(self.network.keep_alive_interval_secs))
            .with_idle_timeout(Duration::from_secs(self.network.idle_timeout_secs))
            .with_reconnect_backoff(Duration::from_secs(self.network.reconnect_backoff_secs))
            .with_congestion_controller(self.network.congestion_controller.into())
            .with_protocol_first_payload_timeout(Duration::from_secs(
                self.network.protocol_first_payload_timeout_secs,
            ))
            .with_deployment_version(self.network.deployment_version.clone())
            .with_context(|| "invalid network.deployment_version")
            .map(|cfg| cfg.with_reduced_circuits(cfg!(feature = "reduced-circuits")))
    }

    pub(crate) fn build_net_client_config(&self) -> NetClientConfig {
        NetClientConfig {
            open_timeout: Duration::from_secs(self.network.client.open_timeout_secs),
            ack_timeout: Duration::from_secs(self.network.client.ack_timeout_secs),
        }
    }

    pub(crate) fn build_sm_executor_config(&self, known_peers: Vec<PeerId>) -> SmExecutorConfig {
        SmExecutorConfig {
            command_queue_size: self.sm_executor.command_queue_size,
            known_peers,
        }
    }

    pub(crate) fn build_job_scheduler_config(&self) -> JobSchedulerConfig {
        JobSchedulerConfig {
            light: PoolConfig {
                threads: self.job_scheduler.light.threads(DEFAULT_LIGHT_POOL_THREADS),
                concurrency_per_worker: self
                    .job_scheduler
                    .light
                    .concurrency_per_worker(DEFAULT_LIGHT_POOL_CONCURRENCY),
                priority_queue: false,
                max_boost_slots: Some(64),
            },
            heavy: PoolConfig {
                threads: self.job_scheduler.heavy.threads(DEFAULT_HEAVY_POOL_THREADS),
                concurrency_per_worker: self
                    .job_scheduler
                    .heavy
                    .concurrency_per_worker(DEFAULT_HEAVY_POOL_CONCURRENCY),
                priority_queue: true,
                max_boost_slots: None,
            },
            garbling: GarblingConfig {
                worker_threads: self.job_scheduler.garbling.worker_threads,
                max_concurrent_compute: self
                    .job_scheduler
                    .garbling
                    .effective_max_concurrent_compute(),
                max_concurrent_io: self.job_scheduler.garbling.effective_max_concurrent_io(),
                circuit_path: self.circuit.path.clone(),
                batch_timeout: Duration::from_millis(self.job_scheduler.garbling.batch_timeout_ms),
                chunk_timeout: Duration::from_secs(self.job_scheduler.garbling.chunk_timeout_secs),
                chunk_stall_strikes: self.job_scheduler.garbling.chunk_stall_strikes,
            },
            submission_queue_size: self.job_scheduler.submission_queue_size,
            completion_queue_size: self.job_scheduler.completion_queue_size,
        }
    }

    pub(crate) fn rpc_bind_addr(&self) -> Result<SocketAddr> {
        parse_socket_addr(&self.rpc.bind_addr)
    }

    pub(crate) fn build_fdb_storage_config(&self) -> FdbStorageConfig {
        FdbStorageConfig {
            global_path: self.storage.global_path.clone(),
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.network.peers.is_empty() {
            bail!("network.peers must not be empty");
        }

        if self.network.keep_alive_interval_secs == 0 {
            bail!("network.keep_alive_interval_secs must be greater than zero");
        }

        if self.network.idle_timeout_secs == 0 {
            bail!("network.idle_timeout_secs must be greater than zero");
        }

        if self.network.keep_alive_interval_secs >= self.network.idle_timeout_secs {
            bail!("network.keep_alive_interval_secs must be less than network.idle_timeout_secs");
        }

        if !(1..=MAX_PROTOCOL_FIRST_PAYLOAD_TIMEOUT_SECS)
            .contains(&self.network.protocol_first_payload_timeout_secs)
        {
            bail!(
                "network.protocol_first_payload_timeout_secs must be between 1 and {MAX_PROTOCOL_FIRST_PAYLOAD_TIMEOUT_SECS}"
            );
        }

        if self.job_scheduler.garbling.max_concurrent == Some(0) {
            bail!("job_scheduler.garbling.max_concurrent must be greater than zero");
        }

        if self
            .job_scheduler
            .garbling
            .effective_max_concurrent_compute()
            == 0
        {
            bail!("job_scheduler.garbling.max_concurrent_compute must be greater than zero");
        }

        if self.job_scheduler.garbling.effective_max_concurrent_io() == 0 {
            bail!("job_scheduler.garbling.max_concurrent_io must be greater than zero");
        }

        if self.job_scheduler.garbling.worker_threads == 0 {
            bail!("job_scheduler.garbling.worker_threads must be greater than zero");
        }

        if self.job_scheduler.garbling.chunk_stall_strikes == 0 {
            bail!("job_scheduler.garbling.chunk_stall_strikes must be greater than zero");
        }

        if self.job_scheduler.garbling.transfer_outbox_depth == 0 {
            bail!("job_scheduler.garbling.transfer_outbox_depth must be greater than zero");
        }

        // A session that stalls for its full eviction budget on the garbler
        // side must still leave the evaluator's bulk read timeout with room
        // to spare — otherwise one slow peer's stall times out the bulk
        // reads of every other concurrent transfer on the evaluator.
        let max_chunk_stall = self
            .build_job_scheduler_config()
            .garbling
            .max_chunk_stall_duration();
        let margin = Duration::from_secs(30);
        if max_chunk_stall.saturating_add(margin) >= BULK_READ_TIMEOUT {
            bail!(
                "job_scheduler.garbling chunk_timeout_secs x chunk_stall_strikes (scaled for \
                 co-resident I/O sessions per worker) = {max_chunk_stall:?}; this leaves less than \
                 the required {margin:?} margin under the evaluator's bulk read timeout of \
                 {BULK_READ_TIMEOUT:?}. Lower chunk_timeout_secs/chunk_stall_strikes, or raise \
                 worker_threads relative to max_concurrent_io"
            );
        }

        if self.job_scheduler.light.threads(DEFAULT_LIGHT_POOL_THREADS) == 0
            || self.job_scheduler.heavy.threads(DEFAULT_HEAVY_POOL_THREADS) == 0
        {
            bail!("job scheduler thread counts must be greater than zero");
        }

        // A worker takes a permit before it pulls a job, from a pool that
        // holds this many permits. At zero the worker never pulls, and the
        // pool accepts jobs that never run.
        if self
            .job_scheduler
            .light
            .concurrency_per_worker(DEFAULT_LIGHT_POOL_CONCURRENCY)
            == 0
            || self
                .job_scheduler
                .heavy
                .concurrency_per_worker(DEFAULT_HEAVY_POOL_CONCURRENCY)
                == 0
        {
            bail!("job scheduler concurrency_per_worker must be greater than zero");
        }

        if !self.circuit.path.is_file() {
            bail!(
                "circuit.path does not point to an existing file: {}",
                self.circuit.path.display()
            );
        }

        if let TableStoreBackend::S3Compatible {
            bucket,
            region,
            endpoint,
            access_key_id,
            secret_access_key,
            session_token,
            request_timeout_secs,
            connect_timeout_secs,
            part_buffer_size_mib,
            ..
        } = &self.table_store.backend
        {
            if bucket.is_empty() {
                bail!("table_store.bucket must not be empty");
            }

            if region.is_empty() {
                bail!("table_store.region must not be empty");
            }

            match (access_key_id.as_deref(), secret_access_key.as_deref()) {
                (Some(access_key_id), Some(secret_access_key)) => {
                    if access_key_id.is_empty() {
                        bail!("table_store.access_key_id must not be empty when provided");
                    }

                    if secret_access_key.is_empty() {
                        bail!("table_store.secret_access_key must not be empty when provided");
                    }
                }
                (None, None) => {}
                _ => {
                    bail!(
                        "table_store.access_key_id and table_store.secret_access_key must either both be set or both be omitted"
                    );
                }
            }

            if let Some(session_token) = session_token {
                if session_token.is_empty() {
                    bail!("table_store.session_token must not be empty when provided");
                }

                if access_key_id.is_none() || secret_access_key.is_none() {
                    bail!(
                        "table_store.session_token requires table_store.access_key_id and table_store.secret_access_key"
                    );
                }
            }

            if *request_timeout_secs == 0 {
                bail!("table_store.request_timeout_secs must be greater than zero");
            }

            if *connect_timeout_secs == 0 {
                bail!("table_store.connect_timeout_secs must be greater than zero");
            }

            if *part_buffer_size_mib < MIN_S3_PART_BUFFER_SIZE_MIB {
                bail!(
                    "table_store.part_buffer_size_mib must be at least \
                     {MIN_S3_PART_BUFFER_SIZE_MIB} (S3 minimum part size)"
                );
            }

            if *part_buffer_size_mib > MAX_S3_PART_BUFFER_SIZE_MIB {
                bail!(
                    "table_store.part_buffer_size_mib must be at most \
                     {MAX_S3_PART_BUFFER_SIZE_MIB} (S3 maximum part size of 5 GiB)"
                );
            }

            if let Some(endpoint) = endpoint
                && endpoint.is_empty()
            {
                bail!("table_store.endpoint must not be empty when provided");
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoggingConfig {
    #[serde(default = "default_log_filter")]
    pub(crate) filter: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CircuitConfig {
    pub(crate) path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetworkConfig {
    pub(crate) signing_key_hex: String,
    pub(crate) bind_addr: String,
    #[serde(default = "default_keep_alive_interval_secs")]
    pub(crate) keep_alive_interval_secs: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub(crate) idle_timeout_secs: u64,
    #[serde(default = "default_reconnect_backoff_secs")]
    pub(crate) reconnect_backoff_secs: u64,
    /// QUIC congestion controller for the data this node sends, on every
    /// connection. `"cubic"` (the default) or `"bbr"`, which quinn marks
    /// experimental.
    #[serde(default)]
    pub(crate) congestion_controller: CongestionControllerSetting,
    /// Seconds an inbound protocol stream may take to deliver its complete
    /// first message before it is reset. Senders bound the same transfer
    /// with their own `network.client.ack_timeout_secs`, so raise both
    /// together.
    #[serde(default = "default_protocol_first_payload_timeout_secs")]
    pub(crate) protocol_first_payload_timeout_secs: u64,
    /// Deployment-cohort identifier exchanged in the version handshake.
    /// `None` (the default) skips cohort coordination — suitable for
    /// single-operator dev. Coordinated deployments must set this to the
    /// same string on every operator (e.g. `"tn3"`); mismatched or
    /// asymmetric values cause the handshake to fail at connect time.
    #[serde(default)]
    pub(crate) deployment_version: Option<String>,
    #[serde(default)]
    pub(crate) client: NetworkClientConfig,
    #[serde(default)]
    pub(crate) peers: Vec<PeerEntry>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CongestionControllerSetting {
    #[default]
    Cubic,
    Bbr,
}

impl From<CongestionControllerSetting> for CongestionController {
    fn from(setting: CongestionControllerSetting) -> Self {
        match setting {
            CongestionControllerSetting::Cubic => Self::Cubic,
            CongestionControllerSetting::Bbr => Self::Bbr,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetworkClientConfig {
    #[serde(default = "default_open_timeout_secs")]
    pub(crate) open_timeout_secs: u64,
    #[serde(default = "default_ack_timeout_secs")]
    pub(crate) ack_timeout_secs: u64,
}

impl Default for NetworkClientConfig {
    fn default() -> Self {
        Self {
            open_timeout_secs: default_open_timeout_secs(),
            ack_timeout_secs: default_ack_timeout_secs(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeerEntry {
    pub(crate) peer_id_hex: String,
    pub(crate) addr: String,
}

impl PeerEntry {
    pub(crate) fn peer_id(&self) -> Result<PeerId> {
        decode_peer_id(&self.peer_id_hex)
    }

    pub(crate) fn to_peer_config(&self) -> Result<PeerConfig> {
        // Address is validated as `host:port` shape but **not** resolved here
        // — resolution happens at every outbound connection attempt. This
        // lets mosaic boot cleanly even when a peer's DNS hasn't been
        // published yet, and lets operators rotate their A records without
        // requiring restarts on the other side.
        let (host, port) = parse_host_port(&self.addr)?;
        Ok(PeerConfig::from_host(self.peer_id()?, host, port))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageConfig {
    pub(crate) cluster_file: Option<PathBuf>,
    #[serde(default)]
    pub(crate) global_path: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct TableStoreConfig {
    #[serde(flatten)]
    pub(crate) backend: TableStoreBackend,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum TableStoreBackend {
    LocalFilesystem {
        root: PathBuf,
        prefix: String,
    },
    S3Compatible {
        bucket: String,
        region: String,
        prefix: String,
        /// When both `access_key_id` and `secret_access_key` are omitted, the
        /// AWS credential chain is used: IRSA web-identity token → ECS task
        /// creds → EC2 instance profile.
        access_key_id: Option<String>,
        secret_access_key: Option<String>,
        endpoint: Option<String>,
        session_token: Option<String>,
        #[serde(default = "default_s3_request_timeout_secs")]
        request_timeout_secs: u64,
        #[serde(default = "default_s3_connect_timeout_secs")]
        connect_timeout_secs: u64,
        /// Multipart part size in MiB for table uploads. Parts upload
        /// serially and single-stream throughput scales with part size, so
        /// larger parts raise store throughput at the cost of memory per
        /// active upload.
        #[serde(default = "default_s3_part_buffer_size_mib")]
        part_buffer_size_mib: usize,
        #[serde(default)]
        allow_http: bool,
        #[serde(default)]
        virtual_hosted_style_request: bool,
    },
}

impl TableStoreBackend {
    pub(crate) fn build_s3_client_options(&self) -> Option<ClientOptions> {
        match self {
            Self::S3Compatible {
                request_timeout_secs,
                connect_timeout_secs,
                allow_http,
                ..
            } => Some(
                ClientOptions::new()
                    .with_timeout(Duration::from_secs(*request_timeout_secs))
                    .with_connect_timeout(Duration::from_secs(*connect_timeout_secs))
                    .with_allow_http(*allow_http),
            ),
            Self::LocalFilesystem { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobSchedulerSection {
    #[serde(default)]
    pub(crate) light: PoolSection,
    #[serde(default)]
    pub(crate) heavy: PoolSection,
    #[serde(default)]
    pub(crate) garbling: GarblingSection,
    #[serde(default = "default_submission_queue_size")]
    pub(crate) submission_queue_size: usize,
    #[serde(default = "default_completion_queue_size")]
    pub(crate) completion_queue_size: usize,
}

/// Thread and concurrency settings for one job pool.
///
/// The light and heavy pools share this type but have different defaults, so
/// an absent key stays `None` here. The owning pool applies its own default
/// in [`MosaicConfig::build_job_scheduler_config`]. A serde field default
/// cannot do this: it has no way to know which pool it deserializes.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PoolSection {
    threads: Option<usize>,
    concurrency_per_worker: Option<usize>,
}

impl PoolSection {
    /// Thread count, or `default` when the config omits the key.
    fn threads(&self, default: usize) -> usize {
        self.threads.unwrap_or(default)
    }

    /// Concurrency per worker, or `default` when the config omits the key.
    fn concurrency_per_worker(&self, default: usize) -> usize {
        self.concurrency_per_worker.unwrap_or(default)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GarblingSection {
    #[serde(default = "default_garbling_worker_threads")]
    pub(crate) worker_threads: usize,
    /// Legacy unified concurrency cap kept for backward compatibility with
    /// existing TOML configs. Applies as a fallback to whichever of
    /// `max_concurrent_compute` or `max_concurrent_io` is omitted.
    #[serde(default)]
    pub(crate) max_concurrent: Option<usize>,
    /// Maximum concurrent compute sessions (G3/E3) per pass. Defaults to
    /// `max_concurrent` when set, otherwise 16.
    #[serde(default)]
    pub(crate) max_concurrent_compute: Option<usize>,
    /// Maximum concurrent I/O sessions (G8/E8) per pass. Defaults to
    /// `max_concurrent` when set, otherwise 8.
    #[serde(default)]
    pub(crate) max_concurrent_io: Option<usize>,
    #[serde(default = "default_batch_timeout_ms")]
    pub(crate) batch_timeout_ms: u64,
    #[serde(default = "default_chunk_timeout_secs")]
    pub(crate) chunk_timeout_secs: u64,
    #[serde(default = "default_chunk_stall_strikes")]
    pub(crate) chunk_stall_strikes: u32,
    #[serde(default = "default_transfer_outbox_depth")]
    pub(crate) transfer_outbox_depth: usize,
}

impl GarblingSection {
    /// Effective Compute-pass concurrency cap (`max_concurrent_compute`,
    /// falling back to legacy `max_concurrent`, then the default 16).
    pub(crate) fn effective_max_concurrent_compute(&self) -> usize {
        self.max_concurrent_compute
            .or(self.max_concurrent)
            .unwrap_or(DEFAULT_GARBLING_MAX_CONCURRENT_COMPUTE)
    }

    /// Effective I/O-pass concurrency cap (`max_concurrent_io`, falling back
    /// to legacy `max_concurrent`, then the default 8).
    pub(crate) fn effective_max_concurrent_io(&self) -> usize {
        self.max_concurrent_io
            .or(self.max_concurrent)
            .unwrap_or(DEFAULT_GARBLING_MAX_CONCURRENT_IO)
    }
}

impl Default for GarblingSection {
    fn default() -> Self {
        Self {
            worker_threads: default_garbling_worker_threads(),
            max_concurrent: None,
            max_concurrent_compute: None,
            max_concurrent_io: None,
            batch_timeout_ms: default_batch_timeout_ms(),
            chunk_timeout_secs: default_chunk_timeout_secs(),
            chunk_stall_strikes: default_chunk_stall_strikes(),
            transfer_outbox_depth: default_transfer_outbox_depth(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SmExecutorSection {
    #[serde(default = "default_command_queue_size")]
    pub(crate) command_queue_size: usize,
}

/// JSON-RPC server configuration.
///
/// # Security
///
/// The RPC server is **unauthenticated**. It is intended to be reached only
/// by the operator's own bridge node on a trusted internal network (typically
/// a loopback bind, a container-network bind, or a private VPC subnet).
///
/// The RPC surface exposes lifecycle-changing methods (setup, deposit
/// transitions, adaptor-sig completion, fault-secret signing) and must not
/// be exposed to the public internet or to peers. Operators are responsible
/// for firewalling `bind_addr` accordingly. The binary emits a `WARN` on
/// startup if `bind_addr` is not a loopback address, and a louder one if
/// it's a wildcard address (`0.0.0.0` / `::`) that exposes the API on
/// every interface the host has.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RpcConfig {
    pub(crate) bind_addr: String,
}

fn parse_socket_addr(value: &str) -> Result<SocketAddr> {
    // Try direct parse first (IP:port), fall back to DNS resolution (hostname:port).
    if let Ok(addr) = value.parse() {
        return Ok(addr);
    }
    use std::net::ToSocketAddrs;
    value
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve address `{value}`"))?
        .next()
        .with_context(|| format!("no addresses found for `{value}`"))
}

/// Split a `host:port` config string into its parts WITHOUT performing DNS
/// resolution. Accepts IPv4 literals (`127.0.0.1:9000`), bracketed IPv6
/// literals (`[::1]:9000`), and hostnames (`peer.example.com:9000`). Bare
/// (unbracketed) IPv6 literals are rejected because the host:port split is
/// ambiguous — operators must bracket.
fn parse_host_port(value: &str) -> Result<(String, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .with_context(|| format!("invalid bracketed address `{value}`"))?;
        if host.is_empty() {
            bail!("address `{value}` has empty host");
        }
        let port = port
            .parse::<u16>()
            .with_context(|| format!("invalid port in `{value}`"))?;
        return Ok((host.to_string(), port));
    }
    let (host, port) = value
        .rsplit_once(':')
        .with_context(|| format!("address `{value}` must be in `host:port` form"))?;
    if host.is_empty() {
        bail!("address `{value}` has empty host");
    }
    // Reject bare IPv6: a host portion that itself contains ':' means the
    // user wrote `2001:db8::1:9000`, which rsplit_once would mis-parse
    // (the last `:9000` segment is `0` not the intended port).
    if host.contains(':') {
        bail!(
            "address `{value}` looks like a bare IPv6 literal; use bracketed form `[<addr>]:<port>`"
        );
    }
    let port = port
        .parse::<u16>()
        .with_context(|| format!("invalid port in `{value}`"))?;
    Ok((host.to_string(), port))
}

fn decode_signing_key(value: &str) -> Result<SigningKey> {
    let bytes = decode_exact_hex::<32>(value, "signing key")?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn decode_peer_id(value: &str) -> Result<PeerId> {
    Ok(PeerId::from_bytes(decode_exact_hex::<32>(
        value, "peer id",
    )?))
}

fn decode_exact_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let value = value.trim();
    if value.len() != N * 2 {
        bail!(
            "{label} must be exactly {} hex characters, got {}",
            N * 2,
            value.len()
        );
    }

    let mut out = [0u8; N];
    for (i, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let chunk = std::str::from_utf8(chunk).context("hex input was not valid utf-8")?;
        out[i] = u8::from_str_radix(chunk, 16)
            .map_err(|e| anyhow!("invalid hex in {label} at byte {i}: {e}"))?;
    }
    Ok(out)
}

const DEFAULT_LOG_FILTER: &str = "info";
const DEFAULT_KEEP_ALIVE_INTERVAL_SECS: u64 = 5;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 30;
const DEFAULT_RECONNECT_BACKOFF_SECS: u64 = 1;
const DEFAULT_PROTOCOL_FIRST_PAYLOAD_TIMEOUT_SECS: u64 =
    NetServiceConfig::DEFAULT_PROTOCOL_FIRST_PAYLOAD_TIMEOUT.as_secs();
/// One day; far above any realistic transfer and well clear of deadline overflow.
const MAX_PROTOCOL_FIRST_PAYLOAD_TIMEOUT_SECS: u64 = 24 * 60 * 60;
const DEFAULT_OPEN_TIMEOUT_SECS: u64 = 5;
const DEFAULT_ACK_TIMEOUT_SECS: u64 = 10;
const DEFAULT_LIGHT_POOL_THREADS: usize = 1;
// A setup burst from one peer can queue about 360 light-pool actions. Three
// peers can queue more than 1000 at the worst moment. A default of 32 leaves
// no headroom, so sends and acks from other peers wait behind stalled bulk
// receives. These tasks park on async I/O, and each unused slot costs a few
// KB.
const DEFAULT_LIGHT_POOL_CONCURRENCY: usize = 512;
const DEFAULT_HEAVY_POOL_THREADS: usize = 2;
// The heavy pool runs CPU-bound work. More concurrency than a small multiple
// of the thread count only makes the queue longer.
const DEFAULT_HEAVY_POOL_CONCURRENCY: usize = 8;
const DEFAULT_GARBLING_WORKER_THREADS: usize = 4;
const DEFAULT_GARBLING_MAX_CONCURRENT_COMPUTE: usize = 16;
const DEFAULT_GARBLING_MAX_CONCURRENT_IO: usize = 8;
const DEFAULT_BATCH_TIMEOUT_MS: u64 = 20_000;
const DEFAULT_CHUNK_TIMEOUT_SECS: u64 = 30;
const DEFAULT_SUBMISSION_QUEUE_SIZE: usize = 256;
const DEFAULT_COMPLETION_QUEUE_SIZE: usize = 256;
const DEFAULT_COMMAND_QUEUE_SIZE: usize = 256;
const DEFAULT_S3_REQUEST_TIMEOUT_SECS: u64 = 2 * 60 * 60;
const DEFAULT_S3_CONNECT_TIMEOUT_SECS: u64 = 5;
/// Required margin between the coordinator's per-worker finish wait and a
/// transfer session's outbox drain timeout, leaving room for drain
/// cancellation and stream reset.
const COORDINATOR_FINISH_TIMEOUT_MARGIN: Duration = Duration::from_secs(30);
const _: () = assert!(
    COORDINATOR_FINISH_TIMEOUT.as_nanos()
        >= DRAIN_FINISH_TIMEOUT.as_nanos() + COORDINATOR_FINISH_TIMEOUT_MARGIN.as_nanos(),
    "COORDINATOR_FINISH_TIMEOUT must exceed DRAIN_FINISH_TIMEOUT by at least 30 seconds"
);
pub(crate) const MIB: usize = 1024 * 1024;
const DEFAULT_S3_PART_BUFFER_SIZE_MIB: usize = mosaic_storage_s3::DEFAULT_PART_BUFFER_SIZE / MIB;
const MIN_S3_PART_BUFFER_SIZE_MIB: usize = mosaic_storage_s3::MIN_PART_SIZE / MIB;
/// S3 caps individual parts at 5 GiB.
const MAX_S3_PART_BUFFER_SIZE_MIB: usize = 5 * 1024;

fn default_log_filter() -> String {
    DEFAULT_LOG_FILTER.to_string()
}

const fn default_keep_alive_interval_secs() -> u64 {
    DEFAULT_KEEP_ALIVE_INTERVAL_SECS
}

const fn default_idle_timeout_secs() -> u64 {
    DEFAULT_IDLE_TIMEOUT_SECS
}

const fn default_reconnect_backoff_secs() -> u64 {
    DEFAULT_RECONNECT_BACKOFF_SECS
}

const fn default_protocol_first_payload_timeout_secs() -> u64 {
    DEFAULT_PROTOCOL_FIRST_PAYLOAD_TIMEOUT_SECS
}

const fn default_open_timeout_secs() -> u64 {
    DEFAULT_OPEN_TIMEOUT_SECS
}

const fn default_ack_timeout_secs() -> u64 {
    DEFAULT_ACK_TIMEOUT_SECS
}

const fn default_garbling_worker_threads() -> usize {
    DEFAULT_GARBLING_WORKER_THREADS
}

const fn default_batch_timeout_ms() -> u64 {
    DEFAULT_BATCH_TIMEOUT_MS
}

const fn default_chunk_timeout_secs() -> u64 {
    DEFAULT_CHUNK_TIMEOUT_SECS
}

const fn default_chunk_stall_strikes() -> u32 {
    3
}

const fn default_transfer_outbox_depth() -> usize {
    8
}

const fn default_submission_queue_size() -> usize {
    DEFAULT_SUBMISSION_QUEUE_SIZE
}

const fn default_completion_queue_size() -> usize {
    DEFAULT_COMPLETION_QUEUE_SIZE
}

const fn default_command_queue_size() -> usize {
    DEFAULT_COMMAND_QUEUE_SIZE
}

const fn default_s3_request_timeout_secs() -> u64 {
    DEFAULT_S3_REQUEST_TIMEOUT_SECS
}

const fn default_s3_connect_timeout_secs() -> u64 {
    DEFAULT_S3_CONNECT_TIMEOUT_SECS
}

const fn default_s3_part_buffer_size_mib() -> usize {
    DEFAULT_S3_PART_BUFFER_SIZE_MIB
}

#[cfg(test)]
mod tests {
    use object_store::ClientConfigKey;

    use super::*;

    #[test]
    fn parse_host_port_accepts_ipv4_and_hostname_and_bracketed_ipv6() {
        assert_eq!(
            parse_host_port("127.0.0.1:9000").unwrap(),
            ("127.0.0.1".to_string(), 9000)
        );
        assert_eq!(
            parse_host_port("operator.example.com:9000").unwrap(),
            ("operator.example.com".to_string(), 9000)
        );
        assert_eq!(
            parse_host_port("[::1]:9000").unwrap(),
            ("::1".to_string(), 9000)
        );
    }

    #[test]
    fn parse_host_port_rejects_bare_ipv6_empty_host_and_missing_port() {
        let err = parse_host_port("2001:db8::1:9000").unwrap_err();
        assert!(err.to_string().contains("bracketed"));

        let err = parse_host_port(":9000").unwrap_err();
        assert!(err.to_string().contains("empty host"));

        let err = parse_host_port("[]:9000").unwrap_err();
        assert!(err.to_string().contains("empty host"));

        let err = parse_host_port("operator.example.com").unwrap_err();
        assert!(err.to_string().contains("host:port"));
    }

    fn sample_config_toml(circuit_path: &Path) -> String {
        format!(
            r#"
[logging]
filter = "debug"

[circuit]
path = "{}"

[network]
signing_key_hex = "1111111111111111111111111111111111111111111111111111111111111111"
bind_addr = "127.0.0.1:7000"

[[network.peers]]
peer_id_hex = "2222222222222222222222222222222222222222222222222222222222222222"
addr = "127.0.0.1:7001"

[storage]
cluster_file = "/etc/foundationdb/fdb.cluster"

[table_store]
backend = "local_filesystem"
root = "/var/lib/mosaic/tables"
prefix = "tables"

[job_scheduler]

[sm_executor]

[rpc]
bind_addr = "127.0.0.1:8080"
"#,
            circuit_path.display()
        )
    }

    fn sample_s3_config_toml(circuit_path: &Path, extra_table_store: &str) -> String {
        format!(
            r#"
[logging]
filter = "debug"

[circuit]
path = "{}"

[network]
signing_key_hex = "1111111111111111111111111111111111111111111111111111111111111111"
bind_addr = "127.0.0.1:7000"

[[network.peers]]
peer_id_hex = "2222222222222222222222222222222222222222222222222222222222222222"
addr = "127.0.0.1:7001"

[storage]
cluster_file = "/etc/foundationdb/fdb.cluster"

[table_store]
backend = "s3_compatible"
bucket = "bucket"
region = "us-east-1"
prefix = "tables"
{extra_table_store}

[job_scheduler]

[sm_executor]

[rpc]
bind_addr = "127.0.0.1:8080"
"#,
            circuit_path.display()
        )
    }

    #[test]
    fn config_deserializes_with_defaults() {
        let path = std::env::current_exe().expect("current executable path");
        let config: MosaicConfig =
            toml::from_str(&sample_config_toml(&path)).expect("config should parse");

        assert_eq!(config.logging.filter, "debug");
        assert_eq!(config.network.protocol_first_payload_timeout_secs, 5);
        assert_eq!(
            config.network.congestion_controller,
            CongestionControllerSetting::Cubic
        );
        assert_eq!(
            config.network.client.open_timeout_secs,
            DEFAULT_OPEN_TIMEOUT_SECS
        );
        assert_eq!(
            config.network.client.ack_timeout_secs,
            DEFAULT_ACK_TIMEOUT_SECS
        );
        assert_eq!(
            config.job_scheduler.submission_queue_size,
            DEFAULT_SUBMISSION_QUEUE_SIZE
        );
        assert_eq!(
            config.job_scheduler.completion_queue_size,
            DEFAULT_COMPLETION_QUEUE_SIZE
        );
        assert_eq!(
            config.sm_executor.command_queue_size,
            DEFAULT_COMMAND_QUEUE_SIZE
        );
    }

    #[test]
    fn congestion_controller_parses_bbr_and_rejects_unknown_values() {
        let path = std::env::current_exe().expect("current executable path");
        let with_controller = |value: &str| {
            sample_config_toml(&path).replace(
                "bind_addr = \"127.0.0.1:7000\"\n",
                &format!("bind_addr = \"127.0.0.1:7000\"\ncongestion_controller = \"{value}\"\n"),
            )
        };

        let config: MosaicConfig =
            toml::from_str(&with_controller("bbr")).expect("config should parse");
        assert_eq!(
            config
                .build_net_service_config()
                .unwrap()
                .congestion_controller,
            CongestionController::Bbr
        );

        assert!(toml::from_str::<MosaicConfig>(&with_controller("reno")).is_err());
    }

    #[test]
    fn absent_pool_tables_use_each_pool_default() {
        let path = std::env::current_exe().expect("current executable path");
        let config: MosaicConfig =
            toml::from_str(&sample_config_toml(&path)).expect("config should parse");
        let scheduler = config.build_job_scheduler_config();

        assert_eq!(scheduler.light.threads, DEFAULT_LIGHT_POOL_THREADS);
        assert_eq!(
            scheduler.light.concurrency_per_worker,
            DEFAULT_LIGHT_POOL_CONCURRENCY
        );
        assert_eq!(scheduler.heavy.threads, DEFAULT_HEAVY_POOL_THREADS);
        assert_eq!(
            scheduler.heavy.concurrency_per_worker,
            DEFAULT_HEAVY_POOL_CONCURRENCY
        );
    }

    /// A pool table that names one key must keep its own pool's default for
    /// the other key. The light and heavy pools once shared one serde field
    /// default, so a heavy table without `concurrency_per_worker` took the
    /// light pool value.
    #[test]
    fn partial_pool_tables_keep_their_own_pool_defaults() {
        let path = std::env::current_exe().expect("current executable path");
        let toml_text = sample_config_toml(&path).replace(
            "[job_scheduler]\n",
            "[job_scheduler]\n\n[job_scheduler.light]\nconcurrency_per_worker = 64\n\n\
             [job_scheduler.heavy]\nthreads = 4\n",
        );
        let config: MosaicConfig = toml::from_str(&toml_text).expect("config should parse");
        let scheduler = config.build_job_scheduler_config();

        // The heavy table names only `threads`.
        assert_eq!(scheduler.heavy.threads, 4);
        assert_eq!(
            scheduler.heavy.concurrency_per_worker,
            DEFAULT_HEAVY_POOL_CONCURRENCY
        );
        // The light table names only `concurrency_per_worker`.
        assert_eq!(scheduler.light.threads, DEFAULT_LIGHT_POOL_THREADS);
        assert_eq!(scheduler.light.concurrency_per_worker, 64);
    }

    #[test]
    fn validate_rejects_zero_pool_concurrency() {
        let path = std::env::current_exe().expect("current executable path");
        let toml_text = sample_config_toml(&path).replace(
            "[job_scheduler]\n",
            "[job_scheduler]\n\n[job_scheduler.heavy]\nconcurrency_per_worker = 0\n",
        );
        let config: MosaicConfig = toml::from_str(&toml_text).expect("config should parse");

        let error = config.validate().expect_err("config should be rejected");
        assert!(
            error
                .to_string()
                .contains("concurrency_per_worker must be greater than zero"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn protocol_first_payload_timeout_is_configurable_and_bounded() {
        let path = std::env::current_exe().expect("current executable path");
        let with_timeout = |secs: u64| {
            let toml_text = sample_config_toml(&path).replace(
                "bind_addr = \"127.0.0.1:7000\"\n",
                &format!(
                    "bind_addr = \"127.0.0.1:7000\"\nprotocol_first_payload_timeout_secs = {secs}\n"
                ),
            );
            toml::from_str::<MosaicConfig>(&toml_text).expect("config should parse")
        };

        let config = with_timeout(300);
        config.validate().expect("config should validate");
        assert_eq!(
            config
                .build_net_service_config()
                .unwrap()
                .protocol_first_payload_timeout,
            Duration::from_secs(300)
        );

        for secs in [0, MAX_PROTOCOL_FIRST_PAYLOAD_TIMEOUT_SECS + 1] {
            let error = with_timeout(secs)
                .validate()
                .expect_err("config should be rejected");
            assert!(
                error
                    .to_string()
                    .contains("protocol_first_payload_timeout_secs must be between"),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn validate_accepts_existing_circuit_path() {
        let path = std::env::current_exe().expect("current executable path");
        let config: MosaicConfig =
            toml::from_str(&sample_config_toml(&path)).expect("config should parse");

        config.validate().expect("config should validate");
    }

    #[test]
    fn s3_timeout_defaults_are_applied() {
        let path = std::env::current_exe().expect("current executable path");
        let config: MosaicConfig = toml::from_str(&sample_s3_config_toml(
            &path,
            "request_timeout_secs = 7200\nconnect_timeout_secs = 5",
        ))
        .expect("config should parse");

        let options = config
            .table_store
            .backend
            .build_s3_client_options()
            .expect("s3 backend should build client options");

        let expected = ClientOptions::new()
            .with_timeout(Duration::from_secs(DEFAULT_S3_REQUEST_TIMEOUT_SECS))
            .with_connect_timeout(Duration::from_secs(DEFAULT_S3_CONNECT_TIMEOUT_SECS));

        assert_eq!(
            options.get_config_value(&ClientConfigKey::Timeout),
            expected.get_config_value(&ClientConfigKey::Timeout)
        );
        assert_eq!(
            options.get_config_value(&ClientConfigKey::ConnectTimeout),
            expected.get_config_value(&ClientConfigKey::ConnectTimeout)
        );
    }

    #[test]
    fn s3_timeout_overrides_are_applied() {
        let path = std::env::current_exe().expect("current executable path");
        let config: MosaicConfig = toml::from_str(&sample_s3_config_toml(
            &path,
            "request_timeout_secs = 900\nconnect_timeout_secs = 9",
        ))
        .expect("config should parse");

        let options = config
            .table_store
            .backend
            .build_s3_client_options()
            .expect("s3 backend should build client options");

        let expected = ClientOptions::new()
            .with_timeout(Duration::from_secs(900))
            .with_connect_timeout(Duration::from_secs(9));

        assert_eq!(
            options.get_config_value(&ClientConfigKey::Timeout),
            expected.get_config_value(&ClientConfigKey::Timeout)
        );
        assert_eq!(
            options.get_config_value(&ClientConfigKey::ConnectTimeout),
            expected.get_config_value(&ClientConfigKey::ConnectTimeout)
        );
    }

    #[test]
    fn s3_allow_http_is_applied_to_client_options() {
        let path = std::env::current_exe().expect("current executable path");

        for (extra, expected) in [("", "false"), ("allow_http = true", "true")] {
            let config: MosaicConfig =
                toml::from_str(&sample_s3_config_toml(&path, extra)).expect("config should parse");
            let options = config
                .table_store
                .backend
                .build_s3_client_options()
                .expect("s3 backend should build client options");

            assert_eq!(
                options
                    .get_config_value(&ClientConfigKey::AllowHttp)
                    .as_deref(),
                Some(expected)
            );
        }
    }

    #[test]
    fn s3_part_buffer_size_defaults_and_overrides() {
        let path = std::env::current_exe().expect("current executable path");

        let config: MosaicConfig =
            toml::from_str(&sample_s3_config_toml(&path, "")).expect("config should parse");
        let TableStoreBackend::S3Compatible {
            part_buffer_size_mib,
            ..
        } = &config.table_store.backend
        else {
            panic!("expected s3 backend");
        };
        assert_eq!(*part_buffer_size_mib, DEFAULT_S3_PART_BUFFER_SIZE_MIB);

        let config: MosaicConfig =
            toml::from_str(&sample_s3_config_toml(&path, "part_buffer_size_mib = 64"))
                .expect("config should parse");
        let TableStoreBackend::S3Compatible {
            part_buffer_size_mib,
            ..
        } = &config.table_store.backend
        else {
            panic!("expected s3 backend");
        };
        assert_eq!(*part_buffer_size_mib, 64);
        config.validate().expect("config should validate");
    }

    #[test]
    fn validate_rejects_part_buffer_size_outside_s3_limits() {
        let path = std::env::current_exe().expect("current executable path");

        for (value, expected) in [
            ("part_buffer_size_mib = 4", "must be at least"),
            ("part_buffer_size_mib = 5121", "must be at most"),
        ] {
            let config: MosaicConfig =
                toml::from_str(&sample_s3_config_toml(&path, value)).expect("config should parse");
            let error = config.validate().expect_err("config should be rejected");
            assert!(
                error.to_string().contains(expected),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn validate_accepts_s3_default_credential_chain() {
        let path = std::env::current_exe().expect("current executable path");
        let config: MosaicConfig = toml::from_str(&sample_s3_config_toml(
            &path,
            "request_timeout_secs = 7200\nconnect_timeout_secs = 5",
        ))
        .expect("config should parse");

        config.validate().expect("config should validate");
    }

    #[test]
    fn validate_accepts_s3_static_credentials_with_optional_token() {
        let path = std::env::current_exe().expect("current executable path");
        let config: MosaicConfig = toml::from_str(&sample_s3_config_toml(
            &path,
            r#"
access_key_id = "access"
secret_access_key = "secret"
session_token = "token"
"#,
        ))
        .expect("config should parse");

        config.validate().expect("config should validate");
    }

    #[test]
    fn validate_rejects_s3_session_token_without_static_credentials() {
        let path = std::env::current_exe().expect("current executable path");
        let config: MosaicConfig = toml::from_str(&sample_s3_config_toml(
            &path,
            r#"
session_token = "token"
"#,
        ))
        .expect("config should parse");

        let error = config.validate().expect_err("config should be rejected");
        assert!(
            error
                .to_string()
                .contains("table_store.session_token requires table_store.access_key_id"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn garbling_concurrency_defaults_and_validates_with_16_compute_8_io() {
        let path = std::env::current_exe().expect("current executable path");
        let config: MosaicConfig =
            toml::from_str(&sample_config_toml(&path)).expect("config should parse");
        let scheduler = config.build_job_scheduler_config();

        assert_eq!(scheduler.garbling.max_concurrent_compute, 16);
        assert_eq!(scheduler.garbling.max_concurrent_io, 8);
        config
            .validate()
            .expect("default 16 compute / 8 io must pass BULK_READ_TIMEOUT validation");
    }

    #[test]
    fn garbling_concurrency_supports_split_overrides_and_legacy_fallback() {
        let path = std::env::current_exe().expect("current executable path");

        // Explicit split fields with high compute concurrency still pass BULK_READ_TIMEOUT.
        let split_toml = sample_config_toml(&path).replace(
            "[job_scheduler]\n",
            "[job_scheduler]\n\n[job_scheduler.garbling]\n\
             max_concurrent_compute = 32\nmax_concurrent_io = 8\n",
        );
        let split: MosaicConfig = toml::from_str(&split_toml).expect("split config should parse");
        let scheduler = split.build_job_scheduler_config();
        assert_eq!(scheduler.garbling.max_concurrent_compute, 32);
        assert_eq!(scheduler.garbling.max_concurrent_io, 8);
        split
            .validate()
            .expect("high compute concurrency must validate");

        // Legacy `max_concurrent` maps to both compute and io when split fields are omitted.
        let legacy_toml = sample_config_toml(&path).replace(
            "[job_scheduler]\n",
            "[job_scheduler]\n\n[job_scheduler.garbling]\nmax_concurrent = 4\n",
        );
        let legacy: MosaicConfig =
            toml::from_str(&legacy_toml).expect("legacy config should parse");
        let scheduler = legacy.build_job_scheduler_config();
        assert_eq!(scheduler.garbling.max_concurrent_compute, 4);
        assert_eq!(scheduler.garbling.max_concurrent_io, 4);
        legacy.validate().expect("legacy config must validate");

        // Oversized `max_concurrent_io` still trips the BULK_READ_TIMEOUT guard.
        let bad_io_toml = sample_config_toml(&path).replace(
            "[job_scheduler]\n",
            "[job_scheduler]\n\n[job_scheduler.garbling]\n\
             max_concurrent_compute = 16\nmax_concurrent_io = 16\n",
        );
        let bad_io: MosaicConfig = toml::from_str(&bad_io_toml).expect("config should parse");
        let err = bad_io.validate().expect_err("oversized io cap must fail");
        assert!(
            err.to_string().contains("max_concurrent_io"),
            "unexpected error: {err}"
        );
    }
}
