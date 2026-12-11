//! Asynchronous non-blocking PCAPNG recorder and named session manager.
//!
//! Signaling and 5 Gbps user-plane workers enqueue packets via a bounded channel
//! (`try_send`). When disk I/O falls behind, excess packets are dropped immediately
//! and accounted for via atomic `dropped_packets` counters rather than blocking callers.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};

use crate::error::PcapError;
use crate::pcapng::{
    current_timestamp_ns, write_default_headers, write_epb, DEFAULT_SNAPLEN, INTERFACE_NAS_PLAIN,
    INTERFACE_S1_MME, INTERFACE_S1_U,
};
use crate::synth::{synth_eth_ipv4_sctp_s1ap, synth_eth_ipv4_udp_gtpu};

/// Default bounded queue depth (packets) per `PcapRecorder`.
pub const DEFAULT_CHANNEL_CAPACITY: usize = 16_384;

/// Size of the userspace `BufWriter` buffer (256 KiB) for batched disk writes.
const DISK_BUF_CAPACITY: usize = 256 * 1024;

/// Maximum packets drained in a single write batch before flushing.
const MAX_BATCH_DRAIN: usize = 128;

/// GTP-U recording policy for S1-U packets on Interface 2 (`s1-u`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PcapGtpuMode {
    /// Do not record any GTP-U packets.
    Off,
    /// Record only GTP-U control messages (Echo Request/Response, End Marker, Error Indication).
    #[default]
    ControlOnly,
    /// Record all GTP-U control messages plus 1 out of every `gtpu_sample_rate` G-PDU data packets.
    Sampled,
    /// Record every GTP-U control and G-PDU packet.
    All,
}

impl fmt::Display for PcapGtpuMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("off"),
            Self::ControlOnly => f.write_str("control_only"),
            Self::Sampled => f.write_str("sampled"),
            Self::All => f.write_str("all"),
        }
    }
}

impl From<mme_common::PcapGtpuMode> for PcapGtpuMode {
    fn from(mode: mme_common::PcapGtpuMode) -> Self {
        match mode {
            mme_common::PcapGtpuMode::Off => Self::Off,
            mme_common::PcapGtpuMode::HeadersOnly => Self::ControlOnly,
            mme_common::PcapGtpuMode::Full => Self::All,
        }
    }
}

/// Summary statistics returned when a `PcapRecorder` is flushed and closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapStats {
    /// Final `.pcapng` output file path on disk.
    pub path: PathBuf,
    /// Total bytes written to the `.pcapng` file (including SHB, IDBs, and all EPBs).
    pub bytes_written: u64,
    /// Number of S1AP frames written to IF 0 (`s1-mme`).
    pub s1ap_packets: u64,
    /// Number of decrypted plain NAS frames written to IF 1 (`nas-plain`).
    pub plain_nas_packets: u64,
    /// Number of GTP-U frames written to IF 2 (`s1-u`).
    pub gtpu_packets: u64,
    /// Number of packets dropped due to bounded-channel backpressure.
    pub dropped_packets: u64,
}

impl PcapStats {
    /// Returns the total number of packets successfully written across all interfaces.
    pub const fn total_packets(&self) -> u64 {
        self.s1ap_packets + self.plain_nas_packets + self.gtpu_packets
    }
}

enum CaptureCommand {
    S1ap {
        timestamp_ns: u64,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        stream_id: u16,
        tsn: u32,
        payload: Vec<u8>,
        comment: Option<String>,
    },
    PlainNas {
        timestamp_ns: u64,
        payload: Vec<u8>,
        comment: String,
    },
    Gtpu {
        timestamp_ns: u64,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: Vec<u8>,
    },
    Shutdown,
}

struct RecorderShared {
    tx: mpsc::Sender<CaptureCommand>,
    path: PathBuf,
    gtpu_mode: PcapGtpuMode,
    gtpu_sample_rate: u32,
    tsn_counter: AtomicU32,
    gtpu_data_counter: AtomicU64,
    dropped_packets: AtomicU64,
}

impl RecorderShared {
    fn try_enqueue(&self, cmd: CaptureCommand) {
        if let Err(err) = self.tx.try_send(cmd) {
            match err {
                mpsc::error::TrySendError::Full(_) => {
                    self.dropped_packets.fetch_add(1, Ordering::Relaxed);
                }
                mpsc::error::TrySendError::Closed(_) => {
                    // Recorder is shutting down; ignore silently.
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_s1ap(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        stream_id: u16,
        payload: &[u8],
        comment: Option<String>,
    ) {
        let tsn = self.tsn_counter.fetch_add(1, Ordering::Relaxed);
        let timestamp_ns = current_timestamp_ns();
        self.try_enqueue(CaptureCommand::S1ap {
            timestamp_ns,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            stream_id,
            tsn,
            payload: payload.to_vec(),
            comment,
        });
    }

    fn record_plain_nas(&self, payload: &[u8], comment: String) {
        let timestamp_ns = current_timestamp_ns();
        self.try_enqueue(CaptureCommand::PlainNas {
            timestamp_ns,
            payload: payload.to_vec(),
            comment,
        });
    }

    fn record_gtpu(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
        is_control_gtpu: bool,
    ) {
        match self.gtpu_mode {
            PcapGtpuMode::Off => return,
            PcapGtpuMode::ControlOnly => {
                if !is_control_gtpu {
                    return;
                }
            }
            PcapGtpuMode::Sampled => {
                if !is_control_gtpu {
                    let seq = self.gtpu_data_counter.fetch_add(1, Ordering::Relaxed);
                    let rate = u64::from(self.gtpu_sample_rate.max(1));
                    if !seq.is_multiple_of(rate) {
                        return;
                    }
                }
            }
            PcapGtpuMode::All => {}
        }

        let timestamp_ns = current_timestamp_ns();
        self.try_enqueue(CaptureCommand::Gtpu {
            timestamp_ns,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            payload: payload.to_vec(),
        });
    }
}

/// Cheaply cloneable, thread-safe handle for enqueuing packets into an active `PcapRecorder`.
#[derive(Clone)]
pub struct PcapHandle {
    shared: Arc<RecorderShared>,
}

impl fmt::Debug for PcapHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcapHandle")
            .field("path", &self.shared.path)
            .field("gtpu_mode", &self.shared.gtpu_mode)
            .field("gtpu_sample_rate", &self.shared.gtpu_sample_rate)
            .field("dropped_packets", &self.dropped_packets())
            .finish()
    }
}

impl PcapHandle {
    /// Records an S1AP PDU synthesized inside Ethernet + IPv4 + SCTP (PPID=18) on IF 0 (`s1-mme`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_s1ap(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        stream_id: u16,
        payload: &[u8],
        comment: Option<String>,
    ) {
        self.shared.record_s1ap(
            src_ip, src_port, dst_ip, dst_port, stream_id, payload, comment,
        );
    }

    /// Records a decrypted plain NAS companion frame on IF 1 (`nas-plain`, `LINKTYPE_USER0`).
    pub fn record_plain_nas(&self, payload: &[u8], comment: String) {
        self.shared.record_plain_nas(payload, comment);
    }

    /// Records a GTP-U packet synthesized inside Ethernet + IPv4 + UDP on IF 2 (`s1-u`),
    /// respecting the recorder's configured `PcapGtpuMode` and sampling rate.
    pub fn record_gtpu(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
        is_control_gtpu: bool,
    ) {
        self.shared
            .record_gtpu(src_ip, src_port, dst_ip, dst_port, payload, is_control_gtpu);
    }

    /// Returns the number of packets dropped so far due to bounded-channel backpressure.
    pub fn dropped_packets(&self) -> u64 {
        self.shared.dropped_packets.load(Ordering::Relaxed)
    }

    /// Returns the output `.pcapng` path associated with this recorder.
    pub fn path(&self) -> &Path {
        &self.shared.path
    }
}

/// Thread-safe asynchronous PCAPNG recorder backed by a dedicated writer thread
/// and bounded non-blocking channel backpressure.
pub struct PcapRecorder {
    shared: Arc<RecorderShared>,
    done_rx: oneshot::Receiver<Result<PcapStats, PcapError>>,
}

impl fmt::Debug for PcapRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcapRecorder")
            .field("path", &self.shared.path)
            .field("gtpu_mode", &self.shared.gtpu_mode)
            .field("gtpu_sample_rate", &self.shared.gtpu_sample_rate)
            .field("dropped_packets", &self.dropped_packets())
            .finish()
    }
}

impl PcapRecorder {
    /// Starts a new PCAPNG recording session writing to `path` with the default bounded queue capacity.
    pub fn start(
        path: impl AsRef<Path>,
        gtpu_mode: PcapGtpuMode,
        gtpu_sample_rate: u32,
    ) -> Result<Self, PcapError> {
        Self::start_with_capacity(path, gtpu_mode, gtpu_sample_rate, DEFAULT_CHANNEL_CAPACITY)
    }

    /// Starts a new PCAPNG recording session with an explicit bounded channel capacity.
    pub fn start_with_capacity(
        path: impl AsRef<Path>,
        gtpu_mode: PcapGtpuMode,
        gtpu_sample_rate: u32,
        channel_capacity: usize,
    ) -> Result<Self, PcapError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| PcapError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }

        let file = File::create(&path_buf).map_err(|source| PcapError::Io {
            path: path_buf.clone(),
            source,
        })?;
        let mut writer = BufWriter::with_capacity(DISK_BUF_CAPACITY, file);

        // Write SHB + 3 IDBs upfront so the file is immediately valid even if 0 packets arrive.
        let mut hdr_buf = BytesMut::with_capacity(512);
        write_default_headers(&mut hdr_buf);
        writer.write_all(&hdr_buf).map_err(|source| PcapError::Io {
            path: path_buf.clone(),
            source,
        })?;
        writer.flush().map_err(|source| PcapError::Io {
            path: path_buf.clone(),
            source,
        })?;
        let initial_bytes = hdr_buf.len() as u64;

        let cap = channel_capacity.max(1);
        let (tx, rx) = mpsc::channel::<CaptureCommand>(cap);
        let (done_tx, done_rx) = oneshot::channel();

        let shared = Arc::new(RecorderShared {
            tx,
            path: path_buf.clone(),
            gtpu_mode,
            gtpu_sample_rate,
            tsn_counter: AtomicU32::new(1),
            gtpu_data_counter: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
        });

        let writer_shared = Arc::clone(&shared);
        let thread_path = path_buf.clone();
        std::thread::Builder::new()
            .name("mme-pcap-writer".to_string())
            .spawn(move || {
                let result = run_writer_loop(
                    writer,
                    rx,
                    thread_path,
                    initial_bytes,
                    writer_shared,
                );
                let _ = done_tx.send(result);
            })
            .map_err(|source| PcapError::Io {
                path: path_buf,
                source,
            })?;

        Ok(Self { shared, done_rx })
    }

    /// Returns a cheaply cloneable handle that can enqueue packets from any task or thread.
    pub fn handle(&self) -> PcapHandle {
        PcapHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Records an S1AP PDU synthesized inside Ethernet + IPv4 + SCTP (PPID=18) on IF 0 (`s1-mme`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_s1ap(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        stream_id: u16,
        payload: &[u8],
        comment: Option<String>,
    ) {
        self.shared.record_s1ap(
            src_ip, src_port, dst_ip, dst_port, stream_id, payload, comment,
        );
    }

    /// Records a decrypted plain NAS companion frame on IF 1 (`nas-plain`, `LINKTYPE_USER0`).
    pub fn record_plain_nas(&self, payload: &[u8], comment: String) {
        self.shared.record_plain_nas(payload, comment);
    }

    /// Records a GTP-U packet synthesized inside Ethernet + IPv4 + UDP on IF 2 (`s1-u`),
    /// respecting `PcapGtpuMode::Off | ControlOnly | Sampled | All`.
    pub fn record_gtpu(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
        is_control_gtpu: bool,
    ) {
        self.shared
            .record_gtpu(src_ip, src_port, dst_ip, dst_port, payload, is_control_gtpu);
    }

    /// Returns the number of packets dropped so far due to bounded-channel backpressure.
    pub fn dropped_packets(&self) -> u64 {
        self.shared.dropped_packets.load(Ordering::Relaxed)
    }

    /// Returns the output `.pcapng` path.
    pub fn path(&self) -> &Path {
        &self.shared.path
    }

    /// Signals the writer to drain all queued packets, flush to disk, close the file,
    /// and return final capture statistics.
    pub async fn flush_and_close(self) -> Result<PcapStats, PcapError> {
        let _ = self.shared.tx.send(CaptureCommand::Shutdown).await;
        drop(self.shared);
        self.done_rx.await.map_err(|_| PcapError::WriterClosed)?
    }
}

fn encode_and_write_command(
    cmd: CaptureCommand,
    writer: &mut BufWriter<File>,
    epb_buf: &mut BytesMut,
    path: &Path,
    stats: &mut WriterCounters,
) -> Result<bool, PcapError> {
    match cmd {
        CaptureCommand::S1ap {
            timestamp_ns,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            stream_id,
            tsn,
            payload,
            comment,
        } => {
            let frame = synth_eth_ipv4_sctp_s1ap(
                src_ip, src_port, dst_ip, dst_port, stream_id, tsn, &payload,
            );
            epb_buf.clear();
            write_epb(
                epb_buf,
                INTERFACE_S1_MME,
                timestamp_ns,
                &frame,
                DEFAULT_SNAPLEN,
                comment.as_deref(),
            );
            writer.write_all(epb_buf).map_err(|source| PcapError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            stats.bytes_written += epb_buf.len() as u64;
            stats.s1ap_packets += 1;
            Ok(true)
        }
        CaptureCommand::PlainNas {
            timestamp_ns,
            payload,
            comment,
        } => {
            epb_buf.clear();
            write_epb(
                epb_buf,
                INTERFACE_NAS_PLAIN,
                timestamp_ns,
                &payload,
                DEFAULT_SNAPLEN,
                Some(&comment),
            );
            writer.write_all(epb_buf).map_err(|source| PcapError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            stats.bytes_written += epb_buf.len() as u64;
            stats.plain_nas_packets += 1;
            Ok(true)
        }
        CaptureCommand::Gtpu {
            timestamp_ns,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            payload,
        } => {
            let frame = synth_eth_ipv4_udp_gtpu(src_ip, src_port, dst_ip, dst_port, &payload);
            epb_buf.clear();
            write_epb(
                epb_buf,
                INTERFACE_S1_U,
                timestamp_ns,
                &frame,
                DEFAULT_SNAPLEN,
                None,
            );
            writer.write_all(epb_buf).map_err(|source| PcapError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            stats.bytes_written += epb_buf.len() as u64;
            stats.gtpu_packets += 1;
            Ok(true)
        }
        CaptureCommand::Shutdown => Ok(false),
    }
}

struct WriterCounters {
    bytes_written: u64,
    s1ap_packets: u64,
    plain_nas_packets: u64,
    gtpu_packets: u64,
}

fn run_writer_loop(
    mut writer: BufWriter<File>,
    mut rx: mpsc::Receiver<CaptureCommand>,
    path: PathBuf,
    initial_bytes: u64,
    shared: Arc<RecorderShared>,
) -> Result<PcapStats, PcapError> {
    let mut epb_buf = BytesMut::with_capacity(2048);
    let mut counters = WriterCounters {
        bytes_written: initial_bytes,
        s1ap_packets: 0,
        plain_nas_packets: 0,
        gtpu_packets: 0,
    };

    while let Some(cmd) = rx.blocking_recv() {
        let keep_running =
            encode_and_write_command(cmd, &mut writer, &mut epb_buf, &path, &mut counters)?;
        if !keep_running {
            break;
        }

        // Drain any immediately queued packets as a batch before flushing.
        let mut drained = 1usize;
        let mut shutdown = false;
        while drained < MAX_BATCH_DRAIN {
            match rx.try_recv() {
                Ok(next_cmd) => {
                    if !encode_and_write_command(
                        next_cmd,
                        &mut writer,
                        &mut epb_buf,
                        &path,
                        &mut counters,
                    )? {
                        shutdown = true;
                        break;
                    }
                    drained += 1;
                }
                Err(_) => break,
            }
        }

        if let Err(source) = writer.flush() {
            warn!(path = %path.display(), error = %source, "failed to flush PCAPNG batch");
            return Err(PcapError::Io { path, source });
        }

        if shutdown {
            break;
        }
    }

    writer.flush().map_err(|source| PcapError::Io {
        path: path.clone(),
        source,
    })?;

    let stats = PcapStats {
        path,
        bytes_written: counters.bytes_written,
        s1ap_packets: counters.s1ap_packets,
        plain_nas_packets: counters.plain_nas_packets,
        gtpu_packets: counters.gtpu_packets,
        dropped_packets: shared.dropped_packets.load(Ordering::Relaxed),
    };
    debug!(
        path = %stats.path.display(),
        bytes = stats.bytes_written,
        s1ap = stats.s1ap_packets,
        nas = stats.plain_nas_packets,
        gtpu = stats.gtpu_packets,
        dropped = stats.dropped_packets,
        "PCAPNG capture closed"
    );
    Ok(stats)
}

/// Metadata describing an active or completed named PCAPNG capture session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapSessionInfo {
    /// Unique URL-safe session identifier (e.g., `pcap-0001`).
    pub id: String,
    /// Human-readable session name (e.g., pytest test case name).
    pub name: String,
    /// Path to the `.pcapng` output file on disk.
    pub path: PathBuf,
    /// Active GTP-U recording mode for this session.
    pub gtpu_mode: PcapGtpuMode,
    /// GTP-U sampling interval (`1/N`) when `gtpu_mode == PcapGtpuMode::Sampled`.
    pub gtpu_sample_rate: u32,
    /// Session start timestamp in Unix milliseconds.
    pub started_at_unix_ms: u64,
}

struct ActiveSession {
    info: PcapSessionInfo,
    recorder: PcapRecorder,
}

struct ManagerState {
    active: HashMap<String, ActiveSession>,
    completed_paths: HashMap<String, PathBuf>,
}

/// Manages named concurrent PCAPNG capture sessions for `mme-api` and `autotest/`.
///
/// Multiple named sessions can run concurrently (e.g., a global MME capture plus
/// a per-pytest-case capture). Calling `record_*` on the manager fans out to all
/// active sessions without blocking.
pub struct PcapSessionManager {
    output_dir: PathBuf,
    default_gtpu_mode: PcapGtpuMode,
    default_gtpu_sample_rate: u32,
    next_id: AtomicU64,
    state: RwLock<ManagerState>,
}

impl fmt::Debug for PcapSessionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcapSessionManager")
            .field("output_dir", &self.output_dir)
            .field("default_gtpu_mode", &self.default_gtpu_mode)
            .field("default_gtpu_sample_rate", &self.default_gtpu_sample_rate)
            .finish()
    }
}

impl PcapSessionManager {
    /// Creates a new session manager storing `.pcapng` captures inside `output_dir`.
    pub fn new(
        output_dir: impl Into<PathBuf>,
        default_gtpu_mode: PcapGtpuMode,
        default_gtpu_sample_rate: u32,
    ) -> Self {
        Self {
            output_dir: output_dir.into(),
            default_gtpu_mode,
            default_gtpu_sample_rate,
            next_id: AtomicU64::new(1),
            state: RwLock::new(ManagerState {
                active: HashMap::new(),
                completed_paths: HashMap::new(),
            }),
        }
    }

    /// Starts a named capture session using the manager's default GTP-U mode and sample rate.
    pub fn start_session(&self, name: impl Into<String>) -> Result<PcapSessionInfo, PcapError> {
        self.start_session_with_options(name, self.default_gtpu_mode, self.default_gtpu_sample_rate)
    }

    /// Starts a named capture session with explicit GTP-U mode and sample rate overrides.
    pub fn start_session_with_options(
        &self,
        name: impl Into<String>,
        gtpu_mode: PcapGtpuMode,
        gtpu_sample_rate: u32,
    ) -> Result<PcapSessionInfo, PcapError> {
        let raw_name = name.into();
        let trimmed = raw_name.trim();
        if trimmed.is_empty() {
            return Err(PcapError::InvalidSessionName {
                name: raw_name,
                reason: "session name cannot be empty".to_string(),
            });
        }

        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let id = format!("pcap-{seq:04}");
        let sanitized = sanitize_filename_stem(trimmed);
        let filename = format!("{sanitized}_{id}.pcapng");
        let path = self.output_dir.join(filename);

        let recorder = PcapRecorder::start(&path, gtpu_mode, gtpu_sample_rate)?;
        let started_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));

        let info = PcapSessionInfo {
            id: id.clone(),
            name: trimmed.to_string(),
            path,
            gtpu_mode,
            gtpu_sample_rate,
            started_at_unix_ms,
        };

        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.active.insert(
            id,
            ActiveSession {
                info: info.clone(),
                recorder,
            },
        );
        Ok(info)
    }

    /// Stops an active capture session, flushes it to disk, and returns its final statistics.
    ///
    /// The session's file path remains discoverable via [`Self::session_path`] after stopping
    /// so HTTP clients can download the finished `.pcapng` file.
    pub async fn stop_session(&self, id: &str) -> Result<PcapStats, PcapError> {
        let session = {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let removed = guard.active.remove(id).ok_or_else(|| PcapError::SessionNotFound {
                id: id.to_string(),
            })?;
            guard
                .completed_paths
                .insert(id.to_string(), removed.info.path.clone());
            removed
        };

        session.recorder.flush_and_close().await
    }

    /// Lists metadata for all currently active capture sessions (sorted by session ID).
    pub fn active_sessions(&self) -> Vec<PcapSessionInfo> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut list: Vec<PcapSessionInfo> =
            guard.active.values().map(|s| s.info.clone()).collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    /// Returns the `.pcapng` file path for an active or previously stopped session.
    pub fn session_path(&self, id: &str) -> Option<PathBuf> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(active) = guard.active.get(id) {
            return Some(active.info.path.clone());
        }
        guard.completed_paths.get(id).cloned()
    }

    /// Returns a cloneable recording handle for a specific active session.
    pub fn session_handle(&self, id: &str) -> Option<PcapHandle> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.active.get(id).map(|s| s.recorder.handle())
    }

    /// Fans out an S1AP packet to all currently active capture sessions.
    #[allow(clippy::too_many_arguments)]
    pub fn record_s1ap(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        stream_id: u16,
        payload: &[u8],
        comment: Option<String>,
    ) {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for session in guard.active.values() {
            session.recorder.record_s1ap(
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                stream_id,
                payload,
                comment.clone(),
            );
        }
    }

    /// Fans out a decrypted plain NAS companion frame to all currently active capture sessions.
    pub fn record_plain_nas(&self, payload: &[u8], comment: String) {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for session in guard.active.values() {
            session.recorder.record_plain_nas(payload, comment.clone());
        }
    }

    /// Fans out a GTP-U packet to all currently active capture sessions.
    pub fn record_gtpu(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
        is_control_gtpu: bool,
    ) {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for session in guard.active.values() {
            session.recorder.record_gtpu(
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                payload,
                is_control_gtpu,
            );
        }
    }
}

fn sanitize_filename_stem(raw: &str) -> String {
    let without_ext = raw.strip_suffix(".pcapng").unwrap_or(raw);
    let sanitized: String = without_ext
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('_');
    if trimmed.is_empty() {
        "capture".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}
