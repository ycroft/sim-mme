//! Pure-Rust Userspace SCTP Server (`UserspaceSctpListener`) and Client (`UserspaceSctpClient`)
//! implementing the RFC 4960 / RFC 9260 subset required for 3GPP S1-MME control plane.
//!
//! Features:
//! - Full 4-way handshake (`INIT` -> `INIT-ACK` with HMAC-SHA256 stateless cookie ->
//!   `COOKIE-ECHO` -> `COOKIE-ACK`), stream count negotiation, and Verification Tag validation.
//! - Multi-stream `DATA` send/receive with automatic fragmentation (`B`/`E` flags),
//!   per-stream reassembly, ordered delivery (SSN), and unordered delivery (`U=1`).
//! - `SACK` generation, cumulative TSN ACK tracking, Gap Ack Block parsing, fast retransmit,
//!   and `T3-rtx` retransmission timer with exponential backoff.
//! - `HEARTBEAT` / `HEARTBEAT-ACK` keepalive responder and initiator.
//! - Graceful `SHUTDOWN` / `SHUTDOWN-ACK` / `SHUTDOWN-COMPLETE` and immediate `ABORT`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, trace, warn};

use crate::error::TransportError;
use crate::sctp::carrier::IpPacketCarrier;
use crate::sctp::packet::{
    ssn_lt, tsn_gt, tsn_le, tsn_lt, ErrorCause, GapAckBlock, SctpChunk, SctpPacket,
    CAUSE_USER_INITIATED_ABORT,
};
use crate::sctp::{SctpAssociation, SctpListener, SctpMessage};

type HmacSha256 = Hmac<Sha256>;

const COOKIE_PAYLOAD_LEN: usize = 53;
const COOKIE_HMAC_LEN: usize = 32;
const COOKIE_TOTAL_LEN: usize = COOKIE_PAYLOAD_LEN + COOKIE_HMAC_LEN;

const ASSOC_CHANNEL_CAPACITY: usize = 512;
const ACCEPT_QUEUE_CAPACITY: usize = 128;

/// Tuning parameters for pure-Rust userspace SCTP associations and listeners.
#[derive(Debug, Clone)]
pub struct UserspaceSctpConfig {
    /// Requested number of outbound streams (`>= 1`).
    pub outbound_streams: u16,
    /// Maximum supported inbound streams (`>= 1`).
    pub inbound_streams: u16,
    /// Advertised receiver window (`a_rwnd`, bytes).
    pub a_rwnd: u32,
    /// Maximum user payload bytes per `DATA` chunk before fragmentation (`>= 64`).
    pub max_fragment_size: usize,
    /// Initial `T3-rtx` retransmission timeout.
    pub rto_initial: Duration,
    /// Minimum `T3-rtx` retransmission timeout.
    pub rto_min: Duration,
    /// Maximum `T3-rtx` retransmission timeout after exponential backoff.
    pub rto_max: Duration,
    /// Maximum consecutive `T3-rtx` timeouts before aborting the association.
    pub max_retransmits: u32,
    /// Interval between periodic `HEARTBEAT` probes.
    pub heartbeat_interval: Duration,
    /// Maximum consecutive unacknowledged `HEARTBEAT` probes before timing out.
    pub max_heartbeat_missed: u32,
    /// Overall timeout for the 4-way `INIT`/`COOKIE-ECHO` handshake.
    pub handshake_timeout: Duration,
    /// Validity window for server-issued HMAC-SHA256 State Cookies.
    pub cookie_lifespan: Duration,
}

impl Default for UserspaceSctpConfig {
    fn default() -> Self {
        Self {
            outbound_streams: 16,
            inbound_streams: 16,
            a_rwnd: 262_144,
            max_fragment_size: 1200,
            rto_initial: Duration::from_millis(200),
            rto_min: Duration::from_millis(100),
            rto_max: Duration::from_millis(5_000),
            max_retransmits: 10,
            heartbeat_interval: Duration::from_secs(30),
            max_heartbeat_missed: 5,
            handshake_timeout: Duration::from_secs(5),
            cookie_lifespan: Duration::from_secs(60),
        }
    }
}

impl UserspaceSctpConfig {
    /// Validates configuration invariants before starting a listener or client.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.outbound_streams == 0 || self.inbound_streams == 0 {
            return Err(TransportError::InvalidConfig(
                "SCTP outbound_streams and inbound_streams must be >= 1".to_string(),
            ));
        }
        if self.max_fragment_size < 64 {
            return Err(TransportError::InvalidConfig(format!(
                "max_fragment_size ({}) must be >= 64 bytes",
                self.max_fragment_size
            )));
        }
        if self.a_rwnd < 1500 {
            return Err(TransportError::InvalidConfig(format!(
                "a_rwnd ({}) must be >= 1500 bytes per RFC 4960",
                self.a_rwnd
            )));
        }
        if self.rto_initial.is_zero() || self.rto_max < self.rto_initial {
            return Err(TransportError::InvalidConfig(
                "invalid RTO bounds: require 0 < rto_initial <= rto_max".to_string(),
            ));
        }
        if self.heartbeat_interval.is_zero() {
            return Err(TransportError::InvalidConfig(
                "heartbeat_interval must be > 0".to_string(),
            ));
        }
        Ok(())
    }
}

/// Atomic telemetry counters exposed on [`UserspaceSctpAssociation`].
#[derive(Debug, Default)]
struct AssocMetrics {
    retransmissions: AtomicU64,
    sacks_received: AtomicU64,
    gap_sacks_received: AtomicU64,
    heartbeats_acked: AtomicU64,
}

/// Decoded contents of a stateless HMAC-SHA256 State Cookie.
#[derive(Debug, Clone)]
struct StateCookieData {
    peer_addr: SocketAddr,
    local_port: u16,
    server_vtag: u32,
    peer_vtag: u32,
    server_initial_tsn: u32,
    peer_initial_tsn: u32,
    outbound_streams: u16,
    inbound_streams: u16,
    peer_a_rwnd: u32,
    created_at_ms: u64,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn generate_nonzero_vtag() -> u32 {
    let mut rng = rand::thread_rng();
    loop {
        let tag = rng.next_u32();
        if tag != 0 {
            return tag;
        }
    }
}

fn generate_initial_tsn() -> u32 {
    let mut rng = rand::thread_rng();
    rng.next_u32()
}

fn sign_state_cookie(secret: &[u8; 32], cookie: &StateCookieData) -> Result<Bytes, TransportError> {
    let mut buf = BytesMut::with_capacity(COOKIE_TOTAL_LEN);
    match cookie.peer_addr.ip() {
        IpAddr::V4(v4) => {
            buf.put_u8(4);
            buf.put_slice(&v4.octets());
            buf.put_slice(&[0u8; 12]);
        }
        IpAddr::V6(v6) => {
            buf.put_u8(6);
            buf.put_slice(&v6.octets());
        }
    }
    buf.put_u16(cookie.peer_addr.port());
    buf.put_u16(cookie.local_port);
    buf.put_u32(cookie.server_vtag);
    buf.put_u32(cookie.peer_vtag);
    buf.put_u32(cookie.server_initial_tsn);
    buf.put_u32(cookie.peer_initial_tsn);
    buf.put_u16(cookie.outbound_streams);
    buf.put_u16(cookie.inbound_streams);
    buf.put_u32(cookie.peer_a_rwnd);
    buf.put_u64(cookie.created_at_ms);

    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|err| TransportError::InvalidStateCookie(err.to_string()))?;
    mac.update(&buf);
    let tag = mac.finalize().into_bytes();
    buf.put_slice(&tag);

    Ok(buf.freeze())
}

fn verify_state_cookie(
    secret: &[u8; 32],
    raw: &[u8],
    expected_peer: SocketAddr,
    expected_local_port: u16,
    max_age: Duration,
) -> Result<StateCookieData, TransportError> {
    if raw.len() != COOKIE_TOTAL_LEN {
        return Err(TransportError::InvalidStateCookie(format!(
            "unexpected cookie length {} (expected {COOKIE_TOTAL_LEN})",
            raw.len()
        )));
    }

    let payload = raw
        .get(..COOKIE_PAYLOAD_LEN)
        .ok_or_else(|| TransportError::InvalidStateCookie("missing cookie payload".to_string()))?;
    let sig = raw
        .get(COOKIE_PAYLOAD_LEN..)
        .ok_or_else(|| TransportError::InvalidStateCookie("missing cookie HMAC".to_string()))?;

    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|err| TransportError::InvalidStateCookie(err.to_string()))?;
    mac.update(payload);
    mac.verify_slice(sig)
        .map_err(|_| TransportError::InvalidStateCookie("HMAC-SHA256 verification failed".to_string()))?;

    let ip = match payload[0] {
        4 => IpAddr::V4(Ipv4Addr::new(payload[1], payload[2], payload[3], payload[4])),
        6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[1..17]);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        other => {
            return Err(TransportError::InvalidStateCookie(format!(
                "invalid IP version {other} in state cookie"
            )));
        }
    };

    let peer_port = u16::from_be_bytes([payload[17], payload[18]]);
    let local_port = u16::from_be_bytes([payload[19], payload[20]]);
    let server_vtag = u32::from_be_bytes([payload[21], payload[22], payload[23], payload[24]]);
    let peer_vtag = u32::from_be_bytes([payload[25], payload[26], payload[27], payload[28]]);
    let server_initial_tsn =
        u32::from_be_bytes([payload[29], payload[30], payload[31], payload[32]]);
    let peer_initial_tsn =
        u32::from_be_bytes([payload[33], payload[34], payload[35], payload[36]]);
    let outbound_streams = u16::from_be_bytes([payload[37], payload[38]]);
    let inbound_streams = u16::from_be_bytes([payload[39], payload[40]]);
    let peer_a_rwnd = u32::from_be_bytes([payload[41], payload[42], payload[43], payload[44]]);
    let created_at_ms = u64::from_be_bytes([
        payload[45],
        payload[46],
        payload[47],
        payload[48],
        payload[49],
        payload[50],
        payload[51],
        payload[52],
    ]);

    let peer_addr = SocketAddr::new(ip, peer_port);
    if peer_addr != expected_peer || local_port != expected_local_port {
        return Err(TransportError::InvalidStateCookie(format!(
            "cookie endpoint mismatch: cookie=({peer_addr}, local_port={local_port}) vs actual=({expected_peer}, local_port={expected_local_port})"
        )));
    }

    let age_ms = now_unix_ms().saturating_sub(created_at_ms);
    if age_ms > max_age.as_millis() as u64 {
        return Err(TransportError::InvalidStateCookie(format!(
            "stale state cookie (age={age_ms}ms)"
        )));
    }

    Ok(StateCookieData {
        peer_addr,
        local_port,
        server_vtag,
        peer_vtag,
        server_initial_tsn,
        peer_initial_tsn,
        outbound_streams,
        inbound_streams,
        peer_a_rwnd,
        created_at_ms,
    })
}

// ============================================================================
// Association Actor & Public Association Handle
// ============================================================================

enum AssocCommand {
    Send {
        msg: SctpMessage,
        reply: oneshot::Sender<Result<(), TransportError>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<(), TransportError>>,
    },
    Abort {
        cause: Option<Bytes>,
        reply: oneshot::Sender<Result<(), TransportError>>,
    },
    SendHeartbeat {
        info: Bytes,
        reply: oneshot::Sender<Result<Bytes, TransportError>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssocState {
    Established,
    ShutdownPending,
    ShutdownSent,
    ShutdownAckSent,
    Closed,
}

#[derive(Debug, Clone)]
struct InFlightChunk {
    tsn: u32,
    chunk: SctpChunk,
    rtx_count: u32,
    acked_by_gap: bool,
    missing_reports: u32,
}

#[derive(Debug, Clone)]
struct DataFragment {
    beginning: bool,
    ending: bool,
    ppid: u32,
    user_data: Bytes,
}

#[derive(Debug, Default)]
struct StreamSsnReassembly {
    fragments: HashMap<u32, DataFragment>,
}

impl StreamSsnReassembly {
    fn insert(&mut self, tsn: u32, frag: DataFragment) {
        self.fragments.entry(tsn).or_insert(frag);
    }

    fn try_assemble(&self, stream_id: u16) -> Option<SctpMessage> {
        let (&start_tsn, start_frag) = self.fragments.iter().find(|(_, f)| f.beginning)?;

        if start_frag.ending {
            return Some(SctpMessage {
                stream_id,
                ppid: start_frag.ppid,
                unordered: false,
                payload: start_frag.user_data.clone(),
            });
        }

        let mut total_len = start_frag.user_data.len();
        let mut cur_tsn = start_tsn.wrapping_add(1);
        let mut count = 1usize;

        let end_tsn = loop {
            let frag = self.fragments.get(&cur_tsn)?;
            total_len = total_len.saturating_add(frag.user_data.len());
            count += 1;
            if frag.ending {
                break cur_tsn;
            }
            if count > self.fragments.len() {
                return None;
            }
            cur_tsn = cur_tsn.wrapping_add(1);
        };

        let mut assembled = BytesMut::with_capacity(total_len);
        let mut t = start_tsn;
        loop {
            let frag = self.fragments.get(&t)?;
            assembled.put_slice(&frag.user_data);
            if t == end_tsn {
                break;
            }
            t = t.wrapping_add(1);
        }

        Some(SctpMessage {
            stream_id,
            ppid: start_frag.ppid,
            unordered: false,
            payload: assembled.freeze(),
        })
    }
}

#[derive(Debug, Default)]
struct StreamRecvState {
    next_ssn: u16,
    pending_ordered: HashMap<u16, StreamSsnReassembly>,
    pending_unordered: HashMap<u32, DataFragment>,
}

impl StreamRecvState {
    fn try_assemble_unordered(&mut self, stream_id: u16, pivot_tsn: u32) -> Option<SctpMessage> {
        // Walk backwards from pivot_tsn to find a contiguous beginning fragment.
        let mut start_tsn = pivot_tsn;
        loop {
            let frag = self.pending_unordered.get(&start_tsn)?;
            if frag.beginning {
                break;
            }
            let prev = start_tsn.wrapping_sub(1);
            if !self.pending_unordered.contains_key(&prev) {
                return None;
            }
            start_tsn = prev;
        }

        // Walk forwards from start_tsn to find a contiguous ending fragment.
        let mut total_len = 0usize;
        let mut cur = start_tsn;
        let ppid = self.pending_unordered.get(&start_tsn)?.ppid;
        let end_tsn = loop {
            let frag = self.pending_unordered.get(&cur)?;
            total_len = total_len.saturating_add(frag.user_data.len());
            if frag.ending {
                break cur;
            }
            cur = cur.wrapping_add(1);
        };

        let mut assembled = BytesMut::with_capacity(total_len);
        let mut t = start_tsn;
        loop {
            if let Some(frag) = self.pending_unordered.remove(&t) {
                assembled.put_slice(&frag.user_data);
            }
            if t == end_tsn {
                break;
            }
            t = t.wrapping_add(1);
        }

        Some(SctpMessage {
            stream_id,
            ppid,
            unordered: true,
            payload: assembled.freeze(),
        })
    }
}

struct AssocInitParams {
    carrier: Arc<dyn IpPacketCarrier>,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    local_vtag: u32,
    peer_vtag: u32,
    local_initial_tsn: u32,
    peer_initial_tsn: u32,
    outbound_streams: u16,
    inbound_streams: u16,
    config: UserspaceSctpConfig,
    cleanup_registry: Option<Arc<DashMap<SocketAddr, ServerAssocEntry>>>,
}

struct AssociationActor {
    carrier: Arc<dyn IpPacketCarrier>,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    local_vtag: u32,
    peer_vtag: u32,
    outbound_streams: u16,
    inbound_streams: u16,
    config: UserspaceSctpConfig,
    state: AssocState,

    // Outbound TSN / SSN / T3-rtx state
    next_send_tsn: u32,
    next_send_ssn: Vec<u16>,
    in_flight: HashMap<u32, InFlightChunk>,
    current_rto: Duration,
    rtx_deadline: Option<Instant>,
    shutdown_rtx_count: u32,

    // Inbound TSN / SACK / Reassembly state
    cum_tsn_ack: u32,
    received_tsns: HashSet<u32>,
    dup_tsns: Vec<u32>,
    streams: Vec<StreamRecvState>,

    // Heartbeat state
    hb_seq: u64,
    pending_periodic_hb: Option<Bytes>,
    missed_heartbeats: u32,
    explicit_hb_waiters: HashMap<Bytes, oneshot::Sender<Result<Bytes, TransportError>>>,

    // Channels & waiters
    inbound_pkt_rx: mpsc::Receiver<SctpPacket>,
    cmd_rx: mpsc::Receiver<AssocCommand>,
    app_rx_tx: Option<mpsc::Sender<Result<SctpMessage, TransportError>>>,
    shutdown_waiter: Option<oneshot::Sender<Result<(), TransportError>>>,
    cleanup_registry: Option<Arc<DashMap<SocketAddr, ServerAssocEntry>>>,
    metrics: Arc<AssocMetrics>,
}

impl AssociationActor {
    fn spawn(
        params: AssocInitParams,
        inbound_pkt_rx: mpsc::Receiver<SctpPacket>,
        pump_handle: Option<JoinHandle<()>>,
    ) -> UserspaceSctpAssociation {
        let (cmd_tx, cmd_rx) = mpsc::channel(ASSOC_CHANNEL_CAPACITY);
        let (app_rx_tx, app_rx_rx) = mpsc::channel(ASSOC_CHANNEL_CAPACITY);
        let metrics = Arc::new(AssocMetrics::default());

        let outbound_streams = params.outbound_streams;
        let inbound_streams = params.inbound_streams;
        let local_addr = params.local_addr;
        let peer_addr = params.peer_addr;
        let local_vtag = params.local_vtag;
        let peer_vtag = params.peer_vtag;
        let rto_initial = params.config.rto_initial;

        let mut streams = Vec::with_capacity(usize::from(inbound_streams));
        for _ in 0..inbound_streams {
            streams.push(StreamRecvState::default());
        }

        let actor = Self {
            carrier: params.carrier,
            local_addr,
            peer_addr,
            local_vtag,
            peer_vtag,
            outbound_streams,
            inbound_streams,
            config: params.config,
            state: AssocState::Established,
            next_send_tsn: params.local_initial_tsn,
            next_send_ssn: vec![0u16; usize::from(outbound_streams)],
            in_flight: HashMap::new(),
            current_rto: rto_initial,
            rtx_deadline: None,
            shutdown_rtx_count: 0,
            cum_tsn_ack: params.peer_initial_tsn.wrapping_sub(1),
            received_tsns: HashSet::new(),
            dup_tsns: Vec::new(),
            streams,
            hb_seq: 0,
            pending_periodic_hb: None,
            missed_heartbeats: 0,
            explicit_hb_waiters: HashMap::new(),
            inbound_pkt_rx,
            cmd_rx,
            app_rx_tx: Some(app_rx_tx),
            shutdown_waiter: None,
            cleanup_registry: params.cleanup_registry,
            metrics: Arc::clone(&metrics),
        };

        let actor_handle = tokio::spawn(actor.run());

        UserspaceSctpAssociation {
            local_addr,
            peer_addr,
            local_vtag,
            peer_vtag,
            outbound_streams,
            inbound_streams,
            cmd_tx,
            app_rx: Mutex::new(app_rx_rx),
            metrics,
            _guard: Arc::new(AssocTaskGuard {
                actor_handle,
                pump_handle,
            }),
        }
    }

    async fn run(mut self) {
        let mut hb_interval = tokio::time::interval(self.config.heartbeat_interval);
        hb_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate first tick so first periodic heartbeat fires after heartbeat_interval.
        hb_interval.tick().await;

        while self.state != AssocState::Closed {
            let rtx_deadline = self.rtx_deadline;
            let rtx_fut = async move {
                match rtx_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                maybe_pkt = self.inbound_pkt_rx.recv() => {
                    match maybe_pkt {
                        Some(pkt) => self.handle_inbound_packet(pkt).await,
                        None => {
                            self.close_with_error(None);
                            break;
                        }
                    }
                }
                maybe_cmd = self.cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(cmd) => self.handle_command(cmd).await,
                        None => {
                            // Handle dropped; clean up quietly.
                            self.state = AssocState::Closed;
                            break;
                        }
                    }
                }
                _ = rtx_fut => {
                    self.handle_rtx_timeout().await;
                }
                _ = hb_interval.tick() => {
                    self.handle_periodic_heartbeat().await;
                }
            }
        }

        // Unregister from server listener map on exit.
        if let Some(reg) = &self.cleanup_registry {
            reg.remove_if(&self.peer_addr, |_, entry| {
                entry.local_vtag == self.local_vtag && entry.peer_vtag == self.peer_vtag
            });
        }
    }

    async fn send_packet(&self, chunks: Vec<SctpChunk>) -> Result<(), TransportError> {
        let pkt = SctpPacket::new(
            self.local_addr.port(),
            self.peer_addr.port(),
            self.peer_vtag,
            chunks,
        );
        let wire = pkt.encode()?;
        self.carrier.send_to(self.peer_addr, wire).await
    }

    async fn handle_command(&mut self, cmd: AssocCommand) {
        match cmd {
            AssocCommand::Send { msg, reply } => {
                let res = self.send_user_message(msg).await;
                let _ = reply.send(res);
            }
            AssocCommand::Shutdown { reply } => {
                if self.state == AssocState::Closed {
                    let _ = reply.send(Err(TransportError::AssociationClosed));
                    return;
                }
                self.shutdown_waiter = Some(reply);
                if self.in_flight.is_empty() {
                    self.initiate_shutdown_sent().await;
                } else {
                    self.state = AssocState::ShutdownPending;
                }
            }
            AssocCommand::Abort { cause, reply } => {
                let causes = match cause {
                    Some(info) => vec![ErrorCause {
                        code: CAUSE_USER_INITIATED_ABORT,
                        info,
                    }],
                    None => Vec::new(),
                };
                let res = self
                    .send_packet(vec![SctpChunk::Abort {
                        t_bit: false,
                        causes,
                    }])
                    .await;
                self.close_with_error(None);
                let _ = reply.send(res);
            }
            AssocCommand::SendHeartbeat { info, reply } => {
                if self.state != AssocState::Established {
                    let _ = reply.send(Err(TransportError::AssociationClosed));
                    return;
                }
                self.explicit_hb_waiters.insert(info.clone(), reply);
                if let Err(err) = self.send_packet(vec![SctpChunk::Heartbeat { info: info.clone() }]).await {
                    if let Some(waiter) = self.explicit_hb_waiters.remove(&info) {
                        let _ = waiter.send(Err(err));
                    }
                }
            }
        }
    }

    async fn send_user_message(&mut self, msg: SctpMessage) -> Result<(), TransportError> {
        if self.state != AssocState::Established {
            return Err(TransportError::AssociationClosed);
        }
        if msg.stream_id >= self.outbound_streams {
            return Err(TransportError::InvalidStreamId {
                stream_id: msg.stream_id,
                max_streams: self.outbound_streams,
            });
        }
        if msg.payload.is_empty() {
            return Err(TransportError::InvalidPacket(
                "SCTP DATA payload cannot be empty (RFC 4960 Section 3.3.1)".to_string(),
            ));
        }

        let ssn = if msg.unordered {
            0
        } else {
            let slot = self
                .next_send_ssn
                .get_mut(usize::from(msg.stream_id))
                .ok_or(TransportError::InvalidStreamId {
                    stream_id: msg.stream_id,
                    max_streams: self.outbound_streams,
                })?;
            let current = *slot;
            *slot = current.wrapping_add(1);
            current
        };

        let max_frag = self.config.max_fragment_size;
        let total_len = msg.payload.len();
        let frag_count = total_len.div_ceil(max_frag);

        for idx in 0..frag_count {
            let start = idx * max_frag;
            let end = (start + max_frag).min(total_len);
            let slice = msg.payload.slice(start..end);

            let tsn = self.next_send_tsn;
            self.next_send_tsn = self.next_send_tsn.wrapping_add(1);

            let chunk = SctpChunk::Data {
                immediate: false,
                unordered: msg.unordered,
                beginning: idx == 0,
                ending: idx + 1 == frag_count,
                tsn,
                stream_id: msg.stream_id,
                ssn,
                ppid: msg.ppid,
                user_data: slice,
            };

            self.in_flight.insert(
                tsn,
                InFlightChunk {
                    tsn,
                    chunk: chunk.clone(),
                    rtx_count: 0,
                    acked_by_gap: false,
                    missing_reports: 0,
                },
            );

            self.send_packet(vec![chunk]).await?;
        }

        if self.rtx_deadline.is_none() && !self.in_flight.is_empty() {
            self.rtx_deadline = Some(Instant::now() + self.current_rto);
        }

        Ok(())
    }

    async fn handle_inbound_packet(&mut self, pkt: SctpPacket) {
        // Validate Verification Tag per RFC 4960 Section 8.5.
        let has_t_bit_control = pkt.chunks.iter().any(|c| {
            matches!(
                c,
                SctpChunk::Abort { t_bit: true, .. } | SctpChunk::ShutdownComplete { t_bit: true }
            )
        });

        let vtag_ok = if has_t_bit_control {
            pkt.verification_tag == self.local_vtag || pkt.verification_tag == self.peer_vtag
        } else {
            pkt.verification_tag == self.local_vtag
        };

        if !vtag_ok {
            warn!(
                peer = %self.peer_addr,
                expected = self.local_vtag,
                actual = pkt.verification_tag,
                "discarding SCTP packet with invalid verification tag"
            );
            return;
        }

        let mut received_data = false;

        for chunk in pkt.chunks {
            match chunk {
                SctpChunk::Data {
                    unordered,
                    beginning,
                    ending,
                    tsn,
                    stream_id,
                    ssn,
                    ppid,
                    user_data,
                    ..
                } => {
                    received_data = true;
                    self.handle_data_chunk(
                        tsn, stream_id, ssn, ppid, unordered, beginning, ending, user_data,
                    )
                    .await;
                }
                SctpChunk::Sack {
                    cum_tsn_ack,
                    gap_ack_blocks,
                    ..
                } => {
                    self.handle_sack_chunk(cum_tsn_ack, &gap_ack_blocks).await;
                }
                SctpChunk::Heartbeat { info } => {
                    trace!(peer = %self.peer_addr, len = info.len(), "echoing HEARTBEAT-ACK");
                    let _ = self.send_packet(vec![SctpChunk::HeartbeatAck { info }]).await;
                }
                SctpChunk::HeartbeatAck { info } => {
                    self.metrics.heartbeats_acked.fetch_add(1, Ordering::Relaxed);
                    self.missed_heartbeats = 0;
                    if self.pending_periodic_hb.as_ref() == Some(&info) {
                        self.pending_periodic_hb = None;
                    }
                    if let Some(waiter) = self.explicit_hb_waiters.remove(&info) {
                        let _ = waiter.send(Ok(info));
                    }
                }
                SctpChunk::Shutdown { cum_tsn_ack } => {
                    self.ack_cumulative(cum_tsn_ack);
                    // Close inbound application stream after delivering buffered messages.
                    self.app_rx_tx = None;
                    self.state = AssocState::ShutdownAckSent;
                    self.shutdown_rtx_count = 0;
                    let _ = self.send_packet(vec![SctpChunk::ShutdownAck]).await;
                    self.rtx_deadline = Some(Instant::now() + self.current_rto);
                }
                SctpChunk::ShutdownAck
                    if matches!(self.state, AssocState::ShutdownSent | AssocState::ShutdownAckSent) =>
                {
                    let _ = self
                        .send_packet(vec![SctpChunk::ShutdownComplete { t_bit: false }])
                        .await;
                    if let Some(waiter) = self.shutdown_waiter.take() {
                        let _ = waiter.send(Ok(()));
                    }
                    self.close_with_error(None);
                    return;
                }
                SctpChunk::ShutdownComplete { .. }
                    if self.state == AssocState::ShutdownAckSent =>
                {
                    if let Some(waiter) = self.shutdown_waiter.take() {
                        let _ = waiter.send(Ok(()));
                    }
                    self.close_with_error(None);
                    return;
                }
                SctpChunk::Abort { causes, .. } => {
                    let cause = causes.into_iter().next().map(|c| c.info);
                    debug!(peer = %self.peer_addr, "received ABORT from peer");
                    self.close_with_error(Some(TransportError::AssociationAborted { cause }));
                    return;
                }
                SctpChunk::Error { causes } => {
                    warn!(peer = %self.peer_addr, count = causes.len(), "received SCTP ERROR chunk");
                }
                _ => {}
            }
        }

        if received_data && self.state != AssocState::Closed {
            let sack = self.build_sack_chunk();
            let _ = self.send_packet(vec![sack]).await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_data_chunk(
        &mut self,
        tsn: u32,
        stream_id: u16,
        ssn: u16,
        ppid: u32,
        unordered: bool,
        beginning: bool,
        ending: bool,
        user_data: Bytes,
    ) {
        // Duplicate detection against cumulative TSN and out-of-order set.
        if tsn_le(tsn, self.cum_tsn_ack) || self.received_tsns.contains(&tsn) {
            self.dup_tsns.push(tsn);
            return;
        }

        self.received_tsns.insert(tsn);
        while self.received_tsns.remove(&self.cum_tsn_ack.wrapping_add(1)) {
            self.cum_tsn_ack = self.cum_tsn_ack.wrapping_add(1);
        }

        if stream_id >= self.inbound_streams {
            warn!(
                peer = %self.peer_addr,
                stream_id,
                max = self.inbound_streams,
                "dropping DATA chunk with out-of-range stream_id"
            );
            return;
        }

        let mut ready_messages = Vec::new();
        let stream = match self.streams.get_mut(usize::from(stream_id)) {
            Some(s) => s,
            None => return,
        };

        if unordered {
            if beginning && ending {
                ready_messages.push(SctpMessage {
                    stream_id,
                    ppid,
                    unordered: true,
                    payload: user_data,
                });
            } else {
                stream.pending_unordered.insert(
                    tsn,
                    DataFragment {
                        beginning,
                        ending,
                        ppid,
                        user_data,
                    },
                );
                if let Some(msg) = stream.try_assemble_unordered(stream_id, tsn) {
                    ready_messages.push(msg);
                }
            }
        } else {
            if ssn_lt(ssn, stream.next_ssn) {
                return;
            }
            let entry = stream.pending_ordered.entry(ssn).or_default();
            entry.insert(
                tsn,
                DataFragment {
                    beginning,
                    ending,
                    ppid,
                    user_data,
                },
            );

            while let Some(msg) = stream
                .pending_ordered
                .get(&stream.next_ssn)
                .and_then(|reasm| reasm.try_assemble(stream_id))
            {
                stream.pending_ordered.remove(&stream.next_ssn);
                stream.next_ssn = stream.next_ssn.wrapping_add(1);
                ready_messages.push(msg);
            }
        }

        if let Some(tx) = &self.app_rx_tx {
            for msg in ready_messages {
                if tx.send(Ok(msg)).await.is_err() {
                    break;
                }
            }
        }
    }

    fn build_sack_chunk(&mut self) -> SctpChunk {
        let mut ooo: Vec<u32> = self.received_tsns.iter().copied().collect();
        ooo.sort_by(|a, b| {
            if a == b {
                std::cmp::Ordering::Equal
            } else if tsn_lt(*a, *b) {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            }
        });

        let mut gap_ack_blocks = Vec::new();
        let mut iter = ooo.into_iter().filter_map(|tsn| {
            if !tsn_gt(tsn, self.cum_tsn_ack) {
                return None;
            }
            let diff = tsn.wrapping_sub(self.cum_tsn_ack);
            u16::try_from(diff).ok()
        });

        if let Some(first) = iter.next() {
            let mut start = first;
            let mut end = first;
            for offset in iter {
                if offset == end.wrapping_add(1) {
                    end = offset;
                } else {
                    gap_ack_blocks.push(GapAckBlock { start, end });
                    start = offset;
                    end = offset;
                }
            }
            gap_ack_blocks.push(GapAckBlock { start, end });
        }

        let dup_tsns = std::mem::take(&mut self.dup_tsns);

        SctpChunk::Sack {
            cum_tsn_ack: self.cum_tsn_ack,
            a_rwnd: self.config.a_rwnd,
            gap_ack_blocks,
            dup_tsns,
        }
    }

    fn ack_cumulative(&mut self, cum_tsn_ack: u32) -> bool {
        let before = self.in_flight.len();
        self.in_flight.retain(|&tsn, _| !tsn_le(tsn, cum_tsn_ack));
        self.in_flight.len() < before
    }

    async fn handle_sack_chunk(&mut self, cum_tsn_ack: u32, gap_ack_blocks: &[GapAckBlock]) {
        self.metrics.sacks_received.fetch_add(1, Ordering::Relaxed);
        if !gap_ack_blocks.is_empty() {
            self.metrics
                .gap_sacks_received
                .fetch_add(1, Ordering::Relaxed);
        }

        let advanced = self.ack_cumulative(cum_tsn_ack);
        if advanced {
            self.current_rto = self.config.rto_initial;
            if self.in_flight.is_empty() {
                self.rtx_deadline = None;
            } else {
                self.rtx_deadline = Some(Instant::now() + self.current_rto);
            }
        }

        // Apply Gap Ack Blocks & track missing reports for fast retransmit (RFC 4960 §7.2.4).
        if !gap_ack_blocks.is_empty() && !self.in_flight.is_empty() {
            let mut highest_gap_tsn: Option<u32> = None;

            for block in gap_ack_blocks {
                let block_start = cum_tsn_ack.wrapping_add(u32::from(block.start));
                let block_end = cum_tsn_ack.wrapping_add(u32::from(block.end));

                highest_gap_tsn = match highest_gap_tsn {
                    Some(prev) if tsn_gt(block_end, prev) => Some(block_end),
                    None => Some(block_end),
                    other => other,
                };

                for entry in self.in_flight.values_mut() {
                    if tsn_le(block_start, entry.tsn) && tsn_le(entry.tsn, block_end) {
                        entry.acked_by_gap = true;
                    }
                }
            }

            if let Some(highest) = highest_gap_tsn {
                let mut fast_rtx_chunks = Vec::new();
                for entry in self.in_flight.values_mut() {
                    if !entry.acked_by_gap && tsn_lt(entry.tsn, highest) {
                        entry.missing_reports = entry.missing_reports.saturating_add(1);
                        if entry.missing_reports == 3 {
                            entry.rtx_count = entry.rtx_count.saturating_add(1);
                            fast_rtx_chunks.push(entry.chunk.clone());
                        }
                    }
                }

                for chunk in fast_rtx_chunks {
                    self.metrics.retransmissions.fetch_add(1, Ordering::Relaxed);
                    let _ = self.send_packet(vec![chunk]).await;
                }
            }
        }

        if self.state == AssocState::ShutdownPending && self.in_flight.is_empty() {
            self.initiate_shutdown_sent().await;
        }
    }

    async fn initiate_shutdown_sent(&mut self) {
        self.state = AssocState::ShutdownSent;
        self.shutdown_rtx_count = 0;
        let _ = self
            .send_packet(vec![SctpChunk::Shutdown {
                cum_tsn_ack: self.cum_tsn_ack,
            }])
            .await;
        self.rtx_deadline = Some(Instant::now() + self.current_rto);
    }

    async fn handle_rtx_timeout(&mut self) {
        match self.state {
            AssocState::Established | AssocState::ShutdownPending => {
                if self.in_flight.is_empty() {
                    self.rtx_deadline = None;
                    return;
                }

                let mut to_retransmit: Vec<(u32, SctpChunk)> = Vec::new();
                let mut exceeded = false;

                for entry in self.in_flight.values_mut() {
                    if !entry.acked_by_gap {
                        entry.rtx_count = entry.rtx_count.saturating_add(1);
                        if entry.rtx_count > self.config.max_retransmits {
                            exceeded = true;
                            break;
                        }
                        to_retransmit.push((entry.tsn, entry.chunk.clone()));
                    }
                }

                if exceeded {
                    warn!(peer = %self.peer_addr, "T3-rtx max retransmits exceeded; closing association");
                    self.close_with_error(Some(TransportError::Timeout(
                        "T3-rtx max retransmissions exceeded".to_string(),
                    )));
                    return;
                }

                // Retransmit in TSN order.
                to_retransmit.sort_by(|(a, _), (b, _)| {
                    if a == b {
                        std::cmp::Ordering::Equal
                    } else if tsn_lt(*a, *b) {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Greater
                    }
                });

                for (tsn, chunk) in to_retransmit {
                    debug!(peer = %self.peer_addr, tsn, "T3-rtx retransmitting DATA chunk");
                    self.metrics.retransmissions.fetch_add(1, Ordering::Relaxed);
                    let _ = self.send_packet(vec![chunk]).await;
                }

                self.current_rto = (self.current_rto * 2)
                    .max(self.config.rto_min)
                    .min(self.config.rto_max);
                self.rtx_deadline = Some(Instant::now() + self.current_rto);
            }
            AssocState::ShutdownSent => {
                self.shutdown_rtx_count = self.shutdown_rtx_count.saturating_add(1);
                if self.shutdown_rtx_count > self.config.max_retransmits {
                    if let Some(waiter) = self.shutdown_waiter.take() {
                        let _ = waiter.send(Err(TransportError::Timeout(
                            "SHUTDOWN-ACK timeout".to_string(),
                        )));
                    }
                    self.close_with_error(None);
                    return;
                }
                let _ = self
                    .send_packet(vec![SctpChunk::Shutdown {
                        cum_tsn_ack: self.cum_tsn_ack,
                    }])
                    .await;
                self.current_rto = (self.current_rto * 2).min(self.config.rto_max);
                self.rtx_deadline = Some(Instant::now() + self.current_rto);
            }
            AssocState::ShutdownAckSent => {
                self.shutdown_rtx_count = self.shutdown_rtx_count.saturating_add(1);
                if self.shutdown_rtx_count > self.config.max_retransmits {
                    self.close_with_error(None);
                    return;
                }
                let _ = self.send_packet(vec![SctpChunk::ShutdownAck]).await;
                self.current_rto = (self.current_rto * 2).min(self.config.rto_max);
                self.rtx_deadline = Some(Instant::now() + self.current_rto);
            }
            AssocState::Closed => {
                self.rtx_deadline = None;
            }
        }
    }

    async fn handle_periodic_heartbeat(&mut self) {
        if self.state != AssocState::Established {
            return;
        }
        if self.pending_periodic_hb.is_some() {
            self.missed_heartbeats = self.missed_heartbeats.saturating_add(1);
            if self.missed_heartbeats >= self.config.max_heartbeat_missed {
                warn!(peer = %self.peer_addr, "peer missed maximum HEARTBEAT probes; closing association");
                self.close_with_error(Some(TransportError::Timeout(
                    "HEARTBEAT peer unresponsive".to_string(),
                )));
                return;
            }
        }

        self.hb_seq = self.hb_seq.wrapping_add(1);
        let mut nonce = BytesMut::with_capacity(16);
        nonce.put_u64(now_unix_ms());
        nonce.put_u64(self.hb_seq);
        let info = nonce.freeze();
        self.pending_periodic_hb = Some(info.clone());
        let _ = self.send_packet(vec![SctpChunk::Heartbeat { info }]).await;
    }

    fn close_with_error(&mut self, terminal_err: Option<TransportError>) {
        self.state = AssocState::Closed;
        self.rtx_deadline = None;

        if let (Some(err), Some(tx)) = (terminal_err, self.app_rx_tx.as_ref()) {
            let _ = tx.try_send(Err(err));
        }
        self.app_rx_tx = None;

        if let Some(waiter) = self.shutdown_waiter.take() {
            let _ = waiter.send(Err(TransportError::AssociationClosed));
        }
        for (_, waiter) in self.explicit_hb_waiters.drain() {
            let _ = waiter.send(Err(TransportError::AssociationClosed));
        }
    }
}

struct AssocTaskGuard {
    actor_handle: JoinHandle<()>,
    pump_handle: Option<JoinHandle<()>>,
}

impl Drop for AssocTaskGuard {
    fn drop(&mut self) {
        self.actor_handle.abort();
        if let Some(h) = &self.pump_handle {
            h.abort();
        }
    }
}

/// Active pure-Rust userspace SCTP association (used by both server and client).
pub struct UserspaceSctpAssociation {
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    local_vtag: u32,
    peer_vtag: u32,
    outbound_streams: u16,
    inbound_streams: u16,
    cmd_tx: mpsc::Sender<AssocCommand>,
    app_rx: Mutex<mpsc::Receiver<Result<SctpMessage, TransportError>>>,
    metrics: Arc<AssocMetrics>,
    _guard: Arc<AssocTaskGuard>,
}

impl std::fmt::Debug for UserspaceSctpAssociation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserspaceSctpAssociation")
            .field("local_addr", &self.local_addr)
            .field("peer_addr", &self.peer_addr)
            .field("outbound_streams", &self.outbound_streams)
            .field("inbound_streams", &self.inbound_streams)
            .finish()
    }
}

impl UserspaceSctpAssociation {
    /// Returns the local Verification Tag expected on inbound packets.
    pub fn local_vtag(&self) -> u32 {
        self.local_vtag
    }

    /// Returns the peer Verification Tag placed on outbound packets.
    pub fn peer_vtag(&self) -> u32 {
        self.peer_vtag
    }

    /// Returns total `DATA` retransmissions (`T3-rtx` + fast retransmit) performed.
    pub fn retransmissions(&self) -> u64 {
        self.metrics.retransmissions.load(Ordering::Relaxed)
    }

    /// Returns total `SACK` chunks received on this association.
    pub fn sacks_received(&self) -> u64 {
        self.metrics.sacks_received.load(Ordering::Relaxed)
    }

    /// Returns total `SACK` chunks received containing at least one Gap Ack Block.
    pub fn gap_sacks_received(&self) -> u64 {
        self.metrics.gap_sacks_received.load(Ordering::Relaxed)
    }

    /// Returns total `HEARTBEAT-ACK` chunks received on this association.
    pub fn heartbeats_acked(&self) -> u64 {
        self.metrics.heartbeats_acked.load(Ordering::Relaxed)
    }

    /// Sends an explicit `HEARTBEAT` probe and awaits the echoed `HEARTBEAT-ACK` payload.
    pub async fn send_heartbeat(&self, info: Bytes) -> Result<Bytes, TransportError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(AssocCommand::SendHeartbeat { info, reply: tx })
            .await
            .map_err(|_| TransportError::AssociationClosed)?;
        rx.await.map_err(|_| TransportError::AssociationClosed)?
    }
}

#[async_trait]
impl SctpAssociation for UserspaceSctpAssociation {
    fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn outbound_streams(&self) -> u16 {
        self.outbound_streams
    }

    fn inbound_streams(&self) -> u16 {
        self.inbound_streams
    }

    async fn send(&self, msg: SctpMessage) -> Result<(), TransportError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(AssocCommand::Send { msg, reply: tx })
            .await
            .map_err(|_| TransportError::AssociationClosed)?;
        rx.await.map_err(|_| TransportError::AssociationClosed)?
    }

    async fn recv(&self) -> Result<SctpMessage, TransportError> {
        let mut guard = self.app_rx.lock().await;
        match guard.recv().await {
            Some(item) => item,
            None => Err(TransportError::AssociationClosed),
        }
    }

    async fn shutdown(&self) -> Result<(), TransportError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(AssocCommand::Shutdown { reply: tx })
            .await
            .map_err(|_| TransportError::AssociationClosed)?;
        rx.await.map_err(|_| TransportError::AssociationClosed)?
    }

    async fn abort(&self, cause: Option<Bytes>) -> Result<(), TransportError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(AssocCommand::Abort { cause, reply: tx })
            .await
            .map_err(|_| TransportError::AssociationClosed)?;
        rx.await.map_err(|_| TransportError::AssociationClosed)?
    }
}

// ============================================================================
// Server Listener (UserspaceSctpListener)
// ============================================================================

#[derive(Clone)]
struct ServerAssocEntry {
    local_vtag: u32,
    peer_vtag: u32,
    inbound_tx: mpsc::Sender<SctpPacket>,
}

/// Pure-Rust userspace SCTP server accepting peer associations over any [`IpPacketCarrier`].
pub struct UserspaceSctpListener {
    local_addr: SocketAddr,
    accept_rx: Mutex<mpsc::Receiver<UserspaceSctpAssociation>>,
    demux_handle: JoinHandle<()>,
}

impl std::fmt::Debug for UserspaceSctpListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserspaceSctpListener")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

impl Drop for UserspaceSctpListener {
    fn drop(&mut self) {
        self.demux_handle.abort();
    }
}

impl UserspaceSctpListener {
    /// Starts a userspace SCTP server driving the provided `carrier`.
    pub fn bind(
        carrier: Arc<dyn IpPacketCarrier>,
        config: UserspaceSctpConfig,
    ) -> Result<Self, TransportError> {
        config.validate()?;
        let local_addr = carrier.local_addr();

        let mut cookie_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut cookie_secret);

        let (accept_tx, accept_rx) = mpsc::channel(ACCEPT_QUEUE_CAPACITY);
        let associations: Arc<DashMap<SocketAddr, ServerAssocEntry>> = Arc::new(DashMap::new());

        let demux_handle = tokio::spawn(run_server_demux(
            carrier,
            local_addr,
            config,
            cookie_secret,
            associations,
            accept_tx,
        ));

        Ok(Self {
            local_addr,
            accept_rx: Mutex::new(accept_rx),
            demux_handle,
        })
    }

    /// Accepts the next established association as a concrete [`UserspaceSctpAssociation`].
    pub async fn accept_typed(&self) -> Result<UserspaceSctpAssociation, TransportError> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv().await.ok_or(TransportError::ChannelClosed)
    }
}

#[async_trait]
impl SctpListener for UserspaceSctpListener {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    async fn accept(&self) -> Result<Box<dyn SctpAssociation>, TransportError> {
        let assoc = self.accept_typed().await?;
        Ok(Box::new(assoc))
    }
}

async fn run_server_demux(
    carrier: Arc<dyn IpPacketCarrier>,
    local_addr: SocketAddr,
    config: UserspaceSctpConfig,
    cookie_secret: [u8; 32],
    associations: Arc<DashMap<SocketAddr, ServerAssocEntry>>,
    accept_tx: mpsc::Sender<UserspaceSctpAssociation>,
) {
    loop {
        let (peer_addr, raw) = match carrier.recv_from().await {
            Ok(pkt) => pkt,
            Err(err @ (TransportError::ChannelClosed | TransportError::AssociationClosed)) => {
                debug!(error = %err, "userspace SCTP server carrier closed; stopping demux");
                break;
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "transient error in userspace SCTP server carrier recv; keeping listener alive"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
        };

        let pkt = match SctpPacket::decode(&raw) {
            Ok(p) => p,
            Err(err) => {
                warn!(peer = %peer_addr, error = %err, "dropping malformed/bad-CRC SCTP packet");
                continue;
            }
        };

        if let Some(first) = pkt.chunks.first() {
            match first {
                SctpChunk::Init {
                    initiate_tag,
                    a_rwnd,
                    num_outbound_streams,
                    num_inbound_streams,
                    initial_tsn,
                    ..
                } => {
                    if pkt.verification_tag != 0
                        || *initiate_tag == 0
                        || *num_outbound_streams == 0
                        || *num_inbound_streams == 0
                    {
                        warn!(peer = %peer_addr, "ignoring invalid INIT chunk parameters");
                        continue;
                    }

                    let server_vtag = generate_nonzero_vtag();
                    let server_initial_tsn = generate_initial_tsn();
                    let neg_out = config.outbound_streams.min(*num_inbound_streams);
                    let neg_in = config.inbound_streams.min(*num_outbound_streams);

                    let cookie_data = StateCookieData {
                        peer_addr,
                        local_port: local_addr.port(),
                        server_vtag,
                        peer_vtag: *initiate_tag,
                        server_initial_tsn,
                        peer_initial_tsn: *initial_tsn,
                        outbound_streams: neg_out,
                        inbound_streams: neg_in,
                        peer_a_rwnd: *a_rwnd,
                        created_at_ms: now_unix_ms(),
                    };

                    let state_cookie = match sign_state_cookie(&cookie_secret, &cookie_data) {
                        Ok(c) => c,
                        Err(err) => {
                            warn!(error = %err, "failed to sign SCTP state cookie");
                            continue;
                        }
                    };

                    let init_ack = SctpPacket::new(
                        local_addr.port(),
                        peer_addr.port(),
                        *initiate_tag,
                        vec![SctpChunk::InitAck {
                            initiate_tag: server_vtag,
                            a_rwnd: config.a_rwnd,
                            num_outbound_streams: neg_out,
                            num_inbound_streams: neg_in,
                            initial_tsn: server_initial_tsn,
                            state_cookie,
                            params: Vec::new(),
                        }],
                    );

                    if let Ok(wire) = init_ack.encode() {
                        let _ = carrier.send_to(peer_addr, wire).await;
                    }
                    continue;
                }
                SctpChunk::CookieEcho { cookie } => {
                    let cookie_data = match verify_state_cookie(
                        &cookie_secret,
                        cookie,
                        peer_addr,
                        local_addr.port(),
                        config.cookie_lifespan,
                    ) {
                        Ok(data) => data,
                        Err(err) => {
                            warn!(peer = %peer_addr, error = %err, "rejecting invalid COOKIE-ECHO");
                            continue;
                        }
                    };

                    if pkt.verification_tag != cookie_data.server_vtag {
                        warn!(
                            peer = %peer_addr,
                            expected = cookie_data.server_vtag,
                            actual = pkt.verification_tag,
                            "COOKIE-ECHO verification tag mismatch"
                        );
                        continue;
                    }

                    let cookie_ack = SctpPacket::new(
                        local_addr.port(),
                        peer_addr.port(),
                        cookie_data.peer_vtag,
                        vec![SctpChunk::CookieAck],
                    );

                    // Duplicate COOKIE-ECHO (e.g. lost COOKIE-ACK): re-send COOKIE-ACK.
                    if let Some(existing) = associations.get(&peer_addr) {
                        if existing.local_vtag == cookie_data.server_vtag
                            && existing.peer_vtag == cookie_data.peer_vtag
                        {
                            if let Ok(wire) = cookie_ack.encode() {
                                let _ = carrier.send_to(peer_addr, wire).await;
                            }
                            continue;
                        }
                    }

                    let (inbound_tx, inbound_rx) = mpsc::channel(ASSOC_CHANNEL_CAPACITY);
                    let entry = ServerAssocEntry {
                        local_vtag: cookie_data.server_vtag,
                        peer_vtag: cookie_data.peer_vtag,
                        inbound_tx: inbound_tx.clone(),
                    };
                    associations.insert(peer_addr, entry);

                    let assoc = AssociationActor::spawn(
                        AssocInitParams {
                            carrier: Arc::clone(&carrier),
                            local_addr,
                            peer_addr,
                            local_vtag: cookie_data.server_vtag,
                            peer_vtag: cookie_data.peer_vtag,
                            local_initial_tsn: cookie_data.server_initial_tsn,
                            peer_initial_tsn: cookie_data.peer_initial_tsn,
                            outbound_streams: cookie_data.outbound_streams,
                            inbound_streams: cookie_data.inbound_streams,
                            config: config.clone(),
                            cleanup_registry: Some(Arc::clone(&associations)),
                        },
                        inbound_rx,
                        None,
                    );

                    if let Ok(wire) = cookie_ack.encode() {
                        let _ = carrier.send_to(peer_addr, wire).await;
                    }

                    // Forward any bundled chunks (e.g. DATA) that followed COOKIE-ECHO.
                    if pkt.chunks.len() > 1 {
                        let trailing = SctpPacket::new(
                            pkt.src_port,
                            pkt.dst_port,
                            pkt.verification_tag,
                            pkt.chunks.into_iter().skip(1).collect(),
                        );
                        let _ = inbound_tx.send(trailing).await;
                    }

                    if accept_tx.send(assoc).await.is_err() {
                        break;
                    }
                    continue;
                }
                _ => {}
            }
        }

        // Route established-association packet to its owning actor.
        let maybe_tx = associations
            .get(&peer_addr)
            .map(|entry| entry.inbound_tx.clone());
        if let Some(tx) = maybe_tx {
            if tx.send(pkt).await.is_err() {
                associations.remove(&peer_addr);
            }
        } else {
            trace!(peer = %peer_addr, "dropping SCTP packet for unknown peer");
        }
    }
}

// ============================================================================
// Client Connector (UserspaceSctpClient)
// ============================================================================

/// Pure-Rust userspace SCTP client initiating RFC 4960 4-way handshakes over any [`IpPacketCarrier`].
#[derive(Debug, Default)]
pub struct UserspaceSctpClient;

impl UserspaceSctpClient {
    /// Connects to `peer_addr` over `carrier` via RFC 4960 4-way handshake
    /// (`INIT` -> `INIT-ACK` -> `COOKIE-ECHO` -> `COOKIE-ACK`).
    pub async fn connect(
        carrier: Arc<dyn IpPacketCarrier>,
        peer_addr: SocketAddr,
        config: UserspaceSctpConfig,
    ) -> Result<UserspaceSctpAssociation, TransportError> {
        config.validate()?;
        let local_addr = carrier.local_addr();
        let local_vtag = generate_nonzero_vtag();
        let local_initial_tsn = generate_initial_tsn();

        let overall_deadline = Instant::now() + config.handshake_timeout;

        // Step 1 & 2: Send INIT, await INIT-ACK with retransmission on RTO.
        let init_pkt = SctpPacket::new(
            local_addr.port(),
            peer_addr.port(),
            0,
            vec![SctpChunk::Init {
                initiate_tag: local_vtag,
                a_rwnd: config.a_rwnd,
                num_outbound_streams: config.outbound_streams,
                num_inbound_streams: config.inbound_streams,
                initial_tsn: local_initial_tsn,
                params: Vec::new(),
            }],
        );
        let init_wire = init_pkt.encode()?;

        let (peer_vtag, peer_initial_tsn, neg_out, neg_in, state_cookie) = loop {
            carrier.send_to(peer_addr, init_wire.clone()).await?;
            let step_deadline = (Instant::now() + config.rto_initial).min(overall_deadline);

            match wait_for_init_ack(&carrier, peer_addr, local_vtag, step_deadline).await? {
                Some((pvtag, ptsn, peer_out, peer_in, cookie)) => {
                    let neg_out = config.outbound_streams.min(peer_in);
                    let neg_in = config.inbound_streams.min(peer_out);
                    break (pvtag, ptsn, neg_out, neg_in, cookie);
                }
                None => {
                    if Instant::now() >= overall_deadline {
                        return Err(TransportError::Timeout(
                            "timed out waiting for SCTP INIT-ACK".to_string(),
                        ));
                    }
                }
            }
        };

        // Step 3 & 4: Send COOKIE-ECHO, await COOKIE-ACK with retransmission on RTO.
        let cookie_echo_pkt = SctpPacket::new(
            local_addr.port(),
            peer_addr.port(),
            peer_vtag,
            vec![SctpChunk::CookieEcho {
                cookie: state_cookie,
            }],
        );
        let cookie_echo_wire = cookie_echo_pkt.encode()?;

        loop {
            carrier.send_to(peer_addr, cookie_echo_wire.clone()).await?;
            let step_deadline = (Instant::now() + config.rto_initial).min(overall_deadline);

            if wait_for_cookie_ack(&carrier, peer_addr, local_vtag, step_deadline).await? {
                break;
            }
            if Instant::now() >= overall_deadline {
                return Err(TransportError::Timeout(
                    "timed out waiting for SCTP COOKIE-ACK".to_string(),
                ));
            }
        }

        // Spawn dedicated RX pump task forwarding peer packets into the AssociationActor.
        let (inbound_tx, inbound_rx) = mpsc::channel(ASSOC_CHANNEL_CAPACITY);
        let pump_carrier = Arc::clone(&carrier);
        let pump_handle = tokio::spawn(async move {
            loop {
                let (src, raw) = match pump_carrier.recv_from().await {
                    Ok(item) => item,
                    Err(TransportError::ChannelClosed | TransportError::AssociationClosed) => break,
                    Err(err) => {
                        warn!(peer = %peer_addr, error = %err, "transient client carrier recv error; continuing");
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    }
                };
                if src != peer_addr {
                    continue;
                }
                match SctpPacket::decode(&raw) {
                    Ok(pkt) => {
                        if inbound_tx.send(pkt).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        warn!(peer = %src, error = %err, "client dropping malformed/bad-CRC SCTP packet");
                    }
                }
            }
        });

        Ok(AssociationActor::spawn(
            AssocInitParams {
                carrier,
                local_addr,
                peer_addr,
                local_vtag,
                peer_vtag,
                local_initial_tsn,
                peer_initial_tsn,
                outbound_streams: neg_out,
                inbound_streams: neg_in,
                config,
                cleanup_registry: None,
            },
            inbound_rx,
            Some(pump_handle),
        ))
    }
}

async fn wait_for_init_ack(
    carrier: &Arc<dyn IpPacketCarrier>,
    peer_addr: SocketAddr,
    expected_vtag: u32,
    deadline: Instant,
) -> Result<Option<(u32, u32, u16, u16, Bytes)>, TransportError> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        let remaining = deadline - now;
        let recv_res = match tokio::time::timeout(remaining, carrier.recv_from()).await {
            Ok(res) => res?,
            Err(_) => return Ok(None),
        };

        let (src, raw) = recv_res;
        if src != peer_addr {
            continue;
        }
        let pkt = match SctpPacket::decode(&raw) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if pkt.verification_tag != expected_vtag {
            continue;
        }
        for chunk in pkt.chunks {
            match chunk {
                SctpChunk::InitAck {
                    initiate_tag,
                    num_outbound_streams,
                    num_inbound_streams,
                    initial_tsn,
                    state_cookie,
                    ..
                } => {
                    if initiate_tag == 0 || num_outbound_streams == 0 || num_inbound_streams == 0 {
                        return Err(TransportError::HandshakeFailed(
                            "peer INIT-ACK carried zero initiate_tag or stream count".to_string(),
                        ));
                    }
                    return Ok(Some((
                        initiate_tag,
                        initial_tsn,
                        num_outbound_streams,
                        num_inbound_streams,
                        state_cookie,
                    )));
                }
                SctpChunk::Abort { causes, .. } => {
                    let cause = causes.into_iter().next().map(|c| c.info);
                    return Err(TransportError::AssociationAborted { cause });
                }
                _ => {}
            }
        }
    }
}

async fn wait_for_cookie_ack(
    carrier: &Arc<dyn IpPacketCarrier>,
    peer_addr: SocketAddr,
    expected_vtag: u32,
    deadline: Instant,
) -> Result<bool, TransportError> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        let remaining = deadline - now;
        let recv_res = match tokio::time::timeout(remaining, carrier.recv_from()).await {
            Ok(res) => res?,
            Err(_) => return Ok(false),
        };

        let (src, raw) = recv_res;
        if src != peer_addr {
            continue;
        }
        let pkt = match SctpPacket::decode(&raw) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if pkt.verification_tag != expected_vtag {
            continue;
        }
        for chunk in pkt.chunks {
            match chunk {
                SctpChunk::CookieAck => return Ok(true),
                SctpChunk::Abort { causes, .. } => {
                    let cause = causes.into_iter().next().map(|c| c.info);
                    return Err(TransportError::AssociationAborted { cause });
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use super::*;
    use crate::sctp::carrier::{MemoryCarrier, PacketAction, UdpEncapCarrier};
    use crate::sctp::S1AP_PPID;

    fn fast_test_config() -> UserspaceSctpConfig {
        UserspaceSctpConfig {
            outbound_streams: 8,
            inbound_streams: 8,
            max_fragment_size: 1000,
            rto_initial: Duration::from_millis(60),
            rto_min: Duration::from_millis(50),
            rto_max: Duration::from_millis(400),
            heartbeat_interval: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(3),
            ..UserspaceSctpConfig::default()
        }
    }

    #[tokio::test]
    async fn handshake_and_multistream_s1ap_over_memory_carrier() {
        let server_addr: SocketAddr = "10.10.0.1:36412".parse().expect("server addr");
        let client_addr: SocketAddr = "10.10.0.2:41000".parse().expect("client addr");
        let (server_carrier, client_carrier) = MemoryCarrier::pair(server_addr, client_addr);

        let listener =
            UserspaceSctpListener::bind(server_carrier, fast_test_config()).expect("bind listener");

        let connect_fut = UserspaceSctpClient::connect(client_carrier, server_addr, fast_test_config());
        let accept_fut = listener.accept();

        let (client_res, server_res) = tokio::join!(connect_fut, accept_fut);
        let client = client_res.expect("client connect");
        let server = server_res.expect("server accept");

        assert_eq!(client.outbound_streams(), 8);
        assert_eq!(client.inbound_streams(), 8);
        assert_eq!(server.outbound_streams(), 8);
        assert_eq!(server.inbound_streams(), 8);
        assert_eq!(server.peer_addr(), client_addr);
        assert_eq!(client.peer_addr(), server_addr);

        // Send S1AP messages across multiple streams (stream 0 non-UE + streams 1..3 UE).
        let messages = vec![
            SctpMessage::s1ap(0, Bytes::from_static(b"S1SetupRequest")),
            SctpMessage::s1ap(1, Bytes::from_static(b"InitialUEMessage-UE1")),
            SctpMessage::s1ap(2, Bytes::from_static(b"InitialUEMessage-UE2")),
            SctpMessage::new(3, S1AP_PPID, true, Bytes::from_static(b"UnorderedPaging")),
        ];

        for m in &messages {
            client.send(m.clone()).await.expect("client send");
        }

        for expected in &messages {
            let received = server.recv().await.expect("server recv");
            assert_eq!(&received, expected);
            assert_eq!(received.ppid, S1AP_PPID);
        }

        // Reverse direction server -> client.
        let resp = SctpMessage::s1ap(0, Bytes::from_static(b"S1SetupResponse"));
        server.send(resp.clone()).await.expect("server send");
        let got = client.recv().await.expect("client recv");
        assert_eq!(got, resp);
    }

    #[tokio::test]
    async fn handshake_and_multistream_s1ap_over_localhost_udp_encap_carrier() {
        let server_carrier = Arc::new(
            UdpEncapCarrier::bind("127.0.0.1:0".parse().expect("addr"))
                .await
                .expect("bind server udp"),
        );
        let client_carrier = Arc::new(
            UdpEncapCarrier::bind("127.0.0.1:0".parse().expect("addr"))
                .await
                .expect("bind client udp"),
        );
        let server_addr = server_carrier.local_addr();

        let listener =
            UserspaceSctpListener::bind(server_carrier, fast_test_config()).expect("bind listener");

        let (client_res, server_res) = tokio::join!(
            UserspaceSctpClient::connect(client_carrier, server_addr, fast_test_config()),
            listener.accept()
        );
        let client = client_res.expect("udp client connect");
        let server = server_res.expect("udp server accept");

        let pdu = SctpMessage::s1ap(1, Bytes::from_static(b"InitialContextSetupRequest"));
        server.send(pdu.clone()).await.expect("server send");
        let rx = client.recv().await.expect("client recv");
        assert_eq!(rx, pdu);
    }

    #[tokio::test]
    async fn large_payload_fragmentation_and_reassembly() {
        let server_addr: SocketAddr = "10.20.0.1:36412".parse().expect("server addr");
        let client_addr: SocketAddr = "10.20.0.2:42000".parse().expect("client addr");
        let (server_carrier, client_carrier) = MemoryCarrier::pair(server_addr, client_addr);

        let mut cfg = fast_test_config();
        cfg.max_fragment_size = 900; // Forces >4000-byte payload into 5+ B/M/E fragments.

        let listener = UserspaceSctpListener::bind(server_carrier, cfg.clone()).expect("bind");
        let (client_res, server_res) = tokio::join!(
            UserspaceSctpClient::connect(client_carrier, server_addr, cfg),
            listener.accept()
        );
        let client = client_res.expect("connect");
        let server = server_res.expect("accept");

        // 4800-byte ordered payload + 4500-byte unordered payload.
        let ordered_payload: Vec<u8> = (0..4800usize).map(|i| (i % 251) as u8).collect();
        let unordered_payload: Vec<u8> = (0..4500usize).map(|i| ((i * 7) % 251) as u8).collect();

        let msg_ordered = SctpMessage::s1ap(2, Bytes::from(ordered_payload.clone()));
        let msg_unordered =
            SctpMessage::new(3, S1AP_PPID, true, Bytes::from(unordered_payload.clone()));

        client.send(msg_ordered.clone()).await.expect("send ordered large");
        client
            .send(msg_unordered.clone())
            .await
            .expect("send unordered large");

        let rx1 = server.recv().await.expect("recv ordered large");
        let rx2 = server.recv().await.expect("recv unordered large");

        assert_eq!(rx1.payload.len(), 4800);
        assert_eq!(rx1, msg_ordered);
        assert_eq!(rx2.payload.len(), 4500);
        assert_eq!(rx2, msg_unordered);
    }

    #[tokio::test]
    async fn packet_drop_triggers_sack_gap_and_t3_rtx_recovery() {
        let server_addr: SocketAddr = "10.30.0.1:36412".parse().expect("server addr");
        let client_addr: SocketAddr = "10.30.0.2:43000".parse().expect("client addr");

        // Drop the very first DATA packet sent from client -> server, let everything else pass.
        let dropped_first_data = Arc::new(AtomicBool::new(false));
        let drop_flag = Arc::clone(&dropped_first_data);
        let drop_count = Arc::new(AtomicUsize::new(0));
        let drop_count_cb = Arc::clone(&drop_count);

        let filter: crate::sctp::carrier::PacketFilter = Arc::new(move |src, _dst, raw| {
            if src == client_addr {
                if let Ok(pkt) = SctpPacket::decode(raw) {
                    let is_data = pkt
                        .chunks
                        .iter()
                        .any(|c| matches!(c, SctpChunk::Data { .. }));
                    if is_data && !drop_flag.swap(true, Ordering::SeqCst) {
                        drop_count_cb.fetch_add(1, Ordering::SeqCst);
                        return PacketAction::Drop;
                    }
                }
            }
            PacketAction::Deliver
        });

        let (server_carrier, client_carrier) =
            MemoryCarrier::pair_with_filter(server_addr, client_addr, filter);

        let mut cfg = fast_test_config();
        cfg.rto_initial = Duration::from_millis(50);

        let listener = UserspaceSctpListener::bind(server_carrier, cfg.clone()).expect("bind");
        let (client_res, server_res) = tokio::join!(
            UserspaceSctpClient::connect(client_carrier, server_addr, cfg),
            listener.accept_typed()
        );
        let client = client_res.expect("connect");
        let server = server_res.expect("accept");

        // Send 2 ordered messages on stream 1:
        // Msg #1 (first DATA) is dropped; Msg #2 arrives -> server sends SACK with Gap Ack Block;
        // Client T3-rtx retransmits Msg #1 -> server delivers Msg #1 then Msg #2 in strict SSN order!
        let m1 = SctpMessage::s1ap(1, Bytes::from_static(b"msg-1-lost-first-tx"));
        let m2 = SctpMessage::s1ap(1, Bytes::from_static(b"msg-2-triggers-gap-sack"));

        client.send(m1.clone()).await.expect("send m1");
        client.send(m2.clone()).await.expect("send m2");

        let rx1 = tokio::time::timeout(Duration::from_secs(2), server.recv())
            .await
            .expect("recv m1 timeout")
            .expect("recv m1");
        let rx2 = tokio::time::timeout(Duration::from_secs(2), server.recv())
            .await
            .expect("recv m2 timeout")
            .expect("recv m2");

        assert_eq!(rx1, m1);
        assert_eq!(rx2, m2);
        assert_eq!(drop_count.load(Ordering::SeqCst), 1);
        assert!(
            client.gap_sacks_received() >= 1,
            "expected at least 1 Gap Ack Block SACK, got {}",
            client.gap_sacks_received()
        );
        assert!(
            client.retransmissions() >= 1,
            "expected at least 1 T3-rtx retransmission, got {}",
            client.retransmissions()
        );
    }

    #[tokio::test]
    async fn heartbeat_roundtrip_and_graceful_shutdown() {
        let server_addr: SocketAddr = "10.40.0.1:36412".parse().expect("server addr");
        let client_addr: SocketAddr = "10.40.0.2:44000".parse().expect("client addr");
        let (server_carrier, client_carrier) = MemoryCarrier::pair(server_addr, client_addr);

        let listener = UserspaceSctpListener::bind(server_carrier, fast_test_config()).expect("bind");
        let (client_res, server_res) = tokio::join!(
            UserspaceSctpClient::connect(client_carrier, server_addr, fast_test_config()),
            listener.accept_typed()
        );
        let client = client_res.expect("connect");
        let server = server_res.expect("accept");

        // Explicit HEARTBEAT -> HEARTBEAT-ACK verification.
        let nonce = Bytes::from_static(b"s1-keepalive-probe-42");
        let echoed = tokio::time::timeout(Duration::from_secs(2), client.send_heartbeat(nonce.clone()))
            .await
            .expect("heartbeat timeout")
            .expect("heartbeat ok");
        assert_eq!(echoed, nonce);
        assert!(client.heartbeats_acked() >= 1);

        // Graceful 3-way SHUTDOWN -> SHUTDOWN-ACK -> SHUTDOWN-COMPLETE.
        tokio::time::timeout(Duration::from_secs(2), client.shutdown())
            .await
            .expect("shutdown timeout")
            .expect("shutdown ok");

        let server_rx = tokio::time::timeout(Duration::from_secs(2), server.recv())
            .await
            .expect("server recv timeout");
        assert!(matches!(server_rx, Err(TransportError::AssociationClosed)));
    }

    #[tokio::test]
    async fn abort_immediately_terminates_peer_with_cause() {
        let server_addr: SocketAddr = "10.50.0.1:36412".parse().expect("server addr");
        let client_addr: SocketAddr = "10.50.0.2:45000".parse().expect("client addr");
        let (server_carrier, client_carrier) = MemoryCarrier::pair(server_addr, client_addr);

        let listener = UserspaceSctpListener::bind(server_carrier, fast_test_config()).expect("bind");
        let (client_res, server_res) = tokio::join!(
            UserspaceSctpClient::connect(client_carrier, server_addr, fast_test_config()),
            listener.accept()
        );
        let client = client_res.expect("connect");
        let server = server_res.expect("accept");

        let cause_bytes = Bytes::from_static(b"fault-injection-force-abort");
        server
            .abort(Some(cause_bytes.clone()))
            .await
            .expect("server abort");

        let client_rx = tokio::time::timeout(Duration::from_secs(2), client.recv())
            .await
            .expect("client recv timeout");
        match client_rx {
            Err(TransportError::AssociationAborted { cause }) => {
                assert_eq!(cause, Some(cause_bytes));
            }
            other => panic!("expected AssociationAborted, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn periodic_heartbeat_keepalive_and_vtag_validation() {
        let server_addr: SocketAddr = "10.60.0.1:36412".parse().expect("server addr");
        let client_addr: SocketAddr = "10.60.0.2:46000".parse().expect("client addr");
        let (server_carrier, client_carrier) = MemoryCarrier::pair(server_addr, client_addr);

        let mut cfg = fast_test_config();
        cfg.heartbeat_interval = Duration::from_millis(30);

        let listener =
            UserspaceSctpListener::bind(server_carrier, cfg.clone()).expect("bind listener");
        let (client_res, server_res) = tokio::join!(
            UserspaceSctpClient::connect(Arc::clone(&client_carrier) as Arc<dyn IpPacketCarrier>, server_addr, cfg),
            listener.accept_typed()
        );
        let client = client_res.expect("connect");
        let server = server_res.expect("accept");

        // Wait briefly for at least one automatic periodic HEARTBEAT -> HEARTBEAT-ACK cycle.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            client.heartbeats_acked() >= 1,
            "expected automatic periodic heartbeat ack on client"
        );
        assert!(
            server.heartbeats_acked() >= 1,
            "expected automatic periodic heartbeat ack on server"
        );

        // Inject a spoofed DATA packet with wrong Verification Tag; server must silently drop it.
        let spoofed = SctpPacket::new(
            client_addr.port(),
            server_addr.port(),
            client.peer_vtag().wrapping_add(1),
            vec![SctpChunk::Data {
                immediate: false,
                unordered: true,
                beginning: true,
                ending: true,
                tsn: 999_999,
                stream_id: 0,
                ssn: 0,
                ppid: S1AP_PPID,
                user_data: Bytes::from_static(b"spoofed-injection"),
            }],
        )
        .encode()
        .expect("encode spoofed");
        client_carrier
            .send_to(server_addr, spoofed)
            .await
            .expect("send spoofed");

        // Send a legitimate message immediately afterwards and confirm only the legitimate one arrives.
        let legit = SctpMessage::s1ap(0, Bytes::from_static(b"legit-s1ap"));
        client.send(legit.clone()).await.expect("send legit");
        let rx = tokio::time::timeout(Duration::from_secs(2), server.recv())
            .await
            .expect("recv legit timeout")
            .expect("recv legit");
        assert_eq!(rx, legit);
    }

    #[tokio::test]
    async fn fragmented_middle_chunk_drop_recovers_and_reassembles() {
        let server_addr: SocketAddr = "10.70.0.1:36412".parse().expect("server addr");
        let client_addr: SocketAddr = "10.70.0.2:47000".parse().expect("client addr");

        // Drop the 3rd DATA chunk (a middle fragment of a 5-fragment 4500-byte payload) once.
        let data_seen = Arc::new(AtomicUsize::new(0));
        let data_seen_cb = Arc::clone(&data_seen);

        let filter: crate::sctp::carrier::PacketFilter = Arc::new(move |src, _dst, raw| {
            if src == client_addr {
                if let Ok(pkt) = SctpPacket::decode(raw) {
                    if pkt
                        .chunks
                        .iter()
                        .any(|c| matches!(c, SctpChunk::Data { .. }))
                    {
                        let n = data_seen_cb.fetch_add(1, Ordering::SeqCst);
                        if n == 2 {
                            return PacketAction::Drop;
                        }
                    }
                }
            }
            PacketAction::Deliver
        });

        let (server_carrier, client_carrier) =
            MemoryCarrier::pair_with_filter(server_addr, client_addr, filter);

        let mut cfg = fast_test_config();
        cfg.max_fragment_size = 1000;
        cfg.rto_initial = Duration::from_millis(50);

        let listener = UserspaceSctpListener::bind(server_carrier, cfg.clone()).expect("bind");
        let (client_res, server_res) = tokio::join!(
            UserspaceSctpClient::connect(client_carrier, server_addr, cfg),
            listener.accept_typed()
        );
        let client = client_res.expect("connect");
        let server = server_res.expect("accept");

        let large_payload: Vec<u8> = (0..4500usize).map(|i| ((i * 13 + 7) % 256) as u8).collect();
        let msg = SctpMessage::s1ap(1, Bytes::from(large_payload));
        client.send(msg.clone()).await.expect("send large");

        let rx = tokio::time::timeout(Duration::from_secs(2), server.recv())
            .await
            .expect("recv large timeout")
            .expect("recv large");
        assert_eq!(rx, msg);
        assert!(client.gap_sacks_received() >= 1);
        assert!(client.retransmissions() >= 1);
    }

    #[test]
    fn state_cookie_hmac_tamper_rejected() {
        let secret = [0x42u8; 32];
        let peer: SocketAddr = "10.0.0.5:50000".parse().expect("peer");
        let data = StateCookieData {
            peer_addr: peer,
            local_port: 36412,
            server_vtag: 0x1111_2222,
            peer_vtag: 0x3333_4444,
            server_initial_tsn: 100,
            peer_initial_tsn: 200,
            outbound_streams: 16,
            inbound_streams: 16,
            peer_a_rwnd: 65536,
            created_at_ms: now_unix_ms(),
        };

        let signed = sign_state_cookie(&secret, &data).expect("sign cookie");
        let verified = verify_state_cookie(&secret, &signed, peer, 36412, Duration::from_secs(60))
            .expect("verify valid cookie");
        assert_eq!(verified.server_vtag, data.server_vtag);
        assert_eq!(verified.peer_vtag, data.peer_vtag);

        // Tamper 1 byte in cookie payload -> must fail HMAC verification.
        let mut tampered = signed.to_vec();
        tampered[25] ^= 0x80;
        assert!(verify_state_cookie(&secret, &tampered, peer, 36412, Duration::from_secs(60)).is_err());

        // Wrong peer address -> must fail verification.
        let wrong_peer: SocketAddr = "10.0.0.6:50000".parse().expect("wrong peer");
        assert!(verify_state_cookie(&secret, &signed, wrong_peer, 36412, Duration::from_secs(60)).is_err());
    }
}
