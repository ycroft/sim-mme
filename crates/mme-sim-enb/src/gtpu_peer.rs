//! Virtual S1-U GTPv1-U Peer (`SimGtpuPeer`) representing a 4G MeNB or 5G SgNB user-plane socket.
//!
//! Features:
//! - Real `tokio::net::UdpSocket` (supports `127.0.0.1:0` ephemeral loopback or explicit bind).
//! - Background RX loop tracking End Markers, G-PDUs, and payload bytes via lock-free atomics.
//! - Automatic GTP-U Echo Request responder and active `send_echo_request` with RTT/Recovery check.
//! - Optional inner IPv4+UDP (`"MMET"` probe) and IPv4+ICMP Echo Request loopback responder back to
//!   the registered MME UL `(SocketAddr, Teid)` so `mme-gtpu` closed-loop RTT/loss/switch telemetry
//!   works end-to-end over real UDP sockets.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use mme_common::Teid;
use mme_gtpu::{
    encode_g_pdu_into, parse_ipv4_header, parse_ipv4_icmp_echo, parse_ipv4_udp_packet,
    write_g_pdu_header, write_ipv4_icmp_echo_into, write_ipv4_udp_packet_into, EchoResponseData,
    GtpuMessageType, GtpuPacket, MmetProbeHeader, GTPU_MANDATORY_HEADER_LEN, ICMP_TYPE_ECHO_REPLY,
    ICMP_TYPE_ECHO_REQUEST, IP_PROTO_ICMP, IP_PROTO_UDP, MMET_HEADER_LEN,
};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::error::SimEnbError;

/// Default timeout for [`SimGtpuPeer::send_echo_request`].
const DEFAULT_ECHO_TIMEOUT: Duration = Duration::from_secs(2);

/// Point-in-time counter snapshot for a [`SimGtpuPeer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GtpuPeerStats {
    /// Total GTPv1-U `End Marker` (`0xfe`) packets received on this peer socket.
    pub end_markers_received: u64,
    /// Total GTPv1-U `G-PDU` (`0xff`) packets received on this peer socket.
    pub g_pdus_received: u64,
    /// Total inner user-plane payload bytes received across all `G-PDU` packets.
    pub bytes_received: u64,
    /// TEID carried in the most recently received `End Marker` (`0` if none received).
    pub last_end_marker_teid: u32,
    /// Total GTPv1-U `Echo Request` packets received and answered.
    pub echo_requests_received: u64,
    /// Total GTPv1-U `Echo Response` packets received.
    pub echo_responses_received: u64,
    /// Total echoed uplink `G-PDU` packets sent back to the MME.
    pub echoed_packets_sent: u64,
}

#[derive(Debug, Default)]
struct PeerCounters {
    end_markers_received: AtomicU64,
    g_pdus_received: AtomicU64,
    bytes_received: AtomicU64,
    last_end_marker_teid: AtomicU32,
    echo_requests_received: AtomicU64,
    echo_responses_received: AtomicU64,
    echoed_packets_sent: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
struct UplinkRoute {
    mme_ul_addr: SocketAddr,
    mme_ul_teid: Teid,
}

struct PeerInner {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    echo_back: AtomicBool,
    counters: PeerCounters,
    routes: RwLock<HashMap<Teid, UplinkRoute>>,
    pending_echos: Mutex<HashMap<u16, oneshot::Sender<EchoResponseData>>>,
    next_echo_seq: AtomicU16,
    shutdown_flag: AtomicBool,
    shutdown_tx: watch::Sender<bool>,
}

/// Real UDP GTPv1-U simulator peer representing either a 4G MeNB or a 5G SgNB S1-U endpoint.
pub struct SimGtpuPeer {
    inner: Arc<PeerInner>,
    rx_task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for SimGtpuPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimGtpuPeer")
            .field("local_addr", &self.inner.local_addr)
            .field("echo_back", &self.inner.echo_back.load(Ordering::Relaxed))
            .field("stats", &self.stats())
            .finish()
    }
}

impl SimGtpuPeer {
    /// Binds a real UDP socket at `bind_addr` (e.g., `127.0.0.1:0`) and spawns the background RX loop.
    pub async fn bind(bind_addr: SocketAddr, echo_back: bool) -> Result<Self, SimEnbError> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let local_addr = socket.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let inner = Arc::new(PeerInner {
            socket,
            local_addr,
            echo_back: AtomicBool::new(echo_back),
            counters: PeerCounters::default(),
            routes: RwLock::new(HashMap::new()),
            pending_echos: Mutex::new(HashMap::new()),
            next_echo_seq: AtomicU16::new(1),
            shutdown_flag: AtomicBool::new(false),
            shutdown_tx,
        });

        let task_inner = Arc::clone(&inner);
        let handle = tokio::spawn(async move {
            run_rx_loop(task_inner, shutdown_rx).await;
        });

        Ok(Self {
            inner,
            rx_task: tokio::sync::Mutex::new(Some(handle)),
        })
    }

    /// Convenience constructor binding an ephemeral IPv4 loopback UDP socket (`127.0.0.1:0`).
    pub async fn bind_loopback(echo_back: bool) -> Result<Self, SimEnbError> {
        Self::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), echo_back).await
    }

    /// Returns the actual bound local UDP socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Enables or disables automatic inner IPv4+UDP `"MMET"` / IPv4+ICMP Echo loopback at runtime.
    pub fn set_echo_back(&self, enabled: bool) {
        self.inner.echo_back.store(enabled, Ordering::Relaxed);
    }

    /// Returns whether automatic echo loopback is currently enabled.
    pub fn echo_back_enabled(&self) -> bool {
        self.inner.echo_back.load(Ordering::Relaxed)
    }

    /// Returns a lock-free snapshot of received packet and End Marker counters.
    pub fn stats(&self) -> GtpuPeerStats {
        let c = &self.inner.counters;
        GtpuPeerStats {
            end_markers_received: c.end_markers_received.load(Ordering::Relaxed),
            g_pdus_received: c.g_pdus_received.load(Ordering::Relaxed),
            bytes_received: c.bytes_received.load(Ordering::Relaxed),
            last_end_marker_teid: c.last_end_marker_teid.load(Ordering::Relaxed),
            echo_requests_received: c.echo_requests_received.load(Ordering::Relaxed),
            echo_responses_received: c.echo_responses_received.load(Ordering::Relaxed),
            echoed_packets_sent: c.echoed_packets_sent.load(Ordering::Relaxed),
        }
    }

    /// Registers an uplink echo route mapping incoming downlink `dl_teid` to `(mme_ul_addr, mme_ul_teid)`.
    pub fn register_uplink_route(
        &self,
        dl_teid: Teid,
        mme_ul_addr: SocketAddr,
        mme_ul_teid: Teid,
    ) {
        let mut guard = self
            .inner
            .routes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(
            dl_teid,
            UplinkRoute {
                mme_ul_addr,
                mme_ul_teid,
            },
        );
    }

    /// Removes a previously registered uplink echo route for `dl_teid`.
    pub fn remove_uplink_route(&self, dl_teid: Teid) {
        let mut guard = self
            .inner
            .routes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&dl_teid);
    }

    /// Sends a GTPv1-U `Echo Request` to `mme_addr` and awaits the matching `Echo Response`
    /// (with a default 2-second timeout).
    pub async fn send_echo_request(
        &self,
        mme_addr: SocketAddr,
    ) -> Result<EchoResponseData, SimEnbError> {
        self.send_echo_request_timeout(mme_addr, DEFAULT_ECHO_TIMEOUT)
            .await
    }

    /// Sends a GTPv1-U `Echo Request` to `mme_addr` and awaits the matching `Echo Response`
    /// within `timeout`.
    pub async fn send_echo_request_timeout(
        &self,
        mme_addr: SocketAddr,
        timeout: Duration,
    ) -> Result<EchoResponseData, SimEnbError> {
        let seq = self.inner.next_echo_seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self
                .inner
                .pending_echos
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pending.insert(seq, tx);
        }

        let wire = GtpuPacket::echo_request(seq).encode();
        if let Err(err) = self.inner.socket.send_to(&wire, mme_addr).await {
            let mut pending = self
                .inner
                .pending_echos
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pending.remove(&seq);
            return Err(SimEnbError::Io(err));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(data)) => Ok(data),
            Ok(Err(_closed)) => Err(SimEnbError::InvalidState(
                "GTP-U peer RX task shut down while waiting for Echo Response".to_string(),
            )),
            Err(_elapsed) => {
                let mut pending = self
                    .inner
                    .pending_echos
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                pending.remove(&seq);
                Err(SimEnbError::Timeout {
                    operation: format!("GTP-U Echo Response (seq={seq}) from {mme_addr}"),
                    elapsed_ms: timeout.as_millis() as u64,
                })
            }
        }
    }

    /// Sends a raw GTPv1-U `G-PDU` carrying `inner_ip` to `dst` with `teid`.
    pub async fn send_gpdu(
        &self,
        dst: SocketAddr,
        teid: Teid,
        inner_ip: &[u8],
    ) -> Result<(), SimEnbError> {
        let mut buf = vec![0u8; GTPU_MANDATORY_HEADER_LEN + inner_ip.len()];
        let len = encode_g_pdu_into(teid, inner_ip, &mut buf)?;
        self.inner.socket.send_to(&buf[..len], dst).await?;
        Ok(())
    }

    /// Gracefully stops the background RX task and waits for it to exit.
    pub async fn shutdown(&self) {
        self.inner.shutdown_flag.store(true, Ordering::Release);
        let _ = self.inner.shutdown_tx.send(true);
        let handle = self.rx_task.lock().await.take();
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

impl Drop for SimGtpuPeer {
    fn drop(&mut self) {
        self.inner.shutdown_flag.store(true, Ordering::Release);
        let _ = self.inner.shutdown_tx.send(true);
    }
}

async fn run_rx_loop(inner: Arc<PeerInner>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut rx_buf = vec![0u8; 65_536];
    let mut tx_buf = vec![0u8; 65_536];

    loop {
        let (len, peer_addr) = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = inner.socket.recv_from(&mut rx_buf) => {
                match res {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                        // Windows WSAECONNRESET (10054) on UDP; safe to ignore.
                        trace!(error = %e, "ignoring transient UDP ConnectionReset on SimGtpuPeer");
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => {
                        if inner.shutdown_flag.load(Ordering::Acquire) {
                            break;
                        }
                        warn!(local = %inner.local_addr, error = %e, "SimGtpuPeer recv_from error");
                        continue;
                    }
                }
            }
        };

        let pkt = match GtpuPacket::decode(&rx_buf[..len]) {
            Ok(p) => p,
            Err(err) => {
                debug!(peer = %peer_addr, error = %err, "SimGtpuPeer discarding malformed GTP-U packet");
                continue;
            }
        };

        match pkt.header.msg_type {
            GtpuMessageType::EndMarker => {
                inner
                    .counters
                    .end_markers_received
                    .fetch_add(1, Ordering::Relaxed);
                inner
                    .counters
                    .last_end_marker_teid
                    .store(pkt.header.teid.value(), Ordering::Relaxed);
                debug!(
                    local = %inner.local_addr,
                    teid = %pkt.header.teid,
                    "SimGtpuPeer received GTP-U End Marker"
                );
            }
            GtpuMessageType::EchoRequest => {
                inner
                    .counters
                    .echo_requests_received
                    .fetch_add(1, Ordering::Relaxed);
                let seq = pkt.header.sequence_number.unwrap_or(0);
                let resp = GtpuPacket::echo_response(seq, 0).encode();
                if let Err(err) = inner.socket.send_to(&resp, peer_addr).await {
                    warn!(peer = %peer_addr, error = %err, "SimGtpuPeer failed to send Echo Response");
                }
            }
            GtpuMessageType::EchoResponse => {
                inner
                    .counters
                    .echo_responses_received
                    .fetch_add(1, Ordering::Relaxed);
                if let Ok(data) = pkt.parse_echo_response() {
                    let waiter = {
                        let mut pending = inner
                            .pending_echos
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        pending.remove(&data.sequence_number)
                    };
                    if let Some(tx) = waiter {
                        let _ = tx.send(data);
                    }
                }
            }
            GtpuMessageType::GPdu => {
                inner
                    .counters
                    .g_pdus_received
                    .fetch_add(1, Ordering::Relaxed);
                inner
                    .counters
                    .bytes_received
                    .fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);

                if !inner.echo_back.load(Ordering::Relaxed) {
                    continue;
                }

                let route = {
                    let guard = inner
                        .routes
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.get(&pkt.header.teid).copied()
                };

                let Some(route) = route else {
                    continue;
                };

                if let Some(total_len) =
                    build_echo_gpdu(&pkt.payload, route.mme_ul_teid, &mut tx_buf)
                {
                    match inner
                        .socket
                        .send_to(&tx_buf[..total_len], route.mme_ul_addr)
                        .await
                    {
                        Ok(_) => {
                            inner
                                .counters
                                .echoed_packets_sent
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            warn!(
                                dst = %route.mme_ul_addr,
                                error = %err,
                                "SimGtpuPeer failed to send echoed UL G-PDU"
                            );
                        }
                    }
                }
            }
            GtpuMessageType::ErrorIndication | GtpuMessageType::Unknown(_) => {
                trace!(
                    local = %inner.local_addr,
                    msg_type = ?pkt.header.msg_type,
                    "SimGtpuPeer ignoring GTP-U control message"
                );
            }
        }
    }
}

/// If `inner_ip` is an IPv4+UDP `"MMET"` probe or an IPv4+ICMP Echo Request, writes an echoed
/// GTPv1-U `G-PDU` (with `mme_ul_teid`) into `tx_buf` and returns its total wire length.
fn build_echo_gpdu(inner_ip: &[u8], mme_ul_teid: Teid, tx_buf: &mut [u8]) -> Option<usize> {
    if tx_buf.len() <= GTPU_MANDATORY_HEADER_LEN {
        return None;
    }
    let (ipv4, _l4) = parse_ipv4_header(inner_ip).ok()?;
    let inner_dst = &mut tx_buf[GTPU_MANDATORY_HEADER_LEN..];

    let inner_len = match ipv4.protocol {
        IP_PROTO_UDP => {
            let udp = parse_ipv4_udp_packet(inner_ip).ok()?;
            if udp.payload.len() < MMET_HEADER_LEN
                || MmetProbeHeader::decode(udp.payload).is_err()
            {
                return None;
            }
            write_ipv4_udp_packet_into(
                udp.ipv4.dst_ip,
                udp.ipv4.src_ip,
                udp.ipv4.dscp,
                udp.ipv4.identification.wrapping_add(1),
                udp.dst_port,
                udp.src_port,
                udp.payload,
                inner_dst,
            )
            .ok()?
        }
        IP_PROTO_ICMP => {
            let icmp = parse_ipv4_icmp_echo(inner_ip).ok()?;
            if icmp.icmp_type != ICMP_TYPE_ECHO_REQUEST || icmp.code != 0 {
                return None;
            }
            write_ipv4_icmp_echo_into(
                ICMP_TYPE_ECHO_REPLY,
                icmp.ipv4.dst_ip,
                icmp.ipv4.src_ip,
                icmp.ipv4.dscp,
                icmp.ipv4.identification.wrapping_add(1),
                icmp.identifier,
                icmp.sequence,
                icmp.payload,
                inner_dst,
            )
            .ok()?
        }
        _ => return None,
    };

    write_g_pdu_header(mme_ul_teid, inner_len, &mut tx_buf[..GTPU_MANDATORY_HEADER_LEN]).ok()?;
    Some(GTPU_MANDATORY_HEADER_LEN + inner_len)
}
