//! Release-mode localhost UDP GTP-U throughput and CBR pacing benchmark.
//!
//! Run with:
//! ```text
//! cargo run --release -p mme-gtpu --example gtpu_bench
//! ```

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mme_common::{Ebi, Imsi, Qci, Teid};
use mme_gtpu::{
    parse_ipv4_udp_packet, udp_ipv4_checksum, verify_internet_checksum, GtpuMessageType,
    GtpuPacket, GtpuUserPlane, MmetProbeHeader, RateMode, TrafficFlowConfig, TrafficProtocol,
    TunnelEntry, UserPlaneMode, GTPU_MANDATORY_HEADER_LEN, IPV4_HEADER_LEN, UDP_HEADER_LEN,
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

const BENCH_DURATION_SECS: u64 = 2;
const UDP_PAYLOAD_SIZE: usize = 1360;
const INNER_IPV4_LEN: usize = IPV4_HEADER_LEN + UDP_HEADER_LEN + UDP_PAYLOAD_SIZE; // 1388 B
const WIRE_GTPU_LEN: usize = GTPU_MANDATORY_HEADER_LEN + INNER_IPV4_LEN; // 1396 B
const RX_BUF_SIZE: usize = 32 * 1024 * 1024;

struct RxSink {
    addr: SocketAddr,
    rx_packets: Arc<AtomicU64>,
    rx_bytes: Arc<AtomicU64>,
    verified_packets: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl RxSink {
    fn spawn(reader_threads: usize) -> Result<Self, Box<dyn std::error::Error>> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        for size in [RX_BUF_SIZE, 8 * 1024 * 1024, 2 * 1024 * 1024] {
            if sock.set_recv_buffer_size(size).is_ok() {
                break;
            }
        }
        sock.set_nonblocking(false)?;
        sock.set_read_timeout(Some(Duration::from_millis(25)))?;
        sock.bind(&SockAddr::from(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            0,
        ))))?;
        let std_sock: std::net::UdpSocket = sock.into();
        let addr = std_sock.local_addr()?;

        let rx_packets = Arc::new(AtomicU64::new(0));
        let rx_bytes = Arc::new(AtomicU64::new(0));
        let verified_packets = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::with_capacity(reader_threads);

        for idx in 0..reader_threads {
            let s = std_sock.try_clone()?;
            let pkts_ctr = Arc::clone(&rx_packets);
            let bytes_ctr = Arc::clone(&rx_bytes);
            let ver_ctr = Arc::clone(&verified_packets);
            let stop_flag = Arc::clone(&stop);

            let handle = std::thread::Builder::new()
                .name(format!("gtpu-bench-rx-{idx}"))
                .spawn(move || {
                    let mut buf = [0u8; 2048];
                    let mut local_pkts = 0u64;
                    let mut local_bytes = 0u64;
                    let mut verified = false;

                    while !stop_flag.load(Ordering::Relaxed) {
                        match s.recv(&mut buf) {
                            Ok(n) => {
                                if !verified && n >= WIRE_GTPU_LEN {
                                    if let Ok(gtpu) = GtpuPacket::decode(&buf[..n]) {
                                        if gtpu.header.msg_type == GtpuMessageType::GPdu
                                            && verify_internet_checksum(
                                                &gtpu.payload[..IPV4_HEADER_LEN],
                                            )
                                        {
                                            if let Ok(udp) = parse_ipv4_udp_packet(&gtpu.payload) {
                                                let udp_raw = &gtpu.payload[IPV4_HEADER_LEN..];
                                                if udp.checksum
                                                    == udp_ipv4_checksum(
                                                        udp.ipv4.src_ip,
                                                        udp.ipv4.dst_ip,
                                                        udp_raw,
                                                    )
                                                    && MmetProbeHeader::decode(udp.payload).is_ok()
                                                {
                                                    ver_ctr.fetch_add(1, Ordering::Relaxed);
                                                    verified = true;
                                                }
                                            }
                                        }
                                    }
                                }
                                local_pkts += 1;
                                local_bytes += n as u64;
                                if (local_pkts & 0xFF) == 0 {
                                    pkts_ctr.fetch_add(local_pkts, Ordering::Relaxed);
                                    bytes_ctr.fetch_add(local_bytes, Ordering::Relaxed);
                                    local_pkts = 0;
                                    local_bytes = 0;
                                }
                            }
                            Err(_) => {
                                if local_pkts > 0 {
                                    pkts_ctr.fetch_add(local_pkts, Ordering::Relaxed);
                                    bytes_ctr.fetch_add(local_bytes, Ordering::Relaxed);
                                    local_pkts = 0;
                                    local_bytes = 0;
                                }
                            }
                        }
                    }

                    // Drain any residual datagrams already queued in the kernel RX buffer.
                    let _ = s.set_read_timeout(Some(Duration::from_millis(5)));
                    while let Ok(n) = s.recv(&mut buf) {
                        local_pkts += 1;
                        local_bytes += n as u64;
                    }
                    if local_pkts > 0 {
                        pkts_ctr.fetch_add(local_pkts, Ordering::Relaxed);
                        bytes_ctr.fetch_add(local_bytes, Ordering::Relaxed);
                    }
                })?;
            threads.push(handle);
        }
        drop(std_sock);

        Ok(Self {
            addr,
            rx_packets,
            rx_bytes,
            verified_packets,
            stop,
            threads,
        })
    }

    fn stop_and_collect(self) -> (u64, u64, u64) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads {
            let _ = t.join();
        }
        (
            self.rx_packets.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
            self.verified_packets.load(Ordering::Relaxed),
        )
    }
}

struct BenchResult {
    label: &'static str,
    elapsed_secs: f64,
    tx_packets: u64,
    tx_wire_bytes: u64,
    rx_packets: u64,
    rx_wire_bytes: u64,
    verified_streams: u64,
    target_bps: Option<u64>,
}

impl BenchResult {
    fn print(&self) {
        let tx_gbps = (self.tx_wire_bytes as f64 * 8.0) / (self.elapsed_secs * 1e9);
        let tx_mpps = (self.tx_packets as f64) / (self.elapsed_secs * 1e6);
        let rx_gbps = (self.rx_wire_bytes as f64 * 8.0) / (self.elapsed_secs * 1e9);
        let rx_mpps = (self.rx_packets as f64) / (self.elapsed_secs * 1e6);
        let delivery_pct = if self.tx_packets > 0 {
            (self.rx_packets as f64 / self.tx_packets as f64) * 100.0
        } else {
            0.0
        };

        println!("------------------------------------------------------------------------");
        println!("Scenario: {}", self.label);
        println!(
            "  Duration         : {:.3} s (payload={}B UDP -> {}B IPv4 -> {}B GTP-U wire)",
            self.elapsed_secs, UDP_PAYLOAD_SIZE, INNER_IPV4_LEN, WIRE_GTPU_LEN
        );
        println!(
            "  TX Throughput    : {:.3} Gbps | {:.4} Mpps ({} packets)",
            tx_gbps, tx_mpps, self.tx_packets
        );
        println!(
            "  RX Throughput    : {:.3} Gbps | {:.4} Mpps ({} packets, {:.2}% received)",
            rx_gbps, rx_mpps, self.rx_packets, delivery_pct
        );
        if let Some(target_bps) = self.target_bps {
            let measured_bps = (self.tx_wire_bytes as f64 * 8.0) / self.elapsed_secs;
            let accuracy_pct = (measured_bps / target_bps as f64) * 100.0;
            println!(
                "  CBR Pacing       : {:.2}% of {:.3} Gbps target (error {:+.2}%)",
                accuracy_pct,
                target_bps as f64 / 1e9,
                accuracy_pct - 100.0
            );
        }
        println!(
            "  Packet Integrity : {} RX reader(s) verified GTP-U + IPv4 + RFC768 UDP + MMET",
            self.verified_streams
        );
    }
}

async fn run_scenario(
    label: &'static str,
    num_tunnels: usize,
    workers_per_tunnel: usize,
    rx_threads_per_sink: usize,
    rate_mode: RateMode,
) -> Result<BenchResult, Box<dyn std::error::Error>> {
    let up = GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).await?;

    let mut sinks = Vec::with_capacity(num_tunnels);
    let mut flow_ids = Vec::with_capacity(num_tunnels);

    for idx in 0..num_tunnels {
        let sink = RxSink::spawn(rx_threads_per_sink)?;
        let ul_teid = up.tunnels().allocate_teid();
        let imsi = Imsi::new(format!("00101000000{:04}", idx + 1))?;
        let entry = TunnelEntry::new(
            ul_teid,
            sink.addr,
            Teid(0x1000_0000 + (idx as u32) + 1),
            IpAddr::V4(Ipv4Addr::new(10, 45, 0, (idx as u8) + 10)),
            imsi,
            Ebi::DEFAULT,
            Qci::DEFAULT_INTERNET,
            UserPlaneMode::BuiltinGenerator,
        );
        up.tunnels().create_tunnel(entry)?;
        sinks.push(sink);
        flow_ids.push((100 + idx as u32, ul_teid));
    }

    let start = Instant::now();
    for &(flow_id, ul_teid) in &flow_ids {
        up.start_flow_with_workers(
            TrafficFlowConfig {
                flow_id,
                target_ul_teid: ul_teid,
                protocol: TrafficProtocol::Udp,
                payload_size: UDP_PAYLOAD_SIZE,
                rate_mode,
                duration_ms: None,
                src_ip: Ipv4Addr::new(10, 200, 0, 1),
                src_port: 5201 + (flow_id as u16 & 0xFF),
                dst_port: 5202 + (flow_id as u16 & 0xFF),
                echo_loopback: false,
            },
            workers_per_tunnel,
        )?;
    }

    tokio::time::sleep(Duration::from_secs(BENCH_DURATION_SECS)).await;

    let mut total_tx_packets = 0u64;
    for &(flow_id, _) in &flow_ids {
        let stats = up.stop_flow(flow_id)?;
        total_tx_packets += stats.tx_packets;
    }
    let elapsed_secs = start.elapsed().as_secs_f64();

    // Ensure all TX OS threads finish before stopping RX sinks.
    up.shutdown().await;
    // Re-read exact final TX packet totals after all workers joined.
    let mut final_tx_packets = 0u64;
    for &(flow_id, _) in &flow_ids {
        if let Some(stats) = up.flow_stats(flow_id) {
            final_tx_packets += stats.tx_packets;
        }
    }
    let tx_packets = final_tx_packets.max(total_tx_packets);

    // Give loopback kernel queues a brief moment to deliver final in-flight datagrams.
    tokio::time::sleep(Duration::from_millis(40)).await;

    let mut rx_packets = 0u64;
    let mut rx_wire_bytes = 0u64;
    let mut verified_streams = 0u64;
    for sink in sinks {
        let (p, b, v) = sink.stop_and_collect();
        rx_packets += p;
        rx_wire_bytes += b;
        verified_streams += v;
    }

    let target_bps = match rate_mode {
        RateMode::Cbr { bps } => Some(bps * num_tunnels as u64),
        _ => None,
    };

    Ok(BenchResult {
        label,
        elapsed_secs,
        tx_packets,
        tx_wire_bytes: tx_packets * WIRE_GTPU_LEN as u64,
        rx_packets,
        rx_wire_bytes,
        verified_streams,
        target_bps,
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("========================================================================");
    println!("  mme-gtpu Localhost UDP GTPv1-U Throughput & Pacing Benchmark (Release)");
    println!("========================================================================");

    let cbr_1g = run_scenario(
        "1) Single-Flow CBR 1.0 Gbps (2 TX workers -> 1 RX sink x 2 threads)",
        1,
        2,
        2,
        RateMode::Cbr { bps: 1_000_000_000 },
    )
    .await?;
    cbr_1g.print();

    let max_single = run_scenario(
        "2) Single-Flow MaxRate (4 TX workers -> 1 RX sink x 4 threads)",
        1,
        4,
        4,
        RateMode::MaxRate,
    )
    .await?;
    max_single.print();

    let max_multi = run_scenario(
        "3) Multi-Tunnel Aggregate MaxRate (4 tunnels x 2 TX workers -> 4 RX sinks)",
        4,
        2,
        1,
        RateMode::MaxRate,
    )
    .await?;
    max_multi.print();

    println!("========================================================================");
    Ok(())
}
