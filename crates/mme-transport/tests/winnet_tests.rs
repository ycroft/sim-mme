//! Verification tests for Windows real networking backends & cross-platform L2/ARP/VLAN framing:
//! 1. Pure-Rust Ethernet II + 802.1Q VLAN + ARP + IPv4 SCTP (`proto = 132`) framing & `ArpEngine`.
//! 2. Full 4-way Userspace SCTP handshake + S1AP data exchange routed through simulated L2+VLAN
//!    Ethernet frames with dynamic ARP resolution.
//! 3. Live Windows Npcap dynamic `wpcap.dll` version & adapter enumeration probe.
//! 4. Graceful Wintun absent-DLL / non-admin error handling (zero panics).
//! 5. Windows Raw Socket ICMPv4 Type=3 Code=2 firewall diagnostic helper & permission error hint.
//! 6. Env-gated live hardware tests (`MME_LIVE_NPCAP_IFACE`, `MME_LIVE_WINTUN=1`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use mme_common::Ipv4Cidr;
use mme_transport::{
    build_ipv4_sctp_frame, build_npcap_bpf_filter, parse_ipv4_sctp_frame, tun_interface_ipv4,
    windows_icmp_firewall_hint, ArpEngine, ArpPacket, EthernetHeader, IpPacketCarrier,
    L2FrameProcessor, L2RxAction, MacAddr, NpcapCarrier, NpcapCarrierConfig, PlatformTunBackend,
    RawSocketCarrier, SctpAssociation, SctpListener, SctpMessage, TransportError, TunConfig,
    UserspaceSctpClient, UserspaceSctpConfig, UserspaceSctpListener, VlanTag, DEFAULT_TUN_MTU,
    DEFAULT_VIRTUAL_MAC, S1AP_PORT, S1AP_PPID,
};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};

// ============================================================================
// 1. Pure-Rust L2 + 802.1Q VLAN + ARP + IPv4 SCTP Framing Tests
// ============================================================================

#[test]
fn l2_arp_engine_request_reply_and_learning_with_vlan() {
    let vlan = Some(VlanTag::with_pcp(200, 3).expect("valid vlan"));
    let mme_ip = Ipv4Addr::new(10, 10, 200, 1);
    let mme_mac = MacAddr::DEFAULT_VIRTUAL;
    let enb_ip = Ipv4Addr::new(10, 10, 200, 50);
    let enb_mac = MacAddr::parse("02:aa:bb:cc:dd:50").expect("valid mac");

    let mut mme_arp = ArpEngine::new(mme_ip, mme_mac, vlan);
    let mut enb_arp = ArpEngine::new(enb_ip, enb_mac, vlan);

    // Initially neither side knows the other's MAC.
    assert_eq!(mme_arp.lookup(enb_ip), None);
    assert_eq!(enb_arp.lookup(mme_ip), None);

    // eNB broadcasts ARP Request: "who-has 10.10.200.1? tell 10.10.200.50" on VLAN 200.
    let arp_req = enb_arp.build_request(mme_ip);
    assert!(arp_req.len() >= 60, "Ethernet frame must be >= 60 bytes");

    let (eth, payload) = EthernetHeader::parse(&arp_req).expect("parse Ethernet+VLAN header");
    assert_eq!(eth.dst_mac, MacAddr::BROADCAST);
    assert_eq!(eth.src_mac, enb_mac);
    assert_eq!(eth.vlan, vlan);
    assert_eq!(eth.ethertype, 0x0806);
    let decoded_req = ArpPacket::parse(payload).expect("parse ARP request");
    assert_eq!(decoded_req.opcode, 1);
    assert_eq!(decoded_req.sender_ip, enb_ip);
    assert_eq!(decoded_req.target_ip, mme_ip);

    // MME processes ARP Request -> learns eNB MAC and emits ARP Reply!
    let arp_reply = mme_arp
        .process_arp_frame(&arp_req)
        .expect("process ARP request")
        .expect("MME must answer ARP request for its virtual IP");
    assert_eq!(mme_arp.lookup(enb_ip), Some(enb_mac));

    // eNB processes ARP Reply -> learns MME MAC, produces no further reply.
    let no_reply = enb_arp
        .process_arp_frame(&arp_reply)
        .expect("process ARP reply");
    assert!(no_reply.is_none());
    assert_eq!(enb_arp.lookup(mme_ip), Some(mme_mac));

    // ARP Request for an unrelated IP must NOT produce a reply, but still learns sender MAC.
    let other_ip = Ipv4Addr::new(10, 10, 200, 99);
    let unrelated_req = enb_arp.build_request(other_ip);
    let ignored = mme_arp
        .process_arp_frame(&unrelated_req)
        .expect("process unrelated ARP");
    assert!(ignored.is_none());
}

#[test]
fn l2_ipv4_sctp_frame_build_parse_checksum_and_vlan_filtering() {
    let vlan = Some(VlanTag::new(100).expect("valid vlan"));
    let src_mac = MacAddr::parse("02:11:22:33:44:55").expect("src mac");
    let dst_mac = MacAddr::DEFAULT_VIRTUAL;
    let src_ip = Ipv4Addr::new(192, 168, 50, 20);
    let dst_ip = Ipv4Addr::new(192, 168, 50, 10);
    // Small payload (< 26B) to exercise 60B Ethernet padding stripping via IPv4 total_length!
    let sctp_payload = b"\x8e\x3c\x8e\x3c\x00\x00\x00\x00\x11\x22\x33\x44";

    let frame = build_ipv4_sctp_frame(src_mac, dst_mac, vlan, src_ip, dst_ip, 42, sctp_payload)
        .expect("build IPv4 SCTP frame");
    assert!(frame.len() >= 60);

    // Valid parse with matching VLAN and destination IP.
    let (parsed_src_ip, parsed_src_mac, parsed_payload) =
        parse_ipv4_sctp_frame(&frame, dst_ip, vlan)
            .expect("valid parse")
            .expect("matching frame");
    assert_eq!(parsed_src_ip, src_ip);
    assert_eq!(parsed_src_mac, src_mac);
    assert_eq!(parsed_payload.as_ref(), sctp_payload);

    // Wrong VLAN is ignored cleanly.
    let wrong_vlan = Some(VlanTag::new(101).expect("other vlan"));
    assert_eq!(
        parse_ipv4_sctp_frame(&frame, dst_ip, wrong_vlan).expect("wrong vlan ok"),
        None
    );

    // Wrong destination IP is ignored cleanly.
    assert_eq!(
        parse_ipv4_sctp_frame(&frame, Ipv4Addr::new(192, 168, 50, 99), vlan).expect("wrong ip ok"),
        None
    );

    // Corrupt IPv4 header checksum must return Err(InvalidPacket).
    let mut corrupt = frame.clone();
    // Ethernet(14) + VLAN(4) = 18; IPv4 TTL byte is at 18 + 8 = 26.
    corrupt[26] ^= 0xFF;
    assert!(matches!(
        parse_ipv4_sctp_frame(&corrupt, dst_ip, vlan),
        Err(TransportError::InvalidPacket(_))
    ));
}

#[test]
fn l2_processor_learns_mac_from_ipv4_and_resolves_gateway_next_hop() {
    let mme_ip = Ipv4Addr::new(10, 20, 0, 10);
    let mme_mac = MacAddr::DEFAULT_VIRTUAL;
    let subnet_mask = Some(Ipv4Addr::new(255, 255, 255, 0));
    let gw_ip = Ipv4Addr::new(10, 20, 0, 1);
    let gw_mac = MacAddr::parse("00:50:56:aa:bb:cc").expect("gw mac");
    let remote_enb_ip = Ipv4Addr::new(172, 16, 5, 100);

    let mut proc = L2FrameProcessor::new(mme_ip, mme_mac, None, subnet_mask, Some(gw_ip), None);

    // Before learning: off-subnet eNB resolves next-hop to gateway IP.
    assert_eq!(proc.next_hop_ip(remote_enb_ip), gw_ip);
    assert_eq!(proc.resolve_dst_mac(remote_enb_ip), Err(gw_ip));

    // Simulate incoming IPv4 SCTP packet routed through the gateway router (src_mac = gw_mac).
    let inbound = build_ipv4_sctp_frame(
        gw_mac,
        mme_mac,
        None,
        remote_enb_ip,
        mme_ip,
        1,
        b"0123456789abcdef",
    )
    .expect("build routed frame");

    let action = proc.process_frame(&inbound).expect("process routed frame");
    assert!(matches!(
        action,
        L2RxAction::SctpPacket {
            src_ip,
            src_mac,
            ..
        } if src_ip == remote_enb_ip && src_mac == gw_mac
    ));

    // Processor must now have learned the gateway MAC from the incoming IPv4 frame!
    assert_eq!(proc.resolve_dst_mac(remote_enb_ip), Ok(gw_mac));
    assert_eq!(proc.arp().lookup(gw_ip), Some(gw_mac));
}

// ============================================================================
// 2. Full 4-Way Userspace SCTP Handshake over Simulated L2 + VLAN + ARP Wire
// ============================================================================

/// Simulated L2 Ethernet wire carrier backed by [`L2FrameProcessor`], exercising real
/// Ethernet II + 802.1Q VLAN framing, ARP Request/Reply resolution, and IPv4 SCTP (`proto=132`)
/// encapsulation beneath the pure-Rust [`UserspaceSctpListener`] and [`UserspaceSctpClient`].
struct SimulatedL2Carrier {
    local_addr: SocketAddrV4,
    l2: Arc<StdMutex<L2FrameProcessor>>,
    wire_tx: mpsc::Sender<Vec<u8>>,
    sctp_rx: AsyncMutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
    arp_notify: Arc<Notify>,
}

impl SimulatedL2Carrier {
    fn pair_over_vlan(
        a_addr: SocketAddrV4,
        a_mac: MacAddr,
        b_addr: SocketAddrV4,
        b_mac: MacAddr,
        vlan: Option<VlanTag>,
    ) -> (Arc<Self>, Arc<Self>) {
        let (a_to_b_tx, a_to_b_rx) = mpsc::channel::<Vec<u8>>(256);
        let (b_to_a_tx, b_to_a_rx) = mpsc::channel::<Vec<u8>>(256);

        let a = Self::spawn_endpoint(a_addr, a_mac, vlan, a_to_b_tx, b_to_a_rx);
        let b = Self::spawn_endpoint(b_addr, b_mac, vlan, b_to_a_tx, a_to_b_rx);
        (a, b)
    }

    fn spawn_endpoint(
        local_addr: SocketAddrV4,
        local_mac: MacAddr,
        vlan: Option<VlanTag>,
        wire_tx: mpsc::Sender<Vec<u8>>,
        mut wire_rx: mpsc::Receiver<Vec<u8>>,
    ) -> Arc<Self> {
        let l2 = Arc::new(StdMutex::new(L2FrameProcessor::new(
            *local_addr.ip(),
            local_mac,
            vlan,
            None,
            None,
            None,
        )));
        let arp_notify = Arc::new(Notify::new());
        let (sctp_tx, sctp_rx) = mpsc::channel::<(SocketAddr, Bytes)>(256);

        let rx_l2 = Arc::clone(&l2);
        let rx_notify = Arc::clone(&arp_notify);
        let rx_wire_tx = wire_tx.clone();
        let local_port = local_addr.port();

        tokio::spawn(async move {
            while let Some(raw_eth_frame) = wire_rx.recv().await {
                let action = {
                    let mut guard = rx_l2.lock().expect("l2 lock");
                    match guard.process_frame(&raw_eth_frame) {
                        Ok(act) => act,
                        Err(_) => continue,
                    }
                };

                match action {
                    L2RxAction::ArpReply(reply) => {
                        let _ = rx_wire_tx.send(reply).await;
                        rx_notify.notify_waiters();
                    }
                    L2RxAction::ArpLearned { .. } => {
                        rx_notify.notify_waiters();
                    }
                    L2RxAction::SctpPacket {
                        src_ip,
                        sctp_payload,
                        ..
                    } => {
                        rx_notify.notify_waiters();
                        if sctp_payload.len() < 4 {
                            continue;
                        }
                        let src_port = u16::from_be_bytes([sctp_payload[0], sctp_payload[1]]);
                        let dst_port = u16::from_be_bytes([sctp_payload[2], sctp_payload[3]]);
                        if local_port != 0 && dst_port != local_port {
                            continue;
                        }
                        let peer = SocketAddr::V4(SocketAddrV4::new(src_ip, src_port));
                        let _ = sctp_tx.send((peer, sctp_payload)).await;
                    }
                    L2RxAction::Ignored => {}
                }
            }
        });

        Arc::new(Self {
            local_addr,
            l2,
            wire_tx,
            sctp_rx: AsyncMutex::new(sctp_rx),
            arp_notify,
        })
    }
}

#[async_trait]
impl IpPacketCarrier for SimulatedL2Carrier {
    async fn send_to(&self, peer: SocketAddr, sctp_packet: Bytes) -> Result<(), TransportError> {
        let SocketAddr::V4(v4) = peer else {
            return Err(TransportError::InvalidConfig("IPv4 only".to_string()));
        };
        let dst_ip = *v4.ip();

        let dst_mac = loop {
            let step = {
                let guard = self.l2.lock().expect("l2 lock");
                match guard.resolve_dst_mac(dst_ip) {
                    Ok(mac) => Ok(mac),
                    Err(hop_ip) => Err(guard.arp().build_request(hop_ip)),
                }
            };
            match step {
                Ok(mac) => break mac,
                Err(arp_req) => {
                    let notified = self.arp_notify.notified();
                    self.wire_tx
                        .send(arp_req)
                        .await
                        .map_err(|_| TransportError::ChannelClosed)?;
                    let _ = tokio::time::timeout(Duration::from_millis(200), notified).await;
                }
            }
        };

        let frame = {
            let mut guard = self.l2.lock().expect("l2 lock");
            guard.build_sctp_frame(dst_ip, dst_mac, &sctp_packet)?
        };
        self.wire_tx
            .send(frame)
            .await
            .map_err(|_| TransportError::ChannelClosed)
    }

    async fn recv_from(&self) -> Result<(SocketAddr, Bytes), TransportError> {
        let mut rx = self.sctp_rx.lock().await;
        rx.recv().await.ok_or(TransportError::ChannelClosed)
    }

    fn local_addr(&self) -> SocketAddr {
        SocketAddr::V4(self.local_addr)
    }
}

#[tokio::test]
async fn userspace_sctp_4way_handshake_over_l2_vlan_and_arp() {
    let vlan = Some(VlanTag::with_pcp(100, 4).expect("valid vlan 100"));
    let mme_addr = SocketAddrV4::new(Ipv4Addr::new(192, 168, 100, 10), S1AP_PORT);
    let enb_addr = SocketAddrV4::new(Ipv4Addr::new(192, 168, 100, 20), 40001);
    let mme_mac = MacAddr::DEFAULT_VIRTUAL;
    let enb_mac = MacAddr::parse("02:ee:ee:00:00:20").expect("enb mac");

    let (mme_carrier, enb_carrier) =
        SimulatedL2Carrier::pair_over_vlan(mme_addr, mme_mac, enb_addr, enb_mac, vlan);

    // Confirm ARP caches start completely empty before SCTP handshake.
    assert_eq!(mme_carrier.l2.lock().expect("lock").arp().cache_len(), 0);
    assert_eq!(enb_carrier.l2.lock().expect("lock").arp().cache_len(), 0);

    let cfg = UserspaceSctpConfig::default();
    let listener = UserspaceSctpListener::bind(mme_carrier.clone(), cfg.clone())
        .expect("start MME SCTP listener over L2");

    // Keep `listener` alive while `server_assoc` is active (listener owns the carrier RX demux task).
    let (client_res, server_res) = tokio::join!(
        UserspaceSctpClient::connect(enb_carrier.clone(), SocketAddr::V4(mme_addr), cfg),
        listener.accept()
    );

    let client_assoc = client_res.expect("SCTP 4-way handshake over L2+VLAN+ARP succeeded");
    let server_assoc = server_res.expect("server accepted SCTP association");

    // Verify both endpoints resolved each other's MAC via ARP over VLAN 100.
    assert_eq!(
        mme_carrier
            .l2
            .lock()
            .expect("lock")
            .arp()
            .lookup(*enb_addr.ip()),
        Some(enb_mac)
    );
    assert_eq!(
        enb_carrier
            .l2
            .lock()
            .expect("lock")
            .arp()
            .lookup(*mme_addr.ip()),
        Some(mme_mac)
    );

    // Exchange S1AP messages bidirectionally (stream 0 non-UE + stream 1 UE-associated).
    let s1_setup_req = SctpMessage::s1ap(0, Bytes::from_static(b"S1SetupRequest-over-L2-VLAN"));
    client_assoc
        .send(s1_setup_req.clone())
        .await
        .expect("client send S1SetupRequest");

    let rx_req = server_assoc.recv().await.expect("server recv S1SetupRequest");
    assert_eq!(rx_req.stream_id, 0);
    assert_eq!(rx_req.ppid, S1AP_PPID);
    assert_eq!(rx_req.payload, s1_setup_req.payload);

    let s1_setup_rsp = SctpMessage::s1ap(1, Bytes::from_static(b"S1SetupResponse-over-L2-VLAN"));
    server_assoc
        .send(s1_setup_rsp.clone())
        .await
        .expect("server send S1SetupResponse");

    let rx_rsp = client_assoc
        .recv()
        .await
        .expect("client recv S1SetupResponse");
    assert_eq!(rx_rsp.stream_id, 1);
    assert_eq!(rx_rsp.ppid, S1AP_PPID);
    assert_eq!(rx_rsp.payload, s1_setup_rsp.payload);

    // Graceful 3-way SHUTDOWN.
    client_assoc.shutdown().await.expect("client shutdown");
}

// ============================================================================
// 3. Live Windows Npcap Dynamic `wpcap.dll` Probe Test
// ============================================================================

#[cfg(windows)]
#[test]
fn windows_live_npcap_version_and_adapter_enumeration() {
    use mme_transport::{list_npcap_adapters, npcap_version};

    let version = npcap_version().expect("Npcap wpcap.dll must load and report version on this host");
    assert!(!version.trim().is_empty(), "npcap_version must be non-empty");
    println!("[Npcap Probe] Version: {version}");

    let adapters = list_npcap_adapters().expect("pcap_findalldevs must succeed via Npcap");
    assert!(
        !adapters.is_empty(),
        "expected >= 1 live Npcap adapter on this Windows host"
    );
    println!("[Npcap Probe] Discovered {} adapters:", adapters.len());
    for (idx, adapter) in adapters.iter().enumerate() {
        println!(
            "  [{idx}] name={} desc={:?} ipv4={:?}",
            adapter.name, adapter.description, adapter.ipv4_addrs
        );
        assert!(!adapter.name.is_empty());
    }
}

#[test]
fn npcap_config_defaults_and_bpf_filter() {
    let cfg = NpcapCarrierConfig::new(
        r"\Device\NPF_{TEST}",
        IpAddr::V4(Ipv4Addr::new(192, 168, 77, 10)),
        S1AP_PORT,
    );
    assert!(cfg.validate().is_ok());
    assert_eq!(cfg.effective_virtual_mac(), MacAddr(DEFAULT_VIRTUAL_MAC));
    assert_eq!(cfg.effective_gateway_ip(), None);
    assert_eq!(
        build_npcap_bpf_filter(Ipv4Addr::new(192, 168, 77, 10), None),
        "arp or (ip proto 132 and dst host 192.168.77.10)"
    );
    assert_eq!(
        build_npcap_bpf_filter(Ipv4Addr::new(192, 168, 77, 10), Some(42)),
        "vlan 42 and (arp or (ip proto 132 and dst host 192.168.77.10))"
    );
}

// ============================================================================
// 4. Wintun Absent-DLL Graceful Error Test & TUN IPv4 Helper
// ============================================================================

#[test]
fn wintun_absent_dll_returns_unsupported_backend_without_panic() {
    let cidr = Ipv4Cidr::parse("10.45.0.0/16").expect("valid CIDR");
    assert_eq!(tun_interface_ipv4(cidr), Ipv4Addr::new(10, 45, 0, 1));
    assert_eq!(
        tun_interface_ipv4(Ipv4Cidr::parse("10.45.1.5/32").expect("valid /32")),
        Ipv4Addr::new(10, 45, 1, 5)
    );

    let cfg = TunConfig::new("MME-Test-TUN", cidr, DEFAULT_TUN_MTU);

    // Explicit missing DLL path must return UnsupportedBackend cleanly (never panic).
    let absent = PlatformTunBackend::with_driver_path(
        cfg.clone(),
        PathBuf::from("nonexistent_wintun_test_absent.dll"),
    )
    .expect("valid descriptor");
    assert!(matches!(
        absent.probe_availability(),
        Err(TransportError::UnsupportedBackend { .. })
    ));
    assert!(matches!(
        absent.open(),
        Err(TransportError::UnsupportedBackend { .. })
    ));

    // Default probe on an unprivileged host without wintun.dll must also fail gracefully.
    let default_backend = PlatformTunBackend::new(cfg).expect("valid default descriptor");
    match default_backend.open() {
        Ok(_dev) => {
            // Only possible if wintun.dll is installed AND test runs as Administrator.
        }
        Err(TransportError::UnsupportedBackend { backend, reason }) => {
            assert!(!backend.is_empty());
            assert!(!reason.is_empty());
        }
        Err(other) => {
            panic!("expected UnsupportedBackend when Wintun DLL/admin is missing, got: {other}");
        }
    }
}

// ============================================================================
// 5. Windows Raw Socket Diagnostics
// ============================================================================

#[test]
fn windows_raw_socket_icmp_firewall_hint_and_permission_guidance() {
    let ip = Ipv4Addr::new(192, 168, 10, 5);
    let hint = windows_icmp_firewall_hint(ip);
    assert!(hint.contains("New-NetFirewallRule"));
    assert!(hint.contains("Outbound"));
    assert!(hint.contains("ICMPv4"));
    assert!(hint.contains("3:2"));
    assert!(hint.contains("192.168.10.5"));
    assert!(hint.contains("Block"));

    // On unprivileged Windows, RawSocketCarrier::bind fails with PermissionDenied and surfaces
    // the exact firewall command + NpcapCarrier guidance.
    #[cfg(windows)]
    {
        match RawSocketCarrier::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, S1AP_PORT)) {
            Ok(_carrier) => {
                // Running elevated as Administrator; raw socket bind succeeded.
            }
            Err(TransportError::Io(io_err)) => {
                if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                    let msg = io_err.to_string();
                    assert!(
                        msg.contains("New-NetFirewallRule"),
                        "expected firewall hint in PermissionDenied error: {msg}"
                    );
                    assert!(
                        msg.contains("NpcapCarrier"),
                        "expected NpcapCarrier hint in PermissionDenied error: {msg}"
                    );
                }
            }
            Err(other) => panic!("unexpected RawSocketCarrier error: {other}"),
        }
    }
}

// ============================================================================
// 6. Env-Gated Live Hardware Tests (`MME_LIVE_NPCAP_IFACE`, `MME_LIVE_WINTUN=1`)
// ============================================================================

#[tokio::test]
async fn live_npcap_carrier_open_when_env_set() {
    let Ok(iface) = std::env::var("MME_LIVE_NPCAP_IFACE") else {
        return; // Skipped unless MME_LIVE_NPCAP_IFACE is explicitly set
    };
    let vlan_id = std::env::var("MME_LIVE_NPCAP_VLAN")
        .ok()
        .and_then(|v| v.parse::<u16>().ok());

    let mut cfg = NpcapCarrierConfig::new(
        iface,
        IpAddr::V4(Ipv4Addr::new(169, 254, 250, 10)),
        S1AP_PORT,
    );
    cfg.vlan_id = vlan_id;

    let carrier = NpcapCarrier::open(cfg).expect("open live NpcapCarrier");
    assert_eq!(
        carrier.local_addr(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 250, 10)), S1AP_PORT)
    );
    // Drop cleanly joins RX thread and closes pcap_t*.
    drop(carrier);
}

#[tokio::test]
async fn live_wintun_device_open_when_env_set() {
    if std::env::var("MME_LIVE_WINTUN").as_deref() != Ok("1") {
        return; // Skipped unless MME_LIVE_WINTUN=1 is explicitly set (requires Admin + wintun.dll)
    }

    let cfg = TunConfig::new(
        "MME-Live-Test",
        Ipv4Cidr::parse("10.45.0.0/16").expect("valid CIDR"),
        DEFAULT_TUN_MTU,
    );
    let backend = PlatformTunBackend::new(cfg).expect("valid Wintun backend");
    let dev = backend.open().expect("open live WintunDevice");
    assert_eq!(dev.name(), "MME-Live-Test");
    assert_eq!(dev.mtu(), DEFAULT_TUN_MTU);
}

#[tokio::test]
async fn udp_encap_listener_survives_abrupt_client_drop_and_heartbeat_icmp_reset() {
    use mme_transport::UdpEncapCarrier;
    use std::time::Duration;

    let server_carrier: Arc<dyn IpPacketCarrier> = Arc::new(
        UdpEncapCarrier::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind server UdpEncapCarrier"),
    );
    let server_addr = server_carrier.local_addr();

    let cfg = UserspaceSctpConfig {
        heartbeat_interval: Duration::from_millis(40),
        max_heartbeat_missed: 2,
        rto_initial: Duration::from_millis(50),
        rto_min: Duration::from_millis(30),
        rto_max: Duration::from_millis(150),
        ..UserspaceSctpConfig::default()
    };

    let listener = UserspaceSctpListener::bind(server_carrier, cfg.clone())
        .expect("bind UserspaceSctpListener");

    // Client #1 connects, sends one message, then abruptly drops its UDP socket (no SHUTDOWN).
    let client1_carrier: Arc<dyn IpPacketCarrier> = Arc::new(
        UdpEncapCarrier::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind client1 UdpEncapCarrier"),
    );
    let (c1_res, s1_res) = tokio::join!(
        UserspaceSctpClient::connect(client1_carrier, server_addr, cfg.clone()),
        listener.accept_typed()
    );
    let client1 = c1_res.expect("client1 handshake");
    let server1 = s1_res.expect("server accept client1");

    client1
        .send(SctpMessage::s1ap(0, Bytes::from_static(b"hello-before-crash")))
        .await
        .expect("client1 send");
    let rx1 = server1.recv().await.expect("server recv client1");
    assert_eq!(rx1.payload, Bytes::from_static(b"hello-before-crash"));

    // Brutally drop client1 without SHUTDOWN -> server heartbeats hit a closed UDP port,
    // which triggers ICMP Port Unreachable / Windows WSAECONNRESET (10054) on the server socket.
    drop(client1);
    tokio::time::sleep(Duration::from_millis(180)).await;
    drop(server1);

    // Client #2 must still connect cleanly to the SAME listener and exchange S1AP payloads!
    let client2_carrier: Arc<dyn IpPacketCarrier> = Arc::new(
        UdpEncapCarrier::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind client2 UdpEncapCarrier"),
    );
    let (c2_res, s2_res) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(3),
            UserspaceSctpClient::connect(client2_carrier, server_addr, cfg)
        ),
        tokio::time::timeout(Duration::from_secs(3), listener.accept_typed())
    );
    let client2 = c2_res
        .expect("client2 connect did not time out")
        .expect("client2 handshake succeeded after client1 abrupt drop");
    let server2 = s2_res
        .expect("server accept did not time out")
        .expect("server listener remained alive after client1 abrupt drop");

    client2
        .send(SctpMessage::s1ap(0, Bytes::from_static(b"hello-after-recovery")))
        .await
        .expect("client2 send");
    let rx2 = server2.recv().await.expect("server recv client2");
    assert_eq!(rx2.payload, Bytes::from_static(b"hello-after-recovery"));

    client2.shutdown().await.expect("client2 graceful shutdown");
}
