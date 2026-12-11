//! Real cross-crate End-to-End Integration Tests connecting `mme_core::MmeEngine`
//! and `mme_sim_enb::SimEnbClient` over real Userspace SCTP (`UdpEncapCarrier` on localhost UDP)
//! and real localhost UDP GTPv1-U (`GtpuUserPlane` <-> `SimGtpuPeer`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mme_common::{
    AuthAlgorithm, CipheringAlgorithm, Imsi, IntegrityAlgorithm, MmeConfig, PlmnId, Qci,
    SubscriberRecord, Teid,
};
use mme_core::{EmmState, EnbState, MmeEngine};
use mme_crypto::compute_opc;
use mme_fault::{FaultAction, FaultMatcher, FaultRule, HookPoint};
use mme_gtpu::{GtpuUserPlane, RateMode, TrafficFlowConfig, TrafficProtocol, GTPU_PORT};
use mme_nas::emm_msg_type;
use mme_pcap::BLOCK_TYPE_SHB;
use mme_s1ap::{Cause, CauseRadioNetwork, Paging, ProcedureCode};
use mme_sim_enb::{SimEnbClient, SimEnbConfig, SimEnbError, SimGtpuPeer, SimUe, SimUeConfig};
use mme_transport::{
    SctpListener, UdpEncapCarrier, UserspaceSctpClient, UserspaceSctpConfig, UserspaceSctpListener,
};
use tokio::sync::watch;

const TEST_K: [u8; 16] = [
    0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38, 0xa6, 0xbc,
];
const TEST_OP: [u8; 16] = [
    0xcd, 0xc2, 0x02, 0xd5, 0x12, 0x3e, 0x20, 0xf6, 0x2b, 0x6d, 0x67, 0x6a, 0xc7, 0x2c, 0xb3, 0x18,
];
const TEST_AMF: [u8; 2] = [0x80, 0x00];

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mme_e2e_test_{}_{}_{}",
            tag,
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn build_mme_config(pcap_dir: &Path) -> MmeConfig {
    let escaped_dir = pcap_dir.display().to_string().replace('\\', "\\\\");
    let toml = format!(
        r#"
[mme]
name = "mme-sim-e2e-loopback"
plmn = {{ mcc = "001", mnc = "01" }}
mmegi = 32768
mmec = 1
relative_capacity = 255
supported_tacs = [1, 7]

[s1_mme]
bind_addr = "127.0.0.1"
port = 36412
sctp_backend = "memory"

[s1_u]
bind_addr = "127.0.0.1"
port = 2152
ue_ipv4_cidr = "10.45.0.0/24"
dns_primary = "8.8.8.8"
dns_secondary = "1.1.1.1"
mtu = 1400
enable_tun = false

[security]
ciphering_order = ["EEA2", "EEA1", "EEA3", "EEA0"]
integrity_order = ["EIA2", "EIA1", "EIA3", "EIA0"]

[api]
bind_addr = "127.0.0.1:8080"
enable_web_ui = false

[pcap]
enabled = true
output_dir = "{escaped_dir}"
gtpu_mode = "headers_only"

[subscribers]
file = "config/subscribers.csv"
"#
    );
    MmeConfig::from_toml_str(&toml).expect("valid E2E MmeConfig")
}

fn milenage_subscriber(
    imsi_str: &str,
    sqn: u64,
    allow_endc: bool,
    ue_ambr_dl: u64,
) -> SubscriberRecord {
    SubscriberRecord {
        imsi: Imsi::new(imsi_str).expect("valid IMSI"),
        auth_algo: AuthAlgorithm::Milenage,
        k: TEST_K,
        opc: Some(compute_opc(&TEST_K, &TEST_OP)),
        op: None,
        amf: TEST_AMF,
        sqn,
        apn: "internet".to_string(),
        default_qci: Qci::DEFAULT_INTERNET,
        ue_ambr_dl,
        ue_ambr_ul: 1_000_000_000,
        allow_endc,
    }
}

fn xor_subscriber(imsi_str: &str, sqn: u64) -> SubscriberRecord {
    SubscriberRecord {
        imsi: Imsi::new(imsi_str).expect("valid XOR IMSI"),
        auth_algo: AuthAlgorithm::Xor,
        k: TEST_K,
        opc: None,
        op: None,
        amf: TEST_AMF,
        sqn,
        apn: "internet".to_string(),
        default_qci: Qci::DEFAULT_INTERNET,
        ue_ambr_dl: 1_000_000_000,
        ue_ambr_ul: 500_000_000,
        allow_endc: true,
    }
}

async fn wait_for_emm_state(engine: &MmeEngine, imsi: &Imsi, expected: EmmState) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(summary) = engine.get_ue(imsi) {
            if summary.emm_state == expected {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for IMSI={imsi} to reach {expected:?}, current={:?}",
            engine.get_ue(imsi).map(|u| u.emm_state)
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

/// Counts and validates structural framing of all PCAPNG blocks in `raw`.
fn count_and_validate_pcapng_blocks(raw: &[u8]) -> usize {
    assert!(raw.len() >= 28, "PCAPNG file too small ({} bytes)", raw.len());
    let shb_magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    assert_eq!(
        shb_magic, BLOCK_TYPE_SHB,
        "PCAPNG must start with SHB magic 0x0A0D0D0A, got 0x{shb_magic:08X}"
    );

    let mut pos = 0usize;
    let mut blocks = 0usize;
    while pos < raw.len() {
        assert!(
            pos + 12 <= raw.len(),
            "truncated PCAPNG block header at offset {pos}"
        );
        let total_len =
            u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        assert!(
            total_len >= 12 && total_len.is_multiple_of(4),
            "invalid PCAPNG block length {total_len} at offset {pos}"
        );
        assert!(
            pos + total_len <= raw.len(),
            "PCAPNG block at offset {pos} extends past EOF ({})",
            raw.len()
        );
        let tail = pos + total_len - 4;
        let trailing_len =
            u32::from_le_bytes([raw[tail], raw[tail + 1], raw[tail + 2], raw[tail + 3]]) as usize;
        assert_eq!(
            total_len, trailing_len,
            "PCAPNG leading/trailing block length mismatch at offset {pos}"
        );
        pos += total_len;
        blocks += 1;
    }
    blocks
}

struct E2eHarness {
    engine: Arc<MmeEngine>,
    gtpu: Arc<GtpuUserPlane>,
    mme_sctp_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    serve_task: tokio::task::JoinHandle<()>,
    _tmp_dir: TempDirGuard,
}

impl E2eHarness {
    async fn start(tag: &str, subscribers: Vec<SubscriberRecord>) -> Self {
        let tmp_dir = TempDirGuard::new(tag);

        // Bind real localhost UDP GTP-U user plane on an ephemeral port
        let gtpu = Arc::new(
            GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind real GtpuUserPlane on 127.0.0.1:0"),
        );

        let cfg = build_mme_config(tmp_dir.path());
        let engine =
            MmeEngine::new(cfg, subscribers, Arc::clone(&gtpu)).expect("create MmeEngine");

        // Bind real localhost UDP-encapsulated Userspace SCTP listener
        let mme_carrier = UdpEncapCarrier::bind(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            0,
        )))
        .await
        .expect("bind MME UdpEncapCarrier");
        let sctp_cfg = UserspaceSctpConfig::default();
        let listener = UserspaceSctpListener::bind(Arc::new(mme_carrier), sctp_cfg)
            .expect("bind UserspaceSctpListener");
        let mme_sctp_addr = listener.local_addr();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let serve_engine = Arc::clone(&engine);
        let serve_task = tokio::spawn(async move {
            let _ = serve_engine
                .serve_listener(Box::new(listener), shutdown_rx)
                .await;
        });

        Self {
            engine,
            gtpu,
            mme_sctp_addr,
            shutdown_tx,
            serve_task,
            _tmp_dir: tmp_dir,
        }
    }

    async fn connect_sim_enb(
        &self,
        macro_enb_id: u32,
        enb_name: &str,
        menb_peer: SimGtpuPeer,
    ) -> SimEnbClient {
        let plmn = PlmnId::parse("001", "01").expect("valid PLMN");
        let enb_carrier = UdpEncapCarrier::bind(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            0,
        )))
        .await
        .expect("bind eNB UdpEncapCarrier");

        let assoc = UserspaceSctpClient::connect(
            Arc::new(enb_carrier),
            self.mme_sctp_addr,
            UserspaceSctpConfig::default(),
        )
        .await
        .expect("connect UserspaceSctpClient over real localhost UDP");

        let mme_gtpu_port = self
            .gtpu
            .local_addr()
            .expect("gtpu local addr")
            .port();
        let enb_cfg = SimEnbConfig::macro_default(plmn, macro_enb_id, 1)
            .with_enb_name(enb_name)
            .with_mme_gtpu_port(mme_gtpu_port);

        SimEnbClient::new(enb_cfg, Box::new(assoc), menb_peer)
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.serve_task.await;
        self.gtpu.shutdown().await;
    }
}

/// 1. Full real cross-crate E2E test over real localhost UDP SCTP + real localhost UDP GTP-U:
///    - S1 Setup + Attach with real `AUTS` SQN Resync (`dcnr_capable = true`, Milenage)
///    - Live CBR `"MMET"` downlink traffic echoed by MeNB `SimGtpuPeer` (`lost_packets == 0`)
///    - Hot 5G NSA EN-DC Option 3x bearer switch while traffic is running -> End Markers on MeNB,
///      G-PDUs on SgNB, `tunnel_switches >= 1`, continued `rx_packets` growth
///    - UE Context Release -> `RegisteredIdle` -> MME `trigger_paging` -> `ServiceRequest`
///      (real Short MAC) -> X2 Handover `PathSwitchRequest` to 3rd peer -> MO Detach
///    - Native PCAPNG capture file validation (`0x0A0D0D0A` SHB magic, `> 10` blocks, cleanup)
#[tokio::test]
async fn e2e_attach_resync_endc_option3x_live_traffic_hot_switch_and_pcap() {
    let sub = milenage_subscriber("001010000000001", 32, true, 12_000_000_000);
    let imsi = sub.imsi.clone();
    let harness = E2eHarness::start("full_lifecycle", vec![sub.clone()]).await;

    // Start native PCAPNG session writing into $TEMP
    let pcap_session = harness
        .engine
        .pcap()
        .start_session("mme_e2e_test")
        .expect("start PCAPNG session");
    let pcap_path = pcap_session.path.clone();

    // Bind distinct loopback IPv4 addresses on standard GTP-U port 2152 for MeNB, SgNB, and X2 Target eNB.
    // (3GPP S1AP TransportLayerAddress carries only IP; MmeEngine sends DL GTP-U/End Markers to <peer_ip>:2152.)
    let menb_peer = SimGtpuPeer::bind(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), GTPU_PORT)),
        true,
    )
    .await
    .expect("bind MeNB SimGtpuPeer on 127.0.0.2:2152");
    let sgnb_peer = SimGtpuPeer::bind(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), GTPU_PORT)),
        true,
    )
    .await
    .expect("bind SgNB SimGtpuPeer on 127.0.0.3:2152");
    let target_x2_peer = SimGtpuPeer::bind(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 4), GTPU_PORT)),
        true,
    )
    .await
    .expect("bind Target X2 eNB SimGtpuPeer on 127.0.0.4:2152");

    let mut sim_enb = harness
        .connect_sim_enb(0x00102, "E2E-MeNB-01", menb_peer)
        .await;

    // 1. S1 Setup
    let s1_resp = sim_enb.s1_setup().await.expect("S1 Setup succeeded");
    assert_eq!(s1_resp.mme_name.as_deref(), Some("mme-sim-e2e-loopback"));
    let enbs = harness.engine.list_enbs();
    assert_eq!(enbs.len(), 1);
    assert_eq!(enbs[0].state, EnbState::Operational);

    // 2. Attach UE with SQN ahead of HSS (0x1000 > 32) to trigger real AUTS SQN Resync
    let mut ue_cfg = SimUeConfig::from_subscriber(&sub);
    ue_cfg.sqn = 0x1000;
    ue_cfg.dcnr_capable = true;
    let enb_ue_id = sim_enb
        .allocate_enb_ue_s1ap_id()
        .expect("allocate eNB UE S1AP ID");
    let menb_dl_teid = Teid(0x1100_0001);
    let mut ue = SimUe::new(ue_cfg, enb_ue_id, menb_dl_teid);

    let attach_summary = sim_enb
        .attach_ue(&mut ue)
        .await
        .expect("Initial Attach with AUTS resync succeeded");

    assert_eq!(
        attach_summary.auth_resync_count, 1,
        "expected exactly 1 AUTS SQN resync"
    );
    assert_eq!(attach_summary.ue_ip, Some(Ipv4Addr::new(10, 45, 0, 2)));
    assert_eq!(attach_summary.dns_primary, Some(Ipv4Addr::new(8, 8, 8, 8)));
    assert_eq!(
        attach_summary.dns_secondary,
        Some(Ipv4Addr::new(1, 1, 1, 1))
    );
    assert_eq!(attach_summary.mtu, Some(1400));
    assert_eq!(attach_summary.restrict_dcnr, Some(false));
    assert!(attach_summary.has_nr_security_capabilities);
    assert!(!attach_summary.nr_restricted_in_hrl);

    wait_for_emm_state(&harness.engine, &imsi, EmmState::RegisteredConnected).await;

    // 3. Start live CBR "MMET" downlink traffic flow on MmeEngine::gtpu() targeting UE's UL TEID
    let flow_id = 101u32;
    let ul_teid = attach_summary.mme_ul_teid;
    harness
        .engine
        .gtpu()
        .start_flow(TrafficFlowConfig {
            flow_id,
            target_ul_teid: ul_teid,
            protocol: TrafficProtocol::Udp,
            payload_size: 128,
            rate_mode: RateMode::Cbr { bps: 1_000_000 },
            duration_ms: None,
            src_ip: Ipv4Addr::new(10, 200, 0, 1),
            src_port: 5000,
            dst_port: 6000,
            echo_loopback: true,
        })
        .expect("start live CBR MMET traffic flow");

    tokio::time::sleep(Duration::from_millis(160)).await;

    let menb_stats_pre = sim_enb.menb_gtpu().stats();
    assert!(
        menb_stats_pre.g_pdus_received > 0,
        "MeNB SimGtpuPeer should have received live DL G-PDUs, stats={menb_stats_pre:?}"
    );
    let flow_stats_pre = harness
        .engine
        .gtpu()
        .flow_stats(flow_id)
        .expect("flow_stats before EN-DC switch");
    assert!(
        flow_stats_pre.rx_packets > 0,
        "MME flow_stats should record echoed UL MMET rx_packets > 0, stats={flow_stats_pre:?}"
    );
    assert_eq!(
        flow_stats_pre.lost_packets, 0,
        "expected zero packet loss on loopback MeNB path, stats={flow_stats_pre:?}"
    );
    let rx_before_switch = flow_stats_pre.rx_packets;

    // 4. While traffic flow is STILL RUNNING, trigger 5G NSA EN-DC Option 3x hot switch to SgNB
    let sgnb_dl_teid = Teid(0x5500_0001);
    let mod_confirm = sim_enb
        .trigger_endc_option3x(&mut ue, &sgnb_peer, sgnb_dl_teid)
        .await
        .expect("EN-DC Option 3x E-RABModificationIndication succeeded");
    assert_eq!(
        mod_confirm
            .e_rabs_modified
            .as_ref()
            .map(Vec::len)
            .unwrap_or(0),
        1
    );

    tokio::time::sleep(Duration::from_millis(160)).await;

    let menb_stats_post = sim_enb.menb_gtpu().stats();
    assert!(
        menb_stats_post.end_markers_received >= 1,
        "MeNB SimGtpuPeer must receive GTP-U End Marker(s) on EN-DC switch, stats={menb_stats_post:?}"
    );
    assert_eq!(menb_stats_post.last_end_marker_teid, menb_dl_teid.value());

    let sgnb_stats_post = sgnb_peer.stats();
    assert!(
        sgnb_stats_post.g_pdus_received > 0,
        "SgNB SimGtpuPeer must receive switched DL G-PDUs, stats={sgnb_stats_post:?}"
    );
    assert!(
        sgnb_stats_post.echoed_packets_sent > 0,
        "SgNB SimGtpuPeer must echo MMET probes back to MME, stats={sgnb_stats_post:?}"
    );

    let flow_stats_post = harness
        .engine
        .gtpu()
        .flow_stats(flow_id)
        .expect("flow_stats after EN-DC switch");
    assert!(
        flow_stats_post.tunnel_switches >= 1,
        "MME flow_stats must report tunnel_switches >= 1, stats={flow_stats_post:?}"
    );
    assert!(
        flow_stats_post.rx_packets > rx_before_switch,
        "MME flow_stats rx_packets must keep growing after SgNB hot switch (before={rx_before_switch}, after={})",
        flow_stats_post.rx_packets
    );

    // 5. Stop traffic flow
    let final_flow = harness
        .engine
        .gtpu()
        .stop_flow(flow_id)
        .expect("stop traffic flow");
    assert!(final_flow.tx_packets > 0);
    assert!(final_flow.rx_packets > rx_before_switch);

    // 6. Release UE Context -> RegisteredIdle
    sim_enb
        .release_ue_context(&mut ue, Cause::RadioNetwork(CauseRadioNetwork::UserInactivity))
        .await
        .expect("UE Context Release succeeded");
    wait_for_emm_state(&harness.engine, &imsi, EmmState::RegisteredIdle).await;

    // 7. MME-initiated Paging -> received on SimEnbClient
    harness
        .engine
        .trigger_paging(&imsi)
        .await
        .expect("MME trigger_paging succeeded");
    let paging_pdu = sim_enb
        .recv_next_pdu(Duration::from_secs(3))
        .await
        .expect("receive Paging S1AP PDU");
    let paging = Paging::from_pdu(&paging_pdu).expect("decode Paging PDU");
    assert_eq!(paging.tai_list, vec![sim_enb.config().tai()]);

    // 8. Service Request (real 16-bit Short MAC) -> RegisteredConnected
    sim_enb
        .service_request(&mut ue)
        .await
        .expect("Service Request with real Short MAC succeeded");
    wait_for_emm_state(&harness.engine, &imsi, EmmState::RegisteredConnected).await;

    // 9. X2 Handover PathSwitchRequest to 3rd SimGtpuPeer
    let target_dl_teid = Teid(0x7700_0001);
    let ps_ack = sim_enb
        .path_switch_x2_handover(&mut ue, &target_x2_peer, target_dl_teid)
        .await
        .expect("X2 Handover PathSwitchRequest succeeded");
    assert_eq!(ps_ack.security_context.next_hop_chaining_count, 1);

    let tunnel_after_ho = harness
        .engine
        .gtpu()
        .tunnels()
        .lookup_by_ul_teid(ul_teid.value())
        .expect("tunnel exists after X2 handover");
    assert_eq!(tunnel_after_ho.peer_dl_teid, target_dl_teid);
    assert_eq!(
        tunnel_after_ho.peer_dl_addr.ip(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4))
    );

    // 10. Normal MO Detach (switch_off = false) -> DetachAccept + ReleaseCommand + cleanup
    sim_enb
        .detach_ue(&mut ue, false)
        .await
        .expect("MO Detach (switch_off=false) succeeded");
    wait_for_emm_state(&harness.engine, &imsi, EmmState::Deregistered).await;
    assert_eq!(harness.engine.ip_pool().allocated_count(), 0);
    assert!(harness.engine.gtpu().tunnels().is_empty());

    // 11. Stop PCAPNG session, validate magic & block count, and delete temp file
    let pcap_stats = harness
        .engine
        .pcap()
        .stop_session(&pcap_session.id)
        .await
        .expect("stop PCAPNG session");
    assert!(
        pcap_stats.s1ap_packets >= 10,
        "expected >= 10 S1AP frames in PCAPNG, got {}",
        pcap_stats.s1ap_packets
    );
    assert!(
        pcap_stats.plain_nas_packets >= 6,
        "expected >= 6 decrypted plain NAS frames in PCAPNG, got {}",
        pcap_stats.plain_nas_packets
    );

    let pcap_bytes = std::fs::read(&pcap_path).expect("read generated PCAPNG file");
    assert!(!pcap_bytes.is_empty(), "PCAPNG file must be non-empty");
    let block_count = count_and_validate_pcapng_blocks(&pcap_bytes);
    assert!(
        block_count > 10,
        "expected > 10 PCAPNG blocks (SHB + 3 IDBs + EPBs), got {block_count}"
    );
    std::fs::remove_file(&pcap_path).expect("delete temp PCAPNG file");
    assert!(!pcap_path.exists());

    // Clean shutdown
    sgnb_peer.shutdown().await;
    target_x2_peer.shutdown().await;
    sim_enb.shutdown().await.expect("shutdown SimEnbClient");
    harness.shutdown().await;
}

/// 2. Real cross-crate Security Matrix E2E test over real localhost UDP SCTP:
///    - `EEA1/EIA1` (SNOW 3G) via `mme.update_security_order([Eea1], [Eia1])`
///    - `EEA3/EIA3` (ZUC-128) via `mme.update_security_order([Eea3], [Eia3])`
///    - `XOR` Test USIM subscriber (TS 34.108) with full Attach + AttachComplete + Detach
#[tokio::test]
async fn e2e_security_matrix_eea1_snow3g_and_eea3_zuc_and_xor_usim() {
    let sub_snow = milenage_subscriber("001010000000101", 32, true, 1_000_000_000);
    let sub_zuc = milenage_subscriber("001010000000102", 32, true, 1_000_000_000);
    let sub_xor = xor_subscriber("001010000000103", 64);

    let harness = E2eHarness::start(
        "security_matrix",
        vec![sub_snow.clone(), sub_zuc.clone(), sub_xor.clone()],
    )
    .await;

    let menb_peer = SimGtpuPeer::bind_loopback(false)
        .await
        .expect("bind loopback MeNB peer");
    let mut sim_enb = harness
        .connect_sim_enb(0x00201, "E2E-SecMatrix-eNB", menb_peer)
        .await;

    sim_enb.s1_setup().await.expect("S1 Setup succeeded");

    // (a) 128-EEA1 / 128-EIA1 (SNOW 3G)
    harness
        .engine
        .update_security_order(
            vec![CipheringAlgorithm::Eea1],
            vec![IntegrityAlgorithm::Eia1],
        )
        .expect("set EEA1/EIA1 security order");

    let mut ue_snow = SimUe::new(
        SimUeConfig::from_subscriber(&sub_snow),
        sim_enb.allocate_enb_ue_s1ap_id().expect("enb ue id"),
        Teid(0x2100_0001),
    );
    let snow_summary = sim_enb
        .attach_ue(&mut ue_snow)
        .await
        .expect("EEA1/EIA1 SNOW 3G Attach succeeded");
    assert_eq!(snow_summary.ciphering, CipheringAlgorithm::Eea1);
    assert_eq!(snow_summary.integrity, IntegrityAlgorithm::Eia1);
    assert!(snow_summary.ue_ip.is_some());
    wait_for_emm_state(&harness.engine, &sub_snow.imsi, EmmState::RegisteredConnected).await;
    sim_enb
        .detach_ue(&mut ue_snow, false)
        .await
        .expect("EEA1/EIA1 Detach succeeded");
    wait_for_emm_state(&harness.engine, &sub_snow.imsi, EmmState::Deregistered).await;

    // (b) 128-EEA3 / 128-EIA3 (ZUC-128)
    harness
        .engine
        .update_security_order(
            vec![CipheringAlgorithm::Eea3],
            vec![IntegrityAlgorithm::Eia3],
        )
        .expect("set EEA3/EIA3 security order");

    let mut ue_zuc = SimUe::new(
        SimUeConfig::from_subscriber(&sub_zuc),
        sim_enb.allocate_enb_ue_s1ap_id().expect("enb ue id"),
        Teid(0x2100_0002),
    );
    let zuc_summary = sim_enb
        .attach_ue(&mut ue_zuc)
        .await
        .expect("EEA3/EIA3 ZUC-128 Attach succeeded");
    assert_eq!(zuc_summary.ciphering, CipheringAlgorithm::Eea3);
    assert_eq!(zuc_summary.integrity, IntegrityAlgorithm::Eia3);
    assert!(zuc_summary.ue_ip.is_some());
    wait_for_emm_state(&harness.engine, &sub_zuc.imsi, EmmState::RegisteredConnected).await;
    sim_enb
        .detach_ue(&mut ue_zuc, false)
        .await
        .expect("EEA3/EIA3 Detach succeeded");
    wait_for_emm_state(&harness.engine, &sub_zuc.imsi, EmmState::Deregistered).await;

    // (c) XOR Test USIM subscriber (TS 34.108) with EEA2/EIA2
    harness
        .engine
        .update_security_order(
            vec![CipheringAlgorithm::Eea2],
            vec![IntegrityAlgorithm::Eia2],
        )
        .expect("set EEA2/EIA2 security order");

    let mut ue_xor = SimUe::new(
        SimUeConfig::from_subscriber(&sub_xor),
        sim_enb.allocate_enb_ue_s1ap_id().expect("enb ue id"),
        Teid(0x2100_0003),
    );
    let xor_summary = sim_enb
        .attach_ue(&mut ue_xor)
        .await
        .expect("XOR Test USIM Attach succeeded");
    assert_eq!(xor_summary.ciphering, CipheringAlgorithm::Eea2);
    assert_eq!(xor_summary.integrity, IntegrityAlgorithm::Eia2);
    assert!(xor_summary.ue_ip.is_some());
    wait_for_emm_state(&harness.engine, &sub_xor.imsi, EmmState::RegisteredConnected).await;
    sim_enb
        .detach_ue(&mut ue_xor, false)
        .await
        .expect("XOR Test USIM Detach succeeded");
    wait_for_emm_state(&harness.engine, &sub_xor.imsi, EmmState::Deregistered).await;

    sim_enb.shutdown().await.expect("shutdown SimEnbClient");
    harness.shutdown().await;
}

/// 3. Real cross-crate Fault Injection E2E test over real localhost UDP SCTP:
///    - `AuthBadMac` fault rule corrupts `AUTN` MAC-A -> `SimUe` rejects with `AuthMacFailure`
///    - Clear rule -> `DelayMs` fault rule on `S1SetupResponse` applies real latency & increments hits
///    - `Drop` fault rule on `S1SetupResponse` drops response -> client hits timeout & hit counter increments
#[tokio::test]
async fn e2e_fault_injection_auth_bad_mac_and_drop_delay() {
    let sub = milenage_subscriber("001010000000201", 32, true, 1_000_000_000);
    let imsi = sub.imsi.clone();
    let harness = E2eHarness::start("fault_injection", vec![sub.clone()]).await;

    let menb_peer = SimGtpuPeer::bind_loopback(false)
        .await
        .expect("bind loopback MeNB peer");
    let mut sim_enb = harness
        .connect_sim_enb(0x00301, "E2E-Fault-eNB", menb_peer)
        .await;

    // Baseline S1 Setup before installing faults
    sim_enb.s1_setup().await.expect("initial S1 Setup succeeded");

    // (a) AuthBadMac fault rule -> SimUe must reject corrupted AUTN MAC-A
    harness
        .engine
        .faults()
        .upsert_rule(FaultRule {
            id: "e2e-auth-bad-mac".to_string(),
            enabled: true,
            priority: 100,
            hook_point: HookPoint::DlTypedS1ap,
            matcher: FaultMatcher {
                imsi: Some(imsi.to_string()),
                nas_msg_type: Some(emm_msg_type::AUTHENTICATION_REQUEST),
                ..Default::default()
            },
            actions: vec![FaultAction::AuthBadMac],
        })
        .expect("install AuthBadMac rule");

    let mut ue = SimUe::new(
        SimUeConfig::from_subscriber(&sub),
        sim_enb.allocate_enb_ue_s1ap_id().expect("enb ue id"),
        Teid(0x3100_0001),
    );
    let auth_err = sim_enb
        .attach_ue(&mut ue)
        .await
        .expect_err("SimUe must reject corrupted AUTN MAC-A");
    assert!(
        matches!(auth_err, SimEnbError::AuthMacFailure),
        "expected SimEnbError::AuthMacFailure, got {auth_err:?}"
    );
    let bad_mac_status = harness
        .engine
        .faults()
        .get_rule("e2e-auth-bad-mac")
        .expect("AuthBadMac rule status");
    assert_eq!(
        bad_mac_status.applied_hits, 1,
        "expected AuthBadMac rule to record exactly 1 hit (no double-counting)"
    );

    // Clear AuthBadMac rule
    harness.engine.faults().clear_all();
    assert!(harness.engine.faults().is_empty());

    // (b) DelayMs rule on S1SetupResponse -> verify real latency applied & hit count incremented
    harness
        .engine
        .faults()
        .upsert_rule(FaultRule {
            id: "e2e-delay-s1-setup-resp".to_string(),
            enabled: true,
            priority: 100,
            hook_point: HookPoint::DlTypedS1ap,
            matcher: FaultMatcher {
                s1ap_procedure_code: Some(ProcedureCode::S1Setup.as_u8()),
                s1ap_pdu_choice: Some("successful_outcome".to_string()),
                ..Default::default()
            },
            actions: vec![FaultAction::DelayMs { min: 120, max: 120 }],
        })
        .expect("install DelayMs rule");

    let t0 = Instant::now();
    sim_enb
        .s1_setup()
        .await
        .expect("delayed S1 Setup should still succeed");
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(100),
        "expected >= 100ms delay from DelayMs(120) fault rule, got {elapsed:?}"
    );
    let delay_status = harness
        .engine
        .faults()
        .get_rule("e2e-delay-s1-setup-resp")
        .expect("DelayMs rule status");
    assert_eq!(delay_status.applied_hits, 1);

    // (c) Drop rule on S1SetupResponse -> verify S1SetupResponse is dropped & hit count incremented
    harness.engine.faults().clear_all();
    harness
        .engine
        .faults()
        .upsert_rule(FaultRule {
            id: "e2e-drop-s1-setup-resp".to_string(),
            enabled: true,
            priority: 100,
            hook_point: HookPoint::DlTypedS1ap,
            matcher: FaultMatcher {
                s1ap_procedure_code: Some(ProcedureCode::S1Setup.as_u8()),
                s1ap_pdu_choice: Some("successful_outcome".to_string()),
                ..Default::default()
            },
            actions: vec![FaultAction::Drop],
        })
        .expect("install Drop rule");

    sim_enb.config_mut().timeout = Duration::from_millis(250);
    let drop_err = sim_enb
        .s1_setup()
        .await
        .expect_err("dropped S1SetupResponse must cause client timeout");
    assert!(
        matches!(drop_err, SimEnbError::Timeout { .. }),
        "expected SimEnbError::Timeout after Drop rule, got {drop_err:?}"
    );
    let drop_status = harness
        .engine
        .faults()
        .get_rule("e2e-drop-s1-setup-resp")
        .expect("Drop rule status");
    assert_eq!(drop_status.applied_hits, 1);

    sim_enb.shutdown().await.expect("shutdown SimEnbClient");
    harness.shutdown().await;
}

/// 4. Real cross-crate EN-DC restriction policy (`allow_endc = false` -> `RestrictDCNR = true` +
///    `HandoverRestrictionList` NR restriction) and switch-off MO Detach (`switch_off = true`).
#[tokio::test]
async fn e2e_endc_restricted_hrl_and_switch_off_detach() {
    let sub = milenage_subscriber("001010000000301", 32, false, 500_000_000);
    let imsi = sub.imsi.clone();
    let harness = E2eHarness::start("endc_restricted", vec![sub.clone()]).await;

    let menb_peer = SimGtpuPeer::bind_loopback(false)
        .await
        .expect("bind loopback MeNB peer");
    let mut sim_enb = harness
        .connect_sim_enb(0x00401, "E2E-RestrictDCNR-eNB", menb_peer)
        .await;

    sim_enb.s1_setup().await.expect("S1 Setup succeeded");

    // UE advertises DCNR capability, but HSS subscription disallows EN-DC (`allow_endc = false`)
    let mut ue_cfg = SimUeConfig::from_subscriber(&sub);
    ue_cfg.dcnr_capable = true;
    let mut ue = SimUe::new(
        ue_cfg,
        sim_enb.allocate_enb_ue_s1ap_id().expect("enb ue id"),
        Teid(0x4100_0001),
    );

    let summary = sim_enb
        .attach_ue(&mut ue)
        .await
        .expect("Attach with restricted DCNR succeeded");
    assert_eq!(summary.restrict_dcnr, Some(true));
    assert!(summary.nr_restricted_in_hrl);
    assert!(!summary.has_nr_security_capabilities);

    wait_for_emm_state(&harness.engine, &imsi, EmmState::RegisteredConnected).await;

    // Switch-off MO Detach skips DetachAccept and proceeds straight to UEContextReleaseCommand
    sim_enb
        .detach_ue(&mut ue, true)
        .await
        .expect("switch-off MO Detach succeeded");
    wait_for_emm_state(&harness.engine, &imsi, EmmState::Deregistered).await;
    assert_eq!(harness.engine.ip_pool().allocated_count(), 0);
    assert!(harness.engine.gtpu().tunnels().is_empty());

    sim_enb.shutdown().await.expect("shutdown SimEnbClient");
    harness.shutdown().await;
}
