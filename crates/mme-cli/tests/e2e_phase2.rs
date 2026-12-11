//! Phase 2 Real Cross-Crate End-to-End Integration Tests connecting `mme_core::MmeEngine`
//! and `mme_sim_enb::SimEnbClient` over real Userspace SCTP (`UdpEncapCarrier` on localhost UDP)
//! and live localhost UDP GTPv1-U (`GtpuUserPlane` <-> `SimGtpuPeer`).
//!
//! Covers:
//! 1. Dedicated EPS Bearer lifecycle (`E-RABSetupRequest`, live CBR `"MMET"` traffic over EBI 6,
//!    `E-RABModifyRequest`, `E-RABReleaseCommand`, and eNB-initiated `E-RABReleaseIndication`).
//! 2. Dual-eNB S1 Handover (`HandoverRequired` -> `HandoverRequest`/`Ack` -> `HandoverCommand` ->
//!    `ENBStatusTransfer`/`MMEStatusTransfer` -> `HandoverNotify` -> `UEContextReleaseCommand`
//!    with live traffic, End Markers on Source eNB, G-PDUs on Target eNB, NCC=1, and stale
//!    release-complete protection) plus `HandoverCancel` on a second UE.
//! 3. `ENBConfigurationUpdate`, `MMEConfigurationUpdate`, `UEContextModificationRequest`,
//!    `NASNonDeliveryIndication`, `OverloadStart`/`OverloadStop`, Rel-15
//!    `SecondaryRATDataUsageReport`, and forced `disconnect_enb(enb_id, true)`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mme_common::{
    AuthAlgorithm, Ebi, Imsi, MmeConfig, PlmnId, Qci, SubscriberRecord, Teid,
};
use mme_core::{EmmState, EnbState, MmeEngine};
use mme_crypto::compute_opc;
use mme_gtpu::{GtpuUserPlane, RateMode, TrafficFlowConfig, TrafficProtocol, GTPU_PORT};
use mme_s1ap::{
    Cause, CauseNas, CauseRadioNetwork, ERabModifyRequest, ERabReleaseCommand, ERabSetupRequest,
    MmeConfigurationUpdate, OverloadAction, SecurityKey, UeAggregateMaximumBitrate,
    UeContextModificationRequest, UeContextReleaseCommand, UeContextReleaseComplete,
};
use mme_sim_enb::{SimEnbClient, SimEnbConfig, SimGtpuPeer, SimUe, SimUeConfig};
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
            "mme_e2e_phase2_{}_{}_{}",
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
name = "mme-sim-e2e-phase2"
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
enabled = false
output_dir = "{escaped_dir}"
gtpu_mode = "headers_only"

[subscribers]
file = "config/subscribers.csv"
"#
    );
    MmeConfig::from_toml_str(&toml).expect("valid Phase 2 E2E MmeConfig")
}

fn milenage_subscriber(imsi_str: &str, sqn: u64) -> SubscriberRecord {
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
        ue_ambr_dl: 1_000_000_000,
        ue_ambr_ul: 500_000_000,
        allow_endc: true,
    }
}

async fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for condition: {desc}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn wait_for_emm_state(engine: &MmeEngine, imsi: &Imsi, expected: EmmState) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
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

struct Phase2Harness {
    engine: Arc<MmeEngine>,
    gtpu: Arc<GtpuUserPlane>,
    mme_sctp_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    serve_task: tokio::task::JoinHandle<()>,
    _tmp_dir: TempDirGuard,
}

impl Phase2Harness {
    async fn start(tag: &str, subscribers: Vec<SubscriberRecord>) -> Self {
        let tmp_dir = TempDirGuard::new(tag);

        let gtpu = Arc::new(
            GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind real GtpuUserPlane on 127.0.0.1:0"),
        );

        let cfg = build_mme_config(tmp_dir.path());
        let engine =
            MmeEngine::new(cfg, subscribers, Arc::clone(&gtpu)).expect("create MmeEngine");

        let mme_carrier = UdpEncapCarrier::bind(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            0,
        )))
        .await
        .expect("bind MME UdpEncapCarrier");
        let listener =
            UserspaceSctpListener::bind(Arc::new(mme_carrier), UserspaceSctpConfig::default())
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

        let mme_gtpu_port = self.gtpu.local_addr().expect("gtpu local addr").port();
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

/// Test 1: Dedicated EPS Bearer lifecycle over real Userspace SCTP + live localhost UDP GTP-U:
/// - Attach UE -> MME `trigger_dedicated_bearer_setup` (QCI 1, GBR 64k, MBR 128k) ->
///   `SimEnbClient::handle_erab_setup_request` -> verify 2 bearers (`ebi=5` & `ebi=6`) & 2 tunnels
/// - Live CBR `"MMET"` traffic over dedicated bearer EBI 6 -> verify 0 packet loss
/// - MME `trigger_bearer_modify` -> `SimEnbClient::handle_erab_modify_request`
/// - MME `trigger_bearer_release` -> `SimEnbClient::handle_erab_release_command` -> verify EBI 6 cleaned up
/// - Re-create dedicated bearer EBI 6 -> eNB `send_erab_release_indication` -> verify MME cleans up EBI 6 & tunnel
#[tokio::test]
async fn e2e_phase2_dedicated_bearer_setup_modify_release_and_indication() {
    let sub = milenage_subscriber("001010000001001", 32);
    let imsi = sub.imsi.clone();
    let harness = Phase2Harness::start("dedicated_bearer", vec![sub.clone()]).await;

    // Distinct loopback IPv4 on port 2152 so parallel tests never collide.
    let menb_peer = SimGtpuPeer::bind(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 11), GTPU_PORT)),
        true,
    )
    .await
    .expect("bind MeNB SimGtpuPeer on 127.0.0.11:2152");

    let mut sim_enb = harness
        .connect_sim_enb(0x00111, "E2E-DedBearer-eNB", menb_peer)
        .await;
    sim_enb.s1_setup().await.expect("S1 Setup succeeded");

    // 1. Initial Attach -> default bearer EBI 5
    let enb_ue_id = sim_enb.allocate_enb_ue_s1ap_id().expect("enb ue id");
    let mut ue = SimUe::new(
        SimUeConfig::from_subscriber(&sub),
        enb_ue_id,
        Teid(0x1100_0005),
    );
    let attach = sim_enb.attach_ue(&mut ue).await.expect("Attach succeeded");
    assert_eq!(attach.default_ebi, Ebi::DEFAULT);
    wait_for_emm_state(&harness.engine, &imsi, EmmState::RegisteredConnected).await;
    assert_eq!(harness.engine.gtpu().tunnels().len(), 1);

    // 2. MME triggers Dedicated Bearer Setup (QCI 1, GBR 64k, MBR 128k)
    let qci1 = Qci::new(1).expect("QCI 1");
    let dedicated_ebi = harness
        .engine
        .trigger_dedicated_bearer_setup(
            &imsi,
            qci1,
            Some(64_000),
            Some(64_000),
            Some(128_000),
            Some(128_000),
        )
        .await
        .expect("trigger_dedicated_bearer_setup succeeded");
    let expected_ebi6 = Ebi::new(6).expect("EBI 6");
    assert_eq!(dedicated_ebi, expected_ebi6);

    let setup_pdu = sim_enb
        .recv_next_pdu(Duration::from_secs(3))
        .await
        .expect("receive E-RABSetupRequest");
    let setup_req = ERabSetupRequest::from_pdu(&setup_pdu).expect("decode E-RABSetupRequest");
    assert_eq!(setup_req.e_rabs_to_be_setup.len(), 1);
    assert_eq!(setup_req.e_rabs_to_be_setup[0].e_rab_id, 6);

    let ded_dl_teid = Teid(0x1100_0006);
    sim_enb
        .handle_erab_setup_request(&setup_req, &mut ue, ded_dl_teid)
        .await
        .expect("handle_erab_setup_request succeeded");

    // Verify UE has 2 bearers (ebi=5 & ebi=6) with DL endpoint bound AND 2 active GTP-U tunnels
    wait_until(
        Duration::from_secs(2),
        "UE dedicated bearer EBI 6 bound on MME",
        || {
            harness.engine.get_ue(&imsi).is_some_and(|u| {
                u.bearers.len() == 2
                    && u.bearers
                        .iter()
                        .any(|b| b.ebi == expected_ebi6 && b.dl_teid == Some(ded_dl_teid))
            })
        },
    )
    .await;

    let ue_snap = harness.engine.get_ue(&imsi).expect("UE snapshot");
    assert_eq!(ue_snap.bearers.len(), 2);
    assert!(ue_snap.bearers.iter().any(|b| b.ebi == Ebi::DEFAULT));
    let ded_bearer = ue_snap
        .bearers
        .iter()
        .find(|b| b.ebi == expected_ebi6)
        .expect("EBI 6 bearer on MME");
    assert_eq!(ded_bearer.qci, qci1);
    assert_eq!(ded_bearer.gbr_dl, Some(64_000));
    assert_eq!(ded_bearer.gbr_ul, Some(64_000));
    assert_eq!(ded_bearer.mbr_dl, Some(128_000));
    assert_eq!(ded_bearer.mbr_ul, Some(128_000));
    assert_eq!(ded_bearer.dl_teid, Some(ded_dl_teid));
    assert_eq!(harness.engine.gtpu().tunnels().len(), 2);
    assert!(ue.dedicated_bearers.contains_key(&expected_ebi6));

    // 3. Send live CBR "MMET" traffic over dedicated bearer EBI 6 and verify 0 loss
    let ded_ul_teid = ded_bearer.ul_teid;
    let flow_id = 601u32;
    harness
        .engine
        .gtpu()
        .start_flow(TrafficFlowConfig {
            flow_id,
            target_ul_teid: ded_ul_teid,
            protocol: TrafficProtocol::Udp,
            payload_size: 128,
            rate_mode: RateMode::Cbr { bps: 512_000 },
            duration_ms: None,
            src_ip: Ipv4Addr::new(10, 200, 0, 10),
            src_port: 5060,
            dst_port: 5061,
            echo_loopback: true,
        })
        .expect("start CBR MMET flow on dedicated bearer EBI 6");

    tokio::time::sleep(Duration::from_millis(180)).await;

    let peer_stats = sim_enb.menb_gtpu().stats();
    assert!(
        peer_stats.g_pdus_received > 0,
        "MeNB peer must receive live G-PDUs on EBI 6, stats={peer_stats:?}"
    );
    assert!(
        peer_stats.echoed_packets_sent > 0,
        "MeNB peer must echo MMET probes on EBI 6, stats={peer_stats:?}"
    );
    let flow_stats = harness
        .engine
        .gtpu()
        .stop_flow(flow_id)
        .expect("stop EBI 6 flow");
    assert!(
        flow_stats.rx_packets > 0,
        "dedicated bearer EBI 6 must receive echoed MMET rx_packets > 0, stats={flow_stats:?}"
    );
    assert_eq!(
        flow_stats.lost_packets, 0,
        "expected zero packet loss on dedicated bearer EBI 6, stats={flow_stats:?}"
    );

    // 4. MME triggers Bearer Modify (QCI 2, GBR 128k) -> eNB handles E-RABModifyRequest
    let qci2 = Qci::new(2).expect("QCI 2");
    harness
        .engine
        .trigger_bearer_modify(&imsi, expected_ebi6, qci2, Some(128_000), Some(128_000))
        .await
        .expect("trigger_bearer_modify succeeded");

    let mod_pdu = sim_enb
        .recv_next_pdu(Duration::from_secs(3))
        .await
        .expect("receive E-RABModifyRequest");
    let mod_req = ERabModifyRequest::from_pdu(&mod_pdu).expect("decode E-RABModifyRequest");
    assert_eq!(mod_req.e_rabs_to_be_modified.len(), 1);
    assert_eq!(mod_req.e_rabs_to_be_modified[0].e_rab_id, 6);
    assert_eq!(mod_req.e_rabs_to_be_modified[0].qos.qci, 2);

    sim_enb
        .handle_erab_modify_request(&mod_req)
        .await
        .expect("handle_erab_modify_request succeeded");

    let ue_after_mod = harness.engine.get_ue(&imsi).expect("UE after modify");
    let mod_bearer = ue_after_mod
        .bearers
        .iter()
        .find(|b| b.ebi == expected_ebi6)
        .expect("EBI 6 present after modify");
    assert_eq!(mod_bearer.qci, qci2);
    assert_eq!(mod_bearer.gbr_dl, Some(128_000));
    assert_eq!(mod_bearer.gbr_ul, Some(128_000));

    // 5. MME triggers Bearer Release -> eNB handles E-RABReleaseCommand -> verify EBI 6 tunnel cleaned up
    harness
        .engine
        .trigger_bearer_release(&imsi, expected_ebi6, Cause::Nas(CauseNas::NormalRelease))
        .await
        .expect("trigger_bearer_release succeeded");

    let rel_pdu = sim_enb
        .recv_next_pdu(Duration::from_secs(3))
        .await
        .expect("receive E-RABReleaseCommand");
    let rel_cmd = ERabReleaseCommand::from_pdu(&rel_pdu).expect("decode E-RABReleaseCommand");
    assert_eq!(rel_cmd.e_rabs_to_be_released.len(), 1);
    assert_eq!(rel_cmd.e_rabs_to_be_released[0].e_rab_id, 6);

    sim_enb
        .handle_erab_release_command(&rel_cmd, &mut ue)
        .await
        .expect("handle_erab_release_command succeeded");

    wait_until(
        Duration::from_secs(2),
        "EBI 6 bearer & GTP-U tunnel cleaned up after E-RABReleaseResponse",
        || {
            harness.engine.gtpu().tunnels().len() == 1
                && harness
                    .engine
                    .get_ue(&imsi)
                    .is_some_and(|u| u.bearers.len() == 1 && u.bearers[0].ebi == Ebi::DEFAULT)
        },
    )
    .await;
    assert!(
        harness
            .engine
            .gtpu()
            .tunnels()
            .lookup_by_ul_teid(ded_ul_teid.value())
            .is_none(),
        "released EBI 6 UL TEID must be removed from GTP-U tunnel table"
    );
    assert!(ue.dedicated_bearers.is_empty());

    // 6. Re-create dedicated bearer EBI 6 -> eNB sends E-RABReleaseIndication -> verify MME cleans up EBI 6 & tunnel
    let recreated_ebi = harness
        .engine
        .trigger_dedicated_bearer_setup(
            &imsi,
            qci1,
            Some(64_000),
            Some(64_000),
            Some(128_000),
            Some(128_000),
        )
        .await
        .expect("re-create dedicated bearer EBI 6");
    assert_eq!(recreated_ebi, expected_ebi6);

    let setup_pdu2 = sim_enb
        .recv_next_pdu(Duration::from_secs(3))
        .await
        .expect("receive second E-RABSetupRequest");
    let setup_req2 =
        ERabSetupRequest::from_pdu(&setup_pdu2).expect("decode second E-RABSetupRequest");
    let ded_dl_teid2 = Teid(0x1100_0016);
    sim_enb
        .handle_erab_setup_request(&setup_req2, &mut ue, ded_dl_teid2)
        .await
        .expect("handle second E-RABSetupRequest");

    wait_until(
        Duration::from_secs(2),
        "re-created EBI 6 bearer bound on MME",
        || {
            harness.engine.gtpu().tunnels().len() == 2
                && harness.engine.get_ue(&imsi).is_some_and(|u| {
                    u.bearers
                        .iter()
                        .any(|b| b.ebi == expected_ebi6 && b.dl_teid == Some(ded_dl_teid2))
                })
        },
    )
    .await;

    let recreated_ul_teid = harness
        .engine
        .get_ue(&imsi)
        .expect("UE")
        .bearers
        .iter()
        .find(|b| b.ebi == expected_ebi6)
        .expect("recreated EBI 6")
        .ul_teid;

    sim_enb
        .send_erab_release_indication(
            &ue,
            expected_ebi6,
            Cause::RadioNetwork(CauseRadioNetwork::RadioConnectionWithUeLost),
        )
        .await
        .expect("send_erab_release_indication succeeded");

    wait_until(
        Duration::from_secs(2),
        "EBI 6 bearer & GTP-U tunnel cleaned up after E-RABReleaseIndication",
        || {
            harness.engine.gtpu().tunnels().len() == 1
                && harness
                    .engine
                    .get_ue(&imsi)
                    .is_some_and(|u| u.bearers.len() == 1 && u.bearers[0].ebi == Ebi::DEFAULT)
        },
    )
    .await;
    assert!(
        harness
            .engine
            .gtpu()
            .tunnels()
            .lookup_by_ul_teid(recreated_ul_teid.value())
            .is_none(),
        "E-RABReleaseIndication must remove dedicated bearer tunnel"
    );

    // Clean Detach & Shutdown
    sim_enb
        .detach_ue(&mut ue, false)
        .await
        .expect("Detach succeeded");
    wait_for_emm_state(&harness.engine, &imsi, EmmState::Deregistered).await;
    assert_eq!(harness.engine.ip_pool().allocated_count(), 0);
    assert!(harness.engine.gtpu().tunnels().is_empty());

    sim_enb.shutdown().await.expect("shutdown SimEnbClient");
    harness.shutdown().await;
}

/// Test 2: Dual-eNB S1 Handover with live CBR `"MMET"` traffic, GTP-U End Markers, NCC=1,
/// stale-release-complete protection, AND `HandoverCancel` on a second UE:
/// - Source eNB `0x00102` (`127.0.0.2:2152`) + Target eNB `0x00103` (`127.0.0.3:2152`) -> ONE `MmeEngine`
#[tokio::test]
async fn e2e_phase2_dual_enb_s1_handover_live_traffic_end_marker_and_cancel() {
    let sub1 = milenage_subscriber("001010000002001", 32);
    let sub2 = milenage_subscriber("001010000002002", 32);
    let imsi1 = sub1.imsi.clone();
    let imsi2 = sub2.imsi.clone();

    let harness = Phase2Harness::start("dual_enb_s1_ho", vec![sub1.clone(), sub2.clone()]).await;

    let src_gtpu = SimGtpuPeer::bind(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), GTPU_PORT)),
        true,
    )
    .await
    .expect("bind Source eNB SimGtpuPeer on 127.0.0.2:2152");
    let tgt_gtpu = SimGtpuPeer::bind(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), GTPU_PORT)),
        true,
    )
    .await
    .expect("bind Target eNB SimGtpuPeer on 127.0.0.3:2152");

    let mut src_enb = harness
        .connect_sim_enb(0x00102, "E2E-Source-eNB", src_gtpu)
        .await;
    let mut tgt_enb = harness
        .connect_sim_enb(0x00103, "E2E-Target-eNB", tgt_gtpu)
        .await;

    src_enb.s1_setup().await.expect("Source eNB S1 Setup");
    tgt_enb.s1_setup().await.expect("Target eNB S1 Setup");
    assert_eq!(harness.engine.list_enbs().len(), 2);

    // 1. Attach UE1 on Source eNB (0x00102)
    let src_ue1_id = src_enb.allocate_enb_ue_s1ap_id().expect("src ue1 id");
    let src_dl_teid = Teid(0x2200_0001);
    let mut ue1 = SimUe::new(SimUeConfig::from_subscriber(&sub1), src_ue1_id, src_dl_teid);
    let attach1 = src_enb
        .attach_ue(&mut ue1)
        .await
        .expect("UE1 attach on Source eNB succeeded");
    wait_for_emm_state(&harness.engine, &imsi1, EmmState::RegisteredConnected).await;
    let ue1_mme_id = attach1.mme_ue_s1ap_id;
    let ue1_ul_teid = attach1.mme_ul_teid;

    // 2. Start live CBR "MMET" downlink traffic flow targeting UE1 on Source eNB
    let flow_id = 201u32;
    harness
        .engine
        .gtpu()
        .start_flow(TrafficFlowConfig {
            flow_id,
            target_ul_teid: ue1_ul_teid,
            protocol: TrafficProtocol::Udp,
            payload_size: 128,
            rate_mode: RateMode::Cbr { bps: 1_000_000 },
            duration_ms: None,
            src_ip: Ipv4Addr::new(10, 200, 0, 20),
            src_port: 7000,
            dst_port: 8000,
            echo_loopback: true,
        })
        .expect("start live CBR MMET flow for S1 Handover");

    tokio::time::sleep(Duration::from_millis(160)).await;

    let src_stats_pre = src_enb.menb_gtpu().stats();
    assert!(
        src_stats_pre.g_pdus_received > 0,
        "Source eNB must receive live G-PDUs prior to S1 HO, stats={src_stats_pre:?}"
    );
    let flow_pre = harness
        .engine
        .gtpu()
        .flow_stats(flow_id)
        .expect("flow_stats before S1 HO");
    assert!(flow_pre.rx_packets > 0);
    assert_eq!(flow_pre.lost_packets, 0);
    let rx_before_ho = flow_pre.rx_packets;

    // 3. Execute FULL Dual-eNB S1 Handover while live CBR traffic is running
    src_enb
        .send_handover_required(
            &ue1,
            tgt_enb.config().global_enb_id(),
            tgt_enb.config().tai(),
        )
        .await
        .expect("Source send_handover_required");

    let ho_req = tgt_enb
        .wait_handover_request()
        .await
        .expect("Target wait_handover_request");
    assert_eq!(ho_req.mme_ue_s1ap_id, ue1_mme_id.value());
    assert_eq!(ho_req.security_context.next_hop_chaining_count, 1);
    assert_eq!(ho_req.e_rabs_to_be_setup.len(), 1);

    let tgt_ue1_id = tgt_enb.allocate_enb_ue_s1ap_id().expect("tgt ue1 id");
    let tgt_dl_teid = Teid(0x3300_0001);
    tgt_enb
        .accept_handover_request(&ho_req, tgt_ue1_id, tgt_dl_teid)
        .await
        .expect("Target accept_handover_request");

    let ho_cmd = src_enb
        .wait_handover_command()
        .await
        .expect("Source wait_handover_command");
    assert_eq!(ho_cmd.mme_ue_s1ap_id, ue1_mme_id.value());
    assert_eq!(ho_cmd.enb_ue_s1ap_id, src_ue1_id.value());

    src_enb
        .send_enb_status_transfer(&ue1, 42, 77)
        .await
        .expect("Source send_enb_status_transfer");

    let mme_st = tgt_enb
        .wait_mme_status_transfer()
        .await
        .expect("Target wait_mme_status_transfer");
    assert_eq!(mme_st.mme_ue_s1ap_id, ue1_mme_id.value());
    assert_eq!(mme_st.enb_ue_s1ap_id, tgt_ue1_id.value());
    assert_eq!(
        mme_st
            .status_transfer_container
            .bearers_subject_to_status_transfer[0]
            .ul_count_value
            .pdcp_sn,
        42
    );
    assert_eq!(
        mme_st
            .status_transfer_container
            .bearers_subject_to_status_transfer[0]
            .dl_count_value
            .pdcp_sn,
        77
    );

    tgt_enb
        .send_handover_notify(ue1_mme_id, tgt_ue1_id)
        .await
        .expect("Target send_handover_notify");

    // Source eNB receives UEContextReleaseCommand(SuccessfulHandover) & replies UEContextReleaseComplete
    let rel_pdu = src_enb
        .recv_next_pdu(Duration::from_secs(3))
        .await
        .expect("Source receive UEContextReleaseCommand");
    let rel_cmd =
        UeContextReleaseCommand::from_pdu(&rel_pdu).expect("decode UEContextReleaseCommand");
    assert_eq!(
        rel_cmd.cause,
        Cause::RadioNetwork(CauseRadioNetwork::SuccessfulHandover)
    );

    let rel_comp = UeContextReleaseComplete {
        mme_ue_s1ap_id: ue1_mme_id.value(),
        enb_ue_s1ap_id: src_ue1_id.value(),
        criticality_diagnostics: None,
    };
    src_enb
        .send_pdu(1, &rel_comp.to_pdu())
        .await
        .expect("Source send UEContextReleaseComplete");

    // Let traffic continue flowing through Target eNB and ensure MME processed Source's ReleaseComplete
    tokio::time::sleep(Duration::from_millis(180)).await;

    let src_stats_post = src_enb.menb_gtpu().stats();
    assert!(
        src_stats_post.end_markers_received >= 1,
        "Source eNB must receive GTP-U End Marker(s), stats={src_stats_post:?}"
    );
    assert_eq!(src_stats_post.last_end_marker_teid, src_dl_teid.value());

    let tgt_stats_post = tgt_enb.menb_gtpu().stats();
    assert!(
        tgt_stats_post.g_pdus_received > 0,
        "Target eNB must receive live switched G-PDUs, stats={tgt_stats_post:?}"
    );
    assert!(
        tgt_stats_post.echoed_packets_sent > 0,
        "Target eNB must echo MMET probes back to MME, stats={tgt_stats_post:?}"
    );

    let final_flow = harness
        .engine
        .gtpu()
        .stop_flow(flow_id)
        .expect("stop S1 HO live traffic flow");
    assert!(
        final_flow.tunnel_switches >= 1,
        "MME flow must report tunnel_switches >= 1, stats={final_flow:?}"
    );
    assert!(
        final_flow.rx_packets > rx_before_ho,
        "MME flow rx_packets must keep growing after S1 HO (before={rx_before_ho}, after={})",
        final_flow.rx_packets
    );

    let ue1_summary = harness.engine.get_ue(&imsi1).expect("UE1 summary after HO");
    assert_eq!(ue1_summary.enb_id, "0x00103");
    assert_eq!(ue1_summary.ncc, 1);
    assert_eq!(
        ue1_summary.emm_state,
        EmmState::RegisteredConnected,
        "Source's UEContextReleaseComplete must NOT clobber Target UE state to Idle"
    );
    let tunnel_post = harness
        .engine
        .gtpu()
        .tunnels()
        .lookup_by_ul_teid(ue1_ul_teid.value())
        .expect("UE1 tunnel after S1 HO");
    assert_eq!(tunnel_post.peer_dl_teid, tgt_dl_teid);
    assert_eq!(
        tunnel_post.peer_dl_addr.ip(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))
    );

    // 4. Test HandoverCancel flow cleanly on a second UE (UE2)
    let src_ue2_id = src_enb.allocate_enb_ue_s1ap_id().expect("src ue2 id");
    let mut ue2 = SimUe::new(
        SimUeConfig::from_subscriber(&sub2),
        src_ue2_id,
        Teid(0x2200_0002),
    );
    let attach2 = src_enb
        .attach_ue(&mut ue2)
        .await
        .expect("UE2 attach on Source eNB succeeded");
    wait_for_emm_state(&harness.engine, &imsi2, EmmState::RegisteredConnected).await;

    src_enb
        .send_handover_required(
            &ue2,
            tgt_enb.config().global_enb_id(),
            tgt_enb.config().tai(),
        )
        .await
        .expect("UE2 Source send_handover_required");

    let ho_req2 = tgt_enb
        .wait_handover_request()
        .await
        .expect("UE2 Target wait_handover_request");
    assert_eq!(ho_req2.mme_ue_s1ap_id, attach2.mme_ue_s1ap_id.value());

    let tgt_ue2_id = tgt_enb.allocate_enb_ue_s1ap_id().expect("tgt ue2 id");
    tgt_enb
        .accept_handover_request(&ho_req2, tgt_ue2_id, Teid(0x3300_0002))
        .await
        .expect("UE2 Target accept_handover_request");

    let _ho_cmd2 = src_enb
        .wait_handover_command()
        .await
        .expect("UE2 Source wait_handover_command");

    // Source cancels handover before UE executes RRC reconfiguration
    let cancel_ack = src_enb
        .send_handover_cancel(
            &ue2,
            Cause::RadioNetwork(CauseRadioNetwork::TS1RelocOverallExpiry),
        )
        .await
        .expect("Source send_handover_cancel");
    assert_eq!(cancel_ack.mme_ue_s1ap_id, attach2.mme_ue_s1ap_id.value());
    assert_eq!(cancel_ack.enb_ue_s1ap_id, src_ue2_id.value());

    // Target eNB receives UEContextReleaseCommand(HandoverCancelled) and replies Complete
    let tgt_cancel_rel_pdu = tgt_enb
        .recv_next_pdu(Duration::from_secs(3))
        .await
        .expect("Target receive UEContextReleaseCommand(HandoverCancelled)");
    let tgt_cancel_rel = UeContextReleaseCommand::from_pdu(&tgt_cancel_rel_pdu)
        .expect("decode Target UEContextReleaseCommand");
    assert_eq!(
        tgt_cancel_rel.cause,
        Cause::RadioNetwork(CauseRadioNetwork::HandoverCancelled)
    );
    let tgt_cancel_comp = UeContextReleaseComplete {
        mme_ue_s1ap_id: attach2.mme_ue_s1ap_id.value(),
        enb_ue_s1ap_id: tgt_ue2_id.value(),
        criticality_diagnostics: None,
    };
    tgt_enb
        .send_pdu(1, &tgt_cancel_comp.to_pdu())
        .await
        .expect("Target send UEContextReleaseComplete after cancel");

    tokio::time::sleep(Duration::from_millis(80)).await;

    let ue2_summary = harness
        .engine
        .get_ue(&imsi2)
        .expect("UE2 summary after cancel");
    assert_eq!(ue2_summary.enb_id, "0x00102");
    assert_eq!(ue2_summary.ncc, 0);
    assert_eq!(
        ue2_summary.emm_state,
        EmmState::RegisteredConnected,
        "HandoverCancel must keep UE2 RegisteredConnected on Source eNB"
    );

    // 5. Detach UE1 on Target eNB (proving post-HO NAS & S1AP continuity) and UE2 on Source eNB
    ue1.enb_ue_s1ap_id = tgt_ue1_id;
    ue1.local_dl_teid = tgt_dl_teid;
    tgt_enb
        .detach_ue(&mut ue1, false)
        .await
        .expect("UE1 Detach on Target eNB succeeded");
    src_enb
        .detach_ue(&mut ue2, false)
        .await
        .expect("UE2 Detach on Source eNB succeeded");

    wait_for_emm_state(&harness.engine, &imsi1, EmmState::Deregistered).await;
    wait_for_emm_state(&harness.engine, &imsi2, EmmState::Deregistered).await;
    assert_eq!(harness.engine.ip_pool().allocated_count(), 0);
    assert!(harness.engine.gtpu().tunnels().is_empty());

    src_enb.shutdown().await.expect("shutdown Source eNB");
    tgt_enb.shutdown().await.expect("shutdown Target eNB");
    harness.shutdown().await;
}

/// Test 3: Operational & Rel-15 S1AP procedures over real Userspace SCTP:
/// - `send_enb_configuration_update`
/// - `trigger_mme_configuration_update`
/// - `trigger_ue_context_modification`
/// - `send_nas_non_delivery_indication`
/// - `trigger_overload_start` / `trigger_overload_stop`
/// - `send_secondary_rat_data_usage_report` (verify `UeSummary.secondary_rat_usage_ul/dl`)
/// - `disconnect_enb(enb_id, true)` (forced SCTP ABORT)
#[tokio::test]
async fn e2e_phase2_config_update_context_mod_overload_secondary_rat_and_disconnect() {
    let sub = milenage_subscriber("001010000003001", 32);
    let imsi = sub.imsi.clone();
    let harness = Phase2Harness::start("ops_and_rel15", vec![sub.clone()]).await;
    let mut events_rx = harness.engine.subscribe_events();

    let menb_peer = SimGtpuPeer::bind(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 12), GTPU_PORT)),
        false,
    )
    .await
    .expect("bind MeNB SimGtpuPeer on 127.0.0.12:2152");

    let mut sim_enb = harness
        .connect_sim_enb(0x00104, "E2E-Ops-eNB-Initial", menb_peer)
        .await;
    sim_enb.s1_setup().await.expect("S1 Setup succeeded");

    let enb_ue_id = sim_enb.allocate_enb_ue_s1ap_id().expect("enb ue id");
    let mut ue = SimUe::new(
        SimUeConfig::from_subscriber(&sub),
        enb_ue_id,
        Teid(0x4400_0001),
    );
    sim_enb.attach_ue(&mut ue).await.expect("Attach succeeded");
    wait_for_emm_state(&harness.engine, &imsi, EmmState::RegisteredConnected).await;

    // 1. ENBConfigurationUpdate -> MME updates live EnbSummary name & replies Acknowledge
    sim_enb
        .send_enb_configuration_update(Some("E2E-Ops-eNB-Renamed".to_string()))
        .await
        .expect("send_enb_configuration_update succeeded");
    let enbs = harness.engine.list_enbs();
    assert_eq!(enbs.len(), 1);
    assert_eq!(enbs[0].enb_id, "0x00104");
    assert_eq!(enbs[0].enb_name.as_deref(), Some("E2E-Ops-eNB-Renamed"));

    // 2. MMEConfigurationUpdate -> eNB updates cached MME identity & sends Acknowledge
    harness
        .engine
        .trigger_mme_configuration_update("0x00104")
        .await
        .expect("trigger_mme_configuration_update succeeded");
    let mme_cfg_pdu = sim_enb
        .recv_next_pdu(Duration::from_secs(3))
        .await
        .expect("receive MMEConfigurationUpdate");
    let mme_cfg_req =
        MmeConfigurationUpdate::from_pdu(&mme_cfg_pdu).expect("decode MMEConfigurationUpdate");
    sim_enb
        .handle_mme_configuration_update(&mme_cfg_req)
        .await
        .expect("handle_mme_configuration_update succeeded");
    assert_eq!(sim_enb.mme_name(), Some("mme-sim-e2e-phase2"));
    assert_eq!(sim_enb.relative_mme_capacity(), Some(255));

    // 3. UEContextModificationRequest -> eNB validates AMBR & new K_eNB and sends Response
    let new_ambr = UeAggregateMaximumBitrate::with_extended(
        2_000_000_000,
        1_000_000_000,
        None,
        None,
    );
    let new_kenb = [0xA5u8; 32];
    harness
        .engine
        .trigger_ue_context_modification(&imsi, Some(new_ambr), Some(new_kenb))
        .await
        .expect("trigger_ue_context_modification succeeded");
    let ctx_mod_pdu = sim_enb
        .recv_next_pdu(Duration::from_secs(3))
        .await
        .expect("receive UEContextModificationRequest");
    let ctx_mod_req = UeContextModificationRequest::from_pdu(&ctx_mod_pdu)
        .expect("decode UEContextModificationRequest");
    assert_eq!(ctx_mod_req.ue_ambr, Some(new_ambr));
    assert_eq!(ctx_mod_req.security_key, Some(SecurityKey(new_kenb)));
    sim_enb
        .handle_ue_context_modification_request(&ctx_mod_req)
        .await
        .expect("handle_ue_context_modification_request succeeded");

    // 4. NASNonDeliveryIndication -> verify MME emits SignalingEvent
    sim_enb
        .send_nas_non_delivery_indication(
            &ue,
            Bytes::from_static(&[0x07, 0x55, 0x01]),
            Cause::RadioNetwork(CauseRadioNetwork::RadioConnectionWithUeLost),
        )
        .await
        .expect("send_nas_non_delivery_indication succeeded");

    let mut saw_nas_non_delivery = false;
    let event_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < event_deadline {
        match tokio::time::timeout(Duration::from_millis(200), events_rx.recv()).await {
            Ok(Ok(ev))
                if ev.s1ap_procedure.as_deref() == Some("NASNonDeliveryIndication")
                    && ev.topic == "nas" =>
            {
                saw_nas_non_delivery = true;
                break;
            }
            Ok(Ok(_)) => continue,
            _ => break,
        }
    }
    assert!(
        saw_nas_non_delivery,
        "MME must emit NASNonDeliveryIndication SignalingEvent"
    );

    // 5. OverloadStart / OverloadStop
    harness
        .engine
        .trigger_overload_start("0x00104", OverloadAction::RejectRrcCrNonEmergencyMoDt)
        .await
        .expect("trigger_overload_start succeeded");
    let _ov_start = sim_enb
        .wait_overload_start()
        .await
        .expect("wait_overload_start succeeded");
    assert!(sim_enb.is_overloaded());
    assert_eq!(
        sim_enb.overload_action(),
        Some(OverloadAction::RejectRrcCrNonEmergencyMoDt)
    );

    harness
        .engine
        .trigger_overload_stop("0x00104")
        .await
        .expect("trigger_overload_stop succeeded");
    let _ov_stop = sim_enb
        .wait_overload_stop()
        .await
        .expect("wait_overload_stop succeeded");
    assert!(!sim_enb.is_overloaded());
    assert_eq!(sim_enb.overload_action(), None);

    // 6. Rel-15 SecondaryRATDataUsageReport -> verify UeSummary.secondary_rat_usage_ul/dl
    sim_enb
        .send_secondary_rat_data_usage_report(&ue, Ebi::DEFAULT, 1_234_567, 9_876_543)
        .await
        .expect("first SecondaryRATDataUsageReport succeeded");
    sim_enb
        .send_secondary_rat_data_usage_report(&ue, Ebi::DEFAULT, 100_000, 200_000)
        .await
        .expect("second SecondaryRATDataUsageReport succeeded");

    wait_until(
        Duration::from_secs(2),
        "UeSummary secondary_rat_usage_ul/dl reflects cumulative NR counts",
        || {
            harness.engine.get_ue(&imsi).is_some_and(|u| {
                u.secondary_rat_usage_ul == 1_334_567 && u.secondary_rat_usage_dl == 10_076_543
            })
        },
    )
    .await;
    let ue_usage = harness.engine.get_ue(&imsi).expect("UE usage summary");
    assert_eq!(ue_usage.secondary_rat_usage_ul, 1_334_567);
    assert_eq!(ue_usage.secondary_rat_usage_dl, 10_076_543);

    // 7. disconnect_enb("0x00104", true) -> SCTP ABORT transitions eNB to Disconnected
    harness
        .engine
        .disconnect_enb("0x00104", true)
        .await
        .expect("disconnect_enb(abort=true) succeeded");

    wait_until(
        Duration::from_secs(2),
        "eNB 0x00104 transitions to EnbState::Disconnected",
        || {
            harness
                .engine
                .list_enbs()
                .iter()
                .any(|e| e.enb_id == "0x00104" && e.state == EnbState::Disconnected)
        },
    )
    .await;

    // Peer side should see the SCTP association aborted/closed
    let peer_rx = sim_enb.recv_next_pdu(Duration::from_secs(2)).await;
    assert!(
        peer_rx.is_err(),
        "SimEnbClient recv after disconnect_enb(abort=true) must fail, got {peer_rx:?}"
    );

    let _ = sim_enb.shutdown().await;
    harness.shutdown().await;
}
