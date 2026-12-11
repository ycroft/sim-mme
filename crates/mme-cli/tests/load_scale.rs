//! M5 High-Scale & Zero-Leak Stress Test Suite (`load_scale.rs`):
//!
//! 1. `load_32_enbs_2048_ues_full_attach_and_clean_detach_zero_leaks`:
//!    - 2,048 real Milenage/XOR subscribers (`10.45.0.0/16` IP pool = 65,534 hosts)
//!    - Real `GtpuUserPlane::bind("127.0.0.1:0")` + real `UserspaceSctpListener` over `MemoryHub`
//!    - 32 concurrent eNodeB tasks × 64 UEs = **2,048 concurrent UEs** performing full real
//!      EPS AKA + `EEA2/EIA2` NAS Security Mode + `InitialContextSetup` + `AttachComplete` +
//!      GTP-U tunnel creation
//!    - Verifies exact peak counters (32 eNBs, 2,048 UEs, 2,048 IPs, 2,048 GTP-U tunnels),
//!      then concurrently detaches all 2,048 UEs and verifies **ZERO LEAKS** (`0` IPs, `0` tunnels,
//!      `0` connected UEs).
//!
//! 2. `load_repeated_attach_detach_churn_zero_memory_or_resource_leak`:
//!    - 5 consecutive churn rounds of 100 UEs attaching + detaching across 4 concurrent eNBs,
//!      verifying exact IP pool, GTP-U tunnel table, and UE context cleanup after every cycle.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mme_common::{AuthAlgorithm, Imsi, MmeConfig, PlmnId, Qci, SubscriberRecord, Teid};
use mme_core::{EmmState, EnbState, MmeEngine};
use mme_crypto::compute_opc;
use mme_gtpu::GtpuUserPlane;
use mme_sim_enb::{SimEnbClient, SimEnbConfig, SimGtpuPeer, SimUe, SimUeConfig};
use mme_transport::{
    MemoryHub, UserspaceSctpClient, UserspaceSctpConfig, UserspaceSctpListener,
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
            "mme_load_scale_{}_{}_{}",
            tag,
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&dir).expect("create temp load dir");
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

fn build_scale_mme_config(pcap_dir: &Path) -> MmeConfig {
    let escaped_dir = pcap_dir.display().to_string().replace('\\', "\\\\");
    let toml = format!(
        r#"
[mme]
name = "mme-sim-scale-m5"
plmn = {{ mcc = "001", mnc = "01" }}
mmegi = 32768
mmec = 1
relative_capacity = 255
supported_tacs = [1]

[s1_mme]
bind_addr = "127.0.0.1"
port = 36412
sctp_backend = "memory"

[s1_u]
bind_addr = "127.0.0.1"
port = 2152
ue_ipv4_cidr = "10.45.0.0/16"
dns_primary = "8.8.8.8"
dns_secondary = "1.1.1.1"
mtu = 1400
enable_tun = false

[security]
ciphering_order = ["EEA2", "EEA0"]
integrity_order = ["EIA2", "EIA0"]

[api]
bind_addr = "127.0.0.1:8080"
enable_web_ui = false

[pcap]
enabled = false
output_dir = "{escaped_dir}"
gtpu_mode = "off"

[subscribers]
file = "config/subscribers.csv"
"#
    );
    MmeConfig::from_toml_str(&toml).expect("valid M5 scale MmeConfig")
}

/// Generates `count` real subscribers (7/8 Milenage TS 35.206 + 1/8 XOR TS 34.108) with unique IMSIs.
fn generate_subscribers(base_offset: usize, count: usize) -> Vec<SubscriberRecord> {
    let opc = compute_opc(&TEST_K, &TEST_OP);
    let mut records = Vec::with_capacity(count);
    for idx in 0..count {
        let imsi_num = base_offset + idx + 1;
        let imsi_str = format!("00101{imsi_num:010}");
        let is_xor = idx % 8 == 7;
        records.push(SubscriberRecord {
            imsi: Imsi::new(&imsi_str).expect("valid generated IMSI"),
            auth_algo: if is_xor {
                AuthAlgorithm::Xor
            } else {
                AuthAlgorithm::Milenage
            },
            k: TEST_K,
            opc: if is_xor { None } else { Some(opc) },
            op: None,
            amf: TEST_AMF,
            sqn: 32,
            apn: "internet".to_string(),
            default_qci: Qci::DEFAULT_INTERNET,
            ue_ambr_dl: 1_000_000_000,
            ue_ambr_ul: 500_000_000,
            allow_endc: true,
        });
    }
    records
}

fn scale_sctp_config() -> UserspaceSctpConfig {
    UserspaceSctpConfig {
        handshake_timeout: Duration::from_secs(15),
        rto_initial: Duration::from_millis(500),
        ..UserspaceSctpConfig::default()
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
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Test 1 (M5): 32 concurrent eNodeBs × 64 UEs = 2,048 concurrent UEs full real Attach + Detach
/// with exact peak scale assertions and ZERO resource leaks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn load_32_enbs_2048_ues_full_attach_and_clean_detach_zero_leaks() {
    const NUM_ENBS: usize = 32;
    const UES_PER_ENB: usize = 64;
    const TOTAL_UES: usize = NUM_ENBS * UES_PER_ENB;

    let tmp_dir = TempDirGuard::new("32enb_2048ue");
    let subscribers = generate_subscribers(0, TOTAL_UES);
    assert_eq!(subscribers.len(), TOTAL_UES);

    let gtpu = Arc::new(
        GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind real GtpuUserPlane"),
    );
    let mme_gtpu_port = gtpu.local_addr().expect("gtpu local addr").port();

    let cfg = build_scale_mme_config(tmp_dir.path());
    let engine =
        MmeEngine::new(cfg, subscribers.clone(), Arc::clone(&gtpu)).expect("create MmeEngine");

    let hub = Arc::new(MemoryHub::new());
    let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36412));
    let sctp_cfg = scale_sctp_config();
    let listener = UserspaceSctpListener::bind(hub.bind(mme_addr), sctp_cfg.clone())
        .expect("bind UserspaceSctpListener over MemoryHub");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_engine = Arc::clone(&engine);
    let serve_task = tokio::spawn(async move {
        let _ = serve_engine
            .serve_listener(Box::new(listener), shutdown_rx)
            .await;
    });

    let plmn = PlmnId::parse("001", "01").expect("valid PLMN");
    let t_attach_start = Instant::now();

    // Phase 1: Spawn 32 concurrent eNodeB tasks, each performing S1 Setup + attaching 64 UEs.
    let mut attach_handles = Vec::with_capacity(NUM_ENBS);
    for enb_idx in 0..NUM_ENBS {
        let enb_subs = subscribers[enb_idx * UES_PER_ENB..(enb_idx + 1) * UES_PER_ENB].to_vec();
        let hub_clone = Arc::clone(&hub);
        let sctp_cfg_clone = sctp_cfg.clone();

        attach_handles.push(tokio::spawn(async move {
            let enb_addr = SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                40_000 + enb_idx as u16,
            ));
            let carrier = hub_clone.bind(enb_addr);
            let assoc = UserspaceSctpClient::connect(carrier, mme_addr, sctp_cfg_clone)
                .await
                .unwrap_or_else(|e| panic!("eNB {enb_idx} SCTP connect failed: {e}"));

            let peer = SimGtpuPeer::bind_loopback(false)
                .await
                .unwrap_or_else(|e| panic!("eNB {enb_idx} SimGtpuPeer bind failed: {e}"));

            let enb_cfg = SimEnbConfig::macro_default(plmn, 0x01000 + enb_idx as u32, 1)
                .with_enb_name(format!("Scale-eNB-{enb_idx:02}"))
                .with_mme_gtpu_port(mme_gtpu_port)
                .with_timeout(Duration::from_secs(20));

            let mut sim_enb = SimEnbClient::new(enb_cfg, Box::new(assoc), peer);
            sim_enb
                .s1_setup()
                .await
                .unwrap_or_else(|e| panic!("eNB {enb_idx} S1 Setup failed: {e}"));

            let mut attached_ues = Vec::with_capacity(UES_PER_ENB);
            for (u_idx, sub) in enb_subs.iter().enumerate() {
                let enb_ue_id = sim_enb
                    .allocate_enb_ue_s1ap_id()
                    .expect("allocate eNB UE S1AP ID");
                let dl_teid = Teid(((enb_idx as u32 + 1) << 16) | (u_idx as u32 + 1));
                let mut ue = SimUe::new(SimUeConfig::from_subscriber(sub), enb_ue_id, dl_teid);
                let summary = sim_enb.attach_ue(&mut ue).await.unwrap_or_else(|e| {
                    panic!("eNB {enb_idx} UE {u_idx} (IMSI={}) attach failed: {e}", sub.imsi)
                });
                assert!(summary.ue_ip.is_some());
                attached_ues.push(ue);
            }

            (sim_enb, attached_ues)
        }));
    }

    let mut active_enbs = Vec::with_capacity(NUM_ENBS);
    for (enb_idx, handle) in attach_handles.into_iter().enumerate() {
        let pair = handle
            .await
            .unwrap_or_else(|e| panic!("attach task for eNB {enb_idx} panicked: {e}"));
        active_enbs.push(pair);
    }
    let attach_elapsed = t_attach_start.elapsed();

    // Wait for MME to finish processing final AttachComplete frames from all 2,048 UEs
    wait_until(
        Duration::from_secs(10),
        "all 2048 UEs reach RegisteredConnected on MME",
        || {
            let ues = engine.list_ues();
            ues.len() == TOTAL_UES
                && ues
                    .iter()
                    .all(|u| u.emm_state == EmmState::RegisteredConnected)
        },
    )
    .await;

    // Assert exact peak scale counters
    let enbs_snap = engine.list_enbs();
    assert_eq!(enbs_snap.len(), NUM_ENBS, "expected 32 connected eNBs");
    assert!(
        enbs_snap.iter().all(|e| e.state == EnbState::Operational),
        "all 32 eNBs must be Operational"
    );

    let ues_snap = engine.list_ues();
    assert_eq!(ues_snap.len(), TOTAL_UES, "expected 2048 UE contexts");
    assert!(
        ues_snap
            .iter()
            .all(|u| u.emm_state == EmmState::RegisteredConnected),
        "all 2048 UEs must be RegisteredConnected"
    );
    assert_eq!(
        engine.ip_pool().allocated_count(),
        TOTAL_UES,
        "expected exactly 2048 allocated UE IPv4 addresses"
    );
    assert_eq!(
        engine.gtpu().tunnels().len(),
        TOTAL_UES,
        "expected exactly 2048 active GTP-U tunnels"
    );

    // Phase 2: Concurrently detach ALL 2,048 UEs across all 32 eNBs
    let t_detach_start = Instant::now();
    let mut detach_handles = Vec::with_capacity(NUM_ENBS);
    for (enb_idx, (mut sim_enb, mut ues)) in active_enbs.into_iter().enumerate() {
        detach_handles.push(tokio::spawn(async move {
            for (u_idx, ue) in ues.iter_mut().enumerate() {
                sim_enb.detach_ue(ue, false).await.unwrap_or_else(|e| {
                    panic!(
                        "eNB {enb_idx} UE {u_idx} (IMSI={}) detach failed: {e}",
                        ue.imsi()
                    )
                });
            }
            sim_enb
                .shutdown()
                .await
                .unwrap_or_else(|e| panic!("eNB {enb_idx} shutdown failed: {e}"));
        }));
    }

    for (enb_idx, handle) in detach_handles.into_iter().enumerate() {
        handle
            .await
            .unwrap_or_else(|e| panic!("detach task for eNB {enb_idx} panicked: {e}"));
    }
    let detach_elapsed = t_detach_start.elapsed();

    // Wait for MME to process final UEContextReleaseComplete frames
    wait_until(
        Duration::from_secs(10),
        "all 2048 UEs reach Deregistered with zero leaks",
        || {
            engine.ip_pool().allocated_count() == 0
                && engine.gtpu().tunnels().is_empty()
                && engine
                    .list_ues()
                    .iter()
                    .all(|u| u.emm_state == EmmState::Deregistered)
        },
    )
    .await;

    // Assert ZERO LEAKS
    assert_eq!(
        engine.ip_pool().allocated_count(),
        0,
        "IP pool leak detected after detaching 2,048 UEs"
    );
    assert_eq!(
        engine.gtpu().tunnels().len(),
        0,
        "GTP-U tunnel leak detected after detaching 2,048 UEs"
    );
    let connected_remaining = engine
        .list_ues()
        .iter()
        .filter(|u| u.emm_state == EmmState::RegisteredConnected)
        .count();
    assert_eq!(
        connected_remaining, 0,
        "expected zero remaining RegisteredConnected UEs"
    );

    let attach_ms = attach_elapsed.as_millis();
    let detach_ms = detach_elapsed.as_millis();
    let attach_caps = TOTAL_UES as f64 / attach_elapsed.as_secs_f64().max(0.001);
    let detach_caps = TOTAL_UES as f64 / detach_elapsed.as_secs_f64().max(0.001);

    println!(
        "[M5 SCALE METRICS] enbs={NUM_ENBS}, ues={TOTAL_UES}, \
         attach_elapsed_ms={attach_ms}, attach_caps={attach_caps:.1}/s, \
         detach_elapsed_ms={detach_ms}, detach_caps={detach_caps:.1}/s, \
         post_detach_ips=0, post_detach_tunnels=0"
    );

    let _ = shutdown_tx.send(true);
    let _ = serve_task.await;
    gtpu.shutdown().await;
}

/// Test 2: Repeated attach/detach churn across 5 consecutive rounds of 100 UEs on 4 eNBs
/// verifying IP pool, GTP-U tunnel table, and UE context counts return cleanly after EVERY cycle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn load_repeated_attach_detach_churn_zero_memory_or_resource_leak() {
    const NUM_ROUNDS: usize = 5;
    const NUM_ENBS: usize = 4;
    const UES_PER_ENB: usize = 25;
    const ROUND_UES: usize = NUM_ENBS * UES_PER_ENB;

    let tmp_dir = TempDirGuard::new("churn_5x100");
    let subscribers = generate_subscribers(100_000, ROUND_UES);

    let gtpu = Arc::new(
        GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind real GtpuUserPlane"),
    );
    let mme_gtpu_port = gtpu.local_addr().expect("gtpu local addr").port();

    let cfg = build_scale_mme_config(tmp_dir.path());
    let engine =
        MmeEngine::new(cfg, subscribers.clone(), Arc::clone(&gtpu)).expect("create MmeEngine");

    let hub = Arc::new(MemoryHub::new());
    let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36412));
    let sctp_cfg = scale_sctp_config();
    let listener = UserspaceSctpListener::bind(hub.bind(mme_addr), sctp_cfg.clone())
        .expect("bind UserspaceSctpListener");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_engine = Arc::clone(&engine);
    let serve_task = tokio::spawn(async move {
        let _ = serve_engine
            .serve_listener(Box::new(listener), shutdown_rx)
            .await;
    });

    let plmn = PlmnId::parse("001", "01").expect("valid PLMN");

    // Establish 4 persistent virtual eNBs across all 5 churn rounds
    let mut enbs = Vec::with_capacity(NUM_ENBS);
    for enb_idx in 0..NUM_ENBS {
        let enb_addr = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            45_000 + enb_idx as u16,
        ));
        let assoc = UserspaceSctpClient::connect(hub.bind(enb_addr), mme_addr, sctp_cfg.clone())
            .await
            .expect("connect churn eNB");
        let peer = SimGtpuPeer::bind_loopback(false)
            .await
            .expect("bind churn SimGtpuPeer");
        let enb_cfg = SimEnbConfig::macro_default(plmn, 0x02000 + enb_idx as u32, 1)
            .with_enb_name(format!("Churn-eNB-{enb_idx:02}"))
            .with_mme_gtpu_port(mme_gtpu_port)
            .with_timeout(Duration::from_secs(15));
        let mut client = SimEnbClient::new(enb_cfg, Box::new(assoc), peer);
        client.s1_setup().await.expect("churn eNB S1 Setup");

        let enb_subs = subscribers[enb_idx * UES_PER_ENB..(enb_idx + 1) * UES_PER_ENB].to_vec();
        let ues: Vec<SimUe> = enb_subs
            .iter()
            .enumerate()
            .map(|(u_idx, sub)| {
                let enb_ue_id = client.allocate_enb_ue_s1ap_id().expect("enb ue id");
                let dl_teid = Teid(((enb_idx as u32 + 1) << 16) | (u_idx as u32 + 1));
                SimUe::new(SimUeConfig::from_subscriber(sub), enb_ue_id, dl_teid)
            })
            .collect();
        enbs.push((client, ues));
    }

    for round in 1..=NUM_ROUNDS {
        let round_t0 = Instant::now();

        // Concurrently attach 100 UEs across the 4 eNBs
        let mut attach_handles = Vec::with_capacity(NUM_ENBS);
        for (enb_idx, (mut client, mut ues)) in enbs.into_iter().enumerate() {
            attach_handles.push(tokio::spawn(async move {
                for (u_idx, ue) in ues.iter_mut().enumerate() {
                    // Refresh eNB-UE-S1AP-ID per attach cycle and clear prior GUTI so each cycle exercises full AKA
                    ue.enb_ue_s1ap_id = client.allocate_enb_ue_s1ap_id().expect("enb ue id");
                    ue.guti = None;
                    client.attach_ue(ue).await.unwrap_or_else(|e| {
                        panic!("round {round} eNB {enb_idx} UE {u_idx} attach failed: {e}")
                    });
                }
                (client, ues)
            }));
        }

        let mut attached = Vec::with_capacity(NUM_ENBS);
        for handle in attach_handles {
            attached.push(handle.await.expect("churn attach task"));
        }

        wait_until(
            Duration::from_secs(5),
            "all 100 churn UEs RegisteredConnected",
            || {
                engine.ip_pool().allocated_count() == ROUND_UES
                    && engine.gtpu().tunnels().len() == ROUND_UES
                    && engine
                        .list_ues()
                        .iter()
                        .filter(|u| u.emm_state == EmmState::RegisteredConnected)
                        .count()
                        == ROUND_UES
            },
        )
        .await;

        assert_eq!(engine.ip_pool().allocated_count(), ROUND_UES);
        assert_eq!(engine.gtpu().tunnels().len(), ROUND_UES);
        assert_eq!(
            engine.list_ues().len(),
            ROUND_UES,
            "round {round}: stale UeContext entries must not accumulate across re-attach cycles"
        );

        // Concurrently detach all 100 UEs across the 4 eNBs
        let mut detach_handles = Vec::with_capacity(NUM_ENBS);
        for (enb_idx, (mut client, mut ues)) in attached.into_iter().enumerate() {
            detach_handles.push(tokio::spawn(async move {
                for (u_idx, ue) in ues.iter_mut().enumerate() {
                    client.detach_ue(ue, false).await.unwrap_or_else(|e| {
                        panic!("round {round} eNB {enb_idx} UE {u_idx} detach failed: {e}")
                    });
                }
                (client, ues)
            }));
        }

        enbs = Vec::with_capacity(NUM_ENBS);
        for handle in detach_handles {
            enbs.push(handle.await.expect("churn detach task"));
        }

        wait_until(
            Duration::from_secs(5),
            "all 100 churn UEs cleanly detached with zero leaks",
            || {
                engine.ip_pool().allocated_count() == 0
                    && engine.gtpu().tunnels().is_empty()
                    && engine
                        .list_ues()
                        .iter()
                        .all(|u| u.emm_state == EmmState::Deregistered)
            },
        )
        .await;

        assert_eq!(
            engine.ip_pool().allocated_count(),
            0,
            "round {round}: IP pool must return to exact 0"
        );
        assert_eq!(
            engine.gtpu().tunnels().len(),
            0,
            "round {round}: GTP-U tunnel table must return to exact 0"
        );
        println!(
            "[M5 CHURN] round={round}/{NUM_ROUNDS} ues={ROUND_UES} elapsed_ms={} ips=0 tunnels=0",
            round_t0.elapsed().as_millis()
        );
    }

    for (mut client, _) in enbs {
        client.shutdown().await.expect("shutdown churn eNB");
    }
    let _ = shutdown_tx.send(true);
    let _ = serve_task.await;
    gtpu.shutdown().await;
}
