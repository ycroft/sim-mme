//! End-to-end integration tests for `mme-api` covering HTTP REST endpoints,
//! PCAPNG download, Prometheus `/metrics`, embedded Web UI assets, S1-U traffic flows,
//! and real-time WebSocket `/api/v1/ws/events` streaming over live TCP sockets.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mme_api::spawn_api_server;
use mme_common::{
    AuthAlgorithm, Ebi, Imsi, MmeConfig, PlmnId, Qci, SubscriberRecord, Teid,
};
use mme_core::{MmeEngine, SignalingEvent};
use mme_crypto::compute_opc;
use mme_fault::{FaultAction, FaultMatcher, FaultRule, HitRange, HookPoint};
use mme_gtpu::{GtpuUserPlane, TunnelEntry, UserPlaneMode};
use mme_s1ap::{
    EnbId, GlobalEnbId, PagingDrx, Reset, S1SetupRequest, S1SetupResponse, S1apPdu,
    SupportedTaItem,
};
use mme_transport::{
    MemoryHub, SctpAssociation, SctpMessage, UserspaceSctpClient, UserspaceSctpConfig,
    UserspaceSctpListener,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "mme-api-it-{}-{}-{}",
            std::process::id(),
            tag,
            seq
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn build_test_config(pcap_dir: &std::path::Path) -> MmeConfig {
    let toml = format!(
        r#"
[mme]
name = "mme-api-it"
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
enable_web_ui = true

[pcap]
enabled = true
output_dir = "{}"
gtpu_mode = "headers_only"

[subscribers]
file = "config/subscribers.csv"
"#,
        pcap_dir.display().to_string().replace('\\', "\\\\")
    );
    MmeConfig::from_toml_str(&toml).expect("valid test config")
}

fn sample_subscriber(imsi: &str) -> SubscriberRecord {
    let k = [
        0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38, 0xa6,
        0xbc,
    ];
    let op = [
        0xcd, 0xc2, 0x02, 0xd5, 0x12, 0x3e, 0x20, 0xf6, 0x2b, 0x6d, 0x67, 0x6a, 0xc7, 0x2c, 0xb3,
        0x18,
    ];
    SubscriberRecord {
        imsi: Imsi::new(imsi).expect("valid imsi"),
        auth_algo: AuthAlgorithm::Milenage,
        k,
        opc: Some(compute_opc(&k, &op)),
        op: None,
        amf: [0x80, 0x00],
        sqn: 32,
        apn: "internet".to_string(),
        default_qci: Qci::DEFAULT_INTERNET,
        ue_ambr_dl: 5_000_000_000,
        ue_ambr_ul: 1_000_000_000,
        allow_endc: true,
    }
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "response status={} is not valid JSON ({e}): {}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    json_body: Option<&Value>,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
    let body_bytes = json_body
        .map(|v| serde_json::to_vec(v).expect("encode json"))
        .unwrap_or_default();

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if json_body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.expect("write req");
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).await.expect("write body");
    }
    stream.flush().await.expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let header_text = std::str::from_utf8(&raw[..hdr_end]).expect("utf8 headers");
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let raw_body = &raw[hdr_end + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };

    HttpResponse {
        status,
        headers,
        body,
    }
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&input[..pos])
            .expect("chunk size utf8")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let len = usize::from_str_radix(len_str, 16).expect("hex chunk size");
        input = &input[pos + 2..];
        if len == 0 {
            break;
        }
        out.extend_from_slice(&input[..len]);
        input = &input[len + 2..];
    }
    out
}

/// Minimal RFC 6455 WebSocket client helper for live TCP testing.
struct MiniWsClient {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl MiniWsClient {
    async fn connect(addr: SocketAddr, path: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.expect("ws tcp connect");
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.expect("ws req");
        stream.flush().await.expect("ws flush");

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let hdr_end = loop {
            let n = stream.read(&mut tmp).await.expect("ws handshake read");
            assert!(n > 0, "EOF during WebSocket handshake");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };

        let header_str = std::str::from_utf8(&buf[..hdr_end]).expect("ws header utf8");
        assert!(
            header_str.starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols, got:\n{header_str}"
        );
        let leftover = buf[hdr_end + 4..].to_vec();
        Self {
            stream,
            buf: leftover,
        }
    }

    async fn read_exact_buffered(&mut self, n: usize) -> Vec<u8> {
        let mut tmp = [0u8; 1024];
        while self.buf.len() < n {
            let read = self.stream.read(&mut tmp).await.expect("ws read");
            assert!(read > 0, "unexpected EOF on WebSocket stream");
            self.buf.extend_from_slice(&tmp[..read]);
        }
        self.buf.drain(..n).collect()
    }

    async fn next_text_message(&mut self) -> String {
        loop {
            let hdr = self.read_exact_buffered(2).await;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let len7 = hdr[1] & 0x7F;
            let payload_len: usize = match len7 {
                0..=125 => usize::from(len7),
                126 => {
                    let ext = self.read_exact_buffered(2).await;
                    usize::from(u16::from_be_bytes([ext[0], ext[1]]))
                }
                _ => {
                    let ext = self.read_exact_buffered(8).await;
                    usize::try_from(u64::from_be_bytes([
                        ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
                    ]))
                    .expect("ws len fits usize")
                }
            };
            let mask_key = if masked {
                Some(self.read_exact_buffered(4).await)
            } else {
                None
            };
            let mut payload = self.read_exact_buffered(payload_len).await;
            if let Some(key) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= key[i % 4];
                }
            }
            if opcode == 0x1 {
                return String::from_utf8(payload).expect("valid utf8 ws text");
            }
        }
    }
}

#[tokio::test]
async fn rest_api_pcap_metrics_webui_traffic_and_ws_events_end_to_end() {
    let tmp = TempDirGuard::new("full");
    let cfg = build_test_config(&tmp.path);

    let gtpu = Arc::new(
        GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind gtpu"),
    );
    let initial_sub = sample_subscriber("001010000000001");
    let engine =
        MmeEngine::new(cfg, vec![initial_sub.clone()], Arc::clone(&gtpu)).expect("new engine");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (api_addr, api_handle) = spawn_api_server(
        Arc::clone(&engine),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        true,
        shutdown_rx.clone(),
    )
    .await
    .expect("spawn api server");

    // 1. Health & Config & Security update
    let health = http_request(api_addr, "GET", "/api/v1/health", None).await;
    assert_eq!(health.status, 200);
    let h_json = health.json();
    assert_eq!(h_json["code"], 0);
    assert_eq!(h_json["message"], "ok");
    assert_eq!(h_json["data"]["status"], "ok");
    assert_eq!(h_json["data"]["sctp_backend"], "memory");
    assert_eq!(h_json["data"]["active_enbs"], 0);
    assert_eq!(h_json["data"]["active_ues"], 0);

    let config_resp = http_request(api_addr, "GET", "/api/v1/config", None).await;
    assert_eq!(config_resp.status, 200);
    assert_eq!(config_resp.json()["data"]["mme"]["name"], "mme-api-it");

    let sec_patch = http_request(
        api_addr,
        "PATCH",
        "/api/v1/config/security",
        Some(&json!({
            "ciphering_order": ["EEA0", "EEA2"],
            "integrity_order": ["EIA2", "EIA1"]
        })),
    )
    .await;
    assert_eq!(sec_patch.status, 200);
    assert_eq!(sec_patch.json()["data"]["ciphering_order"][0], "EEA0");
    assert_eq!(engine.config().security.ciphering_order[0].to_string(), "EEA0");

    // Invalid empty ciphering_order -> 400 + structured error envelope
    let bad_sec = http_request(
        api_addr,
        "PATCH",
        "/api/v1/config/security",
        Some(&json!({
            "ciphering_order": [],
            "integrity_order": ["EIA2"]
        })),
    )
    .await;
    assert_eq!(bad_sec.status, 400);
    let bad_sec_json = bad_sec.json();
    assert_eq!(bad_sec_json["code"], 400);
    assert!(bad_sec_json["data"].is_null());

    // 2. Local HSS Subscribers PUT / GET / DELETE
    let put_sub = http_request(
        api_addr,
        "PUT",
        "/api/v1/subscribers/001010000000002",
        Some(&json!({
            "auth_algo": "milenage",
            "k": "465b5ce8b199b49faa5f0a2ee238a6bc",
            "opc": "e8ed289deba952e4283b54e88e6183ca",
            "amf": "8000",
            "sqn": 64,
            "apn": "ims",
            "default_qci": 5,
            "ue_ambr_dl": 2000000000u64,
            "ue_ambr_ul": 500000000u64,
            "allow_endc": true
        })),
    )
    .await;
    assert_eq!(put_sub.status, 200);
    assert_eq!(put_sub.json()["data"]["imsi"], "001010000000002");

    let list_subs = http_request(api_addr, "GET", "/api/v1/subscribers", None).await;
    assert_eq!(list_subs.status, 200);
    assert_eq!(list_subs.json()["data"].as_array().expect("array").len(), 2);

    let del_sub =
        http_request(api_addr, "DELETE", "/api/v1/subscribers/001010000000002", None).await;
    assert_eq!(del_sub.status, 200);
    assert_eq!(del_sub.json()["data"]["imsi"], "001010000000002");

    let del_again =
        http_request(api_addr, "DELETE", "/api/v1/subscribers/001010000000002", None).await;
    assert_eq!(del_again.status, 404);
    assert_eq!(del_again.json()["code"], 404);

    // 3. Fault Injection POST / GET / PATCH / DELETE / Clear
    let rule = FaultRule {
        id: "api-test-delay".to_string(),
        enabled: true,
        priority: 50,
        hook_point: HookPoint::DlTypedS1ap,
        matcher: FaultMatcher {
            s1ap_procedure_code: Some(17),
            nth_hit: Some(HitRange::new(1, Some(2))),
            ..Default::default()
        },
        actions: vec![FaultAction::DelayMs { min: 10, max: 10 }],
    };
    let post_fault = http_request(
        api_addr,
        "POST",
        "/api/v1/faults",
        Some(&serde_json::to_value(&rule).expect("rule json")),
    )
    .await;
    assert_eq!(post_fault.status, 200);
    assert_eq!(post_fault.json()["data"]["rule"]["id"], "api-test-delay");

    let get_faults = http_request(api_addr, "GET", "/api/v1/faults", None).await;
    assert_eq!(get_faults.status, 200);
    assert_eq!(get_faults.json()["data"].as_array().expect("array").len(), 1);

    let patch_fault = http_request(
        api_addr,
        "PATCH",
        "/api/v1/faults/api-test-delay",
        Some(&json!({ "enabled": false })),
    )
    .await;
    assert_eq!(patch_fault.status, 200);
    assert_eq!(patch_fault.json()["data"]["rule"]["enabled"], false);

    let del_fault = http_request(api_addr, "DELETE", "/api/v1/faults/api-test-delay", None).await;
    assert_eq!(del_fault.status, 200);

    let clear_faults = http_request(api_addr, "DELETE", "/api/v1/faults", None).await;
    assert_eq!(clear_faults.status, 200);
    assert!(engine.faults().is_empty());

    // 4. S1-U Traffic Flows (create a tunnel, start flow by IMSI, list, stop)
    let ul_teid = gtpu.tunnels().allocate_teid();
    gtpu.tunnels()
        .create_tunnel(TunnelEntry::new(
            ul_teid,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 29999)),
            Teid(0x1122_3344),
            IpAddr::V4(Ipv4Addr::new(10, 45, 0, 2)),
            initial_sub.imsi.clone(),
            Ebi::DEFAULT,
            Qci::DEFAULT_INTERNET,
            UserPlaneMode::BuiltinGenerator,
        ))
        .expect("create tunnel");

    let start_flow = http_request(
        api_addr,
        "POST",
        "/api/v1/traffic/flows",
        Some(&json!({
            "imsi": "001010000000001",
            "protocol": "Udp",
            "payload_size": 128,
            "rate_mode": { "Cbr": { "bps": 1000000 } }
        })),
    )
    .await;
    assert_eq!(start_flow.status, 200);
    let flow_id = start_flow.json()["data"]["flow_id"]
        .as_u64()
        .expect("flow_id") as u32;

    let list_flows = http_request(api_addr, "GET", "/api/v1/traffic/flows", None).await;
    assert_eq!(list_flows.status, 200);
    assert_eq!(list_flows.json()["data"].as_array().expect("flows").len(), 1);

    let stop_flow = http_request(
        api_addr,
        "DELETE",
        &format!("/api/v1/traffic/flows/{flow_id}"),
        None,
    )
    .await;
    assert_eq!(stop_flow.status, 200);
    assert_eq!(stop_flow.json()["data"]["flow_id"], flow_id);

    // 5. PCAPNG Sessions Start / List / Stop / Download (verify magic bytes 0x0A0D0D0A)
    let pcap_start = http_request(
        api_addr,
        "POST",
        "/api/v1/pcap/sessions",
        Some(&json!({
            "name": "api_integration_capture",
            "gtpu_mode": "control_only",
            "gtpu_sample_rate": 10
        })),
    )
    .await;
    assert_eq!(pcap_start.status, 200);
    let pcap_id = pcap_start.json()["data"]["id"]
        .as_str()
        .expect("pcap session id")
        .to_string();

    let pcap_list = http_request(api_addr, "GET", "/api/v1/pcap/sessions", None).await;
    assert_eq!(pcap_list.status, 200);
    assert_eq!(pcap_list.json()["data"].as_array().expect("sessions").len(), 1);

    let pcap_stop = http_request(
        api_addr,
        "POST",
        &format!("/api/v1/pcap/sessions/{pcap_id}/stop"),
        None,
    )
    .await;
    assert_eq!(pcap_stop.status, 200);
    assert!(pcap_stop.json()["data"]["bytes_written"].as_u64().unwrap_or(0) > 0);

    let pcap_dl = http_request(
        api_addr,
        "GET",
        &format!("/api/v1/pcap/sessions/{pcap_id}/download"),
        None,
    )
    .await;
    assert_eq!(pcap_dl.status, 200);
    assert_eq!(
        pcap_dl.headers.get("content-type").map(String::as_str),
        Some("application/vnd.tcpdump.pcap")
    );
    assert!(
        pcap_dl
            .headers
            .get("content-disposition")
            .is_some_and(|v| v.contains("attachment") && v.contains(".pcapng")),
        "missing attachment content-disposition: {:?}",
        pcap_dl.headers
    );
    assert!(pcap_dl.body.len() >= 12);
    // PCAPNG Section Header Block magic (0x0A0D0D0A) + little-endian byte-order magic (0x1A2B3C4D)
    assert_eq!(&pcap_dl.body[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);
    assert_eq!(&pcap_dl.body[8..12], &[0x4D, 0x3C, 0x2B, 0x1A]);

    // 6. Prometheus /metrics
    let metrics = http_request(api_addr, "GET", "/metrics", None).await;
    assert_eq!(metrics.status, 200);
    let metrics_text = metrics.text();
    for expected in [
        "mme_enb_connected",
        "mme_ue_active{state=\"connected\"}",
        "mme_ue_active{state=\"idle\"}",
        "mme_ue_active{state=\"endc\"}",
        "mme_fault_rules_active",
        "mme_gtpu_tunnels_active 1",
        "mme_gtpu_bytes_total{direction=\"ul\"}",
        "mme_gtpu_bytes_total{direction=\"dl\"}",
        "mme_gtpu_packets_total{direction=\"ul\"}",
        "mme_gtpu_packets_total{direction=\"dl\"}",
        "mme_traffic_flows_active 1",
        "mme_pcap_active_sessions 0",
    ] {
        assert!(
            metrics_text.contains(expected),
            "missing metric '{expected}' in:\n{metrics_text}"
        );
    }

    // 7. Embedded Web UI Assets
    let ui_html = http_request(api_addr, "GET", "/", None).await;
    assert_eq!(ui_html.status, 200);
    assert!(ui_html.text().contains("MME Simulator"));

    let ui_js = http_request(api_addr, "GET", "/assets/app.js", None).await;
    assert_eq!(ui_js.status, 200);
    assert!(ui_js.text().contains("/api/v1/ws/events"));

    let ui_css = http_request(api_addr, "GET", "/assets/style.css", None).await;
    assert_eq!(ui_css.status, 200);
    assert!(ui_css.text().contains(":root"));

    // 8. Live WebSocket /api/v1/ws/events receiving real broadcast SignalingEvent from S1Setup
    let mut ws = MiniWsClient::connect(api_addr, "/api/v1/ws/events?topics=all").await;

    let hub = Arc::new(MemoryHub::new());
    let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36412));
    let enb_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41001));
    let mme_carrier = hub.bind(mme_addr);
    let enb_carrier = hub.bind(enb_addr);
    let sctp_cfg = UserspaceSctpConfig::default();
    let listener = UserspaceSctpListener::bind(mme_carrier, sctp_cfg.clone()).expect("listener");

    let serve_engine = Arc::clone(&engine);
    let sctp_shutdown = shutdown_rx.clone();
    let sctp_task = tokio::spawn(async move {
        let _ = serve_engine
            .serve_listener(Box::new(listener), sctp_shutdown)
            .await;
    });

    let enb = UserspaceSctpClient::connect(enb_carrier, mme_addr, sctp_cfg)
        .await
        .expect("enb connect");

    let plmn = PlmnId::parse("001", "01").expect("plmn");
    let s1_req = S1SetupRequest {
        global_enb_id: GlobalEnbId {
            plmn,
            enb_id: EnbId::Macro(0x00102),
        },
        enb_name: Some("ApiTest-eNB".to_string()),
        supported_tas: vec![SupportedTaItem {
            tac: 1,
            broadcast_plmns: vec![plmn],
        }],
        default_paging_drx: PagingDrx::V128,
    };
    enb.send(SctpMessage::s1ap(
        0,
        s1_req.to_pdu().encode().expect("encode s1setup"),
    ))
    .await
    .expect("send s1setup");

    let s1_resp_msg = tokio::time::timeout(Duration::from_secs(3), enb.recv())
        .await
        .expect("recv s1setup resp timeout")
        .expect("recv s1setup resp");
    let s1_resp =
        S1SetupResponse::from_pdu(&S1apPdu::decode(&s1_resp_msg.payload).expect("decode"))
            .expect("S1SetupResponse");
    assert_eq!(s1_resp.mme_name.as_deref(), Some("mme-api-it"));

    // Read events from live WebSocket until we see the S1SetupResponse / S1SetupRequest SignalingEvent
    let mut saw_s1_setup_event = false;
    let mut saw_traffic_snapshot = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && !(saw_s1_setup_event && saw_traffic_snapshot) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(text) = tokio::time::timeout(remaining, ws.next_text_message()).await {
            let val: Value = serde_json::from_str(&text).expect("valid ws json");
            if val.get("topic").and_then(Value::as_str) == Some("traffic") {
                saw_traffic_snapshot = true;
                continue;
            }
            if let Ok(ev) = serde_json::from_value::<SignalingEvent>(val) {
                if ev.enb_id.as_deref() == Some("0x00102")
                    && ev.s1ap_procedure.as_deref().is_some_and(|p| p.contains("S1Setup"))
                {
                    saw_s1_setup_event = true;
                }
            }
        }
    }
    assert!(
        saw_s1_setup_event,
        "expected WebSocket to stream S1Setup SignalingEvent for eNB 0x00102"
    );
    assert!(
        saw_traffic_snapshot,
        "expected WebSocket with topics=all to stream periodic traffic telemetry snapshot"
    );

    // 9. Verify GET /api/v1/enbs and POST /api/v1/enbs/0x00102/reset
    let enbs_resp = http_request(api_addr, "GET", "/api/v1/enbs", None).await;
    assert_eq!(enbs_resp.status, 200);
    assert_eq!(enbs_resp.json()["data"][0]["enb_id"], "0x00102");
    assert_eq!(enbs_resp.json()["data"][0]["state"], "operational");

    let reset_resp = http_request(api_addr, "POST", "/api/v1/enbs/0x00102/reset", None).await;
    assert_eq!(reset_resp.status, 200);
    let reset_msg = tokio::time::timeout(Duration::from_secs(3), enb.recv())
        .await
        .expect("recv Reset timeout")
        .expect("recv Reset");
    let _reset = Reset::from_pdu(&S1apPdu::decode(&reset_msg.payload).expect("decode Reset"))
        .expect("valid S1AP Reset PDU");

    // 10. Clean shutdown
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), api_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), sctp_task).await;
    gtpu.shutdown().await;
}

#[tokio::test]
async fn web_ui_disabled_error_envelopes_and_subscriber_record_wire_roundtrip() {
    let tmp = TempDirGuard::new("errors");
    let cfg = build_test_config(&tmp.path);
    let gtpu = Arc::new(
        GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind gtpu"),
    );
    let engine = MmeEngine::new(cfg, vec![], Arc::clone(&gtpu)).expect("new engine");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (api_addr, api_handle) = spawn_api_server(
        Arc::clone(&engine),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        false,
        shutdown_rx,
    )
    .await
    .expect("spawn api server");

    // Web UI disabled -> 404
    let root = http_request(api_addr, "GET", "/", None).await;
    assert_eq!(root.status, 404);
    let js = http_request(api_addr, "GET", "/assets/app.js", None).await;
    assert_eq!(js.status, 404);

    // Exact SubscriberRecord JSON (byte arrays) round-trips cleanly
    let sub = sample_subscriber("001010000000010");
    let put_raw = http_request(
        api_addr,
        "PUT",
        "/api/v1/subscribers/001010000000010",
        Some(&serde_json::to_value(&sub).expect("sub json")),
    )
    .await;
    assert_eq!(put_raw.status, 200);
    let returned: SubscriberRecord =
        serde_json::from_value(put_raw.json()["data"].clone()).expect("decode SubscriberRecord");
    assert_eq!(returned, sub);

    // Mismatched path vs body IMSI -> 400
    let mismatch = http_request(
        api_addr,
        "PUT",
        "/api/v1/subscribers/001010000000011",
        Some(&serde_json::to_value(&sub).expect("sub json")),
    )
    .await;
    assert_eq!(mismatch.status, 400);
    assert_eq!(mismatch.json()["code"], 400);

    // UE endpoints for unknown UE return clean 404 JSON envelopes
    for (method, path, body) in [
        ("GET", "/api/v1/ues/001010000000099", None),
        ("POST", "/api/v1/ues/001010000000099/paging", None),
        ("POST", "/api/v1/ues/001010000000099/detach", None),
        (
            "POST",
            "/api/v1/ues/001010000000099/release-context",
            Some(json!({})),
        ),
    ] {
        let resp = http_request(api_addr, method, path, body.as_ref()).await;
        assert_eq!(resp.status, 404, "{method} {path}");
        let j = resp.json();
        assert_eq!(j["code"], 404);
        assert!(j["data"].is_null());
    }

    // Traffic start missing both target_ul_teid and imsi -> 400
    let bad_flow = http_request(api_addr, "POST", "/api/v1/traffic/flows", Some(&json!({}))).await;
    assert_eq!(bad_flow.status, 400);
    assert_eq!(bad_flow.json()["code"], 400);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), api_handle).await;
    gtpu.shutdown().await;
}
