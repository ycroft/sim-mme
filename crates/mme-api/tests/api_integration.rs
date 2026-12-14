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
    AuthAlgorithm, CipheringAlgorithm, Ebi, Imsi, IntegrityAlgorithm, MmeConfig, PlmnId, Qci,
    SubscriberRecord, Tai, Teid,
};
use mme_core::{MmeEngine, SignalingEvent};
use mme_crypto::{
    compute_opc, derive_kasme, derive_knas_enc, derive_knas_int, milenage_f1_f5, sqn_to_bytes,
};
use mme_fault::{FaultAction, FaultMatcher, FaultRule, HitRange, HookPoint};
use mme_gtpu::{GtpuUserPlane, RateMode, TunnelEntry, UserPlaneMode};
use mme_nas::{
    ActivateDefaultEpsBearerContextAccept, AttachComplete, AttachRequest, EmmMessage,
    EpsAttachType, EpsMobileIdentity, EsmMessage, NasPdu as NasWirePdu, NasSecurityState,
    PdnConnectivityRequest, PdnRequestType, PdnType, PlainNasMessage, SecurityHeaderType,
    SecurityModeComplete, UeAdditionalSecurityCapability, UeNetworkCapability,
};
use mme_s1ap::{
    Cause, CauseNas, DownlinkNasTransport, ERabModifyRequest, ERabReleaseCommand,
    ERabSetupItemCtxtSuRes, ERabSetupRequest, EnbId, EutranCgi, GlobalEnbId, GtpTeid,
    InitialContextSetupRequest, InitialContextSetupResponse, InitialUeMessage,
    MmeConfigurationUpdate, NasPdu as S1apNasPdu, OverloadAction, OverloadResponse,
    OverloadStart, OverloadStop, PagingDrx, Reset, RrcEstablishmentCause, S1SetupRequest,
    S1SetupResponse, S1apPdu, SecurityKey, SupportedTaItem, TransportLayerAddress,
    UeContextModificationRequest, UplinkNasTransport,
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

async fn http_raw_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body_bytes: &[u8],
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("tcp connect");

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if !body_bytes.is_empty() || content_type.is_some() {
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.expect("write req");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.expect("write body");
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

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    json_body: Option<&Value>,
) -> HttpResponse {
    let body_bytes = json_body
        .map(|v| serde_json::to_vec(v).expect("encode json"))
        .unwrap_or_default();
    let ct = json_body.map(|_| "application/json");
    http_raw_request(addr, method, path, ct, &body_bytes).await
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

fn find_hardcoded_hex_outside_theme_blocks(css: &str) -> Vec<(usize, String)> {
    let mut violations = Vec::new();
    let mut in_theme_block = false;
    let mut brace_depth: i32 = 0;
    let mut in_comment = false;

    for (idx, raw_line) in css.lines().enumerate() {
        // Strip CSS block comments (/* ... */), supporting multi-line comments
        let mut line = String::with_capacity(raw_line.len());
        let bytes = raw_line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if in_comment {
                if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    in_comment = false;
                    i += 2;
                } else {
                    i += 1;
                }
            } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                in_comment = true;
                i += 2;
            } else {
                line.push(bytes[i] as char);
                i += 1;
            }
        }

        if line.contains(":root") || line.contains("[data-theme") {
            in_theme_block = true;
        }
        if in_theme_block {
            for ch in line.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                }
            }
            if brace_depth <= 0 && line.contains('}') {
                in_theme_block = false;
                brace_depth = 0;
            }
            continue;
        }

        let b = line.as_bytes();
        let mut j = 0;
        while j < b.len() {
            if b[j] == b'#' {
                let start = j + 1;
                let mut end = start;
                while end < b.len() && b[end].is_ascii_hexdigit() {
                    end += 1;
                }
                let hex_len = end - start;
                let next_is_ident =
                    end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'_' || b[end] == b'-');
                if matches!(hex_len, 3 | 4 | 6 | 8) && !next_is_ident {
                    violations.push((idx + 1, raw_line.trim().to_string()));
                    break;
                }
                j = end;
            } else {
                j += 1;
            }
        }
    }
    violations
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
    let list_flows_json = list_flows.json();
    let flows_arr = list_flows_json["data"].as_array().expect("flows");
    assert_eq!(flows_arr.len(), 1);
    assert_eq!(flows_arr[0]["flow_id"], flow_id);
    assert_eq!(flows_arr[0]["target_ul_teid"], ul_teid.value());
    assert_eq!(flows_arr[0]["protocol"], "Udp");
    assert_eq!(flows_arr[0]["payload_size"], 128);
    assert_eq!(flows_arr[0]["echo_loopback"], false);
    assert_eq!(flows_arr[0]["rate_mode"]["Cbr"]["bps"], 1_000_000);
    assert_eq!(flows_arr[0]["imsi"], "001010000000001");
    assert_eq!(flows_arr[0]["ue_ip"], "10.45.0.2");
    assert_eq!(flows_arr[0]["ebi"], 5);
    assert_eq!(flows_arr[0]["qci"], 9);

    // Live rate update via rate_mbps (MmeClient style) and explicit rate_mode
    let patch_mbps = http_request(
        api_addr,
        "PATCH",
        &format!("/api/v1/traffic/flows/{flow_id}"),
        Some(&json!({ "rate_mbps": 5.0 })),
    )
    .await;
    assert_eq!(patch_mbps.status, 200);
    assert_eq!(patch_mbps.json()["data"]["flow_id"], flow_id);
    assert_eq!(patch_mbps.json()["data"]["rate_mode"]["Cbr"]["bps"], 5_000_000);
    assert_eq!(
        gtpu.flow_rate_mode(flow_id),
        Some(RateMode::Cbr { bps: 5_000_000 })
    );

    let list_after_mbps = http_request(api_addr, "GET", "/api/v1/traffic/flows", None).await;
    assert_eq!(list_after_mbps.status, 200);
    assert_eq!(
        list_after_mbps.json()["data"][0]["rate_mode"]["Cbr"]["bps"],
        5_000_000
    );

    let patch_mode = http_request(
        api_addr,
        "PATCH",
        &format!("/api/v1/traffic/flows/{flow_id}"),
        Some(&json!({ "rate_mode": { "Cbr": { "bps": 2_500_000 } } })),
    )
    .await;
    assert_eq!(patch_mode.status, 200);
    assert_eq!(
        patch_mode.json()["data"]["rate_mode"]["Cbr"]["bps"],
        2_500_000
    );
    assert_eq!(
        gtpu.flow_rate_mode(flow_id),
        Some(RateMode::Cbr { bps: 2_500_000 })
    );

    let metrics_while_active = http_request(api_addr, "GET", "/metrics", None).await;
    assert_eq!(metrics_while_active.status, 200);
    assert!(
        metrics_while_active
            .text()
            .contains("mme_traffic_flows_active 1"),
        "expected mme_traffic_flows_active 1 while flow is running"
    );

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
        "mme_traffic_flows_active 0",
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
    let html_text = ui_html.text();
    assert!(html_text.contains("MME Simulator"));
    assert!(html_text.contains("ue-bearer-qci"));
    assert!(html_text.contains("/assets/i18n.js"));
    assert!(html_text.contains("mme_ui_theme"));
    let i18n_pos = html_text
        .find("/assets/i18n.js")
        .expect("index.html must reference /assets/i18n.js");
    let app_pos = html_text
        .find("/assets/app.js")
        .expect("index.html must reference /assets/app.js");
    assert!(
        i18n_pos < app_pos,
        "/assets/i18n.js must be loaded before /assets/app.js"
    );
    // Commercial NMS shell structural invariants: all 8 views + global drawer + confirm modal
    for required_id in [
        "view-dashboard",
        "view-enbs",
        "view-ues",
        "view-signaling",
        "view-traffic",
        "view-faults",
        "view-subscribers",
        "view-config",
        "drawer-panel",
        "drawer-resize-handle",
        "confirm-modal",
    ] {
        let needle = format!("id=\"{required_id}\"");
        assert!(
            html_text.contains(&needle),
            "index.html missing required NMS container {needle}"
        );
    }
    for required_attr in ["data-ue-tab", "data-enb-tab"] {
        assert!(
            html_text.contains(required_attr),
            "index.html missing required drawer tab attribute {required_attr}"
        );
    }

    let ui_i18n = http_request(api_addr, "GET", "/assets/i18n.js", None).await;
    assert_eq!(ui_i18n.status, 200);
    assert!(
        ui_i18n
            .headers
            .get("content-type")
            .is_some_and(|v| v.contains("application/javascript")),
        "unexpected content-type for /assets/i18n.js: {:?}",
        ui_i18n.headers
    );
    let i18n_text = ui_i18n.text();
    assert!(i18n_text.contains("zh-CN"));
    assert!(i18n_text.contains("en-US"));
    assert!(i18n_text.contains("MmeI18n"));

    let ui_js = http_request(api_addr, "GET", "/assets/app.js", None).await;
    assert_eq!(ui_js.status, 200);
    let js_text = ui_js.text();
    assert!(js_text.contains("/api/v1/ws/events"));
    assert!(js_text.contains("/disconnect"));
    assert!(js_text.contains("/bearers"));
    assert!(js_text.contains("data-flow-rate-apply"));
    assert!(
        js_text.contains("mme_ui_drawer_width"),
        "app.js missing drawer width persistence key mme_ui_drawer_width"
    );
    for control_endpoint in ["/config-update", "/overload", "/modify-context"] {
        assert!(
            js_text.contains(control_endpoint),
            "app.js missing backend control endpoint {control_endpoint}"
        );
    }

    let ui_css = http_request(api_addr, "GET", "/assets/style.css", None).await;
    assert_eq!(ui_css.status, 200);
    let css_text = ui_css.text();
    assert!(css_text.contains(":root"));
    assert!(css_text.contains("[data-theme=\"dark\"]"));
    assert!(css_text.contains("[data-theme=\"light\"]"));
    let bad_hex_lines = find_hardcoded_hex_outside_theme_blocks(&css_text);
    assert!(
        bad_hex_lines.is_empty(),
        "style.css contains hardcoded hex colors outside theme variable blocks: {bad_hex_lines:?}"
    );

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
    let i18n_js = http_request(api_addr, "GET", "/assets/i18n.js", None).await;
    assert_eq!(i18n_js.status, 404);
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

    // Phase 2 route validation & 404 envelopes
    for (method, path, body, expected_status) in [
        ("POST", "/api/v1/ues/001010000000099/bearers", Some(json!({ "qci": 0 })), 400u16),
        ("POST", "/api/v1/ues/001010000000099/bearers", Some(json!({ "qci": 1 })), 404u16),
        ("PATCH", "/api/v1/ues/001010000000099/bearers/4", Some(json!({ "qci": 5 })), 400u16),
        ("PATCH", "/api/v1/ues/001010000000099/bearers/6", Some(json!({ "qci": 0 })), 400u16),
        ("PATCH", "/api/v1/ues/001010000000099/bearers/6", Some(json!({ "qci": 5 })), 404u16),
        ("DELETE", "/api/v1/ues/001010000000099/bearers/16", None, 400u16),
        ("DELETE", "/api/v1/ues/001010000000099/bearers/6", None, 404u16),
        (
            "POST",
            "/api/v1/ues/001010000000099/modify-context",
            Some(json!({ "security_key_hex": "deadbeef" })),
            400u16,
        ),
        (
            "POST",
            "/api/v1/ues/001010000000099/modify-context",
            Some(json!({ "ue_ambr_dl": 1_000_000_000u64, "ue_ambr_ul": 500_000_000u64 })),
            404u16,
        ),
        (
            "POST",
            "/api/v1/enbs/0x99999/disconnect",
            Some(json!({ "mode": "bogus" })),
            400u16,
        ),
        ("POST", "/api/v1/enbs/0x99999/disconnect", Some(json!({})), 404u16),
        ("POST", "/api/v1/enbs/0x99999/config-update", None, 404u16),
        (
            "POST",
            "/api/v1/enbs/0x99999/overload",
            Some(json!({ "active": true, "overload_action": "unknown_action" })),
            400u16,
        ),
        (
            "POST",
            "/api/v1/enbs/0x99999/overload",
            Some(json!({ "active": false })),
            404u16,
        ),
        ("PATCH", "/api/v1/traffic/flows/999", Some(json!({})), 400u16),
        (
            "PATCH",
            "/api/v1/traffic/flows/999",
            Some(json!({ "rate_mbps": -2.0 })),
            400u16,
        ),
        (
            "PATCH",
            "/api/v1/traffic/flows/999",
            Some(json!({ "rate_mbps": 5.0 })),
            404u16,
        ),
    ] {
        let resp = http_request(api_addr, method, path, body.as_ref()).await;
        assert_eq!(
            resp.status, expected_status,
            "{method} {path} body={body:?} resp={}",
            resp.text()
        );
        let j = resp.json();
        assert_eq!(j["code"], i32::from(expected_status));
        assert!(j["data"].is_null());
    }

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), api_handle).await;
    gtpu.shutdown().await;
}

async fn send_s1ap(enb: &dyn SctpAssociation, stream: u16, pdu: &S1apPdu) {
    enb.send(SctpMessage::s1ap(stream, pdu.encode().expect("encode s1ap")))
        .await
        .expect("send s1ap");
}

async fn recv_s1ap(enb: &dyn SctpAssociation) -> S1apPdu {
    let msg = tokio::time::timeout(Duration::from_secs(3), enb.recv())
        .await
        .expect("recv s1ap timeout")
        .expect("recv s1ap");
    S1apPdu::decode(&msg.payload).expect("decode s1ap")
}

async fn attach_ue_over_sctp(
    enb: &dyn SctpAssociation,
    sub: &SubscriberRecord,
    enb_ue_s1ap_id: u32,
    tai: Tai,
    ecgi: EutranCgi,
) {
    let opc = sub.opc.expect("opc");
    let pdn_req = EsmMessage::PdnConnectivityRequest(PdnConnectivityRequest {
        ebi: 0,
        pti: 1,
        request_type: PdnRequestType::InitialRequest,
        pdn_type: PdnType::Ipv4,
        esm_info_transfer_flag: None,
        apn: Some("internet".to_string()),
        pco: None,
        device_properties: None,
        epco: None,
    })
    .encode()
    .expect("encode pdn req");

    let mut ue_net_cap = UeNetworkCapability::from_algorithms(0xF0, 0xF0);
    ue_net_cap.set_dcnr(true);

    let attach_req = AttachRequest {
        attach_type: EpsAttachType::EpsAttach,
        ksi: 7,
        mobile_identity: EpsMobileIdentity::Imsi(sub.imsi.clone()),
        ue_network_capability: ue_net_cap,
        esm_message_container: pdn_req.to_vec(),
        old_p_tmsi_signature: None,
        additional_guti: None,
        last_visited_registered_tai: None,
        drx_parameter: None,
        ms_network_capability: None,
        old_lai: None,
        tmsi_status: None,
        ms_classmark_2: None,
        ms_classmark_3: None,
        supported_codecs: None,
        additional_update_type: None,
        voice_domain_preference: None,
        device_properties: None,
        old_guti_type: None,
        ms_network_feature_support: None,
        ue_additional_security_capability: Some(UeAdditionalSecurityCapability::new([
            0xF0, 0x00, 0xF0, 0x00,
        ])),
    };

    send_s1ap(
        enb,
        1,
        &InitialUeMessage {
            enb_ue_s1ap_id,
            nas_pdu: S1apNasPdu::new(
                EmmMessage::AttachRequest(attach_req)
                    .encode()
                    .expect("encode attach"),
            ),
            tai,
            eutran_cgi: ecgi,
            rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
            s_tmsi: None,
            gummei: None,
        }
        .to_pdu(),
    )
    .await;

    let dl_auth = DownlinkNasTransport::from_pdu(&recv_s1ap(enb).await).expect("AuthReq");
    let mme_ue_id = dl_auth.mme_ue_s1ap_id;
    let rand = match NasWirePdu::decode(dl_auth.nas_pdu.as_bytes()).expect("nas") {
        NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AuthenticationRequest {
            rand,
            ..
        })) => rand,
        other => panic!("expected AuthReq, got {other:?}"),
    };

    let sqn_bytes = sqn_to_bytes(sub.sqn + 32).expect("sqn");
    let mil = milenage_f1_f5(&sub.k, &opc, &rand, &sqn_bytes, &sub.amf);
    let mut sqn_xor_ak = [0u8; 6];
    for i in 0..6 {
        sqn_xor_ak[i] = sqn_bytes[i] ^ mil.ak[i];
    }
    let kasme = derive_kasme(&mil.ck, &mil.ik, &tai.plmn.to_tbcd_bytes(), &sqn_xor_ak);

    send_s1ap(
        enb,
        1,
        &UplinkNasTransport {
            mme_ue_s1ap_id: mme_ue_id,
            enb_ue_s1ap_id,
            nas_pdu: S1apNasPdu::new(
                EmmMessage::AuthenticationResponse {
                    res: mil.res.to_vec(),
                }
                .encode()
                .expect("auth resp"),
            ),
            eutran_cgi: ecgi,
            tai,
        }
        .to_pdu(),
    )
    .await;

    let dl_smc = DownlinkNasTransport::from_pdu(&recv_s1ap(enb).await).expect("SMC");
    let mut ue_sec = NasSecurityState::new(
        derive_knas_enc(&kasme, CipheringAlgorithm::Eea2),
        derive_knas_int(&kasme, IntegrityAlgorithm::Eia2),
        CipheringAlgorithm::Eea2,
        IntegrityAlgorithm::Eia2,
        0,
    );
    assert!(
        ue_sec
            .unprotect_dl(dl_smc.nas_pdu.as_bytes())
            .expect("verify SMC")
            .mac_verified
    );

    let smc_comp_plain = EmmMessage::SecurityModeComplete(SecurityModeComplete {
        imeisv: None,
        replayed_nas_message_container: None,
    })
    .encode()
    .expect("smc comp");
    let smc_comp_wire = ue_sec
        .protect_ul(
            SecurityHeaderType::IntegrityProtectedAndCipheredNewSecCtx,
            &smc_comp_plain,
        )
        .expect("protect smc comp");
    send_s1ap(
        enb,
        1,
        &UplinkNasTransport {
            mme_ue_s1ap_id: mme_ue_id,
            enb_ue_s1ap_id,
            nas_pdu: S1apNasPdu::new(smc_comp_wire),
            eutran_cgi: ecgi,
            tai,
        }
        .to_pdu(),
    )
    .await;

    let icsr = InitialContextSetupRequest::from_pdu(&recv_s1ap(enb).await).expect("ICSR");
    let aa_wire = icsr.e_rabs_to_be_setup[0]
        .nas_pdu
        .as_ref()
        .expect("AttachAccept");
    assert!(
        ue_sec
            .unprotect_dl(aa_wire)
            .expect("decrypt AttachAccept")
            .mac_verified
    );

    send_s1ap(
        enb,
        1,
        &InitialContextSetupResponse {
            mme_ue_s1ap_id: mme_ue_id,
            enb_ue_s1ap_id,
            e_rabs_setup: vec![ERabSetupItemCtxtSuRes {
                e_rab_id: Ebi::DEFAULT.value(),
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::LOCALHOST),
                gtp_teid: GtpTeid(0x2233_4455),
            }],
            e_rabs_failed_to_setup: None,
        }
        .to_pdu(),
    )
    .await;

    let act_acc = EsmMessage::ActivateDefaultEpsBearerContextAccept(
        ActivateDefaultEpsBearerContextAccept {
            ebi: Ebi::DEFAULT.value(),
            pti: 0,
            pco: None,
            epco: None,
        },
    )
    .encode()
    .expect("act acc");
    let attach_comp_plain = EmmMessage::AttachComplete(AttachComplete {
        esm_message_container: act_acc.to_vec(),
    })
    .encode()
    .expect("attach comp");
    let attach_comp_wire = ue_sec
        .protect_ul(
            SecurityHeaderType::IntegrityProtectedAndCiphered,
            &attach_comp_plain,
        )
        .expect("protect attach comp");
    send_s1ap(
        enb,
        1,
        &UplinkNasTransport {
            mme_ue_s1ap_id: mme_ue_id,
            enb_ue_s1ap_id,
            nas_pdu: S1apNasPdu::new(attach_comp_wire),
            eutran_cgi: ecgi,
            tai,
        }
        .to_pdu(),
    )
    .await;
}

#[tokio::test]
async fn phase2_enb_controls_bearer_lifecycle_and_ue_modify_context_end_to_end() {
    let tmp = TempDirGuard::new("phase2");
    let cfg = build_test_config(&tmp.path);
    let gtpu = Arc::new(
        GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind gtpu"),
    );
    let sub = sample_subscriber("001010000000001");
    let engine = MmeEngine::new(cfg, vec![sub.clone()], Arc::clone(&gtpu)).expect("new engine");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (api_addr, api_handle) = spawn_api_server(
        Arc::clone(&engine),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        false,
        shutdown_rx.clone(),
    )
    .await
    .expect("spawn api server");

    let hub = Arc::new(MemoryHub::new());
    let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36412));
    let enb1_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42001));
    let enb2_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42002));
    let sctp_cfg = UserspaceSctpConfig::default();
    let listener =
        UserspaceSctpListener::bind(hub.bind(mme_addr), sctp_cfg.clone()).expect("listener");

    let serve_engine = Arc::clone(&engine);
    let sctp_shutdown = shutdown_rx.clone();
    let sctp_task = tokio::spawn(async move {
        let _ = serve_engine
            .serve_listener(Box::new(listener), sctp_shutdown)
            .await;
    });

    // Connect eNB 0x00201 and run S1Setup
    let enb1 = UserspaceSctpClient::connect(hub.bind(enb1_addr), mme_addr, sctp_cfg.clone())
        .await
        .expect("enb1 connect");
    let plmn = PlmnId::parse("001", "01").expect("plmn");
    send_s1ap(
        &enb1,
        0,
        &S1SetupRequest {
            global_enb_id: GlobalEnbId {
                plmn,
                enb_id: EnbId::Macro(0x00201),
            },
            enb_name: Some("Phase2-eNB-1".to_string()),
            supported_tas: vec![SupportedTaItem {
                tac: 1,
                broadcast_plmns: vec![plmn],
            }],
            default_paging_drx: PagingDrx::V128,
        }
        .to_pdu(),
    )
    .await;
    let _ = S1SetupResponse::from_pdu(&recv_s1ap(&enb1).await).expect("S1SetupResponse");

    // Attach UE over S1AP/NAS and wait briefly for AttachComplete processing
    let tai = Tai::new(plmn, 1);
    let ecgi = EutranCgi {
        plmn,
        cell_id: 0x0012345,
    };
    attach_ue_over_sctp(&enb1, &sub, 10, tai, ecgi).await;
    for _ in 0..20 {
        if engine
            .get_ue(&sub.imsi)
            .is_some_and(|u| u.emm_state == mme_core::EmmState::RegisteredConnected)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. POST /api/v1/ues/:imsi/bearers (including MmeClient arp + tft fields)
    let create_bearer = http_request(
        api_addr,
        "POST",
        "/api/v1/ues/001010000000001/bearers",
        Some(&json!({
            "qci": 1,
            "arp": 1,
            "gbr_dl": 64000u64,
            "gbr_ul": 64000u64,
            "mbr_dl": 128000u64,
            "mbr_ul": 128000u64,
            "tft": { "proto": "udp" }
        })),
    )
    .await;
    assert_eq!(create_bearer.status, 200, "{}", create_bearer.text());
    assert_eq!(create_bearer.json()["data"]["ebi"], 6);
    assert_eq!(create_bearer.json()["data"]["qci"], 1);

    let erab_setup = ERabSetupRequest::from_pdu(&recv_s1ap(&enb1).await).expect("ERabSetupRequest");
    assert_eq!(erab_setup.e_rabs_to_be_setup.len(), 1);
    assert_eq!(erab_setup.e_rabs_to_be_setup[0].e_rab_id, 6);
    assert_eq!(erab_setup.e_rabs_to_be_setup[0].qos.qci, 1);

    // 2. PATCH /api/v1/ues/:imsi/bearers/:ebi
    let mod_bearer = http_request(
        api_addr,
        "PATCH",
        "/api/v1/ues/001010000000001/bearers/6",
        Some(&json!({
            "qci": 2,
            "gbr_dl": 128000u64,
            "gbr_ul": 128000u64
        })),
    )
    .await;
    assert_eq!(mod_bearer.status, 200, "{}", mod_bearer.text());
    assert_eq!(mod_bearer.json()["data"]["ebi"], 6);
    assert_eq!(mod_bearer.json()["data"]["qci"], 2);

    let erab_mod =
        ERabModifyRequest::from_pdu(&recv_s1ap(&enb1).await).expect("ERabModifyRequest");
    assert_eq!(erab_mod.e_rabs_to_be_modified.len(), 1);
    assert_eq!(erab_mod.e_rabs_to_be_modified[0].e_rab_id, 6);
    assert_eq!(erab_mod.e_rabs_to_be_modified[0].qos.qci, 2);

    // 3. DELETE /api/v1/ues/:imsi/bearers/:ebi
    let del_bearer =
        http_request(api_addr, "DELETE", "/api/v1/ues/001010000000001/bearers/6", None).await;
    assert_eq!(del_bearer.status, 200, "{}", del_bearer.text());
    assert_eq!(del_bearer.json()["data"]["ebi"], 6);

    let erab_rel =
        ERabReleaseCommand::from_pdu(&recv_s1ap(&enb1).await).expect("ERabReleaseCommand");
    assert_eq!(erab_rel.e_rabs_to_be_released.len(), 1);
    assert_eq!(erab_rel.e_rabs_to_be_released[0].e_rab_id, 6);
    assert_eq!(
        erab_rel.e_rabs_to_be_released[0].cause,
        Cause::Nas(CauseNas::NormalRelease)
    );

    // 4. POST /api/v1/ues/:imsi/modify-context (extended AMBR + 32-byte K_eNB hex)
    let key_hex = "11".repeat(32);
    let mod_ctx = http_request(
        api_addr,
        "POST",
        "/api/v1/ues/001010000000001/modify-context",
        Some(&json!({
            "ue_ambr_dl": 12_000_000_000u64,
            "ue_ambr_ul": 2_000_000_000u64,
            "security_key_hex": key_hex
        })),
    )
    .await;
    assert_eq!(mod_ctx.status, 200, "{}", mod_ctx.text());

    let ctx_mod = UeContextModificationRequest::from_pdu(&recv_s1ap(&enb1).await)
        .expect("UeContextModificationRequest");
    assert_eq!(ctx_mod.security_key, Some(SecurityKey([0x11; 32])));
    let ambr = ctx_mod.ue_ambr.expect("ue_ambr");
    assert_eq!(ambr.dl, 10_000_000_000);
    assert_eq!(ambr.extended_dl, Some(12_000_000_000));
    assert_eq!(ambr.ul, 2_000_000_000);
    assert_eq!(ambr.extended_ul, None);

    // 5. POST /api/v1/enbs/:enb_id/config-update
    let cfg_upd = http_request(api_addr, "POST", "/api/v1/enbs/0x00201/config-update", None).await;
    assert_eq!(cfg_upd.status, 200, "{}", cfg_upd.text());
    let mme_cfg_upd =
        MmeConfigurationUpdate::from_pdu(&recv_s1ap(&enb1).await).expect("MmeConfigurationUpdate");
    assert_eq!(mme_cfg_upd.mme_name.as_deref(), Some("mme-api-it"));

    // 6. POST /api/v1/enbs/:enb_id/overload (start + stop)
    let ov_start = http_request(
        api_addr,
        "POST",
        "/api/v1/enbs/0x00201/overload",
        Some(&json!({
            "active": true,
            "overload_action": "reject_rrc_cr_signalling"
        })),
    )
    .await;
    assert_eq!(ov_start.status, 200, "{}", ov_start.text());
    let ov_start_pdu = OverloadStart::from_pdu(&recv_s1ap(&enb1).await).expect("OverloadStart");
    assert_eq!(
        ov_start_pdu.overload_response,
        OverloadResponse::OverloadAction(OverloadAction::RejectRrcCrSignalling)
    );

    let ov_stop = http_request(
        api_addr,
        "POST",
        "/api/v1/enbs/0x00201/overload",
        Some(&json!({ "active": false })),
    )
    .await;
    assert_eq!(ov_stop.status, 200, "{}", ov_stop.text());
    let _ov_stop_pdu = OverloadStop::from_pdu(&recv_s1ap(&enb1).await).expect("OverloadStop");

    // 7. POST /api/v1/enbs/:enb_id/disconnect (abort=true on enb1, mode="shutdown" on enb2)
    let disc1 = http_request(
        api_addr,
        "POST",
        "/api/v1/enbs/0x00201/disconnect",
        Some(&json!({ "abort": true })),
    )
    .await;
    assert_eq!(disc1.status, 200, "{}", disc1.text());
    assert_eq!(disc1.json()["data"]["abort"], true);
    let closed1 = tokio::time::timeout(Duration::from_secs(3), enb1.recv())
        .await
        .expect("enb1 abort timeout");
    assert!(closed1.is_err(), "expected enb1 association to be aborted");

    let enb2 = UserspaceSctpClient::connect(hub.bind(enb2_addr), mme_addr, sctp_cfg)
        .await
        .expect("enb2 connect");
    send_s1ap(
        &enb2,
        0,
        &S1SetupRequest {
            global_enb_id: GlobalEnbId {
                plmn,
                enb_id: EnbId::Macro(0x00202),
            },
            enb_name: Some("Phase2-eNB-2".to_string()),
            supported_tas: vec![SupportedTaItem {
                tac: 1,
                broadcast_plmns: vec![plmn],
            }],
            default_paging_drx: PagingDrx::V128,
        }
        .to_pdu(),
    )
    .await;
    let _ = S1SetupResponse::from_pdu(&recv_s1ap(&enb2).await).expect("S1SetupResponse enb2");

    let disc2 = http_request(
        api_addr,
        "POST",
        "/api/v1/enbs/0x00202/disconnect",
        Some(&json!({ "mode": "shutdown" })),
    )
    .await;
    assert_eq!(disc2.status, 200, "{}", disc2.text());
    assert_eq!(disc2.json()["data"]["abort"], false);
    assert_eq!(disc2.json()["data"]["mode"], "shutdown");
    let closed2 = tokio::time::timeout(Duration::from_secs(3), enb2.recv())
        .await
        .expect("enb2 shutdown timeout");
    assert!(closed2.is_err(), "expected enb2 association to shut down");

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), api_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), sctp_task).await;
    gtpu.shutdown().await;
}

#[tokio::test]
async fn json_rejection_returns_structured_json_error_envelopes() {
    let tmp = TempDirGuard::new("json-reject");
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
        true,
        shutdown_rx,
    )
    .await
    .expect("spawn api server");

    // 1. Data/deserialization error (invalid hex K) -> HTTP 422 + JSON envelope
    let bad_hex = http_request(
        api_addr,
        "PUT",
        "/api/v1/subscribers/001010000000077",
        Some(&json!({
            "auth_algo": "milenage",
            "k": "zzzz_not_hex",
            "opc": "e8ed289deba952e4283b54e88e6183ca"
        })),
    )
    .await;
    assert_eq!(bad_hex.status, 422, "resp={}", bad_hex.text());
    assert!(
        bad_hex
            .headers
            .get("content-type")
            .is_some_and(|v| v.contains("application/json")),
        "expected application/json content-type, got {:?}",
        bad_hex.headers
    );
    let bad_hex_json = bad_hex.json();
    assert_eq!(bad_hex_json["code"], 422);
    assert!(
        bad_hex_json["message"]
            .as_str()
            .is_some_and(|m| m.to_ascii_lowercase().contains("invalid hex")),
        "expected message containing 'invalid hex', got: {bad_hex_json}"
    );
    assert!(bad_hex_json["data"].is_null());

    // 2. Syntax error (broken JSON) on POST /api/v1/faults -> HTTP 400 + JSON envelope
    let broken_json = http_raw_request(
        api_addr,
        "POST",
        "/api/v1/faults",
        Some("application/json"),
        b"{broken json",
    )
    .await;
    assert_eq!(broken_json.status, 400, "resp={}", broken_json.text());
    assert!(
        broken_json
            .headers
            .get("content-type")
            .is_some_and(|v| v.contains("application/json")),
        "expected application/json content-type, got {:?}",
        broken_json.headers
    );
    let broken_val = broken_json.json();
    assert_eq!(broken_val["code"], 400);
    assert!(
        broken_val["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "expected non-empty error message, got: {broken_val}"
    );
    assert!(broken_val["data"].is_null());

    // 3. Missing Content-Type: application/json -> HTTP 400 + JSON envelope
    let missing_ct = http_raw_request(
        api_addr,
        "POST",
        "/api/v1/faults",
        None,
        br#"{"id":"x","hook_point":"dl_typed_s1ap","actions":[]}"#,
    )
    .await;
    assert_eq!(missing_ct.status, 400, "resp={}", missing_ct.text());
    assert!(
        missing_ct
            .headers
            .get("content-type")
            .is_some_and(|v| v.contains("application/json")),
        "expected application/json content-type, got {:?}",
        missing_ct.headers
    );
    let missing_ct_val = missing_ct.json();
    assert_eq!(missing_ct_val["code"], 400);
    assert!(missing_ct_val["data"].is_null());

    // 4. OptionalApiJson routes also return structured JSON envelopes on syntax (400) & data (422) errors
    let opt_syntax = http_raw_request(
        api_addr,
        "POST",
        "/api/v1/ues/001010000000099/detach",
        Some("application/json"),
        b"{broken json",
    )
    .await;
    assert_eq!(opt_syntax.status, 400, "resp={}", opt_syntax.text());
    assert!(
        opt_syntax
            .headers
            .get("content-type")
            .is_some_and(|v| v.contains("application/json")),
        "unexpected headers: {:?}",
        opt_syntax.headers
    );
    assert_eq!(opt_syntax.json()["code"], 400);
    assert!(opt_syntax.json()["data"].is_null());

    let opt_data = http_request(
        api_addr,
        "POST",
        "/api/v1/ues/001010000000099/detach",
        Some(&json!({ "cause": "not_a_u8" })),
    )
    .await;
    assert_eq!(opt_data.status, 422, "resp={}", opt_data.text());
    assert!(
        opt_data
            .headers
            .get("content-type")
            .is_some_and(|v| v.contains("application/json")),
        "unexpected headers: {:?}",
        opt_data.headers
    );
    assert_eq!(opt_data.json()["code"], 422);
    assert!(opt_data.json()["data"].is_null());

    // 5. XOR subscriber upsert without `opc` succeeds cleanly
    let put_xor = http_request(
        api_addr,
        "PUT",
        "/api/v1/subscribers/001010000000088",
        Some(&json!({
            "auth_algo": "xor",
            "k": "465b5ce8b199b49faa5f0a2ee238a6bc",
            "apn": "internet",
            "ue_ambr_dl": 5_000_000_000u64,
            "ue_ambr_ul": 1_000_000_000u64,
            "allow_endc": true
        })),
    )
    .await;
    assert_eq!(put_xor.status, 200, "resp={}", put_xor.text());
    let xor_val = put_xor.json();
    assert_eq!(xor_val["code"], 0);
    assert_eq!(xor_val["data"]["auth_algo"], "xor");
    assert!(xor_val["data"]["opc"].is_null());

    // 6. Verify updated reject_endc preset in embedded app.js removes IE 203 and installs via API
    let ui_js = http_request(api_addr, "GET", "/assets/app.js", None).await;
    assert_eq!(ui_js.status, 200);
    let js_text = ui_js.text();
    assert!(js_text.contains("remove_s1ap_ie"));
    assert!(js_text.contains("ie_id: 203"));
    assert!(js_text.contains("syncSubscriberAlgoForm"));

    let install_reject_endc = http_request(
        api_addr,
        "POST",
        "/api/v1/faults",
        Some(&json!({
            "id": "preset-reject-endc-mod",
            "enabled": true,
            "priority": 100,
            "hook_point": "dl_typed_s1ap",
            "matcher": { "s1ap_procedure_code": 50 },
            "actions": [
                { "type": "remove_s1ap_ie", "ie_id": 203 },
                { "type": "replace_s1ap_cause", "cause": { "RadioNetwork": "RadioResourcesNotAvailable" } }
            ]
        })),
    )
    .await;
    assert_eq!(
        install_reject_endc.status,
        200,
        "resp={}",
        install_reject_endc.text()
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), api_handle).await;
    gtpu.shutdown().await;
}

#[tokio::test]
async fn events_history_endpoint_buffers_and_filters_without_ws_subscriber() {
    let tmp = TempDirGuard::new("events-history");
    let cfg = build_test_config(&tmp.path);
    let gtpu = Arc::new(
        GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind gtpu"),
    );
    let sub = sample_subscriber("001010000000001");
    let engine = MmeEngine::new(cfg, vec![sub.clone()], Arc::clone(&gtpu)).expect("new engine");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (api_addr, api_handle) = spawn_api_server(
        Arc::clone(&engine),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        false,
        shutdown_rx.clone(),
    )
    .await
    .expect("spawn api server");

    // Deliberately connect NO WebSocket client before eNB setup and UE attach.
    let hub = Arc::new(MemoryHub::new());
    let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36412));
    let enb_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 43001));
    let sctp_cfg = UserspaceSctpConfig::default();
    let listener =
        UserspaceSctpListener::bind(hub.bind(mme_addr), sctp_cfg.clone()).expect("listener");

    let serve_engine = Arc::clone(&engine);
    let sctp_shutdown = shutdown_rx.clone();
    let sctp_task = tokio::spawn(async move {
        let _ = serve_engine
            .serve_listener(Box::new(listener), sctp_shutdown)
            .await;
    });

    let enb = UserspaceSctpClient::connect(hub.bind(enb_addr), mme_addr, sctp_cfg)
        .await
        .expect("enb connect");
    let plmn = PlmnId::parse("001", "01").expect("plmn");
    send_s1ap(
        &enb,
        0,
        &S1SetupRequest {
            global_enb_id: GlobalEnbId {
                plmn,
                enb_id: EnbId::Macro(0x00301),
            },
            enb_name: Some("HistoryTest-eNB".to_string()),
            supported_tas: vec![SupportedTaItem {
                tac: 1,
                broadcast_plmns: vec![plmn],
            }],
            default_paging_drx: PagingDrx::V128,
        }
        .to_pdu(),
    )
    .await;
    let _ = S1SetupResponse::from_pdu(&recv_s1ap(&enb).await).expect("S1SetupResponse");

    let tai = Tai::new(plmn, 1);
    let ecgi = EutranCgi {
        plmn,
        cell_id: 0x0030101,
    };
    attach_ue_over_sctp(&enb, &sub, 10, tai, ecgi).await;
    for _ in 0..20 {
        if engine
            .get_ue(&sub.imsi)
            .is_some_and(|u| u.emm_state == mme_core::EmmState::RegisteredConnected)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. GET /api/v1/events returns historical S1Setup + Attach events in ascending seq order
    let all_resp = http_request(api_addr, "GET", "/api/v1/events", None).await;
    assert_eq!(all_resp.status, 200, "{}", all_resp.text());
    let all_json = all_resp.json();
    assert_eq!(all_json["code"], 0);
    let all_events: Vec<SignalingEvent> =
        serde_json::from_value(all_json["data"].clone()).expect("decode SignalingEvent vec");
    assert!(
        !all_events.is_empty(),
        "expected buffered historical signaling events without any WS subscriber"
    );
    assert!(
        all_events.windows(2).all(|w| w[0].seq < w[1].seq),
        "events must be returned in strictly ascending seq order"
    );
    assert!(
        all_events.iter().any(|ev| {
            ev.enb_id.as_deref() == Some("0x00301")
                && ev
                    .s1ap_procedure
                    .as_deref()
                    .is_some_and(|p| p.contains("S1Setup"))
        }),
        "expected S1Setup event in historical buffer: {all_events:?}"
    );
    assert!(
        all_events.iter().any(|ev| {
            ev.imsi.as_deref() == Some("001010000000001")
                && (ev
                    .nas_msg
                    .as_deref()
                    .is_some_and(|m| m.contains("Attach"))
                    || ev.summary.contains("Attach"))
        }),
        "expected Attach event for IMSI 001010000000001 in historical buffer: {all_events:?}"
    );

    // 2. ?since_seq=<last> returns empty until a new signaling action occurs
    let last_seq = all_events.last().expect("non-empty events").seq;
    let empty_since = http_request(
        api_addr,
        "GET",
        &format!("/api/v1/events?since_seq={last_seq}"),
        None,
    )
    .await;
    assert_eq!(empty_since.status, 200);
    let empty_events: Vec<SignalingEvent> =
        serde_json::from_value(empty_since.json()["data"].clone()).expect("decode empty vec");
    assert!(
        empty_events.is_empty(),
        "expected empty list when polling since_seq={last_seq}, got {empty_events:?}"
    );

    // Trigger a new action (MME Configuration Update) and verify only newer events appear
    let cfg_upd =
        http_request(api_addr, "POST", "/api/v1/enbs/0x00301/config-update", None).await;
    assert_eq!(cfg_upd.status, 200, "{}", cfg_upd.text());
    let _ = MmeConfigurationUpdate::from_pdu(&recv_s1ap(&enb).await)
        .expect("MmeConfigurationUpdate");

    let new_since = http_request(
        api_addr,
        "GET",
        &format!("/api/v1/events?since_seq={last_seq}"),
        None,
    )
    .await;
    assert_eq!(new_since.status, 200);
    let newer_events: Vec<SignalingEvent> =
        serde_json::from_value(new_since.json()["data"].clone()).expect("decode newer vec");
    assert!(
        !newer_events.is_empty(),
        "expected new events after MMEConfigurationUpdate"
    );
    assert!(
        newer_events.iter().all(|ev| ev.seq > last_seq),
        "all events returned for since_seq={last_seq} must have seq > {last_seq}"
    );
    assert!(
        newer_events.iter().any(|ev| {
            ev.s1ap_procedure
                .as_deref()
                .is_some_and(|p| p.contains("MMEConfigurationUpdate"))
        }),
        "expected MMEConfigurationUpdate event in incremental poll: {newer_events:?}"
    );

    // 3. ?imsi=<imsi> filters accurately (matching IMSI returns only that UE; unknown returns empty)
    let imsi_resp = http_request(
        api_addr,
        "GET",
        "/api/v1/events?imsi=001010000000001",
        None,
    )
    .await;
    assert_eq!(imsi_resp.status, 200);
    let imsi_events: Vec<SignalingEvent> =
        serde_json::from_value(imsi_resp.json()["data"].clone()).expect("decode imsi vec");
    assert!(
        !imsi_events.is_empty(),
        "expected matching events for attached IMSI"
    );
    assert!(
        imsi_events
            .iter()
            .all(|ev| ev.imsi.as_deref() == Some("001010000000001")),
        "imsi filter must exclude non-matching and eNB-only events"
    );
    assert!(
        imsi_events.len() < all_events.len(),
        "imsi filter should exclude eNB-only S1Setup events"
    );

    let other_imsi_resp = http_request(
        api_addr,
        "GET",
        "/api/v1/events?imsi=001019999999999",
        None,
    )
    .await;
    assert_eq!(other_imsi_resp.status, 200);
    let other_imsi_events: Vec<SignalingEvent> =
        serde_json::from_value(other_imsi_resp.json()["data"].clone())
            .expect("decode unknown imsi vec");
    assert!(other_imsi_events.is_empty());

    // 4. ?enb_id & ?limit & ?topics reuse EventFilter and keep the latest N in ascending seq order
    let limited_resp = http_request(
        api_addr,
        "GET",
        "/api/v1/events?enb_id=0X00301&topics=s1ap&limit=2",
        None,
    )
    .await;
    assert_eq!(limited_resp.status, 200);
    let limited_events: Vec<SignalingEvent> =
        serde_json::from_value(limited_resp.json()["data"].clone()).expect("decode limited vec");
    assert_eq!(limited_events.len(), 2);
    assert!(limited_events[0].seq < limited_events[1].seq);
    assert!(limited_events.iter().all(|ev| {
        ev.enb_id
            .as_deref()
            .is_some_and(|id| id.eq_ignore_ascii_case("0x00301"))
            && ev.topic.eq_ignore_ascii_case("s1ap")
    }));

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), api_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), sctp_task).await;
    gtpu.shutdown().await;
}

#[tokio::test]
async fn enriched_traffic_flows_rest_and_ws_metadata_and_live_rate_update() {
    let tmp = TempDirGuard::new("flow-meta");
    let cfg = build_test_config(&tmp.path);
    let gtpu = Arc::new(
        GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind gtpu"),
    );
    let sub = sample_subscriber("001010000000001");
    let engine = MmeEngine::new(cfg, vec![sub.clone()], Arc::clone(&gtpu)).expect("new engine");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (api_addr, api_handle) = spawn_api_server(
        Arc::clone(&engine),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        false,
        shutdown_rx.clone(),
    )
    .await
    .expect("spawn api server");

    let hub = Arc::new(MemoryHub::new());
    let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36412));
    let enb_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 44001));
    let sctp_cfg = UserspaceSctpConfig::default();
    let listener =
        UserspaceSctpListener::bind(hub.bind(mme_addr), sctp_cfg.clone()).expect("listener");

    let serve_engine = Arc::clone(&engine);
    let sctp_shutdown = shutdown_rx.clone();
    let sctp_task = tokio::spawn(async move {
        let _ = serve_engine
            .serve_listener(Box::new(listener), sctp_shutdown)
            .await;
    });

    // Connect eNB with explicit enb_name and attach UE so full UE/eNB/bearer context exists
    let enb = UserspaceSctpClient::connect(hub.bind(enb_addr), mme_addr, sctp_cfg)
        .await
        .expect("enb connect");
    let plmn = PlmnId::parse("001", "01").expect("plmn");
    send_s1ap(
        &enb,
        0,
        &S1SetupRequest {
            global_enb_id: GlobalEnbId {
                plmn,
                enb_id: EnbId::Macro(0x00401),
            },
            enb_name: Some("FlowMeta-eNB".to_string()),
            supported_tas: vec![SupportedTaItem {
                tac: 1,
                broadcast_plmns: vec![plmn],
            }],
            default_paging_drx: PagingDrx::V128,
        }
        .to_pdu(),
    )
    .await;
    let _ = S1SetupResponse::from_pdu(&recv_s1ap(&enb).await).expect("S1SetupResponse");

    let tai = Tai::new(plmn, 1);
    let ecgi = EutranCgi {
        plmn,
        cell_id: 0x0040101,
    };
    attach_ue_over_sctp(&enb, &sub, 10, tai, ecgi).await;
    let mut ue_summary = None;
    for _ in 0..40 {
        if let Some(u) = engine.get_ue(&sub.imsi) {
            if u.emm_state == mme_core::EmmState::RegisteredConnected && !u.bearers.is_empty() {
                ue_summary = Some(u);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let ue = ue_summary.expect("UE must reach RegisteredConnected with default bearer");
    let expected_ue_ip = ue.ue_ip.expect("UE IP assigned").to_string();
    let expected_ul_teid = ue.bearers[0].ul_teid.value();

    // Start a traffic flow targeting the attached UE
    let start_resp = http_request(
        api_addr,
        "POST",
        "/api/v1/traffic/flows",
        Some(&json!({
            "imsi": "001010000000001",
            "protocol": "Udp",
            "payload_size": 256,
            "rate_mode": { "Cbr": { "bps": 1_000_000 } },
            "echo_loopback": true
        })),
    )
    .await;
    assert_eq!(start_resp.status, 200, "{}", start_resp.text());
    let flow_id = start_resp.json()["data"]["flow_id"]
        .as_u64()
        .expect("flow_id") as u32;

    let assert_enriched_flow = |flow: &Value, expected_bps: u64| {
        // 100% backward compatibility: all 12 FlowStatsSnapshot fields present at top level
        for field in [
            "flow_id",
            "tx_packets",
            "tx_bytes",
            "rx_packets",
            "rx_bytes",
            "lost_packets",
            "out_of_order_packets",
            "duplicate_packets",
            "dl_bps",
            "ul_bps",
            "avg_rtt_us",
            "tunnel_switches",
        ] {
            assert!(
                flow.get(field).is_some(),
                "missing top-level FlowStatsSnapshot field '{field}' in {flow}"
            );
        }
        let compat_stats: mme_gtpu::FlowStatsSnapshot =
            serde_json::from_value(flow.clone()).expect("must deserialize into FlowStatsSnapshot");
        assert_eq!(compat_stats.flow_id, flow_id);

        // Enriched flow config & UE/eNB/bearer correlation fields
        assert_eq!(flow["target_ul_teid"], expected_ul_teid);
        assert_eq!(flow["protocol"], "Udp");
        assert_eq!(flow["rate_mode"]["Cbr"]["bps"], expected_bps);
        assert_eq!(flow["payload_size"], 256);
        assert_eq!(flow["echo_loopback"], true);
        assert_eq!(flow["imsi"], "001010000000001");
        assert_eq!(flow["ue_ip"], expected_ue_ip);
        assert_eq!(flow["enb_id"], "0x00401");
        assert_eq!(flow["enb_name"], "FlowMeta-eNB");
        assert_eq!(flow["ebi"], 5);
        assert_eq!(flow["qci"], 9);
        assert_eq!(flow["is_endc_sgnb"], false);
    };

    // 1. Verify GET /api/v1/traffic/flows returns full enriched metadata
    let rest_before = http_request(api_addr, "GET", "/api/v1/traffic/flows", None).await;
    assert_eq!(rest_before.status, 200);
    let rest_before_json = rest_before.json();
    let rest_flows = rest_before_json["data"].as_array().expect("flows array");
    assert_eq!(rest_flows.len(), 1);
    assert_enriched_flow(&rest_flows[0], 1_000_000);

    // 2. Connect WS subscribed to traffic topic and verify first snapshot includes full enriched metadata
    let mut ws = MiniWsClient::connect(api_addr, "/api/v1/ws/events?topics=traffic").await;
    let first_ws_text = tokio::time::timeout(Duration::from_secs(3), ws.next_text_message())
        .await
        .expect("ws traffic snapshot timeout");
    let first_ws_val: Value = serde_json::from_str(&first_ws_text).expect("valid ws json");
    assert_eq!(first_ws_val["topic"], "traffic");
    let ws_flows = first_ws_val["flows"].as_array().expect("ws flows array");
    assert_eq!(ws_flows.len(), 1);
    assert_enriched_flow(&ws_flows[0], 1_000_000);

    // 3. PATCH /api/v1/traffic/flows/:id via rate_mbps and verify both REST and WS reflect updated rate_mode
    let patch_resp = http_request(
        api_addr,
        "PATCH",
        &format!("/api/v1/traffic/flows/{flow_id}"),
        Some(&json!({ "rate_mbps": 7.5 })),
    )
    .await;
    assert_eq!(patch_resp.status, 200, "{}", patch_resp.text());
    assert_eq!(patch_resp.json()["data"]["rate_mode"]["Cbr"]["bps"], 7_500_000);

    let rest_after = http_request(api_addr, "GET", "/api/v1/traffic/flows", None).await;
    assert_eq!(rest_after.status, 200);
    let rest_after_json = rest_after.json();
    let rest_after_flows = rest_after_json["data"].as_array().expect("flows array");
    assert_eq!(rest_after_flows.len(), 1);
    assert_enriched_flow(&rest_after_flows[0], 7_500_000);

    let mut saw_updated_ws = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(text) = tokio::time::timeout(remaining, ws.next_text_message()).await {
            let val: Value = serde_json::from_str(&text).expect("valid ws json");
            if val["topic"] == "traffic" {
                let flows = val["flows"].as_array().expect("ws flows array");
                if flows.len() == 1 && flows[0]["rate_mode"]["Cbr"]["bps"] == 7_500_000 {
                    assert_enriched_flow(&flows[0], 7_500_000);
                    saw_updated_ws = true;
                    break;
                }
            }
        }
    }
    assert!(
        saw_updated_ws,
        "expected WS topic=traffic message to reflect updated rate_mode 7_500_000 bps"
    );

    let stop_resp = http_request(
        api_addr,
        "DELETE",
        &format!("/api/v1/traffic/flows/{flow_id}"),
        None,
    )
    .await;
    assert_eq!(stop_resp.status, 200);
    assert_eq!(stop_resp.json()["data"]["flow_id"], flow_id);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), api_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), sctp_task).await;
    gtpu.shutdown().await;
}
