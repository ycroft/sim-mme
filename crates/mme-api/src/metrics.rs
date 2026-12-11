//! Prometheus text exposition format (0.0.4) `/metrics` renderer.

use std::fmt::Write as _;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use mme_core::{EmmState, EnbState, MmeEngine};

use crate::routes::AppState;

/// Standard Prometheus text exposition media type (version 0.0.4).
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Escapes Prometheus label values per exposition format rules.
fn escape_label(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Renders a point-in-time Prometheus 0.0.4 metrics payload from `engine`.
pub fn render_prometheus_metrics(engine: &MmeEngine) -> String {
    let mut out = String::with_capacity(2048);

    // 1. Connected eNBs
    let enbs = engine.list_enbs();
    let active_enbs = enbs
        .iter()
        .filter(|e| e.state != EnbState::Disconnected)
        .count();
    let _ = writeln!(
        out,
        "# HELP mme_enb_connected Number of currently connected/operational eNBs."
    );
    let _ = writeln!(out, "# TYPE mme_enb_connected gauge");
    let _ = writeln!(out, "mme_enb_connected {active_enbs}");

    // 2. Active UEs per EMM/EN-DC state
    let ues = engine.list_ues();
    let mut connected = 0usize;
    let mut idle = 0usize;
    let mut endc = 0usize;
    let mut auth_pending = 0usize;
    let mut sec_pending = 0usize;
    let mut registered_init = 0usize;
    let mut deregistered = 0usize;

    for ue in &ues {
        match ue.emm_state {
            EmmState::RegisteredConnected => connected += 1,
            EmmState::RegisteredIdle => idle += 1,
            EmmState::AuthPending => auth_pending += 1,
            EmmState::SecurityModePending => sec_pending += 1,
            EmmState::RegisteredInit => registered_init += 1,
            EmmState::Deregistered => deregistered += 1,
        }
        if ue.bearers.iter().any(|b| b.is_endc_sgnb) {
            endc += 1;
        }
    }

    let _ = writeln!(
        out,
        "# HELP mme_ue_active Number of tracked UE contexts by EMM/EN-DC state."
    );
    let _ = writeln!(out, "# TYPE mme_ue_active gauge");
    let _ = writeln!(out, "mme_ue_active{{state=\"connected\"}} {connected}");
    let _ = writeln!(out, "mme_ue_active{{state=\"idle\"}} {idle}");
    let _ = writeln!(out, "mme_ue_active{{state=\"endc\"}} {endc}");
    let _ = writeln!(out, "mme_ue_active{{state=\"auth_pending\"}} {auth_pending}");
    let _ = writeln!(
        out,
        "mme_ue_active{{state=\"security_mode_pending\"}} {sec_pending}"
    );
    let _ = writeln!(
        out,
        "mme_ue_active{{state=\"registered_init\"}} {registered_init}"
    );
    let _ = writeln!(out, "mme_ue_active{{state=\"deregistered\"}} {deregistered}");

    // 3. Fault injection rules & hits
    let rules = engine.faults().list_rules();
    let active_rules = rules.iter().filter(|r| r.rule.enabled).count();
    let _ = writeln!(
        out,
        "# HELP mme_fault_rules_active Number of currently enabled fault injection rules."
    );
    let _ = writeln!(out, "# TYPE mme_fault_rules_active gauge");
    let _ = writeln!(out, "mme_fault_rules_active {active_rules}");

    if !rules.is_empty() {
        let _ = writeln!(
            out,
            "# HELP mme_fault_hits_total Total applied hits per fault injection rule."
        );
        let _ = writeln!(out, "# TYPE mme_fault_hits_total counter");
        for status in &rules {
            let escaped = escape_label(&status.rule.id);
            let _ = writeln!(
                out,
                "mme_fault_hits_total{{rule_id=\"{escaped}\"}} {}",
                status.applied_hits
            );
        }
    }

    // 4. S1-U GTP-U tunnels, bytes, and packets
    let tunnels = engine.gtpu().tunnels().list_tunnels();
    let mut ul_bytes: u64 = 0;
    let mut dl_bytes: u64 = 0;
    let mut ul_packets: u64 = 0;
    let mut dl_packets: u64 = 0;
    for tunnel in &tunnels {
        let snap = tunnel.counters.snapshot();
        ul_bytes = ul_bytes.saturating_add(snap.ul_bytes);
        dl_bytes = dl_bytes.saturating_add(snap.dl_bytes);
        ul_packets = ul_packets.saturating_add(snap.ul_packets);
        dl_packets = dl_packets.saturating_add(snap.dl_packets);
    }

    let _ = writeln!(
        out,
        "# HELP mme_gtpu_tunnels_active Number of active S1-U GTPv1-U bearer tunnels."
    );
    let _ = writeln!(out, "# TYPE mme_gtpu_tunnels_active gauge");
    let _ = writeln!(out, "mme_gtpu_tunnels_active {}", tunnels.len());

    let _ = writeln!(
        out,
        "# HELP mme_gtpu_bytes_total Total S1-U GTPv1-U payload bytes by direction."
    );
    let _ = writeln!(out, "# TYPE mme_gtpu_bytes_total counter");
    let _ = writeln!(out, "mme_gtpu_bytes_total{{direction=\"ul\"}} {ul_bytes}");
    let _ = writeln!(out, "mme_gtpu_bytes_total{{direction=\"dl\"}} {dl_bytes}");

    let _ = writeln!(
        out,
        "# HELP mme_gtpu_packets_total Total S1-U GTPv1-U G-PDU packets by direction."
    );
    let _ = writeln!(out, "# TYPE mme_gtpu_packets_total counter");
    let _ = writeln!(
        out,
        "mme_gtpu_packets_total{{direction=\"ul\"}} {ul_packets}"
    );
    let _ = writeln!(
        out,
        "mme_gtpu_packets_total{{direction=\"dl\"}} {dl_packets}"
    );

    // 5. Built-in traffic generator flows
    let flows = engine.gtpu().list_flows();
    let _ = writeln!(
        out,
        "# HELP mme_traffic_flows_active Number of registered S1-U traffic generator flows."
    );
    let _ = writeln!(out, "# TYPE mme_traffic_flows_active gauge");
    let _ = writeln!(out, "mme_traffic_flows_active {}", flows.len());

    // 6. Active PCAPNG capture sessions
    let pcap_sessions = engine.pcap().active_sessions().len();
    let _ = writeln!(
        out,
        "# HELP mme_pcap_active_sessions Number of currently recording PCAPNG sessions."
    );
    let _ = writeln!(out, "# TYPE mme_pcap_active_sessions gauge");
    let _ = writeln!(out, "mme_pcap_active_sessions {pcap_sessions}");

    out
}

/// `GET /metrics` — Prometheus metrics scrape handler.
pub async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    let body = render_prometheus_metrics(&state.engine);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
        body,
    )
}
