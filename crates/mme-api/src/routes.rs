//! Complete HTTP REST API (`/api/v1/*`), Prometheus `/metrics`, WebSocket `/api/v1/ws/events`,
//! and embedded Web Console router (`build_router`).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use mme_common::{
    AuthAlgorithm, CipheringAlgorithm, Ebi, Imsi, IntegrityAlgorithm, MmeConfig, Qci,
    SecurityConfig, SubscriberRecord, Teid,
};
use mme_core::engine::RECENT_EVENTS_CAPACITY;
use mme_core::{EmmState, EnbState, EnbSummary, MmeEngine, SignalingEvent, UeSummary};
use mme_fault::{FaultRule, FaultRuleStatus};
use mme_gtpu::{FlowStatsSnapshot, RateMode, TrafficFlowConfig, TrafficProtocol};
use mme_nas::EmmCause;
use mme_pcap::{PcapGtpuMode, PcapSessionInfo, PcapStats};
use mme_s1ap::ies::{MAX_BIT_RATE, MAX_EXTENDED_BIT_RATE};
use mme_s1ap::{Cause, CauseNas, CauseRadioNetwork, OverloadAction, UeAggregateMaximumBitrate};
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ApiJson, ApiResponse, ApiResult, OptionalApiJson};
use crate::metrics::metrics_handler;
use crate::ws::{ws_events_handler, EventFilter, WsEventsQuery};

const WEB_INDEX_HTML: &str = include_str!("../../../web/index.html");
const WEB_I18N_JS: &str = include_str!("../../../web/i18n.js");
const WEB_APP_JS: &str = include_str!("../../../web/app.js");
const WEB_STYLE_CSS: &str = include_str!("../../../web/style.css");

/// Shared Axum router state holding the live [`MmeEngine`] and server uptime clock.
#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<MmeEngine>,
    pub started_at: Instant,
    pub next_flow_id: Arc<AtomicU32>,
}

impl AppState {
    /// Creates a fresh [`AppState`] wrapping `engine`.
    pub fn new(engine: Arc<MmeEngine>) -> Self {
        Self {
            engine,
            started_at: Instant::now(),
            next_flow_id: Arc::new(AtomicU32::new(1)),
        }
    }
}

/// Builds the complete `axum::Router` exposing `/api/v1/*`, `/metrics`, and optional Web UI.
pub fn build_router(engine: Arc<MmeEngine>, enable_web_ui: bool) -> Router {
    let state = AppState::new(engine);

    let mut router = Router::new()
        // System & Config
        .route("/api/v1/health", get(get_health))
        .route("/api/v1/config", get(get_config))
        .route("/api/v1/config/security", patch(patch_security_config))
        // Local HSS Subscribers
        .route("/api/v1/subscribers", get(list_subscribers))
        .route(
            "/api/v1/subscribers/:imsi",
            put(upsert_subscriber).delete(delete_subscriber),
        )
        // eNBs
        .route("/api/v1/enbs", get(list_enbs))
        .route("/api/v1/enbs/:enb_id/reset", post(reset_enb))
        .route("/api/v1/enbs/:enb_id/disconnect", post(disconnect_enb))
        .route(
            "/api/v1/enbs/:enb_id/config-update",
            post(trigger_enb_config_update),
        )
        .route("/api/v1/enbs/:enb_id/overload", post(trigger_enb_overload))
        // UEs & Active Signaling
        .route("/api/v1/ues", get(list_ues))
        .route("/api/v1/ues/:imsi", get(get_ue))
        .route("/api/v1/ues/:imsi/paging", post(trigger_ue_paging))
        .route("/api/v1/ues/:imsi/detach", post(trigger_ue_detach))
        .route(
            "/api/v1/ues/:imsi/release-context",
            post(trigger_ue_release_context),
        )
        .route("/api/v1/ues/:imsi/bearers", post(create_dedicated_bearer))
        .route(
            "/api/v1/ues/:imsi/bearers/:ebi",
            patch(modify_ue_bearer).delete(release_ue_bearer),
        )
        .route(
            "/api/v1/ues/:imsi/modify-context",
            post(trigger_ue_modify_context),
        )
        // Fault Injection Rules
        .route(
            "/api/v1/faults",
            get(list_faults).post(upsert_fault).delete(clear_faults),
        )
        .route(
            "/api/v1/faults/:rule_id",
            patch(patch_fault).delete(delete_fault),
        )
        // S1-U Traffic Flows
        .route(
            "/api/v1/traffic/flows",
            get(list_traffic_flows).post(start_traffic_flow),
        )
        .route(
            "/api/v1/traffic/flows/:flow_id",
            patch(update_traffic_flow).delete(stop_traffic_flow),
        )
        // PCAPNG Sessions
        .route(
            "/api/v1/pcap/sessions",
            get(list_pcap_sessions).post(start_pcap_session),
        )
        .route("/api/v1/pcap/sessions/:id/stop", post(stop_pcap_session))
        .route(
            "/api/v1/pcap/sessions/:id/download",
            get(download_pcap_session),
        )
        // Signaling Event History & WebSocket Event Stream
        .route("/api/v1/events", get(list_events))
        .route("/api/v1/ws/events", get(ws_events_handler))
        // Prometheus Metrics
        .route("/metrics", get(metrics_handler));

    if enable_web_ui {
        router = router
            .route("/", get(serve_web_index))
            .route("/assets/i18n.js", get(serve_web_i18n_js))
            .route("/assets/app.js", get(serve_web_js))
            .route("/assets/style.css", get(serve_web_css));
    }

    router.with_state(state)
}

// ============================================================================
// System & Configuration Handlers
// ============================================================================

/// Response payload for `GET /api/v1/health`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub sctp_backend: String,
    pub uptime_sec: u64,
    pub active_enbs: usize,
    pub active_ues: usize,
}

async fn get_health(State(state): State<AppState>) -> Json<ApiResponse<HealthResponse>> {
    let cfg = state.engine.config();
    let active_enbs = state
        .engine
        .list_enbs()
        .into_iter()
        .filter(|e| e.state != EnbState::Disconnected)
        .count();
    let active_ues = state
        .engine
        .list_ues()
        .into_iter()
        .filter(|u| u.emm_state != EmmState::Deregistered)
        .count();

    ApiResponse::ok(HealthResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        sctp_backend: cfg.s1_mme.sctp_backend.to_string(),
        uptime_sec: state.started_at.elapsed().as_secs(),
        active_enbs,
        active_ues,
    })
}

async fn get_config(State(state): State<AppState>) -> Json<ApiResponse<MmeConfig>> {
    ApiResponse::ok(state.engine.config())
}

/// Request payload for `PATCH /api/v1/config/security`.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateSecurityRequest {
    pub ciphering_order: Vec<CipheringAlgorithm>,
    pub integrity_order: Vec<IntegrityAlgorithm>,
}

async fn patch_security_config(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<UpdateSecurityRequest>,
) -> ApiResult<Json<ApiResponse<SecurityConfig>>> {
    state
        .engine
        .update_security_order(req.ciphering_order, req.integrity_order)?;
    Ok(ApiResponse::ok(state.engine.config().security))
}

// ============================================================================
// Local HSS Subscriber Handlers
// ============================================================================

#[derive(Debug, Default, Deserialize)]
struct SubscriberQuery {
    #[serde(default)]
    imsi: Option<String>,
}

async fn list_subscribers(
    State(state): State<AppState>,
    Query(query): Query<SubscriberQuery>,
) -> Json<ApiResponse<Vec<SubscriberRecord>>> {
    let mut subs = state.engine.hss().list();
    if let Some(filter) = query.imsi.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        subs.retain(|s| s.imsi.as_str().contains(&filter));
    }
    ApiResponse::ok(subs)
}

/// Flexible subscriber upsert payload accepting either byte arrays (`SubscriberRecord` wire JSON)
/// or hex strings for `k`, `opc`, `op`, and `amf`.
#[derive(Debug, Deserialize)]
pub struct SubscriberUpsertRequest {
    #[serde(default)]
    pub imsi: Option<String>,
    #[serde(default = "default_auth_algo")]
    pub auth_algo: AuthAlgorithm,
    #[serde(deserialize_with = "deserialize_fixed_bytes_16")]
    pub k: [u8; 16],
    #[serde(default, deserialize_with = "deserialize_opt_fixed_bytes_16")]
    pub opc: Option<[u8; 16]>,
    #[serde(default, deserialize_with = "deserialize_opt_fixed_bytes_16")]
    pub op: Option<[u8; 16]>,
    #[serde(
        default = "default_amf",
        deserialize_with = "deserialize_fixed_bytes_2"
    )]
    pub amf: [u8; 2],
    #[serde(default)]
    pub sqn: u64,
    #[serde(default = "default_apn")]
    pub apn: String,
    #[serde(default = "default_qci")]
    pub default_qci: Qci,
    #[serde(default = "default_ambr_dl")]
    pub ue_ambr_dl: u64,
    #[serde(default = "default_ambr_ul")]
    pub ue_ambr_ul: u64,
    #[serde(default = "default_true")]
    pub allow_endc: bool,
}

const fn default_auth_algo() -> AuthAlgorithm {
    AuthAlgorithm::Milenage
}
const fn default_amf() -> [u8; 2] {
    [0x80, 0x00]
}
fn default_apn() -> String {
    "internet".to_string()
}
const fn default_qci() -> Qci {
    Qci::DEFAULT_INTERNET
}
const fn default_ambr_dl() -> u64 {
    1_000_000_000
}
const fn default_ambr_ul() -> u64 {
    500_000_000
}
const fn default_true() -> bool {
    true
}

async fn upsert_subscriber(
    State(state): State<AppState>,
    Path(imsi_path): Path<String>,
    ApiJson(req): ApiJson<SubscriberUpsertRequest>,
) -> ApiResult<Json<ApiResponse<SubscriberRecord>>> {
    let path_imsi = Imsi::new(&imsi_path)?;
    if let Some(ref body_imsi) = req.imsi {
        if body_imsi.trim() != path_imsi.as_str() {
            return Err(ApiError::BadRequest(format!(
                "body IMSI '{body_imsi}' does not match path IMSI '{path_imsi}'"
            )));
        }
    }

    let record = SubscriberRecord {
        imsi: path_imsi.clone(),
        auth_algo: req.auth_algo,
        k: req.k,
        opc: req.opc,
        op: req.op,
        amf: req.amf,
        sqn: req.sqn,
        apn: req.apn,
        default_qci: req.default_qci,
        ue_ambr_dl: req.ue_ambr_dl,
        ue_ambr_ul: req.ue_ambr_ul,
        allow_endc: req.allow_endc,
    };

    state.engine.hss().upsert(record)?;
    let stored = state.engine.hss().get(&path_imsi).ok_or_else(|| {
        ApiError::Internal(format!(
            "subscriber '{path_imsi}' missing immediately after upsert"
        ))
    })?;
    Ok(ApiResponse::ok(stored))
}

async fn delete_subscriber(
    State(state): State<AppState>,
    Path(imsi_path): Path<String>,
) -> ApiResult<Json<ApiResponse<SubscriberRecord>>> {
    let imsi = Imsi::new(&imsi_path)?;
    let removed = state
        .engine
        .hss()
        .remove(&imsi)
        .ok_or_else(|| ApiError::NotFound(format!("subscriber '{imsi}' not found")))?;
    Ok(ApiResponse::ok(removed))
}

// ============================================================================
// eNB Handlers
// ============================================================================

async fn list_enbs(State(state): State<AppState>) -> Json<ApiResponse<Vec<EnbSummary>>> {
    ApiResponse::ok(state.engine.list_enbs())
}

#[derive(Debug, Serialize)]
struct EnbActionResponse {
    enb_id: String,
    action: &'static str,
}

async fn reset_enb(
    State(state): State<AppState>,
    Path(enb_id): Path<String>,
) -> ApiResult<Json<ApiResponse<EnbActionResponse>>> {
    state.engine.trigger_enb_reset(&enb_id).await?;
    Ok(ApiResponse::ok(EnbActionResponse {
        enb_id,
        action: "reset_sent",
    }))
}

/// Optional request body for `POST /api/v1/enbs/:enb_id/disconnect`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct DisconnectEnbRequest {
    /// If `true` (default), forcefully sends SCTP `ABORT`; if `false`, performs a graceful `SHUTDOWN`.
    #[serde(default)]
    pub abort: Option<bool>,
    /// Optional mode alias (`"abort"` vs `"shutdown"` / `"graceful"`) matching `MmeClient.disconnect_enb`.
    #[serde(default)]
    pub mode: Option<String>,
    /// Optional SCTP abort cause hex (accepted for forward compatibility).
    #[serde(default)]
    pub cause_hex: Option<String>,
}

#[derive(Debug, Serialize)]
struct DisconnectEnbResponse {
    enb_id: String,
    abort: bool,
    mode: &'static str,
    action: &'static str,
}

async fn disconnect_enb(
    State(state): State<AppState>,
    Path(enb_id): Path<String>,
    OptionalApiJson(req): OptionalApiJson<DisconnectEnbRequest>,
) -> ApiResult<Json<ApiResponse<DisconnectEnbResponse>>> {
    let req = req.unwrap_or_default();
    let abort = match req.abort {
        Some(v) => v,
        None => match req
            .mode
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("abort") => true,
            Some("shutdown") | Some("graceful") => false,
            Some(other) => {
                return Err(ApiError::BadRequest(format!(
                    "unsupported disconnect mode '{other}' (expected 'abort' or 'shutdown')"
                )));
            }
        },
    };
    state.engine.disconnect_enb(&enb_id, abort).await?;
    Ok(ApiResponse::ok(DisconnectEnbResponse {
        enb_id,
        abort,
        mode: if abort { "abort" } else { "shutdown" },
        action: if abort { "aborted" } else { "shutdown_sent" },
    }))
}

async fn trigger_enb_config_update(
    State(state): State<AppState>,
    Path(enb_id): Path<String>,
) -> ApiResult<Json<ApiResponse<EnbActionResponse>>> {
    state
        .engine
        .trigger_mme_configuration_update(&enb_id)
        .await?;
    Ok(ApiResponse::ok(EnbActionResponse {
        enb_id,
        action: "config_update_sent",
    }))
}

/// Request body for `POST /api/v1/enbs/:enb_id/overload`.
#[derive(Debug, Clone, Deserialize)]
pub struct OverloadEnbRequest {
    /// When `true`, sends S1AP `OverloadStart`; when `false`, sends S1AP `OverloadStop`.
    pub active: bool,
    /// Optional TS 36.413 `OverloadAction` snake_case identifier (used when `active == true`).
    #[serde(default)]
    pub overload_action: Option<String>,
}

#[derive(Debug, Serialize)]
struct OverloadEnbResponse {
    enb_id: String,
    active: bool,
    action: &'static str,
}

fn parse_overload_action(raw: &str) -> ApiResult<OverloadAction> {
    let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
    match normalized.as_str() {
        "reject_rrc_cr_non_emergency_mo_dt" => Ok(OverloadAction::RejectRrcCrNonEmergencyMoDt),
        "reject_rrc_cr_signalling" => Ok(OverloadAction::RejectRrcCrSignalling),
        "permit_emergency_sessions_and_mobile_terminated_services_only" => {
            Ok(OverloadAction::PermitEmergencySessionsAndMobileTerminatedServicesOnly)
        }
        "permit_high_priority_sessions_and_mobile_terminated_services_only" => {
            Ok(OverloadAction::PermitHighPrioritySessionsAndMobileTerminatedServicesOnly)
        }
        "reject_delay_tolerant_access" => Ok(OverloadAction::RejectDelayTolerantAccess),
        other => Err(ApiError::BadRequest(format!(
            "unsupported overload_action '{other}'"
        ))),
    }
}

async fn trigger_enb_overload(
    State(state): State<AppState>,
    Path(enb_id): Path<String>,
    ApiJson(req): ApiJson<OverloadEnbRequest>,
) -> ApiResult<Json<ApiResponse<OverloadEnbResponse>>> {
    if req.active {
        let action = match req.overload_action.as_deref() {
            Some(raw) if !raw.trim().is_empty() => parse_overload_action(raw)?,
            _ => OverloadAction::RejectRrcCrNonEmergencyMoDt,
        };
        state.engine.trigger_overload_start(&enb_id, action).await?;
        Ok(ApiResponse::ok(OverloadEnbResponse {
            enb_id,
            active: true,
            action: "overload_start_sent",
        }))
    } else {
        state.engine.trigger_overload_stop(&enb_id).await?;
        Ok(ApiResponse::ok(OverloadEnbResponse {
            enb_id,
            active: false,
            action: "overload_stop_sent",
        }))
    }
}

// ============================================================================
// UE & Active Signaling Handlers
// ============================================================================

async fn list_ues(State(state): State<AppState>) -> Json<ApiResponse<Vec<UeSummary>>> {
    ApiResponse::ok(state.engine.list_ues())
}

async fn get_ue(
    State(state): State<AppState>,
    Path(imsi_path): Path<String>,
) -> ApiResult<Json<ApiResponse<UeSummary>>> {
    let imsi = Imsi::new(&imsi_path)?;
    let ue = state
        .engine
        .get_ue(&imsi)
        .ok_or_else(|| ApiError::NotFound(format!("UE '{imsi}' not found")))?;
    Ok(ApiResponse::ok(ue))
}

#[derive(Debug, Serialize)]
struct UeActionResponse {
    imsi: String,
    action: &'static str,
}

async fn trigger_ue_paging(
    State(state): State<AppState>,
    Path(imsi_path): Path<String>,
) -> ApiResult<Json<ApiResponse<UeActionResponse>>> {
    let imsi = Imsi::new(&imsi_path)?;
    state.engine.trigger_paging(&imsi).await?;
    Ok(ApiResponse::ok(UeActionResponse {
        imsi: imsi.to_string(),
        action: "paging_sent",
    }))
}

/// Optional request body for `POST /api/v1/ues/:imsi/detach`.
#[derive(Debug, Default, Deserialize)]
pub struct DetachUeRequest {
    /// Optional numeric 3GPP TS 24.301 EMM Cause code.
    #[serde(default)]
    pub cause: Option<u8>,
}

async fn trigger_ue_detach(
    State(state): State<AppState>,
    Path(imsi_path): Path<String>,
    OptionalApiJson(req): OptionalApiJson<DetachUeRequest>,
) -> ApiResult<Json<ApiResponse<UeActionResponse>>> {
    let imsi = Imsi::new(&imsi_path)?;
    let req = req.unwrap_or_default();
    state
        .engine
        .trigger_mt_detach(&imsi, req.cause.map(EmmCause))
        .await?;
    Ok(ApiResponse::ok(UeActionResponse {
        imsi: imsi.to_string(),
        action: "detach_sent",
    }))
}

/// Optional request body for `POST /api/v1/ues/:imsi/release-context`.
#[derive(Debug, Default, Deserialize)]
pub struct ReleaseContextRequest {
    /// Optional 3GPP TS 36.413 S1AP Cause (defaults to `RadioNetwork::UserInactivity`).
    #[serde(default)]
    pub cause: Option<Cause>,
}

async fn trigger_ue_release_context(
    State(state): State<AppState>,
    Path(imsi_path): Path<String>,
    OptionalApiJson(req): OptionalApiJson<ReleaseContextRequest>,
) -> ApiResult<Json<ApiResponse<UeActionResponse>>> {
    let imsi = Imsi::new(&imsi_path)?;
    let req = req.unwrap_or_default();
    let cause = req
        .cause
        .unwrap_or(Cause::RadioNetwork(CauseRadioNetwork::UserInactivity));
    state
        .engine
        .trigger_ue_context_release(&imsi, cause)
        .await?;
    Ok(ApiResponse::ok(UeActionResponse {
        imsi: imsi.to_string(),
        action: "release_context_sent",
    }))
}

/// Request body for `POST /api/v1/ues/:imsi/bearers`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateDedicatedBearerRequest {
    pub qci: u8,
    #[serde(default)]
    pub gbr_dl: Option<u64>,
    #[serde(default)]
    pub gbr_ul: Option<u64>,
    #[serde(default)]
    pub mbr_dl: Option<u64>,
    #[serde(default)]
    pub mbr_ul: Option<u64>,
    #[serde(default, alias = "arp")]
    pub arp_priority: Option<u8>,
    #[serde(default)]
    pub tft: Option<serde_json::Value>,
}

/// Response body for `POST /api/v1/ues/:imsi/bearers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedicatedBearerResponse {
    pub ebi: u8,
    pub qci: u8,
}

async fn create_dedicated_bearer(
    State(state): State<AppState>,
    Path(imsi_path): Path<String>,
    ApiJson(req): ApiJson<CreateDedicatedBearerRequest>,
) -> ApiResult<Json<ApiResponse<DedicatedBearerResponse>>> {
    let imsi = Imsi::new(&imsi_path)?;
    let qci = Qci::new(req.qci)?;
    let ebi = state
        .engine
        .trigger_dedicated_bearer_setup(
            &imsi,
            qci,
            req.gbr_dl,
            req.gbr_ul,
            req.mbr_dl,
            req.mbr_ul,
        )
        .await?;
    Ok(ApiResponse::ok(DedicatedBearerResponse {
        ebi: ebi.value(),
        qci: qci.value(),
    }))
}

/// Request body for `PATCH /api/v1/ues/:imsi/bearers/:ebi`.
#[derive(Debug, Clone, Deserialize)]
pub struct ModifyBearerRequest {
    pub qci: u8,
    #[serde(default)]
    pub gbr_dl: Option<u64>,
    #[serde(default)]
    pub gbr_ul: Option<u64>,
}

#[derive(Debug, Serialize)]
struct BearerActionResponse {
    imsi: String,
    ebi: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    qci: Option<u8>,
    action: &'static str,
}

async fn modify_ue_bearer(
    State(state): State<AppState>,
    Path((imsi_path, ebi_val)): Path<(String, u8)>,
    ApiJson(req): ApiJson<ModifyBearerRequest>,
) -> ApiResult<Json<ApiResponse<BearerActionResponse>>> {
    let imsi = Imsi::new(&imsi_path)?;
    let ebi = Ebi::new(ebi_val)?;
    let qci = Qci::new(req.qci)?;
    state
        .engine
        .trigger_bearer_modify(&imsi, ebi, qci, req.gbr_dl, req.gbr_ul)
        .await?;
    Ok(ApiResponse::ok(BearerActionResponse {
        imsi: imsi.to_string(),
        ebi: ebi.value(),
        qci: Some(qci.value()),
        action: "bearer_modify_sent",
    }))
}

/// Optional request body for `DELETE /api/v1/ues/:imsi/bearers/:ebi`.
#[derive(Debug, Default, Deserialize)]
struct ReleaseBearerRequest {
    #[serde(default)]
    cause: Option<Cause>,
}

async fn release_ue_bearer(
    State(state): State<AppState>,
    Path((imsi_path, ebi_val)): Path<(String, u8)>,
    OptionalApiJson(req): OptionalApiJson<ReleaseBearerRequest>,
) -> ApiResult<Json<ApiResponse<BearerActionResponse>>> {
    let imsi = Imsi::new(&imsi_path)?;
    let ebi = Ebi::new(ebi_val)?;
    let req = req.unwrap_or_default();
    let cause = req.cause.unwrap_or(Cause::Nas(CauseNas::NormalRelease));
    state
        .engine
        .trigger_bearer_release(&imsi, ebi, cause)
        .await?;
    Ok(ApiResponse::ok(BearerActionResponse {
        imsi: imsi.to_string(),
        ebi: ebi.value(),
        qci: None,
        action: "bearer_release_sent",
    }))
}

/// Request body for `POST /api/v1/ues/:imsi/modify-context`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct ModifyUeContextRequest {
    #[serde(default)]
    pub ue_ambr_dl: Option<u64>,
    #[serde(default)]
    pub ue_ambr_ul: Option<u64>,
    #[serde(default)]
    pub security_key_hex: Option<String>,
}

fn build_ue_ambr(dl: u64, ul: u64) -> UeAggregateMaximumBitrate {
    let (base_dl, ext_dl) = if dl > MAX_BIT_RATE {
        (MAX_BIT_RATE, Some(dl.min(MAX_EXTENDED_BIT_RATE)))
    } else {
        (dl, None)
    };
    let (base_ul, ext_ul) = if ul > MAX_BIT_RATE {
        (MAX_BIT_RATE, Some(ul.min(MAX_EXTENDED_BIT_RATE)))
    } else {
        (ul, None)
    };
    UeAggregateMaximumBitrate::with_extended(base_dl, base_ul, ext_dl, ext_ul)
}

async fn trigger_ue_modify_context(
    State(state): State<AppState>,
    Path(imsi_path): Path<String>,
    ApiJson(req): ApiJson<ModifyUeContextRequest>,
) -> ApiResult<Json<ApiResponse<UeActionResponse>>> {
    let imsi = Imsi::new(&imsi_path)?;
    let security_key = match req.security_key_hex.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            Some(parse_fixed_hex::<32>(raw).map_err(ApiError::BadRequest)?)
        }
        _ => None,
    };

    let ue_ambr = match (req.ue_ambr_dl, req.ue_ambr_ul) {
        (None, None) => None,
        (dl_opt, ul_opt) => {
            let sub = state.engine.hss().get(&imsi);
            let dl = dl_opt.unwrap_or_else(|| sub.as_ref().map_or(default_ambr_dl(), |s| s.ue_ambr_dl));
            let ul = ul_opt.unwrap_or_else(|| sub.as_ref().map_or(default_ambr_ul(), |s| s.ue_ambr_ul));
            Some(build_ue_ambr(dl, ul))
        }
    };

    state
        .engine
        .trigger_ue_context_modification(&imsi, ue_ambr, security_key)
        .await?;

    Ok(ApiResponse::ok(UeActionResponse {
        imsi: imsi.to_string(),
        action: "modify_context_sent",
    }))
}

// ============================================================================
// Fault Injection Handlers
// ============================================================================

async fn list_faults(State(state): State<AppState>) -> Json<ApiResponse<Vec<FaultRuleStatus>>> {
    ApiResponse::ok(state.engine.faults().list_rules())
}

async fn upsert_fault(
    State(state): State<AppState>,
    ApiJson(rule): ApiJson<FaultRule>,
) -> ApiResult<Json<ApiResponse<FaultRuleStatus>>> {
    let rule_id = rule.id.clone();
    state.engine.faults().upsert_rule(rule)?;
    let status = state
        .engine
        .faults()
        .get_rule(&rule_id)
        .ok_or_else(|| ApiError::Internal(format!("fault rule '{rule_id}' missing after upsert")))?;
    Ok(ApiResponse::ok(status))
}

/// Request body for `PATCH /api/v1/faults/:rule_id`.
#[derive(Debug, Deserialize)]
pub struct PatchFaultRequest {
    pub enabled: bool,
}

async fn patch_fault(
    State(state): State<AppState>,
    Path(rule_id): Path<String>,
    ApiJson(req): ApiJson<PatchFaultRequest>,
) -> ApiResult<Json<ApiResponse<FaultRuleStatus>>> {
    state.engine.faults().set_enabled(&rule_id, req.enabled)?;
    let status = state
        .engine
        .faults()
        .get_rule(&rule_id)
        .ok_or_else(|| ApiError::NotFound(format!("fault rule '{rule_id}' not found")))?;
    Ok(ApiResponse::ok(status))
}

#[derive(Debug, Serialize)]
struct ClearFaultsResponse {
    cleared: bool,
}

async fn clear_faults(State(state): State<AppState>) -> Json<ApiResponse<ClearFaultsResponse>> {
    state.engine.faults().clear_all();
    ApiResponse::ok(ClearFaultsResponse { cleared: true })
}

async fn delete_fault(
    State(state): State<AppState>,
    Path(rule_id): Path<String>,
) -> ApiResult<Json<ApiResponse<FaultRuleStatus>>> {
    let removed = state
        .engine
        .faults()
        .remove_rule(&rule_id)
        .ok_or_else(|| ApiError::NotFound(format!("fault rule '{rule_id}' not found")))?;
    Ok(ApiResponse::ok(removed))
}

// ============================================================================
// S1-U Traffic Flow Handlers
// ============================================================================

/// Enriched S1-U traffic flow telemetry combining live [`FlowStatsSnapshot`] counters
/// (flattened at the top level for 100% backward compatibility) with flow configuration
/// and UE/eNB/bearer correlation metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedTrafficFlow {
    #[serde(flatten)]
    pub stats: FlowStatsSnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_ul_teid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<TrafficProtocol>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_mode: Option<RateMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub echo_loopback: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imsi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enb_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enb_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ebi: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qci: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_endc_sgnb: Option<bool>,
}

struct BearerFlowMeta {
    imsi: String,
    ue_ip: Option<String>,
    enb_id: String,
    enb_name: Option<String>,
    ebi: u8,
    qci: u8,
    is_endc_sgnb: bool,
}

/// Builds the sorted list of active S1-U traffic flows enriched with config and UE/eNB/bearer metadata.
pub(crate) fn list_enriched_traffic_flows(engine: &MmeEngine) -> Vec<EnrichedTrafficFlow> {
    let raw_flows = engine.gtpu().list_flows_with_config();
    if raw_flows.is_empty() {
        return Vec::new();
    }

    let enb_names: HashMap<String, String> = engine
        .list_enbs()
        .into_iter()
        .filter_map(|enb| enb.enb_name.map(|name| (enb.enb_id, name)))
        .collect();

    let mut bearer_by_ul_teid: HashMap<u32, BearerFlowMeta> = HashMap::new();
    for ue in engine.list_ues() {
        let ue_ip = ue.ue_ip.map(|ip| ip.to_string());
        let enb_name = enb_names.get(&ue.enb_id).cloned();
        let imsi = ue.imsi.as_str().to_string();
        for bearer in ue.bearers {
            bearer_by_ul_teid.insert(
                bearer.ul_teid.value(),
                BearerFlowMeta {
                    imsi: imsi.clone(),
                    ue_ip: ue_ip.clone(),
                    enb_id: ue.enb_id.clone(),
                    enb_name: enb_name.clone(),
                    ebi: bearer.ebi.value(),
                    qci: bearer.qci.value(),
                    is_endc_sgnb: bearer.is_endc_sgnb,
                },
            );
        }
    }

    let tunnels = engine.gtpu().tunnels();
    let mut enriched: Vec<EnrichedTrafficFlow> = raw_flows
        .into_iter()
        .map(|(cfg, stats)| {
            let ul_teid = cfg.target_ul_teid.value();
            let (imsi, ue_ip, enb_id, enb_name, ebi, qci, is_endc_sgnb) =
                if let Some(meta) = bearer_by_ul_teid.get(&ul_teid) {
                    let ue_ip = meta.ue_ip.clone().or_else(|| {
                        tunnels
                            .lookup_by_ul_teid(ul_teid)
                            .map(|t| t.ue_ip.to_string())
                    });
                    (
                        Some(meta.imsi.clone()),
                        ue_ip,
                        Some(meta.enb_id.clone()),
                        meta.enb_name.clone(),
                        Some(meta.ebi),
                        Some(meta.qci),
                        Some(meta.is_endc_sgnb),
                    )
                } else if let Some(tunnel) = tunnels.lookup_by_ul_teid(ul_teid) {
                    (
                        Some(tunnel.imsi.as_str().to_string()),
                        Some(tunnel.ue_ip.to_string()),
                        None,
                        None,
                        Some(tunnel.ebi.value()),
                        Some(tunnel.qci.value()),
                        None,
                    )
                } else {
                    (None, None, None, None, None, None, None)
                };

            EnrichedTrafficFlow {
                stats,
                target_ul_teid: Some(ul_teid),
                protocol: Some(cfg.protocol),
                rate_mode: Some(cfg.rate_mode),
                payload_size: Some(cfg.payload_size),
                echo_loopback: Some(cfg.echo_loopback),
                imsi,
                ue_ip,
                enb_id,
                enb_name,
                ebi,
                qci,
                is_endc_sgnb,
            }
        })
        .collect();

    enriched.sort_by_key(|f| f.stats.flow_id);
    enriched
}

async fn list_traffic_flows(
    State(state): State<AppState>,
) -> Json<ApiResponse<Vec<EnrichedTrafficFlow>>> {
    ApiResponse::ok(list_enriched_traffic_flows(&state.engine))
}

/// Request body for `POST /api/v1/traffic/flows`.
///
/// Callers may identify the target tunnel by either `target_ul_teid` OR `imsi` (+ optional `ebi`).
#[derive(Debug, Deserialize)]
pub struct StartTrafficFlowRequest {
    #[serde(default)]
    pub flow_id: Option<u32>,
    #[serde(default)]
    pub target_ul_teid: Option<Teid>,
    #[serde(default)]
    pub imsi: Option<String>,
    #[serde(default)]
    pub ebi: Option<u8>,
    #[serde(default = "default_traffic_protocol")]
    pub protocol: TrafficProtocol,
    #[serde(default = "default_payload_size")]
    pub payload_size: usize,
    #[serde(default = "default_rate_mode")]
    pub rate_mode: RateMode,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default = "default_src_ip")]
    pub src_ip: Ipv4Addr,
    #[serde(default = "default_src_port")]
    pub src_port: u16,
    #[serde(default = "default_dst_port")]
    pub dst_port: u16,
    #[serde(default)]
    pub echo_loopback: bool,
}

const fn default_traffic_protocol() -> TrafficProtocol {
    TrafficProtocol::Udp
}
const fn default_payload_size() -> usize {
    1200
}
const fn default_rate_mode() -> RateMode {
    RateMode::Cbr { bps: 10_000_000 }
}
const fn default_src_ip() -> Ipv4Addr {
    Ipv4Addr::new(10, 200, 0, 1)
}
const fn default_src_port() -> u16 {
    50000
}
const fn default_dst_port() -> u16 {
    50001
}

/// Response payload for `POST /api/v1/traffic/flows`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartTrafficFlowResponse {
    pub flow_id: u32,
    pub config: TrafficFlowConfig,
    pub stats: FlowStatsSnapshot,
}

async fn start_traffic_flow(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<StartTrafficFlowRequest>,
) -> ApiResult<Json<ApiResponse<StartTrafficFlowResponse>>> {
    let target_ul_teid = resolve_target_ul_teid(&state.engine, req.target_ul_teid, req.imsi.as_deref(), req.ebi)?;

    let flow_id = match req.flow_id {
        Some(id) => id,
        None => {
            let mut candidate = state.next_flow_id.fetch_add(1, Ordering::Relaxed);
            while state.engine.gtpu().flow_stats(candidate).is_some() {
                candidate = state.next_flow_id.fetch_add(1, Ordering::Relaxed);
            }
            candidate
        }
    };

    let cfg = TrafficFlowConfig {
        flow_id,
        target_ul_teid,
        protocol: req.protocol,
        payload_size: req.payload_size,
        rate_mode: req.rate_mode,
        duration_ms: req.duration_ms,
        src_ip: req.src_ip,
        src_port: req.src_port,
        dst_port: req.dst_port,
        echo_loopback: req.echo_loopback,
    };

    state.engine.gtpu().start_flow(cfg.clone())?;
    let stats = state
        .engine
        .gtpu()
        .flow_stats(flow_id)
        .unwrap_or(FlowStatsSnapshot {
            flow_id,
            tx_packets: 0,
            tx_bytes: 0,
            rx_packets: 0,
            rx_bytes: 0,
            lost_packets: 0,
            out_of_order_packets: 0,
            duplicate_packets: 0,
            dl_bps: 0,
            ul_bps: 0,
            avg_rtt_us: 0.0,
            tunnel_switches: 0,
        });

    Ok(ApiResponse::ok(StartTrafficFlowResponse {
        flow_id,
        config: cfg,
        stats,
    }))
}

fn resolve_target_ul_teid(
    engine: &MmeEngine,
    explicit_teid: Option<Teid>,
    imsi_opt: Option<&str>,
    ebi_opt: Option<u8>,
) -> ApiResult<Teid> {
    if let Some(teid) = explicit_teid {
        return Ok(teid);
    }

    let Some(imsi_raw) = imsi_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(ApiError::BadRequest(
            "either 'target_ul_teid' or 'imsi' must be specified".to_string(),
        ));
    };

    let imsi = Imsi::new(imsi_raw)?;
    let tunnels = engine.gtpu().tunnels();

    if let Some(ebi_val) = ebi_opt {
        let ebi = Ebi::new(ebi_val)?;
        if let Some(entry) = tunnels.lookup_by_imsi_ebi(&imsi, ebi) {
            return Ok(entry.local_ul_teid);
        }
        return Err(ApiError::NotFound(format!(
            "no active S1-U tunnel for IMSI '{imsi}' EBI {ebi}"
        )));
    }

    if let Some(entry) = tunnels.lookup_by_imsi_ebi(&imsi, Ebi::DEFAULT) {
        return Ok(entry.local_ul_teid);
    }

    if let Some(ue) = engine.get_ue(&imsi) {
        if let Some(bearer) = ue.bearers.first() {
            return Ok(bearer.ul_teid);
        }
    }

    if let Some(entry) = tunnels
        .list_tunnels()
        .into_iter()
        .find(|t| t.imsi == imsi)
    {
        return Ok(entry.local_ul_teid);
    }

    Err(ApiError::NotFound(format!(
        "no active S1-U tunnel found for IMSI '{imsi}'"
    )))
}

/// Request body for `PATCH /api/v1/traffic/flows/:flow_id`.
///
/// Accepts either an explicit [`RateMode`] (`rate_mode`) or a convenience `rate_mbps` float
/// (converted cleanly to `RateMode::Cbr { bps }`), matching `MmeClient.update_traffic_flow`.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateTrafficFlowRequest {
    #[serde(default)]
    pub rate_mode: Option<RateMode>,
    #[serde(default)]
    pub rate_mbps: Option<f64>,
}

/// Response body for `PATCH /api/v1/traffic/flows/:flow_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTrafficFlowResponse {
    pub rate_mode: RateMode,
    #[serde(flatten)]
    pub stats: FlowStatsSnapshot,
}

async fn update_traffic_flow(
    State(state): State<AppState>,
    Path(flow_id): Path<u32>,
    ApiJson(req): ApiJson<UpdateTrafficFlowRequest>,
) -> ApiResult<Json<ApiResponse<UpdateTrafficFlowResponse>>> {
    let new_rate = match (req.rate_mode, req.rate_mbps) {
        (Some(mode), _) => mode,
        (None, Some(mbps)) => {
            if !mbps.is_finite() || mbps <= 0.0 {
                return Err(ApiError::BadRequest(format!(
                    "rate_mbps must be a finite positive number, got {mbps}"
                )));
            }
            let bps_f64 = (mbps * 1_000_000.0).round();
            if bps_f64 < 1.0 || bps_f64 > u64::MAX as f64 {
                return Err(ApiError::BadRequest(format!(
                    "rate_mbps {mbps} is out of supported bps range"
                )));
            }
            RateMode::Cbr {
                bps: bps_f64 as u64,
            }
        }
        (None, None) => {
            return Err(ApiError::BadRequest(
                "either 'rate_mode' or 'rate_mbps' must be specified".to_string(),
            ));
        }
    };

    state.engine.gtpu().update_flow_rate(flow_id, new_rate)?;
    let stats = state
        .engine
        .gtpu()
        .flow_stats(flow_id)
        .ok_or_else(|| ApiError::NotFound(format!("traffic flow {flow_id} not found")))?;
    let rate_mode = state
        .engine
        .gtpu()
        .flow_rate_mode(flow_id)
        .unwrap_or(new_rate);

    Ok(ApiResponse::ok(UpdateTrafficFlowResponse {
        rate_mode,
        stats,
    }))
}

async fn stop_traffic_flow(
    State(state): State<AppState>,
    Path(flow_id): Path<u32>,
) -> ApiResult<Json<ApiResponse<FlowStatsSnapshot>>> {
    let stats = state.engine.gtpu().stop_flow(flow_id)?;
    Ok(ApiResponse::ok(stats))
}

// ============================================================================
// PCAPNG Session Handlers
// ============================================================================

async fn list_pcap_sessions(
    State(state): State<AppState>,
) -> Json<ApiResponse<Vec<PcapSessionInfo>>> {
    ApiResponse::ok(state.engine.pcap().active_sessions())
}

/// Request body for `POST /api/v1/pcap/sessions`.
#[derive(Debug, Deserialize)]
pub struct StartPcapSessionRequest {
    pub name: String,
    #[serde(default)]
    pub gtpu_mode: Option<PcapGtpuMode>,
    #[serde(default)]
    pub gtpu_sample_rate: Option<u32>,
}

async fn start_pcap_session(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<StartPcapSessionRequest>,
) -> ApiResult<Json<ApiResponse<PcapSessionInfo>>> {
    let info = match (req.gtpu_mode, req.gtpu_sample_rate) {
        (Some(mode), sample_rate) => state.engine.pcap().start_session_with_options(
            req.name,
            mode,
            sample_rate.unwrap_or(100),
        )?,
        (None, Some(sample_rate)) => {
            let default_mode = PcapGtpuMode::from(state.engine.config().pcap.gtpu_mode);
            state
                .engine
                .pcap()
                .start_session_with_options(req.name, default_mode, sample_rate)?
        }
        (None, None) => state.engine.pcap().start_session(req.name)?,
    };
    Ok(ApiResponse::ok(info))
}

/// Response body for `POST /api/v1/pcap/sessions/:id/stop`.
#[derive(Debug, Clone, Serialize)]
pub struct StopPcapSessionResponse {
    pub id: String,
    pub active: bool,
    pub packets_written: u64,
    #[serde(flatten)]
    pub stats: PcapStats,
}

async fn stop_pcap_session(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<ApiResponse<StopPcapSessionResponse>>> {
    let stats = state.engine.pcap().stop_session(&id).await?;
    let packets_written = stats
        .s1ap_packets
        .saturating_add(stats.plain_nas_packets)
        .saturating_add(stats.gtpu_packets);
    Ok(ApiResponse::ok(StopPcapSessionResponse {
        id,
        active: false,
        packets_written,
        stats,
    }))
}

async fn download_pcap_session(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let path = state
        .engine
        .pcap()
        .session_path(&id)
        .ok_or_else(|| ApiError::NotFound(format!("PCAP session '{id}' not found")))?;

    let raw = tokio::fs::read(&path).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ApiError::NotFound(format!("PCAP file for session '{id}' no longer exists"))
        } else {
            ApiError::Io(err)
        }
    })?;

    let filename = path
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or("capture.pcapng");
    let safe_filename: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let final_name = if safe_filename.is_empty() {
        "capture.pcapng".to_string()
    } else {
        safe_filename
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/vnd.tcpdump.pcap"),
    );
    if let Ok(disposition) = HeaderValue::from_str(&format!("attachment; filename=\"{final_name}\""))
    {
        headers.insert(header::CONTENT_DISPOSITION, disposition);
    }

    Ok((StatusCode::OK, headers, raw))
}

// ============================================================================
// Signaling Event History Handler
// ============================================================================

const DEFAULT_EVENTS_LIMIT: usize = 300;

/// Query parameters for `GET /api/v1/events`.
#[derive(Debug, Default, Deserialize)]
pub struct ListEventsQuery {
    /// Only return events with `seq > since_seq`.
    #[serde(default)]
    pub since_seq: Option<u64>,
    /// Maximum number of matching events to return (default `300`, clamped to `1..=512`).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Comma-separated topic filter (e.g., `signaling,fsm,fault` or `all`).
    #[serde(default)]
    pub topics: Option<String>,
    /// Optional exact IMSI filter.
    #[serde(default)]
    pub imsi: Option<String>,
    /// Optional case-insensitive eNB ID filter (e.g., `0x00102`).
    #[serde(default)]
    pub enb_id: Option<String>,
}

async fn list_events(
    State(state): State<AppState>,
    Query(query): Query<ListEventsQuery>,
) -> Json<ApiResponse<Vec<SignalingEvent>>> {
    let limit = query
        .limit
        .unwrap_or(DEFAULT_EVENTS_LIMIT)
        .clamp(1, RECENT_EVENTS_CAPACITY);
    let filter = EventFilter::from_query(WsEventsQuery {
        topics: query.topics,
        imsi: query.imsi,
        enb_id: query.enb_id,
    });

    let mut events: Vec<SignalingEvent> = state
        .engine
        .recent_events(query.since_seq, RECENT_EVENTS_CAPACITY)
        .into_iter()
        .filter(|ev| filter.matches_signaling(ev))
        .collect();

    if events.len() > limit {
        let drain_end = events.len() - limit;
        events.drain(..drain_end);
    }

    ApiResponse::ok(events)
}

// ============================================================================
// Embedded Web Console Asset Handlers
// ============================================================================

async fn serve_web_index() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        WEB_INDEX_HTML,
    )
}

async fn serve_web_i18n_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        WEB_I18N_JS,
    )
}

async fn serve_web_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        WEB_APP_JS,
    )
}

async fn serve_web_css() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        WEB_STYLE_CSS,
    )
}

// ============================================================================
// Parsing & Deserialization Helpers
// ============================================================================

fn parse_fixed_hex<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let decoded = hex::decode(stripped).map_err(|e| format!("invalid hex string: {e}"))?;
    if decoded.len() != N {
        return Err(format!(
            "expected {N} bytes ({} hex chars), got {} bytes",
            N * 2,
            decoded.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

struct FixedBytesVisitor<const N: usize>;

impl<'de, const N: usize> Visitor<'de> for FixedBytesVisitor<N> {
    type Value = [u8; N];

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a {N}-byte array or {}-char hex string", N * 2)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        parse_fixed_hex::<N>(v).map_err(E::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = [0u8; N];
        for (idx, slot) in out.iter_mut().enumerate() {
            *slot = seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(idx, &self))?;
        }
        if seq.next_element::<de::IgnoredAny>()?.is_some() {
            return Err(de::Error::invalid_length(N + 1, &self));
        }
        Ok(out)
    }
}

fn deserialize_fixed_bytes_16<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
    d.deserialize_any(FixedBytesVisitor::<16>)
}

fn deserialize_fixed_bytes_2<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 2], D::Error> {
    d.deserialize_any(FixedBytesVisitor::<2>)
}

struct OptFixedBytesVisitor<const N: usize>;

impl<'de, const N: usize> Visitor<'de> for OptFixedBytesVisitor<N> {
    type Value = Option<[u8; N]>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "null, a {N}-byte array, or a {}-char hex string", N * 2)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(Self)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v.trim().is_empty() {
            Ok(None)
        } else {
            parse_fixed_hex::<N>(v).map(Some).map_err(E::custom)
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        FixedBytesVisitor::<N>.visit_seq(seq).map(Some)
    }
}

fn deserialize_opt_fixed_bytes_16<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<[u8; 16]>, D::Error> {
    d.deserialize_option(OptFixedBytesVisitor::<16>)
}
