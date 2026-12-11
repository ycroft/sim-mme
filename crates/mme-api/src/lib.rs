//! `mme-api` — Control-plane HTTP REST API (`/api/v1/*`), real-time WebSocket signaling &
//! traffic telemetry stream (`/api/v1/ws/events`), Prometheus `/metrics`, and embedded
//! zero-framework lightweight Web Console.

pub mod error;
pub mod metrics;
pub mod routes;
pub mod server;
pub mod ws;

pub use error::{ApiError, ApiJson, ApiResponse, ApiResult, OptionalApiJson};
pub use metrics::{render_prometheus_metrics, PROMETHEUS_CONTENT_TYPE};
pub use routes::{
    build_router, AppState, CreateDedicatedBearerRequest, DedicatedBearerResponse,
    DetachUeRequest, DisconnectEnbRequest, HealthResponse, ModifyBearerRequest,
    ModifyUeContextRequest, OverloadEnbRequest, PatchFaultRequest, ReleaseContextRequest,
    StartPcapSessionRequest, StartTrafficFlowRequest, StartTrafficFlowResponse,
    SubscriberUpsertRequest, UpdateSecurityRequest, UpdateTrafficFlowRequest,
    UpdateTrafficFlowResponse,
};
pub use server::{serve_api, spawn_api_server};
pub use ws::WsEventsQuery;

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for diagnostics.
pub fn health_status() -> &'static str {
    "mme-api: HTTP REST, WebSocket event stream, Prometheus metrics, and Web UI ready (M4)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-api");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
