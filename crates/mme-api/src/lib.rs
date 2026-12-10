//! `mme-api` — Control-plane HTTP REST API, WebSocket signaling stream, Prometheus metrics, and Web UI.
//!
//! Planned responsibilities (see `docs/requirements/05-control-api-and-observability.md`):
//! - REST endpoints for eNB/UE inspection, local HSS CRUD, fault-rule management, GTP-U traffic control, and PCAPNG download.
//! - Real-time WebSocket signaling/event stream with bounded backpressure.
//! - Prometheus `/metrics` endpoint and embedded Web console assets.

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for M0 workspace scaffolding checks.
pub fn health_status() -> &'static str {
    "mme-api: scaffold ready (M0)"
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
