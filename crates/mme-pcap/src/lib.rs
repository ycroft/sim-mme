//! `mme-pcap` — Native PCAPNG real-time capture synthesizer and exporter.
//!
//! Planned responsibilities (see `docs/requirements/05-control-api-and-observability.md`):
//! - Zero-external-capture-tool PCAPNG synthesis (SHB, IDB, EPB) for S1AP, NAS, and GTP-U traffic.
//! - Bounded ring-buffer backpressure so disk I/O never stalls signaling or user-plane workers.
//! - Per-test-case rotation and Wireshark/`tshark` compatible framing.

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for M0 workspace scaffolding checks.
pub fn health_status() -> &'static str {
    "mme-pcap: scaffold ready (M0)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-pcap");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
