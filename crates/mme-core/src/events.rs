//! Real-time control-plane signaling event bus model for WebSocket streaming and test assertions.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Structured signaling or lifecycle event emitted by [`crate::MmeEngine`] over a
/// `tokio::sync::broadcast` channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalingEvent {
    /// Monotonically increasing sequence number within the engine instance.
    pub seq: u64,
    /// Unix epoch timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Logical event topic (e.g., `"s1ap"`, `"nas"`, `"enb"`, `"ue"`, `"endc"`, `"fault"`).
    pub topic: String,
    /// Signaling direction (`"UL"`, `"DL"`, or `"INTERNAL"`).
    pub direction: String,
    /// Protocol layer (`"S1AP"`, `"NAS"`, `"SCTP"`, or `"GTP-U"`).
    pub layer: String,
    /// Originating or target eNB identifier (e.g., `"0x00102"`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enb_id: Option<String>,
    /// Associated subscriber IMSI, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imsi: Option<String>,
    /// S1AP `MME-UE-S1AP-ID`, if UE-associated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mme_ue_s1ap_id: Option<u32>,
    /// S1AP `eNB-UE-S1AP-ID`, if UE-associated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enb_ue_s1ap_id: Option<u32>,
    /// Human-readable S1AP elementary procedure name (e.g., `"InitialContextSetupRequest"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s1ap_procedure: Option<String>,
    /// Human-readable NAS message name (e.g., `"AttachAccept"`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nas_msg: Option<String>,
    /// Concise human-readable summary of the event.
    pub summary: String,
    /// Fault rule IDs applied to this event, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_applied: Option<Vec<String>>,
    /// Optional hex-encoded wire PDU payload for deep inspection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
}

/// Returns the current Unix timestamp in nanoseconds (panic-free).
pub fn current_timestamp_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}
