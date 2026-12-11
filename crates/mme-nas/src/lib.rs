//! `mme-nas` — Pure-Rust, panic-free 3GPP TS 24.301 / TS 24.008 EMM & ESM NAS codec
//! and NAS Security Protection Envelope.
//!
//! Covers:
//! - **EMM messages** ([`emm`]): Attach, Detach, TAU, Service Request/Reject, EPS AKA
//!   Authentication (including `AUTS` resync), Security Mode, Identity, and EMM Status.
//! - **ESM messages** ([`esm`]): PDN Connectivity, Default/Dedicated EPS Bearer Context
//!   Activation & Deactivation, and ESM Information transfer.
//! - **Strongly-typed IEs** ([`ies`]): EN-DC `UE Network Capability` (`DCNR` / `ePCO`),
//!   `UE Additional Security Capability` (`5G-EA`/`5G-IA`, IEI `0x6f`), `EPS Network Feature Support`
//!   (`RestrictDCNR`), PCO/ePCO (IPv4/IPv6 DNS + MTU), TAI List, QoS, PDN Address, and Mobile Identities.
//! - **NAS Security** ([`security`]): [`NasSecurityState`] Encrypt-then-MAC (`SecHdr = 1..4`),
//!   32-bit UL/DL NAS COUNT wraparound, and `Service Request` (`SecHdr = 12`) Short MAC verification
//!   backed by `mme-crypto` (`EEA0..3` × `EIA0..3`).

pub mod emm;
pub mod error;
pub mod esm;
pub mod ies;
mod reader;
pub mod security;

pub use emm::{
    emm_msg_type, AttachAccept, AttachComplete, AttachReject, AttachRequest, DetachRequestMo,
    DetachRequestMt, EmmMessage, EmmStatus, IdentityRequest, IdentityResponse, SecurityModeCommand,
    SecurityModeComplete, SecurityModeReject, ServiceReject, TrackingAreaUpdateAccept,
    TrackingAreaUpdateReject, TrackingAreaUpdateRequest,
};
pub use error::NasError;
pub use esm::{
    esm_msg_type, ActivateDedicatedEpsBearerContextAccept,
    ActivateDedicatedEpsBearerContextReject, ActivateDedicatedEpsBearerContextRequest,
    ActivateDefaultEpsBearerContextAccept, ActivateDefaultEpsBearerContextReject,
    ActivateDefaultEpsBearerContextRequest, DeactivateEpsBearerContextAccept,
    DeactivateEpsBearerContextRequest, EsmInformationRequest, EsmInformationResponse, EsmMessage,
    PdnConnectivityReject, PdnConnectivityRequest,
};
pub use ies::{
    decode_apn, encode_apn, pco_ids, ApnAmbr, DetachType, EmmCause, EpsAttachResult, EpsAttachType,
    EpsMobileIdentity, EpsNetworkFeatureSupport, EpsQosBitrates, EpsQualityOfService,
    EpsUpdateResult, EpsUpdateType, EpsUpdateTypeValue, EsmCause, GprsTimer, IdentityType,
    NasSecurityAlgorithms, PartialTaiList, PcoEntry, PdnAddress, PdnRequestType, PdnType,
    ProtocolConfigurationOptions, ProtocolDiscriminator, SecurityHeaderType, TaiList,
    TrafficFlowTemplate, UeAdditionalSecurityCapability, UeNetworkCapability, UeSecurityCapability,
};
pub use security::{
    estimate_count_5bit, estimate_count_8bit, NasPdu, NasSecurityState, PlainNasMessage,
    ProtectedNasEnvelope, ServiceRequestMessage, UnprotectedNas,
};

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for workspace checks.
pub fn health_status() -> &'static str {
    "mme-nas: TS 24.301 EMM/ESM codec and security ready"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-nas");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
