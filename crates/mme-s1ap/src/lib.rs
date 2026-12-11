//! `mme-s1ap` — Pure-Rust ITU-T X.691 APER codec and 3GPP TS 36.413 (Rel-15/16) S1AP PDU/IE library.
//!
//! Features:
//! - Panic-free ITU-T X.691 APER bit-level encoder & decoder ([`aper`]).
//! - Complete TS 36.413 `ProcedureCode`, `ProtocolIeId`, `Criticality`, and `PduChoice` definitions ([`constants`]).
//! - Dual-layer `ProtocolIeField` with `IeValue::Typed(S1apIe)` and `IeValue::Raw(Bytes)` for
//!   forward-compatible unknown vendor IE tolerance and surgical `mme-fault` IE tampering ([`ies`]).
//! - Release 15/16 5G NSA EN-DC Option 3x support (`E-RABModificationIndication` / `Confirm`,
//!   `NRUESecurityCapabilities`, `ExtendedBitRate`, `NRrestrictioninEPSasSecondaryRAT`) ([`pdu`]).

pub mod aper;
pub mod constants;
pub mod error;
pub mod ies;
pub mod pdu;

pub use aper::{AperReader, AperWriter};
pub use constants::{Criticality, PduChoice, ProcedureCode, ProtocolIeId};
pub use error::S1apError;
pub use ies::{
    BearersSubjectToStatusTransferItem, Cause, CauseMisc, CauseNas, CauseProtocol,
    CauseRadioNetwork, CauseTransport, CellSize, Cgi, CnDomain, CountValue, CriticalityDiagnostics,
    CriticalityDiagnosticsIeItem, ERabAdmittedItem, ERabDataForwardingItem,
    ERabFailedToSetupItemHoReqAck, ERabItem, ERabLevelQosParameters, ERabModifyItemBearerModConf,
    ERabModifyItemBearerModRes, ERabReleaseItemBearerRelComp, ERabSetupItemBearerSuRes,
    ERabSetupItemCtxtSuRes, ERabToBeModifiedItemBearerModInd, ERabToBeModifiedItemBearerModReq,
    ERabToBeSetupItemBearerSuReq, ERabToBeSetupItemCtxtSuReq, ERabToBeSetupItemHoReq,
    ERabToBeSwitchedDlItem, ERabToBeSwitchedUlItem, ERabUsageReportItem, E_RabLevelQosParameters,
    EnbId, EnbStatusTransferTransparentContainer, EutranCgi, ForbiddenInterRats, ForbiddenLaItem,
    ForbiddenTaItem, GbrQosInfo, GlobalEnbId, GtpTeid, Gummei, HandoverFlag,
    HandoverRestrictionList, HandoverType, IeValue, LastVisitedEutranCellInfo, NasPdu,
    NrUeSecurityCapabilities, OverloadAction, OverloadResponse, PagingDrx, PlmnId,
    ProtocolIeField, ResetType, RrcEstablishmentCause, STmsi, S1apIe,
    SecondaryRatDataUsageReportItem, SecondaryRatType, SecurityContext, SecurityKey,
    ServedGummeiItem, SourceEnbToTargetEnbTransparentContainer, SupportedTaItem, Tai,
    TargetEnbId, TargetEnbToSourceEnbTransparentContainer, TargetId, TargetRncId, TimeToWait,
    TransportLayerAddress, TriggeringMessage, TypeOfError, UeAggregateMaximumBitrate,
    UeAssociatedLogicalS1ConnectionItem, UeIdentityIndexValue, UePagingId, UeS1apIdPair,
    UeS1apIds, UeSecurityCapabilities,
};
pub use pdu::{
    DownlinkNasTransport, ERabModificationConfirm, ERabModificationIndication, ERabModifyRequest,
    ERabModifyResponse, ERabReleaseCommand, ERabReleaseIndication, ERabReleaseResponse,
    ERabSetupRequest, ERabSetupResponse, EnbConfigurationUpdate, EnbConfigurationUpdateAcknowledge,
    EnbConfigurationUpdateFailure, EnbStatusTransfer, ErrorIndication, HandoverCancel,
    HandoverCancelAcknowledge, HandoverCommand, HandoverFailure, HandoverNotify,
    HandoverPreparationFailure, HandoverRequest, HandoverRequestAcknowledge, HandoverRequired,
    InitialContextSetupFailure, InitialContextSetupRequest, InitialContextSetupResponse,
    InitialUeMessage, MmeConfigurationUpdate, MmeConfigurationUpdateAcknowledge,
    MmeConfigurationUpdateFailure, MmeStatusTransfer, NasNonDeliveryIndication, OverloadStart,
    OverloadStop, Paging, PathSwitchRequest, PathSwitchRequestAcknowledge, Reset, ResetAcknowledge,
    S1SetupFailure, S1SetupRequest, S1SetupResponse, S1apMessage, S1apPdu,
    SecondaryRatDataUsageReport, UeCapabilityInfoIndication, UeContextModificationFailure,
    UeContextModificationRequest, UeContextModificationResponse, UeContextReleaseCommand,
    UeContextReleaseComplete, UeContextReleaseRequest, UplinkNasTransport,
};

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for workspace diagnostics.
pub fn health_status() -> &'static str {
    "mme-s1ap: APER codec & full TS 36.413 R15/R16 PDU/IE suite ready (M2/M3)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-s1ap");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
