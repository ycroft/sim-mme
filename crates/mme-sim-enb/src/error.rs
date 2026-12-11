//! Typed, panic-free errors for the virtual eNodeB / SgNB / USIM UE simulator (`mme-sim-enb`).

use mme_common::CommonError;
use mme_crypto::CryptoError;
use mme_gtpu::GtpuError;
use mme_nas::{EmmCause, NasError};
use mme_s1ap::{Cause, S1apError};
use mme_transport::TransportError;
use thiserror::Error;

/// Errors produced by `SimUe`, `SimGtpuPeer`, and `SimEnbClient`.
#[derive(Debug, Error)]
pub enum SimEnbError {
    /// Underlying SCTP / transport layer error.
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),

    /// S1AP APER codec or typed PDU/IE error.
    #[error("S1AP error: {0}")]
    S1ap(#[from] S1apError),

    /// NAS codec or security envelope error.
    #[error("NAS error: {0}")]
    Nas(#[from] NasError),

    /// EPS AKA / KDF / ciphering / integrity crypto error.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// GTPv1-U codec or inner IPv4/UDP/ICMP error.
    #[error("GTP-U error: {0}")]
    Gtpu(#[from] GtpuError),

    /// Common 3GPP identifier validation error.
    #[error("common type error: {0}")]
    Common(#[from] CommonError),

    /// Local UDP socket or OS I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Timed out waiting for a peer response over SCTP or UDP.
    #[error("timed out after {elapsed_ms} ms waiting for {operation}")]
    Timeout { operation: String, elapsed_ms: u64 },

    /// Received an S1AP PDU that did not match the active procedure state.
    #[error("unexpected S1AP PDU: expected {expected}, got {actual}")]
    UnexpectedPdu { expected: String, actual: String },

    /// Received a NAS message that did not match the active procedure state.
    #[error("unexpected NAS message: expected {expected}, got {actual}")]
    UnexpectedNas { expected: String, actual: String },

    /// USIM detected an `AUTN` MAC-A mismatch during EPS AKA verification.
    #[error("EPS AKA AUTN MAC-A verification failed")]
    AuthMacFailure,

    /// Milenage authentication was requested without `OPc` configured on the virtual USIM.
    #[error("Milenage authentication requires OPc to be configured")]
    MissingOpc,

    /// Active NAS security context is required before performing this operation.
    #[error("NAS security context is not established")]
    SecurityContextNotReady,

    /// S1 Setup was rejected by the MME with `S1SetupFailure`.
    #[error("S1 Setup rejected by MME with cause {cause:?}")]
    S1SetupRejected { cause: Cause },

    /// Attach procedure was rejected by the MME with `AttachReject`.
    #[error("Attach rejected by MME with EMM cause {cause}")]
    AttachRejected { cause: EmmCause },

    /// Service Request was rejected by the MME with `ServiceReject`.
    #[error("Service Request rejected by MME with EMM cause {cause}")]
    ServiceRejected { cause: EmmCause },

    /// Simulator state precondition was violated (e.g., missing `mme_ue_s1ap_id` or tunnel info).
    #[error("invalid simulator state: {0}")]
    InvalidState(String),

    /// Invalid configuration supplied to the simulator.
    #[error("invalid configuration: {0}")]
    InvalidConfiguration(String),

    /// A 3GPP signaling procedure did not complete as expected.
    #[error("procedure failed: {0}")]
    ProcedureFailed(String),
}
