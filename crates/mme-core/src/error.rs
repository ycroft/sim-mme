//! Typed error definitions for `mme-core` (zero panics in production paths).

use thiserror::Error;

/// Unified error type returned by `mme-core` control-plane, HSS, IP pool, and FSM operations.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Error propagated from `mme-common` (types, config validation, subscriber records).
    #[error("common error: {0}")]
    Common(#[from] mme_common::CommonError),

    /// Error propagated from `mme-transport` (SCTP listener / association).
    #[error("transport error: {0}")]
    Transport(#[from] mme_transport::TransportError),

    /// Error propagated from `mme-crypto` (Milenage, XOR, KDF, resync).
    #[error("crypto error: {0}")]
    Crypto(#[from] mme_crypto::CryptoError),

    /// Error propagated from `mme-s1ap` (APER codec / PDU extraction).
    #[error("S1AP error: {0}")]
    S1ap(#[from] mme_s1ap::S1apError),

    /// Error propagated from `mme-nas` (EMM/ESM codec / security envelope).
    #[error("NAS error: {0}")]
    Nas(#[from] mme_nas::NasError),

    /// Error propagated from `mme-gtpu` (tunnel table / user plane).
    #[error("GTP-U error: {0}")]
    Gtpu(#[from] mme_gtpu::GtpuError),

    /// Error propagated from `mme-fault` (fault rule evaluation).
    #[error("fault engine error: {0}")]
    Fault(#[from] mme_fault::FaultError),

    /// Error propagated from `mme-pcap` (PCAPNG session management).
    #[error("PCAP error: {0}")]
    Pcap(#[from] mme_pcap::PcapError),

    /// No allocatable IPv4 addresses remain in the configured UE IP pool.
    #[error("UE IPv4 pool '{cidr}' exhausted")]
    IpPoolExhausted { cidr: String },

    /// Requested IMSI does not exist in the local HSS.
    #[error("subscriber IMSI '{imsi}' not found in local HSS")]
    SubscriberNotFound { imsi: String },

    /// Subscriber record failed semantic validation or lacks required auth material.
    #[error("invalid subscriber '{imsi}': {reason}")]
    InvalidSubscriber { imsi: String, reason: String },

    /// Target eNB is not registered in the engine.
    #[error("eNB '{enb_id}' not found")]
    EnbNotFound { enb_id: String },

    /// Target eNB exists but is not currently operational/connected.
    #[error("eNB '{enb_id}' is disconnected or not operational")]
    EnbDisconnected { enb_id: String },

    /// Target UE context could not be located.
    #[error("UE context '{identifier}' not found")]
    UeNotFound { identifier: String },

    /// Operation attempted in an incompatible EMM / eNB state.
    #[error("invalid state in {context}: {reason}")]
    InvalidState { context: String, reason: String },

    /// Required NAS/AS security context has not been established for this UE.
    #[error("missing security context for UE '{imsi}'")]
    MissingSecurityContext { imsi: String },

    /// EPS AKA authentication or SQN resynchronization failed.
    #[error("authentication failed for UE '{imsi}': {reason}")]
    AuthenticationFailed { imsi: String, reason: String },

    /// Internal outbound command channel to an eNB task is closed.
    #[error("outbound signaling channel closed for '{target}'")]
    ChannelClosed { target: String },

    /// Runtime configuration update was rejected.
    #[error("invalid configuration: {reason}")]
    InvalidConfiguration { reason: String },
}
