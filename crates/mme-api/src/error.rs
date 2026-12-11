//! Unified HTTP JSON response envelope (`ApiResponse<T>`) and typed `ApiError`.

use std::net::SocketAddr;

use axum::async_trait;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use mme_common::CommonError;
use mme_core::CoreError;
use mme_fault::FaultError;
use mme_gtpu::GtpuError;
use mme_pcap::PcapError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Standard control-plane JSON response envelope `{ "code": 0, "message": "ok", "data": ... }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    /// `0` on success; non-zero error code (HTTP status code) on failure.
    pub code: i32,
    /// `"ok"` on success; human-readable error message on failure.
    pub message: String,
    /// Payload data (`null` on error).
    pub data: T,
}

impl<T: Serialize> ApiResponse<T> {
    /// Builds a successful `{ "code": 0, "message": "ok", "data": data }` JSON response.
    pub fn ok(data: T) -> Json<Self> {
        Json(Self {
            code: 0,
            message: "ok".to_string(),
            data,
        })
    }
}

/// Typed control-plane HTTP API error converting cleanly to HTTP status + JSON error envelope.
#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    UnprocessableEntity(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Conflict(String),

    #[error("core error: {0}")]
    Core(Box<CoreError>),

    #[error("common error: {0}")]
    Common(#[from] CommonError),

    #[error("fault error: {0}")]
    Fault(#[from] FaultError),

    #[error("GTP-U error: {0}")]
    Gtpu(#[from] GtpuError),

    #[error("PCAP error: {0}")]
    Pcap(#[from] PcapError),

    #[error("failed to bind HTTP API listener on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("internal error: {0}")]
    Internal(String),
}

impl From<CoreError> for ApiError {
    fn from(err: CoreError) -> Self {
        Self::Core(Box::new(err))
    }
}

impl ApiError {
    /// Maps this error to its HTTP [`StatusCode`] and non-zero JSON `code`.
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) | Self::Common(_) => StatusCode::BAD_REQUEST,
            Self::UnprocessableEntity(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Fault(err) => match err {
                FaultError::RuleNotFound { .. } => StatusCode::NOT_FOUND,
                FaultError::EmptyRuleId
                | FaultError::InvalidHitRange { .. }
                | FaultError::InvalidDelayRange { .. }
                | FaultError::InvalidHex { .. }
                | FaultError::InvalidPduChoice { .. } => StatusCode::BAD_REQUEST,
            },
            Self::Gtpu(err) => gtpu_status(err),
            Self::Pcap(err) => pcap_status(err),
            Self::Core(err) => core_status(err),
            Self::Bind { .. } | Self::Io(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }
}

fn gtpu_status(err: &GtpuError) -> StatusCode {
    match err {
        GtpuError::TunnelNotFound { .. } | GtpuError::FlowNotFound { .. } => StatusCode::NOT_FOUND,
        GtpuError::TunnelAlreadyExists { .. }
        | GtpuError::FlowAlreadyExists { .. }
        | GtpuError::DuplicateImsiEbi { .. }
        | GtpuError::DuplicateUeIp { .. } => StatusCode::CONFLICT,
        GtpuError::InvalidFlowConfig { .. }
        | GtpuError::InvalidTeid { .. }
        | GtpuError::InvalidInnerPacket { .. }
        | GtpuError::PayloadTooLarge { .. } => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn pcap_status(err: &PcapError) -> StatusCode {
    match err {
        PcapError::SessionNotFound { .. } => StatusCode::NOT_FOUND,
        PcapError::InvalidSessionName { .. } | PcapError::InvalidBlock(_) => {
            StatusCode::BAD_REQUEST
        }
        PcapError::Io { .. } | PcapError::WriterClosed => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn core_status(err: &CoreError) -> StatusCode {
    match err {
        CoreError::EnbNotFound { .. }
        | CoreError::UeNotFound { .. }
        | CoreError::SubscriberNotFound { .. } => StatusCode::NOT_FOUND,
        CoreError::EnbDisconnected { .. }
        | CoreError::InvalidState { .. }
        | CoreError::ChannelClosed { .. }
        | CoreError::IpPoolExhausted { .. } => StatusCode::CONFLICT,
        CoreError::InvalidSubscriber { .. }
        | CoreError::InvalidConfiguration { .. }
        | CoreError::Common(_) => StatusCode::BAD_REQUEST,
        CoreError::Fault(f) => match f {
            FaultError::RuleNotFound { .. } => StatusCode::NOT_FOUND,
            _ => StatusCode::BAD_REQUEST,
        },
        CoreError::Gtpu(g) => gtpu_status(g),
        CoreError::Pcap(p) => pcap_status(p),
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let body = ApiResponse::<Option<()>> {
            code: i32::from(status.as_u16()),
            message: self.to_string(),
            data: None,
        };
        (status, Json(body)).into_response()
    }
}

/// Convenience result alias for HTTP route handlers.
pub type ApiResult<T> = Result<T, ApiError>;

fn map_json_rejection(rejection: JsonRejection) -> ApiError {
    let message = rejection.body_text();
    match rejection {
        JsonRejection::JsonDataError(_) => ApiError::UnprocessableEntity(message),
        JsonRejection::JsonSyntaxError(_)
        | JsonRejection::MissingJsonContentType(_)
        | JsonRejection::BytesRejection(_) => ApiError::BadRequest(message),
        _ => ApiError::BadRequest(message),
    }
}

/// Custom Axum JSON extractor converting all [`JsonRejection`] failures into structured
/// `{ "code": 400 | 422, "message": "...", "data": null }` JSON responses.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApiJson<T>(pub T);

#[async_trait]
impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(map_json_rejection(rejection)),
        }
    }
}

/// Custom Axum extractor for routes with optional JSON request bodies.
///
/// Empty or whitespace-only bodies resolve to `OptionalApiJson(None)`. Non-empty bodies are
/// deserialized as JSON, returning structured `400` / `422` JSON envelopes on parse or schema
/// validation errors.
#[derive(Debug, Clone, Copy, Default)]
pub struct OptionalApiJson<T>(pub Option<T>);

#[async_trait]
impl<S, T> FromRequest<S> for OptionalApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|err| ApiError::BadRequest(err.body_text()))?;
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(Self(None));
        }
        match Json::<T>::from_bytes(&bytes) {
            Ok(Json(value)) => Ok(Self(Some(value))),
            Err(rejection) => Err(map_json_rejection(rejection)),
        }
    }
}
