//! Async HTTP/WebSocket server runner (`serve_api` and `spawn_api_server`) with graceful shutdown.

use std::net::SocketAddr;
use std::sync::Arc;

use mme_core::MmeEngine;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::info;

use crate::error::ApiError;
use crate::routes::build_router;

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            break;
        }
    }
}

/// Binds `bind_addr` and serves the MME HTTP REST + WebSocket + Prometheus API (and optional
/// embedded Web Console) until `shutdown` signals `true`.
pub async fn serve_api(
    engine: Arc<MmeEngine>,
    bind_addr: SocketAddr,
    enable_web_ui: bool,
    shutdown: watch::Receiver<bool>,
) -> Result<(), ApiError> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|source| ApiError::Bind {
            addr: bind_addr,
            source,
        })?;
    let local_addr = listener.local_addr()?;
    info!(
        bind_addr = %local_addr,
        web_ui = enable_web_ui,
        "MME Control API HTTP/WebSocket server listening"
    );

    let router = build_router(engine, enable_web_ui);
    axum::serve(listener, router)
        .with_graceful_shutdown(wait_for_shutdown(shutdown))
        .await?;

    info!(bind_addr = %local_addr, "MME Control API server stopped cleanly");
    Ok(())
}

/// Binds `bind_addr` (supporting ephemeral `127.0.0.1:0` for testing), spawns the HTTP/WS server
/// onto the Tokio runtime, and returns `(bound_addr, join_handle)`.
pub async fn spawn_api_server(
    engine: Arc<MmeEngine>,
    bind_addr: SocketAddr,
    enable_web_ui: bool,
    shutdown: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<Result<(), ApiError>>), ApiError> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|source| ApiError::Bind {
            addr: bind_addr,
            source,
        })?;
    let local_addr = listener.local_addr()?;
    info!(
        bind_addr = %local_addr,
        web_ui = enable_web_ui,
        "MME Control API HTTP/WebSocket server spawned"
    );

    let router = build_router(engine, enable_web_ui);
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(wait_for_shutdown(shutdown))
            .await?;
        info!(bind_addr = %local_addr, "MME Control API server stopped cleanly");
        Ok(())
    });

    Ok((local_addr, handle))
}
