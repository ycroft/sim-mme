//! Linux-only native kernel `lksctp` backend stub.
//!
//! This module is compiled exclusively under `#[cfg(target_os = "linux")]` so that
//! Windows builds never reference or leak Linux kernel SCTP headers/symbols.

use std::net::SocketAddr;

use async_trait::async_trait;

use crate::error::TransportError;
use crate::sctp::{SctpAssociation, SctpListener};

/// Returns `true` when compiled on Linux with the `lksctp` Cargo feature enabled.
pub const fn is_lksctp_feature_enabled() -> bool {
    cfg!(feature = "lksctp")
}

/// Placeholder handle for the optional Linux kernel `lksctp` listener backend.
#[derive(Debug)]
pub struct LksctpListener {
    local_addr: SocketAddr,
}

impl LksctpListener {
    /// Attempts to bind a Linux kernel `lksctp` listener.
    ///
    /// Currently returns [`TransportError::UnsupportedBackend`] until native `IPPROTO_SCTP`
    /// `SOCK_STREAM` / `sctp_sndrcvinfo` cmsg bindings are enabled in a later milestone.
    pub fn bind(addr: SocketAddr) -> Result<Self, TransportError> {
        let _ = addr;
        Err(TransportError::UnsupportedBackend {
            backend: "lksctp".to_string(),
            reason: if is_lksctp_feature_enabled() {
                "native Linux lksctp socket bindings are not yet enabled; use UserspaceRaw or UdpEncap"
                    .to_string()
            } else {
                "built without `--features lksctp`; use UserspaceRaw or rebuild with `--features lksctp`"
                    .to_string()
            },
        })
    }
}

#[async_trait]
impl SctpListener for LksctpListener {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    async fn accept(&self) -> Result<Box<dyn SctpAssociation>, TransportError> {
        Err(TransportError::UnsupportedBackend {
            backend: "lksctp".to_string(),
            reason: "lksctp listener accept is stubbed".to_string(),
        })
    }
}
