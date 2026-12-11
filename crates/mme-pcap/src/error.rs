//! Typed errors for the native PCAPNG capture engine.

use std::path::PathBuf;
use thiserror::Error;

/// Errors produced by PCAPNG synthesis, file I/O, or session management.
#[derive(Debug, Error)]
pub enum PcapError {
    /// Underlying filesystem I/O failure.
    #[error("PCAP I/O error for '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The background PCAPNG writer thread exited unexpectedly before returning statistics.
    #[error("PCAP background writer terminated unexpectedly")]
    WriterClosed,

    /// Requested capture session ID does not exist.
    #[error("PCAP session '{id}' not found")]
    SessionNotFound { id: String },

    /// Provided capture session name is empty or invalid.
    #[error("invalid PCAP session name '{name}': {reason}")]
    InvalidSessionName { name: String, reason: String },

    /// Malformed or unsupported PCAPNG block encountered during parsing/validation.
    #[error("invalid PCAPNG block: {0}")]
    InvalidBlock(String),
}
