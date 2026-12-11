//! Error types for 3GPP EPS security and cryptographic operations.

use thiserror::Error;

/// Errors returned by `mme-crypto` authentication, resynchronization, and key derivation routines.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// Milenage authentication requires a 128-bit `OPc` (derived from `OP` or pre-provisioned).
    #[error("missing OPc for Milenage authentication algorithm")]
    MissingOpc,

    /// 3GPP AKA sequence number must fit within 48 bits (`0..=0x0000_FFFF_FFFF_FFFF`).
    #[error("invalid 48-bit SQN {sqn:#x}: exceeds maximum 0x0000_FFFF_FFFF_FFFF")]
    InvalidSqn { sqn: u64 },

    /// Constant-time verification of `MAC-S` failed during AUTS resynchronization.
    #[error("AUTS MAC-S verification failed")]
    MacMismatch,

    /// Invalid bearer identity (must fit in 5 bits, `0..=31`).
    #[error("invalid 5-bit bearer identity {bearer}: expected 0..=31")]
    InvalidBearer { bearer: u8 },
}
