//! `mme-common` — Shared 3GPP types, configuration schema, local HSS subscriber store, and errors.
//!
//! This crate forms the zero-dependency-cycle foundation of the `mme-simulator` workspace.

pub mod config;
pub mod error;
pub mod subscriber;
pub mod types;

pub use config::{
    ApiConfig, Ipv4Cidr, MmeConfig, MmeIdentityConfig, PcapConfig, PcapGtpuMode, S1MmeConfig,
    S1UConfig, SctpBackend, SecurityConfig, SubscribersConfig,
};
pub use error::CommonError;
pub use subscriber::{
    decode_fixed_hex, load_subscribers_csv, parse_subscribers_csv, write_subscribers_csv,
    SubscriberRecord, SubscriberStore, SUBSCRIBER_CSV_HEADER,
};
pub use types::{
    AuthAlgorithm, CipheringAlgorithm, Ebi, Ecgi, EnbUeS1apId, Guti, Imsi, IntegrityAlgorithm,
    MmeUeS1apId, PlmnId, Qci, STmsi, Tai, Teid,
};

/// Crate version string from Cargo package metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
