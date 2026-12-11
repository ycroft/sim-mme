//! MME simulator configuration schema, TOML loader, and semantic validator.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::CommonError;
use crate::types::{CipheringAlgorithm, IntegrityAlgorithm, PlmnId};

/// Parsed IPv4 CIDR block (e.g., `10.45.0.0/16`) for UE IP pool allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl Ipv4Cidr {
    /// Parses an IPv4 CIDR string (`a.b.c.d/prefix`), validating prefix length `0..=32`.
    pub fn parse(input: &str) -> Result<Self, CommonError> {
        let trimmed = input.trim();
        let Some((ip_str, prefix_str)) = trimmed.split_once('/') else {
            return Err(CommonError::InvalidIpv4Cidr {
                value: trimmed.to_string(),
                reason: "missing '/prefix' delimiter".to_string(),
            });
        };
        let ip = Ipv4Addr::from_str(ip_str).map_err(|_| CommonError::InvalidIpv4Cidr {
            value: trimmed.to_string(),
            reason: format!("invalid IPv4 address '{ip_str}'"),
        })?;
        let prefix_len: u8 = prefix_str.parse().map_err(|_| CommonError::InvalidIpv4Cidr {
            value: trimmed.to_string(),
            reason: format!("invalid prefix length '{prefix_str}'"),
        })?;
        if prefix_len > 32 {
            return Err(CommonError::InvalidIpv4Cidr {
                value: trimmed.to_string(),
                reason: format!("prefix length {prefix_len} exceeds 32"),
            });
        }
        let mask = Self::mask_for_prefix(prefix_len);
        let network = Ipv4Addr::from(u32::from(ip) & mask);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    const fn mask_for_prefix(prefix_len: u8) -> u32 {
        if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        }
    }

    /// Returns the masked network base address.
    pub const fn network(&self) -> Ipv4Addr {
        self.network
    }

    /// Returns the CIDR prefix length (`0..=32`).
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns the number of usable host addresses (excluding network and broadcast addresses).
    pub const fn usable_host_count(&self) -> u32 {
        if self.prefix_len >= 31 {
            0
        } else {
            let total: u64 = 1u64 << (32 - self.prefix_len);
            (total - 2) as u32
        }
    }

    /// Checks whether `addr` belongs to this CIDR subnet.
    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        let mask = Self::mask_for_prefix(self.prefix_len);
        (u32::from(addr) & mask) == u32::from(self.network)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Top-level MME simulator configuration deserialized from `config/mme.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmeConfig {
    pub mme: MmeIdentityConfig,
    pub s1_mme: S1MmeConfig,
    pub s1_u: S1UConfig,
    pub security: SecurityConfig,
    pub api: ApiConfig,
    pub pcap: PcapConfig,
    pub subscribers: SubscribersConfig,
}

/// MME identity and tracking area configuration (3GPP TS 36.413 `S1SetupResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmeIdentityConfig {
    pub name: String,
    pub plmn: PlmnId,
    pub mmegi: u16,
    pub mmec: u8,
    #[serde(default = "default_relative_capacity")]
    pub relative_capacity: u8,
    pub supported_tacs: Vec<u16>,
}

/// S1-MME control-plane SCTP transport backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SctpBackend {
    /// Pure-Rust userspace SCTP over IPv4/IPv6 Raw Socket (`IPPROTO_SCTP = 132`).
    UserspaceRaw,
    /// Pure-Rust userspace SCTP over Npcap L2 Ethernet carrier (recommended on Windows for real eNB).
    UserspaceNpcap,
    /// Native Linux kernel SCTP (`lksctp`).
    Lksctp,
    /// In-memory channel carrier for unit tests and virtual eNB loopback.
    Memory,
}

impl fmt::Display for SctpBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserspaceRaw => f.write_str("userspace_raw"),
            Self::UserspaceNpcap => f.write_str("userspace_npcap"),
            Self::Lksctp => f.write_str("lksctp"),
            Self::Memory => f.write_str("memory"),
        }
    }
}

/// S1-MME control-plane transport configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1MmeConfig {
    pub bind_addr: IpAddr,
    #[serde(default = "default_s1ap_port")]
    pub port: u16,
    #[serde(default = "default_sctp_backend")]
    pub sctp_backend: SctpBackend,
    #[serde(default)]
    pub npcap_interface: Option<String>,
    #[serde(default)]
    pub virtual_ip: Option<IpAddr>,
    #[serde(default)]
    pub vlan_id: Option<u16>,
    #[serde(default = "default_sctp_streams")]
    pub outbound_streams: u16,
    #[serde(default = "default_sctp_streams")]
    pub inbound_streams: u16,
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    #[serde(default = "default_max_heartbeat_missed")]
    pub max_heartbeat_missed: u32,
}

/// S1-U user-plane GTPv1-U & UE IP pool configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1UConfig {
    pub bind_addr: IpAddr,
    #[serde(default = "default_gtpu_port")]
    pub port: u16,
    pub ue_ipv4_cidr: String,
    pub dns_primary: Ipv4Addr,
    #[serde(default)]
    pub dns_secondary: Option<Ipv4Addr>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub enable_tun: bool,
    #[serde(default)]
    pub tun_name: Option<String>,
}

/// NAS / AS security algorithm selection priority lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub ciphering_order: Vec<CipheringAlgorithm>,
    pub integrity_order: Vec<IntegrityAlgorithm>,
}

/// HTTP REST / WebSocket control API and embedded Web UI configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiConfig {
    pub bind_addr: SocketAddr,
    #[serde(default = "default_true")]
    pub enable_web_ui: bool,
}

/// GTP-U recording mode inside native PCAPNG exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PcapGtpuMode {
    /// Do not mirror S1-U GTP-U packets into PCAPNG.
    Off,
    /// Record GTP-U + inner IP/TCP/UDP headers only (truncated payload for high throughput).
    #[default]
    HeadersOnly,
    /// Record complete GTP-U user-plane frames.
    Full,
}

impl fmt::Display for PcapGtpuMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("off"),
            Self::HeadersOnly => f.write_str("headers_only"),
            Self::Full => f.write_str("full"),
        }
    }
}

/// Native PCAPNG real-time packet capture configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_pcap_dir")]
    pub output_dir: PathBuf,
    #[serde(default)]
    pub gtpu_mode: PcapGtpuMode,
}

/// Local HSS subscriber database source configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscribersConfig {
    pub file: PathBuf,
}

const fn default_relative_capacity() -> u8 {
    255
}

const fn default_s1ap_port() -> u16 {
    36412
}

const fn default_sctp_backend() -> SctpBackend {
    SctpBackend::UserspaceRaw
}

const fn default_sctp_streams() -> u16 {
    16
}

const fn default_heartbeat_interval_ms() -> u64 {
    5_000
}

const fn default_max_heartbeat_missed() -> u32 {
    3
}

const fn default_gtpu_port() -> u16 {
    2152
}

const fn default_mtu() -> u16 {
    1400
}

const fn default_true() -> bool {
    true
}

fn default_pcap_dir() -> PathBuf {
    PathBuf::from("./captures")
}

impl MmeConfig {
    /// Loads and semantically validates an `MmeConfig` from a TOML file on disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, CommonError> {
        let path_ref = path.as_ref();
        let content = std::fs::read_to_string(path_ref).map_err(|source| CommonError::ConfigIo {
            path: path_ref.display().to_string(),
            source,
        })?;
        let cfg: Self = toml::from_str(&content).map_err(|source| CommonError::ConfigParse {
            path: path_ref.display().to_string(),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parses and semantically validates an `MmeConfig` from a TOML string.
    pub fn from_toml_str(content: &str) -> Result<Self, CommonError> {
        let cfg: Self = toml::from_str(content).map_err(|source| CommonError::ConfigParse {
            path: "<inline>".to_string(),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Returns the parsed `Ipv4Cidr` for the UE IPv4 pool.
    pub fn ue_ipv4_cidr(&self) -> Result<Ipv4Cidr, CommonError> {
        Ipv4Cidr::parse(&self.s1_u.ue_ipv4_cidr)
    }

    /// Performs semantic validation across all configuration sections.
    pub fn validate(&self) -> Result<(), CommonError> {
        // MME identity validation
        let name_trimmed = self.mme.name.trim();
        if name_trimmed.is_empty() || name_trimmed.len() > 150 {
            return Err(CommonError::ConfigValidation {
                field: "mme.name".to_string(),
                reason: "MME name must be 1..=150 characters (TS 36.413 MMEname)".to_string(),
            });
        }
        if self.mme.supported_tacs.is_empty() {
            return Err(CommonError::ConfigValidation {
                field: "mme.supported_tacs".to_string(),
                reason: "at least one supported TAC must be configured".to_string(),
            });
        }

        // S1-MME validation
        if self.s1_mme.port == 0 {
            return Err(CommonError::ConfigValidation {
                field: "s1_mme.port".to_string(),
                reason: "S1-MME SCTP port must be non-zero (standard is 36412)".to_string(),
            });
        }
        if self.s1_mme.outbound_streams == 0 || self.s1_mme.inbound_streams == 0 {
            return Err(CommonError::ConfigValidation {
                field: "s1_mme.outbound_streams / inbound_streams".to_string(),
                reason: "SCTP stream counts must be at least 1".to_string(),
            });
        }
        if self.s1_mme.max_heartbeat_missed == 0 {
            return Err(CommonError::ConfigValidation {
                field: "s1_mme.max_heartbeat_missed".to_string(),
                reason: "max_heartbeat_missed must be at least 1".to_string(),
            });
        }
        if let Some(vlan_id) = self.s1_mme.vlan_id {
            if !(1..=4094).contains(&vlan_id) {
                return Err(CommonError::ConfigValidation {
                    field: "s1_mme.vlan_id".to_string(),
                    reason: format!("802.1Q VLAN ID {vlan_id} must be in 1..=4094"),
                });
            }
        }
        if self.s1_mme.sctp_backend == SctpBackend::UserspaceNpcap {
            let has_iface = self
                .s1_mme
                .npcap_interface
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if !has_iface {
                return Err(CommonError::ConfigValidation {
                    field: "s1_mme.npcap_interface".to_string(),
                    reason: "npcap_interface is required when sctp_backend = 'userspace_npcap'"
                        .to_string(),
                });
            }
            if self.s1_mme.virtual_ip.is_none() {
                return Err(CommonError::ConfigValidation {
                    field: "s1_mme.virtual_ip".to_string(),
                    reason: "virtual_ip is required when sctp_backend = 'userspace_npcap'"
                        .to_string(),
                });
            }
        }

        // S1-U validation
        if self.s1_u.port == 0 {
            return Err(CommonError::ConfigValidation {
                field: "s1_u.port".to_string(),
                reason: "S1-U GTP-U port must be non-zero (standard is 2152)".to_string(),
            });
        }
        let cidr = Ipv4Cidr::parse(&self.s1_u.ue_ipv4_cidr)?;
        if cidr.usable_host_count() < 2 {
            return Err(CommonError::ConfigValidation {
                field: "s1_u.ue_ipv4_cidr".to_string(),
                reason: format!(
                    "UE IPv4 pool '{cidr}' must have at least 2 usable host addresses (prefix <= 30)"
                ),
            });
        }
        if !(576..=9000).contains(&self.s1_u.mtu) {
            return Err(CommonError::ConfigValidation {
                field: "s1_u.mtu".to_string(),
                reason: format!("MTU {} outside supported range 576..=9000", self.s1_u.mtu),
            });
        }

        // Security algorithm priority lists
        if self.security.ciphering_order.is_empty() {
            return Err(CommonError::ConfigValidation {
                field: "security.ciphering_order".to_string(),
                reason: "at least one ciphering algorithm must be specified".to_string(),
            });
        }
        let mut seen_eea = HashSet::new();
        for &alg in &self.security.ciphering_order {
            if !seen_eea.insert(alg) {
                return Err(CommonError::ConfigValidation {
                    field: "security.ciphering_order".to_string(),
                    reason: format!("duplicate ciphering algorithm {alg}"),
                });
            }
        }

        if self.security.integrity_order.is_empty() {
            return Err(CommonError::ConfigValidation {
                field: "security.integrity_order".to_string(),
                reason: "at least one integrity algorithm must be specified".to_string(),
            });
        }
        let mut seen_eia = HashSet::new();
        for &alg in &self.security.integrity_order {
            if !seen_eia.insert(alg) {
                return Err(CommonError::ConfigValidation {
                    field: "security.integrity_order".to_string(),
                    reason: format!("duplicate integrity algorithm {alg}"),
                });
            }
        }

        // API validation
        if self.api.bind_addr.port() == 0 {
            return Err(CommonError::ConfigValidation {
                field: "api.bind_addr".to_string(),
                reason: "API port must be non-zero".to_string(),
            });
        }

        // PCAP validation
        if self.pcap.enabled && self.pcap.output_dir.as_os_str().is_empty() {
            return Err(CommonError::ConfigValidation {
                field: "pcap.output_dir".to_string(),
                reason: "output_dir cannot be empty when PCAP is enabled".to_string(),
            });
        }

        // Subscribers file path validation
        if self.subscribers.file.as_os_str().is_empty() {
            return Err(CommonError::ConfigValidation {
                field: "subscribers.file".to_string(),
                reason: "subscribers CSV file path cannot be empty".to_string(),
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_TOML: &str = r#"
[mme]
name = "mme-sim-test"
plmn = { mcc = "001", mnc = "01" }
mmegi = 32768
mmec = 1
relative_capacity = 255
supported_tacs = [1, 7]

[s1_mme]
bind_addr = "127.0.0.1"
port = 36412
sctp_backend = "memory"

[s1_u]
bind_addr = "127.0.0.1"
port = 2152
ue_ipv4_cidr = "10.45.0.0/16"
dns_primary = "8.8.8.8"
dns_secondary = "1.1.1.1"
mtu = 1400
enable_tun = false

[security]
ciphering_order = ["EEA2", "EEA1", "EEA3", "EEA0"]
integrity_order = ["EIA2", "EIA1", "EIA3", "EIA0"]

[api]
bind_addr = "127.0.0.1:8080"
enable_web_ui = true

[pcap]
enabled = true
output_dir = "./captures"
gtpu_mode = "headers_only"

[subscribers]
file = "config/subscribers.csv"
"#;

    #[test]
    fn parse_and_validate_sample_config() {
        let cfg = MmeConfig::from_toml_str(SAMPLE_TOML).expect("valid config");
        assert_eq!(cfg.mme.plmn, PlmnId::parse("001", "01").unwrap());
        assert_eq!(cfg.s1_mme.sctp_backend, SctpBackend::Memory);
        assert_eq!(cfg.s1_mme.heartbeat_interval_ms, 5_000);
        assert_eq!(cfg.s1_mme.max_heartbeat_missed, 3);
        let cidr = cfg.ue_ipv4_cidr().unwrap();
        assert_eq!(cidr.usable_host_count(), 65534);
        assert!(cidr.contains(Ipv4Addr::new(10, 45, 1, 2)));
        assert!(!cidr.contains(Ipv4Addr::new(10, 46, 0, 1)));
    }

    #[test]
    fn reject_zero_max_heartbeat_missed() {
        let bad_hb = SAMPLE_TOML.replace(
            "sctp_backend = \"memory\"",
            "sctp_backend = \"memory\"\nmax_heartbeat_missed = 0",
        );
        assert!(MmeConfig::from_toml_str(&bad_hb).is_err());

        let custom_hb = SAMPLE_TOML.replace(
            "sctp_backend = \"memory\"",
            "sctp_backend = \"memory\"\nheartbeat_interval_ms = 10000\nmax_heartbeat_missed = 5",
        );
        let cfg = MmeConfig::from_toml_str(&custom_hb).expect("valid custom heartbeat config");
        assert_eq!(cfg.s1_mme.heartbeat_interval_ms, 10_000);
        assert_eq!(cfg.s1_mme.max_heartbeat_missed, 5);
    }

    #[test]
    fn reject_invalid_cidr_and_npcap_missing_fields() {
        let bad_cidr = SAMPLE_TOML.replace("10.45.0.0/16", "10.45.0.1/31");
        assert!(MmeConfig::from_toml_str(&bad_cidr).is_err());

        let bad_npcap = SAMPLE_TOML.replace("\"memory\"", "\"userspace_npcap\"");
        assert!(MmeConfig::from_toml_str(&bad_npcap).is_err());

        let bad_tacs = SAMPLE_TOML.replace("[1, 7]", "[]");
        assert!(MmeConfig::from_toml_str(&bad_tacs).is_err());
    }

    #[test]
    fn plmn_string_syntax_also_deserializes() {
        let with_string_plmn = SAMPLE_TOML.replace("{ mcc = \"001\", mnc = \"01\" }", "\"310-410\"");
        let cfg = MmeConfig::from_toml_str(&with_string_plmn).expect("string PLMN valid");
        assert_eq!(cfg.mme.plmn, PlmnId::parse("310", "410").unwrap());
    }
}
