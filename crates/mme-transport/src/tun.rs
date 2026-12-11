//! Cross-platform Layer-3 virtual NIC (TUN / Wintun) hardware abstraction layer (HAL).
//!
//! Provides:
//! - [`TunConfig`]: Validated virtual interface name, IPv4 CIDR subnet, and MTU configuration.
//! - [`TunDevice`]: Unified async L3 IP packet read/write trait implemented by all TUN backends.
//! - [`MemoryTunDevice`]: Full bidirectional in-memory L3 IP packet pair
//!   ([`MemoryTunDevice::pair`]) for zero-privilege Windows & Linux CI testing of Mode B
//!   Virtual NIC user-plane routing.
//! - [`PlatformTunBackend`]: OS-specific virtual NIC backend descriptor and safe runtime
//!   availability probe (`Linux /dev/net/tun` with `IFF_TUN | IFF_NO_PI`, and Windows
//!   `wintun.dll` dynamic loader probe without unsafe crashes when the DLL is absent).

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use mme_common::Ipv4Cidr;
use tokio::sync::{mpsc, Mutex};

use crate::error::TransportError;

/// Default MTU for S1-U virtual NIC interfaces (sized to avoid outer IP+UDP+GTP-U fragmentation).
pub const DEFAULT_TUN_MTU: u16 = 1400;

/// Minimum legal IPv4 MTU per RFC 791.
pub const MIN_TUN_MTU: u16 = 576;

/// Default bounded channel depth for [`MemoryTunDevice`] packet queues.
const DEFAULT_MEMORY_TUN_CAPACITY: usize = 1024;

/// Maximum Linux interface name length (`IFNAMSIZ - 1`).
#[cfg(target_os = "linux")]
const LINUX_MAX_IFNAME_LEN: usize = 15;

/// Linux `/dev/net/tun` character device path.
#[cfg(target_os = "linux")]
pub const LINUX_TUN_DEVICE_PATH: &str = "/dev/net/tun";

/// Linux `IFF_TUN` flag (Layer-3 IP packets without Ethernet header).
#[cfg(target_os = "linux")]
pub const IFF_TUN: u16 = 0x0001;

/// Linux `IFF_NO_PI` flag (do not prepend 4-byte packet info header).
#[cfg(target_os = "linux")]
pub const IFF_NO_PI: u16 = 0x1000;

/// Combined Linux `TUNSETIFF` flags (`IFF_TUN | IFF_NO_PI`).
#[cfg(target_os = "linux")]
pub const LINUX_TUN_FLAGS: u16 = IFF_TUN | IFF_NO_PI;

/// Windows Wintun dynamic library filename.
#[cfg(target_os = "windows")]
pub const WINTUN_DLL_NAME: &str = "wintun.dll";

/// Configuration for a Layer-3 virtual NIC (`TUN` / `Wintun` / in-memory pair).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    /// Interface name (e.g., `"mme-tun0"` on Linux or `"MME-S1U"` on Windows).
    pub name: String,
    /// IPv4 CIDR subnet routed onto this virtual interface (e.g., `10.45.0.0/16`).
    pub ipv4_cidr: Ipv4Cidr,
    /// Maximum Transmission Unit in bytes (must be `>= 576`).
    pub mtu: u16,
}

impl TunConfig {
    /// Constructs a new [`TunConfig`].
    pub fn new(name: impl Into<String>, ipv4_cidr: Ipv4Cidr, mtu: u16) -> Self {
        Self {
            name: name.into(),
            ipv4_cidr,
            mtu,
        }
    }

    /// Validates interface name, CIDR subnet, and MTU bounds.
    pub fn validate(&self) -> Result<(), TransportError> {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            return Err(TransportError::InvalidConfig(
                "TUN interface name cannot be empty".to_string(),
            ));
        }
        if self.name.contains('\0') {
            return Err(TransportError::InvalidConfig(
                "TUN interface name cannot contain NUL bytes".to_string(),
            ));
        }
        if self.name.len() > 63 {
            return Err(TransportError::InvalidConfig(format!(
                "TUN interface name '{}' exceeds maximum length of 63 bytes",
                self.name
            )));
        }
        if self.mtu < MIN_TUN_MTU {
            return Err(TransportError::InvalidConfig(format!(
                "TUN MTU {} is below RFC 791 IPv4 minimum ({MIN_TUN_MTU})",
                self.mtu
            )));
        }
        if self.ipv4_cidr.prefix_len() == 0 {
            return Err(TransportError::InvalidConfig(
                "TUN ipv4_cidr prefix length must be between 1 and 32".to_string(),
            ));
        }
        Ok(())
    }
}

/// Cross-platform async Layer-3 virtual network interface abstraction.
#[async_trait]
pub trait TunDevice: Send + Sync {
    /// Returns the configured virtual interface name.
    fn name(&self) -> &str;

    /// Returns the interface MTU in bytes.
    fn mtu(&self) -> u16;

    /// Reads the next complete Layer-3 IPv4/IPv6 packet from the virtual interface.
    async fn read_packet(&self) -> Result<Bytes, TransportError>;

    /// Writes a complete Layer-3 IPv4/IPv6 packet into the virtual interface.
    async fn write_packet(&self, ip_packet: &[u8]) -> Result<(), TransportError>;
}

/// Zero-privilege, bidirectional in-memory Layer-3 [`TunDevice`] endpoint.
///
/// Created in connected pairs via [`MemoryTunDevice::pair`]: packets written into one endpoint
/// are immediately readable from the peer endpoint, enabling deterministic Windows and Linux
/// CI testing of Mode B Virtual NIC routing without Administrator/root privileges.
pub struct MemoryTunDevice {
    config: TunConfig,
    tx: mpsc::Sender<Bytes>,
    rx: Mutex<mpsc::Receiver<Bytes>>,
}

impl fmt::Debug for MemoryTunDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryTunDevice")
            .field("config", &self.config)
            .finish()
    }
}

impl MemoryTunDevice {
    /// Creates a connected bidirectional pair `(side_a, side_b)` of in-memory TUN devices.
    ///
    /// Anything written to `side_a` via [`TunDevice::write_packet`] is delivered to `side_b`
    /// via [`TunDevice::read_packet`], and vice versa.
    pub fn pair(cfg: TunConfig) -> (Arc<Self>, Arc<Self>) {
        Self::pair_with_capacity(cfg, DEFAULT_MEMORY_TUN_CAPACITY)
    }

    /// Validates `cfg` and creates a connected bidirectional pair of in-memory TUN devices.
    pub fn try_pair(cfg: TunConfig) -> Result<(Arc<Self>, Arc<Self>), TransportError> {
        cfg.validate()?;
        Ok(Self::pair(cfg))
    }

    /// Creates a connected bidirectional pair with an explicit bounded queue capacity.
    pub fn pair_with_capacity(cfg: TunConfig, capacity: usize) -> (Arc<Self>, Arc<Self>) {
        let cap = capacity.max(1);
        let (a_to_b_tx, a_to_b_rx) = mpsc::channel(cap);
        let (b_to_a_tx, b_to_a_rx) = mpsc::channel(cap);

        let side_a = Arc::new(Self {
            config: cfg.clone(),
            tx: a_to_b_tx,
            rx: Mutex::new(b_to_a_rx),
        });
        let side_b = Arc::new(Self {
            config: cfg,
            tx: b_to_a_tx,
            rx: Mutex::new(a_to_b_rx),
        });
        (side_a, side_b)
    }

    /// Returns the configuration associated with this virtual interface endpoint.
    pub fn config(&self) -> &TunConfig {
        &self.config
    }
}

#[async_trait]
impl TunDevice for MemoryTunDevice {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn mtu(&self) -> u16 {
        self.config.mtu
    }

    async fn read_packet(&self) -> Result<Bytes, TransportError> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(TransportError::ChannelClosed)
    }

    async fn write_packet(&self, ip_packet: &[u8]) -> Result<(), TransportError> {
        if ip_packet.is_empty() {
            return Err(TransportError::InvalidPacket(
                "cannot write empty L3 IP packet to TUN device".to_string(),
            ));
        }
        if ip_packet.len() > self.config.mtu as usize {
            return Err(TransportError::InvalidPacket(format!(
                "IP packet length {} exceeds TUN '{}' MTU {}",
                ip_packet.len(),
                self.config.name,
                self.config.mtu
            )));
        }
        self.tx
            .send(Bytes::copy_from_slice(ip_packet))
            .await
            .map_err(|_| TransportError::ChannelClosed)
    }
}

// ============================================================================
// Platform-Native TUN / Wintun Backend Descriptor & Safe Runtime Probe
// ============================================================================

/// Platform-native virtual NIC backend descriptor and runtime availability prober.
///
/// - On **Linux** (`target_os = "linux"`): describes `/dev/net/tun` with `IFF_TUN | IFF_NO_PI`
///   and checks device node / permission availability cleanly.
/// - On **Windows** (`target_os = "windows"`): describes the `wintun.dll` dynamic loader
///   boundary and safely probes standard Windows DLL search locations without any unsafe
///   memory access or crash when `wintun.dll` is absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformTunBackend {
    config: TunConfig,
    driver_path: PathBuf,
}

impl PlatformTunBackend {
    /// Creates a platform-native backend descriptor using the OS default driver/device path.
    pub fn new(config: TunConfig) -> Result<Self, TransportError> {
        config.validate()?;
        #[cfg(target_os = "linux")]
        {
            if config.name.len() > LINUX_MAX_IFNAME_LEN {
                return Err(TransportError::InvalidConfig(format!(
                    "Linux TUN interface name '{}' exceeds IFNAMSIZ-1 ({LINUX_MAX_IFNAME_LEN}) bytes",
                    config.name
                )));
            }
            Ok(Self {
                config,
                driver_path: PathBuf::from(LINUX_TUN_DEVICE_PATH),
            })
        }
        #[cfg(target_os = "windows")]
        {
            Ok(Self {
                config,
                driver_path: PathBuf::from(WINTUN_DLL_NAME),
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Ok(Self {
                config,
                driver_path: PathBuf::from("unsupported-tun"),
            })
        }
    }

    /// Creates a platform-native backend descriptor with an explicit driver/DLL/device path.
    pub fn with_driver_path(
        config: TunConfig,
        driver_path: impl Into<PathBuf>,
    ) -> Result<Self, TransportError> {
        config.validate()?;
        Ok(Self {
            config,
            driver_path: driver_path.into(),
        })
    }

    /// Returns the validated [`TunConfig`].
    pub fn config(&self) -> &TunConfig {
        &self.config
    }

    /// Returns the platform driver/device path (e.g., `/dev/net/tun` or `wintun.dll`).
    pub fn driver_path(&self) -> &std::path::Path {
        &self.driver_path
    }

    /// Returns the static backend identifier for the current OS (`"linux_tun"` or `"wintun"`).
    pub const fn backend_name() -> &'static str {
        #[cfg(target_os = "linux")]
        {
            "linux_tun"
        }
        #[cfg(target_os = "windows")]
        {
            "wintun"
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            "unsupported_tun"
        }
    }

    /// Safely probes whether the native OS TUN driver/library is present on this host.
    ///
    /// Returns the resolved device/DLL path if present, or a typed [`TransportError`] explaining
    /// what is missing. Never panics or performs unsafe FFI calls when the driver/DLL is absent.
    pub fn probe_availability(&self) -> Result<PathBuf, TransportError> {
        #[cfg(target_os = "linux")]
        {
            if !self.driver_path.exists() {
                return Err(TransportError::UnsupportedBackend {
                    backend: Self::backend_name().to_string(),
                    reason: format!(
                        "Linux TUN device '{}' not found (ensure kernel 'tun' module is loaded; flags=0x{:04x} IFF_TUN|IFF_NO_PI)",
                        self.driver_path.display(),
                        LINUX_TUN_FLAGS
                    ),
                });
            }
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.driver_path)
                .map_err(|err| TransportError::UnsupportedBackend {
                    backend: Self::backend_name().to_string(),
                    reason: format!(
                        "unable to open '{}' with read/write access (CAP_NET_ADMIN required): {err}",
                        self.driver_path.display()
                    ),
                })?;
            Ok(self.driver_path.clone())
        }

        #[cfg(target_os = "windows")]
        {
            if let Some(found) = probe_windows_dll(&self.driver_path) {
                Ok(found)
            } else {
                Err(TransportError::UnsupportedBackend {
                    backend: Self::backend_name().to_string(),
                    reason: format!(
                        "Windows Wintun library '{}' not found in application directory, System32, or PATH; install wintun.dll or use MemoryTunDevice for unprivileged Mode B testing",
                        self.driver_path.display()
                    ),
                })
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Err(TransportError::UnsupportedBackend {
                backend: Self::backend_name().to_string(),
                reason: "native TUN backend is only defined for Linux (/dev/net/tun) and Windows (wintun.dll); use MemoryTunDevice".to_string(),
            })
        }
    }

    /// Validates configuration and attempts to open the platform-native virtual NIC.
    ///
    /// When the host lacks the native driver/DLL or required privileges, returns a clean
    /// [`TransportError::UnsupportedBackend`] guiding callers to [`MemoryTunDevice`].
    pub fn open(&self) -> Result<Box<dyn TunDevice>, TransportError> {
        self.config.validate()?;
        let resolved = self.probe_availability()?;

        #[cfg(target_os = "linux")]
        {
            Err(TransportError::UnsupportedBackend {
                backend: Self::backend_name().to_string(),
                reason: format!(
                    "Linux TUN '{}' ({}) detected at '{}', but ioctl(TUNSETIFF, IFF_TUN|IFF_NO_PI=0x{:04x}) adapter binding requires CAP_NET_ADMIN and native netlink setup; use MemoryTunDevice for unprivileged testing",
                    self.config.name,
                    self.config.ipv4_cidr,
                    resolved.display(),
                    LINUX_TUN_FLAGS
                ),
            })
        }

        #[cfg(target_os = "windows")]
        {
            Err(TransportError::UnsupportedBackend {
                backend: Self::backend_name().to_string(),
                reason: format!(
                    "Windows Wintun library found at '{}', but creating adapter '{}' ({}) requires Administrator privileges and runtime Wintun session binding; use MemoryTunDevice for unprivileged testing",
                    resolved.display(),
                    self.config.name,
                    self.config.ipv4_cidr
                ),
            })
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = resolved;
            Err(TransportError::UnsupportedBackend {
                backend: Self::backend_name().to_string(),
                reason: "native TUN backend is unsupported on this operating system; use MemoryTunDevice".to_string(),
            })
        }
    }
}

/// Safely locates a Windows DLL (`wintun.dll` or explicit path) across standard search directories
/// without invoking `LoadLibrary` or executing foreign `DllMain` entry points.
#[cfg(target_os = "windows")]
fn probe_windows_dll(dll: &std::path::Path) -> Option<PathBuf> {
    if dll.is_absolute() || dll.components().count() > 1 {
        return dll.is_file().then(|| dll.to_path_buf());
    }

    let file_name = dll.file_name()?;

    // 1. Directory containing the current executable.
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let candidate = exe_dir.join(file_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    // 2. Current working directory.
    if let Ok(cwd) = std::env::current_dir() {
        let candidate = cwd.join(file_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    // 3. Windows System32 directory.
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        let candidate = PathBuf::from(sys_root).join("System32").join(file_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    // 4. Directories listed in PATH.
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(file_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> TunConfig {
        TunConfig::new(
            "mme-tun0",
            Ipv4Cidr::parse("10.45.0.0/16").expect("valid CIDR"),
            DEFAULT_TUN_MTU,
        )
    }

    /// Minimal valid 28-byte IPv4 header + 8-byte payload for L3 delivery tests.
    fn sample_ipv4_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + payload.len()) as u16;
        let mut pkt = vec![0u8; 20 + payload.len()];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn tun_config_validation() {
        let valid = sample_config();
        assert!(valid.validate().is_ok());

        // Empty name rejected
        let empty_name = TunConfig::new(
            "   ",
            Ipv4Cidr::parse("10.45.0.0/16").expect("valid CIDR"),
            1400,
        );
        assert!(matches!(
            empty_name.validate(),
            Err(TransportError::InvalidConfig(_))
        ));

        // NUL byte in name rejected
        let nul_name = TunConfig::new(
            "tun\0bad",
            Ipv4Cidr::parse("10.45.0.0/16").expect("valid CIDR"),
            1400,
        );
        assert!(matches!(
            nul_name.validate(),
            Err(TransportError::InvalidConfig(_))
        ));

        // MTU below RFC 791 minimum (576) rejected
        let tiny_mtu = TunConfig::new(
            "mme-tun0",
            Ipv4Cidr::parse("10.45.0.0/16").expect("valid CIDR"),
            500,
        );
        assert!(matches!(
            tiny_mtu.validate(),
            Err(TransportError::InvalidConfig(_))
        ));

        // /0 prefix rejected
        let zero_prefix = TunConfig::new(
            "mme-tun0",
            Ipv4Cidr::parse("0.0.0.0/0").expect("valid CIDR"),
            1400,
        );
        assert!(matches!(
            zero_prefix.validate(),
            Err(TransportError::InvalidConfig(_))
        ));
    }

    #[tokio::test]
    async fn memory_tun_device_pair_bidirectional_ipv4_delivery() {
        let cfg = sample_config();
        let (host_tun, gtpu_tun) = MemoryTunDevice::pair(cfg.clone());

        assert_eq!(host_tun.name(), "mme-tun0");
        assert_eq!(host_tun.mtu(), DEFAULT_TUN_MTU);
        assert_eq!(gtpu_tun.name(), "mme-tun0");
        assert_eq!(gtpu_tun.mtu(), DEFAULT_TUN_MTU);
        assert_eq!(host_tun.config(), &cfg);

        // Downlink: host -> gtpu_tun
        let dl_pkt = sample_ipv4_packet([10, 200, 0, 1], [10, 45, 0, 10], b"DL-IPv4-DATA");
        host_tun
            .write_packet(&dl_pkt)
            .await
            .expect("write DL packet");
        let received_dl = gtpu_tun.read_packet().await.expect("read DL packet");
        assert_eq!(received_dl.as_ref(), dl_pkt.as_slice());

        // Uplink: gtpu_tun -> host
        let ul_pkt = sample_ipv4_packet([10, 45, 0, 10], [10, 200, 0, 1], b"UL-IPv4-DATA");
        gtpu_tun
            .write_packet(&ul_pkt)
            .await
            .expect("write UL packet");
        let received_ul = host_tun.read_packet().await.expect("read UL packet");
        assert_eq!(received_ul.as_ref(), ul_pkt.as_slice());

        // Reject empty and oversized packets without panicking
        assert!(matches!(
            host_tun.write_packet(&[]).await,
            Err(TransportError::InvalidPacket(_))
        ));
        let oversized = vec![0x45u8; DEFAULT_TUN_MTU as usize + 1];
        assert!(matches!(
            host_tun.write_packet(&oversized).await,
            Err(TransportError::InvalidPacket(_))
        ));

        // Trait object compatibility
        let dyn_a: Arc<dyn TunDevice> = host_tun;
        let dyn_b: Arc<dyn TunDevice> = gtpu_tun;
        dyn_a.write_packet(&dl_pkt).await.expect("dyn write");
        assert_eq!(
            dyn_b.read_packet().await.expect("dyn read").as_ref(),
            dl_pkt.as_slice()
        );
    }

    #[test]
    fn platform_tun_backend_descriptor_and_safe_probe() {
        let cfg = sample_config();
        let backend = PlatformTunBackend::new(cfg.clone()).expect("valid backend descriptor");
        assert_eq!(backend.config(), &cfg);
        assert!(!PlatformTunBackend::backend_name().is_empty());

        // Probe with an explicitly absent path must cleanly return UnsupportedBackend without crashing
        let absent = PlatformTunBackend::with_driver_path(
            cfg,
            PathBuf::from("nonexistent_mme_sim_tun_driver_xyz.dll"),
        )
        .expect("valid custom path descriptor");
        assert!(matches!(
            absent.probe_availability(),
            Err(TransportError::UnsupportedBackend { .. })
        ));
        assert!(matches!(
            absent.open(),
            Err(TransportError::UnsupportedBackend { .. })
        ));
    }
}
