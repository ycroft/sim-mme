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
use std::net::Ipv4Addr;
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

/// Computes the host IPv4 address assigned to the virtual NIC interface for a given CIDR subnet.
///
/// For standard subnets (`prefix_len < 31`, e.g., `10.45.0.0/16`), selects the first usable
/// host address (`10.45.0.1`). For `/31` and `/32`, returns the CIDR address directly.
pub fn tun_interface_ipv4(cidr: Ipv4Cidr) -> Ipv4Addr {
    if cidr.prefix_len() < 31 {
        Ipv4Addr::from(u32::from(cidr.network()).saturating_add(1))
    } else {
        cidr.network()
    }
}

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
            let dev = WintunDevice::open(self.config.clone(), &resolved)?;
            Ok(Box::new(dev))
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

// ============================================================================
// Real Windows Wintun Virtual NIC Backend (Dynamic `wintun.dll` + IP Helper)
// ============================================================================

#[cfg(target_os = "windows")]
mod wintun_win {
    use super::*;

    use std::ffi::c_void;
    use std::path::Path;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};

    use libloading::Library;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS,
        ERROR_OBJECT_ALREADY_EXISTS, HANDLE, NO_ERROR, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET};
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    /// Default Wintun session ring capacity (4 MiB; must be power-of-2 in `128 KiB..=64 MiB`).
    pub const WINTUN_RING_CAPACITY: u32 = 0x0040_0000;

    /// Wait slice for `WaitForSingleObject` on the Wintun read event so shutdown stays responsive.
    const WINTUN_READ_WAIT_MS: u32 = 100;

    /// Tunnel type string registered with Windows NDIS for Wintun adapters.
    const WINTUN_TUNNEL_TYPE: &str = "MME-Simulator";

    type WintunAdapterHandle = *mut c_void;
    type WintunSessionHandle = *mut c_void;

    type FnWintunCreateAdapter = unsafe extern "system" fn(
        name: *const u16,
        tunnel_type: *const u16,
        requested_guid: *const GUID,
    ) -> WintunAdapterHandle;
    type FnWintunCloseAdapter = unsafe extern "system" fn(adapter: WintunAdapterHandle);
    type FnWintunStartSession = unsafe extern "system" fn(
        adapter: WintunAdapterHandle,
        capacity: u32,
    ) -> WintunSessionHandle;
    type FnWintunEndSession = unsafe extern "system" fn(session: WintunSessionHandle);
    type FnWintunGetReadWaitEvent =
        unsafe extern "system" fn(session: WintunSessionHandle) -> HANDLE;
    type FnWintunReceivePacket = unsafe extern "system" fn(
        session: WintunSessionHandle,
        packet_size: *mut u32,
    ) -> *mut u8;
    type FnWintunReleaseReceivePacket =
        unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
    type FnWintunAllocateSendPacket =
        unsafe extern "system" fn(session: WintunSessionHandle, packet_size: u32) -> *mut u8;
    type FnWintunSendPacket =
        unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
    type FnWintunGetAdapterLUID =
        unsafe extern "system" fn(adapter: WintunAdapterHandle, luid: *mut NET_LUID_LH);

    struct WintunApi {
        create_adapter: FnWintunCreateAdapter,
        close_adapter: FnWintunCloseAdapter,
        start_session: FnWintunStartSession,
        end_session: FnWintunEndSession,
        get_read_wait_event: FnWintunGetReadWaitEvent,
        receive_packet: FnWintunReceivePacket,
        release_receive_packet: FnWintunReleaseReceivePacket,
        allocate_send_packet: FnWintunAllocateSendPacket,
        send_packet: FnWintunSendPacket,
        get_adapter_luid: FnWintunGetAdapterLUID,
        _lib: Library,
    }

    // SAFETY: `WintunApi` holds immutable resolved function pointers and an owned `Library`.
    unsafe impl Send for WintunApi {}
    unsafe impl Sync for WintunApi {}

    impl WintunApi {
        fn load(dll_path: &Path) -> Result<Self, TransportError> {
            // SAFETY: Dynamically loads the caller-probed `wintun.dll`.
            let lib = unsafe { Library::new(dll_path) }.map_err(|err| {
                TransportError::UnsupportedBackend {
                    backend: "wintun".to_string(),
                    reason: format!(
                        "failed to load Wintun DLL '{}': {err}; ensure a matching x64 wintun.dll is installed",
                        dll_path.display()
                    ),
                }
            })?;

            // SAFETY: Resolves official Wintun C API symbols (`wintun.h`) while keeping `_lib`
            // alive inside `WintunApi` for the full lifetime of all function pointers.
            unsafe {
                let create_adapter: FnWintunCreateAdapter =
                    *load_wintun_sym(&lib, b"WintunCreateAdapter\0")?;
                let close_adapter: FnWintunCloseAdapter =
                    *load_wintun_sym(&lib, b"WintunCloseAdapter\0")?;
                let start_session: FnWintunStartSession =
                    *load_wintun_sym(&lib, b"WintunStartSession\0")?;
                let end_session: FnWintunEndSession =
                    *load_wintun_sym(&lib, b"WintunEndSession\0")?;
                let get_read_wait_event: FnWintunGetReadWaitEvent =
                    *load_wintun_sym(&lib, b"WintunGetReadWaitEvent\0")?;
                let receive_packet: FnWintunReceivePacket =
                    *load_wintun_sym(&lib, b"WintunReceivePacket\0")?;
                let release_receive_packet: FnWintunReleaseReceivePacket =
                    *load_wintun_sym(&lib, b"WintunReleaseReceivePacket\0")?;
                let allocate_send_packet: FnWintunAllocateSendPacket =
                    *load_wintun_sym(&lib, b"WintunAllocateSendPacket\0")?;
                let send_packet: FnWintunSendPacket =
                    *load_wintun_sym(&lib, b"WintunSendPacket\0")?;
                let get_adapter_luid: FnWintunGetAdapterLUID =
                    *load_wintun_sym(&lib, b"WintunGetAdapterLUID\0")?;

                Ok(Self {
                    create_adapter,
                    close_adapter,
                    start_session,
                    end_session,
                    get_read_wait_event,
                    receive_packet,
                    release_receive_packet,
                    allocate_send_packet,
                    send_packet,
                    get_adapter_luid,
                    _lib: lib,
                })
            }
        }
    }

    unsafe fn load_wintun_sym<'a, T>(
        lib: &'a Library,
        name: &[u8],
    ) -> Result<libloading::Symbol<'a, T>, TransportError> {
        lib.get::<T>(name).map_err(|err| TransportError::UnsupportedBackend {
            backend: "wintun".to_string(),
            reason: format!(
                "missing Wintun export '{}' in wintun.dll: {err}",
                String::from_utf8_lossy(name).trim_end_matches('\0')
            ),
        })
    }

    fn to_utf16_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn configure_adapter_ipv4(
        luid: NET_LUID_LH,
        ip: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<(), TransportError> {
        // SAFETY: `MIB_UNICASTIPADDRESS_ROW` is a plain C POD struct initialized by
        // `InitializeUnicastIpAddressEntry` before setting fields.
        let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };

        row.InterfaceLuid = luid;
        row.Address.Ipv4.sin_family = AF_INET;
        row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        row.OnLinkPrefixLength = prefix_len;
        row.DadState = IpDadStatePreferred;

        // SAFETY: `row` is fully initialized with a valid Wintun interface LUID and IPv4 address.
        let status = unsafe { CreateUnicastIpAddressEntry(&row) };
        if status == NO_ERROR || status == ERROR_OBJECT_ALREADY_EXISTS {
            Ok(())
        } else if status == ERROR_ACCESS_DENIED {
            Err(TransportError::UnsupportedBackend {
                backend: "wintun".to_string(),
                reason: format!(
                    "CreateUnicastIpAddressEntry({ip}/{prefix_len}) denied (ERROR_ACCESS_DENIED): Administrator privileges required"
                ),
            })
        } else {
            Err(TransportError::Io(std::io::Error::from_raw_os_error(
                status as i32,
            )))
        }
    }

    struct WintunInner {
        api: WintunApi,
        adapter: WintunAdapterHandle,
        session: WintunSessionHandle,
        read_event: HANDLE,
        closed: AtomicBool,
    }

    // SAFETY: Wintun adapter/session handles are thread-safe for concurrent receive/send per
    // Wintun specification, and `Drop` ends the session and closes the adapter before `_lib` drops.
    unsafe impl Send for WintunInner {}
    unsafe impl Sync for WintunInner {}

    impl Drop for WintunInner {
        fn drop(&mut self) {
            self.closed.store(true, Ordering::Release);
            if !self.session.is_null() {
                // SAFETY: `self.session` was created by `WintunStartSession`.
                unsafe { (self.api.end_session)(self.session) };
                self.session = ptr::null_mut();
            }
            if !self.adapter.is_null() {
                // SAFETY: `self.adapter` was created by `WintunCreateAdapter`.
                unsafe { (self.api.close_adapter)(self.adapter) };
                self.adapter = ptr::null_mut();
            }
        }
    }

    /// Real Windows Layer-3 virtual NIC backed by dynamically loaded `wintun.dll` and
    /// Win32 IP Helper API unicast IPv4 CIDR assignment.
    pub struct WintunDevice {
        config: TunConfig,
        assigned_ip: Ipv4Addr,
        inner: Arc<WintunInner>,
    }

    impl fmt::Debug for WintunDevice {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("WintunDevice")
                .field("config", &self.config)
                .field("assigned_ip", &self.assigned_ip)
                .finish()
        }
    }

    impl WintunDevice {
        /// Loads `wintun.dll` from `dll_path`, creates the virtual adapter, assigns the
        /// configured IPv4 CIDR address via IP Helper API, and starts a Wintun packet session.
        pub fn open(config: TunConfig, dll_path: &Path) -> Result<Self, TransportError> {
            config.validate()?;
            let api = WintunApi::load(dll_path)?;

            let name_w = to_utf16_nul(&config.name);
            let type_w = to_utf16_nul(WINTUN_TUNNEL_TYPE);

            // SAFETY: Valid NUL-terminated UTF-16 strings; null GUID lets Wintun generate one.
            let adapter =
                unsafe { (api.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), ptr::null()) };
            if adapter.is_null() {
                // SAFETY: `GetLastError` retrieves the Win32 error for the failed API call.
                let err = unsafe { GetLastError() };
                let reason = if err == ERROR_ACCESS_DENIED {
                    format!(
                        "WintunCreateAdapter('{}') denied (ERROR_ACCESS_DENIED): Administrator privileges are required to create a Windows Wintun adapter; use MemoryTunDevice for unprivileged testing",
                        config.name
                    )
                } else {
                    format!(
                        "WintunCreateAdapter('{}') failed with Win32 error {err} ({})",
                        config.name,
                        std::io::Error::from_raw_os_error(err as i32)
                    )
                };
                return Err(TransportError::UnsupportedBackend {
                    backend: "wintun".to_string(),
                    reason,
                });
            }

            // Retrieve adapter LUID and configure IPv4 CIDR via IP Helper API.
            // SAFETY: `luid` is a valid out-pointer for `WintunGetAdapterLUID`.
            let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
            unsafe { (api.get_adapter_luid)(adapter, &mut luid) };

            let assigned_ip = tun_interface_ipv4(config.ipv4_cidr);
            if let Err(err) =
                configure_adapter_ipv4(luid, assigned_ip, config.ipv4_cidr.prefix_len())
            {
                // SAFETY: Clean up the created adapter on IP configuration failure.
                unsafe { (api.close_adapter)(adapter) };
                return Err(err);
            }

            // Start packet ring session.
            // SAFETY: `adapter` is valid and `WINTUN_RING_CAPACITY` is a valid power-of-2 ring size.
            let session = unsafe { (api.start_session)(adapter, WINTUN_RING_CAPACITY) };
            if session.is_null() {
                let err = unsafe { GetLastError() };
                unsafe { (api.close_adapter)(adapter) };
                return Err(TransportError::UnsupportedBackend {
                    backend: "wintun".to_string(),
                    reason: format!(
                        "WintunStartSession('{}') failed with Win32 error {err}",
                        config.name
                    ),
                });
            }

            // SAFETY: `session` is valid.
            let read_event = unsafe { (api.get_read_wait_event)(session) };

            Ok(Self {
                config,
                assigned_ip,
                inner: Arc::new(WintunInner {
                    api,
                    adapter,
                    session,
                    read_event,
                    closed: AtomicBool::new(false),
                }),
            })
        }

        /// Returns the validated [`TunConfig`].
        pub fn config(&self) -> &TunConfig {
            &self.config
        }

        /// Returns the IPv4 address assigned to this Wintun interface.
        pub const fn assigned_ipv4(&self) -> Ipv4Addr {
            self.assigned_ip
        }
    }

    #[async_trait]
    impl TunDevice for WintunDevice {
        fn name(&self) -> &str {
            &self.config.name
        }

        fn mtu(&self) -> u16 {
            self.config.mtu
        }

        async fn read_packet(&self) -> Result<Bytes, TransportError> {
            let inner = Arc::clone(&self.inner);
            tokio::task::spawn_blocking(move || -> Result<Bytes, TransportError> {
                loop {
                    if inner.closed.load(Ordering::Acquire) {
                        return Err(TransportError::ChannelClosed);
                    }

                    let mut pkt_size: u32 = 0;
                    // SAFETY: `inner.session` is open while `inner` is alive.
                    let pkt_ptr =
                        unsafe { (inner.api.receive_packet)(inner.session, &mut pkt_size) };
                    if !pkt_ptr.is_null() {
                        // SAFETY: `WintunReceivePacket` returns `pkt_size` readable bytes valid
                        // until `WintunReleaseReceivePacket`.
                        let bytes = unsafe {
                            let slice = std::slice::from_raw_parts(pkt_ptr, pkt_size as usize);
                            let copied = Bytes::copy_from_slice(slice);
                            (inner.api.release_receive_packet)(inner.session, pkt_ptr);
                            copied
                        };
                        return Ok(bytes);
                    }

                    let err = unsafe { GetLastError() };
                    if err == ERROR_NO_MORE_ITEMS {
                        if inner.read_event.is_null() {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                            continue;
                        }
                        // SAFETY: `read_event` is an auto-reset event owned by the active session.
                        let wait =
                            unsafe { WaitForSingleObject(inner.read_event, WINTUN_READ_WAIT_MS) };
                        if wait == WAIT_OBJECT_0 || wait == WAIT_TIMEOUT {
                            continue;
                        }
                        return Err(TransportError::Io(std::io::Error::last_os_error()));
                    }

                    return Err(TransportError::Io(std::io::Error::from_raw_os_error(
                        err as i32,
                    )));
                }
            })
            .await
            .map_err(|err| TransportError::Io(std::io::Error::other(err.to_string())))?
        }

        async fn write_packet(&self, ip_packet: &[u8]) -> Result<(), TransportError> {
            if ip_packet.is_empty() {
                return Err(TransportError::InvalidPacket(
                    "cannot write empty L3 IP packet to Wintun device".to_string(),
                ));
            }
            if ip_packet.len() > self.config.mtu as usize {
                return Err(TransportError::InvalidPacket(format!(
                    "IP packet length {} exceeds Wintun '{}' MTU {}",
                    ip_packet.len(),
                    self.config.name,
                    self.config.mtu
                )));
            }
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(TransportError::ChannelClosed);
            }

            let pkt_len = u32::try_from(ip_packet.len()).map_err(|_| {
                TransportError::InvalidPacket("IP packet length exceeds u32".to_string())
            })?;

            // SAFETY: Allocates a writable slot of `pkt_len` bytes in Wintun's send ring,
            // copies the L3 IP packet into it, and commits it via `WintunSendPacket`.
            let dst = unsafe { (self.inner.api.allocate_send_packet)(self.inner.session, pkt_len) };
            if dst.is_null() {
                let err = unsafe { GetLastError() };
                if err == ERROR_BUFFER_OVERFLOW {
                    return Err(TransportError::Io(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "Wintun send ring buffer full (ERROR_BUFFER_OVERFLOW)",
                    )));
                }
                return Err(TransportError::Io(std::io::Error::from_raw_os_error(
                    err as i32,
                )));
            }

            unsafe {
                ptr::copy_nonoverlapping(ip_packet.as_ptr(), dst, ip_packet.len());
                (self.inner.api.send_packet)(self.inner.session, dst);
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "windows")]
pub use wintun_win::{WintunDevice, WINTUN_RING_CAPACITY};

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
