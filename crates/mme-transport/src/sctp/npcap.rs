//! Real Windows Npcap Layer-2 virtual-IP SCTP carrier (`wpcap.dll` dynamic loader).
//!
//! Uses runtime `libloading` against `C:\Windows\System32\Npcap\wpcap.dll` (fallback `wpcap.dll`)
//! with zero link-time SDK `.lib` dependencies.
//!
//! Why L2 Virtual-IP on Windows?
//! Because Windows lacks a native kernel SCTP stack (`IPPROTO_SCTP = 132`), sending bare SCTP
//! `INIT` packets to a Windows host IP causes the OS to reply with `ICMP Protocol Unreachable`.
//! By operating directly at Layer 2 with an independent virtual IPv4 address + pure-Rust
//! [`L2FrameProcessor`] (Ethernet II + optional 802.1Q VLAN + ARP responder + IPv4 SCTP),
//! Windows never sees the virtual IP as its own and never emits ICMP unreachable responses.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use async_trait::async_trait;
use bytes::Bytes;

use crate::error::TransportError;
use crate::sctp::carrier::IpPacketCarrier;
use crate::sctp::l2::{MacAddr, VlanTag, DEFAULT_VIRTUAL_MAC};

/// Information about a capture-capable network adapter enumerated by Npcap (`pcap_findalldevs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpcapAdapterInfo {
    /// Npcap device identifier (e.g., `\Device\NPF_{GUID}`).
    pub name: String,
    /// Optional human-readable adapter description.
    pub description: Option<String>,
    /// IPv4 addresses currently assigned to this adapter by the OS.
    pub ipv4_addrs: Vec<Ipv4Addr>,
}

/// Configuration for the Windows L2 Npcap virtual-IP SCTP carrier.
///
/// Using an independent virtual IP on the physical NIC via Npcap L2 framing + ARP responder
/// prevents the Windows OS TCP/IP stack from emitting `ICMP Protocol Unreachable (Type 3, Code 2)`
/// when a real eNodeB sends bare `IPPROTO_SCTP (132)` `INIT` packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpcapCarrierConfig {
    /// Physical NIC device identifier (e.g., `\Device\NPF_{GUID}` or friendly adapter description).
    pub interface_name: String,
    /// Dedicated virtual MME IP address not bound to the Windows OS IP stack.
    pub virtual_ip: IpAddr,
    /// Optional subnet mask for ARP / next-hop resolution.
    pub subnet_mask: Option<Ipv4Addr>,
    /// Optional default gateway IPv4 address for off-subnet eNodeBs (legacy alias).
    pub gateway: Option<Ipv4Addr>,
    /// Optional default gateway IPv4 address for off-subnet eNodeBs.
    pub gateway_ip: Option<Ipv4Addr>,
    /// Optional IEEE 802.1Q VLAN tag (`1..=4094`).
    pub vlan_id: Option<u16>,
    /// Optional virtual MAC address (legacy alias; defaults to `02:4D:4D:45:00:01`).
    pub local_mac: Option<[u8; 6]>,
    /// Optional virtual MAC address (takes precedence over `local_mac`; defaults to `02:4D:4D:45:00:01`).
    pub virtual_mac: Option<[u8; 6]>,
    /// Optional static peer/gateway MAC override (bypasses ARP lookup when set).
    pub peer_mac_override: Option<[u8; 6]>,
    /// Local SCTP port (typically `36412`).
    pub local_port: u16,
}

impl NpcapCarrierConfig {
    /// Constructs a new [`NpcapCarrierConfig`] with sensible defaults (`virtual_mac = 02:4D:4D:45:00:01`).
    pub fn new(interface_name: impl Into<String>, virtual_ip: IpAddr, local_port: u16) -> Self {
        Self {
            interface_name: interface_name.into(),
            virtual_ip,
            subnet_mask: None,
            gateway: None,
            gateway_ip: None,
            vlan_id: None,
            local_mac: None,
            virtual_mac: None,
            peer_mac_override: None,
            local_port,
        }
    }

    /// Validates Npcap virtual-IP carrier configuration parameters.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.interface_name.trim().is_empty() {
            return Err(TransportError::InvalidConfig(
                "npcap interface_name cannot be empty".to_string(),
            ));
        }
        if self.interface_name.contains('\0') {
            return Err(TransportError::InvalidConfig(
                "npcap interface_name cannot contain NUL bytes".to_string(),
            ));
        }
        if !self.virtual_ip.is_ipv4() {
            return Err(TransportError::InvalidConfig(
                "npcap virtual_ip currently requires an IPv4 address".to_string(),
            ));
        }
        if let Some(vlan) = self.vlan_id {
            let _ = VlanTag::new(vlan)?;
        }
        let mac = self.effective_virtual_mac();
        if !mac.is_unicast() {
            return Err(TransportError::InvalidConfig(format!(
                "npcap virtual MAC {mac} must be a non-zero unicast MAC address"
            )));
        }
        if let Some(peer_mac) = self.peer_mac_override {
            let m = MacAddr(peer_mac);
            if !m.is_unicast() {
                return Err(TransportError::InvalidConfig(format!(
                    "npcap peer_mac_override {m} must be a non-zero unicast MAC address"
                )));
            }
        }
        Ok(())
    }

    /// Returns the logical local `SocketAddr` advertised by this Npcap virtual endpoint.
    pub fn local_socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.virtual_ip, self.local_port)
    }

    /// Returns the virtual IPv4 address (validated).
    pub fn virtual_ipv4(&self) -> Result<Ipv4Addr, TransportError> {
        match self.virtual_ip {
            IpAddr::V4(v4) => Ok(v4),
            IpAddr::V6(_) => Err(TransportError::InvalidConfig(
                "npcap virtual_ip currently requires an IPv4 address".to_string(),
            )),
        }
    }

    /// Returns the effective virtual MAC (`virtual_mac` > `local_mac` > `02:4D:4D:45:00:01`).
    pub fn effective_virtual_mac(&self) -> MacAddr {
        MacAddr(
            self.virtual_mac
                .or(self.local_mac)
                .unwrap_or(DEFAULT_VIRTUAL_MAC),
        )
    }

    /// Returns the effective default gateway IPv4 address (`gateway_ip` > `gateway`).
    pub fn effective_gateway_ip(&self) -> Option<Ipv4Addr> {
        self.gateway_ip.or(self.gateway)
    }
}

// ============================================================================
// Windows Real Npcap Implementation (Dynamic `wpcap.dll` via `libloading`)
// ============================================================================

#[cfg(windows)]
mod imp {
    use super::*;

    use std::ffi::{CStr, CString};
    use std::net::SocketAddrV4;
    use std::os::raw::{c_char, c_int, c_long, c_uint, c_void};
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use libloading::Library;
    use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};
    use tracing::{debug, trace, warn};

    use crate::sctp::l2::{build_npcap_bpf_filter, L2FrameProcessor, L2RxAction};

    /// `LOAD_WITH_ALTERED_SEARCH_PATH` so `C:\Windows\System32\Npcap\wpcap.dll` resolves
    /// its sibling `Packet.dll` from the same `Npcap` directory.
    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;

    const PCAP_ERRBUF_SIZE: usize = 256;
    const PCAP_NETMASK_UNKNOWN: u32 = 0xFFFF_FFFF;
    const NPCAP_SNAPLEN: c_int = 65_535;
    const NPCAP_PROMISC: c_int = 1;
    const NPCAP_READ_TIMEOUT_MS: c_int = 5;
    const NPCAP_RX_CHANNEL_CAPACITY: usize = 1024;
    const ARP_WAIT_TIMEOUT: Duration = Duration::from_millis(250);
    const AF_INET_WIN: u16 = 2;

    #[repr(C)]
    struct PcapT {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct TimeValWin {
        tv_sec: c_long,
        tv_usec: c_long,
    }

    #[repr(C)]
    struct PcapPkthdr {
        ts: TimeValWin,
        caplen: u32,
        len: u32,
    }

    #[repr(C)]
    struct BpfProgram {
        bf_len: c_uint,
        bf_insns: *mut c_void,
    }

    #[repr(C)]
    struct SockAddrWin {
        sa_family: u16,
        sa_data: [u8; 14],
    }

    #[repr(C)]
    struct SockAddrInWin {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct PcapAddr {
        next: *mut PcapAddr,
        addr: *mut SockAddrWin,
        netmask: *mut SockAddrWin,
        broadaddr: *mut SockAddrWin,
        dstaddr: *mut SockAddrWin,
    }

    #[repr(C)]
    struct PcapIf {
        next: *mut PcapIf,
        name: *mut c_char,
        description: *mut c_char,
        addresses: *mut PcapAddr,
        flags: u32,
    }

    type FnPcapFindAllDevs =
        unsafe extern "C" fn(alldevsp: *mut *mut PcapIf, errbuf: *mut c_char) -> c_int;
    type FnPcapFreeAllDevs = unsafe extern "C" fn(alldevs: *mut PcapIf);
    type FnPcapOpenLive = unsafe extern "C" fn(
        device: *const c_char,
        snaplen: c_int,
        promisc: c_int,
        to_ms: c_int,
        errbuf: *mut c_char,
    ) -> *mut PcapT;
    type FnPcapClose = unsafe extern "C" fn(p: *mut PcapT);
    type FnPcapCompile = unsafe extern "C" fn(
        p: *mut PcapT,
        fp: *mut BpfProgram,
        str_: *const c_char,
        optimize: c_int,
        netmask: u32,
    ) -> c_int;
    type FnPcapSetFilter = unsafe extern "C" fn(p: *mut PcapT, fp: *mut BpfProgram) -> c_int;
    type FnPcapFreeCode = unsafe extern "C" fn(fp: *mut BpfProgram);
    type FnPcapNextEx = unsafe extern "C" fn(
        p: *mut PcapT,
        pkt_header: *mut *const PcapPkthdr,
        pkt_data: *mut *const u8,
    ) -> c_int;
    type FnPcapSendPacket =
        unsafe extern "C" fn(p: *mut PcapT, buf: *const u8, size: c_int) -> c_int;
    type FnPcapGetErr = unsafe extern "C" fn(p: *mut PcapT) -> *const c_char;
    type FnPcapLibVersion = unsafe extern "C" fn() -> *const c_char;

    /// Loaded `wpcap.dll` handle and resolved C FFI symbols.
    ///
    /// Note: `_lib` must remain alive for at least as long as any function pointer or `pcap_t*`
    /// handle derived from it is in use.
    struct WpcapApi {
        pcap_findalldevs: FnPcapFindAllDevs,
        pcap_freealldevs: FnPcapFreeAllDevs,
        pcap_open_live: FnPcapOpenLive,
        pcap_close: FnPcapClose,
        pcap_compile: FnPcapCompile,
        pcap_setfilter: FnPcapSetFilter,
        pcap_freecode: FnPcapFreeCode,
        pcap_next_ex: FnPcapNextEx,
        pcap_sendpacket: FnPcapSendPacket,
        pcap_geterr: FnPcapGetErr,
        pcap_lib_version: FnPcapLibVersion,
        _lib: Library,
    }

    // SAFETY: `WpcapApi` holds immutable resolved function pointers and an owned `Library`.
    unsafe impl Send for WpcapApi {}
    unsafe impl Sync for WpcapApi {}

    impl WpcapApi {
        fn load() -> Result<Self, TransportError> {
            let lib = load_wpcap_library()?;

            // SAFETY: We resolve standard Npcap / WinPcap C ABI symbols from `wpcap.dll` and copy
            // the function pointers while retaining `_lib` inside `WpcapApi` so the DLL stays mapped
            // for the entire lifetime of the symbols.
            unsafe {
                let pcap_findalldevs: FnPcapFindAllDevs =
                    *load_sym(&lib, b"pcap_findalldevs\0")?;
                let pcap_freealldevs: FnPcapFreeAllDevs =
                    *load_sym(&lib, b"pcap_freealldevs\0")?;
                let pcap_open_live: FnPcapOpenLive = *load_sym(&lib, b"pcap_open_live\0")?;
                let pcap_close: FnPcapClose = *load_sym(&lib, b"pcap_close\0")?;
                let pcap_compile: FnPcapCompile = *load_sym(&lib, b"pcap_compile\0")?;
                let pcap_setfilter: FnPcapSetFilter = *load_sym(&lib, b"pcap_setfilter\0")?;
                let pcap_freecode: FnPcapFreeCode = *load_sym(&lib, b"pcap_freecode\0")?;
                let pcap_next_ex: FnPcapNextEx = *load_sym(&lib, b"pcap_next_ex\0")?;
                let pcap_sendpacket: FnPcapSendPacket = *load_sym(&lib, b"pcap_sendpacket\0")?;
                let pcap_geterr: FnPcapGetErr = *load_sym(&lib, b"pcap_geterr\0")?;
                let pcap_lib_version: FnPcapLibVersion =
                    *load_sym(&lib, b"pcap_lib_version\0")?;

                Ok(Self {
                    pcap_findalldevs,
                    pcap_freealldevs,
                    pcap_open_live,
                    pcap_close,
                    pcap_compile,
                    pcap_setfilter,
                    pcap_freecode,
                    pcap_next_ex,
                    pcap_sendpacket,
                    pcap_geterr,
                    pcap_lib_version,
                    _lib: lib,
                })
            }
        }

        fn error_string(&self, handle: *mut PcapT) -> String {
            // SAFETY: `handle` is an open `pcap_t*` owned by the caller.
            let ptr = unsafe { (self.pcap_geterr)(handle) };
            c_str_to_string(ptr).unwrap_or_else(|| "unknown Npcap error".to_string())
        }
    }

    unsafe fn load_sym<'a, T>(
        lib: &'a Library,
        name: &[u8],
    ) -> Result<libloading::Symbol<'a, T>, TransportError> {
        lib.get::<T>(name).map_err(|err| TransportError::UnsupportedBackend {
            backend: "userspace_npcap".to_string(),
            reason: format!(
                "missing Npcap symbol '{}' in wpcap.dll: {err}",
                String::from_utf8_lossy(name).trim_end_matches('\0')
            ),
        })
    }

    fn load_wpcap_library() -> Result<Library, TransportError> {
        let mut errors = Vec::new();

        // 1. Prefer canonical Npcap installation directory (`%SystemRoot%\System32\Npcap\wpcap.dll`).
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let npcap_path = PathBuf::from(&sys_root)
            .join("System32")
            .join("Npcap")
            .join("wpcap.dll");

        if npcap_path.is_file() {
            // SAFETY: Loading the signed system Npcap DLL with altered search path so sibling
            // `Packet.dll` in `System32\Npcap` is resolved automatically.
            match unsafe {
                libloading::os::windows::Library::load_with_flags(
                    &npcap_path,
                    LOAD_WITH_ALTERED_SEARCH_PATH,
                )
            } {
                Ok(win_lib) => return Ok(Library::from(win_lib)),
                Err(err) => errors.push(format!("{}: {err}", npcap_path.display())),
            }
        } else {
            errors.push(format!("{} not found", npcap_path.display()));
        }

        // 2. Fallback to default Windows DLL search order (`wpcap.dll`, e.g., WinPcap-compatible mode).
        // SAFETY: Standard dynamic library load of `wpcap.dll`.
        match unsafe { Library::new("wpcap.dll") } {
            Ok(lib) => Ok(lib),
            Err(err) => {
                errors.push(format!("wpcap.dll: {err}"));
                Err(TransportError::UnsupportedBackend {
                    backend: "userspace_npcap".to_string(),
                    reason: format!(
                        "failed to load Npcap wpcap.dll ({}); install Npcap from https://npcap.com/ or use UdpEncapCarrier/MemoryCarrier",
                        errors.join("; ")
                    ),
                })
            }
        }
    }

    fn c_str_to_string(ptr: *const c_char) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        // SAFETY: Pointer comes from libpcap/Npcap NUL-terminated C string.
        Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
    }

    fn errbuf_to_string(buf: &[c_char; PCAP_ERRBUF_SIZE]) -> String {
        c_str_to_string(buf.as_ptr()).unwrap_or_else(|| "unknown Npcap error".to_string())
    }

    /// Returns the loaded Npcap / libpcap runtime version string (e.g. `Npcap version 1.xx...`).
    pub fn npcap_version() -> Result<String, TransportError> {
        let api = WpcapApi::load()?;
        // SAFETY: `pcap_lib_version` takes no arguments and returns a static NUL-terminated string.
        let ptr = unsafe { (api.pcap_lib_version)() };
        c_str_to_string(ptr).ok_or_else(|| TransportError::UnsupportedBackend {
            backend: "userspace_npcap".to_string(),
            reason: "pcap_lib_version returned null".to_string(),
        })
    }

    /// Enumerates all network adapters visible to Npcap via `pcap_findalldevs`.
    pub fn list_npcap_adapters() -> Result<Vec<NpcapAdapterInfo>, TransportError> {
        let api = WpcapApi::load()?;
        let mut alldevs: *mut PcapIf = ptr::null_mut();
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];

        // SAFETY: `alldevs` and `errbuf` are valid out-pointers for `pcap_findalldevs`.
        let rc = unsafe { (api.pcap_findalldevs)(&mut alldevs, errbuf.as_mut_ptr()) };
        if rc != 0 {
            return Err(TransportError::UnsupportedBackend {
                backend: "userspace_npcap".to_string(),
                reason: format!("pcap_findalldevs failed: {}", errbuf_to_string(&errbuf)),
            });
        }

        let mut adapters = Vec::new();
        let mut cur = alldevs;
        // SAFETY: Linked list returned by `pcap_findalldevs` is valid until `pcap_freealldevs`.
        while !cur.is_null() {
            let dev = unsafe { &*cur };
            let name = c_str_to_string(dev.name).unwrap_or_default();
            let description = c_str_to_string(dev.description);

            let mut ipv4_addrs = Vec::new();
            let mut addr_cur = dev.addresses;
            while !addr_cur.is_null() {
                let addr_entry = unsafe { &*addr_cur };
                if !addr_entry.addr.is_null() {
                    let sa = unsafe { &*addr_entry.addr };
                    if sa.sa_family == AF_INET_WIN {
                        let sin = unsafe { &*(addr_entry.addr as *const SockAddrInWin) };
                        ipv4_addrs.push(Ipv4Addr::from(sin.sin_addr));
                    }
                }
                addr_cur = addr_entry.next;
            }

            if !name.is_empty() {
                adapters.push(NpcapAdapterInfo {
                    name,
                    description,
                    ipv4_addrs,
                });
            }
            cur = dev.next;
        }

        if !alldevs.is_null() {
            // SAFETY: Frees the list allocated by `pcap_findalldevs`.
            unsafe { (api.pcap_freealldevs)(alldevs) };
        }

        Ok(adapters)
    }

    /// Resolves either a literal Npcap device path (`\Device\NPF_{...}`) or a friendly description.
    fn resolve_interface_name(requested: &str) -> String {
        if requested.starts_with(r"\Device\") {
            return requested.to_string();
        }
        if let Ok(adapters) = list_npcap_adapters() {
            if let Some(exact) = adapters.iter().find(|a| a.name == requested) {
                return exact.name.clone();
            }
            let lower = requested.to_ascii_lowercase();
            if let Some(matched) = adapters.iter().find(|a| {
                a.description
                    .as_deref()
                    .is_some_and(|d| d.to_ascii_lowercase().contains(&lower))
            }) {
                return matched.name.clone();
            }
        }
        requested.to_string()
    }

    /// Thread-safe owner of an open `pcap_t*` handle and its parent `WpcapApi`.
    ///
    /// Guarantees `pcap_close` is called only after every reader/writer finishes and strictly
    /// before `wpcap.dll` is unloaded.
    struct PcapHandle {
        api: WpcapApi,
        raw: *mut PcapT,
        tx_lock: StdMutex<()>,
    }

    // SAFETY: `raw` is only closed in `Drop` when the final `Arc<PcapHandle>` drops;
    // concurrent `pcap_sendpacket` calls are serialized via `tx_lock`, while `pcap_next_ex`
    // runs on the dedicated RX thread.
    unsafe impl Send for PcapHandle {}
    unsafe impl Sync for PcapHandle {}

    impl PcapHandle {
        fn open_live(device: &str, bpf_filter: &str) -> Result<Self, TransportError> {
            let api = WpcapApi::load()?;
            let c_dev = CString::new(device).map_err(|_| {
                TransportError::InvalidConfig(
                    "npcap interface_name contains interior NUL".to_string(),
                )
            })?;

            let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
            // SAFETY: Valid NUL-terminated device name and `errbuf`.
            let raw = unsafe {
                (api.pcap_open_live)(
                    c_dev.as_ptr(),
                    NPCAP_SNAPLEN,
                    NPCAP_PROMISC,
                    NPCAP_READ_TIMEOUT_MS,
                    errbuf.as_mut_ptr(),
                )
            };
            if raw.is_null() {
                return Err(TransportError::UnsupportedBackend {
                    backend: "userspace_npcap".to_string(),
                    reason: format!(
                        "pcap_open_live('{device}') failed: {} (ensure Npcap service is running and privileges allow adapter capture)",
                        errbuf_to_string(&errbuf)
                    ),
                });
            }

            let handle = Self {
                api,
                raw,
                tx_lock: StdMutex::new(()),
            };
            handle.install_bpf_filter(bpf_filter)?;
            Ok(handle)
        }

        fn install_bpf_filter(&self, expr: &str) -> Result<(), TransportError> {
            let c_expr = CString::new(expr).map_err(|_| {
                TransportError::InvalidConfig("BPF filter contains interior NUL".to_string())
            })?;
            let mut program = BpfProgram {
                bf_len: 0,
                bf_insns: ptr::null_mut(),
            };

            // SAFETY: `self.raw` is open and valid, `program` is initialized.
            let rc_compile = unsafe {
                (self.api.pcap_compile)(
                    self.raw,
                    &mut program,
                    c_expr.as_ptr(),
                    1,
                    PCAP_NETMASK_UNKNOWN,
                )
            };
            if rc_compile != 0 {
                return Err(TransportError::InvalidConfig(format!(
                    "pcap_compile('{expr}') failed: {}",
                    self.api.error_string(self.raw)
                )));
            }

            // SAFETY: `program` was compiled by `pcap_compile`.
            let rc_set = unsafe { (self.api.pcap_setfilter)(self.raw, &mut program) };
            // SAFETY: Always free compiled BPF bytecode regardless of `pcap_setfilter` result.
            unsafe { (self.api.pcap_freecode)(&mut program) };

            if rc_set != 0 {
                return Err(TransportError::Io(std::io::Error::other(format!(
                    "pcap_setfilter('{expr}') failed: {}",
                    self.api.error_string(self.raw)
                ))));
            }
            Ok(())
        }

        fn send_frame(&self, frame: &[u8]) -> Result<(), TransportError> {
            let len = c_int::try_from(frame.len()).map_err(|_| {
                TransportError::InvalidPacket("Ethernet frame exceeds c_int length".to_string())
            })?;
            let _guard = self.tx_lock.lock().map_err(|_| {
                TransportError::Io(std::io::Error::other("Npcap TX lock poisoned"))
            })?;
            // SAFETY: `self.raw` is valid and `frame` has `len` readable bytes.
            let rc = unsafe { (self.api.pcap_sendpacket)(self.raw, frame.as_ptr(), len) };
            if rc != 0 {
                return Err(TransportError::Io(std::io::Error::other(format!(
                    "pcap_sendpacket failed: {}",
                    self.api.error_string(self.raw)
                ))));
            }
            Ok(())
        }

        fn next_frame(&self) -> Result<Option<Vec<u8>>, TransportError> {
            let mut hdr_ptr: *const PcapPkthdr = ptr::null();
            let mut data_ptr: *const u8 = ptr::null();
            // SAFETY: `self.raw` is exclusively polled by the dedicated RX thread.
            let rc = unsafe { (self.api.pcap_next_ex)(self.raw, &mut hdr_ptr, &mut data_ptr) };
            match rc {
                1 => {
                    if hdr_ptr.is_null() || data_ptr.is_null() {
                        return Ok(None);
                    }
                    // SAFETY: `pcap_next_ex` returned 1, so `hdr_ptr` and `data_ptr` point to
                    // `caplen` valid bytes until the next `pcap_next_ex` call.
                    let caplen = unsafe { (*hdr_ptr).caplen } as usize;
                    let slice = unsafe { std::slice::from_raw_parts(data_ptr, caplen) };
                    Ok(Some(slice.to_vec()))
                }
                0 => Ok(None), // read timeout expired
                -2 => Err(TransportError::ChannelClosed),
                _ => Err(TransportError::Io(std::io::Error::other(format!(
                    "pcap_next_ex failed (rc={rc}): {}",
                    self.api.error_string(self.raw)
                )))),
            }
        }
    }

    impl Drop for PcapHandle {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: `self.raw` was created by `pcap_open_live` and is closed exactly once
                // before `self.api._lib` drops.
                unsafe { (self.api.pcap_close)(self.raw) };
                self.raw = ptr::null_mut();
            }
        }
    }

    /// Real Windows Npcap L2 virtual-IP [`IpPacketCarrier`].
    pub struct NpcapCarrier {
        config: NpcapCarrierConfig,
        handle: Arc<PcapHandle>,
        l2: Arc<StdMutex<L2FrameProcessor>>,
        arp_notify: Arc<Notify>,
        rx: AsyncMutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
        shutdown: Arc<AtomicBool>,
        rx_thread: Option<JoinHandle<()>>,
    }

    impl fmt::Debug for NpcapCarrier {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("NpcapCarrier")
                .field("config", &self.config)
                .finish()
        }
    }

    impl NpcapCarrier {
        /// Opens a live Npcap L2 virtual-IP carrier on the configured Windows network adapter.
        pub fn open(config: NpcapCarrierConfig) -> Result<Self, TransportError> {
            config.validate()?;

            let virtual_ip = config.virtual_ipv4()?;
            let virtual_mac = config.effective_virtual_mac();
            let vlan = match config.vlan_id {
                Some(vid) => Some(VlanTag::new(vid)?),
                None => None,
            };
            let gateway_ip = config.effective_gateway_ip();
            let peer_mac_override = config.peer_mac_override.map(MacAddr);

            let resolved_iface = resolve_interface_name(&config.interface_name);
            let bpf_filter = build_npcap_bpf_filter(virtual_ip, config.vlan_id);
            let handle = Arc::new(PcapHandle::open_live(&resolved_iface, &bpf_filter)?);

            let l2_proc = L2FrameProcessor::new(
                virtual_ip,
                virtual_mac,
                vlan,
                config.subnet_mask,
                gateway_ip,
                peer_mac_override,
            );

            // Best-effort Gratuitous ARP to announce our virtual IP/MAC on the L2 segment.
            let garp = l2_proc.arp().build_gratuitous_arp();
            if let Err(err) = handle.send_frame(&garp) {
                debug!(error = %err, iface = %resolved_iface, "gratuitous ARP transmit failed (non-fatal)");
            }

            let l2 = Arc::new(StdMutex::new(l2_proc));
            let arp_notify = Arc::new(Notify::new());
            let (tx, rx) = mpsc::channel(NPCAP_RX_CHANNEL_CAPACITY);
            let shutdown = Arc::new(AtomicBool::new(false));

            let rx_handle = Arc::clone(&handle);
            let rx_l2 = Arc::clone(&l2);
            let rx_notify = Arc::clone(&arp_notify);
            let rx_shutdown = Arc::clone(&shutdown);
            let local_port = config.local_port;

            let rx_thread = thread::Builder::new()
                .name(format!("npcap-rx-{}", virtual_ip))
                .spawn(move || {
                    npcap_rx_loop(rx_handle, rx_l2, rx_notify, tx, rx_shutdown, local_port);
                })
                .map_err(|err| {
                    TransportError::Io(std::io::Error::other(format!(
                        "failed to spawn Npcap RX thread: {err}"
                    )))
                })?;

            Ok(Self {
                config,
                handle,
                l2,
                arp_notify,
                rx: AsyncMutex::new(rx),
                shutdown,
                rx_thread: Some(rx_thread),
            })
        }

        /// Returns the validated configuration.
        pub fn config(&self) -> &NpcapCarrierConfig {
            &self.config
        }
    }

    impl Drop for NpcapCarrier {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            if let Some(join) = self.rx_thread.take() {
                let _ = join.join();
            }
        }
    }

    fn npcap_rx_loop(
        handle: Arc<PcapHandle>,
        l2: Arc<StdMutex<L2FrameProcessor>>,
        arp_notify: Arc<Notify>,
        tx: mpsc::Sender<(SocketAddr, Bytes)>,
        shutdown: Arc<AtomicBool>,
        local_port: u16,
    ) {
        while !shutdown.load(Ordering::Acquire) {
            let frame = match handle.next_frame() {
                Ok(Some(f)) => f,
                Ok(None) => continue,
                Err(TransportError::ChannelClosed) => break,
                Err(err) => {
                    warn!(error = %err, "Npcap RX loop encountered capture error");
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
            };

            let action = {
                let Ok(mut guard) = l2.lock() else {
                    break;
                };
                match guard.process_frame(&frame) {
                    Ok(act) => act,
                    Err(err) => {
                        trace!(error = %err, len = frame.len(), "dropping malformed L2 frame on Npcap RX");
                        continue;
                    }
                }
            };

            match action {
                L2RxAction::ArpReply(reply_frame) => {
                    if let Err(err) = handle.send_frame(&reply_frame) {
                        warn!(error = %err, "failed to transmit ARP reply via Npcap");
                    }
                    arp_notify.notify_waiters();
                }
                L2RxAction::ArpLearned { ip, mac } => {
                    trace!(%ip, %mac, "Npcap ARP cache learned peer MAC");
                    arp_notify.notify_waiters();
                }
                L2RxAction::SctpPacket {
                    src_ip,
                    sctp_payload,
                    ..
                } => {
                    arp_notify.notify_waiters();
                    if sctp_payload.len() < 4 {
                        continue;
                    }
                    let src_port = u16::from_be_bytes([sctp_payload[0], sctp_payload[1]]);
                    let dst_port = u16::from_be_bytes([sctp_payload[2], sctp_payload[3]]);
                    if local_port != 0 && dst_port != local_port {
                        continue;
                    }
                    let peer = SocketAddr::V4(SocketAddrV4::new(src_ip, src_port));
                    if tx.try_send((peer, sctp_payload)).is_err() {
                        trace!(%peer, "Npcap RX channel full or closed; dropping SCTP packet");
                    }
                }
                L2RxAction::Ignored => {}
            }
        }
    }

    #[async_trait]
    impl IpPacketCarrier for NpcapCarrier {
        async fn send_to(
            &self,
            peer: SocketAddr,
            sctp_packet: Bytes,
        ) -> Result<(), TransportError> {
            let dst_ip = match peer {
                SocketAddr::V4(v4) => *v4.ip(),
                SocketAddr::V6(_) => {
                    return Err(TransportError::InvalidConfig(
                        "NpcapCarrier currently supports IPv4 peers only".to_string(),
                    ));
                }
            };

            // Step 1: Resolve peer/next-hop MAC (or emit ARP Request if unknown).
            let dst_mac = {
                let resolved = {
                    let guard = self.l2.lock().map_err(|_| {
                        TransportError::Io(std::io::Error::other("L2 processor lock poisoned"))
                    })?;
                    match guard.resolve_dst_mac(dst_ip) {
                        Ok(mac) => Ok(mac),
                        Err(hop_ip) => Err((hop_ip, guard.arp().build_request(hop_ip))),
                    }
                };

                match resolved {
                    Ok(mac) => mac,
                    Err((hop_ip, arp_req_frame)) => {
                        debug!(%dst_ip, %hop_ip, "MAC unresolved; transmitting Npcap ARP Request");
                        let handle = Arc::clone(&self.handle);
                        tokio::task::spawn_blocking(move || handle.send_frame(&arp_req_frame))
                            .await
                            .map_err(|err| {
                                TransportError::Io(std::io::Error::other(err.to_string()))
                            })??;

                        // Wait briefly for ARP Reply to populate cache.
                        let deadline = Instant::now() + ARP_WAIT_TIMEOUT;
                        loop {
                            let maybe_mac = {
                                let guard = self.l2.lock().map_err(|_| {
                                    TransportError::Io(std::io::Error::other(
                                        "L2 processor lock poisoned",
                                    ))
                                })?;
                                guard.resolve_dst_mac(dst_ip).ok()
                            };
                            if let Some(mac) = maybe_mac {
                                break mac;
                            }
                            let now = Instant::now();
                            if now >= deadline {
                                debug!(%dst_ip, %hop_ip, "ARP resolution pending; deferring to SCTP retransmit");
                                return Ok(());
                            }
                            let remaining = deadline.saturating_duration_since(now);
                            let _ = tokio::time::timeout(
                                remaining.min(Duration::from_millis(50)),
                                self.arp_notify.notified(),
                            )
                            .await;
                        }
                    }
                }
            };

            // Step 2: Frame L2 (+ VLAN) + IPv4 + SCTP and transmit via `pcap_sendpacket`.
            let frame = {
                let mut guard = self.l2.lock().map_err(|_| {
                    TransportError::Io(std::io::Error::other("L2 processor lock poisoned"))
                })?;
                guard.build_sctp_frame(dst_ip, dst_mac, &sctp_packet)?
            };

            let handle = Arc::clone(&self.handle);
            tokio::task::spawn_blocking(move || handle.send_frame(&frame))
                .await
                .map_err(|err| TransportError::Io(std::io::Error::other(err.to_string())))??;

            Ok(())
        }

        async fn recv_from(&self) -> Result<(SocketAddr, Bytes), TransportError> {
            let mut rx = self.rx.lock().await;
            rx.recv().await.ok_or(TransportError::ChannelClosed)
        }

        fn local_addr(&self) -> SocketAddr {
            self.config.local_socket_addr()
        }
    }
}

// ============================================================================
// Non-Windows Fallback (Clean Cross-Platform Compilation)
// ============================================================================

#[cfg(not(windows))]
mod imp {
    use super::*;

    /// Returns the loaded Npcap runtime version string (Windows-only).
    pub fn npcap_version() -> Result<String, TransportError> {
        Err(TransportError::UnsupportedBackend {
            backend: "userspace_npcap".to_string(),
            reason: "Npcap L2 virtual-IP carrier is only available on Windows".to_string(),
        })
    }

    /// Enumerates Npcap network adapters (Windows-only).
    pub fn list_npcap_adapters() -> Result<Vec<NpcapAdapterInfo>, TransportError> {
        Err(TransportError::UnsupportedBackend {
            backend: "userspace_npcap".to_string(),
            reason: "Npcap adapter enumeration is only available on Windows".to_string(),
        })
    }

    /// Cross-platform stub for Windows Npcap L2 virtual-IP carrier.
    #[derive(Debug)]
    pub struct NpcapCarrier {
        config: NpcapCarrierConfig,
    }

    impl NpcapCarrier {
        /// Validates configuration and returns [`TransportError::UnsupportedBackend`] on non-Windows OSes.
        pub fn open(config: NpcapCarrierConfig) -> Result<Self, TransportError> {
            config.validate()?;
            Err(TransportError::UnsupportedBackend {
                backend: "userspace_npcap".to_string(),
                reason: format!(
                    "Npcap L2 virtual-IP carrier for '{}' ({}) is only supported on Windows; use RawSocketCarrier, UdpEncapCarrier, or Lksctp",
                    config.interface_name,
                    config.local_socket_addr()
                ),
            })
        }

        /// Returns the validated configuration.
        pub fn config(&self) -> &NpcapCarrierConfig {
            &self.config
        }
    }

    #[async_trait]
    impl IpPacketCarrier for NpcapCarrier {
        async fn send_to(
            &self,
            _peer: SocketAddr,
            _sctp_packet: Bytes,
        ) -> Result<(), TransportError> {
            Err(TransportError::UnsupportedBackend {
                backend: "userspace_npcap".to_string(),
                reason: "Npcap L2 virtual-IP carrier is only available on Windows".to_string(),
            })
        }

        async fn recv_from(&self) -> Result<(SocketAddr, Bytes), TransportError> {
            Err(TransportError::UnsupportedBackend {
                backend: "userspace_npcap".to_string(),
                reason: "Npcap L2 virtual-IP carrier is only available on Windows".to_string(),
            })
        }

        fn local_addr(&self) -> SocketAddr {
            self.config.local_socket_addr()
        }
    }
}

pub use imp::{list_npcap_adapters, npcap_version, NpcapCarrier};
