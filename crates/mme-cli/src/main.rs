//! `mme-sim` — Main CLI entry point for the 3GPP LTE / 5G-NSA (EN-DC Option 3x) MME Simulator.

mod tshark_matrix;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use clap::{Args, Parser, Subcommand, ValueEnum};
use mme_api::spawn_api_server;
use mme_common::{
    decode_fixed_hex, write_subscribers_csv, AuthAlgorithm, CommonError, Imsi, MmeConfig, PlmnId,
    Qci, SctpBackend, SubscriberRecord, SubscriberStore, Teid,
};
use mme_core::MmeEngine;
use mme_gtpu::{
    parse_ipv4_icmp_echo, parse_ipv4_udp_packet, GtpuMessageType, GtpuPacket, GtpuUserPlane,
    MmetProbeHeader, GTPU_PORT,
};
use mme_nas::{EmmMessage, NasPdu as NasWirePdu, PlainNasMessage, SecurityHeaderType};
use mme_s1ap::{
    Cause, CauseRadioNetwork, DownlinkNasTransport, ERabModifyRequest, ERabReleaseCommand,
    ERabSetupRequest, IeValue, MmeConfigurationUpdate, NasPdu as S1apNasPdu, OverloadStart,
    OverloadStop, Paging, PduChoice, ProcedureCode, Reset, ResetAcknowledge, S1apIe, S1apPdu,
    UeContextModificationRequest, UeContextReleaseCommand, UeContextReleaseComplete, UePagingId,
    UeS1apIds, UplinkNasTransport,
};
use mme_sim_enb::{
    AttachSummary, GtpuPeerStats, SimEnbClient, SimEnbConfig, SimEnbError, SimGtpuPeer, SimUe,
    SimUeConfig, ALL_EEA_MASK, ALL_EIA_MASK, DEFAULT_IMEISV, DEFAULT_NR_SEC_CAP,
};
use mme_transport::{
    list_npcap_adapters, npcap_version, tun_interface_ipv4, IpPacketCarrier, MacAddr,
    NpcapCarrier, NpcapCarrierConfig, PlatformTunBackend, RawSocketCarrier, SctpChunk,
    SctpListener, SctpPacket, TransportError, TunConfig, TunDevice, UdpEncapCarrier,
    UserspaceSctpClient, UserspaceSctpConfig, UserspaceSctpListener, S1AP_PPID,
};
use serde::Serialize;
use thiserror::Error;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::tshark_matrix::{
    attach_gtpu_pcap_mirror, build_tshark_matrix, generate_e2e_pcapng, MatrixError,
};

#[derive(Debug, Error)]
enum CliError {
    #[error(transparent)]
    Common(#[from] CommonError),

    #[error("MME core error: {0}")]
    Core(Box<mme_core::CoreError>),

    #[error("API server error: {0}")]
    Api(#[from] mme_api::ApiError),

    #[error("transport error: {0}")]
    Transport(#[from] mme_transport::TransportError),

    #[error("GTP-U error: {0}")]
    Gtpu(#[from] mme_gtpu::GtpuError),

    #[error("S1AP codec error: {0}")]
    S1ap(#[from] mme_s1ap::S1apError),

    #[error("NAS codec error: {0}")]
    Nas(#[from] mme_nas::NasError),

    #[error("sim-enb error: {0}")]
    SimEnb(Box<mme_sim_enb::SimEnbError>),

    #[error("tshark matrix error: {0}")]
    Matrix(Box<MatrixError>),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid argument '{arg}': {reason}")]
    InvalidArg { arg: &'static str, reason: String },
}

impl From<mme_core::CoreError> for CliError {
    fn from(err: mme_core::CoreError) -> Self {
        Self::Core(Box::new(err))
    }
}

impl From<mme_sim_enb::SimEnbError> for CliError {
    fn from(err: mme_sim_enb::SimEnbError) -> Self {
        Self::SimEnb(Box::new(err))
    }
}

impl From<MatrixError> for CliError {
    fn from(err: MatrixError) -> Self {
        Self::Matrix(Box::new(err))
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "mme-sim",
    version,
    about = "3GPP LTE / 5G-NSA (EN-DC Option 3x) MME Simulator CLI"
)]
struct Cli {
    /// Log level filter (e.g., info, debug, mme_core=trace)
    #[arg(long, global = true, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate MME TOML configuration and local HSS subscriber CSV
    CheckConfig(CheckConfigArgs),

    /// Local HSS subscriber database management tools
    Hss(HssArgs),

    /// Start the production MME simulator runtime (S1-MME + S1-U + REST/WS/Prometheus/Web UI)
    Run(RunArgs),

    /// Run a virtual eNB/SgNB + USIM client against a live `mme-sim run` server
    SimEnb(Box<SimEnbArgs>),

    /// Protocol codec inspection tools (`s1ap`, `nas`, `gtpu`, `sctp`)
    Codec(CodecArgs),

    /// Discover installed Npcap runtime version and available L2 network adapters (`--npcap-iface`)
    ListAdapters(ListAdaptersArgs),

    /// Generate live Rust-encoded PDU verification vectors (and optional E2E `.pcapng`) for Wireshark `tshark`
    DumpTsharkMatrix(DumpTsharkMatrixArgs),
}

#[derive(Debug, Args)]
struct ListAdaptersArgs {
    /// Output discovered Npcap runtime and adapters as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CheckConfigArgs {
    /// Path to MME TOML configuration file
    #[arg(long, short = 'c', default_value = "config/mme.toml")]
    config: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliSctpBackend {
    /// RFC 6951-style SCTP-over-UDP carrier (zero privileges on Windows & Linux)
    UdpEncap,
    /// Direct IPPROTO_SCTP (132) IPv4 raw socket (requires root/Administrator)
    Raw,
    /// Windows L2 Npcap virtual-IP carrier (recommended on Windows for real eNodeBs; avoids ICMP Protocol Unreachable)
    Npcap,
}

impl std::fmt::Display for CliSctpBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UdpEncap => f.write_str("udp-encap"),
            Self::Raw => f.write_str("raw"),
            Self::Npcap => f.write_str("npcap"),
        }
    }
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Path to MME TOML configuration file
    #[arg(long, short = 'c', default_value = "config/mme.toml")]
    config: PathBuf,

    /// Override HTTP Control API / Web UI bind address (e.g., 127.0.0.1:8080)
    #[arg(long)]
    api_bind: Option<SocketAddr>,

    /// Override S1-MME SCTP bind address (e.g., 127.0.0.1:36412)
    #[arg(long)]
    s1mme_bind: Option<SocketAddr>,

    /// Override S1-U GTPv1-U UDP bind address (e.g., 127.0.0.1:2152)
    #[arg(long)]
    s1u_bind: Option<SocketAddr>,

    /// Override S1-MME userspace SCTP carrier backend (`udp-encap`, `raw`, or `npcap`)
    #[arg(long, value_enum)]
    sctp_backend: Option<CliSctpBackend>,

    /// Windows Npcap adapter name or description substring (see `mme-sim list-adapters`)
    #[arg(long)]
    npcap_iface: Option<String>,

    /// Dedicated virtual MME IPv4 address for Npcap L2 carrier (must not be assigned to Windows OS)
    #[arg(long)]
    virtual_ip: Option<Ipv4Addr>,

    /// Optional IEEE 802.1Q VLAN ID (`1..=4094`) for Npcap L2 carrier
    #[arg(long)]
    vlan_id: Option<u16>,

    /// Optional virtual unicast MAC address for Npcap L2 carrier (e.g., `02:4d:4d:45:00:01`)
    #[arg(long)]
    virtual_mac: Option<MacAddr>,

    /// Optional default gateway IPv4 address for off-subnet eNodeBs over Npcap L2 carrier
    #[arg(long)]
    gateway_ip: Option<Ipv4Addr>,

    /// Enable or disable OS Layer-3 virtual NIC (Wintun / Linux TUN) user-plane bridge (`true` or `false`)
    #[arg(long, action = clap::ArgAction::Set)]
    enable_tun: Option<bool>,

    /// Enable or disable the embedded Web Console (`true` or `false`)
    #[arg(long, action = clap::ArgAction::Set)]
    web_ui: Option<bool>,

    /// Override PCAPNG capture output directory
    #[arg(long)]
    pcap_dir: Option<PathBuf>,

    /// Override SCTP HEARTBEAT interval in milliseconds (clamped to >= 500 ms)
    #[arg(long)]
    heartbeat_interval_ms: Option<u64>,

    /// Override maximum consecutive unacknowledged SCTP HEARTBEATs before timeout (clamped to >= 1)
    #[arg(long)]
    max_heartbeat_missed: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
enum SimEnbScenario {
    /// S1 Setup + Initial Attach (EPS AKA + NAS Security + Default Bearer)
    Attach,
    /// S1 Setup + Initial Attach + 5G NSA EN-DC Option 3x Bearer Split (`E-RABModificationIndication`)
    Endc,
    /// Full lifecycle: S1 Setup + Attach + EN-DC Option 3x + UE Context Release + Service Request + MO Detach
    Full,
}

#[derive(Debug, Args)]
struct SimEnbArgs {
    /// Target MME S1-MME UDP-encapsulated SCTP address (e.g., 127.0.0.1:36412)
    #[arg(long, default_value = "127.0.0.1:36412")]
    mme: SocketAddr,

    /// Target MME S1-U GTPv1-U UDP port
    #[arg(long, default_value_t = GTPU_PORT)]
    mme_gtpu_port: u16,

    /// Subscriber IMSI (must exist in the MME local HSS)
    #[arg(long, default_value = "001010000000001")]
    imsi: String,

    /// 128-bit subscriber key Ki (32 hex chars)
    #[arg(long, default_value = "465b5ce8b199b49faa5f0a2ee238a6bc")]
    k: String,

    /// 128-bit operator key OPc (32 hex chars)
    #[arg(long, default_value = "cd63cb71954a9f4e48a5994e37a02baf")]
    opc: String,

    /// 16-bit AMF (4 hex chars)
    #[arg(long, default_value = "8000")]
    amf: String,

    /// Initial UE 48-bit SQN
    #[arg(long, default_value_t = 0)]
    sqn: u64,

    /// Serving PLMN (MCC-MNC, e.g., 001-01)
    #[arg(long, default_value = "001-01")]
    plmn: String,

    /// Tracking Area Code
    #[arg(long, default_value_t = 1)]
    tac: u16,

    /// 20-bit Macro eNB ID
    #[arg(long, default_value_t = 0x00102)]
    enb_id: u32,

    /// eNB display name advertised in S1SetupRequest
    #[arg(long, default_value = "SimMeNB-CLI")]
    enb_name: String,

    /// Scenario to execute (`attach`, `endc`, or `full`)
    #[arg(long, value_enum, default_value_t = SimEnbScenario::Endc)]
    scenario: SimEnbScenario,

    /// Duration in milliseconds to hold traffic/echo observation windows (`0` to skip wait)
    #[arg(long, default_value_t = 250)]
    traffic_ms: u64,

    /// Optional explicit local IPv4 address for the virtual MeNB GTP-U peer (default: derived from `--enb-id`)
    #[arg(long)]
    menb_gtpu_ip: Option<Ipv4Addr>,

    /// Optional explicit local IPv4 address for the virtual SgNB GTP-U peer (default: derived from `--enb-id`)
    #[arg(long)]
    sgnb_gtpu_ip: Option<Ipv4Addr>,
}

#[derive(Debug, Args)]
struct CodecArgs {
    #[command(subcommand)]
    command: CodecCommands,
}

#[derive(Debug, Subcommand)]
enum CodecCommands {
    /// Decode a hex-encoded S1AP, NAS, GTP-U, or SCTP PDU
    Decode(CodecDecodeArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
enum CodecLayer {
    S1ap,
    Nas,
    Gtpu,
    Sctp,
}

#[derive(Debug, Args)]
struct CodecDecodeArgs {
    /// Protocol layer (`s1ap`, `nas`, `gtpu`, `sctp`)
    #[arg(long, value_enum)]
    layer: CodecLayer,

    /// Hex-encoded PDU bytes (whitespace, colons, and optional `0x` prefix are tolerated)
    #[arg(long)]
    hex: String,
}

#[derive(Debug, Args)]
struct DumpTsharkMatrixArgs {
    /// Output path for the JSON vector manifest consumed by `scripts/tshark_cross_verify.py`
    #[arg(long, short = 'o')]
    out: PathBuf,

    /// Optional output path to also generate a live 3-interface E2E `.pcapng` capture
    #[arg(long)]
    pcap_out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct HssArgs {
    #[command(subcommand)]
    command: HssCommands,
}

#[derive(Debug, Subcommand)]
enum HssCommands {
    /// Generate a batch of sequential test USIM subscriber records into a CSV file
    Generate(Box<HssGenerateArgs>),
}

#[derive(Debug, Args)]
struct HssGenerateArgs {
    /// First IMSI in the generated sequence (6..=15 ASCII digits)
    #[arg(long)]
    start_imsi: String,

    /// Number of sequential subscribers to generate
    #[arg(long)]
    count: usize,

    /// Output CSV file path
    #[arg(long, short = 'o')]
    out: PathBuf,

    /// Authentication algorithm: milenage or xor
    #[arg(long, default_value = "milenage")]
    auth_algo: String,

    /// 128-bit subscriber key Ki (32 hex chars)
    #[arg(long, default_value = "465b5ce8b199b49faa5f0a2ee238a6bc")]
    k: String,

    /// 128-bit operator key OPc (32 hex chars; used by default for Milenage)
    #[arg(long, default_value = "cd63cb71954a9f4e48a5994e37a02baf")]
    opc: String,

    /// Optional 128-bit operator key OP (32 hex chars; overrides OPc if supplied)
    #[arg(long)]
    op: Option<String>,

    /// 16-bit Authentication Management Field (4 hex chars)
    #[arg(long, default_value = "8000")]
    amf: String,

    /// Initial 48-bit AKA sequence number
    #[arg(long, default_value_t = 32)]
    sqn: u64,

    /// Default APN
    #[arg(long, default_value = "internet")]
    apn: String,

    /// Default bearer QCI (1..=255)
    #[arg(long, default_value_t = 9)]
    qci: u8,

    /// Subscribed UE-AMBR downlink in bps
    #[arg(long, default_value_t = 5_000_000_000)]
    ue_ambr_dl: u64,

    /// Subscribed UE-AMBR uplink in bps
    #[arg(long, default_value_t = 1_000_000_000)]
    ue_ambr_ul: u64,

    /// Allow 5G NSA EN-DC (true/false)
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    allow_endc: bool,
}

fn init_tracing(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn resolve_subscribers_path(config_path: &Path, configured: &Path) -> PathBuf {
    if configured.is_absolute() || configured.exists() {
        return configured.to_path_buf();
    }
    if let Some(parent) = config_path.parent() {
        let candidate = parent.join(configured);
        if candidate.exists() {
            return candidate;
        }
    }
    configured.to_path_buf()
}

fn format_list<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn parse_plmn_arg(raw: &str) -> Result<PlmnId, CliError> {
    let trimmed = raw.trim();
    if let Some((mcc, mnc)) = trimmed.split_once('-') {
        return Ok(PlmnId::parse(mcc, mnc)?);
    }
    if trimmed.len() == 5 || trimmed.len() == 6 {
        return Ok(PlmnId::parse(&trimmed[..3], &trimmed[3..])?);
    }
    Err(CliError::InvalidArg {
        arg: "--plmn",
        reason: format!("expected MCC-MNC (e.g. '001-01'), got '{raw}'"),
    })
}

fn parse_flexible_hex(raw: &str) -> Result<Vec<u8>, CliError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let cleaned: String = stripped
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-' && *c != '_')
        .collect();
    if cleaned.is_empty() {
        return Err(CliError::InvalidArg {
            arg: "--hex",
            reason: "hex payload cannot be empty".to_string(),
        });
    }
    hex::decode(&cleaned).map_err(|e| CliError::InvalidArg {
        arg: "--hex",
        reason: format!("invalid hex string: {e}"),
    })
}

fn cmd_check_config(args: &CheckConfigArgs) -> Result<(), CliError> {
    let cfg = MmeConfig::from_file(&args.config)?;
    let subs_path = resolve_subscribers_path(&args.config, &cfg.subscribers.file);
    let store = SubscriberStore::from_csv(&subs_path)?;

    let cidr = cfg.ue_ipv4_cidr()?;
    let milenage_cnt = store
        .iter()
        .filter(|s| s.auth_algo == AuthAlgorithm::Milenage)
        .count();
    let xor_cnt = store
        .iter()
        .filter(|s| s.auth_algo == AuthAlgorithm::Xor)
        .count();
    let endc_cnt = store.iter().filter(|s| s.allow_endc).count();

    println!("Configuration OK: {}", args.config.display());
    println!(
        "  MME Identity : name='{}', PLMN={} (TBCD {:02x?}), MMEGI={:#06x}, MMEC={:#04x}, rel_cap={}, TACs=[{}]",
        cfg.mme.name,
        cfg.mme.plmn,
        cfg.mme.plmn.to_tbcd_bytes(),
        cfg.mme.mmegi,
        cfg.mme.mmec,
        cfg.mme.relative_capacity,
        format_list(&cfg.mme.supported_tacs),
    );
    println!(
        "  S1-MME       : {}:{} (backend={}, streams={}/{}, hb={}ms)",
        cfg.s1_mme.bind_addr,
        cfg.s1_mme.port,
        cfg.s1_mme.sctp_backend,
        cfg.s1_mme.outbound_streams,
        cfg.s1_mme.inbound_streams,
        cfg.s1_mme.heartbeat_interval_ms,
    );
    println!(
        "  S1-U         : {}:{} (UE CIDR={}, usable_hosts={}, DNS={}{}, MTU={}, TUN={})",
        cfg.s1_u.bind_addr,
        cfg.s1_u.port,
        cidr,
        cidr.usable_host_count(),
        cfg.s1_u.dns_primary,
        cfg.s1_u
            .dns_secondary
            .map(|d| format!("/{d}"))
            .unwrap_or_default(),
        cfg.s1_u.mtu,
        cfg.s1_u.enable_tun,
    );
    println!(
        "  Security     : ciphering=[{}], integrity=[{}]",
        format_list(&cfg.security.ciphering_order),
        format_list(&cfg.security.integrity_order),
    );
    println!(
        "  API / PCAP   : api={} (web_ui={}), pcap={} (dir={}, gtpu_mode={})",
        cfg.api.bind_addr,
        cfg.api.enable_web_ui,
        cfg.pcap.enabled,
        cfg.pcap.output_dir.display(),
        cfg.pcap.gtpu_mode,
    );
    println!(
        "  Subscribers  : {} loaded from '{}' (milenage={}, xor={}, allow_endc={})",
        store.len(),
        subs_path.display(),
        milenage_cnt,
        xor_cnt,
        endc_cnt,
    );

    Ok(())
}

fn cmd_hss_generate(args: &HssGenerateArgs) -> Result<(), CliError> {
    if args.count == 0 {
        return Err(CliError::InvalidArg {
            arg: "--count",
            reason: "count must be at least 1".to_string(),
        });
    }

    let start_imsi = Imsi::new(&args.start_imsi)?;
    let auth_algo = AuthAlgorithm::from_str(&args.auth_algo)?;
    let k = decode_fixed_hex::<16>(&args.k, "k")?;
    let amf = decode_fixed_hex::<2>(&args.amf, "amf")?;
    let qci = Qci::new(args.qci)?;

    let (opc, op) = match auth_algo {
        AuthAlgorithm::Milenage => {
            if let Some(op_hex) = &args.op {
                (None, Some(decode_fixed_hex::<16>(op_hex, "op")?))
            } else {
                (Some(decode_fixed_hex::<16>(&args.opc, "opc")?), None)
            }
        }
        AuthAlgorithm::Xor => (None, None),
    };

    let mut records = Vec::with_capacity(args.count);
    for idx in 0..args.count {
        let imsi = start_imsi.increment(idx as u64)?;
        let record = SubscriberRecord {
            imsi,
            auth_algo,
            k,
            opc,
            op,
            amf,
            sqn: args.sqn,
            apn: args.apn.clone(),
            default_qci: qci,
            ue_ambr_dl: args.ue_ambr_dl,
            ue_ambr_ul: args.ue_ambr_ul,
            allow_endc: args.allow_endc,
        };
        record.validate()?;
        records.push(record);
    }

    write_subscribers_csv(&args.out, &records)?;

    let first = records.first().map(|r| r.imsi.as_str()).unwrap_or("");
    let last = records.last().map(|r| r.imsi.as_str()).unwrap_or("");
    println!(
        "Generated {} subscriber(s) ({}..={}) with algo={} into '{}'",
        records.len(),
        first,
        last,
        auth_algo,
        args.out.display()
    );
    Ok(())
}

const TUN_BRIDGE_CHANNEL_CAP: usize = 1024;

#[derive(Debug, Serialize)]
struct AdapterJsonEntry {
    index: usize,
    name: String,
    description: Option<String>,
    ipv4_addrs: Vec<Ipv4Addr>,
}

#[derive(Debug, Serialize)]
struct ListAdaptersOutput {
    npcap_version: String,
    adapter_count: usize,
    adapters: Vec<AdapterJsonEntry>,
}

fn cmd_list_adapters(args: &ListAdaptersArgs) -> Result<(), CliError> {
    let version = npcap_version()?;
    let adapters = list_npcap_adapters()?;

    let entries: Vec<AdapterJsonEntry> = adapters
        .into_iter()
        .enumerate()
        .map(|(i, a)| AdapterJsonEntry {
            index: i + 1,
            name: a.name,
            description: a.description,
            ipv4_addrs: a.ipv4_addrs,
        })
        .collect();

    if args.json {
        let out = ListAdaptersOutput {
            npcap_version: version,
            adapter_count: entries.len(),
            adapters: entries,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!("Npcap Runtime : {version}");
    println!("Adapters      : {} discovered", entries.len());
    println!();
    if entries.is_empty() {
        println!("  (no capture-capable network adapters reported by Npcap)");
        return Ok(());
    }

    println!(
        "  {:>2}  {:<22}  {:<40}  Device Name (--npcap-iface)",
        "#", "IPv4 Address(es)", "Description"
    );
    println!(
        "  --  {}  {}  {}",
        "-".repeat(22),
        "-".repeat(40),
        "-".repeat(44)
    );
    for entry in &entries {
        let ipv4_str = if entry.ipv4_addrs.is_empty() {
            "-".to_string()
        } else {
            format_list(&entry.ipv4_addrs)
        };
        let desc_str = entry.description.as_deref().unwrap_or("-");
        println!(
            "  {:>2}  {:<22}  {:<40}  {}",
            entry.index, ipv4_str, desc_str, entry.name
        );
    }
    println!();
    println!(
        "Tip: Pass --sctp-backend npcap --npcap-iface \"<Device Name or Description>\" --virtual-ip <unused_ipv4>"
    );
    Ok(())
}

/// Resolves the effective S1-MME SCTP carrier backend, updates `cfg.s1_mme` so `/api/v1/health`
/// and `MmeConfig::validate()` reflect the live transport accurately, and builds a validated
/// [`NpcapCarrierConfig`] when `npcap` is selected.
fn resolve_s1mme_backend_and_config(
    args: &RunArgs,
    cfg: &mut MmeConfig,
    requested_s1mme_bind: SocketAddr,
) -> Result<(CliSctpBackend, Option<NpcapCarrierConfig>), CliError> {
    let resolved_backend = match args.sctp_backend {
        Some(b) => b,
        None => match cfg.s1_mme.sctp_backend {
            SctpBackend::UserspaceRaw => CliSctpBackend::Raw,
            SctpBackend::UserspaceNpcap => CliSctpBackend::Npcap,
            SctpBackend::Memory => CliSctpBackend::UdpEncap,
            SctpBackend::Lksctp => {
                return Err(CliError::InvalidArg {
                    arg: "--sctp-backend",
                    reason: "config selects 'lksctp'; pass --sctp-backend udp-encap, raw, or npcap on this build".to_string(),
                });
            }
        },
    };

    match resolved_backend {
        CliSctpBackend::Npcap => {
            let interface_name = args
                .npcap_iface
                .clone()
                .or_else(|| cfg.s1_mme.npcap_interface.clone())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CliError::InvalidArg {
                    arg: "--npcap-iface",
                    reason: "Npcap backend requires an adapter name (pass --npcap-iface <name> or set s1_mme.npcap_interface; run `mme-sim list-adapters` to list available adapters)".to_string(),
                })?;

            let virtual_ip = args
                .virtual_ip
                .map(IpAddr::V4)
                .or(cfg.s1_mme.virtual_ip)
                .ok_or_else(|| CliError::InvalidArg {
                    arg: "--virtual-ip",
                    reason: "Npcap backend requires a dedicated virtual IPv4 address not bound to the OS stack (pass --virtual-ip <ipv4> or set s1_mme.virtual_ip)".to_string(),
                })?;

            let vlan_id = args.vlan_id.or(cfg.s1_mme.vlan_id);

            let mut npcap_cfg =
                NpcapCarrierConfig::new(interface_name.clone(), virtual_ip, requested_s1mme_bind.port());
            npcap_cfg.vlan_id = vlan_id;
            npcap_cfg.virtual_mac = args.virtual_mac.map(|m| m.octets());
            npcap_cfg.gateway_ip = args.gateway_ip;
            npcap_cfg.validate()?;

            cfg.s1_mme.sctp_backend = SctpBackend::UserspaceNpcap;
            cfg.s1_mme.npcap_interface = Some(interface_name);
            cfg.s1_mme.virtual_ip = Some(virtual_ip);
            cfg.s1_mme.vlan_id = vlan_id;

            Ok((resolved_backend, Some(npcap_cfg)))
        }
        CliSctpBackend::Raw => {
            cfg.s1_mme.sctp_backend = SctpBackend::UserspaceRaw;
            Ok((resolved_backend, None))
        }
        CliSctpBackend::UdpEncap => {
            // `mme_common::SctpBackend` has no distinct `UdpEncap` variant; `Memory` is the
            // unprivileged/loopback backend marker so `/api/v1/health` never misreports `userspace_raw`.
            cfg.s1_mme.sctp_backend = SctpBackend::Memory;
            Ok((resolved_backend, None))
        }
    }
}

fn spawn_tun_device_bridge(
    gtpu: &GtpuUserPlane,
    tun_dev: Arc<dyn TunDevice>,
    shutdown_rx: watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let (dl_tx, dl_rx) = tokio::sync::mpsc::channel::<Bytes>(TUN_BRIDGE_CHANNEL_CAP);
    let (ul_tx, mut ul_rx) = tokio::sync::mpsc::channel::<Bytes>(TUN_BRIDGE_CHANNEL_CAP);

    // 1. GTP-U <-> channel bridge owned by GtpuUserPlane
    let gtpu_bridge_handle = gtpu.spawn_tun_bridge(dl_rx, ul_tx);

    // 2. TUN -> GTP-U downlink reader loop
    let rx_dev = Arc::clone(&tun_dev);
    let mut rx_shutdown = shutdown_rx.clone();
    let tun_rx_handle = tokio::spawn(async move {
        loop {
            let pkt = tokio::select! {
                biased;
                _ = rx_shutdown.changed() => {
                    if *rx_shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = rx_dev.read_packet() => match res {
                    Ok(pkt) => pkt,
                    Err(TransportError::ChannelClosed) => break,
                    Err(err) => {
                        warn!(iface = rx_dev.name(), error = %err, "TUN read_packet failed");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                }
            };
            if dl_tx.send(pkt).await.is_err() {
                break;
            }
        }
    });

    // 3. GTP-U -> TUN uplink writer loop
    let tx_dev = tun_dev;
    let mut tx_shutdown = shutdown_rx;
    let tun_tx_handle = tokio::spawn(async move {
        loop {
            let pkt = tokio::select! {
                biased;
                _ = tx_shutdown.changed() => {
                    if *tx_shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                maybe_pkt = ul_rx.recv() => match maybe_pkt {
                    Some(pkt) => pkt,
                    None => break,
                }
            };
            if let Err(err) = tx_dev.write_packet(&pkt).await {
                warn!(
                    iface = tx_dev.name(),
                    len = pkt.len(),
                    error = %err,
                    "TUN write_packet failed"
                );
            }
        }
    });

    vec![gtpu_bridge_handle, tun_rx_handle, tun_tx_handle]
}

fn print_tun_open_guidance(tun_name: &str, err: &TransportError) {
    if cfg!(target_os = "windows") {
        eprintln!(
            "Hint (--enable-tun true on Windows): failed to open Wintun virtual NIC '{tun_name}': {err}\n\
             To enable the Windows Wintun L3 user-plane bridge:\n\
               1. Download Wintun (https://www.wintun.net/) and copy the matching x64 `wintun.dll`\n\
                  next to `mme-sim.exe`, into the current working directory, or into `C:\\Windows\\System32\\`.\n\
               2. Run `mme-sim run --enable-tun true` from an elevated Administrator terminal.\n\
               3. Or pass `--enable-tun false` to run with the built-in zero-privilege GTP-U traffic engine."
        );
    } else {
        eprintln!(
            "Hint (--enable-tun true): failed to open native TUN device '{tun_name}': {err}\n\
             Ensure `/dev/net/tun` is available with CAP_NET_ADMIN/root privileges, or pass `--enable-tun false`."
        );
    }
}

async fn cmd_run(args: &RunArgs) -> Result<(), CliError> {
    let mut cfg = MmeConfig::from_file(&args.config)?;
    let subs_path = resolve_subscribers_path(&args.config, &cfg.subscribers.file);
    let store = SubscriberStore::from_csv(&subs_path)?;
    let subscribers: Vec<SubscriberRecord> = store.iter().cloned().collect();

    // Apply CLI overrides before binding sockets
    let requested_api_bind = args.api_bind.unwrap_or(cfg.api.bind_addr);
    let requested_s1mme_bind = args
        .s1mme_bind
        .unwrap_or_else(|| SocketAddr::new(cfg.s1_mme.bind_addr, cfg.s1_mme.port));
    let requested_s1u_bind = args
        .s1u_bind
        .unwrap_or_else(|| SocketAddr::new(cfg.s1_u.bind_addr, cfg.s1_u.port));

    if let Some(web_ui) = args.web_ui {
        cfg.api.enable_web_ui = web_ui;
    }
    if let Some(pcap_dir) = &args.pcap_dir {
        cfg.pcap.output_dir = pcap_dir.clone();
    }
    if let Some(enable_tun) = args.enable_tun {
        cfg.s1_u.enable_tun = enable_tun;
    }
    if let Some(heartbeat_interval_ms) = args.heartbeat_interval_ms {
        cfg.s1_mme.heartbeat_interval_ms = heartbeat_interval_ms;
    }
    if let Some(max_heartbeat_missed) = args.max_heartbeat_missed {
        cfg.s1_mme.max_heartbeat_missed = max_heartbeat_missed;
    }

    // Resolve SCTP backend (CLI flag takes precedence over config file) and synchronize cfg.s1_mme
    let (resolved_backend, npcap_cfg) =
        resolve_s1mme_backend_and_config(args, &mut cfg, requested_s1mme_bind)?;

    if resolved_backend == CliSctpBackend::UdpEncap {
        info!(
            bind = %requested_s1mme_bind,
            health_backend = %cfg.s1_mme.sctp_backend,
            "Using RFC 6951-style UDP-encapsulated SCTP carrier (zero privileges; health.sctp_backend reports 'memory')"
        );
    }

    // 1. Bind S1-U GTPv1-U user plane
    let gtpu = Arc::new(GtpuUserPlane::bind(requested_s1u_bind).await?);
    let actual_s1u_addr = gtpu.local_addr()?;
    cfg.s1_u.bind_addr = actual_s1u_addr.ip();
    cfg.s1_u.port = actual_s1u_addr.port();

    // 1b. Optionally open OS Layer-3 virtual NIC (Wintun / Linux TUN)
    let opened_tun: Option<(Arc<dyn TunDevice>, Ipv4Addr)> = if cfg.s1_u.enable_tun {
        let default_tun_name = if cfg!(target_os = "windows") {
            "MME-S1U"
        } else {
            "mme-tun0"
        };
        let tun_name = cfg
            .s1_u
            .tun_name
            .clone()
            .unwrap_or_else(|| default_tun_name.to_string());
        let ue_cidr = cfg.ue_ipv4_cidr()?;
        let tun_ip = tun_interface_ipv4(ue_cidr);
        let tun_cfg = TunConfig::new(tun_name.clone(), ue_cidr, cfg.s1_u.mtu);
        let tun_backend = PlatformTunBackend::new(tun_cfg)?;
        match tun_backend.open() {
            Ok(dev) => {
                info!(
                    tun_name = dev.name(),
                    tun_ip = %tun_ip,
                    cidr = %ue_cidr,
                    mtu = dev.mtu(),
                    backend = PlatformTunBackend::backend_name(),
                    "Opened OS virtual NIC for S1-U TUN bridge"
                );
                Some((Arc::from(dev), tun_ip))
            }
            Err(err) => {
                print_tun_open_guidance(&tun_name, &err);
                return Err(CliError::Transport(err));
            }
        }
    } else {
        None
    };

    // 2. Bind S1-MME Userspace SCTP carrier & listener
    let sctp_cfg = UserspaceSctpConfig {
        outbound_streams: cfg.s1_mme.outbound_streams,
        inbound_streams: cfg.s1_mme.inbound_streams,
        heartbeat_interval: Duration::from_millis(cfg.s1_mme.heartbeat_interval_ms.max(500)),
        max_heartbeat_missed: cfg.s1_mme.max_heartbeat_missed.max(1),
        ..UserspaceSctpConfig::default()
    };

    let npcap_summary = npcap_cfg.clone();
    let carrier: Arc<dyn IpPacketCarrier> = match resolved_backend {
        CliSctpBackend::UdpEncap => Arc::new(UdpEncapCarrier::bind(requested_s1mme_bind).await?),
        CliSctpBackend::Raw => {
            let v4 = match requested_s1mme_bind {
                SocketAddr::V4(v4) => v4,
                SocketAddr::V6(_) => {
                    return Err(CliError::InvalidArg {
                        arg: "--s1mme-bind",
                        reason: "raw SCTP backend currently requires an IPv4 bind address"
                            .to_string(),
                    });
                }
            };
            Arc::new(RawSocketCarrier::bind(v4)?)
        }
        CliSctpBackend::Npcap => {
            let ncfg = npcap_cfg.ok_or_else(|| CliError::InvalidArg {
                arg: "--sctp-backend",
                reason: "internal error: missing NpcapCarrierConfig".to_string(),
            })?;
            Arc::new(NpcapCarrier::open(ncfg)?)
        }
    };
    let listener = UserspaceSctpListener::bind(carrier, sctp_cfg)?;
    let actual_s1mme_addr = listener.local_addr();
    cfg.s1_mme.bind_addr = actual_s1mme_addr.ip();
    cfg.s1_mme.port = actual_s1mme_addr.port();

    // Keep cfg.api.bind_addr valid for MmeEngine::new (if user passed port 0, set placeholder before spawn)
    cfg.api.bind_addr = if requested_api_bind.port() == 0 {
        SocketAddr::new(requested_api_bind.ip(), 8080)
    } else {
        requested_api_bind
    };

    // 3. Initialize MmeEngine and wire GTP-U -> PCAPNG mirror
    let engine = MmeEngine::new(cfg.clone(), subscribers, Arc::clone(&gtpu))?;
    attach_gtpu_pcap_mirror(&gtpu, Arc::clone(engine.pcap()));

    // 4. Spawn S1-MME signaling loop, optional TUN bridge, and Control API / Web UI / Metrics server
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let tun_banner = opened_tun.as_ref().map(|(dev, ip)| {
        format!(
            "enabled (name='{}', ip={}, mtu={}, backend={})",
            dev.name(),
            ip,
            dev.mtu(),
            PlatformTunBackend::backend_name()
        )
    });
    let tun_handles = if let Some((tun_dev, _)) = opened_tun {
        spawn_tun_device_bridge(&gtpu, tun_dev, shutdown_rx.clone())
    } else {
        Vec::new()
    };

    let (actual_api_addr, mut api_handle) = spawn_api_server(
        Arc::clone(&engine),
        requested_api_bind,
        cfg.api.enable_web_ui,
        shutdown_rx.clone(),
    )
    .await?;

    let serve_engine = Arc::clone(&engine);
    let mut s1mme_handle = tokio::spawn(async move {
        serve_engine
            .serve_listener(Box::new(listener), shutdown_rx)
            .await
    });

    // 5. Print clean startup banner
    let api_host = format_display_host(actual_api_addr);
    let web_ui_str = if cfg.api.enable_web_ui {
        format!("http://{api_host}/")
    } else {
        "disabled (--web-ui false)".to_string()
    };

    println!("========================================================================");
    println!(
        "  mme-sim v{} — 3GPP LTE / 5G-NSA (EN-DC Option 3x) MME Simulator",
        mme_common::VERSION
    );
    println!("========================================================================");
    println!(
        "  MME Identity : {} | PLMN={} | MMEGI={:#06x} | MMEC={:#04x} | Subscribers={}",
        cfg.mme.name,
        cfg.mme.plmn,
        cfg.mme.mmegi,
        cfg.mme.mmec,
        engine.hss().len(),
    );
    println!("  API          : http://{api_host}/api/v1/health");
    println!("  Web UI       : {web_ui_str}");
    println!("  Metrics      : http://{api_host}/metrics");
    println!("  WebSocket    : ws://{api_host}/api/v1/ws/events");
    println!(
        "  S1-MME       : {actual_s1mme_addr} (carrier={resolved_backend}, health={})",
        cfg.s1_mme.sctp_backend
    );
    if let Some(ref ncfg) = npcap_summary {
        println!(
            "  Npcap L2     : iface='{}' | virtual_ip={} | mac={} | vlan={} | gw={}",
            ncfg.interface_name,
            ncfg.virtual_ip,
            ncfg.effective_virtual_mac(),
            ncfg.vlan_id
                .map(|v| v.to_string())
                .unwrap_or_else(|| "none".to_string()),
            ncfg.effective_gateway_ip()
                .map(|g| g.to_string())
                .unwrap_or_else(|| "none".to_string()),
        );
    }
    println!(
        "  S1-U         : {actual_s1u_addr} (UE CIDR={}, MTU={})",
        cfg.s1_u.ue_ipv4_cidr, cfg.s1_u.mtu
    );
    println!(
        "  TUN Bridge   : {}",
        tun_banner.as_deref().unwrap_or("disabled (--enable-tun false)")
    );
    println!(
        "  PCAP Dir     : {} (gtpu_mode={})",
        cfg.pcap.output_dir.display(),
        cfg.pcap.gtpu_mode
    );
    println!("========================================================================");
    println!("  Ready. Press Ctrl+C to shut down gracefully.");

    info!(
        api = %actual_api_addr,
        s1_mme = %actual_s1mme_addr,
        s1_u = %actual_s1u_addr,
        backend = %resolved_backend,
        health_backend = %cfg.s1_mme.sctp_backend,
        enable_tun = cfg.s1_u.enable_tun,
        web_ui = cfg.api.enable_web_ui,
        "MME simulator runtime started"
    );

    // 6. Wait for Ctrl+C or unexpected task exit
    let mut api_finished = false;
    let mut s1mme_finished = false;

    tokio::select! {
        sig = tokio::signal::ctrl_c() => {
            if let Err(err) = sig {
                warn!(error = %err, "Failed to install Ctrl+C signal handler");
            }
            info!("Shutdown signal (Ctrl+C) received; stopping MME simulator...");
            println!("\nShutting down MME simulator gracefully...");
        }
        res = &mut api_handle => {
            api_finished = true;
            match res {
                Ok(Ok(())) => info!("Control API server exited"),
                Ok(Err(err)) => error!(error = %err, "Control API server exited with error"),
                Err(err) => error!(error = %err, "Control API server task panicked"),
            }
        }
        res = &mut s1mme_handle => {
            s1mme_finished = true;
            match res {
                Ok(Ok(())) => info!("S1-MME listener exited"),
                Ok(Err(err)) => error!(error = %err, "S1-MME listener exited with error"),
                Err(err) => error!(error = %err, "S1-MME listener task panicked"),
            }
        }
    }

    // 7. Graceful shutdown
    let _ = shutdown_tx.send(true);

    // Flush any active PCAPNG sessions cleanly before exit
    for session in engine.pcap().active_sessions() {
        match engine.pcap().stop_session(&session.id).await {
            Ok(stats) => info!(
                session_id = %session.id,
                path = %stats.path.display(),
                packets = stats.total_packets(),
                "Flushed active PCAPNG session on shutdown"
            ),
            Err(err) => warn!(
                session_id = %session.id,
                error = %err,
                "Failed to flush PCAPNG session on shutdown"
            ),
        }
    }

    if !api_finished {
        let _ = tokio::time::timeout(Duration::from_secs(5), api_handle).await;
    }
    if !s1mme_finished {
        let _ = tokio::time::timeout(Duration::from_secs(5), s1mme_handle).await;
    }

    gtpu.shutdown().await;
    for handle in tun_handles {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
    info!("MME simulator shutdown complete");
    println!("MME simulator stopped cleanly.");
    Ok(())
}

fn format_display_host(addr: SocketAddr) -> String {
    if addr.ip().is_unspecified() {
        format!("127.0.0.1:{}", addr.port())
    } else {
        addr.to_string()
    }
}

const DEFAULT_SIM_ENB_ID: u32 = 0x00102;

#[derive(Debug, Serialize)]
struct SimEnbResultSummary {
    scenario: SimEnbScenario,
    mme_addr: SocketAddr,
    mme_name: Option<String>,
    imsi: String,
    menb_gtpu_addr: SocketAddr,
    sgnb_gtpu_addr: Option<SocketAddr>,
    attach: AttachSummary,
    gtpu_echo_ok: bool,
    endc_modified_erabs: Option<usize>,
    interactive_handled_pdus: u64,
    context_released: bool,
    service_request_ok: bool,
    detached: bool,
    menb_gtpu_stats: GtpuPeerStats,
    sgnb_gtpu_stats: Option<GtpuPeerStats>,
}

/// Derives deterministic, collision-free loopback IPv4 addresses for virtual MeNB and SgNB GTP-U peers.
///
/// Preserves `127.0.0.2` / `127.0.0.3` for the default `enb_id = 0x00102` (258) for backwards
/// compatibility, while mapping every other `enb_id` to unique `127.<octet2>.<octet3>.{2,3}`
/// loopback addresses (`octet2` in `1..=128`) so concurrent multi-eNB instances never collide on port 2152.
fn derive_sim_enb_gtpu_ips(
    enb_id: u32,
    menb_override: Option<Ipv4Addr>,
    sgnb_override: Option<Ipv4Addr>,
) -> (Ipv4Addr, Ipv4Addr) {
    let (default_menb, default_sgnb) = if enb_id == DEFAULT_SIM_ENB_ID {
        (Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3))
    } else {
        let octet2 = 1u8.saturating_add(((enb_id >> 8) & 0x7F) as u8);
        let octet3 = (enb_id & 0xFF) as u8;
        (
            Ipv4Addr::new(127, octet2, octet3, 2),
            Ipv4Addr::new(127, octet2, octet3, 3),
        )
    };
    (
        menb_override.unwrap_or(default_menb),
        sgnb_override.unwrap_or(default_sgnb),
    )
}

fn ue_stream_id_for_client(client: &SimEnbClient, enb_ue_s1ap_id: u32) -> u16 {
    let outbound = client.assoc().outbound_streams();
    if outbound <= 1 {
        0
    } else {
        1 + ((enb_ue_s1ap_id as u16) % (outbound - 1))
    }
}

fn imsi_matches_tbcd(imsi_digits: &str, tbcd: &[u8]) -> bool {
    let mut decoded = String::with_capacity(tbcd.len().saturating_mul(2));
    for &byte in tbcd {
        let lo = byte & 0x0F;
        if lo <= 9 {
            decoded.push((b'0' + lo) as char);
        }
        let hi = (byte >> 4) & 0x0F;
        if hi <= 9 {
            decoded.push((b'0' + hi) as char);
        }
    }
    decoded == imsi_digits
}

#[derive(Debug, Default, Clone, Copy)]
struct InteractiveStats {
    handled_pdus: u64,
    ue_is_idle: bool,
    ue_detached: bool,
    association_closed: bool,
    interrupted: bool,
}

async fn serve_interactive_window(
    client: &mut SimEnbClient,
    ue: &mut SimUe,
    hold_ms: u64,
    next_dl_teid: &mut u32,
) -> InteractiveStats {
    let mut stats = InteractiveStats::default();
    if hold_ms == 0 {
        return stats;
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(hold_ms);
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let poll_timeout = remaining.min(Duration::from_millis(250));

        let recv_res = tokio::select! {
            biased;
            sig = &mut ctrl_c => {
                match sig {
                    Ok(()) => info!("Ctrl+C received; exiting sim-enb interactive responder loop"),
                    Err(err) => warn!(error = %err, "Failed to listen for Ctrl+C in interactive loop"),
                }
                stats.interrupted = true;
                break;
            }
            res = client.recv_next_pdu(poll_timeout) => res,
        };

        let pdu = match recv_res {
            Ok(pdu) => pdu,
            Err(SimEnbError::Timeout { .. }) => continue,
            Err(SimEnbError::Transport(err)) => {
                info!(
                    error = %err,
                    "SCTP association closed/aborted by MME; exiting sim-enb interactive loop"
                );
                stats.association_closed = true;
                break;
            }
            Err(err) => {
                warn!(error = %err, "Failed to receive/decode S1AP PDU in interactive loop");
                continue;
            }
        };

        match (pdu.choice(), pdu.procedure()) {
            (PduChoice::InitiatingMessage, Some(ProcedureCode::ERabSetup)) => {
                match ERabSetupRequest::from_pdu(&pdu) {
                    Ok(req) => {
                        let dl_teid = Teid(*next_dl_teid);
                        let step = req.e_rabs_to_be_setup.len().max(1) as u32;
                        *next_dl_teid = next_dl_teid.wrapping_add(step);
                        match client.handle_erab_setup_request(&req, ue, dl_teid).await {
                            Ok(_) => {
                                stats.handled_pdus = stats.handled_pdus.saturating_add(1);
                                info!(
                                    count = req.e_rabs_to_be_setup.len(),
                                    %dl_teid,
                                    "Interactive loop handled E-RABSetupRequest"
                                );
                            }
                            Err(SimEnbError::Transport(err)) => {
                                info!(error = %err, "SCTP closed while handling E-RABSetupRequest");
                                stats.association_closed = true;
                                break;
                            }
                            Err(err) => {
                                warn!(error = %err, "Failed to handle E-RABSetupRequest");
                            }
                        }
                    }
                    Err(err) => warn!(error = %err, "Failed to parse E-RABSetupRequest"),
                }
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::ERabModify)) => {
                match ERabModifyRequest::from_pdu(&pdu) {
                    Ok(req) => match client.handle_erab_modify_request(&req).await {
                        Ok(_) => {
                            stats.handled_pdus = stats.handled_pdus.saturating_add(1);
                            info!(
                                count = req.e_rabs_to_be_modified.len(),
                                "Interactive loop handled E-RABModifyRequest"
                            );
                        }
                        Err(SimEnbError::Transport(err)) => {
                            info!(error = %err, "SCTP closed while handling E-RABModifyRequest");
                            stats.association_closed = true;
                            break;
                        }
                        Err(err) => warn!(error = %err, "Failed to handle E-RABModifyRequest"),
                    },
                    Err(err) => warn!(error = %err, "Failed to parse E-RABModifyRequest"),
                }
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::ERabRelease)) => {
                match ERabReleaseCommand::from_pdu(&pdu) {
                    Ok(cmd) => match client.handle_erab_release_command(&cmd, ue).await {
                        Ok(_) => {
                            stats.handled_pdus = stats.handled_pdus.saturating_add(1);
                            info!(
                                count = cmd.e_rabs_to_be_released.len(),
                                "Interactive loop handled E-RABReleaseCommand"
                            );
                        }
                        Err(SimEnbError::Transport(err)) => {
                            info!(error = %err, "SCTP closed while handling E-RABReleaseCommand");
                            stats.association_closed = true;
                            break;
                        }
                        Err(err) => warn!(error = %err, "Failed to handle E-RABReleaseCommand"),
                    },
                    Err(err) => warn!(error = %err, "Failed to parse E-RABReleaseCommand"),
                }
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::UeContextRelease)) => {
                match UeContextReleaseCommand::from_pdu(&pdu) {
                    Ok(cmd) => {
                        let (mme_ue_s1ap_id, enb_ue_s1ap_id) = match cmd.ue_s1ap_ids {
                            UeS1apIds::UeS1apIdPair(pair) => {
                                (pair.mme_ue_s1ap_id, pair.enb_ue_s1ap_id)
                            }
                            UeS1apIds::MmeUeS1apId(mme_id) => (mme_id, ue.enb_ue_s1ap_id.value()),
                        };
                        let comp = UeContextReleaseComplete {
                            mme_ue_s1ap_id,
                            enb_ue_s1ap_id,
                            criticality_diagnostics: None,
                        };
                        let stream_id = ue_stream_id_for_client(client, enb_ue_s1ap_id);
                        match client.send_pdu(stream_id, &comp.to_pdu()).await {
                            Ok(()) => {
                                stats.ue_is_idle = true;
                                ue.is_endc_active = false;
                                stats.handled_pdus = stats.handled_pdus.saturating_add(1);
                                info!(
                                    mme_ue_s1ap_id,
                                    enb_ue_s1ap_id,
                                    cause = ?cmd.cause,
                                    "Interactive loop handled UEContextReleaseCommand"
                                );
                            }
                            Err(SimEnbError::Transport(err)) => {
                                info!(error = %err, "SCTP closed while sending UEContextReleaseComplete");
                                stats.association_closed = true;
                                break;
                            }
                            Err(err) => {
                                warn!(error = %err, "Failed to send UEContextReleaseComplete");
                            }
                        }
                    }
                    Err(err) => warn!(error = %err, "Failed to parse UEContextReleaseCommand"),
                }
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::Paging)) => {
                match Paging::from_pdu(&pdu) {
                    Ok(paging) => {
                        let matches_ue = match &paging.ue_paging_id {
                            UePagingId::STmsi(stmsi) => {
                                ue.guti.map(|g| g.s_tmsi() == *stmsi).unwrap_or(true)
                            }
                            UePagingId::Imsi(tbcd) => imsi_matches_tbcd(ue.imsi().as_str(), tbcd),
                        };
                        if stats.ue_is_idle && !stats.ue_detached && matches_ue {
                            match client.service_request(ue).await {
                                Ok(()) => {
                                    stats.ue_is_idle = false;
                                    stats.handled_pdus = stats.handled_pdus.saturating_add(1);
                                    info!(
                                        imsi = %ue.imsi(),
                                        "Interactive loop answered Paging with Service Request"
                                    );
                                }
                                Err(SimEnbError::Transport(err)) => {
                                    info!(error = %err, "SCTP closed during Service Request for Paging");
                                    stats.association_closed = true;
                                    break;
                                }
                                Err(err) => {
                                    warn!(error = %err, "Failed to answer Paging with Service Request");
                                }
                            }
                        } else {
                            debug!(
                                matches_ue,
                                ue_is_idle = stats.ue_is_idle,
                                ue_detached = stats.ue_detached,
                                "Ignoring Paging PDU (UE not idle or non-matching identity)"
                            );
                        }
                    }
                    Err(err) => warn!(error = %err, "Failed to parse Paging"),
                }
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::DownlinkNasTransport)) => {
                match DownlinkNasTransport::from_pdu(&pdu) {
                    Ok(dl) => {
                        let raw_nas = dl.nas_pdu.as_bytes();
                        let plain_nas = match NasWirePdu::decode(raw_nas) {
                            Ok(NasWirePdu::Plain(plain)) => Some(plain),
                            Ok(NasWirePdu::Protected(_)) => {
                                if let Some(sec) = ue.nas_sec.as_mut() {
                                    match sec.unprotect_dl(raw_nas) {
                                        Ok(unprot) => Some(unprot.pdu),
                                        Err(err) => {
                                            warn!(
                                                error = %err,
                                                "Failed to unprotect DL NAS PDU in interactive loop"
                                            );
                                            None
                                        }
                                    }
                                } else {
                                    warn!("Received protected DL NAS PDU without active NAS security context");
                                    None
                                }
                            }
                            Ok(NasWirePdu::ServiceRequest(_)) => {
                                debug!("Ignoring unexpected DL ServiceRequest NAS PDU in interactive loop");
                                None
                            }
                            Err(err) => {
                                warn!(error = %err, "Failed to decode DL NAS PDU in interactive loop");
                                None
                            }
                        };

                        match plain_nas {
                            Some(PlainNasMessage::Emm(EmmMessage::DetachRequestMt(_))) => {
                                let reply_nas = match EmmMessage::DetachAccept.encode() {
                                    Ok(plain) => {
                                        if let Some(sec) = ue.nas_sec.as_mut() {
                                            match sec.protect_ul(
                                                SecurityHeaderType::IntegrityProtectedAndCiphered,
                                                &plain,
                                            ) {
                                                Ok(wire) => Some(wire),
                                                Err(err) => {
                                                    warn!(error = %err, "Failed to protect DetachAccept");
                                                    None
                                                }
                                            }
                                        } else {
                                            Some(plain)
                                        }
                                    }
                                    Err(err) => {
                                        warn!(error = %err, "Failed to encode DetachAccept");
                                        None
                                    }
                                };

                                if let Some(reply_nas) = reply_nas {
                                    let ul = UplinkNasTransport {
                                        mme_ue_s1ap_id: dl.mme_ue_s1ap_id,
                                        enb_ue_s1ap_id: dl.enb_ue_s1ap_id,
                                        nas_pdu: S1apNasPdu::new(reply_nas),
                                        eutran_cgi: client.config().eutran_cgi(),
                                        tai: client.config().tai(),
                                    };
                                    let stream_id =
                                        ue_stream_id_for_client(client, dl.enb_ue_s1ap_id);
                                    match client.send_pdu(stream_id, &ul.to_pdu()).await {
                                        Ok(()) => {
                                            stats.ue_detached = true;
                                            stats.handled_pdus =
                                                stats.handled_pdus.saturating_add(1);
                                            info!(
                                                imsi = %ue.imsi(),
                                                "Interactive loop replied DetachAccept to MT DetachRequest"
                                            );
                                        }
                                        Err(SimEnbError::Transport(err)) => {
                                            info!(error = %err, "SCTP closed while sending DetachAccept");
                                            stats.association_closed = true;
                                            break;
                                        }
                                        Err(err) => {
                                            warn!(error = %err, "Failed to send DetachAccept");
                                        }
                                    }
                                }
                            }
                            Some(PlainNasMessage::Emm(EmmMessage::IdentityRequest(id_req))) => {
                                match ue.build_identity_response(id_req.identity_type) {
                                    Ok(reply_nas) => {
                                        let ul = UplinkNasTransport {
                                            mme_ue_s1ap_id: dl.mme_ue_s1ap_id,
                                            enb_ue_s1ap_id: dl.enb_ue_s1ap_id,
                                            nas_pdu: S1apNasPdu::new(reply_nas),
                                            eutran_cgi: client.config().eutran_cgi(),
                                            tai: client.config().tai(),
                                        };
                                        let stream_id =
                                            ue_stream_id_for_client(client, dl.enb_ue_s1ap_id);
                                        match client.send_pdu(stream_id, &ul.to_pdu()).await {
                                            Ok(()) => {
                                                stats.handled_pdus =
                                                    stats.handled_pdus.saturating_add(1);
                                                info!(
                                                    imsi = %ue.imsi(),
                                                    id_type = ?id_req.identity_type,
                                                    "Interactive loop replied IdentityResponse"
                                                );
                                            }
                                            Err(SimEnbError::Transport(err)) => {
                                                info!(error = %err, "SCTP closed while sending IdentityResponse");
                                                stats.association_closed = true;
                                                break;
                                            }
                                            Err(err) => {
                                                warn!(error = %err, "Failed to send IdentityResponse");
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        warn!(error = %err, "Failed to build IdentityResponse");
                                    }
                                }
                            }
                            Some(other) => {
                                debug!(nas = ?other, "Ignoring unhandled DL NAS message in interactive loop");
                            }
                            None => {}
                        }
                    }
                    Err(err) => warn!(error = %err, "Failed to parse DownlinkNASTransport"),
                }
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::Reset)) => {
                match Reset::from_pdu(&pdu) {
                    Ok(reset) => {
                        let ack = ResetAcknowledge {
                            ue_associated_logical_s1_connection_list: None,
                            criticality_diagnostics: None,
                        };
                        match client.send_pdu(0, &ack.to_pdu()).await {
                            Ok(()) => {
                                stats.ue_is_idle = true;
                                ue.is_endc_active = false;
                                stats.handled_pdus = stats.handled_pdus.saturating_add(1);
                                info!(
                                    cause = ?reset.cause,
                                    "Interactive loop handled MME Reset -> ResetAcknowledge"
                                );
                            }
                            Err(SimEnbError::Transport(err)) => {
                                info!(error = %err, "SCTP closed while sending ResetAcknowledge");
                                stats.association_closed = true;
                                break;
                            }
                            Err(err) => warn!(error = %err, "Failed to send ResetAcknowledge"),
                        }
                    }
                    Err(err) => warn!(error = %err, "Failed to parse Reset"),
                }
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::MmeConfigurationUpdate)) => {
                match MmeConfigurationUpdate::from_pdu(&pdu) {
                    Ok(req) => match client.handle_mme_configuration_update(&req).await {
                        Ok(_) => {
                            stats.handled_pdus = stats.handled_pdus.saturating_add(1);
                            info!("Interactive loop handled MMEConfigurationUpdate");
                        }
                        Err(SimEnbError::Transport(err)) => {
                            info!(error = %err, "SCTP closed while handling MMEConfigurationUpdate");
                            stats.association_closed = true;
                            break;
                        }
                        Err(err) => warn!(error = %err, "Failed to handle MMEConfigurationUpdate"),
                    },
                    Err(err) => warn!(error = %err, "Failed to parse MMEConfigurationUpdate"),
                }
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::UeContextModification)) => {
                match UeContextModificationRequest::from_pdu(&pdu) {
                    Ok(req) => match client.handle_ue_context_modification_request(&req).await {
                        Ok(_) => {
                            stats.handled_pdus = stats.handled_pdus.saturating_add(1);
                            info!("Interactive loop handled UEContextModificationRequest");
                        }
                        Err(SimEnbError::Transport(err)) => {
                            info!(error = %err, "SCTP closed while handling UEContextModificationRequest");
                            stats.association_closed = true;
                            break;
                        }
                        Err(err) => {
                            warn!(error = %err, "Failed to handle UEContextModificationRequest");
                        }
                    },
                    Err(err) => warn!(error = %err, "Failed to parse UEContextModificationRequest"),
                }
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::OverloadStart)) => {
                match OverloadStart::from_pdu(&pdu) {
                    Ok(msg) => {
                        client.handle_overload_start(&msg);
                        stats.handled_pdus = stats.handled_pdus.saturating_add(1);
                    }
                    Err(err) => warn!(error = %err, "Failed to parse OverloadStart"),
                }
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::OverloadStop)) => {
                match OverloadStop::from_pdu(&pdu) {
                    Ok(msg) => {
                        client.handle_overload_stop(&msg);
                        stats.handled_pdus = stats.handled_pdus.saturating_add(1);
                    }
                    Err(err) => warn!(error = %err, "Failed to parse OverloadStop"),
                }
            }
            _ => {
                debug!(
                    choice = ?pdu.choice(),
                    procedure_code = pdu.procedure_code(),
                    procedure = ?pdu.procedure(),
                    "Ignoring unhandled S1AP PDU in sim-enb interactive loop"
                );
            }
        }
    }

    stats
}

async fn bind_sim_gtpu_peer_preferred(
    preferred_ip: Ipv4Addr,
    echo_loopback: bool,
) -> Result<SimGtpuPeer, CliError> {
    let preferred = SocketAddr::V4(SocketAddrV4::new(preferred_ip, GTPU_PORT));
    match SimGtpuPeer::bind(preferred, echo_loopback).await {
        Ok(peer) => Ok(peer),
        Err(err) => {
            warn!(
                preferred = %preferred,
                error = %err,
                "Could not bind standard GTP-U port 2152; falling back to ephemeral loopback port"
            );
            Ok(SimGtpuPeer::bind_loopback(echo_loopback).await?)
        }
    }
}

async fn cmd_sim_enb(args: &SimEnbArgs) -> Result<(), CliError> {
    let imsi = Imsi::new(&args.imsi)?;
    let k = decode_fixed_hex::<16>(&args.k, "k")?;
    let opc = decode_fixed_hex::<16>(&args.opc, "opc")?;
    let amf = decode_fixed_hex::<2>(&args.amf, "amf")?;
    let plmn = parse_plmn_arg(&args.plmn)?;

    let (menb_ip, sgnb_ip) =
        derive_sim_enb_gtpu_ips(args.enb_id, args.menb_gtpu_ip, args.sgnb_gtpu_ip);
    let menb_peer = bind_sim_gtpu_peer_preferred(menb_ip, true).await?;
    let sgnb_peer = match args.scenario {
        SimEnbScenario::Attach => None,
        SimEnbScenario::Endc | SimEnbScenario::Full => {
            Some(bind_sim_gtpu_peer_preferred(sgnb_ip, true).await?)
        }
    };
    let menb_gtpu_addr = menb_peer.local_addr();
    let sgnb_gtpu_addr = sgnb_peer.as_ref().map(SimGtpuPeer::local_addr);
    info!(
        enb_id = format_args!("{:#07x}", args.enb_id),
        menb_gtpu_addr = %menb_gtpu_addr,
        sgnb_gtpu_addr = ?sgnb_gtpu_addr,
        "Bound virtual eNB GTP-U peer sockets"
    );

    let bind_ip = match args.mme {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            0,
        )),
        SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => {
            return Err(CliError::InvalidArg {
                arg: "--mme",
                reason: "IPv6 MME S1-MME target not yet supported in sim-enb".to_string(),
            });
        }
    };

    let carrier = UdpEncapCarrier::bind(bind_ip).await?;
    let assoc = UserspaceSctpClient::connect(
        Arc::new(carrier),
        args.mme,
        UserspaceSctpConfig::default(),
    )
    .await?;

    let enb_cfg = SimEnbConfig::macro_default(plmn, args.enb_id, args.tac)
        .with_enb_name(&args.enb_name)
        .with_mme_gtpu_port(args.mme_gtpu_port);
    let mut client = SimEnbClient::new(enb_cfg, Box::new(assoc), menb_peer);

    // 1. S1 Setup
    let s1_resp = client.s1_setup().await?;

    // 2. Initial Attach
    let ue_cfg = SimUeConfig {
        imsi: imsi.clone(),
        auth_algo: AuthAlgorithm::Milenage,
        k,
        opc: Some(opc),
        amf,
        sqn: args.sqn,
        dcnr_capable: true,
        supported_eea: ALL_EEA_MASK,
        supported_eia: ALL_EIA_MASK,
        apn: "internet".to_string(),
        nr_security_cap: Some(DEFAULT_NR_SEC_CAP),
        imeisv: Some(DEFAULT_IMEISV.to_string()),
    };
    let enb_ue_id = client.allocate_enb_ue_s1ap_id()?;
    let mut ue = SimUe::new(ue_cfg, enb_ue_id, Teid(0x1100_0001));
    let attach = client.attach_ue(&mut ue).await?;

    // Probe MME GTP-U liveness with Echo Request
    let gtpu_echo_target = SocketAddr::new(attach.mme_ul_addr.ip(), args.mme_gtpu_port);
    let gtpu_echo_ok = client
        .menb_gtpu()
        .send_echo_request(gtpu_echo_target)
        .await
        .is_ok();

    // 3. EN-DC Option 3x bearer split (if requested) — serve interactive DL S1AP/NAS during
    //    the short pre-switch window (at most 500ms) so early Detach/Reset/Bearer commands
    //    are handled cleanly instead of racing `E-RABModificationConfirm`.
    let mut next_dl_teid: u32 = 0x1100_0002;
    let mut endc_modified_erabs = None;
    let mut pre_interactive = InteractiveStats::default();
    if let Some(sgnb) = &sgnb_peer {
        let pre_switch_ms = args.traffic_ms.min(500);
        if pre_switch_ms > 0 {
            pre_interactive =
                serve_interactive_window(&mut client, &mut ue, pre_switch_ms, &mut next_dl_teid)
                    .await;
        }
        if !pre_interactive.association_closed
            && !pre_interactive.interrupted
            && !pre_interactive.ue_detached
            && !pre_interactive.ue_is_idle
        {
            let mod_conf = client
                .trigger_endc_option3x(&mut ue, sgnb, Teid(0x5500_0001))
                .await?;
            endc_modified_erabs = Some(
                mod_conf
                    .e_rabs_modified
                    .as_ref()
                    .map(Vec::len)
                    .unwrap_or(0),
            );
        }
    }

    // 3b. Interactive live S1AP/NAS responder window for the full `--traffic-ms` hold duration
    let mut interactive = if !pre_interactive.association_closed
        && !pre_interactive.interrupted
        && !pre_interactive.ue_detached
    {
        serve_interactive_window(&mut client, &mut ue, args.traffic_ms, &mut next_dl_teid).await
    } else {
        InteractiveStats::default()
    };
    interactive.handled_pdus += pre_interactive.handled_pdus;
    interactive.ue_is_idle |= pre_interactive.ue_is_idle;
    interactive.ue_detached |= pre_interactive.ue_detached;
    interactive.association_closed |= pre_interactive.association_closed;
    interactive.interrupted |= pre_interactive.interrupted;

    // 4. Full lifecycle (Release -> Service Request -> MO Detach)
    let mut context_released = interactive.ue_is_idle;
    let mut service_request_ok = false;
    let mut detached = interactive.ue_detached;
    if args.scenario == SimEnbScenario::Full
        && !interactive.association_closed
        && !interactive.interrupted
        && !interactive.ue_detached
    {
        if !interactive.ue_is_idle {
            client
                .release_ue_context(&mut ue, Cause::RadioNetwork(CauseRadioNetwork::UserInactivity))
                .await?;
            context_released = true;
        }

        client.service_request(&mut ue).await?;
        service_request_ok = true;

        client.detach_ue(&mut ue, false).await?;
        detached = true;
    }

    let menb_gtpu_stats = client.menb_gtpu().stats();
    let sgnb_gtpu_stats = sgnb_peer.as_ref().map(SimGtpuPeer::stats);

    if let Some(sgnb) = sgnb_peer {
        sgnb.shutdown().await;
    }
    if let Err(err) = client.shutdown().await {
        if !interactive.association_closed {
            return Err(err.into());
        }
    }

    let summary = SimEnbResultSummary {
        scenario: args.scenario,
        mme_addr: args.mme,
        mme_name: s1_resp.mme_name,
        imsi: imsi.to_string(),
        menb_gtpu_addr,
        sgnb_gtpu_addr,
        attach,
        gtpu_echo_ok,
        endc_modified_erabs,
        interactive_handled_pdus: interactive.handled_pdus,
        context_released,
        service_request_ok,
        detached,
        menb_gtpu_stats,
        sgnb_gtpu_stats,
    };

    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn decode_to_json(layer: CodecLayer, raw: &[u8]) -> Result<serde_json::Value, CliError> {
    match layer {
        CodecLayer::S1ap => {
            let pdu = S1apPdu::decode(raw)?;
            let mut embedded_nas = Vec::new();
            for ie in pdu.ies() {
                if let IeValue::Typed(S1apIe::NasPdu(nas)) = &ie.value {
                    match NasWirePdu::decode(nas.as_bytes()) {
                        Ok(decoded_nas) => embedded_nas.push(serde_json::json!({
                            "ie_id": ie.id,
                            "nas": decoded_nas,
                        })),
                        Err(err) => embedded_nas.push(serde_json::json!({
                            "ie_id": ie.id,
                            "nas_decode_error": err.to_string(),
                        })),
                    }
                }
            }
            Ok(serde_json::json!({
                "layer": "s1ap",
                "byte_len": raw.len(),
                "pdu_choice": pdu.choice(),
                "procedure_code": pdu.procedure_code(),
                "procedure": pdu.procedure(),
                "criticality": pdu.criticality(),
                "pdu": pdu,
                "embedded_nas": embedded_nas,
            }))
        }
        CodecLayer::Nas => {
            let nas = NasWirePdu::decode(raw)?;
            Ok(serde_json::json!({
                "layer": "nas",
                "byte_len": raw.len(),
                "pdu": nas,
            }))
        }
        CodecLayer::Gtpu => {
            let pkt = GtpuPacket::decode(raw)?;
            let parsed_body = match pkt.header.msg_type {
                GtpuMessageType::EchoResponse => pkt
                    .parse_echo_response()
                    .ok()
                    .and_then(|v| serde_json::to_value(v).ok()),
                GtpuMessageType::ErrorIndication => pkt
                    .parse_error_indication()
                    .ok()
                    .and_then(|v| serde_json::to_value(v).ok()),
                GtpuMessageType::GPdu => {
                    if let Ok(udp) = parse_ipv4_udp_packet(&pkt.payload) {
                        let mmet = MmetProbeHeader::decode(udp.payload).ok().map(|m| {
                            serde_json::json!({
                                "flow_id": m.flow_id,
                                "seq_no": m.seq_no,
                                "tx_timestamp_ns": m.tx_timestamp_ns,
                            })
                        });
                        Some(serde_json::json!({
                            "inner_protocol": "ipv4/udp",
                            "src_ip": udp.ipv4.src_ip,
                            "dst_ip": udp.ipv4.dst_ip,
                            "src_port": udp.src_port,
                            "dst_port": udp.dst_port,
                            "udp_payload_len": udp.payload.len(),
                            "mmet_probe": mmet,
                        }))
                    } else if let Ok(icmp) = parse_ipv4_icmp_echo(&pkt.payload) {
                        Some(serde_json::json!({
                            "inner_protocol": "ipv4/icmp",
                            "src_ip": icmp.ipv4.src_ip,
                            "dst_ip": icmp.ipv4.dst_ip,
                            "icmp_type": icmp.icmp_type,
                            "identifier": icmp.identifier,
                            "sequence": icmp.sequence,
                            "payload_len": icmp.payload.len(),
                        }))
                    } else {
                        None
                    }
                }
                _ => None,
            };

            let ext_headers: Vec<serde_json::Value> = pkt
                .header
                .extension_headers
                .iter()
                .map(|ext| {
                    serde_json::json!({
                        "ext_type": format!("{:#04x}", ext.ext_type),
                        "content_hex": hex::encode(&ext.content),
                    })
                })
                .collect();

            Ok(serde_json::json!({
                "layer": "gtpu",
                "byte_len": raw.len(),
                "version": pkt.header.version,
                "protocol_type": pkt.header.protocol_type,
                "flags": format!("{:#04x}", pkt.header.flags_byte()),
                "msg_type": pkt.header.msg_type,
                "msg_type_u8": pkt.header.msg_type.as_u8(),
                "length": pkt.header.length,
                "teid": format!("{:#010x}", pkt.header.teid.value()),
                "sequence_number": pkt.header.sequence_number,
                "n_pdu_number": pkt.header.n_pdu_number,
                "extension_headers": ext_headers,
                "payload_len": pkt.payload.len(),
                "payload_hex": hex::encode(&pkt.payload),
                "parsed_body": parsed_body,
            }))
        }
        CodecLayer::Sctp => {
            let pkt = SctpPacket::decode(raw)?;
            let chunks: Vec<serde_json::Value> = pkt
                .chunks
                .iter()
                .map(|chunk| match chunk {
                    SctpChunk::Data {
                        immediate,
                        unordered,
                        beginning,
                        ending,
                        tsn,
                        stream_id,
                        ssn,
                        ppid,
                        user_data,
                    } => {
                        let decoded_s1ap = if *ppid == S1AP_PPID {
                            S1apPdu::decode(user_data)
                                .ok()
                                .and_then(|p| serde_json::to_value(p).ok())
                        } else {
                            None
                        };
                        serde_json::json!({
                            "type": "DATA",
                            "flags": {
                                "immediate": immediate,
                                "unordered": unordered,
                                "beginning": beginning,
                                "ending": ending,
                            },
                            "tsn": tsn,
                            "stream_id": stream_id,
                            "ssn": ssn,
                            "ppid": ppid,
                            "user_data_len": user_data.len(),
                            "user_data_hex": hex::encode(user_data),
                            "decoded_s1ap": decoded_s1ap,
                        })
                    }
                    other => serde_json::json!({
                        "debug": format!("{other:?}"),
                    }),
                })
                .collect();

            Ok(serde_json::json!({
                "layer": "sctp",
                "byte_len": raw.len(),
                "src_port": pkt.src_port,
                "dst_port": pkt.dst_port,
                "verification_tag": format!("{:#010x}", pkt.verification_tag),
                "crc32c_valid": true,
                "chunk_count": pkt.chunks.len(),
                "chunks": chunks,
            }))
        }
    }
}

fn cmd_codec_decode(args: &CodecDecodeArgs) -> Result<(), CliError> {
    let raw = parse_flexible_hex(&args.hex)?;
    let decoded = decode_to_json(args.layer, &raw)?;
    println!("{}", serde_json::to_string_pretty(&decoded)?);
    Ok(())
}

async fn cmd_dump_tshark_matrix(args: &DumpTsharkMatrixArgs) -> Result<(), CliError> {
    let manifest = build_tshark_matrix()?;
    if let Some(parent) = args.out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(&manifest)?;
    std::fs::write(&args.out, json)?;

    let pcap_summary = if let Some(pcap_out) = &args.pcap_out {
        Some(generate_e2e_pcapng(pcap_out).await?)
    } else {
        None
    };

    let output = serde_json::json!({
        "manifest_path": args.out,
        "counts": manifest.counts,
        "pcap": pcap_summary,
    });
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(&cli.log_level);

    let result = match &cli.command {
        Commands::CheckConfig(args) => cmd_check_config(args),
        Commands::Hss(hss) => match &hss.command {
            HssCommands::Generate(args) => cmd_hss_generate(args),
        },
        Commands::Run(args) => cmd_run(args).await,
        Commands::SimEnb(args) => cmd_sim_enb(args).await,
        Commands::Codec(codec) => match &codec.command {
            CodecCommands::Decode(args) => cmd_codec_decode(args),
        },
        Commands::ListAdapters(args) => cmd_list_adapters(args),
        Commands::DumpTsharkMatrix(args) => cmd_dump_tshark_matrix(args).await,
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "Command failed");
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mme_common::load_subscribers_csv;

    #[test]
    fn hss_generate_accepts_allow_endc_false_and_writes_csv() {
        let out_path = std::env::temp_dir().join(format!(
            "mme_cli_test_allow_endc_false_{}.csv",
            std::process::id()
        ));
        let out_str = out_path.to_string_lossy().into_owned();

        let cli = Cli::try_parse_from([
            "mme-sim",
            "hss",
            "generate",
            "--start-imsi",
            "001010000001000",
            "--count",
            "2",
            "--allow-endc",
            "false",
            "--out",
            &out_str,
        ])
        .expect("CLI should parse --allow-endc false");

        match cli.command {
            Commands::Hss(hss) => match hss.command {
                HssCommands::Generate(args) => {
                    assert!(!args.allow_endc);
                    cmd_hss_generate(&args).expect("hss generate should succeed");
                }
            },
            other => panic!("unexpected command variant: {other:?}"),
        }

        let records = load_subscribers_csv(&out_path).expect("generated CSV should parse");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].imsi.as_str(), "001010000001000");
        assert_eq!(records[1].imsi.as_str(), "001010000001001");
        assert!(!records[0].allow_endc);
        assert!(!records[1].allow_endc);

        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn hss_generate_defaults_allow_endc_to_true() {
        let cli = Cli::try_parse_from([
            "mme-sim",
            "hss",
            "generate",
            "--start-imsi",
            "001010000002000",
            "--count",
            "1",
            "--out",
            "out.csv",
        ])
        .expect("CLI should parse default allow_endc");

        match cli.command {
            Commands::Hss(hss) => match hss.command {
                HssCommands::Generate(args) => assert!(args.allow_endc),
            },
            other => panic!("unexpected command variant: {other:?}"),
        }
    }

    #[test]
    fn run_args_parse_all_overrides() {
        let cli = Cli::try_parse_from([
            "mme-sim",
            "run",
            "--config",
            "config/mme.toml",
            "--api-bind",
            "127.0.0.1:9090",
            "--s1mme-bind",
            "127.0.0.1:36412",
            "--s1u-bind",
            "127.0.0.1:2152",
            "--sctp-backend",
            "udp-encap",
            "--web-ui",
            "false",
            "--pcap-dir",
            "./tmp_pcaps",
        ])
        .expect("CLI should parse all run flags");

        match cli.command {
            Commands::Run(args) => {
                assert_eq!(args.config, PathBuf::from("config/mme.toml"));
                assert_eq!(
                    args.api_bind,
                    Some("127.0.0.1:9090".parse().expect("addr"))
                );
                assert_eq!(
                    args.s1mme_bind,
                    Some("127.0.0.1:36412".parse().expect("addr"))
                );
                assert_eq!(
                    args.s1u_bind,
                    Some("127.0.0.1:2152".parse().expect("addr"))
                );
                assert_eq!(args.sctp_backend, Some(CliSctpBackend::UdpEncap));
                assert_eq!(args.web_ui, Some(false));
                assert_eq!(args.pcap_dir, Some(PathBuf::from("./tmp_pcaps")));
            }
            other => panic!("unexpected command variant: {other:?}"),
        }
    }

    #[test]
    fn sim_enb_and_codec_and_matrix_args_parse() {
        let sim_cli = Cli::try_parse_from([
            "mme-sim",
            "sim-enb",
            "--mme",
            "127.0.0.1:36412",
            "--mme-gtpu-port",
            "2152",
            "--imsi",
            "001010000000001",
            "--scenario",
            "full",
            "--traffic-ms",
            "100",
        ])
        .expect("sim-enb CLI args should parse");
        match sim_cli.command {
            Commands::SimEnb(args) => {
                assert_eq!(args.scenario, SimEnbScenario::Full);
                assert_eq!(args.traffic_ms, 100);
                assert_eq!(args.mme_gtpu_port, 2152);
            }
            other => panic!("unexpected command variant: {other:?}"),
        }

        let codec_cli = Cli::try_parse_from([
            "mme-sim",
            "codec",
            "decode",
            "--layer",
            "s1ap",
            "--hex",
            "0011002d",
        ])
        .expect("codec decode CLI args should parse");
        match codec_cli.command {
            Commands::Codec(CodecArgs {
                command: CodecCommands::Decode(args),
            }) => {
                assert_eq!(args.layer, CodecLayer::S1ap);
                assert_eq!(args.hex, "0011002d");
            }
            other => panic!("unexpected command variant: {other:?}"),
        }

        let matrix_cli = Cli::try_parse_from([
            "mme-sim",
            "dump-tshark-matrix",
            "--out",
            "matrix.json",
            "--pcap-out",
            "capture.pcapng",
        ])
        .expect("dump-tshark-matrix CLI args should parse");
        match matrix_cli.command {
            Commands::DumpTsharkMatrix(args) => {
                assert_eq!(args.out, PathBuf::from("matrix.json"));
                assert_eq!(args.pcap_out, Some(PathBuf::from("capture.pcapng")));
            }
            other => panic!("unexpected command variant: {other:?}"),
        }
    }

    #[test]
    fn list_adapters_and_run_npcap_tun_args_parse() {
        let la_cli = Cli::try_parse_from(["mme-sim", "list-adapters", "--json"])
            .expect("list-adapters --json should parse");
        match la_cli.command {
            Commands::ListAdapters(args) => assert!(args.json),
            other => panic!("unexpected command variant: {other:?}"),
        }

        let npcap_cli = Cli::try_parse_from([
            "mme-sim",
            "run",
            "--sctp-backend",
            "npcap",
            "--npcap-iface",
            r"\Device\NPF_{11111111-2222-3333-4444-555555555555}",
            "--virtual-ip",
            "192.168.100.10",
            "--vlan-id",
            "100",
            "--virtual-mac",
            "02:4d:4d:45:00:99",
            "--gateway-ip",
            "192.168.100.1",
            "--enable-tun",
            "true",
        ])
        .expect("run with npcap + tun flags should parse");

        match npcap_cli.command {
            Commands::Run(args) => {
                assert_eq!(args.sctp_backend, Some(CliSctpBackend::Npcap));
                assert_eq!(
                    args.npcap_iface.as_deref(),
                    Some(r"\Device\NPF_{11111111-2222-3333-4444-555555555555}")
                );
                assert_eq!(args.virtual_ip, Some(Ipv4Addr::new(192, 168, 100, 10)));
                assert_eq!(args.vlan_id, Some(100));
                assert_eq!(
                    args.virtual_mac,
                    Some(MacAddr([0x02, 0x4D, 0x4D, 0x45, 0x00, 0x99]))
                );
                assert_eq!(args.gateway_ip, Some(Ipv4Addr::new(192, 168, 100, 1)));
                assert_eq!(args.enable_tun, Some(true));

                // Verify backend resolution synchronizes cfg.s1_mme cleanly
                let mut cfg = MmeConfig::from_toml_str(
                    r#"
[mme]
name = "mme-test"
plmn = { mcc = "001", mnc = "01" }
mmegi = 32768
mmec = 1
supported_tacs = [1]

[s1_mme]
bind_addr = "0.0.0.0"
port = 36412
sctp_backend = "userspace_raw"

[s1_u]
bind_addr = "0.0.0.0"
port = 2152
ue_ipv4_cidr = "10.45.0.0/16"
dns_primary = "8.8.8.8"
mtu = 1400
enable_tun = false

[security]
ciphering_order = ["EEA2"]
integrity_order = ["EIA2"]

[api]
bind_addr = "127.0.0.1:8080"

[pcap]
enabled = false

[subscribers]
file = "config/subscribers.csv"
"#,
                )
                .expect("sample config");

                let bind = SocketAddr::new(cfg.s1_mme.bind_addr, cfg.s1_mme.port);
                let (backend, ncfg) = resolve_s1mme_backend_and_config(&args, &mut cfg, bind)
                    .expect("npcap backend resolution should succeed");
                assert_eq!(backend, CliSctpBackend::Npcap);
                assert_eq!(cfg.s1_mme.sctp_backend, SctpBackend::UserspaceNpcap);
                assert!(cfg.validate().is_ok());

                let ncfg = ncfg.expect("NpcapCarrierConfig should be present");
                assert_eq!(ncfg.virtual_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 100, 10)));
                assert_eq!(ncfg.vlan_id, Some(100));
                assert_eq!(ncfg.effective_virtual_mac(), MacAddr([0x02, 0x4D, 0x4D, 0x45, 0x00, 0x99]));
                assert_eq!(ncfg.effective_gateway_ip(), Some(Ipv4Addr::new(192, 168, 100, 1)));
                assert_eq!(ncfg.local_port, 36412);
            }
            other => panic!("unexpected command variant: {other:?}"),
        }
    }

    #[test]
    fn resolve_backend_updates_config_for_udp_encap_and_rejects_incomplete_npcap() {
        let base_toml = r#"
[mme]
name = "mme-test"
plmn = { mcc = "001", mnc = "01" }
mmegi = 32768
mmec = 1
supported_tacs = [1]

[s1_mme]
bind_addr = "0.0.0.0"
port = 36412
sctp_backend = "userspace_raw"

[s1_u]
bind_addr = "0.0.0.0"
port = 2152
ue_ipv4_cidr = "10.45.0.0/16"
dns_primary = "8.8.8.8"
mtu = 1400
enable_tun = false

[security]
ciphering_order = ["EEA2"]
integrity_order = ["EIA2"]

[api]
bind_addr = "127.0.0.1:8080"

[pcap]
enabled = false

[subscribers]
file = "config/subscribers.csv"
"#;

        // udp-encap must update cfg.s1_mme.sctp_backend away from userspace_raw
        let udp_cli = Cli::try_parse_from(["mme-sim", "run", "--sctp-backend", "udp-encap"])
            .expect("parse udp-encap");
        if let Commands::Run(args) = udp_cli.command {
            let mut cfg = MmeConfig::from_toml_str(base_toml).expect("cfg");
            let bind = SocketAddr::new(cfg.s1_mme.bind_addr, cfg.s1_mme.port);
            let (backend, ncfg) =
                resolve_s1mme_backend_and_config(&args, &mut cfg, bind).expect("resolve udp-encap");
            assert_eq!(backend, CliSctpBackend::UdpEncap);
            assert!(ncfg.is_none());
            assert_eq!(cfg.s1_mme.sctp_backend, SctpBackend::Memory);
        } else {
            panic!("expected Run");
        }

        // npcap without --npcap-iface must fail with actionable InvalidArg error
        let bad_npcap = Cli::try_parse_from(["mme-sim", "run", "--sctp-backend", "npcap"])
            .expect("parse npcap");
        if let Commands::Run(args) = bad_npcap.command {
            let mut cfg = MmeConfig::from_toml_str(base_toml).expect("cfg");
            let bind = SocketAddr::new(cfg.s1_mme.bind_addr, cfg.s1_mme.port);
            let err = resolve_s1mme_backend_and_config(&args, &mut cfg, bind)
                .expect_err("npcap without --npcap-iface must fail");
            assert!(
                err.to_string().contains("list-adapters"),
                "error should mention list-adapters: {err}"
            );
        } else {
            panic!("expected Run");
        }
    }

    #[test]
    fn codec_decode_handles_all_four_layers_from_tshark_matrix() {
        let matrix = build_tshark_matrix().expect("build_tshark_matrix should succeed");
        assert_eq!(matrix.s1ap.len(), 59, "expected exactly 59 S1AP vectors");
        let distinct_s1ap: std::collections::HashSet<(u8, u8)> = matrix
            .s1ap
            .iter()
            .map(|v| (v.procedure_code, v.pdu_choice))
            .collect();
        assert_eq!(
            distinct_s1ap.len(),
            52,
            "expected all 52 distinct S1AP PDU types"
        );
        assert_eq!(matrix.nas.len(), 29, "expected 29 NAS vectors");
        assert_eq!(matrix.gtpu.len(), 8, "expected 8 GTP-U vectors");
        assert_eq!(matrix.sctp.len(), 13, "expected 13 SCTP vectors");

        let s1ap_bytes = parse_flexible_hex(&matrix.s1ap[0].hex).expect("hex");
        let s1ap_json = decode_to_json(CodecLayer::S1ap, &s1ap_bytes).expect("decode s1ap");
        assert_eq!(s1ap_json["procedure_code"], 17);

        let nas_bytes = parse_flexible_hex(&matrix.nas[0].hex).expect("hex");
        let nas_json = decode_to_json(CodecLayer::Nas, &nas_bytes).expect("decode nas");
        assert_eq!(nas_json["layer"], "nas");

        let gtpu_bytes = parse_flexible_hex(&matrix.gtpu[0].hex).expect("hex");
        let gtpu_json = decode_to_json(CodecLayer::Gtpu, &gtpu_bytes).expect("decode gtpu");
        assert_eq!(gtpu_json["msg_type_u8"], 1);

        let sctp_bytes = parse_flexible_hex(&matrix.sctp[4].hex).expect("hex");
        let sctp_json = decode_to_json(CodecLayer::Sctp, &sctp_bytes).expect("decode sctp");
        assert_eq!(sctp_json["crc32c_valid"], true);
        assert!(sctp_json["chunks"][0]["decoded_s1ap"].is_object());
    }

    #[test]
    fn sim_enb_gtpu_ip_derivation_is_deterministic_and_collision_free() {
        // Default enb_id 0x00102 preserves 127.0.0.2 / 127.0.0.3 for backwards compatibility
        assert_eq!(
            derive_sim_enb_gtpu_ips(0x00102, None, None),
            (Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3))
        );
        assert_eq!(
            derive_sim_enb_gtpu_ips(0x00103, None, None),
            (Ipv4Addr::new(127, 2, 3, 2), Ipv4Addr::new(127, 2, 3, 3))
        );
        assert_eq!(
            derive_sim_enb_gtpu_ips(0x00104, None, None),
            (Ipv4Addr::new(127, 2, 4, 2), Ipv4Addr::new(127, 2, 4, 3))
        );

        // Distinct enb_ids must never collide on either MeNB or SgNB loopback IPs
        let mut seen = std::collections::HashSet::new();
        for enb_id in [0x00102u32, 0x00103, 0x00104, 0x00000, 0x00201, 0x07FFF] {
            let (menb, sgnb) = derive_sim_enb_gtpu_ips(enb_id, None, None);
            assert!(menb.is_loopback(), "MeNB IP {menb} must be loopback");
            assert!(sgnb.is_loopback(), "SgNB IP {sgnb} must be loopback");
            assert!(seen.insert(menb), "duplicate MeNB IP {menb} for enb_id={enb_id:#x}");
            assert!(seen.insert(sgnb), "duplicate SgNB IP {sgnb} for enb_id={enb_id:#x}");
        }

        // Explicit CLI overrides take precedence
        assert_eq!(
            derive_sim_enb_gtpu_ips(
                0x00102,
                Some(Ipv4Addr::new(127, 9, 8, 2)),
                Some(Ipv4Addr::new(127, 9, 8, 3)),
            ),
            (Ipv4Addr::new(127, 9, 8, 2), Ipv4Addr::new(127, 9, 8, 3))
        );
    }

    #[test]
    fn run_and_sim_enb_new_cli_flags_parse() {
        let run_cli = Cli::try_parse_from([
            "mme-sim",
            "run",
            "--heartbeat-interval-ms",
            "2500",
            "--max-heartbeat-missed",
            "3",
        ])
        .expect("run heartbeat flags should parse");
        match run_cli.command {
            Commands::Run(args) => {
                assert_eq!(args.heartbeat_interval_ms, Some(2500));
                assert_eq!(args.max_heartbeat_missed, Some(3));
            }
            other => panic!("unexpected command variant: {other:?}"),
        }

        let sim_cli = Cli::try_parse_from([
            "mme-sim",
            "sim-enb",
            "--enb-id",
            "259",
            "--menb-gtpu-ip",
            "127.10.0.2",
            "--sgnb-gtpu-ip",
            "127.10.0.3",
        ])
        .expect("sim-enb gtpu ip flags should parse");
        match sim_cli.command {
            Commands::SimEnb(args) => {
                assert_eq!(args.enb_id, 0x00103);
                assert_eq!(args.menb_gtpu_ip, Some(Ipv4Addr::new(127, 10, 0, 2)));
                assert_eq!(args.sgnb_gtpu_ip, Some(Ipv4Addr::new(127, 10, 0, 3)));
            }
            other => panic!("unexpected command variant: {other:?}"),
        }
    }

    #[test]
    fn tbcd_imsi_matching_handles_odd_and_even_lengths() {
        // 15-digit IMSI "001010000000001" -> TBCD [0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xF1]
        let tbcd_15 = [0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xF1];
        assert!(imsi_matches_tbcd("001010000000001", &tbcd_15));
        assert!(!imsi_matches_tbcd("001010000000002", &tbcd_15));
    }
}
