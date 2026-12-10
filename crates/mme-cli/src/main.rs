//! `mme-sim` — Main CLI entry point for the 3GPP LTE / 5G-NSA MME Simulator.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

use clap::{Args, Parser, Subcommand};
use mme_common::{
    decode_fixed_hex, write_subscribers_csv, AuthAlgorithm, CommonError, Imsi, MmeConfig, Qci,
    SubscriberRecord, SubscriberStore,
};
use thiserror::Error;
use tracing::{error, info};

#[derive(Debug, Error)]
enum CliError {
    #[error(transparent)]
    Common(#[from] CommonError),

    #[error("invalid argument '{arg}': {reason}")]
    InvalidArg { arg: &'static str, reason: String },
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

    /// Start the MME simulator runtime
    Run(RunArgs),
}

#[derive(Debug, Args)]
struct CheckConfigArgs {
    /// Path to MME TOML configuration file
    #[arg(long, short = 'c', default_value = "config/mme.toml")]
    config: PathBuf,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Path to MME TOML configuration file
    #[arg(long, short = 'c', default_value = "config/mme.toml")]
    config: PathBuf,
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

fn cmd_run(args: &RunArgs) -> Result<(), CliError> {
    let cfg = MmeConfig::from_file(&args.config)?;
    let subs_path = resolve_subscribers_path(&args.config, &cfg.subscribers.file);
    let store = SubscriberStore::from_csv(&subs_path)?;

    info!(
        mme_name = %cfg.mme.name,
        plmn = %cfg.mme.plmn,
        s1_mme = %format!("{}:{}", cfg.s1_mme.bind_addr, cfg.s1_mme.port),
        sctp_backend = %cfg.s1_mme.sctp_backend,
        s1_u = %format!("{}:{}", cfg.s1_u.bind_addr, cfg.s1_u.port),
        subscribers = store.len(),
        "Validated MME configuration and local HSS subscriber store"
    );
    info!(
        core = mme_core::health_status(),
        api = mme_api::health_status(),
        sim_enb = mme_sim_enb::health_status(),
        "Workspace subsystem status"
    );
    println!(
        "mme-sim v{} [M0 milestone]: config '{}' and {} subscribers validated successfully.",
        mme_common::VERSION,
        args.config.display(),
        store.len()
    );
    println!(
        "Runtime S1-MME / S1-U actor orchestration will be enabled in M1+; exiting cleanly."
    );
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(&cli.log_level);

    let result = match &cli.command {
        Commands::CheckConfig(args) => cmd_check_config(args),
        Commands::Hss(hss) => match &hss.command {
            HssCommands::Generate(args) => cmd_hss_generate(args),
        },
        Commands::Run(args) => cmd_run(args),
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
}
