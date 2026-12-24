use clap::{Parser, Subcommand, ValueEnum};
use core_model::{AppSettings, NetworkInitPreset, RuleLabInput};
use orchestrator::Orchestrator;

#[derive(Parser)]
#[command(
    name = "nodalroute",
    about = "NodalRoute companion CLI for sing-box & macOS network diagnostics"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Experimental macOS child-process guard. Only allow outbound TCP to a trusted local proxy.
    #[cfg(target_os = "macos")]
    GuardRun {
        #[arg(long)]
        proxy_port: std::num::NonZeroU16,
        #[arg(required = true, last = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// Show vault profiles, registered kernels, and live TUN status
    Status,
    /// Show active vault profiles and live macOS network doctor report
    Doctor,
    /// Compile a local Clash YAML / URI / sing-box JSON file to sing-box config.json
    Compile {
        file: String,
        #[arg(short, long)]
        out: Option<String>,
        /// Omit known unsupported node schemes only. Invalid security parameters still fail.
        #[arg(long)]
        skip_unsupported: bool,
        /// Permit direct TLS checks for pinned Hysteria2 and AnyTLS nodes before export.
        #[arg(long)]
        verify_pins: bool,
    },
    /// Simulate DNS and route rule matching for a target domain or IP
    Test {
        target: String,
        #[arg(short, long)]
        port: Option<u16>,
        #[arg(short, long, default_value = "tcp")]
        network: String,
        #[arg(long)]
        process: Option<String>,
        #[arg(short, long)]
        file: Option<String>,
    },
    /// Panic reset: restore/disable system proxies and clear recovery ledger
    Reset,
    /// Import profiles and overrides from a Clash Party data directory
    ImportClashParty { dir: String },
    /// Export redacted diagnostic bundle JSON
    Diagnostics { out: String },
    /// Upload or restore an AES-256-GCM encrypted WebDAV backup
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Run live network diagnostics (exit IPs, connectivity matrix, Cloudflare, AI readiness, leaks, IP/RDAP)
    Probe {
        /// Optional local HTTP/SOCKS proxy port (e.g. 7890); omit for the system default path
        #[arg(short, long)]
        proxy_port: Option<u16>,
        #[command(subcommand)]
        action: ProbeAction,
    },
    /// Local network inspection, Tailscale, stealth audit, OS toolchain check & initialization commands
    Local {
        #[command(subcommand)]
        action: LocalAction,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum InitPresetArg {
    AiDev,
    FastDev,
    PublicWifi,
}

#[derive(Subcommand)]
enum LocalAction {
    /// Inspect local interfaces, Wi-Fi, gateway, DNS, routes & ARP MITM check
    Status,
    /// Inspect listening ports (highlighting 0.0.0.0 LAN exposure) & active processes
    Sockets,
    /// Inspect Tailscale tailnet peers, P2P/DERP links & NodalRoute coexistence
    Tailscale,
    /// Audit macOS firewall, stealth mode & local exposure posture
    Stealth,
    /// Scan LAN subnet devices (non-root ICMP + ARP + Bonjour)
    Radar,
    /// Audit OS-native built-in & optional extension network toolchain
    Tools,
    /// Flush OS DNS resolver cache (macOS dscacheutil / Windows ipconfig /flushdns)
    FlushDns,
    /// Apply one-click network stack initialization preset (ai-dev | fast-dev | public-wifi)
    Init {
        #[arg(long, value_enum, default_value_t = InitPresetArg::AiDev)]
        preset: InitPresetArg,
    },
}

#[derive(Subcommand)]
enum ProbeAction {
    /// Detect proxy and split-tunneling exits (requires --proxy-port)
    Exit,
    /// Run 24-site multi-region connectivity & latency matrix
    Matrix,
    /// Inspect Cloudflare edge Colo, TLS/HTTP protocol, and tier consistency
    Cf,
    /// Run Cloudflare download/upload throughput speedtest
    Speed {
        #[arg(long, default_value_t = 10)]
        download_mb: u32,
        #[arg(long, default_value_t = 2)]
        upload_mb: u32,
    },
    /// Evaluate Claude / ChatGPT / Gemini readiness & macOS env consistency
    Ai,
    /// Fetch official Statuspage health for AI, cloud, and dev services
    Status,
    /// Direct leak checks require verified desktop runtime state
    Leaks,
    /// Lookup IP/domain GeoIP, PTR, Bogon, 12-source DNSBL & RDAP
    Ip { query: Option<String> },
    /// Query standard IANA RDAP for a domain, IP, or ASN (e.g. AS15169)
    Rdap { query: String },
}

#[derive(Subcommand)]
enum BackupAction {
    /// Encrypt and upload vault settings/overrides/profiles to configured WebDAV
    /// (reads NODAL_ROUTE_BACKUP_PASSPHRASE env var if --passphrase is omitted)
    Upload {
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Download and decrypt encrypted WebDAV backup into local vault
    /// (reads NODAL_ROUTE_BACKUP_PASSPHRASE env var if --passphrase is omitted)
    Restore {
        #[arg(long)]
        passphrase: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        #[cfg(target_os = "macos")]
        Commands::GuardRun { proxy_port, command } => guard_run(proxy_port, command),
        Commands::Compile {
            file,
            out,
            skip_unsupported,
            verify_pins,
        } => {
            let raw = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed reading {file}: {e}");
                    std::process::exit(1);
                }
            };
            let kind = singbox_compiler::detect_source_kind(&raw).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1)
            });
            let raw = if skip_unsupported && matches!(kind, core_model::SourceKind::UriList) {
                match singbox_compiler::uri_parser::review_uri_list(&raw) {
                    Ok(r) if r.blocked == 0 => {
                        eprintln!("Skipped {} unsupported entries", r.unsupported);
                        r.clean
                    }
                    _ => raw,
                }
            } else {
                raw
            };
            match singbox_compiler::compile_profile(
                "cli",
                &raw,
                kind,
                &[],
                &AppSettings::default(),
                None,
                None,
            ) {
                Ok(compiled) => {
                    let compiled = if orchestrator::pinning::required(&compiled.compiled_json) {
                        if !verify_pins {
                            eprintln!(
                                "Pinned nodes require --verify-pins for direct certificate validation. No output written."
                            );
                            std::process::exit(1);
                        }
                        orchestrator::pinning::resolve(compiled)
                            .await
                            .unwrap_or_else(|e| {
                                eprintln!("{e}");
                                std::process::exit(1)
                            })
                    } else {
                        compiled
                    };
                    for warning in compiled
                        .warnings
                        .iter()
                        .filter(|w| w.starts_with("Line ") || w.starts_with("Proxy "))
                    {
                        eprintln!("{warning}");
                    }
                    if let Some(out_path) = out {
                        if let Err(e) = write_private(&out_path, &compiled.compiled_pretty) {
                            eprintln!("Failed writing {out_path}: {e}");
                            std::process::exit(1);
                        }
                        println!(
                            "Compiled -> {out_path} ({} warnings)",
                            compiled.warnings.len()
                        );
                    } else {
                        println!("{}", compiled.compiled_pretty);
                    }
                    for w in compiled.warnings {
                        eprintln!("WARN: {w}");
                    }
                }
                Err(e) => {
                    eprintln!("Compile error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Test {
            target,
            port,
            network,
            process,
            file: Some(path),
        } => {
            let input = RuleLabInput {
                target,
                port,
                network,
                process_name: process,
            };
            let raw = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed reading {path}: {e}");
                    std::process::exit(1);
                }
            };
            let kind = singbox_compiler::detect_source_kind(&raw).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1)
            });
            let compiled = match singbox_compiler::compile_profile(
                "cli",
                &raw,
                kind,
                &[],
                &AppSettings::default(),
                None,
                None,
            ) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Compile error: {e}");
                    std::process::exit(1);
                }
            };
            let trace = singbox_compiler::rule_lab::simulate_rule_lab(
                &compiled.compiled_json,
                &compiled.provenance,
                &input,
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&trace).unwrap_or_default()
            );
        }
        Commands::Probe { proxy_port, action } => {
            let external = matches!(
                action,
                ProbeAction::Exit
                    | ProbeAction::Ai
                    | ProbeAction::Ip { .. }
                    | ProbeAction::Rdap { .. }
            );
            if !matches!(action, ProbeAction::Leaks)
                && let Err(err) =
                    orchestrator::exit_protection::check_cli_probe(proxy_port, external)
            {
                eprintln!("{}", err.message);
                std::process::exit(1);
            }
            let out: Result<String, core_model::RouteError> = match action {
                ProbeAction::Exit => net_probe::exit::probe_exit_summary(proxy_port)
                    .await
                    .map(|r| serde_json::to_string_pretty(&r).unwrap()),
                ProbeAction::Matrix => {
                    net_probe::connectivity::probe_connectivity_matrix(proxy_port)
                        .await
                        .map(|r| serde_json::to_string_pretty(&r).unwrap())
                }
                ProbeAction::Cf => net_probe::cloudflare::probe_cloudflare_diagnostics(proxy_port)
                    .await
                    .map(|r| serde_json::to_string_pretty(&r).unwrap()),
                ProbeAction::Speed {
                    download_mb,
                    upload_mb,
                } => net_probe::cloudflare::run_cloudflare_speedtest(
                    proxy_port,
                    download_mb,
                    upload_mb,
                )
                .await
                .map(|r| serde_json::to_string_pretty(&r).unwrap()),
                ProbeAction::Ai => net_probe::ai::probe_ai_readiness(proxy_port)
                    .await
                    .map(|r| serde_json::to_string_pretty(&r).unwrap()),
                ProbeAction::Status => net_probe::ai::probe_service_statuses(proxy_port)
                    .await
                    .map(|r| serde_json::to_string_pretty(&r).unwrap()),
                ProbeAction::Leaks => Err(core_model::RouteError::new(
                    core_model::FailureStage::NetProbe,
                    "独立 CLI 无法核实直连权限，请在桌面端运行泄漏检测。",
                )),
                ProbeAction::Ip { query } => {
                    net_probe::intel::probe_ip_intel(query.as_deref(), proxy_port)
                        .await
                        .map(|r| serde_json::to_string_pretty(&r).unwrap())
                }
                ProbeAction::Rdap { query } => net_probe::intel::probe_rdap(&query, proxy_port)
                    .await
                    .map(|r| serde_json::to_string_pretty(&r).unwrap()),
            };
            match out {
                Ok(json) => println!("{json}"),
                Err(e) => {
                    eprintln!("Probe failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        other => {
            // Reset stays available while the application is stuck. It restores
            // the system proxy from the recovery ledger.
            let writes = matches!(
                other,
                Commands::ImportClashParty { .. }
                    | Commands::Backup { action: BackupAction::Restore { .. } }
                    | Commands::Local { action: LocalAction::Init { .. } }
            );
            let opened = orchestrator::vault::VaultPaths::resolve()
                .and_then(|paths| Orchestrator::open_beside_desktop(paths, writes));
            let (orch, _lock) = match opened {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("Failed opening NodalRoute vault: {e}");
                    std::process::exit(1);
                }
            };
            match other {
                Commands::Status => {
                    let profiles = orch.list_profiles().await;
                    let kernels = orch.list_kernels().await;
                    let tun = orch.tun_status().await;
                    let services = orch.list_network_services().await.unwrap_or_default();
                    let summary = serde_json::json!({
                        "profiles": profiles,
                        "kernels": kernels,
                        "tun": tun,
                        "active_services": services.into_iter().filter(|s| s.is_active).collect::<Vec<_>>(),
                    });
                    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
                }
                Commands::Doctor => match orch.run_doctor().await {
                    Ok(report) => println!("{}", serde_json::to_string_pretty(&report).unwrap()),
                    Err(e) => {
                        eprintln!("Doctor failed: {e}");
                        std::process::exit(1);
                    }
                },
                Commands::Test {
                    target,
                    port,
                    network,
                    process,
                    file: None,
                } => {
                    let input = RuleLabInput {
                        target,
                        port,
                        network,
                        process_name: process,
                    };
                    let snap = orch.get_snapshot().await;
                    let profiles = orch.list_profiles().await;
                    let target_id = snap
                        .active_profile_id
                        .filter(|id| profiles.iter().any(|p| &p.id == id))
                        .or_else(|| profiles.first().map(|p| p.id.clone()));
                    let Some(profile_id) = target_id else {
                        eprintln!("No profiles in vault. Pass --file <path>.");
                        std::process::exit(1);
                    };
                    match orch.simulate_rule_lab(&profile_id, input).await {
                        Ok(trace) => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&trace).unwrap_or_default()
                            )
                        }
                        Err(e) => {
                            eprintln!("Simulation failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                Commands::Reset => match orch.panic_reset().await {
                    Ok(snap) => println!("{}", serde_json::to_string_pretty(&snap).unwrap()),
                    Err(e) => {
                        eprintln!("Reset failed: {e}");
                        std::process::exit(1);
                    }
                },
                Commands::ImportClashParty { dir } => match orch.import_clash_party_dir(&dir).await
                {
                    Ok((p, o)) => println!("Imported {p} profiles and {o} overrides"),
                    Err(e) => {
                        eprintln!("Import failed: {e}");
                        std::process::exit(1);
                    }
                },
                Commands::Diagnostics { out } => match orch.export_redacted_diagnostics().await {
                    Ok(bundle) => {
                        let json = serde_json::to_string_pretty(&bundle).unwrap_or_default();
                        if let Err(e) = std::fs::write(&out, json) {
                            eprintln!("Failed writing {out}: {e}");
                            std::process::exit(1);
                        }
                        println!("Exported redacted diagnostics -> {out}");
                    }
                    Err(e) => {
                        eprintln!("Export failed: {e}");
                        std::process::exit(1);
                    }
                },
                Commands::Backup { action } => {
                    let resolve_pass = |arg: Option<String>| -> String {
                        arg.or_else(|| std::env::var("NODAL_ROUTE_BACKUP_PASSPHRASE").ok())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| {
                                eprintln!(
                                    "Missing passphrase: set NODAL_ROUTE_BACKUP_PASSPHRASE or pass --passphrase"
                                );
                                std::process::exit(1);
                            })
                    };
                    match action {
                        BackupAction::Upload { passphrase } => {
                            let pass = resolve_pass(passphrase);
                            if let Err(e) = orch.upload_encrypted_backup(&pass).await {
                                eprintln!("Encrypted backup upload failed: {e}");
                                std::process::exit(1);
                            }
                            println!("Uploaded AES-256-GCM encrypted backup to WebDAV.");
                        }
                        BackupAction::Restore { passphrase } => {
                            let pass = resolve_pass(passphrase);
                            match orch.restore_encrypted_backup(&pass).await {
                                Ok((p, o)) => {
                                    println!("Restored {p} profiles and {o} overrides from WebDAV.")
                                }
                                Err(e) => {
                                    eprintln!("Encrypted backup restore failed: {e}");
                                    std::process::exit(1);
                                }
                            }
                        }
                    }
                }
                Commands::Local { action } => match action {
                    LocalAction::Status => match orch.inspect_local_network(true).await {
                        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                        Err(e) => {
                            eprintln!("Local status failed: {e}");
                            std::process::exit(1);
                        }
                    },
                    LocalAction::Sockets => match orch.inspect_local_sockets(true).await {
                        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                        Err(e) => {
                            eprintln!("Local sockets failed: {e}");
                            std::process::exit(1);
                        }
                    },
                    LocalAction::Tailscale => match orch.inspect_tailscale(true).await {
                        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                        Err(e) => {
                            eprintln!("Tailscale inspection failed: {e}");
                            std::process::exit(1);
                        }
                    },
                    LocalAction::Stealth => match orch.audit_local_stealth(true).await {
                        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                        Err(e) => {
                            eprintln!("Stealth audit failed: {e}");
                            std::process::exit(1);
                        }
                    },
                    LocalAction::Radar => match orch.scan_lan_devices().await {
                        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                        Err(e) => {
                            eprintln!("LAN radar failed: {e}");
                            std::process::exit(1);
                        }
                    },
                    LocalAction::Tools => match orch.inspect_network_toolchain().await {
                        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                        Err(e) => {
                            eprintln!("Toolchain check failed: {e}");
                            std::process::exit(1);
                        }
                    },
                    LocalAction::FlushDns => match orch.flush_system_dns_cache().await {
                        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                        Err(e) => {
                            eprintln!("Flush DNS failed: {e}");
                            std::process::exit(1);
                        }
                    },
                    LocalAction::Init { preset } => {
                        let p = match preset {
                            InitPresetArg::AiDev => NetworkInitPreset::AiDev,
                            InitPresetArg::FastDev => NetworkInitPreset::FastDev,
                            InitPresetArg::PublicWifi => NetworkInitPreset::PublicWifi,
                        };
                        match orch.apply_network_init_preset(p).await {
                            Ok(snap) => {
                                println!("{}", serde_json::to_string_pretty(&snap).unwrap())
                            }
                            Err(e) => {
                                eprintln!("Network init preset failed: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                },
                Commands::Compile { .. }
                | Commands::Test { file: Some(_), .. }
                | Commands::Probe { .. } => unreachable!(),
                #[cfg(target_os = "macos")]
                Commands::GuardRun { .. } => unreachable!(),
            }
        }
    }
}

/// A compiled configuration contains node credentials.
fn write_private(path: &str, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::File::options();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())
}

// Experimental, deliberately separate from the desktop and system firewall.
// The kernel applies this policy before exec, including to inherited children.
// Never retry unsandboxed if the platform no longer supports this tool.
#[cfg(target_os = "macos")]
fn guard_run(port: std::num::NonZeroU16, command: Vec<std::ffi::OsString>) -> ! {
    use std::os::unix::process::CommandExt;
    let profile = format!(r#"(version 1)
        (allow default)
        (deny network-outbound)
        (allow network-outbound (remote tcp "localhost:{port}"))
        (deny mach-lookup (global-name "com.apple.dnssd.service")
                          (global-name "com.apple.mDNSResponder"))"#);
    let mut exec = std::process::Command::new("/usr/bin/sandbox-exec");
    exec.args(["-p", &profile, "--"]).args(command);
    for key in ["NO_PROXY", "no_proxy"] {
        exec.env_remove(key);
    }
    for key in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"] {
        exec.env(key, format!("http://127.0.0.1:{port}"));
    }
    for key in ["all_proxy", "ALL_PROXY"] {
        exec.env(key, format!("socks5h://127.0.0.1:{port}"));
    }
    eprintln!("Experimental: only new outbound sockets in this process tree are restricted. Trust the local mixed port and its routes. System services and existing applications are outside this guard.");
    let err = exec.exec();
    eprintln!("Cannot start guarded command: {err}");
    std::process::exit(1)
}
