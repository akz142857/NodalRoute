use clap::{Parser, Subcommand};
use core_model::{AppSettings, RuleLabInput};
use orchestrator::Orchestrator;

#[derive(Parser)]
#[command(name = "nodalroute", about = "NodalRoute companion CLI for sing-box & macOS network diagnostics")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show active vault profiles and live macOS network doctor report
    Doctor,
    /// Compile a local Clash YAML / URI / sing-box JSON file to sing-box config.json
    Compile {
        file: String,
        #[arg(short, long)]
        out: Option<String>,
    },
    /// Simulate DNS and route rule matching for a target domain or IP
    Test {
        target: String,
        #[arg(short, long)]
        port: Option<u16>,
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
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Compile { file, out } => {
            let raw = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed reading {file}: {e}");
                    std::process::exit(1);
                }
            };
            let kind = singbox_compiler::detect_source_kind(&raw);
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
                    if let Some(out_path) = out {
                        std::fs::write(&out_path, &compiled.compiled_pretty).unwrap();
                        println!("Compiled -> {out_path} ({} warnings)", compiled.warnings.len());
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
            process,
            file: Some(path),
        } => {
            let input = RuleLabInput {
                target,
                port,
                network: "tcp".to_string(),
                process_name: process,
            };
            let raw = std::fs::read_to_string(&path).unwrap();
            let kind = singbox_compiler::detect_source_kind(&raw);
            let compiled = singbox_compiler::compile_profile(
                "cli",
                &raw,
                kind,
                &[],
                &AppSettings::default(),
                None,
                None,
            )
            .unwrap();
            let trace = singbox_compiler::rule_lab::simulate_rule_lab(
                &compiled.compiled_json,
                &compiled.provenance,
                &input,
            );
            println!("{}", serde_json::to_string_pretty(&trace).unwrap());
        }
        other => {
            let orch = match Orchestrator::open() {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("Failed opening NodalRoute vault: {e}");
                    std::process::exit(1);
                }
            };
            match other {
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
                    process,
                    file: None,
                } => {
                    let input = RuleLabInput {
                        target,
                        port,
                        network: "tcp".to_string(),
                        process_name: process,
                    };
                    let profiles = orch.list_profiles().await;
                    let Some(first) = profiles.first() else {
                        eprintln!("No profiles in vault. Pass --file <path>.");
                        std::process::exit(1);
                    };
                    match orch.simulate_rule_lab(&first.id, input).await {
                        Ok(trace) => println!("{}", serde_json::to_string_pretty(&trace).unwrap()),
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
                Commands::ImportClashParty { dir } => match orch.import_clash_party_dir(&dir).await {
                    Ok((p, o)) => println!("Imported {p} profiles and {o} overrides"),
                    Err(e) => {
                        eprintln!("Import failed: {e}");
                        std::process::exit(1);
                    }
                },
                Commands::Diagnostics { out } => match orch.export_redacted_diagnostics().await {
                    Ok(bundle) => {
                        std::fs::write(&out, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();
                        println!("Exported redacted diagnostics -> {out}");
                    }
                    Err(e) => {
                        eprintln!("Export failed: {e}");
                        std::process::exit(1);
                    }
                },
                Commands::Compile { .. } | Commands::Test { file: Some(_), .. } => unreachable!(),
            }
        }
    }
}
