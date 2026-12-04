use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use std::process;
use vibeguard::output::{render_output, OutputFormat};
use vibeguard::rules::{all_rules, Severity};
use vibeguard::scanner::scan_directory;

#[derive(Parser, Debug)]
#[command(
    name = "vibeguard",
    version,
    about = "Fast, deterministic security guardrail and AI-fix generator for AI-generated web apps"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[command(flatten)]
    scan_args: ScanArgs,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a project directory for security issues
    Scan(ScanArgs),
}

#[derive(Args, Debug, Clone)]
struct ScanArgs {
    /// Path to the project directory or file to scan
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    format: OutputFormat,

    /// Minimum severity level to report and fail on
    #[arg(short = 's', long, value_enum)]
    min_severity: Option<Severity>,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {:#}", err);
        process::exit(2);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let args = match cli.command {
        Some(Commands::Scan(scan_args)) => scan_args,
        None => cli.scan_args,
    };

    let result = scan_directory(&args.path)?;
    let min_severity = args
        .min_severity
        .or(result.config.min_severity)
        .unwrap_or(Severity::Medium);

    let filtered: Vec<_> = result
        .findings
        .into_iter()
        .filter(|f| f.severity >= min_severity)
        .collect();

    let rules = all_rules();
    let rendered = render_output(
        args.format,
        &filtered,
        result.files_scanned,
        result.duration_ms,
        &rules,
    )?;

    println!("{}", rendered);

    if !filtered.is_empty() {
        process::exit(1);
    }

    Ok(())
}
