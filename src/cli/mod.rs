use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::config::Profile;
use crate::model::CleanTarget;
use crate::util::bytes::parse_bytes;

#[derive(Debug, Parser)]
#[command(
    name = "purge",
    version,
    about = "Purge — Reclaim your system.",
    long_about = "Native macOS storage analysis and safe cleanup. Purge reads metadata only, never uses network telemetry, and moves recoverable data to quarantine by default.",
    propagate_version = true,
    disable_help_subcommand = false
)]
pub struct Cli {
    /// Scanning profile: eco, balanced, performance.
    #[arg(long, global = true, value_enum)]
    pub profile: Option<Profile>,
    /// Disable ANSI colors (NO_COLOR is also honored).
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Suppress human-readable output; JSON output remains available where supported.
    #[arg(long, global = true)]
    pub quiet: bool,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Analyze authorized cleanup locations and save a local scan snapshot.
    Scan(ScanArgs),
    /// Preview and execute a cleanup plan. Quarantine is the default action.
    Clean(CleanArgs),
    /// Analyze the largest consumers under a path.
    Analyze(AnalyzeArgs),
    /// Check macOS, permissions, tools, configuration, quarantine and history.
    Doctor(DoctorArgs),
    /// Show storage, configuration, last scan and quarantine status.
    Status(StatusArgs),
    /// Show recorded operations.
    History(HistoryArgs),
    /// Restore one or all quarantined items.
    Restore(RestoreArgs),
    /// List, inspect or empty quarantine.
    Quarantine(QuarantineArgs),
    /// Show or create configuration.
    Config(ConfigArgs),
    /// Explain update policy; Purge never executes remote code.
    Update(UpdateArgs),
    /// Find large files, duplicates, leftovers, stale files or projects.
    Find(FindArgs),
    /// Show APFS/volume/snapshot information.
    Disk(DiskArgs),
    /// Monitor free space in the terminal.
    Monitor(MonitorArgs),
    /// Produce a report from the last scan and recorded operations.
    Report(ReportArgs),
    /// Manage scan-only launchd automation.
    Schedule(ScheduleArgs),
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Include developer project artifacts (node_modules, target, venvs, ...).
    #[arg(long)]
    pub deep: bool,
    /// Emit the full scan report as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Module to clean; omit for all eligible SAFE candidates.
    #[arg(value_enum)]
    pub target: Option<CleanTarget>,
    /// Select SAFE items only (the default for a non-deep clean).
    #[arg(long, conflicts_with = "deep")]
    pub safe: bool,
    /// Include REVIEW items. Never includes HIGH or PROTECTED items.
    #[arg(long)]
    pub deep: bool,
    /// Validate and show the plan without modifying files.
    #[arg(long)]
    pub dry_run: bool,
    /// Select items interactively in the TUI.
    #[arg(long, conflicts_with_all = ["dry_run", "yes"])]
    pub interactive: bool,
    /// Skip the interactive confirmation prompt.
    #[arg(long)]
    pub yes: bool,
    /// Permanently delete instead of quarantining. Requires explicit confirmation.
    #[arg(long, conflicts_with = "interactive")]
    pub permanent: bool,
    /// Emit a machine-readable plan/outcome.
    #[arg(long, conflicts_with = "interactive")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    /// Directory to analyze. Defaults to the home directory.
    #[arg(long)]
    pub path: Option<PathBuf>,
    /// Number of top files and directories to print.
    #[arg(long, default_value_t = 20)]
    pub top: usize,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args, Default)]
pub struct DoctorArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args, Default)]
pub struct StatusArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// Quarantine item id.
    pub id: Option<String>,
    /// Restore every quarantined item that can be restored without overwrite.
    #[arg(long, conflicts_with = "id")]
    pub all: bool,
    /// Restore to a different path (one item only).
    #[arg(long)]
    pub to: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct QuarantineArgs {
    #[command(subcommand)]
    pub command: Option<QuarantineCommand>,
    /// Permanently delete all quarantined items.
    #[arg(long)]
    pub empty: bool,
    /// Skip confirmation for --empty or `quarantine empty`.
    #[arg(long, global = true)]
    pub yes: bool,
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum QuarantineCommand {
    /// List quarantined items.
    List,
    /// Show metadata and payload path for an item.
    Inspect { id: String },
    /// Permanently delete quarantined items.
    Empty,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: Option<ConfigCommand>,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Print the effective configuration after safety validation.
    Show,
    /// Print the configuration file path.
    Path,
    /// Create a commented default configuration file.
    Init,
    /// Validate the current configuration file.
    Validate,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Check distribution guidance without contacting a remote service.
    #[arg(long)]
    pub check: bool,
}

#[derive(Debug, Args)]
pub struct FindArgs {
    #[command(subcommand)]
    pub command: FindCommand,
}

#[derive(Debug, Subcommand)]
pub enum FindCommand {
    /// Find files above a size threshold.
    Large {
        #[arg(long, value_parser = parse_size_arg, default_value = "1GB")]
        min_size: u64,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find duplicate files using size, partial hash and full BLAKE3.
    Duplicates {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, value_parser = parse_size_arg, default_value = "1MB")]
        min_size: u64,
        #[arg(long, default_value_t = 1_000_000)]
        max_files: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find application leftovers (review-only).
    Orphaned {
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Detect abandoned partial downloads and old installers (read-only).
    Incomplete {
        #[arg(long, default_value_t = 30)]
        days: u64,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Find files not modified for at least N days.
    Stale {
        #[arg(long, default_value_t = 90)]
        days: u64,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, value_parser = parse_size_arg, default_value = "0")]
        min_size: u64,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Discover software projects and their markers.
    Projects {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 6)]
        depth: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct DiskArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MonitorArgs {
    /// Refresh interval in seconds.
    #[arg(long, default_value_t = 2)]
    pub interval: u64,
    /// Print one sample and exit.
    #[arg(long)]
    pub once: bool,
    /// Emit newline-delimited JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ReportFormat {
    Json,
    Csv,
    Text,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    pub format: ReportFormat,
    /// Write the report atomically to this path instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ScheduleArgs {
    #[command(subcommand)]
    pub command: ScheduleCommand,
}

#[derive(Debug, Subcommand)]
pub enum ScheduleCommand {
    /// Install a scan-only LaunchAgent.
    Scan {
        #[arg(long)]
        weekly: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Show the installed scan-only LaunchAgent.
    List,
    /// Remove the Purge LaunchAgent.
    Remove {
        #[arg(long)]
        yes: bool,
    },
}

fn parse_size_arg(value: &str) -> Result<u64, String> {
    parse_bytes(value).map_err(|error| error.to_string())
}
