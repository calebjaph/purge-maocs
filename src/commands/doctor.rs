use serde::Serialize;

use crate::Context;
use crate::cli::DoctorArgs;
use crate::error::{PurgeError, Result};
use crate::modules::ModuleStatus;
use crate::platform::macos::apfs;
use crate::platform::macos::darwin;
use crate::platform::macos::filesystem::statfs;
use crate::platform::macos::permissions::{self, AccessCheck};
use crate::storage::history::{History, QuarantineStats};
use crate::util::bytes::format_bytes;
use crate::util::exec::which;
use crate::util::output::{Table, terminal_width};
use crate::util::time::format_local_rfc3339;

#[derive(Serialize)]
struct ToolStatus {
    name: String,
    path: Option<String>,
}

#[derive(Serialize)]
struct HistoryStatus {
    present: bool,
    integrity: Option<String>,
    pending_operations: u64,
    pending_quarantine: u64,
    failed_quarantine: u64,
    quarantine: QuarantineStats,
}

#[derive(Serialize)]
struct LastScanStatus {
    generated_at: String,
    files_scanned: u64,
    candidates: usize,
    safe_items: u64,
    review_items: u64,
}

#[derive(Serialize)]
struct DoctorReport {
    version: String,
    generated_at: String,
    os_version: String,
    kernel_version: String,
    architecture: String,
    hardware_model: String,
    cpu: String,
    memory_bytes: Option<u64>,
    euid: u32,
    running_as_root: bool,
    config_file: String,
    config_exists: bool,
    config_error: Option<String>,
    config_warnings: Vec<String>,
    data_dir: String,
    quarantine_dir: String,
    access: Vec<AccessCheck>,
    disk: DiskSummary,
    local_snapshots: usize,
    ios_backups: usize,
    rustup_toolchains: Vec<String>,
    history: HistoryStatus,
    modules: Vec<ModuleStatus>,
    tools: Vec<ToolStatus>,
    last_scan: Option<LastScanStatus>,
    warnings: Vec<String>,
    ok: bool,
}

#[derive(Serialize)]
struct DiskSummary {
    filesystem: String,
    total_bytes: u64,
    used_bytes: u64,
    available_bytes: u64,
    used_percent: f64,
}

pub fn run(context: &Context, args: DoctorArgs) -> Result<u8> {
    let mut warnings = Vec::new();
    let mut ok = true;
    let stats = statfs(std::path::Path::new("/"))?;
    let full_disk_access = permissions::full_disk_access_hint(&context.paths.home);
    if full_disk_access.exists && !full_disk_access.readable {
        warnings.push(
            "Full Disk Access may be limited. Grant it manually in System Settings if some modules report permission errors; Purge never bypasses TCC."
                .into(),
        );
    }
    let mut access = vec![
        permissions::probe(&context.paths.home),
        permissions::probe(&context.paths.home.join("Library/Caches")),
        permissions::probe(std::path::Path::new("/Library/Caches")),
        permissions::probe(std::path::Path::new("/Library/Logs")),
        permissions::probe(&context.paths.data_dir),
        permissions::probe(&context.paths.quarantine_dir),
    ];
    if full_disk_access.exists {
        access.push(full_disk_access);
    }
    access.retain(|check| check.exists || check.readable);
    if darwin::is_root() {
        warnings.push(
            "Purge is running as root. Destructive commands are disabled; no privilege escalation is performed."
                .into(),
        );
    }
    if context.config_error.is_some() {
        ok = false;
        warnings.push(format!(
            "Configuration error: {}",
            context.config_error.as_deref().unwrap_or("unknown")
        ));
    }
    for warning in &context.config_warnings {
        warnings.push(warning.clone());
    }
    if context.config.scanner.incremental {
        warnings.push(
            "scanner.incremental is reserved; this build always performs full metadata scans for destructive safety."
                .into(),
        );
    }
    let (history, history_error) = if context.paths.db_file.exists() {
        match History::open(&context.paths.db_file) {
            Ok(history) => (Some(history), None),
            Err(error) => (None, Some(error.to_string())),
        }
    } else {
        (None, None)
    };
    let history_status = if let Some(history) = &history {
        match history.integrity_check() {
            Ok(integrity) => {
                let valid = integrity == "ok";
                if !valid {
                    ok = false;
                    warnings.push(format!("History integrity check failed: {integrity}"));
                }
                let pending = history.pending_operations()?.len() as u64;
                if pending > 0 {
                    warnings.push(format!(
                        "{pending} operation(s) have status 'running'; an earlier process may have been interrupted."
                    ));
                }
                let pending_quarantine = history
                    .list_quarantine(Some(crate::storage::history::QuarantineStatus::Pending))?
                    .len() as u64;
                let failed_quarantine = history
                    .list_quarantine(Some(crate::storage::history::QuarantineStatus::Failed))?
                    .len() as u64;
                if pending_quarantine > 0 {
                    warnings.push(format!(
                        "{pending_quarantine} quarantine record(s) are pending; running `purge quarantine list` performs safe recovery."
                    ));
                }
                if failed_quarantine > 0 {
                    warnings.push(format!(
                        "{failed_quarantine} quarantine record(s) are marked failed; inspect with `purge quarantine list --json`."
                    ));
                }
                HistoryStatus {
                    present: true,
                    integrity: Some(integrity),
                    pending_operations: pending,
                    pending_quarantine,
                    failed_quarantine,
                    quarantine: history.quarantine_stats()?,
                }
            }
            Err(error) => {
                ok = false;
                warnings.push(error.to_string());
                HistoryStatus {
                    present: true,
                    integrity: None,
                    pending_operations: 0,
                    pending_quarantine: 0,
                    failed_quarantine: 0,
                    quarantine: QuarantineStats {
                        items: 0,
                        logical_bytes: 0,
                        allocated_bytes: 0,
                        oldest_created_at: None,
                    },
                }
            }
        }
    } else {
        if let Some(error) = &history_error {
            ok = false;
            warnings.push(error.clone());
        }
        HistoryStatus {
            present: false,
            integrity: None,
            pending_operations: 0,
            pending_quarantine: 0,
            failed_quarantine: 0,
            quarantine: QuarantineStats {
                items: 0,
                logical_bytes: 0,
                allocated_bytes: 0,
                oldest_created_at: None,
            },
        }
    };
    if history_status.quarantine.items > 0
        && history_status
            .quarantine
            .oldest_created_at
            .as_ref()
            .is_some()
    {
        warnings.push(format!(
            "{} quarantined item(s) occupy {}. Emptying quarantine is permanent.",
            history_status.quarantine.items,
            format_bytes(history_status.quarantine.allocated_bytes)
        ));
        if let Some(oldest) = &history_status.quarantine.oldest_created_at
            && let Ok(created) = chrono::DateTime::parse_from_rfc3339(oldest)
        {
            let age = chrono::Utc::now()
                .signed_duration_since(created.with_timezone(&chrono::Utc))
                .num_days()
                .max(0) as u64;
            if age > context.config.quarantine.retention_days {
                warnings.push(format!(
                    "Quarantine is older than the configured {} day retention; review `purge quarantine list` and empty explicitly if appropriate.",
                    context.config.quarantine.retention_days
                ));
            }
        }
    }
    let last_scan = match crate::commands::common::load_last_scan(&context.paths) {
        Ok(Some(scan)) => Some(LastScanStatus {
            generated_at: scan.generated_at,
            files_scanned: scan.files_scanned,
            candidates: scan.candidates.len(),
            safe_items: scan.summary.safe_items,
            review_items: scan.summary.review_items,
        }),
        Ok(None) => None,
        Err(error) => {
            warnings.push(error.to_string());
            None
        }
    };
    let local_snapshots = apfs::local_snapshots().map_or(0, |snapshots| snapshots.len());
    let rustup_toolchains = crate::modules::rust::rustup_toolchains(&context.paths.home);
    let ios_backups = crate::modules::backups::report(&context.paths.home)
        .map_or(0, |report| report.backups.len());
    let tools = [
        "brew",
        "docker",
        "xcrun",
        "xcodebuild",
        "node",
        "npm",
        "python3",
        "cargo",
        "git",
        "tmutil",
        "diskutil",
        "lsof",
    ]
    .into_iter()
    .map(|name| ToolStatus {
        name: name.to_string(),
        path: which(name).map(|path| path.display().to_string()),
    })
    .collect();
    let modules = crate::modules::module_statuses(&context.paths.home, &context.config);
    let used_percent = stats.used_percent();
    let report = DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at: crate::util::time::now_rfc3339(),
        os_version: darwin::os_version(),
        kernel_version: darwin::kernel_version(),
        architecture: darwin::architecture().to_string(),
        hardware_model: darwin::hardware_model(),
        cpu: darwin::cpu_brand(),
        memory_bytes: darwin::memory_bytes(),
        euid: darwin::euid(),
        running_as_root: darwin::is_root(),
        config_file: context.paths.config_file.display().to_string(),
        config_exists: context.paths.config_file.exists(),
        config_error: context.config_error.clone(),
        config_warnings: context.config_warnings.clone(),
        data_dir: context.paths.data_dir.display().to_string(),
        quarantine_dir: context.paths.quarantine_dir.display().to_string(),
        access,
        disk: DiskSummary {
            filesystem: stats.filesystem_type,
            total_bytes: stats.total_bytes,
            used_bytes: stats.used_bytes,
            available_bytes: stats.available_bytes,
            used_percent,
        },
        local_snapshots,
        ios_backups,
        rustup_toolchains,
        history: history_status,
        modules,
        tools,
        last_scan,
        warnings,
        ok,
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|error| PurgeError::Message(error.to_string()))?
        );
    } else if !context.output.quiet {
        print_doctor(context, &report);
    }
    Ok(if report.ok { 0 } else { 1 })
}

fn print_doctor(context: &Context, report: &DoctorReport) {
    let output = &context.output;
    println!();
    output.heading("PURGE  /  DOCTOR");
    println!(
        "purge {}  ·  macOS {} ({})  ·  {}  ·  euid {}",
        report.version, report.os_version, report.architecture, report.hardware_model, report.euid
    );
    println!(
        "kernel {}  ·  CPU {}  ·  RAM {}",
        report.kernel_version,
        report.cpu,
        report
            .memory_bytes
            .map_or_else(|| "unknown".to_string(), format_bytes)
    );
    println!(
        "disk {}  ·  used {} / {} ({:.1}%)  ·  available {}  ·  snapshots {}  ·  iOS backups {}",
        report.disk.filesystem,
        format_bytes(report.disk.used_bytes),
        format_bytes(report.disk.total_bytes),
        report.disk.used_percent,
        format_bytes(report.disk.available_bytes),
        report.local_snapshots,
        report.ios_backups
    );
    println!(
        "config {}  ·  {}",
        report.config_file,
        if report.config_exists {
            "present"
        } else {
            "using defaults"
        }
    );
    if !report.rustup_toolchains.is_empty() {
        println!(
            "rustup toolchains (informational): {}",
            report.rustup_toolchains.join(", ")
        );
    }
    println!(
        "quarantine {} item(s)  ·  {}  ·  history {}",
        report.history.quarantine.items,
        format_bytes(report.history.quarantine.allocated_bytes),
        if report.history.present {
            report.history.integrity.as_deref().unwrap_or("unavailable")
        } else {
            "absent"
        }
    );
    if let Some(scan) = &report.last_scan {
        println!(
            "last scan {}  ·  {} entries  ·  {} candidates ({}, {})",
            format_local_rfc3339(&scan.generated_at),
            scan.files_scanned,
            scan.candidates,
            scan.safe_items,
            scan.review_items
        );
    }
    println!();
    output.heading("Access");
    let mut table = Table::new(&["READ", "WRITE", "PATH", "DETAIL"]);
    for check in &report.access {
        table.push(vec![
            if check.readable { "yes" } else { "no" }.to_string(),
            if check.writable { "yes" } else { "no" }.to_string(),
            check.path.clone(),
            check.detail.clone().unwrap_or_default(),
        ]);
    }
    table.print(terminal_width().min(150));
    println!();
    output.heading("Modules");
    let mut table = Table::new(&["AVAILABLE", "MODULE", "DETAIL"]);
    for module in &report.modules {
        table.push(vec![
            if module.available { "yes" } else { "no" }.to_string(),
            module.name.clone(),
            module.detail.clone(),
        ]);
    }
    table.print(terminal_width().min(150));
    println!();
    output.heading("External tools (detected, never bundled)");
    let mut table = Table::new(&["TOOL", "PATH"]);
    for tool in &report.tools {
        table.push(vec![
            tool.name.clone(),
            tool.path.clone().unwrap_or_else(|| "not found".into()),
        ]);
    }
    table.print(terminal_width().min(150));
    if !report.warnings.is_empty() {
        println!();
        output.heading("Warnings");
        for warning in &report.warnings {
            output.warn(warning);
        }
    }
    println!();
    println!(
        "{}",
        output.muted(
            "Purge never disables SIP, Gatekeeper, TCC, FileVault, or asks for an administrator password."
        )
    );
    if !report.ok {
        output.error("Doctor found configuration or history integrity issues.");
    }
}
