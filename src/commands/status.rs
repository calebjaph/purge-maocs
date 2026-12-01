use serde::Serialize;

use crate::Context;
use crate::cli::StatusArgs;
use crate::error::{PurgeError, Result};
use crate::platform::macos::filesystem::statfs;
use crate::storage::history::History;
use crate::util::bytes::format_bytes;
use crate::util::time::format_local_rfc3339;

#[derive(Serialize)]
struct StatusReport {
    version: String,
    generated_at: String,
    profile: String,
    config_file: String,
    data_dir: String,
    quarantine_dir: String,
    filesystem: String,
    total_bytes: u64,
    used_bytes: u64,
    available_bytes: u64,
    quarantine_items: u64,
    quarantine_allocated_bytes: u64,
    last_scan: Option<LastScanSummary>,
    last_operation: Option<crate::storage::OperationRecord>,
    suggestions: Vec<crate::engine::optimizer::Suggestion>,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct LastScanSummary {
    generated_at: String,
    files_scanned: u64,
    candidates: usize,
    safe_items: u64,
    review_items: u64,
    safe_allocated_bytes: u64,
    review_allocated_bytes: u64,
}

pub fn run(context: &Context, args: StatusArgs) -> Result<u8> {
    let stats = statfs(std::path::Path::new("/"))?;
    let mut warnings = Vec::new();
    let scan_report = match crate::commands::common::load_last_scan(&context.paths) {
        Ok(scan) => scan,
        Err(error) => {
            warnings.push(error.to_string());
            None
        }
    };
    let last_scan = scan_report.as_ref().map(|scan| LastScanSummary {
        generated_at: scan.generated_at.clone(),
        files_scanned: scan.files_scanned,
        candidates: scan.candidates.len(),
        safe_items: scan.summary.safe_items,
        review_items: scan.summary.review_items,
        safe_allocated_bytes: scan.summary.safe_allocated_bytes,
        review_allocated_bytes: scan.summary.review_allocated_bytes,
    });
    let suggestions = crate::engine::optimizer::suggestions(scan_report.as_ref(), None);
    let (quarantine_items, quarantine_bytes, last_operation) = if context.paths.db_file.exists() {
        match History::open(&context.paths.db_file) {
            Ok(history) => {
                let stats = history.quarantine_stats()?;
                let last = history.latest_operation()?;
                (stats.items, stats.allocated_bytes, last)
            }
            Err(error) => {
                warnings.push(error.to_string());
                (0, 0, None)
            }
        }
    } else {
        (0, 0, None)
    };
    let report = StatusReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at: crate::util::time::now_rfc3339(),
        profile: context.profile.label().to_string(),
        config_file: context.paths.config_file.display().to_string(),
        data_dir: context.paths.data_dir.display().to_string(),
        quarantine_dir: context.paths.quarantine_dir.display().to_string(),
        filesystem: stats.filesystem_type,
        total_bytes: stats.total_bytes,
        used_bytes: stats.used_bytes,
        available_bytes: stats.available_bytes,
        quarantine_items,
        quarantine_allocated_bytes: quarantine_bytes,
        last_scan,
        last_operation,
        suggestions,
        warnings,
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|error| PurgeError::Message(error.to_string()))?
        );
    } else if !context.output.quiet {
        println!();
        context.output.heading("PURGE  /  STATUS");
        println!(
            "{}  ·  profile {}  ·  available {} / {}",
            report.generated_at,
            report.profile,
            format_bytes(report.available_bytes),
            format_bytes(report.total_bytes)
        );
        if let Some(scan) = &report.last_scan {
            println!(
                "last scan {}  ·  {} entries  ·  {} candidates  ·  SAFE {} ({})  ·  REVIEW {} ({})",
                format_local_rfc3339(&scan.generated_at),
                scan.files_scanned,
                scan.candidates,
                scan.safe_items,
                format_bytes(scan.safe_allocated_bytes),
                scan.review_items,
                format_bytes(scan.review_allocated_bytes)
            );
        } else {
            println!("last scan: none (run `purge scan`)");
        }
        println!(
            "quarantine: {} item(s)  ·  {} allocated  ·  {}",
            report.quarantine_items,
            format_bytes(report.quarantine_allocated_bytes),
            report.quarantine_dir
        );
        if let Some(operation) = &report.last_operation {
            println!(
                "last operation: {} {}  ·  {}  ·  freed {}",
                operation.kind,
                operation.target.as_deref().unwrap_or(""),
                operation.status,
                format_bytes(operation.freed_bytes)
            );
        }
        println!("config: {}", report.config_file);
        if !report.suggestions.is_empty() {
            println!();
            for suggestion in &report.suggestions {
                println!("  · {} — {}", suggestion.title, suggestion.detail);
            }
        }
        for warning in &report.warnings {
            context.output.warn(warning);
        }
        println!();
        println!(
            "{}",
            context
                .output
                .muted("Quarantine moves do not free disk space until permanently emptied.")
        );
    }
    Ok(0)
}
