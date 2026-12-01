use std::io::IsTerminal;
use std::time::Duration;

use indicatif::{ProgressBar, ProgressStyle};

use crate::Context;
use crate::cli::ScanArgs;
use crate::engine::scanner::WalkEntry;
use crate::engine::{self, ScanReport, ScanRequest};
use crate::error::{PurgeError, Result};
use crate::model::CleanTarget;
use crate::util::bytes::format_bytes;
use crate::util::output::{Table, terminal_width};
use crate::util::time::format_duration;

pub fn run(context: &Context, args: ScanArgs) -> Result<u8> {
    if context.config_error.is_some() {
        return Err(PurgeError::Config(
            context.config_error.clone().unwrap_or_default(),
        ));
    }
    let progress = ProgressBar::new_spinner();
    if args.json || context.output.quiet || !std::io::stderr().is_terminal() {
        progress.set_draw_target(indicatif::ProgressDrawTarget::hidden());
    } else {
        progress.set_style(
            ProgressStyle::with_template("{spinner:.green} {msg}")
                .unwrap_or_else(|_| ProgressStyle::default_spinner()),
        );
        progress.enable_steady_tick(Duration::from_millis(120));
    }
    let mut entries = 0_u64;
    let mut last_entry = std::time::Instant::now();
    let mut progress_callback = |entry: &WalkEntry| {
        entries += 1;
        if last_entry.elapsed() >= Duration::from_millis(80) {
            progress.set_message(format!(
                "{} · {} entries",
                crate::util::path::truncate_middle(&crate::util::path::display(&entry.path), 72),
                entries
            ));
            last_entry = std::time::Instant::now();
        }
    };
    let cancel = crate::cancel_token();
    let mut request = ScanRequest {
        paths: &context.paths,
        config: &context.config,
        targets: vec![CleanTarget::All],
        deep: args.deep,
        profile: context.profile,
        cancel: cancel.clone(),
        progress: &mut progress_callback,
    };
    let output = engine::run(&mut request)?;
    progress.finish_and_clear();
    let cancelled = cancel.is_cancelled();
    let mut report = output.report;
    if cancelled {
        report
            .warnings
            .push("Scan was cancelled; results are partial.".into());
    }
    crate::commands::common::save_last_scan(&context.paths, &report)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|error| PurgeError::Message(error.to_string()))?
        );
        return Ok(if cancelled { 130 } else { 0 });
    }
    if !context.output.quiet {
        print_report(context, &report);
    }
    if report.files_scanned == 0 && report.candidates.is_empty() {
        context
            .output
            .warn("No files were scanned. Check Full Disk Access and configured roots.");
    }
    Ok(if cancelled { 130 } else { 0 })
}

fn print_report(context: &Context, report: &ScanReport) {
    let output = &context.output;
    println!();
    output.heading("PURGE  /  DEEP SCAN");
    println!(
        "{}  ·  profile {}  ·  {}  ·  {} entries",
        report.generated_at,
        report.profile,
        format_duration(Duration::from_millis(report.duration_ms)),
        report.files_scanned
    );
    println!(
        "logical {}  ·  allocated {}  ·  {} hardlink duplicate(s)  ·  {} error(s)",
        format_bytes(report.logical_bytes),
        format_bytes(report.allocated_bytes),
        report.hardlink_duplicates,
        report.errors.len()
    );
    println!(
        "candidates: {} SAFE ({}), {} REVIEW ({}), {} HIGH ({})",
        report.summary.safe_items,
        format_bytes(report.summary.safe_allocated_bytes),
        report.summary.review_items,
        format_bytes(report.summary.review_allocated_bytes),
        report.summary.high_items,
        format_bytes(report.summary.high_allocated_bytes)
    );
    if !report.candidates.is_empty() {
        println!();
        output.heading("Top candidates");
        let mut table = Table::new(&["RISK", "SIZE", "CONF", "MODULE", "PATH"]);
        for candidate in report.candidates.iter().take(50) {
            table.push(vec![
                candidate.risk_level.label().to_string(),
                format_bytes(candidate.allocated_size),
                format!("{}%", candidate.confidence),
                candidate.module.clone(),
                candidate.display_path(),
            ]);
        }
        table.print(terminal_width().min(150));
        if report.candidates.len() > 50 {
            output.info(&format!(
                "… and {} more candidate(s); use --json for the complete list.",
                report.candidates.len() - 50
            ));
        }
    }
    if !report.errors.is_empty() {
        println!();
        output.heading("Access and I/O issues");
        for issue in report.errors.iter().take(20) {
            let label = if issue.permission_denied {
                "permission"
            } else {
                "error"
            };
            println!("  {label}: {} — {}", issue.path, issue.message);
        }
    }
    if !report.warnings.is_empty() {
        println!();
        for warning in &report.warnings {
            output.warn(&format!("warning: {warning}"));
        }
    }
    println!();
    println!("{}", output.muted(&report.apfs_note));
    println!(
        "{}",
        output.muted(
            "Run `purge clean --dry-run` for a safe preview. Quarantine moves do not free space until emptied."
        )
    );
}
