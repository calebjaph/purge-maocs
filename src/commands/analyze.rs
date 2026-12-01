use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::collections::HashMap;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressStyle};
use serde::Serialize;

use crate::Context;
use crate::cli::AnalyzeArgs;
use crate::engine::scanner::{self, EntryKind, WalkEvent, WalkOptions};
use crate::error::{PurgeError, Result};
use crate::util::bytes::format_bytes;
use crate::util::output::{Table, terminal_width};
use crate::util::path::{display, path_serde};
use crate::util::time::{format_duration, system_time_to_rfc3339};

type TopFileEntry = (u64, PathBuf, u64, Option<std::time::SystemTime>);

#[derive(Debug, Clone, Serialize)]
struct TopFile {
    #[serde(with = "path_serde")]
    path: PathBuf,
    logical_size: u64,
    allocated_size: u64,
    modified: String,
}

#[derive(Debug, Clone, Serialize)]
struct TopDirectory {
    #[serde(with = "path_serde")]
    path: PathBuf,
    allocated_size: u64,
    logical_size: u64,
    entries: u64,
}

#[derive(Debug, Clone, Serialize)]
struct AnalyzeReport {
    schema_version: u32,
    generated_at: String,
    root: String,
    duration_ms: u64,
    files: u64,
    directories: u64,
    symlinks: u64,
    logical_bytes: u64,
    allocated_bytes: u64,
    hardlink_duplicates: u64,
    sparse_files: u64,
    errors: Vec<String>,
    top_files: Vec<TopFile>,
    top_directories: Vec<TopDirectory>,
}

pub fn run(context: &Context, args: AnalyzeArgs) -> Result<u8> {
    let root = args.path.unwrap_or_else(|| context.paths.home.clone());
    let root = crate::util::path::expand_path_in(&root, &context.paths.home)?;
    let metadata =
        std::fs::symlink_metadata(&root).map_err(|error| PurgeError::io(&root, error))?;
    if metadata.file_type().is_symlink() {
        return Err(PurgeError::Safety(format!(
            "refusing to follow symlink root: {}",
            root.display()
        )));
    }
    if !metadata.is_dir() && !metadata.is_file() {
        return Err(PurgeError::InvalidInput(format!(
            "not a regular file or directory: {}",
            root.display()
        )));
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
    let started = Instant::now();
    let mut top_files: BinaryHeap<Reverse<TopFileEntry>> = BinaryHeap::new();
    let mut directories: HashMap<PathBuf, (u64, u64, u64)> = HashMap::new();
    let mut errors = Vec::new();
    let cancel = crate::cancel_token();
    let mut count = 0_u64;
    let options = WalkOptions {
        threads: context.profile.threads(context.config.scanner.max_threads),
        queue_capacity: context.profile.queue_capacity(),
        include_hidden: true,
        skip_external_volumes: true,
        refuse_virtual_roots: false,
        ..WalkOptions::default()
    };
    let stats = scanner::walk(
        std::slice::from_ref(&root),
        &options,
        &cancel,
        |event| match event {
            WalkEvent::Entry(entry) => {
                count += 1;
                if count.is_multiple_of(128) {
                    progress.set_message(format!("{count} entries · {}", display(&entry.path)));
                }
                if let Ok(relative) = entry.path.strip_prefix(&root)
                    && let Some(component) = relative.components().next()
                    && let std::path::Component::Normal(first) = component
                {
                    let key = root.join(first);
                    let aggregate = directories.entry(key).or_insert((0, 0, 0));
                    if !entry.duplicate_hardlink && entry.kind != EntryKind::Symlink {
                        aggregate.0 = aggregate.0.saturating_add(entry.identity.allocated_size);
                        aggregate.1 = aggregate.1.saturating_add(entry.identity.size);
                    }
                    aggregate.2 += 1;
                }
                if entry.kind == EntryKind::File && !entry.duplicate_hardlink {
                    let record = (
                        entry.identity.allocated_size,
                        entry.path.clone(),
                        entry.identity.size,
                        entry.modified,
                    );
                    if top_files.len() < args.top {
                        top_files.push(Reverse(record));
                    } else if let Some(Reverse(minimum)) = top_files.peek()
                        && record.0 > minimum.0
                    {
                        top_files.pop();
                        top_files.push(Reverse(record));
                    }
                }
            }
            WalkEvent::Error(error) => {
                if errors.len() < 100 {
                    errors.push(format!("{}: {}", error.path.display(), error.message));
                }
            }
            WalkEvent::Skipped(_) => {}
        },
    );
    progress.finish_and_clear();
    let mut top_file_list: Vec<TopFile> = top_files
        .into_iter()
        .map(|Reverse((allocated, path, logical, modified))| TopFile {
            path,
            logical_size: logical,
            allocated_size: allocated,
            modified: modified.map_or_else(|| "unknown".into(), system_time_to_rfc3339),
        })
        .collect();
    top_file_list.sort_by_key(|left| std::cmp::Reverse(left.allocated_size));
    let mut top_directories: Vec<TopDirectory> = directories
        .into_iter()
        .map(|(path, (allocated, logical, entries))| TopDirectory {
            path,
            allocated_size: allocated,
            logical_size: logical,
            entries,
        })
        .collect();
    top_directories.sort_by_key(|left| std::cmp::Reverse(left.allocated_size));
    top_directories.truncate(args.top);
    let report = AnalyzeReport {
        schema_version: 1,
        generated_at: crate::util::time::now_rfc3339(),
        root: display(&root),
        duration_ms: started.elapsed().as_millis() as u64,
        files: stats.files_seen,
        directories: stats.directories_seen,
        symlinks: stats.symlinks_seen,
        logical_bytes: stats.logical_bytes,
        allocated_bytes: stats.allocated_bytes,
        hardlink_duplicates: stats.hardlink_duplicates,
        sparse_files: stats.sparse_files,
        errors,
        top_files: top_file_list,
        top_directories,
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|error| PurgeError::Message(error.to_string()))?
        );
    } else if !context.output.quiet {
        print_analyze(context, &report);
    }
    Ok(if cancel.is_cancelled() {
        crate::error::exit::CANCELLED
    } else {
        0
    })
}

fn print_analyze(context: &Context, report: &AnalyzeReport) {
    let output = &context.output;
    println!();
    output.heading("PURGE  /  STORAGE ANALYZE");
    println!(
        "{}  ·  {} files  ·  {} directories  ·  {}",
        report.root,
        report.files,
        report.directories,
        format_duration(Duration::from_millis(report.duration_ms))
    );
    println!(
        "logical {}  ·  allocated {}  ·  hardlink duplicates {}  ·  sparse files {}  ·  errors {}",
        format_bytes(report.logical_bytes),
        format_bytes(report.allocated_bytes),
        report.hardlink_duplicates,
        report.sparse_files,
        report.errors.len()
    );
    println!();
    output.heading("Top directories (immediate children)");
    let mut table = Table::new(&["SIZE", "ENTRIES", "PATH"]);
    for directory in &report.top_directories {
        table.push(vec![
            format_bytes(directory.allocated_size),
            directory.entries.to_string(),
            display(&directory.path),
        ]);
    }
    table.print(terminal_width().min(150));
    println!();
    output.heading("Top files");
    let mut table = Table::new(&["SIZE", "LOGICAL", "MODIFIED", "PATH"]);
    for file in &report.top_files {
        table.push(vec![
            format_bytes(file.allocated_size),
            format_bytes(file.logical_size),
            crate::util::time::format_local_rfc3339(&file.modified),
            display(&file.path),
        ]);
    }
    table.print(terminal_width().min(150));
    if !report.errors.is_empty() {
        println!();
        output.heading("Errors");
        for error in report.errors.iter().take(20) {
            println!("  {error}");
        }
    }
    println!();
    println!(
        "{}",
        output.muted("Allocated size is not the same as the space a deletion will free on APFS.")
    );
}
