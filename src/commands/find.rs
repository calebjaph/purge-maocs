use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressStyle};
use serde::Serialize;

use crate::Context;
use crate::cli::{FindArgs, FindCommand};
use crate::engine::scanner::{self, EntryKind, WalkEvent, WalkOptions};
use crate::engine::{self, ScanRequest};
use crate::error::{PurgeError, Result};
use crate::model::CleanTarget;
use crate::util::bytes::format_bytes;
use crate::util::output::{Table, terminal_width};
use crate::util::path::{display, path_serde};
use crate::util::time::{age_days, format_duration, format_local_rfc3339, system_time_to_rfc3339};

type LargeHeapEntry = (u64, PathBuf, u64, Option<std::time::SystemTime>);
type StaleHeapEntry = (u64, PathBuf, u64, std::time::SystemTime);

pub fn run(context: &Context, args: FindArgs) -> Result<u8> {
    match args.command {
        FindCommand::Large {
            min_size,
            path,
            limit,
            json,
        } => find_large(context, min_size, path, limit, json),
        FindCommand::Duplicates {
            path,
            min_size,
            max_files,
            json,
        } => find_duplicates(context, path, min_size, max_files, json),
        FindCommand::Orphaned { limit, json } => find_orphaned(context, limit, json),
        FindCommand::Incomplete { days, path, json } => find_incomplete(context, days, path, json),
        FindCommand::Stale {
            days,
            path,
            min_size,
            limit,
            json,
        } => find_stale(context, days, min_size, path, limit, json),
        FindCommand::Projects { path, depth, json } => find_projects(context, path, depth, json),
    }
}

#[derive(Serialize)]
struct LargeReport {
    schema_version: u32,
    generated_at: String,
    root: String,
    min_size: u64,
    duration_ms: u64,
    files_scanned: u64,
    matches: Vec<LargeFile>,
    errors: Vec<String>,
}

#[derive(Serialize)]
struct LargeFile {
    #[serde(with = "path_serde")]
    path: PathBuf,
    logical_size: u64,
    allocated_size: u64,
    modified: String,
}

fn find_large(
    context: &Context,
    min_size: u64,
    path: Option<PathBuf>,
    limit: usize,
    json: bool,
) -> Result<u8> {
    let root = validated_root(context, path)?;
    let progress = progress_bar(json || context.output.quiet);
    let started = Instant::now();
    let mut heap: BinaryHeap<Reverse<LargeHeapEntry>> = BinaryHeap::new();
    let mut scanned = 0_u64;
    let mut errors = Vec::new();
    let cancel = crate::cancel_token();
    let options = walk_options(context, None);
    scanner::walk(
        std::slice::from_ref(&root),
        &options,
        &cancel,
        |event| match event {
            WalkEvent::Entry(entry) => {
                if entry.kind != EntryKind::File || entry.duplicate_hardlink {
                    return;
                }
                scanned += 1;
                if entry.identity.size < min_size {
                    return;
                }
                progress.set_message(format!(
                    "{} · {}",
                    format_bytes(entry.identity.size),
                    display(&entry.path)
                ));
                let record = (
                    entry.identity.allocated_size,
                    entry.path.clone(),
                    entry.identity.size,
                    entry.modified,
                );
                if heap.len() < limit {
                    heap.push(Reverse(record));
                } else if let Some(Reverse(minimum)) = heap.peek()
                    && record.0 > minimum.0
                {
                    heap.pop();
                    heap.push(Reverse(record));
                }
            }
            WalkEvent::Error(error) => {
                if errors.len() < 50 {
                    errors.push(format!("{}: {}", error.path.display(), error.message));
                }
            }
            WalkEvent::Skipped(_) => {}
        },
    );
    progress.finish_and_clear();
    let mut matches: Vec<LargeFile> = heap
        .into_iter()
        .map(|Reverse((allocated, path, logical, modified))| LargeFile {
            path,
            logical_size: logical,
            allocated_size: allocated,
            modified: modified.map_or_else(|| "unknown".into(), system_time_to_rfc3339),
        })
        .collect();
    matches.sort_by_key(|left| std::cmp::Reverse(left.allocated_size));
    let report = LargeReport {
        schema_version: 1,
        generated_at: crate::util::time::now_rfc3339(),
        root: display(&root),
        min_size,
        duration_ms: started.elapsed().as_millis() as u64,
        files_scanned: scanned,
        matches,
        errors,
    };
    if json {
        print_json(&report)?;
    } else if !context.output.quiet {
        println!();
        context.output.heading("PURGE  /  LARGE FILES");
        println!(
            "{} · minimum {} · {} files scanned · {}",
            report.root,
            format_bytes(report.min_size),
            report.files_scanned,
            format_duration(Duration::from_millis(report.duration_ms))
        );
        let mut table = Table::new(&["SIZE", "LOGICAL", "MODIFIED", "PATH"]);
        for file in &report.matches {
            table.push(vec![
                format_bytes(file.allocated_size),
                format_bytes(file.logical_size),
                format_local_rfc3339(&file.modified),
                display(&file.path),
            ]);
        }
        table.print(terminal_width().min(150));
        println!();
        println!(
            "{}",
            context.output.muted(
                "Read-only inventory. Large files are not cleanup candidates; review before acting."
            )
        );
    }
    Ok(if cancel.is_cancelled() {
        crate::error::exit::CANCELLED
    } else {
        0
    })
}

#[derive(Serialize)]
struct StaleReport {
    schema_version: u32,
    generated_at: String,
    root: String,
    days: u64,
    min_size: u64,
    duration_ms: u64,
    files_scanned: u64,
    matches: Vec<StaleFile>,
    errors: Vec<String>,
}

#[derive(Serialize)]
struct StaleFile {
    #[serde(with = "path_serde")]
    path: PathBuf,
    logical_size: u64,
    allocated_size: u64,
    modified: String,
    age_days: u64,
}

#[derive(Serialize)]
struct IncompleteReport {
    schema_version: u32,
    generated_at: String,
    root: String,
    days: u64,
    findings: Vec<crate::modules::downloads::DownloadFinding>,
}

fn find_incomplete(context: &Context, days: u64, path: Option<PathBuf>, json: bool) -> Result<u8> {
    let root = match path {
        Some(path) => crate::util::path::expand_path_in(&path, &context.paths.home)?,
        None => context.paths.home.join("Downloads"),
    };
    let findings = crate::modules::downloads::find(&root, days);
    let report = IncompleteReport {
        schema_version: 1,
        generated_at: crate::util::time::now_rfc3339(),
        root: display(&root),
        days,
        findings,
    };
    if json {
        print_json(&report)?;
    } else if !context.output.quiet {
        println!();
        context.output.heading("PURGE  /  INCOMPLETE DOWNLOADS");
        println!(
            "{} · older than {} days · {} finding(s)",
            report.root,
            report.days,
            report.findings.len()
        );
        let mut table = Table::new(&["KIND", "SIZE", "AGE", "PATH"]);
        for finding in &report.findings {
            let kind = match finding.kind {
                crate::modules::downloads::DownloadKind::Incomplete => "incomplete",
                crate::modules::downloads::DownloadKind::Installer => "installer",
            };
            table.push(vec![
                kind.to_string(),
                format_bytes(finding.size),
                format!("{}d", finding.age_days),
                display(&finding.path),
            ]);
        }
        table.print(terminal_width().min(150));
        println!();
        println!(
            "{}",
            context.output.muted(
                "Read-only. Downloads is a protected personal-data location; Purge never cleans it automatically."
            )
        );
    }
    Ok(0)
}

fn find_stale(
    context: &Context,
    days: u64,
    min_size: u64,
    path: Option<PathBuf>,
    limit: usize,
    json: bool,
) -> Result<u8> {
    let root = validated_root(context, path)?;
    let progress = progress_bar(json || context.output.quiet);
    let started = Instant::now();
    let mut heap: BinaryHeap<Reverse<StaleHeapEntry>> = BinaryHeap::new();
    let mut scanned = 0_u64;
    let mut errors = Vec::new();
    let cancel = crate::cancel_token();
    let options = walk_options(context, None);
    scanner::walk(
        std::slice::from_ref(&root),
        &options,
        &cancel,
        |event| match event {
            WalkEvent::Entry(entry) => {
                if entry.kind != EntryKind::File || entry.duplicate_hardlink {
                    return;
                }
                scanned += 1;
                let Some(modified) = entry.modified else {
                    return;
                };
                if entry.identity.size < min_size || age_days(modified) < days {
                    return;
                }
                progress.set_message(display(&entry.path));
                let record = (
                    entry.identity.allocated_size,
                    entry.path.clone(),
                    entry.identity.size,
                    modified,
                );
                if heap.len() < limit {
                    heap.push(Reverse(record));
                } else if let Some(Reverse(minimum)) = heap.peek()
                    && record.0 > minimum.0
                {
                    heap.pop();
                    heap.push(Reverse(record));
                }
            }
            WalkEvent::Error(error) => {
                if errors.len() < 50 {
                    errors.push(format!("{}: {}", error.path.display(), error.message));
                }
            }
            WalkEvent::Skipped(_) => {}
        },
    );
    progress.finish_and_clear();
    let mut matches: Vec<StaleFile> = heap
        .into_iter()
        .map(|Reverse((allocated, path, logical, modified))| StaleFile {
            path,
            logical_size: logical,
            allocated_size: allocated,
            modified: system_time_to_rfc3339(modified),
            age_days: age_days(modified),
        })
        .collect();
    matches.sort_by_key(|left| std::cmp::Reverse(left.allocated_size));
    let report = StaleReport {
        schema_version: 1,
        generated_at: crate::util::time::now_rfc3339(),
        root: display(&root),
        days,
        min_size,
        duration_ms: started.elapsed().as_millis() as u64,
        files_scanned: scanned,
        matches,
        errors,
    };
    if json {
        print_json(&report)?;
    } else if !context.output.quiet {
        println!();
        context.output.heading("PURGE  /  STALE FILES");
        println!(
            "{} · older than {} days · {} files scanned · {}",
            report.root,
            report.days,
            report.files_scanned,
            format_duration(Duration::from_millis(report.duration_ms))
        );
        let mut table = Table::new(&["SIZE", "AGE", "MODIFIED", "PATH"]);
        for file in &report.matches {
            table.push(vec![
                format_bytes(file.allocated_size),
                format!("{}d", file.age_days),
                format_local_rfc3339(&file.modified),
                display(&file.path),
            ]);
        }
        table.print(terminal_width().min(150));
        println!();
        println!(
            "{}",
            context
                .output
                .muted("Age alone is not evidence of junk. Purge never auto-cleans stale files.")
        );
    }
    Ok(if cancel.is_cancelled() {
        crate::error::exit::CANCELLED
    } else {
        0
    })
}

fn find_duplicates(
    context: &Context,
    path: Option<PathBuf>,
    min_size: u64,
    max_files: usize,
    json: bool,
) -> Result<u8> {
    let root = validated_root(context, path)?;
    if !json && !context.output.quiet {
        context
            .output
            .info("Scanning metadata, then hashing same-size candidates with BLAKE3…");
    }
    let options = crate::modules::duplicates::DuplicateOptions {
        min_size,
        max_files,
        threads: context.profile.threads(context.config.scanner.max_threads),
    };
    let report = crate::modules::duplicates::find(
        &[root],
        &context.paths.home,
        &options,
        &crate::cancel_token(),
    );
    if json {
        print_json(&report)?;
    } else if !context.output.quiet {
        println!();
        context.output.heading("PURGE  /  DUPLICATES");
        println!(
            "{} groups · {} candidate inodes · {} hardlink paths deduplicated · {}",
            report.groups.len(),
            report.candidate_inodes,
            report.hardlink_paths_deduplicated,
            format_duration(Duration::from_millis(report.duration_ms))
        );
        let reclaiming: u64 = report
            .groups
            .iter()
            .map(|group| group.reclaimable_logical_bytes)
            .sum();
        println!(
            "potential logical duplication: {}",
            format_bytes(reclaiming)
        );
        for group in report.groups.iter().take(50) {
            println!();
            println!(
                "{} × {} · {}",
                group.copies,
                format_bytes(group.logical_size),
                &group.hash[..16.min(group.hash.len())]
            );
            for path in &group.paths {
                println!(
                    "  {}  {}",
                    format_bytes(path.allocated_size),
                    display(&path.path)
                );
                for hardlink in &path.hardlinks {
                    println!("    hardlink: {}", display(hardlink));
                }
            }
        }
        if report.groups.len() > 50 {
            println!("… {} more group(s)", report.groups.len() - 50);
        }
        for warning in &report.warnings {
            context.output.warn(warning);
        }
        for error in report.errors.iter().take(10) {
            context.output.warn(error);
        }
    }
    Ok(
        if report
            .errors
            .iter()
            .any(|error| error.contains("cancelled"))
        {
            crate::error::exit::CANCELLED
        } else {
            0
        },
    )
}

fn find_orphaned(context: &Context, limit: usize, json: bool) -> Result<u8> {
    let cancel = crate::cancel_token();
    let mut progress_callback = |_entry: &crate::engine::scanner::WalkEntry| {};
    let mut request = ScanRequest {
        paths: &context.paths,
        config: &context.config,
        targets: vec![CleanTarget::Leftovers],
        deep: false,
        profile: context.profile,
        cancel: cancel.clone(),
        progress: &mut progress_callback,
    };
    let scan = engine::run(&mut request)?;
    let mut candidates = scan.report.candidates;
    candidates.sort_by_key(|left| std::cmp::Reverse(left.allocated_size));
    candidates.truncate(limit);
    if json {
        print_json(&candidates)?;
    } else if !context.output.quiet {
        println!();
        context.output.heading("PURGE  /  APPLICATION LEFTOVERS");
        println!(
            "{} candidate(s). REVIEW only; no item is auto-cleanable.",
            candidates.len()
        );
        let mut table = Table::new(&["SIZE", "CONF", "IDENTIFIER", "PATH"]);
        for candidate in &candidates {
            table.push(vec![
                format_bytes(candidate.allocated_size),
                format!("{}%", candidate.confidence),
                candidate
                    .path
                    .file_name()
                    .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
                candidate.display_path(),
            ]);
        }
        table.print(terminal_width().min(150));
        for candidate in candidates.iter().take(10) {
            println!();
            println!("{}", context.output.strong(&candidate.display_path()));
            for evidence in &candidate.evidence {
                println!("  · {evidence}");
            }
        }
    }
    Ok(0)
}

#[derive(Debug, Clone, Serialize)]
struct ProjectFinding {
    #[serde(with = "path_serde")]
    path: PathBuf,
    kinds: Vec<String>,
    markers: Vec<String>,
    git: bool,
    artifacts: Vec<String>,
    modified: String,
}

#[derive(Serialize)]
struct ProjectsReport {
    schema_version: u32,
    generated_at: String,
    roots: Vec<String>,
    projects: Vec<ProjectFinding>,
    errors: Vec<String>,
}

fn find_projects(context: &Context, path: Option<PathBuf>, depth: usize, json: bool) -> Result<u8> {
    let roots = if let Some(path) = path {
        vec![validated_root(context, Some(path))?]
    } else {
        context.config.developer_roots(&context.paths.home)
    };
    if roots.is_empty() {
        return Err(PurgeError::InvalidInput(
            "no developer roots found; pass --path or configure modules.developer_roots".into(),
        ));
    }
    let mut excluded = vec![
        std::ffi::OsString::from(".git"),
        std::ffi::OsString::from("node_modules"),
        std::ffi::OsString::from("target"),
        std::ffi::OsString::from(".venv"),
        std::ffi::OsString::from("venv"),
        std::ffi::OsString::from("build"),
        std::ffi::OsString::from("dist"),
        std::ffi::OsString::from("Pods"),
        std::ffi::OsString::from(".next"),
        std::ffi::OsString::from(".turbo"),
        std::ffi::OsString::from(".gradle"),
        std::ffi::OsString::from(".dart_tool"),
    ];
    excluded.extend(WalkOptions::default().excluded_dir_names);
    let options = WalkOptions {
        threads: context.profile.threads(context.config.scanner.max_threads),
        queue_capacity: context.profile.queue_capacity(),
        max_depth: Some(depth),
        include_hidden: false,
        skip_external_volumes: true,
        excluded_paths: Vec::new(),
        excluded_dir_names: excluded,
        refuse_virtual_roots: true,
    };
    let mut projects: HashMap<PathBuf, ProjectFinding> = HashMap::new();
    let mut errors = Vec::new();
    let progress = progress_bar(json || context.output.quiet);
    scanner::walk(
        &roots,
        &options,
        &crate::cancel_token(),
        |event| match event {
            WalkEvent::Entry(entry) => {
                if entry.kind != EntryKind::Directory {
                    return;
                }
                let detection = detect_project(&entry.path);
                if detection.kinds.is_empty() {
                    return;
                }
                progress.set_message(display(&entry.path));
                let modified = std::fs::symlink_metadata(&entry.path)
                    .ok()
                    .and_then(|metadata| metadata.modified().ok())
                    .map_or_else(|| "unknown".into(), system_time_to_rfc3339);
                projects.insert(
                    entry.path.clone(),
                    ProjectFinding {
                        path: entry.path.clone(),
                        kinds: detection.kinds,
                        markers: detection.markers,
                        git: detection.git,
                        artifacts: detection.artifacts,
                        modified,
                    },
                );
            }
            WalkEvent::Error(error) => {
                if errors.len() < 50 {
                    errors.push(format!("{}: {}", error.path.display(), error.message));
                }
            }
            WalkEvent::Skipped(_) => {}
        },
    );
    progress.finish_and_clear();
    let mut projects: Vec<ProjectFinding> = projects.into_values().collect();
    projects.sort_by(|left, right| left.path.cmp(&right.path));
    let report = ProjectsReport {
        schema_version: 1,
        generated_at: crate::util::time::now_rfc3339(),
        roots: roots.iter().map(|root| display(root)).collect(),
        projects,
        errors,
    };
    if json {
        print_json(&report)?;
    } else if !context.output.quiet {
        println!();
        context.output.heading("PURGE  /  PROJECTS");
        println!(
            "{} project(s) under {} root(s)",
            report.projects.len(),
            report.roots.len()
        );
        let mut table = Table::new(&["KINDS", "ARTIFACTS", "PATH"]);
        for project in &report.projects {
            table.push(vec![
                project.kinds.join(", "),
                project.artifacts.join(", "),
                display(&project.path),
            ]);
        }
        table.print(terminal_width().min(150));
    }
    Ok(0)
}

struct ProjectDetection {
    kinds: Vec<String>,
    markers: Vec<String>,
    git: bool,
    artifacts: Vec<String>,
}

fn detect_project(path: &Path) -> ProjectDetection {
    let markers = [
        ("Cargo.toml", "Rust"),
        ("package.json", "Node"),
        ("pyproject.toml", "Python"),
        ("setup.py", "Python"),
        ("requirements.txt", "Python"),
        ("go.mod", "Go"),
        ("Gemfile", "Ruby"),
        ("composer.json", "PHP"),
        ("build.gradle", "Gradle"),
        ("build.gradle.kts", "Gradle"),
        ("settings.gradle", "Gradle"),
        ("settings.gradle.kts", "Gradle"),
        ("pom.xml", "Maven"),
        ("pubspec.yaml", "Flutter"),
        ("Podfile", "CocoaPods"),
        ("Package.swift", "Swift"),
        ("mix.exs", "Elixir"),
        ("deno.json", "Deno"),
    ];
    let mut kinds = Vec::new();
    let mut found_markers = Vec::new();
    for (marker, kind) in markers {
        if path.join(marker).is_file() {
            found_markers.push(marker.to_string());
            if !kinds.iter().any(|existing| existing == kind) {
                kinds.push(kind.to_string());
            }
        }
    }
    let projects: Vec<&str> = ["project.pbxproj", "contents.xcworkspacedata"]
        .into_iter()
        .filter(|marker| {
            path.join(marker).exists()
                || path
                    .extension()
                    .is_some_and(|ext| ext == "xcodeproj" || ext == "xcworkspace")
        })
        .collect();
    if !projects.is_empty() {
        kinds.push("Xcode".into());
    }
    let git = path.join(".git").exists();
    let artifacts = [
        "node_modules",
        "target",
        ".venv",
        "venv",
        "build",
        "dist",
        "Pods",
        ".next",
        ".gradle",
        ".dart_tool",
    ]
    .into_iter()
    .filter(|artifact| path.join(artifact).exists())
    .map(ToString::to_string)
    .collect();
    ProjectDetection {
        kinds,
        markers: found_markers,
        git,
        artifacts,
    }
}

fn validated_root(context: &Context, path: Option<PathBuf>) -> Result<PathBuf> {
    let root = path.unwrap_or_else(|| context.paths.home.clone());
    let root = crate::util::path::expand_path_in(&root, &context.paths.home)?;
    let metadata =
        std::fs::symlink_metadata(&root).map_err(|error| PurgeError::io(&root, error))?;
    if metadata.file_type().is_symlink() {
        return Err(PurgeError::Safety(format!(
            "refusing to follow symlink root: {}",
            root.display()
        )));
    }
    Ok(root)
}

fn walk_options(context: &Context, max_depth: Option<usize>) -> WalkOptions {
    WalkOptions {
        threads: context.profile.threads(context.config.scanner.max_threads),
        queue_capacity: context.profile.queue_capacity(),
        max_depth,
        include_hidden: true,
        skip_external_volumes: true,
        refuse_virtual_roots: false,
        ..WalkOptions::default()
    }
}

fn progress_bar(hidden: bool) -> ProgressBar {
    let progress = ProgressBar::new_spinner();
    if hidden || !std::io::stderr().is_terminal() {
        progress.set_draw_target(indicatif::ProgressDrawTarget::hidden());
    } else {
        progress.set_style(
            ProgressStyle::with_template("{spinner:.green} {msg}")
                .unwrap_or_else(|_| ProgressStyle::default_spinner()),
        );
        progress.enable_steady_tick(Duration::from_millis(120));
    }
    progress
}

fn print_json(value: &impl Serialize) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(value)
            .map_err(|error| PurgeError::Message(error.to_string()))?
    );
    Ok(())
}
