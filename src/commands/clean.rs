use std::io::IsTerminal;
use std::time::Duration;

use indicatif::{ProgressBar, ProgressStyle};
use serde::Serialize;

use crate::Context;
use crate::cli::CleanArgs;
use crate::engine::classifier::Candidate;
use crate::engine::cleaner::{self, CleanOptions, CleanOutcome};
use crate::engine::{self, ScanRequest};
use crate::error::{PurgeError, Result};
use crate::model::{CleanTarget, RiskLevel};
use crate::safety::policy::SafetyPolicy;
use crate::storage::OperationLock;
use crate::storage::history::{History, OperationStatus, OperationTotals};
use crate::util::bytes::format_bytes;
use crate::util::output::{Table, confirm_destructive, terminal_width};

#[derive(Serialize)]
struct CleanPlan {
    generated_at: String,
    target: String,
    deep: bool,
    dry_run: bool,
    permanent: bool,
    quarantine_enabled: bool,
    selected: usize,
    logical_bytes: u64,
    allocated_bytes: u64,
    candidates: Vec<Candidate>,
    caveats: Vec<String>,
}

#[derive(Serialize)]
struct CleanResponse<'a> {
    plan: &'a CleanPlan,
    outcome: &'a CleanOutcome,
}

pub fn run(context: &Context, args: CleanArgs) -> Result<u8> {
    if context.config_error.is_some() {
        return Err(PurgeError::Config(
            context.config_error.clone().unwrap_or_default(),
        ));
    }
    let target = args.target.unwrap_or(CleanTarget::All);
    if !args.dry_run {
        crate::platform::macos::permissions::require_not_root()?;
    }
    if args.json && !args.dry_run && !args.yes {
        return Err(PurgeError::Safety(
            "--json cleanup requires --yes after reviewing `purge clean --dry-run --json`".into(),
        ));
    }
    if target == CleanTarget::Homebrew {
        return clean_homebrew(context, &args);
    }
    if target == CleanTarget::Docker {
        return clean_docker(context, &args);
    }
    if !args.dry_run && !args.permanent && !context.config.quarantine.enabled {
        return Err(PurgeError::Safety(
            "quarantine is disabled; enable it or pass --permanent after reviewing the plan".into(),
        ));
    }

    let progress = spinner(
        args.json || context.output.quiet,
        "Scanning cleanup targets…",
    );
    let cancel = crate::cancel_token();
    let mut progress_callback = |_entry: &crate::engine::scanner::WalkEntry| {};
    let mut request = ScanRequest {
        paths: &context.paths,
        config: &context.config,
        targets: vec![target],
        deep: args.deep,
        profile: context.profile,
        cancel: cancel.clone(),
        progress: &mut progress_callback,
    };
    let scan = engine::run(&mut request)?;
    progress.finish_and_clear();
    let report = scan.report;
    if !args.dry_run {
        crate::commands::common::save_last_scan(&context.paths, &report)?;
    }
    let mut candidates = engine::candidates_for_target(&report.candidates, target, args.deep);
    if args.safe {
        candidates.retain(|candidate| candidate.risk_level == RiskLevel::Safe);
    }
    let total_logical: u64 = candidates
        .iter()
        .map(|candidate| candidate.logical_size)
        .sum();
    let total_allocated: u64 = candidates
        .iter()
        .map(|candidate| candidate.allocated_size)
        .sum();
    let plan = CleanPlan {
        generated_at: report.generated_at.clone(),
        target: target.to_string(),
        deep: args.deep,
        dry_run: args.dry_run,
        permanent: args.permanent,
        quarantine_enabled: context.config.quarantine.enabled,
        selected: candidates.len(),
        logical_bytes: total_logical,
        allocated_bytes: total_allocated,
        candidates: candidates.clone(),
        caveats: vec![
            "Logical size is not the same as recoverable APFS space.".into(),
            "Quarantine moves do not free space until `purge quarantine --empty`.".into(),
            "Open files and changed identities are skipped during execution.".into(),
        ],
    };
    if args.json {
        if args.dry_run {
            print_json(&plan)?;
            return Ok(0);
        }
    } else {
        print_plan(context, &plan);
        if target == CleanTarget::Xcode {
            let simulator = crate::modules::xcode::simulator_info();
            println!();
            if simulator.available {
                println!(
                    "Simulators: {} available · {} unavailable · {} runtime(s)",
                    simulator.available_devices,
                    simulator.unavailable_devices,
                    simulator.runtimes.len()
                );
                if simulator.unavailable_devices > 0 {
                    println!(
                        "{}",
                        context.output.muted(
                            "Unavailable simulators require an explicit `xcrun simctl delete unavailable`; Purge does not delete simulator internals."
                        )
                    );
                }
            } else if let Some(note) = &simulator.note {
                context.output.warn(note);
            }
        }
    }
    if candidates.is_empty() {
        if !args.json {
            if report.summary.high_items > 0 {
                context.output.warn(&format!(
                    "No cleanable candidates matched. {} HIGH item(s) ({} allocated) require quitting the related app or manual review.",
                    report.summary.high_items,
                    format_bytes(report.summary.high_allocated_bytes)
                ));
            } else if report.summary.review_items > 0 && !args.deep {
                context.output.warn(
                    "No SAFE candidates matched. REVIEW items exist; inspect them with --dry-run --deep.",
                );
            } else {
                context.output.info("Nothing to clean for this target.");
            }
            return Ok(0);
        }
        let outcome = CleanOutcome::default();
        print_json(&CleanResponse {
            plan: &plan,
            outcome: &outcome,
        })?;
        return Ok(0);
    }
    if args.dry_run {
        return Ok(0);
    }
    if args.interactive {
        let selected = crate::tui::select_candidates(context, &candidates, args.deep)?;
        if selected.is_empty() {
            context.output.info("No candidates selected.");
            return Ok(0);
        }
        candidates = selected;
    }
    let selected_allocated: u64 = candidates
        .iter()
        .map(|candidate| candidate.allocated_size)
        .sum();
    if !args.yes {
        let action = if args.permanent {
            "PERMANENTLY DELETE"
        } else {
            "MOVE TO QUARANTINE"
        };
        let question = format!(
            "{action} {} item(s), {} allocated?",
            candidates.len(),
            format_bytes(selected_allocated)
        );
        if !confirm_destructive(&question)? {
            context.output.info("Cancelled. Nothing changed.");
            return Ok(130);
        }
    }
    let policy = SafetyPolicy::new(context.paths.home.clone(), &context.config);
    let progress = spinner(
        args.json || context.output.quiet,
        "Cleaning selected items…",
    );
    let mut clean_progress = |update: &cleaner::CleanProgress| {
        progress.set_message(format!(
            "{}/{} {}",
            update.index,
            update.total,
            crate::util::path::truncate_middle(&update.path, 70)
        ));
    };
    let outcome = cleaner::execute(
        &context.paths,
        &context.config,
        &policy,
        &candidates,
        &scan.allowed_roots,
        &CleanOptions {
            dry_run: false,
            permanent: args.permanent,
            deep: args.deep,
            target_label: Some(target.to_string()),
        },
        &cancel,
        &mut clean_progress,
    )?;
    progress.finish_and_clear();
    if args.json {
        print_json(&CleanResponse {
            plan: &plan,
            outcome: &outcome,
        })?;
    } else {
        print_outcome(context, &outcome);
    }
    Ok(exit_for_outcome(&outcome))
}

fn print_json(value: &impl Serialize) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(value)
            .map_err(|error| PurgeError::Message(error.to_string()))?
    );
    Ok(())
}

fn spinner(hidden: bool, message: &str) -> ProgressBar {
    let progress = ProgressBar::new_spinner();
    if hidden || !std::io::stderr().is_terminal() {
        progress.set_draw_target(indicatif::ProgressDrawTarget::hidden());
    } else {
        progress.set_style(
            ProgressStyle::with_template("{spinner:.green} {msg}")
                .unwrap_or_else(|_| ProgressStyle::default_spinner()),
        );
        progress.set_message(message.to_string());
        progress.enable_steady_tick(Duration::from_millis(120));
    }
    progress
}

fn print_plan(context: &Context, plan: &CleanPlan) {
    let output = &context.output;
    println!();
    output.heading(&format!(
        "PURGE  /  CLEAN PLAN  /  {}",
        plan.target.to_uppercase()
    ));
    println!(
        "{} item(s)  ·  logical {}  ·  allocated {}  ·  {}",
        plan.selected,
        format_bytes(plan.logical_bytes),
        format_bytes(plan.allocated_bytes),
        if plan.permanent {
            output.danger("permanent deletion")
        } else {
            output.success("quarantine")
        }
    );
    if plan.deep {
        output.warn(
            "Deep mode includes REVIEW items. Confirm that applications and projects are inactive.",
        );
    }
    if plan.candidates.is_empty() {
        output.info("No candidates match this plan.");
    } else {
        println!();
        let mut table = Table::new(&["RISK", "SIZE", "CONF", "MODULE", "PATH"]);
        for candidate in plan.candidates.iter().take(100) {
            table.push(vec![
                candidate.risk_level.label().to_string(),
                format_bytes(candidate.allocated_size),
                format!("{}%", candidate.confidence),
                candidate.module.clone(),
                candidate.display_path(),
            ]);
        }
        table.print(terminal_width().min(150));
        if plan.candidates.len() > 100 {
            output.info(&format!(
                "… and {} more candidate(s); the full set is used for execution.",
                plan.candidates.len() - 100
            ));
        }
    }
    println!();
    for caveat in &plan.caveats {
        println!("{}", output.muted(caveat));
    }
    if !plan.permanent && plan.selected > 0 {
        println!(
            "{}",
            output.warning(
                "Quarantine items consume the same volume until permanent removal. Space freed now: 0 B."
            )
        );
    }
}

fn print_outcome(context: &Context, outcome: &CleanOutcome) {
    let output = &context.output;
    println!();
    output.heading("PURGE  /  CLEAN RESULT");
    println!(
        "cleaned {}  ·  quarantined {}  ·  deleted {}  ·  skipped {}  ·  failed {}",
        outcome.cleaned,
        outcome.quarantined,
        outcome.permanently_deleted,
        outcome.skipped,
        outcome.failed
    );
    println!(
        "logical {}  ·  allocated {}  ·  moved to quarantine {}  ·  freed now {}",
        format_bytes(outcome.logical_bytes),
        format_bytes(outcome.allocated_bytes),
        format_bytes(outcome.quarantined_bytes),
        format_bytes(outcome.freed_bytes)
    );
    for result in outcome.results.iter().filter(|result| {
        !matches!(
            result.status,
            cleaner::CleanItemStatus::Quarantined | cleaner::CleanItemStatus::DryRun
        )
    }) {
        let prefix = match result.status {
            cleaner::CleanItemStatus::Failed => output.danger("failed"),
            cleaner::CleanItemStatus::Skipped => output.warning("skipped"),
            cleaner::CleanItemStatus::PermanentlyDeleted => output.danger("deleted"),
            _ => "ok".to_string(),
        };
        println!("  {prefix}: {} — {}", result.path, result.message);
    }
    if outcome.quarantined > 0 {
        println!();
        println!(
            "{}",
            output.muted(
                "Restore with `purge restore <id>`; free space with `purge quarantine --empty`."
            )
        );
    }
    if outcome.cancelled {
        output.warn("Operation cancelled; the current atomic step was completed.");
    }
}

fn exit_for_outcome(outcome: &CleanOutcome) -> u8 {
    if outcome.cancelled {
        crate::error::exit::CANCELLED
    } else if outcome.failed > 0 || outcome.skipped > 0 {
        crate::error::exit::PARTIAL
    } else {
        0
    }
}

fn clean_homebrew(context: &Context, args: &CleanArgs) -> Result<u8> {
    if !context.config.modules.enable_homebrew {
        return Err(PurgeError::Unavailable(
            "Homebrew module is disabled in configuration".into(),
        ));
    }
    let info = crate::modules::homebrew::detect();
    if !info.available {
        return Err(PurgeError::Unavailable(
            "Homebrew is not installed or not on PATH".into(),
        ));
    }
    if !args.json {
        println!();
        context
            .output
            .heading("PURGE  /  HOMEBREW OFFICIAL CLEANUP");
        if let Some(path) = &info.path {
            println!("homebrew: {}", path.display());
        }
        if let Some(version) = &info.version {
            println!("{version}");
        }
    }
    let preview = crate::modules::homebrew::preview_cleanup()?;
    let unused_preview = crate::modules::homebrew::unused_dependencies_preview().ok();
    if !args.json {
        println!();
        context.output.heading("brew cleanup -n (preview)");
        print!("{}", preview.stdout);
        if !preview.stderr.trim().is_empty() {
            eprintln!("{}", preview.stderr);
        }
        if let Some(unused) = &unused_preview
            && unused.success
            && !unused.stdout.trim().is_empty()
        {
            println!();
            context
                .output
                .heading("brew autoremove -n (read-only dependency preview)");
            print!("{}", unused.stdout);
        }
    }
    if args.dry_run || args.json {
        if args.json {
            print_json(&serde_json::json!({
                "target": "homebrew",
                "dry_run": true,
                "preview": preview.stdout,
                "unused_dependency_preview": unused_preview.as_ref().map(|output| output.stdout.clone()),
                "commands": ["brew cleanup -n", "brew cleanup"],
            }))?;
        }
        return Ok(0);
    }
    if args.permanent {
        context
            .output
            .warn("Homebrew cleanup is already permanent; --permanent did not change the plan.");
    }
    crate::platform::macos::permissions::require_not_root()?;
    if !args.yes
        && !confirm_destructive(
            "Run the official `brew cleanup` and remove old versions/downloads?",
        )?
    {
        context.output.info("Cancelled. Nothing changed.");
        return Ok(130);
    }
    let _lock = OperationLock::acquire(&context.paths.operation_lock_file)?;
    context.paths.ensure_layout()?;
    let history = History::open(&context.paths.db_file)?;
    let _ = history.mark_all_running_interrupted();
    let operation = history.begin_operation("clean", Some("homebrew"), Some("brew cleanup"))?;
    let result = crate::modules::homebrew::run_cleanup();
    let totals = OperationTotals::default();
    match &result {
        Ok(output) if output.success => {
            history.finish_operation(
                operation,
                OperationStatus::Completed,
                &totals,
                None,
                Some(&output.stdout),
            )?;
            if !args.json {
                println!("{}", context.output.success("Homebrew cleanup completed."));
                println!("{}", output.stdout);
            } else {
                print_json(&serde_json::json!({
                    "target": "homebrew",
                    "dry_run": false,
                    "success": true,
                    "output": output.stdout,
                }))?;
            }
            Ok(0)
        }
        Ok(output) => {
            history.finish_operation(
                operation,
                OperationStatus::Failed,
                &totals,
                Some(&output.summary()),
                Some(&output.stdout),
            )?;
            Err(PurgeError::ExternalTool {
                tool: "brew cleanup".into(),
                message: output.summary(),
            })
        }
        Err(error) => {
            history.finish_operation(
                operation,
                OperationStatus::Failed,
                &totals,
                Some(&error.to_string()),
                None,
            )?;
            Err(PurgeError::Message(error.to_string()))
        }
    }
}

fn clean_docker(context: &Context, args: &CleanArgs) -> Result<u8> {
    if !context.config.modules.enable_docker {
        return Err(PurgeError::Unavailable(
            "Docker module is disabled in configuration".into(),
        ));
    }
    let report = crate::modules::docker::inspect();
    if !args.json {
        println!();
        context.output.heading("PURGE  /  DOCKER OFFICIAL CLI");
    }
    if !report.available {
        return Err(PurgeError::Unavailable(
            "Docker CLI is not installed".into(),
        ));
    }
    if let Some(df) = &report.system_df
        && !args.json
    {
        println!("{df}");
    }
    for warning in &report.warnings {
        context.output.warn(warning);
    }
    if !report.daemon_reachable {
        return Err(PurgeError::ExternalTool {
            tool: "docker".into(),
            message: "Docker daemon is not reachable".into(),
        });
    }
    let commands = crate::modules::docker::cleanup_commands(args.deep);
    let rendered: Vec<String> = commands
        .iter()
        .map(|command| format!("docker {}", command.join(" ")))
        .collect();
    if !args.json {
        println!(
            "dangling images: {}  ·  stopped containers: {}  ·  volumes: {}",
            report.dangling_images.len(),
            report.stopped_containers.len(),
            report.volumes.len()
        );
        println!();
        context.output.heading("Planned official commands");
        for command in &rendered {
            println!("  {command}");
        }
    }
    context.output.warn(
        "Volumes are never pruned automatically. `docker system prune -a --volumes` is not used.",
    );
    if args.dry_run || args.json {
        if args.json {
            print_json(&serde_json::json!({
                "target": "docker",
                "dry_run": true,
                "commands": rendered,
                "dangling_images": report.dangling_images,
                "stopped_containers": report.stopped_containers,
                "unused_volumes_not_pruned": report.unused_volumes,
                "all_volumes": report.volumes,
                "custom_networks_not_pruned": report.networks,
            }))?;
        }
        return Ok(0);
    }
    crate::platform::macos::permissions::require_not_root()?;
    if !args.yes
        && !confirm_destructive(
            "Run these Docker pruning commands? Stopped containers may be removed in deep mode.",
        )?
    {
        context.output.info("Cancelled. Nothing changed.");
        return Ok(130);
    }
    let _lock = OperationLock::acquire(&context.paths.operation_lock_file)?;
    context.paths.ensure_layout()?;
    let history = History::open(&context.paths.db_file)?;
    let _ = history.mark_all_running_interrupted();
    let operation = history.begin_operation("clean", Some("docker"), Some(&rendered.join("; ")))?;
    let result = crate::modules::docker::run_cleanup(args.deep);
    match result {
        Ok(outputs) => {
            let failed = outputs.iter().find(|output| !output.success);
            let status = if failed.is_some() {
                OperationStatus::Partial
            } else {
                OperationStatus::Completed
            };
            let totals = OperationTotals::default();
            history.finish_operation(
                operation,
                status,
                &totals,
                None,
                Some(&rendered.join("; ")),
            )?;
            if args.json {
                print_json(&serde_json::json!({
                    "target": "docker",
                    "dry_run": false,
                    "commands": rendered,
                    "outputs": outputs.iter().map(|output| serde_json::json!({
                        "program": output.program,
                        "args": output.args,
                        "success": output.success,
                        "stdout": output.stdout,
                        "stderr": output.stderr,
                    })).collect::<Vec<_>>(),
                }))?;
            } else {
                for output in &outputs {
                    println!("$ {} {}", output.program, output.args.join(" "));
                    print!("{}", output.stdout);
                    if !output.stderr.trim().is_empty() {
                        eprintln!("{}", output.stderr);
                    }
                }
                if failed.is_some() {
                    context.output.warn("One or more Docker commands failed.");
                } else {
                    println!("{}", context.output.success("Docker cleanup completed."));
                }
            }
            Ok(if failed.is_some() {
                crate::error::exit::PARTIAL
            } else {
                0
            })
        }
        Err(error) => {
            history.finish_operation(
                operation,
                OperationStatus::Failed,
                &OperationTotals::default(),
                Some(&error.to_string()),
                None,
            )?;
            Err(error)
        }
    }
}
