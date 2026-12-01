use serde::Serialize;

use crate::Context;
use crate::cli::{QuarantineArgs, QuarantineCommand};
use crate::error::{PurgeError, Result};
use crate::safety::SafetyPolicy;
use crate::safety::quarantine::QuarantineEngine;
use crate::storage::OperationLock;
use crate::storage::history::{History, OperationStatus, OperationTotals};
use crate::util::bytes::format_bytes;
use crate::util::output::{Table, confirm_destructive, terminal_width};
use crate::util::time::format_local_rfc3339;

#[derive(Serialize)]
struct InspectView<'a> {
    record: &'a crate::storage::history::QuarantineRecord,
    payload_path: String,
    payload_exists: bool,
    age_days: Option<u64>,
    retention_days: u64,
}

pub fn run(context: &Context, args: QuarantineArgs) -> Result<u8> {
    if args.empty {
        if args.command.is_some() {
            return Err(PurgeError::InvalidInput(
                "--empty cannot be combined with a subcommand".into(),
            ));
        }
        return empty(context, args.yes, args.json);
    }
    match args.command.unwrap_or(QuarantineCommand::List) {
        QuarantineCommand::List => list(context, args.json),
        QuarantineCommand::Inspect { id } => inspect(context, &id, args.json),
        QuarantineCommand::Empty => empty(context, args.yes, args.json),
    }
}

fn open_history(context: &Context) -> Result<Option<History>> {
    if !context.paths.db_file.exists() {
        return Ok(None);
    }
    Ok(Some(History::open(&context.paths.db_file)?))
}

fn list(context: &Context, json: bool) -> Result<u8> {
    let Some(history) = open_history(context)? else {
        if json {
            println!("[]");
        } else {
            context.output.info("Quarantine is empty.");
        }
        return Ok(0);
    };
    let policy = SafetyPolicy::new(context.paths.home.clone(), &context.config);
    let engine = QuarantineEngine::new(&context.paths, &history, &policy, &context.config);
    let _ = engine.recover_pending();
    let records = history.list_quarantine(None)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&records)
                .map_err(|error| PurgeError::Message(error.to_string()))?
        );
        return Ok(0);
    }
    if context.output.quiet {
        return Ok(0);
    }
    println!();
    context.output.heading("PURGE  /  QUARANTINE");
    let mut table = Table::new(&["ID", "STATUS", "SIZE", "CREATED", "ORIGINAL PATH"]);
    for record in &records {
        table.push(vec![
            short_id(&record.id),
            record.status.to_string(),
            format_bytes(record.allocated_size),
            format_local_rfc3339(&record.created_at),
            record.original_path.clone(),
        ]);
    }
    table.print(terminal_width().min(150));
    if records.is_empty() {
        println!("Quarantine is empty.");
    }
    let stats = history.quarantine_stats()?;
    println!();
    println!(
        "{} item(s)  ·  {} allocated  ·  freeing requires `purge quarantine --empty`",
        stats.items,
        format_bytes(stats.allocated_bytes)
    );
    println!(
        "{}",
        context
            .output
            .muted("Quarantine lives on the same volume; moving files there does not free space.")
    );
    Ok(0)
}

fn inspect(context: &Context, id: &str, json: bool) -> Result<u8> {
    let Some(history) = open_history(context)? else {
        return Err(PurgeError::NotFound(id.to_string()));
    };
    let policy = SafetyPolicy::new(context.paths.home.clone(), &context.config);
    let engine = QuarantineEngine::new(&context.paths, &history, &policy, &context.config);
    let _ = engine.recover_pending();
    let (record, payload) = engine
        .inspect(id)?
        .ok_or_else(|| PurgeError::NotFound(id.to_string()))?;
    let view = InspectView {
        payload_exists: payload.exists(),
        payload_path: payload.display().to_string(),
        age_days: QuarantineEngine::age_days(&record),
        retention_days: context.config.quarantine.retention_days,
        record: &record,
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&view)
                .map_err(|error| PurgeError::Message(error.to_string()))?
        );
        return Ok(0);
    }
    println!();
    context.output.heading("PURGE  /  QUARANTINE ITEM");
    println!("id:            {}", record.id);
    println!("status:        {}", record.status);
    println!("original:      {}", record.original_path);
    println!(
        "payload:       {} ({})",
        view.payload_path,
        if view.payload_exists {
            "present"
        } else {
            "missing"
        }
    );
    println!("rule:          {}", record.rule_id);
    println!("module:        {}", record.module);
    println!("category:      {}", record.category);
    println!("risk:          {}", record.risk);
    println!("reason:        {}", record.reason);
    println!("logical:       {}", format_bytes(record.logical_size));
    println!("allocated:     {}", format_bytes(record.allocated_size));
    println!(
        "created:       {}",
        format_local_rfc3339(&record.created_at)
    );
    println!("age:           {} day(s)", view.age_days.unwrap_or(0));
    println!(
        "permissions:   0o{:o}  ·  owner {}:{}  ·  inode {}",
        record.identity.mode & 0o7777,
        record.identity.uid,
        record.identity.gid,
        record.identity.ino
    );
    println!("operation:     {:?}", record.operation_id);
    if let Some(error) = &record.error {
        println!("error:         {error}");
    }
    println!();
    println!(
        "{}",
        context.output.muted(
            "Purge stores metadata and relocated content only; it never reads file contents into reports."
        )
    );
    Ok(0)
}

fn empty(context: &Context, yes: bool, json: bool) -> Result<u8> {
    crate::platform::macos::permissions::require_not_root()?;
    let Some(history) = open_history(context)? else {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&crate::safety::EmptyReport::default())
                    .map_err(|error| PurgeError::Message(error.to_string()))?
            );
        } else {
            context.output.info("Quarantine is empty.");
        }
        return Ok(0);
    };
    let stats = history.quarantine_stats()?;
    if stats.items == 0 {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&crate::safety::EmptyReport::default())
                    .map_err(|error| PurgeError::Message(error.to_string()))?
            );
        } else {
            context.output.info("Quarantine is empty.");
        }
        return Ok(0);
    }
    if !context.output.quiet && !json {
        println!();
        context.output.heading("PURGE  /  EMPTY QUARANTINE");
        println!(
            "{} item(s)  ·  {} allocated",
            stats.items,
            format_bytes(stats.allocated_bytes)
        );
        println!(
            "{}",
            context.output.danger(
                "This is irreversible from Purge. Quarantined content will be permanently deleted."
            )
        );
        println!(
            "{}",
            context.output.muted(
                "Actual freed space may be lower due to APFS clones, compression or snapshots."
            )
        );
    }
    if !yes && !confirm_destructive("Permanently delete everything in quarantine?")? {
        context.output.info("Cancelled. Nothing deleted.");
        return Ok(130);
    }
    let _lock = OperationLock::acquire(&context.paths.operation_lock_file)?;
    let _ = history.mark_all_running_interrupted();
    let operation = history.begin_operation("quarantine-empty", None, None)?;
    let policy = SafetyPolicy::new(context.paths.home.clone(), &context.config);
    let engine = QuarantineEngine::new(&context.paths, &history, &policy, &context.config);
    let _ = engine.recover_pending();
    let report = engine.empty()?;
    let totals = OperationTotals {
        items: report.removed_items,
        freed_bytes: report.allocated_bytes_freed,
        allocated_bytes: report.allocated_bytes_freed,
        failed: report.failed.len() as u64,
        ..OperationTotals::default()
    };
    let status = if report.failed.is_empty() {
        OperationStatus::Completed
    } else {
        OperationStatus::Partial
    };
    history.finish_operation(
        operation,
        status,
        &totals,
        (!report.failed.is_empty()).then_some("some quarantine items could not be removed"),
        None,
    )?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|error| PurgeError::Message(error.to_string()))?
        );
    } else if !context.output.quiet {
        println!(
            "{}",
            context.output.success(&format!(
                "Removed {} item(s); {} allocated space was deleted.",
                report.removed_items,
                format_bytes(report.allocated_bytes_freed)
            ))
        );
        for failure in &report.failed {
            context.output.error(failure);
        }
    }
    if report.failed.is_empty() {
        Ok(0)
    } else {
        Ok(crate::error::exit::PARTIAL)
    }
}

fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}
