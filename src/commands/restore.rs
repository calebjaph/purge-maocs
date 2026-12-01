use serde::Serialize;

use crate::Context;
use crate::cli::RestoreArgs;
use crate::error::{PurgeError, Result};
use crate::safety::SafetyPolicy;
use crate::safety::quarantine::QuarantineEngine;
use crate::storage::OperationLock;
use crate::storage::history::{History, OperationStatus, OperationTotals, QuarantineStatus};
use crate::util::output::{Table, terminal_width};

#[derive(Serialize)]
struct RestoreReport {
    operation_id: Option<i64>,
    outcomes: Vec<crate::safety::RestoreOutcome>,
    restored: u64,
    failed: u64,
}

pub fn run(context: &Context, args: RestoreArgs) -> Result<u8> {
    crate::platform::macos::permissions::require_not_root()?;
    if args.id.is_none() && !args.all {
        return Err(PurgeError::InvalidInput(
            "provide a quarantine id or --all".into(),
        ));
    }
    if args.to.is_some() && args.all {
        return Err(PurgeError::InvalidInput(
            "--to can only be used with a single id".into(),
        ));
    }
    let explicit_destination = args
        .to
        .as_deref()
        .map(|path| crate::util::path::expand_path_in(path, &context.paths.home))
        .transpose()?;
    if !context.paths.db_file.exists() {
        return Err(PurgeError::NotFound("quarantine is empty".into()));
    }
    let history = History::open(&context.paths.db_file)?;
    let records = if args.all {
        history.list_quarantine(Some(QuarantineStatus::Quarantined))?
    } else {
        let id = args.id.as_deref().unwrap_or_default();
        history.get_quarantine(id)?.into_iter().collect()
    };
    if records.is_empty() {
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&RestoreReport {
                    operation_id: None,
                    outcomes: Vec::new(),
                    restored: 0,
                    failed: 0,
                })
                .map_err(|error| PurgeError::Message(error.to_string()))?
            );
        } else {
            context.output.info("No matching quarantined item.");
        }
        return Ok(0);
    }
    let _lock = OperationLock::acquire(&context.paths.operation_lock_file)?;
    let _ = history.mark_all_running_interrupted();
    let operation = history.begin_operation("restore", None, None)?;
    let policy = SafetyPolicy::new(context.paths.home.clone(), &context.config);
    let engine = QuarantineEngine::new(&context.paths, &history, &policy, &context.config);
    let _ = engine.recover_pending();
    let mut outcomes = Vec::new();
    for record in &records {
        let destination = if args.all {
            None
        } else {
            explicit_destination.as_deref()
        };
        match engine.restore(&record.id, destination) {
            Ok(outcome) => outcomes.push(outcome),
            Err(error) => outcomes.push(crate::safety::RestoreOutcome {
                id: record.id.clone(),
                destination: record.original_path.clone(),
                restored: false,
                error: Some(error.to_string()),
            }),
        }
    }
    let restored = outcomes.iter().filter(|outcome| outcome.restored).count() as u64;
    let failed = outcomes.len() as u64 - restored;
    let totals = OperationTotals {
        items: restored,
        failed,
        ..OperationTotals::default()
    };
    let status = if failed == 0 {
        OperationStatus::Completed
    } else if restored > 0 {
        OperationStatus::Partial
    } else {
        OperationStatus::Failed
    };
    history.finish_operation(
        operation,
        status,
        &totals,
        (failed > 0).then_some("one or more restore operations failed"),
        None,
    )?;
    let report = RestoreReport {
        operation_id: Some(operation),
        outcomes,
        restored,
        failed,
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|error| PurgeError::Message(error.to_string()))?
        );
    } else if !context.output.quiet {
        println!();
        context.output.heading("PURGE  /  RESTORE");
        let mut table = Table::new(&["STATUS", "ID", "DESTINATION", "ERROR"]);
        for outcome in &report.outcomes {
            table.push(vec![
                if outcome.restored {
                    "restored"
                } else {
                    "failed"
                }
                .to_string(),
                outcome.id.chars().take(8).collect(),
                outcome.destination.clone(),
                outcome.error.clone().unwrap_or_default(),
            ]);
        }
        table.print(terminal_width().min(150));
        if restored > 0 {
            println!(
                "{}",
                context
                    .output
                    .success(&format!("Restored {restored} item(s)."))
            );
        }
        for outcome in report.outcomes.iter().filter(|outcome| !outcome.restored) {
            context.output.error(&format!(
                "{}: {}",
                outcome.destination,
                outcome.error.as_deref().unwrap_or("unknown error")
            ));
        }
        println!(
            "{}",
            context.output.muted(
                "Restore never overwrites an existing path. Conflicts leave the item in quarantine."
            )
        );
    }
    Ok(if failed == 0 {
        0
    } else if restored > 0 {
        crate::error::exit::PARTIAL
    } else {
        crate::error::exit::FAILURE
    })
}
