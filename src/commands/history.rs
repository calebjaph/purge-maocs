use crate::Context;
use crate::cli::HistoryArgs;
use crate::error::{PurgeError, Result};
use crate::storage::history::History;
use crate::util::bytes::format_bytes;
use crate::util::output::{Table, terminal_width};
use crate::util::time::format_local_rfc3339;

pub fn run(context: &Context, args: HistoryArgs) -> Result<u8> {
    let history = if context.paths.db_file.exists() {
        History::open(&context.paths.db_file)?
    } else {
        return print_empty(context, args.json);
    };
    let operations = history.list_operations(args.limit.clamp(1, 10_000))?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&operations)
                .map_err(|error| PurgeError::Message(error.to_string()))?
        );
        return Ok(0);
    }
    if context.output.quiet {
        return Ok(0);
    }
    println!();
    context.output.heading("PURGE  /  HISTORY");
    let mut table = Table::new(&[
        "ID",
        "KIND",
        "TARGET",
        "STATUS",
        "ITEMS",
        "QUARANTINED",
        "FREED",
        "STARTED",
    ]);
    for operation in &operations {
        table.push(vec![
            operation.id.to_string(),
            operation.kind.clone(),
            operation.target.clone().unwrap_or_default(),
            operation.status.to_string(),
            operation.items.to_string(),
            format_bytes(operation.quarantined_bytes),
            format_bytes(operation.freed_bytes),
            format_local_rfc3339(&operation.started_at),
        ]);
    }
    table.print(terminal_width().min(150));
    if operations.is_empty() {
        println!("No operations recorded.");
    }
    println!();
    println!(
        "{}",
        context
            .output
            .muted("History records metadata and sizes only; file contents are never stored.")
    );
    Ok(0)
}

fn print_empty(context: &Context, json: bool) -> Result<u8> {
    if json {
        println!("[]");
    } else if !context.output.quiet {
        context.output.info("No history database yet.");
    }
    Ok(0)
}
