use std::path::Path;

use crate::Context;
use crate::cli::{ReportArgs, ReportFormat};
use crate::error::{PurgeError, Result};
use crate::reporting::{ReportBundle, csv, text};
use crate::storage::history::History;
use crate::util::fs::atomic_write;

pub fn run(context: &Context, args: ReportArgs) -> Result<u8> {
    let scan = crate::commands::common::load_last_scan(&context.paths)?.ok_or_else(|| {
        PurgeError::Unavailable(
            "no scan report exists; run `purge scan` before generating a report".into(),
        )
    })?;
    let operations = if context.paths.db_file.exists() {
        let history = History::open(&context.paths.db_file)?;
        history.operations_since(&scan.generated_at)?
    } else {
        Vec::new()
    };
    let bundle = ReportBundle::build(scan, operations);
    let include_paths = context.config.reporting.include_paths;
    let content = match args.format {
        ReportFormat::Json => bundle
            .to_json(include_paths)
            .map_err(|error| PurgeError::Message(error.to_string()))?,
        ReportFormat::Csv => csv::render(&bundle, include_paths),
        ReportFormat::Text => text::render(&bundle, include_paths),
    };
    if let Some(output) = args.output {
        let output = crate::util::path::expand_path_in(&output, &context.paths.home)?;
        validate_output_path(&output, &context.paths.home)?;
        atomic_write(&output, content.as_bytes())?;
        println!(
            "{}",
            context
                .output
                .success(&format!("Report written to {}", output.display()))
        );
    } else {
        println!("{content}");
    }
    Ok(0)
}

fn validate_output_path(path: &Path, home: &Path) -> Result<()> {
    if let Some(reason) = crate::safety::protected_paths::protection_reason(path, home) {
        return Err(PurgeError::Safety(reason));
    }
    if path.is_dir() {
        return Err(PurgeError::InvalidInput(format!(
            "report output is a directory: {}",
            path.display()
        )));
    }
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        return Err(PurgeError::InvalidInput(format!(
            "report output parent does not exist: {}",
            parent.display()
        )));
    }
    Ok(())
}
