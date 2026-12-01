use crate::reporting::ReportBundle;

#[must_use]
pub fn render(report: &ReportBundle, include_paths: bool) -> String {
    let mut output = String::new();
    output.push_str("record_type,timestamp,path,category,risk,rule_id,logical_size,allocated_size,status,message\n");
    push_row(
        &mut output,
        &[
            "scan",
            &report.scan.generated_at,
            "",
            "",
            "",
            "",
            &report.scan.logical_bytes.to_string(),
            &report.scan.allocated_bytes.to_string(),
            "completed",
            &format!(
                "{} files, {} candidates, {} errors, {} skipped",
                report.scan.files_scanned,
                report.scan.candidates.len(),
                report.scan.errors.len(),
                report.scan.skipped.values().sum::<u64>()
            ),
        ],
    );
    for candidate in &report.scan.candidates {
        let candidate_path = if include_paths {
            candidate.display_path()
        } else {
            "[redacted]".to_string()
        };
        push_row(
            &mut output,
            &[
                "candidate",
                &report.scan.generated_at,
                &candidate_path,
                candidate.category.label(),
                candidate.risk_level.label(),
                &candidate.rule_id,
                &candidate.logical_size.to_string(),
                &candidate.allocated_size.to_string(),
                candidate.risk_level.label(),
                &candidate.reason,
            ],
        );
    }
    for operation in &report.operations_since_scan {
        push_row(
            &mut output,
            &[
                "operation",
                &operation.started_at,
                "",
                "",
                "",
                "",
                &operation.logical_bytes.to_string(),
                &operation.allocated_bytes.to_string(),
                &operation.status.to_string(),
                &format!(
                    "{} items, {} quarantined bytes, {} freed bytes, {} failed",
                    operation.items,
                    operation.quarantined_bytes,
                    operation.freed_bytes,
                    operation.failed
                ),
            ],
        );
    }
    output
}

fn push_row(output: &mut String, values: &[&str]) {
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str(&escape(value));
    }
    output.push('\n');
}

fn escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_commas_quotes_and_newlines() {
        assert_eq!(escape("a,b"), "\"a,b\"");
        assert_eq!(escape("a\"b"), "\"a\"\"b\"");
        assert_eq!(escape("a\nb"), "\"a\nb\"");
    }
}
