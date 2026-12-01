use crate::reporting::ReportBundle;
use crate::util::bytes::format_bytes;
use crate::util::time::format_local_rfc3339;

#[must_use]
pub fn render(report: &ReportBundle, include_paths: bool) -> String {
    let scan = &report.scan;
    let mut output = String::new();
    output.push_str("PURGE REPORT\n");
    output.push_str(&format!(
        "generated:       {}\n",
        format_local_rfc3339(&report.generated_at)
    ));
    output.push_str(&format!("purge version:   {}\n", report.purge_version));
    output.push_str(&format!(
        "scan:            {}\n",
        format_local_rfc3339(&scan.generated_at)
    ));
    output.push_str(&format!(
        "profile:         {} (deep={})\n",
        scan.profile, scan.deep
    ));
    output.push_str(&format!("duration:        {} ms\n", scan.duration_ms));
    output.push_str(&format!(
        "files scanned:   {} ({} directories)\n",
        scan.files_scanned, scan.directories_scanned
    ));
    output.push_str(&format!(
        "logical:         {}\nallocated:       {}\n",
        format_bytes(scan.logical_bytes),
        format_bytes(scan.allocated_bytes)
    ));
    output.push_str(&format!(
        "candidates:      {} SAFE ({}), {} REVIEW ({}), {} HIGH ({})\n",
        scan.summary.safe_items,
        format_bytes(scan.summary.safe_allocated_bytes),
        scan.summary.review_items,
        format_bytes(scan.summary.review_allocated_bytes),
        scan.summary.high_items,
        format_bytes(scan.summary.high_allocated_bytes)
    ));
    output.push_str(&format!(
        "errors:          {}\nskipped:         {}\n",
        scan.errors.len(),
        scan.skipped.values().sum::<u64>()
    ));
    output.push_str(&format!(
        "operations:      {} since scan, {} quarantined, {} freed\n",
        report.operations_since_scan.len(),
        format_bytes(report.operations_totals.quarantined_bytes),
        format_bytes(report.operations_totals.freed_bytes)
    ));
    output.push_str("\nCANDIDATES\n");
    for candidate in &scan.candidates {
        output.push_str(&format!(
            "  {:<9} {:<10} {:>8}  {}\n",
            candidate.risk_level.label(),
            candidate.category.label(),
            format_bytes(candidate.allocated_size),
            if include_paths {
                candidate.display_path()
            } else {
                "[redacted path]".into()
            }
        ));
    }
    output.push_str("\nOPERATIONS\n");
    for operation in &report.operations_since_scan {
        output.push_str(&format!(
            "  #{} {:<16} {:<10} items={} quarantined={} freed={} failed={}\n",
            operation.id,
            operation.kind,
            operation.status,
            operation.items,
            format_bytes(operation.quarantined_bytes),
            format_bytes(operation.freed_bytes),
            operation.failed
        ));
    }
    output.push_str("\nNOTES\n");
    for note in &report.notes {
        output.push_str(&format!("  - {note}\n"));
    }
    output
}
