pub mod csv;
pub mod text;

use serde::Serialize;

use crate::engine::ScanReport;
use crate::storage::history::{OperationRecord, OperationTotals};

#[derive(Debug, Clone, Serialize)]
pub struct ReportBundle {
    pub schema_version: u32,
    pub generated_at: String,
    pub purge_version: String,
    pub scan: ScanReport,
    pub operations_since_scan: Vec<OperationRecord>,
    pub operations_totals: OperationTotals,
    pub notes: Vec<String>,
}

impl ReportBundle {
    #[must_use]
    pub fn build(scan: ScanReport, operations: Vec<OperationRecord>) -> Self {
        let mut totals = OperationTotals::default();
        for operation in &operations {
            totals.items = totals.items.saturating_add(operation.items);
            totals.logical_bytes = totals.logical_bytes.saturating_add(operation.logical_bytes);
            totals.allocated_bytes = totals
                .allocated_bytes
                .saturating_add(operation.allocated_bytes);
            totals.quarantined_bytes = totals
                .quarantined_bytes
                .saturating_add(operation.quarantined_bytes);
            totals.freed_bytes = totals.freed_bytes.saturating_add(operation.freed_bytes);
            totals.skipped = totals.skipped.saturating_add(operation.skipped);
            totals.failed = totals.failed.saturating_add(operation.failed);
        }
        Self {
            schema_version: 1,
            generated_at: crate::util::time::now_rfc3339(),
            purge_version: env!("CARGO_PKG_VERSION").to_string(),
            scan,
            operations_since_scan: operations,
            operations_totals: totals,
            notes: vec![
                "Purge stores metadata and operation records only, never file contents.".into(),
                "Logical size is not equal to reclaimable APFS space.".into(),
                "Quarantine moves do not free space until quarantine is permanently emptied."
                    .into(),
                "No data leaves this machine.".into(),
            ],
        }
    }

    pub fn to_json(&self, include_paths: bool) -> Result<String, serde_json::Error> {
        let value = serde_json::to_value(self)?;
        let value = if include_paths {
            value
        } else {
            redact_paths(value)
        };
        serde_json::to_string_pretty(&value)
    }
}

fn redact_paths(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => {
            if text.starts_with('/') || text.starts_with("~/") || text.contains("/Users/") {
                serde_json::Value::String("[redacted path]".into())
            } else {
                serde_json::Value::String(text)
            }
        }
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.into_iter().map(redact_paths).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .map(|(key, value)| (key, redact_paths(value)))
                .collect(),
        ),
        other => other,
    }
}
