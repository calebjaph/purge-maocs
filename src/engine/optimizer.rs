use serde::Serialize;

use crate::engine::ScanReport;
use crate::model::RiskLevel;
use crate::platform::macos::apfs::DiskReport;
use crate::util::bytes::format_bytes;

#[derive(Debug, Clone, Serialize)]
pub struct Suggestion {
    pub title: String,
    pub detail: String,
    pub safe_automation: bool,
}

/// Advisory output only. It never triggers cleanup.
#[must_use]
pub fn suggestions(scan: Option<&ScanReport>, disk: Option<&DiskReport>) -> Vec<Suggestion> {
    let mut suggestions = Vec::new();
    if let Some(scan) = scan {
        if scan.summary.safe_items > 0 {
            suggestions.push(Suggestion {
                title: "Safe cleanup candidates available".into(),
                detail: format!(
                    "{} SAFE item(s), {} allocated. Review with `purge clean --dry-run`.",
                    scan.summary.safe_items,
                    format_bytes(scan.summary.safe_allocated_bytes)
                ),
                safe_automation: false,
            });
        }
        if scan.summary.review_items > 0 {
            suggestions.push(Suggestion {
                title: "Review candidates available".into(),
                detail: format!(
                    "{} REVIEW item(s), {}. Deep cleanup and human review are required.",
                    scan.summary.review_items,
                    format_bytes(scan.summary.review_allocated_bytes)
                ),
                safe_automation: false,
            });
        }
        if scan.summary.high_items > 0 {
            suggestions.push(Suggestion {
                title: "High-risk development data".into(),
                detail: format!(
                    "{} HIGH item(s), {}. Purge will not automate these.",
                    scan.summary.high_items,
                    format_bytes(scan.summary.high_allocated_bytes)
                ),
                safe_automation: false,
            });
        }
        if scan
            .candidates
            .iter()
            .any(|candidate| candidate.risk_level == RiskLevel::Safe && candidate.module.starts_with("browser."))
        {
            suggestions.push(Suggestion {
                title: "Browser caches detected".into(),
                detail: "Quit browsers before cleaning; Purge rechecks open files.".into(),
                safe_automation: false,
            });
        }
    }
    if let Some(disk) = disk {
        if !disk.local_snapshots.is_empty() {
            suggestions.push(Suggestion {
                title: "Local APFS snapshots present".into(),
                detail: format!(
                    "{} snapshot(s) are informational. Purge never deletes them.",
                    disk.local_snapshots.len()
                ),
                safe_automation: false,
            });
        }
    }
    suggestions
}
