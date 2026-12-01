use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::{PurgeError, Result};
use crate::model::{FileIdentity, RiskLevel};
use crate::util::path::encode_path;

const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Running,
    Completed,
    Partial,
    Failed,
    Cancelled,
    Interrupted,
}

impl OperationStatus {
    #[must_use]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "completed" => Self::Completed,
            "partial" => Self::Partial,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            "interrupted" => Self::Interrupted,
            _ => Self::Running,
        }
    }
}

impl std::fmt::Display for OperationStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    Pending,
    Quarantined,
    Restored,
    Deleted,
    Failed,
}

impl QuarantineStatus {
    #[must_use]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Quarantined => "quarantined",
            Self::Restored => "restored",
            Self::Deleted => "deleted",
            Self::Failed => "failed",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "quarantined" => Self::Quarantined,
            "restored" => Self::Restored,
            "deleted" => Self::Deleted,
            "failed" => Self::Failed,
            _ => Self::Pending,
        }
    }
}

impl std::fmt::Display for QuarantineStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationRecord {
    pub id: i64,
    pub kind: String,
    pub target: Option<String>,
    pub status: OperationStatus,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub items: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub quarantined_bytes: u64,
    pub freed_bytes: u64,
    pub skipped: u64,
    pub failed: u64,
    pub detail: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OperationTotals {
    pub items: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub quarantined_bytes: u64,
    pub freed_bytes: u64,
    pub skipped: u64,
    pub failed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    #[serde(skip)]
    pub original_path_raw: Vec<u8>,
    pub payload_rel: String,
    pub category: String,
    pub module: String,
    pub risk: RiskLevel,
    pub rule_id: String,
    pub reason: String,
    pub logical_size: u64,
    pub allocated_size: u64,
    pub identity: FileIdentity,
    pub status: QuarantineStatus,
    pub created_at: String,
    pub restored_at: Option<String>,
    pub deleted_at: Option<String>,
    pub operation_id: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineStats {
    pub items: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub oldest_created_at: Option<String>,
}

pub struct History {
    connection: Connection,
}

impl History {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| PurgeError::io(parent, error))?;
        }
        let connection = Connection::open(path)
            .map_err(|error| PurgeError::Database(format!("{}: {error}", path.display())))?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        connection
            .pragma_update(None, "foreign_keys", "ON")
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        let history = Self { connection };
        history.initialize_schema()?;
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(path) {
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            let _ = std::fs::set_permissions(path, permissions);
        }
        Ok(history)
    }

    fn initialize_schema(&self) -> Result<()> {
        let version: i64 = self
            .connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        if version > SCHEMA_VERSION {
            return Err(PurgeError::Database(format!(
                "history schema version {version} is newer than supported version {SCHEMA_VERSION}"
            )));
        }
        self.connection
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS operations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    target TEXT,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    items INTEGER NOT NULL DEFAULT 0,
                    logical_bytes INTEGER NOT NULL DEFAULT 0,
                    allocated_bytes INTEGER NOT NULL DEFAULT 0,
                    quarantined_bytes INTEGER NOT NULL DEFAULT 0,
                    freed_bytes INTEGER NOT NULL DEFAULT 0,
                    skipped INTEGER NOT NULL DEFAULT 0,
                    failed INTEGER NOT NULL DEFAULT 0,
                    detail TEXT,
                    error TEXT
                );

                CREATE TABLE IF NOT EXISTS quarantine (
                    id TEXT PRIMARY KEY,
                    original_path_display TEXT NOT NULL,
                    original_path_raw BLOB NOT NULL,
                    payload_rel TEXT NOT NULL,
                    category TEXT NOT NULL,
                    module TEXT NOT NULL,
                    risk TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    logical_size INTEGER NOT NULL,
                    allocated_size INTEGER NOT NULL,
                    identity_dev INTEGER NOT NULL,
                    identity_ino INTEGER NOT NULL,
                    identity_size INTEGER NOT NULL,
                    identity_mtime_ns INTEGER NOT NULL,
                    identity_mode INTEGER NOT NULL,
                    identity_uid INTEGER NOT NULL,
                    identity_gid INTEGER NOT NULL,
                    identity_nlink INTEGER NOT NULL,
                    identity_is_dir INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    restored_at TEXT,
                    deleted_at TEXT,
                    operation_id INTEGER,
                    error TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine(status);
                CREATE INDEX IF NOT EXISTS idx_operations_started ON operations(started_at);
                "#,
            )
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        self.connection
            .pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        Ok(())
    }

    pub fn begin_operation(
        &self,
        kind: &str,
        target: Option<&str>,
        detail: Option<&str>,
    ) -> Result<i64> {
        let started = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        self.connection
            .execute(
                "INSERT INTO operations (kind, target, status, started_at, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![kind, target, OperationStatus::Running.as_str(), started, detail],
            )
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        Ok(self.connection.last_insert_rowid())
    }

    pub fn finish_operation(
        &self,
        id: i64,
        status: OperationStatus,
        totals: &OperationTotals,
        error: Option<&str>,
        detail: Option<&str>,
    ) -> Result<()> {
        let finished = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        self.connection
            .execute(
                r#"UPDATE operations SET status=?2, finished_at=?3, items=?4, logical_bytes=?5,
                   allocated_bytes=?6, quarantined_bytes=?7, freed_bytes=?8, skipped=?9,
                   failed=?10, error=?11, detail=COALESCE(?12, detail) WHERE id=?1"#,
                params![
                    id,
                    status.as_str(),
                    finished,
                    totals.items as i64,
                    totals.logical_bytes as i64,
                    totals.allocated_bytes as i64,
                    totals.quarantined_bytes as i64,
                    totals.freed_bytes as i64,
                    totals.skipped as i64,
                    totals.failed as i64,
                    error,
                    detail,
                ],
            )
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        Ok(())
    }

    pub fn record_operation(
        &self,
        kind: &str,
        target: Option<&str>,
        status: OperationStatus,
        totals: &OperationTotals,
        detail: Option<&str>,
        error: Option<&str>,
    ) -> Result<i64> {
        let id = self.begin_operation(kind, target, detail)?;
        self.finish_operation(id, status, totals, error, None)?;
        Ok(id)
    }

    pub fn insert_quarantine_pending(&self, record: &QuarantineRecord) -> Result<()> {
        let identity = &record.identity;
        self.connection
            .execute(
                r#"INSERT INTO quarantine (
                    id, original_path_display, original_path_raw, payload_rel, category, module,
                    risk, rule_id, reason, logical_size, allocated_size, identity_dev, identity_ino,
                    identity_size, identity_mtime_ns, identity_mode, identity_uid, identity_gid,
                    identity_nlink, identity_is_dir, status, created_at, operation_id
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)"#,
                params![
                    record.id,
                    record.original_path,
                    record.original_path_raw,
                    record.payload_rel,
                    record.category,
                    record.module,
                    record.risk.label(),
                    record.rule_id,
                    record.reason,
                    record.logical_size as i64,
                    record.allocated_size as i64,
                    identity.dev as i64,
                    identity.ino as i64,
                    identity.size as i64,
                    identity.mtime_ns,
                    identity.mode as i64,
                    identity.uid as i64,
                    identity.gid as i64,
                    identity.nlink as i64,
                    i64::from(identity.is_dir),
                    record.status.as_str(),
                    record.created_at,
                    record.operation_id,
                ],
            )
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        Ok(())
    }

    pub fn set_quarantine_status(
        &self,
        id: &str,
        status: QuarantineStatus,
        error: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        match status {
            QuarantineStatus::Restored => {
                self.connection
                    .execute(
                        "UPDATE quarantine SET status=?2, restored_at=?3, error=?4 WHERE id=?1",
                        params![id, status.as_str(), now, error],
                    )
                    .map_err(|error| PurgeError::Database(error.to_string()))?;
            }
            QuarantineStatus::Deleted => {
                self.connection
                    .execute(
                        "UPDATE quarantine SET status=?2, deleted_at=?3, error=?4 WHERE id=?1",
                        params![id, status.as_str(), now, error],
                    )
                    .map_err(|error| PurgeError::Database(error.to_string()))?;
            }
            _ => {
                self.connection
                    .execute(
                        "UPDATE quarantine SET status=?2, error=?3 WHERE id=?1",
                        params![id, status.as_str(), error],
                    )
                    .map_err(|error| PurgeError::Database(error.to_string()))?;
            }
        }
        Ok(())
    }

    pub fn list_quarantine(
        &self,
        status: Option<QuarantineStatus>,
    ) -> Result<Vec<QuarantineRecord>> {
        let mut records = Vec::new();
        if let Some(status) = status {
            let mut statement = self
                .connection
                .prepare("SELECT * FROM quarantine WHERE status=?1 ORDER BY created_at DESC")
                .map_err(|error| PurgeError::Database(error.to_string()))?;
            let rows = statement
                .query_map(params![status.as_str()], row_to_quarantine)
                .map_err(|error| PurgeError::Database(error.to_string()))?;
            for row in rows {
                records.push(row.map_err(|error| PurgeError::Database(error.to_string()))?);
            }
        } else {
            let mut statement = self
                .connection
                .prepare("SELECT * FROM quarantine ORDER BY created_at DESC")
                .map_err(|error| PurgeError::Database(error.to_string()))?;
            let rows = statement
                .query_map([], row_to_quarantine)
                .map_err(|error| PurgeError::Database(error.to_string()))?;
            for row in rows {
                records.push(row.map_err(|error| PurgeError::Database(error.to_string()))?);
            }
        }
        Ok(records)
    }

    pub fn get_quarantine(&self, id: &str) -> Result<Option<QuarantineRecord>> {
        self.connection
            .query_row(
                "SELECT * FROM quarantine WHERE id=?1",
                params![id],
                row_to_quarantine,
            )
            .optional()
            .map_err(|error| PurgeError::Database(error.to_string()))
    }

    pub fn quarantine_stats(&self) -> Result<QuarantineStats> {
        let (count, logical, allocated): (i64, i64, i64) = self
            .connection
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(logical_size),0), COALESCE(SUM(allocated_size),0) FROM quarantine WHERE status='quarantined'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        let oldest: Option<String> = self
            .connection
            .query_row(
                "SELECT MIN(created_at) FROM quarantine WHERE status='quarantined'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| PurgeError::Database(error.to_string()))?
            .flatten();
        Ok(QuarantineStats {
            items: count as u64,
            logical_bytes: logical as u64,
            allocated_bytes: allocated as u64,
            oldest_created_at: oldest,
        })
    }

    pub fn list_operations(&self, limit: usize) -> Result<Vec<OperationRecord>> {
        let mut statement = self
            .connection
            .prepare("SELECT * FROM operations ORDER BY id DESC LIMIT ?1")
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        let rows = statement
            .query_map(params![limit as i64], row_to_operation)
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row.map_err(|error| PurgeError::Database(error.to_string()))?);
        }
        Ok(records)
    }

    pub fn operations_since(&self, timestamp: &str) -> Result<Vec<OperationRecord>> {
        let mut statement = self
            .connection
            .prepare("SELECT * FROM operations WHERE started_at >= ?1 ORDER BY id ASC")
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        let rows = statement
            .query_map(params![timestamp], row_to_operation)
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row.map_err(|error| PurgeError::Database(error.to_string()))?);
        }
        Ok(records)
    }

    pub fn latest_operation(&self) -> Result<Option<OperationRecord>> {
        Ok(self.list_operations(1)?.into_iter().next())
    }

    pub fn integrity_check(&self) -> Result<String> {
        self.connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(|error| PurgeError::Database(error.to_string()))
    }

    pub fn pending_operations(&self) -> Result<Vec<OperationRecord>> {
        let mut statement = self
            .connection
            .prepare("SELECT * FROM operations WHERE status='running' ORDER BY id ASC")
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        let rows = statement
            .query_map([], row_to_operation)
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row.map_err(|error| PurgeError::Database(error.to_string()))?);
        }
        Ok(records)
    }

    /// Marks abandoned `running` rows. Called by doctor or immediately after
    /// acquiring the operation lock.
    pub fn mark_all_running_interrupted(&self) -> Result<usize> {
        let changed = self
            .connection
            .execute(
                "UPDATE operations SET status='interrupted', finished_at=?1 WHERE status='running'",
                params![Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)],
            )
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        Ok(changed)
    }

    pub fn mark_interrupted(&self, id: i64) -> Result<()> {
        self.connection
            .execute(
                "UPDATE operations SET status='interrupted', finished_at=?2 WHERE id=?1 AND status='running'",
                params![
                    id,
                    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                ],
            )
            .map_err(|error| PurgeError::Database(error.to_string()))?;
        Ok(())
    }

    pub fn purge_failed_rows_older_than(&self, cutoff: &str) -> Result<usize> {
        self.connection
            .execute(
                "DELETE FROM quarantine WHERE status IN ('failed','pending') AND created_at < ?1",
                params![cutoff],
            )
            .map_err(|error| PurgeError::Database(error.to_string()))
    }
}

fn row_to_operation(row: &rusqlite::Row<'_>) -> rusqlite::Result<OperationRecord> {
    Ok(OperationRecord {
        id: row.get("id")?,
        kind: row.get("kind")?,
        target: row.get("target")?,
        status: OperationStatus::parse(&row.get::<_, String>("status")?),
        started_at: row.get("started_at")?,
        finished_at: row.get("finished_at")?,
        items: row.get::<_, i64>("items")? as u64,
        logical_bytes: row.get::<_, i64>("logical_bytes")? as u64,
        allocated_bytes: row.get::<_, i64>("allocated_bytes")? as u64,
        quarantined_bytes: row.get::<_, i64>("quarantined_bytes")? as u64,
        freed_bytes: row.get::<_, i64>("freed_bytes")? as u64,
        skipped: row.get::<_, i64>("skipped")? as u64,
        failed: row.get::<_, i64>("failed")? as u64,
        detail: row.get("detail")?,
        error: row.get("error")?,
    })
}

fn row_to_quarantine(row: &rusqlite::Row<'_>) -> rusqlite::Result<QuarantineRecord> {
    let identity = FileIdentity {
        dev: row.get::<_, i64>("identity_dev")? as u64,
        ino: row.get::<_, i64>("identity_ino")? as u64,
        size: row.get::<_, i64>("identity_size")? as u64,
        allocated_size: row.get::<_, i64>("allocated_size")? as u64,
        mtime_ns: row.get("identity_mtime_ns")?,
        mode: row.get::<_, i64>("identity_mode")? as u32,
        uid: row.get::<_, i64>("identity_uid")? as u32,
        gid: row.get::<_, i64>("identity_gid")? as u32,
        nlink: row.get::<_, i64>("identity_nlink")? as u64,
        is_dir: row.get::<_, i64>("identity_is_dir")? != 0,
    };
    Ok(QuarantineRecord {
        id: row.get("id")?,
        original_path: row.get("original_path_display")?,
        original_path_raw: row.get("original_path_raw")?,
        payload_rel: row.get("payload_rel")?,
        category: row.get("category")?,
        module: row.get("module")?,
        risk: match row.get::<_, String>("risk")?.as_str() {
            "SAFE" => RiskLevel::Safe,
            "HIGH" => RiskLevel::High,
            "PROTECTED" => RiskLevel::Protected,
            _ => RiskLevel::Review,
        },
        rule_id: row.get("rule_id")?,
        reason: row.get("reason")?,
        logical_size: row.get::<_, i64>("logical_size")? as u64,
        allocated_size: row.get::<_, i64>("allocated_size")? as u64,
        identity,
        status: QuarantineStatus::parse(&row.get::<_, String>("status")?),
        created_at: row.get("created_at")?,
        restored_at: row.get("restored_at")?,
        deleted_at: row.get("deleted_at")?,
        operation_id: row.get("operation_id")?,
        error: row.get("error")?,
    })
}

/// Encodes the original path for display in SQLite. Raw bytes are stored
/// separately so non-UTF-8 paths can be restored exactly.
#[must_use]
pub fn display_path(path: &Path) -> String {
    encode_path(path)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn sample_record(id: &str, path: &Path) -> QuarantineRecord {
        QuarantineRecord {
            id: id.into(),
            original_path: display_path(path),
            original_path_raw: crate::util::path::path_bytes(path),
            payload_rel: format!("items/{id}/payload"),
            category: "Caches".into(),
            module: "system.cache".into(),
            risk: RiskLevel::Safe,
            rule_id: "user.cache.group".into(),
            reason: "test".into(),
            logical_size: 42,
            allocated_size: 4096,
            identity: FileIdentity {
                dev: 1,
                ino: 2,
                size: 42,
                allocated_size: 4096,
                mtime_ns: 0,
                mode: 0o100600,
                uid: 501,
                gid: 20,
                nlink: 1,
                is_dir: false,
            },
            status: QuarantineStatus::Pending,
            created_at: "2026-01-01T00:00:00Z".into(),
            restored_at: None,
            deleted_at: None,
            operation_id: None,
            error: None,
        }
    }

    #[test]
    fn history_round_trip() {
        let dir = tempdir().unwrap();
        let history = History::open(&dir.path().join("history.db")).unwrap();
        let id = history
            .begin_operation("clean", Some("caches"), None)
            .unwrap();
        let totals = OperationTotals {
            items: 3,
            logical_bytes: 100,
            quarantined_bytes: 4096,
            ..OperationTotals::default()
        };
        history
            .finish_operation(id, OperationStatus::Completed, &totals, None, None)
            .unwrap();
        let ops = history.list_operations(10).unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].items, 3);
        assert_eq!(ops[0].status, OperationStatus::Completed);
    }

    #[test]
    fn quarantine_round_trip() {
        let dir = tempdir().unwrap();
        let history = History::open(&dir.path().join("history.db")).unwrap();
        let record = sample_record("abc", Path::new("/Users/a/Library/Caches/x"));
        history.insert_quarantine_pending(&record).unwrap();
        history
            .set_quarantine_status("abc", QuarantineStatus::Quarantined, None)
            .unwrap();
        let fetched = history.get_quarantine("abc").unwrap().unwrap();
        assert_eq!(fetched.original_path_raw, record.original_path_raw);
        assert_eq!(fetched.status, QuarantineStatus::Quarantined);
        let stats = history.quarantine_stats().unwrap();
        assert_eq!(stats.items, 1);
        assert_eq!(history.integrity_check().unwrap(), "ok");
    }
}
