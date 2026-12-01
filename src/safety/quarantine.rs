use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::Config;
use crate::error::{PurgeError, Result};
use crate::model::{FileIdentity, RiskLevel};
use crate::safety::policy::SafetyPolicy;
use crate::safety::rollback::MoveTransaction;
use crate::storage::AppPaths;
use crate::storage::history::{
    History, QuarantineRecord, QuarantineStats, QuarantineStatus, display_path,
};
use crate::util::fs::{atomic_write, remove_tree_no_follow};
use crate::util::path::{decode_path, encode_path, path_from_bytes};

#[derive(Debug, Clone)]
pub struct QuarantineRequest {
    pub path: PathBuf,
    pub identity: FileIdentity,
    pub logical_size: u64,
    pub allocated_size: u64,
    pub category: String,
    pub module: String,
    pub risk: RiskLevel,
    pub rule_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreOutcome {
    pub id: String,
    pub destination: String,
    pub restored: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmptyReport {
    pub removed_items: u64,
    pub allocated_bytes_freed: u64,
    pub failed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Sidecar {
    version: u32,
    id: String,
    original_path_token: String,
    payload_rel: String,
    category: String,
    module: String,
    risk: String,
    rule_id: String,
    reason: String,
    logical_size: u64,
    allocated_size: u64,
    created_at: String,
    status: String,
    identity: FileIdentity,
}

pub struct QuarantineEngine<'a> {
    paths: &'a AppPaths,
    history: &'a History,
    policy: &'a SafetyPolicy,
    config: &'a Config,
}

impl<'a> QuarantineEngine<'a> {
    #[must_use]
    pub fn new(
        paths: &'a AppPaths,
        history: &'a History,
        policy: &'a SafetyPolicy,
        config: &'a Config,
    ) -> Self {
        Self {
            paths,
            history,
            policy,
            config,
        }
    }

    /// Reconciles records left in `pending` or `failed` by an interrupted
    /// process. A payload still present is promoted to `quarantined`; a missing
    /// payload with both locations absent is reported, never silently deleted.
    pub fn recover_pending(&self) -> Result<usize> {
        let mut recovered = 0;
        for record in self
            .history
            .list_quarantine(Some(QuarantineStatus::Pending))?
            .into_iter()
            .chain(
                self.history
                    .list_quarantine(Some(QuarantineStatus::Failed))?,
            )
        {
            let item_dir = self.paths.quarantine_item_dir(&record.id);
            let payload = item_dir.join("payload");
            let original = path_from_bytes(record.original_path_raw.clone());
            if payload.exists() && !original.exists() {
                self.ensure_item_path(&item_dir)?;
                self.history.set_quarantine_status(
                    &record.id,
                    QuarantineStatus::Quarantined,
                    Some("recovered after an interrupted operation"),
                )?;
                recovered += 1;
            } else if !payload.exists() && original.exists() {
                self.history.set_quarantine_status(
                    &record.id,
                    QuarantineStatus::Failed,
                    Some("interrupted quarantine left the original in place"),
                )?;
            } else {
                self.history.set_quarantine_status(
                    &record.id,
                    QuarantineStatus::Failed,
                    Some("quarantine state is inconsistent; inspect manually"),
                )?;
            }
        }
        Ok(recovered)
    }

    pub fn quarantine(
        &self,
        request: &QuarantineRequest,
        allowed_roots: &[PathBuf],
        operation_id: Option<i64>,
    ) -> Result<QuarantineRecord> {
        if !self.config.quarantine.enabled {
            return Err(PurgeError::Safety(
                "quarantine is disabled in configuration; use an explicit permanent deletion flag"
                    .into(),
            ));
        }
        self.paths.ensure_layout()?;
        self.policy
            .validate_clean_target(&request.path, allowed_roots)?;
        let metadata = std::fs::symlink_metadata(&request.path)
            .map_err(|error| PurgeError::io(&request.path, error))?;
        if !request.identity.matches_metadata(&metadata) {
            return Err(PurgeError::StaleIdentity(display_path(&request.path)));
        }
        let current = FileIdentity::from_metadata(&metadata);
        let stats = self.history.quarantine_stats()?;
        if stats.allocated_bytes.saturating_add(request.allocated_size)
            > self.config.quarantine.max_size_bytes
        {
            return Err(PurgeError::Safety(format!(
                "quarantine size limit would be exceeded ({} of {})",
                stats.allocated_bytes, self.config.quarantine.max_size_bytes
            )));
        }

        let id = Uuid::new_v4().to_string();
        let item_dir = self.paths.quarantine_item_dir(&id);
        if !item_dir.starts_with(&self.paths.quarantine_dir) {
            return Err(PurgeError::Safety(
                "invalid quarantine path construction".into(),
            ));
        }
        crate::util::fs::ensure_private_dir(&item_dir)?;
        let payload = item_dir.join("payload");
        let payload_rel = format!("items/{id}/payload");
        let created_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let record = QuarantineRecord {
            id: id.clone(),
            original_path: display_path(&request.path),
            original_path_raw: crate::util::path::path_bytes(&request.path),
            payload_rel: payload_rel.clone(),
            category: request.category.clone(),
            module: request.module.clone(),
            risk: request.risk,
            rule_id: request.rule_id.clone(),
            reason: request.reason.clone(),
            logical_size: request.logical_size,
            allocated_size: request.allocated_size,
            identity: current.clone(),
            status: QuarantineStatus::Pending,
            created_at: created_at.clone(),
            restored_at: None,
            deleted_at: None,
            operation_id,
            error: None,
        };
        let sidecar = Sidecar {
            version: 1,
            id: id.clone(),
            original_path_token: encode_path(&request.path),
            payload_rel: payload_rel.clone(),
            category: request.category.clone(),
            module: request.module.clone(),
            risk: request.risk.label().to_string(),
            rule_id: request.rule_id.clone(),
            reason: request.reason.clone(),
            logical_size: request.logical_size,
            allocated_size: request.allocated_size,
            created_at,
            status: "pending".into(),
            identity: current,
        };
        self.write_sidecar(&item_dir, &sidecar)?;
        if let Err(error) = self.history.insert_quarantine_pending(&record) {
            let _ = std::fs::remove_dir_all(&item_dir);
            return Err(error);
        }
        let transaction = match MoveTransaction::rename(&request.path, &payload) {
            Ok(transaction) => transaction,
            Err(error) => {
                self.mark_failed(&id, &item_dir, &sidecar, &error);
                return Err(error);
            }
        };
        let moved_meta = match std::fs::symlink_metadata(&payload) {
            Ok(metadata) => metadata,
            Err(error) => {
                let _ = transaction.rollback();
                let error = PurgeError::io(&payload, error);
                self.mark_failed(&id, &item_dir, &sidecar, &error);
                return Err(error);
            }
        };
        if !record.identity.matches_metadata(&moved_meta) {
            let _ = transaction.rollback();
            let error = PurgeError::StaleIdentity(display_path(&request.path));
            self.mark_failed(&id, &item_dir, &sidecar, &error);
            return Err(error);
        }
        if let Err(error) =
            self.history
                .set_quarantine_status(&id, QuarantineStatus::Quarantined, None)
        {
            let rollback = transaction.rollback();
            self.mark_failed(&id, &item_dir, &sidecar, &error);
            if let Err(rollback_error) = rollback {
                return Err(PurgeError::Database(format!(
                    "database failed ({error}) and rollback failed ({rollback_error}); payload is at {}",
                    payload.display()
                )));
            }
            return Err(error);
        }
        transaction.commit();
        let mut committed_sidecar = sidecar;
        committed_sidecar.status = "quarantined".into();
        let _ = self.write_sidecar(&item_dir, &committed_sidecar);
        Ok(QuarantineRecord {
            status: QuarantineStatus::Quarantined,
            ..record
        })
    }

    pub fn restore(&self, id: &str, destination: Option<&Path>) -> Result<RestoreOutcome> {
        Uuid::parse_str(id)
            .map_err(|_| PurgeError::InvalidInput(format!("invalid quarantine id: {id}")))?;
        let record = self
            .history
            .get_quarantine(id)?
            .ok_or_else(|| PurgeError::NotFound(id.to_string()))?;
        if record.status != QuarantineStatus::Quarantined {
            return Err(PurgeError::Safety(format!(
                "quarantine item {id} has status {}",
                record.status
            )));
        }
        let item_dir = self.paths.quarantine_item_dir(id);
        self.ensure_item_path(&item_dir)?;
        let payload = item_dir.join("payload");
        if std::fs::symlink_metadata(&payload).is_err() {
            return Err(PurgeError::NotFound(format!(
                "quarantine payload missing for {id}"
            )));
        }
        let original = path_from_bytes(record.original_path_raw.clone());
        let explicit_destination = destination.is_some();
        let destination = destination.map_or(original, Path::to_path_buf);
        if destination.exists() {
            return Ok(RestoreOutcome {
                id: id.to_string(),
                destination: display_path(&destination),
                restored: false,
                error: Some(format!(
                    "refusing to overwrite existing path: {}",
                    destination.display()
                )),
            });
        }
        let destination = if explicit_destination {
            self.policy.validate_restore_destination(&destination)?
        } else {
            self.policy.validate_restore_original(&destination)?
        };
        self.history.set_quarantine_status(
            id,
            QuarantineStatus::Pending,
            Some("restore in progress"),
        )?;
        let transaction = match MoveTransaction::rename(&payload, &destination) {
            Ok(transaction) => transaction,
            Err(error) => {
                let _ = self.history.set_quarantine_status(
                    id,
                    QuarantineStatus::Quarantined,
                    Some(&error.to_string()),
                );
                return Ok(RestoreOutcome {
                    id: id.to_string(),
                    destination: display_path(&destination),
                    restored: false,
                    error: Some(error.to_string()),
                });
            }
        };
        if let Err(error) = self
            .history
            .set_quarantine_status(id, QuarantineStatus::Restored, None)
        {
            let rollback = transaction.rollback();
            let _ = self.history.set_quarantine_status(
                id,
                QuarantineStatus::Quarantined,
                Some(&error.to_string()),
            );
            if let Err(rollback_error) = rollback {
                return Err(PurgeError::Database(format!(
                    "database failed ({error}) and restore rollback failed ({rollback_error})"
                )));
            }
            return Err(error);
        }
        transaction.commit();
        let mut sidecar = self.read_sidecar(&item_dir).unwrap_or(Sidecar {
            version: 1,
            id: id.to_string(),
            original_path_token: encode_path(&destination),
            payload_rel: format!("items/{id}/payload"),
            category: record.category.clone(),
            module: record.module.clone(),
            risk: record.risk.label().to_string(),
            rule_id: record.rule_id.clone(),
            reason: record.reason.clone(),
            logical_size: record.logical_size,
            allocated_size: record.allocated_size,
            created_at: record.created_at.clone(),
            status: "restored".into(),
            identity: record.identity.clone(),
        });
        sidecar.status = "restored".into();
        let _ = self.write_sidecar(&item_dir, &sidecar);
        let _ = std::fs::remove_dir_all(&item_dir);
        Ok(RestoreOutcome {
            id: id.to_string(),
            destination: display_path(&destination),
            restored: true,
            error: None,
        })
    }

    pub fn empty(&self) -> Result<EmptyReport> {
        let mut report = EmptyReport::default();
        let records = self
            .history
            .list_quarantine(Some(QuarantineStatus::Quarantined))?;
        for record in records {
            let item_dir = self.paths.quarantine_item_dir(&record.id);
            let payload = item_dir.join("payload");
            let result = (|| -> Result<u64> {
                self.ensure_item_path(&item_dir)?;
                if !payload.exists() {
                    // A previous interrupted deletion may have removed the
                    // payload. Reconcile the record rather than losing track.
                    self.history.set_quarantine_status(
                        &record.id,
                        QuarantineStatus::Deleted,
                        None,
                    )?;
                    let _ = remove_tree_no_follow(&item_dir);
                    return Ok(0);
                }
                let metadata = std::fs::symlink_metadata(&payload)
                    .map_err(|error| PurgeError::io(&payload, error))?;
                if metadata.file_type().is_symlink() {
                    return Err(PurgeError::Safety(format!(
                        "quarantine payload is a symlink: {}",
                        payload.display()
                    )));
                }
                let freed = remove_tree_no_follow(&payload)?;
                self.history
                    .set_quarantine_status(&record.id, QuarantineStatus::Deleted, None)?;
                let _ = remove_tree_no_follow(&item_dir);
                Ok(freed)
            })();
            match result {
                Ok(freed) => {
                    report.removed_items += 1;
                    report.allocated_bytes_freed =
                        report.allocated_bytes_freed.saturating_add(freed);
                }
                Err(error) => {
                    let message = format!("{}: {error}", record.original_path);
                    let _ = self.history.set_quarantine_status(
                        &record.id,
                        QuarantineStatus::Quarantined,
                        Some(&error.to_string()),
                    );
                    report.failed.push(message);
                }
            }
        }
        Ok(report)
    }

    pub fn inspect(&self, id: &str) -> Result<Option<(QuarantineRecord, PathBuf)>> {
        Uuid::parse_str(id)
            .map_err(|_| PurgeError::InvalidInput(format!("invalid quarantine id: {id}")))?;
        Ok(self.history.get_quarantine(id)?.map(|record| {
            let payload = self.paths.quarantine_item_dir(id).join("payload");
            (record, payload)
        }))
    }

    pub fn stats(&self) -> Result<QuarantineStats> {
        self.history.quarantine_stats()
    }

    pub fn age_days(record: &QuarantineRecord) -> Option<u64> {
        chrono::DateTime::parse_from_rfc3339(&record.created_at)
            .ok()
            .map(|created| {
                chrono::Utc::now()
                    .signed_duration_since(created.with_timezone(&chrono::Utc))
                    .num_days()
                    .max(0) as u64
            })
    }

    fn ensure_item_path(&self, item_dir: &Path) -> Result<()> {
        let root = std::fs::canonicalize(&self.paths.quarantine_dir)
            .map_err(|error| PurgeError::io(&self.paths.quarantine_dir, error))?;
        let canonical =
            std::fs::canonicalize(item_dir).map_err(|error| PurgeError::io(item_dir, error))?;
        if !canonical.starts_with(&root) || canonical == root {
            return Err(PurgeError::Safety(format!(
                "quarantine item escapes quarantine root: {}",
                item_dir.display()
            )));
        }
        let metadata =
            std::fs::symlink_metadata(item_dir).map_err(|error| PurgeError::io(item_dir, error))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(PurgeError::Safety(format!(
                "invalid quarantine item directory: {}",
                item_dir.display()
            )));
        }
        Ok(())
    }

    fn write_sidecar(&self, item_dir: &Path, sidecar: &Sidecar) -> Result<()> {
        let data = serde_json::to_vec_pretty(sidecar).map_err(|error| {
            PurgeError::Message(format!("cannot serialize quarantine metadata: {error}"))
        })?;
        atomic_write(&item_dir.join("meta.json"), &data)
    }

    fn read_sidecar(&self, item_dir: &Path) -> Option<Sidecar> {
        let data = std::fs::read(item_dir.join("meta.json")).ok()?;
        serde_json::from_slice(&data).ok()
    }

    fn mark_failed(&self, id: &str, item_dir: &Path, sidecar: &Sidecar, error: &PurgeError) {
        let _ = self.history.set_quarantine_status(
            id,
            QuarantineStatus::Failed,
            Some(&error.to_string()),
        );
        let mut sidecar = sidecar.clone();
        sidecar.status = "failed".into();
        let _ = self.write_sidecar(item_dir, &sidecar);
        if !item_dir.join("payload").exists() {
            let _ = std::fs::remove_dir_all(item_dir);
        }
    }
}

/// Decodes a quarantine sidecar path token. Exposed for recovery tooling.
pub fn decode_sidecar_original(token: &str) -> Result<PathBuf> {
    decode_path(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("purge-quarantine-test-")
            .tempdir_in("/private/tmp")
            .expect("create test directory under /private/tmp")
    }
    use crate::config::Config;
    use crate::safety::policy::SafetyPolicy;

    fn setup(dir: &Path) -> (AppPaths, History, SafetyPolicy, Config) {
        let home = dir.join("home");
        std::fs::create_dir_all(home.join("Library/Caches")).unwrap();
        let data = home.join("Library/Application Support/Purge");
        let paths = AppPaths {
            home: home.clone(),
            config_dir: home.join(".config/purge"),
            config_file: home.join(".config/purge/config.toml"),
            data_dir: data.clone(),
            db_file: data.join("history.db"),
            last_scan_file: data.join("last_scan.json"),
            quarantine_dir: data.join("Quarantine"),
            log_dir: data.join("logs"),
            log_file: data.join("logs/purge.log"),
            operation_lock_file: data.join("operation.lock"),
            schedule_plist: home.join("Library/LaunchAgents/test.plist"),
        };
        paths.ensure_layout().unwrap();
        let history = History::open(&paths.db_file).unwrap();
        let config = Config::default();
        let policy = SafetyPolicy::new(home, &config);
        (paths, history, policy, config)
    }

    fn request(path: &Path) -> QuarantineRequest {
        let meta = std::fs::symlink_metadata(path).unwrap();
        QuarantineRequest {
            path: path.to_path_buf(),
            identity: FileIdentity::from_metadata(&meta),
            logical_size: meta.len(),
            allocated_size: FileIdentity::from_metadata(&meta).allocated_size,
            category: "Caches".into(),
            module: "system.cache".into(),
            risk: RiskLevel::Safe,
            rule_id: "test".into(),
            reason: "unit test".into(),
        }
    }

    #[test]
    fn quarantine_and_restore_round_trip() {
        let dir = tempdir();
        let (paths, history, policy, config) = setup(dir.path());
        let file = paths.home.join("Library/Caches/com.example/file");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"cache payload").unwrap();
        let engine = QuarantineEngine::new(&paths, &history, &policy, &config);
        let allowed = vec![paths.home.join("Library/Caches")];
        let record = engine.quarantine(&request(&file), &allowed, None).unwrap();
        assert!(!file.exists());
        assert!(paths.quarantine_dir.join(&record.payload_rel).exists());
        let outcome = engine.restore(&record.id, None).unwrap();
        assert!(outcome.restored);
        assert_eq!(std::fs::read(&file).unwrap(), b"cache payload");
    }

    #[test]
    fn restore_never_overwrites() {
        let dir = tempdir();
        let (paths, history, policy, config) = setup(dir.path());
        let file = paths.home.join("Library/Caches/com.example/file");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"original").unwrap();
        let engine = QuarantineEngine::new(&paths, &history, &policy, &config);
        let allowed = vec![paths.home.join("Library/Caches")];
        let record = engine.quarantine(&request(&file), &allowed, None).unwrap();
        std::fs::write(&file, b"new file").unwrap();
        let outcome = engine.restore(&record.id, None).unwrap();
        assert!(!outcome.restored);
        assert_eq!(std::fs::read(&file).unwrap(), b"new file");
        assert!(paths.quarantine_dir.join(&record.payload_rel).exists());
    }
}
