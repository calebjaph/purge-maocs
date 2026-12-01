use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sysinfo::System;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub executable: Option<PathBuf>,
    pub command: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ProcessSnapshot {
    processes: Vec<ProcessInfo>,
}

impl ProcessSnapshot {
    #[must_use]
    pub fn capture() -> Self {
        let mut system = match System::new() {
            Ok(system) => system,
            Err(_) => {
                return Self {
                    processes: Vec::new(),
                };
            }
        };
        system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut processes = Vec::new();
        for (pid, process) in system.processes() {
            let name = process.name().to_string_lossy().into_owned();
            processes.push(ProcessInfo {
                pid: pid.as_u32(),
                name,
                executable: process.exe().map(Path::to_path_buf),
                command: process
                    .cmd()
                    .iter()
                    .map(|part| part.to_string_lossy().into_owned())
                    .collect(),
            });
        }
        processes.sort_by_key(|process| process.pid);
        Self { processes }
    }

    #[must_use]
    pub fn matched(&self, patterns: &[&str]) -> Option<&ProcessInfo> {
        let normalized_patterns: Vec<String> = patterns.iter().map(|p| normalize(p)).collect();
        self.processes.iter().find(|process| {
            let name = normalize(&process.name);
            normalized_patterns.iter().any(|pattern| {
                name == *pattern
                    || (pattern.len() >= 5 && (name.contains(pattern) || pattern.contains(&name)))
            })
        })
    }

    #[must_use]
    pub fn is_any_running(&self, patterns: &[&str]) -> bool {
        self.matched(patterns).is_some()
    }

    #[must_use]
    pub fn all(&self) -> &[ProcessInfo] {
        &self.processes
    }
}

fn normalize(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpenFileStatus {
    pub checked: bool,
    pub is_open: bool,
    pub processes: Vec<String>,
    pub note: Option<String>,
}

/// Checks whether processes hold files open below `path`.
///
/// `lsof +D` is bounded by a timeout and used only immediately before a
/// destructive operation. If the check cannot be completed, SAFE candidates
/// are skipped by the cleaner rather than assuming the path is idle.
#[must_use]
pub fn open_files_under(path: &Path, timeout: Duration) -> OpenFileStatus {
    let Some(lsof) = crate::util::exec::which("lsof") else {
        return OpenFileStatus {
            checked: false,
            note: Some("lsof not found".into()),
            ..OpenFileStatus::default()
        };
    };
    use std::ffi::OsString;
    let mut args: Vec<OsString> = ["-nP", "-Fpc"]
        .into_iter()
        .map(OsString::from)
        .collect();
    if path.is_dir() {
        args.push(OsString::from("+D"));
    } else {
        args.push(OsString::from("--"));
    }
    args.push(path.as_os_str().to_os_string());
    let output = match crate::util::exec::run_capture_os(
        lsof.as_os_str(),
        &args,
        timeout,
        true,
    ) {
        Ok(output) => output,
        Err(error) => {
            return OpenFileStatus {
                checked: false,
                note: Some(error.to_string()),
                ..OpenFileStatus::default()
            };
        }
    };
    if output.timed_out {
        return OpenFileStatus {
            checked: false,
            note: Some("lsof timed out".into()),
            ..OpenFileStatus::default()
        };
    }
    let mut processes = Vec::new();
    for line in output.stdout.lines() {
        if let Some(command) = line.strip_prefix('c') {
            if !command.is_empty() {
                processes.push(command.to_string());
            }
        }
    }
    // lsof exits 1 when no file is open, which is not an error for this check.
    let checked = output.status == Some(0) || output.status == Some(1);
    processes.sort();
    processes.dedup();
    OpenFileStatus {
        checked,
        is_open: !processes.is_empty(),
        processes,
        note: if checked {
            None
        } else {
            Some(output.summary())
        },
    }
}

#[must_use]
pub fn browser_active(snapshot: &ProcessSnapshot) -> Vec<&'static str> {
    let browsers = [
        ("Safari", &["Safari"][..]),
        ("Chrome", &["Google Chrome", "Chrome"][..]),
        ("Chromium", &["Chromium"][..]),
        ("Firefox", &["firefox"][..]),
        ("Edge", &["Microsoft Edge"][..]),
        ("Brave", &["Brave Browser", "Brave"][..]),
        ("Arc", &["Arc"][..]),
        ("Opera", &["Opera"][..]),
    ];
    browsers
        .iter()
        .filter_map(|(label, patterns)| snapshot.is_any_running(patterns).then_some(*label))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_matches_current_test_process() {
        let snapshot = ProcessSnapshot::capture();
        assert!(!snapshot.all().is_empty());
    }

    #[test]
    fn open_file_is_detected() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let _open = std::fs::File::open(file.path()).unwrap();
        let status = open_files_under(file.path(), Duration::from_secs(3));
        assert!(status.checked, "lsof check failed: {status:?}");
        assert!(status.is_open);
    }
}
