use std::path::{Path, PathBuf};
use std::time::Duration;

use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};

use crate::error::{IoContext, PurgeError, Result};
use crate::storage::AppPaths;
use crate::util::exec::run_capture;
use crate::util::fs::atomic_write;

const LABEL: &str = "com.purge-cli.scan";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleInfo {
    pub installed: bool,
    pub path: PathBuf,
    pub weekly: Option<bool>,
    pub arguments: Vec<String>,
    pub warning: String,
}

/// A scheduled task is scan-and-report only. It can never enable permanent
/// deletion, quarantine emptying, or any cleaning subcommand.
pub fn install(paths: &AppPaths, weekly: bool) -> Result<ScheduleInfo> {
    let executable = std::env::current_exe().map_err(|error| PurgeError::io("purge", error))?;
    let arguments = vec![
        executable.display().to_string(),
        "scan".into(),
        "--json".into(),
        "--quiet".into(),
    ];
    let mut dictionary = Dictionary::new();
    dictionary.insert("Label".into(), Value::String(LABEL.into()));
    dictionary.insert(
        "ProgramArguments".into(),
        Value::Array(
            arguments
                .iter()
                .map(|argument| Value::String(argument.clone()))
                .collect(),
        ),
    );
    dictionary.insert("RunAtLoad".into(), Value::Boolean(false));
    dictionary.insert("ProcessType".into(), Value::String("Background".into()));
    let mut interval = Dictionary::new();
    if weekly {
        interval.insert("Weekday".into(), Value::Integer(1.into()));
    }
    interval.insert("Hour".into(), Value::Integer(3.into()));
    interval.insert("Minute".into(), Value::Integer(0.into()));
    dictionary.insert("StartCalendarInterval".into(), Value::Dictionary(interval));
    paths.ensure_layout()?;
    dictionary.insert(
        "StandardOutPath".into(),
        Value::String(
            paths
                .log_dir
                .join("scheduled-scan.log")
                .display()
                .to_string(),
        ),
    );
    dictionary.insert(
        "StandardErrorPath".into(),
        Value::String(
            paths
                .log_dir
                .join("scheduled-scan.err.log")
                .display()
                .to_string(),
        ),
    );
    let value = Value::Dictionary(dictionary);
    let mut bytes = Vec::new();
    value
        .to_writer_xml(&mut bytes)
        .map_err(|error| PurgeError::Message(format!("cannot serialize launchd plist: {error}")))?;
    if let Some(parent) = paths.schedule_plist.parent() {
        std::fs::create_dir_all(parent).io_context(parent)?;
    }
    atomic_write(&paths.schedule_plist, &bytes)?;
    // bootstrap is best-effort; at next login launchd will load the agent.
    let uid = crate::platform::macos::darwin::euid();
    let _ = run_capture(
        "launchctl",
        &[
            "bootstrap",
            &format!("gui/{uid}"),
            &paths.schedule_plist.display().to_string(),
        ],
        Duration::from_secs(10),
        true,
    );
    Ok(ScheduleInfo {
        installed: true,
        path: paths.schedule_plist.clone(),
        weekly: Some(weekly),
        arguments,
        warning: "Scheduled tasks run scans and write reports only; they never clean.".into(),
    })
}

pub fn remove(paths: &AppPaths) -> Result<bool> {
    if !paths.schedule_plist.exists() {
        return Ok(false);
    }
    let uid = crate::platform::macos::darwin::euid();
    let _ = run_capture(
        "launchctl",
        &[
            "bootout",
            &format!("gui/{uid}"),
            &paths.schedule_plist.display().to_string(),
        ],
        Duration::from_secs(10),
        true,
    );
    std::fs::remove_file(&paths.schedule_plist).io_context(&paths.schedule_plist)?;
    Ok(true)
}

pub fn inspect(paths: &AppPaths) -> Result<ScheduleInfo> {
    if !paths.schedule_plist.exists() {
        return Ok(ScheduleInfo {
            installed: false,
            path: paths.schedule_plist.clone(),
            weekly: None,
            arguments: Vec::new(),
            warning: "No Purge LaunchAgent is installed.".into(),
        });
    }
    let value = plist::Value::from_file(&paths.schedule_plist)
        .map_err(|error| PurgeError::Config(format!("invalid LaunchAgent plist: {error}")))?;
    let dictionary = value
        .as_dictionary()
        .ok_or_else(|| PurgeError::Config("LaunchAgent plist is not a dictionary".into()))?;
    let arguments = dictionary
        .get("ProgramArguments")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_string)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let weekly = dictionary
        .get("StartCalendarInterval")
        .and_then(Value::as_dictionary)
        .and_then(|dict| dict.get("Weekday"))
        .and_then(Value::as_signed_integer)
        .map(|weekday| weekday == 1);
    Ok(ScheduleInfo {
        installed: true,
        path: paths.schedule_plist.clone(),
        weekly,
        arguments,
        warning: "Scheduled tasks run scans and write reports only; they never clean.".into(),
    })
}

#[must_use]
pub fn plist_label() -> &'static str {
    LABEL
}

#[allow(dead_code)]
fn _path_marker(_: &Path) {}
