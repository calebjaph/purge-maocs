#![allow(dead_code)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

use serde_json::Value;
use tempfile::TempDir;

pub struct TestEnv {
    pub temp: TempDir,
    pub home: PathBuf,
    pub data: PathBuf,
    pub config: PathBuf,
}

impl TestEnv {
    pub fn new(prefix: &str) -> Self {
        let temp = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in("/private/tmp")
            .expect("create isolated test directory");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let config = temp.path().join("config");
        std::fs::create_dir_all(home.join("Library/Caches")).unwrap();
        std::fs::create_dir_all(home.join("Library/Logs")).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&config).unwrap();
        Self {
            temp,
            home,
            data,
            config,
        }
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_purge"));
        command
            .args(args)
            .current_dir(self.temp.path())
            .env("PURGE_HOME", &self.home)
            .env("PURGE_DATA_DIR", &self.data)
            .env("PURGE_CONFIG_DIR", &self.config)
            .env("NO_COLOR", "1")
            .env_remove("RUST_LOG");
        command
    }

    pub fn output(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run purge")
    }

    pub fn json(&self, args: &[&str]) -> Value {
        let output = self.output(args);
        assert!(
            output.status.success(),
            "purge {:?} failed with {:?}\nstdout:\n{}\nstderr:\n{}",
            args,
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "invalid JSON from purge {:?}: {error}\nstdout:\n{}",
                args,
                String::from_utf8_lossy(&output.stdout)
            )
        })
    }

    pub fn age_tree(&self, path: &Path, days: u64) {
        let modified = SystemTime::now() - Duration::from_secs(days * 86_400);
        let mut directories = Vec::new();
        age_recursive(path, modified, &mut directories);
        for directory in directories.into_iter().rev() {
            let file = std::fs::File::open(&directory).unwrap();
            file.set_times(std::fs::FileTimes::new().set_modified(modified))
                .unwrap();
        }
    }

    pub fn cache_dir(&self, name: &str) -> PathBuf {
        self.home.join("Library/Caches").join(name)
    }

    pub fn app_paths(&self) -> purge::storage::AppPaths {
        purge::storage::AppPaths {
            home: self.home.clone(),
            config_dir: self.config.clone(),
            config_file: self.config.join("config.toml"),
            data_dir: self.data.clone(),
            db_file: self.data.join("history.db"),
            last_scan_file: self.data.join("last_scan.json"),
            quarantine_dir: self.data.join("Quarantine"),
            log_dir: self.data.join("logs"),
            log_file: self.data.join("logs/purge.log"),
            operation_lock_file: self.data.join("operation.lock"),
            schedule_plist: self
                .home
                .join("Library/LaunchAgents/com.purge-cli.scan.plist"),
        }
    }

    pub fn env_pairs(&self) -> Vec<(String, OsString)> {
        vec![
            ("PURGE_HOME".into(), self.home.as_os_str().to_owned()),
            ("PURGE_DATA_DIR".into(), self.data.as_os_str().to_owned()),
            (
                "PURGE_CONFIG_DIR".into(),
                self.config.as_os_str().to_owned(),
            ),
            ("NO_COLOR".into(), "1".into()),
        ]
    }
}

fn age_recursive(path: &Path, modified: SystemTime, directories: &mut Vec<PathBuf>) {
    let metadata = std::fs::symlink_metadata(path).unwrap();
    if metadata.is_dir() {
        directories.push(path.to_path_buf());
        for entry in std::fs::read_dir(path).unwrap().flatten() {
            age_recursive(&entry.path(), modified, directories);
        }
    } else if metadata.is_file() {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
    }
}

pub fn find_candidate<'a>(report: &'a Value, path: &Path) -> Option<&'a Value> {
    report["candidates"]
        .as_array()?
        .iter()
        .find(|candidate| candidate["path"].as_str() == Some(&path.display().to_string()))
}
