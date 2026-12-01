use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{PurgeError, Result};
use crate::util::exec::{ExecOutput, run_capture, which};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerReport {
    pub available: bool,
    pub daemon_reachable: bool,
    pub system_df: Option<String>,
    pub dangling_images: Vec<String>,
    pub stopped_containers: Vec<String>,
    pub volumes: Vec<String>,
    pub unused_volumes: Vec<String>,
    pub networks: Vec<String>,
    pub warnings: Vec<String>,
}

#[must_use]
pub fn detect() -> bool {
    which("docker").is_some()
}

fn docker(args: &[&str], timeout_secs: u64) -> Result<ExecOutput> {
    let path = which("docker").ok_or_else(|| {
        PurgeError::Unavailable("Docker CLI is not installed (Docker Desktop is optional)".into())
    })?;
    run_capture(
        &path.to_string_lossy(),
        args,
        Duration::from_secs(timeout_secs),
        true,
    )
}

pub fn inspect() -> DockerReport {
    if !detect() {
        return DockerReport {
            available: false,
            daemon_reachable: false,
            system_df: None,
            dangling_images: Vec::new(),
            stopped_containers: Vec::new(),
            volumes: Vec::new(),
            unused_volumes: Vec::new(),
            networks: Vec::new(),
            warnings: vec!["Docker CLI not found; module skipped".into()],
        };
    }
    let mut reports = DockerReport {
        available: true,
        daemon_reachable: false,
        system_df: None,
        dangling_images: Vec::new(),
        stopped_containers: Vec::new(),
        volumes: Vec::new(),
        unused_volumes: Vec::new(),
        networks: Vec::new(),
        warnings: Vec::new(),
    };
    match docker(&["system", "df"], 8) {
        Ok(output) if output.success => {
            reports.daemon_reachable = true;
            reports.system_df = Some(output.stdout.trim().to_string());
        }
        Ok(output) => reports
            .warnings
            .push(format!("Docker daemon unavailable: {}", output.summary())),
        Err(error) => reports.warnings.push(error.to_string()),
    }
    if !reports.daemon_reachable {
        return reports;
    }
    if let Ok(output) = docker(
        &[
            "image",
            "ls",
            "--filter",
            "dangling=true",
            "--format",
            "{{.ID}} {{.Size}}",
        ],
        10,
    ) && output.success
    {
        reports.dangling_images = nonempty_lines(&output.stdout);
    }
    if let Ok(output) = docker(
        &[
            "ps",
            "-a",
            "--filter",
            "status=exited",
            "--format",
            "{{.ID}} {{.Names}} {{.Status}}",
        ],
        10,
    ) && output.success
    {
        reports.stopped_containers = nonempty_lines(&output.stdout);
    }
    if let Ok(output) = docker(&["volume", "ls", "--format", "{{.Name}}"], 10)
        && output.success
    {
        reports.volumes = nonempty_lines(&output.stdout);
    }
    reports
}

fn nonempty_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Commands are explicit and never include volumes or `system prune -a`.
#[must_use]
pub fn cleanup_commands(deep: bool) -> Vec<Vec<&'static str>> {
    let mut commands = vec![vec!["builder", "prune", "-f"], vec!["image", "prune", "-f"]];
    if deep {
        commands.push(vec!["container", "prune", "-f"]);
    }
    commands
}

pub fn run_cleanup(deep: bool) -> Result<Vec<ExecOutput>> {
    if !detect() {
        return Err(PurgeError::Unavailable(
            "Docker CLI is not installed".into(),
        ));
    }
    let mut outputs = Vec::new();
    for args in cleanup_commands(deep) {
        let output = docker(&args, 300)?;
        outputs.push(output);
    }
    Ok(outputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_prunes_volumes_or_all_images() {
        let commands = cleanup_commands(true);
        let joined = commands
            .iter()
            .flatten()
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!joined.contains("volumes"));
        assert!(!joined.contains("-a"));
        assert!(!joined.contains("system"));
    }
}
