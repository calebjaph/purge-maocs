use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::{PurgeError, Result};

const OUTPUT_LIMIT: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub program: String,
    pub args: Vec<String>,
    pub status: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub duration: Duration,
}

impl ExecOutput {
    #[must_use]
    pub fn summary(&self) -> String {
        let code = self
            .status
            .map_or_else(|| "signal".to_string(), |status| status.to_string());
        let stderr = self.stderr.trim();
        if stderr.is_empty() {
            format!("{} exited with status {code}", self.program)
        } else {
            format!("{} exited with status {code}: {stderr}", self.program)
        }
    }
}

/// Executes an external tool with a hard timeout and bounded output capture.
///
/// In particular, this prevents `docker` or `brew` calls from hanging a
/// scan, and prevents their output from growing memory without bound.
pub fn run_capture(
    program: &str,
    args: &[&str],
    timeout: Duration,
    stdin_null: bool,
) -> Result<ExecOutput> {
    let os_args: Vec<std::ffi::OsString> = args.iter().map(std::ffi::OsString::from).collect();
    run_capture_os(
        std::ffi::OsStr::new(program),
        &os_args,
        timeout,
        stdin_null,
    )
}

/// OsString variant used for non-UTF-8 paths in safety-critical checks.
pub fn run_capture_os(
    program: &std::ffi::OsStr,
    args: &[std::ffi::OsString],
    timeout: Duration,
    _stdin_null: bool,
) -> Result<ExecOutput> {
    let started = Instant::now();
    let mut command = Command::new(program);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null());
    let mut child = command.spawn().map_err(|error| PurgeError::ExternalTool {
        tool: program.to_string_lossy().into_owned(),
        message: error.to_string(),
    })?;

    let stdout = child
        .stdout
        .take()
        .map(|stream| std::thread::spawn(move || read_bounded(stream, OUTPUT_LIMIT)));
    let stderr = child
        .stderr
        .take()
        .map(|stream| std::thread::spawn(move || read_bounded(stream, OUTPUT_LIMIT)));

    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => {
                let _ = child.kill();
                return Err(PurgeError::ExternalTool {
                    tool: program.to_string_lossy().into_owned(),
                    message: error.to_string(),
                });
            }
        }
    }
    let status = child.wait().ok().and_then(|status| status.code());
    let stdout = stdout
        .and_then(|handle| handle.join().ok())
        .map_or_else(String::new, |bytes| {
            String::from_utf8_lossy(&bytes).into_owned()
        });
    let stderr = stderr
        .and_then(|handle| handle.join().ok())
        .map_or_else(String::new, |bytes| {
            String::from_utf8_lossy(&bytes).into_owned()
        });

    Ok(ExecOutput {
        program: program.to_string_lossy().into_owned(),
        args: args
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect(),
        success: status == Some(0) && !timed_out,
        status,
        stdout,
        stderr,
        timed_out,
        duration: started.elapsed(),
    })
}

fn read_bounded(mut stream: impl Read, limit: usize) -> Vec<u8> {
    let mut output = Vec::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                let remaining = limit.saturating_sub(output.len());
                if remaining > 0 {
                    output.extend_from_slice(&buffer[..read.min(remaining)]);
                }
            }
            Err(_) => break,
        }
    }
    output
}

/// Locates an executable without invoking a shell.
#[must_use]
pub fn which(program: &str) -> Option<PathBuf> {
    if program.contains('/') {
        let path = PathBuf::from(program);
        return executable(&path).then_some(path);
    }
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(program);
        if executable(&candidate) {
            return Some(candidate);
        }
    }
    let fallbacks = [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ];
    for directory in fallbacks {
        let candidate = Path::new(directory).join(program);
        if executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[must_use]
pub fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|metadata| {
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    })
}

/// Runs a command and returns its full output, treating a non-zero exit as an error.
pub fn run_checked(program: &str, args: &[&str], timeout: Duration) -> Result<ExecOutput> {
    let output = run_capture(program, args, timeout, true)?;
    if output.timed_out {
        return Err(PurgeError::ExternalTool {
            tool: program.to_string(),
            message: format!("timed out after {timeout:?}"),
        });
    }
    if !output.success {
        return Err(PurgeError::ExternalTool {
            tool: program.to_string(),
            message: output.summary(),
        });
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn captures_output() {
        let output = run_capture("/bin/echo", &["hello"], Duration::from_secs(1), true).unwrap();
        assert!(output.success);
        assert_eq!(output.stdout.trim(), "hello");
    }

    #[test]
    fn times_out() {
        let output = run_capture("/bin/sleep", &["2"], Duration::from_millis(50), true).unwrap();
        assert!(output.timed_out);
        assert!(!output.success);
    }
}
