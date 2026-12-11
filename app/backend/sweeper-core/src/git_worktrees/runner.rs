//! Hardened read-only Git process runner (ADR 0006).
//!
//! Every invocation is a direct argv spawn (never a shell, never string
//! interpolation of repository-controlled data), runs with a sanitized
//! environment (inherited `GIT_*` overrides, pagers, editors, and
//! credential helpers cannot leak in), disables repository-controlled
//! configuration influence (`core.fsmonitor`, `core.pager`, hooks,
//! credential helpers, attributes files), passes `safe.directory`
//! explicitly for the exact paths being inspected, runs with
//! `--no-optional-locks` so inspection cannot refresh the index, is
//! bounded by a timeout (child killed on expiry) and by capped output
//! capture, and performs no network operation by construction: only
//! plumbing read queries are ever issued (see `discover`).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Outcome of one bounded Git invocation. `status` is `None` exactly
/// when the child timed out or could not be spawned/awaited.
#[derive(Debug, Default)]
pub struct GitOutput {
    /// Exit code when the child completed normally.
    pub status: Option<i32>,
    /// Captured stdout (capped at the configured bound).
    pub stdout: Vec<u8>,
    /// Captured stderr (capped at the configured bound).
    pub stderr: Vec<u8>,
    /// True when the timeout expired and the child was killed.
    pub timed_out: bool,
    /// True when the executable could not be spawned at all.
    pub spawn_failed: bool,
}

impl GitOutput {
    /// Whether stderr reports Git's dubious-ownership protection.
    pub fn is_dubious_ownership(&self) -> bool {
        String::from_utf8_lossy(&self.stderr)
            .to_ascii_lowercase()
            .contains("dubious ownership")
    }
}

/// Hardened Git invocation factory (see module docs).
#[derive(Debug, Clone)]
pub struct GitRunner {
    executable: PathBuf,
    timeout: Duration,
    max_output_bytes: usize,
}

impl GitRunner {
    /// Build a runner from the inspection configuration.
    pub fn new(config: &super::GitInspectionConfig) -> Self {
        Self {
            executable: config.git_executable.clone(),
            timeout: config.timeout,
            max_output_bytes: config.max_output_bytes.max(1),
        }
    }

    /// Run one read-only plumbing query in `cwd` (the candidate path,
    /// passed only as the child working directory) with `safe_directory`
    /// paths granted explicitly. `args` are fixed plumbing arguments
    /// plus already-validated object ids; never shell text.
    pub fn run(&self, cwd: &Path, safe_directory: &[&Path], args: &[&str]) -> GitOutput {
        let mut command = self.base_command(cwd, safe_directory);
        command.args(args);
        match command.spawn() {
            Ok(child) => self.await_bounded(child),
            Err(_) => GitOutput {
                spawn_failed: true,
                ..GitOutput::default()
            },
        }
    }

    /// Assemble the hardened argv/environment shell shared by every run:
    /// direct spawn, sanitized environment, neutralized repo config,
    /// explicit `safe.directory`, and `--no-optional-locks`.
    fn base_command(&self, cwd: &Path, safe_directory: &[&Path]) -> Command {
        let mut cmd = Command::new(&self.executable);
        cmd.current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_SYSTEM", "NUL")
            .env("GIT_CONFIG_GLOBAL", "NUL")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_PAGER", "cat")
            .env("PAGER", "cat")
            .env("TERM", "dumb")
            .arg("--no-optional-locks");
        // Repository-controlled config influence is neutralized here, on
        // the command line (highest precedence), never trusted from disk.
        for cfg in [
            "-c",
            "core.pager=cat",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=NUL",
            "-c",
            "core.attributesFile=NUL",
            "-c",
            "credential.helper=",
        ] {
            cmd.arg(cfg);
        }
        // PATH is the one inherited variable the child legitimately
        // needs (helper discovery); everything else is rebuilt above.
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        for dir in safe_directory {
            cmd.arg("-c");
            cmd.arg(format!("safe.directory={}", dir.display()));
        }
        cmd
    }

    /// Wait for the child under the timeout, draining capped output on
    /// reader threads so a verbose child can never fill memory or block
    /// on a full pipe while we poll.
    fn await_bounded(&self, mut child: Child) -> GitOutput {
        let stdout_thread = child.stdout.take().map(|mut pipe| {
            let cap = self.max_output_bytes;
            std::thread::spawn(move || read_capped(&mut pipe, cap))
        });
        let stderr_thread = child.stderr.take().map(|mut pipe| {
            let cap = self.max_output_bytes;
            std::thread::spawn(move || read_capped(&mut pipe, cap))
        });
        let deadline = Instant::now() + self.timeout;
        let (status, timed_out) = self.wait_until(&mut child, deadline);
        GitOutput {
            status,
            stdout: join_capped(stdout_thread),
            stderr: join_capped(stderr_thread),
            timed_out,
            spawn_failed: false,
        }
    }

    /// Poll `try_wait` until exit or deadline; on expiry, kill the child
    /// (bounded inspection: a hung Git never stalls discovery).
    fn wait_until(&self, child: &mut Child, deadline: Instant) -> (Option<i32>, bool) {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return (status.code(), false),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return (None, true);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return (None, false),
            }
        }
    }
}

/// Drain a pipe to EOF keeping at most `cap` bytes (excess is read and
/// discarded so the child never blocks on a full pipe).
fn read_capped(pipe: &mut impl Read, cap: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < cap {
                    let keep = (cap - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..keep]);
                }
            }
            Err(_) => break,
        }
    }
    buf
}

fn join_capped(handle: Option<std::thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    handle.and_then(|h| h.join().ok()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_worktrees::GitInspectionConfig;

    #[test]
    fn missing_executable_reports_spawn_failure_not_panic() {
        let config = GitInspectionConfig {
            git_executable: PathBuf::from("definitely-not-a-real-git-binary-xyz"),
            ..GitInspectionConfig::default()
        };
        let runner = GitRunner::new(&config);
        let out = runner.run(Path::new("."), &[], &["--version"]);
        assert!(out.spawn_failed);
        assert_eq!(out.status, None);
    }

    #[test]
    fn read_capped_keeps_prefix_and_stops_at_cap() {
        let mut input: &[u8] = b"abcdefghij";
        let kept = read_capped(&mut input, 4);
        assert_eq!(kept, b"abcd");
    }
}
