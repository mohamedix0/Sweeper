//! Hardened read-only Git process runner (ADR 0006).
//!
//! Every invocation is a direct argv spawn (never a shell, never string
//! interpolation of repository-controlled data), runs with a sanitized
//! environment (inherited `GIT_*` overrides, pagers, editors, and
//! credential helpers cannot leak in), disables repository-controlled
//! configuration influence (`core.fsmonitor`, `core.pager`, hooks,
//! credential helpers, attributes files), neutralizes repository-defined
//! `filter.<name>.clean`/`smudge`/`process` drivers before any `status`
//! run (a tracked `.gitattributes` can otherwise select a program from
//! local config that status would execute while hashing), passes
//! `safe.directory` explicitly for the exact paths being inspected, runs
//! with `--no-optional-locks` so inspection cannot refresh the index, is
//! bounded by a timeout (child killed on expiry) and by capped output
//! capture — output past the cap is flagged `truncated` so callers treat
//! it as incomplete evidence, never as a complete prefix — and performs
//! no network operation by construction: only plumbing read queries are
//! ever issued (see `discover`).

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
    /// True when stdout exceeded the capture cap and the tail was
    /// discarded: the captured prefix is INCOMPLETE evidence and must
    /// never be classified from (e.g. a truncated `git cherry` prefix
    /// of all-equivalent lines is not `LikelyMerged`).
    pub truncated: bool,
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
        // `status` hashes working-tree files through clean filters; a
        // tracked `.gitattributes` can select a driver program defined
        // in repository-local config. Enumerate every defined driver
        // read-only and override each to the empty (identity) driver
        // before status may run; if the enumeration itself cannot be
        // proven complete, refuse to run status at all (fail closed).
        if args.first() == Some(&"status") {
            match self.filter_driver_names(cwd, safe_directory) {
                Some(names) => add_filter_overrides(&mut command, &names),
                None => return GitOutput::default(),
            }
        }
        command.args(args);
        match command.spawn() {
            Ok(child) => self.await_bounded(child),
            Err(_) => GitOutput {
                spawn_failed: true,
                ..GitOutput::default()
            },
        }
    }

    /// Names of every `filter.<name>.clean|smudge|process` driver in the
    /// effective (global/system-sanitized) config, read via
    /// `git config --get-regexp` — a query that executes no driver.
    /// `None` when the enumeration cannot be proven complete.
    fn filter_driver_names(&self, cwd: &Path, safe_directory: &[&Path]) -> Option<Vec<String>> {
        let mut command = self.base_command(cwd, safe_directory);
        command.args(["config", "-z", "--get-regexp", FILTER_DRIVER_RE]);
        let out = self.await_bounded(command.spawn().ok()?);
        if out.spawn_failed {
            return None;
        }
        if out.timed_out {
            return None;
        }
        if out.truncated {
            return None;
        }
        match out.status {
            Some(0) => parse_filter_driver_names(&out.stdout),
            Some(1) => Some(Vec::new()), // exit 1: no matching config keys.
            _ => None,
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
        add_neutralized_config(&mut cmd);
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
        let (stdout, truncated) = join_capped(stdout_thread);
        GitOutput {
            status,
            stdout,
            stderr: join_capped(stderr_thread).0,
            timed_out,
            spawn_failed: false,
            truncated,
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
/// discarded so the child never blocks on a full pipe). Returns the kept
/// prefix and whether anything was discarded (truncated evidence).
fn read_capped(pipe: &mut impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < cap {
                    let keep = (cap - buf.len()).min(n);
                    truncated |= keep < n;
                    buf.extend_from_slice(&chunk[..keep]);
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (buf, truncated)
}

fn join_capped(handle: Option<std::thread::JoinHandle<(Vec<u8>, bool)>>) -> (Vec<u8>, bool) {
    handle
        .and_then(|h| h.join().ok())
        .unwrap_or((Vec::new(), false))
}

/// Neutralize repository-controlled config influence on the command
/// line (highest precedence), never trusted from disk.
fn add_neutralized_config(cmd: &mut Command) {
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
}

/// `--get-regexp` pattern matching every filter-driver config key.
const FILTER_DRIVER_RE: &str = r"^filter\..*\.(clean|smudge|process)$";

/// Append `-c filter.<name>.clean=` / `.smudge=` / `.process=` for every
/// enumerated driver. The empty value is Git's identity driver: for
/// clean/smudge it is a pass-through, and an empty process value
/// disables the long-running protocol entirely (probed on Git 2.55:
/// status output is unchanged and no driver program runs; overriding
/// process with a plain command would instead break its handshake).
fn add_filter_overrides(command: &mut Command, names: &[String]) {
    for name in names {
        for kind in ["clean", "smudge", "process"] {
            command.arg("-c");
            command.arg(format!("filter.{name}.{kind}="));
        }
    }
}

/// Driver names from `-z` `--get-regexp` output (`key\nvalue\0` entries),
/// validated and deduped. `None` when any filter-driver-shaped key
/// (`filter.<name>.clean|smudge|process`) carries a name that fails
/// validation: enumeration is then unprovable, because the raw name
/// cannot safely become an override either (a `-c` argument splits at
/// the first `=`, and a subsection can contain one) — so `status` must
/// be refused outright rather than run that driver. Non-filter keys
/// (impossible from the `--get-regexp` pattern, tolerated here) are
/// ignored.
fn parse_filter_driver_names(stdout: &[u8]) -> Option<Vec<String>> {
    let text = String::from_utf8_lossy(stdout);
    let mut names: Vec<String> = Vec::new();
    for entry in text.split('\0').filter(|entry| !entry.is_empty()) {
        let key = entry.split('\n').next().unwrap_or("");
        match filter_driver_name(key) {
            Some(name) => {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            None if is_filter_driver_key(key) => return None,
            None => {}
        }
    }
    Some(names)
}

/// Whether `key` has the `filter.<name>.clean|smudge|process` shape a
/// `--get-regexp` driver enumeration can return (regardless of whether
/// `<name>` itself is usable).
fn is_filter_driver_key(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("filter.") else {
        return false;
    };
    rest.ends_with(".clean") || rest.ends_with(".smudge") || rest.ends_with(".process")
}

fn filter_driver_name(key: &str) -> Option<String> {
    let rest = key.strip_prefix("filter.")?;
    let name = rest
        .strip_suffix(".clean")
        .or_else(|| rest.strip_suffix(".smudge"))
        .or_else(|| rest.strip_suffix(".process"))?;
    valid_filter_name(name).then(|| name.to_string())
}

fn valid_filter_name(name: &str) -> bool {
    let nonempty = !name.is_empty();
    let bounded = name.len() <= 128;
    let no_leading_dot = !name.starts_with('.');
    let no_trailing_dot = !name.ends_with('.');
    let no_double_dot = !name.contains("..");
    let charset_ok = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    [
        nonempty,
        bounded,
        no_leading_dot,
        no_trailing_dot,
        no_double_dot,
        charset_ok,
    ]
    .iter()
    .all(|check| *check)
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
    fn read_capped_keeps_prefix_and_reports_truncation() {
        let mut input: &[u8] = b"abcdefghij";
        let (kept, truncated) = read_capped(&mut input, 4);
        assert_eq!(kept, b"abcd");
        assert!(truncated, "discarded tail must flag truncation");
        let mut exact: &[u8] = b"abcd";
        assert_eq!(read_capped(&mut exact, 4), (b"abcd".to_vec(), false));
    }

    #[test]
    fn filter_driver_names_fail_closed_on_invalid_driver_names() {
        // A driver-shaped key whose name fails validation (double dot,
        // embedded space) makes enumeration unprovable: the raw name
        // must never be used as an override (a `-c` argument splits at
        // the first `=`, and a subsection can contain one), so the
        // whole enumeration is refused and status never runs.
        let dotted = b"filter.lfs.clean\ngit-lfs clean\0filter.bad..name.clean\nx\0";
        assert_eq!(parse_filter_driver_names(dotted), None);
        let spaced = b"filter.has space.clean\nx\0";
        assert_eq!(parse_filter_driver_names(spaced), None);
    }

    #[test]
    fn filter_driver_names_dedupe_valid_names_and_ignore_other_keys() {
        let raw = b"filter.lfs.clean\ngit-lfs clean\0filter.evil.smudge\ntee x\0filter.evil.process\ntee x\0filter.lfs.process\ny\0core.pager\ncat\0";
        assert_eq!(
            parse_filter_driver_names(raw),
            Some(vec!["lfs".to_string(), "evil".to_string()])
        );
        assert_eq!(parse_filter_driver_names(b""), Some(Vec::new()));
    }
}
