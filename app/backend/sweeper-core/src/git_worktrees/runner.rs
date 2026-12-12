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
//! local config that status would execute while hashing; enumeration
//! covers the superproject and every initialized submodule reachable
//! through index gitlinks, and status is refused when enumeration
//! cannot be proven complete), passes
//! `safe.directory` explicitly for the exact paths being inspected, runs
//! with `--no-optional-locks` so inspection cannot refresh the index, is
//! bounded by a timeout (child killed on expiry; stream collection is
//! deadline-bounded over channels with detached readers, so descendants
//! holding a pipe cannot block the caller) and by capped output
//! capture — output past the cap is flagged `truncated` so callers treat
//! it as incomplete evidence, never as a complete prefix — and performs
//! no network operation by construction: only plumbing read queries are
//! ever issued (see `discover`), and promisor lazy fetching is disabled
//! (`GIT_NO_LAZY_FETCH=1`) so partial-clone missing objects fail closed
//! instead of fetching.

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

    /// Names of every `filter.<name>.clean|smudge|process` driver in
    /// the effective config of `cwd` AND of every initialized
    /// submodule reachable from it (nested ones included): `status`
    /// recurses into submodules and would otherwise execute a driver
    /// defined only in a submodule's own config. Submodules are
    /// enumerated from index gitlinks (`ls-files --stage`, which lists
    /// exactly the entries status recurses into; the stream is filtered
    /// to gitlinks as it arrives so ordinary entries never consume the
    /// evidence budget) and their configs are read with
    /// `git config --get-regexp` — queries that execute no driver.
    /// `None` when enumeration anywhere cannot be proven complete
    /// (status is then refused, fail-closed).
    fn filter_driver_names(&self, cwd: &Path, safe_directory: &[&Path]) -> Option<Vec<String>> {
        let enumeration = DriverEnumeration::new(self, safe_directory, cwd.to_path_buf());
        enumeration.enumerate()
    }

    /// Driver names defined in one repository's effective config.
    fn driver_names_in(&self, cwd: &Path, safe_directory: &[&Path]) -> Option<Vec<String>> {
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

    /// Index gitlink paths (`160000` entries) of one repository —
    /// the submodules `status` may recurse into. The `ls-files`
    /// stream is filtered as it arrives: ordinary entries are
    /// discarded on the fly and only gitlink entries are retained, so
    /// a large index cannot spend the evidence budget (or memory) on
    /// files no submodule could hide behind. `None` when the listing
    /// cannot be proven complete, or the retained gitlink evidence
    /// itself exceeds the output budget.
    fn gitlink_paths(&self, cwd: &Path, safe_directory: &[&Path]) -> Option<Vec<String>> {
        let mut command = self.base_command(cwd, safe_directory);
        command.args(["ls-files", "--stage", "-z", "--full-name"]);
        let child = command.spawn().ok()?;
        self.await_gitlinks(child)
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
            // Partial clones must never lazy-fetch promisor objects
            // during read-only inspection (no network, no transport
            // command execution): missing objects fail the query and
            // classify Uncertain instead.
            .env("GIT_NO_LAZY_FETCH", "1")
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
    /// on a full pipe while we poll. Collection is itself bounded by
    /// the deadline: readers report over a channel collected with
    /// `recv_timeout`, so a descendant inheriting a pipe (EOF never
    /// arrives after the direct child is killed) cannot hold the
    /// caller past the deadline — the reader is detached and releases
    /// when its pipe finally closes.
    fn await_bounded(&self, mut child: Child) -> GitOutput {
        let cap = self.max_output_bytes;
        let stdout_rx = child.stdout.take().map(|pipe| reader_channel(pipe, cap));
        let stderr_rx = child.stderr.take().map(|pipe| reader_channel(pipe, cap));
        let deadline = Instant::now() + self.timeout;
        let (status, timed_out) = self.wait_until(&mut child, deadline);
        let (stdout, truncated, out_timed_out) = collect_bounded(stdout_rx, deadline);
        let (stderr, _, err_timed_out) = collect_bounded(stderr_rx, deadline);
        let collection_timed_out = out_timed_out || err_timed_out;
        GitOutput {
            status,
            stdout,
            stderr,
            timed_out: timed_out || collection_timed_out,
            spawn_failed: false,
            truncated,
        }
    }

    /// Bounded wait for a gitlink enumeration child: stdout is stream-
    /// filtered to gitlink entries (see `read_gitlink_entries`), stderr
    /// is drained capped. `None` on timeout, spawn-class waits, kept-
    /// evidence overflow, or a non-zero exit — enumeration unprovable.
    fn await_gitlinks(&self, mut child: Child) -> Option<Vec<String>> {
        let cap = self.max_output_bytes;
        let stdout_rx = child
            .stdout
            .take()
            .map(|pipe| gitlink_reader_channel(pipe, cap));
        let stderr_rx = child.stderr.take().map(|pipe| reader_channel(pipe, cap));
        let deadline = Instant::now() + self.timeout;
        let (status, timed_out) = self.wait_until(&mut child, deadline);
        let (paths, overflow, out_timed_out) = collect_bounded(stdout_rx, deadline);
        let (_, _, err_timed_out) = collect_bounded(stderr_rx, deadline);
        if timed_out {
            return None;
        }
        if out_timed_out {
            return None;
        }
        if err_timed_out {
            return None;
        }
        if overflow {
            return None;
        }
        if status != Some(0) {
            return None;
        }
        Some(paths)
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

/// Worklist state for `filter_driver_names`: `names` accumulates the
/// deduped driver names, `seen` every repository queued so far (the
/// cap guard), and `queue` the repositories still to inspect.
struct DriverEnumeration<'a> {
    runner: &'a GitRunner,
    safe_directory: &'a [&'a Path],
    names: Vec<String>,
    seen: Vec<PathBuf>,
    queue: Vec<PathBuf>,
}

impl<'a> DriverEnumeration<'a> {
    fn new(runner: &'a GitRunner, safe_directory: &'a [&'a Path], cwd: PathBuf) -> Self {
        Self {
            runner,
            safe_directory,
            names: Vec::new(),
            seen: vec![cwd.clone()],
            queue: vec![cwd],
        }
    }

    fn enumerate(mut self) -> Option<Vec<String>> {
        while let Some(next) = self.pop_within_cap() {
            let repo = next?;
            self.process_repo(&repo)?;
        }
        Some(self.names)
    }

    /// Next repository to inspect: outer `None` when the queue is
    /// empty (done), `Some(None)` when the repository cap is exceeded
    /// (enumeration unprovable, fail closed), else `Some(Some(repo))`.
    fn pop_within_cap(&mut self) -> Option<Option<PathBuf>> {
        if self.queue.is_empty() {
            return None;
        }
        if self.seen.len() > MAX_SUBMODULE_REPOS {
            return Some(None);
        }
        Some(self.queue.pop())
    }

    fn process_repo(&mut self, repo: &Path) -> Option<()> {
        let repo_safe = repo_safe_directory(self.safe_directory, repo);
        let discovered = self.runner.driver_names_in(repo, &repo_safe)?;
        extend_unique_names(&mut self.names, discovered);
        self.enqueue_submodules(repo, &repo_safe)
    }

    fn enqueue_submodules(&mut self, repo: &Path, repo_safe: &[&Path]) -> Option<()> {
        for rel in self.runner.gitlink_paths(repo, repo_safe)? {
            self.enqueue_candidate(repo, &rel)?;
        }
        Some(())
    }

    fn enqueue_candidate(&mut self, repo: &Path, rel: &str) -> Option<()> {
        let candidate = submodule_candidate(repo, rel)?;
        if let Some(candidate) = candidate {
            self.enqueue_unique(candidate);
        }
        Some(())
    }

    fn enqueue_unique(&mut self, candidate: PathBuf) {
        if self.is_seen(&candidate) {
            return;
        }
        self.seen.push(candidate.clone());
        self.queue.push(candidate);
    }

    fn is_seen(&self, candidate: &Path) -> bool {
        self.seen.iter().any(|seen| same_location(seen, candidate))
    }
}

/// `safe_directory` plus `repo` itself, for per-repository queries.
fn repo_safe_directory<'a>(safe_directory: &'a [&'a Path], repo: &'a Path) -> Vec<&'a Path> {
    safe_directory
        .iter()
        .copied()
        .chain(std::iter::once(repo))
        .collect()
}

fn extend_unique_names(names: &mut Vec<String>, discovered: Vec<String>) {
    discovered
        .into_iter()
        .for_each(|name| push_unique_name(names, name));
}

fn push_unique_name(names: &mut Vec<String>, name: String) {
    if names.contains(&name) {
        return;
    }
    names.push(name);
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

/// Drain one pipe on a detached reader thread reporting over a
/// channel, so collection can be bounded by a deadline instead of an
/// unbounded join.
fn reader_channel<R: Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_capped(&mut pipe, cap));
    });
    rx
}

/// Drain one `ls-files` pipe on a detached reader thread, retaining
/// only gitlink entries (bounded by `cap` kept bytes; excess flags
/// overflow so callers refuse the enumeration).
fn gitlink_reader_channel<R: Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::sync::mpsc::Receiver<(Vec<String>, bool)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_gitlink_entries(&mut pipe, cap));
    });
    rx
}

/// Receive one reader result by `deadline`. On expiry the reader
/// thread is detached (its sender now fails harmlessly when the pipe
/// eventually closes) and the result is empty + truncated + timed
/// out: incomplete evidence, never a blocked caller.
fn collect_bounded<T: Default>(
    rx: Option<std::sync::mpsc::Receiver<(T, bool)>>,
    deadline: Instant,
) -> (T, bool, bool) {
    let Some(rx) = rx else {
        return (T::default(), false, false);
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(remaining) {
        Ok((value, truncated)) => (value, truncated, false),
        Err(_) => (T::default(), true, true),
    }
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

/// Bound on repositories (superproject + submodules) whose filter
/// drivers are enumerated before `status` may run.
const MAX_SUBMODULE_REPOS: usize = 256;

/// Stream-filter `ls-files --stage -z --full-name` output
/// (`<mode> <oid> <stage>\t<path>\0` entries): ordinary entries are
/// discarded as their terminating NUL arrives, only mode `160000`
/// gitlink paths are retained. Kept bytes are bounded by `cap` — past
/// it the overflow flag refuses the enumeration — and the pending
/// partial entry is likewise bounded, so neither output size nor a
/// single huge path can grow memory without limit.
fn read_gitlink_entries(pipe: &mut impl Read, cap: usize) -> (Vec<String>, bool) {
    let mut state = GitlinkFilter::new(cap);
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            // Past the kept-evidence cap, keep draining (discarding) so
            // the child never blocks on a full pipe while we wait.
            Ok(n) => {
                if !state.overflow {
                    state.push_bytes(&chunk[..n]);
                }
            }
            Err(_) => {
                state.overflow = true;
                break;
            }
        }
    }
    state.finish()
}

/// Incremental gitlink filter state: completed entries are judged at
/// their NUL; `pending` holds only the current partial entry.
struct GitlinkFilter {
    paths: Vec<String>,
    pending: Vec<u8>,
    kept_bytes: usize,
    cap: usize,
    overflow: bool,
}

impl GitlinkFilter {
    fn new(cap: usize) -> Self {
        Self {
            paths: Vec::new(),
            pending: Vec::new(),
            kept_bytes: 0,
            cap,
            overflow: false,
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
        self.drain_entries();
        if self.pending.len() > self.cap {
            self.overflow = true;
            self.pending.clear();
        }
    }

    fn drain_entries(&mut self) {
        while let Some(end) = self.pending.iter().position(|b| *b == 0) {
            let entry: Vec<u8> = self.pending.drain(..end).collect();
            self.pending.drain(..1);
            self.record_entry(&entry);
        }
    }

    fn record_entry(&mut self, entry: &[u8]) {
        let Some(path) = gitlink_entry_path(entry) else {
            return;
        };
        self.kept_bytes += entry.len() + 1;
        if self.kept_bytes > self.cap {
            self.overflow = true;
            return;
        }
        self.paths.push(path);
    }

    fn finish(mut self) -> (Vec<String>, bool) {
        if !self.pending.is_empty() {
            let entry = std::mem::take(&mut self.pending);
            self.record_entry(&entry);
        }
        (self.paths, self.overflow)
    }
}

/// Path of one `ls-files --stage` entry when it is a gitlink (mode
/// `160000`); `None` for ordinary entries and malformed records.
fn gitlink_entry_path(entry: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(entry);
    let (meta, path) = text.split_once('\t')?;
    if meta.split(' ').next() != Some("160000") {
        return None;
    }
    Some(path.to_string())
}

/// Resolve one gitlink path against its repository. Outer `None`
/// refuses enumeration (absolute/`..`/symlink escape: unprovable);
/// inner `None` skips an uninitialized submodule (no `.git`, hence no
/// repository config `status` could execute a driver from).
fn submodule_candidate(repo: &Path, rel: &str) -> Option<Option<PathBuf>> {
    let relative = Path::new(rel);
    if relative.is_absolute() {
        return None;
    }
    let candidate = resolve_gitlink_path(repo, relative)?;
    let Some(candidate) = candidate else {
        return Some(None);
    };
    initialized_candidate(candidate)
}

/// Advance `candidate` through every component of `relative`, one
/// checked step at a time. A settled outcome (`None` refusal or
/// `Some(None)` skip) is preserved unchanged by later components,
/// matching the previous early-return walk exactly.
fn resolve_gitlink_path(repo: &Path, relative: &Path) -> Option<Option<PathBuf>> {
    let mut current = Some(Some(repo.to_path_buf()));
    for component in relative.components() {
        current = advance_settled(current, component);
    }
    current
}

fn advance_settled(
    current: Option<Option<PathBuf>>,
    component: std::path::Component<'_>,
) -> Option<Option<PathBuf>> {
    let candidate = current?;
    let Some(candidate) = candidate else {
        return Some(None);
    };
    advance_component(candidate, component)
}

/// Append one normal component and classify the resulting path:
/// missing (uninitialized) skips, a symlink refuses outright.
fn advance_component(
    mut candidate: PathBuf,
    component: std::path::Component<'_>,
) -> Option<Option<PathBuf>> {
    let part = normal_component_part(component)?;
    candidate.push(part);
    match component_status(&candidate) {
        ComponentStatus::Missing => Some(None),
        ComponentStatus::Symlink => None,
        ComponentStatus::Present => Some(Some(candidate)),
    }
}

fn normal_component_part<'a>(component: std::path::Component<'a>) -> Option<&'a std::ffi::OsStr> {
    match component {
        std::path::Component::Normal(part) => Some(part),
        _ => None,
    }
}

fn initialized_candidate(candidate: PathBuf) -> Option<Option<PathBuf>> {
    match component_status(&candidate.join(".git")) {
        ComponentStatus::Missing => Some(None),
        ComponentStatus::Symlink => None,
        ComponentStatus::Present => Some(Some(candidate)),
    }
}

enum ComponentStatus {
    Missing,
    Symlink,
    Present,
}

fn component_status(path: &Path) -> ComponentStatus {
    match std::fs::symlink_metadata(path) {
        Err(_) => ComponentStatus::Missing,
        Ok(meta) if meta.file_type().is_symlink() => ComponentStatus::Symlink,
        Ok(_) => ComponentStatus::Present,
    }
}

/// Windows-semantics path equality used for seen-set dedup.
fn same_location(a: &Path, b: &Path) -> bool {
    fn norm(path: &Path) -> String {
        path.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .replace('\\', "/")
            .to_ascii_lowercase()
    }
    norm(a) == norm(b)
}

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

    /// Inherited Git repository-location overrides that fixture setup
    /// commands must never honour: `current_dir` alone does not isolate
    /// them (a stray `GIT_DIR` would redirect init/config into another
    /// repository and mutate it).
    const FIXTURE_GIT_LOCATION_VARS: &[&str] = &[
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
        "GIT_PREFIX",
        "GIT_CEILING_DIRECTORIES",
    ];

    fn fixture_git_command(dir: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        for var in FIXTURE_GIT_LOCATION_VARS {
            cmd.env_remove(var);
        }
        cmd.current_dir(dir).args(args);
        cmd
    }

    fn fixture_git(dir: &Path, args: &[&str]) {
        let status = fixture_git_command(dir, args)
            .status()
            .expect("spawn fixture git");
        assert!(status.success(), "fixture git {args:?} failed in {dir:?}");
    }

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
    fn descendant_holding_stderr_does_not_escape_deadline() {
        // A repository alias spawns a descendant (ping) inheriting the
        // stderr pipe; killing the direct child at the deadline must
        // still return promptly (detached readers, bounded collection).
        let dir = tempfile::tempdir().expect("tempdir");
        fixture_git(dir.path(), &["init", "-q", "."]);
        assert!(
            dir.path().join(".git").exists(),
            "init must select the fixture repository before config writes"
        );
        fixture_git(
            dir.path(),
            &["config", "alias.sleepy", "!ping -n 6 127.0.0.1; exit 0"],
        );
        let config = GitInspectionConfig {
            timeout: Duration::from_millis(300),
            ..GitInspectionConfig::default()
        };
        let runner = GitRunner::new(&config);
        let started = Instant::now();
        let out = runner.run(dir.path(), &[dir.path()], &["sleepy"]);
        assert!(
            out.timed_out,
            "descendant test must exercise the timeout path"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "invocation must return at the deadline, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn gitlink_paths_keep_only_submodule_entries() {
        let raw: &[u8] = b"100644 abc123 0\tfile.txt\x00160000 def456 0\tsub\0";
        let mut cursor = std::io::Cursor::new(raw);
        assert_eq!(
            read_gitlink_entries(&mut cursor, 4096),
            (vec!["sub".to_string()], false)
        );
        let mut empty = std::io::Cursor::new(&b""[..]);
        assert_eq!(read_gitlink_entries(&mut empty, 4096), (Vec::new(), false));
    }

    #[test]
    fn gitlink_filter_kept_budget_bounds_only_gitlink_evidence() {
        // Ordinary entries never count against the kept budget, however
        // many arrive; retained gitlink evidence past the cap does.
        let mut raw = Vec::new();
        for i in 0..5000 {
            raw.extend_from_slice(format!("100644 abc{i} 0\tordinary-{i}.txt\0").as_bytes());
        }
        raw.extend_from_slice(b"160000 def456 0\tsub\0");
        let mut cursor = std::io::Cursor::new(&raw);
        assert_eq!(
            read_gitlink_entries(&mut cursor, 64),
            (vec!["sub".to_string()], false)
        );
        let mut many = Vec::new();
        for i in 0..50 {
            many.extend_from_slice(format!("160000 def{i} 0\tlink-{i}\0").as_bytes());
        }
        let mut cursor = std::io::Cursor::new(&many);
        let (_paths, overflow) = read_gitlink_entries(&mut cursor, 64);
        assert!(overflow, "retained gitlink evidence past cap must refuse");
    }

    #[test]
    fn fixture_git_commands_ignore_inherited_git_dir() {
        let decoy_dir = tempfile::tempdir().expect("decoy tempdir");
        let fixture_dir = tempfile::tempdir().expect("fixture tempdir");
        fixture_git(decoy_dir.path(), &["init", "-q", "."]);
        let decoy_config = decoy_dir.path().join(".git").join("config");
        let decoy_before = std::fs::read_to_string(&decoy_config).expect("decoy config");
        std::env::set_var("GIT_DIR", decoy_dir.path().join(".git"));
        std::env::set_var("GIT_WORK_TREE", decoy_dir.path());
        fixture_git(fixture_dir.path(), &["init", "-q", "."]);
        let fixture_selected = fixture_dir.path().join(".git").exists();
        if fixture_selected {
            fixture_git(
                fixture_dir.path(),
                &["config", "alias.sleepy", "!ping -n 6 127.0.0.1; exit 0"],
            );
        }
        std::env::remove_var("GIT_DIR");
        std::env::remove_var("GIT_WORK_TREE");
        assert!(fixture_selected, "init must select the fixture repository");
        let fixture_config =
            std::fs::read_to_string(fixture_dir.path().join(".git").join("config"))
                .expect("fixture config");
        assert!(
            fixture_config.contains("[alias]") && fixture_config.contains("sleepy"),
            "config must land in the fixture repository"
        );
        assert_eq!(
            std::fs::read_to_string(&decoy_config).expect("decoy config"),
            decoy_before,
            "inherited GIT_DIR repository must stay untouched"
        );
    }

    #[test]
    fn gitlink_paths_found_beyond_ordinary_index_output_cap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path();
        fixture_git(repo, &["init", "-q", "-b", "main", "."]);
        assert!(repo.join(".git").exists(), "init must select this repo");
        std::fs::write(repo.join("tracked.txt"), "base\n").expect("tracked");
        fixture_git(repo, &["add", "."]);
        fixture_git(
            repo,
            &[
                "-c",
                "user.email=tests@example.invalid",
                "-c",
                "user.name=Sweeper Tests",
                "commit",
                "-q",
                "-m",
                "base",
            ],
        );
        // 21,000 ordinary entries: their `ls-files --stage` output alone
        // exceeds the default 1 MiB capture cap, so a whole-index capture
        // truncates before the gitlink entry is ever reached.
        for i in 0..21_000 {
            std::fs::write(repo.join(format!("f{i:05}")), "").expect("ordinary file");
        }
        fixture_git(repo, &["add", "."]);
        let head = {
            let out = fixture_git_command(repo, &["rev-parse", "HEAD"])
                .output()
                .expect("rev-parse HEAD");
            assert!(out.status.success(), "rev-parse HEAD must succeed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        fixture_git(
            repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{head},sub"),
            ],
        );
        let runner = GitRunner::new(&GitInspectionConfig::default());
        assert_eq!(
            runner.gitlink_paths(repo, &[repo]),
            Some(vec!["sub".to_string()]),
            "ordinary index entries must not consume the gitlink budget"
        );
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
