//! Per-user daemon autostart registration (#201): a single Task
//! Scheduler task per user, ONLOGON trigger, LIMITED run level —
//! never administrator, never HKLM. Task names are derived from the
//! current user's SID (`SweeperDaemon-<SID>`): scheduled-task names are
//! machine-wide objects, so a shared name would make a second user's
//! install collide with (and be refused as foreign to) the first.
//! Registration and removal are identity-validated before anything is
//! written: an existing task whose executable is not exactly our daemon
//! binary is foreign and is refused (never overwritten, never deleted).
//! All scheduler interaction goes through the injectable [`TaskRunner`]
//! seam; tests use a fake runner and never touch the real scheduler.

use std::path::{Path, PathBuf};

/// Prefix of every per-user task name this product owns; the full name
/// appends the registering user's SID (`SweeperDaemon-<SID>`).
pub const TASK_NAME_PREFIX: &str = "SweeperDaemon-";

/// `ExecutionTimeLimit` written into the task definition: `PT0S` means
/// unlimited, so the scheduler never stops the long-running daemon at
/// the schema-default 72 hours mid-session.
const EXECUTION_TIME_LIMIT: &str = "PT0S";

/// The daemon binary file name a valid plan must point at.
const DAEMON_EXE_NAME: &str = "sweeper-daemon.exe";

/// What gets registered: this task, this executable, nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartPlan {
    /// Scheduler task name (`SweeperDaemon-<SID>` of the current user).
    pub task_name: String,
    /// Current user's SID string (`S-1-5-...`); the task's principal.
    pub user_sid: String,
    /// Absolute path of `sweeper-daemon.exe`.
    pub daemon_exe: PathBuf,
}

/// Fixed-category autostart failures. Messages never echo paths, task
/// XML, or scheduler output detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AutostartError {
    /// The executable path is not an absolute, existing
    /// `sweeper-daemon.exe` path free of quoting hazards.
    #[error("invalid daemon executable path for autostart")]
    InvalidExe,
    /// A task with our name exists but points elsewhere (or drifted):
    /// refused rather than overwritten or deleted.
    #[error("autostart task exists for a different executable")]
    ForeignTask,
    /// The scheduler query failed in a way that is not "not found".
    #[error("failed to query autostart task")]
    QueryFailed,
    /// The scheduler refused the create.
    #[error("failed to register autostart task")]
    RegisterFailed,
    /// The scheduler refused the delete.
    #[error("failed to remove autostart task")]
    UnregisterFailed,
    /// `schtasks.exe` could not be run at all.
    #[error("task scheduler unavailable")]
    RunnerUnavailable,
}

/// Captured result of one scheduler invocation.
#[derive(Debug, Clone, Default)]
pub struct TaskCommandOutput {
    /// Whether the scheduler exited successfully.
    pub success: bool,
    /// Process exit code when the OS reported one (locale-independent
    /// missing-task signal; see `query_task`).
    pub exit_code: Option<i32>,
    /// Standard output (task XML for queries).
    pub stdout: String,
    /// Standard error (fixed not-found detection only).
    pub stderr: String,
}

/// Injectable scheduler seam. Production uses `schtasks.exe`; tests fake
/// it so the real user scheduler is never touched.
pub trait TaskRunner {
    /// Run the scheduler with `args` (argv, no shell).
    fn run(&self, args: &[String]) -> Result<TaskCommandOutput, AutostartError>;
}

/// Production runner: `schtasks.exe` from PATH, argv-only, no shell.
#[derive(Debug, Default)]
pub struct SchtasksRunner;

impl TaskRunner for SchtasksRunner {
    fn run(&self, args: &[String]) -> Result<TaskCommandOutput, AutostartError> {
        let output = std::process::Command::new("schtasks.exe")
            .args(args)
            .output()
            .map_err(|_| AutostartError::RunnerUnavailable)?;
        Ok(TaskCommandOutput {
            success: output.status.success(),
            exit_code: output.status.code(),
            stdout: decode_scheduler_output(&output.stdout),
            stderr: decode_scheduler_output(&output.stderr),
        })
    }
}

/// Decode `schtasks.exe` output bytes. The scheduler writes task XML as
/// UTF-16 (with or without a BOM depending on redirection), while on a
/// host whose console code page is not UTF-8 plain-text output arrives
/// in that legacy code page mapped through CP1252-compatible bytes —
/// never valid UTF-8 for non-ASCII paths. Lossy UTF-8 decoding would
/// replace those bytes and make our own task look foreign, so decode
/// UTF-16 when shaped like it, strict UTF-8 when valid, and otherwise
/// fall back to the CP1252 byte-for-byte mapping (A0–FF agree with
/// Latin-1; the 80–9F table covers the printable CP1252 slots).
fn decode_scheduler_output(bytes: &[u8]) -> String {
    if let Some(text) = decode_utf16_bom(bytes) {
        return text;
    }
    if is_likely_utf16le(bytes) {
        return decode_utf16_units(bytes, true);
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => bytes.iter().map(|&b| decode_cp1252_byte(b)).collect(),
    }
}

fn decode_utf16_bom(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        Some(decode_utf16_units(&bytes[2..], true))
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        Some(decode_utf16_units(&bytes[2..], false))
    } else {
        None
    }
}

fn decode_utf16_units(bytes: &[u8], little_endian: bool) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes(*pair)
            } else {
                u16::from_be_bytes(*pair)
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
}

/// Heuristic for BOM-less UTF-16LE: most leading pairs are an ASCII
/// byte followed by a zero high byte (XML text is ASCII-heavy).
fn is_likely_utf16le(bytes: &[u8]) -> bool {
    let pairs = bytes.len() / 2;
    if pairs < 8 {
        return false;
    }
    let sampled = pairs.min(64);
    let ascii_pairs = bytes[..sampled * 2]
        .as_chunks::<2>()
        .0
        .iter()
        .filter(|pair| pair[0] != 0 && pair[1] == 0)
        .count();
    ascii_pairs * 10 >= sampled * 8
}

fn decode_cp1252_byte(byte: u8) -> char {
    match byte {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        // C1 controls without a printable CP1252 mapping, and every
        // other byte (ASCII + A0–FF): the byte value is the code point.
        other => char::from(other),
    }
}

/// An existing task as parsed from `/XML` query output.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExistingTask {
    command: String,
    run_level: String,
    has_logon_trigger: bool,
    execution_time_limit: String,
    disallow_start_if_on_batteries: String,
    stop_if_going_on_batteries: String,
}

/// Whether a registration check found our exact task in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartStatus {
    /// Our task exists with our command, LIMITED level, ONLOGON trigger.
    Registered,
    /// No task with our name exists.
    NotRegistered,
    /// A task with our name exists but is not exactly ours.
    Foreign,
}

/// Whether `exe` is an absolute, existing `sweeper-daemon.exe` path
/// containing no quote characters (the scheduler command line is quoted
/// as one argv token).
fn daemon_exe_path_is_valid(exe: &Path) -> bool {
    let name_ok = exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(DAEMON_EXE_NAME));
    let path_text = exe.to_string_lossy();
    exe.is_absolute()
        && name_ok
        && exe.is_file()
        && !path_text.contains('"')
        && !path_text.contains('\n')
        && !path_text.contains('\r')
}

/// Build a plan for `exe` under an explicit user SID (tests inject a
/// fixed SID; production goes through [`plan_for_exe`]). The task name
/// embeds the SID so two users' installs never collide on the
/// machine-wide task namespace.
fn plan_for_exe_and_sid(exe: &Path, user_sid: &str) -> Result<AutostartPlan, AutostartError> {
    if !daemon_exe_path_is_valid(exe) || !is_valid_user_sid(user_sid) {
        return Err(AutostartError::InvalidExe);
    }
    Ok(AutostartPlan {
        task_name: format!("{TASK_NAME_PREFIX}{user_sid}"),
        user_sid: user_sid.to_string(),
        daemon_exe: exe.to_path_buf(),
    })
}

/// Build a plan for `exe` for the current user, validating it is an
/// absolute, existing `sweeper-daemon.exe` path. Fails closed when the
/// current user's SID cannot be determined: falling back to a shared
/// task name would reintroduce the cross-user collision.
pub fn plan_for_exe(exe: &Path) -> Result<AutostartPlan, AutostartError> {
    let user_sid = current_user_sid().ok_or(AutostartError::InvalidExe)?;
    plan_for_exe_and_sid(exe, &user_sid)
}

/// SID string shape (`S-1-5-21-…-1001`): revision/authority/sub-authorities
/// are decimal components; anything else is not a SID we may embed.
fn is_valid_user_sid(sid: &str) -> bool {
    let mut parts = sid.split('-');
    parts.next() == Some("S")
        && (8..=68).contains(&sid.len())
        && parts.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && sid.split('-').count() >= 4
}

/// Extract the first SID-shaped token from `whoami /user` output. The
/// labels around it are localized; the SID value itself is ASCII digits
/// and dashes on every locale.
fn parse_sid_from_whoami_output(text: &str) -> Option<String> {
    text.split(|c: char| c.is_whitespace() || c == ',' || c == '"' || c == ';')
        .map(str::trim)
        .find(|token| is_valid_user_sid(token))
        .map(str::to_string)
}

/// The current user's SID via `whoami.exe` (no unsafe token APIs in this
/// crate). `None` on any failure; callers fail closed.
fn current_user_sid() -> Option<String> {
    let output = std::process::Command::new("whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_sid_from_whoami_output(&String::from_utf8_lossy(&output.stdout))
}

/// Extract one XML element's text (`<Command>…</Command>`), trimmed
/// and entity-decoded: the scheduler escapes characters such as `&`
/// in paths, and an install directory may legitimately contain one.
fn xml_element_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(decode_xml_text(&xml[start..end]))
}

/// Decode the text content of one XML element: CDATA sections pass
/// through verbatim; otherwise predefined entities and numeric
/// character references are resolved in a single left-to-right pass
/// (so `&amp;lt;` decodes to the literal `&lt;`, never `<`).
fn decode_xml_text(raw: &str) -> String {
    let text = raw.trim();
    if let Some(inner) = text
        .strip_prefix("<![CDATA[")
        .and_then(|rest| rest.strip_suffix("]]>"))
    {
        return inner.to_string();
    }
    let mut decoded = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        decoded.push_str(&rest[..amp]);
        let Some(semi) = rest[amp..].find(';') else {
            decoded.push_str(&rest[amp..]);
            break;
        };
        let entity = &rest[amp + 1..amp + semi];
        match decode_xml_entity(entity) {
            Some(ch) => decoded.push(ch),
            None => decoded.push_str(&rest[amp..=amp + semi]),
        }
        rest = &rest[amp + semi + 1..];
    }
    decoded.push_str(rest);
    decoded
}

fn decode_xml_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let code = entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|dec| dec.parse().ok()));
            code.and_then(char::from_u32)
        }
    }
}

/// Parse just the fields identity validation needs from `/XML` output.
/// No XML parser dependency: the scheduler emits a fixed schema, and a
/// document without a Command element is not a task we can reason about.
fn parse_task_xml(xml: &str) -> Option<ExistingTask> {
    Some(ExistingTask {
        command: xml_element_text(xml, "Command")?,
        run_level: xml_element_text(xml, "RunLevel").unwrap_or_default(),
        has_logon_trigger: xml.contains("<LogonTrigger"),
        execution_time_limit: xml_element_text(xml, "ExecutionTimeLimit").unwrap_or_default(),
        disallow_start_if_on_batteries: xml_element_text(xml, "DisallowStartIfOnBatteries")
            .unwrap_or_default(),
        stop_if_going_on_batteries: xml_element_text(xml, "StopIfGoingOnBatteries")
            .unwrap_or_default(),
    })
}

/// Query the named task: `Some` when it exists and parses, `None` when
/// the scheduler reports it missing. Other failures fail closed.
///
/// Missing-task detection must not depend on the English message text:
/// localized Windows prints the same failure in the display language.
/// `schtasks` exits 1 for a missing task on every locale, so exit code
/// 1 counts as missing unless the output carries an access-denied
/// marker (the one common exit-1 failure that must stay a query
/// failure here; a genuinely missing task is then also caught by the
/// English "cannot find" text). A misclassified denial surfaces at the
/// following create/delete as its own failure rather than silently
/// succeeding against a task we could not inspect.
fn query_task(
    runner: &dyn TaskRunner,
    plan: &AutostartPlan,
) -> Result<Option<ExistingTask>, AutostartError> {
    let args: Vec<String> = ["/Query", "/TN", &plan.task_name, "/XML"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let output = runner.run(&args)?;
    if output.success {
        return parse_task_xml(&output.stdout)
            .map(Some)
            .ok_or(AutostartError::QueryFailed);
    }
    if is_missing_task_output(&output) {
        Ok(None)
    } else {
        Err(AutostartError::QueryFailed)
    }
}

/// Locale-independent missing-task signal for a failed `/Query`.
fn is_missing_task_output(output: &TaskCommandOutput) -> bool {
    let text = format!("{}{}", output.stdout, output.stderr).to_ascii_lowercase();
    if text.contains("cannot find") {
        return true;
    }
    if output.exit_code != Some(1) {
        return false;
    }
    !(text.contains("access is denied") || text.contains("access denied"))
}

/// Whether an existing task's executable is exactly the plan's daemon
/// binary (case- and separator-insensitive). This is the identity check
/// that scopes every write to registrations that are ours, so it is
/// exact only: a character the scheduler output could not represent
/// (observed as `?` or a lossy-decoder replacement) never proves
/// identity — a stored path in a literal-`�` directory is a different
/// path from one in a `café` directory, and treating them as ours
/// would let registration/removal overwrite or delete a foreign task.
/// Such a task fails closed as foreign; the lossy-tolerant decoding
/// in [`decode_scheduler_output`] remains for output readability and
/// legitimate non-ASCII paths still match exactly when the scheduler
/// output preserves them (UTF-16 XML or a capable code page).
fn task_command_is_ours(existing: &ExistingTask, plan: &AutostartPlan) -> bool {
    normalize_path(&existing.command) == normalize_path(&plan.daemon_exe.to_string_lossy())
}

fn normalize_path(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase()
}

/// Whether an existing task counts as ours at all (identity only;
/// configuration drift is normalized by re-registering).
fn is_ours(existing: &ExistingTask, plan: &AutostartPlan) -> bool {
    task_command_is_ours(existing, plan)
}

/// Escape text for XML element content.
fn xml_escape_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The task definition registered for a plan: ONLOGON trigger,
/// LeastPrivilege principal for the plan's user, our daemon executable
/// as the single command, `ExecutionTimeLimit PT0S` (unlimited) —
/// `schtasks /Create` flags cannot express an execution limit, and the
/// schema-default 72-hour limit would stop the daemon mid-session —
/// and both battery settings `false`: MS-TSCH §2.5.4.4 defaults a task
/// to not starting on batteries, and a per-user logon daemon must run
/// regardless of power source (the user can still stop the service).
fn task_xml_definition(plan: &AutostartPlan) -> String {
    let command = xml_escape_text(&plan.daemon_exe.display().to_string());
    let uri = xml_escape_text(&format!("\\{}", plan.task_name));
    let user_sid = xml_escape_text(&plan.user_sid);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\
         <Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\
         <RegistrationInfo><Author>Sweeper</Author><URI>{uri}</URI></RegistrationInfo>\
         <Principals><Principal id=\"Author\">\
         <UserId>{user_sid}</UserId><LogonType>InteractiveToken</LogonType>\
         <RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\
         <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\
         <Enabled>true</Enabled><ExecutionTimeLimit>{EXECUTION_TIME_LIMIT}</ExecutionTimeLimit>\
         <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\
         <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\
         </Settings>\
         <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>\
         <Actions Context=\"Author\"><Exec><Command>{command}</Command></Exec></Actions>\
         </Task>"
    )
}

/// Write the task definition to a uniquely named UTF-16LE (BOM) temp
/// file — the encoding Task Scheduler exports and imports — for
/// `schtasks /Create /XML`. The name is minted in the audited
/// retirement shape (`<32 lowercase hex>.ndjson`) so the caller can
/// remove the scratch file through the winfs maintenance primitive
/// (`sweeper_core::journal::retire_job_items_file`) instead of any
/// direct deletion in this crate.
fn write_task_xml_temp_file(plan: &AutostartPlan) -> Option<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let unique = (u128::from(std::process::id()) << 64) | nanos;
    let path = std::env::temp_dir().join(format!("{unique:032x}.ndjson"));
    let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
    for unit in task_xml_definition(plan).encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&path, bytes).ok()?;
    Some(path)
}

/// Best-effort removal of the registration scratch file through the
/// audited winfs retirement primitive (handle-validated, scoped to
/// the minted name shape). A refusal (e.g. an unusual temp-dir shape)
/// leaves the scratch file for the OS temp cleaner; registration
/// validity never depends on it.
fn retire_task_xml_temp_file(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return;
    };
    let _ = sweeper_core::journal::retire_job_items_file(dir, name);
}

/// Whether the existing task carries the LIMITED run level, spelled
/// `LeastPrivilege` in the `/XML` schema.
fn has_least_privilege_run_level(existing: &ExistingTask) -> bool {
    existing.run_level.eq_ignore_ascii_case("LeastPrivilege")
}

/// Whether the existing task has no execution time limit (`PT0S`).
fn has_unlimited_execution_time(existing: &ExistingTask) -> bool {
    existing
        .execution_time_limit
        .eq_ignore_ascii_case(EXECUTION_TIME_LIMIT)
}

/// Whether the existing task may start on batteries and keeps running
/// when power switches to batteries (both settings explicitly `false`;
/// absent elements default to the scheduler's disallow/stop behavior).
fn allows_battery_power(existing: &ExistingTask) -> bool {
    existing
        .disallow_start_if_on_batteries
        .eq_ignore_ascii_case("false")
        && existing
            .stop_if_going_on_batteries
            .eq_ignore_ascii_case("false")
}

/// Read back a just-created task and require the exact registration
/// (ours, LeastPrivilege, ONLOGON, unlimited execution time, battery
/// start/continue allowed). Any read-back that is missing,
/// unqueryable, foreign, or drifted in any one of those predicates
/// fails registration closed.
fn verify_registered_task(
    runner: &dyn TaskRunner,
    plan: &AutostartPlan,
) -> Result<(), AutostartError> {
    let existing = match query_task(runner, plan) {
        Ok(Some(existing)) => existing,
        _ => return Err(AutostartError::RegisterFailed),
    };
    if !is_ours(&existing, plan) {
        return Err(AutostartError::RegisterFailed);
    }
    if !has_least_privilege_run_level(&existing) {
        return Err(AutostartError::RegisterFailed);
    }
    if !existing.has_logon_trigger {
        return Err(AutostartError::RegisterFailed);
    }
    if !has_unlimited_execution_time(&existing) {
        return Err(AutostartError::RegisterFailed);
    }
    if !allows_battery_power(&existing) {
        return Err(AutostartError::RegisterFailed);
    }
    Ok(())
}

/// Register the plan's task from its XML definition (see
/// [`task_xml_definition`]), then read it back and verify. Idempotent
/// when the task is already ours (re-created identically); refused
/// when a task with our name points at a different executable.
pub fn register_autostart(
    runner: &dyn TaskRunner,
    plan: &AutostartPlan,
) -> Result<(), AutostartError> {
    if let Some(existing) = query_task(runner, plan)? {
        if !is_ours(&existing, plan) {
            return Err(AutostartError::ForeignTask);
        }
    }
    let xml_path = write_task_xml_temp_file(plan).ok_or(AutostartError::RegisterFailed)?;
    let args: Vec<String> = [
        "/Create",
        "/TN",
        &plan.task_name,
        "/XML",
        &xml_path.display().to_string(),
        "/F",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let created = runner.run(&args);
    retire_task_xml_temp_file(&xml_path);
    if !created?.success {
        return Err(AutostartError::RegisterFailed);
    }
    verify_registered_task(runner, plan)
}

/// Remove the plan's task, but only when it is provably ours. A missing
/// task is an idempotent `Ok(false)`; a foreign task is refused and left
/// untouched.
pub fn unregister_autostart(
    runner: &dyn TaskRunner,
    plan: &AutostartPlan,
) -> Result<bool, AutostartError> {
    let Some(existing) = query_task(runner, plan)? else {
        return Ok(false);
    };
    if !is_ours(&existing, plan) {
        return Err(AutostartError::ForeignTask);
    }
    let args: Vec<String> = ["/Delete", "/TN", &plan.task_name, "/F"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let output = runner.run(&args)?;
    if output.success {
        Ok(true)
    } else {
        Err(AutostartError::UnregisterFailed)
    }
}

/// Report the current registration state. Drifted own tasks (right
/// executable, wrong level/trigger) report `Foreign`: they are not the
/// registration this product would create.
pub fn autostart_status(
    runner: &dyn TaskRunner,
    plan: &AutostartPlan,
) -> Result<AutostartStatus, AutostartError> {
    let Some(existing) = query_task(runner, plan)? else {
        return Ok(AutostartStatus::NotRegistered);
    };
    // The XML schema spells the LIMITED run level `LeastPrivilege`;
    // `Limited` is only the `schtasks /RL` command-line value and never
    // appears in `/XML` output.
    let exact = is_ours(&existing, plan)
        && existing.run_level.eq_ignore_ascii_case("LeastPrivilege")
        && existing.has_logon_trigger
        && existing
            .execution_time_limit
            .eq_ignore_ascii_case(EXECUTION_TIME_LIMIT)
        && allows_battery_power(&existing);
    Ok(if exact {
        AutostartStatus::Registered
    } else {
        AutostartStatus::Foreign
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// Fixed test SID: task identity is asserted against this value,
    /// never the test machine's real SID.
    const TEST_SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    /// Fake scheduler: serves a canned `/XML` query answer and records
    /// every argv so tests can prove refused operations never reach the
    /// create/delete verbs. After a successful create, queries serve
    /// `post_create_xml` when set (the registration read-back).
    #[derive(Debug, Default)]
    struct FakeRunner {
        query_xml: Option<String>,
        post_create_xml: Option<String>,
        missing_stderr: Option<String>,
        create_ok: bool,
        delete_ok: bool,
        calls: RefCell<Vec<Vec<String>>>,
        created: std::cell::Cell<bool>,
    }

    impl FakeRunner {
        fn query_missing() -> Self {
            Self::default()
        }
        fn query_missing_localized() -> Self {
            Self {
                missing_stderr: Some(
                    "FEHLER: Das System kann die angegebene Datei nicht finden.".to_string(),
                ),
                ..Self::default()
            }
        }
        fn with_xml(xml: &str) -> Self {
            Self {
                query_xml: Some(xml.to_string()),
                create_ok: true,
                delete_ok: true,
                ..Self::default()
            }
        }
        fn verbs(&self) -> Vec<String> {
            self.calls
                .borrow()
                .iter()
                .filter_map(|args| args.first().cloned())
                .collect()
        }
        fn query_output(&self) -> TaskCommandOutput {
            let xml = if self.created.get() {
                self.post_create_xml.as_ref().or(self.query_xml.as_ref())
            } else {
                self.query_xml.as_ref()
            };
            match xml {
                Some(xml) => TaskCommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: xml.clone(),
                    stderr: String::new(),
                },
                None => TaskCommandOutput {
                    success: false,
                    exit_code: Some(1),
                    stdout: String::new(),
                    stderr: self.missing_stderr.clone().unwrap_or_else(|| {
                        "ERROR: The system cannot find the file specified.".to_string()
                    }),
                },
            }
        }
    }

    impl TaskRunner for FakeRunner {
        fn run(&self, args: &[String]) -> Result<TaskCommandOutput, AutostartError> {
            self.calls.borrow_mut().push(args.to_vec());
            if args.iter().any(|a| a == "/Query") {
                return Ok(self.query_output());
            }
            if args.iter().any(|a| a == "/Create") {
                if self.create_ok {
                    self.created.set(true);
                }
                return Ok(TaskCommandOutput {
                    success: self.create_ok,
                    exit_code: Some(i32::from(!self.create_ok)),
                    ..TaskCommandOutput::default()
                });
            }
            Ok(TaskCommandOutput {
                success: self.delete_ok,
                exit_code: Some(i32::from(!self.delete_ok)),
                ..TaskCommandOutput::default()
            })
        }
    }

    fn temp_daemon_exe() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = dir.path().join("sweeper-daemon.exe");
        std::fs::write(&exe, b"fixture").expect("write fixture exe");
        (dir, exe)
    }

    fn temp_daemon_exe_in(subdir: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join(subdir);
        std::fs::create_dir_all(&sub).expect("create subdir");
        let exe = sub.join("sweeper-daemon.exe");
        std::fs::write(&exe, b"fixture").expect("write fixture exe");
        (dir, exe)
    }

    fn test_plan(exe: &Path) -> AutostartPlan {
        plan_for_exe_and_sid(exe, TEST_SID).expect("test plan")
    }

    fn xml_for(command: &str, run_level: &str, logon: bool) -> String {
        let trigger = if logon {
            "<LogonTrigger><Enabled>true</Enabled></LogonTrigger>"
        } else {
            "<TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></TimeTrigger>"
        };
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task><Principals><Principal><RunLevel>{run_level}</RunLevel></Principal></Principals><Settings><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries></Settings><Triggers>{trigger}</Triggers><Actions><Exec><Command>{command}</Command></Exec></Actions></Task>"
        )
    }

    fn assert_plan_accepts_generated_exe(exe: &Path) {
        assert!(plan_for_exe(exe).is_ok());
    }

    fn assert_plan_rejects_relative_path() {
        assert_eq!(
            plan_for_exe(Path::new("sweeper-daemon.exe")),
            Err(AutostartError::InvalidExe)
        );
    }

    fn assert_plan_rejects_wrong_name(exe: &Path) {
        let wrong = exe.with_file_name("other.exe");
        std::fs::write(&wrong, b"x").expect("write");
        assert_eq!(plan_for_exe(&wrong), Err(AutostartError::InvalidExe));
    }

    fn assert_plan_rejects_missing_and_quoted(exe: &Path) {
        let missing = exe.with_file_name("missing").with_extension("exe");
        assert_eq!(plan_for_exe(&missing), Err(AutostartError::InvalidExe));
        let quoted = exe.with_file_name("sweeper\"daemon.exe");
        assert_eq!(plan_for_exe(&quoted), Err(AutostartError::InvalidExe));
    }

    fn assert_plan_rejects_invalid_sid(exe: &Path) {
        assert_eq!(
            plan_for_exe_and_sid(exe, "not-a-sid"),
            Err(AutostartError::InvalidExe)
        );
    }

    #[test]
    fn plan_rejects_relative_wrong_name_missing_and_quoted_paths() {
        let (_dir, exe) = temp_daemon_exe();
        assert_plan_accepts_generated_exe(&exe);
        assert_plan_rejects_relative_path();
        assert_plan_rejects_wrong_name(&exe);
        assert_plan_rejects_missing_and_quoted(&exe);
        assert_plan_rejects_invalid_sid(&exe);
    }

    #[test]
    fn plan_task_name_embeds_the_user_sid() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = test_plan(&exe);
        assert_eq!(plan.task_name, format!("{TASK_NAME_PREFIX}{TEST_SID}"));
        assert_eq!(plan.user_sid, TEST_SID);
    }

    fn assert_register_call_sequence(calls: &[Vec<String>]) {
        assert_eq!(calls.len(), 3, "query, create, read-back: {calls:?}");
    }

    fn assert_create_call_names_verb_and_task(create: &[String], plan: &AutostartPlan) {
        assert!(create.iter().any(|a| a == "/Create"), "{create:?}");
        assert!(create.iter().any(|a| a == &plan.task_name), "{create:?}");
    }

    fn assert_create_call_requests_xml_force(create: &[String]) {
        assert!(create.iter().any(|a| a == "/XML"), "{create:?}");
        assert!(create.iter().any(|a| a == "/F"), "{create:?}");
    }

    fn assert_temp_xml_removed(create: &[String]) {
        // The XML definition handed to the scheduler carries the
        // unlimited execution time and least-privilege principal.
        let xml_arg = create
            .iter()
            .find(|a| a.ends_with(".ndjson"))
            .expect("xml temp path argument");
        assert!(!Path::new(xml_arg).exists(), "temp XML file removed");
    }

    #[test]
    fn register_creates_onlogon_limited_task_when_missing() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = test_plan(&exe);
        let own_xml = xml_for(&exe.display().to_string(), "LeastPrivilege", true);
        let runner = FakeRunner {
            create_ok: true,
            post_create_xml: Some(own_xml),
            ..FakeRunner::query_missing()
        };
        register_autostart(&runner, &plan).expect("register");
        let calls = runner.calls.borrow();
        assert_register_call_sequence(&calls);
        let create = &calls[1];
        assert_create_call_names_verb_and_task(create, &plan);
        assert_create_call_requests_xml_force(create);
        assert_temp_xml_removed(create);
    }

    fn assert_xml_sets_unlimited_time_and_battery(xml: &str) {
        assert!(
            xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"),
            "{xml}"
        );
        assert!(
            xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"),
            "{xml}"
        );
        assert!(
            xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"),
            "{xml}"
        );
    }

    fn assert_xml_sets_least_privilege_for_user(xml: &str, plan: &AutostartPlan) {
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"), "{xml}");
        assert!(
            xml.contains(&format!("<UserId>{TEST_SID}</UserId>")),
            "{xml}"
        );
        assert!(
            xml.contains(&format!("<URI>\\{}</URI>", plan.task_name)),
            "{xml}"
        );
    }

    fn assert_xml_sets_logon_trigger_and_command(xml: &str, exe: &Path) {
        assert!(xml.contains("<LogonTrigger>"), "{xml}");
        let escaped = xml_escape_text(&exe.display().to_string());
        assert!(
            xml.contains(&format!("<Command>{escaped}</Command>")),
            "{xml}"
        );
    }

    #[test]
    fn task_xml_definition_sets_unlimited_least_privilege_for_our_user() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = test_plan(&exe);
        let xml = task_xml_definition(&plan);
        assert_xml_sets_unlimited_time_and_battery(&xml);
        assert_xml_sets_least_privilege_for_user(&xml, &plan);
        assert_xml_sets_logon_trigger_and_command(&xml, &exe);
    }

    #[test]
    fn register_refuses_foreign_task_without_creating() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = test_plan(&exe);
        let runner = FakeRunner::with_xml(&xml_for("C:\\Other\\thing.exe", "LeastPrivilege", true));
        assert_eq!(
            register_autostart(&runner, &plan),
            Err(AutostartError::ForeignTask)
        );
        assert_eq!(runner.verbs(), vec!["/Query".to_string()]);
    }

    #[test]
    fn register_replaces_own_drifted_task() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = test_plan(&exe);
        let drifted = xml_for(&exe.display().to_string(), "HighestAvailable", true);
        let own = xml_for(&exe.display().to_string(), "LeastPrivilege", true);
        let mut runner = FakeRunner::with_xml(&drifted);
        runner.post_create_xml = Some(own);
        register_autostart(&runner, &plan).expect("own drifted task may be normalized");
        assert_eq!(
            runner.verbs(),
            vec![
                "/Query".to_string(),
                "/Create".to_string(),
                "/Query".to_string()
            ]
        );
    }

    fn readback_runner(post_create_xml: Option<String>) -> FakeRunner {
        FakeRunner {
            create_ok: true,
            post_create_xml,
            ..FakeRunner::query_missing()
        }
    }

    fn assert_register_fails_on_readback(runner: &FakeRunner, plan: &AutostartPlan) {
        assert_eq!(
            register_autostart(runner, plan),
            Err(AutostartError::RegisterFailed)
        );
    }

    /// Read-back drift truth table for `verify_registered_task`: each
    /// row is a read-back XML (or `None` for a vanished task) that
    /// creation claims succeeded yet must fail exact registration.
    fn drifted_readback_cases(command: &str) -> Vec<Option<String>> {
        let own = || xml_for(command, "LeastPrivilege", true);
        vec![
            // Foreign read-back: another program's command.
            Some(xml_for("C:\\Other\\thing.exe", "LeastPrivilege", true)),
            // Elevated run level instead of least privilege.
            Some(xml_for(command, "HighestAvailable", true)),
            // No ONLOGON trigger.
            Some(xml_for(command, "LeastPrivilege", false)),
            // Finite PT72H execution limit instead of unlimited.
            Some(own().replace("PT0S", "PT72H")),
            // Battery drift: disallows start on batteries.
            Some(own().replace(
                "<DisallowStartIfOnBatteries>false",
                "<DisallowStartIfOnBatteries>true",
            )),
            // Battery drift: stops when going on batteries.
            Some(own().replace(
                "<StopIfGoingOnBatteries>false",
                "<StopIfGoingOnBatteries>true",
            )),
            // Battery drift: battery settings element removed.
            Some(own().replace(
                "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
                "",
            )),
            // Vanished read-back: creation reported success but the
            // task cannot be queried back; fails closed.
            None,
        ]
    }

    fn assert_drifted_readbacks_fail(plan: &AutostartPlan, command: &str) {
        // A read-back that disallows battery start (or stops on
        // batteries) is drift: the daemon would not start at a
        // battery-powered logon even though registration "succeeded".
        for readback in drifted_readback_cases(command) {
            let runner = readback_runner(readback);
            assert_register_fails_on_readback(&runner, plan);
        }
    }

    /// Read-back truth table for `verify_registered_task`: creation
    /// succeeds, but a read-back task that is foreign, drifted in run
    /// level, missing the ONLOGON trigger, or carrying a finite
    /// execution limit must fail registration (never report success).
    #[test]
    fn register_fails_when_readback_is_not_exact_registration() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = test_plan(&exe);
        assert_drifted_readbacks_fail(&plan, &exe.display().to_string());
    }

    fn assert_unregister_own_task(plan: &AutostartPlan, command: &str) {
        let own = FakeRunner::with_xml(&xml_for(command, "LeastPrivilege", true));
        assert_eq!(unregister_autostart(&own, plan), Ok(true));
        assert_eq!(
            own.verbs(),
            vec!["/Query".to_string(), "/Delete".to_string()]
        );
    }

    fn assert_unregister_refuses_foreign(plan: &AutostartPlan) {
        let foreign =
            FakeRunner::with_xml(&xml_for("C:\\Other\\thing.exe", "LeastPrivilege", true));
        assert_eq!(
            unregister_autostart(&foreign, plan),
            Err(AutostartError::ForeignTask)
        );
        assert_eq!(
            foreign.verbs(),
            vec!["/Query".to_string()],
            "no delete attempted"
        );
    }

    fn assert_unregister_missing_is_noop(plan: &AutostartPlan) {
        let missing = FakeRunner::query_missing();
        assert_eq!(unregister_autostart(&missing, plan), Ok(false));
        assert_eq!(missing.verbs(), vec!["/Query".to_string()]);
    }

    #[test]
    fn unregister_removes_only_our_task() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = test_plan(&exe);
        assert_unregister_own_task(&plan, &exe.display().to_string());
        assert_unregister_refuses_foreign(&plan);
        assert_unregister_missing_is_noop(&plan);
    }

    fn assert_status_registered_for_own(plan: &AutostartPlan, command: &str) {
        let own = FakeRunner::with_xml(&xml_for(command, "LeastPrivilege", true));
        assert_eq!(
            autostart_status(&own, plan),
            Ok(AutostartStatus::Registered)
        );
    }

    fn assert_status_not_registered_when_missing(plan: &AutostartPlan) {
        let missing = FakeRunner::query_missing();
        assert_eq!(
            autostart_status(&missing, plan),
            Ok(AutostartStatus::NotRegistered)
        );
    }

    fn assert_status_foreign_for_drifted_xmls(plan: &AutostartPlan, command: &str) {
        let own = || xml_for(command, "LeastPrivilege", true);
        for xml in [
            // Missing the ONLOGON trigger is drift, not registered.
            xml_for(command, "LeastPrivilege", false),
            // A 72-hour (default) execution limit is drift, not registered.
            own().replace("PT0S", "PT72H"),
            // Battery-disallowing settings are drift too, not registered.
            own().replace(
                "<DisallowStartIfOnBatteries>false",
                "<DisallowStartIfOnBatteries>true",
            ),
        ] {
            let runner = FakeRunner::with_xml(&xml);
            assert_eq!(
                autostart_status(&runner, plan),
                Ok(AutostartStatus::Foreign)
            );
        }
    }

    #[test]
    fn status_distinguishes_registered_missing_and_foreign() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = test_plan(&exe);
        assert_status_registered_for_own(&plan, &exe.display().to_string());
        assert_status_not_registered_when_missing(&plan);
        assert_status_foreign_for_drifted_xmls(&plan, &exe.display().to_string());
    }

    #[test]
    fn localized_missing_task_is_not_registered_not_query_failed() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = test_plan(&exe);
        let runner = FakeRunner::query_missing_localized();
        assert_eq!(
            autostart_status(&runner, &plan),
            Ok(AutostartStatus::NotRegistered)
        );
        assert_eq!(unregister_autostart(&runner, &plan), Ok(false));
    }

    fn assert_parsed_task_identity(parsed: &ExistingTask) {
        assert_eq!(parsed.command, "C:\\Sweeper\\sweeper-daemon.exe");
        assert_eq!(parsed.run_level, "LeastPrivilege");
    }

    fn assert_parsed_task_settings(parsed: &ExistingTask) {
        assert_eq!(parsed.execution_time_limit, "PT0S");
        assert_eq!(parsed.disallow_start_if_on_batteries, "false");
        assert_eq!(parsed.stop_if_going_on_batteries, "false");
    }

    fn assert_parsed_task_trigger(parsed: &ExistingTask) {
        assert!(parsed.has_logon_trigger);
        assert_eq!(parse_task_xml("not xml at all"), None);
    }

    #[test]
    fn parse_task_xml_extracts_command_level_and_trigger() {
        let xml = xml_for("C:\\Sweeper\\sweeper-daemon.exe", "LeastPrivilege", true);
        let parsed = parse_task_xml(&xml).expect("parse");
        assert_parsed_task_identity(&parsed);
        assert_parsed_task_settings(&parsed);
        assert_parsed_task_trigger(&parsed);
    }

    #[test]
    fn parse_task_xml_decodes_escaped_ampersand_in_command() {
        let (_dir, exe) = temp_daemon_exe_in("A&B");
        let plan = test_plan(&exe);
        let escaped = exe.display().to_string().replace('&', "&amp;");
        let runner = FakeRunner::with_xml(&xml_for(&escaped, "LeastPrivilege", true));
        assert_eq!(
            autostart_status(&runner, &plan),
            Ok(AutostartStatus::Registered)
        );
        let parsed = parse_task_xml(&xml_for(&escaped, "LeastPrivilege", true)).expect("parse");
        assert_eq!(parsed.command, exe.display().to_string());
    }

    /// Round-4 (#201): identity is exact. A scheduler output that
    /// replaced a non-ASCII character with `?` (or a lossy U+FFFD)
    /// never proves the task is ours — the previous tolerance test
    /// asserted the criticized behavior (a `caf�` task accepted as
    /// the `café` install, then overwritten/deleted). Legitimate
    /// non-ASCII paths still match when the output preserves them.
    fn assert_exact_non_ascii_command_is_ours(plan: &AutostartPlan, command: &str) {
        // Exact non-ASCII path (UTF-16 XML / capable code page): ours.
        let exact = FakeRunner::with_xml(&xml_for(command, "LeastPrivilege", true));
        assert_eq!(
            autostart_status(&exact, plan),
            Ok(AutostartStatus::Registered)
        );
    }

    fn assert_mangled_status_is_foreign(
        runner: &FakeRunner,
        plan: &AutostartPlan,
        placeholder: &str,
    ) {
        assert_eq!(
            autostart_status(runner, plan),
            Ok(AutostartStatus::Foreign),
            "placeholder {placeholder:?} must not prove identity"
        );
    }

    fn assert_mangled_task_cannot_be_unregistered(runner: &FakeRunner, plan: &AutostartPlan) {
        assert_eq!(
            unregister_autostart(runner, plan),
            Err(AutostartError::ForeignTask)
        );
    }

    fn assert_mangled_task_cannot_be_reregistered(runner: &FakeRunner, plan: &AutostartPlan) {
        assert_eq!(
            register_autostart(runner, plan),
            Err(AutostartError::ForeignTask)
        );
    }

    fn assert_mangled_task_only_queried(runner: &FakeRunner) {
        assert_eq!(
            runner.verbs(),
            vec![
                "/Query".to_string(),
                "/Query".to_string(),
                "/Query".to_string()
            ]
        );
    }

    fn assert_mangled_non_ascii_forms_are_foreign(plan: &AutostartPlan, command: &str) {
        for placeholder in ["?", "\u{FFFD}"] {
            let mangled = command.replace('\u{00E9}', placeholder);
            let runner = FakeRunner::with_xml(&xml_for(&mangled, "LeastPrivilege", true));
            assert_mangled_status_is_foreign(&runner, plan, placeholder);
            // And no ownership-affecting write may proceed against it.
            assert_mangled_task_cannot_be_unregistered(&runner, plan);
            assert_mangled_task_cannot_be_reregistered(&runner, plan);
            assert_mangled_task_only_queried(&runner);
        }
    }

    #[test]
    fn undecodable_non_ascii_command_is_foreign_never_ours() {
        let (_dir, exe) = temp_daemon_exe_in("caf\u{00E9}");
        let plan = test_plan(&exe);
        let command = exe.display().to_string();
        assert_exact_non_ascii_command_is_ours(&plan, &command);
        assert_mangled_non_ascii_forms_are_foreign(&plan, &command);
    }

    fn assert_utf16_scheduler_output_decodes(xml: &str) {
        // UTF-16LE with BOM (scheduler XML redirection shape), é survives.
        let mut utf16: Vec<u8> = vec![0xFF, 0xFE];
        for unit in xml.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(decode_scheduler_output(&utf16), xml);
        // BOM-less UTF-16LE.
        let bare: Vec<u8> = xml.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_scheduler_output(&bare), xml);
    }

    fn assert_legacy_codepage_scheduler_output_decodes() {
        // CP1252 single-byte é (0xE9) is not valid UTF-8.
        assert_eq!(
            decode_scheduler_output(b"C:\\Users\\Alice\\caf\xE9\\x"),
            "C:\\Users\\Alice\\caf\u{00E9}\\x"
        );
        // Plain ASCII/UTF-8 passes through.
        assert_eq!(decode_scheduler_output(b"ERROR: nope"), "ERROR: nope");
    }

    #[test]
    fn decode_scheduler_output_handles_utf16_and_legacy_codepage_bytes() {
        let xml = "<Command>C:\\Users\\Alice\\caf\u{00E9}\\sweeper-daemon.exe</Command>";
        assert_utf16_scheduler_output_decodes(xml);
        assert_legacy_codepage_scheduler_output_decodes();
    }

    #[test]
    fn whoami_sid_parsing_finds_sid_whatever_the_labels() {
        let csv = format!("\"DOM\\user\",\"{TEST_SID}\"\r\n");
        assert_eq!(
            parse_sid_from_whoami_output(&csv).as_deref(),
            Some(TEST_SID)
        );
        assert_eq!(parse_sid_from_whoami_output("no sid here"), None);
    }
}
