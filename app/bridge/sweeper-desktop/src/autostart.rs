//! Per-user daemon autostart registration (#201): a single Task
//! Scheduler task (`SweeperDaemon`), ONLOGON trigger, LIMITED run level —
//! never administrator, never HKLM. Registration and removal are
//! identity-validated before anything is written: an existing task whose
//! executable is not exactly our daemon binary is foreign and is refused
//! (never overwritten, never deleted). All scheduler interaction goes
//! through the injectable [`TaskRunner`] seam; tests use a fake runner
//! and never touch the real scheduler.

use std::path::{Path, PathBuf};

/// The one task name this product owns in the per-user task folder.
pub const TASK_NAME: &str = "SweeperDaemon";

/// The daemon binary file name a valid plan must point at.
const DAEMON_EXE_NAME: &str = "sweeper-daemon.exe";

/// What gets registered: this task, this executable, nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartPlan {
    /// Scheduler task name (`SweeperDaemon`).
    pub task_name: String,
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
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// An existing task as parsed from `/XML` query output.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExistingTask {
    command: String,
    run_level: String,
    has_logon_trigger: bool,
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

/// Build a plan for `exe`, validating it is an absolute, existing
/// `sweeper-daemon.exe` path containing no quote characters (the
/// scheduler command line is quoted as one argv token).
pub fn plan_for_exe(exe: &Path) -> Result<AutostartPlan, AutostartError> {
    let name_ok = exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(DAEMON_EXE_NAME));
    let path_text = exe.to_string_lossy();
    let valid = exe.is_absolute()
        && name_ok
        && exe.is_file()
        && !path_text.contains('"')
        && !path_text.contains('\n')
        && !path_text.contains('\r');
    if !valid {
        return Err(AutostartError::InvalidExe);
    }
    Ok(AutostartPlan {
        task_name: TASK_NAME.to_string(),
        daemon_exe: exe.to_path_buf(),
    })
}

/// Extract one XML element's text (`<Command>…</Command>`), trimmed.
fn xml_element_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

/// Parse just the fields identity validation needs from `/XML` output.
/// No XML parser dependency: the scheduler emits a fixed schema, and a
/// document without a Command element is not a task we can reason about.
fn parse_task_xml(xml: &str) -> Option<ExistingTask> {
    Some(ExistingTask {
        command: xml_element_text(xml, "Command")?,
        run_level: xml_element_text(xml, "RunLevel").unwrap_or_default(),
        has_logon_trigger: xml.contains("<LogonTrigger"),
    })
}

/// Query the named task: `Some` when it exists and parses, `None` when
/// the scheduler reports it missing. Other failures fail closed.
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
    let missing = format!("{}{}", output.stdout, output.stderr)
        .to_ascii_lowercase()
        .contains("cannot find");
    if missing {
        Ok(None)
    } else {
        Err(AutostartError::QueryFailed)
    }
}

/// Whether an existing task's executable is exactly the plan's daemon
/// binary (case- and separator-insensitive). This is the identity check
/// that scopes every write to registrations that are ours.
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

/// Register the plan's task: ONLOGON trigger, LIMITED run level, our
/// daemon executable as the single quoted command. Idempotent when the
/// task is already ours (re-created identically); refused when a task
/// with our name points at a different executable.
pub fn register_autostart(
    runner: &dyn TaskRunner,
    plan: &AutostartPlan,
) -> Result<(), AutostartError> {
    if let Some(existing) = query_task(runner, plan)? {
        if !is_ours(&existing, plan) {
            return Err(AutostartError::ForeignTask);
        }
    }
    let quoted = format!("\"{}\"", plan.daemon_exe.display());
    let args: Vec<String> = [
        "/Create",
        "/TN",
        &plan.task_name,
        "/TR",
        &quoted,
        "/SC",
        "ONLOGON",
        "/RL",
        "LIMITED",
        "/F",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let output = runner.run(&args)?;
    if output.success {
        Ok(())
    } else {
        Err(AutostartError::RegisterFailed)
    }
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
    let exact = is_ours(&existing, plan)
        && existing.run_level.eq_ignore_ascii_case("Limited")
        && existing.has_logon_trigger;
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

    /// Fake scheduler: serves a canned `/XML` query answer and records
    /// every argv so tests can prove refused operations never reach the
    /// create/delete verbs.
    #[derive(Debug, Default)]
    struct FakeRunner {
        query_xml: Option<String>,
        create_ok: bool,
        delete_ok: bool,
        calls: RefCell<Vec<Vec<String>>>,
    }

    impl FakeRunner {
        fn query_missing() -> Self {
            Self::default()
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
    }

    impl TaskRunner for FakeRunner {
        fn run(&self, args: &[String]) -> Result<TaskCommandOutput, AutostartError> {
            self.calls.borrow_mut().push(args.to_vec());
            if args.iter().any(|a| a == "/Query") {
                return Ok(match &self.query_xml {
                    Some(xml) => TaskCommandOutput {
                        success: true,
                        stdout: xml.clone(),
                        stderr: String::new(),
                    },
                    None => TaskCommandOutput {
                        success: false,
                        stdout: String::new(),
                        stderr: "ERROR: The system cannot find the file specified.".into(),
                    },
                });
            }
            if args.iter().any(|a| a == "/Create") {
                return Ok(TaskCommandOutput {
                    success: self.create_ok,
                    ..TaskCommandOutput::default()
                });
            }
            Ok(TaskCommandOutput {
                success: self.delete_ok,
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

    fn xml_for(command: &str, run_level: &str, logon: bool) -> String {
        let trigger = if logon {
            "<LogonTrigger><Enabled>true</Enabled></LogonTrigger>"
        } else {
            "<TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></TimeTrigger>"
        };
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task><Principals><Principal><RunLevel>{run_level}</RunLevel></Principal></Principals><Triggers>{trigger}</Triggers><Actions><Exec><Command>{command}</Command></Exec></Actions></Task>"
        )
    }

    #[test]
    fn plan_rejects_relative_wrong_name_missing_and_quoted_paths() {
        let (_dir, exe) = temp_daemon_exe();
        assert!(plan_for_exe(&exe).is_ok());
        assert_eq!(
            plan_for_exe(Path::new("sweeper-daemon.exe")),
            Err(AutostartError::InvalidExe)
        );
        let wrong = exe.with_file_name("other.exe");
        std::fs::write(&wrong, b"x").expect("write");
        assert_eq!(plan_for_exe(&wrong), Err(AutostartError::InvalidExe));
        let missing = exe.with_file_name("missing").with_extension("exe");
        assert_eq!(plan_for_exe(&missing), Err(AutostartError::InvalidExe));
        let quoted = exe.with_file_name("sweeper\"daemon.exe");
        assert_eq!(plan_for_exe(&quoted), Err(AutostartError::InvalidExe));
    }

    #[test]
    fn register_creates_onlogon_limited_task_when_missing() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = plan_for_exe(&exe).expect("plan");
        let runner = FakeRunner {
            create_ok: true,
            ..FakeRunner::query_missing()
        };
        register_autostart(&runner, &plan).expect("register");
        let calls = runner.calls.borrow();
        assert_eq!(calls.len(), 2, "query then create: {calls:?}");
        let create = &calls[1];
        assert!(create.iter().any(|a| a == "/Create"));
        assert!(create.iter().any(|a| a == TASK_NAME), "{create:?}");
        assert!(create.iter().any(|a| a == "/SC"));
        assert!(create.iter().any(|a| a == "ONLOGON"), "{create:?}");
        assert!(create.iter().any(|a| a == "/RL"));
        assert!(create.iter().any(|a| a == "LIMITED"), "{create:?}");
        let quoted = format!("\"{}\"", exe.display());
        assert!(create.iter().any(|a| a == &quoted), "{create:?}");
    }

    #[test]
    fn register_refuses_foreign_task_without_creating() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = plan_for_exe(&exe).expect("plan");
        let runner = FakeRunner::with_xml(&xml_for("C:\\Other\\thing.exe", "Limited", true));
        assert_eq!(
            register_autostart(&runner, &plan),
            Err(AutostartError::ForeignTask)
        );
        assert_eq!(runner.verbs(), vec!["/Query".to_string()]);
    }

    #[test]
    fn register_replaces_own_drifted_task() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = plan_for_exe(&exe).expect("plan");
        let xml = xml_for(&exe.display().to_string(), "HighestAvailable", true);
        let runner = FakeRunner::with_xml(&xml);
        register_autostart(&runner, &plan).expect("own drifted task may be normalized");
        assert_eq!(
            runner.verbs(),
            vec!["/Query".to_string(), "/Create".to_string()]
        );
    }

    #[test]
    fn unregister_removes_only_our_task() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = plan_for_exe(&exe).expect("plan");
        let own = FakeRunner::with_xml(&xml_for(&exe.display().to_string(), "Limited", true));
        assert_eq!(unregister_autostart(&own, &plan), Ok(true));
        assert_eq!(
            own.verbs(),
            vec!["/Query".to_string(), "/Delete".to_string()]
        );

        let foreign = FakeRunner::with_xml(&xml_for("C:\\Other\\thing.exe", "Limited", true));
        assert_eq!(
            unregister_autostart(&foreign, &plan),
            Err(AutostartError::ForeignTask)
        );
        assert_eq!(
            foreign.verbs(),
            vec!["/Query".to_string()],
            "no delete attempted"
        );

        let missing = FakeRunner::query_missing();
        assert_eq!(unregister_autostart(&missing, &plan), Ok(false));
        assert_eq!(missing.verbs(), vec!["/Query".to_string()]);
    }

    #[test]
    fn status_distinguishes_registered_missing_and_foreign() {
        let (_dir, exe) = temp_daemon_exe();
        let plan = plan_for_exe(&exe).expect("plan");
        let own = FakeRunner::with_xml(&xml_for(&exe.display().to_string(), "Limited", true));
        assert_eq!(
            autostart_status(&own, &plan),
            Ok(AutostartStatus::Registered)
        );
        let missing = FakeRunner::query_missing();
        assert_eq!(
            autostart_status(&missing, &plan),
            Ok(AutostartStatus::NotRegistered)
        );
        let drifted = FakeRunner::with_xml(&xml_for(&exe.display().to_string(), "Limited", false));
        assert_eq!(
            autostart_status(&drifted, &plan),
            Ok(AutostartStatus::Foreign)
        );
    }

    #[test]
    fn parse_task_xml_extracts_command_level_and_trigger() {
        let xml = xml_for("C:\\Sweeper\\sweeper-daemon.exe", "Limited", true);
        let parsed = parse_task_xml(&xml).expect("parse");
        assert_eq!(parsed.command, "C:\\Sweeper\\sweeper-daemon.exe");
        assert_eq!(parsed.run_level, "Limited");
        assert!(parsed.has_logon_trigger);
        assert_eq!(parse_task_xml("not xml at all"), None);
    }
}
