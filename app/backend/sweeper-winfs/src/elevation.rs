//! Read-only process token elevation detection.
//!
//! Used by higher layers to decide whether elevation-only targets may be unlocked.
//! This module performs no filesystem writes and exposes no deletion primitives.

use crate::{Result, WinfsError};

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::mem;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER,
    ERROR_PATH_NOT_FOUND, FILETIME,
};
#[cfg(windows)]
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// `STILL_ACTIVE` (259): `GetExitCodeProcess` result for a running process
/// (not exposed by the enabled windows-sys features).
#[cfg(windows)]
const STILL_ACTIVE: u32 = 259;

/// `SYNCHRONIZE` access mask (same local-constant pattern as `lib.rs`).
#[cfg(windows)]
const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;

/// Zero-time wait outcomes (not all exposed by the enabled windows-sys
/// features).
#[cfg(windows)]
const WAIT_OBJECT_0: u32 = 0;
#[cfg(windows)]
const WAIT_TIMEOUT: u32 = 258;
#[cfg(windows)]
const WAIT_FAILED: u32 = u32::MAX;

/// Tri-state liveness of a process id: callers that reclaim work must
/// treat only [`ProcessLiveness::Dead`] as permission to reclaim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessLiveness {
    /// The process is running (confirmed by a non-signaled wait).
    Alive,
    /// The process is confirmed gone (open failed with a not-found error,
    /// or a zero-time wait signaled).
    Dead,
    /// The query failed without proving exit (e.g. access denied or an
    /// unexpected wait failure). Fail closed: never reclaim on this.
    Indeterminate,
}

/// Liveness of one specific process *instance* (pid + creation time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessInstanceLiveness {
    /// The pid is alive and its creation time matches the recorded token:
    /// it is the same instance that recorded the token.
    SameInstance,
    /// The pid is alive but its creation time differs: the recorded owner
    /// died and the pid was reused by a different process.
    DifferentInstance,
    /// No live process instance exists at the pid.
    Dead,
    /// Liveness or the creation time could not be determined. Fail
    /// closed: never reclaim on this.
    Indeterminate,
}

/// Operating-system process id (typed replacement for a bare `u32` pid).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessId(u32);

impl ProcessId {
    /// The legacy no-process sentinel (`0` probes are always dead).
    pub const ZERO: Self = Self(0);

    /// Wrap a raw operating-system process id.
    pub fn new(pid: u32) -> Self {
        Self(pid)
    }

    /// The raw numeric process id.
    pub fn get(self) -> u32 {
        self.0
    }

    /// Whether this is the no-process sentinel.
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// Process creation-time token (FILETIME as `u64`; typed replacement for
/// a bare token integer). `0` is the legacy no-token sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CreationToken(u64);

impl CreationToken {
    /// The legacy no-token sentinel.
    pub const ZERO: Self = Self(0);

    /// Wrap a raw creation-time token value.
    pub fn new(token: u64) -> Self {
        Self(token)
    }

    /// The raw numeric token value.
    pub fn get(self) -> u64 {
        self.0
    }

    /// Whether this is the no-token sentinel.
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// A raw Win32 last-error code (typed replacement for a bare code integer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Win32ErrorCode(u32);

impl Win32ErrorCode {
    fn new(code: u32) -> Self {
        Self(code)
    }

    fn get(self) -> u32 {
        self.0
    }
}

/// One zero-time wait probe result: the wait outcome plus the exit code
/// when the wait itself failed and the exit code could be read.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WaitObservation {
    wait_result: u32,
    exit_code: Option<u32>,
}

/// One `GetTokenInformation(TokenElevation)` observation: the raw
/// elevated flag plus the returned/expected buffer lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TokenElevationObservation {
    token_is_elevated: u32,
    returned_len: u32,
    expected_len: u32,
}

/// Interpret an `OpenProcess` failure's last-error code. Only errors that
/// prove the pid does not exist are `Dead`; everything else (access
/// denied included) is `Indeterminate`, never silently dead.
#[cfg(windows)]
pub(crate) fn interpret_open_failure(code: Win32ErrorCode) -> ProcessLiveness {
    match code.get() {
        ERROR_INVALID_PARAMETER | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => {
            ProcessLiveness::Dead
        }
        // Access denied proves the pid exists but cannot be queried.
        ERROR_ACCESS_DENIED => ProcessLiveness::Indeterminate,
        _ => ProcessLiveness::Indeterminate,
    }
}

/// Interpret a zero-time `WaitForSingleObject` result. A signaled handle
/// (`WAIT_OBJECT_0`) means terminated regardless of the exit code — a
/// terminated process may exit with `259` (`STILL_ACTIVE`). The exit code
/// is consulted only when the wait itself failed; its documented limit
/// is that `259` then cannot distinguish still-active from
/// terminated-with-259, so it stays fail-closed `Alive`.
#[cfg(windows)]
pub(crate) fn interpret_wait_result(observation: WaitObservation) -> ProcessLiveness {
    if observation.wait_result == WAIT_OBJECT_0 {
        return ProcessLiveness::Dead;
    }
    if observation.wait_result == WAIT_TIMEOUT {
        return ProcessLiveness::Alive;
    }
    if observation.wait_result == WAIT_FAILED {
        return match observation.exit_code {
            None => ProcessLiveness::Indeterminate,
            Some(code) if code == STILL_ACTIVE => ProcessLiveness::Alive,
            Some(_) => ProcessLiveness::Dead,
        };
    }
    ProcessLiveness::Indeterminate
}

/// Combine a liveness probe with the observed creation token.
pub(crate) fn interpret_instance_outcome(
    liveness: ProcessLiveness,
    observed_token: Option<CreationToken>,
    expected_token: CreationToken,
) -> ProcessInstanceLiveness {
    match liveness {
        ProcessLiveness::Dead => ProcessInstanceLiveness::Dead,
        ProcessLiveness::Indeterminate => ProcessInstanceLiveness::Indeterminate,
        ProcessLiveness::Alive => match observed_token {
            Some(token) if token == expected_token => ProcessInstanceLiveness::SameInstance,
            Some(_) => ProcessInstanceLiveness::DifferentInstance,
            None => ProcessInstanceLiveness::Indeterminate,
        },
    }
}

/// Probe one pid: liveness plus its creation-time token when a live
/// process's times can be read (`0` tokens are never produced).
#[cfg(windows)]
fn probe_process(pid: ProcessId) -> (ProcessLiveness, Option<CreationToken>) {
    if pid.is_zero() {
        return (ProcessLiveness::Dead, None);
    }
    // SAFETY: `OpenProcess` with query-limited + synchronize access on a
    // numeric pid; a nonzero handle is closed exactly once below.
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE_ACCESS,
            0,
            pid.get(),
        )
    };
    if handle.is_null() {
        // SAFETY: reads thread-local last-error state.
        let code = unsafe { GetLastError() };
        return (interpret_open_failure(Win32ErrorCode::new(code)), None);
    }
    // SAFETY: `handle` is a valid open process handle with SYNCHRONIZE.
    let wait = unsafe { WaitForSingleObject(handle, 0) };
    let (mut exit_known, mut exit_code) = (false, 0_u32);
    if wait == WAIT_FAILED {
        // SAFETY: `handle` is valid and `exit_code` is writable u32.
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        exit_known = ok != 0;
    }
    let liveness = interpret_wait_result(WaitObservation {
        wait_result: wait,
        exit_code: exit_known.then_some(exit_code),
    });
    let token = if liveness == ProcessLiveness::Alive {
        creation_token_of_handle(handle)
    } else {
        None
    };
    // SAFETY: `handle` came from `OpenProcess` above and is closed once.
    unsafe { CloseHandle(handle) };
    (liveness, token)
}

/// Creation-time token (FILETIME as u64) of an open process handle.
#[cfg(windows)]
fn creation_token_of_handle(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Option<CreationToken> {
    // SAFETY: FILETIME is a plain Win32 data struct; zero-initialization
    // is valid before `GetProcessTimes` overwrites the expected fields.
    let mut creation: FILETIME = unsafe { mem::zeroed() };
    // SAFETY: FILETIME zero-initialization as above.
    let mut exit: FILETIME = unsafe { mem::zeroed() };
    // SAFETY: FILETIME zero-initialization as above.
    let mut kernel: FILETIME = unsafe { mem::zeroed() };
    // SAFETY: FILETIME zero-initialization as above.
    let mut user: FILETIME = unsafe { mem::zeroed() };
    // SAFETY: `handle` is a valid open process handle and every out
    // pointer targets writable FILETIME storage.
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    let token = ((u64::from(creation.dwHighDateTime)) << 32) | u64::from(creation.dwLowDateTime);
    (token != 0).then_some(CreationToken(token))
}

/// Tri-state liveness of `pid` (see [`ProcessLiveness`]).
pub fn process_liveness(pid: ProcessId) -> ProcessLiveness {
    #[cfg(windows)]
    {
        probe_process(pid).0
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        ProcessLiveness::Indeterminate
    }
}

/// Whether the live process at `pid` is the instance that recorded
/// `expected_creation_token` (see [`ProcessInstanceLiveness`]).
pub fn process_instance_liveness(
    pid: ProcessId,
    expected_creation_token: CreationToken,
) -> ProcessInstanceLiveness {
    #[cfg(windows)]
    {
        let (liveness, observed) = probe_process(pid);
        interpret_instance_outcome(liveness, observed, expected_creation_token)
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, expected_creation_token);
        ProcessInstanceLiveness::Indeterminate
    }
}

/// Creation-time token of the current process, to record alongside its
/// pid when claiming work (`None` when it cannot be read; callers store
/// `0`, the legacy no-token sentinel).
pub fn current_process_creation_token() -> Option<CreationToken> {
    #[cfg(windows)]
    {
        probe_process(ProcessId::new(std::process::id())).1
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Legacy boolean liveness: `Alive` only. Prefer [`process_liveness`]:
/// `Indeterminate` also reads `false` here, which a reclaim path must
/// never treat as confirmed-dead.
pub fn process_is_alive(pid: ProcessId) -> bool {
    process_liveness(pid) == ProcessLiveness::Alive
}

/// Returns `true` if the current process token is elevated.
///
/// This is a read-only query (no privilege escalation, no filesystem mutation).
pub fn is_process_elevated() -> Result<bool> {
    #[cfg(windows)]
    {
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle to the current process; it does not
        // require closing and is valid for the duration of the call.
        let process = unsafe { GetCurrentProcess() };
        let mut token_raw: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        // SAFETY: `process` is a valid process pseudo-handle and `token_raw` points to writable
        // storage for one HANDLE. On success, `token_raw` receives an open token handle that must be
        // closed exactly once, which is enforced by wrapping it in `SafeHandle`.
        let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token_raw) };
        if ok == 0 {
            // SAFETY: reads thread-local last-error state.
            let code = unsafe { GetLastError() };
            return Err(WinfsError::Win32 {
                context: "OpenProcessToken(GetCurrentProcess, TOKEN_QUERY)",
                code,
            });
        }
        let token = crate::SafeHandle::from_raw(token_raw);
        // SAFETY: `TOKEN_ELEVATION` is a plain Win32 data struct; zero-initialization is valid
        // before `GetTokenInformation(TokenElevation)` overwrites the expected bytes.
        let mut elevation: TOKEN_ELEVATION = unsafe { mem::zeroed() };
        let mut returned_len: u32 = 0;
        let expected_len = mem::size_of::<TOKEN_ELEVATION>() as u32;
        // SAFETY: `token` is a valid open process token handle. `elevation` points to writable
        // storage of `TOKEN_ELEVATION` for `expected_len` bytes, and `returned_len` points to
        // writable storage for one u32. The buffer type/size match the `TokenElevation` class.
        let ok = unsafe {
            GetTokenInformation(
                token.raw(),
                TokenElevation,
                &mut elevation as *mut _ as *mut c_void,
                expected_len,
                &mut returned_len,
            )
        };
        if ok == 0 {
            // SAFETY: reads thread-local last-error state.
            let code = unsafe { GetLastError() };
            return Err(WinfsError::Win32 {
                context: "GetTokenInformation(TokenElevation)",
                code,
            });
        }
        interpret_token_elevation(TokenElevationObservation {
            token_is_elevated: elevation.TokenIsElevated,
            returned_len,
            expected_len,
        })
    }
    #[cfg(not(windows))]
    {
        Err(WinfsError::Win32 {
            context: "is_process_elevated(unsupported platform)",
            code: 0,
        })
    }
}

/// Interprets a raw `TOKEN_ELEVATION.TokenIsElevated` value and validates the returned length.
///
/// Deterministic helper for unit tests (no syscalls).
pub(crate) fn interpret_token_elevation(observation: TokenElevationObservation) -> Result<bool> {
    if observation.returned_len < observation.expected_len {
        return Err(WinfsError::Win32 {
            context: "GetTokenInformation(TokenElevation) invalid return length",
            code: invalid_parameter_code().get(),
        });
    }
    Ok(observation.token_is_elevated != 0)
}

#[cfg(windows)]
fn invalid_parameter_code() -> Win32ErrorCode {
    Win32ErrorCode::new(ERROR_INVALID_PARAMETER)
}

#[cfg(not(windows))]
fn invalid_parameter_code() -> Win32ErrorCode {
    Win32ErrorCode::new(87) // ERROR_INVALID_PARAMETER
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::mem;
    use windows_sys::Win32::Security::TOKEN_ELEVATION;

    fn token_observation(
        token_is_elevated: u32,
        returned_len: u32,
        expected_len: u32,
    ) -> TokenElevationObservation {
        TokenElevationObservation {
            token_is_elevated,
            returned_len,
            expected_len,
        }
    }

    #[test]
    fn interpret_token_elevation_zero_is_not_elevated() {
        let expected = mem::size_of::<TOKEN_ELEVATION>() as u32;
        assert!(!interpret_token_elevation(token_observation(0, expected, expected)).unwrap());
    }

    #[test]
    fn interpret_token_elevation_nonzero_is_elevated() {
        let expected = mem::size_of::<TOKEN_ELEVATION>() as u32;
        assert!(interpret_token_elevation(token_observation(1, expected, expected)).unwrap());
        assert!(interpret_token_elevation(token_observation(42, expected, expected)).unwrap());
        // Defensive: larger returned length is acceptable.
        assert!(interpret_token_elevation(token_observation(1, expected + 4, expected)).unwrap());
    }

    #[test]
    fn interpret_token_elevation_rejects_short_length() {
        let expected = mem::size_of::<TOKEN_ELEVATION>() as u32;
        let err =
            interpret_token_elevation(token_observation(1, expected.saturating_sub(1), expected))
                .unwrap_err();
        match err {
            WinfsError::Win32 { context, code } => {
                assert!(context.contains("invalid return length"));
                assert_eq!(
                    code,
                    windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER
                );
            }
            other => panic!("expected Win32 error, got {other:?}"),
        }
    }

    fn wait_observation(wait_result: u32, exit_code: Option<u32>) -> WaitObservation {
        WaitObservation {
            wait_result,
            exit_code,
        }
    }

    #[test]
    fn open_failure_invalid_parameter_is_confirmed_dead() {
        assert_eq!(
            interpret_open_failure(Win32ErrorCode::new(ERROR_INVALID_PARAMETER)),
            ProcessLiveness::Dead
        );
        assert_eq!(
            interpret_open_failure(Win32ErrorCode::new(2)),
            ProcessLiveness::Dead
        );
    }

    #[test]
    fn open_failure_other_errors_are_indeterminate_never_dead() {
        assert_eq!(
            interpret_open_failure(Win32ErrorCode::new(ERROR_ACCESS_DENIED)),
            ProcessLiveness::Indeterminate
        );
        assert_eq!(
            interpret_open_failure(Win32ErrorCode::new(6)),
            ProcessLiveness::Indeterminate
        );
        assert_eq!(
            interpret_open_failure(Win32ErrorCode::new(9999)),
            ProcessLiveness::Indeterminate
        );
    }

    #[test]
    fn signaled_wait_is_dead_even_when_exit_code_is_still_active() {
        // #3: a terminated process can exit with code 259 == STILL_ACTIVE;
        // the zero-time wait, not the exit code, decides termination.
        assert_eq!(
            interpret_wait_result(wait_observation(0, Some(STILL_ACTIVE))),
            ProcessLiveness::Dead
        );
        assert_eq!(
            interpret_wait_result(wait_observation(0, Some(0))),
            ProcessLiveness::Dead
        );
    }

    #[test]
    fn wait_timeout_is_alive_and_failed_wait_uses_exit_code_fallback() {
        assert_eq!(
            interpret_wait_result(wait_observation(258, Some(STILL_ACTIVE))),
            ProcessLiveness::Alive
        );
        // Fallback only when the wait itself failed: documented limit is
        // that an exit code of 259 here cannot distinguish still-active
        // from terminated-with-259, so it stays fail-closed-alive.
        assert_eq!(
            interpret_wait_result(wait_observation(u32::MAX, Some(STILL_ACTIVE))),
            ProcessLiveness::Alive
        );
        assert_eq!(
            interpret_wait_result(wait_observation(u32::MAX, Some(1))),
            ProcessLiveness::Dead
        );
        assert_eq!(
            interpret_wait_result(wait_observation(u32::MAX, None)),
            ProcessLiveness::Indeterminate
        );
        assert_eq!(
            interpret_wait_result(wait_observation(12345, Some(0))),
            ProcessLiveness::Indeterminate
        );
    }

    #[test]
    fn instance_outcome_requires_live_matching_creation_token() {
        assert_eq!(
            interpret_instance_outcome(
                ProcessLiveness::Alive,
                Some(CreationToken::new(42)),
                CreationToken::new(42)
            ),
            ProcessInstanceLiveness::SameInstance
        );
        assert_eq!(
            interpret_instance_outcome(
                ProcessLiveness::Alive,
                Some(CreationToken::new(43)),
                CreationToken::new(42)
            ),
            ProcessInstanceLiveness::DifferentInstance
        );
        assert_eq!(
            interpret_instance_outcome(ProcessLiveness::Alive, None, CreationToken::new(42)),
            ProcessInstanceLiveness::Indeterminate
        );
        assert_eq!(
            interpret_instance_outcome(
                ProcessLiveness::Dead,
                Some(CreationToken::new(42)),
                CreationToken::new(42)
            ),
            ProcessInstanceLiveness::Dead
        );
        assert_eq!(
            interpret_instance_outcome(
                ProcessLiveness::Indeterminate,
                Some(CreationToken::new(42)),
                CreationToken::new(42)
            ),
            ProcessInstanceLiveness::Indeterminate
        );
    }

    #[test]
    fn current_process_instance_is_same_and_bogus_token_is_different() {
        let pid = ProcessId::new(std::process::id());
        let token = current_process_creation_token().expect("current process token");
        assert_ne!(token, CreationToken::ZERO);
        assert_eq!(process_liveness(pid), ProcessLiveness::Alive);
        assert_eq!(
            process_instance_liveness(pid, token),
            ProcessInstanceLiveness::SameInstance
        );
        assert_eq!(
            process_instance_liveness(pid, CreationToken::new(token.get().wrapping_add(1))),
            ProcessInstanceLiveness::DifferentInstance
        );
        assert_eq!(process_liveness(ProcessId::ZERO), ProcessLiveness::Dead);
    }

    #[test]
    fn is_process_elevated_returns_ok_without_panic() {
        let result = is_process_elevated();
        assert!(result.is_ok(), "expected Ok, got {result:?}");
        let _ = result.unwrap();
    }
}
