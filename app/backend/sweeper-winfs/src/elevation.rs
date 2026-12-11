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

/// Interpret an `OpenProcess` failure's last-error code. Only errors that
/// prove the pid does not exist are `Dead`; everything else (access
/// denied included) is `Indeterminate`, never silently dead.
pub(crate) fn interpret_open_failure(code: u32) -> ProcessLiveness {
    match code {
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
pub(crate) fn interpret_wait_result(
    wait_result: u32,
    exit_code_known: bool,
    exit_code: u32,
) -> ProcessLiveness {
    if wait_result == WAIT_OBJECT_0 {
        return ProcessLiveness::Dead;
    }
    if wait_result == WAIT_TIMEOUT {
        return ProcessLiveness::Alive;
    }
    if wait_result == WAIT_FAILED {
        if !exit_code_known {
            return ProcessLiveness::Indeterminate;
        }
        return if exit_code == STILL_ACTIVE {
            ProcessLiveness::Alive
        } else {
            ProcessLiveness::Dead
        };
    }
    ProcessLiveness::Indeterminate
}

/// Combine a liveness probe with the observed creation token.
pub(crate) fn interpret_instance_outcome(
    liveness: ProcessLiveness,
    observed_token: Option<u64>,
    expected_token: u64,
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
fn probe_process(pid: u32) -> (ProcessLiveness, Option<u64>) {
    if pid == 0 {
        return (ProcessLiveness::Dead, None);
    }
    // SAFETY: `OpenProcess` with query-limited + synchronize access on a
    // numeric pid; a nonzero handle is closed exactly once below.
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE_ACCESS,
            0,
            pid,
        )
    };
    if handle.is_null() {
        // SAFETY: reads thread-local last-error state.
        let code = unsafe { GetLastError() };
        return (interpret_open_failure(code), None);
    }
    // SAFETY: `handle` is a valid open process handle with SYNCHRONIZE.
    let wait = unsafe { WaitForSingleObject(handle, 0) };
    let (mut exit_known, mut exit_code) = (false, 0_u32);
    if wait == WAIT_FAILED {
        // SAFETY: `handle` is valid and `exit_code` is writable u32.
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        exit_known = ok != 0;
    }
    let liveness = interpret_wait_result(wait, exit_known, exit_code);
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
fn creation_token_of_handle(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<u64> {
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
    (token != 0).then_some(token)
}

/// Tri-state liveness of `pid` (see [`ProcessLiveness`]).
pub fn process_liveness(pid: u32) -> ProcessLiveness {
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
    pid: u32,
    expected_creation_token: u64,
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
pub fn current_process_creation_token() -> Option<u64> {
    #[cfg(windows)]
    {
        probe_process(std::process::id()).1
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Legacy boolean liveness: `Alive` only. Prefer [`process_liveness`]:
/// `Indeterminate` also reads `false` here, which a reclaim path must
/// never treat as confirmed-dead.
pub fn process_is_alive(pid: u32) -> bool {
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
        interpret_token_elevation(elevation.TokenIsElevated, returned_len, expected_len)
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
pub(crate) fn interpret_token_elevation(
    token_is_elevated: u32,
    returned_len: u32,
    expected_len: u32,
) -> Result<bool> {
    if returned_len < expected_len {
        return Err(WinfsError::Win32 {
            context: "GetTokenInformation(TokenElevation) invalid return length",
            code: invalid_parameter_code(),
        });
    }
    Ok(token_is_elevated != 0)
}

#[cfg(windows)]
fn invalid_parameter_code() -> u32 {
    ERROR_INVALID_PARAMETER
}

#[cfg(not(windows))]
fn invalid_parameter_code() -> u32 {
    87 // ERROR_INVALID_PARAMETER
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::mem;
    use windows_sys::Win32::Security::TOKEN_ELEVATION;

    #[test]
    fn interpret_token_elevation_zero_is_not_elevated() {
        let expected = mem::size_of::<TOKEN_ELEVATION>() as u32;
        assert!(!interpret_token_elevation(0, expected, expected).unwrap());
    }

    #[test]
    fn interpret_token_elevation_nonzero_is_elevated() {
        let expected = mem::size_of::<TOKEN_ELEVATION>() as u32;
        assert!(interpret_token_elevation(1, expected, expected).unwrap());
        assert!(interpret_token_elevation(42, expected, expected).unwrap());
        // Defensive: larger returned length is acceptable.
        assert!(interpret_token_elevation(1, expected + 4, expected).unwrap());
    }

    #[test]
    fn interpret_token_elevation_rejects_short_length() {
        let expected = mem::size_of::<TOKEN_ELEVATION>() as u32;
        let err = interpret_token_elevation(1, expected.saturating_sub(1), expected).unwrap_err();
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

    #[test]
    fn open_failure_invalid_parameter_is_confirmed_dead() {
        assert_eq!(
            interpret_open_failure(ERROR_INVALID_PARAMETER),
            ProcessLiveness::Dead
        );
        assert_eq!(interpret_open_failure(2), ProcessLiveness::Dead);
    }

    #[test]
    fn open_failure_other_errors_are_indeterminate_never_dead() {
        assert_eq!(
            interpret_open_failure(ERROR_ACCESS_DENIED),
            ProcessLiveness::Indeterminate
        );
        assert_eq!(interpret_open_failure(6), ProcessLiveness::Indeterminate);
        assert_eq!(interpret_open_failure(9999), ProcessLiveness::Indeterminate);
    }

    #[test]
    fn signaled_wait_is_dead_even_when_exit_code_is_still_active() {
        // #3: a terminated process can exit with code 259 == STILL_ACTIVE;
        // the zero-time wait, not the exit code, decides termination.
        assert_eq!(
            interpret_wait_result(0, true, STILL_ACTIVE),
            ProcessLiveness::Dead
        );
        assert_eq!(interpret_wait_result(0, true, 0), ProcessLiveness::Dead);
    }

    #[test]
    fn wait_timeout_is_alive_and_failed_wait_uses_exit_code_fallback() {
        assert_eq!(
            interpret_wait_result(258, true, STILL_ACTIVE),
            ProcessLiveness::Alive
        );
        // Fallback only when the wait itself failed: documented limit is
        // that an exit code of 259 here cannot distinguish still-active
        // from terminated-with-259, so it stays fail-closed-alive.
        assert_eq!(
            interpret_wait_result(u32::MAX, true, STILL_ACTIVE),
            ProcessLiveness::Alive
        );
        assert_eq!(
            interpret_wait_result(u32::MAX, true, 1),
            ProcessLiveness::Dead
        );
        assert_eq!(
            interpret_wait_result(u32::MAX, false, 0),
            ProcessLiveness::Indeterminate
        );
        assert_eq!(
            interpret_wait_result(12345, true, 0),
            ProcessLiveness::Indeterminate
        );
    }

    #[test]
    fn instance_outcome_requires_live_matching_creation_token() {
        assert_eq!(
            interpret_instance_outcome(ProcessLiveness::Alive, Some(42), 42),
            ProcessInstanceLiveness::SameInstance
        );
        assert_eq!(
            interpret_instance_outcome(ProcessLiveness::Alive, Some(43), 42),
            ProcessInstanceLiveness::DifferentInstance
        );
        assert_eq!(
            interpret_instance_outcome(ProcessLiveness::Alive, None, 42),
            ProcessInstanceLiveness::Indeterminate
        );
        assert_eq!(
            interpret_instance_outcome(ProcessLiveness::Dead, Some(42), 42),
            ProcessInstanceLiveness::Dead
        );
        assert_eq!(
            interpret_instance_outcome(ProcessLiveness::Indeterminate, Some(42), 42),
            ProcessInstanceLiveness::Indeterminate
        );
    }

    #[test]
    fn current_process_instance_is_same_and_bogus_token_is_different() {
        let pid = std::process::id();
        let token = current_process_creation_token().expect("current process token");
        assert_ne!(token, 0);
        assert_eq!(process_liveness(pid), ProcessLiveness::Alive);
        assert_eq!(
            process_instance_liveness(pid, token),
            ProcessInstanceLiveness::SameInstance
        );
        assert_eq!(
            process_instance_liveness(pid, token.wrapping_add(1)),
            ProcessInstanceLiveness::DifferentInstance
        );
        assert_eq!(process_liveness(0), ProcessLiveness::Dead);
    }

    #[test]
    fn is_process_elevated_returns_ok_without_panic() {
        let result = is_process_elevated();
        assert!(result.is_ok(), "expected Ok, got {result:?}");
        let _ = result.unwrap();
    }
}
