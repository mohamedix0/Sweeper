//! Scoped retirement of Sweeper-owned maintenance files (activity logs and
//! job-report item files) for retention rotation. These helpers are not
//! general `Clean` target deletion primitives: only exact Sweeper-owned
//! file shapes directly inside an inspected, non-Link-Point directory are
//! eligible, and anything else is refused.

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{GetLastError, ERROR_INVALID_PARAMETER};
use windows_sys::Win32::Storage::FileSystem::{DeleteFileW, FILE_ATTRIBUTE_DIRECTORY};

use super::{
    inspect_handle, is_not_found, open_for_inspection, to_wide, HandleInspection, ReparseTagClass,
    Result, SafeHandle, WinfsError,
};

fn invalid_parameter(context: &'static str) -> WinfsError {
    WinfsError::Win32 {
        context,
        code: ERROR_INVALID_PARAMETER,
    }
}

/// Open and inspect `dir`, refusing anything that is not a plain
/// (non-Link-Point) directory, and return its resolved final path.
fn validated_final_dir(dir: &Path, context: &'static str) -> Result<PathBuf> {
    let dir_handle = open_for_inspection(dir)?;
    let inspection = inspect_handle(&dir_handle)?;
    if !is_plain_directory(&inspection) {
        return Err(invalid_parameter(context));
    }
    Ok(PathBuf::from(strip_extended_prefix(&inspection.final_path)))
}

fn is_plain_directory(inspection: &HandleInspection) -> bool {
    if (inspection.attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return false;
    }
    !matches!(inspection.reparse, ReparseTagClass::LinkPoint)
}

/// Open the retirement target, mapping a missing file to `None` (a no-op
/// success for the caller) and surfacing every other error unchanged.
fn open_target_if_present(target_path: &Path) -> Result<Option<SafeHandle>> {
    match open_for_inspection(target_path) {
        Ok(handle) => Ok(Some(handle)),
        Err(WinfsError::Win32 { code, .. }) if is_not_found(code) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Re-validate the opened target from its handle: it must be a plain file
/// (not a directory or any reparse point) directly inside the validated
/// directory.
fn validate_target_file(
    file_handle: &SafeHandle,
    final_dir: &Path,
    target_context: &'static str,
    containment_context: &'static str,
) -> Result<()> {
    let file_inspection = inspect_handle(file_handle)?;
    if !is_plain_file(&file_inspection) {
        return Err(invalid_parameter(target_context));
    }
    if !is_path_direct_child_of_dir(
        &strip_extended_prefix(&file_inspection.final_path),
        final_dir,
    ) {
        return Err(invalid_parameter(containment_context));
    }
    Ok(())
}

fn is_plain_file(inspection: &HandleInspection) -> bool {
    if (inspection.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return false;
    }
    matches!(inspection.reparse, ReparseTagClass::NotReparse)
}

/// Retire (delete) a single Sweeper journal/log file within `logs_dir`.
///
/// Strictly scoped maintenance helper for log rotation (not a `Clean` target deletion primitive).
/// Only files whose names match Sweeper activity-log naming (`clean-*.jsonl` or
/// `scan-*.jsonl`) are eligible.
pub fn retire_sweeper_log_file(logs_dir: &Path, file_name: &str) -> Result<()> {
    retire_sweeper_file(&retirement_request(
        RetirementKind::LogFile,
        logs_dir,
        file_name,
    ))
}

fn is_valid_sweeper_log_file_name(file_name: &str) -> bool {
    if file_name.is_empty() {
        return false;
    }
    if has_path_separator_or_traversal(file_name) {
        return false;
    }
    is_sweeper_journal_log_name(file_name)
}

/// A retirement target name must be a bare file name: no path
/// separators and no parent-directory traversal sequence anywhere.
fn has_path_separator_or_traversal(file_name: &str) -> bool {
    if file_name.contains('/') {
        return true;
    }
    if file_name.contains('\\') {
        return true;
    }
    file_name.contains("..")
}

/// Retire (delete) one Sweeper job-report items file within `items_dir`
/// (#201 retention purge).
///
/// Strictly scoped maintenance helper, sibling of
/// [`retire_sweeper_log_file`]: only files named `<32 lowercase hex>.ndjson`
/// (the exact shape the job store mints) directly inside the inspected,
/// non-Link-Point items directory are eligible. Anything else — traversal,
/// foreign names, directories, reparse points, or a target escaping the
/// directory — is refused. A missing file is a no-op success.
pub fn retire_sweeper_job_items_file(items_dir: &Path, file_name: &str) -> Result<()> {
    retire_sweeper_file(&retirement_request(
        RetirementKind::JobItemsFile,
        items_dir,
        file_name,
    ))
}

/// Which scoped retirement a public wrapper performs: the name-shape
/// validator and the fixed error contexts differ, everything else
/// (the shared pipeline in [`retire_sweeper_file`]) is identical.
enum RetirementKind {
    LogFile,
    JobItemsFile,
}

fn retirement_request<'a>(
    kind: RetirementKind,
    dir: &'a Path,
    file_name: &'a str,
) -> RetirementRequest<'a> {
    match kind {
        RetirementKind::LogFile => RetirementRequest {
            dir,
            file_name,
            is_valid_name: is_valid_sweeper_log_file_name,
            name_context: "retire_sweeper_log_file(validate file_name)",
            dir_context: "retire_sweeper_log_file(validate logs_dir)",
            target_context: "retire_sweeper_log_file(validate target file)",
            containment_context: "retire_sweeper_log_file(validate containment)",
            delete_context: "DeleteFileW(retire_sweeper_log_file)",
        },
        RetirementKind::JobItemsFile => RetirementRequest {
            dir,
            file_name,
            is_valid_name: is_sweeper_job_items_name,
            name_context: "retire_sweeper_job_items_file(validate file_name)",
            dir_context: "retire_sweeper_job_items_file(validate items_dir)",
            target_context: "retire_sweeper_job_items_file(validate target file)",
            containment_context: "retire_sweeper_job_items_file(validate containment)",
            delete_context: "DeleteFileW(retire_sweeper_job_items_file)",
        },
    }
}

/// One scoped retirement: the directory to inspect, the exact file-name
/// shape validator, and the fixed error contexts each refusal carries.
/// The two public wrappers differ only in these fields.
struct RetirementRequest<'a> {
    dir: &'a Path,
    file_name: &'a str,
    is_valid_name: fn(&str) -> bool,
    name_context: &'static str,
    dir_context: &'static str,
    target_context: &'static str,
    containment_context: &'static str,
    delete_context: &'static str,
}

/// Shared retirement pipeline for both public wrappers: validate the
/// name shape, inspect the directory, re-validate the opened target
/// from its handle, then delete the validated path. A missing file is
/// a no-op success at every step — including an absent items/logs
/// directory, which means the file is already gone just the same.
/// Other directory-open failures (denied access, invalid directory,
/// inspection failures) still surface unchanged.
fn retire_sweeper_file(request: &RetirementRequest) -> Result<()> {
    if !(request.is_valid_name)(request.file_name) {
        return Err(invalid_parameter(request.name_context));
    }
    let final_dir = match validated_final_dir(request.dir, request.dir_context) {
        Ok(final_dir) => final_dir,
        Err(WinfsError::Win32 { code, .. }) if is_not_found(code) => return Ok(()),
        Err(error) => return Err(error),
    };
    let target_path = final_dir.join(request.file_name);
    let Some(file_handle) = open_target_if_present(&target_path)? else {
        return Ok(());
    };
    validate_target_file(
        &file_handle,
        &final_dir,
        request.target_context,
        request.containment_context,
    )?;
    drop(file_handle);
    delete_retirement_file(&target_path, request.delete_context)
}

/// Delete one already-validated retirement target. `delete_context`
/// names the public wrapper in the fixed error on failure.
fn delete_retirement_file(target_path: &Path, delete_context: &'static str) -> Result<()> {
    let wide = to_wide(target_path);
    // SAFETY: `wide` is a NUL-terminated UTF-16 path buffer for a validated
    // Sweeper-owned file directly inside the inspected directory. This is
    // maintenance-only retention retirement and does not implement general
    // `Clean` target deletion semantics.
    let ok = unsafe { DeleteFileW(wide.as_ptr()) };
    if ok == 0 {
        // SAFETY: `GetLastError` is called immediately after a failed Win32
        // API call on this thread to retrieve its thread-local error code.
        // No pointers are dereferenced and no invariants beyond the
        // preceding FFI call's contract are relied on.
        let err = unsafe { GetLastError() };
        if is_not_found(err) {
            return Ok(());
        }
        return Err(WinfsError::Win32 {
            context: delete_context,
            code: err,
        });
    }
    Ok(())
}

fn is_sweeper_job_items_name(file_name: &str) -> bool {
    let Some(stem) = file_name.strip_suffix(".ndjson") else {
        return false;
    };
    is_lowercase_hex_stem(stem)
}

fn is_lowercase_hex_stem(stem: &str) -> bool {
    if stem.len() != 32 {
        return false;
    }
    stem.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn is_sweeper_journal_log_name(file_name: &str) -> bool {
    // Both Clean journals and scan summary logs participate in rotation.
    // `is_activity_log_file` counts names case-insensitively for retention, so
    // the retirement validator must use the same casing rule or uppercase logs
    // stay beyond the cap forever. The original name is retained by the caller
    // for the file operation; only this check is case-folded.
    let folded = file_name.to_ascii_lowercase();
    let Some(rest) = folded
        .strip_prefix("clean-")
        .or_else(|| folded.strip_prefix("scan-"))
    else {
        return false;
    };
    let Some(stem) = rest.strip_suffix(".jsonl") else {
        return false;
    };
    if stem.is_empty() || !stem.is_ascii() {
        return false;
    }
    // Expected shape: <unix_secs>-<pid>-<nanos>
    let parts: Vec<&str> = stem.split('-').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn strip_extended_prefix(s: &str) -> String {
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", rest)
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.to_string()
    }
}

fn is_path_direct_child_of_dir(path: &str, dir: &Path) -> bool {
    let stripped = strip_extended_prefix(path);
    let path = Path::new(&stripped);
    let Some(parent) = path.parent() else {
        return false;
    };
    let Some(name) = path.file_name() else {
        return false;
    };
    // Best-effort lexical containment against resolved directory path.
    parent
        .to_string_lossy()
        .eq_ignore_ascii_case(&dir.to_string_lossy())
        && !name.to_string_lossy().is_empty()
}
