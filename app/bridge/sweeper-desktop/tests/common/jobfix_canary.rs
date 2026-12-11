//! Job-fixture drive-relative canary arrangement (#193): planting the
//! canary where the old drive-relative join would resolve it, and proving
//! drive-relative handles read as indistinguishable unknown handles.

use super::jobfix_reports::{store_report_page, StoreReportPageRequest};
/// Request to plant the drive-relative canary file for one
/// caller-supplied id shape.
pub struct DriveCanaryRequest<'a> {
    pub cwd: &'a std::path::Path,
    pub drive_relative_id: &'a str,
}

/// Indistinguishability check inputs: the store to read from and the
/// drive-relative id that must read like an unknown handle.
pub struct UnknownHandleCheck<'a> {
    pub jobs: &'a sweeper_desktop::jobs::JobStore,
    pub drive_id: &'a str,
}

pub struct CanaryGuard {
    canary: std::path::PathBuf,
    stash: tempfile::TempDir,
}

impl Drop for CanaryGuard {
    fn drop(&mut self) {
        let _ = std::fs::rename(&self.canary, self.stash.path().join("canary.json"));
    }
}

/// The current drive prefix, derived at runtime (no drive literal in source).
pub fn current_drive_prefix() -> String {
    std::env::current_dir()
        .expect("current dir")
        .components()
        .next()
        .and_then(|component| match component {
            std::path::Component::Prefix(prefix) => {
                Some(prefix.as_os_str().to_string_lossy().into_owned())
            }
            _ => None,
        })
        .expect("current dir has a drive prefix")
}

/// Plant the canary where the OLD drive-relative join would resolve it;
/// the stash TempDir lives on the same drive under `cwd` so the drop-time
/// rename stays same-volume.
pub fn plant_drive_canary(request: &DriveCanaryRequest<'_>) -> (std::path::PathBuf, CanaryGuard) {
    let (cwd, drive_relative_id) = (request.cwd, request.drive_relative_id);
    let canary_path = cwd
        .join("daemon-jobs-items")
        .join(format!("{drive_relative_id}.json"));
    std::fs::write(&canary_path, "canary: definitely not json").expect("plant canary");
    let guard = CanaryGuard {
        canary: canary_path.clone(),
        stash: tempfile::Builder::new()
            .prefix("canary-stash-")
            .tempdir_in(cwd)
            .expect("canary stash"),
    };
    (canary_path, guard)
}

/// Drive-relative and unknown handles must be indistinguishable `NotFound`s.
pub fn assert_drive_id_not_found_like_unknown(check: &UnknownHandleCheck<'_>) {
    let (jobs, drive_id) = (check.jobs, check.drive_id);
    let drive_err = store_report_page(StoreReportPageRequest {
        jobs,
        job_id: drive_id,
        pairing_id: Some("foreign-pairing"),
        offset: 0,
        limit: 50,
    })
    .err();
    let unknown_id = "0".repeat(32);
    let unknown_err = store_report_page(StoreReportPageRequest {
        jobs,
        job_id: &unknown_id,
        pairing_id: Some("foreign-pairing"),
        offset: 0,
        limit: 50,
    })
    .err();
    assert_eq!(
        drive_err,
        Some(sweeper_desktop::jobs::JobError::NotFound),
        "drive-relative id must read as a plain unknown handle"
    );
    assert_eq!(
        drive_err, unknown_err,
        "drive-relative and unknown handles must be indistinguishable"
    );
}
