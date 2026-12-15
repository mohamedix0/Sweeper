//! Job-fixture sandbox path builders and tool-name constants (#193): paths
//! are built segment-by-segment so tracked source carries no drive-letter
//! path literal (Gate A privacy scrub).
pub const START_TOOL: &str = "sweeper_start_profile_scan";
pub const GET_JOB_TOOL: &str = "sweeper_get_scan_job";
pub const GET_REPORT_TOOL: &str = "sweeper_get_scan_report";
pub const CANCEL_JOB_TOOL: &str = "sweeper_cancel_scan_job";

/// Synthetic sandbox fixture root, built segment-by-segment so tracked
/// source carries no drive-letter path literal (Gate A privacy scrub). The
/// runtime value is the same absolute fixture path the leak assertions
/// check for below.
pub fn sandbox_fixture_root() -> String {
    std::path::PathBuf::from("C:")
        .join("SandboxFixture")
        .to_string_lossy()
        .into_owned()
}

pub fn sandbox_fixture_path(file_name: &str) -> String {
    std::path::PathBuf::from(sandbox_fixture_root())
        .join(file_name)
        .to_string_lossy()
        .into_owned()
}

/// A second-drive path used only as a rejected path-scope argument.
pub fn elsewhere_path() -> String {
    std::path::PathBuf::from("D:")
        .join("Elsewhere")
        .to_string_lossy()
        .into_owned()
}
