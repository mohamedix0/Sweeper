//! Redirected `%TEMP%` guard tests for the scanner.

use super::*;

fn assert_redirected_temp_guard_disabled(candidate: &str, expected_reason_fragment: &str) {
    let local = sweeper_winfs::resolve_known_folder(KnownFolderId::LocalAppData)
        .expect("resolve local appdata");
    let user_temp = CanonicalPath::from_existing_path(&local.join("Temp").to_string_lossy())
        .expect("user temp")
        .into_canonical();
    let guard = evaluate_redirected_temp_candidate(Some(candidate), &user_temp);
    match guard {
        TempGuard::Disabled(reason) => {
            assert!(reason.contains(expected_reason_fragment), "{reason}");
        }
        TempGuard::Use(p) => panic!("expected disabled, got {p}"),
    }
}

#[test]
fn redirected_temp_guard_depth_lt_3_drive_root_disabled() {
    assert_redirected_temp_guard_disabled(r"C:\", "depth < 3");
}

#[test]
fn redirected_temp_guard_identical_to_user_temp_disabled() {
    let local = sweeper_winfs::resolve_known_folder(KnownFolderId::LocalAppData)
        .expect("resolve local appdata");
    let user_temp = CanonicalPath::from_existing_path(&local.join("Temp").to_string_lossy())
        .expect("user temp")
        .into_canonical();
    assert_redirected_temp_guard_disabled(user_temp.as_str(), "identical");
}

#[test]
fn redirected_temp_guard_profile_root_disabled_as_protected_container() {
    let local = sweeper_winfs::resolve_known_folder(KnownFolderId::LocalAppData)
        .expect("resolve local appdata");
    let user_temp = CanonicalPath::from_existing_path(&local.join("Temp").to_string_lossy())
        .expect("user temp")
        .into_canonical();
    let profile =
        sweeper_winfs::resolve_known_folder(KnownFolderId::UserProfile).expect("resolve profile");
    let guard = evaluate_redirected_temp_candidate(Some(&profile.to_string_lossy()), &user_temp);
    match guard {
        TempGuard::Disabled(reason) => {
            assert!(
                reason.contains("protected") || reason.contains("depth < 3"),
                "{reason}"
            )
        }
        TempGuard::Use(p) => panic!("expected disabled, got {p}"),
    }
}
