//! Scan-time HEAD-oid approval binding (#216): the determining skip
//! code and the exact comparison applied at revalidation, extracted
//! from `cleanup` so that module stays within its size budget.

use super::parse::valid_object_id;
use super::{WorktreeCleanupTarget, WorktreeRecord, SAFE_MERGED_KEY};

/// Determining skip code when the fresh validated HEAD oid no longer
/// equals the scan-time oid bound at approval (#216): the approval
/// named HEAD A, execution must never run against HEAD B. Applied
/// only after every prior binding passes (branch, dirty/locked,
/// classification key), so existing codes keep their precedence.
pub const HEAD_CHANGED_CODE: &str = "head_changed";

/// HEAD-oid binding (#216), checked LAST: branch equality, the
/// dirty/locked codes, and the exact classification key in the
/// caller keep their precedence exactly as before, so
/// `head_changed` is the determining code only when every prior
/// binding still holds and the validated HEAD oid alone drifted.
/// Comparison is exact string equality after one normalization of
/// the stored value through the same `valid_object_id` plumbing
/// discovery uses (trim, 40/64-hex, lowercase); an unparsable
/// stored value fails closed. A missing stored oid fails closed
/// for sensitive keys (legacy approvals predate the binding — a
/// rescan rebinds) and stays allowed only for the legacy automatic
/// `safe_merged` key.
pub(super) fn check_head_binding(
    record: &WorktreeRecord,
    target: &WorktreeCleanupTarget,
    expected_key: &str,
) -> Result<(), &'static str> {
    let Some(stored) = target.head_oid.as_deref() else {
        return if expected_key == SAFE_MERGED_KEY {
            Ok(())
        } else {
            Err(HEAD_CHANGED_CODE)
        };
    };
    match (valid_object_id(stored), record.head_oid.as_deref()) {
        (Some(normalized), Some(fresh)) if normalized == fresh => Ok(()),
        _ => Err(HEAD_CHANGED_CODE),
    }
}
