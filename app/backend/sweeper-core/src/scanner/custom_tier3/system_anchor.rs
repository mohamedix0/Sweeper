//! Guaranteed system-drive anchor target (#193): when the bridge sets
//! `SweeperSettings::system_drive_anchor_path` (Full profile), the scan
//! always includes this one extra target anchored at the system drive —
//! independent of the Windows/Known Folders locations and of every
//! configured location, so a Full run can never complete without a
//! system-drive target. The anchor root passes the same Tier 3 target-root
//! validation as recycle-bin/stale roots (depth, Protected Path, link
//! point traversal) and is scanned only through the validated-roots path;
//! an anchor at a protected or missing location yields an unscanned
//! target (present in the report, zero items), never a bypass.

use super::Tier3RunCtx;
use super::*;

/// Target id of the guaranteed system-drive anchor.
pub(super) const SYSTEM_DRIVE_ANCHOR_ID: &str = "system-drive-anchor";

pub(super) fn append_system_drive_anchor_target(
    report: &mut ScanReport,
    ctx: &mut Tier3RunCtx<'_, '_>,
) -> Result<(), ScanError> {
    let Some(anchor) = ctx.settings.system_drive_anchor_path.as_deref() else {
        return Ok(());
    };
    if ctx.progress.cancelled() {
        return Err(ScanError::Cancelled);
    }
    let mut out = super::super::empty_target_result(super::super::TargetResultMeta {
        target_id: SYSTEM_DRIVE_ANCHOR_ID.to_string(),
        target_name: "System Drive".to_string(),
        tier: Tier::Tier1,
        risk: Risk::Caution,
    });
    ctx.progress
        .emit(Some(&out.target_id), Some(&out.target_name));
    if ctx.progress.cancelled() {
        return Err(ScanError::Cancelled);
    }
    match resolve_anchor_root(anchor) {
        Ok(canon) if anchor_already_covered(report, &canon) => {
            // An earlier target (e.g. the elevated allowlisted Windows
            // Update cache on the system drive) already resolved this
            // exact root and counted its contents. Retain the anchor plan
            // entry and its progress slot, but do not scan/count it again.
            out.resolved_paths = vec![canon.to_string()];
            out.status_reason = Some("already covered by an earlier target".to_string());
        }
        Ok(canon) => {
            scan_anchor_root(&mut out, canon, ctx)?;
        }
        Err(()) => {
            // Fixed strings only: the anchor path itself never enters the
            // report status/diagnostics.
            out.scanned = false;
            out.status_reason = Some("system-drive anchor unavailable".to_string());
            out.skipped_diagnostics
                .push("system-drive anchor rejected at scan time".to_string());
        }
    }
    ctx.progress.completed_targets = ctx.progress.completed_targets.saturating_add(1);
    ctx.progress.emit(None, None);
    report.targets.push(out);
    Ok(())
}

/// Whether an earlier target in this run already resolved the exact
/// anchor root (case-insensitive canonical equality), so scanning the
/// anchor again would count the same contents twice.
fn anchor_already_covered(report: &ScanReport, canon: &CanonicalPath) -> bool {
    report.targets.iter().any(|target| {
        target.resolved_paths.iter().any(|resolved| {
            CanonicalPath::parse_lexical(resolved).is_ok_and(|prior| prior.is_same_path(canon))
        })
    })
}

/// Validate the anchor like a Tier 3 target root and canonicalize it.
/// `Err(())` collapses every rejection (protected, missing, link point)
/// into the fixed unscanned outcome above.
fn resolve_anchor_root(anchor: &str) -> Result<CanonicalPath, ()> {
    if !policy::validate_tier3_target_root(anchor).allowed {
        return Err(());
    }
    let canon = CanonicalPath::from_existing_path(anchor)
        .map(|v| v.into_canonical())
        .map_err(|_| ())?;
    if allowlist::path_has_link_point_ancestor(&canon).unwrap_or(true) {
        return Err(());
    }
    Ok(canon)
}

fn scan_anchor_root(
    out: &mut TargetScanResult,
    canon: CanonicalPath,
    ctx: &mut Tier3RunCtx<'_, '_>,
) -> Result<(), ScanError> {
    let td = TargetDefinition {
        id: out.target_id.clone(),
        name: out.target_name.clone(),
        tier: Tier::Tier1,
        risk: Risk::Caution,
        known_folder: KnownFolder::LocalAppData,
        relative_subpath: String::new(),
        scope: sweeper_knowledge::Scope::Contents,
        min_age_hours: (ctx.min_age.as_secs() / 3600) as u32,
        description: "Guaranteed system-drive anchor (contents only).".to_string(),
        requires_elevation: false,
    };
    out.resolved_paths = vec![canon.to_string()];
    let roots = [(out.target_id.clone(), canon)];
    let mut scan_ctx = allowlist::ResolvedRootsScanCtx {
        target: &td,
        roots: &roots,
        min_age: ctx.min_age,
        now: ctx.now,
        progress: ctx.progress,
    };
    allowlist::scan_resolved_roots(&mut scan_ctx, out)
}
