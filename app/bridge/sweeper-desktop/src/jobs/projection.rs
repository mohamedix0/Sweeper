//! Minimized JSON projections crossing the MCP/GUI boundary: job
//! metadata, category summaries, and report items — never local paths.

use super::model::{CategorySummary, StoredJob, StoredReportItem};

/// JSON projection of a job for MCP/GUI payloads: metadata, progress, and
/// category summaries — never report items' local paths, never secrets.
pub fn job_json(job: &StoredJob, deduped: bool) -> serde_json::Value {
    serde_json::json!({
        "job_id": job.job_id,
        "pairing_id": job.pairing_id,
        "principal_name": job.principal_name,
        "profile": job.profile,
        "status": job.status.label(),
        "includes_c_scan": job.includes_c_scan,
        "scope_labels": job.scope_labels,
        "created_at_unix_secs": job.created_at_unix_secs,
        "updated_at_unix_secs": job.updated_at_unix_secs,
        "completed_targets": job.progress.completed_targets,
        "total_targets": job.progress.total_targets,
        "scanned_items": job.progress.scanned_items.to_string(),
        "scanned_bytes": job.progress.scanned_bytes.to_string(),
        "current_target_name": job.progress.current_target_name,
        "cancel_requested": job.cancel_requested,
        "failure_reason": job.failure_reason,
        "total_item_count": job.total_item_count.to_string(),
        "total_skipped_count": job.total_skipped_count.to_string(),
        "total_size_bytes": job.total_size_bytes.to_string(),
        "deduped": deduped,
        "categories": job.categories.iter().map(category_json).collect::<Vec<_>>(),
    })
}

fn category_json(category: &CategorySummary) -> serde_json::Value {
    serde_json::json!({
        "category": category.category,
        "label": category.label,
        "risk": category.risk,
        "size_bytes": category.size_bytes.to_string(),
        "item_count": category.item_count.to_string(),
        "skipped_count": category.skipped_count.to_string(),
        "skip_reason_codes": category.skip_reason_codes,
    })
}

/// Minimized report-item projection: the only item shape that ever crosses
/// the MCP boundary (and the GUI DTO boundary).
pub fn minimized_item_json(item: &StoredReportItem) -> serde_json::Value {
    serde_json::json!({
        "item_id": item.item_id,
        "category": item.category,
        "label": item.label,
        "risk": item.risk,
        "size_bytes": item.size_bytes.to_string(),
        "reason_codes": item.reason_codes,
    })
}
