//! Per-job report items storage: the items directory/file layout beside
//! the metadata file, the handle-safety predicate for caller-supplied
//! ids, and paged report reads delivering one bounded PAGE slice (the
//! job's own items file is loaded to slice it; within-job streaming is
//! out of scope).

use std::path::{Path, PathBuf};

use super::model::{JobError, ReportPage, ReportPageQuery, MAX_REPORT_LIMIT};
use super::pending::{apply_pending_overlay, pending_items};
use super::store::{find_owned, JobStore, LockedStateContext};

impl JobStore {
    /// The per-job items directory belonging to a metadata file.
    pub(crate) fn items_dir_for(metadata_path: &Path) -> PathBuf {
        match metadata_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            Some(parent) => parent.join("daemon-jobs-items"),
            None => PathBuf::from("daemon-jobs-items"),
        }
    }

    /// Whether `job_id` cannot be a job handle: empty, or carrying any
    /// path separator / parent segment, so a caller-supplied id can never
    /// escape the items directory.
    pub(crate) fn job_id_cannot_be_handle(job_id: &str) -> bool {
        const FORBIDDEN_SEGMENTS: [&str; 3] = ["/", "\\", ".."];
        job_id.is_empty() || FORBIDDEN_SEGMENTS.iter().any(|seg| job_id.contains(seg))
    }

    /// The items file for one job, or `None` for an id that cannot be a
    /// job handle (see [`Self::job_id_cannot_be_handle`]).
    pub(crate) fn items_path_for(metadata_path: &Path, job_id: &str) -> Option<PathBuf> {
        if Self::job_id_cannot_be_handle(job_id) {
            return None;
        }
        Some(Self::items_dir_for(metadata_path).join(format!("{job_id}.json")))
    }

    /// One bounded report page for a job: metadata plus only the requested
    /// slice `[offset, offset + limit)` of its per-job items (loaded from
    /// that job's items file alone, or from a retained terminal outcome).
    /// The store enforces the page bound itself (`1..=200`, else
    /// `InvalidInput`) regardless of caller.
    pub fn report_page_query(&self, query: ReportPageQuery<'_>) -> Result<ReportPage, JobError> {
        let ReportPageQuery {
            job_id,
            pairing_id,
            offset,
            limit,
            lock_deadline,
        } = query;
        if limit == 0 || limit > MAX_REPORT_LIMIT {
            return Err(JobError::InvalidInput);
        }
        // Flush attempt at the start of the operation (same process).
        let _ = self.flush_pending_terminals_bounded(lock_deadline);
        let (mut job, all_items, pending) = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline,
                preload_items_for: Some(job_id),
            },
            |state| {
                // Snapshot the retained outcome INSIDE the locked section
                // so items/overlay match the persisted record read here.
                let pending = self.pending_terminal(job_id);
                let Some(found) = find_owned(state, job_id, pairing_id) else {
                    return (Err(JobError::NotFound), false);
                };
                let job = found.clone();
                let items = match &pending {
                    Some(pending) => pending_items(pending, &job),
                    None => state
                        .items_by_job
                        .get(&job.job_id)
                        .cloned()
                        .unwrap_or_default(),
                };
                (Ok((job, items, pending)), false)
            },
        )?;
        if let Some(pending) = &pending {
            apply_pending_overlay(&mut job, pending);
        }
        let total_item_count = all_items.len() as u64;
        let items = all_items.into_iter().skip(offset).take(limit).collect();
        Ok(ReportPage {
            job,
            items,
            total_item_count,
        })
    }
}
