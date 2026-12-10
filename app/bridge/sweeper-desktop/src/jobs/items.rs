//! Per-job report items storage: the items directory/file layout beside
//! the metadata file, the handle-safety predicate for caller-supplied
//! ids, and paged report reads delivering one bounded PAGE slice. Items
//! are stored as NDJSON (one JSON item per line); a page read streams
//! only the requested lines and deserializes only those items, with the
//! total taken from the committed metadata count. Ownership is proven
//! from the metadata record inside the locked section BEFORE any items
//! file is touched, and disk items are served only when the committed
//! job status is `Completed` (or a retained completion overlays it).

use std::io::BufRead;
use std::path::{Path, PathBuf};

use super::model::{
    JobError, JobStatus, ReportPage, ReportPageQuery, StoredJob, StoredReportItem, MAX_REPORT_LIMIT,
};
use super::pending::{apply_pending_overlay, pending_page, PendingTerminal};
use super::store::{find_owned, Backend, JobStore, JobsState, LockedStateContext};

/// One bounded page window `[offset, offset + limit)`.
#[derive(Debug, Clone, Copy)]
struct PageWindow {
    offset: usize,
    limit: usize,
}

/// Parameters for one NDJSON items-page read (the non-`self` arguments
/// of `read_items_page`).
struct ItemsPageQuery<'a> {
    metadata_path: &'a Path,
    job_id: &'a str,
    window: PageWindow,
}

/// A found job plus its retained-outcome snapshot and page window,
/// carried out of the locked report-page section.
struct LockedReportJob {
    job: StoredJob,
    pending: Option<PendingTerminal>,
    window: PageWindow,
}

/// The result of the locked report-page section, before any retained
/// overlay is applied to the job metadata.
struct LockedReportPage {
    job: StoredJob,
    pending: Option<PendingTerminal>,
    items: Vec<StoredReportItem>,
    total_item_count: u64,
}

/// The store's own page bound (`1..=200`, else `InvalidInput`), checked
/// before any flush or lock work so an out-of-bound caller fails fast.
fn validate_report_limit(limit: usize) -> Result<(), JobError> {
    if limit == 0 || limit > MAX_REPORT_LIMIT {
        return Err(JobError::InvalidInput);
    }
    Ok(())
}

/// Assemble the caller-visible page from the locked section's result:
/// apply the retained-outcome overlay (snapshotted inside the lock) to
/// the job metadata, then hand back metadata, items, and total.
fn assemble_report_page(locked: LockedReportPage) -> ReportPage {
    let LockedReportPage {
        mut job,
        pending,
        items,
        total_item_count,
    } = locked;
    if let Some(pending) = &pending {
        apply_pending_overlay(&mut job, pending);
    }
    ReportPage {
        job,
        items,
        total_item_count,
    }
}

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

    /// Whether `job_id` cannot be a job handle. Only the exact format
    /// Sweeper generates passes: the create path mints handles with
    /// `random_hex(16)`, i.e. exactly 32 lowercase hex characters. Every
    /// other shape — empty, wrong length or charset, or carrying a
    /// colon, dot, separator, or drive-relative form that could change
    /// the path prefix or escape the items directory — is rejected, so
    /// malformed and unknown handles stay indistinguishable (`NotFound`).
    pub(crate) fn job_id_cannot_be_handle(job_id: &str) -> bool {
        job_id.len() != 32
            || !job_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    /// The items file for one job, or `None` for an id that cannot be a
    /// job handle (see [`Self::job_id_cannot_be_handle`]).
    pub(crate) fn items_path_for(metadata_path: &Path, job_id: &str) -> Option<PathBuf> {
        if Self::job_id_cannot_be_handle(job_id) {
            return None;
        }
        Some(Self::items_dir_for(metadata_path).join(format!("{job_id}.ndjson")))
    }

    /// Stream one NDJSON page window `[offset, offset + limit)` from a
    /// job's items file, deserializing ONLY the lines in that window
    /// (earlier lines are skipped unparsed; later lines are never read).
    /// A missing/unreadable file or a malformed line inside the window
    /// fails closed as `PersistFailed`.
    fn read_items_page(
        &self,
        query: ItemsPageQuery<'_>,
    ) -> Result<Vec<StoredReportItem>, JobError> {
        let ItemsPageQuery {
            metadata_path,
            job_id,
            window,
        } = query;
        let Some(items_path) = Self::items_path_for(metadata_path, job_id) else {
            return Ok(Vec::new());
        };
        let file = std::fs::File::open(&items_path).map_err(|_| JobError::PersistFailed)?;
        let reader = std::io::BufReader::new(file);
        let mut page = Vec::new();
        for line in reader.lines().skip(window.offset).take(window.limit) {
            let line = line.map_err(|_| JobError::PersistFailed)?;
            page.push(serde_json::from_str(&line).map_err(|_| JobError::PersistFailed)?);
        }
        Ok(page)
    }

    /// One bounded report page for a job: metadata plus only the requested
    /// slice `[offset, offset + limit)` of its per-job items (streamed
    /// from that job's NDJSON items file alone, or from a retained
    /// terminal outcome). The metadata record is loaded and the caller's
    /// ownership proven INSIDE the locked section BEFORE any items file
    /// is accessed, and disk items are served only when the committed
    /// status is `Completed`. The store enforces the page bound itself
    /// (`1..=200`, else `InvalidInput`) regardless of caller.
    pub fn report_page_query(&self, query: ReportPageQuery<'_>) -> Result<ReportPage, JobError> {
        validate_report_limit(query.limit)?;
        // Flush attempt at the start of the operation (same process).
        let _ = self.flush_pending_terminals_bounded(query.lock_deadline);
        Ok(assemble_report_page(self.report_page_locked(query)?))
    }

    /// The locked section of [`Self::report_page_query`]: snapshot the
    /// retained outcome and prove ownership INSIDE the lock before any
    /// items file is touched, then delegate the page choice.
    fn report_page_locked(&self, query: ReportPageQuery<'_>) -> Result<LockedReportPage, JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: query.lock_deadline,
            },
            |state| {
                let pending = self.pending_terminal(query.job_id);
                let Some(found) = find_owned(state, query.job_id, query.pairing_id) else {
                    return (Err(JobError::NotFound), false);
                };
                let locked_job = LockedReportJob {
                    job: found.clone(),
                    pending,
                    window: PageWindow {
                        offset: query.offset,
                        limit: query.limit,
                    },
                };
                (self.locked_page_for_job(state, locked_job), false)
            },
        )
    }

    /// Page choice for a found job inside the lock: a retained outcome
    /// overlays first; otherwise disk items are served only for a
    /// committed `Completed` record.
    fn locked_page_for_job(
        &self,
        state: &JobsState,
        locked_job: LockedReportJob,
    ) -> Result<LockedReportPage, JobError> {
        if let Some(pending) = &locked_job.pending {
            let (items, total) =
                pending_page(pending, locked_job.window.offset, locked_job.window.limit);
            return Ok(LockedReportPage {
                job: locked_job.job,
                pending: locked_job.pending,
                items,
                total_item_count: total,
            });
        }
        if locked_job.job.status != JobStatus::Completed {
            // Never serve disk items for a non-completed committed
            // record: an items file orphaned by a partial write
            // (metadata never committed Completed) stays invisible.
            return Ok(LockedReportPage {
                job: locked_job.job,
                pending: None,
                items: Vec::new(),
                total_item_count: 0,
            });
        }
        self.committed_disk_page(state, locked_job)
    }

    /// Disk/memory page for a committed `Completed` job (ownership already
    /// proven): stream just the requested NDJSON window, total from the
    /// metadata count.
    fn committed_disk_page(
        &self,
        state: &JobsState,
        locked_job: LockedReportJob,
    ) -> Result<LockedReportPage, JobError> {
        let total = locked_job.job.total_item_count;
        let window = locked_job.window;
        let page = match &self.backend {
            Backend::File(path) => self.read_items_page(ItemsPageQuery {
                metadata_path: path,
                job_id: &locked_job.job.job_id,
                window,
            }),
            Backend::Memory(_) => Ok(state
                .items_by_job
                .get(&locked_job.job.job_id)
                .map(|items| {
                    items
                        .iter()
                        .skip(window.offset)
                        .take(window.limit)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()),
            Backend::Unconfigured => Err(JobError::PersistFailed),
        };
        Ok(LockedReportPage {
            job: locked_job.job,
            pending: locked_job.pending,
            items: page?,
            total_item_count: total,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::JobStore;

    /// Only Sweeper-generated handles pass: `random_hex(16)` in the create
    /// path yields exactly 32 lowercase hex characters. Every other shape
    /// (drive-relative, separators, traversal, dots, colons, wrong
    /// length/charset) must be rejected so a caller-supplied id can never
    /// steer the items path or act as a missing-vs-unparseable oracle.
    /// Drive-prefixed shapes are assembled dynamically (no drive literal
    /// in tracked source).
    #[test]
    fn only_generated_job_id_shape_can_be_a_handle() {
        let drive = "C";
        let generated = "0123456789abcdef0123456789abcdef";
        let malformed = [
            String::new(),
            format!("{drive}:probe"),
            format!("{drive}:\\probe"),
            format!("{drive}:/probe"),
            "\\probe".to_string(),
            "/probe".to_string(),
            "../probe".to_string(),
            "..probe".to_string(),
            "a:b".to_string(),
            "probe.json".to_string(),
            "0123456789abcdef0123456789abcde".to_string(),
            "0123456789abcdef0123456789abcdef0".to_string(),
            "0123456789ABCDEF0123456789ABCDEF".to_string(),
            "0123456789abcdef0123456789abcdeg".to_string(),
            "no-such-job".to_string(),
        ];
        assert!(
            !JobStore::job_id_cannot_be_handle(generated),
            "a Sweeper-generated handle must pass: {generated}"
        );
        for candidate in &malformed {
            assert!(
                JobStore::job_id_cannot_be_handle(candidate),
                "non-generated id shape must be rejected: {candidate:?}"
            );
        }
    }
}
