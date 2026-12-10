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
    JobError, JobStatus, ReportPage, ReportPageQuery, StoredReportItem, MAX_REPORT_LIMIT,
};
use super::pending::{apply_pending_overlay, pending_page};
use super::store::{find_owned, Backend, JobStore, LockedStateContext};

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
        metadata_path: &Path,
        job_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<StoredReportItem>, JobError> {
        let Some(items_path) = Self::items_path_for(metadata_path, job_id) else {
            return Ok(Vec::new());
        };
        let file = std::fs::File::open(&items_path).map_err(|_| JobError::PersistFailed)?;
        let reader = std::io::BufReader::new(file);
        let mut page = Vec::new();
        for line in reader.lines().skip(offset).take(limit) {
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
        let (mut job, pending, items, total_item_count) = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline,
            },
            |state| {
                // Snapshot the retained outcome INSIDE the locked section
                // so items/overlay match the persisted record read here.
                let pending = self.pending_terminal(job_id);
                let Some(found) = find_owned(state, job_id, pairing_id) else {
                    return (Err(JobError::NotFound), false);
                };
                let job = found.clone();
                if let Some(pending) = &pending {
                    let (items, total) = pending_page(pending, offset, limit);
                    return (Ok((job, Some(pending.clone()), items, total)), false);
                }
                if job.status != JobStatus::Completed {
                    // Never serve disk items for a non-completed committed
                    // record: an items file orphaned by a partial write
                    // (metadata never committed Completed) stays invisible.
                    return (Ok((job, None, Vec::new(), 0)), false);
                }
                // Ownership proven and the job is committed Completed:
                // only now touch this job's items, streaming just the
                // requested NDJSON window (total from the metadata count).
                let total = job.total_item_count;
                let page = match &self.backend {
                    Backend::File(path) => self.read_items_page(path, &job.job_id, offset, limit),
                    Backend::Memory(_) => Ok(state
                        .items_by_job
                        .get(&job.job_id)
                        .map(|items| items.iter().skip(offset).take(limit).cloned().collect())
                        .unwrap_or_default()),
                    Backend::Unconfigured => Err(JobError::PersistFailed),
                };
                match page {
                    Ok(items) => (Ok((job, None, items, total)), false),
                    Err(error) => (Err(error), false),
                }
            },
        )?;
        if let Some(pending) = &pending {
            apply_pending_overlay(&mut job, pending);
        }
        Ok(ReportPage {
            job,
            items,
            total_item_count,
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
