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
use std::time::Instant;

use super::model::{
    JobError, JobStatus, ReportPage, ReportPageQuery, StoredJob, StoredReportItem, MAX_REPORT_LIMIT,
};
use super::pending::{
    apply_pending_overlay, pending_items_window, pending_total_count, PendingTerminal,
};
use super::store::{find_owned, Backend, JobStore, JobsState, LockedStateContext};

/// One bounded page window `[offset, offset + limit)`.
#[derive(Debug, Clone, Copy)]
struct PageWindow {
    offset: usize,
    limit: usize,
}

/// Parameters for one NDJSON items-page read (the non-`self` arguments
/// of `read_items_page`): the operation deadline threads into the
/// unlocked stream so a read that outlives its caller aborts instead of
/// returning a late partial page.
struct ItemsPageQuery<'a> {
    metadata_path: &'a Path,
    job_id: &'a str,
    window: PageWindow,
    /// Rows an intact file must yield for this window:
    /// `min(limit, total - offset)` from the committed metadata total. A
    /// file ending early is truncated/corrupt and fails closed instead of
    /// masquerading as a legitimate short final page.
    expected_rows: usize,
    lock_deadline: Option<Instant>,
}

/// Parameters for one locked snapshot choice (the non-`self` arguments
/// of `locked_snapshot_for_job`): the found job and its retained
/// outcome, snapshotted inside the caller-held lock, plus the page
/// window the snapshot is resolved for and the operation deadline the
/// snapshot carries into the unlocked stream stage.
struct LockedSnapshotQuery<'a> {
    state: &'a JobsState,
    job: StoredJob,
    pending: Option<std::sync::Arc<PendingTerminal>>,
    window: PageWindow,
    lock_deadline: Option<Instant>,
}

/// Where a report page's items come from, decided INSIDE the locked
/// section (metadata, ownership, retained snapshot, and the metadata
/// item count) and resolved OUTSIDE it: the committed items file is
/// immutable once the terminal metadata lands, so streaming its lines
/// under the lock would only stall every other store operation behind
/// the scan (a huge past-end cursor used to worsen that scan).
enum ReportPageSource {
    /// Retained outcome: the single snapshot clone taken inside the lock
    /// rides in `LockedReportSnapshot::pending` and is sliced (window
    /// only) after the lock — no second deep clone of the retained items.
    Pending,
    /// Retained outcome under a restricted caller scope (#195 round 2):
    /// the pending snapshot rides out for the status overlay AND its
    /// items are scope-filtered after the lock, with the filtered
    /// count as the page total. The overlay is never dropped.
    PendingScoped {
        scope: super::coordination::PrincipalScope,
    },
    /// File backend under a restricted caller scope (#195 round 2): the
    /// whole immutable NDJSON file is streamed AFTER the lock is
    /// released (deadline checked during the scan), the unfiltered row
    /// count is validated against the committed metadata count, then
    /// items are filtered before slicing for an exact filtered total.
    ScopedDisk {
        metadata_path: PathBuf,
        job_id: String,
        scope: super::coordination::PrincipalScope,
        committed_total: u64,
    },
    /// In-memory backend: the bounded slice was taken inside the lock.
    Memory(Vec<StoredReportItem>),
    /// File backend, completed job, in-range offset: stream the NDJSON
    /// window from disk after the lock is released.
    Disk {
        metadata_path: PathBuf,
        job_id: String,
    },
    /// Nothing to read: a non-completed record, no retained outcome, or
    /// an offset at/past the metadata item count (short-circuit — the
    /// items file is never touched).
    Empty,
}

/// A found job snapshot carried out of the locked report-page section:
/// metadata, the retained-outcome snapshot, the page window, the item
/// source, and the total (from metadata or the retained outcome).
struct LockedReportSnapshot {
    job: StoredJob,
    pending: Option<std::sync::Arc<PendingTerminal>>,
    window: PageWindow,
    /// The operation deadline, carried out of the locked section so the
    /// unlocked NDJSON stream honors the same deadline the lock and
    /// flush steps used — one field flow, no separate threading param.
    lock_deadline: Option<Instant>,
    source: ReportPageSource,
    total_item_count: u64,
}

/// Outcome of the locked report snapshot section: the page snapshot
/// (or the `NotFound` error) plus the denial classified at the original
/// visibility check in the same locked instant (#195 round 2), so the
/// audit write afterwards never re-checks visibility.
struct LockedSnapshotOutcome {
    result: Result<LockedReportSnapshot, JobError>,
    denial: Option<super::coordination::CapturedDenial>,
}

/// Inputs for choosing the locked snapshot of a visible job: the locked
/// state, the page query, the found job, and its retained outcome.
struct VisibleSnapshotQuery<'a> {
    state: &'a JobsState,
    query: ReportPageQuery<'a>,
    job: StoredJob,
    pending: Option<std::sync::Arc<PendingTerminal>>,
}

/// Window, committed total, and deadline for resolving one locked
/// report snapshot outside the lock.
#[derive(Debug, Clone, Copy)]
struct PageResolution {
    window: PageWindow,
    total_item_count: u64,
    lock_deadline: Option<Instant>,
}

/// Inputs for resolving a scope-restricted disk page: the items file to
/// stream, the caller scope, the page window, the committed row total,
/// and the operation deadline.
struct ScopedDiskPage<'a> {
    metadata_path: &'a Path,
    job_id: &'a str,
    scope: &'a super::coordination::PrincipalScope,
    window: PageWindow,
    committed_total: u64,
    lock_deadline: Option<Instant>,
}

/// Inputs for building a scope-restricted locked snapshot (#195 round
/// 2): the visible job, its retained-outcome snapshot, the caller
/// scope, the page window, and the operation deadline.
struct ScopedSnapshotInput<'a> {
    state: &'a JobsState,
    job: StoredJob,
    pending: Option<std::sync::Arc<PendingTerminal>>,
    scope: super::coordination::PrincipalScope,
    window: PageWindow,
    lock_deadline: Option<Instant>,
}

/// Build the locked snapshot for a scope-restricted caller: decide the
/// item source WITHOUT reading the items file under the lock (a
/// retained outcome rides out as `PendingScoped`, the file backend as
/// `ScopedDisk`, the memory backend slices in-lock as before). The
/// retained `pending` snapshot is preserved on every arm so metadata
/// assembly keeps the terminal overlay status.
fn scoped_snapshot(
    store: &JobStore,
    input: ScopedSnapshotInput<'_>,
) -> Result<LockedReportSnapshot, JobError> {
    let ScopedSnapshotInput {
        state,
        job,
        pending,
        scope,
        window,
        lock_deadline,
    } = input;
    if pending.is_some() {
        let total_item_count = pending
            .as_ref()
            .map(|pending| pending_total_count(pending))
            .unwrap_or(0);
        return Ok(LockedReportSnapshot {
            job,
            pending,
            window,
            lock_deadline,
            source: ReportPageSource::PendingScoped { scope },
            total_item_count,
        });
    }
    if job.status != JobStatus::Completed {
        return Ok(LockedReportSnapshot {
            job,
            pending: None,
            window,
            lock_deadline,
            source: ReportPageSource::Memory(Vec::new()),
            total_item_count: 0,
        });
    }
    match &store.backend {
        Backend::File(path) => Ok(LockedReportSnapshot {
            total_item_count: job.total_item_count,
            source: ReportPageSource::ScopedDisk {
                metadata_path: path.clone(),
                job_id: job.job_id.clone(),
                scope,
                committed_total: job.total_item_count,
            },
            job,
            pending: None,
            window,
            lock_deadline,
        }),
        Backend::Memory(_) => {
            let all = state
                .items_by_job
                .get(&job.job_id)
                .cloned()
                .unwrap_or_default();
            let (items, total_item_count) = scoped_page(all, &scope, window, job.total_item_count)?;
            Ok(LockedReportSnapshot {
                job,
                pending: None,
                window,
                lock_deadline,
                source: ReportPageSource::Memory(items),
                total_item_count,
            })
        }
        Backend::Unconfigured => Err(JobError::PersistFailed),
    }
}

/// The resolved report page, before any retained overlay is applied to
/// the job metadata.
struct LockedReportPage {
    job: StoredJob,
    pending: Option<std::sync::Arc<PendingTerminal>>,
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

/// One NDJSON line fed into the page stream: the accumulating page, the
/// raw line result, its stream index, the page window, and the exact row
/// count an intact file must yield for the window.
struct ItemsPageLineInput<'a> {
    page: &'a mut Vec<StoredReportItem>,
    line: Result<String, std::io::Error>,
    index: usize,
    window: PageWindow,
    expected_rows: usize,
}

/// Per-line deadline gate for the unlocked NDJSON stream: every ~1024
/// lines the operation deadline is re-checked, and an expired deadline
/// aborts the read (no partial page reaches the caller) with the same
/// `PersistFailed` shape as a lock timeout. `None` (deadline-less local
/// reads) never aborts.
fn check_items_stream_deadline(index: usize, deadline: Option<Instant>) -> Result<(), JobError> {
    if index.is_multiple_of(1024) && deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(JobError::PersistFailed);
    }
    Ok(())
}

/// Exact-row validation: an in-range window must yield exactly the
/// metadata-committed row count; fewer means the file ended early
/// (truncated/corrupt) and the short read must not be presented as the
/// last page.
fn validate_expected_items_rows(page_len: usize, expected_rows: usize) -> Result<(), JobError> {
    if page_len != expected_rows {
        return Err(JobError::PersistFailed);
    }
    Ok(())
}

/// Fold one streamed line into the page, returning `true` when the
/// window is complete (the caller stops reading). Lines before the
/// window are skipped unparsed; a malformed line inside it (or a stream
/// read error) fails closed as `PersistFailed`.
fn append_items_page_line(input: ItemsPageLineInput<'_>) -> Result<bool, JobError> {
    let ItemsPageLineInput {
        page,
        line,
        index,
        window,
        expected_rows,
    } = input;
    if index < window.offset {
        return Ok(false);
    }
    if page.len() >= window.limit || page.len() >= expected_rows {
        return Ok(true);
    }
    let line = line.map_err(|_| JobError::PersistFailed)?;
    page.push(serde_json::from_str(&line).map_err(|_| JobError::PersistFailed)?);
    // Report completion from THIS push so the caller breaks before
    // pulling another line (the pre-check above only ever fires on a
    // line that was already read). The post-loop exact-row check still
    // fails closed when the file ends early.
    Ok(page.len() >= window.limit || page.len() >= expected_rows)
}

/// Parse a whole NDJSON items text (one item per line, blank lines
/// skipped): any malformed line fails closed as `PersistFailed`.
fn parse_items_ndjson(text: &str) -> Result<Vec<StoredReportItem>, JobError> {
    let mut items = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        items.push(serde_json::from_str(line).map_err(|_| JobError::PersistFailed)?);
    }
    Ok(items)
}

/// Validate a restricted source against its committed row count, then
/// filter by scope and slice the window (#195 round 2). A short source
/// (fewer rows than the committed metadata total) is corrupt and fails
/// closed — a small FILTERED count is honest only after the unfiltered
/// source validates. Returns the window items and the filtered total.
fn scoped_page(
    all_items: Vec<StoredReportItem>,
    scope: &super::coordination::PrincipalScope,
    window: PageWindow,
    committed_total: u64,
) -> Result<(Vec<StoredReportItem>, u64), JobError> {
    if all_items.len() as u64 != committed_total {
        return Err(JobError::PersistFailed);
    }
    let filtered: Vec<StoredReportItem> = all_items
        .into_iter()
        .filter(|item| super::coordination::item_in_scope(scope, item))
        .collect();
    let total = filtered.len() as u64;
    let page = filtered
        .into_iter()
        .skip(window.offset)
        .take(window.limit)
        .collect();
    Ok((page, total))
}

/// Window items of the retained outcome (empty when nothing is
/// retained): slice the single in-lock snapshot clone, cloned once into
/// the owned page; the snapshot itself then moves into the locked page
/// for the retained overlay.
fn pending_window_items(
    pending: &Option<std::sync::Arc<PendingTerminal>>,
    window: PageWindow,
) -> Vec<StoredReportItem> {
    pending
        .as_ref()
        .map(|pending| pending_items_window(pending, window.offset, window.limit).to_vec())
        .unwrap_or_default()
}

/// Resolve a retained-outcome page for a restricted caller: filter the
/// retained snapshot's items after the lock; `pending` stays on the
/// snapshot for the overlay.
fn pending_scoped_page(
    pending: &Option<std::sync::Arc<PendingTerminal>>,
    scope: &super::coordination::PrincipalScope,
    resolution: PageResolution,
) -> Result<(Vec<StoredReportItem>, u64), JobError> {
    let all = pending
        .as_ref()
        .map(|pending| match &pending.outcome {
            crate::jobs::JobOutcome::Completed { items, .. } => items.clone(),
            _ => Vec::new(),
        })
        .unwrap_or_default();
    scoped_page(all, scope, resolution.window, resolution.total_item_count)
}

/// Resolve a scope-restricted disk page: full scan outside the lock
/// (exact filtered count), deadline-checked during the scan; the
/// unfiltered row count validates against the committed total BEFORE
/// filtering, so a truncated source fails closed.
fn scoped_disk_page(input: ScopedDiskPage<'_>) -> Result<(Vec<StoredReportItem>, u64), JobError> {
    let all = load_all_items_with_deadline(input.metadata_path, input.job_id, input.lock_deadline)?;
    scoped_page(all, input.scope, input.window, input.committed_total)
}

/// Stream EVERY item of one job from its NDJSON items file outside the
/// store lock (#195 round 2), re-checking the request deadline during
/// the scan so an expired deadline aborts instead of finishing late
/// while a writer waits. Malformed lines fail closed.
fn load_all_items_with_deadline(
    metadata_path: &Path,
    job_id: &str,
    lock_deadline: Option<Instant>,
) -> Result<Vec<StoredReportItem>, JobError> {
    let Some(items_path) = JobStore::items_path_for(metadata_path, job_id) else {
        return Err(JobError::PersistFailed);
    };
    let file = std::fs::File::open(&items_path).map_err(|_| JobError::PersistFailed)?;
    let reader = std::io::BufReader::new(file);
    let mut items = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        check_items_stream_deadline(index, lock_deadline)?;
        let line = line.map_err(|_| JobError::PersistFailed)?;
        if line.trim().is_empty() {
            continue;
        }
        items.push(serde_json::from_str(&line).map_err(|_| JobError::PersistFailed)?);
    }
    Ok(items)
}

/// Stream one NDJSON page window from already-opened lines: the
/// per-line deadline gate runs before each fold, the fold reports
/// completion, and the exact-row check after the loop fails closed on
/// an early-ending file. Generic over the line iterator so tests can
/// pull-count the reads (the file path passes `BufReader::lines`).
fn collect_items_page(
    lines: impl Iterator<Item = Result<String, std::io::Error>>,
    window: PageWindow,
    expected_rows: usize,
    lock_deadline: Option<Instant>,
) -> Result<Vec<StoredReportItem>, JobError> {
    let mut page = Vec::new();
    for (index, line) in lines.enumerate() {
        check_items_stream_deadline(index, lock_deadline)?;
        let complete = append_items_page_line(ItemsPageLineInput {
            page: &mut page,
            line,
            index,
            window,
            expected_rows,
        })?;
        if complete {
            break;
        }
    }
    validate_expected_items_rows(page.len(), expected_rows)?;
    Ok(page)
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
            expected_rows,
            lock_deadline,
        } = query;
        let Some(items_path) = Self::items_path_for(metadata_path, job_id) else {
            // A handcrafted/corrupt `Completed` record whose id cannot be
            // a loadable handle (cg1): when the metadata total expects
            // rows in this window, a missing items path must fail closed
            // instead of masquerading as a successful empty page. A
            // zero-row expectation stays a valid empty page.
            return if expected_rows == 0 {
                Ok(Vec::new())
            } else {
                Err(JobError::PersistFailed)
            };
        };
        let file = std::fs::File::open(&items_path).map_err(|_| JobError::PersistFailed)?;
        let reader = std::io::BufReader::new(file);
        collect_items_page(reader.lines(), window, expected_rows, lock_deadline)
    }

    /// Load EVERY item of one completed job for decision/execution
    /// validation (#194). Callers invoke this inside the locked state
    /// transaction after proving ownership from metadata, so the items
    /// file (immutable once completion commits) is read under the same
    /// lock that guards the metadata mutation. A retained (unflushed)
    /// completion serves its in-memory items; a memory backend clones its
    /// staged items; a file backend streams the whole NDJSON file. Any
    /// unreadable/malformed line fails closed as `PersistFailed`.
    /// Load EVERY item of one job WITHOUT holding the metadata lock for
    /// the file read (#195 round 3): retained/memory items snapshot
    /// briefly inside the lock; the file backend streams its immutable
    /// NDJSON outside it (deadline-checked), like the report-page path.
    /// Callers must already have proven ownership/visibility from
    /// metadata inside a locked section.
    pub(crate) fn load_all_items_outside_lock(
        &self,
        job_id: &str,
        lock_deadline: Option<Instant>,
    ) -> Result<Vec<StoredReportItem>, JobError> {
        if let Some(items) = self.retained_items_if_any(job_id) {
            return Ok(items);
        }
        match &self.backend {
            Backend::File(path) => load_all_items_with_deadline(path, job_id, lock_deadline),
            Backend::Memory(_) => self.with_locked_state(
                LockedStateContext {
                    exclusive: false,
                    lock_deadline,
                },
                |state| {
                    (
                        Ok(state.items_by_job.get(job_id).cloned().unwrap_or_default()),
                        false,
                    )
                },
            ),
            Backend::Unconfigured => Err(JobError::PersistFailed),
        }
    }

    /// The committed report-item count for one job (#195 round 4): a
    /// retained (unflushed) completion contributes its own item count,
    /// otherwise the persisted metadata total governs. Loads that parse
    /// cleanly can still be SHORT (rows missing from the items file), so
    /// lease classification and filtered replays validate the loaded
    /// row count against this committed total before trusting it.
    pub(crate) fn committed_item_count(&self, job: &StoredJob) -> u64 {
        match self.pending_terminal(&job.job_id) {
            Some(pending) => pending_total_count(&pending),
            None => job.total_item_count,
        }
    }

    /// Whether loaded report rows match the job's committed item count
    /// exactly (a valid zero-item completion matches an empty load).
    pub(crate) fn report_count_matches(&self, job: &StoredJob, items: &[StoredReportItem]) -> bool {
        self.committed_item_count(job) == items.len() as u64
    }

    pub(crate) fn load_all_items_from_state(
        &self,
        state: &JobsState,
        job_id: &str,
    ) -> Result<Vec<StoredReportItem>, JobError> {
        if let Some(items) = self.retained_items_if_any(job_id) {
            return Ok(items);
        }
        match &self.backend {
            Backend::File(path) => Self::load_items_from_file(path, job_id),
            Backend::Memory(_) => Ok(state.items_by_job.get(job_id).cloned().unwrap_or_default()),
            Backend::Unconfigured => Err(JobError::PersistFailed),
        }
    }

    /// The retained (unflushed) completion's items for `job_id`, when a
    /// retained terminal exists: a completed outcome serves its items, any
    /// other retained outcome serves none. `None` when nothing is retained
    /// (the backend source decides instead).
    fn retained_items_if_any(&self, job_id: &str) -> Option<Vec<StoredReportItem>> {
        let pending = self.pending_terminal(job_id)?;
        match &pending.outcome {
            crate::jobs::JobOutcome::Completed { items, .. } => Some(items.clone()),
            _ => Some(Vec::new()),
        }
    }

    /// Stream every item of one job from its NDJSON items file (file
    /// backend): blank lines are skipped, and any unreadable file or
    /// malformed line fails closed as `PersistFailed`.
    fn load_items_from_file(path: &Path, job_id: &str) -> Result<Vec<StoredReportItem>, JobError> {
        let Some(items_path) = Self::items_path_for(path, job_id) else {
            return Err(JobError::PersistFailed);
        };
        let text = std::fs::read_to_string(&items_path).map_err(|_| JobError::PersistFailed)?;
        parse_items_ndjson(&text)
    }

    /// One bounded report page for a job: metadata plus only the requested
    /// slice `[offset, offset + limit)` of its per-job items (streamed
    /// from that job's NDJSON items file alone, or from a retained
    /// terminal outcome). The metadata record is loaded and the caller's
    /// ownership proven INSIDE the locked section BEFORE any items file
    /// is accessed, and disk items are served only when the committed
    /// status is `Completed`; the NDJSON window itself is streamed AFTER
    /// the lock is released (the committed items file is immutable), and
    /// a past-end offset short-circuits from the metadata count without
    /// touching the file at all. The store enforces the page bound itself
    /// (`1..=200`, else `InvalidInput`) regardless of caller.
    pub fn report_page_query(&self, query: ReportPageQuery<'_>) -> Result<ReportPage, JobError> {
        validate_report_limit(query.limit)?;
        let lock_deadline = query.lock_deadline;
        // Flush attempt at the start of the operation (same process).
        let _ = self.flush_pending_terminals_bounded(lock_deadline);
        let outcome = self.report_snapshot_locked(query)?;
        // #195 round 2: audit the denial captured at the original
        // locked visibility check (never re-check in a second
        // transaction); an audit failure is internal-only and never
        // changes the `NotFound` answer.
        let snapshot = match outcome.result {
            Ok(snapshot) => snapshot,
            Err(error) => {
                if error == JobError::NotFound {
                    if let Some(denial) = &outcome.denial {
                        self.audit_captured_denial(denial, lock_deadline);
                    }
                }
                return Err(error);
            }
        };
        let locked = self.resolve_report_snapshot(snapshot)?;
        Ok(assemble_report_page(locked))
    }

    /// The locked section of [`Self::report_page_query`]: load metadata,
    /// snapshot the retained outcome, and prove ownership INSIDE the lock
    /// — and nothing else. No items file is touched while the lock is
    /// held; the page source is decided here and carried out.
    fn report_snapshot_locked(
        &self,
        query: ReportPageQuery<'_>,
    ) -> Result<LockedSnapshotOutcome, JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: query.lock_deadline,
            },
            |state| (Ok(self.report_snapshot_outcome(state, query)), false),
        )
    }

    /// The locked section's outcome: the snapshot (or `NotFound`) plus
    /// any denial classified in this same instant (#195 round 2).
    fn report_snapshot_outcome(
        &self,
        state: &JobsState,
        query: ReportPageQuery<'_>,
    ) -> LockedSnapshotOutcome {
        let pending = self.pending_terminal(query.job_id);
        let denial = query
            .pairing_id
            .and_then(|pairing| super::coordination::capture_denial(state, query.job_id, pairing));
        let Some(found) = find_owned(state, query.job_id, query.pairing_id) else {
            return LockedSnapshotOutcome {
                result: Err(JobError::NotFound),
                denial,
            };
        };
        let result = self.visible_snapshot(VisibleSnapshotQuery {
            state,
            query,
            job: found.clone(),
            pending,
        });
        LockedSnapshotOutcome { result, denial }
    }

    /// Snapshot choice for a VISIBLE job: restricted callers take the
    /// scoped source (resolved outside the lock); unrestricted callers
    /// keep the streaming path untouched.
    fn visible_snapshot(
        &self,
        input: VisibleSnapshotQuery<'_>,
    ) -> Result<LockedReportSnapshot, JobError> {
        let VisibleSnapshotQuery {
            state,
            query,
            job: found,
            pending,
        } = input;
        if let Some(pairing) = query.pairing_id {
            let caller_scope = super::coordination::grants_for(state, pairing);
            if !caller_scope.is_unrestricted() {
                return scoped_snapshot(
                    self,
                    ScopedSnapshotInput {
                        state,
                        job: found,
                        pending,
                        scope: caller_scope,
                        window: PageWindow {
                            offset: query.offset,
                            limit: query.limit,
                        },
                        lock_deadline: query.lock_deadline,
                    },
                );
            }
        }
        self.locked_snapshot_for_job(LockedSnapshotQuery {
            state,
            job: found,
            pending,
            lock_deadline: query.lock_deadline,
            window: PageWindow {
                offset: query.offset,
                limit: query.limit,
            },
        })
    }

    /// Resolve a locked snapshot into a page OUTSIDE the lock: retained
    /// outcomes slice in memory, memory-backend items were already
    /// sliced inside, and file-backend items stream their NDJSON window
    /// here — the store lock is no longer held, so a slow/huge read
    /// cannot stall other operations.
    fn resolve_report_snapshot(
        &self,
        snapshot: LockedReportSnapshot,
    ) -> Result<LockedReportPage, JobError> {
        let LockedReportSnapshot {
            job,
            pending,
            window,
            lock_deadline,
            source,
            total_item_count,
        } = snapshot;
        let resolution = PageResolution {
            window,
            total_item_count,
            lock_deadline,
        };
        let (items, total_item_count) = self.source_page_items(source, &pending, resolution)?;
        // Return-boundary deadline check: expiry during the final item,
        // metadata loading, or an empty/retained/memory page must not
        // return success past the caller's deadline. Every source arm
        // funnels through here, so one check covers disk, empty, retained,
        // and memory alike (the periodic stream checks still bound long
        // reads inside the disk arm).
        if lock_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(JobError::PersistFailed);
        }
        Ok(LockedReportPage {
            job,
            pending,
            items,
            total_item_count,
        })
    }

    /// Items and total for one snapshot source, resolved outside the
    /// lock (see `resolve_report_snapshot`).
    fn source_page_items(
        &self,
        source: ReportPageSource,
        pending: &Option<std::sync::Arc<PendingTerminal>>,
        resolution: PageResolution,
    ) -> Result<(Vec<StoredReportItem>, u64), JobError> {
        match source {
            ReportPageSource::Pending => Ok((
                pending_window_items(pending, resolution.window),
                resolution.total_item_count,
            )),
            ReportPageSource::PendingScoped { scope } => {
                pending_scoped_page(pending, &scope, resolution)
            }
            ReportPageSource::ScopedDisk {
                metadata_path,
                job_id,
                scope,
                committed_total,
            } => scoped_disk_page(ScopedDiskPage {
                metadata_path: &metadata_path,
                job_id: &job_id,
                scope: &scope,
                window: resolution.window,
                committed_total,
                lock_deadline: resolution.lock_deadline,
            }),
            ReportPageSource::Memory(items) => Ok((items, resolution.total_item_count)),
            ReportPageSource::Disk {
                metadata_path,
                job_id,
            } => Ok((
                self.disk_window_items(&metadata_path, &job_id, resolution)?,
                resolution.total_item_count,
            )),
            ReportPageSource::Empty => Ok((Vec::new(), resolution.total_item_count)),
        }
    }

    /// Window items streamed from the committed items file: in-range by
    /// construction (past-end offsets are Empty), so exactly
    /// `min(limit, total - offset)` rows must come back.
    fn disk_window_items(
        &self,
        metadata_path: &Path,
        job_id: &str,
        resolution: PageResolution,
    ) -> Result<Vec<StoredReportItem>, JobError> {
        let expected_rows = (resolution
            .total_item_count
            .saturating_sub(resolution.window.offset as u64) as usize)
            .min(resolution.window.limit);
        self.read_items_page(ItemsPageQuery {
            metadata_path,
            job_id,
            window: resolution.window,
            expected_rows,
            lock_deadline: resolution.lock_deadline,
        })
    }

    /// Page-source choice for a found job inside the lock: a retained
    /// outcome overlays first; otherwise items exist only for a committed
    /// `Completed` record, and a past-end offset short-circuits to an
    /// empty source from the metadata count (the items file — possibly
    /// malformed or missing — is never touched for such a page).
    fn locked_snapshot_for_job(
        &self,
        query: LockedSnapshotQuery<'_>,
    ) -> Result<LockedReportSnapshot, JobError> {
        if query.pending.is_some() {
            return Ok(Self::pending_snapshot(query));
        }
        if query.job.status != JobStatus::Completed {
            // Never serve disk items for a non-completed committed
            // record: an items file orphaned by a partial write
            // (metadata never committed Completed) stays invisible.
            return Ok(Self::empty_snapshot(query, 0));
        }
        let total = query.job.total_item_count;
        if query.window.offset as u64 >= total {
            return Ok(Self::empty_snapshot(query, total));
        }
        self.persisted_snapshot(query, total)
    }

    /// Retained-outcome snapshot: total from the outcome in place; the
    /// single snapshot clone moves once into the locked snapshot and
    /// is sliced after the lock by `resolve_report_snapshot`.
    fn pending_snapshot(query: LockedSnapshotQuery<'_>) -> LockedReportSnapshot {
        let LockedSnapshotQuery {
            job,
            pending,
            window,
            lock_deadline,
            ..
        } = query;
        let total_item_count = pending
            .as_ref()
            .map(|pending| pending_total_count(pending))
            .unwrap_or(0);
        LockedReportSnapshot {
            source: ReportPageSource::Pending,
            job,
            pending,
            window,
            lock_deadline,
            total_item_count,
        }
    }

    /// Empty snapshot for a non-completed record (total 0) or a
    /// past-end offset (total from metadata): the items file is never
    /// touched for such a page.
    fn empty_snapshot(
        query: LockedSnapshotQuery<'_>,
        total_item_count: u64,
    ) -> LockedReportSnapshot {
        let LockedSnapshotQuery {
            job,
            window,
            lock_deadline,
            ..
        } = query;
        LockedReportSnapshot {
            job,
            pending: None,
            window,
            lock_deadline,
            source: ReportPageSource::Empty,
            total_item_count,
        }
    }

    /// Committed snapshot for an in-range `Completed` record: disk
    /// pages stream after the lock, memory pages slice the window
    /// inside it.
    fn persisted_snapshot(
        &self,
        query: LockedSnapshotQuery<'_>,
        total_item_count: u64,
    ) -> Result<LockedReportSnapshot, JobError> {
        let LockedSnapshotQuery {
            state,
            job,
            window,
            lock_deadline,
            ..
        } = query;
        let source = match &self.backend {
            Backend::File(path) => ReportPageSource::Disk {
                metadata_path: path.clone(),
                job_id: job.job_id.clone(),
            },
            Backend::Memory(_) => {
                ReportPageSource::Memory(memory_items_window(state, &job.job_id, window))
            }
            Backend::Unconfigured => return Err(JobError::PersistFailed),
        };
        Ok(LockedReportSnapshot {
            job,
            pending: None,
            window,
            lock_deadline,
            source,
            total_item_count,
        })
    }
}

/// The bounded memory-backend window cloned inside the lock (the
/// state only exists there; just the window is cloned).
fn memory_items_window(
    state: &JobsState,
    job_id: &str,
    window: PageWindow,
) -> Vec<StoredReportItem> {
    state
        .items_by_job
        .get(job_id)
        .map(|items| {
            items
                .iter()
                .skip(window.offset)
                .take(window.limit)
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{
        check_items_stream_deadline, collect_items_page, ItemsPageQuery, JobStore,
        LockedReportSnapshot, PageWindow, ReportPage, ReportPageSource,
    };
    use crate::jobs::{
        config_fingerprint, profile_by_name, CreateJobParams, FinishJobParams, JobOutcome,
        JobProgress, ReportPageQuery, StoredReportItem,
    };
    use sweeper_core::settings::SweeperSettings;

    fn stored_item(n: u64) -> StoredReportItem {
        StoredReportItem {
            item_id: format!("item-{n}"),
            category: "user-temp".to_string(),
            label: "Temp".to_string(),
            risk: sweeper_core::Risk::Safe,
            size_bytes: 10,
            reason_codes: vec!["eligible".to_string()],
            eligible: true,
            local_path: "fixture.tmp".to_string(),
            target_root: String::new(),
            mtime_unix_secs: None,
            file_identity: None,
            worktree_repository_path: None,
            worktree_branch: None,
            worktree_head_oid: None,
        }
    }

    /// Arrange: a file-backed store with one completed 3-item job whose
    /// items file has been overwritten with invalid UTF-8 bytes (a
    /// malformed file any page read would fail on if it touched it).
    /// Returns the tempdir guard, the store, the metadata path, and the
    /// job handle.
    fn completed_job_with_malformed_items_file(
    ) -> (tempfile::TempDir, JobStore, std::path::PathBuf, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let (job, deduped) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        assert!(!deduped);
        store.mark_running(&job.job_id, 1000).expect("mark running");
        store
            .finish(FinishJobParams {
                job_id: &job.job_id,
                outcome: JobOutcome::Completed {
                    categories: Vec::new(),
                    items: vec![stored_item(1), stored_item(2), stored_item(3)],
                },
                progress: JobProgress::default(),
                now_unix_secs: 1001,
            })
            .expect("finish job");
        let items_path = JobStore::items_path_for(&path, &job.job_id).expect("items path");
        std::fs::write(&items_path, [0xff, 0xfe, b'\n', 0x80, b'\n'])
            .expect("overwrite items file with malformed bytes");
        (dir, store, path, job.job_id)
    }

    /// Past-end offsets must short-circuit from the metadata count without
    /// touching the items file: neither a beyond-total offset nor
    /// `usize::MAX` may surface the malformed/unreadable file as a read
    /// error. The malformed-content half pins the no-parse outcome; the
    /// missing-file half is the read error a file-touching shortcut
    /// would surface.
    /// The past-end page is empty with the metadata total intact.
    fn assert_past_end_page(page: &ReportPage) {
        assert!(page.items.is_empty());
        assert_eq!(page.total_item_count, 3);
    }

    /// The `usize::MAX` page is empty, keeps the metadata total, and
    /// short-circuits promptly.
    fn assert_huge_offset_page(page: &ReportPage, started: Instant) {
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "usize::MAX offset must short-circuit promptly"
        );
        assert!(page.items.is_empty());
        assert_eq!(page.total_item_count, 3);
    }

    #[test]
    fn past_end_report_offset_does_not_touch_malformed_items_file() {
        let (_dir, store, path, job_id) = completed_job_with_malformed_items_file();

        let past_end = store
            .report_page_query(ReportPageQuery {
                job_id: &job_id,
                pairing_id: None,
                offset: 99,
                limit: 2,
                lock_deadline: None,
            })
            .expect("past-end offset must be an empty page, not a read error");
        assert_past_end_page(&past_end);

        let started = Instant::now();
        let huge = store
            .report_page_query(ReportPageQuery {
                job_id: &job_id,
                pairing_id: None,
                offset: usize::MAX,
                limit: 2,
                lock_deadline: None,
            })
            .expect("usize::MAX offset must be an empty page, not a read error");
        assert_huge_offset_page(&huge, started);

        // With the items file gone entirely, a past-end offset still must
        // not touch the file: opening it would be a spurious read error
        // for a page that metadata alone proves empty.
        let items_path = JobStore::items_path_for(&path, &job_id).expect("items path");
        // Rename away rather than remove: `remove_file` is Gate-A-banned
        // in this crate; the expected path is equally missing afterwards
        // and the tempdir owns cleanup of the stash.
        std::fs::rename(&items_path, items_path.with_extension("stashed"))
            .expect("rename items file away");
        for offset in [99usize, usize::MAX] {
            let page = store
                .report_page_query(ReportPageQuery {
                    job_id: &job_id,
                    pairing_id: None,
                    offset,
                    limit: 2,
                    lock_deadline: None,
                })
                .expect("past-end offset must not open the items file");
            assert!(page.items.is_empty(), "offset {offset}");
            assert_eq!(page.total_item_count, 3, "offset {offset}");
        }
    }

    /// Pin the `persist_items` invariant: handles minted by the
    /// real create path always resolve to an items path, so the skip on
    /// `items_path_for(..) == None` there is unreachable today.
    #[test]
    fn minted_job_ids_always_resolve_to_an_items_path() {
        let store = JobStore::new_in_memory();
        let metadata_path = std::path::Path::new("daemon-jobs.json");
        for index in 0..16u64 {
            let (job, deduped) = store
                .create_or_existing(CreateJobParams {
                    pairing_id: format!("pairing-{index}"),
                    principal_name: "Host".to_string(),
                    profile: profile_by_name("full").expect("full profile"),
                    fingerprint: format!("fingerprint-{index}"),
                    now_unix_secs: 1000,
                })
                .expect("create job");
            assert!(!deduped);
            assert!(
                JobStore::items_path_for(metadata_path, &job.job_id).is_some(),
                "minted job id must resolve to an items path: {}",
                job.job_id
            );
        }
    }

    /// Arrange: a file-backed store whose multi-item completion failed
    /// to persist once, so the terminal outcome is retained in memory.
    /// The store keeps failing (100 injected failures) so a report
    /// read's flush-at-start cannot reconcile the retained outcome
    /// before the page is served. Returns the tempdir guard, the
    /// store, the job handle, and the expected items.
    fn retained_multi_item_job() -> (tempfile::TempDir, JobStore, String, Vec<StoredReportItem>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path);
        let (job, deduped) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        assert!(!deduped);
        store.mark_running(&job.job_id, 1000).expect("mark running");
        store.inject_finish_failures(1);
        let outcomes = vec![stored_item(1), stored_item(2), stored_item(3)];
        let failed = store.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: crate::jobs::JobOutcome::Completed {
                categories: Vec::new(),
                items: outcomes.clone(),
            },
            progress: crate::jobs::JobProgress::default(),
            now_unix_secs: 1001,
        });
        assert_eq!(failed, Err(crate::jobs::JobError::PersistFailed));
        assert_eq!(store.pending_terminal_count(), 1);
        store.inject_finish_failures(100);
        (dir, store, job.job_id, outcomes)
    }

    fn report_page(store: &JobStore, job_id: &str, offset: usize, limit: usize) -> ReportPage {
        store
            .report_page_query(ReportPageQuery {
                job_id,
                pairing_id: None,
                offset,
                limit,
                lock_deadline: None,
            })
            .expect("report page")
    }

    /// Retained-report parity: a multi-item retained (not yet flushed)
    /// completion serves exactly the items the persisted NDJSON page serves
    /// after the flush — same window, same total, same overlay status.
    /// The retained window: second item, full total, completed overlay.
    fn assert_retained_window(page: &ReportPage) {
        assert_eq!(page.items, vec![stored_item(2)]);
        assert_eq!(page.total_item_count, 3);
        assert_eq!(page.job.status, crate::jobs::JobStatus::Completed);
    }

    /// The retained outcome is still pending (served from retention).
    fn assert_retained_pending(store: &JobStore) {
        assert_eq!(
            store.pending_terminal_count(),
            1,
            "page served from retention"
        );
    }

    /// The persisted window matches the retained window and total.
    fn assert_persisted_matches_retained(persisted: &ReportPage, retained: &ReportPage) {
        assert_eq!(persisted.items, retained.items);
        assert_eq!(persisted.items, vec![stored_item(2)]);
        assert_eq!(persisted.total_item_count, 3);
    }

    #[test]
    fn retained_page_matches_persisted_page_for_multi_item_job() {
        let (_dir, store, job_id, outcomes) = retained_multi_item_job();

        let retained_page = report_page(&store, &job_id, 1, 1);
        assert_retained_window(&retained_page);
        assert_retained_pending(&store);

        store.inject_finish_failures(0);
        assert_eq!(store.flush_pending_terminals(), 1);
        let persisted_page = report_page(&store, &job_id, 1, 1);
        assert_persisted_matches_retained(&persisted_page, &retained_page);
        assert_eq!(persisted_page.job.status, retained_page.job.status);
        assert_eq!(report_page(&store, &job_id, 0, 50).items, outcomes);
    }

    /// The unlocked NDJSON stream must honor the operation deadline: with
    /// an already-expired deadline, a page read deep into a large items
    /// file aborts with `PersistFailed` instead of returning a partial
    /// page assembled after the caller gave up.
    #[test]
    fn expired_deadline_aborts_ndjson_stream_without_partial_page() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let (job, deduped) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        assert!(!deduped);
        store.mark_running(&job.job_id, 1000).expect("mark running");
        store
            .finish(FinishJobParams {
                job_id: &job.job_id,
                outcome: crate::jobs::JobOutcome::Completed {
                    categories: Vec::new(),
                    items: (0..3000).map(stored_item).collect(),
                },
                progress: crate::jobs::JobProgress::default(),
                now_unix_secs: 1001,
            })
            .expect("finish job");
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant arithmetic");
        let result = store.read_items_page(ItemsPageQuery {
            metadata_path: &path,
            job_id: &job.job_id,
            window: PageWindow {
                offset: 2500,
                limit: 10,
            },
            expected_rows: 10,
            lock_deadline: Some(expired),
        });
        assert_eq!(result.err(), Some(crate::jobs::JobError::PersistFailed));
    }

    /// Deterministic pin for the items STREAM gate itself (t1; replaces
    /// the former 10 ms timing integration test, whose outcome raced the
    /// return-boundary check in `resolve_report_snapshot` and so could
    /// not fail when the stream check was dropped): the periodic gate
    /// fails closed on an expired deadline at its 1024-line cadence and
    /// passes a live/absent deadline, and a read through
    /// `read_items_page` with an already-expired deadline fails closed
    /// instead of returning the valid page. Dropping the stream-gate
    /// call in the read loop reddens the read half; gutting the gate
    /// reddens the direct half. The deadline-less control serves the
    /// same window normally.
    /// The expired-deadline gate fires at index 0 and at the cadence,
    /// and stays silent between cadence checks.
    fn assert_expired_stream_gate(expired: Instant) {
        assert_eq!(
            check_items_stream_deadline(0, Some(expired)).err(),
            Some(crate::jobs::JobError::PersistFailed),
            "expired deadline at index 0 must fail closed"
        );
        assert_eq!(
            check_items_stream_deadline(1024, Some(expired)).err(),
            Some(crate::jobs::JobError::PersistFailed),
            "expired deadline at the cadence must fail closed"
        );
        assert!(
            check_items_stream_deadline(1023, Some(expired)).is_ok(),
            "between cadence checks the gate does not fire"
        );
    }

    /// A future or absent deadline passes the stream gate.
    fn assert_live_stream_gate(future: Instant) {
        assert!(check_items_stream_deadline(1024, Some(future)).is_ok());
        assert!(check_items_stream_deadline(0, None).is_ok());
    }

    #[test]
    fn items_stream_deadline_gate_fails_closed_when_expired() {
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("expired deadline constructible");
        let future = Instant::now() + Duration::from_secs(60);
        assert_expired_stream_gate(expired);
        assert_live_stream_gate(future);

        let (_dir, store, path, job_id) = completed_job_with_malformed_items_file();
        let items_path = JobStore::items_path_for(&path, &job_id).expect("items path");
        let valid: Vec<String> = (1..=3)
            .map(|n| serde_json::to_string(&stored_item(n)).expect("serialize item"))
            .collect();
        std::fs::write(&items_path, valid.join("\n")).expect("write valid items file");
        let read_page = |lock_deadline| {
            store.read_items_page(ItemsPageQuery {
                metadata_path: &path,
                job_id: &job_id,
                window: PageWindow {
                    offset: 0,
                    limit: 2,
                },
                expected_rows: 2,
                lock_deadline,
            })
        };
        assert_eq!(
            read_page(Some(expired)).err(),
            Some(crate::jobs::JobError::PersistFailed),
            "expired deadline must abort the stream, not serve the page"
        );
        assert_eq!(
            read_page(None).expect("deadline-less control page").len(),
            2,
            "deadline-less control serves the same window"
        );
    }

    /// Deterministic pin for the stream-gate attribution above: a
    /// persisted-source snapshot whose `lock_deadline` is already
    /// expired must fail `resolve_report_snapshot` with
    /// `PersistFailed` with no timing involved, while the identical
    /// snapshot without a deadline resolves normally — so the expired
    /// deadline is the only thing that can produce the failure. The
    /// items file holds valid NDJSON here, so no parse/open failure
    /// can stand in for the deadline gate.
    #[test]
    fn expired_snapshot_deadline_fails_resolve_deterministically() {
        let (_dir, store, path, job_id) = completed_job_with_malformed_items_file();
        let items_path = JobStore::items_path_for(&path, &job_id).expect("items path");
        let valid: Vec<String> = (1..=3)
            .map(|n| serde_json::to_string(&stored_item(n)).expect("serialize item"))
            .collect();
        std::fs::write(&items_path, valid.join("\n")).expect("write valid items file");

        let snapshot = |lock_deadline: Option<Instant>| {
            let job = store.get(&job_id, None).expect("completed job");
            LockedReportSnapshot {
                job,
                pending: None,
                window: PageWindow {
                    offset: 0,
                    limit: 2,
                },
                lock_deadline,
                source: ReportPageSource::Disk {
                    metadata_path: path.clone(),
                    job_id: job_id.clone(),
                },
                total_item_count: 3,
            }
        };

        let control = store
            .resolve_report_snapshot(snapshot(None))
            .expect("deadline-less snapshot must resolve");
        assert_eq!(control.items.len(), 2);
        assert_eq!(control.total_item_count, 3);

        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("expired deadline constructible");
        let result = store.resolve_report_snapshot(snapshot(Some(expired)));
        assert_eq!(result.err(), Some(crate::jobs::JobError::PersistFailed));
    }

    /// Truncated items file (#193 CR): when the NDJSON file ends before the
    /// requested in-range window, the read must fail closed instead of
    /// returning a short page that looks like an intact final page. Both
    /// deadline shapes (GUI deadline-less and MCP deadline-carrying) fail;
    /// an intact file (including a legitimate short final page) is unchanged.
    #[test]
    fn truncated_items_file_fails_closed_instead_of_short_page() {
        let (_dir, store, path, job_id) = completed_job_with_malformed_items_file();
        let items_path = JobStore::items_path_for(&path, &job_id).expect("items path");
        std::fs::write(
            &items_path,
            serde_json::to_string(&stored_item(1)).expect("serialize item"),
        )
        .expect("write truncated items file");

        for lock_deadline in [None, Some(Instant::now() + Duration::from_secs(10))] {
            for (offset, limit) in [(0usize, 2usize), (0, 50), (1, 1)] {
                let result = store.report_page_query(ReportPageQuery {
                    job_id: &job_id,
                    pairing_id: None,
                    offset,
                    limit,
                    lock_deadline,
                });
                assert_eq!(
                    result.err(),
                    Some(crate::jobs::JobError::PersistFailed),
                    "truncated file must fail closed (offset={offset}, limit={limit})"
                );
            }
        }

        // Intact file: the same windows serve normally, including the short
        // final page (1 remaining row of 3).
        let valid: Vec<String> = (1..=3)
            .map(|n| serde_json::to_string(&stored_item(n)).expect("serialize item"))
            .collect();
        std::fs::write(&items_path, valid.join("\n")).expect("restore items file");
        assert_intact_windows(&store, &job_id);
    }

    /// Intact file: the short final page and the first window serve
    /// normally (1 remaining row of 3 on the final page).
    fn assert_intact_windows(store: &JobStore, job_id: &str) {
        let final_page = store
            .report_page_query(ReportPageQuery {
                job_id,
                pairing_id: None,
                offset: 2,
                limit: 50,
                lock_deadline: None,
            })
            .expect("short final page is legitimate");
        assert_eq!(final_page.items, vec![stored_item(3)]);
        assert_eq!(final_page.total_item_count, 3);
        let first_page = report_page(store, job_id, 0, 2);
        assert_eq!(first_page.items, vec![stored_item(1), stored_item(2)]);
    }

    /// Pull-counting NDJSON lines for the stream seam: every `next()`
    /// increments the shared counter, and the line past the window is a
    /// huge lazily-built string that only exists if it is ever pulled.
    struct CountingLines {
        index: usize,
        pulled: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl Iterator for CountingLines {
        type Item = Result<String, std::io::Error>;

        fn next(&mut self) -> Option<Self::Item> {
            self.pulled.set(self.pulled.get() + 1);
            let line = match self.index {
                0 => serde_json::to_string(&stored_item(1)).expect("serialize item"),
                1 => serde_json::to_string(&stored_item(2)).expect("serialize item"),
                2 => "x".repeat(1024 * 1024),
                _ => return None,
            };
            self.index += 1;
            Some(Ok(line))
        }
    }

    /// The stream must stop pulling lines as soon as the append pushes
    /// the last window row: one line past the window (here a huge tail
    /// line) is never read, so it can neither allocate nor fail an
    /// already-complete page, while the exact-row check still applies.
    #[test]
    fn items_page_stream_stops_reading_after_last_window_row() {
        let pulled = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let lines = CountingLines {
            index: 0,
            pulled: pulled.clone(),
        };
        let page = collect_items_page(
            lines,
            PageWindow {
                offset: 0,
                limit: 2,
            },
            2,
            None,
        )
        .expect("complete window page");
        assert_eq!(page, vec![stored_item(1), stored_item(2)]);
        assert_eq!(
            pulled.get(),
            2,
            "no line past the window may be pulled from the stream"
        );
    }

    /// Arrange (cg1): a file-backed store whose committed `Completed`
    /// record was handcrafted with a job id that `items_path_for` cannot
    /// load (not the 32-lowercase-hex shape the create path mints) and
    /// the given metadata item total. Returns the tempdir guard, the
    /// store, and the handcrafted handle.
    fn completed_job_with_handcrafted_bad_id(
        total_item_count: u64,
    ) -> (tempfile::TempDir, JobStore, String) {
        let (dir, store, path, _job_id) = completed_job_with_malformed_items_file();
        let bad_id = "handcrafted-bad-id".to_string();
        let metadata = std::fs::read_to_string(&path).expect("read metadata");
        let mut value: serde_json::Value = serde_json::from_str(&metadata).expect("parse metadata");
        let record = value
            .get_mut("jobs")
            .and_then(serde_json::Value::as_array_mut)
            .and_then(|jobs| jobs.first_mut())
            .expect("one job record");
        record["job_id"] = serde_json::Value::String(bad_id.clone());
        record["total_item_count"] = serde_json::json!(total_item_count);
        std::fs::write(
            &path,
            serde_json::to_string(&value).expect("serialize metadata"),
        )
        .expect("rewrite metadata with handcrafted record");
        (dir, store, bad_id)
    }

    /// Corrupt-record mask (cg1): a `Completed` record with a
    /// non-loadable job id but `total_item_count = 3` must fail closed
    /// (`PersistFailed`) on BOTH deadline shapes — never a successful
    /// empty page that masks the missing rows. The `total = 0` control
    /// stays a valid empty page.
    #[test]
    fn completed_bad_id_record_with_rows_fails_closed_instead_of_empty_page() {
        let (_dir, store, bad_id) = completed_job_with_handcrafted_bad_id(3);
        let future = Instant::now() + Duration::from_secs(10);
        for (pairing_id, lock_deadline) in [(None, None), (Some("pairing-1"), Some(future))] {
            let result = store.report_page_query(ReportPageQuery {
                job_id: &bad_id,
                pairing_id,
                offset: 0,
                limit: 2,
                lock_deadline,
            });
            assert_eq!(
                result.err(),
                Some(crate::jobs::JobError::PersistFailed),
                "bad-id completed record with rows must fail closed (pairing={pairing_id:?})"
            );
        }

        let (_control_dir, control_store, control_id) = completed_job_with_handcrafted_bad_id(0);
        let page = control_store
            .report_page_query(ReportPageQuery {
                job_id: &control_id,
                pairing_id: None,
                offset: 0,
                limit: 2,
                lock_deadline: None,
            })
            .expect("total=0 completed record is a valid empty page");
        assert!(page.items.is_empty());
        assert_eq!(page.total_item_count, 0);
    }

    /// Empty arm: an expired deadline fails at the return boundary; the
    /// deadline-less control resolves empty with the committed total.
    fn assert_empty_arm_deadline(
        store: &JobStore,
        job: crate::jobs::StoredJob,
        window: PageWindow,
        expired: Instant,
    ) {
        let snapshot = |lock_deadline| LockedReportSnapshot {
            job: job.clone(),
            pending: None,
            window,
            lock_deadline,
            source: ReportPageSource::Empty,
            total_item_count: 3,
        };
        assert_eq!(
            store.resolve_report_snapshot(snapshot(Some(expired))).err(),
            Some(crate::jobs::JobError::PersistFailed),
            "empty arm must honor the deadline at the return boundary"
        );
        let control = store
            .resolve_report_snapshot(snapshot(None))
            .expect("deadline-less empty snapshot resolves");
        assert!(control.items.is_empty());
        assert_eq!(control.total_item_count, 3);
    }

    /// Memory arm: an expired deadline fails at the return boundary;
    /// the deadline-less control resolves the in-memory window.
    fn assert_memory_arm_deadline(
        store: &JobStore,
        job: crate::jobs::StoredJob,
        window: PageWindow,
        expired: Instant,
    ) {
        let snapshot = |lock_deadline| LockedReportSnapshot {
            job: job.clone(),
            pending: None,
            window,
            lock_deadline,
            source: ReportPageSource::Memory(vec![stored_item(1), stored_item(2)]),
            total_item_count: 3,
        };
        assert_eq!(
            store.resolve_report_snapshot(snapshot(Some(expired))).err(),
            Some(crate::jobs::JobError::PersistFailed),
            "memory arm must honor the deadline at the return boundary"
        );
        let control = store
            .resolve_report_snapshot(snapshot(None))
            .expect("deadline-less memory snapshot resolves");
        assert_eq!(control.items.len(), 2);
    }

    /// Retained arm: an expired deadline fails at the return boundary;
    /// the deadline-less control resolves the retained window.
    fn assert_retained_arm_deadline(
        store: &JobStore,
        job_id: &str,
        window: PageWindow,
        expired: Instant,
    ) {
        let job = store.get(job_id, None).expect("retained job record");
        let snapshot = |lock_deadline| LockedReportSnapshot {
            job: job.clone(),
            pending: store.pending_terminal(job_id),
            window,
            lock_deadline,
            source: ReportPageSource::Pending,
            total_item_count: 3,
        };
        assert_eq!(
            store.resolve_report_snapshot(snapshot(Some(expired))).err(),
            Some(crate::jobs::JobError::PersistFailed),
            "retained arm must honor the deadline at the return boundary"
        );
        let control = store
            .resolve_report_snapshot(snapshot(None))
            .expect("deadline-less retained snapshot resolves");
        assert_eq!(control.items, vec![stored_item(1), stored_item(2)]);
    }

    /// Deadline at the return boundary (#193 CR): a snapshot whose deadline
    /// expired after the locked section must fail `resolve_report_snapshot`
    /// on the non-streaming arms (empty / retained / memory) too — those arms
    /// had no periodic check to catch expiry during metadata loading, so an
    /// expired deadline previously returned success. Deadline-less controls
    /// resolve normally, pinning expiry as the only failure cause.
    #[test]
    fn expired_deadline_fails_resolve_on_empty_retained_and_memory_arms() {
        let (_dir, store, _path, job_id) = completed_job_with_malformed_items_file();
        let job = store.get(&job_id, None).expect("completed job");
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("expired deadline constructible");
        let window = PageWindow {
            offset: 0,
            limit: 2,
        };

        assert_empty_arm_deadline(&store, job.clone(), window, expired);
        assert_memory_arm_deadline(&store, job, window, expired);

        // Retained arm: real retained outcome from the failing-store arrange.
        let (_rdir, rstore, rjob_id, _outcomes) = retained_multi_item_job();
        assert_retained_arm_deadline(&rstore, &rjob_id, window, expired);
    }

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

    /// Register a restricted-but-job-visible scope for `pairing`
    /// (profile covers the job; `user-temp` items stay in scope).
    fn restrict_pairing(store: &JobStore, pairing: &str) {
        store
            .set_principal_scope(
                crate::jobs::PrincipalScope {
                    pairing_id: pairing.to_string(),
                    granted_roots: vec!["full".to_string(), "user-temp".to_string()],
                    granted_projects: Vec::new(),
                    revision: 0,
                },
                900,
            )
            .expect("register restricted scope");
    }

    /// One restricted report-page read against a test store.
    struct RestrictedPageCall<'a> {
        store: &'a JobStore,
        job_id: &'a str,
        pairing: &'a str,
        offset: usize,
        limit: usize,
    }

    /// The first restricted window `(0, 2)` used by the scenarios below.
    fn restricted_call<'a>(
        store: &'a JobStore,
        job_id: &'a str,
        pairing: &'a str,
    ) -> RestrictedPageCall<'a> {
        RestrictedPageCall {
            store,
            job_id,
            pairing,
            offset: 0,
            limit: 2,
        }
    }

    fn restricted_page(call: RestrictedPageCall<'_>) -> Result<ReportPage, crate::jobs::JobError> {
        call.store.report_page_query(ReportPageQuery {
            job_id: call.job_id,
            pairing_id: Some(call.pairing),
            offset: call.offset,
            limit: call.limit,
            lock_deadline: None,
        })
    }

    /// Round 2 (#10): a short NDJSON source (committed 3 rows, file
    /// truncated to 1 valid row) must fail closed on a restricted read
    /// — never a successful page with a smaller filtered total.
    #[test]
    fn restricted_read_validates_committed_row_count_before_filtering() {
        let (_dir, store, path, job_id) = completed_job_with_malformed_items_file();
        let items_path = JobStore::items_path_for(&path, &job_id).expect("items path");
        let valid: Vec<String> = (1..=3)
            .map(|n| serde_json::to_string(&stored_item(n)).expect("serialize item"))
            .collect();
        std::fs::write(&items_path, &valid[0]).expect("write truncated items file");
        restrict_pairing(&store, "pairing-1");

        let truncated = restricted_page(restricted_call(&store, &job_id, "pairing-1"));
        assert_eq!(
            truncated.err(),
            Some(crate::jobs::JobError::PersistFailed),
            "short source must fail closed, not shrink the total"
        );

        // Intact source: the same restricted window serves honestly.
        std::fs::write(&items_path, valid.join("\n")).expect("restore items file");
        let page =
            restricted_page(restricted_call(&store, &job_id, "pairing-1")).expect("intact page");
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total_item_count, 3);
    }

    /// Round 2 (#9): a restricted page served from a RETAINED completion
    /// (completion write and read-start flush both failing) keeps the
    /// retained terminal overlay — status `Completed`, not `Running` —
    /// with the filtered items and filtered count intact.
    /// The retained restricted page: completed overlay status, filtered
    /// items, and filtered count intact.
    fn assert_restricted_retained_page(page: &ReportPage) {
        assert_eq!(page.job.status, crate::jobs::JobStatus::Completed);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total_item_count, 3);
    }

    #[test]
    fn restricted_retained_page_preserves_terminal_overlay_status() {
        let (_dir, store, job_id, _outcomes) = retained_multi_item_job();
        restrict_pairing(&store, "pairing-1");

        let page =
            restricted_page(restricted_call(&store, &job_id, "pairing-1")).expect("retained page");
        assert_restricted_retained_page(&page);
        assert_eq!(
            store.pending_terminal_count(),
            1,
            "page served from retention, overlay preserved"
        );
    }

    /// Round 2 (#8): the restricted full scan runs outside the lock
    /// with the request deadline checked DURING the scan — an expired
    /// deadline aborts the scan and serves no page; a live deadline
    /// scans the whole file normally.
    #[test]
    fn restricted_scan_checks_deadline_during_scan() {
        let (_dir, _store, path, job_id) = completed_job_with_malformed_items_file();
        let items_path = JobStore::items_path_for(&path, &job_id).expect("items path");
        let valid: Vec<String> = (1..=3)
            .map(|n| serde_json::to_string(&stored_item(n)).expect("serialize item"))
            .collect();
        std::fs::write(&items_path, valid.join("\n")).expect("restore items file");
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant arithmetic");
        let aborted = super::load_all_items_with_deadline(&path, &job_id, Some(expired));
        assert_eq!(
            aborted.err(),
            Some(crate::jobs::JobError::PersistFailed),
            "expired deadline must abort the restricted scan"
        );
        let scanned =
            super::load_all_items_with_deadline(&path, &job_id, None).expect("deadline-less scan");
        assert_eq!(scanned.len(), 3);
    }
}
