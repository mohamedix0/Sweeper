//! Durable profile-scan job state shared by the GUI and the local daemon
//! (#193). Job **metadata** lives in one JSON file (`daemon-jobs.json`,
//! beside `daemon-state.json`): principal binding, profile, progress, and
//! category summaries. Report **items** live in per-job files under a
//! sibling `daemon-jobs-items/` directory (`<job_id>.json`), so metadata
//! reads (list, status, cancel polling) never load or clone items and a
//! report page loads only its own job's items to slice one bounded page.
//! (Pre-release format change: the earlier single-file format embedded
//! items in the metadata file; those embedded items are ignored on load.)
//! Report items keep their local path **only** in this per-user store —
//! the minimized agent/GUI projections never carry it (see
//! [`minimized_item_json`]).
//!
//! Concurrency mirrors the pairing store: every operation reloads the file
//! under an interprocess lock (exclusive for mutations, shared for reads);
//! saves are atomic temp-file replaces; a corrupt file fails closed and is
//! never overwritten. Equivalent concurrent scans (same principal, profile,
//! and configuration fingerprint) coalesce onto the existing running job —
//! unless that job's terminal outcome is retained in memory after a failed
//! terminal write (see `pending_terminals`), in which case it is never
//! resurrected as a live handle.
//!
//! Layout: `model` (data shapes), `profile` (profile contracts +
//! fingerprint), `store` (locked persistence + lifecycle), `pending`
//! (retained terminal outcomes), `items` (per-job items + paged reads),
//! `singleton` (daemon exclusivity guard), and `projection` (minimized
//! wire shapes). The public surface below is re-exported unchanged.

mod items;
mod model;
mod pending;
mod profile;
mod projection;
mod singleton;
mod store;

pub use model::{
    CancelJobRequest, CategorySummary, CreateJobParams, FinishJobParams, JobError, JobOutcome,
    JobProgress, JobStatus, ReportPage, ReportPageQuery, StoredJob, StoredReportItem,
    DEFAULT_REPORT_LIMIT, MAX_REPORT_LIMIT,
};
pub use profile::{
    config_fingerprint, effective_settings, profile_by_name, ScanProfile, SCAN_PROFILES,
};
pub use projection::{job_json, minimized_item_json};
pub use singleton::DaemonSingletonGuard;
pub use store::JobStore;
