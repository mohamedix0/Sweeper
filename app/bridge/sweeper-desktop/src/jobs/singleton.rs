//! Lifetime daemon singleton guard: while held, no other daemon process
//! may run against the same job store. Acquired before any startup
//! recovery sweep; released only when the daemon exits.

use super::model::JobError;
use super::store::{Backend, JobStore};

/// Lifetime singleton guard for the daemon binary: while held, no other
/// daemon process may run against the same job store. Acquired BEFORE any
/// startup recovery sweep so a second launch fails fast without touching
/// the first daemon's stored jobs; released only when the daemon exits.
#[derive(Debug)]
pub struct DaemonSingletonGuard {
    _file: std::fs::File,
}

impl JobStore {
    /// Acquire the lifetime singleton guard for this store (file-backed
    /// stores only; fails closed otherwise). The guard is keyed to a lock
    /// file beside the metadata file, independent of the daemon port, so
    /// two daemons on ephemeral port 0 still exclude each other.
    pub fn try_acquire_singleton(&self) -> Result<DaemonSingletonGuard, JobError> {
        match &self.backend {
            Backend::File(path) => {
                let lock_path = crate::pairing::suffixed_path(path, ".singleton.lock");
                let file = crate::pairing::try_acquire_singleton_lock(&lock_path)
                    .map_err(|_| JobError::PersistFailed)?;
                Ok(DaemonSingletonGuard { _file: file })
            }
            Backend::Memory(_) | Backend::Unconfigured => Err(JobError::PersistFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::jobs::{JobError, JobStore};

    #[test]
    fn singleton_guard_excludes_second_holder_until_released() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let other = JobStore::with_path(path);

        let guard = store
            .try_acquire_singleton()
            .expect("first holder acquires the singleton");
        assert_eq!(
            other.try_acquire_singleton().err(),
            Some(JobError::PersistFailed),
            "a second holder must fail fast while the guard lives"
        );

        drop(guard);
        let reacquired = other
            .try_acquire_singleton()
            .expect("singleton acquirable again after release");
        drop(reacquired);
    }

    /// A caller-supplied connection deadline must bound the job-store lock
    /// wait itself: with the store lock held by another holder, a request
    /// whose original deadline is ~200 ms out fails at that deadline — not
    /// after a fresh multi-second window — and an already-expired deadline
    /// fails immediately without creating anything.

    #[test]
    fn singleton_guard_fails_closed_without_a_file_backing() {
        assert_eq!(
            JobStore::new_in_memory().try_acquire_singleton().err(),
            Some(JobError::PersistFailed)
        );
        assert_eq!(
            JobStore::unconfigured().try_acquire_singleton().err(),
            Some(JobError::PersistFailed)
        );
    }
}
