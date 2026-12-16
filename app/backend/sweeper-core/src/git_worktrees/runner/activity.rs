//! Activity-clock resolution for one discovery pass (#215): the
//! single "now" instant and inactivity threshold every record in
//! the pass is evaluated against, resolved once when the runner
//! is built (never re-sampled per record).

use super::GitRunner;

/// Resolved activity clock for one discovery pass: the injected
/// clock when configured, else the wall clock sampled once at
/// runner construction.
#[derive(Debug, Clone, Copy)]
pub(super) struct ActivityClock {
    now_unix_secs: u64,
    inactivity_days: u32,
}

impl ActivityClock {
    pub(super) fn resolve(now_unix_secs: Option<u64>, inactivity_days: u32) -> Self {
        Self {
            now_unix_secs: now_unix_secs.unwrap_or_else(wall_now_unix_secs),
            inactivity_days,
        }
    }

    pub(super) fn now_unix_secs(&self) -> u64 {
        self.now_unix_secs
    }

    pub(super) fn inactivity_days(&self) -> u32 {
        self.inactivity_days
    }
}

/// Wall-clock unix seconds for activity evaluation when no clock is
/// injected; 0 (pre-epoch/system failure) makes every real
/// timestamp future-dated, i.e. recent — the fail-safe direction.
fn wall_now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|age| age.as_secs())
        .unwrap_or(0)
}

impl GitRunner {
    /// Activity "now" (unix seconds) resolved for this runner's pass.
    pub(crate) fn activity_now_unix_secs(&self) -> u64 {
        self.activity.now_unix_secs()
    }

    /// Inactivity threshold (days) configured for this runner's pass.
    pub(crate) fn worktree_inactivity_days(&self) -> u32 {
        self.activity.inactivity_days()
    }
}
