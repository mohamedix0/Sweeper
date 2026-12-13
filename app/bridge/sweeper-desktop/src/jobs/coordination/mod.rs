//! Multi-agent coordination (#195): per-principal granted
//! roots/projects, cross-principal scan coalescing, generalized
//! execution leases, and decision-conflict summaries over the shared
//! job store. Semantics are specified in ADR 0008; the implementation
//! lives in cohesive submodules (`scope`, `access`, `leases`,
//! `conflicts`) re-exported here so transport layers (MCP, daemon
//! service, GUI) never re-derive them.
//
//! Round-2 lease rule (#195): lease expiry is a contention hint, never
//! proof of death. An expired lease is reclaimable only when its owner
//! instance is provably dead or pid-reused (the ADR 0007 tri-state
//! probe); a live or indeterminate owner keeps blocking regardless of
//! elapsed time, so a second removal can never overlap a first run that
//! may still be executing. The dead-owner sweep remains the mechanism
//! that reclaims claims whose owner died before expiry.

mod access;
mod conflicts;
mod leases;
mod scope;

pub use conflicts::{ConflictsLookupQuery, ItemConflict};
pub use leases::{LeaseInfo, LeaseLookupQuery, LeaseScope, EXECUTION_LEASE_TTL_SECS};
pub use scope::{
    item_in_scope, scan_coalesce_key, scope_covers_job, scope_covers_profile, PrincipalScope,
    SetPrincipalScopeParams,
};

pub(crate) use access::{
    capture_denial, grants_for, job_visible_to, record_denial, CapturedDenial, DenialQuery,
};
pub(crate) use leases::{
    lease_owner_pairing_id, lease_reclaimable, reclaim_expired_leases, LeaseContest, LeaseQuery,
};
pub(crate) use scope::CoalesceQuery;

#[cfg(test)]
#[path = "../coordination_tests.rs"]
mod tests;
