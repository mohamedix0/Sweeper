//! Shared test-target builders for the scanner test modules.
//!
//! Single source for assembling test `TargetDefinition`s so every scanner
//! test module builds its targets through exactly one builder and cannot
//! drift in its fixed fields.

use super::*;
use sweeper_knowledge::Scope;

/// Parameters that differ between test targets. Shared so every test target
/// is assembled by exactly one builder and cannot drift in its fixed fields.
pub(crate) struct TargetSpec<'a> {
    pub(crate) id: &'a str,
    pub(crate) name: &'a str,
    pub(crate) tier: Tier,
    pub(crate) risk: Risk,
    pub(crate) known_folder: KnownFolder,
    pub(crate) relative_subpath: &'a str,
    pub(crate) scope: Scope,
    pub(crate) min_age_hours: u32,
}

/// The single assembly point for test TargetDefinitions.
pub(crate) fn build_target(spec: &TargetSpec<'_>) -> TargetDefinition {
    TargetDefinition {
        id: spec.id.to_string(),
        name: spec.name.to_string(),
        tier: spec.tier,
        risk: spec.risk,
        known_folder: spec.known_folder,
        relative_subpath: spec.relative_subpath.to_string(),
        scope: spec.scope,
        min_age_hours: spec.min_age_hours,
        description: "test".to_string(),
        requires_elevation: false,
    }
}

pub(crate) fn sample_target(id: &str, rel: &str) -> TargetDefinition {
    let spec = TargetSpec {
        id,
        name: id,
        tier: Tier::Tier1,
        risk: Risk::Safe,
        known_folder: KnownFolder::LocalAppData,
        relative_subpath: rel,
        scope: Scope::Contents,
        min_age_hours: 24,
    };
    build_target(&spec)
}
