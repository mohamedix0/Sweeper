//! Agent root-update tests (#199): happy path persistence/revision/
//! audit, every rejection category, envelope broadening, and scope
//! authority. Fixtures are synthetic directories under the repo
//! target tree (temp-profile paths are Protected-Path-adjacent for
//! scan roots, mirroring the daemon settings-provider fixture).

use super::super::service::{DaemonService, JobComponents};
use super::*;
use crate::clock::FixedClock;
use crate::pairing::{
    ApplyAgentRootsParams, AuthenticatedPrincipal, PairingStore, SetConsentedRootsParams,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// One arranged root-update scenario: service over a file-backed
/// pairing store, the authenticated principal, and its on-disk dirs.
struct AgentRootFixture {
    store: Arc<PairingStore>,
    service: DaemonService<FixedClock>,
    principal: AuthenticatedPrincipal,
    /// Root of the fixture tree under the repo target dir.
    base: std::path::PathBuf,
    /// The user-consented envelope root (created).
    envelope: std::path::PathBuf,
    /// A real subdirectory of the envelope (created).
    inner: std::path::PathBuf,
    /// A real directory outside the envelope (created).
    outside: std::path::PathBuf,
}

impl AgentRootFixture {
    fn path_text(path: &std::path::Path) -> String {
        path.to_string_lossy().into_owned()
    }

    fn deadline(&self) -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    /// Record the envelope consent through the local user path.
    fn consent_envelope(&self) {
        self.store
            .set_consented_agent_roots(SetConsentedRootsParams {
                pairing_id: &self.principal.pairing_id,
                scan_roots: &[Self::path_text(&self.envelope)],
                worktree_roots: &[Self::path_text(&self.envelope)],
                now: 1_700,
            })
            .expect("consent envelope");
    }

    /// One agent root update for `kind` with `roots`.
    fn update(
        &self,
        kind: AgentRootKind,
        roots: Vec<String>,
    ) -> Result<serde_json::Value, AgentSettingsError> {
        self.service.update_agent_roots(
            &self.principal,
            AgentRootUpdateRequest { kind, roots },
            self.deadline(),
        )
    }

    /// Attempt an update as a principal with `scopes` only.
    fn update_as(
        &self,
        scopes: &[&str],
        kind: AgentRootKind,
        roots: Vec<String>,
    ) -> Result<serde_json::Value, AgentSettingsError> {
        let principal = AuthenticatedPrincipal {
            scopes: scopes.iter().map(|scope| scope.to_string()).collect(),
            ..self.principal.clone()
        };
        self.service.update_agent_roots(
            &principal,
            AgentRootUpdateRequest { kind, roots },
            self.deadline(),
        )
    }

    fn audit_events(&self) -> Vec<String> {
        self.store.audit_event_names(&self.principal.pairing_id)
    }

    fn snapshot_roots(&self) -> (Vec<String>, u64) {
        let snapshot = self
            .store
            .agent_settings_snapshot(&self.principal.pairing_id, None)
            .expect("snapshot");
        (snapshot.scan_roots, snapshot.roots_revision)
    }
}

/// Create one unique fixture tree under the repo target directory.
fn unique_fixture_base(label: &str) -> std::path::PathBuf {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let sequence = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("..")
                .join("target")
        });
    target.join(format!(
        "agent-roots-fixture-{label}-{}-{sequence}",
        std::process::id()
    ))
}

/// Canonical (long-form, extended-prefix-stripped) spelling of a
/// fixture path: the form the core validators accept.
fn canonical_fixture_path(path: &std::path::Path) -> std::path::PathBuf {
    let canon = std::fs::canonicalize(path).expect("canonicalize fixture");
    let text = canon.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => std::path::PathBuf::from(rest.to_string()),
        None => canon,
    }
}

/// Arrange a fixture: dirs created + canonicalized, pairing created
/// and redeemed, service over the same file-backed store.
fn agent_root_fixture(label: &str) -> AgentRootFixture {
    let base = unique_fixture_base(label);
    let envelope = base.join("Envelope");
    let inner = envelope.join("Inner");
    let outside = base.join("Outside");
    for dir in [&envelope, &inner, &outside] {
        std::fs::create_dir_all(dir).expect("fixture dir");
    }
    let envelope = canonical_fixture_path(&envelope);
    let inner = canonical_fixture_path(&inner);
    let outside = canonical_fixture_path(&outside);
    let state_path = base.join("daemon-state.json");
    let store = Arc::new(PairingStore::with_path(state_path));
    let (_, code) = store.create("Root Host", || 1_000).expect("create pairing");
    let redeemed = store.redeem(&code, || 1_100, None).expect("redeem pairing");
    assert!(
        redeemed.scopes.iter().any(|scope| scope == "settings"),
        "new pairings carry the settings scope: {:?}",
        redeemed.scopes
    );
    let principal = store
        .authenticate(&redeemed.credential, None)
        .expect("authenticate");
    let service = DaemonService::<FixedClock>::with_job_components(
        Arc::clone(&store),
        FixedClock::new(1_800),
        JobComponents {
            jobs: Arc::new(crate::jobs::JobStore::new_in_memory()),
            runner: super::super::service::production_scan_runner(),
            settings_provider: Arc::new(|| {
                super::super::settings_provider::clean_sanitized(
                    sweeper_core::settings::SweeperSettings::default(),
                )
            }),
            spawner: super::super::service::production_thread_spawner(),
            system_anchor_provider: Arc::new(|| None),
        },
    );
    AgentRootFixture {
        store,
        service,
        principal,
        base,
        envelope,
        inner,
        outside,
    }
}

#[test]
fn authorized_root_update_persists_bumps_revision_and_audits() {
    let fx = agent_root_fixture("happy");
    fx.consent_envelope();
    let payload = fx
        .update(
            AgentRootKind::Scan,
            vec![AgentRootFixture::path_text(&fx.inner)],
        )
        .expect("narrower root within the envelope is authorized");
    assert_eq!(
        payload["roots_revision"], 1,
        "first update bumps revision to 1"
    );
    let (roots, revision) = fx.snapshot_roots();
    assert_eq!(roots.len(), 1);
    assert!(
        roots[0].eq_ignore_ascii_case(&AgentRootFixture::path_text(&fx.inner)),
        "persisted root is the canonical inner dir: {roots:?}"
    );
    assert_eq!(revision, 1);
    // Durable: a fresh store over the same file sees the update.
    let reopened = PairingStore::with_path(fx.base.join("daemon-state.json"));
    let snapshot = reopened
        .agent_settings_snapshot(&fx.principal.pairing_id, None)
        .expect("reopened snapshot");
    assert_eq!(snapshot.scan_roots, roots, "update survives reload");
    assert_eq!(snapshot.roots_revision, 1);
    assert!(
        fx.audit_events()
            .iter()
            .any(|event| event == "agent_roots_updated"),
        "success is audited: {:?}",
        fx.audit_events()
    );
    // Worktree-kind list is untouched by a scan-kind update.
    assert!(snapshot.worktree_roots.is_empty());
}

#[test]
fn root_update_rejects_nonexistent_and_file_paths() {
    let fx = agent_root_fixture("invalid");
    fx.consent_envelope();
    let missing = fx.envelope.join("DoesNotExist");
    let missing_err = fx
        .update(
            AgentRootKind::Scan,
            vec![AgentRootFixture::path_text(&missing)],
        )
        .expect_err("nonexistent root must be denied");
    assert_eq!(missing_err, AgentSettingsError::InvalidRoot);
    let file_path = fx.envelope.join("a-file.txt");
    std::fs::write(&file_path, b"x").expect("fixture file");
    let file_err = fx
        .update(
            AgentRootKind::Worktree,
            vec![AgentRootFixture::path_text(&file_path)],
        )
        .expect_err("a file is not a root directory");
    assert_eq!(file_err, AgentSettingsError::InvalidRoot);
    assert!(
        fx.audit_events()
            .iter()
            .filter(|event| event.as_str() == "agent_roots_denied_invalid")
            .count()
            >= 2,
        "each invalid denial is audited: {:?}",
        fx.audit_events()
    );
    let (roots, revision) = fx.snapshot_roots();
    assert!(roots.is_empty() && revision == 0, "denials persist nothing");
}

#[test]
fn root_update_rejects_protected_paths() {
    let fx = agent_root_fixture("protected");
    fx.consent_envelope();
    for protected in [format!("{}:\\Windows", 'C'), format!("{}:\\", 'D')] {
        let err = fx
            .update(AgentRootKind::Scan, vec![protected.clone()])
            .expect_err("protected root must be denied");
        assert_eq!(
            err,
            AgentSettingsError::ProtectedRoot,
            "{protected} is a Protected Path"
        );
        let worktree_err = fx
            .update(AgentRootKind::Worktree, vec![protected])
            .expect_err("protected worktree root must be denied");
        assert_eq!(worktree_err, AgentSettingsError::ProtectedRoot);
    }
    assert!(
        fx.audit_events()
            .iter()
            .any(|event| event == "agent_roots_denied_protected"),
        "protected denials are audited: {:?}",
        fx.audit_events()
    );
}

#[test]
fn root_update_rejects_path_through_link_point_component() {
    let fx = agent_root_fixture("linkpoint");
    fx.consent_envelope();
    let target = fx.envelope.join("RealTarget");
    std::fs::create_dir_all(&target).expect("link target dir");
    let target = canonical_fixture_path(&target);
    let link = fx.base.join("LinkAlias");
    sweeper_testkit::create_junction(&link, &target).expect("plant junction");
    let via_link = AgentRootFixture::path_text(&link);
    let err = fx
        .update(AgentRootKind::Scan, vec![via_link.clone()])
        .expect_err("a root that is a junction must be denied");
    assert_eq!(err, AgentSettingsError::LinkPointRoot);
    // A real subdirectory reached THROUGH the junction component is
    // denied the same way: link points are never followed, not even
    // as an intermediate component.
    let sub = target.join("Sub");
    std::fs::create_dir_all(&sub).expect("sub dir under link target");
    let via_link_sub = format!("{via_link}\\Sub");
    let err = fx
        .update(AgentRootKind::Scan, vec![via_link_sub])
        .expect_err("a root through a junction component must be denied");
    assert_eq!(err, AgentSettingsError::LinkPointRoot);
    assert!(
        fx.audit_events()
            .iter()
            .any(|event| event == "agent_roots_denied_link_point"),
        "link-point denials are audited: {:?}",
        fx.audit_events()
    );
}

#[test]
fn root_update_denies_broadening_beyond_consented_envelope() {
    let fx = agent_root_fixture("broadening");
    fx.consent_envelope();
    // Narrower-or-equal within the envelope is authorized…
    fx.update(
        AgentRootKind::Scan,
        vec![AgentRootFixture::path_text(&fx.inner)],
    )
    .expect("inner root is within the envelope");
    // …but a sibling outside the envelope broadens authority.
    let err = fx
        .update(
            AgentRootKind::Scan,
            vec![AgentRootFixture::path_text(&fx.outside)],
        )
        .expect_err("outside-envelope root must be denied");
    assert_eq!(err, AgentSettingsError::RootBroadeningDenied);
    assert!(
        fx.audit_events()
            .iter()
            .any(|event| event == "agent_roots_denied_broadening"),
        "broadening denials are audited: {:?}",
        fx.audit_events()
    );
    let (roots, revision) = fx.snapshot_roots();
    assert_eq!(roots.len(), 1, "the authorized narrower root remains");
    assert_eq!(revision, 1, "the denied update does not bump the revision");

    // Without any consented envelope, adding roots is broadening too.
    let bare = agent_root_fixture("no-envelope");
    let err = bare
        .update(
            AgentRootKind::Scan,
            vec![AgentRootFixture::path_text(&bare.inner)],
        )
        .expect_err("no envelope means no authorized roots");
    assert_eq!(err, AgentSettingsError::RootBroadeningDenied);
    // Removing roots (empty replacement) is always allowed.
    bare.update(AgentRootKind::Scan, Vec::new())
        .expect("clearing roots never broadens");
}

#[test]
fn root_update_requires_settings_scope() {
    let fx = agent_root_fixture("scope");
    fx.consent_envelope();
    let err = fx
        .update_as(
            &["status"],
            AgentRootKind::Scan,
            vec![AgentRootFixture::path_text(&fx.inner)],
        )
        .expect_err("a principal without the settings scope is unauthorized");
    assert_eq!(err, AgentSettingsError::InsufficientScope);
    assert!(
        fx.audit_events()
            .iter()
            .any(|event| event == "agent_roots_denied_scope"),
        "scope denials are audited: {:?}",
        fx.audit_events()
    );
    let (roots, revision) = fx.snapshot_roots();
    assert!(roots.is_empty() && revision == 0);
}

#[test]
fn root_update_with_expired_deadline_times_out_and_retains_denial_audit() {
    let fx = agent_root_fixture("timeout");
    fx.consent_envelope();
    let expired = Instant::now() - Duration::from_secs(1);
    let err = fx
        .service
        .update_agent_roots(
            &fx.principal,
            AgentRootUpdateRequest {
                kind: AgentRootKind::Scan,
                roots: vec![AgentRootFixture::path_text(&fx.inner)],
            },
            expired,
        )
        .expect_err("an expired validation deadline denies fail-closed");
    assert_eq!(err, AgentSettingsError::ValidationTimedOut);
    // The denial audit could not persist under the expired deadline:
    // it is retained for retry, never silently discarded, while the
    // caller-visible denial above is unchanged.
    assert_eq!(
        fx.store.retained_denial_count(),
        1,
        "timeout denial audit is retained"
    );
    let flushed = fx.store.flush_retained_denials(None);
    assert_eq!(
        flushed, 1,
        "retained denial flushes once storage is reachable"
    );
    assert!(
        fx.audit_events()
            .iter()
            .any(|event| event == "agent_roots_denied_validation_timeout"),
        "recovered timeout denial is audited: {:?}",
        fx.audit_events()
    );
    let (roots, revision) = fx.snapshot_roots();
    assert!(
        roots.is_empty() && revision == 0,
        "timed-out update persists nothing"
    );
}

#[test]
fn scope_denial_audit_failure_is_retained_not_discarded() {
    let fx = agent_root_fixture("scope-retention");
    fx.consent_envelope();
    let expired = Instant::now() - Duration::from_secs(1);
    let scoped_out = AuthenticatedPrincipal {
        scopes: vec!["status".to_string()],
        ..fx.principal.clone()
    };
    let err = fx
        .service
        .update_agent_roots(
            &scoped_out,
            AgentRootUpdateRequest {
                kind: AgentRootKind::Scan,
                roots: vec![AgentRootFixture::path_text(&fx.inner)],
            },
            expired,
        )
        .expect_err("scope denial is caller-visible regardless of audit outcome");
    assert_eq!(err, AgentSettingsError::InsufficientScope);
    assert_eq!(
        fx.store.retained_denial_count(),
        1,
        "failed scope-denial audit is retained for retry"
    );
    assert_eq!(fx.store.flush_retained_denials(None), 1);
    assert!(
        fx.audit_events()
            .iter()
            .any(|event| event == "agent_roots_denied_scope"),
        "recovered scope denial is audited exactly once: {:?}",
        fx.audit_events()
    );
}

#[test]
fn store_apply_rejects_broadening_atomically() {
    // Defense in depth: even a caller bypassing service validation
    // cannot widen roots through the store envelope check.
    let fx = agent_root_fixture("store-atomic");
    fx.consent_envelope();
    let applied = fx.store.apply_agent_root_update(ApplyAgentRootsParams {
        pairing_id: &fx.principal.pairing_id,
        kind: AgentRootKind::Worktree,
        roots: &[AgentRootFixture::path_text(&fx.outside)],
        now: 1_900,
        lock_deadline: None,
    });
    assert_eq!(
        applied,
        Err(crate::pairing::PairingError::RootBroadeningDenied)
    );
    let snapshot = fx
        .store
        .agent_settings_snapshot(&fx.principal.pairing_id, None)
        .expect("snapshot");
    assert!(
        snapshot.worktree_roots.is_empty(),
        "denied apply persists nothing"
    );
}
