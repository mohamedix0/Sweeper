//! User-only trust policy: rule storage shape, specificity matching, and
//! the default-deny sufficiency judgment over the shared job store (#194).
//!
//! Written only through GUI commands; MCP exposes no write operation for
//! it. This sibling of `decisions` owns the trust theme so `decisions`
//! keeps submission/claim bookkeeping.

use serde::{Deserialize, Serialize};
use sweeper_core::Risk;

use super::audit::{record_event, AuditEventInput};
use super::decisions::{ensure_no_execution_in_progress, risk_label};
use super::model::{JobError, StoredJob, StoredReportItem};
use super::store::{JobStore, LockedStateContext};

/// One user-only trust-policy rule: whether this principal's approval is
/// sufficient for a (category, risk, scope) class of items. Written only
/// through GUI commands; MCP exposes no write operation for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRule {
    /// Principal (pairing id) the rule applies to.
    pub pairing_id: String,
    /// Target category id, or `*`.
    pub category: String,
    /// Risk label (`Safe`/`Caution`/`Unknown`/`Protected`), or `*`.
    pub risk: String,
    /// Scope label (job profile name or a job scope label), or `*`.
    pub scope: String,
    /// Whether the agent's approval alone is sufficient for this class.
    pub agent_approval_sufficient: bool,
}

/// Whether two rules share one (pairing, category, risk, scope) key.
fn same_trust_key(left: &TrustRule, right: &TrustRule) -> bool {
    left.pairing_id == right.pairing_id
        && left.category == right.category
        && left.risk == right.risk
        && left.scope == right.scope
}

/// Collapse duplicate-key rules with logical AND: a deny anywhere among
/// duplicates governs, so GUI row duplication can never turn a deny into
/// an allow by ordering. Allow-only duplicates still allow.
pub(crate) fn dedupe_trust_rules(rules: Vec<TrustRule>) -> Vec<TrustRule> {
    let mut deduped: Vec<TrustRule> = Vec::with_capacity(rules.len());
    for rule in rules {
        if let Some(existing) = deduped
            .iter_mut()
            .find(|existing| same_trust_key(existing, &rule))
        {
            existing.agent_approval_sufficient &= rule.agent_approval_sufficient;
        } else {
            deduped.push(rule);
        }
    }
    deduped
}

/// Parameters for one trust-policy sufficiency check: the owner's
/// rules, the approving principal, and the item/job under evaluation.
#[derive(Debug, Clone, Copy)]
pub struct TrustApprovalQuery<'a> {
    /// The user-only trust-policy rules.
    pub rules: &'a [TrustRule],
    /// Principal (pairing id) whose approval is being judged.
    pub pairing_id: &'a str,
    /// The item under evaluation.
    pub item: &'a StoredReportItem,
    /// The job (plan) the item belongs to.
    pub job: &'a StoredJob,
    /// Whether the current settings allow deleting `Unknown` items
    /// (mirrors the GUI preview gate; `Protected` is never sufficient).
    pub allow_delete_unknown: bool,
}

/// The per-rule matching inputs of a [`TrustApprovalQuery`] (everything
/// except the rule list itself).
#[derive(Debug, Clone, Copy)]
struct TrustMatchInput<'a> {
    pairing_id: &'a str,
    item: &'a StoredReportItem,
    job: &'a StoredJob,
}

/// Specificity of one rule dimension against one item field: a wildcard
/// rule value scores `0`, an exact match scores `specificity`, anything
/// else does not match.
fn match_score(rule_value: &str, field: &str, specificity: u32) -> Option<u32> {
    if rule_value == "*" {
        Some(0)
    } else if rule_value == field {
        Some(specificity)
    } else {
        None
    }
}

/// Scope specificity of one rule against one job: wildcard `0`, a scope
/// naming the job profile or one of its scope labels `1`, anything else
/// no match.
fn scope_match_score(rule: &TrustRule, job: &StoredJob) -> Option<u32> {
    if rule.scope == "*" {
        Some(0)
    } else if rule.scope == job.profile || job.scope_labels.iter().any(|s| s == &rule.scope) {
        Some(1)
    } else {
        None
    }
}

/// Specificity score of `rule` against the matching inputs, or `None`
/// when the rule does not apply (foreign principal or any dimension
/// mismatch).
fn trust_rule_matches(rule: &TrustRule, input: TrustMatchInput<'_>) -> Option<u32> {
    if rule.pairing_id != input.pairing_id {
        return None;
    }
    Some(
        match_score(&rule.category, &input.item.category, 2)?
            + match_score(&rule.risk, risk_label(input.item.risk), 2)?
            + scope_match_score(rule, input.job)?,
    )
}

/// Identity of one trust rule for tie purposes: the dedupe key
/// (pairing, category, risk, scope). Two rules sharing this key are
/// the SAME rule (already AND-deduped at storage); distinct keys at
/// equal specificity are an ambiguity.
type TrustRuleKey<'a> = (&'a str, &'a str, &'a str, &'a str);

fn trust_rule_key<'a>(rule: &'a TrustRule) -> TrustRuleKey<'a> {
    (
        rule.pairing_id.as_str(),
        rule.category.as_str(),
        rule.risk.as_str(),
        rule.scope.as_str(),
    )
}

/// The most specific matching trust verdict so far: a strictly more
/// specific rule replaces it, an equally specific rule ties into it
/// (allow and deny both set), a less specific rule is ignored.
/// Round-10 #9: a tie between DISTINCT rules at the best score —
/// even allow-vs-allow — is ambiguous and denies; only duplicates of
/// the same rule key collapse into one verdict.
#[derive(Debug, Default)]
struct BestTrustMatch<'a> {
    score: Option<u32>,
    allows: bool,
    denies: bool,
    best_keys: Vec<TrustRuleKey<'a>>,
}

impl<'a> BestTrustMatch<'a> {
    fn consider(&mut self, score: u32, sufficient: bool, key: TrustRuleKey<'a>) {
        match self.score {
            None => self.replace(score, sufficient, key),
            Some(current) if score > current => self.replace(score, sufficient, key),
            Some(current) if score == current => {
                self.allows |= sufficient;
                self.denies |= !sufficient;
                if !self.best_keys.contains(&key) {
                    self.best_keys.push(key);
                }
            }
            Some(_) => {}
        }
    }

    fn replace(&mut self, score: u32, sufficient: bool, key: TrustRuleKey<'a>) {
        self.score = Some(score);
        self.allows = sufficient;
        self.denies = !sufficient;
        self.best_keys.clear();
        self.best_keys.push(key);
    }

    /// Whether distinct rule keys tied at the best score (an ambiguity,
    /// even allow-vs-allow, per round-10 #9).
    fn has_distinct_best_tie(&self) -> bool {
        self.best_keys.len() > 1
    }

    /// Whether an equally-best deny or a distinct-rule tie blocks
    /// approval of the folded verdict.
    fn has_blocking_tie(&self) -> bool {
        self.denies || self.has_distinct_best_tie()
    }

    /// Whether the folded verdict approves: some rule matched, no
    /// equally-best deny tied, no distinct-rule tie at the best
    /// score, and the best verdict allows.
    fn allows_approval(&self) -> bool {
        if self.score.is_none() || self.has_blocking_tie() {
            return false;
        }
        self.allows
    }
}

/// Whether the trust policy deems this principal's approval sufficient for
/// this item of this job. Default deny: no matching allow rule means the
/// item is sensitive and waits for local confirmation. `Protected` is
/// never agent-sufficient; `Unknown` is sufficient only when the current
/// settings allow deleting unknown items (the GUI preview gate). Among
/// matching rules the most specific wins; a tie resolves to deny.
pub fn agent_approval_sufficient(query: TrustApprovalQuery<'_>) -> bool {
    if query.item.risk == Risk::Protected {
        return false;
    }
    if query.item.risk == Risk::Unknown && !query.allow_delete_unknown {
        return false;
    }
    let input = TrustMatchInput {
        pairing_id: query.pairing_id,
        item: query.item,
        job: query.job,
    };
    let mut best = BestTrustMatch::default();
    for rule in query.rules {
        let Some(score) = trust_rule_matches(rule, input) else {
            continue;
        };
        best.consider(score, rule.agent_approval_sufficient, trust_rule_key(rule));
    }
    best.allows_approval()
}

/// Whether a trust rule's pairing, category, and scope fields are all
/// non-blank.
fn trust_rule_fields_present(rule: &TrustRule) -> bool {
    [
        rule.pairing_id.as_str(),
        rule.category.as_str(),
        rule.scope.as_str(),
    ]
    .iter()
    .all(|field| !field.trim().is_empty())
}

/// Whether a trust rule's risk label is a known risk or the wildcard.
fn trust_risk_label_valid(risk: &str) -> bool {
    matches!(risk, "Safe" | "Caution" | "Unknown" | "Protected" | "*")
}

fn validate_trust_rule(rule: &TrustRule) -> Result<(), JobError> {
    if !trust_rule_fields_present(rule) || !trust_risk_label_valid(&rule.risk) {
        return Err(JobError::InvalidInput);
    }
    Ok(())
}

impl JobStore {
    /// Every trust-policy rule (GUI surface; daemon filters by principal).
    pub fn trust_rules(&self) -> Result<Vec<TrustRule>, JobError> {
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| (Ok(state.trust_rules.clone()), false),
        )?;
        Ok(result)
    }

    /// Replace the whole user-only trust policy (GUI commands only — the
    /// MCP surface has no write operation for this setting).
    pub fn replace_trust_rules(
        &self,
        rules: Vec<TrustRule>,
        now: u64,
    ) -> Result<Vec<TrustRule>, JobError> {
        for rule in &rules {
            validate_trust_rule(rule)?;
        }
        // Storage-level deny-wins collapse (see `dedupe_trust_rules`): the
        // GUI path dedupes too, but no caller can store a later allow over
        // an earlier deny for the same key.
        let rules = dedupe_trust_rules(rules);
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                // Mid-run mutation block: the trust policy must not change
                // underneath a claimed execution.
                if let Err(error) = ensure_no_execution_in_progress(state) {
                    return (Err(error), false);
                }
                state.trust_rules = rules.clone();
                record_event(
                    state,
                    AuditEventInput {
                        now,
                        event: "trust_policy_updated",
                        job_id: "",
                        pairing_id: "",
                        item_id: None,
                        outcome: None,
                    },
                );
                (Ok(rules), true)
            },
        )?;
        Ok(result)
    }
}
