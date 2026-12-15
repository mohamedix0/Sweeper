//! Pure parsers for Git plumbing output. Parsing Git's output is a
//! trust boundary too: malformed or hostile output yields `None`/empty
//! results (which classify `Uncertain`), never a guessed classification
//! and never a panic.

/// One `git worktree list --porcelain` record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PorcelainWorktree {
    /// Checked-out worktree path (as reported by Git).
    pub path: String,
    /// HEAD commit id when reported.
    pub head: Option<String>,
    /// Short branch name (`refs/heads/<name>` stripped) when attached.
    pub branch: Option<String>,
    /// True for a bare entry (`bare` porcelain line).
    pub bare: bool,
    /// True when HEAD is detached.
    pub detached: bool,
    /// Lock reason text when locked (`locked` / `locked <reason>`).
    pub locked: Option<String>,
    /// Prunable reason text when prunable (`prunable <reason>`).
    pub prunable: Option<String>,
}

/// Parse `worktree list --porcelain -z` output.
///
/// With `-z`, attributes are NUL-terminated tokens: splitting happens
/// ONLY at NUL boundaries, so a lock reason containing an embedded
/// newline (legal Git input) stays inside its one `locked` attribute
/// and can never manufacture a separate `prunable` attribute. The
/// worktree path is stored exactly as Git reports it (only the token
/// terminator is removed — trailing spaces/NBSP are path bytes).
/// Non-`-z` line output parses identically line by line.
pub fn parse_worktree_porcelain(bytes: &[u8]) -> Vec<PorcelainWorktree> {
    let text = String::from_utf8_lossy(bytes);
    // Attribute tokens: NUL-split for `-z` output, LF-split (with CR
    // stripped) for plain output; each raw token is then classified
    // into a typed porcelain token before it can touch a record.
    let raw_tokens: Vec<&str> = if text.contains('\0') {
        text.split('\0').collect()
    } else {
        text.split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .collect()
    };
    let mut records = Vec::new();
    let mut current: Option<PorcelainWorktree> = None;
    for token in raw_tokens.into_iter().map(classify_porcelain_token) {
        match token {
            PorcelainToken::WorktreePath(path) => {
                finish_record(&mut current, &mut records);
                current = Some(PorcelainWorktree {
                    path: path.to_string(),
                    ..PorcelainWorktree::default()
                });
            }
            other => {
                if let Some(record) = current.as_mut() {
                    apply_porcelain_token(record, other);
                }
            }
        }
    }
    finish_record(&mut current, &mut records);
    records
}

/// One classified porcelain attribute token. Payloads are the raw text
/// after the attribute prefix, exactly as reported by Git.
enum PorcelainToken<'a> {
    WorktreePath(&'a str),
    Head(&'a str),
    Branch(&'a str),
    Bare,
    Detached,
    Locked(&'a str),
    Prunable(&'a str),
    Other,
}

/// Classify one raw porcelain token into its typed attribute form.
fn classify_porcelain_token(token: &str) -> PorcelainToken<'_> {
    if let Some(path) = token.strip_prefix("worktree ") {
        return PorcelainToken::WorktreePath(path);
    }
    if let Some(head) = token.strip_prefix("HEAD ") {
        return PorcelainToken::Head(head);
    }
    if let Some(branch) = token.strip_prefix("branch ") {
        return PorcelainToken::Branch(branch);
    }
    match token {
        "bare" => return PorcelainToken::Bare,
        "detached" => return PorcelainToken::Detached,
        _ => {}
    }
    for flag in [PorcelainFlag::Locked, PorcelainFlag::Prunable] {
        if let Some(reason) = flag_reason(token, flag) {
            return flag.token(reason);
        }
    }
    PorcelainToken::Other
}

/// A reason-carrying porcelain flag attribute.
#[derive(Clone, Copy)]
enum PorcelainFlag {
    Locked,
    Prunable,
}

impl PorcelainFlag {
    fn prefix(self) -> &'static str {
        match self {
            PorcelainFlag::Locked => "locked",
            PorcelainFlag::Prunable => "prunable",
        }
    }

    fn token<'a>(self, reason: &'a str) -> PorcelainToken<'a> {
        match self {
            PorcelainFlag::Locked => PorcelainToken::Locked(reason),
            PorcelainFlag::Prunable => PorcelainToken::Prunable(reason),
        }
    }
}

fn finish_record(current: &mut Option<PorcelainWorktree>, records: &mut Vec<PorcelainWorktree>) {
    if let Some(record) = current.take() {
        if !record.path.is_empty() {
            records.push(record);
        }
    }
}

fn apply_porcelain_token(record: &mut PorcelainWorktree, token: PorcelainToken<'_>) {
    match token {
        // Object ids are validated before any argv use (see
        // `valid_object_id`); anything else is incomplete evidence.
        PorcelainToken::Head(head) => record.head = valid_object_id(head.trim()),
        // Strip `refs/heads/`; any other ref form is kept whole
        // (display only — branch names reach Git argv only after the
        // ref-format validation in upstream resolution, #214).
        PorcelainToken::Branch(reference) => {
            // Strip only CR/LF terminators: Git accepts and reports
            // branch names with trailing Unicode whitespace (e.g.
            // NBSP), and `trim()` would silently alter the name.
            let reference = reference.trim_end_matches(['\r', '\n']);
            record.branch = if reference.is_empty() {
                None
            } else {
                Some(
                    reference
                        .strip_prefix("refs/heads/")
                        .unwrap_or(reference)
                        .to_string(),
                )
            };
        }
        PorcelainToken::Bare => record.bare = true,
        PorcelainToken::Detached => record.detached = true,
        PorcelainToken::Locked(reason) => record.locked = Some(reason.to_string()),
        PorcelainToken::Prunable(reason) => record.prunable = Some(reason.to_string()),
        PorcelainToken::WorktreePath(_) | PorcelainToken::Other => {}
    }
}

/// Reason text of a `<flag>` / `<flag> <reason>` token, if present.
fn flag_reason(token: &str, flag: PorcelainFlag) -> Option<&str> {
    let rest = token.strip_prefix(flag.prefix())?;
    if rest.is_empty() || rest.starts_with(' ') {
        Some(rest.trim())
    } else {
        None
    }
}

/// Accept only plausible full object ids (40-hex SHA-1 or 64-hex
/// SHA-256). Anything else is untrusted garbage and must never reach a
/// Git argv — callers treat `None` as incomplete evidence.
pub fn valid_object_id(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let len_ok = trimmed.len() == 40 || trimmed.len() == 64;
    if len_ok && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Lines of a successful `rev-parse` run (no trailing empty entry).
pub fn output_lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(|l| l.trim().to_string())
        .collect()
}

/// Whether every `git cherry` line is patch-equivalent, with at least
/// one such line. Git marks a commit whose patch-id already exists
/// upstream with `-` (and a genuinely unique commit with `+`); mixed
/// or empty output is not patch equivalence.
pub fn cherry_all_equivalent(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    let mut any = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !line.starts_with('-') {
            return false;
        }
        any = true;
    }
    any
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_porcelain_z_records_with_lock_and_prunable() {
        let raw = "worktree /repos/main\0HEAD 9f1b022bec8d140b98bc86312332749f2f5a9c89\0branch refs/heads/main\0\0worktree /repos/linked\0HEAD 0626b08b707d3b596ad71c2dfe5a52bb2ff43737\0branch refs/heads/feat\0locked resizing\0\0worktree /repos/gone\0HEAD cb9427d8db539a0a1f36f7329e6086fdaab2029f\0branch refs/heads/m2\0prunable gitdir file points to non-existent location\0\0";
        let records = parse_worktree_porcelain(raw.as_bytes());
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].branch.as_deref(), Some("main"));
        assert_eq!(records[1].locked.as_deref(), Some("resizing"));
        assert_eq!(
            records[2].prunable.as_deref(),
            Some("gitdir file points to non-existent location")
        );
        assert_eq!(
            records[1].head.as_deref(),
            Some("0626b08b707d3b596ad71c2dfe5a52bb2ff43737")
        );
    }

    #[test]
    fn lock_reason_with_embedded_newline_is_not_a_prunable_attribute() {
        // Git 2.55 probe: -z porcelain is `locked maintenance\nprunable
        // injected\0` — the embedded newline+word stays inside the one
        // NUL-terminated locked attribute and must never manufacture a
        // prunable flag on the live, locked worktree.
        let raw = "worktree /repos/linked\0HEAD 0626b08b707d3b596ad71c2dfe5a52bb2ff43737\0branch refs/heads/feat\0locked maintenance\nprunable injected\0\0";
        let records = parse_worktree_porcelain(raw.as_bytes());
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].locked.as_deref(),
            Some("maintenance\nprunable injected")
        );
        assert_eq!(records[0].prunable, None);
    }

    #[test]
    fn worktree_path_preserves_trailing_space_and_nbsp() {
        let raw = "worktree /repos/trail \0HEAD 9f1b022bec8d140b98bc86312332749f2f5a9c89\0bare\0\0worktree /repos/nbsp\u{a0}\0HEAD 9f1b022bec8d140b98bc86312332749f2f5a9c89\0bare\0\0";
        let records = parse_worktree_porcelain(raw.as_bytes());
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].path, "/repos/trail ");
        assert_eq!(records[1].path, "/repos/nbsp\u{a0}");
    }

    #[test]
    fn branch_name_preserves_trailing_nbsp() {
        let raw = "worktree /repos/main\0HEAD 9f1b022bec8d140b98bc86312332749f2f5a9c89\0branch refs/heads/feat\u{a0}\0\0";
        let records = parse_worktree_porcelain(raw.as_bytes());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].branch.as_deref(), Some("feat\u{a0}"));
        // Plain (non -z) output: only the CR terminator is stripped.
        let plain = "worktree /repos/main\nHEAD 9f1b022bec8d140b98bc86312332749f2f5a9c89\nbranch refs/heads/feat\u{a0}\r\n";
        let records = parse_worktree_porcelain(plain.as_bytes());
        assert_eq!(records[0].branch.as_deref(), Some("feat\u{a0}"));
    }

    #[test]
    fn parses_plain_porcelain_lines_and_bare() {
        let raw = "worktree /bare.git\nHEAD 9f1b022bec8d140b98bc86312332749f2f5a9c89\nbare\n";
        let records = parse_worktree_porcelain(raw.as_bytes());
        assert_eq!(records.len(), 1);
        assert!(records[0].bare);
    }

    #[test]
    fn object_ids_are_validated_before_any_argv_use() {
        assert!(valid_object_id(&"a".repeat(40)).is_some());
        assert!(valid_object_id(&"A".repeat(64)).is_some());
        assert_eq!(valid_object_id("main"), None);
        assert_eq!(valid_object_id("--upload-pack=touch x"), None);
        assert_eq!(valid_object_id(&"g".repeat(40)), None);
    }

    #[test]
    fn cherry_requires_at_least_one_equivalent_and_no_unique() {
        // `git cherry`: `-` = patch already upstream, `+` = unique.
        assert!(cherry_all_equivalent(b"- abc\n- def\n"));
        assert!(!cherry_all_equivalent(b"- abc\n+ def\n"));
        assert!(!cherry_all_equivalent(b""));
        assert!(!cherry_all_equivalent(b"+ abc\n"));
    }
}
