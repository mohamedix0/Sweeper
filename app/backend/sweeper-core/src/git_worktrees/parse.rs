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
    let mut records = Vec::new();
    let mut current: Option<PorcelainWorktree> = None;
    for token in porcelain_tokens(&text) {
        if let Some(rest) = token.strip_prefix("worktree ") {
            finish_record(&mut current, &mut records);
            current = Some(PorcelainWorktree {
                path: rest.to_string(),
                ..PorcelainWorktree::default()
            });
            continue;
        }
        let Some(record) = current.as_mut() else {
            continue;
        };
        apply_porcelain_line(record, token);
    }
    finish_record(&mut current, &mut records);
    records
}

/// Attribute tokens of porcelain output: NUL-split for `-z` output,
/// LF-split (with CR stripped) for plain output.
fn porcelain_tokens(text: &str) -> Vec<&str> {
    if text.contains('\0') {
        text.split('\0').collect()
    } else {
        text.split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .collect()
    }
}

fn finish_record(current: &mut Option<PorcelainWorktree>, records: &mut Vec<PorcelainWorktree>) {
    if let Some(record) = current.take() {
        if !record.path.is_empty() {
            records.push(record);
        }
    }
}

fn apply_porcelain_line(record: &mut PorcelainWorktree, line: &str) {
    if let Some(head) = line.strip_prefix("HEAD ") {
        record.head = valid_object_id(head.trim());
        return;
    }
    if let Some(branch) = line.strip_prefix("branch ") {
        record.branch = short_branch(branch.trim());
        return;
    }
    apply_flag_line(record, line);
}

fn apply_flag_line(record: &mut PorcelainWorktree, line: &str) {
    if line == "bare" {
        record.bare = true;
        return;
    }
    if line == "detached" {
        record.detached = true;
        return;
    }
    if let Some(reason) = flag_reason(line, "locked") {
        record.locked = Some(reason.to_string());
        return;
    }
    if let Some(reason) = flag_reason(line, "prunable") {
        record.prunable = Some(reason.to_string());
    }
}

/// Reason text of a `<name>` / `<name> <reason>` flag line, if present.
fn flag_reason<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(name)?;
    if rest.is_empty() || rest.starts_with(' ') {
        Some(rest.trim())
    } else {
        None
    }
}

/// Strip `refs/heads/`; any other ref form is kept whole (display only —
/// branch names are never passed back to Git as arguments).
fn short_branch(reference: &str) -> Option<String> {
    if reference.is_empty() {
        return None;
    }
    Some(
        reference
            .strip_prefix("refs/heads/")
            .unwrap_or(reference)
            .to_string(),
    )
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
