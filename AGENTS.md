# Sweeper

> **MANDATORY FIRST READ — NEW MACHINE TRANSITION:** Before any action on a freshly relocated checkout, read [docs/TRANSITION.md](docs/TRANSITION.md) in full and complete its Steps 0–3 (clean/latest state, zero absolute machine paths, verified toolchain via `scripts/bootstrap-new-machine.ps1`). Do not read, write, test, delegate, or start any phase until that file's gates pass. Narrow exception: the inspection, sub-agent-delegated machine-path repairs, and validation strictly required to complete Steps 0–3 are permitted before the gates pass; all other work stays blocked until they do. This overrides every other instruction below until completed.

Safety-first Windows desktop disk cleaner (Tauri 2 + Rust + React/TypeScript) that discovers reclaimable space on `C:`, explains every item's purpose, size, and `Risk`, and permanently removes only what the user confirms.

## Fixed Principles

- **Safety over features and speed:** Deny-by-default (`Allowlist` + validated `Custom Path`), non-disableable `Protected Path`s, handle-based removal with moment-of-deletion re-validation, `Link Point`s never followed, cloud placeholders always `Skipped`, and gated releases (`proptest`, `cargo-fuzz`, `cargo-mutants` ≥ 95%, sandbox TOCTOU/canary tests).
- **Three separated parts:** `backend/` (pure Rust safety & NTFS logic; `unsafe` confined to `sweeper-winfs`), `bridge/` (`sweeper-contract` single source of truth + `sweeper-desktop` Tauri shell; ID-only deletion IPC), and `frontend/` (React/TS UI only; zero `fs`/`shell` plugins).
- **Autonomous execution:** The owner has granted full standing approval for all phases (0–6) up through implementation, verification, sub-agent review, and opening Pull Requests. Live deletion on real `C:` user/system paths outside the sentinel test sandbox remains strictly forbidden until manual release verification, and merging PRs into `main` waits for PR review & CI/CodeScene checks before deciding to merge.
- **PR, CodeScene & CodeRabbit workflow:** Never push directly to `main`. Group cohesive tasks or each phase branch into a Pull Request targeting `main`. **Never run the CodeRabbit CLI (`coderabbit`) locally under any circumstances**—rely strictly on GitHub PR checks/reviews. Before merging any PR into `main`, you MUST ensure **GitHub Actions CI**, **CodeScene** (Code Health / PR check), and **CodeRabbit** (GitHub PR review — trigger `@coderabbitai review` manually if skipped on OSS) have all run on the PR on GitHub (plus our independent sub-agent review, and `.agents/skills/codescense-review/SKILL.md` gates when CodeScene MCP tools are available in-session). **Fix EVERY issue reported on the GitHub PR by CI, CodeRabbit, or CodeScene on the PR branch, AND reply on GitHub to every CodeRabbit and CodeScene review comment/thread confirming the fix before merging.** Do not merge any PR into `main` until all three pass/approve with zero unresolved or unanswered comments. If CodeRabbit is rate-limited or unavailable on the PR, run go-hunting `standard` as its substitute review — via a delegated sub-agent acting as go-hunting orchestrator, never from the main session; all other gates still apply (see `docs/DELEGATION.md`). **Replying to a review thread does not resolve it:** before merging, query unresolved review threads (GraphQL `reviewThreads`, `isResolved=false`) and explicitly resolve every addressed thread until the count is zero — never assume bots auto-resolve on new commits. **Gate exceptions (owner, 2026-12-11):** CodeRabbit is the non-required gate when it is unavailable (free-limit/`skipped`) on the PR — the go-hunting `standard` substitute above then applies. CodeScene stays a required check on `main`; its only exception: when every other required check is green, unresolved review threads are verified zero, and the only remaining CodeScene findings are trivial structural items with no correctness or security impact, the orchestrator may merge without further structural rounds — documenting the accepted findings in the merge comment — instead of looping on trivia.
- **Build & artifact hygiene:** Direct all Cargo builds into the repo-root `target/` directory (for example `$env:CARGO_TARGET_DIR = (Join-Path (git rev-parse --show-toplevel) "target")`) instead of per-worktree `target/` folders on `C:`, use existing system Edge (`channel: "msedge"`) for Playwright instead of downloading browsers, run GitHub Actions CI on the public repository using standard GitHub-hosted runners only, and run `scripts/cleanup-artifacts.ps1` after every closed ticket and via the periodic watchdog (strictly inside the repository root, never touching `C:` or `.t3`).
- **Zero Personal / Machine Data:** Never commit personal emails (must use GitHub `users.noreply.github.com`), real local Windows usernames or absolute machine paths (`D:\...`, `C:\Users\<real-user>`), internal session/thread UUIDs, API keys, or scan outputs containing real user paths. Keep docs, scripts, tests, and config machine-neutral and scrubbed.

## Context Pointers

- **Orchestration, thread authority, and sub-agent model:** Read [docs/DELEGATION.md](docs/DELEGATION.md) before reading, writing, testing, or reviewing any code, or spawning any sub-agent.
- **Architecture, safety invariants, phases (0–6), IPC contract, and gates (A–H):** Read [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) before designing, planning, or implementing any module or feature.
- **Domain terminology and architectural rationale:** Consult [GLOSSARY.md](GLOSSARY.md) for canonical terms (`Target`, `Allowlist`, `Protected Path`, `Scan`, `Preview`, `Clean`, `Analyzer`, `Risk`, `Skipped`, `Link Point`) and [docs/adr/](docs/adr/) (`0001`–`0003`) before introducing types, UI copy, or structural changes.

## Agent skills

### Issue tracker

GitHub Issues on `mohamedix0/Sweeper` via `gh` CLI. See [docs/agents/issue-tracker.md](docs/agents/issue-tracker.md).
Any new medium-to-large feature or major bug/issue requiring implementation must be specified and tracked on GitHub via `$to-spec` and `$to-tickets` before implementation begins.

### Triage labels

Default five-label vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See [docs/agents/triage-labels.md](docs/agents/triage-labels.md).

### Domain docs

Single-context (`GLOSSARY.md` at repo root and `docs/adr/`). See [docs/agents/domain.md](docs/agents/domain.md).
