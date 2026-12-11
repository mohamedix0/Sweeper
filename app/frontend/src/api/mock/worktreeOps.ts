import type { WorktreeDiscovery } from '../client';
import { err } from './helpers';
import type { MockCtx } from './types';

// Mock read-only Git worktree discovery (#196): fixture records only.
// The real backend spawns hardened Git plumbing; the mock never touches
// a filesystem and exists so GUI tests render without a Tauri runtime.
const FIXTURE_DISCOVERY: WorktreeDiscovery = {
  worktrees: [
    {
      repositoryPath: 'D:\\dev\\repos\\app',
      worktreePath: 'D:\\dev\\repos\\app',
      branch: 'main',
      classification: 'main',
      reasonCodes: ['main_worktree'],
      sizeBytes: '4096',
      prunableResidueBytes: '0',
    },
    {
      repositoryPath: 'D:\\dev\\repos\\app',
      worktreePath: 'D:\\dev\\worktrees\\app-fix',
      branch: 'fix-login',
      classification: 'safeMerged',
      reasonCodes: ['branch_merged_into_default'],
      sizeBytes: '1234',
      prunableResidueBytes: '0',
    },
    {
      repositoryPath: 'D:\\dev\\repos\\app',
      worktreePath: 'D:\\dev\\worktrees\\app-gone',
      branch: 'old-feature',
      classification: 'prunable',
      reasonCodes: ['worktree_missing'],
      sizeBytes: '0',
      prunableResidueBytes: '512',
    },
  ],
  warnings: [],
};

function validateMockWorktreeRoot(path: string) {
  const trimmed = path.trim();
  if (!trimmed) err({ code: 'invalidInput', reason: 'path is required' });
  const normalized = trimmed.replace(/\//g, '\\');
  const driveRoot = /^[A-Za-z]:\\?$/.test(normalized);
  const lower = normalized.toLowerCase();
  const protectedPath =
    driveRoot ||
    lower === 'c:\\windows' ||
    lower.endsWith('\\windows') ||
    lower.includes('\\.git');
  if (protectedPath) {
    return {
      path: normalized,
      allowed: false,
      reason: 'worktree root is protected or a protected location',
    };
  }
  return { path: normalized, allowed: true, reason: 'ok' };
}

export function buildWorktreeApi(ctx: MockCtx) {
  return {
    async discoverGitWorktrees(): Promise<WorktreeDiscovery> {
      const roots = ctx.mutable.settingsState.gitWorktreeRoots ?? [];
      if (roots.length === 0) return { worktrees: [], warnings: [] };
      return {
        worktrees: FIXTURE_DISCOVERY.worktrees.map((w) => ({ ...w, reasonCodes: [...w.reasonCodes] })),
        warnings: [],
      };
    },
    async validateWorktreeRoot(path: string) {
      return validateMockWorktreeRoot(path);
    },
  };
}
