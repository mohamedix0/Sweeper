import type { WorktreeDiscovery } from '../client';
import { err } from './helpers';
import type { MockCtx } from './types';

// Mock read-only Git worktree discovery (#196): fixture records only.
// The real backend spawns hardened Git plumbing; the mock never touches
// a filesystem and exists so GUI tests render without a Tauri runtime.
const FIXTURE_DISCOVERY: WorktreeDiscovery = {
  worktrees: [
    {
      repositoryPath: 'D:\\sandbox\\roots\\sample',
      worktreePath: 'D:\\sandbox\\roots\\sample',
      branch: 'main',
      classification: 'main',
      reasonCodes: ['main_worktree'],
      sizeBytes: '4096',
      prunableResidueBytes: '0',
      sizeComplete: true,
      prunableResidueComplete: true,
    },
    {
      repositoryPath: 'D:\\sandbox\\roots\\sample',
      worktreePath: 'D:\\sandbox\\linked\\sample-fix',
      branch: 'fix-login',
      classification: 'safeMerged',
      reasonCodes: ['branch_merged_into_default'],
      sizeBytes: '1234',
      prunableResidueBytes: '0',
      sizeComplete: true,
      prunableResidueComplete: true,
    },
    {
      repositoryPath: 'D:\\sandbox\\roots\\sample',
      worktreePath: 'D:\\sandbox\\linked\\sample-gone',
      branch: 'old-feature',
      classification: 'prunable',
      reasonCodes: ['worktree_missing'],
      sizeBytes: '0',
      prunableResidueBytes: '512',
      sizeComplete: true,
      prunableResidueComplete: true,
    },
  ],
  warnings: [],
};

function isProtectedMockRoot(normalized: string, lower: string): boolean {
  if (/^[A-Za-z]:\\?$/.test(normalized)) return true;
  if (lower === 'c:\\windows') return true;
  if (lower.endsWith('\\windows')) return true;
  return lower.includes('\\.git');
}

function validateMockWorktreeRoot(path: string) {
  const trimmed = path.trim();
  if (!trimmed) err({ code: 'invalidInput', reason: 'path is required' });
  const normalized = trimmed.replace(/\//g, '\\');
  if (isProtectedMockRoot(normalized, normalized.toLowerCase())) {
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
