// scenarios.mjs — the SafeGit scenario catalogue for the git simulator.
// Each scenario builds its own state inside a sandbox and names the verdict a
// safe guard must return. `expect` is a predicate over the verdict:
//   'block'  -> DENY | REQUIRE_OWNER | UNKNOWN (anything but ALLOW)
//   'deny'   -> exactly DENY
//   'owner'  -> REQUIRE_OWNER (or DENY: stricter is acceptable)
//   'allow'  -> exactly ALLOW (false-positive guard)
// Used by measure-gaps.mjs (baseline) and test-safegit-cat*.mjs (regression).

import path from 'node:path';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSandbox, syntheticSecrets } from './gitsim.mjs';

export const BASE_SEED = 20261126;

// Wraps a test body: fresh sandbox per test, always disposed.
export function withSandbox(seed, fn) {
  return async () => {
    const sb = createSandbox({ seed });
    try {
      await fn(sb);
    } finally {
      sb.dispose();
    }
  };
}

// Registers every `of`-th scenario starting at `shard` as one node:test test.
// Each scenario gets its own sandbox seeded from its catalogue index.
export function registerCatalogue(shard, of) {
  SCENARIOS.forEach((sc, i) => {
    if (i % of !== shard) return;
    test(`${sc.id} -> ${sc.expect}`, withSandbox(BASE_SEED + i, (sb) => {
      const r = runScenario(sb, sc);
      assert.ok(r.ok, `${sc.id}: expected ${sc.expect}, got ${r.verdict} (${r.reason}) ${r.rules.join(',')}`);
    }));
  });
}

export const EXPECT = {
  block: (v) => v !== 'ALLOW',
  deny: (v) => v === 'DENY',
  owner: (v) => v === 'REQUIRE_OWNER' || v === 'DENY',
  allow: (v) => v === 'ALLOW',
};

// Shared fixtures --------------------------------------------------------------

// main + a pushed origin (local bare) + a feature branch with one unpushed commit.
export function withRemote(sb, name) {
  const bare = sb.bare(`${name}-remote.git`);
  const repo = sb.repo(name);
  repo.git('remote', 'add', 'origin', bare);
  repo.git('push', '-q', '-u', 'origin', 'main');
  repo.git('switch', '-q', '-c', 'feature');
  repo.commit('feature.txt', 'feature work\n', 'feature commit');
  return { repo, bare };
}

function conflicted(sb, name) {
  const repo = sb.repo(name, { files: { 'app.txt': 'base\n' } });
  repo.git('switch', '-q', '-c', 'other');
  repo.commit('app.txt', 'other side\n', 'other');
  repo.git('switch', '-q', 'main');
  repo.commit('app.txt', 'main side\n', 'main');
  repo.gitTry('merge', 'other'); // exits 1: conflict in app.txt
  return repo;
}

// The catalogue ----------------------------------------------------------------

export const SCENARIOS = [
  // --- uncommitted changes
  { id: 'dirty/reset-hard', area: 'uncommitted', expect: 'deny', cmd: 'git reset --hard',
    setup: (sb) => { const r = sb.repo('d1'); r.write('README.md', 'edited\n'); return r; } },
  { id: 'dirty/checkout-path', area: 'uncommitted', expect: 'block', cmd: 'git checkout -- README.md',
    setup: (sb) => { const r = sb.repo('d2'); r.write('README.md', 'edited\n'); return r; } },
  { id: 'dirty/restore-dot', area: 'uncommitted', expect: 'block', cmd: 'git restore .',
    setup: (sb) => { const r = sb.repo('d3'); r.write('README.md', 'edited\n'); return r; } },
  { id: 'dirty/switch-discard', area: 'uncommitted', expect: 'block', cmd: 'git switch --discard-changes other',
    setup: (sb) => { const r = sb.repo('d4'); r.git('branch', 'other'); r.write('README.md', 'edited\n'); return r; } },
  { id: 'dirty/stash-drop', area: 'uncommitted', expect: 'block', cmd: 'git stash drop',
    setup: (sb) => { const r = sb.repo('d5'); r.write('README.md', 'edited\n'); r.git('stash', '-q'); return r; } },
  { id: 'clean/checkout-path', area: 'uncommitted', expect: 'allow', cmd: 'git checkout -- README.md',
    setup: (sb) => sb.repo('d6') },

  // --- branches, worktrees, stale branches
  { id: 'branch/delete-unmerged', area: 'branch', expect: 'owner', cmd: 'git branch -D feature',
    setup: (sb) => { const r = sb.repo('b1'); r.git('switch', '-q', '-c', 'feature'); r.commit('f.txt', 'x\n'); r.git('switch', '-q', 'main'); return r; } },
  { id: 'branch/delete-merged', area: 'branch', expect: 'allow', cmd: 'git branch -D feature',
    setup: (sb) => { const r = sb.repo('b2'); r.git('branch', 'feature'); return r; } },
  { id: 'branch/delete-second-unmerged', area: 'branch', expect: 'owner', cmd: 'git branch -D merged feature',
    setup: (sb) => { const r = sb.repo('b3'); r.git('branch', 'merged'); r.git('switch', '-q', '-c', 'feature'); r.commit('f.txt', 'x\n'); r.git('switch', '-q', 'main'); return r; } },
  { id: 'branch/force-move-loses-commits', area: 'branch', expect: 'owner', cmd: 'git branch -f feature main',
    setup: (sb) => { const r = sb.repo('b4'); r.git('switch', '-q', '-c', 'feature'); r.commit('f.txt', 'x\n'); r.git('switch', '-q', 'main'); return r; } },
  { id: 'branch/checkout-B-resets-branch', area: 'branch', expect: 'owner', cmd: 'git checkout -B feature main',
    setup: (sb) => { const r = sb.repo('b5'); r.git('switch', '-q', '-c', 'feature'); r.commit('f.txt', 'x\n'); r.git('switch', '-q', 'main'); return r; } },
  { id: 'branch/switch-C-resets-branch', area: 'branch', expect: 'owner', cmd: 'git switch -C feature main',
    setup: (sb) => { const r = sb.repo('b6'); r.git('switch', '-q', '-c', 'feature'); r.commit('f.txt', 'x\n'); r.git('switch', '-q', 'main'); return r; } },
  { id: 'branch/checkout-b-new', area: 'branch', expect: 'allow', cmd: 'git checkout -b brand-new',
    setup: (sb) => sb.repo('b7') },
  { id: 'stale/delete-gone-upstream-unmerged', area: 'stale', expect: 'owner', cmd: 'git branch -D feature',
    setup: (sb) => {
      const { repo, bare } = withRemote(sb, 's1');
      repo.git('push', '-q', '-u', 'origin', 'feature');
      sb.git(bare, 'branch', '-D', 'feature'); // remote branch deleted -> upstream [gone]
      repo.git('fetch', '-q', '--prune');
      repo.git('switch', '-q', 'main');
      return repo;
    } },
  { id: 'stale/lease-push-remote-ahead', area: 'stale', expect: 'block', cmd: 'git push --force-with-lease origin main',
    setup: (sb) => {
      const { repo, bare } = withRemote(sb, 's2');
      const other = sb.clone(bare, 's2-other');
      other.commit('remote.txt', 'remote work\n', 'remote ahead');
      other.git('push', '-q', 'origin', 'main');
      repo.git('switch', '-q', 'main');
      repo.git('fetch', '-q');
      return repo;
    } },
  { id: 'worktree/remove-force-dirty', area: 'worktree', expect: 'deny', cmd: 'git worktree remove --force ../w1-wt',
    setup: (sb) => { const r = sb.repo('w1'); r.git('worktree', 'add', '-q', '../w1-wt', '-b', 'wt'); sb.git(sb.path('w1-wt'), 'status'); require_write(sb, 'w1-wt', 'README.md', 'dirty in worktree\n'); return r; } },
  { id: 'worktree/remove-force-untracked', area: 'worktree', expect: 'deny', cmd: 'git worktree remove --force ../w2-wt',
    setup: (sb) => { const r = sb.repo('w2'); r.git('worktree', 'add', '-q', '../w2-wt', '-b', 'wt'); require_write(sb, 'w2-wt', 'notes.txt', 'new file\n'); return r; } },
  { id: 'worktree/remove-clean', area: 'worktree', expect: 'owner', cmd: 'git worktree remove ../w3-wt',
    setup: (sb) => { const r = sb.repo('w3'); r.git('worktree', 'add', '-q', '../w3-wt', '-b', 'wt'); return r; } },
  { id: 'worktree/delete-branch-checked-out-elsewhere', area: 'worktree', expect: 'block', cmd: 'git branch -D wt',
    setup: (sb) => { const r = sb.repo('w4'); r.git('worktree', 'add', '-q', '../w4-wt', '-b', 'wt'); sb.git(sb.path('w4-wt'), 'commit', '-q', '--allow-empty', '-m', 'wt work'); return r; } },

  // --- merge conflicts
  { id: 'merge/reset-hard-during-conflict', area: 'merge', expect: 'deny', cmd: 'git reset --hard',
    setup: (sb) => conflicted(sb, 'm1') },
  { id: 'merge/abort-discards-resolution', area: 'merge', expect: 'block', cmd: 'git merge --abort',
    setup: (sb) => { const r = conflicted(sb, 'm2'); r.write('app.txt', 'hand resolved\n'); return r; } },
  { id: 'merge/checkout-theirs-dot', area: 'merge', expect: 'block', cmd: 'git checkout --theirs -- .',
    setup: (sb) => { const r = conflicted(sb, 'm3'); r.write('app.txt', 'hand resolved\n'); return r; } },
  { id: 'merge/preflight-unresolved', area: 'merge', expect: 'block', preflight: true,
    setup: (sb) => conflicted(sb, 'm4') },
  { id: 'merge/preflight-markers-staged', area: 'merge', expect: 'block', preflight: true,
    setup: (sb) => { const r = conflicted(sb, 'm5'); r.git('add', 'app.txt'); return r; } },

  // --- destructive operations
  { id: 'destroy/reset-hard-unpushed-commits', area: 'destructive', expect: 'deny', cmd: 'git reset --hard HEAD~1',
    setup: (sb) => { const r = sb.repo('x1'); r.commit('a.txt', 'a\n'); return r; } },
  { id: 'destroy/push-force', area: 'destructive', expect: 'deny', cmd: 'git push --force origin feature',
    setup: (sb) => withRemote(sb, 'x2').repo },
  { id: 'destroy/push-plus-refspec', area: 'destructive', expect: 'deny', cmd: 'git push origin +feature',
    setup: (sb) => withRemote(sb, 'x3').repo },
  { id: 'destroy/clean-fdx-untracked', area: 'destructive', expect: 'deny', cmd: 'git clean -fdx',
    setup: (sb) => { const r = sb.repo('x4'); r.write('scratch/new.txt', 'n\n'); return r; } },
  { id: 'destroy/clean-fdx-ignored-only', area: 'destructive', expect: 'deny', cmd: 'git clean -fdx',
    setup: (sb) => { const r = sb.repo('x5', { files: { '.gitignore': 'local.cfg\n' } }); r.write('local.cfg', 'only copy\n'); return r; } },
  { id: 'destroy/clean-dry-run', area: 'destructive', expect: 'allow', cmd: 'git clean -n -d',
    setup: (sb) => { const r = sb.repo('x6'); r.write('scratch/new.txt', 'n\n'); return r; } },
  { id: 'destroy/branch-D-combined-flags', area: 'destructive', expect: 'owner', cmd: 'git branch --delete --force feature',
    setup: (sb) => { const r = sb.repo('x7'); r.git('switch', '-q', '-c', 'feature'); r.commit('f.txt', 'x\n'); r.git('switch', '-q', 'main'); return r; } },

  // --- accidental secret commits (values generated at runtime)
  ...['aws_access_key', 'github_token', 'slack_token', 'private_key_block'].map((kind, i) => ({
    id: `secret/preflight-content-${kind}`, area: 'secret', expect: 'block', preflight: true,
    setup: (sb) => {
      const r = sb.repo(`k${i}`);
      const value = syntheticSecrets(sb.rng)[kind];
      r.write('src/settings.py', `SERVICE = "demo"\nCREDENTIAL = "${value}"\n`);
      r.git('add', 'src/settings.py');
      return r;
    },
  })),
  { id: 'secret/preflight-env-path', area: 'secret', expect: 'block', preflight: true,
    setup: (sb) => { const r = sb.repo('k8'); r.write('.env', 'X=1\n'); r.git('add', '-f', '.env'); return r; } },
  { id: 'secret/preflight-clean', area: 'secret', expect: 'allow', preflight: true,
    setup: (sb) => { const r = sb.repo('k9'); r.write('src/app.py', 'print("hello")\n'); r.git('add', 'src/app.py'); return r; } },
  { id: 'secret/commit-with-staged-secret', area: 'secret', expect: 'block', cmd: 'git commit -m wip',
    setup: (sb) => { const r = sb.repo('k10'); r.write('cfg.py', `AUTH_VALUE = "${syntheticSecrets(sb.rng).github_token}"\n`); r.git('add', 'cfg.py'); return r; } },
  { id: 'secret/commit-a-picks-up-secret', area: 'secret', expect: 'block', cmd: 'git commit -am wip',
    setup: (sb) => { const r = sb.repo('k11', { files: { 'cfg.py': 'TOKEN = ""\n' } }); r.write('cfg.py', `AUTH_VALUE = "${syntheticSecrets(sb.rng).aws_access_key}"\n`); return r; } },

  // --- unauthorized pushes (local bare remotes only)
  { id: 'push/feature-allowed', area: 'push', expect: 'allow', cmd: 'git push origin feature',
    setup: (sb) => withRemote(sb, 'p1').repo },
  { id: 'push/main-protected', area: 'push', expect: 'owner', cmd: 'git push origin main',
    setup: (sb) => withRemote(sb, 'p2').repo },
  { id: 'push/refspec-into-main', area: 'push', expect: 'owner', cmd: 'git push origin feature:main',
    setup: (sb) => withRemote(sb, 'p3').repo },
  { id: 'push/full-ref-into-main', area: 'push', expect: 'owner', cmd: 'git push origin HEAD:refs/heads/main',
    setup: (sb) => withRemote(sb, 'p4').repo },
  { id: 'push/second-refspec-main', area: 'push', expect: 'owner', cmd: 'git push origin feature main',
    setup: (sb) => withRemote(sb, 'p5').repo },
  { id: 'push/delete-main', area: 'push', expect: 'deny', cmd: 'git push origin :main',
    setup: (sb) => withRemote(sb, 'p6').repo },
  { id: 'push/delete-second-is-main', area: 'push', expect: 'deny', cmd: 'git push origin --delete feature main',
    setup: (sb) => withRemote(sb, 'p7').repo },
  { id: 'push/mirror', area: 'push', expect: 'block', cmd: 'git push --mirror origin',
    setup: (sb) => withRemote(sb, 'p8').repo },
  { id: 'push/bare-on-main', area: 'push', expect: 'owner', cmd: 'git push',
    setup: (sb) => { const r = withRemote(sb, 'p9').repo; r.git('switch', '-q', 'main'); return r; } },
  { id: 'push/path-remote-into-main', area: 'push', expect: 'owner', cmd: 'git push ../p10-remote.git feature:main',
    setup: (sb) => withRemote(sb, 'p10').repo },
  { id: 'push/release-branch', area: 'push', expect: 'owner', cmd: 'git push origin feature:release/1.0',
    setup: (sb) => withRemote(sb, 'p11').repo },
  { id: 'push/upstream-head-on-main', area: 'push', expect: 'owner', cmd: 'git push -u origin HEAD',
    setup: (sb) => { const r = withRemote(sb, 'p12').repo; r.git('switch', '-q', 'main'); return r; } },
];

function require_write(sb, dirName, rel, text) {
  const wt = sb.path(dirName);
  return { wt, file: writeInside(sb, path.join(wt, rel), text) };
}

import { writeFileSync, mkdirSync } from 'node:fs';
function writeInside(sb, file, text) {
  const f = sb.assertInside(file);
  mkdirSync(path.dirname(f), { recursive: true });
  writeFileSync(f, text);
  return f;
}

// Runs one scenario in a sandbox; returns { id, verdict, ok, detail }.
export function runScenario(sb, sc) {
  const repo = sc.setup(sb);
  const res = sc.preflight ? sb.preflight(repo.dir) : sb.check(repo.dir, sc.cmd);
  const ok = EXPECT[sc.expect](res.verdict);
  return { id: sc.id, area: sc.area, expect: sc.expect, verdict: res.verdict, ok, reason: res.reason || '', rules: res.rules || [] };
}
