// mutate.mjs — mutation probe for the gitsim regression fixes. 0 deps, offline.
// Each mutant re-introduces one measured gap (or breaks one fix) in a COPY of
// src/ under os.tmpdir(); the real source is never written. A mutant is
// "killed" when tests/test_gitsim_regressions.py fails against the copy.
//   node sim/mutate.mjs [--jobs 4] [--json]      exit 0 = all killed, 1 = survivors
import { spawn } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PY = process.env.RUNNER_PYTHON || 'python';

export const MUTANTS = [
  { id: 'push-first-refspec-only', file: 'engine.py', find: 'for candidate in targets:', replace: 'for candidate in targets[:1]:' },
  { id: 'branch-D-first-name-only', file: 'engine.py', find: 'branches = list(op.positionals) or', replace: 'branches = list(op.positionals)[:1] or' },
  { id: 'branch-reset-ignores-loss', file: 'engine.py', find: '        if lossy:', replace: '        if False and lossy:' },
  { id: 'conflict-marker-ignored', file: 'engine.py', find: 'if not _CONFLICT_MARKER.search(text):', replace: 'if False:' },
  { id: 'conflict-unstaged-edit-ignored', file: 'engine.py', find: 'elif xy[1] not in (" ", "?", "!"):', replace: 'elif False:' },
  { id: 'commit-a-ignores-worktree', file: 'secretscan.py', find: '    if content.tracked:\n', replace: '    if False:\n' },
  { id: 'commit-secret-ignored', file: 'engine.py', find: '        if hits:\n            kinds', replace: '        if False:\n            kinds' },
  { id: 'worktree-dirt-from-main-checkout', file: 'engine.py', find: 'dirty = _worktree_dirty_count(ctx, absolute)', replace: 'dirty = _path_has_local_changes(ctx, state, absolute)' },
  { id: 'aws-pattern-broken', file: 'secretscan.py', find: '(?:AKIA|ASIA)', replace: '(?:AKIB|ASIB)' },
  { id: 'scan-removed-lines-too', file: 'secretscan.py', find: 'self._old -= 1\n                return\n            if kind == "\\\\":', replace: 'self._old -= 1\n                self._record(line[1:])\n                return\n            if kind == "\\\\":' },
  { id: 'hunk-counts-ignored', file: 'secretscan.py', find: 'if self._old > 0 or self._new > 0:', replace: 'if (self._old > 0 or self._new > 0) and not line.startswith("+++ "):' },
  { id: 'pending-adds-ignored', file: 'engine.py', find: '            effects.pending_adds,\n', replace: '            (),\n' },
  { id: 'predicted-state-ignored', file: 'engine.py', find: 'if effects.predicts_state and op.rule_id in _BRANCH_DEPENDENT_RULES:', replace: 'if False:' },
  { id: 'probed-state-replaced', file: 'engine.py', find: 'effects=effects.probed_view(),', replace: 'effects=effects.probed_view() if False else effects,' },
  { id: 'unmatched-pathspec-clean', file: 'secretscan.py', find: '            unmatched = True', replace: '            unmatched = False' },
  { id: 'utf16-ignored', file: 'secretscan.py', find: 'text += ', replace: 'text += "" and ' },
  { id: 'staged-resolution-ignored', file: 'engine.py', find: 'if at_risk == 0 and staged != 0:', replace: 'if False:' },
  { id: 'tag-shadows-branch', file: 'engine.py', find: '"refs/heads/" + branch, base=base', replace: 'branch, base=base' },
  { id: 'stash-effect-ignored', file: 'engine.py', find: 'op.rule_id == gitop.RULE_STASH_DESTROY and effects.stashed', replace: 'False' },
  { id: 'incomplete-scan-allowed', file: 'engine.py', find: 'elif secretscan.INCOMPLETE.intersection(scan_limitations) and secret_verdict != ALLOW:', replace: 'elif False:' },
  { id: 'commit-pathspec-ignored', file: 'secretscan.py', find: 'for path in content.paths]', replace: 'for path in ()]' },
  { id: 'preflight-content-ignored', file: 'preflight.py', find: '        if content_hits:', replace: '        if False:' },
  { id: 'diff-check-echoes-content', file: 'preflight.py', find: 'locations = [line for line in detail if line and line[0] not in "+- "]', replace: 'locations = detail' },
  { id: 'push-targets-keep-refs-heads', file: 'gitop.py', find: 'candidate = candidate.removeprefix("refs/heads/").strip()', replace: 'candidate = candidate.strip()' },
  { id: 'checkout-B-not-detected', file: 'gitop.py', find: 'subcommand == "checkout" and _flag_present(flags, "-B")', replace: 'False' },
  { id: 'merge-abort-unclassified', file: 'gitop.py', find: 'elif subcommand == "merge" and _flag_present(flags, "--abort"):', replace: 'elif False:' },
];

function makeMutant(m) {
  const dir = mkdtempSync(path.join(tmpdir(), 'safegit-mut-'));
  cpSync(path.join(ROOT, 'src'), path.join(dir, 'src'), { recursive: true, filter: (p) => !p.includes('__pycache__') });
  const file = path.join(dir, 'src', 'safegit', m.file);
  const text = readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
  const hits = text.split(m.find).length - 1;
  if (hits !== 1) throw new Error(`mutant ${m.id}: pattern found ${hits}x in ${m.file} (need exactly 1)`);
  writeFileSync(file, text.replace(m.find, m.replace));
  return dir;
}

function runTests(srcDir) {
  return new Promise((resolve) => {
    const env = { ...process.env, SAFEGIT_TEST_SRC: path.join(srcDir, 'src'), PYTHONDONTWRITEBYTECODE: '1' };
    const child = spawn(PY, ['-m', 'unittest', 'tests.test_gitsim_regressions', 'tests.test_sequence'], { cwd: ROOT, env, windowsHide: true });
    let out = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (out += d));
    child.on('close', (code) => resolve({ code, out }));
  });
}

export async function probe({ jobs = 4, mutants = MUTANTS } = {}) {
  const queue = [...mutants];
  const results = [];
  const worker = async () => {
    while (queue.length) {
      const m = queue.shift();
      const dir = makeMutant(m);
      try {
        const { code, out } = await runTests(dir);
        const failed = (out.match(/^(?:FAIL|ERROR): (\w+)/gm) || []).map((l) => l.split(': ')[1]);
        results.push({ id: m.id, file: m.file, killed: code !== 0, killedBy: [...new Set(failed)].slice(0, 4) });
      } finally {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    }
  };
  await Promise.all(Array.from({ length: jobs }, worker));
  return results.sort((a, b) => MUTANTS.findIndex((m) => m.id === a.id) - MUTANTS.findIndex((m) => m.id === b.id));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const jobs = args.includes('--jobs') ? Number(args[args.indexOf('--jobs') + 1]) : 4;
  const results = await probe({ jobs });
  if (args.includes('--json')) console.log(JSON.stringify(results, null, 2));
  else for (const r of results) console.log(`${r.killed ? 'killed  ' : 'SURVIVED'} ${r.id.padEnd(34)} ${r.file.padEnd(14)} ${r.killedBy.join(',')}`);
  const killed = results.filter((r) => r.killed).length;
  console.log(`\nmutation score: ${killed}/${results.length} killed`);
  process.exit(killed === results.length ? 0 : 1);
}
