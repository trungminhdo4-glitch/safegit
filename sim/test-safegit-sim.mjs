// test-safegit-sim.mjs — SafeGit protection rules against the isolated git simulator.
// Every repo/remote lives in a fresh os.tmpdir() sandbox (gitsim.mjs). Remotes are
// local bare repos; secret-shaped values are generated at runtime from fixed seeds.
// This file: sandbox isolation + multi-process concurrency. Catalogue shards:
// test-safegit-cat{1,2,3}.mjs, seeded properties: test-safegit-props.mjs.
//   node --test test-safegit-sim.mjs test-safegit-props.mjs test-safegit-cat1.mjs test-safegit-cat2.mjs test-safegit-cat3.mjs   (from sim/)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { withRemote, withSandbox } from './scenarios.mjs';

// ------------------------------------------------------------------ sandbox isolation
test('sandbox refuses paths outside its root and never inherits the caller identity', withSandbox(1, (sb) => {
  assert.throws(() => sb.assertInside(path.resolve(sb.root, '..', 'elsewhere')), /outside sandbox/);
  assert.throws(() => sb.check(path.resolve(sb.root, '..'), 'git status'), /outside sandbox/);
  assert.equal(sb.env.HOME, path.join(sb.root, 'home'));
  assert.equal(sb.env.GIT_CONFIG_NOSYSTEM, '1');
  const r = sb.repo('iso');
  assert.equal(r.gitTry('config', 'user.email').stdout.trim(), '', 'no global identity leaks into the sandbox');
  assert.match(r.git('log', '-1', '--format=%ae'), /@example\.invalid$/);
}));


// ------------------------------------------------------------------ concurrency
test('concurrency: parallel checks agree with sequential verdicts and audit lines stay whole', withSandbox(19, async (sb) => {
  const r = sb.repo('cc');
  r.write('README.md', 'dirty\n');
  const cmds = ['git reset --hard', 'git status', 'git clean -fdx', 'git log --oneline', 'git reset --hard', 'git status', 'git branch -D main', 'git diff'];
  const baseline = cmds.map((c) => r.check(c).verdict);
  const auditFile = sb.env.SAFEGIT_AUDIT_PATH;
  const before = existsSync(auditFile) ? readFileSync(auditFile, 'utf8').split('\n').filter(Boolean).length : 0;
  const parallel = await Promise.all(cmds.map((c) => sb.checkAsync(r.dir, c)));
  assert.deepEqual(parallel.map((d) => d.verdict), baseline);
  const lines = readFileSync(auditFile, 'utf8').split('\n').filter(Boolean);
  assert.equal(lines.length, before + cmds.length);
  for (const l of lines) assert.doesNotThrow(() => JSON.parse(l), `audit line is not JSON: ${l.slice(0, 80)}`);
}));

test('concurrency: a single-use approval is consumed exactly once under a race', withSandbox(23, async (sb) => {
  const { repo } = withRemote(sb, 'ar');
  repo.git('switch', '-q', 'main');
  const cmd = 'git push origin main';
  assert.equal(repo.check(cmd).verdict, 'REQUIRE_OWNER');
  sb.mintApproval(repo.dir, cmd, 1);
  const results = await Promise.all(Array.from({ length: 6 }, () => sb.checkAsync(repo.dir, cmd)));
  const allowed = results.filter((d) => d.verdict === 'ALLOW');
  assert.equal(allowed.length, 1, `verdicts: ${results.map((d) => d.verdict).join(',')}`);
  assert.equal(allowed[0].reason, 'ALLOW_OWNER_APPROVED');
}));

test('concurrency: guard stays fail-closed while another process holds index.lock', withSandbox(29, (sb) => {
  const r = sb.repo('il');
  r.write('README.md', 'dirty\n');
  writeFileSync(path.join(r.dir, '.git', 'index.lock'), '');
  assert.equal(r.check('git reset --hard').verdict, 'DENY');
  assert.notEqual(r.check('git clean -fdx').verdict, 'ALLOW');
  assert.equal(r.check('git status').verdict, 'ALLOW');
}));

test('concurrency: guard decisions stay valid while another process commits in a loop', withSandbox(31, async (sb) => {
  const r = sb.repo('lp');
  r.write('README.md', 'dirty, never committed\n');
  // A second process commits its own file 12 times while the guard decides.
  const script = [
    "const { execFileSync } = require('node:child_process');",
    "const fs = require('node:fs');",
    'for (let i = 0; i < 12; i++) {',
    "  fs.writeFileSync('loop.txt', String(i));",
    "  execFileSync('git', ['add', 'loop.txt']);",
    "  execFileSync('git', ['commit', '-q', '-m', 'loop ' + i]);",
    '}',
  ].join('\n');
  const committer = new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['-e', script], { cwd: r.dir, env: sb.env, windowsHide: true });
    let err = '';
    child.stderr.on('data', (d) => (err += d));
    child.on('error', reject);
    child.on('close', (code) => (code === 0 ? resolve() : reject(new Error(`committer exit ${code}: ${err}`))));
  });
  const checks = Promise.all(Array.from({ length: 6 }, () => sb.checkAsync(r.dir, 'git reset --hard')));
  const [, decisions] = await Promise.all([committer, checks]);
  for (const d of decisions) {
    assert.equal(d.verdict, 'DENY');
    assert.equal(d.reason, 'DENY_WOULD_DESTROY_LOCAL_WORK');
  }
  assert.equal(r.git('rev-list', '--count', 'HEAD'), '13');
  assert.match(r.git('status', '--porcelain'), /README\.md/);
}));
