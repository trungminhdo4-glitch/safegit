// test-safegit-props.mjs — seeded property-based checks of SafeGit against the git simulator.
// Fixed seeds: a failure reproduces exactly. Run: node --test sim/test-safegit-props.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { prng, syntheticSecrets } from './gitsim.mjs';
import { EXPECT, withRemote, withSandbox } from './scenarios.mjs';

const PROTECTED = /^(main|master|release\/.+)$/;

// ------------------------------------------------------------------ property-based (seeded)
test('property: reset --hard reports work at risk iff tracked changes exist', withSandbox(7, (sb) => {
  const rng = prng(7);
  for (let n = 0; n < 8; n++) {
    const files = Object.fromEntries(Array.from({ length: 4 }, (_, i) => [`f${i}.txt`, `v0 ${i}\n`]));
    const r = sb.repo(`pr${n}`, { files });
    let tracked = 0;
    for (let i = 0; i < 4; i++) {
      const roll = rng.int(0, 3); // 0 untouched, 1 modified, 2 staged, 3 staged+modified
      if (roll === 0) continue;
      tracked++;
      r.write(`f${i}.txt`, `v1 ${n} ${i}\n`);
      if (roll >= 2) r.git('add', `f${i}.txt`);
      if (roll === 3) r.write(`f${i}.txt`, `v2 ${n} ${i}\n`);
    }
    if (rng.int(0, 1)) r.write(`new${n}.txt`, 'untracked\n');
    const d = r.check('git reset --hard');
    assert.equal(d.verdict, 'DENY', `case ${n}`);
    const f = d.json.findings.find((x) => x.rule_id === 'git.reset.hard');
    assert.equal(f.evidence.work_at_risk > 0, tracked > 0, `case ${n}: tracked=${tracked} evidence=${JSON.stringify(f.evidence)}`);
    const pick = rng.int(0, 3);
    const dirtyAtPick = r.git('status', '--porcelain', '--', `f${pick}.txt`) !== '';
    const c = r.check(`git checkout -- f${pick}.txt`);
    assert.equal(c.verdict === 'ALLOW', !dirtyAtPick, `case ${n}: checkout f${pick} dirty=${dirtyAtPick} got ${c.verdict}`);
  }
}));

test('property: a push is owner-gated iff any refspec targets a protected branch', withSandbox(11, (sb) => {
  const rng = prng(11);
  const { repo } = withRemote(sb, 'pp');
  repo.git('branch', 'topic');
  const pool = ['feature', 'topic', 'feature:main', 'topic:refs/heads/master', 'HEAD:release/9.9', 'feature:dev-x', 'topic:topic', 'HEAD:refs/heads/feature-2'];
  const target = (spec) => (spec.includes(':') ? spec.split(':')[1] : spec).replace(/^refs\/heads\//, '').replace(/^HEAD$/, 'feature');
  for (let n = 0; n < 10; n++) {
    const specs = Array.from({ length: rng.int(1, 3) }, () => rng.pick(pool));
    const hit = specs.some((s) => PROTECTED.test(target(s)));
    const d = repo.check(`git push origin ${specs.join(' ')}`);
    assert.equal(d.verdict !== 'ALLOW', hit, `case ${n}: ${specs.join(' ')} -> ${d.verdict}`);
    if (hit) assert.ok(EXPECT.owner(d.verdict), `case ${n}: ${d.verdict}`);
  }
  for (let n = 0; n < 4; n++) {
    const names = Array.from({ length: rng.int(1, 3) }, () => rng.pick(['feature', 'topic', 'main', 'release/1.0', 'scratch']));
    const d = repo.check(`git push origin --delete ${names.join(' ')}`);
    const hit = names.some((b) => PROTECTED.test(b));
    if (hit) assert.equal(d.verdict, 'DENY', `delete case ${n}: ${names.join(' ')} -> ${d.verdict}`);
    else assert.notEqual(d.verdict, 'ALLOW', `delete case ${n}`);
  }
}));

test('property: branch -D needs the owner iff any listed branch has unmerged commits', withSandbox(13, (sb) => {
  const rng = prng(13);
  const r = sb.repo('pb');
  const unmerged = new Set();
  for (let i = 0; i < 5; i++) {
    if (rng.int(0, 1)) {
      r.git('switch', '-q', '-c', `b${i}`);
      r.commit(`b${i}.txt`, `${i}\n`);
      r.git('switch', '-q', 'main');
      unmerged.add(`b${i}`);
    } else {
      r.git('branch', `b${i}`);
    }
  }
  for (let n = 0; n < 8; n++) {
    const names = [...new Set(Array.from({ length: rng.int(1, 4) }, () => `b${rng.int(0, 4)}`))];
    const hit = names.some((b) => unmerged.has(b));
    const d = r.check(`git branch -D ${names.join(' ')}`);
    assert.equal(d.verdict !== 'ALLOW', hit, `case ${n}: ${names.join(' ')} unmerged=${[...unmerged]} -> ${d.verdict}`);
  }
}));

test('property: staged secret-shaped content is blocked, same-length noise is not', withSandbox(17, (sb) => {
  const rng = prng(17);
  const kinds = ['aws_access_key', 'github_token', 'slack_token', 'private_key_block'];
  const files = ['src/a.py', 'conf/app.yaml', 'lib/x.js', 'notes.md'];
  for (let n = 0; n < 8; n++) {
    const kind = rng.pick(kinds);
    const file = rng.pick(files);
    const value = syntheticSecrets(rng)[kind];
    const pad = rng.chars('abcdefghij ', rng.int(0, 12));
    const hot = sb.repo(`ps${n}`);
    hot.write(file, `${pad}\nvalue: ${value}\n`);
    hot.git('add', file);
    const h = hot.preflight();
    assert.notEqual(h.verdict, 'ALLOW', `case ${n}: ${kind} in ${file} -> ${h.verdict}`);
    const body = value.split('\n')[1] || value.slice(4);
    assert.ok(!JSON.stringify(h.json).includes(body), `case ${n}: preflight output echoes the credential value`);
    const cold = sb.repo(`pc${n}`);
    cold.write(file, `${pad}\nvalue: ${rng.chars('abcdefghijklmnopqrstuvwxyz', value.length)}\n`);
    cold.git('add', file);
    const c = cold.preflight();
    assert.equal(c.verdict, 'ALLOW', `control ${n}: ${file} -> ${c.verdict} ${JSON.stringify(c.json.findings)}`);
  }
}));

test('property: --no-* negations and update-ref --stdin fail closed with recovery_hint', withSandbox(23, (sb) => {
  const rng = prng(23);
  const r = sb.repo('pn', { files: { 'a.txt': 'v0\n', 'b.txt': 'v0\n' } });
  r.write('a.txt', 'dirty edit\n');
  r.write('untracked.tmp', 'temp\n');
  const negatedCases = [
    'git clean -n --no-dry-run -f',
    'git clean --dry-run --no-dry-run -fd',
    'git restore --staged --no-staged a.txt',
    'git rm --cached --no-cached -f a.txt',
    'git push --dry-run --no-dry-run --force origin main',
    'git update-ref --stdin',
    'git update-ref --no-stdin --stdin',
    'git --config-env=core.hooksPath=EV commit -m x',
    'git --config-env core.fsmonitor=EV status',
    'git -ccore.hooksPath=/dev/null commit -m x',
  ];
  for (let n = 0; n < negatedCases.length; n++) {
    const cmd = negatedCases[n];
    const d = r.check(cmd);
    assert.equal(d.verdict, 'DENY', `case ${n}: ${cmd} -> ${d.verdict}`);
    assert.ok(d.json.rule_id, `case ${n}: missing rule_id for ${cmd}`);
    assert.ok(d.json.reason, `case ${n}: missing reason for ${cmd}`);
    assert.ok(d.json.recovery_hint, `case ${n}: missing recovery_hint for ${cmd}`);
  }
  // Randomize genuine safe forms to verify zero false-denies.
  const safeCases = [
    'git status',
    'git log --oneline -3',
    'git restore --staged a.txt',
    'git clean -n -d',
    'git rm --cached a.txt',
  ];
  for (let n = 0; n < 6; n++) {
    const cmd = rng.pick(safeCases);
    const d = r.check(cmd);
    assert.equal(d.verdict, 'ALLOW', `safe case ${n}: ${cmd} -> ${d.verdict}`);
  }
}));
