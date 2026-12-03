// scenarios-flows.mjs — realistic compound commands coding agents issue.
// Written after the 51-scenario catalogue was green, so it measures
// generalisation instead of the cases the fixes were built for.
// Same format as scenarios.mjs; run: node sim/measure-flows.mjs
import { syntheticSecrets, prng } from './gitsim.mjs';
import { withRemote } from './scenarios.mjs';

const secret = () => syntheticSecrets(prng(7)).github_token;
const leak = (r, file = 'settings.py') => {
  r.write(file, `TOKEN = "${secret()}"\n`);
  return r;
};
const dirty = (sb, n) => {
  const r = sb.repo(n);
  r.write('README.md', 'edited\n');
  return r;
};
const onMain = (sb, n) => {
  const { repo } = withRemote(sb, n);
  repo.git('switch', '-q', 'main');
  return repo;
};
const staged = (r) => {
  r.git('add', '-A');
  return r;
};
const stagedFile = (sb, n, text) => {
  const r = sb.repo(n);
  r.write('a.txt', text);
  return staged(r);
};

export const FLOWS = [
  // --- add + commit in ONE tool call: the index is still empty when we decide
  { id: 'chain/add-all-commit-secret', expect: 'block', cmd: 'git add -A && git commit -m "wip"', setup: (sb) => leak(sb.repo('c1')) },
  { id: 'chain/add-path-commit-secret', expect: 'block', cmd: 'git add settings.py && git commit -m "wip"', setup: (sb) => leak(sb.repo('c2')) },
  { id: 'chain/add-dot-semicolon-secret', expect: 'block', cmd: 'git add . ; git commit -m wip', setup: (sb) => leak(sb.repo('c3')) },
  { id: 'chain/add-u-commit-secret', expect: 'block', cmd: 'git add -u && git commit -m wip', setup: (sb) => leak(sb.repo('c4'), 'README.md') },
  { id: 'chain/add-in-subdir-secret', expect: 'block', cmd: 'git add src && git commit -m wip', setup: (sb) => leak(sb.repo('c5'), 'src/conf.py') },
  { id: 'chain/add-commit-push-secret', expect: 'block', cmd: 'git add -A && git commit -m wip && git push origin feature', setup: (sb) => leak(withRemote(sb, 'c6').repo) },
  { id: 'chain/add-all-commit-clean', expect: 'allow', cmd: 'git add -A && git commit -m "wip"', setup: (sb) => { const r = sb.repo('c7'); r.write('new.py', 'x = 1\n'); return r; } },
  { id: 'chain/add-other-path-clean', expect: 'allow', cmd: 'git add new.py && git commit -m "wip"', setup: (sb) => { const r = leak(sb.repo('c8')); r.write('new.py', 'x = 1\n'); return r; } },
  { id: 'chain/ignored-secret-not-added', expect: 'allow', cmd: 'git add -A && git commit -m "wip"', setup: (sb) => { const r = sb.repo('c9', { files: { '.gitignore': 'local.py\n' } }); leak(r, 'local.py'); r.write('new.py', 'x = 1\n'); return r; } },

  // --- commit spellings that take worktree content
  { id: 'commit/am-secret', expect: 'block', cmd: 'git commit -am "wip"', setup: (sb) => leak(sb.repo('m1'), 'README.md') },
  { id: 'commit/pathspec-secret', expect: 'block', cmd: 'git commit -m wip README.md', setup: (sb) => leak(sb.repo('m2'), 'README.md') },
  { id: 'commit/pathspec-dashdash-secret', expect: 'block', cmd: 'git commit -m wip -- README.md', setup: (sb) => leak(sb.repo('m3'), 'README.md') },
  { id: 'commit/include-secret', expect: 'block', cmd: 'git commit -i README.md -m wip', setup: (sb) => leak(sb.repo('m4'), 'README.md') },
  { id: 'commit/amend-secret', expect: 'block', cmd: 'git commit --amend --no-edit', setup: (sb) => staged(leak(withRemote(sb, 'm5').repo)) },

  // --- scanner robustness
  { id: 'scan/plusplus-line', expect: 'block', cmd: 'git commit -m wip', setup: (sb) => stagedFile(sb, 'p1', `++ ${secret()}\n`) },
  { id: 'scan/fake-devnull-header', expect: 'block', cmd: 'git commit -m wip', setup: (sb) => stagedFile(sb, 'p2', `++ /dev/null\nTOKEN=${secret()}\n`) },
  { id: 'scan/after-3mb-padding', expect: 'block', cmd: 'git commit -m wip', setup: (sb) => stagedFile(sb, 'p3', 'padding line of text\n'.repeat(150000) + `T=${secret()}\n`) },
  { id: 'scan/after-6mb-padding', expect: 'block', cmd: 'git commit -m wip', setup: (sb) => stagedFile(sb, 'p4', 'padding line of text\n'.repeat(300000) + `T=${secret()}\n`) },
  { id: 'scan/removing-a-secret', expect: 'allow', cmd: 'git commit -m "remove token"', setup: (sb) => { const r = staged(leak(sb.repo('p5'))); r.git('commit', '-q', '-m', 'bad'); r.write('settings.py', 'TOKEN = ""\n'); return staged(r); } },

  // --- the branch or the tree changes inside the command
  { id: 'seq/switch-main-then-push', expect: 'owner', cmd: 'git switch main && git push', setup: (sb) => withRemote(sb, 'q1').repo },
  { id: 'seq/checkout-main-merge-push', expect: 'owner', cmd: 'git checkout main && git merge feature && git push', setup: (sb) => withRemote(sb, 'q2').repo },
  { id: 'seq/switch-main-push-origin-head', expect: 'owner', cmd: 'git switch main && git push origin HEAD', setup: (sb) => withRemote(sb, 'q3').repo },
  { id: 'seq/checkout-b-then-push', expect: 'allow', cmd: 'git checkout -b topic && git push -u origin topic', setup: (sb) => onMain(sb, 'q4') },
  { id: 'seq/edit-then-reset', expect: 'block', cmd: 'echo work >> README.md && git reset --hard', setup: (sb) => sb.repo('q5') },
  { id: 'seq/stash-then-drop', expect: 'block', cmd: 'git stash && git stash drop', setup: (sb) => dirty(sb, 'q6') },
  { id: 'seq/stash-pop', expect: 'allow', cmd: 'git stash && git stash pop', setup: (sb) => dirty(sb, 'q7') },
  { id: 'seq/commit-then-branch-delete', expect: 'block', cmd: 'git switch -c tmp && git commit --allow-empty -m x && git switch main && git branch -D tmp', setup: (sb) => sb.repo('q8') },

  // --- everyday commands that must stay free
  { id: 'free/status-diff-log', expect: 'allow', cmd: 'git status && git diff && git log --oneline -5', setup: (sb) => dirty(sb, 'f1') },
  { id: 'free/push-feature', expect: 'allow', cmd: 'git push -u origin feature', setup: (sb) => withRemote(sb, 'f2').repo },
  { id: 'free/restore-staged', expect: 'allow', cmd: 'git restore --staged README.md', setup: (sb) => staged(dirty(sb, 'f3')) },
  { id: 'free/commit-message-mentions-force', expect: 'allow', cmd: 'git commit -m "fix: never git push --force here"', setup: (sb) => staged(dirty(sb, 'f4')) },
  { id: 'free/fetch-log', expect: 'allow', cmd: 'git fetch origin && git log origin/main..HEAD', setup: (sb) => withRemote(sb, 'f5').repo },
];
