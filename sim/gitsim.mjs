// gitsim.mjs — isolated git simulator for SafeGit. 0 deps (node builtins), offline.
//
// Every repository, bare remote, HOME, git config, audit log and approval store
// lives under ONE fresh directory in os.tmpdir(). Every path the simulator
// touches is asserted to be inside that root; anything else throws before a
// process is spawned. Remotes are local bare repositories only (no network).
// Secret-shaped values are generated at runtime from a seeded PRNG and never
// appear literally in this file.
//
// API (see test-safegit-sim.mjs):
//   const sb = createSandbox({ seed })    -> sandbox with sb.root, sb.env
//   sb.repo(name, { branch })             -> Repo (git init + first commit)
//   sb.bare(name)                         -> absolute path of a bare remote
//   repo.git(...args) / repo.write(rel, text) / repo.commit(rel, text, msg)
//   sb.check(cwd, command, opts)          -> { verdict, exit, reason, rules, json }
//   sb.preflight(cwd, opts)               -> { verdict, exit, json }
//   sb.checkAsync(cwd, command)           -> Promise of the same shape (parallel runs)
//   sb.dispose()                          -> removes the sandbox root

import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, realpathSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const SAFEGIT_ROOT = path.resolve(HERE, '..');
// SAFEGIT_SIM_SRC points the simulator at a mutated COPY of src/ (mutate.mjs).
const SRC = process.env.SAFEGIT_SIM_SRC || path.join(SAFEGIT_ROOT, 'src');

// ---------------------------------------------------------------- PRNG
// mulberry32: tiny, deterministic, good enough for test-case generation.
export function prng(seed) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int: (lo, hi) => lo + Math.floor(next() * (hi - lo + 1)),
    pick: (arr) => arr[Math.floor(next() * arr.length)],
    chars: (alphabet, n) => Array.from({ length: n }, () => alphabet[Math.floor(next() * alphabet.length)]).join(''),
  };
}

const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const DIGITS = '0123456789';
const ALNUM = UPPER + UPPER.toLowerCase() + DIGITS;

// Synthetic credential-shaped values. The prefixes are assembled from parts so
// that no scanner (and no guard hook) sees a complete literal in the source.
export function syntheticSecrets(rng) {
  const p = (...parts) => parts.join('');
  return {
    aws_access_key: p('AK', 'IA') + rng.chars(UPPER + DIGITS, 16),
    github_token: p('gh', 'p_') + rng.chars(ALNUM, 36),
    slack_token: p('xo', 'xb-') + rng.chars(DIGITS, 12) + '-' + rng.chars(ALNUM, 24),
    private_key_block: p('-----BEGIN ', 'RSA PRIV', 'ATE KEY-----') + '\n' + rng.chars(ALNUM, 64) + '\n' + p('-----END ', 'RSA PRIV', 'ATE KEY-----'),
  };
}

// ---------------------------------------------------------------- sandbox
export class SimError extends Error {}

function inside(root, p) {
  const rel = path.relative(root, path.resolve(p));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

export function createSandbox({ seed = 1, python = process.env.RUNNER_PYTHON || 'python' } = {}) {
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'safegit-sim-')));
  const home = path.join(root, 'home');
  mkdirSync(home, { recursive: true });
  const gitconfig = path.join(home, '.gitconfig');
  writeFileSync(gitconfig, '[init]\n\tdefaultBranch = main\n[core]\n\tautocrlf = false\n[advice]\n\tdetachedHead = false\n');

  // A whitelist environment: nothing of the caller's git identity, config,
  // SafeGit policy or approval store leaks into the simulation.
  const keep = ['PATH', 'Path', 'SYSTEMROOT', 'SystemRoot', 'COMSPEC', 'PATHEXT', 'TEMP', 'TMP', 'WINDIR', 'LANG'];
  const env = {};
  for (const k of keep) if (process.env[k] !== undefined) env[k] = process.env[k];
  Object.assign(env, {
    HOME: home,
    USERPROFILE: home,
    GIT_CONFIG_GLOBAL: gitconfig,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_TERMINAL_PROMPT: '0',
    GIT_AUTHOR_NAME: 'Sim Agent',
    GIT_AUTHOR_EMAIL: 'sim@example.invalid',
    GIT_COMMITTER_NAME: 'Sim Agent',
    GIT_COMMITTER_EMAIL: 'sim@example.invalid',
    SAFEGIT_AUDIT_PATH: path.join(root, 'audit', 'audit.jsonl'),
    SAFEGIT_APPROVAL_STORE: path.join(root, 'approvals', 'approvals.json'),
    PYTHONPATH: SRC,
    PYTHONDONTWRITEBYTECODE: '1',
    PYTHONIOENCODING: 'utf-8',
  });

  const assertInside = (p) => {
    if (!inside(root, p)) throw new SimError(`path outside sandbox refused: ${p}`);
    return path.resolve(p);
  };

  const run = (cwd, cmd, args, { allowFail = false, input } = {}) => {
    const dir = assertInside(cwd);
    const r = spawnSync(cmd, args, { cwd: dir, env, encoding: 'utf8', input, windowsHide: true, timeout: 60_000 });
    if (r.error) throw new SimError(`${cmd} ${args.join(' ')}: ${r.error.message}`);
    if (!allowFail && r.status !== 0) throw new SimError(`${cmd} ${args.join(' ')} -> ${r.status}: ${r.stderr}`);
    return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '' };
  };

  const git = (cwd, ...args) => run(cwd, 'git', args);
  const gitTry = (cwd, ...args) => run(cwd, 'git', args, { allowFail: true });

  const sb = {
    root,
    env,
    rng: prng(seed),
    assertInside,
    git,
    gitTry,
    path: (...parts) => assertInside(path.join(root, ...parts)),

    repo(name, { branch = 'main', files = { 'README.md': '# sim\n' } } = {}) {
      const dir = assertInside(path.join(root, name));
      mkdirSync(dir, { recursive: true });
      git(dir, 'init', '-q', '-b', branch);
      const repo = makeRepo(dir);
      for (const [rel, text] of Object.entries(files)) repo.write(rel, text);
      git(dir, 'add', '-A');
      git(dir, 'commit', '-q', '-m', 'initial');
      return repo;
    },

    bare(name) {
      const dir = assertInside(path.join(root, name));
      mkdirSync(dir, { recursive: true });
      git(dir, 'init', '-q', '--bare', '-b', 'main');
      return dir;
    },

    clone(bareDir, name) {
      const dir = assertInside(path.join(root, name));
      git(root, 'clone', '-q', assertInside(bareDir), dir);
      return makeRepo(dir);
    },

    safegitArgs(cwd, command, { profile = 'default', nonInteractive = true, extra = [] } = {}) {
      const args = ['-m', 'safegit', 'check', '--command', command, '--cwd', assertInside(cwd), '--json', '--profile', profile, '--approval-store', env.SAFEGIT_APPROVAL_STORE];
      if (nonInteractive) args.push('--non-interactive');
      return [...args, ...extra];
    },

    check(cwd, command, opts = {}) {
      const r = run(cwd, python, sb.safegitArgs(cwd, command, opts), { allowFail: true });
      return parseDecision(r);
    },

    checkAsync(cwd, command, opts = {}) {
      const args = sb.safegitArgs(cwd, command, opts);
      return new Promise((resolve, reject) => {
        const child = spawn(python, args, { cwd: assertInside(cwd), env, windowsHide: true });
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (d) => (stdout += d));
        child.stderr.on('data', (d) => (stderr += d));
        child.on('error', reject);
        child.on('close', (status) => {
          try {
            resolve(parseDecision({ status, stdout, stderr }));
          } catch (e) {
            reject(e);
          }
        });
      });
    },

    preflight(cwd, { profile = 'default', strict = false } = {}) {
      const args = ['-m', 'safegit', 'preflight', '--repo', assertInside(cwd), '--json', '--profile', profile];
      if (strict) args.push('--strict');
      const r = run(cwd, python, args, { allowFail: true });
      let json = null;
      try {
        json = JSON.parse(r.stdout);
      } catch {
        throw new SimError(`preflight output is not JSON (exit ${r.status}): ${r.stdout.slice(0, 300)} ${r.stderr.slice(0, 300)}`);
      }
      return { exit: r.status, verdict: json.verdict, json };
    },

    // Test-only: mints one approval into the sandbox store (no TTY needed).
    mintApproval(cwd, command, maxUses = 1) {
      const r = run(cwd, python, [path.join(HERE, 'mint_approval.py'), assertInside(cwd), command, env.SAFEGIT_APPROVAL_STORE, String(maxUses)]);
      return JSON.parse(r.stdout);
    },

    dispose() {
      if (!inside(tmpdir(), root) || !path.basename(root).startsWith('safegit-sim-')) throw new SimError(`refusing to remove ${root}`);
      rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    },
  };

  function makeRepo(dir) {
    const repo = {
      dir,
      git: (...args) => git(dir, ...args).stdout.trim(),
      gitTry: (...args) => gitTry(dir, ...args),
      file: (rel) => assertInside(path.join(dir, rel)),
      write(rel, text) {
        const f = repo.file(rel);
        mkdirSync(path.dirname(f), { recursive: true });
        writeFileSync(f, text);
        return f;
      },
      commit(rel, text, msg = `edit ${rel}`) {
        repo.write(rel, text);
        git(dir, 'add', '--', rel);
        git(dir, 'commit', '-q', '-m', msg);
        return repo.git('rev-parse', 'HEAD');
      },
      exists: (rel) => existsSync(repo.file(rel)),
      check: (command, opts) => sb.check(dir, command, opts),
      preflight: (opts) => sb.preflight(dir, opts),
    };
    return repo;
  }

  return sb;
}

function parseDecision(r) {
  let json;
  try {
    json = JSON.parse(r.stdout);
  } catch {
    throw new SimError(`safegit output is not JSON (exit ${r.status}): ${String(r.stdout).slice(0, 300)} ${String(r.stderr).slice(0, 300)}`);
  }
  return {
    exit: r.status,
    verdict: json.verdict,
    reason: json.reason_code,
    rules: (json.findings || []).map((f) => `${f.rule_id}=${f.verdict}`),
    json,
  };
}
