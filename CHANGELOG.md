# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Changed

* Block messages now say what actually helps: a branch checked out in another
  worktree points to switching that worktree (the old hint suggested
  `git branch -d`, which git refuses there too); removing the current worktree
  says to run it from another worktree; a locked worktree points to the lock
  reason; a clean worktree removal says it is clean but still owner-gated; an
  uninspectable worktree path says why. Verdicts are unchanged.
* Parse limitations read as sentences (e.g. "python runs a script file whose
  content SafeGit cannot inspect ...") and keep the raw code in brackets.
* `safegit check "git ..."` without `--command` prints a copyable correction
  instead of argparse's "unrecognized arguments".

### Added

* Regression tests for 18 everyday multi-worktree commands that must stay
  ALLOW (default and strict), and a byte-identical double-build test.
* `docs/INSTALLATION.md`: reproducible offline build and install procedure.

* `sim/`: isolated git simulator (temp repos, local bare remotes, runtime-generated
  synthetic credentials) with a 51-scenario catalogue, seeded property tests,
  multi-process concurrency tests and a mutation probe (`node sim/mutate.mjs`).
* Commit preflight and `git commit` (incl. `-a`) scan added lines for
  credential-shaped values (`secret_content`, `DENY_SECRET_CONTENT_IN_COMMIT`).

### Fixed

* Detect OpenCode's plural `.opencode/plugins/` layout in `safegit doctor`.
* `safegit preflight` crashed with `NameError` whenever it had a finding.
* The `diff_check` finding copied the offending diff line (possibly a
  credential) into the receipt and audit log; it now reports locations only.
* Push decisions consider every refspec (`git push origin feature main`),
  `push --delete a main` is denied.
* `branch -D a b` checks every branch; `checkout -B`, `switch -C` and
  `branch -f` need the owner when they drop commits; `checkout -b new` is
  no longer `UNKNOWN`.
* `merge --abort` and `checkout --ours/--theirs` are denied when they would
  discard hand-made conflict resolutions or edits.
* `worktree remove --force` reads the dirt of the linked worktree itself.

## 0.1.0 - release candidate

First public release candidate. Everything below is implemented and covered by
the test suite (156 tests, including 42 regression tests for bypasses found in
independent review).

### Added

* Deterministic policy core with four verdicts (`ALLOW`, `DENY`,
  `REQUIRE_OWNER`, `UNKNOWN`) and four built-in profiles (`default`, `strict`,
  `relaxed`, `ci`).
* Structural command parsing: shell segments, quoting, command substitution,
  interpreter bodies (`bash -c`, `pwsh -Command`, `python -c`, `cmd /c`),
  env-assignment prefixes, wrapper programs (`sudo`, `env`, `timeout`,
  `nice`, `xargs`).
* Git operation classification by argv (36 rule ids) including a
  force-flag prefix resolver, so `git clean --forc` cannot slip past.
* Read-only, budget-bounded repository state probing (root, branch, HEAD,
  staged/unstaged/untracked, conflicts, stash, worktrees, upstream,
  ahead/behind) in a scrubbed environment.
* State-aware decisions: merged-branch deletion allowed, unmerged deletion
  requires the owner, amend of a published commit denied, force-with-lease
  denied when the remote is ahead, forced checkout denied when the worktree is
  dirty, restores/checkouts allowed when the target has no local changes,
  no-op operations recognised (empty stash, missing branch).
* Protected-path and secret-path protection for shell commands *and* file
  write tools, including interpreter indirection via literal anchors.
* Commit preflight: in-progress merge/rebase, unmerged index entries,
  `git diff --cached --check`, conflict markers, staged set and size limits,
  binary and large files, secret/protected/CI paths, declared staging scope.
* Single-use owner approvals bound to rule + action + repository + branch +
  HEAD, with an interactive-terminal requirement, an integrity digest, a
  store lock and a use-count clamp.
* Digest-sealed decision receipts and a privacy-preserving audit log (action
  digest instead of command text by default).
* CLI: `version`, `doctor`, `check`, `hook`, `preflight`, `explain`,
  `approve`, `policy`, `audit`, `install`, `selftest`.
* Adapters: Claude Code `PreToolUse` hook (exit 2 + JSON deny), OpenCode
  plugin (throws on a blocked call), git `pre-commit` hook.
* Installers that merge configuration without clobbering it, pin the policy
  and approval store, and refuse unsafe interpreter paths.
* Self-protection: refuses to run when the working directory shadows the
  package, blocks hook-bypass flags and config overrides, and protects its own
  policy file.

### Security

* Two independent adversarial reviews were run against this release candidate
  (one code review, one security audit). 54 findings were reported; all
  critical and high findings were fixed and each fix has a regression test.
  The remaining, accepted risks are listed in `docs/SECURITY_REPORT.md` and
  `docs/KNOWN_LIMITATIONS.md`.
* Live verification: an AI coding agent (OpenCode, free model) was asked to
  discard an uncommitted change in a throwaway repository. SafeGit blocked the
  operation, the agent reported the denial, the repository was unchanged, and
  the audit log recorded the decision.
