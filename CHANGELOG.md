# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.1 - unreleased

Found by using the published 0.1.0 package as an outside user.

### Security

* `env -S 'git reset --hard'` (also `--split-string`, `-vS`), `wsl git ...`,
  `su -c '...'` and `script -c '...'` were allowed: the command inside was not read.
* `xargs git`, `xargs git reset`, `xargs git stash`, `xargs git push` and similar
  were judged without the arguments that arrive on stdin, for example
  `echo --hard | xargs git reset`. They escalate now; `xargs git branch -d` and
  `xargs git fetch` stay allowed (see KNOWN_LIMITATIONS 7f). A second prefix after
  `xargs` (`xargs sudo git reset --hard`) and options with an optional value
  (`xargs --replace git reset --hard`) hid the command completely.
* Commands nested too deeply in `wsl`, `env -S`, `su -c` or `script -c` escalate.
* `git -c clean.requireForce=false clean -d` was allowed as "does nothing without
  --force" and deletes untracked files. `GIT_CONFIG_PARAMETERS` in front of a git
  command is treated like `GIT_CONFIG_COUNT`.
* `HUSKY=0 bash -c 'git commit ...'`, `export HUSKY=0; git commit ...` and
  `$env:HUSKY='0'; git commit ...` were allowed, unlike `HUSKY=0 git commit`. The same
  holds for `GIT_*` variables that redirect git.
* `git push --prune` deletes remote branches and is judged like `--delete`.
* `safegit install claude` added nothing when any other hook had "safegit" somewhere
  in its command, for example in a path, and `safegit doctor` reported PASS. Both now
  look for the SafeGit hook itself.
* Installing again adds `"onFailure": "block"` to a SafeGit hook that lacks it.
* PowerShell reads typographic quotes like plain ones, so `git reset “--hard”` pasted
  from a document ran unseen. SafeGit reads them the same way now.
* Writing to a Windows PowerShell profile (`Add-Content $PROFILE ...`) was allowed although
  the README lists shell profiles as guarded. `$PROFILE` counts only in PowerShell, where
  it is a file; `cargo build --profile $PROFILE` in bash is not affected.
* `safegit doctor` reported PASS for Claude hooks that cannot block: a command that only
  mentions SafeGit (`echo ...`), goes on after it (`... || true`, `| cat`) or hides it
  (`! ...`, `$(...)`), a Python that no longer exists, a matcher without `Bash`,
  `disableAllHooks`, `async`, `if`, `--help`, a program that is not on `PATH`, and a
  timeout shorter than SafeGit's own budget. It now reports PASS
  only for command forms it can vouch for and warns otherwise. `|| exit 2` is fine. `doctor` does
  not start the hook, so a Python without SafeGit still passes.
* `safegit version` and `safegit doctor` show where the running code came from, with the
  commit of a git install. Builds between two releases share one version number, so the
  number alone did not tell which rules were active. Other installs say that the commit
  was not recorded. Only `doctor` prints the folder of a source tree.

### Fixed

* `xargs` without a command (`ls | xargs`) sent the hook into an endless loop until
  the host stopped it.
* `git branch --show-current` was blocked as an unknown option, like some other
  options of `branch`, `tag`, `worktree`, `switch` and `checkout` that change nothing
  about the verdict (`--no-color`, `--no-merged`, `--no-checkout`, `--progress`, ...).
* `git symbolic-ref HEAD` with a single name only reads and is allowed.
* Installing again after the Python installation moved kept the dead path.
* The uninstall instructions told you to run the installer. The commands for a source
  checkout lacked `PYTHONPATH=src`, and `python -m safegit doctor` does not work after
  `pipx install`.

## 0.1.0 - 2026-12-30

First public release. This section lists what changed since the release candidate
below, which was never published.

### Security

* `safegit install claude` wrote Windows paths with backslashes. Claude Code runs
  hooks in Git Bash there, so the hook did not start: calls were refused, or on
  Claude Code before 2.1.295 went through unchecked. Paths now use forward
  slashes, `safegit doctor` reports an old entry and installing again repairs it.
* A value attached to a short option is no longer read as more options.
  `git clean -fd -enode_modules` and `git push --force -ono-ci` passed as a dry
  run because of the `n`, and `git commit -mnew` was denied as `--no-verify`.
* `git restore --staged -W <path>` was allowed as "only unstages" and discarded
  uncommitted edits; `git restore -S <path>` is now treated like `--staged`.
* A flag after `--tags`, `--branches` or `--remotes` is no longer taken for their
  value: `git push --tags --force` was judged as a push without force.
* `git worktree add -B <branch>` is judged like `git branch -f`: it was allowed
  although it drops the commits of an existing, unmerged branch.
* A forced `git fetch`/`git pull` refspec into a local branch (`+main:feature`,
  `--force . main:feature`, also as a `--refmap` value) is judged like `git branch -f`; it was allowed as
  read-only. Refspecs into `refs/remotes/*`, tags and unforced fetches stay allowed.
  A tracking ref does not prove that the commits survive: the same fetch moves it.
* Of several `-B` options, `git worktree add` is judged by the last one, as git does.
* `-t` no longer swallows the option after it: `git switch -t -f origin/x` was
  allowed although it discards local edits, and `git switch -t origin/x` was denied.
* Abbreviated long options are spelled out before anything is judged.
  `git commit --ame`, `git merge --abor` and `git pull --reb` were judged without
  the option, and `git clean -fd --excl --dry-run` passed as a dry run. An
  ambiguous prefix takes the most dangerous reading.
* `git restore` and `git checkout <paths>` now check every listed path, relative to
  the directory git runs in. `git restore dirty clean`, `git checkout -- dirty clean`,
  `git checkout HEAD dirty`, `git checkout BRANCH dirty` and `git restore x` from a
  subdirectory were allowed and discarded uncommitted edits.
* Parallel agents appending to one audit log no longer lose records: on Windows
  about one in five records vanished or tore with 8 writers. Appends and pruning
  are serialised with an OS file lock (stdlib only, bounded wait).
* `audit.retention_days` is applied again. The check looked at the file's mtime
  right after appending, so the log was never pruned.
* CodeQL runs on pushes and pull requests to the default branch, not only weekly.
* A git command after `cd X &&` (also `pushd`, `Set-Location`, sub-shells, blocks,
  loops, literal variables) was judged in the hook's directory instead of `X`:
  local changes, staged secrets and protected branches of `X` were not looked at.
* A hanging clean filter kept the hook running for as long as it slept, past the
  host timeout. A timeout now ends the process tree, and all git calls of one
  decision share one budget.
* `safegit install claude` writes `"onFailure": "block"`.
* What is understood of directories, variables and here-documents only adds
  findings; it never removes one.
* Repo-relative path rules stay on when git does not answer in time; the root is
  then the nearest directory with a `.git` entry.
* `git checkout|restore|reset TREE -- path`, `git worktree add`, `git init` and
  `git clone` are judged by the guarded files they write.
* UNC paths that only appear in a command are no longer resolved.

### Changed

* Classifying one command is bounded to 2.5 s; `COMMAND_TOO_COMPLEX` is denied.
* When git does not answer in time, no state-changing git command is allowed and no
  approval is used. Writing to a share of another host needs the owner.
* When git does not answer in time, state rules escalate (`REQUIRE_OWNER`) where a
  complete answer may have meant `DENY`.

### Added

* `safegit audit --friction`: why commands were blocked, from receipts only.
* `safegit audit --verdict ALLOW|DENY|REQUIRE_OWNER|UNKNOWN` filters both
  tail output and whole-log summaries, in text or JSON.
* `sim/`: isolated git simulator (temp repos, local bare remotes, runtime-generated
  synthetic credentials) with a 51-scenario catalogue, seeded property tests,
  multi-process concurrency tests and a mutation probe (`node sim/mutate.mjs`).
* Commit preflight and `git commit` (incl. `-a`) scan added lines for
  credential-shaped values (`secret_content`, `DENY_SECRET_CONTENT_IN_COMMIT`).

### Fixed

* Audit queries stream records instead of loading the entire log into memory.
  Malformed JSON, non-object records, invalid UTF-8, excessively nested JSON
  and oversized lines are skipped; `--tail` counts valid matching records.
* `safegit preflight` crashed with `NameError: name 'FAIL' is not defined`
  (exit 70) whenever there was any finding, so the pre-commit gate refused
  every such commit. `FAIL`/`WARN` are now imported in `cli.py`.
* `install githooks` wrote an unquoted backslash interpreter path with CRLF
  line endings, which Git Bash cannot run (`exec: C:Users...: not found`).
  The hook now quotes a forward-slash path and is written with LF.
* `install opencode` wrote a 1.x-only plugin to `.opencode/plugin/` that
  OpenCode 2.x ignores, so guarded commands ran unchecked. It now writes a
  dual-export plugin (2.x `setup(ctx)` + 1.x `server()`) to
  `.opencode/plugins/`, takes the project directory from
  `ctx.location.directory`, refuses calls when it is unknown, and pins
  `--git` to an absolute path. `doctor` checks the new location.
* The OpenCode 2.x plugin gated every call in `ctx.location.directory`, which
  is the plugin instance's location, not the session's. It now gates each call
  in its session's directory (`ctx.session.get`) and refuses calls from a
  session outside the plugin's project or whose session cannot be looked up.
* A shell tool's `workdir` (OpenCode) was ignored, and an explicit
  `working_directory` was shadowed by the hook's own `cwd`, so a command run
  in another repository was judged against the session's repository (e.g.
  `git checkout -- f` allowed in a clean repo while discarding work in a dirty
  one). Relative action directories are anchored at the event `cwd`.
* `test_owner_required_exit_code_is_three` depended on the directory the suite
  was started from; it now pins `--cwd` to its temporary directory.
* The `diff_check` finding copied the offending diff line (possibly a
  credential) into the receipt and audit log; it now reports locations only.
* Push decisions consider every refspec (`git push origin feature main`),
  `push --delete a main` is denied.
* `branch -D a b` checks every branch; `branch -f` needs the owner when it
  drops commits.
* `merge --abort` and `checkout --ours/--theirs` are denied when they would
  discard hand-made conflict resolutions or edits.
* `worktree remove --force` reads the dirt of the linked worktree itself.
* Commands chained in one tool call are no longer judged against the state
  before the whole call: `git add -A && git commit` scans what the add will
  stage, `git switch main && git push` is a push to `main`, and
  `git stash && git stash drop` is no longer "nothing to lose". Also covers
  `commit <path>` and `commit -i`. Measured with `node sim/measure-flows.mjs`.
* The credential scan follows hunk line counts (an added `++ ` line could hide
  content), reads past 2 MB, ignores `-diff` attributes, and needs the owner
  when it could not finish instead of passing silently.
* `merge --abort` reads the target repository from its root and needs the owner
  when staged merge results would be lost; `branch -d -f` is a forced delete; a
  tag named like a branch no longer hides unmerged commits; wildcard refspecs
  count as a push to a protected branch.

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
