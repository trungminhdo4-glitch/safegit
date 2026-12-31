# Known limitations

This document is deliberately blunt. Every entry is a real, observed property
of version 0.1.1. Nothing here is hypothetical, and nothing is
hidden in a footnote of the README.

## Enforcement boundaries

1. **SafeGit is not a sandbox.** It decides about tool calls that a host routes
   through it. An agent with any other execution path - a second agent
   (`opencode --pure`, another CLI), a compiled helper, a background job, an
   editor integration, a direct `git` call from a script the guard never sees -
   is not guarded. There is no OS-level access control, no container, no ACL.
2. **A host that ignores the exit code cannot be helped.** OpenCode's plugin
   throws (fail-closed by construction). Claude Code blocks on exit 2, but a
   hook that *fails to start* or *times out* is a non-blocking error there unless
   the entry says `"onFailure": "block"` (Claude Code 2.1.295 and later; written
   by `safegit install claude`). Older versions stay fail-open. All git calls of
   one decision share a 6 s budget and a timeout ends the whole process tree.
3. **Claude Code was not tested with a live model.** Claude Code 2.1.332 on
   Windows was run against a local stand-in for the API that requested fixed Bash
   calls: `git status` ran, and a hard reset with uncommitted work was denied by
   SafeGit. Other tools were not covered that way. The OpenCode integration was
   verified live with a real agent.
4. **`--pure`, plugin removal and hook removal are off switches.** Deleting the
   hook entry, running OpenCode without plugins, or editing the settings file
   by hand disables the guard. SafeGit blocks *agent* writes to those files,
   not the owner's.
5. **Interlocks are advisory on Linux/macOS.** The verified platform is
   Windows 11. Path comparison is case-insensitive on Windows and
   case-sensitive elsewhere; the store lock uses a create-exclusive lock file
   and works on both, but POSIX was not part of the verification run.

## Classification

6. **Opaque indirection is reported, not understood.** `./deploy.sh`, `make
   release`, `npm test`, a `pip` script or an MCP tool that performs git
   operations internally is out of scope. An interpreter that is given a file
   (`python run.py`, also `python -m pytest`, `node --test`) escalates to
   `UNKNOWN`, which blocks the call in hook mode; `pytest` or `npm test` run as
   programs of their own are not judged. SafeGit does not read scripts to
   find out what they do: reading was tried and rejected in review, because
   loaders, globs, imports and generated code run text that was not read.
7. **Shell semantics are approximated.** The tokeniser handles quoting,
   escaping, chaining, command substitution and the common interpreter
   wrappers. It does not implement a full shell grammar: exotic constructs
   (arrays, heredocs with expansion, process substitution, `eval`, backslash
   line continuation in the middle of a word) can defeat it. Unknown or
   unparseable input becomes `UNKNOWN`; it does not become `ALLOW`.
7a. **Directories are followed as far as the text shows them.** `cd`, `pushd`,
   `Set-Location`, `git -C`, literal variables and literal `for` lists are
   resolved in addition to the current directory, which always counts too; every
   other target makes state-dependent commands escalate. A
   directory change inside a sourced file or a program is not seen.
7b. **When git does not answer in time** a rule that needs its answer says
   `REQUIRE_OWNER` where a complete answer may have meant `DENY`. Paths on a share
   of another host are matched by name only, so writing to them needs the owner;
   8.3 short names and trailing dots there are denied.
7c. **Switching branches is not a write to guarded files.** `git checkout old` may
   bring an older `.claude/settings.json` along; only a path taken from another
   tree is judged.
7d. **Restoring guarded files from another tree is judged** (`git checkout main -- .`
   when `.claude/settings.json` differs needs the owner). Trees are compared with
   `git diff-tree`, which touches no index and runs no hook; a partial clone may
   still fetch objects on git versions that ignore `GIT_NO_LAZY_FETCH`.
7e. **Text in a here-document is read as commands too.** `cat > notes.md <<'EOF'`
   with a line `git reset --hard` in it is denied although it only writes text.
7f. **`xargs git ...` gets arguments the text does not show.** Where they could
   change the verdict (`xargs git reset`, `xargs git push`, `xargs git tag`) the
   call escalates, also when the input is only a list of files. Two everyday forms
   stay allowed although hostile input can misuse them: `xargs git branch -d`
   (`-f` on stdin deletes an unmerged branch) and `xargs git fetch` (`+a:a`
   overwrites a branch). `xargs sh -c "git reset {}"`, `parallel` and `watch` are
   not understood.
7g. **Not every way to wrap a command is known.** `ssh`, `docker run`, `uv run`,
   `npx -c`, `tmux`, `su -c'...'` without a space and `env env -S '...'` hide the
   command from SafeGit. `export HUSKY=0` is seen, `declare -x HUSKY=0` is not. Text
   after more than 30,000 characters is only read by the simpler of two parsers.
7h. **Text that a shell turns into a command is not always followed.** Allowed although
   they run a guarded command: computed words in PowerShell
   (`git reset ('--ha'+'rd')`), `source <(echo ...)`, and in `cmd /c`
   `call git ...`, `@git ...`, `g^it ...`, `for /f`, `!X!` and `set HUSKY=0&& git ...`.
   `git diff --output=file` overwrites a file that is not protected.
   Writing to the PowerShell profile is seen as `Add-Content $PROFILE ...` or
   `>> $PROFILE`, but not through another variable, `$($PROFILE)`, `Set-Item`, `Clear-Item`,
   `-OutFile $PROFILE`, `$PSHOME\profile.ps1` or `powershell -c` inside another shell.
8. **Aliases and functions.** `alias gs='git status'` or a shell function
   named `git` is not resolved from a command string. A command invoked
   through an alias is not recognised as git.
9. **Git option coverage is finite.** Flag prefixes are resolved against a
   curated option set per subcommand, and an unknown long option on a
   risk-shaping subcommand escalates. A future git release could add an option
   whose effect SafeGit misjudges - the escalation is the safety net, and the
   option tables are in `gitop.py` for a one-line fix.
10. **Path protection is pattern-based.** A path constructed at runtime
    (`p = ".e" + "nv"`) will not match a pattern. Build-time paths are covered;
    computed paths are not.
11. **`Untracked` counts are directory-level.** For performance, probing uses
    `git status --untracked-files=normal`, so an untracked directory counts as
    one entry, not as the number of files inside it. The evidence field says so
    (`UNTRACKED_ENTRIES_ARE_DIRECTORY_LEVEL`).
12. **Remote state is what the local tracking refs say.** `--force-with-lease`
    is denied when the local view says the remote is ahead. Without a `git
    fetch`, the local view can be stale. Git itself refuses an unsafe lease;
    a plain `--force` is denied unconditionally anyway.
13. **Non-git destruction is out of scope.** `rm -rf src`, `shutil.rmtree`,
    disk tools: SafeGit guards git operations and writes to the paths listed in
    `docs/CONFIGURATION.md`. Adding a general "dangerous command" list would be
    a different product and a weaker promise.

## Approvals

14. **Approvals are not cryptographic.** The store is a normal file owned by
    the same OS user; the digest is integrity, not authenticity. Any process
    running as that user can mint an approval if it has a terminal.
15. **The interactive requirement is a real but limited barrier.** The CLI
    refuses to mint without a TTY, and hook mode never mints. An attacker with
    a pseudo-terminal can still mint.
16. **One approval covers one finding.** A command with two owner-gated
    operations needs two approvals (or two separate commands). This is
    deliberate; it does not mean two approvals can be combined automatically.
17. **A hand-edited store is clamped, not rejected.** `uses_remaining` is
    clamped to the policy maximum on consume; other fields are protected by the
    integrity digest, which an attacker can recompute.

## Policy and evidence

18. **Deleting the policy file downgrades to the built-in `default` profile.**
    An agent cannot write the policy (it is a protected path), but an owner or
    a non-hooked process can delete it. `safegit doctor` reports the source,
    and every receipt records `policy_profile` and `policy_digest`, so a
    downgrade is visible in the audit log.
19. **The audit log can be deleted** by the same user. It is a record, not a
    tamper-proof ledger. Audit queries are best effort: unreadable logs may
    yield empty or partial results, and malformed, non-object, invalid-UTF-8,
    excessively nested or oversized records are skipped. Queries do not
    verify receipt digests. An empty result is not proof that no action occurred.
20. **`action_digest` is an unsalted SHA-256** of the action text. For short,
    guessable commands it is a confirmation oracle; it is not a secret.
21. **Finding messages contain path names.** A denial message names the file it
    blocked (for example a `.env` path). That is intentional - a denial that
    does not say what it blocked is not actionable - but it means the audit
    line and the hook stderr can reveal a path. Contents, credentials and
    environment values are never included.
22. **`commit_preflight` reads the real index** and is bounded: a staged set
    larger than 400 files is sampled for the large-file check (the limitation
    is recorded), and the preflight never stages, unstages or resets anything.

## Product

23. **No GUI, no dashboard, no server.** Local CLI, receipts and an audit log
    only.
24. **No Windows service or scheduled task.** SafeGit runs when a host calls
    it.
25. **The name needs a clearance decision.** Several unrelated projects are
    called `safegit`; see `_owner/NAME_AVAILABILITY.md` in the release
    candidate. This is a documentation and branding problem, not a technical
    one, but it is unresolved.

## Chained commands and the commit content scan

* Only git effects are tracked inside one tool call, not the effects of other
  programs: `find -exec git add`, a script that writes a file and stages it, or
  a generator whose output is not there yet are invisible. The installed
  pre-commit hook (`safegit install githooks`) scans the real index and is the
  second line for these cases.
* Content that already exists in another ref (`merge --squash`,
  `cherry-pick -n`, `checkout <rev> -- <path>`) is not scanned again.
* `commit --pathspec-from-file` is treated as "all tracked files".
* A partly resolved file that still has one conflict marker counts as git
  output, so `merge --abort` may discard that partial resolution.
* `git branch -M a b` / `-C a b` over an existing branch is judged by
  `git.branch.rename`, without checking which commits `b` loses.
* Large commits (64 MB of diff, or more than about four seconds of scanning)
  need the owner instead of passing unscanned.
* A credential typed into the command line itself (commit message, file name)
  is blocked, but the decision object still names the command.
