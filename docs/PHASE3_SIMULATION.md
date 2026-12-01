# Policy simulation without approval consumption

`python -m safegit check --command "git status" --cwd C:/path/to/repo --simulate --json`

`--simulate` evaluates the existing policy against current repository state. It
ignores outstanding owner approvals and never reads or consumes the approval store.
It emits an in-memory receipt but does not append to the audit log. JSON includes
`simulation: true` and `authorization: "NOT_GRANTED"`; verdict exit codes are the
same as regular `check`. This is inspection evidence, never an execution receipt.
The flag is deliberately absent from `hook` and cannot disable enforcement there.

Regular `check` retains its existing behavior: it may consume a matching single-use
approval and writes an audit receipt when enabled. `--no-approvals` alone still
produces an audit receipt; use `--simulate` for side-effect-free policy inspection.
Neither command executes the judged action. Git probes still execute read-only Git
commands, and commit preflight can inspect the index under its existing limits.
This is not an OS sandbox and does not verify external authority.

The accompanying engine fix resolves the owning worktree before matching writes
under existing `.git` descendants such as `.git/hooks`. Such writes already matched
the protected-path policy's intent; they could previously lose the repository
prefix and incorrectly receive ALLOW. No policy values or approval semantics change.

Regression commands from the SafeGit source checkout:

```powershell
python -m unittest discover -s tests -p 'test_check_simulation.py'
python -m unittest discover -s tests -p 'test_git_metadata_paths.py'
python -m unittest discover -s tests -p 'test_*.py'
```

Rollback: restore only `src/safegit/cli.py` and `src/safegit/engine.py` from their
verified checkpoint after checking for later owner changes. Removing the metadata
fix restores a known safety bug and is not recommended. No installed executable,
hook configuration, policy, approval store or user-global setting was changed by
this source patch. Rebuilding/deploying the installed guard is a separate action.
