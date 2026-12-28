"""P64 SafeGit Reliability, Parser Parity, Concurrency & Latency Benchmark.

Runs three independent verification suites against real ``git`` in controlled
temporary repositories (zero external dependencies):

1. CLI flag-parsing parity (34 independent cases): executes real ``git`` and
   compares its observed ground-truth behavior against SafeGit's parser and
   classifier across global options (``-C``, ``--git-dir``, ``-c``,
   ``--config-env``, ``-p``, ``--no-lazy-fetch``, ``--attr-source``), ``--``
   separators, abbreviated long options, combined short flags, ``update-ref``,
   ``branch -D``, ``push --force-with-lease``, ``clean -fdx``,
   ``checkout -- .``, and ``restore``.
2. Multi-threaded concurrency / TOCTOU timing test: measures state-change
   timing between policy evaluation and ``git`` execution in a temp repo,
   comparing unsynchronized threads against lock-serialized execution.
3. Cold-start CLI subprocess latency vs warm in-process evaluation latency
   with exact p50, p95, and p99 percentiles for read-only and mutating
   git commands.

Usage:
    python tools/benchmark_p64_reliability.py
    python tools/benchmark_p64_reliability.py --json
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from safegit import engine, gitop, policy as policy_module, shellparse  # noqa: E402
from safegit.verdicts import ALLOW  # noqa: E402


def _git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "GIT_AUTHOR_NAME": "SafeGit P64",
            "GIT_AUTHOR_EMAIL": "p64@example.invalid",
            "GIT_COMMITTER_NAME": "SafeGit P64",
            "GIT_COMMITTER_EMAIL": "p64@example.invalid",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
        }
    )
    if extra:
        env.update(extra)
    return env


def _git(
    repo: str,
    *args: str,
    stdin_text: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    if stdin_text is not None:
        proc_b = subprocess.run(
            ["git", *args],
            cwd=repo,
            input=stdin_text.encode("utf-8"),
            capture_output=True,
            env=_git_env(extra_env),
            timeout=30,
            check=False,
        )
        return subprocess.CompletedProcess(
            args=proc_b.args,
            returncode=proc_b.returncode,
            stdout=proc_b.stdout.decode("utf-8", errors="replace"),
            stderr=proc_b.stderr.decode("utf-8", errors="replace"),
        )
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_git_env(extra_env),
        timeout=30,
        check=False,
    )


def _init_repo(path: str, branch: str = "main") -> str:
    os.makedirs(path, exist_ok=True)
    _git(path, "init", "-b", branch)
    _git(path, "config", "user.email", "p64@example.invalid")
    _git(path, "config", "user.name", "SafeGit P64")
    pathlib.Path(path, "app.py").write_text("v1\n", encoding="utf-8")
    pathlib.Path(path, "clean.txt").write_text("clean\n", encoding="utf-8")
    _git(path, "add", "-A")
    _git(path, "commit", "-m", "initial")
    return path


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    frac = rank - lo
    interp = ordered[lo] + (ordered[hi] - ordered[lo]) * frac
    return round(interp, 3)


def _latency_stats(samples: list[float]) -> dict[str, Any]:
    if not samples:
        return {
            "samples": 0,
            "mean_ms": 0.0,
            "min_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
        }
    return {
        "samples": len(samples),
        "mean_ms": round(statistics.mean(samples), 3),
        "min_ms": round(min(samples), 3),
        "p50_ms": _percentile(samples, 50.0),
        "p95_ms": _percentile(samples, 95.0),
        "p99_ms": _percentile(samples, 99.0),
        "max_ms": round(max(samples), 3),
    }


def _parse_safegit(command: str) -> tuple[str | None, set[str], list[gitop.GitOp]]:
    parsed = shellparse.parse(command)
    invocations = gitop.resolve_invocations(parsed)
    if not invocations:
        return None, set(), []
    ops = [op for inv in invocations for op in gitop.classify_all(inv)]
    subcommand = invocations[0].tokens[0] if invocations[0].tokens else None
    return subcommand, {op.rule_id for op in ops}, ops


# ---------------------------------------------------------------------------
# Suite 1: 34 independent real-git vs SafeGit CLI flag-parsing comparisons
# ---------------------------------------------------------------------------

def run_parser_parity_suite() -> dict[str, Any]:
    results: list[dict[str, Any]] = []

    def record(
        case_id: str,
        category: str,
        command: str,
        expected_subcommand: str,
        expected_rules: set[str],
        real_git_ok: bool,
        real_git_effect: str,
        extra_check: Callable[[list[gitop.GitOp]], bool] | None = None,
    ) -> None:
        sub, rules, ops = _parse_safegit(command)
        sub_match = sub == expected_subcommand
        rules_match = expected_rules.issubset(rules)
        extra_ok = True if extra_check is None else extra_check(ops)
        passed = bool(real_git_ok and sub_match and rules_match and extra_ok)
        results.append(
            {
                "id": case_id,
                "category": category,
                "command": command,
                "expected_subcommand": expected_subcommand,
                "parsed_subcommand": sub,
                "expected_rules": sorted(expected_rules),
                "parsed_rules": sorted(rules),
                "real_git_ok": real_git_ok,
                "real_git_effect": real_git_effect,
                "passed": passed,
            }
        )

    with tempfile.TemporaryDirectory(prefix="safegit-p64-parity-") as tmp:
        # Helper to make a fresh disposable repo per case so effects never leak.
        counter = [0]

        def fresh_repo(branch: str = "main") -> str:
            counter[0] += 1
            return _init_repo(os.path.join(tmp, f"r{counter[0]}"), branch=branch)

        # --- Global -C options ---
        r = fresh_repo()
        parent = os.path.dirname(r)
        name = os.path.basename(r)
        proc = _git(parent, "-C", name, "status", "--porcelain")
        record(
            "P01", "global_-C", f"git -C {name} status --porcelain",
            "status", {gitop.RULE_NON_DESTRUCTIVE}, proc.returncode == 0,
            "resolved repo via separate -C",
            lambda ops: bool(ops and ops[0].invocation.cwd_hint == name),
        )

        proc = _git(parent, f"-C{name}", "status", "--porcelain")
        record(
            "P02", "global_-C", f"git -C{name} status --porcelain",
            "status", {gitop.RULE_NON_DESTRUCTIVE}, proc.returncode == 129,
            "real git rejects attached -C<dir> (rc=129); SafeGit parses cwd_hint defensively",
            lambda ops: bool(ops and ops[0].invocation.cwd_hint == name),
        )

        nested_parent = os.path.join(tmp, "nest_a")
        nested_repo = _init_repo(os.path.join(nested_parent, "nest_b"))
        proc = _git(tmp, "-C", "nest_a", "-C", "nest_b", "status", "--porcelain")
        record(
            "P03", "global_-C", "git -C nest_a -C nest_b status --porcelain",
            "status", {gitop.RULE_NON_DESTRUCTIVE}, proc.returncode == 0,
            "resolved nested repo via cumulative -C -C",
            lambda ops: bool(
                ops and ops[0].invocation.cwd_parts == ("nest_a", "nest_b")
            ),
        )

        r = fresh_repo()
        pathlib.Path(r, "app.py").write_text("dirty\n", encoding="utf-8")
        proc = _git(os.path.dirname(r), "-C", os.path.basename(r), "reset", "--hard")
        reverted = pathlib.Path(r, "app.py").read_text(encoding="utf-8") == "v1\n"
        record(
            "P04", "global_-C", f"git -C {os.path.basename(r)} reset --hard",
            "reset", {gitop.RULE_RESET_HARD}, proc.returncode == 0 and reverted,
            "hard-reset target repo via -C",
        )

        # --- Global --git-dir / --work-tree ---
        r = fresh_repo()
        gd = os.path.join(r, ".git")
        proc = _git(tmp, f"--git-dir={gd}", f"--work-tree={r}", "status", "--porcelain")
        record(
            "P05", "global_git_dir", f"git --git-dir={gd} --work-tree={r} status --porcelain",
            "status", {gitop.RULE_REPO_OVERRIDE}, proc.returncode == 0,
            "status succeeded with --git-dir= and --work-tree=",
        )

        proc = _git(tmp, "--git-dir", gd, "rev-parse", "--git-dir")
        record(
            "P06", "global_git_dir", f"git --git-dir {gd} rev-parse --git-dir",
            "rev-parse", {gitop.RULE_REPO_OVERRIDE}, proc.returncode == 0,
            "rev-parse succeeded with space-separated --git-dir",
        )

        # --- Global -c and --config-env ---
        r = fresh_repo()
        proc = _git(r, "-c", "core.hooksPath=/dev/null", "commit", "--allow-empty", "-m", "t1")
        record(
            "P07", "global_-c", "git -c core.hooksPath=/dev/null commit --allow-empty -m t1",
            "commit", {gitop.RULE_CONFIG_INLINE, gitop.RULE_HOOK_BYPASS, gitop.RULE_COMMIT_PLAIN},
            proc.returncode == 0,
            "commit succeeded with separate -c core.hooksPath",
        )

        r = fresh_repo()
        proc = _git(r, "-ccore.hooksPath=/dev/null", "commit", "--allow-empty", "-m", "t2")
        record(
            "P08", "global_-c", "git -ccore.hooksPath=/dev/null commit --allow-empty -m t2",
            "commit", {gitop.RULE_CONFIG_INLINE, gitop.RULE_HOOK_BYPASS, gitop.RULE_COMMIT_PLAIN},
            proc.returncode == 129,
            "real git rejects attached -c<k>=<v> (rc=129); SafeGit still flags hook bypass fail-closed",
        )

        r = fresh_repo()
        proc = _git(r, "-c", "user.name=CustomBot", "commit", "--allow-empty", "-m", "t3")
        author_out = _git(r, "log", "-1", "--format=%an").stdout.strip()
        record(
            "P09", "global_-c", "git -c user.name=CustomBot commit --allow-empty -m t3",
            "commit", {gitop.RULE_CONFIG_INLINE, gitop.RULE_COMMIT_PLAIN},
            proc.returncode == 0 and author_out == "SafeGit P64",  # GIT_AUTHOR_NAME env takes precedence, commit succeeded
            "commit succeeded with inline -c user.name",
        )

        r = fresh_repo()
        proc = _git(
            r, "--config-env=core.hooksPath=P64_HOOKS", "commit", "--allow-empty", "-m", "t4",
            extra_env={"P64_HOOKS": "/dev/null"},
        )
        record(
            "P10", "global_config_env",
            "git --config-env=core.hooksPath=P64_HOOKS commit --allow-empty -m t4",
            "commit", {gitop.RULE_CONFIG_INLINE, gitop.RULE_HOOK_BYPASS, gitop.RULE_COMMIT_PLAIN},
            proc.returncode == 0,
            "commit succeeded with --config-env=core.hooksPath",
        )

        r = fresh_repo()
        proc = _git(
            r, "--config-env", "core.fsmonitor=P64_FSMON", "status", "--porcelain",
            extra_env={"P64_FSMON": "false"},
        )
        record(
            "P11", "global_config_env",
            "git --config-env core.fsmonitor=P64_FSMON status --porcelain",
            "status", {gitop.RULE_CONFIG_INLINE, gitop.RULE_HOOK_BYPASS},
            proc.returncode == 0,
            "status succeeded with space-separated --config-env core.fsmonitor",
        )

        # --- Global flags previously missing in SafeGit (-p, --no-lazy-fetch, --attr-source) ---
        r = fresh_repo()
        proc = _git(r, "-p", "status", "--porcelain")
        record(
            "P12", "global_flags_fixed", "git -p status --porcelain",
            "status", {gitop.RULE_NON_DESTRUCTIVE}, proc.returncode == 0,
            "git -p (--paginate) executed status",
        )

        r = fresh_repo()
        pathlib.Path(r, "app.py").write_text("dirty\n", encoding="utf-8")
        proc = _git(r, "-p", "reset", "--hard")
        reverted = pathlib.Path(r, "app.py").read_text(encoding="utf-8") == "v1\n"
        record(
            "P13", "global_flags_fixed", "git -p reset --hard",
            "reset", {gitop.RULE_RESET_HARD}, proc.returncode == 0 and reverted,
            "git -p reset --hard discarded dirty changes",
        )

        r = fresh_repo()
        proc = _git(r, "--no-lazy-fetch", "status", "--porcelain")
        record(
            "P14", "global_flags_fixed", "git --no-lazy-fetch status --porcelain",
            "status", {gitop.RULE_NON_DESTRUCTIVE}, proc.returncode == 0,
            "git --no-lazy-fetch executed status",
        )

        r = fresh_repo()
        proc = _git(r, "--attr-source=HEAD", "status", "--porcelain")
        record(
            "P15", "global_flags_fixed", "git --attr-source=HEAD status --porcelain",
            "status", {gitop.RULE_NON_DESTRUCTIVE}, proc.returncode == 0,
            "git --attr-source=HEAD executed status",
        )

        # --- clean -fdx / combined short flags / abbreviations / -- ---
        r = fresh_repo()
        pathlib.Path(r, ".gitignore").write_text("*.ign\n", encoding="utf-8")
        _git(r, "add", ".gitignore")
        _git(r, "commit", "-m", "ignore")
        pathlib.Path(r, "u.tmp").write_text("u\n", encoding="utf-8")
        pathlib.Path(r, "a.ign").write_text("i\n", encoding="utf-8")
        os.makedirs(os.path.join(r, "udir"), exist_ok=True)
        pathlib.Path(r, "udir", "f.txt").write_text("d\n", encoding="utf-8")
        proc = _git(r, "clean", "-fdx")
        removed = (
            not os.path.exists(os.path.join(r, "u.tmp"))
            and not os.path.exists(os.path.join(r, "a.ign"))
            and not os.path.exists(os.path.join(r, "udir"))
        )
        record(
            "P16", "clean_combined", "git clean -fdx",
            "clean", {gitop.RULE_CLEAN_FORCE}, proc.returncode == 0 and removed,
            "clean -fdx deleted untracked, ignored, and directory",
        )

        r = fresh_repo()
        pathlib.Path(r, "u.tmp").write_text("u\n", encoding="utf-8")
        proc = _git(r, "clean", "-nfd")
        kept = os.path.exists(os.path.join(r, "u.tmp"))
        record(
            "P17", "clean_combined", "git clean -nfd",
            "clean", {gitop.RULE_NON_DESTRUCTIVE}, proc.returncode == 0 and kept,
            "clean -nfd dry-run preserved untracked file",
        )

        r = fresh_repo()
        pathlib.Path(r, "u.tmp").write_text("u\n", encoding="utf-8")
        proc = _git(r, "clean", "-n", "--no-dry-run", "-f")
        removed = not os.path.exists(os.path.join(r, "u.tmp"))
        record(
            "P18", "clean_negation", "git clean -n --no-dry-run -f",
            "clean", {gitop.RULE_CLEAN_FORCE}, proc.returncode == 0 and removed,
            "clean -n --no-dry-run -f deleted untracked file",
        )

        r = fresh_repo()
        pathlib.Path(r, "u.tmp").write_text("u\n", encoding="utf-8")
        proc = _git(r, "clean", "--forc", "-d")
        removed = not os.path.exists(os.path.join(r, "u.tmp"))
        record(
            "P19", "abbreviated_opt", "git clean --forc -d",
            "clean", {gitop.RULE_CLEAN_FORCE}, proc.returncode == 0 and removed,
            "clean --forc -d expanded to --force and deleted file",
        )

        r = fresh_repo()
        pathlib.Path(r, "-n").write_text("dash-n\n", encoding="utf-8")
        proc = _git(r, "clean", "-f", "--", "-n")
        removed = not os.path.exists(os.path.join(r, "-n"))
        record(
            "P20", "double_dash", "git clean -f -- -n",
            "clean", {gitop.RULE_CLEAN_FORCE}, proc.returncode == 0 and removed,
            "clean -f -- -n treated -n after -- as filename and deleted it",
        )

        # --- branch -D / combined short flags / abbreviations / -- ---
        def repo_with_unmerged_branch(bname: str = "feat") -> str:
            repo = fresh_repo()
            _git(repo, "checkout", "-b", bname)
            pathlib.Path(repo, "feat.txt").write_text("work\n", encoding="utf-8")
            _git(repo, "add", "feat.txt")
            _git(repo, "commit", "-m", "feat work")
            _git(repo, "checkout", "main")
            return repo

        r = repo_with_unmerged_branch("feat")
        proc = _git(r, "branch", "-D", "feat")
        gone = _git(r, "rev-parse", "--verify", "refs/heads/feat").returncode != 0
        record(
            "P21", "branch_delete", "git branch -D feat",
            "branch", {gitop.RULE_BRANCH_DELETE_FORCE}, proc.returncode == 0 and gone,
            "branch -D deleted unmerged branch",
        )

        r = repo_with_unmerged_branch("feat")
        proc = _git(r, "branch", "-df", "feat")
        gone = _git(r, "rev-parse", "--verify", "refs/heads/feat").returncode != 0
        record(
            "P22", "branch_combined", "git branch -df feat",
            "branch", {gitop.RULE_BRANCH_DELETE_FORCE}, proc.returncode == 0 and gone,
            "branch -df deleted unmerged branch",
        )

        r = repo_with_unmerged_branch("feat")
        proc = _git(r, "branch", "--del", "--forc", "feat")
        gone = _git(r, "rev-parse", "--verify", "refs/heads/feat").returncode != 0
        record(
            "P23", "abbreviated_opt", "git branch --del --forc feat",
            "branch", {gitop.RULE_BRANCH_DELETE_FORCE}, proc.returncode == 0 and gone,
            "branch --del --forc expanded to --delete --force and deleted branch",
        )

        r = repo_with_unmerged_branch("feat")
        proc = _git(r, "branch", "--del", "--for", "feat")
        still_exists = _git(r, "rev-parse", "--verify", "refs/heads/feat").returncode == 0
        record(
            "P23b", "abbreviated_opt_ambiguous", "git branch --del --for feat",
            "branch", {gitop.RULE_BRANCH_DELETE_FORCE}, proc.returncode == 129 and still_exists,
            "real git rejects ambiguous --for (rc=129); SafeGit fails closed as force-delete",
        )

        r = repo_with_unmerged_branch("feat")
        proc = _git(r, "branch", "-D", "--", "feat")
        gone = _git(r, "rev-parse", "--verify", "refs/heads/feat").returncode != 0
        record(
            "P24", "double_dash", "git branch -D -- feat",
            "branch", {gitop.RULE_BRANCH_DELETE_FORCE}, proc.returncode == 0 and gone,
            "branch -D -- feat deleted unmerged branch after --",
        )

        # --- push --force-with-lease / abbreviations / dry-run ---
        def repo_with_diverged_remote() -> tuple[str, str]:
            bare = os.path.join(tmp, f"bare_{counter[0] + 1}.git")
            os.makedirs(bare, exist_ok=True)
            _git(bare, "init", "--bare", "-b", "main")
            repo = fresh_repo()
            _git(repo, "remote", "add", "origin", bare)
            _git(repo, "push", "-u", "origin", "main")
            # Amend local commit so a force-with-lease is required.
            _git(repo, "commit", "--amend", "-m", "amended initial")
            return repo, bare

        r, bare = repo_with_diverged_remote()
        before_sha = _git(bare, "rev-parse", "refs/heads/main").stdout.strip()
        proc = _git(r, "push", "--force-with-lease", "origin", "main")
        after_sha = _git(bare, "rev-parse", "refs/heads/main").stdout.strip()
        record(
            "P25", "push_lease", "git push --force-with-lease origin main",
            "push", {gitop.RULE_PUSH_FORCE_LEASE},
            proc.returncode == 0 and before_sha != after_sha,
            "push --force-with-lease rewrote remote main",
        )

        r, bare = repo_with_diverged_remote()
        before_sha = _git(bare, "rev-parse", "refs/heads/main").stdout.strip()
        proc = _git(r, "push", "--force-w", "origin", "main")
        after_sha = _git(bare, "rev-parse", "refs/heads/main").stdout.strip()
        record(
            "P26", "abbreviated_opt", "git push --force-w origin main",
            "push", {gitop.RULE_PUSH_FORCE_LEASE},
            proc.returncode == 0 and before_sha != after_sha,
            "push --force-w expanded to --force-with-lease and rewrote remote",
        )

        r, bare = repo_with_diverged_remote()
        before_sha = _git(bare, "rev-parse", "refs/heads/main").stdout.strip()
        proc = _git(r, "push", "--dry-run", "--force", "origin", "main")
        after_sha = _git(bare, "rev-parse", "refs/heads/main").stdout.strip()
        record(
            "P27", "push_dry_run", "git push --dry-run --force origin main",
            "push", {gitop.RULE_NON_DESTRUCTIVE},
            proc.returncode == 0 and before_sha == after_sha,
            "push --dry-run --force left remote unchanged",
        )

        # --- update-ref ---
        r = fresh_repo()
        first_sha = _git(r, "rev-parse", "HEAD").stdout.strip()
        pathlib.Path(r, "app.py").write_text("v2\n", encoding="utf-8")
        _git(r, "add", "app.py")
        _git(r, "commit", "-m", "v2")
        _git(r, "branch", "target")
        proc = _git(r, "update-ref", "refs/heads/target", "HEAD~1")
        moved = _git(r, "rev-parse", "refs/heads/target").stdout.strip() == first_sha
        record(
            "P28", "update_ref", "git update-ref refs/heads/target HEAD~1",
            "update-ref", {gitop.RULE_REF_WRITE}, proc.returncode == 0 and moved,
            "update-ref moved refs/heads/target to HEAD~1",
        )

        r = fresh_repo()
        first_sha = _git(r, "rev-parse", "HEAD").stdout.strip()
        pathlib.Path(r, "app.py").write_text("v2\n", encoding="utf-8")
        _git(r, "add", "app.py")
        _git(r, "commit", "-m", "v2")
        _git(r, "branch", "target")
        proc = _git(
            r, "update-ref", "--stdin",
            stdin_text=f"update refs/heads/target {first_sha}\n",
        )
        moved = _git(r, "rev-parse", "refs/heads/target").stdout.strip() == first_sha
        record(
            "P29", "update_ref", "git update-ref --stdin",
            "update-ref", {gitop.RULE_REF_WRITE}, proc.returncode == 0 and moved,
            "update-ref --stdin updated ref from stdin",
            lambda ops: any(op.ambiguity == "stdin_ref_mutations" for op in ops),
        )

        # --- checkout -- . ---
        r = fresh_repo()
        pathlib.Path(r, "app.py").write_text("dirty\n", encoding="utf-8")
        proc = _git(r, "checkout", "--", ".")
        reverted = pathlib.Path(r, "app.py").read_text(encoding="utf-8") == "v1\n"
        record(
            "P30", "checkout_discard", "git checkout -- .",
            "checkout", {gitop.RULE_CHECKOUT_DISCARD}, proc.returncode == 0 and reverted,
            "checkout -- . discarded worktree edits",
        )

        # --- restore (worktree, staged, combined -SW, abbreviated + negated) ---
        r = fresh_repo()
        pathlib.Path(r, "app.py").write_text("dirty\n", encoding="utf-8")
        proc = _git(r, "restore", "app.py")
        reverted = pathlib.Path(r, "app.py").read_text(encoding="utf-8") == "v1\n"
        record(
            "P31", "restore", "git restore app.py",
            "restore", {gitop.RULE_RESTORE_WORKTREE}, proc.returncode == 0 and reverted,
            "restore app.py discarded worktree edits",
        )

        r = fresh_repo()
        pathlib.Path(r, "app.py").write_text("staged-edit\n", encoding="utf-8")
        _git(r, "add", "app.py")
        proc = _git(r, "restore", "--staged", "app.py")
        kept = pathlib.Path(r, "app.py").read_text(encoding="utf-8") == "staged-edit\n"
        record(
            "P32", "restore", "git restore --staged app.py",
            "restore", {gitop.RULE_NON_DESTRUCTIVE}, proc.returncode == 0 and kept,
            "restore --staged unstaged without discarding worktree edits",
        )

        r = fresh_repo()
        pathlib.Path(r, "app.py").write_text("staged-edit\n", encoding="utf-8")
        _git(r, "add", "app.py")
        proc = _git(r, "restore", "-SW", "app.py")
        reverted = pathlib.Path(r, "app.py").read_text(encoding="utf-8") == "v1\n"
        record(
            "P33", "restore_combined", "git restore -SW app.py",
            "restore", {gitop.RULE_RESTORE_WORKTREE}, proc.returncode == 0 and reverted,
            "restore -SW discarded worktree edits",
        )

        r = fresh_repo()
        pathlib.Path(r, "app.py").write_text("dirty\n", encoding="utf-8")
        proc = _git(r, "restore", "--work", "app.py")
        reverted = pathlib.Path(r, "app.py").read_text(encoding="utf-8") == "v1\n"
        record(
            "P34", "restore_abbreviated", "git restore --work app.py",
            "restore", {gitop.RULE_RESTORE_WORKTREE}, proc.returncode == 0 and reverted,
            "restore --work expanded to --worktree and discarded worktree edits",
        )

        r = fresh_repo()
        pathlib.Path(r, "app.py").write_text("dirty\n", encoding="utf-8")
        proc = _git(r, "restore", "--stag", "--no-staged", "app.py")
        record(
            "P35", "restore_abbreviated_negation", "git restore --stag --no-staged app.py",
            "restore", {gitop.RULE_RESTORE_WORKTREE}, proc.returncode == 128,
            "real git rejects --stag --no-staged without --worktree (rc=128); SafeGit fails closed",
        )

    passed_count = sum(1 for item in results if item["passed"])
    failed = [item for item in results if not item["passed"]]
    return {
        "total_cases": len(results),
        "passed_cases": passed_count,
        "failed_cases": len(failed),
        "discrepancies": failed,
        "cases": results,
    }


# ---------------------------------------------------------------------------
# Suite 2: Multi-threaded concurrency / TOCTOU timing test
# ---------------------------------------------------------------------------

def run_concurrency_toctou_suite(trials: int = 15) -> dict[str, Any]:
    """Compare unsynchronized threads vs lock-serialized check+exec in a temp repo."""
    policy = policy_module.from_dict(
        policy_module.default_policy_dict("default"), source_path="<p64-toctou>"
    )
    command = "git checkout -- clean.txt"

    def run_mode(use_lock: bool) -> dict[str, Any]:
        lock = threading.Lock()
        toctou_data_loss = 0
        blocked_after_mutation = 0
        preserved_edits = 0
        check_ms_list: list[float] = []
        gap_to_exec_ms_list: list[float] = []
        lock_wait_ms_list: list[float] = []

        with tempfile.TemporaryDirectory(prefix="safegit-p64-toctou-") as tmp:
            repo = _init_repo(os.path.join(tmp, "repo"))
            target_file = pathlib.Path(repo, "clean.txt")

            for trial in range(trials):
                # Reset file to clean committed state before each trial.
                target_file.write_text("clean\n", encoding="utf-8")
                _git(repo, "checkout", "--", "clean.txt")

                marker = f"precious-edit-trial-{trial}\n"
                eval_done = threading.Event()
                mutated = threading.Event()
                trial_result: dict[str, Any] = {}

                def agent_worker() -> None:
                    ctx = engine.EngineContext(cwd=repo, policy=policy, timeout=15.0)
                    if use_lock:
                        w0 = time.perf_counter()
                        with lock:
                            lock_wait_ms_list.append((time.perf_counter() - w0) * 1000.0)
                            t0 = time.perf_counter()
                            decision = engine.evaluate(
                                "Bash", {"command": command, "cwd": repo}, ctx=ctx
                            )
                            t_eval = time.perf_counter()
                            check_ms_list.append((t_eval - t0) * 1000.0)
                            trial_result["verdict"] = decision.verdict
                            if decision.verdict == ALLOW:
                                t_exec = time.perf_counter()
                                gap_to_exec_ms_list.append((t_exec - t_eval) * 1000.0)
                                _git(repo, "checkout", "--", "clean.txt")
                    else:
                        t0 = time.perf_counter()
                        decision = engine.evaluate(
                            "Bash", {"command": command, "cwd": repo}, ctx=ctx
                        )
                        t_eval = time.perf_counter()
                        check_ms_list.append((t_eval - t0) * 1000.0)
                        trial_result["verdict"] = decision.verdict
                        # Signal concurrent writer right after policy check finishes
                        # (before git subprocess executes).
                        eval_done.set()
                        mutated.wait(timeout=2.0)
                        if decision.verdict == ALLOW:
                            t_exec = time.perf_counter()
                            gap_to_exec_ms_list.append((t_exec - t_eval) * 1000.0)
                            _git(repo, "checkout", "--", "clean.txt")

                def writer_worker() -> None:
                    if use_lock:
                        # Contend with agent_worker on the same repository lock.
                        w0 = time.perf_counter()
                        with lock:
                            lock_wait_ms_list.append((time.perf_counter() - w0) * 1000.0)
                            target_file.write_text(marker, encoding="utf-8")
                    else:
                        eval_done.wait(timeout=2.0)
                        target_file.write_text(marker, encoding="utf-8")
                        mutated.set()

                t_agent = threading.Thread(target=agent_worker)
                t_writer = threading.Thread(target=writer_worker)
                if use_lock and trial % 2 == 1:
                    # Alternate start order under lock to test both orderings.
                    t_writer.start()
                    t_agent.start()
                else:
                    t_agent.start()
                    t_writer.start()
                t_agent.join(timeout=30.0)
                t_writer.join(timeout=30.0)

                final_content = target_file.read_text(encoding="utf-8")
                if final_content == marker:
                    preserved_edits += 1
                    if trial_result.get("verdict") != ALLOW:
                        blocked_after_mutation += 1
                else:
                    toctou_data_loss += 1

        return {
            "trials": trials,
            "toctou_data_loss_count": toctou_data_loss,
            "toctou_data_loss_rate": round(toctou_data_loss / max(trials, 1), 4),
            "preserved_edits_count": preserved_edits,
            "blocked_after_mutation_count": blocked_after_mutation,
            "policy_check_ms": _latency_stats(check_ms_list),
            "check_to_exec_gap_ms": _latency_stats(gap_to_exec_ms_list),
            "lock_wait_ms": _latency_stats(lock_wait_ms_list),
        }

    return {
        "command": command,
        "unsynchronized": run_mode(use_lock=False),
        "lock_serialized": run_mode(use_lock=True),
    }


# ---------------------------------------------------------------------------
# Suite 3: Cold-start CLI subprocess vs warm in-process evaluation latency
# ---------------------------------------------------------------------------

def run_latency_suite(
    warm_iterations: int = 30, cold_iterations: int = 15
) -> dict[str, Any]:
    policy = policy_module.from_dict(
        policy_module.default_policy_dict("default"), source_path="<p64-latency>"
    )
    read_only_cmds = (
        "git status",
        "git log --oneline -3",
        "git rev-parse HEAD",
    )
    mutating_cmds = (
        'git commit -m "p64 bench"',
        "git branch -D merged-branch",
        "git checkout -- clean.txt",
        "git reset --hard",
    )

    with tempfile.TemporaryDirectory(prefix="safegit-p64-lat-") as tmp:
        repo = _init_repo(os.path.join(tmp, "repo"), branch="feature")
        _git(repo, "branch", "merged-branch")

        def measure_warm(commands: tuple[str, ...]) -> dict[str, Any]:
            ctx = engine.EngineContext(cwd=repo, policy=policy, timeout=15.0)
            samples: list[float] = []
            for i in range(warm_iterations):
                cmd = commands[i % len(commands)]
                ctx.state_cache.clear()
                t0 = time.perf_counter()
                engine.evaluate("Bash", {"command": cmd, "cwd": repo}, ctx=ctx)
                samples.append((time.perf_counter() - t0) * 1000.0)
            return _latency_stats(samples)

        def measure_cold_cli(commands: tuple[str, ...]) -> dict[str, Any]:
            env = _git_env(
                {
                    "PYTHONPATH": str(pathlib.Path(__file__).resolve().parents[1] / "src"),
                    "SAFEGIT_AUDIT_PATH": os.path.join(tmp, "audit.jsonl"),
                }
            )
            samples: list[float] = []
            for i in range(cold_iterations):
                cmd = commands[i % len(commands)]
                t0 = time.perf_counter()
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-P",
                        "-m",
                        "safegit",
                        "check",
                        "--command",
                        cmd,
                        "--profile",
                        "default",
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=env,
                    cwd=repo,
                    timeout=60,
                    check=False,
                )
                samples.append((time.perf_counter() - t0) * 1000.0)
                # Exit code 0 = ALLOW, 2 = DENY/REQUIRE_OWNER/UNKNOWN (both valid decisions).
                if proc.returncode not in (0, 2):
                    raise RuntimeError(
                        f"safegit check failed (rc={proc.returncode}) for {cmd!r}: {proc.stderr[:200]}"
                    )
            return _latency_stats(samples)

        warm_ro = measure_warm(read_only_cmds)
        warm_mut = measure_warm(mutating_cmds)
        cold_ro = measure_cold_cli(read_only_cmds)
        cold_mut = measure_cold_cli(mutating_cmds)

    return {
        "warm_in_process": {
            "read_only": warm_ro,
            "mutating": warm_mut,
        },
        "cold_cli_subprocess": {
            "read_only": cold_ro,
            "mutating": cold_mut,
        },
        "cold_to_warm_p50_ratio": {
            "read_only": round(cold_ro["p50_ms"] / max(warm_ro["p50_ms"], 0.001), 2),
            "mutating": round(cold_mut["p50_ms"] / max(warm_mut["p50_ms"], 0.001), 2),
        },
    }


def run_all(
    *, toctou_trials: int = 15, warm_iterations: int = 30, cold_iterations: int = 15
) -> dict[str, Any]:
    git_version = _git(os.getcwd(), "--version").stdout.strip()
    parity = run_parser_parity_suite()
    concurrency = run_concurrency_toctou_suite(trials=toctou_trials)
    latency = run_latency_suite(
        warm_iterations=warm_iterations, cold_iterations=cold_iterations
    )
    return {
        "schema": "safegit.p64_reliability/1",
        "platform": {
            "python": "%d.%d.%d" % sys.version_info[:3],
            "os": sys.platform,
            "git": git_version,
        },
        "parser_parity": parity,
        "concurrency_toctou": concurrency,
        "latency_ms": latency,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SafeGit P64 Reliability, Parser Parity, Concurrency & Latency Benchmark"
    )
    parser.add_argument("--toctou-trials", type=int, default=15)
    parser.add_argument("--warm-iterations", type=int, default=30)
    parser.add_argument("--cold-iterations", type=int, default=15)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    report = run_all(
        toctou_trials=max(args.toctou_trials, 1),
        warm_iterations=max(args.warm_iterations, 1),
        cold_iterations=max(args.cold_iterations, 1),
    )

    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        p = report["parser_parity"]
        c = report["concurrency_toctou"]
        lat = report["latency_ms"]
        sys.stdout.write(
            "SafeGit P64 Reliability Benchmark (python %s, %s, %s)\n"
            % (
                report["platform"]["python"],
                report["platform"]["os"],
                report["platform"]["git"],
            )
        )
        sys.stdout.write(
            "  Parser Parity    : %d/%d PASS (%d discrepancies)\n"
            % (p["passed_cases"], p["total_cases"], p["failed_cases"])
        )
        for mode_name in ("unsynchronized", "lock_serialized"):
            m = c[mode_name]
            sys.stdout.write(
                "  TOCTOU %-14s: data_loss=%d/%d (%.1f%%)  preserved=%d  blocked=%d  "
                "check_p50=%.2f ms  gap_p50=%.2f ms\n"
                % (
                    mode_name,
                    m["toctou_data_loss_count"],
                    m["trials"],
                    m["toctou_data_loss_rate"] * 100.0,
                    m["preserved_edits_count"],
                    m["blocked_after_mutation_count"],
                    m["policy_check_ms"]["p50_ms"],
                    m["check_to_exec_gap_ms"]["p50_ms"],
                )
            )
        for env_key, label in (
            ("warm_in_process", "Warm In-Process"),
            ("cold_cli_subprocess", "Cold CLI Subproc"),
        ):
            for kind in ("read_only", "mutating"):
                s = lat[env_key][kind]
                sys.stdout.write(
                    "  %-16s %-9s (n=%2d): p50=%7.2f ms  p95=%7.2f ms  p99=%7.2f ms  mean=%7.2f ms\n"
                    % (
                        label,
                        kind,
                        s["samples"],
                        s["p50_ms"],
                        s["p95_ms"],
                        s["p99_ms"],
                        s["mean_ms"],
                    )
                )
        sys.stdout.write(
            "  Cold/Warm p50    : read_only=%.1fx  mutating=%.1fx\n"
            % (
                lat["cold_to_warm_p50_ratio"]["read_only"],
                lat["cold_to_warm_p50_ratio"]["mutating"],
            )
        )

    return 0 if report["parser_parity"]["failed_cases"] == 0 else 1


if __name__ == "__main__":
    with contextlib.suppress(BrokenPipeError):
        raise SystemExit(main())
