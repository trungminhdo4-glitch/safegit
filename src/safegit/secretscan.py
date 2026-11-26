"""Credential-shaped content in what a commit is about to record.

Path rules (``.env``, ``*.pem``) miss a token pasted into ``settings.py``.
This module scans the *added* lines of a diff for a small set of
high-confidence credential formats.  It reports the path and the kind of
credential, never the value.  Generic ``password = "..."`` assignments are
deliberately not matched: their false-positive rate would train people to
ignore the guard.
"""

from __future__ import annotations

import re

from . import gitstate

# (kind, pattern). Each pattern is anchored on a vendor-specific prefix.
PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("github_fine_grained_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("private_key_block", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_live_key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b")),
)

# Upper bound on diff text scanned per decision (bytes of diff output).
MAX_SCAN_CHARS = 2_000_000


def scan_text(text: str) -> list[str]:
    """Return the credential kinds found in ``text`` (sorted, unique)."""
    return sorted({kind for kind, pattern in PATTERNS if pattern.search(text)})


def scan_added_lines(diff: str) -> dict[str, list[str]]:
    """Map path -> credential kinds for lines added in a unified diff."""
    hits: dict[str, set[str]] = {}
    current = ""
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            current = target.removeprefix("b/")
            continue
        if line.startswith("+") and not line.startswith("+++"):
            kinds = scan_text(line[1:])
            if kinds and current and current != "/dev/null":
                hits.setdefault(current, set()).update(kinds)
    return {path: sorted(kinds) for path, kinds in sorted(hits.items())}


def scan_repo_diff(
    root: str,
    *,
    include_worktree: bool = False,
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
) -> tuple[dict[str, list[str]], list[str]]:
    """Scan what ``git commit`` would record.

    ``include_worktree`` covers ``commit -a``: tracked changes that are not
    staged yet are committed too, so the diff is taken against ``HEAD``.
    Returns (hits, limitations).  A failed probe is a limitation, not a pass.
    """
    limitations: list[str] = []
    args = ["diff", "--no-color", "--no-ext-diff", "--no-textconv", "-U0"]
    if include_worktree:
        code, _, _ = gitstate.run_git(
            ["rev-parse", "--verify", "--quiet", "HEAD"],
            cwd=root,
            timeout=timeout,
            env=gitstate.build_env(),
            git_executable=git_executable,
        )
        args += ["HEAD"] if code == 0 else ["--cached"]
    else:
        args += ["--cached"]
    code, stdout, _ = gitstate.run_git(
        args, cwd=root, timeout=timeout, env=gitstate.build_env(), git_executable=git_executable
    )
    if code != 0:
        return {}, ["SECRET_CONTENT_SCAN_FAILED"]
    if len(stdout) > MAX_SCAN_CHARS:
        stdout = stdout[:MAX_SCAN_CHARS]
        limitations.append("SECRET_CONTENT_SCAN_TRUNCATED")
    return scan_added_lines(stdout), limitations
