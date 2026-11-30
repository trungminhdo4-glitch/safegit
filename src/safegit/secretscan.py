"""Credential-shaped content in what a commit is about to record.

Path rules (``.env``, ``*.pem``) miss a token pasted into ``settings.py``.
This module scans the *added* lines of a diff for a small set of
high-confidence credential formats.  It reports the path and the kind of
credential, never the value.  Generic ``password = "..."`` assignments are
deliberately not matched: their false-positive rate would train people to
ignore the guard.
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from collections.abc import Iterator, Sequence
from typing import IO

from . import gitstate
from .sequence import ADD_ALL, ADD_TRACKED, CommitContent, PendingAdd

_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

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

# Cheap literal gate: a line without any of these cannot match a pattern.
_MARKERS: tuple[str, ...] = (
    "AKIA",
    "ASIA",
    "gh",
    "github_pat_",
    "xox",
    "PRIVATE KEY",
    "AIza",
    "k_live_",
)

# A scan that hits one of these bounds is reported as incomplete, never as clean.
MAX_SCAN_BYTES = 64_000_000
MAX_SCAN_SECONDS = 4.0
# Longer lines are read in overlapping pieces so a value cannot hide in a
# minified file or straddle a piece boundary.
_LINE_PIECE = 1_000_000
_PIECE_OVERLAP = 300

SCAN_FAILED = "SECRET_CONTENT_SCAN_FAILED"
SCAN_TRUNCATED = "SECRET_CONTENT_SCAN_TRUNCATED"
INCOMPLETE = frozenset({SCAN_FAILED, SCAN_TRUNCATED})

_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def scan_text(text: str) -> list[str]:
    """Return the credential kinds found in ``text`` (sorted, unique)."""
    if not any(marker in text for marker in _MARKERS):
        return []
    return sorted({kind for kind, pattern in PATTERNS if pattern.search(text)})


class _AddedLineScanner:
    """Incremental unified-diff reader.

    Hunk line counts decide what is content: an added line that itself starts
    with ``++ `` renders as ``+++ ...`` and must not be read as a file header.
    """

    def __init__(self) -> None:
        self.hits: dict[str, set[str]] = {}
        self._path = ""
        self._old = 0
        self._new = 0

    def feed(self, line: str) -> None:
        if self._old > 0 or self._new > 0:
            kind = line[:1]
            if kind == "+":
                self._new -= 1
                self._record(line[1:])
                return
            if kind == "-":
                self._old -= 1
                return
            if kind == "\\":
                return
            self._old -= 1
            self._new -= 1
            return
        match = _HUNK.match(line)
        if match:
            self._old = int(match.group(1) or "1")
            self._new = int(match.group(2) or "1")
        elif line.startswith("+++ "):
            self._path = line[4:].strip().removeprefix("b/")

    def feed_continuation(self, text: str) -> None:
        self._record(text)

    def _record(self, text: str) -> None:
        kinds = scan_text(text)
        if kinds:
            self.hits.setdefault(self._path or "(unknown path)", set()).update(kinds)

    def result(self) -> dict[str, list[str]]:
        return {path: sorted(kinds) for path, kinds in sorted(self.hits.items())}


def scan_added_lines(diff: str) -> dict[str, list[str]]:
    """Map path -> credential kinds for lines added in a unified diff."""
    scanner = _AddedLineScanner()
    for line in diff.split("\n"):
        scanner.feed(line)
    return scanner.result()


def _pieces(stream: IO[bytes], deadline: float, limitations: list[str]) -> Iterator[tuple[str, bool]]:
    """Yield (text, is_continuation) pieces of a byte stream within the bounds."""
    seen = 0
    tail = b""
    continuing = False
    while True:
        raw = stream.readline(_LINE_PIECE)
        if not raw:
            return
        seen += len(raw)
        if seen > MAX_SCAN_BYTES or time.monotonic() > deadline:
            limitations.append(SCAN_TRUNCATED)
            return
        complete = raw.endswith(b"\n")
        data = tail + raw if continuing else raw
        yield data.rstrip(b"\r\n").decode("utf-8", "replace"), continuing
        tail = b"" if complete else raw[-_PIECE_OVERLAP:]
        continuing = not complete


def _scan_diff(
    cwd: str,
    args: Sequence[str],
    *,
    deadline: float,
    git_executable: str,
) -> tuple[dict[str, list[str]], list[str]]:
    """Stream one ``git diff`` through the scanner."""
    limitations: list[str] = []
    command = [
        git_executable,
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.quotePath=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        # "-diff" in .gitattributes or a NUL byte must not hide the content.
        "--text",
        "--submodule=short",
        "-U0",
        *args,
    ]
    scanner = _AddedLineScanner()
    try:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            env=gitstate.build_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return {}, [SCAN_FAILED]
    # readline() blocks; the timer guarantees the deadline even when git hangs.
    timer = threading.Timer(max(deadline - time.monotonic(), 0.05), process.kill)
    timer.start()
    try:
        assert process.stdout is not None
        for text, continuation in _pieces(process.stdout, deadline, limitations):
            if continuation:
                scanner.feed_continuation(text)
            else:
                scanner.feed(text)
        if limitations:
            process.kill()
        process.stdout.close()
        code = process.wait()
    finally:
        timer.cancel()
    if code != 0 and not limitations:
        limitations.append(SCAN_FAILED)
    return scanner.result(), limitations


def _scan_untracked(
    add: PendingAdd,
    *,
    deadline: float,
    git_executable: str,
) -> tuple[dict[str, list[str]], list[str]]:
    """Scan untracked files that a pending ``git add`` would stage."""
    args = ["ls-files", "--others", "-z", "--full-name"]
    if not add.include_ignored:
        args.append("--exclude-standard")
    if add.kind == ADD_ALL:
        args.append(":/")
    else:
        args += ["--", *add.paths]
    run = {"cwd": add.cwd, "env": gitstate.build_env(), "git_executable": git_executable}
    timeout = max(deadline - time.monotonic(), 0.05)
    code, top, _ = gitstate.run_git(["rev-parse", "--show-toplevel"], timeout=timeout, **run)
    if code != 0:
        return {}, [SCAN_FAILED]
    code, stdout, _ = gitstate.run_git(args, timeout=timeout, **run)
    if code != 0:
        return {}, [SCAN_FAILED]
    limitations: list[str] = []
    if len(stdout) >= gitstate.MAX_OUTPUT_CHARS:
        limitations.append(SCAN_TRUNCATED)
    hits: dict[str, set[str]] = {}
    for relative in stdout.split("\0"):
        path = os.path.join(top.strip(), relative)
        if not relative or os.path.islink(path) or not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as handle:
                for text, _ in _pieces(handle, deadline, limitations):
                    kinds = scan_text(text)
                    if kinds:
                        hits.setdefault(relative, set()).update(kinds)
        except OSError:
            limitations.append(SCAN_FAILED)
        if limitations:
            break
    return {path: sorted(kinds) for path, kinds in sorted(hits.items())}, limitations


def scan_commit(
    cwd: str,
    content: CommitContent,
    adds: Sequence[PendingAdd] = (),
    *,
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
) -> tuple[dict[str, list[str]], list[str]]:
    """Scan what a ``git commit`` would record.

    ``adds`` are ``git add`` commands that run earlier in the same tool call:
    their content is not in the index yet.  Returns (hits, limitations); a
    failed or bounded probe is a limitation, not a pass.
    """
    deadline = time.monotonic() + min(timeout, MAX_SCAN_SECONDS)
    code, _, _ = gitstate.run_git(
        ["rev-parse", "--verify", "--quiet", "HEAD"],
        cwd=cwd,
        timeout=timeout,
        env=gitstate.build_env(),
        git_executable=git_executable,
    )
    # An unborn branch has no HEAD: compare index-tracked files with nothing.
    base = "HEAD" if code == 0 else _EMPTY_TREE
    jobs: list[tuple[str, list[str]]] = []
    if content.index:
        jobs.append((cwd, ["--cached"]))
    if content.tracked:
        jobs.append((cwd, [base]))
    if content.paths:
        jobs.append((cwd, [base, "--", *content.paths]))
    for add in adds:
        if add.kind == ADD_ALL or (add.kind == ADD_TRACKED and not add.paths):
            jobs.append((add.cwd, [base]))
        else:
            jobs.append((add.cwd, [base, "--", *add.paths]))
    hits: dict[str, set[str]] = {}
    limitations: list[str] = []
    results = [
        _scan_diff(where, args, deadline=deadline, git_executable=git_executable)
        for where, args in jobs
    ]
    results += [
        _scan_untracked(add, deadline=deadline, git_executable=git_executable)
        for add in adds
        if add.kind != ADD_TRACKED
    ]
    for found, notes in results:
        limitations.extend(note for note in notes if note not in limitations)
        for path, kinds in found.items():
            hits.setdefault(path, set()).update(kinds)
    return {path: sorted(kinds) for path, kinds in sorted(hits.items())}, limitations


def scan_staged(
    root: str,
    *,
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
) -> tuple[dict[str, list[str]], list[str]]:
    """Scan the index against HEAD (commit preflight)."""
    return scan_commit(root, CommitContent(), timeout=timeout, git_executable=git_executable)
