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

from . import gitstate, proc
from .sequence import ADD_TRACKED, CommitContent, PendingAdd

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
# A pathspec matched nothing yet and the tree holds credential-shaped content.
SCAN_UNMATCHED = "SECRET_CONTENT_SCAN_UNMATCHED_PATHSPEC"
INCOMPLETE = frozenset({SCAN_FAILED, SCAN_TRUNCATED, SCAN_UNMATCHED})

_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def scan_text(text: str) -> list[str]:
    """Return the credential kinds found in ``text`` (sorted, unique)."""
    if "\0" in text:
        # UTF-16 (PowerShell 5.1 redirects): every other byte is NUL.
        text += "\n" + text.replace("\0", "")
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
        self._in_added = False

    def feed(self, line: str) -> None:
        if self._old > 0 or self._new > 0:
            kind = line[:1]
            self._in_added = kind == "+"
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
        if self._in_added:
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
        "--no-relative",
        "-U0",
        *args,
    ]
    scanner = _AddedLineScanner()
    try:
        tree = proc.TreeProcess(
            command,
            cwd=cwd,
            env=gitstate.build_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return {}, [SCAN_FAILED]
    # readline() blocks while ANY process holds the pipe (a clean filter outlives
    # a killed git), so the reader is a daemon thread that can be abandoned.
    process = tree.popen
    stream = process.stdout
    assert stream is not None
    done = threading.Event()

    def read() -> None:
        try:
            for text, continuation in _pieces(stream, deadline, limitations):
                if continuation:
                    scanner.feed_continuation(text)
                else:
                    scanner.feed(text)
            if not limitations and process.wait() != 0:
                limitations.append(SCAN_FAILED)
        except (OSError, ValueError):
            limitations.append(SCAN_FAILED)
        finally:
            done.set()

    threading.Thread(target=read, daemon=True).start()
    finished = done.wait(max(deadline - time.monotonic(), 0.05))
    if not finished or limitations:
        tree.kill_tree()
    tree.close()
    if not finished:
        # The reader may still append to its own lists: report a fresh one.
        return {}, [SCAN_TRUNCATED]
    stream.close()
    return scanner.result(), limitations


def _list_files(
    cwd: str, args: Sequence[str], *, deadline: float, git_executable: str
) -> list[str] | None:
    """``git ls-files`` output relative to the repository root, None on failure."""
    code, stdout, _ = gitstate.run_git(
        ["ls-files", "-z", "--full-name", *args],
        cwd=cwd,
        timeout=max(deadline - time.monotonic(), 0.05),
        env=gitstate.build_env(),
        git_executable=git_executable,
    )
    if code != 0 or len(stdout) >= gitstate.MAX_OUTPUT_CHARS:
        return None
    return [entry for entry in stdout.split("\0") if entry]


def _scan_files(
    top: str, names: Sequence[str], *, deadline: float
) -> tuple[dict[str, list[str]], list[str]]:
    """Scan whole working-tree files (content a pending add would stage)."""
    limitations: list[str] = []
    hits: dict[str, set[str]] = {}
    for relative in names:
        path = os.path.join(top, relative)
        if os.path.islink(path) or not os.path.isfile(path):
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
    stash_applied: bool = False,
    command_text: str = "",
    deadline: float | None = None,
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
) -> tuple[dict[str, list[str]], list[str]]:
    """Scan what a ``git commit`` would record.

    ``adds`` are ``git add`` commands that run earlier in the same tool call:
    their content is not in the index yet.  A pathspec that matches nothing now
    (a ``cd`` or a generator runs first) cannot be scanned as such: the whole
    tree is scanned instead and a hit there makes the result incomplete rather
    than a finding.  Returns (hits, limitations); a failed or bounded probe is
    a limitation, not a pass.
    """
    if deadline is None:
        deadline = time.monotonic() + min(timeout, MAX_SCAN_SECONDS)

    def probe(*args: str) -> tuple[int, str]:
        code, stdout, _ = gitstate.run_git(
            list(args),
            cwd=cwd,
            timeout=max(deadline - time.monotonic(), 0.05),
            env=gitstate.build_env(),
            git_executable=git_executable,
        )
        return code, stdout.strip()

    code, top = probe("rev-parse", "--show-toplevel")
    if code != 0:
        return {}, [SCAN_FAILED]
    # An unborn branch has no HEAD: compare index-tracked files with nothing.
    base = "HEAD" if probe("rev-parse", "--verify", "--quiet", "HEAD")[0] == 0 else _EMPTY_TREE

    hits: dict[str, set[str]] = {}
    limitations: list[str] = []

    def merge(result: tuple[dict[str, list[str]], list[str]]) -> bool:
        found, notes = result
        limitations.extend(note for note in notes if note not in limitations)
        for path, kinds in found.items():
            hits.setdefault(path, set()).update(kinds)
        return bool(found)

    def diff(where: str, *args: str) -> tuple[dict[str, list[str]], list[str]]:
        return _scan_diff(where, args, deadline=deadline, git_executable=git_executable)

    def listing(where: str, *args: str) -> list[str] | None:
        return _list_files(where, args, deadline=deadline, git_executable=git_executable)

    unmatched = False
    if content.index:
        merge(diff(cwd, "--cached"))
    if content.tracked:
        merge(diff(cwd, base, "--"))
    # A widened add already covers a path given to "commit" itself.
    sources = [(cwd, path, True, False) for path in content.paths]
    for add in adds:
        if not add.paths:
            merge(diff(add.cwd, base, "--"))
            if add.kind != ADD_TRACKED:
                ignore = [] if add.include_ignored else ["--exclude-standard"]
                names = listing(add.cwd, "--others", *ignore, "--", ":/")
                merge(({}, [SCAN_FAILED]) if names is None else _scan_files(top, names, deadline=deadline))
        else:
            sources += [
                (add.cwd, path, add.kind == ADD_TRACKED, add.include_ignored) for path in add.paths
            ]
    for where, path, tracked_only, include_ignored in sources:
        tracked = listing(where, "--", path)
        ignore = [] if include_ignored else ["--exclude-standard"]
        others = [] if tracked_only else listing(where, "--others", *ignore, "--", path)
        if tracked:
            merge(diff(where, base, "--", path))
        if others:
            merge(_scan_files(top, others, deadline=deadline))
        if not tracked and not others and not path.startswith((":!", ":^", ":(exclude")):
            unmatched = True
    if unmatched:
        before = set(limitations)
        found, notes = diff(cwd, base, "--")
        names = listing(cwd, "--others", "--exclude-standard", "--", ":/")
        more, more_notes = (
            ({}, [SCAN_FAILED]) if names is None else _scan_files(top, names, deadline=deadline)
        )
        for note in [*notes, *more_notes, *([SCAN_UNMATCHED] if found or more else [])]:
            if note not in before and note not in limitations:
                limitations.append(note)
    if stash_applied and probe("rev-parse", "--verify", "--quiet", "refs/stash")[0] == 0:
        merge(diff(cwd, "stash@{0}^1", "stash@{0}", "--"))
    if command_text and scan_text(command_text):
        # echo <token> > f && git add f && git commit, or a commit message.
        hits.setdefault("(command text)", set()).update(scan_text(command_text))
    return {path: sorted(kinds) for path, kinds in sorted(hits.items())}, limitations


def scan_staged(
    root: str,
    *,
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
) -> tuple[dict[str, list[str]], list[str]]:
    """Scan the index against HEAD (commit preflight)."""
    return scan_commit(root, CommitContent(), timeout=timeout, git_executable=git_executable)
