"""Read-only repository state probing.

SafeGit's differentiating property is that decisions are made with
knowledge of the actual repository state, not only the command text.  This
module collects that state with bounded, read-only git calls and returns an
explicit "unavailable" result when it cannot.  It never mutates a
repository, never prompts, and never writes to the index.

All calls use a scrubbed environment (``GIT_DIR``, ``GIT_WORK_TREE``,
``GIT_INDEX_FILE`` and friends are removed) so that an agent cannot redirect
the probe with environment variables, and a hard timeout so a guard can
never hang a tool call.
"""

from __future__ import annotations

import contextlib
import contextvars
import dataclasses
import os
import pathlib
import re
import subprocess
import time
from collections.abc import Iterator
from typing import Any

from . import proc, shellscope

DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_BUDGET_SECONDS = 6.0
MIN_TIMEOUT_SECONDS = 0.2
STATE_REASON_BUDGET = "GIT_PROBE_BUDGET_EXCEEDED"
MAX_STDERR_CHARS = 400
MAX_OUTPUT_CHARS = 4_000_000

_SCRUBBED_ENV_PREFIXES = ("GIT_",)
_SCRUBBED_ENV_NAMES = frozenset(
    {
        "HOME",
        "XDG_CONFIG_HOME",
        "SSH_ASKPASS",
        "GIT_ASKPASS",
    }
)
_KEEP_ENV_NAMES = frozenset(
    {
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_TRACE",
    }
)

STATE_REASON_OK = "OK"
STATE_REASON_NO_GIT = "GIT_NOT_FOUND"
STATE_REASON_NOT_A_REPO = "NOT_A_GIT_REPOSITORY"
STATE_REASON_TIMEOUT = "GIT_PROBE_TIMEOUT"
STATE_REASON_ERROR = "GIT_PROBE_ERROR"


@dataclasses.dataclass(frozen=True)
class RepoState:
    available: bool
    reason: str
    root: str = ""
    git_dir: str = ""
    common_dir: str = ""
    branch: str = ""
    head: str = ""
    detached: bool = False
    unborn: bool = False
    staged: int = 0
    unstaged: int = 0
    untracked: int = 0
    conflicted: int = 0
    stash_count: int = 0
    worktrees: tuple[str, ...] = ()
    default_branch: str = ""
    upstream: str = ""
    ahead: int = -1
    behind: int = -1
    limitations: tuple[str, ...] = ()
    status_probed: bool = True

    @property
    def work_in_progress(self) -> int:
        return self.staged + self.unstaged + self.untracked

    @property
    def is_dirty(self) -> bool:
        return self.work_in_progress > 0 or self.conflicted > 0

    def to_dict(self) -> dict[str, object]:
        return {
            "available": self.available,
            "reason": self.reason,
            "root": self.root,
            "branch": self.branch,
            "head": self.head,
            "detached": self.detached,
            "unborn": self.unborn,
            "staged": self.staged,
            "unstaged": self.unstaged,
            "untracked": self.untracked,
            "conflicted": self.conflicted,
            "stash_count": max(self.stash_count, 0),
            "worktrees": list(self.worktrees),
            "default_branch": self.default_branch,
            "upstream": self.upstream,
            "ahead": self.ahead,
            "behind": self.behind,
            "limitations": list(self.limitations),
        }


def build_env() -> dict[str, str]:
    """Return a deterministic environment for read-only git probes."""
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        if key in _KEEP_ENV_NAMES:
            env[key] = value
            continue
        if key in _SCRUBBED_ENV_NAMES:
            continue
        if any(key.startswith(prefix) for prefix in _SCRUBBED_ENV_PREFIXES):
            continue
        env[key] = value
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_PAGER"] = "cat"
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


class ProbeBudget:
    """Wall-clock budget shared by all git calls of one decision.

    A guard that exceeds the host's hook timeout is worse than no guard: on
    Claude Code a timed-out command hook does not block the tool call.  The
    budget therefore bounds the *whole* probe, not each individual call, and
    exhausting it is reported as unavailable state (which escalates) rather
    than silently continuing.
    """

    def __init__(self, seconds: float = DEFAULT_BUDGET_SECONDS) -> None:
        self.seconds = max(seconds, MIN_TIMEOUT_SECONDS)
        # Set once git left a question of this decision open.
        self.unanswered = False
        self._start = time.monotonic()
        # Per-decision memoization of read-only git calls; discarded when the
        # decision_budget() context exits so state is never stale across calls.
        self._git_cache: dict[tuple[str, str, tuple[str, ...], str], tuple[int, str, str]] = {}

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self._start

    @property
    def remaining(self) -> float:
        return self.seconds - self.elapsed

    @property
    def exhausted(self) -> bool:
        return self.remaining < MIN_TIMEOUT_SECONDS

    def clamp(self, timeout: float) -> float:
        return max(min(timeout, self.remaining), MIN_TIMEOUT_SECONDS)


# One budget for everything a single decision asks git; see decision_budget().
_DECISION_BUDGET: contextvars.ContextVar[ProbeBudget | None] = contextvars.ContextVar(
    "safegit_decision_budget", default=None
)


@contextlib.contextmanager
def decision_budget(seconds: float = DEFAULT_BUDGET_SECONDS) -> Iterator[ProbeBudget]:
    """Bound all git calls of one decision together.

    A command that names several repositories would otherwise get one full
    probe budget per repository and exceed the host's hook timeout.
    """
    current = _DECISION_BUDGET.get()
    if current is not None:
        yield current
        return
    budget = ProbeBudget(seconds)
    token = _DECISION_BUDGET.set(budget)
    try:
        yield budget
    finally:
        _DECISION_BUDGET.reset(token)


def decision_is_incomplete() -> bool:
    """True when git did not answer something the current decision asked."""
    budget = _DECISION_BUDGET.get()
    return budget is not None and budget.unanswered


def _unanswered() -> None:
    budget = _DECISION_BUDGET.get()
    if budget is not None:
        budget.unanswered = True


def run_git(
    args: list[str],
    *,
    cwd: str,
    timeout: float,
    env: dict[str, str],
    git_executable: str,
    budget: ProbeBudget | None = None,
) -> tuple[int, str, str]:
    decision = _DECISION_BUDGET.get()
    for limit in (budget, decision):
        if limit is not None:
            if limit.exhausted:
                _unanswered()
                return (-4, "", STATE_REASON_BUDGET)
            timeout = limit.clamp(timeout)
    cache_key: tuple[str, str, tuple[str, ...], str] | None = None
    if decision is not None:
        cache_key = (
            git_executable,
            os.path.normcase(os.path.abspath(cwd)),
            tuple(args),
            env.get("GIT_NO_LAZY_FETCH", ""),
        )
        cached = decision._git_cache.get(cache_key)
        if cached is not None:
            return cached
    command = [
        git_executable,
        "-c",
        "core.fsmonitor=false",
        "-c",
        "advice.detachedHead=false",
        "-c",
        "color.ui=false",
    ] + args
    started = time.monotonic()
    try:
        code, stdout, stderr = proc.run_bounded(command, cwd=cwd, env=env, timeout=timeout)
    except FileNotFoundError:
        return (-2, "", "git executable not found")
    except subprocess.TimeoutExpired:
        _unanswered()
        return (-1, "", "timeout")
    except OSError as exc:
        _unanswered()
        return (-3, "", str(exc)[:MAX_STDERR_CHARS])
    finally:
        shellscope.extend_deadline(time.monotonic() - started)
    result = (code, stdout[:MAX_OUTPUT_CHARS], stderr[:MAX_STDERR_CHARS])
    if decision is not None and cache_key is not None:
        decision._git_cache[cache_key] = result
    return result


def _strip_nul(lines: str) -> list[str]:
    return [line for line in lines.split("\0") if line]


def _count_status(porcelain: str) -> tuple[int, int, int, int]:
    staged = unstaged = untracked = conflicted = 0
    for entry in _strip_nul(porcelain):
        if entry.startswith("??"):
            untracked += 1
            continue
        if len(entry) < 2:
            continue
        code = entry[:2]
        if code in ("DD", "AU", "UD", "UA", "DU", "AA", "UU"):
            conflicted += 1
            continue
        if code[0] not in (" ", "?"):
            staged += 1
        if code[1] not in (" ", "?"):
            unstaged += 1
    return staged, unstaged, untracked, conflicted


def _parse_status_v2(
    porcelain: str,
) -> tuple[str, bool, str, bool, str, int, int, int, int, int, int, list[str]]:
    """Parse ``git status --porcelain=v2 --branch -z --untracked-files=normal --no-renames``."""
    head = ""
    unborn = False
    branch = ""
    detached = False
    upstream = ""
    ahead = -1
    behind = -1
    staged = unstaged = untracked = conflicted = 0
    limitations: list[str] = []

    entries = porcelain.split("\0")
    index = 0
    while index < len(entries):
        entry = entries[index]
        index += 1
        if not entry:
            continue
        if entry.startswith("# "):
            if entry.startswith("# branch.oid "):
                oid = entry[len("# branch.oid ") :].strip()
                if oid == "(initial)":
                    unborn = True
                    head = ""
                else:
                    unborn = False
                    head = oid
            elif entry.startswith("# branch.head "):
                head_name = entry[len("# branch.head ") :].strip()
                if head_name == "(detached)":
                    branch = ""
                    detached = True
                else:
                    branch = head_name
                    detached = False
            elif entry.startswith("# branch.upstream "):
                upstream = entry[len("# branch.upstream ") :].strip()
            elif entry.startswith("# branch.ab "):
                parts = entry[len("# branch.ab ") :].split()
                if (
                    len(parts) == 2
                    and parts[0].startswith("+")
                    and parts[1].startswith("-")
                    and parts[0][1:].isdigit()
                    and parts[1][1:].isdigit()
                ):
                    ahead, behind = int(parts[0][1:]), int(parts[1][1:])
                else:
                    limitations.append("AHEAD_BEHIND_PARSE_FAILED")
            continue
        if entry.startswith("? "):
            untracked += 1
        elif entry.startswith("u "):
            conflicted += 1
        elif entry.startswith("1 ") and len(entry) >= 4:
            xy = entry[2:4]
            if xy[0] != ".":
                staged += 1
            if xy[1] != ".":
                unstaged += 1
        elif entry.startswith("2 ") and len(entry) >= 4:
            xy = entry[2:4]
            if xy[0] != ".":
                staged += 1
            if xy[1] != ".":
                unstaged += 1
            index += 1  # skip origPath entry in -z mode
    if unborn:
        detached = False
    if upstream and not unborn and ahead == -1 and behind == -1:
        upstream = ""
    return (
        head,
        unborn,
        branch,
        detached,
        upstream,
        ahead,
        behind,
        staged,
        unstaged,
        untracked,
        conflicted,
        limitations,
    )


def _read_default_branch_from_disk(common_dir: str) -> str:
    """Read ``refs/remotes/origin/HEAD`` directly from disk without spawning git."""
    if not common_dir:
        return ""
    head_file = os.path.join(common_dir, "refs", "remotes", "origin", "HEAD")
    try:
        raw = pathlib.Path(head_file).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    if raw.startswith("ref:"):
        target = raw[4:].strip()
        if target.startswith("refs/remotes/origin/"):
            return target[len("refs/remotes/origin/") :]
        return target.split("/", 1)[-1]
    return ""


def _read_head_from_disk(
    git_dir: str,
    common_dir: str,
) -> tuple[str, bool, str, bool, bool]:
    """Read HEAD oid, unborn, branch, detached directly from ``.git/HEAD``.

    Returns ``(head, unborn, branch, detached, resolved_ok)``.  When the ref
    cannot be resolved from loose refs or ``packed-refs`` (e.g. reftable),
    ``resolved_ok`` is ``False`` so the caller can fall back to git.
    """
    head_path = os.path.join(git_dir, "HEAD")
    try:
        raw = pathlib.Path(head_path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ("", False, "", False, False)
    if not raw:
        return ("", False, "", False, False)
    if raw.startswith("ref:"):
        ref = raw[4:].strip()
        branch = ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else ""
        # Check loose ref first (git_dir for per-worktree refs, common_dir for shared).
        for base in (git_dir, common_dir):
            if not base:
                continue
            ref_file = os.path.join(base, *ref.split("/"))
            try:
                oid = pathlib.Path(ref_file).read_text(encoding="utf-8", errors="replace").strip()
                if oid.startswith("ref:"):
                    # Chained symbolic ref: fall back to git rev-parse --verify HEAD.
                    return ("", False, branch, False, False)
                if oid:
                    return (oid, False, branch, False, True)
            except OSError:
                pass
        # Check packed-refs in common_dir.
        packed = os.path.join(common_dir or git_dir, "packed-refs")
        try:
            with open(packed, "r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if not line or line[0] in ("#", "^"):
                        continue
                    parts = line.strip().split(" ", 1)
                    if len(parts) == 2 and parts[1] == ref:
                        return (parts[0], False, branch, False, True)
        except OSError:
            pass
        # Reftable repos store refs in reftable/ instead of loose/packed-refs.
        if os.path.isdir(os.path.join(common_dir or git_dir, "reftable")):
            return ("", False, branch, False, False)
        # Unborn branch (ref does not exist yet).
        return ("", True, branch, False, True)
    # Detached HEAD (raw hex OID).
    return (raw, False, "", True, True)


def _default_branch(
    root: str,
    timeout: float,
    env: dict[str, str],
    git_executable: str,
    budget: ProbeBudget | None = None,
    *,
    check_config: bool = True,
) -> str:
    code, stdout, _ = run_git(
        ["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"],
        cwd=root,
        timeout=timeout,
        env=env,
        git_executable=git_executable,
        budget=budget,
    )
    if code == 0 and stdout.strip():
        return stdout.strip().split("/", 1)[-1]
    if not check_config:
        return ""
    code, stdout, _ = run_git(
        ["config", "--get", "init.defaultBranch"],
        cwd=root,
        timeout=timeout,
        env=env,
        git_executable=git_executable,
        budget=budget,
    )
    if code == 0 and stdout.strip():
        return stdout.strip()
    return ""


def probe(
    directory: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    cache: dict[str, RepoState] | None = None,
    budget_seconds: float = DEFAULT_BUDGET_SECONDS,
    full: bool = True,
    need_status: bool = True,
    verify_default_branch: bool = False,
) -> RepoState:
    """Collect read-only state for the repository containing ``directory``.

    When ``full=False`` and ``need_status=False``, only ``rev-parse`` is
    invoked and ``HEAD``/``branch`` are read directly from ``.git/HEAD``,
    avoiding ``git status`` and ``git symbolic-ref`` subprocesses for
    operations that do not inspect working-tree dirt or ahead/behind counts.
    """
    key = os.path.normcase(os.path.abspath(directory))
    if cache is not None and key in cache:
        cached = cache[key]
        if not cached.available:
            return cached
        if (not full or cached.stash_count >= 0) and (
            not need_status or cached.status_probed
        ):
            return cached

    state = _probe_uncached(
        directory,
        timeout=timeout,
        git_executable=git_executable,
        budget=ProbeBudget(budget_seconds),
        full=full,
        need_status=need_status or full,
        verify_default_branch=verify_default_branch,
    )
    if cache is not None:
        cache[key] = state
        if state.available and state.root:
            root_key = os.path.normcase(os.path.abspath(state.root))
            existing = cache.get(root_key)
            if (
                existing is None
                or not existing.available
                or (state.stash_count >= 0 and existing.stash_count < 0)
                or (state.status_probed and not existing.status_probed)
            ):
                cache[root_key] = state
    return state


def _probe_uncached(
    directory: str,
    *,
    timeout: float,
    git_executable: str,
    budget: ProbeBudget | None = None,
    full: bool = True,
    need_status: bool = True,
    verify_default_branch: bool = False,
) -> RepoState:
    env = build_env()
    budget = budget or ProbeBudget(timeout + 1.0)
    if not os.path.isdir(directory):
        return RepoState(available=False, reason="CWD_NOT_A_DIRECTORY")
    # A question git did not answer must not read as "no branch", "no HEAD".
    # The stash, worktree and ahead/behind answers have an "unavailable" of their own.
    unanswered: list[int] = []

    def ask(args: list[str], **kwargs: Any) -> tuple[int, str, str]:
        answer = run_git(args, **kwargs)
        if answer[0] < 0:
            unanswered.append(answer[0])
        return answer

    code, stdout, stderr = ask(
        ["rev-parse", "--show-toplevel", "--git-common-dir", "--git-dir"],
        cwd=directory,
        timeout=timeout,
        env=env,
        git_executable=git_executable,
        budget=budget,
    )
    if code == -2:
        return RepoState(available=False, reason=STATE_REASON_NO_GIT)
    if code == -4:
        return RepoState(available=False, reason=STATE_REASON_BUDGET)
    if code == -1:
        return RepoState(available=False, reason=STATE_REASON_TIMEOUT)
    if code != 0:
        reason = STATE_REASON_NOT_A_REPO
        if "dubious ownership" in stderr:
            reason = "GIT_DUBIOUS_OWNERSHIP"
        return RepoState(available=False, reason=reason)

    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if len(lines) < 3:
        return RepoState(available=False, reason=STATE_REASON_ERROR)
    root, common_dir, git_dir = lines[0], lines[1], lines[2]
    if not os.path.isabs(common_dir):
        common_dir = os.path.normpath(os.path.join(root, common_dir))
    if not os.path.isabs(git_dir):
        git_dir = os.path.normpath(os.path.join(root, git_dir))

    limitations: list[str] = []
    head = ""
    unborn = False
    branch = ""
    detached = False
    upstream = ""
    ahead = behind = -1
    staged = unstaged = untracked = conflicted = 0

    status_probed = False
    if need_status or full:
        status_probed = True
        status_code, status_out, status_err = ask(
            ["status", "--porcelain=v2", "--branch", "-z", "--untracked-files=normal", "--no-renames"],
            cwd=root,
            timeout=timeout,
            env=env,
            git_executable=git_executable,
            budget=budget,
        )
        if status_code == 0:
            (
                head,
                unborn,
                branch,
                detached,
                upstream,
                ahead,
                behind,
                staged,
                unstaged,
                untracked,
                conflicted,
                status_limits,
            ) = _parse_status_v2(status_out)
            limitations.extend(status_limits)
        elif status_code == -4:
            return RepoState(
                available=False,
                reason=STATE_REASON_BUDGET,
                root=root,
                branch=branch,
                head=head,
            )
        elif status_code == -1:
            return RepoState(
                available=False,
                reason=STATE_REASON_TIMEOUT,
                root=root,
                branch=branch,
                head=head,
            )
        else:
            limitations.append("WORKTREE_STATUS_UNAVAILABLE")
            if status_err:
                limitations.append("STATUS_STDERR_PRESENT")
    else:
        head, unborn, branch, detached, resolved_ok = _read_head_from_disk(
            git_dir, common_dir
        )
        if not resolved_ok:
            # Fallback for reftable or unusual HEAD layouts.
            h_code, h_out, _ = ask(
                ["rev-parse", "--verify", "HEAD"],
                cwd=root,
                timeout=timeout,
                env=env,
                git_executable=git_executable,
                budget=budget,
            )
            if h_code == 0 and h_out.strip():
                head = h_out.strip()
                unborn = False
            elif h_code > 0:
                unborn = True
                head = ""
            if not branch and not detached:
                b_code, b_out, _ = ask(
                    ["symbolic-ref", "--quiet", "--short", "HEAD"],
                    cwd=root,
                    timeout=timeout,
                    env=env,
                    git_executable=git_executable,
                    budget=budget,
                )
                if b_code == 0 and b_out.strip():
                    branch = b_out.strip()
                elif not unborn:
                    detached = True

    stash_count = -1
    worktrees: list[str] = [root]
    if full:
        stash_code, stash_out, _ = run_git(
            ["stash", "list", "--format=%gd"],
            cwd=root,
            timeout=timeout,
            env=env,
            git_executable=git_executable,
            budget=budget,
        )
        if stash_code == -4:
            return RepoState(available=False, reason=STATE_REASON_BUDGET, root=root, branch=branch, head=head)
        stash_count = (
            len([line for line in stash_out.splitlines() if line.strip()])
            if stash_code == 0
            else 0
        )
        if stash_code != 0:
            limitations.append("STASH_STATE_UNAVAILABLE")

        worktrees = []
        wt_code, wt_out, _ = run_git(
            ["worktree", "list", "--porcelain"],
            cwd=root,
            timeout=timeout,
            env=env,
            git_executable=git_executable,
            budget=budget,
        )
        if wt_code == -4:
            return RepoState(available=False, reason=STATE_REASON_BUDGET, root=root, branch=branch, head=head)
        if wt_code == 0:
            for line in wt_out.splitlines():
                if line.startswith("worktree "):
                    worktrees.append(line[len("worktree ") :].strip())
        else:
            limitations.append("WORKTREE_STATE_UNAVAILABLE")

    default_branch = (
        _default_branch(root, timeout, env, git_executable, budget, check_config=full)
        if (full or verify_default_branch)
        else _read_default_branch_from_disk(common_dir)
    )

    if unanswered:
        return RepoState(
            available=False,
            reason=STATE_REASON_BUDGET if -4 in unanswered else STATE_REASON_TIMEOUT,
        )
    if budget.exhausted:
        return RepoState(available=False, reason=STATE_REASON_BUDGET, root=root, branch=branch, head=head)
    return RepoState(
        available=True,
        reason=STATE_REASON_OK,
        root=root,
        git_dir=git_dir,
        common_dir=common_dir,
        branch=branch,
        head=head,
        detached=detached,
        unborn=unborn,
        staged=staged,
        unstaged=unstaged,
        untracked=untracked,
        conflicted=conflicted,
        stash_count=stash_count,
        worktrees=tuple(worktrees),
        default_branch=default_branch,
        upstream=upstream,
        ahead=ahead,
        behind=behind,
        limitations=tuple(
            limitations
            + (["UNTRACKED_ENTRIES_ARE_DIRECTORY_LEVEL"] if untracked else [])
        ),
        status_probed=status_probed,
    )


_STASH_REF_PATTERN = re.compile(r"^stash@\{\d+\}$")
_STASH_SUBJECT_BRANCH = re.compile(r"^(?:WIP on|On) ([^:]+):")


def normalize_stash_ref(raw_ref: str) -> str:
    """Normalise a stash reference (``""``/``"0"`` -> ``"stash@{0}"``), or ``""`` if unsafe."""
    ref = raw_ref.strip()
    if not ref:
        return "stash@{0}"
    if ref.isdigit():
        return "stash@{%s}" % ref
    if _STASH_REF_PATTERN.match(ref):
        return ref
    return ""


def stash_owner_worktree(
    state: RepoState,
    stash_ref: str = "stash@{0}",
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: ProbeBudget | None = None,
) -> tuple[str, str] | None:
    """Return ``(stash_branch, sibling_worktree_path)`` if ``stash_ref`` belongs to an active sibling worktree.

    All linked worktrees of a repository share one ``refs/stash`` stack.  In a
    single-worktree checkout, ``stash, switch, pop`` is normal workflow and returns
    ``None``.  When linked worktrees exist and the target stash entry was recorded
    on a different branch that is currently checked out in another worktree,
    ``stash pop`` or ``stash drop`` would destroy that sibling agent's stashed work.
    """
    if not state.available or not state.root:
        return None
    normalized = normalize_stash_ref(stash_ref)
    if not normalized:
        return None
    env = build_env()
    wt_code, wt_out, _ = run_git(
        ["worktree", "list", "--porcelain"],
        cwd=state.root,
        timeout=timeout,
        env=env,
        git_executable=git_executable,
        budget=budget,
    )
    if wt_code != 0:
        return None
    worktree_branches: list[tuple[str, str]] = []
    cur_wt = ""
    cur_branch = ""
    for line in wt_out.splitlines() + [""]:
        if not line.strip():
            if cur_wt:
                worktree_branches.append((cur_wt, cur_branch))
            cur_wt = ""
            cur_branch = ""
            continue
        if line.startswith("worktree "):
            cur_wt = line[len("worktree ") :].strip()
        elif line.startswith("branch refs/heads/"):
            cur_branch = line[len("branch refs/heads/") :].strip()
    if len(worktree_branches) <= 1:
        return None

    show_code, show_out, _ = run_git(
        ["show", "-s", "--format=%s", normalized],
        cwd=state.root,
        timeout=timeout,
        env=env,
        git_executable=git_executable,
        budget=budget,
    )
    if show_code != 0 or not show_out.strip():
        return None
    match = _STASH_SUBJECT_BRANCH.match(show_out.splitlines()[0].strip())
    if not match:
        return None
    stash_branch = match.group(1).strip()
    if not stash_branch or stash_branch == state.branch:
        return None

    try:
        self_key = os.path.normcase(os.path.realpath(state.root))
    except OSError:
        self_key = os.path.normcase(os.path.abspath(state.root))

    for wt_path, wt_branch in worktree_branches:
        if wt_branch != stash_branch:
            continue
        try:
            wt_key = os.path.normcase(os.path.realpath(wt_path))
        except OSError:
            wt_key = os.path.normcase(os.path.abspath(wt_path))
        if wt_key != self_key:
            return (stash_branch, wt_path)
    return None


def count_stashes(
    state: RepoState,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: ProbeBudget | None = None,
) -> int:
    """Count stash entries in ``state.root`` (-1 when unavailable)."""
    if not state.available or not state.root:
        return -1
    code, stdout, _ = run_git(
        ["stash", "list", "--format=%gd"],
        cwd=state.root,
        timeout=timeout,
        env=build_env(),
        git_executable=git_executable,
        budget=budget,
    )
    if code != 0:
        return -1
    return len([line for line in stdout.splitlines() if line.strip()])


def resolve_path_or_ref(
    state: RepoState,
    target: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: ProbeBudget | None = None,
) -> str:
    """Return ``ref``, ``path``, ``missing`` or ``unknown`` for a target.

    Used to resolve git's own path/branch ambiguity (``git checkout x``)
    with repository state instead of guessing from the string.
    """
    if not state.available or not state.root:
        return "unknown"
    env = build_env()
    for namespace in ("refs/heads/", "refs/tags/", "refs/remotes/"):
        code, _, _ = run_git(
            ["show-ref", "--verify", "--quiet", namespace + target],
            cwd=state.root,
            timeout=timeout,
            env=env,
            git_executable=git_executable,
            budget=budget,
        )
        if code == 0:
            return "ref"
        if code < 0:
            return _path_or_unknown(state, target)
    code, _, _ = run_git(
        ["ls-files", "--error-unmatch", "--", target],
        cwd=state.root,
        timeout=timeout,
        env=env,
        git_executable=git_executable,
        budget=budget,
    )
    if code == 0:
        return "path"
    if code < 0:
        return _path_or_unknown(state, target)
    candidate = os.path.join(state.root, target)
    if os.path.exists(candidate):
        return "path"
    return "missing"


def _path_or_unknown(state: RepoState, target: str) -> str:
    """git did not answer: an existing file is the reading that can lose work."""
    return "path" if os.path.exists(os.path.join(state.root, target)) else "unknown"


def unmerged_commit_count(
    state: RepoState,
    branch: str,
    *,
    base: str = "HEAD",
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: ProbeBudget | None = None,
) -> int:
    """Count commits reachable from ``branch`` but not from ``base`` (-1 unknown)."""
    if not state.available or not state.root or not branch:
        return -1
    code, stdout, _ = run_git(
        ["rev-list", "--count", "%s" % branch, "--not", base],
        cwd=state.root,
        timeout=timeout,
        env=build_env(),
        git_executable=git_executable,
        budget=budget,
    )
    if code != 0:
        return -1
    value = stdout.strip()
    return int(value) if value.isdigit() else -1


def revision_is_published(
    state: RepoState,
    revision: str = "HEAD",
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: ProbeBudget | None = None,
) -> int:
    """Return 1 published, 0 not published, -1 unknown."""
    if not state.available or not state.root:
        return -1
    code, stdout, _ = run_git(
        ["branch", "-r", "--contains", revision],
        cwd=state.root,
        timeout=timeout,
        env=build_env(),
        git_executable=git_executable,
        budget=budget,
    )
    if code != 0:
        return -1
    return 1 if stdout.strip() else 0


def branch_exists(
    state: RepoState,
    branch: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: ProbeBudget | None = None,
) -> bool:
    if not state.available or not state.root or not branch:
        return False
    code, _, _ = run_git(
        ["show-ref", "--verify", "--quiet", "refs/heads/" + branch],
        cwd=state.root,
        timeout=timeout,
        env=build_env(),
        git_executable=git_executable,
        budget=budget,
    )
    # Only git's own "no such ref" proves absence; a failed probe does not.
    return code != 1


def find_repo_root(
    directory: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: ProbeBudget | None = None,
) -> str:
    if not os.path.isdir(directory):
        return ""
    code, stdout, _ = run_git(
        ["rev-parse", "--show-toplevel"],
        cwd=directory,
        timeout=timeout,
        env=build_env(),
        git_executable=git_executable,
        budget=budget,
    )
    return stdout.strip() if code == 0 else ""


def is_git_executable_available(git_executable: str = "git") -> bool:
    import shutil

    return bool(shutil.which(git_executable)) or pathlib.Path(git_executable).is_file()
