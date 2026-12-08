"""The SafeGit decision engine.

``evaluate`` turns a normalised tool call plus repository state plus a
policy into an explicit verdict.  Design rules:

* the decision is deterministic: same inputs, same verdict;
* the decision is state-aware where state changes the answer (a branch that
  is already merged, a path with no local edits, a published commit);
* every finding carries a machine-readable reason code and evidence;
* an unresolvable input becomes UNKNOWN, never a silent ALLOW;
* in ``binding`` enforcement, UNKNOWN escalates to REQUIRE_OWNER - a human
  decides, and the result is still visible and machine-readable;
* no action here mutates the repository.

The engine never executes the action it judges.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import functools
import os
import re
import stat
import time
from typing import Any

from . import adapters, approvals, gitop, gitstate, policy as policy_module, scopeparse, secretscan, sequence, shellparse, shellscope
from .verdicts import (
    ALLOW,
    DENY,
    REQUIRE_OWNER,
    UNKNOWN,
    most_restrictive,
)

REASON_ALLOW = "ALLOW_POLICY"
REASON_ALLOW_OWNER_APPROVED = "ALLOW_OWNER_APPROVED"
REASON_ALLOW_NO_LOCAL_CHANGES = "ALLOW_NO_LOCAL_CHANGES_AT_TARGET"
REASON_ALLOW_NO_EFFECT = "ALLOW_OPERATION_HAS_NO_EFFECT"
REASON_DENY_POLICY = "DENY_POLICY_RULE"
REASON_DENY_DATA_LOSS = "DENY_WOULD_DESTROY_LOCAL_WORK"
REASON_DENY_PUBLISHED_HISTORY = "DENY_WOULD_REWRITE_PUBLISHED_HISTORY"
REASON_DENY_PROTECTED_PATH = "DENY_PROTECTED_PATH_WRITE"
REASON_DENY_SECRET_PATH = "DENY_SECRET_PATH_WRITE"
REASON_DENY_SECRET_CONTENT = "DENY_SECRET_CONTENT_IN_COMMIT"
REASON_REQUIRE_OWNER_SCAN = "REQUIRE_OWNER_SECRET_SCAN_INCOMPLETE"
REASON_DENY_REMOTE_COMMITS = "DENY_WOULD_REWRITE_REMOTE_COMMITS"
REASON_REQUIRE_OWNER = "REQUIRE_OWNER_POLICY_RULE"
REASON_REQUIRE_OWNER_BRANCH = "REQUIRE_OWNER_PROTECTED_BRANCH"
REASON_REQUIRE_OWNER_UNMERGED = "REQUIRE_OWNER_UNMERGED_BRANCH"
REASON_REQUIRE_OWNER_CI = "REQUIRE_OWNER_CI_CONFIGURATION"
REASON_UNKNOWN_PARSE = "UNKNOWN_COMMAND_NOT_FULLY_PARSED"
REASON_UNKNOWN_STATE = "UNKNOWN_REPOSITORY_STATE_UNAVAILABLE"
REASON_UNKNOWN_RULE = "UNKNOWN_OPERATION_NOT_CLASSIFIED"
REASON_UNKNOWN_PATH = "UNKNOWN_PATH_OR_BRANCH_UNRESOLVED"
REASON_UNKNOWN_NONINTERACTIVE = "UNKNOWN_REQUIRES_OWNER_BUT_NONINTERACTIVE"
REASON_OUT_OF_SCOPE = "OUT_OF_GUARDED_SCOPE"

_STATE_DEPENDENT_RULES: frozenset[str] = frozenset(
    {
        gitop.RULE_RESET_HARD,
        gitop.RULE_RESET_KEEP,
        gitop.RULE_CLEAN_FORCE,
        gitop.RULE_CHECKOUT_DISCARD,
        gitop.RULE_RESTORE_WORKTREE,
        gitop.RULE_BRANCH_DELETE_FORCE,
        gitop.RULE_BRANCH_DELETE_SAFE,
        gitop.RULE_COMMIT_AMEND,
        gitop.RULE_COMMIT_PLAIN,
        gitop.RULE_WORKTREE_REMOVE,
        gitop.RULE_PUSH_FORCE_LEASE,
        gitop.RULE_PUSH_PLAIN,
        gitop.RULE_PUSH_BROAD,
        gitop.RULE_PUSH_DELETE,
        gitop.RULE_STASH_DESTROY,
        gitop.RULE_ADD_ALL,
        gitop.RULE_REBASE,
    }
)

_BRANCH_DEPENDENT_RULES = frozenset(
    {
        gitop.RULE_COMMIT_PLAIN,
        gitop.RULE_PUSH_PLAIN,
        gitop.RULE_PUSH_FORCE,
        gitop.RULE_PUSH_FORCE_LEASE,
        gitop.RULE_PUSH_BROAD,
        gitop.RULE_PUSH_DELETE,
        gitop.RULE_BRANCH_DELETE_FORCE,
    }
)

_WRITE_VERBS: tuple[str, ...] = (
    "set-content",
    "add-content",
    "clear-content",
    "out-file",
    "remove-item",
    "move-item",
    "rename-item",
    "copy-item",
    "new-item",
    "del",
    "erase",
    "rm",
    "rmdir",
    "mv",
    "cp",
    "ren",
    "tee",
    "truncate",
    "dd",
    "touch",
    "install",
    "sed",
    "chmod",
    "chown",
)

_READ_VERBS: frozenset[str] = frozenset(
    {
        "get-content",
        "get-item",
        "get-filehash",
        "test-path",
        "select-string",
        "type",
        "cat",
        "head",
        "tail",
        "less",
        "more",
        "ls",
        "dir",
        "get-childitem",
        "stat",
        "file",
        "wc",
        "grep",
        "rg",
        "find",
        "findstr",
    }
)

_ALTERNATIVES: dict[str, str] = {
    gitop.RULE_RESET_HARD: "commit or stash first, or use 'git reset --soft' to keep changes staged",
    gitop.RULE_CLEAN_FORCE: "preview with 'git clean -n' and remove specific paths instead",
    gitop.RULE_CHECKOUT_DISCARD: "stash the changes first, or restore a single file you inspected",
    gitop.RULE_RESTORE_WORKTREE: "use 'git restore --staged <path>' to unstage without losing edits",
    gitop.RULE_STASH_DESTROY: "apply or export the stash before dropping it",
    gitop.RULE_PUSH_FORCE: "use 'git push --force-with-lease', or open a pull request",
    gitop.RULE_PUSH_FORCE_LEASE: "push normal commits, or ask the owner to approve the rewrite",
    gitop.RULE_BRANCH_DELETE_FORCE: "merge the branch first, or use 'git branch -d'",
    gitop.RULE_COMMIT_AMEND: "create an additional commit instead of rewriting one",
    gitop.RULE_REBASE: "merge instead of rebasing, or ask the owner to approve the rebase",
    gitop.RULE_HISTORY_FILTER: "rewriting history is irreversible; ask the owner to approve it",
    gitop.RULE_HISTORY_EXPIRE: "leave the reflog intact so work stays recoverable",
    gitop.RULE_WORKTREE_REMOVE: "commit the worktree changes first",
    gitop.RULE_RM_TRACKED: "use 'git rm --cached <path>' to untrack without deleting the working-tree file",
    gitop.RULE_ADD_ALL: "stage explicit paths instead of everything",
    gitop.RULE_HOOK_BYPASS: "let the configured hooks run; do not bypass verification",
    policy_module.FS_PROTECTED_WRITE: "edit the file as the owner, outside of the agent session",
    policy_module.FS_SECRET_WRITE: "never write credentials from an agent session",
    policy_module.FS_CI_WRITE: "ask the owner to change CI configuration",
}


@dataclasses.dataclass
class Finding:
    rule_id: str
    verdict: str
    reason_code: str
    message: str
    action: str
    evidence: dict[str, Any] = dataclasses.field(default_factory=dict)
    limitations: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "message": self.message,
            "action": self.action,
            "evidence": dict(self.evidence),
            "limitations": list(self.limitations),
        }


@dataclasses.dataclass
class Decision:
    verdict: str
    reason_code: str
    findings: list[Finding]
    evidence: dict[str, Any]
    limitations: list[str]
    policy_profile: str
    policy_digest: str
    enforcement: str
    tool_name: str
    approved_rule: str = ""
    approval_id: str = ""
    out_of_scope: bool = False

    @property
    def blocked(self) -> bool:
        return self.verdict != ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "safegit.decision/1",
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "tool_name": self.tool_name,
            "policy_profile": self.policy_profile,
            "policy_digest": self.policy_digest,
            "enforcement": self.enforcement,
            "out_of_scope": self.out_of_scope,
            "approved_rule": self.approved_rule,
            "approval_id": self.approval_id,
            "findings": [finding.to_dict() for finding in self.findings],
            "evidence": dict(self.evidence),
            "limitations": list(self.limitations),
        }


@dataclasses.dataclass
class EngineContext:
    cwd: str
    policy: policy_module.Policy
    git_executable: str = "git"
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS
    approval_store: str = ""
    check_approvals: bool = True
    state_cache: dict[str, gitstate.RepoState] = dataclasses.field(default_factory=dict)
    # One content-scan budget per decision; set when the first commit is seen.
    scan_deadline: float = 0.0

    @property
    def store_path(self) -> Any:
        if self.approval_store:
            import pathlib

            return pathlib.Path(self.approval_store)
        return None


MAX_PATH_TOKENS = 200
MAX_TOKEN_CHARS = 260
MAX_PATH_PATTERNS = 200
# Always case-insensitive (fail closed): Windows and default macOS volumes treat `.ENV` and
# `.env` as the same file, and the same policy must not allow it on one OS but deny it on another.
_CASE_INSENSITIVE_MATCHING = True


def _split_parts(value: str) -> list[str]:
    return [
        part for part in value.replace("\\", "/").split("/") if part not in ("", ".")
    ]


def _fold(value: str) -> str:
    return value.lower() if _CASE_INSENSITIVE_MATCHING else value


@functools.lru_cache(maxsize=1024)
def _pattern_variants(pattern: str) -> tuple[tuple[str, ...], ...]:
    """Every spelling a pattern stands for, as folded path segments."""
    variants = {pattern.replace("\\", "/")}
    while True:
        expanded = set()
        for variant in variants:
            if variant.startswith("**/"):
                expanded.add(variant[3:])
            if variant.startswith("./"):
                expanded.add(variant[2:])
            if variant.startswith("/"):
                expanded.add(variant[1:])
        new_variants = expanded - variants
        if not new_variants:
            break
        variants |= new_variants
    if "/" not in pattern:
        variants.add("**/" + pattern)
    parts = (tuple(_fold(part) for part in _split_parts(variant)) for variant in variants)
    return tuple(part for part in parts if part)


@functools.lru_cache(maxsize=1024)
def _pattern_literals(pattern: str) -> tuple[str, ...]:
    """Segments without a wildcard: each must occur in any matching path."""
    return tuple(
        _fold(part)
        for part in _split_parts(pattern)
        if part != "**" and not any(char in part for char in "*?[")
    )


def _match_glob(relative: str, absolute: str, pattern: str) -> bool:
    shellscope.check_deadline(0)
    return _glob_matches(relative, absolute, pattern)


def _glob_matches(relative: str, absolute: str, pattern: str) -> bool:
    """Match a repo-relative or absolute path against a glob pattern.

    ``**`` matches zero or more path segments (so ``**/.env`` matches both
    ``.env`` and ``config/.env``).  A pattern without a slash matches any
    path segment, which is the common expectation for ``*.pem``.

    The matcher is linear in the number of path segments: it never expands
    candidate suffixes, because an attacker who can choose the command can
    otherwise choose a path that makes the gate exceed its host timeout.
    """
    if not pattern or len(pattern) > 512:
        return False
    rel = _fold(relative.replace("\\", "/")).removeprefix("./")
    abs_posix = _fold(absolute.replace("\\", "/")).removeprefix("./")
    if any(literal not in rel and literal not in abs_posix for literal in _pattern_literals(pattern)):
        return False
    candidates = [_split_parts(rel), _split_parts(abs_posix)]
    return any(
        _glob_segments_match_exact(candidate, list(variant))
        for variant in _pattern_variants(pattern)
        for candidate in candidates
    )


def _glob_segments_match_exact(path_parts: list[str], pattern_parts: list[str]) -> bool:
    if not pattern_parts:
        return not path_parts
    head = pattern_parts[0]
    rest = pattern_parts[1:]
    if head == "**":
        for index in range(len(path_parts) + 1):
            if _glob_segments_match_exact(path_parts[index:], rest):
                return True
        return False
    if not path_parts:
        return False
    if not fnmatch.fnmatchcase(path_parts[0], head):
        return False
    return _glob_segments_match_exact(path_parts[1:], rest)


def _relative_to(path: str, root: str) -> tuple[str, bool]:
    """Relativise ``path`` against ``root``; a lexical match wins, otherwise both are resolved.

    git reports the resolved toplevel, while the agent may name the same directory through an
    alias (a symlink such as macOS ``/var`` -> ``/private/var``, or a Windows 8.3 short name
    such as ``RUNNER~1``).  Without resolving, such a path looks outside the repository and
    repo-relative rules (``.git/**``, ``.github/workflows/**``) never match it.
    """
    if not root:
        return path, False
    remote = shellscope.is_remote_path(path)
    for resolve in (os.path.abspath,) if remote else (os.path.abspath, os.path.realpath):
        try:
            candidate = os.path.normcase(resolve(path))
            root_key = os.path.normcase(resolve(root))
        except (OSError, ValueError):
            continue
        if candidate == root_key:
            return ".", True
        prefix = root_key.rstrip("\\/") + os.sep
        if candidate.startswith(prefix):
            return candidate[len(prefix) :], True
    return path, False


def _action_dir(ctx: EngineContext, directory: str) -> str:
    """Directory an action runs in; a relative one is anchored at the event cwd, never at
    SafeGit's own process cwd (a hook host may start SafeGit from anywhere)."""
    if not directory:
        return ctx.cwd
    return directory if os.path.isabs(directory) else os.path.join(ctx.cwd, directory)


def _path_views(
    absolute: str, relative: str, root: str
) -> list[tuple[str, str]]:
    """Return every ``(relative, absolute)`` spelling of a target that policy globs must see.

    The lexical spelling comes first.  The resolved spellings follow: ``realpath`` sees through
    a symlink inside the repository (``link/config`` with ``link`` -> ``.git``), and a walk over
    the resolved ancestors finds the repository root by file identity, which also covers a
    case-variant spelling of the root on a case-insensitive volume that ``realpath`` leaves
    as written.  File identity never folds case itself, so a case-sensitive volume is unaffected.
    Callers deny when any view matches; the views never decide whether a target is inside the
    repository.
    """
    views = [(relative, absolute)]
    if shellscope.is_remote_path(absolute):
        # Never resolved, so any of its directories may be a repository root.
        parts = [part for part in re.split(r"[\\/]+", os.path.abspath(absolute)) if part]
        return views + [("/".join(parts[at:]), absolute) for at in range(1, len(parts))]
    try:
        resolved = os.path.realpath(absolute)
    except (OSError, ValueError):
        return views
    resolved_relative, _ = _relative_to(resolved, root)
    views.append((resolved_relative, resolved))
    if not root:
        return views
    try:
        root_stat = os.stat(root)
    except (OSError, ValueError):
        return views
    if not root_stat.st_ino:
        # No file identity on this volume (some FAT/network mounts): every directory would match.
        return views
    current = resolved
    tail: list[str] = []
    while True:
        try:
            if os.path.samestat(os.stat(current), root_stat):
                views.append((os.path.join(*reversed(tail)) if tail else ".", resolved))
                break
        except (OSError, ValueError):
            pass
        parent, name = os.path.split(current)
        if parent == current:
            break
        tail.append(name)
        current = parent
    return views


def _views_match(views: list[tuple[str, str]], patterns: Any) -> bool:
    return any(
        _match_glob(relative, absolute, pattern)
        for relative, absolute in views
        for pattern in patterns
    )


def _views_match_secret(views: list[tuple[str, str]], patterns: Any) -> bool:
    """A view is a secret unless that same view is allowlisted (a symlinked template is not)."""
    return any(
        not _views_match([view], policy_module.SECRET_PATH_ALLOWLIST)
        and _views_match([view], patterns)
        for view in views
    )


def _state_for(ctx: EngineContext, directory: str) -> gitstate.RepoState:
    if shellscope.is_remote_path(directory):
        return gitstate.RepoState(available=False, reason="REMOTE_PATH_NOT_PROBED")
    return gitstate.probe(
        directory,
        timeout=ctx.timeout,
        git_executable=ctx.git_executable,
        cache=ctx.state_cache,
        full=False,
    )


# Rules whose guards ask about other worktrees (branch checked out elsewhere, prunable or
# locked worktrees, the stash shared by all worktrees).
_WORKTREE_SENSITIVE_RULES = frozenset(
    (
        gitop.RULE_BRANCH_DELETE_FORCE,
        gitop.RULE_BRANCH_DELETE_SAFE,
        gitop.RULE_BRANCH_RENAME,
        gitop.RULE_WORKTREE_REMOVE,
        gitop.RULE_WORKTREE_PRUNE,
        gitop.RULE_STASH_DESTROY,
    )
)


def _with_worktrees(ctx: EngineContext, state: gitstate.RepoState) -> gitstate.RepoState:
    """The same repository with worktree entries loaded.

    ``_state_for`` probes the fast way, which leaves the worktree list empty; a guard that asks
    "is this branch or path checked out in another worktree" needs the full probe, or it would
    always answer "no".
    """
    if not state.available or not state.root or state.stash_count >= 0:
        return state
    return gitstate.probe(
        state.root,
        timeout=ctx.timeout,
        git_executable=ctx.git_executable,
        cache=ctx.state_cache,
        full=True,
    )


def _is_git_entry(path: str) -> bool:
    """What git accepts: a repository directory, or a file that names one."""
    if os.path.isfile(os.path.join(path, "commondir")):
        return os.path.lexists(os.path.join(path, "HEAD"))
    if os.path.isdir(path):
        return all(os.path.lexists(os.path.join(path, name)) for name in ("HEAD", "objects", "refs"))
    try:
        with open(path, "rb") as handle:
            return handle.read(8) == b"gitdir: "
    except OSError:
        return False


def _guard_root(state: gitstate.RepoState, directory: str) -> str:
    """The repository root that repo-relative path rules need.

    A git that timed out must not switch those rules off, so without its answer
    the root is the nearest directory that holds a ``.git`` entry.  ``directory``
    is the one git was asked in; links are followed first, as git does.
    """
    if state.root or shellscope.is_remote_path(directory):
        return state.root
    for resolve in (os.path.realpath, os.path.abspath):
        try:
            current = resolve(directory)
        except (OSError, ValueError):
            continue
        while True:
            if _is_git_entry(os.path.join(current, ".git")):
                return current
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
    return ""


def _probe_directory(ctx: EngineContext, path: str) -> str:
    """The directory to probe for the repository that owns ``path``.

    A write target usually does not exist yet, and neither may its parent
    directories, so we walk up to the nearest existing directory.  A ``.git``
    directory is never used as the probe root: probing inside it resolves the
    wrong toplevel, which would silently mis-relativise every later path
    comparison.
    """
    if shellscope.is_remote_path(path):
        # Policy that needs a repository root still applies to a remote target.
        return ctx.cwd
    candidate = os.path.abspath(path)
    if os.path.isfile(candidate):
        candidate = os.path.dirname(candidate)
    while candidate and not os.path.isdir(candidate):
        parent = os.path.dirname(candidate)
        if parent == candidate:
            break
        candidate = parent
    return _outside_git_dir(candidate) or ctx.cwd


def _outside_git_dir(directory: str) -> str:
    """Cut ``directory`` at its first ``.git`` component, lexical or resolved.

    git finds no toplevel from ``.git/hooks``, nor from an in-repo symlink to ``.git``; the
    repository root would then be empty and repo-relative rules such as ``.git/**`` never match.
    """
    if not directory:
        return directory
    spellings = [directory]
    try:
        spellings.append(os.path.realpath(directory))
    except (OSError, ValueError):
        pass
    for spelling in spellings:
        current = spelling
        cut = ""
        while True:
            parent, name = os.path.split(current)
            if name.lower() == ".git":
                cut = parent
            if not name or parent == current:
                break
            current = parent
        if cut:
            return cut
    return directory


def _is_link(path: str) -> bool:
    """True for a symlink, and on Windows for any reparse point (junctions included)."""
    try:
        info = os.lstat(path)
    except (OSError, ValueError):
        return False
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _link_escape(ctx: EngineContext, absolute: str) -> tuple[str, str]:
    """Return ``(repository root, resolved target)`` when a link inside a repository leads out.

    ``absolute`` may sit lexically inside a repository while a symlink or junction on its way
    (``link/new.txt`` with ``link`` -> ``/elsewhere``) puts the physical target outside.  Each
    link along the path is checked against the repository that contains it.  The root is empty
    when no link escapes; the resolved target is empty when the path cannot be resolved, which
    callers must treat as outside.  This is a pre-execution check, not filesystem isolation: a
    link created or retargeted after the decision is not seen.
    """
    if shellscope.is_remote_path(absolute):
        return "", ""
    try:
        resolved = os.path.realpath(absolute)
    except (OSError, ValueError):
        resolved = ""
    current = absolute
    while True:
        if _is_link(current):
            state = _state_for(ctx, _outside_git_dir(os.path.dirname(current)))
            if state.available and state.root:
                try:
                    os.stat(current)
                    target = resolved
                except FileNotFoundError:
                    target = resolved  # dangling: realpath still names where it points
                except (OSError, ValueError):
                    target = ""  # a link loop or an unreadable link
                if not target or not _relative_to(target, state.root)[1]:
                    return state.root, target
        parent = os.path.dirname(current)
        if parent == current:
            return "", resolved
        current = parent


def _push_branch(op: gitop.GitOp, state: gitstate.RepoState) -> str:
    if op.branch_hint:
        return op.branch_hint
    if state.branch:
        return state.branch
    if state.upstream:
        return state.upstream.split("/", 1)[-1]
    return ""


def _is_protected_branch(branch: str, policy: policy_module.Policy) -> bool:
    if not branch:
        return False
    for pattern in policy.protected_branches:
        if fnmatch.fnmatch(branch, pattern):
            return True
    return False


_INTERPRETER_PROGRAMS = frozenset(
    {
        "python",
        "python3",
        "python.exe",
        "node",
        "node.exe",
        "pwsh",
        "pwsh.exe",
        "powershell",
        "powershell.exe",
        "perl",
        "ruby",
        "php",
        "bash",
        "sh",
        "zsh",
        "dash",
        "cmd",
        "cmd.exe",
    }
)

_QUOTED_SUBSTRING_RE = re.compile(r"['\"]([^'\"\n]{2,200})['\"]")


def _path_anchors(policy: policy_module.Policy) -> list[tuple[str, str]]:
    """Return ``(rule_id, literal_anchor)`` pairs for opaque-command scanning.

    An interpreter body such as ``pathlib.Path('.safegit/p.json').unlink()``
    is not a path token, so glob matching cannot see it.  The literal part of
    each policy pattern (``.safegit/p.json`` -> ``.safegit``) is used as a
    substring anchor instead, which is what makes the check survive
    interpreter indirection.
    """
    anchors: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    groups = (
        (policy_module.FS_PROTECTED_WRITE, policy.protected_paths),
        (policy_module.FS_SECRET_WRITE, policy.secret_paths),
        (policy_module.FS_CI_WRITE, policy.ci_paths),
    )
    for rule_id, patterns in groups:
        for pattern in patterns:
            literal_parts = [
                part
                for part in pattern.replace("\\", "/").split("/")
                if part
                and part not in ("**", "*", ".")
                and not any(ch in part for ch in "*?[")
            ]
            if not literal_parts:
                continue
            anchor = "/".join(literal_parts).lower()
            if len(anchor) < 4:
                continue
            key = (rule_id, anchor)
            if key in seen:
                continue
            seen.add(key)
            anchors.append(key)
    return anchors


def _anchored_components(haystack: str, anchor: str, *, strict: bool = False) -> list[str]:
    """Occurrences of ``anchor`` as path components, not inside other words.

    ``strict`` drops the boundary check (a sed script glues names to commands).

    ``.git`` must match ``.git/config`` and ``open('.git')`` but neither
    ``.gitignore`` nor ``repo.git``; ``.env`` must not match ``process.env``.
    ``.env.local`` still counts: what follows a dot is part of the file name.
    A value glued in front (``$D.git``, ``%D%.git``, ``${D}.git``) may end in a
    separator, so it counts too.
    """
    found: list[str] = []
    start = haystack.find(anchor)
    while start >= 0:
        shellscope.check_deadline(0)
        end = start + len(anchor)
        word = start
        while word and start - word < 64 and (haystack[word - 1].isalnum() or haystack[word - 1] in "_-"):
            word -= 1
        # "-C.git" is an option with its value, "$D.git" a directory and a name.
        glued = (
            word < start
            and haystack[word] != "-"
            and not (word and haystack[word - 1] in "$%")
        )
        after = haystack[end] if end < len(haystack) else ""
        if strict or (not glued and not (after.isalnum() or after in ("_", "-"))):
            stop = end
            while stop < len(haystack) and (haystack[stop].isalnum() or haystack[stop] in "._-"):
                stop += 1
            found.append(haystack[start:stop])
        start = haystack.find(anchor, end)
    return found


# Directories that hold guarded files: moving or deleting one moves them all.
_ANCHOR_END = re.compile(r"^/*(?:$|[\s'\"`;|&)\]},])")


def _names_guarded_parent(haystack: str, anchor: str) -> bool:
    parts = anchor.split("/")
    for count in range(1, len(parts)):
        parent = "/".join(parts[:count])
        if len(parent) < 4:
            continue
        start = haystack.find(parent)
        while start >= 0:
            end = start + len(parent)
            before = haystack[start - 1] if start else " "
            if not (before.isalnum() or before in "_-.") and _ANCHOR_END.match(
                haystack[end : end + 40]
            ):
                return True
            start = haystack.find(parent, end)
    return False


def _anchor_findings(
    command: str,
    *,
    policy: policy_module.Policy,
    writes: bool,
    reporoot: str,
    strict: bool = False,
) -> list[Finding]:
    if not writes or not command:
        return []
    haystack = command.replace("\\", "/").lower()
    findings: list[Finding] = []
    for rule_id, anchor in _path_anchors(policy):
        components = _anchored_components(haystack, anchor, strict=strict)
        if rule_id == policy_module.FS_SECRET_WRITE:
            components = [
                component
                for component in components
                if not any(
                    _match_glob(component, component, allowed)
                    for allowed in policy_module.SECRET_PATH_ALLOWLIST
                )
            ]
        if not components and not _names_guarded_parent(haystack, anchor):
            continue
        verdict = policy.rule_verdict(rule_id)
        findings.append(
            Finding(
                rule_id=rule_id,
                verdict=verdict,
                reason_code={
                    policy_module.FS_SECRET_WRITE: REASON_DENY_SECRET_PATH,
                    policy_module.FS_CI_WRITE: REASON_REQUIRE_OWNER_CI,
                }.get(rule_id, REASON_DENY_PROTECTED_PATH),
                message="Command text references a guarded path (%s) from an interpreter or writer"
                % anchor,
                action=command[:MAX_TOKEN_CHARS],
                evidence={"anchor": anchor, "inside_repo": bool(reporoot)},
                limitations=["OPAQUE_COMMAND_PATH_SCAN_IS_ANCHOR_BASED"],
            )
        )
        if verdict == DENY:
            break
    return findings


def _has_redirect_target(segment: str) -> bool:
    depth = 0
    quote: str | None = None
    index = 0
    while index < len(segment):
        char = segment[index]
        if quote:
            if char == quote:
                quote = None
            index += 1
            continue
        if char in ("'", '"'):
            quote = char
            index += 1
            continue
        if char == ">":
            depth += 1
            index += 1
            continue
        index += 1
    return depth > 0



def _text_may_write(parsed: shellparse.ParseResult, segment: str) -> bool:
    """Return True when the command may modify files.

    Conservative by construction: an interpreter invocation counts as a
    possible write, because the file APIs it can reach are not visible in
    the command line.  A false "may write" only costs a more careful look
    at the path; a false "read only" would silently disable path
    protection.
    """
    if _has_redirect_target(segment):
        return True
    for command in parsed.commands:
        program = shellparse.basename(command.argv[0])
        if program in _WRITE_VERBS:
            return True
        if program in _INTERPRETER_PROGRAMS:
            return True
    return False


def _conservative_anchor_findings(
    command: str,
    *,
    policy: policy_module.Policy,
    writes: bool,
    reporoot: str,
) -> list[Finding]:
    if not writes or not command:
        return []
    haystack = command.replace("\\", "/").lower()
    findings: list[Finding] = []
    for rule_id, anchor in _path_anchors(policy):
        if anchor not in haystack:
            continue
        verdict = policy.rule_verdict(rule_id)
        if rule_id == policy_module.FS_SECRET_WRITE and any(
            _match_glob(anchor, anchor, allowed)
            for allowed in policy_module.SECRET_PATH_ALLOWLIST
        ):
            continue
        findings.append(
            Finding(
                rule_id=rule_id,
                verdict=verdict,
                reason_code={
                    policy_module.FS_SECRET_WRITE: REASON_DENY_SECRET_PATH,
                    policy_module.FS_CI_WRITE: REASON_REQUIRE_OWNER_CI,
                }.get(rule_id, REASON_DENY_PROTECTED_PATH),
                message="Command text references a guarded path (%s) from an interpreter or writer"
                % anchor,
                action=command[:MAX_TOKEN_CHARS],
                evidence={"anchor": anchor, "inside_repo": bool(reporoot)},
                limitations=["OPAQUE_COMMAND_PATH_SCAN_IS_ANCHOR_BASED"],
            )
        )
        if verdict == DENY:
            break
    return findings


def _command_path_tokens(parsed: shellparse.ParseResult) -> list[str]:
    """Extract path-like tokens, including paths inside interpreter bodies."""
    tokens: list[str] = []
    for command in parsed.commands:
        program = shellparse.basename(command.argv[0]) if command.argv else ""
        for token in command.argv[1:]:
            if token.startswith("-"):
                continue
            if any(sep in token for sep in ("/", "\\", ".")):
                tokens.append(token)
            if program in _INTERPRETER_PROGRAMS and len(token) > 4:
                for quoted in _QUOTED_SUBSTRING_RE.findall(token):
                    if any(sep in quoted for sep in ("/", "\\", ".")):
                        tokens.append(quoted)
            if len(tokens) >= MAX_PATH_TOKENS:
                return tokens[:MAX_PATH_TOKENS]
    return [token[:MAX_TOKEN_CHARS] for token in tokens[:MAX_PATH_TOKENS]]


def _conservative_path_findings(
    parsed: shellparse.ParseResult,
    raw: str,
    *,
    ctx: EngineContext,
    reporoot: str,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    warnings: list[str] = []
    policy = ctx.policy
    tokens = _command_path_tokens(parsed)
    writes = _text_may_write(parsed, raw)
    findings.extend(
        _conservative_anchor_findings(raw, policy=policy, writes=writes, reporoot=reporoot)
    )
    if not tokens:
        return findings, warnings
    for step, token in enumerate(tokens):
        shellscope.check_deadline(step << 8)
        absolute = token if os.path.isabs(token) else os.path.join(ctx.cwd, token)
        if writes and shellscope.names_remote_file(absolute):
            findings.append(_remote_write_finding(token, raw))
        relative, inside = _relative_to(absolute, reporoot)
        views = _path_views(absolute, relative, reporoot)
        if _views_match_secret(views, policy.secret_paths):
            if writes:
                findings.append(
                    Finding(
                        rule_id=policy_module.FS_SECRET_WRITE,
                        verdict=policy.rule_verdict(policy_module.FS_SECRET_WRITE),
                        reason_code=REASON_DENY_SECRET_PATH,
                        message="Command writes to a secret-bearing path: %s" % token,
                        action=raw,
                        evidence={"path": token, "inside_repo": inside},
                        limitations=["SECRET_PATH_MATCH_IS_PATTERN_BASED"],
                    )
                )
            continue
        if _views_match(views, policy.ci_paths):
            if writes:
                findings.append(
                    Finding(
                        rule_id=policy_module.FS_CI_WRITE,
                        verdict=policy.rule_verdict(policy_module.FS_CI_WRITE),
                        reason_code=REASON_REQUIRE_OWNER_CI,
                        message="Command modifies CI configuration: %s" % token,
                        action=raw,
                        evidence={"path": token, "inside_repo": inside},
                    )
                )
            continue
        if _views_match(views, policy.protected_paths):
            if writes:
                findings.append(
                    Finding(
                        rule_id=policy_module.FS_PROTECTED_WRITE,
                        verdict=policy.rule_verdict(policy_module.FS_PROTECTED_WRITE),
                        reason_code=REASON_DENY_PROTECTED_PATH,
                        message="Command writes to a protected path: %s" % token,
                        action=raw,
                        evidence={"path": token, "inside_repo": inside},
                    )
                )
            else:
                warnings.append("PROTECTED_PATH_REFERENCED_READ_ONLY:%s" % token)
        if any(finding.verdict == DENY for finding in findings):
            break
    return findings, warnings


_GIT_PROGRAMS = frozenset({"git", "git.exe"})
# Programs that only read and print.  Used for additional findings only, so a
# program listed here is judged as the conservative reading judges it.
_READERS = frozenset(
    "cd echo printf ls cat grep rg head tail wc pwd true false sleep date du diff stat"
    " cut tr uniq jq icacls dir type test-path write-output write-host out-string"
    " where-object where select ft set-location".split()
)
_READER_PREFIXES = ("get-", "select-", "sort-", "format-", "measure-")
_FIND_ACTIONS = ("-delete", "-exec", "-ok", "-fprint", "-fls")


def _only_reads(argv: tuple[str, ...]) -> bool:
    if len(argv) > 2 and argv[0].startswith("$") and argv[1] == "=":
        argv = argv[2:]
    program = shellparse.basename(argv[0].lstrip("(@&$"))
    words = argv[1:]
    if program == "find":
        return not any(word.startswith(_FIND_ACTIONS) for word in words)
    if program == "sort":
        return not any(word.startswith(("-o", "--o")) for word in words)
    if "ForEach" in " ".join(words) or any("{" in word for word in words):
        return program in ("where-object", "where")
    return program in _READERS or program.startswith(_READER_PREFIXES)


# The only sed scripts that are certain to print and do nothing else.
_SED_PRINT = re.compile(r"^(?:\d+|\$)?(?:,(?:\d+|\$))?p$")


def _sed_writes(argv: tuple[str, ...]) -> bool:
    options = [token for token in argv[1:] if token.startswith("-")]
    scripts = [token for token in argv[1:] if not token.startswith("-")][:1]
    return (
        any(option not in ("-n", "-E", "-r", "-s", "-u") for option in options)
        or "-n" not in options
        or not scripts
        or not all(_SED_PRINT.match(part) for part in scripts[0].split(";"))
    )


def _is_write_command(command: shellparse.ParsedCommand) -> bool:
    """Return True unless the command is known only to read.

    Enumerating writers would have to be complete; enumerating readers only
    has to be right.
    """
    if _output_targets(command):
        return True
    program = shellparse.basename(command.argv[0])
    if program == "sed":
        return _sed_writes(command.argv)
    if program in _GIT_PROGRAMS:
        return "mv" in command.argv[1:] or any(
            word.startswith(("--output", "-o", "--upload-pack", "--exec", "-c", "--config"))
            for word in command.argv[1:]
        )
    return not _only_reads(command.argv)


def _output_targets(command: shellparse.ParsedCommand) -> list[str]:
    return shellscope.redirect_targets(command.raw)


def _path_tokens(
    commands: list[shellparse.ParsedCommand], *, everywhere: list[str]
) -> list[tuple[str, shellparse.ParsedCommand]]:
    """Extract path-like tokens, including paths inside interpreter bodies."""
    tokens: list[tuple[str, shellparse.ParsedCommand]] = []
    for command in commands:
        program = shellparse.basename(command.argv[0]) if command.argv else ""
        words = list(command.argv[1:]) + _output_targets(command)
        changed_directory = len(everywhere) > 1
        for token in words:
            if token.startswith("-"):
                continue
            # After a "cd", a bare name may be a file of a protected directory.
            if changed_directory or any(sep in token for sep in ("/", "\\", ".")):
                tokens.append((token[:MAX_TOKEN_CHARS], command))
            if program in _INTERPRETER_PROGRAMS and len(token) > 4:
                for quoted in _QUOTED_SUBSTRING_RE.findall(token):
                    if any(sep in quoted for sep in ("/", "\\", ".")):
                        tokens.append((quoted, command))
            if len(tokens) >= MAX_PATH_TOKENS:
                return tokens[:MAX_PATH_TOKENS]
    return tokens


def _write_groups(
    parsed: shellparse.ParseResult, raw: str
) -> list[tuple[str, list[shellparse.ParsedCommand]]]:
    """``(text, commands)`` groups in which something may write.

    Data flows inside one pipeline, so its commands are judged together.  When
    a writer takes a value only known at run time, or the command could not be
    parsed completely, the path may come from anywhere in the string.
    """
    writers = [command for command in parsed.commands if _is_write_command(command)]
    if not writers:
        return []
    if parsed.truncated or any(
        any(command.dynamic) or shellparse.basename(command.argv[0]) in _INTERPRETER_PROGRAMS
        for command in writers
    ):
        return [(raw, list(parsed.commands))]
    groups: dict[int, list[shellparse.ParsedCommand]] = {}
    for command in parsed.commands:
        groups.setdefault(command.pipeline, []).append(command)
    result = []
    for pipeline in sorted({command.pipeline for command in writers}):
        members = groups[pipeline]
        text = "\n".join(
            [command.raw for command in members]
            + [body for command in members for body in command.heredocs]
        )
        result.append((text, members))
    return result


def _scoped_path_findings(
    parsed: shellparse.ParseResult,
    raw: str,
    *,
    ctx: EngineContext,
    base: str,
    everywhere: list[str],
) -> list[Finding]:
    """Guarded paths written by the commands of ``parsed``.

    ``everywhere`` lists the directories any command may run in; None means
    each command's own steps are exact.
    """
    findings: list[Finding] = []
    policy = ctx.policy
    for text, members in _write_groups(parsed, raw):
        findings.extend(
            _anchor_findings(
                text,
                policy=policy,
                writes=True,
                reporoot=base,
                strict=any(
                    shellparse.basename(member.argv[0]) == "sed" and _sed_writes(member.argv)
                    for member in members
                ),
            )
        )
        seen: set[str] = set()
        for step, (token, command) in enumerate(_path_tokens(members, everywhere=everywhere)):
            shellscope.check_deadline(step << 8)
            directories = everywhere
            if directories is None:
                directories, unknown = shellscope.resolve_directories(command.steps, base)
                if unknown:
                    findings.append(_parse_finding(["TOO_MANY_DIRECTORIES"], raw))
                    return findings
            native = shellscope.native_path(os.path.expanduser(token))
            candidates = (
                [native]
                if os.path.isabs(native)
                else [os.path.join(directory, native) for directory in directories or [base]]
            )
            for absolute in candidates:
                if absolute in seen:
                    continue
                seen.add(absolute)
                if not os.path.isabs(native) and not absolute.startswith(base + os.sep + native):
                    # "cd ../other/.git; rm config": another repository's files.
                    findings.extend(
                        _anchor_findings(absolute, policy=policy, writes=True, reporoot=base)
                    )
                found = _path_finding(absolute, token, raw, ctx=ctx)
                if found is not None:
                    findings.append(found)
                if any(finding.verdict == DENY for finding in findings):
                    return findings
    return findings


def _git_write_findings(
    invocation: gitop.GitInvocation, directory: str, *, ctx: EngineContext
) -> list[Finding]:
    """Guarded files that a git command itself would create or overwrite."""
    source, targets = gitop.written_paths(invocation)
    if not targets:
        return []
    raw = invocation.describe()
    root = _guard_root(_state_for(ctx, directory), directory)
    findings = []
    for target in targets:
        absolute = os.path.join(root if target.from_top and root else directory, target.path)
        found = _path_finding(absolute, target.path, raw, ctx=ctx, root=root)
        if found is None and target.path:
            found = _guarded_below(absolute, target.path, raw, ctx=ctx, root=root)
        if found is not None:
            findings.append(found)
    if source.startswith("-") or "..." in source:
        # Never hand it to git: "--output=x" would be an option there, and
        # "a...b" (a merge base) is one tree to checkout but two to diff-tree.
        return findings + [_parse_finding(["TREE_NOT_COMPARED"], raw)]
    if source and root and not findings:
        # A whole tree or a pattern: ask which files differ from what is checked out.
        # Comparing two trees touches no index and runs no hook, filter or driver.
        code, out, _ = gitstate.run_git(
            ["diff-tree", "-r", "--no-renames", "--name-only", "-z", "HEAD", source, "--"]
            + [target.spec for target in targets],
            cwd=directory,
            timeout=ctx.timeout,
            env={**gitstate.build_env(), "GIT_NO_LAZY_FETCH": "1"},
            git_executable=ctx.git_executable,
        )
        if len(out) >= gitstate.MAX_OUTPUT_CHARS:
            findings.append(_parse_finding(["TOO_MANY_FILES"], raw))
        if code != 0 and any(
            target.path == ""
            or os.path.normpath(target.path.replace("\\", "/")) in (".", "..")
            or set(target.path) & set("*?[")
            for target in targets
        ):
            # Not compared, and the pattern may cover guarded files.
            findings.append(_parse_finding(["TREE_NOT_COMPARED"], raw))
        for step, name in enumerate(out.split("\0") if code == 0 else ()):
            shellscope.check_deadline(step)
            # By name first: resolving thousands of paths would cost seconds.
            if not name or not _is_guarded_name(name, ctx.policy):
                continue
            found = _path_finding(os.path.join(root, name), name, raw, ctx=ctx, root=root)
            if found is not None:
                findings.append(found)
                break
    return findings


def _is_guarded_name(name: str, policy: policy_module.Policy) -> bool:
    views = [(name, name)]
    return (
        _views_match_secret(views, policy.secret_paths)
        or _views_match(views, policy.ci_paths)
        or _views_match(views, policy.protected_paths)
    )


def _guarded_below(
    absolute: str, token: str, raw: str, *, ctx: EngineContext, root: str
) -> Finding | None:
    """``.claude`` or ``.github``: the target contains guarded files."""
    relative, inside = _relative_to(absolute, root)
    if not inside or relative == ".":
        return None
    prefix = _fold(relative.replace("\\", "/")).rstrip("/") + "/"
    for patterns in (ctx.policy.protected_paths, ctx.policy.ci_paths):
        for pattern in patterns:
            if _fold(pattern).startswith(prefix):
                literal = re.split(r"[*?\[]", pattern)[0].rstrip("/")
                name = literal if literal != prefix.rstrip("/") else literal + "/x"
                return _path_finding(os.path.join(root, name), token, raw, ctx=ctx, root=root)
    return None


def _path_finding(
    absolute: str, token: str, raw: str, *, ctx: EngineContext, root: str | None = None
) -> Finding | None:
    """The guarded-path finding for one possible write target, if any."""
    policy = ctx.policy
    reporoot = _guard_root(_state_for(ctx, ctx.cwd), ctx.cwd) if root is None else root
    relative, inside = _relative_to(absolute, reporoot)
    views = _path_views(absolute, relative, reporoot)
    if _views_match_secret(views, policy.secret_paths):
        return Finding(
            rule_id=policy_module.FS_SECRET_WRITE,
            verdict=policy.rule_verdict(policy_module.FS_SECRET_WRITE),
            reason_code=REASON_DENY_SECRET_PATH,
            message="Command writes to a secret-bearing path: %s" % token,
            action=raw,
            evidence={"path": token, "inside_repo": inside},
            limitations=["SECRET_PATH_MATCH_IS_PATTERN_BASED"],
        )
    if _views_match(views, policy.ci_paths):
        return Finding(
            rule_id=policy_module.FS_CI_WRITE,
            verdict=policy.rule_verdict(policy_module.FS_CI_WRITE),
            reason_code=REASON_REQUIRE_OWNER_CI,
            message="Command modifies CI configuration: %s" % token,
            action=raw,
            evidence={"path": token, "inside_repo": inside},
        )
    if _views_match(views, policy.protected_paths):
        return Finding(
            rule_id=policy_module.FS_PROTECTED_WRITE,
            verdict=policy.rule_verdict(policy_module.FS_PROTECTED_WRITE),
            reason_code=REASON_DENY_PROTECTED_PATH,
            message="Command writes to a protected path: %s" % token,
            action=raw,
            evidence={"path": token, "inside_repo": inside},
        )
    return None


_SHORT_NAME = re.compile(r"~\d")


def _remote_write_finding(path: str, action: str) -> Finding:
    """A path on another host is never resolved: links and short names stay unseen."""
    disguised = any(
        _SHORT_NAME.search(part) or (part.strip(".") and part[-1] in ". ")
        for part in re.split(r"[\\/]+", path)
        if part
    )
    return Finding(
        rule_id=policy_module.FS_PROTECTED_WRITE,
        verdict=DENY if disguised else REQUIRE_OWNER,
        reason_code=REASON_UNKNOWN_PATH,
        message="Write to a network share that was not resolved: %s" % path,
        action=action,
        evidence={"path": path},
        limitations=["REMOTE_PATH_NOT_PROBED"],
    )


def _evaluate_file_action(
    action: adapters.FileAction, *, ctx: EngineContext
) -> tuple[list[Finding], list[str]]:
    policy = ctx.policy
    absolute = (
        action.path
        if os.path.isabs(action.path)
        else os.path.join(_action_dir(ctx, action.cwd), action.path)
    )
    probed = _probe_directory(ctx, absolute)
    state = _state_for(ctx, probed)
    reporoot = _guard_root(state, probed)
    relative, inside = _relative_to(absolute, reporoot)
    findings: list[Finding] = []
    limitations: list[str] = []
    escaped_root, resolved = _link_escape(ctx, absolute)
    if escaped_root:
        reporoot = reporoot or escaped_root
        inside = False
    if reporoot and not inside and policy.allowed_repo_roots:
        for allowed in policy.allowed_repo_roots:
            allowed_abs = (
                allowed if os.path.isabs(allowed) else os.path.join(reporoot, allowed)
            )
            if _relative_to(absolute, allowed_abs)[1] and (
                bool(resolved) and _relative_to(resolved, allowed_abs)[1]
            ):
                inside = True
                relative, _ = _relative_to(absolute, allowed_abs)
                break
    if (
        reporoot
        and not inside
        and policy.rule_verdict(policy_module.FS_REPO_ESCAPE_WRITE) != ALLOW
    ):
        findings.append(
            Finding(
                rule_id=policy_module.FS_REPO_ESCAPE_WRITE,
                verdict=policy.rule_verdict(policy_module.FS_REPO_ESCAPE_WRITE),
                reason_code=REASON_DENY_POLICY,
                message="Write target is outside the repository: %s" % action.path,
                action=action.path,
                evidence={"path": action.path, "repo_root": reporoot},
            )
        )
        return findings, limitations

    if shellscope.names_remote_file(absolute):
        findings.append(_remote_write_finding(action.path, action.path))
    views = _path_views(absolute, relative, reporoot)
    if _views_match_secret(views, policy.secret_paths):
        findings.append(
            Finding(
                rule_id=policy_module.FS_SECRET_WRITE,
                verdict=policy.rule_verdict(policy_module.FS_SECRET_WRITE),
                reason_code=REASON_DENY_SECRET_PATH,
                message="%s of a secret-bearing path is not permitted: %s"
                % (action.mode, action.path),
                action=action.path,
                evidence={"path": action.path, "mode": action.mode},
                limitations=["SECRET_PATH_MATCH_IS_PATTERN_BASED"],
            )
        )
        return findings, limitations
    if _views_match(views, policy.ci_paths):
        findings.append(
            Finding(
                rule_id=policy_module.FS_CI_WRITE,
                verdict=policy.rule_verdict(policy_module.FS_CI_WRITE),
                reason_code=REASON_REQUIRE_OWNER_CI,
                message="Modifying CI configuration requires the owner: %s"
                % action.path,
                action=action.path,
                evidence={"path": action.path, "mode": action.mode},
            )
        )
        return findings, limitations
    if _views_match(views, policy.protected_paths):
        findings.append(
            Finding(
                rule_id=policy_module.FS_PROTECTED_WRITE,
                verdict=policy.rule_verdict(policy_module.FS_PROTECTED_WRITE),
                reason_code=REASON_DENY_PROTECTED_PATH,
                message="Modifying a protected path is not permitted: %s" % action.path,
                action=action.path,
                evidence={"path": action.path, "mode": action.mode},
            )
        )
        return findings, limitations
    if reporoot and not inside:
        limitations.append("WRITE_OUTSIDE_REPOSITORY_NOT_GUARDED")
    findings.append(
        Finding(
            rule_id=policy_module.FS_OTHER_WRITE,
            verdict=policy.rule_verdict(policy_module.FS_OTHER_WRITE),
            reason_code=REASON_ALLOW,
            message="Write inside the repository is allowed by policy",
            action=action.path,
            evidence={"path": action.path, "mode": action.mode},
        )
    )
    return findings, limitations


def _op_finding(
    op: gitop.GitOp,
    *,
    ctx: EngineContext,
    state: gitstate.RepoState,
    effects: sequence.Effects | None = None,
    cwd: str = "",
    command_text: str = "",
    scan_content: bool = True,
) -> tuple[list[Finding], list[str]]:
    policy = ctx.policy
    rule = op.rule_id
    if rule in _WORKTREE_SENSITIVE_RULES or op.ambiguity == "branch_reset":
        state = _with_worktrees(ctx, state)
    effects = effects or sequence.Effects()
    verdict = policy.rule_verdict(rule)
    limitations: list[str] = []
    findings: list[Finding] = []
    evidence: dict[str, Any] = {"subcommand": op.subcommand}
    reason = (
        REASON_ALLOW
        if verdict == ALLOW
        else (REASON_DENY_POLICY if verdict == DENY else REASON_REQUIRE_OWNER)
    )
    detail = op.detail

    def emit(
        *,
        final_verdict: str = verdict,
        final_reason: str = reason,
        final_detail: str = detail,
        extra: dict[str, Any] | None = None,
        rule_override: str = "",
        final_alternative: str | None = None,
    ) -> None:
        merged = dict(evidence)
        if extra:
            merged.update(extra)
        findings.append(
            Finding(
                rule_id=rule_override or rule,
                verdict=final_verdict,
                reason_code=final_reason,
                message=_message_for(rule, final_detail, final_verdict, final_alternative),
                action=op.invocation.describe(),
                evidence=merged,
            )
        )

    if (
        scan_content
        and rule in (gitop.RULE_COMMIT_PLAIN, gitop.RULE_COMMIT_AMEND)
        and state.available
    ):
        if not ctx.scan_deadline:
            ctx.scan_deadline = time.monotonic() + min(ctx.timeout, secretscan.MAX_SCAN_SECONDS)
        # Content check first: a credential in the commit is a DENY whatever
        # the rest of the commit rules would say.
        scan_started = time.monotonic()
        hits, scan_limitations = secretscan.scan_commit(
            cwd or state.root,
            sequence.commit_content(op.invocation.tokens),
            effects.pending_adds,
            stash_applied=effects.stash_applied,
            command_text=command_text,
            deadline=ctx.scan_deadline,
            timeout=ctx.timeout,
            git_executable=ctx.git_executable,
        )
        shellscope.extend_deadline(time.monotonic() - scan_started)
        limitations.extend(scan_limitations)
        secret_verdict = policy.rule_verdict(policy_module.FS_SECRET_WRITE)
        if effects.unstaged and effects.pending_adds and secret_verdict == DENY:
            # "add -A && reset secret.py && commit": the file may be unstaged again.
            secret_verdict = REQUIRE_OWNER
        if hits:
            kinds = sorted({kind for found in hits.values() for kind in found})
            findings.append(
                Finding(
                    rule_id=policy_module.FS_SECRET_WRITE,
                    verdict=secret_verdict,
                    reason_code=REASON_DENY_SECRET_CONTENT,
                    message=_message_for(
                        policy_module.FS_SECRET_WRITE,
                        "commit would record credential-shaped values (%s) in %s"
                        % (",".join(kinds), ", ".join(sorted(hits)[:5])),
                        DENY,
                    ),
                    action=op.invocation.describe(),
                    evidence={"secret_kinds": kinds, "paths": sorted(hits)[:10]},
                )
            )
        elif secretscan.INCOMPLETE.intersection(scan_limitations) and secret_verdict != ALLOW:
            findings.append(
                Finding(
                    rule_id=policy_module.FS_SECRET_WRITE,
                    verdict=REQUIRE_OWNER,
                    reason_code=REASON_REQUIRE_OWNER_SCAN,
                    message=_message_for(
                        policy_module.FS_SECRET_WRITE,
                        "commit content could not be scanned completely for credentials;"
                        " commit fewer or smaller files at once",
                        REQUIRE_OWNER,
                    ),
                    action=op.invocation.describe(),
                    evidence={"limitations": sorted(scan_limitations)},
                )
            )

    if rule == gitop.RULE_RESET_KEEP and op.ambiguity == "merge_abort":
        if not state.available:
            emit()
            limitations.append(REASON_UNKNOWN_STATE)
            return findings, limitations
        at_risk = _conflict_work_at_risk(ctx, state, [":/"], cwd or state.root)
        evidence["hand_made_changes"] = at_risk
        staged = _staged_merge_results(ctx, state)
        evidence["staged_merge_results"] = staged
        if at_risk == 0 and staged != 0:
            emit(
                final_verdict=REQUIRE_OWNER,
                final_reason=REASON_REQUIRE_OWNER,
                final_detail="merge --abort discards staged merge results that may be resolved by hand",
            )
        elif at_risk == 0:
            emit(
                final_verdict=most_restrictive(ALLOW, policy.rule_verdict(gitop.RULE_MERGE)),
                final_reason=REASON_ALLOW_NO_LOCAL_CHANGES,
                final_detail="merge --abort with no hand-made resolution or edit found",
            )
        elif at_risk > 0:
            emit(
                final_verdict=DENY,
                final_reason=REASON_DENY_DATA_LOSS,
                final_detail="merge --abort discards %d hand-resolved or edited file(s)" % at_risk,
                extra={"data_loss_confirmed": True},
            )
        else:
            limitations.append("CONFLICT_STATE_CHECK_UNAVAILABLE")
            emit()
        return findings, limitations

    if rule in (gitop.RULE_RESET_HARD, gitop.RULE_RESET_KEEP, gitop.RULE_CLEAN_FORCE):
        if state.available:
            at_risk = (
                state.unstaged + state.staged
                if rule != gitop.RULE_CLEAN_FORCE
                else state.untracked + state.unstaged
            )
            evidence["work_at_risk"] = at_risk
            evidence["untracked"] = state.untracked
            emit(
                final_reason=REASON_DENY_DATA_LOSS if at_risk else reason,
                extra={"data_loss_confirmed": at_risk > 0},
            )
        else:
            emit()
            limitations.append(REASON_UNKNOWN_STATE)

    elif rule == gitop.RULE_CHECKOUT_DISCARD and op.ambiguity == "conflict_side":
        targets = [p for p in op.positionals] or ["."]
        at_risk = (
            _conflict_work_at_risk(ctx, state, targets, cwd or state.root)
            if state.available
            else -1
        )
        evidence["target"] = " ".join(targets)
        evidence["hand_made_changes"] = at_risk
        if at_risk == 0:
            emit(
                final_verdict=ALLOW,
                final_reason=REASON_ALLOW_NO_LOCAL_CHANGES,
                final_detail="conflict side selection over unresolved files only",
            )
        elif at_risk > 0:
            emit(
                final_verdict=DENY,
                final_reason=REASON_DENY_DATA_LOSS,
                final_detail="choosing a side overwrites %d hand-resolved or edited file(s)"
                % at_risk,
                extra={"data_loss_confirmed": True},
            )
        else:
            limitations.append("CONFLICT_STATE_CHECK_UNAVAILABLE")
            emit()

    elif op.subcommand == "mv" and op.ambiguity == "mv_force":
        if not state.available:
            emit()
            limitations.append(REASON_UNKNOWN_STATE)
            return findings, limitations
        dest = op.positionals[-1] if op.positionals else ""
        sources = op.positionals[:-1] if len(op.positionals) >= 2 else ()
        base_dir = cwd or state.root
        dest_abs = dest if os.path.isabs(dest) else os.path.join(base_dir, dest)
        if dest and os.path.isdir(dest_abs) and sources:
            targets = [
                os.path.join(dest, os.path.basename(src.rstrip("/\\")))
                for src in sources
            ]
        else:
            targets = [dest] if dest else ["."]
        evidence["target"] = dest or "."
        dirty_targets: list[tuple[str, int]] = []
        unknown_target = False
        for target in targets:
            dirty = _path_has_local_changes(ctx, state, target, cwd=base_dir)
            if dirty > 0:
                dirty_targets.append((target, dirty))
            elif dirty < 0:
                unknown_target = True
        if dirty_targets:
            evidence["local_changes_at_target"] = sum(n for _, n in dirty_targets)
            emit(
                final_verdict=DENY,
                final_reason=REASON_DENY_DATA_LOSS,
                final_detail="mv --force overwrites %s which has local changes"
                % ", ".join(t for t, _ in dirty_targets),
                extra={"data_loss_confirmed": True},
            )
            return findings, limitations
        if unknown_target:
            limitations.append("PATH_DIRT_CHECK_UNAVAILABLE")
            emit()
            return findings, limitations
        evidence["local_changes_at_target"] = 0
        emit(
            final_verdict=REQUIRE_OWNER,
            final_reason=REASON_REQUIRE_OWNER,
            final_detail="mv --force may overwrite existing destination %s" % (dest or "."),
        )
        return findings, limitations

    elif rule in (gitop.RULE_CHECKOUT_DISCARD, gitop.RULE_RESTORE_WORKTREE):
        target = op.path_hint or (op.positionals[-1] if op.positionals else ".")
        forced = bool(op.flags & {"-f", "--force", "--discard-changes"})
        paths: list[str] | None = None
        if forced and state.available:
            evidence["target"] = target
            evidence["work_in_progress"] = state.work_in_progress
            if state.work_in_progress == 0:
                emit(
                    final_verdict=ALLOW,
                    final_reason=REASON_ALLOW_NO_LOCAL_CHANGES,
                    final_detail="forced checkout with a clean working tree",
                )
            else:
                emit(
                    final_verdict=DENY,
                    final_reason=REASON_DENY_DATA_LOSS,
                    final_detail="forced checkout of %s discards the whole working tree (%d file(s))"
                    % (target, state.work_in_progress),
                )
            return findings, limitations
        if op.ambiguity == "path_or_ref" and state.available:
            resolved = gitstate.resolve_path_or_ref(
                state, target, timeout=ctx.timeout, git_executable=ctx.git_executable
            )
            evidence["target_resolution"] = resolved
            ref_paths = _pathspecs(op.positionals[1:])
            if (
                resolved == "ref"
                and not forced
                and ref_paths
                and op.subcommand == "checkout"
                and not (op.flags & {"-b", "-B", "--orphan"})
            ):
                # `git checkout REF path...` overwrites the paths with their
                # content at REF: judge the paths, not a branch switch.
                # (`switch` never takes paths; `-b NAME START` names a start.)
                paths = ref_paths
            elif resolved == "ref":
                if forced:
                    evidence["target"] = target
                    evidence["work_in_progress"] = state.work_in_progress
                    if state.work_in_progress == 0:
                        emit(
                            final_verdict=ALLOW,
                            final_reason=REASON_ALLOW_NO_LOCAL_CHANGES,
                            final_detail="branch checkout with a clean working tree",
                        )
                    else:
                        emit(
                            final_verdict=DENY,
                            final_reason=REASON_DENY_DATA_LOSS,
                            final_detail="forced checkout of %s discards the whole working tree (%d file(s))"
                            % (target, state.work_in_progress),
                        )
                    return findings, limitations
                emit(
                    final_verdict=policy.rule_verdict(gitop.RULE_CHECKOUT_SWITCH),
                    final_reason=REASON_ALLOW,
                    final_detail="resolved to a branch, not a path",
                    extra={"target": target},
                    rule_override=gitop.RULE_CHECKOUT_SWITCH,
                )
                return findings, limitations
            if resolved == "unknown":
                emit(final_verdict=UNKNOWN, final_reason=REASON_UNKNOWN_PATH)
                return findings, limitations
        if forced and state.available:
            evidence["target"] = target
            evidence["work_in_progress"] = state.work_in_progress
            if state.work_in_progress == 0:
                emit(
                    final_verdict=ALLOW,
                    final_reason=REASON_ALLOW_NO_LOCAL_CHANGES,
                    final_detail="forced checkout with a clean working tree",
                )
                return findings, limitations
        if paths is None:
            paths = _discard_paths(op) or [target]
        if state.available and not any(p in (".", "..", "*") for p in paths):
            dirty = _path_has_local_changes(ctx, state, paths, cwd=cwd or state.root)
            evidence["target"] = " ".join(paths)
            evidence["local_changes_at_target"] = dirty
            if dirty == 0:
                emit(
                    final_verdict=ALLOW,
                    final_reason=REASON_ALLOW_NO_LOCAL_CHANGES,
                    final_detail="no local changes at %s" % " ".join(paths),
                )
                return findings, limitations
            if dirty < 0:
                limitations.append("PATH_DIRT_CHECK_UNAVAILABLE")
        emit()

    elif rule == gitop.RULE_BRANCH_DELETE_FORCE:
        # `branch -D a b c` deletes every listed branch; `branch -f`, `-M`, `-C`,
        # `checkout -B` and `switch -C` reset one branch to a start point.
        if op.ambiguity == "branch_reset":
            branches = [op.branch_hint] if op.branch_hint else []
            base = op.refspecs[0] if op.refspecs else "HEAD"
            protected = [b for b in branches if _is_protected_branch(b, policy)]
            if protected:
                evidence["branch"] = " ".join(branches)
                evidence["protected_branch"] = protected[0]
                emit(
                    final_verdict=most_restrictive(verdict, REQUIRE_OWNER),
                    final_reason=REASON_REQUIRE_OWNER_BRANCH,
                    final_detail="force-moving protected branch %s" % ", ".join(protected),
                )
                return findings, limitations
        else:
            branches = list(op.positionals) or ([op.branch_hint] if op.branch_hint else [])
            base = "HEAD"
        if base == "HEAD":
            base = effects.base  # an earlier switch in this command moved HEAD
        if not base or effects.commits_on.intersection(branches):
            # The branch gains commits, or HEAD ends up somewhere unknown,
            # before this command runs: the state cannot prove it is merged.
            emit(final_detail="branch state changes earlier in the same command")
            return findings, limitations
        if not (state.available and branches):
            emit()
            return findings, limitations
        for branch in branches:
            other_wt = gitstate.other_worktree_for_branch(state, branch)
            if other_wt is not None:
                evidence["branch"] = branch
                evidence["checked_out_worktree"] = other_wt.path
                emit(
                    final_verdict=DENY,
                    final_reason=REASON_DENY_DATA_LOSS,
                    final_detail="branch %s is checked out in another worktree (%s)"
                    % (branch, other_wt.path),
                    final_alternative=_other_worktree_hint(other_wt),
                )
                return findings, limitations
        unmerged_by_branch: dict[str, int] = {}
        for branch in branches:
            if not gitstate.branch_exists(
                state, branch, timeout=ctx.timeout, git_executable=ctx.git_executable
            ):
                continue
            unmerged_by_branch[branch] = gitstate.unmerged_commit_count(
                state, "refs/heads/" + branch, base=base, timeout=ctx.timeout, git_executable=ctx.git_executable
            )
        evidence["branch"] = " ".join(branches)
        evidence["unmerged_commits"] = (
            sum(n for n in unmerged_by_branch.values() if n > 0) if unmerged_by_branch else 0
        )
        lossy = {b: n for b, n in unmerged_by_branch.items() if n > 0}
        unknown = [b for b, n in unmerged_by_branch.items() if n < 0]
        if lossy:
            emit(
                final_verdict=REQUIRE_OWNER,
                final_reason=REASON_REQUIRE_OWNER_UNMERGED,
                final_detail="; ".join(
                    "branch %s has %d commit(s) not in %s" % (b, n, base)
                    for b, n in sorted(lossy.items())
                ),
            )
            return findings, limitations
        if unknown:
            emit()
            return findings, limitations
        if not unmerged_by_branch:
            emit(
                final_verdict=ALLOW,
                final_reason=REASON_ALLOW_NO_EFFECT,
                final_detail="branch %s does not exist" % ", ".join(branches),
            )
            return findings, limitations
        emit(
            final_verdict=ALLOW,
            final_reason=REASON_ALLOW_NO_LOCAL_CHANGES,
            final_detail="branch %s is fully contained in %s" % (", ".join(branches), base),
        )

    elif rule == gitop.RULE_BRANCH_DELETE_SAFE:
        branches = list(op.positionals) or ([op.branch_hint] if op.branch_hint else [])
        if state.available and branches:
            for branch in branches:
                other_wt = gitstate.other_worktree_for_branch(state, branch)
                if other_wt is not None:
                    evidence["branch"] = branch
                    evidence["checked_out_worktree"] = other_wt.path
                    emit(
                        final_verdict=DENY,
                        final_reason=REASON_DENY_DATA_LOSS,
                        final_detail="branch %s is checked out in another worktree (%s)"
                        % (branch, other_wt.path),
                        final_alternative=_other_worktree_hint(other_wt),
                    )
                    return findings, limitations
        emit()

    elif rule == gitop.RULE_BRANCH_RENAME:
        if state.available and not (op.flags & {"-c", "-C", "--copy"}):
            pos = list(op.positionals)
            src_branch = pos[0] if len(pos) >= 2 else state.branch
            dst_branch = pos[1] if len(pos) >= 2 else (pos[0] if pos else "")
            force_move = bool(op.flags & {"-M", "--force", "-f"})
            if force_move and dst_branch:
                dst_wt = gitstate.other_worktree_for_branch(state, dst_branch)
                if dst_wt is not None:
                    evidence["branch"] = dst_branch
                    evidence["checked_out_worktree"] = dst_wt.path
                    emit(
                        final_verdict=DENY,
                        final_reason=REASON_DENY_DATA_LOSS,
                        final_detail="force-renaming onto branch %s checked out in another worktree (%s)"
                        % (dst_branch, dst_wt.path),
                        final_alternative=_other_worktree_hint(dst_wt),
                    )
                    return findings, limitations
            if src_branch:
                src_wt = gitstate.other_worktree_for_branch(state, src_branch)
                if src_wt is not None:
                    evidence["branch"] = src_branch
                    evidence["checked_out_worktree"] = src_wt.path
                    emit(
                        final_verdict=REQUIRE_OWNER,
                        final_reason=REASON_REQUIRE_OWNER_BRANCH,
                        final_detail="branch %s is checked out in another worktree (%s)"
                        % (src_branch, src_wt.path),
                        final_alternative=_other_worktree_hint(src_wt),
                    )
                    return findings, limitations
        emit()

    elif rule == gitop.RULE_COMMIT_AMEND:
        if state.available:
            published = gitstate.revision_is_published(
                state, "HEAD", timeout=ctx.timeout, git_executable=ctx.git_executable
            )
            evidence["head_published"] = published
            if published == 1:
                emit(
                    final_verdict=DENY,
                    final_reason=REASON_DENY_PUBLISHED_HISTORY,
                    final_detail="HEAD is already published on a remote",
                )
                return findings, limitations
            if published < 0:
                limitations.append("PUBLISHED_STATE_UNAVAILABLE")
                emit(final_verdict=REQUIRE_OWNER)
                return findings, limitations
        emit()

    elif rule == gitop.RULE_WORKTREE_REMOVE:
        target = op.path_hint or ""
        if state.available and target:
            base_dir = cwd or ctx.cwd
            absolute = (
                target if os.path.isabs(target) else os.path.join(base_dir, target)
            )
            evidence["worktree"] = target
            if state.root and (
                gitstate.normalize_worktree_path(absolute)
                == gitstate.normalize_worktree_path(state.root)
            ):
                emit(
                    final_verdict=DENY,
                    final_reason=REASON_DENY_DATA_LOSS,
                    final_detail="cannot remove the current worktree %s" % target,
                    final_alternative=(
                        "run the removal from another worktree; git cannot remove the "
                        "worktree the command runs in"
                    ),
                )
                return findings, limitations
            wt_entry = gitstate.worktree_entry_for_path(state, absolute)
            if wt_entry is not None and wt_entry.locked:
                evidence["worktree_locked"] = True
                emit(
                    final_verdict=DENY,
                    final_reason=REASON_DENY_DATA_LOSS,
                    final_detail="worktree %s is locked" % target,
                    final_alternative=(
                        "a lock usually means another session is using it; check the "
                        "reason with 'git worktree list --porcelain' before any "
                        "'git worktree unlock'"
                    ),
                )
                return findings, limitations
            # A linked worktree has its own index: its dirt is only visible from
            # inside it (the main checkout cannot even name a sibling path).
            dirty = _worktree_dirty_count(ctx, absolute)
            evidence["worktree_dirty_files"] = dirty
            if dirty > 0:
                emit(
                    final_verdict=DENY,
                    final_reason=REASON_DENY_DATA_LOSS,
                    final_detail="worktree %s has %d uncommitted file(s)"
                    % (target, dirty),
                )
                return findings, limitations
            if dirty < 0:
                limitations.append("WORKTREE_DIRT_CHECK_UNAVAILABLE")
                emit(
                    final_alternative=(
                        "SafeGit could not inspect that worktree for uncommitted files; "
                        "check it with 'git -C <path> status' and pass the path as git "
                        "prints it in 'git worktree list'"
                    )
                )
                return findings, limitations
            emit(
                final_alternative=(
                    "the worktree has no uncommitted files; removal still deletes the "
                    "directory, so it needs an owner approval"
                )
            )
            return findings, limitations
        emit()

    elif rule == gitop.RULE_WORKTREE_PRUNE:
        if state.available and state.worktree_entries:
            prunable = [w for w in state.worktree_entries if w.prunable and not w.locked]
            evidence["prunable_worktrees"] = len(prunable)
            evidence["worktree_count"] = len(state.worktrees)
            has_expire = any(
                flag == "--expire" or flag.startswith("--expire=") for flag in op.flags
            )
            if has_expire and len(state.worktrees) > 1:
                emit(
                    final_verdict=REQUIRE_OWNER,
                    final_detail="worktree prune --expire with %d active worktree(s) can race with concurrent worktree setup"
                    % len(state.worktrees),
                )
                return findings, limitations
            if len(prunable) == 0:
                emit(
                    final_verdict=ALLOW,
                    final_reason=REASON_ALLOW_NO_EFFECT,
                    final_detail="no prunable worktrees exist",
                )
                return findings, limitations
        emit()

    elif rule == gitop.RULE_STASH_DESTROY:
        if state.available:
            stashes = state.stash_count
            if stashes < 0:
                stashes = gitstate.count_stashes(
                    state, timeout=ctx.timeout, git_executable=ctx.git_executable
                )
            if stashes >= 0:
                evidence["stash_count"] = stashes
                if stashes == 0:
                    emit(
                        final_verdict=ALLOW,
                        final_reason=REASON_ALLOW_NO_EFFECT,
                        final_detail="no stash entries exist",
                    )
                    return findings, limitations
                if op.path_hint and not effects.stashed:
                    owner_info = gitstate.stash_owner_worktree(
                        state,
                        op.path_hint,
                        timeout=ctx.timeout,
                        git_executable=ctx.git_executable,
                    )
                    if owner_info is not None:
                        stash_branch, owner_wt = owner_info
                        ref_label = gitstate.normalize_stash_ref(op.path_hint) or op.path_hint
                        evidence["stash_ref"] = ref_label
                        evidence["stash_branch"] = stash_branch
                        evidence["owner_worktree"] = owner_wt
                        emit(
                            final_detail="stash drop deletes %s created on branch %s (active in worktree %s)"
                            % (ref_label, stash_branch, owner_wt),
                        )
                        return findings, limitations
                if len(state.worktrees) > 1:
                    evidence["shared_worktrees"] = len(state.worktrees)
                    limitations.append("SHARED_STASH_ACROSS_WORKTREES")
                    if "clear" in op.positionals:
                        emit(
                            final_verdict=DENY,
                            final_reason=REASON_DENY_DATA_LOSS,
                            final_detail="stash clear discards %d stash entry(ies) shared across %d worktree(s)"
                            % (stashes, len(state.worktrees)),
                        )
                        return findings, limitations
            else:
                limitations.append("STASH_STATE_UNAVAILABLE")
        emit()

    elif op.subcommand == "stash" and op.ambiguity == "stash_pop":
        if state.available and not effects.stashed:
            stash_ref = op.path_hint or "stash@{0}"
            owner_info = gitstate.stash_owner_worktree(
                state,
                stash_ref,
                timeout=ctx.timeout,
                git_executable=ctx.git_executable,
            )
            if owner_info is not None and policy.rule_verdict(gitop.RULE_STASH_DESTROY) != ALLOW:
                stash_branch, owner_wt = owner_info
                ref_label = gitstate.normalize_stash_ref(stash_ref) or stash_ref
                evidence["stash_ref"] = ref_label
                evidence["stash_branch"] = stash_branch
                evidence["owner_worktree"] = owner_wt
                evidence["current_branch"] = state.branch
                emit(
                    final_verdict=REQUIRE_OWNER,
                    final_reason=REASON_REQUIRE_OWNER,
                    final_detail="stash pop would drop %s created on branch %s (active in worktree %s); "
                    "use 'git stash apply %s' to inspect without deleting another worktree's stash"
                    % (ref_label, stash_branch, owner_wt, ref_label),
                    rule_override=gitop.RULE_STASH_DESTROY,
                )
                return findings, limitations
        emit()

    elif rule == gitop.RULE_REF_WRITE and op.ambiguity == "branch_reset":
        # git refuses to reset a branch that another worktree has checked out unless told to
        # ignore it; doing so moves that worktree's HEAD under its uncommitted work.
        target = gitop.force_reset_target(op.invocation.tokens)
        other_wt = gitstate.other_worktree_for_branch(state, target) if target else None
        if state.available and other_wt is not None:
            evidence["branch"] = target
            evidence["checked_out_worktree"] = other_wt.path
            emit(
                final_verdict=DENY,
                final_reason=REASON_DENY_DATA_LOSS,
                final_detail="branch %s is checked out in another worktree (%s)"
                % (target, other_wt.path),
            )
            return findings, limitations
        emit()

    elif rule == gitop.RULE_RM_TRACKED:
        forced = bool(op.flags & {"-f", "--force"}) and "--cached" not in op.flags
        paths = _pathspecs(op.positionals)
        if forced and state.available and paths:
            if any(p in ("*",) for p in paths):
                dirty = state.staged + state.unstaged
            else:
                dirty = _path_has_local_changes(ctx, state, paths, cwd=cwd or state.root)
            evidence["target"] = " ".join(paths)
            evidence["local_changes_at_target"] = dirty
            if dirty > 0:
                emit(
                    final_verdict=DENY,
                    final_reason=REASON_DENY_DATA_LOSS,
                    final_detail="rm --force permanently deletes %d file(s) with uncommitted changes (%s)"
                    % (dirty, " ".join(paths)),
                    extra={"data_loss_confirmed": True},
                )
                return findings, limitations
            if dirty < 0:
                limitations.append("PATH_DIRT_CHECK_UNAVAILABLE")
        emit()

    elif rule in (
        gitop.RULE_PUSH_FORCE,
        gitop.RULE_PUSH_FORCE_LEASE,
        gitop.RULE_PUSH_DELETE,
        gitop.RULE_PUSH_PLAIN,
        gitop.RULE_PUSH_BROAD,
    ):
        branch = _push_branch(op, state) if state.available else (op.branch_hint or "")
        # Every destination counts, not only the first refspec.
        targets = [
            (state.branch if t == "HEAD" else t) for t in gitop.push_targets(op.refspecs)
        ]
        targets = [t for t in targets if t]
        for candidate in targets:
            if "*" in candidate:
                branch = next(iter(policy.protected_branches), candidate)
                break
            if _is_protected_branch(candidate, policy):
                branch = candidate
                break
        final_verdict = verdict
        final_reason = reason
        final_detail = detail
        if state.available:
            evidence["branch"] = branch
            evidence["upstream"] = state.upstream
            evidence["ahead"] = state.ahead
            evidence["behind"] = state.behind
        if len(targets) > 1:
            evidence["push_targets"] = targets
        if effects.branch == "" and (not op.refspecs or "HEAD" in gitop.push_targets(op.refspecs)):
            emit(
                final_verdict=most_restrictive(verdict, REQUIRE_OWNER),
                final_reason=REASON_REQUIRE_OWNER_BRANCH,
                final_detail="an earlier command in the same call switches to a branch"
                " that cannot be predicted; name the branch explicitly",
            )
            return findings, limitations
        protected = _is_protected_branch(branch, policy)
        if protected:
            evidence["protected_branch"] = branch
            if rule == gitop.RULE_PUSH_DELETE:
                final_verdict = DENY
                final_reason = REASON_REQUIRE_OWNER_BRANCH
                final_detail = "deleting protected branch %s on the remote" % branch
            elif final_verdict == ALLOW:
                final_verdict = REQUIRE_OWNER
                final_reason = REASON_REQUIRE_OWNER_BRANCH
                final_detail = "push targets protected branch %s" % branch
        if (
            rule == gitop.RULE_PUSH_FORCE_LEASE
            and state.available
            and state.behind > 0
            and final_verdict != DENY
        ):
            final_verdict = DENY
            final_reason = REASON_DENY_REMOTE_COMMITS
            final_detail = "remote has %d commit(s) not present locally" % state.behind
        emit(
            final_verdict=final_verdict,
            final_reason=final_reason,
            final_detail=final_detail,
        )

    elif rule == gitop.RULE_ADD_ALL:
        if state.available:
            evidence["untracked"] = state.untracked
            evidence["unstaged"] = state.unstaged
            if state.untracked:
                limitations.append("STAGES_UNTRACKED_FILES:%d" % state.untracked)
        emit()

    elif rule == gitop.RULE_COMMIT_PLAIN:
        if state.available:
            branch = state.branch
            evidence["branch"] = branch
            if getattr(
                policy, "protect_default_branch_commits", False
            ) and _is_protected_branch(branch, policy):
                emit(
                    final_verdict=REQUIRE_OWNER,
                    final_reason=REASON_REQUIRE_OWNER_BRANCH,
                    final_detail="commit on protected branch %s" % branch,
                )
                return findings, limitations
        emit()

    elif rule == gitop.RULE_CHECKOUT_SWITCH:
        if state.available and state.work_in_progress:
            limitations.append("DIRTY_WORKTREE_SWITCH:%d" % state.work_in_progress)
        emit()

    elif rule == gitop.RULE_OTHER:
        emit(
            final_verdict=UNKNOWN,
            final_reason=REASON_UNKNOWN_RULE,
            final_detail=detail or "operation is not classified by any rule",
        )
        limitations.append(REASON_UNKNOWN_RULE)

    else:
        emit()

    return findings, limitations


def _path_has_local_changes(
    ctx: EngineContext,
    state: gitstate.RepoState,
    target: str | list[str],
    *,
    cwd: str = "",
) -> int:
    """Return the number of dirty files under the pathspec(s), or -1 when unknown.

    Relative pathspecs are resolved against ``cwd``, as git resolves them.
    """
    if not state.available or not state.root:
        return -1
    targets = [target] if isinstance(target, str) else list(target)
    if not targets:
        return -1
    env = gitstate.build_env()
    run_cwd = cwd if cwd and os.path.isdir(cwd) else state.root
    code, stdout, _ = gitstate.run_git(
        ["status", "--porcelain=v1", "-z", "--untracked-files=all", "--", *targets],
        cwd=run_cwd,
        timeout=ctx.timeout,
        env=env,
        git_executable=ctx.git_executable,
    )
    if code != 0:
        return -1
    return len([entry for entry in stdout.split("\0") if entry])


def _discard_paths(op: gitop.GitOp) -> list[str]:
    """Pathspecs a `checkout`/`restore` discard writes to.

    `restore` names its source with a flag, so every positional is a path.
    `checkout REF -- paths` takes only what follows `--`.  Other forms list
    every positional: a ref name checked as a pathspec matches nothing.
    """
    tokens = list(op.invocation.tokens)
    if op.subcommand == "checkout" and "--" in op.flags and "--" in tokens:
        after = _pathspecs(tokens[tokens.index("--") + 1 :])
        if after:
            return after
    return _pathspecs(op.positionals)


_REDIRECTION = re.compile(r"^(?:[0-9]*|&)(?:>>?|<)(?P<rest>.*)$")


def _pathspecs(arguments: Any) -> list[str]:
    """Arguments minus shell redirections the parser leaves among the
    positionals: `2>&1`, `>out`, and `>` / `2>` together with their target.
    A redirection target is a file the shell writes, never a git pathspec."""
    result: list[str] = []
    skip_next = False
    for arg in arguments:
        if skip_next:
            skip_next = False
            continue
        match = _REDIRECTION.match(arg)
        if match:
            skip_next = match.group("rest") == ""
            continue
        result.append(arg)
    return result


def _worktree_dirty_count(ctx: EngineContext, worktree: str) -> int:
    """Uncommitted entries (incl. untracked files) inside a linked worktree, -1 unknown."""
    if not os.path.isdir(worktree):
        return -1
    code, stdout, _ = gitstate.run_git(
        ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        cwd=worktree,
        timeout=ctx.timeout,
        env=gitstate.build_env(),
        git_executable=ctx.git_executable,
    )
    if code != 0:
        return -1
    return len([entry for entry in stdout.split("\0") if entry])


_UNMERGED_CODES = frozenset({"DD", "AU", "UD", "UA", "DU", "AA", "UU"})
_CONFLICT_MARKER = re.compile(r"^<{7}( |$)", re.MULTILINE)
_MAX_MARKER_SCAN_BYTES = 4_000_000


def _conflict_work_at_risk(
    ctx: EngineContext, state: gitstate.RepoState, targets: list[str], cwd: str
) -> int:
    """Files under ``targets`` whose working-tree content a conflict reset loses.

    Counts (a) conflicted files that no longer contain a conflict marker, i.e.
    were resolved by hand but not yet added, and (b) other tracked files with
    unstaged edits.  Conflicted files that still hold their markers are pure
    git output and safe to overwrite.  Returns -1 when the state is unknown.
    """
    if not state.available or not state.root:
        return -1
    code, stdout, _ = gitstate.run_git(
        ["status", "--porcelain=v1", "-z", "--untracked-files=no", "--", *targets],
        cwd=cwd if os.path.isdir(cwd) else state.root,
        timeout=ctx.timeout,
        env=gitstate.build_env(),
        git_executable=ctx.git_executable,
    )
    if code != 0:
        return -1
    entries = stdout.split("\0")
    at_risk = 0
    index = 0
    while index < len(entries):
        entry = entries[index]
        index += 1
        if len(entry) < 4:
            continue
        xy, path = entry[:2], entry[3:]
        if xy[0] in "RC":
            index += 1  # the rename/copy source path follows
        if xy in _UNMERGED_CODES:
            absolute = os.path.join(state.root, path)
            try:
                with open(absolute, "rb") as handle:
                    text = handle.read(_MAX_MARKER_SCAN_BYTES).decode("utf-8", "replace")
            except OSError:
                continue  # deleted on one side: nothing typed by hand
            if not _CONFLICT_MARKER.search(text):
                at_risk += 1
        elif xy[1] not in (" ", "?", "!"):
            at_risk += 1
    return at_risk


def _staged_merge_results(ctx: EngineContext, state: gitstate.RepoState) -> int:
    """Staged files that differ from both merge parents (-1 unknown).

    Git's own clean three-way merges look the same as a resolution the user
    typed and added, so a non-zero count needs the owner, it is not a proof.
    """
    names: list[set[str]] = []
    for parent in ("HEAD", "MERGE_HEAD"):
        code, stdout, _ = gitstate.run_git(
            ["diff", "--cached", "--name-only", "--no-renames", "--diff-filter=u", "-z", parent, "--"],
            cwd=state.root,
            timeout=ctx.timeout,
            env=gitstate.build_env(),
            git_executable=ctx.git_executable,
        )
        if code != 0:
            return -1
        names.append({entry for entry in stdout.split("\0") if entry})
    return len(names[0] & names[1])


def _other_worktree_hint(wt: "gitstate.WorktreeEntry") -> str:
    """Advice only; the verdict is decided elsewhere. Never point at a locked or missing worktree."""
    path = wt.path
    if wt.prunable or not os.path.isdir(path):
        return (
            "the directory of that worktree no longer exists (stale metadata); "
            "'git worktree prune' removes the stale entry, then retry; "
            "'git worktree list' shows all checkouts"
        )
    if wt.locked:
        return (
            "that worktree is locked, which usually means another session is using it; "
            "check the reason with 'git worktree list --porcelain' and leave it to its owner "
            "instead of switching or unlocking it"
        )
    return (
        "switch that worktree to another branch first ('git -C %s switch <other>'), "
        "or finish and remove it; 'git worktree list' shows all checkouts" % path
    )


_PARSE_LIMIT_TEXT: dict[str, str] = {
    "INTERPRETER_WITHOUT_COMMAND_FLAG": (
        "%s runs a script file whose content SafeGit cannot inspect; run the git "
        "command directly, or ask the owner to approve the script"
    ),
    "INDIRECT_PROGRAM_NAME": (
        "the program name (%s) is computed at run time, so SafeGit cannot tell what runs"
    ),
    "COMMAND_TOO_LONG_TRUNCATED": "the command is too long to inspect completely",
    "SEGMENT_LIMIT_REACHED": "the command chains too many sub-commands to inspect",
    "NESTING_DEPTH_EXCEEDED": "the command nests shells or substitutions too deeply",
    "PARSE_TRUNCATED": "the command could only be inspected partially",
}


def _parse_limit_message(reasons: list[str]) -> str:
    """Human-readable explanation; the raw codes stay in brackets for grep."""
    codes = sorted(set(reasons))
    parts = []
    for code in codes:
        key, _, arg = code.partition(":")
        text = _PARSE_LIMIT_TEXT.get(key)
        if text is None:
            continue
        parts.append(text % arg if "%s" in text else text)
    explanation = "; ".join(parts) if parts else "Command could not be fully parsed"
    return "Cannot be decided automatically: %s [%s]" % (explanation, ",".join(codes))


def _message_for(rule: str, detail: str, verdict: str, alternative: str | None = None) -> str:
    prefix = {
        ALLOW: "Allowed",
        DENY: "Denied",
        REQUIRE_OWNER: "Owner approval required",
        UNKNOWN: "Cannot be decided automatically",
    }.get(verdict, "Decision")
    body = detail or rule
    if alternative is None:
        alternative = _ALTERNATIVES.get(rule, "")
    if verdict in (DENY, REQUIRE_OWNER, UNKNOWN) and alternative:
        return "%s: %s. %s." % (prefix, body, alternative)
    return "%s: %s" % (prefix, body)


def _escalate_for_unknown(
    decision_verdict: str,
    policy: policy_module.Policy,
    *,
    non_interactive: bool,
) -> tuple[str, str]:
    """Resolve an UNKNOWN result according to the policy's unknown ceiling.

    ``unknown_git_operations`` bounds what an UNKNOWN may become:

    * ``ALLOW`` - an explicit, deliberate policy decision to allow;
    * ``DENY`` - unknown operations are blocked outright;
    * ``UNKNOWN`` - runtime escalation applies (binding: owner/deny,
      advisory: stays UNKNOWN and is reported as such);
    * ``REQUIRE_OWNER`` - escalate when a human is available, else deny.
    """
    if decision_verdict != UNKNOWN:
        return decision_verdict, ""
    ceiling = policy.unknown_git_operations
    if ceiling == ALLOW:
        return ALLOW, ""
    if ceiling == DENY:
        return (
            DENY,
            REASON_UNKNOWN_NONINTERACTIVE if non_interactive else REASON_UNKNOWN_RULE,
        )
    if policy.enforcement != "binding":
        return UNKNOWN, ""
    if non_interactive or not policy.interactive:
        return DENY, REASON_UNKNOWN_NONINTERACTIVE
    return REQUIRE_OWNER, REASON_UNKNOWN_RULE


def _checkout_target_kind(
    ctx: EngineContext, state: gitstate.RepoState, op: gitop.GitOp
) -> str:
    """Resolve ``git checkout X`` to ref/path; '' when there is nothing to resolve."""
    if op.subcommand != "checkout" or len(op.positionals) != 1 or not state.available:
        return ""
    return gitstate.resolve_path_or_ref(
        state, op.positionals[0], timeout=ctx.timeout, git_executable=ctx.git_executable
    )


def _withdraw_stale_allow(
    op: gitop.GitOp,
    findings: list[Finding],
    *,
    effects: sequence.Effects,
    policy: policy_module.Policy,
) -> None:
    """Undo a state-based ALLOW that an earlier command in the call invalidates."""
    stale = (op.rule_id == gitop.RULE_STASH_DESTROY and effects.stashed) or (
        effects.tree_filled and sequence.relies_on_tree(op.rule_id)
    )
    if not stale:
        return
    for finding in findings:
        if finding.rule_id != op.rule_id or finding.verdict != ALLOW:
            continue
        if finding.reason_code not in (REASON_ALLOW_NO_LOCAL_CHANGES, REASON_ALLOW_NO_EFFECT):
            continue
        finding.verdict = policy.rule_verdict(op.rule_id)
        finding.reason_code = (
            REASON_DENY_POLICY if finding.verdict == DENY else REASON_REQUIRE_OWNER
        )
        finding.message = _message_for(
            op.rule_id,
            "an earlier command in the same call creates the work this would discard",
            finding.verdict,
        )
        finding.evidence["state_changed_in_command"] = True


def _unknown_directory_findings(
    invocation: gitop.GitInvocation, *, policy: policy_module.Policy
) -> list[Finding]:
    """What can be said about a command in a directory only known at run time."""
    findings: list[Finding] = []
    for op in gitop.classify_all(invocation):
        verdict = policy.rule_verdict(op.rule_id)
        if op.rule_id in _STATE_DEPENDENT_RULES and verdict == ALLOW:
            verdict = UNKNOWN
        if verdict == ALLOW:
            continue
        reason = (
            REASON_DENY_POLICY
            if verdict == DENY
            else REASON_UNKNOWN_STATE
            if verdict == UNKNOWN
            else REASON_REQUIRE_OWNER
        )
        findings.append(
            Finding(
                rule_id=op.rule_id,
                verdict=verdict,
                reason_code=reason,
                message="Directory only known at run time: %s; "
                "use a literal path or git -C <path>" % invocation.describe(),
                action=invocation.describe(),
                evidence={"state_reason": "DIRECTORY_ONLY_KNOWN_AT_RUN_TIME"},
            )
        )
    return findings


def _invocation_findings(
    invocation: gitop.GitInvocation,
    directory: str,
    *,
    ctx: EngineContext,
    effects_by_repo: dict[str, sequence.Effects],
    command_text: str,
    evidence: dict[str, Any],
) -> tuple[list[Finding], list[str]]:
    """Judge one git command in one directory it may run in."""
    policy = ctx.policy
    all_findings: list[Finding] = []
    limitations: list[str] = []
    invocation_state = _state_for(ctx, directory)
    if invocation_state.available:
        evidence["repo"] = invocation_state.to_dict()
    effects = effects_by_repo.setdefault(
        os.path.normcase(invocation_state.root or directory), sequence.Effects()
    )
    predicted_state = invocation_state
    if effects.branch is not None:
        # An earlier command in this call switches branches - if it succeeds.
        predicted_state = dataclasses.replace(
            invocation_state, branch=effects.branch, upstream="", ahead=-1, behind=-1
        )
    all_findings.extend(_git_write_findings(invocation, directory, ctx=ctx))
    ops = gitop.classify_all(invocation)
    for op in ops:
        findings, extra = _op_finding(
            op,
            ctx=ctx,
            state=invocation_state,
            effects=effects.probed_view(),
            cwd=directory,
            command_text=command_text,
        )
        if effects.predicts_state and op.rule_id in _BRANCH_DEPENDENT_RULES:
            # Both outcomes of the earlier switch must be acceptable.
            predicted, _ = _op_finding(
                op,
                ctx=ctx,
                state=predicted_state,
                effects=effects,
                cwd=directory,
                scan_content=False,
            )
            findings.extend(predicted)
        _withdraw_stale_allow(op, findings, effects=effects, policy=policy)
        limitations.extend(extra)
        if (
            not invocation_state.available
            and op.rule_id in _STATE_DEPENDENT_RULES
        ):
            findings.append(
                Finding(
                    rule_id=op.rule_id,
                    verdict=UNKNOWN,
                    reason_code=REASON_UNKNOWN_STATE,
                    message="Repository state unavailable (%s): %s"
                    % (invocation_state.reason, op.invocation.describe()),
                    action=op.invocation.describe(),
                    evidence={"state_reason": invocation_state.reason},
                )
            )
        if op.ambiguity == "path_or_ref" and not invocation_state.available:
            findings.append(
                Finding(
                    rule_id=op.rule_id,
                    verdict=UNKNOWN,
                    reason_code=REASON_UNKNOWN_PATH,
                    message="Cannot resolve whether %r is a path or a branch without repository state"
                    % (op.path_hint or ""),
                    action=op.invocation.describe(),
                )
            )
        all_findings.extend(findings)
    if ops:
        effects.record(
            invocation.tokens,
            flags=ops[0].flags,
            positionals=ops[0].positionals,
            cwd=directory,
            current_branch=predicted_state.branch,
            resolve=_checkout_target_kind(ctx, invocation_state, ops[0]),
        )
    return all_findings, limitations


def evaluate(
    tool_name: str,
    tool_args: dict[str, Any] | None,
    *,
    ctx: EngineContext,
    non_interactive: bool = False,
) -> Decision:
    """Decide on one tool call."""
    with gitstate.decision_budget(), shellscope.own_host(ctx.cwd):
        return _evaluate(tool_name, tool_args, ctx=ctx, non_interactive=non_interactive)


def _command_findings(
    command: str,
    dialect: str,
    *,
    base: str,
    ctx: EngineContext,
    effects_by_repo: dict[str, sequence.Effects],
    evidence: dict[str, Any],
) -> tuple[list[Finding], list[str]]:
    """Judge everything one shell text runs.

    The conservative reading decides and whatever the scoped reading understands
    is added to it: what is only approximately understood never removes a finding.
    """
    parsed = shellparse.parse(command, dialect)
    findings: list[Finding] = []
    limitations: list[str] = []
    if parsed.unknown_reasons:
        limitations.extend(parsed.unknown_reasons)
        findings.append(_parse_finding(parsed.unknown_reasons, command))
    invocations = gitop.resolve_invocations(parsed)
    reporoot = ""
    if invocations:
        state = _state_for(ctx, base)
        reporoot = _guard_root(state, base)
    elif _command_path_tokens(parsed):
        reporoot = _guard_root(gitstate.RepoState(available=False, reason=""), base)
    path_findings, warnings = _conservative_path_findings(
        parsed, command, ctx=ctx, reporoot=reporoot
    )
    findings.extend(path_findings)
    limitations.extend(warnings)
    if not invocations and not path_findings:
        evidence.setdefault("scope", "no_guarded_action")
    for invocation in invocations:
        if invocation.dynamic_args:
            limitations.append("DYNAMIC_GIT_ARGUMENT")
            findings.append(_dynamic_finding(invocation))
        found, extra = _invocation_findings(
            invocation,
            _hinted_directory(invocation, base, native=False),
            ctx=ctx,
            effects_by_repo=effects_by_repo,
            command_text=command,
            evidence=evidence,
        )
        findings.extend(found)
        limitations.extend(extra)
    try:
        added, extra = _added_findings(command, dialect, parsed, base=base, ctx=ctx)
    except (shellscope.ClassificationTimeout, RecursionError):
        added, extra = [_parse_finding(["COMMAND_TOO_COMPLEX"], command)], []
    findings.extend(added)
    limitations.extend(extra)
    return findings, limitations


def _identity(invocation: gitop.GitInvocation) -> tuple[Any, ...]:
    return (
        invocation.tokens,
        invocation.cwd_hint,
        invocation.git_dir_hint,
        invocation.work_tree_hint,
        invocation.config_overrides,
        invocation.env_assignments,
        invocation.dynamic_args,
    )


def _is_same_everywhere(invocation: gitop.GitInvocation) -> bool:
    return not gitop.written_paths(invocation)[1] and all(
        op.rule_id == gitop.RULE_NON_DESTRUCTIVE for op in gitop.classify_all(invocation)
    )


def _hinted_directory(
    invocation: gitop.GitInvocation, base: str, *, native: bool
) -> str:
    if not invocation.cwd_hint:
        return base
    hint = invocation.cwd_hint
    if native:
        hint = shellscope.native_path(hint)
    return hint if os.path.isabs(hint) else os.path.join(base, hint)


def _parse_finding(reasons: list[str], command: str) -> Finding:
    return Finding(
        rule_id="command.parse",
        verdict=UNKNOWN,
        reason_code=REASON_UNKNOWN_PARSE,
        message=_parse_limit_message(reasons),
        action=command,
        evidence={"unknown_reasons": sorted(set(reasons))},
    )


def _dynamic_finding(invocation: gitop.GitInvocation) -> Finding:
    # "git reset $MODE" is whatever $MODE holds at run time.
    return Finding(
        rule_id="command.parse",
        verdict=UNKNOWN,
        reason_code=REASON_UNKNOWN_PARSE,
        message="git argument only known at run time: "
        + ", ".join(invocation.dynamic_args)[:200],
        action=invocation.describe(),
        evidence={"dynamic_args": list(invocation.dynamic_args)},
    )


def _added_findings(
    command: str,
    dialect: str,
    conservative: shellparse.ParseResult,
    *,
    base: str,
    ctx: EngineContext,
) -> tuple[list[Finding], list[str]]:
    """Findings from the scoped reading of a text.

    The order of commands is not relied upon (functions, loops, conditions): a
    command may run in every directory the text changes to, in text order, and
    in the current one.
    """
    scoped = scopeparse.parse(command, dialect)
    if "COMMAND_TOO_LONG_FOR_SCOPE" in scoped.unknown_reasons:
        if gitop.resolve_invocations(conservative):
            return [_parse_finding(scoped.unknown_reasons, command)], scoped.unknown_reasons
        return [], []
    steps: list[shellscope.Step] = []
    for parsed in (conservative, scoped):
        for item in parsed.commands:
            step = shellscope.directory_step(
                list(item.argv),
                list(item.dynamic),
                kind=shellscope.STEP_MAYBE,
                program=shellparse.basename(item.argv[0]),
            )
            if step is not None and _is_same_repository(item):
                continue
            if step is not None and "\\ " in item.raw:
                step = (shellscope.STEP_UNKNOWN, "")
            if step is not None and step not in steps:
                steps.append(step)
        steps.extend(
            step
            for item in parsed.commands
            for step in item.steps
            if step[0] == shellscope.STEP_UNKNOWN and step not in steps
        )
    everywhere, unknown = shellscope.resolve_directories(shellscope.loosen(steps), base)
    findings = [
        finding
        for finding in _scoped_path_findings(
            scoped, command, ctx=ctx, base=base, everywhere=everywhere
        )
        if finding.verdict != ALLOW
    ]
    limitations: list[str] = []
    effects: dict[str, sequence.Effects] = {}
    invocations = gitop.resolve_invocations(scoped)
    if [_identity(item) for item in invocations] == [
        _identity(item) for item in gitop.resolve_invocations(conservative)
    ]:
        # The same commands were already judged here, one by one and in order.
        everywhere = [directory for directory in everywhere if directory != base]
    if all(_is_same_everywhere(invocation) for invocation in invocations):
        # "cd x && git status": the verdict does not depend on the directory.
        everywhere = [directory for directory in everywhere if directory == base]
    for invocation in invocations:
        for directory in everywhere:
            found, _ = _invocation_findings(
                invocation,
                _hinted_directory(invocation, directory, native=True),
                ctx=ctx,
                effects_by_repo=effects,
                command_text=command,
                evidence={},  # approvals stay bound to the conservative reading
            )
            findings.extend(finding for finding in found if finding.verdict != ALLOW)
        if unknown and not (
            invocation.cwd_hint and os.path.isabs(shellscope.native_path(invocation.cwd_hint))
        ):
            findings.extend(_unknown_directory_findings(invocation, policy=ctx.policy))
            limitations.append("DIRECTORY_ONLY_KNOWN_AT_RUN_TIME")
    return findings, limitations


_TOPLEVEL = re.compile(
    r"""^cd\s+"?\$\(git rev-parse --show-toplevel(?:\s+2>\s*/dev/null)?\)"?$"""
)


def _is_same_repository(command: shellparse.ParsedCommand) -> bool:
    """``cd "$(git rev-parse --show-toplevel)"`` stays in the repository."""
    return bool(_TOPLEVEL.match(command.raw.strip()))


def _evaluate(
    tool_name: str,
    tool_args: dict[str, Any] | None,
    *,
    ctx: EngineContext,
    non_interactive: bool,
) -> Decision:
    policy = ctx.policy
    call = adapters.normalize(tool_name, tool_args, cwd=ctx.cwd)
    all_findings: list[Finding] = []
    limitations: list[str] = list(call.limitations)
    evidence: dict[str, Any] = {
        "cwd": ctx.cwd,
        "actions": len(call.actions),
    }

    effects_by_repo: dict[str, sequence.Effects] = {}
    ctx.scan_deadline = 0.0
    last_base = ""
    for action in call.actions:
        if isinstance(action, adapters.FileAction):
            findings, extra = _evaluate_file_action(action, ctx=ctx)
            all_findings.extend(findings)
            limitations.extend(extra)
            continue

        last_base = _action_dir(ctx, action.cwd)
        evidence.pop("repo", None)
        try:
            with shellscope.classification_deadline():
                findings, extra = _command_findings(
                    action.command,
                    adapters.shell_dialect(action.tool_name),
                    base=last_base,
                    ctx=ctx,
                    effects_by_repo=effects_by_repo,
                    evidence=evidence,
                )
        except (shellscope.ClassificationTimeout, RecursionError):
            # What it would have been denied for is not known either.
            finding = _parse_finding(["COMMAND_TOO_COMPLEX"], action.command)
            findings, extra = [dataclasses.replace(finding, verdict=DENY)], []
        all_findings.extend(findings)
        limitations.extend(extra)

    if not all_findings:
        out_of_scope_limitations = {
            "READ_ONLY_TOOL",
            "UNCLASSIFIED_TOOL",
            "OPAQUE_MCP_TOOL_NOT_INSPECTED",
        }
        unresolved = [
            item for item in call.limitations if item not in out_of_scope_limitations
        ]
        if unresolved:
            verdict = UNKNOWN
            reason = REASON_UNKNOWN_PARSE
        elif call.out_of_scope and policy.guard_opaque_tools and call.limitations:
            verdict = UNKNOWN
            reason = REASON_OUT_OF_SCOPE
        else:
            verdict = ALLOW
            reason = REASON_OUT_OF_SCOPE if call.out_of_scope else REASON_ALLOW
        if verdict == UNKNOWN:
            all_findings.append(
                Finding(
                    rule_id="tool.arguments",
                    verdict=UNKNOWN,
                    reason_code=reason,
                    message="Tool call could not be resolved to a checkable action: %s"
                    % ",".join(sorted(set(unresolved or call.limitations))),
                    action=call.tool_name,
                    evidence={"limitations": sorted(set(call.limitations))},
                )
            )
            if policy.enforcement == "binding":
                verdict, reason = _escalate_for_unknown(
                    UNKNOWN, policy, non_interactive=non_interactive
                )
                reason = reason or REASON_UNKNOWN_PARSE
        return Decision(
            verdict=verdict,
            reason_code=reason,
            findings=all_findings,
            evidence=evidence,
            limitations=limitations,
            policy_profile=policy.profile,
            policy_digest=policy.digest,
            enforcement=policy.enforcement,
            tool_name=call.tool_name,
            out_of_scope=call.out_of_scope,
        )

    if last_base and "repo" not in evidence:
        # Approvals and receipts are bound to the repository the command runs in.
        evidence["repo"] = _state_for(ctx, last_base).to_dict()
    incomplete = gitstate.decision_is_incomplete()
    if incomplete and any(
        finding.verdict == ALLOW
        and finding.rule_id.startswith("git.")
        and finding.rule_id != gitop.RULE_NON_DESTRUCTIVE
        for finding in all_findings
    ):
        # Allowed on the strength of answers that git did not give.
        all_findings.append(
            Finding(
                rule_id="git.state",
                verdict=UNKNOWN,
                reason_code=REASON_UNKNOWN_STATE,
                message="git did not answer in time; the command changes state",
                action=call.tool_name,
            )
        )
    verdict = most_restrictive(*[finding.verdict for finding in all_findings])

    approved_rule = ""
    approval_id = ""
    if verdict == REQUIRE_OWNER and ctx.check_approvals and incomplete:
        # The repository an approval is bound to is not known for certain.
        limitations.append("APPROVAL_NOT_APPLICABLE_INCOMPLETE_STATE")
    elif verdict == REQUIRE_OWNER and ctx.check_approvals:
        approved_rule, approval_id, approval_limitations = _try_approval(
            all_findings, ctx=ctx, evidence=evidence
        )
        limitations.extend(approval_limitations)
        if approved_rule:
            verdict = ALLOW

    final_verdict, unknown_reason = _escalate_for_unknown(
        verdict, policy, non_interactive=non_interactive
    )
    if approved_rule and final_verdict == ALLOW:
        reason_code = REASON_ALLOW_OWNER_APPROVED
    else:
        reason_code = unknown_reason or _primary_reason(final_verdict, all_findings)

    return Decision(
        verdict=final_verdict,
        reason_code=reason_code,
        findings=all_findings,
        evidence=evidence,
        limitations=sorted(set(limitations)),
        policy_profile=policy.profile,
        policy_digest=policy.digest,
        enforcement=policy.enforcement,
        tool_name=call.tool_name,
        approved_rule=approved_rule,
        approval_id=approval_id,
        out_of_scope=call.out_of_scope,
    )


def _primary_reason(verdict: str, findings: list[Finding]) -> str:
    if verdict == ALLOW:
        for finding in findings:
            if finding.reason_code.startswith("ALLOW"):
                return finding.reason_code
        return REASON_ALLOW
    for finding in findings:
        if finding.verdict == verdict:
            return finding.reason_code
    for finding in findings:
        if finding.verdict != ALLOW:
            return finding.reason_code
    return REASON_ALLOW


def action_fingerprint_for_findings(
    findings: list[Finding],
    *,
    ctx: EngineContext,
    evidence: dict[str, Any],
) -> tuple[str, str]:
    """Compute the fingerprint of the most restrictive owner-gated finding."""
    candidate: Finding | None = None
    severity = {ALLOW: 0, UNKNOWN: 1, REQUIRE_OWNER: 2, DENY: 3}
    for finding in findings:
        if finding.verdict != REQUIRE_OWNER:
            continue
        if (
            candidate is None
            or severity[finding.verdict] >= severity[candidate.verdict]
        ):
            candidate = finding
    if candidate is None:
        return "", ""
    repo = evidence.get("repo") or {}
    fingerprint = approvals.compute_fingerprint(
        policy_digest=ctx.policy.digest,
        rule_id=candidate.rule_id,
        action_text=candidate.action,
        repo_root=str(repo.get("root", "")),
        branch=str(repo.get("branch", "")),
        head=str(repo.get("head", "")),
    )
    return fingerprint, candidate.rule_id


def _try_approval(
    findings: list[Finding],
    *,
    ctx: EngineContext,
    evidence: dict[str, Any],
) -> tuple[str, str, list[str]]:
    """Consume an owner approval for a decision that is exactly owner-gated.

    An approval clears the decision only when *every* blocking finding is
    REQUIRE_OWNER and they resolve to a single fingerprint.  Anything else
    (a DENY, an UNKNOWN, or two different owner-gated operations in one
    command) stays blocked, so one approval can never unlock more than the
    operation a human actually approved.
    """
    limitations: list[str] = []
    blocking = [finding for finding in findings if finding.verdict != ALLOW]
    if not blocking:
        return "", "", limitations
    if any(finding.verdict != REQUIRE_OWNER for finding in blocking):
        limitations.append("APPROVAL_NOT_APPLICABLE_MIXED_FINDINGS")
        return "", "", limitations
    fingerprints = {
        approvals.compute_fingerprint(
            policy_digest=ctx.policy.digest,
            rule_id=finding.rule_id,
            action_text=finding.action,
            repo_root=str((evidence.get("repo") or {}).get("root", "")),
            branch=str((evidence.get("repo") or {}).get("branch", "")),
            head=str((evidence.get("repo") or {}).get("head", "")),
        )
        for finding in blocking
    }
    if len(fingerprints) != 1:
        limitations.append("APPROVAL_REQUIRES_ONE_ACTION_AT_A_TIME")
        return "", "", limitations
    fingerprint = next(iter(fingerprints))
    rule_id = blocking[0].rule_id
    store = ctx.store_path
    try:
        approval = approvals.find_valid(fingerprint, path=store)
    except approvals.ApprovalError as exc:
        limitations.append("APPROVAL_STORE_ERROR:%s" % exc)
        return "", "", limitations
    if approval is None:
        return "", "", limitations
    if ctx.policy.approvals.require_interactive and not approval.interactive:
        limitations.append("APPROVAL_NOT_INTERACTIVE")
        return "", "", limitations
    try:
        approvals.consume(
            approval.approval_id,
            path=store,
            max_uses=ctx.policy.approvals.max_uses,
        )
    except approvals.ApprovalError as exc:
        limitations.append("APPROVAL_CONSUME_FAILED:%s" % exc)
        return "", "", limitations
    return rule_id, approval.approval_id, limitations
