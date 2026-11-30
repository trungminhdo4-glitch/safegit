"""Effects of earlier git commands inside one tool call.

Agents routinely chain commands (``git add -A && git commit``,
``git switch main && git push``).  The repository is probed once, before any of
them runs, so a later command must not be judged against that state alone.
This module tracks only the effects that can turn a safe-looking later command
into a lossy or published one.  It never executes anything.  A predicted state
is judged IN ADDITION to the probed one (the earlier command may fail), so a
prediction can make a decision stricter, never looser.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Sequence

from . import gitop

ADD_ALL = "all"
ADD_TRACKED = "tracked"
ADD_PATHS = "paths"

# Commands that put new commits on the current branch.
_COMMITTING = frozenset({"commit", "merge", "pull", "cherry-pick", "rebase", "am", "revert", "reset"})
_COMMIT_VALUE_LONG = frozenset(
    {
        "--message",
        "--file",
        "--reuse-message",
        "--reedit-message",
        "--template",
        "--author",
        "--date",
        "--fixup",
        "--squash",
        "--trailer",
        "--cleanup",
        "--pathspec-from-file",
    }
)
_COMMIT_VALUE_SHORT = "mFCct"


@dataclasses.dataclass(frozen=True)
class PendingAdd:
    """One ``git add`` that has not run yet, relative to ``cwd``."""

    cwd: str
    kind: str
    paths: tuple[str, ...] = ()
    include_ignored: bool = False


@dataclasses.dataclass(frozen=True)
class CommitContent:
    """Which content a ``git commit`` command line records."""

    index: bool = True
    tracked: bool = False
    paths: tuple[str, ...] = ()


def commit_content(tokens: Sequence[str]) -> CommitContent:
    """Parse ``git commit`` arguments into the content sources they record."""
    all_tracked = False
    include = False
    paths: list[str] = []
    index = 1
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if token == "--":
            paths.extend(tokens[index:])
            break
        if token.startswith("--"):
            name, has_value, _ = token.partition("=")
            if name in ("--all", "--patch", "--interactive", "--pathspec-from-file"):
                all_tracked = True
            elif name == "--include":
                include = True
            if name in _COMMIT_VALUE_LONG and not has_value:
                index += 1
            continue
        if token.startswith("-") and len(token) > 1:
            for position, char in enumerate(token[1:], start=1):
                if char in _COMMIT_VALUE_SHORT:
                    if position == len(token) - 1:
                        index += 1
                    break
                if char in "ap":
                    all_tracked = True
                elif char == "i":
                    include = True
                elif char in "Su":  # optional attached value
                    break
            continue
        paths.append(token)
    # "commit <paths>" records only those paths; "-i <paths>" adds the index.
    return CommitContent(index=include or not paths, tracked=all_tracked, paths=tuple(paths))


def created_branch(tokens: Sequence[str]) -> str:
    """Branch name created or reset by ``checkout``/``switch``, or ''."""
    if not tokens or tokens[0] not in ("checkout", "switch"):
        return ""
    letters = "bB" if tokens[0] == "checkout" else "cC"
    for index, token in enumerate(tokens[1:], start=1):
        if token == "--":
            break
        following = tokens[index + 1] if index + 1 < len(tokens) else ""
        if token in ("--create", "--force-create", "--orphan"):
            return following
        for name in ("--create=", "--force-create=", "--orphan="):
            if token.startswith(name):
                return token[len(name) :]
        match = re.match(r"^-[a-zA-Z]*?[%s](.*)$" % letters, token)
        if match and not token.startswith("--"):
            return match.group(1) or following
    return ""


@dataclasses.dataclass
class Effects:
    """Accumulated effects of earlier git commands on one repository."""

    # None: unchanged. '': changed, but the resulting branch is unknown.
    branch: str | None = None
    # Revision HEAD is known to contain after the switch; '' means unknown.
    base: str = "HEAD"
    pending_adds: list[PendingAdd] = dataclasses.field(default_factory=list)
    commits_on: set[str] = dataclasses.field(default_factory=set)
    stashed: bool = False
    # A stash entry lands in the tree; its content may be committed later.
    stash_applied: bool = False
    # Something was unstaged: a pending add no longer proves a commit records it.
    unstaged: bool = False
    # "stash pop"/"stash branch" put the ONLY copy of some work into the tree.
    # (A pull, merge or reset leaves its content reachable from refs/reflog.)
    tree_filled: bool = False

    @property
    def predicts_state(self) -> bool:
        return self.branch is not None or self.base != "HEAD"

    def probed_view(self) -> Effects:
        """The same effects without any predicted branch switch."""
        return dataclasses.replace(self, branch=None, base="HEAD")

    def record(
        self,
        tokens: Sequence[str],
        *,
        flags: frozenset[str],
        positionals: Sequence[str],
        cwd: str,
        current_branch: str,
        resolve: str = "",
    ) -> None:
        """Record one command.

        ``current_branch`` is the branch it runs on; ``resolve`` is the engine's
        answer ("ref", "path", "both", ...) for an ambiguous checkout target.
        """
        if not tokens:
            return
        sub = tokens[0]
        if sub in ("add", "stage"):
            self._record_add(flags, positionals, cwd)
        elif sub == "stash":
            action = positionals[0] if positionals else "push"
            if action in ("push", "save", "store"):
                self.stashed = True
            elif action in ("pop", "apply", "branch"):
                self.stash_applied = True
                self.tree_filled = self.tree_filled or action != "apply"
                if action == "branch":
                    self.branch = positionals[1] if len(positionals) > 1 else ""
                    self.base = ""
        elif sub in ("checkout", "switch"):
            self._record_switch(tokens, flags, positionals, resolve)
        elif sub == "branch" and flags & {"-m", "-M", "--move"} and positionals:
            # "branch -M main" renames the CURRENT branch.
            if len(positionals) == 1 or positionals[0] == current_branch:
                self.branch = positionals[-1]
        elif sub == "restore" and "--staged" in flags:
            self.unstaged = True
        elif sub == "rm" and "--cached" in flags:
            self.unstaged = True
        elif sub == "reset":
            self.unstaged = True
            if positionals:
                self.base = ""  # HEAD may move back
        if sub in _COMMITTING:
            self.commits_on.add(current_branch)
            if sub == "rebase" and len(positionals) > 1:
                self.branch = positionals[1]
                self.base = ""

    def _record_add(self, flags: frozenset[str], positionals: Sequence[str], cwd: str) -> None:
        if flags & {"-n", "--dry-run", "--refresh"}:
            return
        forced = bool(flags & {"-f", "--force"})
        paths = tuple(positionals)
        if flags & {"--pathspec-from-file"}:
            self.pending_adds.append(PendingAdd(cwd, ADD_ALL, (), forced))
        elif flags & {"-u", "--update"}:
            self.pending_adds.append(PendingAdd(cwd, ADD_TRACKED, paths))
        elif paths:
            self.pending_adds.append(PendingAdd(cwd, ADD_PATHS, paths, forced))
        else:
            # -A/-i/-p without a pathspec: the whole tree is in reach.
            self.pending_adds.append(PendingAdd(cwd, ADD_ALL, (), forced))

    def _record_switch(
        self,
        tokens: Sequence[str],
        flags: frozenset[str],
        positionals: Sequence[str],
        resolve: str,
    ) -> None:
        created = created_branch(tokens)
        if created:
            self.branch = created
            rest = [p for p in positionals if p != created]
            if rest:
                self.base = rest[0]
            return
        if tokens[-1] == "-":
            self.branch, self.base = "", ""
            return
        if not positionals or ("--" in flags and tokens[-1] != "--"):
            return
        if len(positionals) > 1:  # checkout <tree-ish> <path>...
            return
        target = positionals[0]
        if (tokens[0] == "checkout" and resolve == "path") or target in ("HEAD", "@"):
            return
        if target == "-" or target.startswith("@{"):
            self.branch, self.base = "", ""
            return
        self.branch = target
        if resolve != "missing":
            self.base = target


def relies_on_tree(rule: str) -> bool:
    """True when a state-based ALLOW of ``rule`` relies on an unchanged tree."""
    return rule in (
        gitop.RULE_RESET_HARD,
        gitop.RULE_RESET_KEEP,
        gitop.RULE_CLEAN_FORCE,
        gitop.RULE_CHECKOUT_DISCARD,
        gitop.RULE_RESTORE_WORKTREE,
    )
