"""Structural git invocation parsing and operation classification.

SafeGit classifies git usage from *parsed argv*, not from a growing pile of
regular expressions over the raw command string.  A rule matches a parsed
operation with known flags, refspecs and (where relevant) a branch or path
hint; everything that cannot be classified is reported as ``git.other`` and
resolved by policy to UNKNOWN rather than being silently allowed.

One invocation can match several rules (``git push --force --no-verify``).
:func:`classify_all` returns all of them; the engine takes the most
restrictive verdict.
"""

from __future__ import annotations

import dataclasses
import os
import re
from collections.abc import Iterable

from . import shellparse

RULE_RESET_HARD = "git.reset.hard"
RULE_RESET_KEEP = "git.reset.keep"
RULE_CLEAN_FORCE = "git.clean.force"
RULE_PUSH_FORCE = "git.push.force"
RULE_PUSH_FORCE_LEASE = "git.push.force_with_lease"
RULE_PUSH_DELETE = "git.push.delete_branch"
RULE_PUSH_BROAD = "git.push.broad"
RULE_PUSH_PLAIN = "git.push.plain"
RULE_REBASE = "git.rebase"
RULE_REBASE_CONTINUE = "git.rebase.continue"
RULE_COMMIT_AMEND = "git.commit.amend"
RULE_COMMIT_PLAIN = "git.commit.plain"
RULE_WORKTREE_REMOVE = "git.worktree.remove"
RULE_WORKTREE_PRUNE = "git.worktree.prune"
RULE_BRANCH_DELETE_FORCE = "git.branch.delete.force"
RULE_BRANCH_DELETE_SAFE = "git.branch.delete.safe"
RULE_BRANCH_RENAME = "git.branch.rename"
RULE_CHECKOUT_DISCARD = "git.checkout.discard"
RULE_CHECKOUT_SWITCH = "git.checkout.switch"
RULE_RESTORE_WORKTREE = "git.restore.worktree"
RULE_ADD_ALL = "git.add.all"
RULE_STASH_DESTROY = "git.stash.destroy"
RULE_HISTORY_FILTER = "git.history.filter"
RULE_HISTORY_EXPIRE = "git.history.expire"
RULE_REF_WRITE = "git.ref.write"
RULE_CONFIG_WRITE = "git.config.write"
RULE_CONFIG_INLINE = "git.config.inline_override"
RULE_REMOTE_CHANGE = "git.remote.change"
RULE_TAG_DELETE = "git.tag.delete"
RULE_SUBMODULE_CHANGE = "git.submodule.change"
RULE_MERGE = "git.merge"
RULE_RM_TRACKED = "git.rm.tracked"
RULE_HOOK_BYPASS = "git.hook.bypass"
RULE_REPO_OVERRIDE = "git.repo.override"
RULE_NON_DESTRUCTIVE = "git.non_destructive"
RULE_OTHER = "git.other"

RULE_IDS: tuple[str, ...] = (
    RULE_RESET_HARD,
    RULE_RESET_KEEP,
    RULE_CLEAN_FORCE,
    RULE_PUSH_FORCE,
    RULE_PUSH_FORCE_LEASE,
    RULE_PUSH_DELETE,
    RULE_PUSH_BROAD,
    RULE_PUSH_PLAIN,
    RULE_REBASE,
    RULE_REBASE_CONTINUE,
    RULE_COMMIT_AMEND,
    RULE_COMMIT_PLAIN,
    RULE_WORKTREE_REMOVE,
    RULE_WORKTREE_PRUNE,
    RULE_BRANCH_DELETE_FORCE,
    RULE_BRANCH_DELETE_SAFE,
    RULE_BRANCH_RENAME,
    RULE_CHECKOUT_DISCARD,
    RULE_CHECKOUT_SWITCH,
    RULE_RESTORE_WORKTREE,
    RULE_ADD_ALL,
    RULE_STASH_DESTROY,
    RULE_HISTORY_FILTER,
    RULE_HISTORY_EXPIRE,
    RULE_REF_WRITE,
    RULE_CONFIG_WRITE,
    RULE_CONFIG_INLINE,
    RULE_REMOTE_CHANGE,
    RULE_TAG_DELETE,
    RULE_SUBMODULE_CHANGE,
    RULE_MERGE,
    RULE_RM_TRACKED,
    RULE_HOOK_BYPASS,
    RULE_REPO_OVERRIDE,
    RULE_NON_DESTRUCTIVE,
    RULE_OTHER,
)

READ_ONLY_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "status",
        "log",
        "diff",
        "diff-tree",
        "diff-index",
        "show",
        "show-branch",
        "rev-parse",
        "rev-list",
        "ls-files",
        "ls-tree",
        "ls-remote",
        "cat-file",
        "shortlog",
        "blame",
        "whatchanged",
        "describe",
        "name-rev",
        "merge-base",
        "count-objects",
        "verify-pack",
        "fsck",
        "check-attr",
        "check-ignore",
        "check-ref-format",
        "for-each-ref",
        "show-ref",
        "grep",
        "help",
        "version",
        "fetch",
        "range-diff",
        "var",
        "verify-commit",
        "verify-tag",
        "diagnose",
        "bugreport",
        "reflog",
        "symbolic-ref",
    }
)

_KNOWN_BUT_UNCLASSIFIED = frozenset(
    {
        "apply",
        "am",
        "archive",
        "bisect",
        "bundle",
        "notes",
        "note",
        "lfs",
        "sparse-checkout",
        "prune",
        "cherry",
        "cherry-pick",
        "clone",
        "column",
        "commit-tree",
        "credential",
        "fast-export",
        "fast-import",
        "format-patch",
        "gc",
        "hash-object",
        "init",
        "interpret-trailers",
        "maintenance",
        "merge-file",
        "merge-tree",
        "mktag",
        "mktree",
        "multi-pack-index",
        "pack-objects",
        "patch-id",
        "pull",
        "read-tree",
        "replace",
        "request-pull",
        "rerere",
        "send-pack",
        "stripspace",
        "update-index",
        "update-server-info",
        "upload-archive",
        "write-tree",
    }
)

_GIT_PROGRAMS = frozenset({"git", "git.exe", "git-cmd", "git-cmd.exe"})

# Only options whose value may be the next word. ``--tags``, ``--branches`` and
# ``--remotes`` are not: listing them hid a ``--force`` that followed.
_LONG_VALUE_OPTIONS = frozenset(
    {
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--exec-path",
        "--super-prefix",
        "--message",
        "--file",
        "--author",
        "--date",
        "--onto",
        "--strategy",
        "--strategy-option",
        "--depth",
        "--upload-pack",
        "--receive-pack",
        "--exclude",
        "--output",
        "--set-upstream-to",
        "--contains",
        "--format",
        "--pretty",
        "--grep",
        "--before",
        "--after",
        "--since",
        "--until",
        "--max-count",
        "--skip",
        "--repo",
        "--push-option",
        "--source",
        "--reference",
        "--points-at",
        "--merged",
        "--no-merged",
        "--sort",
        "--cleanup",
        "--trailer",
        "--pathspec-from-file",
        "--type",
        "--state",
        "--glob",
        "--expire",
        "--expire-unreachable",
        "--template",
        "--name",
        "--path",
        "--reason",
        "--jobs",
        "--deepen",
        "--filter",
        "--refmap",
        "--shallow-since",
        "--shallow-exclude",
        "--server-option",
        "--negotiation-tip",
    }
)

_SHORT_VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "*": frozenset(),
    "commit": frozenset({"-m", "-F", "-C", "-c", "-t"}),
    "tag": frozenset({"-m", "-F"}),
    "branch": frozenset({"-u"}),
    "checkout": frozenset({"-b", "-B"}),
    "switch": frozenset({"-c", "-C"}),
    "rebase": frozenset({"-X", "-x"}),
    "merge": frozenset({"-m", "-X", "-s"}),
    "log": frozenset({"-n"}),
    "diff": frozenset({"-n"}),
    "show": frozenset({"-n"}),
    "restore": frozenset({"-s"}),
    "clean": frozenset({"-e"}),
    "push": frozenset({"-o"}),
    "fetch": frozenset({"-j", "-o"}),
    "pull": frozenset({"-j", "-o", "-s", "-X"}),
    "config": frozenset({"-f"}),
    "worktree": frozenset({"-b", "-B"}),
    "reset": frozenset(),
    "update-ref": frozenset({"-m"}),
}

# Options with an optional value, which git only accepts attached (``-uno``).
_ATTACHED_VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "commit": frozenset({"-u", "-S"}),
}

_SHORT_ALIASES: dict[str, dict[str, str]] = {
    "restore": {"-S": "--staged", "-W": "--worktree"},
}

_INLINE_CONFIG_RISK_KEYS: tuple[str, ...] = (
    "core.hookspath",
    "core.fsmonitor",
    "core.sshcommand",
    "core.editor",
    "core.pager",
    "core.askpass",
    "core.gitproxy",
    "commit.gpgsign",
    "tag.gpgsign",
    "gpg.program",
    "diff.external",
    "user.email",
    "user.name",
    "protocol.file.allow",
    "url.",
    "credential.helper",
    "http.",
    "safe.directory",
)

# Config keys whose override to any value on a sensitive subcommand bypasses
# hooks, signing, or injects an external command.
_HOOK_BYPASS_CONFIG_KEYS: tuple[str, ...] = (
    "core.hookspath",
    "core.sshcommand",
    "core.editor",
    "credential.helper",
    "core.askpass",
    "core.gitproxy",
    "gpg.program",
)

# Signing keys that bypass verification when set to a falsy value (or via
# --config-env where the value is only known at run time).
_HOOK_BYPASS_FALSE_CONFIG_KEYS: tuple[str, ...] = (
    "commit.gpgsign",
    "tag.gpgsign",
)

# Config keys that execute arbitrary commands even on read-only subcommands
# (status, log, diff, show) unless set to a known benign value.
_EXEC_CONFIG_KEYS: tuple[str, ...] = (
    "core.fsmonitor",
    "core.pager",
    "diff.external",
)

_BENIGN_EXEC_CONFIG_VALUES: frozenset[str] = frozenset(
    {"false", "0", "no", "cat", ""}
)

# Remote-transport command keys that execute on network read-only subcommands
# such as ls-remote as well as mutating subcommands.
_TRANSPORT_EXEC_CONFIG_KEYS: tuple[str, ...] = (
    "core.sshcommand",
    "credential.helper",
    "core.askpass",
    "core.gitproxy",
)

_DANGEROUS_LONG_OPTIONS: tuple[str, ...] = (
    "--force",
    "--force-with-lease",
    "--force-if-includes",
    "--delete",
    "--hard",
    "--merge",
    "--keep",
    "--all",
    "--mirror",
    "--tags",
    "--prune",
    "--discard-changes",
    "--in-place",
    "--recurse-submodules",
    "--no-verify",
    "--no-gpg-sign",
)

_KNOWN_LONG_OPTIONS: dict[str, frozenset[str]] = {
    "clean": frozenset(
        {"--force", "--dry-run", "--directories", "--ignored", "--exclude", "--quiet"}
    ),
    "push": frozenset(
        {
            "--force",
            "--force-with-lease",
            "--force-if-includes",
            "--delete",
            "--all",
            "--mirror",
            "--tags",
            "--dry-run",
            "--set-upstream",
            "--no-verify",
            "--atomic",
            "--prune",
            "--quiet",
            "--verbose",
            "--repo",
            "--push-option",
            "--follow-tags",
            "--progress",
            "--signed",
            "--no-signed",
        }
    ),
    "branch": frozenset(
        {
            "--delete",
            "--force",
            "--move",
            "--copy",
            "--list",
            "--all",
            "--remotes",
            "--verbose",
            "--contains",
            "--merged",
            "--no-merged",
            "--points-at",
            "--format",
            "--set-upstream-to",
            "--unset-upstream",
            "--track",
            "--no-track",
            "--quiet",
            "--sort",
            "--color",
            "--no-color",
            "--column",
            "--no-column",
            "--no-contains",
            "--ignore-case",
            "--abbrev",
            "--show-current",
            "--edit-description",
        }
    ),
    "reflog": frozenset({"delete", "expire", "show", "exists"}),
    "gc": frozenset(
        {
            "--prune",
            "--aggressive",
            "--auto",
            "--quiet",
            "--force",
            "--keep-largest-pack",
            "--cruft",
        }
    ),
    "restore": frozenset(
        {
            "--staged",
            "--worktree",
            "--source",
            "--ours",
            "--theirs",
            "--merge",
            "--ignore-unmerged",
            "--pathspec-from-file",
            "--quiet",
            "--overlay",
            "--no-overlay",
        }
    ),
    "switch": frozenset(
        {
            "--create",
            "--force-create",
            "--detach",
            "--force",
            "--discard-changes",
            "--merge",
            "--orphan",
            "--track",
            "--no-track",
            "--guess",
            "--no-guess",
            "--quiet",
            "--progress",
        }
    ),
    "checkout": frozenset(
        {
            "--force",
            "--ours",
            "--theirs",
            "--merge",
            "--detach",
            "--orphan",
            "--track",
            "--no-track",
            "--guess",
            "--no-guess",
            "--quiet",
            "--progress",
            "--no-progress",
            "--recurse-submodules",
            "--overlay",
            "--no-overlay",
            "--pathspec-from-file",
            "--conflict",
        }
    ),
    "reset": frozenset(
        {
            "--hard",
            "--soft",
            "--mixed",
            "--merge",
            "--keep",
            "--quiet",
            "--pathspec-from-file",
        }
    ),
    "stash": frozenset(
        {
            "--include-untracked",
            "--all",
            "--keep-index",
            "--staged",
            "--patch",
            "--quiet",
            "--message",
            "--index",
        }
    ),
    "worktree": frozenset(
        {
            "--force",
            "--detach",
            "--quiet",
            "--porcelain",
            "--expire",
            "--dry-run",
            "--verbose",
            "--track",
            "--no-track",
            "--checkout",
            "--no-checkout",
            "--guess-remote",
            "--no-guess-remote",
            "--lock",
            "--reason",
        }
    ),
    "mv": frozenset({"--force", "--dry-run", "--verbose"}),
    "rm": frozenset(
        {
            "--force",
            "--dry-run",
            "--cached",
            "--ignore-unmatch",
            "--quiet",
            "--pathspec-from-file",
            "--pathspec-file-nul",
        }
    ),
    "tag": frozenset(
        {
            "--delete",
            "--force",
            "--list",
            "--annotate",
            "--message",
            "--sign",
            "--verify",
            "--contains",
            "--no-contains",
            "--merged",
            "--no-merged",
            "--points-at",
            "--column",
            "--sort",
            "--format",
            "--no-verify",
        }
    ),
}

# More options that shape a verdict or take a value. Unlike the table above this
# one does not make other options "unknown"; it only serves abbreviations. Every
# entry must be a real option: a prefix that is unique in git is then never
# expanded to something else.
_ABBREVIATED_LONG_OPTIONS: dict[str, frozenset[str]] = {
    "add": frozenset(
        "--all --update --force --dry-run --refresh --pathspec-from-file --chmod".split()
    ),
    "clean": frozenset({"--interactive"}),
    "commit": frozenset(
        "--amend --all --include --only --interactive --patch --no-verify --no-gpg-sign"
        " --message --file --author --date --cleanup --trailer --template --fixup --squash"
        " --reuse-message --reedit-message --pathspec-from-file --dry-run".split()
    ),
    "config": frozenset(
        "--unset --unset-all --add --replace-all --edit --rename-section --remove-section"
        " --get --get-all --get-regexp --file --type".split()
    ),
    "fetch": frozenset(
        "--force --dry-run --prune --prune-tags --tags --depth --deepen --filter --jobs"
        " --refmap --shallow-since --shallow-exclude --server-option --negotiation-tip"
        " --upload-pack --update-head-ok --stdin".split()
    ),
    "merge": frozenset(
        "--abort --continue --quit --quiet --message --file --cleanup --strategy"
        " --strategy-option --no-verify".split()
    ),
    "pull": frozenset(
        "--rebase --force --dry-run --prune --tags --depth --deepen --jobs --strategy"
        " --strategy-option --cleanup --refmap --shallow-since --shallow-exclude"
        " --server-option --negotiation-tip --upload-pack".split()
    ),
    "push": frozenset({"--branches", "--receive-pack"}),
    "rebase": frozenset(
        "--continue --abort --skip --quit --quiet --edit-todo --onto --strategy"
        " --strategy-option --no-verify".split()
    ),
    "update-ref": frozenset(
        "--stdin --no-deref --create-reflog -d -m -z".split()
    ),
}

_CONFIG_SENSITIVE_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "add",
        "am",
        "apply",
        "branch",
        "checkout",
        "cherry-pick",
        "clean",
        "clone",
        "commit",
        "fetch",
        "filter-branch",
        "gc",
        "init",
        "merge",
        "mv",
        "pull",
        "push",
        "rebase",
        "reflog",
        "reset",
        "restore",
        "revert",
        "rm",
        "stash",
        "submodule",
        "switch",
        "tag",
        "worktree",
    }
)

_UNKNOWN_LONG_MARKER = "__safegit_unknown_long_option__"


def _resolve_long_option_prefixes(
    flags: frozenset[str], subcommand: str
) -> frozenset[str]:
    """Resolve git's unambiguous long-option abbreviations.

    ``git clean --forc`` is accepted by git as ``--force``; matching only
    the literal spelling would classify it as harmless.  Unknown long
    options on risk-shaping subcommands are marked so the caller can
    escalate instead of guessing.
    """
    resolved: set[str] = set(flags)
    known = _KNOWN_LONG_OPTIONS.get(subcommand)
    for flag in flags:
        if not flag.startswith("--") or "=" in flag or len(flag) < 3:
            continue
        dangerous = [
            option for option in _DANGEROUS_LONG_OPTIONS if option.startswith(flag)
        ]
        if len(dangerous) == 1:
            resolved.add(dangerous[0])
        if known is not None and flag not in known:
            candidates = [option for option in known if option.startswith(flag)]
            if len(candidates) == 1:
                resolved.add(candidates[0])
            elif not candidates and not dangerous:
                resolved.add(_UNKNOWN_LONG_MARKER)
    return frozenset(resolved)


# Which reading of an ambiguous abbreviation is assumed, worst first.
_AMBIGUOUS_ORDER = _DANGEROUS_LONG_OPTIONS + (
    "--amend",
    "--abort",
    "--rebase",
    "--unset",
    "--replace-all",
)


def _expand_long_options(tokens: list[str]) -> list[str]:
    """Spell out abbreviated long options, as git does before it acts on them.

    An ambiguous prefix is an error in git; should some version accept it, the
    most dangerous candidate is assumed, never a dry run.
    """
    subcommand = tokens[0]
    options = _KNOWN_LONG_OPTIONS.get(subcommand, frozenset()) | _ABBREVIATED_LONG_OPTIONS.get(
        subcommand, frozenset()
    )
    short_values = _SHORT_VALUE_OPTIONS.get(subcommand, frozenset())
    result = [subcommand]
    index = 1
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if token == "--":
            return result + [token] + tokens[index:]
        takes_value = token in short_values
        if token.startswith("--"):
            name, separator, value = token.partition("=")
            if name not in options:
                candidates = [option for option in options if option.startswith(name)]
                dangerous = [o for o in _AMBIGUOUS_ORDER if o in candidates]
                if len(candidates) == 1:
                    name = candidates[0]
                elif dangerous:
                    name = dangerous[0]
                token = name + separator + value
            takes_value = not separator and name in _LONG_VALUE_OPTIONS
        result.append(token)
        if takes_value and index < len(tokens):
            result.append(tokens[index])
            index += 1
    return result


@dataclasses.dataclass(frozen=True)
class GitInvocation:
    """A single ``git`` execution resolved from a parsed command."""

    tokens: tuple[str, ...]
    cwd_hint: str | None
    git_dir_hint: str | None
    work_tree_hint: str | None
    config_overrides: tuple[tuple[str, str], ...]
    env_assignments: tuple[tuple[str, str], ...]
    raw: str
    nested_depth: int
    # Arguments only known at run time ($VAR, $(...), @splat), message
    # values excepted: the classification cannot rely on them.
    dynamic_args: tuple[str, ...] = ()
    cwd_is_dynamic: bool = False
    # Directory changes before the command (shellscope.Step).
    steps: tuple[tuple[str, str], ...] = ()
    # Non-empty -C arguments in order; git applies them cumulatively.
    cwd_parts: tuple[str, ...] = ()
    # Global --config-env=<key>=<envvar> overrides (runtime-resolved values).
    config_env_overrides: tuple[tuple[str, str], ...] = ()

    @property
    def argv(self) -> tuple[str, ...]:
        """Global options removed; starts with the subcommand."""
        return self.tokens

    def describe(self) -> str:
        return "git " + " ".join(self.tokens)


@dataclasses.dataclass(frozen=True)
class GitOp:
    rule_id: str
    subcommand: str
    flags: frozenset[str]
    positionals: tuple[str, ...]
    branch_hint: str | None
    path_hint: str | None
    refspecs: tuple[str, ...]
    invocation: GitInvocation
    detail: str = ""
    ambiguity: str = ""

    @property
    def rule_key(self) -> str:
        return self.rule_id

    @property
    def is_ambiguous(self) -> bool:
        return bool(self.ambiguity)


def is_git_program(token: str) -> bool:
    return shellparse.basename(token) in _GIT_PROGRAMS


def _split_global_options(tokens: list[str]) -> tuple[list[str], dict[str, object]]:
    cwd_parts: list[str] = []
    cwd_indices: list[int] = []
    extra: dict[str, object] = {
        "cwd": None,
        "cwd_parts": cwd_parts,
        "cwd_indices": cwd_indices,
        "git_dir": None,
        "work_tree": None,
        "config": [],
        "config_env": [],
    }
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "-C" and index + 1 < len(tokens):
            if tokens[index + 1]:
                cwd_parts.append(tokens[index + 1])
                cwd_indices.append(index + 1)
            index += 2
            continue
        if token.startswith("-C") and len(token) > 2:
            cwd_parts.append(token[2:])
            cwd_indices.append(index)
            index += 1
            continue
        if token == "--git-dir" and index + 1 < len(tokens):
            extra["git_dir"] = tokens[index + 1]
            index += 2
            continue
        if token.startswith("--git-dir="):
            extra["git_dir"] = token.split("=", 1)[1]
            index += 1
            continue
        if token == "--work-tree" and index + 1 < len(tokens):
            extra["work_tree"] = tokens[index + 1]
            index += 2
            continue
        if token.startswith("--work-tree="):
            extra["work_tree"] = token.split("=", 1)[1]
            index += 1
            continue
        if token == "-c" and index + 1 < len(tokens):
            pair = tokens[index + 1]
            if "=" in pair:
                key, _, value = pair.partition("=")
                extra["config"].append((key.lower(), value))  # type: ignore[union-attr]
            elif pair:
                extra["config"].append((pair.lower(), "true"))  # type: ignore[union-attr]
            index += 2
            continue
        if token.startswith("-c") and len(token) > 2:
            pair = token[2:]
            key, sep, value = pair.partition("=")
            if key:
                extra["config"].append((key.lower(), value if sep else "true"))  # type: ignore[union-attr]
            index += 1
            continue
        if token == "--config-env" and index + 1 < len(tokens):
            pair = tokens[index + 1]
            key, _, env_var = pair.partition("=")
            if key:
                extra["config_env"].append((key.lower(), env_var))  # type: ignore[union-attr]
            index += 2
            continue
        if token.startswith("--config-env="):
            pair = token.split("=", 1)[1]
            key, _, env_var = pair.partition("=")
            if key:
                extra["config_env"].append((key.lower(), env_var))  # type: ignore[union-attr]
            index += 1
            continue
        if token.startswith(("--exec-path", "--namespace", "--attr-source")):
            index += 2 if "=" not in token else 1
            continue
        if token in (
            "--no-pager",
            "--paginate",
            "-p",
            "-P",
            "--bare",
            "--no-replace-objects",
            "--no-lazy-fetch",
            "--literal-pathspecs",
            "--glob-pathspecs",
            "--noglob-pathspecs",
            "--icase-pathspecs",
            "--no-optional-locks",
            "--no-advice",
            "--version",
            "--help",
            "-h",
            "-v",
            "--html-path",
            "--man-path",
            "--info-path",
            "--list-cmds=main,others,alias,nohelpers",
        ):
            index += 1
            continue
        break
    if cwd_parts:
        joined = cwd_parts[0]
        for part in cwd_parts[1:]:
            joined = os.path.join(joined, part)
        extra["cwd"] = joined
    return tokens[index:], extra


def resolve_invocations(parsed: shellparse.ParseResult) -> list[GitInvocation]:
    invocations: list[GitInvocation] = []
    for command in parsed.commands:
        if not command.argv or not is_git_program(command.argv[0]):
            continue
        rest, extra = _split_global_options(list(command.argv[1:]))
        if not rest:
            if not command.stdin_args:
                continue
            rest = [_STDIN_ARGUMENTS]
        dynamic = list(command.dynamic) or [False] * len(command.argv)
        cwd_indices: list[int] = extra["cwd_indices"]  # type: ignore[assignment]
        invocations.append(
            GitInvocation(
                tokens=tuple(_expand_long_options(rest)),
                cwd_hint=extra["cwd"],  # type: ignore[arg-type]
                git_dir_hint=extra["git_dir"],  # type: ignore[arg-type]
                work_tree_hint=extra["work_tree"],  # type: ignore[arg-type]
                config_overrides=tuple(extra["config"]),  # type: ignore[arg-type]
                env_assignments=command.env_assignments,
                raw=command.raw,
                nested_depth=command.nested_depth,
                dynamic_args=_dynamic_args(command.argv, dynamic, rest)
                + (
                    (_STDIN_ARGUMENTS,)
                    if command.stdin_args and _shaped_by_stdin(_expand_long_options(rest))
                    else ()
                ),
                cwd_is_dynamic=any(
                    dynamic[idx + 1] for idx in cwd_indices if idx + 1 < len(dynamic)
                ),
                steps=command.steps,
                cwd_parts=tuple(extra["cwd_parts"]),  # type: ignore[arg-type]
                config_env_overrides=tuple(extra["config_env"]),  # type: ignore[arg-type]
            )
        )
    return invocations


_STDIN_ARGUMENTS = "<arguments from xargs>"


def _shaped_by_stdin(tokens: list[str]) -> bool:
    """True when arguments that ``xargs`` appends can turn a harmless command harmful.

    ``xargs git add`` only gets more paths.  ``xargs git reset`` may get ``--hard``,
    ``xargs git stash`` may get ``clear``.
    """
    subcommand = tokens[0]
    if subcommand in ("stash", "remote", "reflog"):
        return len(tokens) == 1
    if subcommand == "reset":
        return "--" not in tokens  # after it only paths follow: they are unstaged
    if subcommand == "branch":
        flags, _ = _parse_flags(tokens[1:], subcommand)
        return not _flag_present(flags, "-d", "--delete")
    return subcommand in (
        _STDIN_ARGUMENTS,
        "checkout",
        "clean",
        "commit",
        "config",
        "gc",
        "push",
        "switch",
        "symbolic-ref",
        "tag",
    )


# Subcommands whose -m/--message value is free text: a variable there
# changes the message, never the operation.
_MESSAGE_SUBCOMMANDS = frozenset({"commit", "tag", "stash", "notes", "merge"})


def _dynamic_args(
    argv: tuple[str, ...], dynamic: list[bool], rest: list[str]
) -> tuple[str, ...]:
    """Return the run-time-only arguments of one git command line."""
    if len(dynamic) != len(argv):
        return ()
    offset = len(argv) - len(rest)
    found: list[str] = []
    for index in range(1, len(argv)):
        if not dynamic[index]:
            continue
        if index >= offset and rest and rest[0] in _MESSAGE_SUBCOMMANDS:
            previous = argv[index - 1]
            token = argv[index]
            if (
                previous in ("-m", "--message")
                or token.startswith("--message=")
                or (
                    previous.startswith("-")
                    and not previous.startswith("--")
                    and previous.endswith("m")
                    and index - 1 >= offset + 1
                )
                or (token.startswith("-m") and not token.startswith("--"))
            ):
                continue
        found.append(argv[index])
    return tuple(found)


def _parse_flags(
    tokens: Iterable[str], subcommand: str
) -> tuple[frozenset[str], list[str]]:
    short_values = _SHORT_VALUE_OPTIONS.get(subcommand, _SHORT_VALUE_OPTIONS["*"])
    attached_values = _ATTACHED_VALUE_OPTIONS.get(subcommand, frozenset())
    aliases = _SHORT_ALIASES.get(subcommand, {})
    flags: set[str] = set()
    positionals: list[str] = []
    seen_double_dash = False
    items = list(tokens)
    index = 0
    while index < len(items):
        token = items[index]
        if seen_double_dash:
            positionals.append(token)
            index += 1
            continue
        if token == "--":
            seen_double_dash = True
            flags.add("--")
            index += 1
            continue
        if token.startswith("--"):
            name, sep, _value = token.partition("=")
            flags.add(name)
            if sep:
                flags.add(token)
            elif name in _LONG_VALUE_OPTIONS and index + 1 < len(items):
                index += 1
            index += 1
            continue
        if token.startswith("-") and len(token) > 1 and not _is_negative_number(token):
            if token in short_values and index + 1 < len(items):
                flags.add(token)
                index += 2
                continue
            for offset, char in enumerate(token[1:], start=2):
                option = "-" + char
                flags.add(option)
                if option in aliases:
                    flags.add(aliases[option])
                if option in short_values:
                    # The rest of the word is the value, or the next word is.
                    if offset == len(token):
                        index += 1
                    break
                if option in attached_values:
                    break
            flags.add(token)
            index += 1
            continue
        positionals.append(token)
        index += 1
    return _resolve_long_option_prefixes(frozenset(flags), subcommand), positionals


def _short_option_value(tokens: list[str], letter: str, value_letters: str) -> str | None:
    """The value of ``-B name``, ``-Bname`` or ``-fB name``; the last one counts."""
    pattern = re.compile("-[^-%s]*([%s])(.*)" % (value_letters, value_letters), re.DOTALL)
    found = None
    index = 0
    while index < len(tokens) and tokens[index] != "--":
        token = tokens[index]
        index += 1
        match = pattern.fullmatch(token)
        value = match.group(2) if match else ""
        if (match and not value) or token in _LONG_VALUE_OPTIONS:
            # The next word is a value, whatever it looks like.
            value = tokens[index] if index < len(tokens) else ""
            index += 1
        if match and match.group(1) == letter:
            found = value or None
    return found


def _is_negative_number(token: str) -> bool:
    return bool(re.match(r"^-[0-9]+$", token))


def _flag_present(flags: frozenset[str], *names: str) -> bool:
    return any(name in flags for name in names)


def _first_branch(refspecs: tuple[str, ...]) -> str | None:
    for refspec in refspecs:
        candidate = refspec.lstrip("+")
        candidate = candidate.removeprefix(":")
        if ":" in candidate:
            candidate = candidate.split(":", 1)[1]
        candidate = candidate.replace("refs/heads/", "").strip()
        if candidate and candidate != "HEAD":
            return candidate
    return None


def _branch_from_push_args(positionals: list[str]) -> str | None:
    if len(positionals) >= 2:
        return _first_branch(tuple(positionals[1:]))
    return None


def push_targets(refspecs: tuple[str, ...]) -> list[str]:
    """Every destination branch named by push refspecs, in order.

    ``HEAD`` (as a whole refspec or as the destination) is returned as
    ``"HEAD"`` so the caller can substitute the current branch.  A guard
    that only looked at the first refspec let ``git push origin feature
    main`` through as a push of ``feature``.
    """
    targets: list[str] = []
    for refspec in refspecs:
        candidate = refspec.lstrip("+").removeprefix(":")
        if ":" in candidate:
            candidate = candidate.split(":", 1)[1]
        candidate = candidate.removeprefix("refs/heads/").strip()
        if candidate in ("HEAD", "@"):
            candidate = "HEAD"
        if candidate and candidate not in targets:
            targets.append(candidate)
    return targets


def _before_double_dash(tokens: list[str]) -> list[str]:
    return tokens[: tokens.index("--")] if "--" in tokens else tokens


def _is_dry_run(
    tokens: list[str], flags: frozenset[str], *, allow_short: bool = True
) -> bool:
    names = ("-n", "--dry-run") if allow_short else ("--dry-run",)
    if not _flag_present(flags, *names):
        return False
    return not any(t.startswith("--no-d") for t in _before_double_dash(tokens))


def _stdin_active(tokens: list[str], *, subcommand: str = "fetch") -> bool:
    """Return True when ``--stdin`` is active (last-flag-wins before ``--``)."""
    active = False
    before = _before_double_dash(tokens)
    short_values = _SHORT_VALUE_OPTIONS.get(subcommand, frozenset())
    index = 0
    while index < len(before):
        token = before[index]
        index += 1
        if token == "--stdin":
            active = True
        elif token.startswith("--no-st") and "=" not in token:
            active = False
        elif token in _LONG_VALUE_OPTIONS or token in short_values:
            index += 1
    return active


def _overwritten_by_fetch(
    subcommand: str, tokens: list[str], flags: frozenset[str], positionals: list[str]
) -> list[tuple[str, str]]:
    """``(branch, base)`` for every local branch a fetch may move backwards.

    ``base`` is the revision whose commits are known to survive, "" if none. A wildcard
    destination is returned as ``("", "")``: any local branch may be meant.
    """
    if _is_dry_run(tokens, flags, allow_short=False):
        return []
    if _stdin_active(tokens):
        return [("", "")]
    forced = _flag_present(flags, "-f", "--force")
    prune = _flag_present(flags, "-p", "--prune")
    remote = positionals[0] if positionals else ""
    found: list[tuple[str, str]] = []
    # A --refmap value says where refs named without a destination are stored.
    refmaps = [t.partition("=")[2] for t in tokens if t.startswith("--refmap=")]
    refmaps += [value for t, value in zip(tokens, tokens[1:]) if t == "--refmap"]
    for refspec in positionals[1:] + refmaps:
        source, separator, target = refspec.lstrip("+").partition(":")
        if not separator or not target:
            continue
        plus = refspec.startswith("+")
        if target.startswith("heads/"):
            target = "refs/" + target
        elif not target.startswith(("refs/", "tags/", "remotes/")):
            target = "refs/heads/" + target
        if "*" in target:
            prefix = target.partition("*")[0]
            if (forced or plus or prune) and (
                prefix.startswith("refs/heads/") or "refs/heads/".startswith(prefix)
            ):
                found.append(("", ""))
        elif (forced or plus) and target.startswith("refs/heads/"):
            base = source or "HEAD"
            if remote != ".":
                # What the other repository sends is unknown, and the fetch moves
                # the tracking ref too: only HEAD is known to survive.
                base = "HEAD"
            if subcommand == "pull" or _flag_present(flags, "-u", "--update-head-ok"):
                base = ""  # may move the checked-out branch, HEAD with it
            found.append((target.removeprefix("refs/heads/"), base))
    return found


def _force_not_required(invocation: GitInvocation) -> bool:
    """``git -c clean.requireForce=false clean`` deletes without ``--force``."""
    if any(key.lower() == "clean.requireforce" for key, _ in invocation.config_env_overrides):
        return True
    return any(
        key.lower() == "clean.requireforce"
        and value.strip().lower() not in ("true", "yes", "on", "1")
        for key, value in invocation.config_overrides
    )


def classify_all(invocation: GitInvocation) -> list[GitOp]:
    """Classify one git invocation into every matching operation rule."""
    tokens = list(invocation.tokens)
    subcommand = tokens[0]
    if subcommand == "help":
        return []
    flags, positionals = _parse_flags(tokens[1:], subcommand)
    ops: list[GitOp] = []

    def add(
        rule_id: str,
        *,
        branch_hint: str | None = None,
        path_hint: str | None = None,
        refspecs: tuple[str, ...] = (),
        detail: str = "",
        ambiguity: str = "",
    ) -> None:
        ops.append(
            GitOp(
                rule_id=rule_id,
                subcommand=subcommand,
                flags=flags,
                positionals=tuple(positionals),
                branch_hint=branch_hint,
                path_hint=path_hint,
                refspecs=refspecs,
                invocation=invocation,
                detail=detail,
                ambiguity=ambiguity,
            )
        )

    if invocation.git_dir_hint or invocation.work_tree_hint:
        add(RULE_REPO_OVERRIDE, detail="--git-dir/--work-tree redirects the repository")

    for key, value in invocation.config_overrides:
        normalized = key.lower()
        if any(normalized.startswith(risk) for risk in _EXEC_CONFIG_KEYS):
            if value.lower() not in _BENIGN_EXEC_CONFIG_VALUES:
                add(RULE_CONFIG_INLINE, detail="-c %s=%s" % (key, value))
                add(RULE_HOOK_BYPASS, detail="-c %s=%s" % (key, value))
            continue
        if (
            subcommand == "ls-remote"
            and any(normalized.startswith(risk) for risk in _TRANSPORT_EXEC_CONFIG_KEYS)
        ):
            add(RULE_CONFIG_INLINE, detail="-c %s=%s" % (key, value))
            add(RULE_HOOK_BYPASS, detail="-c %s=%s" % (key, value))
            continue
        if subcommand not in _CONFIG_SENSITIVE_SUBCOMMANDS:
            continue
        if any(normalized.startswith(risk) for risk in _INLINE_CONFIG_RISK_KEYS):
            add(RULE_CONFIG_INLINE, detail="-c %s=%s" % (key, value))
        if any(normalized.startswith(risk) for risk in _HOOK_BYPASS_CONFIG_KEYS):
            add(RULE_HOOK_BYPASS, detail="-c %s=%s" % (key, value))
        elif any(
            normalized.startswith(risk) for risk in _HOOK_BYPASS_FALSE_CONFIG_KEYS
        ) and value.strip().lower() in ("false", "0", "no", "nul", "/dev/null", ""):
            add(RULE_HOOK_BYPASS, detail="-c %s=%s" % (key, value))

    for key, env_var in invocation.config_env_overrides:
        normalized = key.lower()
        detail = "--config-env=%s=%s" % (key, env_var)
        if any(normalized.startswith(risk) for risk in _EXEC_CONFIG_KEYS):
            add(RULE_CONFIG_INLINE, detail=detail)
            add(RULE_HOOK_BYPASS, detail=detail)
            continue
        if (
            subcommand == "ls-remote"
            and any(normalized.startswith(risk) for risk in _TRANSPORT_EXEC_CONFIG_KEYS)
        ):
            add(RULE_CONFIG_INLINE, detail=detail)
            add(RULE_HOOK_BYPASS, detail=detail)
            continue
        if subcommand not in _CONFIG_SENSITIVE_SUBCOMMANDS:
            continue
        if any(normalized.startswith(risk) for risk in _INLINE_CONFIG_RISK_KEYS):
            add(RULE_CONFIG_INLINE, detail=detail)
        if any(
            normalized.startswith(risk)
            for risk in _HOOK_BYPASS_CONFIG_KEYS + _HOOK_BYPASS_FALSE_CONFIG_KEYS
        ):
            add(RULE_HOOK_BYPASS, detail=detail)

    bypass_env = {
        "HUSKY",
        "SKIP_HUSKY",
        "GIT_HOOKS",
        "PRECOMMIT_ALLOW_NO_CONFIG",
        "GITLEAKS_ALLOW_NO_CONFIG",
    }
    for key, value in invocation.env_assignments:
        upper = key.upper()
        if (
            upper in bypass_env
            and value.strip() in ("0", "false", "off", "no")
            and subcommand in _CONFIG_SENSITIVE_SUBCOMMANDS
        ):
            add(RULE_HOOK_BYPASS, detail="env %s=%s" % (key, value))
        if upper.startswith("GIT_CONFIG_KEY_") or upper in (
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
        ):
            add(RULE_REPO_OVERRIDE, detail="env %s" % key)

    if _UNKNOWN_LONG_MARKER in flags:
        add(
            RULE_OTHER,
            detail="unrecognised long option: %s"
            % ",".join(sorted(f for f in flags if f.startswith("--")))[:120],
        )

    if subcommand in ("fetch", "pull"):
        for branch, base in _overwritten_by_fetch(
            subcommand, tokens[1:], flags, positionals
        ):
            if branch:
                add(
                    RULE_BRANCH_DELETE_FORCE,
                    branch_hint=branch,
                    refspecs=(base,),
                    detail="forced %s refspec overwrites a local branch" % subcommand,
                    ambiguity="branch_reset",
                )
            else:
                add(
                    RULE_REF_WRITE,
                    detail="%s refspec may overwrite or prune every local branch" % subcommand,
                )

    if subcommand == "reset":
        if _flag_present(flags, "--hard"):
            add(RULE_RESET_HARD, detail="--hard discards uncommitted work")
        elif _flag_present(flags, "--merge", "--keep"):
            add(
                RULE_RESET_KEEP, detail="reset --merge/--keep can discard local changes"
            )
        else:
            add(RULE_NON_DESTRUCTIVE, detail="reset --soft/--mixed keeps the changes")

    elif subcommand == "clean":
        if _is_dry_run(tokens[1:], flags):
            add(RULE_NON_DESTRUCTIVE, detail="clean --dry-run only previews")
        elif _flag_present(flags, "-f", "--force") or _force_not_required(invocation):
            add(
                RULE_CLEAN_FORCE,
                detail="clean removes untracked files permanently",
            )
        else:
            add(RULE_NON_DESTRUCTIVE, detail="clean without --force does nothing")

    elif subcommand == "push":
        refspecs = tuple(p for p in positionals[1:] if p and not p.startswith("-"))
        broad = _flag_present(flags, "--all", "--mirror", "--tags")
        if _is_dry_run(tokens[1:], flags):
            add(
                RULE_NON_DESTRUCTIVE, detail="push --dry-run does not change the remote"
            )
        elif _flag_present(flags, "-d", "--delete", "--prune") or any(
            r.lstrip("+").startswith(":") for r in refspecs
        ):
            add(
                RULE_PUSH_DELETE,
                branch_hint=_first_branch(refspecs),
                refspecs=refspecs,
                detail="deletes a remote branch",
            )
        elif _flag_present(flags, "-f", "--force"):
            add(
                RULE_PUSH_FORCE,
                branch_hint=_first_branch(refspecs),
                refspecs=refspecs,
                detail="force push rewrites remote history",
            )
        elif _flag_present(flags, "--force-with-lease", "--force-if-includes"):
            add(
                RULE_PUSH_FORCE_LEASE,
                branch_hint=_first_branch(refspecs),
                refspecs=refspecs,
                detail="force-with-lease rewrites remote history when the lease matches",
            )
        elif any(r.startswith("+") for r in refspecs):
            add(
                RULE_PUSH_FORCE,
                branch_hint=_first_branch(refspecs),
                refspecs=refspecs,
                detail="+refspec forces the update",
            )
        else:
            if broad:
                add(RULE_PUSH_BROAD, detail="push --all/--mirror/--tags")
            add(
                RULE_PUSH_PLAIN,
                branch_hint=_branch_from_push_args(positionals),
                refspecs=refspecs,
            )
        if _flag_present(flags, "--no-verify"):
            add(RULE_HOOK_BYPASS, detail="--no-verify skips the pre-push hook")

    elif subcommand == "rebase":
        if _flag_present(
            flags, "--continue", "--abort", "--skip", "--quit", "--edit-todo"
        ):
            add(
                RULE_REBASE_CONTINUE, detail="continues or aborts an in-progress rebase"
            )
        else:
            add(RULE_REBASE, branch_hint=positionals[0] if positionals else None)

    elif subcommand == "commit":
        if _flag_present(flags, "--amend"):
            add(RULE_COMMIT_AMEND, detail="amend rewrites the last commit")
        else:
            add(RULE_COMMIT_PLAIN)
        if _flag_present(flags, "--no-verify", "-n"):
            add(RULE_HOOK_BYPASS, detail="commit --no-verify skips the pre-commit hook")
        if _flag_present(flags, "--no-gpg-sign"):
            add(RULE_HOOK_BYPASS, detail="commit --no-gpg-sign skips signing")

    elif subcommand == "worktree":
        action = positionals[0] if positionals else ""
        if action == "remove":
            add(
                RULE_WORKTREE_REMOVE,
                path_hint=positionals[1] if len(positionals) > 1 else None,
                detail="removes a worktree directory",
            )
        elif action == "prune":
            add(RULE_WORKTREE_PRUNE, detail="prunes worktree metadata")
        elif action == "add" and _flag_present(flags, "-B"):
            # Moves an existing branch like `git branch -f name [commit]`.
            add(
                RULE_BRANCH_DELETE_FORCE,
                branch_hint=_short_option_value(tokens[1:], "B", "bB"),
                refspecs=(positionals[2] if len(positionals) > 2 else "HEAD",),
                detail="worktree add -B resets an existing branch",
                ambiguity="branch_reset",
            )
        elif action in ("list", "add", "lock", "unlock", "move", "repair"):
            add(RULE_NON_DESTRUCTIVE, detail="worktree %s" % action)

    elif subcommand == "branch":
        if _flag_present(flags, "-D") or (
            _flag_present(flags, "-d", "--delete") and _flag_present(flags, "-f", "--force")
        ):
            add(
                RULE_BRANCH_DELETE_FORCE,
                branch_hint=positionals[0] if positionals else None,
                detail="branch -D deletes without a merge check",
            )
        elif _flag_present(flags, "-d", "--delete"):
            add(
                RULE_BRANCH_DELETE_SAFE,
                branch_hint=positionals[0] if positionals else None,
            )
        elif _flag_present(flags, "-M", "-C") or (
            _flag_present(flags, "-m", "--move", "-c", "--copy")
            and _flag_present(flags, "-f", "--force")
        ):
            if positionals:
                dest = positionals[-1]
                source = positionals[0] if len(positionals) >= 2 else "HEAD"
                add(
                    RULE_BRANCH_DELETE_FORCE,
                    branch_hint=dest,
                    refspecs=(source,),
                    detail="forced branch move/copy overwrites an existing destination branch",
                    ambiguity="branch_reset",
                )
            else:
                add(RULE_BRANCH_RENAME, branch_hint=None)
        elif _flag_present(flags, "-m", "--move", "-c", "--copy"):
            add(
                RULE_BRANCH_RENAME,
                branch_hint=positionals[0] if positionals else None,
            )
        elif _flag_present(flags, "-f", "--force") and positionals:
            # `git branch -f name [start]` moves an existing branch: the commits
            # only reachable from its old tip are dropped like a `branch -D`.
            add(
                RULE_BRANCH_DELETE_FORCE,
                branch_hint=positionals[0],
                refspecs=(positionals[1] if len(positionals) > 1 else "HEAD",),
                detail="branch -f resets an existing branch",
                ambiguity="branch_reset",
            )
        elif not positionals or _flag_present(
            flags,
            "-l",
            "--list",
            "-a",
            "--all",
            "-r",
            "--remotes",
            "-v",
            "--verbose",
            "--contains",
            "--merged",
            "--no-merged",
            "--points-at",
            "--format",
        ):
            add(RULE_NON_DESTRUCTIVE, detail="branch listing")
        elif len(positionals) in (1, 2) and not _flag_present(
            flags,
            _UNKNOWN_LONG_MARKER,
            "--unset-upstream",
            "--set-upstream-to",
            "-u",
            "--edit-description",
        ):
            add(
                RULE_NON_DESTRUCTIVE,
                branch_hint=positionals[0],
                detail="branch creation",
            )

    elif subcommand in ("checkout", "switch"):
        path_like = [p for p in positionals if p in (".", "..", "*") or "*" in p]
        # "checkout -B" and "switch -C/--force-create" reset an existing
        # branch to the start point, dropping its commits from the ref.  The
        # remaining checks still run, so a forced or path checkout combined
        # with it is reported as well.
        force_reset = (subcommand == "checkout" and _flag_present(flags, "-B")) or (
            subcommand == "switch" and _flag_present(flags, "-C", "--force-create")
        )
        if force_reset:
            add(
                RULE_REF_WRITE,
                detail=f"{subcommand} {'-B' if subcommand == 'checkout' else '-C'}"
                " resets an existing branch",
            )
        if _flag_present(flags, "--ours", "--theirs"):
            # Picking one side overwrites the working-tree file, including a
            # resolution the user already typed by hand.
            add(
                RULE_CHECKOUT_DISCARD,
                path_hint=positionals[-1] if positionals else ".",
                detail="conflict side selection overwrites working-tree files",
                ambiguity="conflict_side",
            )
        elif _flag_present(flags, "-f", "--force", "--discard-changes"):
            add(
                RULE_CHECKOUT_DISCARD,
                path_hint=positionals[-1] if positionals else ".",
                detail="forced checkout overwrites local files",
            )
        elif path_like or (subcommand == "checkout" and "--" in flags):
            add(
                RULE_CHECKOUT_DISCARD,
                path_hint=positionals[-1] if positionals else ".",
                detail="checkout of paths discards uncommitted edits",
            )
        elif positionals:
            target = positionals[0]
            add(
                RULE_CHECKOUT_DISCARD,
                path_hint=target,
                detail="checkout target may be a path or a branch",
                ambiguity="path_or_ref",
            )
        elif force_reset:
            pass
        elif subcommand == "switch" and _flag_present(flags, "-c", "--create"):
            add(RULE_NON_DESTRUCTIVE, detail="switch creates a branch")
        elif subcommand == "checkout" and _flag_present(flags, "-b"):
            add(RULE_NON_DESTRUCTIVE, detail="checkout -b creates a branch")

    elif subcommand == "restore":
        staged_only = (
            _flag_present(flags, "--staged")
            and not _flag_present(flags, "--worktree")
            and not any(
                t.startswith("--no-s") and "=" not in t
                for t in _before_double_dash(tokens[1:])
            )
        )
        if staged_only:
            add(RULE_NON_DESTRUCTIVE, detail="restore --staged only unstages")
        elif positionals or _flag_present(flags, "--worktree", "--source", "-s"):
            add(
                RULE_RESTORE_WORKTREE,
                path_hint=positionals[-1] if positionals else ".",
                detail="restore of the worktree discards uncommitted edits",
            )
        else:
            add(RULE_OTHER, detail="restore without a target")

    elif subcommand == "add":
        if (
            _flag_present(flags, "-A", "--all", "-u", "--update")
            or "." in positionals
            or any(p.endswith(":/") for p in positionals)
        ):
            add(RULE_ADD_ALL, path_hint=".", detail="stages a broad path set")
        else:
            add(RULE_NON_DESTRUCTIVE, detail="add of explicit paths")

    elif subcommand == "stash":
        action = positionals[0] if positionals else ""
        stash_target = positionals[1] if len(positionals) >= 2 else "stash@{0}"
        if action in ("drop", "clear"):
            add(
                RULE_STASH_DESTROY,
                path_hint=stash_target if action == "drop" else None,
                detail="deletes stashed work permanently",
            )
        elif action == "pop":
            add(
                RULE_NON_DESTRUCTIVE,
                path_hint=stash_target,
                detail="stash pop",
                ambiguity="stash_pop",
            )
        elif action in (
            "",
            "push",
            "save",
            "list",
            "show",
            "apply",
            "branch",
            "create",
            "store",
        ):
            add(RULE_NON_DESTRUCTIVE, detail="stash %s" % (action or "push"))

    elif subcommand in ("filter-branch", "filter-repo"):
        add(RULE_HISTORY_FILTER, detail="rewrites history")

    elif (
        subcommand == "reflog"
        and positionals
        and positionals[0] in ("expire", "delete")
    ):
        add(
            RULE_HISTORY_EXPIRE,
            detail="reflog %s removes recovery information" % positionals[0],
        )

    elif subcommand == "gc" and (
        _flag_present(flags, "--prune")
        or "--prune=now" in flags
        or _flag_present(flags, "--aggressive")
        or any(f.startswith("--prune=") for f in flags)
    ):
        add(RULE_HISTORY_EXPIRE, detail="aggressive gc can drop unreachable objects")

    elif subcommand == "gc":
        add(RULE_NON_DESTRUCTIVE, detail="routine gc")

    elif subcommand == "update-index" and _flag_present(flags, "--refresh"):
        add(
            RULE_NON_DESTRUCTIVE,
            detail="update-index --refresh only refreshes stat info",
        )

    elif subcommand == "update-ref" and _stdin_active(
        tokens[1:], subcommand="update-ref"
    ):
        add(
            RULE_REF_WRITE,
            detail="update-ref --stdin reads arbitrary ref mutations from stdin",
            ambiguity="stdin_ref_mutations",
        )

    elif (
        subcommand == "symbolic-ref"
        and len(positionals) == 1
        and not re.search(r"[{*?\[]", positionals[0])  # may expand to two words
        and flags <= {"-q", "--quiet", "--short"}
    ):
        add(RULE_NON_DESTRUCTIVE, detail="symbolic-ref with one name only reads it")

    elif subcommand in ("update-ref", "symbolic-ref", "pack-refs", "update-index"):
        add(RULE_REF_WRITE, detail="writes git refs or the index")

    elif subcommand == "config":
        if (
            _flag_present(
                flags,
                "--unset",
                "--unset-all",
                "--add",
                "--replace-all",
                "--edit",
                "-e",
                "--rename-section",
                "--remove-section",
                "--set",
            )
            or len(positionals) >= 2
        ):
            add(RULE_CONFIG_WRITE, detail="mutates git config")
        else:
            add(RULE_NON_DESTRUCTIVE, detail="git config read")

    elif (
        subcommand == "remote"
        and positionals
        and positionals[0]
        in (
            "add",
            "remove",
            "rm",
            "rename",
            "set-url",
            "set-branches",
            "prune",
            "update",
            "set-head",
        )
    ):
        add(RULE_REMOTE_CHANGE, detail="remote %s" % positionals[0])

    elif subcommand == "remote":
        add(RULE_NON_DESTRUCTIVE, detail="remote read")

    elif subcommand == "tag" and _flag_present(
        flags, "-d", "--delete", "-f", "--force"
    ):
        add(RULE_TAG_DELETE, detail="deletes or moves a tag")

    elif subcommand == "tag":
        add(RULE_NON_DESTRUCTIVE, detail="tag listing or creation")

    elif (
        subcommand == "submodule"
        and positionals
        and positionals[0]
        in (
            "deinit",
            "update",
            "add",
            "remove",
            "set-url",
            "sync",
            "absorbgitdirs",
        )
    ):
        add(RULE_SUBMODULE_CHANGE, detail="submodule %s" % positionals[0])

    elif subcommand == "submodule" and (
        not positionals
        or positionals[0] in ("status", "summary", "--quiet", "--cached")
    ):
        add(RULE_NON_DESTRUCTIVE, detail="submodule status")

    elif subcommand == "merge" and _flag_present(flags, "--abort"):
        # `merge --abort` is `reset --merge`: hand-made conflict resolutions
        # and edits made since the merge started are discarded.
        add(
            RULE_RESET_KEEP,
            detail="merge --abort resets to the pre-merge state",
            ambiguity="merge_abort",
        )

    elif subcommand == "merge":
        add(RULE_MERGE, branch_hint=positionals[0] if positionals else None)

    elif subcommand == "mv":
        if _is_dry_run(tokens[1:], flags):
            add(RULE_NON_DESTRUCTIVE, detail="mv --dry-run only previews")
        elif _flag_present(flags, "-f", "--force"):
            add(
                RULE_RESTORE_WORKTREE,
                path_hint=positionals[-1] if positionals else None,
                detail="mv --force overwrites an existing destination",
                ambiguity="mv_force",
            )
        elif len(positionals) >= 2 and not any(
            any(ch in p for ch in "{}*?[$") for p in positionals
        ):
            add(
                RULE_NON_DESTRUCTIVE,
                path_hint=positionals[-1],
                detail="mv renames tracked files",
            )

    elif subcommand == "rm":
        cached_only = _flag_present(flags, "--cached") and not any(
            t.startswith("--no-c") for t in _before_double_dash(tokens[1:])
        )
        if _is_dry_run(tokens[1:], flags) and not _flag_present(
            flags, _UNKNOWN_LONG_MARKER
        ):
            add(RULE_NON_DESTRUCTIVE, detail="rm --dry-run only previews")
        elif cached_only and not _flag_present(
            flags, "-f", "--force", _UNKNOWN_LONG_MARKER
        ):
            add(RULE_NON_DESTRUCTIVE, detail="rm --cached only unstages")
        else:
            add(RULE_RM_TRACKED, path_hint=positionals[-1] if positionals else None)

    elif subcommand == "update-index" and _flag_present(flags, "--refresh"):
        add(
            RULE_NON_DESTRUCTIVE,
            detail="update-index --refresh only refreshes stat info",
        )

    elif subcommand in ("cherry-pick", "revert", "init"):
        add(
            RULE_NON_DESTRUCTIVE,
            detail="%s adds commits without discarding work" % subcommand,
        )

    elif subcommand == "pull":
        if _flag_present(flags, "-r", "--rebase"):
            add(RULE_REBASE, detail="pull --rebase rewrites local commits")
        else:
            add(RULE_NON_DESTRUCTIVE, detail="pull integrates remote work")

    if not ops:
        if subcommand in READ_ONLY_SUBCOMMANDS:
            add(RULE_NON_DESTRUCTIVE, detail="read-only git subcommand")
        elif subcommand in _KNOWN_BUT_UNCLASSIFIED:
            add(RULE_OTHER, detail="git subcommand without a specific rule")
        else:
            add(RULE_OTHER, detail="unrecognised git subcommand")

    return ops


@dataclasses.dataclass(frozen=True)
class WrittenPath:
    path: str
    # The pathspec as written, for git itself.
    spec: str
    from_top: bool = False


def _pathspec(spec: str) -> WrittenPath:
    """``:/x`` and ``:(top)x`` start at the repository root."""
    if spec.startswith(":("):
        magic, _, path = spec[2:].partition(")")
        return WrittenPath(path, spec, "top" in magic.split(","))
    if spec.startswith(":/"):
        return WrittenPath(spec[2:], spec, True)
    return WrittenPath(spec, spec)


# Options of the creating commands whose value is the next word.
_VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "clone": frozenset(
        "-b --branch -o --origin -u --upload-pack -c --config -j --jobs --depth --reference"
        " --reference-if-able --template --separate-git-dir --filter --shallow-since"
        " --shallow-exclude --server-option --bundle-uri --ref-format".split()
    ),
    "init": frozenset(
        "-b --initial-branch --template --object-format --ref-format --separate-git-dir".split()
    ),
    "worktree": frozenset("-b -B --reason".split()),
    "submodule": frozenset("-b --branch --name --reference --depth".split()),
}


def _created_paths(subcommand: str, tokens: list[str]) -> list[WrittenPath]:
    """Where ``init``, ``clone``, ``worktree add`` and ``submodule add`` write."""
    words: list[str] = []
    created: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        name, _, value = token.partition("=")
        if token == "--":
            words += tokens[index + 1 :]
            break
        if token in _VALUE_OPTIONS[subcommand]:
            index += 1
            value = tokens[index] if index < len(tokens) else ""
        elif not token.startswith("-"):
            words.append(token)
        if name == "--separate-git-dir" and value:
            created.append(value)
        index += 1
    if subcommand in ("worktree", "submodule"):
        action = words[0] if words else ""
        words = words[1:]
        if action not in ("add", "move"):
            return []
        # worktree add PATH [commit], worktree move OLD NEW, submodule add URL PATH
        at = 0 if subcommand == "worktree" and action == "add" else 1
    else:
        at = 1 if subcommand == "clone" else 0
    created += words[at : at + 1]
    return [WrittenPath(path, path) for path in created if path]


def _restore_source(token: str) -> str | None:
    """The value of ``-sTREE``, ``-WsTREE`` or ``--sour=TREE``; "" when it follows."""
    name, separator, value = token.partition("=")
    if len(name) >= 4 and "--source".startswith(name):
        return value if separator else ""
    if token.startswith("-") and not token.startswith("--") and "s" in token:
        return token.partition("s")[2]
    return None


def written_paths(invocation: GitInvocation) -> tuple[str, list[WrittenPath]]:
    """``(tree, paths)`` a command writes from a tree, or paths it creates.

    Restoring from the index or HEAD is left out: that is what is committed or
    staged already.
    """
    tokens = list(invocation.tokens)
    if len(tokens) < 2:
        return "", []
    subcommand, rest = tokens[0], tokens[1:]
    if subcommand in _VALUE_OPTIONS:
        return "", _created_paths(subcommand, rest)
    if subcommand == "mv":
        flags, positionals = _parse_flags(rest, "mv")
        if _is_dry_run(rest, flags) or len(positionals) < 2:
            return "", []
        return "", [WrittenPath(path, path) for path in positionals if path]
    if subcommand not in ("checkout", "reset", "restore"):
        return "", []
    before, paths = rest, []
    if "--" in rest:
        at = rest.index("--")
        before, paths = rest[:at], rest[at + 1 :]
    if any(token in ("-b", "-B", "--orphan") for token in before):
        return "", []
    source = ""
    plain: list[str] = []
    index = 0
    while index < len(before):
        token = before[index]
        value = _restore_source(token) if subcommand == "restore" else None
        if value is not None:
            if not value:
                index += 1
                value = before[index] if index < len(before) else ""
            source = value
        elif not token.startswith("-"):
            plain.append(token)
        index += 1
    if subcommand != "restore":
        source, plain = (plain[0], plain[1:]) if plain else ("", [])
    if source in ("", "HEAD", "@"):
        return "", []
    targets = [_pathspec(path) for path in plain + paths]
    if any(token.startswith("--pathspec-f") for token in before):
        targets.append(WrittenPath("", ":/", True))
    return source, targets


def classify(invocation: GitInvocation) -> GitOp:
    """Return the primary (first) operation rule of an invocation."""
    ops = classify_all(invocation)
    if not ops:
        return GitOp(
            rule_id=RULE_OTHER,
            subcommand=invocation.tokens[0] if invocation.tokens else "",
            flags=frozenset(),
            positionals=(),
            branch_hint=None,
            path_hint=None,
            refspecs=(),
            invocation=invocation,
            detail="no rule matched",
        )
    return ops[0]


def looks_like_ref_name(value: str) -> bool:
    return bool(value) and not value.startswith("-") and " " not in value
