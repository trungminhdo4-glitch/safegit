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
import os
import posixpath
import re
from typing import Any

from . import adapters, approvals, gitop, gitstate, policy as policy_module, secretscan, shellparse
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


def _match_glob(relative: str, absolute: str, pattern: str) -> bool:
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
    rel = relative.replace("\\", "/")
    if rel.startswith("./"):
        rel = rel[2:]
    abs_posix = absolute.replace("\\", "/")
    if abs_posix.startswith("./"):
        abs_posix = abs_posix[2:]
    candidates = [rel, abs_posix]
    if not abs_posix.startswith("/"):
        candidates.append("/" + abs_posix)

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

    for variant in variants:
        pattern_parts = _split_parts(variant)
        if not pattern_parts:
            continue
        for candidate in candidates:
            if _glob_segments_match(_split_parts(candidate), pattern_parts):
                return True
    return False


def _glob_segments_match(path_parts: list[str], pattern_parts: list[str]) -> bool:
    if _CASE_INSENSITIVE_MATCHING:
        path_parts = [part.lower() for part in path_parts]
        pattern_parts = [part.lower() for part in pattern_parts]
    return _glob_segments_match_exact(path_parts, pattern_parts)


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
    if not root:
        return path, False
    try:
        candidate = os.path.normcase(os.path.abspath(path))
        root_key = os.path.normcase(os.path.abspath(root))
    except (OSError, ValueError):
        return path, False
    if candidate == root_key:
        return ".", True
    prefix = root_key.rstrip("\\/") + os.sep
    if candidate.startswith(prefix):
        return candidate[len(prefix) :], True
    return path, False


def _state_for(ctx: EngineContext, directory: str) -> gitstate.RepoState:
    return gitstate.probe(
        directory,
        timeout=ctx.timeout,
        git_executable=ctx.git_executable,
        cache=ctx.state_cache,
    )


def _state_for_path(ctx: EngineContext, path: str) -> gitstate.RepoState:
    """Probe the repository that owns ``path``.

    A write target usually does not exist yet, and neither may its parent
    directories, so we walk up to the nearest existing directory.  A ``.git``
    directory is never used as the probe root: probing inside it resolves the
    wrong toplevel, which would silently mis-relativise every later path
    comparison.
    """
    candidate = os.path.abspath(path)
    if os.path.isfile(candidate):
        candidate = os.path.dirname(candidate)
    while candidate and not os.path.isdir(candidate):
        parent = os.path.dirname(candidate)
        if parent == candidate:
            break
        candidate = parent
    # Existing children such as .git/hooks are also inside Git's metadata
    # directory. Probing there fails to resolve the worktree, so anchored
    # protected-path patterns would otherwise be matched against an absolute
    # path and a metadata write could be classified as an ordinary write.
    ancestor = candidate
    while ancestor:
        parent = os.path.dirname(ancestor)
        if os.path.basename(ancestor).lower() == ".git":
            candidate = parent
            break
        if parent == ancestor:
            break
        ancestor = parent
    return _state_for(ctx, candidate or ctx.cwd)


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


def _anchor_findings(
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


def _write_indicators(parsed: shellparse.ParseResult, segment: str) -> bool:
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


def _evaluate_path_findings(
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
    writes = _write_indicators(parsed, raw)
    findings.extend(
        _anchor_findings(raw, policy=policy, writes=writes, reporoot=reporoot)
    )
    if not tokens:
        return findings, warnings
    for token in tokens:
        absolute = token if os.path.isabs(token) else os.path.join(ctx.cwd, token)
        relative, inside = _relative_to(absolute, reporoot)
        secret_allowlisted = any(
            _match_glob(relative, absolute, pattern)
            for pattern in policy_module.SECRET_PATH_ALLOWLIST
        )
        if not secret_allowlisted and any(
            _match_glob(relative, absolute, pattern) for pattern in policy.secret_paths
        ):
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
        if any(_match_glob(relative, absolute, pattern) for pattern in policy.ci_paths):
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
        if any(
            _match_glob(relative, absolute, pattern)
            for pattern in policy.protected_paths
        ):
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


def _evaluate_file_action(
    action: adapters.FileAction, *, ctx: EngineContext
) -> tuple[list[Finding], list[str]]:
    policy = ctx.policy
    absolute = (
        action.path
        if os.path.isabs(action.path)
        else os.path.join(action.cwd or ctx.cwd, action.path)
    )
    state = _state_for_path(ctx, absolute)
    reporoot = state.root if state.available else ""
    relative, inside = _relative_to(absolute, reporoot)
    findings: list[Finding] = []
    limitations: list[str] = []
    if reporoot and not inside and policy.allowed_repo_roots:
        for allowed in policy.allowed_repo_roots:
            allowed_abs = (
                allowed if os.path.isabs(allowed) else os.path.join(reporoot, allowed)
            )
            if _relative_to(absolute, allowed_abs)[1]:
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

    secret_allowlisted = any(
        _match_glob(relative, absolute, pattern)
        for pattern in policy_module.SECRET_PATH_ALLOWLIST
    )
    if not secret_allowlisted and any(
        _match_glob(relative, absolute, pattern) for pattern in policy.secret_paths
    ):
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
    if any(_match_glob(relative, absolute, pattern) for pattern in policy.ci_paths):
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
    if any(
        _match_glob(relative, absolute, pattern) for pattern in policy.protected_paths
    ):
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
) -> tuple[list[Finding], list[str]]:
    policy = ctx.policy
    rule = op.rule_id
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

    if rule in (gitop.RULE_COMMIT_PLAIN, gitop.RULE_COMMIT_AMEND) and state.available:
        # Content check first: a credential in the commit is a DENY whatever
        # the rest of the commit rules would say.
        include_worktree = bool(op.flags & {"-a", "--all"})
        hits, scan_limitations = secretscan.scan_repo_diff(
            state.root,
            include_worktree=include_worktree,
            timeout=ctx.timeout,
            git_executable=ctx.git_executable,
        )
        limitations.extend(scan_limitations)
        if hits:
            kinds = sorted({kind for found in hits.values() for kind in found})
            findings.append(
                Finding(
                    rule_id=policy_module.FS_SECRET_WRITE,
                    verdict=policy.rule_verdict(policy_module.FS_SECRET_WRITE),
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

    if rule == gitop.RULE_RESET_KEEP and op.ambiguity == "merge_abort":
        if not state.available:
            emit()
            limitations.append(REASON_UNKNOWN_STATE)
            return findings, limitations
        at_risk = _conflict_work_at_risk(ctx, state, ["."])
        evidence["hand_made_changes"] = at_risk
        if at_risk == 0:
            emit(
                final_verdict=ALLOW,
                final_reason=REASON_ALLOW_NO_LOCAL_CHANGES,
                final_detail="merge --abort with no hand-made resolution or edit",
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
        at_risk = _conflict_work_at_risk(ctx, state, targets) if state.available else -1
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

    elif rule in (gitop.RULE_CHECKOUT_DISCARD, gitop.RULE_RESTORE_WORKTREE):
        target = op.path_hint or (op.positionals[-1] if op.positionals else ".")
        forced = bool(op.flags & {"-f", "--force", "--discard-changes"})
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
            if resolved == "ref":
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
        if state.available and target not in (".", "..", "*"):
            dirty = _path_has_local_changes(ctx, state, target)
            evidence["target"] = target
            evidence["local_changes_at_target"] = dirty
            if dirty == 0:
                emit(
                    final_verdict=ALLOW,
                    final_reason=REASON_ALLOW_NO_LOCAL_CHANGES,
                    final_detail="no local changes at %s" % target,
                )
                return findings, limitations
            if dirty < 0:
                limitations.append("PATH_DIRT_CHECK_UNAVAILABLE")
        emit()

    elif rule == gitop.RULE_BRANCH_DELETE_FORCE:
        # `branch -D a b c` deletes every listed branch; `branch -f`,
        # `checkout -B` and `switch -C` reset one branch to a start point.
        if op.ambiguity == "branch_reset":
            branches = [op.branch_hint] if op.branch_hint else []
            base = op.refspecs[0] if op.refspecs else "HEAD"
        else:
            branches = list(op.positionals) or ([op.branch_hint] if op.branch_hint else [])
            base = "HEAD"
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
                state, branch, base=base, timeout=ctx.timeout, git_executable=ctx.git_executable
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
            absolute = (
                target if os.path.isabs(target) else os.path.join(ctx.cwd, target)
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
            evidence["stash_count"] = state.stash_count
            if state.stash_count == 0:
                emit(
                    final_verdict=ALLOW,
                    final_reason=REASON_ALLOW_NO_EFFECT,
                    final_detail="no stash entries exist",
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
                        % (state.stash_count, len(state.worktrees)),
                    )
                    return findings, limitations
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
    ctx: EngineContext, state: gitstate.RepoState, target: str
) -> int:
    """Return the number of dirty files at a path, or -1 when unknown."""
    if not state.available or not state.root:
        return -1
    env = gitstate.build_env()
    code, stdout, _ = gitstate.run_git(
        ["status", "--porcelain=v1", "-z", "--untracked-files=all", "--", target],
        cwd=state.root,
        timeout=ctx.timeout,
        env=env,
        git_executable=ctx.git_executable,
    )
    if code != 0:
        return -1
    return len([entry for entry in stdout.split("\0") if entry])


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
    ctx: EngineContext, state: gitstate.RepoState, targets: list[str]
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
        cwd=ctx.cwd if os.path.isdir(ctx.cwd) else state.root,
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


def evaluate(
    tool_name: str,
    tool_args: dict[str, Any] | None,
    *,
    ctx: EngineContext,
    non_interactive: bool = False,
) -> Decision:
    """Decide on one tool call."""
    policy = ctx.policy
    call = adapters.normalize(tool_name, tool_args, cwd=ctx.cwd)
    all_findings: list[Finding] = []
    limitations: list[str] = list(call.limitations)
    evidence: dict[str, Any] = {
        "cwd": ctx.cwd,
        "actions": len(call.actions),
    }

    for action in call.actions:
        if isinstance(action, adapters.FileAction):
            findings, extra = _evaluate_file_action(action, ctx=ctx)
            all_findings.extend(findings)
            limitations.extend(extra)
            continue

        parsed = shellparse.parse(action.command)
        state = _state_for(ctx, action.cwd or ctx.cwd)
        evidence["repo"] = state.to_dict()
        if parsed.unknown_reasons:
            limitations.extend(parsed.unknown_reasons)
            all_findings.append(
                Finding(
                    rule_id="command.parse",
                    verdict=UNKNOWN,
                    reason_code=REASON_UNKNOWN_PARSE,
                    message=_parse_limit_message(parsed.unknown_reasons),
                    action=action.command,
                    evidence={"unknown_reasons": sorted(set(parsed.unknown_reasons))},
                )
            )
        path_findings, warnings = _evaluate_path_findings(
            parsed,
            action.command,
            ctx=ctx,
            reporoot=state.root if state.available else "",
        )
        all_findings.extend(path_findings)
        limitations.extend(warnings)

        invocations = gitop.resolve_invocations(parsed)
        if not invocations:
            if not path_findings:
                evidence.setdefault("scope", "no_guarded_action")
            continue

        for invocation in invocations:
            invocation_dir = action.cwd or ctx.cwd
            if invocation.cwd_hint:
                hint = invocation.cwd_hint
                invocation_dir = (
                    hint if os.path.isabs(hint) else os.path.join(invocation_dir, hint)
                )
            invocation_state = _state_for(ctx, invocation_dir)
            if invocation_state.available:
                evidence["repo"] = invocation_state.to_dict()
            for op in gitop.classify_all(invocation):
                findings, extra = _op_finding(op, ctx=ctx, state=invocation_state)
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

    verdict = most_restrictive(*[finding.verdict for finding in all_findings])

    approved_rule = ""
    approval_id = ""
    if verdict == REQUIRE_OWNER and ctx.check_approvals:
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
