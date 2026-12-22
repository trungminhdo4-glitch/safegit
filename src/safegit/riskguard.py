"""Risk-based commit & branch evaluation and narrowly scoped signing-rebase verification.

Replaces purely line-count-based gating with multi-dimensional risk analysis:

* added and removed bytes + single-line length anomaly (defeating 1-line JSON compaction);
* number and category of affected files (security mechanisms, git config, binary, generated, code, data);
* cumulative branch changes against the approved base ref (defeating artificial commit splitting
  across N commits without blanket-blocking legitimate semantic commit splits);
* security-mechanism edit detection (hooks, guards, policies, CI workflows, pkg-gate, safegit);
* large generated and binary file accounting;
* shared ``.git/config`` inspection across worktrees (placeholder identities, hook tampering);
* narrowly scoped verification for metadata-only signing-rebase amends (unchanged tree hash,
  parent chain integrity, active ``rebase --exec`` context, non-placeholder identity, all other
  security gates kept active).

All probes are strictly read-only and Python 3.9 compatible (stdlib only).
"""

from __future__ import annotations

import dataclasses
import fnmatch
import os
import re
import subprocess
from typing import Any

from . import gitstate

RISK_LOW = "LOW"
RISK_MEDIUM = "MEDIUM"
RISK_HIGH = "HIGH"
RISK_CRITICAL = "CRITICAL"

FAIL = "FAIL"
WARN = "WARN"
INFO = "INFO"

MAX_LISTED_PATHS = 40

DEFAULT_SECURITY_MECHANISM_PATHS: tuple[str, ...] = (
    ".git/hooks/**",
    "**/.githooks/**",
    ".safegit/**",
    "**/safegit.policy.json",
    "src/safegit/**",
    "**/safegit/*.py",
    ".claude/hooks/**",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".opencode/**",
    ".github/workflows/**",
    ".github/actions/**",
    ".gitlab-ci.yml",
    "Jenkinsfile",
    ".circleci/**",
    "**/pkg-gate/**",
    "**/pkg_gate/**",
    "**/lockgate*",
    "**/check-dco*",
    "**/riskguard*",
)

DEFAULT_GIT_CONFIG_PATHS: tuple[str, ...] = (
    ".git/config",
    "**/.gitconfig",
    "**/.config/git/config",
    ".gitmodules",
    ".gitattributes",
)

DEFAULT_GENERATED_PATTERNS: tuple[str, ...] = (
    "**/*.min.js",
    "**/*.min.css",
    "**/*.bundle.js",
    "**/package-lock.json",
    "**/pnpm-lock.yaml",
    "**/yarn.lock",
    "**/poetry.lock",
    "**/Cargo.lock",
    "**/results-*.json",
    "**/MANIFEST-*.json",
    "dist/**",
    "build/**",
)

DEFAULT_CODE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".go",
        ".rs",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".java",
        ".kt",
        ".cs",
        ".rb",
        ".php",
        ".sh",
        ".bash",
        ".ps1",
        ".psm1",
        ".sql",
    }
)

DEFAULT_PLACEHOLDER_EMAILS: tuple[str, ...] = (
    "*@localhost",
    "*@localhost.localdomain",
    "opencode@*",
    "noreply@anthropic.com",
    "claude-*@*",
    "agent@*",
    "root@*",
)

_PICK_LINE_RE = re.compile(
    r"^(?:pick|p|reword|r|edit|e)\s+([0-9a-fA-F]{7,40})\b"
)
_EXEC_LINE_RE = re.compile(r"^(?:exec|x)\s+(.+)$")


@dataclasses.dataclass(frozen=True)
class RiskConfig:
    max_staged_added_bytes: int = 100_000
    max_staged_deleted_bytes: int = 100_000
    max_single_line_bytes: int = 8_192
    max_branch_added_bytes: int = 250_000
    max_branch_deleted_bytes: int = 250_000
    max_branch_added_lines: int = 2_000
    max_branch_files: int = 60
    max_generated_file_bytes: int = 262_144
    max_per_commit_lines_ref: int = 900
    burst_split_window_seconds: int = 120
    burst_split_min_commits: int = 2
    burst_split_ratio: float = 0.75
    allow_metadata_only_rebase_amend: bool = True
    block_placeholder_identity_on_rebase: bool = True
    block_security_mechanism_edits: bool = False
    base_ref: str = ""
    security_mechanism_paths: tuple[str, ...] = DEFAULT_SECURITY_MECHANISM_PATHS
    generated_patterns: tuple[str, ...] = DEFAULT_GENERATED_PATTERNS
    placeholder_email_patterns: tuple[str, ...] = DEFAULT_PLACEHOLDER_EMAILS

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class RiskFinding:
    check: str
    severity: str
    risk_points: int
    message: str
    paths: list[str] = dataclasses.field(default_factory=list)
    evidence: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "severity": self.severity,
            "risk_points": self.risk_points,
            "message": self.message,
            "paths": list(self.paths[:MAX_LISTED_PATHS]),
            "path_count": len(self.paths),
            "evidence": dict(self.evidence),
        }


@dataclasses.dataclass
class DiffByteStats:
    added_bytes: int = 0
    deleted_bytes: int = 0
    added_lines: int = 0
    deleted_lines: int = 0
    max_single_line_bytes: int = 0
    long_line_paths: list[str] = dataclasses.field(default_factory=list)
    per_file_added_bytes: dict[str, int] = dataclasses.field(default_factory=dict)
    per_file_deleted_bytes: dict[str, int] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "added_bytes": self.added_bytes,
            "deleted_bytes": self.deleted_bytes,
            "added_lines": self.added_lines,
            "deleted_lines": self.deleted_lines,
            "max_single_line_bytes": self.max_single_line_bytes,
            "long_line_paths": list(self.long_line_paths[:MAX_LISTED_PATHS]),
        }


@dataclasses.dataclass
class BranchCumulativeStats:
    available: bool = False
    base_ref: str = ""
    merge_base: str = ""
    commit_count: int = 0
    affected_files: list[str] = dataclasses.field(default_factory=list)
    added_bytes: int = 0
    deleted_bytes: int = 0
    added_lines: int = 0
    deleted_lines: int = 0
    burst_cluster_commits: int = 0
    burst_window_seconds: int = 0
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "base_ref": self.base_ref,
            "merge_base": self.merge_base,
            "commit_count": self.commit_count,
            "affected_file_count": len(self.affected_files),
            "added_bytes": self.added_bytes,
            "deleted_bytes": self.deleted_bytes,
            "added_lines": self.added_lines,
            "deleted_lines": self.deleted_lines,
            "burst_cluster_commits": self.burst_cluster_commits,
            "burst_window_seconds": self.burst_window_seconds,
            "reason": self.reason,
        }


@dataclasses.dataclass
class RebaseAmendVerification:
    in_rebase: bool = False
    verified: bool = False
    reason: str = ""
    rebase_dir: str = ""
    onto: str = ""
    orig_head: str = ""
    head: str = ""
    head_tree: str = ""
    orig_commit: str = ""
    orig_tree: str = ""
    exec_command: str = ""
    effective_author: str = ""
    effective_committer: str = ""
    checks: dict[str, bool] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "in_rebase": self.in_rebase,
            "verified": self.verified,
            "reason": self.reason,
            "onto": self.onto,
            "orig_head": self.orig_head,
            "head": self.head,
            "head_tree": self.head_tree,
            "orig_commit": self.orig_commit,
            "orig_tree": self.orig_tree,
            "exec_command": self.exec_command,
            "effective_author": self.effective_author,
            "effective_committer": self.effective_committer,
            "checks": dict(self.checks),
        }


@dataclasses.dataclass
class RiskAssessment:
    score: int
    tier: str
    findings: list[RiskFinding]
    staged_bytes: DiffByteStats
    branch_cumulative: BranchCumulativeStats
    file_categories: dict[str, list[str]]
    shared_config_issues: list[str]
    rebase_verification: RebaseAmendVerification
    limitations: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "safegit.risk/1",
            "score": self.score,
            "tier": self.tier,
            "staged_bytes": self.staged_bytes.to_dict(),
            "branch_cumulative": self.branch_cumulative.to_dict(),
            "file_categories": {
                k: list(v[:MAX_LISTED_PATHS]) for k, v in sorted(self.file_categories.items())
            },
            "shared_config_issues": list(self.shared_config_issues),
            "rebase_verification": self.rebase_verification.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "limitations": list(self.limitations),
        }


def _git(
    args: list[str],
    *,
    cwd: str,
    timeout: float,
    git_executable: str,
    budget: gitstate.ProbeBudget | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    return gitstate.run_git(
        args,
        cwd=cwd,
        timeout=timeout,
        env=env or gitstate.build_env(),
        git_executable=git_executable,
        budget=budget,
    )


def _match_path(path: str, pattern: str) -> bool:
    from .engine import _match_glob

    return _match_glob(path, path, pattern)


def is_placeholder_email(
    email: str,
    patterns: tuple[str, ...] = DEFAULT_PLACEHOLDER_EMAILS,
) -> bool:
    cleaned = (email or "").strip().lower()
    if not cleaned or "@" not in cleaned:
        return True
    for pattern in patterns:
        if fnmatch.fnmatchcase(cleaned, pattern.lower()):
            return True
    return False


def classify_path(
    path: str,
    *,
    binary_files: set[str],
    config: RiskConfig,
    extra_generated_patterns: tuple[str, ...] = (),
) -> str:
    """Classify a repo-relative path into its risk category."""
    if any(_match_path(path, pat) for pat in DEFAULT_GIT_CONFIG_PATHS):
        return "git_config"
    if any(_match_path(path, pat) for pat in config.security_mechanism_paths):
        return "security_mechanism"
    if path in binary_files:
        return "binary"
    gen_patterns = config.generated_patterns + extra_generated_patterns
    if any(_match_path(path, pat) for pat in gen_patterns):
        return "generated"
    _, ext = os.path.splitext(path.lower())
    if ext in DEFAULT_CODE_EXTENSIONS:
        return "code"
    return "data_or_doc"


def parse_unified_diff_bytes(
    diff_text: str,
    *,
    single_line_limit: int = 8_192,
) -> DiffByteStats:
    """Compute exact added/deleted UTF-8 bytes and single-line length anomalies from unified diff."""
    stats = DiffByteStats()
    current_path = ""
    long_seen: set[str] = set()

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            # Extract b/<path>
            parts = line.split(" b/", 1)
            current_path = parts[1].strip() if len(parts) == 2 else ""
            continue
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target.startswith("b/"):
                current_path = target[2:]
            continue
        if line.startswith("--- ") or line.startswith("@@ "):
            continue
        if line.startswith("+"):
            content = line[1:]
            byte_len = len(content.encode("utf-8", errors="replace"))
            stats.added_bytes += byte_len
            stats.added_lines += 1
            if current_path:
                stats.per_file_added_bytes[current_path] = (
                    stats.per_file_added_bytes.get(current_path, 0) + byte_len
                )
            if byte_len > stats.max_single_line_bytes:
                stats.max_single_line_bytes = byte_len
            if single_line_limit > 0 and byte_len > single_line_limit and current_path:
                if current_path not in long_seen:
                    long_seen.add(current_path)
                    stats.long_line_paths.append(current_path)
        elif line.startswith("-"):
            content = line[1:]
            byte_len = len(content.encode("utf-8", errors="replace"))
            stats.deleted_bytes += byte_len
            stats.deleted_lines += 1
            if current_path:
                stats.per_file_deleted_bytes[current_path] = (
                    stats.per_file_deleted_bytes.get(current_path, 0) + byte_len
                )
    return stats


def measure_staged_diff_bytes(
    repo_root: str,
    *,
    single_line_limit: int,
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: gitstate.ProbeBudget | None = None,
    env: dict[str, str] | None = None,
) -> tuple[DiffByteStats, list[str]]:
    code, out, _ = _git(
        ["diff", "--cached", "--unified=0", "--no-color", "--no-renames"],
        cwd=repo_root,
        timeout=timeout,
        git_executable=git_executable,
        budget=budget,
        env=env,
    )
    if code != 0:
        return DiffByteStats(), ["STAGED_BYTE_DIFF_UNAVAILABLE"]
    return parse_unified_diff_bytes(out, single_line_limit=single_line_limit), []


def _resolve_base_ref(
    repo_root: str,
    state: gitstate.RepoState,
    explicit_base: str,
    *,
    timeout: float,
    git_executable: str,
    budget: gitstate.ProbeBudget | None = None,
    env: dict[str, str] | None = None,
) -> tuple[str, str]:
    """Return ``(base_ref_label, merge_base_sha)`` or ``("", "")``."""
    candidates: list[str] = []
    if explicit_base:
        candidates.append(explicit_base)
    if state.default_branch:
        candidates.append("origin/%s" % state.default_branch)
        candidates.append(state.default_branch)
    for fallback in ("origin/main", "origin/master", "main", "master"):
        if fallback not in candidates:
            candidates.append(fallback)

    for ref in candidates:
        # Skip if current branch IS the base ref itself (avoid comparing main to main)
        if state.branch and ref == state.branch:
            continue
        code, sha, _ = _git(
            ["merge-base", ref, "HEAD"],
            cwd=repo_root,
            timeout=timeout,
            git_executable=git_executable,
            budget=budget,
            env=env,
        )
        if code == -4:
            return "", ""
        if code == 0 and sha.strip():
            return ref, sha.strip()
    return "", ""


def analyze_branch_cumulative(
    repo_root: str,
    state: gitstate.RepoState,
    config: RiskConfig,
    *,
    staged_lines_added: int = 0,
    staged_bytes_added: int = 0,
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: gitstate.ProbeBudget | None = None,
    env: dict[str, str] | None = None,
) -> BranchCumulativeStats:
    """Measure cumulative branch diff against its approved base and detect burst-splitting."""
    if not state.available or state.unborn or not state.head:
        return BranchCumulativeStats(available=False, reason="UNBORN_OR_UNAVAILABLE")

    base_ref, merge_base = _resolve_base_ref(
        repo_root,
        state,
        config.base_ref,
        timeout=timeout,
        git_executable=git_executable,
        budget=budget,
        env=env,
    )
    if not merge_base:
        return BranchCumulativeStats(available=False, reason="NO_BASE_REF_FOUND")

    # Cumulative diff from merge_base directly to staged index (includes all branch commits + staged)
    diff_code, diff_out, _ = _git(
        ["diff", "--cached", merge_base, "--unified=0", "--no-color", "--no-renames"],
        cwd=repo_root,
        timeout=timeout,
        git_executable=git_executable,
        budget=budget,
        env=env,
    )
    if diff_code != 0:
        return BranchCumulativeStats(
            available=False,
            base_ref=base_ref,
            merge_base=merge_base,
            reason="CUMULATIVE_DIFF_FAILED",
        )
    cum_bytes = parse_unified_diff_bytes(
        diff_out, single_line_limit=config.max_single_line_bytes
    )

    files_code, files_out, _ = _git(
        ["diff", "--cached", merge_base, "--name-only", "-z"],
        cwd=repo_root,
        timeout=timeout,
        git_executable=git_executable,
        budget=budget,
        env=env,
    )
    affected_files = (
        sorted({p for p in files_out.split("\0") if p}) if files_code == 0 else []
    )

    # Commit cadence & per-commit numstat for artificial burst-splitting detection
    log_code, log_out, _ = _git(
        [
            "log",
            "--format=COMMIT\t%H\t%ct",
            "--numstat",
            "%s..HEAD" % merge_base,
        ],
        cwd=repo_root,
        timeout=timeout,
        git_executable=git_executable,
        budget=budget,
        env=env,
    )
    commits: list[tuple[str, int, int]] = []  # (sha, timestamp, added_lines)
    if log_code == 0:
        cur_sha = ""
        cur_ts = 0
        cur_added = 0
        for line in log_out.splitlines():
            if line.startswith("COMMIT\t"):
                if cur_sha:
                    commits.append((cur_sha, cur_ts, cur_added))
                parts = line.split("\t")
                cur_sha = parts[1] if len(parts) > 1 else ""
                cur_ts = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
                cur_added = 0
            elif "\t" in line:
                parts = line.split("\t")
                if parts[0].isdigit():
                    cur_added += int(parts[0])
        if cur_sha:
            commits.append((cur_sha, cur_ts, cur_added))

    # Count commits clustering near per-commit threshold within burst_split_window_seconds
    line_cluster_threshold = int(config.max_per_commit_lines_ref * config.burst_split_ratio)
    byte_cluster_threshold = int(config.max_staged_added_bytes * config.burst_split_ratio)
    high_commits = [
        (sha, ts, added)
        for sha, ts, added in commits
        if added >= line_cluster_threshold
    ]
    burst_cluster = 0
    burst_span = 0
    if len(high_commits) >= 2:
        timestamps = sorted(ts for _, ts, _ in high_commits)
        # Check sliding window of burst_split_window_seconds
        best_count = 0
        best_span = 0
        for i in range(len(timestamps)):
            j = i
            while (
                j < len(timestamps)
                and timestamps[j] - timestamps[i] <= config.burst_split_window_seconds
            ):
                j += 1
            count = j - i
            if count > best_count:
                best_count = count
                best_span = timestamps[j - 1] - timestamps[i]
        if best_count >= config.burst_split_min_commits:
            burst_cluster = best_count
            burst_span = best_span
    # Also include the currently staged commit if it clusters near threshold and
    # there is already at least 1 recent near-threshold commit
    if (
        burst_cluster == 0
        and len(high_commits) >= 1
        and (
            staged_lines_added >= line_cluster_threshold
            or staged_bytes_added >= byte_cluster_threshold
        )
    ):
        burst_cluster = len(high_commits) + 1
        burst_span = 0

    return BranchCumulativeStats(
        available=True,
        base_ref=base_ref,
        merge_base=merge_base,
        commit_count=len(commits),
        affected_files=affected_files,
        added_bytes=cum_bytes.added_bytes,
        deleted_bytes=cum_bytes.deleted_bytes,
        added_lines=cum_bytes.added_lines,
        deleted_lines=cum_bytes.deleted_lines,
        burst_cluster_commits=burst_cluster,
        burst_window_seconds=burst_span,
    )


def inspect_shared_git_config(
    repo_root: str,
    common_dir: str,
    *,
    config: RiskConfig,
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: gitstate.ProbeBudget | None = None,
    env: dict[str, str] | None = None,
) -> tuple[list[RiskFinding], list[str]]:
    """Inspect shared ``common_dir/config`` for placeholder identities and hook tampering."""
    findings: list[RiskFinding] = []
    issues: list[str] = []
    if not common_dir:
        return findings, issues

    config_path = os.path.join(common_dir, "config")
    if not os.path.isfile(config_path):
        return findings, issues

    def _get_local_cfg(key: str) -> str:
        code, out, _ = _git(
            ["config", "--file", config_path, "--get", key],
            cwd=repo_root,
            timeout=timeout,
            git_executable=git_executable,
            budget=budget,
            env=env,
        )
        return out.strip() if code == 0 else ""

    local_email = _get_local_cfg("user.email")
    local_name = _get_local_cfg("user.name")
    if local_email and is_placeholder_email(local_email, config.placeholder_email_patterns):
        issues.append("PLACEHOLDER_LOCAL_EMAIL:%s" % local_email)
        findings.append(
            RiskFinding(
                check="shared_git_config_placeholder",
                severity=WARN,
                risk_points=15,
                message=(
                    "shared .git/config sets placeholder identity '%s <%s>' "
                    "(shared across all worktrees)" % (local_name, local_email)
                ),
                paths=[config_path],
                evidence={"user.name": local_name, "user.email": local_email},
            )
        )

    hooks_path = _get_local_cfg("core.hooksPath")
    if hooks_path:
        norm = hooks_path.replace("\\", "/").lower().strip()
        if norm in ("/dev/null", "nul", "none", ""):
            issues.append("HOOKS_DISABLED:%s" % hooks_path)
            findings.append(
                RiskFinding(
                    check="shared_git_config_hook_tamper",
                    severity=FAIL,
                    risk_points=50,
                    message="shared .git/config disables hooks via core.hooksPath=%s"
                    % hooks_path,
                    paths=[config_path],
                    evidence={"core.hooksPath": hooks_path},
                )
            )
        elif os.path.isabs(hooks_path):
            # External hooksPath outside repo root
            try:
                rel = os.path.relpath(os.path.abspath(hooks_path), os.path.abspath(repo_root))
            except ValueError:
                rel = ".."
            if rel.startswith(".."):
                issues.append("HOOKS_EXTERNAL:%s" % hooks_path)
                findings.append(
                    RiskFinding(
                        check="shared_git_config_hook_tamper",
                        severity=WARN,
                        risk_points=30,
                        message="shared .git/config redirects core.hooksPath outside repo: %s"
                        % hooks_path,
                        paths=[config_path],
                        evidence={"core.hooksPath": hooks_path},
                    )
                )

    return findings, issues


def _effective_identity(
    repo_root: str,
    *,
    timeout: float,
    git_executable: str,
    budget: gitstate.ProbeBudget | None = None,
    env: dict[str, str] | None = None,
) -> tuple[str, str, str, str]:
    """Return ``(author_name, author_email, committer_name, committer_email)``.

    Reads ``GIT_AUTHOR_*`` / ``GIT_COMMITTER_*`` from ``os.environ`` (never passing
    untrusted ``GIT_DIR`` / ``GIT_WORK_TREE`` to git), falling back to ``git config``.
    """
    def _cfg(key: str) -> str:
        code, out, _ = _git(
            ["config", "--get", key],
            cwd=repo_root,
            timeout=timeout,
            git_executable=git_executable,
            budget=budget,
            env=env,
        )
        return out.strip() if code == 0 else ""

    cfg_name = _cfg("user.name")
    cfg_email = _cfg("user.email")
    a_name = os.environ.get("GIT_AUTHOR_NAME", "").strip() or cfg_name
    a_email = os.environ.get("GIT_AUTHOR_EMAIL", "").strip() or cfg_email
    c_name = os.environ.get("GIT_COMMITTER_NAME", "").strip() or cfg_name
    c_email = os.environ.get("GIT_COMMITTER_EMAIL", "").strip() or cfg_email
    return a_name, a_email, c_name, c_email


def _read_text_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def verify_metadata_only_rebase_amend(
    repo_root: str,
    state: gitstate.RepoState,
    config: RiskConfig,
    *,
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: gitstate.ProbeBudget | None = None,
    env: dict[str, str] | None = None,
) -> RebaseAmendVerification:
    """Verify whether the current state is a legitimate metadata-only signing-rebase amend.

    Fail-closed: returns ``verified=True`` ONLY when ALL of the following hold:
    1. A rebase (``rebase-merge`` or ``rebase-apply``) is active, and no merge/cherry-pick/revert
       or unmerged index conflict is present.
    2. Policy permits metadata-only rebase amends (``allow_metadata_only_rebase_amend=True``).
    3. ``git diff --cached --quiet`` exits 0 (zero staged content, file, or mode mutations;
       the tree about to be committed is bit-for-bit identical to ``HEAD^{tree}``).
    4. Parent chain integrity: ``onto`` and ``orig-head`` exist and ``onto`` is an ancestor of
       ``HEAD`` (``git merge-base --is-ancestor <onto> HEAD``).
    5. Active ``rebase --exec`` context: the last non-empty line in ``rebase-merge/done`` is an
       ``exec`` command, and if ``onto`` is an ancestor of ``orig-head`` (in-place signing rebase),
       ``HEAD^{tree}`` matches ``<orig_commit>^{tree}`` of the preceding ``pick`` entry.
    6. Effective commit author/committer identity is NOT a placeholder (when
       ``block_placeholder_identity_on_rebase=True``).
    """
    git_dir = state.git_dir or ""
    rebase_dir = ""
    for dirname in ("rebase-merge", "rebase-apply"):
        candidate = os.path.join(git_dir, dirname)
        if os.path.isdir(candidate):
            rebase_dir = candidate
            break
    if not rebase_dir:
        return RebaseAmendVerification(in_rebase=False, verified=False, reason="NOT_IN_REBASE")

    result = RebaseAmendVerification(
        in_rebase=True,
        verified=False,
        rebase_dir=rebase_dir,
        head=state.head,
        checks={},
    )

    if not config.allow_metadata_only_rebase_amend:
        result.checks["policy_enabled"] = False
        result.reason = "POLICY_DISALLOWS_REBASE_AMEND"
        return result
    result.checks["policy_enabled"] = True

    if state.unborn or not state.head:
        result.checks["head_valid"] = False
        result.reason = "HEAD_UNBORN"
        return result
    result.checks["head_valid"] = True

    # 1. No other operation (merge, cherry-pick, revert) or unmerged index conflicts
    for marker in ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD"):
        code, _, _ = _git(
            ["rev-parse", "--verify", "--quiet", marker],
            cwd=repo_root,
            timeout=timeout,
            git_executable=git_executable,
            budget=budget,
            env=env,
        )
        if code == -4:
            result.checks["no_conflicting_op"] = False
            result.reason = gitstate.STATE_REASON_BUDGET
            return result
        if code == 0:
            result.checks["no_conflicting_op"] = False
            result.reason = "CONFLICTING_OPERATION:%s" % marker
            return result
    result.checks["no_conflicting_op"] = True

    unmerged_code, unmerged_out, _ = _git(
        ["ls-files", "-u", "-z"],
        cwd=repo_root,
        timeout=timeout,
        git_executable=git_executable,
        budget=budget,
        env=env,
    )
    if unmerged_code != 0 or unmerged_out.strip():
        result.checks["no_unmerged_conflicts"] = False
        result.reason = "UNMERGED_INDEX_ENTRIES"
        return result
    result.checks["no_unmerged_conflicts"] = True

    # 2. Unchanged tree hash: staged index MUST be bit-for-bit identical to HEAD^{tree}
    head_tree_code, head_tree_out, _ = _git(
        ["rev-parse", "HEAD^{tree}"],
        cwd=repo_root,
        timeout=timeout,
        git_executable=git_executable,
        budget=budget,
        env=env,
    )
    if head_tree_code != 0 or not head_tree_out.strip():
        result.checks["tree_unchanged"] = False
        result.reason = "HEAD_TREE_UNAVAILABLE"
        return result
    result.head_tree = head_tree_out.strip()

    diff_quiet_code, _, _ = _git(
        ["diff", "--cached", "--quiet"],
        cwd=repo_root,
        timeout=timeout,
        git_executable=git_executable,
        budget=budget,
        env=env,
    )
    if diff_quiet_code != 0:
        result.checks["tree_unchanged"] = False
        result.reason = "STAGED_TREE_MUTATION"
        return result
    result.checks["tree_unchanged"] = True

    # 3. Parent chain integrity: onto -> HEAD
    onto = _read_text_file(os.path.join(rebase_dir, "onto"))
    orig_head = _read_text_file(os.path.join(rebase_dir, "orig-head"))
    result.onto = onto
    result.orig_head = orig_head
    if not onto or not orig_head:
        result.checks["parent_chain_valid"] = False
        result.reason = "REBASE_METADATA_INCOMPLETE"
        return result

    anc_code, _, _ = _git(
        ["merge-base", "--is-ancestor", onto, "HEAD"],
        cwd=repo_root,
        timeout=timeout,
        git_executable=git_executable,
        budget=budget,
        env=env,
    )
    if anc_code != 0:
        result.checks["parent_chain_valid"] = False
        result.reason = "HEAD_NOT_DESCENDANT_OF_ONTO"
        return result
    result.checks["parent_chain_valid"] = True

    # 4. Active rebase --exec context and original commit tree check
    done_text = _read_text_file(os.path.join(rebase_dir, "done"))
    done_lines = [
        line.strip()
        for line in done_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not done_lines:
        result.checks["active_rebase_exec"] = False
        result.reason = "REBASE_DONE_EMPTY"
        return result

    last_line = done_lines[-1]
    exec_match = _EXEC_LINE_RE.match(last_line)
    if not exec_match:
        result.checks["active_rebase_exec"] = False
        result.reason = "NOT_IN_REBASE_EXEC_STEP"
        return result
    result.exec_command = exec_match.group(1).strip()
    result.checks["active_rebase_exec"] = True

    # Find preceding pick/reword/edit commit SHA
    orig_commit = ""
    for line in reversed(done_lines[:-1]):
        m = _PICK_LINE_RE.match(line)
        if m:
            orig_commit = m.group(1)
            break
    result.orig_commit = orig_commit

    # When onto is an ancestor of orig_head (in-place signing rebase), verify exact tree equality
    in_place_code, _, _ = _git(
        ["merge-base", "--is-ancestor", onto, orig_head],
        cwd=repo_root,
        timeout=timeout,
        git_executable=git_executable,
        budget=budget,
        env=env,
    )
    if in_place_code == 0 and orig_commit:
        orig_tree_code, orig_tree_out, _ = _git(
            ["rev-parse", "%s^{tree}" % orig_commit],
            cwd=repo_root,
            timeout=timeout,
            git_executable=git_executable,
            budget=budget,
            env=env,
        )
        if orig_tree_code != 0 or not orig_tree_out.strip():
            result.checks["orig_tree_match"] = False
            result.reason = "ORIG_COMMIT_TREE_UNAVAILABLE"
            return result
        result.orig_tree = orig_tree_out.strip()
        if result.orig_tree != result.head_tree:
            result.checks["orig_tree_match"] = False
            result.reason = "TREE_MISMATCH_WITH_ORIG_COMMIT"
            return result
        result.checks["orig_tree_match"] = True
    else:
        result.checks["orig_tree_match"] = True

    # 5. Effective identity check (prevent signing with placeholder OpenCode <opencode@localhost>)
    a_name, a_email, c_name, c_email = _effective_identity(
        repo_root, timeout=timeout, git_executable=git_executable, budget=budget, env=env
    )
    result.effective_author = "%s <%s>" % (a_name, a_email)
    result.effective_committer = "%s <%s>" % (c_name, c_email)
    if config.block_placeholder_identity_on_rebase:
        if is_placeholder_email(a_email, config.placeholder_email_patterns) or is_placeholder_email(
            c_email, config.placeholder_email_patterns
        ):
            result.checks["non_placeholder_identity"] = False
            result.reason = "PLACEHOLDER_IDENTITY:%s" % (a_email or c_email or "<empty>")
            return result
    result.checks["non_placeholder_identity"] = True

    result.verified = True
    result.reason = "VERIFIED_METADATA_ONLY_REBASE_EXEC"
    return result


def score_to_tier(score: int) -> str:
    if score >= 70:
        return RISK_CRITICAL
    if score >= 40:
        return RISK_HIGH
    if score >= 15:
        return RISK_MEDIUM
    return RISK_LOW


def evaluate_risk(
    repo_root: str,
    *,
    state: gitstate.RepoState,
    staged_files: list[str],
    binary_files: list[str],
    staged_added_lines: int = 0,
    config: RiskConfig | None = None,
    extra_generated_patterns: tuple[str, ...] = (),
    timeout: float = gitstate.DEFAULT_TIMEOUT_SECONDS,
    git_executable: str = "git",
    budget: gitstate.ProbeBudget | None = None,
) -> RiskAssessment:
    """Run full multi-dimensional risk evaluation on staged changes and branch context."""
    cfg = config or RiskConfig()
    findings: list[RiskFinding] = []
    limitations: list[str] = []
    shared_env = gitstate.build_env()
    shared_budget = budget or gitstate.ProbeBudget(gitstate.DEFAULT_BUDGET_SECONDS)

    # 1. Staged bytes & single-line length anomaly (defeating 1-line JSON compaction)
    staged_bytes, byte_lims = measure_staged_diff_bytes(
        repo_root,
        single_line_limit=cfg.max_single_line_bytes,
        timeout=timeout,
        git_executable=git_executable,
        budget=shared_budget,
        env=shared_env,
    )
    limitations.extend(byte_lims)
    if "STAGED_BYTE_DIFF_UNAVAILABLE" in byte_lims:
        findings.append(
            RiskFinding(
                check="staged_bytes",
                severity=FAIL,
                risk_points=50,
                message="staged byte diff unavailable (git diff --cached failed); failing closed",
                evidence={"reason": "STAGED_BYTE_DIFF_UNAVAILABLE"},
            )
        )

    if cfg.max_staged_added_bytes > 0 and staged_bytes.added_bytes > cfg.max_staged_added_bytes:
        findings.append(
            RiskFinding(
                check="staged_bytes",
                severity=FAIL,
                risk_points=45,
                message="%d added bytes exceed the limit of %d bytes"
                % (staged_bytes.added_bytes, cfg.max_staged_added_bytes),
                paths=sorted(staged_bytes.per_file_added_bytes),
                evidence={
                    "added_bytes": staged_bytes.added_bytes,
                    "limit": cfg.max_staged_added_bytes,
                },
            )
        )
    if (
        cfg.max_staged_deleted_bytes > 0
        and staged_bytes.deleted_bytes > cfg.max_staged_deleted_bytes
    ):
        findings.append(
            RiskFinding(
                check="staged_bytes",
                severity=FAIL,
                risk_points=40,
                message="%d deleted bytes exceed the limit of %d bytes"
                % (staged_bytes.deleted_bytes, cfg.max_staged_deleted_bytes),
                paths=sorted(staged_bytes.per_file_deleted_bytes),
                evidence={
                    "deleted_bytes": staged_bytes.deleted_bytes,
                    "limit": cfg.max_staged_deleted_bytes,
                },
            )
        )
    if staged_bytes.long_line_paths:
        findings.append(
            RiskFinding(
                check="compacted_single_line",
                severity=FAIL,
                risk_points=45,
                message=(
                    "staged diff contains a single line of %d bytes (limit %d); "
                    "compacted/minified payload detected"
                    % (staged_bytes.max_single_line_bytes, cfg.max_single_line_bytes)
                ),
                paths=staged_bytes.long_line_paths,
                evidence={
                    "max_single_line_bytes": staged_bytes.max_single_line_bytes,
                    "limit": cfg.max_single_line_bytes,
                },
            )
        )

    # 2. File classification (security mechanisms, git config, binary, generated, code, data)
    binary_set = set(binary_files)
    categories: dict[str, list[str]] = {}
    for path in staged_files:
        cat = classify_path(
            path,
            binary_files=binary_set,
            config=cfg,
            extra_generated_patterns=extra_generated_patterns,
        )
        categories.setdefault(cat, []).append(path)

    sec_paths = categories.get("security_mechanism", [])
    if sec_paths:
        findings.append(
            RiskFinding(
                check="security_mechanism_edit",
                severity=FAIL if cfg.block_security_mechanism_edits else WARN,
                risk_points=45,
                message="%d security-mechanism file(s) modified; requires explicit owner review"
                % len(sec_paths),
                paths=sec_paths,
                evidence={"count": len(sec_paths)},
            )
        )

    git_cfg_paths = categories.get("git_config", [])
    if git_cfg_paths:
        findings.append(
            RiskFinding(
                check="git_config_edit",
                severity=FAIL,
                risk_points=50,
                message="%d git configuration file(s) staged" % len(git_cfg_paths),
                paths=git_cfg_paths,
                evidence={"count": len(git_cfg_paths)},
            )
        )

    gen_paths = categories.get("generated", [])
    if gen_paths:
        large_gen = [
            p
            for p in gen_paths
            if staged_bytes.per_file_added_bytes.get(p, 0) > cfg.max_generated_file_bytes
        ]
        if large_gen:
            findings.append(
                RiskFinding(
                    check="large_generated_files",
                    severity=WARN,
                    risk_points=25,
                    message="%d large generated file(s) exceed %d bytes"
                    % (len(large_gen), cfg.max_generated_file_bytes),
                    paths=large_gen,
                    evidence={"limit": cfg.max_generated_file_bytes},
                )
            )

    if binary_files:
        findings.append(
            RiskFinding(
                check="binary_risk",
                severity=INFO,
                risk_points=20,
                message="%d binary file(s) contribute to review risk" % len(binary_files),
                paths=binary_files,
                evidence={"count": len(binary_files)},
            )
        )

    # 3. Cumulative branch changes against approved base (defeating artificial commit splitting)
    branch_cum = analyze_branch_cumulative(
        repo_root,
        state,
        cfg,
        staged_lines_added=staged_added_lines,
        staged_bytes_added=staged_bytes.added_bytes,
        timeout=timeout,
        git_executable=git_executable,
        budget=shared_budget,
        env=shared_env,
    )
    if branch_cum.available:
        cum_exceeded_reasons: list[str] = []
        if cfg.max_branch_added_bytes > 0 and branch_cum.added_bytes > cfg.max_branch_added_bytes:
            cum_exceeded_reasons.append(
                "%d/%d added bytes" % (branch_cum.added_bytes, cfg.max_branch_added_bytes)
            )
        if (
            cfg.max_branch_deleted_bytes > 0
            and branch_cum.deleted_bytes > cfg.max_branch_deleted_bytes
        ):
            cum_exceeded_reasons.append(
                "%d/%d deleted bytes" % (branch_cum.deleted_bytes, cfg.max_branch_deleted_bytes)
            )
        if cfg.max_branch_added_lines > 0 and branch_cum.added_lines > cfg.max_branch_added_lines:
            cum_exceeded_reasons.append(
                "%d/%d added lines" % (branch_cum.added_lines, cfg.max_branch_added_lines)
            )
        if cfg.max_branch_files > 0 and len(branch_cum.affected_files) > cfg.max_branch_files:
            cum_exceeded_reasons.append(
                "%d/%d files" % (len(branch_cum.affected_files), cfg.max_branch_files)
            )
        if cum_exceeded_reasons:
            findings.append(
                RiskFinding(
                    check="branch_cumulative_budget",
                    severity=WARN,
                    risk_points=35,
                    message="cumulative branch diff vs %s exceeds budget (%s across %d commit(s))"
                    % (
                        branch_cum.base_ref,
                        ", ".join(cum_exceeded_reasons),
                        branch_cum.commit_count,
                    ),
                    paths=branch_cum.affected_files,
                    evidence=branch_cum.to_dict(),
                )
            )
        if branch_cum.burst_cluster_commits >= cfg.burst_split_min_commits:
            findings.append(
                RiskFinding(
                    check="artificial_split_suspected",
                    severity=WARN,
                    risk_points=30,
                    message=(
                        "%d near-threshold commits within %ds vs %s; "
                        "possible artificial commit splitting"
                        % (
                            branch_cum.burst_cluster_commits,
                            branch_cum.burst_window_seconds,
                            branch_cum.base_ref,
                        )
                    ),
                    evidence={
                        "burst_cluster_commits": branch_cum.burst_cluster_commits,
                        "burst_window_seconds": branch_cum.burst_window_seconds,
                        "base_ref": branch_cum.base_ref,
                    },
                )
            )

    # 4. Shared .git/config inspection
    cfg_findings, cfg_issues = inspect_shared_git_config(
        repo_root,
        state.common_dir,
        config=cfg,
        timeout=timeout,
        git_executable=git_executable,
        budget=shared_budget,
        env=shared_env,
    )
    findings.extend(cfg_findings)

    # 5. Narrowly scoped signing-rebase metadata-only verification
    rebase_ver = verify_metadata_only_rebase_amend(
        repo_root,
        state,
        cfg,
        timeout=timeout,
        git_executable=git_executable,
        budget=shared_budget,
        env=shared_env,
    )

    total_score = sum(f.risk_points for f in findings)
    return RiskAssessment(
        score=total_score,
        tier=score_to_tier(total_score),
        findings=findings,
        staged_bytes=staged_bytes,
        branch_cumulative=branch_cum,
        file_categories=categories,
        shared_config_issues=cfg_issues,
        rebase_verification=rebase_ver,
        limitations=sorted(set(limitations)),
    )
