"""Tests for branch -f/-M/-C/create, git mv, and per-request git memoization."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(
    0, os.environ.get("SAFEGIT_TEST_SRC") or str(pathlib.Path(__file__).resolve().parents[1] / "src")
)

from safegit import engine, gitop, gitstate, policy as policy_module, proc, shellparse  # noqa: E402
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER  # noqa: E402

GIT_ENV = {
    "GIT_AUTHOR_NAME": "SafeGit Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "SafeGit Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_CONFIG_NOSYSTEM": "1",
}


def git(repo: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.update(GIT_ENV)
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError("git %s failed: %s%s" % (args, completed.stdout, completed.stderr))
    return completed


class BranchAndMvTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="safegit-w3-")
        self.addCleanup(self._tmp.cleanup)
        self.repo = os.path.join(self._tmp.name, "repo")
        os.makedirs(self.repo)
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "user.email", "test@example.invalid")
        git(self.repo, "config", "user.name", "SafeGit Test")
        git(self.repo, "config", "core.autocrlf", "false")
        self._write("a.txt", "a\n")
        self._write("b.txt", "b\n")
        self._write("sub/a.txt", "sub-a\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "init")
        git(self.repo, "checkout", "-q", "-b", "work")
        self._write("work.txt", "w\n")
        git(self.repo, "add", "work.txt")
        git(self.repo, "commit", "-qm", "work commit")
        self.policy = policy_module.from_dict(policy_module.default_policy_dict())

    def _write(self, rel: str, content: str) -> str:
        path = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        return path

    def _make_unmerged_branch(self, name: str) -> None:
        current = git(self.repo, "symbolic-ref", "--short", "HEAD").stdout.strip()
        git(self.repo, "checkout", "-q", "-b", name, "main")
        self._write(name + ".txt", "only on " + name + "\n")
        git(self.repo, "add", name + ".txt")
        git(self.repo, "commit", "-qm", "unmerged " + name)
        git(self.repo, "checkout", "-q", current)

    def _decide(self, command: str) -> engine.Decision:
        ctx = engine.EngineContext(cwd=self.repo, policy=self.policy, check_approvals=False)
        return engine.evaluate("Bash", {"command": command}, ctx=ctx)

    # 1. git branch -f <protected_branch>
    def test_branch_force_protected_branch_requires_owner(self) -> None:
        # `main` is an ancestor of `work` (0 unmerged commits), yet moving it must require owner.
        for cmd in ("git branch -f main HEAD", "git branch -f main", "git branch -f release/1.0 HEAD"):
            with self.subTest(cmd=cmd):
                decision = self._decide(cmd)
                self.assertEqual(decision.verdict, REQUIRE_OWNER)
                self.assertEqual(decision.reason_code, engine.REASON_REQUIRE_OWNER_BRANCH)

    def test_branch_force_unprotected_merged_branch_is_allowed(self) -> None:
        git(self.repo, "branch", "feature", "main")
        decision = self._decide("git branch -f feature HEAD")
        self.assertEqual(decision.verdict, ALLOW)

    # 2. git branch -M, -C, -f -m, -f -c
    def test_branch_force_move_copy_checks_unmerged_destination(self) -> None:
        self._make_unmerged_branch("dest-unmerged")
        for cmd in (
            "git branch -M dest-unmerged",
            "git branch -M work dest-unmerged",
            "git branch -C dest-unmerged",
            "git branch -C work dest-unmerged",
            "git branch -f -m work dest-unmerged",
            "git branch -fm dest-unmerged",
            "git branch --force --move work dest-unmerged",
            "git branch -f -c work dest-unmerged",
        ):
            with self.subTest(cmd=cmd):
                decision = self._decide(cmd)
                self.assertEqual(decision.verdict, REQUIRE_OWNER)
                self.assertEqual(decision.reason_code, engine.REASON_REQUIRE_OWNER_UNMERGED)

    def test_branch_force_move_copy_protected_destination_requires_owner(self) -> None:
        for cmd in ("git branch -M main", "git branch -C main", "git branch -f -m work main"):
            with self.subTest(cmd=cmd):
                decision = self._decide(cmd)
                self.assertEqual(decision.verdict, REQUIRE_OWNER)
                self.assertEqual(decision.reason_code, engine.REASON_REQUIRE_OWNER_BRANCH)

    def test_branch_force_move_copy_safe_destination_allowed(self) -> None:
        git(self.repo, "branch", "merged-dest", "main")
        for cmd in (
            "git branch -M brand-new",
            "git branch -M work merged-dest",
            "git branch -C brand-new",
            "git branch -m work renamed-work",
        ):
            with self.subTest(cmd=cmd):
                decision = self._decide(cmd)
                self.assertEqual(decision.verdict, ALLOW)

    # 3. Plain branch creation: git branch <newname> [start]
    def test_plain_branch_creation_is_non_destructive_and_allowed(self) -> None:
        for cmd in (
            "git branch feat/new",
            "git branch feat/new main",
            "git branch --track feat/new main",
            "git branch -t feat/new main",
        ):
            with self.subTest(cmd=cmd):
                inv = gitop.resolve_invocations(shellparse.parse(cmd))[0]
                ops = gitop.classify_all(inv)
                self.assertEqual([op.rule_id for op in ops], [gitop.RULE_NON_DESTRUCTIVE])
                self.assertEqual(self._decide(cmd).verdict, ALLOW)

    # 4. git mv classification, guarded paths, and -f dirty-target checks
    def test_git_mv_plain_allowed(self) -> None:
        inv = gitop.resolve_invocations(shellparse.parse("git mv a.txt renamed.txt"))[0]
        self.assertEqual([op.rule_id for op in gitop.classify_all(inv)], [gitop.RULE_NON_DESTRUCTIVE])
        self.assertEqual(self._decide("git mv a.txt renamed.txt").verdict, ALLOW)

    def test_git_mv_to_guarded_paths_blocked(self) -> None:
        self.assertEqual(self._decide("git mv a.txt .env").verdict, DENY)
        self.assertEqual(self._decide("git mv a.txt .git/hooks/pre-commit").verdict, DENY)
        self.assertEqual(self._decide("git mv a.txt .safegit/safegit.policy.json").verdict, DENY)
        self.assertEqual(self._decide("git mv a.txt .github/workflows/ci.yml").verdict, REQUIRE_OWNER)

    def test_git_mv_force_checks_dirty_destination(self) -> None:
        # Clean destination: requires owner (forced overwrite) rather than hard deny
        clean_decision = self._decide("git mv -f a.txt b.txt")
        self.assertEqual(clean_decision.verdict, REQUIRE_OWNER)
        # Dirty destination: denied
        self._write("b.txt", "unsaved edits\n")
        decision = self._decide("git mv -f a.txt b.txt")
        self.assertEqual(decision.verdict, DENY)
        self.assertEqual(decision.reason_code, engine.REASON_DENY_DATA_LOSS)
        # Untracked destination: denied
        self._write("untracked.txt", "important\n")
        decision_untracked = self._decide("git mv --force a.txt untracked.txt")
        self.assertEqual(decision_untracked.verdict, DENY)
        self.assertEqual(decision_untracked.reason_code, engine.REASON_DENY_DATA_LOSS)
        # Directory destination where target file inside dir is dirty: denied
        self._write("sub/a.txt", "dirty sub file\n")
        decision_dir = self._decide("git mv -f a.txt sub")
        self.assertEqual(decision_dir.verdict, DENY)
        self.assertEqual(decision_dir.reason_code, engine.REASON_DENY_DATA_LOSS)

    def test_git_mv_dry_run_allowed(self) -> None:
        self._write("b.txt", "unsaved edits\n")
        self.assertEqual(self._decide("git mv -n -f a.txt b.txt").verdict, ALLOW)

    # 5. Per-request memoization in decision_budget()
    def test_run_git_memoization_is_scoped_to_single_decision_budget(self) -> None:
        env = gitstate.build_env()
        real_run = proc.run_bounded
        calls: list[tuple[str, ...]] = []

        def spy(command: list[str], **kwargs: object) -> tuple[int, str, str]:
            calls.append(tuple(command))
            return real_run(command, **kwargs)  # type: ignore[arg-type]

        with mock.patch.object(proc, "run_bounded", side_effect=spy):
            with gitstate.decision_budget():
                r1 = gitstate.run_git(["rev-parse", "HEAD"], cwd=self.repo, timeout=5.0, env=env, git_executable="git")
                r2 = gitstate.run_git(["rev-parse", "HEAD"], cwd=self.repo, timeout=5.0, env=env, git_executable="git")
            self.assertEqual(r1, r2)
            self.assertEqual(len(calls), 1)
            # A new decision_budget() must NOT reuse the previous budget's cache.
            with gitstate.decision_budget():
                r3 = gitstate.run_git(["rev-parse", "HEAD"], cwd=self.repo, timeout=5.0, env=env, git_executable="git")
            self.assertEqual(r1, r3)
            self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
