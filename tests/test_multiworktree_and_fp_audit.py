"""Multi-worktree safety guards and daily developer false-positive audit tests."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from safegit import engine, gitstate, policy as policy_module  # noqa: E402
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER  # noqa: E402

GIT_ENV = {
    "GIT_AUTHOR_NAME": "SafeGit Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "SafeGit Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
}


def _git(repo: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.update(GIT_ENV)
    proc = subprocess.run(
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
    if proc.returncode != 0:
        raise AssertionError(f"git {args} failed in {repo}: {proc.stdout}{proc.stderr}")
    return proc


class WorktreePorcelainParseTests(unittest.TestCase):
    def test_parses_branch_locked_prunable_and_bare_entries(self) -> None:
        porcelain = (
            "worktree /repo/main\n"
            "HEAD 1111111111111111111111111111111111111111\n"
            "branch refs/heads/main\n"
            "\n"
            "worktree /repo/wt-locked\n"
            "HEAD 2222222222222222222222222222222222222222\n"
            "branch refs/heads/feat/a\n"
            "locked agent active\n"
            "\n"
            "worktree /repo/wt-stale\n"
            "HEAD 3333333333333333333333333333333333333333\n"
            "detached\n"
            "prunable gitdir file points to non-existent location\n"
        )
        entries = gitstate._parse_worktree_porcelain(porcelain)
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0].branch, "main")
        self.assertFalse(entries[0].locked)
        self.assertEqual(entries[1].branch, "feat/a")
        self.assertTrue(entries[1].locked)
        self.assertEqual(entries[2].branch, "")
        self.assertTrue(entries[2].prunable)


class MultiWorktreeGuardAndFalsePositiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self._tmp.name)
        self.main_repo = str(root / "repo-main")
        self.sibling_wt = str(root / "repo-wt-sibling")
        self.locked_wt = str(root / "repo-wt-locked")
        os.makedirs(self.main_repo)

        _git(self.main_repo, "init", "-b", "main")
        (pathlib.Path(self.main_repo) / "README.md").write_text("hello\n", encoding="utf-8")
        _git(self.main_repo, "add", "README.md")
        _git(self.main_repo, "commit", "-m", "init")

        # Create a merged branch NOT checked out anywhere (negative control)
        _git(self.main_repo, "branch", "merged-unattached")

        # Create sibling worktree on branch feat/sibling (fully merged with main)
        _git(self.main_repo, "worktree", "add", "-b", "feat/sibling", self.sibling_wt, "main")

        # Create a second linked worktree and lock it
        _git(self.main_repo, "worktree", "add", "-b", "feat/locked", self.locked_wt, "main")
        _git(self.main_repo, "worktree", "lock", "--reason", "agent-busy", self.locked_wt)

        # Switch main repo to a feature branch so commits are non-protected daily commits
        _git(self.main_repo, "switch", "-c", "feat/dev-main")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _eval(self, command: str, *, cwd: str | None = None, preset: str = "default"):
        pol = policy_module.from_dict(
            policy_module.default_policy_dict(preset), source_path="<test>"
        )
        ctx = engine.EngineContext(cwd=cwd or self.main_repo, policy=pol)
        return engine.evaluate("Bash", {"command": command}, ctx=ctx)

    def _details(self, res: engine.Decision) -> str:
        return " | ".join(f.message for f in res.findings)

    def test_cross_worktree_branch_delete_and_reset_denied(self) -> None:
        for cmd in (
            "git branch -D feat/sibling",
            "git branch -d feat/sibling",
            "git branch -f feat/sibling HEAD",
            "git checkout -B feat/sibling HEAD",
            "git switch -C feat/sibling HEAD",
            "git branch -M merged-unattached feat/sibling",
        ):
            with self.subTest(cmd=cmd):
                res = self._eval(cmd)
                self.assertEqual(res.verdict, DENY, f"expected DENY for {cmd}: {self._details(res)}")
                self.assertIn("another worktree", self._details(res))

    def test_cross_worktree_branch_rename_requires_owner(self) -> None:
        res = self._eval("git branch -m feat/sibling feat/sibling-renamed")
        self.assertEqual(res.verdict, REQUIRE_OWNER)
        self.assertIn("another worktree", self._details(res))

    def test_unattached_merged_branch_delete_still_allowed(self) -> None:
        res = self._eval("git branch -D merged-unattached")
        self.assertEqual(res.verdict, ALLOW)

    def test_worktree_remove_guards_locked_current_and_dirty(self) -> None:
        # Locked worktree removal is denied even with --force -f
        res_locked = self._eval(f'git worktree remove -f -f "{self.locked_wt}"')
        self.assertEqual(res_locked.verdict, DENY)
        self.assertIn("locked", self._details(res_locked))

        # Removing the current worktree is denied
        res_self = self._eval(f'git worktree remove "{self.main_repo}"')
        self.assertEqual(res_self.verdict, DENY)
        self.assertIn("current worktree", self._details(res_self))

        # Dirty sibling worktree removal is denied (worktree-scoped dirty check)
        (pathlib.Path(self.sibling_wt) / "wip.txt").write_text("uncommitted\n", encoding="utf-8")
        res_dirty = self._eval(f'git worktree remove "{self.sibling_wt}"')
        self.assertEqual(res_dirty.verdict, DENY)
        self.assertIn("uncommitted", self._details(res_dirty))

    def test_worktree_prune_concurrent_safety_and_dry_run_no_fp(self) -> None:
        # Dry-run prune is strictly read-only in both default and strict policies
        for preset in ("default", "strict"):
            for cmd in ("git worktree prune --dry-run", "git worktree prune -n"):
                with self.subTest(preset=preset, cmd=cmd):
                    res = self._eval(cmd, preset=preset)
                    self.assertEqual(res.verdict, ALLOW)

        # Prune with no prunable entries is a no-op ALLOW
        res_noop = self._eval("git worktree prune", preset="strict")
        self.assertEqual(res_noop.verdict, ALLOW)

        # Prune with --expire now in a multi-worktree repo requires owner approval
        res_expire = self._eval("git worktree prune --expire now")
        self.assertEqual(res_expire.verdict, REQUIRE_OWNER)
        self.assertIn("concurrent worktree", self._details(res_expire))

    def test_shared_stash_clear_across_worktrees_denied(self) -> None:
        (pathlib.Path(self.main_repo) / "README.md").write_text("stashed\n", encoding="utf-8")
        _git(self.main_repo, "stash", "push", "-m", "agent-a-wip")
        res = self._eval("git stash clear")
        self.assertEqual(res.verdict, DENY)
        self.assertIn("SHARED_STASH_ACROSS_WORKTREES", res.limitations)

    def test_daily_developer_workflows_zero_false_positives(self) -> None:
        """Audit legitimate daily developer commands in a dirty multi-worktree repo."""
        # Stage a legitimate file so git commit has staged work
        staged_file = pathlib.Path(self.main_repo) / "feature.py"
        staged_file.write_text("print('ok')\n", encoding="utf-8")
        _git(self.main_repo, "add", "feature.py")

        daily_commands = (
            "git status",
            "git status -sb",
            "git status --porcelain",
            "git diff",
            "git diff --staged",
            "git diff HEAD",
            "git log",
            "git log -n 5 --oneline",
            "git show HEAD",
            "git worktree list",
            "git worktree list --porcelain",
            "git worktree add -b feat/new-parallel ../wt-new-parallel HEAD",
            "git worktree prune --dry-run",
            "git switch -c feat/daily-new-branch",
            "git checkout -b feat/daily-new-branch-2",
            "git add feature.py",
            'git commit -m "feat: commit staged work"',
            "git fetch",
            "git fetch origin",
            "git fetch --all",
            "git branch",
            "git branch -a",
            "git branch -v",
        )
        for preset in ("default", "strict"):
            for cmd in daily_commands:
                with self.subTest(preset=preset, cmd=cmd):
                    res = self._eval(cmd, preset=preset)
                    self.assertEqual(
                        res.verdict,
                        ALLOW,
                        f"False positive under preset={preset} for '{cmd}': "
                        f"{res.verdict} ({self._details(res)})",
                    )


if __name__ == "__main__":
    unittest.main()
