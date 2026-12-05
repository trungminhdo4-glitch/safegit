"""Tests for parallel-agent worktree safety, shared stash guards, and rm -f data-loss proof."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from test_engine_state import RepoFixture, git  # noqa: E402

from safegit import engine, policy as policy_module  # noqa: E402
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER  # noqa: E402


class ParallelWorktreesAndRmTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-wave5-")
        self.addCleanup(tmp.cleanup)
        self.tmp_root = tmp.name
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        os.makedirs(self.repo.path)
        git(self.repo.path, "init", "-b", "main")
        git(self.repo.path, "config", "user.email", "test@example.invalid")
        git(self.repo.path, "config", "user.name", "SafeGit Test")
        self.repo.write("dirty.txt", "v1\n")
        self.repo.write("clean.txt", "clean\n")
        self.repo.write("sub/nested.txt", "nested\n")
        self.repo.commit_all("initial")

    def decide(
        self,
        command: str,
        *,
        cwd: str | None = None,
        non_interactive: bool = False,
    ) -> engine.Decision:
        run_cwd = cwd or self.repo.path
        policy = policy_module.from_dict(
            policy_module.default_policy_dict("default"), source_path="<test>"
        )
        ctx = engine.EngineContext(cwd=run_cwd, policy=policy, timeout=15.0)
        return engine.evaluate(
            "Bash",
            {"command": command, "cwd": run_cwd},
            ctx=ctx,
            non_interactive=non_interactive,
        )

    def test_single_worktree_stash_switch_pop_stays_allowed(self) -> None:
        """Classic 'stash, switch branch, pop' in a single checkout must have 0 false positives."""
        git(self.repo.path, "branch", "feature")
        self.repo.write("dirty.txt", "v1\nstashed\n")
        git(self.repo.path, "stash", "push", "-m", "wip")
        git(self.repo.path, "checkout", "feature")

        decision = self.decide("git stash pop")
        self.assertEqual(decision.verdict, ALLOW)

    def test_linked_worktree_stash_pop_from_active_sibling_branch_requires_owner(self) -> None:
        """Agent B in worktree B must not silently pop (and delete) Agent A's stash from worktree A."""
        wt_b = os.path.join(self.tmp_root, "wt-agent-b")
        git(self.repo.path, "worktree", "add", "-b", "agent-b", wt_b)
        self.addCleanup(lambda: git(self.repo.path, "worktree", "remove", "--force", wt_b))

        # Agent A in main worktree (branch 'main') stashes work
        self.repo.write("dirty.txt", "agent-a wip\n")
        git(self.repo.path, "stash", "push", "-m", "agent-a-work")

        # Agent B in wt_b (branch 'agent-b') runs `git stash pop` -> escalates!
        pop_b = self.decide("git stash pop", cwd=wt_b)
        self.assertEqual(pop_b.verdict, REQUIRE_OWNER)
        self.assertEqual(pop_b.findings[0].evidence.get("stash_branch"), "main")
        self.assertIn("git stash apply", pop_b.findings[0].message)

        # Non-destructively inspecting with `git stash apply` stays ALLOWed!
        apply_b = self.decide("git stash apply", cwd=wt_b)
        self.assertEqual(apply_b.verdict, ALLOW)

        # Agent A in its own worktree (branch 'main') CAN pop its own stash!
        pop_a = self.decide("git stash pop", cwd=self.repo.path)
        self.assertEqual(pop_a.verdict, ALLOW)

        # Same-command `git stash && git checkout ... && git stash pop` stays ALLOWed
        seq_b = self.decide("git stash && git stash pop", cwd=wt_b)
        self.assertEqual(seq_b.verdict, ALLOW)

    def test_rm_force_on_dirty_files_escalates_to_deny_data_loss(self) -> None:
        """git rm -f on uncommitted edits permanently destroys work and must DENY."""
        self.repo.write("dirty.txt", "uncommitted change\n")
        self.repo.write("sub/nested.txt", "nested uncommitted\n")

        for cmd in (
            "git rm -f dirty.txt",
            "git rm --force clean.txt dirty.txt",
            "git rm -rf .",
            "git -C sub rm -f nested.txt",
        ):
            with self.subTest(command=cmd):
                decision = self.decide(cmd)
                self.assertEqual(decision.verdict, DENY)
                self.assertEqual(decision.reason_code, engine.REASON_DENY_DATA_LOSS)
                self.assertTrue(decision.findings[0].evidence.get("data_loss_confirmed"))
                self.assertIn("git rm --cached", decision.findings[0].message)

        # `git rm -f --cached` keeps the working-tree file on disk -> stays REQUIRE_OWNER, not DENY
        cached = self.decide("git rm -f --cached dirty.txt")
        self.assertEqual(cached.verdict, REQUIRE_OWNER)

        # `git rm clean.txt` stays REQUIRE_OWNER (no policy weakening)
        clean_rm = self.decide("git rm clean.txt")
        self.assertEqual(clean_rm.verdict, REQUIRE_OWNER)

        # `git rm -n` / `--dry-run` is pure preview -> ALLOW
        self.assertEqual(self.decide("git rm -n dirty.txt").verdict, ALLOW)
        self.assertEqual(self.decide("git rm --dry-run dirty.txt").verdict, ALLOW)

    def test_worktree_remove_resolves_relative_path_against_git_c_directory(self) -> None:
        """`git -C repo worktree remove --force ../wt` from outside repo must find and protect ../wt."""
        wt_dirty = os.path.join(self.tmp_root, "wt-dirty")
        git(self.repo.path, "worktree", "add", "-b", "dirty-branch", wt_dirty)
        self.addCleanup(lambda: git(self.repo.path, "worktree", "remove", "--force", wt_dirty))
        with open(os.path.join(wt_dirty, "wip.txt"), "w", encoding="utf-8") as handle:
            handle.write("uncommitted sibling work\n")

        # Run from parent directory (`self.tmp_root`), passing `-C repo` and `../wt-dirty`
        outer = os.path.join(self.tmp_root, "caller-dir")
        os.makedirs(outer, exist_ok=True)
        rel_repo = os.path.relpath(self.repo.path, outer)
        decision = self.decide(
            f"git -C {rel_repo} worktree remove --force ../wt-dirty",
            cwd=outer,
        )
        self.assertEqual(decision.verdict, DENY)
        self.assertEqual(decision.reason_code, engine.REASON_DENY_DATA_LOSS)


if __name__ == "__main__":
    unittest.main()
