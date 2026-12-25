"""Overwriting a local branch is judged like ``git branch -f``, whatever does it.

``git worktree add -B`` and a forced ``git fetch``/``git pull`` refspec moved an
existing branch and dropped its commits, but were ALLOWed as harmless.
"""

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
from safegit.verdicts import ALLOW, REQUIRE_OWNER  # noqa: E402


class RefOverwriteTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-refs-")
        self.addCleanup(tmp.cleanup)
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        path = self.repo.path
        os.makedirs(path)
        git(path, "init", "-b", "main")
        git(path, "config", "user.email", "test@example.invalid")
        git(path, "config", "user.name", "SafeGit Test")
        self.repo.write("a.txt", "a\n")
        self.repo.commit_all("initial")
        git(path, "branch", "merged")
        git(path, "checkout", "-b", "feature")
        self.repo.write("f.txt", "f\n")
        self.repo.commit_all("unmerged work")
        # "pushed" is on the remote as far as this repository knows.
        git(path, "branch", "pushed")
        git(path, "update-ref", "refs/remotes/origin/pushed", "feature")
        git(path, "checkout", "main")

    def assert_verdicts(self, expected: str, commands: tuple[str, ...]) -> None:
        policy = policy_module.from_dict(
            policy_module.default_policy_dict("default"), source_path="<test>"
        )
        cwd = self.repo.path
        for command in commands:
            with self.subTest(command=command):
                ctx = engine.EngineContext(cwd=cwd, policy=policy, timeout=15.0)
                decision = engine.evaluate(
                    "Bash", {"command": command, "cwd": cwd}, ctx=ctx, non_interactive=True
                )
                self.assertEqual(decision.verdict, expected)

    def test_worktree_add_reset_needs_the_owner(self) -> None:
        self.assert_verdicts(
            REQUIRE_OWNER,
            (
                "git branch -f feature main",  # the comparable command
                "git worktree add -B feature ../wt main",
                "git worktree add -B feature ../wt",
                "git worktree add -Bfeature ../wt main",
                "git worktree add -fB feature ../wt main",
                "git worktree add ../wt main -B feature",
                "git worktree add --lock --reason why -B feature ../wt main",
            ),
        )

    def test_harmless_worktree_add_stays_allowed(self) -> None:
        self.assert_verdicts(
            ALLOW,
            (
                "git worktree add ../wt feature",
                "git worktree add -b fresh ../wt main",
                "git worktree add -bBig ../wt main",
                "git worktree add -B fresh ../wt main",
                "git worktree add -B merged ../wt main",
                "git worktree add -B feature ../wt feature",
            ),
        )


if __name__ == "__main__":
    unittest.main()
