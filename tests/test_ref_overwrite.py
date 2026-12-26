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
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER  # noqa: E402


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
                "git worktree add -B merged -B feature ../wt main",
                "git worktree add --lock --reason -Bmerged -B feature ../wt main",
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
                "git worktree add -B feature -B merged ../wt main",
            ),
        )

    def test_forced_fetch_into_a_branch_needs_the_owner(self) -> None:
        self.assert_verdicts(
            REQUIRE_OWNER,
            (
                "git fetch . +main:feature",
                "git fetch . +refs/heads/main:refs/heads/feature",
                "git fetch . +main:heads/feature",
                "git fetch . main:merged +main:feature",
                "git fetch -f . main:feature",
                "git fetch . main:feature --force",
                "git fetch -qf . main:feature",
                "git fetch --tags --force . main:feature",
                "git fetch --depth 1 -j 2 origin +main:feature",
                "git fetch origin +feature:feature",
                # The fetch moves origin/pushed as well, so that ref proves nothing.
                "git fetch origin +pushed:pushed",
                # These may move the checked-out branch, HEAD included.
                "git fetch -u origin +merged:merged",
                "git fetch --update-head-ok origin +merged:merged",
                "git fetch --update-head origin +merged:merged",
                "git pull origin +merged:merged",
                "git fetch origin +main:main",
                "git fetch origin +refs/heads/*:refs/heads/*",
                "git fetch origin '+refs/*:refs/*'",
                "git fetch --prune origin refs/heads/*:refs/heads/*",
                "git fetch --dry-run --no-dry-run . +main:feature",
                "git pull . +main:feature",
                "git pull --force . main:feature",
                "git fetch . --refmap=+refs/heads/main:refs/heads/feature main",
                "git fetch . --refmap +refs/heads/main:refs/heads/feature main",
                "git fetch --refma=+refs/heads/main:refs/heads/feature . main",
                "git fetch -f . --refmap=refs/heads/main:refs/heads/feature main",
                "git fetch origin --refmap=+refs/heads/*:refs/heads/* main",
                "git pull . --refmap=+refs/heads/main:refs/heads/feature main",
            ),
        )

    def test_ordinary_fetches_stay_allowed(self) -> None:
        self.assert_verdicts(
            ALLOW,
            (
                "git fetch",
                "git fetch origin",
                "git fetch --all --prune",
                "git fetch --tags",
                "git fetch origin --tags --prune",
                "git fetch --force origin",
                "git fetch -f origin main",
                "git fetch origin +main",
                "git fetch origin main:feature",
                "git fetch origin +refs/heads/*:refs/remotes/origin/*",
                "git fetch origin +refs/heads/main:refs/remotes/origin/main",
                "git fetch origin tag v1",
                "git fetch origin refs/tags/*:refs/tags/*",
                "git fetch --filter blob:none origin main",
                "git fetch origin +pull/3/head:pr-3",
                "git fetch origin +merged:merged",
                "git fetch . +main:merged",
                "git fetch --dry-run . +main:feature",
                "git pull origin main",
                "git fetch origin --refmap= main",
                "git fetch origin --refmap=+refs/heads/*:refs/remotes/origin/* main",
                "git fetch . --refmap=refs/heads/main:refs/heads/feature main",
                "git fetch . --refmap=+refs/heads/main:refs/heads/merged main",
            ),
        )


    def test_track_does_not_hide_force(self) -> None:
        self.repo.write("a.txt", "edited\n")
        self.assert_verdicts(
            DENY,
            (
                "git checkout -f -t origin/pushed",
                "git checkout -t -f origin/pushed",
                "git switch -t -f origin/pushed",
                "git switch -t --discard-changes origin/pushed",
            ),
        )

    def test_track_without_force_stays_allowed(self) -> None:
        self.assert_verdicts(
            ALLOW,
            (
                "git checkout -t origin/pushed",
                "git checkout -b fresh -t origin/pushed",
                "git checkout -tb fresh origin/pushed",
                "git switch -t origin/pushed",
                "git switch -c fresh -t origin/pushed",
            ),
        )


if __name__ == "__main__":
    unittest.main()
