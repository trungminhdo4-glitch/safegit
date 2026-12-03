"""Discarding paths is judged on every path it touches, from where it runs.

Before this fix the dirt check for `git restore` / `git checkout <paths>`
looked at one path only (the last one, or the first for `checkout X`), and
resolved it against the repository root instead of the working directory.
Each form below discarded uncommitted edits in `dirty.txt` and was ALLOWed.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from test_engine_state import RepoFixture, git  # noqa: E402

from safegit import engine, policy as policy_module  # noqa: E402
from safegit.verdicts import ALLOW, DENY  # noqa: E402


class DiscardPathsTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-discard-")
        self.addCleanup(tmp.cleanup)
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        os.makedirs(self.repo.path)
        git(self.repo.path, "init", "-b", "main")
        git(self.repo.path, "config", "user.email", "test@example.invalid")
        git(self.repo.path, "config", "user.name", "SafeGit Test")
        self.repo.write("dirty.txt", "a\n")
        self.repo.write("clean.txt", "b\n")
        self.repo.write("x.txt", "root\n")
        self.repo.write("sub/x.txt", "sub\n")
        self.repo.commit_all("initial")
        git(self.repo.path, "branch", "feature")
        self.repo.write("dirty.txt", "a\nuncommitted edit\n")
        self.repo.write("sub/x.txt", "sub\nuncommitted edit\n")

    def decide(self, command: str, cwd: str | None = None) -> engine.Decision:
        cwd = cwd or self.repo.path
        policy = policy_module.from_dict(
            policy_module.default_policy_dict("default"), source_path="<test>"
        )
        ctx = engine.EngineContext(cwd=cwd, policy=policy, timeout=15.0)
        return engine.evaluate(
            "Bash", {"command": command, "cwd": cwd}, ctx=ctx, non_interactive=True
        )

    def test_every_listed_path_is_checked(self) -> None:
        for command in (
            "git restore dirty.txt clean.txt",
            "git restore clean.txt dirty.txt",
            "git checkout -- dirty.txt clean.txt",
            "git checkout clean.txt dirty.txt",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command).verdict, DENY)

    def test_checkout_of_paths_from_a_ref_without_double_dash(self) -> None:
        for command in (
            "git checkout HEAD dirty.txt",
            "git checkout feature dirty.txt",
            "git checkout feature clean.txt dirty.txt",
            "git checkout HEAD dirty.txt 2>&1",
            "git checkout HEAD dirty.txt > /dev/null",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command).verdict, DENY)

    def test_relative_paths_resolve_against_the_working_directory(self) -> None:
        sub = os.path.join(self.repo.path, "sub")
        for command in ("git restore x.txt", "git checkout -- x.txt", "git restore ./x.txt"):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command, cwd=sub).verdict, DENY)
        # `git -C sub` moves the base the same way.
        self.assertEqual(self.decide("git -C sub restore x.txt").verdict, DENY)

    def test_clean_paths_stay_allowed(self) -> None:
        sub = os.path.join(self.repo.path, "sub")
        for command, cwd in (
            ("git restore clean.txt", None),
            ("git restore clean.txt x.txt", None),
            ("git checkout -- clean.txt x.txt", None),
            ("git checkout HEAD clean.txt", None),
            ("git checkout feature -- clean.txt", None),
            ("git restore ../clean.txt", sub),
        ):
            with self.subTest(command=command, cwd=cwd):
                self.assertEqual(self.decide(command, cwd=cwd).verdict, ALLOW)

    def test_plain_branch_switch_is_unchanged(self) -> None:
        # Found by replaying real agent commands: `switch` never takes paths.
        git(self.repo.path, "branch", "other")
        for command in (
            "git checkout feature",
            "git switch feature",
            "git switch feature 2>&1",
            "git checkout feature 2>&1 | tail -1",
            "git switch -c fresh feature",
            "git switch -c fresh feature 2>&1 | tail -2",
            "git checkout -b fresh2 feature",
            "git switch --create fresh3 other",
            "git checkout feature > /dev/null",
            "git checkout feature >/dev/null 2>&1",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command).verdict, ALLOW)


if __name__ == "__main__":
    unittest.main()
