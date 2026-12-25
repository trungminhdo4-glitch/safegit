"""Short options are read the way git reads them.

A value glued to a short option (``-enode_modules``, ``-mnew``) was split into
single letters, so an ``n`` inside the value became ``-n``: a real ``git clean``
or force push passed as a dry run, and a harmless commit was denied as
``--no-verify``.  ``git restore --staged -W`` was read as "only unstages"
because the short spelling of ``--worktree`` was not looked at.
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

from safegit import engine, gitop, policy as policy_module, shellparse  # noqa: E402
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER  # noqa: E402


class ShortOptionValueTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-short-")
        self.addCleanup(tmp.cleanup)
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        os.makedirs(self.repo.path)
        git(self.repo.path, "init", "-b", "main")
        git(self.repo.path, "config", "user.email", "test@example.invalid")
        git(self.repo.path, "config", "user.name", "SafeGit Test")
        self.repo.write("dirty.txt", "a\n")
        self.repo.write("clean.txt", "b\n")
        self.repo.commit_all("initial")
        git(self.repo.path, "branch", "feature")
        self.repo.write("dirty.txt", "a\nuncommitted edit\n")
        self.repo.write("untracked.txt", "u\n")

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

    def test_attached_value_is_not_a_dry_run(self) -> None:
        self.assert_verdicts(
            DENY,
            (
                "git clean -fd -enode_modules",
                "git clean -fdenode_modules",
                "git clean -fde -n",
                "git push --force -ono-ci origin feature",
                "git push -fono-ci origin feature",
            ),
        )

    def test_real_flags_next_to_a_value_still_count(self) -> None:
        self.assert_verdicts(
            DENY,
            (
                "git commit --allow-empty -nmfix",
                "git commit --allow-empty -mfix -n",
                "git commit --allow-empty -m fix -n",
                "git checkout -tf feature",
                "git switch -tf feature",
            ),
        )
        self.assert_verdicts(ALLOW, ("git clean -nfd", "git clean -fdn -enode_modules"))

    def test_attached_value_is_not_a_hook_bypass(self) -> None:
        self.assert_verdicts(
            ALLOW,
            (
                "git commit --allow-empty -mnew",
                'git commit --allow-empty -m"new thing"',
                "git commit --allow-empty -uno -m x",
                "git checkout -bfix main",
            ),
        )
        self.assert_verdicts(REQUIRE_OWNER, ("git checkout -Bfeature main",))

    def test_flag_after_a_valueless_long_option_counts(self) -> None:
        self.assert_verdicts(
            DENY,
            (
                "git push --tags --force origin feature",
                "git push --branches --force origin",
            ),
        )
        parsed = shellparse.parse("git branch --remotes --delete origin/x")
        op = gitop.classify(gitop.resolve_invocations(parsed)[0])
        self.assertEqual(op.rule_id, gitop.RULE_BRANCH_DELETE_SAFE)

    def test_restore_short_worktree_flag(self) -> None:
        self.assert_verdicts(
            DENY,
            (
                "git restore --staged -W dirty.txt",
                "git restore -W --staged dirty.txt",
                "git restore -SW dirty.txt",
                "git restore -sSW dirty.txt",
            ),
        )
        self.assert_verdicts(
            ALLOW,
            (
                "git restore -S dirty.txt",
                "git restore --staged dirty.txt",
                "git restore --staged -W clean.txt",
            ),
        )


if __name__ == "__main__":
    unittest.main()
