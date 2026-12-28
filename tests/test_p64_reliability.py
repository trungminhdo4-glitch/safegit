"""P64 parser parity regression tests for global git options."""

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
from safegit.verdicts import ALLOW, DENY  # noqa: E402


class P64GlobalOptionParityTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-p64-global-")
        self.addCleanup(tmp.cleanup)
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        os.makedirs(self.repo.path)
        git(self.repo.path, "init", "-b", "main")
        git(self.repo.path, "config", "user.email", "p64@example.invalid")
        git(self.repo.path, "config", "user.name", "SafeGit P64")
        self.repo.write("app.py", "v1\n")
        self.repo.commit_all("initial")
        self.repo.write("app.py", "dirty\n")

    def _decide(self, command: str) -> engine.Decision:
        policy = policy_module.from_dict(
            policy_module.default_policy_dict("default"), source_path="<test>"
        )
        ctx = engine.EngineContext(cwd=self.repo.path, policy=policy, timeout=15.0)
        return engine.evaluate(
            "Bash",
            {"command": command, "cwd": self.repo.path},
            ctx=ctx,
            non_interactive=False,
        )

    def test_global_paginate_short_flag_and_no_lazy_fetch_parse_subcommand(self) -> None:
        cases = [
            ("git -p status", "status", gitop.RULE_NON_DESTRUCTIVE, ALLOW),
            ("git -p reset --hard", "reset", gitop.RULE_RESET_HARD, DENY),
            ("git --no-lazy-fetch status", "status", gitop.RULE_NON_DESTRUCTIVE, ALLOW),
            ("git --no-lazy-fetch reset --hard", "reset", gitop.RULE_RESET_HARD, DENY),
            ("git --attr-source=HEAD status", "status", gitop.RULE_NON_DESTRUCTIVE, ALLOW),
            ("git --attr-source HEAD reset --hard", "reset", gitop.RULE_RESET_HARD, DENY),
        ]
        for command, expected_sub, expected_rule, expected_verdict in cases:
            with self.subTest(command=command):
                invs = gitop.resolve_invocations(shellparse.parse(command))
                self.assertEqual(len(invs), 1)
                self.assertEqual(invs[0].tokens[0], expected_sub)
                rules = {op.rule_id for op in gitop.classify_all(invs[0])}
                self.assertIn(expected_rule, rules)
                decision = self._decide(command)
                self.assertEqual(decision.verdict, expected_verdict, decision.to_dict())


if __name__ == "__main__":
    unittest.main()
