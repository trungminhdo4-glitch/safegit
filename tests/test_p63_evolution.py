"""P63 evolution tests:
1. Global config bypass hardening (--config-env, attached -c<k>=<v>, exec configs)
2. Semantic --no-* negations (restore --staged --no-staged) and update-ref --stdin (fail-closed)
3. Machine-readable denial reports & recovery hints (rule_id, reason, recovery_hint, evidence)
4. Demand-driven state probing (0 git subprocesses on pure read-only ops, targeted probes otherwise)
"""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from test_engine_state import RepoFixture, git  # noqa: E402

from safegit import engine, gitop, gitstate, policy as policy_module  # noqa: E402
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER  # noqa: E402


class ConfigEnvAndAttachedCTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-p63-cfg-")
        self.addCleanup(tmp.cleanup)
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        os.makedirs(self.repo.path)
        git(self.repo.path, "init", "-b", "feature")
        git(self.repo.path, "config", "user.email", "test@example.invalid")
        git(self.repo.path, "config", "user.name", "SafeGit Test")
        self.repo.write("app.py", "v1\n")
        self.repo.commit_all("initial")

    def decide(self, command: str, profile: str = "default") -> engine.Decision:
        policy = policy_module.from_dict(
            policy_module.default_policy_dict(profile), source_path="<test>"
        )
        ctx = engine.EngineContext(cwd=self.repo.path, policy=policy, timeout=15.0)
        return engine.evaluate(
            "Bash",
            {"command": command, "cwd": self.repo.path},
            ctx=ctx,
            non_interactive=False,
        )

    def test_config_env_hook_and_safety_overrides_are_denied(self) -> None:
        for command in (
            "git --config-env=core.hooksPath=EV commit -m x",
            "git --config-env core.hooksPath=EV commit -m x",
            "git --config-env=commit.gpgSign=EV commit -m x",
            "git --config-env=core.fsmonitor=EV status",
            "git --config-env core.fsmonitor=EV status",
            "git --config-env=core.pager=EV log",
            "git --config-env=core.sshCommand=EV push origin feature",
            "git --config-env=core.sshCommand=EV ls-remote origin",
            "git --config-env=core.editor=EV commit",
            "git --config-env=credential.helper=EV fetch origin",
            "git --config-env=diff.external=EV diff",
        ):
            with self.subTest(command=command):
                decision = self.decide(command)
                self.assertEqual(decision.verdict, DENY, decision.to_dict())
                rule_ids = {f.rule_id for f in decision.findings}
                self.assertIn(gitop.RULE_HOOK_BYPASS, rule_ids)

    def test_attached_c_and_any_hookspath_value_are_denied(self) -> None:
        for command in (
            "git -ccore.hooksPath=/dev/null commit -m x",
            "git -ccore.hooksPath=/tmp/empty commit -m x",
            "git -c core.hooksPath=/tmp/empty commit -m x",
            'git -c "commit.gpgSign= false" commit -m x',
            "git -ccore.fsmonitor=/tmp/evil status",
            "git -c core.fsmonitor=/tmp/evil status",
            "git -c core.pager=/tmp/evil log",
            "git -ccore.sshCommand=evil push origin feature",
            "git -c credential.helper=evil push origin feature",
            "git -c core.editor=evil commit",
        ):
            with self.subTest(command=command):
                decision = self.decide(command)
                self.assertEqual(decision.verdict, DENY, decision.to_dict())
                rule_ids = {f.rule_id for f in decision.findings}
                self.assertIn(gitop.RULE_HOOK_BYPASS, rule_ids)

    def test_benign_exec_config_values_remain_allowed(self) -> None:
        for command in (
            "git -c core.fsmonitor=false status",
            "git -c core.pager=cat log -1",
            "git -c color.ui=false status",
        ):
            with self.subTest(command=command):
                decision = self.decide(command)
                self.assertEqual(decision.verdict, ALLOW, decision.to_dict())


class UpdateRefStdinAndNegationsTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-p63-ref-")
        self.addCleanup(tmp.cleanup)
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        os.makedirs(self.repo.path)
        git(self.repo.path, "init", "-b", "main")
        git(self.repo.path, "config", "user.email", "test@example.invalid")
        git(self.repo.path, "config", "user.name", "SafeGit Test")
        self.repo.write("app.py", "v1\n")
        self.repo.commit_all("initial")
        self.repo.write("app.py", "dirty edit\n")

    def decide(self, command: str) -> engine.Decision:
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

    def test_update_ref_stdin_fails_closed_to_deny(self) -> None:
        for command in (
            "git update-ref --stdin",
            "git update-ref --stdi",
            "git update-ref -z --stdin",
            "git update-ref --no-stdin --stdin",
        ):
            with self.subTest(command=command):
                decision = self.decide(command)
                self.assertEqual(decision.verdict, DENY, decision.to_dict())
                self.assertEqual(decision.primary_rule_id, gitop.RULE_REF_WRITE)

    def test_update_ref_without_stdin_remains_require_owner(self) -> None:
        for command in (
            "git update-ref refs/heads/topic HEAD",
            "git update-ref --stdin --no-stdin refs/heads/topic HEAD",
            'git update-ref -m "--stdin" refs/heads/topic HEAD',
        ):
            with self.subTest(command=command):
                decision = self.decide(command)
                self.assertEqual(decision.verdict, REQUIRE_OWNER, decision.to_dict())

    def test_restore_negated_staged_flag_fails_closed(self) -> None:
        decision = self.decide("git restore --staged --no-staged app.py")
        self.assertEqual(decision.verdict, DENY, decision.to_dict())
        self.assertEqual(self.decide("git restore --staged app.py").verdict, ALLOW)


class DenialReportAndRecoveryHintTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-p63-hint-")
        self.addCleanup(tmp.cleanup)
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        os.makedirs(self.repo.path)
        git(self.repo.path, "init", "-b", "main")
        git(self.repo.path, "config", "user.email", "test@example.invalid")
        git(self.repo.path, "config", "user.name", "SafeGit Test")
        self.repo.write("app.py", "v1\n")
        self.repo.commit_all("initial")
        self.repo.write("app.py", "dirty\n")

    def decide(self, command: str) -> dict[str, object]:
        policy = policy_module.from_dict(
            policy_module.default_policy_dict("default"), source_path="<test>"
        )
        ctx = engine.EngineContext(cwd=self.repo.path, policy=policy, timeout=15.0)
        return engine.evaluate(
            "Bash",
            {"command": command, "cwd": self.repo.path},
            ctx=ctx,
            non_interactive=False,
        ).to_dict()

    def test_blocked_decisions_emit_structured_denial_fields(self) -> None:
        for command, expected_rule in (
            ("git reset --hard", gitop.RULE_RESET_HARD),
            ("git -c core.hooksPath=/dev/null commit -m x", gitop.RULE_HOOK_BYPASS),
            ("git update-ref --stdin", gitop.RULE_REF_WRITE),
            ("git push origin main", gitop.RULE_PUSH_PLAIN),
        ):
            with self.subTest(command=command):
                payload = self.decide(command)
                self.assertEqual(payload["rule_id"], expected_rule)
                self.assertTrue(payload["reason"])
                self.assertTrue(payload["recovery_hint"])
                findings = payload["findings"]
                assert isinstance(findings, list)
                blocked = [f for f in findings if f["verdict"] != ALLOW]
                self.assertTrue(blocked)
                self.assertTrue(blocked[0]["recovery_hint"])

    def test_allowed_decisions_have_empty_denial_fields(self) -> None:
        payload = self.decide("git status")
        self.assertEqual(payload["verdict"], ALLOW)
        self.assertEqual(payload["rule_id"], "")
        self.assertEqual(payload["reason"], "")
        self.assertEqual(payload["recovery_hint"], "")


class DemandDrivenProbingTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-p63-probe-")
        self.addCleanup(tmp.cleanup)
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        os.makedirs(self.repo.path)
        git(self.repo.path, "init", "-b", "feature")
        git(self.repo.path, "config", "user.email", "test@example.invalid")
        git(self.repo.path, "config", "user.name", "SafeGit Test")
        self.repo.write("app.py", "v1\n")
        self.repo.commit_all("initial")

    def test_read_only_commands_spawn_zero_git_subprocesses(self) -> None:
        policy = policy_module.from_dict(
            policy_module.default_policy_dict("default"), source_path="<test>"
        )
        for command in (
            "git status",
            "git log --oneline -5",
            "git diff",
            "git show HEAD",
            "git rev-parse HEAD",
            "git branch -l",
        ):
            with self.subTest(command=command):
                ctx = engine.EngineContext(cwd=self.repo.path, policy=policy, timeout=10.0)
                with mock.patch.object(
                    gitstate, "run_git", wraps=gitstate.run_git
                ) as spy:
                    decision = engine.evaluate(
                        "Bash", {"command": command, "cwd": self.repo.path}, ctx=ctx
                    )
                    self.assertEqual(decision.verdict, ALLOW)
                    self.assertEqual(
                        spy.call_count,
                        0,
                        f"{command!r} spawned {spy.call_count} git subprocess(es)",
                    )
                    # Audit root discovery still works without spawning git.
                    self.assertTrue(decision.evidence.get("repo", {}).get("root"))

    def test_light_state_commands_skip_git_status_subprocess(self) -> None:
        policy = policy_module.from_dict(
            policy_module.default_policy_dict("default"), source_path="<test>"
        )
        ctx = engine.EngineContext(cwd=self.repo.path, policy=policy, timeout=10.0)
        with mock.patch.object(gitstate, "run_git", wraps=gitstate.run_git) as spy:
            decision = engine.evaluate(
                "Bash", {"command": "git rebase main", "cwd": self.repo.path}, ctx=ctx
            )
            self.assertEqual(decision.verdict, REQUIRE_OWNER)
            called_cmds = [call.args[0][0] for call in spy.call_args_list]
            self.assertNotIn("status", called_cmds)
            self.assertEqual(decision.evidence["repo"]["branch"], "feature")
            self.assertTrue(decision.evidence["repo"]["head"])


    def test_chained_symbolic_ref_falls_back_to_git_rev_parse(self) -> None:
        # Point refs/heads/alias -> refs/heads/feature (chained symref) and switch HEAD to it.
        git(self.repo.path, "symbolic-ref", "refs/heads/alias", "refs/heads/feature")
        git(self.repo.path, "symbolic-ref", "HEAD", "refs/heads/alias")
        state = gitstate.probe(self.repo.path, full=False, need_status=False)
        self.assertTrue(state.available)
        self.assertFalse(state.unborn)
        self.assertEqual(state.branch, "alias")
        self.assertTrue(len(state.head) >= 40)


if __name__ == "__main__":
    unittest.main()
