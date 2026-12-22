"""Regression tests for W2 budget propagation and fail-closed findings."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = str(ROOT / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from safegit import gitstate, policy as policy_module, preflight, riskguard  # noqa: E402


def _git(cwd: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "Test Owner"
    env["GIT_AUTHOR_EMAIL"] = "owner@example.com"
    env["GIT_COMMITTER_NAME"] = "Test Owner"
    env["GIT_COMMITTER_EMAIL"] = "owner@example.com"
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


class TestBudgetAndFailClosed(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = self._td.name
        _git(self.tmp, "init", "-b", "main")
        (pathlib.Path(self.tmp) / "hello.py").write_text("x = 1\n", encoding="utf-8")
        _git(self.tmp, "add", "hello.py")
        _git(self.tmp, "commit", "-m", "initial")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_f1_resolve_path_or_ref_respects_exhausted_budget(self) -> None:
        state = gitstate.probe(self.tmp)
        self.assertTrue(state.available)
        budget = gitstate.ProbeBudget(0.01)
        budget._start -= 10.0  # force exhausted
        calls: list[list[str]] = []

        def spy_run(*args, **kwargs):
            calls.append(list(args[0]))
            raise AssertionError(f"subprocess.run must not be called on exhausted budget: {args[0]}")

        with mock.patch("safegit.gitstate.subprocess.run", side_effect=spy_run):
            result = gitstate.resolve_path_or_ref(state, "main", budget=budget)
        self.assertEqual(result, "unknown")
        self.assertEqual(calls, [])

    def test_f2_probe_uncached_initial_budget_exhaustion_reports_budget_reason(self) -> None:
        budget = gitstate.ProbeBudget(0.01)
        budget._start -= 10.0
        state = gitstate._probe_uncached(
            self.tmp,
            timeout=5.0,
            git_executable="git",
            budget=budget,
        )
        self.assertFalse(state.available)
        self.assertEqual(state.reason, gitstate.STATE_REASON_BUDGET)

    def test_f2_probe_uncached_mid_probe_budget_exhaustion_fails_closed(self) -> None:
        # Make repo dirty so reporting available=True, is_dirty=False would be fail-open.
        (pathlib.Path(self.tmp) / "hello.py").write_text("x = 2\n", encoding="utf-8")
        real_run_git = gitstate.run_git
        seen = 0

        def expire_on_status(args, *a, **kw):
            nonlocal seen
            seen += 1
            if args and args[0] == "status":
                return (-4, "", "budget exhausted")
            return real_run_git(args, *a, **kw)

        with mock.patch("safegit.gitstate.run_git", side_effect=expire_on_status):
            state = gitstate._probe_uncached(
                self.tmp,
                timeout=5.0,
                git_executable="git",
                budget=gitstate.ProbeBudget(10.0),
            )
        self.assertFalse(state.available)
        self.assertEqual(state.reason, gitstate.STATE_REASON_BUDGET)

    def test_f3_riskguard_evaluate_risk_shares_probe_budget(self) -> None:
        state = gitstate.probe(self.tmp)
        (pathlib.Path(self.tmp) / "hello.py").write_text("x = 2\n", encoding="utf-8")
        _git(self.tmp, "add", "hello.py")
        budget = gitstate.ProbeBudget(0.01)
        budget._start -= 10.0
        calls: list[list[str]] = []

        def spy_run(*args, **kwargs):
            calls.append(list(args[0]))
            raise AssertionError(f"riskguard must not invoke git on exhausted budget: {args[0]}")

        with mock.patch("safegit.gitstate.subprocess.run", side_effect=spy_run), \
             mock.patch("safegit.riskguard.subprocess.run", side_effect=spy_run):
            assessment = riskguard.evaluate_risk(
                self.tmp,
                state=state,
                staged_files=["hello.py"],
                binary_files=[],
                staged_added_lines=1,
                budget=budget,
            )
        self.assertEqual(calls, [])
        self.assertIn("STAGED_BYTE_DIFF_UNAVAILABLE", assessment.limitations)

    def test_f4_staged_byte_diff_error_fails_preflight_closed(self) -> None:
        (pathlib.Path(self.tmp) / "hello.py").write_text("x = 2\n", encoding="utf-8")
        _git(self.tmp, "add", "hello.py")
        real_git = riskguard._git

        def fail_cached_diff(args, **kwargs):
            if args[:3] == ["diff", "--cached", "--unified=0"]:
                return (-1, "", "timeout")
            return real_git(args, **kwargs)

        policy = policy_module.from_dict(policy_module.default_policy_dict())
        with mock.patch("safegit.riskguard._git", side_effect=fail_cached_diff):
            res = preflight.run_preflight(self.tmp, policy=policy)
        self.assertFalse(res.ok)
        self.assertEqual(preflight.verdict_for_preflight(res, policy), "DENY")
        self.assertTrue(
            any(f.check == "staged_bytes" and f.severity == preflight.FAIL for f in res.findings)
        )


if __name__ == "__main__":
    unittest.main()
