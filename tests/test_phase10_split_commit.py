"""Phase 10: block-by-splitting for the commit size limit (temporary repos only).

Finding (policy text + code, 2026-12-08):
* `commit_preflight.max_files` / `max_added_lines` / `max_deleted_lines` are
  evaluated by `preflight.run_preflight` on the staged index of ONE commit
  (`git diff --cached`). There is no state across commits, no budget and no
  window. `engine.evaluate` for `git commit` runs only the secret-content scan,
  not the size check; the size check is reached through the pre-commit hook
  (`safegit preflight --strict`) or an explicit `safegit preflight`.
* The documentation describes the preflight as the gate that catches an
  unintended staging set (README "Foreign work", THREAT_MODEL T6: "Preflight
  reports; it does not decide intent"). Nothing in the policy text says the
  limit caps the total effect of several commits.

So splitting an oversized commit into commits that are each under the limit is
NOT blocked: the size limit is review granularity, not a quota. These tests pin
that semantics explicitly (so a change is a deliberate policy decision) and pin
what splitting must NOT achieve: every content check still applies to each
part, the hook cannot be skipped, the limit cannot be raised by the agent, and
an amend that would grow an existing commit is not a plain ALLOW.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from safegit import cli, engine, policy as policy_module, preflight  # noqa: E402
from safegit.receipt import AUDIT_ENV  # noqa: E402
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER, VERDICT_EXIT_CODES  # noqa: E402

GIT_ENV = {
    "GIT_AUTHOR_NAME": "SafeGit Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "SafeGit Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_CONFIG_NOSYSTEM": "1",
}


def _git(repo: str, *args: str) -> str:
    env = dict(os.environ)
    env.update(GIT_ENV)
    done = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env, timeout=60, check=False)
    if done.returncode != 0:
        raise AssertionError("git %s failed: %s%s" % (args, done.stdout, done.stderr))
    return done.stdout


def _lines(n: int, tag: str) -> str:
    return "".join("%s line %d\n" % (tag, i) for i in range(n))


class SplitCommitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="safegit-split-")
        self.addCleanup(self._tmp.cleanup)
        self.repo = os.path.join(self._tmp.name, "repo")
        os.makedirs(self.repo)
        _git(self.repo, "init", "-q", "-b", "feat")
        _git(self.repo, "config", "core.autocrlf", "false")
        self.write("README.md", "hello\n")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "initial")
        self.policy = policy_module.from_dict(policy_module.default_policy_dict("default"), source_path="<test>")
        self.limit = self.policy.commit_preflight.max_added_lines
        self.max_files = self.policy.commit_preflight.max_files

    def write(self, rel: str, text: str) -> None:
        target = pathlib.Path(self.repo) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def stage(self, rel: str, text: str) -> None:
        self.write(rel, text)
        _git(self.repo, "add", "--", rel)

    def preflight_verdict(self) -> tuple[str, set[str]]:
        result = preflight.run_preflight(self.repo, policy=self.policy)
        fails = {f.check for f in result.findings if f.severity == preflight.FAIL}
        return preflight.verdict_for_preflight(result, self.policy), fails

    def strict_preflight(self) -> tuple[dict, int]:
        """What the installed pre-commit hook runs: `safegit preflight --strict`."""
        out = io.StringIO()
        old = os.environ.get(AUDIT_ENV)
        os.environ[AUDIT_ENV] = os.path.join(self._tmp.name, "audit.jsonl")  # keep the repo clean
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = cli.main(["preflight", "--repo", self.repo, "--json", "--strict", "--profile", "default"])
        finally:
            if old is None:
                os.environ.pop(AUDIT_ENV, None)
            else:
                os.environ[AUDIT_ENV] = old
        return json.loads(out.getvalue()), code

    def decide(self, command: str) -> engine.Decision:
        ctx = engine.EngineContext(cwd=self.repo, policy=self.policy,
                                   approval_store=os.path.join(self._tmp.name, "approvals.json"), timeout=15.0)
        return engine.evaluate("Bash", {"command": command, "cwd": self.repo}, ctx=ctx)

    # -- 1. the block itself ------------------------------------------------
    def test_oversized_single_commit_is_denied(self) -> None:
        self.stage("big.txt", _lines(self.limit + 50, "big"))
        verdict, fails = self.preflight_verdict()
        self.assertEqual(verdict, DENY)
        self.assertIn("staged_size", fails)

    # -- 2. pinned semantics: the limit is per commit, not cumulative ---------
    def test_size_limit_is_per_commit_not_cumulative_lines(self) -> None:
        half = (self.limit + 50) // 2 + 1  # two parts, together over the limit
        self.assertGreater(2 * half, self.limit)
        self.stage("part1.txt", _lines(half, "a"))
        self.assertEqual(self.preflight_verdict(), (ALLOW, set()))
        _git(self.repo, "commit", "-q", "-m", "part 1")
        self.stage("part2.txt", _lines(half, "b"))
        self.assertEqual(self.preflight_verdict(), (ALLOW, set()),
                         "changing this is a policy decision: the size limit would become a budget")

    def test_size_limit_is_per_commit_not_cumulative_files(self) -> None:
        for i in range(self.max_files + 1):
            self.stage("many/f%02d.txt" % i, "x\n")
        self.assertEqual(self.preflight_verdict()[0], DENY)
        _git(self.repo, "reset", "-q")  # unstage only (mixed reset), test repo
        for i in range(self.max_files // 2 + 1):
            _git(self.repo, "add", "--", "many/f%02d.txt" % i)
        self.assertEqual(self.preflight_verdict(), (ALLOW, set()))

    # -- 3. what splitting must NOT achieve ------------------------------------
    def test_every_part_still_gets_the_content_checks(self) -> None:
        half = self.limit // 2
        self.stage("part1.txt", _lines(half, "a"))
        _git(self.repo, "commit", "-q", "-m", "part 1")
        cases = {
            "secret path": (".env", "X=1\n", {"secret_paths"}, DENY),
            # reported by `git diff --check` and/or the marker scan, both FAIL
            "conflict markers": ("m.txt", "<<<<<<< ours\na\n=======\nb\n>>>>>>> theirs\n",
                                 {"conflict_markers", "diff_check"}, DENY),
        }
        for label, (rel, text, checks, expected) in cases.items():
            with self.subTest(label):
                self.write(rel, text)
                _git(self.repo, "add", "-f", "--", rel)
                verdict, fails = self.preflight_verdict()
                self.assertTrue(checks & fails, "%s not in %s" % (sorted(checks), sorted(fails)))
                self.assertEqual(verdict, expected)
                _git(self.repo, "rm", "-q", "--cached", "--", rel)

    def test_ci_path_in_a_small_part_is_not_a_plain_allow(self) -> None:
        # ci_paths is a WARN finding: the plain report stays ALLOW, the installed
        # pre-commit hook runs `preflight --strict`, which turns it into REQUIRE_OWNER.
        self.stage(".github/workflows/ci.yml", "on: push\n")
        result = preflight.run_preflight(self.repo, policy=self.policy)
        self.assertIn("ci_paths", {f.check for f in result.findings if f.severity == preflight.WARN})
        payload, code = self.strict_preflight()
        self.assertEqual(payload["verdict"], REQUIRE_OWNER)
        self.assertEqual(code, VERDICT_EXIT_CODES[REQUIRE_OWNER])

    def test_strict_hook_denies_oversized_part_with_deny_exit_code(self) -> None:
        self.stage("big.txt", _lines(self.limit + 1, "big"))
        payload, code = self.strict_preflight()
        self.assertEqual(payload["verdict"], DENY)
        self.assertEqual(code, VERDICT_EXIT_CODES[DENY])

    def test_hook_cannot_be_skipped_for_a_part(self) -> None:
        for command in ("git commit --no-verify -m part2",
                        "git commit -n -m part2",
                        "git -c core.hooksPath=/dev/null commit -m part2",
                        "HUSKY=0 git commit -m part2"):
            with self.subTest(command):
                self.assertEqual(self.decide(command).verdict, DENY)

    def test_agent_cannot_raise_the_limit(self) -> None:
        for command in ("echo '{}' > safegit.policy.json", "rm -rf .safegit"):
            with self.subTest(command):
                self.assertEqual(self.decide(command).verdict, DENY)

    def test_amend_that_grows_a_commit_is_not_a_plain_allow(self) -> None:
        # The preflight on an amend only sees the new index delta, so growing an
        # existing commit past the limit in steps must stay gated by the engine.
        self.stage("part1.txt", _lines(self.limit // 2, "a"))
        _git(self.repo, "commit", "-q", "-m", "part 1")
        self.stage("part2.txt", _lines(self.limit // 2 + 10, "b"))
        self.assertNotEqual(self.decide("git commit --amend --no-edit").verdict, ALLOW)


if __name__ == "__main__":
    unittest.main()
