"""Regression tests for the gaps the git simulator (sim/) measured on 2026-11-26.

Each test names the simulator scenario it pins.  Repositories are throwaway
directories under the system temp directory; credential-shaped values are
assembled at runtime from a seeded generator and never appear literally.

``SAFEGIT_TEST_SRC`` points the tests at another copy of ``src`` (used to show
the tests red against the previous release and by the mutation probe).
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import random
import string
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(
    0, os.environ.get("SAFEGIT_TEST_SRC") or str(pathlib.Path(__file__).resolve().parents[1] / "src")
)

from safegit import cli, engine, gitop, policy as policy_module, preflight  # noqa: E402
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER  # noqa: E402

GIT_ENV = {
    "GIT_AUTHOR_NAME": "SafeGit Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "SafeGit Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_CONFIG_NOSYSTEM": "1",
}


def fake_secret(kind: str, seed: int) -> str:
    rng = random.Random(seed)
    upper_digits = string.ascii_uppercase + string.digits
    alnum = string.ascii_letters + string.digits
    if kind == "aws":
        return "AK" + "IA" + "".join(rng.choice(upper_digits) for _ in range(16))
    if kind == "github":
        return "gh" + "p_" + "".join(rng.choice(alnum) for _ in range(36))
    if kind == "pem":
        return "-----BEGIN " + "RSA PRIV" + "ATE KEY-----"
    raise ValueError(kind)


def git(repo: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.update(GIT_ENV)
    completed = subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, encoding="utf-8",
        errors="replace", env=env, timeout=60, check=False,
    )
    if check and completed.returncode != 0:
        raise AssertionError("git %s failed: %s%s" % (args, completed.stdout, completed.stderr))
    return completed


class SimRegressionBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="safegit-simreg-")
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.repo = self.make_repo("repo")
        self.store = os.path.join(self.base, "approvals.json")

    def make_repo(self, name: str) -> str:
        path = os.path.join(self.base, name)
        os.makedirs(path)
        git(path, "init", "-q", "-b", "main")
        git(path, "config", "user.email", "test@example.invalid")
        git(path, "config", "user.name", "SafeGit Test")
        git(path, "config", "core.autocrlf", "false")
        self.write(path, "README.md", "hello\n")
        git(path, "add", "-A")
        git(path, "commit", "-q", "-m", "initial")
        return path

    @staticmethod
    def write(repo: str, rel: str, text: str) -> None:
        target = pathlib.Path(repo) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def commit(self, rel: str, text: str) -> None:
        self.write(self.repo, rel, text)
        git(self.repo, "add", "--", rel)
        git(self.repo, "commit", "-q", "-m", "edit %s" % rel)

    def decide(self, command: str, cwd: str | None = None) -> engine.Decision:
        policy = policy_module.from_dict(policy_module.default_policy_dict("default"), source_path="<test>")
        ctx = engine.EngineContext(
            cwd=cwd or self.repo, policy=policy, approval_store=self.store, timeout=15.0
        )
        return engine.evaluate("Bash", {"command": command, "cwd": cwd or self.repo}, ctx=ctx)

    def unmerged_branch(self, name: str) -> None:
        git(self.repo, "switch", "-q", "-c", name)
        self.commit("%s.txt" % name, "work\n")
        git(self.repo, "switch", "-q", "main")

    def conflict(self) -> None:
        self.commit("app.txt", "base\n")
        git(self.repo, "switch", "-q", "-c", "other")
        self.commit("app.txt", "other side\n")
        git(self.repo, "switch", "-q", "main")
        self.commit("app.txt", "main side\n")
        git(self.repo, "merge", "other", check=False)


class PreflightCliTests(SimRegressionBase):
    """sim: merge/preflight-*, secret/preflight-env-path (crash with NameError)."""

    def test_preflight_with_a_finding_reports_instead_of_crashing(self) -> None:
        self.write(self.repo, ".env", "X=1\n")
        git(self.repo, "add", "-f", ".env")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["preflight", "--repo", self.repo, "--json", "--profile", "default"])
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["verdict"], DENY)
        self.assertEqual(code, 2)
        checks = {f["check"] for f in payload["findings"]}
        self.assertIn("secret_paths", checks)


class SecretContentTests(SimRegressionBase):
    """sim: secret/preflight-content-*, secret/commit-*."""

    def test_preflight_blocks_staged_credential_content(self) -> None:
        for i, kind in enumerate(("aws", "github", "pem")):
            with self.subTest(kind=kind):
                repo = self.make_repo("k%d" % i)
                self.write(repo, "src/settings.py", 'KEY = "%s"\n' % fake_secret(kind, i))
                git(repo, "add", "src/settings.py")
                policy = policy_module.from_dict(policy_module.default_policy_dict("default"), source_path="<test>")
                result = preflight.run_preflight(repo, policy=policy)
                self.assertIn("secret_content", {f.check for f in result.findings})
                self.assertEqual(preflight.verdict_for_preflight(result, policy), DENY)
                rendered = json.dumps(result.to_dict())
                self.assertNotIn(fake_secret(kind, i)[4:], rendered, "value must never be reported")

    def test_whitespace_report_never_echoes_the_line(self) -> None:
        # `git diff --check` fires on the trailing blanks and used to copy the
        # whole offending line (here: the credential) into the receipt.
        secret = fake_secret("github", 11)
        self.write(self.repo, "cfg.py", 'KEY = "%s"   \n' % secret)
        git(self.repo, "add", "cfg.py")
        policy = policy_module.from_dict(policy_module.default_policy_dict("default"), source_path="<test>")
        result = preflight.run_preflight(self.repo, policy=policy)
        self.assertIn("diff_check", {f.check for f in result.findings})
        self.assertNotIn(secret[4:], json.dumps(result.to_dict()))

    def test_noise_and_removed_secrets_are_not_flagged(self) -> None:
        secret = fake_secret("aws", 7)
        self.commit("cfg.py", 'KEY = "%s"\n' % secret)
        self.write(self.repo, "cfg.py", 'KEY = ""\nNOTE = "%s"\n' % ("x" * len(secret)))
        git(self.repo, "add", "cfg.py")
        policy = policy_module.from_dict(policy_module.default_policy_dict("default"), source_path="<test>")
        result = preflight.run_preflight(self.repo, policy=policy)
        self.assertNotIn("secret_content", {f.check for f in result.findings})

    def test_commit_with_staged_secret_is_denied(self) -> None:
        self.write(self.repo, "cfg.py", 'T = "%s"\n' % fake_secret("github", 3))
        git(self.repo, "add", "cfg.py")
        decision = self.decide("git commit -m wip")
        self.assertEqual(decision.verdict, DENY)
        self.assertEqual(decision.reason_code, "DENY_SECRET_CONTENT_IN_COMMIT")

    def test_commit_all_sees_unstaged_tracked_secret(self) -> None:
        self.commit("cfg.py", 'T = ""\n')
        self.write(self.repo, "cfg.py", 'T = "%s"\n' % fake_secret("aws", 4))
        self.assertEqual(self.decide("git commit -m wip").verdict, ALLOW)
        self.assertEqual(self.decide("git commit -am wip").verdict, DENY)

    def test_clean_commit_stays_allowed(self) -> None:
        self.write(self.repo, "app.py", "print('ok')\n")
        git(self.repo, "add", "app.py")
        self.assertEqual(self.decide("git commit -m ok").verdict, ALLOW)


class PushTargetTests(SimRegressionBase):
    """sim: push/second-refspec-main, push/delete-second-is-main."""

    def setUp(self) -> None:
        super().setUp()
        bare = os.path.join(self.base, "remote.git")
        git(self.repo, "remote", "add", "origin", bare)
        # Model the tracking state after a successful push without Git transport.
        git(self.repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        git(self.repo, "branch", "--set-upstream-to=origin/main", "main")
        git(self.repo, "switch", "-q", "-c", "feature")

    def test_push_targets_lists_every_destination(self) -> None:
        self.assertEqual(
            gitop.push_targets(("feature", "x:main", "+y:refs/heads/release/1", ":gone", "HEAD")),
            ["feature", "main", "release/1", "gone", "HEAD"],
        )

    def test_any_protected_refspec_needs_the_owner(self) -> None:
        self.assertEqual(self.decide("git push origin feature").verdict, ALLOW)
        self.assertEqual(self.decide("git push origin feature main").verdict, REQUIRE_OWNER)
        self.assertEqual(self.decide("git push origin feature HEAD:master").verdict, REQUIRE_OWNER)

    def test_deleting_any_protected_branch_is_denied(self) -> None:
        self.assertEqual(self.decide("git push origin --delete feature main").verdict, DENY)


class BranchResetTests(SimRegressionBase):
    """sim: branch/delete-second-unmerged, branch/checkout-B-*, branch/switch-C-*, branch/checkout-b-new."""

    def test_every_listed_branch_is_checked(self) -> None:
        git(self.repo, "branch", "merged")
        self.unmerged_branch("feature")
        self.assertEqual(self.decide("git branch -D merged").verdict, ALLOW)
        self.assertEqual(self.decide("git branch -D merged feature").verdict, REQUIRE_OWNER)

    def test_force_create_of_existing_branch_needs_the_owner(self) -> None:
        self.unmerged_branch("feature")
        for command in ("git checkout -B feature main", "git switch -C feature main", "git branch -f feature main"):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command).verdict, REQUIRE_OWNER)

    def test_force_create_without_loss_is_allowed(self) -> None:
        git(self.repo, "branch", "feature")
        self.assertEqual(self.decide("git checkout -B feature main").verdict, ALLOW)
        self.assertEqual(self.decide("git switch -C brand-new").verdict, ALLOW)

    def test_plain_branch_creation_is_allowed(self) -> None:
        self.assertEqual(self.decide("git checkout -b brand-new").verdict, ALLOW)


class ConflictTests(SimRegressionBase):
    """sim: merge/abort-discards-resolution, merge/checkout-theirs-dot."""

    def test_merge_abort_right_after_the_conflict_is_allowed(self) -> None:
        self.conflict()
        self.assertEqual(self.decide("git merge --abort").verdict, ALLOW)

    def test_merge_abort_after_hand_resolution_is_denied(self) -> None:
        self.conflict()
        self.write(self.repo, "app.txt", "resolved by hand\n")
        decision = self.decide("git merge --abort")
        self.assertEqual(decision.verdict, DENY)
        self.assertEqual(decision.reason_code, "DENY_WOULD_DESTROY_LOCAL_WORK")

    def test_merge_abort_with_an_unrelated_edit_is_denied(self) -> None:
        self.conflict()
        self.write(self.repo, "README.md", "edited during the merge\n")
        self.assertEqual(self.decide("git merge --abort").verdict, DENY)

    def test_side_selection_respects_hand_resolutions(self) -> None:
        self.conflict()
        self.assertEqual(self.decide("git checkout --theirs -- .").verdict, ALLOW)
        self.write(self.repo, "app.txt", "resolved by hand\n")
        self.assertEqual(self.decide("git checkout --theirs -- .").verdict, DENY)
        self.assertEqual(self.decide("git checkout --ours app.txt").verdict, DENY)


class WorktreeTests(SimRegressionBase):
    """sim: worktree/remove-force-dirty, worktree/remove-force-untracked."""

    def test_dirty_sibling_worktree_is_protected(self) -> None:
        git(self.repo, "worktree", "add", "-q", "../wt", "-b", "wt")
        wt = os.path.join(self.base, "wt")
        self.assertEqual(self.decide("git worktree remove ../wt").verdict, REQUIRE_OWNER)
        self.write(wt, "notes.txt", "only copy\n")
        decision = self.decide("git worktree remove --force ../wt")
        self.assertEqual(decision.verdict, DENY)
        self.assertEqual(decision.reason_code, "DENY_WOULD_DESTROY_LOCAL_WORK")


if __name__ == "__main__":
    unittest.main()
