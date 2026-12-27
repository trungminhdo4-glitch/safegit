"""Adversarial regression tests for P62 hardening fixes.

Covers three real bypasses verified against git:
1. Multiple ``git -C`` global options (and ``-C ""``) are cumulative in git,
   not last-wins: ``git -C ../dirty -C . checkout -f main`` previously probed
   the clean current repo and returned ALLOW while git wiped ``../dirty``.
2. ``git fetch --stdin`` (and unambiguous prefixes) reads arbitrary refspecs
   from stdin and can force-overwrite local branches, but was ALLOWed as
   read-only.
3. Negated safety flags (``--dry-run --no-dry-run``, ``--cached --no-cached``)
   cancelled the safe flag in git, downgrading DENY rules to REQUIRE_OWNER.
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


class MultiCFlagTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-multic-")
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

        # Clean repository on a non-protected branch, no stashes, no unmerged branches.
        self.clean = RepoFixture(os.path.join(self.root, "clean"))
        os.makedirs(self.clean.path)
        git(self.clean.path, "init", "-b", "feature")
        git(self.clean.path, "config", "user.email", "test@example.invalid")
        git(self.clean.path, "config", "user.name", "SafeGit Test")
        self.clean.write("app.py", "clean\n")
        self.clean.commit_all("initial clean")

        # Dirty repository on protected branch `main` with modified file,
        # subdir edit, unmerged branch, and stash entry.
        self.dirty = RepoFixture(os.path.join(self.root, "dirty"))
        os.makedirs(self.dirty.path)
        git(self.dirty.path, "init", "-b", "main")
        git(self.dirty.path, "config", "user.email", "test@example.invalid")
        git(self.dirty.path, "config", "user.name", "SafeGit Test")
        self.dirty.write("app.py", "v1\n")
        self.dirty.write("sub/sub.txt", "sub v1\n")
        self.dirty.commit_all("initial dirty")

        # Create an unmerged branch in dirty/.
        git(self.dirty.path, "checkout", "-b", "unmerged")
        self.dirty.write("work.txt", "precious\n")
        self.dirty.commit_all("unmerged work")
        git(self.dirty.path, "checkout", "main")

        # Create a stash entry in dirty/.
        self.dirty.write("app.py", "stashed change\n")
        git(self.dirty.path, "stash", "push", "-m", "saved")

        # Leave uncommitted edits in dirty/ and dirty/sub/.
        self.dirty.write("app.py", "uncommitted dirty edit\n")
        self.dirty.write("sub/sub.txt", "uncommitted sub edit\n")

        # Repository with a staged secret.
        self.secret_repo = RepoFixture(os.path.join(self.root, "secret_repo"))
        os.makedirs(self.secret_repo.path)
        git(self.secret_repo.path, "init", "-b", "feature")
        git(self.secret_repo.path, "config", "user.email", "test@example.invalid")
        git(self.secret_repo.path, "config", "user.name", "SafeGit Test")
        self.secret_repo.write("readme.txt", "ok\n")
        self.secret_repo.commit_all("initial")
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        self.secret_repo.write("cfg.py", f'KEY = "{fake_aws}"\n')
        git(self.secret_repo.path, "add", "cfg.py")

    def decide(self, command: str, cwd: str | None = None) -> engine.Decision:
        policy = policy_module.from_dict(
            policy_module.default_policy_dict("default"), source_path="<test>"
        )
        run_cwd = cwd or self.clean.path
        ctx = engine.EngineContext(cwd=run_cwd, policy=policy, timeout=15.0)
        return engine.evaluate(
            "Bash",
            {"command": command, "cwd": run_cwd},
            ctx=ctx,
            non_interactive=False,
        )

    def test_cumulative_c_flags_cannot_mask_dirty_target_repo(self) -> None:
        for command in (
            "git -C ../dirty -C . checkout -f main",
            'git -C ../dirty -C "" checkout -f main',
            "git -C../dirty -C. checkout -- app.py",
            "git -C ../dirty -C . restore app.py",
            "git -C ../dirty -C sub checkout -- sub.txt",
            "git -C ../dirty -C . stash drop",
        ):
            with self.subTest(command=command):
                decision = self.decide(command)
                self.assertEqual(decision.verdict, DENY, decision.to_dict())

    def test_cumulative_c_flags_preserve_branch_and_push_checks(self) -> None:
        for command in (
            "git -C ../dirty -C . branch -D unmerged",
            'git -C ../dirty -C "" branch -D unmerged',
            "git -C ../dirty -C . push origin",
        ):
            with self.subTest(command=command):
                decision = self.decide(command)
                self.assertEqual(decision.verdict, REQUIRE_OWNER, decision.to_dict())

    def test_cumulative_c_flags_still_scan_staged_secrets(self) -> None:
        decision = self.decide('git -C ../secret_repo -C . commit -m "leak"')
        self.assertEqual(decision.verdict, DENY, decision.to_dict())

    def test_later_absolute_c_overrides_earlier_relative_c(self) -> None:
        cmd = f'git -C ../dirty -C "{self.clean.path}" checkout -f feature'
        decision = self.decide(cmd)
        self.assertEqual(decision.verdict, ALLOW, decision.to_dict())

    def test_earlier_dynamic_c_stays_marked_dynamic(self) -> None:
        parsed = shellparse.parse("git -C $DIR -C . status")
        invocations = gitop.resolve_invocations(parsed)
        self.assertEqual(len(invocations), 1)
        self.assertTrue(invocations[0].cwd_is_dynamic)


class FetchStdinTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-fetch-stdin-")
        self.addCleanup(tmp.cleanup)
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        os.makedirs(self.repo.path)
        git(self.repo.path, "init", "-b", "main")
        git(self.repo.path, "config", "user.email", "test@example.invalid")
        git(self.repo.path, "config", "user.name", "SafeGit Test")
        self.repo.write("a.txt", "a\n")
        self.repo.commit_all("initial")
        git(self.repo.path, "checkout", "-b", "feature")
        self.repo.write("f.txt", "f\n")
        self.repo.commit_all("unmerged")
        git(self.repo.path, "checkout", "main")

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

    def test_fetch_stdin_requires_owner_in_default_and_deny_in_strict(self) -> None:
        for command in (
            "git fetch --stdin .",
            "git fetch . --stdin",
            "git fetch --stdi .",
            "git fetch --st origin",
            "git fetch --stdin --force .",
            "git fetch --dry-run --no-dry-run --stdin .",
            "git fetch --no-stdin --stdin .",
            "git fetch --no-st --stdin origin",
            "git fetch --no-stdin --stdi .",
            "git fetch --stdin --refmap --no-stdin origin",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command, "default").verdict, REQUIRE_OWNER)
                self.assertEqual(self.decide(command, "strict").verdict, DENY)

    def test_fetch_stdin_dry_run_and_negated_stdin_behave_accurately(self) -> None:
        self.assertEqual(self.decide("git fetch --dry-run --stdin .").verdict, ALLOW)
        self.assertEqual(self.decide("git fetch --stdin --no-stdin origin").verdict, ALLOW)
        self.assertEqual(self.decide("git fetch --stdin --no-stdin .").verdict, ALLOW)
        # Even when --stdin is negated, explicit forced refspecs are still judged.
        self.assertEqual(
            self.decide("git fetch --stdin --no-stdin . +main:feature").verdict,
            REQUIRE_OWNER,
        )


class NegatedSafetyFlagTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-negated-")
        self.addCleanup(tmp.cleanup)
        self.repo = RepoFixture(os.path.join(tmp.name, "repo"))
        os.makedirs(self.repo.path)
        git(self.repo.path, "init", "-b", "main")
        git(self.repo.path, "config", "user.email", "test@example.invalid")
        git(self.repo.path, "config", "user.name", "SafeGit Test")
        self.repo.write("app.py", "v1\n")
        self.repo.write("other.txt", "other\n")
        self.repo.commit_all("initial")
        self.repo.write("app.py", "dirty uncommitted\n")
        self.repo.write("untracked.tmp", "temp\n")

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

    def test_negated_dry_run_and_cached_stay_denied(self) -> None:
        for command in (
            "git clean -n --no-dry-run -f",
            "git clean --dry-run --no-dry-run -fd",
            "git push --dry-run --no-dry-run --force origin main",
            "git push -n --no-dry-run --force origin feature",
            "git mv -n --no-dry-run -f other.txt app.py",
            "git rm -n --no-dry-run -f app.py",
            "git rm --cached --no-cached -f app.py",
        ):
            with self.subTest(command=command):
                decision = self.decide(command)
                self.assertEqual(decision.verdict, DENY, decision.to_dict())

    def test_genuine_dry_run_and_cached_stay_allowed(self) -> None:
        for command in (
            "git clean -n -d",
            "git push --dry-run --force origin main",
            "git mv -n -f other.txt app.py",
            "git rm -n -f app.py",
            "git rm --cached app.py",
            "git rm -n -- --no-dry-run",
        ):
            with self.subTest(command=command):
                decision = self.decide(command)
                self.assertEqual(decision.verdict, ALLOW, decision.to_dict())

    def test_empty_quoted_option_value_cannot_swallow_next_flag(self) -> None:
        # Previously shellparse.tokenize_marked dropped empty quoted tokens
        # ("" / ''), causing option-value flags (-e, -m, -o, -C) to consume
        # the following flag (--no-verify, -fd, --force, checkout) as their value.
        for command in (
            'git clean -e "" -fd',
            "git clean -e '' -fd",
            'git commit -m "" --no-verify',
            "git commit -m '' --no-verify",
            'git push -o "" --force origin main',
            'git -C "" reset --hard',
        ):
            with self.subTest(command=command):
                decision = self.decide(command)
                self.assertEqual(decision.verdict, DENY, decision.to_dict())


if __name__ == "__main__":
    unittest.main()
