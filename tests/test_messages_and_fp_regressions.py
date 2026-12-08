"""Actionable block messages, false-positive regressions and reproducible builds.

The message tests pin two things at once: the verdict stays exactly as strict
as before, and the hint tells the agent what actually helps in that situation
(the old hints suggested 'git branch -d' or 'commit first', which cannot fix a
branch checked out elsewhere or the removal of the current worktree).
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from safegit import cli, engine, policy as policy_module  # noqa: E402
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER  # noqa: E402

GIT_ENV = {
    "GIT_AUTHOR_NAME": "SafeGit Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "SafeGit Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
}


def _git(repo: str, *args: str) -> None:
    env = dict(os.environ)
    env.update(GIT_ENV)
    proc = subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, encoding="utf-8",
        errors="replace", env=env, timeout=60, check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {args} failed: {proc.stdout}{proc.stderr}")


class _MultiWorktreeRepo(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self._tmp.name)
        self.root = root
        self.main_repo = str(root / "repo-main")
        self.sibling_wt = str(root / "repo-wt-sibling")
        self.locked_wt = str(root / "repo-wt-locked")
        os.makedirs(self.main_repo)
        _git(self.main_repo, "init", "-b", "main")
        (root / "repo-main" / "README.md").write_text("hello\n", encoding="utf-8")
        _git(self.main_repo, "add", "README.md")
        _git(self.main_repo, "commit", "-m", "init")
        _git(self.main_repo, "branch", "merged-unattached")
        _git(self.main_repo, "worktree", "add", "-b", "feat/sibling", self.sibling_wt, "main")
        _git(self.main_repo, "worktree", "add", "-b", "feat/locked", self.locked_wt, "main")
        _git(self.main_repo, "worktree", "lock", "--reason", "agent-busy", self.locked_wt)
        _git(self.main_repo, "switch", "-c", "feat/dev-main")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _eval(self, command: str, *, cwd: str | None = None, preset: str = "default"):
        pol = policy_module.from_dict(policy_module.default_policy_dict(preset), source_path="<test>")
        ctx = engine.EngineContext(cwd=cwd or self.main_repo, policy=pol)
        return engine.evaluate("Bash", {"command": command}, ctx=ctx)

    @staticmethod
    def _text(res: engine.Decision) -> str:
        return " | ".join(f.message for f in res.findings)


class ActionableMessageTests(_MultiWorktreeRepo):
    def test_branch_in_other_worktree_points_to_switch_not_branch_d(self) -> None:
        for cmd in ("git branch -D feat/sibling", "git branch -d feat/sibling"):
            with self.subTest(cmd=cmd):
                res = self._eval(cmd)
                self.assertEqual(res.verdict, DENY)
                text = self._text(res)
                self.assertIn("switch that worktree to another branch", text)
                self.assertIn("git worktree list", text)
                self.assertNotIn("use 'git branch -d'", text)

    def test_rename_of_branch_in_other_worktree_keeps_owner_gate_with_hint(self) -> None:
        res = self._eval("git branch -m feat/sibling feat/sibling-renamed")
        self.assertEqual(res.verdict, REQUIRE_OWNER)
        self.assertIn("switch that worktree to another branch", self._text(res))

    def test_removing_current_worktree_says_run_it_elsewhere(self) -> None:
        res = self._eval("git worktree remove %s" % self.main_repo)
        self.assertEqual(res.verdict, DENY)
        text = self._text(res)
        self.assertIn("run the removal from another worktree", text)
        self.assertNotIn("commit the worktree changes", text)

    def test_locked_worktree_explains_how_to_see_the_lock_reason(self) -> None:
        res = self._eval("git worktree remove %s" % self.locked_wt)
        self.assertEqual(res.verdict, DENY)
        text = self._text(res)
        self.assertIn("is locked", text)
        self.assertIn("git worktree list --porcelain", text)
        self.assertNotIn("commit the worktree changes", text)

    def test_clean_worktree_removal_stays_owner_gated_and_says_it_is_clean(self) -> None:
        res = self._eval("git worktree remove %s" % self.sibling_wt)
        self.assertEqual(res.verdict, REQUIRE_OWNER)
        text = self._text(res)
        self.assertIn("no uncommitted files", text)
        self.assertNotIn("commit the worktree changes", text)

    def test_dirty_worktree_removal_still_denied_with_count(self) -> None:
        (pathlib.Path(self.sibling_wt) / "wip.txt").write_text("x\n", encoding="utf-8")
        _git(self.sibling_wt, "add", "wip.txt")
        res = self._eval("git worktree remove %s" % self.sibling_wt)
        self.assertEqual(res.verdict, DENY)
        self.assertIn("1 uncommitted file(s)", self._text(res))

    def test_uninspectable_worktree_path_says_why(self) -> None:
        res = self._eval("git worktree remove %s" % (self.root / "not-a-worktree"))
        self.assertEqual(res.verdict, REQUIRE_OWNER)
        self.assertIn("could not inspect that worktree", self._text(res))
        self.assertIn("WORKTREE_DIRT_CHECK_UNAVAILABLE", res.limitations)

    def test_script_file_message_is_readable_and_keeps_the_code(self) -> None:
        res = self._eval("python build.py")
        # Unchanged trust boundary: a script file is never allowed by text analysis.
        self.assertEqual(res.verdict, REQUIRE_OWNER)
        text = self._text(res)
        self.assertIn("script file whose content SafeGit cannot inspect", text)
        self.assertIn("[INTERPRETER_WITHOUT_COMMAND_FLAG:python]", text)

    def test_computed_program_name_message(self) -> None:
        res = self._eval("$TOOL status")
        self.assertNotEqual(res.verdict, ALLOW)
        self.assertIn("computed at run time", self._text(res))


class CliUsageHintTests(unittest.TestCase):
    def test_positional_command_gets_a_copyable_hint(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["check", "git push --force"])
        # Same exit code as before the hint existed (argparse usage error = 2).
        self.assertEqual(code, cli.EXIT_ARGPARSE_USAGE)
        self.assertEqual(code, 2)
        self.assertIn('safegit check --command "git push --force"', err.getvalue())

    def test_positional_command_exit_does_not_depend_on_the_policy(self) -> None:
        # argparse rejected the call before any policy was read; keep that order.
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["check", "git push --force", "--policy", "does-not-exist.json"])
        self.assertEqual(code, 2)


class FalsePositiveRegressionTests(_MultiWorktreeRepo):
    """Everyday commands in a multi-worktree repo that must stay ALLOW."""

    BOTH = (
        ("main", "git stash list"),
        ("main", "git stash show"),
        ("main", "git switch merged-unattached"),
        ("main", "git branch -m merged-unattached renamed-unattached"),
        ("main", "git branch --merged"),
        ("main", "git rev-parse --show-toplevel"),
        ("main", "git worktree add ../wt-detached --detach HEAD"),
        ("sibling", "git status"),
        ("sibling", "git log --oneline -3"),
        ("sibling", "git diff"),
        ("sibling", "git stash list"),
        ("sibling", "git worktree list"),
        ("sibling", "git fetch"),
        ("sibling", "git branch"),
        ("sibling", "git switch -c feat/from-sibling"),
    )

    def _cwd(self, where: str) -> str:
        return self.main_repo if where == "main" else self.sibling_wt

    def test_everyday_commands_allowed_under_default_and_strict(self) -> None:
        cases = list(self.BOTH) + [
            ("main", "git -C %s status" % self.sibling_wt),
            ("main", "git -C %s log --oneline -3" % self.sibling_wt),
            ("main", "git worktree lock %s" % self.sibling_wt),
        ]
        for preset in ("default", "strict"):
            for where, cmd in cases:
                with self.subTest(preset=preset, where=where, cmd=cmd):
                    res = self._eval(cmd, cwd=self._cwd(where), preset=preset)
                    self.assertEqual(res.verdict, ALLOW, f"false positive: {self._text(res)}")

    def test_safe_delete_of_unattached_branch_allowed_by_default(self) -> None:
        res = self._eval("git branch -d merged-unattached")
        self.assertEqual(res.verdict, ALLOW, self._text(res))


class ReproducibleBuildTests(unittest.TestCase):
    def test_two_builds_produce_identical_artifacts(self) -> None:
        digests = []
        with tempfile.TemporaryDirectory() as tmp:
            for i in (1, 2):
                out = pathlib.Path(tmp) / f"out{i}"
                subprocess.run(
                    [sys.executable, str(REPO_ROOT / "tools" / "build_release.py"),
                     "--devkit", str(pathlib.Path(tmp) / f"devkit{i}"), "--out", str(out)],
                    check=True, capture_output=True, timeout=300,
                )
                digests.append({
                    p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in sorted(out.iterdir())
                    if p.suffix in (".whl", ".zip") or p.name == "SHA256SUMS"
                })
            self.assertEqual(digests[0], digests[1])
            wheel = next(p for p in (pathlib.Path(tmp) / "out1").iterdir() if p.suffix == ".whl")
            names = set(zipfile.ZipFile(wheel).namelist())
            for module in sorted((REPO_ROOT / "src" / "safegit").glob("*.py")):
                self.assertIn("safegit/" + module.name, names)


if __name__ == "__main__":
    unittest.main()
