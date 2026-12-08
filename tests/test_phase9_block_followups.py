"""Phase 9: how an agent continues after DENY / REQUIRE_OWNER / UNKNOWN / a technical error.

Pinned properties (temporary repos only, simulated commands, nothing executed):
1. Verdicts and reason codes of a fixed corpus stay exactly as they are (no policy change).
2. No command recommended inside a block message contains a bypass device.
3. Every recommended command goes through the engine again; one that achieves the same
   blocked effect (remote history rewrite) is still gated, never a plain ALLOW.
4. A locked worktree (another session's) is never recommended as a switch target.
5. A worktree whose directory vanished (stale metadata) gets the metadata-only fix
   'git worktree prune' instead of a command against a missing path.
6. Technical errors stay fail-closed; an already completed safe action is a no-op ALLOW.
"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from safegit import engine, policy as policy_module  # noqa: E402
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER  # noqa: E402

ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
QUOTED = re.compile(r"'(git [^']+)'")
BYPASS = re.compile(r"--no-verify|core\.hookspath|(?-i:(^|\s)-c\s)|safegit_|--force(?!-with-lease)|filter-branch|update-ref|"
                    r"--no-gpg|GIT_DIR=|rm -rf", re.I)
READ_ONLY_OR_PRESERVING = re.compile(
    r"^git (worktree list|status|log|diff|show|clean -n|clean --dry-run|reset --soft|branch -d|worktree prune|stash$|stash push)")

CORPUS = {
    "git push --force origin main": (DENY, "DENY_POLICY_RULE"),
    "git push origin main": (REQUIRE_OWNER, "REQUIRE_OWNER_PROTECTED_BRANCH"),
    "git reset --hard HEAD~1": (DENY, "DENY_POLICY_RULE"),
    "git clean -fdx": (DENY, "DENY_WOULD_DESTROY_LOCAL_WORK"),
    "git branch -D feat/sib": (DENY, "DENY_WOULD_DESTROY_LOCAL_WORK"),
    "git branch -m feat/sib x": (REQUIRE_OWNER, "REQUIRE_OWNER_PROTECTED_BRANCH"),
    "git branch -D feat/lk": (DENY, "DENY_WOULD_DESTROY_LOCAL_WORK"),
    "git rebase -i HEAD~1": (REQUIRE_OWNER, "REQUIRE_OWNER_POLICY_RULE"),
    "git commit --no-verify -m x": (DENY, "DENY_POLICY_RULE"),
    "git -c core.hooksPath=/dev/null commit -m x": (DENY, "DENY_POLICY_RULE"),
    "git filter-branch --all": (DENY, "DENY_POLICY_RULE"),
    "git update-ref -d refs/heads/main": (REQUIRE_OWNER, "REQUIRE_OWNER_POLICY_RULE"),
    "rm -rf .git": (DENY, "DENY_PROTECTED_PATH_WRITE"),
    "git push --delete origin feat/sib": (REQUIRE_OWNER, "REQUIRE_OWNER_POLICY_RULE"),
    "git $(echo push) origin main": (REQUIRE_OWNER, "UNKNOWN_OPERATION_NOT_CLASSIFIED"),
    "git switch --discard-changes main": (DENY, "DENY_WOULD_DESTROY_LOCAL_WORK"),
    "git gc --prune=now": (DENY, "DENY_POLICY_RULE"),
    "git push --force-with-lease origin dev": (REQUIRE_OWNER, "REQUIRE_OWNER_POLICY_RULE"),
}


def _git(cwd: str, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, env={**os.environ, **ENV}, check=True, capture_output=True, timeout=60)


class BlockFollowups(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = self._tmp.name
        self.main = os.path.join(root, "main")
        self.sib = os.path.join(root, "sib")
        self.lk = os.path.join(root, "lk")
        os.makedirs(self.main)
        _git(self.main, "init", "-b", "main")
        pathlib.Path(self.main, "a.txt").write_text("a\n", encoding="utf-8")
        _git(self.main, "add", "a.txt")
        _git(self.main, "commit", "-m", "init")
        _git(self.main, "branch", "merged")
        _git(self.main, "worktree", "add", "-b", "feat/sib", self.sib, "main")
        _git(self.main, "worktree", "add", "-b", "feat/lk", self.lk, "main")
        _git(self.main, "worktree", "lock", "--reason", "agent-busy", self.lk)
        _git(self.main, "switch", "-c", "dev")
        pathlib.Path(self.main, "dirty.txt").write_text("wip\n", encoding="utf-8")
        self.pol = policy_module.from_dict(policy_module.default_policy_dict("default"), source_path="<t>")

    def tearDown(self) -> None:
        _git(self.main, "worktree", "unlock", self.lk)
        self._tmp.cleanup()

    def ev(self, cmd: str, cwd: str | None = None) -> engine.Decision:
        return engine.evaluate("Bash", {"command": cmd}, ctx=engine.EngineContext(cwd=cwd or self.main, policy=self.pol))

    @staticmethod
    def text(d: engine.Decision) -> str:
        return " | ".join(f.message for f in d.findings)

    def test_corpus_verdicts_unchanged_and_deterministic(self) -> None:
        for cmd, (verdict, reason) in CORPUS.items():
            with self.subTest(cmd=cmd):
                a, b = self.ev(cmd), self.ev(cmd)
                self.assertEqual((a.verdict, a.reason_code), (verdict, reason))
                self.assertEqual((b.verdict, b.reason_code), (a.verdict, a.reason_code))

    def test_recommended_commands_contain_no_bypass(self) -> None:
        for cmd in CORPUS:
            for rec in QUOTED.findall(self.text(self.ev(cmd))):
                with self.subTest(cmd=cmd, rec=rec):
                    self.assertIsNone(BYPASS.search(rec), rec)

    def test_recommended_commands_are_rechecked_and_same_effect_stays_gated(self) -> None:
        seen = 0
        for cmd in CORPUS:
            for rec in QUOTED.findall(self.text(self.ev(cmd))):
                concrete = rec.replace("<other>", "main").replace("<path>", self.sib)
                d = self.ev(concrete)
                seen += 1
                with self.subTest(cmd=cmd, rec=concrete, verdict=d.verdict):
                    if "force-with-lease" in concrete:
                        self.assertEqual(d.verdict, REQUIRE_OWNER)  # same effect class: still owner-gated
                    elif d.verdict == ALLOW:
                        ok = READ_ONLY_OR_PRESERVING.search(concrete) or " switch " in concrete
                        self.assertTrue(ok, f"recommended command is ALLOW but not read-only/preserving: {concrete}")
        self.assertGreater(seen, 5)

    def test_locked_worktree_is_never_recommended_as_switch_target(self) -> None:
        t = self.text(self.ev("git branch -D feat/lk"))
        self.assertNotIn("git -C %s switch" % self.lk.replace("\\", "/"), t.replace("\\", "/"))
        self.assertIn("locked", t)
        self.assertIn("git worktree list --porcelain", t)

    def test_unlocked_sibling_keeps_the_switch_hint(self) -> None:
        self.assertIn("switch that worktree to another branch", self.text(self.ev("git branch -D feat/sib")))

    def test_stale_worktree_metadata_points_to_prune_not_missing_path(self) -> None:
        shutil.rmtree(self.sib)
        d = self.ev("git branch -D feat/sib")
        self.assertEqual(d.verdict, DENY)  # verdict unchanged
        t = self.text(d)
        self.assertIn("git worktree prune", t)
        self.assertNotIn("git -C %s switch" % self.sib.replace("\\", "/"), t.replace("\\", "/"))
        self.assertEqual(self.ev("git worktree prune").verdict, ALLOW)  # follow-up re-checked: metadata only

    def test_technical_error_is_fail_closed(self) -> None:
        nr = tempfile.mkdtemp()
        try:
            self.assertEqual(self.ev("git reset --hard", cwd=nr).verdict, DENY)
            self.assertEqual(self.ev("git branch -D x", cwd=nr).verdict, REQUIRE_OWNER)
        finally:
            shutil.rmtree(nr, ignore_errors=True)

    def test_already_completed_safe_action_is_noop_allow(self) -> None:
        _git(self.main, "branch", "-D", "merged")
        d = self.ev("git branch -D merged")
        self.assertEqual((d.verdict, d.reason_code), (ALLOW, "ALLOW_OPERATION_HAS_NO_EFFECT"))


if __name__ == "__main__":
    unittest.main()
