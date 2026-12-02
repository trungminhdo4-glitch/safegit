"""State changes inside one tool call (sim/scenarios-flows.mjs)."""

from __future__ import annotations

import os
import pathlib
import shutil
import stat
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from test_gitsim_regressions import SimRegressionBase, git  # noqa: E402 (adds src/ to sys.path)

from safegit import secretscan, sequence  # noqa: E402
from safegit.verdicts import ALLOW, DENY, REQUIRE_OWNER  # noqa: E402

TOKEN = "gh" + "p_" + "A1b2C3d4E5" * 4


class CommitContentParsing(unittest.TestCase):
    def test_content_sources(self) -> None:
        cases = {
            "commit -m wip": sequence.CommitContent(),
            "commit -am wip": sequence.CommitContent(tracked=True),
            "commit -qam wip": sequence.CommitContent(tracked=True),
            "commit -m wip a.txt": sequence.CommitContent(index=False, paths=("a.txt",)),
            "commit -mwip a.txt": sequence.CommitContent(index=False, paths=("a.txt",)),
            "commit -m wip -- a.txt": sequence.CommitContent(index=False, paths=("a.txt",)),
            "commit -i a.txt -m wip": sequence.CommitContent(paths=("a.txt",)),
            "commit --message wip --all": sequence.CommitContent(tracked=True),
            "commit --author me -m a": sequence.CommitContent(),
            "commit -Skey -m a": sequence.CommitContent(),
        }
        for command, expected in cases.items():
            with self.subTest(command=command):
                self.assertEqual(sequence.commit_content(command.split()), expected)

    def test_created_branch(self) -> None:
        cases = {
            "switch -c x": "x",
            "switch -qc x main": "x",
            "switch --create=x": "x",
            "checkout -bx": "x",
            "checkout -B x main": "x",
            "checkout main": "",
            "switch main": "",
        }
        for command, expected in cases.items():
            with self.subTest(command=command):
                self.assertEqual(sequence.created_branch(command.split()), expected)


class DiffReaderTests(unittest.TestCase):
    def scan(self, *added: str) -> dict[str, list[str]]:
        body = "".join("+%s\n" % line for line in added)
        return secretscan.scan_added_lines(
            "--- a/f\n+++ b/f\n@@ -0,0 +1,%d @@\n%s" % (len(added), body)
        )

    def test_content_that_looks_like_a_header(self) -> None:
        self.assertEqual(self.scan("++ " + TOKEN), {"f": ["github_token"]})
        self.assertEqual(self.scan("++ /dev/null", TOKEN), {"f": ["github_token"]})

    def test_removed_lines_are_not_reported(self) -> None:
        diff = "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-%s\n+clean\n" % TOKEN
        self.assertEqual(secretscan.scan_added_lines(diff), {})

    def test_next_file_after_a_hunk(self) -> None:
        one = "--- a/%s\n+++ b/%s\n@@ -0,0 +1 @@\n+%s\n"
        diff = one % ("a", "a", "clean") + one % ("b", "b", TOKEN)
        self.assertEqual(secretscan.scan_added_lines(diff), {"b": ["github_token"]})


class SequenceTests(SimRegressionBase):
    def test_add_and_commit_in_one_call(self) -> None:
        self.write(self.repo, "settings.py", TOKEN + "\n")
        for command in (
            "git add -A && git commit -m wip",
            "git add settings.py && git commit -m wip",
            "git add . ; git commit -m wip",
            "git add -f settings.py && git commit -m wip",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command).verdict, DENY)

    def test_commit_with_pathspec_takes_worktree_content(self) -> None:
        self.write(self.repo, "README.md", TOKEN + "\n")
        for command in (
            "git commit -m wip README.md",
            "git commit -m wip -- README.md",
            "git commit -i README.md -m wip",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command).verdict, DENY)

    def test_unrelated_secret_does_not_block(self) -> None:
        self.write(self.repo, "settings.py", TOKEN + "\n")
        self.write(self.repo, "new.py", "x = 1\n")
        self.assertEqual(self.decide("git add new.py && git commit -m wip").verdict, ALLOW)

    def test_add_in_subdirectory_is_relative_to_it(self) -> None:
        self.write(self.repo, "sub/conf.py", TOKEN + "\n")
        sub = os.path.join(self.repo, "sub")
        self.assertEqual(self.decide("git add . && git commit -m x", cwd=sub).verdict, DENY)
        self.write(self.repo, "other/ok.py", "x = 1\n")
        other = os.path.join(self.repo, "other")
        self.assertEqual(self.decide("git add . && git commit -m x", cwd=other).verdict, ALLOW)

    def test_first_commit_of_a_repository(self) -> None:
        fresh = os.path.join(self.base, "fresh")
        os.makedirs(fresh)
        git(fresh, "init", "-q", "-b", "main")
        self.write(fresh, "a.py", TOKEN + "\n")
        self.assertEqual(self.decide("git add -A && git commit -m x", cwd=fresh).verdict, DENY)

    def test_gitattributes_cannot_hide_content(self) -> None:
        self.write(self.repo, ".gitattributes", "*.py -diff\n")
        self.write(self.repo, "a.py", TOKEN + "\n")
        git(self.repo, "add", "-A")
        self.assertEqual(self.decide("git commit -m x").verdict, DENY)

    def test_value_across_a_piece_boundary(self) -> None:
        padding = "x" * (secretscan._LINE_PIECE - 12) + " "
        self.write(self.repo, "min.js", padding + TOKEN + "\n")
        git(self.repo, "add", "-A")
        self.assertEqual(self.decide("git commit -m x").verdict, DENY)

    def test_incomplete_scan_needs_the_owner(self) -> None:
        self.write(self.repo, "a.txt", "line\n" * 1000)
        git(self.repo, "add", "-A")
        with mock.patch.object(secretscan, "MAX_SCAN_BYTES", 500):
            decision = self.decide("git commit -m x")
        self.assertEqual(decision.verdict, REQUIRE_OWNER)
        self.assertEqual(decision.reason_code, "REQUIRE_OWNER_SECRET_SCAN_INCOMPLETE")

    def test_switch_then_push(self) -> None:
        git(self.repo, "switch", "-q", "-c", "feature")
        for command in (
            "git switch main && git push",
            "git checkout main && git push origin HEAD",
            "git switch - && git push",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command).verdict, REQUIRE_OWNER)
        self.assertEqual(self.decide("git switch main && git push origin feature").verdict, ALLOW)

    def test_leaving_the_branch_then_deleting_it(self) -> None:
        self.unmerged_branch("feature")
        git(self.repo, "branch", "merged")
        git(self.repo, "switch", "-q", "feature")
        self.assertEqual(self.decide("git switch main && git branch -D feature").verdict, REQUIRE_OWNER)
        self.assertEqual(self.decide("git switch main && git branch -D merged").verdict, ALLOW)

    def test_stash_then_drop(self) -> None:
        self.write(self.repo, "README.md", "edit\n")
        self.assertNotEqual(self.decide("git stash && git stash drop").verdict, ALLOW)
        self.assertEqual(self.decide("git stash && git stash pop").verdict, ALLOW)

    def test_pop_then_discard(self) -> None:
        self.write(self.repo, "README.md", "edit\n")
        git(self.repo, "stash", "-q")
        self.assertNotEqual(
            self.decide("git stash pop && git checkout -- README.md").verdict, ALLOW
        )

    def test_values_never_reach_the_decision(self) -> None:
        self.write(self.repo, "settings.py", TOKEN + "\n")
        decision = self.decide("git add -A && git commit -m wip")
        self.assertNotIn(TOKEN, str(decision.to_dict()))


class ReviewFindings(SimRegressionBase):
    """Independent review of the first version: a prediction must never loosen."""

    def test_failed_switch_does_not_open_a_protected_push(self) -> None:
        git(self.repo, "branch", "feature")
        for command in (
            "git switch feature; git push",
            "git checkout -b feature; git push",
            "git switch nope; git push origin HEAD",
            "git switch nope || git push",
            "git stash branch nb ; git push",
            "git checkout HEAD && git push",
            "git checkout README.md && git push",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command).verdict, REQUIRE_OWNER)

    def test_failed_switch_does_not_open_a_branch_delete(self) -> None:
        self.unmerged_branch("feature")
        for command in (
            "git switch feature; git branch -D feature",
            "git checkout -b backup feature && git branch -D feature"
            " && git checkout main && git branch -D backup",
            "git branch -d -f feature",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command).verdict, REQUIRE_OWNER)

    def test_tag_with_the_branch_name_does_not_hide_commits(self) -> None:
        self.unmerged_branch("feature")
        git(self.repo, "tag", "feature", "main")
        self.assertEqual(self.decide("git branch -D feature").verdict, REQUIRE_OWNER)

    def test_rename_and_wildcard_reach_a_protected_branch(self) -> None:
        git(self.repo, "switch", "-q", "-c", "feature")
        for command in (
            "git branch -M main && git push",
            "git checkout main -- && git push",
            "git push origin 'refs/heads/*'",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decide(command).verdict, REQUIRE_OWNER)

    def test_pathspec_that_matches_nothing_yet(self) -> None:
        self.write(self.repo, "sub/s.py", TOKEN + "\n")
        # The directory change is followed, so the file is found and read.
        self.assertEqual(
            self.decide("cd sub && git add s.py && git commit -m x").verdict, DENY
        )
        self.assertEqual(
            self.decide("git add {s,q}.py && git commit -m x").verdict, REQUIRE_OWNER
        )

    def test_pathspec_for_a_generated_file_stays_free_in_a_clean_tree(self) -> None:
        command = "touch generated.py && git add generated.py && git commit -m x"
        self.assertEqual(self.decide(command).verdict, ALLOW)

    def test_content_from_the_command_text_or_the_stash(self) -> None:
        self.assertEqual(
            self.decide("echo %s > n.py && git add n.py && git commit -m x" % TOKEN).verdict, DENY
        )
        self.write(self.repo, "README.md", TOKEN + "\n")
        git(self.repo, "stash", "-q")
        self.assertEqual(self.decide("git stash pop && git commit -am x").verdict, DENY)

    def test_utf16_content(self) -> None:
        target = os.path.join(self.repo, "a.txt")
        with open(target, "wb") as handle:
            handle.write((TOKEN + "\n").encode("utf-16"))
        self.assertEqual(self.decide("git add -A && git commit -m x").verdict, DENY)
        git(self.repo, "add", "-A")
        self.assertEqual(self.decide("git commit -m x").verdict, DENY)

    def test_unstaging_again_is_not_a_hard_deny(self) -> None:
        self.write(self.repo, "secret.py", TOKEN + "\n")
        self.assertEqual(
            self.decide("git add -A && git reset secret.py && git commit -m x").verdict,
            REQUIRE_OWNER,
        )

    def test_merge_abort_sees_the_target_repository_and_the_index(self) -> None:
        self.conflict()
        self.write(self.repo, "app.txt", "resolved by hand\n")
        os.makedirs(os.path.join(self.repo, "sub"))
        sub = os.path.join(self.repo, "sub")
        self.assertEqual(self.decide("git merge --abort", cwd=sub).verdict, DENY)
        other = self.make_repo("other")
        self.assertEqual(self.decide("git -C ../repo merge --abort", cwd=other).verdict, DENY)
        git(self.repo, "add", "app.txt")
        self.assertEqual(self.decide("git merge --abort").verdict, REQUIRE_OWNER)

    def test_scan_deadline_holds_when_a_filter_hangs(self) -> None:
        self.write(self.repo, "slow.py", "import sys, time\ntime.sleep(8)\nsys.stdout.write(sys.stdin.read())\n")
        self.write(self.repo, ".gitattributes", "*.dat filter=slow\n")
        self.write(self.repo, "a.dat", "1\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "x")
        git(self.repo, "config", "filter.slow.clean", '"%s" slow.py' % sys.executable.replace("\\", "/"))
        self.write(self.repo, "a.dat", "22\n")
        with mock.patch.object(secretscan, "MAX_SCAN_SECONDS", 1.0):
            started = time.monotonic()
            found, limitations = secretscan.scan_commit(
                self.repo, sequence.CommitContent(index=False, tracked=True)
            )
        self.assertLess(time.monotonic() - started, 4.0)
        self.assertEqual(limitations, [secretscan.SCAN_TRUNCATED])
        self.assertEqual(found, {})
        # The orphaned filter keeps the repository open until it exits. A fixed
        # sleep raced it on slow Windows runners (WinError 32 in cleanup), so the
        # cleanup waits until the tree is actually removable.
        self.addCleanup(_remove_when_released, self.base, 60.0)


def _remove_when_released(path: str, timeout: float) -> None:
    """Remove ``path``, retrying while another process still holds files in it."""
    def _clear_readonly(func, target, _exc_info):  # git marks objects read-only on Windows
        os.chmod(target, stat.S_IWRITE)
        func(target)

    deadline = time.monotonic() + timeout
    while True:
        try:
            shutil.rmtree(path, onerror=_clear_readonly)
            return
        except FileNotFoundError:
            return
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)


if __name__ == "__main__":
    unittest.main()
