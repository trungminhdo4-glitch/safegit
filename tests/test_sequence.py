"""State changes inside one tool call (sim/scenarios-flows.mjs)."""

from __future__ import annotations

import os
import pathlib
import sys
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


if __name__ == "__main__":
    unittest.main()
