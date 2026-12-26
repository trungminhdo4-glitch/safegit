"""Abbreviated long options mean what git makes of them.

git accepts every unique prefix of a long option.  ``commit --ame`` was judged
as a plain commit, and in ``clean -fd --excl --dry-run`` the exclude pattern was
read as a dry run although git deletes the files.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from safegit import gitop, sequence, shellparse  # noqa: E402


def invocation(command: str) -> gitop.GitInvocation:
    return gitop.resolve_invocations(shellparse.parse(command))[0]


def rules(command: str) -> list[str]:
    return [op.rule_id for op in gitop.classify_all(invocation(command))]


class LongAbbreviationTests(unittest.TestCase):
    def test_abbreviation_is_classified_like_the_full_option(self) -> None:
        for short, full in (
            ("git commit --ame -m x", "git commit --amend -m x"),
            ("git merge --abor", "git merge --abort"),
            ("git pull --reb", "git pull --rebase"),
            ("git pull --reb=merges", "git pull --rebase=merges"),
            ("git rebase --cont", "git rebase --continue"),
            ("git config --edi", "git config --edit"),
            ("git config --unset-a user.name", "git config --unset-all user.name"),
            ("git config --remove-s user", "git config --remove-section user"),
            ("git clean -fd --excl --dry-run", "git clean -fd --exclude --dry-run"),
            ("git push -f --push-opt --dry-run origin x", "git push -f -o --dry-run origin x"),
            ("git push --tag --force origin", "git push --tags --force origin"),
            ("git restore --staged --work x", "git restore --staged --worktree x"),
            ("git reset --har", "git reset --hard"),
            ("git clean --forc -d", "git clean --force -d"),
            ("git push --mirr origin", "git push --mirror origin"),
            ("git branch --del --forc x", "git branch --delete --force x"),
            ("git checkout --forc", "git checkout --force"),
            ("git switch --force-c x main", "git switch --force-create x main"),
            ("git worktree add --forc -B x ../wt", "git worktree add --force -B x ../wt"),
            ("git fetch --forc . main:x", "git fetch --force . main:x"),
        ):
            with self.subTest(command=short):
                self.assertEqual(rules(short), rules(full))

    def test_ambiguous_abbreviation_takes_the_dangerous_reading(self) -> None:
        self.assertIn(gitop.RULE_PUSH_FORCE, rules("git push --forc origin x"))
        self.assertIn(gitop.RULE_BRANCH_DELETE_FORCE, rules("git branch --del --fo x"))
        self.assertIn(gitop.RULE_CONFIG_WRITE, rules("git config --uns user.name"))
        self.assertIn(gitop.RULE_PUSH_DELETE, rules("git push --d origin x"))

    def test_abbreviation_never_makes_a_dry_run_of_a_real_run(self) -> None:
        for command in (
            "git clean -fd -n --no-dry",
            "git rm -f -n --no-dry x",
            "git mv -f -n --no-dry a b",
            "git push -f -n --no-dry origin x",
        ):
            with self.subTest(command=command):
                self.assertIn(gitop.RULE_OTHER, rules(command))

    def test_values_and_paths_are_left_alone(self) -> None:
        for command in (
            "git commit -m --ame",
            "git commit --message --ame",
            "git commit -- --ame",
            "git commit --amend -m x",
            "git merge --no-ff topic",
            "git log --al",
        ):
            with self.subTest(command=command):
                self.assertEqual(
                    list(invocation(command).tokens), command.split()[1:]
                )

    def test_commit_content_sees_the_full_option(self) -> None:
        content = sequence.commit_content(invocation("git commit --patc -m x").tokens)
        self.assertTrue(content.tracked)


if __name__ == "__main__":
    unittest.main()
