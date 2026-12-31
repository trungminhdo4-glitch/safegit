"""Findings from using the published 0.1.0 wheel as an outside user.

Every command here was sent to the released hook first; each fix has counter
checks so that a removed false alarm does not let a dangerous command through.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from safegit import cli, engine, policy as policy_module  # noqa: E402
from safegit.verdicts import ALLOW  # noqa: E402
from test_cli import CliHarness  # noqa: E402
from test_regression_bypasses import git  # noqa: E402

RESET = "git " + "reset --" + "hard"


class CommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-p64-")
        cls.addClassCleanup(tmp.cleanup)
        cls.repo = os.path.join(tmp.name, "repo")
        os.makedirs(cls.repo)
        git(cls.repo, "init", "-b", "main")
        git(cls.repo, "config", "user.email", "test@example.invalid")
        git(cls.repo, "config", "user.name", "SafeGit Test")
        tracked = pathlib.Path(cls.repo, "a.txt")
        tracked.write_text("a\n", encoding="utf-8")
        git(cls.repo, "add", "-A")
        git(cls.repo, "commit", "-m", "initial")
        git(cls.repo, "branch", "merged")
        git(cls.repo, "checkout", "-b", "feature")
        git(cls.repo, "commit", "--allow-empty", "-m", "only here")
        git(cls.repo, "checkout", "main")
        tracked.write_text("edited\n", encoding="utf-8")
        pathlib.Path(cls.repo, "new.txt").write_text("new\n", encoding="utf-8")

    def verdict(self, command: str, tool: str = "Bash") -> str:
        ctx = engine.EngineContext(
            cwd=self.repo,
            policy=policy_module.from_dict(
                policy_module.default_policy_dict("default"), source_path="<test>"
            ),
            approval_store=os.path.join(self.repo, "..", "approvals.json"),
            timeout=15.0,
        )
        decision = engine.evaluate(tool, {"command": command}, ctx=ctx, non_interactive=True)
        return decision.verdict

    def assert_blocked(self, *commands: str, tool: str = "Bash") -> None:
        for command in commands:
            with self.subTest(command=command):
                self.assertNotEqual(self.verdict(command, tool), ALLOW)

    def assert_allowed(self, *commands: str, tool: str = "Bash") -> None:
        for command in commands:
            with self.subTest(command=command):
                self.assertEqual(self.verdict(command, tool), ALLOW)

    def test_env_split_string_is_unwrapped(self) -> None:
        self.assert_blocked(
            "env -S '%s'" % RESET,
            "env -S'%s'" % RESET,
            "env --split-string='%s'" % RESET,
            "env --split-string '%s'" % RESET,
            "env -vS '%s'" % RESET,
            "env -i -S 'A=1 %s'" % RESET,
            '/usr/bin/env -S "%s"' % RESET,
            "env -S 'git reset' --hard",
            "env -u FOO -S 'git clean -fd'",
            "sudo env -S '%s'" % RESET,
        )
        self.assert_allowed(
            "env -S 'git status'",
            "env -S 'git commit' -m 'a; %s'" % RESET,
            "env -i git status",
            "env FOO=1 npm test",
            "env -u S git status",
            "env",
        )

    def test_wsl_runs_a_command(self) -> None:
        self.assert_blocked(
            "wsl %s" % RESET,
            "wsl.exe -- %s" % RESET,
            "wsl -d Ubuntu git clean -fd",
            "wsl -e git clean -fd",
            "wsl bash -c '%s'" % RESET,
            "wsl -d Ubuntu -u root -- git push --force",
            "wsl --cd /mnt/c/x %s" % RESET,
            "wsl '%s'" % RESET,
            "wsl <<'E'\n%s\nE" % RESET,
        )
        self.assert_blocked("wsl %s" % RESET, "wsl -- %s" % RESET, "$r = wsl %s" % RESET, tool="PowerShell")
        self.assert_allowed(
            "wsl git status",
            "wsl git commit -m 'a; %s'" % RESET,
            "wsl ls",
            "wsl -l -v",
            "wsl --shutdown",
            "wsl",
        )

    def test_su_and_script_command_option(self) -> None:
        self.assert_blocked(
            "su -c '%s'" % RESET,
            "su bob -c '%s'" % RESET,
            "su --command='%s'" % RESET,
            "script -c '%s' /dev/null" % RESET,
            "script -qc '%s' /dev/null" % RESET,
        )
        self.assert_allowed("su -c 'git status'", "script -qc 'git status' /dev/null")

    def test_clean_with_the_force_requirement_switched_off(self) -> None:
        self.assert_blocked(
            "git -c clean.requireForce=false clean -d",
            "git -c clean.requireforce=0 clean",
            "git -cclean.requireForce=off clean -d",
            "git -c clean.requireForce=no clean -xd",
            "git -c clean.requireForce= clean -d",
            "git --config-env=clean.requireForce=NO clean -d",
            "GIT_CONFIG_PARAMETERS=\"'clean.requireForce=false'\" git clean -d",
        )
        self.assert_allowed(
            "git clean -d",
            "git -c clean.requireForce=true clean -d",
            "git -c clean.requireForce clean -d",
            "git -c clean.requireForce=false clean -nd",
            "git -c clean.requireForce=false status",
        )

    def test_xargs_supplies_arguments_that_are_not_in_the_text(self) -> None:
        self.assert_blocked(
            "echo reset --hard | xargs git",
            "cat args | xargs git -C .",
            "echo --hard | xargs git reset",
            "echo --hard | xargs -I{} git reset {}",
            "git diff --name-only | xargs git checkout HEAD --",
            "echo clear | xargs git stash",
            "echo '-D feature' | xargs git branch",
            "echo -fd | xargs git clean",
            "echo --force | xargs git push origin work",
            "echo refs/heads/feature | xargs git symbolic-ref HEAD",
            "echo x | xargs env git reset",
            "ls | xargs -0 sudo git clean",
            "echo HEAD | xargs sudo %s" % RESET,
            "echo HEAD | xargs -n1 timeout 5 %s" % RESET,
        )
        self.assert_allowed(
            "git ls-files | xargs git log -1 --",
            "git ls-files -m | xargs git diff --stat --",
            "git ls-files '*.txt' | xargs git add",
            "echo a.txt | xargs git blame",
            "git branch --merged | xargs git branch -d",
            "git diff --cached --name-only | xargs git reset --",
            "git diff --name-only | xargs git restore --staged",
            "git ls-files | xargs wc -l",
            "git ls-files | xargs env LANG=C git diff --",
        )

    def test_one_word_that_the_shell_expands_is_not_one_name(self) -> None:
        self.assert_blocked(
            "git symbolic-ref {HEAD,refs/heads/main}",
            "git symbolic-ref *",
            "git symbolic-ref H?AD",
            "git symbolic-ref $ARGS",
        )

    def test_xargs_options_with_an_optional_value_do_not_hide_the_command(self) -> None:
        self.assert_blocked(
            "echo x | xargs --replace %s" % RESET,
            "echo x | xargs --max-lines %s" % RESET,
            "echo x | xargs --eof %s" % RESET,
            "echo x | xargs --replace=F git checkout HEAD F",
        )

    def test_xargs_can_turn_these_into_something_else(self) -> None:
        self.assert_blocked(
            "echo '-d v1.0' | xargs git tag",
            "echo --amend | xargs git commit -m x",
            "echo 'core.hooksPath /dev/null' | xargs git config",
            "echo 'remove origin' | xargs git remote",
            "echo 'expire --expire=now --all' | xargs git reflog",
            "echo --prune=now | xargs git gc",
        )
        self.assert_allowed(
            "git remote | xargs -n1 git remote show",
            "git remote | xargs -n1 git fetch",
            "echo HEAD | xargs git reflog show",
        )

    def test_nested_wrappers_beyond_the_limit_are_not_allowed(self) -> None:
        self.assert_blocked("wsl wsl wsl wsl wsl wsl %s" % RESET)

    def test_hook_switches_reach_the_commands_that_inherit_them(self) -> None:
        self.assert_blocked(
            "HUSKY=0 bash -c 'git commit -m x'",
            "HUSKY=0 env -S 'git commit -m x'",
            "HUSKY=0 bash -c \"sh -c 'git commit -m x'\"",
            "export HUSKY=0; git commit -m x",
            "export HUSKY=0 && git commit -m x",
            "GIT_DIR=/other/.git sh -c 'git add a.txt'",
        )
        self.assert_blocked(
            "$env:HUSKY='0'; git commit -m x",
            "$env:HUSKY = 0; git commit -m x",
            tool="PowerShell",
        )
        self.assert_allowed(
            "FOO=0 bash -c 'git commit -m x'",
            "HUSKY=1 bash -c 'git commit -m x'",
            "export HUSKY=1; git commit -m x",
            "export GIT_PAGER=cat; git log -1",
            "HUSKY=0 bash -c 'npm test'",
            "HUSKY=0 npm test; git commit -m x",
        )

    def test_xargs_without_a_command_does_not_hang(self) -> None:
        code = (
            "from safegit import shellparse\n"
            "for text in ('ls | xargs', 'ls | xargs -n1'):\n"
            "    shellparse.parse(text)\n"
        )
        env = dict(os.environ, PYTHONPATH=str(pathlib.Path(__file__).resolve().parents[1] / "src"))
        result = subprocess.run([sys.executable, "-c", code], env=env, timeout=30, check=False)
        self.assertEqual(result.returncode, 0)
        self.assert_allowed("ls | xargs", "ls | xargs -n1")

    def test_push_prune_deletes_remote_branches(self) -> None:
        self.assert_blocked(
            "git push --prune origin",
            "git push --prune origin 'refs/heads/*:refs/heads/*'",
        )
        self.assert_allowed("git push --prune --dry-run origin", "git fetch --prune")

    def test_listing_options_are_known(self) -> None:
        self.assert_allowed(
            "git branch --show-current",
            "git branch --no-color",
            "git branch --ignore-case --list 'f*'",
            "git branch --abbrev=8 -v",
            "git branch --no-column",
            "git branch -a --no-contains HEAD",
            "git tag --no-merged main",
            "git tag --no-contains HEAD",
            "git tag --column",
            "git worktree add --no-checkout ../w3 merged",
            "git worktree add --guess-remote ../w4",
            "git switch --no-track merged",
            "git checkout --progress merged",
        )
        self.assert_allowed("$b = git branch --show-current; Write-Host $b", tool="PowerShell")
        self.assert_blocked(
            "git branch --show-current -D feature",
            "git branch --show-current --delete --force feature",
            "git branch --show-current --force feature main",
            "git branch --no-color -D feature",
            "git branch --show-current; git branch -D feature",
            "git branch -D $(git branch --show-current)",
            "git branch --ignore-case -M merged feature",
            "git tag --column -d v1",
            "git worktree add --no-checkout -B feature ../w main",
            "git switch --no-track --discard-changes merged",
            "git switch --no-track -C feature",
            "git checkout --progress -f merged",
            "git checkout --progress -- a.txt",
            "git branch --invented-option",
        )

    def test_reading_a_symbolic_ref(self) -> None:
        self.assert_allowed(
            "git symbolic-ref HEAD",
            "git symbolic-ref --short HEAD",
            "git symbolic-ref -q --short refs/remotes/origin/HEAD",
        )
        self.assert_blocked(
            "git symbolic-ref HEAD refs/heads/feature",
            "git symbolic-ref -m why HEAD refs/heads/feature",
            "git symbolic-ref -d refs/remotes/origin/HEAD",
            "git symbolic-ref --delete HEAD",
            "git symbolic-ref --d HEAD",
            "git symbolic-ref HEAD $TARGET",
        )


class InstallerTests(CliHarness):
    def install(self) -> pathlib.Path:
        code, _, err = self.run_cli(["install", "claude", "--dir", self.root, "--write"])
        self.assertEqual(code, 0, err)
        return pathlib.Path(self.root) / ".claude" / "settings.json"

    def hooks(self, settings: pathlib.Path) -> list[dict[str, object]]:
        document = json.loads(settings.read_text(encoding="utf-8"))
        return [hook for entry in document["hooks"]["PreToolUse"] for hook in entry["hooks"]]

    def write_hooks(self, *hooks: dict[str, object]) -> pathlib.Path:
        settings = pathlib.Path(self.root) / ".claude" / "settings.json"
        settings.parent.mkdir(parents=True, exist_ok=True)
        document = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": list(hooks)}]}}
        settings.write_text(json.dumps(document), encoding="utf-8")
        return settings

    def doctor(self) -> str:
        _, out, _ = self.run_cli(["doctor", "--cwd", self.root, "--json"])
        return {c["check"]: c["status"] for c in json.loads(out)["checks"]}["claude_hook"]

    def test_reinstall_repairs_a_moved_interpreter_and_keeps_the_pinned_policy(self) -> None:
        settings = self.write_hooks(
            {
                "type": "command",
                "command": '"/old place/python" -P -m safegit hook claude --policy /my/policy.json',
                "timeout": 30,
            }
        )
        self.install()
        (hook,) = self.hooks(settings)
        self.assertEqual(
            hook["command"],
            cli._hook_command_prefix() + " hook claude --policy /my/policy.json",
        )
        self.assertEqual(hook["timeout"], 30)
        # Without it a hook that cannot start does not block the call.
        self.assertEqual(hook["onFailure"], "block")

    def test_a_foreign_hook_with_safegit_in_its_path_is_not_the_guard(self) -> None:
        foreign = {"type": "command", "command": "python /src/safegit-notes/lint.py"}
        settings = self.write_hooks(foreign)
        self.assertEqual(self.doctor(), "WARN")
        self.install()
        hooks = self.hooks(settings)
        self.assertEqual(hooks[0], foreign)
        self.assertEqual(len(hooks), 2)
        self.assertIn("-m safegit hook claude", str(hooks[1]["command"]))
        self.assertEqual(self.doctor(), "PASS")

    def test_reinstall_keeps_a_command_that_does_more_than_start_the_guard(self) -> None:
        command = "FOO=1 /my/python -P -m safegit hook claude --profile strict"
        settings = self.write_hooks({"type": "command", "command": command})
        self.install()
        (hook,) = self.hooks(settings)
        self.assertEqual(hook["command"], command)

    def test_a_hand_written_entry_point_hook_is_left_alone(self) -> None:
        mine = {"type": "command", "command": "safegit hook claude --profile strict"}
        settings = self.write_hooks(mine)
        self.install()
        (hook,) = self.hooks(settings)
        self.assertEqual(hook["command"], mine["command"])
        for missing, expected in ((False, "PASS"), (True, "WARN")):
            with mock.patch.object(cli, "_program_is_missing", return_value=missing):
                self.assertEqual(self.doctor(), expected)


if __name__ == "__main__":
    unittest.main()
