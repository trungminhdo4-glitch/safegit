"""`doctor` and `version` must not claim more than they checked."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import time
import unittest
from importlib import metadata
from unittest import mock

from safegit import cli
from tests.test_cli import CliHarness

GUARD = '"%s" -P -m safegit hook claude' % sys.executable.replace("\\", "/")


class DoctorHookTests(CliHarness):
    def status(
        self, command: str, matcher: object = "Bash", top: dict | None = None, **extra: object
    ) -> tuple[str, str]:
        settings = pathlib.Path(self.root) / ".claude" / "settings.json"
        settings.parent.mkdir(parents=True, exist_ok=True)
        hook = {"type": "command", "command": command, **extra}
        document = {"hooks": {"PreToolUse": [{"matcher": matcher, "hooks": [hook]}]}, **(top or {})}
        settings.write_text(json.dumps(document), encoding="utf-8")
        _, out, _ = self.run_cli(["doctor", "--cwd", self.root, "--json"])
        checks = {c["check"]: c for c in json.loads(out)["checks"]}
        return checks["claude_hook"]["status"], checks["claude_hook"]["detail"]

    def test_a_hook_that_hides_its_exit_code_is_reported(self) -> None:
        for tail in (
            " || true",
            "||true",
            "; true",
            " | cat",
            " &",
            "\ntrue",
            " --policy '/a b/p.json' || exit 0",
            " 2>&1 || true",
            "; exit 0",
            " || exit 0",
            " || exit 1",
            " || exit 2; true",
            " > >(cat)",
        ):
            with self.subTest(tail=tail):
                status, detail = self.status(GUARD + tail)
                self.assertEqual(status, "WARN")
                self.assertIn("exit code", detail)

    def test_a_hook_that_keeps_its_exit_code_passes(self) -> None:
        for tail in (
            "",
            " --policy /p.json",
            ' --policy "/a;b|c/p.json"',
            " 2>&1",
            " 2>/dev/null",
            " && true",
            ' --policy "C:\\a;b\\p.json"',
            " || exit 2",
            " 2>&1 || exit 2",
            "; exit $LASTEXITCODE",
        ):
            with self.subTest(tail=tail):
                self.assertEqual(self.status(GUARD + tail)[0], "PASS")

    def test_a_status_that_powershell_does_not_have_passes_only_without_it(self) -> None:
        expected = "WARN" if os.name == "nt" else "PASS"
        self.assertEqual(self.status(GUARD + "; exit $?")[0], expected)

    def test_a_command_that_only_mentions_the_guard_is_reported(self) -> None:
        for command in (
            "echo safegit hook claude",
            "true # safegit hook claude",
            "true # python -m safegit hook claude",
            "echo 'python -m safegit hook claude'",
            "echo -m safegit hook claude",
            "echo " + GUARD,
            ": " + GUARD,
            "# " + GUARD,
            "! " + GUARD,
            "true || " + GUARD,
            "exit 0; " + GUARD,
            "trap 'exit 0' EXIT; " + GUARD,
            "echo $(%s)" % GUARD,
            "echo `%s`" % GUARD,
            "x=$(%s) true" % GUARD,
            "cat <(%s)" % GUARD,
            "bash -c '%s' || echo 'x'" % GUARD,
            "bash -c '%s'; echo 'x'" % GUARD,
            "python\n-m safegit hook claude",
            "python -V -m safegit hook claude",
            "python -c 0 -m safegit hook claude",
            "python -h -m safegit hook claude",
            "PYTHON=/x/python -m safegit hook claude",
            "EXEC " + GUARD,
        ):
            with self.subTest(command=command):
                status, detail = self.status(command)
                self.assertEqual(status, "WARN")
                self.assertIn("cannot confirm", detail)

    def test_usual_ways_to_start_the_guard_pass(self) -> None:
        for command in (
            "cd /repo; " + GUARD,
            "cd /repo && " + GUARD,
            "& " + GUARD,
            "exec " + GUARD,
            "env PYTHONUTF8=1 " + GUARD,
            "PYTHONUTF8='1' " + GUARD,
            "python3 -m safegit hook claude",
            "uv run python -m safegit hook claude",
            "py -3 -m safegit hook claude",
            "python -X utf8 -I -m safegit hook claude",
            "safegit hook claude",
            "safegit.exe hook claude",
            "$HOME/.local/bin/safegit hook claude",
            '"$HOME/my tools/safegit" hook claude',
        ):
            with self.subTest(command=command):
                with mock.patch.object(cli, "_program_is_missing", return_value=False):
                    self.assertEqual(self.status(command), ("PASS", mock.ANY))

    def test_a_missing_python_is_reported(self) -> None:
        gone = (pathlib.Path(self.root) / "gone" / "python").as_posix()
        status, detail = self.status('"%s" -m safegit hook claude' % gone)
        self.assertEqual(status, "WARN")
        self.assertIn("does not exist", detail)

    def test_a_program_that_cannot_be_found_is_reported(self) -> None:
        for command in (
            "python3.99 -m safegit hook claude",
            "nowhere/safegit hook claude",
            "$CLAUDE_PROJECT_DIR/nowhere/python -m safegit hook claude",
        ):
            with self.subTest(command=command):
                status, detail = self.status(command)
                self.assertEqual(status, "WARN")
                self.assertIn("does not exist", detail)
        status, detail = self.status("C:/\x1b[31m/python -m safegit hook claude")
        self.assertNotIn("\x1b", detail)

    def test_a_call_that_only_prints_help_is_reported(self) -> None:
        for option in ("-h", "--help", '"--help"', "--he"):
            self.assertEqual(self.status(GUARD + " " + option)[0], "WARN")

    @unittest.skipUnless(os.name == "nt", "Windows paths")
    def test_a_backslash_path_to_the_script_is_reported(self) -> None:
        script = pathlib.Path(self.root) / "safegit.exe"
        script.write_bytes(b"")
        status, detail = self.status("%s hook claude" % script)
        self.assertEqual(status, "WARN")
        self.assertIn("backslash", detail)
        self.assertEqual(self.status('"%s" hook claude' % script)[0], "PASS")

    def test_settings_that_keep_the_hook_from_blocking_are_reported(self) -> None:
        for extra in ({"async": True}, {"if": "Bash(git push *)"}, {"type": "prompt"}):
            with self.subTest(extra=extra):
                self.assertEqual(self.status(GUARD, **extra)[0], "WARN")
        self.assertEqual(self.status(GUARD, **{"async": False})[0], "PASS")
        local = pathlib.Path(self.root) / ".claude" / "settings.local.json"
        local.write_text('{"disableAllHooks": true}', encoding="utf-8")
        self.assertEqual(self.status(GUARD)[0], "WARN")
        local.write_text("[" * 100000, encoding="utf-8")
        self.assertEqual(self.status(GUARD)[0], "PASS")
        local.with_name("settings.json").write_text("[" * 100000, encoding="utf-8")
        self.assertEqual(self.run_cli(["doctor", "--cwd", self.root, "--json"])[0], 0)

    def test_following_the_advice_repairs_the_hook(self) -> None:
        for command in (GUARD + " || true", "echo safegit hook claude"):
            with self.subTest(command=command):
                self.assertIn("remove this hook", self.status(command)[1])
                (pathlib.Path(self.root) / ".claude" / "settings.json").write_text("{}")
                self.test_an_installed_hook_passes()

    def test_a_matcher_without_bash_is_reported(self) -> None:
        for matcher in ("Write", "Write|Edit", "Bas", "(", "bash"):
            with self.subTest(matcher=matcher):
                self.assertEqual(self.status(GUARD, matcher)[0], "WARN")
        for matcher in (None, "", "*", ".*", "Bash|Write", cli.CLAUDE_HOOK_MATCHER):
            with self.subTest(matcher=matcher):
                self.assertEqual(self.status(GUARD, matcher)[0], "PASS")

    def test_disabled_hooks_and_a_short_timeout_are_reported(self) -> None:
        self.assertEqual(self.status(GUARD, top={"disableAllHooks": True})[0], "WARN")
        self.assertEqual(self.status(GUARD, top={"disableAllHooks": False})[0], "PASS")
        self.assertEqual(self.status(GUARD, timeout=1)[0], "WARN")
        self.assertEqual(self.status(GUARD, timeout=15)[0], "PASS")

    def test_a_long_command_is_judged_quickly(self) -> None:
        for part in (" 1>1", ">11", " a=b", ' "x"', " cd x;", " \\"):
            started = time.monotonic()
            for command in (GUARD + part * 400 + " `", part * 400 + " " + GUARD):
                cli._claude_hook_problem("Bash", {"command": command})
            self.assertLess(time.monotonic() - started, 2, part)

    def test_an_installed_hook_passes(self) -> None:
        self.run_cli(["install", "claude", "--dir", self.root, "--write"])
        _, out, _ = self.run_cli(["doctor", "--cwd", self.root, "--json"])
        checks = {c["check"]: c for c in json.loads(out)["checks"]}
        self.assertEqual(checks["claude_hook"]["status"], "PASS", checks["claude_hook"])


class InstallSourceTests(CliHarness):
    def source(self, recorded: str | None, located: pathlib.Path | None = None) -> str:
        fake = mock.Mock()
        fake.locate_file.return_value = located or pathlib.Path(cli.__file__).parent
        fake.read_text.return_value = recorded
        with mock.patch.object(metadata, "distribution", return_value=fake):
            return cli._install_source()

    def test_a_git_install_names_its_commit(self) -> None:
        origin = {"url": "https://example.invalid/x", "vcs_info": {"commit_id": "ab" * 20}}
        self.assertEqual(self.source(json.dumps(origin)), "commit abababababab")

    def test_other_installs_do_not_invent_a_source(self) -> None:
        self.assertEqual(self.source(None), "commit not recorded")
        self.assertEqual(self.source('{"dir_info": {}}'), "commit not recorded")
        archive = '{"url": "https://example.invalid/x.whl", "archive_info": {}}'
        self.assertEqual(self.source(archive), "archive, commit not recorded")
        for commit in ("not a commit", "abcdef0\nPASS", "ABCDEF0", ""):
            origin = json.dumps({"vcs_info": {"commit_id": commit}})
            self.assertEqual(self.source(origin), "commit not recorded")
        for broken in ("not json", "[]", "[" * 100000):
            self.assertEqual(self.source(broken), "unknown")

    def test_an_editable_install_is_named_without_a_mocked_location(self) -> None:
        """Its metadata sits in site-packages while the code runs from the project folder."""
        here = pathlib.Path(cli.__file__).resolve().parents[2]
        elsewhere = pathlib.Path(self.root) / "site-packages" / "safegit"
        origin = {"url": here.as_uri(), "dir_info": {"editable": True}}
        self.assertEqual(self.source(json.dumps(origin), elsewhere), "editable install")
        origin["url"] = pathlib.Path(self.root).as_uri()
        self.assertEqual(self.source(json.dumps(origin), elsewhere), "source tree")

    def test_metadata_of_another_copy_is_not_used(self) -> None:
        origin = json.dumps({"vcs_info": {"commit_id": "ab" * 20}})
        self.assertIn("source tree", self.source(origin, pathlib.Path(self.root)))

    def test_a_source_tree_without_metadata_is_named(self) -> None:
        with mock.patch.object(
            metadata, "distribution", side_effect=metadata.PackageNotFoundError("safegit")
        ):
            self.assertEqual(cli._install_source(), "source tree")
            _, text, _ = self.run_cli(["version", "--json"])
            self.assertEqual(json.loads(text)["source"], "source tree")
            self.assertIn(str(pathlib.Path(cli.__file__).parent), cli._install_source(True))

    def test_version_and_doctor_show_the_source(self) -> None:
        with mock.patch.object(cli, "_install_source", return_value="commit abababababab"):
            _, text, _ = self.run_cli(["version"])
            _, out, _ = self.run_cli(["doctor", "--cwd", self.root, "--json"])
        self.assertIn("commit abababababab", text)
        checks = {c["check"]: c["detail"] for c in json.loads(out)["checks"]}
        self.assertEqual(checks["install_source"], "commit abababababab")


class StartTimeTests(unittest.TestCase):
    def test_the_hook_does_not_load_what_only_doctor_needs(self) -> None:
        """They took about 150 ms of every single command."""
        code = "import sys, safegit.cli; print([m for m in sys.argv[1:] if m in sys.modules])"
        source = str(pathlib.Path(cli.__file__).resolve().parents[1])
        loaded = subprocess.run(
            [sys.executable, "-c", code, "importlib.metadata", "urllib.request"],
            env={**os.environ, "PYTHONPATH": source},
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertEqual(loaded.strip(), "[]")


class PowerShellTests(CliHarness):
    def code(self, command: str, tool: str = "PowerShell") -> int:
        event = {
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": {"command": command},
            "cwd": self.root,
        }
        return self.run_cli(["hook", "claude"], stdin=json.dumps(event))[0]

    def test_typographic_quotes_do_not_hide_an_option(self) -> None:
        for command in (
            "git clean \u201c-fd\u201d",
            "git clean \u201e-fd\u201c",
            "git clean \u2018-fd\u2019",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.code(command), 2)
        self.assertEqual(self.code("echo \u201cgit clean -fd\u201d"), 0)
        # Bash treats them as ordinary characters.
        self.assertEqual(self.code('echo "\u201cgit clean -fd\u201d"', "Bash"), 0)

    def test_the_powershell_profile_is_guarded_against_writing(self) -> None:
        for command in (
            "Add-Content $PROFILE 'x'",
            "'x' >> $profile",
            "Set-Content $PROFILE.CurrentUserAllHosts x",
            "Add-Content ~/Documents/PowerShell/Microsoft.PowerShell_profile.ps1 x",
            "Set-Content C:/Users/x/Documents/WindowsPowerShell/profile.ps1 x",
            'Set-Content -Force -Value x -Path "$PROFILE"',
            "Add-Content ${PROFILE} x",
            "Add-Content $global:PROFILE x",
            "echo x | Out-File -Append $PROFILE",
            "Copy-Item a.ps1 $PROFILE -Force",
            "Move-Item $PROFILE old.ps1",
            "echo x > $PROFILE",
            "if ($true) { Set-Content $PROFILE x }",
            "Set-Content -Confirm:$false $PROFILE x",
            "Set-Content -Force:$true $PROFILE x",
            "Set-Content -Path:$PROFILE x",
            "Set-Content -Pat $PROFILE x",
            "Set-Content -Value x -Fo $PROFILE",
            "Copy-Item -Path evil.ps1 $PROFILE",
            "Copy-Item evil.ps1 -Dest $PROFILE",
            "Copy-Item evil.ps1 -Destination:$PROFILE",
            "Copy-Item a.ps1, b.ps1 $PROFILE",
            "Set-Content $PROFILE, a.txt x",
            "Set-Content a.txt,$PROFILE x",
            "Remove-Item a.txt, $PROFILE",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.code(command), 2)
        for command in (
            "Get-Content $PROFILE",
            "Test-Path $PROFILE",
            "Add-Content $file x",
            'powershell -c "git status"',
            'powershell -c "echo a > b.txt"',
            "$profiles = 1; Set-Content a.txt 1",
            "Set-Content a.txt $profileName",
            "Set-Content scripts/load-profile.ps1 x",
            "Set-Content -Path a.txt -Value $PROFILE",
            "Copy-Item $PROFILE ./backup.ps1",
            "Copy-Item -Path $PROFILE ./backup.ps1",
            "Copy-Item -Destination ./backup.ps1 $PROFILE",
            "Copy-Item a.ps1, $PROFILE ./backup",
            "Set-Content -Path a.txt $PROFILE",
            "Set-Content a.txt -Value:$PROFILE",
            "Get-Content $PROFILE > copy.txt",
            "./profile.ps1",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.code(command), 0)
        for command in (
            "cargo build --profile $PROFILE",
            "aws s3 ls --profile $PROFILE",
            "echo $PROFILE_NAME > a.txt",
            'cp app "dist/$PROFILE/app"',
            'mkdir -p "target/$PROFILE"',
            "touch tests/user_profile.ps1",
            "echo 'Edit $PROFILE by hand' >> README.md",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.code(command, "Bash"), 0)


if __name__ == "__main__":
    unittest.main()
