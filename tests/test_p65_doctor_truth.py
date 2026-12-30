"""`doctor` and `version` must not claim more than they checked."""

from __future__ import annotations

import json
import pathlib
import unittest
from importlib import metadata
from unittest import mock

from safegit import cli
from tests.test_cli import CliHarness

GUARD = '"/usr/bin/python3" -P -m safegit hook claude'


class DoctorHookTests(CliHarness):
    def status(self, command: str) -> tuple[str, str]:
        settings = pathlib.Path(self.root) / ".claude" / "settings.json"
        settings.parent.mkdir(parents=True, exist_ok=True)
        hook = {"type": "command", "command": command}
        document = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [hook]}]}}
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
            "; exit $?",
            "; exit $LASTEXITCODE",
        ):
            with self.subTest(tail=tail):
                self.assertEqual(self.status(GUARD + tail)[0], "PASS")

    def test_text_in_front_of_the_guard_is_not_judged(self) -> None:
        self.assertEqual(self.status("cd /repo; " + GUARD)[0], "PASS")


class InstallSourceTests(CliHarness):
    def source(self, recorded: str | None, located: pathlib.Path | None = None) -> str:
        fake = mock.Mock()
        fake.locate_file.return_value = located or pathlib.Path(cli.__file__).parent
        fake.read_text.return_value = recorded
        with mock.patch.object(cli.metadata, "distribution", return_value=fake):
            return cli._install_source()

    def test_a_git_install_names_its_commit(self) -> None:
        origin = {"url": "https://example.invalid/x", "vcs_info": {"commit_id": "ab" * 20}}
        self.assertEqual(self.source(json.dumps(origin)), "commit abababababab")

    def test_other_installs_do_not_invent_a_commit(self) -> None:
        self.assertEqual(self.source(None), "package index")
        self.assertIn("commit unknown", self.source('{"url": "file:///x", "dir_info": {}}'))
        self.assertEqual(self.source('{"dir_info": {"editable": true}}'), "editable install")
        self.assertEqual(self.source("not json"), "unknown")
        self.assertEqual(self.source("[]"), "unknown")

    def test_metadata_of_another_copy_is_not_used(self) -> None:
        origin = json.dumps({"vcs_info": {"commit_id": "ab" * 20}})
        self.assertIn("source tree", self.source(origin, pathlib.Path(self.root)))

    def test_a_source_tree_without_metadata_is_named(self) -> None:
        with mock.patch.object(
            cli.metadata, "distribution", side_effect=metadata.PackageNotFoundError("safegit")
        ):
            self.assertIn("source tree", cli._install_source())

    def test_version_and_doctor_show_the_source(self) -> None:
        with mock.patch.object(cli, "_install_source", return_value="commit abababababab"):
            _, text, _ = self.run_cli(["version"])
            _, out, _ = self.run_cli(["doctor", "--cwd", self.root, "--json"])
        self.assertIn("commit abababababab", text)
        checks = {c["check"]: c["detail"] for c in json.loads(out)["checks"]}
        self.assertEqual(checks["install_source"], "commit abababababab")


if __name__ == "__main__":
    unittest.main()
