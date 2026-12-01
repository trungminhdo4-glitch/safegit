"""Policy inspection must be side-effect free; it never grants a capability."""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from safegit import cli, policy as policy_module


class CheckSimulationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="safegit-simulation-")
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.audit = self.root / "audit.jsonl"
        self.store = self.root / "approvals.json"
        self.policy = self.root / "explicit-policy.json"
        document = policy_module.default_policy_dict("default")
        document["audit"]["path"] = str(self.audit)
        self.policy.write_text(json.dumps(document), encoding="utf-8")

    def check(self, *options, command="git status"):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = cli.main([
                "check", "--command", command, "--cwd", str(self.root),
                "--policy", str(self.policy), "--approval-store", str(self.store),
                *options,
            ])
        return code, stdout.getvalue()

    def test_simulation_does_not_create_audit_or_approval_store(self):
        code, output = self.check("--simulate", "--json")
        payload = json.loads(output)
        self.assertEqual(code, 0)
        self.assertEqual(payload["verdict"], "ALLOW")
        self.assertTrue(payload["simulation"])
        self.assertEqual(payload["authorization"], "NOT_GRANTED")
        self.assertFalse(self.audit.exists())
        self.assertFalse(self.store.exists())

    def test_simulation_never_looks_up_or_consumes_approval(self):
        # Owner-gated operation in a neutral directory, no genuine approval is minted.
        self.store.write_bytes(b"sentinel bytes: must not read or alter")
        self.audit.write_bytes(b"existing audit\n")
        before = self.store.read_bytes(), self.audit.read_bytes()
        with mock.patch.object(cli.engine, "_try_approval", side_effect=AssertionError("approval lookup")):
            code, output = self.check("--simulate", "--json", command="git commit --amend -m x")
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(output)["verdict"], "REQUIRE_OWNER")
        self.assertEqual(before, (self.store.read_bytes(), self.audit.read_bytes()))

    def test_dangerous_command_remains_denied(self):
        code, output = self.check("--simulate", "--json", command="git push --force origin main")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output)["verdict"], "DENY")

    def test_text_mode_identifies_non_authoritative_simulation(self):
        code, output = self.check("--simulate")
        self.assertEqual(code, 0)
        self.assertIn("no execution authorized", output)

    def test_regular_check_keeps_existing_audit_behavior(self):
        code, output = self.check("--json")
        self.assertEqual(code, 0)
        self.assertNotIn("simulation", json.loads(output))
        self.assertTrue(self.audit.exists())

    def test_simulation_flag_is_not_available_to_hook(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            cli.build_parser().parse_args(["hook", "generic", "--simulate"])
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
