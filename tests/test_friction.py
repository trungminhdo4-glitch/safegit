"""The friction report separates owner rules from what SafeGit could not judge."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from safegit import cli, friction


def entry(digest: str, verdict: str, *findings: tuple[str, str, str], minute: int = 0) -> dict[str, Any]:
    return {
        "action_digest": digest,
        "verdict": verdict,
        "created_at": "2026-11-30T10:%02d:00Z" % minute,
        "repository": {"available": True},
        "findings": [
            {"rule_id": rule, "verdict": found, "reason_code": reason}
            for rule, found, reason in findings
        ],
    }


POLICY = ("git.push.force", "DENY", "DENY_POLICY_RULE")
PARSE = ("command.parse", "UNKNOWN", "UNKNOWN_COMMAND_NOT_FULLY_PARSED")


class FrictionTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-friction-")
        self.addCleanup(tmp.cleanup)
        self.path = pathlib.Path(tmp.name) / "audit.jsonl"
        records = [
            entry("a", "ALLOW", ("git.non_destructive", "ALLOW", "ALLOW_POLICY")),
            entry("b", "DENY", POLICY, minute=1),
            entry("b", "DENY", POLICY, minute=5),
            entry("b", "DENY", POLICY, minute=40),
            entry("c", "REQUIRE_OWNER", PARSE, minute=2),
            entry("d", "DENY", POLICY, PARSE, minute=3),
        ] + [entry("probe", "DENY", POLICY)] * friction.HEALTH_CHECK_REPEATS
        self.path.write_text("\n".join(map(json.dumps, records)) + "\nnot json\n", encoding="utf-8")

    def test_classes_retries_and_health_checks(self) -> None:
        report = friction.analyse(self.path)
        self.assertEqual(report.health_check_entries, friction.HEALTH_CHECK_REPEATS)
        self.assertEqual((report.blocked, report.blocked_distinct), (5, 3))
        self.assertEqual(report.classes, {"policy": 3, "unjudged": 1, "mixed": 1})
        self.assertEqual(report.repeated_denials, 1)

    def test_cli(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["audit", "--friction", "--json", "--path", str(self.path)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["blocked"], 5)

    def test_missing_log(self) -> None:
        self.assertEqual(friction.analyse(self.path.with_name("none.jsonl")).entries, 0)


if __name__ == "__main__":
    unittest.main()
