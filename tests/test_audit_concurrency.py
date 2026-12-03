"""The audit log keeps every record when agents write to it at the same time.

Several agents (Claude, Codex, OpenCode, Hermes) run SafeGit hooks against the
same repository in parallel and therefore append to the same audit file.  A
lost or torn line is lost evidence.  Retention must also actually apply: the
log is pruned on append, not only when nobody wrote to it for weeks.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from safegit import receipt

WRITER = textwrap.dedent(
    """
    import pathlib, sys
    sys.path.insert(0, sys.argv[1])
    from safegit import receipt
    path, wid, count = pathlib.Path(sys.argv[2]), sys.argv[3], int(sys.argv[4])
    for i in range(count):
        record = {"created_at": "2099-01-01T00:00:00Z", "wid": wid, "i": i, "action": "x" * 400}
        if receipt.append_audit(record, path=path, retention_days=30) is None:
            sys.exit(3)
    """
)


def _parse(path: pathlib.Path) -> tuple[list[dict], int]:
    good: list[dict] = []
    bad = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            good.append(json.loads(line))
        except json.JSONDecodeError:
            bad += 1
    return good, bad


class AuditConcurrencyTests(unittest.TestCase):
    path: pathlib.Path = pathlib.Path()

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="safegit-audit-race-")
        self.addCleanup(tmp.cleanup)
        self.path = pathlib.Path(tmp.name) / "audit.jsonl"

    def test_parallel_writers_lose_no_record_and_tear_no_line(self) -> None:
        # Hooks are separate short-lived processes: many writers, few appends each.
        writers, per_writer = 16, 30
        procs = [
            subprocess.Popen(
                [sys.executable, "-c", WRITER, str(SRC), str(self.path), str(w), str(per_writer)]
            )
            for w in range(writers)
        ]
        codes = [p.wait(timeout=120) for p in procs]
        self.assertEqual(codes, [0] * writers)
        records, torn = _parse(self.path)
        self.assertEqual(torn, 0)
        self.assertEqual(
            {(r["wid"], r["i"]) for r in records},
            {(str(w), i) for w in range(writers) for i in range(per_writer)},
        )
        self.assertEqual(len(records), writers * per_writer)

    def test_retention_prunes_expired_records_on_append(self) -> None:
        old = {"created_at": "2001-01-01T00:00:00Z", "verdict": "DENY"}
        self.path.write_text(json.dumps(old) + "\n", encoding="utf-8")
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.assertIsNotNone(
            receipt.append_audit({"created_at": now, "verdict": "ALLOW"}, path=self.path)
        )
        records, torn = _parse(self.path)
        self.assertEqual(torn, 0)
        self.assertEqual([r["verdict"] for r in records], ["ALLOW"])

    def test_retention_zero_keeps_everything(self) -> None:
        old = {"created_at": "2001-01-01T00:00:00Z", "verdict": "DENY"}
        self.path.write_text(json.dumps(old) + "\n", encoding="utf-8")
        receipt.append_audit(
            {"created_at": "2099-01-01T00:00:00Z", "verdict": "ALLOW"},
            path=self.path,
            retention_days=0,
        )
        records, _ = _parse(self.path)
        self.assertEqual([r["verdict"] for r in records], ["DENY", "ALLOW"])

    def test_fresh_log_is_not_rewritten_on_every_append(self) -> None:
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        receipt.append_audit({"created_at": now, "verdict": "ALLOW"}, path=self.path)
        before = self.path.stat().st_ino, self.path.read_bytes()
        receipt.append_audit({"created_at": now, "verdict": "DENY"}, path=self.path)
        records, _ = _parse(self.path)
        self.assertEqual([r["verdict"] for r in records], ["ALLOW", "DENY"])
        self.assertTrue(self.path.read_bytes().startswith(before[1]))


if __name__ == "__main__":
    unittest.main()
