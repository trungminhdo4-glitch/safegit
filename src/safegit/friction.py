"""Where the guard costs time: a report over its own decision log.

Receipts hold rule ids, reason codes and digests, never command text, so the
report needs no redaction.  It separates three things that look the same to an
agent that was stopped:

* ``policy`` - a rule the owner set applied (a boundary that worked),
* ``unjudged`` - SafeGit could not tell (parser, unknown state): product gap,
* ``mixed`` - both in one command.
"""

from __future__ import annotations

import collections
import dataclasses
import datetime
import pathlib
from typing import Any

from . import receipt
from .verdicts import ALLOW, UNKNOWN

RETRY_WINDOW_SECONDS = 600
# One action recorded this often is a health check, not work.
HEALTH_CHECK_REPEATS = 20

POLICY = "policy"
UNJUDGED = "unjudged"
MIXED = "mixed"


@dataclasses.dataclass
class FrictionReport:
    entries: int = 0
    distinct_actions: int = 0
    health_check_entries: int = 0
    blocked: int = 0
    blocked_distinct: int = 0
    classes: dict[str, int] = dataclasses.field(default_factory=dict)
    rules: dict[str, int] = dataclasses.field(default_factory=dict)
    repeated_denials: int = 0
    state_available: int = 0

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def classify(entry: dict[str, Any]) -> str:
    """``policy``, ``unjudged`` or ``mixed`` for one blocked receipt."""
    judged = unjudged = False
    for finding in entry.get("findings") or []:
        verdict = finding.get("verdict")
        if verdict == ALLOW:
            continue
        if verdict == UNKNOWN or str(finding.get("reason_code", "")).startswith("UNKNOWN"):
            unjudged = True
        else:
            judged = True
    if judged and unjudged:
        return MIXED
    return POLICY if judged else UNJUDGED


def analyse(path: pathlib.Path) -> FrictionReport:
    report = FrictionReport()
    entries = receipt.read_audit(path, limit=1_000_000)
    repeats = collections.Counter(str(entry.get("action_digest", "")) for entry in entries)
    classes: collections.Counter[str] = collections.Counter()
    rules: collections.Counter[str] = collections.Counter()
    blocked_digests: set[str] = set()
    last_block: dict[str, float] = {}
    report.entries = len(entries)
    report.distinct_actions = len(repeats)
    for entry in entries:
        digest = str(entry.get("action_digest", ""))
        if digest and repeats[digest] >= HEALTH_CHECK_REPEATS:
            report.health_check_entries += 1
            continue
        if (entry.get("repository") or {}).get("available"):
            report.state_available += 1
        if entry.get("verdict") == ALLOW:
            continue
        report.blocked += 1
        blocked_digests.add(digest)
        kind = classify(entry)
        classes[kind] += 1
        for rule in sorted(
            {
                "%s/%s" % (finding.get("rule_id"), finding.get("reason_code"))
                for finding in entry.get("findings") or []
                if finding.get("verdict") != ALLOW
            }
        ):
            rules[rule] += 1
        when = _seconds(entry.get("created_at"))
        if when is not None and digest:
            previous = last_block.get(digest)
            if previous is not None and 0 <= when - previous <= RETRY_WINDOW_SECONDS:
                report.repeated_denials += 1
            last_block[digest] = when
    report.blocked_distinct = len(blocked_digests)
    report.classes = dict(classes)
    report.rules = dict(rules.most_common(20))
    return report


def render(report: FrictionReport) -> str:
    work = report.entries - report.health_check_entries
    lines = [
        "decisions: %d (%d distinct actions)" % (report.entries, report.distinct_actions),
        "  of which repeated health checks: %d" % report.health_check_entries,
        "work decisions: %d, blocked: %d (%d distinct)"
        % (work, report.blocked, report.blocked_distinct),
    ]
    for kind, label in (
        (POLICY, "an owner rule applied"),
        (UNJUDGED, "SafeGit could not judge"),
        (MIXED, "both"),
    ):
        lines.append("  %-24s %d" % (label, report.classes.get(kind, 0)))
    lines.append("same action denied again within 10 min: %d" % report.repeated_denials)
    lines.append("repository state was available: %d of %d" % (report.state_available, work))
    for rule, count in report.rules.items():
        lines.append("  %5d  %s" % (count, rule))
    return "\n".join(lines) + "\n"


def _seconds(value: Any) -> float | None:
    try:
        return datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None
