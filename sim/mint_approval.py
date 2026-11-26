"""Test-only helper for the git simulator: mint one owner approval.

The real CLI refuses to mint without a TTY. The simulator needs an approval
inside its throwaway sandbox store to test concurrent consumption, so this
helper calls the library directly. It refuses any store path that is not
inside the system temp directory.

usage: python mint_approval.py <repo_dir> <command> <store_path> [max_uses]
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile

from safegit import approvals, engine, policy as policy_module


def main(argv: list[str]) -> int:
    repo, command, store = argv[0], argv[1], pathlib.Path(argv[2]).resolve()
    max_uses = int(argv[3]) if len(argv) > 3 else 1
    temp_root = pathlib.Path(tempfile.gettempdir()).resolve()
    if temp_root not in store.parents:
        sys.stderr.write("refusing store outside the temp directory\n")
        return 64
    policy = policy_module.load(None, profile="default", start_dir=repo)
    ctx = engine.EngineContext(cwd=repo, policy=policy, approval_store=str(store), check_approvals=False)
    decision = engine.evaluate("Bash", {"command": command, "cwd": repo}, ctx=ctx, non_interactive=True)
    fingerprint, rule_id = engine.action_fingerprint_for_findings(
        decision.findings, ctx=ctx, evidence=decision.evidence
    )
    if not fingerprint:
        sys.stderr.write("command is not owner-gated: %s\n" % decision.verdict)
        return 65
    repo_state = decision.evidence.get("repo") or {}
    approval = approvals.mint(
        fingerprint=fingerprint,
        rule_id=rule_id,
        repo_root=str(repo_state.get("root", "")),
        branch=str(repo_state.get("branch", "")),
        head=str(repo_state.get("head", "")),
        reason="git simulator",
        interactive=True,
        max_uses=max_uses,
        path=store,
    )
    sys.stdout.write(json.dumps({"approval_id": approval.approval_id, "rule_id": rule_id}) + "\n")
    return 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    sys.exit(main(sys.argv[1:]))
