"""Unit and end-to-end tests for riskguard (risk-based guard & signing-rebase verification)."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from safegit import cli, gitstate, policy as policy_module, preflight, riskguard  # noqa: E402


def _git(cwd: str, *args: str, env_override: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    # Scrub inherited author/committer vars so tests control identity explicitly
    for key in (
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
    ):
        env.pop(key, None)
    if env_override:
        env.update(env_override)
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _init_repo(path: str, *, email: str = "dev@example.invalid", name: str = "Dev User") -> None:
    os.makedirs(path, exist_ok=True)
    _git(path, "init", "-b", "main")
    _git(path, "config", "user.name", name)
    _git(path, "config", "user.email", email)
    _git(path, "config", "commit.gpgsign", "false")
    readme = pathlib.Path(path) / "README.md"
    readme.write_text("# test repo\n", encoding="utf-8")
    _git(path, "add", "README.md")
    _git(path, "commit", "-m", "init")


class RiskGuardByteAndCompactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="safegit-risk-")
        _init_repo(self.tmp)
        self.policy = policy_module.from_dict(policy_module.default_policy_dict())

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_one_line_compacted_json_defeats_line_count_but_is_blocked_by_riskguard(self) -> None:
        """P23 regression: 59,493-byte 1-line JSON is 1 line in numstat, blocked by single-line byte guard."""
        payload = json.dumps({"items": [{"id": i, "val": "x" * 40} for i in range(950)]}, separators=(",", ":"))
        self.assertGreater(len(payload.encode("utf-8")), 50_000)
        self.assertEqual(payload.count("\n"), 0)

        target = pathlib.Path(self.tmp) / "results-p23-compacted.json"
        target.write_text(payload + "\n", encoding="utf-8")
        _git(self.tmp, "add", "results-p23-compacted.json")

        res = preflight.run_preflight(self.tmp, policy=self.policy)
        # Line counter only sees 1 added line (well under 900)
        self.assertEqual(res.staged_added, 1)
        # Risk guard catches the compacted single line!
        self.assertFalse(res.ok)
        checks = {f.check for f in res.findings if f.severity == preflight.FAIL}
        self.assertIn("compacted_single_line", checks)
        self.assertGreater(res.risk["staged_bytes"]["max_single_line_bytes"], 50_000)

    def test_staged_added_bytes_limit_blocks_large_diff(self) -> None:
        doc = policy_module.default_policy_dict()
        doc["commit_preflight"]["max_staged_added_bytes"] = 2_000
        pol = policy_module.from_dict(doc)

        lines = "\n".join("value_%04d = 'abcdefghij'" % i for i in range(150)) + "\n"
        (pathlib.Path(self.tmp) / "data.py").write_text(lines, encoding="utf-8")
        _git(self.tmp, "add", "data.py")

        res = preflight.run_preflight(self.tmp, policy=pol)
        self.assertFalse(res.ok)
        checks = {f.check for f in res.findings if f.severity == preflight.FAIL}
        self.assertIn("staged_bytes", checks)

    def test_normal_small_code_commit_is_low_risk_and_allowed(self) -> None:
        (pathlib.Path(self.tmp) / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        _git(self.tmp, "add", "app.py")

        res = preflight.run_preflight(self.tmp, policy=self.policy)
        self.assertTrue(res.ok)
        self.assertEqual(res.risk["tier"], riskguard.RISK_LOW)


class RiskGuardCumulativeBranchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="safegit-cum-")
        _init_repo(self.tmp)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_artificial_commit_splitting_is_flagged_by_cumulative_and_burst_guards(self) -> None:
        """P25 regression: 3 rapid commits of 800 lines each (2,400 total) stay under 900/commit
        but exceed cumulative branch budget and trigger burst-split detection."""
        _git(self.tmp, "checkout", "-b", "feat/split-test")
        for idx in range(1, 4):
            body = "\n".join("line_%d_%04d = %d" % (idx, i, i) for i in range(800)) + "\n"
            fname = "part_%d.py" % idx
            (pathlib.Path(self.tmp) / fname).write_text(body, encoding="utf-8")
            _git(self.tmp, "add", fname)
            if idx < 3:
                _git(self.tmp, "commit", "-m", "part %d" % idx)

        pol = policy_module.from_dict(policy_module.default_policy_dict())
        res = preflight.run_preflight(self.tmp, policy=pol)
        checks = {f.check for f in res.findings}
        self.assertIn("branch_cumulative_budget", checks)
        self.assertIn("artificial_split_suspected", checks)
        self.assertGreaterEqual(res.risk["branch_cumulative"]["added_lines"], 2_400)

    def test_legitimate_semantic_commit_split_is_allowed(self) -> None:
        """Legitimate 3-commit semantic split (100 lines each = 300 total) is NOT penalized."""
        _git(self.tmp, "checkout", "-b", "feat/clean-split")
        for idx, name in enumerate(("model.py", "service.py", "test_service.py"), start=1):
            body = "\n".join("x_%d_%03d = %d" % (idx, i, i) for i in range(100)) + "\n"
            (pathlib.Path(self.tmp) / name).write_text(body, encoding="utf-8")
            _git(self.tmp, "add", name)
            if idx < 3:
                _git(self.tmp, "commit", "-m", "add %s" % name)

        pol = policy_module.from_dict(policy_module.default_policy_dict())
        res = preflight.run_preflight(self.tmp, policy=pol)
        self.assertTrue(res.ok)
        checks = {f.check for f in res.findings}
        self.assertNotIn("branch_cumulative_budget", checks)
        self.assertNotIn("artificial_split_suspected", checks)
        self.assertEqual(res.risk["tier"], riskguard.RISK_LOW)


class RiskGuardSecurityAndConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="safegit-sec-")
        _init_repo(self.tmp)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_security_mechanism_edit_is_flagged_and_strict_blocks(self) -> None:
        wf_dir = pathlib.Path(self.tmp) / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        (wf_dir / "ci.yml").write_text("name: CI\non: push\n", encoding="utf-8")
        _git(self.tmp, "add", ".github/workflows/ci.yml")

        pol_strict = policy_module.from_dict(policy_module.default_policy_dict("strict"))
        res = preflight.run_preflight(self.tmp, policy=pol_strict)
        self.assertFalse(res.ok)
        checks = {f.check for f in res.findings if f.severity == preflight.FAIL}
        self.assertIn("security_mechanism_edit", checks)
        self.assertIn("security_mechanism", res.risk["file_categories"])

    def test_shared_git_config_placeholder_and_hook_tamper_detected(self) -> None:
        _git(self.tmp, "config", "user.name", "OpenCode")
        _git(self.tmp, "config", "user.email", "opencode@localhost")
        _git(self.tmp, "config", "core.hooksPath", "/dev/null")
        (pathlib.Path(self.tmp) / "a.txt").write_text("hello\n", encoding="utf-8")
        _git(self.tmp, "add", "a.txt")

        pol = policy_module.from_dict(policy_module.default_policy_dict())
        res = preflight.run_preflight(self.tmp, policy=pol)
        self.assertFalse(res.ok)
        checks = {f.check for f in res.findings}
        self.assertIn("shared_git_config_placeholder", checks)
        self.assertIn("shared_git_config_hook_tamper", checks)

    def test_binary_and_generated_files_classified_distinctly(self) -> None:
        (pathlib.Path(self.tmp) / "logo.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0d")
        dist = pathlib.Path(self.tmp) / "dist"
        dist.mkdir(exist_ok=True)
        (dist / "app.min.js").write_text("var a=1;\n", encoding="utf-8")
        _git(self.tmp, "add", "logo.bin", "dist/app.min.js")

        pol = policy_module.from_dict(policy_module.default_policy_dict())
        res = preflight.run_preflight(self.tmp, policy=pol)
        cats = res.risk["file_categories"]
        self.assertIn("logo.bin", cats.get("binary", []))
        self.assertIn("dist/app.min.js", cats.get("generated", []))


class SigningRebaseVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="safegit-rebase-")
        _init_repo(self.tmp, email="opencode@localhost", name="OpenCode")
        # Create a 2-commit feature branch on top of main
        _git(self.tmp, "checkout", "-b", "feat/unsigned")
        (pathlib.Path(self.tmp) / "f1.py").write_text("a = 1\n", encoding="utf-8")
        _git(self.tmp, "add", "f1.py")
        _git(self.tmp, "commit", "-m", "feat: add f1")
        (pathlib.Path(self.tmp) / "f2.py").write_text("b = 2\n", encoding="utf-8")
        _git(self.tmp, "add", "f2.py")
        _git(self.tmp, "commit", "-m", "feat: add f2")
        self.orig_tip = _git(self.tmp, "rev-parse", "HEAD").stdout.strip()
        self.orig_tree = _git(self.tmp, "rev-parse", "HEAD^{tree}").stdout.strip()

        # Install SafeGit pre-commit hook (--strict, NO --no-verify!)
        hook_path = pathlib.Path(self.tmp) / ".git" / "hooks" / "pre-commit"
        py_exe = sys.executable.replace("\\", "/")
        src_dir = str(SRC).replace("\\", "/")
        hook_path.write_text(
            '#!/bin/sh\nPYTHONPATH="%s" exec "%s" -m safegit preflight --repo "$(git rev-parse --show-toplevel)" --strict\n'
            % (src_dir, py_exe),
            encoding="ascii",
        )
        try:
            os.chmod(hook_path, 0o755)
        except OSError:
            pass

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_positive_metadata_only_signing_rebase_passes_without_no_verify(self) -> None:
        env = {
            "GIT_AUTHOR_NAME": "Real Owner",
            "GIT_AUTHOR_EMAIL": "owner@example.org",
            "GIT_COMMITTER_NAME": "Real Owner",
            "GIT_COMMITTER_EMAIL": "owner@example.org",
        }
        proc = _git(
            self.tmp,
            "rebase",
            "main",
            "--exec",
            "git commit --amend --no-edit --reset-author -s",
            env_override=env,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + "\n" + proc.stderr)
        new_tree = _git(self.tmp, "rev-parse", "HEAD^{tree}").stdout.strip()
        self.assertEqual(new_tree, self.orig_tree)
        log = _git(self.tmp, "log", "--format=%(trailers:key=Signed-off-by,valueonly)", "main..HEAD").stdout
        signed = [line for line in log.splitlines() if "owner@example.org" in line]
        self.assertEqual(len(signed), 2)

    def test_negative_one_byte_tree_mutation_during_rebase_is_blocked(self) -> None:
        env = {
            "GIT_AUTHOR_NAME": "Real Owner",
            "GIT_AUTHOR_EMAIL": "owner@example.org",
            "GIT_COMMITTER_NAME": "Real Owner",
            "GIT_COMMITTER_EMAIL": "owner@example.org",
        }
        proc = _git(
            self.tmp,
            "rebase",
            "main",
            "--exec",
            "sh -c 'printf x >> f1.py && git add f1.py && git commit --amend --no-edit --reset-author -s'",
            env_override=env,
        )
        self.assertNotEqual(proc.returncode, 0)
        combined = proc.stdout + proc.stderr
        self.assertIn("STAGED_TREE_MUTATION", combined)
        _git(self.tmp, "rebase", "--abort")

    def test_negative_unauthorized_new_file_during_rebase_is_blocked(self) -> None:
        env = {
            "GIT_AUTHOR_NAME": "Real Owner",
            "GIT_AUTHOR_EMAIL": "owner@example.org",
            "GIT_COMMITTER_NAME": "Real Owner",
            "GIT_COMMITTER_EMAIL": "owner@example.org",
        }
        proc = _git(
            self.tmp,
            "rebase",
            "main",
            "--exec",
            "sh -c 'echo bad > sneak.txt && git add sneak.txt && git commit --amend --no-edit --reset-author -s'",
            env_override=env,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("STAGED_TREE_MUTATION", proc.stdout + proc.stderr)
        _git(self.tmp, "rebase", "--abort")

    def test_negative_placeholder_identity_during_rebase_is_blocked(self) -> None:
        # No env override -> falls back to .git/config OpenCode <opencode@localhost>
        proc = _git(
            self.tmp,
            "rebase",
            "main",
            "--exec",
            "git commit --amend --no-edit --reset-author -s",
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("PLACEHOLDER_IDENTITY:opencode@localhost", proc.stdout + proc.stderr)
        _git(self.tmp, "rebase", "--abort")


if __name__ == "__main__":
    unittest.main()
