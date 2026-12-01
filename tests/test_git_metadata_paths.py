"""Protection must also cover writes underneath existing .git directories."""
import os
import pathlib
import subprocess
import tempfile
import unittest

from safegit import engine, policy


class GitMetadataPathTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="safegit-path-")
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        result = subprocess.run(["git", "init", "-b", "main"], cwd=self.root, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.policy = policy.from_dict(policy.default_policy_dict("default"))

    def decide(self, path):
        ctx = engine.EngineContext(cwd=str(self.root), policy=self.policy, check_approvals=False)
        return engine.evaluate("Write", {"file_path": str(path), "content": "not written"}, ctx=ctx)

    def assertProtected(self, path):
        decision = self.decide(path)
        self.assertEqual(decision.verdict, "DENY", decision.to_dict())
        self.assertEqual(decision.reason_code, "DENY_PROTECTED_PATH_WRITE")

    def test_relative_existing_metadata_parent(self):
        self.assertProtected(".git/hooks/pre-commit")

    def test_absolute_existing_metadata_parent(self):
        self.assertProtected(self.root / ".git/hooks/pre-commit")

    def test_deep_new_metadata_descendant(self):
        self.assertProtected(self.root / ".git/objects/new-dir/new-file")

    def test_existing_metadata_file(self):
        self.assertProtected(self.root / ".git/config")

    def test_dot_normalized_metadata_path(self):
        self.assertProtected(self.root / ".git/hooks/../hooks/pre-commit")

    def test_ordinary_nested_source_remains_allowed(self):
        (self.root / "src/ordinary").mkdir(parents=True)
        self.assertEqual(self.decide("src/ordinary/code.py").verdict, "ALLOW")

    def test_metadata_like_directory_remains_allowed(self):
        (self.root / ".git-like/hooks").mkdir(parents=True)
        self.assertEqual(self.decide(".git-like/hooks/file").verdict, "ALLOW")


if __name__ == "__main__":
    unittest.main()
