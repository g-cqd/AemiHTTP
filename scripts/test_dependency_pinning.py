"""Regression checks for the family-wide Aemi dependency contract: SemVer or pinned revision."""

import contextlib
import importlib.util
import io
import pathlib
import unittest

spec = importlib.util.spec_from_file_location(
    "dependency_pinning", pathlib.Path(__file__).with_name("dependency-pinning.py")
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

PINNED = "a" * 40


class DependencyPolicyTests(unittest.TestCase):
    def manifest(self, requirement=None, url="https://github.com/g-cqd/Aemi.git"):
        return {"dependencies": [{"sourceControl": [{
            "identity": "aemi",
            "location": {"remote": [{"urlString": url}]},
            "requirement": requirement or {"revision": [PINNED]},
        }]}]}

    def test_pinned_revision_and_semver_are_accepted(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(policy.validate_manifest(self.manifest()), 0)
            self.assertEqual(
                policy.validate_manifest(
                    self.manifest({"range": [{"lowerBound": "0.1.0", "upperBound": "1.0.0"}]})
                ),
                0,
            )
            self.assertEqual(policy.validate_manifest(self.manifest({"exact": ["0.1.0"]})), 0)

    def test_floating_requirements_and_foreign_sources_are_rejected(self):
        invalid = [
            self.manifest({"branch": ["main"]}),
            self.manifest({"revision": ["not-a-commit"]}),
            self.manifest({"revision": ["A" * 40]}),
            self.manifest(url="https://github.com/another-owner/aemi.git"),
            {"dependencies": []},
        ]
        for manifest in invalid:
            with self.subTest(manifest=manifest), contextlib.redirect_stdout(io.StringIO()):
                self.assertNotEqual(policy.validate_manifest(manifest), 0)

    def test_the_resolved_commit_matches_policy(self):
        pins_rev = [{"identity": "aemi", "state": {"revision": PINNED}}]
        pins_ver = [{"identity": "aemi", "state": {"revision": PINNED, "version": "0.1.0"}}]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(policy.validate_resolution(pins_rev, ("revision", PINNED)), 0)
            self.assertEqual(policy.validate_resolution(pins_ver, ("semver", "0.1.0")), 0)
        for invalid, req in [
            ({"revision": "b" * 40}, ("revision", PINNED)),
            ({"revision": PINNED, "branch": "main"}, ("revision", PINNED)),
            ({"revision": PINNED, "version": "1.0.0"}, ("revision", PINNED)),
            ({"revision": "not-a-commit"}, ("revision", PINNED)),
            ({"revision": PINNED, "branch": "main"}, ("semver", "0.1.0")),
        ]:
            with self.subTest(state=invalid), contextlib.redirect_stdout(io.StringIO()):
                self.assertNotEqual(
                    policy.validate_resolution([{"identity": "aemi", "state": invalid}], req), 0
                )
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertNotEqual(policy.validate_resolution([], ("revision", PINNED)), 0)


if __name__ == "__main__":
    unittest.main()
