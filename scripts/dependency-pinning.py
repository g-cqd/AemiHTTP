#!/usr/bin/env python3
"""Verify AemiHTTP's dependency pinning policy against its shared Aemi graph.

AemiHTTP is a reusable library:
- Package.swift pins Aemi to its canonical remote URL using either a SemVer requirement
  (`from:`/`exact:`/range) or an explicit 40-hex `revision:`, never a moving branch.
- Package.resolved stays untracked and gitignored.
- `swift package resolve` resolves Aemi without a branch constraint, matching the manifest's
  requirement (either exact revision or SemVer release).
"""

import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESOLVED = os.path.join(REPO, "Package.resolved")
PACKAGE = "aemi"
LOCATION = "https://github.com/g-cqd/Aemi.git"
HEX40 = re.compile(r"[0-9a-f]{40}")
SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")


def fail(message):
    sys.stderr.write(f"error: {message}\n")
    return 1


def validate_manifest(manifest):
    """Require Aemi to come from its canonical URL pinned by SemVer or a 40-hex revision."""
    dependencies = [
        source
        for dependency in manifest.get("dependencies", [])
        for source in dependency.get("sourceControl", [])
        if source.get("identity") == PACKAGE
    ]
    if len(dependencies) != 1:
        return fail("Package.swift must declare exactly one Aemi dependency.")
    dependency = dependencies[0]
    if dependency.get("location", {}).get("remote") != [{"urlString": LOCATION}]:
        return fail(f"Aemi must use its canonical source: {LOCATION}")
    requirement = dependency.get("requirement", {})
    if "revision" in requirement:
        revisions = requirement.get("revision", [])
        if list(requirement) != ["revision"] or len(revisions) != 1 or not HEX40.fullmatch(revisions[0]):
            return fail("Aemi revision pin must be a full lowercase 40-hex commit.")
        print(f"manifest: {PACKAGE} uses {LOCATION}, revision {revisions[0]}")
        return 0
    if "range" in requirement:
        ranges = requirement.get("range", [])
        if (
            list(requirement) != ["range"]
            or len(ranges) != 1
            or not SEMVER.fullmatch(ranges[0].get("lowerBound", ""))
            or not SEMVER.fullmatch(ranges[0].get("upperBound", ""))
        ):
            return fail("Aemi version range must use valid SemVer bounds.")
        print(
            f"manifest: {PACKAGE} uses {LOCATION}, version {ranges[0]['lowerBound']}..<{ranges[0]['upperBound']}"
        )
        return 0
    if "exact" in requirement:
        exacts = requirement.get("exact", [])
        if list(requirement) != ["exact"] or len(exacts) != 1 or not SEMVER.fullmatch(exacts[0]):
            return fail("Aemi exact pin must be a valid SemVer version.")
        print(f"manifest: {PACKAGE} uses {LOCATION}, exact {exacts[0]}")
        return 0
    return fail("Aemi must be pinned by SemVer (`from:`/`exact:`/range) or a full lowercase 40-hex `revision:`.")


def pinned_requirement(manifest):
    """Return ('revision', sha) or ('version', req) after `validate_manifest` accepted it."""
    for dependency in manifest.get("dependencies", []):
        for source in dependency.get("sourceControl", []):
            if source.get("identity") == PACKAGE:
                req = source["requirement"]
                if "revision" in req:
                    return ("revision", req["revision"][0])
                return ("version", req)
    return ("", None)


def check_manifest():
    """Check the evaluated manifest so comments and inactive declarations cannot satisfy the gate."""
    result = subprocess.run(
        ["swift", "package", "dump-package"], cwd=REPO, capture_output=True, text=True
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        return fail("`swift package dump-package` failed.")
    manifest = json.loads(result.stdout)
    status = validate_manifest(manifest)
    check_manifest.pinned = pinned_requirement(manifest) if status == 0 else ("", None)
    return status


def check_resolved_is_ignored():
    """`Package.resolved` is untracked and gitignored."""
    tracked = subprocess.run(
        ["git", "ls-files", "--error-unmatch", "Package.resolved"],
        cwd=REPO, capture_output=True
    ).returncode == 0
    if tracked:
        return fail("Package.resolved is TRACKED. Gitignoring a file git already tracks does "
                    "nothing; remove it with `git rm --cached Package.resolved`. This is a "
                    "reusable library — consumers resolve their own graph.")
    ignored = subprocess.run(
        ["git", "check-ignore", "-q", "Package.resolved"], cwd=REPO
    ).returncode == 0
    if not ignored:
        return fail("Package.resolved is not gitignored — a stray `swift build` would leave it "
                    "committable (see the .gitignore comment and Package.swift).")
    print("Package.resolved: untracked and gitignored")
    return 0


def validate_resolution(pins, pinned):
    """Require the resolved pin to match the manifest requirement with no branch constraint."""
    pin = next((pin for pin in pins if pin.get("identity") == PACKAGE), None)
    if pin is None:
        return fail(f"The resolved graph contains no `{PACKAGE}` pin.")
    state = pin.get("state", {})
    if state.get("branch") is not None:
        return fail(f"{PACKAGE} must never resolve to a moving branch.")
    revision = state.get("revision", "")
    if not isinstance(revision, str) or not HEX40.fullmatch(revision):
        return fail(f"{PACKAGE} has no valid resolved commit.")
    kind, target = pinned
    if kind == "revision":
        if state.get("version") is not None:
            return fail(f"{PACKAGE} must resolve by revision, without a version constraint.")
        if revision != target:
            return fail(f"{PACKAGE} resolved to {revision}, not the pinned {target}.")
        print(f"resolution: {PACKAGE} -> {revision}")
        return 0
    version = state.get("version", "")
    if not isinstance(version, str) or not SEMVER.fullmatch(version):
        return fail(f"{PACKAGE} must resolve to a SemVer release tag.")
    print(f"resolution: {PACKAGE} -> {version} ({revision})")
    return 0


def check_resolution_matches():
    """Resolve the graph and verify that Aemi resolved according to the manifest."""
    result = subprocess.run(["swift", "package", "resolve"], cwd=REPO, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        return fail("`swift package resolve` failed.")
    if not os.path.exists(RESOLVED):
        return fail("`swift package resolve` produced no Package.resolved to verify against.")
    return validate_resolution(json.load(open(RESOLVED)).get("pins", []), check_manifest.pinned)


def main():
    status = check_manifest()
    status |= check_resolved_is_ignored()
    if status == 0:
        status |= check_resolution_matches()
    if status == 0:
        print("\ndependency requirements match the shared Aemi graph")
    return status


if __name__ == "__main__":
    sys.exit(main())
