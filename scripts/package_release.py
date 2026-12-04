#!/usr/bin/env python3
"""Package tracked plugin sources and documentation for a changelog version."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import tarfile


def normalize_owner(info):
    # Do not expose the local build user's identity in archive metadata.
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def main():
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", help="vMAJOR.MINOR.PATCH; must match the latest changelog entry")
    parser.add_argument("--output", type=Path, default=root / "dist")
    args = parser.parse_args()
    changelog = (root / "CHANGELOG.md").read_text()
    latest = re.search(r"^## (v\d+\.\d+\.\d+)(?: - [^\n]+)?$", changelog, re.MULTILINE)
    if latest is None:
        parser.error("CHANGELOG.md must contain a version heading: ## vMAJOR.MINOR.PATCH")
    tag = args.tag or latest.group(1)
    if tag != latest.group(1):
        parser.error("tag must match the latest changelog version: " + latest.group(1))
    section = re.search(
        r"^## " + re.escape(tag) + r"(?: - [^\n]+)?\n(.*?)(?=^## |\Z)",
        changelog, re.MULTILINE | re.DOTALL,
    )
    if section is None or not section.group(1).strip():
        parser.error("the changelog version must have release notes")

    includes = [
        "mod_safeline_waf_detection", "mod_safeline_waf_detection.conf",
        "go.mod", "go.sum", "README.md", "CHANGELOG.md",
    ]
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--"] + includes, cwd=root,
    ).decode().split("\0")
    files = [name for name in files if name]
    for name in includes:
        if not (root / name).exists():
            parser.error("missing release path: " + name)

    args.output.mkdir(parents=True, exist_ok=True)
    prefix = "BFE-safeline-module-" + tag
    archive = args.output / (prefix + ".tar.gz")
    with tarfile.open(archive, "w:gz") as package:
        for name in files:
            package.add(root / name, arcname=prefix + "/" + name,
                        recursive=False, filter=normalize_owner)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (args.output / "SHA256SUMS").write_text(digest + "  " + archive.name + "\n")
    (args.output / "RELEASE_NOTES.md").write_text(section.group(1).strip() + "\n")
    print("Packaged " + tag + ": " + str(archive))


if __name__ == "__main__":
    main()
