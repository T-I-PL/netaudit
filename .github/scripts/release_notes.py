#!/usr/bin/env python3
"""Build GitHub Release notes for one version from CHANGELOG.md (PL) and CHANGELOG.en.md (EN).

Usage: release_notes.py VERSION [REPO_ROOT]  -> notes on stdout.
Exits with code 1 when CHANGELOG.md has no "## [VERSION]" section, so the release
workflow stops before creating a tag with empty notes.
"""
import os
import re
import sys


def extract_section(text, version):
    """Body of the "## [version]" section (without its heading), or None if missing."""
    heading = re.compile(r"^## \[" + re.escape(version) + r"\](?:\s|$)")
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if heading.match(line):
            body = []
            for nxt in lines[i + 1:]:
                if nxt.startswith("## "):
                    break
                body.append(nxt)
            return "\n".join(body).strip()
    return None


def build_notes(version, root="."):
    def read(name):
        path = os.path.join(root, name)
        if not os.path.exists(path):
            return ""
        with open(path, encoding="utf-8") as f:
            return f.read()

    pl = extract_section(read("CHANGELOG.md"), version)
    if not pl:
        return None
    notes = pl
    en = extract_section(read("CHANGELOG.en.md"), version)
    if en:
        notes += "\n\n---\n\n## English\n\n" + en
    return notes + "\n"


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    version = argv[1].strip()
    notes = build_notes(version, argv[2] if len(argv) > 2 else ".")
    if notes is None:
        print(f"CHANGELOG.md has no '## [{version}]' section", file=sys.stderr)
        return 1
    sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
