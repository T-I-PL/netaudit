#!/usr/bin/env python3
"""Build the installation package dist/netaudit-<VERSION>.zip.

The archive unpacks to a single netaudit/ folder (same layout as the earlier hand-made
packages), so users keep doing: unzip netaudit-X.Y.Z.zip && cd netaudit && ./install.sh

PACKAGE_FILES below is the one place that decides what ships. Only files tracked by git
are packed; tests/, .github/, pyproject.toml, .gitignore and similar stay out.

Usage: build_package.py [REPO_ROOT] [OUT_DIR]  -> prints the path of the zip.
"""
import fnmatch
import os
import subprocess
import sys
import time
import zipfile

PREFIX = "netaudit"

# What goes into the package (glob patterns relative to the repository root).
PACKAGE_FILES = [
    "netaudit*.py",          # program modules
    "lang_en.json",          # English translation
    "install.sh",            # desktop installer
    "install-server.sh",     # server installer
    "VERSION",
    "LICENSE",
    "TRADEMARKS.md",         # names and logos are not under MIT
    "CONTRIBUTING.md",       # linked from the READMEs
    "SECURITY.md",
    "ROADMAP.md",
    "README.md",
    "README.pl.md",
    "CHANGELOG.md",
    "CHANGELOG.en.md",
    "docs/README_SERVER.md",     # copied by install-server.sh
    "docs/README_SERVER.en.md",
    "docs/assets/*.svg",         # logo in the READMEs, application icon
    "docs/assets/*.png",         # screenshots in the READMEs
]

EXECUTABLE = {"install.sh", "install-server.sh", "netaudit.py", "netaudit_gui.py", "netaudit_server.py"}


def tracked_files(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], check=True, capture_output=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def select_files(paths):
    """Tracked paths matching PACKAGE_FILES (a pattern never crosses a '/')."""
    chosen = []
    for path in sorted(paths):
        for pattern in PACKAGE_FILES:
            if path.count("/") == pattern.count("/") and fnmatch.fnmatchcase(path, pattern):
                chosen.append(path)
                break
    return chosen


def commit_time(root):
    """Timestamp of HEAD so the same commit always gives the same zip contents."""
    try:
        out = subprocess.run(["git", "-C", root, "log", "-1", "--format=%ct"],
                             check=True, capture_output=True, text=True).stdout.strip()
        return int(out)
    except (subprocess.CalledProcessError, ValueError):
        return int(time.time())


def build(root=".", out_dir="dist"):
    with open(os.path.join(root, "VERSION"), encoding="utf-8") as f:
        version = f.read().strip()
    files = select_files(tracked_files(root))
    missing = [p for p in PACKAGE_FILES if not any(fnmatch.fnmatchcase(f, p) for f in files)]
    if missing:
        raise SystemExit(f"package files missing from the repository: {', '.join(missing)}")

    os.makedirs(out_dir, exist_ok=True)
    zip_path = os.path.join(out_dir, f"netaudit-{version}.zip")
    stamp = time.gmtime(max(commit_time(root), 315532800))[:6]  # zip cannot store dates before 1980
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        dirs = {PREFIX + "/"} | {f"{PREFIX}/{os.path.dirname(p)}/" for p in files if "/" in p}
        for d in sorted(dirs):
            info = zipfile.ZipInfo(d, stamp)
            info.external_attr = (0o40755 << 16) | 0x10
            zf.writestr(info, b"")
        for path in files:
            info = zipfile.ZipInfo(f"{PREFIX}/{path}", stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if path in EXECUTABLE else 0o644
            info.external_attr = (0o100000 | mode) << 16
            with open(os.path.join(root, path), "rb") as f:
                zf.writestr(info, f.read())
    return zip_path


if __name__ == "__main__":
    print(build(*sys.argv[1:3]))
