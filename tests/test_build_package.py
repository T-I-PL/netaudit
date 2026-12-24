"""Installation package for releases: only the files needed to install and run, under netaudit/."""
import importlib.util
import os
import re
import stat
import zipfile

from conftest import ROOT

_spec = importlib.util.spec_from_file_location(
    "build_package", os.path.join(ROOT, ".github", "scripts", "build_package.py"))
bp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bp)


def _tracked():
    return bp.tracked_files(ROOT)


def test_dev_files_stay_out():
    chosen = bp.select_files(_tracked())
    for path in chosen:
        assert not path.startswith(("tests/", ".github/", "."))
    assert "pyproject.toml" not in chosen


def test_all_program_modules_are_included():
    tracked = _tracked()
    modules = [p for p in tracked if "/" not in p and re.fullmatch(r"netaudit\w*\.py", p)]
    assert modules and set(modules) <= set(bp.select_files(tracked))


def test_everything_the_installers_copy_is_included():
    chosen = {os.path.basename(p) for p in bp.select_files(_tracked())}
    for script in ("install.sh", "install-server.sh"):
        with open(os.path.join(ROOT, script), encoding="utf-8") as f:
            text = f.read()
        names = set(re.findall(r"\b([\w.-]+\.(?:py|json|md|svg)|VERSION)\b", text))
        names = {n for n in names if not n.startswith("$")}
        wanted = {n for n in names if n.startswith(("netaudit", "lang_", "CHANGELOG", "README_SERVER")) or n == "VERSION"}
        assert wanted <= chosen, f"{script} needs {sorted(wanted - chosen)}"


def test_readme_images_are_included():
    chosen = set(bp.select_files(_tracked()))
    for name in ("README.md", "README.pl.md"):
        with open(os.path.join(ROOT, name), encoding="utf-8") as f:
            images = set(re.findall(r"docs/assets/[\w.-]+\.(?:svg|png)", f.read()))
        assert any(p.endswith(".png") for p in images) and images <= chosen


def test_licence_and_logo_rules_are_included():
    assert {"LICENSE", "TRADEMARKS.md"} <= set(bp.select_files(_tracked()))


def test_desktop_installer_copies_the_licence_shown_in_the_app():
    with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
        text = f.read()
    assert '"$SRC/LICENSE"' in text and '"$SRC/TRADEMARKS.md"' in text


def test_zip_layout(tmp_path):
    zip_path = bp.build(ROOT, str(tmp_path))
    with open(os.path.join(ROOT, "VERSION"), encoding="utf-8") as f:
        version = f.read().strip()
    assert os.path.basename(zip_path) == f"netaudit-{version}.zip"
    with zipfile.ZipFile(zip_path) as zf:
        names = zf.namelist()
        assert all(n.startswith("netaudit/") for n in names)
        assert "netaudit/install.sh" in names and "netaudit/docs/README_SERVER.md" in names
        assert not any("/tests/" in n or "/.github/" in n for n in names)
        mode = zf.getinfo("netaudit/install.sh").external_attr >> 16
        assert mode & stat.S_IXUSR
