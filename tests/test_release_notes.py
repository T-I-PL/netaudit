"""Release notes for the release workflow: the right CHANGELOG section, PL first, EN below."""
import importlib.util
import os

from conftest import ROOT

_spec = importlib.util.spec_from_file_location(
    "release_notes", os.path.join(ROOT, ".github", "scripts", "release_notes.py"))
rn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rn)

PL = """# Historia

## [Unreleased]

## [1.2.0] - 2026-12-18

**Nowość.**

### Dodano

- Coś.

## [1.1.0]

- Starsze.
"""

EN = """# History

## [1.2.0] - 2026-12-18

### Added

- Something.

## [1.1.0]
"""


def _write(tmp_path, pl=PL, en=EN):
    (tmp_path / "CHANGELOG.md").write_text(pl, encoding="utf-8")
    if en is not None:
        (tmp_path / "CHANGELOG.en.md").write_text(en, encoding="utf-8")


def test_extracts_only_requested_section():
    body = rn.extract_section(PL, "1.2.0")
    assert body.startswith("**Nowość.**")
    assert "- Coś." in body
    assert "Starsze" not in body and "## [" not in body


def test_version_prefix_does_not_match_longer_version():
    assert rn.extract_section(PL, "1.2") is None
    assert rn.extract_section("## [1.2.0]\n- x\n", "1.2.0") == "- x"


def test_notes_pl_then_en(tmp_path):
    _write(tmp_path)
    notes = rn.build_notes("1.2.0", str(tmp_path))
    assert notes.index("- Coś.") < notes.index("## English") < notes.index("- Something.")


def test_notes_without_en(tmp_path):
    _write(tmp_path, en=None)
    notes = rn.build_notes("1.2.0", str(tmp_path))
    assert "English" not in notes and "- Coś." in notes


def test_missing_section_fails(tmp_path, capsys):
    _write(tmp_path)
    assert rn.build_notes("9.9.9", str(tmp_path)) is None
    assert rn.main(["x", "9.9.9", str(tmp_path)]) == 1


def test_real_changelog_has_current_version():
    with open(os.path.join(ROOT, "VERSION"), encoding="utf-8") as f:
        version = f.read().strip()
    assert rn.build_notes(version, ROOT), f"CHANGELOG.md has no section for VERSION {version}"
