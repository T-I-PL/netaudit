"""Logo: valid SVG, asset files in step with the code, embedded in the report without external resources."""
import os
import re
import xml.etree.ElementTree as ET

import netaudit_brand as brand
import netaudit_i18n as i18n
import netaudit_report as report
import pytest
from conftest import ROOT

ASSETS = os.path.join(ROOT, "docs", "assets")


def _paths(svg):
    return [(e.get("d"), e.get("fill")) for e in ET.fromstring(svg).iter() if e.get("d")]


@pytest.mark.parametrize("name, svg", [
    ("netaudit-icon.svg", brand.icon_svg()),
    ("netaudit-logo-light.svg", brand.logo_svg(brand.LIGHT["fg"], brand.LIGHT["accent"])),
    ("netaudit-logo-dark.svg", brand.logo_svg(brand.DARK["fg"], brand.DARK["accent"])),
])
def test_asset_files_match_the_code(name, svg):
    with open(os.path.join(ASSETS, name), encoding="utf-8") as f:
        assert _paths(f.read()) == _paths(svg)


@pytest.mark.parametrize("lang, subtitle", [
    ("pl", "NetAudit · raport bezpieczeństwa sieci"), ("en", "NetAudit · network security report")])
def test_report_embeds_logo_and_powered_by(tmp_path, monkeypatch, lang, subtitle):
    monkeypatch.setattr(i18n, "_lang", lang)
    path = tmp_path / "r.html"
    report.write_html(str(path), [], {}, {"name": "LAN", "date": "2026-01-01", "targets": ["192.0.2.0/24"],
                                          "app_version": "1.2.3"})
    doc = path.read_text(encoding="utf-8")
    header = re.search(r"<header>.*?</header>", doc, re.S).group(0)
    footer = re.search(r"<footer.*?</footer>", doc, re.S).group(0)
    assert "aria-label='NetAudit'" in header and subtitle in header
    assert "powered by <svg" in footer and "aria-label='T&amp;I'" in footer and "NetAudit 1.2.3" in footer
    for svg in re.findall(r"<svg.*?</svg>", doc, re.S):
        ET.fromstring(svg)
    assert not re.search(r"(?:src|href)=['\"]?https?://", doc)


def test_readme_logo_files_exist():
    for name in ("README.md", "README.pl.md"):
        with open(os.path.join(ROOT, name), encoding="utf-8") as f:
            files = re.findall(r"docs/assets/[\w.-]+\.svg", f.read())
        assert len(files) == 2 and all(os.path.exists(os.path.join(ROOT, p)) for p in files)
