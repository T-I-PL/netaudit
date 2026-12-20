"""Version history in the "About" window: CHANGELOG Markdown rendered as readable text."""
import os
import re

import netaudit_changelog as clog
from conftest import ROOT

SAMPLE = """# NetAudit – historia wersji

Format pliku: [Keep a Changelog](https://keepachangelog.com/pl/1.1.0/).

## [Unreleased]

## [1.2.0] - 2026-12-18

**Krótkie podsumowanie
w dwóch liniach.**

### Dodano

- Opcja `--mail` i <tag> & znaki
  kontynuowane w drugiej linii.
- Tryby:
  - **Automatyczny**: opis;
  - [Link](https://example.com) w tekście.

## [1.1.0]

### Naprawiono

- Poprawka.
"""


def test_intro_and_empty_unreleased_are_skipped():
    blocks = clog.parse(SAMPLE)
    versions = [m for k, _, m in blocks if k == "version"]
    assert versions == ["1.2.0  ·  2026-12-18", "1.1.0"]
    text = " ".join(m for _, _, m in blocks)
    assert "historia wersji" not in text and "Keep a Changelog" not in text


def test_structure_and_inline_markup():
    blocks = clog.parse(SAMPLE)
    assert blocks[1] == ("para", 0, "<b>Krótkie podsumowanie w dwóch liniach.</b>")
    assert blocks[2] == ("heading", 0, "Dodano")
    assert blocks[3] == ("bullet", 0, "Opcja <tt>--mail</tt> i &lt;tag&gt; &amp; znaki kontynuowane w drugiej linii.")
    assert blocks[4] == ("bullet", 0, "Tryby:")
    assert blocks[5] == ("bullet", 1, "<b>Automatyczny</b>: opis;")
    assert blocks[6] == ("bullet", 1, "Link w tekście.")


def test_no_markdown_left_in_real_changelogs():
    for fn in ("CHANGELOG.md", "CHANGELOG.en.md"):
        with open(os.path.join(ROOT, fn), encoding="utf-8") as fh:
            blocks = clog.parse(fh.read())
        assert blocks and blocks[0][0] == "version"
        for kind, _, markup in blocks:
            markup = re.sub(r"<tt>.*?</tt>", "", markup)   # code may contain Markdown characters
            assert "**" not in markup and "](" not in markup and "`" not in markup, (fn, markup)
            assert not markup.startswith("#"), (fn, markup)
