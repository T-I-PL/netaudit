"""Readable version history for the "About" window.

CHANGELOG.md is written in Markdown (Keep a Changelog). A Gtk.TextView would show it
verbatim, with #, **, backticks and [text](url). This module turns the file into a list
of blocks with Pango markup that the GUI inserts into a TextBuffer. No GTK import here,
so the parser can be tested without a display.

Rules:
- everything before the first "## [" heading (title, format notes) is skipped;
- version sections with no content (an empty "## [Unreleased]") are skipped;
- "## [0.22.0] - 2026-12-18" becomes a version heading "0.22.0  ·  2026-12-18";
- "### Added" becomes a subheading, "- item" a bullet (nested by indentation),
  consecutive lines of one paragraph or bullet are joined;
- inline: **bold**, `code`, [text](url) -> text; everything else is escaped.
"""

import html
import re

_VERSION_RE = re.compile(r"^##\s+\[([^\]]+)\](?:\s*-\s*(.+))?\s*$")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_BULLET_RE = re.compile(r"^(\s*)[-*+]\s+(.*)$")
_INLINE_RE = re.compile(r"`([^`]+)`|\*\*(.+?)\*\*|\[([^\]]+)\]\(([^)\s]+)\)")


def inline_markup(text):
    """Markdown inline syntax -> Pango markup (escaped)."""
    out, pos = [], 0
    for m in _INLINE_RE.finditer(text):
        out.append(html.escape(text[pos:m.start()], quote=False))
        code, bold, link_text, _url = m.groups()
        if code is not None:
            out.append(f"<tt>{html.escape(code, quote=False)}</tt>")
        elif bold is not None:
            out.append(f"<b>{inline_markup(bold)}</b>")
        else:
            out.append(inline_markup(link_text))
        pos = m.end()
    out.append(html.escape(text[pos:], quote=False))
    return "".join(out)


def parse(text):
    """Return a list of (kind, level, markup) blocks.

    kind: "version", "heading", "para" or "bullet"; level: bullet nesting (0 = top), else 0.
    """
    sections, current = [], None
    for raw in text.splitlines():
        line = raw.rstrip()
        m = _VERSION_RE.match(line)
        if m:
            current = {"title": m.group(1).strip(), "date": (m.group(2) or "").strip(), "blocks": []}
            sections.append(current)
            continue
        if current is None:            # file intro before the first version
            continue
        blocks = current["blocks"]
        if not line.strip():
            if blocks:
                blocks[-1]["open"] = False
            continue
        h = _HEADING_RE.match(line)
        if h:
            blocks.append({"kind": "heading", "level": 0, "text": h.group(2), "open": False})
            continue
        b = _BULLET_RE.match(line)
        if b:
            level = len(b.group(1).expandtabs(4)) // 2
            blocks.append({"kind": "bullet", "level": level, "text": b.group(2).strip(), "open": True})
            continue
        if blocks and blocks[-1]["open"]:   # continuation of a paragraph or bullet
            blocks[-1]["text"] += " " + line.strip()
            continue
        blocks.append({"kind": "para", "level": 0, "text": line.strip(), "open": True})

    out = []
    for s in sections:
        if not s["blocks"]:
            continue
        title = html.escape(s["title"], quote=False)
        if s["date"]:
            title += "  ·  " + html.escape(s["date"], quote=False)
        out.append(("version", 0, title))
        out.extend((b["kind"], b["level"], inline_markup(b["text"])) for b in s["blocks"])
    return out
