"""Window style: readable colours and the saved column layout (no display needed)."""
import re

import netaudit_style as style
import pytest

IDS = ["sev", "ip", "port", "title", "detail"]


def _luminance(color):
    rgb = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(a, b):
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("color", sorted({style.FG, style.MUTED, style.OK, style.LINK,
                                          *style.SEV_COLOR.values(), *style.OWNER_COLOR.values()}))
def test_text_colours_are_readable_on_every_background(color):
    for bg in (style.BG, style.PANEL, style.DEEP, style.SELECTED):
        assert _contrast(color, bg) >= 4.5, (color, bg)


def test_dark_text_is_readable_on_filled_fields():
    for color in (style.LIGHT, *style.SEV_COLOR.values()):
        assert _contrast(style.DEEP, color) >= 4.5, color


def test_css_has_no_leftover_placeholders():
    assert style.CSS.count("{") == style.CSS.count("}")
    assert "{{" not in style.CSS and not re.search(r"\{[A-Z]+\}", style.CSS)


def test_default_layout():
    for saved in (None, {}, [], "x", {"order": "x", "width": []}):
        assert style.column_layout(IDS, saved) == (IDS, {})


def test_saved_order_and_widths():
    order, widths = style.column_layout(IDS, {"order": ["ip", "sev", "detail", "port", "title"], "width": {"title": 180}})
    assert order == ["ip", "sev", "detail", "port", "title"]
    assert widths == {"title": 180}


def test_layout_from_another_version():
    # "old" no longer exists, "port" is new and goes after its default neighbour "ip"
    order, widths = style.column_layout(IDS, {"order": ["detail", "old", "ip", "ip", "sev", "title"],
                                              "width": {"old": 90, "ip": 1, "sev": "x", "title": True, "detail": -5}})
    assert order == ["detail", "ip", "port", "sev", "title"]
    assert widths == {"ip": style.MIN_WIDTH}
