# -*- coding: utf-8 -*-
"""
Wygląd aplikacji okienkowej: kolory, arkusz CSS dla GTK 3 i układ kolumn w tabelach.
Bez zależności od GTK, żeby dało się to testować bez ekranu.
"""

BG, PANEL, DEEP = "#12161b", "#181d23", "#0d1115"      # okno, listy i tabele, pola i logi
LINE, BORDER = "#3d4650", "#5d6873"                    # linie podziału, krawędzie pól i przycisków
FG, MUTED = "#eceff2", "#b7c0ca"
LIGHT, SELECTED = "#e2e6ea", "#2c343d"                 # główny przycisk, zaznaczony wiersz
OK, LINK = "#4ade80", "#6cc7e4"
PURPLE, RED, AMBER, BLUE = "#d08bff", "#ff7b72", "#f0a93b", "#5cb8d6"

SEV_COLOR = {"KRYTYCZNE": PURPLE, "WYSOKIE": RED, "ŚREDNIE": AMBER, "NISKIE": BLUE, "INFO": MUTED}
SEV_FILLED = ("KRYTYCZNE", "WYSOKIE")                  # wagi wyróżnione wypełnionym polem
OWNER_COLOR = {"own": OK, "check": AMBER, "foreign": MUTED, "dangling": RED, "gone": MUTED, "error": RED}

MONO = "JetBrains Mono, monospace"                     # bez JetBrains Mono: systemowa czcionka o stałej szerokości

CSS = f"""
@define-color placeholder_text_color #a3adb8;
* {{ border-radius: 0; text-shadow: none; -gtk-icon-shadow: none; outline-color: alpha({FG}, .5); }}
window, dialog, messagedialog, .background, stack, notebook > stack {{ background-color: {BG}; color: {FG}; }}
headerbar {{ background: {DEEP}; border: 0; border-bottom: 1px solid {LINE}; box-shadow: none; min-height: 46px;
             padding: 0 12px; color: {FG}; }}
headerbar button {{ background: transparent; border: 1px solid {LINE}; min-height: 24px; margin: 7px 0; }}
headerbar button.titlebutton {{ border-color: transparent; }}
headerbar stackswitcher > button {{ font-family: 'JetBrains Mono', monospace; border: 0; margin: 0;
             border-bottom: 2px solid transparent; color: {MUTED}; min-height: 44px; padding: 0 20px; }}
headerbar stackswitcher > button:checked {{ background: transparent; color: {FG}; font-weight: 700;
             border-bottom-color: {OK}; }}
button {{ background: {BG}; border: 1px solid {BORDER}; box-shadow: none; color: {FG}; }}
button:hover {{ background: #262d35; }}
button:checked, button:active {{ background: {SELECTED}; border-color: {FG}; }}
button:disabled {{ opacity: .5; }}
button.suggested-action {{ background: {LIGHT}; border-color: {LIGHT}; color: {DEEP}; font-weight: 700; }}
button.suggested-action:hover {{ background: #ffffff; }}
button.suggested-action label {{ color: {DEEP}; }}
button.powered {{ background: transparent; border: 0; min-height: 0; padding: 1px 4px; opacity: .55; }}
button.powered:hover, button.powered:focus {{ opacity: 1; }}
button:focus, check:focus {{ outline: 1px dashed {FG}; outline-offset: -3px; }}
button.suggested-action:focus {{ outline-color: {DEEP}; }}
entry, spinbutton {{ background: {DEEP}; border: 1px solid {BORDER}; box-shadow: none; color: {FG}; }}
entry:focus, spinbutton:focus {{ border-color: {FG}; box-shadow: none; }}
entry:disabled, spinbutton:disabled {{ background: {BG}; color: {MUTED}; opacity: .6; }}
entry image {{ color: {MUTED}; }}
spinbutton entry, spinbutton button {{ background: transparent; border-width: 0; }}
entry selection, textview text selection, label selection {{ background: {LIGHT}; color: {DEEP}; }}
check {{ background: {DEEP}; border: 1px solid #8a949e; box-shadow: none; color: transparent; }}
check:checked {{ background: {LIGHT}; border-color: {LIGHT}; color: {DEEP}; }}
frame > border, scrolledwindow {{ border-color: {LINE}; }}
separator, paned > separator {{ background: {LINE}; }}
.dim-label {{ color: {MUTED}; opacity: 1; }}
list, treeview.view, textview, textview text {{ background-color: {PANEL}; color: {FG}; }}
list row {{ border-bottom: 1px solid #262d35; }}
list row:selected {{ background: {SELECTED}; color: {FG}; box-shadow: inset 3px 0 0 {FG}; }}
treeview.view {{ -GtkTreeView-horizontal-separator: 12; -GtkTreeView-vertical-separator: 3; }}
treeview.view:selected {{ background-color: {SELECTED}; color: {FG}; }}
treeview.view header button {{ background: {BG}; border: 0; border-bottom: 1px solid {LINE};
             border-right: 1px solid #262d35; color: {MUTED}; font-weight: 400; margin: 0; padding: 3px 6px; }}
treeview.view header button:hover {{ color: {FG}; }}
notebook {{ border: 1px solid {LINE}; }}
notebook > header {{ background: {BG}; border: 0; border-bottom: 1px solid {LINE}; }}
notebook > header tab {{ background: transparent; border: 0; border-bottom: 2px solid transparent; box-shadow: none;
             color: {MUTED}; padding: 5px 14px; }}
notebook > header tab:checked {{ color: {FG}; border-bottom-color: {FG}; }}
progressbar trough {{ background: {DEEP}; border: 1px solid {BORDER}; min-height: 8px; }}
progressbar progress {{ background: {LIGHT}; border: 0; min-height: 8px; }}
progressbar text {{ color: {MUTED}; }}
menu, .menu, .context-menu, popover {{ background: {PANEL}; border: 1px solid {BORDER}; color: {FG}; }}
menuitem:hover {{ background: {SELECTED}; color: {FG}; }}
tooltip, tooltip.background {{ background: {DEEP}; border: 1px solid {BORDER}; color: {FG}; }}
infobar.warning > revealer > box {{ background: #2b2416; border: 1px solid {AMBER}; color: {FG}; }}
label link, *:link {{ color: {LINK}; }}
.mono {{ font-family: 'JetBrains Mono', monospace; }}
textview.term, textview.term text {{ background-color: {DEEP}; }}
"""

MIN_WIDTH = 36                                         # tyle zostaje z kolumny zwężonej do końca


def column_layout(ids, saved):
    """(kolejność, szerokości) kolumn tabeli z zapisanych ustawień.

    Zapis może pochodzić z innej wersji programu albo być uszkodzony: nieznane kolumny są pomijane,
    a nowe trafiają za kolumnę, po której stoją w układzie domyślnym.
    """
    saved = saved if isinstance(saved, dict) else {}
    order = []
    for cid in saved.get("order") if isinstance(saved.get("order"), list) else []:
        if cid in ids and cid not in order:
            order.append(cid)
    for i, cid in enumerate(ids):
        if cid not in order:
            order.insert(order.index(ids[i - 1]) + 1 if i else 0, cid)
    widths = saved.get("width") if isinstance(saved.get("width"), dict) else {}
    return order, {c: max(MIN_WIDTH, min(w, 4000)) for c, w in widths.items()
                   if c in ids and isinstance(w, int) and not isinstance(w, bool) and w > 0}
