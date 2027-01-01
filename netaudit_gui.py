#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetAudit — okienkowy skaner bezpieczeństwa sieci lokalnej (GTK 3, Linux Mint / Cinnamon).
Silnik skanowania i reguły są w netaudit.py (ten sam katalog).
"""
import datetime as dt
import html
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import uuid

import gi
gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, GdkPixbuf, Gio, GLib, Gtk, Pango  # noqa: E402

APP_DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, APP_DIR)
import netaudit as na  # noqa: E402
import netaudit_brand as brand  # noqa: E402
import netaudit_changelog as clog  # noqa: E402
import netaudit_cvedb as cdb  # noqa: E402
import netaudit_external as ext  # noqa: E402
import netaudit_i18n as i18n  # noqa: E402
import netaudit_style as style  # noqa: E402
from netaudit_i18n import NT, T  # noqa: E402


# ---------------------------------------------------------------------------
# Tłumaczenie interfejsu: wszystkie teksty GTK przechodzą przez T() w jednym miejscu
# ---------------------------------------------------------------------------
def _install_gtk_translation():
    def wrap(cls, name, pos=0):
        orig = getattr(cls, name)

        def w(self, *a, **k):
            a = list(a)
            if len(a) > pos and isinstance(a[pos], str):
                a[pos] = T(a[pos])
            return orig(self, *a, **k)
        setattr(cls, name, w)
    for cls, name, pos in [(Gtk.Label, "set_text", 0), (Gtk.Label, "set_markup", 0), (Gtk.Label, "set_label", 0),
                           (Gtk.Button, "set_label", 0), (Gtk.Widget, "set_tooltip_text", 0),
                           (Gtk.Widget, "set_tooltip_markup", 0), (Gtk.Entry, "set_placeholder_text", 0),
                           (Gtk.ComboBoxText, "append", 1), (Gtk.ComboBoxText, "append_text", 0),
                           (Gtk.MessageDialog, "format_secondary_text", 0), (Gtk.TreeViewColumn, "set_title", 0),
                           (Gtk.ProgressBar, "set_text", 0), (Gtk.Dialog, "add_button", 0),
                           (Gtk.InfoBar, "add_button", 0), (Gtk.Window, "set_title", 0),
                           (Gtk.HeaderBar, "set_subtitle", 0), (Gtk.HeaderBar, "set_title", 0),
                           (Gtk.TextBuffer, "set_text", 0)]:
        wrap(cls, name, pos)
    orig_run = Gtk.Dialog.run

    def run(self):
        translate_tree(self)
        return orig_run(self)
    Gtk.Dialog.run = run


def translate_tree(w):
    """Tłumaczy teksty ustawione w konstruktorach widżetów (etykiety, podpowiedzi, kolumny, listy)."""
    if i18n.lang() == "pl" or w is None:
        return

    def visit(x):
        tt = x.get_tooltip_text()
        if tt:
            x.set_tooltip_text(tt)
        if isinstance(x, Gtk.Label):
            lab = x.get_label()
            if lab:
                (x.set_markup if x.get_use_markup() else x.set_label)(lab)
        if isinstance(x, Gtk.Entry) and x.get_placeholder_text():
            x.set_placeholder_text(x.get_placeholder_text())
        if isinstance(x, Gtk.ComboBoxText):
            for row in x.get_model():
                row[0] = T(row[0])
        if isinstance(x, Gtk.TreeView):
            for c in x.get_columns():
                c.set_title(c.get_title() or "")
        if isinstance(x, Gtk.HeaderBar):
            if x.get_subtitle():
                x.set_subtitle(x.get_subtitle())
        if isinstance(x, Gtk.MessageDialog):
            x.props.text = T(x.props.text or "")
            if x.props.secondary_text:
                x.props.secondary_text = T(x.props.secondary_text)
        if isinstance(x, Gtk.Window) and not isinstance(x, Gtk.ApplicationWindow) and x.get_title():
            x.set_title(x.get_title())
        if isinstance(x, Gtk.Expander) and x.get_label_widget() is not None:
            visit(x.get_label_widget())
        if isinstance(x, Gtk.Notebook):
            for i in range(x.get_n_pages()):
                tl = x.get_tab_label(x.get_nth_page(i))
                if tl is not None:
                    visit(tl)
        if isinstance(x, Gtk.Container):
            x.forall(visit)
    visit(w)


_install_gtk_translation()

APP_ID = "pl.netaudit.App"
REPO_URL = "https://github.com/T-I-PL/netaudit"
COMPANY_URL = "https://tandi.pl/"
from netaudit_core import (SCAN_DIR, RAW_DIR,  # noqa: E402
                           nmap_path, nmap_privileged, ipkey, list_scans,
                           delete_scan, load_settings, save_settings, hosts_pl, num,
                           fmt_duration, load_profiles, save_profiles, profile_params, build_host_index,
                           is_v6, trend_rows, report_meta)
import netaudit_core as core  # noqa: E402
import netaudit_maildns as md  # noqa: E402
import netaudit_subdomains as sd  # noqa: E402
CAPS = "cap_net_raw,cap_net_admin,cap_net_bind_service+eip"

SEV_COLOR, OWNER_COLOR = style.SEV_COLOR, style.OWNER_COLOR
TARGET_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-:/]*$")
PORTS_RX = re.compile(r"^[0-9TU:,\-]+$")
DNS_RX = re.compile(r"^[0-9A-Fa-f:.]+(,[0-9A-Fa-f:.]+)*$")
PORT_PRESETS = [("100", "Szybki – 100 najpopularniejszych portów"),
                ("1000", "Standard – 1000 najpopularniejszych"),
                ("all", "Wszystkie porty (1–65535)"),
                ("custom", "Własna lista portów")]


# ---------------------------------------------------------------------------
# Uprawnienia, zapis, porównania
# ---------------------------------------------------------------------------

def counts_markup(findings, big=False):
    parts = []
    for s in na.SEV[:3]:
        n = sum(1 for f in findings if f["sev"] == s)
        if n:
            parts.append(f"<span foreground='{SEV_COLOR[s]}'>●</span> {n}")
    return "   ".join(parts) if parts else "bez istotnych problemów"



# ---------------------------------------------------------------------------
# Wątek skanu
# ---------------------------------------------------------------------------
_FINDINGS = {}       # id(ListStore) -> lista znalezisk pokazanych w tej tabeli


def _plain(htm):
    """Tekst z fragmentu HTML (instrukcje naprawy z raportu)."""
    t = re.sub(r"<br\s*/?>", "\n", htm or "")
    t = re.sub(r"<[^>]+>", "", t)
    return html.unescape(t)



# ---------------------------------------------------------------------------
# Logo
# ---------------------------------------------------------------------------
def svg_pixbuf(svg, height):
    """SVG jako GdkPixbuf o podanej wysokości; None, gdy w systemie brak obsługi SVG (librsvg)."""
    stream = Gio.MemoryInputStream.new_from_bytes(GLib.Bytes.new(svg.encode("utf-8")))
    try:
        return GdkPixbuf.Pixbuf.new_from_stream_at_scale(stream, -1, height, True, None)
    except GLib.Error:
        return None


def logo_image(make_svg, height, **props):
    """Gtk.Image z logo w kolorze tekstu motywu, przerysowywany po zmianie motywu lub skali ekranu.

    make_svg(fg, accent) zwraca SVG. Bez obsługi SVG obrazek pozostaje pusty.
    """
    img = Gtk.Image(**props)
    drawn = []

    def draw(*_):
        c = img.get_style_context().get_color(Gtk.StateFlags.NORMAL)
        light_text = 0.299 * c.red + 0.587 * c.green + 0.114 * c.blue > 0.5
        fg = "#%02x%02x%02x" % tuple(round(v * 255) for v in (c.red, c.green, c.blue))
        key = (fg, img.get_scale_factor())
        if drawn == [key]:
            return
        drawn[:] = [key]
        svg = make_svg(fg, (brand.DARK if light_text else brand.LIGHT)["accent"])
        pix = svg_pixbuf(svg, height * key[1])
        try:
            img.set_from_surface(Gdk.cairo_surface_create_from_pixbuf(pix, key[1], None) if pix else None)
        except (TypeError, NotImplementedError, ImportError):   # brak python3-gi-cairo
            img.set_from_pixbuf(svg_pixbuf(svg, height))
    img.connect("style-updated", draw)
    img.connect("notify::scale-factor", draw)
    draw()
    return img


def apply_style():
    """Jeden wygląd niezależnie od motywu systemu: ciemna Adwaita (wbudowana w GTK) i własny arkusz CSS."""
    st = Gtk.Settings.get_default()
    st.set_property("gtk-theme-name", "Adwaita")
    st.set_property("gtk-application-prefer-dark-theme", True)
    css = Gtk.CssProvider()
    css.load_from_data(style.CSS.encode("utf-8"))
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)


def add_class(widget, *names):
    for n in names:
        widget.get_style_context().add_class(n)
    return widget


def set_app_icon():
    icons = [p for p in (svg_pixbuf(brand.icon_svg(), s) for s in (16, 24, 32, 48, 64, 128)) if p]
    if icons:
        Gtk.Window.set_default_icon_list(icons)
    else:
        Gtk.Window.set_default_icon_name("security-high")


# ---------------------------------------------------------------------------
# Okno główne
# ---------------------------------------------------------------------------
class MainWindow(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="NetAudit")
        self.set_default_size(1320, 820)
        self.job = None
        self.scan = None
        self.current_profile = None
        self.last_scan_id = None
        self._host_idx = None
        self.sev_filter = None
        self._guard = False
        self.tables = {}                     # układ kolumn: nazwa tabeli -> (widok, kolumny)
        self.columns_dirty = set()
        self.columns_timer = 0
        self.connect("delete-event", lambda *_: self.save_columns())
        self.privileged = nmap_privileged()

        hb = Gtk.HeaderBar(show_close_button=True, title=f"NetAudit {na.VERSION}",
                           subtitle="Skaner bezpieczeństwa sieci i serwerów")
        about = Gtk.Button.new_from_icon_name("help-about-symbolic", Gtk.IconSize.BUTTON)
        about.set_tooltip_text("O programie i historia wersji")
        about.connect("clicked", self.on_about)
        hb.pack_end(about)
        lang_btn = Gtk.MenuButton(label=i18n.lang().upper())
        lang_btn.set_tooltip_text("Język / Language")
        menu = Gtk.Menu()
        for code, name in [("auto", "Automatycznie (język systemu) / Automatic (system language)"),
                           ("pl", "Polski"), ("en", "English")]:
            item = Gtk.MenuItem(label=name)
            item.connect("activate", self.on_lang, code)
            menu.append(item)
        menu.show_all()
        lang_btn.set_popup(menu)
        hb.pack_end(lang_btn)
        self.set_titlebar(hb)

        hb.pack_start(logo_image(brand.logo_svg, 28, margin_end=8))

        self.job_btn = Gtk.Button(relief=Gtk.ReliefStyle.NONE)
        jb = Gtk.Box(spacing=6)
        self.job_spin = Gtk.Spinner()
        self.job_lbl = Gtk.Label()
        jb.pack_start(self.job_spin, False, False, 0)
        jb.pack_start(self.job_lbl, False, False, 0)
        self.job_btn.add(jb)
        self.job_btn.set_tooltip_text("Pokaż postęp skanu")
        self.job_btn.connect("clicked", lambda *_: self.pages.set_visible_child_name("scan"))
        self.job_btn.set_no_show_all(True)
        jb.show_all()
        hb.pack_start(self.job_btn)

        self.pages = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        self.build_main()
        scan_page = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL, position=380)
        scan_page.pack1(self.build_sidebar(), resize=False, shrink=False)
        scan_page.pack2(self.scan_stack, resize=True, shrink=False)
        self.pages.add_titled(scan_page, "scan", T("Skanowanie"))
        self.pages.add_titled(self.build_domains_page(), "domains", T("Domeny"))
        self.pages.add_titled(self.build_results_page(), "results", T("Wyniki"))
        self.pages.add_titled(self.build_hosts_page(), "hosts", T("Hosty"))
        self.pages.connect("notify::visible-child-name", self.on_page_changed)
        sw_ = Gtk.StackSwitcher(stack=self.pages)
        hb.set_custom_title(sw_)
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        root.pack_start(self.pages, True, True, 0)
        root.pack_end(self.build_powered_by(), False, False, 0)
        self.add(root)

        self.cvedb_info = None
        self.load_form(load_settings())
        translate_tree(self)
        self.refresh_cvedb()
        self.refresh_privileges()
        self.refresh_history()
        self.show_all()
        self.update_form_sensitivity()
        self.privbar.set_visible(not self.privileged)
        self.res_stack.set_visible_child_name("empty")
        self.scan_stack.set_visible_child_name("idle")
        self.refresh_profiles()

    def build_powered_by(self):
        box = Gtk.Box(spacing=5, halign=Gtk.Align.END)
        label = Gtk.Label()
        label.set_markup("<span size='x-small'>powered by</span>")
        box.pack_start(label, False, False, 0)
        box.pack_start(logo_image(lambda fg, _accent: brand.ti_svg(fg), 15), False, False, 0)
        link = Gtk.Button(halign=Gtk.Align.END, margin_end=6, margin_bottom=2, relief=Gtk.ReliefStyle.NONE)
        link.add(box)
        add_class(link, "powered")
        link.set_tooltip_text("Otwórz stronę tandi.pl")
        link.connect("clicked", lambda *_: Gio.AppInfo.launch_default_for_uri(COMPANY_URL, None))
        link.connect("realize", lambda b: b.get_event_window().set_cursor(
            Gdk.Cursor.new_from_name(b.get_display(), "pointer")))
        return link

    # ---------------- panel boczny ----------------
    def build_sidebar(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=14)

        pt = Gtk.Label(xalign=0)
        pt.set_markup("<b>Profile skanów</b>")
        add_class(pt, "mono")
        box.pack_start(pt, False, False, 0)
        self.profiles = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.profiles.set_placeholder(Gtk.Label(label="Brak profili – wypełnij formularz i kliknij „Zapisz jako profil”",
                                                wrap=True, max_width_chars=34, margin=10))
        self.profiles.set_header_func(self._profile_header)
        self.profiles.connect("row-activated", self.on_profile_row)
        psw = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        psw.set_min_content_height(150)
        psw.add(self.profiles)
        pf = Gtk.Frame()
        pf.add(psw)
        box.pack_start(pf, False, False, 0)
        pbx = Gtk.Box(spacing=6)
        b = Gtk.Button(label="Zapisz jako profil…")
        b.connect("clicked", lambda *_: self.on_save_profile())
        pbx.pack_start(b, True, True, 0)
        self.b_fav = Gtk.Button(label="★")
        self.b_fav.set_tooltip_text("Dodaj do ulubionych / usuń z ulubionych")
        self.b_fav.connect("clicked", lambda *_: self.on_toggle_favorite())
        pbx.pack_start(self.b_fav, False, False, 0)
        self.b_pdel = Gtk.Button.new_from_icon_name("user-trash-symbolic", Gtk.IconSize.BUTTON)
        self.b_pdel.set_tooltip_text("Usuń zaznaczony profil")
        self.b_pdel.connect("clicked", lambda *_: self.on_delete_profile())
        pbx.pack_start(self.b_pdel, False, False, 0)
        box.pack_start(pbx, False, False, 0)
        box.pack_start(Gtk.Separator(), False, False, 4)

        title = Gtk.Label(xalign=0)
        title.set_markup("<b>Nowy skan</b>")
        add_class(title, "mono")
        box.pack_start(title, False, False, 0)

        g = Gtk.Grid(column_spacing=10, row_spacing=0)
        r = 0

        def row(label, widget):
            nonlocal r
            lbl = Gtk.Label(label=label, xalign=1)
            lbl.get_style_context().add_class("dim-label")
            for w in (lbl, widget):
                w.set_margin_top(4)
                w.set_margin_bottom(4)
            g.attach(lbl, 0, r, 1, 1)
            widget.row_label = lbl
            lbl.set_no_show_all(True)
            lbl.show()
            widget.set_hexpand(True)
            g.attach(widget, 1, r, 1, 1)
            r += 1

        self.e_name = Gtk.Entry(placeholder_text="np. Biuro – VLAN 10")
        row("Nazwa", self.e_name)
        self.e_targets = Gtk.Entry(placeholder_text="192.168.1.0/24  10.0.5.10-50")
        self.e_targets.set_tooltip_text("Adresy, zakresy lub podsieci oddzielone spacją lub przecinkiem")
        self.e_targets.connect("activate", lambda *_: self.on_start())
        row("Cele", self.e_targets)
        self.c_ports = Gtk.ComboBoxText()
        for pid, txt in PORT_PRESETS:
            self.c_ports.append(pid, txt)
        self.c_ports.connect("changed", lambda *_: self.update_form_sensitivity())
        row("Porty", self.c_ports)
        self.e_ports = Gtk.Entry(placeholder_text="22,80,443,445,3389,8000-8100")
        row("", self.e_ports)
        self.e_extra = Gtk.Entry(placeholder_text="dodatkowo, np. 4758,8443 (panele na własnych portach)")
        self.e_extra.set_tooltip_text("Porty sprawdzane oprócz wybranego zestawu – np. niestandardowe porty paneli "
                                      "(DSM, routery), które przekierowujesz na routerze.")
        row("Dodatkowo", self.e_extra)
        self.e_exclude = Gtk.Entry(placeholder_text="np. 192.168.1.1, 192.168.1.250")
        self.e_exclude.set_tooltip_text("Urządzenia, których nie skanować (np. stare drukarki, sterowniki PLC)")
        row("Pomiń", self.e_exclude)
        self.c_timing = Gtk.ComboBoxText()
        for t, txt in [("2", "Ostrożne – dla delikatnych urządzeń"), ("3", "Normalne"), ("4", "Szybkie")]:
            self.c_timing.append(t, txt)
        row("Tempo", self.c_timing)
        self.c_dns = Gtk.ComboBoxText()
        for d, txt in [("system", "Z systemowego DNS"), ("server", "Z wskazanego serwera DNS"),
                       ("none", "Bez nazw – zero zapytań DNS")]:
            self.c_dns.append(d, txt)
        self.c_dns.set_tooltip_text("Skąd brać nazwy hostów. Jeśli Twój system używa publicznego DNS "
                                    "(np. 8.8.8.8), wskaż serwer wewnętrzny albo wyłącz nazwy.")
        self.c_dns.connect("changed", lambda *_: self.update_form_sensitivity())
        row("Nazwy", self.c_dns)
        self.c_disc = Gtk.ComboBoxText()
        for d, txt in [("auto", "Automatycznie"), ("pn", "Zawsze skanuj (pomiń ping, -Pn)"),
                       ("ping", "Tylko hosty odpowiadające na ping")]:
            self.c_disc.append(d, txt)
        self.c_disc.set_tooltip_text(
            "Zanim nmap przeskanuje porty, sprawdza, czy host żyje (ping, porty 80/443). Zapory w internecie zwykle "
            "to blokują i host wygląda na wyłączony.\nAutomatycznie: pomija sprawdzenie dla pojedynczych adresów, "
            "nazw domen i adresów publicznych; dla podsieci w LAN je zostawia (tam działa niezawodnie i oszczędza czas).")
        row("Hosty", self.c_disc)
        self.c_context = Gtk.ComboBoxText()
        for v, txt in [("auto", "Automatycznie – wg adresu"), ("internet", "Jak w internecie – wyższe wagi"),
                       ("lan", "Sieć wewnętrzna – niższe wagi za ekspozycję")]:
            self.c_context.append(v, txt)
        self.c_context.set_tooltip_text(
            "Jak oceniać wagi, które zależą od tego, kto może się dostać. Automatycznie: adresy publiczne jak w "
            "internecie, prywatne łagodniej. Jak w internecie: traktuj wszystko jak wystawione na zewnątrz. "
            "Sieć wewnętrzna: obniż o stopień wagi za samą dostępność (bazy, RDP, FTP/Telnet, panele). Realne luki, "
            "wystawione pliki i usługi bez hasła (Redis, Docker API) zostają bez zmian.")
        row("Kontekst", self.c_context)
        self.c_stmo = Gtk.ComboBoxText()
        for v, txt in [("", "Bez limitu"), ("2m", "2 minuty"), ("5m", "5 minut"), ("10m", "10 minut"),
                       ("30m", "30 minut")]:
            self.c_stmo.append(v or "none", txt)
        self.c_stmo.set_tooltip_text(
            "Maksymalny czas pojedynczego skryptu nmapa na jednym hoście. Pod koniec skanu nmap pokazuje 99%, "
            "dopóki nie skończy się ostatni skrypt – limit ucina skrypty, które ciągną się zbyt długo "
            "(ich wynik jest wtedy niepełny).")
        row("Limit skryptu", self.c_stmo)
        self.e_dns = Gtk.Entry(placeholder_text="np. 192.168.10.5 (kontroler domeny)")
        row("", self.e_dns)
        box.pack_start(g, False, False, 0)

        self.k_os = Gtk.CheckButton(label="Rozpoznaj system operacyjny")
        self.k_udp = Gtk.CheckButton(label="Sprawdź SNMP i IPMI (UDP)")
        self.k_fp = Gtk.CheckButton(label="Rozpoznawaj produkty i urządzenia (jak atakujący)")
        self.k_fp.set_tooltip_text(
            "Rozpoznaje NAS-y, routery, bramy VPN, Exchange, ESXi, panele i aplikacje WWW po stronie logowania "
            "i nagłówkach – tak jak robią to skanery atakujących. Pokazuje luki z katalogu KEV dla produktu "
            "nawet bez znajomości wersji, a gdy wersję da się odczytać – CVE i koniec wsparcia. "
            "1–3 zapytania na każdą stronę WWW.")
        self.k_exp = Gtk.CheckButton(label="Sprawdzaj listowanie katalogów i wystawione pliki")
        self.k_exp.set_tooltip_text(
            "Na każdej stronie WWW sprawdza, czy katalogi pokazują listę plików („Index of /”), czy są dostępne pliki "
            "typu .env, .git, phpinfo, oraz testy zależne od rozpoznanej aplikacji (np. osTicket: czy include/ "
            "jest zablokowany, czy został katalog setup/, czy panel /scp jest dostępny z internetu). "
            "Sprawdza też ogólne błędy konfiguracji serwera niezależnie od aplikacji: kopie plików konfiguracyjnych "
            "(.bak, ~, .old), pliki ukryte (.htaccess, .htpasswd, .git, .svn), pliki z hasłami (config.json, "
            "sftp.json, web.config), zrzuty baz i archiwa, logi oraz to, czy serwer w ogóle wykonuje PHP. "
            "Ok. 100–130 zapytań na stronę, potwierdzanych treścią odpowiedzi – bezpieczne także dla urządzeń w LAN.")
        self.k_redact = Gtk.CheckButton(label="Maskuj hasła i klucze w dowodach")
        self.k_redact.set_tooltip_text(
            "Hasła, klucze i tokeny znalezione w wystawionych plikach są w raporcie zastępowane kropkami. "
            "Wyłącz, jeśli chcesz zobaczyć, jakie dokładnie hasło wyciekło – raport dostanie wtedy wyraźne "
            "ostrzeżenie, a plik trzeba przechowywać bezpiecznie.")
        for k in (self.k_os, self.k_udp, self.k_fp, self.k_exp, self.k_redact):
            box.pack_start(k, False, False, 0)
        cr = Gtk.Box(spacing=8)
        cr.pack_start(Gtk.Label(label="Podatności (CVE)"), False, False, 0)
        self.c_cve = Gtk.ComboBoxText()
        for cid, txt in [("none", "Nie sprawdzaj"), ("local", "Lokalna baza (offline)"),
                         ("vulners", "vulners.com (online)")]:
            self.c_cve.append(cid, txt)
        self.c_cve.set_tooltip_text(
            "Lokalna baza: wersje usług porównywane z NVD zapisanym na tym komputerze, nic nie wychodzi na zewnątrz.\n"
            "vulners.com: skrypt nmapa wysyła nazwy i wersje wykrytego oprogramowania do API vulners.com.")
        self.c_cve.connect("changed", lambda *_: self.update_form_sensitivity())
        cr.pack_start(self.c_cve, True, True, 0)
        box.pack_start(cr, False, False, 0)
        self.l_cve_warn = Gtk.Label(xalign=0, wrap=True, max_width_chars=40, margin_start=26)
        self.l_cve_warn.set_markup(
            f"<small><span foreground='{style.AMBER}'>Nazwy i wersje wykrytego oprogramowania zostaną wysłane "
            "do vulners.com. Serwis widzi przy tym publiczny adres IP Twojego łącza.</span></small>")
        self.l_cve_warn.set_no_show_all(True)
        box.pack_start(self.l_cve_warn, False, False, 0)
        cv = Gtk.Box(spacing=8, margin_start=26)
        cv.pack_start(Gtk.Label(label="Pokazuj od CVSS"), False, False, 0)
        self.s_cvss = Gtk.SpinButton.new_with_range(0, 10, 0.5)
        self.s_cvss.set_digits(1)
        cv.pack_start(self.s_cvss, False, False, 0)
        box.pack_start(cv, False, False, 0)
        dbrow = Gtk.Box(spacing=8, margin_start=26)
        self.l_cvedb = Gtk.Label(xalign=0, wrap=True, max_width_chars=24)
        self.l_cvedb.get_style_context().add_class("dim-label")
        self.b_cvedb = Gtk.Button(label="Aktualizuj")
        self.b_cvedb.set_valign(Gtk.Align.CENTER)
        self.b_cvedb.connect("clicked", lambda *_: self.on_update_cvedb())
        dbrow.pack_start(self.l_cvedb, True, True, 0)
        dbrow.pack_end(self.b_cvedb, False, False, 0)
        box.pack_start(dbrow, False, False, 0)

        box.pack_start(self.build_web_section(), False, False, 0)
        box.pack_start(self.build_mail_section(), False, False, 0)

        self.privbar = Gtk.InfoBar(message_type=Gtk.MessageType.WARNING)
        pl = Gtk.Label(xalign=0, wrap=True, max_width_chars=34)
        pl.set_text("Rozpoznawanie systemu i skan UDP wymagają, żeby nmap miał uprawnienia "
                    "do surowych gniazd. Wystarczy nadać je raz.")
        self.privbar.get_content_area().add(pl)
        self.privbar.add_button("Nadaj uprawnienia", 1)
        self.privbar.connect("response", self.on_grant_caps)
        self.privbar.set_no_show_all(True)
        pl.show()
        box.pack_start(self.privbar, False, False, 0)

        form_sw = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        form_sw.set_min_content_height(220)
        form_sw.add(box)
        top = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        top.pack_start(form_sw, True, True, 0)
        self.b_start = Gtk.Button(label="Rozpocznij skan", margin_start=14, margin_end=14,
                                  margin_top=8, margin_bottom=10)
        self.b_start.get_style_context().add_class("suggested-action")
        self.b_start.connect("clicked", lambda *_: self.on_start())
        top.pack_start(self.b_start, False, False, 0)

        return top

    def build_web_section(self):
        exp = Gtk.Expander()
        lbl = Gtk.Label()
        lbl.set_markup("<b>Serwery WWW i internetowe</b>")
        exp.set_label_widget(lbl)
        wb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_top=8, margin_start=4)

        def small(text, warn=False):
            l = Gtk.Label(xalign=0, wrap=True, max_width_chars=40, margin_start=26)
            color = style.AMBER if warn else None
            l.set_markup(f"<small>{'<span foreground=' + repr(color) + '>' if color else ''}{text}"
                         f"{'</span>' if color else ''}</small>")
            if not warn:
                l.get_style_context().add_class("dim-label")
            l.set_no_show_all(True)
            return l

        self.k_ipv6 = Gtk.CheckButton(label="Skanuj też IPv6 nazw domenowych")
        self.k_ipv6.set_tooltip_text("Dla celów podanych jako nazwa (np. vps.firma.pl) wykonuje drugi skan "
                                     "po adresie IPv6. Adresy IPv6 wpisane wprost są skanowane zawsze.")
        self.k_shodan = Gtk.CheckButton(label="Pokaż, co widzi Shodan (online)")
        self.k_shodan.set_tooltip_text(
            "Dla adresów publicznych pobiera z Shodan InternetDB porty, produkty i CVE, które Shodan przypisuje "
            "temu adresowi – to widzą atakujący korzystający z masowych skanerów. Wysyła do Shodana tylko sam "
            "adres IP; bez konta i klucza.")
        wb.pack_start(self.k_ipv6, False, False, 0)
        wb.pack_start(self.k_shodan, False, False, 0)

        g = Gtk.Grid(column_spacing=8, row_spacing=6, margin_top=4)
        self.c_tls = Gtk.ComboBoxText()
        for i, t in [("none", "Nie sprawdzaj"), ("nmap", "Podstawowo (nmap)"), ("testssl", "Pełny test (testssl.sh)")]:
            self.c_tls.append(i, t)
        self.c_tls.set_tooltip_text("Podstawowo: wersje protokołów, siła szyfrów, Heartbleed.\n"
                                    "Pełny test: testssl.sh – dziesiątki podatności TLS, certyfikat, ocena ogólna. "
                                    "Trwa 1–3 min na każdy port z TLS.")
        self.c_tls.connect("changed", lambda *_: self.update_form_sensitivity())
        g.attach(Gtk.Label(label="TLS", xalign=1), 0, 0, 1, 1)
        g.attach(self.c_tls, 1, 0, 1, 1)
        self.c_tls.set_hexpand(True)
        wb.pack_start(g, False, False, 0)
        self.l_tls_tool = small("testssl.sh nie jest zainstalowany: <tt>sudo apt install testssl.sh</tt>", warn=True)
        wb.pack_start(self.l_tls_tool, False, False, 0)

        self.k_http = Gtk.CheckButton(label="HTTP: nagłówki, wystawione pliki, panele")
        self.k_http.set_tooltip_text("Brak HTTPS i nagłówków bezpieczeństwa, dostępne repozytorium .git i kopie "
                                     "plików konfiguracyjnych, panele administracyjne, niebezpieczne metody, otwarte proxy. "
                                     "Wysyła ok. 4500 zapytań na każdy port WWW.")
        self.k_wp = Gtk.CheckButton(label="WordPress: wersja, wtyczki, użytkownicy")
        self.k_wp.set_tooltip_text("Wersja WordPressa, 100 najpopularniejszych wtyczek i motywów, wyliczanie "
                                   "użytkowników (ok. 400 zapytań na port). Z lokalną bazą CVE – także znane podatności wersji i wtyczek.")
        wb.pack_start(self.k_http, False, False, 0)
        wb.pack_start(self.k_wp, False, False, 0)

        g2 = Gtk.Grid(column_spacing=8, row_spacing=6, margin_top=4)
        self.c_nuclei = Gtk.ComboBoxText()
        for i, t in [("off", "Wyłączony"), ("quick", "Szybki profil"), ("full", "Wszystkie szablony HTTP")]:
            self.c_nuclei.append(i, t)
        self.c_nuclei.set_tooltip_text("Szybki: wycieki plików, błędy konfiguracji, panele, kopie zapasowe, "
                                       "WordPress, podatności z katalogu KEV (kilka minut na stronę).\n"
                                       "Wszystkie: kilka tysięcy szablonów, kilkanaście minut lub dłużej na stronę.")
        self.c_nuclei.connect("changed", lambda *_: self.update_form_sensitivity())
        self.c_nsev = Gtk.ComboBoxText()
        for i, t in [("info", "od informacyjnych"), ("low", "od niskich"), ("medium", "od średnich"),
                     ("high", "od wysokich")]:
            self.c_nsev.append(i, t)
        g2.attach(Gtk.Label(label="Nuclei", xalign=1), 0, 0, 1, 1)
        g2.attach(self.c_nuclei, 1, 0, 1, 1)
        g2.attach(Gtk.Label(label="Pokazuj", xalign=1), 0, 1, 1, 1)
        g2.attach(self.c_nsev, 1, 1, 1, 1)
        self.c_nuclei.set_hexpand(True)
        wb.pack_start(g2, False, False, 0)
        self.k_nlogin = Gtk.CheckButton(label="Także próby domyślnych haseł", margin_start=26)
        self.k_nlogin.set_tooltip_text("Szablony „default-login” próbują zalogować się domyślnymi hasłami do "
                                       "paneli. Może to zablokować konta lub wywołać alarmy.")
        wb.pack_start(self.k_nlogin, False, False, 0)
        self.l_nuclei_tool = small("nuclei nie jest zainstalowany – uruchom ponownie <tt>install.sh</tt> "
                                   "i wybierz instalację nucleia.", warn=True)
        wb.pack_start(self.l_nuclei_tool, False, False, 0)
        g3 = Gtk.Grid(column_spacing=8, row_spacing=6, margin_top=4)
        self.e_full = Gtk.Entry(placeholder_text="puste = wszystkie cele")
        self.e_full.set_tooltip_text("Nazwy lub adresy z pola „Cele”, dla których mają działać testssl.sh i nuclei. "
                                     "To najdłuższe testy. Pozostałe cele dostają podstawowy test TLS.")
        self.e_full.set_hexpand(True)
        g3.attach(Gtk.Label(label="Pełne testy tylko dla", xalign=1), 0, 0, 1, 1)
        g3.attach(self.e_full, 1, 0, 1, 1)
        wb.pack_start(g3, False, False, 0)
        note = small("Testy WWW wysyłają wiele zapytań – uruchamiaj je tylko na swoich serwerach. "
                     "Na serwerze z fail2ban/CrowdSec dodaj swój adres do wyjątków.")
        note.set_no_show_all(False)
        wb.pack_start(note, False, False, 0)
        exp.add(wb)
        self.web_exp = exp
        return exp

    def build_mail_section(self):
        exp = Gtk.Expander()
        lbl = Gtk.Label()
        lbl.set_markup("<b>Poczta i DNS domeny</b>")
        exp.set_label_widget(lbl)
        mb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_top=8, margin_start=4)
        self.k_mail = Gtk.CheckButton(label="Sprawdzaj pocztę i DNS domeny")
        self.k_mail.set_tooltip_text(
            "Na poziomie domeny: rekordy SPF, DMARC i DKIM (próba typowych selektorów), transfer strefy (AXFR) "
            "z serwerów nazw i to, czy serwery nazw działają jako otwarty resolver. Kilkadziesiąt zapytań DNS, "
            "bez skanowania portów. Pole „Cele” można zostawić puste – wtedy sprawdzana jest tylko domena.")
        self.k_mail.connect("toggled", lambda *_: self.update_form_sensitivity())
        mb.pack_start(self.k_mail, False, False, 0)
        g = Gtk.Grid(column_spacing=8, row_spacing=6, margin_start=26)
        self.e_mail_domains = Gtk.Entry(placeholder_text="np. firma.pl, firma.com")
        self.e_mail_domains.set_tooltip_text("Domeny do sprawdzenia, oddzielone spacją lub przecinkiem. Puste = nazwy "
                                             "domen wpisane w polu „Cele”.")
        self.e_mail_domains.set_hexpand(True)
        self.e_dkim = Gtk.Entry(placeholder_text="dodatkowe selektory, np. s2024, mailo")
        self.e_dkim.set_tooltip_text("Selektor DKIM zna tylko nadawca – odczytasz go z nagłówka "
                                     "„DKIM-Signature: … s=…” wysłanej wiadomości. Typowe selektory są sprawdzane zawsze.")
        g.attach(Gtk.Label(label="Domeny", xalign=1), 0, 0, 1, 1)
        g.attach(self.e_mail_domains, 1, 0, 1, 1)
        g.attach(Gtk.Label(label="DKIM", xalign=1), 0, 1, 1, 1)
        g.attach(self.e_dkim, 1, 1, 1, 1)
        mb.pack_start(g, False, False, 0)
        self.k_mail_relay = Gtk.CheckButton(label="Test open relay (rozmowa z serwerem poczty)", margin_start=26)
        self.k_mail_relay.set_tooltip_text(
            "Łączy się z każdym serwerem MX domeny na porcie 25 i pyta, czy przyjmie wiadomość od obcego nadawcy "
            "do obcego adresata (example.com). Rozmowa jest przerywana przed wysłaniem treści – żadna wiadomość nie "
            "wychodzi. To lekki test aktywny: uruchamiaj go tylko dla swoich serwerów. Wielu dostawców internetu "
            "blokuje wychodzący port 25 – wtedy wynik będzie „nieosiągalny”.")
        mb.pack_start(self.k_mail_relay, False, False, 0)
        self.k_sub = Gtk.CheckButton(label="Powiadamiaj o nowych subdomenach")
        self.k_sub.set_tooltip_text(
            "Przy każdym skanie sprawdza, czy w domenie są nowe subdomeny, i pokazuje je w wynikach. Zgłasza też "
            "porzucone rekordy CNAME. Nowych nazw nie skanuje i nie dopisuje do zakładki „Domeny”. Żeby je przeskanować, "
            "wyszukaj je w „Domenach” i przenieś do skanu. Pierwszy skan tylko zapamiętuje obecne nazwy.")
        self.k_sub.connect("toggled", lambda *_: self.update_form_sensitivity())
        mb.pack_start(self.k_sub, False, False, 0)
        gs = Gtk.Grid(column_spacing=8, row_spacing=6, margin_start=26)
        self.e_sub = Gtk.Entry(placeholder_text="np. example.com")
        self.e_sub.set_hexpand(True)
        gs.attach(Gtk.Label(label="Domeny", xalign=1), 0, 0, 1, 1)
        gs.attach(self.e_sub, 1, 0, 1, 1)
        mb.pack_start(gs, False, False, 0)
        self.k_sub_ct = Gtk.CheckButton(label="Pytaj też crt.sh (wysyła nazwę domeny na zewnątrz)", margin_start=26)
        self.k_sub_ct.set_tooltip_text("Publiczny rejestr wystawionych certyfikatów. Serwis crt.sh zobaczy nazwę domeny "
                                       "i Twój adres IP przy każdym skanie.")
        mb.pack_start(self.k_sub_ct, False, False, 0)
        exp.add(mb)
        self.mail_exp = exp
        return exp

    def load_form(self, s):
        self.e_name.set_text(s.get("name", ""))
        self.e_targets.set_text(" ".join(s.get("targets", [])))
        self.c_ports.set_active_id(s.get("ports", "1000"))
        self.e_ports.set_text(s.get("custom_ports", ""))
        self.e_extra.set_text(s.get("extra_ports", ""))
        self.e_exclude.set_text(", ".join(s.get("exclude", [])))
        self.c_timing.set_active_id(s.get("timing", "4"))
        self.k_os.set_active(s.get("os", True))
        self.k_udp.set_active(s.get("udp", False))
        self.c_cve.set_active_id(s.get("cve_source") or ("local" if s.get("cve") else "none"))
        self.c_dns.set_active_id(s.get("dns", "system"))
        self.c_disc.set_active_id(s.get("discovery", "auto"))
        self.c_stmo.set_active_id(s.get("script_timeout", "10m") or "none")
        self.c_context.set_active_id(s.get("context") or ("auto" if s.get("public", True) else "lan"))
        self.k_fp.set_active(s.get("fingerprint", True))
        self.k_exp.set_active(s.get("exposure", True))
        self.k_redact.set_active(s.get("redact", True))
        self.k_shodan.set_active(s.get("shodan", False))
        self.k_ipv6.set_active(s.get("ipv6", False))
        self.c_tls.set_active_id(s.get("tls", "none"))
        self.k_http.set_active(s.get("http", False))
        self.k_wp.set_active(s.get("wp", False))
        self.c_nuclei.set_active_id(s.get("nuclei", "off"))
        self.c_nsev.set_active_id(s.get("nuclei_sev", "low"))
        self.k_nlogin.set_active(s.get("nuclei_login", False))
        self.e_full.set_text(", ".join(s.get("full_names") or []))
        if any(s.get(k) for k in ("http", "wp", "ipv6")) or s.get("tls", "none") != "none" \
                or s.get("nuclei", "off") != "off":
            self.web_exp.set_expanded(True)
        self.k_mail.set_active(s.get("mail", False))
        self.e_mail_domains.set_text(", ".join(s.get("mail_domains", [])))
        self.e_dkim.set_text(", ".join(s.get("dkim_selectors", [])))
        self.k_mail_relay.set_active(s.get("mail_relay", False))
        self.k_sub.set_active(bool(s.get("subdomains")))
        self.e_sub.set_text(", ".join(s.get("subdomains") or []))
        self.k_sub_ct.set_active(s.get("subdomains_ct", False))
        self.mail_exp.set_expanded(bool(s.get("mail") or s.get("subdomains")))
        self.e_dns.set_text(s.get("dns_server", ""))
        self.s_cvss.set_value(s.get("min_cvss", 7.0))

    def update_form_sensitivity(self):
        running = self.job is not None
        for w in (self.e_name, self.e_targets, self.c_ports, self.e_exclude, self.c_timing, self.c_dns, self.c_disc,
                  self.c_stmo, self.profiles, self.b_pdel, self.b_fav):
            w.set_sensitive(not running)
        for w in (self.c_context, self.k_ipv6, self.c_tls, self.k_http, self.k_wp, self.c_nuclei, self.k_fp,
                  self.k_shodan, self.k_exp, self.k_redact, self.k_mail, self.k_sub):
            w.set_sensitive(not running)
        for w in (self.e_mail_domains, self.e_dkim, self.k_mail_relay):
            w.set_sensitive(self.k_mail.get_active() and not running)
        for w in (self.e_sub, self.k_sub_ct):
            w.set_sensitive(self.k_sub.get_active() and not running)
        nuc = self.c_nuclei.get_active_id() or "off"
        self.e_full.set_sensitive((nuc != "off" or self.c_tls.get_active_id() == "testssl") and not running)
        self.c_nsev.set_sensitive(nuc != "off" and not running)
        self.k_nlogin.set_sensitive(nuc != "off" and not running)
        self.l_tls_tool.set_visible(self.c_tls.get_active_id() == "testssl" and not ext.testssl_path())
        self.l_nuclei_tool.set_visible(nuc != "off" and not ext.nuclei_path())
        src = self.c_cve.get_active_id() or "none"
        self.c_cve.set_sensitive(not running)
        if hasattr(self, "b_repeat"):
            self.b_repeat.set_sensitive(not running)
        self.l_cve_warn.set_visible(src == "vulners")
        self.b_cvedb.set_sensitive(not running)
        self.e_dns.set_visible(self.c_dns.get_active_id() == "server")
        self.e_dns.set_sensitive(not running)
        self.e_ports.set_visible(self.c_ports.get_active_id() == "custom")
        self.e_extra.set_visible(self.c_ports.get_active_id() in ("100", "1000"))
        for w in (self.e_ports, self.e_extra, self.e_dns):
            w.row_label.set_visible(w.get_visible())
        self.e_extra.set_sensitive(not running)
        self.e_ports.set_sensitive(not running)
        self.k_os.set_sensitive(self.privileged and not running)
        self.k_udp.set_sensitive(self.privileged and not running)
        self.s_cvss.set_sensitive(src != "none" and not running)

    def refresh_privileges(self):
        self.privileged = nmap_privileged()
        self.privbar.set_visible(not self.privileged)
        tip = None if self.privileged else "Wymaga nadania uprawnień nmapowi (patrz komunikat niżej)"
        self.k_os.set_tooltip_text(tip)
        self.k_udp.set_tooltip_text(tip)
        self.update_form_sensitivity()

    def on_grant_caps(self, bar, resp):
        nm = nmap_path()
        if not nm:
            self.error("Nie znaleziono programu nmap. Zainstaluj go poleceniem: sudo apt install nmap")
            return

        def work():
            rc = subprocess.run(["pkexec", "setcap", CAPS, nm]).returncode
            GLib.idle_add(done, rc)

        def done(rc):
            self.refresh_privileges()
            if rc != 0 or not self.privileged:
                self.error("Nie udało się nadać uprawnień. Możesz to zrobić ręcznie:\n\n"
                           f"sudo setcap {CAPS} {nm}")

        threading.Thread(target=work, daemon=True).start()

    # ---------------- panel główny ----------------
    def build_main(self):
        self.scan_stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        self.res_stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        idle = Gtk.Label(justify=Gtk.Justification.CENTER, wrap=True, max_width_chars=60)
        idle.set_markup("<big>Wybierz profil albo wypełnij formularz i rozpocznij skan</big>\n\n"
                        f"<span foreground='{style.MUTED}'>Skan działa w tle – w tym czasie możesz przeglądać wyniki "
                        "i hosty w pozostałych zakładkach.</span>")
        idle_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=28, valign=Gtk.Align.CENTER)
        idle_box.pack_start(logo_image(brand.logo_svg, 72), False, False, 0)
        idle_box.pack_start(idle, False, False, 0)
        self.scan_stack.add_named(idle_box, "idle")
        empty = Gtk.Label(justify=Gtk.Justification.CENTER)
        empty.set_markup("<big>Wybierz skan z historii po lewej</big>")
        self.res_stack.add_named(empty, "empty")

        # postęp
        pb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=18)
        self.l_stage = Gtk.Label(xalign=0, wrap=True, selectable=True)
        add_class(self.l_stage, "mono")
        self.l_elapsed = Gtk.Label(xalign=1)
        self.l_elapsed.get_style_context().add_class("dim-label")
        top = Gtk.Box(spacing=10)
        top.pack_start(self.l_stage, True, True, 0)
        top.pack_end(self.l_elapsed, False, False, 0)
        pb.pack_start(top, False, False, 0)
        self.progress = Gtk.ProgressBar(show_text=True)
        pb.pack_start(self.progress, False, False, 0)
        self.log = Gtk.TextView(editable=False, monospace=True, cursor_visible=False,
                                wrap_mode=Gtk.WrapMode.CHAR, left_margin=8, top_margin=6)
        add_class(self.log, "mono", "term")
        lsw = Gtk.ScrolledWindow()
        lsw.add(self.log)
        lf = Gtk.Frame()
        lf.add(lsw)
        pb.pack_start(lf, True, True, 0)
        lb = Gtk.Box(spacing=8)
        cp = Gtk.Button(label="Kopiuj log do schowka")
        cp.connect("clicked", self.on_copy_log)
        of = Gtk.Button(label="Otwórz folder z logami")
        of.connect("clicked", lambda *_: Gio.AppInfo.launch_default_for_uri(GLib.filename_to_uri(RAW_DIR), None)
                   if os.path.isdir(RAW_DIR) else None)
        lb.pack_end(cp, False, False, 0)
        lb.pack_end(of, False, False, 0)
        self.b_show_last = Gtk.Button(label="Pokaż wyniki")
        self.b_show_last.get_style_context().add_class("suggested-action")
        self.b_show_last.connect("clicked", lambda *_: self.open_scan_id(self.last_scan_id))
        self.b_show_last.set_no_show_all(True)
        lb.pack_start(self.b_show_last, False, False, 0)
        pb.pack_start(lb, False, False, 0)
        self.scan_stack.add_named(pb, "progress")

        # wyniki
        rb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=18)
        self.l_title = Gtk.Label(xalign=0, selectable=True, ellipsize=Pango.EllipsizeMode.END)
        add_class(self.l_title, "mono")
        self.l_sub = Gtk.Label(xalign=0, wrap=True)
        self.l_sub.get_style_context().add_class("dim-label")
        rb.pack_start(self.l_title, False, False, 0)
        rb.pack_start(self.l_sub, False, False, 0)

        sev_row = Gtk.Box(spacing=8)
        self.sev_buttons = {}
        for s in na.SEV[:4]:
            b = Gtk.ToggleButton()
            b.add(Gtk.Label())
            b.set_tooltip_text(f"Pokaż tylko: {s.lower()}")
            b.connect("toggled", self.on_sev_toggle, s)
            self.sev_buttons[s] = b
            sev_row.pack_start(b, False, False, 0)
        rb.pack_start(sev_row, False, False, 0)

        tb = Gtk.Box(spacing=8)
        self.search = Gtk.SearchEntry(placeholder_text="Szukaj adresu, usługi, problemu…", width_chars=34)
        self.search.connect("search-changed", lambda *_: self.refilter())
        tb.pack_start(self.search, False, False, 0)
        self.k_new = Gtk.CheckButton(label="Tylko nowe od poprzedniego skanu")
        self.k_new.connect("toggled", lambda *_: self.refilter())
        tb.pack_start(self.k_new, False, False, 0)
        more = Gtk.MenuButton(label="Więcej")
        mm = Gtk.Menu()
        for label, cb in [("Zapisz jako profil…", self.on_save_profile_from_scan),
                          ("Wczytaj parametry do formularza", self.on_load_scan_params),
                          ("Eksport JSON…", self.on_export_json), ("Usuń skan", self.on_delete)]:
            it = Gtk.MenuItem(label=label)
            it.connect("activate", cb)
            mm.append(it)
        mm.show_all()
        more.set_popup(mm)
        tb.pack_end(more, False, False, 0)
        b = Gtk.Button(label="Raport HTML…")
        b.connect("clicked", self.on_export_html)
        tb.pack_end(b, False, False, 0)
        self.b_repeat = Gtk.Button(label="Powtórz skan")
        self.b_repeat.set_tooltip_text("Uruchamia skan ponownie z tymi samymi parametrami")
        self.b_repeat.get_style_context().add_class("suggested-action")
        self.b_repeat.connect("clicked", self.on_repeat)
        tb.pack_end(self.b_repeat, False, False, 0)
        rb.pack_start(tb, False, False, 0)

        self.nb = Gtk.Notebook()
        # znaleziska: sev, ip, host, port, title, detail, new, rank, color, tooltip, ipkey, newtxt
        self.f_store = Gtk.ListStore(str, str, str, str, str, str, bool, int, str, str, str, str, str, int)
        self.f_filter = self.f_store.filter_new()
        self.f_filter.set_visible_func(self.visible_finding)
        self.f_view = Gtk.TreeView(model=Gtk.TreeModelSort(model=self.f_filter))
        self.f_view.set_tooltip_column(9)
        self.f_view.set_enable_search(False)
        self.add_sev_column(self.f_view)
        for title, idx, sort, width in [("Adres", 1, 10, 126), ("Nazwa", 2, 2, 110), ("Port", 3, 3, 88),
                                         ("", 11, 6, 58), ("Problem", 4, 4, 300)]:
            rnd = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END)
            if idx == 11:
                rnd.set_property("foreground", style.OK)
                rnd.set_property("weight", 700)
            c = Gtk.TreeViewColumn(title, rnd, text=idx)
            c.set_sort_column_id(sort)
            c.set_fixed_width(width)
            self.f_view.append_column(c)
        rd = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END, foreground=style.MUTED)
        cd = Gtk.TreeViewColumn("Szczegóły", rd, text=5)
        cd.set_expand(True)
        self.f_view.append_column(cd)
        self.setup_columns(self.f_view, "findings", ["sev", "ip", "host", "port", "new", "title", "detail"],
                           mono=("ip", "host", "port"))
        self.lbl_tab_f = Gtk.Label(label="Znaleziska")
        self.nb.append_page(self.details_pane(self.f_view, self.f_store, lambda: self.scan_hosts()), self.lbl_tab_f)

        # hosty: label, name, vendor, os, count, color, color_set, ipkey
        self.h_store = Gtk.TreeStore(str, str, str, str, str, str, bool, str)
        self.h_view = Gtk.TreeView(model=self.h_store)
        for title, idx, sort in [("Adres / port", 0, 7), ("Nazwa / usługa", 1, 1),
                                 ("Producent (MAC)", 2, 2), ("System (zgadywany)", 3, 3)]:
            rnd = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END)
            c = Gtk.TreeViewColumn(title, rnd, text=idx)
            c.set_sort_column_id(sort)
            c.set_fixed_width(170)
            c.set_expand(idx == 3)
            self.h_view.append_column(c)
        rc = Gtk.CellRendererText(xalign=0.5, weight=700, foreground=style.DEEP)
        cc = Gtk.TreeViewColumn("Problemy", rc, text=4, background=5, background_set=6, foreground_set=6)
        cc.set_fixed_width(100)
        self.h_view.append_column(cc)
        self.setup_columns(self.h_view, "hosts", ["ip", "host", "vendor", "os", "count"], mono=("ip",))
        self.lbl_tab_h = Gtk.Label(label="Hosty")
        self.nb.append_page(self.scrolled(self.h_view), self.lbl_tab_h)

        # rozwiązane
        self.r_store = Gtk.ListStore(str, str, str, str, str, str, bool, int, str, str, str, str, str, int)
        self.r_view = Gtk.TreeView(model=self.r_store)
        self.r_view.set_tooltip_column(9)
        self.add_sev_column(self.r_view)
        for title, idx, width in [("Adres", 1, 126), ("Port", 3, 88), ("Problem", 4, 340), ("Szczegóły", 5, 200)]:
            c = Gtk.TreeViewColumn(title, Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END), text=idx)
            c.set_fixed_width(width)
            c.set_expand(idx == 5)
            self.r_view.append_column(c)
        self.setup_columns(self.r_view, "resolved", ["sev", "ip", "port", "title", "detail"], mono=("ip", "port"))
        self.lbl_tab_r = Gtk.Label(label="Rozwiązane")
        self.nb.append_page(self.details_pane(self.r_view, self.r_store, lambda: self.scan_hosts()), self.lbl_tab_r)

        self.scan_log = Gtk.TextView(editable=False, monospace=True, cursor_visible=False,
                                     wrap_mode=Gtk.WrapMode.CHAR, left_margin=8, top_margin=6)
        add_class(self.scan_log, "mono", "term")
        self.nb.append_page(self.scrolled(self.scan_log), Gtk.Label(label="Log skanu"))

        # trend: kolejne skany tych samych celów; kolumny: data, nazwa, hosty, K, W, Ś, N, nowe, rozwiązane, id
        self.t_store = Gtk.ListStore(str, str, str, str, str, str, str, str, str, str)
        self.t_view = Gtk.TreeView(model=self.t_store)
        for i, (title, color) in enumerate([("Data", None), ("Skan", None), ("Hosty", None),
                                            ("Krytyczne", SEV_COLOR["KRYTYCZNE"]), ("Wysokie", SEV_COLOR["WYSOKIE"]),
                                            ("Średnie", SEV_COLOR["ŚREDNIE"]), ("Niskie", SEV_COLOR["NISKIE"]),
                                            ("Nowe", None), ("Rozwiązane", None)]):
            r = Gtk.CellRendererText(xalign=0 if i < 2 else 0.5)
            if color:
                r.set_property("foreground", color)
                r.set_property("weight", 700)
            c = Gtk.TreeViewColumn(title, r, text=i)
            c.set_expand(i == 1)
            self.t_view.append_column(c)
        self.setup_columns(self.t_view, "trend", ["date", "scan", "hosts", "crit", "high", "medium", "low", "new",
                                                  "resolved"], mono=("date",))
        self.t_view.connect("row-activated", lambda v, path, col: self.open_scan_id(self.t_store[path][9]))
        tbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        tl = Gtk.Label(xalign=0, margin=6, wrap=True)
        tl.set_markup("<small>Kolejne skany tych samych celów – od najnowszego. Dwuklik otwiera skan.</small>")
        tl.get_style_context().add_class("dim-label")
        tbox.pack_start(tl, False, False, 0)
        tbox.pack_start(self.scrolled(self.t_view), True, True, 0)
        self.lbl_tab_t = Gtk.Label(label="Trend")
        self.nb.append_page(tbox, self.lbl_tab_t)

        rb.pack_start(self.nb, True, True, 0)
        self.res_stack.add_named(rb, "results")

    def scan_hosts(self):
        return {h["ip"]: h for h in (self.scan or {}).get("hosts", [])}

    def details_pane(self, view, store, hosts_fn):
        """Tabela znalezisk + panel ze wszystkimi szczegółami zaznaczonego wiersza."""
        import netaudit_report as rep_
        tv = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD_CHAR,
                          left_margin=12, right_margin=12, top_margin=10, bottom_margin=10)
        buf = tv.get_buffer()
        buf.create_tag("h", weight=700, scale=1.1, family=style.MONO)
        buf.create_tag("b", weight=700)
        buf.create_tag("mono", family=style.MONO, paragraph_background=style.DEEP,
                       left_margin=24)
        buf.create_tag("mut", foreground=style.MUTED)
        buf.create_tag("kev", weight=700, foreground=style.RED)

        def link_tag(cid):
            name = "cve:" + cid
            return buf.get_tag_table().lookup(name) or buf.create_tag(
                name, foreground=style.LINK, underline=Pango.Underline.SINGLE)

        def on_click(w, ev):
            if ev.button != 1 or buf.get_has_selection():
                return False
            x, y = w.window_to_buffer_coords(Gtk.TextWindowType.WIDGET, int(ev.x), int(ev.y))
            ok, it = w.get_iter_at_location(x, y)
            for tag in (it.get_tags() if ok else []):
                if (tag.props.name or "").startswith("cve:"):
                    Gio.AppInfo.launch_default_for_uri(rep_.NVD_URL + tag.props.name[4:], None)
                    return True
            return False
        tv.connect("button-release-event", on_click)
        buf.set_text(T("Zaznacz znalezisko, żeby zobaczyć, co dokładnie wykryto, dowód i jak to naprawić."))

        def put(text, *tags):
            buf.insert_with_tags_by_name(buf.get_end_iter(), text, *tags) if tags else \
                buf.insert(buf.get_end_iter(), text)

        def on_sel(sel):
            model, it = sel.get_selected()
            if it is None:
                return
            fl = _FINDINGS.get(id(store)) or []
            idx = model.get_value(it, 13)
            if not (0 <= idx < len(fl)):
                return
            f = fl[idx]
            buf.set_text("")
            put(T(f["title"]) + "\n", "h")
            put(f"{T(f['sev'])} · {f['ip']}" + (f" ({f['hostname']})" if f.get("hostname") else "")
                + f" · {f['port']}\n\n", "mut")
            put(T("Co dokładnie znaleziono") + "\n", "b")
            put(T(f.get("detail") or "–") + "\n\n")
            if f.get("cves"):
                put(T("Lista CVE – czego dotyczą") + f" ({len(f['cves'])})\n", "b")
                put(T("Kliknij numer, żeby otworzyć opis w NVD. Opisy pochodzą z NVD (po angielsku).") + "\n", "mut")
                for c in f["cves"]:
                    put(c["id"], "b", link_tag(c["id"]).props.name)
                    put(f"  CVSS {c['score'] if c.get('score') is not None else '?'}")
                    if c.get("epss") is not None:
                        put(f", EPSS {c['epss'] * 100:.0f}%")
                    if c.get("product"):
                        put(f"  ·  {c['product']}", "b")
                    if c.get("kev"):
                        put("  " + T("aktywnie wykorzystywana (CISA KEV)"), "kev")
                    put("\n")
                    put((c.get("summary") or T("brak opisu w lokalnej bazie CVE – szczegóły pod linkiem")) + "\n",
                        *(() if c.get("summary") else ("mut",)))
                put("\n")
            for e in f.get("evidence") or []:
                put(T("Dowód") + ": ", "b")
                if "status" not in e:          # DNS/SMTP evidence: query + server answer (never translated)
                    put(f"{e['url']}\n")
                    if e.get("snippet"):
                        sn = e["snippet"]
                        put((T(sn) if sn.startswith("(") else sn) + "\n", "mono")
                    put("\n")
                    continue
                put(f"{e['url']} → HTTP {e['status']}, {e.get('ctype') or '-'}, {e.get('size', 0)} B\n")
                if e.get("snippet"):
                    put(T(rep_.ev_snippet(e["snippet"])) + "\n", "mono")
                put("\n")
            why, fix = rep_.fix_for(f["title"])
            if why:
                put(T("Dlaczego to ważne") + "\n", "b")
                put(_plain(T(why)) + "\n\n")
                put(T("Jak naprawić") + "\n", "b")
                put(_plain(T(fix)) + "\n\n")
            cmds = rep_.verify_for(f, hosts_fn())
            if cmds:
                put(T("Sprawdź sam") + "\n", "b")
                for c in cmds:
                    put(c + "\n", "mono")
        view.get_selection().connect("changed", on_sel)
        pn = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        pn.pack1(self.scrolled(view), resize=True, shrink=False)
        sw = self.scrolled(tv)
        sw.set_size_request(-1, 170)
        pn.pack2(sw, resize=True, shrink=False)
        def split(_w, alloc):
            height = alloc.height
            if height > 1:                          # wcześniej wysokość okna nie jest jeszcze znana
                pn.disconnect(handler)
                GLib.idle_add(lambda: (pn.set_position(max(200, height * 48 // 100)), False)[1])
        handler = pn.connect("size-allocate", split)
        return pn

    @staticmethod
    def scrolled(w):
        sw = Gtk.ScrolledWindow()
        sw.add(w)
        return sw

    @staticmethod
    def add_sev_column(view):
        def show(_col, cell, model, it, _data):
            sev, color, name = model.get(it, 0, 8, 12)
            # w zaznaczonym wierszu GTK nie rysuje tła komórki, więc wagę pokazuje tam kolor napisu
            filled = sev in style.SEV_FILLED and not view.get_selection().iter_is_selected(it)
            cell.set_property("background-set", filled)
            if filled:
                cell.set_property("background", color)
                cell.set_property("foreground", style.DEEP)
                cell.set_property("text", name)
            else:
                cell.set_property("foreground-set", False)
                cell.set_property("markup", f"<span foreground='{color}'>{html.escape(name)}</span>")
        r = Gtk.CellRendererText(xalign=0.5, weight=700, xpad=4, ellipsize=Pango.EllipsizeMode.END)
        c = Gtk.TreeViewColumn("Waga", r)
        c.set_cell_data_func(r, show)
        c.set_sort_column_id(7)
        c.set_fixed_width(104)
        view.append_column(c)

    def setup_columns(self, view, table, ids, mono=()):
        """Kolumny do zwężania, poszerzania i przestawiania; układ jest pamiętany w ustawieniach.

        ids: stałe nazwy kolumn (niezależne od języka) w kolejności domyślnej.
        """
        cols = dict(zip(ids, view.get_columns()))
        order, widths = style.column_layout(ids, self.saved_columns().get(table))
        for cid, c in cols.items():
            c.set_resizable(True)
            c.set_reorderable(True)
            c.set_min_width(style.MIN_WIDTH)
            if cid in widths:
                c.set_fixed_width(widths[cid])
            if cid in mono:
                c.get_cells()[0].set_property("family", style.MONO)
            c.connect("notify::fixed-width", lambda *_: self.columns_changed(table))
        prev = None
        for cid in order:
            view.move_column_after(cols[cid], prev)
            prev = cols[cid]
        view.connect("columns-changed", lambda *_: self.columns_changed(table))
        self.tables[table] = (view, cols)

    @staticmethod
    def saved_columns():
        saved = load_settings().get("columns")
        return saved if isinstance(saved, dict) else {}

    def columns_changed(self, table):
        """Zapis z opóźnieniem: przy przeciąganiu krawędzi sygnał przychodzi przy każdym ruchu myszy."""
        self.columns_dirty.add(table)
        if self.columns_timer:
            GLib.source_remove(self.columns_timer)
        self.columns_timer = GLib.timeout_add(600, self.save_columns)

    def save_columns(self):
        if self.columns_timer:
            GLib.source_remove(self.columns_timer)
            self.columns_timer = 0
        saved = self.saved_columns()
        for table in self.columns_dirty:
            view, cols = self.tables[table]
            names = {c: cid for cid, c in cols.items()}
            order = [names[c] for c in view.get_columns() if c in names]
            if len(order) == len(cols):             # przy zamykaniu okna GTK usuwa kolumny po kolei
                saved[table] = {"order": order, "width": {cid: c.get_fixed_width() for cid, c in cols.items()
                                                          if c.get_fixed_width() > 0}}
        if self.columns_dirty:
            self.columns_dirty.clear()
            save_settings({"columns": saved})
        return False

    # ---------------- skanowanie ----------------
    def collect_params(self):
        targets = [t for t in re.split(r"[\s,;]+", self.e_targets.get_text().strip()) if t]
        exclude = [t for t in re.split(r"[\s,;]+", self.e_exclude.get_text().strip()) if t]
        mail = self.k_mail.get_active()
        mail_domains, bad = md.parse_domains(self.e_mail_domains.get_text())
        if mail and not md.HAVE_DNS:
            raise ValueError("Moduł poczty i DNS wymaga biblioteki dnspython. Zainstaluj ją poleceniem:\n\n"
                             "sudo apt install python3-dnspython\n\nalbo uruchom ponownie install.sh.")
        if mail and bad:
            raise ValueError(f"Niepoprawna domena: „{bad[0]}”. Wpisz nazwę domeny, np. firma.pl.")
        dkim = [x for x in re.split(r"[\s,;]+", self.e_dkim.get_text().strip()) if x]
        if mail and any(not md.SELECTOR_RX.match(x) for x in dkim):
            raise ValueError("Selektor DKIM może zawierać tylko litery, cyfry, kropki, myślniki i podkreślenia.")
        if mail and not (mail_domains or md.domains_from_targets(targets)):
            raise ValueError("Moduł poczty i DNS: wpisz domenę (np. firma.pl) w polu „Domeny” albo w polu „Cele”.")
        if not targets and not (mail and mail_domains):
            raise ValueError("Podaj co najmniej jeden adres, zakres lub podsieć do przeskanowania.")
        if len(targets) > core.MAX_TARGETS:
            raise ValueError(f"Za dużo celów naraz (maksymalnie {core.MAX_TARGETS}).")
        watched, bad = md.parse_domains(self.e_sub.get_text())
        if self.k_sub.get_active():
            if not md.HAVE_DNS:
                raise ValueError("Szukanie subdomen wymaga biblioteki dnspython. Zainstaluj ją poleceniem:\n\n"
                                 "sudo apt install python3-dnspython\n\nalbo uruchom ponownie install.sh.")
            if bad or not watched:
                raise ValueError("Powiadamianie o nowych subdomenach: wpisz domenę, np. example.com.")
        for t in targets + exclude:
            if not TARGET_RX.match(t):
                raise ValueError(f"Niepoprawny adres: „{t}”. Dozwolone są adresy IP, zakresy (10.0.0.1-50), "
                                 "podsieci (10.0.0.0/24) i nazwy hostów.")
        ports = self.c_ports.get_active_id() or "1000"
        custom = self.e_ports.get_text().replace(" ", "")
        if ports == "custom" and not (custom and PORTS_RX.match(custom)):
            raise ValueError("Wpisz listę portów, np. 22,80,443 albo zakres 8000-8100.")
        extra = self.e_extra.get_text().replace(" ", "").strip(",")
        if ports in ("100", "1000") and extra and not PORTS_RX.match(extra):
            raise ValueError("Dodatkowe porty: wpisz numery lub zakresy, np. 4758,8443 albo 9000-9010.")
        cve_source = self.c_cve.get_active_id() or "none"
        if cve_source == "local" and not self.cvedb_info:
            raise ValueError("Lokalna baza CVE nie jest jeszcze pobrana. Kliknij „Pobierz” pod listą "
                             "albo wybierz inne źródło podatności.")
        tls, nuc = self.c_tls.get_active_id() or "none", self.c_nuclei.get_active_id() or "off"
        if tls == "testssl" and not ext.testssl_path():
            raise ValueError("Pełny test TLS wymaga programu testssl.sh. Zainstaluj go poleceniem:\n\n"
                             "sudo apt install testssl.sh\n\nalbo wybierz test podstawowy (nmap).")
        if nuc != "off" and not ext.nuclei_path():
            raise ValueError("Nuclei nie jest zainstalowany. Uruchom ponownie install.sh i wybierz "
                             "instalację nucleia albo wyłącz tę opcję.")
        full = [t for t in re.split(r"[\s,;]+", self.e_full.get_text().strip()) if t] or None
        if tls != "testssl" and nuc == "off":
            full = None
        unknown = core.unknown_full_names({"targets": targets, "full_names": full})
        if unknown:
            raise ValueError(f"Pełne testy: „{NT(unknown[0])}” nie ma w polu „Cele”.")
        dns, dns_server = self.c_dns.get_active_id() or "system", self.e_dns.get_text().replace(" ", "")
        if dns == "server" and not DNS_RX.match(dns_server):
            raise ValueError("Wpisz adres IP serwera DNS, np. 192.168.10.5.")
        return {"name": self.e_name.get_text().strip(), "targets": targets, "exclude": exclude,
                "dns": dns, "dns_server": dns_server, "discovery": self.c_disc.get_active_id() or "auto",
                "script_timeout": "" if self.c_stmo.get_active_id() in (None, "none") else self.c_stmo.get_active_id(),
                "profile_id": (self.current_profile or {}).get("id"),
                "category": (self.current_profile or {}).get("category", ""),
                "context": self.c_context.get_active_id() or "auto",
                "public": (self.c_context.get_active_id() or "auto") != "lan",
                "ipv6": self.k_ipv6.get_active(), "tls": tls,
                "fingerprint": self.k_fp.get_active(), "shodan": self.k_shodan.get_active(),
                "exposure": self.k_exp.get_active(), "redact": self.k_redact.get_active(),
                "http": self.k_http.get_active(), "wp": self.k_wp.get_active(), "nuclei": nuc,
                "nuclei_sev": self.c_nsev.get_active_id() or "low", "nuclei_login": self.k_nlogin.get_active(),
                "ports": ports, "custom_ports": custom, "extra_ports": extra if ports in ("100", "1000") else "", "timing": self.c_timing.get_active_id() or "4",
                "os": self.k_os.get_active(), "udp": self.k_udp.get_active(),
                "cve_source": cve_source, "cve": cve_source == "local", "vulners": cve_source == "vulners",
                "min_cvss": self.s_cvss.get_value(),
                "mail": mail, "mail_domains": mail_domains, "dkim_selectors": dkim,
                "mail_relay": mail and self.k_mail_relay.get_active(), "full_names": full,
                "subdomains": watched if self.k_sub.get_active() else [],
                "subdomains_ct": self.k_sub.get_active() and self.k_sub_ct.get_active()}

    def on_start(self):
        if self.job:
            self.job.cancel()
            self.b_start.set_sensitive(False)
            self.l_stage.set_text("Zatrzymywanie…")
            return
        try:
            params = self.collect_params()
        except ValueError as e:
            self.error(str(e))
            return
        params = self.confirm_web_on_networks(params)
        if params is None:
            return
        save_settings(params)
        self.begin_job(core.ScanJob(params, self.privileged, self.append_log, self.set_progress, self.scan_done,
                                    dispatch=GLib.idle_add))

    @staticmethod
    def wide_targets(targets):
        """Cele obejmujące wiele adresów: podsieci większe niż /29 i zakresy."""
        out = []
        for t in targets:
            m = re.search(r"/(\d+)$", t)
            if (m and int(m.group(1)) < (125 if is_v6(t) else 29)) or re.search(r"\d-\d", t):
                out.append(t)
        return out

    def confirm_web_on_networks(self, params):
        """Testy WWW na całej podsieci potrafią trwać godzinami (drukarki, kamery, panele urządzeń
        odpowiadają wolno) – pytamy przed startem. Zwraca parametry do użycia albo None (anuluj)."""
        everywhere = params.get("full_names") is None
        web = [n for n, on in [("HTTP", params.get("http")), ("WordPress", params.get("wp")),
                               ("testssl.sh", everywhere and params.get("tls") == "testssl"),
                               ("nuclei", everywhere and params.get("nuclei", "off") != "off")] if on]
        wide = self.wide_targets(params["targets"])
        if not web or not wide:
            return params
        d = Gtk.MessageDialog(transient_for=self, message_type=Gtk.MessageType.WARNING, buttons=Gtk.ButtonsType.NONE,
                              text="Testy WWW dla całej podsieci?")
        d.format_secondary_text(
            "Włączone testy: " + ", ".join(web) + ". Cele obejmujące wiele adresów: " + ", ".join(wide) + ".\n\n"
            "Te testy wysyłają tysiące zapytań na każdy port WWW. W sieci lokalnej trafią na drukarki, kamery, "
            "przełączniki i panele urządzeń, które odpowiadają wolno – skan może trwać godzinami, a starsze "
            "urządzenia mogą się zawiesić. Testy WWW najlepiej uruchamiać osobnym profilem dla konkretnych serwerów.")
        d.add_buttons("Anuluj", 0, "Kontynuuj z testami WWW", 2, "Skanuj bez testów WWW", 1)
        d.set_default_response(1)
        resp = d.run()
        d.destroy()
        if resp == 1:
            params = dict(params, http=False, wp=False, nuclei="off",
                          tls="nmap" if params.get("tls") == "testssl" else params.get("tls", "none"))
            return params
        return params if resp == 2 else None

    def begin_job(self, job):
        self.job = job
        self.log.get_buffer().set_text("")
        self.progress.set_fraction(0)
        self.progress.set_text("")
        self.started_at = GLib.get_monotonic_time()
        self.pct_known = False
        self.scan_stack.set_visible_child_name("progress")
        self.b_show_last.hide()
        self.pages.set_visible_child_name("scan")
        self.b_start.set_label("Zatrzymaj")
        ctx = self.b_start.get_style_context()
        ctx.remove_class("suggested-action")
        ctx.add_class("destructive-action")
        self.update_form_sensitivity()
        self.tick_id = GLib.timeout_add(250, self.tick)
        self.job_lbl.set_text("Skan w toku" if isinstance(job, core.ScanJob) else "Aktualizacja bazy")
        self.job_spin.start()
        self.job_btn.show()
        self.job.start()

    def end_job(self):
        self.job = None
        self.job_spin.stop()
        self.job_btn.hide()
        if getattr(self, "tick_id", None):
            GLib.source_remove(self.tick_id)
            self.tick_id = None
        self.b_start.set_label("Rozpocznij skan")
        self.b_start.set_sensitive(True)
        ctx = self.b_start.get_style_context()
        ctx.remove_class("destructive-action")
        ctx.add_class("suggested-action")
        self.update_form_sensitivity()

    # ---------------- lokalna baza CVE ----------------
    def refresh_cvedb(self):
        self.cvedb_info = cdb.info()
        i = self.cvedb_info
        if not i:
            self.l_cvedb.set_markup("<small>Baza CVE nie jest jeszcze pobrana (ok. 200–300 MB z NVD, "
                                    "jednorazowo)</small>")
            self.b_cvedb.set_label("Pobierz")
        else:
            synced = dt.datetime.fromisoformat(i["synced"])
            age = (dt.datetime.now(dt.timezone.utc) - synced).days
            stale = f" <span foreground='{style.AMBER}'>– nieaktualna</span>" if age > 14 else ""
            if not i.get("schema_ok", True):
                stale = f" <span foreground='{style.AMBER}'>– wymaga aktualizacji do nowego formatu</span>"
            self.l_cvedb.set_markup(f"<small>Baza: {num(i['cves'])} CVE, {num(i['kev'])} w KEV\n"
                                    f"aktualizacja {synced.astimezone():%Y-%m-%d}{stale}</small>")
            self.b_cvedb.set_label("Aktualizuj")
        self.update_form_sensitivity()

    def on_update_cvedb(self):
        if self.job:
            return
        if not self.cvedb_info:
            d = Gtk.MessageDialog(transient_for=self, message_type=Gtk.MessageType.QUESTION,
                                  buttons=Gtk.ButtonsType.NONE, text="Pobrać lokalną bazę CVE?")
            d.format_secondary_text(
                "Zostaną pobrane publiczne pliki NVD (ok. 200–300 MB), lista CISA KEV i oceny EPSS. "
                "To te same pliki, które pobiera każdy – nie zdradzają niczego o Twojej sieci. "
                "Pierwszy import trwa zwykle kilkanaście minut, kolejne aktualizacje są szybkie.")
            d.add_buttons("Anuluj", Gtk.ResponseType.CANCEL, "Pobierz", Gtk.ResponseType.ACCEPT)
            ok = d.run() == Gtk.ResponseType.ACCEPT
            d.destroy()
            if not ok:
                return
        self.begin_job(core.CveUpdateJob(self.append_log, self.set_progress, self.cvedb_done,
                                         dispatch=GLib.idle_add))

    def cvedb_done(self, info, err):
        self.end_job()
        self.refresh_cvedb()
        self.progress.set_text("")
        if err:
            self.l_stage.set_markup(f"<b>{html.escape(err)}</b>")
            self.progress.set_fraction(0)
        else:
            self.l_stage.set_markup(f"<b>Baza CVE gotowa: {num(info['cves'])} CVE, {num(info['kev'])} w katalogu KEV, "
                                    f"{info['size_mb']:.0f} MB na dysku</b>")
            self.progress.set_fraction(1)
            self.notify("Baza CVE zaktualizowana", f"{info['cves']} CVE")
        return False

    def tick(self):
        if not self.job:
            return False
        sec = (GLib.get_monotonic_time() - self.started_at) / 1e6
        self.l_elapsed.set_text(f"Czas: {fmt_duration(sec)}")
        if not self.pct_known:
            self.progress.pulse()
        return True

    def append_log(self, line):
        line = T(line)
        buf = self.log.get_buffer()
        buf.insert(buf.get_end_iter(), line)
        if buf.get_line_count() > 4000:
            buf.delete(buf.get_start_iter(), buf.get_iter_at_line(buf.get_line_count() - 3000))
        self.log.scroll_mark_onscreen(buf.get_insert())
        buf.place_cursor(buf.get_end_iter())
        return False

    def set_progress(self, stage, frac):
        self.l_stage.set_markup(f"<b>{html.escape(stage)}</b>")
        if frac is None:
            self.pct_known = False
            self.progress.set_text("")
        else:
            self.pct_known = True
            self.progress.set_fraction(frac)
            self.progress.set_text(f"{frac * 100:.0f}%")
            if self.job:
                self.job_lbl.set_text(f"Skan w toku: {frac * 100:.0f}%")
        return False

    def scan_done(self, scan, err):
        self.end_job()
        if err:
            self.l_stage.set_markup(f"<b>{html.escape(err)}</b>")
            self.progress.set_fraction(0)
            self.progress.set_text("")
            self.notify("Skan nieudany", err)
            return False
        self.last_scan_id = scan["id"]
        self._host_idx = None
        self.refresh_history(select=scan["id"])
        self.l_stage.set_markup(f"<b>Skan zakończony: {hosts_pl(len(scan['hosts']))}, "
                                f"znaleziska: {len(scan['findings'])}</b>")
        self.progress.set_fraction(1)
        self.progress.set_text("100%")
        self.b_show_last.show()
        if scan.get("profile_id"):
            profs = load_profiles()
            for pr in profs:
                if pr["id"] == scan["profile_id"]:
                    pr["last_run"] = scan["date"]
            save_profiles(profs)
            self.refresh_profiles()
        # po zakończeniu skanu pokaż właśnie ten wynik – inaczej podgląd i eksport raportu
        # zostawały na poprzednio otwartym (starym) skanie
        self.show_scan(scan)
        crit = sum(1 for f in scan["findings"] if na.SEV_RANK[f["sev"]] <= 1)
        subs = core.new_subdomains(scan)
        self.notify("Skan zakończony",
                    f"{hosts_pl(len(scan['hosts']))}, znaleziska: {len(scan['findings'])} "
                    f"(krytyczne i wysokie: {crit})" + (f". Nowe subdomeny: {len(subs)}" if subs else ""))
        return False

    def notify(self, title, body):
        if self.is_active():
            return
        n = Gio.Notification.new(T(title))
        n.set_body(T(body))
        self.get_application().send_notification("scan", n)

    # ---------------- historia i wyniki ----------------
    # ---------------- domeny: szukanie subdomen ----------------
    def build_domains_page(self):
        self.d_job = None                    # threading.Event that stops the running search
        self.connect("destroy", lambda *_: self.d_job.set() if self.d_job else None)
        self.d_file = None                   # (file name, text) loaded by the user
        self.d_res = None                    # result shown in the table
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=16)

        top = Gtk.Box(spacing=8)
        top.pack_start(Gtk.Label(label="Domena"), False, False, 0)
        self.d_domain = Gtk.Entry(placeholder_text="np. example.com", width_chars=28)
        self.d_domain.connect("activate", lambda *_: self.on_domain_search() if not self.d_job else None)
        top.pack_start(self.d_domain, False, False, 0)
        self.d_start = Gtk.Button(label="Szukaj subdomen")
        self.d_start.get_style_context().add_class("suggested-action")
        self.d_start.connect("clicked", self.on_domain_search)
        top.pack_start(self.d_start, False, False, 0)
        self.d_load = Gtk.Button(label="Wczytaj listę lub plik strefy…")
        self.d_load.set_tooltip_text("Plik strefy z serwera DNS (format BIND) albo zwykła lista nazw, po jednej w wierszu. "
                                     "To najpełniejsze źródło, jeśli sam zarządzasz DNS domeny.")
        self.d_load.connect("clicked", self.on_domain_file)
        top.pack_start(self.d_load, False, False, 0)
        self.d_unload = Gtk.Button.new_from_icon_name("edit-clear-symbolic", Gtk.IconSize.BUTTON)
        self.d_unload.set_tooltip_text("Nie używaj wczytanego pliku")
        self.d_unload.connect("clicked", lambda *_: self.set_domain_file(None))
        self.d_unload.set_no_show_all(True)
        top.pack_start(self.d_unload, False, False, 0)
        box.pack_start(top, False, False, 0)

        src = Gtk.Box(spacing=18)
        self.d_src = {}
        for key, label, on, tip in [
                ("dict", "Typowe nazwy w DNS", True,
                 f"Sprawdza w DNS {len(sd.NAMES)} popularnych nazw (www, mail, vpn…). Nietypowych nie znajdzie."),
                ("axfr", "Transfer strefy (AXFR)", True,
                 "Prosi serwery nazw domeny o całą strefę. Udaje się tylko wtedy, gdy są źle ustawione."),
                ("scans", "Certyfikaty z poprzednich skanów", True,
                 "Nazwy z certyfikatów i hostów w zapisanych skanach. Tylko pliki na tym komputerze."),
                ("ct", "Logi certyfikatów crt.sh (wysyła nazwę domeny na zewnątrz)", False,
                 "Publiczny rejestr wystawionych certyfikatów. Serwis crt.sh zobaczy nazwę domeny i Twój adres IP.")]:
            k = Gtk.CheckButton(label=label, active=on)
            k.set_tooltip_text(tip)
            self.d_src[key] = k
            src.pack_start(k, False, False, 0)
        box.pack_start(src, False, False, 0)

        own = Gtk.Box(spacing=8)
        own.pack_start(Gtk.Label(label="Moje adresy"), False, False, 0)
        self.d_own = Gtk.Entry(placeholder_text="np. 203.0.113.0/28, 198.51.100.7", width_chars=36)
        self.d_own.set_text(", ".join(load_settings().get("own_addresses", [])))
        self.d_own.set_tooltip_text("Publiczne adresy IP i podsieci Twoich serwerów, także wynajętych w chmurze. "
                                    "Program je zapamięta. Enter przelicza listę poniżej.")
        self.d_own.connect("activate", lambda *_: self.apply_own_addresses(self.d_own.get_text()))
        own.pack_start(self.d_own, False, False, 0)
        note = Gtk.Label(xalign=0)
        note.set_markup("<small>Wpisz je albo dodaj z tabeli prawym przyciskiem myszy. Tylko nazwy na tych adresach "
                        "zaznaczają się same.</small>")
        note.get_style_context().add_class("dim-label")
        own.pack_start(note, False, False, 0)
        box.pack_start(own, False, False, 0)
        box.pack_start(Gtk.Separator(), False, False, 0)

        self.d_sum = Gtk.Label(xalign=0, wrap=True, selectable=True)
        self.d_sum.set_text("Wpisz domenę i kliknij „Szukaj subdomen”. Szukanie niczego nie skanuje.")
        box.pack_start(self.d_sum, False, False, 0)
        self.d_bar = Gtk.ProgressBar()
        self.d_bar.set_no_show_all(True)
        box.pack_start(self.d_bar, False, False, 0)

        # selected, can be selected, name, addresses, status text, colour, sources, note, status key, tooltip, full tests
        self.d_store = Gtk.ListStore(bool, bool, str, str, str, str, str, str, str, str, bool)
        view = Gtk.TreeView(model=self.d_store)
        view.set_search_column(2)
        r = Gtk.CellRendererToggle()
        r.connect("toggled", self.on_domain_toggle)
        view.append_column(Gtk.TreeViewColumn("Skanuj", r, active=0, activatable=1, sensitive=1))
        r = Gtk.CellRendererToggle()
        r.connect("toggled", self.on_domain_full)
        view.append_column(Gtk.TreeViewColumn("Pełne testy", r, active=10, activatable=1, sensitive=1))
        for title, idx, width in [("Nazwa", 2, 230), ("Adres IP", 3, 190), ("Czyj", 4, 130), ("Skąd wiemy", 6, 210),
                                  ("Uwagi", 7, 260)]:
            r = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END)
            c = Gtk.TreeViewColumn(title, r, text=idx)
            if idx == 4:
                r.set_property("weight", 700)
                c.add_attribute(r, "foreground", 5)
            c.set_fixed_width(width)
            c.set_sort_column_id(idx)
            c.set_expand(idx == 7)
            view.append_column(c)
        self.setup_columns(view, "domains", ["scan", "full", "name", "ip", "owner", "sources", "note"], mono=("name", "ip"))
        view.set_tooltip_column(9)
        view.get_selection().set_mode(Gtk.SelectionMode.MULTIPLE)
        view.connect("button-press-event", self.on_domain_click)
        view.connect("popup-menu", lambda *_: self.domain_menu(None))
        view.connect("key-press-event", self.on_domain_key)
        self.d_view = view
        fr = Gtk.Frame()
        fr.add(self.scrolled(view))
        box.pack_start(fr, True, True, 0)

        self.d_warn = Gtk.Label(xalign=0, wrap=True, selectable=True)
        self.d_warn.set_no_show_all(True)
        box.pack_start(self.d_warn, False, False, 0)
        bottom = Gtk.Box(spacing=10)
        self.d_sel = Gtk.Label(xalign=0)
        self.d_sel.set_tooltip_text(
            "Szacunek: porty 3 min na adres IP, strona WWW pół minuty na nazwę, testssl 2 min i nuclei 5 min na nazwę "
            "z zaznaczonymi pełnymi testami. Prawdziwy czas zależy od serwerów.")
        bottom.pack_start(self.d_sel, True, True, 0)
        self.d_move = Gtk.Button(label="Przenieś do skanu", sensitive=False)
        self.d_move.get_style_context().add_class("suggested-action")
        self.d_move.set_tooltip_text("Wpisuje zaznaczone nazwy w pole „Cele” w zakładce „Skanowanie” i włącza tam testssl "
                                     "oraz nuclei tylko dla nazw z kolumny „Pełne testy”. Skan uruchamiasz tam sam.")
        self.d_move.connect("clicked", self.on_domain_move)
        bottom.pack_start(self.d_move, False, False, 0)
        box.pack_start(bottom, False, False, 0)
        return box

    def set_domain_file(self, data):
        self.d_file = data
        self.d_load.set_label(f"Plik: {NT(data[0])}" if data else "Wczytaj listę lub plik strefy…")
        self.d_unload.set_visible(bool(data))

    def on_domain_file(self, *_):
        d = Gtk.FileChooserDialog(title="Wczytaj listę lub plik strefy…", transient_for=self,
                                  action=Gtk.FileChooserAction.OPEN)
        d.add_buttons("Anuluj", Gtk.ResponseType.CANCEL, "Wczytaj", Gtk.ResponseType.ACCEPT)
        path = d.get_filename() if d.run() == Gtk.ResponseType.ACCEPT else None
        d.destroy()
        if not path:
            return
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                self.set_domain_file((os.path.basename(path), fh.read(5 * 1024 * 1024)))
        except OSError as e:
            self.error(f"Nie udało się odczytać pliku: {NT(str(e))}")

    def on_domain_search(self, *_):
        if self.d_job:
            self.d_job.set()
            self.d_start.set_sensitive(False)
            return
        try:
            if not md.HAVE_DNS:
                raise ValueError("Szukanie subdomen wymaga biblioteki dnspython. Zainstaluj ją poleceniem:\n\n"
                                 "sudo apt install python3-dnspython\n\nalbo uruchom ponownie install.sh.")
            ok, bad = md.parse_domains(self.d_domain.get_text())
            if bad or len(ok) != 1:
                raise ValueError("Wpisz jedną domenę, np. example.com.")
            own = sd.parse_own(self.d_own.get_text())
            imported = sd.parse_import(self.d_file[1], ok[0]) if self.d_file else []
            if self.d_file and not imported:
                raise ValueError(f"W pliku nie ma żadnej nazwy z domeny {NT(ok[0])}.")
            servers = None
            if self.c_dns.get_active_id() == "server" and DNS_RX.match(self.e_dns.get_text().replace(" ", "")):
                servers = self.e_dns.get_text().replace(" ", "").split(",")
        except ValueError as e:
            self.error(str(e))
            return
        save_settings({"own_addresses": [str(n) for n in own]})
        sources = [k for k, w in self.d_src.items() if w.get_active()]
        stop = self.d_job = threading.Event()
        self.d_res = None
        self.d_store.clear()
        self.update_domain_selection()
        self.d_warn.hide()
        self.d_sum.set_text(f"Szukam nazw w domenie {NT(ok[0])}…")
        self.d_start.set_label("Zatrzymaj")
        self.d_bar.set_fraction(0)
        self.d_bar.show()

        def work():
            res, err = None, None
            try:
                res = sd.discover(ok[0], own, sources, imported, RAW_DIR, list_scans(), servers,
                                  log=lambda m: GLib.idle_add(self.on_domain_log, m, stop),
                                  progress=lambda f: GLib.idle_add(self.d_bar.set_fraction, f),
                                  cancelled=stop.is_set)
                sd.remember(core.DOMAINS, res)
            except sd.Cancelled:
                err = "Szukanie zostało zatrzymane."
            except ValueError as e:
                err = str(e)
            except Exception as e:  # noqa: BLE001
                err = f"Nieoczekiwany błąd: {NT(str(e))}"
            GLib.idle_add(self.domain_done, res, err)
        threading.Thread(target=work, daemon=True).start()

    def on_domain_log(self, text, stop):
        if self.d_job is stop:
            self.d_sum.set_text(text)
        return False

    def domain_done(self, res, err):
        self.d_job = None
        self.d_bar.hide()
        self.d_start.set_label("Szukaj subdomen")
        self.d_start.set_sensitive(True)
        self.d_sum.set_text(err or "")
        self.d_res = res
        if res:
            self.show_domain_rows()
            if res["warnings"]:
                self.d_warn.set_text("\n".join(res["warnings"]))
                self.d_warn.show()
        return False

    def show_domain_rows(self):
        """Fills the table. The user's own ticks stay, unless the owner of the name has changed."""
        before = {r[2]: (r[0], r[8], r[10]) for r in self.d_store}
        self.d_store.clear()
        for r in self.d_res["rows"]:
            note = "; ".join(x for x in (T(r["note"]), T(f"nowa od {r['first']}") if r["new"] else "") if x)
            ticked, status, full = before.get(r["name"], (False, None, False))
            if status != r["status"]:
                ticked = r["status"] == "own"
            self.d_store.append([ticked, bool(r["addrs"]),
                                 r["name"], ", ".join(r["addrs"]) or "–", T(sd.STATUS[r["status"]]),
                                 OWNER_COLOR[r["status"]], ", ".join(T(sd.SOURCES[s]) for s in r["sources"]), note,
                                 r["status"], GLib.markup_escape_text(note) if note else None, ticked and full])
        self.d_sum.set_text(sd.summary(self.d_res["rows"]))
        self.update_domain_selection()

    def apply_own_addresses(self, text):
        try:
            own = sd.parse_own(text)
        except ValueError as e:
            self.error(str(e))
            return
        self.d_own.set_text(text)
        save_settings({"own_addresses": [str(n) for n in own]})
        if self.d_res:
            sd.reclassify(self.d_res, own)
            self.show_domain_rows()

    def domain_marked(self):
        """(names, addresses) of the highlighted rows, without repeats."""
        model, paths = self.d_view.get_selection().get_selected_rows()
        rows = [model[p] for p in paths]
        return [r[2] for r in rows], list(dict.fromkeys(ip for r in rows if r[1] for ip in r[3].split(", ")))

    def on_domain_click(self, view, event):
        if event.type != Gdk.EventType.BUTTON_PRESS or event.button != Gdk.BUTTON_SECONDARY:
            return False
        hit = view.get_path_at_pos(int(event.x), int(event.y))
        if hit:
            sel = view.get_selection()
            if not sel.path_is_selected(hit[0]):
                sel.unselect_all()
                sel.select_path(hit[0])
            self.domain_menu(event)
        return True

    def on_domain_key(self, _view, event):
        if event.state & Gdk.ModifierType.CONTROL_MASK and event.keyval in (Gdk.KEY_c, Gdk.KEY_C):
            self.copy_lines(self.domain_marked()[1])
            return True
        return False

    def copy_lines(self, lines):
        if lines:
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text("\n".join(lines), -1)

    def domain_menu(self, event):
        names, ips = self.domain_marked()
        if not names:
            return False
        items = [("Kopiuj adres IP" if len(ips) < 2 else f"Kopiuj wszystkie adresy IP ({len(ips)})", ips,
                  self.copy_lines)]
        if 1 < len(ips) <= 6:
            items += [(f"Kopiuj {NT(ip)}", [ip], self.copy_lines) for ip in ips]
        items += [("Kopiuj nazwę" if len(names) < 2 else f"Kopiuj nazwy ({len(names)})", names, self.copy_lines),
                  (None, None, None)]
        try:
            own = sd.parse_own(self.d_own.get_text())
        except ValueError:
            own = []                         # the error is shown when an address is added
        new = [ip for ip in ips if not sd.is_own(ip, own)]
        add = "Dodaj do „Moje adresy”" + (f": {NT(', '.join(new[:3]))}" + ("…" if len(new) > 3 else "") if new else "")
        items.append((add, new, lambda x: self.apply_own_addresses(", ".join([*self.d_own.get_text().split(","), *x])
                                                                   .strip(" ,"))))
        menu = Gtk.Menu()
        for label, value, action in items:
            it = Gtk.MenuItem(label=T(label)) if label else Gtk.SeparatorMenuItem()
            if label:
                it.set_sensitive(bool(value))
                it.connect("activate", lambda _i, a=action, v=value: a(v))
            menu.append(it)
        menu.attach_to_widget(self.d_view, None)
        menu.show_all()
        menu.popup_at_pointer(event)
        self.d_menu = menu
        return True

    def on_domain_toggle(self, _r, path):
        row = self.d_store[path]
        row[0] = not row[0]
        row[10] = row[10] and row[0]
        self.update_domain_selection()

    def on_domain_full(self, _r, path):
        row = self.d_store[path]
        row[10] = not row[10]
        row[0] = row[0] or row[10]           # full tests only make sense for a scanned name
        self.update_domain_selection()

    def update_domain_selection(self):
        rows = [r for r in self.d_store if r[0]]
        ips = {ip for r in rows for ip in r[3].split(", ")}
        full = sum(1 for r in rows if r[10])
        minutes = core.estimate_minutes(len(ips), len(rows), full, bool(ext.testssl_path()), bool(ext.nuclei_path()))
        self.d_sel.set_text((f"Zaznaczone nazwy: {len(rows)}, adresy IP: {len(ips)}, pełne testy: {full}"
                             + (f". Szacowany czas skanu: ok. {core.fmt_minutes(minutes)}" if rows else ""))
                            if len(self.d_store) else "")
        self.d_move.set_sensitive(bool(rows))

    def on_domain_move(self, *_):
        rows = [r for r in self.d_store if r[0]]
        if self.job:
            self.error("Trwa skan. Poczekaj, aż się skończy, i spróbuj ponownie.")
            return
        if len(rows) > core.MAX_TARGETS:
            self.error(f"Za dużo celów naraz (maksymalnie {core.MAX_TARGETS}).")
            return
        others = [r[2] for r in rows if r[8] == "foreign"]
        if others:
            d = Gtk.MessageDialog(transient_for=self, message_type=Gtk.MessageType.WARNING,
                                  buttons=Gtk.ButtonsType.NONE, text="Skanować cudze serwery?")
            d.format_secondary_text("Te nazwy prowadzą do serwerów innych firm: " + NT(", ".join(others[:10]))
                                    + ("…" if len(others) > 10 else "") + ".\n\n"
                                    "Skanuj je tylko wtedy, gdy masz na to zgodę właściciela serwera.")
            d.add_buttons("Anuluj", 0, "Pomiń je", 1, "Mam zgodę, przenieś wszystkie", 2)
            d.set_default_response(1)
            resp = d.run()
            d.destroy()
            if resp not in (1, 2):
                return
            if resp == 1:
                rows = [r for r in rows if r[8] != "foreign"]
        if not rows:
            return
        self.current_profile = None          # new targets – not a run of the profile loaded before
        self.profiles.unselect_all()
        self.e_name.set_text(self.d_domain.get_text().strip())
        self.e_targets.set_text(" ".join(r[2] for r in rows))
        full = [r[2] for r in rows if r[10]]
        self.e_full.set_text(", ".join(full))
        if full:                             # only the tools that are installed; a chosen nuclei profile stays
            if ext.testssl_path():
                self.c_tls.set_active_id("testssl")
            if ext.nuclei_path() and self.c_nuclei.get_active_id() in (None, "off"):
                self.c_nuclei.set_active_id("quick")
        else:                                # an empty list would mean full tests for every name
            if self.c_tls.get_active_id() == "testssl":
                self.c_tls.set_active_id("nmap")
            self.c_nuclei.set_active_id("off")
        self.web_exp.set_expanded(True)
        self.k_sub.set_active(True)
        self.e_sub.set_text(self.d_res["domain"])
        self.mail_exp.set_expanded(True)
        self.pages.set_visible_child_name("scan")

    def build_results_page(self):
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=14)
        ht = Gtk.Label(xalign=0)
        ht.set_markup("<b>Historia skanów</b>")
        add_class(ht, "mono")
        left.pack_start(ht, False, False, 0)
        self.h_search = Gtk.SearchEntry(placeholder_text="Szukaj nazwy lub celu…")
        self.h_search.connect("search-changed", lambda *_: self.refresh_history())
        left.pack_start(self.h_search, False, False, 0)
        self.h_cat = Gtk.ComboBoxText()
        self.h_cat.connect("changed", lambda *_: self.refresh_history() if not self._guard else None)
        left.pack_start(self.h_cat, False, False, 0)
        self.history = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.history.set_placeholder(Gtk.Label(label="Brak zapisanych skanów", margin=12))
        self.history.connect("row-activated", self.on_history_row)
        sw = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        sw.add(self.history)
        frame = Gtk.Frame()
        frame.add(sw)
        left.pack_start(frame, True, True, 0)
        page = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL, position=360)
        page.pack1(left, resize=False, shrink=False)
        page.pack2(self.res_stack, resize=True, shrink=False)
        return page

    def refresh_history(self, select=None):
        scans = list_scans()
        self._scans_cache = scans
        cats = sorted({s_.get("category") or "" for s_ in scans})
        cur = self.h_cat.get_active_id() or "*"
        self._guard = True
        self.h_cat.remove_all()
        self.h_cat.append("*", "Wszystkie kategorie")
        for c in cats:
            self.h_cat.append(c or "-", NT(c) if c else "Bez kategorii")
        if not self.h_cat.set_active_id(cur):
            self.h_cat.set_active_id("*")
        self._guard = False
        cur = self.h_cat.get_active_id() or "*"
        q = self.h_search.get_text().strip().lower()
        for ch in self.history.get_children():
            self.history.remove(ch)
        for s_ in scans:
            cat = s_.get("category") or ""
            if cur != "*" and (cat or "-") != cur:
                continue
            name = s_.get("name") or " ".join(s_["targets"])
            if q and q not in (name + " " + " ".join(s_["targets"]) + " " + cat).lower():
                continue
            row = Gtk.ListBoxRow()
            row.scan_id = s_["id"]
            b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, margin=8)
            t = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
            t.set_markup(f"<b>{NT(html.escape(name))}</b>"
                         + (f"  <small><span foreground='{style.MUTED}'>{NT(html.escape(cat))}</span></small>" if cat else ""))
            m = Gtk.Label(xalign=0)
            m.set_markup(f"<small>{s_['date']}   {hosts_pl(len(s_['hosts']))}   "
                         f"{counts_markup(s_['findings'])}</small>")
            b.pack_start(t, False, False, 0)
            b.pack_start(m, False, False, 0)
            row.add(b)
            self.history.add(row)
            if s_["id"] == (select or (self.scan or {}).get("id")):
                self.history.select_row(row)
        self.history.show_all()

    def on_history_row(self, lb, row):
        self.open_scan_id(row.scan_id, switch=False)

    def open_scan_id(self, sid, switch=True):
        if not sid:
            return
        try:
            with open(os.path.join(SCAN_DIR, sid + ".json"), encoding="utf-8") as fh:
                self.show_scan(json.load(fh))
        except Exception as e:  # noqa: BLE001
            self.error(f"Nie udało się otworzyć skanu: {e}")
            return
        if switch:
            self.pages.set_visible_child_name("results")
            self.refresh_history(select=sid)

    def on_page_changed(self, *_):
        if self.pages.get_visible_child_name() == "hosts":
            self.refresh_hosts()

    def trend_rows(self, scan):
        return trend_rows(scan, getattr(self, "_scans_cache", None) or list_scans())

    def fill_trend(self, scan):
        self.t_store.clear()
        same = [s_ for s_ in (getattr(self, "_scans_cache", None) or list_scans())
                if s_.get("target_key") == scan.get("target_key")]
        for s_ in same:
            c = {k: sum(1 for f in s_["findings"] if f["sev"] == k) for k in na.SEV}
            n_new = sum(1 for f in s_["findings"] if f.get("new")) if s_.get("compared_to") else ""
            self.t_store.append([s_["date"], s_.get("name") or " ".join(s_["targets"]), str(len(s_["hosts"])),
                                 str(c["KRYTYCZNE"]), str(c["WYSOKIE"]), str(c["ŚREDNIE"]), str(c["NISKIE"]),
                                 str(n_new), str(len(s_.get("resolved", []))) if s_.get("compared_to") else "",
                                 s_["id"]])
        self.lbl_tab_t.set_text(f"Trend ({len(same)})")

    # ---------------- hosty: podsumowanie z całej historii ----------------
    def build_hosts_page(self):
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=14)
        ht = Gtk.Label(xalign=0)
        ht.set_markup("<b>Hosty ze wszystkich skanów</b>")
        add_class(ht, "mono")
        left.pack_start(ht, False, False, 0)
        self.hs_search = Gtk.SearchEntry(placeholder_text="Szukaj adresu, nazwy, producenta…")
        self.hs_search.connect("search-changed", lambda *_: self.refresh_hosts(rebuild=False))
        left.pack_start(self.hs_search, False, False, 0)
        self.k_hs_problems = Gtk.CheckButton(label="Tylko z problemami")
        self.k_hs_problems.connect("toggled", lambda *_: self.refresh_hosts(rebuild=False))
        left.pack_start(self.k_hs_problems, False, False, 0)
        self.hosts_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.hosts_list.set_placeholder(Gtk.Label(label="Brak hostów – wykonaj pierwszy skan", margin=12))
        self.hosts_list.connect("row-activated", lambda lb, row: self.show_host(row.ip))
        sw = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        sw.add(self.hosts_list)
        fr = Gtk.Frame()
        fr.add(sw)
        left.pack_start(fr, True, True, 0)

        self.host_stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        e = Gtk.Label(justify=Gtk.Justification.CENTER, wrap=True, max_width_chars=60)
        e.set_markup(f"<big>Wybierz host z listy</big>\n\n<span foreground='{style.MUTED}'>Zobaczysz jego aktualne problemy, "
                     "historię portów i wszystkie skany, w których się pojawił.</span>")
        self.host_stack.add_named(e, "empty")
        hb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=18)
        top = Gtk.Box(spacing=10)
        self.hd_title = Gtk.Label(xalign=0, selectable=True, ellipsize=Pango.EllipsizeMode.END)
        add_class(self.hd_title, "mono")
        top.pack_start(self.hd_title, True, True, 0)
        b = Gtk.Button(label="Raport HTML hosta…")
        b.connect("clicked", self.on_host_report)
        top.pack_end(b, False, False, 0)
        hb.pack_start(top, False, False, 0)
        self.hd_sub = Gtk.Label(xalign=0, wrap=True, selectable=True)
        self.hd_sub.get_style_context().add_class("dim-label")
        hb.pack_start(self.hd_sub, False, False, 0)
        self.hd_counts = Gtk.Label(xalign=0)
        hb.pack_start(self.hd_counts, False, False, 0)
        nb = Gtk.Notebook()
        # aktualne problemy – ten sam układ co w wynikach
        self.hf_store = Gtk.ListStore(str, str, str, str, str, str, bool, int, str, str, str, str, str, int)
        self.hf_view = Gtk.TreeView(model=self.hf_store)
        self.hf_view.set_tooltip_column(9)
        self.add_sev_column(self.hf_view)
        for title, idx in [("Port", 3), ("Problem", 4)]:
            c = Gtk.TreeViewColumn(title, Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END), text=idx)
            c.set_fixed_width(88 if idx == 3 else 340)
            self.hf_view.append_column(c)
        rd = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END, foreground=style.MUTED)
        cd = Gtk.TreeViewColumn("Szczegóły", rd, text=5)
        cd.set_expand(True)
        self.hf_view.append_column(cd)
        self.setup_columns(self.hf_view, "host_findings", ["sev", "port", "title", "detail"], mono=("port",))
        self.lbl_hd_f = Gtk.Label(label="Aktualne problemy")
        nb.append_page(self.details_pane(self.hf_view, self.hf_store, lambda: {}), self.lbl_hd_f)
        # porty: port, usługa, pierwszy raz, ostatnio, status, liczba skanów
        self.hp_store = Gtk.ListStore(str, str, str, str, str, str, int)
        hp = Gtk.TreeView(model=self.hp_store)
        for i, title in enumerate(["Port", "Usługa", "Pierwszy raz", "Ostatnio", "W ostatnim skanie", "Skanów"]):
            c = Gtk.TreeViewColumn(title, Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END), text=i)
            c.set_fixed_width((90, 200, 140, 140, 140, 80)[i])
            c.set_expand(i == 1)
            c.set_sort_column_id(6 if i == 0 else i)
            hp.append_column(c)
        self.setup_columns(hp, "host_ports", ["port", "service", "first", "last", "now", "times"],
                           mono=("port", "first", "last"))
        self.lbl_hd_p = Gtk.Label(label="Porty")
        nb.append_page(self.scrolled(hp), self.lbl_hd_p)
        # historia: data, skan, porty, K, W, Ś, N, id
        self.hh_store = Gtk.ListStore(str, str, str, str, str, str, str, str)
        hh = Gtk.TreeView(model=self.hh_store)
        for i, (title, color) in enumerate([("Data", None), ("Skan", None), ("Otwarte porty", None),
                                            ("Krytyczne", SEV_COLOR["KRYTYCZNE"]), ("Wysokie", SEV_COLOR["WYSOKIE"]),
                                            ("Średnie", SEV_COLOR["ŚREDNIE"]), ("Niskie", SEV_COLOR["NISKIE"])]):
            r = Gtk.CellRendererText(xalign=0 if i < 2 else 0.5)
            if color:
                r.set_property("foreground", color)
                r.set_property("weight", 700)
            c = Gtk.TreeViewColumn(title, r, text=i)
            c.set_expand(i == 1)
            hh.append_column(c)
        self.setup_columns(hh, "host_scans", ["date", "scan", "ports", "crit", "high", "medium", "low"],
                           mono=("date",))
        hh.connect("row-activated", lambda v, path, col: self.open_scan_id(self.hh_store[path][7]))
        self.lbl_hd_h = Gtk.Label(label="Historia skanów")
        nb.append_page(self.scrolled(hh), self.lbl_hd_h)
        hb.pack_start(nb, True, True, 0)
        self.host_stack.add_named(hb, "host")

        page = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL, position=360)
        page.pack1(left, resize=False, shrink=False)
        page.pack2(self.host_stack, resize=True, shrink=False)
        return page

    def host_index(self):
        if self._host_idx is None:
            self._host_idx = build_host_index(getattr(self, "_scans_cache", None) or list_scans())
        return self._host_idx

    def refresh_hosts(self, rebuild=True):
        if rebuild:
            self._host_idx = None
        idx = self.host_index()
        q = self.hs_search.get_text().strip().lower()
        only = self.k_hs_problems.get_active()
        for ch in self.hosts_list.get_children():
            self.hosts_list.remove(ch)
        for ip in sorted(idx, key=lambda x: (na.SEV_RANK.get(idx[x]["worst"], 9), ipkey(x))):
            e = idx[ip]
            text = " ".join([ip] + e["names"] + [e["vendor"] or "", e["os"] or ""]).lower()
            if (q and q not in text) or (only and not e["worst"]):
                continue
            row = Gtk.ListBoxRow()
            row.ip = ip
            b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1, margin=7)
            t = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
            dot = f"<span foreground='{SEV_COLOR[e['worst']]}'>●</span> " if e["worst"] else ""
            t.set_markup(f"{dot}<b>{html.escape(ip)}</b>  {NT(html.escape(', '.join(e['names'][:2])))}")
            m = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
            m.set_markup(f"<small>ostatnio {e['last']} · skanów: {len(e['visits'])} · "
                         f"{counts_markup(e['current'])}</small>")
            m.get_style_context().add_class("dim-label")
            b.pack_start(t, False, False, 0)
            b.pack_start(m, False, False, 0)
            row.add(b)
            self.hosts_list.add(row)
        self.hosts_list.show_all()

    def show_host(self, ip):
        e = self.host_index().get(ip)
        if not e:
            return
        self.cur_host = ip
        self.hd_title.set_markup(f"<span size='x-large' weight='bold'>{html.escape(ip)}</span>"
                                 + (f"  <span size='large'>{NT(html.escape(', '.join(e['names'])))}</span>"
                                    if e["names"] else ""))
        self.hd_sub.set_text(f"Pierwszy raz: {e['first']}   ostatnio: {e['last']}   skanów: {len(e['visits'])}"
                             + (f"\nSystem: {e['os']}" if e["os"] else "")
                             + (f"\nProducent (MAC): {e['vendor']}" if e["vendor"] else ""))
        self.hd_counts.set_markup("Aktualnie: " + counts_markup(e["current"]))
        self.fill_findings(self.hf_store, e["current"])
        self.lbl_hd_f.set_text(f"Aktualne problemy ({len(e['current'])})")
        self.hp_store.clear()
        for pe in sorted(e["ports"].values(), key=lambda x: (x["port"].split("/")[1], int(x["port"].split("/")[0]))):
            self.hp_store.append([pe["port"], pe["svc"], pe["first"], pe["last"],
                                  "tak" if pe["now"] else "nie widziany", str(pe["times"]),
                                  int(pe["port"].split("/")[0])])
        self.lbl_hd_p.set_text(f"Porty ({len(e['ports'])})")
        self.hh_store.clear()
        for v in reversed(e["visits"]):
            c = v["counts"]
            self.hh_store.append([v["date"], v["name"], str(len(v["ports"])), str(c["KRYTYCZNE"]),
                                  str(c["WYSOKIE"]), str(c["ŚREDNIE"]), str(c["NISKIE"]), v["id"]])
        self.lbl_hd_h.set_text(f"Historia skanów ({len(e['visits'])})")
        self.host_stack.set_visible_child_name("host")

    def on_host_report(self, *_):
        e = self.host_index().get(getattr(self, "cur_host", None))
        if not e:
            return
        path = self.save_dialog("Zapisz raport HTML hosta", i18n.html_name(core.host_report_basename(e)),
                                "*.html")
        if not path:
            return
        try:
            na.write_host_html(path, e)
            Gio.AppInfo.launch_default_for_uri(GLib.filename_to_uri(path), None)
        except Exception as ex:  # noqa: BLE001
            self.error(f"Nie udało się zapisać raportu: {ex}")

    # ---------------- powtarzanie skanów i profile ----------------
    def _scan_params(self, scan):
        p = dict(scan.get("params") or {})
        p.setdefault("targets", scan.get("targets", []))
        p.setdefault("name", scan.get("name", ""))
        return p

    def on_repeat(self, *_):
        if not self.scan:
            return
        if self.job:
            self.error("Trwa inny skan – poczekaj, aż się zakończy.")
            return
        self.load_form(self._scan_params(self.scan))
        self.current_profile = next((p for p in load_profiles() if p["id"] == self.scan.get("profile_id")), None)
        self.refresh_profiles()
        self.on_start()

    def on_load_scan_params(self, *_):
        if not self.scan:
            return
        self.load_form(self._scan_params(self.scan))
        self.current_profile = None
        self.refresh_profiles()
        self.pages.set_visible_child_name("scan")

    def on_save_profile_from_scan(self, *_):
        if self.scan:
            self.on_save_profile(params=self._scan_params(self.scan), category=self.scan.get("category", ""))

    def _profile_header(self, row, before):
        key = row.group if hasattr(row, "group") else None
        if before is not None and getattr(before, "group", None) == key:
            row.set_header(None)
            return
        lbl = Gtk.Label(xalign=0, margin_start=8, margin_top=6, margin_bottom=2)
        shown = T(key) if key == "★ Ulubione" else (NT(html.escape(key)) if key else T("Bez kategorii"))
        lbl.set_markup(f"<small><b>{shown}</b></small>")
        lbl.get_style_context().add_class("dim-label")
        row.set_header(lbl)

    def refresh_profiles(self):
        for ch in self.profiles.get_children():
            self.profiles.remove(ch)
        profs = load_profiles()
        profs.sort(key=lambda p: (not p.get("favorite"), (p.get("category") or "~").lower(), p["name"].lower()))
        for pr in profs:
            row = Gtk.ListBoxRow()
            row.profile_id = pr["id"]
            row.group = "★ Ulubione" if pr.get("favorite") else (pr.get("category") or "")
            b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1, margin=6, margin_start=10)
            t = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
            t.set_markup(("★ " if pr.get("favorite") else "") + f"<b>{NT(html.escape(pr['name']))}</b>")
            m = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
            pp = pr.get("params")
            tg = " ".join(pp.get("targets", [])) if core.valid_profile_lists(pp) else T("Niepoprawny format profilu.")
            m.set_markup(f"<small>{NT(html.escape(tg))}"
                         + (f" · {NT(html.escape(pr['category']))}" if pr.get("favorite") and pr.get("category") else "")
                         + (f" · ostatnio {pr['last_run']}" if pr.get("last_run") else "") + "</small>")
            m.get_style_context().add_class("dim-label")
            b.pack_start(t, False, False, 0)
            b.pack_start(m, False, False, 0)
            row.add(b)
            self.profiles.add(row)
            if self.current_profile and pr["id"] == self.current_profile["id"]:
                self.profiles.select_row(row)
        self.profiles.show_all()

    def on_profile_row(self, lb, row):
        pr = next((p for p in load_profiles() if p["id"] == row.profile_id), None)
        if pr and not self.job:
            if not core.valid_profile_lists(pr.get("params")):
                self.error("Niepoprawny format profilu.")
                return
            self.current_profile = pr
            self.load_form(pr["params"])

    def on_save_profile(self, params=None, category=None):
        if params is None:
            try:
                params = self.collect_params()
            except ValueError as e:
                self.error(str(e))
                return
        profs = load_profiles()
        d = Gtk.Dialog(title="Zapisz profil skanu", transient_for=self, modal=True)
        d.add_buttons("Anuluj", Gtk.ResponseType.CANCEL, "Zapisz", Gtk.ResponseType.ACCEPT)
        d.set_default_response(Gtk.ResponseType.ACCEPT)
        g = Gtk.Grid(column_spacing=10, row_spacing=8, margin=14)
        e_name = Gtk.Entry(activates_default=True, width_chars=34)
        e_name.set_text(params.get("name") or " ".join(params.get("targets", [])) or "")
        c_cat = Gtk.ComboBoxText.new_with_entry()
        for c in sorted({p.get("category") for p in profs if p.get("category")}):
            c_cat.append_text(NT(c))
        cat0 = category if category is not None else (self.current_profile or {}).get("category", "")
        c_cat.get_child().set_text(cat0 or "")
        c_cat.get_child().set_placeholder_text("np. Biuro, Klienci, Serwery publiczne")
        k_fav = Gtk.CheckButton(label="Ulubiony (na górze listy)")
        k_fav.set_active(bool((self.current_profile or {}).get("favorite")))
        for i, (lab, w) in enumerate([("Nazwa", e_name), ("Kategoria", c_cat)]):
            g.attach(Gtk.Label(label=lab, xalign=1), 0, i, 1, 1)
            g.attach(w, 1, i, 1, 1)
        g.attach(k_fav, 1, 2, 1, 1)
        note = Gtk.Label(xalign=0, wrap=True, max_width_chars=50)
        note.set_markup("<small>Profil z tą samą nazwą zostanie zaktualizowany.</small>")
        note.get_style_context().add_class("dim-label")
        g.attach(note, 1, 3, 1, 1)
        d.get_content_area().add(g)
        d.show_all()
        ok = d.run() == Gtk.ResponseType.ACCEPT
        name, cat, fav = e_name.get_text().strip(), c_cat.get_child().get_text().strip(), k_fav.get_active()
        d.destroy()
        if not ok or not name:
            return
        pp = profile_params(params)
        pp["name"] = name
        pr = next((p for p in profs if p["name"].lower() == name.lower()), None)
        if pr:
            pr.update({"params": pp, "category": cat, "favorite": fav})
        else:
            pr = {"id": uuid.uuid4().hex[:10], "name": name, "category": cat, "favorite": fav, "params": pp,
                  "created": dt.datetime.now().strftime("%Y-%m-%d %H:%M"), "last_run": ""}
            profs.append(pr)
        save_profiles(profs)
        self.current_profile = pr
        self.refresh_profiles()

    def _selected_profile(self):
        row = self.profiles.get_selected_row()
        if not row:
            self.error("Najpierw zaznacz profil na liście.")
            return None, None
        profs = load_profiles()
        return profs, next((p for p in profs if p["id"] == row.profile_id), None)

    def on_toggle_favorite(self):
        profs, pr = self._selected_profile()
        if pr:
            pr["favorite"] = not pr.get("favorite")
            save_profiles(profs)
            self.current_profile = pr
            self.refresh_profiles()

    def on_delete_profile(self):
        profs, pr = self._selected_profile()
        if not pr:
            return
        d = Gtk.MessageDialog(transient_for=self, message_type=Gtk.MessageType.QUESTION,
                              buttons=Gtk.ButtonsType.NONE, text="Usunąć ten profil?")
        d.format_secondary_text(pr["name"])
        d.add_buttons("Anuluj", Gtk.ResponseType.CANCEL, "Usuń", Gtk.ResponseType.ACCEPT)
        ok = d.run() == Gtk.ResponseType.ACCEPT
        d.destroy()
        if ok:
            save_profiles([p for p in profs if p["id"] != pr["id"]])
            if self.current_profile and self.current_profile["id"] == pr["id"]:
                self.current_profile = None
            self.refresh_profiles()

    def show_scan(self, scan):
        self.scan = scan
        name = scan.get("name") or " ".join(scan["targets"])
        self.l_title.set_markup(f"<span size='x-large' weight='bold'>{NT(html.escape(name))}</span>")
        sub = (f"{scan['date']}   cele: {' '.join(scan['targets'])}   "
               f"aktywne hosty: {len(scan['hosts'])}   czas: {fmt_duration(scan.get('duration', 0))}")
        if scan.get("compared_to"):
            n_new = sum(1 for f in scan["findings"] if f.get("new"))
            sub += (f"\nW porównaniu ze skanem z {scan['compared_to']['date']}: "
                    f"{n_new} nowych, {len(scan.get('resolved', []))} rozwiązanych")
        else:
            sub += "\nPierwszy skan tych adresów – kolejne będą z nim porównywane."
        subs = core.new_subdomains(scan)
        if subs:
            sub += (f"\nNowe subdomeny, jeszcze nieskanowane ({len(subs)}): "
                    + NT(", ".join(n["name"] for n in subs[:8])) + ("…" if len(subs) > 8 else ""))
        if not scan.get("privileged"):
            sub += "\nSkan bez uprawnień: bez rozpoznawania systemu i bez UDP."
        pp = scan.get("params", {})
        extra = []
        if pp.get("fingerprint", False):
            extra.append("rozpoznawanie produktów")
        if pp.get("exposure", False):
            extra.append("listowanie katalogów i wystawione pliki")
        if pp.get("shodan"):
            extra.append("Shodan")
        if pp.get("tls") == "nmap":
            extra.append("TLS (nmap)")
        elif pp.get("tls") == "testssl":
            extra.append("TLS (testssl.sh)")
        if pp.get("http"):
            extra.append("HTTP")
        if pp.get("wp"):
            extra.append("WordPress")
        if pp.get("nuclei", "off") != "off":
            extra.append("nuclei (" + ("szybki" if pp["nuclei"] == "quick" else "pełny") + ")")
        if pp.get("ipv6"):
            extra.append("IPv6")
        if pp.get("mail"):
            extra.append("poczta i DNS" + (" z testem open relay" if pp.get("mail_relay") else ""))
        if pp.get("subdomains"):
            extra.append("subdomeny")
        if extra:
            sub += "\nTesty dodatkowe: " + ", ".join(extra) + "."
        if pp.get("exposure", False) and not pp.get("redact", True):
            sub += "\nMaskowanie haseł wyłączone – dowody zawierają jawne hasła i klucze."
        if scan.get("cve_db_date"):
            sub += f"\nCVE dopasowane offline z lokalnej bazy z {scan['cve_db_date']}."
        elif scan.get("params", {}).get("cve_source") == "vulners":
            sub += "\nCVE pobrane online z vulners.com."
        cx = pp.get("context", "auto")
        if cx == "lan":
            sub += "\nKontekst: sieć wewnętrzna – wagi za samą dostępność usług obniżone."
        elif cx == "internet":
            sub += "\nKontekst: jak w internecie – wagi za ekspozycję podniesione dla wszystkich hostów."
        named = [(n, h["ip"]) for h in scan.get("hosts", []) for n in h.get("names") or [h.get("target_name")]
                 if n and n != h["ip"]]
        if named:
            sub += ("\nSkan po nazwie: " + ", ".join(f"{n} → {i}" for n, i in named[:3]) + ("…" if len(named) > 3 else "")
                    + ". Porty i usługi dotyczą całego adresu IP (za reverse proxy mogą należeć do innych stron), "
                      "testy WWW – tylko podanych nazw.")
        ver = scan.get("app_version") or "przed 0.9.0"
        sub += f"\nWykonano w NetAudit {ver}" + ("" if ver == na.VERSION else f" (obecnie zainstalowana: {na.VERSION})") + "."
        self.l_sub.set_text(sub)

        self._guard = True
        self.sev_filter = None
        for s, b in self.sev_buttons.items():
            n = sum(1 for f in scan["findings"] if f["sev"] == s)
            b.get_child().set_markup(f"<span foreground='{SEV_COLOR[s]}' weight='bold' size='large'>{n}</span>"
                                     f"  {s.capitalize()}")
            b.set_active(False)
        self._guard = False
        self.search.set_text("")
        self.k_new.set_active(False)
        self.k_new.set_sensitive(bool(scan.get("compared_to")))

        self.fill_findings(self.f_store, scan["findings"])
        self.fill_findings(self.r_store, scan.get("resolved", []))
        self.lbl_tab_f.set_text(f"Znaleziska ({len(scan['findings'])})")
        self.lbl_tab_r.set_text(f"Rozwiązane ({len(scan.get('resolved', []))})")

        self.h_store.clear()
        by_ip = {}
        for f in scan["findings"]:
            by_ip.setdefault(f["ip"], []).append(f)
        for h in scan["hosts"]:
            fs = by_ip.get(h["ip"], [])
            worst = min((na.SEV_RANK[f["sev"]] for f in fs), default=None)
            osg = f"{h['os'][0][0]} ({h['os'][0][1]}%)" if h.get("os") else ""
            it = self.h_store.append(None, [h["ip"], na.host_label(h), h.get("vendor") or "", osg,
                                            str(len(fs)) if fs else "",
                                            SEV_COLOR[na.SEV[worst]] if worst is not None else "#000",
                                            worst is not None, ipkey(h["ip"])])
            for p in sorted(h["ports"], key=lambda p: (p["proto"], p["port"])):
                svc = " ".join(x for x in (p.get("product"), p.get("version")) if x) or p.get("name", "")
                pf = [f for f in fs if f["port"] == f"{p['port']}/{p['proto']}"]
                pw = min((na.SEV_RANK[f["sev"]] for f in pf), default=None)
                self.h_store.append(it, [f"   {p['port']}/{p['proto']}", svc, p.get("extrainfo") or "", "",
                                         str(len(pf)) if pf else "",
                                         SEV_COLOR[na.SEV[pw]] if pw is not None else "#000",
                                         pw is not None, ""])
        self.lbl_tab_h.set_text(f"Hosty ({len(scan['hosts'])})")
        self.fill_trend(scan)
        try:
            with open(os.path.join(RAW_DIR, scan["id"], "scan.log"), encoding="utf-8") as fh:
                self.scan_log.get_buffer().set_text(fh.read())
        except OSError:
            self.scan_log.get_buffer().set_text("Log niedostępny dla tego skanu (zapisywany od tej wersji aplikacji).")
        self.res_stack.set_visible_child_name("results")
        self.nb.set_current_page(0)

    @staticmethod
    def fill_findings(store, findings):
        store.clear()
        _FINDINGS[id(store)] = list(findings)
        for i, f in enumerate(findings):
            title, detail = T(f["title"]), T(f.get("detail") or "")
            tip = html.escape(f"{title}\n{detail}") if detail else html.escape(title)
            store.append([f["sev"], f["ip"], f.get("hostname") or "", str(f["port"]), title,
                          detail, bool(f.get("new")), na.SEV_RANK[f["sev"]],
                          SEV_COLOR[f["sev"]], tip, ipkey(f["ip"]), T("nowe") if f.get("new") else "",
                          T(f["sev"]), i])

    def on_sev_toggle(self, btn, sev):
        if self._guard:
            return
        self._guard = True
        if btn.get_active():
            self.sev_filter = sev
            for s, b in self.sev_buttons.items():
                if s != sev:
                    b.set_active(False)
        else:
            self.sev_filter = None
        self._guard = False
        self.refilter()

    def visible_finding(self, model, it, _data):
        if self.sev_filter and model[it][0] != self.sev_filter:
            return False
        if self.k_new.get_active() and not model[it][6]:
            return False
        q = self.search.get_text().strip().lower()
        if q and q not in " ".join(model[it][1:6]).lower():
            return False
        return True

    def refilter(self):
        self.f_filter.refilter()

    # ---------------- eksport / usuwanie ----------------
    def save_dialog(self, title, filename, pattern):
        d = Gtk.FileChooserDialog(title=title, transient_for=self, action=Gtk.FileChooserAction.SAVE)
        d.add_buttons("Anuluj", Gtk.ResponseType.CANCEL, "Zapisz", Gtk.ResponseType.ACCEPT)
        d.set_do_overwrite_confirmation(True)
        d.set_current_name(filename)
        d.set_current_folder(GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOCUMENTS) or os.path.expanduser("~"))
        flt = Gtk.FileFilter()
        flt.add_pattern(pattern)
        d.set_filter(flt)
        path = d.get_filename() if d.run() == Gtk.ResponseType.ACCEPT else None
        d.destroy()
        return path

    def base_name(self):
        return core.report_basename(self.scan)

    def on_export_html(self, *_):
        if not self.scan:
            return
        path = self.save_dialog("Zapisz raport HTML", i18n.html_name(self.base_name()), "*.html")
        if not path:
            return
        hosts = {h["ip"]: h for h in self.scan["hosts"]}
        meta = report_meta(self.scan, getattr(self, "_scans_cache", None) or list_scans())
        try:
            na.write_html(path, self.scan["findings"], hosts, meta)
            Gio.AppInfo.launch_default_for_uri(GLib.filename_to_uri(path), None)
        except Exception as e:  # noqa: BLE001
            self.error(f"Nie udało się zapisać raportu: {e}")

    def on_export_json(self, *_):
        if not self.scan:
            return
        path = self.save_dialog("Eksportuj dane JSON", self.base_name() + ".json", "*.json")
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(self.scan, fh, ensure_ascii=False, indent=2)

    def on_delete(self, *_):
        if not self.scan:
            return
        d = Gtk.MessageDialog(transient_for=self, message_type=Gtk.MessageType.QUESTION,
                              buttons=Gtk.ButtonsType.NONE, text="Usunąć ten skan z historii?")
        d.format_secondary_text("Wyniki i surowe pliki nmapa zostaną usunięte.")
        d.add_buttons("Anuluj", Gtk.ResponseType.CANCEL, "Usuń skan", Gtk.ResponseType.ACCEPT)
        d.get_widget_for_response(Gtk.ResponseType.ACCEPT).get_style_context().add_class("destructive-action")
        ok = d.run() == Gtk.ResponseType.ACCEPT
        d.destroy()
        if ok:
            delete_scan(self.scan["id"])
            self.scan = None
            self.refresh_history()
            self.res_stack.set_visible_child_name("empty")

    def on_copy_log(self, *_):
        from gi.repository import Gdk
        buf = self.log.get_buffer()
        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(
            buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False), -1)

    def on_lang(self, _item, code):
        if self.job:
            self.error("Zmiana języka jest możliwa po zakończeniu skanu.")
            return
        save_settings({"lang": code})
        i18n.set_lang(code if code != "auto" else i18n.system_lang())
        app = self.get_application()
        win = MainWindow(app)              # najpierw nowe okno, potem zamknięcie starego
        if self.scan:
            win.show_scan(self.scan)
        win.present()
        self.destroy()

    def on_about(self, *_):
        d = Gtk.Dialog(title="O programie", transient_for=self, modal=True)
        d.add_button("Zamknij", Gtk.ResponseType.CLOSE)
        d.set_default_size(620, 520)
        box = d.get_content_area()
        box.set_spacing(8)
        box.pack_start(logo_image(brand.mark_svg, 72, margin_top=16), False, False, 0)
        head = Gtk.Label(margin=12)
        head.set_markup(f"<span size='x-large' weight='bold'>NetAudit {html.escape(na.VERSION)}</span>\n"
                        f"<span foreground='{style.MUTED}'>Skaner bezpieczeństwa sieci lokalnej i serwerów</span>")
        head.set_justify(Gtk.Justification.CENTER)
        box.pack_start(head, False, False, 0)
        box.pack_start(Gtk.Label(label="© T&I Bartłomiej Nitka · licencja MIT"), False, False, 0)
        row = Gtk.Box(spacing=12, halign=Gtk.Align.CENTER)
        lic = Gtk.Button(label="Licencja")
        lic.connect("clicked", lambda *_: self.show_license(d))
        row.pack_start(lic, False, False, 0)
        link = Gtk.Label()
        link.set_markup(f"<a href='{REPO_URL}'>{REPO_URL.removeprefix('https://')}</a>")
        row.pack_start(link, False, False, 0)
        box.pack_start(row, False, False, 0)
        tv = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD,
                          left_margin=12, right_margin=12, top_margin=8)
        try:
            fn = "CHANGELOG.md" if i18n.lang() == "pl" else "CHANGELOG.en.md"
            if not os.path.exists(os.path.join(APP_DIR, fn)):
                fn = "CHANGELOG.md"
            with open(os.path.join(APP_DIR, fn), encoding="utf-8") as fh:
                fill_changelog(tv.get_buffer(), fh.read())
        except OSError:
            tv.get_buffer().set_text("Brak pliku CHANGELOG.md.")
        sw = Gtk.ScrolledWindow(margin=12)
        sw.add(tv)
        box.pack_start(sw, True, True, 0)
        d.show_all()
        d.run()
        d.destroy()

    def show_license(self, parent):
        """Pełny tekst licencji MIT (plik LICENSE) i informacja o nazwach i logo."""
        d = Gtk.Dialog(title="Licencja", transient_for=parent, modal=True)
        d.add_button("Zamknij", Gtk.ResponseType.CLOSE)
        d.set_default_size(680, 520)
        box = d.get_content_area()
        box.set_spacing(8)
        note = Gtk.Label(label="Nazwy i logo NetAudit oraz T&I nie są objęte licencją MIT.",
                         wrap=True, xalign=0, margin_top=12, margin_start=12, margin_end=12)
        box.pack_start(note, False, False, 0)
        rules = Gtk.Label(xalign=0, margin_start=12, margin_end=12)
        rules.set_markup(f"<a href='{REPO_URL}/blob/main/TRADEMARKS.md'>Zasady używania nazw i logo</a>")
        box.pack_start(rules, False, False, 0)
        tv = Gtk.TextView(editable=False, cursor_visible=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD,
                          left_margin=12, right_margin=12, top_margin=8, bottom_margin=8)
        buf = tv.get_buffer()
        try:
            with open(os.path.join(APP_DIR, "LICENSE"), encoding="utf-8") as fh:
                buf.insert(buf.get_end_iter(), fh.read())   # insert() omija T(): tekst prawny bez zmian
        except OSError:
            buf.set_text("Brak pliku LICENSE.")
        sw = Gtk.ScrolledWindow(margin=12)
        sw.add(tv)
        box.pack_start(sw, True, True, 0)
        d.show_all()
        d.run()
        d.destroy()

    def error(self, text):
        d = Gtk.MessageDialog(transient_for=self, message_type=Gtk.MessageType.ERROR,
                              buttons=Gtk.ButtonsType.CLOSE, text=text)
        d.run()
        d.destroy()


def fill_changelog(buf, text):
    """Insert CHANGELOG.md into a TextBuffer as formatted text instead of raw Markdown."""
    tags = {
        "version": buf.create_tag(None, weight=Pango.Weight.BOLD, scale=1.35,
                                  pixels_above_lines=18, pixels_below_lines=4),
        "heading": buf.create_tag(None, weight=Pango.Weight.BOLD, scale=1.1,
                                  pixels_above_lines=10, pixels_below_lines=2),
        "para": buf.create_tag(None, pixels_above_lines=4),
    }
    first = True
    for kind, level, markup in clog.parse(text):
        if kind == "bullet":
            tag = tags.get(("bullet", level))
            if tag is None:
                tag = tags[("bullet", level)] = buf.create_tag(
                    None, left_margin=12 + 20 * (level + 1), indent=-14, pixels_above_lines=2)
            markup = ("•  " if level == 0 else "◦  ") + markup
        else:
            tag = tags[kind]
        if not first:
            buf.insert(buf.get_end_iter(), "\n")
        start = buf.get_end_iter().get_offset()
        buf.insert_markup(buf.get_end_iter(), markup, -1)
        buf.apply_tag(tag, buf.get_iter_at_offset(start), buf.get_end_iter())
        first = False


class App(Gtk.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.FLAGS_NONE)

    def do_activate(self):
        win = self.get_active_window()
        if not win:
            if not shutil.which("nmap"):
                d = Gtk.MessageDialog(message_type=Gtk.MessageType.ERROR, buttons=Gtk.ButtonsType.CLOSE,
                                      text="Nie znaleziono programu nmap")
                d.format_secondary_text("Zainstaluj go poleceniem:\n\nsudo apt install nmap")
                d.run()
                d.destroy()
                return
            apply_style()
            set_app_icon()
            win = MainWindow(self)
        win.present()


if __name__ == "__main__":
    GLib.set_prgname(APP_ID)
    GLib.set_application_name("NetAudit")
    sys.exit(App().run(sys.argv))
