#!/usr/bin/env bash
# Instalator wersji serwerowej NetAudit (Debian / Ubuntu, bez interfejsu graficznego)
# NetAudit server edition installer (Debian / Ubuntu, no graphical interface)
#
#   sudo bash install-server.sh            instalacja / aktualizacja  ·  install / upgrade
#   sudo bash install-server.sh --yes      bez pytań (domyślne odpowiedzi)  ·  no questions (defaults)
#   sudo bash install-server.sh --uninstall   usuń program (dane zostają)  ·  remove program (data stays)
#
# Język komunikatów / message language: wg systemu ($LANG), można wymusić: NETAUDIT_LANG=en
set -e
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST=/opt/netaudit
BIN=/usr/local/bin/netaudit-server
ETC=/etc/netaudit
DATA=/var/lib/netaudit
UNITS=/etc/systemd/system
YES=0
[[ " $* " == *" --yes "* ]] && YES=1

L="${NETAUDIT_LANG:-}"
if [[ -z "$L" ]]; then
  case "${LANGUAGE:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in pl*|PL*) L=pl ;; *) L=en ;; esac
fi
m() { if [[ "$L" == pl ]]; then echo "$1"; else echo "$2"; fi; }
ask_yes() { [[ $YES == 1 ]] && return 0; local a; read -r -p "$(m "$1 [T/n] " "$2 [Y/n] ")" a; [[ ! "$a" =~ ^[nN] ]]; }
ask_no()  { [[ $YES == 1 ]] && return 1; local a; read -r -p "$(m "$1 [t/N] " "$2 [y/N] ")" a; [[ "$a" =~ ^[tTyY] ]]; }

if [[ $EUID -ne 0 ]]; then
  m "Uruchom przez sudo: sudo bash $0" "Run with sudo: sudo bash $0"; exit 1
fi

if [[ "$1" == "--uninstall" ]]; then
  for t in "$UNITS"/netaudit-scan@*.timer; do
    [[ -e "$t" ]] || continue
    systemctl disable --now "$(basename "$t")" 2>/dev/null || true
    rm -f "$t"
  done
  systemctl disable --now netaudit-cvedb.timer 2>/dev/null || true
  rm -f "$UNITS/netaudit-scan@.service" "$UNITS/netaudit-cvedb.service" "$UNITS/netaudit-cvedb.timer"
  systemctl daemon-reload
  rm -rf "$DEST" "$BIN"
  m "Usunięto program i harmonogramy. Dane i raporty zostały w $DATA, konfiguracja w $ETC." \
    "Program and schedules removed. Data and reports remain in $DATA, configuration in $ETC."
  exit 0
fi

# --- zależności / dependencies
missing=()
command -v python3 >/dev/null || missing+=(python3)
command -v nmap >/dev/null || missing+=(nmap)
python3 -c "import dns.resolver" 2>/dev/null || missing+=(python3-dnspython)   # moduł poczta/DNS · mail/DNS module
if (( ${#missing[@]} )); then
  m "Instaluję: ${missing[*]}" "Installing: ${missing[*]}"
  apt-get update -qq && apt-get install -y -qq "${missing[@]}"
fi
PYV=$(python3 -c 'import sys; print("%d%02d" % sys.version_info[:2])')
if (( PYV < 309 )); then
  m "Wymagany Python 3.9 lub nowszy." "Python 3.9 or newer is required."; exit 1
fi
if ! command -v testssl >/dev/null && ! command -v testssl.sh >/dev/null; then
  if ask_no "Zainstalować testssl.sh (pełny test TLS, opcjonalny)?" "Install testssl.sh (full TLS test, optional)?"; then
    apt-get install -y -qq testssl.sh || m "Nie udało się – pakiet testssl.sh nie jest dostępny w repozytorium." \
                                          "Failed – the testssl.sh package is not available in the repository."
  fi
fi

# --- program
mkdir -p "$DEST"
rm -f "$DEST"/netaudit*.py
for f in netaudit.py netaudit_core.py netaudit_server.py netaudit_cvedb.py netaudit_external.py \
         netaudit_fingerprint.py netaudit_exposure.py netaudit_i18n.py netaudit_report.py netaudit_brand.py \
         netaudit_maildns.py netaudit_subdomains.py netaudit_storage.py \
         lang_en.json VERSION CHANGELOG.md CHANGELOG.en.md; do
  [[ -e "$SRC/$f" ]] && install -m 644 "$SRC/$f" "$DEST/$f"
done
# opis wersji serwerowej leży w docs/ (w starszych paczkach obok skryptów)
# server docs live in docs/ (next to the scripts in older packages)
for f in README_SERVER.md README_SERVER.en.md; do
  for src in "$SRC/docs/$f" "$SRC/$f"; do
    if [[ -e "$src" ]]; then install -m 644 "$src" "$DEST/$f"; break; fi
  done
done
chmod 755 "$DEST/netaudit_server.py"
ln -sf "$DEST/netaudit_server.py" "$BIN"

# --- katalogi i konfiguracja / directories and configuration
install -d -m 700 "$DATA" "$DATA/reports"
install -d -m 755 "$ETC"
if [[ ! -e "$ETC/server.json" ]]; then
  cat > "$ETC/server.json" <<EOF
{
  "data": "$DATA",
  "reports": "$DATA/reports",
  "lang": "$L",
  "keep": 0,
  "hook": "",
  "hook_always": false
}
EOF
  m "Utworzono konfigurację: $ETC/server.json" "Created configuration: $ETC/server.json"
fi

# --- jednostki systemd / systemd units
cat > "$UNITS/netaudit-scan@.service" <<'EOF'
[Unit]
Description=NetAudit – scan of profile %i
Wants=network-online.target
After=network-online.target

[Service]
UMask=0077
Type=oneshot
ExecStart=/usr/local/bin/netaudit-server scan --profile %i
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=12h
# kod 2 = nowe znaleziska (przy --fail-on) – to nie błąd usługi / exit code 2 = new findings, not a failure
SuccessExitStatus=2
EOF
cat > "$UNITS/netaudit-cvedb.service" <<'EOF'
[Unit]
Description=NetAudit – update of the local CVE / KEV database
Wants=network-online.target
After=network-online.target

[Service]
UMask=0077
Type=oneshot
ExecStart=/usr/local/bin/netaudit-server update-db
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=2h
EOF
cat > "$UNITS/netaudit-cvedb.timer" <<'EOF'
[Unit]
Description=NetAudit – daily CVE / KEV database update

[Timer]
OnCalendar=*-*-* 05:10
RandomizedDelaySec=1800
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload

if ask_yes "Aktualizować bazę CVE codziennie (timer systemd)?" "Update the CVE database daily (systemd timer)?"; then
  systemctl enable --now netaudit-cvedb.timer >/dev/null
fi
if [[ ! -e "$DATA/cve.sqlite" ]] && ask_yes "Pobrać bazę CVE teraz (kilkaset MB, kilka minut)?" \
                                           "Download the CVE database now (a few hundred MB, a few minutes)?"; then
  "$BIN" update-db || m "Pobieranie nie powiodło się – spróbuj później: netaudit-server update-db" \
                        "Download failed – try later: netaudit-server update-db"
fi

echo
m "Gotowe. NetAudit $(cat "$DEST/VERSION") (wersja serwerowa)." "Done. NetAudit $(cat "$DEST/VERSION") (server edition)."
m "Dalej:
  1. Skopiuj profile z aplikacji (~/.local/share/netaudit/profiles.json) i zaimportuj:
       sudo netaudit-server profile-import profiles.json
  2. Skan próbny:   sudo netaudit-server scan --profile \"Nazwa profilu\"
  3. Harmonogram:   sudo netaudit-server schedule set \"Nazwa profilu\" weekly
  4. Stan:          sudo netaudit-server status
Opis: $DEST/README_SERVER.md" \
  "Next:
  1. Copy the profiles from the app (~/.local/share/netaudit/profiles.json) and import them:
       sudo netaudit-server profile-import profiles.json
  2. Test scan:     sudo netaudit-server scan --profile \"Profile name\"
  3. Schedule:      sudo netaudit-server schedule set \"Profile name\" weekly
  4. Status:        sudo netaudit-server status
Docs: $DEST/README_SERVER.en.md"
