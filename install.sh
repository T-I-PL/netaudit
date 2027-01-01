#!/usr/bin/env bash
# Instalator NetAudit dla Linux Mint / Ubuntu (instalacja dla bieżącego użytkownika)
# NetAudit installer for Linux Mint / Ubuntu (per-user installation)
#
# Język komunikatów / message language: wg systemu ($LANG), można wymusić: NETAUDIT_LANG=en bash install.sh
set -e
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/.local/share/netaudit/app"
DESKTOP="$HOME/.local/share/applications/pl.netaudit.App.desktop"

L="${NETAUDIT_LANG:-}"
if [[ -z "$L" ]]; then
  case "${LANGUAGE:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in pl*|PL*) L=pl ;; *) L=en ;; esac
fi
# m "tekst po polsku" "English text"
m() { if [[ "$L" == pl ]]; then echo "$1"; else echo "$2"; fi; }
# yes_default_yes "pytanie" "question"  → 0 = tak/yes
ask_yes() { local a; read -r -p "$(m "$1 [T/n] " "$2 [Y/n] ")" a; [[ ! "$a" =~ ^[nN] ]]; }
ask_no()  { local a; read -r -p "$(m "$1 [t/N] " "$2 [y/N] ")" a; [[ "$a" =~ ^[tTyY] ]]; }

if [[ "$1" == "--uninstall" ]]; then
  rm -rf "$DEST" "$DESKTOP"
  m "Usunięto aplikację. Historia skanów została w ~/.local/share/netaudit/scans" \
    "The application was removed. Scan history remains in ~/.local/share/netaudit/scans"
  exit 0
fi

missing=()
[[ -x /usr/bin/nmap ]] || missing+=(nmap)
python3 -c "import gi; gi.require_version('Gtk','3.0')" 2>/dev/null || missing+=(python3-gi gir1.2-gtk-3.0)
[[ -x /usr/sbin/setcap && -x /usr/sbin/getcap ]] || missing+=(libcap2-bin)
command -v unzip >/dev/null || missing+=(unzip)
command -v curl >/dev/null || missing+=(curl)
python3 -c "import dns.resolver" 2>/dev/null || missing+=(python3-dnspython)   # moduł poczta/DNS · mail/DNS module
if ((${#missing[@]})); then
  m "Doinstalowuję: ${missing[*]}" "Installing: ${missing[*]}"
  sudo apt-get install -y "${missing[@]}"
fi

NEW_VER="$(cat "$SRC/VERSION" 2>/dev/null || echo "?")"
OLD_VER="$(cat "$DEST/VERSION" 2>/dev/null || true)"
if [[ -n "$OLD_VER" ]]; then
  m "Aktualizacja NetAudit: $OLD_VER → $NEW_VER" "Updating NetAudit: $OLD_VER → $NEW_VER"
elif [[ -f "$DEST/netaudit_gui.py" ]]; then
  m "Aktualizacja NetAudit: wersja sprzed numeracji → $NEW_VER" "Updating NetAudit: unnumbered version → $NEW_VER"
else
  m "Instalacja NetAudit $NEW_VER" "Installing NetAudit $NEW_VER"
fi

mkdir -p "$DEST" "$(dirname "$DESKTOP")"
cp "$SRC"/netaudit*.py "$SRC/lang_en.json" "$SRC/VERSION" "$SRC/CHANGELOG.md" "$SRC/CHANGELOG.en.md" \
   "$SRC/LICENSE" "$SRC/TRADEMARKS.md" \
   "$SRC/docs/assets/netaudit-icon.svg" "$DEST/"
chmod +x "$DEST/netaudit_gui.py"

cat > "$DESKTOP" <<DESK
[Desktop Entry]
Type=Application
Name=NetAudit
GenericName=Network security scanner
GenericName[pl]=Skaner bezpieczeństwa sieci
Comment=Finds vulnerable and outdated devices on the local network and on your servers
Comment[pl]=Wyszukuje podatne i przestarzałe urządzenia w sieci lokalnej i na Twoich serwerach
Exec=/usr/bin/python3 $DEST/netaudit_gui.py
Icon=$DEST/netaudit-icon.svg
Terminal=false
Categories=Network;System;Security;
Keywords=nmap;scanner;vulnerability;network;audit;
Keywords[pl]=nmap;skaner;podatności;sieć;audyt;
StartupWMClass=pl.netaudit.App
DESK
update-desktop-database "$(dirname "$DESKTOP")" 2>/dev/null || true

# Uprawnień nie nadajemy plikowi wybranemu przez PATH.
trusted_nmap() {
  local path uid mode
  [[ "$(/usr/bin/readlink -f -- "$(command -v nmap)")" == /usr/bin/nmap ]] || return 1
  for path in / /usr /usr/bin /usr/bin/nmap; do
    [[ ! -L "$path" ]] || return 1
    read -r uid mode < <(/usr/bin/stat -c '%u %a' -- "$path") || return 1
    [[ "$uid" == 0 ]] && (( (8#$mode & 022) == 0 )) || return 1
  done
  [[ -f /usr/bin/nmap && -x /usr/bin/nmap ]]
}

if ! trusted_nmap; then
  m "Pominięto nadawanie uprawnień. Sprawdź instalację /usr/bin/nmap i PATH." \
    "Skipped the permission grant. Check the /usr/bin/nmap installation and PATH."
elif ! /usr/sbin/getcap /usr/bin/nmap 2>/dev/null | grep -q cap_net_raw; then
  echo
  m "Rozpoznawanie systemów i skan UDP wymagają nadania nmapowi uprawnień do surowych gniazd." \
    "OS detection and UDP scanning require granting nmap raw socket permissions."
  if ask_yes "Nadać je teraz?" "Grant them now?"; then
    if trusted_nmap && /usr/bin/sudo /usr/sbin/setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap; then
      m "Uprawnienia nadane." "Permissions granted."
    else
      m "Nie udało się nadać uprawnień." "Failed to grant permissions."
    fi
  else
    m "Pominięto – możesz to zrobić później przyciskiem w aplikacji." "Skipped – you can do it later with a button in the app."
  fi
fi

# --- opcjonalne narzędzia do testów serwerów WWW / optional web server testing tools ---
if ! command -v testssl >/dev/null && ! command -v testssl.sh >/dev/null; then
  echo
  if ask_no "Zainstalować testssl.sh (pełny test TLS serwerów WWW, z repozytorium systemu)?" \
            "Install testssl.sh (full TLS test of web servers, from the system repository)?"; then
    sudo apt-get install -y testssl.sh
  fi
fi

if ! command -v nuclei >/dev/null && [[ ! -x "$HOME/.local/bin/nuclei" ]]; then
  echo
  m "nuclei (ProjectDiscovery) testuje aplikacje WWW: wycieki plików, błędy konfiguracji, WordPress, znane CVE." \
    "nuclei (ProjectDiscovery) tests web applications: leaked files, misconfiguration, WordPress, known CVEs."
  if ask_no "Pobrać nucleia z oficjalnych wydań na GitHubie do ~/.local/bin?" \
            "Download nuclei from the official GitHub releases to ~/.local/bin?"; then
    arch="$(uname -m)"; case "$arch" in x86_64) arch=amd64;; aarch64) arch=arm64;; esac
    tag="$(curl -sI https://github.com/projectdiscovery/nuclei/releases/latest | sed -n 's/^location:.*\/tag\/\(v[^\r]*\).*/\1/Ip' | tr -d '\r')"
    if [[ -z "$tag" ]]; then
      m "Nie udało się ustalić najnowszej wersji – pomijam." "Could not determine the latest version – skipping."
    else
      ver="${tag#v}"; tmp="$(mktemp -d)"
      base="https://github.com/projectdiscovery/nuclei/releases/download/$tag"
      zip="nuclei_${ver}_linux_${arch}.zip"
      if curl -sfL -o "$tmp/$zip" "$base/$zip" && curl -sfL -o "$tmp/sums.txt" "$base/nuclei_${ver}_checksums.txt" \
         && (cd "$tmp" && grep " $zip\$" sums.txt | sha256sum -c --quiet -); then
        mkdir -p "$HOME/.local/bin"
        unzip -o -q "$tmp/$zip" nuclei -d "$HOME/.local/bin" && chmod +x "$HOME/.local/bin/nuclei"
        m "Zainstalowano nuclei $tag (suma kontrolna zweryfikowana). Pobieram szablony testów…" \
          "Installed nuclei $tag (checksum verified). Downloading test templates…"
        "$HOME/.local/bin/nuclei" -update-templates -duc -silent || \
          m "Szablony pobiorą się przy pierwszym uruchomieniu." "Templates will be downloaded on first run."
      else
        m "Pobieranie lub weryfikacja sumy kontrolnej nie powiodła się – nuclei NIE został zainstalowany." \
          "Download or checksum verification failed – nuclei was NOT installed."
      fi
      rm -rf "$tmp"
    fi
  fi
fi

echo
m "Wskazówka: lokalną bazę CVE pobierzesz w aplikacji przyciskiem „Pobierz” albo poleceniem:" \
  "Tip: download the local CVE database in the app with the “Download” button or with:"
echo "  python3 $DEST/netaudit.py --update-cve-db"
m "Automatyczna cotygodniowa aktualizacja (cron):" "Automatic weekly update (cron):"
echo "  (crontab -l 2>/dev/null; echo '0 7 * * 1 /usr/bin/python3 $DEST/netaudit.py --update-cve-db >/dev/null 2>&1') | crontab -"
echo
m "Język aplikacji wybierzesz przyciskiem PL/EN w pasku tytułu (domyślnie: język systemu)." \
  "Choose the app language with the PL/EN button in the title bar (default: system language)."
m "Gotowe – zainstalowana wersja: $NEW_VER. NetAudit jest w menu (Internet / Administracja) – albo uruchom: python3 $DEST/netaudit_gui.py" \
  "Done – installed version: $NEW_VER. NetAudit is in the menu (Internet / Administration) – or run: python3 $DEST/netaudit_gui.py"
