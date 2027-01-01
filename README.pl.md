<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/netaudit-logo-dark.svg">
  <img src="docs/assets/netaudit-logo-light.svg" alt="NetAudit" height="96">
</picture>

# NetAudit

Lokalny skaner bezpieczeństwa sieci i serwerów oparty na [nmapie](https://nmap.org/).
Szuka podatnych i przestarzałych urządzeń w sieci LAN oraz błędów konfiguracji na serwerach wystawionych
do internetu (aplikacje WWW za reverse proxy, panele NAS na niestandardowych portach, serwery pocztowe…).

NetAudit **nie loguje się do skanowanych hostów** – pokazuje to, co widać z sieci. Jedyny wyjątek to opcjonalna
próba domyślnych haseł przez nuclei, domyślnie wyłączona.

*English version: [README.md](README.md).*

![Okno NetAudit, zakładka Wyniki: historia skanów, lista znalezisk z wagami i szczegóły wybranego znaleziska (dane przykładowe)](docs/assets/screenshot-results-pl.png)

## Edycje

Obie edycje używają tego samego silnika, reguł i formatu historii, więc ich wyniki da się porównywać.

| Edycja | Co to jest | Instalacja |
|---|---|---|
| **Desktop** (Linux, GTK) | Aplikacja okienkowa: zakładki Skanowanie / Domeny / Wyniki / Hosty, profile, historia, trend, raporty HTML | `bash install.sh` |
| **Serwer** (CLI + systemd) | Skany z terminala i z harmonogramu, raporty do katalogu, podsumowanie zmian, hook powiadomień | `sudo bash install-server.sh` – patrz [docs/README_SERVER.md](docs/README_SERVER.md) |

Krok po kroku: [Instalacja](#instalacja).

Interfejs, raporty i wszystkie teksty są dostępne **po polsku i po angielsku**.

## Co sprawdza

- Otwarte porty i wersje usług (nmap), ryzykowne usługi (Telnet, SMBv1, bazy dostępne z sieci, Docker API bez TLS, Redis/MongoDB/Elasticsearch bez uwierzytelniania…).
- Przestarzałe oprogramowanie i systemy bez wsparcia (EOL), rozpoznawanie produktów (~40 reguł), CISA KEV.
- Dopasowanie CVE z **lokalnej** bazy (NVD JSON 2.0 + CISA KEV + EPSS + endoflife.date) – skanowana sieć nie jest wysyłana do usług zewnętrznych.
- Ekspozycja WWW: listowanie katalogów, wystawione pliki konfiguracyjne, kopie, zrzuty, `.git`, sekrety w kodzie JS/HTML strony, przestarzałe biblioteki JS.
- TLS przez nmap albo [testssl.sh](https://testssl.sh/), opcjonalnie [nuclei](https://github.com/projectdiscovery/nuclei) dla adresów IP. NetAudit pomija nuclei dla witryn wskazanych przez nazwę i odnotowuje to w dzienniku.
- Wyszukiwanie subdomen: własna lista lub plik strefy, typowe nazwy, AXFR, certyfikaty z poprzednich skanów i crt.sh (domyślnie wyłączone, bo wysyła nazwę domeny na zewnątrz). Pokazuje, czyj jest serwer, i wskazuje porzucone nazwy. Skan z listy: długie testy tylko dla wybranych nazw, powiadomienie o nowych subdomenach.
- Poczta i DNS domeny (moduł opcjonalny): SPF, DMARC, DKIM (typowe selektory), transfer strefy (AXFR), otwarty resolver oraz – za osobnym przełącznikiem – test open relay przerywany przed wysłaniem jakiejkolwiek wiadomości.
- Wagi zależne od kontekstu skanu (`auto`, `internet`, `lan`).

Każde znalezisko pokazuje **dokładnie, co wykryto** (adres, kod HTTP, typ, rozmiar, zamaskowany fragment odpowiedzi),
konkretną instrukcję naprawy i polecenie „sprawdź sam” (curl / openssl / testssl / nmap).

## Wymagania

- Linux (Linux Mint / Ubuntu / Debian), Python 3.9+, nmap 7.80+
- Edycja desktop: GTK 3 dla Pythona (`python3-gi`, `gir1.2-gtk-3.0`) – instalator doinstaluje brakujące pakiety
- `python3-dnspython` dla modułu poczty i DNS oraz wyszukiwania subdomen – oba instalatory go doinstalują
- Opcjonalnie: testssl.sh, nuclei
- Root (albo uprawnienia nmapa) do wykrywania systemu i skanu UDP

Skanuj wyłącznie sieci i systemy, do których masz uprawnienia.

## Instalacja

1. Pobierz plik `netaudit-X.Y.Z.zip` z [najnowszego wydania](https://github.com/T-I-PL/netaudit/releases/latest)
   (na liście *Assets*; nie archiwa *Source code*).
2. Otwórz terminal w katalogu z pobranym plikiem i rozpakuj go. Powstanie folder `netaudit`:
   ```
   unzip netaudit-X.Y.Z.zip
   ```
   Zamiast `X.Y.Z` wpisz numer pobranej wersji. Plik można też rozpakować w menedżerze plików.
3. Wejdź do rozpakowanego folderu:
   ```
   cd netaudit
   ```
4. Będąc w tym folderze, uruchom instalator.

   Edycja desktop, bez `sudo` (instalator sam poprosi o hasło, gdy będzie potrzebne):
   ```
   bash install.sh
   ```
   Edycja serwerowa:
   ```
   sudo bash install-server.sh
   ```

Aplikacja desktop pojawi się w menu systemu jako **NetAudit**. Pierwsze kroki na serwerze opisuje
[docs/README_SERVER.md](docs/README_SERVER.md). Po instalacji rozpakowany folder nie jest już potrzebny.

**Aktualizacja:** pobierz i rozpakuj nową wersję, a potem uruchom ten sam instalator jeszcze raz. Historia skanów, profile i ustawienia zostają.

**Odinstalowanie:** w rozpakowanym folderze uruchom `bash install.sh --uninstall` (serwer: `sudo bash install-server.sh --uninstall`).
Historia skanów zostaje.

## Gdzie są dane

`$XDG_DATA_HOME/netaudit` – desktop: `~/.local/share/netaudit`, serwer: `/var/lib/netaudit`.
Podkatalogi: `scans/` (historia, JSON), `raw/` (surowe logi nmapa), `reports/` (serwer) oraz `profiles.json` i `settings.json`.

## Rozwój

Kod to na razie płaski zestaw modułów (przejście na pakiet jest rozważane).

| Plik | Odpowiedzialność |
|---|---|
| `netaudit.py` | Silnik / CLI: parsowanie XML nmapa, reguły i wagi, kontekst skanu |
| `netaudit_core.py` | Wspólny silnik skanu bez GUI: zadania, historia, profile, porównania |
| `netaudit_gui.py` | Aplikacja GTK |
| `netaudit_server.py` | Edycja serwerowa (scan, profile, historia, raport, harmonogram…) |
| `netaudit_cvedb.py` | Lokalna baza CVE (SQLite) |
| `netaudit_exposure.py` | Testy ekspozycji WWW, maskowanie sekretów, skan kodu strony, biblioteki JS |
| `netaudit_fingerprint.py` | Rozpoznawanie produktów, Shodan InternetDB |
| `netaudit_maildns.py` | Poczta i DNS domeny (SPF, DMARC, DKIM, AXFR, otwarty resolver, open relay) przez dnspython |
| `netaudit_subdomains.py` | Wyszukiwanie subdomen: skąd pochodzą nazwy, dokąd prowadzą i czyje to serwery |
| `netaudit_external.py` | Integracja testssl.sh i nuclei |
| `netaudit_report.py` | Raport HTML, instrukcje naprawy i weryfikacji |
| `netaudit_brand.py` | Logo jako SVG w kodzie (raport HTML, GUI); pliki do README i ikona aplikacji są w `docs/assets/` |
| `netaudit_style.py` | Wygląd aplikacji okienkowej: kolory, CSS dla GTK, zapamiętany układ kolumn |
| `netaudit_i18n.py`, `lang_en.json` | Tłumaczenia (polskie napisy są kluczami) |

Sprawdzenie lokalne:

```
python3 -m pip install pytest ruff
ruff check .
python3 -m pytest
```

CI (GitHub Actions) uruchamia to samo przy każdym pushu i pull requeście. Zmiany opisuje
[CHANGELOG.md](CHANGELOG.md) / [CHANGELOG.en.md](CHANGELOG.en.md) (Keep a Changelog).

### Wydania

Wydania tworzą się automatycznie. Żeby wydać wersję, w tym samym PR podbij `VERSION` i dodaj sekcję
`## [x.y.z]` w `CHANGELOG.md` (i `CHANGELOG.en.md`). Po scaleniu do `main`
[workflow Release](.github/workflows/release.yml) sprawdza, czy istnieje tag `v<VERSION>`; jeśli nie, tworzy tag
na tym commicie i GitHub Release z treścią sekcji changeloga (po polsku, niżej po angielsku). Jeśli tag już
istnieje, nic nie robi, więc zwykłe scalenia bez zmiany wersji są bezpieczne. Gdy brakuje sekcji w changelogu,
workflow kończy się błędem i niczego nie tworzy; po dopisaniu sekcji uruchom go ręcznie
(Actions → Release → Run workflow).

Do każdego wydania dołączana jest paczka instalacyjna `netaudit-<VERSION>.zip` (rozpakowuje się do folderu
`netaudit/`). Co do niej trafia, określa jedna lista: `PACKAGE_FILES` w
[.github/scripts/build_package.py](.github/scripts/build_package.py); testy, pliki CI i konfiguracja narzędzi
zostają poza paczką. Żeby dołączyć paczkę do starszego wydania, uruchom workflow ręcznie i podaj tag tego wydania
(np. `v0.20.0`); paczka zbuduje się z tego tagu.

## Autor i licencja

Autor: Bartłomiej Nitka. Prawa autorskie © 2026 T&I Bartłomiej Nitka.
Kod jest udostępniony na licencji [MIT](LICENSE). Nazwy i logo NetAudit oraz T&I **nie** są nią objęte:
publikowane zmienione wersje muszą mieć własną nazwę i logo, zob. [TRADEMARKS.md](TRADEMARKS.md).

Plany i zakres: [ROADMAP.md](ROADMAP.md#roadmapa). Współpraca: [CONTRIBUTING.md](CONTRIBUTING.md). Zgłaszanie luk: [SECURITY.md](SECURITY.md).
