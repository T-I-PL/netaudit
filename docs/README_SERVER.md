# NetAudit – wersja serwerowa

Skany z terminala i z harmonogramu (systemd), bez interfejsu graficznego. Raporty HTML i podsumowanie zmian trafiają do katalogu.

Silnik, reguły i format historii są **te same co w aplikacji okienkowej**. Wyniki obu wersji są porównywalne, a profile i pliki skanów można przenosić między nimi.

## Instalacja (Debian / Ubuntu)

```
unzip netaudit-X.Y.Z.zip && cd netaudit
sudo bash install-server.sh
```

Instalator:
- doinstaluje `nmap` (i opcjonalnie `testssl.sh`);
- skopiuje program do `/opt/netaudit` i doda polecenie `netaudit-server`;
- założy konfigurację `/etc/netaudit/server.json` i katalog danych `/var/lib/netaudit`;
- doda jednostki systemd i (na życzenie) codzienną aktualizację bazy CVE.

Aktualizacja: rozpakuj nową wersję i uruchom instalator jeszcze raz. Konfiguracja, profile i historia zostają.
Usunięcie: `sudo bash install-server.sh --uninstall` (dane zostają w `/var/lib/netaudit`).

Skany wymagają roota (UDP dla SNMP/IPMI i wykrywanie systemu), dlatego polecenia uruchamiaj przez `sudo`.

## Pierwsze kroki

1. **Profile z aplikacji.** Skopiuj z komputera z aplikacją plik `~/.local/share/netaudit/profiles.json` i zaimportuj go:
   ```
   sudo netaudit-server profile-import profiles.json
   sudo netaudit-server profiles
   ```
2. **Baza CVE** (jeśli nie pobrała się przy instalacji): `sudo netaudit-server update-db`
3. **Skan próbny:** `sudo netaudit-server scan --profile "Serwery publiczne"`
4. **Harmonogram:** `sudo netaudit-server schedule set "Serwery publiczne" weekly`

## Polecenia

| Polecenie | Co robi |
|---|---|
| `scan --profile NAZWA` | skan według profilu (nazwa albo ID z listy `profiles`) |
| `scan --targets 10.0.0.0/24 --name Biuro` | skan bez profilu, z ustawieniami domyślnymi |
| `profiles` | lista profili z datą ostatniego skanu i harmonogramem |
| `profile-show NAZWA` | ustawienia profilu (JSON) |
| `profile-import PLIK` | import profili (scala po nazwie/ID; `--replace` zastępuje wszystkie) |
| `profile-delete NAZWA` | usuwa profil i jego harmonogram |
| `history [-p NAZWA]` | historia skanów |
| `report ID` | ponownie tworzy raport skanu z historii |
| `subdomains DOMENA` | lista subdomen: dokąd prowadzą i czyje to serwery (bez skanowania) |
| `update-db` | aktualizacja lokalnej bazy CVE / KEV / końca wsparcia |
| `schedule list` / `set NAZWA TERMIN` / `remove NAZWA` | harmonogram (systemd) |
| `status` | ścieżki, narzędzia, baza CVE, harmonogram |

Opcje `scan`:
- `--ports 100|1000|all`, `--timing 0-5`: nadpisanie ustawień profilu;
- `--keep N`: ile skanów tych celów trzymać w historii;
- `--fail-on WYSOKIE`: kod wyjścia 2, gdy pojawi się nowe znalezisko o tej wadze lub wyższej;
- `--no-wait`: nie czekaj na trwający skan;
- `--no-redact`: nie maskuj haseł i kluczy w dowodach (raport pokazuje je jawnym tekstem i ma ostrzeżenie); to samo daje `"redact": false` w profilu;
- `--mail DOMENA…`: moduł poczty i DNS dla podanych domen (SPF, DMARC, DKIM, AXFR, otwarty resolver); bez `--targets` sprawdzana jest tylko domena, bez skanu portów i bez nmapa;
- `--mail-relay`: razem z `--mail` także test open relay (rozmowa SMTP z serwerami MX przerywana przed wysłaniem treści – żadna wiadomość nie wychodzi); wymaga wychodzącego portu 25;
- `--dkim-selector SELEKTOR…`: dodatkowe selektory DKIM (z nagłówka `DKIM-Signature: s=` wysłanej wiadomości);
- `--full-tests CEL…`: testssl i nuclei tylko dla tych celów; pozostałe dostają podstawowy test TLS;
- `--subdomains DOMENA…`: sprawdź też subdomeny, zgłoś nowe i porzucone (nowe nie są skanowane); `--subdomains-ct` pyta dodatkowo crt.sh, który zobaczy nazwę domeny;
- `-v`: pełny log nmapa na ekranie.

Opcje `subdomains`:
- `--own ADRES…`: adresy IP i podsieci Twoich serwerów, np. `203.0.113.0/28`; zapamiętywane na kolejne uruchomienia;
- `--import PLIK`: plik strefy (BIND) albo zwykła lista nazw;
- `--ct`: zapytaj też crt.sh o wystawione certyfikaty; nazwa domeny trafia do zewnętrznego serwisu;
- `--dns-server ADRES…`: serwer DNS zamiast systemowego;
- `--save-profile NAZWA`: zapisz nazwy z Twoich adresów jako profil skanu, który powiadamia też o nowych subdomenach; z `--full-tests NAZWA…` wskażesz, które mają mieć testssl i nuclei;
- `--json`: wynik jako JSON.

Przykład: lista, zapis profilu i cotygodniowy skan:

```
sudo netaudit-server subdomains example.com --own 203.0.113.0/28 --save-profile "Strony example.com" --full-tests www.example.com
sudo netaudit-server schedule set "Strony example.com" weekly
```

W profilu te same ustawienia to: `"mail": true`, `"mail_domains": ["firma.pl"]`, `"mail_relay": false`, `"dkim_selectors": []` (domyślnie moduł i test open relay są wyłączone). Gdy `mail_domains` jest puste, sprawdzane są nazwy domen z celów.

Jednocześnie działa tylko jeden skan. Skan z harmonogramu, który trafi na ręczny, czeka na jego koniec.

Rozpoznawanie produktów i sprawdzanie plików WWW mają po 16 punktów końcowych i 90 sekund
na adres IP łącznie dla wszystkich nazw. Oba etapy razem mają 10 minut. Dla dodatkowych nazw
pod wspólnym adresem program sprawdza do 16 portów. Zbieranie danych, także przez narzędzia
zewnętrzne, ma limit dwóch godzin. Zamykanie procesów, analiza lokalna i zapis raportu mogą
potrwać dłużej. Dziennik wskazuje pominięcia. Niepełny skan nie zamyka wcześniejszych znalezisk
i nie służy jako podstawa kolejnego porównania.

## Harmonogram

```
sudo netaudit-server schedule set "Serwery publiczne" daily      # codziennie 02:30
sudo netaudit-server schedule set "Biuro" weekly                  # niedziela 03:00
sudo netaudit-server schedule set "Biuro" monthly                 # 1. dnia miesiąca 03:30
sudo netaudit-server schedule set "Biuro" "Mon,Thu *-*-* 01:15"   # dowolny termin systemd OnCalendar
```

Każdy profil dostaje timer `netaudit-scan@<ID>.timer`:
- `Persistent=true`: skan pominięty, bo serwer był wyłączony, ruszy po starcie;
- losowe opóźnienie do 5 minut (`--random-delay`).

Logi skanów: `journalctl -u 'netaudit-scan@*'`. Pełny log nmapa jest w `/var/lib/netaudit/raw/<ID>/scan.log`.

## Raporty

```
/var/lib/netaudit/reports/<profil>/<data_godzina>/
    <nazwa>_<data>_<godzina>_<język>.html   np. Serwery_publiczne_2026-12-15_0300_pl.html
                     (przy "lang": "pl,en" dwa pliki: …_pl.html i …_en.html)
    zmiany.txt       podsumowanie: znaleziska, zmiany względem poprzedniego skanu
    skan.json        pełne dane skanu
/var/lib/netaudit/reports/<profil>/ostatni  → najnowszy raport
```

`zmiany.txt` pokazuje różnice względem poprzedniego skanu tych samych celów:
- nowe i rozwiązane znaleziska;
- nowe i zamknięte porty;
- zmienione wersje usług;
- hosty, które się pojawiły albo zniknęły.

Ten sam tekst trafia do logu (journal).

Pliki ze `skan.json` (albo z `/var/lib/netaudit/scans/`) można skopiować do `~/.local/share/netaudit/scans/` na komputerze z aplikacją. Pojawią się wtedy w jej historii i w raportach hostów.

## Konfiguracja – `/etc/netaudit/server.json`

```json
{
  "data": "/var/lib/netaudit",
  "reports": "/var/lib/netaudit/reports",
  "lang": "pl",
  "keep": 0,
  "hook": "",
  "hook_always": false
}
```

- `lang`: język raportów i komunikatów: `pl`, `en` albo `pl,en` (raport w obu językach);
- `keep`: ile skanów tych samych celów trzymać (0 = wszystkie; raporty w katalogu `reports` zostają);
- `reports`: może wskazywać udział sieciowy (np. zamontowany NFS/SMB);
- `hook`: polecenie uruchamiane po skanie, **gdy coś się zmieniło** (z `hook_always: true` – po każdym).

### Powiadomienia (hook)

Polecenie dostaje zmienne środowiskowe:

| Zmienna | Znaczenie |
|---|---|
| `NETAUDIT_NAME`, `NETAUDIT_SCAN_ID` | nazwa i ID skanu |
| `NETAUDIT_REPORT`, `NETAUDIT_REPORT_DIR` | raport HTML i jego katalog |
| `NETAUDIT_SUMMARY` | plik `zmiany.txt` |
| `NETAUDIT_NEW`, `NETAUDIT_RESOLVED` | liczba nowych / rozwiązanych znalezisk |
| `NETAUDIT_NEW_IMPORTANT` | nowe znaleziska krytyczne i wysokie |
| `NETAUDIT_CRITICAL`, `NETAUDIT_HIGH` | wszystkie krytyczne / wysokie w tym skanie |
| `NETAUDIT_NEW_SUBDOMAINS` | liczba nowych subdomen (profil z powiadamianiem o nowych subdomenach) |
| `NETAUDIT_CHANGED` | 1, gdy coś się zmieniło |

Przykłady:

```
"hook": "mail -s \"NetAudit: $NETAUDIT_NAME – nowe: $NETAUDIT_NEW\" admin@firma.pl < \"$NETAUDIT_SUMMARY\""
"hook": "curl -s -T \"$NETAUDIT_SUMMARY\" -H \"Title: NetAudit $NETAUDIT_NAME\" https://ntfy.sh/twoj-temat"
```

Polecenie działa jako root – wpisuj tylko zaufane polecenia.

## Uwagi

- **Gdzie postawić.** Najlepiej na stale włączonej maszynie (np. mała VM na Proxmoxie w segmencie zarządzania).
- **Skąd idzie skan.** Skan serwerów publicznych z wnętrza sieci pokazuje to, co widać z sieci firmowej, a nie z internetu. Do widoku z zewnątrz skanuj z maszyny poza firmą (np. VPS).
- **Blokady.** Regularne skany z jednego adresu mogą trafić na limity zapytań lub fail2ban. Dopisz adres skanera jako zaufany po stronie HAProxy i zapory, inaczej wyniki będą niepełne.
