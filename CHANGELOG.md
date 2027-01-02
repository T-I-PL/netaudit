# NetAudit – historia wersji

Numer zainstalowanej wersji widać w pasku tytułu aplikacji, w oknie „O programie”, w logu i stopce raportu
oraz po wpisaniu: `python3 ~/.local/share/netaudit/app/netaudit.py --version`.

Format pliku: [Keep a Changelog](https://keepachangelog.com/pl/1.1.0/), numeracja wersji:
[Semantic Versioning](https://semver.org/lang/pl/). Angielska wersja: [CHANGELOG.en.md](CHANGELOG.en.md).

## [Unreleased]

### Bezpieczeństwo

- Skaner pobiera tylko skrypty z tego samego adresu co badana strona: z tym samym protokołem, hostem i portem. Pliki lokalne, inne hosty i błędne odnośniki pomija.
- Wbudowane testy stron podążają za przekierowaniami tylko w obrębie tego samego protokołu, hosta i portu, najwyżej pięć razy. Aby sprawdzić stronę pod innym adresem, dodaj ten adres do celów.
- Polecenia „Sprawdź sam” z raportu traktują adres jako zwykły tekst. Złośliwa nazwa pliku na badanym serwerze nie uruchomi już własnego polecenia na komputerze osoby, która je wklei. Dotyczy to też wcześniej zapisanych skanów, ale gotowe pliki HTML trzeba utworzyć ponownie.
- Raport nie ucina już maskowania hasła na przecinku, średniku, spacji ani na cudzysłowie poprzedzonym ukośnikiem. Hasła zapisane w kilku wierszach lub sklejane z części nadal mogą być widoczne częściowo. Wcześniej zapisane skany się nie zmieniają, trzeba je wykonać ponownie.

### Dodano

- Raport i dziennik skanu pokazują, że strona przekierowuje na adres, którego skan nie objął. Jeśli to Twoja strona, program podpowiada, co dodać do celów lub portów.

### Naprawiono

- Angielska wersja nie tłumaczy już polskich słów w nazwach hostów, na przykład `nowe.example.com`.
- Skaner sprawdza też skrypty strony, których adres zawiera spacje, polskie znaki albo zapis `&amp;`, oraz skrypty ze zminifikowanych stron bez odstępów między atrybutami.

## [0.27.1] - 2026-12-24

**Czytelniejsza nazwa opcji o nowych subdomenach.**

### Zmieniono

- Opcja „Pilnuj subdomen” w ustawieniach skanu nazywa się teraz „Powiadamiaj o nowych subdomenach”. Działa tak samo i zapisane profile się nie zmieniają. Podpowiedź po najechaniu myszą wyjaśnia, że nowe nazwy nie są skanowane ani dopisywane do zakładki „Domeny”.

## [0.27.0] - 2026-12-24

**Skan subdomen z listy.**

### Dodano

- Kolumna „Pełne testy” w zakładce „Domeny”: testssl i nuclei, czyli najdłuższe testy, działają tylko dla wskazanych nazw. Pozostałe dostają podstawowy test TLS. To samo ustawia pole „Pełne testy tylko dla” w formularzu skanu.
- Szacowany czas skanu pod listą subdomen.
- „Pilnuj subdomen” w ustawieniach skanu: przy każdym skanie program sprawdza listę subdomen i zgłasza nowe w powiadomieniu, wynikach i raporcie. Nowych nazw nie skanuje, więc kolejne wyniki da się porównać. crt.sh jest domyślnie wyłączone.
- Znalezisko „DNS: porzucona subdomena”, gdy rekord CNAME prowadzi do nazwy, której nie ma w DNS.
- Edycja serwerowa: opcje `scan --full-tests`, `--subdomains` i `--subdomains-ct`, `subdomains --save-profile` (zapis nazw jako profil) oraz zmienna `NETAUDIT_NEW_SUBDOMAINS` dla powiadomień.

### Zmieniono

- W polu „Cele” mieści się do 256 pozycji (wcześniej 64).
- „Przenieś do skanu” włącza testssl i nuclei tylko wtedy, gdy zaznaczysz pełne testy, i włącza pilnowanie subdomen tej domeny.

## [0.26.0] - 2026-12-24

**Nowy wygląd aplikacji i regulowane kolumny.**

### Dodano

- Kolumny we wszystkich tabelach można zwężać, poszerzać i przestawiać: szerokość zmienia się przeciąganiem krawędzi nagłówka, a kolejność przeciąganiem samego nagłówka. Program zapamiętuje układ każdej tabeli.
- Kliknięcie „powered by T&I” na dole okna otwiera stronę https://tandi.pl/.

### Zmieniono

- Aplikacja okienkowa ma ciemny wygląd z cienkimi ramkami, taki sam niezależnie od motywu systemu. Układ zakładek, pól i przycisków jest bez zmian. Raporty HTML wyglądają jak dotąd.
- Adresy, porty, logi i nagłówki mają czcionkę o stałej szerokości: JetBrains Mono, a jeśli nie ma jej w systemie, domyślną systemową.
- Wagi krytyczna i wysoka są wyróżnione wypełnionym polem, średnia i niska kolorem napisu.
- Długi tekst w kolumnie „Szczegóły” jest skracany do jednej linii, więc na ekranie mieści się więcej znalezisk. Pełna treść jest w podpowiedzi i w panelu pod tabelą.

### Naprawiono

- W szczegółach znaleziska przy nazwie hosta pojawiały się dwa zbędne znaki.
- Podział między listą znalezisk a panelem szczegółów dopasowuje się do wysokości okna. Wcześniej lista zawsze zaczynała od najmniejszej wysokości.

## [0.25.0] - 2026-12-23

**Wyszukiwanie subdomen.**

### Dodano

- Zakładka „Domeny”: lista subdomen z adresem IP, informacją, czyj to serwer, i źródłem, z którego pochodzi nazwa. Szukanie niczego nie skanuje. Zaznaczone nazwy przenosi się przyciskiem do pola „Cele”.
- Źródła nazw: własna lista lub plik strefy (BIND), typowe nazwy sprawdzane w DNS, transfer strefy (AXFR), certyfikaty z poprzednich skanów oraz logi certyfikatów crt.sh. Zapytanie do crt.sh wysyła nazwę domeny na zewnątrz, dlatego jest domyślnie wyłączone.
- Pole „Moje adresy”: zaznaczają się same tylko nazwy, które prowadzą na Twoje adresy. Przed przeniesieniem nazw z serwerów innych firm program pyta o zgodę.
- Prawy przycisk myszy na liście kopiuje adresy IP i nazwy albo dodaje adres do „Moich adresów”. Ctrl+C kopiuje adresy IP zaznaczonych wierszy.
- Lista pokazuje porzucone nazwy, czyli CNAME prowadzący do nazwy, której już nie ma, oraz nazwy, których nie było przy poprzednim szukaniu.
- Edycja serwerowa: polecenie `netaudit-server subdomains DOMENA`.

### Zmieniono

- Nazwa pliku raportu HTML kończy się językiem raportu, np. `Serwery_publiczne_2026-12-15_0300_pl.html` albo `…_en.html`. Dotyczy raportu skanu i raportu hosta w aplikacji, edycji serwerowej oraz domyślnej nazwy w `netaudit.py`. Jeśli własny skrypt szuka raportu po nazwie, trzeba go dostosować; zmienna `NETAUDIT_REPORT` wskazuje właściwy plik.

## [0.24.1] - 2026-12-23

**Kilka nazw na jednym adresie IP.**

### Naprawiono

- Gdy w „Celach” były dwie nazwy wskazujące ten sam adres IP, testy stron WWW, testssl i nuclei sprawdzały tylko jedną z nich, a raport o tym nie informował. Teraz każda nazwa jest sprawdzana osobno: strona WWW, wystawione pliki, certyfikat i ustawienia TLS.
- Porty wspólnego adresu są skanowane raz, a nie osobno dla każdej nazwy. Otwarte porty i znaleziska dotyczące usług nie powtarzają się już w raporcie.

### Zmieniono

- Raport, lista hostów i historia pokazują wszystkie nazwy sprawdzone pod danym adresem, a znalezisko dotyczące konkretnej strony ma jej nazwę.
- Na jednym adresie IP sprawdzane są najwyżej dwie strony naraz, żeby nie przeciążać serwera i nie wywołać blokady za zbyt wiele zapytań.
- Pierwszy skan takich celów po aktualizacji może pokazać różnice względem poprzedniego, bo obejmuje strony, które wcześniej były pomijane. Skany z jedną nazwą na adres porównują się jak dotąd.

## [0.24.0] - 2026-12-22

**Licencja w oknie „O programie”.**

### Dodano

- Okno „O programie” pokazuje właściciela praw i licencję (MIT) oraz odnośnik do repozytorium projektu. Przycisk „Licencja” otwiera pełny tekst licencji z informacją, że nazwy i logo NetAudit oraz T&I nie są nią objęte.
- `install.sh` kopiuje do folderu aplikacji także pliki `LICENSE` i `TRADEMARKS.md`.

## [0.23.1] - 2026-12-22

**Zasady używania nazw i logo.** Działanie programu bez zmian.

### Dodano

- `TRADEMARKS.md`: kod zostaje na licencji MIT, ale nazwy i logo NetAudit oraz T&I nie są nią objęte. Plik opisuje, co wolno bez pytania i co zmienić przed opublikowaniem własnej wersji. Jest też w paczce instalacyjnej.
- `SECURITY.md` (prywatne zgłaszanie luk) i `CONTRIBUTING.md` (zasady zgłaszania błędów i zmian).

## [0.23.0] - 2026-12-22

**Logo NetAudit w aplikacji, raporcie HTML i README.**

### Dodano

- Logo w aplikacji: ikona okna i skrótu w menu, ekran startowy zakładki „Skanowanie” i okno „O programie”. Kolory dopasowują się do jasnego lub ciemnego motywu.
- Logo w nagłówku raportu HTML (także raportu hosta). Jest osadzone w pliku, więc raport nadal działa offline i bez zewnętrznych zasobów.
- Dyskretny podpis „powered by T&I” w stopce raportu i na dole okna aplikacji.
- Logo w README, w wersji na jasny i ciemny motyw.

## [0.22.1] - 2026-12-18

**Czytelna historia wersji w oknie „O programie”.**

### Naprawiono

- Okno „O programie” pokazywało historię wersji jako surowy Markdown (znaki `#`, `**`, odnośniki w nawiasach, wstęp pliku z opisem formatu). Teraz wersje są nagłówkami, sekcje („Dodano”, „Naprawiono”…) podtytułami, a zmiany listą punktowaną z pogrubieniami i fragmentami poleceń czcionką o stałej szerokości. Wstęp pliku i pusta sekcja „Unreleased” są pomijane. Bez nowych zależności.

## [0.22.0] - 2026-12-18

**Nowy moduł: poczta i DNS domeny – SPF, DMARC, DKIM, transfer strefy, otwarty resolver i test open relay.**

### Dodano

- Moduł „Poczta i DNS domeny” (domyślnie wyłączony). W aplikacji: sekcja „Poczta i DNS domeny” w formularzu skanu (pole domen, dodatkowe selektory DKIM, osobne pole testu open relay). W wersji serwerowej: `scan --mail firma.pl`, `--mail-relay`, `--dkim-selector`, a w profilu `"mail"`, `"mail_domains"`, `"mail_relay"`, `"dkim_selectors"`. Pole „Cele” można zostawić puste – wtedy sprawdzana jest tylko domena, bez skanu portów.
- SPF: brak rekordu, kilka rekordów, `+all`, `?all` lub brak `all`, przekroczony limit 10 zapytań DNS (liczony razem z zagnieżdżonymi `include`).
- DMARC: brak rekordu, kilka rekordów, błędny rekord, `p=none`, `pct` poniżej 100, `sp=none`; subdomena bez własnego rekordu jest oceniana według rekordu domeny nadrzędnej.
- DKIM: próba ok. 30 typowych selektorów (Microsoft 365, Google, Proton, Fastmail, Mailjet…) i selektorów z ustawień; słabe klucze RSA (poniżej 1024 bitów – wysokie, 1024 – niskie). Brak klucza pod typowymi selektorami to tylko informacja, bo prawdziwy selektor zna wyłącznie nadawca.
- Transfer strefy (AXFR) z każdego serwera nazw domeny i test otwartego resolvera (także dla skanowanych hostów z otwartym portem 53). Otwarty resolver jest zgłaszany tylko dla adresów wystawionych do internetu – resolver w sieci wewnętrznej to norma.
- Test open relay (osobne pole, domyślnie wyłączony): jedna rozmowa SMTP z każdym serwerem MX – `MAIL FROM` / `RCPT TO` na adres w zarezerwowanej domenie example.com, potem `RSET` i `QUIT`. Polecenie `DATA` nigdy nie jest wysyłane, więc żadna wiadomość nie wychodzi. Otwarty przekaźnik w internecie – krytyczne, w sieci wewnętrznej – średnie.
- Każde znalezisko ma dowód (zapytanie DNS i odpowiedź serwera albo zapis rozmowy SMTP), opis „dlaczego to ważne / jak naprawić” i polecenie „sprawdź sam” (`dig`, `swaks`). Podsumowanie rekordów poczty domeny (INFO) ułatwia porównywanie kolejnych skanów.
- Zapytania DNS przez bibliotekę dnspython – nowa zależność `python3-dnspython`, którą `install.sh` i `install-server.sh` doinstalowują automatycznie. Bez niej reszta programu działa normalnie, a moduł poczty i DNS podaje polecenie instalacji. Zapytania idą do serwera DNS systemu albo do serwera wskazanego w polu „Nazwy”. Gdy serwer DNS nie potwierdzi domeny (brak SOA), domena jest pomijana zamiast zgłaszać fałszywe „brak SPF/DMARC”.

### Naprawiono

- Ustawienie „Maskuj hasła i klucze w dowodach” zapisuje się teraz w profilu (wcześniej po wczytaniu profilu wracało do domyślnego).

## [0.21.0] - 2026-12-18

**Przy znaleziskach z numerami CVE widać, czego dotyczy każda luka.**

### Dodano

- Lista CVE przy znaleziskach (Shodan, podatności wykrytej wersji usługi, WordPress i wtyczki, biblioteki JS): w raporcie HTML rozwijana tabela „Lista CVE – czego dotyczą”, w aplikacji sekcja w panelu szczegółów. Dla każdego CVE: numer z linkiem do opisu w NVD, ocena CVSS, produkt, którego dotyczy, krótki opis (z NVD, po angielsku), oznaczenie CISA KEV / ransomware i EPSS. Kolejność: najpierw luki aktywnie wykorzystywane, potem od najwyższego CVSS.
- Opisy i produkty pochodzą z lokalnej bazy CVE – bez nowych zapytań do internetu. Bez bazy lista pokazuje same numery z linkami do NVD.

## [0.20.0] - 2026-12-18

**Konfigurowalne maskowanie haseł w dowodach i szczelniejsze maskowanie.**

### Dodano

- Maskowanie haseł w dowodach można wyłączyć, np. żeby zobaczyć, jakie hasło faktycznie wyciekło. W aplikacji: pole „Maskuj hasła i klucze w dowodach” (domyślnie włączone), w wersji serwerowej: `scan --no-redact` albo `"redact": false` w profilu. Raport bez maskowania ma wyraźne czerwone ostrzeżenie, a log i podsumowanie serwera o tym przypominają.
- Repozytorium git: README (EN i PL), licencja MIT, `.gitignore` (dane skanów, raporty, zipy, venv), ten plik w formacie Keep a Changelog.
- Pierwsze testy automatyczne (`tests/`, pytest): maskowanie sekretów w dowodach, wykrywanie sekretów w kodzie strony, wykrywanie bibliotek JS, wagi zależne od kontekstu skanu (internet / auto / sieć wewnętrzna).
- CI w GitHub Actions: ruff + pytest przy każdym pushu i pull requeście.

### Zmieniono

- Opis wersji serwerowej przeniesiony do `docs/` (`docs/README_SERVER.md`, `docs/README_SERVER.en.md`); `install-server.sh` kopiuje go stamtąd.
- Usunięte nieużywane importy i zmienne (bez zmiany działania).

### Naprawiono

- Maskowanie haseł w dowodach obejmuje teraz przypisania do tablic PHP z indeksem, np. `$db['default']['password'] = '…'`, `$_ENV['DB_PASSWORD'] = '…'` czy `$config['db_pass'] => '…'`. Wcześniej takie hasła trafiały do raportu jawnym tekstem.
- Hasło w cudzysłowie zawierające spacje (np. `'password' => 'moje tajne hasło'`) jest maskowane w całości; wcześniej ukryta była tylko część do pierwszej spacji. Wartości w cudzysłowie, np. cały `connectionString="…"`, są teraz maskowane od cudzysłowu do cudzysłowu.

## [0.19.0] - 2026-12-17

**Przestarzałe biblioteki JavaScript z podatnościami.**

### Dodano

- Przy skanie kodu strony (część testu „listowanie i wystawione pliki”) NetAudit rozpoznaje teraz wersje bibliotek JS – z nazwy pliku i z typowych banerów: jQuery, jQuery UI, Bootstrap, AngularJS, Vue.js, Lodash, Moment.js, Handlebars, DOMPurify, Axios, Underscore.
- Wykryta wersja jest dopasowywana do lokalnej bazy CVE (tak jak wersje usług i wtyczek). Znalezisko „Przestarzała biblioteka JS z podatnościami” podaje listę CVE, maksymalny CVSS, EPSS i oznaczenie CISA KEV; waga liczona jak dla usług (KEV → krytyczne).
- Sprawdzane są też biblioteki ładowane z CDN – wersję bierzemy z adresu pliku, samego pliku z obcego hosta nie pobieramy.
- Zgłaszane są tylko biblioteki, dla których w bazie są realne CVE pasujące do wersji – bez bazy CVE nic się nie dorzuca.
- Instrukcja naprawy: aktualizacja gałęzi, podbicie zależności/podmiana pliku, przy motywach WordPress aktualizacja motywu.

## [0.18.0]

**Kontekst oceny wag: internet vs sieć wewnętrzna.**

### Dodano

- Nowe pole w profilu **Kontekst** (i opcja `--context` w wierszu poleceń):
  - **Automatycznie** (domyślnie, jak dotąd): adresy publiczne oceniane jak w internecie, prywatne łagodniej;
  - **Jak w internecie**: wszystkie hosty traktowane jak wystawione na zewnątrz (wyższe wagi);
  - **Sieć wewnętrzna**: wagi znalezisk zależnych od samej dostępności (bazy „dostępne z sieci”, RDP, FTP/Telnet, VNC, memcached, IPMI, SNMP z domyślną community, panele administracyjne i strony statusu) obniżane o jeden stopień, z notą „sieć wewnętrzna – zależy od modelu zagrożeń”.
- Niezmienione w każdym kontekście zostają rzeczy groźne niezależnie od miejsca: usługi bez uwierzytelniania (Redis, MongoDB, Elasticsearch), Docker API bez TLS, SMBv1, znane CVE, wystawione pliki, kopie, zrzuty i sekrety w kodzie strony.
- Kontekst jest widoczny w podglądzie wyników i w nagłówku raportu HTML.

### Zmieniono

- Nota przy podniesionej wadze zmieniona z „adres publiczny” na „wystawione do internetu – waga podniesiona”.

## [0.17.1]

### Naprawiono

- Poprawka: po zakończeniu skanu podgląd wyników i eksport raportu zostawały na **poprzednio otwartym (starym) skanie**. Skutek: raport zapisywał się ze starą datą i godziną w nazwie, pokazywał starą wersję aplikacji w stopce i nie zawierał nowych znalezisk, mimo że nowy skan był poprawnie zapisany w historii. Teraz po skanie od razu pokazywany jest jego wynik.

## [0.17.0]

**Wykrywanie sekretów w kodzie strony (wnioski z pentestu Contract Hub).**

### Dodano

- Nowe znalezisko: **klucz/token dostępowy zaszyty w kodzie wysyłanym do przeglądarki** (HTML i pliki JS strony). Skaner pobiera pliki JS, których używa strona, i szuka w nich kluczy API, tokenów i haseł – także klucza podanego w adresie żądania (np. `?action=load&key=…`, jak w pentescie). Rozpoznaje m.in. klucze AWS/Google/Stripe, tokeny Slack/GitHub/JWT i klucze prywatne (te jako krytyczne). Dowód pokazuje zamaskowany fragment, bez ujawniania sekretu. Filtr odsiewa placeholdery (`your_api_key` itp.).
- Nowe znalezisko INFO: **endpointy backendu widoczne w kodzie strony** (np. z parametrem `action=`) – tylko wypisane do ręcznego sprawdzenia. Skaner ich **nie odpytuje**, żeby niczego nie zmienić.
- Instrukcje naprawy dla nowych znalezisk: przeniesienie sekretu na serwer, wymiana i odwołanie ujawnionego klucza, ręczne sprawdzenie autoryzacji endpointów.

### Zmieniono

- Bazy danych wystawione do internetu (MySQL, PostgreSQL, MS SQL, Oracle, Mongo, Redis, memcached) na adresie publicznym są podnoszone do wagi krytycznej (było już dla większości – teraz spójnie, także w trybie wiersza poleceń).

## [0.16.1]

### Zmieniono

- Raporty zapisują się z nazwą `nazwa-skanu_RRRR-MM-DD_GGMM` (bez nazwy skanu – cele), np. `Serwery_publiczne_2026-12-15_0300.html`, zamiast `netaudit_…`. Dotyczy aplikacji (raport skanu, eksport JSON, raport hosta: `nazwa-hosta_data_godzina`) i wersji serwerowej.

## [0.16.0]

**Wersja serwerowa – skany z terminala i z harmonogramu.**

### Dodano

- Nowe polecenie `netaudit-server` (instalator `install-server.sh` dla Debiana/Ubuntu, bez interfejsu graficznego):
  - skan według profilu albo podanych celów;
  - raport HTML (PL, EN albo oba) i plik `zmiany.txt` w katalogu raportów, z dowiązaniem `ostatni`;
  - historia skanów, ponowne tworzenie raportu, aktualizacja bazy CVE, `status`.
- Harmonogram przez systemd: `schedule set PROFIL daily|weekly|monthly|"termin OnCalendar"`. Skan pominięty przy wyłączonym serwerze rusza po starcie. Osobny timer codziennie aktualizuje bazę CVE.
- Podsumowanie zmian względem poprzedniego skanu tych samych celów:
  - nowe i rozwiązane znaleziska;
  - nowe i zamknięte porty;
  - zmienione wersje usług;
  - nowe i znikające hosty.
- Powiadomienia: polecenie `hook` uruchamiane po skanie, gdy coś się zmieniło (np. mail, ntfy), ze zmiennymi `NETAUDIT_*`.
- Jeden skan naraz (blokada). Opcje: `--fail-on WAGA` (kod 2 przy nowych ważnych znaleziskach), `--keep N` (ile skanów trzymać).
- Profile i pliki skanów w tym samym formacie co w aplikacji: `profile-import` wczytuje `profiles.json` z aplikacji, a skany z serwera można skopiować do historii aplikacji.
- Log skanu podaje czas każdego etapu (nmap, rozpoznawanie produktów, pliki, testy dodatkowe).
- Opis: `README_SERVER.md`.

### Zmieniono

- Silnik skanu wydzielony z aplikacji okienkowej do `netaudit_core.py` – obie wersje skanują identycznie.

## [0.15.0]

**Wagi dopasowane do realnego ryzyka** (uwagi z prawdziwego skanu osTicket za HAProxy).

### Dodano

- Instrukcja dla „dosłanego roota”: jak rozpoznać root w `openssl -showcerts`, ile certyfikatów ma być w pliku (2), kolejność w PEM HAProxy.

### Zmieniono

- TLS – łańcuch certyfikatu: rozróżnienie trzech sytuacji zamiast jednego „krytycznego”:
  - łańcuch odrzucany tylko przez część magazynów zaufania, a przeglądarki (Mozilla/Microsoft) go akceptują – np. serwer dosyła certyfikaty root → **Niskie/Średnie**, z listą, kto odrzuca, a kto akceptuje i dlaczego;
  - brak certyfikatu pośredniego → **Wysokie**;
  - certyfikat niezaufany wszędzie (samopodpisany, wygasły) → **Wysokie/Krytyczne**.
- TLS – ogólna ocena: pokazuje powód z testssl (np. „ograniczona do T: Issues with chain of trust…”) i nigdy nie ma wyższej wagi niż najpoważniejsze znalezisko TLS na tym porcie (to pochodna, nie osobny problem).
- TLS – BREACH: waga Niskie (wymaga podsłuchu ofiary i tysięcy zapytań).
- web.config: waga zależy od treści. Same reguły IIS (np. plik dołączany do osTicket) → **Niskie** „bez haseł”, z listą sekcji; connection string z hasłem / klucze w appSettings → **Wysokie**; machineKey → **Krytyczne**. Instrukcja: blokada `FilesMatch` zamiast kasowania (plik wraca przy aktualizacji).
- Strony logowania: `/login.php`, `/account.php` itp. (portal klienta) to teraz **Info** „strona logowania użytkowników”, a nie „panel administracyjny”. Prawdziwe panele (/scp, phpMyAdmin, /admin…) bez zmian.
- Maskowanie w dowodach obejmuje też `validationKey`/`decryptionKey`.

### Naprawiono

- testssl z kilkoma certyfikatami na porcie (`<hostCert#N>`) jest poprawnie rozpoznawany.

## [0.14.0]

**Konkretne znaleziska i konkretne instrukcje naprawy.**

### Dodano

- Dowód przy każdym znalezisku WWW: adres, kod HTTP, typ i rozmiar odpowiedzi oraz fragment treści – z zamaskowanymi hasłami, kluczami i skrótami (także w XML i JSON).
- „Sprawdź sam”: gotowe polecenia (curl, openssl, testssl, nmap) do samodzielnego potwierdzenia każdego znaleziska.
- Okno wyników: panel szczegółów pod listą znalezisk (Znaleziska, Rozwiązane, strona hosta) – co dokładnie wykryto, dowód, dlaczego to ważne, jak naprawić, polecenia do sprawdzenia.
- Konkretne instrukcje dla TLS: niezaufany łańcuch (brak certyfikatu pośredniego – Apache fullchain, kolejność PEM w HAProxy), ocena ogólna (co oznaczają litery T i M), BREACH, niezgodna nazwa, wygasający certyfikat; oraz dla portów widzianych przez Shodan.
- Znaleziska o plikach podają, pod jakim adresem je sprawdzono (`[sprawdzono pod: …]`).

### Zmieniono

- Raport zawsze pokazuje kolumnę „Co dokładnie znaleziono” – także gdy problem dotyczy jednego hosta (wcześniej szczegóły były wtedy ukryte, zostawał sam tytuł).

## [0.13.1] - 2026-12-02

### Dodano

- Każde znalezisko z testów WWW podaje adres, pod którym je sprawdzono.
- Nowa informacja, gdy skan po adresie IP trafia na certyfikat wystawiony na nazwy domen (reverse proxy / vhosty) –
  wtedy wyniki WWW dotyczą tylko strony domyślnej. Przy skanie po nazwie nagłówek wyników przypomina, że porty
  dotyczą całego adresu IP.

### Naprawiono

- Mniej fałszywych alarmów za reverse proxy (HAProxy) i w aplikacjach odpowiadających na każdy adres:
  testy plików nie podążają za przekierowaniami (przekierowanie na logowanie to nie plik), odrzucają strony
  HTML/CSS/JS, a każdy kandydat jest porównywany z odpowiedzią na nieistniejący plik o tym samym rozszerzeniu.
  Zaostrzone wzorce dla .htaccess, .htpasswd, web.config i plików z hasłami.

## [0.13.0] - 2026-12-02

### Dodano

- Pełny spis plików przy włączonym listowaniu: gdy katalog (także główny) pokazuje listę plików, skaner przechodzi
  po nim rekurencyjnie (do 150 katalogów, 6 poziomów), zbiera wszystkie widoczne pliki i dzieli je na kategorie:
  klucze i certyfikaty, zrzuty baz, pliki konfiguracyjne, archiwa i kopie, dokumenty i arkusze, logi, kod.
  Dla każdej kategorii sprawdza, czy pliki faktycznie da się pobrać. Pełna lista plików jest w logu skanu.
- Kod PHP oddawany jako tekst wykryty w ten sposób trafia do znaleziska „Serwer nie wykonuje PHP”.

## [0.12.1] - 2026-12-02

### Dodano

- Ogólne wykrywanie plików wystawionych przez błędną konfigurację serwera, niezależnie od rozpoznanej aplikacji:
  kopie plików konfiguracyjnych (.bak, ~, .old, .save – oddawane jako tekst z hasłami), pliki ukryte (.htaccess,
  .htpasswd, .git, .svn/.hg), pliki z danymi dostępowymi (config.json/yml, appsettings.json, web.config,
  sftp.json z edytora, docker-compose.yml), zrzuty baz (.sql), archiwa kopii strony (.zip/.tar.gz), logi.
- Sprawdzenie, czy serwer w ogóle wykonuje PHP (skrypty z linków na stronie) i czy obok nich leżą ich kopie.

### Zmieniono

- Test ma teraz ok. 100–130 zapytań na stronę; wszystkie znaleziska potwierdzane treścią pliku.

## [0.12.0] - 2026-12-02

### Dodano

- Nowy test „Sprawdzaj listowanie katalogów i wystawione pliki” (domyślnie włączony, ok. 25–35 zapytań na stronę,
  bezpieczny także w LAN): wykrywa listowanie katalogów („Index of /”) – osobno katalogi statyczne, katalogi
  aplikacji i katalogi z danymi (include, uploads, backup…) – oraz dostępne pliki .env, .git, phpinfo, server-status.
- Testy zależne od aplikacji: osTicket (czy include/ost-config.php jest zablokowany – jeśli nie, .htaccess jest
  ignorowany przez AllowOverride None; pozostawiony katalog setup/; panel /scp i /api dostępne z internetu),
  WordPress, Nextcloud/ownCloud, phpMyAdmin. Nowa reguła rozpoznawania osTicket.
- Znaleziska potwierdzane treścią odpowiedzi; serwery zwracające 200 na wszystko nie dają fałszywych alarmów.

## [0.11.1] - 2026-11-03

### Dodano

- Ostrzeżenie przed startem, gdy testy WWW (HTTP, WordPress, testssl.sh, nuclei) są włączone dla podsieci lub
  zakresu adresów – w LAN trafiają na drukarki, kamery i panele urządzeń i potrafią trwać godzinami.
  Do wyboru: „Skanuj bez testów WWW”, „Kontynuuj z testami WWW” albo „Anuluj”.

## [0.11.0] - 2026-11-03

### Dodano

- Trzy zakładki: „Skanowanie”, „Wyniki”, „Hosty”. Skan działa w tle – w tym czasie można przeglądać historię
  i hosty; postęp widać w pasku tytułu, po zakończeniu przycisk „Pokaż wyniki”.
- Profile skanów: zapis parametrów z nazwą i kategorią, ulubione na górze listy, data ostatniego uruchomienia.
  Każdy skan z historii można powtórzyć jednym kliknięciem, wczytać do formularza albo zapisać jako profil.
- Historia z wyszukiwarką i filtrem kategorii; nowa podzakładka „Trend” (kolejne skany tych samych celów),
  trend także w raporcie HTML skanu.
- Zakładka „Hosty”: każdy host ze wszystkich skanów – aktualne problemy, historia portów (pierwszy raz /
  ostatnio), historia skanów i osobny raport HTML hosta.
- Limit czasu pojedynczego skryptu nmapa (domyślnie 10 min) i podpowiedź, gdy skan „stoi” na 99% w fazie NSE.

### Zmieniono

- Nazwy wpisane przez użytkownika (skany, profile, kategorie, hosty) nie są tłumaczone w wersji angielskiej.

## [0.10.0] - 2026-11-03

### Dodano

- Angielska wersja językowa: interfejs, raporty HTML, opisy znalezisk i instrukcje naprawy, komunikaty,
  wersja terminalowa (`--lang en`) i instalator. Przełącznik PL/EN w pasku tytułu (domyślnie język systemu).

### Zmieniono

- Znaleziska zapisują się wewnętrznie po polsku jako stabilne klucze – po zmianie języka także stare skany
  z historii wyświetlają się w nowym języku, a porównania między skanami działają dalej.

## [0.9.4] - 2026-11-03

### Dodano

- Pole „Dodatkowo”: porty sprawdzane oprócz zestawu 100/1000 najpopularniejszych (np. panel DSM na własnym porcie).
  Zestaw portów liczony identycznie jak w nmapie.

### Naprawiono

- Porty w stanie „open|filtered” (typowe dla UDP za zaporą – brak odpowiedzi) nie są już pokazywane jako otwarte.
- Poprawiony układ formularza (bez pustych odstępów).

## [0.9.3] - 2026-11-03

### Zmieniono

- Raport bez problemów ma czytelne podsumowanie; filtr „Info” w raporcie.

### Naprawiono

- Naprawiony zapis raportu HTML, gdy skan ma wyłącznie znaleziska informacyjne (INFO) – wcześniej kończył się błędem.

## [0.9.2] - 2026-11-03

### Naprawiono

- Naprawiony brak postępu podczas skanu: nmap wypisuje postęp tylko do terminala, więc jest teraz uruchamiany
  w pseudoterminalu. Pasek pokazuje procent i szacowany czas do końca, log aktualizuje się na bieżąco.

## [0.9.1] - 2026-11-03

### Dodano

- Na ekranie postępu: „Kopiuj log do schowka” i „Otwórz folder z logami”.

### Naprawiono

- Log zapisywany na dysk także wtedy, gdy skan się nie powiedzie lub nic nie znajdzie (ścieżka w komunikacie).

## [0.9.0] - 2026-11-03

### Dodano

- Wersjonowanie: numer wersji w aplikacji, logu, raporcie, danych skanu i instalatorze; ten plik.

### Zmieniono

- Czytelne komunikaty, gdy skan nie znajdzie hostów lub otwartych portów.

### Naprawiono

- Pole „Hosty”: automatyczne pomijanie pingu (-Pn) dla pojedynczych adresów, nazw domen i adresów publicznych –
  naprawia „brak hostów” przy skanie z internetu, gdy zapora blokuje ping.

## [0.8.0]

### Dodano

- Diagnostyka rozpoznawania produktów w logu (co skaner zobaczył pod każdym adresem).
- Rozpoznawanie Synology DSM przez publiczne API (`/webapi/query.cgi`) i ścieżki względne.
- Zakładka „Log skanu” w wynikach; log zapisywany razem ze skanem.

## [0.7.0]

### Dodano

- Rozpoznawanie produktów jak atakujący (~40 reguł: NAS-y, bramy VPN, Exchange, ESXi, panele, aplikacje WWW).
- Luki z katalogu CISA KEV dla rozpoznanego produktu, także bez znajomości wersji.
- Dopasowanie CVE dla firmware'u urządzeń; daty końca wsparcia (endoflife.date + wbudowane).
- Opcjonalny widok Shodan InternetDB. Nowy format bazy CVE (wymaga pełnej aktualizacji).

## [0.6.0]

### Dodano

- Sekcja „Serwery WWW i internetowe”: TLS (nmap / testssl.sh), HTTP, WordPress, nuclei.
- Wyższe wagi dla adresów publicznych, skan IPv6.

## [0.5.0]

### Dodano

- Źródło CVE do wyboru: lokalna baza (offline) lub vulners.com (online).

## [0.4.0]

### Dodano

- Lokalna baza CVE offline (NVD + CISA KEV + EPSS), opcje DNS.

## [0.3.0]

### Dodano

- Przejrzysty raport HTML: problemy grupowane według rodzaju, instrukcje naprawy, hosty według ryzyka.

## [0.2.0]

### Dodano

- Aplikacja okienkowa GTK dla Linux Mint, historia skanów, porównanie z poprzednim skanem.

## [0.1.0]

### Dodano

- Skaner terminalowy oparty na nmapie.
