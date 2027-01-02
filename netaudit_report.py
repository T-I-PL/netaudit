# -*- coding: utf-8 -*-
"""
Generator raportu HTML dla NetAudit.
Raport grupuje znaleziska według rodzaju problemu (nie wiersz po wierszu),
do każdego daje opis ryzyka i instrukcję naprawy, a hosty sortuje według ryzyka.
Plik jest samowystarczalny: działa offline, bez zewnętrznych zasobów, nadaje się do druku / PDF.
"""
import html
import re

import netaudit_brand as brand
from netaudit import SEV, SEV_RANK, host_label
from netaudit_fingerprint import shell_url
from netaudit_i18n import NT, T, T_html

E = html.escape
LOGO_ATTRS = "class='logo' role='img' aria-label='NetAudit'"
TI_ATTRS = "role='img' aria-label='T&amp;I'"
LABEL = {"KRYTYCZNE": "Krytyczne", "WYSOKIE": "Wysokie", "ŚREDNIE": "Średnie", "NISKIE": "Niskie", "INFO": "Info"}
WEIGHT = {"KRYTYCZNE": 10, "WYSOKIE": 5, "ŚREDNIE": 2, "NISKIE": 1, "INFO": 0}


def pl(n, one, few, many):
    if n == 1:
        return f"1 {one}"
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return f"{n} {few}"
    return f"{n} {many}"


# (regex na tytuł problemu, dlaczego to ważne, jak naprawić) — teksty są stałymi, mogą zawierać <code>
FIXES = [
    # --- subdomeny (moduł netaudit_subdomains)
    (r"^DNS: porzucona subdomena",
     "Nazwa w Twojej domenie wskazuje na usługę lub adres, którego już nie ma. Gdy docelową nazwę może zarejestrować "
     "ktoś obcy, pokaże pod Twoją subdomeną własną stronę, a nawet wystawi dla niej prawidłowy certyfikat.",
     "Usuń rekord CNAME z DNS, jeśli usługa nie jest już używana. Jeśli jest potrzebna, popraw cel albo przywróć "
     "usługę u dostawcy. Przy wyłączaniu usług usuwaj najpierw wpis w DNS, a dopiero potem samą usługę."),
    # --- poczta i DNS domeny (moduł netaudit_maildns)
    (r"^Poczta: brak rekordu SPF",
     "SPF to lista serwerów, które mogą wysyłać pocztę z Twojej domeny. Bez niej serwery odbiorców nie odróżnią "
     "Twojej poczty od wiadomości podszywających się pod domenę (phishing „od prezesa”, fałszywe faktury).",
     "Dodaj w DNS rekord TXT dla domeny, np. <code>v=spf1 mx include:spf.protection.outlook.com -all</code> "
     "(wpisz swoje serwery i usługi wysyłające pocztę). Domena, która w ogóle nie wysyła poczty: "
     "<code>v=spf1 -all</code>."),
    (r"^Poczta: kilka rekordów SPF",
     "Domena może mieć tylko jeden rekord SPF. Przy kilku odbiorcy zwracają błąd (permerror) i SPF w ogóle nie chroni.",
     "Połącz wszystkie wpisy w jeden rekord TXT, np. <code>v=spf1 mx include:a.example include:b.example -all</code>, "
     "a pozostałe rekordy „v=spf1” usuń."),
    (r"^Poczta: SPF przepuszcza każdego",
     "„+all” oznacza, że każdy serwer na świecie może legalnie wysyłać pocztę z Twojej domeny – SPF działa "
     "na korzyść atakującego, bo podszyte wiadomości przechodzą weryfikację.",
     "Zamień końcówkę na <code>-all</code> (albo <code>~all</code> na czas przejściowy) i wpisz przed nią tylko "
     "swoje serwery i usługi wysyłające pocztę."),
    (r"^Poczta: SPF nie blokuje obcych",
     "Przy „?all” lub bez „all” SPF nie mówi odbiorcy nic o obcych serwerach, więc wiadomości podszywające się "
     "pod domenę nie są przez SPF ani odrzucane, ani oznaczane.",
     "Zakończ rekord na <code>-all</code> (zalecane, razem z DMARC) albo przynajmniej <code>~all</code>."),
    (r"^Poczta: SPF przekracza limit",
     "Sprawdzenie SPF może wymagać najwyżej 10 zapytań DNS (RFC 7208). Po przekroczeniu odbiorcy zwracają błąd "
     "i SPF przestaje działać – często zdarza się po dopisaniu kolejnych usług (CRM, newsletter, helpdesk).",
     "Usuń nieużywane <code>include:</code>, zamień <code>a</code>/<code>mx</code> na konkretne "
     "<code>ip4:</code>/<code>ip6:</code>, usuń <code>ptr</code>. Usługi wysyłające masowo przenieś na subdomenę "
     "z własnym SPF (np. news.firma.pl)."),
    (r"^Poczta: brak rekordu DMARC",
     "DMARC mówi odbiorcom, co zrobić z wiadomością, która udaje Twoją domenę (nie przechodzi SPF/DKIM), "
     "i wysyła Ci raporty o takich próbach. Bez DMARC podszyte wiadomości trafiają do skrzynek. Google i Yahoo "
     "wymagają DMARC od nadawców wysyłających dużo poczty.",
     "Dodaj rekord TXT <code>_dmarc.DOMENA</code>, na start np. <code>v=DMARC1; p=none; rua=mailto:dmarc@DOMENA</code>, "
     "przejrzyj raporty przez kilka tygodni, potem zaostrz do <code>p=quarantine</code> i <code>p=reject</code>."),
    (r"^Poczta: kilka rekordów DMARC",
     "Przy kilku rekordach DMARC odbiorcy ignorują DMARC całkowicie (RFC 7489).",
     "Zostaw jeden rekord TXT pod <code>_dmarc.DOMENA</code> zaczynający się od <code>v=DMARC1</code>."),
    (r"^Poczta: błędny rekord DMARC",
     "Rekord DMARC bez poprawnej polityki (p=none, quarantine lub reject) jest przez odbiorców odrzucany – "
     "tak, jakby go nie było.",
     "Popraw rekord, np. <code>v=DMARC1; p=quarantine; rua=mailto:dmarc@DOMENA</code>. Znacznik "
     "<code>v=DMARC1</code> musi być pierwszy, a <code>p=</code> zaraz po nim."),
    (r"^Poczta: DMARC tylko monitoruje",
     "Polityka „none” to tryb obserwacji: dostajesz raporty, ale wiadomości podszywające się pod domenę są "
     "dostarczane normalnie. To dobry etap przejściowy, nie stan docelowy.",
     "Gdy raporty (rua) pokazują, że Twoja poczta przechodzi SPF/DKIM, zmień na <code>p=quarantine</code>, "
     "a potem <code>p=reject</code>."),
    (r"^Poczta: DMARC obejmuje tylko część",
     "Znacznik pct ogranicza politykę do części wiadomości – reszta podszytej poczty jest dostarczana.",
     "Po okresie przejściowym usuń <code>pct=</code> (domyślnie 100) albo ustaw <code>pct=100</code>."),
    (r"^Poczta: DMARC nie chroni subdomen",
     "„sp=none” wyłącza ochronę dla subdomen – atakujący może wysyłać pocztę np. z faktury.DOMENA, "
     "mimo że domena główna jest chroniona.",
     "Usuń <code>sp=none</code> (subdomeny dziedziczą politykę <code>p=</code>) albo ustaw "
     "<code>sp=quarantine</code>/<code>sp=reject</code>."),
    (r"^Poczta: słaby klucz DKIM",
     "DKIM podpisuje wysyłane wiadomości. Krótki klucz RSA można złamać i podrabiać podpisy Twojej domeny; "
     "część odbiorców odrzuca już klucze krótsze niż 1024 bity.",
     "Wygeneruj nowy klucz 2048-bitowy pod nowym selektorem (w panelu usługi pocztowej albo np. "
     "<code>opendkim-genkey -b 2048 -s s2025 -d DOMENA</code>), opublikuj go w DNS, przełącz podpisywanie, "
     "a stary rekord zostaw z pustym <code>p=</code> (unieważnienie)."),
    (r"^Poczta: nie znaleziono klucza DKIM",
     "To nie jest błąd – tylko informacja. Selektor DKIM jest częścią nazwy rekordu i zna go tylko nadawca, "
     "więc z zewnątrz da się sprawdzić jedynie typowe nazwy.",
     "Otwórz źródło wiadomości wysłanej z domeny i znajdź nagłówek <code>DKIM-Signature</code> – wartość "
     "<code>s=</code> to selektor. Dopisz go w ustawieniach skanu (pole DKIM), żeby kolejne skany sprawdzały klucz. "
     "Brak nagłówka oznacza, że poczta nie jest podpisywana – włącz DKIM w usłudze pocztowej."),
    (r"^Poczta: DKIM – nie da się",
     "Strefa DNS odpowiada kluczem DKIM na każdą nazwę (rekord wieloznaczny *), więc prób typowych selektorów "
     "nie da się ocenić.",
     "Sprawdź selektor z nagłówka <code>DKIM-Signature: s=</code> wysłanej wiadomości i rozważ usunięcie "
     "rekordu wieloznacznego pod <code>_domainkey</code>."),
    (r"^Poczta: rekordy SPF, DMARC i DKIM domeny",
     "Podsumowanie rekordów poczty opublikowanych w DNS – punkt odniesienia do porównań kolejnych skanów.",
     "Nic do zrobienia, jeśli powyżej nie ma osobnych znalezisk dla tej domeny."),
    (r"^Poczta: serwer jest otwartym przekaźnikiem",
     "Serwer przyjmuje pocztę od obcych nadawców do obcych adresatów. Spamerzy znajdują takie serwery w kilka "
     "godzin i wysyłają przez nie tysiące wiadomości – adres trafia na czarne listy, a Twoja zwykła poczta "
     "przestaje dochodzić.",
     "Ogranicz przekazywanie do zalogowanych użytkowników i własnych sieci. Postfix: "
     "<code>smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination</code> "
     "i wąskie <code>mynetworks</code>. Exchange: łącznik odbioru bez „Anonymous” z prawem relay (lub ograniczony "
     "do adresów drukarek). Po zmianie sprawdź poleceniem z sekcji „Sprawdź sam” – oczekiwany kod 554/550 przy RCPT."),
    (r"^DNS: serwer udostępnia całą strefę",
     "Transfer strefy (AXFR) oddaje każdemu pełną listę rekordów domeny: wszystkie nazwy hostów, także testowe, "
     "wewnętrzne i zapomniane. To gotowa mapa celów dla atakującego.",
     "Zezwól na transfer tylko serwerom zapasowym. BIND: <code>allow-transfer { IP_SERWERA_ZAPASOWEGO; };</code> "
     "(albo <code>none;</code>). Windows DNS: właściwości strefy → Transfery stref → tylko wymienione serwery. "
     "U dostawcy DNS wyłącz AXFR w panelu."),
    (r"^DNS: otwarty resolver",
     "Serwer DNS rozwiązuje nazwy dla każdego z internetu. Takie serwery są masowo wykorzystywane do ataków DDoS "
     "(małe zapytanie, duża odpowiedź na sfałszowany adres ofiary) i są narażone na zatruwanie pamięci podręcznej.",
     "Wyłącz rekursję na serwerze autorytatywnym albo ogranicz ją do swoich sieci. BIND: "
     "<code>recursion no;</code> lub <code>allow-recursion { 127.0.0.1; 192.168.0.0/16; };</code>. Unbound: "
     "<code>access-control</code> tylko dla sieci wewnętrznych. Windows DNS: wyłącz rekursję lub zablokuj "
     "port 53 z internetu na zaporze."),
    (r"^Przestarzała biblioteka JS",
     "Strona ładuje bibliotekę JavaScript w wersji, która ma publicznie znane podatności (najczęściej XSS albo "
     "prototype pollution). Atakujący zna wersję, bo plik jest dostępny dla każdego, i może wykorzystać gotowy exploit.",
     "Zaktualizuj bibliotekę do najnowszej wersji gałęzi (np. najnowszy jQuery 3.x). Jeśli wchodzi z pakietu npm/"
     "bundlera – podnieś zależność i przebuduj; jeśli to wgrany plik, podmień go. Przy motywach/wtyczkach (WordPress) "
     "aktualizacja motywu zwykle podnosi też bibliotekę. Nieużywane biblioteki usuń ze strony."),
    (r"^Klucz prywatny w kodzie strony",
     "W plikach, które serwer wysyła przeglądarce (HTML, JS), jest klucz prywatny. Widzi go każdy, kto otworzy stronę "
     "i podejrzy jej kod – to pełne ujawnienie tajnego klucza.",
     "Usuń klucz z kodu strony – sekrety mają zostać na serwerze, nigdy po stronie przeglądarki. Uznaj ten klucz za "
     "ujawniony: wymień go (wygeneruj nowy) i odwołaj stary wszędzie, gdzie był używany."),
    (r"^Klucz lub token dostępowy w kodzie strony",
     "W kodzie wysyłanym do przeglądarki (HTML/JS) jest zaszyty klucz API lub token. Każdy odwiedzający może go "
     "odczytać w źródle strony albo w narzędziach deweloperskich i użyć bezpośrednio – dokładnie tak zaczyna się "
     "wiele włamań do aplikacji webowych (statyczny klucz w kodzie klienta dawał dostęp do danych bez logowania).",
     "Sekret nie może być w kodzie klienta. Przenieś wywołania wymagające klucza na serwer (backend proxy), który "
     "trzyma klucz u siebie i sprawdza uprawnienia użytkownika. Ujawniony klucz wymień i odwołaj. Jeśli to klucz do "
     "usługi zewnętrznej, ogranicz go (adresy, uprawnienia, limity) na wypadek dalszego wycieku."),
    (r"^Endpointy backendu widoczne w kodzie strony",
     "To nie jest luka, tylko lista adresów API, do których odwołuje się strona (np. z parametrem action=). Skaner ich "
     "nie odpytywał. Warto je sprawdzić ręcznie, bo to typowe miejsce błędów autoryzacji.",
     "Dla każdego endpointu sprawdź ręcznie: czy odpowiada bez zalogowania (np. <code>curl</code> bez ciasteczka/"
     "tokenu), czy sprawdzenie uprawnień jest po stronie serwera (a nie tylko ukrycie przycisku w przeglądarce), i czy "
     "zwykły użytkownik nie może wywołać akcji administratora. Uprawnienia zawsze waliduj na serwerze."),
    # --- TLS: konkretne przypadki (przed ogólnym „^TLS: ”)
    (r"^TLS: łańcuch certyfikatu odrzucany przez część klientów",
     "Certyfikat jest prawdziwy i ważny, szyfrowanie działa, a przeglądarki (magazyny Mozilla/Microsoft) go "
     "akceptują – to <b>nie jest luka</b>, tylko problem zgodności. Część klientów (wymienionych w opisie: np. Linux/"
     "curl, Java, Apple, integracje przez API) odrzuci połączenie. Najczęstsza przyczyna „samopodpisany root CA "
     "dosłany w łańcuchu”: serwer wysyła oprócz własnego i pośredniego także certyfikaty główne (root) i "
     "certyfikaty krzyżowe – plik „fullchain” sklejono z całej paczki od CA.",
     "Sprawdź, co wysyła serwer: <code>openssl s_client -connect NAZWA:443 -servername NAZWA -showcerts "
     "&lt;/dev/null | grep -E '^ *[0-9] s:|^ *i:'</code>. Certyfikat, w którym <code>s:</code> i <code>i:</code> są "
     "takie same, to root – nie powinien być wysyłany. Zostaw w łańcuchu tylko <b>własny certyfikat + pośredni</b> "
     "(w tej kolejności). Apache: plik w <code>SSLCertificateFile</code> (policz: <code>grep -c 'BEGIN "
     "CERTIFICATE' plik</code> – ma wyjść 2). HAProxy: plik PEM = certyfikat → pośredni → klucz. Za reverse proxy "
     "łańcuch, który widzi klient, wysyła proxy. Przy „brak certyfikatu pośredniego” – dołóż pośredni od CA."),
    (r"^TLS: niepełny łańcuch certyfikatu",
     "Serwer wysyła sam certyfikat, bez certyfikatu pośredniego, więc klient nie zbuduje łańcucha do zaufanego CA. "
     "Przeglądarka na komputerze czasem dociągnie brakujący certyfikat, ale telefony, curl, Java i integracje "
     "odrzucą połączenie.",
     "Sprawdź: <code>openssl s_client -connect NAZWA:443 -servername NAZWA -showcerts &lt;/dev/null | grep -E "
     "'^ *[0-9] s:'</code> – widać tylko <code>0 s:</code>. Pobierz certyfikat pośredni od CA (adres jest w polu "
     "„CA Issuers” certyfikatu) i doklej go za własnym: Apache – plik fullchain w <code>SSLCertificateFile</code>; "
     "HAProxy – PEM w kolejności certyfikat → pośredni → klucz. Root CA nie dołączaj."),
    (r"^TLS: certyfikat z niezaufanym łańcuchem",
     "Żaden magazyn zaufania (Mozilla, Microsoft, Apple, Linux, Java) nie akceptuje tego certyfikatu – przyczyna "
     "jest w opisie (samopodpisany, wewnętrzne CA, wygasły). Klient nie odróżni tego serwera od podstawionego, a "
     "użytkownicy uczą się klikać „akceptuj ryzyko”. Na urządzeniu w sieci wewnętrznej (drukarka, panel) bywa to "
     "świadomy wybór – wtedy waga jest mniejsza.",
     "Usługa publiczna: certyfikat z publicznego CA (np. Let's Encrypt – certbot) z pełnym łańcuchem. Usługa "
     "wewnętrzna: certyfikat z firmowego CA, którego root jest wgrany na komputery (GPO/MDM). Sprawdź: "
     "<code>openssl s_client -connect NAZWA:PORT -servername NAZWA &lt;/dev/null | grep 'Verify return'</code>."),
    (r"^Plik web\.config dostępny \(bez haseł\)",
     "Plik reguł IIS dołączony do aplikacji (np. osTicket, WordPress). Na Apache nie jest używany, a w treści nie ma "
     "haseł ani kluczy – ujawnia tylko strukturę aplikacji. Niskie ryzyko, porządkowo warto go nie oddawać.",
     "Nie kasuj go (wróci przy aktualizacji aplikacji) – zablokuj regułą w vhoście Apache: <code>&lt;FilesMatch "
     "\"\\.(config|ini|sql|dist|bak)$\"&gt; Require all denied &lt;/FilesMatch&gt;</code>, potem "
     "<code>apachectl configtest &amp;&amp; systemctl reload apache2</code>. Sprawdź: <code>curl -skI "
     "https://NAZWA/web.config</code> → 403."),
    (r"^Plik web\.config z (danymi dostępowymi|kluczem machineKey)",
     "W pliku konfiguracji .NET/IIS są dane dostępowe (connection string z hasłem, klucze w appSettings) albo "
     "machineKey – z nim można fałszować ViewState i ciasteczka, co prowadzi do wykonania kodu na serwerze.",
     "Natychmiast zablokuj dostęp do pliku (IIS: domyślnie web.config nie jest serwowany – sprawdź, czy nie "
     "dodano go do <code>staticContent</code>/handlerów; Apache: <code>&lt;FilesMatch \"\\.config$\"&gt; Require all "
     "denied &lt;/FilesMatch&gt;</code>). Zmień hasła z connection stringów, wygeneruj nowy machineKey i "
     "przejrzyj logi dostępu pod kątem pobrań tego pliku."),
    (r"^HTTP: strona logowania użytkowników",
     "To zwykła strona logowania lub konta użytkownika (np. portal klienta helpdesku), a nie panel administracyjny. "
     "Publiczna strona logowania jest normalna – liczy się, jak jest chroniona.",
     "Nic nie musisz zmieniać, jeśli strona ma być publiczna. Upewnij się, że jest HTTPS, limit nieudanych prób "
     "(blokada konta/IP lub CAPTCHA) i rozsądna polityka haseł. Prawdziwy panel administracyjny (np. /scp w "
     "osTicket, /wp-admin) ogranicz do biura/VPN."),
    (r"^TLS: ogólna ocena",
     "To podsumowanie testssl.sh w skali A+…F. Litery specjalne: <b>T</b> – problem z zaufaniem certyfikatu "
     "(łańcuch, samopodpisany), <b>M</b> – certyfikat nie pasuje do nazwy. Ocenę obniża zawsze konkretne inne "
     "znalezisko TLS z tego raportu (powód jest w opisie) – samo w sobie nie jest osobnym problemem, dlatego "
     "jego waga nie jest wyższa niż najpoważniejszego znaleziska TLS na tym porcie.",
     "Napraw pozostałe znaleziska TLS dla tego portu (zwykle certyfikat lub łańcuch); ocena przeliczy się przy "
     "następnym skanie. Cel: A lub A+."),
    (r"^TLS: BREACH",
     "BREACH dotyczy kompresji HTTP (gzip) stron, które w treści zawierają sekret (np. token CSRF) i odbijają dane "
     "od użytkownika. testssl.sh zgłasza go dla każdej strony z kompresją – praktyczne wykorzystanie wymaga "
     "podsłuchu ruchu ofiary i tysięcy zapytań, więc ryzyko jest zwykle niskie.",
     "Jeśli chcesz to zamknąć: wyłącz kompresję dla stron dynamicznych z tokenami, a zostaw dla statycznych. "
     "Apache: <code>&lt;LocationMatch \"\\.php$\"&gt; SetEnv no-gzip 1 &lt;/LocationMatch&gt;</code>; "
     "nginx: <code>gzip off;</code> w bloku <code>location ~ \\.php$</code>. Za HAProxy sprawdź też, czy "
     "kompresji nie robi samo proxy (<code>compression algo</code>)."),
    (r"^TLS: certyfikat nie pasuje do nazwy",
     "Certyfikat jest wystawiony na inną nazwę niż ta, pod którą łączy się klient – przeglądarka pokaże ostrzeżenie.",
     "Wystaw certyfikat zawierający tę nazwę w SAN (wildcard *.domena obejmuje tylko jeden poziom). Za reverse "
     "proxy sprawdź, czy proxy przypisuje właściwy certyfikat do tej nazwy (SNI)."),
    (r"^TLS: certyfikat wygasa",
     "Certyfikat wkrótce wygaśnie albo już wygasł – klienci zobaczą błąd i część integracji przestanie działać.",
     "Odnów certyfikat i podmień go we wszystkich miejscach, gdzie jest użyty (serwer, reverse proxy). Dodaj "
     "monitoring daty wygaśnięcia."),
    (r"^Shodan widzi porty",
     "Shodan zapisał otwarte porty, których ten skan nie znalazł. Najczęstsze powody: porty zamknięto po skanie "
     "Shodana, zapora filtruje Twój adres (np. biuro jest na białej liście albo odwrotnie), albo porty są spoza "
     "skanowanego zakresu.",
     "Sprawdź wymienione porty poleceniem z sekcji „Jak sprawdzić” – najlepiej z łącza spoza firmy. Jeśli są "
     "otwarte i niepotrzebne, zamknij je na zaporze/routerze; jeśli zamknięte – Shodan zaktualizuje dane przy "
     "kolejnym skanie."),
    (r"^Pod tym adresem działają strony przypisane",
     "Za jednym adresem IP działa kilka stron rozpoznawanych po nazwie – skan samego adresu nie widzi ich wszystkich.",
     "Dodaj do profilu skanu nazwy domen z certyfikatu i skanuj je osobno – wtedy testy WWW dotyczą właściwej strony."),
    (r"^Pliki do pobrania przez listowanie",
     "Przez włączone listowanie katalogów każdy może przejrzeć zawartość serwera WWW jak w menedżerze plików "
     "i pobrać to, co tam leży. Uprawnienia plików tego nie chronią – Apache oddaje wszystko, co może odczytać "
     "użytkownik www-data.",
     "1) Wyłącz listowanie: <code>Options -Indexes</code> w bloku <code>&lt;Directory&gt;</code> (także globalnie "
     "w <code>apache2.conf</code> dla <code>/var/www/</code>). 2) Usuń z katalogu WWW wszystko, co nie jest stroną – "
     "kopie, zrzuty, dokumenty, klucze – i trzymaj je poza <code>DocumentRoot</code>. 3) Przejrzyj logi dostępu "
     "pod kątem pobrań tych plików i zmień ujawnione hasła i klucze."),
    # --- ogólne: pliki konfiguracyjne, kopie i zrzuty wystawione przez konfigurację serwera
    (r"^Serwer nie wykonuje PHP",
     "Serwer oddaje skrypty jako zwykły tekst – każdy widzi kod aplikacji, a w nim hasła do bazy i klucze.",
     "Natychmiast zablokuj witrynę lub katalog. Sprawdź, czy moduł PHP jest włączony dla vhosta (Apache: "
     "<code>a2enmod php8.x</code> / <code>SetHandler</code> dla php-fpm; nginx: blok <code>location ~ \\.php$</code> "
     "z <code>fastcgi_pass</code>). Po naprawie <b>zmień wszystkie hasła</b>, które były w kodzie."),
    (r"^Kopia (pliku konfiguracyjnego|skryptu)",
     "Edytory i ręczne kopie zostawiają pliki .bak, ~, .old, .save – serwer nie wykonuje ich jako PHP, tylko "
     "oddaje jako tekst, razem z hasłami.",
     "Usuń kopie z katalogu WWW i zablokuj je na serwerze: Apache <code>&lt;FilesMatch \"\\.(bak|old|orig|save|swp|sql)$|~$\"&gt; "
     "Require all denied &lt;/FilesMatch&gt;</code>; nginx <code>location ~ (\\.(bak|old|orig|save|swp|sql)|~)$ { deny all; }</code>. "
     "Zmień hasła z ujawnionych plików."),
    (r"^Pliki ukryte serwera|^Plik z hasłami serwera WWW",
     "Serwer oddaje pliki zaczynające się od kropki. Domyślny Debian blokuje tylko .ht*, a własne konfiguracje "
     "często gubią i to – razem z .env, .git i plikami z hasłami.",
     "Apache (globalnie, np. w <code>conf-enabled/security.conf</code>): <code>&lt;FilesMatch \"^\\.\"&gt; Require all "
     "denied &lt;/FilesMatch&gt;</code> i <code>&lt;DirectoryMatch \"/\\.\"&gt; Require all denied &lt;/DirectoryMatch&gt;</code>; "
     "nginx: <code>location ~ /\\. { deny all; }</code>. Plik .htpasswd trzymaj poza katalogiem WWW."),
    (r"^Repozytorium kodu",
     "Metadane repozytorium pozwalają pobrać kod źródłowy strony, a w historii często są hasła.",
     "Usuń katalog repozytorium z katalogu WWW (wdrażaj eksportem, nie checkoutem) albo zablokuj go regułą na pliki ukryte."),
    (r"^Plik konfiguracyjny (serwera|z danymi)",
     "Plik konfiguracyjny z danymi dostępowymi leży w katalogu publicznym – zwykle zostawiony przy wdrożeniu "
     "(FTP/SFTP z edytora, kopia z repozytorium).",
     "Przenieś plik poza katalog WWW albo zablokuj rozszerzenia (.json, .yml, .config) w katalogach, które nie "
     "powinny ich serwować. <b>Zmień ujawnione hasła i tokeny.</b>"),
    (r"^Zrzut bazy danych|^Archiwum kopii strony",
     "Kopia bazy lub całej strony do pobrania przez każdego – dane, konta, skróty haseł, pliki konfiguracyjne.",
     "Usuń plik z katalogu WWW i trzymaj kopie poza nim. Przejrzyj logi dostępu, czy ktoś go pobrał, i zmień hasła."),
    (r"^Log aplikacji dostępny",
     "Logi ujawniają ścieżki, zapytania SQL, czasem tokeny i dane użytkowników.",
     "Zapisuj logi poza katalogiem WWW (<code>error_log</code> w php.ini) albo zablokuj rozszerzenie .log."),
    (r"^Plik indeksu macOS",
     "Plik .DS_Store zdradza nazwy plików i katalogów, także tych niepodlinkowanych.",
     "Usuń pliki .DS_Store z serwera i nie wgrywaj ich (wyklucz w kliencie FTP/rsync)."),
    # --- listowanie katalogów i wystawione pliki
    (r"^Listowanie katalog",
     "Lista plików w katalogu pokazuje strukturę aplikacji i pozwala pobrać wszystko, co nie jest skryptem – "
     "kopie, logi, załączniki, eksporty.",
     "Apache: <code>Options -Indexes</code> w bloku <code>&lt;Directory&gt;</code> vhosta (działa niezależnie od "
     "plików .htaccess); nginx: <code>autoindex off;</code>. Wyłączenie listowania nie blokuje pojedynczych plików "
     "CSS/JS/obrazów, więc strona działa dalej. Po zmianie: <code>apachectl configtest &amp;&amp; systemctl reload apache2</code>."),
    (r"^Ochrona katalogów aplikacji nie działa",
     "Aplikacja chroni katalogi z konfiguracją plikami .htaccess, ale serwer je ignoruje (AllowOverride None) – "
     "wewnętrzne pliki są osiągalne z przeglądarki.",
     "W bloku <code>&lt;Directory&gt;</code> katalogu aplikacji ustaw <code>AllowOverride All</code> (albo dodaj "
     "<code>Require all denied</code> dla <code>include/</code> wprost w vhoście), przeładuj Apache i sprawdź, że "
     "plik konfiguracyjny zwraca 403."),
    (r"^Katalog instalatora",
     "Pozostawiony instalator to znany wektor przejęcia aplikacji lub ujawnienia konfiguracji.",
     "Usuń katalog instalatora z serwera (np. <code>rm -rf …/setup</code>) po każdej instalacji i aktualizacji."),
    (r"^Plik \.env|^Plik konfiguracyjny aplikacji serwowany",
     "Plik zawiera hasła do bazy i klucze aplikacji – każdy, kto zna adres, może je odczytać.",
     "Zablokuj dostęp na serwerze (nginx: <code>location ~ /\\. { deny all; }</code>), przenieś plik poza katalog "
     "WWW i <b>zmień wszystkie hasła i klucze</b>, które w nim były."),
    (r"^Strona phpinfo",
     "phpinfo ujawnia wersje, ścieżki i zmienne środowiskowe – ułatwia dobór exploita.",
     "Usuń plik z serwera."),
    (r"^Panel administracyjny aplikacji dostępny|^Endpoint API aplikacji",
     "Panel lub API niepotrzebne klientom zwiększają powierzchnię ataku (zgadywanie haseł, luki w panelu).",
     "Ogranicz ścieżkę do sieci biurowej/VPN – na reverse proxy (HAProxy: <code>http-request deny if is_scp "
     "!from_trusted</code>) albo w Apache (<code>&lt;Location /scp&gt; Require ip …</code>)."),
    (r"^Katalog danych aplikacji",
     "Pliki użytkowników są dostępne bez logowania.",
     "Przenieś katalog danych poza katalog WWW albo zablokuj go w konfiguracji serwera; sprawdź logi dostępu."),
    # --- rozpoznane produkty (widok atakującego)
    (r"^Produkt z lukami wykorzystywanymi",
     "Atakujący nie sprawdzają wersji – rozpoznają produkt i od razu próbują exploitów z tej listy na każdym "
     "znalezionym egzemplarzu. Dla tych luk istnieją działające ataki.",
     "Porównaj wersję urządzenia z biuletynami producenta dla wymienionych CVE i wgraj poprawki. Jeśli to panel "
     "zarządzania, zdejmij go z internetu (dostęp przez VPN) – to usuwa większość ryzyka niezależnie od wersji."),
    (r"^Produkt bez wsparcia producenta",
     "Producent nie wydaje już poprawek: każda nowa luka zostaje otwarta na stałe, a grupy ransomware celowo "
     "szukają takich urządzeń.",
     "Zaktualizuj do wspieranej wersji. Jeśli sprzęt jej nie obsługuje – zaplanuj wymianę, a do tego czasu odetnij "
     "urządzenie od internetu, ogranicz dostęp w LAN do niezbędnych adresów i trzymaj kopię danych poza nim."),
    (r"^(Panel NAS-a|Panel zarządzania|Kamera lub rejestrator) .*z internetu",
     "Takie panele są codziennie skanowane przez boty; jedna niezałatana luka wystarcza do przejęcia urządzenia.",
     "Usuń przekierowanie portu na routerze, wyłącz UPnP i usługi typu QuickConnect, a dostęp z zewnątrz daj "
     "przez VPN (np. WireGuard na routerze)."),
    (r"^Brama VPN dostępna",
     "Bramy VPN różnych producentów (Fortinet, Ivanti, Citrix, Palo Alto, SonicWall) to w ostatnich latach główny "
     "punkt wejścia ransomware.",
     "Instaluj poprawki w dniu publikacji biuletynu, włącz MFA, zablokuj panel administracyjny od strony internetu "
     "i monitoruj logi logowań."),
    (r"^Serwer poczty WWW dostępny",
     "Webmaile są regularnie celem exploitów pozwalających przejąć serwer lub skrzynki.",
     "Trzymaj najnowsze poprawki, włącz MFA, rozważ dostęp tylko przez VPN lub reverse proxy z dodatkowym "
     "uwierzytelnianiem."),
    (r"^Shodan",
     "Dane Shodana pochodzą z masowych skanów internetu – z tych samych źródeł korzystają atakujący przy wyborze celów.",
     "Zamknij porty, które nie muszą być publiczne. Podatności wg Shodana wynikają z wersji w banerach – potwierdź je "
     "i załataj; po zmianach Shodan zaktualizuje dane przy kolejnym skanie."),
    (r"^Strona przekierowuje na inny adres",
     "Odwiedzający trafiają na inną stronę niż ta, którą sprawdził skaner. Przy rozpoznawaniu strony skaner nie przechodzi pod obce adresy, "
     "żeby nie badać serwerów spoza zakresu skanu.",
     "Jeśli strona docelowa należy do Ciebie, dodaj jej adres do celów i uruchom skan ponownie. Jeśli nie znasz tego "
     "adresu, sprawdź konfigurację przekierowania na serwerze."),
    (r"^Rozpoznany produkt",
     "Informacyjnie: produkt, który da się rozpoznać z sieci tak samo, jak zrobi to atakujący.",
     "Upewnij się, że to urządzenie ma aktualne oprogramowanie i powinno być widoczne z tego miejsca."),
    # --- serwery WWW / TLS / internet (najpierw, bo reguły niżej są ogólniejsze)
    (r"Heartbleed",
     "Atakujący może odczytywać fragmenty pamięci serwera – w tym klucze prywatne, hasła i ciasteczka sesji.",
     "Natychmiast zaktualizuj OpenSSL i zrestartuj usługi. Potem wymień klucz i certyfikat, "
     "unieważnij sesje i zmień hasła, które mogły wyciec."),
    (r"^TLS: włączon",
     "Stare wersje protokołu mają znane słabości i nie są już akceptowane przez standardy (PCI DSS, NIS2).",
     "nginx: <code>ssl_protocols TLSv1.2 TLSv1.3;</code> · Apache: <code>SSLProtocol -all +TLSv1.2 +TLSv1.3</code> · "
     "Windows/IIS: wyłącz w rejestrze SCHANNEL (np. narzędziem IIS Crypto)."),
    (r"^TLS: brak obsługi TLS 1\.3",
     "TLS 1.3 jest szybszy i usuwa przestarzałe mechanizmy. Brak to zwykle oznaka starego oprogramowania.",
     "Zaktualizuj serwer/OpenSSL i dodaj TLSv1.3 do listy protokołów."),
    (r"^TLS: (słabe|niebezpieczne|szyfr|przestarzałe szyfry)",
     "Słabe zestawy szyfrów pozwalają w niektórych warunkach odszyfrować lub przejąć ruch.",
     "Ustaw listę szyfrów według profilu „intermediate” z Mozilla SSL Configuration Generator "
     "(ssl-config.mozilla.org) dla swojego serwera."),
    (r"^TLS: certyfikat",
     "Problemy z certyfikatem uczą użytkowników ignorować ostrzeżenia przeglądarki, a to ułatwia podszywanie się.",
     "Użyj certyfikatu z zaufanego CA (np. Let's Encrypt przez certbot) z pełnym łańcuchem i nazwami w SAN, "
     "z automatycznym odnawianiem."),
    (r"^TLS: (brak HSTS|brak nagłówków)|^HTTP: brak nagłówków",
     "Nagłówki bezpieczeństwa chronią przed obniżeniem połączenia do HTTP, osadzaniem strony (clickjacking) i XSS.",
     "nginx: <code>add_header Strict-Transport-Security \"max-age=31536000\" always;</code>, "
     "<code>add_header X-Frame-Options SAMEORIGIN always;</code>, "
     "<code>add_header X-Content-Type-Options nosniff always;</code>, a CSP dopasuj do strony."),
    (r"^TLS: ",
     "testssl.sh wykrył słabość konfiguracji TLS.",
     "Szczegóły w opisie znaleziska. Najszybciej poprawisz konfigurację, generując ją w Mozilla SSL Configuration "
     "Generator i aktualizując oprogramowanie serwera."),
    (r"bez szyfrowania",
     "Hasła, ciasteczka i treść strony idą przez sieć otwartym tekstem.",
     "Przekieruj cały ruch HTTP na HTTPS (301) i włącz HSTS."),
    (r"\.git",
     "Z publicznego katalogu .git można odtworzyć cały kod strony, często razem z hasłami i kluczami w historii.",
     "Usuń .git z katalogu strony albo zablokuj go: nginx <code>location ~ /\\.git { deny all; }</code>. "
     "Zmień hasła i klucze, które były w repozytorium."),
    (r"kopie plików konfiguracyjnych|kopii zapasowych",
     "Kopie plików (np. wp-config.php.bak) zwykle zawierają hasła do bazy i klucze aplikacji.",
     "Usuń pliki z katalogu strony, zablokuj rozszerzenia .bak/.old/.sql w serwerze i zmień hasła, które w nich były."),
    (r"panel administracyjny|statusu serwera|Panel zarządzania|Zarządzanie MikroTik",
     "Publicznie dostępne panele to główny cel zgadywania haseł i ataków na znane luki.",
     "Ogranicz dostęp do zaufanych adresów lub VPN, włącz 2FA, a strony statusu (server-status) wyłącz albo "
     "udostępniaj tylko z localhost."),
    (r"niebezpieczne metody",
     "Metody PUT/DELETE mogą pozwolić na wgrywanie lub usuwanie plików, a TRACE ułatwia niektóre ataki.",
     "Zezwól tylko na GET, HEAD i POST (nginx: <code>limit_except GET HEAD POST { deny all; }</code>)."),
    (r"otwarte proxy",
     "Serwer może posłużyć innym do ukrywania ataków i spamu – Twój adres trafi na czarne listy.",
     "Wyłącz funkcję proxy albo ogranicz ją do zaufanych adresów."),
    (r"WordPress: można wyliczyć",
     "Znane loginy ułatwiają zgadywanie haseł.",
     "Zablokuj <code>/?author=</code> i <code>/wp-json/wp/v2/users</code> (wtyczka bezpieczeństwa lub reguła serwera), "
     "używaj silnych haseł i 2FA."),
    (r"WordPress wykryty|wtyczki i motywy",
     "Informacyjnie: inwentarz WordPressa. Większość włamań na WordPressa to nieaktualne wtyczki.",
     "Włącz automatyczne aktualizacje, usuń nieużywane wtyczki i motywy."),
    (r"wystawion[ey] do internetu",
     "Usługa przeznaczona do sieci wewnętrznej jest dostępna z całego internetu i będzie stale atakowana.",
     "Zamknij port w zaporze (u dostawcy i na serwerze) i udostępniaj usługę tylko przez VPN."),
    (r"^Web: ",
     "Wynik szablonu nuclei – automatycznego testu aplikacji WWW.",
     "Zweryfikuj zgłoszenie pod podanym adresem. Identyfikator szablonu (nuclei:…) pozwala znaleźć szczegóły "
     "w repozytorium nuclei-templates."),
    (r"SMBv1",
     "SMBv1 to protokół sprzed 20 lat, wykorzystywany przez robaki typu WannaCry i NotPetya do "
     "samodzielnego rozprzestrzeniania się po sieci.",
     "Windows: <code>Set-SmbServerConfiguration -EnableSMB1Protocol $false</code> oraz "
     "<code>Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol</code>. "
     "Na NAS-ach i drukarkach ustaw minimalną wersję SMB2 w panelu urządzenia."),
    (r"Podpisywanie SMB",
     "Bez wymuszonego podpisywania atakujący w sieci może przechwycić uwierzytelnienie NTLM "
     "i przekazać je dalej (NTLM relay), np. do serwera plików lub kontrolera domeny.",
     "GPO: <code>Microsoft network server: Digitally sign communications (always)</code> = Włączone. "
     "Zacznij od serwerów i kontrolerów domeny, potem stacje robocze."),
    (r"backdoor",
     "Ta konkretna wersja zawiera celowo wszytą furtkę dającą zdalny dostęp do powłoki.",
     "Natychmiast odłącz usługę od sieci i zaktualizuj lub usuń oprogramowanie. Sprawdź host pod kątem włamania."),
    (r"Anonimowe logowanie FTP",
     "Każdy w sieci może przeglądać (a czasem zapisywać) pliki na serwerze bez hasła.",
     "Wyłącz konto anonimowe w konfiguracji serwera FTP (np. <code>anonymous_enable=NO</code> w vsftpd)."),
    (r"^Telnet",
     "Login, hasło i cała sesja administracyjna idą przez sieć otwartym tekstem.",
     "Wyłącz Telnet i używaj SSH. W switchach i routerach: <code>no telnet</code> / wyłączenie usługi w panelu."),
    (r"^FTP",
     "Hasła i przesyłane pliki można podsłuchać w sieci.",
     "Zastąp FTP protokołem SFTP lub FTPS. Jeśli FTP jest niezbędny (np. skanery), ogranicz go do jednego VLAN-u."),
    (r"rexec|rlogin|rsh",
     "Usługi z lat 80., bez szyfrowania i ze słabym uwierzytelnianiem opartym na adresie IP.",
     "Wyłącz usługi r* i odinstaluj pakiety (<code>rsh-server</code>, <code>inetd</code>). Używaj SSH."),
    (r"Docker API",
     "Niezabezpieczone API Dockera pozwala każdemu w sieci uruchomić kontener z uprawnieniami roota hosta.",
     "Zamknij port 2375. Jeśli zdalny dostęp jest potrzebny – port 2376 z TLS i certyfikatami klienckimi."),
    (r"Redis|Elasticsearch|MongoDB|memcached",
     "Te bazy często działają bez hasła – dane można odczytać, zmienić lub zaszyfrować dla okupu.",
     "Włącz uwierzytelnianie, ustaw nasłuch tylko na localhost lub na sieć aplikacji (<code>bind</code>) "
     "i ogranicz dostęp zaporą."),
    (r"MS SQL|MySQL/MariaDB dostępny|PostgreSQL dostępny|Oracle DB",
     "Baza dostępna z całej sieci to cel ataków na hasła i podatności silnika.",
     "Ogranicz dostęp zaporą wyłącznie do serwerów aplikacji i stacji administratorów."),
    (r"^RDP",
     "RDP jest jednym z najczęstszych wektorów wejścia ransomware (zgadywanie haseł, podatności).",
     "Wymuś NLA, ogranicz dostęp do VPN lub jump hosta, rozważ MFA i blokadę konta po nieudanych próbach."),
    (r"^VNC",
     "VNC często ma krótkie lub domyślne hasło, a transmisja nie jest szyfrowana.",
     "Wyłącz VNC tam, gdzie nie jest potrzebny; w pozostałych przypadkach tuneluj przez SSH/VPN."),
    (r"Windows Server bez wsparcia|Windows bez wsparcia",
     "System nie dostaje już poprawek bezpieczeństwa – każda nowo odkryta luka zostaje otwarta na zawsze.",
     "Zaplanuj migrację. Do tego czasu odizoluj maszynę w osobnym VLAN-ie i ogranicz do niej dostęp."),
    (r"Windows 10",
     "Od 14.10.2025 Windows 10 nie dostaje poprawek bez płatnego programu ESU.",
     "Uaktualnij do Windows 11 lub wykup ESU dla maszyn, których nie da się jeszcze przenieść."),
    (r"CISA KEV",
     "Według CISA ta podatność jest wykorzystywana w prawdziwych atakach – to nie jest zagrożenie teoretyczne.",
     "Załataj przed wszystkim innym w tym raporcie. Jeśli aktualizacji nie da się wgrać od razu, odetnij usługę "
     "od sieci albo ogranicz dostęp zaporą do niezbędnych adresów."),
    (r"Znane podatności",
     "Wykryta wersja oprogramowania ma opublikowane podatności o wysokiej ocenie CVSS.",
     "Zaktualizuj usługę. Na Debianie/RHEL sprawdź najpierw, czy pakiet nie ma już łatki (backport) – "
     "numer wersji może zostać stary mimo poprawek."),
    (r"OpenSSH|Apache|nginx|IIS|MySQL 5|PostgreSQL <|SQL Server|ProFTPD|OpenSSL|PHP",
     "Oprogramowanie w wersji bez wsparcia producenta nie dostaje poprawek bezpieczeństwa.",
     "Zaktualizuj do wspieranej wersji. Na dystrybucjach z backportami potwierdź stan łatek menedżerem pakietów."),
    (r"Certyfikat TLS wygasł",
     "Użytkownicy przyzwyczajają się klikać ostrzeżenia przeglądarki, co ułatwia ataki man-in-the-middle.",
     "Odnów certyfikat; dla usług wewnętrznych rozważ firmowe CA albo automatyczne odnawianie."),
    (r"Słaby klucz RSA",
     "Klucze krótsze niż 2048 bitów są uznawane za niewystarczające.",
     "Wygeneruj nowy klucz co najmniej 2048-bitowy (lepiej 3072 lub ECDSA) i wystaw nowy certyfikat."),
    (r"SNMP",
     "Domyślna community „public” ujawnia konfigurację urządzenia, a czasem pozwala ją zmieniać.",
     "Zmień community na losową lub przejdź na SNMPv3, ogranicz dostęp ACL-em do serwera monitoringu."),
    (r"IPMI",
     "Interfejsy BMC (iLO, iDRAC, IPMI) dają pełną kontrolę nad serwerem i mają historię poważnych luk.",
     "Przenieś interfejsy zarządzania do osobnego VLAN-u, zaktualizuj firmware BMC, zmień domyślne hasła."),
]


def fix_for(title):
    for rx, why, fix in FIXES:
        if re.search(rx, title, re.I):
            return why, fix
    return None, None


def ipkey(ip):
    p = ip.split(".")
    return tuple(int(x) for x in p) if len(p) == 4 and all(x.isdigit() for x in p) else (999, ip)


def sev_badge(s):
    return f"<span class='sev v{SEV_RANK[s]}'>{LABEL[s]}</span>"


def pills(fs):
    out = []
    for s in SEV[:4]:
        n = sum(1 for f in fs if f["sev"] == s)
        if n:
            out.append(f"<span class='pill v{SEV_RANK[s]}' title='{LABEL[s]}'>{n}</span>")
    return "".join(out) or "<span class='ok'>bez problemów</span>"


def os_name(h):
    o = h.get("os") or []
    return o[0][0] if o else ""


VERDICT = {
    "KRYTYCZNE": ("Ryzyko krytyczne", "W sieci są problemy, które można wykorzystać od razu. Zacznij od pierwszych pozycji listy."),
    "WYSOKIE": ("Ryzyko wysokie", "Są poważne luki wymagające reakcji w najbliższych dniach."),
    "ŚREDNIE": ("Ryzyko umiarkowane", "Brak pilnych luk, ale konfiguracja wymaga uporządkowania."),
    "NISKIE": ("Ryzyko niskie", "Wykryto tylko drobne uwagi."),
    None: ("Nie wykryto problemów", "Skan nie znalazł żadnych problemów w sprawdzanym zakresie."),
}


def _target(f, hosts):
    h = hosts.get(f["ip"]) or {}
    return f.get("site") or h.get("target_name") or f["ip"]


_SAVED_CURL = re.compile(r"curl -g?sk( -D- -o-)? '(https?://.*)' (\| (?:head -30|grep -nE '[^']*'))", re.S)


def _saved_command(cmd):
    """Polecenie zapisane w skanie. Starsze wersje wstawiały adres w apostrofy bez zabezpieczenia, więc składamy je od nowa."""
    m = _SAVED_CURL.fullmatch(cmd)
    return f"curl -gsk{m[1] or ''} {shell_url(m[2])} {m[3]}" if m else cmd


def verify_for(f, hosts):
    """Polecenia, którymi można samodzielnie potwierdzić znalezisko."""
    if f.get("verify"):
        return [_saved_command(c) for c in f["verify"]]
    t = _target(f, hosts)
    port = str(f.get("port") or "-")
    num = port.split("/")[0] if port[:1].isdigit() else ""
    title, detail = f.get("title", ""), f.get("detail") or ""
    cmds = []
    if title.startswith("TLS:"):
        if "certyfikat" in title or "łańcuch" in title:
            cmds.append(f"openssl s_client -connect {t}:{num} -servername {t} -showcerts </dev/null 2>/dev/null "
                        f"| grep -E '^ *[0-9] s:|^ *i:|Verify return'")
        cmds.append(f"testssl --quiet --color 0 {t}:{num}")
    elif title.startswith(("HTTP:", "Web:", "WordPress")):
        scheme = "https" if num in ("443", "8443") else "http"
        paths = [p_ for p_ in re.findall(r"(?<![\w:/])(/[\w.~%/-]*)", detail) if len(p_) > 1][:3]
        for p_ in paths or ["/"]:
            cmds.append(f"curl -sk -o /dev/null -w '%{{http_code}} %{{content_type}} %{{size_download}}B\\n' "
                        f"'{scheme}://{t}:{num}{p_}'")
    elif title.startswith("Shodan widzi porty"):
        ports = ",".join(re.findall(r"\b(\d{1,5})\b", detail.split("–")[0]))
        if ports:
            cmds.append(f"nmap -Pn -sV -p {ports} {t}")
    elif num:
        proto = port.split("/")[1] if "/" in port else "tcp"
        cmds.append(f"nmap -Pn -sV {'-sU ' if proto == 'udp' else ''}-p {num} {t}")
    elif "Windows" in title or "system" in title.lower():
        cmds.append(f"sudo nmap -Pn -O {t}")
    return cmds


def ev_snippet(s):
    """Fragment odpowiedzi serwera: nasze etykiety tłumaczymy, treść z serwera – nigdy."""
    if s.startswith("(archiwum"):
        return s
    if s.startswith("Lista plików: "):
        return "Lista plików: " + NT(s[len("Lista plików: "):])
    return NT(s)


NVD_URL = "https://nvd.nist.gov/vuln/detail/"


def cvss_rank(score):
    """CVSS → klasa koloru jak poziomy ważności (v0 krytyczne … v3 niskie)."""
    if score is None:
        return 4
    return 0 if score >= 9 else 1 if score >= 7 else 2 if score >= 4 else 3


def cves_html(f):
    """Rozwijana tabela CVE przy znalezisku: numer z linkiem do NVD, CVSS, czego dotyczy i krótki opis."""
    cv = f.get("cves") or []
    if not cv:
        return ""
    rows = []
    for c in cv:
        tags = []
        if c.get("kev"):
            tags.append("<span class='kev'>aktywnie wykorzystywana (CISA KEV)</span>")
        if c.get("ransomware"):
            tags.append("<span class='kev'>ransomware</span>")
        if c.get("epss") is not None:
            tags.append(f"<span class='epss'>EPSS {c['epss'] * 100:.0f}%</span>")
        prod = f"<b>{NT(E(c['product']))}</b> " if c.get("product") else ""
        summ = (NT(E(c["summary"])) if c.get("summary")
                else "<span class='mut'>brak opisu w lokalnej bazie CVE – szczegóły pod linkiem</span>")
        sc = c.get("score")
        rows.append(
            f"<tr><td class='ip'><a href='{NVD_URL}{E(c['id'])}' rel='noopener noreferrer'>{E(c['id'])}</a></td>"
            f"<td><span class='pill v{cvss_rank(sc)}'>{sc if sc is not None else '?'}</span></td>"
            f"<td>{prod}{' '.join(tags)}<div class='cdesc'>{summ}</div></td></tr>")
    return (f"<details class='ev cves'><summary>Lista CVE – czego dotyczą ({len(cv)})</summary>"
            "<table class='cvet'><thead><tr><th>CVE</th><th>CVSS</th><th>Czego dotyczy (opis z NVD)</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></details>")


def evidence_html(f, hosts):
    evs = f.get("evidence") or []
    cmds = verify_for(f, hosts)
    if not evs and not cmds:
        return ""
    parts = []
    for e in evs:
        if "status" not in e:              # DNS/SMTP evidence: label (query) + server answer, no link
            parts.append(f"<div class='evl'>{NT(E(e['url']))}</div>"
                         + (f"<pre>{E(e['snippet']) if e['snippet'].startswith('(') else NT(E(e['snippet']))}</pre>"
                            if e.get("snippet") else ""))       # "(…)" = our own note, translated
            continue
        parts.append(f"<div class='evl'><a href='{E(e['url'])}' rel='noopener noreferrer'>{NT(E(e['url']))}</a> → "
                     f"HTTP {e['status']}, {E(e.get('ctype') or '-')}, {e.get('size', 0)} B</div>"
                     + (f"<pre>{ev_snippet(E(e['snippet']))}</pre>" if e.get("snippet") else ""))
    if cmds:
        parts.append("<div class='evl'>Sprawdź sam:</div>" + "".join(f"<pre class='cmd'>{NT(E(c))}</pre>" for c in cmds))
    return (f"<details class='ev'><summary>{'Dowód i jak sprawdzić' if evs else 'Jak sprawdzić'}</summary>"
            + "".join(parts) + "</details>")


def build_html(findings, hosts, meta, extra_html=""):
    hosts = hosts if isinstance(hosts, dict) else {h["ip"]: h for h in hosts}
    problems = [f for f in findings if SEV_RANK.get(f["sev"], 4) <= 3]      # INFO to nie problem
    n_info = len(findings) - len(problems)
    worst = min((f["sev"] for f in problems), key=lambda s: SEV_RANK[s], default=None)
    verdict, verdict_sub = VERDICT.get(worst, VERDICT[None])
    if worst is None and n_info:
        verdict_sub = ("Skan nie znalazł problemów w sprawdzanym zakresie. Poniżej informacje, np. rozpoznane "
                       "produkty – warto sprawdzić, czy wszystko, co widać, powinno być widoczne.")
    by_ip = {}
    for f in findings:
        by_ip.setdefault(f["ip"], []).append(f)
    affected = len({f["ip"] for f in problems})
    urgent = len({f["ip"] for f in findings if SEV_RANK[f["sev"]] <= 1})

    # grupowanie po rodzaju problemu
    groups = {}
    for f in findings:
        g = groups.setdefault(f["title"], {"title": f["title"], "sev": f["sev"], "items": []})
        if SEV_RANK[f["sev"]] < SEV_RANK[g["sev"]]:
            g["sev"] = f["sev"]
        g["items"].append(f)
    groups = sorted(groups.values(), key=lambda g: (SEV_RANK[g["sev"]], -len({i["ip"] for i in g["items"]}), g["title"]))

    name = meta.get("name") or " ".join(meta.get("targets") or [])
    sub = [meta.get("date", ""), "cele: " + " ".join(meta.get("targets") or [])]
    if meta.get("duration"):
        d = int(meta["duration"])
        sub.append(f"czas skanu: {d // 60} min {d % 60} s")
    if meta.get("context") == "lan":
        sub.append("kontekst: sieć wewnętrzna (niższe wagi za ekspozycję)")
    elif meta.get("context") == "internet":
        sub.append("kontekst: jak w internecie (wyższe wagi za ekspozycję)")

    n_kinds = sum(1 for g in groups if SEV_RANK[g["sev"]] <= 3)
    scanned = (f"Przeskanowano {pl(len(hosts), 'aktywny host', 'aktywne hosty', 'aktywnych hostów')}" if hosts else
               "Sprawdzono pocztę i DNS domen (bez skanu portów)")
    if problems:
        summary = (f"{scanned}. "
                   f"Problemy dotyczą {pl(affected, 'hosta', 'hostów', 'hostów')}"
                   + (f", z czego {urgent} wymaga pilnej reakcji" if urgent else "")
                   + f". Łącznie {pl(n_kinds, 'rodzaj problemu', 'rodzaje problemów', 'rodzajów problemów')}"
                   + (f" oraz {pl(n_info, 'informacja', 'informacje', 'informacji')}." if n_info else "."))
    else:
        summary = (f"{scanned}; nie znaleziono problemów."
                   + (f" Poniżej: {pl(n_info, 'informacja', 'informacje', 'informacji')}." if n_info else ""))
    if meta.get("compared_to"):
        n_new = sum(1 for f in findings if f.get("new"))
        n_res = len(meta.get("resolved") or [])
        summary += (f" Od skanu z {E(meta['compared_to']['date'])}: "
                    f"{pl(n_new, 'nowe znalezisko', 'nowe znaleziska', 'nowych znalezisk')}, "
                    f"{pl(n_res, 'rozwiązane', 'rozwiązane', 'rozwiązanych')}.")

    bar = "".join(
        f"<i class='v{SEV_RANK[s]}' style='flex:{n}' title='{LABEL[s]}: {n}'></i>"
        for s in SEV[:4] for n in [sum(1 for f in findings if f["sev"] == s)] if n)
    legend = "".join(
        f"<span><b class='dot v{SEV_RANK[s]}'></b>{LABEL[s]} <strong>{n}</strong></span>"
        for s in SEV[:4] for n in [sum(1 for f in findings if f["sev"] == s)] if n)

    # karty problemów
    cards = []
    for i, g in enumerate(groups):
        why, fix = fix_for(g["title"])
        ips = sorted({f["ip"] for f in g["items"]}, key=ipkey)
        is_new = any(f.get("new") for f in g["items"])
        q = " ".join([T(g["title"])] + ips + [host_label(hosts.get(ip, {})) for ip in ips]).lower()
        # wspólny opis pokazujemy raz nad tabelą tylko wtedy, gdy kilka hostów ma dokładnie ten sam
        same = len(g["items"]) > 1 and len({f.get("detail") or "" for f in g["items"]}) == 1
        common = (f"<p class='common'>{E(T(g['items'][0].get('detail') or ''))}</p>"
                  if same and g["items"][0].get("detail") else "")
        rows = "".join(
            f"<tr data-q='{E((f['ip'] + ' ' + (f.get('hostname') or '')).lower())}'>"
            f"<td class='ip'>{E(f['ip'])}</td><td>{NT(E(f.get('hostname') or ''))}</td>"
            f"<td class='ip'>{E(str(f['port']))}</td><td class='det'>{'' if same else E(T(f.get('detail') or ''))}"
            f"{' <span class=new>nowe</span>' if f.get('new') else ''}{cves_html(f)}{evidence_html(f, hosts)}</td></tr>"
            for f in sorted(g["items"], key=lambda f: ipkey(f["ip"])))
        advice = ""
        if why:
            advice = (f"<div class='advice'><div><h4>Dlaczego to ważne</h4><p>{why}</p></div>"
                      f"<div><h4>Jak naprawić</h4><p>{fix}</p></div></div>")
        cards.append(
            f"<details class='issue v{SEV_RANK[g['sev']]}' data-sev='{SEV_RANK[g['sev']]}' data-q='{E(q)}' "
            f"data-t='{E(T(g['title']).lower())}'"
            f"{' open' if i < 3 and SEV_RANK[g['sev']] <= 1 else ''}>"
            f"<summary>{sev_badge(g['sev'])}<span class='t'>{E(T(g['title']))}</span>"
            f"{'<span class=new>nowe</span>' if is_new else ''}"
            f"<span class='cnt'>{pl(len(ips), 'host', 'hosty', 'hostów')}</span></summary>"
            f"<div class='body'>{advice}{common}<div class='tw'><table><thead><tr><th>Adres</th><th>Nazwa</th>"
            f"<th>Port</th><th>Co dokładnie znaleziono</th></tr></thead><tbody>{rows}</tbody></table></div></div></details>")
    if not cards:
        cards.append("<p class='empty'>Brak problemów do pokazania.</p>")

    # hosty według ryzyka
    def score(ip):
        return sum(WEIGHT[f["sev"]] for f in by_ip.get(ip, []))
    max_score = max((score(ip) for ip in hosts), default=0) or 1
    host_rows = []
    for ip in sorted(hosts, key=lambda ip: (-score(ip), ipkey(ip))):
        h = hosts[ip]
        fs = sorted(by_ip.get(ip, []), key=lambda f: SEV_RANK[f["sev"]])
        ports = "".join(
            f"<tr><td class='ip'>{p['port']}/{E(p['proto'])}</td><td>{E(p.get('name') or '')}</td>"
            f"<td>{E(' '.join(x for x in (p.get('product'), p.get('version')) if x))}</td>"
            f"<td class='mut'>{E(p.get('extrainfo') or '')}</td></tr>"
            for p in sorted(h.get("ports", []), key=lambda p: (p["proto"], p["port"])))
        flist = "".join(f"<li>{sev_badge(f['sev'])}<span>{E(T(f['title']))}"
                        f"<small class='mut'> {E(str(f['port']))}{' · ' + NT(E(f['site'])) if f.get('site') else ''}</small>"
                        f"</span></li>" for f in fs)
        sc = score(ip)
        worst_h = fs[0]["sev"] if fs else None
        q = " ".join([ip, host_label(h), os_name(h), h.get("vendor") or ""]).lower()
        host_rows.append(
            f"<details class='host' data-q='{E(q)}'><summary>"
            f"<span class='ip'>{E(ip)}</span><span class='hn'>{NT(E(host_label(h) or '—'))}</span>"
            f"<span class='os mut'>{E(os_name(h) or h.get('vendor') or '')}</span>"
            f"<span class='pills'>{pills(fs)}</span>"
            f"<span class='risk'><i class='{'v' + str(SEV_RANK[worst_h]) if worst_h else ''}' "
            f"style='width:{round(sc / max_score * 100)}%'></i></span></summary>"
            f"<div class='body'>{'<ul class=flist>' + flist + '</ul>' if flist else ''}"
            f"<div class='tw'><table><thead><tr><th>Port</th><th>Usługa</th><th>Wersja</th><th>Dodatkowo</th>"
            f"</tr></thead><tbody>{ports or '<tr><td colspan=4 class=mut>brak otwartych portów</td></tr>'}"
            f"</tbody></table></div>"
            f"<p class='mut small'>Producent karty: {E(h.get('vendor') or 'nieznany')}"
            f"{' · MAC ' + E(h['mac']) if h.get('mac') else ''}</p></div></details>")

    # zmiany
    changes = ""
    if meta.get("compared_to"):
        new_f = [f for f in findings if f.get("new")]
        res_f = meta.get("resolved") or []

        def mini(fs, empty):
            if not fs:
                return f"<p class='mut'>{empty}</p>"
            return "<ul class='flist'>" + "".join(
                f"<li>{sev_badge(f['sev'])}<span>{E(T(f['title']))} <small class='mut'>{E(f['ip'])} "
                f"{E(str(f['port']))}{' · ' + NT(E(f['site'])) if f.get('site') else ''}</small></span></li>"
                for f in fs) + "</ul>"
        changes = (f"<section><h2>Zmiany od skanu z {E(meta['compared_to']['date'])}</h2>"
                   f"<div class='cols'><div><h3>Nowe ({len(new_f)})</h3>{mini(new_f, 'Brak nowych problemów.')}</div>"
                   f"<div><h3>Rozwiązane ({len(res_f)})</h3>{mini(res_f, 'Nic nie zostało jeszcze naprawione.')}</div>"
                   f"</div></section>")

    if meta.get("new_subdomains"):
        changes += ("<section><h2>Nowe subdomeny</h2><p class='mut lead'>Pojawiły się od poprzedniego skanu. "
                    "Nie zostały przeskanowane: dopisz je do celów, jeśli mają być sprawdzane.</p><ul class='flist'>"
                    + "".join(f"<li><span>{NT(E(n['name']))} <small class='mut'>{E(', '.join(n['addrs']) or '–')}"
                              f"</small></span></li>" for n in meta["new_subdomains"]) + "</ul></section>")

    vclass = f"v{SEV_RANK[worst]}" if worst else "vok"
    unmasked = ("" if meta.get("redact", True) else
                "<div class='unmasked'><strong>Raport bez maskowania haseł.</strong> "
                "Dowody pokazują hasła, klucze i tokeny jawnym tekstem. Przechowuj ten plik bezpiecznie "
                "i nie wysyłaj go dalej bez potrzeby.</div>")
    chips = "<button class='chip on' data-f='all'>Wszystkie</button>" + "".join(
        f"<button class='chip' data-f='{SEV_RANK[s]}'>{LABEL[s]}</button>" for s in SEV
        if any(g["sev"] == s for g in groups))

    return (f"<!doctype html><html lang='pl'><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>Raport bezpieczeństwa – {NT(E(name))}</title><style>{CSS}</style></head><body><main>"
            f"<header>{brand.mark_svg(accent='var(--acc)', attrs=LOGO_ATTRS)}<div>"
            f"<p class='brand'>NetAudit · raport bezpieczeństwa sieci</p><h1>{NT(E(name))}</h1>"
            f"<p class='mut'>{E('   '.join(sub))}</p></div></header>{unmasked}"
            f"<section class='verdict {vclass}'><div class='vt'><h2>{verdict}</h2><p>{verdict_sub}</p>"
            f"<p class='sum'>{summary}</p></div>"
            f"<div class='dist'><div class='bar'>{bar or '<i class=vok style=flex:1></i>'}</div>"
            f"<div class='legend'>{legend}</div></div></section>"
            f"<div class='tools'><input id='q' type='search' placeholder='Szukaj adresu, nazwy, problemu…'>"
            f"<div class='chips'>{chips}</div><button id='tog' class='chip'>Rozwiń wszystko</button></div>"
            f"<section><h2>Co naprawić w pierwszej kolejności</h2>"
            f"<p class='mut lead'>Problemy zgrupowane według rodzaju, od najpoważniejszych. "
            f"Kliknij, żeby zobaczyć listę hostów i instrukcję naprawy.</p>{''.join(cards)}</section>"
            f"<section><h2>Hosty według ryzyka</h2><div class='hhead mut'><span>Adres</span><span>Nazwa</span>"
            f"<span>System / producent</span><span>Problemy</span><span>Ryzyko</span></div>"
            f"{''.join(host_rows)}</section>{changes}"
            f"{trend_html(meta.get('trend'))}{extra_html}"
            f"<footer class='mut'><p>Wyniki opierają się na wersjach zgłaszanych przez usługi i na odcisku "
            f"systemu operacyjnego. Dystrybucje Linuksa często łatają stare wersje bez zmiany numeru (backport), "
            f"a rozpoznanie systemu jest przybliżone – znaleziska warto potwierdzić przed zgłoszeniem. "
            f"Skan nie loguje się do hostów, więc nie widzi brakujących aktualizacji systemu.</p>"
            f"<p>NetAudit {E(str(meta.get('app_version') or '–'))}"
            f"<span class='powered'>powered by {brand.ti_svg(attrs=TI_ATTRS)}</span></p></footer>"
            f"</main><script>{JS}</script></body></html>")


def _table(head, rows):
    return ("<div class='wrap tw'><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in head) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table></div>")


def _sevcell(n, s):
    return f"<span class='pill v{SEV_RANK[s]}'>{n}</span>" if n else "<span class='mut'>0</span>"


def trend_html(trend):
    """Sekcja z kolejnymi skanami tych samych celów (od najnowszego)."""
    if not trend or len(trend) < 2:
        return ""
    rows = [[E(t["date"]), NT(E(t["name"])), str(t["hosts"])] + [_sevcell(t["counts"][s], s) for s in SEV[:4]]
            + [str(t.get("new", "")), str(t.get("resolved", ""))] for t in trend]
    return ("<section><h2>Trend – kolejne skany tych samych celów</h2>"
            "<p class='mut lead'>Liczba problemów w kolejnych skanach, od najnowszego.</p>"
            + _table(["Data", "Skan", "Hosty", "Krytyczne", "Wysokie", "Średnie", "Niskie", "Nowe", "Rozwiązane"], rows)
            + "</section>")


def build_host_html(e):
    """Raport jednego hosta na podstawie całej historii skanów (e – wpis z indeksu hostów)."""
    host = {"ip": e["ip"], "hostname": ", ".join(e["names"]), "vendor": e.get("vendor"), "mac": e.get("mac"),
            "os": [[e["os"], 0]] if e.get("os") else [],
            "ports": [{"port": int(p["port"].split("/")[0]), "proto": p["port"].split("/")[1], "name": "",
                       "product": p["svc"], "version": "", "extrainfo": ""}
                      for p in e["ports"].values() if p["now"]]}
    ports = sorted(e["ports"].values(), key=lambda x: (x["port"].split("/")[1], int(x["port"].split("/")[0])))
    prow = [[f"<span class='ip'>{E(p['port'])}</span>", E(p["svc"]), E(p["first"]), E(p["last"]),
             "tak" if p["now"] else "<span class='mut'>nie widziany</span>", str(p["times"])] for p in ports]
    vrow = [[E(v["date"]), NT(E(v["name"])), str(len(v["ports"]))] + [_sevcell(v["counts"][s], s) for s in SEV[:4]]
            for v in reversed(e["visits"])]
    extra = ("<section><h2>Historia portów</h2>"
             "<p class='mut lead'>Wszystkie porty widziane na tym hoście we wszystkich skanach. „Nie widziany” "
             "oznacza, że port nie pojawił się w ostatnim skanie – mógł zostać zamknięty albo nie był sprawdzany.</p>"
             + _table(["Port", "Usługa", "Pierwszy raz", "Ostatnio", "W ostatnim skanie", "Skanów"], prow)
             + "</section><section><h2>Historia skanów hosta</h2>"
             + _table(["Data", "Skan", "Otwarte porty", "Krytyczne", "Wysokie", "Średnie", "Niskie"], vrow)
             + "</section>")
    meta = {"name": f"Host {e['ip']}" + (f" – {', '.join(e['names'])}" if e["names"] else ""),
            "date": f"pierwszy raz {e['first']}, ostatnio {e['last']}, skanów: {len(e['visits'])}",
            "targets": [e["ip"]], "app_version": e.get("app_version")}
    return build_html(e["current"], {e["ip"]: host}, meta, extra_html=extra)


def write_host_html(path, e):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(T_html(build_host_html(e)))


def write_html(path, findings, hosts, meta):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(T_html(build_html(findings, hosts, meta)))


CSS = """
:root{--bg:#f6f6f3;--paper:#fff;--ink:#1d2430;--mut:#646b76;--line:#e1e0da;--soft:#f0efea;
--v0:#7b1fa2;--v1:#c62828;--v2:#c97400;--v3:#1d7a93;--v4:#7a7f87;--ok:#2e7d32;--acc:#15803d;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#141619;--paper:#1c1f24;--ink:#e6e7ea;--mut:#9aa0a9;
--line:#2d3138;--soft:#23272d;--v0:#c27bdc;--v1:#ef6b6b;--v2:#eea43d;--v3:#58b6cf;--v4:#8a9099;--ok:#6cc070;--acc:#4ade80;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Ubuntu,Cantarell,sans-serif}
main{max-width:1120px;margin:0 auto;padding:36px 24px 60px}
.mut{color:var(--mut)}.small{font-size:13px}
.ip{font-family:ui-monospace,"DejaVu Sans Mono",Menlo,Consolas,monospace;font-size:13.5px;white-space:nowrap}
.brand{margin:0 0 6px;color:var(--mut);font-size:13px}
header{display:flex;gap:18px;align-items:flex-start}header>div{min-width:0}
.logo{flex:none;width:56px;height:56px;margin-top:3px}
h1{margin:0 0 4px;overflow-wrap:anywhere;font-size:30px;line-height:1.15;letter-spacing:-.01em}
header .mut{margin:0;font-size:14px;white-space:pre-wrap}
h2{font-size:20px;margin:0 0 6px}h3{font-size:15px;margin:0 0 8px}
section{margin-top:40px}
.lead{margin:0 0 16px}
.verdict{margin-top:28px;background:var(--paper);border:1px solid var(--line);border-top:6px solid var(--c);
border-radius:10px;padding:24px 26px;display:grid;grid-template-columns:1.4fr 1fr;gap:28px;align-items:center}
.verdict.v0{--c:var(--v0)}.verdict.v1{--c:var(--v1)}.verdict.v2{--c:var(--v2)}.verdict.v3{--c:var(--v3)}.verdict.vok{--c:var(--ok)}
.verdict h2{font-size:28px;color:var(--c);margin:0 0 2px}
.verdict p{margin:0}.verdict .sum{margin-top:12px;color:var(--mut)}
.unmasked{margin-top:20px;padding:14px 18px;border-radius:10px;border:2px solid var(--v1);background:var(--paper);color:var(--v1)}
.unmasked strong{margin-right:4px}
.bar{display:flex;height:16px;border-radius:8px;overflow:hidden;gap:2px;background:var(--soft)}
.bar i{display:block;min-width:6px}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:12px;font-size:14px}
.legend strong{margin-left:2px}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
.v0.dot,.bar .v0,.sev.v0,.pill.v0,.risk .v0{background:var(--v0)}
.v1.dot,.bar .v1,.sev.v1,.pill.v1,.risk .v1{background:var(--v1)}
.v2.dot,.bar .v2,.sev.v2,.pill.v2,.risk .v2{background:var(--v2)}
.v3.dot,.bar .v3,.sev.v3,.pill.v3,.risk .v3{background:var(--v3)}
.sev.v4{background:var(--v4)}.issue.v4{--c:var(--v4)}
.bar .vok{background:var(--ok)}
.tools{position:sticky;top:0;z-index:5;background:var(--bg);padding:14px 0;margin-top:20px;
display:flex;gap:12px;flex-wrap:wrap;align-items:center;border-bottom:1px solid var(--line)}
#q{flex:1;min-width:220px;padding:9px 12px;border:1px solid var(--line);border-radius:8px;background:var(--paper);color:var(--ink);font:inherit}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{font:inherit;font-size:13.5px;padding:7px 12px;border-radius:999px;border:1px solid var(--line);background:var(--paper);color:var(--ink);cursor:pointer}
.chip.on{background:var(--ink);color:var(--paper);border-color:var(--ink)}
.chip:focus-visible,#q:focus-visible,summary:focus-visible{outline:2px solid var(--v3);outline-offset:2px}
.sev{display:inline-block;color:#fff;font-size:12px;font-weight:650;padding:2px 9px;border-radius:5px;min-width:76px;text-align:center}
.new{display:inline-block;font-size:12px;font-weight:650;color:var(--ok);border:1px solid var(--ok);border-radius:5px;padding:0 6px;margin-left:6px}
details{background:var(--paper);border:1px solid var(--line);border-radius:9px;margin-bottom:8px}
summary{cursor:pointer;list-style:none;padding:13px 16px;display:flex;gap:12px;align-items:center}
summary::-webkit-details-marker{display:none}
summary::before{content:"";width:7px;height:7px;border-right:2px solid var(--mut);border-bottom:2px solid var(--mut);
transform:rotate(-45deg);transition:transform .15s;flex:none;margin-right:2px}
details[open]>summary::before{transform:rotate(45deg)}
.issue{border-left:4px solid var(--c)}
.issue.v0{--c:var(--v0)}.issue.v1{--c:var(--v1)}.issue.v2{--c:var(--v2)}.issue.v3{--c:var(--v3)}
.issue .t{font-weight:600;flex:1}
.cnt{color:var(--mut);font-size:14px;white-space:nowrap}
.body{padding:2px 18px 16px 39px}
.advice{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin:4px 0 14px}
.advice h4{margin:0 0 4px;font-size:13px;color:var(--mut);font-weight:600}
.advice p{margin:0;font-size:14.5px}
code{font-family:ui-monospace,"DejaVu Sans Mono",Menlo,monospace;font-size:12.5px;background:var(--soft);padding:1px 5px;border-radius:4px;word-break:break-word}
.tw{overflow-x:auto}
td.det{font-size:14px;max-width:640px;overflow-wrap:anywhere}
.common{margin:0 0 10px;font-size:14px;background:var(--soft);border-radius:6px;padding:8px 10px}
details.ev{border:0;background:none;margin:6px 0 0}
details.ev>summary{padding:2px 0;font-size:13px;color:var(--v3);display:inline-flex}
details.ev>summary::before{width:5px;height:5px}
.evl{font-size:13px;margin-top:6px}
table.cvet{margin-top:6px;font-size:13px;background:var(--soft);border-radius:6px}
table.cvet td,table.cvet th{padding:5px 8px;border-bottom:1px solid var(--line)}
table.cvet a{color:var(--v3);white-space:nowrap}
table.cvet .pill{display:inline-block;white-space:nowrap}
table.cvet th{white-space:nowrap}
table.cvet td:nth-child(-n+2){width:1%;white-space:nowrap}
.pill.v4{background:var(--v4)}
.cdesc{margin-top:2px}
.kev{display:inline-block;font-size:11.5px;font-weight:650;color:#fff;background:var(--v0);border-radius:4px;padding:0 5px;margin-right:4px}
.epss{display:inline-block;font-size:11.5px;color:var(--mut);margin-right:4px}
.evl a{color:var(--v3);word-break:break-all}
pre{margin:4px 0 0;padding:8px 10px;background:var(--soft);border-radius:6px;font-size:12.5px;white-space:pre-wrap;
word-break:break-word;font-family:ui-monospace,"DejaVu Sans Mono",Menlo,monospace}
pre.cmd{border-left:3px solid var(--v3)}
.wrap{background:var(--paper);border:1px solid var(--line);border-radius:9px;padding:6px 8px}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-weight:600;color:var(--mut);font-size:12.5px;padding:6px 10px;border-bottom:1px solid var(--line)}
td{padding:6px 10px;border-bottom:1px solid var(--soft);vertical-align:top}
tbody tr:last-child td{border-bottom:0}
.hhead,.host summary{display:grid;grid-template-columns:130px 1fr 1.4fr 150px 120px;gap:14px;align-items:center}
.hhead{padding:0 16px 6px 37px;font-size:12.5px}
.host summary::before{position:absolute}
.host summary{position:relative;padding-left:37px}
.host summary::before{left:16px;top:50%;margin-top:-5px}
.hn{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.os{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:14px}
.pills{display:flex;gap:4px}
.pill{color:#fff;font-size:12px;font-weight:650;min-width:24px;text-align:center;border-radius:5px;padding:1px 6px}
.ok{color:var(--ok);font-size:13px}
.risk{height:7px;background:var(--soft);border-radius:4px;overflow:hidden}
.risk i{display:block;height:100%}
.flist{list-style:none;margin:6px 0 12px;padding:0}
.flist li{display:flex;gap:10px;align-items:baseline;padding:4px 0}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:20px}
.cols>div{background:var(--paper);border:1px solid var(--line);border-radius:9px;padding:16px}
.empty{padding:16px;background:var(--paper);border-radius:9px;border:1px solid var(--line)}
footer{margin-top:48px;font-size:13px;border-top:1px solid var(--line);padding-top:14px}
.powered{float:right;font-size:11px;opacity:.6}.powered svg{height:15px;width:auto;margin-left:3px;vertical-align:-4px}
[hidden]{display:none!important}
@media (max-width:760px){.verdict,.advice,.cols{grid-template-columns:1fr}
.hhead{display:none}.host summary{grid-template-columns:1fr auto;}.host .os,.host .risk{display:none}
.body{padding-left:18px}}
@media print{body{background:#fff}.tools{display:none}details{break-inside:avoid}main{padding:0}
.sev,.pill,.bar i,.risk i,.dot{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
@media (prefers-reduced-motion:reduce){summary::before{transition:none}}
"""

JS = """
(function(){
var q=document.getElementById('q'),sev='all';
function apply(){var v=q.value.trim().toLowerCase();
 document.querySelectorAll('details.issue').forEach(function(d){
  var okS=sev==='all'||d.dataset.sev===sev, okQ=!v||d.dataset.q.indexOf(v)>=0;
  d.hidden=!(okS&&okQ);
  var tm=d.dataset.t.indexOf(v)>=0;
  d.querySelectorAll('tbody tr[data-q]').forEach(function(r){r.hidden=!!v&&!tm&&r.dataset.q.indexOf(v)<0;});
 });
 document.querySelectorAll('details.host').forEach(function(d){d.hidden=!!v&&d.dataset.q.indexOf(v)<0;});}
q.addEventListener('input',apply);
document.querySelectorAll('.chips .chip').forEach(function(c){c.addEventListener('click',function(){
 document.querySelectorAll('.chips .chip').forEach(function(x){x.classList.remove('on');});
 c.classList.add('on');sev=c.dataset.f;apply();});});
var tog=document.getElementById('tog'),open=false;
tog.addEventListener('click',function(){open=!open;
 document.querySelectorAll('details.issue,details.host').forEach(function(d){d.open=open;});
 tog.textContent=open?'Zwiń wszystko':'Rozwiń wszystko';});
window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true;});});
})();
"""
