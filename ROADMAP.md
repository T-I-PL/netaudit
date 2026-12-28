# Roadmap

*Polska wersja niżej: [Roadmapa](#roadmapa).*

NetAudit shows what can be seen on your network and servers from the outside, and what is worth fixing.
This page describes the direction of the project. It gives no dates, and the order may change.

## What NetAudit is

- **A scanner for administrators** who check their own networks and servers.
- **A local tool.** Results, history and the CVE database stay on your computer or server. Checks that ask external
  services about your addresses or domains have to be switched on separately.
- **A tool for comparisons.** The same profile runs the same tests every time, so you can see what changed since the
  last scan.
- **Specific.** Every finding comes with evidence, a fix and a command to verify it yourself.
- **Bilingual.** The app and the reports are available in Polish and English.

## What NetAudit will not be

- **A break-in tool.** It does not exploit the vulnerabilities it finds and does not crack passwords. The only exception
  is the optional default-password check run by nuclei, which you have to switch on yourself.
- **An authenticated scanner.** It does not ask for accounts on hosts and does not inspect them from the inside.
- **A replacement for a penetration test.** It does not look for flaws in application logic, such as permission bypasses.
- **A scanner that changes its own scope while running.** Such results could not be compared.

## Planned

In this order, each item as a separate release:

1. **SSH and RDP configuration.** Password login, weak algorithms, missing NLA, and VNC or Telnet without a password.
2. **Accepted risk.** A finding you deliberately leave as it is can be marked, so it does not come back in comparisons.
3. **Executive summary.** A short part of the report without technical details.
4. **More accurate detection of JavaScript libraries** with known vulnerabilities.

## Under consideration

Ideas with no decision yet on whether or when they will happen:

- a Windows version,
- a host map in the app,
- faster scans of large networks,
- restructuring the code into a Python package.

## Want to help?

Report bugs and ideas in [issues](https://github.com/T-I-PL/netaudit/issues). The rules for code are in
[CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities in NetAudit itself privately, see [SECURITY.md](SECURITY.md).

Ideas from outside this list are welcome too. A change that contradicts "What NetAudit will not be" is unlikely to be
accepted, even if the code is good.

---

# Roadmapa

NetAudit pokazuje, co w Twojej sieci i na Twoich serwerach widać z zewnątrz i co warto poprawić.
Ta strona opisuje kierunek projektu. Nie zawiera terminów, a kolejność może się zmienić.

## Czym NetAudit jest

- **Skanerem dla administratorów**, którzy sprawdzają własną sieć i własne serwery.
- **Narzędziem lokalnym.** Wyniki, historia i baza CVE są na Twoim komputerze lub serwerze. Sprawdzenia, które pytają
  zewnętrzne serwisy o Twoje adresy lub domeny, włączasz osobno.
- **Narzędziem do porównań.** Ten sam profil robi za każdym razem te same testy, więc widać, co się zmieniło od
  ostatniego skanu.
- **Konkretnym.** Każde znalezisko ma dowód, sposób naprawy i polecenie, którym sprawdzisz je samodzielnie.
- **Dwujęzycznym.** Aplikacja i raporty są po polsku i po angielsku.

## Czym NetAudit nie będzie

- **Narzędziem do włamań.** Nie wykorzystuje znalezionych luk i nie łamie haseł. Jedyny wyjątek to opcjonalna próba
  domyślnych haseł przez nuclei, którą trzeba samemu włączyć.
- **Skanerem z logowaniem.** Nie prosi o konta do hostów i nie sprawdza ich od środka.
- **Zamiennikiem testu penetracyjnego.** Nie szuka błędów w logice aplikacji, na przykład obejścia uprawnień.
- **Skanerem, który sam zmienia zakres testów w trakcie.** Takich wyników nie dałoby się porównać.

## Planowane

W tej kolejności, każda pozycja jako osobne wydanie:

1. **Konfiguracja SSH i RDP.** Logowanie hasłem, słabe algorytmy, brak NLA, a także VNC i Telnet bez hasła.
2. **Zaakceptowane ryzyko.** Znalezisko, które świadomie zostawiasz, można oznaczyć, żeby nie wracało w porównaniach.
3. **Podsumowanie dla kierownictwa.** Krótka część raportu bez technicznych szczegółów.
4. **Dokładniejsze wykrywanie bibliotek JavaScript** ze znanymi lukami.

## Rozważane

Pomysły bez decyzji, czy i kiedy powstaną:

- wersja na Windows,
- mapa hostów w aplikacji,
- szybsze skanowanie dużych sieci,
- uporządkowanie kodu w pakiet Pythona.

## Chcesz pomóc?

Błędy i pomysły zgłaszaj w [issues](https://github.com/T-I-PL/netaudit/issues). Zasady dla kodu opisuje
[CONTRIBUTING.md](CONTRIBUTING.md). Luki w samym NetAudit zgłaszaj prywatnie, zgodnie z [SECURITY.md](SECURITY.md).

Pomysł spoza tej listy też można zgłosić. Zmiana sprzeczna z sekcją „Czym NetAudit nie będzie” raczej nie zostanie
przyjęta, nawet jeśli kod jest dobry.
