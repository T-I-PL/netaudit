# Security policy

*Polska wersja niżej: [Zgłaszanie luk](#zgłaszanie-luk).*

Fixes go into the [latest release](https://github.com/T-I-PL/netaudit/releases/latest); older versions are not patched.

**Do not report vulnerabilities in public issues or pull requests.** Use the private form:
[Report a vulnerability](https://github.com/T-I-PL/netaudit/security/advisories/new) (Security → Advisories).
Only the maintainers see the report.

Please include:

- the NetAudit version and edition (desktop or server),
- steps to reproduce and what an attacker gains,
- logs or report fragments with real addresses, domains and passwords removed.

A vulnerability is, for example, code execution or HTML injection caused by a response from a scanned host, secrets
left unredacted in a report although redaction is on, or privilege escalation through the installer or the service.
False positives and missed detections are ordinary bugs: open an
[issue](https://github.com/T-I-PL/netaudit/issues).

Test only on systems you are authorised to test.

---

# Zgłaszanie luk

Poprawki trafiają do [najnowszego wydania](https://github.com/T-I-PL/netaudit/releases/latest); starsze wersje nie są
łatane.

**Nie zgłaszaj luk w publicznych issues ani pull requestach.** Użyj prywatnego formularza:
[Report a vulnerability](https://github.com/T-I-PL/netaudit/security/advisories/new) (Security → Advisories).
Zgłoszenie widzą tylko opiekunowie projektu.

Podaj:

- wersję i edycję NetAudit (desktop lub serwerowa),
- kroki do odtworzenia i co zyskuje atakujący,
- logi lub fragmenty raportu bez prawdziwych adresów, domen i haseł.

Luka to na przykład wykonanie kodu lub wstrzyknięcie HTML przez odpowiedź skanowanego hosta, niezamaskowane hasła
w raporcie mimo włączonego maskowania albo podniesienie uprawnień przez instalator lub usługę.
Fałszywe alarmy i pominięte wykrycia to zwykłe błędy: zgłoś je w
[issues](https://github.com/T-I-PL/netaudit/issues).

Testuj tylko na systemach, do których masz uprawnienia.
