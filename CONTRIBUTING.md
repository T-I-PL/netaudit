# Contributing

*Polska wersja niżej: [Współpraca przy projekcie](#współpraca-przy-projekcie).*

**Bugs and ideas:** open an [issue](https://github.com/T-I-PL/netaudit/issues). For bugs give the NetAudit version,
the system and the steps to reproduce. Remove real addresses, domains and passwords from logs and reports.
Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

**Pull requests:**

1. For larger changes open an issue first, so the direction can be agreed before you write the code.
2. Fork the repository, create a branch from `main` and keep one topic per pull request.
3. Run the checks: `ruff check .` and `python3 -m pytest` (setup: [README](README.md#development)).
   Add a test for a fix or a new rule.
4. Texts in the code are in Polish; add the English translation to `lang_en.json`.
5. Describe user-visible changes under `## [Unreleased]` in `CHANGELOG.md` and `CHANGELOG.en.md`.
   Do not change `VERSION`: the maintainer does that when releasing.
6. Use only made-up data in tests and examples: `example.com`, `192.0.2.0/24`.

In pull requests from outside the project, CI starts after the maintainer approves it. Changes reach `main` only
through a pull request with passing CI and are squash-merged.

By submitting a change you confirm that you have the right to do so and agree to release it under the
[MIT licence](LICENSE). The names and logos have separate rules: [TRADEMARKS.md](TRADEMARKS.md).

---

# Współpraca przy projekcie

**Błędy i pomysły:** otwórz [issue](https://github.com/T-I-PL/netaudit/issues). Przy błędach podaj wersję NetAudit,
system i kroki do odtworzenia. Usuń z logów i raportów prawdziwe adresy, domeny i hasła.
Luki zgłaszaj prywatnie, zob. [SECURITY.md](SECURITY.md).

**Pull requesty:**

1. Przy większych zmianach najpierw otwórz issue, żeby ustalić kierunek przed pisaniem kodu.
2. Zrób fork, utwórz gałąź z `main` i trzymaj się jednego tematu w jednym pull requeście.
3. Uruchom testy: `ruff check .` i `python3 -m pytest` (przygotowanie: [README](README.pl.md)).
   Do poprawki lub nowej reguły dodaj test.
4. Teksty w kodzie są po polsku; angielskie tłumaczenie dodaj do `lang_en.json`.
5. Zmiany widoczne dla użytkownika opisz w sekcji `## [Unreleased]` w `CHANGELOG.md` i `CHANGELOG.en.md`.
   Nie zmieniaj `VERSION`: robi to opiekun projektu przy wydaniu.
6. W testach i przykładach używaj tylko zmyślonych danych: `example.com`, `192.0.2.0/24`.

W pull requestach spoza projektu CI rusza po zatwierdzeniu przez opiekuna. Zmiany trafiają do `main` tylko przez
pull request z zielonym CI i są scalane jako jeden commit (squash).

Wysyłając zmianę, potwierdzasz, że masz do niej prawo, i zgadzasz się udostępnić ją na [licencji MIT](LICENSE).
Nazwy i logo mają osobne zasady: [TRADEMARKS.md](TRADEMARKS.md).
