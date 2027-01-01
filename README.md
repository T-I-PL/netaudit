<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/netaudit-logo-dark.svg">
  <img src="docs/assets/netaudit-logo-light.svg" alt="NetAudit" height="96">
</picture>

# NetAudit

A local network and server security scanner built on top of [nmap](https://nmap.org/).
It looks for vulnerable and outdated devices on a LAN and for misconfigurations on servers exposed
to the internet (web apps behind reverse proxies, NAS panels on custom ports, mail servers…).

NetAudit **does not log in to the hosts it scans**: it reports what is visible from the network. The only exception is
the optional default-password check run by nuclei, which is off by default.

*Polska wersja: [README.pl.md](README.pl.md).*

![NetAudit window, Results tab: scan history, findings list with severities and details of the selected finding (sample data)](docs/assets/screenshot-results-en.png)

## Editions

Both editions share the same scan engine, rules and history format, so their results are comparable.

| Edition | What it is | Install |
|---|---|---|
| **Desktop** (Linux, GTK) | Window app with Scan / Domains / Results / Hosts tabs, profiles, history, trend, HTML reports | `bash install.sh` |
| **Server** (CLI + systemd) | Scans from the terminal or on a schedule, reports written to a directory, change summaries, notification hook | `sudo bash install-server.sh` – see [docs/README_SERVER.en.md](docs/README_SERVER.en.md) |

Step by step: [Installation](#installation).

The UI, reports and all texts are available in **Polish and English**.

## What it checks

- Open ports and service versions (nmap), risky services (Telnet, SMBv1, databases reachable from the network, Docker API without TLS, Redis/MongoDB/Elasticsearch without auth…).
- Outdated / end-of-life software, product fingerprinting (~40 rules), CISA KEV.
- CVE matching against a **local** database (NVD JSON 2.0 + CISA KEV + EPSS + endoflife.date) – the scanned network is never sent to third-party services.
- Web exposure: directory listing, exposed config files, backups, dumps, `.git`, secrets in client-side JS/HTML, outdated JS libraries.
- TLS via nmap or [testssl.sh](https://testssl.sh/), optional [nuclei](https://github.com/projectdiscovery/nuclei) for IP addresses. NetAudit skips nuclei for named sites and records the skip in the log.
- Subdomain search: your own list or zone file, common names, AXFR, certificates from earlier scans and crt.sh (off by default, because it sends the domain name outside). Shows whose server a name points to and highlights abandoned names. Scan from the list: long tests only for chosen names, notification about new subdomains.
- Domain mail and DNS (optional module): SPF, DMARC, DKIM (common selectors), zone transfer (AXFR), open resolver and – behind a separate switch – an open relay test that stops before sending any message.
- Severity adjusted to the scan context (`auto`, `internet`, `lan`).

Every finding shows **exactly what was detected** (URL, HTTP status, type, size, a redacted response snippet),
a concrete fix and a "verify yourself" command (curl / openssl / testssl / nmap).

## Requirements

- Linux (Linux Mint / Ubuntu / Debian), Python 3.9+, nmap 7.80+
- Desktop edition: GTK 3 bindings (`python3-gi`, `gir1.2-gtk-3.0`) – the installer adds missing packages
- `python3-dnspython` for the mail/DNS module and the subdomain search – both installers add it
- Optional: testssl.sh, nuclei
- Root (or nmap capabilities) for OS detection and UDP scans

Only scan networks and systems you are authorised to test.

## Installation

1. Download `netaudit-X.Y.Z.zip` from the [latest release](https://github.com/T-I-PL/netaudit/releases/latest)
   (listed under *Assets*; not the *Source code* archives).
2. Open a terminal in the directory with the downloaded file and unpack it. This creates a `netaudit` folder:
   ```
   unzip netaudit-X.Y.Z.zip
   ```
   Replace `X.Y.Z` with the version you downloaded. You can also unpack the file in the file manager.
3. Go into the unpacked folder:
   ```
   cd netaudit
   ```
4. Run the installer from there.

   Desktop edition, without `sudo` (the installer asks for the password itself when it needs it):
   ```
   bash install.sh
   ```
   Server edition:
   ```
   sudo bash install-server.sh
   ```

The desktop app then appears in the system menu as **NetAudit**. For the first steps on a server see
[docs/README_SERVER.en.md](docs/README_SERVER.en.md). The unpacked folder is no longer needed after installation.

**Updating:** download and unpack the new version and run the same installer again. Scan history, profiles and settings are kept.

**Uninstalling:** run `bash install.sh --uninstall` (server: `sudo bash install-server.sh --uninstall`) in the unpacked folder.
Scan history is kept.

## Data locations

`$XDG_DATA_HOME/netaudit` – desktop: `~/.local/share/netaudit`, server: `/var/lib/netaudit`.
Subdirectories: `scans/` (history, JSON), `raw/` (raw nmap logs), `reports/` (server), plus `profiles.json` and `settings.json`.

## Development

The code is currently a flat set of modules (moving to a package is under consideration).

| File | Responsibility |
|---|---|
| `netaudit.py` | Engine / CLI: nmap XML parsing, rules and severities, scan context |
| `netaudit_core.py` | Shared scan engine without GUI: jobs, history, profiles, comparisons |
| `netaudit_gui.py` | GTK desktop app |
| `netaudit_server.py` | Server edition CLI (scan, profiles, history, report, schedule…) |
| `netaudit_cvedb.py` | Local CVE database (SQLite) |
| `netaudit_exposure.py` | Web exposure tests, secret redaction, client-code scan, JS libraries |
| `netaudit_fingerprint.py` | Product fingerprinting, Shodan InternetDB |
| `netaudit_maildns.py` | Domain mail/DNS checks (SPF, DMARC, DKIM, AXFR, open resolver, open relay) via dnspython |
| `netaudit_subdomains.py` | Subdomain search: where names come from, where they point and whose servers they are |
| `netaudit_external.py` | testssl.sh and nuclei integration |
| `netaudit_report.py` | HTML report, fix and verification instructions |
| `netaudit_brand.py` | Logo as inline SVG (HTML report, GUI); files for the READMEs and the app icon are in `docs/assets/` |
| `netaudit_style.py` | Look of the desktop app: colours, GTK CSS, saved column layout |
| `netaudit_i18n.py`, `lang_en.json` | Translations (Polish strings are the keys) |

Run the checks locally:

```
python3 -m pip install pytest ruff
ruff check .
python3 -m pytest
```

CI (GitHub Actions) runs the same on every push and pull request. Changes are listed in
[CHANGELOG.en.md](CHANGELOG.en.md) / [CHANGELOG.md](CHANGELOG.md) (Keep a Changelog).

### Releases

Releases are automatic. To release a version, bump `VERSION` and add a matching `## [x.y.z]` section
to `CHANGELOG.md` (and `CHANGELOG.en.md`) in the same PR. After the merge to `main` the
[Release workflow](.github/workflows/release.yml) checks whether tag `v<VERSION>` exists; if not, it creates the
tag on that commit and a GitHub Release with the changelog section (Polish, English below). If the tag already
exists, it does nothing, so ordinary merges without a version bump are safe. If the changelog section is missing,
the workflow fails without creating anything; add the section and run it again by hand
(Actions → Release → Run workflow).

Each release gets the installation package `netaudit-<VERSION>.zip` attached (it unpacks to a `netaudit/`
folder). What goes into it is listed in one place: `PACKAGE_FILES` in
[.github/scripts/build_package.py](.github/scripts/build_package.py); tests, CI files and tool configuration stay
out. To attach the package to an older release, run the workflow by hand with that release's tag
(e.g. `v0.20.0`); the package is built from the tag.

## Author and license

Author: Bartłomiej Nitka. Copyright © 2026 T&I Bartłomiej Nitka.
The code is released under the [MIT](LICENSE) licence. The NetAudit and T&I names and logos are **not** covered by it:
published modified versions need their own name and logo, see [TRADEMARKS.md](TRADEMARKS.md).

Plans and scope: [ROADMAP.md](ROADMAP.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Reporting vulnerabilities: [SECURITY.md](SECURITY.md).
