# NetAudit – version history

The installed version is shown in the application title bar, in the “About” window, in the log and report footer,
and with: `python3 ~/.local/share/netaudit/app/netaudit.py --version`.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versioning:
[Semantic Versioning](https://semver.org/). Polish version: [CHANGELOG.md](CHANGELOG.md).

## [Unreleased]

### Security

- The scanner loads only scripts that share the scanned page's scheme, host and port. Local files, other hosts and malformed links are skipped.
- The built-in page tests follow redirects only within the same scheme, host and port, up to five times. To check a page at another address, add that address to the targets.
- The “Verify yourself” commands in the report treat the address as plain text. A malicious file name on a scanned server can no longer run its own command on the computer of the person who pastes it. This also covers scans saved earlier, but HTML files created before need to be generated again.
- Password masking in the report no longer stops at a comma, semicolon, space or escaped quote. Passwords that span several lines or are joined from parts may still be partly visible. Saved scans do not change; run them again.

### Added

- The report and the scan log show when a page redirects to an address the scan did not cover. If it is your site, the program suggests what to add to the targets or ports.

### Fixed

- The English version no longer translates Polish words inside host names, such as `nowe.example.com`.
- The scanner also checks page scripts whose address contains spaces, non-ASCII characters or `&amp;`, and scripts on minified pages with no space between attributes.

## [0.27.1] - 2026-12-24

**Clearer name of the new subdomains option.**

### Changed

- The “Watch subdomains” option in the scan settings is now called “Notify about new subdomains”. It works the same and saved profiles do not change. The tooltip explains that new names are not scanned or added to the “Domains” tab.

## [0.27.0] - 2026-12-24

**Scanning subdomains from the list.**

### Added

- “Full tests” column on the “Domains” tab: testssl and nuclei, the longest tests, run only for the names you choose. The others get the basic TLS test. The “Full tests only for” field in the scan form does the same.
- Estimated scan time below the list of subdomains.
- “Watch subdomains” in the scan settings: with every scan the program checks the list of subdomains and reports new ones in the notification, results and report. It does not scan new names, so later results stay comparable. crt.sh is off by default.
- “DNS: abandoned subdomain” finding when a CNAME record points to a name that does not exist in DNS.
- Server edition: `scan --full-tests`, `--subdomains` and `--subdomains-ct` options, `subdomains --save-profile` (saves the names as a profile) and the `NETAUDIT_NEW_SUBDOMAINS` variable for notifications.

### Changed

- “Targets” accepts up to 256 entries (previously 64).
- “Move to scan” turns on testssl and nuclei only when you select full tests, and turns on watching the subdomains of that domain.

## [0.26.0] - 2026-12-24

**New application look and adjustable columns.**

### Added

- Columns in all tables can be narrowed, widened and moved: drag the edge of a header to change the width, or the header itself to change the order. The program remembers the layout of each table.
- Clicking “powered by T&I” at the bottom of the window opens https://tandi.pl/.

### Changed

- The desktop app has a dark look with thin borders, the same regardless of the system theme. The layout of tabs, fields and buttons has not changed. HTML reports look as before.
- Addresses, ports, logs and headings use a fixed-width font: JetBrains Mono or, if it is not installed, the system default.
- Critical and high severities are marked with a filled field, medium and low with coloured text.
- Long text in the “Details” column is shortened to one line, so more findings fit on the screen. The full text is in the tooltip and in the panel below the table.

### Fixed

- Two stray characters appeared next to the host name in the finding details.
- The split between the list of findings and the details panel follows the window height. Previously the list always started at its smallest height.

## [0.25.0] - 2026-12-23

**Subdomain search.**

### Added

- “Domains” tab: a list of subdomains with the IP address, whose server it is and where the name comes from. The search does not scan anything. A button moves the selected names to “Targets”.
- Sources of names: your own list or zone file (BIND), common names looked up in DNS, zone transfer (AXFR), certificates from earlier scans, and crt.sh certificate logs. A crt.sh query sends the domain name outside, so it is off by default.
- “My addresses” field: only names that point to your addresses are selected automatically. Before moving names on other companies' servers, the program asks for confirmation.
- A right click on the list copies IP addresses and names, or adds the address to “My addresses”. Ctrl+C copies the IP addresses of the highlighted rows.
- The list points out abandoned names, i.e. a CNAME to a name that no longer exists, and names that were not there in the previous search.
- Server edition: the `netaudit-server subdomains DOMAIN` command.

### Changed

- The HTML report file name ends with the report language, e.g. `Public_servers_2026-12-15_0300_en.html` or `…_pl.html`. This applies to the scan and host reports in the app, the server edition and the default name in `netaudit.py`. If your own script looks for the report by name, adjust it; the `NETAUDIT_REPORT` variable points to the right file.

## [0.24.1] - 2026-12-23

**Several names on one IP address.**

### Fixed

- When “Targets” contained two names pointing to the same IP address, the web page tests, testssl and nuclei checked only one of them and the report did not say so. Now every name is checked separately: the web page, exposed files, the certificate and the TLS settings.
- The ports of a shared address are scanned once instead of once per name. Open ports and findings about services are no longer repeated in the report.

### Changed

- The report, the host list and the history show all names checked on an address, and a finding about a particular site carries its name.
- At most two sites are checked at once on one IP address, to avoid overloading the server or triggering a block for too many requests.
- The first scan of such targets after the update may show differences from the previous one, because it covers sites that were skipped before. Scans with one name per address compare as before.

## [0.24.0] - 2026-12-22

**Licence in the “About” window.**

### Added

- The “About” window shows the copyright holder and the licence (MIT), with a link to the project repository. The “Licence” button opens the full licence text with a note that the NetAudit and T&I names and logos are not covered by it.
- `install.sh` also copies the `LICENSE` and `TRADEMARKS.md` files to the application folder.

## [0.23.1] - 2026-12-22

**Rules for using the names and logos.** The program works as before.

### Added

- `TRADEMARKS.md`: the code stays under the MIT licence, but the NetAudit and T&I names and logos are not covered by it. The file says what is allowed without asking and what to change before publishing your own version. It is also in the installation package.
- `SECURITY.md` (private vulnerability reporting) and `CONTRIBUTING.md` (how to report bugs and submit changes).

## [0.23.0] - 2026-12-22

**NetAudit logo in the app, the HTML report and the README.**

### Added

- Logo in the app: window and menu shortcut icon, the start screen of the “Scan” tab and the “About” window. Colours follow the light or dark theme.
- Logo in the header of the HTML report (including the host report). It is embedded in the file, so the report still works offline with no external resources.
- A discreet “powered by T&I” line in the report footer and at the bottom of the app window.
- Logo in the README, with light and dark theme versions.

## [0.22.1] - 2026-12-18

**Readable version history in the “About” window.**

### Fixed

- The “About” window showed the version history as raw Markdown (`#`, `**`, links in brackets, the file intro describing the format). Versions are now headings, sections (“Added”, “Fixed”…) subheadings, and changes a bulleted list with bold text and commands in a monospace font. The file intro and an empty “Unreleased” section are skipped. No new dependencies.

## [0.22.0] - 2026-12-18

**New module: domain mail and DNS – SPF, DMARC, DKIM, zone transfer, open resolver and an open relay test.**

### Added

- “Domain mail and DNS” module (off by default). In the app: a “Domain mail and DNS” section in the scan form (domains field, additional DKIM selectors, a separate open relay switch). In the server edition: `scan --mail example.com`, `--mail-relay`, `--dkim-selector`, and `"mail"`, `"mail_domains"`, `"mail_relay"`, `"dkim_selectors"` in a profile. The “Targets” field can be left empty – then only the domain is checked, without a port scan.
- SPF: missing record, multiple records, `+all`, `?all` or no `all`, more than 10 DNS lookups (nested `include`s counted).
- DMARC: missing record, multiple records, invalid record, `p=none`, `pct` below 100, `sp=none`; a subdomain without its own record is judged by the parent domain's record.
- DKIM: about 30 common selectors are tried (Microsoft 365, Google, Proton, Fastmail, Mailjet…) plus selectors from the settings; weak RSA keys (below 1024 bits – high, 1024 – low). No key under common selectors is only information, because only the sender knows the real selector.
- Zone transfer (AXFR) from every name server of the domain and an open resolver test (also for scanned hosts with port 53 open). An open resolver is reported only for addresses exposed to the internet – a resolver inside the LAN is normal.
- Open relay test (separate switch, off by default): one SMTP conversation with every MX server – `MAIL FROM` / `RCPT TO` to an address in the reserved example.com domain, then `RSET` and `QUIT`. `DATA` is never sent, so no message goes out. An open relay on the internet is critical, inside the LAN medium.
- Every finding has evidence (the DNS query and the server's answer or the SMTP transcript), “why it matters / how to fix” and a “verify yourself” command (`dig`, `swaks`). A summary of the domain's mail records (INFO) makes later scans easy to compare.
- DNS queries through the dnspython library – a new dependency `python3-dnspython`, added automatically by `install.sh` and `install-server.sh`. Without it the rest of the program works as before and the mail/DNS module shows the install command. Queries go to the system DNS server or the server set in the “Names” field. When the DNS server does not confirm the domain (no SOA), the domain is skipped instead of reporting false “no SPF/DMARC”.

### Fixed

- The “Mask passwords and keys in evidence” setting is now saved in profiles (it used to fall back to the default after loading a profile).

## [0.21.0] - 2026-12-18

**Findings with CVE numbers now show what each vulnerability is about.**

### Added

- CVE list for findings (Shodan, known vulnerabilities of a detected service version, WordPress and plugins, JS libraries): an expandable “CVE list – what they affect” table in the HTML report and a section in the app's details panel. For each CVE: the number linked to its NVD page, CVSS score, affected product, a short description (from NVD), CISA KEV / ransomware flags and EPSS. Actively exploited vulnerabilities come first, then highest CVSS.
- Descriptions and products come from the local CVE database – no new internet requests. Without the database the list shows the numbers with NVD links.

## [0.20.0] - 2026-12-18

**Configurable password masking in evidence, and tighter masking.**

### Added

- Password masking in evidence can be turned off, e.g. to see which password actually leaked. In the app: the “Mask passwords and keys in evidence” checkbox (on by default); in the server edition: `scan --no-redact` or `"redact": false` in a profile. A report without masking carries a clear red warning, and the log and server summary point it out.
- Git repository: README (EN and PL), MIT licence, `.gitignore` (scan data, reports, zips, venv), this file in Keep a Changelog format.
- First automated tests (`tests/`, pytest): secret masking in evidence, secret detection in page code, JS library detection, severities depending on the scan context (internet / auto / internal network).
- CI on GitHub Actions: ruff + pytest on every push and pull request.

### Changed

- Server edition docs moved to `docs/` (`docs/README_SERVER.md`, `docs/README_SERVER.en.md`); `install-server.sh` copies them from there.
- Removed unused imports and variables (no behaviour change).

### Fixed

- Password masking in evidence now covers indexed PHP array assignments, e.g. `$db['default']['password'] = '…'`, `$_ENV['DB_PASSWORD'] = '…'` or `$config['db_pass'] => '…'`. Previously such passwords appeared in the report in plain text.
- A quoted password containing spaces (e.g. `'password' => 'my secret pass'`) is now masked in full; previously only the part before the first space was hidden. Quoted values, e.g. a whole `connectionString="…"`, are now masked from quote to quote.

## [0.19.0] - 2026-12-17

**Outdated JavaScript libraries with vulnerabilities.**

### Added

- During the page-code scan (part of the "directory listing and exposed files" test) NetAudit now recognises JS library versions – from the file name and typical banners: jQuery, jQuery UI, Bootstrap, AngularJS, Vue.js, Lodash, Moment.js, Handlebars, DOMPurify, Axios, Underscore.
- The detected version is matched against the local CVE database (like service and plugin versions). The finding "Outdated JS library with vulnerabilities" lists the CVEs, the maximum CVSS, EPSS and the CISA KEV marker; severity is computed as for services (KEV → critical).
- Libraries loaded from a CDN are checked too – the version is taken from the file URL, the file itself is not fetched from a foreign host.
- Only libraries with real CVEs matching the version are reported – without a CVE database nothing is added.
- Fix instructions: update the branch, bump the dependency/replace the file, for WordPress themes update the theme.

## [0.18.0]

**Severity context: internet vs internal network.**

### Added

- New profile field **Context** (and a `--context` command-line option):
  - **Automatic** (default, as before): public addresses judged as on the internet, private ones more leniently;
  - **As on the internet**: all hosts treated as externally exposed (higher weights);
  - **Internal network**: weights of findings that depend on mere reachability (databases "reachable from the network", RDP, FTP/Telnet, VNC, memcached, IPMI, SNMP with the default community, admin panels and status pages) lowered by one step, with a note "internal network – depends on your threat model".
- Unchanged in every context are things dangerous regardless of location: services without authentication (Redis, MongoDB, Elasticsearch), Docker API without TLS, SMBv1, known CVEs, exposed files, copies, dumps and secrets in the page's code.
- The context is shown in the results view and in the HTML report header.

### Changed

- The raised-severity note changed from "public address" to "exposed to the internet – severity raised".

## [0.17.1]

### Fixed

- Fix: after a scan finished, the results view and the report export stayed on the **previously opened (old) scan**. As a result the report was saved with the old date and time in its name, showed the old app version in the footer and did not contain the new findings, even though the new scan was saved correctly in history. Now the finished scan's result is shown right away.

## [0.17.0]

**Detecting secrets in the page's code (lessons from the Contract Hub pentest).**

### Added

- New finding: **an API key / access token hardcoded in the code sent to the browser** (the page's HTML and JS files). The scanner fetches the JS files the page uses and looks for API keys, tokens and passwords – including a key passed in the request URL (e.g. `?action=load&key=…`, as in the pentest). It recognises AWS/Google/Stripe keys, Slack/GitHub/JWT tokens and private keys (the latter as critical). The evidence shows a masked fragment without revealing the secret. A filter drops placeholders (`your_api_key` etc.).
- New INFO finding: **backend endpoints visible in the page's code** (e.g. with an `action=` parameter) – only listed for manual checking. The scanner does **not** query them, so nothing is changed.
- Fix instructions for the new findings: move the secret to the server, replace and revoke the exposed key, check endpoint authorization by hand.

### Changed

- Databases exposed to the internet (MySQL, PostgreSQL, MS SQL, Oracle, Mongo, Redis, memcached) on a public address are raised to critical severity (already so for most – now consistent, including the command-line mode).

## [0.16.1]

### Changed

- Reports are saved as `scan-name_YYYY-MM-DD_HHMM` (targets when the scan has no name), e.g. `Public_servers_2026-12-15_0300.html`, instead of `netaudit_…`. Applies to the app (scan report, JSON export, host report: `host-name_date_time`) and the server edition.

## [0.16.0]

**Server edition – scans from the terminal and on a schedule.**

### Added

- New `netaudit-server` command (installer `install-server.sh` for Debian/Ubuntu, no graphical interface):
  - scan by profile or by given targets;
  - HTML report (PL, EN or both) and a `changes.txt` file in the reports directory, with a `latest` link;
  - scan history, report regeneration, CVE database update, `status`.
- Scheduling via systemd: `schedule set PROFILE daily|weekly|monthly|"OnCalendar expression"`. A scan missed while the server was off runs after boot. A separate timer updates the CVE database daily.
- Summary of changes since the previous scan of the same targets:
  - new and resolved findings;
  - newly opened and closed ports;
  - changed service versions;
  - new and disappeared hosts.
- Notifications: a `hook` command run after a scan when something changed (e.g. mail, ntfy), with `NETAUDIT_*` variables.
- One scan at a time (lock). Options: `--fail-on SEVERITY` (exit code 2 on new important findings), `--keep N` (how many scans to keep).
- Profiles and scan files use the same format as the app: `profile-import` reads the app's `profiles.json`, and scans from the server can be copied into the app's history.
- The scan log shows the duration of each stage (nmap, product recognition, files, extra tests).
- Docs: `README_SERVER.en.md`.

### Changed

- The scan engine was moved out of the desktop app into `netaudit_core.py` – both editions scan identically.

## [0.15.0]

**Severities matched to real risk** (feedback from a real scan of osTicket behind HAProxy).

### Added

- Instructions for the “root sent in the chain” case: how to spot a root in `openssl -showcerts`, how many certificates the file should hold (2), the PEM order for HAProxy.

### Changed

- TLS – certificate chain: three situations are now told apart instead of one “critical”:
  - chain rejected only by some trust stores while browsers (Mozilla/Microsoft) accept it – e.g. the server also sends root certificates → **Low/Medium**, with a list of who rejects, who accepts and why;
  - missing intermediate certificate → **High**;
  - certificate untrusted everywhere (self-signed, expired) → **High/Critical**.
- TLS – overall grade: shows the reason from testssl (e.g. “capped to T: Issues with chain of trust…”) and is never rated higher than the most serious TLS finding on that port (it is derived, not a separate problem).
- TLS – BREACH: severity Low (requires sniffing the victim's traffic and thousands of requests).
- web.config: severity depends on content. IIS rules only (e.g. the file shipped with osTicket) → **Low** “no passwords”, with the list of sections; connection string with a password / keys in appSettings → **High**; machineKey → **Critical**. Fix: a `FilesMatch` block instead of deleting (the file returns on updates).
- Login pages: `/login.php`, `/account.php` etc. (client portal) are now **Info** “user login page”, not an “administration panel”. Real panels (/scp, phpMyAdmin, /admin…) are unchanged.
- Evidence masking now also covers `validationKey`/`decryptionKey`.

### Fixed

- testssl with several certificates on one port (`<hostCert#N>`) is parsed correctly.

## [0.14.0]

**Specific findings and specific fix instructions.**

### Added

- Evidence for every web finding: URL, HTTP status, response type and size, and a content snippet – with passwords, keys and hashes masked (also in XML and JSON).
- “Verify yourself”: ready-made commands (curl, openssl, testssl, nmap) to confirm each finding on your own.
- Results window: a details pane under the findings list (Findings, Resolved, host page) – what exactly was detected, evidence, why it matters, how to fix, commands to verify.
- Specific TLS instructions: untrusted chain (missing intermediate – Apache fullchain, PEM order in HAProxy), overall grade (what T and M mean), BREACH, name mismatch, expiring certificate; and for ports seen by Shodan.
- File findings state the address they were checked at (`[checked at: …]`).

### Changed

- The report always shows the “What exactly was found” column – also when an issue affects a single host (previously details were hidden then and only the title remained).

## [0.13.1] - 2026-12-02

### Added

- Every web finding states the address it was checked at.
- New notice when a scan by IP address hits a certificate issued for domain names (reverse proxy / vhosts) – web
  results then cover only the default site. For scans by name, the results header notes that ports belong to the
  whole IP address.

### Fixed

- Fewer false alarms behind a reverse proxy (HAProxy) and with applications answering any path: file tests no
  longer follow redirects (a redirect to a login page is not a file), reject HTML/CSS/JS pages, and every candidate
  is compared with the response to a non-existent file with the same extension. Stricter patterns for .htaccess,
  .htpasswd, web.config and files with credentials.

## [0.13.0] - 2026-12-02

### Added

- Full file inventory when listing is enabled: if a directory (including the root) shows a file list, the scanner
  walks it recursively (up to 150 directories, 6 levels), collects every visible file and groups them: keys and
  certificates, database dumps, configuration files, archives and backups, documents and spreadsheets, logs, code.
  For each group it verifies that the files can actually be downloaded. The full file list is in the scan log.
- PHP code served as text found this way is reported under “Server does not execute PHP”.

## [0.12.1] - 2026-12-02

### Added

- Generic detection of files exposed by server misconfiguration, regardless of the recognised application:
  configuration file copies (.bak, ~, .old, .save – served as text with passwords), hidden files (.htaccess,
  .htpasswd, .git, .svn/.hg), files with credentials (config.json/yml, appsettings.json, web.config, editor
  sftp.json, docker-compose.yml), database dumps (.sql), site backup archives (.zip/.tar.gz), logs.
- Check whether the server executes PHP at all (scripts linked from the page) and whether copies sit next to them.

### Changed

- The test now sends about 100–130 requests per page; every finding is confirmed by file content.

## [0.12.0] - 2026-12-02

### Added

- New test “Check directory listing and exposed files” (on by default, about 25–35 requests per page, safe on a
  LAN too): detects directory listing (“Index of /”) – static directories, application directories and data
  directories (include, uploads, backup…) rated separately – and reachable .env, .git, phpinfo, server-status files.
- Application-specific tests: osTicket (whether include/ost-config.php is blocked – if not, .htaccess is ignored
  because of AllowOverride None; leftover setup/ directory; /scp panel and /api reachable from the internet),
  WordPress, Nextcloud/ownCloud, phpMyAdmin. New osTicket recognition rule.
- Findings are confirmed by response content; servers returning 200 for everything cause no false alarms.

## [0.11.1] - 2026-11-03

### Added

- Warning before starting when web tests (HTTP, WordPress, testssl.sh, nuclei) are enabled for a subnet or
  address range – on a LAN they hit printers, cameras and device panels and can take hours.
  Options: “Scan without web tests”, “Continue with web tests” or “Cancel”.

## [0.11.0] - 2026-11-03

### Added

- Three tabs: “Scanning”, “Results”, “Hosts”. Scans run in the background – meanwhile you can browse history
  and hosts; progress is shown in the title bar, and a “Show results” button appears when the scan finishes.
- Scan profiles: saved parameters with a name and category, favourites at the top, date of the last run.
  Any scan from the history can be repeated with one click, loaded into the form or saved as a profile.
- History with search and a category filter; new “Trend” sub-tab (successive scans of the same targets),
  trend also in the scan HTML report.
- “Hosts” tab: every host from all scans – current issues, port history (first / last seen), scan history
  and a separate host HTML report.
- Time limit for a single nmap script (default 10 min) and a hint when a scan “sits” at 99% in the NSE phase.

### Changed

- Names entered by the user (scans, profiles, categories, hosts) are not translated in the English version.

## [0.10.0] - 2026-11-03

### Added

- English language version: user interface, HTML reports, finding descriptions and fix instructions, messages,
  command-line version (`--lang en`) and installer. PL/EN switch in the title bar (default: system language).

### Changed

- Findings are stored internally in Polish as stable keys – after switching language, older scans from the
  history are also shown in the new language and scan-to-scan comparisons keep working.

## [0.9.4] - 2026-11-03

### Added

- “Extra” field: ports checked in addition to the top 100/1000 set (e.g. a DSM panel on a custom port).
  The port set is computed exactly as nmap does.

### Fixed

- Ports in the “open|filtered” state (typical for UDP behind a firewall – no response) are no longer shown as open.
- Fixed form layout (no empty gaps).

## [0.9.3] - 2026-11-03

### Changed

- Clearer summary for reports without issues; “Info” filter in the report.

### Fixed

- Fixed saving the HTML report when a scan contains only informational (INFO) findings.

## [0.9.2] - 2026-11-03

### Fixed

- Fixed missing progress during scans: nmap prints progress only to a terminal, so it now runs in a
  pseudo-terminal. The bar shows percentage and estimated time left; the log updates live.

## [0.9.1] - 2026-11-03

### Added

- On the progress screen: “Copy log to clipboard” and “Open the log folder”.

### Fixed

- The log is saved to disk also when a scan fails or finds nothing (path shown in the message).

## [0.9.0] - 2026-11-03

### Added

- Versioning: version number in the app, log, report, scan data and installer; this file.

### Changed

- Clear messages when a scan finds no hosts or open ports.

### Fixed

- “Hosts” field: automatically skips ping (-Pn) for single addresses, domain names and public addresses –
  fixes “no hosts” when scanning from the internet with ping blocked by a firewall.

## [0.8.0]

### Added

- Product recognition diagnostics in the log (what the scanner saw at each address).
- Synology DSM recognition via the public API (`/webapi/query.cgi`) and relative paths.
- “Scan log” tab in results; the log is saved with the scan.

## [0.7.0]

### Added

- Product recognition like an attacker (~40 rules: NAS devices, VPN gateways, Exchange, ESXi, panels, web apps).
- CISA KEV vulnerabilities for a recognised product, even without knowing its version.
- CVE matching for device firmware; end-of-support dates (endoflife.date + built-in).
- Optional Shodan InternetDB view. New CVE database format (requires a full update).

## [0.6.0]

### Added

- “Web and internet-facing servers” section: TLS (nmap / testssl.sh), HTTP, WordPress, nuclei.
- Higher severities for public addresses, IPv6 scanning.

## [0.5.0]

### Added

- Choice of CVE source: local database (offline) or vulners.com (online).

## [0.4.0]

### Added

- Offline local CVE database (NVD + CISA KEV + EPSS), DNS options.

## [0.3.0]

### Added

- Clear HTML report: issues grouped by type, fix instructions, hosts by risk.

## [0.2.0]

### Added

- GTK desktop application for Linux Mint, scan history, comparison with the previous scan.

## [0.1.0]

### Added

- nmap-based command-line scanner.
