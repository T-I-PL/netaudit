# NetAudit – server edition

Scans from the terminal and on a schedule (systemd), with no graphical interface. HTML reports and a summary of changes are written to a directory.

The engine, rules and history format are **the same as in the desktop app**. Results from both editions are comparable, and profiles and scan files can be moved between them.

## Installation (Debian / Ubuntu)

```
unzip netaudit-X.Y.Z.zip && cd netaudit
sudo bash install-server.sh
```

The installer:
- installs `nmap` (and optionally `testssl.sh`);
- copies the program to `/opt/netaudit` and adds the `netaudit-server` command;
- creates the configuration `/etc/netaudit/server.json` and the data directory `/var/lib/netaudit`;
- adds systemd units and (if you want) a daily CVE database update.

Upgrade: unpack the new version and run the installer again. Configuration, profiles and history are kept.
Removal: `sudo bash install-server.sh --uninstall` (data stays in `/var/lib/netaudit`).

Scans need root (UDP for SNMP/IPMI and OS detection), so run the commands with `sudo`.

## Getting started

1. **Profiles from the app.** Copy `~/.local/share/netaudit/profiles.json` from the computer running the app and import it:
   ```
   sudo netaudit-server profile-import profiles.json
   sudo netaudit-server profiles
   ```
2. **CVE database** (if it was not downloaded during installation): `sudo netaudit-server update-db`
3. **Test scan:** `sudo netaudit-server scan --profile "Public servers"`
4. **Schedule:** `sudo netaudit-server schedule set "Public servers" weekly`

## Commands

| Command | What it does |
|---|---|
| `scan --profile NAME` | scan using a profile (name or ID from `profiles`) |
| `scan --targets 10.0.0.0/24 --name Office` | scan without a profile, with default settings |
| `profiles` | list of profiles with last scan date and schedule |
| `profile-show NAME` | profile settings (JSON) |
| `profile-import FILE` | import profiles (merges by name/ID; `--replace` replaces all) |
| `profile-delete NAME` | deletes a profile and its schedule |
| `history [-p NAME]` | scan history |
| `report ID` | recreates the report of a scan from history |
| `subdomains DOMAIN` | list of subdomains: where they point and whose servers they are (no scanning) |
| `update-db` | updates the local CVE / KEV / end-of-support database |
| `schedule list` / `set NAME WHEN` / `remove NAME` | schedule (systemd) |
| `status` | paths, tools, CVE database, schedule |

`scan` options:
- `--ports 100|1000|all`, `--timing 0-5`: override the profile;
- `--keep N`: how many scans of these targets to keep in history;
- `--fail-on HIGH`: exit code 2 when a new finding of this severity or higher appears;
- `--no-wait`: do not wait for a running scan;
- `--no-redact`: do not mask passwords and keys in evidence (the report shows them in plain text and carries a warning); `"redact": false` in a profile does the same;
- `--mail DOMAIN…`: mail and DNS module for the given domains (SPF, DMARC, DKIM, AXFR, open resolver); without `--targets` only the domain is checked – no port scan, no nmap;
- `--mail-relay`: with `--mail`, also the open relay test (SMTP conversation with the MX servers, ended before any content is sent – no message goes out); needs outgoing port 25;
- `--dkim-selector SELECTOR…`: additional DKIM selectors (from the `DKIM-Signature: s=` header of a sent message);
- `--full-tests TARGET…`: testssl and nuclei only for these targets; the others get the basic TLS test;
- `--subdomains DOMAIN…`: also check subdomains, report new and abandoned ones (new ones are not scanned); `--subdomains-ct` additionally asks crt.sh, which will see the domain name;
- `-v`: full nmap log on screen.

`subdomains` options:
- `--own ADDRESS…`: IP addresses and networks of your servers, e.g. `203.0.113.0/28`; remembered for later runs;
- `--import FILE`: zone file (BIND) or a plain list of names;
- `--ct`: also ask crt.sh for issued certificates; the domain name is sent to an external service;
- `--dns-server ADDRESS…`: DNS server instead of the system one;
- `--save-profile NAME`: save the names on your addresses as a scan profile that also reports new subdomains; add `--full-tests NAME…` to choose which ones get testssl and nuclei;
- `--json`: output as JSON.

Example: list, saved profile and a weekly scan:

```
sudo netaudit-server subdomains example.com --own 203.0.113.0/28 --save-profile "example.com sites" --full-tests www.example.com
sudo netaudit-server schedule set "example.com sites" weekly
```

In a profile the same settings are: `"mail": true`, `"mail_domains": ["example.com"]`, `"mail_relay": false`, `"dkim_selectors": []` (the module and the open relay test are off by default). When `mail_domains` is empty, domain names among the targets are checked.

Only one scan runs at a time. A scheduled scan that meets a manual one waits for it to finish.

Web product detection and file checks each have a limit of 16 endpoints and 90 seconds per IP
across all names. The two stages share 10 minutes. Additional names on a shared IP use at most
16 ports. The scan has a two-hour budget for data collection, including external tools.
Cleanup, local analysis and writing reports can take additional time. Check the log for omissions.
An incomplete scan cannot close earlier findings or serve as a comparison baseline.

## Schedule

```
sudo netaudit-server schedule set "Public servers" daily       # every day 02:30
sudo netaudit-server schedule set "Office" weekly               # Sunday 03:00
sudo netaudit-server schedule set "Office" monthly              # 1st of the month 03:30
sudo netaudit-server schedule set "Office" "Mon,Thu *-*-* 01:15"  # any systemd OnCalendar expression
```

Each profile gets a timer `netaudit-scan@<ID>.timer`:
- `Persistent=true`: a scan missed because the server was off runs after boot;
- a random delay of up to 5 minutes (`--random-delay`).

Scan logs: `journalctl -u 'netaudit-scan@*'`. The full nmap log is in `/var/lib/netaudit/raw/<ID>/scan.log`.

## Reports

```
/var/lib/netaudit/reports/<profile>/<date_time>/
    <name>_<date>_<time>_<language>.html   e.g. Public_servers_2026-12-15_0300_en.html
                     (with "lang": "en,pl" two files: …_en.html and …_pl.html)
    changes.txt      summary: findings, changes since the previous scan
    scan.json        full scan data
/var/lib/netaudit/reports/<profile>/latest  → newest report
```

`changes.txt` shows the differences from the previous scan of the same targets:
- new and resolved findings;
- newly opened and closed ports;
- changed service versions;
- hosts that appeared or disappeared.

The same text goes to the log (journal).

Files from `scan.json` (or from `/var/lib/netaudit/scans/`) can be copied to `~/.local/share/netaudit/scans/` on the computer with the app. They then show up in its history and host reports.

## Configuration – `/etc/netaudit/server.json`

```json
{
  "data": "/var/lib/netaudit",
  "reports": "/var/lib/netaudit/reports",
  "lang": "en",
  "keep": 0,
  "hook": "",
  "hook_always": false
}
```

- `lang`: language of reports and messages: `pl`, `en` or `en,pl` (report in both languages; the first one sets file names);
- `keep`: how many scans of the same targets to keep (0 = all; reports in `reports` are kept);
- `reports`: may point to a network share (e.g. mounted NFS/SMB);
- `hook`: a command run after a scan **when something changed** (with `hook_always: true` – after every scan).

### Notifications (hook)

The command receives environment variables:

| Variable | Meaning |
|---|---|
| `NETAUDIT_NAME`, `NETAUDIT_SCAN_ID` | scan name and ID |
| `NETAUDIT_REPORT`, `NETAUDIT_REPORT_DIR` | HTML report and its directory |
| `NETAUDIT_SUMMARY` | the `changes.txt` file |
| `NETAUDIT_NEW`, `NETAUDIT_RESOLVED` | number of new / resolved findings |
| `NETAUDIT_NEW_IMPORTANT` | new critical and high findings |
| `NETAUDIT_CRITICAL`, `NETAUDIT_HIGH` | all critical / high findings in this scan |
| `NETAUDIT_NEW_SUBDOMAINS` | number of new subdomains (profile that reports new subdomains) |
| `NETAUDIT_CHANGED` | 1 when something changed |

Examples:

```
"hook": "mail -s \"NetAudit: $NETAUDIT_NAME – new: $NETAUDIT_NEW\" admin@example.com < \"$NETAUDIT_SUMMARY\""
"hook": "curl -s -T \"$NETAUDIT_SUMMARY\" -H \"Title: NetAudit $NETAUDIT_NAME\" https://ntfy.sh/your-topic"
```

The command runs as root – use only trusted commands.

## Notes

- **Where to run it.** Preferably on an always-on machine (e.g. a small VM on Proxmox in the management segment).
- **Where the scan comes from.** Scanning public servers from inside the network shows what is visible from the company network, not from the internet. For the outside view, scan from a machine outside the company (e.g. a VPS).
- **Blocking.** Regular scans from one address can hit rate limits or fail2ban. Add the scanner's address as trusted on HAProxy and the firewall, otherwise results will be incomplete.
