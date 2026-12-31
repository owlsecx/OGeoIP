<h1 align="center">🦉 OGeoIP</h1>

<p align="center"><b>IP Geolocation · Offline MaxMind Engine</b><br/>
MMDB Reader · Scope · Reserved Ranges · rDNS · ASN / BGP</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OGeoIP/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use for lookups you are authorised to perform.
> Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OGeoIP is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OGeoIP is an offline IP-geolocation tool written in Go. It reads a MaxMind
GeoLite2-City `.mmdb` database with its **own MMDB reader** — no API, no account, no
rate limit — to resolve an IP (or hostname) to country, city, coordinates and more
in the language you choose. It also classifies an address's scope (public, private,
loopback, reserved and other special ranges) and, when you ask, finds its ASN:
offline from GeoLite2-ASN, or with the BGP prefix via Team Cymru's DNS service. It handles single lookups, bulk
lists and whole log files — with statistics by country and network and HTML, CSV and
JSON reports — from an interactive menu or the command line.

---

## 💭 Why I built this

Every geolocation lookup I reached for wanted an API key, a network round-trip and a
rate limit — for data that already fits in a file on disk. MaxMind ships the database;
I just wanted to read it directly. So I wrote my own MMDB reader: point it at a
`GeoLite2-City.mmdb` and it resolves an IP offline, instantly, as many times as I
like — plus the scope classification and ASN lookup I always end up needing next.
That is OGeoIP.

— Khaled.s.Haddad

---

## ✨ Features

- **Own MMDB reader** — reads MaxMind GeoLite2-City `.mmdb` directly, offline, with
  no API, account or rate limit
- **Geolocation** — country, city, subdivisions, coordinates and metadata, in your
  preferred language (en, de, es, fr, ja, pt-BR, ru, zh-CN when present)
- **Scope classification** — public, private, loopback, link-local, CGNAT, documentation
  and other reserved IPv4 / IPv6 ranges
- **ASN** — offline from the free GeoLite2-ASN database, or via Team Cymru DNS
- **Hostname resolution** — geolocate a hostname by resolving it to an IP first
- **Bulk mode** — many IPs at once, one table row each
- **Log files** — reads web server, SSH, firewall or any other text log (also `.gz` and
  stdin), counts every IPv4 / IPv6 address and leaves version numbers such as
  `Chrome/120.0.0.0` out
- **Statistics** by country and by network
- **Reports** — self-contained HTML, CSV and JSON
- **Flexible database discovery** — `--db`, `$OGEOIP_DB`, the working directory, next
  to the binary, and the usual system GeoIP paths
- **JSON and CSV output** for pipelines, plus a coloured interactive report
- **Interactive menu** with an in-app help page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)
- A MaxMind **GeoLite2-City.mmdb** database for geolocation (free from MaxMind);
  scope classification works without it
- Optional: **GeoLite2-ASN.mmdb** (also free) for offline ASN lookups
- Network only for DNS: hostnames, reverse / forward DNS and the optional ASN lookup
  (Team Cymru)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OGeoIP` from the
[v2.0.0 release](https://github.com/owlsecx/OGeoIP/releases/tag/v2.0.0):

```bash
chmod +x OGeoIP
./OGeoIP
```

**From source:**

```bash
git clone https://github.com/owlsecx/OGeoIP.git
cd OGeoIP
go build -o OGeoIP .
./OGeoIP
# or install it into your Go bin directory:
go install github.com/owlsecx/OGeoIP@latest
```

Point OGeoIP at a database with `--db /path/to/GeoLite2-City.mmdb` or the
`$OGEOIP_DB` environment variable, and at the ASN database with `--asn-db` or
`$OGEOIP_ASN_DB`. Files in `~/.local/share/GeoIP` or `/usr/share/GeoIP` are found
automatically.

---

## 🚀 Usage

Run `OGeoIP` with no arguments for the interactive menu, or drive it from the
command line (geolocation is offline; `--asn` needs DNS only without GeoLite2-ASN):

```bash
# geolocate an IP
OGeoIP --ip 8.8.8.8

# geolocate a hostname and resolve its ASN / BGP prefix
OGeoIP --ip example.com --asn

# place names in German, for an IPv6 address
OGeoIP --ip 2001:4860:4860::8888 --lang de

# classify an address's scope only
OGeoIP --classify 100.64.0.1

# bulk lookups as JSON
OGeoIP --bulk "1.1.1.1,8.8.8.8 9.9.9.9" --json > geo.json

# who is in a log file: countries, networks, busiest addresses
OGeoIP --file /var/log/nginx/access.log --asn
OGeoIP --file access.log --file access.log.2.gz -o visitors.html
journalctl -u ssh | OGeoIP --file - --csv > ssh.csv

# inspect the loaded database
OGeoIP --dbinfo

# short demo (needs a database; shows only scope classification without one)
OGeoIP --demo
```

Run `OGeoIP --help` for every flag.

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and JSON/CLI output
ui.go          terminal colours, banner, prompts and tables
mmdb.go        MaxMind MMDB reader (metadata, node tree, lookup)
decoder.go     MMDB data-section decoder
geo.go         geolocation result extraction and rendering
scope.go       IP scope and reserved-range classification
asn.go         ASN / BGP prefix resolution via Team Cymru DNS
asndb.go       offline ASN lookups from GeoLite2-ASN
logfile.go     finding and counting addresses in log files
report.go      statistics, tables, CSV / JSON / HTML reports
html.go        parts of the HTML page
db.go          database discovery across search paths
tui.go         interactive menu and screens
help.go        in-app help pages
selftest.go    decoder self-tests and demo
```

---

## 🔍 Transparency

OGeoIP is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
Geolocation and scope classification run entirely offline from the local database;
the only network use is DNS, and only when you ask for it: resolving a hostname, the
reverse / forward DNS screens, and the ASN lookup without an offline
ASN database, which sends the IP to Team Cymru's DNS service. Verify it yourself — read `mmdb.go` and `decoder.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OGeoIP/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
