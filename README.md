<div align="center">
  <h1> 𝓖𝓪𝔃𝓲 𝓜. 𝓚𝓮𝓶𝓪𝓵 </h1>
</div>

# loriel-netinventory

[![CI](https://github.com/LorieL06/loriel-netinventory/actions/workflows/ci.yml/badge.svg)](https://github.com/LorieL06/loriel-netinventory/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](pyproject.toml)

`netinv` keeps an inventory of what is running on a small office network and tells you what changed
since the last time you looked. It finds live hosts and open TCP ports, reads service banners
(SSH, HTTP/HTTPS, FTP, SMTP, MySQL, PostgreSQL, Redis, RDP...), stores every scan in SQLite and
flags the things an IT technician usually wants to know about: a new device on the LAN, a port
that opened overnight, Telnet or RDP left exposed, Redis without a password, a certificate that
is about to expire.

I wrote it for the kind of network I work with: one or two /24 subnets, a NAS, printers, a few
Windows PCs, an IP camera recorder and a router nobody remembers the password of.

## Legal note

Only scan networks you own or have written permission to scan. Port scanning someone else's
network can be illegal (in Türkiye see TCK 243 and 244) and will at least get you blocked.
`netinv` only touches addresses listed in your config allowlist and refuses public IP ranges
unless you pass `--allow-public` *and* the range is in the allowlist.

## Features

- **Scope safety**: allowlist of CIDRs and hosts, public ranges blocked by default, `max_hosts` cap,
  global rate limit (token bucket) and a concurrency cap, connect and read timeouts.
- **Discovery** with plain TCP connect probes, so no root and no raw sockets. A host counts as alive
  if any port answers, even with a reset.
- **Banner grabbing**: SSH version, HTTP `Server` header and page title, TLS certificate subject,
  issuer and expiry, FTP and SMTP greetings, MySQL/MariaDB handshake, PostgreSQL SSL support,
  Redis `PING` (and whether it needs auth), RDP X.224 negotiation, SMB presence, Telnet, VNC.
  Only normal protocol handshakes are sent, never exploit payloads or login attempts.
- **History** in SQLite with parameterized queries: scans, hosts, services.
- **Diff**: new host, host gone, port opened, port closed, version or banner change, certificate change.
- **Risk flags**: Telnet, FTP, SMB, RDP, VNC, Redis, database ports, expired or soon to expire
  certificates, self-signed certificates, HTTP that does not redirect to HTTPS.
- **Reports** in Markdown, HTML (one self-contained file, inline CSS, strict CSP, every value escaped),
  JSON and CSV (formula injection guarded).
- Optional reverse DNS.

## Quick start

```bash
git clone https://github.com/LorieL06/loriel-netinventory.git
cd loriel-netinventory
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

cp examples/office.yml my-office.yml
netinv scan --config my-office.yml
netinv report --config my-office.yml --format html --out report.html
```

Run it again later (cron or a scheduled task works well) and look at the difference:

```bash
netinv scan -c my-office.yml
netinv diff --last -c my-office.yml
netinv hosts -c my-office.yml
netinv export -c my-office.yml --format csv --out history.csv
```

### Config

```yaml
name: ofis-lan
database: netinv.db
allowlist:
  - 192.168.1.0/24
targets:
  - 192.168.1.0/24
ports:
  profile: office
  extra: [8081, 10443]
  hints:
    10443: https
scan:
  concurrency: 150
  rate: 200
  connect_timeout: 1.0
  banner_timeout: 2.0
  reverse_dns: true
report:
  cert_warning_days: 30
```

Port profiles live in `src/netinv/profiles`: `quick` (5 ports), `office` (30) and `top100`.
`--ports 22,80,8000-8010` or `--profile top100` override the config for one run, and
`--target 192.168.1.40` narrows a scan to part of the allowlist.

### Try it without a network

`scripts/demo_lab.py` starts fake services on 127.0.0.1 (SSH, FTP, HTTP, HTTPS with a short lived
certificate, Redis without auth, MySQL). `--variant 2` simulates a changed network.

```bash
python scripts/demo_lab.py &
netinv scan -c examples/lab.yml
kill %1
python scripts/demo_lab.py --variant 2 &
netinv scan -c examples/lab.yml
netinv report -c examples/lab.yml
```

## Sample report

Output of the second demo lab scan, followed by part of `netinv report --format md`:

```text
scan #2: 1 live host(s), 7 open service(s), 9 connection attempts in 0.0s
6 finding(s), 2 high
4 change(s) since scan #1:
  port_opened      127.0.0.1:2323         telnet (login:)
  port_closed      127.0.0.1:2121         ftp (vsFTPd 3.0.5)
  service_changed  127.0.0.1:2222         ssh (OpenSSH 8.9p1) -> ssh (OpenSSH 9.6p1)
  cert_changed     127.0.0.1:8443         certificate now CN=nas.ofis.local until 2027-01-03
```

| Severity | Host | Port | Rule | Note |
|---|---|---|---|---|
| high | 127.0.0.1 | 2323 | telnet-open | Telnet is open, logins travel in clear text |
| high | 127.0.0.1 | 6380 | redis-no-auth | Redis answers commands without a password |
| medium | 127.0.0.1 | 3307 | database-exposed | MySQL port is reachable from the network |
| medium | 127.0.0.1 | 8443 | cert-expiring | TLS certificate expires in 11 days |
| low | 127.0.0.1 | 8080 | http-no-https | plain HTTP does not redirect to HTTPS |
| info | 127.0.0.1 | 8443 | cert-self-signed | TLS certificate is self-signed |

| Host | Port | Service | Product | Details |
|---|---|---|---|---|
| 127.0.0.1 | 2222 | ssh | OpenSSH 9.6p1 | |
| 127.0.0.1 | 3307 | mysql | MySQL 8.0.36 | |
| 127.0.0.1 | 6380 | redis | Redis 7.0.15 | no auth |
| 127.0.0.1 | 8080 | http | nginx 1.24.0 | title: Muhasebe Paneli |
| 127.0.0.1 | 8443 | https | lighttpd 1.4.69 | title: NAS; cert until 2027-01-03 |

## How the diff works

Every scan is saved with its hosts and services. `diff` (and the end of every `scan`) compares the
newest scan with the one before it:

- a host is **new** or **gone** when its IP appears in only one of the two scans;
- a port is **opened** or **closed** per host;
- a service **changed** when its name, product or version differs. If the product is unknown the
  first line of the banner is compared instead, so SMTP greetings with a timestamp do not cause noise;
- a certificate **changed** when its subject or expiry date differs (usually a renewal).

`netinv diff --exit-code` returns 1 when something changed, handy for a cron job that mails you.

## Project layout

```text
src/netinv/
  cli.py        argparse commands: scan, diff, report, hosts, scans, export
  config.py     YAML config loading and validation
  scope.py      allowlist, public range check, target expansion
  ratelimit.py  async token bucket
  scanner.py    worker pool, TCP connect, reverse DNS
  probes.py     banner grabbing and service identification
  x509lite.py   small DER parser for certificate subject and dates
  storage.py    SQLite schema and queries
  diff.py       scan to scan comparison
  risks.py      risk rules
  report.py     Markdown, HTML, JSON and CSV output
tests/          pytest suite with fake servers on 127.0.0.1
```

## Docker

```bash
docker build -t netinv .
docker run --rm --network host -v "$PWD:/data" netinv scan -c /data/my-office.yml
```

The image is `python:3.12-slim` and runs as an unprivileged user.

## Limitations

- TCP only. No UDP (DNS, SNMP, NetBIOS name service) and no ICMP, so a host that drops every probe
  on the scanned ports stays invisible.
- Identification is based on greetings and simple requests, not full fingerprinting like nmap `-sV`.
- Certificates are read without validation on purpose, the goal is to see them, not trust them.
- IPv6 works for listed addresses and small prefixes, but nobody should sweep a /64.
- Results depend on the firewall of the machine running the scan and of each target.

## TR

`netinv`, küçük ofis ağları için yazdığım bir envanter ve değişiklik takip aracı. İzin verilen
IP aralıklarında açık TCP portlarını bulur, servis bannerlarını okur (SSH sürümü, web sunucusu ve
sayfa başlığı, TLS sertifika bitiş tarihi, FTP, SMTP, MySQL, Redis, RDP...), her taramayı SQLite
veritabanına kaydeder ve bir önceki taramaya göre neyin değiştiğini raporlar: ağa yeni giren
cihaz, yeni açılan port, sürüm değişikliği, süresi dolmak üzere olan sertifika, açıkta bırakılmış
Telnet, RDP ya da şifresiz Redis gibi.

Sadece sahibi olduğunuz veya yazılı izin aldığınız ağları tarayın. Araç config dosyasındaki izin
listesi dışına çıkmaz, genel (public) IP aralıklarını `--allow-public` verilmeden taramaz. Root
yetkisi gerekmez, exploit ya da şifre denemesi göndermez. Raporlar Markdown, HTML, JSON ve CSV
olarak alınabilir.

## License

MIT, see [LICENSE](LICENSE).
