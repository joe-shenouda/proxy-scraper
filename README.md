# ProxyScraper

Project page: [www.shenouda.nl/proxy-scraper](https://www.shenouda.nl/proxy-scraper/).

[![OpenSSF Scorecard](https://raw.githubusercontent.com/joe-shenouda/joe-shenouda/main/assets/badges/scorecard-proxy-scraper.svg)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/proxy-scraper)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Dashboard](https://img.shields.io/badge/Dashboard-online-2ea44f?style=flat-square)](https://www.shenouda.nl/proxy-scraper/dashboard/)
[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-blue)](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR)

**Weekly Dashboard:** https://www.shenouda.nl/proxy-scraper/dashboard/ - validated proxies by protocol, country and anonymity, refreshed weekly by GitHub Actions with search and JSON/CSV downloads.

Collect, validate and rank public proxies from several sources. A single Python script that scrapes HTTP, SOCKS4 and SOCKS5 proxy lists concurrently, tests each proxy by actually routing a request through it, measures the response time and exit IP, and writes a ranked list you can drop into your tooling.

Created by Joe Shenouda ([www.shenouda.nl](https://www.shenouda.nl))

**Windows exe (no Python required):** download `ProxyScraper.exe` from the [latest release](https://github.com/joe-shenouda/proxy-scraper/releases/latest) and run it from Command Prompt or PowerShell, for example `.\ProxyScraper.exe --check --top 20`. The exe is built with PyInstaller from `proxy_scraper.py`; verify its SHA-256 against `SHA256SUMS.txt`. Builds are unsigned while code-signing certificate secrets are not configured, so Windows SmartScreen may show an "Unknown publisher" warning.

![ProxyScraper validating public proxies in a terminal](screenshot.png)

![Terminal demo: python proxy_scraper.py --check --top 5](terminal-demo.gif)

## Features

- **Multi-source scraping:** 11 public lists across TheSpeedX/PROXY-List, monosans/proxy-list, proxifly/free-proxy-list, hookzof/socks5_list and spys.me.
- **Protocol aware:** HTTP, SOCKS4 and SOCKS5 proxies are collected separately and labelled.
- **Live validation (`--check`):** every HTTP, SOCKS4/4a and SOCKS5 proxy is tested through `--test-url`, recording latency (ms) and the exit IP the target sees. Dead proxies are dropped. SOCKS4 proxies are checked with a built-in raw-socket handshake.
- **Anonymity check (`--anonymity`):** asks a header-echo URL what request headers arrive and labels each proxy `elite`, `anonymous` or `transparent`.
- **Geo enrichment (`--geo`):** adds country and ASN columns through the free ip-api.com batch endpoint.
- **Scrape cache (`--cache-hours N`):** reuse the last scrape for N hours instead of hitting every source again.
- **Scheduled refresh:** a GitHub Actions workflow validates a fresh list every Monday and uploads it as a build artifact.
- **Tested:** unit tests run with pytest (no network needed).
- **Ranking:** validated proxies are sorted fastest-first, with the top N printed as a table.
- **Export:** plain text (`protocol://host:port`), JSON (with metadata) or CSV.
- **Concurrency:** async scraping and validation (default 100 workers) with a live progress line.
- **Deduplication:** identical address + protocol pairs are kept once.
- **No dependencies beyond httpx** (with the `socks` extra for SOCKS5 validation).

## Requirements

- **Windows exe:** none (standalone executable; Windows 10/11).
- **Python script:** Python 3.9 or newer and `pip install -r requirements.txt` (installs `httpx[socks]`).

## Quick start

### Option A: Windows exe (easiest)

Download `ProxyScraper.exe` and `SHA256SUMS.txt` from the latest release, verify the SHA-256, then run:

```powershell
.\ProxyScraper.exe --check --top 20
.\ProxyScraper.exe -p http --check --format json -o live_http.json
.\ProxyScraper.exe --limit 300 --format csv -o proxies.csv
```

### Option B: Python script

```bash
pip install -r requirements.txt

# Scrape every source and save the raw list
python proxy_scraper.py

# Validate proxies and show the 20 fastest
python proxy_scraper.py --check --top 20

# Only HTTP proxies, validated, saved as JSON
python proxy_scraper.py -p http --check --format json -o live_http.json

# A quick CSV of 300 proxies without validation
python proxy_scraper.py --limit 300 --format csv -o proxies.csv
```

Example output (validated run):

```text
  Validated in 5.2s - alive: 12, dead: 48, unchecked socks4: 0, median latency: 2611 ms

  TOP 8 FASTEST PROXIES
  #   PROTOCOL  ADDRESS                    LATENCY    EXIT IP
  1   http      138.68.60.8:8080           448 ms     2604:a880:2:d0::2185:9001
  2   http      8.211.194.85:9080          2077 ms    8.211.194.85
  ...
```

## Options

| Option | What it does |
|---|---|
| `-p, --protocol {all,http,socks4,socks5}` | Which protocols to collect (default `all`) |
| `--check` | Test each proxy (HTTP, SOCKS4, SOCKS5) through `--test-url`; keep only live ones |
| `--test-url URL` | URL fetched through each proxy (default `http://httpbin.org/ip`) |
| `--fallback-test-urls URLS` | Comma-separated fallback IP-echo URLs tried if `--test-url` fails (default `https://api.ipify.org?format=json,https://ifconfig.me/ip`; pass empty string to disable) |
| `--timeout SECONDS` | Timeout per validation request (default `8`) |
| `-w, --workers N` | Maximum concurrent validations (default `100`) |
| `--limit N` | Work on the first N unique proxies only (`0` = all) |
| `--top N` | How many proxies the summary table shows (default `15`) |
| `-o, --output FILE` | Output file (default `proxies.txt`) |
| `--format {text,json,csv,sentinel-watchlist}` | Output format (default `text`) |
| `--anonymity` | Check each live proxy for forwarding headers (elite / anonymous / transparent) |
| `--headers-url URL` | Header-echo endpoint used by `--anonymity` (default `http://httpbin.org/headers`) |
| `--geo` | Add country and ASN columns via ip-api.com |
| `--min-anonymity {transparent,anonymous,elite}` | Filter output to proxies meeting at least this anonymity level (implies `--anonymity`) |
| `--country CODES` | Comma-separated ISO-2 country codes or country names to keep, e.g. `NL,DE` (implies `--geo`) |
| `--max-latency-ms MS` | Keep only validated proxies with latency at or below `MS` milliseconds |
| `--cache-hours N` | Reuse the last scrape when younger than N hours (default `0` = off) |
| `--cache-file FILE` | Cache file for `--cache-hours` (default `.proxyscraper_cache.json`) |
| `-q, --quiet` | Only print errors |
| `--no-color` | Disable ANSI colours |

## Output formats

- **text** — one proxy per line: `protocol://host:port` (validated and sorted by latency when `--check` is used).
- **json** — `{ "generated_at", "meta": {...}, "proxies": [{ protocol, address, source, latency_ms, exit_ip, alive, country, country_code, asn, anonymity }] }`.
- **csv** — columns: `protocol, address, alive, latency_ms, exit_ip, country, asn, anonymity, source`.
- **sentinel-watchlist** — Microsoft Sentinel / KestrelVault watchlist CSV with columns: `IPAddress, Port, Protocol, Anonymity, Country, LatencyMs, Source, LastCheckedUtc`.

## How validation works

With `--check`, each HTTP and SOCKS5 proxy is used as a real proxy for one request to `--test-url` (default `http://httpbin.org/ip`). SOCKS4/4a proxies go through a small raw-socket SOCKS4 handshake in the script (the HTTP client library only speaks SOCKS5). A `200` response marks the proxy alive; the round-trip time becomes `latency_ms` and the `origin` the service reports becomes `exit_ip`.

## Anonymity, geography and cache

```bash
# Classify alive proxies as elite / anonymous / transparent and add country + ASN
python proxy_scraper.py --check --top 20 --anonymity --geo --format csv -o live.csv

# Reuse a scrape from the last 6 hours (saved in .proxyscraper_cache.json)
python proxy_scraper.py --check --cache-hours 6
```

- **Anonymity** sends one request through the proxy to `--headers-url` (default `http://httpbin.org/headers`). If `X-Forwarded-For`, `X-Real-IP` or `Forwarded` arrives, the proxy is `transparent`; if only `Via` or proxy headers appear it is `anonymous`; with no extra headers it is `elite`. Proxies whose echo request fails are marked `unknown`.
- **Geo** sends the alive proxy IPs to `ip-api.com/batch` (100 per request, no key) and fills `country` and `asn`; if the lookup fails the run still completes and the columns stay empty.
- **Cache** stores the raw deduplicated scrape (address, protocol, source) with a UTC timestamp; `--cache-hours 0` (the default) disables it.

## Automated refresh

The `Refresh proxies` workflow (`.github/workflows/refresh-proxies.yml`) runs every Monday at 05:23 UTC and on demand. It installs the requirements, runs a validated scrape limited to 400 proxies, and uploads the resulting `live_proxies.json` as the `live-proxies` artifact. It does not need write access to the repository.

## Tests

```bash
python -m pip install pytest
python -m pytest -q      # or: python -m unittest discover -s tests
```

The tests cover parsing, de-duplication, anonymity classification, the raw SOCKS4 handshake against a local mock server, geo row parsing, cache expiry and all three output formats.

## Notes and limitations

- Public proxy lists change constantly; many entries die within hours. Re-run `--check` before relying on a list.
- Free public proxies can log traffic, inject content or be operated by anyone — never send credentials or sensitive data through them, and only use them in ways that are legal where you are.
- The script does not check whether a proxy is malicious; it only checks whether it answers.
- If a source moves or rate-limits, edit the `SOURCES` dictionary at the top of the script.

## Roadmap

- **More sources and protocols:** add maintained public lists and widen validation coverage without slowing the default run.
- **Dashboard history:** keep rolling weekly snapshots so uptime, latency and anonymity trends are visible on the weekly dashboard.
- **Stronger anonymity checks:** combine header echoes with DNS and leak probes for more reliable elite/anonymous/transparent labels.
- **Filter presets:** save reusable protocol/country/latency/anonymity presets for scripted consumers.

## License

MIT. See the [LICENSE](LICENSE) file.

## Support

If you would like to support this project, you can [make a donation through PayPal](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR).
