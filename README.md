# ProxyScraper

Collect, validate and rank public proxies from several sources. A single Python script that scrapes HTTP, SOCKS4 and SOCKS5 proxy lists concurrently, tests each proxy by actually routing a request through it, measures the response time and exit IP, and writes a ranked list you can drop into your tooling.

Created by Joe Shenouda ([www.shenouda.nl](https://www.shenouda.nl))

![ProxyScraper validating public proxies in a terminal](screenshot.png)

## Features

- **Multi-source scraping:** 11 public lists across TheSpeedX/PROXY-List, monosans/proxy-list, proxifly/free-proxy-list, hookzof/socks5_list and spys.me.
- **Protocol aware:** HTTP, SOCKS4 and SOCKS5 proxies are collected separately and labelled.
- **Live validation (`--check`):** every HTTP and SOCKS5 proxy is tested through `--test-url`, recording latency (ms) and the exit IP the target sees. Dead proxies are dropped.
- **Ranking:** validated proxies are sorted fastest-first, with the top N printed as a table.
- **Export:** plain text (`protocol://host:port`), JSON (with metadata) or CSV.
- **Concurrency:** async scraping and validation (default 100 workers) with a live progress line.
- **Deduplication:** identical address + protocol pairs are kept once.
- **No dependencies beyond httpx** (with the `socks` extra for SOCKS5 validation).

## Requirements

- Python 3.9 or newer
- `pip install -r requirements.txt` (installs `httpx[socks]`)

## Quick start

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
| `--check` | Test each proxy through `--test-url`; keep only live ones |
| `--test-url URL` | URL fetched through each proxy (default `http://httpbin.org/ip`) |
| `--timeout SECONDS` | Timeout per validation request (default `8`) |
| `-w, --workers N` | Maximum concurrent validations (default `100`) |
| `--limit N` | Work on the first N unique proxies only (`0` = all) |
| `--top N` | How many proxies the summary table shows (default `15`) |
| `-o, --output FILE` | Output file (default `proxies.txt`) |
| `--format {text,json,csv}` | Output format (default `text`) |
| `-q, --quiet` | Only print errors |
| `--no-color` | Disable ANSI colours |

## Output formats

- **text** — one proxy per line: `protocol://host:port` (validated and sorted by latency when `--check` is used).
- **json** — `{ "generated_at", "meta": {...}, "proxies": [{ protocol, address, source, latency_ms, exit_ip, alive }] }`.
- **csv** — columns: `protocol, address, alive, latency_ms, exit_ip, source`.

## How validation works

With `--check`, each HTTP/SOCKS5 proxy is used as a real proxy for one request to `--test-url` (default `http://httpbin.org/ip`). A `200` response marks the proxy alive; the round-trip time becomes `latency_ms` and the `origin` the service reports becomes `exit_ip`. SOCKS4 proxies are collected but not validated (the underlying HTTP client only supports SOCKS5).

## Notes and limitations

- Public proxy lists change constantly; many entries die within hours. Re-run `--check` before relying on a list.
- Free public proxies can log traffic, inject content or be operated by anyone — never send credentials or sensitive data through them, and only use them in ways that are legal where you are.
- The script does not check whether a proxy is malicious; it only checks whether it answers.
- If a source moves or rate-limits, edit the `SOURCES` dictionary at the top of the script.

## License

MIT. See the [LICENSE](LICENSE) file.

## Support

If you would like to support this project, you can make a donation through PayPal:

[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-blue)](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR)
