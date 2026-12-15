#!/usr/bin/env python3
"""ProxyScraper — collect, validate and rank public proxies.

Scrapes several public proxy lists (HTTP, SOCKS4, SOCKS5) concurrently,
optionally validates each proxy by actually routing a request through it,
measures latency and exit IP, ranks the fastest proxies and exports the
result as text, JSON or CSV.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import io
import ipaddress
import json
import re
import sys
import time
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone

try:
    import httpx
except ImportError as exc:  # pragma: no cover
    sys.exit("This script needs httpx: pip install -r requirements.txt  (" + str(exc) + ")")

SOURCES = {
    "http": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
        "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
        "https://spys.me/proxy.txt",
    ],
    "socks4": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
        "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt",
    ],
    "socks5": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
        "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
        "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    ],
}
PROXY_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})")
USER_AGENT = "Mozilla/5.0 (ProxyScraper)"


@dataclass
class Proxy:
    address: str
    protocol: str
    source: str = ""
    latency_ms: float | None = None
    exit_ip: str | None = None
    alive: bool | None = None


def valid_address(ip: str, port: str) -> bool:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return 1 <= int(port) <= 65535


def parse_proxies(text: str, protocol: str, source: str) -> list[Proxy]:
    found: dict[str, Proxy] = {}
    for ip, port in PROXY_RE.findall(text):
        if valid_address(ip, port):
            addr = f"{ip}:{port}"
            if addr not in found:
                found[addr] = Proxy(address=addr, protocol=protocol, source=source)
    return list(found.values())


async def scrape(protocols, quiet=False, color=False):
    """Fetch all configured sources concurrently. Returns (proxies, source_stats)."""
    tasks = []
    limits = httpx.Limits(max_connections=16, max_keepalive_connections=16)
    async with httpx.AsyncClient(timeout=20, headers={"User-Agent": USER_AGENT}, limits=limits, follow_redirects=True) as client:
        async def one(url: str, proto: str):
            try:
                r = await client.get(url)
                if r.status_code == 200:
                    return proto, url, parse_proxies(r.text, proto, url), None
                return proto, url, [], f"HTTP {r.status_code}"
            except Exception as e:
                return proto, url, [], type(e).__name__
        jobs = [(u, p) for p in protocols for u in SOURCES[p]]
        results = await asyncio.gather(*(one(u, p) for u, p in jobs))
    proxies: list[Proxy] = []
    stats = {"sources_ok": 0, "sources_failed": 0, "errors": [], "per_protocol": {p: 0 for p in protocols}}
    for proto, url, items, err in results:
        if err:
            stats["sources_failed"] += 1
            stats["errors"].append(f"{proto}: {url.split('/')[4] if 'githubusercontent' in url else url} -> {err}")
            continue
        stats["sources_ok"] += 1
        stats["per_protocol"][proto] += len(items)
        proxies.extend(items)
    return proxies, stats


def dedupe(proxies):
    seen = {}
    for p in proxies:
        seen.setdefault((p.address, p.protocol), p)
    return list(seen.values())


async def validate_one(proxy: Proxy, test_url: str, timeout: float, sem: asyncio.Semaphore) -> None:
    if proxy.protocol == "socks4":
        proxy.alive = None  # socks4 is collected but not validated (httpcore speaks SOCKS5 only)
        return
    scheme = "http" if proxy.protocol == "http" else "socks5"
    url = f"{scheme}://{proxy.address}"
    async with sem:
        started = time.perf_counter()
        try:
            async with httpx.AsyncClient(proxy=url, timeout=timeout, follow_redirects=False, verify=False,
                                         headers={"User-Agent": USER_AGENT}) as client:
                r = await client.get(test_url)
            if r.status_code == 200:
                proxy.latency_ms = round((time.perf_counter() - started) * 1000, 1)
                proxy.alive = True
                try:
                    data = r.json()
                    origin = data.get("origin") or data.get("ip") or data.get("query") or ""
                    proxy.exit_ip = str(origin).split(",")[0].strip() or None
                except Exception:
                    proxy.exit_ip = None
            else:
                proxy.alive = False
        except Exception:
            proxy.alive = False


async def validate_all(proxies, test_url, timeout, workers, quiet=False, color=False):
    sem = asyncio.Semaphore(max(1, workers))
    done = 0
    total = sum(1 for p in proxies if p.protocol != "socks4")
    tasks = [asyncio.create_task(validate_one(p, test_url, timeout, sem)) for p in proxies]
    step = max(1, total // 20)
    for fut in asyncio.as_completed(tasks):
        await fut
        done += 1
        if not quiet and total and (done % step == 0 or done == total):
            alive = sum(1 for p in proxies if p.alive)
            msg = f"  validating {done}/{total} ... alive so far: {alive}"
            print("\r" + msg + " " * 12, end="", flush=True)
    if not quiet and total:
        print()


def c(text, code, on):
    return f"\033[{code}m{text}\033[0m" if on else text


def write_output(proxies, path, fmt, meta):
    if fmt == "json":
        payload = {"generated_at": datetime.now(timezone.utc).isoformat(), "meta": meta, "proxies": [asdict(p) for p in proxies]}
        open(path, "w", encoding="utf-8").write(json.dumps(payload, indent=2))
    elif fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["protocol", "address", "alive", "latency_ms", "exit_ip", "source"])
        for p in proxies:
            w.writerow([p.protocol, p.address, "" if p.alive is None else str(p.alive).lower(),
                        "" if p.latency_ms is None else p.latency_ms, p.exit_ip or "", p.source])
        open(path, "w", encoding="utf-8", newline="").write(buf.getvalue())
    else:
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for p in proxies:
                f.write(f"{p.protocol}://{p.address}\n")


def build_parser():
    ap = argparse.ArgumentParser(
        prog="proxy_scraper.py",
        description="Collect, validate and rank public proxies from several sources.",
        epilog="Examples:\n  python proxy_scraper.py --check --top 20\n  python proxy_scraper.py -p http --check --format json -o live_http.json\n  python proxy_scraper.py --limit 300 --no-check --format csv -o proxies.csv")
    ap.add_argument("-p", "--protocol", choices=["all", "http", "socks4", "socks5"], default="all", help="which proxy protocols to collect (default all)")
    ap.add_argument("--check", action="store_true", help="actually test every proxy through --test-url and measure latency")
    ap.add_argument("--test-url", default="http://httpbin.org/ip", help="URL requested through each proxy during validation")
    ap.add_argument("--timeout", type=float, default=8.0, help="seconds per validation request (default 8)")
    ap.add_argument("-w", "--workers", type=int, default=100, help="max concurrent validations (default 100)")
    ap.add_argument("--limit", type=int, default=0, help="only work on the first N proxies after de-duplication (0 = all)")
    ap.add_argument("--top", type=int, default=15, help="how many fastest proxies to show in the summary (default 15)")
    ap.add_argument("-o", "--output", default="proxies.txt", help="output file (default proxies.txt)")
    ap.add_argument("--format", choices=["text", "json", "csv"], default="text", help="output file format (default text)")
    ap.add_argument("-q", "--quiet", action="store_true", help="only print errors")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    return ap


async def run(args):
    color = sys.stdout.isatty() and not args.no_color
    protocols = list(SOURCES) if args.protocol == "all" else [args.protocol]
    t0 = time.perf_counter()
    if not args.quiet:
        print()
        print(c("  ProxyScraper", "1;36", color) + "  -  collect, validate and rank public proxies")
        print(c("  " + "-" * 54, "2", color))
        print(f"  Scraping {sum(len(SOURCES[p]) for p in protocols)} sources ({', '.join(protocols)}) ...", flush=True)
    proxies, stats = await scrape(protocols, args.quiet, color)
    elapsed = time.perf_counter() - t0
    unique = dedupe(proxies)
    if args.limit and len(unique) > args.limit:
        unique = unique[:args.limit]
    if not args.quiet:
        print(f"  Sources ok: {stats['sources_ok']}  failed: {stats['sources_failed']}  in {elapsed:.1f}s")
        for proto, n in stats["per_protocol"].items():
            print(f"    {proto:7}: {n:,} addresses")
            for e in [x for x in stats["errors"] if x.startswith(proto)]:
                print(c("      ! " + e, "33", color))
        print(f"  Unique proxies: {len(unique):,}")
    if not unique:
        sys.exit("No proxies found - every source failed or returned nothing.")

    if args.check:
        candidates = [p for p in unique if p.protocol != "socks4"]
        if not args.quiet:
            print(f"  Validating {len(candidates):,} proxies (workers {args.workers}, timeout {args.timeout:g}s) ...")
        t1 = time.perf_counter()
        await validate_all(unique, args.test_url, args.timeout, args.workers, args.quiet, color)
        alive = [p for p in unique if p.alive is True]
        dead = sum(1 for p in candidates if p.alive is False)
        lat = sorted(p.latency_ms for p in alive if p.latency_ms is not None)
        median = lat[len(lat) // 2] if lat else None
        if not args.quiet:
            print(f"  Validated in {time.perf_counter() - t1:.1f}s - alive: {c(str(len(alive)), '1;32', color)}, dead: {dead:,}, unchecked socks4: {len(unique) - len(candidates)}" + (f", median latency: {median:.0f} ms" if median else ""))
        result = sorted(alive, key=lambda p: (p.latency_ms if p.latency_ms is not None else 9e9, p.address))
    else:
        result = sorted(unique, key=lambda p: (p.protocol, p.address))

    if not result:
        if not args.quiet:
            print(c("  No live proxies found in this run.", "33", color))
        write_output([], args.output, args.format, {"checked": args.check, "alive": 0})
        return 2

    write_output(result, args.output, args.format, {"checked": args.check, "total_unique": len(unique), "kept": len(result)})
    if not args.quiet:
        show = result[: args.top]
        print()
        print(c("  " + ("TOP " + str(len(show)) + " FASTEST PROXIES" if args.check else "PROXIES (first " + str(len(show)) + ")"), "1;36", color))
        print(c("  " + "-" * 54, "2", color))
        if args.check:
            print("  #   PROTOCOL  ADDRESS                    LATENCY    EXIT IP")
            for i, p in enumerate(show, 1):
                lat_s = f"{p.latency_ms:.0f} ms" if p.latency_ms is not None else "-"
                print(f"  {i:<3} {p.protocol:8}  {p.address:25}  {lat_s:10} {p.exit_ip or '-'}")
        else:
            print("  #   PROTOCOL  ADDRESS                    SOURCE")
            for i, p in enumerate(show, 1):
                src = p.source.split("/")[4] if "githubusercontent" in p.source else p.source.split("/")[2]
                print(f"  {i:<3} {p.protocol:8}  {p.address:25}  {src}")
        print()
        print(c("  Saved " + str(len(result)) + " proxies to " + args.output + " (" + args.format + ")", "1;32", color))
        if args.check and len(alive):
            print(c("  Tip: store the validated list in your tool's proxy pool; expect many public proxies to die within hours.", "2", color))
        print()
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        sys.exit(asyncio.run(run(args)))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
