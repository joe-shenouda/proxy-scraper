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
import socket
import ssl as ssl_module
import struct
import sys
import time
from urllib.parse import urlsplit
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
DEFAULT_FALLBACK_TEST_URLS = (
    "https://api.ipify.org?format=json",
    "https://ifconfig.me/ip",
)
ANONYMITY_RANK = {
    "transparent": 1,
    "anonymous": 2,
    "elite": 3,
}


@dataclass
class Proxy:
    address: str
    protocol: str
    source: str = ""
    latency_ms: float | None = None
    exit_ip: str | None = None
    alive: bool | None = None
    country: str | None = None
    asn: str | None = None
    anonymity: str | None = None
    country_code: str | None = None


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


def _dechunk(data: bytes) -> bytes:
    out = b""
    i = 0
    while i < len(data):
        j = data.find(b"\r\n", i)
        if j == -1:
            break
        try:
            size = int(data[i:j].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            break
        if size == 0:
            break
        out += data[j + 2:j + 2 + size]
        i = j + 2 + size + 2
    return out


def _socks4_http_get(proxy_address: str, url: str, timeout: float, user_agent: str = USER_AGENT) -> tuple[int, bytes]:
    """GET a URL through a SOCKS4/4a proxy using a raw socket handshake.

    httpx/socksio only speaks SOCKS5, so SOCKS4 proxies are validated here.
    Returns (http_status, body_bytes); raises on connection or protocol errors.
    """
    host, port_text = proxy_address.rsplit(":", 1)
    parts = urlsplit(url)
    target_host = parts.hostname
    target_port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    sock = socket.create_connection((host, int(port_text)), timeout=timeout)
    try:
        sock.settimeout(timeout)
        try:
            ip_bytes = socket.inet_aton(socket.gethostbyname(target_host))
            handshake = struct.pack("!BBH", 4, 1, target_port) + ip_bytes + b"\x00"
        except OSError:
            handshake = (struct.pack("!BBH", 4, 1, target_port) + b"\x00\x00\x00\x01" + b"\x00"
                         + target_host.encode("idna") + b"\x00")
        sock.sendall(handshake)
        reply = b""
        while len(reply) < 8:
            chunk = sock.recv(8 - len(reply))
            if not chunk:
                raise ConnectionError("SOCKS4 proxy closed during handshake")
            reply += chunk
        if len(reply) < 8 or reply[1] != 0x5A:
            raise ConnectionError("SOCKS4 request rejected")
        if parts.scheme == "https":
            ctx = ssl_module.create_default_context()
            ctx.minimum_version = ssl_module.TLSVersion.TLSv1_2
            ctx.check_hostname = False
            ctx.verify_mode = ssl_module.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=target_host)
        request = (f"GET {path} HTTP/1.1\r\nHost: {target_host}\r\nUser-Agent: {user_agent}\r\n"
                   f"Accept: */*\r\nConnection: close\r\n\r\n").encode("ascii", "ignore")
        sock.sendall(request)
        raw = b""
        while len(raw) < 262144:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw += chunk
    finally:
        try:
            sock.close()
        except Exception:
            pass
    head, _, body = raw.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    bits = status_line.split()
    status = int(bits[1]) if len(bits) > 1 and bits[1].isdigit() else 0
    if b"transfer-encoding: chunked" in head.lower():
        body = _dechunk(body)
    return status, body


def _extract_exit_ip(data) -> str | None:
    if not isinstance(data, dict):
        return None
    origin = data.get("origin") or data.get("ip") or data.get("query") or ""
    value = str(origin).split(",")[0].strip()
    return value or None


def _extract_exit_ip_from_body(body: bytes | str) -> str | None:
    text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body)
    text = text.strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        ip = _extract_exit_ip(parsed)
        if ip:
            return ip
    except Exception:
        pass
    first_token = text.splitlines()[0].split(",")[0].strip()
    try:
        ipaddress.ip_address(first_token)
        return first_token
    except ValueError:
        return None


def classify_anonymity(headers: dict) -> str:
    """Classify proxy anonymity from echoed request headers."""
    keys = {str(k).lower() for k in headers}
    if keys & {"x-forwarded-for", "x-real-ip", "forwarded", "true-client-ip", "cf-connecting-ip"}:
        return "transparent"
    if keys & {"via", "x-proxy-id", "proxy-connection", "x-cache", "x-cache-lookup", "proxy-agent"}:
        return "anonymous"
    return "elite"


async def check_anonymity(proxy: Proxy, echo_url: str, timeout: float) -> str:
    try:
        if proxy.protocol == "socks4":
            status, body = await asyncio.to_thread(_socks4_http_get, proxy.address, echo_url, timeout)
            if status != 200:
                return "unknown"
            data = json.loads(body.decode("utf-8", "replace"))
        else:
            scheme = "http" if proxy.protocol == "http" else "socks5"
            async with httpx.AsyncClient(proxy=f"{scheme}://{proxy.address}", timeout=timeout, verify=False,
                                         headers={"User-Agent": USER_AGENT}) as client:
                r = await client.get(echo_url)
            if r.status_code != 200:
                return "unknown"
            data = r.json()
        headers = data.get("headers") if isinstance(data, dict) else None
        if not isinstance(headers, dict):
            return "unknown"
        return classify_anonymity(headers)
    except Exception:
        return "unknown"


async def run_anonymity_checks(proxies, echo_url, timeout, workers, quiet=False, color=False):
    sem = asyncio.Semaphore(max(1, workers))

    async def one(p: Proxy):
        async with sem:
            p.anonymity = await check_anonymity(p, echo_url, timeout)

    tasks = [asyncio.create_task(one(p)) for p in proxies]
    done = 0
    total = len(tasks)
    step = max(1, total // 10)
    for fut in asyncio.as_completed(tasks):
        await fut
        done += 1
        if not quiet and total and (done % step == 0 or done == total):
            print("\r" + f"  checking anonymity {done}/{total}" + " " * 12, end="", flush=True)
    if not quiet and total:
        print()


def parse_geo_rows(rows) -> dict:
    """Turn an ip-api.com /batch response into {ip: {country, country_code, asn, status}}."""
    out = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        ip = row.get("query")
        if not ip:
            continue
        code = (row.get("countryCode") or "").strip().upper() or None
        out[str(ip)] = {
            "country": row.get("country"),
            "country_code": code,
            "asn": (row.get("as") or "").strip() or None,
            "status": row.get("status", "success"),
        }
    return out


async def apply_geo(proxies, quiet=False, color=False) -> int:
    """Fill country, ISO country code, and ASN for the given proxies via ip-api.com batch."""
    ips = sorted({p.address.rsplit(":", 1)[0] for p in proxies})
    if not ips:
        return 0
    mapping = {}
    try:
        async with httpx.AsyncClient(timeout=20, headers={"User-Agent": USER_AGENT}) as client:
            for i in range(0, len(ips), 100):
                chunk = ips[i:i + 100]
                r = await client.post(
                    "http://ip-api.com/batch?fields=status,message,country,countryCode,query,as",
                    json=chunk,
                )
                if r.status_code == 200:
                    mapping.update(parse_geo_rows(r.json()))
    except Exception as exc:
        if not quiet:
            print(c(f"  Geo lookup failed: {type(exc).__name__}", "33", color))
        return 0
    matched = 0
    for p in proxies:
        row = mapping.get(p.address.rsplit(":", 1)[0])
        if row and row.get("status", "success") == "success":
            p.country = row.get("country")
            p.country_code = row.get("country_code")
            p.asn = row.get("asn")
            matched += 1
    return matched


CACHE_VERSION = 1


def save_cache(path: str, proxies) -> bool:
    payload = {"version": CACHE_VERSION, "saved_at": datetime.now(timezone.utc).isoformat(),
               "proxies": [{"address": p.address, "protocol": p.protocol, "source": p.source} for p in proxies]}
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        return True
    except OSError:
        return False


def load_cache(path: str, max_age_hours: float):
    """Return (proxies, saved_at) when the cache exists and is younger than max_age_hours."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
        if payload.get("version") != CACHE_VERSION:
            return None, None
        saved_at = datetime.fromisoformat(payload["saved_at"])
        if saved_at.tzinfo is None:
            saved_at = saved_at.replace(tzinfo=timezone.utc)
        age_hours = (datetime.now(timezone.utc) - saved_at).total_seconds() / 3600
        if age_hours > max_age_hours:
            return None, None
        items = [Proxy(address=r["address"], protocol=r["protocol"], source=r.get("source", ""))
                 for r in payload.get("proxies", []) if r.get("address") and r.get("protocol")]
        return (items, saved_at) if items else (None, None)
    except Exception:
        return None, None


def parse_fallback_urls(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [u.strip() for u in str(raw).split(",") if u.strip()]


def filter_proxies(
    proxies: list[Proxy],
    *,
    min_anonymity: str | None = None,
    countries: list[str] | None = None,
    max_latency_ms: float | None = None,
) -> list[Proxy]:
    min_rank = ANONYMITY_RANK.get((min_anonymity or "").lower(), 0)
    country_set = {c.strip().lower() for c in (countries or []) if c and c.strip()}
    out: list[Proxy] = []
    for p in proxies:
        if min_rank:
            rank = ANONYMITY_RANK.get((p.anonymity or "").lower(), 0)
            if rank < min_rank:
                continue
        if country_set:
            code = (p.country_code or "").strip().lower()
            name = (p.country or "").strip().lower()
            if code not in country_set and name not in country_set:
                continue
        if max_latency_ms is not None:
            if p.latency_ms is None or p.latency_ms > max_latency_ms:
                continue
        out.append(p)
    return out


async def validate_one(
    proxy: Proxy,
    test_url: str,
    timeout: float,
    sem: asyncio.Semaphore,
    fallback_urls: tuple[str, ...] | list[str] = (),
) -> None:
    urls = [u for u in (test_url, *fallback_urls) if u]
    async with sem:
        for candidate_url in urls:
            started = time.perf_counter()
            try:
                if proxy.protocol == "socks4":
                    status, body = await asyncio.to_thread(_socks4_http_get, proxy.address, candidate_url, timeout)
                    if status == 200:
                        proxy.latency_ms = round((time.perf_counter() - started) * 1000, 1)
                        proxy.alive = True
                        proxy.exit_ip = _extract_exit_ip_from_body(body)
                        return
                    continue
                scheme = "http" if proxy.protocol == "http" else "socks5"
                url = f"{scheme}://{proxy.address}"
                async with httpx.AsyncClient(proxy=url, timeout=timeout, follow_redirects=False, verify=False,
                                             headers={"User-Agent": USER_AGENT}) as client:
                    r = await client.get(candidate_url)
                if r.status_code == 200:
                    proxy.latency_ms = round((time.perf_counter() - started) * 1000, 1)
                    proxy.alive = True
                    proxy.exit_ip = _extract_exit_ip_from_body(r.content)
                    return
            except Exception:
                continue
        proxy.alive = False


async def validate_all(proxies, test_url, timeout, workers, quiet=False, color=False, fallback_urls=()):
    sem = asyncio.Semaphore(max(1, workers))
    done = 0
    total = len(proxies)
    tasks = [asyncio.create_task(validate_one(p, test_url, timeout, sem, fallback_urls=fallback_urls)) for p in proxies]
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
        w.writerow(["protocol", "address", "alive", "latency_ms", "exit_ip", "country", "asn", "anonymity", "source"])
        for p in proxies:
            w.writerow([p.protocol, p.address, "" if p.alive is None else str(p.alive).lower(),
                        "" if p.latency_ms is None else p.latency_ms, p.exit_ip or "", p.country or "",
                        p.asn or "", p.anonymity or "", p.source])
        open(path, "w", encoding="utf-8", newline="").write(buf.getvalue())
    elif fmt == "sentinel-watchlist":
        checked_at = (meta or {}).get("checked_at") or datetime.now(timezone.utc).isoformat()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["IPAddress", "Port", "Protocol", "Anonymity", "Country", "LatencyMs", "Source", "LastCheckedUtc"])
        for p in proxies:
            host, _, port = p.address.rpartition(":")
            w.writerow([
                host or p.address,
                port,
                p.protocol,
                p.anonymity or "",
                p.country or p.country_code or "",
                "" if p.latency_ms is None else p.latency_ms,
                p.source,
                checked_at,
            ])
        open(path, "w", encoding="utf-8", newline="").write(buf.getvalue())
    else:
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for p in proxies:
                f.write(f"{p.protocol}://{p.address}\n")


def build_parser():
    ap = argparse.ArgumentParser(
        prog="proxy_scraper.py",
        description="Collect, validate and rank public proxies from several sources.",
        epilog="Examples:\n  python proxy_scraper.py --check --top 20\n  python proxy_scraper.py -p http --check --format json -o live_http.json\n  python proxy_scraper.py --check --min-anonymity anonymous --country NL,DE --max-latency-ms 500 --format sentinel-watchlist -o proxies_watchlist.csv")
    ap.add_argument("-p", "--protocol", choices=["all", "http", "socks4", "socks5"], default="all", help="which proxy protocols to collect (default all)")
    ap.add_argument("--check", action="store_true", help="actually test every proxy through --test-url and measure latency")
    ap.add_argument("--test-url", default="http://httpbin.org/ip", help="URL requested through each proxy during validation")
    ap.add_argument(
        "--fallback-test-urls",
        default=",".join(DEFAULT_FALLBACK_TEST_URLS),
        help="comma-separated fallback IP-echo URLs tried if --test-url fails (pass '' to disable)",
    )
    ap.add_argument("--timeout", type=float, default=8.0, help="seconds per validation request (default 8)")
    ap.add_argument("-w", "--workers", type=int, default=100, help="max concurrent validations (default 100)")
    ap.add_argument("--limit", type=int, default=0, help="only work on the first N proxies after de-duplication (0 = all)")
    ap.add_argument("--top", type=int, default=15, help="how many fastest proxies to show in the summary (default 15)")
    ap.add_argument("-o", "--output", default="proxies.txt", help="output file (default proxies.txt)")
    ap.add_argument("--format", choices=["text", "json", "csv", "sentinel-watchlist"], default="text", help="output file format (default text)")
    ap.add_argument("--anonymity", action="store_true", help="check whether each live proxy leaks forwarding headers (elite / anonymous / transparent)")
    ap.add_argument("--headers-url", default="http://httpbin.org/headers", help="header-echo URL used by --anonymity")
    ap.add_argument("--geo", action="store_true", help="add country and ASN columns using the free ip-api.com batch endpoint")
    ap.add_argument("--min-anonymity", choices=["transparent", "anonymous", "elite"], default=None, help="keep only proxies meeting at least this anonymity level (implies --anonymity)")
    ap.add_argument("--country", default=None, help="comma-separated ISO-2 country codes or country names to keep, e.g. NL,DE (implies --geo)")
    ap.add_argument("--max-latency-ms", type=float, default=None, help="keep only validated proxies with latency at or below N milliseconds")
    ap.add_argument("--cache-hours", type=float, default=0, help="reuse a previous scrape from --cache-file when younger than N hours (0 = off)")
    ap.add_argument("--cache-file", default=".proxyscraper_cache.json", help="cache file for --cache-hours (default .proxyscraper_cache.json)")
    ap.add_argument("-q", "--quiet", action="store_true", help="only print errors")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    return ap


async def run(args):
    color = sys.stdout.isatty() and not args.no_color
    protocols = list(SOURCES) if args.protocol == "all" else [args.protocol]
    fallback_urls = parse_fallback_urls(getattr(args, "fallback_test_urls", ""))
    countries = [item.strip() for item in (args.country or "").split(",") if item.strip()]
    do_anonymity = bool(args.anonymity or args.min_anonymity)
    do_geo = bool(args.geo or countries)
    t0 = time.perf_counter()
    if not args.quiet:
        print()
        print(c("  ProxyScraper", "1;36", color) + "  -  collect, validate and rank public proxies")
        print(c("  " + "-" * 54, "2", color))
        print(f"  Scraping {sum(len(SOURCES[p]) for p in protocols)} sources ({', '.join(protocols)}) ...", flush=True)
    cached = None
    cached_at = None
    if args.cache_hours and args.cache_hours > 0:
        cached, cached_at = load_cache(args.cache_file, args.cache_hours)
    if cached:
        unique = dedupe(cached)
        if args.limit and len(unique) > args.limit:
            unique = unique[:args.limit]
        if not args.quiet:
            print(c(f"  Using cached scrape from {cached_at.isoformat()} ({args.cache_file})", "33", color))
            print(f"  Unique proxies: {len(unique):,}")
    else:
        proxies, stats = await scrape(protocols, args.quiet, color)
        elapsed = time.perf_counter() - t0
        unique = dedupe(proxies)
        if args.cache_hours and args.cache_hours > 0:
            save_cache(args.cache_file, unique)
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

    checked_at = datetime.now(timezone.utc).isoformat()
    if args.check:
        candidates = unique
        if not args.quiet:
            print(f"  Validating {len(candidates):,} proxies (workers {args.workers}, timeout {args.timeout:g}s) ...")
        t1 = time.perf_counter()
        await validate_all(unique, args.test_url, args.timeout, args.workers, args.quiet, color, fallback_urls=fallback_urls)
        alive = [p for p in unique if p.alive is True]
        dead = sum(1 for p in candidates if p.alive is False)
        lat = sorted(p.latency_ms for p in alive if p.latency_ms is not None)
        median = lat[len(lat) // 2] if lat else None
        if not args.quiet:
            print(f"  Validated in {time.perf_counter() - t1:.1f}s - alive: {c(str(len(alive)), '1;32', color)}, dead: {dead:,}" + (f", median latency: {median:.0f} ms" if median else ""))
        result = sorted(alive, key=lambda p: (p.latency_ms if p.latency_ms is not None else 9e9, p.address))
    else:
        alive = []
        result = sorted(unique, key=lambda p: (p.protocol, p.address))

    if not result:
        if not args.quiet:
            print(c("  No live proxies found in this run.", "33", color))
        write_output([], args.output, args.format, {"checked": args.check, "alive": 0, "checked_at": checked_at})
        return 2

    if do_anonymity and result:
        if not args.quiet:
            print(f"  Checking anonymity for {len(result):,} alive proxies via {args.headers_url} ...")
        await run_anonymity_checks(result, args.headers_url, args.timeout, args.workers, args.quiet, color)
    if do_geo and result:
        matched = await apply_geo(result, args.quiet, color)
        if not args.quiet:
            print(f"  Geo lookup: country/ASN found for {matched:,} of {len(result):,} proxies")

    if args.min_anonymity or countries or args.max_latency_ms is not None:
        before_filter = len(result)
        result = filter_proxies(
            result,
            min_anonymity=args.min_anonymity,
            countries=countries,
            max_latency_ms=args.max_latency_ms,
        )
        if not args.quiet:
            print(f"  Filtered proxies: {len(result):,} kept of {before_filter:,}")

    write_output(
        result,
        args.output,
        args.format,
        {
            "checked": args.check,
            "checked_at": checked_at,
            "total_unique": len(unique),
            "kept": len(result),
            "anonymity": do_anonymity,
            "geo": do_geo,
            "min_anonymity": args.min_anonymity,
            "countries": countries,
            "max_latency_ms": args.max_latency_ms,
        },
    )
    if not args.quiet:
        show = result[: args.top]
        print()
        print(c("  " + ("TOP " + str(len(show)) + " FASTEST PROXIES" if args.check else "PROXIES (first " + str(len(show)) + ")"), "1;36", color))
        print(c("  " + "-" * 54, "2", color))
        if args.check:
            header = "  #   PROTOCOL  ADDRESS                    LATENCY    EXIT IP"
            if do_anonymity:
                header += "       ANONYMITY"
            if do_geo:
                header += "    COUNTRY        ASN"
            print(header)
            for i, p in enumerate(show, 1):
                lat_s = f"{p.latency_ms:.0f} ms" if p.latency_ms is not None else "-"
                row = f"  {i:<3} {p.protocol:8}  {p.address:25}  {lat_s:10} {(p.exit_ip or '-'):16}"
                if do_anonymity:
                    row += f" {(p.anonymity or '-'):11}"
                if do_geo:
                    row += f"  {(p.country or '-')[:13]:13}  {p.asn or '-'}"
                print(row)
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
