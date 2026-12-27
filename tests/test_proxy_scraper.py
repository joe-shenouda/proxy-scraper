"""Unit tests for proxy_scraper.py (no internet required)."""
import asyncio
import json
import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import proxy_scraper as ps  # noqa: E402


class Socks4MockServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.handshake = b""

    def run(self):
        conn, _ = self.srv.accept()
        try:
            self.handshake = conn.recv(1024)
            conn.sendall(b"\x00\x5a" + b"\x00\x50" + b"\x7f\x00\x00\x01")
            conn.recv(4096)
            body = b'{"origin": "203.0.113.9"}'
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        finally:
            conn.close()
            self.srv.close()


class ParseTests(unittest.TestCase):
    def test_parse_and_valid_address(self):
        text = "1.2.3.4:8080\n999.1.1.1:80\n5.6.7.8:99999\n1.2.3.4:8080\n9.9.9.9:3128"
        items = ps.parse_proxies(text, "http", "src")
        self.assertEqual(sorted(p.address for p in items), ["1.2.3.4:8080", "9.9.9.9:3128"])
        self.assertTrue(ps.valid_address("1.2.3.4", "80"))
        self.assertFalse(ps.valid_address("1.2.3.4", "70000"))
        self.assertFalse(ps.valid_address("not-an-ip", "80"))

    def test_dedupe(self):
        a = ps.Proxy("1.2.3.4:80", "http")
        b = ps.Proxy("1.2.3.4:80", "http")
        c = ps.Proxy("1.2.3.4:80", "socks5")
        self.assertEqual(len(ps.dedupe([a, b, c])), 2)

    def test_classify_anonymity(self):
        self.assertEqual(ps.classify_anonymity({"Host": "x", "User-Agent": "ua"}), "elite")
        self.assertEqual(ps.classify_anonymity({"Via": "1.1 proxy"}), "anonymous")
        self.assertEqual(ps.classify_anonymity({"X-Forwarded-For": "1.2.3.4"}), "transparent")


class Socks4Tests(unittest.TestCase):
    def test_raw_socks4_get_and_exit_ip(self):
        srv = Socks4MockServer()
        srv.start()
        status, body = ps._socks4_http_get("127.0.0.1:%d" % srv.port, "http://example.com/ip", 5)
        srv.join(timeout=5)
        self.assertEqual(status, 200)
        self.assertEqual(srv.handshake[:2], b"\x04\x01")
        self.assertEqual(ps._extract_exit_ip(json.loads(body.decode())), "203.0.113.9")

    def test_dechunk(self):
        data = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        self.assertEqual(ps._dechunk(data), b"hello world")

    def test_validate_one_socks4(self):
        srv = Socks4MockServer()
        srv.start()
        proxy = ps.Proxy("127.0.0.1:%d" % srv.port, "socks4")
        sem = asyncio.Semaphore(1)
        asyncio.run(ps.validate_one(proxy, "http://example.com/ip", 5, sem))
        self.assertTrue(proxy.alive)
        self.assertEqual(proxy.exit_ip, "203.0.113.9")
        self.assertIsNotNone(proxy.latency_ms)


class GeoAndCacheTests(unittest.TestCase):
    def test_parse_geo_rows(self):
        rows = [{"status": "success", "query": "8.8.8.8", "country": "United States", "as": "AS15169 Google LLC"},
                {"status": "fail", "query": "10.0.0.1", "message": "reserved range"}]
        out = ps.parse_geo_rows(rows)
        self.assertEqual(out["8.8.8.8"]["country"], "United States")
        self.assertEqual(out["8.8.8.8"]["asn"], "AS15169 Google LLC")

    def test_cache_roundtrip_and_expiry(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cache.json")
            items = [ps.Proxy("1.2.3.4:80", "http", "src"), ps.Proxy("5.6.7.8:1080", "socks5", "src2")]
            self.assertTrue(ps.save_cache(path, items))
            loaded, saved_at = ps.load_cache(path, 24)
            self.assertEqual(sorted(p.address for p in loaded), ["1.2.3.4:80", "5.6.7.8:1080"])
            self.assertIsNotNone(saved_at)
            self.assertEqual(ps.load_cache(path, 0)[0], None)  # older than 0 hours => expired

    def test_write_output_formats(self):
        items = [ps.Proxy("1.2.3.4:80", "http", "s", 12.5, "1.2.3.4", True, "Netherlands", "AS1 Test", "elite")]
        with tempfile.TemporaryDirectory() as d:
            j = os.path.join(d, "o.json")
            ps.write_output(items, j, "json", {"k": 1})
            data = json.load(open(j, encoding="utf-8"))
            self.assertEqual(data["proxies"][0]["country"], "Netherlands")
            self.assertEqual(data["proxies"][0]["anonymity"], "elite")
            c = os.path.join(d, "o.csv")
            ps.write_output(items, c, "csv", {})
            header = open(c, encoding="utf-8").readline().strip().split(",")
            self.assertIn("country", header)
            self.assertIn("anonymity", header)
            t = os.path.join(d, "o.txt")
            ps.write_output(items, t, "text", {})
            self.assertEqual(open(t, encoding="utf-8").read().strip(), "http://1.2.3.4:80")


class SentinelFilterAndFallbackTests(unittest.TestCase):
    def test_sentinel_watchlist_format(self):
        items = [
            ps.Proxy("198.51.100.7:8080", "http", "https://example.test/list.txt", 42.5, "198.51.100.7", True, "Netherlands", "AS123", "elite", "NL"),
        ]
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "watchlist.csv")
            ps.write_output(items, out, "sentinel-watchlist", {"checked_at": "2026-12-27T17:00:00+00:00"})
            lines = open(out, encoding="utf-8").read().splitlines()
            self.assertEqual(
                lines[0],
                "IPAddress,Port,Protocol,Anonymity,Country,LatencyMs,Source,LastCheckedUtc",
            )
            self.assertEqual(
                lines[1],
                "198.51.100.7,8080,http,elite,Netherlands,42.5,https://example.test/list.txt,2026-12-27T17:00:00+00:00",
            )

    def test_filter_proxies_anonymity_country_latency(self):
        items = [
            ps.Proxy("1.1.1.1:80", "http", "s", 120.0, "1.1.1.1", True, "Netherlands", "AS1", "elite", "NL"),
            ps.Proxy("2.2.2.2:80", "http", "s", 250.0, "2.2.2.2", True, "Germany", "AS2", "anonymous", "DE"),
            ps.Proxy("3.3.3.3:80", "http", "s", 80.0, "3.3.3.3", True, "United States", "AS3", "transparent", "US"),
            ps.Proxy("4.4.4.4:80", "http", "s", 900.0, "4.4.4.4", True, "Netherlands", "AS4", "elite", "NL"),
        ]
        filtered = ps.filter_proxies(items, min_anonymity="anonymous", countries=["NL", "DE"], max_latency_ms=300.0)
        self.assertEqual([p.address for p in filtered], ["1.1.1.1:80", "2.2.2.2:80"])

        by_name = ps.filter_proxies(items, min_anonymity="elite", countries=["netherlands"], max_latency_ms=200.0)
        self.assertEqual([p.address for p in by_name], ["1.1.1.1:80"])

    def test_fallback_test_urls_plain_text_and_json(self):
        class MultiRequestSocks4Server(threading.Thread):
            def __init__(self):
                super().__init__(daemon=True)
                self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.srv.bind(("127.0.0.1", 0))
                self.srv.listen(4)
                self.port = self.srv.getsockname()[1]
                self.paths = []

            def run(self):
                try:
                    for _ in range(2):
                        conn, _ = self.srv.accept()
                        try:
                            conn.recv(1024)
                            conn.sendall(b"\x00\x5a" + b"\x00\x50" + b"\x7f\x00\x00\x01")
                            req = conn.recv(4096).decode("latin-1", "replace")
                            first_line = req.splitlines()[0] if req else ""
                            self.paths.append(first_line)
                            if "/fail" in first_line:
                                conn.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            else:
                                body = b"203.0.113.42\n"
                                conn.sendall(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                                    + str(len(body)).encode()
                                    + b"\r\nConnection: close\r\n\r\n"
                                    + body
                                )
                        finally:
                            conn.close()
                finally:
                    self.srv.close()

        srv = MultiRequestSocks4Server()
        srv.start()
        proxy = ps.Proxy(f"127.0.0.1:{srv.port}", "socks4")
        sem = asyncio.Semaphore(1)
        asyncio.run(
            ps.validate_one(
                proxy,
                "http://example.com/fail",
                5,
                sem,
                fallback_urls=("http://example.com/ip",),
            )
        )
        srv.join(timeout=5)
        self.assertTrue(proxy.alive)
        self.assertEqual(proxy.exit_ip, "203.0.113.42")
        self.assertEqual(len(srv.paths), 2)

    def test_cli_parser_new_flags(self):
        args = ps.build_parser().parse_args([
            "--check",
            "--format", "sentinel-watchlist",
            "--min-anonymity", "anonymous",
            "--country", "NL,DE",
            "--max-latency-ms", "450",
            "--fallback-test-urls", "https://api.ipify.org?format=json,https://ifconfig.me/ip",
        ])
        self.assertEqual(args.format, "sentinel-watchlist")
        self.assertEqual(args.min_anonymity, "anonymous")
        self.assertEqual(args.country, "NL,DE")
        self.assertEqual(args.max_latency_ms, 450.0)
        self.assertEqual(
            ps.parse_fallback_urls(args.fallback_test_urls),
            ["https://api.ipify.org?format=json", "https://ifconfig.me/ip"],
        )
        self.assertEqual(ps.parse_fallback_urls(""), [])


if __name__ == "__main__":
    unittest.main()

