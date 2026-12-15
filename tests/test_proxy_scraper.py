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


if __name__ == "__main__":
    unittest.main()
