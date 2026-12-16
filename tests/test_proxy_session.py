import concurrent.futures
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_SW_ROOT = str(Path(__file__).resolve().parent.parent)
if _SW_ROOT not in sys.path:
    sys.path.insert(0, _SW_ROOT)

import request_core as rc


class _MockServerHandler(BaseHTTPRequestHandler):
    rate_limit_hits = 0
    rl_lock = threading.Lock()

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/page":
            body = b"<html>ok</html>"
            self.send_response(200)
            self.send_header("Set-Cookie", "sess=cookie123; Path=/")
            self.send_header("Set-Cookie", "theme=dark; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/rate-limit":
            with self.rl_lock:
                _MockServerHandler.rate_limit_hits += 1
                hit = _MockServerHandler.rate_limit_hits
            if hit == 1:
                self.send_response(429)
                self.send_header("Retry-After", "0")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b'{"recovered":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length)
        expected_digest = rc.content_digest_header(body, algorithm="sha-256")
        echo = {
            "origin": self.headers.get("Origin"),
            "referer": self.headers.get("Referer"),
            "sec_fetch_site": self.headers.get("Sec-Fetch-Site"),
            "cookie": self.headers.get("Cookie"),
            "x_sig": self.headers.get("X-Signature"),
            "digest_match": self.headers.get("Content-Digest") == expected_digest,
        }
        out = json.dumps(echo).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class TestProxyAndSession(unittest.TestCase):
    def test_sticky_port_allocator_concurrency_and_release(self):
        alloc = rc.StickyPortAllocator(10000, 10500)

        def _acq(_i: int) -> int:
            return alloc.acquire()

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            ports = list(pool.map(_acq, range(100)))

        self.assertEqual(len(set(ports)), 100)
        self.assertEqual(alloc.active_count(), 100)
        for p in ports:
            alloc.release(p)
        self.assertEqual(alloc.active_count(), 0)

    def test_proxy_manager_modes_and_masking(self):
        pm_direct = rc.ProxyManager(rc.ProxyConfig.direct())
        lease_d = pm_direct.acquire()
        self.assertTrue(lease_d.is_direct)
        self.assertEqual(lease_d.masked_url, "direct")

        pm_tpl = rc.ProxyManager(rc.ProxyConfig.from_url("http://user:secret@proxy.test:8000/{session_id}"))
        lease_t = pm_tpl.acquire()
        self.assertIn(lease_t.session_id, lease_t.url)
        self.assertIn(":****@", lease_t.masked_url)
        self.assertNotIn("secret", lease_t.masked_url)

        with tempfile.TemporaryDirectory() as tmpdir:
            pfile = Path(tmpdir) / "proxies.txt"
            pfile.write_text("# comment\n1.2.3.4:8080:u1:p1\n5.6.7.8:9090\n", encoding="utf-8")
            pm_file = rc.ProxyManager(rc.ProxyConfig.from_file(str(pfile), strategy="round_robin"))
            self.assertEqual(pm_file.acquire().url, "http://u1:p1@1.2.3.4:8080")
            self.assertEqual(pm_file.acquire().url, "http://5.6.7.8:9090")

        pm_di = rc.ProxyManager(
            rc.ProxyConfig.dataimpulse("gw.test", "user_eu", "pw123", sticky_port_min=11000, sticky_port_max=11050)
        )
        lease_di = pm_di.acquire()
        self.assertIsNotNone(lease_di.sticky_port)
        self.assertEqual(pm_di.active_sticky_ports(), 1)
        lease_di.release()
        self.assertEqual(pm_di.active_sticky_ports(), 0)

        pm_ev = rc.ProxyManager(rc.ProxyConfig.evomi("ev.test", 1000, "u", "basepw", country="DE,FR"))
        lease_ev = pm_ev.acquire()
        self.assertIn("country-DE,FR_session-", lease_ev.url)

        pm_rot = rc.ProxyManager(rc.ProxyConfig.rotating("rot.test", 823, "usr", "pwd"))
        lease_rot = pm_rot.acquire()
        self.assertIn("usr__sid.", lease_rot.url)

    def test_request_session_loopback_http_retry_and_cleanup(self):
        _MockServerHandler.rate_limit_hits = 0
        server = ThreadingHTTPServer(("127.0.0.1", 0), _MockServerHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{port}"

        try:
            signer = rc.HmacHeaderSigner("my-secret", include_body_digest=True)
            factory = rc.SessionFactory(
                proxy_config=rc.ProxyConfig.direct(),
                fp_config=rc.FingerprintConfig(device="desktop", browsers=["chrome"]),
                retry_config=rc.RetryConfig(max_retries=2, backoff_base=0.01, jitter=0.01),
                signers=[signer],
            )

            with factory.create() as sess:
                self.assertEqual(sess.is_curl_cffi, rc.CURL_CFFI_AVAILABLE)
                r1 = sess.get_page(f"{base}/page", sync_cookies=True)
                self.assertEqual(r1.status_code, 200)
                self.assertEqual(sess.get_cookie("sess"), "cookie123")
                self.assertEqual(sess.get_cookie("theme"), "dark")

                r2 = sess.api_post(f"{base}/submit", json={"hello": "world"})
                self.assertEqual(r2.status_code, 200)
                payload = r2.json()
                self.assertEqual(payload["origin"], base)
                self.assertEqual(payload["referer"], f"{base}/page")
                self.assertEqual(payload["sec_fetch_site"], "same-origin")
                self.assertIn("sess=cookie123", payload["cookie"])
                self.assertTrue(payload["x_sig"])
                self.assertTrue(payload["digest_match"])

                r3 = sess.api_get(f"{base}/rate-limit")
                self.assertEqual(r3.status_code, 200)
                self.assertTrue(r3.json()["recovered"])

            # Verify sticky port release on context exit without network proxy call
            di_pm = rc.ProxyManager(
                rc.ProxyConfig.dataimpulse("127.0.0.1", "u", "p", warm_ip=False, sticky_port_min=12000, sticky_port_max=12020)
            )
            di_factory = rc.SessionFactory(proxy_manager=di_pm, proxy_config=di_pm.config)
            with di_factory.create(warm_ip=False) as s_di:
                self.assertIsNotNone(s_di.proxy_lease.sticky_port)
                self.assertEqual(di_pm.active_sticky_ports(), 1)
            self.assertEqual(di_pm.active_sticky_ports(), 0)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
