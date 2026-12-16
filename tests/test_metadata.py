import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

_SW_ROOT = str(Path(__file__).resolve().parent.parent)
if _SW_ROOT not in sys.path:
    sys.path.insert(0, _SW_ROOT)

import request_core as rc


class _DummyHeaders(dict):
    def multi_items(self):
        items = []
        for k, v in self.items():
            if isinstance(v, list):
                for item in v:
                    items.append((k, item))
            else:
                items.append((k, v))
        return items


class _DummyResponse:
    def __init__(self, status_code=200, url="https://sub.example.co.uk/api", headers=None):
        self.status_code = status_code
        self.url = url
        self.headers = _DummyHeaders(headers or {})


class _DummySession:
    def __init__(self):
        import requests

        self.cookies = requests.cookies.RequestsCookieJar()


class TestMetadata(unittest.TestCase):
    def test_sec_fetch_site_and_origin(self):
        self.assertEqual(rc.compute_sec_fetch_site("https://app.example.com/a", None), "none")
        self.assertEqual(
            rc.compute_sec_fetch_site("https://app.example.com/api", "https://app.example.com/home"),
            "same-origin",
        )
        self.assertEqual(
            rc.compute_sec_fetch_site("https://api.example.co.uk/v1", "https://www.example.co.uk/login"),
            "same-site",
        )
        self.assertEqual(
            rc.compute_sec_fetch_site("https://other.org/v1", "https://www.example.com/login"),
            "cross-site",
        )
        self.assertEqual(rc.extract_origin("https://example.com:443/path"), "https://example.com")
        self.assertEqual(rc.extract_origin("http://127.0.0.1:8080/path"), "http://127.0.0.1:8080")

    def test_browser_specific_headers(self):
        chrome_fp = rc.generate_fingerprint(browsers=["chrome"], os_families=["windows"])
        safari_fp = rc.generate_fingerprint(browsers=["safari"], os_families=["macos"])

        ch_nav = rc.build_navigation_headers(chrome_fp, "https://site.com/a", referer="https://site.com/")
        sf_nav = rc.build_navigation_headers(safari_fp, "https://site.com/a", referer="https://site.com/")
        self.assertIn("sec-ch-ua", ch_nav)
        self.assertIn("priority", ch_nav)
        self.assertNotIn("sec-ch-ua", sf_nav)
        self.assertNotIn("priority", sf_nav)
        self.assertNotIn("upgrade-insecure-requests", sf_nav)

        xhr = rc.build_xhr_headers(chrome_fp, "https://api.site.com/v1", referer="https://www.site.com/app")
        self.assertEqual(xhr["origin"], "https://www.site.com")
        self.assertEqual(xhr["sec-fetch-site"], "same-site")

    def test_parse_retry_after_and_cookie_sync(self):
        self.assertEqual(rc.parse_retry_after({"Retry-After": "12"}), 12.0)

        future_dt = datetime.now(timezone.utc) + timedelta(seconds=15)
        parsed = rc.parse_retry_after({"Retry-After": format_datetime(future_dt)})
        self.assertIsNotNone(parsed)
        self.assertGreater(parsed, 10.0)
        self.assertLessEqual(parsed, 20.0)

        reset_ts = str(int(time.time()) + 20)
        rl_parsed = rc.parse_retry_after({"X-RateLimit-Reset": reset_ts})
        self.assertIsNotNone(rl_parsed)
        self.assertGreater(rl_parsed, 15.0)

        sess = _DummySession()
        resp = _DummyResponse(
            status_code=200,
            headers={"Set-Cookie": ["sid=xyz; Path=/; Domain=.example.co.uk", "csrf=999; Path=/"]},
        )
        captured = rc.sync_response_cookies(sess, resp, default_domain="sub.example.co.uk")
        self.assertEqual(captured["sid"], "xyz")
        self.assertEqual(captured["csrf"], "999")
        self.assertEqual(sess.cookies.get("sid"), "xyz")
        self.assertEqual(sess.cookies.get("csrf"), "999")


if __name__ == "__main__":
    unittest.main()
