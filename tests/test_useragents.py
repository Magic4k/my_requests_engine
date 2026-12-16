import sys
import unittest
from pathlib import Path

_SW_ROOT = str(Path(__file__).resolve().parent.parent)
if _SW_ROOT not in sys.path:
    sys.path.insert(0, _SW_ROOT)

import request_core as rc


class TestUserAgents(unittest.TestCase):
    def test_all_archetypes_pair_with_supported_tls_profiles(self):
        supported = rc.get_supported_tls_profiles()
        for dev in ("desktop", "mobile"):
            for _ in range(40):
                prof = rc.get_ua_profile(device=dev, unique=False)
                if supported:
                    self.assertIn(prof.tls_profile, supported, f"Unsupported TLS {prof.tls_profile}")
                if prof.browser in ("Chrome", "Edge", "Brave"):
                    self.assertTrue(prof.is_chromium)
                    self.assertIsNotNone(prof.sec_ch_ua)
                    self.assertIn(f'v="{prof.major_version}"', prof.sec_ch_ua)
                    self.assertIn("zstd", prof.accept_encoding)
                elif prof.browser == "Safari":
                    self.assertFalse(prof.is_chromium)
                    self.assertIsNone(prof.sec_ch_ua)
                    self.assertIsNone(prof.sec_ch_ua_mobile)
                    self.assertIsNone(prof.sec_ch_ua_platform)
                    self.assertNotIn("zstd", prof.accept_encoding)
                elif prof.browser == "Firefox":
                    self.assertFalse(prof.is_chromium)
                    self.assertIsNone(prof.sec_ch_ua)
                    self.assertIn("zstd", prof.accept_encoding)

    def test_filtering_by_browser_and_os(self):
        for _ in range(10):
            p = rc.get_ua_profile(device="desktop", browsers=["safari"], os_families=["macos"])
            self.assertEqual(p.browser, "Safari")
            self.assertEqual(p.os, "macOS")
            self.assertEqual(p.device, "desktop")

        for _ in range(10):
            p_mob = rc.get_ua_profile(device="mobile", browsers=["chrome"])
            self.assertEqual(p_mob.device, "mobile")
            self.assertEqual(p_mob.os, "Android")
            self.assertEqual(p_mob.sec_ch_ua_mobile, "?1")

    def test_deterministic_seed_key(self):
        p1 = rc.get_ua_profile(device="any", seed_key="user@example.com")
        p2 = rc.get_ua_profile(device="any", seed_key="user@example.com")
        p3 = rc.get_ua_profile(device="any", seed_key="other@example.com")
        self.assertEqual(p1, p2)
        self.assertNotEqual(p1.user_agent, p3.user_agent)

    def test_high_entropy_client_hints_and_summary_parser(self):
        prof = rc.get_ua_profile(device="desktop", browsers=["edge"])
        low = prof.client_hint_headers(include_high_entropy=False)
        high = prof.client_hint_headers(include_high_entropy=True)
        self.assertEqual(set(low.keys()), {"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"})
        self.assertIn("sec-ch-ua-full-version-list", high)
        self.assertIn("sec-ch-ua-platform-version", high)
        summary = rc.parse_ua_summary(prof.user_agent)
        self.assertEqual(summary["browser"], "Edge")
        self.assertEqual(summary["os"], "Windows")
        self.assertEqual(summary["device"], "desktop")


if __name__ == "__main__":
    unittest.main()
