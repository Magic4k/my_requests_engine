import concurrent.futures
import sys
import unittest
from pathlib import Path

_SW_ROOT = str(Path(__file__).resolve().parent.parent)
if _SW_ROOT not in sys.path:
    sys.path.insert(0, _SW_ROOT)

import request_core as rc


class TestFingerprint(unittest.TestCase):
    def test_concurrent_uniqueness_across_16_threads(self):
        engine = rc.FingerprintEngine(max_tracked_unique=500)
        cfg = rc.FingerprintConfig(device="desktop", unique=True)

        def _gen(_i: int) -> str:
            return engine.generate(config=cfg).fingerprint_id

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            ids = list(pool.map(_gen, range(120)))

        self.assertEqual(len(ids), 120)
        self.assertEqual(len(set(ids)), 120)

    def test_deterministic_seed_and_geo_alignment(self):
        fp1 = rc.generate_fingerprint(seed_key="acct_42@example.com", country="US")
        fp2 = rc.generate_fingerprint(seed_key="acct_42@example.com", country="US")
        self.assertEqual(fp1.fingerprint_id, fp2.fingerprint_id)
        self.assertEqual(fp1.timezone, "America/New_York")

        aligned = fp1.align_with_geo(country="DE", timezone_name="Europe/Berlin")
        self.assertEqual(aligned.country, "DE")
        self.assertEqual(aligned.timezone, "Europe/Berlin")
        self.assertEqual(aligned.locale, "de-DE")
        self.assertTrue(aligned.gmt_offset.startswith("GMT+0"))

    def test_session_headers_origin_isolated(self):
        fp = rc.generate_fingerprint(device="desktop")
        hdrs = fp.session_headers()
        forbidden = {"origin", "referer", "content-type", "sec-fetch-site", "authorization"}
        self.assertTrue(forbidden.isdisjoint({k.lower() for k in hdrs.keys()}))
        self.assertIn("User-Agent", hdrs)
        self.assertIn("Accept-Language", hdrs)
        self.assertIn("Accept-Encoding", hdrs)

    def test_legacy_to_dict_compatibility(self):
        legacy = rc.generate_stealth_fingerprint(tz_name="Europe/London", seed_key="seed1")
        for key in (
            "name",
            "os",
            "user_agent",
            "accept_language",
            "sec_ch_ua",
            "sec_ch_ua_mobile",
            "sec_ch_ua_platform",
            "fd_locale",
            "screen_res",
            "tls_profile",
        ):
            self.assertIn(key, legacy)


if __name__ == "__main__":
    unittest.main()
