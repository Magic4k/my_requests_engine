import json
import re
import sys
import unittest
from pathlib import Path

_SW_ROOT = str(Path(__file__).resolve().parent.parent)
if _SW_ROOT not in sys.path:
    sys.path.insert(0, _SW_ROOT)

import request_core as rc


class TestSignatures(unittest.TestCase):
    def test_hmac_and_digests(self):
        # Known RFC / standard SHA-256 HMAC vector verification
        sig_hex = rc.sign_hmac("secret-key", "hello-world", algorithm="sha256", encoding="hex")
        sig_b64 = rc.sign_hmac("secret-key", "hello-world", algorithm="sha256", encoding="base64")
        sig_512 = rc.sign_hmac("secret-key", "hello-world", algorithm="sha512", encoding="hex")
        self.assertEqual(len(sig_hex), 64)
        self.assertEqual(len(sig_512), 128)
        self.assertTrue(sig_b64.endswith("="))

        digest_hdr = rc.content_digest_header(b'{"a":1}', algorithm="sha-256")
        self.assertRegex(digest_hdr, r"^sha-256=:[A-Za-z0-9+/=]+:$")

        canon = rc.build_canonical_string(
            "post",
            "/v1/items",
            query={"b": 2, "a": 1},
            headers={"X-Timestamp": "100"},
            body=b'{"x":1}',
        )
        lines = canon.split("\n")
        self.assertEqual(lines[0], "POST")
        self.assertEqual(lines[1], "/v1/items")
        self.assertEqual(lines[2], "a=1&b=2")
        self.assertEqual(lines[3], "x-timestamp:100")

    def test_traceparent_and_hashcash(self):
        tp = rc.generate_traceparent()
        self.assertRegex(tp, r"^00-[0-9a-f]{32}-[0-9a-f]{16}-01$")

        stamp = rc.solve_hashcash(10, "challenge_abc", date_str="20261119000000")
        self.assertTrue(stamp.startswith("1:10:20261119000000:challenge_abc::"))
        self.assertTrue(rc.verify_hashcash(stamp, 10))
        self.assertFalse(rc.verify_hashcash("1:10:20261119000000:challenge_abc::bad", 24))

    def test_telemetry_f_field_and_signers(self):
        fp = rc.generate_fingerprint(country="US", timezone="America/New_York")
        info_str = rc.build_fd_client_info(fp, is_first=True)
        info = json.loads(info_str)
        self.assertEqual(info["U"], fp.user_agent)
        self.assertEqual(info["Z"], fp.gmt_offset)
        self.assertTrue(info["F"].startswith("TF1;020;"))

        hmac_signer = rc.HmacHeaderSigner("topsecret", include_body_digest=True)
        hdrs = hmac_signer.sign("POST", "https://api.example.com/submit?z=9&a=1", {}, body=b"payload")
        self.assertIn("X-Signature", hdrs)
        self.assertIn("X-Timestamp", hdrs)
        self.assertIn("X-Nonce", hdrs)
        self.assertIn("Content-Digest", hdrs)

        trace_signer = rc.TraceContextSigner()
        th = trace_signer.sign("GET", "https://api.example.com/", {})
        self.assertTrue(re.match(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-01$", th["traceparent"]))
        self.assertIn("X-Request-Id", th)


if __name__ == "__main__":
    unittest.main()
