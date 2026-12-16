"""
Offline quickstart demonstrating Batch Mode with FlowEngine:
- Unique browser fingerprint & TLS profile per task
- Origin-isolated navigation + XHR API requests (auto Origin & Sec-Fetch-Site)
- HmacHeaderSigner verification on a local loopback server
- ThreadSafeFileSink deduplicated output
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SW_MODULES = Path(__file__).resolve().parent.parent
if str(SW_MODULES) not in sys.path:
    sys.path.insert(0, str(SW_MODULES))

import request_core as rc

_SECRET = b"demo-shared-secret-key"


class _DemoHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        body = b"<html><body>Demo Landing Page</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "demo_sid=abc123; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw_body = self.rfile.read(length)
        payload = json.loads(raw_body.decode("utf-8"))
        out = {
            "accepted": payload.get("item"),
            "sec_fetch_site": self.headers.get("Sec-Fetch-Site"),
            "origin": self.headers.get("Origin"),
            "has_hmac": bool(self.headers.get("X-Signature")),
            "ua": self.headers.get("User-Agent"),
        }
        resp_bytes = json.dumps(out).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp_bytes)))
        self.end_headers()
        self.wfile.write(resp_bytes)


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DemoHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    base_url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory() as tmpdir:
        out_path = str(Path(tmpdir) / "good.txt")
        sink = rc.ThreadSafeFileSink()
        seen_fps = set()
        fp_lock = threading.Lock()

        def batch_flow(ctx: rc.WorkerContext, item: str) -> rc.FlowResult:
            with fp_lock:
                seen_fps.add(ctx.session.fingerprint.fingerprint_id)

            page = ctx.session.get_page(f"{base_url}/start")
            if page.status_code != 200:
                return rc.FlowResult.fail(f"landing_{page.status_code}")

            api_res = ctx.session.api_post(
                f"{base_url}/api/submit",
                json={"item": item},
            )
            data = api_res.json()
            if api_res.status_code == 200 and data.get("has_hmac"):
                sink.append_line(out_path, f"{item}|{data['sec_fetch_site']}", dedupe_key=item)
                return rc.FlowResult.ok(data=data)
            return rc.FlowResult.fail("api_rejected")

        factory = rc.SessionFactory(
            proxy_config=rc.ProxyConfig.direct(),
            fp_config=rc.FingerprintConfig(device="desktop", unique=True),
            signers=[rc.HmacHeaderSigner(_SECRET, include_body_digest=True)],
        )
        engine = rc.FlowEngine(
            flow_fn=batch_flow,
            session_factory=factory,
            config=rc.EngineConfig(num_threads=4, ramp_up_delay=0.05, output_mode="COMPACT"),
        )
        items = [f"task_{i}" for i in range(1, 13)]
        summary = engine.run(items=items)
        print(
            f"Batch completed: succeeded={summary.succeeded}/{len(items)}, "
            f"unique_fingerprints={len(seen_fps)}, rate={summary.rate_per_min}/min"
        )
        assert summary.succeeded == len(items)
        assert len(seen_fps) == len(items)
    server.shutdown()
    server.server_close()


if __name__ == "__main__":
    main()
