"""
Offline quickstart demonstrating Continuous Target-Count Mode + FileLineQueue +
REQUEUE + RETRY with identity rotation + CircuitBreaker.
"""

from __future__ import annotations

import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SW_MODULES = Path(__file__).resolve().parent.parent
if str(SW_MODULES) not in sys.path:
    sys.path.insert(0, str(SW_MODULES))

import request_core as rc


class _TransientHandler(BaseHTTPRequestHandler):
    counter = 0
    lock = threading.Lock()

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        with self.lock:
            _TransientHandler.counter += 1
            n = _TransientHandler.counter
        if n % 4 == 0:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"blocked")
            return
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _TransientHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{port}"

    with tempfile.TemporaryDirectory() as tmpdir:
        queue_file = Path(tmpdir) / "items.txt"
        queue_file.write_text("\n".join(f"item_{i}" for i in range(1, 15)) + "\n", encoding="utf-8")
        fq = rc.FileLineQueue(str(queue_file), max_requeues=3)

        def continuous_flow(ctx: rc.WorkerContext, item: str) -> rc.FlowResult:
            r = ctx.session.api_get(f"{base_url}/check")
            if r.status_code == 403:
                return rc.FlowResult.retry("waf_403", rotate_identity=True)
            if r.status_code == 200:
                return rc.FlowResult.ok(data=item)
            return rc.FlowResult.requeue(f"http_{r.status_code}")

        factory = rc.SessionFactory(
            proxy_config=rc.ProxyConfig.direct(),
            fp_config=rc.FingerprintConfig(device="any", unique=True),
            retry_config=rc.RetryConfig(max_retries=1),
        )
        engine = rc.FlowEngine(
            flow_fn=continuous_flow,
            session_factory=factory,
            config=rc.EngineConfig(
                num_threads=4,
                target_successes=6,
                max_item_retries=2,
                circuit_breaker_threshold=5,
                circuit_breaker_cooldown=1.0,
                output_mode="COMPACT",
            ),
        )
        summary = engine.run(items=fq)
        left_in_file = fq.remaining()
        print(
            f"Continuous completed: succeeded={summary.succeeded}, "
            f"retries={summary.retried}, remaining_in_file={left_in_file}, "
            f"stopped_reason={summary.stopped_reason}"
        )
        assert summary.succeeded == 6
    server.shutdown()
    server.server_close()


if __name__ == "__main__":
    main()
