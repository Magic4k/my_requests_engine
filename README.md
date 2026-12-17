# my_requests_engine (`request_core`)

[![CI](https://github.com/Magic4k/my_requests_engine/actions/workflows/ci.yml/badge.svg)](https://github.com/Magic4k/my_requests_engine/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

<p align="center">
  <img src="./assets/architecture.gif" alt="my_requests_engine Bird's-Eye Architecture" width="100%" />
</p>

A modular Python HTTP and multithreading library I built to stop repeating the same boilerplate across automation scripts. It keeps all credentials out of the codebase and separates session handling, proxies, browser headers, request signing, retries, and worker threads into clean, unit-tested modules.

## Why I Built This

Plain `requests` scripts work fine for one-off calls, but once you run 10 to 50 worker threads at once, the same four bugs show up every time:

1. **Proxy and port leaks:** Threads collide on sticky proxy ports or forget to release them on errors. `StickyPortAllocator` and `ProxyLease` manage leases cleanly and mask passwords (`masked_url`) before anything hits the logs.
2. **Mismatched headers and TLS:** Sending Chrome headers with a mismatched TLS profile or leaking `Origin` headers across domains causes flaky 403s. `FingerprintEngine` and `metadata.py` build origin-isolated headers matched to the TLS profile and geo timezone.
3. **Lost work items on crashes or `Ctrl+C`:** `FileLineQueue` rewrites the input file atomically (`os.replace`) and restores lines on `REQUEUE`, while `SIGINT`/`SIGTERM` handlers wake up every worker sleep immediately so sessions close cleanly.
4. **Silent overshooting and hammering failing servers:** `FlowEngine` reserves exact `target_successes` slots under a lock so 10 concurrent threads stop at the exact target, backed by `TokenBucketRateLimiter` and `CircuitBreaker`.

## Screenshots & Live Output

### Origin Isolation, HMAC Signing & Sticky Port Cleanup
<p align="center">
  <img src="./assets/screenshots/02_signed_session_flow.png" alt="RequestSession Signed Flow and Proxy Masking" width="92%" />
</p>

### Offline Unit Tests & Loopback Demos (`pytest -v`)
<p align="center">
  <img src="./assets/screenshots/01_tests_and_demos.png" alt="Unit Tests and Offline Demos Output" width="92%" />
</p>

## How It Fits Together

```mermaid
flowchart LR
    Q["WorkQueue (Atomic / FileLine / InfiniteSlot)"] --> E["FlowEngine + WorkerContext"]
    E --> RL["TokenBucket / DomainRateLimiter"]
    E --> CB["CircuitBreaker"]
    E --> SF["SessionFactory"]
    SF --> PM["ProxyManager + StickyPortAllocator"]
    SF --> FE["FingerprintEngine + UserAgentPool"]
    SF --> RS["RequestSigner (HMAC / Trace / Digest)"]
    PM --> S["RequestSession (curl_cffi / requests)"]
    FE --> S
    RS --> S
    S --> M["ExecutionMetrics + ThreadSafeFileSink"]
```

## Modules (`request_core/`)

| Module | What It Does |
| --- | --- |
| `config.py` | Typed config classes (`ProxyConfig`, `FingerprintConfig`, `RetryConfig`, `EngineConfig`) plus JSON, key-value, and env loaders. |
| `useragents.py` | Desktop and mobile browser list paired with matching `curl_cffi` TLS profiles and Client Hints headers. |
| `fingerprint.py` | Thread-safe browser profiles that keep User-Agent, TLS, `sec-ch-ua*`, locale, and timezone lined up (random or fixed via `seed_key`). |
| `metadata.py` | Builds headers by request type (`navigate`, `xhr`, `form`, `cors`), calculates `Origin` and `Sec-Fetch-Site`, parses `Retry-After`, and syncs `Set-Cookie`. |
| `signatures.py` | TLS profile fallback, HMAC signing, SHA/MD5 hashing, RFC 9530 `Content-Digest`, W3C `traceparent`, Hashcash PoW, and custom `RequestSigner` hooks. |
| `proxy.py` | Thread-safe `ProxyManager`, `StickyPortAllocator`, URL/list/file/rotating proxy support, password masking in logs, geo lookup, and IP warmup. |
| `session.py` | Context-managed `RequestSession` and `SessionFactory` with automatic 429/5xx retries and fallback from `curl_cffi` to `requests`. |
| `threading_engine.py` | `FlowEngine`, `WorkerContext`, `BaseFlow`, `AtomicWorkQueue`, crash-safe `FileLineQueue` (returns unfinished lines on `REQUEUE`), `InfiniteSlotQueue`, exact `target_successes` stop, rate limiters, `CircuitBreaker`, `SingleInstanceLock`, and clean `Ctrl+C` shutdown. |
| `telemetry.py` | Thread-safe `ExecutionMetrics` (speed, error counts, latency) and deduplicated `ThreadSafeFileSink`. |

## Installation

```bash
git clone https://github.com/Magic4k/my_requests_engine.git
cd my_requests_engine
pip install -e .
```

Optional extras:

```bash
# Add curl_cffi TLS profile support
pip install -e ".[tls]"

# Add pytest for running tests
pip install -e ".[dev]"
```

## Quickstart

```python
import request_core as rc

sink = rc.ThreadSafeFileSink()

def my_flow(ctx: rc.WorkerContext, item: str) -> rc.FlowResult:
    page = ctx.session.get_page("https://example.com/login")
    if page.status_code == 403:
        return rc.FlowResult.retry("blocked_403", rotate_identity=True)

    res = ctx.session.api_post(
        "https://example.com/api/verify",
        referer="https://example.com/login",
        json={"item": item},
    )
    if res.status_code == 200:
        sink.append_line("output/results.txt", item, dedupe_key=item)
        return rc.FlowResult.ok(data=res.json())
    if res.status_code >= 500:
        return rc.FlowResult.requeue(f"server_{res.status_code}")
    return rc.FlowResult.fail(f"http_{res.status_code}")

factory = rc.SessionFactory(proxy_config=rc.ProxyConfig.direct())
summary = rc.FlowEngine(
    flow_fn=my_flow,
    session_factory=factory,
    config=rc.EngineConfig(num_threads=5, ramp_up_delay=0.2, max_item_retries=2),
).run(items=["item_1", "item_2", "item_3"])

print(f"Done: {summary.succeeded}/{summary.total_tasks} ({summary.rate_per_min}/min)")
```

## Offline Demos & Tests

Both examples start a local HTTP server on `127.0.0.1` so you can run everything offline with no external sites or credentials:

```bash
python examples/quickstart_batch.py
python examples/quickstart_continuous.py
```

Run the test suite:

```bash
pytest -v
# or with unittest:
python -m unittest discover -s tests -v
```

## License

MIT
