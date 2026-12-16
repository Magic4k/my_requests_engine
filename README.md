# my_requests_engine (`request_core`)

[![CI](https://github.com/Magic4k/my_requests_engine/actions/workflows/ci.yml/badge.svg)](https://github.com/Magic4k/my_requests_engine/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A modular Python HTTP and multithreading library I built to stop repeating the same boilerplate across automation scripts. It keeps all credentials out of the codebase and separates session handling, proxies, browser headers, request signing, retries, and worker threads into clean, unit-tested modules.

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
